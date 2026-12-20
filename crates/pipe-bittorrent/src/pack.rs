//! Deterministic `pipe-bt-v1` Hybrid BitTorrent v1+v2 (BEP-52 + BEP-47) packer, parser,
//! magnet URI codec, piece-to-file mapper, and offline directory verifier.

use crate::bencode::{self, Value as BValue};
use crate::error::{BtError, Result};
use crate::manifest::{
    parse_hex_20, parse_hex_32, ManifestFile, ModelManifest, SafetyAudit, CANONICAL_SPEC,
    DEFAULT_PIPE_TRACKERS, MANIFEST_SCHEMA_VERSION, OPENFACE_V1_0_SPEC, PACKING_STANDARD_V1_1_SPEC,
};
use crate::merkle::{
    canonical_piece_length, canonical_piece_length_v1_1, stream_hash_reader, verify_piece_layer,
    FileHashResult, BLOCK_SIZE,
};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

pub const MAX_MODEL_FILES: usize = 2048;
pub const MAX_TORRENT_FILES: usize = 4096;
/// Maximum BEP-52 piece length (256 MiB, matching OpenFace v1.1 multi-hundred-GB archives).
pub const MAX_PIECE_LENGTH: u64 = 256 * 1024 * 1024;
pub const MAX_TORRENT_PIECES: u32 = 262_144;
pub const MAX_RELATIVE_PATH_LEN: usize = 512;
pub const MAX_TORRENT_TRACKERS: usize = 32;
pub const MAX_TORRENT_WEBSEEDS: usize = 16;

/// Source of a canonical BitTorrent v2 archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveSource {
    Pipe,
    HuggingFace,
    Local,
    OpenFace,
    PirateFace,
}

impl ArchiveSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pipe => "pipe",
            Self::HuggingFace => "huggingface",
            Self::Local => "local",
            Self::OpenFace => "openface",
            Self::PirateFace => "pirateface",
        }
    }
}

/// Canonical hybrid BitTorrent v1+v2 packing profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackingProfile {
    /// Cross-ecosystem Packing Standard v1.1 (OpenFace v0.4.6 + PirateFace):
    /// - Case-preserving `<org>--<repo>@<commit_12>` (or `<repo>@<commit_12>`) root `info.name`
    /// - Section 4 piece-length curve (`256 KiB` -> `64 MiB` -> `256 MiB`)
    /// - Multi-file (`len > 1`): indexed `.pad/<n>-<pad_len>` (`1`-based sorted real-file index)
    ///   after every non-empty file including the last (with v1 SHA-1 zero-padded)
    /// - Single-file (`len == 1`): multi-file `info.files` layout with no `.pad` and no final zero-pad
    #[default]
    StandardV1_1,
    /// Legacy Pipe `pipe-bt-v1` profile (`<prefix>--<ns_lower>--<name_lower>@<rev12>`,
    /// v1.0 piece-length step table capped at 16 MiB, bare `.pad/<len>` omitted on last file).
    PipeBtV1,
    /// Legacy OpenFace v1.0 profile (case-preserving `<org>--<repo>@<commit_12>`,
    /// v1.0 piece-length step table capped at 16 MiB, bare `.pad/<len>` omitted on last file).
    OpenFaceV1_0,
}

impl PackingProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1.1" | "v1.1" | "standard-v1.1" | "packing-v1.1" | "openface.packing.v1.1" => {
                Ok(Self::StandardV1_1)
            }
            "pipe-bt-v1" | "pipe-v1" | "legacy" => Ok(Self::PipeBtV1),
            "1.0" | "v1.0" | "openface-1.0" | "openface-v1.0" | "openface.packing.v1.0" => {
                Ok(Self::OpenFaceV1_0)
            }
            other => Err(BtError::InvalidTorrent(format!(
                "unknown packing profile '{other}' (expected 'v1.1', 'pipe-bt-v1', or 'openface-1.0')"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::StandardV1_1 => "v1.1",
            Self::PipeBtV1 => "pipe-bt-v1",
            Self::OpenFaceV1_0 => "openface-1.0",
        }
    }

    pub fn canonical_spec(self) -> &'static str {
        match self {
            Self::StandardV1_1 => PACKING_STANDARD_V1_1_SPEC,
            Self::PipeBtV1 => CANONICAL_SPEC,
            Self::OpenFaceV1_0 => OPENFACE_V1_0_SPEC,
        }
    }

    pub fn piece_length(self, total_bytes: u64) -> u64 {
        match self {
            Self::StandardV1_1 => canonical_piece_length_v1_1(total_bytes),
            Self::PipeBtV1 | Self::OpenFaceV1_0 => canonical_piece_length(total_bytes),
        }
    }

    /// Whether a real file at sorted index `file_idx` (0-based, counting 0-byte files) should be
    /// followed by a BEP-47 `.pad` entry and zero-padded in BEP-3 v1 `info.pieces`.
    pub fn should_pad_file(
        self,
        total_files: usize,
        file_idx: usize,
        file_size: u64,
        non_empty_last: Option<usize>,
    ) -> bool {
        if file_size == 0 {
            return false;
        }
        match self {
            Self::StandardV1_1 => total_files > 1,
            Self::PipeBtV1 | Self::OpenFaceV1_0 => Some(file_idx) != non_empty_last,
        }
    }
}

/// Build the legacy `pipe-bt-v1` root directory name (`info.name`).
pub fn canonical_torrent_name(
    source: ArchiveSource,
    namespace: &str,
    name: &str,
    revision: &str,
) -> Result<String> {
    let ns = normalize_slug(namespace)?;
    let nm = normalize_slug(name)?;
    let rev_short: String = revision
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase();
    if rev_short.is_empty() {
        return Err(BtError::InvalidPath("revision must not be empty".into()));
    }
    let prefix = match source {
        ArchiveSource::Pipe => "pipe",
        ArchiveSource::HuggingFace => "pipe-hf",
        ArchiveSource::Local => "local",
        ArchiveSource::OpenFace => "openface",
        ArchiveSource::PirateFace => "pirateface",
    };
    Ok(format!("{prefix}--{ns}--{nm}@{rev_short}"))
}

/// Build the canonical root directory name (`info.name`) for the requested `PackingProfile`.
///
/// For `PackingProfile::StandardV1_1` and `PackingProfile::OpenFaceV1_0`, emits the
/// case-preserving `<org>--<repo>@<commit_12>` (or `<repo>@<commit_12>` when `namespace` is
/// empty) shared by OpenFace v0.4.6 and PirateFace.
pub fn canonical_torrent_name_for_profile(
    profile: PackingProfile,
    source: ArchiveSource,
    namespace: &str,
    name: &str,
    revision: &str,
) -> Result<String> {
    match profile {
        PackingProfile::PipeBtV1 => canonical_torrent_name(source, namespace, name, revision),
        PackingProfile::StandardV1_1 | PackingProfile::OpenFaceV1_0 => {
            let nm = normalize_case_preserving_slug(name)?;
            let rev_short: String = revision
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .take(12)
                .collect::<String>()
                .to_ascii_lowercase();
            if rev_short.is_empty() {
                return Err(BtError::InvalidPath("revision must not be empty".into()));
            }
            let raw = if namespace.trim().is_empty() {
                format!("{nm}@{rev_short}")
            } else {
                let ns = normalize_case_preserving_slug(namespace)?;
                format!("{ns}--{nm}@{rev_short}")
            };
            if !valid_torrent_name(&raw) {
                return Err(BtError::InvalidPath(format!(
                    "canonical torrent name '{raw}' is not a valid folder name"
                )));
            }
            Ok(raw)
        }
    }
}

fn normalize_case_preserving_slug(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 || s == "." || s == ".." || s.contains("..") {
        return Err(BtError::InvalidPath(format!(
            "identifier '{raw}' must be 1..=128 safe characters"
        )));
    }
    if s.starts_with('.') || s.ends_with('.') || is_windows_reserved_device_name(s) {
        return Err(BtError::InvalidPath(format!(
            "identifier '{raw}' is not a safe folder segment"
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BtError::InvalidPath(format!(
            "identifier '{raw}' contains invalid characters"
        )));
    }
    Ok(s.to_owned())
}

/// Returns true when a single path segment is excluded by Packing Standard v1.1 Section 3
/// (dotfiles/dotdirs, `__pycache__`, `Thumbs.db`, SSH private keys).
fn is_excluded_path_component(part: &str) -> bool {
    if part.is_empty() || part.starts_with('.') {
        return true;
    }
    let lower = part.to_ascii_lowercase();
    lower == "__pycache__"
        || lower == "thumbs.db"
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_dsa")
        || lower.starts_with("id_ecdsa")
        || lower.starts_with("id_ed25519")
}

/// Returns true when a relative POSIX file path should be skipped during packing under
/// Packing Standard v1.1 Section 3 (dotfiles/dotdirs, `__pycache__`, SSH private keys,
/// key/cert material, incomplete/lock/temp/sidecar files).
pub fn is_excluded_packing_path(rel_path: &str) -> bool {
    let mut last_part = "";
    for part in rel_path.split('/') {
        if is_excluded_path_component(part) {
            return true;
        }
        last_part = part;
    }
    let file_lower = last_part.to_ascii_lowercase();
    file_lower == "openface.manifest.v1.json"
        || [
            ".pem",
            ".key",
            ".ppk",
            ".p12",
            ".pfx",
            ".kdbx",
            ".incomplete",
            ".lock",
            ".part",
            ".tmp",
            ".metadata",
            ".pipe.torrent",
            ".pipe.manifest.json",
            ".openface.torrent",
        ]
        .iter()
        .any(|ext| file_lower.ends_with(ext))
}

fn normalize_slug(raw: &str) -> Result<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > 128 {
        return Err(BtError::InvalidPath(format!(
            "identifier '{raw}' must be 1..=128 characters"
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BtError::InvalidPath(format!(
            "identifier '{raw}' contains invalid characters"
        )));
    }
    Ok(s)
}

fn is_windows_reserved_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).trim_end();
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate a torrent root directory/display name (`info.name`), rejecting path separators,
/// control characters, trailing dots/spaces, and Windows reserved device names while allowing
/// canonical `@<revision>` suffixes.
pub fn valid_torrent_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && !is_windows_reserved_device_name(name)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+@ ".contains(&b))
}

/// Validate a torrent/model relative path (matches `src/models.rs` sanitization rules).
pub fn valid_relative_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_RELATIVE_PATH_LEN
        && !value.starts_with('/')
        && !value.ends_with('/')
        && value.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !part.ends_with(' ')
                && !is_windows_reserved_device_name(part)
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-+ ".contains(&b))
        })
}

/// Reject exact case-insensitive duplicate file paths AND file-vs-directory prefix collisions
/// (e.g. `"sub"` alongside `"sub/weights.bin"` or `"Sub"` alongside `"sub/weights.bin"`) which
/// fail on case-insensitive filesystems (APFS/NTFS) and cause `ENOTDIR`/`EISDIR` write errors.
fn register_unique_path_no_collision(
    rel_path: &str,
    seen_files: &mut HashSet<String>,
    seen_dirs: &mut HashSet<String>,
) -> Result<()> {
    let lower = rel_path.to_ascii_lowercase();
    if seen_dirs.contains(&lower) {
        return Err(BtError::InvalidPath(format!(
            "file path collides with directory prefix in torrent: '{rel_path}'"
        )));
    }
    if !seen_files.insert(lower.clone()) {
        return Err(BtError::InvalidPath(format!(
            "duplicate or case-colliding file path in torrent: '{rel_path}'"
        )));
    }
    let mut prefix_end = 0usize;
    for (idx, ch) in lower.char_indices() {
        if ch == '/' {
            let dir = &lower[..idx];
            if seen_files.contains(dir) {
                return Err(BtError::InvalidPath(format!(
                    "directory prefix '{dir}' collides with file in torrent: '{rel_path}'"
                )));
            }
            seen_dirs.insert(dir.to_owned());
            prefix_end = idx;
        }
    }
    let _ = prefix_end;
    Ok(())
}

/// Options for packing a local model file or directory.
#[derive(Clone, Debug)]
pub struct PackOptions {
    pub source: ArchiveSource,
    pub namespace: String,
    pub name: String,
    pub tag: String,
    pub revision: Option<String>,
    pub trackers: Vec<String>,
    pub webseeds: Vec<String>,
    pub dereference_symlinks: bool,
    pub override_piece_length: Option<u64>,
    /// Canonical packing profile (defaults to cross-ecosystem Packing Standard v1.1).
    pub packing_profile: PackingProfile,
    /// Optional explicit torrent root directory name (`info.name`), overriding the profile-derived
    /// name when valid (used for conformance vectors and custom mirrors).
    pub override_torrent_name: Option<String>,
    /// Emit BEP-27 `info.private = 1` so DHT, PEX, LPD, `ut_holepunch`, and `pipe_id` are
    /// disabled for private/team model swarms.
    pub private: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            source: ArchiveSource::Local,
            namespace: "local".into(),
            name: "model".into(),
            tag: "latest".into(),
            revision: None,
            trackers: DEFAULT_PIPE_TRACKERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            webseeds: Vec::new(),
            dereference_symlinks: false,
            override_piece_length: None,
            packing_profile: PackingProfile::StandardV1_1,
            override_torrent_name: None,
            private: false,
        }
    }
}

/// A real file entry inside a torrent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorrentFile {
    pub path: String,
    pub length: u64,
    /// Offset within the virtual v1 linear stream (including `.pad` bytes).
    pub stream_offset: u64,
    /// First global piece index covering this file.
    pub first_piece: u32,
    /// Number of pieces covering this file (0 for empty files).
    pub piece_count: u32,
    /// 32-byte BEP-52 `pieces root` (`None` for empty files or v1-only torrents).
    pub pieces_root: Option<[u8; 32]>,
}

/// Piece-level metadata mapping a global piece index to file spans and expected digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceInfo {
    pub index: u32,
    /// Exact number of payload bytes in this piece (for BEP-47 aligned hybrid/v2 torrents,
    /// excludes trailing `.pad`; for unaligned v1 torrents, equals the v1 piece span length).
    pub payload_length: u32,
    /// File slices covered by this piece: `(file_index, offset_in_file, offset_in_piece, length)`.
    /// For BEP-47 aligned hybrid torrents, this always has length 1 with `offset_in_piece == 0`.
    pub slices: Vec<(usize, u64, u32, u32)>,
    /// BEP-52 expected SHA-256 hash of this piece (or `pieces_root` for single-piece files).
    pub sha256: Option<[u8; 32]>,
    /// True if this piece is the sole piece of its file (affects BEP-52 leaf padding).
    pub is_single_piece_file: bool,
    /// BEP-3 v1 expected SHA-1 hash of this piece (zero-padded if BEP-47 aligned).
    pub sha1: Option<[u8; 20]>,
    /// True if trailing zero padding up to `piece_length` is hashed into `sha1`.
    pub v1_zero_padded: bool,
}

/// Compare two relative file paths in strict BEP-52 `info["file tree"]` `BTreeMap` DFS order
/// (component-by-component raw UTF-8 byte comparison, matching nested dictionary keys).
pub fn cmp_bep52_path(a: &str, b: &str) -> std::cmp::Ordering {
    a.split('/')
        .map(str::as_bytes)
        .cmp(b.split('/').map(str::as_bytes))
}

/// Parsed BitTorrent metadata (Hybrid v1+v2, v2-only, or legacy v1).
#[derive(Clone, Debug)]
pub struct TorrentMeta {
    pub name: String,
    pub infohash_v2: Option<[u8; 32]>,
    pub infohash_v1: Option<[u8; 20]>,
    pub piece_length: u64,
    pub total_bytes: u64,
    pub stream_bytes: u64,
    pub files: Vec<TorrentFile>,
    pub piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    pub v1_pieces: Vec<[u8; 20]>,
    pub trackers: Vec<String>,
    pub webseeds: Vec<String>,
    pub raw_info: Vec<u8>,
    pub is_private: bool,
    pub is_hybrid: bool,
}

impl TorrentMeta {
    /// 20-byte infohash used on the BitTorrent wire handshake and BEP-5 DHT:
    /// prefers `infohash_v1` for hybrid/v1 compatibility, falls back to truncated `infohash_v2[..20]`.
    pub fn wire_infohash(&self) -> [u8; 20] {
        if let Some(v1) = self.infohash_v1 {
            return v1;
        }
        let mut out = [0u8; 20];
        if let Some(v2) = self.infohash_v2 {
            out.copy_from_slice(&v2[..20]);
        }
        out
    }

    /// All distinct 20-byte wire/DHT infohashes for this torrent: `[infohash_v1]` for v1-only,
    /// `[infohash_v2[..20]]` for v2-only, and `[infohash_v1, infohash_v2[..20]]` for BEP-52 hybrid.
    pub fn all_wire_infohashes(&self) -> Vec<[u8; 20]> {
        let mut hashes = vec![self.wire_infohash()];
        if let Some(v2) = self.infohash_v2 {
            let mut v2_trunc = [0u8; 20];
            v2_trunc.copy_from_slice(&v2[..20]);
            if !hashes.contains(&v2_trunc) {
                hashes.push(v2_trunc);
            }
        }
        hashes
    }

    pub fn infohash_v2_hex(&self) -> Option<String> {
        self.infohash_v2.map(hex::encode)
    }

    pub fn infohash_v1_hex(&self) -> Option<String> {
        self.infohash_v1.map(hex::encode)
    }

    /// Build a complete piece table mapping each global piece index to file slices and hashes.
    pub fn piece_table(&self) -> Vec<PieceInfo> {
        if self.piece_length == 0
            || self.piece_length > MAX_PIECE_LENGTH
            || !self.piece_length.is_power_of_two()
            || self.files.is_empty()
        {
            return Vec::new();
        }
        let piece_len = self.piece_length;
        let mut pieces = Vec::new();

        // Check whether files are BEP-47 piece-aligned AND densely contiguous from piece 0
        // (no full-piece `.pad` gaps that would produce sparse `pieces[i].index != i` indexing).
        let aligned = {
            let mut next_piece: u32 = 0;
            let mut ok = true;
            for f in self.files.iter().filter(|f| f.length > 0) {
                if f.stream_offset % piece_len != 0 || f.first_piece != next_piece {
                    ok = false;
                    break;
                }
                let pcount = match u32::try_from(f.length.div_ceil(piece_len)) {
                    Ok(n) => n,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                };
                match next_piece.checked_add(pcount) {
                    Some(n) => next_piece = n,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            ok
        };

        if aligned {
            for (file_idx, file) in self.files.iter().enumerate() {
                if file.length == 0 {
                    continue;
                }
                let layer = file
                    .pieces_root
                    .and_then(|root| self.piece_layers.get(&root));
                let single_piece = file.length <= piece_len;
                let num_pieces = file.length.div_ceil(piece_len);

                for local_p in 0..num_pieces {
                    if pieces.len() >= MAX_TORRENT_PIECES as usize {
                        break;
                    }
                    let Ok(local_p_u32) = u32::try_from(local_p) else {
                        break;
                    };
                    let Some(global_idx) = file.first_piece.checked_add(local_p_u32) else {
                        break;
                    };
                    let Some(file_off) = local_p.checked_mul(piece_len) else {
                        break;
                    };
                    if file_off >= file.length {
                        break;
                    }
                    let len = (file.length - file_off).min(piece_len) as u32;
                    let sha256 = if single_piece {
                        file.pieces_root
                    } else {
                        layer.and_then(|l| l.get(local_p as usize).copied())
                    };
                    let sha1 = self.v1_pieces.get(global_idx as usize).copied();
                    // Check the actual v1 byte stream span (`self.stream_bytes`) so BOTH
                    // Packing Standard v1.1 (trailing `.pad/<n>-<len>` on multi-file torrents)
                    // and legacy v1.0 / `pipe-bt-v1` / single-file torrents (no trailing `.pad`)
                    // compute `v1_zero_padded` accurately for v1 peers.
                    let piece_end_stream = (global_idx as u64)
                        .saturating_add(1)
                        .saturating_mul(piece_len);
                    let trailing_pad_exists =
                        self.infohash_v1.is_some() && piece_end_stream <= self.stream_bytes;
                    let v1_zero_padded = trailing_pad_exists && (len as u64) < piece_len;
                    pieces.push(PieceInfo {
                        index: global_idx,
                        payload_length: len,
                        slices: vec![(file_idx, file_off, 0, len)],
                        sha256,
                        is_single_piece_file: single_piece,
                        sha1,
                        v1_zero_padded,
                    });
                }
            }
            pieces.sort_by_key(|p| p.index);
        } else {
            // Legacy unaligned v1 multi-file torrent
            let num_pieces = u32::try_from(self.stream_bytes.div_ceil(piece_len))
                .unwrap_or(MAX_TORRENT_PIECES)
                .min(MAX_TORRENT_PIECES);
            for global_idx in 0..num_pieces {
                let Some(p_start) = (global_idx as u64).checked_mul(piece_len) else {
                    break;
                };
                let p_end = p_start.saturating_add(piece_len).min(self.stream_bytes);
                if p_end <= p_start {
                    break;
                }
                let mut slices = Vec::new();
                for (file_idx, f) in self.files.iter().enumerate() {
                    let f_start = f.stream_offset;
                    let f_end = f_start.saturating_add(f.length);
                    let ov_start = p_start.max(f_start);
                    let ov_end = p_end.min(f_end);
                    if ov_start < ov_end {
                        slices.push((
                            file_idx,
                            ov_start - f_start,
                            (ov_start - p_start) as u32,
                            (ov_end - ov_start) as u32,
                        ));
                    }
                }
                pieces.push(PieceInfo {
                    index: global_idx,
                    payload_length: (p_end - p_start) as u32,
                    slices,
                    sha256: None,
                    is_single_piece_file: false,
                    sha1: self.v1_pieces.get(global_idx as usize).copied(),
                    v1_zero_padded: false,
                });
            }
        }
        pieces
    }

    pub fn magnet_uri(&self) -> String {
        let mut parts = Vec::new();
        if let Some(v2) = self.infohash_v2_hex() {
            parts.push(format!("xt=urn:btmh:1220{v2}"));
        }
        if let Some(v1) = self.infohash_v1_hex() {
            parts.push(format!("xt=urn:btih:{v1}"));
        }
        parts.push(format!(
            "dn={}",
            utf8_percent_encode(&self.name, NON_ALPHANUMERIC)
        ));
        for tr in &self.trackers {
            parts.push(format!("tr={}", utf8_percent_encode(tr, NON_ALPHANUMERIC)));
        }
        for ws in &self.webseeds {
            parts.push(format!("ws={}", utf8_percent_encode(ws, NON_ALPHANUMERIC)));
        }
        format!("magnet:?{}", parts.join("&"))
    }
}

/// Complete result of packing a directory or streaming a remote Hugging Face repository.
#[derive(Clone, Debug)]
pub struct PackedArchive {
    pub torrent_bytes: Vec<u8>,
    pub meta: TorrentMeta,
    pub manifest: ModelManifest,
    pub magnet_uri: String,
}

/// Input entry for assembling a canonical hybrid `.torrent` from already-hashed files.
#[derive(Clone, Debug)]
pub struct HashedFileEntry {
    pub path: String,
    pub hash: FileHashResult,
}

/// Assemble a canonical `pipe-bt-v1` Hybrid v1+v2 `.torrent` + `ModelManifest` from
/// pre-hashed files sorted in ascending UTF-8 path order.
pub fn assemble_canonical_archive(
    mut entries: Vec<HashedFileEntry>,
    piece_length: u64,
    options: &PackOptions,
) -> Result<PackedArchive> {
    if entries.is_empty() {
        return Err(BtError::InvalidTorrent(
            "cannot pack an archive with zero files".into(),
        ));
    }
    if entries.len() > MAX_MODEL_FILES {
        return Err(BtError::InvalidTorrent(format!(
            "archive exceeds maximum of {MAX_MODEL_FILES} files"
        )));
    }
    if piece_length < BLOCK_SIZE as u64
        || piece_length > MAX_PIECE_LENGTH
        || !piece_length.is_power_of_two()
    {
        return Err(BtError::InvalidTorrent(format!(
            "piece_length {piece_length} must be a power of two between {} and {}",
            BLOCK_SIZE, MAX_PIECE_LENGTH
        )));
    }
    entries.sort_by(|a, b| cmp_bep52_path(&a.path, &b.path));
    for w in entries.windows(2) {
        if w[0].path == w[1].path {
            return Err(BtError::InvalidPath(format!(
                "duplicate file path '{}'",
                w[0].path
            )));
        }
    }
    for e in &entries {
        if !valid_relative_path(&e.path) {
            return Err(BtError::InvalidPath(format!(
                "invalid relative file path '{}'",
                e.path
            )));
        }
    }

    let total_bytes: u64 = entries.iter().map(|e| e.hash.size_bytes).sum();
    // Compute deterministic revision fingerprint from (path, size, sha256) if caller did not supply one.
    let revision = match &options.revision {
        Some(r) if !r.trim().is_empty() => r.trim().to_owned(),
        _ => {
            let mut h = pipe_pq::Sha256Hasher::new();
            for e in &entries {
                h.update(e.path.as_bytes());
                h.update(b"\0");
                h.update(&e.hash.size_bytes.to_be_bytes());
                h.update(e.hash.sha256_hex.as_bytes());
                h.update(b"\n");
            }
            hex::encode(h.finalize())
        }
    };

    let torrent_name = match &options.override_torrent_name {
        Some(custom) => {
            if !valid_torrent_name(custom) {
                return Err(BtError::InvalidPath(format!(
                    "invalid override torrent name '{custom}'"
                )));
            }
            custom.clone()
        }
        None => canonical_torrent_name_for_profile(
            options.packing_profile,
            options.source,
            &options.namespace,
            &options.name,
            &revision,
        )?,
    };

    // Build BEP-52 `file tree` and `piece layers`, plus BEP-3/BEP-47 `files` and `pieces`.
    let mut file_tree: BTreeMap<Vec<u8>, BValue> = BTreeMap::new();
    let mut piece_layers_dict: BTreeMap<Vec<u8>, BValue> = BTreeMap::new();
    let mut v1_files_list: Vec<BValue> = Vec::new();
    let mut v1_pieces_concat: Vec<u8> = Vec::new();

    let total_files = entries.len();
    let non_empty_last = entries.iter().rposition(|e| e.hash.size_bytes > 0);
    for (idx, entry) in entries.iter().enumerate() {
        let components: Vec<&str> = entry.path.split('/').collect();
        insert_file_tree(
            &mut file_tree,
            &components,
            entry.hash.size_bytes,
            entry.hash.pieces_root,
        )?;

        if let Some(root) = entry.hash.pieces_root {
            if !entry.hash.piece_layer.is_empty() {
                let mut layer_bytes = Vec::with_capacity(entry.hash.piece_layer.len() * 32);
                for h in &entry.hash.piece_layer {
                    layer_bytes.extend_from_slice(h);
                }
                piece_layers_dict.insert(root.to_vec(), BValue::Bytes(layer_bytes));
            }
        }

        // BEP-3 v1 entry
        let mut fdict = BTreeMap::new();
        fdict.insert(
            b"length".to_vec(),
            BValue::Int(entry.hash.size_bytes as i64),
        );
        fdict.insert(
            b"path".to_vec(),
            BValue::List(components.iter().map(|c| BValue::str(*c)).collect()),
        );
        v1_files_list.push(BValue::Dict(fdict));

        // Append v1 SHA-1 pieces
        for p in &entry.hash.v1_piece_sha1 {
            v1_pieces_concat.extend_from_slice(p);
        }

        // BEP-47 virtual `.pad` entry:
        // - Packing Standard v1.1: indexed `.pad/<n>-<pad_len>` (1-based sorted real-file index)
        //   after every non-empty file including the last when `total_files > 1`; none for 1 file.
        // - Legacy v1.0 / `pipe-bt-v1`: bare `.pad/<pad_len>` only after non-final non-empty files.
        if options.packing_profile.should_pad_file(
            total_files,
            idx,
            entry.hash.size_bytes,
            non_empty_last,
        ) {
            let rem = entry.hash.size_bytes % piece_length;
            if rem != 0 {
                let pad_len = piece_length - rem;
                let pad_name = match options.packing_profile {
                    PackingProfile::StandardV1_1 => format!("{}-{pad_len}", idx + 1),
                    PackingProfile::PipeBtV1 | PackingProfile::OpenFaceV1_0 => pad_len.to_string(),
                };
                let mut pad_dict = BTreeMap::new();
                pad_dict.insert(b"attr".to_vec(), BValue::str("p"));
                pad_dict.insert(b"length".to_vec(), BValue::Int(pad_len as i64));
                pad_dict.insert(
                    b"path".to_vec(),
                    BValue::List(vec![BValue::str(".pad"), BValue::str(pad_name)]),
                );
                v1_files_list.push(BValue::Dict(pad_dict));
            }
        }
    }

    let mut info = BTreeMap::new();
    info.insert(b"file tree".to_vec(), BValue::Dict(file_tree));
    info.insert(b"files".to_vec(), BValue::List(v1_files_list));
    info.insert(b"meta version".to_vec(), BValue::Int(2));
    info.insert(b"name".to_vec(), BValue::str(&torrent_name));
    info.insert(b"piece length".to_vec(), BValue::Int(piece_length as i64));
    info.insert(b"pieces".to_vec(), BValue::Bytes(v1_pieces_concat));
    if options.private {
        info.insert(b"private".to_vec(), BValue::Int(1));
    }

    let mut root = BTreeMap::new();
    if let Some(first_tr) = options.trackers.first() {
        root.insert(b"announce".to_vec(), BValue::str(first_tr));
    }
    if !options.trackers.is_empty() {
        let tiers = options
            .trackers
            .iter()
            .map(|tr| BValue::List(vec![BValue::str(tr)]))
            .collect();
        root.insert(b"announce-list".to_vec(), BValue::List(tiers));
    }
    root.insert(
        b"created by".to_vec(),
        BValue::str(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION"))),
    );
    root.insert(b"info".to_vec(), BValue::Dict(info));
    root.insert(b"piece layers".to_vec(), BValue::Dict(piece_layers_dict));
    if !options.webseeds.is_empty() {
        root.insert(
            b"url-list".to_vec(),
            BValue::List(options.webseeds.iter().map(BValue::str).collect()),
        );
    }

    let torrent_bytes = bencode::encode(&BValue::Dict(root));
    let meta = parse_torrent(&torrent_bytes)?;
    let infohash_v2 = meta
        .infohash_v2_hex()
        .ok_or_else(|| BtError::InvalidTorrent("missing infohash_v2".into()))?;
    let infohash_v1 = meta
        .infohash_v1_hex()
        .ok_or_else(|| BtError::InvalidTorrent("missing infohash_v1".into()))?;

    let safety = SafetyAudit::inspect(entries.iter().map(|e| e.path.as_str()));
    let formats = detect_model_formats(&entries);
    let manifest_files = entries
        .iter()
        .map(|e| ManifestFile {
            path: e.path.clone(),
            size_bytes: e.hash.size_bytes,
            sha256: e.hash.sha256_hex.clone(),
            pieces_root: e.hash.pieces_root.map(hex::encode),
        })
        .collect();

    let manifest = ModelManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        canonical_spec: options.packing_profile.canonical_spec().into(),
        source: options.source.as_str().into(),
        namespace: options.namespace.clone(),
        name: options.name.clone(),
        tag: options.tag.clone(),
        revision,
        torrent_name,
        infohash_v2,
        infohash_v1,
        piece_length,
        total_bytes,
        formats,
        safety,
        files: manifest_files,
        webseeds: options.webseeds.clone(),
        trackers: options.trackers.clone(),
        witnesses: Vec::new(),
    };
    let magnet_uri = meta.magnet_uri();

    Ok(PackedArchive {
        torrent_bytes,
        meta,
        manifest,
        magnet_uri,
    })
}

fn insert_file_tree(
    tree: &mut BTreeMap<Vec<u8>, BValue>,
    components: &[&str],
    size: u64,
    pieces_root: Option<[u8; 32]>,
) -> Result<()> {
    let Some((&first, rest)) = components.split_first() else {
        return Err(BtError::InvalidPath("empty file path components".into()));
    };
    if rest.is_empty() {
        let mut leaf = BTreeMap::new();
        leaf.insert(b"length".to_vec(), BValue::Int(size as i64));
        if let Some(root) = pieces_root {
            leaf.insert(b"pieces root".to_vec(), BValue::Bytes(root.to_vec()));
        }
        let mut wrapper = BTreeMap::new();
        wrapper.insert(Vec::new(), BValue::Dict(leaf));
        tree.insert(first.as_bytes().to_vec(), BValue::Dict(wrapper));
        Ok(())
    } else {
        let entry = tree
            .entry(first.as_bytes().to_vec())
            .or_insert_with(|| BValue::Dict(BTreeMap::new()));
        let BValue::Dict(sub) = entry else {
            return Err(BtError::InvalidPath(format!(
                "path conflict at component '{first}'"
            )));
        };
        insert_file_tree(sub, rest, size, pieces_root)
    }
}

fn detect_model_formats(entries: &[HashedFileEntry]) -> Vec<String> {
    let mut formats = Vec::new();
    let has_ext = |ext: &str| {
        entries
            .iter()
            .any(|e| e.hash.size_bytes > 0 && e.path.to_ascii_lowercase().ends_with(ext))
    };
    if has_ext(".npz") || has_ext(".npy") {
        formats.push("mlx".into());
    }
    if has_ext(".gguf") {
        formats.push("gguf".into());
    }
    if has_ext(".safetensors") {
        formats.push("safetensors".into());
    }
    if has_ext(".bin") || has_ext(".pt") || has_ext(".pth") {
        formats.push("pytorch".into());
    }
    formats
}

fn open_regular_file_checked(path: &Path, dereference_symlinks: bool) -> Result<fs::File> {
    if dereference_symlinks {
        let f = fs::File::open(path)?;
        if !f.metadata()?.is_file() {
            return Err(BtError::InvalidPath(format!(
                "refusing non-regular file '{}'",
                path.display()
            )));
        }
        return Ok(f);
    }
    let lmd = fs::symlink_metadata(path)?;
    if lmd.file_type().is_symlink() || !lmd.is_file() {
        return Err(BtError::InvalidPath(format!(
            "refusing symlink or non-regular file '{}'",
            path.display()
        )));
    }
    let f = crate::storage::open_read_nofollow(path)?;
    let fmd = f.metadata()?;
    if !fmd.is_file() {
        return Err(BtError::InvalidPath(format!(
            "refusing non-regular file '{}'",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmd.dev() != fmd.dev() || lmd.ino() != fmd.ino() {
            return Err(BtError::InvalidPath(format!(
                "file '{}' changed concurrently while opening",
                path.display()
            )));
        }
    }
    Ok(f)
}

/// Deterministically pack a local model directory or single `.gguf` file into a canonical
/// Hybrid BitTorrent v1+v2 `.torrent` and `ModelManifest` using `options.packing_profile`
/// (defaults to Packing Standard v1.1).
pub fn pack_path(path: &Path, options: &PackOptions) -> Result<PackedArchive> {
    let collected = collect_local_files(path, options.dereference_symlinks)?;
    let total_bytes: u64 = collected.iter().map(|(_, _, sz)| *sz).sum();
    let piece_length = options
        .override_piece_length
        .unwrap_or_else(|| options.packing_profile.piece_length(total_bytes));

    let non_empty_last = collected.iter().rposition(|(_, _, sz)| *sz > 0);
    let total_files = collected.len();
    let profile = options.packing_profile;
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(total_files.max(1));

    let entries = if workers <= 1 {
        let mut out = Vec::with_capacity(total_files);
        for (idx, (rel_path, local_path, expected_size)) in collected.into_iter().enumerate() {
            let pad_final =
                profile.should_pad_file(total_files, idx, expected_size, non_empty_last);
            let file = open_regular_file_checked(&local_path, options.dereference_symlinks)?;
            let hash = stream_hash_reader(file, piece_length, pad_final)?;
            if hash.size_bytes != expected_size {
                return Err(BtError::Integrity(format!(
                    "file '{rel_path}' changed size while packing (expected {expected_size}, hashed {})",
                    hash.size_bytes
                )));
            }
            out.push(HashedFileEntry {
                path: rel_path,
                hash,
            });
        }
        out
    } else {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        let next_idx = AtomicUsize::new(0);
        let slots: Vec<Mutex<Option<Result<HashedFileEntry>>>> =
            (0..total_files).map(|_| Mutex::new(None)).collect();
        let deref = options.dereference_symlinks;
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= total_files {
                        break;
                    }
                    let (ref rel_path, ref local_path, expected_size) = collected[idx];
                    let pad_final =
                        profile.should_pad_file(total_files, idx, expected_size, non_empty_last);
                    let res = open_regular_file_checked(local_path, deref)
                        .and_then(|file| stream_hash_reader(file, piece_length, pad_final))
                        .and_then(|hash| {
                            if hash.size_bytes != expected_size {
                                return Err(BtError::Integrity(format!(
                                    "file '{rel_path}' changed size while packing (expected {expected_size}, hashed {})",
                                    hash.size_bytes
                                )));
                            }
                            Ok(HashedFileEntry {
                                path: rel_path.clone(),
                                hash,
                            })
                        });
                    *slots[idx].lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                });
            }
        });
        let mut out = Vec::with_capacity(total_files);
        for slot in slots {
            let res = slot
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .ok_or_else(|| BtError::Other("parallel pack worker dropped file entry".into()))?;
            out.push(res?);
        }
        out
    };
    assemble_canonical_archive(entries, piece_length, options)
}

fn collect_local_files(
    path: &Path,
    dereference_symlinks: bool,
) -> Result<Vec<(String, PathBuf, u64)>> {
    let top_lmd = fs::symlink_metadata(path)?;
    if !dereference_symlinks && top_lmd.file_type().is_symlink() {
        return Err(BtError::InvalidPath(format!(
            "refusing symlinked path '{}' (enable dereference_symlinks to follow)",
            path.display()
        )));
    }
    let top_md = if dereference_symlinks {
        fs::metadata(path)?
    } else {
        top_lmd
    };
    if top_md.is_file() {
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| BtError::InvalidPath("file name must be valid UTF-8".into()))?;
        if !valid_relative_path(file_name) {
            return Err(BtError::InvalidPath(format!(
                "invalid file name '{file_name}'"
            )));
        }
        return Ok(vec![(
            file_name.to_owned(),
            path.to_path_buf(),
            top_md.len(),
        )]);
    }
    if !top_md.is_dir() {
        return Err(BtError::InvalidPath(format!(
            "'{}' is neither a regular file nor a directory",
            path.display()
        )));
    }
    let root = fs::canonicalize(path)?;
    let mut files = Vec::new();
    for entry in WalkDir::new(&root).follow_links(dereference_symlinks) {
        let entry = entry.map_err(|e| BtError::Io(std::io::Error::other(e.to_string())))?;
        if entry.path() == root {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(&root)
            .map_err(|e| BtError::InvalidPath(e.to_string()))?;

        let mut parts = Vec::new();
        let mut skip = false;
        for comp in rel.components() {
            let Component::Normal(os) = comp else {
                return Err(BtError::InvalidPath(format!(
                    "refusing special path component in '{}'",
                    rel.display()
                )));
            };
            let s = os
                .to_str()
                .ok_or_else(|| BtError::InvalidPath("non-UTF8 path".into()))?;
            if is_excluded_path_component(s) {
                skip = true;
                break;
            }
            parts.push(s);
        }
        if skip {
            continue;
        }
        if !dereference_symlinks && entry.file_type().is_symlink() {
            return Err(BtError::InvalidPath(format!(
                "refusing symlink '{}'",
                rel.display()
            )));
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let rel_str = parts.join("/");
        if is_excluded_packing_path(&rel_str) {
            continue;
        }
        if !valid_relative_path(&rel_str) {
            return Err(BtError::InvalidPath(format!(
                "invalid model file path '{rel_str}'"
            )));
        }
        let size = fs::metadata(entry.path())?.len();
        files.push((rel_str, entry.path().to_path_buf(), size));
    }
    files.sort_by(|a, b| cmp_bep52_path(&a.0, &b.0));
    if files.is_empty() {
        return Err(BtError::InvalidTorrent(
            "directory contains no packable model files".into(),
        ));
    }
    if files.len() > MAX_MODEL_FILES {
        return Err(BtError::InvalidTorrent(format!(
            "directory exceeds {MAX_MODEL_FILES} files"
        )));
    }
    Ok(files)
}

/// Parse a `.torrent` byte slice (Hybrid v1+v2, v2-only, or v1-only).
pub fn parse_torrent(bytes: &[u8]) -> Result<TorrentMeta> {
    parse_torrent_with_options(bytes, false)
}

/// Parse a `.torrent` byte slice, optionally allowing missing BEP-52 `piece layers`
/// (used ONLY when bootstrapping BEP-9 magnet metadata before fetching piece layers from peers).
pub fn parse_torrent_with_options(
    bytes: &[u8],
    allow_missing_piece_layers: bool,
) -> Result<TorrentMeta> {
    let (root, info_span) = bencode::decode_with_info_span(bytes)?;
    let span = info_span
        .ok_or_else(|| BtError::InvalidTorrent("torrent missing top-level 'info' dict".into()))?;
    let raw_info = bytes[span].to_vec();
    let info = root
        .dict_get(b"info")
        .ok_or_else(|| BtError::InvalidTorrent("missing 'info' dictionary".into()))?;

    let meta_version = info.dict_get(b"meta version").and_then(BValue::as_int);
    let has_v2 = meta_version == Some(2) && info.dict_get(b"file tree").is_some();
    let has_v1 = info.dict_get(b"pieces").is_some();
    if !has_v2 && !has_v1 {
        return Err(BtError::InvalidTorrent(
            "torrent contains neither BEP-52 file tree nor v1 pieces".into(),
        ));
    }

    let infohash_v2 = has_v2.then(|| pipe_pq::sha256(&raw_info));
    let infohash_v1 = has_v1.then(|| {
        let d = Sha1::digest(&raw_info);
        let mut out = [0u8; 20];
        out.copy_from_slice(&d);
        out
    });

    let name = info
        .dict_get(b"name")
        .and_then(BValue::as_str)
        .filter(|s| valid_torrent_name(s))
        .ok_or_else(|| BtError::InvalidTorrent("missing or unsafe info.name".into()))?
        .to_owned();

    let piece_length = info
        .dict_get(b"piece length")
        .and_then(BValue::as_int)
        .filter(|&n| {
            n >= BLOCK_SIZE as i64 && n <= MAX_PIECE_LENGTH as i64 && (n as u64).is_power_of_two()
        })
        .ok_or_else(|| BtError::InvalidTorrent("invalid info.piece length".into()))?
        as u64;

    let is_private = info
        .dict_get(b"private")
        .and_then(BValue::as_int)
        .is_some_and(|n| n == 1);

    // Parse v1 pieces
    let mut v1_pieces = Vec::new();
    if let Some(pieces_raw) = info.dict_get(b"pieces").and_then(BValue::as_bytes) {
        if pieces_raw.len() % 20 != 0 {
            return Err(BtError::InvalidTorrent(
                "info.pieces length is not a multiple of 20".into(),
            ));
        }
        let count = pieces_raw.len() / 20;
        if count > MAX_TORRENT_PIECES as usize {
            return Err(BtError::InvalidTorrent(format!(
                "info.pieces exceeds maximum {MAX_TORRENT_PIECES} pieces"
            )));
        }
        v1_pieces.reserve_exact(count);
        for chunk in pieces_raw.as_chunks::<20>().0 {
            v1_pieces.push(*chunk);
        }
    } else if has_v1 {
        return Err(BtError::InvalidTorrent(
            "info.pieces must be a byte string".into(),
        ));
    }

    // Parse BEP-52 piece layers: full `.torrent` files (`allow_missing_piece_layers == false`)
    // MUST include verified `piece layers` for every multi-piece v2/hybrid file so mirrors
    // cannot strip the top-level dict to force a SHA-1 verification downgrade.
    let root_has_piece_layers = !allow_missing_piece_layers;
    let mut piece_layers = BTreeMap::new();
    if let Some(layers_val) = root.dict_get(b"piece layers") {
        let layers_dict = layers_val
            .as_dict()
            .ok_or_else(|| BtError::InvalidTorrent("piece layers must be a dict".into()))?;
        if layers_dict.len() > MAX_TORRENT_FILES {
            return Err(BtError::InvalidTorrent(format!(
                "piece layers exceeds maximum {MAX_TORRENT_FILES} entries"
            )));
        }
        for (k, v) in layers_dict {
            if k.len() != 32 {
                return Err(BtError::InvalidTorrent(
                    "piece layers key must be 32 bytes".into(),
                ));
            }
            let raw_layer = v
                .as_bytes()
                .ok_or_else(|| BtError::InvalidTorrent("piece layer value must be bytes".into()))?;
            if raw_layer.is_empty() || raw_layer.len() % 32 != 0 {
                return Err(BtError::InvalidTorrent(
                    "piece layer length must be a non-zero multiple of 32".into(),
                ));
            }
            let layer_count = raw_layer.len() / 32;
            if layer_count > MAX_TORRENT_PIECES as usize {
                return Err(BtError::InvalidTorrent(format!(
                    "piece layer exceeds maximum {MAX_TORRENT_PIECES} pieces"
                )));
            }
            let mut root_hash = [0u8; 32];
            root_hash.copy_from_slice(k);
            let mut hashes = Vec::with_capacity(layer_count);
            for c in raw_layer.as_chunks::<32>().0 {
                hashes.push(*c);
            }
            if !verify_piece_layer(&root_hash, &hashes, piece_length) {
                return Err(BtError::Integrity(format!(
                    "piece layer does not match pieces root {}",
                    hex::encode(root_hash)
                )));
            }
            piece_layers.insert(root_hash, hashes);
        }
    }

    // Parse file list (preferring BEP-52 `file tree` when present)
    let (files, total_bytes, mut stream_bytes) = if has_v2 {
        let tree = info
            .dict_get(b"file tree")
            .and_then(BValue::as_dict)
            .ok_or_else(|| BtError::InvalidTorrent("info.file tree must be a dict".into()))?;
        let mut raw_files = Vec::new();
        walk_file_tree(tree, &mut Vec::new(), &mut raw_files)?;
        let mut files = Vec::with_capacity(raw_files.len());
        let mut seen_files = HashSet::with_capacity(raw_files.len());
        let mut seen_dirs = HashSet::new();
        let mut piece_cursor: u32 = 0;
        let mut total = 0u64;
        for (rel_path, length, pieces_root) in raw_files {
            if !valid_relative_path(&rel_path) {
                return Err(BtError::InvalidPath(format!(
                    "unsafe path in torrent file tree: '{rel_path}'"
                )));
            }
            register_unique_path_no_collision(&rel_path, &mut seen_files, &mut seen_dirs)?;
            if length > 0 && pieces_root.is_none() {
                return Err(BtError::InvalidTorrent(format!(
                    "missing pieces root for non-empty file '{rel_path}'"
                )));
            }
            let pcount_u64 = if length == 0 {
                0
            } else {
                length.div_ceil(piece_length)
            };
            let pcount = u32::try_from(pcount_u64)
                .ok()
                .filter(|&n| n <= MAX_TORRENT_PIECES)
                .ok_or_else(|| {
                    BtError::InvalidTorrent(format!(
                        "file '{rel_path}' exceeds maximum {MAX_TORRENT_PIECES} pieces"
                    ))
                })?;
            let next_cursor = piece_cursor
                .checked_add(pcount)
                .filter(|&n| n <= MAX_TORRENT_PIECES)
                .ok_or_else(|| {
                    BtError::InvalidTorrent(format!(
                        "torrent exceeds maximum {MAX_TORRENT_PIECES} total pieces"
                    ))
                })?;
            if length > piece_length {
                let root = pieces_root.ok_or_else(|| {
                    BtError::InvalidTorrent(format!("missing pieces root for '{rel_path}'"))
                })?;
                if let Some(layer) = piece_layers.get(&root) {
                    if layer.len() != pcount as usize {
                        return Err(BtError::InvalidTorrent(format!(
                            "piece layer length mismatch for '{rel_path}': expected {pcount}, got {}",
                            layer.len()
                        )));
                    }
                } else if root_has_piece_layers {
                    // For full `.torrent` files, `piece layers` is mandatory; for magnet-sourced
                    // hybrid metadata (`has_v1` with no `piece layers` key), allow fetching piece
                    // layers via BEP-52 HashRequest or falling back to v1 pieces.
                    return Err(BtError::InvalidTorrent(format!(
                        "missing piece layer for multi-piece file '{rel_path}'"
                    )));
                }
            }
            let stream_offset = (piece_cursor as u64)
                .checked_mul(piece_length)
                .ok_or_else(|| BtError::InvalidTorrent("torrent stream offset overflow".into()))?;
            total = total
                .checked_add(length)
                .ok_or_else(|| BtError::InvalidTorrent("torrent total size overflow".into()))?;
            files.push(TorrentFile {
                path: rel_path,
                length,
                stream_offset,
                first_piece: piece_cursor,
                piece_count: pcount,
                pieces_root,
            });
            piece_cursor = next_cursor;
        }
        let stream_bytes = (piece_cursor as u64)
            .checked_mul(piece_length)
            .ok_or_else(|| BtError::InvalidTorrent("torrent stream size overflow".into()))?;
        (files, total, stream_bytes)
    } else {
        parse_v1_files(info, &name, piece_length)?
    };

    if has_v2 && has_v1 {
        let (v1_files, v1_total_bytes, v1_stream_bytes) =
            parse_v1_files(info, &name, piece_length)?;
        if v1_files.len() != files.len() || v1_total_bytes != total_bytes {
            return Err(BtError::InvalidTorrent(
                "hybrid torrent v1 files/length do not match BEP-52 file tree".into(),
            ));
        }
        for (v1_f, v2_f) in v1_files.iter().zip(files.iter()) {
            if v1_f.path != v2_f.path || v1_f.length != v2_f.length {
                return Err(BtError::InvalidTorrent(format!(
                    "hybrid torrent v1/v2 file mismatch: v1='{}' ({}) vs v2='{}' ({})",
                    v1_f.path, v1_f.length, v2_f.path, v2_f.length
                )));
            }
            if v2_f.length > 0
                && (v1_f.stream_offset != v2_f.stream_offset
                    || v1_f.first_piece != v2_f.first_piece
                    || v1_f.piece_count != v2_f.piece_count)
            {
                return Err(BtError::InvalidTorrent(format!(
                    "hybrid torrent v1/v2 piece alignment mismatch for '{}'",
                    v2_f.path
                )));
            }
        }
        let v1_pieces_expected = if v1_stream_bytes == 0 {
            0u64
        } else {
            v1_stream_bytes.div_ceil(piece_length)
        };
        let v2_pieces_expected = if stream_bytes == 0 {
            0u64
        } else {
            stream_bytes.div_ceil(piece_length)
        };
        if v1_pieces_expected != v2_pieces_expected {
            return Err(BtError::InvalidTorrent(format!(
                "hybrid torrent v1 stream pieces ({v1_pieces_expected}) != v2 pieces ({v2_pieces_expected})"
            )));
        }
        // Preserve the true v1 stream length (including any trailing `.pad` on the last file in
        // Packing Standard v1.1 multi-file torrents, and excluding it in v1.0 / single-file).
        stream_bytes = v1_stream_bytes;
    }

    if has_v1 {
        let expected_v1_pieces = if stream_bytes == 0 {
            0usize
        } else {
            usize::try_from(stream_bytes.div_ceil(piece_length))
                .map_err(|_| BtError::InvalidTorrent("torrent piece count overflow".into()))?
        };
        if expected_v1_pieces > MAX_TORRENT_PIECES as usize {
            return Err(BtError::InvalidTorrent(format!(
                "torrent exceeds maximum {MAX_TORRENT_PIECES} total pieces"
            )));
        }
        if v1_pieces.len() != expected_v1_pieces {
            return Err(BtError::InvalidTorrent(format!(
                "info.pieces count mismatch: expected {expected_v1_pieces}, got {}",
                v1_pieces.len()
            )));
        }
    }

    // Trackers (bounded to prevent announce fanout amplification from malicious torrents)
    let mut trackers = Vec::new();
    if let Some(a) = root.dict_get(b"announce").and_then(BValue::as_str) {
        if !a.is_empty() {
            trackers.push(a.to_owned());
        }
    }
    if let Some(list) = root.dict_get(b"announce-list").and_then(BValue::as_list) {
        'tr: for tier in list {
            if let Some(entries) = tier.as_list() {
                for entry in entries {
                    if trackers.len() >= MAX_TORRENT_TRACKERS {
                        break 'tr;
                    }
                    if let Some(url) = entry.as_str() {
                        if !url.is_empty() && !trackers.iter().any(|t| t == url) {
                            trackers.push(url.to_owned());
                        }
                    }
                }
            }
        }
    }

    // BEP-19 WebSeeds (`url-list` can be a single byte string or a list of byte strings; bounded)
    let mut webseeds = Vec::new();
    if let Some(ul) = root.dict_get(b"url-list") {
        if let Some(s) = ul.as_str() {
            if !s.is_empty() {
                webseeds.push(s.to_owned());
            }
        } else if let Some(items) = ul.as_list() {
            for item in items {
                if webseeds.len() >= MAX_TORRENT_WEBSEEDS {
                    break;
                }
                if let Some(s) = item.as_str() {
                    if !s.is_empty() && !webseeds.iter().any(|w| w == s) {
                        webseeds.push(s.to_owned());
                    }
                }
            }
        }
    }

    Ok(TorrentMeta {
        name,
        infohash_v2,
        infohash_v1,
        piece_length,
        total_bytes,
        stream_bytes,
        files,
        piece_layers,
        v1_pieces,
        trackers,
        webseeds,
        raw_info,
        is_private,
        is_hybrid: has_v1 && has_v2,
    })
}

fn walk_file_tree(
    node: &BTreeMap<Vec<u8>, BValue>,
    prefix: &mut Vec<String>,
    out: &mut Vec<(String, u64, Option<[u8; 32]>)>,
) -> Result<()> {
    if out.len() >= MAX_TORRENT_FILES {
        return Err(BtError::InvalidTorrent(format!(
            "torrent exceeds maximum {MAX_TORRENT_FILES} files"
        )));
    }
    for (k, v) in node {
        let name = std::str::from_utf8(k)
            .map_err(|_| BtError::InvalidPath("non-UTF8 name in file tree".into()))?;
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(BtError::InvalidPath(format!(
                "unsafe path segment '{name}' in file tree"
            )));
        }
        // Bound the joined path BEFORE materialising it: segment names are attacker-sized (up
        // to the whole 16 MiB torrent body), and every leaf below a directory copies the full
        // prefix, so one huge directory name with thousands of empty leaves would otherwise
        // allocate tens of GiB before any later path-length or infohash check runs.
        let joined_len = prefix
            .iter()
            .map(|seg| seg.len().saturating_add(1))
            .fold(name.len(), usize::saturating_add);
        if joined_len > MAX_RELATIVE_PATH_LEN {
            return Err(BtError::InvalidPath(format!(
                "file tree path exceeds {MAX_RELATIVE_PATH_LEN} bytes"
            )));
        }
        let BValue::Dict(child) = v else {
            return Err(BtError::InvalidTorrent(
                "file tree entry must be a dict".into(),
            ));
        };
        if let Some(meta) = child.get(&Vec::new()) {
            if out.len() >= MAX_TORRENT_FILES {
                return Err(BtError::InvalidTorrent(format!(
                    "torrent exceeds maximum {MAX_TORRENT_FILES} files"
                )));
            }
            if child.len() > 1 {
                return Err(BtError::InvalidTorrent(
                    "file tree leaf cannot also contain nested directory entries".into(),
                ));
            }
            let length = meta
                .dict_get(b"length")
                .and_then(BValue::as_int)
                .filter(|&n| n >= 0)
                .ok_or_else(|| BtError::InvalidTorrent("file tree leaf missing length".into()))?
                as u64;
            let pieces_root = match meta.dict_get(b"pieces root").and_then(BValue::as_bytes) {
                Some(b) if b.len() == 32 => {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(b);
                    Some(h)
                }
                Some(_) => {
                    return Err(BtError::InvalidTorrent(
                        "file tree pieces root must be 32 bytes".into(),
                    ))
                }
                None => None,
            };
            prefix.push(name.to_owned());
            out.push((prefix.join("/"), length, pieces_root));
            prefix.pop();
        } else {
            prefix.push(name.to_owned());
            walk_file_tree(child, prefix, out)?;
            prefix.pop();
        }
    }
    Ok(())
}

/// Rewrite a `.torrent` file's top-level `announce`, `announce-list`, and `url-list` fields to
/// merge `extra_trackers` and `extra_webseeds` while emitting the raw bencoded `info` dictionary
/// **bit-for-bit verbatim**. This guarantees identical `infohash_v1` and `infohash_v2` so Pipe
/// nodes join the exact same DHT/BitTorrent swarm as upstream OpenFace or external `.torrent`s.
pub fn augment_torrent_preserving_info(
    raw_torrent: &[u8],
    extra_trackers: &[String],
    extra_webseeds: &[String],
) -> Result<Vec<u8>> {
    let (root, info_span) = bencode::decode_with_info_span(raw_torrent)?;
    let span = info_span
        .ok_or_else(|| BtError::InvalidTorrent("torrent missing top-level 'info' dict".into()))?;
    let BValue::Dict(mut map) = root else {
        return Err(BtError::InvalidTorrent(
            "torrent root must be a bencoded dictionary".into(),
        ));
    };

    let mut trackers: Vec<String> = Vec::new();
    let mut push_tracker = |tr: &str| {
        let t = tr.trim();
        if !t.is_empty()
            && trackers.len() < MAX_TORRENT_TRACKERS
            && !trackers.iter().any(|x| x == t)
        {
            trackers.push(t.to_owned());
        }
    };
    if let Some(a) = map.get(b"announce".as_slice()).and_then(BValue::as_str) {
        push_tracker(a);
    }
    if let Some(BValue::List(tiers)) = map.get(b"announce-list".as_slice()) {
        for tier in tiers {
            if let BValue::List(urls) = tier {
                for u in urls {
                    if let Some(s) = u.as_str() {
                        push_tracker(s);
                    }
                }
            }
        }
    }
    for tr in extra_trackers {
        push_tracker(tr);
    }
    if let Some(first) = trackers.first() {
        map.insert(b"announce".to_vec(), BValue::str(first));
        map.insert(
            b"announce-list".to_vec(),
            BValue::List(
                trackers
                    .iter()
                    .map(|t| BValue::List(vec![BValue::str(t)]))
                    .collect(),
            ),
        );
    }

    let mut webseeds: Vec<String> = Vec::new();
    let mut push_webseed = |ws: &str| {
        let w = ws.trim();
        if !w.is_empty()
            && webseeds.len() < MAX_TORRENT_WEBSEEDS
            && !webseeds.iter().any(|x| x == w)
        {
            webseeds.push(w.to_owned());
        }
    };
    match map.get(b"url-list".as_slice()) {
        Some(BValue::Bytes(raw)) => {
            if let Ok(s) = std::str::from_utf8(raw) {
                push_webseed(s);
            }
        }
        Some(BValue::List(items)) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    push_webseed(s);
                }
            }
        }
        _ => {}
    }
    for ws in extra_webseeds {
        push_webseed(ws);
    }
    if !webseeds.is_empty() {
        map.insert(
            b"url-list".to_vec(),
            BValue::List(webseeds.iter().map(BValue::str).collect()),
        );
    }

    let mut out = Vec::with_capacity(raw_torrent.len() + 512);
    out.push(b'd');
    for (k, v) in &map {
        out.extend_from_slice(&bencode::encode(&BValue::Bytes(k.clone())));
        if k.as_slice() == b"info" {
            out.extend_from_slice(&raw_torrent[span.clone()]);
        } else {
            out.extend_from_slice(&bencode::encode(v));
        }
    }
    out.push(b'e');
    Ok(out)
}

fn parse_v1_files(
    info: &BValue,
    name: &str,
    piece_length: u64,
) -> Result<(Vec<TorrentFile>, u64, u64)> {
    if let Some(length) = info.dict_get(b"length").and_then(BValue::as_int) {
        if length < 0 {
            return Err(BtError::InvalidTorrent("negative file length".into()));
        }
        let length = length as u64;
        if !valid_relative_path(name) {
            return Err(BtError::InvalidPath(format!("unsafe file name '{name}'")));
        }
        let pcount_u64 = if length == 0 {
            0
        } else {
            length.div_ceil(piece_length)
        };
        let pcount = u32::try_from(pcount_u64)
            .ok()
            .filter(|&n| n <= MAX_TORRENT_PIECES)
            .ok_or_else(|| {
                BtError::InvalidTorrent(format!(
                    "v1 torrent exceeds maximum {MAX_TORRENT_PIECES} pieces"
                ))
            })?;
        return Ok((
            vec![TorrentFile {
                path: name.to_owned(),
                length,
                stream_offset: 0,
                first_piece: 0,
                piece_count: pcount,
                pieces_root: None,
            }],
            length,
            length,
        ));
    }

    let list = info
        .dict_get(b"files")
        .and_then(BValue::as_list)
        .ok_or_else(|| BtError::InvalidTorrent("v1 torrent missing length or files".into()))?;
    if list.len() > MAX_TORRENT_FILES * 2 {
        return Err(BtError::InvalidTorrent(format!(
            "v1 file list exceeds maximum {} entries",
            MAX_TORRENT_FILES * 2
        )));
    }
    let mut files = Vec::new();
    let mut seen_files = HashSet::new();
    let mut seen_dirs = HashSet::new();
    let mut stream_offset = 0u64;
    let mut total = 0u64;
    let mut prev_was_real_file = false;
    for entry in list {
        let length = entry
            .dict_get(b"length")
            .and_then(BValue::as_int)
            .filter(|&n| n >= 0)
            .ok_or_else(|| BtError::InvalidTorrent("v1 file missing length".into()))?
            as u64;
        let is_pad = entry
            .dict_get(b"attr")
            .and_then(BValue::as_str)
            .is_some_and(|a| a.contains('p'));
        if is_pad {
            if !prev_was_real_file || length == 0 || length >= piece_length {
                return Err(BtError::InvalidTorrent(format!(
                    "invalid BEP-47 pad length {length} (must follow a real file and be 1..piece_length={piece_length})"
                )));
            }
            let next_offset = stream_offset
                .checked_add(length)
                .ok_or_else(|| BtError::InvalidTorrent("v1 stream offset overflow".into()))?;
            stream_offset = next_offset;
            prev_was_real_file = false;
            if stream_offset > 0 && stream_offset.div_ceil(piece_length) > MAX_TORRENT_PIECES as u64
            {
                return Err(BtError::InvalidTorrent(format!(
                    "v1 torrent exceeds maximum {MAX_TORRENT_PIECES} pieces"
                )));
            }
            continue;
        }
        prev_was_real_file = true;
        if files.len() >= MAX_TORRENT_FILES {
            return Err(BtError::InvalidTorrent(format!(
                "v1 torrent exceeds maximum {MAX_TORRENT_FILES} files"
            )));
        }
        let path_list = entry
            .dict_get(b"path")
            .and_then(BValue::as_list)
            .ok_or_else(|| BtError::InvalidTorrent("v1 file missing path".into()))?;
        let mut parts = Vec::with_capacity(path_list.len());
        for p in path_list {
            let s = p
                .as_str()
                .ok_or_else(|| BtError::InvalidPath("non-UTF8 path segment".into()))?;
            if s.is_empty() || s.contains('/') || s.contains('\\') || s.contains('\0') {
                return Err(BtError::InvalidPath(format!(
                    "unsafe v1 path segment '{s}'"
                )));
            }
            parts.push(s);
        }
        let rel = parts.join("/");
        if !valid_relative_path(&rel) {
            return Err(BtError::InvalidPath(format!("unsafe v1 path '{rel}'")));
        }
        register_unique_path_no_collision(&rel, &mut seen_files, &mut seen_dirs)?;
        let next_stream_offset = stream_offset
            .checked_add(length)
            .ok_or_else(|| BtError::InvalidTorrent("v1 stream offset overflow".into()))?;
        if next_stream_offset > 0
            && next_stream_offset.div_ceil(piece_length) > MAX_TORRENT_PIECES as u64
        {
            return Err(BtError::InvalidTorrent(format!(
                "v1 torrent exceeds maximum {MAX_TORRENT_PIECES} pieces"
            )));
        }
        let first_piece = u32::try_from(stream_offset / piece_length)
            .map_err(|_| BtError::InvalidTorrent("v1 piece index overflow".into()))?;
        let pcount = if length == 0 {
            0
        } else {
            let end_offset = next_stream_offset - 1;
            let end_piece = u32::try_from(end_offset / piece_length)
                .map_err(|_| BtError::InvalidTorrent("v1 end piece overflow".into()))?;
            end_piece
                .checked_sub(first_piece)
                .and_then(|d| d.checked_add(1))
                .ok_or_else(|| BtError::InvalidTorrent("v1 piece count overflow".into()))?
        };
        total = total
            .checked_add(length)
            .ok_or_else(|| BtError::InvalidTorrent("v1 total size overflow".into()))?;
        files.push(TorrentFile {
            path: rel,
            length,
            stream_offset,
            first_piece,
            piece_count: pcount,
            pieces_root: None,
        });
        stream_offset = next_stream_offset;
    }
    Ok((files, total, stream_offset))
}

/// Parsed hybrid/v1/v2 Magnet URI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagnetLink {
    pub infohash_v2: Option<[u8; 32]>,
    pub infohash_v1: Option<[u8; 20]>,
    pub display_name: Option<String>,
    pub trackers: Vec<String>,
    pub webseeds: Vec<String>,
}

impl MagnetLink {
    pub fn parse(uri: &str) -> Result<Self> {
        let rest = uri.trim().strip_prefix("magnet:?").ok_or_else(|| {
            BtError::InvalidTorrent("magnet URI must start with 'magnet:?'".into())
        })?;
        let mut infohash_v2 = None;
        let mut infohash_v1 = None;
        let mut display_name = None;
        let mut trackers = Vec::new();
        let mut webseeds = Vec::new();

        for pair in rest.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let decoded = percent_decode_str(v)
                .decode_utf8()
                .map_err(|e| BtError::InvalidTorrent(format!("invalid magnet encoding: {e}")))?
                .into_owned();
            match k {
                "xt" => {
                    if let Some(hex_v2) = decoded.strip_prefix("urn:btmh:1220") {
                        infohash_v2 = Some(parse_hex_32(hex_v2)?);
                    } else if let Some(v1_str) = decoded.strip_prefix("urn:btih:") {
                        if v1_str.len() == 40 {
                            infohash_v1 = Some(parse_hex_20(v1_str)?);
                        } else if v1_str.len() == 32 {
                            infohash_v1 = Some(decode_base32_20(v1_str)?);
                        } else {
                            return Err(BtError::InvalidTorrent(
                                "invalid btih length in magnet URI".into(),
                            ));
                        }
                    }
                }
                "dn" => display_name = Some(decoded),
                "tr" if !decoded.is_empty()
                    && trackers.len() < MAX_TORRENT_TRACKERS
                    && !trackers.iter().any(|t| t == &decoded) =>
                {
                    trackers.push(decoded);
                }
                "ws" if !decoded.is_empty()
                    && webseeds.len() < MAX_TORRENT_WEBSEEDS
                    && !webseeds.iter().any(|w| w == &decoded) =>
                {
                    webseeds.push(decoded);
                }
                _ => {}
            }
        }
        if infohash_v2.is_none() && infohash_v1.is_none() {
            return Err(BtError::InvalidTorrent(
                "magnet URI missing xt=urn:btmh:1220... or xt=urn:btih:...".into(),
            ));
        }
        Ok(Self {
            infohash_v2,
            infohash_v1,
            display_name,
            trackers,
            webseeds,
        })
    }

    pub fn wire_infohash(&self) -> [u8; 20] {
        if let Some(v1) = self.infohash_v1 {
            return v1;
        }
        let mut out = [0u8; 20];
        if let Some(v2) = self.infohash_v2 {
            out.copy_from_slice(&v2[..20]);
        }
        out
    }

    /// All distinct 20-byte wire/DHT/tracker infohashes for this magnet link (both v1 and
    /// truncated v2 for BEP-52 hybrid magnets).
    pub fn all_wire_infohashes(&self) -> Vec<[u8; 20]> {
        let mut hashes = vec![self.wire_infohash()];
        if let Some(v2) = self.infohash_v2 {
            let mut v2_trunc = [0u8; 20];
            v2_trunc.copy_from_slice(&v2[..20]);
            if !hashes.contains(&v2_trunc) {
                hashes.push(v2_trunc);
            }
        }
        hashes
    }
}

fn decode_base32_20(s: &str) -> Result<[u8; 20]> {
    let mut bits: u64 = 0;
    let mut bit_count = 0u32;
    let mut out = Vec::with_capacity(20);
    for ch in s.bytes() {
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u64,
            b'a'..=b'z' => (ch - b'a') as u64,
            b'2'..=b'7' => (ch - b'2' + 26) as u64,
            _ => return Err(BtError::InvalidTorrent("invalid base32 btih".into())),
        };
        bits = (bits << 5) | val;
        bit_count += 5;
        while bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xff) as u8);
        }
    }
    if out.len() != 20 {
        return Err(BtError::InvalidTorrent(
            "base32 btih must decode to 20 bytes".into(),
        ));
    }
    let mut arr = [0u8; 20];
    arr.copy_from_slice(&out);
    Ok(arr)
}

/// Offline verification result returned by `verify_local_archive`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyReport {
    pub valid: bool,
    pub torrent_name: String,
    pub infohash_v2: Option<String>,
    pub infohash_v1: Option<String>,
    pub files_verified: usize,
    pub bytes_verified: u64,
    pub witness_verified: bool,
    pub verified_witnesses: Vec<String>,
    pub safety: SafetyAudit,
}

/// Returns true only when legacy SHA-1-only BitTorrent v1 torrents (lacking BEP-52 SHA-256
/// Merkle roots) have been explicitly permitted via `PIPE_BT_ALLOW_LEGACY_V1_SHA1=1`.
pub fn allow_legacy_v1_sha1() -> bool {
    matches!(
        std::env::var("PIPE_BT_ALLOW_LEGACY_V1_SHA1")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Verify a downloaded directory against a `.torrent` file and optional signed `ModelManifest`.
/// Rejects legacy SHA-1-only v1 torrents by default unless `PIPE_BT_ALLOW_LEGACY_V1_SHA1=1`.
pub fn verify_local_archive(
    dir: &Path,
    torrent_bytes: &[u8],
    manifest: Option<&ModelManifest>,
    trusted_witnesses: &[String],
) -> Result<VerifyReport> {
    verify_local_archive_with_options(
        dir,
        torrent_bytes,
        manifest,
        trusted_witnesses,
        allow_legacy_v1_sha1(),
    )
}

/// Verify a downloaded directory against a `.torrent` file and optional signed `ModelManifest`,
/// with explicit control over legacy SHA-1-only v1 torrent acceptance.
pub fn verify_local_archive_with_options(
    dir: &Path,
    torrent_bytes: &[u8],
    manifest: Option<&ModelManifest>,
    trusted_witnesses: &[String],
    allow_v1_only_sha1: bool,
) -> Result<VerifyReport> {
    let trusted_pq = crate::manifest::trusted_pq_witness_sha256();
    let require_pq = crate::manifest::require_pq_witness()
        || crate::manifest::has_explicit_pq_witness_pins()
        || !trusted_pq.is_empty();
    verify_local_archive_with_pq(
        dir,
        torrent_bytes,
        manifest,
        trusted_witnesses,
        &trusted_pq,
        require_pq,
        allow_v1_only_sha1,
    )
}

/// Verify a downloaded directory against a `.torrent` file and optional signed `ModelManifest`,
/// enforcing both Ed25519 and FIPS 204 `ML-DSA-65` post-quantum witness pins when configured.
pub fn verify_local_archive_with_pq(
    dir: &Path,
    torrent_bytes: &[u8],
    manifest: Option<&ModelManifest>,
    trusted_witnesses: &[String],
    trusted_pq_sha256: &[String],
    require_pq: bool,
    allow_v1_only_sha1: bool,
) -> Result<VerifyReport> {
    let meta = parse_torrent(torrent_bytes)?;
    if meta.infohash_v2.is_none() && !allow_v1_only_sha1 {
        return Err(BtError::Integrity(
            "refusing legacy SHA-1-only BitTorrent v1 torrent without BEP-52 SHA-256 Merkle roots (set PIPE_BT_ALLOW_LEGACY_V1_SHA1=1 to explicitly allow)".into(),
        ));
    }
    if let Some(m) = manifest {
        if meta.infohash_v2_hex().as_deref() != Some(m.infohash_v2.as_str()) {
            return Err(BtError::Integrity(
                "manifest infohash_v2 does not match .torrent".into(),
            ));
        }
        if meta.infohash_v1_hex().as_deref() != Some(m.infohash_v1.as_str()) {
            return Err(BtError::Integrity(
                "manifest infohash_v1 does not match .torrent".into(),
            ));
        }
    }

    let mut v1_offset = 0usize;
    let mut verified_bytes = 0u64;
    let verify_v1_stream = !meta.is_hybrid && !meta.v1_pieces.is_empty();
    let mut v1_stream_hasher = Sha1::new();
    let mut v1_stream_in_piece = 0u64;
    let mut v1_stream_idx = 0usize;
    let mut v1_stream_pos = 0u64;
    let mut any_v2_verified = false;

    let feed_v1_zeros = |mut zero_len: u64,
                         hasher: &mut Sha1,
                         in_piece: &mut u64,
                         piece_idx: &mut usize|
     -> Result<()> {
        let zeros = [0u8; 16 * 1024];
        while zero_len > 0 {
            let need = meta.piece_length - *in_piece;
            let take = zero_len.min(need).min(zeros.len() as u64) as usize;
            hasher.update(&zeros[..take]);
            *in_piece += take as u64;
            zero_len -= take as u64;
            if *in_piece == meta.piece_length {
                let expected = meta.v1_pieces.get(*piece_idx).ok_or_else(|| {
                    BtError::Integrity("v1 piece count exceeded torrent info.pieces".into())
                })?;
                let digest = std::mem::take(hasher).finalize();
                if &digest[..] != expected.as_slice() {
                    return Err(BtError::Integrity(format!(
                        "v1 SHA-1 piece {} hash mismatch across BEP-47 padding",
                        *piece_idx
                    )));
                }
                *piece_idx += 1;
                *in_piece = 0;
            }
        }
        Ok(())
    };

    if let Some(m) = manifest {
        if m.files.len() != meta.files.len() {
            return Err(BtError::Integrity(format!(
                "manifest file count ({}) does not match .torrent ({})",
                m.files.len(),
                meta.files.len()
            )));
        }
    }

    let dir_is_single_file =
        fs::symlink_metadata(dir).is_ok_and(|md| !md.file_type().is_symlink() && md.is_file());
    for tf in &meta.files {
        if !valid_relative_path(&tf.path) {
            return Err(BtError::InvalidPath(format!(
                "refusing unsafe torrent file path '{}'",
                tf.path
            )));
        }
        let local_path = if dir_is_single_file && meta.files.len() == 1 {
            dir.to_path_buf()
        } else {
            let mut cur = dir.to_path_buf();
            for comp in tf.path.split('/') {
                cur.push(comp);
                if let Ok(md) = fs::symlink_metadata(&cur) {
                    if md.file_type().is_symlink() {
                        return Err(BtError::InvalidPath(format!(
                            "refusing symlinked path during archive verification: '{}'",
                            cur.display()
                        )));
                    }
                }
            }
            cur
        };
        let metadata = fs::symlink_metadata(&local_path)
            .map_err(|e| BtError::Integrity(format!("missing file '{}': {e}", tf.path)))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(BtError::InvalidPath(format!(
                "refusing symlink or non-regular file '{}'",
                tf.path
            )));
        }
        if metadata.len() != tf.length {
            return Err(BtError::Integrity(format!(
                "size mismatch for '{}': expected {}, got {}",
                tf.path,
                tf.length,
                metadata.len()
            )));
        }
        let file_end_aligned = (tf.first_piece as u64)
            .saturating_add(tf.piece_count as u64)
            .saturating_mul(meta.piece_length);
        let pad_final =
            tf.length > 0 && meta.infohash_v1.is_some() && file_end_aligned <= meta.stream_bytes;
        let mut f = open_regular_file_checked(&local_path, false)?;
        let hashed = if verify_v1_stream {
            use std::io::Read;
            if tf.stream_offset > v1_stream_pos {
                let gap = tf.stream_offset - v1_stream_pos;
                feed_v1_zeros(
                    gap,
                    &mut v1_stream_hasher,
                    &mut v1_stream_in_piece,
                    &mut v1_stream_idx,
                )?;
                v1_stream_pos = tf.stream_offset;
            }
            let mut hasher = crate::merkle::StreamingFileHasher::new(meta.piece_length)?;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let chunk = &buf[..n];
                hasher.update(chunk);
                let mut rem = chunk;
                while !rem.is_empty() {
                    let need = (meta.piece_length - v1_stream_in_piece) as usize;
                    let take = rem.len().min(need);
                    v1_stream_hasher.update(&rem[..take]);
                    v1_stream_in_piece += take as u64;
                    v1_stream_pos += take as u64;
                    rem = &rem[take..];
                    if v1_stream_in_piece == meta.piece_length {
                        let expected = meta.v1_pieces.get(v1_stream_idx).ok_or_else(|| {
                            BtError::Integrity("v1 piece count exceeded torrent info.pieces".into())
                        })?;
                        let digest = std::mem::take(&mut v1_stream_hasher).finalize();
                        if &digest[..] != expected.as_slice() {
                            return Err(BtError::Integrity(format!(
                                "v1 SHA-1 piece {v1_stream_idx} hash mismatch in '{}'",
                                tf.path
                            )));
                        }
                        v1_stream_idx += 1;
                        v1_stream_in_piece = 0;
                    }
                }
            }
            hasher.finalize(pad_final)
        } else {
            stream_hash_reader(f, meta.piece_length, pad_final)?
        };
        if hashed.size_bytes != tf.length {
            return Err(BtError::Integrity(format!(
                "file '{}' changed size during verification (expected {}, hashed {})",
                tf.path, tf.length, hashed.size_bytes
            )));
        }

        if let Some(expected_root) = tf.pieces_root {
            if hashed.pieces_root != Some(expected_root) {
                return Err(BtError::Integrity(format!(
                    "BEP-52 Merkle pieces root mismatch for '{}'",
                    tf.path
                )));
            }
            if let Some(expected_layer) = meta.piece_layers.get(&expected_root) {
                if &hashed.piece_layer != expected_layer {
                    return Err(BtError::Integrity(format!(
                        "BEP-52 piece layer mismatch for '{}'",
                        tf.path
                    )));
                }
            }
            any_v2_verified = true;
        }
        if !meta.v1_pieces.is_empty() && meta.is_hybrid {
            let count = hashed.v1_piece_sha1.len();
            if v1_offset + count > meta.v1_pieces.len()
                || hashed.v1_piece_sha1.as_slice() != &meta.v1_pieces[v1_offset..v1_offset + count]
            {
                return Err(BtError::Integrity(format!(
                    "v1 SHA-1 piece hash mismatch for '{}'",
                    tf.path
                )));
            }
            v1_offset += count;
        }
        if let Some(m) = manifest {
            let mf = m
                .files
                .iter()
                .find(|item| item.path == tf.path)
                .ok_or_else(|| {
                    BtError::Integrity(format!("manifest missing file entry '{}'", tf.path))
                })?;
            if mf.size_bytes != tf.length {
                return Err(BtError::Integrity(format!(
                    "manifest size mismatch for '{}': expected {}, got {}",
                    tf.path, mf.size_bytes, tf.length
                )));
            }
            if mf.sha256 != hashed.sha256_hex {
                return Err(BtError::Integrity(format!(
                    "manifest SHA-256 mismatch for '{}'",
                    tf.path
                )));
            }
        }
        verified_bytes = verified_bytes.saturating_add(tf.length);
    }

    if verify_v1_stream {
        if meta.stream_bytes > v1_stream_pos {
            feed_v1_zeros(
                meta.stream_bytes - v1_stream_pos,
                &mut v1_stream_hasher,
                &mut v1_stream_in_piece,
                &mut v1_stream_idx,
            )?;
        }
        if v1_stream_in_piece > 0 {
            let expected = meta.v1_pieces.get(v1_stream_idx).ok_or_else(|| {
                BtError::Integrity("v1 final piece count exceeded torrent info.pieces".into())
            })?;
            let digest = v1_stream_hasher.finalize();
            if &digest[..] != expected.as_slice() {
                return Err(BtError::Integrity(format!(
                    "v1 SHA-1 final piece {v1_stream_idx} hash mismatch"
                )));
            }
            v1_stream_idx += 1;
        }
        if v1_stream_idx != meta.v1_pieces.len() {
            return Err(BtError::Integrity(format!(
                "v1 piece count mismatch: verified {v1_stream_idx}, expected {}",
                meta.v1_pieces.len()
            )));
        }
    } else if verified_bytes > 0 && !any_v2_verified && meta.v1_pieces.is_empty() {
        return Err(BtError::Integrity(
            "torrent contains no verifiable BEP-52 or v1 piece hashes".into(),
        ));
    }

    let (witness_verified, verified_witnesses) = match manifest {
        Some(m) if !trusted_witnesses.is_empty() || !trusted_pq_sha256.is_empty() || require_pq => {
            let ids =
                m.verify_witnesses_with_pq(trusted_witnesses, trusted_pq_sha256, require_pq)?;
            (true, ids)
        }
        _ => (false, Vec::new()),
    };

    let safety = SafetyAudit::inspect(meta.files.iter().map(|f| f.path.as_str()));
    Ok(VerifyReport {
        valid: true,
        torrent_name: meta.name.clone(),
        infohash_v2: meta.infohash_v2_hex(),
        infohash_v1: meta.infohash_v1_hex(),
        files_verified: meta.files.len(),
        bytes_verified: verified_bytes,
        witness_verified,
        verified_witnesses,
        safety,
    })
}

/// Simple wildcard glob matcher (`*` and `?`) for `--include` selective file pulls.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Case-insensitive wildcard glob matcher (`*` and `?`) used by `--quant` shortcuts.
pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    glob_match(&pattern.to_ascii_lowercase(), &text.to_ascii_lowercase())
}

/// Match a glob pattern, supporting a leading `ci:` prefix for case-insensitive matching.
pub fn glob_match_pattern(pattern: &str, text: &str) -> bool {
    if let Some(ci) = pattern.strip_prefix("ci:") {
        glob_match_ci(ci, text)
    } else {
        glob_match(pattern, text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_tree_walk_rejects_oversized_paths_before_joining_them() {
        // A leaf: `{"": {"length": 0}}`.
        let leaf = || {
            let mut meta = BTreeMap::new();
            meta.insert(b"length".to_vec(), BValue::Int(0));
            let mut entry = BTreeMap::new();
            entry.insert(Vec::new(), BValue::Dict(meta));
            BValue::Dict(entry)
        };
        let mut dir = BTreeMap::new();
        for i in 0..64 {
            dir.insert(format!("f{i}").into_bytes(), leaf());
        }
        // One huge directory name holding many empty leaves must fail on the first leaf instead
        // of copying the name once per leaf.
        let mut root = BTreeMap::new();
        root.insert(vec![b'a'; 4 * 1024 * 1024], BValue::Dict(dir.clone()));
        let mut out = Vec::new();
        assert!(walk_file_tree(&root, &mut Vec::new(), &mut out).is_err());
        assert!(out.is_empty());

        let mut ok_root = BTreeMap::new();
        ok_root.insert(b"weights".to_vec(), BValue::Dict(dir));
        let mut out = Vec::new();
        walk_file_tree(&ok_root, &mut Vec::new(), &mut out).unwrap();
        assert_eq!(out.len(), 64);
        assert!(out.iter().all(|(path, _, _)| path.starts_with("weights/f")));
    }
    use ed25519_dalek::SigningKey;

    #[test]
    fn glob_match_pattern_supports_case_insensitive_prefix() {
        assert!(!glob_match_pattern(
            "*Q4_K_M*.gguf",
            "Qwen3-32B-q4_k_m.gguf"
        ));
        assert!(glob_match_pattern(
            "ci:*Q4_K_M*.gguf",
            "Qwen3-32B-q4_k_m.gguf"
        ));
        assert!(glob_match_pattern(
            "ci:*q4_k_m*.gguf",
            "sub/Qwen3-32B-Q4_K_M-00001-of-00002.GGUF"
        ));
    }

    #[test]
    fn pack_is_deterministic_and_verifies_offline() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();

        let weights = vec![0xABu8; 70 * 1024];
        for dir in [&dir_a, &dir_b] {
            fs::create_dir_all(dir.path().join("sub")).unwrap();
            fs::write(
                dir.path().join("config.json"),
                b"{\"model_type\":\"llama\"}",
            )
            .unwrap();
            fs::write(dir.path().join("sub/model.safetensors"), &weights).unwrap();
            fs::write(dir.path().join(".hidden"), b"ignored").unwrap();
        }

        let opts = PackOptions {
            source: ArchiveSource::Pipe,
            namespace: "acme".into(),
            name: "tiny".into(),
            tag: "latest".into(),
            revision: Some("1234567890abcdef".into()),
            override_piece_length: Some(32 * 1024),
            ..PackOptions::default()
        };
        let a = pack_path(dir_a.path(), &opts).unwrap();
        let b = pack_path(dir_b.path(), &opts).unwrap();

        assert_eq!(a.meta.infohash_v2, b.meta.infohash_v2);
        assert_eq!(a.meta.infohash_v1, b.meta.infohash_v1);
        assert_eq!(a.meta.name, "acme--tiny@1234567890ab");
        assert_eq!(a.manifest.canonical_spec, PACKING_STANDARD_V1_1_SPEC);
        assert!(a.meta.is_hybrid);
        assert_eq!(a.meta.files.len(), 2);
        assert_eq!(a.meta.files[0].path, "config.json");
        assert_eq!(a.meta.files[1].path, "sub/model.safetensors");
        // Verify BEP-47 piece alignment: config.json occupies piece 0, model.safetensors starts at piece 1.
        // Under Packing Standard v1.1 multi-file, the final partial piece (piece 3) is also zero-padded.
        let table = a.meta.piece_table();
        assert_eq!(table.len(), 4);
        assert_eq!(table[0].slices, vec![(0, 0, 0, 22)]);
        assert!(table[0].v1_zero_padded);
        assert_eq!(table[1].slices, vec![(1, 0, 0, 32 * 1024)]);
        assert!(table[3].v1_zero_padded);

        // Legacy `pipe-bt-v1` profile remains backward compatible (`pipe--` prefix, no final `.pad`).
        let legacy = pack_path(
            dir_a.path(),
            &PackOptions {
                packing_profile: PackingProfile::PipeBtV1,
                ..opts.clone()
            },
        )
        .unwrap();
        assert_eq!(legacy.meta.name, "pipe--acme--tiny@1234567890ab");
        assert_eq!(legacy.manifest.canonical_spec, CANONICAL_SPEC);
        let legacy_table = legacy.meta.piece_table();
        assert!(legacy_table[0].v1_zero_padded);
        assert!(!legacy_table[3].v1_zero_padded);
        assert!(verify_local_archive(dir_a.path(), &legacy.torrent_bytes, None, &[]).is_ok());

        // Magnet round-trip
        let mag = MagnetLink::parse(&a.magnet_uri).unwrap();
        assert_eq!(mag.infohash_v2, a.meta.infohash_v2);
        assert_eq!(mag.infohash_v1, a.meta.infohash_v1);

        // Sign & verify offline
        let mut manifest = a.manifest.clone();
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        manifest.sign_witness("w1", &key).unwrap();

        let report =
            verify_local_archive(dir_a.path(), &a.torrent_bytes, Some(&manifest), &[pk_hex])
                .unwrap();
        assert!(report.valid);
        assert!(report.witness_verified);
        assert_eq!(report.files_verified, 2);

        // Corrupt 1 byte and verify detection
        let mut corrupted = weights.clone();
        corrupted[40_000] ^= 1;
        fs::write(dir_a.path().join("sub/model.safetensors"), &corrupted).unwrap();
        assert!(
            verify_local_archive(dir_a.path(), &a.torrent_bytes, Some(&manifest), &[]).is_err()
        );
    }

    #[test]
    fn single_gguf_file_packs_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let gguf = dir.path().join("qwen-q4_k_m.gguf");
        fs::write(&gguf, vec![0x99u8; 40_000]).unwrap();
        let packed = pack_path(
            &gguf,
            &PackOptions {
                namespace: "acme".into(),
                name: "single-gguf".into(),
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert_eq!(packed.meta.files.len(), 1);
        assert_eq!(packed.meta.files[0].path, "qwen-q4_k_m.gguf");
        let rep = verify_local_archive(&gguf, &packed.torrent_bytes, Some(&packed.manifest), &[])
            .unwrap();
        assert!(rep.valid);
        assert_eq!(rep.bytes_verified, 40_000);
    }

    #[test]
    fn glob_matcher_works() {
        assert!(glob_match("*Q4_K_M*.gguf", "qwen3-32b-Q4_K_M.gguf"));
        assert!(!glob_match("*Q4_K_M*.gguf", "qwen3-32b-Q8_0.gguf"));
        assert!(glob_match("*.json", "config.json"));
    }

    #[test]
    fn parse_torrent_rejects_oversized_piece_length_and_zip_bombs() {
        // 1. 2 GiB piece length must be rejected before any PartialPiece allocation.
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), BValue::str("bomb.gguf"));
        info.insert(
            b"piece length".to_vec(),
            BValue::Int(2 * 1024 * 1024 * 1024),
        );
        info.insert(b"length".to_vec(), BValue::Int(1024));
        info.insert(b"pieces".to_vec(), BValue::Bytes(vec![0u8; 20]));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BValue::Dict(info));
        assert!(parse_torrent(&bencode::encode(&BValue::Dict(root))).is_err());

        // 2. 1 TB file with 16 KiB pieces and empty v1 `pieces` (classic 300-byte zip-bomb).
        let mut leaf = BTreeMap::new();
        leaf.insert(b"length".to_vec(), BValue::Int(1_000_000_000_000));
        leaf.insert(b"pieces root".to_vec(), BValue::Bytes(vec![0x11u8; 32]));
        let mut wrap = BTreeMap::new();
        wrap.insert(Vec::new(), BValue::Dict(leaf));
        let mut tree = BTreeMap::new();
        tree.insert(b"huge.safetensors".to_vec(), BValue::Dict(wrap));

        let mut info_zb = BTreeMap::new();
        info_zb.insert(b"meta version".to_vec(), BValue::Int(2));
        info_zb.insert(b"name".to_vec(), BValue::str("zipbomb"));
        info_zb.insert(b"piece length".to_vec(), BValue::Int(16 * 1024));
        info_zb.insert(b"file tree".to_vec(), BValue::Dict(tree));
        info_zb.insert(b"pieces".to_vec(), BValue::Bytes(Vec::new()));
        let mut root_zb = BTreeMap::new();
        root_zb.insert(b"info".to_vec(), BValue::Dict(info_zb));
        assert!(parse_torrent(&bencode::encode(&BValue::Dict(root_zb))).is_err());

        // 3. Valid small size, but `info.pieces` length mismatches expected piece count.
        let mut info_short = BTreeMap::new();
        info_short.insert(b"name".to_vec(), BValue::str("short.gguf"));
        info_short.insert(b"piece length".to_vec(), BValue::Int(16 * 1024));
        info_short.insert(b"length".to_vec(), BValue::Int(64 * 1024));
        info_short.insert(b"pieces".to_vec(), BValue::Bytes(vec![0u8; 20])); // expected 4, got 1
        let mut root_short = BTreeMap::new();
        root_short.insert(b"info".to_vec(), BValue::Dict(info_short));
        assert!(parse_torrent(&bencode::encode(&BValue::Dict(root_short))).is_err());

        // 4. Duplicate file paths in v1 multi-file torrent must be rejected.
        let mut f1 = BTreeMap::new();
        f1.insert(b"length".to_vec(), BValue::Int(1024));
        f1.insert(b"path".to_vec(), BValue::List(vec![BValue::str("dup.bin")]));
        let f2 = f1.clone();
        let mut info_dup = BTreeMap::new();
        info_dup.insert(b"name".to_vec(), BValue::str("dupdir"));
        info_dup.insert(b"piece length".to_vec(), BValue::Int(16 * 1024));
        info_dup.insert(
            b"files".to_vec(),
            BValue::List(vec![BValue::Dict(f1), BValue::Dict(f2)]),
        );
        info_dup.insert(b"pieces".to_vec(), BValue::Bytes(vec![0u8; 20]));
        let mut root_dup = BTreeMap::new();
        root_dup.insert(b"info".to_vec(), BValue::Dict(info_dup));
        assert!(parse_torrent(&bencode::encode(&BValue::Dict(root_dup))).is_err());
    }

    #[test]
    fn verify_local_archive_validates_standalone_v1_only_torrents_and_detects_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let f1_bytes: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
        let f2_bytes: Vec<u8> = (0..25_000).map(|i| ((i * 7) % 239) as u8).collect();
        fs::write(dir.path().join("a.bin"), &f1_bytes).unwrap();
        fs::write(dir.path().join("b.bin"), &f2_bytes).unwrap();

        let piece_len = 16 * 1024usize;
        let mut concat = Vec::new();
        concat.extend_from_slice(&f1_bytes);
        concat.extend_from_slice(&f2_bytes);
        let mut pieces_raw = Vec::new();
        for chunk in concat.chunks(piece_len) {
            pieces_raw.extend_from_slice(&Sha1::digest(chunk));
        }

        let mut d1 = BTreeMap::new();
        d1.insert(b"length".to_vec(), BValue::Int(f1_bytes.len() as i64));
        d1.insert(b"path".to_vec(), BValue::List(vec![BValue::str("a.bin")]));
        let mut d2 = BTreeMap::new();
        d2.insert(b"length".to_vec(), BValue::Int(f2_bytes.len() as i64));
        d2.insert(b"path".to_vec(), BValue::List(vec![BValue::str("b.bin")]));

        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), BValue::str("v1-only-test"));
        info.insert(b"piece length".to_vec(), BValue::Int(piece_len as i64));
        info.insert(
            b"files".to_vec(),
            BValue::List(vec![BValue::Dict(d1), BValue::Dict(d2)]),
        );
        info.insert(b"pieces".to_vec(), BValue::Bytes(pieces_raw));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BValue::Dict(info));
        let torrent_bytes = bencode::encode(&BValue::Dict(root));

        // Default verify_local_archive MUST fail closed on legacy SHA-1-only v1 torrents
        assert!(
            verify_local_archive(dir.path(), &torrent_bytes, None, &[]).is_err(),
            "SHA-1-only v1 torrent must be rejected by default without BEP-52 SHA-256 roots"
        );

        let rep =
            verify_local_archive_with_options(dir.path(), &torrent_bytes, None, &[], true).unwrap();
        assert!(rep.valid);
        assert_eq!(rep.files_verified, 2);
        assert_eq!(rep.bytes_verified, concat.len() as u64);

        // Flip 1 byte in second file (same length!) — v1 verification MUST fail!
        let mut corrupted = f2_bytes.clone();
        corrupted[1234] ^= 0x01;
        fs::write(dir.path().join("b.bin"), &corrupted).unwrap();
        assert!(
            verify_local_archive_with_options(dir.path(), &torrent_bytes, None, &[], true).is_err(),
            "corrupted standalone v1-only torrent must fail verify_local_archive"
        );
    }

    #[test]
    fn bep52_component_sort_handles_dot_vs_slash_and_witness_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("model")).unwrap();
        fs::write(dir.path().join("model/weights.bin"), vec![0xAAu8; 40_000]).unwrap();
        fs::write(dir.path().join("model.json"), b"{\"hello\":\"world\"}").unwrap();

        let key = ed25519_dalek::SigningKey::from_bytes(&[19u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        let mut packed = pack_path(
            dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        packed.manifest.sign_witness("w1", &key).unwrap();

        // BEP-52 DFS sorts component `model` (directory) BEFORE `model.json` even though
        // `/` (0x2f) > `.` (0x2e) in flat string order!
        assert_eq!(packed.meta.files[0].path, "model/weights.bin");
        assert_eq!(packed.meta.files[1].path, "model.json");

        // Re-parsing & verifying local archive succeeds with matching trusted witness
        let parsed = parse_torrent(&packed.torrent_bytes).unwrap();
        assert_eq!(parsed.files[0].path, "model/weights.bin");
        assert_eq!(parsed.files[1].path, "model.json");
        let rep = verify_local_archive(
            dir.path(),
            &packed.torrent_bytes,
            Some(&packed.manifest),
            std::slice::from_ref(&pk_hex),
        )
        .unwrap();
        assert!(rep.valid);
        assert!(rep.witness_verified);

        // Wrong trusted witness key MUST fail closed (never silently return Ok with valid=true)
        let wrong_pk = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[99u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert!(verify_local_archive(
            dir.path(),
            &packed.torrent_bytes,
            Some(&packed.manifest),
            &[wrong_pk],
        )
        .is_err());
    }

    #[test]
    fn unaligned_v1_torrent_with_bep47_pad_verifies_and_slices_without_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let f1_bytes: Vec<u8> = (0..10_000).map(|i| (i % 199) as u8).collect();
        let f2_bytes: Vec<u8> = (0..22_000).map(|i| ((i * 3) % 211) as u8).collect();
        fs::write(dir.path().join("first.bin"), &f1_bytes).unwrap();
        fs::write(dir.path().join("second.bin"), &f2_bytes).unwrap();

        // Construct an unaligned v1 torrent where `.pad/2000` sits mid-piece (not piece-aligned)
        let piece_len = 16 * 1024usize;
        let pad_len = 2_000usize;
        let mut concat = Vec::new();
        concat.extend_from_slice(&f1_bytes);
        concat.extend_from_slice(&vec![0u8; pad_len]);
        concat.extend_from_slice(&f2_bytes);
        let mut pieces_raw = Vec::new();
        for chunk in concat.chunks(piece_len) {
            pieces_raw.extend_from_slice(&Sha1::digest(chunk));
        }

        let mut d1 = BTreeMap::new();
        d1.insert(b"length".to_vec(), BValue::Int(f1_bytes.len() as i64));
        d1.insert(
            b"path".to_vec(),
            BValue::List(vec![BValue::str("first.bin")]),
        );
        let mut dp = BTreeMap::new();
        dp.insert(b"attr".to_vec(), BValue::str("p"));
        dp.insert(b"length".to_vec(), BValue::Int(pad_len as i64));
        dp.insert(
            b"path".to_vec(),
            BValue::List(vec![BValue::str(".pad"), BValue::str(pad_len.to_string())]),
        );
        let mut d2 = BTreeMap::new();
        d2.insert(b"length".to_vec(), BValue::Int(f2_bytes.len() as i64));
        d2.insert(
            b"path".to_vec(),
            BValue::List(vec![BValue::str("second.bin")]),
        );

        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), BValue::str("unaligned-pad"));
        info.insert(b"piece length".to_vec(), BValue::Int(piece_len as i64));
        info.insert(
            b"files".to_vec(),
            BValue::List(vec![BValue::Dict(d1), BValue::Dict(dp), BValue::Dict(d2)]),
        );
        info.insert(b"pieces".to_vec(), BValue::Bytes(pieces_raw));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BValue::Dict(info));
        let torrent_bytes = bencode::encode(&BValue::Dict(root));

        // Default open/verify rejects SHA-1-only v1; explicit legacy opt-in verifies & preserves `.pad`
        assert!(verify_local_archive(dir.path(), &torrent_bytes, None, &[]).is_err());
        let rep =
            verify_local_archive_with_options(dir.path(), &torrent_bytes, None, &[], true).unwrap();
        assert!(rep.valid);
        let meta = parse_torrent(&torrent_bytes).unwrap();
        let dst = tempfile::tempdir().unwrap();
        assert!(crate::storage::TorrentStorage::open(dst.path(), meta.clone(), &[]).is_err());
        let mut storage =
            crate::storage::TorrentStorage::open_with_options(dst.path(), meta, &[], true).unwrap();
        for (idx, chunk) in concat.chunks(piece_len).enumerate() {
            storage.write_verified_piece(idx as u32, chunk).unwrap();
        }
        assert!(storage.is_complete());
        assert_eq!(fs::read(dst.path().join("first.bin")).unwrap(), f1_bytes);
        assert_eq!(fs::read(dst.path().join("second.bin")).unwrap(), f2_bytes);
    }

    #[test]
    fn pack_rejects_windows_reserved_names_case_collisions_and_caps_magnet_lists() {
        assert!(!valid_relative_path("CON"));
        assert!(!valid_relative_path("dir/nul.txt"));
        assert!(!valid_relative_path("COM1.bin"));
        assert!(!valid_relative_path("LPT9"));
        assert!(valid_relative_path("config.json"));
        assert!(valid_torrent_name("pipe--acme--tiny@1234567890ab"));
        assert!(!valid_torrent_name("CON"));

        // Case-insensitive duplicate path collision in v1 torrent must be rejected
        let mut f1 = BTreeMap::new();
        f1.insert(b"length".to_vec(), BValue::Int(10));
        f1.insert(
            b"path".to_vec(),
            BValue::List(vec![BValue::str("Model.bin")]),
        );
        let mut f2 = BTreeMap::new();
        f2.insert(b"length".to_vec(), BValue::Int(10));
        f2.insert(
            b"path".to_vec(),
            BValue::List(vec![BValue::str("model.bin")]),
        );
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), BValue::str("case-clash"));
        info.insert(b"piece length".to_vec(), BValue::Int(16384));
        info.insert(
            b"files".to_vec(),
            BValue::List(vec![BValue::Dict(f1), BValue::Dict(f2)]),
        );
        info.insert(b"pieces".to_vec(), BValue::Bytes(vec![0u8; 20]));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BValue::Dict(info));
        let raw = bencode::encode(&BValue::Dict(root));
        assert!(parse_torrent_with_options(&raw, true).is_err());

        // Magnet tracker & webseed lists are capped cleanly
        let mut uri = format!("magnet:?xt=urn:btmh:1220{}&dn=cap-test", "ab".repeat(32));
        for i in 0..80 {
            uri.push_str(&format!("&tr=udp%3A%2F%2Ftr{i}.example.com%3A6969"));
        }
        for i in 0..40 {
            uri.push_str(&format!("&ws=https%3A%2F%2Fws{i}.example.com%2F"));
        }
        let mag = MagnetLink::parse(&uri).unwrap();
        assert_eq!(mag.trackers.len(), MAX_TORRENT_TRACKERS);
        assert_eq!(mag.webseeds.len(), MAX_TORRENT_WEBSEEDS);
    }

    #[test]
    fn parse_torrent_blocks_missing_piece_layers_downgrade_and_verify_enforces_pq_pins() {
        let dir = tempfile::tempdir().unwrap();
        let data = vec![0x5Au8; 64 * 1024]; // 2 pieces at 32 KiB -> multi-piece file
        fs::write(dir.path().join("weights.bin"), &data).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[33u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        let mut packed = pack_path(
            dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        packed.manifest.sign_witness("w1", &key).unwrap();

        // 1. Mirror stripping `piece layers` from a hybrid BEP-52 torrent MUST be rejected
        //    instead of silently downgrading verification to SHA-1.
        let mut root = bencode::decode(&packed.torrent_bytes).unwrap();
        if let BValue::Dict(ref mut d) = root {
            d.remove(b"piece layers".as_slice());
        }
        let stripped = bencode::encode(&root);
        assert!(
            parse_torrent(&stripped).is_err(),
            "hybrid BEP-52 torrent with stripped piece layers must fail closed"
        );

        // 2. `verify_local_archive_with_pq` enforces ML-DSA-65 PQ witness pins (fail closed on
        //    wrong PQ pin or stripped PQ signature).
        let pq_fp = packed.manifest.witnesses[0]
            .pq_signature
            .as_ref()
            .expect("sign_witness must emit ML-DSA-65 signature")
            .pubkey_sha256()
            .unwrap();
        let ok = verify_local_archive_with_pq(
            dir.path(),
            &packed.torrent_bytes,
            Some(&packed.manifest),
            std::slice::from_ref(&pk_hex),
            std::slice::from_ref(&pq_fp),
            true,
            false,
        )
        .unwrap();
        assert!(ok.valid && ok.witness_verified);

        let wrong_pq = vec!["00".repeat(32)];
        assert!(
            verify_local_archive_with_pq(
                dir.path(),
                &packed.torrent_bytes,
                Some(&packed.manifest),
                std::slice::from_ref(&pk_hex),
                &wrong_pq,
                true,
                false,
            )
            .is_err(),
            "mismatched ML-DSA-65 witness pin must fail verify_local_archive_with_pq"
        );
    }

    #[test]
    fn pack_private_sets_bep27_flag_and_distinct_infohash_without_affecting_public() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("model.gguf"), vec![0x42u8; 40_000]).unwrap();
        let pub_packed = pack_path(
            dir.path(),
            &PackOptions {
                namespace: "team".into(),
                name: "secret".into(),
                override_piece_length: Some(16 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert!(!pub_packed.meta.is_private);
        let pub_root = bencode::decode(&pub_packed.torrent_bytes).unwrap();
        assert!(
            pub_root
                .dict_get(b"info")
                .and_then(|i| i.dict_get(b"private"))
                .is_none(),
            "public torrent must omit info.private for canonical determinism"
        );

        let priv_packed = pack_path(
            dir.path(),
            &PackOptions {
                namespace: "team".into(),
                name: "secret".into(),
                trackers: Vec::new(),
                override_piece_length: Some(16 * 1024),
                private: true,
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert!(priv_packed.meta.is_private);
        assert!(priv_packed.meta.trackers.is_empty());
        assert_ne!(priv_packed.meta.infohash_v2, pub_packed.meta.infohash_v2);
        assert_ne!(priv_packed.meta.infohash_v1, pub_packed.meta.infohash_v1);
    }

    #[test]
    fn augment_torrent_preserving_info_keeps_exact_infohashes_and_256mib_pieces_supported() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("weights.safetensors"),
            vec![0x5Au8; 64 * 1024],
        )
        .unwrap();
        let packed = pack_path(
            dir.path(),
            &PackOptions {
                namespace: "openface-org".into(),
                name: "demo-model".into(),
                override_piece_length: Some(256 * 1024 * 1024),
                trackers: vec!["udp://tracker.openface.co:6969/announce".into()],
                webseeds: vec!["https://openface.co/ws/model/demo/".into()],
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert_eq!(packed.meta.piece_length, 256 * 1024 * 1024);

        let augmented = augment_torrent_preserving_info(
            &packed.torrent_bytes,
            &[
                "udp://api.pipedev.network:6969/announce".into(),
                "https://api.pipedev.network/control-api/v1/models/swarm/announce".into(),
                "udp://tracker.openface.co:6969/announce".into(),
            ],
            &["https://huggingface.co/openface-org/demo-model/resolve/main/".into()],
        )
        .unwrap();
        let parsed = parse_torrent(&augmented).unwrap();
        assert_eq!(parsed.infohash_v2, packed.meta.infohash_v2);
        assert_eq!(parsed.infohash_v1, packed.meta.infohash_v1);
        assert_eq!(parsed.piece_length, 256 * 1024 * 1024);
        assert!(parsed
            .trackers
            .iter()
            .any(|t| t == "udp://tracker.openface.co:6969/announce"));
        assert!(parsed
            .trackers
            .iter()
            .any(|t| t == "udp://api.pipedev.network:6969/announce"));
        assert_eq!(
            parsed
                .trackers
                .iter()
                .filter(|t| *t == "udp://tracker.openface.co:6969/announce")
                .count(),
            1
        );
        assert_eq!(parsed.webseeds.len(), 2);
    }

    #[test]
    fn packing_standard_v1_1_piece_length_curve_and_exclusions_match_spec() {
        // Exact Section 4 boundary table (OpenFace v0.4.6 + PirateFace PACKING_SPEC.md).
        assert_eq!(canonical_piece_length_v1_1(0), 256 * 1024);
        assert_eq!(canonical_piece_length_v1_1(524_288_000), 256 * 1024);
        assert_eq!(canonical_piece_length_v1_1(524_288_001), 512 * 1024);
        assert_eq!(canonical_piece_length_v1_1(1_048_576_000), 512 * 1024);
        assert_eq!(canonical_piece_length_v1_1(1_048_576_001), 1024 * 1024);
        assert_eq!(
            canonical_piece_length_v1_1(33_554_432_000),
            16 * 1024 * 1024
        );
        assert_eq!(
            canonical_piece_length_v1_1(39_149_038_531),
            32 * 1024 * 1024
        );
        assert_eq!(
            canonical_piece_length_v1_1(67_108_864_001),
            64 * 1024 * 1024
        );
        assert_eq!(
            canonical_piece_length_v1_1(3_825_205_248_000),
            64 * 1024 * 1024
        );
        assert_eq!(
            canonical_piece_length_v1_1(3_825_205_248_001),
            128 * 1024 * 1024
        );
        assert_eq!(
            canonical_piece_length_v1_1(7_650_410_496_001),
            256 * 1024 * 1024
        );

        // Section 3 exclusions
        for excluded in [
            ".git/HEAD",
            ".gitattributes",
            ".pad/1-245759",
            "sub/__pycache__/x.pyc",
            "keys/id_rsa",
            "id_rsa.pub",
            "id_ed25519",
            "cert.pem",
            "tls.key",
            "model.incomplete",
            "weights.lock",
            "shard.part",
            "Thumbs.db",
            "cache.tmp",
            "hf.metadata",
        ] {
            assert!(
                is_excluded_packing_path(excluded),
                "expected '{excluded}' to be excluded"
            );
        }
        for included in ["config.json", "model.safetensors", "a/b", "MTP/README.md"] {
            assert!(
                !is_excluded_packing_path(included),
                "expected '{included}' to be included"
            );
        }
    }

    #[test]
    fn official_openface_pirateface_packing_standard_v1_1_golden_and_single_file_vectors() {
        // 1. Cross-ecosystem Packing Standard v1.1 Golden Conformance Vector
        //    (openface@v0.4.6/spec/test_vectors.json & pirateface_cli/docs/PACKING_SPEC.md).
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("a")).unwrap();
        fs::write(dir.path().join("a/b"), vec![b'x'; 16_385]).unwrap();
        fs::write(dir.path().join("a.txt"), b"hello").unwrap();
        // Also drop excluded Section 3 junk into the folder to verify it is ignored cleanly.
        fs::create_dir_all(dir.path().join("__pycache__")).unwrap();
        fs::write(dir.path().join("__pycache__/foo.pyc"), b"ignored").unwrap();
        fs::write(dir.path().join(".gitattributes"), b"ignored").unwrap();
        fs::write(dir.path().join("id_rsa"), b"secret").unwrap();
        fs::write(dir.path().join("tls.pem"), b"secret").unwrap();

        let packed = pack_path(
            dir.path(),
            &PackOptions {
                source: ArchiveSource::HuggingFace,
                namespace: "unsloth".into(),
                name: "Qwen4-35B-A3B-GGUF".into(),
                tag: "main".into(),
                revision: Some("3ef64303abd0e81681d257437fc35d1ab0d49519".into()),
                packing_profile: PackingProfile::StandardV1_1,
                ..PackOptions::default()
            },
        )
        .unwrap();

        assert_eq!(packed.meta.name, "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0");
        assert_eq!(packed.meta.piece_length, 262_144);
        assert_eq!(packed.meta.raw_info.len(), 477);
        assert_eq!(
            packed.manifest.infohash_v1,
            "74315edc8eadb7c1473b4d10134190175f932a36"
        );
        assert_eq!(
            packed.manifest.infohash_v2,
            "d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815"
        );
        assert_eq!(packed.manifest.files.len(), 2);
        assert_eq!(packed.manifest.files[0].path, "a/b");
        assert_eq!(
            packed.manifest.files[0].pieces_root.as_deref(),
            Some("5d7e3b4a9671335a93efe56675ef83c9c3ff053ee0bf575edda7b7af8f7d39b1")
        );
        assert_eq!(packed.manifest.files[1].path, "a.txt");
        assert_eq!(
            packed.manifest.files[1].pieces_root.as_deref(),
            Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        );

        // Verify offline archive verification + trailing-pad v1 seeder serving on the final piece!
        let report = verify_local_archive(
            dir.path(),
            &packed.torrent_bytes,
            Some(&packed.manifest),
            &[],
        )
        .unwrap();
        assert!(report.valid);
        let table = packed.meta.piece_table();
        assert_eq!(table.len(), 2);
        assert!(table[0].v1_zero_padded);
        assert!(
            table[1].v1_zero_padded,
            "v1.1 multi-file final piece has trailing .pad/2-262139 and must be v1_zero_padded"
        );
        let mut storage =
            crate::storage::TorrentStorage::open_readonly(dir.path(), packed.meta.clone(), &[])
                .unwrap();
        assert_eq!(storage.verify_existing_readonly().unwrap(), 2);
        assert!(storage.is_complete());
        let padded_block = storage.read_block(1, 0, 16_384).unwrap();
        assert_eq!(&padded_block[..5], b"hello");
        assert!(padded_block[5..].iter().all(|&b| b == 0));
        let pure_pad_block = storage.read_block(1, 16_384, 16_384).unwrap();
        assert!(pure_pad_block.iter().all(|&b| b == 0));

        // 2. Packing Standard v1.1 Single-File Vector (no `.pad`, unpadded final v1 SHA-1).
        let single_dir = tempfile::tempdir().unwrap();
        fs::write(
            single_dir.path().join("model-Q4_K_M.gguf"),
            b"packing-standard-v1.1-single-file-payload\n",
        )
        .unwrap();
        let single = pack_path(
            single_dir.path(),
            &PackOptions {
                source: ArchiveSource::HuggingFace,
                namespace: "bartowski".into(),
                name: "single-gguf".into(),
                tag: "main".into(),
                revision: Some("123456789abc".into()),
                packing_profile: PackingProfile::StandardV1_1,
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert_eq!(single.meta.name, "bartowski--single-gguf@123456789abc");
        assert_eq!(single.meta.raw_info.len(), 269);
        assert_eq!(
            single.manifest.infohash_v1,
            "eada3abb3398ca4d5619fa51584db235fc7d80a6"
        );
        assert_eq!(
            single.manifest.infohash_v2,
            "8793f686cf8aec2134233b1c4eb854e10c9d013d898378e7c130445036ebecf7"
        );
        assert!(!single.meta.piece_table()[0].v1_zero_padded);
        assert!(
            verify_local_archive(
                single_dir.path(),
                &single.torrent_bytes,
                Some(&single.manifest),
                &[]
            )
            .unwrap()
            .valid
        );
    }

    #[test]
    fn official_openface_v1_0_legacy_conformance_vectors() {
        // Verifies all 4 OpenFace v1.0 legacy vectors from openface@v0.4.6/spec/test_vectors.json.
        let run_v1_0 = |ns: &str, name: &str, rev: &str, files: &[(&str, Vec<u8>)]| {
            let dir = tempfile::tempdir().unwrap();
            for (rel, data) in files {
                let full = dir.path().join(rel);
                if let Some(p) = full.parent() {
                    fs::create_dir_all(p).unwrap();
                }
                fs::write(&full, data).unwrap();
            }
            let packed = pack_path(
                dir.path(),
                &PackOptions {
                    source: ArchiveSource::OpenFace,
                    namespace: ns.into(),
                    name: name.into(),
                    tag: "main".into(),
                    revision: Some(rev.into()),
                    packing_profile: PackingProfile::OpenFaceV1_0,
                    ..PackOptions::default()
                },
            )
            .unwrap();
            assert!(
                verify_local_archive(
                    dir.path(),
                    &packed.torrent_bytes,
                    Some(&packed.manifest),
                    &[]
                )
                .unwrap()
                .valid
            );
            packed
        };

        // Vector 1: prefix-collision-directories
        let v1 = run_v1_0(
            "wikimedia",
            "wikipedia",
            "deadbeef1234",
            &[
                (
                    "20231101.be-x-old/train-00000.parquet",
                    b"belarusian-taraskievica-shard\n".to_vec(),
                ),
                (
                    "20231101.be/train-00000.parquet",
                    b"belarusian-standard-shard\n".to_vec(),
                ),
                ("README.md", b"# Wikipedia Snapshot\n".to_vec()),
            ],
        );
        assert_eq!(
            v1.manifest.infohash_v1,
            "4c503926912c07f85a763847dc7eb6b2ad8433eb"
        );
        assert_eq!(
            v1.manifest.infohash_v2,
            "8eae61c5aa5cc027acef54a31b4ad882aa6b8ff794603b244361f4e435fe6f36"
        );

        // Vector 2: sibling-dir-vs-file-and-padding
        let v2 = run_v1_0(
            "openface",
            "vector-sibling",
            "0123456789ab",
            &[
                ("a.txt", b"sibling file after directory a/\n".to_vec()),
                ("a/z.bin", b"nested file inside directory a/\n".to_vec()),
                (
                    "sub-old/weight.bin",
                    b"hyphenated dir after sub/\n".to_vec(),
                ),
                ("sub/weight.bin", b"prefix dir before sub-old/\n".to_vec()),
            ],
        );
        assert_eq!(
            v2.manifest.infohash_v1,
            "1490d9d07e3628f970f435d5d042b9a700ffebd4"
        );
        assert_eq!(
            v2.manifest.infohash_v2,
            "970d452cbd09e54fc0978408f807628b16251d5813f173b9b081a5460e365545"
        );

        // Vector 3: trailing-zero-byte-files
        let v3 = run_v1_0(
            "openface",
            "vector-empty",
            "abcdef012345",
            &[
                ("00-empty-leading.txt", Vec::new()),
                (
                    "01-weights.safetensors",
                    b"openface-non-empty-payload".to_vec(),
                ),
                ("99-empty-trailing.txt", Vec::new()),
            ],
        );
        assert_eq!(
            v3.manifest.infohash_v1,
            "2a33962afd64f239fe7b60d6af5cbe5f283ae2da"
        );
        assert_eq!(
            v3.manifest.infohash_v2,
            "8de742ada4fabbbca38b7725d6ccb48a92f52135da82b204c74d036c387c38fc"
        );

        // Vector 4: multi-piece-bep52-merkle
        let pattern: Vec<u8> = (0..600_000usize)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        let v4 = run_v1_0(
            "openface",
            "vector-multipiece",
            "fedcba987654",
            &[
                ("config.json", b"{\"arch\":\"openface-test\"}\n".to_vec()),
                ("model.safetensors", pattern),
            ],
        );
        assert_eq!(
            v4.manifest.infohash_v1,
            "f1c949023379dd7a3836c6ce4f7936fd6b5e7fa5"
        );
        assert_eq!(
            v4.manifest.infohash_v2,
            "9a585724b2a26af6a1a31697a37e993f73f785c32c34f9ccd7f4d19d620c2715"
        );
    }
}
