//! Zero-copy SHA-256 cross-seeder (`pipe bt cross-seed`) for local Hugging Face, MLX,
//! LM Studio, Ollama, and custom model directories.
//!
//! Pre-filters files by exact byte size (O(1)) before computing SHA-256, then creates
//! zero-copy hardlinks (`fs::hard_link`) into the Pipe BitTorrent data directory so
//! contributors share bandwidth with 0 extra disk space.

use crate::catalog::{CatalogClient, SwarmCatalogEntry};
use crate::config::BtConfig;
use crate::error::{BtError, Result};
use crate::manifest::{ModelManifest, TrustedWitnessKeySet};
use crate::pack::parse_torrent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossSeedMatch {
    pub infohash_v2: String,
    pub torrent_name: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub total_bytes: u64,
    pub files_matched: usize,
    pub linked: bool,
    pub zero_copy_hardlink: bool,
    pub source_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_torrent: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossSeedReport {
    pub scanned_roots: Vec<PathBuf>,
    pub files_indexed: usize,
    pub candidates_checked: usize,
    pub matches: Vec<CrossSeedMatch>,
    pub total_bytes_matched: u64,
    pub dry_run: bool,
}

/// Discover standard local AI model cache directories on Linux, macOS, and Windows,
/// including Hugging Face, LM Studio, Ollama, MLX, OpenFace, and PirateFace directories.
pub fn discover_default_model_caches() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_if_dir = |p: PathBuf| {
        if p.is_dir() && !roots.contains(&p) {
            roots.push(p);
        }
    };
    if let Ok(hf_home) = std::env::var("HF_HOME") {
        push_if_dir(PathBuf::from(hf_home).join("hub"));
    }
    for env_key in ["OPENFACE_DATA_DIR", "OPENFACE_HOME", "OPENFACE_STORAGE_DIR"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let base = PathBuf::from(trimmed);
                push_if_dir(base.clone());
                push_if_dir(base.join("data"));
                push_if_dir(base.join("models"));
                push_if_dir(base.join("downloads"));
            }
        }
    }
    for env_key in ["PF_CACHE", "PIRATEFACE_SEEDS"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let base = PathBuf::from(trimmed);
                push_if_dir(base.clone());
                push_if_dir(base.join("models"));
                push_if_dir(base.join("torrents"));
            }
        }
    }
    if let Some(cache_dir) = dirs::cache_dir() {
        push_if_dir(cache_dir.join("pirateface"));
        push_if_dir(cache_dir.join("openface"));
    }
    if let Some(data_dir) = dirs::data_local_dir() {
        for rel in ["openface", "openface/data", "openface/models", "pirateface"] {
            push_if_dir(data_dir.join(rel));
        }
    }
    if let Some(home) = dirs::home_dir() {
        for rel in [
            ".cache/huggingface/hub",
            ".cache/lm-studio/models",
            ".lmstudio/models",
            ".ollama/models/blobs",
            ".cache/mlx",
            ".cache/mlx-lm",
            ".openface",
            ".openface/data",
            ".openface/models",
            ".cache/openface",
            ".cache/pirateface",
            "pirateface-seeds",
        ] {
            push_if_dir(home.join(rel));
        }
    }
    roots
}

/// Index all regular files (dereferencing symlinks inside HF snapshot caches, deduplicating
/// canonical paths) grouped by exact byte size for fast O(1) cross-seed prefiltering.
fn index_local_files_by_size(roots: &[PathBuf]) -> (HashMap<u64, Vec<PathBuf>>, usize) {
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    let mut seen_canonical: HashSet<PathBuf> = HashSet::new();
    let mut count = 0usize;

    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root).follow_links(true).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let canon =
                fs::canonicalize(entry.path()).unwrap_or_else(|_| entry.path().to_path_buf());
            if !seen_canonical.insert(canon.clone()) {
                continue;
            }
            if let Ok(md) = fs::metadata(&canon) {
                let len = md.len();
                if len > 0 {
                    by_size.entry(len).or_default().push(canon);
                    count += 1;
                }
            }
        }
    }
    (by_size, count)
}

async fn sha256_cached(path: &Path, cache: &mut HashMap<PathBuf, String>) -> Result<String> {
    if let Some(existing) = cache.get(path) {
        return Ok(existing.clone());
    }
    let path_owned = path.to_path_buf();
    let hex_digest = tokio::task::spawn_blocking(move || -> Result<String> {
        let mut file = fs::File::open(&path_owned)?;
        let mut hasher = pipe_pq::Sha256Hasher::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    })
    .await
    .map_err(|e| BtError::Other(format!("cross-seed SHA-256 worker panicked: {e}")))??;
    cache.insert(path.to_path_buf(), hex_digest.clone());
    Ok(hex_digest)
}

#[derive(Clone, Debug)]
pub struct CrossSeedOptions {
    pub scan_roots: Vec<PathBuf>,
    pub data_dir: PathBuf,
    pub api_url: Option<String>,
    /// Optional local directory containing `*.pipe.manifest.json` + `*.pipe.torrent` pairs (standalone mode).
    pub local_manifests_dir: Option<PathBuf>,
    pub witness_keys: Vec<String>,
    pub allow_unverified: bool,
    pub dry_run: bool,
    pub allow_copy_fallback: bool,
    /// When `true` (`pipe bt cross-seed --daemon`), stage verified `.torrent` + hardlinks without
    /// acquiring `.daemon.lock` or mutating `state.json`, letting the live daemon register them
    /// exclusively via `IpcRequest::Pin`.
    pub daemon_mode: bool,
}

struct CrossSeedCandidate {
    manifest: ModelManifest,
    torrent_bytes: Option<Vec<u8>>,
    remote_torrent: Option<(CatalogClient, String)>,
}

/// Scan `opts.scan_roots`, match files by exact size + SHA-256 against Pipe catalog or local
/// manifests, and optionally create zero-copy hardlinks into `<data_dir>/data/<torrent_name>/`.
pub async fn run_cross_seed(opts: &CrossSeedOptions) -> Result<CrossSeedReport> {
    let scan_roots = opts.scan_roots.clone();
    let (by_size, files_indexed) =
        tokio::task::spawn_blocking(move || index_local_files_by_size(&scan_roots))
            .await
            .map_err(|e| BtError::Other(format!("cross-seed scan worker panicked: {e}")))?;
    let mut sha_cache: HashMap<PathBuf, String> = HashMap::new();
    let (trusted, api_client) = match &opts.api_url {
        Some(url) => {
            let client = CatalogClient::new(url)?;
            let ks = client
                .resolve_trusted_witness_keys(&opts.witness_keys, Some(&opts.data_dir))
                .await;
            (ks, Some((url.clone(), client)))
        }
        None => (
            TrustedWitnessKeySet::resolve_explicit_or_cached(
                &opts.witness_keys,
                Some(&opts.data_dir),
                crate::config::DEFAULT_PIPE_API_URL,
            ),
            None,
        ),
    };
    let need_pq = trusted.requires_pq();

    // Acquire exclusive `.daemon.lock` up front before mutating `state.json` in offline mode.
    // In `--daemon` mode (`opts.daemon_mode`), skip acquiring `.daemon.lock` and skip writing
    // `state.json`; the caller registers each staged archive via `IpcRequest::Pin` on the live daemon.
    let _dir_lock = if !opts.dry_run && !opts.daemon_mode {
        Some(
            crate::config::acquire_data_dir_lock(&opts.data_dir).map_err(|e| {
                BtError::Other(format!(
                    "cannot cross-seed while another `pipe bt seed` daemon holds the data-dir lock ({e}); stop the daemon, pass --daemon, or pass --dry-run"
                ))
            })?,
        )
    } else {
        None
    };

    let mut candidates: Vec<CrossSeedCandidate> = Vec::new();

    if let Some(local_dir) = &opts.local_manifests_dir {
        if local_dir.is_dir() {
            for entry in fs::read_dir(local_dir)? {
                let p = entry?.path();
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name.ends_with(".manifest.json") {
                    if let Ok(raw) = fs::read_to_string(&p) {
                        if let Ok(manifest) = serde_json::from_str::<ModelManifest>(&raw) {
                            if !opts.allow_unverified
                                && manifest
                                    .verify_witnesses_with_pq(
                                        &trusted.ed25519_pubkeys,
                                        &trusted.pq_pubkey_sha256,
                                        need_pq,
                                    )
                                    .is_err()
                            {
                                continue;
                            }
                            let t_path =
                                p.with_file_name(name.replace(".manifest.json", ".torrent"));
                            let t_bytes = fs::read(&t_path).ok();
                            candidates.push(CrossSeedCandidate {
                                manifest,
                                torrent_bytes: t_bytes,
                                remote_torrent: None,
                            });
                        }
                    }
                }
            }
        }
    }

    if let Some((api_url, client)) = api_client {
        let mirrors = crate::catalog::effective_catalog_mirrors(&api_url, &[], false);
        let (items, _) = client.list_all_swarm_with_mirrors(None, &mirrors).await?;
        for entry in items {
            if has_potential_size_match(&entry, &by_size) {
                if let Ok(manifest) = client.fetch_manifest(&entry.manifest_url).await {
                    if !opts.allow_unverified
                        && manifest
                            .verify_witnesses_with_pq(
                                &trusted.ed25519_pubkeys,
                                &trusted.pq_pubkey_sha256,
                                need_pq,
                            )
                            .is_err()
                    {
                        continue;
                    }
                    candidates.push(CrossSeedCandidate {
                        manifest,
                        torrent_bytes: None,
                        remote_torrent: Some((client.clone(), entry.torrent_url)),
                    });
                }
            }
        }
    }

    let candidates_checked = candidates.len();
    let mut matches = Vec::new();
    let mut total_bytes_matched = 0u64;

    for CrossSeedCandidate {
        manifest,
        torrent_bytes: maybe_torrent_bytes,
        remote_torrent: maybe_remote_torrent,
    } in candidates
    {
        // Fast precheck: every non-empty file in manifest must have at least one local file of exact size
        if !manifest
            .files
            .iter()
            .filter(|f| f.size_bytes > 0)
            .all(|f| by_size.contains_key(&f.size_bytes))
        {
            continue;
        }

        let mut matched_files: Vec<(&str, PathBuf, u64)> = Vec::new();
        let mut all_matched = true;
        for mf in &manifest.files {
            if mf.size_bytes == 0 {
                continue;
            }
            let Some(size_candidates) = by_size.get(&mf.size_bytes) else {
                all_matched = false;
                break;
            };
            let mut found = None;
            for local_path in size_candidates {
                if let Ok(digest) = sha256_cached(local_path, &mut sha_cache).await {
                    if digest == mf.sha256 {
                        found = Some(local_path.clone());
                        break;
                    }
                }
            }
            if let Some(p) = found {
                matched_files.push((mf.path.as_str(), p, mf.size_bytes));
            } else {
                all_matched = false;
                break;
            }
        }
        if !all_matched {
            continue;
        }

        let mut linked = false;
        let mut zero_copy_hardlink = true;
        let mut staging_dir_out: Option<PathBuf> = None;
        let mut staged_torrent_out: Option<PathBuf> = None;
        if !opts.dry_run {
            let torrent_bytes = match maybe_torrent_bytes {
                Some(b) => Some(b),
                None => match maybe_remote_torrent {
                    Some((client, url)) => client.fetch_torrent(&url).await.ok(),
                    None => None,
                },
            };
            if let Some(tbytes) = torrent_bytes {
                let Ok(meta) = parse_torrent(&tbytes) else {
                    continue;
                };
                if meta.is_private
                    || meta.infohash_v2_hex().as_deref() != Some(manifest.infohash_v2.as_str())
                    || meta.name != manifest.torrent_name
                {
                    continue;
                }
                // SECURITY: Validate every relative path, reject duplicate paths, and require
                // exact (path, size) equality between `manifest.files` and `meta.files` before
                // touching disk (prevents path traversal or duplicate zero-byte path truncation
                // of hardlinked user model caches when `--allow-unverified` is passed).
                if !matched_files
                    .iter()
                    .all(|(rp, _, _)| crate::pack::valid_relative_path(rp))
                    || !manifest
                        .files
                        .iter()
                        .all(|mf| crate::pack::valid_relative_path(&mf.path))
                {
                    continue;
                }
                let mut seen_manifest_paths = std::collections::HashSet::new();
                let mut manifest_map: HashMap<&str, u64> = HashMap::new();
                let mut dup_path = false;
                for mf in &manifest.files {
                    if !seen_manifest_paths.insert(mf.path.as_str()) {
                        dup_path = true;
                        break;
                    }
                    manifest_map.insert(mf.path.as_str(), mf.size_bytes);
                }
                if dup_path
                    || manifest_map.len() != meta.files.len()
                    || !meta
                        .files
                        .iter()
                        .all(|tf| manifest_map.get(tf.path.as_str()) == Some(&tf.length))
                {
                    continue;
                }
                let tdir = BtConfig::torrents_dir(&opts.data_dir);
                // In `--daemon` mode, NEVER mutate the live daemon's `torrents/` or `data/`
                // directories without `.daemon.lock` (a live download could be writing `O_RDWR`
                // directly into a freshly hardlinked user cache file!). Stage privately under
                // `<data_dir>/cross-seed-staging/<ih>-<unique>/` and hand off via
                // `IpcRequest::ImportCrossSeed`.
                let mut stage_cleanup_guard: Option<StageCleanupGuard> = None;
                let (wdir, torrent_dst) = if opts.daemon_mode {
                    let stage_base = opts.data_dir.join("cross-seed-staging");
                    if fs::symlink_metadata(&stage_base).is_ok_and(|md| md.file_type().is_symlink())
                    {
                        return Err(BtError::InvalidPath(format!(
                            "refusing symlinked cross-seed staging base dir {}",
                            stage_base.display()
                        )));
                    }
                    let stage_root = stage_base.join(format!(
                        "{}-{}",
                        manifest.infohash_v2,
                        unique_stage_suffix()
                    ));
                    if fs::symlink_metadata(&stage_root).is_ok_and(|md| md.file_type().is_symlink())
                    {
                        return Err(BtError::InvalidPath(format!(
                            "refusing symlinked cross-seed staging dir {}",
                            stage_root.display()
                        )));
                    }
                    let sw = stage_root.join("weights");
                    crate::config::create_private_dir_all(&sw)?;
                    stage_cleanup_guard = Some(StageCleanupGuard::new(stage_root.clone()));
                    let st = stage_root.join(format!("{}.torrent", manifest.infohash_v2));
                    (sw, st)
                } else {
                    let wdir = BtConfig::archive_weight_dir(
                        &opts.data_dir,
                        &manifest.infohash_v2,
                        &meta.name,
                    );
                    fs::create_dir_all(&tdir)?;
                    fs::create_dir_all(&wdir)?;
                    if fs::symlink_metadata(&wdir).is_ok_and(|md| md.file_type().is_symlink()) {
                        return Err(BtError::InvalidPath(format!(
                            "refusing symlinked weight dir {}",
                            wdir.display()
                        )));
                    }
                    (wdir, tdir.join(format!("{}.torrent", manifest.infohash_v2)))
                };
                // SECURITY: Always re-wrap verbatim `raw_info` + `piece layers` with witness-signed
                // trackers & WebSeeds so an untrusted `.torrent` mirror cannot inject rogue trackers
                // or WebSeeds outside `info`.
                let safe_torrent = crate::swarm::build_synthetic_torrent(
                    &meta.raw_info,
                    &manifest.trackers,
                    &manifest.webseeds,
                    &meta.piece_layers,
                );
                crate::config::write_private_file(&torrent_dst, &safe_torrent)?;

                for (rel_path, src_path, expected_size) in &matched_files {
                    let dst = wdir.join(rel_path);
                    // Reject any intermediate or leaf symlink under wdir
                    let mut cur = wdir.clone();
                    for comp in rel_path.split('/') {
                        cur.push(comp);
                        if let Ok(md) = fs::symlink_metadata(&cur) {
                            if md.file_type().is_symlink() {
                                return Err(BtError::InvalidPath(format!(
                                    "refusing symlinked cross-seed target {}",
                                    cur.display()
                                )));
                            }
                        }
                    }
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if let Ok(md) = fs::symlink_metadata(&dst) {
                        // Keep existing file only if its exact size matches; otherwise replace it
                        // so a partial/corrupt leftover cannot break verification.
                        if md.is_file()
                            && md.len() == *expected_size
                            && sha256_cached(&dst, &mut sha_cache).await.ok().as_deref()
                                == manifest
                                    .files
                                    .iter()
                                    .find(|f| f.path == *rel_path)
                                    .map(|f| f.sha256.as_str())
                        {
                            continue;
                        }
                        let _ = fs::remove_file(&dst);
                    }
                    match fs::hard_link(src_path, &dst) {
                        Ok(()) => {}
                        Err(_) if opts.allow_copy_fallback => {
                            copy_file_atomic_nofollow(src_path, &dst)?;
                            zero_copy_hardlink = false;
                        }
                        Err(e) => {
                            return Err(BtError::Io(std::io::Error::other(format!(
                                "hardlink {} -> {} failed ({e}); use --allow-copy or put --data-dir on the same volume",
                                src_path.display(),
                                dst.display()
                            ))));
                        }
                    }
                }
                // Create empty files if any (verifying every path component against symlinks
                // and opening with O_NOFOLLOW to prevent TOCTOU symlink overwrite).
                for mf in &manifest.files {
                    if mf.size_bytes == 0 {
                        let mut cur = wdir.clone();
                        for comp in mf.path.split('/') {
                            cur.push(comp);
                            if let Ok(md) = fs::symlink_metadata(&cur) {
                                if md.file_type().is_symlink() {
                                    return Err(BtError::InvalidPath(format!(
                                        "refusing symlinked empty target {}",
                                        cur.display()
                                    )));
                                }
                            }
                        }
                        if let Some(parent) = cur.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        crate::storage::create_empty_file_unlinked_nofollow(&cur)?;
                    }
                }
                // Pre-populate fast-resume cache AND confirm full cryptographic verification
                let meta_for_state = meta.clone();
                let mut storage = crate::storage::TorrentStorage::open(&wdir, meta, &[])?;
                let _ = storage.verify_existing_on_disk()?;
                if !storage.is_complete() {
                    return Err(BtError::Integrity(format!(
                        "cross-seeded archive '{}' failed piece verification after linking",
                        manifest.torrent_name
                    )));
                }
                let _ = storage.save_fast_resume();
                // Persist into `state.json` under the exclusive data-dir lock held above ONLY in
                // offline mode; in `--daemon` mode, the running daemon owns `state.json` and
                // registers staged archives atomically via `IpcRequest::ImportCrossSeed`.
                if opts.daemon_mode {
                    if let Some(mut g) = stage_cleanup_guard.take() {
                        g.disarm();
                    }
                    staging_dir_out = Some(wdir);
                    staged_torrent_out = Some(torrent_dst);
                } else if let Ok(mut state) =
                    crate::daemon::PersistedDaemonState::load(&opts.data_dir)
                {
                    let entry = state
                        .archives
                        .entry(manifest.infohash_v2.clone())
                        .or_insert_with(|| crate::budget::ManagedArchive {
                            infohash_v2: manifest.infohash_v2.clone(),
                            infohash_v1: meta_for_state.infohash_v1_hex().unwrap_or_default(),
                            torrent_name: meta_for_state.name.clone(),
                            namespace: manifest.namespace.clone(),
                            name: manifest.name.clone(),
                            tag: manifest.tag.clone(),
                            total_bytes: manifest.total_bytes,
                            pinned: true,
                            delisted_remote: false,
                            adopted_at: chrono::Utc::now(),
                            bep44_record: None,
                            slice_files: Vec::new(),
                            scrubbed_at: None,
                            is_private: false,
                        });
                    entry.pinned = true;
                    if !entry.slice_files.is_empty() {
                        entry.slice_files.clear();
                        entry.total_bytes = manifest.total_bytes;
                    }
                    let _ = state.save(&opts.data_dir);
                }
                linked = true;
            }
        }

        total_bytes_matched = total_bytes_matched.saturating_add(manifest.total_bytes);
        matches.push(CrossSeedMatch {
            infohash_v2: manifest.infohash_v2.clone(),
            torrent_name: manifest.torrent_name.clone(),
            model: format!("{}/{}@{}", manifest.namespace, manifest.name, manifest.tag),
            namespace: (!manifest.namespace.is_empty()).then(|| manifest.namespace.clone()),
            name: (!manifest.name.is_empty()).then(|| manifest.name.clone()),
            tag: (!manifest.tag.is_empty()).then(|| manifest.tag.clone()),
            total_bytes: manifest.total_bytes,
            files_matched: matched_files.len(),
            linked,
            zero_copy_hardlink,
            source_paths: matched_files.into_iter().map(|(_, p, _)| p).collect(),
            staging_dir: staging_dir_out,
            staged_torrent: staged_torrent_out,
        });
    }

    Ok(CrossSeedReport {
        scanned_roots: opts.scan_roots.clone(),
        files_indexed,
        candidates_checked,
        matches,
        total_bytes_matched,
        dry_run: opts.dry_run,
    })
}

fn unique_stage_suffix() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!(
        "{}-{}-{:016x}",
        std::process::id(),
        seq,
        rand::random::<u64>()
    )
}

struct StageCleanupGuard {
    root: Option<PathBuf>,
}

impl StageCleanupGuard {
    fn new(root: PathBuf) -> Self {
        Self { root: Some(root) }
    }

    fn disarm(&mut self) {
        self.root = None;
    }
}

impl Drop for StageCleanupGuard {
    fn drop(&mut self) {
        if let Some(root) = self.root.take() {
            let _ = fs::remove_dir_all(root);
        }
    }
}

fn copy_file_atomic_nofollow(src: &Path, dst: &Path) -> Result<()> {
    let mut reader = crate::storage::open_read_nofollow(src)?;
    if !reader.metadata()?.is_file() {
        return Err(BtError::InvalidPath(format!(
            "refusing non-regular copy source {}",
            src.display()
        )));
    }
    let parent = dst
        .parent()
        .ok_or_else(|| BtError::InvalidPath("cross-seed target has no parent dir".into()))?;
    let tmp = parent.join(format!(".tmp-xseed-{:016x}", rand::random::<u64>()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut writer = opts.open(&tmp)?;
    if let Err(err) = std::io::copy(&mut reader, &mut writer) {
        drop(writer);
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(writer);
    if fs::symlink_metadata(dst).is_ok_and(|md| md.file_type().is_symlink()) {
        let _ = fs::remove_file(&tmp);
        return Err(BtError::InvalidPath(format!(
            "refusing symlinked cross-seed target {}",
            dst.display()
        )));
    }
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn has_potential_size_match(
    _entry: &SwarmCatalogEntry,
    by_size: &HashMap<u64, Vec<PathBuf>>,
) -> bool {
    !by_size.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{pack_path, ArchiveSource, PackOptions};
    use ed25519_dalek::SigningKey;

    #[tokio::test]
    async fn cross_seed_matches_local_cache_by_sha256_with_zero_copy_hardlinks() {
        let root = tempfile::tempdir().unwrap();
        let hf_cache = root.path().join("hf-cache");
        let manifests_dir = root.path().join("manifests");
        let bt_data = root.path().join("bt-data");
        fs::create_dir_all(&hf_cache).unwrap();
        fs::create_dir_all(&manifests_dir).unwrap();

        let weights = vec![0x5Cu8; 40_000];
        fs::write(hf_cache.join("config.json"), b"{\"model\":\"qwen\"}").unwrap();
        fs::write(hf_cache.join("model.gguf"), &weights).unwrap();

        let mut packed = pack_path(
            &hf_cache,
            &PackOptions {
                source: ArchiveSource::HuggingFace,
                namespace: "qwen".into(),
                name: "tiny".into(),
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        packed.manifest.sign_witness("w1", &key).unwrap();

        fs::write(
            manifests_dir.join("tiny.pipe.torrent"),
            &packed.torrent_bytes,
        )
        .unwrap();
        fs::write(
            manifests_dir.join("tiny.pipe.manifest.json"),
            serde_json::to_vec(&packed.manifest).unwrap(),
        )
        .unwrap();

        // Dry run first
        let dry = run_cross_seed(&CrossSeedOptions {
            scan_roots: vec![hf_cache.clone()],
            data_dir: bt_data.clone(),
            api_url: None,
            local_manifests_dir: Some(manifests_dir.clone()),
            witness_keys: vec![pk_hex.clone()],
            allow_unverified: false,
            dry_run: true,
            allow_copy_fallback: false,
            daemon_mode: false,
        })
        .await
        .unwrap();
        assert_eq!(dry.matches.len(), 1);
        assert!(!dry.matches[0].linked);

        // Real zero-copy hardlink cross-seed
        let live = run_cross_seed(&CrossSeedOptions {
            scan_roots: vec![hf_cache],
            data_dir: bt_data.clone(),
            api_url: None,
            local_manifests_dir: Some(manifests_dir),
            witness_keys: vec![pk_hex],
            allow_unverified: false,
            dry_run: false,
            allow_copy_fallback: false,
            daemon_mode: false,
        })
        .await
        .unwrap();
        assert_eq!(live.matches.len(), 1);
        assert!(live.matches[0].linked);
        assert!(live.matches[0].zero_copy_hardlink);

        let weight_dir =
            BtConfig::archive_weight_dir(&bt_data, &packed.manifest.infohash_v2, &packed.meta.name);
        let linked_weight = weight_dir.join("model.gguf");
        assert_eq!(fs::read(&linked_weight).unwrap(), weights);
        assert!(weight_dir.join(".pipe-bt-resume.json").exists());
    }

    #[tokio::test]
    async fn cross_seed_rejects_path_traversal_in_unverified_manifest() {
        let root = tempfile::tempdir().unwrap();
        let src_dir = root.path().join("src");
        let manifests_dir = root.path().join("manifests");
        let bt_data = root.path().join("bt");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&manifests_dir).unwrap();
        let weights = vec![0x42u8; 20 * 1024];
        fs::write(src_dir.join("model.gguf"), &weights).unwrap();

        let mut packed = pack_path(
            &src_dir,
            &PackOptions {
                namespace: "acme".into(),
                name: "tiny".into(),
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();
        // Tamper manifest with path traversal attempt
        packed.manifest.files[0].path = "../../escaped.gguf".into();
        fs::write(
            manifests_dir.join("evil.pipe.torrent"),
            &packed.torrent_bytes,
        )
        .unwrap();
        fs::write(
            manifests_dir.join("evil.pipe.manifest.json"),
            serde_json::to_vec(&packed.manifest).unwrap(),
        )
        .unwrap();

        let rep = run_cross_seed(&CrossSeedOptions {
            scan_roots: vec![src_dir],
            data_dir: bt_data.clone(),
            api_url: None,
            local_manifests_dir: Some(manifests_dir),
            witness_keys: Vec::new(),
            allow_unverified: true,
            dry_run: false,
            allow_copy_fallback: false,
            daemon_mode: false,
        })
        .await
        .unwrap();
        assert!(rep.matches.is_empty());
        assert!(!root.path().join("escaped.gguf").exists());
    }
}
