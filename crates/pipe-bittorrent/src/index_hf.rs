//! Zero-disk streaming Hugging Face model indexer (`pipe bt index-hf`).
//!
//! Queries the Hugging Face Hub API at an exact Git commit SHA, streams every model file
//! directly over HTTPS through `StreamingFileHasher` in fixed RAM (~64 KiB chunks, zero
//! temporary files written to disk), and emits a deterministic `pipe-bt-v1` Hybrid v1+v2
//! `.torrent` + `ModelManifest` with HF resolve URLs as BEP-19 WebSeeds.

use crate::error::{BtError, Result};
use crate::manifest::DEFAULT_PIPE_TRACKERS;
use crate::merkle::StreamingFileHasher;
use crate::pack::{
    assemble_canonical_archive, is_excluded_packing_path, valid_relative_path, ArchiveSource,
    HashedFileEntry, PackOptions, PackedArchive, PackingProfile, MAX_MODEL_FILES,
};
use reqwest::{redirect::Policy, Client, Url};
use serde::Deserialize;
use std::net::IpAddr;
use std::time::Duration;

pub const DEFAULT_HF_BASE_URL: &str = "https://huggingface.co";
const MAX_HF_REDIRECTS: usize = 10;
const MAX_HF_META_BYTES: usize = 1024 * 1024;
const MAX_HF_TREE_PAGE_BYTES: usize = 16 * 1024 * 1024;
const HF_API_TIMEOUT: Duration = Duration::from_secs(30);
const HF_STREAM_CHUNK_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub struct IndexHfOptions {
    pub repo: String,
    pub revision: String,
    pub hf_base_url: String,
    pub hf_token: Option<String>,
    pub trackers: Vec<String>,
    pub extra_webseeds: Vec<String>,
    pub override_piece_length: Option<u64>,
    /// Canonical packing profile (defaults to cross-ecosystem Packing Standard v1.1 so Pipe,
    /// OpenFace, and PirateFace derive identical `infohash_v1` and `infohash_v2` independently).
    pub packing_profile: PackingProfile,
    pub progress: bool,
    /// Leave out files that can run code when loaded (pickle-family weights, Keras/HDF5, bundled
    /// code), so a repository that ships both `.safetensors` and `.bin` weights still yields a
    /// safe archive. On by default: the swarm catalog refuses unsafe archives at launch.
    pub skip_unsafe_files: bool,
}

impl IndexHfOptions {
    pub fn new(repo: impl Into<String>) -> Self {
        Self {
            repo: repo.into(),
            revision: "main".into(),
            hf_base_url: DEFAULT_HF_BASE_URL.into(),
            // Do not read ambient `HF_TOKEN` here: callers often override `hf_base_url` after
            // `new()`. `index_huggingface_repo` falls back to `HF_TOKEN` only when targeting the
            // default `https://huggingface.co` origin.
            hf_token: None,
            trackers: DEFAULT_PIPE_TRACKERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            extra_webseeds: Vec::new(),
            override_piece_length: None,
            packing_profile: PackingProfile::StandardV1_1,
            progress: false,
            skip_unsafe_files: true,
        }
    }
}

/// Weight formats that load without running code.
fn is_weight_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".safetensors",
        ".gguf",
        ".onnx",
        ".msgpack",
        ".tflite",
        ".mlmodel",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

#[derive(Deserialize)]
struct HfRepoMeta {
    sha: String,
}

#[derive(Deserialize)]
struct HfTreeEntry {
    #[serde(rename = "type")]
    entry_type: String,
    path: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    lfs: Option<HfLfsInfo>,
}

#[derive(Deserialize)]
struct HfLfsInfo {
    size: u64,
    #[serde(default)]
    oid: Option<String>,
}

/// Stream-index a Hugging Face repository into a canonical `pipe-bt-v1` `.torrent` and manifest
/// with zero bytes written to disk.
pub async fn index_huggingface_repo(opts: &IndexHfOptions) -> Result<PackedArchive> {
    let (org, repo_name) = parse_hf_repo_id(&opts.repo)?;
    let base = opts.hf_base_url.trim_end_matches('/');
    let base_parsed = Url::parse(base)
        .map_err(|e| BtError::WebSeed(format!("invalid hf_base_url '{base}': {e}")))?;
    let base_origin = crate::webseed::normalize_origin(&base_parsed)
        .ok_or_else(|| BtError::WebSeed(format!("hf_base_url missing host: '{base}'")))?;
    let allow_loopback = is_loopback_host(base_parsed.host_str().unwrap_or_default());
    validate_hf_url(&base_parsed, allow_loopback)?;
    let default_hf_origin = Url::parse(DEFAULT_HF_BASE_URL)
        .ok()
        .and_then(|u| crate::webseed::normalize_origin(&u));
    let explicit_token = opts
        .hf_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let effective_token = explicit_token.clone().or_else(|| {
        if default_hf_origin.as_deref() == Some(base_origin.as_str()) {
            std::env::var("HF_TOKEN")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        } else {
            None
        }
    });
    let client = build_hf_client(allow_loopback)?;

    // 1. Resolve exact 40-hex Git commit SHA so the archive is permanently pinned.
    let encoded_revision = encode_single_path_segment(&opts.revision);
    let meta_url = Url::parse(&format!(
        "{base}/api/models/{org}/{repo_name}/revision/{encoded_revision}",
    ))
    .map_err(|e| BtError::WebSeed(format!("invalid HF metadata URL: {e}")))?;
    let meta_resp = get_hf_with_safe_redirects(
        &client,
        meta_url.clone(),
        &base_origin,
        effective_token.as_deref(),
        allow_loopback,
        HF_API_TIMEOUT,
    )
    .await?;
    if !meta_resp.status().is_success() {
        return Err(BtError::Other(format!(
            "Hugging Face metadata request failed ({}): {meta_url}",
            meta_resp.status()
        )));
    }
    let meta_bytes = read_bounded_hf_body(meta_resp, MAX_HF_META_BYTES, HF_API_TIMEOUT).await?;
    let repo_meta: HfRepoMeta = serde_json::from_slice(&meta_bytes)?;
    let commit_sha = repo_meta.sha.trim().to_ascii_lowercase();
    if !matches!(commit_sha.len(), 40 | 64) || !commit_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BtError::Integrity(format!(
            "Hugging Face API returned invalid commit OID '{commit_sha}' (expected 40-hex SHA-1 or 64-hex SHA-256)"
        )));
    }

    // 2. Fetch recursive file tree at the pinned commit SHA (following RFC 8288 Link rel="next"
    //    pagination), filtering, deduplicating, and enforcing entry/file caps per page so a
    //    hostile mirror cannot accumulate unbounded JSON entries in RAM before checks run.
    const MAX_HF_TOTAL_TREE_ENTRIES: usize = 50_000;
    let mut next_tree_url = Some(format!(
        "{base}/api/models/{org}/{repo_name}/tree/{commit_sha}?recursive=true"
    ));
    let mut files: Vec<(String, u64, Option<String>)> = Vec::new();
    let mut seen_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut total_seen_entries = 0usize;
    let mut pages_fetched = 0usize;
    while let Some(tree_url) = next_tree_url.take() {
        pages_fetched += 1;
        if pages_fetched > 200 {
            return Err(BtError::InvalidTorrent(
                "Hugging Face tree pagination exceeded 200 pages".into(),
            ));
        }
        let parsed_tree_url = Url::parse(&tree_url)
            .map_err(|e| BtError::WebSeed(format!("invalid HF pagination URL: {e}")))?;
        if crate::webseed::normalize_origin(&parsed_tree_url).as_deref()
            != Some(base_origin.as_str())
        {
            return Err(BtError::WebSeed(format!(
                "refusing cross-origin Hugging Face Link rel=\"next\" pagination URL '{tree_url}'"
            )));
        }
        let tree_resp = get_hf_with_safe_redirects(
            &client,
            parsed_tree_url.clone(),
            &base_origin,
            effective_token.as_deref(),
            allow_loopback,
            HF_API_TIMEOUT,
        )
        .await?;
        if !tree_resp.status().is_success() {
            return Err(BtError::Other(format!(
                "Hugging Face tree request failed ({}): {tree_url}",
                tree_resp.status()
            )));
        }
        next_tree_url = tree_resp
            .headers()
            .get(reqwest::header::LINK)
            .and_then(|v| v.to_str().ok())
            .and_then(|h| parse_next_link_header(h, &parsed_tree_url));
        let page_bytes =
            read_bounded_hf_body(tree_resp, MAX_HF_TREE_PAGE_BYTES, HF_API_TIMEOUT).await?;
        let page_entries: Vec<HfTreeEntry> = serde_json::from_slice(&page_bytes)?;
        total_seen_entries = total_seen_entries.saturating_add(page_entries.len());
        if total_seen_entries > MAX_HF_TOTAL_TREE_ENTRIES {
            return Err(BtError::InvalidTorrent(format!(
                "Hugging Face tree exceeded {MAX_HF_TOTAL_TREE_ENTRIES} total entries"
            )));
        }
        for e in page_entries {
            if e.entry_type != "file" || is_excluded_packing_path(&e.path) {
                continue;
            }
            if !valid_relative_path(&e.path) {
                return Err(BtError::InvalidPath(format!(
                    "unsafe file path in Hugging Face repo: '{}'",
                    e.path
                )));
            }
            if !seen_paths.insert(e.path.clone()) {
                continue;
            }
            let (sz, lfs_oid) = match e.lfs {
                Some(l) => (l.size, l.oid),
                None => (e.size, None),
            };
            files.push((e.path, sz, lfs_oid));
            if files.len() > MAX_MODEL_FILES {
                return Err(BtError::InvalidTorrent(format!(
                    "model repository has more than {MAX_MODEL_FILES} files"
                )));
            }
        }
    }
    // Sort strictly by BEP-52 path-component byte order matching `info["file tree"]` DFS.
    files.sort_by(|a, b| crate::pack::cmp_bep52_path(&a.0, &b.0));

    if opts.skip_unsafe_files {
        let (unsafe_files, safe_files): (Vec<_>, Vec<_>) = files.into_iter().partition(|f| {
            !crate::manifest::SafetyAudit::inspect([f.0.as_str()])
                .status
                .is_safe()
        });
        if !unsafe_files.is_empty() && opts.progress {
            eprintln!(
                "leaving out {} file(s) that can run code when loaded: {}",
                unsafe_files.len(),
                unsafe_files
                    .iter()
                    .map(|f| f.0.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        files = safe_files;
        if !unsafe_files.is_empty() && files.iter().all(|f| !is_weight_file(&f.0)) {
            return Err(BtError::InvalidTorrent(format!(
                "Hugging Face repo '{org}/{repo_name}@{commit_sha}' has no weights in a safe format (only {}); pass --include-unsafe-files to index it anyway",
                unsafe_files.iter().map(|f| f.0.as_str()).collect::<Vec<_>>().join(", ")
            )));
        }
    }

    if files.is_empty() {
        return Err(BtError::InvalidTorrent(format!(
            "Hugging Face repo '{org}/{repo_name}@{commit_sha}' has no packable files"
        )));
    }
    if files.len() > MAX_MODEL_FILES {
        return Err(BtError::InvalidTorrent(format!(
            "Hugging Face repo exceeds {MAX_MODEL_FILES} files"
        )));
    }

    let total_bytes: u64 = files
        .iter()
        .try_fold(0u64, |acc, (_, sz, _)| acc.checked_add(*sz))
        .ok_or_else(|| {
            BtError::InvalidTorrent("Hugging Face repository total size overflows u64".into())
        })?;
    let piece_length = opts
        .override_piece_length
        .unwrap_or_else(|| opts.packing_profile.piece_length(total_bytes));
    let total_pieces = files
        .iter()
        .try_fold(0u64, |acc, (_, sz, _)| {
            acc.checked_add(sz.div_ceil(piece_length.max(1)))
        })
        .ok_or_else(|| {
            BtError::InvalidTorrent("Hugging Face repository piece count overflows u64".into())
        })?;
    if total_pieces > crate::pack::MAX_TORRENT_PIECES as u64 {
        return Err(BtError::InvalidTorrent(format!(
            "Hugging Face repository exceeds maximum piece count ({} > {})",
            total_pieces,
            crate::pack::MAX_TORRENT_PIECES
        )));
    }
    let total_files = files.len();
    let non_empty_last = files.iter().rposition(|(_, sz, _)| *sz > 0);
    let profile = opts.packing_profile;

    // 3. Stream up to 4 model files concurrently in fixed RAM chunks through StreamingFileHasher
    //    (zero disk writes) with exponential-backoff retry, preserving exact deterministic BEP-52
    //    `files` order for canonical `.torrent` assembly.
    let stream_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let stream_futs = files.into_iter().enumerate().map(
        |(idx, (rel_path, expected_size, expected_lfs_sha256))| {
            let sem = stream_sem.clone();
            let client = client.clone();
            let base = base.to_owned();
            let base_origin = base_origin.clone();
            let org = org.to_owned();
            let repo_name = repo_name.to_owned();
            let commit_sha = commit_sha.clone();
            let hf_token = effective_token.clone();
            let progress = opts.progress;
            let pad_final =
                profile.should_pad_file(total_files, idx, expected_size, non_empty_last);
            async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| BtError::WebSeed("index-hf semaphore closed".into()))?;
                if progress {
                    eprintln!("Streaming {org}/{repo_name}/{rel_path} ({expected_size} bytes)");
                }
                let encoded_rel = crate::webseed::encode_url_path_segments(&rel_path);
                let file_url =
                    format!("{base}/{org}/{repo_name}/resolve/{commit_sha}/{encoded_rel}");
                let parsed_file_url = Url::parse(&file_url).map_err(|e| {
                    BtError::WebSeed(format!("invalid HF file URL '{file_url}': {e}"))
                })?;

                let mut last_err = None;
                let mut final_hash = None;
                for attempt in 0..3u32 {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_millis(500 * (1u64 << (attempt - 1))))
                            .await;
                    }
                    match stream_one_hf_file(
                        &client,
                        parsed_file_url.clone(),
                        &base_origin,
                        hf_token.as_deref(),
                        allow_loopback,
                        &rel_path,
                        &file_url,
                        piece_length,
                        pad_final,
                        expected_size,
                        expected_lfs_sha256.as_deref(),
                    )
                    .await
                    {
                        Ok(h) => {
                            final_hash = Some(h);
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                        }
                    }
                }
                let hash = match final_hash {
                    Some(h) => h,
                    None => {
                        return Err(
                            last_err.unwrap_or_else(|| BtError::WebSeed("stream failed".into()))
                        )
                    }
                };
                Ok::<HashedFileEntry, BtError>(HashedFileEntry {
                    path: rel_path,
                    hash,
                })
            }
        },
    );
    let hashed_entries = futures_util::future::try_join_all(stream_futs).await?;

    let mut webseeds = vec![format!("{base}/{org}/{repo_name}/resolve/{commit_sha}/")];
    for ws in &opts.extra_webseeds {
        if !webseeds.contains(ws) {
            webseeds.push(ws.clone());
        }
    }

    let pack_opts = PackOptions {
        source: ArchiveSource::HuggingFace,
        namespace: org.to_owned(),
        name: repo_name.to_owned(),
        tag: opts.revision.clone(),
        revision: Some(commit_sha),
        trackers: opts.trackers.clone(),
        webseeds,
        dereference_symlinks: false,
        override_piece_length: Some(piece_length),
        packing_profile: opts.packing_profile,
        override_torrent_name: None,
        private: false,
    };
    assemble_canonical_archive(hashed_entries, piece_length, &pack_opts)
}

fn is_valid_hf_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_hf_repo_id(repo: &str) -> Result<(&str, &str)> {
    let trimmed = repo.trim().trim_matches('/');
    let (org, name) = trimmed.split_once('/').ok_or_else(|| {
        BtError::InvalidPath(format!(
            "Hugging Face repository must be 'org/repo', got '{repo}'"
        ))
    })?;
    if !is_valid_hf_ident(org) || !is_valid_hf_ident(name) {
        return Err(BtError::InvalidPath(format!(
            "invalid Hugging Face repository '{repo}'"
        )));
    }
    Ok((org, name))
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    matches!(
        clean.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    ) || clean.to_ascii_lowercase().ends_with(".localhost")
        || clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_hf_url(url: &Url, allow_loopback: bool) -> Result<()> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(BtError::WebSeed(
            "Hugging Face URL must not embed credentials".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| BtError::WebSeed("Hugging Face URL missing host".into()))?;
    let host_clean = host.trim_matches(|c| c == '[' || c == ']');
    let host_lower = host_clean.trim_end_matches('.').to_ascii_lowercase();
    let loopback = is_loopback_host(host_clean);
    if url.scheme() != "https" && !(allow_loopback && url.scheme() == "http" && loopback) {
        return Err(BtError::WebSeed(format!(
            "refusing insecure Hugging Face URL scheme '{}' for '{host}'",
            url.scheme()
        )));
    }
    if host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || (!allow_loopback && (host_lower == "localhost" || host_lower.ends_with(".localhost")))
    {
        return Err(BtError::WebSeed(format!(
            "refusing internal Hugging Face host '{host}'"
        )));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if !(allow_loopback && ip.is_loopback()) && crate::webseed::is_non_public_ip(ip) {
            return Err(BtError::WebSeed(format!(
                "refusing non-public Hugging Face redirect/host IP {ip}"
            )));
        }
    }
    Ok(())
}

fn encode_single_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn build_hf_client(allow_loopback: bool) -> Result<Client> {
    pipe_pq::tls::install_default();
    // SECURITY: Disable automatic redirects so every redirect hop is re-validated against
    // HTTPS-only, non-public/metadata IP SSRF guards, public DNS resolution, and origin-scoped HF_TOKEN.
    let mut builder = Client::builder()
        .user_agent(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION")))
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(15));
    if allow_loopback {
        builder = builder.dns_resolver(std::sync::Arc::new(
            crate::webseed::LoopbackOrPublicDnsResolver,
        ));
    } else {
        builder = builder.dns_resolver(std::sync::Arc::new(crate::webseed::PublicDnsResolver));
    }
    Ok(builder.build()?)
}

async fn get_hf_with_safe_redirects(
    client: &Client,
    initial_url: Url,
    base_origin: &str,
    hf_token: Option<&str>,
    allow_loopback: bool,
    hop_timeout: Duration,
) -> Result<reqwest::Response> {
    let mut current = initial_url;
    for _ in 0..=MAX_HF_REDIRECTS {
        validate_hf_url(&current, allow_loopback)?;
        let attach_token =
            crate::webseed::normalize_origin(&current).as_deref() == Some(base_origin);
        let mut req = client.get(current.clone());
        if attach_token {
            if let Some(tok) = hf_token.filter(|t| !t.trim().is_empty()) {
                req = req.bearer_auth(tok.trim());
            }
        }
        let resp = tokio::time::timeout(hop_timeout, req.send())
            .await
            .map_err(|_| {
                BtError::WebSeed(format!("Hugging Face request timed out: {current}"))
            })??;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    BtError::WebSeed("Hugging Face redirect missing Location header".into())
                })?;
            let next = current
                .join(loc)
                .map_err(|e| BtError::WebSeed(format!("invalid Hugging Face redirect URL: {e}")))?;
            if current.scheme() == "https" && next.scheme() != "https" {
                return Err(BtError::WebSeed(
                    "refusing HTTPS to HTTP downgrade redirect".into(),
                ));
            }
            validate_hf_url(&next, allow_loopback)?;
            current = next;
            continue;
        }
        return Ok(resp);
    }
    Err(BtError::WebSeed("too many Hugging Face redirects".into()))
}

async fn read_bounded_hf_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(BtError::WebSeed(format!(
                "Hugging Face API response Content-Length {cl} exceeds limit of {max_bytes} bytes"
            )));
        }
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut out = Vec::new();
    while let Some(chunk) = {
        let rem = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or_else(|| BtError::WebSeed("Hugging Face API body timed out".into()))?;
        tokio::time::timeout(rem, resp.chunk())
            .await
            .map_err(|_| BtError::WebSeed("Hugging Face API body timed out".into()))??
    } {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BtError::WebSeed(format!(
                "Hugging Face API response body exceeded limit of {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn stream_one_hf_file(
    client: &Client,
    file_url_parsed: Url,
    base_origin: &str,
    hf_token: Option<&str>,
    allow_loopback: bool,
    rel_path: &str,
    file_url: &str,
    piece_length: u64,
    pad_final: bool,
    expected_size: u64,
    expected_lfs_sha256: Option<&str>,
) -> Result<crate::merkle::FileHashResult> {
    let mut resp = get_hf_with_safe_redirects(
        client,
        file_url_parsed,
        base_origin,
        hf_token,
        allow_loopback,
        HF_API_TIMEOUT,
    )
    .await?;
    if !resp.status().is_success() {
        return Err(BtError::WebSeed(format!(
            "failed streaming '{rel_path}' ({}): {file_url}",
            resp.status()
        )));
    }
    let mut hasher = StreamingFileHasher::new(piece_length)?;
    let mut streamed: u64 = 0;
    while let Some(chunk) = tokio::time::timeout(HF_STREAM_CHUNK_TIMEOUT, resp.chunk())
        .await
        .map_err(|_| BtError::WebSeed(format!("timed out streaming '{rel_path}'")))??
    {
        streamed = streamed.saturating_add(chunk.len() as u64);
        // Enforce strict byte cap during streaming (including expected_size == 0) so an endless
        // upstream stream cannot OOM the indexer or corrupt hybrid v1 `.pad` alignment.
        if streamed > expected_size {
            return Err(BtError::Integrity(format!(
                "streamed response for '{rel_path}' exceeded expected size {expected_size}"
            )));
        }
        hasher.update(&chunk);
    }
    let hash = hasher.finalize(pad_final);
    if hash.size_bytes != expected_size {
        return Err(BtError::Integrity(format!(
            "streamed size mismatch for '{rel_path}': expected {expected_size}, got {}",
            hash.size_bytes
        )));
    }
    if let Some(oid) = expected_lfs_sha256 {
        let clean_oid = oid.trim().to_ascii_lowercase();
        if clean_oid.len() != 64 || !clean_oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BtError::Integrity(format!(
                "refusing non-SHA-256 LFS OID '{clean_oid}' for '{rel_path}'"
            )));
        }
        if hash.sha256_hex != clean_oid {
            return Err(BtError::Integrity(format!(
                "LFS SHA-256 mismatch for '{rel_path}': expected {clean_oid}, got {}",
                hash.sha256_hex
            )));
        }
    }
    Ok(hash)
}

pub(crate) fn parse_next_link_header(header_val: &str, base_url: &Url) -> Option<String> {
    for part in header_val.split(',') {
        let mut segments = part.split(';').map(str::trim);
        let url_part = segments.next()?;
        if segments
            .any(|s| s.eq_ignore_ascii_case("rel=\"next\"") || s.eq_ignore_ascii_case("rel=next"))
        {
            let trimmed = url_part.trim_start_matches('<').trim_end_matches('>');
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(resolved) = base_url.join(trimmed) {
                if matches!(resolved.scheme(), "http" | "https") {
                    return Some(resolved.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn mock_hf_repo(
        server: &MockServer,
        repo: &str,
        commit: &str,
        files: &[(&str, Vec<u8>)],
    ) {
        Mock::given(method("GET"))
            .and(path(format!("/api/models/{repo}/revision/main")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha": commit})),
            )
            .mount(server)
            .await;
        let tree: Vec<_> = files
            .iter()
            .map(|(p, b)| serde_json::json!({"type": "file", "path": p, "size": b.len()}))
            .collect();
        Mock::given(method("GET"))
            .and(path(format!("/api/models/{repo}/tree/{commit}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(tree))
            .mount(server)
            .await;
        for (p, b) in files {
            Mock::given(method("GET"))
                .and(path(format!("/{repo}/resolve/{commit}/{p}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b.clone()))
                .mount(server)
                .await;
        }
    }

    #[tokio::test]
    async fn indexing_leaves_out_files_that_can_run_code_unless_asked_to_keep_them() {
        let server = MockServer::start().await;
        let commit = "b19a35458c7011223344556677889900aabbccdd";
        mock_hf_repo(
            &server,
            "Org/Mixed",
            commit,
            &[
                ("config.json", b"{}".to_vec()),
                ("model.safetensors", vec![0x11; 40 * 1024]),
                ("pytorch_model.bin", vec![0x80; 40 * 1024]),
                ("modeling_custom.py", b"import os".to_vec()),
            ],
        )
        .await;
        let mut opts = IndexHfOptions::new("Org/Mixed");
        opts.hf_base_url = server.uri();
        opts.override_piece_length = Some(32 * 1024);
        let archive = index_huggingface_repo(&opts).await.unwrap();
        let paths: Vec<_> = archive.meta.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["config.json", "model.safetensors"]);
        assert!(archive.manifest.safety.status.is_safe());

        opts.skip_unsafe_files = false;
        let archive = index_huggingface_repo(&opts).await.unwrap();
        assert_eq!(archive.meta.files.len(), 4);
        assert_eq!(
            archive.manifest.safety.status,
            crate::manifest::SafetyStatus::CautionPickleAndCode
        );

        mock_hf_repo(
            &server,
            "Org/PickleOnly",
            commit,
            &[
                ("config.json", b"{}".to_vec()),
                ("pytorch_model.bin", vec![0x80; 1024]),
            ],
        )
        .await;
        let mut opts = IndexHfOptions::new("Org/PickleOnly");
        opts.hf_base_url = server.uri();
        let err = index_huggingface_repo(&opts).await.unwrap_err().to_string();
        assert!(err.contains("no weights in a safe format"), "{err}");
    }

    #[tokio::test]
    async fn streams_hf_repo_with_zero_disk_and_exact_determinism() {
        let server = MockServer::start().await;
        let commit = "a09a35458c7011223344556677889900aabbccdd";
        let config_bytes = br#"{"model_type":"qwen3"}"#.to_vec();
        let weight_bytes = vec![0x5Au8; 48 * 1024];

        Mock::given(method("GET"))
            .and(path("/api/models/Qwen/Tiny/revision/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha": commit})),
            )
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(format!("/api/models/Qwen/Tiny/tree/{commit}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"type": "file", "path": "config.json", "size": config_bytes.len()},
                {"type": "file", "path": "model.gguf", "size": weight_bytes.len(), "lfs": {"size": weight_bytes.len()}},
                {"type": "file", "path": ".gitattributes", "size": 10}
            ])))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(format!("/Qwen/Tiny/resolve/{commit}/config.json")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(config_bytes.clone()))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(format!("/Qwen/Tiny/resolve/{commit}/model.gguf")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(weight_bytes.clone()))
            .mount(&server)
            .await;

        let mut opts = IndexHfOptions::new("Qwen/Tiny");
        opts.hf_base_url = server.uri();
        opts.override_piece_length = Some(32 * 1024);

        let archive = index_huggingface_repo(&opts).await.unwrap();
        assert_eq!(archive.meta.name, "Qwen--Tiny@a09a35458c70");
        assert_eq!(archive.manifest.canonical_spec, "openface.packing.v1.1");
        assert_eq!(archive.meta.files.len(), 2);
        assert_eq!(
            archive.manifest.webseeds[0],
            format!("{}/Qwen/Tiny/resolve/{commit}/", server.uri())
        );
        assert!(archive.manifest.safety.status.is_safe());

        // Legacy pipe-bt-v1 profile remains explicitly selectable for backward compatibility.
        let mut legacy_opts = opts.clone();
        legacy_opts.packing_profile = PackingProfile::PipeBtV1;
        let legacy_archive = index_huggingface_repo(&legacy_opts).await.unwrap();
        assert_eq!(legacy_archive.meta.name, "pipe-hf--qwen--tiny@a09a35458c70");
        assert_eq!(legacy_archive.manifest.canonical_spec, "pipe-bt-v1");

        // Compare against local pack of identical files -> must yield identical infohash_v2!
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("config.json"), &config_bytes).unwrap();
        std::fs::write(tmp.path().join("model.gguf"), &weight_bytes).unwrap();
        let local = crate::pack::pack_path(
            tmp.path(),
            &PackOptions {
                source: ArchiveSource::HuggingFace,
                namespace: "Qwen".into(),
                name: "Tiny".into(),
                tag: "main".into(),
                revision: Some(commit.into()),
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert_eq!(archive.meta.infohash_v2, local.meta.infohash_v2);
        assert_eq!(archive.meta.infohash_v1, local.meta.infohash_v1);
    }

    #[tokio::test]
    async fn follows_link_next_pagination_and_lfs_302_redirect() {
        let server = MockServer::start().await;
        let commit = "beef000011112222333344445555666677778888";
        let f1 = b"{\"ok\":true}".to_vec();
        let f2 = vec![0x44u8; 20_000];

        Mock::given(method("GET"))
            .and(path("/api/models/Org/Paged/revision/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha": commit})),
            )
            .mount(&server)
            .await;

        let next_url = format!("{}/api/models/Org/Paged/tree-page-2", server.uri());
        Mock::given(method("GET"))
            .and(path(format!("/api/models/Org/Paged/tree/{commit}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Link", format!("<{next_url}>; rel=\"next\""))
                    .set_body_json(serde_json::json!([
                        {"type": "file", "path": "config.json", "size": f1.len()}
                    ])),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/models/Org/Paged/tree-page-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"type": "file", "path": "weights.gguf", "size": f2.len(), "lfs": {"size": f2.len()}}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/Org/Paged/resolve/{commit}/config.json")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(f1))
            .mount(&server)
            .await;
        // Simulate HF LFS 302 redirect to CDN blob URL
        Mock::given(method("GET"))
            .and(path(format!("/Org/Paged/resolve/{commit}/weights.gguf")))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/cdn/weights-blob", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/cdn/weights-blob"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(f2))
            .mount(&server)
            .await;

        let mut opts = IndexHfOptions::new("Org/Paged");
        opts.hf_base_url = server.uri();
        let archive = index_huggingface_repo(&opts).await.unwrap();
        assert_eq!(archive.meta.files.len(), 2);
        assert_eq!(archive.meta.files[0].path, "config.json");
        assert_eq!(archive.meta.files[1].path, "weights.gguf");
    }

    #[tokio::test]
    async fn rejects_cross_origin_link_next_pagination_to_protect_hf_token() {
        let server = MockServer::start().await;
        let commit = "cafe000011112222333344445555666677778888";
        Mock::given(method("GET"))
            .and(path("/api/models/Org/Trap/revision/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha": commit})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/models/Org/Trap/tree/{commit}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Link", "<https://evil.example/steal-token>; rel=\"next\"")
                    .set_body_json(serde_json::json!([
                        {"type": "file", "path": "config.json", "size": 10}
                    ])),
            )
            .mount(&server)
            .await;

        let mut opts = IndexHfOptions::new("Org/Trap");
        opts.hf_base_url = server.uri();
        opts.hf_token = Some("hf_secret_do_not_leak".into());
        let err = index_huggingface_repo(&opts)
            .await
            .expect_err("cross-origin Link rel=next must be rejected");
        assert!(
            err.to_string().contains("cross-origin"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn rejects_ssrf_redirects_and_oversized_metadata_responses() {
        // 1. URL validation blocks metadata/private IPs, HTTP downgrades, credentials, internal hosts
        assert!(validate_hf_url(
            &Url::parse("https://169.254.169.254/latest/meta-data/").unwrap(),
            false
        )
        .is_err());
        assert!(validate_hf_url(&Url::parse("https://10.0.0.5/api").unwrap(), false).is_err());
        assert!(validate_hf_url(&Url::parse("https://127.0.0.1/api").unwrap(), false).is_err());
        assert!(validate_hf_url(&Url::parse("http://huggingface.co/api").unwrap(), false).is_err());
        assert!(validate_hf_url(
            &Url::parse("https://u:p@huggingface.co/api").unwrap(),
            false
        )
        .is_err());
        assert!(validate_hf_url(&Url::parse("https://router.local/api").unwrap(), false).is_err());
        assert!(validate_hf_url(&Url::parse("https://huggingface.co/api").unwrap(), false).is_ok());

        // 2. Live 302 redirect to AWS metadata IP MUST be refused even from loopback test server
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/models/Org/Ssrf/revision/main"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "https://169.254.169.254/latest/meta-data/"),
            )
            .mount(&server)
            .await;
        let mut opts = IndexHfOptions::new("Org/Ssrf");
        opts.hf_base_url = server.uri();
        let err = index_huggingface_repo(&opts)
            .await
            .expect_err("302 redirect to cloud metadata IP must be rejected");
        assert!(
            err.to_string().contains("non-public"),
            "unexpected SSRF error: {err}"
        );

        // 3. Oversized > 1 MiB metadata JSON response MUST be rejected before deserializing
        Mock::given(method("GET"))
            .and(path("/api/models/Org/Huge/revision/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_HF_META_BYTES + 128]),
            )
            .mount(&server)
            .await;
        let mut opts_huge = IndexHfOptions::new("Org/Huge");
        opts_huge.hf_base_url = server.uri();
        let err_huge = index_huggingface_repo(&opts_huge)
            .await
            .expect_err("oversized metadata JSON must be rejected");
        assert!(
            err_huge.to_string().contains("exceeds limit")
                || err_huge.to_string().contains("exceeded limit"),
            "unexpected size error: {err_huge}"
        );
    }

    #[tokio::test]
    async fn accepts_git_sha256_commit_oid_and_rejects_non_sha256_lfs_oid() {
        use sha2::{Digest, Sha256};

        let server = MockServer::start().await;
        let sha256_commit = "a1b2c3d4".repeat(8); // 64-hex Git SHA-256 commit OID
        let weights = vec![0x5Au8; 4096];
        let weights_sha256 = hex::encode(Sha256::digest(&weights));

        // 1. Valid 64-hex Git SHA-256 commit OID + matching 64-hex LFS SHA-256 OID succeeds
        Mock::given(method("GET"))
            .and(path("/api/models/Org/GitSha256/revision/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha": sha256_commit})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/models/Org/GitSha256/tree/{sha256_commit}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "type": "file",
                    "path": "model.gguf",
                    "size": weights.len(),
                    "lfs": { "size": weights.len(), "oid": weights_sha256 }
                }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/Org/GitSha256/resolve/{sha256_commit}/model.gguf"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(weights.clone()))
            .mount(&server)
            .await;

        let mut opts = IndexHfOptions::new("Org/GitSha256");
        opts.hf_base_url = server.uri();
        let archive = index_huggingface_repo(&opts).await.unwrap();
        assert_eq!(archive.manifest.revision, sha256_commit);
        assert_eq!(archive.manifest.files.len(), 1);
        assert_eq!(archive.manifest.files[0].sha256, weights_sha256);

        // 2. Non-SHA-256 (40-hex SHA-1) LFS OID MUST fail closed
        Mock::given(method("GET"))
            .and(path("/api/models/Org/BadLfsOid/revision/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha": sha256_commit})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/models/Org/BadLfsOid/tree/{sha256_commit}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "type": "file",
                    "path": "model.gguf",
                    "size": weights.len(),
                    "lfs": { "size": weights.len(), "oid": "0123456789abcdef0123456789abcdef01234567" }
                }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/Org/BadLfsOid/resolve/{sha256_commit}/model.gguf"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(weights.clone()))
            .mount(&server)
            .await;

        let mut bad_opts = IndexHfOptions::new("Org/BadLfsOid");
        bad_opts.hf_base_url = server.uri();
        let err = index_huggingface_repo(&bad_opts)
            .await
            .expect_err("40-hex SHA-1 LFS OID must fail closed");
        assert!(
            err.to_string().contains("SHA-256") || err.to_string().contains("LFS"),
            "unexpected error for non-SHA-256 LFS OID: {err}"
        );

        // 3. Mismatched 64-hex LFS SHA-256 OID MUST fail closed
        let wrong_sha256 = "ff".repeat(32);
        Mock::given(method("GET"))
            .and(path("/api/models/Org/TamperedLfs/revision/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha": sha256_commit})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/models/Org/TamperedLfs/tree/{sha256_commit}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "type": "file",
                    "path": "model.gguf",
                    "size": weights.len(),
                    "lfs": { "size": weights.len(), "oid": wrong_sha256 }
                }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/Org/TamperedLfs/resolve/{sha256_commit}/model.gguf"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(weights))
            .mount(&server)
            .await;

        let mut tamper_opts = IndexHfOptions::new("Org/TamperedLfs");
        tamper_opts.hf_base_url = server.uri();
        let err_tamper = index_huggingface_repo(&tamper_opts)
            .await
            .expect_err("mismatched LFS SHA-256 must fail closed");
        assert!(
            err_tamper.to_string().contains("mismatch"),
            "unexpected error for tampered LFS bytes: {err_tamper}"
        );
    }

    #[test]
    fn parse_hf_repo_id_rejects_path_traversal_and_url_injection() {
        assert_eq!(
            parse_hf_repo_id("Qwen/Qwen2.5-7B_Instruct").unwrap(),
            ("Qwen", "Qwen2.5-7B_Instruct")
        );
        for bad in [
            "Org/../whoami",
            "../etc/passwd",
            "Org/..",
            "./Model",
            "Org/Model?extra=1",
            "Org/Model#frag",
            "Org/Model name",
            "Org/Model%2f..%2fadmin",
        ] {
            assert!(
                parse_hf_repo_id(bad).is_err(),
                "parse_hf_repo_id must reject unsafe repo id: {bad}"
            );
        }
    }
}
