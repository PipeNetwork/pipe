use crate::error::{Result, SbpfError};
use crate::limits::{MAX_ELF_BYTES, MAX_NODE_DISK_CACHE_BYTES};
use crate::runtime::SbpfRuntime;
use ed25519_dalek::{Signer, SigningKey};
use pipe_pq::mldsa::{PqDetachedSignature, EDGE_ORIGIN_MLDSA_DOMAIN};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Notify};

pub const HDR_NODE_PUBKEY: &str = "x-pipe-node-pubkey";
pub const HDR_NODE_TS: &str = "x-pipe-node-ts";
pub const HDR_NODE_SIG: &str = "x-pipe-node-sig";
pub const HDR_NODE_PQ_PUBKEY: &str = "x-pipe-node-pq-pubkey";
pub const HDR_NODE_PQ_SIG: &str = "x-pipe-node-pq-sig";

#[derive(Clone)]
pub struct LazyElfLoaderOptions {
    pub api_url: String,
    pub cache_dir: PathBuf,
    pub node_key: Arc<SigningKey>,
    pub allow_loopback: bool,
    pub fetch_timeout: Duration,
    pub max_disk_cache_bytes: usize,
}

impl LazyElfLoaderOptions {
    pub fn new(api_url: String, cache_dir: PathBuf, node_key: Arc<SigningKey>) -> Self {
        Self {
            api_url,
            cache_dir,
            node_key,
            allow_loopback: false,
            fetch_timeout: Duration::from_secs(10),
            max_disk_cache_bytes: MAX_NODE_DISK_CACHE_BYTES,
        }
    }
}

/// Singleflight SHA-256-verified lazy ELF loader with bounded disk cache.
///
/// Fetches `GET /internal/solana/programs/blob/{sha256}` authenticated with the node's
/// Ed25519 + ML-DSA-65 identity headers (`x-pipe-node-*`).
pub struct LazyElfLoader {
    opts: LazyElfLoaderOptions,
    runtime: Arc<SbpfRuntime>,
    http: reqwest::Client,
    inflight: Mutex<HashMap<String, Arc<Notify>>>,
}

impl LazyElfLoader {
    pub fn new(opts: LazyElfLoaderOptions, runtime: Arc<SbpfRuntime>) -> Result<Self> {
        pipe_pq::tls::install_default();
        let http = reqwest::Client::builder()
            .timeout(opts.fetch_timeout)
            .build()
            .map_err(|e| SbpfError::BlobFetch(format!("init http client: {e}")))?;
        Ok(Self {
            opts,
            runtime,
            http,
            inflight: Mutex::new(HashMap::new()),
        })
    }

    pub fn runtime(&self) -> Arc<SbpfRuntime> {
        self.runtime.clone()
    }

    /// Ensure the verified sBPF module for `sha256` is loaded in `SbpfRuntime`.
    pub async fn ensure_loaded(&self, sha256: &str) -> Result<()> {
        let digest = validate_sha256_hex(sha256)?;
        if self.runtime.has_module(&digest) {
            return Ok(());
        }

        // Singleflight coalescing per digest so concurrent invokes don't stampede Lattice.
        loop {
            let (notify, is_leader) = {
                let mut map = self.inflight.lock().await;
                if let Some(existing) = map.get(&digest) {
                    (existing.clone(), false)
                } else {
                    let n = Arc::new(Notify::new());
                    map.insert(digest.clone(), n.clone());
                    (n, true)
                }
            };
            if !is_leader {
                notify.notified().await;
                if self.runtime.has_module(&digest) {
                    return Ok(());
                }
                continue;
            }
            let res = self.load_as_leader(&digest).await;
            {
                let mut map = self.inflight.lock().await;
                map.remove(&digest);
            }
            notify.notify_waiters();
            return res;
        }
    }

    async fn load_as_leader(&self, digest: &str) -> Result<()> {
        let path = self.opts.cache_dir.join(format!("{digest}.so"));
        if let Ok(bytes) = tokio::fs::read(&path).await {
            if self.runtime.load_module_verified(digest, &bytes).is_ok() {
                return Ok(());
            }
            let _ = tokio::fs::remove_file(&path).await;
        }

        let bytes = self.fetch_blob(digest).await?;
        self.runtime.load_module_verified(digest, &bytes)?;

        if self.opts.max_disk_cache_bytes >= bytes.len() {
            let _ = tokio::fs::create_dir_all(&self.opts.cache_dir).await;
            let tmp = self.opts.cache_dir.join(format!("{digest}.tmp"));
            if tokio::fs::write(&tmp, &bytes).await.is_ok() {
                let _ = tokio::fs::rename(&tmp, &path).await;
            }
        }
        Ok(())
    }

    async fn fetch_blob(&self, digest: &str) -> Result<Vec<u8>> {
        let base = self.opts.api_url.trim_end_matches('/');
        let req_path = format!("/internal/solana/programs/blob/{digest}");
        let url = format!("{base}{req_path}");
        if !self.opts.allow_loopback && url.starts_with("http://") {
            return Err(SbpfError::BlobFetch(
                "insecure HTTP blob URL refused outside loopback test mode".into(),
            ));
        }

        let ts_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let pubkey_hex = hex::encode(self.opts.node_key.verifying_key().to_bytes());
        let route_id = "solana-programs";
        let msg = format!("pipe-edge-origin-v1\n{pubkey_hex}\n{ts_unix}\n{route_id}\n{digest}");
        let sig_hex = hex::encode(self.opts.node_key.sign(msg.as_bytes()).to_bytes());

        let mut req = self
            .http
            .get(&url)
            .header(HDR_NODE_PUBKEY, &pubkey_hex)
            .header(HDR_NODE_TS, ts_unix.to_string())
            .header(HDR_NODE_SIG, &sig_hex);

        // Attach ML-DSA-65 post-quantum co-signature matching Lattice `verify_node_origin_headers`.
        if let Ok(pq) = PqDetachedSignature::sign_mldsa65_from_root(
            EDGE_ORIGIN_MLDSA_DOMAIN,
            &self.opts.node_key.to_bytes(),
            msg.as_bytes(),
        ) {
            req = req
                .header(HDR_NODE_PQ_PUBKEY, pq.pubkey_hex)
                .header(HDR_NODE_PQ_SIG, pq.signature_hex);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| SbpfError::BlobFetch(format!("GET {url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(SbpfError::BlobFetch(format!(
                "GET {url} returned HTTP {}",
                resp.status()
            )));
        }
        if let Some(cl) = resp.content_length() {
            if cl as usize > MAX_ELF_BYTES {
                return Err(SbpfError::ElfTooLarge {
                    actual: cl as usize,
                    max: MAX_ELF_BYTES,
                });
            }
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| SbpfError::BlobFetch(format!("read body: {e}")))?;
        if bytes.len() > MAX_ELF_BYTES {
            return Err(SbpfError::ElfTooLarge {
                actual: bytes.len(),
                max: MAX_ELF_BYTES,
            });
        }
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != digest {
            return Err(SbpfError::Sha256Mismatch {
                expected: digest.to_owned(),
                actual,
            });
        }
        Ok(bytes.to_vec())
    }
}

pub fn validate_sha256_hex(s: &str) -> Result<String> {
    let lower = s.trim().to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SbpfError::InvalidDigest(format!(
            "expected 64 lowercase hex chars, got length {}",
            s.len()
        )));
    }
    Ok(lower)
}
