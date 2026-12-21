//! Pipe BitTorrent (`pipe bt`) CLI commands for public open-weight models.
//!
//! Runs completely independently of Pipe credentials/login (except explicit opt-in
//! `--link-account` or `--submit`), storing all weights and state in an isolated
//! data directory (`dirs::data_local_dir()/pipe/bt` or `--data-dir`).

use crate::{auth::ControlClient, config::ConfigStore, output};
use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use indicatif::{ProgressBar, ProgressStyle};
use pipe_bittorrent::{
    budget::measure_disk_headroom,
    catalog::{CatalogClient, SwarmLeaseOutcome, SwarmLeaseResponse},
    config::{
        acquire_data_dir_lock, default_data_dir, format_bytes, load_or_create_node_key,
        parse_byte_size, AdoptionStrategy, BtConfig, StoredSwarmLease, DEFAULT_DAEMON_DOWNLOAD_BPS,
        DEFAULT_DAEMON_UPLOAD_BPS, DEFAULT_LISTEN_PORT, DEFAULT_PULL_SEED_UPLOAD_BPS,
    },
    cross_seed::{discover_default_model_caches, run_cross_seed, CrossSeedOptions},
    daemon::{
        handoff_archive_to_daemon, pull_archive, PersistedDaemonState, PullOptions, SeederDaemon,
        SeederRunOptions,
    },
    dht::{DhtNode, DEFAULT_DHT_BOOTSTRAP},
    hf_proxy::{run_hf_proxy, HfProxyOptions},
    index_hf::{index_huggingface_repo, IndexHfOptions},
    ipc::{ipc_endpoint_display, send_ipc_request, IpcRequest, IpcResponse},
    manifest::{ModelManifest, DEFAULT_PIPE_TRACKERS},
    pack::{pack_path, verify_local_archive_with_pq, ArchiveSource, PackOptions, PackingProfile},
    peer_tls::{parse_allowed_peer_pubkeys, PeerEncryptionMode},
    swarm::{SwarmConfig, SwarmNode},
    tracker::TrackerEvent,
    webseed::WebSeedLease,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use uuid::Uuid;

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Interactive (or --no-input) setup wizard that measures free disk space and writes bt-config.json.
    Init(InitArgs),
    /// Run the foreground BitTorrent seeder daemon delegating storage and bandwidth for public models.
    Seed(Box<SeedArgs>),
    /// Pull a public open-weight model via P2P + BEP-19 WebSeed fallback (no login required).
    Pull(Box<PullArgs>),
    /// One-command P2P model sharing: pack a local model file/directory and immediately seed it
    /// (handing off to a running local daemon for public shares, or seeding privately with PQ TLS 1.3).
    Share(Box<ShareArgs>),
    /// Deterministically pack a local model directory or .gguf file into a canonical pipe-bt-v1 .torrent + manifest.
    Pack(PackArgs),
    /// Verify a local model directory offline against a .torrent, manifest, and optional Ed25519 witness keys.
    Verify(VerifyArgs),
    /// Zero-disk streaming indexer for a Hugging Face open-weight repository (~64 MiB RAM).
    IndexHf(IndexHfArgs),
    /// Inspect status, storage budget, peers, and active swarms of the local seeder daemon.
    Status {
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
        /// Exit non-zero unless the local seeder daemon is actively running and responding on IPC.
        #[arg(long)]
        require_running: bool,
    },
    /// Pin a model (`namespace/name[@tag]`, infohash, or local `.torrent`) so the seeder never evicts it.
    Pin {
        target: String,
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Remove a pin from a managed archive so it becomes eligible for rebalancing or pruning.
    Unpin {
        id: String,
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Delete unpinned (or `--delisted`) archives from local seeder storage to reclaim disk space.
    Prune {
        /// Only remove archives that were delisted remotely from the Pipe catalog.
        #[arg(long)]
        delisted: bool,
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Hash an archive's files on disk again now (or every archive's) and fetch again any piece
    /// that no longer matches. The node also does this on its own every `--scrub-interval-days`.
    Scrub {
        /// `namespace/name[@tag]` or infohash; every archive the node serves if left out.
        id: Option<String>,
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Gracefully stop the running local `pipe bt seed` daemon over local IPC.
    Stop {
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Zero-copy SHA-256 cross-seeder scanning local HF, MLX, Ollama, LM Studio, or NAS caches.
    CrossSeed(CrossSeedArgs),
    /// Run a local drop-in `HF_ENDPOINT` HTTP proxy backed by Pipe BitTorrent + BEP-19 WebSeeds.
    Proxy(ProxyArgs),
    /// Inspect public Pipe BitTorrent swarm health stats and top community seeders.
    Leaderboard(LeaderboardArgs),
    /// Manage Pipe WebSeed throughput leases (free LovePIPE 5x boost & Paid USDC Turbo byte packs).
    Lease {
        #[command(subcommand)]
        command: LeaseCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum LeaseCommands {
    /// Inspect public WebSeed tier limits, per-GB USDC pricing, PIPE discount, and x402 availability.
    Pricing,
    /// Acquire a free 5x `pipe_boost` (LovePIPE) WebSeed lease via Pipe login or Solana wallet keypair.
    Boost {
        /// Optional Solana Ed25519 keypair file (Solana JSON `[u8; 64]` or 64-hex seed) for anonymous wallet proof.
        #[arg(long)]
        wallet_key: Option<PathBuf>,
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Purchase a Paid USDC Turbo WebSeed byte-pack lease via Pipe USDC credit or anonymous x402 v2.
    Create {
        /// Byte pack size to reserve (e.g. `50GB`, `250GB`, `1TB`; default `50GB`).
        #[arg(long, default_value = "50GB")]
        size: String,
        /// Maximum USDC willing to spend (e.g. `1.00`, `5.00`). Fails closed if quote exceeds cap.
        #[arg(long)]
        max_spend: Option<String>,
        /// Solana wallet public key (base58 or 64-hex) for anonymous x402 USDC settlement.
        #[arg(long)]
        wallet: Option<String>,
        /// Optional Solana Ed25519 keypair file (JSON `[u8; 64]` or 64-hex seed) to prove wallet ownership for the 50% LovePIPE discount.
        #[arg(long)]
        wallet_key: Option<PathBuf>,
        /// Stable UUID Idempotency-Key for safely retrying or polling an x402 lease invoice.
        #[arg(long)]
        idempotency_key: Option<Uuid>,
        /// Base64 `PAYMENT-SIGNATURE` value or path to a file containing the signed x402 v2 payload.
        #[arg(long)]
        payment_signature: Option<String>,
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Inspect local saved lease and live server remaining bytes (`GET /v1/models/swarm/leases/current`).
    Status {
        /// Explicit lease token to inspect (overrides saved `<data_dir>/lease.json`).
        #[arg(long, env = "PIPE_BT_LEASE")]
        lease: Option<String>,
        /// Read explicit lease token from a private file instead of passing it on argv.
        #[arg(long)]
        lease_file: Option<PathBuf>,
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Delete the locally cached `<data_dir>/lease.json`.
    Clear {
        #[arg(long, env = "PIPE_BT_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
}

#[derive(Args, Debug)]
pub struct LeaderboardArgs {
    /// Maximum number of top seeders to display (1-100, default 25).
    #[arg(long, default_value_t = 25)]
    pub limit: u32,
    /// Only include seeders that opted into `--link-account`.
    #[arg(long)]
    pub linked_only: bool,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    /// Hard storage budget delegated to public open-weight models (e.g. 100GB, 500GB, 2TB).
    #[arg(long)]
    pub storage_budget: Option<String>,
    /// Maximum upload bandwidth cap (e.g. 10MB, 25MB/s, 0 for unlimited).
    #[arg(long)]
    pub max_upload: Option<String>,
    /// Maximum download bandwidth cap while syncing (e.g. 50MB, 0 for unlimited).
    #[arg(long)]
    pub max_download: Option<String>,
    /// TCP and UDP listen port (default 6881).
    #[arg(long)]
    pub port: Option<u16>,
    /// Optional companion HTTP/2 (`h2c`) port for automatic Pipe Edge CDN caching (default 6882).
    #[arg(long)]
    pub edge_port: Option<u16>,
    /// Disable automatic Pipe Edge CDN caching (REST + Solana RPC + gRPC).
    #[arg(long)]
    pub no_edge: bool,
    /// Disable selective signed WASM workloads dispatched from Lattice.
    #[arg(long)]
    pub no_workloads: bool,
    /// Disable browser-to-node WebRTC DataChannel seeding (`pipe-bt-v1`).
    #[arg(long)]
    pub no_webrtc: bool,
    /// Hard local RAM ceiling per WASM workload (e.g. `512MB`, `1GB`).
    #[arg(long)]
    pub workload_max_ram: Option<String>,
    /// Hard local CPU ceiling per WASM workload, in percent of one core (5-100, default 50).
    #[arg(long, value_parser = clap::value_parser!(u32).range(5..=100))]
    pub workload_max_cpu: Option<u32>,
    /// Hard local CPU ceiling across all WASM workloads, in percent of one core (5-800, default min(200, 50 per available core)).
    #[arg(long, value_parser = clap::value_parser!(u32).range(5..=800))]
    pub workload_max_total_cpu: Option<u32>,
    /// Hard local disk ceiling across WASM workloads (e.g. `50GB`).
    #[arg(long)]
    pub workload_max_disk: Option<String>,
    /// Hard local network egress ceiling per WASM workload, UDP and HTTP serving (e.g. `4MB/s`, default 8MiB/s; 0 is not allowed).
    #[arg(long)]
    pub workload_max_egress: Option<String>,
    /// Let the edge proxy and WASM workloads reach this domain and its subdomains, in addition
    /// to Pipe Network's own (repeatable). `any` allows any public host.
    #[arg(long = "trust-origin-domain", value_name = "DOMAIN")]
    pub trust_origin_domain: Vec<String>,
    /// Local bind IP address (default `0.0.0.0`; pass `::` for dual-stack/IPv6).
    #[arg(long)]
    pub bind: Option<String>,
    /// Adoption strategy: endangered-first, popular, or pinned-only.
    #[arg(long)]
    pub strategy: Option<String>,
    /// Community seeding filter preset: `all`, `gguf`, `safetensors`, or `top` (tier 0-1 priority models).
    #[arg(long)]
    pub preset: Option<String>,
    /// Run standalone without polling `api.pipedev.network`.
    #[arg(long)]
    pub standalone: bool,
    /// Region label for swarm telemetry (e.g. us-west, eu-central, global).
    #[arg(long)]
    pub region: Option<String>,
    /// Bind the local anonymous node Ed25519 identity to the logged-in Pipe account for stats/attribution.
    #[arg(long)]
    pub link_account: bool,
    /// Show the linked account (your wallet) next to this node on the public leaderboard. Off by
    /// default: the leaderboard then shows only that the node is linked. Applies with
    /// `--link-account`; linking again without it hides the account.
    #[arg(long, requires = "link_account")]
    pub show_account_publicly: bool,
}

#[derive(Args, Debug)]
pub struct SeedArgs {
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    /// Override storage budget from bt-config.json (e.g. 250GB, 2TB).
    #[arg(long)]
    pub storage_budget: Option<String>,
    /// Override upload bandwidth cap (e.g. 10MB, 0 for unlimited).
    #[arg(long)]
    pub max_upload: Option<String>,
    /// Override download bandwidth cap (e.g. 50MB, 0 for unlimited).
    #[arg(long)]
    pub max_download: Option<String>,
    /// Override TCP/UDP listen port.
    #[arg(long)]
    pub port: Option<u16>,
    /// Override companion HTTP/2 (`h2c`) edge CDN port (default 6882).
    #[arg(long)]
    pub edge_port: Option<u16>,
    /// Disable the automatic Pipe Edge CDN cache plane (REST + Solana RPC + gRPC).
    #[arg(long)]
    pub no_edge: bool,
    /// Disable selective signed WASM workloads dispatched from Lattice.
    #[arg(long)]
    pub no_workloads: bool,
    /// Disable browser-to-node WebRTC DataChannel seeding (`pipe-bt-v1`).
    #[arg(long)]
    pub no_webrtc: bool,
    /// Override hard local RAM ceiling per WASM workload (e.g. `512MB`, `1GB`).
    #[arg(long)]
    pub workload_max_ram: Option<String>,
    /// Override hard local CPU ceiling per WASM workload, in percent of one core (5-100, default 50).
    #[arg(long, value_parser = clap::value_parser!(u32).range(5..=100))]
    pub workload_max_cpu: Option<u32>,
    /// Override hard local CPU ceiling across all WASM workloads, in percent of one core (5-800, default min(200, 50 per available core)).
    #[arg(long, value_parser = clap::value_parser!(u32).range(5..=800))]
    pub workload_max_total_cpu: Option<u32>,
    /// Override hard local disk ceiling across WASM workloads (e.g. `50GB`).
    #[arg(long)]
    pub workload_max_disk: Option<String>,
    /// Override hard local network egress ceiling per WASM workload, UDP and HTTP serving (e.g. `4MB/s`, default 8MiB/s; 0 is not allowed).
    #[arg(long)]
    pub workload_max_egress: Option<String>,
    /// Let the edge proxy and WASM workloads reach this domain and its subdomains, in addition
    /// to Pipe Network's own (repeatable). `any` allows any public host.
    #[arg(long = "trust-origin-domain", value_name = "DOMAIN")]
    pub trust_origin_domain: Vec<String>,
    /// Override LRU disk cache budget for the Pipe Edge plane (defaults to min(20% of storage budget, 50 GiB)).
    #[arg(long)]
    pub edge_cache_budget: Option<String>,
    /// Optional PEM certificate chain to enable post-quantum TLS 1.3 (`X25519MLKEM768` + 256-bit ciphers) on the Pipe Edge CDN listener.
    #[arg(long, env = "PIPE_EDGE_TLS_CERT")]
    pub edge_tls_cert: Option<PathBuf>,
    /// Optional PEM private key paired with `--edge-tls-cert`.
    #[arg(long, env = "PIPE_EDGE_TLS_KEY")]
    pub edge_tls_key: Option<PathBuf>,
    /// Local bind IP address (default `0.0.0.0`; pass `::` for dual-stack/IPv6).
    #[arg(long)]
    pub bind: Option<String>,
    /// Override adoption strategy (`endangered-first`, `popular`, `pinned-only`).
    #[arg(long)]
    pub strategy: Option<String>,
    /// Community seeding filter preset: `all`, `gguf`, `safetensors`, or `top` (tier 0-1 priority models).
    #[arg(long)]
    pub preset: Option<String>,
    /// Run completely standalone without calling `api.pipedev.network`.
    #[arg(long)]
    pub standalone: bool,
    /// Auto-pin all `.torrent` files found in this local directory.
    #[arg(long)]
    pub torrent_dir: Option<PathBuf>,
    /// Disable automatic rebalancing (evicting >25-seeder repos to rescue <3-seeder repos).
    #[arg(long)]
    pub no_rebalance: bool,
    /// Disable BEP-14 Local Peer Discovery (LAN multicast `239.192.152.143:6771`).
    #[arg(long)]
    pub no_lpd: bool,
    /// Peer wire encryption policy (`prefer`, `plaintext`, or `require` PQ TLS 1.3).
    #[arg(long, value_name = "MODE")]
    pub peer_encryption: Option<String>,
    /// Allow auto-adopting pickle/code-bearing formats (`.bin`, `.pt`, `.pkl`, `.py`).
    #[arg(long)]
    pub allow_unsafe_formats: bool,
    /// Delete archives delisted from the Pipe catalog. Without it a delisted archive stops being
    /// served but its files stay on disk (`pipe bt prune --delisted` removes them later).
    #[arg(long)]
    pub sync_delistings: bool,
    /// Hash every archive on disk again this often (in days) to find and repair damage that
    /// storage challenges only sample (default 14; 0 turns it off).
    #[arg(long, value_name = "DAYS")]
    pub scrub_interval_days: Option<u32>,
    /// Most bytes per second that re-hashing reads from disk, e.g. `50MB` (default; 0: no limit).
    #[arg(long, value_name = "RATE")]
    pub scrub_max_read: Option<String>,
    /// Override trusted Ed25519 witness public key(s) (hex, repeatable).
    #[arg(long = "witness-key")]
    pub witness_keys: Vec<String>,
    /// Override region label.
    #[arg(long)]
    pub region: Option<String>,
    /// Perform one-time Pipe account linkage before starting the seeder (requires `pipe login`).
    #[arg(long)]
    pub link_account: bool,
    /// Show the linked account (your wallet) next to this node on the public leaderboard. Off by
    /// default: the leaderboard then shows only that the node is linked. Applies with
    /// `--link-account`; linking again without it hides the account.
    #[arg(long, requires = "link_account")]
    pub show_account_publicly: bool,
    /// Disable automatic UPnP IGD / NAT-PMP port forwarding.
    #[arg(long)]
    pub no_upnp: bool,
    /// External BitTorrent client watch directory (qBittorrent / Transmission / aria2c handoff).
    #[arg(long)]
    pub watch_dir: Option<PathBuf>,
    /// Disable embedded P2P engine (use with `--watch-dir` to hand off .torrent files to an external client).
    #[arg(long)]
    pub no_p2p: bool,
    /// Disable BEP-47 piece-aligned slice seeding for models exceeding remaining budget.
    #[arg(long)]
    pub no_slices: bool,
    /// Static fallback `catalog.jsonl` mirror URL or local path (repeatable, used if Pipe API is unreachable).
    #[arg(
        long = "catalog-mirror",
        env = "PIPE_BT_CATALOG_MIRRORS",
        value_delimiter = ','
    )]
    pub catalog_mirrors: Vec<String>,
    /// Disable built-in default static failover catalog mirrors.
    #[arg(long)]
    pub no_default_mirrors: bool,
    /// Mainline DHT bootstrap nodes (`HOST:PORT`, repeatable), or `none` to bootstrap from no
    /// one (the DHT then only learns nodes that contact it). Default: the public routers.
    #[arg(
        long = "dht-bootstrap",
        env = "PIPE_BT_DHT_BOOTSTRAP",
        value_delimiter = ',',
        value_name = "HOST:PORT|none"
    )]
    pub dht_bootstrap: Vec<String>,
    /// Serve a catalog inference model (`CATALOG_ID=LOCAL_MODEL_DIR_OR_NAME`, `CATALOG_ID=swarm`,
    /// or bare `CATALOG_ID` to auto-resolve local swarm weights; repeatable).
    /// Enables the embedded `pipe-inference/2` marketplace node sharing this daemon's identity.
    #[arg(long = "inference-model", value_name = "CATALOG_ID[=TARGET]")]
    pub inference_models: Vec<String>,
    /// Run the embedded Pipefold inference backend in an isolated child worker process
    /// (`pipe inference serve-local`) with automatic restart on crash.
    #[arg(long)]
    pub inference_isolate: bool,
    /// Optional loopback HTTP sidecar URL for inference (e.g. `http://127.0.0.1:8080`).
    #[arg(long, env = "PIPE_INFERENCE_SIDECAR")]
    pub inference_sidecar: Option<String>,
    /// Solana payout wallet for inference marketplace earnings (required for self-enrollment).
    #[arg(long, env = "PIPE_INFERENCE_WALLET")]
    pub inference_wallet: Option<String>,
    /// Optional one-time operator invite token (`pinv_...`); omit for permissionless self-enroll into probation.
    #[arg(long, env = "PIPE_INFERENCE_INVITE")]
    pub inference_invite: Option<String>,
    /// Optional custom input ask price in micro-USD per million tokens (within catalog price band).
    #[arg(long)]
    pub inference_price_input: Option<u64>,
    /// Optional custom cached-input ask price in micro-USD per million tokens.
    #[arg(long)]
    pub inference_price_cached: Option<u64>,
    /// Optional custom output ask price in micro-USD per million tokens (within catalog price band).
    #[arg(long)]
    pub inference_price_output: Option<u64>,
    /// Concurrent inference slots advertised per model (default 1).
    #[arg(long, default_value_t = 1)]
    pub inference_slots: u32,
    /// Execution backend tag (`cpu`, `metal`, `mlx`, `cuda`, or `sidecar`).
    #[arg(long)]
    pub inference_backend: Option<String>,
    /// Advertised inference endpoint (`tunnel` default for QUIC reverse tunnel, or HTTP(S) origin).
    #[arg(long, default_value = "tunnel")]
    pub inference_endpoint: String,
    /// Human-readable inference node label (defaults to `pipe-node`).
    #[arg(long)]
    pub inference_label: Option<String>,
    /// Optional gateway tunnel override (`GATEWAY_PUBKEY=HOST:PORT`, repeatable).
    #[arg(long = "inference-tunnel", value_name = "PUBKEY=HOST:PORT")]
    pub inference_tunnels: Vec<String>,
    /// Optional hardware TEE platform (`sev_snp`, `tdx`, `nvidia_cc`, or `tdx_nvidia_cc`).
    #[arg(long, requires = "inference_tee_helper")]
    pub inference_tee_platform: Option<String>,
    /// Path to executable TEE quote-generator helper emitting measurement and evidence JSON.
    #[arg(long, requires = "inference_tee_platform")]
    pub inference_tee_helper: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct CrossSeedArgs {
    /// Custom directories to scan for existing model weights.
    pub dirs: Vec<PathBuf>,
    /// Automatically scan standard local AI caches (HF Hub, MLX, Ollama, LM Studio, OpenFace, PirateFace).
    #[arg(long)]
    pub auto: bool,
    /// Preview matching models without creating hardlinks or registering them.
    #[arg(long)]
    pub dry_run: bool,
    /// Register verified matches into the running `pipe bt seed` daemon over local IPC.
    #[arg(long)]
    pub daemon: bool,
    /// Fall back to file copy when hardlinks fail across filesystems.
    #[arg(long)]
    pub allow_copy: bool,
    /// Optional local directory containing `.pipe.manifest.json` + `.pipe.torrent` files (standalone).
    #[arg(long)]
    pub manifests_dir: Option<PathBuf>,
    /// Skip calling `api.pipedev.network` (match only against `--manifests-dir`).
    #[arg(long)]
    pub standalone: bool,
    /// Allow matching unverified local manifests without witness signatures.
    #[arg(long)]
    pub allow_unverified: bool,
    /// Override trusted Ed25519 witness public key(s) (hex, repeatable).
    #[arg(long = "witness-key")]
    pub witness_keys: Vec<String>,
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ProxyArgs {
    /// Local listen address (default `127.0.0.1:8081`). Point `HF_ENDPOINT=http://127.0.0.1:8081` here.
    #[arg(long, default_value = "127.0.0.1:8081")]
    pub addr: SocketAddr,
    /// Local cache directory for verified pulled files.
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,
    /// Disable BEP-19 HTTP WebSeed fallback (P2P only).
    #[arg(long)]
    pub no_webseed: bool,
    /// Resolve models via BEP-44 DHT only.
    #[arg(long)]
    pub dht: bool,
    /// Upload cap while pulling via proxy (default 5MB/s).
    #[arg(long)]
    pub max_upload: Option<String>,
    /// Hard disk cache budget for `cache_dir` (e.g. `50GB`, `200GB`; `0` for unlimited, default `50GB`).
    #[arg(long, env = "PIPE_BT_PROXY_MAX_CACHE_BYTES")]
    pub max_cache_bytes: Option<String>,
    /// Override trusted Ed25519 witness public key(s) (hex, repeatable).
    #[arg(long = "witness-key")]
    pub witness_keys: Vec<String>,
    /// Explicit `pbt_lease_...` WebSeed throughput lease token (auto-loads `<data_dir>/lease.json` if omitted).
    #[arg(long, env = "PIPE_BT_LEASE")]
    pub lease: Option<String>,
    /// Read explicit `pbt_lease_...` token from a private file instead of CLI argv.
    #[arg(long)]
    pub lease_file: Option<PathBuf>,
    /// Allow serving pickle-family weights (`.bin`, `.pt`, `.pth`, `.pkl`) or bundled Python code.
    /// Off by default: such files are rejected with HTTP 403 unless explicitly opted in.
    #[arg(long)]
    pub allow_unsafe_formats: bool,
    /// Disable anonymous Day-1 pull completion telemetry.
    #[arg(long, env = "PIPE_BT_NO_TELEMETRY")]
    pub no_telemetry: bool,
    /// Print measured community P2P vs accelerated Edge CDN ETA & USDC cost estimate without downloading.
    #[arg(long)]
    pub estimate: bool,
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct PullArgs {
    /// Target: `namespace/name[@tag]`, `magnet:?...`, or path to a local `.torrent` file.
    pub target: String,
    /// Output directory where verified model files are written.
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
    /// Only download files matching this glob pattern (repeatable, e.g. `*Q4_K_M*.gguf`).
    #[arg(long = "include")]
    pub include: Vec<String>,
    /// Friendly quantization shortcut (repeatable, e.g. `--quant Q4_K_M`, `--quant fp8`). Matches weights case-insensitively plus companion config/tokenizer files.
    #[arg(long = "quant")]
    pub quant: Vec<String>,
    /// Keep seeding after verified download finishes (until Ctrl+C).
    #[arg(long)]
    pub seed: bool,
    /// Hand off the completed archive via zero-copy hardlinks to a running local `pipe bt seed` daemon for background seeding.
    #[arg(long)]
    pub handoff: bool,
    /// Upload rate cap when `--seed` is enabled (default 5MB/s).
    #[arg(long)]
    pub max_upload: Option<String>,
    /// Download rate cap (default unlimited).
    #[arg(long)]
    pub max_download: Option<String>,
    /// Resolve `namespace/name[@tag]` strictly via serverless BEP-44 Mainline DHT (zero DNS/HTTP).
    #[arg(long)]
    pub dht: bool,
    /// Disable BEP-19 HTTP WebSeed fallback and pull strictly over P2P peers.
    #[arg(long)]
    pub no_webseed: bool,
    /// Disable BEP-14 Local Peer Discovery (LAN multicast).
    #[arg(long)]
    pub no_lpd: bool,
    /// Peer wire encryption policy (`prefer`, `plaintext`, or `require` PQ TLS 1.3; default `prefer`).
    #[arg(long, value_name = "MODE")]
    pub peer_encryption: Option<String>,
    /// Allow only peers presenting this 64-hex Ed25519 TLS node pubkey (repeatable; implies `--peer-encryption require` for private/team swarms).
    #[arg(long = "allow-peer", value_name = "PUBKEY_HEX")]
    pub allow_peers: Vec<String>,
    /// Trusted Ed25519 witness public key(s) (hex, repeatable).
    #[arg(long = "witness-key")]
    pub witness_keys: Vec<String>,
    /// Explicit peer `ip:port` to connect directly (repeatable, useful for LAN/private testing).
    #[arg(long = "peer")]
    pub peers: Vec<SocketAddr>,
    /// Static fallback `catalog.jsonl` mirror URL or local path (repeatable, used if Pipe API is unreachable).
    #[arg(
        long = "catalog-mirror",
        env = "PIPE_BT_CATALOG_MIRRORS",
        value_delimiter = ','
    )]
    pub catalog_mirrors: Vec<String>,
    /// Disable built-in default static failover catalog mirrors.
    #[arg(long)]
    pub no_default_mirrors: bool,
    /// Mainline DHT bootstrap nodes (`HOST:PORT`, repeatable), or `none` to bootstrap from no
    /// one (the DHT then only learns nodes that contact it). Default: the public routers.
    #[arg(
        long = "dht-bootstrap",
        env = "PIPE_BT_DHT_BOOTSTRAP",
        value_delimiter = ',',
        value_name = "HOST:PORT|none"
    )]
    pub dht_bootstrap: Vec<String>,
    /// Explicit `pbt_lease_...` WebSeed lease token (auto-loads saved `<data_dir>/lease.json` if omitted).
    #[arg(long, env = "PIPE_BT_LEASE")]
    pub lease: Option<String>,
    /// Read explicit `pbt_lease_...` lease token from a private file instead of CLI argv.
    #[arg(long)]
    pub lease_file: Option<PathBuf>,
    /// Opt in to Paid USDC Turbo WebSeed throughput (32 concurrent streams, unthrottled RPM; never spends USDC unless set).
    #[arg(long)]
    pub turbo: bool,
    /// Byte pack size to reserve when `--turbo` buys a new lease (default `50GB`).
    #[arg(long, default_value = "50GB")]
    pub turbo_size: String,
    /// Maximum USDC willing to spend when `--turbo` purchases a new lease (e.g. `1.50`).
    #[arg(long)]
    pub max_spend: Option<String>,
    /// Solana wallet public key for anonymous x402 USDC payment when `--turbo` is used without `pipe login`.
    #[arg(long)]
    pub wallet: Option<String>,
    /// Download pickle-family weights (.bin, .pt, .pkl, ...), Keras/HDF5 models or bundled code,
    /// which can run code when loaded. Without it such a pull is refused before downloading.
    #[arg(long)]
    pub allow_unsafe_formats: bool,
    /// Disable anonymous Day-1 pull completion telemetry.
    #[arg(long, env = "PIPE_BT_NO_TELEMETRY")]
    pub no_telemetry: bool,
    /// Print measured community P2P vs accelerated Edge CDN ETA & USDC cost estimate without downloading.
    #[arg(long)]
    pub estimate: bool,
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct PackArgs {
    /// Local model directory or single `.gguf` file.
    pub path: PathBuf,
    /// Canonical model name (`namespace/name`).
    #[arg(long)]
    pub name: String,
    /// Tag label recorded in manifest (default `latest`).
    #[arg(long, default_value = "latest")]
    pub tag: String,
    /// Optional explicit revision identifier (defaults to deterministic SHA-256 of file list).
    #[arg(long)]
    pub revision: Option<String>,
    /// Output `.torrent` file path (defaults to `<torrent_name>.pipe.torrent`).
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
    /// Output signed manifest JSON path (defaults to `<torrent_name>.pipe.manifest.json`).
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Tracker announce URL (repeatable; defaults to Pipe public trackers).
    #[arg(long = "tracker")]
    pub trackers: Vec<String>,
    /// BEP-19 HTTP/HTTPS WebSeed URL (repeatable).
    #[arg(long = "webseed")]
    pub webseeds: Vec<String>,
    /// Dereference symlinks inside the source directory (e.g. local HF snapshot caches).
    #[arg(long)]
    pub dereference_symlinks: bool,
    /// Mark the torrent as BEP-27 private (`info.private = 1`, disables DHT/PEX/LPD/holepunch and
    /// omits public Pipe trackers unless `--tracker` is explicitly provided).
    #[arg(long)]
    pub private: bool,
    /// Canonical packing profile (`v1.1` = shared OpenFace/PirateFace Packing Standard v1.1,
    /// `pipe-bt-v1` = legacy Pipe format, `openface-1.0` = legacy OpenFace v1.0).
    #[arg(long, default_value = "v1.1")]
    pub packing_profile: String,
    /// Optional path to a 32-byte hex Ed25519 signing key file to sign the manifest as a witness.
    #[arg(long)]
    pub sign_key: Option<PathBuf>,
    /// Witness ID label when `--sign-key` is supplied.
    #[arg(long, default_value = "local-witness")]
    pub witness_id: String,
}

#[derive(Args, Debug, Clone)]
pub struct ShareArgs {
    /// Local model directory or single `.gguf`/`.safetensors` file to share over P2P.
    pub path: PathBuf,
    /// Optional model name (`namespace/name` or bare `name`; defaults to `local/<filename>`).
    #[arg(long)]
    pub name: Option<String>,
    /// Tag label recorded in the manifest (default `latest`).
    #[arg(long, default_value = "latest")]
    pub tag: String,
    /// Create a BEP-27 private swarm (`info.private = 1`, no DHT/PEX/LPD/public trackers) and
    /// enforce Post-Quantum TLS 1.3 (`X25519MLKEM768`) by default.
    #[arg(long)]
    pub private: bool,
    /// Allow only peers presenting this 64-hex Ed25519 TLS node pubkey (repeatable; implies
    /// `--private` and mutual PQ TLS 1.3 `--peer-encryption require`).
    #[arg(long = "allow-peer", value_name = "PUBKEY_HEX")]
    pub allow_peers: Vec<String>,
    /// Seed directly in the foreground until Ctrl+C instead of handing off to a local `pipe bt seed` daemon.
    #[arg(long)]
    pub foreground: bool,
    /// TCP/UDP listen port when seeding directly (default `0` for an OS-assigned port).
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    /// Local bind IP address when seeding directly (default `0.0.0.0`).
    #[arg(long)]
    pub bind: Option<String>,
    /// Maximum upload rate cap while seeding directly (e.g. `25MB`, `0` for unlimited; default unlimited).
    #[arg(long)]
    pub max_upload: Option<String>,
    /// Tracker announce URL (repeatable; defaults to Pipe public trackers for public shares, none for `--private`).
    #[arg(long = "tracker")]
    pub trackers: Vec<String>,
    /// Optional BEP-19 HTTP/HTTPS WebSeed URL (repeatable).
    #[arg(long = "webseed")]
    pub webseeds: Vec<String>,
    /// Disable BEP-14 Local Peer Discovery (LAN multicast).
    #[arg(long)]
    pub no_lpd: bool,
    /// Peer wire encryption policy (`prefer`, `plaintext`, or `require` PQ TLS 1.3).
    #[arg(long, value_name = "MODE")]
    pub peer_encryption: Option<String>,
    /// Optional path to write the generated `.pipe.torrent` file (defaults to `<data_dir>/shared/<infohash>.pipe.torrent`).
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
    /// Allow sharing pickle-family weights (`.bin`, `.pt`, `.pkl`) or bundled code files.
    #[arg(long)]
    pub allow_unsafe_formats: bool,
    /// Dereference symlinks inside the source directory (e.g. local HF snapshot caches).
    #[arg(long)]
    pub dereference_symlinks: bool,
    /// Mainline DHT bootstrap nodes (`HOST:PORT`, repeatable), or `none` to skip DHT bootstrap.
    #[arg(
        long = "dht-bootstrap",
        env = "PIPE_BT_DHT_BOOTSTRAP",
        value_delimiter = ',',
        value_name = "HOST:PORT|none"
    )]
    pub dht_bootstrap: Vec<String>,
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Directory (or single file) containing the downloaded model weights.
    pub dir: PathBuf,
    /// Path to the `.torrent` metadata file.
    #[arg(long)]
    pub torrent: PathBuf,
    /// Optional path to the `pipe.manifest.json` file.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// BitTorrent data directory containing cached witness keys (default `~/.pipe/bt`).
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    /// Trusted Ed25519 witness public key(s) (hex, repeatable).
    #[arg(long = "witness-key")]
    pub witness_keys: Vec<String>,
}

#[derive(Args, Debug)]
pub struct IndexHfArgs {
    /// Hugging Face repository ID (`org/repo`, e.g. `Qwen/Qwen3-0.6B-FP8`).
    pub repo: String,
    /// Git branch, tag, or 40-hex commit SHA (default `main`).
    #[arg(long, default_value = "main")]
    pub revision: String,
    /// Output directory for `.pipe.torrent` and `.pipe.manifest.json` (default current directory).
    #[arg(long, short = 'o', default_value = ".")]
    pub out_dir: PathBuf,
    /// Optional Hugging Face token (explicit flag only; prefer `--hf-token-file` or `HF_TOKEN`
    /// to avoid exposing tokens in process argv).
    #[arg(long, conflicts_with = "hf_token_file")]
    pub hf_token: Option<String>,
    /// Read Hugging Face token from a private file instead of passing it on the command line.
    #[arg(long)]
    pub hf_token_file: Option<PathBuf>,
    /// Override Hugging Face Hub base URL (default `https://huggingface.co`).
    #[arg(long, default_value = pipe_bittorrent::index_hf::DEFAULT_HF_BASE_URL)]
    pub hf_base_url: String,
    /// Additional BEP-19 WebSeed mirror URL (repeatable).
    #[arg(long = "webseed")]
    pub webseeds: Vec<String>,
    /// Submit the indexed `.torrent` + manifest to `api.pipedev.network/v1/models/swarm/submit`.
    #[arg(long)]
    pub submit: bool,
    /// Read witness/admin submission bearer token from a private file instead of environment
    /// (`PIPE_BT_SUBMIT_TOKEN` / `LATTICE_MODELS_WITNESS_SUBMIT_TOKEN`) or saved Pipe CLI session.
    #[arg(long)]
    pub submit_token_file: Option<PathBuf>,
    /// Canonical packing profile (`v1.1` = shared OpenFace/PirateFace Packing Standard v1.1,
    /// `pipe-bt-v1` = legacy Pipe format, `openface-1.0` = legacy OpenFace v1.0).
    #[arg(long, default_value = "v1.1")]
    pub packing_profile: String,
    /// Keep pickle-family weights, Keras/HDF5 models and bundled code in the archive. By default
    /// they are left out (the swarm catalog refuses archives that contain them at launch).
    #[arg(long)]
    pub include_unsafe_files: bool,
}

pub fn needs_confirmation(command: &Commands) -> bool {
    match command {
        Commands::Prune { .. } => true,
        Commands::Lease {
            command: LeaseCommands::Create { .. },
        } => true,
        Commands::Pull(args) => args.turbo,
        _ => false,
    }
}

fn is_exact_loopback_url(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]"))
}

fn is_https_or_loopback(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    if parsed.scheme().eq_ignore_ascii_case("https") {
        return true;
    }
    if parsed.scheme().eq_ignore_ascii_case("http") {
        let host = parsed
            .host_str()
            .unwrap_or_default()
            .trim_matches(|c| c == '[' || c == ']');
        return matches!(
            host.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "::1"
        );
    }
    false
}

/// Resolve the control-plane API URL without failing if no Pipe CLI config exists yet.
pub fn resolve_api_url(
    explicit_control_url: Option<&str>,
    config_path: Option<&str>,
    profile_name: Option<&str>,
) -> String {
    if let Some(u) = explicit_control_url {
        return u.to_owned();
    }
    if let Ok(store) = ConfigStore::load(config_path) {
        if let Ok((_, profile)) = store.profile(profile_name) {
            return profile.control_api_url;
        }
    }
    pipe_bittorrent::config::DEFAULT_PIPE_API_URL.to_owned()
}

pub async fn run(
    command: Commands,
    api_url: String,
    api_url_explicit: bool,
    config_path: Option<&str>,
    profile_name: Option<&str>,
    json_output: bool,
) -> Result<()> {
    match command {
        Commands::Init(args) => {
            let res = run_init(args, api_url, config_path, profile_name).await?;
            output::print(&res, json_output)
        }
        Commands::Seed(args) => {
            Box::pin(run_seed(
                *args,
                api_url,
                api_url_explicit,
                config_path,
                profile_name,
                json_output,
            ))
            .await
        }
        Commands::Pull(args) => {
            Box::pin(run_pull(
                *args,
                api_url,
                config_path,
                profile_name,
                json_output,
            ))
            .await
        }
        Commands::Share(args) => Box::pin(run_share(*args, json_output)).await,
        Commands::Pack(args) => {
            let res = run_pack(args)?;
            output::print(&res, json_output)
        }
        Commands::Verify(args) => {
            let res = run_verify(args, &api_url)?;
            output::print(&res, json_output)
        }
        Commands::IndexHf(args) => {
            let res = Box::pin(run_index_hf(
                args,
                api_url,
                config_path,
                profile_name,
                json_output,
            ))
            .await?;
            output::print(&res, json_output)
        }
        Commands::Status {
            data_dir,
            require_running,
        } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let res = run_status(&dir, require_running).await?;
            output::print(&res, json_output)
        }
        Commands::Pin { target, data_dir } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let res = send_and_unwrap(&dir, &IpcRequest::Pin { target }).await?;
            output::print(&res, json_output)
        }
        Commands::Unpin { id, data_dir } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let res = send_and_unwrap(&dir, &IpcRequest::Unpin { id }).await?;
            output::print(&res, json_output)
        }
        Commands::Prune { delisted, data_dir } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let res = run_prune(&dir, delisted).await?;
            output::print(&res, json_output)
        }
        Commands::Scrub { id, data_dir } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let res = send_and_unwrap(&dir, &IpcRequest::Scrub { id }).await?;
            output::print(&res, json_output)
        }
        Commands::Stop { data_dir } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let res = send_and_unwrap(&dir, &IpcRequest::Stop).await?;
            output::print(&res, json_output)
        }
        Commands::CrossSeed(args) => {
            let res = Box::pin(run_cross_seed_cli(args, api_url)).await?;
            output::print(&res, json_output)
        }
        Commands::Proxy(args) => Box::pin(run_proxy_cli(args, api_url, json_output)).await,
        Commands::Leaderboard(args) => {
            let res = run_leaderboard_cli(args, api_url).await?;
            output::print(&res, json_output)
        }
        Commands::Lease { command } => {
            let res = run_lease_cli(command, api_url, config_path, profile_name).await?;
            output::print(&res, json_output)
        }
    }
}

/// `--dht-bootstrap`: nothing given keeps the public routers (`None`); `none` bootstraps from no
/// one; otherwise every `HOST:PORT`, resolved once now.
async fn dht_bootstrap_override(raw: &[String]) -> Result<Option<Vec<SocketAddr>>> {
    let raw: Vec<&str> = raw
        .iter()
        .map(|r| r.trim())
        .filter(|r| !r.is_empty())
        .collect();
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.iter().any(|r| r.eq_ignore_ascii_case("none")) {
        if raw.len() > 1 {
            bail!("--dht-bootstrap none cannot be combined with addresses");
        }
        return Ok(Some(Vec::new()));
    }
    let mut out = Vec::new();
    for r in raw {
        let found = tokio::net::lookup_host(r)
            .await
            .with_context(|| format!("resolve --dht-bootstrap {r} (expected HOST:PORT or none)"))?;
        out.extend(found);
    }
    if out.is_empty() {
        bail!("--dht-bootstrap resolved to no address");
    }
    Ok(Some(out))
}

pub async fn run_pull(
    args: PullArgs,
    api_url: String,
    config_path: Option<&str>,
    profile_name: Option<&str>,
    json_output: bool,
) -> Result<()> {
    if args.turbo && (args.no_webseed || args.dht) {
        bail!("--turbo cannot be combined with --no-webseed or --dht (Paid Turbo accelerates HTTP WebSeeds)");
    }

    let out_dir = args.out.unwrap_or_else(|| {
        let safe_name = if args.target.trim().starts_with("magnet:?") {
            pipe_bittorrent::pack::MagnetLink::parse(&args.target)
                .ok()
                .and_then(|m| {
                    m.display_name.or_else(|| {
                        m.infohash_v2
                            .map(|h| format!("magnet-{}", &hex::encode(h)[..16]))
                            .or_else(|| {
                                m.infohash_v1
                                    .map(|h| format!("magnet-{}", &hex::encode(h)[..16]))
                            })
                    })
                })
                .unwrap_or_else(|| "pipe-model".to_owned())
        } else {
            args.target
                .rsplit('/')
                .next()
                .unwrap_or("model")
                .split('@')
                .next()
                .unwrap_or("model")
                .trim_end_matches(".torrent")
                .to_owned()
        };
        let cleaned: String = safe_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .take(128)
            .collect();
        let cleaned = cleaned.trim_matches('.');
        PathBuf::from(if cleaned.is_empty() {
            "pipe-model".to_owned()
        } else {
            cleaned.to_owned()
        })
    });

    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    if args.estimate {
        let client = CatalogClient::new(&api_url)?;
        let raw_target = args.target.trim();
        let ih2 = if raw_target.len() == 64 && raw_target.bytes().all(|b| b.is_ascii_hexdigit()) {
            raw_target.to_ascii_lowercase()
        } else {
            let (base, tag) = match raw_target.split_once('@') {
                Some((b, t)) if !t.is_empty() => (b, Some(t)),
                _ => (raw_target, None),
            };
            let (ns, name) = base
                .split_once('/')
                .filter(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('/'))
                .ok_or_else(|| {
                    anyhow!(
                        "--estimate target must be a 64-hex infohash_v2 or namespace/name[@tag]"
                    )
                })?;
            let entry = client
                .resolve_model(ns, name, tag)
                .await?
                .ok_or_else(|| anyhow!("model '{raw_target}' not found in Pipe swarm catalog"))?;
            entry.infohash_v2
        };
        let est = client.fetch_download_estimate(&ih2).await?;
        if json_output {
            output::print(&est, true)?;
        } else {
            let bytes = est["estimate"]["bytes"].as_u64().unwrap_or(0);
            let comm_secs = est["estimate"]["community_eta_secs"].as_u64().unwrap_or(0);
            let accel_secs = est["estimate"]["accelerated_eta_secs"]
                .as_u64()
                .unwrap_or(0);
            let comm_bps = est["estimate"]["community_bps"].as_u64().unwrap_or(0);
            let accel_bps = est["estimate"]["accelerated_bps"].as_u64().unwrap_or(0);
            let cost_usd = est["estimate"]["estimated_cost_usdc"]
                .as_str()
                .unwrap_or("0.00");
            let accel_on = est["estimate"]["acceleration_enabled"]
                .as_bool()
                .unwrap_or(false);
            let fmt_eta = |secs: u64| -> String {
                let h = secs / 3600;
                let m = (secs % 3600) / 60;
                let s = secs % 60;
                if h > 0 {
                    format!("{h}h {m}m")
                } else if m > 0 {
                    format!("{m}m {s}s")
                } else {
                    format!("{s}s")
                }
            };
            println!("Model download — {}", format_bytes(bytes));
            println!(
                "  Community network (free): {} ({}/s)",
                fmt_eta(comm_secs),
                format_bytes(comm_bps)
            );
            println!(
                "  Accelerated delivery:     {} ({}/s · ~${} USDC){}",
                fmt_eta(accel_secs),
                format_bytes(accel_bps),
                cost_usd,
                if accel_on {
                    ""
                } else {
                    " [Phase 2 — free P2P active now]"
                }
            );
        }
        return Ok(());
    }
    // Validate ALL CLI flags & globs BEFORE resolving/purchasing a Paid Turbo lease so an
    // invalid flag can never charge USDC or create an invoice before failing locally.
    let include_globs = expand_pull_include_globs(&args.include, &args.quant)?;
    let max_upload_bps = match args.max_upload {
        Some(raw) => parse_byte_size(&raw)?,
        None => DEFAULT_PULL_SEED_UPLOAD_BPS,
    };
    let max_download_bps = match args.max_download {
        Some(raw) => parse_byte_size(&raw)?,
        None => 0,
    };
    let dht_bootstrap = dht_bootstrap_override(&args.dht_bootstrap).await?;
    if args.allow_peers.iter().any(|s| s.trim().is_empty()) {
        bail!("--allow-peer cannot be empty or whitespace");
    }
    let allowed_pubkeys = parse_allowed_peer_pubkeys(&args.allow_peers)?;
    let peer_encryption = match args.peer_encryption {
        Some(ref mode) => PeerEncryptionMode::parse_str(mode)?,
        None if !allowed_pubkeys.is_empty() => PeerEncryptionMode::Require,
        None => PeerEncryptionMode::Prefer,
    };
    if !allowed_pubkeys.is_empty() && peer_encryption == PeerEncryptionMode::Plaintext {
        bail!("--allow-peer requires PQ TLS 1.3 (--peer-encryption require); cannot combine with --peer-encryption plaintext");
    }
    if args.handoff
        && (!include_globs.is_empty()
            || !args.allow_peers.is_empty()
            || peer_encryption == PeerEncryptionMode::Require)
    {
        bail!(
            "--handoff requires a full public pull (cannot combine with --include, --quant, --allow-peer, or --peer-encryption require); use --seed for foreground seeding instead"
        );
    }

    let explicit_lease = read_lease_token_arg(args.lease.as_deref(), args.lease_file.as_deref())?;
    // Skip opportunistic API WebSeed lease lookups on private peer-pinned pulls unless `--turbo`
    // was explicitly requested so private pulls do not phone home to the default API.
    // When `--turbo` is requested without an explicit `--lease` token, defer acquisition into
    // `PullOptions::webseed_lease_resolver` so USDC is NEVER spent if target resolution fails,
    // an unsafe pickle format is rejected, the local daemon satisfies the pull zero-copy, or the
    // resolved archive has no Pipe WebSeed matching `api_url`.
    let defer_paid_turbo = !args.no_webseed && args.turbo && explicit_lease.is_none();
    let active_lease =
        if args.no_webseed || defer_paid_turbo || (!args.allow_peers.is_empty() && !args.turbo) {
            None
        } else {
            resolve_pull_webseed_lease(
                &api_url,
                &data_dir,
                explicit_lease.as_deref(),
                args.turbo,
                &args.turbo_size,
                args.max_spend.as_deref(),
                args.wallet.as_deref(),
                args.dht,
                config_path,
                profile_name,
            )
            .await?
        };

    let target_label = args.target.clone();
    let mut opts = PullOptions::new(args.target, out_dir);
    opts.data_dir = Some(data_dir.clone());
    opts.include_globs = include_globs;
    opts.seed_after = args.seed;
    opts.handoff_to_daemon = args.handoff;
    opts.max_upload_bps = max_upload_bps;
    opts.max_download_bps = max_download_bps;
    opts.allow_webseed = !args.no_webseed;
    opts.dht_only = args.dht;
    opts.allow_insecure_loopback_webseed = is_exact_loopback_url(&api_url);
    opts.api_url = api_url.clone();
    opts.catalog_mirrors = args.catalog_mirrors;
    opts.disable_default_mirrors = args.no_default_mirrors;
    opts.dht_bootstrap_override = dht_bootstrap;
    opts.witness_keys = args.witness_keys;
    let lease_tier_label = Arc::new(std::sync::Mutex::new(
        active_lease
            .as_ref()
            .map(|l| l.tier.clone())
            .unwrap_or_else(|| "free".into()),
    ));
    opts.webseed_lease = active_lease;
    if defer_paid_turbo {
        let api_url_r = api_url;
        let data_dir_r = data_dir;
        let turbo_size_r = args.turbo_size.clone();
        let max_spend_r = args.max_spend.clone();
        let wallet_r = args.wallet.clone();
        let dht_r = args.dht;
        let config_path_r = config_path.map(ToOwned::to_owned);
        let profile_name_r = profile_name.map(ToOwned::to_owned);
        let tier_label_r = lease_tier_label.clone();
        opts.webseed_lease_resolver = Some(Arc::new(move |meta| {
            let api_url = api_url_r.clone();
            let data_dir = data_dir_r.clone();
            let turbo_size = turbo_size_r.clone();
            let max_spend = max_spend_r.clone();
            let wallet = wallet_r.clone();
            let config_path = config_path_r.clone();
            let profile_name = profile_name_r.clone();
            let tier_label = tier_label_r.clone();
            let webseeds = meta.webseeds.clone();
            let ih2 = meta.infohash_v2_hex();
            let archive_name = meta.name.clone();
            Box::pin(async move {
                let probe = WebSeedLease::for_api_url(&api_url, "probe", "paid_turbo", 1).map(
                    |l| match ih2 {
                        Some(ref ih) => l.with_infohash_v2(ih),
                        None => l,
                    },
                );
                let has_matching_pipe_webseed = probe
                    .as_ref()
                    .is_some_and(|p| webseeds.iter().any(|u| p.matches_webseed_url_str(u)));
                if !has_matching_pipe_webseed {
                    if !json_output {
                        eprintln!(
                            "Note: skipping --turbo USDC purchase because archive '{archive_name}' has no Pipe WebSeed matching {api_url}"
                        );
                    }
                    return Ok(None);
                }
                let lease = resolve_pull_webseed_lease(
                    &api_url,
                    &data_dir,
                    None,
                    true,
                    &turbo_size,
                    max_spend.as_deref(),
                    wallet.as_deref(),
                    dht_r,
                    config_path.as_deref(),
                    profile_name.as_deref(),
                )
                .await
                .map_err(|e| pipe_bittorrent::BtError::Other(e.to_string()))?;
                if let Some(ref l) = lease {
                    if let Ok(mut guard) = tier_label.lock() {
                        *guard = l.tier.clone();
                    }
                }
                Ok(lease)
            })
        }));
    }
    opts.extra_peers = args.peers;
    opts.enable_lpd = !args.no_lpd;
    opts.peer_encryption = peer_encryption;
    opts.allowed_peer_pubkeys = args.allow_peers;
    opts.allow_unsafe_formats = args.allow_unsafe_formats;
    opts.disable_telemetry = args.no_telemetry;
    opts.progress = !json_output;

    let hinted_429 = Arc::new(AtomicBool::new(false));
    let pb = if !json_output {
        let bar = ProgressBar::new(0);
        bar.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
            )
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("#>-"),
        );
        let bar_cb = bar.clone();
        let hinted_cb = hinted_429.clone();
        let tier_cb = lease_tier_label.clone();
        opts.progress_cb = Some(Arc::new(move |st| {
            let current_tier = tier_cb
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "free".into());
            if bar_cb.length().unwrap_or(0) == 0 && st.bytes_wanted > 0 {
                bar_cb.set_length(st.bytes_wanted);
            }
            bar_cb.set_position(st.bytes_verified);
            if st.webseed_rate_limited
                && current_tier != "paid_turbo"
                && !hinted_cb.swap(true, Ordering::Relaxed)
            {
                bar_cb.println(
                    "Note: Pipe free WebSeed rate limit hit (P2P continues). Pass `--turbo` (USDC) or run `pipe bt lease boost` (PIPE) for multi-Gbps WebSeed.",
                );
            }
            bar_cb.set_message(format!(
                "pieces {}/{} · peers {} · ws:{}",
                st.have_pieces, st.wanted_pieces, st.connected_peers, current_tier
            ));
        }));
        Some(bar)
    } else {
        None
    };

    let report = pull_archive(opts).await;
    if let Some(bar) = pb {
        bar.finish_and_clear();
    }
    let report = report?;
    let next_steps = build_runtime_launch_hints(&report.output_dir, &target_label);
    let mut report_val = serde_json::to_value(&report)?;
    if !next_steps.is_empty() {
        report_val["next_steps"] = json!(next_steps);
    }
    output::print(&report_val, json_output)?;
    if !json_output && !next_steps.is_empty() {
        eprintln!("\nNext steps:");
        for step in &next_steps {
            eprintln!("  {step}");
        }
    }
    Ok(())
}

async fn run_init(
    args: InitArgs,
    api_url: String,
    config_path: Option<&str>,
    profile_name: Option<&str>,
) -> Result<Value> {
    let interactive = !output::no_input() && io::IsTerminal::is_terminal(&io::stdin());
    let mut cfg = BtConfig {
        api_url,
        ..BtConfig::default()
    };

    let data_dir = match args.data_dir {
        Some(d) => d,
        None if interactive => {
            let def = default_data_dir();
            let input = prompt_line(&format!(
                "Isolated BitTorrent data directory [{}]: ",
                def.display()
            ))?;
            if input.is_empty() {
                def
            } else {
                PathBuf::from(input)
            }
        }
        None => default_data_dir(),
    };
    cfg.data_dir = data_dir;
    fs::create_dir_all(&cfg.data_dir)?;

    let headroom = measure_disk_headroom(&cfg.data_dir, &cfg)?;
    let suggested_budget =
        (headroom.headroom_above_floor_bytes / 2).clamp(10 * 1_000_000_000, 250 * 1_000_000_000);

    cfg.storage_budget_bytes = match args.storage_budget {
        Some(raw) => parse_byte_size(&raw)?,
        None if interactive => {
            eprintln!(
                "Detected {} free on {} (keeping {} free floor; {} safe headroom).",
                format_bytes(headroom.volume_available_bytes),
                cfg.data_dir.display(),
                format_bytes(headroom.required_free_floor_bytes),
                format_bytes(headroom.headroom_above_floor_bytes),
            );
            eprintln!(
                "This single budget automatically covers public Pipe open-weight AI models, Solana data, and public API caching."
            );
            let def_str = format!("{}GB", (suggested_budget / 1_000_000_000).max(1));
            let input = prompt_line(&format!("Storage budget to delegate [{def_str}]: "))?;
            if input.is_empty() {
                parse_byte_size(&def_str)?
            } else {
                parse_byte_size(&input)?
            }
        }
        None => {
            bail!("--storage-budget is required in non-interactive mode (e.g. --storage-budget 250GB)")
        }
    };

    cfg.max_upload_bps = match args.max_upload {
        Some(raw) => parse_byte_size(&raw)?,
        None if interactive => {
            let input = prompt_line("Max upload bandwidth cap [10MB/s, 0 for unlimited]: ")?;
            if input.is_empty() {
                DEFAULT_DAEMON_UPLOAD_BPS
            } else {
                parse_byte_size(&input)?
            }
        }
        None => DEFAULT_DAEMON_UPLOAD_BPS,
    };

    cfg.max_download_bps = match args.max_download {
        Some(raw) => parse_byte_size(&raw)?,
        None if interactive => {
            let input = prompt_line("Max download bandwidth cap [50MB/s, 0 for unlimited]: ")?;
            if input.is_empty() {
                DEFAULT_DAEMON_DOWNLOAD_BPS
            } else {
                parse_byte_size(&input)?
            }
        }
        None => DEFAULT_DAEMON_DOWNLOAD_BPS,
    };

    cfg.listen_port = match args.port {
        Some(p) => p,
        None if interactive => {
            let input = prompt_line(&format!("TCP/UDP listen port [{DEFAULT_LISTEN_PORT}]: "))?;
            if input.is_empty() {
                DEFAULT_LISTEN_PORT
            } else {
                input.parse().context("invalid port number")?
            }
        }
        None => DEFAULT_LISTEN_PORT,
    };

    cfg.strategy = match args.strategy {
        Some(s) => s.parse()?,
        None => AdoptionStrategy::EndangeredFirst,
    };
    if let Some(bind) = args.bind {
        cfg.bind_ip = Some(bind);
        cfg.effective_bind_ip()?;
    }
    if let Some(preset) = args.preset {
        apply_seed_preset(&mut cfg, &preset)?;
    }
    if let Some(ep) = args.edge_port {
        cfg.edge_port = ep;
    }
    if args.no_edge {
        cfg.enable_edge = false;
    }
    if args.no_workloads {
        cfg.enable_workloads = false;
    }
    if args.no_webrtc {
        cfg.enable_webrtc = false;
    }
    if let Some(raw) = args.workload_max_ram {
        cfg.workload_max_ram_bytes = Some(parse_byte_size(&raw)?);
    }
    if let Some(percent) = args.workload_max_cpu {
        cfg.workload_max_cpu_percent = Some(percent);
    }
    if let Some(percent) = args.workload_max_total_cpu {
        cfg.workload_max_total_cpu_percent = Some(percent);
    }
    if let Some(raw) = args.workload_max_disk {
        cfg.workload_max_disk_bytes = Some(parse_byte_size(&raw)?);
    }
    if let Some(raw) = args.workload_max_egress {
        cfg.workload_max_egress_bps = Some(parse_workload_egress_bps(&raw)?);
    }
    if !args.trust_origin_domain.is_empty() {
        cfg.trusted_origin_domains = args.trust_origin_domain;
        cfg.origin_trust()
            .map_err(|e| anyhow!("--trust-origin-domain: {e}"))?;
    }
    cfg.standalone = args.standalone;
    if let Some(region) = args.region {
        cfg.region = region;
    }

    let node_key = load_or_create_node_key(&cfg.data_dir)?;
    let node_pubkey = hex::encode(node_key.verifying_key().to_bytes());
    let node_pq_pubkey_sha256 =
        pipe_pq::mldsa::mldsa65_pubkey_sha256(&pipe_pq::mldsa::derive_mldsa_seed(
            pipe_pq::mldsa::BT_HEARTBEAT_MLDSA_DOMAIN,
            &node_key.to_bytes(),
        ))
        .ok();

    if args.link_account {
        let linked = link_node_to_pipe_account(
            &node_key,
            &cfg.api_url,
            config_path,
            profile_name,
            args.show_account_publicly,
        )
        .await?;
        cfg.linked_account = Some(linked);
    }

    let saved_path = cfg.save()?;
    Ok(json!({
        "initialized": true,
        "config_path": saved_path,
        "data_dir": cfg.data_dir,
        "node_pubkey": node_pubkey,
        "node_pq_pubkey_sha256": node_pq_pubkey_sha256,
        "linked_account": cfg.linked_account,
        "storage_budget_bytes": cfg.storage_budget_bytes,
        "min_free_floor_bytes": headroom.required_free_floor_bytes,
        "max_upload_bps": cfg.max_upload_bps,
        "max_download_bps": cfg.max_download_bps,
        "listen_port": cfg.listen_port,
        "enable_edge": cfg.enable_edge && !cfg.standalone,
        "edge_port": cfg.edge_port,
        "strategy": cfg.strategy,
        "standalone": cfg.standalone,
        "next_command": "pipe bt seed",
    }))
}

async fn run_seed(
    mut args: SeedArgs,
    api_url: String,
    api_url_explicit: bool,
    config_path: Option<&str>,
    profile_name: Option<&str>,
    json_output: bool,
) -> Result<()> {
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let mut cfg = match BtConfig::load(&data_dir)? {
        Some(c) => c,
        None if args.storage_budget.is_some() => BtConfig {
            data_dir: data_dir.clone(),
            api_url: api_url.clone(),
            ..BtConfig::default()
        },
        None => {
            bail!(
                "BitTorrent config not found at {}. Run `pipe bt init` first (or pass --storage-budget).",
                BtConfig::config_path(&data_dir).display()
            );
        }
    };

    cfg.data_dir = data_dir;
    if !api_url.is_empty() && (api_url_explicit || cfg.api_url.is_empty()) {
        cfg.api_url = api_url;
    }
    if let Some(raw) = args.storage_budget {
        cfg.storage_budget_bytes = parse_byte_size(&raw)?;
    }
    if let Some(raw) = args.max_upload {
        cfg.max_upload_bps = parse_byte_size(&raw)?;
    }
    if let Some(raw) = args.max_download {
        cfg.max_download_bps = parse_byte_size(&raw)?;
    }
    if let Some(port) = args.port {
        cfg.listen_port = port;
    }
    if let Some(ep) = args.edge_port {
        cfg.edge_port = ep;
    }
    if args.no_edge {
        cfg.enable_edge = false;
    }
    if args.no_workloads {
        cfg.enable_workloads = false;
    }
    if args.no_webrtc {
        cfg.enable_webrtc = false;
    }
    if let Some(raw) = args.workload_max_ram {
        cfg.workload_max_ram_bytes = Some(parse_byte_size(&raw)?);
    }
    if let Some(percent) = args.workload_max_cpu {
        cfg.workload_max_cpu_percent = Some(percent);
    }
    if let Some(percent) = args.workload_max_total_cpu {
        cfg.workload_max_total_cpu_percent = Some(percent);
    }
    if let Some(raw) = args.workload_max_disk {
        cfg.workload_max_disk_bytes = Some(parse_byte_size(&raw)?);
    }
    if let Some(raw) = args.workload_max_egress {
        cfg.workload_max_egress_bps = Some(parse_workload_egress_bps(&raw)?);
    }
    let inference_models = std::mem::take(&mut args.inference_models);
    let inference_isolate = args.inference_isolate;
    let inference_sidecar = args.inference_sidecar.take();
    let inference_wallet = args.inference_wallet.take();
    let inference_invite = args.inference_invite.take();
    let inference_price_input = args.inference_price_input;
    let inference_price_cached = args.inference_price_cached;
    let inference_price_output = args.inference_price_output;
    let inference_slots = args.inference_slots;
    let inference_backend = args.inference_backend.take();
    let inference_endpoint = std::mem::take(&mut args.inference_endpoint);
    let inference_label = args.inference_label.take();
    let inference_tunnels = std::mem::take(&mut args.inference_tunnels);
    let inference_tee_platform = args.inference_tee_platform.take();
    let inference_tee_helper = args.inference_tee_helper.take();
    if !args.trust_origin_domain.is_empty() {
        cfg.trusted_origin_domains = args.trust_origin_domain;
        cfg.origin_trust()
            .map_err(|e| anyhow!("--trust-origin-domain: {e}"))?;
    }
    if let Some(raw) = args.edge_cache_budget {
        cfg.edge_cache_max_bytes = Some(parse_byte_size(&raw)?);
    }
    if let Some(days) = args.scrub_interval_days {
        cfg.scrub_interval_days = days;
    }
    if let Some(raw) = args.scrub_max_read {
        cfg.scrub_max_read_bps = parse_byte_size(&raw)?;
    }
    if let Some(cert) = args.edge_tls_cert {
        cfg.edge_tls_cert = Some(cert);
    }
    if let Some(key) = args.edge_tls_key {
        cfg.edge_tls_key = Some(key);
    }
    if let Some(bind) = args.bind {
        cfg.bind_ip = Some(bind);
        cfg.effective_bind_ip()?;
    }
    if let Some(strategy) = args.strategy {
        cfg.strategy = strategy.parse()?;
    }
    if let Some(preset) = args.preset {
        apply_seed_preset(&mut cfg, &preset)?;
    }
    if args.standalone {
        cfg.standalone = true;
    }
    if args.no_rebalance {
        cfg.rebalance = false;
    }
    if args.no_lpd {
        cfg.enable_lpd = false;
    }
    if let Some(ref mode) = args.peer_encryption {
        cfg.peer_encryption = pipe_bittorrent::peer_tls::PeerEncryptionMode::parse_str(mode)?;
    }
    if args.allow_unsafe_formats {
        cfg.allow_unsafe_formats = true;
    }
    if args.sync_delistings {
        cfg.sync_delistings = true;
    }
    if !args.witness_keys.is_empty() {
        cfg.witness_keys = args.witness_keys;
    }
    if let Some(region) = args.region {
        cfg.region = region;
    }
    if args.no_upnp {
        cfg.enable_upnp = false;
    }
    if let Some(wd) = args.watch_dir {
        cfg.watch_dir = Some(wd);
    }
    if args.no_p2p {
        cfg.enable_p2p = false;
    }
    if args.no_slices {
        cfg.enable_slices = false;
    }
    if !args.catalog_mirrors.is_empty() {
        cfg.catalog_mirrors = args.catalog_mirrors;
    }
    if args.no_default_mirrors {
        cfg.disable_default_mirrors = true;
    }

    if args.link_account {
        // Perform one-time linkage BEFORE launching the daemon so the daemon never holds credentials or command_lock.
        let node_key = load_or_create_node_key(&cfg.data_dir)?;
        let linked = link_node_to_pipe_account(
            &node_key,
            &cfg.api_url,
            config_path,
            profile_name,
            args.show_account_publicly,
        )
        .await?;
        // Persist ONLY `linked_account` onto the saved config on disk so transient CLI overrides
        // (e.g. `--allow-unsafe-formats` or `--peer-encryption plaintext`) are never made permanent.
        let mut persisted = BtConfig::load(&cfg.data_dir)?.unwrap_or_else(|| BtConfig {
            data_dir: cfg.data_dir.clone(),
            api_url: cfg.api_url.clone(),
            storage_budget_bytes: cfg.storage_budget_bytes,
            ..BtConfig::default()
        });
        persisted.linked_account = Some(linked.clone());
        persisted.save()?;
        cfg.linked_account = Some(linked);
    }

    // Validate optional PQ TLS 1.3 cert/key pair up front before launching the daemon.
    // The edge proxy and workloads contact only trusted origin hosts: Pipe Network's own at
    // launch, plus whatever the operator added. Installed before either starts.
    let origin_trust = cfg
        .origin_trust()
        .map_err(|e| anyhow!("trusted_origin_domains in the node config: {e}"))?;
    if !json_output && !cfg.standalone && (cfg.enable_edge || cfg.enable_workloads) {
        eprintln!(
            "edge proxy and workloads may contact: {}",
            origin_trust.describe()
        );
    }
    pipe_bittorrent::origin_trust::install(origin_trust);

    if cfg.enable_edge && !cfg.standalone {
        match (&cfg.edge_tls_cert, &cfg.edge_tls_key) {
            (Some(_), Some(_)) | (None, None) => {}
            _ => bail!("both --edge-tls-cert and --edge-tls-key must be provided together"),
        }
    }

    let mut daemon = SeederDaemon::start(SeederRunOptions {
        config: cfg.clone(),
        torrent_dir: args.torrent_dir.clone(),
        dht_bootstrap_override: dht_bootstrap_override(&args.dht_bootstrap).await?,
        // Plain-HTTP loopback WebSeeds only when this node's own control plane is on loopback
        // (local development), the same rule the edge proxy and workloads follow.
        allow_insecure_loopback_webseed: is_exact_loopback_url(&cfg.api_url),
        verbose: !json_output,
    })
    .await?;

    let edge_tls_config = if cfg.enable_edge && !cfg.standalone {
        match (&cfg.edge_tls_cert, &cfg.edge_tls_key) {
            (Some(cert), Some(key)) => {
                match pipe_edge::load_pq_tls_server_config_with_node_fallback(
                    cert,
                    key,
                    &daemon.node_key(),
                )
                .context("load Pipe Edge PQ TLS certificate/key")
                {
                    Ok(tls) => Some(tls),
                    Err(err) => {
                        daemon.shutdown().await;
                        return Err(err);
                    }
                }
            }
            _ => None,
        }
    } else {
        None
    };

    // Automatically launch the companion Pipe Edge CDN server (HTTP/1.1 + HTTP/2 h2c) sharing the
    // exact same Ed25519 node identity, upload limiter, and storage budget (disabled in --standalone).
    let edge_handle = if cfg.enable_edge && !cfg.standalone {
        let bind_ip = cfg.effective_bind_ip()?;
        let allow_loopback = is_exact_loopback_url(&cfg.api_url);
        let edge_opts = pipe_edge::EdgeServerOptions {
            bind_addr: SocketAddr::new(bind_ip, cfg.edge_port),
            cache_dir: BtConfig::edge_cache_dir(&cfg.data_dir),
            api_url: cfg.api_url.clone(),
            witness_keys: cfg.witness_keys.clone(),
            node_key: Arc::new(daemon.node_key()),
            upload_limiter: daemon.upload_limiter(),
            total_storage_budget_bytes: cfg.storage_budget_bytes,
            disk_cache_override_bytes: cfg.edge_cache_max_bytes,
            ram_cache_bytes: 0,
            initial_policy: None,
            allow_loopback_origins: allow_loopback,
            tls_server_config: edge_tls_config,
            verbose: !json_output,
        };
        let started = match pipe_edge::EdgeServerHandle::start(edge_opts.clone()).await {
            Ok(h) => Ok(h),
            Err(_) if cfg.edge_port != 0 => {
                let mut fallback = edge_opts;
                fallback.bind_addr = SocketAddr::new(bind_ip, 0);
                pipe_edge::EdgeServerHandle::start(fallback).await
            }
            Err(e) => Err(e),
        };
        match started {
            Ok(h) => {
                let edge_port = h.edge_port();
                let h = Arc::new(h);
                let h_status = h.clone();
                let h_port = h.clone();
                daemon.attach_edge(
                    edge_port,
                    Arc::new(move || {
                        serde_json::to_value(h_status.status()).unwrap_or(Value::Null)
                    }),
                    Some(Arc::new(move |ext_port| {
                        h_port.set_advertised_port(ext_port);
                    })),
                );
                if !json_output {
                    let st = h.status();
                    if st.tls_required {
                        eprintln!(
                            "pipe edge CDN plane listening https/h2={} (PQ TLS X25519MLKEM768 required, disk cap {})",
                            h.local_addr(),
                            format_bytes(cfg.effective_edge_cache_bytes())
                        );
                    } else {
                        eprintln!(
                            "pipe edge CDN plane listening https/h2+h2c={} (auto PQ TLS X25519MLKEM768 + h2c, disk cap {})",
                            h.local_addr(),
                            format_bytes(cfg.effective_edge_cache_bytes())
                        );
                    }
                }
                Some(h)
            }
            Err(err) => {
                if !json_output {
                    eprintln!("warning: could not start Pipe Edge CDN plane: {err}");
                }
                None
            }
        }
    } else {
        None
    };

    let workload_handle = if !cfg.standalone && cfg.enable_workloads {
        let allow_loopback = is_exact_loopback_url(&cfg.api_url);
        let sup_opts = pipe_wasm::supervisor::WorkloadSupervisorOptions {
            data_dir: cfg.data_dir.clone(),
            api_url: cfg.api_url.clone(),
            witness_keys: cfg.witness_keys.clone(),
            node_key: Arc::new(daemon.node_key()),
            upload_limiter: daemon.upload_limiter(),
            max_disk_bytes: cfg.effective_workload_disk_bytes(),
            max_ram_per_workload_bytes: cfg.workload_max_ram_bytes.unwrap_or(512 * 1024 * 1024),
            max_egress_bps_per_workload: cfg
                .workload_max_egress_bps
                .unwrap_or(pipe_wasm::supervisor::DEFAULT_NODE_MAX_EGRESS_BPS_PER_WORKLOAD),
            allow_loopback_for_test: allow_loopback,
            verbose: !json_output,
        };
        let defaults = pipe_wasm::supervisor::WorkloadCpuLimits::default();
        let cpu_limits = pipe_wasm::supervisor::WorkloadCpuLimits {
            max_cpu_percent_per_workload: cfg
                .workload_max_cpu_percent
                .unwrap_or(defaults.max_cpu_percent_per_workload),
            max_total_cpu_percent: cfg
                .workload_max_total_cpu_percent
                .unwrap_or(defaults.max_total_cpu_percent),
        };
        match pipe_wasm::supervisor::WorkloadSupervisorHandle::start_with_cpu_limits(
            sup_opts, cpu_limits,
        ) {
            Ok(sup) => {
                let s_status = sup.clone();
                let s_reports = sup.clone();
                let s_etag = sup.clone();
                daemon.attach_workloads(
                    Arc::new(move || s_status.status_json()),
                    Arc::new(move || {
                        s_reports
                            .status_reports()
                            .into_iter()
                            .filter_map(|r| serde_json::to_value(r).ok())
                            .collect()
                    }),
                    Arc::new(move |etag| {
                        let sup_sync = s_etag.clone();
                        let quiet = json_output;
                        tokio::spawn(async move {
                            if let Err(err) = sup_sync.sync_if_etag_changed(&etag).await {
                                if !quiet {
                                    eprintln!("warning: WASM workload sync failed: {err}");
                                }
                            }
                        });
                    }),
                );
                Some(sup)
            }
            Err(err) => {
                if !json_output {
                    eprintln!("warning: could not start Pipe WASM workload supervisor: {err}");
                }
                None
            }
        }
    } else {
        None
    };

    let (inference_handle, isolated_sidecar) =
        if !cfg.standalone && (!inference_models.is_empty() || inference_sidecar.is_some()) {
            match start_embedded_inference(
                &cfg,
                EmbeddedInferenceOpts {
                    models: inference_models,
                    isolate: inference_isolate,
                    sidecar: inference_sidecar,
                    wallet: inference_wallet,
                    invite: inference_invite,
                    price_input: inference_price_input,
                    price_cached: inference_price_cached,
                    price_output: inference_price_output,
                    slots: inference_slots,
                    backend: inference_backend,
                    endpoint: inference_endpoint,
                    label: inference_label,
                    tunnels: inference_tunnels,
                    tee_platform: inference_tee_platform,
                    tee_helper: inference_tee_helper,
                },
                daemon.node_key(),
                !json_output,
            )
            .await
            {
                Ok((h, guard)) => (Some(h), guard),
                Err(err) => {
                    if let Some(sup) = workload_handle {
                        sup.shutdown_and_wait().await;
                    }
                    if let Some(h) = edge_handle {
                        h.shutdown();
                    }
                    daemon.shutdown().await;
                    return Err(err);
                }
            }
        } else {
            (None, None)
        };

    let run_res = daemon.run_forever().await;
    if let Some(inf) = inference_handle {
        inf.shutdown().await;
    }
    if let Some(mut guard) = isolated_sidecar {
        guard.shutdown().await;
    }
    if let Some(sup) = workload_handle {
        sup.shutdown_and_wait().await;
    }
    if let Some(h) = edge_handle {
        h.shutdown();
    }
    run_res?;
    Ok(())
}

struct EmbeddedInferenceOpts {
    models: Vec<String>,
    isolate: bool,
    sidecar: Option<String>,
    wallet: Option<String>,
    invite: Option<String>,
    price_input: Option<u64>,
    price_cached: Option<u64>,
    price_output: Option<u64>,
    slots: u32,
    backend: Option<String>,
    endpoint: String,
    label: Option<String>,
    tunnels: Vec<String>,
    tee_platform: Option<String>,
    tee_helper: Option<PathBuf>,
}

struct IsolatedSidecarGuard {
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl IsolatedSidecarGuard {
    async fn shutdown(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

async fn resolve_swarm_model_dir(cfg: &BtConfig, catalog_id: &str) -> Result<PathBuf> {
    let base = pipe_inference_node::validate_control_url(&cfg.api_url, false)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let resp = http
        .get(format!("{base}{}", pipe_inference_node::wire::MARKET_PATH))
        .send()
        .await?;
    let status = resp.status();
    let body = resp.bytes().await?;
    if !status.is_success() {
        bail!(
            "failed to query marketplace for swarm repo of {catalog_id} ({status}): {}",
            String::from_utf8_lossy(&body)
        );
    }
    let market: Value = serde_json::from_slice(&body)?;
    let swarm_repo_id = market["models"]
        .as_array()
        .and_then(|models| models.iter().find(|m| m["id"].as_str() == Some(catalog_id)))
        .and_then(|m| m["swarm_repo_id"].as_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            anyhow!(
                "model {catalog_id:?} does not publish a swarm_repo_id in {}; pass {catalog_id}=/path/to/weights",
                pipe_inference_node::wire::MARKET_PATH
            )
        })?;
    let state = pipe_bittorrent::daemon::PersistedDaemonState::load(&cfg.data_dir)?;
    let matched = state.archives.values().find(|a| {
        if a.delisted_remote {
            return false;
        }
        let repo = format!("{}/{}", a.namespace, a.name);
        let repo_tag = format!("{}/{}:{}", a.namespace, a.name, a.tag);
        repo.eq_ignore_ascii_case(&swarm_repo_id)
            || repo_tag.eq_ignore_ascii_case(&swarm_repo_id)
            || a.infohash_v2.eq_ignore_ascii_case(&swarm_repo_id)
            || a.infohash_v1.eq_ignore_ascii_case(&swarm_repo_id)
    });
    let Some(archive) = matched else {
        bail!(
            "model {catalog_id} ({swarm_repo_id}) is not seeded locally; run: pipe bt pull {swarm_repo_id} --handoff"
        );
    };
    let ih_key = if !archive.infohash_v2.is_empty() {
        archive.infohash_v2.as_str()
    } else {
        archive.infohash_v1.as_str()
    };
    let primary = BtConfig::archive_weight_dir(&cfg.data_dir, ih_key, &archive.torrent_name);
    if primary.exists() {
        return Ok(primary);
    }
    if let Some(legacy) = BtConfig::legacy_weight_dir(&cfg.data_dir, &archive.torrent_name) {
        if legacy.exists() {
            return Ok(legacy);
        }
    }
    bail!(
        "weights for {catalog_id} ({swarm_repo_id}) are missing on disk; run: pipe bt pull {swarm_repo_id} --handoff"
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_serve_local_child(
    exe: &Path,
    catalog_id: &str,
    model_dir: &str,
    backend_name: &str,
    slots: u32,
    bind: &str,
    port_file: &Path,
    token_file: &Path,
) -> Result<std::process::Child> {
    std::process::Command::new(exe)
        .args([
            "inference",
            "serve-local",
            "--catalog-id",
            catalog_id,
            "--model-dir",
            model_dir,
            "--backend",
            backend_name,
            "--slots",
            &slots.max(1).to_string(),
            "--bind",
            bind,
            "--port-file",
        ])
        .arg(port_file)
        .arg("--auth-token-file")
        .arg(token_file)
        .arg("--exit-on-stdin-eof")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .map_err(|e| anyhow!("spawn isolated serve-local worker: {e}"))
}

async fn start_isolated_sidecar(
    state_dir: &Path,
    catalog_id: String,
    model_dir: String,
    backend_name: String,
    slots: u32,
    verbose: bool,
) -> Result<(String, String, IsolatedSidecarGuard)> {
    std::fs::create_dir_all(state_dir)?;
    let exe = std::env::current_exe().context("resolve current pipe executable path")?;
    let port_file = state_dir.join("serve-local.url");
    let token_file = state_dir.join("serve-local.token");
    let _ = std::fs::remove_file(&port_file);
    let mut token_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut token_bytes);
    let token = hex::encode(token_bytes);
    pipe_inference_node::journal::write_private_atomic(&token_file, token.as_bytes())?;
    let mut child = spawn_serve_local_child(
        &exe,
        &catalog_id,
        &model_dir,
        &backend_name,
        slots,
        "127.0.0.1:0",
        &port_file,
        &token_file,
    )?;
    let mut child_stdin = child.stdin.take();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let url = loop {
        if let Some(status) = child.try_wait()? {
            drop(child_stdin.take());
            let _ = std::fs::remove_file(&token_file);
            let _ = std::fs::remove_file(&port_file);
            bail!("isolated serve-local worker exited early with {status}");
        }
        if let Ok(raw) = std::fs::read_to_string(&port_file) {
            let trimmed = raw.trim().to_owned();
            if pipe_inference_node::backend::is_loopback_http_url(&trimmed) {
                break trimmed;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            drop(child_stdin.take());
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&token_file);
            let _ = std::fs::remove_file(&port_file);
            bail!("timed out waiting for isolated serve-local worker to bind");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let fixed_bind = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or("127.0.0.1:0")
        .to_owned();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let url_out = url.clone();
    let token_out = token;
    let task = tokio::spawn(async move {
        let mut backoff = Duration::from_millis(500);
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    drop(child_stdin.take());
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(&token_file);
                    let _ = std::fs::remove_file(&port_file);
                    break;
                }
                _ = tokio::time::sleep(Duration::from_secs(2)) => {
                    match child.try_wait() {
                        Ok(None) => {
                            backoff = Duration::from_millis(500);
                        }
                        Ok(Some(status)) => {
                            drop(child_stdin.take());
                            if verbose {
                                eprintln!("warning: isolated serve-local worker exited ({status}); restarting in {backoff:?}");
                            }
                            tokio::select! {
                                _ = stop_rx.changed() => {
                                    let _ = std::fs::remove_file(&token_file);
                                    let _ = std::fs::remove_file(&port_file);
                                    break;
                                }
                                _ = tokio::time::sleep(backoff) => {}
                            }
                            backoff = (backoff * 2).min(Duration::from_secs(15));
                            match spawn_serve_local_child(
                                &exe,
                                &catalog_id,
                                &model_dir,
                                &backend_name,
                                slots,
                                &fixed_bind,
                                &port_file,
                                &token_file,
                            ) {
                                Ok(mut new_child) => {
                                    child_stdin = new_child.stdin.take();
                                    child = new_child;
                                }
                                Err(e) => {
                                    eprintln!("warning: failed to restart isolated serve-local worker: {e}");
                                    let _ = std::fs::remove_file(&token_file);
                                    let _ = std::fs::remove_file(&port_file);
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            drop(child_stdin.take());
                            eprintln!("warning: isolated serve-local wait error: {e}");
                            let _ = std::fs::remove_file(&token_file);
                            let _ = std::fs::remove_file(&port_file);
                            break;
                        }
                    }
                }
            }
        }
    });
    Ok((
        url_out,
        token_out,
        IsolatedSidecarGuard {
            stop_tx,
            task: Some(task),
        },
    ))
}

async fn start_embedded_inference(
    cfg: &BtConfig,
    opts: EmbeddedInferenceOpts,
    node_key: SigningKey,
    verbose: bool,
) -> Result<(
    pipe_inference_node::InferenceNodeHandle,
    Option<IsolatedSidecarGuard>,
)> {
    if opts.models.is_empty() {
        bail!("--inference-model CATALOG_ID[=TARGET] is required when enabling inference");
    }
    let price = match (opts.price_input, opts.price_output) {
        (Some(input), Some(output)) => Some(pipe_inference_node::wire::OfferPrice {
            input_micros_per_mtok: input,
            cached_input_micros_per_mtok: opts.price_cached.unwrap_or(input),
            output_micros_per_mtok: output,
        }),
        (None, None) => None,
        _ => bail!("specify both --inference-price-input and --inference-price-output together"),
    };
    let mut tunnel_overrides = std::collections::HashMap::new();
    for entry in &opts.tunnels {
        let (pk, addr) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("--inference-tunnel must be GATEWAY_PUBKEY=HOST:PORT"))?;
        tunnel_overrides.insert(pk.trim().to_owned(), addr.trim().to_owned());
    }
    let mut parsed_models: Vec<(String, String)> = Vec::with_capacity(opts.models.len());
    for raw in &opts.models {
        let (cat, target) = match raw.split_once('=') {
            Some((c, t)) => (c.trim().to_owned(), t.trim().to_owned()),
            None => (raw.trim().to_owned(), "swarm".to_owned()),
        };
        if opts.sidecar.is_none() && target.eq_ignore_ascii_case("swarm") {
            let dir = resolve_swarm_model_dir(cfg, &cat).await?;
            parsed_models.push((cat, dir.to_string_lossy().into_owned()));
        } else {
            parsed_models.push((cat, target));
        }
    }

    let state_dir = cfg.data_dir.join("inference");
    let (backend, isolated_guard): (
        Arc<dyn pipe_inference_node::InferenceBackend>,
        Option<IsolatedSidecarGuard>,
    ) = if let Some(sidecar_url) = opts.sidecar.as_deref() {
        let specs = parsed_models
            .iter()
            .map(|(cat, local)| pipe_inference_node::ServedModelSpec {
                catalog_id: cat.clone(),
                local_name: local.clone(),
                backend: opts.backend.clone().unwrap_or_else(|| "sidecar".into()),
                revision_sha256: None,
                slots: opts.slots.max(1),
                context_tokens: 8192,
                max_output_tokens: 2048,
                price,
            })
            .collect();
        (
            Arc::new(pipe_inference_node::SidecarBackend::new(
                sidecar_url,
                specs,
            )?),
            None,
        )
    } else if opts.isolate {
        if parsed_models.len() != 1 {
            bail!("--inference-isolate currently supports a single --inference-model");
        }
        let backend_name = opts.backend.clone().unwrap_or_else(|| "cpu".into());
        let (cat, dir) = &parsed_models[0];
        let (sidecar_url, auth_token, guard) = start_isolated_sidecar(
            &state_dir,
            cat.clone(),
            dir.clone(),
            backend_name.clone(),
            opts.slots.max(1),
            verbose,
        )
        .await?;
        let spec = pipe_inference_node::ServedModelSpec {
            catalog_id: cat.clone(),
            local_name: cat.clone(),
            backend: backend_name,
            revision_sha256: None,
            slots: opts.slots.max(1),
            context_tokens: 8192,
            max_output_tokens: 2048,
            price,
        };
        (
            Arc::new(
                pipe_inference_node::SidecarBackend::new(&sidecar_url, vec![spec])?
                    .with_bearer_token(auth_token),
            ),
            Some(guard),
        )
    } else {
        bail!(
            "embedded pipefold-core is not bundled in this public pipe build; run an external `pipefold serve` (or OpenAI/Anthropic-compatible server) on loopback and pass --inference-sidecar http://127.0.0.1:PORT"
        );
    };

    let direct_bind = if opts.endpoint == pipe_inference_node::wire::TUNNEL_ENDPOINT {
        None
    } else {
        opts.endpoint
            .strip_prefix("http://")
            .or_else(|| opts.endpoint.strip_prefix("https://"))
            .and_then(|rest| rest.split('/').next())
            .and_then(|hp| hp.parse::<SocketAddr>().ok())
    };
    let tee = match (opts.tee_platform, opts.tee_helper) {
        (Some(platform), Some(helper_bin)) => {
            if !pipe_inference_node::wire::tee_platform_ok(&platform) {
                bail!("unsupported --inference-tee-platform {platform:?}");
            }
            Some(pipe_inference_node::TeeNodeConfig {
                platform,
                helper_bin,
            })
        }
        (None, None) => None,
        _ => bail!("specify both --inference-tee-platform and --inference-tee-helper together"),
    };
    let inf_cfg = pipe_inference_node::InferenceNodeConfig {
        control_url: cfg.api_url.clone(),
        endpoint: opts.endpoint,
        direct_bind,
        label: opts.label.unwrap_or_else(|| "pipe-node".into()),
        payout_wallet: opts.wallet,
        invite: opts.invite,
        state_dir,
        tunnel_overrides,
        allow_insecure_http_control: false,
        tee,
        verbose,
    };
    let handle =
        pipe_inference_node::InferenceNodeHandle::start(inf_cfg, node_key, backend).await?;
    Ok((handle, isolated_guard))
}

fn run_pack(args: PackArgs) -> Result<Value> {
    let (namespace, name) = args
        .name
        .split_once('/')
        .ok_or_else(|| anyhow!("--name must be formatted as 'namespace/name'"))?;
    let trackers = if args.trackers.is_empty() {
        if args.private {
            Vec::new()
        } else {
            DEFAULT_PIPE_TRACKERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        }
    } else {
        args.trackers
    };
    let packing_profile = PackingProfile::parse(&args.packing_profile)?;
    let opts = PackOptions {
        source: ArchiveSource::Local,
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        tag: args.tag,
        revision: args.revision,
        trackers,
        webseeds: args.webseeds,
        dereference_symlinks: args.dereference_symlinks,
        override_piece_length: None,
        packing_profile,
        override_torrent_name: None,
        private: args.private,
    };
    let mut packed = pack_path(&args.path, &opts)?;

    if let Some(key_path) = args.sign_key {
        let signing_key = load_ed25519_keypair_file(&key_path)
            .with_context(|| format!("load signing key {}", key_path.display()))?;
        packed
            .manifest
            .sign_witness(&args.witness_id, &signing_key)?;
    }

    let torrent_out = args
        .out
        .unwrap_or_else(|| PathBuf::from(format!("{}.pipe.torrent", packed.meta.name)));
    let manifest_out = args
        .manifest
        .unwrap_or_else(|| PathBuf::from(format!("{}.pipe.manifest.json", packed.meta.name)));
    if let Some(parent) = torrent_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = manifest_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(&torrent_out, &packed.torrent_bytes)?;
    fs::write(&manifest_out, serde_json::to_vec_pretty(&packed.manifest)?)?;

    Ok(json!({
        "torrent_path": torrent_out,
        "manifest_path": manifest_out,
        "torrent_name": packed.meta.name,
        "canonical_spec": packed.manifest.canonical_spec,
        "private": packed.meta.is_private,
        "infohash_v2": packed.manifest.infohash_v2,
        "infohash_v1": packed.manifest.infohash_v1,
        "piece_length": packed.manifest.piece_length,
        "total_bytes": packed.manifest.total_bytes,
        "files": packed.manifest.files.len(),
        "safety": packed.manifest.safety,
        "magnet_uri": packed.magnet_uri,
    }))
}

fn sanitize_share_slug(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(120)
        .collect();
    let trimmed = cleaned.trim_matches(|c| matches!(c, '.' | '-'));
    if trimmed.is_empty() {
        "model".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn derive_share_model_name(path: &Path, explicit_name: Option<&str>) -> Result<(String, String)> {
    if let Some(raw) = explicit_name.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((ns, nm)) = raw.split_once('/') {
            return Ok((sanitize_share_slug(ns), sanitize_share_slug(nm)));
        }
        return Ok(("local".to_owned(), sanitize_share_slug(raw)));
    }
    let stem = if path.is_file() {
        path.file_stem().or_else(|| path.file_name())
    } else {
        path.file_name()
    }
    .and_then(|s| s.to_str())
    .unwrap_or("model");
    Ok(("local".to_owned(), sanitize_share_slug(stem)))
}

fn path_has_any_symlink_component(root: &Path, rel: &str) -> bool {
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        cur.push(comp);
        if fs::symlink_metadata(&cur).is_ok_and(|md| md.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

struct ShareStageCleanup(Option<PathBuf>);

impl Drop for ShareStageCleanup {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn stage_dereferenced_share_root(
    source_root: &Path,
    data_dir: &Path,
    infohash_v2: &str,
    meta: &pipe_bittorrent::pack::TorrentMeta,
) -> Result<(PathBuf, ShareStageCleanup)> {
    let has_symlink = meta
        .files
        .iter()
        .any(|f| path_has_any_symlink_component(source_root, &f.path));
    if !has_symlink {
        return Ok((source_root.to_path_buf(), ShareStageCleanup(None)));
    }
    let nonce: u64 = rand::random();
    let stage_base = data_dir
        .join("shared")
        .join(format!("{infohash_v2}-{nonce:016x}"));
    let stage_dir = stage_base.join("weights");
    let cleanup = ShareStageCleanup(Some(stage_base));
    fs::create_dir_all(&stage_dir)?;
    for f in &meta.files {
        let src = fs::canonicalize(source_root.join(&f.path))
            .with_context(|| format!("resolve symlinked model file {}", f.path))?;
        let src_md = fs::metadata(&src)
            .with_context(|| format!("inspect dereferenced model file {}", f.path))?;
        if !src_md.is_file() {
            bail!(
                "dereferenced share path {} does not resolve to a regular file",
                f.path
            );
        }
        let dst = stage_dir.join(&f.path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if dst.exists() {
            let _ = fs::remove_file(&dst);
        }
        if fs::hard_link(&src, &dst).is_err() {
            fs::copy(&src, &dst)
                .with_context(|| format!("stage dereferenced model file {}", f.path))?;
        }
    }
    Ok((stage_dir, cleanup))
}

async fn wait_share_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn run_share(args: ShareArgs, json_output: bool) -> Result<()> {
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    if args.allow_peers.iter().any(|s| s.trim().is_empty()) {
        bail!("--allow-peer cannot be empty or whitespace");
    }
    let allowed_pubkeys = parse_allowed_peer_pubkeys(&args.allow_peers)?;
    let is_private = args.private || !allowed_pubkeys.is_empty();
    let peer_encryption = match args.peer_encryption.as_deref() {
        Some(raw) => PeerEncryptionMode::parse_str(raw)?,
        None if is_private => PeerEncryptionMode::Require,
        None => PeerEncryptionMode::Prefer,
    };
    if !allowed_pubkeys.is_empty() && peer_encryption == PeerEncryptionMode::Plaintext {
        bail!("--allow-peer requires PQ TLS 1.3 (--peer-encryption require); cannot combine with --peer-encryption plaintext");
    }
    if !args.dereference_symlinks
        && fs::symlink_metadata(&args.path).is_ok_and(|m| m.file_type().is_symlink())
    {
        bail!(
            "refusing to share symlinked path {} without --dereference-symlinks",
            args.path.display()
        );
    }
    // Validate networking flags upfront BEFORE hashing multi-GiB model weights or writing torrents.
    let bind_ip: IpAddr = match args.bind.as_deref() {
        Some(raw) => raw
            .parse()
            .with_context(|| format!("invalid --bind IP '{raw}'"))?,
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let max_upload_bps = match args.max_upload.as_deref() {
        Some(raw) => parse_byte_size(raw)?,
        None => 0,
    };
    let dht_bootstrap = dht_bootstrap_override(&args.dht_bootstrap).await?;

    let (namespace, name) = derive_share_model_name(&args.path, args.name.as_deref())?;
    let trackers = if args.trackers.is_empty() {
        if is_private {
            Vec::new()
        } else {
            DEFAULT_PIPE_TRACKERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        }
    } else {
        args.trackers.clone()
    };

    let pack_opts = PackOptions {
        source: ArchiveSource::Local,
        namespace: namespace.clone(),
        name: name.clone(),
        tag: args.tag.clone(),
        revision: None,
        trackers,
        webseeds: args.webseeds.clone(),
        dereference_symlinks: args.dereference_symlinks,
        override_piece_length: None,
        packing_profile: PackingProfile::StandardV1_1,
        override_torrent_name: None,
        private: is_private,
    };
    let path_for_pack = args.path.clone();
    let packed = tokio::task::spawn_blocking(move || pack_path(&path_for_pack, &pack_opts))
        .await
        .map_err(|e| anyhow!("pack task failed: {e}"))??;

    if !packed.manifest.safety.flagged_files.is_empty() && !args.allow_unsafe_formats {
        bail!(
            "refusing to share unsafe pickle/code-bearing files ({}) — pass --allow-unsafe-formats to explicitly share them",
            packed.manifest.safety.flagged_files.join(", ")
        );
    }

    let node_key = load_or_create_node_key(&data_dir)?;
    let node_pubkey = hex::encode(node_key.verifying_key().to_bytes());
    let default_torrent_out = args.out.is_none();
    let torrent_out = args.out.unwrap_or_else(|| {
        data_dir
            .join("shared")
            .join(format!("{}.pipe.torrent", packed.manifest.infohash_v2))
    });
    if let Some(parent) = torrent_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    if is_private || default_torrent_out {
        crate::keyring::atomic_private_write(&torrent_out, &packed.torrent_bytes)?;
    } else {
        fs::write(&torrent_out, &packed.torrent_bytes)?;
    }

    let raw_source_root = if args.path.is_file() {
        args.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        args.path.clone()
    };
    let source_root = fs::canonicalize(&raw_source_root)
        .with_context(|| format!("resolve share source path {}", raw_source_root.display()))?;

    let (seed_root, _stage_cleanup) = if args.dereference_symlinks {
        let source_root_bg = source_root.clone();
        let data_dir_bg = data_dir.clone();
        let ih2_bg = packed.manifest.infohash_v2.clone();
        let meta_bg = packed.meta.clone();
        tokio::task::spawn_blocking(move || {
            stage_dereferenced_share_root(&source_root_bg, &data_dir_bg, &ih2_bg, &meta_bg)
        })
        .await
        .map_err(|e| anyhow!("stage dereferenced share task failed: {e}"))??
    } else {
        (source_root, ShareStageCleanup(None))
    };

    // Public shares try zero-copy handoff to a running local `pipe bt seed` daemon unless the
    // user requested foreground-only networking/security options that the daemon cannot honor.
    let must_seed_foreground = args.foreground
        || is_private
        || !allowed_pubkeys.is_empty()
        || peer_encryption == PeerEncryptionMode::Require
        || args.port != 0
        || args.bind.is_some()
        || args.max_upload.is_some()
        || args.no_lpd
        || !args.dht_bootstrap.is_empty();
    if !must_seed_foreground {
        if let Ok(true) = handoff_archive_to_daemon(
            &data_dir,
            &packed.meta,
            &seed_root,
            Some(&namespace),
            Some(&name),
            Some(&args.tag),
        )
        .await
        {
            let pull_cmd = format!("pipe bt pull '{}'", packed.magnet_uri);
            let res = json!({
                "status": "handed_off_to_daemon",
                "handed_off_to_daemon": true,
                "model": format!("{namespace}/{name}@{}", args.tag),
                "private": false,
                "peer_encryption": peer_encryption.as_str(),
                "node_pubkey": node_pubkey,
                "infohash_v2": packed.manifest.infohash_v2,
                "infohash_v1": packed.manifest.infohash_v1,
                "total_bytes": packed.manifest.total_bytes,
                "files": packed.manifest.files.len(),
                "torrent_path": torrent_out,
                "magnet_uri": packed.magnet_uri,
                "pull_command": pull_cmd,
            });
            return output::print(&res, json_output);
        }
    }

    let started = SwarmNode::bind(SocketAddr::new(bind_ip, args.port), max_upload_bps, 0).await?;
    let node = started.node;
    node.set_identity_key(Arc::new(node_key));
    let lpd_active = !is_private && !args.no_lpd && node.enable_lpd();

    let swarm = node
        .add_torrent(
            packed.meta.clone(),
            &seed_root,
            &[],
            SwarmConfig {
                allow_webseed: false,
                peer_encryption,
                allowed_peer_pubkeys: allowed_pubkeys.clone(),
                read_only_seed: true,
                ..SwarmConfig::default()
            },
        )
        .await?;

    let dht = if !is_private {
        let d = DhtNode::start(node.udp_mux(), started.dht_rx);
        match dht_bootstrap.as_deref() {
            Some(addrs) if !addrs.is_empty() => {
                let _ = d.bootstrap(addrs).await;
            }
            Some(_) => {}
            None => {
                let _ = d.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
            }
        }
        let mut announce_hashes = vec![packed.meta.wire_infohash()];
        if let Some(v2) = packed.meta.infohash_v2 {
            let mut v2_trunc = [0u8; 20];
            v2_trunc.copy_from_slice(&v2[..20]);
            if !announce_hashes.contains(&v2_trunc) {
                announce_hashes.push(v2_trunc);
            }
        }
        for ih in announce_hashes {
            let _ = d.announce_peer(ih, node.tcp_addr().port()).await;
        }
        Some(d)
    } else {
        None
    };
    if !packed.meta.trackers.is_empty() {
        let _ = swarm.announce_trackers(TrackerEvent::Started).await;
    }

    let listen_addr = node.tcp_addr();
    let display_peer = if listen_addr.ip().is_unspecified() {
        format!("<YOUR_IP>:{}", listen_addr.port())
    } else {
        listen_addr.to_string()
    };
    let pull_cmd = if is_private {
        if peer_encryption == PeerEncryptionMode::Plaintext {
            format!(
                "pipe bt pull '{}' --no-webseed --peer {display_peer} --peer-encryption plaintext",
                packed.magnet_uri
            )
        } else {
            format!(
                "pipe bt pull '{}' --no-webseed --peer {display_peer} --allow-peer {node_pubkey}",
                packed.magnet_uri
            )
        }
    } else {
        format!("pipe bt pull '{}'", packed.magnet_uri)
    };
    let summary = json!({
        "status": "seeding",
        "handed_off_to_daemon": false,
        "model": format!("{namespace}/{name}@{}", args.tag),
        "private": is_private,
        "lpd_active": lpd_active,
        "peer_encryption": peer_encryption.as_str(),
        "allowed_peers": allowed_pubkeys.len(),
        "listen_addr": listen_addr.to_string(),
        "node_pubkey": node_pubkey,
        "infohash_v2": packed.manifest.infohash_v2,
        "infohash_v1": packed.manifest.infohash_v1,
        "total_bytes": packed.manifest.total_bytes,
        "files": packed.manifest.files.len(),
        "torrent_path": torrent_out,
        "magnet_uri": packed.magnet_uri,
        "pull_command": pull_cmd,
    });
    output::print(&summary, json_output)?;
    if !json_output {
        eprintln!(
            "Seeding {} ({}) on {} (PQ TLS: {}, private: {}, LPD: {}). Press Ctrl+C to stop.",
            packed.meta.name,
            format_bytes(packed.manifest.total_bytes),
            listen_addr,
            peer_encryption.as_str(),
            is_private,
            lpd_active
        );
        eprintln!("Share this command:\n  {pull_cmd}");
        if is_private {
            eprintln!("Your node TLS pubkey (--allow-peer): {node_pubkey}");
        }
    }

    let mut announce_tick = tokio::time::interval(std::time::Duration::from_secs(600));
    announce_tick.tick().await;
    loop {
        tokio::select! {
            _ = wait_share_termination_signal() => break,
            _ = announce_tick.tick() => {
                if let Some(ref d) = dht {
                    let _ = d.announce_peer(packed.meta.wire_infohash(), listen_addr.port()).await;
                    if let Some(v2) = packed.meta.infohash_v2 {
                        let mut v2_trunc = [0u8; 20];
                        v2_trunc.copy_from_slice(&v2[..20]);
                        if v2_trunc != packed.meta.wire_infohash() {
                            let _ = d.announce_peer(v2_trunc, listen_addr.port()).await;
                        }
                    }
                }
                if !packed.meta.trackers.is_empty() {
                    let _ = swarm.announce_trackers(TrackerEvent::None).await;
                }
            }
        }
    }

    if !packed.meta.trackers.is_empty() {
        let _ = swarm.announce_trackers(TrackerEvent::Stopped).await;
    }
    if let Some(d) = dht {
        d.shutdown().await;
    }
    node.shutdown().await;
    Ok(())
}

fn run_verify(args: VerifyArgs, api_url: &str) -> Result<Value> {
    let torrent_bytes =
        fs::read(&args.torrent).with_context(|| format!("read {}", args.torrent.display()))?;
    let manifest: Option<ModelManifest> = match args.manifest {
        Some(p) => {
            let raw = fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
            Some(serde_json::from_str(&raw).context("parse manifest JSON")?)
        }
        None => None,
    };
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let trusted = pipe_bittorrent::manifest::TrustedWitnessKeySet::resolve_explicit_or_cached(
        &args.witness_keys,
        Some(&data_dir),
        api_url,
    );
    let require_pq = trusted.requires_pq();
    if manifest.is_some()
        && (pipe_bittorrent::manifest::has_explicit_ed25519_witness_pins(&args.witness_keys)
            || pipe_bittorrent::manifest::has_explicit_pq_witness_pins()
            || trusted.has_any_pin_history())
        && trusted.ed25519_pubkeys.is_empty()
    {
        bail!(
            "witness verification failed: all configured or cached Ed25519 witness keys were revoked or invalid"
        );
    }
    let report = verify_local_archive_with_pq(
        &args.dir,
        &torrent_bytes,
        manifest.as_ref(),
        &trusted.ed25519_pubkeys,
        &trusted.pq_pubkey_sha256,
        require_pq,
        pipe_bittorrent::pack::allow_legacy_v1_sha1(),
    )?;
    Ok(serde_json::to_value(report)?)
}

async fn run_index_hf(
    args: IndexHfArgs,
    api_url: String,
    config_path: Option<&str>,
    profile_name: Option<&str>,
    json_output: bool,
) -> Result<Value> {
    let mut opts = IndexHfOptions::new(&args.repo);
    opts.revision = args.revision;
    opts.hf_base_url = args.hf_base_url;
    let explicit_token = if let Some(ref token_file) = args.hf_token_file {
        read_lease_token_arg(None, Some(token_file))?
    } else {
        args.hf_token.filter(|s| !s.trim().is_empty())
    };
    opts.hf_token = explicit_token.or_else(|| {
        if urls_share_origin(
            &opts.hf_base_url,
            pipe_bittorrent::index_hf::DEFAULT_HF_BASE_URL,
        ) {
            std::env::var("HF_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        }
    });
    opts.extra_webseeds = args.webseeds;
    opts.packing_profile = PackingProfile::parse(&args.packing_profile)?;
    opts.skip_unsafe_files = !args.include_unsafe_files;
    opts.progress = !json_output;

    let packed = index_huggingface_repo(&opts).await?;
    fs::create_dir_all(&args.out_dir)?;
    let torrent_out = args
        .out_dir
        .join(format!("{}.pipe.torrent", packed.meta.name));
    let manifest_out = args
        .out_dir
        .join(format!("{}.pipe.manifest.json", packed.meta.name));
    fs::write(&torrent_out, &packed.torrent_bytes)?;
    fs::write(&manifest_out, serde_json::to_vec_pretty(&packed.manifest)?)?;

    let mut submitted = Value::Null;
    if args.submit {
        if !is_https_or_loopback(&api_url) {
            bail!("refusing to send submission token over non-HTTPS URL '{api_url}'");
        }
        let client = CatalogClient::new(&api_url)?;
        // Prefer an explicit witness/admin submission token file or dedicated env var, falling
        // back to the origin-scoped Pipe CLI bearer token.
        let explicit_submit_token = if let Some(ref token_file) = args.submit_token_file {
            read_lease_token_arg(None, Some(token_file))?
        } else {
            std::env::var("PIPE_BT_SUBMIT_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    std::env::var("LATTICE_MODELS_WITNESS_SUBMIT_TOKEN")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                })
        };
        let token = match explicit_submit_token {
            Some(tok) => Some(tok),
            None => {
                // SECURITY: Scope both `PIPE_CLI_TOKEN` and the saved Pipe session token strictly
                // to `profile.control_api_url`'s origin so a custom `--api-url` cannot exfiltrate
                // tokens.
                try_read_pipe_bearer_token(&api_url, config_path, profile_name, true, true).await
            }
        };
        submitted = client
            .submit_indexed(&packed.torrent_bytes, &packed.manifest, token.as_deref())
            .await?;
    }

    Ok(json!({
        "repo": args.repo,
        "torrent_name": packed.meta.name,
        "canonical_spec": packed.manifest.canonical_spec,
        "torrent_path": torrent_out,
        "manifest_path": manifest_out,
        "infohash_v2": packed.manifest.infohash_v2,
        "infohash_v1": packed.manifest.infohash_v1,
        "piece_length": packed.manifest.piece_length,
        "total_bytes": packed.manifest.total_bytes,
        "files": packed.manifest.files.len(),
        "safety": packed.manifest.safety,
        "webseeds": packed.manifest.webseeds,
        "magnet_uri": packed.magnet_uri,
        "submitted": submitted,
    }))
}

async fn run_status(data_dir: &Path, require_running: bool) -> Result<Value> {
    if let Ok(IpcResponse::Ok { data }) = send_ipc_request(data_dir, &IpcRequest::Status).await {
        return Ok(data);
    }
    if require_running {
        bail!(
            "pipe bt seeder daemon is not running on {}",
            ipc_endpoint_display(data_dir)
        );
    }
    let cfg = BtConfig::load(data_dir)?;
    let state = PersistedDaemonState::load(data_dir)?;
    let committed: u64 = state.archives.values().map(|a| a.total_bytes).sum();
    Ok(json!({
        "running": false,
        "data_dir": data_dir,
        "ipc_endpoint": ipc_endpoint_display(data_dir),
        "config_initialized": cfg.is_some(),
        "storage_budget_bytes": cfg.as_ref().map(|c| c.storage_budget_bytes),
        "standalone": cfg.as_ref().map(|c| c.standalone),
        "persisted_archives": state.archives.len(),
        "committed_bytes": committed,
    }))
}

async fn run_prune(data_dir: &Path, delisted_only: bool) -> Result<Value> {
    if let Ok(resp) = send_ipc_request(data_dir, &IpcRequest::Prune { delisted_only }).await {
        return match resp {
            IpcResponse::Ok { data } => Ok(data),
            IpcResponse::Err { message } => bail!("{message}"),
        };
    }
    // SECURITY/SAFETY: Acquire the exclusive `.daemon.lock` before performing any offline file
    // deletion so a busy daemon whose IPC timed out during reconciliation can NEVER be corrupted.
    let _lock = acquire_data_dir_lock(data_dir)
        .context("cannot run offline prune while pipe bt seed daemon holds data_dir lock")?;
    let mut state = PersistedDaemonState::load(data_dir)?;
    let targets: Vec<String> = state
        .archives
        .iter()
        .filter(|(_, a)| !a.pinned && (!delisted_only || a.delisted_remote))
        .map(|(k, _)| k.clone())
        .collect();
    let mut removed = Vec::new();
    for ih in targets {
        if let Some(arch) = state.archives.remove(&ih) {
            let tpath = BtConfig::torrents_dir(data_dir).join(format!("{ih}.torrent"));
            let _ = fs::remove_file(tpath);
            let scoped = BtConfig::archive_weight_dir(data_dir, &ih, &arch.torrent_name);
            if fs::symlink_metadata(&scoped).is_ok_and(|md| md.is_dir()) {
                let _ = fs::remove_dir_all(scoped);
            }
            let legacy_claimed_by_other = BtConfig::legacy_weight_dir_claimed_by_other(
                data_dir,
                state
                    .archives
                    .values()
                    .map(|o| (o.infohash_v2.as_str(), o.torrent_name.as_str())),
                &ih,
                &arch.torrent_name,
            );
            if !legacy_claimed_by_other {
                if let Some(wdir) = BtConfig::legacy_weight_dir(data_dir, &arch.torrent_name) {
                    if fs::symlink_metadata(&wdir).is_ok_and(|md| md.is_dir()) {
                        let _ = fs::remove_dir_all(wdir);
                    }
                }
            }
            removed.push(ih);
        }
    }
    state.save(data_dir)?;
    Ok(json!({"pruned": removed, "offline": true}))
}

async fn send_and_unwrap(data_dir: &Path, req: &IpcRequest) -> Result<Value> {
    match send_ipc_request(data_dir, req).await? {
        IpcResponse::Ok { data } => Ok(data),
        IpcResponse::Err { message } => bail!("{message}"),
    }
}

/// Non-sensitive diagnostics snapshot for `pipe doctor` (zero credentials or tokens).
pub async fn doctor_summary() -> Value {
    let data_dir = default_data_dir();
    let cfg = BtConfig::load(&data_dir).ok().flatten();
    if let Ok(IpcResponse::Ok { data }) = send_ipc_request(&data_dir, &IpcRequest::Status).await {
        return json!({
            "config_initialized": cfg.is_some(),
            "daemon_running": true,
            "standalone": data["standalone"],
            "storage_budget_bytes": data["storage_budget_bytes"],
            "committed_bytes": data["committed_bytes"],
            "dht_routing_nodes": data["dht_routing_nodes"],
            "active_swarms": data["swarms"].as_array().map(|a| a.len()).unwrap_or(0),
        });
    }
    let persisted = PersistedDaemonState::load(&data_dir)
        .map(|s| s.archives.len())
        .unwrap_or(0);
    json!({
        "config_initialized": cfg.is_some(),
        "daemon_running": false,
        "standalone": cfg.as_ref().map(|c| c.standalone),
        "storage_budget_bytes": cfg.as_ref().map(|c| c.storage_budget_bytes),
        "persisted_archives": persisted,
    })
}

async fn link_node_to_pipe_account(
    node_key: &SigningKey,
    api_url: &str,
    config_path: Option<&str>,
    profile_name: Option<&str>,
    show_account_publicly: bool,
) -> Result<String> {
    let store = ConfigStore::load(config_path)?;
    let (name, mut profile) = store.profile(profile_name)?;
    if !api_url.is_empty() {
        if std::env::var_os("PIPE_CLI_TOKEN").is_some()
            && !urls_share_origin(api_url, &profile.control_api_url)
        {
            bail!(
                "refusing to send PIPE_CLI_TOKEN to API URL '{}' whose origin differs from profile control_api_url '{}'",
                api_url,
                profile.control_api_url
            );
        }
        profile.control_api_url = api_url.to_owned();
    }
    let client = ControlClient::new(profile, format!("{}:{}", store.path.display(), name))?;
    let _lock = client.secrets.command_lock()?;
    client.require_login()?;
    let ctx = client.get("/v1/cli/context").await?;
    let account_id = resolve_cli_context_account_id(&ctx);
    let node_pubkey = hex::encode(node_key.verifying_key().to_bytes());
    let ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let msg = format!("pipe-bt-link-v1\n{node_pubkey}\n{account_id}\n{ts}");
    let sig = hex::encode(node_key.sign(msg.as_bytes()).to_bytes());
    let pq_sig = pipe_pq::mldsa::PqDetachedSignature::sign_mldsa65_from_root(
        pipe_pq::mldsa::BT_LINK_MLDSA_DOMAIN,
        &node_key.to_bytes(),
        msg.as_bytes(),
    )
    .ok();
    let mut body = json!({
        "node_pubkey": node_pubkey,
        "account_id": account_id,
        "timestamp": ts,
        "signature_hex": sig,
        "show_account_publicly": show_account_publicly,
    });
    if let Some(pq) = pq_sig {
        body["pq_signature"] = json!(pq);
    }
    client
        .post("/v1/models/swarm/nodes/link", body)
        .await
        .context("failed to register node linkage with Pipe API")?;
    Ok(account_id)
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

async fn run_cross_seed_cli(args: CrossSeedArgs, api_url: String) -> Result<Value> {
    let mut scan_roots = args.dirs;
    if args.auto {
        for p in discover_default_model_caches() {
            if !scan_roots.contains(&p) {
                scan_roots.push(p);
            }
        }
    }
    if scan_roots.is_empty() {
        bail!("pass --auto or at least one directory to scan for existing model caches");
    }
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    if args.daemon && !args.dry_run {
        match send_ipc_request(&data_dir, &IpcRequest::Status).await {
            Ok(IpcResponse::Ok { .. }) => {}
            _ => bail!(
                "pipe bt seeder daemon is not running on {}; start `pipe bt seed` or omit --daemon",
                ipc_endpoint_display(&data_dir)
            ),
        }
    }
    let report = run_cross_seed(&CrossSeedOptions {
        scan_roots,
        data_dir: data_dir.clone(),
        api_url: (!args.standalone).then_some(api_url),
        local_manifests_dir: args.manifests_dir,
        witness_keys: args.witness_keys,
        allow_unverified: args.allow_unverified,
        dry_run: args.dry_run,
        allow_copy_fallback: args.allow_copy,
        daemon_mode: args.daemon,
    })
    .await?;

    let mut registered_in_daemon = Vec::new();
    let mut daemon_errors = Vec::new();
    if args.daemon && !args.dry_run {
        let stage_base = data_dir.join("cross-seed-staging");
        for m in &report.matches {
            if m.linked {
                let stage_root = m
                    .staging_dir
                    .as_deref()
                    .and_then(|p| p.parent())
                    .filter(|root| root.starts_with(&stage_base));
                let req = match (&m.staging_dir, &m.staged_torrent) {
                    (Some(stage_dir), Some(stage_torrent)) => IpcRequest::ImportCrossSeed {
                        infohash_v2: m.infohash_v2.clone(),
                        staging_dir: stage_dir.display().to_string(),
                        torrent_path: stage_torrent.display().to_string(),
                        namespace: m.namespace.clone(),
                        name: m.name.clone(),
                        tag: m.tag.clone(),
                    },
                    _ => {
                        let tpath = BtConfig::torrents_dir(&data_dir)
                            .join(format!("{}.torrent", m.infohash_v2));
                        IpcRequest::Pin {
                            target: tpath.display().to_string(),
                        }
                    }
                };
                match send_ipc_request(&data_dir, &req).await {
                    Ok(IpcResponse::Ok { .. }) => {
                        registered_in_daemon.push(m.infohash_v2.clone());
                    }
                    Ok(IpcResponse::Err { message }) => {
                        if let Some(root) = stage_root {
                            let _ = std::fs::remove_dir_all(root);
                        }
                        daemon_errors.push(format!("{}: {message}", m.infohash_v2));
                    }
                    Err(e) => {
                        // Do NOT delete `stage_root` on transport/timeout errors: the daemon may
                        // have already queued or started `ImportCrossSeed`, and deleting the
                        // staging directory mid-swap would race with the daemon's rename.
                        daemon_errors.push(format!("{}: {e}", m.infohash_v2));
                    }
                }
            }
        }
    }
    if !daemon_errors.is_empty() {
        bail!(
            "failed to import {} cross-seeded archive(s) into running daemon (registered {}): {}",
            daemon_errors.len(),
            registered_in_daemon.len(),
            daemon_errors.join("; ")
        );
    }

    let mut out = serde_json::to_value(&report)?;
    out["registered_in_daemon"] = json!(registered_in_daemon);
    Ok(out)
}

fn resolve_cli_context_account_id(ctx: &Value) -> String {
    ctx["principal"]["owner_wallet"]
        .as_str()
        .or_else(|| ctx["principal"]["account_id"].as_str())
        .or_else(|| ctx["owner_wallet"].as_str())
        .or_else(|| ctx["account_id"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("linked")
        .to_owned()
}

async fn run_proxy_cli(args: ProxyArgs, api_url: String, json_output: bool) -> Result<()> {
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let cache_dir = args
        .cache_dir
        .unwrap_or_else(|| data_dir.join("hf-proxy-cache"));
    let max_upload_bps = match args.max_upload {
        Some(raw) => parse_byte_size(&raw)?,
        None => DEFAULT_PULL_SEED_UPLOAD_BPS,
    };
    let max_cache_bytes = match args.max_cache_bytes {
        Some(raw) => parse_byte_size(&raw)?,
        None => pipe_bittorrent::hf_proxy::DEFAULT_PROXY_MAX_CACHE_BYTES,
    };
    let explicit_lease = read_lease_token_arg(args.lease.as_deref(), args.lease_file.as_deref())?;
    let webseed_lease = load_local_webseed_lease(&api_url, &data_dir, explicit_lease.as_deref());
    let allow_insecure_loopback_webseed = is_exact_loopback_url(&api_url);
    run_hf_proxy(HfProxyOptions {
        bind_addr: args.addr,
        data_dir,
        cache_dir,
        api_url,
        witness_keys: args.witness_keys,
        allow_webseed: !args.no_webseed,
        allow_insecure_loopback_webseed,
        dht_only: args.dht,
        max_upload_bps,
        max_cache_bytes,
        webseed_lease,
        explicit_webseed_lease: explicit_lease.is_some(),
        allow_unsafe_formats: args.allow_unsafe_formats,
        disable_telemetry: args.no_telemetry,
        verbose: !json_output,
    })
    .await?;
    Ok(())
}

async fn run_leaderboard_cli(args: LeaderboardArgs, api_url: String) -> Result<Value> {
    let client = CatalogClient::new(api_url)?;
    let stats = client.fetch_stats().await?;
    let lb = client
        .fetch_leaderboard(args.limit.clamp(1, 100), args.linked_only)
        .await?;
    Ok(json!({
        "stats": stats,
        "leaderboard": lb.items,
    }))
}

async fn run_lease_cli(
    command: LeaseCommands,
    api_url: String,
    config_path: Option<&str>,
    profile_name: Option<&str>,
) -> Result<Value> {
    let client = CatalogClient::new(&api_url)?;
    match command {
        LeaseCommands::Pricing => Ok(client.fetch_pricing().await?),
        LeaseCommands::Boost {
            wallet_key,
            data_dir,
        } => {
            if !is_https_or_loopback(&api_url) {
                bail!(
                    "refusing to send credentials or wallet proofs over non-HTTPS API URL '{api_url}'"
                );
            }
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let resp = if let Some(kp_path) = wallet_key {
                let key = load_ed25519_keypair_file(&kp_path)?;
                // Propagate pricing fetch errors instead of silently downgrading to unpinned v1;
                // only fall back to v1 when an older server returns HTTP 200 without `mesh_id`.
                let pricing = client.fetch_pricing().await?;
                let mesh_id = pricing["mesh_id"].as_str().map(ToOwned::to_owned);
                client
                    .request_pipe_boost_lease_with_mesh(None, Some(&key), mesh_id.as_deref())
                    .await?
            } else {
                let bearer =
                    try_read_pipe_bearer_token(&api_url, config_path, profile_name, false, true)
                        .await
                        .ok_or_else(|| {
                        anyhow!(
                            "PIPE Boost requires either `pipe login` for this API origin or `--wallet-key <SOLANA_KEYPAIR_FILE>`"
                        )
                    })?;
                client.request_pipe_boost_lease(Some(&bearer), None).await?
            };
            let stored = store_lease_response(&dir, &api_url, &resp)?;
            Ok(json!({
                "saved_path": BtConfig::lease_path(&dir),
                "lease": redacted_lease_json(&stored),
            }))
        }
        LeaseCommands::Create {
            size,
            max_spend,
            wallet,
            wallet_key,
            idempotency_key,
            payment_signature,
            data_dir,
        } => {
            if !is_https_or_loopback(&api_url) {
                bail!(
                    "refusing to send bearer tokens, wallet proofs, or payment signatures over non-HTTPS API URL '{api_url}'"
                );
            }
            if wallet.is_some() && wallet_key.is_some() {
                bail!("pass either --wallet or --wallet-key, not both");
            }
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let requested_bytes = parse_byte_size(&size)?;
            if requested_bytes == 0 {
                bail!("--size must be greater than zero");
            }
            let idem = idempotency_key.unwrap_or_else(Uuid::new_v4);
            let loaded_key = match wallet_key {
                Some(ref kp_path) => Some(load_ed25519_keypair_file(kp_path)?),
                None => None,
            };
            let pay_sig = match payment_signature {
                Some(raw) => Some(read_payment_signature_arg(&raw)?),
                None => None,
            };
            // Never send the logged-in Pipe session Bearer token when the user explicitly selects
            // an anonymous wallet / keypair flow (prevents accidental account USDC charges and
            // wallet-to-account linkage). Passing `--payment-signature` alone keeps Bearer auth so
            // logged-in Pipe users with $0 account credit can settle Step 2 of their x402 invoice.
            let bearer =
                if should_attach_bearer_for_turbo_create(wallet.as_deref(), loaded_key.is_some()) {
                    try_read_pipe_bearer_token(&api_url, config_path, profile_name, false, true)
                        .await
                } else {
                    None
                };
            let may_qualify_lovepipe = bearer.is_some() || loaded_key.is_some();
            let pricing = if max_spend.is_some() || loaded_key.is_some() {
                Some(client.fetch_pricing().await?)
            } else {
                None
            };
            let max_price_atoms = match max_spend {
                Some(ref cap_str) => Some(enforce_max_spend_guard_from_pricing(
                    pricing.as_ref().expect("pricing fetched for max_spend"),
                    requested_bytes,
                    cap_str,
                    may_qualify_lovepipe,
                )?),
                None => None,
            };
            let mesh_id = pricing
                .as_ref()
                .and_then(|p| p["mesh_id"].as_str())
                .map(ToOwned::to_owned);
            let outcome = client
                .request_turbo_lease_with_mesh(
                    requested_bytes,
                    &idem.to_string(),
                    bearer.as_deref(),
                    wallet.as_deref(),
                    loaded_key.as_ref(),
                    pay_sig.as_deref(),
                    max_price_atoms,
                    mesh_id.as_deref(),
                )
                .await?;
            match outcome {
                SwarmLeaseOutcome::Issued(resp) => {
                    let stored = store_lease_response(&dir, &api_url, &resp)?;
                    Ok(json!({
                        "status": "issued",
                        "idempotency_key": idem,
                        "saved_path": BtConfig::lease_path(&dir),
                        "lease": redacted_lease_json(&stored),
                    }))
                }
                SwarmLeaseOutcome::PaymentRequired {
                    payment_required_header,
                    body,
                } => Ok(json!({
                    "status": "payment_required",
                    "idempotency_key": idem,
                    "payment_required_header": payment_required_header,
                    "x402": body,
                    "next_command": format_lease_resume_command(
                        &size,
                        idem,
                        wallet.as_deref(),
                        wallet_key.as_deref(),
                        max_spend.as_deref(),
                        true,
                    ),
                })),
                SwarmLeaseOutcome::Pending { body } => Ok(json!({
                    "status": "pending",
                    "idempotency_key": idem,
                    "invoice": body,
                    "next_command": format_lease_resume_command(
                        &size,
                        idem,
                        wallet.as_deref(),
                        wallet_key.as_deref(),
                        max_spend.as_deref(),
                        false,
                    ),
                })),
            }
        }
        LeaseCommands::Status {
            lease,
            lease_file,
            data_dir,
        } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let stored = StoredSwarmLease::load(&dir)?;
            let explicit_lease = read_lease_token_arg(lease.as_deref(), lease_file.as_deref())?;
            // SECURITY: Only send saved `lease.json` bearer token when target `api_url` shares the
            // exact origin stored in `lease.json` and uses HTTPS (or loopback), preventing
            // cross-origin exfiltration if `--control-api-url` points elsewhere.
            let stored_origin_match = stored
                .as_ref()
                .is_some_and(|s| urls_share_origin(&s.api_url, &api_url));
            let tok = explicit_lease.or_else(|| {
                if stored_origin_match {
                    stored.as_ref().map(|s| s.lease_token.clone())
                } else {
                    None
                }
            });
            let Some(token) = tok else {
                return Ok(json!({
                    "active": false,
                    "tier": "free",
                    "lease_path": BtConfig::lease_path(&dir),
                    "origin_mismatch": stored.is_some() && !stored_origin_match,
                }));
            };
            if !is_https_or_loopback(&api_url) {
                bail!("refusing to send swarm lease bearer token over non-HTTPS URL '{api_url}'");
            }
            let (remote, remote_error) = match client.fetch_current_lease(&token).await {
                Ok(val) => {
                    if let Some(ref cur) = stored {
                        if cur.lease_token.trim() == token.trim() {
                            let rem = val["remaining_bytes"].as_u64();
                            let active = val["active"].as_bool().unwrap_or(true);
                            let metered =
                                val["granted_bytes"].as_u64().unwrap_or(cur.granted_bytes) > 0;
                            let exhausted = metered && rem == Some(0);
                            let expired = !active && !exhausted;
                            let _ = StoredSwarmLease::sync_observed_outcome(
                                &dir,
                                &pipe_bittorrent::webseed::WebSeedLeaseOutcome {
                                    token: token.clone(),
                                    exhausted,
                                    expired,
                                    remaining_bytes: rem,
                                },
                            );
                        }
                    }
                    (Some(val), None)
                }
                Err(e) => (None, Some(e.to_string())),
            };
            let refreshed_local = StoredSwarmLease::load(&dir).ok().flatten();
            let mut out = json!({
                "lease_path": BtConfig::lease_path(&dir),
                "local": refreshed_local.as_ref().map(redacted_lease_json),
                "remote": remote,
            });
            if let Some(err_msg) = remote_error {
                out["remote_error"] = json!(err_msg);
            }
            Ok(out)
        }
        LeaseCommands::Clear { data_dir } => {
            let dir = data_dir.unwrap_or_else(default_data_dir);
            let cleared = StoredSwarmLease::clear(&dir)?;
            Ok(json!({
                "cleared": cleared,
                "lease_path": BtConfig::lease_path(&dir),
            }))
        }
    }
}

fn read_lease_token_arg(
    explicit: Option<&str>,
    lease_file: Option<&Path>,
) -> Result<Option<String>> {
    if let Some(path) = lease_file {
        use std::io::Read;
        let md = fs::symlink_metadata(path)
            .with_context(|| format!("inspect lease file {}", path.display()))?;
        if md.file_type().is_symlink() || !md.is_file() {
            bail!(
                "refusing symlinked or non-regular --lease-file {}",
                path.display()
            );
        }
        if md.len() > 4096 {
            bail!("--lease-file {} exceeds 4096-byte limit", path.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = md.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                eprintln!(
                    "WARNING: --lease-file {} has mode {:04o} (recommend chmod 0600)",
                    path.display(),
                    mode
                );
            }
        }
        let file = fs::File::open(path)
            .with_context(|| format!("open --lease-file {}", path.display()))?;
        let fmd = file.metadata()?;
        if !fmd.is_file() {
            bail!("refusing non-regular --lease-file {}", path.display());
        }
        let mut buf = Vec::with_capacity((fmd.len() as usize).min(4096));
        file.take(4097)
            .read_to_end(&mut buf)
            .with_context(|| format!("read --lease-file {}", path.display()))?;
        if buf.len() > 4096 {
            bail!("--lease-file {} exceeds 4096-byte limit", path.display());
        }
        let raw = String::from_utf8(buf)
            .with_context(|| format!("--lease-file {} must be UTF-8", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("--lease-file {} is empty", path.display());
        }
        return Ok(Some(trimmed.to_owned()));
    }
    Ok(explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned))
}

fn load_local_webseed_lease(
    api_url: &str,
    data_dir: &Path,
    explicit_token: Option<&str>,
) -> Option<WebSeedLease> {
    if let Some(tok) = explicit_token.filter(|s| !s.trim().is_empty()) {
        return WebSeedLease::for_api_url(api_url, tok, "custom", 32);
    }
    let stored = StoredSwarmLease::load(data_dir).ok().flatten()?;
    if !stored.is_valid_now() {
        return None;
    }
    let lease = WebSeedLease::for_api_url(
        &stored.api_url,
        stored.lease_token,
        stored.tier,
        stored.max_concurrency as usize,
    )?;
    let target_origin = WebSeedLease::for_api_url(api_url, "x", "x", 1)?.origin;
    (lease.origin == target_origin).then_some(lease)
}

#[allow(clippy::too_many_arguments)]
async fn resolve_pull_webseed_lease(
    api_url: &str,
    data_dir: &Path,
    explicit_token: Option<&str>,
    turbo: bool,
    turbo_size: &str,
    max_spend: Option<&str>,
    wallet: Option<&str>,
    dht_only: bool,
    config_path: Option<&str>,
    profile_name: Option<&str>,
) -> Result<Option<WebSeedLease>> {
    let existing = load_local_webseed_lease(api_url, data_dir, explicit_token);
    if !turbo {
        if existing.is_some() || dht_only {
            return Ok(existing);
        }
        // Best-effort FREE LovePIPE 5x boost for logged-in users (never spends money or mutates/
        // refreshes the saved interactive session on read-only model pulls).
        if is_https_or_loopback(api_url) {
            if let Some(bearer) =
                try_read_pipe_bearer_token(api_url, config_path, profile_name, false, false).await
            {
                if let Ok(client) = CatalogClient::new(api_url) {
                    if let Ok(resp) = client.request_pipe_boost_lease(Some(&bearer), None).await {
                        // Never overwrite an active `paid_turbo` lease belonging to another origin
                        // with a temporary free `pipe_boost` lease.
                        let has_other_valid_paid = StoredSwarmLease::load(data_dir)
                            .ok()
                            .flatten()
                            .is_some_and(|s| s.is_valid_now() && s.tier == "paid_turbo");
                        if !has_other_valid_paid {
                            if let Err(e) = store_lease_response(data_dir, api_url, &resp) {
                                eprintln!(
                                    "WARNING: failed to save PIPE Boost lease to {}: {e}",
                                    BtConfig::lease_path(data_dir).display()
                                );
                            }
                        }
                        return Ok(WebSeedLease::for_api_url(
                            api_url,
                            resp.lease_token,
                            resp.tier,
                            resp.max_concurrency as usize,
                        ));
                    }
                }
            }
        }
        return Ok(None);
    }

    // Explicit `--turbo` requested: reuse an existing valid `paid_turbo` lease if present AND
    // consistent with any explicitly requested `--wallet`.
    if let Some(ref cur) = existing {
        if explicit_token.is_some() {
            return Ok(existing);
        }
        if cur.tier == "paid_turbo" {
            let wallet_matches = match wallet.map(str::trim).filter(|w| !w.is_empty()) {
                None => true,
                Some(wanted_wallet) => {
                    let wanted_hex = normalize_solana_wallet_hex(wanted_wallet);
                    StoredSwarmLease::load(data_dir)
                        .ok()
                        .flatten()
                        .is_some_and(|s| {
                            let stored = s.payer_wallet.trim();
                            if stored.is_empty() {
                                return false;
                            }
                            let stored_hex = normalize_solana_wallet_hex(stored);
                            match (stored_hex.as_deref(), wanted_hex.as_deref()) {
                                (Some(sh), Some(wh)) => sh == wh,
                                // Base58 addresses are case-sensitive; never compare raw strings
                                // case-insensitively.
                                _ => stored == wanted_wallet,
                            }
                        })
                }
            };
            if wallet_matches {
                return Ok(existing);
            }
        }
    }

    if !is_https_or_loopback(api_url) {
        bail!("refusing to send credentials or request paid turbo lease over non-HTTPS API URL '{api_url}'");
    }

    let requested_bytes = parse_byte_size(turbo_size)?;
    if requested_bytes == 0 {
        bail!("--turbo-size must be greater than zero");
    }
    let client = CatalogClient::new(api_url)?;
    // Never attach the logged-in Pipe session Bearer token when the user explicitly passes an
    // anonymous `--wallet` for x402 settlement.
    let bearer = if wallet.is_some() {
        None
    } else {
        try_read_pipe_bearer_token(api_url, config_path, profile_name, false, true).await
    };
    let max_price_atoms = match max_spend {
        Some(cap_str) => Some(
            enforce_max_spend_guard(&client, requested_bytes, cap_str, bearer.is_some()).await?,
        ),
        None => None,
    };
    let idem = Uuid::new_v4();
    match client
        .request_turbo_lease(
            requested_bytes,
            &idem.to_string(),
            bearer.as_deref(),
            wallet,
            None,
            None,
            max_price_atoms,
        )
        .await?
    {
        SwarmLeaseOutcome::Issued(resp) => {
            if let Err(e) = store_lease_response(data_dir, api_url, &resp) {
                eprintln!(
                    "WARNING: Paid Turbo lease {} was issued but could not be persisted to {}: {e}",
                    resp.lease_id,
                    BtConfig::lease_path(data_dir).display()
                );
            }
            Ok(WebSeedLease::for_api_url(
                api_url,
                resp.lease_token,
                resp.tier,
                resp.max_concurrency as usize,
            ))
        }
        SwarmLeaseOutcome::PaymentRequired { body, .. } => {
            let atoms = body["accepts"][0]["amount"].as_str().unwrap_or("unknown");
            let next_cmd =
                format_lease_resume_command(turbo_size, idem, wallet, None, max_spend, true);
            bail!(
                "Turbo lease requires x402 USDC payment ({atoms} USDC atoms, idempotency_key={idem}). \
                 Fund your Pipe account (`pipe pay topup`) or complete anonymous x402 via:\n  {next_cmd}"
            );
        }
        SwarmLeaseOutcome::Pending { .. } => {
            let next_cmd =
                format_lease_resume_command(turbo_size, idem, wallet, None, max_spend, false);
            bail!("Turbo lease invoice {idem} is confirming on Solana; retry with `{next_cmd}`");
        }
    }
}

fn redacted_lease_json(stored: &StoredSwarmLease) -> Value {
    json!({
        "lease_id": stored.lease_id,
        "tier": stored.tier,
        "api_url": stored.api_url,
        "payer_wallet": stored.payer_wallet,
        "granted_bytes": stored.granted_bytes,
        "used_bytes": stored.used_bytes,
        "remaining_bytes": stored.remaining_bytes,
        "price_atoms": stored.price_atoms,
        "pipe_discount_applied": stored.pipe_discount_applied,
        "max_concurrency": stored.max_concurrency,
        "expires_at_unix": stored.expires_at_unix,
    })
}

fn store_lease_response(
    data_dir: &Path,
    api_url: &str,
    resp: &SwarmLeaseResponse,
) -> Result<StoredSwarmLease> {
    let stored = StoredSwarmLease {
        lease_id: resp.lease_id.clone(),
        lease_token: resp.lease_token.clone(),
        tier: resp.tier.clone(),
        api_url: api_url.to_owned(),
        payer_wallet: resp.payer_wallet.clone(),
        granted_bytes: resp.granted_bytes,
        used_bytes: resp.used_bytes,
        remaining_bytes: if resp.remaining_bytes > 0 {
            resp.remaining_bytes
        } else {
            resp.granted_bytes.saturating_sub(resp.used_bytes)
        },
        price_atoms: resp.price_atoms,
        pipe_discount_applied: resp.pipe_discount_applied || resp.pipe_eligible,
        max_concurrency: resp.max_concurrency,
        expires_at_unix: resp.expires_at_unix,
    };
    stored.save(data_dir)?;
    Ok(stored)
}

fn should_attach_bearer_for_turbo_create(wallet: Option<&str>, has_wallet_key: bool) -> bool {
    wallet.is_none() && !has_wallet_key
}

fn format_lease_resume_command(
    size: &str,
    idem: Uuid,
    wallet: Option<&str>,
    wallet_key: Option<&Path>,
    max_spend: Option<&str>,
    include_payment_sig: bool,
) -> String {
    let mut cmd = format!("pipe bt lease create --size {size} --idempotency-key {idem}");
    if let Some(cap) = max_spend.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.push_str(&format!(" --max-spend {cap}"));
    }
    if let Some(kp) = wallet_key {
        cmd.push_str(&format!(" --wallet-key {}", kp.display()));
    } else if let Some(w) = wallet {
        cmd.push_str(&format!(" --wallet {w}"));
    }
    if include_payment_sig {
        cmd.push_str(" --payment-signature <SIGNED_X402_FILE>");
    }
    cmd
}

async fn enforce_max_spend_guard(
    client: &CatalogClient,
    requested_bytes: u64,
    max_spend_usdc: &str,
    may_qualify_lovepipe: bool,
) -> Result<u64> {
    let pricing = client.fetch_pricing().await?;
    enforce_max_spend_guard_from_pricing(
        &pricing,
        requested_bytes,
        max_spend_usdc,
        may_qualify_lovepipe,
    )
}

fn enforce_max_spend_guard_from_pricing(
    pricing: &Value,
    requested_bytes: u64,
    max_spend_usdc: &str,
    may_qualify_lovepipe: bool,
) -> Result<u64> {
    let cap_atoms = parse_usdc_to_atoms(max_spend_usdc)?;
    let full_per_gb = pricing["tiers"]["paid_turbo"]["price_atoms_per_gb"]
        .as_u64()
        .ok_or_else(|| {
            anyhow!(
                "swarm pricing response missing integer tiers.paid_turbo.price_atoms_per_gb; refusing to proceed under --max-spend"
            )
        })?;
    let min_atoms = pricing["tiers"]["paid_turbo"]["min_lease_atoms"]
        .as_u64()
        .ok_or_else(|| {
            anyhow!(
                "swarm pricing response missing integer tiers.paid_turbo.min_lease_atoms; refusing to proceed under --max-spend"
            )
        })?;
    // When the caller proves wallet ownership (Pipe session or --wallet-key) and LovePIPE is
    // enabled, use the discounted per-GB rate as the client-side lower bound so eligible LovePIPE
    // holders aren't falsely blocked locally; the server still enforces `max_price_atoms`
    // atomically against the true quote before charging or issuing an invoice.
    let lovepipe_enabled = pricing["lovepipe_enabled"].as_bool().unwrap_or(false);
    let effective_floor_per_gb = if may_qualify_lovepipe && lovepipe_enabled {
        pricing["tiers"]["paid_turbo"]["pipe_discounted_atoms_per_gb"]
            .as_u64()
            .map(|d| d.min(full_per_gb))
            .unwrap_or(full_per_gb)
    } else {
        full_per_gb
    };
    let gb = requested_bytes.div_ceil(1_000_000_000).max(1);
    let est_atoms = gb.saturating_mul(effective_floor_per_gb).max(min_atoms);
    if est_atoms > cap_atoms {
        bail!(
            "estimated Turbo lease cost ({:.6} USDC) exceeds --max-spend ({} USDC); aborting without charging",
            est_atoms as f64 / 1_000_000.0,
            max_spend_usdc
        );
    }
    Ok(cap_atoms)
}

/// Parse an exact decimal USDC string (e.g. `"0.50"`, `"2"`, `"1.25"`) into 6-decimal USDC atoms.
fn parse_usdc_to_atoms(raw: &str) -> Result<u64> {
    let trimmed = raw.trim().trim_start_matches('$');
    if trimmed.is_empty() || trimmed.starts_with('-') {
        bail!("invalid USDC amount '{raw}'");
    }
    let (whole_str, frac_str) = trimmed.split_once('.').unwrap_or((trimmed, ""));
    if (whole_str.is_empty() && frac_str.is_empty())
        || frac_str.len() > 6
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        bail!("invalid USDC amount '{raw}' (up to 6 decimal places)");
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse()
            .with_context(|| format!("invalid USDC amount '{raw}'"))?
    };
    let mut padded_frac = frac_str.to_owned();
    while padded_frac.len() < 6 {
        padded_frac.push('0');
    }
    let frac: u64 = padded_frac
        .parse()
        .with_context(|| format!("invalid USDC fractional amount '{raw}'"))?;
    whole
        .checked_mul(1_000_000)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| anyhow!("USDC amount overflow '{raw}'"))
}

fn urls_share_origin(a: &str, b: &str) -> bool {
    let (Ok(ua), Ok(ub)) = (reqwest::Url::parse(a), reqwest::Url::parse(b)) else {
        return false;
    };
    let (Some(ha), Some(hb)) = (ua.host_str(), ub.host_str()) else {
        return false;
    };
    ua.scheme().eq_ignore_ascii_case(ub.scheme())
        && ha.eq_ignore_ascii_case(hb)
        && ua.port_or_known_default() == ub.port_or_known_default()
}

/// Read the active Pipe session Bearer token (or `PIPE_CLI_TOKEN` when `allow_env_token` is true).
/// When `allow_refresh` is true, acquires the profile `command_lock()` before refreshing an
/// expired or near-expiry local session so concurrent CLI processes cannot race single-use
/// refresh tokens.
/// SECURITY:
/// - Strictly scoped to the profile's own `control_api_url` origin so passing an arbitrary
///   `--control-url` or `--api-url` can never exfiltrate credentials.
/// - When `PIPE_CLI_TOKEN` is set in the environment, NEVER falls through to the interactive user
///   session (preserving automation credential isolation even when `allow_env_token` is false).
async fn try_read_pipe_bearer_token(
    api_url: &str,
    config_path: Option<&str>,
    profile_name: Option<&str>,
    allow_env_token: bool,
    allow_refresh: bool,
) -> Option<String> {
    let store = ConfigStore::load(config_path).ok()?;
    let (name, profile) = store.profile(profile_name).ok()?;
    if !urls_share_origin(api_url, &profile.control_api_url) {
        return None;
    }
    if let Some(raw_env_token) = std::env::var_os("PIPE_CLI_TOKEN") {
        if !allow_env_token {
            return None;
        }
        let env_token = raw_env_token.into_string().ok()?;
        let trimmed = env_token.trim();
        let valid = trimmed.starts_with("pcli_c_")
            && trimmed.len() == 71
            && trimmed[7..].bytes().all(|b| b.is_ascii_hexdigit());
        return valid.then(|| trimmed.to_owned());
    }
    let client = ControlClient::new(profile, format!("{}:{}", store.path.display(), name)).ok()?;
    let mut session = client.session().ok().flatten()?;
    let now = chrono::Utc::now().timestamp();
    let expires_at = session
        .obtained_at_unix
        .map(|obtained| obtained.saturating_add(session.expires_in as i64));
    if expires_at.is_some_and(|exp| exp <= now + 60) {
        if allow_refresh {
            let _lock = client.secrets.command_lock().ok()?;
            // Invalidate the in-memory cache after taking `command_lock()` so any session
            // refreshed by a sibling process is reloaded instead of replaying a spent token.
            client.secrets.invalidate("session");
            session = client.session().ok().flatten()?;
            let locked_now = chrono::Utc::now().timestamp();
            let locked_exp = session
                .obtained_at_unix
                .map(|obtained| obtained.saturating_add(session.expires_in as i64));
            if locked_exp.is_some_and(|exp| exp <= locked_now + 60) {
                let _ = client.refresh().await;
                client.secrets.invalidate("session");
                session = client.session().ok().flatten()?;
            }
        }
        let final_now = chrono::Utc::now().timestamp();
        let final_exp = session
            .obtained_at_unix
            .map(|obtained| obtained.saturating_add(session.expires_in as i64));
        if final_exp.is_some_and(|exp| exp <= final_now) {
            return None;
        }
    }
    (!session.access_token.is_empty()).then_some(session.access_token.clone())
}

fn normalize_solana_wallet_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(trimmed.to_ascii_lowercase());
    }
    let decoded = bs58::decode(trimmed).into_vec().ok()?;
    if decoded.len() == 32 {
        Some(hex::encode(decoded))
    } else {
        None
    }
}

/// Load a 32-byte Ed25519 secret seed from either a 64-hex file or a Solana CLI JSON `[u8; 64]` keypair.
fn load_ed25519_keypair_file(path: &Path) -> Result<SigningKey> {
    use std::io::Read;
    use zeroize::Zeroizing;

    const MAX_KEYPAIR_FILE_BYTES: u64 = 64 * 1024;
    let md = fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    if md.file_type().is_symlink() || !md.is_file() {
        bail!(
            "refusing symlinked or non-regular keypair file {}",
            path.display()
        );
    }
    if md.len() > MAX_KEYPAIR_FILE_BYTES {
        bail!("keypair file {} exceeds size limit", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = md.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "WARNING: keypair file {} has mode {:04o} (recommend chmod 0600)",
                path.display(),
                mode
            );
        }
    }
    let file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let fmd = file.metadata()?;
    if !fmd.is_file() {
        bail!("refusing non-regular keypair file {}", path.display());
    }
    let mut raw_bytes = Zeroizing::new(Vec::with_capacity((fmd.len() as usize).min(4096)));
    file.take(MAX_KEYPAIR_FILE_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if raw_bytes.len() as u64 > MAX_KEYPAIR_FILE_BYTES {
        bail!("keypair file {} exceeds size limit", path.display());
    }
    let raw = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *raw_bytes))
            .with_context(|| format!("keypair file {} must be UTF-8", path.display()))?,
    );
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        let bytes = Zeroizing::new(
            serde_json::from_str::<Vec<u8>>(trimmed)
                .with_context(|| format!("parse Solana JSON keypair {}", path.display()))?,
        );
        if bytes.len() < 32 {
            bail!("Solana JSON keypair must contain at least 32 bytes");
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes[..32]);
        return Ok(SigningKey::from_bytes(&seed));
    }
    let bytes = Zeroizing::new(
        hex::decode(trimmed)
            .with_context(|| format!("decode hex Ed25519 key {}", path.display()))?,
    );
    if bytes.len() != 32 {
        bail!("Ed25519 key file must be 64 hex chars or Solana JSON keypair");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

fn read_payment_signature_arg(raw: &str) -> Result<String> {
    use std::io::Read;
    const MAX_PAYMENT_SIG_BYTES: u64 = 256 * 1024;
    let trimmed_raw = raw.trim();
    let p = Path::new(trimmed_raw);
    if let Ok(md) = fs::symlink_metadata(p) {
        if md.file_type().is_symlink() || !md.is_file() {
            bail!(
                "refusing symlinked or non-regular --payment-signature file {}",
                p.display()
            );
        }
        if md.len() > MAX_PAYMENT_SIG_BYTES {
            bail!(
                "--payment-signature file {} exceeds 256 KiB limit",
                p.display()
            );
        }
        let file = fs::File::open(p).with_context(|| format!("open {}", p.display()))?;
        let mut buf = Vec::with_capacity((md.len() as usize).min(4096));
        file.take(MAX_PAYMENT_SIG_BYTES + 1)
            .read_to_end(&mut buf)
            .with_context(|| format!("read {}", p.display()))?;
        if buf.len() as u64 > MAX_PAYMENT_SIG_BYTES {
            bail!(
                "--payment-signature file {} exceeds 256 KiB limit",
                p.display()
            );
        }
        let content = String::from_utf8(buf)
            .with_context(|| format!("--payment-signature file {} must be UTF-8", p.display()))?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            bail!("--payment-signature file {} is empty", p.display());
        }
        if trimmed.starts_with('{') {
            use base64::{engine::general_purpose::STANDARD, Engine};
            return Ok(STANDARD.encode(trimmed.as_bytes()));
        }
        return Ok(trimmed.to_owned());
    }
    let looks_like_path = trimmed_raw.starts_with('/')
        || trimmed_raw.starts_with('.')
        || trimmed_raw.starts_with('~')
        || trimmed_raw.contains('\\')
        || [".json", ".txt", ".sig", ".b64"]
            .iter()
            .any(|ext| trimmed_raw.to_ascii_lowercase().ends_with(ext))
        || (trimmed_raw.contains('/')
            && (trimmed_raw.contains('.') || trimmed_raw.contains(' ') || trimmed_raw.len() < 32));
    if looks_like_path {
        bail!(
            "--payment-signature file '{}' does not exist (pass an existing file path or raw base64 signature)",
            trimmed_raw
        );
    }
    if trimmed_raw.is_empty() {
        bail!("--payment-signature cannot be empty");
    }
    Ok(trimmed_raw.to_owned())
}

/// `--workload-max-egress`: a byte rate like `--max-upload`, except that `0`/`unlimited` is
/// refused. The ceiling exists to bound untrusted workloads, so it is never switched off.
fn parse_workload_egress_bps(raw: &str) -> Result<u64> {
    let bps = parse_byte_size(raw)?;
    if bps == 0 {
        bail!(
            "--workload-max-egress must be a positive rate such as 4MB/s (there is no unlimited)"
        );
    }
    Ok(bps)
}

/// Apply a memorable community seeding preset (`all`, `gguf`, `safetensors`, `top`) to `BtConfig`.
fn apply_seed_preset(cfg: &mut BtConfig, raw: &str) -> Result<()> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "all" => {
            cfg.format_filter.clear();
            cfg.max_priority_tier = None;
            Ok(())
        }
        "gguf" => {
            cfg.format_filter = vec!["gguf".into()];
            cfg.max_priority_tier = None;
            Ok(())
        }
        "safetensors" => {
            cfg.format_filter = vec!["safetensors".into()];
            cfg.max_priority_tier = None;
            Ok(())
        }
        "top" => {
            cfg.format_filter.clear();
            cfg.max_priority_tier = Some(1);
            Ok(())
        }
        other => {
            bail!("unknown --preset '{other}': expected one of all, gguf, safetensors, or top")
        }
    }
}

/// Expand friendly `--quant` shortcuts into case-insensitive weight globs plus optional companion
/// metadata globs (`opt:ci:...`) so typos in `--quant` fail fast while valid pulls remain runnable.
fn expand_pull_include_globs(include: &[String], quants: &[String]) -> Result<Vec<String>> {
    let mut out = include.to_vec();
    if quants.is_empty() {
        return Ok(out);
    }
    for raw in quants {
        let q = raw.trim();
        if q.is_empty()
            || q.len() > 64
            || !q
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            bail!(
                "invalid --quant value '{raw}': use letters, digits, '.', '_', or '-' (e.g. Q4_K_M, fp8)"
            );
        }
        out.push(format!("ci:*{q}*.gguf"));
        out.push(format!("ci:*{q}*.safetensors"));
    }
    for meta in [
        "opt:ci:*.json",
        "opt:ci:*.txt",
        "opt:ci:*.md",
        "opt:ci:*.model",
        "opt:ci:*.tiktoken",
        "opt:ci:tokenizer*",
        "opt:ci:LICENSE*",
    ] {
        out.push(meta.to_owned());
    }
    Ok(out)
}

/// Inspect a completed pull directory (shallow, non-symlink walk) and generate copy-pasteable
/// local inference runtime launch snippets (`llama-server`, `vllm serve`, `HF_ENDPOINT` proxy).
fn build_runtime_launch_hints(out_dir: &Path, target: &str) -> Vec<String> {
    let mut gguf_files: Vec<(PathBuf, u64)> = Vec::new();
    let mut safetensors_dirs: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(out_dir.to_path_buf(), 0)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth > 3 || visited >= 256 {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut dir_has_safetensors = false;
        let mut dir_has_config = false;
        for entry in entries.flatten() {
            if visited >= 256 {
                break;
            }
            visited += 1;
            let p = entry.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push((p, depth + 1));
                continue;
            }
            if !md.is_file() {
                continue;
            }
            let fname = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if fname.ends_with(".gguf") {
                gguf_files.push((p, md.len()));
            } else if fname.ends_with(".safetensors") {
                dir_has_safetensors = true;
            } else if fname == "config.json" {
                dir_has_config = true;
            }
        }
        if dir_has_safetensors && dir_has_config {
            safetensors_dirs.push(dir);
        }
    }

    let mut hints = Vec::new();
    if !gguf_files.is_empty() {
        // Prefer the first shard (`-00001-of-`) of a split GGUF, otherwise the largest `.gguf`
        gguf_files.sort_by(|(pa, sa), (pb, sb)| {
            let a_first = pa
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("-00001-of-");
            let b_first = pb
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("-00001-of-");
            b_first
                .cmp(&a_first)
                .then_with(|| sb.cmp(sa))
                .then_with(|| pa.cmp(pb))
        });
        let primary = &gguf_files[0].0;
        hints.push(format!(
            "llama-server -m \"{}\" --port 8080",
            primary.display()
        ));
    }
    if let Some(model_dir) = safetensors_dirs.first() {
        hints.push(format!(
            "vllm serve \"{}\" --port 8000",
            model_dir.display()
        ));
    }
    let trimmed = target.trim();
    if trimmed.contains('/')
        && !trimmed.starts_with("magnet:?")
        && !trimmed.ends_with(".torrent")
        && !Path::new(trimmed).exists()
    {
        hints.push(
            "pipe bt proxy --addr 127.0.0.1:8081  # then set HF_ENDPOINT=http://127.0.0.1:8081 for Hugging Face SDK pulls".into(),
        );
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dht_bootstrap_flag_keeps_the_default_skips_or_resolves() {
        assert_eq!(dht_bootstrap_override(&[]).await.unwrap(), None);
        assert_eq!(
            dht_bootstrap_override(&["none".into()]).await.unwrap(),
            Some(Vec::new())
        );
        assert_eq!(
            dht_bootstrap_override(&["203.0.113.10:6881".into(), " ".into()])
                .await
                .unwrap(),
            Some(vec!["203.0.113.10:6881".parse().unwrap()])
        );
        assert!(
            dht_bootstrap_override(&["none".into(), "203.0.113.10:6881".into()])
                .await
                .is_err()
        );
        assert!(dht_bootstrap_override(&["203.0.113.10".into()])
            .await
            .is_err());
    }

    #[test]
    fn resolves_account_id_from_nested_principal_or_flat_context() {
        let nested = json!({
            "principal": {
                "account_id": "acct_123",
                "owner_wallet": "wallet_abc"
            }
        });
        assert_eq!(resolve_cli_context_account_id(&nested), "wallet_abc");

        let nested_account_only = json!({
            "principal": {
                "account_id": "acct_123",
                "owner_wallet": null
            }
        });
        assert_eq!(
            resolve_cli_context_account_id(&nested_account_only),
            "acct_123"
        );

        let flat = json!({"owner_wallet": "wallet_flat"});
        assert_eq!(resolve_cli_context_account_id(&flat), "wallet_flat");
    }

    #[test]
    fn parses_exact_usdc_amounts_and_keypair_formats() {
        assert_eq!(parse_usdc_to_atoms("0.50").unwrap(), 500_000);
        assert_eq!(parse_usdc_to_atoms("$2.25").unwrap(), 2_250_000);
        assert_eq!(parse_usdc_to_atoms("0.000001").unwrap(), 1);
        assert!(parse_usdc_to_atoms(".").is_err());
        assert!(parse_usdc_to_atoms("$.").is_err());
        assert!(parse_usdc_to_atoms("-1.00").is_err());
        assert!(parse_usdc_to_atoms("1.1234567").is_err());
        assert!(read_payment_signature_arg("./does-not-exist.json").is_err());
        assert!(read_payment_signature_arg("/tmp/missing-x402-proof.sig").is_err());
        assert_eq!(
            read_payment_signature_arg("eyJ4NDAyVmVyc2lvbiI6Mn0=").unwrap(),
            "eyJ4NDAyVmVyc2lvbiI6Mn0="
        );

        let tmp = tempfile::tempdir().unwrap();
        let seed = [77u8; 32];
        let hex_path = tmp.path().join("seed.hex");
        fs::write(&hex_path, hex::encode(seed)).unwrap();
        let k1 = load_ed25519_keypair_file(&hex_path).unwrap();

        let mut sol_bytes = Vec::with_capacity(64);
        sol_bytes.extend_from_slice(&seed);
        sol_bytes.extend_from_slice(&k1.verifying_key().to_bytes());
        let json_path = tmp.path().join("id.json");
        fs::write(&json_path, serde_json::to_vec(&sol_bytes).unwrap()).unwrap();
        let k2 = load_ed25519_keypair_file(&json_path).unwrap();
        assert_eq!(k1.verifying_key().to_bytes(), k2.verifying_key().to_bytes());
    }

    #[test]
    fn bearer_token_origin_check_prevents_control_url_exfiltration() {
        assert!(urls_share_origin(
            "https://api.pipedev.network/control-api",
            "https://api.pipedev.network:443/v1"
        ));
        assert!(!urls_share_origin(
            "http://api.pipedev.network/control-api",
            "https://api.pipedev.network/control-api"
        ));
        assert!(!urls_share_origin(
            "https://evil.example/control-api",
            "https://api.pipedev.network/control-api"
        ));
    }

    #[test]
    fn lease_file_reader_loads_trimmed_token_and_rejects_oversized() {
        let tmp = tempfile::tempdir().unwrap();
        let ok_file = tmp.path().join("lease.tok");
        fs::write(&ok_file, "  pbt_lease_abc.def  \n").unwrap();
        assert_eq!(
            read_lease_token_arg(None, Some(&ok_file)).unwrap(),
            Some("pbt_lease_abc.def".into())
        );

        let big_file = tmp.path().join("big.tok");
        fs::write(&big_file, vec![b'a'; 5000]).unwrap();
        assert!(read_lease_token_arg(None, Some(&big_file)).is_err());

        let empty_file = tmp.path().join("empty.tok");
        fs::write(&empty_file, "   \n").unwrap();
        assert!(read_lease_token_arg(None, Some(&empty_file)).is_err());
    }

    #[test]
    fn quant_expansion_and_seed_presets_work_and_validate_inputs() {
        let globs = expand_pull_include_globs(&[], &["Q4_K_M".into()]).unwrap();
        assert!(globs.contains(&"ci:*Q4_K_M*.gguf".to_string()));
        assert!(globs.contains(&"ci:*Q4_K_M*.safetensors".to_string()));
        assert!(globs.contains(&"opt:ci:*.json".to_string()));
        assert!(expand_pull_include_globs(&[], &["../evil".into()]).is_err());
        assert!(expand_pull_include_globs(&[], &["*".into()]).is_err());

        let mut cfg = BtConfig::default();
        apply_seed_preset(&mut cfg, "gguf").unwrap();
        assert_eq!(cfg.format_filter, vec!["gguf"]);
        assert_eq!(cfg.max_priority_tier, None);

        apply_seed_preset(&mut cfg, "top").unwrap();
        assert!(cfg.format_filter.is_empty());
        assert_eq!(cfg.max_priority_tier, Some(1));

        apply_seed_preset(&mut cfg, "all").unwrap();
        assert!(cfg.format_filter.is_empty());
        assert_eq!(cfg.max_priority_tier, None);

        assert!(apply_seed_preset(&mut cfg, "unknown").is_err());
    }

    #[test]
    fn runtime_launch_hints_detect_gguf_shards_and_safetensors_models() {
        let gguf_dir = tempfile::tempdir().unwrap();
        fs::write(
            gguf_dir.path().join("Model-Q4_K_M-00002-of-00002.gguf"),
            b"bbbbb",
        )
        .unwrap();
        fs::write(
            gguf_dir.path().join("Model-Q4_K_M-00001-of-00002.gguf"),
            b"aa",
        )
        .unwrap();
        let hints = build_runtime_launch_hints(gguf_dir.path(), "Qwen/Qwen3-32B-GGUF");
        assert!(
            hints
                .iter()
                .any(|h| h.contains("llama-server -m") && h.contains("00001-of-00002.gguf")),
            "expected llama-server hint selecting shard 00001: {hints:?}"
        );
        assert!(hints.iter().any(|h| h.contains("HF_ENDPOINT=")));

        let st_dir = tempfile::tempdir().unwrap();
        fs::write(st_dir.path().join("config.json"), b"{}").unwrap();
        fs::write(st_dir.path().join("model.safetensors"), b"weights").unwrap();
        let st_hints = build_runtime_launch_hints(st_dir.path(), "local.torrent");
        assert!(
            st_hints.iter().any(|h| h.contains("vllm serve")),
            "expected vllm serve hint: {st_hints:?}"
        );
        assert!(!st_hints.iter().any(|h| h.contains("HF_ENDPOINT=")));
    }

    #[test]
    fn share_name_derivation_and_private_pack_cli_work() {
        let dir = tempfile::tempdir().unwrap();
        let gguf = dir.path().join("Qwen3 8B-Q4_K_M.gguf");
        fs::write(&gguf, vec![0x11u8; 40_000]).unwrap();
        assert_eq!(
            derive_share_model_name(&gguf, None).unwrap(),
            ("local".into(), "qwen3-8b-q4_k_m".into())
        );
        assert_eq!(
            derive_share_model_name(&gguf, Some("Acme/Private-V1")).unwrap(),
            ("acme".into(), "private-v1".into())
        );

        let out_t = dir.path().join("priv.torrent");
        let out_m = dir.path().join("priv.manifest.json");
        let val = run_pack(PackArgs {
            path: gguf,
            name: "acme/private-v1".into(),
            tag: "v1".into(),
            revision: None,
            out: Some(out_t.clone()),
            manifest: Some(out_m),
            trackers: Vec::new(),
            webseeds: Vec::new(),
            dereference_symlinks: false,
            private: true,
            packing_profile: "v1.1".into(),
            sign_key: None,
            witness_id: "local".into(),
        })
        .unwrap();
        assert_eq!(val["private"], true);
        let parsed = pipe_bittorrent::pack::parse_torrent(&fs::read(&out_t).unwrap()).unwrap();
        assert!(parsed.is_private);
        assert!(parsed.trackers.is_empty());
    }

    #[test]
    fn turbo_create_bearer_policy_and_resume_commands_support_logged_in_and_anonymous_x402() {
        // Logged-in user passing --payment-signature alone keeps Bearer auth so Step 2 resolves their wallet
        assert!(should_attach_bearer_for_turbo_create(None, false));
        // Explicit anonymous --wallet or --wallet-key strips Bearer auth
        assert!(!should_attach_bearer_for_turbo_create(
            Some("wallet123"),
            false
        ));
        assert!(!should_attach_bearer_for_turbo_create(None, true));

        let idem = Uuid::nil();
        assert_eq!(
            format_lease_resume_command("50GB", idem, Some("wallet123"), None, Some("1.50"), true),
            format!("pipe bt lease create --size 50GB --idempotency-key {idem} --max-spend 1.50 --wallet wallet123 --payment-signature <SIGNED_X402_FILE>")
        );
        assert_eq!(
            format_lease_resume_command("50GB", idem, None, Some(Path::new("/tmp/id.json")), None, false),
            format!("pipe bt lease create --size 50GB --idempotency-key {idem} --wallet-key /tmp/id.json")
        );
        assert_eq!(
            format_lease_resume_command("50GB", idem, None, None, None, true),
            format!("pipe bt lease create --size 50GB --idempotency-key {idem} --payment-signature <SIGNED_X402_FILE>")
        );
    }

    #[test]
    fn max_spend_guard_allows_lovepipe_discounted_cap_for_proved_callers_only() {
        let pricing = json!({
            "lovepipe_enabled": true,
            "tiers": {
                "paid_turbo": {
                    "price_atoms_per_gb": 20_000,
                    "pipe_discounted_atoms_per_gb": 10_000,
                    "min_lease_atoms": 500_000
                }
            }
        });
        let hundred_gb = 100_000_000_000u64;

        // Proved caller (Pipe session / --wallet-key) can pass $1.00 cap for 100 GB; server checks final quote
        assert_eq!(
            enforce_max_spend_guard_from_pricing(&pricing, hundred_gb, "1.00", true).unwrap(),
            1_000_000
        );
        // Even with LovePIPE 50% discount, $0.99 is below the $1.00 floor -> fail fast locally
        assert!(enforce_max_spend_guard_from_pricing(&pricing, hundred_gb, "0.99", true).is_err());

        // Unproved anonymous --wallet cannot receive LovePIPE discount -> $1.00 fails fast locally, $2.00 passes
        assert!(enforce_max_spend_guard_from_pricing(&pricing, hundred_gb, "1.00", false).is_err());
        assert_eq!(
            enforce_max_spend_guard_from_pricing(&pricing, hundred_gb, "2.00", false).unwrap(),
            2_000_000
        );
    }
}
