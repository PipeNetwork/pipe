//! `pipe inference` CLI commands: public marketplace discovery, hybrid-signed
//! node status/earnings/audits, mutual-auth Pipe account linking, loopback
//! isolated inference worker, and audit-prompt calibration.

use crate::{auth::ControlClient, output};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use pipe_bittorrent::config::{default_data_dir, load_or_create_node_key};
use pipe_inference_node::{
    backend::{BackendBody, InferenceBackend, ServedModelSpec, SidecarBackend},
    crypto, node_signed_get, serve_local_http, wire, NodeIdentity,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Inspect the public Pipe inference marketplace (models, price bands, live offers, throughput).
    Market,
    /// Show this node's live inference status, probation progress, and receipt health.
    Status(NodeDirArgs),
    /// Show this node's accruing, credited, and forfeited inference earnings.
    Earnings(NodeDirArgs),
    /// Show recent unannounced audit results for this node.
    Audits(NodeDirArgs),
    /// Link this node's Ed25519 + ML-DSA-65 identity to your logged-in Pipe account.
    Link(NodeDirArgs),
    /// Run a loopback-only inference worker process (used by `pipe bt seed --inference-isolate`).
    ServeLocal(ServeLocalArgs),
    /// Run a deterministic probe and emit a ready-to-POST hybrid audit-prompt JSON payload.
    Calibrate(CalibrateArgs),
    /// Submit a one-shot hardware TEE attestation quote via a local helper executable.
    Attest(AttestArgs),
}

#[derive(Args, Debug, Clone)]
pub struct AttestArgs {
    /// Hardware TEE platform (`sev_snp`, `tdx`, `nvidia_cc`, or `tdx_nvidia_cc`).
    #[arg(long)]
    pub platform: String,
    /// Path to executable helper emitting `{"measurement_hex":"...","evidence_b64":"..."}`.
    #[arg(long)]
    pub helper: PathBuf,
    /// Pipe BT/inference data directory holding `node-key` (default platform data dir).
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct NodeDirArgs {
    /// Pipe BT/inference data directory holding `node-key` (default platform data dir).
    #[arg(long, env = "PIPE_BT_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct ServeLocalArgs {
    /// Catalog model ID exposed by this local worker.
    #[arg(long)]
    pub catalog_id: String,
    /// Path to local model weights directory.
    #[arg(long)]
    pub model_dir: PathBuf,
    /// Execution backend tag (`cpu`, `metal`, `mlx`, `cuda`).
    #[arg(long, default_value = "cpu")]
    pub backend: String,
    /// Concurrent inference slots advertised by this worker.
    #[arg(long, default_value_t = 1)]
    pub slots: u32,
    /// Loopback bind address (`127.0.0.1:0` picks a free port).
    #[arg(long, default_value = "127.0.0.1:0")]
    pub bind: SocketAddr,
    /// Optional path to write the bound `http://HOST:PORT` URL atomically.
    #[arg(long)]
    pub port_file: Option<PathBuf>,
    /// Optional path to a private file containing the required bearer auth token.
    #[arg(long)]
    pub auth_token_file: Option<PathBuf>,
    /// Exit immediately when stdin hits EOF (used by `pipe bt seed --inference-isolate`
    /// so the worker never outlives its parent even on `SIGKILL`).
    #[arg(long)]
    pub exit_on_stdin_eof: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CalibrateArgs {
    /// Catalog model ID to place in the audit-prompt payload.
    #[arg(long)]
    pub catalog_id: String,
    /// User prompt text to calibrate deterministically (`temperature=0`).
    #[arg(long)]
    pub prompt: String,
    /// Optional system prompt text.
    #[arg(long)]
    pub system: Option<String>,
    /// Local model directory (unavailable in public builds without embedded `pipefold-core`; use `--sidecar`).
    #[arg(long, conflicts_with = "sidecar")]
    pub model_dir: Option<PathBuf>,
    /// Loopback HTTP sidecar URL (e.g. `http://127.0.0.1:8080`).
    #[arg(long, conflicts_with = "model_dir")]
    pub sidecar: Option<String>,
    /// Optional path to a private (0600) file containing the sidecar bearer token.
    #[arg(long, requires = "sidecar")]
    pub sidecar_token_file: Option<PathBuf>,
    /// Execution backend tag (`cpu`, `metal`, `mlx`, `cuda`, or `sidecar`).
    #[arg(long, default_value = "cpu")]
    pub backend: String,
    /// Maximum tokens to generate during calibration.
    #[arg(long, default_value_t = 32)]
    pub max_tokens: u32,
    /// Number of top logprob alternatives to capture per token.
    #[arg(long, default_value_t = 5)]
    pub top_k: u32,
    /// Minimum logprob agreement ratio for hybrid audits (0.0..=1.0).
    #[arg(long, default_value_t = 0.8)]
    pub min_agreement: f64,
    /// Mark the emitted prompt as a probation audit prompt.
    #[arg(long)]
    pub probation: bool,
}

pub fn is_public(command: &Commands) -> bool {
    !matches!(command, Commands::Link(_))
}

pub async fn run_public(command: Commands, api_url: String, json_output: bool) -> Result<()> {
    let base = api_url.trim().trim_end_matches('/');
    let value: Value = match command {
        Commands::Market => {
            let validated = pipe_inference_node::validate_control_url(base, false)?;
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            let resp = http
                .get(format!("{validated}{}", wire::MARKET_PATH))
                .send()
                .await?;
            let status = resp.status();
            let bytes = resp.bytes().await?;
            if !status.is_success() {
                bail!(
                    "GET {} failed ({status}): {}",
                    wire::MARKET_PATH,
                    String::from_utf8_lossy(&bytes)
                );
            }
            serde_json::from_slice(&bytes).context("invalid marketplace JSON")?
        }
        Commands::Status(args) => {
            let id = load_identity(args.data_dir)?;
            node_signed_get(base, &id, wire::NODE_ME_PATH).await?
        }
        Commands::Earnings(args) => {
            let id = load_identity(args.data_dir)?;
            node_signed_get(base, &id, wire::NODE_EARNINGS_PATH).await?
        }
        Commands::Audits(args) => {
            let id = load_identity(args.data_dir)?;
            node_signed_get(base, &id, wire::NODE_AUDITS_PATH).await?
        }
        Commands::ServeLocal(args) => {
            run_serve_local(args).await?;
            return Ok(());
        }
        Commands::Calibrate(args) => run_calibrate(args).await?,
        Commands::Attest(args) => {
            let id = load_identity(args.data_dir)?;
            let resp = pipe_inference_node::attest_tee_once(
                base,
                &id,
                &pipe_inference_node::TeeNodeConfig {
                    platform: args.platform,
                    helper_bin: args.helper,
                },
                false,
            )
            .await?;
            serde_json::to_value(&resp)?
        }
        Commands::Link(_) => unreachable!("link requires authenticated ControlClient"),
    };
    output::print(&value, json_output)
}

async fn run_serve_local(args: ServeLocalArgs) -> Result<()> {
    let bearer_token = match args.auth_token_file.as_deref() {
        Some(path) => {
            let tok = std::fs::read_to_string(path)
                .with_context(|| format!("read auth token file {}", path.display()))?
                .trim()
                .to_owned();
            if tok.is_empty() {
                bail!("auth token file {} is empty", path.display());
            }
            Some(tok)
        }
        None => None,
    };
    if args.exit_on_stdin_eof {
        tokio::task::spawn_blocking(|| {
            use std::io::Read;
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => std::process::exit(0),
                    Ok(_) => {}
                }
            }
        });
    }
    let _ = (args, bearer_token, serve_local_http);
    bail!(
        "pipe inference serve-local requires an embedded pipefold-core build; run an external `pipefold serve` process and pass --inference-sidecar http://127.0.0.1:PORT"
    )
}

async fn run_calibrate(args: CalibrateArgs) -> Result<Value> {
    if !(0.0..=1.0).contains(&args.min_agreement) {
        bail!("--min-agreement must be between 0.0 and 1.0");
    }
    if args.model_dir.is_none() && args.sidecar.is_none() {
        bail!("specify either --model-dir PATH or --sidecar http://127.0.0.1:PORT");
    }
    let backend: Arc<dyn InferenceBackend> = if let Some(sidecar_url) = args.sidecar.as_deref() {
        let spec = ServedModelSpec {
            catalog_id: args.catalog_id.clone(),
            local_name: args.catalog_id.clone(),
            backend: args.backend.clone(),
            revision_sha256: None,
            slots: 1,
            context_tokens: 8192,
            max_output_tokens: args.max_tokens.max(1),
            price: None,
        };
        let mut sb = SidecarBackend::new(sidecar_url, vec![spec])?;
        if let Some(tok_path) = args.sidecar_token_file.as_deref() {
            sb = sb.with_bearer_token(read_private_token_file(tok_path)?);
        }
        Arc::new(sb)
    } else {
        bail!(
            "--model-dir requires an embedded pipefold-core build; run an external `pipefold serve` process and pass --sidecar http://127.0.0.1:PORT"
        );
    };

    let mut messages = Vec::new();
    if let Some(sys) = args.system.as_deref().filter(|s| !s.is_empty()) {
        messages.push(json!({"role": "system", "content": sys}));
    }
    messages.push(json!({"role": "user", "content": args.prompt}));

    let req_body = json!({
        "model": args.catalog_id,
        "messages": messages,
        "max_tokens": args.max_tokens.max(1),
        "temperature": 0,
        "logprobs": true,
        "top_logprobs": args.top_k.max(1),
    });
    let resp = backend
        .handle_request(
            "/v1/chat/completions",
            bytes::Bytes::from(serde_json::to_vec(&req_body)?),
        )
        .await?;
    let body_bytes = match resp.body {
        BackendBody::Full { bytes, .. } => bytes,
        BackendBody::Stream { .. } => bail!("unexpected streaming response during calibration"),
    };
    if !(200..300).contains(&resp.status) {
        bail!(
            "calibration request failed ({}): {}",
            resp.status,
            String::from_utf8_lossy(&body_bytes)
        );
    }
    let parsed: Value = serde_json::from_slice(&body_bytes).context("invalid calibration JSON")?;
    let reference = parsed["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let reference_completion_tokens = parsed["usage"]["completion_tokens"].as_u64();
    let match_chars = reference.chars().count();

    let mut checks = Vec::new();
    if let Some(items) = parsed["choices"][0]["logprobs"]["content"].as_array() {
        for (idx, item) in items.iter().enumerate() {
            let Some(emitted) = item["token"].as_str() else {
                continue;
            };
            let emitted_lp = item["logprob"].as_f64().unwrap_or(0.0);
            let mut top_tokens = vec![emitted.to_owned()];
            if let Some(alts) = item["top_logprobs"].as_array() {
                for alt in alts {
                    if let Some(tok) = alt["token"].as_str() {
                        if !top_tokens.iter().any(|t| t == tok) {
                            top_tokens.push(tok.to_owned());
                        }
                    }
                }
            }
            let min_logprob = ((emitted_lp - 1.5) * 1000.0).round() / 1000.0;
            checks.push(json!({
                "token_index": idx,
                "top_tokens": top_tokens,
                "min_logprob": min_logprob,
            }));
        }
    }
    if checks.is_empty() {
        bail!("backend did not return token logprobs; cannot emit hybrid audit-prompt");
    }

    let mut out = json!({
        "model": args.catalog_id,
        "messages": messages,
        "max_tokens": args.max_tokens.max(1),
        "reference": reference,
        "match_chars": match_chars,
        "probation": args.probation,
        "mode": "hybrid",
        "logprob_reference": {
            "checks": checks,
            "min_agreement_ratio": args.min_agreement,
        }
    });
    if let Some(tokens) = reference_completion_tokens {
        out["reference_completion_tokens"] = json!(tokens);
    }
    Ok(out)
}

pub async fn run_link(client: &ControlClient, args: NodeDirArgs, json_output: bool) -> Result<()> {
    let id = load_identity(args.data_dir)?;
    let me = client.get("/v1/customer/account").await?;
    let account_id = me["account_id"]
        .as_str()
        .or_else(|| me["authentication"]["account_id"].as_str())
        .or_else(|| me["owner_wallet"].as_str())
        .context("could not resolve authenticated account_id from /v1/customer/account")?
        .to_owned();
    let req = id.sign_link_node(account_id, crypto::now_unix())?;
    let body = serde_json::to_value(&req)?;
    let resp = client.post(wire::NODE_LINK_PATH, body).await?;
    output::print(
        &json!({
            "node_pubkey": id.pubkey_hex,
            "node_pq_pubkey_sha256": id.pq_pubkey_sha256,
            "linked": resp,
        }),
        json_output,
    )
}

/// Reads a non-empty bearer token from a file, refusing group/other-readable
/// permissions on Unix.
pub(crate) fn read_private_token_file(path: &std::path::Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("stat token file {}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "token file {} must not be readable by group or others (expected mode 0600)",
                path.display()
            );
        }
    }
    let tok = std::fs::read_to_string(path)
        .with_context(|| format!("read token file {}", path.display()))?
        .trim()
        .to_owned();
    if tok.is_empty() {
        bail!("token file {} is empty", path.display());
    }
    Ok(tok)
}

fn load_identity(data_dir: Option<PathBuf>) -> Result<NodeIdentity> {
    let dir = data_dir.unwrap_or_else(default_data_dir);
    let key = load_or_create_node_key(&dir)
        .with_context(|| format!("load node key from {}", dir.display()))?;
    NodeIdentity::from_signing_key(key)
}

#[cfg(all(test, unix))]
mod tests {
    use super::read_private_token_file;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn read_private_token_file_enforces_0600_and_non_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sidecar.token");

        std::fs::write(&path, "secret-token\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_token_file(&path).is_err());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_private_token_file(&path).unwrap(), "secret-token");

        std::fs::write(&path, "   \n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_private_token_file(&path).is_err());
    }
}
