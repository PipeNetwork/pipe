//! `pipe programs`: deploy, inspect, invoke, measure, and delete paid customer sBPF edge programs.
use crate::{auth::ControlClient, output};
use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use clap::Subcommand;
use pipe_api::programs::{
    CreateProgramRequest, ProgramSourceKind, ProgramTriggerKind, UpdateProgramRequest,
    MAX_PROGRAM_CONFIG_BYTES, MAX_PROGRAM_ELF_BYTES, MAX_PROGRAM_LEAN_SOURCE_BYTES,
};
use reqwest::{header, Method};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// List deployed edge programs and active tier quotas.
    List,
    /// Show details, Lean 4 proof attestation, and latest compile job for a program.
    Get { id: Uuid },
    /// Deploy a new sBPF edge program from a Lean 4 EDSL source file or a pre-compiled ELF (.so).
    Deploy {
        name: String,
        /// Trigger kind: `http` or `stream`.
        #[arg(long)]
        trigger: String,
        /// Path to a pre-compiled SBPF ELF binary (.so, <= 2 MiB).
        #[arg(long, conflicts_with = "lean")]
        elf: Option<PathBuf>,
        /// Path to a Lean 4 EDSL source file (.lean, <= 256 KiB).
        #[arg(long, conflicts_with = "elf")]
        lean: Option<PathBuf>,
        /// Optional static config file passed to the program (<= 8 KiB).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional per-invocation compute unit ceiling override (clamped by tier).
        #[arg(long)]
        max_cu: Option<u32>,
        /// Optional per-program ephemeral map ceiling override in bytes (clamped by tier).
        #[arg(long)]
        max_map_bytes: Option<u32>,
    },
    /// Update configuration, limits, enabled state, or redeploy a program.
    Update {
        id: Uuid,
        #[arg(long, conflicts_with = "lean")]
        elf: Option<PathBuf>,
        #[arg(long, conflicts_with = "elf")]
        lean: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        max_cu: Option<u32>,
        #[arg(long)]
        max_map_bytes: Option<u32>,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
    },
    /// Invoke a private HTTP edge program through the Pipe edge gateway using a `psol_` API key.
    Invoke {
        id: Uuid,
        /// Solana API key (`psol_...`). Never printed in output.
        #[arg(long, env = "PIPE_SOLANA_API_KEY")]
        key: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long, default_value = "/")]
        path: String,
        #[arg(long, conflicts_with = "data_file")]
        data: Option<String>,
        #[arg(long, conflicts_with = "data")]
        data_file: Option<PathBuf>,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(
            long,
            env = "PIPE_EDGE_GATEWAY_URL",
            default_value = "https://edge.pipe.network"
        )]
        gateway_url: String,
        /// Request owner-only `X-Pipe-Program-Logs` debug output.
        #[arg(long)]
        debug: bool,
    },
    /// Show hourly invocation, CU, and stream verdict metrics for a program.
    Metrics {
        id: Uuid,
        #[arg(long)]
        from: Option<i64>,
        #[arg(long)]
        to: Option<i64>,
    },
    /// Soft-delete a program and revoke node blob delivery.
    Delete { id: Uuid },
}

pub fn needs_confirmation(command: &Commands) -> bool {
    matches!(command, Commands::Delete { .. })
}

fn read_bounded(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let file =
        std::fs::File::open(path).with_context(|| format!("open {label}: {}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read {label}: {}", path.display()))?;
    ensure!(
        !buf.is_empty() && buf.len() <= max_bytes,
        "{label} must be 1..={max_bytes} bytes (got {} bytes)",
        buf.len()
    );
    Ok(buf)
}

fn valid_psol_key(key: &str) -> bool {
    let k = key.trim();
    k.len() == 69
        && k.starts_with("psol_")
        && k[5..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub async fn run(client: &ControlClient, command: Commands, json_out: bool) -> Result<()> {
    match command {
        Commands::List => {
            let value = client.get("/v1/solana/programs").await?;
            output::print(&value, json_out)
        }
        Commands::Get { id } => {
            let value = client.get(&format!("/v1/solana/programs/{id}")).await?;
            output::print(&value, json_out)
        }
        Commands::Deploy {
            name,
            trigger,
            elf,
            lean,
            config,
            max_cu,
            max_map_bytes,
        } => {
            let trigger_kind = ProgramTriggerKind::parse(&trigger)
                .ok_or_else(|| anyhow::anyhow!("--trigger must be 'http' or 'stream'"))?;
            let (source_kind, elf_base64, lean_source) = match (elf, lean) {
                (Some(path), None) => {
                    let bytes = read_bounded(&path, MAX_PROGRAM_ELF_BYTES, "ELF")?;
                    (
                        ProgramSourceKind::Elf,
                        Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
                        None,
                    )
                }
                (None, Some(path)) => {
                    let bytes = read_bounded(&path, MAX_PROGRAM_LEAN_SOURCE_BYTES, "Lean source")?;
                    let src =
                        String::from_utf8(bytes).context("Lean source file must be valid UTF-8")?;
                    (ProgramSourceKind::Lean4, None, Some(src))
                }
                _ => bail!("Specify exactly one of --elf <file.so> or --lean <file.lean>"),
            };
            let config_base64 = match config {
                Some(path) => {
                    let bytes = read_bounded(&path, MAX_PROGRAM_CONFIG_BYTES, "config")?;
                    Some(base64::engine::general_purpose::STANDARD.encode(bytes))
                }
                None => None,
            };
            let req = CreateProgramRequest {
                name,
                trigger_kind,
                source_kind,
                elf_base64,
                lean_source,
                config_base64,
                max_cu_override: max_cu,
                max_map_bytes_override: max_map_bytes,
            };
            let value = client
                .post("/v1/solana/programs", serde_json::to_value(&req)?)
                .await?;
            if !json_out && value["lean_verified"].as_bool() == Some(true) {
                eprintln!(
                    "Lean 4 Verified: theorems={}",
                    value["lean_attestation"]["theorems"]
                );
            }
            output::print(&value, json_out)
        }
        Commands::Update {
            id,
            elf,
            lean,
            config,
            max_cu,
            max_map_bytes,
            enable,
            disable,
        } => {
            let (source_kind, elf_base64, lean_source) = match (elf, lean) {
                (Some(path), None) => {
                    let bytes = read_bounded(&path, MAX_PROGRAM_ELF_BYTES, "ELF")?;
                    (
                        Some(ProgramSourceKind::Elf),
                        Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
                        None,
                    )
                }
                (None, Some(path)) => {
                    let bytes = read_bounded(&path, MAX_PROGRAM_LEAN_SOURCE_BYTES, "Lean source")?;
                    let src =
                        String::from_utf8(bytes).context("Lean source file must be valid UTF-8")?;
                    (Some(ProgramSourceKind::Lean4), None, Some(src))
                }
                (None, None) => (None, None, None),
                _ => bail!("Specify at most one of --elf or --lean"),
            };
            let config_base64 = match config {
                Some(path) => {
                    let bytes = read_bounded(&path, MAX_PROGRAM_CONFIG_BYTES, "config")?;
                    Some(base64::engine::general_purpose::STANDARD.encode(bytes))
                }
                None => None,
            };
            let enabled = if enable {
                Some(true)
            } else if disable {
                Some(false)
            } else {
                None
            };
            let req = UpdateProgramRequest {
                source_kind,
                elf_base64,
                lean_source,
                config_base64,
                max_cu_override: max_cu,
                max_map_bytes_override: max_map_bytes,
                enabled,
            };
            let value = client
                .put(
                    &format!("/v1/solana/programs/{id}"),
                    serde_json::to_value(&req)?,
                )
                .await?;
            output::print(&value, json_out)
        }
        Commands::Invoke {
            id,
            key,
            method,
            path,
            data,
            data_file,
            headers,
            gateway_url,
            debug,
        } => {
            ensure!(
                valid_psol_key(&key),
                "invalid Solana API key format (expected psol_ followed by 64 lowercase hex chars)"
            );
            let parsed_url = reqwest::Url::parse(&gateway_url).context("invalid --gateway-url")?;
            let is_loopback = matches!(
                parsed_url.host_str(),
                Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
            );
            ensure!(
                parsed_url.scheme() == "https" || (parsed_url.scheme() == "http" && is_loopback),
                "--gateway-url must use https:// (http:// allowed only on loopback)"
            );
            let rel_path = if path.starts_with('/') {
                path
            } else {
                format!("/{path}")
            };
            let url = format!(
                "{}/v1/programs/{id}{rel_path}",
                gateway_url.trim_end_matches('/')
            );
            let http_method = Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
                .context("invalid HTTP method")?;
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(15))
                .build()?;
            let mut req = http.request(http_method, &url).bearer_auth(key.trim());
            if debug {
                req = req.header("x-pipe-debug", "1");
            }
            for h in headers {
                let (k, v) = h.split_once(':').ok_or_else(|| {
                    anyhow::anyhow!("invalid --header '{h}' (expected Name: Value)")
                })?;
                let kn = k.trim();
                ensure!(
                    !kn.eq_ignore_ascii_case("authorization")
                        && !kn.eq_ignore_ascii_case("x-token"),
                    "use --key instead of overriding Authorization/x-token header"
                );
                req = req.header(kn, v.trim());
            }
            if let Some(d) = data {
                req = req.body(d);
            } else if let Some(df) = data_file {
                let bytes = read_bounded(&df, 1024 * 1024, "request body")?;
                req = req.body(bytes);
            }

            let resp = req.send().await.context("invoke edge program")?;
            let status = resp.status();
            let cu_used = resp
                .headers()
                .get("x-pipe-program-cu")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let prog_status = resp
                .headers()
                .get("x-pipe-program-status")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let logs: Vec<String> = resp
                .headers()
                .get("x-pipe-program-logs")
                .and_then(|v| v.to_str().ok())
                .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default();
            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let body_bytes = resp.bytes().await?;
            let body_text = String::from_utf8_lossy(&body_bytes).into_owned();
            let body_val = serde_json::from_slice::<Value>(&body_bytes)
                .unwrap_or_else(|_| Value::String(body_text.clone()));

            let out = json!({
                "status": status.as_u16(),
                "program_status": prog_status,
                "cu_used": cu_used,
                "content_type": content_type,
                "logs": logs,
                "body": body_val,
            });
            output::print(&out, json_out)
        }
        Commands::Metrics { id, from, to } => {
            let mut qs = Vec::new();
            if let Some(f) = from {
                qs.push(format!("from={f}"));
            }
            if let Some(t) = to {
                qs.push(format!("to={t}"));
            }
            let suffix = if qs.is_empty() {
                String::new()
            } else {
                format!("?{}", qs.join("&"))
            };
            let value = client
                .get(&format!("/v1/solana/programs/{id}/metrics{suffix}"))
                .await?;
            output::print(&value, json_out)
        }
        Commands::Delete { id } => {
            let value = client.delete(&format!("/v1/solana/programs/{id}")).await?;
            output::print(&value, json_out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        matchers::{header, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    #[tokio::test]
    async fn programs_invoke_sends_psol_and_decodes_logs_without_leaking_secret() {
        let server = MockServer::start().await;
        let pid = Uuid::new_v4();
        let psol = format!("psol_{}", "ab".repeat(32));
        let logs_b64 = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&vec!["http-hello served"]).unwrap());

        Mock::given(method("GET"))
            .and(path(format!("/v1/programs/{pid}/hello")))
            .and(header("authorization", format!("Bearer {psol}")))
            .and(header("x-pipe-debug", "1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .insert_header("x-pipe-program-cu", "1343")
                    .insert_header("x-pipe-program-status", "ok")
                    .insert_header("x-pipe-program-logs", logs_b64)
                    .set_body_json(json!({"ok": true, "runtime": "pipe-lean-sbpf"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let profile = crate::config::Profile {
            control_api_url: server.uri(),
            region: "us-east-1".into(),
            ..Default::default()
        };
        let client = ControlClient::new(profile, "test-programs").unwrap();
        run(
            &client,
            Commands::Invoke {
                id: pid,
                key: psol,
                method: "GET".into(),
                path: "/hello".into(),
                data: None,
                data_file: None,
                headers: vec![],
                gateway_url: server.uri(),
                debug: true,
            },
            true,
        )
        .await
        .unwrap();
    }

    #[test]
    fn programs_psol_validator_and_confirmation_rules() {
        assert!(valid_psol_key(&format!("psol_{}", "0a".repeat(32))));
        assert!(!valid_psol_key("psol_short"));
        assert!(!valid_psol_key(&format!("psol_{}", "ZZ".repeat(32))));
        assert!(needs_confirmation(&Commands::Delete { id: Uuid::new_v4() }));
        assert!(!needs_confirmation(&Commands::List));
    }
}
