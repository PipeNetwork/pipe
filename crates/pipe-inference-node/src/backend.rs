//! Inference execution backends:
//! - [`SidecarBackend`]: loopback-only HTTP proxy to a local OpenAI/Anthropic server
//!   (for example, an external `pipefold serve` or llama.cpp process).

use crate::wire;
use anyhow::{bail, Result};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::StreamExt;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

#[derive(Clone, Debug, Default)]
pub struct ObservedUsage {
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub finish_reason: String,
    pub observed: bool,
}

pub enum BackendBody {
    Full {
        bytes: Bytes,
        usage: ObservedUsage,
    },
    Stream {
        rx: mpsc::Receiver<Bytes>,
        usage: Arc<Mutex<ObservedUsage>>,
    },
}

pub struct BackendResponse {
    pub status: u16,
    pub content_type: String,
    pub body: BackendBody,
}

pub trait InferenceBackend: Send + Sync + 'static {
    fn capacities(&self) -> Vec<wire::ModelCapacity>;
    fn version(&self) -> String;
    fn handle_request<'a>(
        &'a self,
        path: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, Result<BackendResponse>>;
}

/// Configuration for one advertised catalog model.
#[derive(Clone, Debug)]
pub struct ServedModelSpec {
    pub catalog_id: String,
    pub local_name: String,
    pub backend: String,
    pub revision_sha256: Option<String>,
    pub slots: u32,
    pub context_tokens: u32,
    pub max_output_tokens: u32,
    pub price: Option<wire::OfferPrice>,
}

/// Loopback-only HTTP sidecar backend (e.g., an external `pipefold serve` or llama.cpp process).
pub struct SidecarBackend {
    base_url: String,
    http: reqwest::Client,
    models: Vec<ServedModelSpec>,
    model_aliases: HashMap<String, String>,
    bearer_token: Option<String>,
    active: Arc<std::sync::atomic::AtomicU32>,
}

impl SidecarBackend {
    pub fn new(base_url: &str, models: Vec<ServedModelSpec>) -> Result<Self> {
        let trimmed = base_url.trim().trim_end_matches('/').to_owned();
        if !is_loopback_http_url(&trimmed) {
            bail!("sidecar URL must be a plain HTTP(S) loopback address (127.0.0.1, localhost, or [::1])");
        }
        let mut model_aliases = HashMap::new();
        for m in &models {
            model_aliases.insert(m.catalog_id.clone(), m.local_name.clone());
        }
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            base_url: trimmed,
            http,
            models,
            model_aliases,
            bearer_token: None,
            active: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        })
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        let tok = token.into();
        if !tok.is_empty() {
            self.bearer_token = Some(tok);
        }
        self
    }

    fn rewrite_model(&self, body: &Bytes) -> (Bytes, bool) {
        let Ok(mut val) = serde_json::from_slice::<Value>(body) else {
            return (body.clone(), false);
        };
        let stream = val["stream"].as_bool().unwrap_or(false);
        if let Some(requested) = val["model"].as_str() {
            if let Some(local) = self.model_aliases.get(requested) {
                val["model"] = Value::String(local.clone());
                if let Ok(encoded) = serde_json::to_vec(&val) {
                    return (Bytes::from(encoded), stream);
                }
            }
        }
        (body.clone(), stream)
    }
}

pub fn is_loopback_http_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

impl InferenceBackend for SidecarBackend {
    fn capacities(&self) -> Vec<wire::ModelCapacity> {
        let active = self.active.load(std::sync::atomic::Ordering::Relaxed);
        self.models
            .iter()
            .map(|m| wire::ModelCapacity {
                model: m.catalog_id.clone(),
                backend: if wire::backend_ok(&m.backend) {
                    m.backend.clone()
                } else {
                    "sidecar".into()
                },
                revision_sha256: m.revision_sha256.clone(),
                slots: m.slots.max(1),
                active,
                queued: 0,
                context_tokens: m.context_tokens.max(1),
                max_output_tokens: m.max_output_tokens.max(1),
                decode_milli_tps: None,
                price: m.price,
            })
            .collect()
    }

    fn version(&self) -> String {
        format!("pipe-inference-node/sidecar-{}", wire::PROTOCOL)
    }

    fn handle_request<'a>(
        &'a self,
        path: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, Result<BackendResponse>> {
        Box::pin(async move {
            if path != "/v1/chat/completions" && path != "/v1/messages" {
                return Ok(BackendResponse {
                    status: 404,
                    content_type: "application/json".into(),
                    body: BackendBody::Full {
                        bytes: Bytes::from_static(br#"{"error":{"message":"not found"}}"#),
                        usage: ObservedUsage::default(),
                    },
                });
            }
            let (rewritten, stream) = self.rewrite_model(&body);
            self.active
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut req = self
                .http
                .post(format!("{}{path}", self.base_url))
                .header(http::header::CONTENT_TYPE, "application/json");
            if let Some(tok) = self.bearer_token.as_deref() {
                req = req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
            }
            let resp = req.body(rewritten).send().await;
            let resp = match resp {
                Ok(r) => r,
                Err(e) => {
                    self.active
                        .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    return Ok(BackendResponse {
                        status: 503,
                        content_type: "application/json".into(),
                        body: BackendBody::Full {
                            bytes: Bytes::from(
                                serde_json::json!({"error":{"message":format!("sidecar unavailable: {e}")}})
                                    .to_string(),
                            ),
                            usage: ObservedUsage::default(),
                        },
                    });
                }
            };
            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_owned();
            if !stream || !(200..300).contains(&status) {
                let bytes = resp.bytes().await.unwrap_or_default();
                self.active
                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                let usage = parse_json_usage(path, &bytes);
                return Ok(BackendResponse {
                    status,
                    content_type,
                    body: BackendBody::Full { bytes, usage },
                });
            }
            let (tx, rx) = mpsc::channel::<Bytes>(64);
            let usage = Arc::new(Mutex::new(ObservedUsage::default()));
            let usage_out = Arc::clone(&usage);
            let active = Arc::clone(&self.active);
            let path_owned = path.to_owned();
            tokio::spawn(async move {
                let mut stream = resp.bytes_stream();
                let mut acc = UsageSseAccumulator::default();
                let mut broken = false;
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(chunk) => {
                            acc.feed(&path_owned, &chunk, &usage_out);
                            if tx.send(chunk).await.is_err() {
                                broken = true;
                                break;
                            }
                        }
                        Err(_) => {
                            broken = true;
                            break;
                        }
                    }
                }
                if !broken {
                    acc.finish(&path_owned, &usage_out);
                }
                active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            });
            Ok(BackendResponse {
                status,
                content_type,
                body: BackendBody::Stream { rx, usage },
            })
        })
    }
}

pub fn parse_json_usage(path: &str, bytes: &[u8]) -> ObservedUsage {
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return ObservedUsage::default();
    };
    let mut out = ObservedUsage::default();
    if path == "/v1/messages" {
        let u = &v["usage"];
        if u.is_object() {
            let read = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
            let create = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
            let input = u["input_tokens"].as_u64().unwrap_or(0);
            out.prompt_tokens = input + read + create;
            out.cached_tokens = read;
            out.completion_tokens = u["output_tokens"].as_u64().unwrap_or(0);
            out.finish_reason = v["stop_reason"].as_str().unwrap_or("end_turn").to_owned();
            out.observed = true;
        }
    } else {
        let u = &v["usage"];
        if u.is_object() {
            out.prompt_tokens = u["prompt_tokens"].as_u64().unwrap_or(0);
            out.cached_tokens = u["prompt_tokens_details"]["cached_tokens"]
                .as_u64()
                .unwrap_or(0);
            out.completion_tokens = u["completion_tokens"].as_u64().unwrap_or(0);
            out.finish_reason = v["choices"][0]["finish_reason"]
                .as_str()
                .unwrap_or("stop")
                .to_owned();
            out.observed = true;
        }
    }
    out
}

const MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

#[derive(Default)]
pub struct UsageSseAccumulator {
    buf: Vec<u8>,
    overflowed: bool,
}

fn find_sse_event_end(buffer: &[u8]) -> Option<(usize, usize)> {
    let lf = buffer.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    let crlf = buffer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4));
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

impl UsageSseAccumulator {
    pub fn feed(&mut self, path: &str, chunk: &[u8], out: &Arc<Mutex<ObservedUsage>>) {
        if self.overflowed {
            return;
        }
        if self.buf.len().saturating_add(chunk.len()) > MAX_SSE_EVENT_BYTES {
            // Drain any complete events already buffered? Safer to drop oversize event buffer.
            self.buf.clear();
            self.overflowed = true;
            return;
        }
        self.buf.extend_from_slice(chunk);
        while let Some((pos, sep)) = find_sse_event_end(&self.buf) {
            let raw: Vec<u8> = self.buf.drain(..pos + sep).collect();
            let event = String::from_utf8_lossy(&raw[..pos]);
            self.inspect_event(path, &event, out);
        }
    }

    /// Processes any trailing unterminated SSE event at clean stream EOF.
    pub fn finish(&mut self, path: &str, out: &Arc<Mutex<ObservedUsage>>) {
        if self.overflowed || self.buf.is_empty() {
            return;
        }
        let raw = std::mem::take(&mut self.buf);
        let event = String::from_utf8_lossy(&raw);
        self.inspect_event(path, &event, out);
    }

    fn inspect_event(&self, path: &str, event: &str, out: &Arc<Mutex<ObservedUsage>>) {
        let data: String = event
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|d| d.strip_prefix(' ').unwrap_or(d))
            .collect::<Vec<_>>()
            .join("\n");
        if data.is_empty() || data == "[DONE]" {
            return;
        }
        let Ok(v) = serde_json::from_str::<Value>(&data) else {
            return;
        };
        let mut g = out.lock().unwrap_or_else(|e| e.into_inner());
        if path == "/v1/messages" {
            match v["type"].as_str() {
                Some("message_start") => {
                    let u = &v["message"]["usage"];
                    if u.is_object() {
                        let read = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
                        let create = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                        let input = u["input_tokens"].as_u64().unwrap_or(0);
                        g.prompt_tokens = input + read + create;
                        g.cached_tokens = read;
                        if let Some(c) = u["output_tokens"].as_u64() {
                            g.completion_tokens = c;
                        }
                        g.observed = true;
                    }
                }
                Some("message_delta") => {
                    let u = &v["usage"];
                    if u.is_object() {
                        let has_input = [
                            "input_tokens",
                            "cache_read_input_tokens",
                            "cache_creation_input_tokens",
                        ]
                        .iter()
                        .any(|k| !u[*k].is_null());
                        if has_input {
                            let read = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
                            let create = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                            let input = u["input_tokens"].as_u64().unwrap_or(0);
                            g.prompt_tokens = input + read + create;
                            g.cached_tokens = read;
                            g.observed = true;
                        }
                        if let Some(c) = u["output_tokens"].as_u64() {
                            g.completion_tokens = c;
                            g.observed = true;
                        }
                    }
                    if let Some(r) = v["delta"]["stop_reason"].as_str() {
                        g.finish_reason = r.to_owned();
                    }
                }
                _ => {}
            }
        } else {
            if let Some(r) = v["choices"][0]["finish_reason"].as_str() {
                g.finish_reason = r.to_owned();
            }
            let u = &v["usage"];
            if u.is_object() {
                g.prompt_tokens = u["prompt_tokens"].as_u64().unwrap_or(0);
                g.cached_tokens = u["prompt_tokens_details"]["cached_tokens"]
                    .as_u64()
                    .unwrap_or(0);
                g.completion_tokens = u["completion_tokens"].as_u64().unwrap_or(0);
                g.observed = true;
            }
        }
    }
}
