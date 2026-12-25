//! Live Solana L1 JSON-RPC + Yellowstone/Pipe `SignedFrame` indexer and exit-relayer submitter.
//!
//! Everything read here is `finalized`: a shorter commitment can be rolled back, and an index built
//! on it would hand out Merkle paths and spent notes that never existed.
//!
//! Security & isolation invariants:
//! - Strictly anonymous HTTP client: `no_proxy()`, no redirects, ZERO Pipe auth/billing headers.
//! - Exit-relayer fee-payer keypair is loaded strictly from `PIPE_PRIVACY_RELAYER_KEYPAIR`
//!   (never reads Pipe login tokens, S3 keys, OS keyring, or customer shielded wallets).
//! - Logs zero client IPs, sender wallets, or plaintext note contents.

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use ed25519_dalek::SigningKey;
use futures_util::stream::{Stream, StreamExt as _, TryStreamExt as _};
use pipe_privacy_ring::{
    field::Fr,
    solana_l1::{
        decode_nullifier_marker_account, decode_root_buffer_account, decode_transact_effects,
        nullifier_pda, root_buffer_pda, TransactEffects, IX_TAG_PUBLISH_NOTES,
    },
    state::{MerkleRootRingBuffer, DISCRIMINATOR_NULLIFIER, DISCRIMINATOR_ROOT_BUFFER},
    utxo::MerkleFrontier,
};
use pipe_solana_grpc::{SignedFrame, PAYLOAD_KIND_GEYSER_UPDATE};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroize;

pub const DEFAULT_COMPUTE_UNIT_LIMIT: u32 = 1_200_000;
pub const DEFAULT_PRIORITY_FEE_MICROLAMPORTS: u64 = 1_000;
pub const DEFAULT_L1_POLL_INTERVAL_MS: u64 = 2_000;
pub const DEFAULT_EXIT_FLUSH_INTERVAL_MS: u64 = 500;
/// `getTransaction` calls in flight at once, unless `PIPE_PRIVACY_RPC_CONCURRENCY` says otherwise.
pub const DEFAULT_FETCH_CONCURRENCY: usize = 16;

#[derive(Clone)]
pub struct PrivacyL1Config {
    pub rpc_url: Option<String>,
    pub relayer_keypair: Option<Arc<SigningKey>>,
    pub compute_unit_limit: u32,
    pub compute_unit_price_micro_lamports: u64,
    pub poll_interval_ms: u64,
    pub exit_flush_interval_ms: u64,
    /// Put the encrypted notes of settled transfers on chain, so recipients can find them without
    /// this PoP. Needs `relayer_keypair`, which pays about six signatures per transfer.
    pub publish_notes: bool,
    /// `(mint, atoms)`: transfers settled here must pay at least this. Empty accepts any fee, which
    /// lets anybody spend this PoP's SOL.
    pub min_relayer_fees: Vec<([u8; 32], u64)>,
    /// `getTransaction` calls in flight at once. More of them outrun more spam.
    pub fetch_concurrency: usize,
}

impl Default for PrivacyL1Config {
    fn default() -> Self {
        Self {
            rpc_url: None,
            relayer_keypair: None,
            compute_unit_limit: DEFAULT_COMPUTE_UNIT_LIMIT,
            compute_unit_price_micro_lamports: DEFAULT_PRIORITY_FEE_MICROLAMPORTS,
            poll_interval_ms: DEFAULT_L1_POLL_INTERVAL_MS,
            exit_flush_interval_ms: DEFAULT_EXIT_FLUSH_INTERVAL_MS,
            publish_notes: true,
            min_relayer_fees: Vec::new(),
            fetch_concurrency: DEFAULT_FETCH_CONCURRENCY,
        }
    }
}

/// Parse `MINT:ATOMS[,MINT:ATOMS...]`.
pub fn parse_min_relayer_fees(raw: &str) -> Result<Vec<([u8; 32], u64)>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let parsed = part.split_once(':').and_then(|(mint, atoms)| {
                let mint = bs58::decode(mint.trim()).into_vec().ok()?.try_into().ok()?;
                Some((mint, atoms.trim().parse().ok()?))
            });
            parsed.ok_or_else(|| format!("expected MINT:ATOMS, got {part:?}"))
        })
        .collect()
}

impl PrivacyL1Config {
    pub fn from_env() -> Self {
        let rpc_url = std::env::var("PIPE_PRIVACY_SOLANA_RPC_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut relayer_keypair = std::env::var("PIPE_PRIVACY_RELAYER_KEYPAIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .and_then(|p| match load_relayer_keypair(Path::new(&p)) {
                Ok(kp) => Some(Arc::new(kp)),
                Err(e) => {
                    eprintln!("pipe-edge: ignoring PIPE_PRIVACY_RELAYER_KEYPAIR: {e}");
                    None
                }
            });
        let compute_unit_price_micro_lamports =
            std::env::var("PIPE_PRIVACY_PRIORITY_FEE_MICROLAMPORTS")
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(DEFAULT_PRIORITY_FEE_MICROLAMPORTS);
        let publish_notes = !matches!(
            std::env::var("PIPE_PRIVACY_PUBLISH_NOTES")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("0" | "false" | "FALSE" | "no" | "NO")
        );
        let min_fees = std::env::var("PIPE_PRIVACY_MIN_RELAYER_FEE").unwrap_or_default();
        let min_relayer_fees = parse_min_relayer_fees(&min_fees).unwrap_or_else(|e| {
            eprintln!("pipe-edge: not relaying: PIPE_PRIVACY_MIN_RELAYER_FEE: {e}");
            relayer_keypair = None;
            Vec::new()
        });
        if relayer_keypair.is_some() && min_relayer_fees.is_empty() {
            eprintln!(
                "pipe-edge: PIPE_PRIVACY_MIN_RELAYER_FEE is not set: transfers are settled at \
                 this PoP's expense, whatever fee they pay"
            );
        }
        Self {
            rpc_url,
            relayer_keypair,
            compute_unit_limit: DEFAULT_COMPUTE_UNIT_LIMIT,
            compute_unit_price_micro_lamports,
            poll_interval_ms: DEFAULT_L1_POLL_INTERVAL_MS,
            exit_flush_interval_ms: DEFAULT_EXIT_FLUSH_INTERVAL_MS,
            publish_notes,
            min_relayer_fees,
            fetch_concurrency: std::env::var("PIPE_PRIVACY_RPC_CONCURRENCY")
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(DEFAULT_FETCH_CONCURRENCY),
        }
    }
}

/// Load a Solana relayer fee-payer keypair from an isolated file:
/// accepts either a 64-byte Solana CLI JSON array (`[u8; 64]`) or a 64-char hex Ed25519 seed.
pub fn load_relayer_keypair(path: &Path) -> Result<SigningKey, String> {
    let mut raw =
        std::fs::read_to_string(path).map_err(|e| format!("read relayer keypair failed: {e}"))?;
    let trimmed = raw.trim();
    let mut seed = [0u8; 32];
    if trimmed.starts_with('[') {
        let mut arr: Vec<u8> = serde_json::from_str(trimmed)
            .map_err(|_| "invalid relayer keypair JSON array".to_string())?;
        if arr.len() < 32 {
            arr.zeroize();
            raw.zeroize();
            return Err("relayer keypair JSON must contain at least 32 bytes".to_string());
        }
        seed.copy_from_slice(&arr[0..32]);
        arr.zeroize();
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut bytes = hex::decode(trimmed).map_err(|_| "invalid hex relayer seed".to_string())?;
        seed.copy_from_slice(&bytes[0..32]);
        bytes.zeroize();
    } else {
        raw.zeroize();
        return Err(
            "unsupported relayer keypair format (expected JSON array or 64-char hex)".to_string(),
        );
    }
    raw.zeroize();
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(key)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct L1SyncReport {
    pub slot: u64,
    pub root_buffer_loaded: bool,
    pub nullifiers_synced: usize,
    /// Successful ring transactions newly indexed into the commitment tree.
    pub transactions_indexed: usize,
    /// False while listed transactions are still waiting to be indexed.
    pub caught_up: bool,
    /// The tree has every leaf the ring had at `slot`.
    pub complete: bool,
    /// Some listed transactions could not be fetched. They are tried again if they matter.
    pub fetch_error: Option<String>,
}

/// Failure of one JSON-RPC call.
#[derive(Clone, Debug, thiserror::Error)]
pub enum RpcError {
    /// The node could not be reached or gave no usable answer.
    #[error("{0}")]
    Transport(String),
    /// The node answered with a JSON-RPC error object.
    #[error("Solana RPC {method} error {code}: {message}")]
    Rpc {
        method: String,
        code: i64,
        message: String,
        /// `error.data.err` (the simulated `TransactionError`), if any.
        tx_error: Value,
    },
}

impl From<RpcError> for String {
    fn from(e: RpcError) -> Self {
        e.to_string()
    }
}

/// How the exit relayer should react to a failed `sendTransaction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendFailure {
    /// Nothing wrong with this transaction (node down, stale blockhash, relayer out of funds).
    Retry,
    /// The node already has it.
    AlreadyProcessed,
    /// The transaction itself was refused.
    Rejected,
}

impl RpcError {
    pub fn send_failure(&self) -> SendFailure {
        let Self::Rpc { code, tx_error, .. } = self else {
            return SendFailure::Retry;
        };
        match code {
            // SendTransactionPreflightFailure: the simulated error tells whose fault it is.
            -32002 => match tx_error.as_str() {
                Some("AlreadyProcessed") => SendFailure::AlreadyProcessed,
                Some("BlockhashNotFound" | "AccountNotFound" | "InsufficientFundsForFee") => {
                    SendFailure::Retry
                }
                _ => SendFailure::Rejected,
            },
            // Signature verification failure, invalid params.
            -32003 | -32602 => SendFailure::Rejected,
            _ => SendFailure::Retry,
        }
    }
}

/// One transaction that referenced the ring's root buffer (or its note board).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1SignatureInfo {
    pub signature: String,
    pub slot: u64,
    /// It changed nothing. Still listed, so that the next listing can start after it.
    pub failed: bool,
}

/// What one successful Solana transaction did to the ring.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingTransaction {
    pub fee_payer: [u8; 32],
    /// In execution order, including instructions invoked by other programs.
    pub transacts: Vec<TransactEffects>,
    /// Data of `PublishNotes` instructions.
    pub note_chunks: Vec<Vec<u8>>,
}

/// One transfer that landed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledTransact {
    pub slot: u64,
    pub fee_payer: [u8; 32],
    pub effects: TransactEffects,
}

/// Put transfers (oldest first) into the order in which they changed the tree.
///
/// RPC order is only trusted between slots. Within one slot, the transfer whose resulting root is
/// in the on-chain root history goes first. Returns them ordered, and the final frontier.
pub fn order_by_onchain_roots(
    mut frontier: MerkleFrontier,
    txs: Vec<SettledTransact>,
    known_roots: &HashSet<[u8; 32]>,
) -> Result<(Vec<SettledTransact>, MerkleFrontier), String> {
    let mut queue: VecDeque<SettledTransact> = txs.into();
    let mut out = Vec::with_capacity(queue.len());
    while let Some(slot) = queue.front().map(|t| t.slot) {
        let mut chosen: Option<(usize, MerkleFrontier)> = None;
        for (i, t) in queue.iter().enumerate().take_while(|(_, t)| t.slot == slot) {
            let leaves = t
                .effects
                .out_commitments
                .iter()
                .map(Fr::from_be_bytes_canonical)
                .collect::<Option<Vec<_>>>()
                .ok_or("L1 transaction with non-canonical commitment")?;
            let mut next = frontier.clone();
            let root = next.append(&leaves).ok_or("commitment tree is full")?;
            let verified = known_roots.contains(&root.to_be_bytes());
            if verified || chosen.is_none() {
                chosen = Some((i, next));
            }
            if verified {
                break;
            }
        }
        let (i, next) = chosen.expect("queue is not empty");
        frontier = next;
        out.push(queue.remove(i).expect("index in range"));
    }
    Ok((out, frontier))
}

/// Read a `getTransaction` (`encoding: "json"`) result.
pub fn parse_ring_transaction(tx: &Value, program_id: &[u8; 32]) -> RingTransaction {
    let mut out = RingTransaction::default();
    if !tx["meta"]["err"].is_null() || !tx["meta"].is_object() {
        return out;
    }
    let program_b58 = bs58::encode(program_id).into_string();
    let message = &tx["transaction"]["message"];
    let loaded = &tx["meta"]["loadedAddresses"];
    let keys: Vec<&str> = [
        &message["accountKeys"],
        &loaded["writable"],
        &loaded["readonly"],
    ]
    .into_iter()
    .filter_map(Value::as_array)
    .flatten()
    .filter_map(Value::as_str)
    .collect();
    let Some(fee_payer) = keys
        .first()
        .and_then(|k| bs58::decode(k).into_vec().ok()?.try_into().ok())
    else {
        return out;
    };
    out.fee_payer = fee_payer;
    let ring_ix = |ix: &Value| -> Option<Vec<u8>> {
        let program = keys.get(ix["programIdIndex"].as_u64()? as usize)?;
        if *program != program_b58 {
            return None;
        }
        bs58::decode(ix["data"].as_str()?).into_vec().ok()
    };
    let mut add = |ix: &Value| {
        let Some(data) = ring_ix(ix) else { return };
        if data.first() == Some(&IX_TAG_PUBLISH_NOTES) {
            out.note_chunks.push(data);
        } else {
            out.transacts.extend(decode_transact_effects(&data));
        }
    };
    let empty = Vec::new();
    let inner = tx["meta"]["innerInstructions"].as_array().unwrap_or(&empty);
    for (i, ix) in message["instructions"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .enumerate()
    {
        add(ix);
        for group in inner {
            if group["index"].as_u64() == Some(i as u64) {
                let ixs = group["instructions"].as_array().unwrap_or(&empty);
                ixs.iter().for_each(&mut add);
            }
        }
    }
    out
}

fn account_data(account: &Value) -> Result<Option<Vec<u8>>, String> {
    if account.is_null() {
        return Ok(None);
    }
    let b64 = account["data"][0]
        .as_str()
        .ok_or_else(|| "Solana RPC account without base64 data".to_string())?;
    BASE64_STD
        .decode(b64)
        .map(Some)
        .map_err(|_| "invalid base64 account data".to_string())
}

/// Strictly anonymous Solana JSON-RPC client for L1 state indexing & exit submission.
#[derive(Clone)]
pub struct SolanaL1Client {
    rpc_url: String,
    http: reqwest::Client,
    fetch_concurrency: usize,
}

/// Enforce HTTPS for non-loopback Solana RPC endpoints and reject credentials / non-public SSRF targets.
pub fn validate_rpc_url(raw: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw).map_err(|e| format!("invalid Solana RPC URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Solana RPC URL must not contain embedded credentials".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Solana RPC URL missing host".to_string())?;
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    let is_loopback = matches!(host_unbracketed, "127.0.0.1" | "localhost" | "::1");
    if is_loopback {
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("loopback Solana RPC URL must use http or https".to_string());
        }
        return Ok(());
    }
    if parsed.scheme() != "https" {
        return Err("non-loopback Solana RPC URL must use https".to_string());
    }
    let is_blocked_v4 = |v4: std::net::Ipv4Addr| -> bool {
        let o = v4.octets();
        let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64; // 100.64.0.0/10
        let is_doc = (o[0] == 192 && o[1] == 0 && o[2] == 2)
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)
            || (o[0] == 203 && o[1] == 0 && o[2] == 113);
        let is_bench = o[0] == 198 && (o[1] == 18 || o[1] == 19); // 198.18.0.0/15
        let is_zero_net = o[0] == 0; // 0.0.0.0/8
        let is_reserved = o[0] >= 240; // 240.0.0.0/4
        v4.is_unspecified()
            || v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_broadcast()
            || v4.is_multicast()
            || is_cgnat
            || is_doc
            || is_bench
            || is_zero_net
            || is_reserved
    };
    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                if is_blocked_v4(v4) {
                    return Err("Solana RPC URL host blocked by SSRF policy".to_string());
                }
            }
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    if is_blocked_v4(mapped) {
                        return Err("Solana RPC URL host blocked by SSRF policy".to_string());
                    }
                } else {
                    let seg0 = v6.segments()[0];
                    let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
                    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
                    let is_doc_v6 = seg0 == 0x2001 && v6.segments()[1] == 0x0db8;
                    if v6.is_unspecified()
                        || v6.is_loopback()
                        || v6.is_multicast()
                        || is_ula
                        || is_link_local
                        || is_doc_v6
                    {
                        return Err("Solana RPC URL host blocked by SSRF policy".to_string());
                    }
                }
            }
        }
    }
    Ok(())
}

impl SolanaL1Client {
    pub fn new(rpc_url: String) -> Result<Self, String> {
        validate_rpc_url(&rpc_url)?;
        let http = crate::privacy::build_strict_pq_privacy_http_client(Duration::from_secs(12))
            .map_err(|e| format!("build anonymous Solana RPC client: {e}"))?;
        Ok(Self {
            rpc_url,
            http,
            fetch_concurrency: DEFAULT_FETCH_CONCURRENCY,
        })
    }

    pub fn with_fetch_concurrency(mut self, calls: usize) -> Self {
        self.fetch_concurrency = calls.clamp(1, 256);
        self
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        /// The node has not reached the requested `minContextSlot`: others behind the same load
        /// balancer have, or it will in a moment.
        const NOT_THERE_YET: i64 = -32016;
        for _ in 0..5 {
            match self.rpc_call_once(method, &params).await {
                Err(RpcError::Rpc { code, .. }) if code == NOT_THERE_YET => {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                done => return done,
            }
        }
        self.rpc_call_once(method, &params).await
    }

    async fn rpc_call_once(&self, method: &str, params: &Value) -> Result<Value, RpcError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(&self.rpc_url)
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                RpcError::Transport(format!("Solana RPC {method} transport error: {e}"))
            })?;
        let status = resp.status();
        let val: Value = resp
            .json()
            .await
            .map_err(|e| RpcError::Transport(format!("Solana RPC {method} invalid JSON: {e}")))?;
        if let Some(err) = val.get("error") {
            return Err(RpcError::Rpc {
                method: method.to_string(),
                code: err["code"].as_i64().unwrap_or(0),
                message: err["message"].as_str().unwrap_or_default().to_string(),
                tx_error: err["data"]["err"].clone(),
            });
        }
        if !status.is_success() {
            return Err(RpcError::Transport(format!(
                "Solana RPC {method} HTTP {status}"
            )));
        }
        Ok(val.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Finalized transactions touching `address` that are newer than `until`, oldest first. Fails unless the node has finalized `min_slot`, so nothing up to there is missing.
    pub async fn get_signatures_since(
        &self,
        address: &[u8; 32],
        until: Option<&str>,
        min_slot: u64,
    ) -> Result<Vec<L1SignatureInfo>, String> {
        const PAGE: usize = 1_000;
        let address = bs58::encode(address).into_string();
        let mut out = Vec::new();
        let mut before: Option<String> = None;
        loop {
            let mut opts = json!({
                "commitment": "finalized",
                "limit": PAGE,
                "minContextSlot": min_slot
            });
            if let Some(u) = until {
                opts["until"] = json!(u);
            }
            if let Some(b) = &before {
                opts["before"] = json!(b);
            }
            let res = self
                .rpc_call("getSignaturesForAddress", json!([address, opts]))
                .await?;
            let page = res
                .as_array()
                .ok_or_else(|| "getSignaturesForAddress returned non-array".to_string())?;
            for entry in page {
                let signature = entry["signature"]
                    .as_str()
                    .ok_or_else(|| "getSignaturesForAddress entry without signature".to_string())?
                    .to_string();
                before = Some(signature.clone());
                out.push(L1SignatureInfo {
                    signature,
                    slot: entry["slot"].as_u64().unwrap_or(0),
                    failed: !entry["err"].is_null(),
                });
            }
            if page.len() < PAGE {
                break;
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Fetch listed transactions, in the order in which the node answers.
    pub fn ring_transactions_unordered<'a>(
        &'a self,
        listed: &'a [L1SignatureInfo],
        program_id: &'a [u8; 32],
    ) -> impl Stream<Item = (&'a L1SignatureInfo, Result<RingTransaction, String>)> + 'a {
        let fetches: Vec<_> =
            listed
                .iter()
                .map(move |s| async move {
                    (s, self.get_ring_transaction(&s.signature, program_id).await)
                })
                .collect();
        futures_util::stream::iter(fetches).buffer_unordered(self.fetch_concurrency)
    }

    /// Fetch listed transactions, keeping their order.
    pub async fn get_ring_transactions(
        &self,
        listed: &[L1SignatureInfo],
        program_id: &[u8; 32],
    ) -> Result<Vec<(u64, RingTransaction)>, String> {
        self.ring_transactions(listed, program_id)
            .try_collect()
            .await
    }

    /// Like `get_ring_transactions`, one by one: the caller can stop early, and keeps what came
    /// before an error.
    pub fn ring_transactions<'a>(
        &'a self,
        listed: &'a [L1SignatureInfo],
        program_id: &'a [u8; 32],
    ) -> impl Stream<Item = Result<(u64, RingTransaction), String>> + 'a {
        let fetches: Vec<_> = listed
            .iter()
            .map(move |s| async move {
                if s.failed {
                    return Ok((s.slot, RingTransaction::default()));
                }
                let tx = self.get_ring_transaction(&s.signature, program_id).await?;
                Ok((s.slot, tx))
            })
            .collect();
        futures_util::stream::iter(fetches).buffered(self.fetch_concurrency)
    }

    /// Ring instructions executed by one finalized transaction.
    pub async fn get_ring_transaction(
        &self,
        signature: &str,
        program_id: &[u8; 32],
    ) -> Result<RingTransaction, String> {
        let res = self
            .rpc_call(
                "getTransaction",
                json!([signature, {
                    "encoding": "json",
                    "commitment": "finalized",
                    // Any version: a node refuses to return newer ones, and one such transaction
                    // that merely mentions the ring would then stop every index for good.
                    "maxSupportedTransactionVersion": 255
                }]),
            )
            .await?;
        if res.is_null() {
            return Err("getTransaction: listed transaction is not available yet".to_string());
        }
        if !res["meta"].is_object() {
            return Err("getTransaction: the node does not know the transaction's outcome".into());
        }
        Ok(parse_ring_transaction(&res, program_id))
    }

    /// The last finalized slot.
    pub async fn get_slot(&self) -> Result<u64, String> {
        let res = self
            .rpc_call("getSlot", json!([{"commitment": "finalized"}]))
            .await?;
        res.as_u64()
            .ok_or_else(|| "getSlot returned non-integer".to_string())
    }

    pub async fn get_latest_blockhash(&self) -> Result<[u8; 32], String> {
        let res = self
            .rpc_call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))
            .await?;
        let b58 = res["value"]["blockhash"]
            .as_str()
            .ok_or_else(|| "getLatestBlockhash missing value.blockhash".to_string())?;
        let raw = bs58::decode(b58)
            .into_vec()
            .map_err(|_| "invalid base58 blockhash".to_string())?;
        raw.try_into()
            .map_err(|_| "blockhash must be 32 bytes".to_string())
    }

    /// Finalized account data, from a node that has finalized `min_slot`.
    pub async fn get_account_data(
        &self,
        pubkey: &[u8; 32],
        min_slot: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(self.get_account_at(pubkey, min_slot).await?.1)
    }

    /// Like `get_account_data`, with the finalized slot at which the account had this data.
    pub async fn get_account_at(
        &self,
        pubkey: &[u8; 32],
        min_slot: u64,
    ) -> Result<(u64, Option<Vec<u8>>), String> {
        let key_b58 = bs58::encode(pubkey).into_string();
        let res = self
            .rpc_call(
                "getAccountInfo",
                json!([key_b58, {
                    "encoding": "base64",
                    "commitment": "finalized",
                    "minContextSlot": min_slot
                }]),
            )
            .await?;
        let slot = res["context"]["slot"].as_u64().unwrap_or(min_slot);
        Ok((slot.max(min_slot), account_data(&res["value"])?))
    }

    /// Finalized data of several accounts, all as of the same slot.
    pub async fn get_accounts_data(
        &self,
        pubkeys: &[[u8; 32]],
    ) -> Result<Vec<Option<Vec<u8>>>, String> {
        let keys: Vec<String> = pubkeys
            .iter()
            .map(|k| bs58::encode(k).into_string())
            .collect();
        let res = self
            .rpc_call(
                "getMultipleAccounts",
                json!([keys, {"encoding": "base64", "commitment": "finalized"}]),
            )
            .await?;
        let accounts = res["value"]
            .as_array()
            .filter(|a| a.len() == pubkeys.len())
            .ok_or_else(|| "getMultipleAccounts returned a wrong number of accounts".to_string())?;
        accounts.iter().map(account_data).collect()
    }

    pub async fn get_program_nullifiers(
        &self,
        program_id: &[u8; 32],
        min_slot: u64,
    ) -> Result<Vec<[u8; 32]>, String> {
        let prog_b58 = bs58::encode(program_id).into_string();
        let disc_b58 = bs58::encode(DISCRIMINATOR_NULLIFIER).into_string();
        let res = self
            .rpc_call(
                "getProgramAccounts",
                json!([
                    prog_b58,
                    {
                        "encoding": "base64",
                        "commitment": "finalized",
                        "minContextSlot": min_slot,
                        "filters": [
                            { "memcmp": { "offset": 0, "bytes": disc_b58 } }
                        ]
                    }
                ]),
            )
            .await?;
        let arr = res
            .as_array()
            .ok_or_else(|| "getProgramAccounts returned non-array".to_string())?;
        let mut out = Vec::with_capacity(arr.len());
        for entry in arr {
            let Some(acct_b58) = entry["pubkey"].as_str() else {
                continue;
            };
            let Ok(acct_vec) = bs58::decode(acct_b58).into_vec() else {
                continue;
            };
            let Ok(acct_arr) = <[u8; 32]>::try_from(acct_vec) else {
                continue;
            };
            if let Some(b64) = entry["account"]["data"][0].as_str() {
                if let Ok(bytes) = BASE64_STD.decode(b64) {
                    if let Ok(marker) = decode_nullifier_marker_account(&bytes) {
                        if marker.ring_program_id == *program_id {
                            if let Ok((expected_pda, _)) =
                                nullifier_pda(program_id, &marker.nullifier_hash)
                            {
                                if acct_arr == expected_pda {
                                    out.push(marker.nullifier_hash);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Slot and error of a transaction that is at least `confirmed`; `None` if it is not (yet).
    pub async fn get_confirmed_status(
        &self,
        signature: &str,
    ) -> Result<Option<(u64, Value)>, String> {
        let res = self
            .rpc_call("getSignatureStatuses", json!([[signature]]))
            .await?;
        let st = &res["value"][0];
        let done = matches!(
            st["confirmationStatus"].as_str(),
            Some("confirmed" | "finalized")
        );
        Ok(done.then(|| (st["slot"].as_u64().unwrap_or(0), st["err"].clone())))
    }

    /// Send a transaction and wait until it is confirmed. Fails if it failed on chain, or was not
    /// confirmed within about a minute, when its blockhash has expired.
    pub async fn send_and_confirm(&self, signed_tx_wire: &[u8]) -> Result<String, String> {
        let signature = match self.send_transaction(signed_tx_wire).await {
            Ok(signature) => signature,
            Err(e @ RpcError::Rpc { .. }) => return Err(e.into()),
            // The node may have received it. Find out rather than have the caller send another.
            Err(RpcError::Transport(e)) => match signed_tx_wire.get(1..65) {
                Some(signature) => bs58::encode(signature).into_string(),
                None => return Err(e),
            },
        };
        for attempt in 0..120u32 {
            // A failed poll says nothing about the transaction: keep asking.
            if let Ok(Some((_, err))) = self.get_confirmed_status(&signature).await {
                return if err.is_null() {
                    Ok(signature)
                } else {
                    Err(format!("transaction {signature} failed: {err}"))
                };
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            if attempt % 10 == 9 {
                // Leaders drop transactions under load; resending the same one is harmless.
                let _ = self.send_transaction(signed_tx_wire).await;
            }
        }
        Err(format!(
            "transaction {signature} was not confirmed in time; it may still have landed, so check it before trying again"
        ))
    }

    pub async fn send_transaction(&self, signed_tx_wire: &[u8]) -> Result<String, RpcError> {
        let b64 = BASE64_STD.encode(signed_tx_wire);
        let res = self
            .rpc_call(
                "sendTransaction",
                json!([
                    b64,
                    {
                        "encoding": "base64",
                        "skipPreflight": false,
                        "preflightCommitment": "confirmed"
                    }
                ]),
            )
            .await?;
        res.as_str().map(ToOwned::to_owned).ok_or_else(|| {
            RpcError::Transport("sendTransaction returned non-string signature".to_string())
        })
    }
}

/// Decoded live privacy-relevant update extracted from a Pipe Yellowstone Geyser `SignedFrame`.
#[derive(Clone)]
pub enum GeyserPrivacyUpdate {
    RootBuffer {
        slot: u64,
        roots: Box<MerkleRootRingBuffer>,
    },
    NullifierSpent {
        slot: u64,
        nullifier_hash: [u8; 32],
    },
    SlotOnly {
        slot: u64,
    },
}

/// Parse a `PAYLOAD_KIND_GEYSER_UPDATE` `SignedFrame` for Privacy Ring account mutations.
pub fn parse_geyser_privacy_update(
    frame: &SignedFrame,
    ring_program_id: &[u8; 32],
) -> Option<GeyserPrivacyUpdate> {
    if frame.payload_kind != PAYLOAD_KIND_GEYSER_UPDATE {
        return None;
    }
    let val: Value = serde_json::from_slice(&frame.payload).ok()?;
    let slot = val["slot"].as_u64().unwrap_or(frame.slot);
    let data_b64 = val["data_base64"]
        .as_str()
        .or_else(|| val["data"].as_str())?;
    let bytes = BASE64_STD.decode(data_b64).ok()?;
    if bytes.len() >= 8 && bytes[0..8] == DISCRIMINATOR_ROOT_BUFFER {
        let acct_b58 = val["account"].as_str()?;
        let acct_vec = bs58::decode(acct_b58).into_vec().ok()?;
        let acct_arr: [u8; 32] = acct_vec.try_into().ok()?;
        let (expected_root_pda, _) = root_buffer_pda(ring_program_id).ok()?;
        if acct_arr != expected_root_pda {
            return None;
        }
        let roots = decode_root_buffer_account(&bytes).ok()?;
        return Some(GeyserPrivacyUpdate::RootBuffer {
            slot,
            roots: Box::new(roots),
        });
    }
    if bytes.len() >= 8 && bytes[0..8] == DISCRIMINATOR_NULLIFIER {
        let acct_b58 = val["account"].as_str()?;
        let acct_vec = bs58::decode(acct_b58).into_vec().ok()?;
        let acct_arr: [u8; 32] = acct_vec.try_into().ok()?;
        let marker = decode_nullifier_marker_account(&bytes).ok()?;
        if marker.ring_program_id != *ring_program_id {
            return None;
        }
        let (expected_pda, _) = nullifier_pda(ring_program_id, &marker.nullifier_hash).ok()?;
        if acct_arr != expected_pda {
            return None;
        }
        return Some(GeyserPrivacyUpdate::NullifierSpent {
            slot,
            nullifier_hash: marker.nullifier_hash,
        });
    }
    Some(GeyserPrivacyUpdate::SlotOnly { slot })
}

#[cfg(test)]
mod send_failure_tests {
    use super::*;

    fn rpc(code: i64, err: Value) -> RpcError {
        RpcError::Rpc {
            method: "sendTransaction".into(),
            code,
            message: String::new(),
            tx_error: err,
        }
    }

    #[test]
    fn only_the_transaction_itself_is_blamed_for_its_own_errors() {
        use SendFailure::*;
        assert_eq!(RpcError::Transport("timeout".into()).send_failure(), Retry);
        assert_eq!(rpc(-32005, Value::Null).send_failure(), Retry); // node unhealthy
        assert_eq!(
            rpc(-32002, json!("BlockhashNotFound")).send_failure(),
            Retry
        );
        assert_eq!(
            rpc(-32002, json!("InsufficientFundsForFee")).send_failure(),
            Retry
        );
        assert_eq!(
            rpc(-32002, json!("AlreadyProcessed")).send_failure(),
            AlreadyProcessed
        );
        assert_eq!(
            rpc(-32002, json!({"InstructionError": [0, {"Custom": 6}]})).send_failure(),
            Rejected
        );
        assert_eq!(rpc(-32003, Value::Null).send_failure(), Rejected);
    }
}
