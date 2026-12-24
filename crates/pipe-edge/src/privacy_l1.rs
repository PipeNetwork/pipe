//! Live Solana L1 JSON-RPC + Yellowstone/Pipe `SignedFrame` indexer and exit-relayer submitter.
//!
//! Security & isolation invariants:
//! - Strictly anonymous HTTP client: `no_proxy()`, no redirects, ZERO Pipe auth/billing headers.
//! - Exit-relayer fee-payer keypair is loaded strictly from `PIPE_PRIVACY_RELAYER_KEYPAIR`
//!   (never reads Pipe login tokens, S3 keys, OS keyring, or customer shielded wallets).
//! - Logs zero client IPs, sender wallets, or plaintext note contents.

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use ed25519_dalek::SigningKey;
use pipe_privacy_ring::{
    solana_l1::{
        decode_nullifier_marker_account, decode_root_buffer_account, decode_transact_effects,
        nullifier_pda, root_buffer_pda, TransactEffects,
    },
    state::{MerkleRootRingBuffer, DISCRIMINATOR_NULLIFIER, DISCRIMINATOR_ROOT_BUFFER},
};
use pipe_solana_grpc::{SignedFrame, PAYLOAD_KIND_GEYSER_UPDATE};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroize;

pub const DEFAULT_COMPUTE_UNIT_LIMIT: u32 = 1_200_000;
pub const DEFAULT_PRIORITY_FEE_MICROLAMPORTS: u64 = 1_000;
pub const DEFAULT_L1_POLL_INTERVAL_MS: u64 = 2_000;
pub const DEFAULT_EXIT_FLUSH_INTERVAL_MS: u64 = 500;

#[derive(Clone)]
pub struct PrivacyL1Config {
    pub rpc_url: Option<String>,
    pub relayer_keypair: Option<Arc<SigningKey>>,
    pub compute_unit_limit: u32,
    pub compute_unit_price_micro_lamports: u64,
    pub poll_interval_ms: u64,
    pub exit_flush_interval_ms: u64,
    pub anchor_notes_on_l1: bool,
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
            anchor_notes_on_l1: false,
        }
    }
}

impl PrivacyL1Config {
    pub fn from_env() -> Self {
        let rpc_url = std::env::var("PIPE_PRIVACY_SOLANA_RPC_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let relayer_keypair = std::env::var("PIPE_PRIVACY_RELAYER_KEYPAIR")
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
        let anchor_notes_on_l1 = matches!(
            std::env::var("PIPE_PRIVACY_ANCHOR_NOTES")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("1" | "true" | "TRUE" | "yes" | "YES")
        );
        Self {
            rpc_url,
            relayer_keypair,
            compute_unit_limit: DEFAULT_COMPUTE_UNIT_LIMIT,
            compute_unit_price_micro_lamports,
            poll_interval_ms: DEFAULT_L1_POLL_INTERVAL_MS,
            exit_flush_interval_ms: DEFAULT_EXIT_FLUSH_INTERVAL_MS,
            anchor_notes_on_l1,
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
    /// False while the index is still catching up with L1.
    pub caught_up: bool,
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

/// One successful transaction that referenced the ring's root buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1SignatureInfo {
    pub signature: String,
    pub slot: u64,
}

/// Extract every ring `Transact*` executed by a `getTransaction` (`encoding: "json"`) result, in
/// execution order and including instructions invoked by other programs.
pub fn parse_ring_transaction(tx: &Value, program_id: &[u8; 32]) -> Vec<TransactEffects> {
    if !tx["meta"]["err"].is_null() || !tx["meta"].is_object() {
        return Vec::new();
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
    let effects = |ix: &Value| -> Option<TransactEffects> {
        let program = keys.get(ix["programIdIndex"].as_u64()? as usize)?;
        if *program != program_b58 {
            return None;
        }
        decode_transact_effects(&bs58::decode(ix["data"].as_str()?).into_vec().ok()?)
    };
    let empty = Vec::new();
    let inner = tx["meta"]["innerInstructions"].as_array().unwrap_or(&empty);
    let mut out = Vec::new();
    for (i, ix) in message["instructions"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .enumerate()
    {
        out.extend(effects(ix));
        for group in inner {
            if group["index"].as_u64() == Some(i as u64) {
                let ixs = group["instructions"].as_array().unwrap_or(&empty);
                out.extend(ixs.iter().filter_map(effects));
            }
        }
    }
    out
}

/// Strictly anonymous Solana JSON-RPC client for L1 state indexing & exit submission.
#[derive(Clone)]
pub struct SolanaL1Client {
    rpc_url: String,
    http: reqwest::Client,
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
        Ok(Self { rpc_url, http })
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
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

    /// Successful transactions touching `address` that are newer than `until`, oldest first.
    pub async fn get_signatures_since(
        &self,
        address: &[u8; 32],
        until: Option<&str>,
    ) -> Result<Vec<L1SignatureInfo>, String> {
        const PAGE: usize = 1_000;
        let address = bs58::encode(address).into_string();
        let mut out = Vec::new();
        let mut before: Option<String> = None;
        loop {
            let mut opts = json!({ "commitment": "confirmed", "limit": PAGE });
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
                if entry["err"].is_null() {
                    out.push(L1SignatureInfo {
                        signature,
                        slot: entry["slot"].as_u64().unwrap_or(0),
                    });
                }
            }
            if page.len() < PAGE {
                break;
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Ring instructions executed by one confirmed transaction.
    pub async fn get_ring_transaction(
        &self,
        signature: &str,
        program_id: &[u8; 32],
    ) -> Result<Vec<TransactEffects>, String> {
        let res = self
            .rpc_call(
                "getTransaction",
                json!([signature, {
                    "encoding": "json",
                    "commitment": "confirmed",
                    "maxSupportedTransactionVersion": 0
                }]),
            )
            .await?;
        if res.is_null() {
            return Err("getTransaction: listed transaction is not available yet".to_string());
        }
        Ok(parse_ring_transaction(&res, program_id))
    }

    pub async fn get_slot(&self) -> Result<u64, String> {
        let res = self
            .rpc_call("getSlot", json!([{"commitment": "confirmed"}]))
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

    pub async fn get_account_data(&self, pubkey: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        let key_b58 = bs58::encode(pubkey).into_string();
        let res = self
            .rpc_call(
                "getAccountInfo",
                json!([key_b58, {"encoding": "base64", "commitment": "confirmed"}]),
            )
            .await?;
        let val = &res["value"];
        if val.is_null() {
            return Ok(None);
        }
        let b64 = val["data"][0]
            .as_str()
            .ok_or_else(|| "getAccountInfo missing base64 data".to_string())?;
        let bytes = BASE64_STD
            .decode(b64)
            .map_err(|_| "invalid base64 account data".to_string())?;
        Ok(Some(bytes))
    }

    pub async fn get_program_nullifiers(
        &self,
        program_id: &[u8; 32],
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
                        "commitment": "confirmed",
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
