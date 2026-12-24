//! Privacy Ring Edge CDN service mounted on port 6882 (HTTP/1.1 + HTTP/2 `h2c` / PQ TLS 1.3).
//!
//! Serves:
//! 1. **Private Merkle & Encrypted Note Sync** (fixed 64-note buckets, witness Ed25519 + ML-DSA-65
//!    signed root history up to 1024 roots, zero client IP / bucket-offset logging).
//! 2. **Local sBPF Pre-Verification** (`pipe-lean-sbpf` verified SBPFv3 binary + full canonical
//!    `< p`/`< q`, `expiry_slot`, root history, nullifier freshness, `tx_binding_hash`, and pairing check).
//! 3. **Multi-Hop P1 Mix & Jitter Batching** (2–3 hop `X25519MLKEM768 + ChaCha20-Poly1305` onion
//!    peeling with ephemeral `Ed25519 + ML-DSA-65` envelope signatures; entry PoP never signs L1
//!    fee-payer transactions directly).

use crate::privacy_l1::{
    parse_geyser_privacy_update, GeyserPrivacyUpdate, L1SyncReport, PrivacyL1Config, SendFailure,
    SolanaL1Client,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_hex, sign_mldsa65_hex};
use pipe_privacy_ring::{
    encryption::{
        compute_note_bucket_digest, compute_nullifier_bucket_digest, note_bucket_sign_message,
        nullifier_bucket_sign_message, EncryptedNotePayload, HybridEncryptedNotePayload,
        NoteBucketDigestEntry, ENCRYPTED_NOTE_WIRE_LEN,
    },
    field::Fr,
    onion::{
        build_cover_onion_packet, onion_replay_tag, peel_onion_layer, MixJitterBatcher,
        MixJitterConfig, MixNodeDescriptor, MixNodeIdentity, OnionAction, OnionMixPacket,
        RouteDiversityPolicy, MAX_MIX_HOPS, MIN_MIX_HOPS, ONION_PACKET_BYTES,
    },
    privacy_pass::{
        ensure_non_devnet_pass_vk_for_mainnet, pass_circuit_keys, pass_context_from_packet_bytes,
        AnonymousMixPass, MAX_PASS_EPOCH_LEAVES,
    },
    proto_wire::{
        decode_grpc_frame, encode_grpc_frame, MerkleRootsResponseProto, NoteSyncRequestProto,
        OnionForwardResponseProto, RelayEnvelopeRequestProto, RelayEnvelopeResponseProto,
        METHOD_FORWARD_ONION_HOP, METHOD_GET_MERKLE_ROOTS, METHOD_GET_MERKLE_WITNESS,
        METHOD_RELAY_SHIELDED_ENVELOPE, METHOD_SYNC_ENCRYPTED_NOTES, PRIVACY_SVC_PREFIX,
    },
    prover::{PaddedProofEnvelope, PaddedProofEnvelopeV2, PADDED_ENVELOPE_BYTES},
    sbpf_preverify::{EdgeSbpfPreVerifier, PreVerifyError},
    solana_l1::{
        associated_token_address_for_program, build_note_digests_anchor_solana_tx,
        build_notes_anchor_solana_tx, build_transact_solana_tx, build_transact_vault_solana_tx,
        decode_root_buffer_account, root_buffer_pda, vault_pda, TransactEffects,
        TransactVaultAccounts,
    },
    state::{MerkleRootRingBuffer, SPL_TOKEN_PROGRAM_ID},
    utxo::{MerkleFrontier, MerkleTree, DEFAULT_N_IN, DEFAULT_N_OUT, ROOT_HISTORY_SIZE},
    verifier::Groth16VerifyingKey,
    RingError, NOTE_SYNC_BUCKET_SIZE,
};
use pipe_solana_grpc::SignedFrame;
use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PRIVACY_HTTP_PREFIX: &str = "/_pipe/privacy/v1/";
pub const PRIVACY_ROOTS_DOMAIN: &[u8] = b"pipe-privacy-roots-v1\n";
pub const PRIVACY_WITNESS_MLDSA_DOMAIN: &str = "pipe-privacy-witness-mldsa65-v1\n";
pub const MAX_PRIVACY_BODY_BYTES: usize = 64 * 1024;
pub const MAX_STORED_NOTES: usize = 65_536;
pub const MAX_ONION_REPLAY_TAGS: usize = 131_072;
/// Accepted transactions waiting for L1 confirmation; further envelopes get `503` beyond this.
pub const MAX_PENDING_TRANSACTIONS: usize = 4_096;
/// Note ciphertexts held for commitments that are not in the tree yet.
pub const MAX_STAGED_NOTES: usize = 65_536;
/// Ring transactions fetched from L1 per sync round (bounds one round during a cold start).
pub const MAX_L1_TXS_PER_SYNC: usize = 256;
/// Refusals by the RPC node before an envelope is dropped. More than one, because a lagging node
/// can refuse a valid transaction (e.g. it has not seen a recent Merkle root yet).
pub const MAX_SUBMIT_ATTEMPTS: u32 = 3;
/// Re-sign and resend a broadcast transaction that has not been confirmed after this many slots.
pub const RESEND_AFTER_SLOTS: u64 = 40;
/// Furthest `expiry_slot` (relative to the current slot) accepted for L1 settlement. Bounds how
/// long an envelope can hold a pending reservation. Wallets default to 150 slots.
pub const MAX_ACCEPT_EXPIRY_HORIZON_SLOTS: u64 = 9_000;
/// After an index/root mismatch, wait this many slots (doubling up to 64x) before rebuilding.
const REBUILD_BACKOFF_SLOTS: u64 = 150;
/// Keep nullifiers reserved this long past `expiry_slot`, so confirmation lag cannot free them.
pub const PENDING_EXPIRY_MARGIN_SLOTS: u64 = 64;
/// Rounds of asking peers for the ciphertext of a leaf before giving up (direct L1 deposits may
/// never publish one).
const MAX_NOTE_PEER_ATTEMPTS: u32 = 30;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

type EnvelopeAcceptResult = Result<([u8; 32], u64, u64), (StatusCode, u64, String)>;
type PassIssuerConfig = ([u8; 32], String, bool, Option<Groth16VerifyingKey>);

fn full_box(bytes: Bytes) -> BoxBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn json_resp(status: StatusCode, body: serde_json::Value) -> Response<BoxBody> {
    let data = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("x-content-type-options", "nosniff")
        .header("cache-control", "no-store")
        .body(full_box(Bytes::from(data)))
        .unwrap()
}

fn grpc_resp(proto_bytes: &[u8]) -> Response<BoxBody> {
    let framed = encode_grpc_frame(proto_bytes);
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    let body = Full::new(Bytes::from(framed))
        .map_err(|never| match never {})
        .with_trailers(async move { Some(Ok(trailers)) })
        .boxed();
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header("grpc-status", "0")
        .body(body)
        .unwrap()
}

fn grpc_err(status_code: &str, message: &str) -> Response<BoxBody> {
    let code_val =
        HeaderValue::from_str(status_code).unwrap_or_else(|_| HeaderValue::from_static("13"));
    let msg_val =
        HeaderValue::from_str(message).unwrap_or_else(|_| HeaderValue::from_static("error"));
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", code_val.clone());
    trailers.insert("grpc-message", msg_val.clone());
    let body = Full::new(Bytes::new())
        .map_err(|never| match never {})
        .with_trailers(async move { Some(Ok(trailers)) })
        .boxed();
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header("grpc-status", code_val)
        .header("grpc-message", msg_val)
        .body(body)
        .unwrap()
}

/// Build an anonymous privacy HTTP client (`no_proxy`, no redirects, zero Pipe auth headers).
/// Enforces strict TLS 1.3 post-quantum-only key exchange (`X25519MLKEM768` / `SECP256R1MLKEM768`)
/// and 256-bit AEAD suites on HTTPS connections unless `PIPE_PRIVACY_ALLOW_CLASSICAL_TLS=1` is set.
pub fn build_strict_pq_privacy_http_client(
    timeout: std::time::Duration,
) -> Result<reqwest::Client, String> {
    let allow_classical = matches!(
        std::env::var("PIPE_PRIVACY_ALLOW_CLASSICAL_TLS")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    );
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    if !allow_classical {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls_cfg =
            rustls::ClientConfig::builder_with_provider(pipe_pq::tls::arc_strict_pq_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| format!("configure strict PQ TLS 1.3: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        builder = builder.use_preconfigured_tls(tls_cfg);
    }
    builder
        .build()
        .map_err(|e| format!("build strict PQ privacy HTTP client: {e}"))
}

/// Choose the Groth16 verifying key for this PoP.
///
/// The built-in devnet key comes from a ceremony with a published seed, so anyone can forge proofs
/// for it. It is used only on request: loopback development, or `PIPE_PRIVACY_NETWORK` naming a
/// test network. A configured key file that cannot be loaded is an error, never a fallback.
/// `Ok(None)` means nothing was configured: the privacy ring stays off on this PoP.
pub fn load_edge_verifying_key(
    vk_file: Option<&str>,
    network: Option<&str>,
    local_dev: bool,
) -> Result<Option<Groth16VerifyingKey>, String> {
    if let Some(path) = vk_file.map(str::trim).filter(|p| !p.is_empty()) {
        return pipe_privacy_ring::ceremony::load_vk_file(std::path::Path::new(path))
            .map(Some)
            .map_err(|e| format!("cannot load PIPE_PRIVACY_VK_FILE {path}: {e}"));
    }
    let network = network.map(|n| n.trim().to_ascii_lowercase());
    let test_network = matches!(
        network.as_deref(),
        Some("devnet" | "testnet" | "localnet" | "local")
    );
    if !local_dev && !test_network {
        return Ok(None);
    }
    Ok(Some(
        pipe_privacy_ring::ceremony::devnet_verifying_key().clone(),
    ))
}

/// Enable process-level speculative-execution hardening (`SSBD` on Linux) for privacy
/// mix workers, mitigating speculative secret-word-as-address leaks measured in
/// `anthropics/crypto-notes` (`000001/bench/ct`).
pub fn enable_process_speculation_hardening() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_SPECULATION_CTRL, ...)` only updates the calling thread's
        // speculation-control mode flag and accepts no pointers or memory addresses.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SPECULATION_CTRL,
                libc::PR_SPEC_STORE_BYPASS as libc::c_ulong,
                libc::PR_SPEC_DISABLE as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc == 0 {
            "linux_ssbd_enabled"
        } else {
            "linux_ssbd_unavailable"
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        "non_linux_default"
    }
}

fn default_note_version() -> u8 {
    1
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredEncryptedNote {
    pub leaf_index: u64,
    #[serde(default = "default_note_version")]
    pub note_version: u8,
    pub commitment_hex: String,
    pub epk_hex: String,
    #[serde(default)]
    pub mlkem768_ct_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivacyCapability {
    pub schema_version: u32,
    pub privacy_ring_enabled: bool,
    pub ring_program_id: String,
    pub preverifier_elf_sha256: String,
    pub mix_x25519_pubkey_hex: String,
    pub mix_mlkem768_pubkey_hex: String,
    pub mix_mldsa65_pubkey_sha256: String,
    pub min_mix_hops: u32,
    pub max_mix_hops: u32,
    pub root_history_size: u32,
    pub note_bucket_size: u32,
    pub envelope_padded_bytes: u32,
    pub onion_packet_padded_bytes: u32,
    pub role: String,
    pub operator_id: String,
    pub vk_sha256: String,
    pub l1_rpc_configured: bool,
    pub l1_relayer_ready: bool,
    pub cover_packets_absorbed: u64,
    pub l1_txs_submitted: u64,
    pub cpu_hardening: String,
    pub witness_ed25519_pubkey_hex: String,
    pub witness_mldsa65_pubkey_hex: String,
    #[serde(default)]
    pub l1_relayer_pubkey_hex: String,
}

/// Ciphertext of a note whose commitment is not (yet) in the tree.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StagedEncryptedNote {
    commitment_hex: String,
    note_version: u8,
    epk_hex: String,
    #[serde(default)]
    mlkem768_ct_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

/// Data the exit relayer may anchor on L1 next to the transaction.
enum AnchorPayload {
    V1(Box<[[u8; ENCRYPTED_NOTE_WIRE_LEN]; DEFAULT_N_OUT]>),
    V2([[u8; 32]; DEFAULT_N_OUT]),
}

/// An envelope this PoP accepted but has not seen on L1. Its nullifiers are only *reserved*: they
/// block a second submission here, and are never published as spent.
struct PendingTransaction {
    nullifiers: [[u8; 32]; DEFAULT_N_IN],
    expiry_slot: u64,
    anchor: AnchorPayload,
    attempts: u32,
    /// Slot and envelope of the last broadcast, kept so it can be resent.
    sent: Option<(u64, PaddedProofEnvelope)>,
}

struct PrivacyInner {
    tree: MerkleTree,
    root_history: MerkleRootRingBuffer,
    notes: Vec<StoredEncryptedNote>,
    spent_nullifiers: HashSet<[u8; 32]>,
    spent_nullifiers_log: Vec<[u8; 32]>,
    current_slot: u64,
    batcher: MixJitterBatcher,
    exit_envelopes_count: u64,
    /// Keyed by first nullifier. (`tx_binding_hash` is not unique: two transfers with the same fee
    /// and expiry share it.)
    pending_txs: HashMap<[u8; 32], PendingTransaction>,
    pending_nullifiers: HashSet<[u8; 32]>,
    /// Ciphertexts by commitment.
    staged_notes: HashMap<[u8; 32], StagedEncryptedNote>,
    staged_notes_order: VecDeque<[u8; 32]>,
    /// Ciphertexts from this PoP's journal or from a tree being rebuilt: already trusted, so not
    /// subject to the `MAX_STAGED_NOTES` cap that bounds unconfirmed submissions.
    known_notes: HashMap<[u8; 32], StagedEncryptedNote>,
    /// Leaves whose ciphertext this PoP does not have, with the number of peer lookups so far.
    missing_notes: BTreeMap<u64, u32>,
    /// Last L1 transaction applied to `tree`.
    l1_cursor: Option<String>,
    /// Listed on L1 but not applied yet, oldest first, and the newest signature ever listed.
    /// Listing is paged from the newest end, so it is done once, not once per round.
    l1_backlog: VecDeque<crate::privacy_l1::L1SignatureInfo>,
    l1_listed_until: Option<String>,
    l1_caught_up: bool,
    /// Consecutive index/root mismatches, and the slot before which no rebuild starts.
    l1_mismatches: u32,
    l1_rebuild_not_before: u64,
    forwarded_packets_count: u64,
    cover_packets_absorbed: u64,
    l1_txs_submitted: u64,
    l1_tx_signatures: Vec<String>,
    /// Epoch-bucketed pass nullifier sets: `epoch_id -> (expiry_unix, spent_nullifiers)`.
    redeemed_pass_epochs: BTreeMap<u64, (u64, HashSet<[u8; 32]>)>,
    seen_onion_tags: HashSet<[u8; 32]>,
    prev_seen_onion_tags: HashSet<[u8; 32]>,
    seen_onion_order: VecDeque<[u8; 32]>,
}

struct BuiltNullifierBucket {
    total: u64,
    head_root: [u8; 32],
    digest: [u8; 32],
    ed_pk: Vec<u8>,
    ed_sig: Vec<u8>,
    pq_sig: Vec<u8>,
    nullifiers: Vec<String>,
}

fn record_spent_nullifier(inner: &mut PrivacyInner, nf: [u8; 32]) {
    if inner.spent_nullifiers.insert(nf) {
        inner.spent_nullifiers_log.push(nf);
    }
}

impl PrivacyInner {
    fn stage_note(&mut self, note: StagedEncryptedNote) {
        let Some(cm) = decode_hex32(&note.commitment_hex) else {
            return;
        };
        // First ciphertext wins: a later copy of the same transaction cannot replace it.
        if self.staged_notes.contains_key(&cm) || self.known_notes.contains_key(&cm) {
            return;
        }
        self.staged_notes.insert(cm, note);
        self.staged_notes_order.push_back(cm);
        while self.staged_notes_order.len() > MAX_STAGED_NOTES {
            if let Some(old) = self.staged_notes_order.pop_front() {
                self.staged_notes.remove(&old);
            }
        }
    }

    /// Append one final transaction: nullifiers become spent, commitments become leaves. A leaf
    /// without a known ciphertext is still stored, because every later Merkle path depends on it.
    fn apply_final_transaction(&mut self, fx: &TransactEffects) -> usize {
        for nf in &fx.nullifiers {
            record_spent_nullifier(self, *nf);
        }
        let mut inserted = 0;
        for cm in &fx.out_commitments {
            let Some((idx, root)) =
                Fr::from_be_bytes_canonical(cm).and_then(|f| self.tree.insert(f))
            else {
                continue;
            };
            inserted += 1;
            let root = root.to_be_bytes();
            if inserted == DEFAULT_N_OUT && !self.root_history.contains_root(&root) {
                self.root_history.push_root(root);
            }
            let mut stored = unknown_note(idx, hex::encode(cm));
            match self
                .known_notes
                .remove(cm)
                .or_else(|| self.staged_notes.remove(cm))
            {
                Some(n) => stored.fill_from(n),
                None => {
                    self.missing_notes.insert(idx, 0);
                }
            }
            self.notes.push(stored);
        }
        self.staged_notes_order
            .retain(|c| !fx.out_commitments.contains(c));
        inserted
    }

    fn remember_note(&mut self, note: StagedEncryptedNote) {
        if let Some(cm) = decode_hex32(&note.commitment_hex) {
            self.known_notes.entry(cm).or_insert(note);
        }
    }

    fn release_pending(&mut self, key: &[u8; 32]) {
        if let Some(tx) = self.pending_txs.remove(key) {
            for nf in &tx.nullifiers {
                self.pending_nullifiers.remove(nf);
            }
        }
    }

    /// Forget the tree so it can be rebuilt from L1, keeping the ciphertexts already collected.
    fn reset_tree(&mut self) {
        self.tree = MerkleTree::new();
        self.missing_notes.clear();
        for n in std::mem::take(&mut self.notes) {
            if !n.is_unknown() {
                self.remember_note(StagedEncryptedNote {
                    commitment_hex: n.commitment_hex,
                    note_version: n.note_version,
                    epk_hex: n.epk_hex,
                    mlkem768_ct_hex: n.mlkem768_ct_hex,
                    nonce_hex: n.nonce_hex,
                    ciphertext_hex: n.ciphertext_hex,
                });
            }
        }
    }
}

fn decode_hex32(h: &str) -> Option<[u8; 32]> {
    hex::decode(h).ok()?.try_into().ok()
}

/// A leaf (or bucket padding) without ciphertext. Trial decryption fails on it like on any note
/// that belongs to somebody else.
fn unknown_note(leaf_index: u64, commitment_hex: String) -> StoredEncryptedNote {
    StoredEncryptedNote {
        leaf_index,
        note_version: 1,
        commitment_hex,
        epk_hex: "00".repeat(32),
        mlkem768_ct_hex: String::new(),
        nonce_hex: "00".repeat(12),
        ciphertext_hex: "00".repeat(ENCRYPTED_NOTE_WIRE_LEN - 44),
    }
}

impl StoredEncryptedNote {
    fn is_unknown(&self) -> bool {
        self.epk_hex.bytes().all(|b| b == b'0')
    }

    fn fill_from(&mut self, n: StagedEncryptedNote) {
        self.note_version = n.note_version;
        self.epk_hex = n.epk_hex;
        self.mlkem768_ct_hex = n.mlkem768_ct_hex;
        self.nonce_hex = n.nonce_hex;
        self.ciphertext_hex = n.ciphertext_hex;
    }
}

/// Put `(slot, effects)` pairs (oldest first) into the order in which they changed the tree.
///
/// RPC order is only trusted between slots. Within one slot, the transaction whose resulting root
/// is in the on-chain root history goes first. Returns the ordered effects and the final frontier.
fn order_by_onchain_roots(
    mut frontier: MerkleFrontier,
    txs: Vec<(u64, TransactEffects)>,
    known_roots: &HashSet<[u8; 32]>,
) -> Result<(Vec<TransactEffects>, MerkleFrontier), String> {
    let mut queue: VecDeque<(u64, TransactEffects)> = txs.into();
    let mut out = Vec::with_capacity(queue.len());
    while let Some(&(slot, _)) = queue.front() {
        let mut chosen: Option<(usize, MerkleFrontier)> = None;
        for (i, (_, fx)) in queue.iter().enumerate().take_while(|(_, t)| t.0 == slot) {
            let leaves = fx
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
        out.push(queue.remove(i).expect("index in range").1);
    }
    Ok((out, frontier))
}

struct BuiltNoteBucket {
    total: u64,
    head_root: [u8; 32],
    digest: [u8; 32],
    ed_pk: Vec<u8>,
    ed_sig: Vec<u8>,
    pq_sig: Vec<u8>,
    notes: Vec<StoredEncryptedNote>,
}

/// Shared runtime state for Privacy Ring Edge CDN endpoints.
/// Intentionally holds NO Pipe user credentials, billing tokens, or client IP logs.
pub struct PrivacyEdgeState {
    pub ring_program_id: [u8; 32],
    node_key: Arc<SigningKey>,
    mldsa_seed: [u8; 32],
    mldsa_pubkey_hex: String,
    pub mix_identity: Arc<MixNodeIdentity>,
    preverifier: EdgeSbpfPreVerifier,
    vk_sha256: String,
    operator_id: String,
    cpu_hardening: &'static str,
    l1_config: PrivacyL1Config,
    anchor_notes_on_l1: AtomicBool,
    strict_l1_confirmed_tree: AtomicBool,
    allow_relayer_funded_shields: AtomicBool,
    l1_client: Option<SolanaL1Client>,
    allow_loopback_hops: bool,
    allow_legacy_witness: bool,
    pass_issuer: Mutex<Option<PassIssuerConfig>>,
    pass_nullifier_journal_path: Mutex<Option<std::path::PathBuf>>,
    prev_mix_identity: Mutex<Option<Arc<MixNodeIdentity>>>,
    hop_forward_jitter_ms: Mutex<(u64, u64)>,
    hop_http: reqwest::Client,
    /// Append-only file of accepted note ciphertexts. L1 has the commitments but not these.
    note_journal_path: Mutex<Option<std::path::PathBuf>>,
    note_peers: Vec<String>,
    inner: Mutex<PrivacyInner>,
}

impl PrivacyEdgeState {
    pub fn new(
        ring_program_id: [u8; 32],
        node_key: Arc<SigningKey>,
        endpoint_url: String,
        vk: Groth16VerifyingKey,
        allow_loopback_hops: bool,
    ) -> Result<Self, PreVerifyError> {
        Self::new_with_l1(
            ring_program_id,
            node_key,
            endpoint_url,
            vk,
            allow_loopback_hops,
            PrivacyL1Config::from_env(),
            std::env::var("PIPE_PRIVACY_OPERATOR_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        )
    }

    pub fn new_with_l1(
        ring_program_id: [u8; 32],
        node_key: Arc<SigningKey>,
        endpoint_url: String,
        vk: Groth16VerifyingKey,
        allow_loopback_hops: bool,
        l1_config: PrivacyL1Config,
        operator_id_override: Option<String>,
    ) -> Result<Self, PreVerifyError> {
        let mut rng = OsRng;
        let cpu_hardening = enable_process_speculation_hardening();
        let mix_identity = Arc::new(MixNodeIdentity::generate(&mut rng, endpoint_url));
        let vk_sha256 = hex::encode(vk.hash());
        let preverifier = EdgeSbpfPreVerifier::new(ring_program_id, vk)?;
        let tree = MerkleTree::new();
        let mut root_history = MerkleRootRingBuffer::default();
        root_history.initialize(tree.root().to_be_bytes());
        let mut raw_seed = [0u8; 32];
        // Derive deterministic privacy witness ML-DSA-65 seed separated from node ops domain.
        raw_seed.copy_from_slice(&node_key.to_bytes());
        let mldsa_seed = derive_mldsa_seed(PRIVACY_WITNESS_MLDSA_DOMAIN, &raw_seed);
        let mldsa_pubkey_hex = mldsa65_pubkey_hex(&mldsa_seed).map_err(|_| {
            PreVerifyError::Attestation("failed to derive witness ML-DSA-65 pubkey")
        })?;
        let operator_id =
            operator_id_override.unwrap_or_else(|| mix_identity.descriptor().operator_id);
        let l1_client = l1_config
            .rpc_url
            .clone()
            .and_then(|url| SolanaL1Client::new(url).ok());
        let allow_legacy_witness = matches!(
            std::env::var("PIPE_PRIVACY_ALLOW_LEGACY_WITNESS")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("1" | "true" | "TRUE" | "yes" | "YES")
        );
        let require_pass = matches!(
            std::env::var("PIPE_PRIVACY_REQUIRE_PASS")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("1" | "true" | "TRUE" | "yes" | "YES")
        );
        let default_pass_issuer = if require_pass {
            Some((
                node_key.verifying_key().to_bytes(),
                mldsa_pubkey_hex.clone(),
                true,
                None,
            ))
        } else {
            None
        };

        // Strictly anonymous + PQ-only TLS 1.3 hop-forwarding HTTP client.
        let hop_http = build_strict_pq_privacy_http_client(std::time::Duration::from_secs(10))
            .map_err(|_| PreVerifyError::Attestation("failed to build hop HTTP client"))?;

        let state = Self {
            ring_program_id,
            node_key,
            mldsa_seed,
            mldsa_pubkey_hex,
            mix_identity,
            preverifier,
            vk_sha256,
            operator_id,
            cpu_hardening,
            anchor_notes_on_l1: AtomicBool::new(l1_config.anchor_notes_on_l1),
            // Treating acceptance as final is only sound on a PoP that has no chain behind it,
            // i.e. local development. Everywhere else only L1 decides what is spent.
            strict_l1_confirmed_tree: AtomicBool::new(
                l1_config.rpc_url.is_some()
                    || !allow_loopback_hops
                    || matches!(
                        std::env::var("PIPE_PRIVACY_L1_CONFIRMED_ONLY")
                            .ok()
                            .as_deref()
                            .map(str::trim),
                        Some("1" | "true" | "TRUE" | "yes" | "YES")
                    ),
            ),
            allow_relayer_funded_shields: AtomicBool::new(
                allow_loopback_hops
                    || matches!(
                        std::env::var("PIPE_PRIVACY_ALLOW_RELAYER_SHIELDS")
                            .ok()
                            .as_deref()
                            .map(str::trim),
                        Some("1" | "true" | "TRUE" | "yes" | "YES")
                    ),
            ),
            l1_config,
            l1_client,
            allow_loopback_hops,
            allow_legacy_witness,
            pass_issuer: Mutex::new(default_pass_issuer),
            pass_nullifier_journal_path: Mutex::new(None),
            prev_mix_identity: Mutex::new(None),
            hop_forward_jitter_ms: Mutex::new(if allow_loopback_hops {
                (0, 0)
            } else {
                (50, 250)
            }),
            hop_http,
            note_journal_path: Mutex::new(None),
            note_peers: std::env::var("PIPE_PRIVACY_NOTE_PEERS")
                .unwrap_or_default()
                .split(',')
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty())
                .collect(),
            inner: Mutex::new(PrivacyInner {
                tree,
                root_history,
                notes: Vec::new(),
                spent_nullifiers: HashSet::new(),
                spent_nullifiers_log: Vec::new(),
                current_slot: 1,
                batcher: MixJitterBatcher::new(MixJitterConfig::default()),
                exit_envelopes_count: 0,
                pending_txs: HashMap::new(),
                pending_nullifiers: HashSet::new(),
                staged_notes: HashMap::new(),
                staged_notes_order: VecDeque::new(),
                known_notes: HashMap::new(),
                missing_notes: BTreeMap::new(),
                l1_cursor: None,
                l1_backlog: VecDeque::new(),
                l1_listed_until: None,
                l1_caught_up: false,
                l1_mismatches: 0,
                l1_rebuild_not_before: 0,
                forwarded_packets_count: 0,
                cover_packets_absorbed: 0,
                l1_txs_submitted: 0,
                l1_tx_signatures: Vec::new(),
                redeemed_pass_epochs: BTreeMap::new(),
                seen_onion_tags: HashSet::new(),
                prev_seen_onion_tags: HashSet::new(),
                seen_onion_order: VecDeque::new(),
            }),
        };
        if let Ok(journal) = std::env::var("PIPE_PRIVACY_PASS_JOURNAL_PATH") {
            let trimmed = journal.trim();
            if !trimmed.is_empty() {
                if let Err(e) =
                    state.set_pass_nullifier_journal_path(std::path::PathBuf::from(trimmed))
                {
                    eprintln!("pipe-edge: failed to load PIPE_PRIVACY_PASS_JOURNAL_PATH: {e}");
                }
            }
        }
        Ok(state)
    }

    pub fn set_hop_forward_jitter_ms(&self, min_ms: u64, max_ms: u64) {
        let mut g = self
            .hop_forward_jitter_ms
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *g = (min_ms, max_ms.max(min_ms));
    }

    /// Rotate onion replay-cache epoch: retires previous epoch's replay set only alongside
    /// its previous decryption identity so expired-epoch tags are dropped safely.
    pub fn rotate_replay_epoch(&self) {
        let mut prev_id = self
            .prev_mix_identity
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *prev_id = Some(Arc::clone(&self.mix_identity));
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let old = std::mem::take(&mut g.seen_onion_tags);
        g.prev_seen_onion_tags = old;
        g.seen_onion_order.clear();
    }

    pub fn set_privacy_pass_issuer(
        &self,
        ed25519_pk: [u8; 32],
        mldsa65_pk_hex: String,
        required: bool,
    ) {
        let mut g = self.pass_issuer.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some((ed25519_pk, mldsa65_pk_hex, required, None));
    }

    pub fn set_privacy_pass_issuer_with_vk(
        &self,
        ed25519_pk: [u8; 32],
        mldsa65_pk_hex: String,
        required: bool,
        vk: Groth16VerifyingKey,
    ) -> Result<(), String> {
        let net = std::env::var("PIPE_PRIVACY_NETWORK").unwrap_or_else(|_| "devnet".to_string());
        ensure_non_devnet_pass_vk_for_mainnet(&vk, &net).map_err(|e| e.to_string())?;
        let mut g = self.pass_issuer.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some((ed25519_pk, mldsa65_pk_hex, required, Some(vk)));
        Ok(())
    }

    /// Configure a lightweight disk journal persisting redeemed ZK mix-pass nullifiers
    /// across Edge PoP restarts until each epoch's `expiry_unix` passes.
    pub fn set_pass_nullifier_journal_path(&self, path: std::path::PathBuf) -> Result<(), String> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut loaded_entries: Vec<(u64, u64, [u8; 32])> = Vec::new();
        let mut saw_expired = false;
        if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("read pass nullifier journal failed: {e}"))?;
            for line in raw.lines() {
                let mut parts = line.split_whitespace();
                let (Some(ep_s), Some(exp_s), Some(nf_h)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let (Ok(epoch_id), Ok(expiry_unix), Ok(nf_vec)) =
                    (ep_s.parse::<u64>(), exp_s.parse::<u64>(), hex::decode(nf_h))
                else {
                    continue;
                };
                let Ok(nf) = <[u8; 32]>::try_from(nf_vec) else {
                    continue;
                };
                if expiry_unix >= now_unix {
                    loaded_entries.push((epoch_id, expiry_unix, nf));
                } else {
                    saw_expired = true;
                }
            }
        }
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.redeemed_pass_epochs
                .retain(|_, (expiry, _)| *expiry >= now_unix);
            for (epoch_id, expiry_unix, nf) in loaded_entries {
                let entry = g
                    .redeemed_pass_epochs
                    .entry(epoch_id)
                    .or_insert_with(|| (expiry_unix, HashSet::new()));
                entry.0 = entry.0.max(expiry_unix);
                entry.1.insert(nf);
            }
            if saw_expired {
                Self::compact_pass_journal_locked(&path, &g.redeemed_pass_epochs)?;
            }
        }
        let mut jpath = self
            .pass_nullifier_journal_path
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *jpath = Some(path);
        Ok(())
    }

    fn compact_pass_journal_locked(
        path: &std::path::Path,
        epochs: &BTreeMap<u64, (u64, HashSet<[u8; 32]>)>,
    ) -> Result<(), String> {
        use std::io::Write;
        let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(dir).map_err(|e| format!("create pass journal dir failed: {e}"))?;
        let mut buf = String::new();
        for (epoch_id, (expiry, nfs)) in epochs {
            for nf in nfs {
                buf.push_str(&format!("{epoch_id} {expiry} {}\n", hex::encode(nf)));
            }
        }
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("pass_nullifiers.log");
        let tmp_path = dir.join(format!(
            ".{file_name}.tmp.{}.{:016x}",
            std::process::id(),
            OsRng.gen::<u64>()
        ));
        let mut tmp = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("create pass journal temp failed: {e}"))?;
        if let Err(e) = tmp.write_all(buf.as_bytes()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("write pass journal temp failed: {e}"));
        }
        if let Err(e) = tmp.sync_data() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("sync pass journal temp failed: {e}"));
        }
        drop(tmp);
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("persist pass journal failed: {e}"));
        }
        Ok(())
    }

    pub fn verify_optional_privacy_pass(
        &self,
        header_val: Option<&str>,
        expected_request_context: Fr,
    ) -> Result<(), String> {
        let issuer = self
            .pass_issuer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some((ed_pk, pq_pk, required, custom_vk)) = issuer else {
            return Ok(());
        };
        let Some(raw_hdr) = header_val.map(str::trim).filter(|s| !s.is_empty()) else {
            if required {
                return Err("missing x-pipe-privacy-pass header".to_string());
            }
            return Ok(());
        };
        let json_bytes = BASE64_STD
            .decode(raw_hdr)
            .map_err(|_| "invalid base64 x-pipe-privacy-pass".to_string())?;
        let pass: AnonymousMixPass = serde_json::from_slice(&json_bytes)
            .map_err(|_| "invalid JSON x-pipe-privacy-pass".to_string())?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let net = std::env::var("PIPE_PRIVACY_NETWORK").unwrap_or_else(|_| "devnet".to_string());
        let vk_ref = match custom_vk.as_ref() {
            Some(v) => v,
            None => &pass_circuit_keys().1,
        };
        ensure_non_devnet_pass_vk_for_mainnet(vk_ref, &net).map_err(|e| e.to_string())?;
        let nf = pass
            .verify_with_vk(vk_ref, &ed_pk, &pq_pk, expected_request_context, now_unix)
            .map_err(|e| e.to_string())?;
        let journal_path = self
            .pass_nullifier_journal_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before_len = g.redeemed_pass_epochs.len();
        g.redeemed_pass_epochs
            .retain(|_, (expiry, _)| *expiry >= now_unix);
        let pruned_any = g.redeemed_pass_epochs.len() < before_len;
        let entry = g
            .redeemed_pass_epochs
            .entry(pass.epoch_id)
            .or_insert_with(|| (pass.expiry_unix, HashSet::new()));
        if entry.1.contains(&nf) {
            return Err("privacy pass already redeemed".to_string());
        }
        if entry.1.len() >= MAX_PASS_EPOCH_LEAVES {
            return Err("privacy pass epoch table full".to_string());
        }
        entry.0 = entry.0.max(pass.expiry_unix);
        entry.1.insert(nf);
        if let Some(ref path) = journal_path {
            if pruned_any {
                Self::compact_pass_journal_locked(path, &g.redeemed_pass_epochs)?;
            } else {
                use std::io::Write;
                let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("create pass journal dir failed: {e}"))?;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| format!("open pass journal failed: {e}"))?;
                writeln!(
                    f,
                    "{} {} {}",
                    pass.epoch_id,
                    pass.expiry_unix,
                    hex::encode(nf)
                )
                .map_err(|e| format!("append pass journal failed: {e}"))?;
                f.sync_data()
                    .map_err(|e| format!("sync pass journal failed: {e}"))?;
            }
        }
        Ok(())
    }

    pub fn set_anchor_notes_on_l1(&self, enabled: bool) {
        self.anchor_notes_on_l1.store(enabled, Ordering::Relaxed);
    }

    pub fn set_l1_confirmed_only_mode(&self, enabled: bool) {
        self.strict_l1_confirmed_tree
            .store(enabled, Ordering::Relaxed);
    }

    pub fn set_allow_relayer_funded_shields(&self, enabled: bool) {
        self.allow_relayer_funded_shields
            .store(enabled, Ordering::Relaxed);
    }

    /// Apply one transaction confirmed on L1: its nullifiers become spent and its commitments the
    /// next leaves. Must be called in L1 order. Returns the number of leaves inserted.
    pub fn apply_confirmed_transaction(&self, fx: &TransactEffects) -> usize {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.release_pending(&fx.nullifiers[0]);
        g.apply_final_transaction(fx)
    }

    /// Persist accepted note ciphertexts in `path` and load the ones already there, so recipients
    /// can still find their notes after this PoP restarts.
    pub fn set_note_journal_path(&self, path: std::path::PathBuf) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("create note journal dir: {e}"))?;
        }
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                // A torn last line after a crash is skipped.
                for note in raw.lines().filter_map(|l| serde_json::from_str(l).ok()) {
                    g.remember_note(note);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("read note journal: {e}")),
        }
        *self
            .note_journal_path
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(path);
        Ok(())
    }

    fn journal_notes(&self, notes: &[StagedEncryptedNote]) -> Result<(), String> {
        use std::io::Write;
        let path = self
            .note_journal_path
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(path) = path.as_ref() else {
            return Ok(());
        };
        let mut buf = String::from("\n"); // terminates a line torn by a crash
        for n in notes {
            buf.push_str(&serde_json::to_string(n).map_err(|e| e.to_string())?);
            buf.push('\n');
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("open note journal: {e}"))?;
        f.write_all(buf.as_bytes())
            .and_then(|()| f.sync_data())
            .map_err(|e| format!("write note journal: {e}"))
    }

    pub fn is_nullifier_spent(&self, nf: &[u8; 32]) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.spent_nullifiers.contains(nf)
    }

    pub fn is_nullifier_pending(&self, nf: &[u8; 32]) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pending_nullifiers.contains(nf)
    }

    pub fn witness_ed25519_pubkey_hex(&self) -> String {
        hex::encode(self.node_key.verifying_key().to_bytes())
    }

    pub fn witness_mldsa65_pubkey_hex(&self) -> &str {
        &self.mldsa_pubkey_hex
    }

    pub fn l1_config(&self) -> &PrivacyL1Config {
        &self.l1_config
    }

    pub fn l1_client(&self) -> Option<&SolanaL1Client> {
        self.l1_client.as_ref()
    }

    pub fn mix_descriptor(&self) -> MixNodeDescriptor {
        let mut d = self.mix_identity.descriptor();
        d.operator_id = self.operator_id.clone();
        d.vk_sha256 = self.vk_sha256.clone();
        d.l1_relayer_pubkey_hex = self
            .l1_config
            .relayer_keypair
            .as_ref()
            .map(|k| hex::encode(k.verifying_key().to_bytes()))
            .unwrap_or_default();
        d
    }

    pub fn capability(&self) -> PrivacyCapability {
        let (cover_packets_absorbed, l1_txs_submitted) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.cover_packets_absorbed, g.l1_txs_submitted)
        };
        let l1_relayer_pubkey_hex = self
            .l1_config
            .relayer_keypair
            .as_ref()
            .map(|k| hex::encode(k.verifying_key().to_bytes()))
            .unwrap_or_default();
        PrivacyCapability {
            schema_version: 1,
            privacy_ring_enabled: true,
            ring_program_id: hex::encode(self.ring_program_id),
            preverifier_elf_sha256: self.preverifier.elf_sha256().to_string(),
            mix_x25519_pubkey_hex: hex::encode(self.mix_identity.x25519_pk),
            mix_mlkem768_pubkey_hex: hex::encode(&self.mix_identity.mlkem_pk_bytes),
            mix_mldsa65_pubkey_sha256: self.mix_identity.mldsa_pubkey_sha256.clone(),
            min_mix_hops: MIN_MIX_HOPS as u32,
            max_mix_hops: MAX_MIX_HOPS as u32,
            root_history_size: ROOT_HISTORY_SIZE as u32,
            note_bucket_size: NOTE_SYNC_BUCKET_SIZE as u32,
            envelope_padded_bytes: PADDED_ENVELOPE_BYTES as u32,
            onion_packet_padded_bytes: ONION_PACKET_BYTES as u32,
            role: "full_mix".to_string(),
            operator_id: self.operator_id.clone(),
            vk_sha256: self.vk_sha256.clone(),
            l1_rpc_configured: self.l1_client.is_some(),
            l1_relayer_ready: self.l1_client.is_some() && self.l1_config.relayer_keypair.is_some(),
            cover_packets_absorbed,
            l1_txs_submitted,
            cpu_hardening: self.cpu_hardening.to_string(),
            witness_ed25519_pubkey_hex: self.witness_ed25519_pubkey_hex(),
            witness_mldsa65_pubkey_hex: self.mldsa_pubkey_hex.clone(),
            l1_relayer_pubkey_hex,
        }
    }

    pub fn set_current_slot(&self, slot: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.current_slot = slot;
    }

    pub fn current_root(&self) -> [u8; 32] {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tree.root().to_be_bytes()
    }

    pub fn insert_note_commitment(
        &self,
        commitment: Fr,
        note: &EncryptedNotePayload,
    ) -> Option<(u64, [u8; 32])> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.notes.len() >= MAX_STORED_NOTES {
            return None;
        }
        let (idx, root) = g.tree.insert(commitment)?;
        let root_be = root.to_be_bytes();
        g.root_history.push_root(root_be);
        g.notes.push(StoredEncryptedNote {
            leaf_index: idx,
            note_version: 1,
            commitment_hex: hex::encode(commitment.to_be_bytes()),
            epk_hex: hex::encode(note.epk),
            mlkem768_ct_hex: String::new(),
            nonce_hex: hex::encode(note.nonce),
            ciphertext_hex: hex::encode(note.ciphertext),
        });
        Some((idx, root_be))
    }

    pub fn insert_hybrid_note_commitment(
        &self,
        commitment: Fr,
        note: &HybridEncryptedNotePayload,
    ) -> Option<(u64, [u8; 32])> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.notes.len() >= MAX_STORED_NOTES {
            return None;
        }
        let (idx, root) = g.tree.insert(commitment)?;
        let root_be = root.to_be_bytes();
        g.root_history.push_root(root_be);
        g.notes.push(StoredEncryptedNote {
            leaf_index: idx,
            note_version: 2,
            commitment_hex: hex::encode(commitment.to_be_bytes()),
            epk_hex: hex::encode(note.epk),
            mlkem768_ct_hex: hex::encode(note.mlkem_ct),
            nonce_hex: hex::encode(note.nonce),
            ciphertext_hex: hex::encode(note.ciphertext),
        });
        Some((idx, root_be))
    }

    pub fn mark_nullifier_spent(&self, nf: [u8; 32]) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        record_spent_nullifier(&mut g, nf);
    }

    pub fn exit_envelopes_count(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.exit_envelopes_count as usize
    }

    pub fn forwarded_packets_count(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.forwarded_packets_count as usize
    }

    pub fn pending_batch_len(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.batcher.pending_len()
    }

    pub fn cover_packets_absorbed(&self) -> u64 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.cover_packets_absorbed
    }

    pub fn l1_txs_submitted(&self) -> u64 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.l1_txs_submitted
    }

    pub fn l1_tx_signatures(&self) -> Vec<String> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.l1_tx_signatures.clone()
    }

    /// Pull only live slot and `MerkleRootRingBuffer` from Solana L1 (recommended steady-state
    /// companion to Yellowstone Geyser `ingest_geyser_signed_frame`, avoiding O(N) `getProgramAccounts`).
    pub async fn sync_roots_only_from_l1(
        &self,
        client: &SolanaL1Client,
    ) -> Result<L1SyncReport, String> {
        let slot = client.get_slot().await?;
        let (root_pda, _) = root_buffer_pda(&self.ring_program_id).map_err(|e| e.to_string())?;
        let mut root_buffer_loaded = false;
        let loaded_roots = match client.get_account_data(&root_pda).await? {
            Some(bytes) => {
                let buf = decode_root_buffer_account(&bytes).map_err(|e| e.to_string())?;
                root_buffer_loaded = true;
                Some(buf)
            }
            None => None,
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.current_slot = g.current_slot.max(slot);
        if let Some(buf) = loaded_roots {
            g.root_history = buf;
        }
        Ok(L1SyncReport {
            slot,
            root_buffer_loaded,
            nullifiers_synced: 0,
            transactions_indexed: 0,
            caught_up: false,
        })
    }

    /// Bring this PoP up to date with L1: index new ring transactions into the commitment tree,
    /// then refresh slot, root history and spent nullifiers.
    pub async fn sync_from_l1_once(&self, client: &SolanaL1Client) -> Result<L1SyncReport, String> {
        // Read the slot first: everything published below is at least as recent as it, so a wallet
        // that sees `slot > expiry_slot` also sees the nullifiers of a transaction that landed.
        let slot = client.get_slot().await?;
        let (root_pda, _) = root_buffer_pda(&self.ring_program_id).map_err(|e| e.to_string())?;
        let index_tree = self.strict_l1_confirmed_tree.load(Ordering::Relaxed);

        let (cursor, listed_until, backing_off) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let backing_off = g.l1_cursor.is_none() && slot < g.l1_rebuild_not_before;
            (g.l1_cursor.clone(), g.l1_listed_until.clone(), backing_off)
        };
        // After a mismatch, wait before listing everything again: that is the expensive part.
        let index_tree = index_tree && !backing_off;
        let listed = if index_tree {
            client
                .get_signatures_since(&root_pda, listed_until.as_deref())
                .await?
        } else {
            Vec::new()
        };
        let new_sigs = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.l1_listed_until != listed_until {
                return Err("L1 index was reset during sync".to_string());
            }
            if let Some(last) = listed.last() {
                g.l1_listed_until = Some(last.signature.clone());
            }
            g.l1_backlog.extend(listed);
            // Never split a slot between rounds: ordering inside a slot is checked per batch.
            let mut take = g.l1_backlog.len().min(MAX_L1_TXS_PER_SYNC);
            while take > 0
                && take < g.l1_backlog.len()
                && g.l1_backlog[take].slot == g.l1_backlog[take - 1].slot
            {
                take += 1;
            }
            g.l1_backlog.iter().take(take).cloned().collect::<Vec<_>>()
        };
        let mut txs = Vec::with_capacity(new_sigs.len());
        for sig in &new_sigs {
            let effects = client
                .get_ring_transaction(&sig.signature, &self.ring_program_id)
                .await?;
            txs.extend(effects.into_iter().map(|fx| (sig.slot, fx)));
        }
        // Read the root buffer after listing: it then covers every transaction listed above.
        let loaded_roots = match client.get_account_data(&root_pda).await? {
            Some(bytes) => Some(decode_root_buffer_account(&bytes).map_err(|e| e.to_string())?),
            None => None,
        };
        let nullifiers = client.get_program_nullifiers(&self.ring_program_id).await?;

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.l1_backlog.front().map(|s| &s.signature) != new_sigs.first().map(|s| &s.signature) {
            return Err("L1 index changed during sync".to_string());
        }
        let caught_up = g.l1_backlog.len() == new_sigs.len();
        let mut transactions_indexed = txs.len();
        // An indexing failure is reported, but slot, roots and spent nullifiers are still applied:
        // they come from separate queries and keep double-spend filtering current.
        let mut index_error = None;
        if !txs.is_empty() {
            let known: HashSet<[u8; 32]> =
                loaded_roots.iter().flat_map(|b| b.recent_roots()).collect();
            let base = if cursor.is_none() {
                MerkleFrontier::empty()
            } else {
                g.tree.frontier()
            };
            let (ordered, end) = order_by_onchain_roots(base, txs, &known)?;
            // While catching up, intermediate roots may have left the 1024-entry history already.
            let mismatch = caught_up && !known.contains(&end.root().to_be_bytes());
            if mismatch {
                // Missed or rolled-back transactions. Rebuild from the first one next round
                // rather than serve Merkle paths the program would reject.
                g.l1_cursor = None;
                g.l1_backlog.clear();
                g.l1_listed_until = None;
                g.l1_caught_up = false;
                g.l1_mismatches = g.l1_mismatches.saturating_add(1);
                let backoff = REBUILD_BACKOFF_SLOTS << (g.l1_mismatches - 1).min(6);
                g.l1_rebuild_not_before = slot.saturating_add(backoff);
                index_error = Some(format!(
                    "indexed commitments do not match the on-chain root; rebuilding after slot {}",
                    g.l1_rebuild_not_before
                ));
                transactions_indexed = 0;
            } else {
                if cursor.is_none() {
                    g.reset_tree();
                }
                for fx in &ordered {
                    g.release_pending(&fx.nullifiers[0]);
                    g.apply_final_transaction(fx);
                }
            }
        }
        if index_error.is_none() {
            if let Some(last) = new_sigs.last() {
                g.l1_cursor = Some(last.signature.clone());
            }
            g.l1_backlog.drain(..new_sigs.len());
        }
        let root_buffer_loaded = loaded_roots.is_some();
        if let Some(buf) = loaded_roots {
            g.root_history = buf;
        }
        let nullifiers_synced = nullifiers.len();
        for nf in nullifiers {
            record_spent_nullifier(&mut g, nf);
        }
        g.current_slot = g.current_slot.max(slot);
        g.l1_caught_up = index_tree && caught_up && index_error.is_none();
        if g.l1_caught_up && transactions_indexed > 0 {
            g.l1_mismatches = 0;
        }
        // Freeing expired reservations is safe without the index: a transaction that landed has
        // its nullifiers in the list just applied. Resending needs the index to know it did not.
        Self::release_expired(&mut g, slot);
        if g.l1_caught_up {
            Self::resend_unconfirmed(&mut g, slot);
        }
        if let Some(e) = index_error {
            return Err(e);
        }
        if backing_off {
            return Err(format!(
                "waiting until slot {} before rebuilding the commitment tree from L1",
                g.l1_rebuild_not_before
            ));
        }
        Ok(L1SyncReport {
            slot,
            root_buffer_loaded,
            nullifiers_synced,
            transactions_indexed,
            caught_up,
        })
    }

    /// Free reservations of transactions that can no longer land.
    fn release_expired(g: &mut PrivacyInner, slot: u64) {
        let dead: Vec<[u8; 32]> = g
            .pending_txs
            .iter()
            .filter(|(_, t)| t.expiry_slot.saturating_add(PENDING_EXPIRY_MARGIN_SLOTS) < slot)
            .map(|(k, _)| *k)
            .collect();
        for key in dead {
            g.release_pending(&key);
        }
    }

    /// With the index caught up to `slot`: queue broadcasts that were never confirmed for another
    /// attempt.
    fn resend_unconfirmed(g: &mut PrivacyInner, slot: u64) {
        let mut resend = Vec::new();
        for tx in g.pending_txs.values_mut() {
            let stale = matches!(&tx.sent, Some((at, _)) if at + RESEND_AFTER_SLOTS < slot);
            if stale && tx.expiry_slot >= slot {
                resend.extend(tx.sent.take().map(|(_, env)| env));
            }
        }
        if !resend.is_empty() {
            g.batcher.requeue_front(0, resend);
        }
    }

    /// Ask `PIPE_PRIVACY_NOTE_PEERS` for ciphertexts of notes that were submitted through them.
    /// Peers only fill in ciphertexts: leaves and their order always come from L1.
    pub async fn fetch_missing_notes_from_peers(&self) -> usize {
        const BUCKETS_PER_ROUND: usize = 4;
        let mut filled = 0;
        if self.note_peers.is_empty() {
            return filled;
        }
        let buckets: std::collections::BTreeSet<u64> = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.missing_notes.retain(|_, n| *n < MAX_NOTE_PEER_ATTEMPTS);
            let mut set = std::collections::BTreeSet::new();
            for (leaf, attempts) in g.missing_notes.iter_mut() {
                let bucket = leaf / NOTE_SYNC_BUCKET_SIZE as u64;
                if set.len() == BUCKETS_PER_ROUND && !set.contains(&bucket) {
                    break;
                }
                set.insert(bucket);
                *attempts += 1;
            }
            set
        };
        for peer in self
            .note_peers
            .iter()
            .filter(|p| self.is_allowed_hop_url(p))
        {
            for bucket in &buckets {
                let url = format!("{peer}{PRIVACY_HTTP_PREFIX}notes?bucket={bucket}");
                let Ok(resp) = self.hop_http.get(&url).send().await else {
                    break; // peer is down
                };
                let Ok(body) = resp.json::<serde_json::Value>().await else {
                    continue;
                };
                let Ok(notes) =
                    serde_json::from_value::<Vec<StoredEncryptedNote>>(body["notes"].clone())
                else {
                    continue;
                };
                filled += self.fill_missing_notes(notes);
            }
        }
        filled
    }

    fn fill_missing_notes(&self, notes: Vec<StoredEncryptedNote>) -> usize {
        let mut accepted = Vec::new();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for n in notes {
                if n.is_unknown() || !g.missing_notes.contains_key(&n.leaf_index) {
                    continue;
                }
                let Some(slot) = g.notes.get_mut(n.leaf_index as usize) else {
                    continue;
                };
                if slot.commitment_hex != n.commitment_hex {
                    continue;
                }
                let leaf = n.leaf_index;
                let note = StagedEncryptedNote {
                    commitment_hex: n.commitment_hex,
                    note_version: n.note_version,
                    epk_hex: n.epk_hex,
                    mlkem768_ct_hex: n.mlkem768_ct_hex,
                    nonce_hex: n.nonce_hex,
                    ciphertext_hex: n.ciphertext_hex,
                };
                slot.fill_from(note.clone());
                g.missing_notes.remove(&leaf);
                accepted.push(note);
            }
        }
        if !accepted.is_empty() {
            if let Err(e) = self.journal_notes(&accepted) {
                eprintln!("pipe-edge: {e}");
            }
        }
        accepted.len()
    }

    /// Ingest live Yellowstone Geyser account updates directly from Pipe `StreamRouter` `SignedFrame`s.
    pub fn ingest_geyser_signed_frame(&self, frame: &SignedFrame) -> bool {
        let Some(update) = parse_geyser_privacy_update(frame, &self.ring_program_id) else {
            return false;
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match update {
            GeyserPrivacyUpdate::RootBuffer { slot, roots } => {
                g.current_slot = g.current_slot.max(slot);
                g.root_history = *roots;
                true
            }
            GeyserPrivacyUpdate::NullifierSpent {
                slot,
                nullifier_hash,
            } => {
                g.current_slot = g.current_slot.max(slot);
                record_spent_nullifier(&mut g, nullifier_hash);
                true
            }
            GeyserPrivacyUpdate::SlotOnly { slot } => {
                g.current_slot = g.current_slot.max(slot);
                false
            }
        }
    }

    /// Drain ready envelopes from the jitter batcher, sign compact `<= 1232`-byte Solana L1
    /// `Transact` transactions with the isolated exit-relayer key, and broadcast via JSON-RPC.
    ///
    /// - RPC trouble puts everything not yet sent back in the queue and returns `Err`.
    /// - A transaction the node refuses only affects itself: it is retried up to
    ///   `MAX_SUBMIT_ATTEMPTS` times, then dropped and its nullifiers freed.
    /// - Expired and unbuildable envelopes are dropped at once.
    ///
    /// Sending is not confirmation: nullifiers stay reserved until the transaction is indexed.
    pub async fn flush_exit_batch_to_l1(
        &self,
        client: &SolanaL1Client,
        relayer_key: &SigningKey,
        now_ms: u64,
    ) -> Result<Vec<String>, String> {
        let (ready, current_slot) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut rng = OsRng;
            (
                g.batcher.flush_ready(&mut rng, now_ms, false),
                g.current_slot,
            )
        };
        if ready.is_empty() {
            return Ok(Vec::new());
        }
        let blockhash = match client.get_latest_blockhash().await {
            Ok(bh) => bh,
            Err(e) => {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.batcher.requeue_front(now_ms, ready);
                return Err(e);
            }
        };
        let mut sigs = Vec::new();
        for (idx, env) in ready.iter().enumerate() {
            let Ok((ix, _notes)) = env.unpack() else {
                continue; // skip cover/malformed frames
            };
            let Ok((raw_recipient, raw_mint, raw_token_prog)) = env.validate_l1_meta_binding(&ix)
            else {
                continue; // skip malformed unshield/vault envelope without bound metadata
            };
            let recipient = if raw_recipient == [0u8; 32] {
                relayer_key.verifying_key().to_bytes()
            } else {
                raw_recipient
            };
            let pamt =
                pipe_privacy_ring::field::Fr::from_be_bytes_canonical(&ix.public_delta_amount)
                    .and_then(|f| f.to_u64_checked())
                    .unwrap_or(0);
            let fee = pipe_privacy_ring::field::Fr::from_be_bytes_canonical(&ix.relayer_fee)
                .and_then(|f| f.to_u64_checked())
                .unwrap_or(0);
            let key = ix.nullifiers[0];
            let expiry = Fr::from_be_bytes_canonical(&ix.expiry_slot)
                .and_then(|f| f.to_u64_checked())
                .unwrap_or(0);
            if current_slot > expiry {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.release_pending(&key);
                continue;
            }
            let is_shield = ix.is_shield[..31].iter().all(|&b| b == 0) && ix.is_shield[31] == 1;
            if is_shield && pamt > 0 && !self.allow_relayer_funded_shields.load(Ordering::Relaxed) {
                // On live L1, vault shield CPIs require the depositor's token-account owner
                // signature; exit relayers must never sign/fund user shields unless explicitly enabled.
                // The ciphertexts stay staged for the depositor's own L1 transaction.
                continue;
            }
            let tx_res = if (pamt > 0 || fee > 0) && raw_mint != [0u8; 32] {
                let token_prog = if raw_token_prog == [0u8; 32] {
                    SPL_TOKEN_PROGRAM_ID
                } else {
                    raw_token_prog
                };
                let relayer_pk = relayer_key.verifying_key().to_bytes();
                let res = (|| -> Result<TransactVaultAccounts, pipe_privacy_ring::solana_l1::SolanaTxError> {
                    let (v_pda, _) = vault_pda(&self.ring_program_id, &raw_mint)?;
                    let vault_ta =
                        associated_token_address_for_program(&v_pda, &raw_mint, &token_prog)?;
                    let relayer_ta =
                        associated_token_address_for_program(&relayer_pk, &raw_mint, &token_prog)?;
                    let (user_ta, relayer_token_account) = if pamt > 0 {
                        let uta = associated_token_address_for_program(
                            &recipient,
                            &raw_mint,
                            &token_prog,
                        )?;
                        (uta, if fee > 0 { Some(relayer_ta) } else { None })
                    } else {
                        (relayer_ta, None)
                    };
                    Ok(TransactVaultAccounts {
                        mint: raw_mint,
                        token_program: token_prog,
                        vault_token_account: vault_ta,
                        user_token_account: user_ta,
                        relayer_token_account,
                    })
                })();
                match res {
                    Ok(vault_accs) => build_transact_vault_solana_tx(
                        relayer_key,
                        blockhash,
                        self.ring_program_id,
                        &vault_accs,
                        self.l1_config.compute_unit_limit,
                        self.l1_config.compute_unit_price_micro_lamports,
                        &ix,
                    ),
                    Err(e) => Err(e),
                }
            } else {
                build_transact_solana_tx(
                    relayer_key,
                    blockhash,
                    self.ring_program_id,
                    recipient,
                    self.l1_config.compute_unit_limit,
                    self.l1_config.compute_unit_price_micro_lamports,
                    &ix,
                )
            };
            let tx_wire = match tx_res {
                Ok(w) => w,
                Err(e) => {
                    eprintln!(
                        "pipe-edge: dropped a shielded transaction that cannot be built: {e}"
                    );
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.release_pending(&key);
                    continue;
                }
            };
            match client.send_transaction(&tx_wire).await {
                Ok(sig) => sigs.push(sig),
                Err(e) => match e.send_failure() {
                    SendFailure::AlreadyProcessed => {}
                    SendFailure::Retry => {
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.l1_txs_submitted = g.l1_txs_submitted.saturating_add(sigs.len() as u64);
                        g.l1_tx_signatures.append(&mut sigs);
                        g.batcher.requeue_front(now_ms, ready[idx..].to_vec());
                        return Err(e.to_string());
                    }
                    SendFailure::Rejected => {
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        let attempts = g.pending_txs.get_mut(&key).map_or(u32::MAX, |t| {
                            t.attempts += 1;
                            t.attempts
                        });
                        if attempts < MAX_SUBMIT_ATTEMPTS {
                            let retry_at = now_ms.saturating_add(2_000 * u64::from(attempts));
                            g.batcher.requeue_front(retry_at, vec![env.clone()]);
                        } else {
                            eprintln!(
                                "pipe-edge: dropped a shielded transaction refused by L1: {e}"
                            );
                            g.release_pending(&key);
                        }
                        continue;
                    }
                },
            }
            let anchor_wire = {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let anchor = self.anchor_notes_on_l1.load(Ordering::Relaxed);
                let wire = match g.pending_txs.get(&key).map(|t| &t.anchor) {
                    Some(AnchorPayload::V2(digests)) if anchor => {
                        Some(build_note_digests_anchor_solana_tx(
                            relayer_key,
                            blockhash,
                            self.ring_program_id,
                            &ix.tx_binding_hash,
                            digests,
                        ))
                    }
                    Some(AnchorPayload::V1(notes)) if anchor => Some(build_notes_anchor_solana_tx(
                        relayer_key,
                        blockhash,
                        self.ring_program_id,
                        &ix.tx_binding_hash,
                        notes,
                    )),
                    _ => None,
                };
                if self.strict_l1_confirmed_tree.load(Ordering::Relaxed) {
                    if let Some(t) = g.pending_txs.get_mut(&key) {
                        t.sent = Some((current_slot, env.clone()));
                    }
                } else {
                    g.release_pending(&key);
                }
                wire
            };
            // Anchoring only improves availability; its failure must not affect other envelopes.
            if let Some(Ok(wire)) = anchor_wire {
                if let Ok(sig) = client.send_transaction(&wire).await {
                    sigs.push(sig);
                }
            }
        }
        if !sigs.is_empty() {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.l1_txs_submitted = g.l1_txs_submitted.saturating_add(sigs.len() as u64);
            g.l1_tx_signatures.extend(sigs.iter().cloned());
        }
        Ok(sigs)
    }

    /// Inject one indistinguishable `16,384`-byte cover-traffic onion packet into `hops`.
    pub async fn send_cover_packet(
        &self,
        hops: &[MixNodeDescriptor],
        policy: RouteDiversityPolicy,
    ) -> Result<(), String> {
        let pkt = {
            let mut rng = OsRng;
            build_cover_onion_packet(&mut rng, hops, policy).map_err(|e| e.to_string())?
        };
        let entry = hops[0].endpoint_url.trim_end_matches('/');
        if !self.is_allowed_hop_url(entry) {
            return Err("cover entry hop rejected by SSRF/TLS policy".to_string());
        }
        let target = format!("{entry}/_pipe/privacy/v1/onion");
        let resp = self
            .hop_http
            .post(&target)
            .header("content-type", "application/octet-stream")
            .body(pkt.as_bytes().to_vec())
            .send()
            .await
            .map_err(|e| format!("send cover packet failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("cover packet rejected ({})", resp.status()));
        }
        Ok(())
    }

    fn sign_roots_payload(
        &self,
        head_slot: u64,
        next_leaf: u64,
        roots: &[[u8; 32]],
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut msg = Vec::with_capacity(PRIVACY_ROOTS_DOMAIN.len() + 32 + 16 + roots.len() * 32);
        msg.extend_from_slice(PRIVACY_ROOTS_DOMAIN);
        msg.extend_from_slice(&self.ring_program_id);
        msg.extend_from_slice(&head_slot.to_be_bytes());
        msg.extend_from_slice(&next_leaf.to_be_bytes());
        for r in roots {
            msg.extend_from_slice(r);
        }
        let ed_pk = self.node_key.verifying_key().to_bytes().to_vec();
        let ed_sig = self.node_key.sign(&msg).to_bytes().to_vec();
        let pq_sig = sign_mldsa65_hex(&self.mldsa_seed, &msg)
            .ok()
            .and_then(|(_, sig_hex)| hex::decode(sig_hex).ok())
            .unwrap_or_default();
        (ed_pk, ed_sig, pq_sig)
    }

    fn build_roots_response(&self) -> MerkleRootsResponseProto {
        let (head_slot, next_leaf, roots) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                g.current_slot,
                g.tree.next_index(),
                g.root_history.recent_roots(),
            )
        };
        let (ed_pk, ed_sig, pq_sig) = self.sign_roots_payload(head_slot, next_leaf, &roots);
        MerkleRootsResponseProto {
            ring_program_id: self.ring_program_id.to_vec(),
            head_slot,
            next_leaf_index: next_leaf,
            root_history: roots.into_iter().map(|r| r.to_vec()).collect(),
            witness_ed25519_pubkey: ed_pk,
            witness_ed25519_sig: ed_sig,
            witness_mldsa65_sig: pq_sig,
        }
    }

    /// Fixed-size bucket response (always exactly 64 slots) with witness-signed SHA-256
    /// bucket digest so wallets reject corrupt rows uniformly (`000012` Ch. 9).
    fn build_note_bucket(&self, bucket_index: u64) -> BuiltNoteBucket {
        let (total, head_root, out) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let total = g.notes.len() as u64;
            let head_root = g.tree.root().to_be_bytes();
            let start = (bucket_index as usize).saturating_mul(NOTE_SYNC_BUCKET_SIZE);
            let mut out = Vec::with_capacity(NOTE_SYNC_BUCKET_SIZE);
            for offset in 0..NOTE_SYNC_BUCKET_SIZE {
                let idx = start + offset;
                if let Some(note) = g.notes.get(idx) {
                    out.push(note.clone());
                } else {
                    out.push(unknown_note(idx as u64, "00".repeat(32)));
                }
            }
            (total, head_root, out)
        };
        let entries: Vec<NoteBucketDigestEntry<'_>> = out
            .iter()
            .map(|n| NoteBucketDigestEntry {
                leaf_index: n.leaf_index,
                note_version: n.note_version,
                commitment_hex: &n.commitment_hex,
                epk_hex: &n.epk_hex,
                mlkem_ct_hex: &n.mlkem768_ct_hex,
                nonce_hex: &n.nonce_hex,
                ciphertext_hex: &n.ciphertext_hex,
            })
            .collect();
        let digest = compute_note_bucket_digest(
            &self.ring_program_id,
            bucket_index,
            total,
            &head_root,
            &entries,
        );
        let msg = note_bucket_sign_message(
            &self.ring_program_id,
            bucket_index,
            total,
            &head_root,
            &digest,
        );
        let ed_pk = self.node_key.verifying_key().to_bytes().to_vec();
        let ed_sig = self.node_key.sign(&msg).to_bytes().to_vec();
        let pq_sig = sign_mldsa65_hex(&self.mldsa_seed, &msg)
            .ok()
            .and_then(|(_, sig_hex)| hex::decode(sig_hex).ok())
            .unwrap_or_default();
        BuiltNoteBucket {
            total,
            head_root,
            digest,
            ed_pk,
            ed_sig,
            pq_sig,
            notes: out,
        }
    }

    /// Fixed-size spent-nullifier bucket (always 64 entries) with hybrid witness signatures.
    fn build_nullifier_bucket(&self, bucket_index: u64) -> BuiltNullifierBucket {
        let (total, head_root, out) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let total = g.spent_nullifiers_log.len() as u64;
            let head_root = g.tree.root().to_be_bytes();
            let start = (bucket_index as usize).saturating_mul(NOTE_SYNC_BUCKET_SIZE);
            let mut out = Vec::with_capacity(NOTE_SYNC_BUCKET_SIZE);
            let pad = "00".repeat(32);
            for offset in 0..NOTE_SYNC_BUCKET_SIZE {
                if let Some(nf) = g.spent_nullifiers_log.get(start + offset) {
                    out.push(hex::encode(nf));
                } else {
                    out.push(pad.clone());
                }
            }
            (total, head_root, out)
        };
        let refs: Vec<&str> = out.iter().map(String::as_str).collect();
        let digest = compute_nullifier_bucket_digest(
            &self.ring_program_id,
            bucket_index,
            total,
            &head_root,
            &refs,
        );
        let msg = nullifier_bucket_sign_message(
            &self.ring_program_id,
            bucket_index,
            total,
            &head_root,
            &digest,
        );
        let ed_pk = self.node_key.verifying_key().to_bytes().to_vec();
        let ed_sig = self.node_key.sign(&msg).to_bytes().to_vec();
        let pq_sig = sign_mldsa65_hex(&self.mldsa_seed, &msg)
            .ok()
            .and_then(|(_, sig_hex)| hex::decode(sig_hex).ok())
            .unwrap_or_default();
        BuiltNullifierBucket {
            total,
            head_root,
            digest,
            ed_pk,
            ed_sig,
            pq_sig,
            nullifiers: out,
        }
    }

    /// Verify and accept a shielded envelope.
    ///
    /// Anti-deanonymization policy:
    /// - When `from_mix_exit == false` (direct client POST to `/_pipe/privacy/v1/relay`),
    ///   ONLY public shields (`is_shield == 1`) are allowed; unmixed shielded transfers and
    ///   unshields (`is_shield == 0`) are rejected with `403` and must traverse 2-3 mix hops.
    /// - When `from_mix_exit == true` (after peeling >= 2 onion hops), all valid transitions
    ///   passing sBPF pre-verification are accepted.
    fn verify_and_accept_envelope(
        &self,
        raw_env: &[u8],
        from_mix_exit: bool,
    ) -> EnvelopeAcceptResult {
        // Decode once, into the version-independent parts.
        let v1 = PaddedProofEnvelope::from_bytes(raw_env)
            .and_then(|env| env.unpack().ok().map(|(ix, notes)| (env, ix, notes)));
        let v2 = PaddedProofEnvelopeV2::from_bytes(raw_env)
            .and_then(|env| env.unpack().ok().map(|(ix, notes)| (env, ix, notes)));
        let ix = match (&v1, &v2) {
            (Some((_, ix, _)), _) => Some(ix.clone()),
            (_, Some((_, ix, _))) => Some(ix.clone()),
            _ => None,
        };
        let is_shield = ix
            .as_ref()
            .map(|ix| ix.is_shield[..31].iter().all(|&b| b == 0) && ix.is_shield[31] == 1);
        if !from_mix_exit && is_shield == Some(false) {
            return Err((
                StatusCode::FORBIDDEN,
                403,
                "shielded transfers and unshields must be routed via 2-3 onion mix hops to /_pipe/privacy/v1/onion".to_string(),
            ));
        }
        let l1_final = self.strict_l1_confirmed_tree.load(Ordering::Relaxed);
        if is_shield == Some(false) && !self.can_settle_on_l1() {
            // Accepting would tell the sender "submitted" for something this PoP can never send.
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                503,
                "this PoP has no L1 relayer and cannot act as exit".to_string(),
            ));
        }
        let (root_history, used, current_slot) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let used: Vec<[u8; 32]> = ix
                .iter()
                .flat_map(|ix| ix.nullifiers)
                .filter(|nf| g.spent_nullifiers.contains(nf) || g.pending_nullifiers.contains(nf))
                .collect();
            (g.root_history, used, g.current_slot)
        };
        let is_spent = |nf: &[u8; 32]| used.contains(nf);
        let outcome = self
            .preverifier
            .preverify(&root_history, &is_spent, current_slot, raw_env)
            .map_err(|e| {
                let code = match &e {
                    PreVerifyError::Rejected(re) => re.sbpf_code(),
                    _ => 8,
                };
                (StatusCode::BAD_REQUEST, code, e.to_string())
            })?;
        let staged = |i: usize, cm: &[u8; 32]| -> Option<StagedEncryptedNote> {
            let commitment_hex = hex::encode(cm);
            if let Some((_, _, notes)) = &v1 {
                let n = &notes[i];
                return Some(StagedEncryptedNote {
                    commitment_hex,
                    note_version: 1,
                    epk_hex: hex::encode(n.epk),
                    mlkem768_ct_hex: String::new(),
                    nonce_hex: hex::encode(n.nonce),
                    ciphertext_hex: hex::encode(n.ciphertext),
                });
            }
            let n = &v2.as_ref()?.2[i];
            Some(StagedEncryptedNote {
                commitment_hex,
                note_version: 2,
                epk_hex: hex::encode(n.epk),
                mlkem768_ct_hex: hex::encode(n.mlkem_ct),
                nonce_hex: hex::encode(n.nonce),
                ciphertext_hex: hex::encode(n.ciphertext),
            })
        };
        let mut batch_window_ms = 0u64;
        if let Some(ix) = ix {
            let notes: Vec<StagedEncryptedNote> = ix
                .out_commitments
                .iter()
                .enumerate()
                .filter_map(|(i, cm)| staged(i, cm))
                .collect();
            let (l1_env, anchor) = match (v1, v2) {
                (Some((env, _, notes)), _) => {
                    let raw = core::array::from_fn(|i| notes[i].to_bytes());
                    (env, AnchorPayload::V1(Box::new(raw)))
                }
                (None, Some((env2, ix, notes))) => {
                    let dummy_notes = [EncryptedNotePayload {
                        epk: [0u8; 32],
                        nonce: [0u8; 12],
                        ciphertext: [0u8; pipe_privacy_ring::encryption::NOTE_CIPHERTEXT_LEN],
                    }; DEFAULT_N_OUT];
                    let l1_env = PaddedProofEnvelope::pack_with_l1_meta(
                        &ix,
                        &dummy_notes,
                        env2.unshield_recipient_pubkey(),
                        env2.public_delta_mint(),
                        env2.token_program(),
                    );
                    let digests = core::array::from_fn(|i| notes[i].digest());
                    (l1_env, AnchorPayload::V2(digests))
                }
                (None, None) => unreachable!("ix comes from v1 or v2"),
            };
            let expiry_slot = Fr::from_be_bytes_canonical(&ix.expiry_slot)
                .and_then(|f| f.to_u64_checked())
                .unwrap_or(0);
            if l1_final
                && current_slot > 0
                && expiry_slot > current_slot.saturating_add(MAX_ACCEPT_EXPIRY_HORIZON_SLOTS)
            {
                let re = RingError::InvalidInstructionData;
                return Err((
                    StatusCode::BAD_REQUEST,
                    re.sbpf_code(),
                    format!(
                        "expiry_slot is more than {MAX_ACCEPT_EXPIRY_HORIZON_SLOTS} slots ahead"
                    ),
                ));
            }
            // The relayer never submits a deposit it would have to fund, so such an envelope only
            // contributes ciphertexts; reserving anything for it would let free-to-make proofs
            // fill the pending table.
            let public_amount = Fr::from_be_bytes_canonical(&ix.public_delta_amount)
                .and_then(|f| f.to_u64_checked())
                .unwrap_or(0);
            let settles_here = is_shield != Some(true)
                || public_amount == 0
                || self.allow_relayer_funded_shields.load(Ordering::Relaxed);
            // Ciphertexts must be durable before the sender is told the envelope was accepted.
            // (Done before taking the lock: a duplicate journal line is harmless.)
            self.journal_notes(&notes)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, 500, e))?;

            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            // Re-check under the lock: a twin may have been accepted during proof verification.
            if ix
                .nullifiers
                .iter()
                .any(|nf| g.spent_nullifiers.contains(nf) || g.pending_nullifiers.contains(nf))
            {
                let re = RingError::NullifierAlreadySpent;
                return Err((StatusCode::BAD_REQUEST, re.sbpf_code(), re.to_string()));
            }
            if l1_final && settles_here && g.pending_txs.len() >= MAX_PENDING_TRANSACTIONS {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    503,
                    "too many transactions are waiting for L1 confirmation".to_string(),
                ));
            }
            for n in notes {
                g.stage_note(n);
            }
            if l1_final && settles_here {
                g.pending_nullifiers.extend(ix.nullifiers);
            }
            // In local mode the entry only carries the anchor payload to the next flush.
            if (l1_final && settles_here)
                || (!l1_final && g.pending_txs.len() < MAX_PENDING_TRANSACTIONS)
            {
                g.pending_txs.insert(
                    ix.nullifiers[0],
                    PendingTransaction {
                        nullifiers: ix.nullifiers,
                        expiry_slot,
                        anchor,
                        attempts: 0,
                        sent: None,
                    },
                );
            }
            if !l1_final {
                g.apply_final_transaction(&TransactEffects {
                    nullifiers: ix.nullifiers,
                    out_commitments: ix.out_commitments,
                });
            }
            let mut rng = OsRng;
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            batch_window_ms = g.batcher.enqueue(&mut rng, now_ms, l1_env);
            g.exit_envelopes_count = g.exit_envelopes_count.saturating_add(1);
        }
        Ok((
            outcome.tx_binding_hash,
            outcome.sbpf_cu_used,
            batch_window_ms,
        ))
    }

    /// Whether an exit envelope accepted here can reach L1. Always true in local development.
    fn can_settle_on_l1(&self) -> bool {
        self.allow_loopback_hops
            || (self.l1_client.is_some() && self.l1_config.relayer_keypair.is_some())
    }

    fn is_allowed_hop_url(&self, raw: &str) -> bool {
        let Ok(parsed) = url::Url::parse(raw) else {
            return false;
        };
        let host = parsed.host_str().unwrap_or("");
        let is_loopback =
            host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]";
        if is_loopback {
            return self.allow_loopback_hops && matches!(parsed.scheme(), "http" | "https");
        }
        parsed.scheme() == "https"
    }

    async fn handle_onion_packet(self: &Arc<Self>, raw_packet: &[u8]) -> Result<(), String> {
        let packet = OnionMixPacket::from_bytes(raw_packet).map_err(|e| e.to_string())?;
        let replay_tag = onion_replay_tag(&packet);
        // 1. Read-only replay check BEFORE peeling (never insert before authentication succeeds,
        //    so unauthenticated garbage cannot poison or evict legitimate replay tags!).
        {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.seen_onion_tags.contains(&replay_tag)
                || g.prev_seen_onion_tags.contains(&replay_tag)
            {
                return Err("replayed onion packet".to_string());
            }
        }
        // 2. Authenticate ephemeral Ed25519 + ML-DSA-65 signatures & AEAD tag.
        let prev_id = self
            .prev_mix_identity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let action = {
            let mut rng = OsRng;
            match peel_onion_layer(&mut rng, &self.mix_identity, &packet) {
                Ok(act) => act,
                Err(e) => {
                    if let Some(pid) = prev_id {
                        peel_onion_layer(&mut rng, &pid, &packet).map_err(|_| e.to_string())?
                    } else {
                        return Err(e.to_string());
                    }
                }
            }
        };
        // 3. Record replay tag ONLY AFTER cryptographic authentication succeeds.
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.seen_onion_tags.contains(&replay_tag)
                || g.prev_seen_onion_tags.contains(&replay_tag)
            {
                return Err("replayed onion packet".to_string());
            }
            if g.seen_onion_order.len() >= MAX_ONION_REPLAY_TAGS {
                if let Some(old) = g.seen_onion_order.pop_front() {
                    g.seen_onion_tags.remove(&old);
                }
            }
            g.seen_onion_tags.insert(replay_tag);
            g.seen_onion_order.push_back(replay_tag);
        }
        match action {
            OnionAction::Forward {
                next_hop_url,
                next_packet,
            } => {
                if !self.is_allowed_hop_url(&next_hop_url) {
                    return Err("next_hop_url rejected by mix SSRF/TLS policy".to_string());
                }
                let target = format!(
                    "{}/_pipe/privacy/v1/onion",
                    next_hop_url.trim_end_matches('/')
                );
                let (min_ms, max_ms) = *self
                    .hop_forward_jitter_ms
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let delay_ms = if max_ms > min_ms {
                    OsRng.gen_range(min_ms..=max_ms)
                } else {
                    min_ms
                };
                let state_bg = Arc::clone(self);
                let bytes = next_packet.as_bytes().to_vec();
                tokio::spawn(async move {
                    if delay_ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    }
                    if let Ok(resp) = state_bg
                        .hop_http
                        .post(&target)
                        .header("content-type", "application/octet-stream")
                        .body(bytes)
                        .send()
                        .await
                    {
                        if resp.status().is_success() {
                            let mut g = state_bg.inner.lock().unwrap_or_else(|e| e.into_inner());
                            g.forwarded_packets_count = g.forwarded_packets_count.saturating_add(1);
                        }
                    }
                });
                Ok(())
            }
            OnionAction::ExitSubmit {
                envelope,
                total_hops: _,
            } => {
                let _ = self
                    .verify_and_accept_envelope(envelope.as_bytes(), true)
                    .map_err(|(_, _, msg)| msg)?;
                Ok(())
            }
            OnionAction::ExitSubmitV2 {
                envelope,
                total_hops: _,
            } => {
                let _ = self
                    .verify_and_accept_envelope(envelope.as_bytes(), true)
                    .map_err(|(_, _, msg)| msg)?;
                Ok(())
            }
            OnionAction::DropCover { total_hops: _ } => {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.cover_packets_absorbed = g.cover_packets_absorbed.saturating_add(1);
                Ok(())
            }
        }
    }
}

pub fn is_privacy_route(path: &str) -> bool {
    path.starts_with(PRIVACY_HTTP_PREFIX) || path.starts_with(PRIVACY_SVC_PREFIX)
}

async fn read_bounded_body(incoming: Incoming, max: usize) -> Result<Bytes, StatusCode> {
    let mut out = Vec::new();
    let mut body = incoming;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > max {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(Bytes::from(out))
}

fn parse_query_u64(query: Option<&str>, key: &str) -> u64 {
    let Some(q) = query else { return 0 };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse::<u64>().unwrap_or(0);
            }
        }
    }
    0
}

/// Dispatch HTTP/1.1 & HTTP/2 (`h2c`) privacy ring requests.
/// Security invariant: NEVER logs client IP, query bucket index, or envelope payloads.
pub async fn handle_privacy_request(
    state: Arc<PrivacyEdgeState>,
    method: Method,
    path: &str,
    query: Option<&str>,
    is_grpc: bool,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    // 1. gRPC over HTTP/2 (`content-type: application/grpc*`)
    if path.starts_with(PRIVACY_SVC_PREFIX) {
        if method != Method::POST || !is_grpc {
            return grpc_err("12", "gRPC POST required");
        }
        let pass_hdr = req
            .headers()
            .get("x-pipe-privacy-pass")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let body = match read_bounded_body(req.into_body(), MAX_PRIVACY_BODY_BYTES).await {
            Ok(b) => b,
            Err(_) => return grpc_err("3", "invalid or oversized gRPC body"),
        };
        let payload = match decode_grpc_frame(&body) {
            Ok(p) => p,
            Err(_) => return grpc_err("3", "malformed gRPC frame"),
        };
        return match path {
            METHOD_GET_MERKLE_ROOTS => {
                let resp = state.build_roots_response();
                grpc_resp(&resp.encode())
            }
            METHOD_GET_MERKLE_WITNESS => {
                // Lightweight witness query returns current roots snapshot if leaf invalid.
                let resp = state.build_roots_response();
                grpc_resp(&resp.encode())
            }
            METHOD_SYNC_ENCRYPTED_NOTES => {
                let req_proto = match NoteSyncRequestProto::decode(payload) {
                    Ok(r) => r,
                    Err(_) => return grpc_err("3", "malformed NoteSyncRequest"),
                };
                let b = state.build_note_bucket(req_proto.bucket_index);
                let mut out = Vec::new();
                out.extend_from_slice(&b.total.to_le_bytes());
                grpc_resp(&out)
            }
            METHOD_RELAY_SHIELDED_ENVELOPE => {
                let req_proto = match RelayEnvelopeRequestProto::decode(payload) {
                    Ok(r) => r,
                    Err(_) => return grpc_err("3", "malformed RelayEnvelopeRequest"),
                };
                let raw = req_proto.envelope.map(|e| e.payload).unwrap_or_default();
                let resp = match state.verify_and_accept_envelope(&raw, false) {
                    Ok((binding, cu, _window)) => RelayEnvelopeResponseProto {
                        accepted: true,
                        error_code: 0,
                        message: "accepted".to_string(),
                        tx_binding_hash: binding.to_vec(),
                        preverify_cu_used: cu,
                    },
                    Err((_, code, msg)) => RelayEnvelopeResponseProto {
                        accepted: false,
                        error_code: code as u32,
                        message: msg,
                        tx_binding_hash: Vec::new(),
                        preverify_cu_used: 0,
                    },
                };
                grpc_resp(&resp.encode())
            }
            METHOD_FORWARD_ONION_HOP => {
                let pass_ctx = pass_context_from_packet_bytes(payload);
                if let Err(msg) = state.verify_optional_privacy_pass(pass_hdr.as_deref(), pass_ctx)
                {
                    return grpc_err("16", &msg);
                }
                let resp = match state.handle_onion_packet(payload).await {
                    Ok(()) => OnionForwardResponseProto {
                        accepted: true,
                        status: "accepted".to_string(),
                        batch_window_ms: 0,
                    },
                    Err(_) => OnionForwardResponseProto {
                        accepted: false,
                        status: "rejected".to_string(),
                        batch_window_ms: 0,
                    },
                };
                grpc_resp(&resp.encode())
            }
            _ => grpc_err("12", "unimplemented privacy RPC"),
        };
    }

    // 2. HTTP/JSON endpoints under `/_pipe/privacy/v1/`
    match (method, path) {
        (Method::GET, "/_pipe/privacy/v1/capability") => {
            let cap = state.capability();
            json_resp(
                StatusCode::OK,
                serde_json::to_value(cap).unwrap_or_default(),
            )
        }
        (Method::GET, "/_pipe/privacy/v1/roots") => {
            let resp = state.build_roots_response();
            json_resp(
                StatusCode::OK,
                json!({
                    "ring_program_id": hex::encode(&resp.ring_program_id),
                    "head_slot": resp.head_slot,
                    "next_leaf_index": resp.next_leaf_index,
                    "root_history": resp.root_history.iter().map(hex::encode).collect::<Vec<_>>(),
                    "witness_ed25519_pubkey": hex::encode(&resp.witness_ed25519_pubkey),
                    "witness_ed25519_sig": hex::encode(&resp.witness_ed25519_sig),
                    "witness_mldsa65_pubkey": state.mldsa_pubkey_hex,
                    "witness_mldsa65_sig": hex::encode(&resp.witness_mldsa65_sig),
                }),
            )
        }
        (Method::GET, "/_pipe/privacy/v1/witness") => {
            if !state.allow_legacy_witness {
                return json_resp(
                    StatusCode::GONE,
                    json!({
                        "error": "legacy_witness_endpoint_disabled",
                        "message": "compute Merkle paths locally from synced note buckets to prevent leaf-index correlation",
                    }),
                );
            }
            let leaf_idx = parse_query_u64(query, "leaf");
            let g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            match g.tree.proof(leaf_idx) {
                Some(proof) => json_resp(
                    StatusCode::OK,
                    json!({
                        "ring_program_id": hex::encode(state.ring_program_id),
                        "leaf_index": leaf_idx,
                        "root": hex::encode(g.tree.root().to_be_bytes()),
                        "siblings": proof.siblings.iter().map(|s| hex::encode(s.to_be_bytes())).collect::<Vec<_>>(),
                    }),
                ),
                None => json_resp(StatusCode::NOT_FOUND, json!({"error": "leaf_not_found"})),
            }
        }
        (Method::GET, "/_pipe/privacy/v1/notes") => {
            let bucket = parse_query_u64(query, "bucket");
            let b = state.build_note_bucket(bucket);
            json_resp(
                StatusCode::OK,
                json!({
                    "ring_program_id": hex::encode(state.ring_program_id),
                    "bucket_index": bucket,
                    "bucket_size": NOTE_SYNC_BUCKET_SIZE,
                    "total_leaves": b.total,
                    "head_root_hex": hex::encode(b.head_root),
                    "bucket_digest_hex": hex::encode(b.digest),
                    "witness_ed25519_pubkey": hex::encode(b.ed_pk),
                    "witness_ed25519_sig": hex::encode(b.ed_sig),
                    "witness_mldsa65_pubkey": state.mldsa_pubkey_hex,
                    "witness_mldsa65_sig": hex::encode(b.pq_sig),
                    "notes": b.notes,
                }),
            )
        }
        (Method::GET, "/_pipe/privacy/v1/nullifiers") => {
            let bucket = parse_query_u64(query, "bucket");
            let b = state.build_nullifier_bucket(bucket);
            json_resp(
                StatusCode::OK,
                json!({
                    "ring_program_id": hex::encode(state.ring_program_id),
                    "bucket_index": bucket,
                    "bucket_size": NOTE_SYNC_BUCKET_SIZE,
                    "total_nullifiers": b.total,
                    "head_root_hex": hex::encode(b.head_root),
                    "bucket_digest_hex": hex::encode(b.digest),
                    "witness_ed25519_pubkey": hex::encode(b.ed_pk),
                    "witness_ed25519_sig": hex::encode(b.ed_sig),
                    "witness_mldsa65_pubkey": state.mldsa_pubkey_hex,
                    "witness_mldsa65_sig": hex::encode(b.pq_sig),
                    "nullifiers": b.nullifiers,
                }),
            )
        }
        (Method::POST, "/_pipe/privacy/v1/relay") => {
            let body = match read_bounded_body(req.into_body(), MAX_PRIVACY_BODY_BYTES).await {
                Ok(b) => b,
                Err(code) => {
                    return json_resp(code, json!({"accepted": false, "error": "body_error"}))
                }
            };
            match state.verify_and_accept_envelope(&body, false) {
                Ok((binding, cu, _window)) => json_resp(
                    StatusCode::OK,
                    json!({
                        "accepted": true,
                        "tx_binding_hash": hex::encode(binding),
                        "preverify_cu_used": cu,
                    }),
                ),
                Err((status, code, msg)) => json_resp(
                    status,
                    json!({
                        "accepted": false,
                        "error_code": code,
                        "message": msg,
                    }),
                ),
            }
        }
        (Method::POST, "/_pipe/privacy/v1/onion") => {
            let pass_hdr = req
                .headers()
                .get("x-pipe-privacy-pass")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let body = match read_bounded_body(req.into_body(), MAX_PRIVACY_BODY_BYTES).await {
                Ok(b) => b,
                Err(code) => {
                    return json_resp(code, json!({"accepted": false, "error": "body_error"}))
                }
            };
            let pass_ctx = pass_context_from_packet_bytes(&body);
            if let Err(msg) = state.verify_optional_privacy_pass(pass_hdr.as_deref(), pass_ctx) {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    json!({
                        "accepted": false,
                        "error": msg,
                    }),
                );
            }
            match state.handle_onion_packet(&body).await {
                Ok(()) => json_resp(
                    StatusCode::OK,
                    json!({
                        "accepted": true,
                    }),
                ),
                Err(msg) => json_resp(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "accepted": false,
                        "error": msg,
                    }),
                ),
            }
        }
        _ => json_resp(
            StatusCode::NOT_FOUND,
            json!({"error": "privacy_route_not_found"}),
        ),
    }
}

#[cfg(test)]
mod settlement_tests {
    use super::*;

    fn fx(seed: u8) -> TransactEffects {
        TransactEffects {
            nullifiers: core::array::from_fn(|i| [seed.wrapping_mul(16).wrapping_add(i as u8); 32]),
            out_commitments: core::array::from_fn(|i| {
                Fr::from_u64(u64::from(seed) * 100 + i as u64).to_be_bytes()
            }),
        }
    }

    fn root_after(txs: &[TransactEffects]) -> [u8; 32] {
        let mut f = MerkleFrontier::empty();
        for t in txs {
            let leaves: Vec<Fr> = t
                .out_commitments
                .iter()
                .map(|c| Fr::from_be_bytes_canonical(c).unwrap())
                .collect();
            f.append(&leaves).unwrap();
        }
        f.root().to_be_bytes()
    }

    #[test]
    fn same_slot_transactions_follow_the_onchain_roots() {
        let (a, b, c) = (fx(1), fx(2), fx(3));
        // On chain: slot 5 ran b then a; slot 6 ran c. RPC lists slot 5 as a, b.
        let known: HashSet<[u8; 32]> = [
            root_after(&[b]),
            root_after(&[b, a]),
            root_after(&[b, a, c]),
        ]
        .into();
        let (ordered, end) = order_by_onchain_roots(
            MerkleFrontier::empty(),
            vec![(5, a), (5, b), (6, c)],
            &known,
        )
        .unwrap();
        assert_eq!(ordered, vec![b, a, c]);
        assert_eq!(end.root().to_be_bytes(), root_after(&[b, a, c]));
        // Without matching roots the RPC order is kept, and the caller sees the mismatch.
        let (ordered, end) = order_by_onchain_roots(
            MerkleFrontier::empty(),
            vec![(5, a), (5, b)],
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(ordered, vec![a, b]);
        assert!(!known.contains(&end.root().to_be_bytes()));
    }

    #[test]
    fn confirmed_leaves_without_ciphertext_keep_the_tree_aligned() {
        let st = PrivacyEdgeState::new(
            [0x50; 32],
            Arc::new(SigningKey::from_bytes(&[9; 32])),
            "http://127.0.0.1:1".to_string(),
            pipe_privacy_ring::ceremony::devnet_verifying_key().clone(),
            true,
        )
        .unwrap();
        let mut guard = st.inner.lock().unwrap();
        let inner = &mut *guard;
        let t = fx(7);
        inner.stage_note(StagedEncryptedNote {
            commitment_hex: hex::encode(t.out_commitments[1]),
            note_version: 1,
            epk_hex: "11".repeat(32),
            mlkem768_ct_hex: String::new(),
            nonce_hex: "22".repeat(12),
            ciphertext_hex: "33".repeat(8),
        });
        assert_eq!(inner.apply_final_transaction(&t), DEFAULT_N_OUT);
        assert_eq!(inner.notes.len(), DEFAULT_N_OUT);
        assert!(inner.notes[0].is_unknown() && !inner.notes[1].is_unknown());
        assert_eq!(
            inner.missing_notes.keys().copied().collect::<Vec<_>>(),
            vec![0, 2, 3]
        );
        assert!(inner.staged_notes.is_empty() && inner.staged_notes_order.is_empty());
        assert!(t
            .nullifiers
            .iter()
            .all(|n| inner.spent_nullifiers.contains(n)));
        assert_eq!(inner.tree.root().to_be_bytes(), root_after(&[t]));
        assert!(inner.root_history.contains_root(&root_after(&[t])));
        // A rebuild keeps the known ciphertext for the next pass over L1.
        inner.reset_tree();
        assert!(inner.notes.is_empty() && inner.missing_notes.is_empty());
        assert!(inner.known_notes.contains_key(&t.out_commitments[1]));
        // Rebuilt ciphertexts are not subject to the cap on unconfirmed submissions.
        assert!(inner.staged_notes.is_empty());
    }

    /// L1 JSON (`getTransaction`, encoding `json`) of a real `Transact` transaction with `fx`.
    fn ring_tx_json(fx: &TransactEffects, program: [u8; 32]) -> serde_json::Value {
        let ix = pipe_privacy_ring::state::ShieldedTransferInstruction {
            proof: pipe_privacy_ring::state::Groth16ProofBytes {
                a: [0; 64],
                b: [0; 128],
                c: [0; 64],
            },
            merkle_root: [1; 32],
            ring_program_id_fp: [0; 32],
            nullifiers: fx.nullifiers,
            out_commitments: fx.out_commitments,
            tx_binding_hash: [0; 32],
            relayer_pk_hash: [0; 32],
            relayer_fee: [0; 32],
            public_delta_amount: [0; 32],
            public_delta_asset: [0; 32],
            unshield_recipient_hash: [0; 32],
            expiry_slot: [0; 32],
            is_shield: [0; 32],
        };
        let payer = SigningKey::from_bytes(&[3; 32]);
        let wire = pipe_privacy_ring::solana_l1::build_transact_solana_tx(
            &payer, [2; 32], program, [0; 32], 1_400_000, 0, &ix,
        )
        .unwrap();
        let tx = pipe_privacy_ring::solana_l1::decode_legacy_solana_tx(&wire).unwrap();
        let b58 = |k: &[u8]| bs58::encode(k).into_string();
        serde_json::json!({
            "meta": { "err": null, "innerInstructions": [] },
            "transaction": { "message": {
                "accountKeys": tx.account_keys.iter().map(|k| b58(k)).collect::<Vec<_>>(),
                "instructions": tx.instructions.iter().map(|ix| serde_json::json!({
                    "programIdIndex": ix.program_id_index,
                    "accounts": ix.accounts,
                    "data": b58(&ix.data),
                })).collect::<Vec<_>>(),
            } }
        })
    }

    #[tokio::test]
    async fn l1_indexer_builds_the_tree_and_settles_pending_spends() {
        use wiremock::{matchers::method, Mock, MockServer, Request, ResponseTemplate};
        let program = [0x50u8; 32];
        let (a, b, c) = (fx(1), fx(2), fx(3));
        // Chain order: slot 7 ran b then a; slot 8 ran c. The node lists newest first and, within
        // slot 7, a before b.
        let mut root_account = vec![0u8; MerkleRootRingBuffer::SERIALIZED_LEN];
        MerkleRootRingBuffer::init_in_slice(
            &mut root_account,
            MerkleTree::new().root().to_be_bytes(),
        )
        .unwrap();
        for prefix in [&[b][..], &[b, a], &[b, a, c]] {
            MerkleRootRingBuffer::push_root_in_slice(&mut root_account, root_after(prefix))
                .unwrap();
        }
        let root_b64 = BASE64_STD.encode(&root_account);
        let txs: HashMap<String, serde_json::Value> = [("A", &a), ("B", &b), ("C", &c)]
            .into_iter()
            .map(|(s, f)| (s.to_string(), ring_tx_json(f, program)))
            .collect();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(move |req: &Request| {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let result = match v["method"].as_str().unwrap() {
                    "getSlot" => serde_json::json!(9),
                    "getSignaturesForAddress" if v["params"][1]["until"].is_null() => {
                        serde_json::json!([
                            {"signature": "C", "slot": 8, "err": null},
                            {"signature": "X", "slot": 8, "err": {"InstructionError": [0, "Custom"]}},
                            {"signature": "A", "slot": 7, "err": null},
                            {"signature": "B", "slot": 7, "err": null},
                        ])
                    }
                    "getSignaturesForAddress" => serde_json::json!([]),
                    "getTransaction" => txs[v["params"][0].as_str().unwrap()].clone(),
                    "getAccountInfo" => serde_json::json!({"value": {"data": [root_b64, "base64"]}}),
                    "getProgramAccounts" => serde_json::json!([]),
                    m => panic!("unexpected {m}"),
                };
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result}))
            })
            .mount(&server)
            .await;

        let st = PrivacyEdgeState::new(
            program,
            Arc::new(SigningKey::from_bytes(&[9; 32])),
            "http://127.0.0.1:1".to_string(),
            pipe_privacy_ring::ceremony::devnet_verifying_key().clone(),
            true,
        )
        .unwrap();
        st.set_l1_confirmed_only_mode(true);
        // `a` was accepted here earlier and still waits for confirmation.
        {
            let mut g = st.inner.lock().unwrap();
            g.pending_nullifiers.extend(a.nullifiers);
            g.pending_txs.insert(
                a.nullifiers[0],
                PendingTransaction {
                    nullifiers: a.nullifiers,
                    expiry_slot: 100,
                    anchor: AnchorPayload::V2([[0; 32]; DEFAULT_N_OUT]),
                    attempts: 0,
                    sent: None,
                },
            );
        }
        assert!(
            st.is_nullifier_pending(&a.nullifiers[0]) && !st.is_nullifier_spent(&a.nullifiers[0])
        );

        let client = crate::privacy_l1::SolanaL1Client::new(server.uri()).unwrap();
        let report = st.sync_from_l1_once(&client).await.unwrap();
        assert_eq!(report.transactions_indexed, 3);
        assert!(report.caught_up);
        {
            let g = st.inner.lock().unwrap();
            assert_eq!(g.tree.root().to_be_bytes(), root_after(&[b, a, c]));
            assert_eq!(g.notes.len(), 3 * DEFAULT_N_OUT);
            assert_eq!(g.l1_cursor.as_deref(), Some("C"));
            assert!(g.pending_txs.is_empty() && g.pending_nullifiers.is_empty());
        }
        assert!(st.is_nullifier_spent(&a.nullifiers[0]) && st.is_nullifier_spent(&c.nullifiers[3]));
        // Nothing new: the tree is unchanged.
        let again = st.sync_from_l1_once(&client).await.unwrap();
        assert_eq!(again.transactions_indexed, 0);
        assert_eq!(st.inner.lock().unwrap().notes.len(), 3 * DEFAULT_N_OUT);
    }

    #[tokio::test]
    async fn l1_catch_up_lists_once_and_never_splits_a_slot() {
        use std::sync::atomic::AtomicUsize;
        use wiremock::{matchers::method, Mock, MockServer, Request, ResponseTemplate};
        let program = [0x50u8; 32];
        let n = MAX_L1_TXS_PER_SYNC + 44;
        let effects: Vec<TransactEffects> = (0..n)
            .map(|i| TransactEffects {
                nullifiers: core::array::from_fn(|k| {
                    let mut b = [0u8; 32];
                    b[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    b[8] = k as u8;
                    b
                }),
                out_commitments: core::array::from_fn(|k| {
                    Fr::from_u64(1_000 + (i * DEFAULT_N_OUT + k) as u64).to_be_bytes()
                }),
            })
            .collect();
        // Transactions 255 and 256 share a slot, across the per-round limit.
        let slot = |i: usize| 10 + i as u64 - u64::from(i >= MAX_L1_TXS_PER_SYNC);
        let mut root_account = vec![0u8; MerkleRootRingBuffer::SERIALIZED_LEN];
        MerkleRootRingBuffer::init_in_slice(
            &mut root_account,
            MerkleTree::new().root().to_be_bytes(),
        )
        .unwrap();
        MerkleRootRingBuffer::push_root_in_slice(&mut root_account, root_after(&effects)).unwrap();
        let root_b64 = BASE64_STD.encode(&root_account);
        let listing: Vec<serde_json::Value> = (0..n)
            .rev()
            .map(
                |i| serde_json::json!({"signature": format!("S{i}"), "slot": slot(i), "err": null}),
            )
            .collect();
        let txs: HashMap<String, serde_json::Value> = effects
            .iter()
            .enumerate()
            .map(|(i, f)| (format!("S{i}"), ring_tx_json(f, program)))
            .collect();
        let full_listings = Arc::new(AtomicUsize::new(0));
        let counter = full_listings.clone();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(move |req: &Request| {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let result = match v["method"].as_str().unwrap() {
                    "getSlot" => serde_json::json!(10_000),
                    "getSignaturesForAddress" if v["params"][1]["until"].is_null() => {
                        counter.fetch_add(1, Ordering::SeqCst);
                        serde_json::json!(listing)
                    }
                    "getSignaturesForAddress" => serde_json::json!([]),
                    "getTransaction" => txs[v["params"][0].as_str().unwrap()].clone(),
                    "getAccountInfo" => {
                        serde_json::json!({"value": {"data": [root_b64, "base64"]}})
                    }
                    "getProgramAccounts" => serde_json::json!([]),
                    m => panic!("unexpected {m}"),
                };
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result}))
            })
            .mount(&server)
            .await;
        let st = PrivacyEdgeState::new(
            program,
            Arc::new(SigningKey::from_bytes(&[9; 32])),
            "http://127.0.0.1:1".to_string(),
            pipe_privacy_ring::ceremony::devnet_verifying_key().clone(),
            true,
        )
        .unwrap();
        st.set_l1_confirmed_only_mode(true);
        let client = crate::privacy_l1::SolanaL1Client::new(server.uri()).unwrap();
        let first = st.sync_from_l1_once(&client).await.unwrap();
        assert_eq!(first.transactions_indexed, MAX_L1_TXS_PER_SYNC + 1);
        assert!(!first.caught_up);
        let second = st.sync_from_l1_once(&client).await.unwrap();
        assert_eq!(second.transactions_indexed, n - MAX_L1_TXS_PER_SYNC - 1);
        assert!(second.caught_up);
        assert_eq!(full_listings.load(Ordering::SeqCst), 1);
        let g = st.inner.lock().unwrap();
        assert_eq!(g.tree.root().to_be_bytes(), root_after(&effects));
        assert_eq!(g.notes.len(), n * DEFAULT_N_OUT);
    }

    #[tokio::test]
    async fn root_mismatch_backs_off_before_rebuilding() {
        use std::sync::atomic::AtomicUsize;
        use wiremock::{matchers::method, Mock, MockServer, Request, ResponseTemplate};
        let program = [0x50u8; 32];
        let a = fx(4);
        // The chain's root history does not contain the root these transactions produce
        // (e.g. the RPC node is missing history).
        let mut root_account = vec![0u8; MerkleRootRingBuffer::SERIALIZED_LEN];
        MerkleRootRingBuffer::init_in_slice(&mut root_account, [9; 32]).unwrap();
        let root_b64 = BASE64_STD.encode(&root_account);
        let tx = ring_tx_json(&a, program);
        let listings = Arc::new(AtomicUsize::new(0));
        let counter = listings.clone();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(move |req: &Request| {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let result = match v["method"].as_str().unwrap() {
                    "getSlot" => serde_json::json!(500),
                    "getSignaturesForAddress" => {
                        counter.fetch_add(1, Ordering::SeqCst);
                        serde_json::json!([{"signature": "A", "slot": 7, "err": null}])
                    }
                    "getTransaction" => tx.clone(),
                    "getAccountInfo" => {
                        serde_json::json!({"value": {"data": [root_b64, "base64"]}})
                    }
                    "getProgramAccounts" => serde_json::json!([]),
                    m => panic!("unexpected {m}"),
                };
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result}))
            })
            .mount(&server)
            .await;
        let st = PrivacyEdgeState::new(
            program,
            Arc::new(SigningKey::from_bytes(&[9; 32])),
            "http://127.0.0.1:1".to_string(),
            pipe_privacy_ring::ceremony::devnet_verifying_key().clone(),
            true,
        )
        .unwrap();
        st.set_l1_confirmed_only_mode(true);
        // A reservation that expired long ago (slot 100 + margin < 500).
        let old = fx(5);
        {
            let mut g = st.inner.lock().unwrap();
            g.pending_nullifiers.extend(old.nullifiers);
            g.pending_txs.insert(
                old.nullifiers[0],
                PendingTransaction {
                    nullifiers: old.nullifiers,
                    expiry_slot: 100,
                    anchor: AnchorPayload::V2([[0; 32]; DEFAULT_N_OUT]),
                    attempts: 0,
                    sent: None,
                },
            );
        }
        let client = crate::privacy_l1::SolanaL1Client::new(server.uri()).unwrap();
        let err = st.sync_from_l1_once(&client).await.unwrap_err();
        assert!(err.contains("do not match"), "{err}");
        assert!(
            !st.is_nullifier_pending(&old.nullifiers[0]),
            "expired reservation is freed"
        );
        assert_eq!(
            st.inner.lock().unwrap().notes.len(),
            0,
            "a mismatching tree is not served"
        );
        let err = st.sync_from_l1_once(&client).await.unwrap_err();
        assert!(err.contains("waiting"), "{err}");
        // Backing off means not listing the whole chain again.
        assert_eq!(listings.load(Ordering::SeqCst), 1);
        let g = st.inner.lock().unwrap();
        assert_eq!(g.l1_rebuild_not_before, 500 + REBUILD_BACKOFF_SLOTS);
        // Slot and root history are still kept current while indexing is failing.
        assert_eq!(g.current_slot, 500);
        assert!(g.root_history.contains_root(&[9; 32]));
    }
}
