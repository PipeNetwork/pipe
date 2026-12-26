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
    order_by_onchain_roots, parse_geyser_privacy_update, GeyserPrivacyUpdate, L1SyncReport,
    PrivacyL1Config, SendFailure, SettledTransact, SolanaL1Client,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::StreamExt as _;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_hex, sign_mldsa65_hex};
use pipe_privacy_ring::{
    encryption::{
        compute_note_bucket_digest, compute_nullifier_bucket_digest, note_bucket_sign_message,
        nullifier_bucket_sign_message, EncryptedNotePayload, HybridEncryptedNotePayload,
        NoteBucketDigestEntry, ENCRYPTED_NOTE_WIRE_LEN, HYBRID_NOTE_WIRE_LEN,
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
    prover::{mint_to_asset_fr, PaddedProofEnvelope, PaddedProofEnvelopeV2, PADDED_ENVELOPE_BYTES},
    sbpf_preverify::{EdgeSbpfPreVerifier, PreVerifyError},
    solana_l1::{
        associated_token_address_for_program, build_publish_notes_solana_txs,
        build_transact_solana_tx, build_transact_vault_solana_tx, decode_ring_state_account,
        decode_root_buffer_account, note_board_address, ring_state_pda, root_buffer_pda, vault_pda,
        NoteBundle, NoteBundleAssembler, TransactEffects, TransactVaultAccounts,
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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const PRIVACY_HTTP_PREFIX: &str = "/_pipe/privacy/v1/";
pub const PRIVACY_ROOTS_DOMAIN: &[u8] = b"pipe-privacy-roots-v1\n";
pub const PRIVACY_WITNESS_MLDSA_DOMAIN: &str = "pipe-privacy-witness-mldsa65-v1\n";
pub const MAX_PRIVACY_BODY_BYTES: usize = 64 * 1024;
pub const MAX_ONION_REPLAY_TAGS: usize = 131_072;
/// Accepted transactions waiting for L1 confirmation; further envelopes get `503` beyond this.
pub const MAX_PENDING_TRANSACTIONS: usize = 4_096;
/// Note ciphertexts held for commitments that are not in the tree yet.
pub const MAX_STAGED_NOTES: usize = 65_536;
/// Ring transactions fetched from L1 per sync round (bounds one round during a cold start).
pub const MAX_L1_TXS_PER_SYNC: usize = 256;
/// Fetches that may fail before a sync round gives up. Some, because a node that limits requests
/// answers others that were sent at the same time.
const MAX_FETCH_FAILURES: usize = 16;
/// Refusals by the RPC node before an envelope is dropped. More than one, because a lagging node
/// can refuse a valid transaction (e.g. it has not seen a recent Merkle root yet).
pub const MAX_SUBMIT_ATTEMPTS: u32 = 3;
/// Re-sign and resend a broadcast transaction that has not been finalized after this many slots
/// (about 17 s; finality itself takes about a second with Alpenglow).
pub const RESEND_AFTER_SLOTS: u64 = 80;
/// A broadcast transaction this old that is still not settled counts as stuck.
const RELAY_STUCK_SLOTS: u64 = 2 * RESEND_AFTER_SLOTS;
/// Furthest `expiry_slot` (relative to the current slot) accepted for L1 settlement. Bounds how
/// long an envelope can hold a pending reservation. Wallets default to 600 slots.
pub const MAX_ACCEPT_EXPIRY_HORIZON_SLOTS: u64 = 9_000;
/// After an index/root mismatch, wait this many slots (doubling up to 64x) before rebuilding.
const REBUILD_BACKOFF_SLOTS: u64 = 150;
/// This long without a newly finalized slot, and the RPC node (or Solana) counts as stopped. A sync
/// round may take several seconds when the node is slow or there is much to read.
const L1_STALLED_AFTER: Duration = Duration::from_secs(30);
/// Keep nullifiers reserved this long past `expiry_slot`, so confirmation lag cannot free them.
pub const PENDING_EXPIRY_MARGIN_SLOTS: u64 = 64;
/// Rounds of asking peers for the ciphertext of a leaf before giving up (direct L1 deposits may
/// never publish one).
const MAX_NOTE_PEER_ATTEMPTS: u32 = 30;
/// Longest wait between two of them.
const MAX_NOTE_PEER_WAIT_SLOTS: u64 = 150;
/// Different ciphertexts from strangers kept for one leaf besides the one served first.
const MAX_ALTERNATE_CIPHERTEXTS: usize = 3;
/// Places beyond those, for the fee payer's and for one that a peer vouches for.
const RESERVED_ALTERNATES: usize = 2;
/// Wallets are asked to read the notes of a new transfer again for this long (about ten minutes),
/// because the genuine ones may be published after garbage.
const RECENT_TRANSFER_SLOTS: u64 = 3_000;
/// Publish again if the notes are still not on chain after this many slots.
const PUBLISH_NOTES_RETRY_SLOTS: u64 = 150;
/// Transfers whose notes are published per round.
const MAX_PUBLISH_PER_ROUND: usize = 4;
/// The note journal is compacted once this many lines beyond the live ones have accumulated.
const JOURNAL_SLACK_LINES: usize = 4_096;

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
pub fn build_strict_pq_privacy_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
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

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn default_note_version() -> u8 {
    1
}

/// One version of a note's ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteCiphertext {
    #[serde(default = "default_note_version")]
    pub note_version: u8,
    pub epk_hex: String,
    #[serde(default)]
    pub mlkem768_ct_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

/// A leaf of the tree and its encrypted note.
///
/// The proof does not cover ciphertexts and only the recipient can tell whether one is genuine, so
/// anybody can offer garbage. Whatever is offered is kept (up to a limit) and wallets try it all.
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
    /// Neither submitted by this PoP nor published by the transfer's fee payer, or very recent: it
    /// may be garbage, and the genuine one may still come. Wallets should look again later.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub provisional: bool,
    /// Other ciphertexts offered for this leaf.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternates: Vec<NoteCiphertext>,
    /// More were offered than are kept here, so the genuine one may be missing: the last slot at
    /// which one was dropped, or 0. L1 has them all.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub crowded_slot: u64,
    /// The transfer was submitted through this PoP, so the first ciphertext is the genuine one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub submitted_here: bool,
    #[serde(skip)]
    settled_slot: Option<u64>,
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
    /// The tree served here is complete up to the finalized slot in `/roots`.
    #[serde(default)]
    pub l1_index_current: bool,
    /// A broadcast transaction has not settled for much longer than it should. (Deliberately no
    /// queue length or timing: those would help link senders to transactions.)
    #[serde(default)]
    pub l1_relay_stuck: bool,
    /// Nothing new has been finalized for a while, as far as the RPC node used here can tell. What
    /// is sent through this exit now would probably expire, with the sender's notes reserved until
    /// then, so wallets choose another one. (Refusing here would not help: the hop before has
    /// already told the sender that all is well.)
    #[serde(default)]
    pub l1_stalled: bool,
    /// What a transfer has to pay to be settled here.
    #[serde(default)]
    pub min_relayer_fees: Vec<MinRelayerFee>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinRelayerFee {
    pub mint: String,
    pub atoms: u64,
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
    /// The transfer cannot land after this slot.
    #[serde(default = "no_expiry")]
    expiry_slot: u64,
    /// It came with the envelope of the transfer, not from a peer or from the chain.
    #[serde(default)]
    submitted: bool,
    /// Other versions, while the tree is being rebuilt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    alternates: Vec<NoteCiphertext>,
}

/// Expiry of journal lines that do not say: never.
fn no_expiry() -> u64 {
    u64::MAX
}

/// What peers said about one leaf in a round of asking.
#[derive(Default)]
struct PeerAnswers {
    /// How many of them have the leaf.
    peers: usize,
    /// One has notes that it does not doubt.
    vouched: bool,
}

/// Where the encrypted notes of a settled transfer stand.
struct TransferNotes {
    first_leaf: u64,
    fee_payer: [u8; 32],
    /// This PoP broadcast the transfer before it landed, or paid for it, and has the notes that
    /// came with it. They are genuine even if somebody copied the transaction and got it in first.
    ours: bool,
    /// Broadcast since the last restart, so the notes cannot be on chain without this PoP knowing.
    just_sent: bool,
    /// The notes served here, or the fee payer's, are on chain.
    published: bool,
    publish_sent: Option<u64>,
}

struct NoteJournal {
    path: std::path::PathBuf,
    lines: usize,
    /// Lines left by the last compaction.
    live: usize,
}

/// Journal line: this PoP broadcast the transfer.
#[derive(Serialize, Deserialize)]
struct BroadcastRecord {
    broadcast_first_nullifier_hex: String,
    expiry_slot: u64,
}

/// An envelope this PoP accepted but has not seen on L1. Its nullifiers are only *reserved*: they
/// block a second submission here, and are never published as spent.
struct PendingTransaction {
    nullifiers: [[u8; 32]; DEFAULT_N_IN],
    expiry_slot: u64,
    attempts: u32,
    /// Slot and envelope of the last broadcast, kept so it can be resent.
    sent: Option<(u64, PaddedProofEnvelope)>,
    /// Slot of the first broadcast.
    first_sent: Option<u64>,
}

/// A listed transaction that mentions the ring, and the transfers in it once it was fetched.
struct ListedTransaction {
    info: crate::privacy_l1::L1SignatureInfo,
    transfers: Option<Vec<SettledTransact>>,
}

/// The ring had this many leaves at that slot.
struct Checkpoint {
    slot: u64,
    leaves: u64,
    /// The first slot at which this many leaves were expected, and nothing explained their absence.
    since: u64,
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
    /// Ciphertexts of transfers this PoP settles, from its journal, or from a tree being rebuilt.
    /// Not subject to the `MAX_STAGED_NOTES` cap that bounds what anybody can send for free.
    known_notes: HashMap<[u8; 32], StagedEncryptedNote>,
    /// Leaves whose ciphertext this PoP does not have, with the number of peer lookups so far and
    /// the slot from which the next one is due.
    missing_notes: BTreeMap<u64, (u32, u64)>,
    /// By first nullifier.
    transfers: HashMap<[u8; 32], TransferNotes>,
    /// Transfers this PoP broadcast, by first nullifier, with their `expiry_slot`. Unlike
    /// `pending_txs`, this survives a restart and a rebuild of the tree.
    broadcast: HashMap<[u8; 32], u64>,
    /// Public key this PoP pays for transactions with.
    relayer: Option<[u8; 32]>,
    /// Progress through the `PublishNotes` transactions, like `l1_*` below for transfers.
    board_backlog: VecDeque<crate::privacy_l1::L1SignatureInfo>,
    board_listed_until: Option<String>,
    board_caught_up: bool,
    board_bundles: NoteBundleAssembler,
    /// `tree` is being built from L1, as opposed to left over from before a rebuild.
    l1_started: bool,
    /// Listed on L1 but not applied yet, oldest first, and the newest signature ever listed.
    /// Listing is paged from the newest end, so it is done once, not once per round.
    l1_backlog: VecDeque<ListedTransaction>,
    l1_listed_until: Option<String>,
    l1_caught_up: bool,
    /// The newest slot the RPC node has answered for, and the leaves the ring had then.
    l1_seen: (u64, u64),
    /// The newest finalized slot the RPC node has named, and when it was first named.
    l1_finalized: (u64, Instant),
    /// Consecutive index/root mismatches, and the slot before which no rebuild starts.
    l1_mismatches: u32,
    l1_rebuild_not_before: u64,
    /// Leaf counts that the tree has not reached yet, oldest first.
    l1_checkpoints: VecDeque<Checkpoint>,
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
    /// Leaves indexed from L1 so far.
    fn indexed_leaves(&self) -> u64 {
        if self.l1_started {
            self.tree.next_index()
        } else {
            0
        }
    }

    fn add_checkpoint(&mut self, slot: u64, leaves: u64) {
        match self.l1_checkpoints.back_mut() {
            // Still the same: then nothing happened in between.
            Some(last) if last.leaves == leaves => last.slot = last.slot.max(slot),
            _ => self.l1_checkpoints.push_back(Checkpoint {
                slot,
                leaves,
                since: slot,
            }),
        }
    }

    /// Anybody can mention the ring's accounts in a transaction. Once every leaf that the ring had
    /// at some slot has been found, whatever else was listed up to there is no transfer and need
    /// not be fetched. So spam only costs anything between two checkpoints with a transfer.
    fn drop_listed_spam(&mut self) {
        self.l1_backlog
            .retain(|s| s.transfers.as_ref().is_none_or(|t| !t.is_empty()));
        let mut leaves = self.indexed_leaves();
        let mut backlog = self.l1_backlog.iter().peekable();
        let mut clear_to = None;
        for c in &self.l1_checkpoints {
            while let Some(s) = backlog.next_if(|s| s.info.slot <= c.slot) {
                leaves += (s.transfers.as_ref().map_or(0, Vec::len) * DEFAULT_N_OUT) as u64;
            }
            if leaves == c.leaves {
                clear_to = Some(c.slot);
            }
        }
        if let Some(slot) = clear_to {
            self.l1_backlog
                .retain(|s| s.info.slot > slot || s.transfers.is_some());
        }
    }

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
                Some(mut n) => {
                    stored.submitted_here = n.submitted;
                    stored.alternates = std::mem::take(&mut n.alternates);
                    stored.set_ciphertext(n.into_ciphertext());
                }
                None => {
                    self.missing_notes.insert(idx, (0, 0));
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
            let known = self.known_notes.get(&cm);
            if known.is_none_or(|known| note.submitted && !known.submitted) {
                self.known_notes.insert(cm, note);
            }
        }
    }

    /// Forget a transaction this PoP accepted, if it did.
    fn release_pending(&mut self, key: &[u8; 32]) -> Option<PendingTransaction> {
        let tx = self.pending_txs.remove(key)?;
        for nf in &tx.nullifiers {
            self.pending_nullifiers.remove(nf);
        }
        Some(tx)
    }

    fn apply_settled(&mut self, t: &SettledTransact) {
        let key = t.effects.nullifiers[0];
        // Not merely "accepted here": a landed transaction can be copied from the chain and sent
        // to any PoP with garbage notes, but it cannot be broadcast again.
        let just_sent = self
            .release_pending(&key)
            .is_some_and(|tx| tx.first_sent.is_some());
        let sent_here = just_sent || self.broadcast.contains_key(&key);
        let first_leaf = self.notes.len();
        self.apply_final_transaction(&t.effects);
        let paid_here = self.relayer == Some(t.fee_payer);
        let ours =
            (sent_here || paid_here) && self.notes[first_leaf..].iter().all(|n| n.submitted_here);
        for n in &mut self.notes[first_leaf..] {
            n.provisional = !(ours && paid_here) && !n.is_unknown();
            n.submitted_here = ours;
            n.settled_slot = Some(t.slot);
            // Whatever is known about it may be garbage, so ask the peers all the same.
            if !ours {
                self.missing_notes.insert(n.leaf_index, (0, 0));
            }
        }
        self.transfers.insert(
            key,
            TransferNotes {
                first_leaf: first_leaf as u64,
                fee_payer: t.fee_payer,
                ours,
                just_sent,
                published: false,
                publish_sent: None,
            },
        );
    }

    /// The notes this PoP serves for a transfer, as they would look on chain. `None` if any is
    /// missing.
    fn bundle_of(&self, first_nullifier: &[u8; 32], first_leaf: u64) -> Option<NoteBundle> {
        let first = first_leaf as usize;
        let notes = self.notes.get(first..first + DEFAULT_N_OUT)?;
        let note_version = notes[0].note_version;
        let mut bytes = Vec::new();
        for n in notes {
            if n.is_unknown() || n.note_version != note_version {
                return None;
            }
            for part in [
                &n.epk_hex,
                &n.mlkem768_ct_hex,
                &n.nonce_hex,
                &n.ciphertext_hex,
            ] {
                bytes.extend(hex::decode(part).ok()?);
            }
        }
        Some(NoteBundle {
            first_nullifier: *first_nullifier,
            note_version,
            bytes,
        })
    }

    /// Use a bundle found on chain. Notes this PoP submitted itself come first, then the fee
    /// payer's, then anybody's.
    fn apply_bundle(&mut self, at: u64, publisher: &[u8; 32], bundle: &NoteBundle) {
        let key = bundle.first_nullifier;
        let Some(tx) = self.transfers.get(&key) else {
            return;
        };
        let first_leaf = tx.first_leaf;
        let by_fee_payer = tx.fee_payer == *publisher;
        let ours = tx.ours;
        for i in 0..DEFAULT_N_OUT {
            let leaf = first_leaf + i as u64;
            let (Some(slot), Some(note)) =
                (self.notes.get_mut(leaf as usize), split_note(bundle, i))
            else {
                return;
            };
            if slot.is_unknown() {
                slot.provisional = true;
            }
            let from = match (by_fee_payer, ours) {
                (true, false) => Source::Preferred,
                (true, true) => Source::Vouched,
                _ => Source::Anybody,
            };
            slot.offer(note, from, at);
            if by_fee_payer {
                slot.provisional = false;
                self.missing_notes.remove(&leaf);
            }
        }
        if (by_fee_payer && !ours) || self.bundle_of(&key, first_leaf).as_ref() == Some(bundle) {
            if let Some(tx) = self.transfers.get_mut(&key) {
                tx.published = true;
            }
        }
    }

    /// Forget the tree so it can be rebuilt from L1, keeping the ciphertexts already collected.
    fn reset_tree(&mut self) {
        self.tree = MerkleTree::new();
        self.missing_notes.clear();
        self.transfers.clear();
        self.board_backlog.clear();
        self.board_listed_until = None;
        self.board_caught_up = false;
        self.board_bundles = NoteBundleAssembler::default();
        for n in std::mem::take(&mut self.notes) {
            if !n.is_unknown() {
                let ciphertext = n.ciphertext();
                let mut note = StagedEncryptedNote::new(n.commitment_hex, ciphertext, no_expiry());
                note.submitted = n.submitted_here;
                note.alternates = n.alternates;
                self.remember_note(note);
            }
        }
    }
}

/// Ciphertext of output `i`.
fn split_note(bundle: &NoteBundle, i: usize) -> Option<NoteCiphertext> {
    let note = bundle.note(i)?;
    let mlkem_len = if bundle.note_version == 2 {
        HYBRID_NOTE_WIRE_LEN - ENCRYPTED_NOTE_WIRE_LEN
    } else {
        0
    };
    let (epk, rest) = note.split_at(32);
    let (mlkem_ct, rest) = rest.split_at(mlkem_len);
    let (nonce, ciphertext) = rest.split_at(12);
    Some(NoteCiphertext {
        note_version: bundle.note_version,
        epk_hex: hex::encode(epk),
        mlkem768_ct_hex: hex::encode(mlkem_ct),
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ciphertext),
    })
}

fn parse_broadcast_record(line: &str) -> Option<([u8; 32], u64)> {
    let r: BroadcastRecord = serde_json::from_str(line).ok()?;
    Some((
        decode_hex32(&r.broadcast_first_nullifier_hex)?,
        r.expiry_slot,
    ))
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
        provisional: false,
        alternates: Vec::new(),
        crowded_slot: 0,
        submitted_here: false,
        settled_slot: None,
    }
}

/// Who offered a ciphertext.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Anybody,
    /// The transfer's fee payer, or a peer that does not doubt it.
    Vouched,
    /// Serve it first.
    Preferred,
}

impl StoredEncryptedNote {
    fn is_unknown(&self) -> bool {
        self.epk_hex.bytes().all(|b| b == b'0')
    }

    fn set_ciphertext(&mut self, c: NoteCiphertext) {
        self.note_version = c.note_version;
        self.epk_hex = c.epk_hex;
        self.mlkem768_ct_hex = c.mlkem768_ct_hex;
        self.nonce_hex = c.nonce_hex;
        self.ciphertext_hex = c.ciphertext_hex;
    }

    fn ciphertext(&self) -> NoteCiphertext {
        NoteCiphertext {
            note_version: self.note_version,
            epk_hex: self.epk_hex.clone(),
            mlkem768_ct_hex: self.mlkem768_ct_hex.clone(),
            nonce_hex: self.nonce_hex.clone(),
            ciphertext_hex: self.ciphertext_hex.clone(),
        }
    }

    /// Add a ciphertext that was offered at `slot`.
    fn offer(&mut self, c: NoteCiphertext, from: Source, slot: u64) {
        let limit = match from {
            Source::Anybody => MAX_ALTERNATE_CIPHERTEXTS,
            _ => MAX_ALTERNATE_CIPHERTEXTS + RESERVED_ALTERNATES,
        };
        if self.is_unknown() {
            self.set_ciphertext(c);
            return;
        }
        let current = self.ciphertext();
        if c == current {
            return;
        }
        let other = if from == Source::Preferred {
            self.alternates.retain(|a| *a != c);
            self.set_ciphertext(c);
            current
        } else {
            c
        };
        if self.alternates.contains(&other) {
            return;
        }
        if self.alternates.len() < limit {
            self.alternates.push(other);
        } else if !self.submitted_here {
            self.crowded_slot = self.crowded_slot.max(slot);
        }
    }
}

impl StagedEncryptedNote {
    fn new(commitment_hex: String, c: NoteCiphertext, expiry_slot: u64) -> Self {
        Self {
            commitment_hex,
            note_version: c.note_version,
            epk_hex: c.epk_hex,
            mlkem768_ct_hex: c.mlkem768_ct_hex,
            nonce_hex: c.nonce_hex,
            ciphertext_hex: c.ciphertext_hex,
            expiry_slot,
            submitted: false,
            alternates: Vec::new(),
        }
    }

    fn into_ciphertext(self) -> NoteCiphertext {
        NoteCiphertext {
            note_version: self.note_version,
            epk_hex: self.epk_hex,
            mlkem768_ct_hex: self.mlkem768_ct_hex,
            nonce_hex: self.nonce_hex,
            ciphertext_hex: self.ciphertext_hex,
        }
    }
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
    publish_notes: AtomicBool,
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
    /// File of accepted note ciphertexts, kept until they are on chain.
    note_journal: Mutex<Option<NoteJournal>>,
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
        let relayer_pubkey = l1_config
            .relayer_keypair
            .as_ref()
            .map(|k| k.verifying_key().to_bytes());
        let l1_client = l1_config
            .rpc_url
            .clone()
            .and_then(|url| SolanaL1Client::new(url).ok())
            .map(|c| c.with_fetch_concurrency(l1_config.fetch_concurrency));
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
        let hop_http = build_strict_pq_privacy_http_client(Duration::from_secs(10))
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
            publish_notes: AtomicBool::new(l1_config.publish_notes),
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
            note_journal: Mutex::new(None),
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
                transfers: HashMap::new(),
                broadcast: HashMap::new(),
                relayer: relayer_pubkey,
                board_backlog: VecDeque::new(),
                board_listed_until: None,
                board_caught_up: false,
                board_bundles: NoteBundleAssembler::default(),
                l1_started: false,
                l1_backlog: VecDeque::new(),
                l1_listed_until: None,
                l1_caught_up: false,
                l1_seen: (0, 0),
                l1_finalized: (0, Instant::now()),
                l1_mismatches: 0,
                l1_rebuild_not_before: 0,
                l1_checkpoints: VecDeque::new(),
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

    pub fn set_publish_notes(&self, enabled: bool) {
        self.publish_notes.store(enabled, Ordering::Relaxed);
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
        let mut lines = 0;
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                // A torn last line after a crash is skipped.
                for line in raw.lines() {
                    if let Ok(note) = serde_json::from_str(line) {
                        g.remember_note(note);
                    } else if let Some((key, expiry)) = parse_broadcast_record(line) {
                        g.broadcast.insert(key, expiry);
                    } else {
                        continue;
                    }
                    lines += 1;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("read note journal: {e}")),
        }
        *self.note_journal.lock().unwrap_or_else(|e| e.into_inner()) = Some(NoteJournal {
            path,
            lines,
            live: 0,
        });
        Ok(())
    }

    /// Note that this PoP broadcast a transfer, so that it still trusts its notes after a restart.
    fn journal_broadcast(&self, first_nullifier: &[u8; 32], expiry_slot: u64) {
        let record = BroadcastRecord {
            broadcast_first_nullifier_hex: hex::encode(first_nullifier),
            expiry_slot,
        };
        if let Err(e) = self.journal(&[record]) {
            eprintln!("pipe-edge: {e}");
        }
    }

    fn journal_notes(&self, notes: &[StagedEncryptedNote]) -> Result<(), String> {
        self.journal(notes)
    }

    fn journal<T: Serialize>(&self, records: &[T]) -> Result<(), String> {
        use std::io::Write;
        let mut journal = self.note_journal.lock().unwrap_or_else(|e| e.into_inner());
        let Some(journal) = journal.as_mut() else {
            return Ok(());
        };
        let mut buf = String::from("\n"); // terminates a line torn by a crash
        for n in records {
            buf.push_str(&serde_json::to_string(n).map_err(|e| e.to_string())?);
            buf.push('\n');
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal.path)
            .map_err(|e| format!("open note journal: {e}"))?;
        f.write_all(buf.as_bytes())
            .and_then(|()| f.sync_data())
            .map_err(|e| format!("write note journal: {e}"))?;
        journal.lines += records.len();
        Ok(())
    }

    /// Drop journal lines whose ciphertext is on chain, or whose transfer can no longer land. Only
    /// runs when both can be told, and when enough lines have piled up.
    fn compact_note_journal(&self, slack: usize) -> Result<(), String> {
        use std::io::Write;
        let mut journal = self.note_journal.lock().unwrap_or_else(|e| e.into_inner());
        let Some(journal) = journal.as_mut() else {
            return Ok(());
        };
        if journal.lines <= 2 * journal.live + slack {
            return Ok(());
        }
        // An envelope is written here before it reaches `inner`, so a line that `inner` does not
        // know is judged by its own expiry.
        let (settled, wanted, settled_transfers, slot) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !g.l1_caught_up || !g.board_caught_up {
                return Ok(());
            }
            let slot = g.current_slot;
            let settled: HashSet<String> =
                g.notes.iter().map(|n| n.commitment_hex.clone()).collect();
            let mut wanted = HashSet::new();
            for tx in g.transfers.values().filter(|t| !t.published) {
                let first = tx.first_leaf as usize;
                let notes = g.notes.iter().skip(first).take(DEFAULT_N_OUT);
                wanted.extend(notes.map(|n| n.commitment_hex.clone()));
            }
            g.known_notes
                .retain(|_, n| n.expiry_slot.saturating_add(PENDING_EXPIRY_MARGIN_SLOTS) >= slot);
            // The same for the records of what was broadcast.
            let settled_transfers: HashMap<[u8; 32], bool> = g
                .transfers
                .iter()
                .map(|(key, t)| (*key, t.published))
                .collect();
            g.broadcast
                .retain(|key, expiry| match settled_transfers.get(key) {
                    Some(published) => !published,
                    None => expiry.saturating_add(PENDING_EXPIRY_MARGIN_SLOTS) >= slot,
                });
            (settled, wanted, settled_transfers, slot)
        };
        let raw = std::fs::read_to_string(&journal.path)
            .map_err(|e| format!("read note journal: {e}"))?;
        let mut seen = HashSet::new();
        let mut kept = String::new();
        for line in raw.lines() {
            let can_land = |expiry: u64| expiry.saturating_add(PENDING_EXPIRY_MARGIN_SLOTS) >= slot;
            if let Some((key, expiry)) = parse_broadcast_record(line) {
                let published = settled_transfers.get(&key);
                let keep = published.map_or_else(|| can_land(expiry), |published| !published);
                if keep && seen.insert(format!("broadcast {}", hex::encode(key))) {
                    kept.push_str(line);
                    kept.push('\n');
                }
                continue;
            }
            let Ok(n) = serde_json::from_str::<StagedEncryptedNote>(line) else {
                continue;
            };
            let keep = if settled.contains(&n.commitment_hex) {
                wanted.contains(&n.commitment_hex)
            } else {
                can_land(n.expiry_slot)
            };
            if keep && seen.insert(format!("{} {}", n.commitment_hex, n.submitted)) {
                kept.push_str(line);
                kept.push('\n');
            }
        }
        let tmp = journal.path.with_extension("jsonl.new");
        std::fs::File::create(&tmp)
            .and_then(|mut f| f.write_all(kept.as_bytes()).and_then(|()| f.sync_all()))
            .and_then(|()| std::fs::rename(&tmp, &journal.path))
            .map_err(|e| format!("compact note journal: {e}"))?;
        journal.live = seen.len();
        journal.lines = seen.len();
        Ok(())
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
        let (
            cover_packets_absorbed,
            l1_txs_submitted,
            l1_index_current,
            l1_relay_stuck,
            l1_stalled,
        ) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let stuck = g.pending_txs.values().any(|t| {
                t.first_sent
                    .is_some_and(|at| at + RELAY_STUCK_SLOTS < g.current_slot)
            });
            (
                g.cover_packets_absorbed,
                g.l1_txs_submitted,
                g.l1_caught_up,
                stuck,
                self.l1_client.is_some() && g.l1_finalized.1.elapsed() > L1_STALLED_AFTER,
            )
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
            l1_index_current,
            l1_relay_stuck,
            l1_stalled,
            min_relayer_fees: self
                .l1_config
                .min_relayer_fees
                .iter()
                .map(|(mint, atoms)| MinRelayerFee {
                    mint: bs58::encode(mint).into_string(),
                    atoms: *atoms,
                })
                .collect(),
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
            provisional: false,
            alternates: Vec::new(),
            crowded_slot: 0,
            submitted_here: false,
            settled_slot: None,
        });
        Some((idx, root_be))
    }

    pub fn insert_hybrid_note_commitment(
        &self,
        commitment: Fr,
        note: &HybridEncryptedNotePayload,
    ) -> Option<(u64, [u8; 32])> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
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
            provisional: false,
            alternates: Vec::new(),
            crowded_slot: 0,
            submitted_here: false,
            settled_slot: None,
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

    /// Bring this PoP up to date with L1: index new ring transactions into the commitment tree,
    /// then refresh slot, root history and spent nullifiers.
    pub async fn sync_from_l1_once(&self, client: &SolanaL1Client) -> Result<L1SyncReport, String> {
        // Settle on a slot first: everything published below is at least as recent as it, so a
        // wallet that sees `slot > expiry_slot` also sees the nullifiers of a transaction that
        // landed.
        // Never an older one than before: behind a load balancer, a node may lag, and what it does
        // not know yet would look like a mismatch.
        let (seen_slot, seen_leaves) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.l1_seen
        };
        let finalized = client.get_slot().await?;
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if finalized > g.l1_finalized.0 {
                g.l1_finalized = (finalized, Instant::now());
            }
        }
        let mut slot = finalized.max(seen_slot);
        let (root_pda, _) = root_buffer_pda(&self.ring_program_id).map_err(|e| e.to_string())?;
        let index_tree = self.strict_l1_confirmed_tree.load(Ordering::Relaxed);

        // How many leaves there must be. The listing alone cannot tell that something is missing
        // from it, e.g. because the node has pruned old transactions or indexes them late.
        let mut expected_leaves = 0;
        if index_tree {
            let ring_pda = ring_state_pda(&self.ring_program_id)
                .map_err(|e| e.to_string())?
                .0;
            let (at, ring) = client.get_account_at(&ring_pda, slot).await?;
            slot = at;
            if let Some(ring) = ring {
                expected_leaves = decode_ring_state_account(&ring)
                    .map_err(|e| e.to_string())?
                    .next_leaf_index;
            }
            if expected_leaves < seen_leaves {
                return Err(format!(
                    "the RPC node reports {expected_leaves} leaves after {seen_leaves} earlier; \
                     if that is right, restart this PoP"
                ));
            }
        }

        let listed_until = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            // After a mismatch, wait before listing everything again: that is the expensive part.
            // Until then the slot stands still, so nobody trusts this PoP with a conclusion.
            if index_tree && !g.l1_started && slot < g.l1_rebuild_not_before {
                return Err(format!(
                    "waiting until slot {} before rebuilding the commitment tree from L1",
                    g.l1_rebuild_not_before
                ));
            }
            g.l1_listed_until.clone()
        };
        let listed = if index_tree {
            client
                .get_signatures_since(&root_pda, listed_until.as_deref(), slot)
                .await?
        } else {
            Vec::new()
        };
        let (listed_until, to_fetch, missing_leaves) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.l1_listed_until != listed_until {
                return Err("L1 index was reset during sync".to_string());
            }
            if let Some(last) = listed.last() {
                g.l1_listed_until = Some(last.signature.clone());
            }
            let new = listed.into_iter().filter(|s| !s.failed);
            g.l1_backlog.extend(new.map(|info| ListedTransaction {
                info,
                transfers: None,
            }));
            if index_tree {
                g.l1_seen = (slot, expected_leaves);
                g.add_checkpoint(slot, expected_leaves);
            }
            g.drop_listed_spam();
            let ready = g.l1_backlog.iter().take_while(|s| s.info.slot <= slot);
            let to_fetch: Vec<_> = ready
                .clone()
                .filter(|s| s.transfers.is_none())
                .take(MAX_L1_TXS_PER_SYNC)
                .map(|s| s.info.clone())
                .collect();
            let found: usize = ready.flat_map(|s| &s.transfers).map(Vec::len).sum();
            let have = g.indexed_leaves() + (found * DEFAULT_N_OUT) as u64;
            (
                g.l1_listed_until.clone(),
                to_fetch,
                expected_leaves.saturating_sub(have),
            )
        };
        let mut fetched = HashMap::new();
        let mut fetch_error = None;
        {
            let (mut found, mut failures) = (0, 0);
            let mut txs = std::pin::pin!(
                client.ring_transactions_unordered(&to_fetch, &self.ring_program_id)
            );
            // Whatever is left when all leaves have been found is spam.
            while found < missing_leaves && failures < MAX_FETCH_FAILURES {
                match txs.next().await {
                    Some((listed, Ok(tx))) => {
                        let fee_payer = tx.fee_payer;
                        found += (tx.transacts.len() * DEFAULT_N_OUT) as u64;
                        let transfers = tx.transacts.into_iter().map(|effects| SettledTransact {
                            slot: listed.slot,
                            fee_payer,
                            effects,
                        });
                        fetched.insert(listed.signature.as_str(), transfers.collect::<Vec<_>>());
                    }
                    Some((_, Err(e))) => {
                        failures += 1;
                        fetch_error = Some(e);
                    }
                    None => break,
                }
            }
        }
        {
            // Keep what was fetched, whatever happens next: a node that limits requests would
            // otherwise keep this PoP from ever getting through a backlog.
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.l1_listed_until != listed_until {
                return Err("L1 index was reset during sync".to_string());
            }
            for s in g.l1_backlog.iter_mut().filter(|s| s.transfers.is_none()) {
                s.transfers = fetched.remove(s.info.signature.as_str());
            }
            g.drop_listed_spam();
        }
        // A failed fetch may not matter, and what was found is worth applying in any case.
        // Read the root buffer after listing: it then covers every transaction up to `slot`.
        let loaded_roots = match client.get_account_data(&root_pda, slot).await? {
            Some(bytes) => Some(decode_root_buffer_account(&bytes).map_err(|e| e.to_string())?),
            None => None,
        };
        // The index yields spent nullifiers too. Listing all of them grows without bound, so that is
        // only the fallback for when there is no index.
        let nullifiers = if index_tree {
            Vec::new()
        } else {
            client
                .get_program_nullifiers(&self.ring_program_id, slot)
                .await?
        };

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.l1_listed_until != listed_until {
            return Err("L1 index was reset during sync".to_string());
        }
        // Everything before the first transaction that has not been looked at can be applied, in
        // whole slots: ordering inside a slot is checked over all of it.
        let ready = g.l1_backlog.partition_point(|s| s.info.slot <= slot);
        let first_unknown = g.l1_backlog.iter().find(|s| s.transfers.is_none());
        let first_unknown = first_unknown.map_or(u64::MAX, |s| s.info.slot);
        let caught_up = first_unknown > slot;
        let take = g
            .l1_backlog
            .partition_point(|s| s.info.slot < first_unknown)
            .min(ready);
        let txs: Vec<SettledTransact> = g
            .l1_backlog
            .iter()
            .take(take)
            .flat_map(|s| s.transfers.iter().flatten().cloned())
            .collect();
        let mut transactions_indexed = txs.len();
        let mut index_error = None;
        // The slot up to which every transfer is known to be in the tree.
        let mut complete_to = None;
        if index_tree {
            let known: HashSet<[u8; 32]> =
                loaded_roots.iter().flat_map(|b| b.recent_roots()).collect();
            let base = if g.l1_started {
                g.tree.frontier()
            } else {
                MerkleFrontier::empty()
            };
            let leaves = g.indexed_leaves() + (txs.len() * DEFAULT_N_OUT) as u64;
            let nothing_new = txs.is_empty();
            let (ordered, end) = order_by_onchain_roots(base, txs, &known)?;
            let root_known = known.contains(&end.root().to_be_bytes()) || leaves == 0;
            // While catching up, intermediate roots may have left the 1024-entry history already.
            let short = caught_up && leaves < expected_leaves;
            let ready = g.l1_backlog.iter().take(ready);
            let found: usize = ready.flat_map(|s| &s.transfers).map(Vec::len).sum();
            let too_many = g.indexed_leaves() + (found * DEFAULT_N_OUT) as u64 > expected_leaves;
            let wrong = too_many || (caught_up && !root_known && !(short && nothing_new));
            // The node may list transfers a little late, so give it a moment.
            let overdue =
                |c: &Checkpoint| leaves < c.leaves && slot >= c.since + REBUILD_BACKOFF_SLOTS;
            let missing = caught_up && g.l1_checkpoints.front().is_some_and(overdue);
            if wrong || missing {
                // Missed or rolled-back transactions. Rebuild from the first one next round
                // rather than serve Merkle paths the program would reject.
                g.l1_started = false;
                g.l1_backlog.clear();
                g.l1_listed_until = None;
                g.l1_caught_up = false;
                g.l1_checkpoints.clear();
                g.l1_mismatches = g.l1_mismatches.saturating_add(1);
                let backoff = REBUILD_BACKOFF_SLOTS << (g.l1_mismatches - 1).min(6);
                g.l1_rebuild_not_before = slot.saturating_add(backoff);
                let problem = if missing {
                    format!(
                        "the RPC node lists {leaves} of {expected_leaves} leaves; it must keep all \
                         transactions of the ring"
                    )
                } else {
                    "indexed commitments do not match the on-chain root".to_string()
                };
                index_error = Some(format!(
                    "{problem}; rebuilding after slot {}",
                    g.l1_rebuild_not_before
                ));
                transactions_indexed = 0;
            } else {
                // Before a rebuild has found anything, the old tree is better than none.
                if !g.l1_started && (!ordered.is_empty() || expected_leaves == 0) {
                    if g.tree.next_index() > 0 {
                        g.reset_tree();
                    }
                    g.l1_started = true;
                }
                g.l1_backlog.drain(..take);
                for t in &ordered {
                    g.apply_settled(t);
                }
                if !caught_up {
                    // Nothing is overdue while there is more to look at.
                    g.l1_checkpoints.iter_mut().for_each(|c| c.since = slot);
                }
                while let Some(&Checkpoint {
                    slot, leaves: n, ..
                }) = g.l1_checkpoints.front()
                {
                    if n > leaves || !root_known {
                        break;
                    }
                    complete_to = Some(slot);
                    g.l1_checkpoints.pop_front();
                }
            }
        }
        let root_buffer_loaded = loaded_roots.is_some();
        if let Some(buf) = loaded_roots {
            g.root_history = buf;
        }
        let nullifiers_synced = nullifiers.len();
        for nf in nullifiers {
            record_spent_nullifier(&mut g, nf);
        }
        g.l1_caught_up = complete_to.is_some();
        // Wallets conclude from `slot > expiry_slot` and an unspent nullifier that a transfer
        // failed, so the slot only advances when the nullifiers are complete up to it.
        if let Some(at) = complete_to.or((!index_tree).then_some(slot)) {
            g.current_slot = g.current_slot.max(at);
            Self::release_expired(&mut g, at);
        }
        if let Some(at) = complete_to {
            g.l1_mismatches = 0;
            Self::resend_unconfirmed(&mut g, at);
        }
        if let Some(e) = index_error {
            return Err(e);
        }
        Ok(L1SyncReport {
            slot,
            root_buffer_loaded,
            nullifiers_synced,
            transactions_indexed,
            caught_up,
            complete: complete_to.is_some(),
            fetch_error,
        })
    }

    /// Read encrypted notes that were published on chain. Run after `sync_from_l1_once`. Returns
    /// whether there are more to read.
    pub async fn sync_note_board(&self, client: &SolanaL1Client) -> Result<bool, String> {
        let board = note_board_address(&self.ring_program_id).map_err(|e| e.to_string())?;
        let (listed_until, slot) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !g.l1_caught_up {
                return Ok(false);
            }
            (g.board_listed_until.clone(), g.current_slot)
        };
        let listed = client
            .get_signatures_since(&board, listed_until.as_deref(), slot)
            .await?;
        let (listed_until, batch) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.board_listed_until != listed_until {
                return Err("note index was reset during sync".to_string());
            }
            if let Some(last) = listed.last() {
                g.board_listed_until = Some(last.signature.clone());
            }
            g.board_backlog
                .extend(listed.into_iter().filter(|s| !s.failed));
            // Transfers are indexed up to `slot`; notes newer than that may be ahead of theirs.
            let ready = g.board_backlog.iter().take_while(|s| s.slot <= slot);
            let batch: Vec<_> = ready.take(MAX_L1_TXS_PER_SYNC).cloned().collect();
            (g.board_listed_until.clone(), batch)
        };
        let mut txs = Vec::new();
        let mut fetch_error = None;
        {
            let mut fetches =
                std::pin::pin!(client.ring_transactions(&batch, &self.ring_program_id));
            while let Some(tx) = fetches.next().await {
                match tx {
                    Ok(tx) => txs.push(tx),
                    Err(e) => {
                        fetch_error = Some(e);
                        break;
                    }
                }
            }
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.board_listed_until != listed_until {
            return Err("note index was reset during sync".to_string());
        }
        g.board_backlog.drain(..txs.len());
        for (at, tx) in &txs {
            for chunk in &tx.note_chunks {
                if let Some(bundle) = g.board_bundles.push(&tx.fee_payer, chunk) {
                    g.apply_bundle(*at, &tx.fee_payer, &bundle);
                }
            }
        }
        g.board_caught_up = g.board_backlog.front().is_none_or(|s| s.slot > slot);
        let more = !g.board_caught_up;
        drop(g);
        if let Some(e) = fetch_error {
            return Err(e);
        }
        self.compact_note_journal(JOURNAL_SLACK_LINES)?;
        Ok(more)
    }

    /// Publish encrypted notes of settled transfers that are not on chain yet. Returns the number
    /// of transactions sent.
    pub async fn publish_notes_to_l1(
        &self,
        client: &SolanaL1Client,
        relayer_key: &SigningKey,
    ) -> Result<usize, String> {
        if !self.publish_notes.load(Ordering::Relaxed) {
            return Ok(0);
        }
        let due: Vec<NoteBundle> = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let slot = g.current_slot;
            let board_caught_up = g.board_caught_up;
            // What was settled before a restart may be published already: read the board first.
            let is_due = |t: &TransferNotes| {
                !t.published
                    && t.ours
                    && (t.just_sent || board_caught_up)
                    && t.publish_sent
                        .is_none_or(|at| slot >= at.saturating_add(PUBLISH_NOTES_RETRY_SLOTS))
            };
            let due: Vec<NoteBundle> = g
                .transfers
                .iter()
                .filter(|(_, t)| is_due(t))
                .filter_map(|(key, t)| g.bundle_of(key, t.first_leaf))
                .take(MAX_PUBLISH_PER_ROUND)
                .collect();
            for b in &due {
                if let Some(t) = g.transfers.get_mut(&b.first_nullifier) {
                    t.publish_sent = Some(slot);
                }
            }
            due
        };
        if due.is_empty() {
            return Ok(0);
        }
        let blockhash = client.get_latest_blockhash().await?;
        let mut sent = 0;
        for bundle in &due {
            let wires = build_publish_notes_solana_txs(
                relayer_key,
                blockhash,
                self.ring_program_id,
                bundle,
                self.l1_config.compute_unit_price_micro_lamports,
            )
            .map_err(|e| e.to_string())?;
            for wire in wires {
                client.send_transaction(&wire).await?;
                sent += 1;
            }
        }
        Ok(sent)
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
        let buckets: Vec<u64> = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let slot = g.current_slot;
            g.missing_notes
                .retain(|_, (attempts, _)| *attempts < MAX_NOTE_PEER_ATTEMPTS);
            // Those asked about least, then the newest: old leaves that nobody has notes for must
            // not hold up new ones.
            let mut asked: BTreeMap<u64, u32> = BTreeMap::new();
            let due = g.missing_notes.iter().filter(|(_, (_, due))| *due <= slot);
            for (leaf, (attempts, _)) in due {
                let bucket = asked
                    .entry(leaf / NOTE_SYNC_BUCKET_SIZE as u64)
                    .or_insert(*attempts);
                *bucket = (*bucket).min(*attempts);
            }
            let mut buckets: Vec<u64> = asked.keys().copied().collect();
            buckets.sort_by_key(|b| (asked[b], std::cmp::Reverse(*b)));
            buckets.truncate(BUCKETS_PER_ROUND);
            for (leaf, (attempts, due)) in g.missing_notes.iter_mut() {
                if *due <= slot && buckets.contains(&(leaf / NOTE_SYNC_BUCKET_SIZE as u64)) {
                    // Less and less often, but until the notes of the transfer are final.
                    *due = slot + (1 << *attempts).min(MAX_NOTE_PEER_WAIT_SLOTS);
                    *attempts += 1;
                }
            }
            buckets
        };
        let peers: Vec<&String> = self
            .note_peers
            .iter()
            .filter(|p| self.is_allowed_hop_url(p))
            .collect();
        let mut answers = HashMap::new();
        for peer in &peers {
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
                filled += self.fill_missing_notes(notes, &mut answers);
            }
        }
        // Only once all of them have answered: one that vouches may have been fooled, and another
        // one may have better.
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.missing_notes.retain(|leaf, _| {
            answers
                .get(leaf)
                .is_none_or(|a: &PeerAnswers| !a.vouched || a.peers < peers.len())
        });
        filled
    }

    fn fill_missing_notes(
        &self,
        notes: Vec<StoredEncryptedNote>,
        answers: &mut HashMap<u64, PeerAnswers>,
    ) -> usize {
        let mut accepted = Vec::new();
        let mut counted = HashSet::new();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for n in notes {
                if !g.missing_notes.contains_key(&n.leaf_index) {
                    continue;
                }
                let Some(slot) = g.notes.get_mut(n.leaf_index as usize) else {
                    continue;
                };
                if slot.commitment_hex != n.commitment_hex {
                    continue;
                }
                let answer = answers.entry(n.leaf_index).or_default();
                answer.peers += usize::from(counted.insert(n.leaf_index));
                if n.is_unknown() {
                    continue;
                }
                let first = slot.is_unknown();
                // Peers cannot tell garbage from genuine notes either.
                slot.provisional |= first;
                let vouched = n.submitted_here || !n.provisional;
                let from = if vouched {
                    Source::Vouched
                } else {
                    Source::Anybody
                };
                // Not the current slot: the wallet would take a version that is offered again and
                // again for a new one.
                let at = slot.settled_slot.unwrap_or(0);
                slot.offer(n.ciphertext(), from, at);
                let most = MAX_ALTERNATE_CIPHERTEXTS + RESERVED_ALTERNATES;
                for c in n.alternates.iter().take(most) {
                    slot.offer(c.clone(), Source::Anybody, at);
                }
                if !slot.submitted_here {
                    slot.crowded_slot = slot.crowded_slot.max(n.crowded_slot);
                }
                answer.vouched |= vouched;
                if !first {
                    continue;
                }
                let ciphertext = n.ciphertext();
                let note = StagedEncryptedNote::new(n.commitment_hex, ciphertext, no_expiry());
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
    ///
    /// Ignored when L1 decides what is spent: frames do not say whether their slot is final, and a
    /// nullifier recorded from a slot that is rolled back would mark a note as spent forever.
    pub fn ingest_geyser_signed_frame(&self, frame: &SignedFrame) -> bool {
        if self.strict_l1_confirmed_tree.load(Ordering::Relaxed) {
            return false;
        }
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
                            // NullifierAccountNotUninitialized (6009): its notes are spent. Usually
                            // by itself, if it landed before but this node had not seen it yet.
                            let why = if e.to_string().contains("0x1779") {
                                "its notes are already spent, so it has probably landed"
                            } else {
                                "refused by L1"
                            };
                            eprintln!("pipe-edge: dropped a shielded transaction; {why}: {e}");
                            g.release_pending(&key);
                        }
                        continue;
                    }
                },
            }
            let mut first_time = false;
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if self.strict_l1_confirmed_tree.load(Ordering::Relaxed) {
                    if let Some(t) = g.pending_txs.get_mut(&key) {
                        t.sent = Some((current_slot, env.clone()));
                        t.first_sent.get_or_insert(current_slot);
                        first_time = g.broadcast.insert(key, expiry).is_none();
                    }
                } else {
                    g.release_pending(&key);
                }
            }
            if first_time {
                self.journal_broadcast(&key, expiry);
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
                    let mut note = note.clone();
                    let recent =
                        |at: u64| at.saturating_add(RECENT_TRANSFER_SLOTS) > g.current_slot;
                    note.provisional |=
                        note.crowded_slot > 0 || note.settled_slot.is_some_and(recent);
                    out.push(note);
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
            (Some((_, ix, _)), _) => Some(*ix),
            (_, Some((_, ix, _))) => Some(*ix),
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
        // The relayer never submits a deposit it would have to fund, so such an envelope only
        // contributes ciphertexts. Everything else is sent to Solana from here.
        let public_amount = ix
            .as_ref()
            .and_then(|ix| Fr::from_be_bytes_canonical(&ix.public_delta_amount)?.to_u64_checked())
            .unwrap_or(0);
        let settles_here = is_shield != Some(true)
            || public_amount == 0
            || self.allow_relayer_funded_shields.load(Ordering::Relaxed);
        if ix.is_some() && settles_here && !self.can_settle_on_l1() {
            // Accepting would tell the sender "submitted" for something this PoP can never send.
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                503,
                "this PoP has no L1 relayer and cannot act as exit".to_string(),
            ));
        }
        // Whatever this PoP settles has to pay for it, including a "deposit" of nothing. It never
        // settles real deposits unless told to fund them.
        let pays_out = |ix: &&pipe_privacy_ring::state::ShieldedTransferInstruction| {
            is_shield != Some(true) || ix.public_delta_amount == [0u8; 32]
        };
        if let Some(ix) = ix.as_ref().filter(pays_out) {
            self.check_relayer_fee(ix)
                .map_err(|e| (StatusCode::BAD_REQUEST, 402, e))?;
        }
        let (root_history, used, current_slot) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            // Before anything is written to disk; checked again below.
            if l1_final && g.pending_txs.len() >= MAX_PENDING_TRANSACTIONS {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    503,
                    "too many transactions are waiting for L1 confirmation".to_string(),
                ));
            }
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
        let expiry_slot = ix
            .as_ref()
            .and_then(|ix| Fr::from_be_bytes_canonical(&ix.expiry_slot)?.to_u64_checked());
        let staged = |i: usize, cm: &[u8; 32]| -> Option<StagedEncryptedNote> {
            let commitment_hex = hex::encode(cm);
            let expiry_slot = expiry_slot.unwrap_or(0);
            if let Some((_, _, notes)) = &v1 {
                let n = &notes[i];
                return Some(StagedEncryptedNote {
                    commitment_hex,
                    note_version: 1,
                    epk_hex: hex::encode(n.epk),
                    mlkem768_ct_hex: String::new(),
                    nonce_hex: hex::encode(n.nonce),
                    ciphertext_hex: hex::encode(n.ciphertext),
                    expiry_slot,
                    submitted: true,
                    alternates: Vec::new(),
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
                expiry_slot,
                submitted: true,
                alternates: Vec::new(),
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
            let l1_env = match (v1, v2) {
                (Some((env, _, _)), _) => env,
                (None, Some((env2, ix, _))) => {
                    let dummy_notes = [EncryptedNotePayload {
                        epk: [0u8; 32],
                        nonce: [0u8; 12],
                        ciphertext: [0u8; pipe_privacy_ring::encryption::NOTE_CIPHERTEXT_LEN],
                    }; DEFAULT_N_OUT];
                    PaddedProofEnvelope::pack_with_l1_meta(
                        &ix,
                        &dummy_notes,
                        env2.unshield_recipient_pubkey(),
                        env2.public_delta_mint(),
                        env2.token_program(),
                    )
                }
                (None, None) => unreachable!("ix comes from v1 or v2"),
            };
            let expiry_slot = expiry_slot.unwrap_or(0);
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
            // Ciphertexts must be durable before the sender is told the envelope was accepted.
            // (Done before taking the lock: a duplicate journal line is harmless.)
            // The depositor publishes the notes of a deposit that is not settled here, and proofs for
            // deposits that never happen are free, so those must not fill the disk, the table of
            // pending transactions or the queue of the relayer.
            if settles_here {
                self.journal_notes(&notes)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, 500, e))?;
            }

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
                if l1_final && settles_here {
                    g.remember_note(n);
                } else {
                    g.stage_note(n);
                }
            }
            if l1_final && settles_here {
                g.pending_nullifiers.extend(ix.nullifiers);
            }
            if l1_final && settles_here {
                g.pending_txs.insert(
                    ix.nullifiers[0],
                    PendingTransaction {
                        nullifiers: ix.nullifiers,
                        expiry_slot,
                        attempts: 0,
                        sent: None,
                        first_sent: None,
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
            if settles_here || !l1_final {
                batch_window_ms = g.batcher.enqueue(&mut rng, now_ms, l1_env);
            }
            g.exit_envelopes_count = g.exit_envelopes_count.saturating_add(1);
        }
        Ok((
            outcome.tx_binding_hash,
            outcome.sbpf_cu_used,
            batch_window_ms,
        ))
    }

    fn check_relayer_fee(
        &self,
        ix: &pipe_privacy_ring::state::ShieldedTransferInstruction,
    ) -> Result<(), String> {
        let minimum = &self.l1_config.min_relayer_fees;
        if minimum.is_empty() {
            return Ok(());
        }
        let paid = Fr::from_be_bytes_canonical(&ix.relayer_fee)
            .and_then(|f| f.to_u64_checked())
            .unwrap_or(0);
        let enough = minimum.iter().any(|(mint, atoms)| {
            mint_to_asset_fr(mint).to_be_bytes() == ix.public_delta_asset && paid >= *atoms
        });
        if enough {
            Ok(())
        } else {
            Err("the relayer fee is below this PoP's minimum".to_string())
        }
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
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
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

    fn is_ring_state(call: &serde_json::Value) -> bool {
        let ring = ring_state_pda(&PROGRAM).unwrap().0;
        call["params"][0].as_str() == Some(&bs58::encode(ring).into_string())
    }

    /// `getAccountInfo` of a ring in which `transfers` transfers have happened.
    fn ring_state_json(transfers: usize) -> serde_json::Value {
        use pipe_privacy_ring::state::{RingState, DISCRIMINATOR_RING_STATE};
        let state = RingState {
            discriminator: DISCRIMINATOR_RING_STATE,
            next_leaf_index: (transfers * DEFAULT_N_OUT) as u64,
            ..RingState::default()
        };
        let mut data = vec![0u8; RingState::SERIALIZED_LEN];
        state.write_to_slice(&mut data).unwrap();
        serde_json::json!({"value": {"data": [BASE64_STD.encode(data), "base64"]}})
    }

    fn at(slot: u64, effects: TransactEffects) -> SettledTransact {
        SettledTransact {
            slot,
            fee_payer: [3; 32],
            effects,
        }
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
            vec![at(5, a), at(5, b), at(6, c)],
            &known,
        )
        .unwrap();
        assert_eq!(ordered, vec![at(5, b), at(5, a), at(6, c)]);
        assert_eq!(end.root().to_be_bytes(), root_after(&[b, a, c]));
        // Without matching roots the RPC order is kept, and the caller sees the mismatch.
        let (ordered, end) = order_by_onchain_roots(
            MerkleFrontier::empty(),
            vec![at(5, a), at(5, b)],
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(ordered, vec![at(5, a), at(5, b)]);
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
            expiry_slot: 100,
            submitted: true,
            alternates: Vec::new(),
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
        let payer = SigningKey::from_bytes(&[3; 32]);
        let ix = ring_tx_ix(fx);
        let wire = pipe_privacy_ring::solana_l1::build_transact_solana_tx(
            &payer, [2; 32], program, [0; 32], 1_400_000, 0, &ix,
        )
        .unwrap();
        tx_json(&wire)
    }

    fn ring_tx_ix(fx: &TransactEffects) -> pipe_privacy_ring::state::ShieldedTransferInstruction {
        pipe_privacy_ring::state::ShieldedTransferInstruction {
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
        }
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
                    "getAccountInfo" if is_ring_state(&v) => ring_state_json(3),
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
                    attempts: 0,
                    sent: None,
                    first_sent: None,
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
            assert_eq!(g.l1_listed_until.as_deref(), Some("C"));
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
                    "getAccountInfo" if is_ring_state(&v) => ring_state_json(n),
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
        // The slot shared by 255 and 256 waits until both are there.
        assert_eq!(first.transactions_indexed, MAX_L1_TXS_PER_SYNC - 1);
        assert!(!first.caught_up);
        let second = st.sync_from_l1_once(&client).await.unwrap();
        assert_eq!(second.transactions_indexed, n - MAX_L1_TXS_PER_SYNC + 1);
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
                    "getAccountInfo" if is_ring_state(&v) => ring_state_json(1),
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
                    attempts: 0,
                    sent: None,
                    first_sent: None,
                },
            );
        }
        let client = crate::privacy_l1::SolanaL1Client::new(server.uri()).unwrap();
        let err = st.sync_from_l1_once(&client).await.unwrap_err();
        assert!(err.contains("do not match"), "{err}");
        // Without the index it is unknown which nullifiers are spent, so nothing is concluded yet.
        assert!(st.is_nullifier_pending(&old.nullifiers[0]));
        assert_ne!(st.inner.lock().unwrap().current_slot, 500);
        assert_eq!(
            st.inner.lock().unwrap().notes.len(),
            0,
            "a mismatching tree is not served"
        );
        let err = st.sync_from_l1_once(&client).await.unwrap_err();
        assert!(err.contains("waiting"), "{err}");
        // Backing off means not listing the whole chain again, and concluding nothing.
        assert_eq!(listings.load(Ordering::SeqCst), 1);
        assert!(st.is_nullifier_pending(&old.nullifiers[0]));
        let g = st.inner.lock().unwrap();
        assert_eq!(g.l1_rebuild_not_before, 500 + REBUILD_BACKOFF_SLOTS);
        assert_ne!(g.current_slot, 500);
    }

    /// A chain of transfers and published notes behind a mock RPC node.
    #[derive(Default)]
    struct MockChain {
        slot: u64,
        ring: Vec<(String, u64, serde_json::Value)>,
        board: Vec<(String, u64, serde_json::Value)>,
        effects: Vec<TransactEffects>,
        /// Signatures the node leaves out of its listing.
        omit: HashSet<String>,
        sent: Vec<Vec<u8>>,
        /// Every request fails while set.
        down: bool,
        commitments_asked: HashSet<String>,
        fetched: usize,
        /// Refuse `getTransaction` after this many.
        fetch_limit: Option<usize>,
        /// Land one more transaction that does nothing right after telling the slot.
        spam_after_slot: bool,
    }

    const PROGRAM: [u8; 32] = [0x50; 32];

    impl MockChain {
        fn transfer(&mut self, effects: TransactEffects) {
            self.slot += 1;
            let sig = format!("T{}", self.ring.len());
            self.ring
                .push((sig, self.slot, ring_tx_json(&effects, PROGRAM)));
            self.effects.push(effects);
        }

        fn publish(&mut self, payer: &SigningKey, bundle: &NoteBundle) {
            let txs = build_publish_notes_solana_txs(payer, [2; 32], PROGRAM, bundle, 0).unwrap();
            for wire in txs {
                self.land(&wire);
            }
        }

        /// A transaction that mentions the ring but does nothing to it.
        fn spam(&mut self, failed: bool) {
            self.slot += 1;
            let mut tx = tx_json(&{
                let payer = SigningKey::from_bytes(&[4; 32]);
                let garbage = bundle(&fx(9), 0xEE);
                build_publish_notes_solana_txs(&payer, [2; 32], [0x51; 32], &garbage, 0).unwrap()[0]
                    .clone()
            });
            if failed {
                tx["meta"]["err"] = serde_json::json!("Failed");
            }
            self.ring
                .push((format!("S{}", self.ring.len()), self.slot, tx));
        }

        /// Include a `PublishNotes` transaction.
        fn land(&mut self, wire: &[u8]) {
            self.slot += 1;
            let sig = format!("P{}", self.board.len());
            self.board.push((sig, self.slot, tx_json(wire)));
        }

        fn answer(&mut self, v: &serde_json::Value) -> serde_json::Value {
            let params = &v["params"];
            let list = |txs: &[(String, u64, serde_json::Value)], omit: &HashSet<String>| {
                let until = params[1]["until"].as_str();
                let page: Vec<_> = txs
                    .iter()
                    .rev()
                    .take_while(|t| Some(t.0.as_str()) != until)
                    .filter(|t| !omit.contains(&t.0))
                    .map(|t| {
                        serde_json::json!({"signature": t.0, "slot": t.1, "err": t.2["meta"]["err"]})
                    })
                    .collect();
                serde_json::json!(page)
            };
            let options = if v["method"] == "getSlot" {
                &params[0]
            } else {
                &params[1]
            };
            if let Some(c) = options["commitment"].as_str() {
                self.commitments_asked.insert(c.to_string());
            }
            match v["method"].as_str().unwrap() {
                "getSlot" => {
                    let slot = self.slot;
                    if self.spam_after_slot {
                        self.spam(false);
                    }
                    serde_json::json!(slot)
                }
                "getSignaturesForAddress" => {
                    let board = bs58::encode(note_board_address(&PROGRAM).unwrap()).into_string();
                    if params[0].as_str() == Some(&board) {
                        list(&self.board, &self.omit)
                    } else {
                        list(&self.ring, &self.omit)
                    }
                }
                "getTransaction" => {
                    self.fetched += 1;
                    let sig = params[0].as_str().unwrap();
                    let all = self.ring.iter().chain(&self.board);
                    all.into_iter().find(|t| t.0 == sig).unwrap().2.clone()
                }
                "getAccountInfo" if is_ring_state(v) => ring_state_json(self.effects.len()),
                "getAccountInfo" => {
                    let mut roots = vec![0u8; MerkleRootRingBuffer::SERIALIZED_LEN];
                    let empty = MerkleTree::new().root().to_be_bytes();
                    MerkleRootRingBuffer::init_in_slice(&mut roots, empty).unwrap();
                    for n in 1..=self.effects.len() {
                        let root = root_after(&self.effects[..n]);
                        MerkleRootRingBuffer::push_root_in_slice(&mut roots, root).unwrap();
                    }
                    serde_json::json!({"value": {"data": [BASE64_STD.encode(roots), "base64"]}})
                }
                "getLatestBlockhash" => {
                    let bh = bs58::encode([7u8; 32]).into_string();
                    serde_json::json!({"value": {"blockhash": bh}})
                }
                "sendTransaction" => {
                    let wire = BASE64_STD.decode(params[0].as_str().unwrap()).unwrap();
                    self.sent.push(wire);
                    serde_json::json!("sig")
                }
                m => panic!("unexpected {m}"),
            }
        }

        async fn serve(self) -> (Arc<Mutex<Self>>, wiremock::MockServer, SolanaL1Client) {
            use wiremock::{matchers::method, Mock, MockServer, Request, ResponseTemplate};
            let chain = Arc::new(Mutex::new(self));
            let state = chain.clone();
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(move |req: &Request| {
                    let mut chain = state.lock().unwrap();
                    if chain.down {
                        return ResponseTemplate::new(503);
                    }
                    let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let refuse = chain.fetch_limit.is_some_and(|most| chain.fetched >= most);
                    if refuse && v["method"] == "getTransaction" {
                        return ResponseTemplate::new(429);
                    }
                    let result = chain.answer(&v);
                    ResponseTemplate::new(200).set_body_json(
                        serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result}),
                    )
                })
                .mount(&server)
                .await;
            let client = SolanaL1Client::new(server.uri()).unwrap();
            (chain, server, client)
        }
    }

    fn tx_json(wire: &[u8]) -> serde_json::Value {
        let tx = pipe_privacy_ring::solana_l1::decode_legacy_solana_tx(wire).unwrap();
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

    fn edge() -> PrivacyEdgeState {
        let st = PrivacyEdgeState::new(
            PROGRAM,
            Arc::new(SigningKey::from_bytes(&[9; 32])),
            "http://127.0.0.1:1".to_string(),
            pipe_privacy_ring::ceremony::devnet_verifying_key().clone(),
            true,
        )
        .unwrap();
        st.set_l1_confirmed_only_mode(true);
        st
    }

    fn bundle(fx: &TransactEffects, fill: u8) -> NoteBundle {
        NoteBundle {
            first_nullifier: fx.nullifiers[0],
            note_version: 1,
            bytes: vec![fill; DEFAULT_N_OUT * ENCRYPTED_NOTE_WIRE_LEN],
        }
    }

    /// The ciphertexts of `bundle` as this PoP receives them with an envelope.
    fn staged(fx: &TransactEffects, bundle: &NoteBundle, expiry: u64) -> Vec<StagedEncryptedNote> {
        (0..DEFAULT_N_OUT)
            .map(|i| {
                let note = split_note(bundle, i).unwrap();
                let cm = hex::encode(fx.out_commitments[i]);
                let mut note = StagedEncryptedNote::new(cm, note, expiry);
                note.submitted = true;
                note
            })
            .collect()
    }

    /// As after accepting an envelope and broadcasting it.
    fn accept(st: &PrivacyEdgeState, fx: &TransactEffects, bundle: &NoteBundle, expiry: u64) {
        let notes = staged(fx, bundle, expiry);
        st.journal_notes(&notes).unwrap();
        let mut g = st.inner.lock().unwrap();
        notes.into_iter().for_each(|n| g.remember_note(n));
        g.pending_nullifiers.extend(fx.nullifiers);
        g.pending_txs.insert(
            fx.nullifiers[0],
            PendingTransaction {
                nullifiers: fx.nullifiers,
                expiry_slot: expiry,
                attempts: 0,
                sent: None,
                first_sent: Some(1),
            },
        );
    }

    async fn sync(st: &PrivacyEdgeState, client: &SolanaL1Client) {
        st.sync_from_l1_once(client).await.unwrap();
        st.sync_note_board(client).await.unwrap();
    }

    fn served(st: &PrivacyEdgeState, transfer: usize) -> (String, bool) {
        let g = st.inner.lock().unwrap();
        let n = &g.notes[transfer * DEFAULT_N_OUT + 1];
        (n.epk_hex[..2].to_string(), n.provisional)
    }

    /// First byte of every ciphertext served for a transfer, in order.
    fn candidates(st: &PrivacyEdgeState, transfer: usize) -> Vec<String> {
        let g = st.inner.lock().unwrap();
        let n = &g.notes[transfer * DEFAULT_N_OUT + 1];
        let all = std::iter::once(n.ciphertext()).chain(n.alternates.iter().cloned());
        all.map(|c| c.epk_hex[..2].to_string()).collect()
    }

    /// `ring_tx_json` pays with this key.
    fn relayer() -> SigningKey {
        SigningKey::from_bytes(&[3; 32])
    }

    #[tokio::test]
    async fn garbage_notes_never_displace_genuine_ones() {
        let stranger = SigningKey::from_bytes(&[4; 32]);
        let (a, b) = (fx(1), fx(2));
        let mut chain = MockChain::default();
        chain.transfer(a);
        chain.transfer(b);
        chain.publish(&stranger, &bundle(&a, 0xEE));
        chain.publish(&stranger, &bundle(&b, 0xEE));
        let (chain, _server, client) = chain.serve().await;
        let st = edge();
        // `b` was broadcast by this PoP, so it knows the real ciphertexts.
        accept(&st, &b, &bundle(&b, 0x22), 100);
        // Somebody copied `a` from the chain and sent it here with garbage. It is never broadcast.
        accept(&st, &a, &bundle(&a, 0xDD), 100);
        let copied = &a.nullifiers[0];
        let forget = |t: &mut PendingTransaction| t.first_sent = None;
        st.inner
            .lock()
            .unwrap()
            .pending_txs
            .entry(*copied)
            .and_modify(forget);
        sync(&st, &client).await;
        assert_eq!(candidates(&st, 0), ["dd", "ee"]);
        assert_eq!(candidates(&st, 1), ["22", "ee"]);
        assert!(served(&st, 0).1 && served(&st, 1).1);
        // The relayer that paid for `a` publishes the real ones. Later garbage changes nothing.
        {
            let mut c = chain.lock().unwrap();
            c.publish(&relayer(), &bundle(&a, 0x11));
            c.publish(&stranger, &bundle(&a, 0xEE));
        }
        sync(&st, &client).await;
        assert_eq!(candidates(&st, 0), ["11", "ee", "dd"]);
        assert_eq!(served(&st, 0), ("11".into(), false));

        // A PoP that starts from nothing finds the same notes, except `b`'s, which are not
        // published yet. This one then publishes them, and only them, and the new one catches up.
        let fresh = edge();
        sync(&fresh, &client).await;
        assert_eq!(served(&fresh, 0), ("11".into(), false));
        assert_eq!(served(&fresh, 1), ("ee".into(), true));
        assert_eq!(fresh.publish_notes_to_l1(&client, &relayer()).await, Ok(0));
        assert_eq!(st.publish_notes_to_l1(&client, &relayer()).await, Ok(2));
        assert_eq!(st.publish_notes_to_l1(&client, &relayer()).await, Ok(0));
        {
            let mut c = chain.lock().unwrap();
            for wire in std::mem::take(&mut c.sent) {
                c.land(&wire);
            }
            assert_eq!(
                c.commitments_asked.iter().collect::<Vec<_>>(),
                ["finalized"]
            );
        }
        sync(&fresh, &client).await;
        sync(&st, &client).await;
        assert_eq!(served(&fresh, 1), ("22".into(), false));
        let done = |t: &TransferNotes| t.published;
        assert!(st.inner.lock().unwrap().transfers.values().all(done));
    }

    #[tokio::test]
    async fn a_front_runner_cannot_replace_the_genuine_notes() {
        // Whoever sees the transfer early can pay for it, and so becomes its fee payer.
        let front_runner = relayer();
        let a = fx(1);
        let mut chain = MockChain::default();
        chain.transfer(a);
        chain.publish(&front_runner, &bundle(&a, 0xEE));
        let (chain, _server, client) = chain.serve().await;
        let (st, other) = (edge(), edge());
        accept(&st, &a, &bundle(&a, 0x11), 100);
        sync(&st, &client).await;
        assert_eq!(candidates(&st, 0), ["11", "ee"]);
        // The PoP the sender chose still publishes, and others then serve both.
        let ours = SigningKey::from_bytes(&[5; 32]);
        assert_eq!(st.publish_notes_to_l1(&client, &ours).await, Ok(2));
        {
            let mut c = chain.lock().unwrap();
            for wire in std::mem::take(&mut c.sent) {
                c.land(&wire);
            }
        }
        sync(&other, &client).await;
        assert_eq!(candidates(&other, 0), ["ee", "11"]);
        // Wallets are told to look again while a transfer is this young.
        let first = |st: &PrivacyEdgeState| st.build_note_bucket(0).notes[1].provisional;
        assert!(first(&other));
        chain.lock().unwrap().slot += RECENT_TRANSFER_SLOTS;
        sync(&other, &client).await;
        assert!(!first(&other));
    }

    #[tokio::test]
    async fn a_crowded_note_stays_doubtful() {
        let a = fx(1);
        let mut chain = MockChain::default();
        chain.transfer(a);
        for i in 0..6u8 {
            let stranger = SigningKey::from_bytes(&[0x40 + i; 32]);
            chain.publish(&stranger, &bundle(&a, 0xE0 + i));
        }
        let (chain, _server, client) = chain.serve().await;
        let st = edge();
        sync(&st, &client).await;
        assert_eq!(candidates(&st, 0), ["e0", "e1", "e2", "e3"]);
        // There is still room for the fee payer's, but another one was dropped.
        chain.lock().unwrap().publish(&relayer(), &bundle(&a, 0x11));
        chain.lock().unwrap().slot += RECENT_TRANSFER_SLOTS;
        sync(&st, &client).await;
        assert_eq!(candidates(&st, 0), ["11", "e1", "e2", "e3", "e0"]);
        let note = &st.build_note_bucket(0).notes[1];
        assert!(note.crowded_slot > 0 && note.provisional);
    }

    #[tokio::test]
    async fn transfers_newer_than_the_checked_slot_wait() {
        // Behind a load balancer, one node may list what another has not seen yet.
        let mut chain = MockChain::default();
        chain.transfer(fx(1));
        chain.transfer(fx(2));
        chain.slot -= 1;
        let (chain, _server, client) = chain.serve().await;
        let st = edge();
        let first = st.sync_from_l1_once(&client).await.unwrap();
        assert!(first.caught_up && !first.complete);
        assert_eq!(st.current_root(), root_after(&[fx(1)]));
        chain.lock().unwrap().slot += 1;
        assert!(st.sync_from_l1_once(&client).await.unwrap().complete);
        assert_eq!(st.current_root(), root_after(&[fx(1), fx(2)]));
        assert_eq!(st.inner.lock().unwrap().current_slot, 2);
    }

    #[tokio::test]
    async fn spam_is_not_fetched_and_a_short_history_is_noticed() {
        let mut chain = MockChain::default();
        (0..300).for_each(|_| chain.spam(false));
        let (chain, _server, client) = chain.serve().await;
        let st = edge();
        assert!(st.sync_from_l1_once(&client).await.unwrap().complete);
        assert_eq!(chain.lock().unwrap().fetched, 0, "no transfer yet");
        {
            let mut c = chain.lock().unwrap();
            c.transfer(fx(1));
            (0..20).for_each(|i| c.spam(i % 2 == 0));
        }
        assert!(st.sync_from_l1_once(&client).await.unwrap().complete);
        // The transfer, and what was requested along with it before it arrived: at most the 10
        // that did not fail.
        let fetched = chain.lock().unwrap().fetched;
        assert!((1..=11).contains(&fetched), "{fetched}");
        chain.lock().unwrap().spam(false);
        assert!(st.sync_from_l1_once(&client).await.unwrap().complete);
        assert_eq!(chain.lock().unwrap().fetched, fetched);

        // The newest transfer is on chain, but the node does not list it.
        let before = st.inner.lock().unwrap().current_slot;
        let newest = {
            let mut c = chain.lock().unwrap();
            c.transfer(fx(2));
            let newest = c.ring.last().unwrap().0.clone();
            c.omit.insert(newest.clone());
            newest
        };
        let report = st.sync_from_l1_once(&client).await.unwrap();
        assert!(!report.complete && !st.capability().l1_index_current);
        assert_eq!(st.inner.lock().unwrap().current_slot, before);
        // Listed a little later, it is picked up without a rebuild.
        chain.lock().unwrap().omit.remove(&newest);
        assert!(st.sync_from_l1_once(&client).await.unwrap().complete);
        assert_eq!(st.current_root(), root_after(&[fx(1), fx(2)]));

        // A node that has pruned everything is not mistaken for an empty ring.
        let pruned = {
            let mut c = chain.lock().unwrap();
            c.omit = c.ring.iter().map(|t| t.0.clone()).collect();
            edge()
        };
        assert!(!pruned.sync_from_l1_once(&client).await.unwrap().complete);
        assert!(!pruned.capability().l1_index_current);
        assert_eq!(
            pruned.inner.lock().unwrap().current_slot,
            1,
            "as at the start"
        );
        chain.lock().unwrap().slot += REBUILD_BACKOFF_SLOTS;
        let err = pruned.sync_from_l1_once(&client).await.unwrap_err();
        assert!(err.contains("lists 0 of 8 leaves"), "{err}");
    }

    #[tokio::test]
    async fn one_transaction_per_slot_does_not_stop_the_index() {
        // Whenever the PoP asks, the only news is newer than the slot it asked about.
        let mut chain = MockChain {
            spam_after_slot: true,
            ..MockChain::default()
        };
        chain.transfer(fx(1));
        let (chain, _server, client) = chain.serve().await;
        let st = edge();
        for _ in 0..5 {
            let slot = chain.lock().unwrap().slot;
            assert!(st.sync_from_l1_once(&client).await.unwrap().complete);
            assert_eq!(st.inner.lock().unwrap().current_slot, slot);
        }
        assert_eq!(chain.lock().unwrap().fetched, 1);
    }

    #[tokio::test]
    async fn spam_costs_time_only_around_a_transfer() {
        let (chain, _server, client) = MockChain::default().serve().await;
        let st = edge();
        // While transactions cannot be fetched, a backlog builds up: spam with one transfer in it,
        // then only spam, then again some with a transfer.
        chain.lock().unwrap().fetch_limit = Some(0);
        for (before, transfer, after) in [(5, Some(1), 5), (300, None, 300), (4, Some(2), 9)] {
            {
                let mut c = chain.lock().unwrap();
                (0..before).for_each(|_| c.spam(false));
                transfer.into_iter().for_each(|t| c.transfer(fx(t)));
                (0..after).for_each(|_| c.spam(false));
            }
            let round = st.sync_from_l1_once(&client).await.unwrap();
            assert!(round.fetch_error.is_some() && !round.complete);
        }
        assert_eq!(st.inner.lock().unwrap().current_slot, 1);
        // A node that answers three requests per round: progress is kept.
        let mut rounds = 0;
        loop {
            {
                let mut c = chain.lock().unwrap();
                c.fetch_limit = Some(c.fetched + 3);
            }
            rounds += 1;
            assert!(rounds < 30, "no progress");
            let done = st.sync_from_l1_once(&client).await;
            if done.is_ok_and(|r| r.complete && r.caught_up) {
                break;
            }
        }
        // At most those around the transfers and a few that were asked for at the same time, not
        // the 600 in between.
        let fetched = chain.lock().unwrap().fetched;
        assert!((2..100).contains(&fetched), "{fetched}");
        assert_eq!(st.current_root(), root_after(&[fx(1), fx(2)]));
        let slot = chain.lock().unwrap().slot;
        assert_eq!(st.inner.lock().unwrap().current_slot, slot);
    }

    #[tokio::test]
    async fn own_notes_are_trusted_after_a_restart_and_a_rebuild() {
        let dir = std::env::temp_dir().join(format!("pipe-privacy-sent-{}", std::process::id()));
        let path = dir.join("notes.jsonl");
        let _ = std::fs::remove_file(&path);
        let (a, b) = (fx(1), fx(2));
        let mut chain = MockChain {
            slot: 1_000,
            ..MockChain::default()
        };
        // Somebody else (`relayer()`) copied both transfers and got them in first, with garbage.
        for t in [a, b] {
            chain.transfer(t);
            chain.publish(&relayer(), &bundle(&t, 0xEE));
        }
        let (chain, _server, client) = chain.serve().await;
        let before = edge();
        before.set_note_journal_path(path.clone()).unwrap();
        accept(&before, &a, &bundle(&a, 0x11), 2_000);
        before.journal_broadcast(&a.nullifiers[0], 2_000);
        accept(&before, &b, &bundle(&b, 0x22), 2_000); // but it never got to broadcast this one
        drop(before);

        let st = edge();
        st.set_note_journal_path(path.clone()).unwrap();
        let key = SigningKey::from_bytes(&[8; 32]);
        for rebuilt in [false, true] {
            if rebuilt {
                let mut g = st.inner.lock().unwrap();
                g.l1_started = false;
                g.l1_listed_until = None;
            }
            st.sync_from_l1_once(&client).await.unwrap();
            // The notes may be on chain already, so not before reading what is there.
            assert_eq!(st.publish_notes_to_l1(&client, &key).await.unwrap(), 0);
            st.sync_note_board(&client).await.unwrap();
            assert_eq!(candidates(&st, 0), ["11", "ee"]);
            assert!(st.build_note_bucket(0).notes[1].submitted_here);
            assert_eq!(candidates(&st, 1), ["ee", "22"]);
            assert!(!st.build_note_bucket(0).notes[DEFAULT_N_OUT + 1].submitted_here);
            // The record outlives compaction while the genuine notes are not on chain.
            st.compact_note_journal(0).unwrap();
            let raw = std::fs::read_to_string(&path).unwrap();
            assert!(raw.contains(&hex::encode(a.nullifiers[0])));
        }
        assert!(st.publish_notes_to_l1(&client, &key).await.unwrap() > 0);
        {
            let mut c = chain.lock().unwrap();
            let sent = std::mem::take(&mut c.sent);
            sent.iter().for_each(|wire| c.land(wire));
        }
        sync(&st, &client).await;
        // Now they are, and nothing needs to be kept. (Stale lines, so that it is worth compacting.)
        (0..40).for_each(|_| st.journal_broadcast(&[0xFF; 32], 1));
        st.compact_note_journal(0).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(&hex::encode(a.nullifiers[0])));
        assert!(st.inner.lock().unwrap().broadcast.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_lagging_node_does_not_cost_the_index() {
        let mut chain = MockChain::default();
        chain.transfer(fx(1));
        chain.transfer(fx(2));
        let (chain, _server, client) = chain.serve().await;
        let st = edge();
        sync(&st, &client).await;
        let root = st.current_root();
        let newest = {
            let mut c = chain.lock().unwrap();
            c.slot -= 1;
            c.effects.pop().unwrap()
        };
        let err = st.sync_from_l1_once(&client).await.unwrap_err();
        assert!(err.contains("reports 4 leaves after 8"), "{err}");
        assert_eq!(st.current_root(), root);
        {
            let mut c = chain.lock().unwrap();
            c.slot += 1;
            c.effects.push(newest);
        }
        assert!(st.sync_from_l1_once(&client).await.unwrap().complete);
    }

    #[test]
    fn garbage_never_becomes_the_pops_own() {
        // This PoP paid for the transfer but lost its notes, and knows only what strangers offer.
        let a = fx(1);
        let settled = at(1, a);
        let st = edge();
        let mut g = st.inner.lock().unwrap();
        g.relayer = Some(settled.fee_payer);
        for _ in 0..2 {
            g.apply_settled(&settled);
            g.apply_bundle(1, &[0x40; 32], &bundle(&a, 0xEE));
            assert!(!g.transfers[&a.nullifiers[0]].ours);
            assert!(!g.notes[1].is_unknown() && !g.notes[1].submitted_here);
            assert!(g.notes[1].provisional);
            g.reset_tree();
        }
    }

    #[test]
    fn a_peer_vouches_for_what_was_submitted_there() {
        let a = fx(1);
        let settled = at(1, a);
        let peer = edge();
        accept(&peer, &a, &bundle(&a, 0x11), 2_000);
        let st = edge();
        for e in [&peer, &st] {
            let mut g = e.inner.lock().unwrap();
            g.apply_settled(&settled);
            // Strangers' garbage, more than there is room for.
            for i in 0..6u8 {
                g.apply_bundle(1, &[0x40 + i; 32], &bundle(&a, 0xE0 + i));
            }
        }
        let served = peer.build_note_bucket(0).notes;
        assert!(served[1].submitted_here && served[1].provisional && served[1].crowded_slot == 0);
        assert!(
            !st.inner.lock().unwrap().missing_notes.is_empty(),
            "asks although it knows a version"
        );
        let mut answers = HashMap::new();
        st.fill_missing_notes(served, &mut answers);
        assert!(answers[&1].vouched && answers[&1].peers == 1);
        assert!(candidates(&st, 0).contains(&"11".to_string()));
    }

    #[test]
    fn minimum_relayer_fee_is_enforced() {
        use crate::privacy_l1::parse_min_relayer_fees;
        let mint = bs58::encode([7u8; 32]).into_string();
        let fees = parse_min_relayer_fees(&format!("{mint}:25, ")).unwrap();
        assert_eq!(fees, [([7; 32], 25)]);
        assert!(parse_min_relayer_fees(&mint).is_err());
        assert!(parse_min_relayer_fees("abc:5").is_err());
        let mut st = edge();
        let data = ring_tx_ix(&fx(1));
        assert!(st.check_relayer_fee(&data).is_ok(), "no minimum set");
        st.l1_config.min_relayer_fees = fees;
        let paying = |mint: [u8; 32], fee: u64| {
            let mut ix = data;
            ix.public_delta_asset = mint_to_asset_fr(&mint).to_be_bytes();
            ix.relayer_fee = Fr::from_u64(fee).to_be_bytes();
            ix
        };
        assert!(st.check_relayer_fee(&data).is_err());
        assert!(st.check_relayer_fee(&paying([7; 32], 24)).is_err());
        assert!(st.check_relayer_fee(&paying([8; 32], 99)).is_err());
        assert!(st.check_relayer_fee(&paying([7; 32], 25)).is_ok());
    }

    #[tokio::test]
    async fn journal_keeps_only_what_the_chain_does_not_have() {
        let dir = std::env::temp_dir().join(format!("pipe-privacy-journal-{}", std::process::id()));
        let path = dir.join("notes.jsonl");
        let _ = std::fs::remove_file(&path);
        let (published, unpublished, failed, waiting) = (fx(1), fx(2), fx(3), fx(4));
        let mut chain = MockChain {
            slot: 1_000,
            ..MockChain::default()
        };
        chain.transfer(published);
        chain.transfer(unpublished);
        chain.publish(&relayer(), &bundle(&published, 0x11));
        let (_chain, _server, client) = chain.serve().await;
        let st = edge();
        st.set_note_journal_path(path.clone()).unwrap();
        for (t, fill, expiry) in [
            (published, 0x11, 2_000),
            (unpublished, 0x22, 2_000),
            (failed, 0x33, 500),
            (waiting, 0x44, 2_000),
        ] {
            accept(&st, &t, &bundle(&t, fill), expiry);
            accept(&st, &t, &bundle(&t, fill), expiry); // sent twice
        }
        let lines = || std::fs::read_to_string(&path).unwrap();
        let count = |raw: &str| raw.lines().filter(|l| !l.is_empty()).count();
        assert_eq!(count(&lines()), 4 * 2 * DEFAULT_N_OUT);
        // Not before everything has been read from L1.
        st.compact_note_journal(0).unwrap();
        assert_eq!(count(&lines()), 4 * 2 * DEFAULT_N_OUT);
        sync(&st, &client).await;
        assert_eq!(
            count(&lines()),
            4 * 2 * DEFAULT_N_OUT,
            "below the threshold"
        );
        st.compact_note_journal(0).unwrap();
        let raw = lines();
        assert_eq!(count(&raw), 2 * DEFAULT_N_OUT);
        for (t, kept) in [
            (published, false),
            (unpublished, true),
            (failed, false),
            (waiting, true),
        ] {
            assert_eq!(raw.contains(&hex::encode(t.out_commitments[2])), kept);
        }
        // After a restart the kept ciphertexts are served again.
        let restarted = edge();
        restarted.set_note_journal_path(path.clone()).unwrap();
        sync(&restarted, &client).await;
        assert_eq!(served(&restarted, 0), ("11".into(), false));
        // Provisional: it cannot know any more that this is the submitted version.
        assert_eq!(served(&restarted, 1), ("22".into(), true));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn outages_and_gaps_in_rpc_history_are_survived() {
        let (a, b, c) = (fx(1), fx(2), fx(3));
        let mut chain = MockChain {
            slot: 1_000,
            ..MockChain::default()
        };
        chain.transfer(a);
        let (chain, _server, client) = chain.serve().await;
        let st = edge();
        sync(&st, &client).await;
        let root = st.current_root();

        chain.lock().unwrap().down = true;
        assert!(st.sync_from_l1_once(&client).await.is_err());
        assert_eq!(st.current_root(), root, "an outage changes nothing");
        {
            let mut chain = chain.lock().unwrap();
            chain.down = false;
            chain.transfer(b);
            chain.transfer(c);
            chain.omit.insert("T1".into());
        }
        // The node forgot `b`. Appending `c` alone would give everybody invalid Merkle paths.
        let err = st.sync_from_l1_once(&client).await.unwrap_err();
        assert!(err.contains("do not match"), "{err}");
        assert_eq!(st.current_root(), root);
        assert!(!st.capability().l1_index_current);
        {
            let mut chain = chain.lock().unwrap();
            chain.omit.clear();
            chain.slot += REBUILD_BACKOFF_SLOTS;
        }
        sync(&st, &client).await;
        assert_eq!(st.current_root(), root_after(&[a, b, c]));
        assert!(st.capability().l1_index_current);
        assert!(st.is_nullifier_spent(&b.nullifiers[0]));
    }

    #[tokio::test]
    async fn an_exit_says_when_solana_stands_still() {
        let mut chain = MockChain::default();
        chain.transfer(fx(1));
        let (chain, _server, client) = chain.serve().await;
        let mut st = edge();
        st.l1_client = Some(client.clone());
        let long_ago = || Instant::now().checked_sub(2 * L1_STALLED_AFTER).unwrap();
        let wait = |st: &PrivacyEdgeState| st.inner.lock().unwrap().l1_finalized.1 = long_ago();
        assert!(!st.capability().l1_stalled, "it has only just started");
        wait(&st);
        assert!(st.capability().l1_stalled, "the node never answered");
        sync(&st, &client).await;
        assert!(!st.capability().l1_stalled);

        // The node answers, but with the same slot as before.
        wait(&st);
        sync(&st, &client).await;
        assert!(st.capability().l1_stalled);
        assert!(st.capability().l1_index_current, "what it serves is right");
        chain.lock().unwrap().slot += 1;
        sync(&st, &client).await;
        assert!(!st.capability().l1_stalled);

        // The node is gone.
        chain.lock().unwrap().down = true;
        wait(&st);
        assert!(st.sync_from_l1_once(&client).await.is_err());
        assert!(st.capability().l1_stalled);

        // A PoP without a node has nothing that could stand still.
        st.l1_client = None;
        assert!(!st.capability().l1_stalled);
    }
}
