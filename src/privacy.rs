//! Isolated `pipe privacy` CLI subcommands.
//!
//! Strict privacy & credential isolation:
//! - Stores encrypted state ONLY under `PIPE_PRIVACY_DATA_DIR` (default `<local_data_dir>/pipe/privacy`)
//!   using `CRYPTO_FORMAT.md` `PIPEENC2` authenticated streaming encryption.
//! - NEVER reads, loads, logs, or attaches Pipe login sessions, S3 keys, billing headers,
//!   profile config, or the OS keyring lock.
//! - All proving, dummy padding, encryption, and trial decryption execute strictly locally.

mod admin;
mod chain;

use crate::output;
use anyhow::{anyhow, bail, ensure, Context, Result};
use clap::{Args, Subcommand};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use pipe_pq::mldsa::verify_mldsa65_hex;
use pipe_privacy_ring::{
    ceremony::{
        contribute_phase2, ensure_non_devnet_vk_for_mainnet, init_ceremony, init_phase2_from_ptau,
        load_pk_file_once_checked, load_vk_file, verify_ceremony_for_production,
        verify_ceremony_so_far, verify_ceremony_transcript, verify_pk_matches_vk,
        CeremonyKeyBundle, CeremonyTranscript, PowersOfTauSrs, TRANSCRIPT_FILE_NAME, VK_FILE_NAME,
    },
    encryption::{
        compute_note_bucket_digest, compute_nullifier_bucket_digest, note_bucket_sign_message,
        nullifier_bucket_sign_message, trial_decrypt_bucket_uniform,
        trial_decrypt_diversified_bucket_uniform, EncryptedNotePayload, HybridEncryptedNotePayload,
        NoteBucketDigestEntry, DIVERSIFIER_POOL_SIZE, NOTE_MEMO_LEN,
    },
    field::Fr,
    onion::{
        build_onion_packet_v2_with_policy, build_onion_packet_with_policy, MixNodeDescriptor,
        RouteDiversityPolicy, MAX_MIX_HOPS, MIN_MIX_HOPS,
    },
    prover::{
        mint_to_asset_fr, pubkey_to_fr, split_power_of_two_buckets, ClientProver, HybridOutputSpec,
        IncomingViewingKey, OutputSpec, OwnedNote, RecipientAddress, ShieldedKeypair,
    },
    store::{
        lock_wallet, resolve_privacy_data_dir, EdgeWitness, KnownEdge, KnownHop, PendingSpend,
        SettledSpend, ShieldedWalletState, StoredNote, DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        DEFAULT_RESTORE_WAIT_SLOTS, WALLET_FILE_NAME,
    },
    utxo::{compute_nullifier, utxo_hash, DenominationPolicy, MerkleTree, TxContext, Utxo},
    NOTE_SYNC_BUCKET_SIZE,
};
use rand::rngs::OsRng;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const DEFAULT_EDGE_URL: &str = "http://127.0.0.1:6882";
pub const DEFAULT_RING_PROGRAM_ID: [u8; 32] = [0x50u8; 32];
pub const DEFAULT_MIN_SPEND_DELAY_SECS: u64 = 60;
/// Do not pay through a hop on the strength of what it said longer ago than this. It makes new mix
/// keys when it restarts.
const MAX_HOP_AGE_SECS: u64 = 600;
/// Do not pay if the edge is this far behind Solana (10 to 20 minutes).
const MAX_EDGE_LAG_SLOTS: u64 = 3_000;
/// Warn before spending a note while fewer transfers than this happened after it was made. In
/// `scripts/privacy-pool-sim.py`, an observer links about 1 in 4 withdrawals of the deposited amount
/// after 100 transfers, and about 1 in 10 after 300.
pub const MIN_TRANSFERS_BEFORE_SPEND: u64 = 300;

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Initialize an isolated PIPEENC2-encrypted shielded wallet under PIPE_PRIVACY_DATA_DIR.
    Init(InitArgs),
    /// Restore a shielded wallet from backup seed with Link-or-Wait expiry protection.
    Restore(RestoreArgs),
    /// Manage auditable Phase-2 BN254 Groth16 multi-party ceremony keys.
    Ceremony(CeremonyArgs),
    /// Build or submit Solana L1 Privacy Ring initialization transactions (ring/VK/vault setup).
    Admin(AdminArgs),
    /// Shield public atoms locally into constant-shape (4, 4) UTXO commitments.
    Shield(ShieldArgs),
    /// Send a shielded transfer routed through 2-3 independent X25519MLKEM768 mix hops.
    Send(SendArgs),
    /// Unshield atoms to a Solana pubkey bound cryptographically via tx_binding_hash.
    Unshield(UnshieldArgs),
    /// Sync witness-signed Merkle roots, note buckets, and spent nullifier buckets locally.
    Sync(SyncArgs),
    /// Put encrypted notes of your own transfers on Solana, if the relayer has not done so.
    PublishNotes(PublishNotesArgs),
    /// Show locally decrypted unspent shielded balances (zero secrets leaked).
    Balance(BalanceArgs),
    /// Write the wallet's master seed to a new file: the backup that `restore --seed-file` reads.
    ExportSeed(ExportSeedArgs),
    /// Export a watch-only Incoming Viewing Key (pivk1...) and diversified ppriv2 addresses.
    ExportIvk(ExportIvkArgs),
    /// Import a watch-only Incoming Viewing Key (pivk1...) for scanning without spend authority.
    ImportIvk(ImportIvkArgs),
}

#[derive(Args, Debug)]
pub struct CeremonyArgs {
    #[command(subcommand)]
    pub action: CeremonyCommands,
}

#[derive(Subcommand, Debug)]
pub enum CeremonyCommands {
    /// Initialize a new Phase-2 BN254 Groth16 ceremony transcript and proving/verifying keys.
    Init {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "genesis")]
        contributor: String,
        /// Optional verified Phase-1 Powers-of-Tau SRS file (`.ptau` or `PPTAU001`).
        /// Required for production mainnet ceremonies so `(τ, α, β)` are never generated locally.
        #[arg(long, requires = "signing_key_file")]
        ptau_file: Option<PathBuf>,
        /// Key that signs your contribution; made if the file does not exist. Publish its public
        /// half, which this command prints, somewhere people know to be yours.
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
    },
    /// Append a pairing-verifiable Phase-2 contribution with fresh local randomness.
    Contribute {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value = "contributor")]
        contributor: String,
        /// The Phase-1 file the ceremony started from. Get it yourself and compare its hash with
        /// the published one. Required unless the ceremony is for a devnet.
        #[arg(long)]
        ptau_file: Option<PathBuf>,
        /// Key that signs your contribution, see `init`. Required unless it is for a devnet.
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
    },
    /// Verify the entire Phase-2 pairing chain and verifying-key digest.
    Verify {
        #[arg(long)]
        dir: PathBuf,
        /// Enforce production requirements: the key was made from `--ptau-file` and this program's
        /// circuit, and at least `--min-contributions` people signed a Phase-2 contribution.
        #[arg(long, requires = "ptau_file")]
        require_production: bool,
        /// The Phase-1 file the ceremony started from. Get it yourself and compare its hash with
        /// the published one: a ceremony made from another file can be forged by whoever made it.
        #[arg(long)]
        ptau_file: Option<PathBuf>,
        /// Minimum number of signed Phase-2 contributions when `--require-production` is set.
        #[arg(long, default_value_t = 2)]
        min_contributions: usize,
    },
}

#[derive(Args, Debug)]
pub struct CommonArgs {
    /// Isolated privacy state directory (never touches Pipe login/keyring).
    #[arg(long, env = "PIPE_PRIVACY_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    /// Read wallet passphrase from a private file instead of env or terminal prompt.
    #[arg(long)]
    pub passphrase_file: Option<PathBuf>,
    /// Override ring program ID (64 lowercase hex chars or base58).
    #[arg(long, env = "PIPE_PRIVACY_PROGRAM_ID")]
    pub program_id: Option<String>,
    /// Optional pinned Groth16 verifying key file (`vk.json`).
    #[arg(long, env = "PIPE_PRIVACY_VK_FILE")]
    pub vk_file: Option<PathBuf>,
    /// Optional pinned Groth16 proving key file (`pk.ark`).
    #[arg(long, env = "PIPE_PRIVACY_PK_FILE")]
    pub pk_file: Option<PathBuf>,
    /// Target network policy (`devnet` or `mainnet`; mainnet rejects devnet VK).
    #[arg(long, env = "PIPE_PRIVACY_NETWORK", default_value = "devnet")]
    pub network: String,
    /// Optional pinned Ed25519 witness public key (64 hex chars).
    #[arg(long, env = "PIPE_PRIVACY_WITNESS_ED25519")]
    pub witness_ed25519_pubkey: Option<String>,
    /// Optional pinned FIPS 204 ML-DSA-65 witness public key (3904 hex chars).
    #[arg(long, env = "PIPE_PRIVACY_WITNESS_MLDSA65")]
    pub witness_mldsa65_pubkey: Option<String>,
    /// Optional multi-operator t-of-n witness quorum config JSON file for cross-checking `/roots`.
    #[arg(long, env = "PIPE_PRIVACY_WITNESS_QUORUM_FILE")]
    pub witness_quorum_file: Option<PathBuf>,
    /// Optional Solana L1 JSON-RPC URL to cross-check the Merkle root against the on-chain root buffer.
    #[arg(long, env = "PIPE_PRIVACY_L1_RPC_URL")]
    pub l1_rpc_url: Option<String>,
    /// Second Solana RPC URL, of another operator. One node alone could hide recent payments or
    /// invent some; whatever the two do not agree on is then refused.
    #[arg(long, env = "PIPE_PRIVACY_L1_CHECK_RPC_URL", requires = "l1_rpc_url")]
    pub l1_check_rpc_url: Option<String>,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Overwrite an existing encrypted privacy wallet.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct RestoreArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// 64-char hex master seed (for scripted recovery; prefer --seed-file).
    #[arg(long)]
    pub seed_hex: Option<String>,
    /// File containing the 64-char hex master seed.
    #[arg(long)]
    pub seed_file: Option<PathBuf>,
    /// Privacy Edge PoP base URL to fetch current head slot.
    #[arg(long, env = "PIPE_PRIVACY_EDGE_URL", default_value = DEFAULT_EDGE_URL)]
    pub edge_url: String,
    /// Slots to wait before spending recovered notes (Link-or-Wait safety bound).
    #[arg(long, default_value_t = DEFAULT_RESTORE_WAIT_SLOTS)]
    pub wait_slots: u64,
    /// Recover all notes from Solana itself (`--l1-rpc-url`), without any Edge PoP.
    #[arg(long)]
    pub from_l1: bool,
    /// Overwrite an existing encrypted privacy wallet.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct AdminArgs {
    #[command(subcommand)]
    pub action: admin::AdminCommands,
}

#[derive(Args, Debug)]
pub struct ShieldArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Amount in base atoms to shield.
    #[arg(long)]
    pub amount: u64,
    /// Mint address (base58 Solana pubkey or 64-char hex).
    #[arg(long, default_value = "11111111111111111111111111111111")]
    pub mint: String,
    /// Token program (`spl-token`, `token-2022`, or base58/hex program ID).
    #[arg(long, default_value = "spl-token")]
    pub token_program: String,
    /// Privacy Edge PoP base URL (port 6882).
    #[arg(long, env = "PIPE_PRIVACY_EDGE_URL", default_value = DEFAULT_EDGE_URL)]
    pub edge_url: String,
    /// Submit the padded hybrid PQ PRV2 envelope to the Edge relay endpoint.
    #[arg(long)]
    pub submit: bool,
    /// Isolated depositor Solana payer keypair file for direct non-custodial L1 shield submission.
    #[arg(long, env = "PIPE_PRIVACY_PAYER_KEYPAIR")]
    pub payer_keypair: Option<PathBuf>,
    /// Solana priority fee (micro-lamports/CU) for direct L1 shield submission.
    #[arg(long, default_value_t = 1_000)]
    pub priority_fee_microlamports: u64,
    /// Optional expiry slot bound into tx_binding_hash (defaults to 450 to 600 slots ahead, rounded).
    #[arg(long)]
    pub expiry_slot: Option<u64>,
    /// Allow expiry slots farther ahead than DEFAULT_MAX_EXPIRY_SLOT_DELTA.
    #[arg(long)]
    pub allow_long_expiry: bool,
    /// Allow non-power-of-two shield amounts (weakens denomination-bucket anonymity).
    #[arg(long)]
    pub allow_non_power_of_two: bool,
}

#[derive(Args, Debug)]
pub struct SendArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Recipient shielded address (`ppriv2...` hybrid PQ or legacy `ppriv1...`).
    #[arg(long)]
    pub to: String,
    /// Amount in base atoms to transfer privately.
    #[arg(long)]
    pub amount: u64,
    /// Mint address (base58 Solana pubkey or 64-char hex).
    #[arg(long, default_value = "11111111111111111111111111111111")]
    pub mint: String,
    /// Token program (`spl-token`, `token-2022`, or base58/hex program ID).
    #[arg(long, default_value = "spl-token")]
    pub token_program: String,
    /// Number of mix hops (2 or 3; entry PoP never signs L1 fee-payer tx directly).
    #[arg(long, default_value_t = 3)]
    pub hops: usize,
    /// Relayer fee in base atoms bound into tx_binding_hash.
    #[arg(long, default_value_t = 0)]
    pub relayer_fee: u64,
    /// Distinct Edge PoP base URLs for multi-hop route (repeat 2-3 times).
    #[arg(long = "hop-url")]
    pub hop_urls: Vec<String>,
    /// Primary entry Edge PoP base URL (used for root/witness sync).
    #[arg(long, env = "PIPE_PRIVACY_EDGE_URL", default_value = DEFAULT_EDGE_URL)]
    pub edge_url: String,
    /// Submit the 16384-byte onion packet to the entry Edge PoP `/_pipe/privacy/v1/onion`.
    #[arg(long)]
    pub submit: bool,
    /// Optional expiry slot bound into tx_binding_hash (defaults to 450 to 600 slots ahead, rounded).
    #[arg(long)]
    pub expiry_slot: Option<u64>,
    /// Allow expiry slots farther ahead than DEFAULT_MAX_EXPIRY_SLOT_DELTA.
    #[arg(long)]
    pub allow_long_expiry: bool,
    /// Minimum delay in seconds after note discovery before spending (timing-correlation guard).
    #[arg(long, default_value_t = DEFAULT_MIN_SPEND_DELAY_SECS)]
    pub min_spend_delay_secs: u64,
    /// Bypass the shield-to-spend timing-correlation guard.
    #[arg(long)]
    pub force_immediate_spend: bool,
    /// Bypass the post-restore Link-or-Wait delay guard (risks double-pay if prior spend lands).
    #[arg(long)]
    pub force_post_restore_spend: bool,
    /// Allow loopback HTTP mix hops for local testing (still enforces distinct operators & keys).
    #[arg(long)]
    pub allow_local_mix: bool,
}

#[derive(Args, Debug)]
pub struct UnshieldArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Destination Solana public key (base58 or 64-char hex).
    #[arg(long)]
    pub to: String,
    /// Amount in base atoms to unshield.
    #[arg(long)]
    pub amount: u64,
    /// Mint address (base58 Solana pubkey or 64-char hex).
    #[arg(long, default_value = "11111111111111111111111111111111")]
    pub mint: String,
    /// Token program (`spl-token`, `token-2022`, or base58/hex program ID).
    #[arg(long, default_value = "spl-token")]
    pub token_program: String,
    /// Number of mix hops (2 or 3).
    #[arg(long, default_value_t = 3)]
    pub hops: usize,
    /// Relayer fee in base atoms bound into tx_binding_hash.
    #[arg(long, default_value_t = 0)]
    pub relayer_fee: u64,
    /// Distinct Edge PoP base URLs for multi-hop route (repeat 2-3 times).
    #[arg(long = "hop-url")]
    pub hop_urls: Vec<String>,
    /// Primary entry Edge PoP base URL (used for root/witness sync).
    #[arg(long, env = "PIPE_PRIVACY_EDGE_URL", default_value = DEFAULT_EDGE_URL)]
    pub edge_url: String,
    /// Submit the 16384-byte onion packet to the entry Edge PoP.
    #[arg(long)]
    pub submit: bool,
    /// Optional expiry slot bound into tx_binding_hash (defaults to 450 to 600 slots ahead, rounded).
    #[arg(long)]
    pub expiry_slot: Option<u64>,
    /// Allow expiry slots farther ahead than DEFAULT_MAX_EXPIRY_SLOT_DELTA.
    #[arg(long)]
    pub allow_long_expiry: bool,
    /// Allow non-power-of-two unshield amounts (weakens withdrawal-amount anonymity).
    #[arg(long)]
    pub allow_non_power_of_two: bool,
    /// Minimum delay in seconds after note discovery before spending (timing-correlation guard).
    #[arg(long, default_value_t = DEFAULT_MIN_SPEND_DELAY_SECS)]
    pub min_spend_delay_secs: u64,
    /// Bypass the shield-to-spend timing-correlation guard.
    #[arg(long)]
    pub force_immediate_spend: bool,
    /// Bypass the post-restore Link-or-Wait delay guard (risks double-pay if prior spend lands).
    #[arg(long)]
    pub force_post_restore_spend: bool,
    /// Allow loopback HTTP mix hops for local testing (still enforces distinct operators & keys).
    #[arg(long)]
    pub allow_local_mix: bool,
}

#[derive(Args, Debug)]
pub struct PublishNotesArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Solana keypair file that pays the fees. It becomes publicly linked to these transfers, so
    /// use one that is not linked to you.
    #[arg(long, env = "PIPE_PRIVACY_PAYER_KEYPAIR")]
    pub payer_keypair: PathBuf,
    /// Solana priority fee (micro-lamports/CU).
    #[arg(long, default_value_t = 1_000)]
    pub priority_fee_microlamports: u64,
}

#[derive(Args, Debug)]
pub struct SyncArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Read everything from Solana itself (`--l1-rpc-url`) instead of from an Edge PoP. Finds notes
    /// an Edge PoP lost or hides, and forgets transfers that provably failed.
    #[arg(long)]
    pub from_l1: bool,
    /// Privacy Edge PoP base URL (port 6882).
    #[arg(long, env = "PIPE_PRIVACY_EDGE_URL", default_value = DEFAULT_EDGE_URL)]
    pub edge_url: String,
    /// Mix hop you intend to pay through (repeatable). The wallet asks it for its keys now, so that
    /// it need not do so right before a payment. Hops used before are asked at every sync.
    #[arg(long = "hop-url")]
    pub hop_urls: Vec<String>,
}

#[derive(Args, Debug)]
pub struct BalanceArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Optional mint filter (base58 or 64-char hex).
    #[arg(long)]
    pub mint: Option<String>,
}

#[derive(Args, Debug)]
pub struct ExportSeedArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// File to create. Whoever reads it can spend everything in this wallet, so move it to a place
    /// that is offline and safe.
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Args, Debug)]
pub struct ExportIvkArgs {
    #[command(flatten)]
    pub common: CommonArgs,
}

#[derive(Args, Debug)]
pub struct ImportIvkArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Watch-only Incoming Viewing Key (`pivk1...`).
    #[arg(long)]
    pub ivk: String,
    /// Overwrite an existing encrypted privacy wallet.
    #[arg(long)]
    pub force: bool,
}

fn read_passphrase(common: &CommonArgs) -> Result<Zeroizing<String>> {
    if let Some(path) = &common.passphrase_file {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read passphrase file {}", path.display()))?;
        let trimmed = raw.trim_end_matches(['\r', '\n']).to_string();
        ensure!(!trimmed.is_empty(), "passphrase file is empty");
        return Ok(Zeroizing::new(trimmed));
    }
    if let Ok(env_pw) = std::env::var("PIPE_PRIVACY_PASSPHRASE") {
        if !env_pw.is_empty() {
            return Ok(Zeroizing::new(env_pw));
        }
    }
    output::require_input()?;
    let pw = rpassword::prompt_password("Privacy wallet passphrase: ")
        .context("read privacy wallet passphrase")?;
    ensure!(!pw.is_empty(), "passphrase must not be empty");
    Ok(Zeroizing::new(pw))
}

fn parse_pubkey32(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed).context("decode 32-byte hex pubkey")?;
        return bytes
            .try_into()
            .map_err(|_| anyhow!("expected 32-byte pubkey"));
    }
    let decoded = bs58::decode(trimmed)
        .into_vec()
        .context("decode base58 Solana pubkey")?;
    decoded
        .try_into()
        .map_err(|_| anyhow!("expected 32-byte Solana pubkey"))
}

fn parse_program_id(opt: Option<&str>) -> Result<[u8; 32]> {
    match opt {
        Some(s) => parse_pubkey32(s),
        None => Ok(DEFAULT_RING_PROGRAM_ID),
    }
}

fn anonymous_http_client() -> Result<reqwest::Client> {
    // Strictly anonymous + PQ-only TLS 1.3 (`X25519MLKEM768` + 256-bit AEAD) unless explicitly opted out.
    pipe_edge::privacy::build_strict_pq_privacy_http_client(Duration::from_secs(15))
        .map_err(|e| anyhow!("{e}"))
}

fn l1_client(common: &CommonArgs) -> Result<pipe_edge::privacy_l1::SolanaL1Client> {
    let url = common
        .l1_rpc_url
        .clone()
        .ok_or_else(|| anyhow!("--l1-rpc-url is required"))?;
    pipe_edge::privacy_l1::SolanaL1Client::new(url).map_err(|e| anyhow!("{e}"))
}

/// The node that is only asked to confirm what the first one says.
fn l1_check_client(common: &CommonArgs) -> Result<Option<pipe_edge::privacy_l1::SolanaL1Client>> {
    let url = common.l1_check_rpc_url.clone();
    url.map(|url| {
        pipe_edge::privacy_l1::SolanaL1Client::new(url)
            .map_err(|e| anyhow!("invalid --l1-check-rpc-url: {e}"))
    })
    .transpose()
}

/// Ciphertexts to try, as `(leaf, ciphertext, commitment)`.
///
/// A note of ours takes longer to process than somebody else's. Whoever answers the wallet's
/// requests would see that in the pause before the next one, and learn whose note it is. So
/// everything is read first and decrypted afterwards.
#[derive(Default)]
struct Candidates {
    v1: Vec<(u64, EncryptedNotePayload, Fr)>,
    v2: Vec<(u64, HybridEncryptedNotePayload, Fr)>,
}

impl Candidates {
    /// Beyond this many (about 100 MB) they are decrypted in between after all. A pause then says
    /// no more than that one of so many is ours.
    const MOST: usize = 65_536;

    fn push(&mut self, leaf: u64, wire: &[u8], commitment: Fr) {
        if let Some(n) = EncryptedNotePayload::from_bytes(wire) {
            self.v1.push((leaf, n, commitment));
        } else if let Some(n) = HybridEncryptedNotePayload::from_bytes(wire) {
            self.v2.push((leaf, n, commitment));
        }
    }

    fn take_if_full(&mut self) -> Option<Self> {
        (self.v1.len() + self.v2.len() >= Self::MOST).then(|| std::mem::take(self))
    }
}

/// What a wallet needs to recognize its notes.
struct ScanKeys {
    ivk: IncomingViewingKey,
    hybrid_pool: Vec<([u8; 32], pipe_privacy_ring::prover::DecapsulationKey768)>,
    /// Absent in watch-only wallets.
    nullifier_sk: Option<Fr>,
}

impl ScanKeys {
    fn of(wallet: &ShieldedWalletState) -> Result<Self> {
        let (ivk, nullifier_sk) = if wallet.watch_only {
            let ivk = wallet
                .ivk_encoded
                .as_deref()
                .ok_or_else(|| anyhow!("watch-only wallet missing ivk_encoded"))?;
            let ivk =
                IncomingViewingKey::decode(ivk).ok_or_else(|| anyhow!("corrupt stored IVK"))?;
            (ivk, None)
        } else {
            let kp = ShieldedKeypair::from_seed(wallet.master_seed()?);
            (kp.incoming_viewing_key(), Some(kp.nullifier_sk))
        };
        Ok(Self {
            hybrid_pool: ivk.expanded_hybrid_pool(),
            ivk,
            nullifier_sk,
        })
    }

    /// Try to decrypt the candidates and store the notes that are ours. Returns how many were new.
    fn scan(
        &self,
        wallet: &mut ShieldedWalletState,
        program_id: &[u8; 32],
        candidates: Candidates,
        slot: u64,
    ) -> u64 {
        let Candidates { v1, v2 } = &candidates;
        let mut matched = trial_decrypt_bucket_uniform(&self.ivk.viewing_sk, program_id, v1);
        matched.extend(trial_decrypt_diversified_bucket_uniform(
            &self.hybrid_pool,
            program_id,
            v2,
        ));
        let mut discovered = 0;
        for (leaf_index, utxo, _dec) in matched {
            // Reject poisoned/unspendable notes encrypted to our viewing key with someone else's owner_pk_hash.
            if !self
                .ivk
                .owns_owner_pk_hash(&utxo.owner_pk_hash.to_be_bytes())
                || wallet.notes.iter().any(|n| n.leaf_index == leaf_index)
            {
                continue;
            }
            let cm_fr = utxo_hash(&utxo);
            let nf_hex = self.nullifier_sk.map_or_else(String::new, |nsk| {
                let nf = compute_nullifier(Fr::ZERO, nsk, cm_fr, Fr::from_u64(leaf_index));
                hex::encode(nf.to_be_bytes())
            });
            let spent = !nf_hex.is_empty() && wallet.spent_nullifiers_hex.contains(&nf_hex);
            wallet.notes.push(StoredNote {
                leaf_index,
                mint_hex: String::new(),
                owner_pk_hash_hex: hex::encode(utxo.owner_pk_hash.to_be_bytes()),
                asset_hex: hex::encode(utxo.asset.to_be_bytes()),
                amount: utxo.amount.to_u64_checked().unwrap_or(0),
                blinding_hex: hex::encode(utxo.blinding.to_be_bytes()),
                ring_program_id_hex: hex::encode(utxo.ring_program_id.to_be_bytes()),
                epk_x_hex: hex::encode(utxo.epk_x.to_be_bytes()),
                epk_y_hex: hex::encode(utxo.epk_y.to_be_bytes()),
                ciphertext_hash_hex: hex::encode(utxo.ciphertext_hash.to_be_bytes()),
                commitment_hex: hex::encode(cm_fr.to_be_bytes()),
                nullifier_hex: nf_hex,
                spent,
                created_at_unix: now_unix_secs(),
                created_slot: slot,
            });
            discovered += 1;
        }
        discovered
    }
}

fn emit_json(doc: Value, json_flag: bool) -> Result<()> {
    output::print(&doc, json_flag)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn load_prover(
    common: &CommonArgs,
    program_id: [u8; 32],
    policy: DenominationPolicy,
) -> Result<ClientProver> {
    let prover = match (&common.pk_file, &common.vk_file) {
        (Some(pk_path), Some(vk_path)) => {
            let dir = resolve_privacy_data_dir(common.data_dir.as_deref());
            let pk = load_pk_file_once_checked(pk_path, &dir).context("load proving key file")?;
            let vk = load_vk_file(vk_path).context("load verifying key file")?;
            verify_pk_matches_vk(&pk, &vk).context("proving key does not match verifying key")?;
            ClientProver::new_with_ceremony(program_id, Arc::new(pk), vk, policy)
        }
        (None, None) => ClientProver::new_devnet(program_id, policy),
        _ => bail!("specify both --pk-file and --vk-file together (or omit both for devnet keys)"),
    };
    ensure_non_devnet_vk_for_mainnet(&prover.vk, &common.network).map_err(|e| anyhow!("{e}"))?;
    Ok(prover)
}

/// What a wallet knows about the keys that signed an answer.
#[derive(Debug, PartialEq, Eq)]
enum WitnessTrust {
    /// The wallet uses these keys already, or the user named them.
    Known,
    /// An Edge PoP this wallet has never used.
    New,
}

fn edge_key(edge_url: &str) -> &str {
    edge_url.trim_end_matches('/')
}

/// Decide whether `keys` may speak for the Edge PoP at `edge_url`.
fn witness_trust(
    wallet: &ShieldedWalletState,
    common: &CommonArgs,
    edge_url: &str,
    keys: &EdgeWitness,
    label: &str,
) -> Result<WitnessTrust> {
    // Keys named by the user come first. This is also how to accept the new keys of an edge.
    let named = [
        (&common.witness_ed25519_pubkey, &keys.ed25519_hex, "ed25519"),
        (&common.witness_mldsa65_pubkey, &keys.mldsa65_hex, "mldsa65"),
    ];
    for (named, got, flag) in named {
        if let Some(named) = named {
            ensure!(
                named.trim().eq_ignore_ascii_case(got),
                "{label}: the edge does not have the key given with --witness-{flag}-pubkey"
            );
        }
    }
    let ed_named = common.witness_ed25519_pubkey.is_some();
    let pq_named = common.witness_mldsa65_pubkey.is_some();
    match wallet.edges.get(edge_key(edge_url)).map(|e| &e.witness) {
        Some(pinned) => {
            // Naming one key does not excuse a change of the other.
            ensure!(
                (ed_named || pinned.ed25519_hex == keys.ed25519_hex)
                    && (pq_named || pinned.mldsa65_hex == keys.mldsa65_hex),
                "{label}: the witness key of {edge_url} has changed since this wallet last used it. Somebody may be impersonating the edge. Use another one, or if the operator confirms the new keys, name them with --witness-ed25519-pubkey and --witness-mldsa65-pubkey"
            );
            Ok(WitnessTrust::Known)
        }
        None if ed_named || pq_named || wallet.edges.values().any(|e| e.witness == *keys) => {
            Ok(WitnessTrust::Known)
        }
        None => Ok(WitnessTrust::New),
    }
}

/// Check both signatures of an answer from `edge_url`. Returns the keys that made them.
fn verify_witness_signatures(resp: &Value, sign_msg: &[u8], label: &str) -> Result<EdgeWitness> {
    let field = |name: &str| {
        resp[name]
            .as_str()
            .ok_or_else(|| anyhow!("{label} missing {name}"))
    };
    let ed_pk_hex = field("witness_ed25519_pubkey")?;
    let pq_pk_hex = field("witness_mldsa65_pubkey")?;
    let ed_pk_bytes: [u8; 32] = hex::decode(ed_pk_hex)?
        .try_into()
        .map_err(|_| anyhow!("{label} invalid witness_ed25519_pubkey length"))?;
    let ed_sig_bytes: [u8; 64] = hex::decode(field("witness_ed25519_sig")?)?
        .try_into()
        .map_err(|_| anyhow!("{label} invalid witness_ed25519_sig length"))?;
    VerifyingKey::from_bytes(&ed_pk_bytes)
        .map_err(|_| anyhow!("{label} invalid witness Ed25519 pubkey"))?
        .verify(sign_msg, &Signature::from_bytes(&ed_sig_bytes))
        .map_err(|_| anyhow!("{label} witness Ed25519 signature invalid"))?;
    verify_mldsa65_hex(pq_pk_hex, field("witness_mldsa65_sig")?, sign_msg)
        .map_err(|_| anyhow!("{label} witness ML-DSA-65 signature invalid"))?;
    Ok(EdgeWitness {
        ed25519_hex: ed_pk_hex.to_ascii_lowercase(),
        mldsa65_hex: pq_pk_hex.to_ascii_lowercase(),
    })
}

/// Check an answer from an edge whose roots this command has accepted before.
fn verify_known_witness(
    wallet: &ShieldedWalletState,
    common: &CommonArgs,
    edge_url: &str,
    resp: &Value,
    sign_msg: &[u8],
    label: &str,
) -> Result<()> {
    let keys = verify_witness_signatures(resp, sign_msg, label)?;
    let trust = witness_trust(wallet, common, edge_url, &keys, label)?;
    ensure!(
        trust == WitnessTrust::Known,
        "{label} is signed by a different edge than the roots"
    );
    Ok(())
}

fn enforce_spend_delay(
    selected: &[StoredNote],
    min_delay_secs: u64,
    force_immediate: bool,
) -> Result<()> {
    if force_immediate || min_delay_secs == 0 {
        return Ok(());
    }
    let now = now_unix_secs();
    for note in selected {
        if note.created_at_unix == 0 {
            continue;
        }
        let age = now.saturating_sub(note.created_at_unix);
        if age < min_delay_secs {
            let remaining = min_delay_secs - age;
            bail!(
                "timing-correlation guard: note leaf {} is only {age}s old (minimum {min_delay_secs}s; wait {remaining}s or pass --force-immediate-spend)",
                note.leaf_index
            );
        }
    }
    Ok(())
}

pub async fn run(cmd: Commands, json_flag: bool) -> Result<()> {
    match cmd {
        Commands::Init(args) => run_init(args, json_flag),
        Commands::Restore(args) => run_restore(args, json_flag).await,
        Commands::Ceremony(args) => run_ceremony(args, json_flag),
        Commands::Admin(args) => admin::run(args, json_flag).await,
        Commands::Shield(args) => run_shield(args, json_flag).await,
        Commands::Send(args) => run_send(args, json_flag).await,
        Commands::Unshield(args) => run_unshield(args, json_flag).await,
        Commands::Sync(args) => run_sync(args, json_flag).await,
        Commands::PublishNotes(args) => run_publish_notes(args, json_flag).await,
        Commands::Balance(args) => run_balance(args, json_flag),
        Commands::ExportSeed(args) => run_export_seed(args, json_flag),
        Commands::ExportIvk(args) => run_export_ivk(args, json_flag),
        Commands::ImportIvk(args) => run_import_ivk(args, json_flag),
    }
}

fn load_ptau(path: &Path) -> Result<PowersOfTauSrs> {
    PowersOfTauSrs::load_from_file(path).context("load and pairing-verify Phase-1 PTAU SRS")
}

/// Who contributed, for comparison with what these people published themselves.
fn contributors(transcript: &CeremonyTranscript) -> Vec<Value> {
    // A ceremony that starts from a public file has that as its first entry.
    let start = usize::from(transcript.phase1_ptau_sha256.is_some());
    let people = transcript.contributions.iter().skip(start);
    people
        .map(|c| {
            json!({
                "name": c.contributor_id,
                "ed25519_pubkey": c.ed25519_pubkey_hex,
                "transcript_hash": c.new_transcript_hash,
            })
        })
        .collect()
}

/// Signs contributions to a ceremony, with Ed25519 and ML-DSA-65.
struct CeremonySigner {
    ed25519: ed25519_dalek::SigningKey,
    mldsa65_seed: Zeroizing<[u8; 32]>,
}

impl CeremonySigner {
    /// The file holds both 32-byte seeds in hexadecimal.
    fn load_or_create(path: Option<&Path>) -> Result<Option<Self>> {
        let Some(path) = path else { return Ok(None) };
        if !path.exists() {
            let mut seeds = Zeroizing::new([0u8; 64]);
            rand::RngCore::fill_bytes(&mut OsRng, seeds.as_mut());
            write_secret_file(path, &hex::encode(seeds.as_ref()))?;
            eprintln!("made a new signing key in {}", path.display());
        }
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("read signing key {}", path.display()))?,
        );
        let mut seeds = Zeroizing::new([0u8; 64]);
        hex::decode_to_slice(text.trim(), seeds.as_mut())
            .map_err(|_| anyhow!("{} is not a ceremony signing key", path.display()))?;
        let (ed25519, mldsa65) = seeds.split_at(32);
        Ok(Some(Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed25519.try_into()?),
            mldsa65_seed: Zeroizing::new(mldsa65.try_into()?),
        }))
    }

    fn keys(&self) -> (&ed25519_dalek::SigningKey, Option<&[u8; 32]>) {
        (&self.ed25519, Some(&self.mldsa65_seed))
    }
}

/// Write one line to a new file that only its owner can read. Never replaces a file.
fn write_secret_file(path: &Path, line: &str) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    writeln!(file, "{line}")
        .and_then(|()| file.sync_all())
        .with_context(|| format!("write {}", path.display()))
}

fn run_ceremony(args: CeremonyArgs, json_flag: bool) -> Result<()> {
    let mut rng = OsRng;
    match args.action {
        CeremonyCommands::Init {
            out_dir,
            contributor,
            ptau_file,
            signing_key_file,
        } => {
            let bundle = if let Some(ptau_path) = ptau_file {
                let srs = load_ptau(&ptau_path)?;
                let signer = CeremonySigner::load_or_create(signing_key_file.as_deref())?;
                let source = ptau_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("external-ptau");
                let signer = signer.as_ref().map(CeremonySigner::keys);
                init_phase2_from_ptau(&srs, source, &mut rng, &contributor, signer)
                    .context("specialize Phase-1 PTAU SRS for AnonRingCircuit")?
            } else {
                init_ceremony(&mut rng, &contributor).context("init Phase-2 ceremony")?
            };
            bundle
                .save_to_dir(&out_dir)
                .context("save ceremony files")?;
            eprintln!("initialized Phase-2 ceremony in {}", out_dir.display());
            emit_json(
                json!({
                    "action": "ceremony_init",
                    "out_dir": out_dir.display().to_string(),
                    "vk_sha256": bundle.vk_sha256,
                    "phase1_ptau_sha256": bundle.transcript.phase1_ptau_sha256,
                    "num_constraints": bundle.transcript.num_constraints,
                    "num_public_inputs": bundle.transcript.num_public_inputs,
                    "contributions": bundle.transcript.contributions.len(),
                    "contributors": contributors(&bundle.transcript),
                }),
                json_flag,
            )
        }
        CeremonyCommands::Contribute {
            dir,
            contributor,
            ptau_file,
            signing_key_file,
        } => {
            let mut bundle =
                CeremonyKeyBundle::load_from_dir(&dir).context("load existing ceremony bundle")?;
            if let Some(ptau_path) = &ptau_file {
                verify_ceremony_so_far(&bundle, &load_ptau(ptau_path)?)
                    .map_err(|e| anyhow!("do not contribute to this ceremony: {e}"))?;
            }
            ensure!(
                bundle.transcript.phase1_ptau_sha256.is_none()
                    || (ptau_file.is_some() && signing_key_file.is_some()),
                "this ceremony is meant for production: pass --ptau-file, to check what it started from, and --signing-key-file"
            );
            let signer = CeremonySigner::load_or_create(signing_key_file.as_deref())?;
            let signer = signer.as_ref().map(CeremonySigner::keys);
            contribute_phase2(&mut bundle, &mut rng, &contributor, signer)
                .context("apply Phase-2 contribution")?;
            bundle
                .save_to_dir(&dir)
                .context("save updated ceremony bundle")?;
            eprintln!(
                "applied Phase-2 contribution #{} in {}",
                bundle.transcript.contributions.len() - 1,
                dir.display()
            );
            emit_json(
                json!({
                    "action": "ceremony_contribute",
                    "dir": dir.display().to_string(),
                    "vk_sha256": bundle.vk_sha256,
                    "contributions": bundle.transcript.contributions.len(),
                    "contributors": contributors(&bundle.transcript),
                }),
                json_flag,
            )
        }
        CeremonyCommands::Verify {
            dir,
            require_production,
            ptau_file,
            min_contributions,
        } => {
            let transcript = if let Some(ptau_path) = ptau_file {
                let srs = load_ptau(&ptau_path)?;
                let bundle = CeremonyKeyBundle::load_from_dir(&dir)
                    .context("load and verify full ceremony bundle (pk + vk + transcript)")?;
                if require_production {
                    verify_ceremony_for_production(&bundle, &srs, min_contributions)
                        .map_err(|e| anyhow!("do not use this ceremony's key: {e}"))?;
                } else {
                    verify_ceremony_so_far(&bundle, &srs)?;
                }
                bundle.transcript
            } else {
                let vk = load_vk_file(&dir.join(VK_FILE_NAME)).context("load vk.json")?;
                let tx_bytes = std::fs::read(dir.join(TRANSCRIPT_FILE_NAME))
                    .context("read ceremony_transcript.json")?;
                let transcript: CeremonyTranscript =
                    serde_json::from_slice(&tx_bytes).context("parse ceremony_transcript.json")?;
                verify_ceremony_transcript(&transcript, &vk)
                    .context("verify Phase-2 ceremony transcript pairings")?;
                transcript
            };
            emit_json(
                json!({
                    "action": "ceremony_verify",
                    "verified": true,
                    "require_production": require_production,
                    "vk_sha256": transcript.vk_sha256,
                    "phase1_ptau_sha256": transcript.phase1_ptau_sha256,
                    "num_constraints": transcript.num_constraints,
                    "num_public_inputs": transcript.num_public_inputs,
                    "contributions": transcript.contributions.len(),
                    "contributors": contributors(&transcript),
                }),
                json_flag,
            )
        }
    }
}

fn run_init(args: InitArgs, json_flag: bool) -> Result<()> {
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let _lock = lock_wallet(&dir)?;
    let wallet_path = dir.join(WALLET_FILE_NAME);
    if wallet_path.exists() && !args.force {
        bail!(
            "privacy wallet already exists at {}; pass --force to replace",
            wallet_path.display()
        );
    }
    let passphrase = read_passphrase(&args.common)?;
    let program_id = parse_program_id(args.common.program_id.as_deref())?;
    let mut rng = OsRng;
    let kp = ShieldedKeypair::generate(&mut rng);
    let addr_v1 = kp.shielded_address();
    let addr_v2 = kp.shielded_address_v2();
    let state = ShieldedWalletState::new(kp.master_seed, program_id);
    let saved = state
        .save_encrypted(&dir, &passphrase)
        .context("write PIPEENC2 privacy wallet")?;
    eprintln!("initialized isolated privacy wallet at {}", saved.display());
    eprintln!(
        "Back it up before you put money in: `pipe privacy export-seed --out FILE`. If you lose this wallet or its passphrase, only that file can bring the money back."
    );
    emit_json(
        json!({
            "shielded_address": addr_v2.encode(),
            "shielded_address_v1": addr_v1.encode(),
            "owner_pk_hash_hex": hex::encode(addr_v2.owner_pk_hash),
            "viewing_pk_hex": hex::encode(addr_v2.viewing_pk),
            "viewing_mlkem768_pk_len": addr_v2.viewing_mlkem768_pk.len(),
            "ring_program_id_hex": hex::encode(program_id),
            "data_dir": dir.display().to_string(),
            "format": "PIPEENC2",
            "note_encryption": "X25519+ML-KEM-768+ChaCha20-Poly1305",
        }),
        json_flag,
    )
}

async fn run_restore(args: RestoreArgs, json_flag: bool) -> Result<()> {
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let _lock = lock_wallet(&dir)?;
    let wallet_path = dir.join(WALLET_FILE_NAME);
    if wallet_path.exists() && !args.force {
        bail!(
            "privacy wallet already exists at {}; pass --force to replace",
            wallet_path.display()
        );
    }
    let raw_hex = match (&args.seed_hex, &args.seed_file) {
        (Some(h), None) => Zeroizing::new(h.trim().to_string()),
        (None, Some(p)) => Zeroizing::new(
            std::fs::read_to_string(p)
                .with_context(|| format!("read seed file {}", p.display()))?
                .trim()
                .to_string(),
        ),
        _ => bail!("specify exactly one of --seed-hex or --seed-file"),
    };
    let seed_vec =
        Zeroizing::new(hex::decode(&*raw_hex).context("decode 32-byte master seed hex")?);
    let seed: [u8; 32] = seed_vec
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("master seed must be exactly 32 bytes (64 hex chars)"))?;
    let passphrase = read_passphrase(&args.common)?;
    let program_id = parse_program_id(args.common.program_id.as_deref())?;
    let (state, head_slot) = if args.from_l1 {
        let mut state = ShieldedWalletState::new(seed, program_id);
        let keys = ScanKeys::of(&state)?;
        let report =
            chain::sync_from_chain(&chain::Nodes::of(&args.common)?, &mut state, &keys).await?;
        state.restored_at_slot = Some(report.slot);
        state.restore_wait_until_slot = report.slot.saturating_add(args.wait_slots);
        (state, report.slot)
    } else {
        let client = anonymous_http_client()?;
        let mut temp_wallet = ShieldedWalletState::new(seed, program_id);
        let edge = fetch_roots_and_root_fr(&client, &args.edge_url, &mut temp_wallet, &args.common)
            .await?;
        let head_slot = edge.head_slot;
        let mut state =
            ShieldedWalletState::restore_from_seed(seed, program_id, head_slot, args.wait_slots);
        state.known_roots_hex = edge.roots;
        state.edges = std::mem::take(&mut temp_wallet.edges);
        (state, head_slot)
    };
    let kp = ShieldedKeypair::from_seed(seed);
    let saved = state
        .save_encrypted(&dir, &passphrase)
        .context("save restored PIPEENC2 wallet")?;
    eprintln!(
        "restored isolated privacy wallet at {}; spends locked until slot {} (Link-or-Wait)",
        saved.display(),
        state.restore_wait_until_slot
    );
    emit_json(
        json!({
            "action": "restore",
            "shielded_address": kp.shielded_address_v2().encode(),
            "shielded_address_v1": kp.shielded_address().encode(),
            "restored_at_slot": head_slot,
            "restore_wait_until_slot": state.restore_wait_until_slot,
            "wait_slots": args.wait_slots,
            "from_l1": args.from_l1,
            "recovered_notes": state.notes.len(),
            "recovered_atoms": state.balance_for_asset(None),
            "data_dir": dir.display().to_string(),
        }),
        json_flag,
    )
}

/// What an edge says about the ring, as far as Solana confirms it.
struct EdgeRoots {
    head: Fr,
    /// Up to which slot the edge has read Solana.
    head_slot: u64,
    /// The finalized slot itself, if a Solana node was asked.
    l1_slot: Option<u64>,
    roots: Vec<String>,
}

impl EdgeRoots {
    /// When a payment made now should expire.
    ///
    /// Not a word of the edge's goes into that, if it can be avoided. Everybody sees the value on
    /// chain, so an edge that tells every wallet a slightly different slot could recognize their
    /// payments. And one that names a slot far in the future would have the notes reserved forever.
    fn expiry_slot(&self, wanted: Option<u64>, allow_long: bool) -> Result<u64> {
        let now = self.l1_slot.unwrap_or(self.head_slot);
        ensure!(
            now <= self.head_slot.saturating_add(MAX_EDGE_LAG_SLOTS),
            "the edge has read Solana up to slot {}, but the Solana RPC node says it is {now}; one of them is wrong or far behind. Use another one",
            self.head_slot
        );
        let expiry = wanted.unwrap_or_else(|| ShieldedWalletState::default_expiry_slot(now));
        let most = DEFAULT_MAX_EXPIRY_SLOT_DELTA;
        ShieldedWalletState::validate_expiry_slot(now, expiry, most, allow_long)
            .map_err(|e| anyhow!("{e}"))?;
        Ok(expiry)
    }
}

/// Whether the edge runs on this machine, for development.
fn is_loopback(url: &str) -> bool {
    let url = reqwest::Url::parse(url).ok();
    let host = url.as_ref().and_then(|u| u.host_str()).unwrap_or_default();
    let ip = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

async fn fetch_roots_and_root_fr(
    client: &reqwest::Client,
    edge_url: &str,
    wallet: &mut ShieldedWalletState,
    common: &CommonArgs,
) -> Result<EdgeRoots> {
    // An edge signs its answers, but it signs its lies as well: that a payment landed, how late it
    // is, or that notes exist. Only Solana can contradict it.
    ensure!(
        common.l1_rpc_url.is_some() || is_loopback(edge_url),
        "pass --l1-rpc-url (or set PIPE_PRIVACY_L1_RPC_URL), so that what {edge_url} says can be checked against Solana"
    );
    let url = format!("{}/_pipe/privacy/v1/roots", edge_url.trim_end_matches('/'));
    let resp: Value = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("fetch roots from {url}"))?
        .error_for_status()?
        .json()
        .await?;
    let ring_id_hex = resp["ring_program_id"]
        .as_str()
        .ok_or_else(|| anyhow!("roots response missing ring_program_id"))?;
    let ring_id_bytes: [u8; 32] = hex::decode(ring_id_hex)?
        .try_into()
        .map_err(|_| anyhow!("invalid ring_program_id length"))?;
    let expected_pid = wallet.ring_program_id()?;
    ensure!(
        ring_id_bytes == expected_pid,
        "roots response ring_program_id mismatch"
    );
    let mut head_slot = resp["head_slot"].as_u64().unwrap_or(0);
    let next_leaf_index = resp["next_leaf_index"].as_u64().unwrap_or(0);
    let mut roots: Vec<String> = resp["root_history"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let mut sign_msg = Vec::with_capacity(22 + 32 + 16 + roots.len() * 32);
    sign_msg.extend_from_slice(b"pipe-privacy-roots-v1\n");
    sign_msg.extend_from_slice(&ring_id_bytes);
    sign_msg.extend_from_slice(&head_slot.to_be_bytes());
    sign_msg.extend_from_slice(&next_leaf_index.to_be_bytes());
    for r_hex in &roots {
        let rb: [u8; 32] = hex::decode(r_hex)?
            .try_into()
            .map_err(|_| anyhow!("invalid root length in root_history"))?;
        sign_msg.extend_from_slice(&rb);
    }
    let keys = verify_witness_signatures(&resp, &sign_msg, "roots")?;
    // A wallet without history trusts its first edge. One that has some is worth deceiving, so
    // another edge must show that its tree is the one on chain, or on other edges.
    ensure!(
        witness_trust(wallet, common, edge_url, &keys, "roots")? == WitnessTrust::Known
            || wallet.is_blank()
            || common.l1_rpc_url.is_some()
            || common.witness_quorum_file.is_some(),
        "this wallet has never used {edge_url}. Pass --l1-rpc-url, so that the edge can be checked against Solana"
    );

    let head_hex = roots
        .first()
        .ok_or_else(|| anyhow!("edge returned empty Merkle root history"))?
        .clone();
    let head_bytes: [u8; 32] = hex::decode(&head_hex)?
        .try_into()
        .map_err(|_| anyhow!("invalid root length"))?;
    let head_fr = Fr::from_be_bytes_canonical(&head_bytes)
        .ok_or_else(|| anyhow!("edge returned non-canonical Merkle root >= p"))?;

    if let Some(ref quorum_path) = common.witness_quorum_file {
        // Everything the edge says about older roots needs the same confirmation as the newest.
        let confirmed = verify_roots_quorum(
            client,
            quorum_path,
            &expected_pid,
            &head_hex,
            head_slot,
            next_leaf_index,
        )
        .await?;
        roots.retain(|r| confirmed.contains(&r.to_ascii_lowercase()));
    }
    let mut l1_now: Option<u64> = None;
    let nodes = match common.l1_rpc_url {
        Some(_) => vec![Some(l1_client(common)?), l1_check_client(common)?],
        None => Vec::new(),
    };
    for l1_client in nodes.into_iter().flatten() {
        let (root_pda, _) = pipe_privacy_ring::solana_l1::root_buffer_pda(&expected_pid)
            .map_err(|e| anyhow!("derive root_buffer_pda failed: {e}"))?;
        let (l1_slot, acct_bytes) = l1_client
            .get_account_at(&root_pda, 0)
            .await
            .map_err(|e| anyhow!("L1 RPC root cross-check failed: {e}"))?;
        let acct_bytes = acct_bytes.ok_or_else(|| anyhow!("L1 root buffer PDA not found"))?;
        let l1_buf = pipe_privacy_ring::solana_l1::decode_root_buffer_account(&acct_bytes)
            .map_err(|e| anyhow!("decode L1 root buffer failed: {e}"))?;
        ensure!(
            l1_buf.contains_root(&head_bytes),
            "edge Merkle root {head_hex} not present in on-chain L1 root buffer"
        );
        let on_chain: std::collections::HashSet<String> =
            l1_buf.recent_roots().iter().map(hex::encode).collect();
        roots.retain(|r| on_chain.contains(&r.to_ascii_lowercase()));
        // The edge cannot have seen more than there is.
        if l1_slot > 0 {
            head_slot = head_slot.min(l1_slot);
            l1_now = Some(l1_now.map_or(l1_slot, |s| s.min(l1_slot)));
        }
    }
    // Only now: a failed check must not leave the keys behind.
    match wallet.edges.get_mut(edge_key(edge_url)) {
        Some(edge) if edge.witness == keys => {}
        _ => {
            let edge = KnownEdge {
                witness: keys,
                nullifier_bucket_cursor: 0,
            };
            wallet.edges.insert(edge_key(edge_url).to_owned(), edge);
        }
    }

    Ok(EdgeRoots {
        head: head_fr,
        head_slot,
        l1_slot: l1_now,
        roots,
    })
}

/// Make sure that an answer refers to a verified root. The edge may have indexed new transfers
/// since the wallet read its roots; then read them again.
async fn ensure_root_verified(
    client: &reqwest::Client,
    edge_url: &str,
    wallet: &mut ShieldedWalletState,
    common: &CommonArgs,
    root_hex: &str,
    label: &str,
) -> Result<()> {
    let known = |w: &ShieldedWalletState| w.known_roots_hex.iter().any(|r| r == root_hex);
    if !known(wallet) {
        let edge = fetch_roots_and_root_fr(client, edge_url, wallet, common).await?;
        wallet.known_roots_hex = edge.roots;
    }
    ensure!(
        known(wallet),
        "{label} head_root_hex not in verified root history"
    );
    Ok(())
}

#[derive(serde::Deserialize)]
struct CliQuorumMember {
    id: String,
    edge_url: String,
    ed25519_pk_hex: String,
    mldsa65_pk_hex: String,
}

#[derive(serde::Deserialize)]
struct CliWitnessQuorumFile {
    threshold: usize,
    members: Vec<CliQuorumMember>,
}

/// Returns the roots that enough members confirm.
async fn verify_roots_quorum(
    client: &reqwest::Client,
    path: &std::path::Path,
    expected_pid: &[u8; 32],
    expected_head_hex: &str,
    primary_head_slot: u64,
    primary_next_leaf: u64,
) -> Result<std::collections::BTreeSet<String>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read witness quorum file {}", path.display()))?;
    let cfg: CliWitnessQuorumFile = serde_json::from_str(&raw)
        .with_context(|| format!("parse witness quorum file {}", path.display()))?;
    ensure!(
        cfg.threshold > 0 && cfg.threshold <= cfg.members.len(),
        "invalid witness quorum threshold {}/{}",
        cfg.threshold,
        cfg.members.len()
    );
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut seen_ed_pks = std::collections::BTreeSet::new();
    let mut seen_pq_pks = std::collections::BTreeSet::new();
    let mut agreed = 0usize;
    let mut votes = std::collections::BTreeMap::<String, usize>::new();
    let mut verified_slots = Vec::new();
    let mut verified_leaves = Vec::new();
    for member in &cfg.members {
        ensure!(
            !member.id.is_empty() && seen_ids.insert(member.id.as_str()),
            "duplicate or empty member id in witness quorum config"
        );
        let ed_norm = member.ed25519_pk_hex.trim().to_ascii_lowercase();
        let pq_norm = member.mldsa65_pk_hex.trim().to_ascii_lowercase();
        ensure!(
            ed_norm.len() == 64 && seen_ed_pks.insert(ed_norm),
            "duplicate or invalid ed25519_pk_hex in witness quorum config"
        );
        ensure!(
            pq_norm.len() == pipe_pq::mldsa::ML_DSA_65_PUBKEY_LEN * 2
                && seen_pq_pks.insert(pq_norm),
            "duplicate or invalid mldsa65_pk_hex in witness quorum config"
        );
        let url = format!(
            "{}/_pipe/privacy/v1/roots",
            member.edge_url.trim_end_matches('/')
        );
        let Ok(resp) = client.get(&url).send().await else {
            continue;
        };
        let Ok(resp) = resp.error_for_status() else {
            continue;
        };
        let Ok(v) = resp.json::<Value>().await else {
            continue;
        };
        let (Some(pid_h), Some(ed_pk_h), Some(ed_sig_h), Some(pq_sig_h)) = (
            v["ring_program_id"].as_str(),
            v["witness_ed25519_pubkey"].as_str(),
            v["witness_ed25519_sig"].as_str(),
            v["witness_mldsa65_sig"].as_str(),
        ) else {
            continue;
        };
        if !ed_pk_h.eq_ignore_ascii_case(&member.ed25519_pk_hex) {
            continue;
        }
        let Ok(pid_v) = hex::decode(pid_h) else {
            continue;
        };
        let Ok(pid_b) = <[u8; 32]>::try_from(pid_v) else {
            continue;
        };
        if pid_b != *expected_pid {
            continue;
        }
        let head_slot = v["head_slot"].as_u64().unwrap_or(0);
        let next_leaf_index = v["next_leaf_index"].as_u64().unwrap_or(0);
        let Some(roots_arr) = v["root_history"].as_array() else {
            continue;
        };
        let mut msg = Vec::with_capacity(22 + 32 + 16 + roots_arr.len() * 32);
        msg.extend_from_slice(b"pipe-privacy-roots-v1\n");
        msg.extend_from_slice(&pid_b);
        msg.extend_from_slice(&head_slot.to_be_bytes());
        msg.extend_from_slice(&next_leaf_index.to_be_bytes());
        let mut contains_head = false;
        let mut roots_ok = true;
        for r in roots_arr {
            let Some(rh) = r.as_str() else {
                roots_ok = false;
                break;
            };
            if rh.eq_ignore_ascii_case(expected_head_hex) {
                contains_head = true;
            }
            let Ok(rb_v) = hex::decode(rh) else {
                roots_ok = false;
                break;
            };
            let Ok(rb) = <[u8; 32]>::try_from(rb_v) else {
                roots_ok = false;
                break;
            };
            msg.extend_from_slice(&rb);
        }
        if !roots_ok || !contains_head {
            continue;
        }
        let (Ok(ed_pk_b), Ok(ed_sig_b)) =
            (hex::decode(&member.ed25519_pk_hex), hex::decode(ed_sig_h))
        else {
            continue;
        };
        let (Ok(ed_pk_arr), Ok(ed_sig_arr)) = (
            <[u8; 32]>::try_from(ed_pk_b),
            <[u8; 64]>::try_from(ed_sig_b),
        ) else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&ed_pk_arr) else {
            continue;
        };
        if vk
            .verify(&msg, &Signature::from_bytes(&ed_sig_arr))
            .is_err()
        {
            continue;
        }
        if verify_mldsa65_hex(&member.mldsa65_pk_hex, pq_sig_h, &msg).is_err() {
            continue;
        }
        verified_slots.push(head_slot);
        verified_leaves.push(next_leaf_index);
        agreed += 1;
        let listed: std::collections::BTreeSet<String> = roots_arr
            .iter()
            .filter_map(|r| Some(r.as_str()?.to_ascii_lowercase()))
            .collect();
        for root in listed {
            *votes.entry(root).or_default() += 1;
        }
    }
    ensure!(
        agreed >= cfg.threshold,
        "witness quorum not reached for Merkle root {expected_head_hex}: {agreed}/{} agreed",
        cfg.threshold
    );
    verified_slots.sort_unstable();
    verified_leaves.sort_unstable();
    let median_slot = verified_slots[verified_slots.len() / 2];
    let median_leaf = verified_leaves[verified_leaves.len() / 2];
    ensure!(
        primary_next_leaf >= median_leaf,
        "primary edge next_leaf_index ({primary_next_leaf}) lags behind quorum median ({median_leaf})"
    );
    ensure!(
        // About 13 seconds: the members are asked one after another.
        primary_head_slot.saturating_add(64) >= median_slot,
        "primary edge head_slot ({primary_head_slot}) lags behind quorum median ({median_slot})"
    );
    votes.retain(|_, n| *n >= cfg.threshold);
    Ok(votes.into_keys().collect())
}

/// Everything a hop says about itself.
async fn fetch_capability(client: &reqwest::Client, url: &str) -> Result<Value> {
    let cap_url = format!("{}/_pipe/privacy/v1/capability", url.trim_end_matches('/'));
    let resp = client.get(&cap_url).send().await;
    let resp = resp.with_context(|| format!("fetch privacy capability from {cap_url}"))?;
    Ok(resp.error_for_status()?.json().await?)
}

/// The hop's mix keys.
fn hop_descriptor(url: &str, cap: &Value) -> Result<MixNodeDescriptor> {
    Ok(MixNodeDescriptor {
        endpoint_url: url.trim_end_matches('/').to_string(),
        x25519_pubkey_hex: cap["mix_x25519_pubkey_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("missing mix_x25519_pubkey_hex"))?
            .to_string(),
        mlkem768_pubkey_hex: cap["mix_mlkem768_pubkey_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("missing mix_mlkem768_pubkey_hex"))?
            .to_string(),
        mldsa65_pubkey_sha256: cap["mix_mldsa65_pubkey_sha256"]
            .as_str()
            .ok_or_else(|| anyhow!("missing mix_mldsa65_pubkey_sha256"))?
            .to_string(),
        operator_id: cap["operator_id"].as_str().unwrap_or_default().to_string(),
        vk_sha256: cap["vk_sha256"].as_str().unwrap_or_default().to_string(),
        l1_relayer_pubkey_hex: cap["l1_relayer_pubkey_hex"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    })
}

/// Ask the hops this wallet uses, and those in `more`, for their current keys and state.
///
/// Part of every sync, whether or not a payment follows. If the wallet asked just before it pays,
/// the last hop would see the payer's address and, seconds later, the payment.
async fn refresh_hops(client: &reqwest::Client, wallet: &mut ShieldedWalletState, more: &[String]) {
    let mut urls: Vec<String> = wallet.hops.keys().cloned().collect();
    urls.extend(more.iter().map(|u| edge_key(u).to_owned()));
    urls.sort();
    urls.dedup();
    // One that hangs must not hold up the sync.
    const PATIENCE: Duration = Duration::from_secs(5);
    let ask = |url| tokio::time::timeout(PATIENCE, fetch_capability(client, url));
    let answers = futures_util::future::join_all(urls.iter().map(|u| ask(u))).await;
    for (url, answer) in urls.into_iter().zip(answers) {
        match answer {
            Ok(Ok(capability)) => {
                let fetched_at_unix = now_unix_secs();
                let hop = KnownHop {
                    capability,
                    fetched_at_unix,
                };
                wallet.hops.insert(url, hop);
            }
            // A payment through it would be lost until it expires. Whoever names it again asks it
            // again.
            _ => {
                wallet.hops.remove(&url);
            }
        }
    }
}

fn parse_token_program_id(s: &str) -> Result<[u8; 32]> {
    match s.trim() {
        "spl-token" | "SPL" | "token" => Ok(pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID),
        "token-2022" | "token2022" => Ok(pipe_privacy_ring::state::TOKEN_2022_PROGRAM_ID),
        other => {
            let id = parse_pubkey32(other)?;
            ensure!(
                id == pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID
                    || id == pipe_privacy_ring::state::TOKEN_2022_PROGRAM_ID,
                "unsupported token program (expected spl-token or token-2022)"
            );
            Ok(id)
        }
    }
}

async fn run_shield(args: ShieldArgs, json_flag: bool) -> Result<()> {
    ensure!(args.amount > 0, "shield amount must be > 0");
    let token_program = parse_token_program_id(&args.token_program)?;
    let policy = if args.allow_non_power_of_two {
        DenominationPolicy::Unrestricted
    } else {
        DenominationPolicy::PowerOfTwo
    };
    ensure!(
        policy.is_valid_delta(args.amount),
        "denomination policy: shield amount {} is not a power of two (pass --allow-non-power-of-two to override)",
        args.amount
    );
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let passphrase = read_passphrase(&args.common)?;
    let _lock = lock_wallet(&dir)?;
    let mut wallet = ShieldedWalletState::load_encrypted(&dir, &passphrase)?;
    let program_id = wallet.ring_program_id()?;
    let kp = ShieldedKeypair::from_seed(wallet.master_seed()?);
    let mint_bytes = parse_pubkey32(&args.mint)?;
    let asset = mint_to_asset_fr(&mint_bytes);

    let buckets = split_power_of_two_buckets(args.amount);
    ensure!(
        buckets.len() <= pipe_privacy_ring::DEFAULT_N_OUT,
        "amount splits into {} power-of-2 buckets (max 4 per constant-shape tx); shield in smaller chunks",
        buckets.len()
    );

    ensure!(
        !(args.payer_keypair.is_some() && args.common.l1_rpc_url.is_none()),
        "--payer-keypair requires --l1-rpc-url for direct L1 shield submission"
    );
    let direct_l1 = args.payer_keypair.is_some() && args.common.l1_rpc_url.is_some();
    ensure!(
        !(direct_l1 && args.submit),
        "pass either --submit (Edge relay) or --payer-keypair + --l1-rpc-url (direct L1), not both"
    );
    let client = anonymous_http_client()?;
    let (merkle_root, head_slot) = if args.submit {
        let edge =
            fetch_roots_and_root_fr(&client, &args.edge_url, &mut wallet, &args.common).await?;
        wallet.known_roots_hex = edge.roots;
        (edge.head, edge.head_slot)
    } else if direct_l1 {
        let rpc_url = args.common.l1_rpc_url.clone().unwrap();
        let l1_client =
            pipe_edge::privacy_l1::SolanaL1Client::new(rpc_url).map_err(|e| anyhow!("{e}"))?;
        // Fail instead of guessing: a made-up slot or root yields a proof the program must reject.
        let slot = l1_client
            .get_slot()
            .await
            .map_err(|e| anyhow!("read current slot from L1: {e}"))?;
        let (root_pda, _) = pipe_privacy_ring::solana_l1::root_buffer_pda(&program_id)
            .map_err(|e| anyhow!("{e}"))?;
        let root_bytes = l1_client
            .get_account_data(&root_pda, slot)
            .await
            .map_err(|e| anyhow!("read root buffer from L1: {e}"))?
            .ok_or_else(|| {
                anyhow!("privacy ring is not initialized on this cluster (no root buffer account)")
            })?;
        let root_fr = pipe_privacy_ring::solana_l1::decode_root_buffer_account(&root_bytes)
            .map_err(|e| anyhow!("{e}"))?
            .recent_roots()
            .into_iter()
            .next()
            .and_then(|r| Fr::from_be_bytes_canonical(&r))
            .ok_or_else(|| anyhow!("L1 root buffer holds no usable Merkle root"))?;
        (root_fr, slot)
    } else {
        (MerkleTree::new().root(), 0)
    };
    let expiry_slot = args
        .expiry_slot
        .unwrap_or_else(|| head_slot.saturating_add(DEFAULT_MAX_EXPIRY_SLOT_DELTA));
    ShieldedWalletState::validate_expiry_slot(
        head_slot,
        expiry_slot,
        DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        args.allow_long_expiry,
    )
    .map_err(|e| anyhow!("{e}"))?;

    let mut outs = Vec::with_capacity(buckets.len());
    for amt in &buckets {
        outs.push(HybridOutputSpec {
            recipient: kp.shielded_address_v2(),
            asset,
            amount: *amt,
            memo: [0u8; NOTE_MEMO_LEN],
        });
    }
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::from_u64(args.amount),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(expiry_slot),
        is_shield: Fr::ONE,
    };
    let prover = load_prover(&args.common, program_id, policy)?;
    let mut rng = OsRng;
    let built = prover
        .build_transfer_hybrid_with_l1_meta(
            &mut rng,
            &kp,
            &[],
            &outs,
            merkle_root,
            ctx,
            None,
            Some(mint_bytes).filter(|m| *m != [0u8; 32]),
            Some(token_program),
        )
        .map_err(|e| anyhow!("local hybrid PQ proof generation failed: {e}"))?;

    // The blinding factors exist only in `built`. Persist them before anything is broadcast, so a
    // crash, lost RPC reply or missing Edge ciphertext can never strand the deposit.
    if direct_l1 || args.submit {
        let ivk = kp.incoming_viewing_key();
        wallet.record_pending_outputs(
            &built.output_utxos,
            |pk| ivk.owns_owner_pk_hash(pk),
            &mint_bytes,
            expiry_slot,
            now_unix_secs(),
        );
        let (_, notes) = built.envelope.unpack()?;
        chain::remember_outgoing(
            &mut wallet,
            &built.instruction.nullifiers[0],
            2,
            notes.iter().map(|n| n.to_bytes().to_vec()),
            expiry_slot,
        );
        wallet
            .save_encrypted(&dir, &passphrase)
            .context("save note openings before broadcasting the deposit")?;
    }

    let mut submitted = false;
    let mut relay_resp = Value::Null;
    let mut l1_signature: Option<String> = None;
    let mut notes_published = false;
    if direct_l1 {
        use pipe_edge::privacy_l1::{
            load_relayer_keypair, SolanaL1Client, DEFAULT_COMPUTE_UNIT_LIMIT,
        };
        use pipe_privacy_ring::solana_l1::{
            associated_token_address_for_program, build_transact_vault_solana_tx, vault_pda,
            TransactVaultAccounts,
        };
        let payer_path = args.payer_keypair.as_ref().unwrap();
        let payer_kp = load_relayer_keypair(payer_path).map_err(|e| anyhow!("{e}"))?;
        let payer_pk = payer_kp.verifying_key().to_bytes();
        let rpc_url = args.common.l1_rpc_url.clone().unwrap();
        let l1_client = SolanaL1Client::new(rpc_url).map_err(|e| anyhow!("{e}"))?;
        let blockhash = l1_client
            .get_latest_blockhash()
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let (v_pda, _) = vault_pda(&program_id, &mint_bytes).map_err(|e| anyhow!("{e}"))?;
        let vault_ta = associated_token_address_for_program(&v_pda, &mint_bytes, &token_program)
            .map_err(|e| anyhow!("{e}"))?;
        let user_ta = associated_token_address_for_program(&payer_pk, &mint_bytes, &token_program)
            .map_err(|e| anyhow!("{e}"))?;
        let vault_accs = TransactVaultAccounts {
            mint: mint_bytes,
            token_program,
            vault_token_account: vault_ta,
            user_token_account: user_ta,
            relayer_token_account: None,
        };
        let tx_wire = build_transact_vault_solana_tx(
            &payer_kp,
            blockhash,
            program_id,
            &vault_accs,
            DEFAULT_COMPUTE_UNIT_LIMIT,
            args.priority_fee_microlamports,
            &built.instruction,
        )
        .map_err(|e| anyhow!("{e}"))?;
        let sig = l1_client
            .send_and_confirm(&tx_wire)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        l1_signature = Some(sig);
        submitted = true;
        eprintln!("deposit confirmed on Solana L1");
        // With its encrypted notes on chain, the deposit can be recovered from the seed alone.
        let notes = wallet.outgoing_notes.last().cloned();
        if let Some(notes) = notes {
            let price = args.priority_fee_microlamports;
            match chain::publish_notes(&l1_client, &payer_kp, program_id, &notes, price).await {
                Ok(_) => notes_published = true,
                Err(e) => eprintln!(
                    "warning: {e}\nThe deposit is safe in this wallet, but a backup seed cannot recover it until you run `pipe privacy publish-notes`."
                ),
            }
        }
    } else if args.submit {
        let relay_url = format!(
            "{}/_pipe/privacy/v1/relay",
            args.edge_url.trim_end_matches('/')
        );
        let resp = client
            .post(&relay_url)
            .header("content-type", "application/octet-stream")
            .body(built.envelope.as_bytes().to_vec())
            .send()
            .await
            .with_context(|| format!("submit hybrid PQ shielded envelope to {relay_url}"))?;
        let status = resp.status();
        relay_resp = resp.json().await.unwrap_or(Value::Null);
        ensure!(
            status.is_success(),
            "edge relay rejected shield: {relay_resp}"
        );
        submitted = true;
        eprintln!(
            "submitted padded {}-byte hybrid PQ PRV2 shield envelope to {}",
            built.envelope.as_bytes().len(),
            args.edge_url
        );
    }

    wallet.save_encrypted(&dir, &passphrase)?;
    emit_json(
        json!({
            "action": "shield",
            "amount": args.amount,
            "mint": args.mint,
            "asset_hex": hex::encode(asset.to_be_bytes()),
            "denomination_buckets": buckets,
            "expiry_slot": expiry_slot,
            "tx_binding_hash_hex": hex::encode(built.tx_binding_hash.to_be_bytes()),
            "out_commitments_hex": built.instruction.out_commitments.iter().map(hex::encode).collect::<Vec<_>>(),
            "envelope_bytes": built.envelope.as_bytes().len(),
            "envelope_version": 2,
            "submitted": submitted,
            "direct_l1": direct_l1,
            "l1_signature": l1_signature,
            "notes_published": notes_published,
            "first_nullifier_hex": hex::encode(built.instruction.nullifiers[0]),
            "pending_outputs": wallet.pending_outputs.len(),
            "relay": relay_resp,
        }),
        json_flag,
    )
}

fn reserved_until(expiry_slot: u64, what: &str) -> String {
    format!(
        "{what} (in case it was delivered anyway, the notes stay reserved until slot {expiry_slot}; run `pipe privacy sync` after that. It says whether the payment landed; pay again only if it did not)"
    )
}

/// How well a spend of `selected` hides, judged by how many transfers happened since the newest of
/// these notes was made: an observer looks for a deposit shortly before a withdrawal. Thresholds
/// come from `scripts/privacy-pool-sim.py`.
fn privacy_estimate(wallet: &ShieldedWalletState, selected: &[StoredNote]) -> Value {
    let leaves = wallet.synced_commitments_hex.len() as u64;
    let per_transfer = pipe_privacy_ring::DEFAULT_N_OUT as u64;
    let newest = selected.iter().map(|n| n.leaf_index).max().unwrap_or(0);
    let since = (leaves / per_transfer).saturating_sub(newest / per_transfer + 1);
    let weak = since < MIN_TRANSFERS_BEFORE_SPEND;
    if weak {
        eprintln!(
            "warning: weak privacy. Only {since} transfers happened in the pool since these notes were made (recommended: {MIN_TRANSFERS_BEFORE_SPEND} or more), so this spend may be linkable to them. Waiting helps; so does withdrawing a different amount than you deposited."
        );
    }
    json!({
        "pool_transfers": leaves / per_transfer,
        "transfers_since_notes_were_made": since,
        "weak": weak,
    })
}

/// Choose up to four notes: the smallest one that is enough, or else the largest ones. Taking them
/// in wallet order would let anybody block a wallet by sending it worthless notes.
fn select_notes_for_spend(
    wallet: &ShieldedWalletState,
    asset_hex: &str,
    needed: u64,
) -> Result<(Vec<StoredNote>, u64)> {
    let (reserved, mut usable): (Vec<_>, Vec<_>) = wallet
        .notes
        .iter()
        .filter(|n| !n.spent && n.asset_hex == asset_hex && n.amount > 0)
        .partition(|n| wallet.is_nullifier_pending(&n.nullifier_hex));
    // Among equals the oldest hides best.
    usable.sort_by_key(|n| (std::cmp::Reverse(n.amount), n.leaf_index));
    let single = usable.iter().filter(|n| n.amount >= needed);
    let selected: Vec<StoredNote> = match single.min_by_key(|n| (n.amount, n.leaf_index)) {
        Some(note) => vec![(*note).clone()],
        None => {
            let mut total = 0u64;
            let mut take = Vec::new();
            for note in usable.iter().take(pipe_privacy_ring::DEFAULT_N_IN) {
                if total >= needed {
                    break;
                }
                total = total.saturating_add(note.amount);
                take.push((*note).clone());
            }
            take
        }
    };
    let sum = |notes: &mut dyn Iterator<Item = u64>| notes.fold(0u64, u64::saturating_add);
    let total = sum(&mut selected.iter().map(|n| n.amount));
    ensure!(
        total >= needed,
        "insufficient shielded balance: need {needed}, but the {} largest of {} available notes hold {total} (at most {} fit in one payment); {} more are reserved by payments in flight (run `pipe privacy sync`)",
        selected.len(),
        usable.len(),
        pipe_privacy_ring::DEFAULT_N_IN,
        sum(&mut reserved.iter().map(|n| n.amount)),
    );
    Ok((selected, total))
}

/// Whether the exit hop, by its own account, would settle this payment. It drops one that does not
/// pay for itself and cannot deliver one while its Solana node is down, in both cases without
/// telling anybody. The notes would then stay reserved until the payment expires.
fn check_exit(capability: &Value, mint: &[u8; 32], relayer_fee: u64) -> Result<()> {
    ensure!(
        capability["l1_stalled"].as_bool() != Some(true),
        "the exit hop has lost contact with Solana; nothing was sent. Choose another last --hop-url, or sync again later"
    );
    let minimum = capability["min_relayer_fees"].as_array();
    let Some(minimum) = minimum.filter(|m| !m.is_empty()) else {
        return Ok(());
    };
    let mint = bs58::encode(mint).into_string();
    let atoms = minimum
        .iter()
        .find(|m| m["mint"].as_str() == Some(&mint))
        .and_then(|m| m["atoms"].as_u64())
        .ok_or_else(|| anyhow!("the exit hop does not settle transfers of mint {mint}"))?;
    ensure!(
        relayer_fee >= atoms,
        "the exit hop asks for a relayer fee of at least {atoms}; pass --relayer-fee {atoms}"
    );
    Ok(())
}

async fn resolve_hop_descriptors(
    client: &reqwest::Client,
    wallet: &mut ShieldedWalletState,
    hop_urls: &[String],
    hops: usize,
    mint: &[u8; 32],
    relayer_fee: u64,
) -> Result<Vec<MixNodeDescriptor>> {
    ensure!(
        (MIN_MIX_HOPS..=MAX_MIX_HOPS).contains(&hops),
        "hops must be {MIN_MIX_HOPS} or {MAX_MIX_HOPS} (entry PoP must never sign L1 fee-payer tx directly)"
    );
    ensure!(
        hop_urls.len() == hops,
        "expected exactly {hops} distinct --hop-url entries (independent operators required), got {}",
        hop_urls.len()
    );
    let mut descriptors = Vec::with_capacity(hops);
    let now = now_unix_secs();
    for (i, u) in hop_urls.iter().enumerate() {
        let known = wallet.hops.get(edge_key(u));
        let known = known.filter(|h| now.saturating_sub(h.fetched_at_unix) <= MAX_HOP_AGE_SECS);
        let capability = match known {
            Some(hop) => hop.capability.clone(),
            None => {
                if i + 1 == hops {
                    eprintln!(
                        "note: the last hop, {u}, sees this computer's address just before the payment. To avoid that, run `pipe privacy sync --hop-url {u}` some time before paying"
                    );
                }
                let capability = fetch_capability(client, u).await?;
                let hop = KnownHop {
                    capability: capability.clone(),
                    fetched_at_unix: now,
                };
                wallet.hops.insert(edge_key(u).to_owned(), hop);
                capability
            }
        };
        let descriptor = hop_descriptor(u, &capability)?;
        if i + 1 == hops {
            check_exit(&capability, mint, relayer_fee)?;
        }
        descriptors.push(descriptor);
    }
    Ok(descriptors)
}

async fn run_send(args: SendArgs, json_flag: bool) -> Result<()> {
    ensure!(args.amount > 0, "send amount must be > 0");
    ensure!(
        (MIN_MIX_HOPS..=MAX_MIX_HOPS).contains(&args.hops),
        "hops must be 2 or 3"
    );
    let recipient = RecipientAddress::decode(&args.to)
        .ok_or_else(|| anyhow!("invalid shielded address (expected ppriv2... or ppriv1...; addresses from before the sol_poseidon change must be reissued)"))?;
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let passphrase = read_passphrase(&args.common)?;
    let _lock = lock_wallet(&dir)?;
    let mut wallet = ShieldedWalletState::load_encrypted(&dir, &passphrase)?;
    ensure!(
        !wallet.watch_only,
        "watch-only IVK wallet cannot send (zero spend authority)"
    );
    let program_id = wallet.ring_program_id()?;
    let kp = ShieldedKeypair::from_seed(wallet.master_seed()?);
    let mint_bytes = parse_pubkey32(&args.mint)?;
    let token_program = parse_token_program_id(&args.token_program)?;
    let asset = mint_to_asset_fr(&mint_bytes);
    let asset_hex = hex::encode(asset.to_be_bytes());
    let needed = args
        .amount
        .checked_add(args.relayer_fee)
        .ok_or_else(|| anyhow!("amount + fee overflow"))?;

    let client = anonymous_http_client()?;
    let mut edge =
        fetch_roots_and_root_fr(&client, &args.edge_url, &mut wallet, &args.common).await?;
    wallet.known_roots_hex = std::mem::take(&mut edge.roots);
    let head_slot = edge.head_slot;

    if !args.force_post_restore_spend {
        if let Err(remaining) = wallet.check_restore_wait_guard(head_slot) {
            bail!(
                "restore Link-or-Wait guard: wait {remaining} more slots (until slot {}) before spending (or pass --force-post-restore-spend)",
                wallet.restore_wait_until_slot
            );
        }
    }
    let expiry_slot = edge.expiry_slot(args.expiry_slot, args.allow_long_expiry)?;

    let (selected, total_in) = select_notes_for_spend(&wallet, &asset_hex, needed)?;
    enforce_spend_delay(
        &selected,
        args.min_spend_delay_secs,
        args.force_immediate_spend,
    )?;
    let change = total_in - needed;
    let privacy = privacy_estimate(&wallet, &selected);

    // Strictly local Merkle path computation (NEVER queries `/witness?leaf=N` over the network).
    let leaves: Vec<u64> = selected.iter().map(|n| n.leaf_index).collect();
    let local_tree = wallet
        .spend_anchor(&leaves)
        .context("rebuild local Merkle tree from synced commitments")?
        .ok_or_else(|| {
            anyhow!(
                "local synced Merkle root is not in verified root history; run `pipe privacy sync`"
            )
        })?;
    let merkle_root = local_tree.root();

    let mut owned_inputs = Vec::with_capacity(selected.len());
    for n in &selected {
        let utxo = n.to_utxo().ok_or_else(|| anyhow!("corrupt stored note"))?;
        let path = local_tree.proof(n.leaf_index).ok_or_else(|| {
            anyhow!(
                "local Merkle tree missing leaf {}; run `pipe privacy sync`",
                n.leaf_index
            )
        })?;
        owned_inputs.push(OwnedNote {
            utxo,
            leaf_index: n.leaf_index,
            path,
        });
    }

    let descriptors = resolve_hop_descriptors(
        &client,
        &mut wallet,
        &args.hop_urls,
        args.hops,
        &mint_bytes,
        args.relayer_fee,
    )
    .await?;
    let relayer_pk_hash = if args.relayer_fee > 0 {
        let exit_relayer_hex = descriptors
            .last()
            .map(|d| d.l1_relayer_pubkey_hex.trim())
            .unwrap_or("");
        ensure!(
            !exit_relayer_hex.is_empty(),
            "exit mix hop does not advertise l1_relayer_pubkey_hex; required to bind relayer_fee > 0"
        );
        let relayer_pk = parse_pubkey32(exit_relayer_hex)?;
        pubkey_to_fr(&relayer_pk)
    } else {
        Fr::ZERO
    };

    let ctx = TxContext {
        relayer_pk_hash,
        relayer_fee: Fr::from_u64(args.relayer_fee),
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::ZERO,
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(expiry_slot),
        is_shield: Fr::ZERO,
    };

    let prover = load_prover(&args.common, program_id, DenominationPolicy::Unrestricted)?;
    let diversity = if args.allow_local_mix {
        RouteDiversityPolicy::AllowLocalTest
    } else {
        RouteDiversityPolicy::StrictMultiOperator
    };
    let mut rng = OsRng;
    let (tx_binding_hash, output_utxos, onion, envelope_version, first_nullifier, notes) =
        match recipient {
            RecipientAddress::V2(addr_v2) => {
                let mut outs = vec![HybridOutputSpec {
                    recipient: *addr_v2,
                    asset,
                    amount: args.amount,
                    memo: [0u8; NOTE_MEMO_LEN],
                }];
                if change > 0 {
                    outs.push(HybridOutputSpec {
                        recipient: kp.shielded_address_v2(),
                        asset,
                        amount: change,
                        memo: [0u8; NOTE_MEMO_LEN],
                    });
                }
                let (fee_mint, fee_tp) = if args.relayer_fee > 0 && mint_bytes != [0u8; 32] {
                    (Some(mint_bytes), Some(token_program))
                } else {
                    (None, None)
                };
                let built = prover
                    .build_transfer_hybrid_with_l1_meta(
                        &mut rng,
                        &kp,
                        &owned_inputs,
                        &outs,
                        merkle_root,
                        ctx,
                        None,
                        fee_mint,
                        fee_tp,
                    )
                    .map_err(|e| anyhow!("local hybrid PQ send proof failed: {e}"))?;
                let onion = build_onion_packet_v2_with_policy(
                    &mut rng,
                    &descriptors,
                    &built.envelope,
                    diversity,
                )
                .map_err(|e| anyhow!("build v2 onion packet failed: {e}"))?;
                let (ix, notes) = built.envelope.unpack()?;
                let notes: Vec<Vec<u8>> = notes.iter().map(|n| n.to_bytes().to_vec()).collect();
                (
                    built.tx_binding_hash,
                    built.output_utxos,
                    onion,
                    2u8,
                    ix.nullifiers[0],
                    notes,
                )
            }
            RecipientAddress::V1(addr_v1) => {
                let mut outs = vec![OutputSpec {
                    recipient: addr_v1,
                    asset,
                    amount: args.amount,
                    memo: [0u8; NOTE_MEMO_LEN],
                }];
                if change > 0 {
                    outs.push(OutputSpec {
                        recipient: kp.shielded_address(),
                        asset,
                        amount: change,
                        memo: [0u8; NOTE_MEMO_LEN],
                    });
                }
                let (fee_mint, fee_tp) = if args.relayer_fee > 0 && mint_bytes != [0u8; 32] {
                    (Some(mint_bytes), Some(token_program))
                } else {
                    (None, None)
                };
                let built = prover
                    .build_transfer_with_l1_meta(
                        &mut rng,
                        &kp,
                        &owned_inputs,
                        &outs,
                        merkle_root,
                        ctx,
                        None,
                        fee_mint,
                        fee_tp,
                    )
                    .map_err(|e| anyhow!("local send proof failed: {e}"))?;
                let onion = build_onion_packet_with_policy(
                    &mut rng,
                    &descriptors,
                    &built.envelope,
                    diversity,
                )
                .map_err(|e| anyhow!("build onion packet failed: {e}"))?;
                let (ix, notes) = built.envelope.unpack()?;
                let notes: Vec<Vec<u8>> = notes.iter().map(|n| n.to_bytes().to_vec()).collect();
                (
                    built.tx_binding_hash,
                    built.output_utxos,
                    onion,
                    1u8,
                    ix.nullifiers[0],
                    notes,
                )
            }
        };

    let binding_hex = hex::encode(tx_binding_hash.to_be_bytes());
    let out_commitments_hex = commitments_hex(&output_utxos);
    let payment_id = out_commitments_hex[0].clone();
    // Before broadcasting: keep the change note's opening, whose blinding exists nowhere else, and
    // reserve the inputs. A lost reply or a refusal does not prove that the packet went nowhere,
    // and paying again from other notes could pay twice. The reservation ends at `expiry_slot`.
    if args.submit {
        let ivk = kp.incoming_viewing_key();
        wallet.record_pending_outputs(
            &output_utxos,
            |pk| ivk.owns_owner_pk_hash(pk),
            &mint_bytes,
            expiry_slot,
            now_unix_secs(),
        );
        chain::remember_outgoing(
            &mut wallet,
            &first_nullifier,
            envelope_version,
            notes.into_iter(),
            expiry_slot,
        );
        wallet.record_pending_spend(PendingSpend {
            tx_binding_hash_hex: binding_hex.clone(),
            nullifiers_hex: selected.iter().map(|sn| sn.nullifier_hex.clone()).collect(),
            out_commitments_hex,
            expiry_slot,
            submitted_at_unix: now_unix_secs(),
            amount: args.amount,
            asset_hex: asset_hex.clone(),
        });
        wallet
            .save_encrypted(&dir, &passphrase)
            .context("save change note opening before broadcasting")?;
    }

    let mut submitted = false;
    let mut entry_resp = Value::Null;
    if args.submit {
        let entry_url = format!(
            "{}/_pipe/privacy/v1/onion",
            descriptors[0].endpoint_url.trim_end_matches('/')
        );
        let resp = client
            .post(&entry_url)
            .header("content-type", "application/octet-stream")
            .body(onion.as_bytes().to_vec())
            .send()
            .await
            .with_context(|| reserved_until(expiry_slot, &entry_url))?;
        let status = resp.status();
        entry_resp = resp.json().await.unwrap_or(Value::Null);
        ensure!(
            status.is_success(),
            "{}: {entry_resp}",
            reserved_until(expiry_slot, "entry mix rejected onion")
        );
        submitted = true;
    }

    emit_json(
        json!({
            "action": "send",
            "amount": args.amount,
            "change": change,
            "relayer_fee": args.relayer_fee,
            "hops": args.hops,
            "privacy": privacy,
            "expiry_slot": expiry_slot,
            "envelope_version": envelope_version,
            "payment_id": payment_id,
            "tx_binding_hash_hex": binding_hex,
            "onion_packet_bytes": onion.as_bytes().len(),
            "submitted": submitted,
            "entry_response": entry_resp,
        }),
        json_flag,
    )
}

async fn run_unshield(args: UnshieldArgs, json_flag: bool) -> Result<()> {
    ensure!(args.amount > 0, "unshield amount must be > 0");
    let policy = if args.allow_non_power_of_two {
        DenominationPolicy::Unrestricted
    } else {
        DenominationPolicy::PowerOfTwo
    };
    ensure!(
        policy.is_valid_delta(args.amount),
        "denomination policy: unshield amount {} is not a power of two (pass --allow-non-power-of-two to override)",
        args.amount
    );
    ensure!(
        (MIN_MIX_HOPS..=MAX_MIX_HOPS).contains(&args.hops),
        "hops must be 2 or 3"
    );
    let recipient_pk = parse_pubkey32(&args.to)?;
    ensure!(
        recipient_pk != [0u8; 32],
        "unshield recipient pubkey must not be the all-zero System Program address"
    );
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let passphrase = read_passphrase(&args.common)?;
    let _lock = lock_wallet(&dir)?;
    let mut wallet = ShieldedWalletState::load_encrypted(&dir, &passphrase)?;
    ensure!(
        !wallet.watch_only,
        "watch-only IVK wallet cannot unshield (zero spend authority)"
    );
    let program_id = wallet.ring_program_id()?;
    let kp = ShieldedKeypair::from_seed(wallet.master_seed()?);
    let mint_bytes = parse_pubkey32(&args.mint)?;
    let token_program = parse_token_program_id(&args.token_program)?;
    let asset = mint_to_asset_fr(&mint_bytes);
    let asset_hex = hex::encode(asset.to_be_bytes());
    let needed = args
        .amount
        .checked_add(args.relayer_fee)
        .ok_or_else(|| anyhow!("amount + fee overflow"))?;

    let client = anonymous_http_client()?;
    let mut edge =
        fetch_roots_and_root_fr(&client, &args.edge_url, &mut wallet, &args.common).await?;
    wallet.known_roots_hex = std::mem::take(&mut edge.roots);
    let head_slot = edge.head_slot;

    if !args.force_post_restore_spend {
        if let Err(remaining) = wallet.check_restore_wait_guard(head_slot) {
            bail!(
                "restore Link-or-Wait guard: wait {remaining} more slots (until slot {}) before unshielding (or pass --force-post-restore-spend)",
                wallet.restore_wait_until_slot
            );
        }
    }
    let expiry_slot = edge.expiry_slot(args.expiry_slot, args.allow_long_expiry)?;

    let (selected, total_in) = select_notes_for_spend(&wallet, &asset_hex, needed)?;
    enforce_spend_delay(
        &selected,
        args.min_spend_delay_secs,
        args.force_immediate_spend,
    )?;
    let change = total_in - needed;
    let privacy = privacy_estimate(&wallet, &selected);

    // Strictly local Merkle path computation (NEVER queries `/witness?leaf=N` over the network).
    let leaves: Vec<u64> = selected.iter().map(|n| n.leaf_index).collect();
    let local_tree = wallet
        .spend_anchor(&leaves)
        .context("rebuild local Merkle tree from synced commitments")?
        .ok_or_else(|| {
            anyhow!(
                "local synced Merkle root is not in verified root history; run `pipe privacy sync`"
            )
        })?;
    let merkle_root = local_tree.root();

    let mut owned_inputs = Vec::with_capacity(selected.len());
    for n in &selected {
        let utxo = n.to_utxo().ok_or_else(|| anyhow!("corrupt stored note"))?;
        let path = local_tree.proof(n.leaf_index).ok_or_else(|| {
            anyhow!(
                "local Merkle tree missing leaf {}; run `pipe privacy sync`",
                n.leaf_index
            )
        })?;
        owned_inputs.push(OwnedNote {
            utxo,
            leaf_index: n.leaf_index,
            path,
        });
    }

    let descriptors = resolve_hop_descriptors(
        &client,
        &mut wallet,
        &args.hop_urls,
        args.hops,
        &mint_bytes,
        args.relayer_fee,
    )
    .await?;
    let relayer_pk_hash = if args.relayer_fee > 0 {
        let exit_relayer_hex = descriptors
            .last()
            .map(|d| d.l1_relayer_pubkey_hex.trim())
            .unwrap_or("");
        ensure!(
            !exit_relayer_hex.is_empty(),
            "exit mix hop does not advertise l1_relayer_pubkey_hex; required to bind relayer_fee > 0"
        );
        let relayer_pk = parse_pubkey32(exit_relayer_hex)?;
        pubkey_to_fr(&relayer_pk)
    } else {
        Fr::ZERO
    };

    let mut outs = Vec::new();
    if change > 0 {
        outs.push(HybridOutputSpec {
            recipient: kp.shielded_address_v2(),
            asset,
            amount: change,
            memo: [0u8; NOTE_MEMO_LEN],
        });
    }
    let ctx = TxContext {
        relayer_pk_hash,
        relayer_fee: Fr::from_u64(args.relayer_fee),
        unshield_recipient_hash: pubkey_to_fr(&recipient_pk),
        public_delta_amount: Fr::from_u64(args.amount),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(expiry_slot),
        is_shield: Fr::ZERO,
    };

    let prover = load_prover(&args.common, program_id, policy)?;
    let mut rng = OsRng;
    let built = prover
        .build_transfer_hybrid_with_l1_meta(
            &mut rng,
            &kp,
            &owned_inputs,
            &outs,
            merkle_root,
            ctx,
            Some(recipient_pk),
            Some(mint_bytes).filter(|m| *m != [0u8; 32]),
            Some(token_program),
        )
        .map_err(|e| anyhow!("local unshield proof failed: {e}"))?;

    let diversity = if args.allow_local_mix {
        RouteDiversityPolicy::AllowLocalTest
    } else {
        RouteDiversityPolicy::StrictMultiOperator
    };
    let onion =
        build_onion_packet_v2_with_policy(&mut rng, &descriptors, &built.envelope, diversity)
            .map_err(|e| anyhow!("build v2 onion packet failed: {e}"))?;

    let binding_hex = hex::encode(built.tx_binding_hash.to_be_bytes());
    let out_commitments_hex = commitments_hex(&built.output_utxos);
    let payment_id = out_commitments_hex[0].clone();
    // Before broadcasting: keep the change note's opening, whose blinding exists nowhere else, and
    // reserve the inputs. A lost reply or a refusal does not prove that the packet went nowhere,
    // and paying again from other notes could pay twice. The reservation ends at `expiry_slot`.
    if args.submit {
        let ivk = kp.incoming_viewing_key();
        wallet.record_pending_outputs(
            &built.output_utxos,
            |pk| ivk.owns_owner_pk_hash(pk),
            &mint_bytes,
            expiry_slot,
            now_unix_secs(),
        );
        let (_, notes) = built.envelope.unpack()?;
        chain::remember_outgoing(
            &mut wallet,
            &built.instruction.nullifiers[0],
            2,
            notes.iter().map(|n| n.to_bytes().to_vec()),
            expiry_slot,
        );
        wallet.record_pending_spend(PendingSpend {
            tx_binding_hash_hex: binding_hex.clone(),
            nullifiers_hex: selected.iter().map(|sn| sn.nullifier_hex.clone()).collect(),
            out_commitments_hex,
            expiry_slot,
            submitted_at_unix: now_unix_secs(),
            amount: args.amount,
            asset_hex: asset_hex.clone(),
        });
        wallet
            .save_encrypted(&dir, &passphrase)
            .context("save change note opening before broadcasting")?;
    }

    let mut submitted = false;
    let mut entry_resp = Value::Null;
    if args.submit {
        let entry_url = format!(
            "{}/_pipe/privacy/v1/onion",
            descriptors[0].endpoint_url.trim_end_matches('/')
        );
        let resp = client
            .post(&entry_url)
            .header("content-type", "application/octet-stream")
            .body(onion.as_bytes().to_vec())
            .send()
            .await
            .with_context(|| reserved_until(expiry_slot, &entry_url))?;
        let status = resp.status();
        entry_resp = resp.json().await.unwrap_or(Value::Null);
        ensure!(
            status.is_success(),
            "{}: {entry_resp}",
            reserved_until(expiry_slot, "entry mix rejected unshield")
        );
        submitted = true;
    }

    emit_json(
        json!({
            "action": "unshield",
            "to": args.to,
            "amount": args.amount,
            "change": change,
            "relayer_fee": args.relayer_fee,
            "hops": args.hops,
            "privacy": privacy,
            "expiry_slot": expiry_slot,
            "envelope_version": 2,
            "payment_id": payment_id,
            "tx_binding_hash_hex": binding_hex,
            "onion_packet_bytes": onion.as_bytes().len(),
            "submitted": submitted,
            "entry_response": entry_resp,
        }),
        json_flag,
    )
}

/// Most ciphertexts tried per leaf besides the first.
const MAX_ALTERNATES: usize = 8;

/// Put the commitments of one bucket where they belong in the wallet's tree, and return them with
/// their leaves.
///
/// Every note this wallet accepts must come from here. Its tree is compared with Solana, so what is
/// in the tree exists. An edge that could name a leaf beyond it, or leave one out, could show the
/// wallet notes that do not exist.
fn place_leaves(
    wallet: &mut ShieldedWalletState,
    bucket: u64,
    total_leaves: u64,
    items: &[Value],
) -> Result<Vec<(u64, Fr)>> {
    let first = bucket.saturating_mul(NOTE_SYNC_BUCKET_SIZE as u64);
    let mut placed = Vec::new();
    for (leaf, item) in (first..total_leaves).zip(items) {
        let commitment = item["commitment_hex"].as_str().and_then(|h| {
            let bytes: [u8; 32] = hex::decode(h).ok()?.try_into().ok()?;
            Fr::from_be_bytes_canonical(&bytes)
        });
        let commitment = commitment
            .filter(|_| item["leaf_index"].as_u64() == Some(leaf))
            .ok_or_else(|| anyhow!("the edge leaves out or misplaces the note at leaf {leaf}"))?;
        let hex = hex::encode(commitment.to_be_bytes());
        match wallet.synced_commitments_hex.get(leaf as usize) {
            Some(have) => ensure!(
                *have == hex,
                "commitment mismatch at leaf {leaf} (equivocation detected)"
            ),
            None => {
                ensure!(
                    leaf == wallet.synced_commitments_hex.len() as u64,
                    "the edge skipped notes before leaf {leaf}"
                );
                wallet.synced_commitments_hex.push(hex);
            }
        }
        placed.push((leaf, commitment));
    }
    Ok(placed)
}

/// Read one bucket of 64 leaves. Returns the size of the Edge PoP's tree.
async fn sync_note_bucket(
    client: &reqwest::Client,
    wallet: &mut ShieldedWalletState,
    args: &SyncArgs,
    candidates: &mut Candidates,
    bucket: u64,
) -> Result<u64> {
    let program_id = wallet.ring_program_id()?;
    let url = format!(
        "{}/_pipe/privacy/v1/notes?bucket={bucket}",
        args.edge_url.trim_end_matches('/')
    );
    let resp: Value = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("sync encrypted note bucket {bucket}"))?
        .error_for_status()?
        .json()
        .await?;
    let total_leaves = resp["total_leaves"].as_u64().unwrap_or(0);
    let notes_arr = resp["notes"].as_array().cloned().unwrap_or_default();

    ensure!(
        notes_arr.len() == NOTE_SYNC_BUCKET_SIZE,
        "bucket {bucket} size mismatch: expected {NOTE_SYNC_BUCKET_SIZE}, got {}",
        notes_arr.len()
    );
    let head_root_hex = resp["head_root_hex"]
        .as_str()
        .ok_or_else(|| anyhow!("bucket {bucket} missing head_root_hex"))?;
    let label = format!("note bucket {bucket}");
    ensure_root_verified(
        client,
        &args.edge_url,
        wallet,
        &args.common,
        head_root_hex,
        &label,
    )
    .await?;
    let head_root_arr: [u8; 32] = hex::decode(head_root_hex)?
        .try_into()
        .map_err(|_| anyhow!("invalid bucket head_root length"))?;
    let expected_digest_hex = resp["bucket_digest_hex"]
        .as_str()
        .ok_or_else(|| anyhow!("bucket {bucket} missing bucket_digest_hex"))?;
    let digest_entries: Vec<NoteBucketDigestEntry<'_>> = notes_arr
        .iter()
        .map(|item| NoteBucketDigestEntry {
            leaf_index: item["leaf_index"].as_u64().unwrap_or(u64::MAX),
            note_version: item["note_version"].as_u64().unwrap_or(1) as u8,
            commitment_hex: item["commitment_hex"].as_str().unwrap_or_default(),
            epk_hex: item["epk_hex"].as_str().unwrap_or_default(),
            mlkem_ct_hex: item["mlkem768_ct_hex"].as_str().unwrap_or_default(),
            nonce_hex: item["nonce_hex"].as_str().unwrap_or_default(),
            ciphertext_hex: item["ciphertext_hex"].as_str().unwrap_or_default(),
        })
        .collect();
    let computed_digest = compute_note_bucket_digest(
        &program_id,
        bucket,
        total_leaves,
        &head_root_arr,
        &digest_entries,
    );
    ensure!(
        hex::encode(computed_digest) == expected_digest_hex,
        "bucket {bucket} integrity digest mismatch (whole-bucket reject)"
    );
    let sign_msg = note_bucket_sign_message(
        &program_id,
        bucket,
        total_leaves,
        &head_root_arr,
        &computed_digest,
    );
    verify_known_witness(
        wallet,
        &args.common,
        &args.edge_url,
        &resp,
        &sign_msg,
        &label,
    )?;

    let commitments = place_leaves(wallet, bucket, total_leaves, &notes_arr)?;
    for (item, (leaf_index, commitment)) in notes_arr.iter().zip(commitments) {
        // Whether to read this bucket again must not depend on what this wallet found in it: the PoP
        // would learn from the difference which notes are whose.
        let missing = item["epk_hex"]
            .as_str()
            .is_none_or(|h| h.bytes().all(|b| b == b'0'));
        if missing || item["provisional"].as_bool().unwrap_or(false) {
            wallet.unread_leaves.insert(leaf_index);
        } else {
            wallet.unread_leaves.remove(&leaf_index);
        }
        // What was dropped before the last sync from L1 was tried then.
        if item["crowded_slot"].as_u64().unwrap_or(0) > wallet.l1_synced_slot {
            wallet.crowded_leaves.insert(leaf_index);
        }
        // Anybody can offer ciphertexts for a leaf, so there may be several. Only a genuine one
        // decrypts to the commitment.
        let alternates = item["alternates"].as_array().into_iter().flatten();
        for candidate in std::iter::once(item).chain(alternates.take(MAX_ALTERNATES)) {
            let mut wire = Vec::new();
            for part in ["epk_hex", "mlkem768_ct_hex", "nonce_hex", "ciphertext_hex"] {
                let part = candidate[part].as_str().unwrap_or_default();
                wire.extend(hex::decode(part).unwrap_or_default());
            }
            candidates.push(leaf_index, &wire, commitment);
        }
    }

    Ok(total_leaves)
}

fn commitments_hex(outputs: &[Utxo]) -> Vec<String> {
    let commitments = outputs.iter().map(utxo_hash);
    commitments
        .map(|cm| hex::encode(cm.to_be_bytes()))
        .collect()
}

/// Say how payments ended whose fate was open, so that nobody makes one twice.
fn report_settled(spends: &[SettledSpend]) {
    for s in spends {
        let fate = if s.landed {
            "landed; do not send it again"
        } else {
            "expired without landing; its notes are available again"
        };
        eprintln!("payment of {} ({}): {fate}", s.amount, s.payment_id);
    }
}

async fn run_publish_notes(args: PublishNotesArgs, json_flag: bool) -> Result<()> {
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let passphrase = read_passphrase(&args.common)?;
    let _lock = lock_wallet(&dir)?;
    let mut wallet = ShieldedWalletState::load_encrypted(&dir, &passphrase)?;
    let program_id = wallet.ring_program_id()?;
    let payer = pipe_edge::privacy_l1::load_relayer_keypair(&args.payer_keypair)
        .map_err(|e| anyhow!("{e}"))?;
    let client = l1_client(&args.common)?;
    // Find out which transfers landed, and which notes somebody has published already.
    let keys = ScanKeys::of(&wallet)?;
    let report =
        chain::sync_from_chain(&chain::Nodes::of(&args.common)?, &mut wallet, &keys).await?;
    wallet.save_encrypted(&dir, &passphrase)?;
    report_settled(&report.settled_spends);
    let landed: Vec<_> = wallet
        .outgoing_notes
        .iter()
        .filter(|o| {
            let mut landed = wallet.l1_transfers.iter();
            landed.any(|t| t.first_nullifier_hex() == o.first_nullifier_hex)
        })
        .cloned()
        .collect();
    let mut transactions = 0;
    for notes in &landed {
        let price = args.priority_fee_microlamports;
        transactions += chain::publish_notes(&client, &payer, program_id, notes, price).await?;
    }
    emit_json(
        json!({
            "action": "publish_notes",
            "transfers": landed.len(),
            "transactions": transactions,
            "settled_spends": report.settled_spends,
            "waiting_to_land": wallet.outgoing_notes.len() - landed.len(),
        }),
        json_flag,
    )
}

async fn run_sync(args: SyncArgs, json_flag: bool) -> Result<()> {
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let passphrase = read_passphrase(&args.common)?;
    let _lock = lock_wallet(&dir)?;
    let mut wallet = ShieldedWalletState::load_encrypted(&dir, &passphrase)?;
    let program_id = wallet.ring_program_id()?;
    let keys = ScanKeys::of(&wallet)?;
    if args.from_l1 {
        let report =
            chain::sync_from_chain(&chain::Nodes::of(&args.common)?, &mut wallet, &keys).await?;
        wallet.save_encrypted(&dir, &passphrase)?;
        report_settled(&report.settled_spends);
        return emit_json(
            json!({
                "action": "sync",
                "from_l1": true,
                "head_slot": report.slot,
                "local_merkle_leaves": wallet.synced_commitments_hex.len(),
                "pool_transfers": report.transfers,
                "watch_only": wallet.watch_only,
                "discovered_notes": report.discovered,
                "failed_transfers_dropped": report.failed_transfers_dropped,
                "pending_outputs": wallet.pending_outputs.len(),
                "total_owned_notes": wallet.notes.len(),
                "pending_spends": wallet.pending_spends.len(),
                "settled_spends": report.settled_spends,
                "unpublished_notes": wallet.outgoing_notes.len(),
            }),
            json_flag,
        );
    }

    // Before asking the edge, which will most likely have indexed this much. The same request for
    // every wallet, so it does not tell the RPC node which payments are waiting.
    let ring_now = match &args.common.l1_rpc_url {
        Some(_) if !wallet.pending_spends.is_empty() => Some(
            chain::Nodes::of(&args.common)?
                .ring_checkpoint(&program_id)
                .await?,
        ),
        _ => None,
    };
    let client = anonymous_http_client()?;
    let edge = fetch_roots_and_root_fr(&client, &args.edge_url, &mut wallet, &args.common).await?;
    let head_slot = edge.head_slot;
    wallet.known_roots_hex = edge.roots;

    // 1. Sync fixed 64-note buckets with hybrid Ed25519 + ML-DSA-65 witness pinning. Older buckets
    // with leaves whose ciphertext was missing or doubtful are read again.
    let mut discovered = 0u64;
    let mut candidates = Candidates::default();
    let leaves_before = wallet.synced_commitments_hex.len();
    let mut bucket = wallet.synced_bucket_cursor;
    let reread = wallet.buckets_to_reread();
    for old in reread {
        sync_note_bucket(&client, &mut wallet, &args, &mut candidates, old).await?;
    }
    let latest_total_leaves = loop {
        let total_leaves =
            sync_note_bucket(&client, &mut wallet, &args, &mut candidates, bucket).await?;
        if let Some(full) = candidates.take_if_full() {
            discovered += keys.scan(&mut wallet, &program_id, full, head_slot);
        }
        if (bucket + 1).saturating_mul(NOTE_SYNC_BUCKET_SIZE as u64) >= total_leaves {
            wallet.synced_bucket_cursor = bucket;
            break total_leaves;
        }
        bucket += 1;
    };

    // Every leaf this wallet accepts must be under a verified root. Whether the edge admits that
    // these are all it has does not matter.
    let leaves = wallet.synced_commitments_hex.len();
    if leaves > leaves_before || leaves as u64 == latest_total_leaves {
        let local_tree = wallet.build_local_merkle_tree()?;
        let local_root_hex = hex::encode(local_tree.root().to_be_bytes());
        ensure!(
            wallet.known_roots_hex.iter().any(|r| r == &local_root_hex),
            "rebuilt local Merkle tree root mismatch against verified root history"
        );
    }

    // 2. Sync fixed 64-entry spent-nullifier buckets with hybrid witness pinning.
    // One bucket back: a PoP that restarted may list nullifiers of the same slot in another order.
    let cursor = |w: &ShieldedWalletState| {
        let edge = w.edges.get(edge_key(&args.edge_url));
        edge.map_or(0, |e| e.nullifier_bucket_cursor)
    };
    let mut nf_bucket = cursor(&wallet).saturating_sub(1);
    loop {
        let url = format!(
            "{}/_pipe/privacy/v1/nullifiers?bucket={nf_bucket}",
            args.edge_url.trim_end_matches('/')
        );
        let resp: Value = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("sync nullifier bucket {nf_bucket}"))?
            .error_for_status()?
            .json()
            .await?;
        let total_nullifiers = resp["total_nullifiers"].as_u64().unwrap_or(0);
        let nf_arr = resp["nullifiers"].as_array().cloned().unwrap_or_default();
        ensure!(
            nf_arr.len() == NOTE_SYNC_BUCKET_SIZE,
            "nullifier bucket {nf_bucket} size mismatch"
        );
        let head_root_hex = resp["head_root_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("nullifier bucket {nf_bucket} missing head_root_hex"))?;
        let label = format!("nullifier bucket {nf_bucket}");
        ensure_root_verified(
            &client,
            &args.edge_url,
            &mut wallet,
            &args.common,
            head_root_hex,
            &label,
        )
        .await?;
        let head_root_arr: [u8; 32] = hex::decode(head_root_hex)?
            .try_into()
            .map_err(|_| anyhow!("invalid nullifier bucket head_root length"))?;
        let expected_digest_hex = resp["bucket_digest_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("nullifier bucket {nf_bucket} missing bucket_digest_hex"))?;
        let nf_strings: Vec<&str> = nf_arr
            .iter()
            .map(|v| v.as_str().unwrap_or_default())
            .collect();
        let computed_digest = compute_nullifier_bucket_digest(
            &program_id,
            nf_bucket,
            total_nullifiers,
            &head_root_arr,
            &nf_strings,
        );
        ensure!(
            hex::encode(computed_digest) == expected_digest_hex,
            "nullifier bucket {nf_bucket} integrity digest mismatch"
        );
        let sign_msg = nullifier_bucket_sign_message(
            &program_id,
            nf_bucket,
            total_nullifiers,
            &head_root_arr,
            &computed_digest,
        );
        verify_known_witness(
            &wallet,
            &args.common,
            &args.edge_url,
            &resp,
            &sign_msg,
            &label,
        )?;

        let start = (nf_bucket as usize).saturating_mul(NOTE_SYNC_BUCKET_SIZE);
        for (off, nf_hex) in nf_strings.iter().enumerate() {
            if ((start + off) as u64) < total_nullifiers {
                let nf: Option<[u8; 32]> = hex::decode(nf_hex).ok().and_then(|b| b.try_into().ok());
                let nf = nf.ok_or_else(|| {
                    anyhow!("{label}: the edge claims {total_nullifiers} nullifiers but leaves some out")
                })?;
                wallet.spent_nullifiers_hex.insert(hex::encode(nf));
            }
        }
        let next_start = (nf_bucket + 1).saturating_mul(NOTE_SYNC_BUCKET_SIZE as u64);
        if next_start >= total_nullifiers {
            if let Some(edge) = wallet.edges.get_mut(edge_key(&args.edge_url)) {
                edge.nullifier_bucket_cursor = nf_bucket;
            }
            break;
        }
        nf_bucket += 1;
    }

    refresh_hops(&client, &mut wallet, &args.hop_urls).await;

    // 3. The edges have answered everything. Only now look at what is ours.
    discovered += keys.scan(&mut wallet, &program_id, candidates, head_slot);
    // Self-created notes are matched by commitment, so they are found even without a ciphertext.
    if let Some(nsk) = keys.nullifier_sk {
        discovered += wallet.resolve_pending_outputs(nsk, head_slot) as u64;
    }
    let mut settled_spends = wallet.reconcile_pending_spends(0);
    wallet.last_synced_slot = head_slot;
    for n in &wallet.notes {
        wallet.crowded_leaves.remove(&n.leaf_index);
    }
    // The older checkpoint first: the edge is more likely to have come that far.
    for at in wallet.checkpoint.take().into_iter().chain(ring_now) {
        if wallet
            .pending_spends
            .iter()
            .all(|p| p.expiry_slot >= at.slot)
        {
            continue;
        }
        match wallet.settle_at_checkpoint(&at)? {
            Some(settled) => settled_spends.extend(settled),
            None if wallet.checkpoint.is_none() => wallet.checkpoint = Some(at),
            None => {}
        }
    }
    let overdue = wallet.pending_spends.iter();
    let overdue = overdue.filter(|p| p.expiry_slot < head_slot).count();
    wallet.save_encrypted(&dir, &passphrase)?;
    if overdue > 0 {
        eprintln!(
            "{overdue} payments should have landed by now. Their notes stay reserved until it is certain how they ended: {}. Do not pay again before.",
            if args.common.l1_rpc_url.is_some() {
                "sync again once this edge has caught up with Solana, or use another edge"
            } else {
                "sync with --l1-rpc-url, because the edge alone could be wrong"
            }
        );
    }
    report_settled(&settled_spends);
    if !wallet.crowded_leaves.is_empty() {
        eprintln!(
            "warning: somebody published many versions of {} encrypted notes, and Edge PoPs do not keep them all. If a payment is missing, run `pipe privacy sync --from-l1`.",
            wallet.crowded_leaves.len()
        );
    }
    emit_json(
        json!({
            "action": "sync",
            "buckets_scanned_up_to": bucket,
            "nullifier_buckets_scanned_up_to": nf_bucket,
            "known_roots": wallet.known_roots_hex.len(),
            "head_slot": head_slot,
            "bucket_digests_verified": true,
            "nullifier_buckets_verified": true,
            "hybrid_witness_verified": true,
            "local_merkle_leaves": wallet.synced_commitments_hex.len(),
            "watch_only": wallet.watch_only,
            "discovered_notes": discovered,
            "pending_outputs": wallet.pending_outputs.len(),
            "total_owned_notes": wallet.notes.len(),
            "pending_spends": wallet.pending_spends.len(),
            "settled_spends": settled_spends,
            "overdue_spends": overdue,
            "leaves_without_ciphertext": wallet.unread_leaves.len(),
            "crowded_leaves": wallet.crowded_leaves.len(),
        }),
        json_flag,
    )
}

fn run_export_seed(args: ExportSeedArgs, json_flag: bool) -> Result<()> {
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let passphrase = read_passphrase(&args.common)?;
    let wallet = ShieldedWalletState::load_encrypted(&dir, &passphrase)?;
    ensure!(!wallet.watch_only, "a watch-only wallet has no seed");
    let seed = Zeroizing::new(hex::encode(wallet.master_seed()?));
    write_secret_file(&args.out, &seed)?;
    eprintln!(
        "wrote the master seed to {}. Whoever has it can spend everything in this wallet; move it somewhere offline",
        args.out.display()
    );
    emit_json(
        json!({
            "action": "export_seed",
            "file": args.out.display().to_string(),
        }),
        json_flag,
    )
}

fn run_export_ivk(args: ExportIvkArgs, json_flag: bool) -> Result<()> {
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let passphrase = read_passphrase(&args.common)?;
    let wallet = ShieldedWalletState::load_encrypted(&dir, &passphrase)?;
    let ivk = if wallet.watch_only {
        let s = wallet
            .ivk_encoded
            .as_deref()
            .ok_or_else(|| anyhow!("watch-only wallet missing ivk_encoded"))?;
        IncomingViewingKey::decode(s).ok_or_else(|| anyhow!("corrupt stored IVK"))?
    } else {
        ShieldedKeypair::from_seed(wallet.master_seed()?).incoming_viewing_key()
    };
    let mut diversified_addresses = Vec::with_capacity(DIVERSIFIER_POOL_SIZE);
    for idx in 0..DIVERSIFIER_POOL_SIZE as u8 {
        diversified_addresses.push(ivk.diversified_address_v2(idx)?.encode());
    }
    emit_json(
        json!({
            "action": "export_ivk",
            "ivk": ivk.encode(),
            "watch_only": true,
            "diversifier_pool_size": DIVERSIFIER_POOL_SIZE,
            "diversified_addresses": diversified_addresses,
        }),
        json_flag,
    )
}

fn run_import_ivk(args: ImportIvkArgs, json_flag: bool) -> Result<()> {
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let _lock = lock_wallet(&dir)?;
    let wallet_path = dir.join(WALLET_FILE_NAME);
    if wallet_path.exists() && !args.force {
        bail!(
            "privacy wallet already exists at {}; pass --force to replace",
            wallet_path.display()
        );
    }
    let ivk = IncomingViewingKey::decode(args.ivk.trim())
        .ok_or_else(|| anyhow!("invalid Incoming Viewing Key (expected pivk1...; keys from before the sol_poseidon change must be exported again)"))?;
    let passphrase = read_passphrase(&args.common)?;
    let program_id = parse_program_id(args.common.program_id.as_deref())?;
    let state = ShieldedWalletState::new_watch_only(ivk.encode(), program_id);
    let saved = state
        .save_encrypted(&dir, &passphrase)
        .context("write watch-only PIPEENC2 wallet")?;
    eprintln!("imported watch-only privacy wallet at {}", saved.display());
    emit_json(
        json!({
            "action": "import_ivk",
            "watch_only": true,
            "data_dir": dir.display().to_string(),
            "ring_program_id_hex": hex::encode(program_id),
            "diversifier_pool_size": DIVERSIFIER_POOL_SIZE,
            "format": "PIPEENC2",
        }),
        json_flag,
    )
}

fn run_balance(args: BalanceArgs, json_flag: bool) -> Result<()> {
    let dir = resolve_privacy_data_dir(args.common.data_dir.as_deref());
    let passphrase = read_passphrase(&args.common)?;
    let wallet = ShieldedWalletState::load_encrypted(&dir, &passphrase)?;
    let filter_asset_hex = if let Some(m) = &args.mint {
        let mint_bytes = parse_pubkey32(m)?;
        Some(hex::encode(mint_to_asset_fr(&mint_bytes).to_be_bytes()))
    } else {
        None
    };

    let mut per_asset = std::collections::BTreeMap::<String, (u64, usize)>::new();
    for note in &wallet.notes {
        if note.spent {
            continue;
        }
        if let Some(ref f) = filter_asset_hex {
            if &note.asset_hex != f {
                continue;
            }
        }
        let e = per_asset.entry(note.asset_hex.clone()).or_insert((0, 0));
        e.0 = e.0.saturating_add(note.amount);
        e.1 += 1;
    }

    let total = wallet.balance_for_asset(filter_asset_hex.as_deref());
    let balances: Vec<Value> = per_asset
        .into_iter()
        .map(|(asset_hex, (atoms, notes))| {
            json!({
                "asset_hex": asset_hex,
                "atoms": atoms,
                "unspent_notes": notes,
            })
        })
        .collect();

    emit_json(
        json!({
            "total_atoms": total,
            "balances": balances,
            "pending_output_atoms": wallet
                .pending_outputs
                .iter()
                // Expired ones have most likely failed. They are kept in case they did not.
                .filter(|p| p.expiry_slot >= wallet.last_synced_slot)
                .filter(|p| filter_asset_hex.as_ref().is_none_or(|f| &p.asset_hex == f))
                .fold(0u64, |acc, p| acc.saturating_add(p.amount)),
            "synced_bucket_cursor": wallet.synced_bucket_cursor,
        }),
        json_flag,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_edge_cannot_place_a_note_where_none_is() {
        let item = |leaf: u64, value: u64| {
            json!({
                "leaf_index": leaf,
                "commitment_hex": hex::encode(Fr::from_u64(value).to_be_bytes()),
            })
        };
        // 68 leaves; the second bucket is filled up with things that are not notes.
        let first: Vec<Value> = (0..64).map(|i| item(i, i + 1)).collect();
        let second: Vec<Value> = (64..128).map(|i| item(i, i + 1)).collect();
        let empty = || ShieldedWalletState::new([1; 32], [2; 32]);
        let mut w = empty();
        assert_eq!(place_leaves(&mut w, 0, 68, &first).unwrap().len(), 64);
        let placed = place_leaves(&mut w, 1, 68, &second).unwrap();
        let leaves: Vec<u64> = placed.iter().map(|(leaf, _)| *leaf).collect();
        assert_eq!(leaves, [64, 65, 66, 67], "nothing beyond the last leaf");
        assert_eq!(w.synced_commitments_hex.len(), 68);
        assert!(place_leaves(&mut w, 9, 68, &second).unwrap().is_empty());
        // Reading it again changes nothing.
        assert_eq!(place_leaves(&mut w, 1, 68, &second).unwrap(), placed);
        assert_eq!(w.synced_commitments_hex.len(), 68);

        let refused = |w: &mut ShieldedWalletState, bucket, items: &[Value], why: &str| {
            let err = place_leaves(w, bucket, 68, items).unwrap_err().to_string();
            assert!(err.contains(why), "{err}");
        };
        let mut wrong = second.clone();
        wrong[1] = item(2_000, 66);
        refused(&mut w.clone(), 1, &wrong, "misplaces the note at leaf 65");
        wrong[1] = json!({"leaf_index": 65, "commitment_hex": "ff".repeat(32)});
        refused(&mut w.clone(), 1, &wrong, "leaf 65");
        wrong[1] = item(65, 7);
        refused(&mut w.clone(), 1, &wrong, "mismatch at leaf 65");
        refused(&mut empty(), 1, &second, "skipped notes before leaf 64");
    }

    #[test]
    fn an_edge_does_not_choose_when_a_payment_expires() {
        let says = |head_slot, l1_slot| EdgeRoots {
            head: Fr::ZERO,
            head_slot,
            l1_slot,
            roots: Vec::new(),
        };
        let expiry = |e: &EdgeRoots| e.expiry_slot(None, false);
        // Whatever the edge says, it is the same.
        let honest = expiry(&says(100_000, Some(100_000))).unwrap();
        assert_eq!(expiry(&says(99_930, Some(100_000))).unwrap(), honest);
        assert_eq!(expiry(&says(u64::MAX, Some(100_000))).unwrap(), honest);
        assert!(expiry(&says(90_000, Some(100_000))).is_err());
        // Without a Solana node, on this machine only.
        assert_eq!(expiry(&says(100_000, None)).unwrap(), honest);
        // One chosen by hand is held to the same limits.
        let edge = says(100_000, Some(100_000));
        assert_eq!(edge.expiry_slot(Some(100_050), false).unwrap(), 100_050);
        assert!(edge.expiry_slot(Some(100_000), false).is_err());
        assert!(edge.expiry_slot(Some(900_000), false).is_err());

        for here in [
            "http://127.0.0.1:6882",
            "http://localhost",
            "http://[::1]:1/",
        ] {
            assert!(is_loopback(here), "{here}");
        }
        for elsewhere in [
            "https://edge.example",
            "http://localhost.example:6882",
            "http://127.0.0.1@edge.example",
            "http://10.0.0.1:6882",
            "nonsense",
        ] {
            assert!(!is_loopback(elsewhere), "{elsewhere}");
        }
    }

    #[test]
    fn an_edge_keeps_its_keys_and_a_new_one_is_told_apart() {
        #[derive(clap::Parser)]
        struct Line {
            #[command(flatten)]
            common: CommonArgs,
        }
        let common =
            |args: &[&str]| <Line as clap::Parser>::parse_from([&["x"], args].concat()).common;
        let keys = |ed: &str, pq: &str| EdgeWitness {
            ed25519_hex: ed.into(),
            mldsa65_hex: pq.into(),
        };
        let edge = |ed: &str, pq: &str| KnownEdge {
            witness: keys(ed, pq),
            nullifier_bucket_cursor: 0,
        };
        let mut wallet = ShieldedWalletState::new([1; 32], [2; 32]);
        wallet.edges.insert("http://a".into(), edge("a1", "a2"));
        wallet.edges.insert("http://b".into(), edge("b1", "b2"));
        let none = common(&[]);
        let trust = |common: &CommonArgs, url: &str, k: &EdgeWitness| {
            witness_trust(&wallet, common, url, k, "roots").ok()
        };
        use WitnessTrust::*;
        assert_eq!(trust(&none, "http://a/", &keys("a1", "a2")), Some(Known));
        // Changed keys, even to those of another edge the wallet knows.
        for bad in [keys("x", "a2"), keys("a1", "x"), keys("b1", "b2")] {
            assert_eq!(trust(&none, "http://a", &bad), None, "{bad:?}");
        }
        assert_eq!(trust(&none, "http://c", &keys("c1", "c2")), Some(New));
        assert_eq!(trust(&none, "http://c", &keys("b1", "b2")), Some(Known));

        let ed = common(&["--witness-ed25519-pubkey", "A9"]);
        assert_eq!(trust(&ed, "http://a", &keys("a9", "a2")), Some(Known));
        assert_eq!(trust(&ed, "http://a", &keys("a9", "x")), None);
        assert_eq!(trust(&ed, "http://a", &keys("a1", "a2")), None);
        let both = common(&[
            "--witness-ed25519-pubkey",
            "a9",
            "--witness-mldsa65-pubkey",
            "a8",
        ]);
        assert_eq!(trust(&both, "http://a", &keys("a9", "a8")), Some(Known));
        assert_eq!(trust(&both, "http://c", &keys("a9", "a8")), Some(Known));
        assert_eq!(trust(&both, "http://c", &keys("a9", "x")), None);
    }

    #[test]
    fn worthless_notes_cannot_block_a_payment() {
        let mut wallet = ShieldedWalletState::new([1; 32], [2; 32]);
        let mut add = |amount: u64| {
            let leaf_index = wallet.notes.len() as u64;
            wallet.notes.push(StoredNote {
                leaf_index,
                mint_hex: String::new(),
                owner_pk_hash_hex: String::new(),
                asset_hex: "aa".into(),
                amount,
                blinding_hex: String::new(),
                ring_program_id_hex: String::new(),
                epk_x_hex: String::new(),
                epk_y_hex: String::new(),
                ciphertext_hash_hex: String::new(),
                commitment_hex: String::new(),
                nullifier_hex: format!("nf{leaf_index}"),
                spent: false,
                created_at_unix: 0,
                created_slot: 0,
            });
        };
        [1, 1, 1, 1, 100, 60, 60, 1_000]
            .into_iter()
            .for_each(&mut add);
        let pick = |wallet: &ShieldedWalletState, needed| {
            select_notes_for_spend(wallet, "aa", needed)
                .map(|(notes, _)| notes.iter().map(|n| n.leaf_index).collect::<Vec<_>>())
        };
        assert_eq!(pick(&wallet, 1).unwrap(), [0]);
        assert_eq!(pick(&wallet, 50).unwrap(), [5]);
        assert_eq!(pick(&wallet, 1_100).unwrap(), [7, 4]);
        assert_eq!(pick(&wallet, 1_220).unwrap(), [7, 4, 5, 6]);
        assert!(pick(&wallet, 1_221).is_err());
        wallet.record_pending_spend(PendingSpend {
            tx_binding_hash_hex: "tx".into(),
            nullifiers_hex: vec!["nf7".into()],
            out_commitments_hex: vec!["cm7".into()],
            expiry_slot: 10,
            submitted_at_unix: 0,
            amount: 1_000,
            asset_hex: "aa".into(),
        });
        let err = pick(&wallet, 500).unwrap_err().to_string();
        assert!(err.contains("1000 more are reserved"), "{err}");
    }

    #[test]
    fn the_exit_is_checked_before_sending() {
        let mint = [7u8; 32];
        let cap =
            json!({"min_relayer_fees": [{"mint": bs58::encode(mint).into_string(), "atoms": 5}]});
        assert!(check_exit(&json!({}), &mint, 0).is_ok());
        assert!(check_exit(&cap, &mint, 5).is_ok());
        assert!(check_exit(&cap, &mint, 4).is_err());
        assert!(check_exit(&cap, &[8; 32], 9).is_err());
        assert!(check_exit(&json!({"l1_stalled": false}), &mint, 0).is_ok());
        assert!(check_exit(&json!({"l1_stalled": true}), &mint, 0).is_err());
    }
}
