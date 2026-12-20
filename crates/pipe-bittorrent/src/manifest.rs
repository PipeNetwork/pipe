//! Signed Pipe model manifest (`pipe.manifest.json`), format safety audit, Ed25519
//! witness attestation, and serverless BEP-44 DHT pointer encoding.

use crate::bencode::{self, Value as BValue};
use crate::error::{BtError, Result};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pipe_pq::mldsa::{PqDetachedSignature, BT_WITNESS_MLDSA_DOMAIN, ML_DSA_65_ALG};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CANONICAL_SPEC: &str = "pipe-bt-v1";
pub const PACKING_STANDARD_V1_1_SPEC: &str = "openface.packing.v1.1";
pub const OPENFACE_V1_0_SPEC: &str = "openface.packing.v1.0";
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const WITNESS_DOMAIN_PREFIX: &str = "pipe-bt-witness-v1";
pub const BEP44_SALT_PREFIX: &[u8; 4] = b"pbt1";
pub const BEP44_SALT_DOMAIN: &str = "pipe-bt-bep44-v1:";
pub const BEP44_MAX_VALUE_BYTES: usize = 1000;
pub const MAX_MANIFEST_WITNESSES: usize = 16;

/// Default Pipe public tracker endpoints embedded in generated torrents.
pub const DEFAULT_PIPE_TRACKERS: &[&str] =
    &["https://api.pipe.network/control-api/v1/models/swarm/announce"];

/// Optional compiled-in Pipe Network witness Ed25519 public keys (hex).
/// Empty by default (zero-ceremony mode): Pipe CLI and Pipe Edge nodes automatically sync
/// and cache live signing keys (Ed25519 + ML-DSA-65) over PQ TLS 1.3 from
/// `GET /v1/models/swarm/witness-keys` into `<data_dir>/trusted-witness-keys.json`.
/// Operators who want compile-time or explicit offline pinning may still populate this slice
/// or supply `--witness-key` / `PIPE_BT_WITNESS_KEYS`.
pub const PINNED_PIPE_WITNESS_KEYS: &[&str] = &[];

/// Optional compiled-in Pipe Network witness FIPS 204 `ML-DSA-65` public-key SHA-256
/// fingerprints (64 hex). Empty by default (auto-synced over HTTPS PQ TLS 1.3 JWKS);
/// operators may also pin/override via `PIPE_BT_PQ_WITNESS_KEYS`.
pub const PINNED_PIPE_PQ_WITNESS_SHA256: &[&str] = &[];

/// Optional compiled-in witness **trust anchors** (Ed25519 public keys, hex).
///
/// Unlike [`PINNED_PIPE_WITNESS_KEYS`] (a strict pin: the node never asks the network for keys,
/// so every rotation needs a new release), anchors only seed the trust chain: with no cached key
/// set for an origin, a live `witness-keys` response is accepted only when it equals the anchors
/// or carries a key-set endorsement signed by one of them, and every later change must chain
/// from what was accepted before. A release built with anchors therefore never trusts whoever
/// answers the first HTTPS request, yet still follows signed key rotations.
///
/// Release builds can also supply anchors without editing this file through the build-time
/// environment variables `PIPE_BT_BUILD_WITNESS_ANCHOR_KEYS` and
/// `PIPE_BT_BUILD_PQ_WITNESS_ANCHOR_SHA256` (comma-separated 64-hex values).
pub const PINNED_PIPE_WITNESS_ANCHOR_KEYS: &[&str] = &[];

/// Optional compiled-in ML-DSA-65 public-key SHA-256 fingerprints matching
/// [`PINNED_PIPE_WITNESS_ANCHOR_KEYS`]. When present, an endorsement must also carry a valid
/// ML-DSA-65 signature from one of them.
pub const PINNED_PIPE_PQ_WITNESS_ANCHOR_SHA256: &[&str] = &[];

const BUILD_WITNESS_ANCHOR_KEYS: Option<&str> = option_env!("PIPE_BT_BUILD_WITNESS_ANCHOR_KEYS");
const BUILD_PQ_WITNESS_ANCHOR_SHA256: Option<&str> =
    option_env!("PIPE_BT_BUILD_PQ_WITNESS_ANCHOR_SHA256");

/// Domain prefix of the message a witness key signs to endorse a complete trusted key set.
pub const WITNESS_KEYSET_DOMAIN_PREFIX: &str = "pipe-witness-keyset-v1";
/// Domain separator for a witness key's endorsement of the WASM workload signer key set. It is
/// distinct from [`WITNESS_KEYSET_DOMAIN_PREFIX`] so a statement "these keys sign workloads" can
/// never be replayed as "these keys are the witness set".
pub const WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX: &str = "pipe-workload-signers-keyset-v1";
/// Clock-skew allowance for an endorsement's `issued_at` (seconds into the future).
const WITNESS_KEYSET_MAX_FUTURE_SECS: i64 = 24 * 60 * 60;
/// Oldest workload-signer endorsement ([`WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX`]) a node accepts.
/// The control plane signs a fresh one for every response (cached for at most a minute), so a
/// genuine node never sees one this old; a recorded one stops working after this long.
pub const WORKLOAD_SIGNER_ENDORSEMENT_MAX_AGE_SECS: i64 = 30 * 24 * 60 * 60;
const MAX_WITNESS_KEYSET_SIGNATURES: usize = 12;
pub(crate) const MAX_WITNESS_KEYSET_KEYS: usize = 32;

const MAX_WITNESS_CACHE_BYTES: u64 = 64 * 1024;
const WITNESS_CACHE_FILE: &str = "trusted-witness-keys.json";
static WITNESS_CACHE_IO: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One signature over a key-set endorsement (see [`WitnessKeysetEndorsement`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessKeysetSignature {
    pub public_key_hex: String,
    /// Unix seconds; part of the signed message and the rollback floor.
    pub issued_at: i64,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqDetachedSignature>,
}

/// Statement "the complete trusted key set is exactly these keys", signed by one or more witness
/// keys (the `keyset` object of `GET /v1/models/swarm/witness-keys`).
///
/// A node that already trusts some key accepts a *changed* key set only with an endorsement
/// signed by a key it already trusts. Sharing one key with the cached set is not enough: whoever
/// can answer for the HTTPS origin once could otherwise serve a genuine key next to their own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessKeysetEndorsement {
    #[serde(default)]
    pub ed25519_pubkeys: Vec<String>,
    #[serde(default)]
    pub pq_pubkey_sha256: Vec<String>,
    #[serde(default)]
    pub signatures: Vec<WitnessKeysetSignature>,
}

fn canonical_keyset_list(raw: &[String]) -> Option<Vec<String>> {
    if raw.len() > MAX_WITNESS_KEYSET_KEYS {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len());
    for k in raw {
        let norm = k.trim().to_ascii_lowercase();
        if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        out.push(norm);
    }
    out.sort();
    out.dedup();
    Some(out)
}

impl WitnessKeysetEndorsement {
    /// Message signed by each endorsing key. `ed25519_pubkeys` / `pq_pubkey_sha256` must be
    /// lowercase hex, sorted and de-duplicated.
    pub fn signing_message(
        issued_at: i64,
        ed25519_pubkeys: &[String],
        pq_pubkey_sha256: &[String],
    ) -> String {
        Self::signing_message_in(
            WITNESS_KEYSET_DOMAIN_PREFIX,
            issued_at,
            ed25519_pubkeys,
            pq_pubkey_sha256,
        )
    }

    /// [`Self::signing_message`] under an explicit domain separator.
    pub fn signing_message_in(
        domain: &str,
        issued_at: i64,
        ed25519_pubkeys: &[String],
        pq_pubkey_sha256: &[String],
    ) -> String {
        format!(
            "{domain}\n{issued_at}\n{}\n{}",
            ed25519_pubkeys.join(","),
            pq_pubkey_sha256.join(",")
        )
    }

    /// Endorse `ed25519_pubkeys` / `pq_pubkey_sha256` with `key` (Ed25519 plus the ML-DSA-65 key
    /// derived from the same root, exactly as the control plane does).
    pub fn sign(
        key: &SigningKey,
        issued_at: i64,
        ed25519_pubkeys: &[String],
        pq_pubkey_sha256: &[String],
    ) -> Result<Self> {
        Self::sign_in(
            WITNESS_KEYSET_DOMAIN_PREFIX,
            key,
            issued_at,
            ed25519_pubkeys,
            pq_pubkey_sha256,
        )
    }

    /// [`Self::sign`] under an explicit domain separator.
    pub fn sign_in(
        domain: &str,
        key: &SigningKey,
        issued_at: i64,
        ed25519_pubkeys: &[String],
        pq_pubkey_sha256: &[String],
    ) -> Result<Self> {
        let malformed = || BtError::Witness("malformed witness key set".into());
        let ed = canonical_keyset_list(ed25519_pubkeys).ok_or_else(malformed)?;
        let pq = canonical_keyset_list(pq_pubkey_sha256).ok_or_else(malformed)?;
        let msg = Self::signing_message_in(domain, issued_at, &ed, &pq);
        let pq_signature = PqDetachedSignature::sign_mldsa65_from_root(
            BT_WITNESS_MLDSA_DOMAIN,
            &key.to_bytes(),
            msg.as_bytes(),
        )
        .map_err(|e| BtError::Witness(e.to_string()))?;
        Ok(Self {
            ed25519_pubkeys: ed,
            pq_pubkey_sha256: pq,
            signatures: vec![WitnessKeysetSignature {
                public_key_hex: hex::encode(key.verifying_key().to_bytes()),
                issued_at,
                signature_hex: hex::encode(key.sign(msg.as_bytes()).to_bytes()),
                pq_signature: Some(pq_signature),
            }],
        })
    }

    /// Parse the `keyset` JSON object of a live key response; `None` when absent or malformed
    /// (the response is then treated as unendorsed).
    pub fn from_json(value: &JsonValue) -> Option<Self> {
        if !value.is_object() {
            return None;
        }
        serde_json::from_value(value.clone()).ok()
    }

    /// Newest `issued_at` among the signatures that verify under `trusted` (a sanitized key
    /// set), are not older than `floor` and are not dated implausibly far ahead of `now`.
    ///
    /// When `trusted` holds ML-DSA-65 pins the signature must also carry a valid ML-DSA-65
    /// co-signature from one of them, so a broken Ed25519 key alone cannot rotate the set.
    fn verified_issued_at(
        &self,
        trusted: &TrustedWitnessKeySet,
        floor: i64,
        now: i64,
    ) -> Option<i64> {
        self.verified_issued_at_in(WITNESS_KEYSET_DOMAIN_PREFIX, trusted, floor, now, false)
    }

    fn verified_issued_at_in(
        &self,
        domain: &str,
        trusted: &TrustedWitnessKeySet,
        floor: i64,
        now: i64,
        require_pq: bool,
    ) -> Option<i64> {
        let must_verify_pq = require_pq || trusted.requires_pq();
        if must_verify_pq && trusted.pq_pubkey_sha256.is_empty() {
            return None;
        }
        let ed = canonical_keyset_list(&self.ed25519_pubkeys)?;
        let pq = canonical_keyset_list(&self.pq_pubkey_sha256)?;
        if ed.is_empty() {
            return None;
        }
        let revoked = revoked_witness_keys();
        let mut best: Option<i64> = None;
        for sig in self.signatures.iter().take(MAX_WITNESS_KEYSET_SIGNATURES) {
            if sig.issued_at < floor
                || sig.issued_at > now.saturating_add(WITNESS_KEYSET_MAX_FUTURE_SECS)
            {
                continue;
            }
            let pk_norm = sig.public_key_hex.trim().to_ascii_lowercase();
            if revoked.contains(&pk_norm) || !trusted.ed25519_pubkeys.contains(&pk_norm) {
                continue;
            }
            let Ok(pk_bytes) = parse_hex_32(&pk_norm) else {
                continue;
            };
            let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
                continue;
            };
            let Ok(sig_bytes) = parse_hex_64(&sig.signature_hex) else {
                continue;
            };
            let msg = Self::signing_message_in(domain, sig.issued_at, &ed, &pq);
            if vk
                .verify_strict(msg.as_bytes(), &Signature::from_bytes(&sig_bytes))
                .is_err()
            {
                continue;
            }
            match &sig.pq_signature {
                Some(pq_sig) => {
                    if pq_sig.algorithm != ML_DSA_65_ALG || pq_sig.verify(msg.as_bytes()).is_err() {
                        continue;
                    }
                    let Ok(fp) = pq_sig.pubkey_sha256() else {
                        continue;
                    };
                    if revoked.contains(&fp)
                        || (must_verify_pq && !trusted.pq_pubkey_sha256.contains(&fp))
                        || (!trusted.pq_pubkey_sha256.is_empty()
                            && !trusted.pq_pubkey_sha256.contains(&fp))
                    {
                        continue;
                    }
                }
                None => {
                    if must_verify_pq {
                        continue;
                    }
                }
            }
            best = Some(best.map_or(sig.issued_at, |b| b.max(sig.issued_at)));
        }
        best
    }
}

/// Compiled-in witness trust anchors ([`PINNED_PIPE_WITNESS_ANCHOR_KEYS`] plus the build-time
/// environment), with revoked keys removed. Empty unless the release pinned them.
pub fn witness_trust_anchors() -> TrustedWitnessKeySet {
    fn collect(pinned: &[&str], build_env: Option<&str>) -> Vec<String> {
        pinned
            .iter()
            .map(|s| (*s).to_owned())
            .chain(
                build_env
                    .unwrap_or_default()
                    .split(',')
                    .map(|s| s.trim().to_owned()),
            )
            .filter(|s| !s.is_empty())
            .collect()
    }
    TrustedWitnessKeySet::new(
        collect(PINNED_PIPE_WITNESS_ANCHOR_KEYS, BUILD_WITNESS_ANCHOR_KEYS),
        collect(
            PINNED_PIPE_PQ_WITNESS_ANCHOR_SHA256,
            BUILD_PQ_WITNESS_ANCHOR_SHA256,
        ),
    )
    .sanitized()
}

/// Escape hatch for control planes that do not serve key-set endorsements yet:
/// `PIPE_BT_ALLOW_UNSIGNED_WITNESS_ROTATION=1` restores the previous rule (a changed key set is
/// accepted when it shares at least one key with the cached one).
fn allow_unsigned_witness_rotation() -> bool {
    matches!(
        std::env::var("PIPE_BT_ALLOW_UNSIGNED_WITNESS_ROTATION")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

fn same_key_set(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|k| b.contains(k))
}

/// Active set of trusted witness verification keys (Ed25519 + optional FIPS 204 ML-DSA-65
/// public-key SHA-256 fingerprints), resolved from explicit pins, live HTTPS PQ-TLS JWKS
/// (`GET /v1/models/swarm/witness-keys`), or the local `<data_dir>/trusted-witness-keys.json`
/// cache for offline mirror/DHT failover.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrustedWitnessKeySet {
    #[serde(default)]
    pub ed25519_pubkeys: Vec<String>,
    #[serde(default)]
    pub pq_pubkey_sha256: Vec<String>,
    /// True when explicit/cached Ed25519 pins were originally present but all removed by
    /// revocation/malformation filtering, ensuring live refreshes fail closed rather than
    /// adopting unverified replacement keys.
    #[serde(default, skip)]
    pub ed25519_pins_exhausted: bool,
    /// True when explicit/cached ML-DSA-65 PQ pins were originally present but all removed by
    /// revocation/malformation filtering, ensuring `requires_pq()` fails closed instead of
    /// silently downgrading to Ed25519-only verification.
    #[serde(default, skip)]
    pub pq_pins_exhausted: bool,
    /// Rollback floor: `issued_at` of the newest key-set endorsement accepted for this set
    /// (0 when none). An endorsement older than this is ignored, so a recorded response from
    /// before a key was retired cannot bring that key back.
    #[serde(default, skip)]
    pub keyset_issued_at: i64,
    /// Endorsement received with a live key response, if any. Never read from the local cache.
    #[serde(default, skip)]
    pub endorsement: Option<WitnessKeysetEndorsement>,
}

/// Two key sets are equal when they trust the same keys in the same state; the endorsement a
/// live response happened to carry and the rollback floor are transport details.
impl PartialEq for TrustedWitnessKeySet {
    fn eq(&self, other: &Self) -> bool {
        self.ed25519_pubkeys == other.ed25519_pubkeys
            && self.pq_pubkey_sha256 == other.pq_pubkey_sha256
            && self.ed25519_pins_exhausted == other.ed25519_pins_exhausted
            && self.pq_pins_exhausted == other.pq_pins_exhausted
    }
}

impl Eq for TrustedWitnessKeySet {}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct WitnessKeyCacheFile {
    schema_version: u32,
    #[serde(default)]
    by_origin: BTreeMap<String, CachedOriginKeys>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CachedOriginKeys {
    #[serde(default)]
    ed25519_pubkeys: Vec<String>,
    #[serde(default)]
    pq_pubkey_sha256: Vec<String>,
    #[serde(default)]
    updated_at_unix: i64,
    /// Rollback floor (see [`TrustedWitnessKeySet::keyset_issued_at`]).
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    keyset_issued_at: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn normalize_origin_key(api_url: &str) -> String {
    let trimmed = api_url.trim().trim_end_matches('/');
    reqwest::Url::parse(trimmed)
        .ok()
        .and_then(|u| crate::webseed::normalize_origin(&u))
        .unwrap_or_else(|| trimmed.to_ascii_lowercase())
}

fn normalize_hex64_list(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    for s in raw {
        let norm = s.trim().to_ascii_lowercase();
        if norm.len() == 64 && norm.bytes().all(|b| b.is_ascii_hexdigit()) && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

impl TrustedWitnessKeySet {
    pub fn new(ed25519_pubkeys: Vec<String>, pq_pubkey_sha256: Vec<String>) -> Self {
        Self {
            ed25519_pubkeys,
            pq_pubkey_sha256,
            ed25519_pins_exhausted: false,
            pq_pins_exhausted: false,
            keyset_issued_at: 0,
            endorsement: None,
        }
    }

    /// Attach the key-set endorsement a live key response carried (see
    /// [`WitnessKeysetEndorsement`]).
    pub fn with_endorsement(mut self, endorsement: Option<WitnessKeysetEndorsement>) -> Self {
        self.endorsement = endorsement;
        self
    }

    /// [`Self::with_endorsement`] from the raw `keyset` JSON value of a key response
    /// (`Null`/malformed leaves the set unendorsed).
    pub fn with_endorsement_json(self, keyset: &JsonValue) -> Self {
        self.with_endorsement(WitnessKeysetEndorsement::from_json(keyset))
    }

    /// Decide whether `new` may replace `prev` (both sanitized). Returns the rollback floor to
    /// store with `new`, or why the change is refused.
    ///
    /// - Nothing trusted before (`prev` has no pin history): first contact, accepted.
    /// - Same keys: accepted; a valid endorsement only advances the floor.
    /// - Any added or removed key: `new` must carry an endorsement that verifies under `prev`,
    ///   lists every key of `new` and none of the keys being dropped. (Requiring it for removals
    ///   too stops a one-off interception from shrinking the cached set to a key that is about
    ///   to be retired, which would strand the node.)
    fn check_transition(prev: &Self, new: &Self, now: i64) -> std::result::Result<i64, String> {
        if new.is_empty() || new.pq_pins_exhausted {
            return Err("empty/revoked/malformed witness key set".into());
        }
        let prev_had_pq = prev.pq_pins_exhausted || !prev.pq_pubkey_sha256.is_empty();
        let prev_had_ed = prev.ed25519_pins_exhausted || !prev.ed25519_pubkeys.is_empty();
        if !prev_had_pq && !prev_had_ed {
            return Ok(new
                .endorsement
                .as_ref()
                .and_then(|e| e.verified_issued_at(new, 0, now))
                .unwrap_or(0));
        }
        if prev_had_pq && prev.pq_pubkey_sha256.is_empty() {
            return Err("refusing to replace a revoked ML-DSA-65 witness root".into());
        }
        if prev_had_ed && prev.ed25519_pubkeys.is_empty() {
            return Err("refusing to replace a revoked Ed25519 witness root".into());
        }
        if prev_had_pq && new.pq_pubkey_sha256.is_empty() {
            return Err("refusing ML-DSA-65 witness pin downgrade".into());
        }
        let ed_changed = prev_had_ed && !same_key_set(&prev.ed25519_pubkeys, &new.ed25519_pubkeys);
        let pq_changed = !same_key_set(&prev.pq_pubkey_sha256, &new.pq_pubkey_sha256);
        let verified = new.endorsement.as_ref().and_then(|e| {
            e.verified_issued_at(prev, prev.keyset_issued_at, now)
                .map(|ts| (e, ts))
        });
        let endorsement_matches = |endorsement: &WitnessKeysetEndorsement| -> bool {
            let revoked = revoked_witness_keys();
            let Some(listed_ed) = canonical_keyset_list(&endorsement.ed25519_pubkeys) else {
                return false;
            };
            let Some(listed_pq) = canonical_keyset_list(&endorsement.pq_pubkey_sha256) else {
                return false;
            };
            let listed_ed = filter_revoked_witness_keys(listed_ed, &revoked);
            let listed_pq = filter_revoked_witness_keys(listed_pq, &revoked);
            same_key_set(&new.ed25519_pubkeys, &listed_ed)
                && same_key_set(&new.pq_pubkey_sha256, &listed_pq)
        };
        if !ed_changed && !pq_changed {
            let matching_ts = verified
                .filter(|(e, _)| endorsement_matches(e))
                .map_or(0, |(_, ts)| ts);
            return Ok(prev.keyset_issued_at.max(matching_ts));
        }
        if let Some((endorsement, ts)) = verified {
            if endorsement_matches(endorsement) {
                return Ok(ts);
            }
            return Err("witness key set does not match its signed endorsement".into());
        }
        if allow_unsigned_witness_rotation() {
            if prev_had_pq
                && !new
                    .pq_pubkey_sha256
                    .iter()
                    .any(|k| prev.pq_pubkey_sha256.contains(k))
            {
                return Err("refusing zero-overlap ML-DSA-65 witness root swap".into());
            }
            if prev_had_ed
                && !new
                    .ed25519_pubkeys
                    .iter()
                    .any(|k| prev.ed25519_pubkeys.contains(k))
            {
                return Err("refusing zero-overlap Ed25519 witness root swap".into());
            }
            return Ok(prev.keyset_issued_at);
        }
        Err(
            "refusing witness key change that is not endorsed by a previously trusted witness key"
                .into(),
        )
    }

    /// Decide whether `new` may be trusted as a key set DELEGATED by `authority`: the WASM
    /// workload signers, which the witness keys vouch for. `prev` is what was cached for it.
    ///
    /// Accepted when, in order:
    /// - `authority` signed an endorsement (domain [`WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX`]) that
    ///   lists exactly the keys of `new`, is not older than the cached floor and is at most
    ///   [`WORKLOAD_SIGNER_ENDORSEMENT_MAX_AGE_SECS`] old; or
    /// - every key of `new` is itself an `authority` key (no dedicated workload key); or
    /// - `new` is the set already cached.
    ///
    /// Anything else — including the very first set a node is shown — is refused, so a party
    /// that can answer for the API cannot introduce a workload signer the witness never named.
    /// `pq_from_operator` skips the ML-DSA-65 pin checks when the operator supplies those pins.
    ///
    /// The returned floor only moves forward, and it moves on every change of the set: a set
    /// accepted without a statement of its own (witness keys) gets `now` as its floor. Otherwise
    /// a recorded statement naming a key that was retired by switching to the witness keys
    /// would still be at or above the floor and would bring that key back.
    fn check_delegated(
        prev: &Self,
        new: &Self,
        authority: &Self,
        pq_from_operator: bool,
        require_pq: bool,
        now: i64,
    ) -> std::result::Result<i64, String> {
        if new.is_empty() || (!pq_from_operator && new.pq_pins_exhausted) {
            return Err("empty/revoked/malformed workload signer key set".into());
        }
        if authority.ed25519_pins_exhausted || authority.pq_pins_exhausted {
            return Err("refusing delegation from a revoked witness authority".into());
        }
        let authority_enforce_pq = authority.requires_pq() || (!pq_from_operator && require_pq);
        let delegated_require_pq = !pq_from_operator && (require_pq || authority.requires_pq());
        if authority_enforce_pq && authority.pq_pubkey_sha256.is_empty() {
            return Err(
                "refusing workload signer delegation without trusted ML-DSA-65 witness pins".into(),
            );
        }
        let prev_had_pq = prev.pq_pins_exhausted || !prev.pq_pubkey_sha256.is_empty();
        let prev_had_ed = prev.ed25519_pins_exhausted || !prev.ed25519_pubkeys.is_empty();
        if prev_had_ed && prev.ed25519_pubkeys.is_empty() {
            return Err("refusing to replace a revoked Ed25519 workload signer root".into());
        }
        if prev_had_pq && prev.pq_pubkey_sha256.is_empty() {
            return Err("refusing to replace a revoked ML-DSA-65 workload signer root".into());
        }
        if !pq_from_operator && prev_had_pq && new.pq_pubkey_sha256.is_empty() {
            return Err("refusing ML-DSA-65 workload signer pin downgrade".into());
        }
        let sorted = |keys: &[String]| {
            let mut v = keys.to_vec();
            v.sort();
            v.dedup();
            v
        };
        let unchanged = prev_had_ed
            && same_key_set(&prev.ed25519_pubkeys, &new.ed25519_pubkeys)
            && (pq_from_operator || same_key_set(&prev.pq_pubkey_sha256, &new.pq_pubkey_sha256));
        // Floor for a changed set that carries no usable statement of its own: every statement
        // made before this moment is about an earlier set.
        let changed_floor = prev.keyset_issued_at.max(now);
        if let Some(endorsement) = new.endorsement.as_ref() {
            let oldest_accepted = prev
                .keyset_issued_at
                .max(now.saturating_sub(WORKLOAD_SIGNER_ENDORSEMENT_MAX_AGE_SECS));
            if let Some(ts) = endorsement.verified_issued_at_in(
                WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
                authority,
                oldest_accepted,
                now,
                authority_enforce_pq,
            ) {
                let revoked = revoked_witness_keys();
                let listed_ed = canonical_keyset_list(&endorsement.ed25519_pubkeys)
                    .map(|v| filter_revoked_witness_keys(v, &revoked));
                let listed_pq = canonical_keyset_list(&endorsement.pq_pubkey_sha256)
                    .map(|v| filter_revoked_witness_keys(v, &revoked));
                if listed_ed == Some(sorted(&new.ed25519_pubkeys))
                    && (pq_from_operator || listed_pq == Some(sorted(&new.pq_pubkey_sha256)))
                {
                    if delegated_require_pq && new.pq_pubkey_sha256.is_empty() {
                        return Err(
                            "refusing workload signer delegation without ML-DSA-65 pins".into()
                        );
                    }
                    return Ok(ts);
                }
                return Err("workload signer key set does not match its signed endorsement".into());
            }
        }
        let within_authority = !authority.ed25519_pubkeys.is_empty()
            && new
                .ed25519_pubkeys
                .iter()
                .all(|k| authority.ed25519_pubkeys.contains(k))
            && (pq_from_operator
                || (new
                    .pq_pubkey_sha256
                    .iter()
                    .all(|k| authority.pq_pubkey_sha256.contains(k))
                    && !(new.pq_pubkey_sha256.is_empty() && delegated_require_pq)));
        if unchanged {
            return Ok(prev.keyset_issued_at);
        }
        if within_authority {
            return Ok(changed_floor);
        }
        if allow_unsigned_witness_rotation() {
            // Legacy behaviour: first contact is trusted, later sets need an overlapping key.
            if !prev_had_ed && !prev_had_pq {
                return Ok(changed_floor);
            }
            let ed_overlap = new
                .ed25519_pubkeys
                .iter()
                .any(|k| prev.ed25519_pubkeys.contains(k));
            let pq_overlap = pq_from_operator
                || !prev_had_pq
                || new
                    .pq_pubkey_sha256
                    .iter()
                    .any(|k| prev.pq_pubkey_sha256.contains(k));
            if ed_overlap && pq_overlap {
                return Ok(changed_floor);
            }
        }
        Err("refusing workload signer keys that no trusted witness key vouches for".into())
    }

    /// Validate a live workload-signer key set against what was cached for it and against the
    /// witness keys that must vouch for it (see [`Self::check_delegated`]).
    pub fn accept_delegated_refresh(
        self,
        cached: &TrustedWitnessKeySet,
        authority: &TrustedWitnessKeySet,
        pq_from_operator: bool,
    ) -> Option<Self> {
        self.accept_delegated_refresh_with_policy(cached, authority, pq_from_operator, false)
    }

    /// Like [`Self::accept_delegated_refresh`], additionally enforcing ML-DSA-65 witness
    /// verification on the delegation itself when `require_pq` is set.
    pub fn accept_delegated_refresh_with_policy(
        self,
        cached: &TrustedWitnessKeySet,
        authority: &TrustedWitnessKeySet,
        pq_from_operator: bool,
        require_pq: bool,
    ) -> Option<Self> {
        let mut live = self.sanitized();
        let prev = cached.clone().sanitized();
        let authority = authority.clone().sanitized();
        match Self::check_delegated(
            &prev,
            &live,
            &authority,
            pq_from_operator,
            require_pq,
            Utc::now().timestamp(),
        ) {
            Ok(floor) => {
                live.keyset_issued_at = floor;
                Some(live)
            }
            Err(_) => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ed25519_pubkeys.is_empty()
    }

    /// Returns `true` when post-quantum ML-DSA-65 witness verification must be enforced:
    /// global strict mode (`PIPE_BT_REQUIRE_PQ_WITNESS` / explicit PQ env), non-empty trusted PQ
    /// pins, OR previously present/configured PQ pins that were all revoked/filtered (fail closed).
    pub fn requires_pq(&self) -> bool {
        require_pq_witness() || self.pq_pins_exhausted || !self.pq_pubkey_sha256.is_empty()
    }

    /// Returns `true` when strict/explicit post-quantum policy is active (environment/compiled-in
    /// PQ pins, `PIPE_BT_REQUIRE_PQ_WITNESS=1`, or revoked/exhausted PQ pins), as distinct from
    /// zero-ceremony auto-cached TOFU PQ keys fetched from `/witness-keys`.
    pub fn requires_strict_pq(&self) -> bool {
        require_pq_witness() || has_explicit_pq_witness_pins() || self.pq_pins_exhausted
    }

    /// Returns `true` if this key set currently holds any Ed25519/PQ pin OR previously had pins
    /// that were all filtered out by revocation/malformation.
    pub fn has_any_pin_history(&self) -> bool {
        !self.ed25519_pubkeys.is_empty()
            || !self.pq_pubkey_sha256.is_empty()
            || self.ed25519_pins_exhausted
            || self.pq_pins_exhausted
    }

    pub fn cache_path(data_dir: &Path) -> PathBuf {
        data_dir.join(WITNESS_CACHE_FILE)
    }

    /// Collect explicitly pinned keys from CLI `--witness-key`, `PIPE_BT_WITNESS_KEYS`,
    /// `PIPE_BT_PQ_WITNESS_KEYS`, and any optional compiled-in pins (with revoked keys removed).
    pub fn explicit(cli_extra: &[String]) -> Self {
        let mut ks =
            Self::new(trusted_witness_keys(cli_extra), trusted_pq_witness_sha256()).sanitized();
        if has_explicit_ed25519_witness_pins(cli_extra) && ks.ed25519_pubkeys.is_empty() {
            ks.ed25519_pins_exhausted = true;
        }
        if has_explicit_pq_witness_pins() && ks.pq_pubkey_sha256.is_empty() {
            ks.pq_pins_exhausted = true;
        }
        ks
    }

    /// Resolve keys offline from explicit operator pins or disk cache, honoring pre-filter
    /// pin intent:
    /// - If explicit Ed25519 pins (`--witness-key` / `PIPE_BT_WITNESS_KEYS` / compiled-in) were
    ///   configured, return them directly without falling back to disk cache or grafting unrelated
    ///   cached PQ pins (failing closed if revocation/malformation emptied the list).
    /// - Otherwise load cached origin keys, overriding `pq_pubkey_sha256` with explicit
    ///   `PIPE_BT_PQ_WITNESS_KEYS` whenever explicit PQ pins were configured.
    pub fn resolve_explicit_or_cached(
        cli_extra: &[String],
        cache_dir: Option<&Path>,
        api_url: &str,
    ) -> Self {
        if has_explicit_ed25519_witness_pins(cli_extra) {
            return Self::explicit(cli_extra);
        }
        let mut resolved = cache_dir
            .map(|dir| Self::load_cached(dir, api_url))
            .unwrap_or_default();
        if has_explicit_pq_witness_pins() {
            resolved.pq_pubkey_sha256 = trusted_pq_witness_sha256();
            resolved.pq_pins_exhausted = resolved.pq_pubkey_sha256.is_empty();
            resolved = resolved.sanitized();
        }
        resolved
    }

    /// Normalize, deduplicate, and remove any keys listed in `PIPE_BT_REVOKED_WITNESS_KEYS`.
    /// Records `ed25519_pins_exhausted` / `pq_pins_exhausted` whenever a non-empty raw pin list
    /// becomes empty after filtering so callers fail closed instead of downgrading.
    pub fn sanitized(mut self) -> Self {
        let raw_had_ed = !self.ed25519_pubkeys.is_empty();
        let raw_had_pq = !self.pq_pubkey_sha256.is_empty();
        let revoked = revoked_witness_keys();
        self.ed25519_pubkeys =
            filter_revoked_witness_keys(normalize_hex64_list(self.ed25519_pubkeys), &revoked);
        self.pq_pubkey_sha256 =
            filter_revoked_witness_keys(normalize_hex64_list(self.pq_pubkey_sha256), &revoked);
        if raw_had_ed && self.ed25519_pubkeys.is_empty() {
            self.ed25519_pins_exhausted = true;
        }
        if raw_had_pq && self.pq_pubkey_sha256.is_empty() {
            self.pq_pins_exhausted = true;
        }
        self
    }

    /// Validate a live key refresh against the previously trusted keys for the origin.
    ///
    /// Returns `None` (rejecting BOTH Ed25519 and PQ updates) when the live response has no
    /// valid non-revoked Ed25519 key, drops or replaces revoked/pinned ML-DSA-65 roots, or adds
    /// or removes any key without an endorsement signed by a key in `cached` (see
    /// [`Self::check_transition`]). With nothing cached and no compiled-in anchors the first
    /// response is trusted on first use.
    pub fn accept_live_refresh(self, cached: &TrustedWitnessKeySet) -> Option<Self> {
        let mut live = self.sanitized();
        let prev = cached.clone().sanitized();
        match Self::check_transition(&prev, &live, Utc::now().timestamp()) {
            Ok(floor) => {
                live.keyset_issued_at = floor;
                Some(live)
            }
            Err(_) => None,
        }
    }

    /// Carry forward previously cached ML-DSA-65 public-key pins when an operator-pinned Ed25519
    /// set omits `pq_pubkey_sha256` or proposes a disjoint zero-overlap PQ root swap, preventing
    /// silent post-quantum downgrade (and preserving `pq_pins_exhausted` fail-closed state).
    pub fn with_sticky_pq_from(mut self, cached: &TrustedWitnessKeySet) -> Self {
        let prev = cached.clone().sanitized();
        let cur = self.clone().sanitized();
        if prev.pq_pins_exhausted && cur.pq_pubkey_sha256.is_empty() {
            self.pq_pins_exhausted = true;
        } else if !prev.pq_pubkey_sha256.is_empty()
            && (cur.pq_pubkey_sha256.is_empty()
                || !cur
                    .pq_pubkey_sha256
                    .iter()
                    .any(|k| prev.pq_pubkey_sha256.contains(k)))
        {
            self.pq_pubkey_sha256 = prev.pq_pubkey_sha256;
        }
        self.sanitized()
    }

    /// Load previously HTTPS-synced witness keys for `api_url` from
    /// `<data_dir>/trusted-witness-keys.json` (used for offline static mirror / DHT failover).
    ///
    /// With compiled-in trust anchors and nothing cached for the origin yet, the anchors are
    /// returned, so the first live sync has to chain from them.
    pub fn load_cached(data_dir: &Path, api_url: &str) -> Self {
        Self::load_cached_or_anchors(
            &Self::cache_path(data_dir),
            api_url,
            &witness_trust_anchors(),
        )
    }

    fn load_cached_or_anchors(path: &Path, api_url: &str, anchors: &Self) -> Self {
        let cached = Self::load_cached_from_file(path, api_url);
        if cached.has_any_pin_history() {
            cached
        } else {
            anchors.clone()
        }
    }

    /// Load previously synced keys for `api_url` from an explicit cache file path (allows
    /// separate planes such as `pipe-wasm` to avoid origin-key collisions with BT witness keys).
    pub fn load_cached_from_file(path: &Path, api_url: &str) -> Self {
        let Ok(raw) = crate::storage::read_regular_file_bounded_nofollow(
            path,
            MAX_WITNESS_CACHE_BYTES as usize,
            "trusted witness keys cache",
        ) else {
            return Self::default();
        };
        let Ok(cache) = serde_json::from_slice::<WitnessKeyCacheFile>(&raw) else {
            return Self::default();
        };
        let key = normalize_origin_key(api_url);
        let Some(entry) = cache.by_origin.get(&key) else {
            return Self::default();
        };
        let mut ks = Self::new(
            entry.ed25519_pubkeys.clone(),
            entry.pq_pubkey_sha256.clone(),
        )
        .sanitized();
        ks.keyset_issued_at = entry.keyset_issued_at;
        ks
    }

    /// Persist HTTPS-synced witness keys for `api_url` to `<data_dir>/trusted-witness-keys.json`
    /// with private `0600` permissions (rejecting symlink targets, PQ downgrades, and zero-overlap
    /// root swaps).
    pub fn save_cached(&self, data_dir: &Path, api_url: &str) -> Result<()> {
        self.save_cached_with_anchors(
            &Self::cache_path(data_dir),
            api_url,
            &witness_trust_anchors(),
        )
    }

    /// Persist synced keys for `api_url` to an explicit cache file path with `0600` permissions,
    /// refusing PQ downgrades, revoked-root overwrites, and zero-overlap Ed25519 or PQ root swaps.
    pub fn save_cached_to_file(&self, path: &Path, api_url: &str) -> Result<()> {
        self.save_cached_with_anchors(path, api_url, &Self::default())
    }

    /// Persist a workload-signer key set accepted by [`Self::accept_delegated_refresh`]. The
    /// same rule is applied again against the entry on disk, so a concurrent writer cannot be
    /// overwritten with a set the witness keys do not vouch for.
    pub fn save_delegated_to_file(
        &self,
        path: &Path,
        api_url: &str,
        authority: &TrustedWitnessKeySet,
        pq_from_operator: bool,
    ) -> Result<()> {
        self.save_delegated_to_file_with_policy(path, api_url, authority, pq_from_operator, false)
    }

    /// Like [`Self::save_delegated_to_file`], additionally enforcing ML-DSA-65 witness
    /// verification on the delegation itself when `require_pq` is set.
    pub fn save_delegated_to_file_with_policy(
        &self,
        path: &Path,
        api_url: &str,
        authority: &TrustedWitnessKeySet,
        pq_from_operator: bool,
        require_pq: bool,
    ) -> Result<()> {
        let authority = authority.clone().sanitized();
        self.save_cached_checked(path, api_url, &Self::default(), |prev, new, now| {
            Self::check_delegated(prev, new, &authority, pq_from_operator, require_pq, now)
        })
    }

    fn save_cached_with_anchors(&self, path: &Path, api_url: &str, anchors: &Self) -> Result<()> {
        self.save_cached_checked(path, api_url, anchors, Self::check_transition)
    }

    fn save_cached_checked(
        &self,
        path: &Path,
        api_url: &str,
        anchors: &Self,
        check: impl Fn(&Self, &Self, i64) -> std::result::Result<i64, String>,
    ) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        let clean = self.clone().sanitized();
        if clean.is_empty() || clean.pq_pins_exhausted {
            return Err(BtError::Witness(
                "refusing to cache empty/revoked/malformed witness key set".into(),
            ));
        }
        if clean.ed25519_pubkeys.len() > MAX_WITNESS_KEYSET_KEYS
            || clean.pq_pubkey_sha256.len() > MAX_WITNESS_KEYSET_KEYS
        {
            return Err(BtError::Witness(format!(
                "refusing to cache oversized witness key set (max {MAX_WITNESS_KEYSET_KEYS} keys)"
            )));
        }
        let _inproc = WITNESS_CACHE_IO.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = crate::config::lock_sidecar_file(path)?;
        let mut cache = crate::storage::read_regular_file_bounded_nofollow(
            path,
            MAX_WITNESS_CACHE_BYTES as usize,
            "trusted witness keys cache",
        )
        .ok()
        .and_then(|b| serde_json::from_slice::<WitnessKeyCacheFile>(&b).ok())
        .unwrap_or_default();
        cache.schema_version = 1;
        let origin_key = normalize_origin_key(api_url);
        // What the node trusted for this origin before: the cached entry, else the compiled-in
        // anchors. `sanitized()` on the raw lists records revoked-root history.
        let prev = match cache.by_origin.get(&origin_key) {
            Some(entry) => {
                let mut prev = Self::new(
                    entry.ed25519_pubkeys.clone(),
                    entry.pq_pubkey_sha256.clone(),
                )
                .sanitized();
                prev.keyset_issued_at = entry.keyset_issued_at;
                prev
            }
            None => anchors.clone(),
        };
        let now = Utc::now().timestamp();
        let floor = check(&prev, &clean, now)
            .map_err(|why| BtError::Witness(format!("{why} in local key cache")))?
            .max(self.keyset_issued_at);
        cache.by_origin.insert(
            origin_key.clone(),
            CachedOriginKeys {
                ed25519_pubkeys: clean.ed25519_pubkeys,
                pq_pubkey_sha256: clean.pq_pubkey_sha256,
                updated_at_unix: now,
                keyset_issued_at: floor,
            },
        );
        // Bound total origins cached on disk (and never evict the origin being updated).
        while cache.by_origin.len() > 32 {
            if let Some(oldest) = cache
                .by_origin
                .iter()
                .filter(|(k, _)| k.as_str() != origin_key.as_str())
                .min_by_key(|(_, v)| v.updated_at_unix)
                .map(|(k, _)| k.clone())
            {
                cache.by_origin.remove(&oldest);
            } else {
                break;
            }
        }
        // Compact JSON keeps well-sized multi-origin caches far below MAX_WITNESS_CACHE_BYTES,
        // and we evict oldest other origins before writing if the file would still exceed the
        // reader's hard cap (preventing a write that subsequent loads would silently discard).
        let mut bytes = serde_json::to_vec(&cache)?;
        while bytes.len() as u64 > MAX_WITNESS_CACHE_BYTES {
            let Some(oldest) = cache
                .by_origin
                .iter()
                .filter(|(k, _)| k.as_str() != origin_key.as_str())
                .min_by_key(|(_, v)| v.updated_at_unix)
                .map(|(k, _)| k.clone())
            else {
                return Err(BtError::Witness(format!(
                    "witness key cache entry exceeds {} byte limit",
                    MAX_WITNESS_CACHE_BYTES
                )));
            };
            cache.by_origin.remove(&oldest);
            bytes = serde_json::to_vec(&cache)?;
        }
        crate::config::write_private_file(path, &bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyStatus {
    Safe,
    CautionPickle,
    HasPythonCode,
    CautionPickleAndCode,
}

impl SafetyStatus {
    pub fn is_safe(self) -> bool {
        matches!(self, Self::Safe)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::CautionPickle => "caution_pickle",
            Self::HasPythonCode => "has_python_code",
            Self::CautionPickleAndCode => "caution_pickle_and_code",
        }
    }

    pub fn bitmask(self) -> i64 {
        match self {
            Self::Safe => 0,
            Self::CautionPickle => 1,
            Self::HasPythonCode => 2,
            Self::CautionPickleAndCode => 3,
        }
    }

    pub fn from_bitmask(bits: i64) -> Self {
        match bits & 3 {
            0 => Self::Safe,
            1 => Self::CautionPickle,
            2 => Self::HasPythonCode,
            _ => Self::CautionPickleAndCode,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyAudit {
    pub status: SafetyStatus,
    pub caution_pickle: bool,
    pub has_python_code: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flagged_files: Vec<String>,
}

impl SafetyAudit {
    /// Inspect file relative paths and classify execution/deserialization safety.
    pub fn inspect<'a>(paths: impl IntoIterator<Item = &'a str>) -> Self {
        let mut caution_pickle = false;
        let mut has_python_code = false;
        let mut flagged_files = Vec::new();
        for path in paths {
            let lower = path.to_ascii_lowercase();
            // Formats whose loaders can run code: pickle and its relatives, and Keras/HDF5
            // models (a Lambda layer is deserialized Python bytecode). Kept in step with
            // lattice-control-plane `bt_pack::SafetyAudit`.
            let is_pickle = [
                ".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".h5", ".hdf5",
                ".keras",
            ]
            .iter()
            .any(|ext| lower.ends_with(ext));
            let is_code = [".py", ".pyc", ".pyo", ".so", ".dll", ".dylib"]
                .iter()
                .any(|ext| lower.ends_with(ext));
            if is_pickle {
                caution_pickle = true;
            }
            if is_code {
                has_python_code = true;
            }
            if is_pickle || is_code {
                flagged_files.push(path.to_owned());
            }
        }
        let status = match (caution_pickle, has_python_code) {
            (false, false) => SafetyStatus::Safe,
            (true, false) => SafetyStatus::CautionPickle,
            (false, true) => SafetyStatus::HasPythonCode,
            (true, true) => SafetyStatus::CautionPickleAndCode,
        };
        Self {
            status,
            caution_pickle,
            has_python_code,
            flagged_files,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pieces_root: Option<String>,
}

/// Returns the normalized list of revoked Ed25519 / ML-DSA-65 witness keys from
/// `PIPE_BT_REVOKED_WITNESS_KEYS`.
pub fn revoked_witness_keys() -> Vec<String> {
    std::env::var("PIPE_BT_REVOKED_WITNESS_KEYS")
        .ok()
        .map(|raw| parse_witness_keys_env(&raw))
        .unwrap_or_default()
}

/// Returns `true` if any explicit Ed25519 witness key was configured via compiled-in pins,
/// `PIPE_BT_WITNESS_KEYS`, or CLI `--witness-key` **before** revocation/format filtering.
pub fn has_explicit_ed25519_witness_pins(cli_extra: &[String]) -> bool {
    let has_compiled = PINNED_PIPE_WITNESS_KEYS
        .iter()
        .any(|s| !s.trim().is_empty());
    let has_env = std::env::var("PIPE_BT_WITNESS_KEYS")
        .ok()
        .is_some_and(|raw| raw.split(',').any(|s| !s.trim().is_empty()));
    let has_cli = cli_extra.iter().any(|s| !s.trim().is_empty());
    has_compiled || has_env || has_cli
}

/// Returns `true` if any explicit ML-DSA-65 PQ witness fingerprint was configured via compiled-in
/// `PINNED_PIPE_PQ_WITNESS_SHA256` or `PIPE_BT_PQ_WITNESS_KEYS` **before** revocation/format
/// filtering. Ensures revoking or mistyping a PQ pin fails closed instead of downgrading to
/// classical Ed25519-only verification.
pub fn has_explicit_pq_witness_pins() -> bool {
    let has_compiled = PINNED_PIPE_PQ_WITNESS_SHA256
        .iter()
        .any(|s| !s.trim().is_empty());
    let has_env = std::env::var("PIPE_BT_PQ_WITNESS_KEYS")
        .ok()
        .is_some_and(|raw| raw.split(',').any(|s| !s.trim().is_empty()));
    has_compiled || has_env
}

/// Returns true when strict post-quantum ML-DSA-65 witness verification is required
/// (enabled via `PIPE_BT_REQUIRE_PQ_WITNESS=1` or whenever `PIPE_BT_PQ_WITNESS_KEYS` /
/// `PINNED_PIPE_PQ_WITNESS_SHA256` was configured — even if revocation emptied the surviving list).
pub fn require_pq_witness() -> bool {
    matches!(
        std::env::var("PIPE_BT_REQUIRE_PQ_WITNESS")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    ) || has_explicit_pq_witness_pins()
}

/// Optional comma-separated list of 64-hex SHA-256 fingerprints of trusted ML-DSA-65
/// witness public keys (`PIPE_BT_PQ_WITNESS_KEYS`, merged with compiled-in
/// `PINNED_PIPE_PQ_WITNESS_SHA256`, with revoked keys removed).
pub fn trusted_pq_witness_sha256() -> Vec<String> {
    let mut out: Vec<String> = PINNED_PIPE_PQ_WITNESS_SHA256
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    if let Ok(raw) = std::env::var("PIPE_BT_PQ_WITNESS_KEYS") {
        for s in raw.split(',') {
            let norm = s.trim().to_ascii_lowercase();
            if norm.len() == 64
                && norm.bytes().all(|b| b.is_ascii_hexdigit())
                && !out.contains(&norm)
            {
                out.push(norm);
            }
        }
    }
    let revoked = revoked_witness_keys();
    filter_revoked_witness_keys(out, &revoked)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessSignature {
    pub witness_id: String,
    pub public_key_hex: String,
    pub signed_at: String,
    pub signature_hex: String,
    /// Optional FIPS 204 `ML-DSA-65` detached post-quantum co-signature over the exact
    /// witness signing message. Always emitted by `sign_witness`; when present, verification
    /// fails closed unless both Ed25519 and ML-DSA-65 succeed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqDetachedSignature>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelManifest {
    pub schema_version: u32,
    pub canonical_spec: String,
    pub source: String,
    pub namespace: String,
    pub name: String,
    pub tag: String,
    pub revision: String,
    pub torrent_name: String,
    pub infohash_v2: String,
    pub infohash_v1: String,
    pub piece_length: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub formats: Vec<String>,
    pub safety: SafetyAudit,
    pub files: Vec<ManifestFile>,
    #[serde(default)]
    pub webseeds: Vec<String>,
    #[serde(default)]
    pub trackers: Vec<String>,
    #[serde(default)]
    pub witnesses: Vec<WitnessSignature>,
}

impl ModelManifest {
    /// Deterministic SHA-256 digest of this manifest with `witnesses` removed and keys sorted.
    pub fn canonical_digest_hex(&self) -> Result<String> {
        let mut clone = self.clone();
        clone.witnesses.clear();
        let value = serde_json::to_value(&clone)?;
        let canonical = canonicalize_json(&value);
        let bytes = serde_json::to_vec(&canonical)?;
        Ok(hex::encode(pipe_pq::sha256(&bytes)))
    }

    /// Sign this manifest with a hybrid Ed25519 + FIPS 204 ML-DSA-65 witness attestation.
    pub fn sign_witness(&mut self, witness_id: &str, key: &SigningKey) -> Result<WitnessSignature> {
        let digest = self.canonical_digest_hex()?;
        let signed_at = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let message = witness_signing_message(witness_id, &signed_at, &digest);
        let sig = key.sign(message.as_bytes());
        let pq_sig = PqDetachedSignature::sign_mldsa65_from_root(
            BT_WITNESS_MLDSA_DOMAIN,
            &key.to_bytes(),
            message.as_bytes(),
        )
        .map_err(|e| BtError::Witness(e.to_string()))?;
        let attestation = WitnessSignature {
            witness_id: witness_id.to_owned(),
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
            signed_at,
            signature_hex: hex::encode(sig.to_bytes()),
            pq_signature: Some(pq_sig),
        };
        self.witnesses.push(attestation.clone());
        Ok(attestation)
    }

    /// Verify that at least one valid, strictly canonical Ed25519 (+ ML-DSA-65 when present or
    /// required) witness attestation from `trusted_public_keys_hex` signs this manifest.
    pub fn verify_witnesses(&self, trusted_public_keys_hex: &[String]) -> Result<Vec<String>> {
        self.verify_witnesses_with_pq(
            trusted_public_keys_hex,
            &trusted_pq_witness_sha256(),
            require_pq_witness(),
        )
    }

    /// Verify witness attestations with explicit ML-DSA-65 SHA-256 fingerprint pins and strict
    /// post-quantum requirement flag.
    pub fn verify_witnesses_with_pq(
        &self,
        trusted_public_keys_hex: &[String],
        trusted_pq_sha256: &[String],
        require_pq: bool,
    ) -> Result<Vec<String>> {
        Ok(self
            .verified_attestations(trusted_public_keys_hex, trusted_pq_sha256, require_pq)?
            .into_iter()
            .map(|(witness_id, _)| witness_id)
            .collect())
    }

    /// Unix time of the newest attestation that verifies under the trusted keys: the manifest's
    /// version for rollback purposes (see [`crate::rollback`]). `0` when no verified attestation
    /// carries a parseable time, which can never displace a floor that has one.
    pub fn newest_verified_attestation_unix(
        &self,
        trusted_public_keys_hex: &[String],
        trusted_pq_sha256: &[String],
        require_pq: bool,
    ) -> Result<i64> {
        Ok(self
            .verified_attestations(trusted_public_keys_hex, trusted_pq_sha256, require_pq)?
            .iter()
            .filter_map(|(_, signed_at)| {
                chrono::DateTime::parse_from_rfc3339(signed_at)
                    .ok()
                    .map(|t| t.timestamp())
            })
            .max()
            .unwrap_or(0)
            .max(0))
    }

    /// Verify the witness attestations and refuse the manifest if this node already accepted a
    /// NEWER manifest naming different content for the same `namespace/name@tag`.
    ///
    /// Use it wherever a mutable NAME was resolved to this manifest (the caller must already
    /// have checked that the manifest's namespace, name and tag are the ones it asked for).
    /// Content addressed by infohash needs no such check.
    pub fn verify_for_name_resolution(
        &self,
        trusted: &TrustedWitnessKeySet,
        data_dir: &Path,
    ) -> Result<()> {
        self.verify_for_name_resolution_floating(trusted, data_dir, false)
    }

    /// Variant of [`verify_for_name_resolution`] for tagless/floating (`latest` / `main`) lookups:
    /// atomically verifies and advances BOTH `manifest:{ns}/{name}@{tag}` and the shared floating
    /// key `manifest:{ns}/{name}` so mirrors withholding `latest` in favor of an older `main` (or
    /// HTTPS→DHT failover across `@main`/`@latest`) cannot silently roll back the model.
    pub fn verify_for_name_resolution_floating(
        &self,
        trusted: &TrustedWitnessKeySet,
        data_dir: &Path,
        floating: bool,
    ) -> Result<()> {
        let version = self.newest_verified_attestation_unix(
            &trusted.ed25519_pubkeys,
            &trusted.pq_pubkey_sha256,
            trusted.requires_pq(),
        )?;
        let tag_key = crate::rollback::manifest_name_key(&self.namespace, &self.name, &self.tag);
        if floating {
            let floating_key =
                crate::rollback::manifest_floating_name_key(&self.namespace, &self.name);
            crate::rollback::check_and_advance_all(
                data_dir,
                &[(&tag_key, version), (&floating_key, version)],
                &self.infohash_v2,
            )
        } else {
            crate::rollback::check_and_advance(data_dir, &tag_key, version, &self.infohash_v2)
        }
    }

    /// `(witness_id, signed_at)` of every attestation that verifies under the trusted keys.
    fn verified_attestations(
        &self,
        trusted_public_keys_hex: &[String],
        trusted_pq_sha256: &[String],
        require_pq: bool,
    ) -> Result<Vec<(String, String)>> {
        let revoked = revoked_witness_keys();
        let trusted: Vec<[u8; 32]> = trusted_public_keys_hex
            .iter()
            .filter(|k| {
                let norm = k.trim().to_ascii_lowercase();
                !revoked.contains(&norm)
            })
            .filter_map(|k| parse_hex_32(k).ok())
            .collect();
        if trusted.is_empty() {
            return Err(BtError::Witness(
                "no trusted Ed25519 witness public keys configured".into(),
            ));
        }
        let pq_pins: Vec<String> = filter_revoked_witness_keys(
            trusted_pq_sha256
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .collect(),
            &revoked,
        );
        // Fail closed: strict PQ verification MUST pin trusted ML-DSA-65 public-key fingerprints;
        // otherwise an attacker with a broken Ed25519 key could embed a throwaway ML-DSA-65 key.
        // Likewise, malformed or fully revoked non-empty `trusted_pq_sha256` must never silently
        // degrade to unpinned.
        if (require_pq && pq_pins.is_empty())
            || (!trusted_pq_sha256.is_empty() && pq_pins.is_empty())
        {
            return Err(BtError::Witness(
                "strict ML-DSA-65 verification requires at least one valid 64-hex trusted PQ witness pin"
                    .into(),
            ));
        }
        let digest = self.canonical_digest_hex()?;
        let mut seen_keys: Vec<[u8; 32]> = Vec::new();
        let mut verified_ids = Vec::new();
        for w in self.witnesses.iter().take(MAX_MANIFEST_WITNESSES) {
            let pk_norm = w.public_key_hex.trim().to_ascii_lowercase();
            if revoked.contains(&pk_norm) {
                continue;
            }
            let Ok(pk_bytes) = parse_hex_32(&pk_norm) else {
                continue;
            };
            if !trusted.contains(&pk_bytes) || seen_keys.contains(&pk_bytes) {
                continue;
            }
            let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
                continue;
            };
            let Ok(sig_bytes) = parse_hex_64(&w.signature_hex) else {
                continue;
            };
            let sig = Signature::from_bytes(&sig_bytes);
            let msg = witness_signing_message(&w.witness_id, &w.signed_at, &digest);
            if vk.verify_strict(msg.as_bytes(), &sig).is_err() {
                continue;
            }
            // Fail closed on any invalid or revoked ML-DSA-65 co-signature, and require ML-DSA-65
            // when strict PQ verification or PQ key pinning is active.
            match &w.pq_signature {
                Some(pq) => {
                    if pq.algorithm != ML_DSA_65_ALG || pq.verify(msg.as_bytes()).is_err() {
                        continue;
                    }
                    let Ok(fp) = pq.pubkey_sha256() else {
                        continue;
                    };
                    if revoked.contains(&fp) {
                        continue;
                    }
                    if !pq_pins.is_empty() && !pq_pins.contains(&fp) {
                        continue;
                    }
                }
                None => {
                    if require_pq || !pq_pins.is_empty() {
                        continue;
                    }
                }
            }
            seen_keys.push(pk_bytes);
            verified_ids.push((w.witness_id.clone(), w.signed_at.clone()));
        }
        if verified_ids.is_empty() {
            return Err(BtError::Witness(
                "manifest has no valid attestation from a trusted witness".into(),
            ));
        }
        Ok(verified_ids)
    }
}

fn witness_signing_message(witness_id: &str, signed_at: &str, digest_hex: &str) -> String {
    format!("{WITNESS_DOMAIN_PREFIX}\n{witness_id}\n{signed_at}\n{digest_hex}")
}

fn canonicalize_json(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Object(map) => {
            let mut sorted: Vec<(&String, &JsonValue)> = map.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), canonicalize_json(v));
            }
            JsonValue::Object(out)
        }
        JsonValue::Array(items) => JsonValue::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Compact payload stored inside a BEP-44 signed mutable DHT item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bep44Pointer {
    pub version: i64,
    pub infohash_v2: [u8; 32],
    pub infohash_v1: [u8; 20],
    pub total_bytes: u64,
    pub safety: SafetyStatus,
    pub timestamp: i64,
}

impl Bep44Pointer {
    pub fn from_manifest(manifest: &ModelManifest) -> Result<Self> {
        Ok(Self {
            version: 1,
            infohash_v2: parse_hex_32(&manifest.infohash_v2)?,
            infohash_v1: parse_hex_20(&manifest.infohash_v1)?,
            total_bytes: manifest.total_bytes,
            safety: manifest.safety.status,
            timestamp: Utc::now().timestamp(),
        })
    }

    pub fn encode_bencode(&self) -> Result<Vec<u8>> {
        let mut dict = BTreeMap::new();
        dict.insert(b"i1".to_vec(), BValue::Bytes(self.infohash_v1.to_vec()));
        dict.insert(b"i2".to_vec(), BValue::Bytes(self.infohash_v2.to_vec()));
        dict.insert(b"sf".to_vec(), BValue::Int(self.safety.bitmask()));
        dict.insert(b"sz".to_vec(), BValue::Int(self.total_bytes as i64));
        dict.insert(b"ts".to_vec(), BValue::Int(self.timestamp));
        dict.insert(b"v".to_vec(), BValue::Int(self.version));
        let encoded = bencode::encode(&BValue::Dict(dict));
        if encoded.len() > BEP44_MAX_VALUE_BYTES {
            return Err(BtError::Dht(
                "BEP-44 pointer exceeds 1000-byte limit".into(),
            ));
        }
        Ok(encoded)
    }

    pub fn decode_bencode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > BEP44_MAX_VALUE_BYTES {
            return Err(BtError::Dht("BEP-44 payload exceeds 1000 bytes".into()));
        }
        let val = bencode::decode(bytes)?;
        let v = val
            .dict_get(b"v")
            .and_then(BValue::as_int)
            .ok_or_else(|| BtError::Dht("BEP-44 pointer missing version".into()))?;
        if v != 1 {
            return Err(BtError::Dht(format!(
                "unsupported BEP-44 pointer version {v}"
            )));
        }
        let i2 = val
            .dict_get(b"i2")
            .and_then(BValue::as_bytes)
            .filter(|b| b.len() == 32)
            .ok_or_else(|| BtError::Dht("BEP-44 pointer missing 32-byte i2".into()))?;
        let i1 = val
            .dict_get(b"i1")
            .and_then(BValue::as_bytes)
            .filter(|b| b.len() == 20)
            .ok_or_else(|| BtError::Dht("BEP-44 pointer missing 20-byte i1".into()))?;
        let sz = val
            .dict_get(b"sz")
            .and_then(BValue::as_int)
            .filter(|&n| n >= 0)
            .ok_or_else(|| BtError::Dht("BEP-44 pointer missing sz".into()))?;
        let sf = val.dict_get(b"sf").and_then(BValue::as_int).unwrap_or(0);
        let ts = val.dict_get(b"ts").and_then(BValue::as_int).unwrap_or(0);

        let mut infohash_v2 = [0u8; 32];
        infohash_v2.copy_from_slice(i2);
        let mut infohash_v1 = [0u8; 20];
        infohash_v1.copy_from_slice(i1);
        Ok(Self {
            version: v,
            infohash_v2,
            infohash_v1,
            total_bytes: sz as u64,
            safety: SafetyStatus::from_bitmask(sf),
            timestamp: ts,
        })
    }
}

/// Pre-signed BEP-44 mutable DHT envelope for keyless DHT republishing and verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bep44Envelope {
    pub public_key_hex: String,
    pub salt_hex: String,
    pub seq: i64,
    pub value_bencode_hex: String,
    pub signature_hex: String,
}

impl Bep44Envelope {
    /// Sign a BEP-44 mutable record per BEP-44 signing rules:
    /// `4:salt<len>:<salt>3:seqi<seq>e1:v<bencoded_v>`
    pub fn sign(key: &SigningKey, salt: &[u8], seq: i64, value_bencode: &[u8]) -> Result<Self> {
        if salt.len() > 64 {
            return Err(BtError::Dht("BEP-44 salt exceeds 64 bytes".into()));
        }
        if value_bencode.len() > BEP44_MAX_VALUE_BYTES {
            return Err(BtError::Dht("BEP-44 value exceeds 1000 bytes".into()));
        }
        let sign_buf = bep44_signable_bytes(salt, seq, value_bencode);
        let sig = key.sign(&sign_buf);
        Ok(Self {
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
            salt_hex: hex::encode(salt),
            seq,
            value_bencode_hex: hex::encode(value_bencode),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Strictly verify the Ed25519 signature over `(salt, seq, v)` per BEP-44.
    pub fn verify(&self) -> Result<([u8; 32], Vec<u8>, Vec<u8>)> {
        let pk = parse_hex_32(&self.public_key_hex)?;
        let vk = VerifyingKey::from_bytes(&pk)
            .map_err(|e| BtError::Witness(format!("invalid BEP-44 Ed25519 public key: {e}")))?;
        let salt = hex::decode(&self.salt_hex)
            .map_err(|e| BtError::Dht(format!("invalid BEP-44 salt hex: {e}")))?;
        if salt.len() > 64 {
            return Err(BtError::Dht("BEP-44 salt exceeds 64 bytes".into()));
        }
        let val = hex::decode(&self.value_bencode_hex)
            .map_err(|e| BtError::Dht(format!("invalid BEP-44 value hex: {e}")))?;
        if val.len() > BEP44_MAX_VALUE_BYTES {
            return Err(BtError::Dht("BEP-44 value exceeds 1000 bytes".into()));
        }
        let sig_bytes = parse_hex_64(&self.signature_hex)?;
        let sig = Signature::from_bytes(&sig_bytes);
        let sign_buf = bep44_signable_bytes(&salt, self.seq, &val);
        vk.verify_strict(&sign_buf, &sig)
            .map_err(|e| BtError::Witness(format!("invalid BEP-44 Ed25519 signature: {e}")))?;
        Ok((pk, salt, val))
    }

    /// Compute BEP-44 target hash `SHA-1(public_key || salt)`.
    pub fn target_id(&self) -> Result<[u8; 20]> {
        let pk = parse_hex_32(&self.public_key_hex)?;
        let salt = hex::decode(&self.salt_hex)
            .map_err(|e| BtError::Dht(format!("invalid BEP-44 salt hex: {e}")))?;
        Ok(bep44_target(&pk, &salt))
    }
}

/// Derive the deterministic 24-byte `pipe-bt-v1` BEP-44 salt for a canonical key
/// (e.g. `pipe:acme/coder:latest` or `hf:qwen/qwen3-0.6b-fp8`).
pub fn bep44_salt(canonical_key: &str) -> [u8; 24] {
    let mut hasher = pipe_pq::Sha256Hasher::new();
    hasher.update(BEP44_SALT_DOMAIN.as_bytes());
    hasher.update(canonical_key.to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let mut salt = [0u8; 24];
    salt[..4].copy_from_slice(BEP44_SALT_PREFIX);
    salt[4..].copy_from_slice(&digest[..20]);
    salt
}

/// Compute BEP-44 DHT target `SHA-1(public_key || salt)`.
pub fn bep44_target(public_key: &[u8; 32], salt: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(public_key);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

/// Construct the BEP-44 signing preimage buffer.
pub fn bep44_signable_bytes(salt: &[u8], seq: i64, value_bencode: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(salt.len() + value_bencode.len() + 32);
    if !salt.is_empty() {
        buf.extend_from_slice(b"4:salt");
        buf.extend_from_slice(salt.len().to_string().as_bytes());
        buf.push(b':');
        buf.extend_from_slice(salt);
    }
    buf.extend_from_slice(b"3:seqi");
    buf.extend_from_slice(seq.to_string().as_bytes());
    buf.extend_from_slice(b"e1:v");
    buf.extend_from_slice(value_bencode);
    buf
}

pub fn parse_hex_20(s: &str) -> Result<[u8; 20]> {
    let bytes = hex::decode(s.trim())
        .map_err(|e| BtError::InvalidTorrent(format!("invalid 20-byte hex: {e}")))?;
    if bytes.len() != 20 {
        return Err(BtError::InvalidTorrent(format!(
            "expected 20 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn parse_hex_32(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim())
        .map_err(|e| BtError::InvalidTorrent(format!("invalid 32-byte hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(BtError::InvalidTorrent(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn parse_hex_64(s: &str) -> Result<[u8; 64]> {
    let bytes = hex::decode(s.trim())
        .map_err(|e| BtError::InvalidTorrent(format!("invalid 64-byte hex: {e}")))?;
    if bytes.len() != 64 {
        return Err(BtError::InvalidTorrent(format!(
            "expected 64 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Default list of pinned Pipe witness public keys plus any operator-supplied or
/// `PIPE_BT_WITNESS_KEYS` environment overrides, with any keys listed in
/// `PIPE_BT_REVOKED_WITNESS_KEYS` removed for emergency key revocation.
pub fn trusted_witness_keys(extra: &[String]) -> Vec<String> {
    let base: Vec<String> = if !extra.is_empty() {
        extra.to_vec()
    } else if let Ok(raw) = std::env::var("PIPE_BT_WITNESS_KEYS") {
        let parsed = parse_witness_keys_env(&raw);
        if !parsed.is_empty() {
            parsed
        } else {
            PINNED_PIPE_WITNESS_KEYS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        }
    } else {
        PINNED_PIPE_WITNESS_KEYS
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    };
    let revoked = std::env::var("PIPE_BT_REVOKED_WITNESS_KEYS")
        .ok()
        .map(|raw| parse_witness_keys_env(&raw))
        .unwrap_or_default();
    filter_revoked_witness_keys(base, &revoked)
}

/// Exclude revoked Ed25519 witness public keys (case-insensitive hex match).
pub fn filter_revoked_witness_keys(keys: Vec<String>, revoked: &[String]) -> Vec<String> {
    if revoked.is_empty() {
        return keys;
    }
    let revoked_lower: Vec<String> = revoked
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .collect();
    keys.into_iter()
        .filter(|k| !revoked_lower.contains(&k.trim().to_ascii_lowercase()))
        .collect()
}

/// Parse comma- or whitespace-separated 64-hex Ed25519 witness public keys.
pub fn parse_witness_keys_env(raw: &str) -> Vec<String> {
    raw.split([',', ';', ' ', '\n', '\r', '\t'])
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> ModelManifest {
        ModelManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            canonical_spec: CANONICAL_SPEC.into(),
            source: "pipe".into(),
            namespace: "acme".into(),
            name: "coder".into(),
            tag: "latest".into(),
            revision: "a".repeat(64),
            torrent_name: "pipe--acme--coder@aaaaaaaaaaaa".into(),
            infohash_v2: "11".repeat(32),
            infohash_v1: "22".repeat(20),
            piece_length: 262_144,
            total_bytes: 1024,
            formats: vec!["gguf".into()],
            safety: SafetyAudit::inspect(["model.gguf"]),
            files: vec![ManifestFile {
                path: "model.gguf".into(),
                size_bytes: 1024,
                sha256: "33".repeat(32),
                pieces_root: Some("44".repeat(32)),
            }],
            webseeds: vec!["https://models.pipedev.network/test/".into()],
            trackers: vec!["udp://tracker.pipedev.network:6969/announce".into()],
            witnesses: Vec::new(),
        }
    }

    #[test]
    fn parses_witness_keys_env_list() {
        let k1 = "AA".repeat(32);
        let k2 = "bb".repeat(32);
        let parsed = parse_witness_keys_env(&format!(" {k1} , invalid, {k2}\n"));
        assert_eq!(parsed, vec![k1.to_ascii_lowercase(), k2]);
    }

    #[test]
    fn witness_key_cache_roundtrips_isolates_origins_and_filters_revoked() {
        let prod_a = "11".repeat(32);
        let prod_b = "22".repeat(32);
        let pq_a = "aa".repeat(32);
        let filtered = filter_revoked_witness_keys(
            vec![prod_a.clone(), prod_b.clone()],
            &[prod_a.to_ascii_uppercase()],
        );
        assert_eq!(filtered, vec![prod_b.clone()]);

        let tmp = tempfile::tempdir().unwrap();
        let ks =
            TrustedWitnessKeySet::new(vec![prod_a.clone(), prod_b.clone()], vec![pq_a.clone()]);
        ks.save_cached(tmp.path(), "https://api.pipedev.network/control-api")
            .unwrap();
        let loaded =
            TrustedWitnessKeySet::load_cached(tmp.path(), "https://api.pipedev.network/other");
        assert_eq!(loaded, ks);
        // Different API origin must not share cached witness keys
        let other = TrustedWitnessKeySet::load_cached(tmp.path(), "https://evil.example/api");
        assert!(other.is_empty());
    }

    #[test]
    fn safety_audit_flags_pickle_and_code() {
        assert_eq!(
            SafetyAudit::inspect(["config.json", "model.safetensors"]).status,
            SafetyStatus::Safe
        );
        assert_eq!(
            SafetyAudit::inspect(["pytorch_model.bin"]).status,
            SafetyStatus::CautionPickle
        );
        assert_eq!(
            SafetyAudit::inspect(["modeling_custom.py", "model.safetensors"]).status,
            SafetyStatus::HasPythonCode
        );
        assert_eq!(
            SafetyAudit::inspect(["weights.pt", "custom.py"]).status,
            SafetyStatus::CautionPickleAndCode
        );
    }

    #[test]
    fn witness_sign_verify_and_tamper_detection() {
        let mut manifest = sample_manifest();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        manifest.sign_witness("pipe-test-witness", &key).unwrap();
        assert!(
            manifest.witnesses[0].pq_signature.is_some(),
            "sign_witness must emit a FIPS 204 ML-DSA-65 co-signature"
        );
        let pq_fp = manifest.witnesses[0]
            .pq_signature
            .as_ref()
            .unwrap()
            .pubkey_sha256()
            .unwrap();
        let verified = manifest
            .verify_witnesses_with_pq(
                std::slice::from_ref(&pk_hex),
                std::slice::from_ref(&pq_fp),
                true,
            )
            .unwrap();
        assert_eq!(verified, vec!["pipe-test-witness"]);

        // Tampering with pq_signature must fail closed even when Ed25519 is intact
        let mut bad_pq = manifest.clone();
        bad_pq.witnesses[0]
            .pq_signature
            .as_mut()
            .unwrap()
            .signature_hex = "00".repeat(3309);
        assert!(bad_pq
            .verify_witnesses(std::slice::from_ref(&pk_hex))
            .is_err());

        // Stripping pq_signature must fail when require_pq=true
        let mut stripped_pq = manifest.clone();
        stripped_pq.witnesses[0].pq_signature = None;
        assert!(stripped_pq
            .verify_witnesses_with_pq(std::slice::from_ref(&pk_hex), &[], true)
            .is_err());

        // Wrong PQ fingerprint pin must fail
        assert!(manifest
            .verify_witnesses_with_pq(std::slice::from_ref(&pk_hex), &["ff".repeat(32)], true,)
            .is_err());

        // Strict PQ verification with empty or malformed pins must fail closed
        // (blocking self-embedded rogue ML-DSA-65 pubkeys).
        assert!(
            manifest
                .verify_witnesses_with_pq(std::slice::from_ref(&pk_hex), &[], true)
                .is_err(),
            "require_pq=true with empty PQ pins must fail closed"
        );
        assert!(
            manifest
                .verify_witnesses_with_pq(
                    std::slice::from_ref(&pk_hex),
                    &["not-a-64-hex-pin".to_owned()],
                    false,
                )
                .is_err(),
            "non-empty malformed PQ pins must fail closed"
        );

        // Tampering with total_bytes invalidates signature
        manifest.total_bytes += 1;
        assert!(manifest
            .verify_witnesses(std::slice::from_ref(&pk_hex))
            .is_err());

        // Security: verify_witnesses caps scanned entries to MAX_MANIFEST_WITNESSES so crafted
        // manifests cannot burn Ed25519 CPU verifying thousands of bogus signatures.
        let mut padded = sample_manifest();
        for i in 0..MAX_MANIFEST_WITNESSES {
            padded.witnesses.push(WitnessSignature {
                witness_id: format!("bogus-{i}"),
                public_key_hex: pk_hex.clone(),
                signed_at: "2026-01-01T00:00:00Z".into(),
                signature_hex: "00".repeat(64),
                pq_signature: None,
            });
        }
        padded.sign_witness("beyond-cap", &key).unwrap();
        assert!(
            padded.verify_witnesses(&[pk_hex]).is_err(),
            "witness entries beyond MAX_MANIFEST_WITNESSES must not be scanned"
        );
    }

    #[test]
    fn bep44_pointer_and_envelope_roundtrip() {
        let manifest = sample_manifest();
        let ptr = Bep44Pointer::from_manifest(&manifest).unwrap();
        let encoded = ptr.encode_bencode().unwrap();
        assert!(encoded.len() < 256);
        let decoded = Bep44Pointer::decode_bencode(&encoded).unwrap();
        assert_eq!(decoded, ptr);

        let key = SigningKey::from_bytes(&[9u8; 32]);
        let salt = bep44_salt("pipe:acme/coder:latest");
        assert_eq!(&salt[..4], b"pbt1");
        let env = Bep44Envelope::sign(&key, &salt, 1, &encoded).unwrap();
        let (pk, decoded_salt, decoded_val) = env.verify().unwrap();
        assert_eq!(pk, key.verifying_key().to_bytes());
        assert_eq!(decoded_salt, salt);
        assert_eq!(decoded_val, encoded);
        assert_eq!(env.target_id().unwrap(), bep44_target(&pk, &salt));
    }

    #[test]
    fn witness_key_cache_preserves_sticky_pq_pins_against_downgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let origin = "https://api.pipedev.network";
        let ed1 = "11".repeat(32);
        let pq1 = "aa".repeat(32);
        let pq2 = "bb".repeat(32);

        // 1. Initial sync persists both Ed25519 and ML-DSA-65 pins
        let initial = TrustedWitnessKeySet::new(vec![ed1.clone()], vec![pq1.clone()]);
        initial.save_cached(tmp.path(), origin).unwrap();
        let loaded = TrustedWitnessKeySet::load_cached(tmp.path(), origin);
        assert_eq!(loaded.pq_pubkey_sha256, vec![pq1.clone()]);
        assert!(loaded.requires_pq());

        // 2. Downgraded refresh omitting pq_pubkey_sha256 MUST be rejected completely (never
        //    grafting old PQ pins onto rogue Ed25519 keys!), while `with_sticky_pq_from` still
        //    carries sticky PQ pins for operator-pinned Ed25519 keys.
        let downgraded = TrustedWitnessKeySet::new(vec![ed1.clone()], vec![]);
        let rogue_downgrade = TrustedWitnessKeySet::new(vec!["77".repeat(32)], vec![]);
        let merged = downgraded.clone().with_sticky_pq_from(&loaded);
        assert_eq!(merged.pq_pubkey_sha256, vec![pq1.clone()]);
        assert!(downgraded.clone().accept_live_refresh(&loaded).is_none());
        assert!(rogue_downgrade.accept_live_refresh(&loaded).is_none());
        assert!(downgraded.save_cached(tmp.path(), origin).is_err());
        let after_downgrade = TrustedWitnessKeySet::load_cached(tmp.path(), origin);
        assert_eq!(after_downgrade.ed25519_pubkeys, vec![ed1.clone()]);
        assert_eq!(after_downgrade.pq_pubkey_sha256, vec![pq1.clone()]);

        // 3. Zero-overlap disjoint PQ or Ed25519 root swaps MUST be rejected
        let rogue_swap = TrustedWitnessKeySet::new(vec!["99".repeat(32)], vec![pq2.clone()]);
        assert!(rogue_swap
            .clone()
            .accept_live_refresh(&after_downgrade)
            .is_none());
        assert!(rogue_swap.save_cached(tmp.path(), origin).is_err());
        let rogue_ed_only = TrustedWitnessKeySet::new(vec!["88".repeat(32)], vec![pq1.clone()]);
        assert!(rogue_ed_only
            .clone()
            .accept_live_refresh(&after_downgrade)
            .is_none());
        assert!(rogue_ed_only.save_cached(tmp.path(), origin).is_err());
        let after_rogue = TrustedWitnessKeySet::load_cached(tmp.path(), origin);
        assert_eq!(after_rogue.ed25519_pubkeys, vec![ed1.clone()]);
        assert_eq!(after_rogue.pq_pubkey_sha256, vec![pq1.clone()]);

        // 4. Exhausted/revoked PQ pin history MUST fail closed (`requires_pq() == true` and
        //    refuses live JWKS replacement without operator intervention)
        let mut revoked_pq = after_rogue.clone();
        revoked_pq.pq_pubkey_sha256.clear();
        revoked_pq.pq_pins_exhausted = true;
        assert!(revoked_pq.requires_pq());
        assert!(
            TrustedWitnessKeySet::new(vec![ed1.clone()], vec![pq2.clone()])
                .accept_live_refresh(&revoked_pq)
                .is_none()
        );

        // 5. An overlapping change with no endorsement is no longer enough: sharing one key with
        //    the cached set proves nothing about who added the other one.
        let overlap = TrustedWitnessKeySet::new(vec![ed1.clone()], vec![pq1.clone(), pq2.clone()]);
        assert!(overlap.clone().accept_live_refresh(&after_rogue).is_none());
        assert!(overlap.save_cached(tmp.path(), origin).is_err());
        let grafted = TrustedWitnessKeySet::new(vec![ed1, "66".repeat(32)], vec![pq1.clone()]);
        assert!(grafted.clone().accept_live_refresh(&after_rogue).is_none());
        assert!(grafted.save_cached(tmp.path(), origin).is_err());
        let unchanged = TrustedWitnessKeySet::load_cached(tmp.path(), origin);
        assert_eq!(unchanged.pq_pubkey_sha256, vec![pq1]);
        assert_eq!(unchanged.ed25519_pubkeys.len(), 1);
    }

    struct TestWitness {
        key: SigningKey,
        ed: String,
        pq: String,
    }

    fn test_witness(seed: u8) -> TestWitness {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let pq_seed = pipe_pq::mldsa::derive_mldsa_seed(BT_WITNESS_MLDSA_DOMAIN, &key.to_bytes());
        TestWitness {
            ed: hex::encode(key.verifying_key().to_bytes()),
            pq: pipe_pq::mldsa::mldsa65_pubkey_sha256(&pq_seed).unwrap(),
            key,
        }
    }

    /// Key set `members`, endorsed by `signer` at `issued_at` (as the control plane serves it).
    fn endorsed_set(
        members: &[&TestWitness],
        signer: &TestWitness,
        issued_at: i64,
    ) -> TrustedWitnessKeySet {
        let ed: Vec<String> = members.iter().map(|w| w.ed.clone()).collect();
        let pq: Vec<String> = members.iter().map(|w| w.pq.clone()).collect();
        let endorsement = WitnessKeysetEndorsement::sign(&signer.key, issued_at, &ed, &pq).unwrap();
        TrustedWitnessKeySet::new(ed, pq).with_endorsement(Some(endorsement))
    }

    #[test]
    fn witness_key_rotation_requires_endorsement_by_an_already_trusted_key() {
        let tmp = tempfile::tempdir().unwrap();
        let origin = "https://api.pipedev.network";
        let (a, b, rogue) = (test_witness(1), test_witness(2), test_witness(3));
        let now = Utc::now().timestamp();

        // First contact (nothing cached, no anchors) is trust-on-first-use.
        let first = endorsed_set(&[&a], &a, now - 100);
        first.save_cached(tmp.path(), origin).unwrap();
        let cached = TrustedWitnessKeySet::load_cached(tmp.path(), origin);
        assert_eq!(cached.ed25519_pubkeys, vec![a.ed.clone()]);
        assert_eq!(cached.keyset_issued_at, now - 100);

        // A genuine key served next to an attacker's key: unendorsed, endorsed by the attacker,
        // or carrying A's endorsement of a different set are all refused.
        let unsigned = TrustedWitnessKeySet::new(
            vec![a.ed.clone(), rogue.ed.clone()],
            vec![a.pq.clone(), rogue.pq.clone()],
        );
        assert!(unsigned.clone().accept_live_refresh(&cached).is_none());
        assert!(unsigned.save_cached(tmp.path(), origin).is_err());
        let self_signed = endorsed_set(&[&a, &rogue], &rogue, now);
        assert!(self_signed.clone().accept_live_refresh(&cached).is_none());
        assert!(self_signed.save_cached(tmp.path(), origin).is_err());
        let mut borrowed = unsigned.clone();
        borrowed.endorsement = endorsed_set(&[&a, &b], &a, now).endorsement;
        assert!(borrowed.accept_live_refresh(&cached).is_none());

        // An Ed25519-only endorsement cannot rotate a set that has ML-DSA-65 pins.
        let mut ed_only = endorsed_set(&[&a, &b], &a, now);
        for sig in &mut ed_only.endorsement.as_mut().unwrap().signatures {
            sig.pq_signature = None;
        }
        assert!(ed_only.accept_live_refresh(&cached).is_none());

        // Rotation A -> {A, B} endorsed by A, then {B} endorsed by B.
        let both = endorsed_set(&[&a, &b], &a, now - 50);
        let accepted = both.clone().accept_live_refresh(&cached).unwrap();
        assert_eq!(accepted.keyset_issued_at, now - 50);
        accepted.save_cached(tmp.path(), origin).unwrap();
        let cached = TrustedWitnessKeySet::load_cached(tmp.path(), origin);
        assert_eq!(cached.ed25519_pubkeys.len(), 2);
        assert_eq!(cached.keyset_issued_at, now - 50);

        // Stripping the response down to the outgoing key (to strand the node on it) is refused:
        // B's removal is not what any trusted key signed.
        let stripped = TrustedWitnessKeySet::new(vec![a.ed.clone()], vec![a.pq.clone()])
            .with_endorsement(both.endorsement.clone());
        assert!(stripped.clone().accept_live_refresh(&cached).is_none());
        assert!(stripped.save_cached(tmp.path(), origin).is_err());

        let only_b = endorsed_set(&[&b], &b, now - 10);
        let accepted = only_b.accept_live_refresh(&cached).unwrap();
        accepted.save_cached(tmp.path(), origin).unwrap();
        let cached = TrustedWitnessKeySet::load_cached(tmp.path(), origin);
        assert_eq!(cached.ed25519_pubkeys, vec![b.ed.clone()]);
        assert_eq!(cached.pq_pubkey_sha256, vec![b.pq.clone()]);
        assert_eq!(cached.keyset_issued_at, now - 10);

        // Replaying the older, genuinely signed {A, B} response cannot bring A back, and an
        // endorsement dated far in the future is ignored.
        assert!(both.clone().accept_live_refresh(&cached).is_none());
        assert!(both.save_cached(tmp.path(), origin).is_err());
        let c = test_witness(4);
        let future = endorsed_set(&[&b, &c], &b, now + 7 * 24 * 60 * 60);
        assert!(future.accept_live_refresh(&cached).is_none());

        // An unchanged set needs no endorsement, and a valid one only advances the floor.
        let same = TrustedWitnessKeySet::new(vec![b.ed.clone()], vec![b.pq.clone()]);
        let kept = same.accept_live_refresh(&cached).unwrap();
        assert_eq!(kept.keyset_issued_at, now - 10);
        let fresher = endorsed_set(&[&b], &b, now);
        assert_eq!(
            fresher
                .accept_live_refresh(&cached)
                .unwrap()
                .keyset_issued_at,
            now
        );
    }

    #[test]
    fn retired_key_can_hand_over_to_a_disjoint_set_with_an_offline_endorsement() {
        // A node that was offline for the whole overlap window still trusts only A. A's
        // endorsement of {B} (produced offline before A was retired) lets it follow the rotation.
        let (a, b) = (test_witness(1), test_witness(2));
        let now = Utc::now().timestamp();
        let cached = TrustedWitnessKeySet::new(vec![a.ed.clone()], vec![a.pq.clone()]);
        let handover = endorsed_set(&[&b], &a, now - 5);
        let accepted = handover.accept_live_refresh(&cached).unwrap();
        assert_eq!(accepted.ed25519_pubkeys, vec![b.ed.clone()]);
        // Endorsed only by the new key itself: refused.
        assert!(endorsed_set(&[&b], &b, now)
            .accept_live_refresh(&cached)
            .is_none());
    }

    #[test]
    fn compiled_in_anchors_gate_the_first_key_sync() {
        let tmp = tempfile::tempdir().unwrap();
        let origin = "https://api.pipedev.network";
        let (anchor, next, rogue) = (test_witness(1), test_witness(2), test_witness(3));
        let now = Utc::now().timestamp();
        let anchors = TrustedWitnessKeySet::new(vec![anchor.ed.clone()], vec![anchor.pq.clone()]);
        let path = TrustedWitnessKeySet::cache_path(tmp.path());

        // Nothing cached: the anchors are what the node trusts, online or offline.
        let baseline = TrustedWitnessKeySet::load_cached_or_anchors(&path, origin, &anchors);
        assert_eq!(baseline, anchors);

        // Whoever answers the first request cannot introduce their own keys...
        let hostile = endorsed_set(&[&rogue], &rogue, now);
        assert!(hostile.clone().accept_live_refresh(&baseline).is_none());
        assert!(hostile
            .save_cached_with_anchors(&path, origin, &anchors)
            .is_err());
        assert!(!path.exists());

        // ...while the anchor's own set, or a rotation the anchor endorsed, is accepted and
        // then chains from the cache.
        let rotated = endorsed_set(&[&anchor, &next], &anchor, now - 1);
        let accepted = rotated.accept_live_refresh(&baseline).unwrap();
        accepted
            .save_cached_with_anchors(&path, origin, &anchors)
            .unwrap();
        let cached = TrustedWitnessKeySet::load_cached_or_anchors(&path, origin, &anchors);
        assert_eq!(cached.ed25519_pubkeys.len(), 2);
        assert!(cached.ed25519_pubkeys.contains(&next.ed));
    }

    #[test]
    fn name_resolution_refuses_an_older_manifest_for_the_same_name() {
        let key = SigningKey::from_bytes(&[0x61; 32]);
        let trusted = TrustedWitnessKeySet::new(
            vec![hex::encode(key.verifying_key().to_bytes())],
            Vec::new(),
        );
        let tmp = tempfile::tempdir().unwrap();
        // Two revisions published under the same tag, attested a day apart.
        let attest = |infohash: &str, signed_at: &str| {
            let mut m = sample_manifest();
            m.infohash_v2 = infohash.repeat(32);
            let digest = m.canonical_digest_hex().unwrap();
            let msg = witness_signing_message("w1", signed_at, &digest);
            m.witnesses = vec![WitnessSignature {
                witness_id: "w1".into(),
                public_key_hex: hex::encode(key.verifying_key().to_bytes()),
                signed_at: signed_at.into(),
                signature_hex: hex::encode(key.sign(msg.as_bytes()).to_bytes()),
                pq_signature: Some(
                    PqDetachedSignature::sign_mldsa65_from_root(
                        BT_WITNESS_MLDSA_DOMAIN,
                        &key.to_bytes(),
                        msg.as_bytes(),
                    )
                    .unwrap(),
                ),
            }];
            m
        };
        let old = attest("aa", "2026-01-01T00:00:00Z");
        let new = attest("bb", "2026-01-02T00:00:00Z");
        assert_eq!(
            new.newest_verified_attestation_unix(&trusted.ed25519_pubkeys, &[], false)
                .unwrap()
                - old
                    .newest_verified_attestation_unix(&trusted.ed25519_pubkeys, &[], false)
                    .unwrap(),
            86_400
        );

        old.verify_for_name_resolution(&trusted, tmp.path())
            .unwrap();
        new.verify_for_name_resolution(&trusted, tmp.path())
            .unwrap();
        // The superseded revision is still correctly signed, but no longer what the name means.
        assert!(old.verify_witnesses(&trusted.ed25519_pubkeys).is_ok());
        let err = old
            .verify_for_name_resolution(&trusted, tmp.path())
            .unwrap_err();
        assert!(matches!(err, BtError::Integrity(_)), "{err}");
        new.verify_for_name_resolution(&trusted, tmp.path())
            .unwrap();
        // Another tag of the same model is tracked separately.
        let mut other_tag = old.clone();
        other_tag.tag = "v1".into();
        let digest = other_tag.canonical_digest_hex().unwrap();
        let msg = witness_signing_message("w1", "2026-01-01T00:00:00Z", &digest);
        other_tag.witnesses[0].signature_hex = hex::encode(key.sign(msg.as_bytes()).to_bytes());
        other_tag.witnesses[0].pq_signature = Some(
            PqDetachedSignature::sign_mldsa65_from_root(
                BT_WITNESS_MLDSA_DOMAIN,
                &key.to_bytes(),
                msg.as_bytes(),
            )
            .unwrap(),
        );
        other_tag
            .verify_for_name_resolution(&trusted, tmp.path())
            .unwrap();
        // An unsigned manifest never reaches the floor.
        let mut unsigned = attest("cc", "2026-01-03T00:00:00Z");
        unsigned.witnesses.clear();
        assert!(unsigned
            .verify_for_name_resolution(&trusted, tmp.path())
            .is_err());
        new.verify_for_name_resolution(&trusted, tmp.path())
            .unwrap();
    }

    #[test]
    fn workload_signer_keysets_must_be_vouched_for_by_a_witness_key() {
        // Fixed message vector (the same one is asserted on the control-plane side).
        assert_eq!(
            WitnessKeysetEndorsement::signing_message_in(
                WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
                1_800_000_000,
                &["aa".repeat(32), "bb".repeat(32)],
                &["cc".repeat(32)]
            ),
            format!(
                "pipe-workload-signers-keyset-v1\n1800000000\n{},{}\n{}",
                "aa".repeat(32),
                "bb".repeat(32),
                "cc".repeat(32)
            )
        );

        let witness = SigningKey::from_bytes(&[0x51; 32]);
        let witness_ed = hex::encode(witness.verifying_key().to_bytes());
        let witness_pq = PqDetachedSignature::sign_mldsa65_from_root(
            BT_WITNESS_MLDSA_DOMAIN,
            &witness.to_bytes(),
            b"x",
        )
        .unwrap()
        .pubkey_sha256()
        .unwrap();
        let authority =
            TrustedWitnessKeySet::new(vec![witness_ed.clone()], vec![witness_pq.clone()]);
        let none = TrustedWitnessKeySet::default();
        let now = Utc::now().timestamp();
        let signer_ed = vec!["44".repeat(32)];
        let signer_pq = vec!["55".repeat(32)];
        let signers = || TrustedWitnessKeySet::new(signer_ed.clone(), signer_pq.clone());
        let vouch = |key: &SigningKey, domain: &str, at: i64, ed: &[String], pq: &[String]| {
            Some(WitnessKeysetEndorsement::sign_in(domain, key, at, ed, pq).unwrap())
        };

        // Unvouched: refused even with nothing cached.
        assert!(signers()
            .accept_delegated_refresh(&none, &authority, false)
            .is_none());
        // Vouched for by a witness key: accepted, and the statement's time becomes the floor.
        let accepted = signers()
            .with_endorsement(vouch(
                &witness,
                WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
                now - 100,
                &signer_ed,
                &signer_pq,
            ))
            .accept_delegated_refresh(&none, &authority, false)
            .unwrap();
        assert_eq!(accepted.keyset_issued_at, now - 100);
        // A statement in the witness-set domain says nothing about workload signers, and a
        // workload-signer statement cannot rotate the witness set.
        assert!(signers()
            .with_endorsement(vouch(
                &witness,
                WITNESS_KEYSET_DOMAIN_PREFIX,
                now - 100,
                &signer_ed,
                &signer_pq
            ))
            .accept_delegated_refresh(&none, &authority, false)
            .is_none());
        assert!(signers()
            .with_endorsement(vouch(
                &witness,
                WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
                now - 100,
                &signer_ed,
                &signer_pq
            ))
            .accept_live_refresh(&authority)
            .is_none());
        // Vouched for by a stranger, or for a different list of keys: refused.
        let stranger = SigningKey::from_bytes(&[0x52; 32]);
        assert!(signers()
            .with_endorsement(vouch(
                &stranger,
                WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
                now - 100,
                &signer_ed,
                &signer_pq
            ))
            .accept_delegated_refresh(&none, &authority, false)
            .is_none());
        let mut padded = signer_ed.clone();
        padded.push("99".repeat(32));
        assert!(TrustedWitnessKeySet::new(padded, signer_pq.clone())
            .with_endorsement(vouch(
                &witness,
                WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
                now - 100,
                &signer_ed,
                &signer_pq
            ))
            .accept_delegated_refresh(&none, &authority, false)
            .is_none());
        // The cached set stays valid without a fresh statement; a statement older than the one
        // already accepted cannot bring back another set.
        assert!(signers()
            .accept_delegated_refresh(&accepted, &authority, false)
            .is_some());
        let other_ed = vec!["66".repeat(32)];
        assert!(
            TrustedWitnessKeySet::new(other_ed.clone(), signer_pq.clone())
                .with_endorsement(vouch(
                    &witness,
                    WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
                    now - 200,
                    &other_ed,
                    &signer_pq
                ))
                .accept_delegated_refresh(&accepted, &authority, false)
                .is_none()
        );
        // The witness key itself may sign workloads without saying so.
        assert!(
            TrustedWitnessKeySet::new(vec![witness_ed], vec![witness_pq])
                .accept_delegated_refresh(&none, &authority, false)
                .is_some()
        );
        // With no witness keys known there is nothing to chain from.
        assert!(signers()
            .accept_delegated_refresh(&none, &none, false)
            .is_none());
    }

    /// `members` vouched for as workload signers by `signer` at `issued_at`.
    fn delegated_set(
        members: &[&TestWitness],
        signer: &TestWitness,
        issued_at: i64,
    ) -> TrustedWitnessKeySet {
        let ed: Vec<String> = members.iter().map(|w| w.ed.clone()).collect();
        let pq: Vec<String> = members.iter().map(|w| w.pq.clone()).collect();
        let endorsement = WitnessKeysetEndorsement::sign_in(
            WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
            &signer.key,
            issued_at,
            &ed,
            &pq,
        )
        .unwrap();
        TrustedWitnessKeySet::new(ed, pq).with_endorsement(Some(endorsement))
    }

    #[test]
    fn retired_workload_signer_cannot_be_replayed_after_a_switch_to_the_witness_key() {
        let w = test_witness(0x11);
        let k1 = test_witness(0x22);
        let authority = TrustedWitnessKeySet::new(vec![w.ed.clone()], vec![w.pq.clone()]);
        let t1 = Utc::now().timestamp() - 1000;
        // 1. The node trusts dedicated signer K1, endorsed by the witness key at T1.
        let live_k1 = delegated_set(&[&k1], &w, t1);
        let cached = live_k1
            .clone()
            .accept_delegated_refresh(&TrustedWitnessKeySet::default(), &authority, false)
            .expect("K1 accepted");
        assert_eq!(cached.keyset_issued_at, t1);
        // 2. The control plane retires K1 and signs with the witness key itself, which needs no
        //    statement. The floor moves past every statement made before the switch.
        let witness_only = TrustedWitnessKeySet::new(vec![w.ed.clone()], vec![w.pq.clone()]);
        let cached = witness_only
            .clone()
            .accept_delegated_refresh(&cached, &authority, false)
            .expect("witness key accepted");
        assert_eq!(cached.ed25519_pubkeys, vec![w.ed.clone()]);
        assert!(cached.keyset_issued_at > t1);
        // 3. Replaying the recorded K1 response must not bring K1 back (it used to: the floor
        //    stayed at T1 and the statement from T1 still passed it).
        assert!(live_k1
            .clone()
            .accept_delegated_refresh(&cached, &authority, false)
            .is_none());
        // ... nor a K1 statement re-issued after T1 but before the switch was seen.
        assert!(delegated_set(&[&k1], &w, t1 + 500)
            .accept_delegated_refresh(&cached, &authority, false)
            .is_none());
        // The cache file applies the same rule.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("wasm-keys.json");
        let origin = "https://api.example";
        cached
            .save_delegated_to_file(&path, origin, &authority, false)
            .unwrap();
        assert!(live_k1
            .save_delegated_to_file(&path, origin, &authority, false)
            .is_err());
        assert_eq!(
            TrustedWitnessKeySet::load_cached_from_file(&path, origin).ed25519_pubkeys,
            vec![w.ed.clone()]
        );
        // The witness key set stays valid without statements, and a fresh statement for a new
        // dedicated key is accepted as before.
        assert!(witness_only
            .accept_delegated_refresh(&cached, &authority, false)
            .is_some());
        let k2 = test_witness(0x33);
        let now = Utc::now().timestamp();
        let rotated = delegated_set(&[&k2], &w, now + 1)
            .accept_delegated_refresh(&cached, &authority, false)
            .expect("fresh statement for K2");
        assert_eq!(rotated.ed25519_pubkeys, vec![k2.ed.clone()]);
        assert_eq!(rotated.keyset_issued_at, now + 1);
    }

    #[test]
    fn stale_workload_signer_endorsements_are_refused() {
        let w = test_witness(0x44);
        let k1 = test_witness(0x55);
        let authority = TrustedWitnessKeySet::new(vec![w.ed.clone()], vec![w.pq.clone()]);
        let none = TrustedWitnessKeySet::default();
        let now = Utc::now().timestamp();
        let day = 24 * 60 * 60;
        // A statement recorded long ago no longer introduces its key, even to a node that has
        // nothing cached (it used to be accepted however old it was).
        assert!(delegated_set(
            &[&k1],
            &w,
            now - WORKLOAD_SIGNER_ENDORSEMENT_MAX_AGE_SECS - day
        )
        .accept_delegated_refresh(&none, &authority, false)
        .is_none());
        let accepted = delegated_set(
            &[&k1],
            &w,
            now - WORKLOAD_SIGNER_ENDORSEMENT_MAX_AGE_SECS + day,
        )
        .accept_delegated_refresh(&none, &authority, false)
        .expect("a statement inside the maximum age");
        // A set already trusted stays trusted when its statement ages out.
        assert!(delegated_set(
            &[&k1],
            &w,
            now - WORKLOAD_SIGNER_ENDORSEMENT_MAX_AGE_SECS - day
        )
        .accept_delegated_refresh(&accepted, &authority, false)
        .is_some());
    }

    #[test]
    fn keyset_endorsement_message_is_stable_and_parses_from_control_plane_json() {
        let ed = vec!["11".repeat(32), "22".repeat(32)];
        let pq = vec!["aa".repeat(32)];
        assert_eq!(
            WitnessKeysetEndorsement::signing_message(1_700_000_000, &ed, &pq),
            format!(
                "pipe-witness-keyset-v1\n1700000000\n{},{}\n{}",
                ed[0], ed[1], pq[0]
            )
        );
        let w = test_witness(7);
        let signed = WitnessKeysetEndorsement::sign(
            &w.key,
            42,
            std::slice::from_ref(&w.ed),
            std::slice::from_ref(&w.pq),
        )
        .unwrap();
        let json = serde_json::to_value(&signed).unwrap();
        assert_eq!(WitnessKeysetEndorsement::from_json(&json), Some(signed));
        assert_eq!(WitnessKeysetEndorsement::from_json(&JsonValue::Null), None);
        assert_eq!(
            WitnessKeysetEndorsement::from_json(&serde_json::json!({"signatures": "nope"})),
            None
        );
    }

    #[test]
    fn endorsement_fails_closed_under_strict_pq_and_blocks_cross_family_mix_and_match() {
        let w1 = test_witness(0x61);
        let w2 = test_witness(0x62);
        let w3 = test_witness(0x63);
        let now = Utc::now().timestamp();

        // 1. `verified_issued_at_in` MUST fail closed when `require_pq == true` and
        //    `trusted.pq_pubkey_sha256` is empty, even if an Ed25519 signature is valid.
        let ed_only_trusted = TrustedWitnessKeySet::new(vec![w1.ed.clone()], vec![]);
        let end = WitnessKeysetEndorsement::sign(
            &w1.key,
            now - 10,
            std::slice::from_ref(&w2.ed),
            std::slice::from_ref(&w2.pq),
        )
        .unwrap();
        assert!(
            end.verified_issued_at_in(
                WITNESS_KEYSET_DOMAIN_PREFIX,
                &ed_only_trusted,
                0,
                now,
                true,
            )
            .is_none(),
            "strict PQ endorsement check MUST fail closed when trusted PQ pins are empty"
        );

        // 2. Cross-family mix-and-match: endorsement lists `[w1.ed, w2.ed]` + `[w1.pq, w2.pq]`,
        //    but live response keeps `[w1.ed]` and swaps PQ to `[w1.pq, w2.pq]` (or adds w3).
        //    `check_transition` MUST require exact equality on BOTH Ed25519 and PQ sets.
        let cached = TrustedWitnessKeySet::new(vec![w1.ed.clone()], vec![w1.pq.clone()]);
        let dual_end = WitnessKeysetEndorsement::sign(
            &w1.key,
            now - 5,
            &[w1.ed.clone(), w2.ed.clone()],
            &[w1.pq.clone(), w2.pq.clone()],
        )
        .unwrap();
        let mut mixed_live =
            TrustedWitnessKeySet::new(vec![w1.ed.clone()], vec![w1.pq.clone(), w2.pq.clone()]);
        mixed_live.endorsement = Some(dual_end.clone());
        assert!(
            mixed_live.accept_live_refresh(&cached).is_none(),
            "cross-family mix-and-match (mismatched Ed25519 set) must be rejected"
        );
        let mut extra_ed = TrustedWitnessKeySet::new(
            vec![w1.ed.clone(), w2.ed.clone(), w3.ed.clone()],
            vec![w1.pq.clone(), w2.pq.clone()],
        );
        extra_ed.endorsement = Some(dual_end);
        assert!(
            extra_ed.accept_live_refresh(&cached).is_none(),
            "unendorsed extra Ed25519 key must be rejected"
        );
    }

    #[test]
    fn delegated_refresh_fails_closed_on_exhausted_authority_and_empty_pq_under_strict_pq() {
        let w = test_witness(0x71);
        let k1 = test_witness(0x72);
        let now = Utc::now().timestamp();

        let empty_cached = TrustedWitnessKeySet::default();
        let mut live_with_pq = TrustedWitnessKeySet::new(vec![k1.ed.clone()], vec![k1.pq.clone()]);
        live_with_pq.endorsement = Some(
            WitnessKeysetEndorsement::sign(
                &w.key,
                now - 5,
                std::slice::from_ref(&k1.ed),
                std::slice::from_ref(&k1.pq),
            )
            .unwrap(),
        );

        // 1. Revoked/exhausted authority PQ pins MUST fail closed even when `pq_from_operator` is true.
        let mut exhausted_authority = TrustedWitnessKeySet::new(vec![w.ed.clone()], vec![]);
        exhausted_authority.pq_pins_exhausted = true;
        assert!(
            TrustedWitnessKeySet::check_delegated(
                &empty_cached,
                &live_with_pq,
                &exhausted_authority,
                true,
                false,
                now,
            )
            .is_err(),
            "exhausted authority PQ pins must fail closed even when pq_from_operator=true"
        );

        // 2. Under strict PQ (`require_pq=true`) or PQ-pinned authority, an endorsed delegated
        //    keyset with empty `pq_pubkey_sha256` MUST be rejected rather than silently downgraded.
        let pq_authority = TrustedWitnessKeySet::new(vec![w.ed.clone()], vec![w.pq.clone()]);
        let mut live_empty_pq = TrustedWitnessKeySet::new(vec![k1.ed.clone()], vec![]);
        live_empty_pq.endorsement = Some(
            WitnessKeysetEndorsement::sign(&w.key, now - 5, std::slice::from_ref(&k1.ed), &[])
                .unwrap(),
        );
        assert!(
            TrustedWitnessKeySet::check_delegated(
                &empty_cached,
                &live_empty_pq,
                &pq_authority,
                false,
                true,
                now,
            )
            .is_err(),
            "delegated rotation stripping PQ pins must fail closed under strict PQ"
        );
        assert!(
            TrustedWitnessKeySet::check_delegated(
                &empty_cached,
                &live_empty_pq,
                &pq_authority,
                false,
                false,
                now,
            )
            .is_err(),
            "delegated rotation stripping PQ pins must fail closed when authority requires PQ"
        );
    }
}
