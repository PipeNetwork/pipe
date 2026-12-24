//! Post-quantum `t`-of-`n` hybrid witness & governance quorum (`Ed25519 + FIPS 204 ML-DSA-65`)
//! modeled on `anthropics/crypto-notes` (`000001-threshold-ml-dsa`).
//!
//! Replaces single-PoP witness trust and single-key governance with distinct member verification
//! requiring BOTH classical and post-quantum signatures from at least `threshold` members.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pipe_pq::mldsa::{sign_mldsa65_hex, verify_mldsa65_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const QUORUM_GOVERNANCE_DOMAIN: &[u8] = b"pipe-privacy-governance-quorum-v1\n";

#[derive(Debug, thiserror::Error)]
pub enum QuorumError {
    #[error("invalid quorum configuration")]
    InvalidConfig,
    #[error("duplicate signer in quorum attestation")]
    DuplicateSigner,
    #[error("unknown signer id: {0}")]
    UnknownSigner(String),
    #[error("invalid signature from signer {0}")]
    InvalidSignature(String),
    #[error("insufficient quorum signatures: got {got}, need {need}")]
    InsufficientQuorum { got: usize, need: usize },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessMember {
    pub id: String,
    pub ed25519_pk_hex: String,
    pub mldsa65_pk_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessQuorumConfig {
    pub threshold: usize,
    pub members: Vec<WitnessMember>,
}

impl WitnessQuorumConfig {
    pub fn validate(&self) -> Result<(), QuorumError> {
        if self.threshold == 0 || self.members.is_empty() || self.threshold > self.members.len() {
            return Err(QuorumError::InvalidConfig);
        }
        let mut seen = BTreeSet::new();
        let mut seen_ed_pks = BTreeSet::new();
        let mut seen_pq_pks = BTreeSet::new();
        for m in &self.members {
            if m.id.is_empty() || !seen.insert(m.id.as_str()) {
                return Err(QuorumError::InvalidConfig);
            }
            let ed_norm = m.ed25519_pk_hex.trim().to_ascii_lowercase();
            let pq_norm = m.mldsa65_pk_hex.trim().to_ascii_lowercase();
            if ed_norm.len() != 64
                || !ed_norm.bytes().all(|b| b.is_ascii_hexdigit())
                || !seen_ed_pks.insert(ed_norm)
            {
                return Err(QuorumError::InvalidConfig);
            }
            if pq_norm.len() != pipe_pq::mldsa::ML_DSA_65_PUBKEY_LEN * 2
                || !pq_norm.bytes().all(|b| b.is_ascii_hexdigit())
                || !seen_pq_pks.insert(pq_norm)
            {
                return Err(QuorumError::InvalidConfig);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumSignature {
    pub signer_id: String,
    pub ed25519_sig_hex: String,
    pub mldsa65_sig_hex: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumAttestation {
    pub signatures: Vec<QuorumSignature>,
}

fn framed_message(domain: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 8 + message.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(&(message.len() as u64).to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// Sign `message` under `domain` using a member's hybrid `Ed25519 + ML-DSA-65` keys.
pub fn sign_quorum_member(
    signer_id: &str,
    ed25519_sk: &SigningKey,
    mldsa_seed: &[u8; 32],
    domain: &[u8],
    message: &[u8],
) -> Result<QuorumSignature, QuorumError> {
    let msg = framed_message(domain, message);
    let ed_sig = ed25519_sk.sign(&msg).to_bytes();
    let (_pk, pq_sig_hex) = sign_mldsa65_hex(mldsa_seed, &msg)
        .map_err(|_| QuorumError::InvalidSignature(signer_id.to_string()))?;
    Ok(QuorumSignature {
        signer_id: signer_id.to_string(),
        ed25519_sig_hex: hex::encode(ed_sig),
        mldsa65_sig_hex: pq_sig_hex,
    })
}

/// Verify a `t`-of-`n` hybrid `Ed25519 + ML-DSA-65` quorum attestation.
/// Rejects duplicate signers, unknown signers, and any invalid classical or PQ signature.
pub fn verify_quorum_attestation(
    config: &WitnessQuorumConfig,
    domain: &[u8],
    message: &[u8],
    attestation: &QuorumAttestation,
) -> Result<usize, QuorumError> {
    config.validate()?;
    let msg = framed_message(domain, message);
    let mut seen = BTreeSet::new();
    let mut valid = 0usize;

    for sig in &attestation.signatures {
        if !seen.insert(sig.signer_id.as_str()) {
            return Err(QuorumError::DuplicateSigner);
        }
        let Some(member) = config.members.iter().find(|m| m.id == sig.signer_id) else {
            return Err(QuorumError::UnknownSigner(sig.signer_id.clone()));
        };
        let ed_pk_bytes: [u8; 32] = hex::decode(&member.ed25519_pk_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| QuorumError::InvalidSignature(sig.signer_id.clone()))?;
        let ed_sig_bytes: [u8; 64] = hex::decode(&sig.ed25519_sig_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| QuorumError::InvalidSignature(sig.signer_id.clone()))?;
        let vk = VerifyingKey::from_bytes(&ed_pk_bytes)
            .map_err(|_| QuorumError::InvalidSignature(sig.signer_id.clone()))?;
        vk.verify(&msg, &Signature::from_bytes(&ed_sig_bytes))
            .map_err(|_| QuorumError::InvalidSignature(sig.signer_id.clone()))?;
        verify_mldsa65_hex(&member.mldsa65_pk_hex, &sig.mldsa65_sig_hex, &msg)
            .map_err(|_| QuorumError::InvalidSignature(sig.signer_id.clone()))?;
        valid += 1;
    }

    if valid < config.threshold {
        return Err(QuorumError::InsufficientQuorum {
            got: valid,
            need: config.threshold,
        });
    }
    Ok(valid)
}

/// Build the canonical governance message binding `(proposal_tag, ring_program_id, payload)`.
pub fn governance_proposal_message(
    proposal_tag: u8,
    ring_program_id: &[u8; 32],
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + payload.len());
    out.push(proposal_tag);
    out.extend_from_slice(ring_program_id);
    out.extend_from_slice(payload);
    out
}

pub fn sign_governance_proposal(
    signer_id: &str,
    ed25519_sk: &SigningKey,
    mldsa_seed: &[u8; 32],
    proposal_tag: u8,
    ring_program_id: &[u8; 32],
    payload: &[u8],
) -> Result<QuorumSignature, QuorumError> {
    let body = governance_proposal_message(proposal_tag, ring_program_id, payload);
    sign_quorum_member(
        signer_id,
        ed25519_sk,
        mldsa_seed,
        QUORUM_GOVERNANCE_DOMAIN,
        &body,
    )
}

pub fn verify_governance_quorum(
    config: &WitnessQuorumConfig,
    proposal_tag: u8,
    ring_program_id: &[u8; 32],
    payload: &[u8],
    attestation: &QuorumAttestation,
) -> Result<usize, QuorumError> {
    let body = governance_proposal_message(proposal_tag, ring_program_id, payload);
    verify_quorum_attestation(config, QUORUM_GOVERNANCE_DOMAIN, &body, attestation)
}
