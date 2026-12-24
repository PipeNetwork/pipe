//! Quorum-signed mix directory routing (client-local `OsRng` selection) and
//! multi-party commit-reveal randomness beacon.
//!
//! Replaces the previous hashed-ML-DSA "PQ-VRF" (which lacked uniqueness because FIPS 204
//! ML-DSA signing is hedged/non-unique and allowed key holders to grind route scores):
//! 1. **Client mix-route selection:** verify a `t`-of-`n` hybrid `Ed25519 + ML-DSA-65`
//!    quorum-signed `SignedMixDirectory`, then sample `2..=3` diverse hops using client-local
//!    CSPRNG (`OsRng`) so no beacon or operator can funnel clients onto colluding hops.
//! 2. **Public epoch randomness beacon (committee selection):** `CommitRevealBeacon` combines
//!    entropy revealed by `>= threshold` distinct quorum members after binding their commits
//!    under hybrid `Ed25519 + ML-DSA-65`. (Documented trade-off in `SOUNDNESS.md`: standard
//!    commit-reveal carries 1-bit last-revealer abort bias vs threshold VRF / DKG randomness.)

use crate::onion::{
    validate_route_diversity, MixNodeDescriptor, OnionError, RouteDiversityPolicy, MAX_MIX_HOPS,
    MIN_MIX_HOPS,
};
use crate::pq_sponge::pq_sponge_hash;
use crate::quorum::{
    sign_quorum_member, verify_quorum_attestation, QuorumAttestation, QuorumSignature,
    WitnessQuorumConfig,
};
use ed25519_dalek::SigningKey;
use rand::{CryptoRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MIX_DIRECTORY_DOMAIN: &[u8] = b"pipe-privacy-mix-directory-v2\n";
pub const BEACON_COMMIT_SIGN_DOMAIN: &[u8] = b"pipe-privacy-beacon-commit-v2\n";
pub const PQ_DOMAIN_BEACON_COMMIT: u64 = 15;
pub const PQ_DOMAIN_BEACON_OUTPUT: u64 = 16;

/// Quorum-signed directory of Privacy Ring mix nodes for `epoch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMixDirectory {
    pub epoch: u64,
    pub expiry_unix: u64,
    pub nodes: Vec<MixNodeDescriptor>,
    pub attestation: QuorumAttestation,
}

fn directory_body_digest(epoch: u64, expiry_unix: u64, nodes: &[MixNodeDescriptor]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(MIX_DIRECTORY_DOMAIN);
    h.update(epoch.to_be_bytes());
    h.update(expiry_unix.to_be_bytes());
    h.update((nodes.len() as u64).to_be_bytes());
    for n in nodes {
        h.update(n.endpoint_url.as_bytes());
        h.update(b"|");
        h.update(n.x25519_pubkey_hex.as_bytes());
        h.update(b"|");
        h.update(n.mlkem768_pubkey_hex.as_bytes());
        h.update(b"|");
        h.update(n.mldsa65_pubkey_sha256.as_bytes());
        h.update(b"|");
        h.update(n.operator_id.as_bytes());
        h.update(b"|");
        h.update(n.vk_sha256.as_bytes());
        h.update(b"|");
        h.update(n.l1_relayer_pubkey_hex.as_bytes());
        h.update(b"\n");
    }
    h.finalize().into()
}

pub fn sign_mix_directory_member(
    signer_id: &str,
    ed25519_sk: &SigningKey,
    mldsa_seed: &[u8; 32],
    epoch: u64,
    expiry_unix: u64,
    nodes: &[MixNodeDescriptor],
) -> Result<QuorumSignature, OnionError> {
    let digest = directory_body_digest(epoch, expiry_unix, nodes);
    sign_quorum_member(
        signer_id,
        ed25519_sk,
        mldsa_seed,
        MIX_DIRECTORY_DOMAIN,
        &digest,
    )
    .map_err(|_| OnionError::SignatureFailed("mix directory quorum sign failed"))
}

pub fn verify_signed_mix_directory(
    dir: &SignedMixDirectory,
    quorum: &WitnessQuorumConfig,
    now_unix: u64,
) -> Result<usize, OnionError> {
    if now_unix > dir.expiry_unix {
        return Err(OnionError::InvalidPacket("signed mix directory expired"));
    }
    let digest = directory_body_digest(dir.epoch, dir.expiry_unix, &dir.nodes);
    verify_quorum_attestation(quorum, MIX_DIRECTORY_DOMAIN, &digest, &dir.attestation)
        .map_err(|_| OnionError::SignatureFailed("mix directory quorum verification failed"))
}

/// Verify a quorum-signed directory and sample `hop_count` (`2..=3`) diverse hops
/// using **operator-first unbiased client-local CSPRNG (`rng`)** so a Sybil operator
/// registering many PoPs cannot capture disproportionate entry-hop weight.
pub fn select_diverse_mix_route_from_directory<R: CryptoRng + RngCore>(
    rng: &mut R,
    dir: &SignedMixDirectory,
    quorum: &WitnessQuorumConfig,
    now_unix: u64,
    hop_count: usize,
    policy: RouteDiversityPolicy,
) -> Result<Vec<MixNodeDescriptor>, OnionError> {
    if !(MIN_MIX_HOPS..=MAX_MIX_HOPS).contains(&hop_count) {
        return Err(OnionError::InvalidHopCount(hop_count));
    }
    verify_signed_mix_directory(dir, quorum, now_unix)?;
    let mut by_operator: BTreeMap<&str, Vec<&MixNodeDescriptor>> = BTreeMap::new();
    for node in &dir.nodes {
        if !crate::onion::is_node_allowed_by_policy(node, policy) {
            continue;
        }
        let op = node.operator_id.trim();
        by_operator.entry(op).or_default().push(node);
    }
    if by_operator.len() < hop_count {
        return Err(OnionError::InsufficientRouteDiversity(
            "mix directory has fewer distinct operators than requested hop count",
        ));
    }
    let mut ops: Vec<Vec<&MixNodeDescriptor>> = by_operator.into_values().collect();
    for i in (1..ops.len()).rev() {
        let j = rng.gen_range(0..=i);
        ops.swap(i, j);
    }
    let mut chosen: Vec<MixNodeDescriptor> = Vec::with_capacity(hop_count);
    for op_nodes in ops {
        if chosen.len() == hop_count {
            break;
        }
        let pick = rng.gen_range(0..op_nodes.len());
        let cand = op_nodes[pick];
        let mut trial = chosen.clone();
        trial.push(cand.clone());
        if trial.len() == 1 || validate_route_diversity(&trial, policy).is_ok() {
            chosen.push(cand.clone());
        }
    }
    if chosen.len() != hop_count {
        return Err(OnionError::InsufficientRouteDiversity(
            "could not sample diverse route from directory",
        ));
    }
    validate_route_diversity(&chosen, policy)?;
    Ok(chosen)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconCommit {
    pub epoch: u64,
    pub signer_id: String,
    pub commit_digest_hex: String,
    pub ed25519_sig_hex: String,
    pub mldsa65_sig_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconReveal {
    pub epoch: u64,
    pub signer_id: String,
    pub entropy_hex: String,
}

fn epoch_word(epoch: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[0..8].copy_from_slice(&epoch.to_be_bytes());
    w
}

/// Canonical digest binding a committee's `threshold` and sorted members/pubkeys,
/// preventing cross-quorum replay of beacon commits at the same epoch.
pub fn quorum_config_digest(quorum: &WitnessQuorumConfig) -> [u8; 32] {
    let mut members: Vec<_> = quorum.members.iter().collect();
    members.sort_by(|a, b| a.id.cmp(&b.id));
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-quorum-digest-v1\n");
    h.update((quorum.threshold as u64).to_be_bytes());
    h.update((members.len() as u64).to_be_bytes());
    for m in members {
        h.update(m.id.as_bytes());
        h.update(b"|");
        h.update(m.ed25519_pk_hex.as_bytes());
        h.update(b"|");
        h.update(m.mldsa65_pk_hex.as_bytes());
        h.update(b"\n");
    }
    h.finalize().into()
}

fn commit_digest(q_digest: &[u8; 32], epoch: u64, signer_id: &str, entropy: &[u8; 32]) -> [u8; 32] {
    let member_hash: [u8; 32] = Sha256::digest(signer_id.as_bytes()).into();
    pq_sponge_hash(
        PQ_DOMAIN_BEACON_COMMIT,
        &[*q_digest, epoch_word(epoch), member_hash, *entropy],
    )
}

fn commit_sign_body(q_digest: &[u8; 32], epoch: u64, digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 8 + 32);
    out.extend_from_slice(q_digest);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(digest);
    out
}

/// Produce a hybrid-signed commit bound to `quorum` over a member's fresh epoch entropy.
pub fn create_beacon_commit(
    quorum: &WitnessQuorumConfig,
    epoch: u64,
    signer_id: &str,
    ed25519_sk: &SigningKey,
    mldsa_seed: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<(BeaconCommit, BeaconReveal), OnionError> {
    quorum
        .validate()
        .map_err(|_| OnionError::InvalidPacket("invalid beacon quorum config"))?;
    let q_digest = quorum_config_digest(quorum);
    let digest = commit_digest(&q_digest, epoch, signer_id, entropy);
    let body = commit_sign_body(&q_digest, epoch, &digest);
    let qsig = sign_quorum_member(
        signer_id,
        ed25519_sk,
        mldsa_seed,
        BEACON_COMMIT_SIGN_DOMAIN,
        &body,
    )
    .map_err(|_| OnionError::SignatureFailed("beacon commit sign failed"))?;
    Ok((
        BeaconCommit {
            epoch,
            signer_id: signer_id.to_string(),
            commit_digest_hex: hex::encode(digest),
            ed25519_sig_hex: qsig.ed25519_sig_hex,
            mldsa65_sig_hex: qsig.mldsa65_sig_hex,
        },
        BeaconReveal {
            epoch,
            signer_id: signer_id.to_string(),
            entropy_hex: hex::encode(entropy),
        },
    ))
}

/// Finalize a multi-party commit-reveal beacon for `epoch` across `>= threshold` distinct members.
pub fn finalize_commit_reveal_beacon(
    quorum: &WitnessQuorumConfig,
    epoch: u64,
    commits: &[BeaconCommit],
    reveals: &[BeaconReveal],
) -> Result<[u8; 32], OnionError> {
    quorum
        .validate()
        .map_err(|_| OnionError::InvalidPacket("invalid beacon quorum config"))?;
    let q_digest = quorum_config_digest(quorum);
    let mut verified_commits: BTreeMap<&str, [u8; 32]> = BTreeMap::new();
    for c in commits {
        if c.epoch != epoch {
            return Err(OnionError::InvalidPacket("beacon commit epoch mismatch"));
        }
        if verified_commits.contains_key(c.signer_id.as_str()) {
            return Err(OnionError::InvalidPacket("duplicate beacon commit signer"));
        }
        let digest: [u8; 32] = hex::decode(&c.commit_digest_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(OnionError::InvalidPacket("malformed beacon commit digest"))?;
        let single_cfg = WitnessQuorumConfig {
            threshold: 1,
            members: quorum
                .members
                .iter()
                .filter(|m| m.id == c.signer_id)
                .cloned()
                .collect(),
        };
        let att = QuorumAttestation {
            signatures: vec![QuorumSignature {
                signer_id: c.signer_id.clone(),
                ed25519_sig_hex: c.ed25519_sig_hex.clone(),
                mldsa65_sig_hex: c.mldsa65_sig_hex.clone(),
            }],
        };
        verify_quorum_attestation(
            &single_cfg,
            BEACON_COMMIT_SIGN_DOMAIN,
            &commit_sign_body(&q_digest, epoch, &digest),
            &att,
        )
        .map_err(|_| OnionError::SignatureFailed("beacon commit signature invalid"))?;
        verified_commits.insert(c.signer_id.as_str(), digest);
    }

    let mut seen_reveals = BTreeSet::new();
    let mut accepted_reveals: Vec<(&str, [u8; 32])> = Vec::new();
    for r in reveals {
        if r.epoch != epoch {
            return Err(OnionError::InvalidPacket("beacon reveal epoch mismatch"));
        }
        if !seen_reveals.insert(r.signer_id.as_str()) {
            return Err(OnionError::InvalidPacket("duplicate beacon reveal signer"));
        }
        let Some(expected_digest) = verified_commits.get(r.signer_id.as_str()) else {
            return Err(OnionError::SignatureFailed(
                "beacon reveal has no matching signed commit",
            ));
        };
        let entropy: [u8; 32] = hex::decode(&r.entropy_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(OnionError::InvalidPacket("malformed beacon reveal entropy"))?;
        if commit_digest(&q_digest, epoch, &r.signer_id, &entropy) != *expected_digest {
            return Err(OnionError::SignatureFailed(
                "beacon reveal does not match committed digest",
            ));
        }
        accepted_reveals.push((r.signer_id.as_str(), entropy));
    }

    if accepted_reveals.len() < quorum.threshold {
        return Err(OnionError::SignatureFailed(
            "insufficient beacon reveals for quorum threshold",
        ));
    }
    accepted_reveals.sort_by_key(|(id, _)| *id);
    let mut inputs = Vec::with_capacity(2 + accepted_reveals.len());
    inputs.push(q_digest);
    inputs.push(epoch_word(epoch));
    for (_, ent) in accepted_reveals {
        inputs.push(ent);
    }
    Ok(pq_sponge_hash(PQ_DOMAIN_BEACON_OUTPUT, &inputs))
}
