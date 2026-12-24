//! In-circuit committed ECDHE (X25519) + ChaCha20-Poly1305 encrypted note payloads.
//!
//! Each output UTXO commits to `(epk_x, epk_y, ciphertext_hash)` where:
//! - `epk` is a 32-byte ephemeral X25519 public key.
//! - `ciphertext` is a fixed-size 192-byte authenticated ChaCha20-Poly1305 payload
//!   (`176` bytes plaintext + `16` bytes Poly1305 tag).
//! - KDF: `SHA-256("pipe-privacy-note-kdf-v1\n" || x25519_shared_secret || epk || ring_program_id)`.
//! - AAD: `"pipe-privacy-note-aad-v1\n" || ring_program_id || epk`.
//!
//! Recipients perform 100% local trial decryption and verify
//! `utxo_hash(decrypted_utxo) == onchain_commitment`.

use crate::field::Fr;
use crate::utxo::{utxo_hash, Utxo};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::Zeroize;

pub const NOTE_PLAINTEXT_LEN: usize = 176; // 5 * 32 (asset, amount, blinding, owner_pk_hash, memo16) -> 160 + 16 memo
pub const NOTE_TAG_LEN: usize = 16;
pub const NOTE_CIPHERTEXT_LEN: usize = NOTE_PLAINTEXT_LEN + NOTE_TAG_LEN; // 192 bytes
pub const NOTE_NONCE_LEN: usize = 12;
pub const NOTE_EPK_LEN: usize = 32;
pub const NOTE_MEMO_LEN: usize = 16;
/// Fixed wire size: `epk(32) + nonce(12) + ciphertext(192) = 236` bytes.
pub const ENCRYPTED_NOTE_WIRE_LEN: usize = NOTE_EPK_LEN + NOTE_NONCE_LEN + NOTE_CIPHERTEXT_LEN;

const NOTE_KDF_DOMAIN: &[u8] = b"pipe-privacy-note-kdf-v1\n";
const NOTE_AAD_DOMAIN: &[u8] = b"pipe-privacy-note-aad-v1\n";

/// Fixed-size encrypted output note payload stored on-chain / synced over Edge CDN buckets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedNotePayload {
    pub epk: [u8; NOTE_EPK_LEN],
    pub nonce: [u8; NOTE_NONCE_LEN],
    pub ciphertext: [u8; NOTE_CIPHERTEXT_LEN],
}

impl EncryptedNotePayload {
    pub fn to_bytes(&self) -> [u8; ENCRYPTED_NOTE_WIRE_LEN] {
        let mut out = [0u8; ENCRYPTED_NOTE_WIRE_LEN];
        out[0..32].copy_from_slice(&self.epk);
        out[32..44].copy_from_slice(&self.nonce);
        out[44..ENCRYPTED_NOTE_WIRE_LEN].copy_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ENCRYPTED_NOTE_WIRE_LEN {
            return None;
        }
        let mut epk = [0u8; 32];
        let mut nonce = [0u8; 12];
        let mut ciphertext = [0u8; NOTE_CIPHERTEXT_LEN];
        epk.copy_from_slice(&bytes[0..32]);
        nonce.copy_from_slice(&bytes[32..44]);
        ciphertext.copy_from_slice(&bytes[44..ENCRYPTED_NOTE_WIRE_LEN]);
        Some(Self {
            epk,
            nonce,
            ciphertext,
        })
    }

    /// Canonical `Fr` commitments `(epk_x, epk_y, ciphertext_hash)` committed inside `Utxo`.
    /// Uses 248-bit truncation (`bytes[0] = 0`) so values are strictly `< p` without wrap.
    pub fn commit_to_fr(&self) -> (Fr, Fr, Fr) {
        let mut epk_x = [0u8; 32];
        epk_x[1..17].copy_from_slice(&self.epk[0..16]);
        let mut epk_y = [0u8; 32];
        epk_y[1..17].copy_from_slice(&self.epk[16..32]);
        let digest = Sha256::digest(self.ciphertext);
        let mut ct_hash = [0u8; 32];
        ct_hash[1..32].copy_from_slice(&digest[0..31]);
        (
            Fr::from_be_bytes_canonical(&epk_x).unwrap_or(Fr::ZERO),
            Fr::from_be_bytes_canonical(&epk_y).unwrap_or(Fr::ZERO),
            Fr::from_be_bytes_canonical(&ct_hash).unwrap_or(Fr::ZERO),
        )
    }
}

/// Decrypted plaintext fields carried inside a note payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecryptedNote {
    pub owner_pk_hash: Fr,
    pub asset: Fr,
    pub amount: Fr,
    pub blinding: Fr,
    pub ring_program_id: Fr,
    pub memo: [u8; NOTE_MEMO_LEN],
}

fn derive_note_key(shared: &[u8; 32], epk: &[u8; 32], ring_program_id: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NOTE_KDF_DOMAIN);
    h.update(shared);
    h.update(epk);
    h.update(ring_program_id);
    h.finalize().into()
}

fn build_note_aad(ring_program_id: &[u8; 32], epk: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(NOTE_AAD_DOMAIN.len() + 64);
    aad.extend_from_slice(NOTE_AAD_DOMAIN);
    aad.extend_from_slice(ring_program_id);
    aad.extend_from_slice(epk);
    aad
}

/// Checked variant of `encrypt_note` that rejects low-order X25519 recipient public keys
/// producing an all-zero shared secret (`shared_bytes == [0u8; 32]`).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_note_checked<R: CryptoRng + RngCore>(
    rng: &mut R,
    recipient_viewing_pk: &[u8; 32],
    owner_pk_hash: Fr,
    asset: Fr,
    amount: Fr,
    blinding: Fr,
    ring_program_id_bytes: &[u8; 32],
    ring_program_id_fr: Fr,
    memo: [u8; NOTE_MEMO_LEN],
) -> Result<(Utxo, EncryptedNotePayload), crate::error::RingError> {
    let mut eph_sk = [0u8; 32];
    rng.fill_bytes(&mut eph_sk);
    let epk_bytes = x25519(eph_sk, X25519_BASEPOINT_BYTES);
    let mut shared_bytes = x25519(eph_sk, *recipient_viewing_pk);
    eph_sk.zeroize();
    if bool::from(shared_bytes.ct_eq(&[0u8; 32])) {
        shared_bytes.zeroize();
        return Err(crate::error::RingError::InvalidInstructionData);
    }
    let mut key_bytes = derive_note_key(&shared_bytes, &epk_bytes, ring_program_id_bytes);
    shared_bytes.zeroize();

    let mut nonce_bytes = [0u8; NOTE_NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);

    // Encode plaintext: 5 * 32B canonical Fr + 16B memo = 176 bytes.
    let mut pt = [0u8; NOTE_PLAINTEXT_LEN];
    pt[0..32].copy_from_slice(&owner_pk_hash.to_be_bytes());
    pt[32..64].copy_from_slice(&asset.to_be_bytes());
    pt[64..96].copy_from_slice(&amount.to_be_bytes());
    pt[96..128].copy_from_slice(&blinding.to_be_bytes());
    pt[128..160].copy_from_slice(&ring_program_id_fr.to_be_bytes());
    pt[160..176].copy_from_slice(&memo);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).expect("valid ChaCha20 key");
    key_bytes.zeroize();
    let key = LessSafeKey::new(unbound);
    let aad = build_note_aad(ring_program_id_bytes, &epk_bytes);

    let mut in_out = pt.to_vec();
    pt.zeroize();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(&aad),
        &mut in_out,
    )
    .expect("ChaCha20-Poly1305 seal succeeds");

    let mut ciphertext = [0u8; NOTE_CIPHERTEXT_LEN];
    ciphertext.copy_from_slice(&in_out);
    let payload = EncryptedNotePayload {
        epk: epk_bytes,
        nonce: nonce_bytes,
        ciphertext,
    };
    let (epk_x, epk_y, ciphertext_hash) = payload.commit_to_fr();
    let utxo = Utxo {
        owner_pk_hash,
        asset,
        amount,
        blinding,
        ring_program_id: ring_program_id_fr,
        epk_x,
        epk_y,
        ciphertext_hash,
    };
    Ok((utxo, payload))
}

/// Encrypt a shielded output note for `recipient_viewing_pk` using ephemeral X25519 + ChaCha20-Poly1305.
/// Returns both the fixed-size encrypted payload AND the committed `Utxo` matching `epk`/`ciphertext_hash`.
/// Panics if `recipient_viewing_pk` is a low-order X25519 point; prefer `encrypt_note_checked`.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_note<R: CryptoRng + RngCore>(
    rng: &mut R,
    recipient_viewing_pk: &[u8; 32],
    owner_pk_hash: Fr,
    asset: Fr,
    amount: Fr,
    blinding: Fr,
    ring_program_id_bytes: &[u8; 32],
    ring_program_id_fr: Fr,
    memo: [u8; NOTE_MEMO_LEN],
) -> (Utxo, EncryptedNotePayload) {
    encrypt_note_checked(
        rng,
        recipient_viewing_pk,
        owner_pk_hash,
        asset,
        amount,
        blinding,
        ring_program_id_bytes,
        ring_program_id_fr,
        memo,
    )
    .expect("valid non-low-order X25519 recipient viewing key")
}

/// Locally trial-decrypt a candidate encrypted note using `viewing_sk`, verifying BOTH
/// the ChaCha20-Poly1305 authentication tag AND exact Poseidon UTXO commitment equality.
pub fn trial_decrypt_note(
    viewing_sk: &[u8; 32],
    ring_program_id_bytes: &[u8; 32],
    payload: &EncryptedNotePayload,
    onchain_commitment: Fr,
) -> Option<(Utxo, DecryptedNote)> {
    let mut shared_bytes = x25519(*viewing_sk, payload.epk);
    if bool::from(shared_bytes.ct_eq(&[0u8; 32])) {
        return None;
    }
    let mut key_bytes = derive_note_key(&shared_bytes, &payload.epk, ring_program_id_bytes);
    shared_bytes.zeroize();

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).ok()?;
    key_bytes.zeroize();
    let key = LessSafeKey::new(unbound);
    let aad = build_note_aad(ring_program_id_bytes, &payload.epk);

    let mut buf = payload.ciphertext.to_vec();
    let pt = key
        .open_in_place(
            Nonce::assume_unique_for_key(payload.nonce),
            Aad::from(&aad),
            &mut buf,
        )
        .ok()?;
    if pt.len() != NOTE_PLAINTEXT_LEN {
        return None;
    }

    let read_fr = |off: usize| -> Option<Fr> {
        let mut b = [0u8; 32];
        b.copy_from_slice(&pt[off..off + 32]);
        Fr::from_be_bytes_canonical(&b)
    };
    let owner_pk_hash = read_fr(0)?;
    let asset = read_fr(32)?;
    let amount = read_fr(64)?;
    let blinding = read_fr(96)?;
    let ring_program_id = read_fr(128)?;
    let mut memo = [0u8; NOTE_MEMO_LEN];
    memo.copy_from_slice(&pt[160..176]);
    pt.zeroize();

    let (epk_x, epk_y, ciphertext_hash) = payload.commit_to_fr();
    let utxo = Utxo {
        owner_pk_hash,
        asset,
        amount,
        blinding,
        ring_program_id,
        epk_x,
        epk_y,
        ciphertext_hash,
    };
    if utxo_hash(&utxo) != onchain_commitment {
        return None;
    }
    Some((
        utxo,
        DecryptedNote {
            owner_pk_hash,
            asset,
            amount,
            blinding,
            ring_program_id,
            memo,
        },
    ))
}

/// Uniformly scan every slot in a fixed-size note bucket without early-returning on match
/// or malformed entries (reduces single-match timing/abort side channels).
pub fn trial_decrypt_bucket_uniform(
    viewing_sk: &[u8; 32],
    ring_program_id_bytes: &[u8; 32],
    candidates: &[(u64, EncryptedNotePayload, Fr)],
) -> Vec<(u64, Utxo, DecryptedNote)> {
    let mut found = Vec::new();
    for &(leaf_index, ref payload, commitment) in candidates {
        let attempt = trial_decrypt_note(viewing_sk, ring_program_id_bytes, payload, commitment);
        if let Some((utxo, dec)) = attempt {
            found.push((leaf_index, utxo, dec));
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Hybrid Post-Quantum v2 Note Encryption (ML-KEM-768 + X25519 + ChaCha20-Poly1305)
// Closes the Harvest-Now-Decrypt-Later (HNDL) gap identified in
// `anthropics/crypto-notes` (`000012-pq-zcash` Ch. 9).
// ---------------------------------------------------------------------------

pub const NOTE_MLKEM768_PK_LEN: usize = 1_184;
pub const NOTE_MLKEM768_CT_LEN: usize = 1_088;
pub const HYBRID_NOTE_WIRE_LEN: usize =
    NOTE_EPK_LEN + NOTE_MLKEM768_CT_LEN + NOTE_NONCE_LEN + NOTE_CIPHERTEXT_LEN; // 1324 bytes

const NOTE_V2_HASH_DOMAIN: &[u8] = b"pipe-privacy-note-v2-hash\n";
const NOTE_HYBRID_KDF_DOMAIN: &[u8] = b"pipe-privacy-note-hybrid-kdf-v2\n";
const NOTE_HYBRID_AAD_DOMAIN: &[u8] = b"pipe-privacy-note-hybrid-aad-v2\n";
const NOTE_MLKEM_SEED_DOMAIN: &[u8] = b"pipe-privacy-note-mlkem768-seed-v2\n";
const NOTE_DIVERSIFIER_DOMAIN: &[u8] = b"pipe-privacy-diversified-viewing-v2\n";
pub const DIVERSIFIER_POOL_SIZE: usize = 8;
pub const PRIVACY_BUCKET_DOMAIN: &[u8] = b"pipe-privacy-bucket-v1\n";
pub const PRIVACY_NULLIFIER_BUCKET_DOMAIN: &[u8] = b"pipe-privacy-nullifiers-v1\n";

/// Fixed-size v2 hybrid post-quantum encrypted note payload (`1324` bytes).
/// Committed into the existing `Utxo` Poseidon hash via `ciphertext_hash` = trunc248(`digest()`),
/// requiring ZERO changes to the BN254 Groth16 circuit or verifying key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridEncryptedNotePayload {
    pub epk: [u8; NOTE_EPK_LEN],
    pub mlkem_ct: [u8; NOTE_MLKEM768_CT_LEN],
    pub nonce: [u8; NOTE_NONCE_LEN],
    pub ciphertext: [u8; NOTE_CIPHERTEXT_LEN],
}

impl HybridEncryptedNotePayload {
    pub fn to_bytes(&self) -> [u8; HYBRID_NOTE_WIRE_LEN] {
        let mut out = [0u8; HYBRID_NOTE_WIRE_LEN];
        let mut off = 0;
        out[off..off + NOTE_EPK_LEN].copy_from_slice(&self.epk);
        off += NOTE_EPK_LEN;
        out[off..off + NOTE_MLKEM768_CT_LEN].copy_from_slice(&self.mlkem_ct);
        off += NOTE_MLKEM768_CT_LEN;
        out[off..off + NOTE_NONCE_LEN].copy_from_slice(&self.nonce);
        off += NOTE_NONCE_LEN;
        out[off..off + NOTE_CIPHERTEXT_LEN].copy_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != HYBRID_NOTE_WIRE_LEN {
            return None;
        }
        let mut off = 0;
        let mut epk = [0u8; NOTE_EPK_LEN];
        epk.copy_from_slice(&bytes[off..off + NOTE_EPK_LEN]);
        off += NOTE_EPK_LEN;
        let mut mlkem_ct = [0u8; NOTE_MLKEM768_CT_LEN];
        mlkem_ct.copy_from_slice(&bytes[off..off + NOTE_MLKEM768_CT_LEN]);
        off += NOTE_MLKEM768_CT_LEN;
        let mut nonce = [0u8; NOTE_NONCE_LEN];
        nonce.copy_from_slice(&bytes[off..off + NOTE_NONCE_LEN]);
        off += NOTE_NONCE_LEN;
        let mut ciphertext = [0u8; NOTE_CIPHERTEXT_LEN];
        ciphertext.copy_from_slice(&bytes[off..off + NOTE_CIPHERTEXT_LEN]);
        Some(Self {
            epk,
            mlkem_ct,
            nonce,
            ciphertext,
        })
    }

    /// Full SHA-256 digest committing `(epk, mlkem_ct, nonce, ciphertext)` for L1 anchoring.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(NOTE_V2_HASH_DOMAIN);
        h.update(self.epk);
        h.update(self.mlkem_ct);
        h.update(self.nonce);
        h.update(self.ciphertext);
        h.finalize().into()
    }

    /// Canonical `Fr` commitments `(epk_x, epk_y, ciphertext_hash)` committed inside `Utxo`.
    /// Binds the full `1088`-byte ML-KEM-768 ciphertext via 248-bit truncated SHA-256.
    pub fn commit_to_fr(&self) -> (Fr, Fr, Fr) {
        let mut epk_x = [0u8; 32];
        epk_x[1..17].copy_from_slice(&self.epk[0..16]);
        let mut epk_y = [0u8; 32];
        epk_y[1..17].copy_from_slice(&self.epk[16..32]);
        let digest = self.digest();
        let mut ct_hash = [0u8; 32];
        ct_hash[1..32].copy_from_slice(&digest[0..31]);
        (
            Fr::from_be_bytes_canonical(&epk_x).unwrap_or(Fr::ZERO),
            Fr::from_be_bytes_canonical(&epk_y).unwrap_or(Fr::ZERO),
            Fr::from_be_bytes_canonical(&ct_hash).unwrap_or(Fr::ZERO),
        )
    }
}

/// Deterministically derive the 64-byte FIPS 203 ML-KEM-768 viewing seed `(d || z)` from `master_seed`.
pub fn derive_mlkem768_viewing_seed(master_seed: &[u8; 32]) -> [u8; 64] {
    let mut seed = [0u8; 64];
    let mut hd = Sha256::new();
    hd.update(NOTE_MLKEM_SEED_DOMAIN);
    hd.update(b"d");
    hd.update(master_seed);
    seed[0..32].copy_from_slice(&hd.finalize());
    let mut hz = Sha256::new();
    hz.update(NOTE_MLKEM_SEED_DOMAIN);
    hz.update(b"z");
    hz.update(master_seed);
    seed[32..64].copy_from_slice(&hz.finalize());
    seed
}

/// Deterministically derive the stateless seed-recoverable ML-KEM-768 viewing keypair.
pub fn derive_mlkem768_viewing_key(
    master_seed: &[u8; 32],
) -> (ml_kem::DecapsulationKey768, [u8; NOTE_MLKEM768_PK_LEN]) {
    use ml_kem::kem::KeyExport;
    let mut seed = derive_mlkem768_viewing_seed(master_seed);
    let dk = ml_kem::DecapsulationKey768::from_seed(seed.into());
    seed.zeroize();
    let ek_bytes = dk.encapsulation_key().to_bytes();
    let mut pk = [0u8; NOTE_MLKEM768_PK_LEN];
    pk.copy_from_slice(ek_bytes.as_slice());
    (dk, pk)
}

fn mlkem_pk_hash(pk: &[u8]) -> [u8; 32] {
    Sha256::digest(pk).into()
}

fn derive_hybrid_note_key(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8],
    epk: &[u8; NOTE_EPK_LEN],
    mlkem_ct: &[u8; NOTE_MLKEM768_CT_LEN],
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem768_pk_hash: &[u8; 32],
    ring_program_id: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NOTE_HYBRID_KDF_DOMAIN);
    h.update(x25519_ss);
    h.update(mlkem_ss);
    h.update(epk);
    h.update(mlkem_ct);
    h.update(recipient_x25519_pk);
    h.update(recipient_mlkem768_pk_hash);
    h.update(ring_program_id);
    h.finalize().into()
}

fn build_hybrid_note_aad(
    ring_program_id: &[u8; 32],
    epk: &[u8; NOTE_EPK_LEN],
    mlkem_ct: &[u8; NOTE_MLKEM768_CT_LEN],
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem768_pk_hash: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        NOTE_HYBRID_AAD_DOMAIN.len() + 32 + NOTE_EPK_LEN + NOTE_MLKEM768_CT_LEN + 64,
    );
    aad.extend_from_slice(NOTE_HYBRID_AAD_DOMAIN);
    aad.extend_from_slice(ring_program_id);
    aad.extend_from_slice(epk);
    aad.extend_from_slice(mlkem_ct);
    aad.extend_from_slice(recipient_x25519_pk);
    aad.extend_from_slice(recipient_mlkem768_pk_hash);
    aad
}

/// Encrypt a shielded output note with hybrid `ML-KEM-768` (`aws-lc-rs` FIPS 203) +
/// ephemeral `X25519` ECDHE + `ChaCha20-Poly1305`.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_note_hybrid<R: CryptoRng + RngCore>(
    rng: &mut R,
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem768_pk: &[u8; NOTE_MLKEM768_PK_LEN],
    owner_pk_hash: Fr,
    asset: Fr,
    amount: Fr,
    blinding: Fr,
    ring_program_id_bytes: &[u8; 32],
    ring_program_id_fr: Fr,
    memo: [u8; NOTE_MEMO_LEN],
) -> Result<(Utxo, HybridEncryptedNotePayload), crate::error::RingError> {
    use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};

    let mut eph_sk = [0u8; 32];
    rng.fill_bytes(&mut eph_sk);
    let epk_bytes = x25519(eph_sk, X25519_BASEPOINT_BYTES);
    let mut x25519_ss = x25519(eph_sk, *recipient_x25519_pk);
    eph_sk.zeroize();
    if bool::from(x25519_ss.ct_eq(&[0u8; 32])) {
        x25519_ss.zeroize();
        return Err(crate::error::RingError::InvalidInstructionData);
    }

    let ek = EncapsulationKey::new(&ML_KEM_768, recipient_mlkem768_pk)
        .map_err(|_| crate::error::RingError::InvalidInstructionData)?;
    let (ct_obj, ss_obj) = ek
        .encapsulate()
        .map_err(|_| crate::error::RingError::InvalidInstructionData)?;
    let mut mlkem_ct = [0u8; NOTE_MLKEM768_CT_LEN];
    mlkem_ct.copy_from_slice(ct_obj.as_ref());
    let mut mlkem_ss = ss_obj.as_ref().to_vec();
    let rec_mlkem_hash = mlkem_pk_hash(recipient_mlkem768_pk);

    let mut key_bytes = derive_hybrid_note_key(
        &x25519_ss,
        &mlkem_ss,
        &epk_bytes,
        &mlkem_ct,
        recipient_x25519_pk,
        &rec_mlkem_hash,
        ring_program_id_bytes,
    );
    x25519_ss.zeroize();
    mlkem_ss.zeroize();

    let mut nonce_bytes = [0u8; NOTE_NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);

    let mut pt = [0u8; NOTE_PLAINTEXT_LEN];
    pt[0..32].copy_from_slice(&owner_pk_hash.to_be_bytes());
    pt[32..64].copy_from_slice(&asset.to_be_bytes());
    pt[64..96].copy_from_slice(&amount.to_be_bytes());
    pt[96..128].copy_from_slice(&blinding.to_be_bytes());
    pt[128..160].copy_from_slice(&ring_program_id_fr.to_be_bytes());
    pt[160..176].copy_from_slice(&memo);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).expect("valid ChaCha20 key");
    key_bytes.zeroize();
    let key = LessSafeKey::new(unbound);
    let aad = build_hybrid_note_aad(
        ring_program_id_bytes,
        &epk_bytes,
        &mlkem_ct,
        recipient_x25519_pk,
        &rec_mlkem_hash,
    );

    let mut in_out = pt.to_vec();
    pt.zeroize();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(&aad),
        &mut in_out,
    )
    .expect("ChaCha20-Poly1305 seal succeeds");

    let mut ciphertext = [0u8; NOTE_CIPHERTEXT_LEN];
    ciphertext.copy_from_slice(&in_out);
    let payload = HybridEncryptedNotePayload {
        epk: epk_bytes,
        mlkem_ct,
        nonce: nonce_bytes,
        ciphertext,
    };
    let (epk_x, epk_y, ciphertext_hash) = payload.commit_to_fr();
    let utxo = Utxo {
        owner_pk_hash,
        asset,
        amount,
        blinding,
        ring_program_id: ring_program_id_fr,
        epk_x,
        epk_y,
        ciphertext_hash,
    };
    Ok((utxo, payload))
}

/// Locally trial-decrypt a v2 hybrid PQ note using pre-expanded `DecapsulationKey768` +
/// `X25519`, verifying BOTH the AEAD tag AND exact Poseidon UTXO commitment equality.
pub fn trial_decrypt_note_hybrid(
    viewing_x25519_sk: &[u8; 32],
    viewing_mlkem_dk: &ml_kem::DecapsulationKey768,
    ring_program_id_bytes: &[u8; 32],
    payload: &HybridEncryptedNotePayload,
    onchain_commitment: Fr,
) -> Option<(Utxo, DecryptedNote)> {
    use ml_kem::kem::{Decapsulate, KeyExport};

    let mut x25519_ss = x25519(*viewing_x25519_sk, payload.epk);
    if bool::from(x25519_ss.ct_eq(&[0u8; 32])) {
        return None;
    }
    let recipient_x25519_pk = x25519(*viewing_x25519_sk, X25519_BASEPOINT_BYTES);
    let rec_mlkem_hash = mlkem_pk_hash(viewing_mlkem_dk.encapsulation_key().to_bytes().as_slice());
    let ct: ml_kem::ml_kem_768::Ciphertext = payload.mlkem_ct.into();
    let mut mlkem_ss = viewing_mlkem_dk.decapsulate(&ct);
    let mut key_bytes = derive_hybrid_note_key(
        &x25519_ss,
        mlkem_ss.as_slice(),
        &payload.epk,
        &payload.mlkem_ct,
        &recipient_x25519_pk,
        &rec_mlkem_hash,
        ring_program_id_bytes,
    );
    x25519_ss.zeroize();
    mlkem_ss.zeroize();

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).ok()?;
    key_bytes.zeroize();
    let key = LessSafeKey::new(unbound);
    let aad = build_hybrid_note_aad(
        ring_program_id_bytes,
        &payload.epk,
        &payload.mlkem_ct,
        &recipient_x25519_pk,
        &rec_mlkem_hash,
    );

    let mut buf = payload.ciphertext.to_vec();
    let pt = key
        .open_in_place(
            Nonce::assume_unique_for_key(payload.nonce),
            Aad::from(&aad),
            &mut buf,
        )
        .ok()?;
    if pt.len() != NOTE_PLAINTEXT_LEN {
        return None;
    }

    let read_fr = |off: usize| -> Option<Fr> {
        let mut b = [0u8; 32];
        b.copy_from_slice(&pt[off..off + 32]);
        Fr::from_be_bytes_canonical(&b)
    };
    let owner_pk_hash = read_fr(0)?;
    let asset = read_fr(32)?;
    let amount = read_fr(64)?;
    let blinding = read_fr(96)?;
    let ring_program_id = read_fr(128)?;
    let mut memo = [0u8; NOTE_MEMO_LEN];
    memo.copy_from_slice(&pt[160..176]);
    pt.zeroize();

    let (epk_x, epk_y, ciphertext_hash) = payload.commit_to_fr();
    let utxo = Utxo {
        owner_pk_hash,
        asset,
        amount,
        blinding,
        ring_program_id,
        epk_x,
        epk_y,
        ciphertext_hash,
    };
    if utxo_hash(&utxo) != onchain_commitment {
        return None;
    }
    Some((
        utxo,
        DecryptedNote {
            owner_pk_hash,
            asset,
            amount,
            blinding,
            ring_program_id,
            memo,
        },
    ))
}

/// Uniformly scan every v2 hybrid PQ note slot in a bucket using one pre-expanded
/// `DecapsulationKey768` (no early exit on match).
pub fn trial_decrypt_hybrid_bucket_uniform(
    viewing_x25519_sk: &[u8; 32],
    viewing_mlkem_dk: &ml_kem::DecapsulationKey768,
    ring_program_id_bytes: &[u8; 32],
    candidates: &[(u64, HybridEncryptedNotePayload, Fr)],
) -> Vec<(u64, Utxo, DecryptedNote)> {
    let mut found = Vec::new();
    for &(leaf_index, ref payload, commitment) in candidates {
        if let Some((utxo, dec)) = trial_decrypt_note_hybrid(
            viewing_x25519_sk,
            viewing_mlkem_dk,
            ring_program_id_bytes,
            payload,
            commitment,
        ) {
            found.push((leaf_index, utxo, dec));
        }
    }
    found
}

/// Serializable slot record hashed into a witness-signed 64-note bucket digest.
pub struct NoteBucketDigestEntry<'a> {
    pub leaf_index: u64,
    pub note_version: u8,
    pub commitment_hex: &'a str,
    pub epk_hex: &'a str,
    pub mlkem_ct_hex: &'a str,
    pub nonce_hex: &'a str,
    pub ciphertext_hex: &'a str,
}

/// Compute a deterministic SHA-256 digest binding ALL 64 slots of an encrypted note bucket
/// so wallets verify bucket integrity uniformly before trial-decrypting (`000012` Ch. 9).
pub fn compute_note_bucket_digest(
    ring_program_id: &[u8; 32],
    bucket_index: u64,
    total_leaves: u64,
    head_root: &[u8; 32],
    entries: &[NoteBucketDigestEntry<'_>],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PRIVACY_BUCKET_DOMAIN);
    h.update(ring_program_id);
    h.update(bucket_index.to_be_bytes());
    h.update(total_leaves.to_be_bytes());
    h.update(head_root);
    h.update((entries.len() as u64).to_be_bytes());
    for e in entries {
        h.update(e.leaf_index.to_be_bytes());
        h.update([e.note_version]);
        h.update(e.commitment_hex.as_bytes());
        h.update(b"|");
        h.update(e.epk_hex.as_bytes());
        h.update(b"|");
        h.update(e.mlkem_ct_hex.as_bytes());
        h.update(b"|");
        h.update(e.nonce_hex.as_bytes());
        h.update(b"|");
        h.update(e.ciphertext_hex.as_bytes());
        h.update(b"\n");
    }
    h.finalize().into()
}

/// Derive the `index`-th stateless diversified viewing keypair (`index in 0..DIVERSIFIER_POOL_SIZE`)
/// per `anthropics/crypto-notes` (`000012-pq-zcash` Ch. 9).
pub fn derive_diversified_viewing_keys(
    diversifier_seed: &[u8; 32],
    index: u8,
) -> (
    [u8; 32],
    [u8; 32],
    ml_kem::DecapsulationKey768,
    [u8; NOTE_MLKEM768_PK_LEN],
) {
    let mut h = Sha256::new();
    h.update(NOTE_DIVERSIFIER_DOMAIN);
    h.update(diversifier_seed);
    h.update([index]);
    let mut sub_seed: [u8; 32] = h.finalize().into();

    let mut hx = Sha256::new();
    hx.update(b"pipe-privacy-div-x25519-v2\n");
    hx.update(sub_seed);
    let x_sk: [u8; 32] = hx.finalize().into();
    let x_pk = x25519(x_sk, X25519_BASEPOINT_BYTES);
    let (ml_dk, ml_pk) = derive_mlkem768_viewing_key(&sub_seed);
    sub_seed.zeroize();
    (x_sk, x_pk, ml_dk, ml_pk)
}

/// Uniformly scan every v2 hybrid PQ note slot across a pre-expanded `T`-key diversified pool
/// (never early-returns on match).
pub fn trial_decrypt_diversified_bucket_uniform(
    key_pool: &[([u8; 32], ml_kem::DecapsulationKey768)],
    ring_program_id_bytes: &[u8; 32],
    candidates: &[(u64, HybridEncryptedNotePayload, Fr)],
) -> Vec<(u64, Utxo, DecryptedNote)> {
    let mut found = Vec::new();
    for &(leaf_index, ref payload, commitment) in candidates {
        let mut matched: Option<(Utxo, DecryptedNote)> = None;
        for (x_sk, ml_dk) in key_pool {
            let attempt =
                trial_decrypt_note_hybrid(x_sk, ml_dk, ring_program_id_bytes, payload, commitment);
            if matched.is_none() {
                matched = attempt;
            }
        }
        if let Some((utxo, dec)) = matched {
            found.push((leaf_index, utxo, dec));
        }
    }
    found
}

/// Canonical message signed by Edge witness keys (`Ed25519 + ML-DSA-65`) for a note bucket.
pub fn note_bucket_sign_message(
    ring_program_id: &[u8; 32],
    bucket_index: u64,
    total_leaves: u64,
    head_root: &[u8; 32],
    bucket_digest: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PRIVACY_BUCKET_DOMAIN.len() + 32 + 8 + 8 + 32 + 32);
    msg.extend_from_slice(PRIVACY_BUCKET_DOMAIN);
    msg.extend_from_slice(ring_program_id);
    msg.extend_from_slice(&bucket_index.to_be_bytes());
    msg.extend_from_slice(&total_leaves.to_be_bytes());
    msg.extend_from_slice(head_root);
    msg.extend_from_slice(bucket_digest);
    msg
}

/// Compute a deterministic SHA-256 digest binding ALL 64 slots of a spent-nullifier bucket.
pub fn compute_nullifier_bucket_digest(
    ring_program_id: &[u8; 32],
    bucket_index: u64,
    total_nullifiers: u64,
    head_root: &[u8; 32],
    nullifiers_hex: &[&str],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PRIVACY_NULLIFIER_BUCKET_DOMAIN);
    h.update(ring_program_id);
    h.update(bucket_index.to_be_bytes());
    h.update(total_nullifiers.to_be_bytes());
    h.update(head_root);
    h.update((nullifiers_hex.len() as u64).to_be_bytes());
    for nf in nullifiers_hex {
        h.update(nf.as_bytes());
        h.update(b"\n");
    }
    h.finalize().into()
}

/// Canonical message signed by Edge witness keys (`Ed25519 + ML-DSA-65`) for a nullifier bucket.
pub fn nullifier_bucket_sign_message(
    ring_program_id: &[u8; 32],
    bucket_index: u64,
    total_nullifiers: u64,
    head_root: &[u8; 32],
    bucket_digest: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PRIVACY_NULLIFIER_BUCKET_DOMAIN.len() + 32 + 8 + 8 + 32 + 32);
    msg.extend_from_slice(PRIVACY_NULLIFIER_BUCKET_DOMAIN);
    msg.extend_from_slice(ring_program_id);
    msg.extend_from_slice(&bucket_index.to_be_bytes());
    msg.extend_from_slice(&total_nullifiers.to_be_bytes());
    msg.extend_from_slice(head_root);
    msg.extend_from_slice(bucket_digest);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xwing_mlkem_pk_binding_end_to_end() {
        use ml_kem::kem::Decapsulate;

        let (dk, mlkem_pk) = derive_mlkem768_viewing_key(&[0x42u8; 32]);
        let viewing_sk = [0x24u8; 32];
        let viewing_pk = x25519(viewing_sk, X25519_BASEPOINT_BYTES);
        let ring_id = [0x77u8; 32];

        let expected_pk_hash: [u8; 32] = Sha256::digest(mlkem_pk).into();
        let actual_pk_hash = mlkem_pk_hash(&mlkem_pk);
        assert_eq!(actual_pk_hash, expected_pk_hash);
        assert_ne!(actual_pk_hash, [0u8; 32]);
        assert_ne!(
            actual_pk_hash,
            mlkem_pk_hash(&[0x99u8; NOTE_MLKEM768_PK_LEN])
        );

        let x_ss = [0x11u8; 32];
        let ml_ss = [0x22u8; 32];
        let epk = [0x33u8; NOTE_EPK_LEN];
        let ml_ct = [0x44u8; NOTE_MLKEM768_CT_LEN];
        let alt_pk_hash = [0x55u8; 32];
        let alt_x_pk = [0x66u8; 32];

        assert_ne!(
            derive_hybrid_note_key(
                &x_ss,
                &ml_ss,
                &epk,
                &ml_ct,
                &viewing_pk,
                &actual_pk_hash,
                &ring_id
            ),
            derive_hybrid_note_key(
                &x_ss,
                &ml_ss,
                &epk,
                &ml_ct,
                &viewing_pk,
                &alt_pk_hash,
                &ring_id
            )
        );
        assert_ne!(
            derive_hybrid_note_key(
                &x_ss,
                &ml_ss,
                &epk,
                &ml_ct,
                &viewing_pk,
                &actual_pk_hash,
                &ring_id
            ),
            derive_hybrid_note_key(
                &x_ss,
                &ml_ss,
                &epk,
                &ml_ct,
                &alt_x_pk,
                &actual_pk_hash,
                &ring_id
            )
        );
        assert_ne!(
            build_hybrid_note_aad(&ring_id, &epk, &ml_ct, &viewing_pk, &actual_pk_hash),
            build_hybrid_note_aad(&ring_id, &epk, &ml_ct, &viewing_pk, &alt_pk_hash)
        );
        assert_ne!(
            build_hybrid_note_aad(&ring_id, &epk, &ml_ct, &viewing_pk, &actual_pk_hash),
            build_hybrid_note_aad(&ring_id, &epk, &ml_ct, &alt_x_pk, &actual_pk_hash)
        );

        let (utxo, payload) = encrypt_note_hybrid(
            &mut rand::rngs::OsRng,
            &viewing_pk,
            &mlkem_pk,
            Fr::from_u64(1),
            Fr::from_u64(2),
            Fr::from_u64(100),
            Fr::from_u64(999),
            &ring_id,
            Fr::from_u64(7),
            [0xAB; NOTE_MEMO_LEN],
        )
        .expect("encrypt_note_hybrid succeeds");

        // Independently decapsulate and derive key/AAD using raw Sha256::digest(mlkem_pk).
        let x25519_ss = x25519(viewing_sk, payload.epk);
        let ct: ml_kem::ml_kem_768::Ciphertext = payload.mlkem_ct.into();
        let mlkem_ss = dk.decapsulate(&ct);
        let expected_key = derive_hybrid_note_key(
            &x25519_ss,
            mlkem_ss.as_slice(),
            &payload.epk,
            &payload.mlkem_ct,
            &viewing_pk,
            &expected_pk_hash,
            &ring_id,
        );
        let expected_aad = build_hybrid_note_aad(
            &ring_id,
            &payload.epk,
            &payload.mlkem_ct,
            &viewing_pk,
            &expected_pk_hash,
        );
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &expected_key).unwrap();
        let key = LessSafeKey::new(unbound);
        let mut buf = payload.ciphertext.to_vec();
        let pt = key
            .open_in_place(
                Nonce::assume_unique_for_key(payload.nonce),
                Aad::from(&expected_aad),
                &mut buf,
            )
            .expect("independent PK-bound AEAD open succeeds");
        assert_eq!(pt.len(), NOTE_PLAINTEXT_LEN);
        assert_eq!(&pt[160..176], &[0xAB; NOTE_MEMO_LEN]);

        assert!(
            trial_decrypt_note_hybrid(&viewing_sk, &dk, &ring_id, &payload, utxo_hash(&utxo))
                .is_some()
        );
    }
}
