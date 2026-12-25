//! Canonical Solana PDA derivation matching `solana_program::pubkey::Pubkey::find_program_address`.

use pipe_privacy_ring::{
    error::RingError,
    state::{SEED_NULLIFIER, SEED_RING_STATE, SEED_ROOT_BUFFER, SEED_VAULT},
};

#[cfg(feature = "std")]
pub fn find_program_address(
    seeds: &[&[u8]],
    program_id: &[u8; 32],
) -> Result<([u8; 32], u8), RingError> {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use sha2::{Digest, Sha256};

    for bump in (0..=255u8).rev() {
        let mut h = Sha256::new();
        for seed in seeds {
            h.update(seed);
        }
        h.update([bump]);
        h.update(program_id);
        h.update(b"ProgramDerivedAddress");
        let candidate: [u8; 32] = h.finalize().into();
        if CompressedEdwardsY(candidate).decompress().is_none() {
            return Ok((candidate, bump));
        }
    }
    Err(RingError::PdaMismatch)
}

#[cfg(all(not(feature = "std"), target_os = "solana"))]
pub fn find_program_address(
    seeds: &[&[u8]],
    program_id: &[u8; 32],
) -> Result<([u8; 32], u8), RingError> {
    #[repr(C)]
    struct SolBytes {
        addr: *const u8,
        len: u64,
    }
    pipe_privacy_ring::solana_syscalls! {
        fn sol_try_find_program_address(
            seeds_addr: *const SolBytes,
            seeds_len: u64,
            program_id_addr: *const u8,
            address_bytes_addr: *mut u8,
            bump_seed_addr: *mut u8,
        ) -> u64;
    }
    let mut slices: [SolBytes; 8] = core::array::from_fn(|_| SolBytes {
        addr: core::ptr::null(),
        len: 0,
    });
    if seeds.len() > slices.len() {
        return Err(RingError::PdaMismatch);
    }
    for (i, s) in seeds.iter().enumerate() {
        slices[i] = SolBytes {
            addr: s.as_ptr(),
            len: s.len() as u64,
        };
    }
    let mut out = [0u8; 32];
    let mut bump = 0u8;
    let rc = unsafe {
        sol_try_find_program_address(
            slices.as_ptr(),
            seeds.len() as u64,
            program_id.as_ptr(),
            out.as_mut_ptr(),
            &mut bump,
        )
    };
    if rc != 0 {
        return Err(RingError::PdaMismatch);
    }
    Ok((out, bump))
}

#[cfg(all(not(feature = "std"), not(target_os = "solana")))]
pub fn find_program_address(
    _seeds: &[&[u8]],
    _program_id: &[u8; 32],
) -> Result<([u8; 32], u8), RingError> {
    Err(RingError::PdaMismatch)
}

pub fn derive_ring_state_pda(program_id: &[u8; 32]) -> Result<([u8; 32], u8), RingError> {
    find_program_address(&[SEED_RING_STATE, program_id], program_id)
}

pub fn derive_root_buffer_pda(program_id: &[u8; 32]) -> Result<([u8; 32], u8), RingError> {
    find_program_address(&[SEED_ROOT_BUFFER, program_id], program_id)
}

pub fn derive_nullifier_pda(
    program_id: &[u8; 32],
    nullifier_hash: &[u8; 32],
) -> Result<([u8; 32], u8), RingError> {
    find_program_address(&[SEED_NULLIFIER, program_id, nullifier_hash], program_id)
}

pub fn derive_vault_pda(
    program_id: &[u8; 32],
    mint: &[u8; 32],
) -> Result<([u8; 32], u8), RingError> {
    find_program_address(&[SEED_VAULT, program_id, mint], program_id)
}

/// Derive canonical BN254 `Fr` asset ID matching `pipe_privacy_ring::prover::mint_to_asset_fr`
/// (`SHA-256("pipe-privacy-asset-v1\n" || mint)`, 248-bit big-endian truncation into `Fr`).
#[cfg(feature = "std")]
pub fn derive_mint_asset_id_fp(mint: &[u8; 32]) -> Result<[u8; 32], RingError> {
    use pipe_privacy_ring::field::Fr;
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    h.update(b"pipe-privacy-asset-v1\n");
    h.update(mint);
    let digest: [u8; 32] = h.finalize().into();
    let mut truncated = [0u8; 32];
    truncated[1..32].copy_from_slice(&digest[0..31]);
    let fr = Fr::from_be_bytes_canonical(&truncated).ok_or(RingError::NonCanonicalFieldElement)?;
    Ok(fr.to_be_bytes())
}

#[cfg(all(not(feature = "std"), target_os = "solana"))]
pub fn derive_mint_asset_id_fp(mint: &[u8; 32]) -> Result<[u8; 32], RingError> {
    use pipe_privacy_ring::field::Fr;

    #[repr(C)]
    struct SolBytes {
        addr: *const u8,
        len: u64,
    }
    pipe_privacy_ring::solana_syscalls! {
        fn sol_sha256(vals: *const SolBytes, val_len: u64, hash_result: *mut u8) -> u64;
    }
    let domain = b"pipe-privacy-asset-v1\n";
    let slices = [
        SolBytes {
            addr: domain.as_ptr(),
            len: domain.len() as u64,
        },
        SolBytes {
            addr: mint.as_ptr(),
            len: mint.len() as u64,
        },
    ];
    let mut digest = [0u8; 32];
    let rc = unsafe { sol_sha256(slices.as_ptr(), slices.len() as u64, digest.as_mut_ptr()) };
    if rc != 0 {
        return Err(RingError::InvalidInstructionData);
    }
    let mut truncated = [0u8; 32];
    truncated[1..32].copy_from_slice(&digest[0..31]);
    let fr = Fr::from_be_bytes_canonical(&truncated).ok_or(RingError::NonCanonicalFieldElement)?;
    Ok(fr.to_be_bytes())
}

#[cfg(all(not(feature = "std"), not(target_os = "solana")))]
pub fn derive_mint_asset_id_fp(_mint: &[u8; 32]) -> Result<[u8; 32], RingError> {
    Err(RingError::InvalidInstructionData)
}

/// Derive canonical BN254 `Fr` pubkey hash matching `pipe_privacy_ring::utxo::pubkey_to_fr`
/// (`SHA-256("pipe-privacy-pubkey-v1\n" || pubkey)`, 248-bit big-endian truncation into `Fr`).
#[cfg(feature = "std")]
pub fn derive_pubkey_fr(pubkey: &[u8; 32]) -> Result<[u8; 32], RingError> {
    use pipe_privacy_ring::field::Fr;
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    h.update(b"pipe-privacy-pubkey-v1\n");
    h.update(pubkey);
    let digest: [u8; 32] = h.finalize().into();
    let mut truncated = [0u8; 32];
    truncated[1..32].copy_from_slice(&digest[0..31]);
    let fr = Fr::from_be_bytes_canonical(&truncated).ok_or(RingError::NonCanonicalFieldElement)?;
    Ok(fr.to_be_bytes())
}

#[cfg(all(not(feature = "std"), target_os = "solana"))]
pub fn derive_pubkey_fr(pubkey: &[u8; 32]) -> Result<[u8; 32], RingError> {
    use pipe_privacy_ring::field::Fr;

    #[repr(C)]
    struct SolBytes {
        addr: *const u8,
        len: u64,
    }
    pipe_privacy_ring::solana_syscalls! {
        fn sol_sha256(vals: *const SolBytes, val_len: u64, hash_result: *mut u8) -> u64;
    }
    let domain = b"pipe-privacy-pubkey-v1\n";
    let slices = [
        SolBytes {
            addr: domain.as_ptr(),
            len: domain.len() as u64,
        },
        SolBytes {
            addr: pubkey.as_ptr(),
            len: pubkey.len() as u64,
        },
    ];
    let mut digest = [0u8; 32];
    let rc = unsafe { sol_sha256(slices.as_ptr(), slices.len() as u64, digest.as_mut_ptr()) };
    if rc != 0 {
        return Err(RingError::InvalidInstructionData);
    }
    let mut truncated = [0u8; 32];
    truncated[1..32].copy_from_slice(&digest[0..31]);
    let fr = Fr::from_be_bytes_canonical(&truncated).ok_or(RingError::NonCanonicalFieldElement)?;
    Ok(fr.to_be_bytes())
}

#[cfg(all(not(feature = "std"), not(target_os = "solana")))]
pub fn derive_pubkey_fr(_pubkey: &[u8; 32]) -> Result<[u8; 32], RingError> {
    Err(RingError::InvalidInstructionData)
}

/// Compute SHA-256 using `sha2` on host `std` or `sol_sha256` syscall on Solana SBF.
#[cfg(feature = "std")]
pub fn sha256_bytes(data: &[u8]) -> Result<[u8; 32], RingError> {
    use sha2::{Digest, Sha256};
    Ok(Sha256::digest(data).into())
}

#[cfg(all(not(feature = "std"), target_os = "solana"))]
pub fn sha256_bytes(data: &[u8]) -> Result<[u8; 32], RingError> {
    #[repr(C)]
    struct SolBytes {
        addr: *const u8,
        len: u64,
    }
    pipe_privacy_ring::solana_syscalls! {
        fn sol_sha256(vals: *const SolBytes, val_len: u64, hash_result: *mut u8) -> u64;
    }
    let slice = SolBytes {
        addr: data.as_ptr(),
        len: data.len() as u64,
    };
    let mut out = [0u8; 32];
    let rc = unsafe { sol_sha256(&slice, 1, out.as_mut_ptr()) };
    if rc != 0 {
        return Err(RingError::InvalidInstructionData);
    }
    Ok(out)
}

#[cfg(all(not(feature = "std"), not(target_os = "solana")))]
pub fn sha256_bytes(_data: &[u8]) -> Result<[u8; 32], RingError> {
    Err(RingError::InvalidInstructionData)
}
