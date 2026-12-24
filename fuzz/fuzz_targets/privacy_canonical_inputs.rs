#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_privacy_ring::{
    ceremony::devnet_ceremony_bundle,
    field::{is_canonical_fq_be, is_canonical_fr_be, neg_fq_be, Fr},
    groth16::ArkBn254Backend,
    prover::pubkey_to_fr,
    state::{MerkleRootRingBuffer, ShieldedTransferInstruction, SHIELDED_TX_INSTRUCTION_BYTES},
    verifier::verify_shielded_transfer,
};

fuzz_target!(|data: &[u8]| {
    if data.len() >= 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&data[..32]);
        let canon_fr = is_canonical_fr_be(&arr);
        let decoded = Fr::from_be_bytes_canonical(&arr);
        assert_eq!(canon_fr, decoded.is_some());
        if let Some(x) = decoded {
            assert_eq!(x.to_be_bytes(), arr);
        }
        let canon_fq = is_canonical_fq_be(&arr);
        assert_eq!(canon_fq, neg_fq_be(&arr).is_some());
    }
    if data.len() >= SHIELDED_TX_INSTRUCTION_BYTES {
        if let Ok(ix) = ShieldedTransferInstruction::from_bytes(&data[..SHIELDED_TX_INSTRUCTION_BYTES]) {
            let vk = &devnet_ceremony_bundle().vk;
            let expected_prog_fp = pubkey_to_fr(&[0x50u8; 32]).to_be_bytes();
            let mut roots = MerkleRootRingBuffer::default();
            roots.initialize([1u8; 32]);
            let is_spent = |_: &[u8; 32]| false;
            let _ = verify_shielded_transfer(
                &ArkBn254Backend,
                vk,
                &expected_prog_fp,
                &roots,
                &is_spent,
                100,
                &ix,
            );
        }
    }
});
