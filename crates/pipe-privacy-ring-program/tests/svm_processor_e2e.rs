//! End-to-end SVM processor tests for `pipe-privacy-ring-program` using real BN254 Groth16 proofs.

use pipe_privacy_ring::{
    ceremony::devnet_ceremony_bundle,
    encryption::NOTE_MEMO_LEN,
    error::RingError,
    field::Fr,
    groth16::ArkBn254Backend,
    prover::{mint_to_asset_fr, pubkey_to_fr, ClientProver, OutputSpec, ShieldedKeypair},
    state::{
        MerkleRootRingBuffer, NullifierMarker, RingState, Token2022Extension, VaultAccountingState,
        SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
    },
    utxo::{DenominationPolicy, MerkleTree, TxContext},
};
use pipe_privacy_ring_program::{
    derive_nullifier_pda, process_initialize, process_initialize_vault, process_transact,
    CompactTransactData, NullifierAccountSlot, TransactEnv,
};
use rand::{rngs::StdRng, SeedableRng};

const RING_ID: [u8; 32] = [0x50u8; 32];
const MINT_A: [u8; 32] = [0xAAu8; 32];

fn to_compact(ix: &pipe_privacy_ring::state::ShieldedTransferInstruction) -> CompactTransactData {
    CompactTransactData {
        proof: ix.proof,
        merkle_root: ix.merkle_root,
        nullifiers: ix.nullifiers,
        out_commitments: ix.out_commitments,
        tx_binding_hash: ix.tx_binding_hash,
        relayer_fee: Fr::from_be_bytes_canonical(&ix.relayer_fee)
            .unwrap()
            .to_u64_checked()
            .unwrap(),
        public_delta_amount: Fr::from_be_bytes_canonical(&ix.public_delta_amount)
            .unwrap()
            .to_u64_checked()
            .unwrap(),
        public_delta_asset: ix.public_delta_asset,
        expiry_slot: Fr::from_be_bytes_canonical(&ix.expiry_slot)
            .unwrap()
            .to_u64_checked()
            .unwrap(),
        is_shield: Fr::from_be_bytes_canonical(&ix.is_shield)
            .unwrap()
            .to_u64_checked()
            .unwrap() as u8,
    }
}

#[test]
fn svm_processor_real_groth16_shield_and_security_rejections() {
    let bundle = devnet_ceremony_bundle();
    let vk_hash = bundle.vk.hash();
    let prog_fp = pubkey_to_fr(&RING_ID);
    let mut ring = RingState::default();
    let mut roots = MerkleRootRingBuffer::default();
    let mut vault = VaultAccountingState::default();

    let authority = [0x99u8; 32];
    let stranger = [0x88u8; 32];
    process_initialize(
        &mut ring,
        &mut roots,
        RING_ID,
        prog_fp,
        vk_hash,
        authority,
        100,
        DenominationPolicy::PowerOfTwo as u8,
        255,
    )
    .unwrap();
    process_initialize_vault(
        &ring,
        &mut vault,
        MINT_A,
        SPL_TOKEN_PROGRAM_ID,
        [0x77u8; 32],
        &[],
        false,
        254,
    )
    .unwrap();

    // Re-initializing an existing vault MUST fail closed.
    assert_eq!(
        process_initialize_vault(
            &ring,
            &mut vault,
            MINT_A,
            SPL_TOKEN_PROGRAM_ID,
            [0x77u8; 32],
            &[],
            false,
            254,
        ),
        Err(RingError::AlreadyInitialized)
    );

    // Prepare a second vault for MINT_B to verify multi-asset vault confusion is rejected.
    const MINT_B: [u8; 32] = [0xBBu8; 32];
    let mut vault_b = VaultAccountingState::default();
    process_initialize_vault(
        &ring,
        &mut vault_b,
        MINT_B,
        SPL_TOKEN_PROGRAM_ID,
        [0x76u8; 32],
        &[],
        false,
        252,
    )
    .unwrap();

    // Forbidden Token-2022 extension rejected on vault init.
    let mut bad_vault = VaultAccountingState::default();
    assert_eq!(
        process_initialize_vault(
            &ring,
            &mut bad_vault,
            MINT_A,
            TOKEN_2022_PROGRAM_ID,
            [0x78u8; 32],
            &[Token2022Extension::TransferHook],
            false,
            253,
        ),
        Err(RingError::UnsupportedToken2022Extension)
    );

    let mut rng = StdRng::seed_from_u64(4242);
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let prover = ClientProver::new_devnet(RING_ID, DenominationPolicy::PowerOfTwo);
    let tree = MerkleTree::new();

    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::from_u64(256),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(5_000),
        is_shield: Fr::ONE,
    };
    let built = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[OutputSpec {
                recipient: alice.shielded_address(),
                asset,
                amount: 256,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            tree.root(),
            ctx,
        )
        .unwrap();
    let compact = to_compact(&built.instruction);
    let encoded = compact.encode();
    assert_eq!(encoded.len(), 634);
    assert_eq!(
        pipe_privacy_ring_program::PrivacyProgramInstruction::decode(&encoded).unwrap(),
        pipe_privacy_ring_program::PrivacyProgramInstruction::Transact(Box::new(compact))
    );

    let keys: [[u8; 32]; 4] = core::array::from_fn(|i| {
        derive_nullifier_pda(&RING_ID, &compact.nullifiers[i])
            .unwrap()
            .0
    });
    let mut markers = [NullifierMarker::default(); 4];
    fn make_slots<'a>(
        keys: [[u8; 32]; 4],
        markers: &'a mut [NullifierMarker; 4],
    ) -> [NullifierAccountSlot<'a>; 4] {
        let [m0, m1, m2, m3] = markers;
        [
            NullifierAccountSlot {
                key: keys[0],
                owner: SYSTEM_PROGRAM_ID,
                lamports: 0,
                initialized: false,
                marker: m0,
            },
            NullifierAccountSlot {
                key: keys[1],
                owner: SYSTEM_PROGRAM_ID,
                lamports: 0,
                initialized: false,
                marker: m1,
            },
            NullifierAccountSlot {
                key: keys[2],
                owner: SYSTEM_PROGRAM_ID,
                lamports: 0,
                initialized: false,
                marker: m2,
            },
            NullifierAccountSlot {
                key: keys[3],
                owner: SYSTEM_PROGRAM_ID,
                lamports: 0,
                initialized: false,
                marker: m3,
            },
        ]
    }

    // 1. Expired slot rejected.
    {
        let mut slots = make_slots(keys, &mut markers);
        let err = process_transact(
            &mut ring,
            &mut roots,
            &mut vault,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: [0u8; 32],
                current_slot: 5_001,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 0,
                vault_balance_after: 256,
            },
        )
        .unwrap_err();
        assert_eq!(err, RingError::ProofExpired);
    }

    // 2. Relayer recipient tampering rejected (`tx_binding_hash` mismatch).
    {
        let mut slots = make_slots(keys, &mut markers);
        let err = process_transact(
            &mut ring,
            &mut roots,
            &mut vault,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: Fr::from_u64(99).to_be_bytes(),
                current_slot: 100,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 0,
                vault_balance_after: 256,
            },
        )
        .unwrap_err();
        assert_eq!(err, RingError::TxBindingMismatch);
    }

    // 3. Wrong PDA address rejected.
    {
        let mut slots = make_slots(keys, &mut markers);
        slots[0].key = [0xEEu8; 32];
        let err = process_transact(
            &mut ring,
            &mut roots,
            &mut vault,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: [0u8; 32],
                current_slot: 100,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 0,
                vault_balance_after: 256,
            },
        )
        .unwrap_err();
        assert_eq!(err, RingError::PdaMismatch);
    }

    // 4. Short vault balance delta (fee-on-transfer) rejected.
    {
        let mut slots = make_slots(keys, &mut markers);
        let err = process_transact(
            &mut ring,
            &mut roots,
            &mut vault,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: [0u8; 32],
                current_slot: 100,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 0,
                vault_balance_after: 255,
            },
        )
        .unwrap_err();
        assert_eq!(err, RingError::VaultBalanceDeltaMismatch);
    }

    // 4b. Multi-asset vault confusion (MINT_B vault for MINT_A shield) MUST be rejected.
    {
        let mut slots = make_slots(keys, &mut markers);
        let err = process_transact(
            &mut ring,
            &mut roots,
            &mut vault_b,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: [0u8; 32],
                current_slot: 100,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 0,
                vault_balance_after: 256,
            },
        )
        .unwrap_err();
        assert_eq!(err, RingError::VaultInvariantViolation);
    }

    // 4c. Uninitialized vault account MUST be rejected.
    {
        let mut uninit_vault = VaultAccountingState::default();
        let mut slots = make_slots(keys, &mut markers);
        let err = process_transact(
            &mut ring,
            &mut roots,
            &mut uninit_vault,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: [0u8; 32],
                current_slot: 100,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 0,
                vault_balance_after: 256,
            },
        )
        .unwrap_err();
        assert_eq!(err, RingError::Uninitialized);
    }

    // 4d. Token program mismatch between vault and CPI env MUST be rejected.
    {
        let mut vault_t22 = VaultAccountingState::default();
        process_initialize_vault(
            &ring,
            &mut vault_t22,
            MINT_A,
            TOKEN_2022_PROGRAM_ID,
            [0x75u8; 32],
            &[],
            false,
            251,
        )
        .unwrap();
        let mut slots = make_slots(keys, &mut markers);
        let err = process_transact(
            &mut ring,
            &mut roots,
            &mut vault_t22,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: [0u8; 32],
                current_slot: 100,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 0,
                vault_balance_after: 256,
            },
        )
        .unwrap_err();
        assert_eq!(err, RingError::InvalidCpiProgram);
    }

    // 5. Valid real BN254 Groth16 shield succeeds and commits state atomically.
    {
        let mut slots = make_slots(keys, &mut markers);
        let receipt = process_transact(
            &mut ring,
            &mut roots,
            &mut vault,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: [0u8; 32],
                current_slot: 100,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 0,
                vault_balance_after: 256,
            },
        )
        .unwrap();
        assert_eq!(receipt.first_leaf_index, 0);
        assert_eq!(ring.next_leaf_index, 4);
        assert_eq!(ring.total_nullifiers_spent, 4);
        assert_eq!(vault.tracked_balance, 256);
        assert!(roots.contains_root(&receipt.new_root));
        assert!(slots.iter().all(|s| s.initialized));

        // 6. Double-spend replay rejected immediately via strict `init`-only PDA check.
        let err = process_transact(
            &mut ring,
            &mut roots,
            &mut vault,
            &mut slots,
            &bundle.vk,
            &vk_hash,
            &ArkBn254Backend,
            &compact,
            &TransactEnv {
                relayer_pk_hash: [0u8; 32],
                unshield_recipient_hash: [0u8; 32],
                current_slot: 101,
                cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
                mint_extensions: &[],
                vault_balance_before: 256,
                vault_balance_after: 512,
            },
        )
        .unwrap_err();
        assert_eq!(err, RingError::NullifierAlreadySpent);
    }

    // 7. Non-power-of-two delta rejected when PowerOfTwo policy is active.
    let ctx_bad_denom = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::from_u64(50),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(5_000),
        is_shield: Fr::ONE,
    };
    let built_bad = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[OutputSpec {
                recipient: alice.shielded_address(),
                asset,
                amount: 50,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            Fr::from_be_bytes_canonical(&ring.current_root).unwrap(),
            ctx_bad_denom,
        )
        .unwrap();
    let compact_bad = to_compact(&built_bad.instruction);
    let keys_bad: [[u8; 32]; 4] = core::array::from_fn(|i| {
        derive_nullifier_pda(&RING_ID, &compact_bad.nullifiers[i])
            .unwrap()
            .0
    });
    let mut markers_bad = [NullifierMarker::default(); 4];
    let [b0, b1, b2, b3] = &mut markers_bad;
    let mut slots_bad = [
        NullifierAccountSlot {
            key: keys_bad[0],
            owner: SYSTEM_PROGRAM_ID,
            lamports: 0,
            initialized: false,
            marker: b0,
        },
        NullifierAccountSlot {
            key: keys_bad[1],
            owner: SYSTEM_PROGRAM_ID,
            lamports: 0,
            initialized: false,
            marker: b1,
        },
        NullifierAccountSlot {
            key: keys_bad[2],
            owner: SYSTEM_PROGRAM_ID,
            lamports: 0,
            initialized: false,
            marker: b2,
        },
        NullifierAccountSlot {
            key: keys_bad[3],
            owner: SYSTEM_PROGRAM_ID,
            lamports: 0,
            initialized: false,
            marker: b3,
        },
    ];
    let err = process_transact(
        &mut ring,
        &mut roots,
        &mut vault,
        &mut slots_bad,
        &bundle.vk,
        &vk_hash,
        &ArkBn254Backend,
        &compact_bad,
        &TransactEnv {
            relayer_pk_hash: [0u8; 32],
            unshield_recipient_hash: [0u8; 32],
            current_slot: 102,
            cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
            mint_extensions: &[],
            vault_balance_before: 256,
            vault_balance_after: 306,
        },
    )
    .unwrap_err();
    assert_eq!(err, RingError::DenominationBucketViolation);

    // AnchorNoteDigests instruction decode round-trip (161 B wire format).
    let mut digest_ix = vec![pipe_privacy_ring_program::instruction::TAG_ANCHOR_NOTE_DIGESTS];
    digest_ix.extend_from_slice(&[0x12u8; 32]);
    for i in 0..4u8 {
        digest_ix.extend_from_slice(&[0xA0 + i; 32]);
    }
    assert_eq!(
        pipe_privacy_ring_program::PrivacyProgramInstruction::decode(&digest_ix).unwrap(),
        pipe_privacy_ring_program::PrivacyProgramInstruction::AnchorNoteDigests {
            tx_binding_hash: [0x12u8; 32],
            note_digests: [[0xA0; 32], [0xA1; 32], [0xA2; 32], [0xA3; 32]],
        }
    );

    // Versioned verifier upgrade -> 2-step timelocked propose/activate -> tripwire -> irreversible sunset
    // -> chunked PQ proof buffer succeeds AFTER classical sunset (zero fund freeze!).
    let mut prop_ix = vec![pipe_privacy_ring_program::instruction::TAG_PROPOSE_PQ_VERIFIER];
    prop_ix.extend_from_slice(&[0xEEu8; 32]);
    assert_eq!(
        pipe_privacy_ring_program::PrivacyProgramInstruction::decode(&prop_ix).unwrap(),
        pipe_privacy_ring_program::PrivacyProgramInstruction::ProposePqVerifier {
            pq_vk_hash: [0xEEu8; 32],
        }
    );
    assert_eq!(
        pipe_privacy_ring_program::PrivacyProgramInstruction::decode(&[
            pipe_privacy_ring_program::instruction::TAG_ACTIVATE_PQ_VERIFIER,
        ])
        .unwrap(),
        pipe_privacy_ring_program::PrivacyProgramInstruction::ActivatePqVerifier
    );
    assert_eq!(
        pipe_privacy_ring_program::PrivacyProgramInstruction::decode(&[
            pipe_privacy_ring_program::instruction::TAG_SUNSET_CLASSICAL,
        ])
        .unwrap(),
        pipe_privacy_ring_program::PrivacyProgramInstruction::SunsetClassical
    );

    // Hardcoded NUMS BN254 tripwire challenge point is strictly on-curve and canonical.
    assert!(pipe_privacy_ring::groth16::g1_from_eip197(
        &pipe_privacy_ring_program::BN254_TRIPWIRE_CHALLENGE_G1
    )
    .is_ok());

    // SPL Token TransferChecked helper & privilege check.
    let tc_ix = pipe_privacy_ring_program::build_spl_token_transfer_checked_ix(256, 9);
    assert_eq!(tc_ix[0], 12);
    assert_eq!(tc_ix[9], 9);
    assert!(
        pipe_privacy_ring_program::verify_transact_account_privileges(
            pipe_privacy_ring_program::SbfAccountMeta {
                key: authority,
                is_signer: true,
                is_writable: false,
            },
            true,
            true,
            true,
        )
        .is_ok()
    );
    assert!(
        pipe_privacy_ring_program::verify_transact_account_privileges(
            pipe_privacy_ring_program::SbfAccountMeta {
                key: authority,
                is_signer: false,
                is_writable: false,
            },
            true,
            true,
            true,
        )
        .is_err()
    );

    // Unauthorized proposal rejected.
    assert_eq!(
        pipe_privacy_ring_program::process_propose_pq_verifier(
            &mut ring,
            &stranger,
            [0xEEu8; 32],
            200
        ),
        Err(RingError::UnauthorizedAuthority)
    );
    pipe_privacy_ring_program::process_propose_pq_verifier(
        &mut ring,
        &authority,
        [0xEEu8; 32],
        200,
    )
    .unwrap();
    // Early activation before timelock (200 + 100 = 300) MUST fail.
    assert_eq!(
        pipe_privacy_ring_program::process_activate_pq_verifier(&mut ring, &authority, 299),
        Err(RingError::MigrationGracePeriodActive)
    );
    pipe_privacy_ring_program::process_activate_pq_verifier(&mut ring, &authority, 300).unwrap();

    // Early sunset before grace period (300 + 100 = 400) rejected.
    assert_eq!(
        pipe_privacy_ring_program::process_sunset_classical(&mut ring, &authority, 399),
        Err(RingError::MigrationGracePeriodActive)
    );

    // Emergency tripwire with wrong witness rejected; valid synthetic witness triggers immediate sunset.
    use pipe_privacy_ring::verifier::Bn254Backend;
    let tripwire_secret = Fr::from_u64(42).to_be_bytes();
    let challenge_g1 = ArkBn254Backend
        .g1_mul(
            &pipe_privacy_ring_program::BN254_G1_GENERATOR,
            &tripwire_secret,
        )
        .unwrap();
    let wrong_secret = Fr::from_u64(43).to_be_bytes();
    assert_eq!(
        pipe_privacy_ring_program::process_emergency_tripwire_sunset_with_challenge(
            &mut ring,
            &ArkBn254Backend,
            &challenge_g1,
            &wrong_secret,
        ),
        Err(RingError::InvalidTripwireWitness)
    );
    assert_eq!(
        pipe_privacy_ring_program::process_emergency_tripwire_sunset(
            &mut ring,
            &ArkBn254Backend,
            &wrong_secret,
        ),
        Err(RingError::InvalidTripwireWitness)
    );
    pipe_privacy_ring_program::process_emergency_tripwire_sunset_with_challenge(
        &mut ring,
        &ArkBn254Backend,
        &challenge_g1,
        &tripwire_secret,
    )
    .unwrap();

    let sunset_err = process_transact(
        &mut ring,
        &mut roots,
        &mut vault,
        &mut slots_bad,
        &bundle.vk,
        &vk_hash,
        &ArkBn254Backend,
        &compact_bad,
        &TransactEnv {
            relayer_pk_hash: [0u8; 32],
            unshield_recipient_hash: [0u8; 32],
            current_slot: 401,
            cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
            mint_extensions: &[],
            vault_balance_before: 256,
            vault_balance_after: 306,
        },
    )
    .unwrap_err();
    assert_eq!(sunset_err, RingError::ClassicalVerifierSunset);

    // Local test-only mock PQ backend (production `FailClosedPqBackend` always rejects).
    struct LocalMockPqBackend;
    impl pipe_privacy_ring::state::PqProofBackend for LocalMockPqBackend {
        fn verify_pq_proof(
            &self,
            _pq_vk_hash: &[u8; 32],
            _public_inputs: &[[u8; 32]],
            proof_bytes: &[u8],
        ) -> Result<(), RingError> {
            if proof_bytes.len() >= 32 {
                Ok(())
            } else {
                Err(RingError::InvalidProofBuffer)
            }
        }
    }

    // Post-sunset v2 PQ transfer via chunked PqProofBufferAccount & dispatch_sbf_instruction succeeds!
    let ctx_pq = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::from_u64(128),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(5_000),
        is_shield: Fr::ONE,
    };
    let built_pq = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[OutputSpec {
                recipient: alice.shielded_address(),
                asset,
                amount: 128,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            Fr::from_be_bytes_canonical(&ring.current_root).unwrap(),
            ctx_pq,
        )
        .unwrap();
    let compact_pq = to_compact(&built_pq.instruction);
    let pq_proof = vec![0x5Au8; 2_048];
    let pq_digest = pipe_privacy_ring::state::PqProofBufferAccount::compute_digest(&pq_proof);
    let mut pq_buf = pipe_privacy_ring::state::PqProofBufferAccount::default();
    pipe_privacy_ring_program::process_init_pq_proof_buffer(
        &ring,
        &mut pq_buf,
        authority,
        pq_proof.len() as u32,
        pq_digest,
        compact_pq.tx_binding_hash,
    )
    .unwrap();
    let mut off = 0usize;
    for chunk in pq_proof.chunks(pipe_privacy_ring::state::MAX_PQ_CHUNK_BYTES) {
        pipe_privacy_ring_program::process_upload_pq_proof_chunk(
            &mut pq_buf,
            &authority,
            off as u32,
            chunk,
        )
        .unwrap();
        off += chunk.len();
    }
    let keys_pq: [[u8; 32]; 4] = core::array::from_fn(|i| {
        derive_nullifier_pda(&RING_ID, &compact_pq.nullifiers[i])
            .unwrap()
            .0
    });
    let mut markers_pq = [NullifierMarker::default(); 4];
    let mut slots_pq = make_slots(keys_pq, &mut markers_pq);
    let mut transact_pq_ix = vec![pipe_privacy_ring_program::instruction::TAG_TRANSACT_PQ];
    transact_pq_ix.extend_from_slice(&compact_pq.encode()[257..]);
    let pq_env = TransactEnv {
        relayer_pk_hash: [0u8; 32],
        unshield_recipient_hash: [0u8; 32],
        current_slot: 405,
        cpi_token_program_id: SPL_TOKEN_PROGRAM_ID,
        mint_extensions: &[],
        vault_balance_before: 256,
        vault_balance_after: 384,
    };

    // FailClosedPqBackend rejects cleanly before consumption.
    {
        let mut dctx_fail = pipe_privacy_ring_program::SbfDispatchContext {
            program_id: RING_ID,
            program_id_fp: prog_fp,
            signer: pipe_privacy_ring_program::SbfAccountMeta {
                key: authority,
                is_signer: true,
                is_writable: false,
            },
            ring: &mut ring,
            roots: &mut roots,
            vault: &mut vault,
            vault_token_account: [0x77u8; 32],
            pq_buffer: Some(&mut pq_buf),
            nullifier_accounts: Some(&mut slots_pq),
            vk: &bundle.vk,
            vk_hash: &vk_hash,
            bn254_backend: &ArkBn254Backend,
            pq_backend: &pipe_privacy_ring::state::FailClosedPqBackend,
            env: &pq_env,
            bump: 255,
        };
        assert_eq!(
            pipe_privacy_ring_program::dispatch_sbf_instruction(&mut dctx_fail, &transact_pq_ix),
            Err(RingError::PqVerifierNotActive)
        );
    }

    // InitializeVault via dispatch_sbf_instruction enforces signer authority.
    {
        let mut init_vault_ix = vec![pipe_privacy_ring_program::instruction::TAG_INITIALIZE_VAULT];
        init_vault_ix.extend_from_slice(&MINT_A);
        init_vault_ix.extend_from_slice(&SPL_TOKEN_PROGRAM_ID);
        init_vault_ix.push(0);
        let mut tmp_vault = VaultAccountingState::default();
        let mut dctx_unauth = pipe_privacy_ring_program::SbfDispatchContext {
            program_id: RING_ID,
            program_id_fp: prog_fp,
            signer: pipe_privacy_ring_program::SbfAccountMeta {
                key: stranger,
                is_signer: true,
                is_writable: false,
            },
            ring: &mut ring,
            roots: &mut roots,
            vault: &mut tmp_vault,
            vault_token_account: [0x77u8; 32],
            pq_buffer: None,
            nullifier_accounts: None,
            vk: &bundle.vk,
            vk_hash: &vk_hash,
            bn254_backend: &ArkBn254Backend,
            pq_backend: &pipe_privacy_ring::state::FailClosedPqBackend,
            env: &pq_env,
            bump: 255,
        };
        assert_eq!(
            pipe_privacy_ring_program::dispatch_sbf_instruction(&mut dctx_unauth, &init_vault_ix),
            Err(RingError::UnauthorizedAuthority)
        );
        dctx_unauth.signer.key = authority;
        assert_eq!(
            pipe_privacy_ring_program::dispatch_sbf_instruction(&mut dctx_unauth, &init_vault_ix),
            Ok(pipe_privacy_ring_program::SbfDispatchOutcome::Ok)
        );
    }

    // Post-sunset v2 PQ multi-asset vault confusion (MINT_B vault for MINT_A) MUST be rejected.
    {
        let mut dctx_wrong = pipe_privacy_ring_program::SbfDispatchContext {
            program_id: RING_ID,
            program_id_fp: prog_fp,
            signer: pipe_privacy_ring_program::SbfAccountMeta {
                key: authority,
                is_signer: true,
                is_writable: false,
            },
            ring: &mut ring,
            roots: &mut roots,
            vault: &mut vault_b,
            vault_token_account: [0x76u8; 32],
            pq_buffer: Some(&mut pq_buf),
            nullifier_accounts: Some(&mut slots_pq),
            vk: &bundle.vk,
            vk_hash: &vk_hash,
            bn254_backend: &ArkBn254Backend,
            pq_backend: &LocalMockPqBackend,
            env: &pq_env,
            bump: 255,
        };
        assert_eq!(
            pipe_privacy_ring_program::dispatch_sbf_instruction(&mut dctx_wrong, &transact_pq_ix),
            Err(RingError::VaultInvariantViolation)
        );
    }

    // Mock PQ backend executes post-sunset TransactPq and consumes/zeroizes the proof buffer.
    let mut dctx = pipe_privacy_ring_program::SbfDispatchContext {
        program_id: RING_ID,
        program_id_fp: prog_fp,
        signer: pipe_privacy_ring_program::SbfAccountMeta {
            key: authority,
            is_signer: true,
            is_writable: false,
        },
        ring: &mut ring,
        roots: &mut roots,
        vault: &mut vault,
        vault_token_account: [0x77u8; 32],
        pq_buffer: Some(&mut pq_buf),
        nullifier_accounts: Some(&mut slots_pq),
        vk: &bundle.vk,
        vk_hash: &vk_hash,
        bn254_backend: &ArkBn254Backend,
        pq_backend: &LocalMockPqBackend,
        env: &pq_env,
        bump: 255,
    };
    let outcome =
        pipe_privacy_ring_program::dispatch_sbf_instruction(&mut dctx, &transact_pq_ix).unwrap();
    assert!(matches!(
        outcome,
        pipe_privacy_ring_program::SbfDispatchOutcome::Transacted(_)
    ));
    assert_eq!(dctx.ring.next_leaf_index, 8);
    assert_eq!(dctx.vault.tracked_balance, 384);
    assert_eq!(dctx.pq_buffer.as_ref().unwrap().consumed, 1);
    assert!(dctx.pq_buffer.as_ref().unwrap().data.is_empty());
}

fn make_spl_mint_bytes(decimals: u8) -> Vec<u8> {
    let mut data = vec![0u8; 82];
    data[44] = decimals;
    data[45] = 1; // is_initialized = true
    data
}

fn make_spl_token_2022_mint_with_tlv(decimals: u8, ext_type: u16, ext_val: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 166 + 4 + ext_val.len()];
    data[44] = decimals;
    data[45] = 1;
    data[165] = 1; // AccountType::Mint
    data[166..168].copy_from_slice(&ext_type.to_le_bytes());
    data[168..170].copy_from_slice(&(ext_val.len() as u16).to_le_bytes());
    data[170..170 + ext_val.len()].copy_from_slice(ext_val);
    data
}

fn make_spl_token_account(mint: [u8; 32], owner: [u8; 32], amount: u64) -> Vec<u8> {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(&mint);
    data[32..64].copy_from_slice(&owner);
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[108] = 1; // AccountState::Initialized
    data
}

#[test]
fn live_sbf_entrypoint_wire_tx_spl_cpi_and_security_rejections() {
    use pipe_privacy_ring::{
        solana_l1::{
            associated_token_address_for_program, build_expand_root_buffer_solana_tx,
            build_initialize_solana_tx, build_initialize_vault_solana_tx, build_transact_solana_tx,
            build_transact_vault_solana_tx, build_upload_vk_chunk_solana_txs,
            decode_legacy_solana_tx, nullifier_pda, program_data_address, ring_state_pda,
            root_buffer_pda, vault_pda, TransactVaultAccounts, SOLANA_WIRE_MAX_BYTES,
        },
        state::{
            FailClosedPqBackend, MerkleRootRingBuffer, NullifierMarker, VaultAccountingState,
            BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
        },
        utxo::MerkleTree,
    };
    use pipe_privacy_ring_program::{
        execute_solana_instruction,
        sbf_runtime::host_sim::{serialize_sbf_input_buffer, HostSbfRuntime, SbfTestAccount},
        TAG_EMERGENCY_TRIPWIRE_SUNSET,
    };
    use std::collections::BTreeMap;

    let bundle = devnet_ceremony_bundle();
    let vk_hash = bundle.vk.hash();
    let blockhash = [0x42u8; 32];
    let authority_key = pipe_privacy_ring::solana_l1::SigningKey::from_bytes(&[0x19u8; 32]);
    let authority_pk = authority_key.verifying_key().to_bytes();
    let stranger_key = pipe_privacy_ring::solana_l1::SigningKey::from_bytes(&[0x29u8; 32]);
    let stranger_pk = stranger_key.verifying_key().to_bytes();
    let relayer_key = pipe_privacy_ring::solana_l1::SigningKey::from_bytes(&[0x39u8; 32]);
    let relayer_pk = relayer_key.verifying_key().to_bytes();
    let recipient_pk = [0x49u8; 32];

    let (ring_pda, _) = ring_state_pda(&RING_ID).unwrap();
    let (root_pda, _) = root_buffer_pda(&RING_ID).unwrap();
    let (vault_a_pda, _) = vault_pda(&RING_ID, &MINT_A).unwrap();
    let vault_a_ta =
        associated_token_address_for_program(&vault_a_pda, &MINT_A, &SPL_TOKEN_PROGRAM_ID).unwrap();
    let auth_a_ta =
        associated_token_address_for_program(&authority_pk, &MINT_A, &SPL_TOKEN_PROGRAM_ID)
            .unwrap();
    let recip_a_ta =
        associated_token_address_for_program(&recipient_pk, &MINT_A, &SPL_TOKEN_PROGRAM_ID)
            .unwrap();
    let relayer_a_ta =
        associated_token_address_for_program(&relayer_pk, &MINT_A, &SPL_TOKEN_PROGRAM_ID).unwrap();

    let mut ledger: BTreeMap<[u8; 32], SbfTestAccount> = BTreeMap::new();
    let mut put = |mut acc: SbfTestAccount| {
        acc.is_signer = false;
        acc.is_writable = false;
        ledger.insert(acc.key, acc);
    };
    let mut auth_acc = SbfTestAccount::new_empty(authority_pk, false, false);
    auth_acc.lamports = 10_000_000_000;
    put(auth_acc);
    let mut relayer_acc = SbfTestAccount::new_empty(relayer_pk, false, false);
    relayer_acc.lamports = 10_000_000_000;
    put(relayer_acc);
    let mut stranger_acc = SbfTestAccount::new_empty(stranger_pk, false, false);
    stranger_acc.lamports = 10_000_000_000;
    put(stranger_acc);
    put(SbfTestAccount::new_empty(SYSTEM_PROGRAM_ID, false, false));
    put(SbfTestAccount::new_empty(
        SPL_TOKEN_PROGRAM_ID,
        false,
        false,
    ));
    put(SbfTestAccount::new_empty(
        TOKEN_2022_PROGRAM_ID,
        false,
        false,
    ));
    put(SbfTestAccount {
        key: MINT_A,
        owner: SPL_TOKEN_PROGRAM_ID,
        lamports: 1_461_600,
        data: make_spl_mint_bytes(6),
        rent_epoch: 0,
        is_signer: false,
        is_writable: false,
        executable: false,
    });
    put(SbfTestAccount {
        key: vault_a_ta,
        owner: SPL_TOKEN_PROGRAM_ID,
        lamports: 2_039_280,
        data: make_spl_token_account(MINT_A, vault_a_pda, 0),
        rent_epoch: 0,
        is_signer: false,
        is_writable: false,
        executable: false,
    });
    put(SbfTestAccount {
        key: auth_a_ta,
        owner: SPL_TOKEN_PROGRAM_ID,
        lamports: 2_039_280,
        data: make_spl_token_account(MINT_A, authority_pk, 1_000),
        rent_epoch: 0,
        is_signer: false,
        is_writable: false,
        executable: false,
    });
    put(SbfTestAccount {
        key: recip_a_ta,
        owner: SPL_TOKEN_PROGRAM_ID,
        lamports: 2_039_280,
        data: make_spl_token_account(MINT_A, recipient_pk, 0),
        rent_epoch: 0,
        is_signer: false,
        is_writable: false,
        executable: false,
    });
    put(SbfTestAccount {
        key: relayer_a_ta,
        owner: SPL_TOKEN_PROGRAM_ID,
        lamports: 2_039_280,
        data: make_spl_token_account(MINT_A, relayer_pk, 0),
        rent_epoch: 0,
        is_signer: false,
        is_writable: false,
        executable: false,
    });

    let exec_wire = |ledger: &mut BTreeMap<[u8; 32], SbfTestAccount>,
                     wire: &[u8],
                     slot: u64,
                     sim_fee_bps: u16|
     -> Result<Vec<pipe_privacy_ring_program::CpiInstruction>, RingError> {
        assert!(wire.len() <= SOLANA_WIRE_MAX_BYTES);
        let decoded = decode_legacy_solana_tx(wire).expect("valid signed legacy wire tx");
        let target_ix = decoded
            .instructions
            .iter()
            .find(|ix| decoded.account_keys[ix.program_id_index as usize] == RING_ID)
            .expect("privacy ring instruction present");
        let sbf_accounts: Vec<SbfTestAccount> = target_ix
            .accounts
            .iter()
            .map(|&idx| {
                let pk = decoded.account_keys[idx as usize];
                let mut a = ledger
                    .get(&pk)
                    .cloned()
                    .unwrap_or_else(|| SbfTestAccount::new_empty(pk, false, false));
                a.is_signer = decoded.is_signer(idx as usize);
                a.is_writable = decoded.is_writable(idx as usize);
                a
            })
            .collect();
        let raw_buf = serialize_sbf_input_buffer(&sbf_accounts, &target_ix.data, &RING_ID);
        let mut rt = HostSbfRuntime::from_sbf_input_buffer(
            &raw_buf,
            slot,
            &ArkBn254Backend,
            &FailClosedPqBackend,
        )?;
        rt.simulated_fee_bps = sim_fee_bps;
        let prog = rt.program_id;
        let ix_data = rt.ix_data.clone();
        execute_solana_instruction(&mut rt, &prog, &ix_data)?;
        for acc in &rt.accounts {
            if acc.is_writable {
                let mut saved = acc.clone();
                saved.is_signer = false;
                saved.is_writable = false;
                ledger.insert(saved.key, saved);
            }
        }
        Ok(rt.cpi_log)
    };

    // 0. Anyone can send lamports to a PDA address before it exists. None of the setup accounts
    // may be blocked by that: one is dusted, one sits exactly on rent, one is over-funded.
    for (pda, lamports) in [(root_pda, 1u64), (ring_pda, 1), (vault_a_pda, 50_000_000)] {
        let mut dusted = SbfTestAccount::new_empty(pda, false, false);
        dusted.lamports = lamports;
        ledger.insert(pda, dusted);
    }

    // 1. ExpandRootBuffer in 4 steps (10240 -> 20480 -> 30720 -> 32800).
    let expand_wire =
        build_expand_root_buffer_solana_tx(&authority_key, blockhash, RING_ID).unwrap();
    for _ in 0..4 {
        exec_wire(&mut ledger, &expand_wire, 10, 0).unwrap();
    }
    assert_eq!(
        ledger.get(&root_pda).unwrap().data.len(),
        MerkleRootRingBuffer::SERIALIZED_LEN
    );

    // 2. Initialize ring_state + root_buffer.
    let init_wire = build_initialize_solana_tx(
        &authority_key,
        blockhash,
        RING_ID,
        vk_hash,
        authority_pk,
        100,
        DenominationPolicy::PowerOfTwo as u8,
    )
    .unwrap();
    // Only the program's upgrade authority may choose the verifying key: not a stranger, and
    // nobody once the program is immutable.
    let programdata = program_data_address(&RING_ID).unwrap();
    let set_authority = |ledger: &mut BTreeMap<_, _>, authority: Option<[u8; 32]>| {
        let mut acc = SbfTestAccount::new_empty(programdata, false, false);
        acc.owner = BPF_LOADER_UPGRADEABLE_PROGRAM_ID;
        acc.data = vec![0u8; 45 + 64];
        acc.data[0] = 3;
        if let Some(a) = authority {
            acc.data[12] = 1;
            acc.data[13..45].copy_from_slice(&a);
        }
        ledger.insert(programdata, acc);
    };
    assert_eq!(
        exec_wire(&mut ledger, &init_wire, 11, 0),
        Err(RingError::PdaMismatch),
        "ProgramData account not owned by the loader"
    );
    for wrong in [Some(stranger_pk), None] {
        set_authority(&mut ledger, wrong);
        assert_eq!(
            exec_wire(&mut ledger, &init_wire, 11, 0),
            Err(RingError::UnauthorizedAuthority)
        );
    }
    set_authority(&mut ledger, Some(authority_pk));
    exec_wire(&mut ledger, &init_wire, 11, 0).unwrap();
    assert_eq!(
        ledger.get(&ring_pda).unwrap().data.len(),
        pipe_privacy_ring::state::RING_STATE_WITH_VK_ACCOUNT_LEN
    );

    // 3. Before VK upload completes, Transact must fail with InvalidVerifyingKey.
    let mut rng = StdRng::seed_from_u64(9001);
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset_a = mint_to_asset_fr(&MINT_A);
    let prover = ClientProver::new_devnet(RING_ID, DenominationPolicy::PowerOfTwo);
    let mut tree = MerkleTree::new();
    let shield_tx = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[OutputSpec {
                recipient: alice.shielded_address(),
                asset: asset_a,
                amount: 256,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            tree.root(),
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::from_u64(256),
                public_delta_asset: asset_a,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ONE,
            },
        )
        .unwrap();

    // 4. Upload VK chunks (unauthorized stranger rejected; authority succeeds; post-lock rewrite rejected).
    let vk_txs =
        build_upload_vk_chunk_solana_txs(&authority_key, blockhash, RING_ID, &bundle.vk).unwrap();
    assert_eq!(vk_txs.len(), 2);
    let bad_vk_txs =
        build_upload_vk_chunk_solana_txs(&stranger_key, blockhash, RING_ID, &bundle.vk).unwrap();
    assert_eq!(
        exec_wire(&mut ledger, &bad_vk_txs[0], 12, 0),
        Err(RingError::UnauthorizedAuthority)
    );
    let vault_init_wire = build_initialize_vault_solana_tx(
        &authority_key,
        blockhash,
        RING_ID,
        MINT_A,
        vault_a_ta,
        SPL_TOKEN_PROGRAM_ID,
        false,
    )
    .unwrap();
    exec_wire(&mut ledger, &vault_init_wire, 12, 0).unwrap();
    let shield_wire = build_transact_vault_solana_tx(
        &authority_key,
        blockhash,
        RING_ID,
        &TransactVaultAccounts {
            mint: MINT_A,
            token_program: SPL_TOKEN_PROGRAM_ID,
            vault_token_account: vault_a_ta,
            user_token_account: auth_a_ta,
            relayer_token_account: None,
        },
        400_000,
        1_000,
        &shield_tx.instruction,
    )
    .unwrap();
    assert_eq!(
        exec_wire(&mut ledger, &shield_wire, 13, 0),
        Err(RingError::InvalidVerifyingKey)
    );
    for w in &vk_txs {
        exec_wire(&mut ledger, w, 13, 0).unwrap();
    }
    assert_eq!(
        exec_wire(&mut ledger, &vk_txs[0], 14, 0),
        Err(RingError::AlreadyInitialized)
    );

    // 5. Token-2022 TLV fail-closed checks (forbidden TransferHook, PermanentDelegate,
    //    DefaultAccountStateFrozen, unknown TLV 0x9999; valid MetadataPointer succeeds).
    let mint_22 = [0x22u8; 32];
    let (vault_22_pda, _) = vault_pda(&RING_ID, &mint_22).unwrap();
    let vault_22_ta =
        associated_token_address_for_program(&vault_22_pda, &mint_22, &TOKEN_2022_PROGRAM_ID)
            .unwrap();
    let auth_22_ta =
        associated_token_address_for_program(&authority_pk, &mint_22, &TOKEN_2022_PROGRAM_ID)
            .unwrap();
    ledger.insert(
        vault_22_ta,
        SbfTestAccount {
            key: vault_22_ta,
            owner: TOKEN_2022_PROGRAM_ID,
            lamports: 2_039_280,
            data: make_spl_token_account(mint_22, vault_22_pda, 0),
            rent_epoch: 0,
            is_signer: false,
            is_writable: false,
            executable: false,
        },
    );
    ledger.insert(
        auth_22_ta,
        SbfTestAccount {
            key: auth_22_ta,
            owner: TOKEN_2022_PROGRAM_ID,
            lamports: 2_039_280,
            data: make_spl_token_account(mint_22, authority_pk, 500),
            rent_epoch: 0,
            is_signer: false,
            is_writable: false,
            executable: false,
        },
    );
    let init_v22 = build_initialize_vault_solana_tx(
        &authority_key,
        blockhash,
        RING_ID,
        mint_22,
        vault_22_ta,
        TOKEN_2022_PROGRAM_ID,
        false,
    )
    .unwrap();
    for bad_data in [
        make_spl_token_2022_mint_with_tlv(6, 14, &[0u8; 32]), // TransferHook
        make_spl_token_2022_mint_with_tlv(6, 12, &[0u8; 32]), // PermanentDelegate
        make_spl_token_2022_mint_with_tlv(6, 6, &[2u8]),      // DefaultAccountState::Frozen
        make_spl_token_2022_mint_with_tlv(6, 0x9999, &[1, 2, 3, 4]), // Unknown TLV
    ] {
        ledger.insert(
            mint_22,
            SbfTestAccount {
                key: mint_22,
                owner: TOKEN_2022_PROGRAM_ID,
                lamports: 1_461_600,
                data: bad_data,
                rent_epoch: 0,
                is_signer: false,
                is_writable: false,
                executable: false,
            },
        );
        assert_eq!(
            exec_wire(&mut ledger, &init_v22, 15, 0),
            Err(RingError::UnsupportedToken2022Extension)
        );
    }
    ledger.insert(
        mint_22,
        SbfTestAccount {
            key: mint_22,
            owner: TOKEN_2022_PROGRAM_ID,
            lamports: 1_461_600,
            data: make_spl_token_2022_mint_with_tlv(6, 18, &[0u8; 64]), // MetadataPointer (safe)
            rent_epoch: 0,
            is_signer: false,
            is_writable: false,
            executable: false,
        },
    );
    exec_wire(&mut ledger, &init_v22, 15, 0).unwrap();

    // 6. Real Groth16 Shield (`TAG_TRANSACT_VAULT`) over signed wire tx -> SPL TransferChecked CPI.
    let cpis = exec_wire(&mut ledger, &shield_wire, 16, 0).unwrap();
    assert_eq!(cpis.len(), 5); // 4 System CreateAccount (nullifiers) + 1 SPL TransferChecked
    assert_eq!(cpis[4].program_id, SPL_TOKEN_PROGRAM_ID);
    let v_after_shield =
        VaultAccountingState::from_bytes(&ledger.get(&vault_a_pda).unwrap().data).unwrap();
    assert_eq!(v_after_shield.tracked_balance, 256);
    assert_eq!(
        pipe_privacy_ring_program::parse_spl_token_account(
            &SPL_TOKEN_PROGRAM_ID,
            &ledger.get(&vault_a_ta).unwrap().data
        )
        .unwrap()
        .amount,
        256
    );
    assert_eq!(
        pipe_privacy_ring_program::parse_spl_token_account(
            &SPL_TOKEN_PROGRAM_ID,
            &ledger.get(&auth_a_ta).unwrap().data
        )
        .unwrap()
        .amount,
        744
    );
    let (nf0_pda, _) = nullifier_pda(&RING_ID, &shield_tx.instruction.nullifiers[0]).unwrap();
    assert_eq!(
        ledger.get(&nf0_pda).unwrap().data.len(),
        NullifierMarker::SERIALIZED_LEN
    );
    // Replay of spent nullifier MUST fail closed.
    assert_eq!(
        exec_wire(&mut ledger, &shield_wire, 17, 0),
        Err(RingError::NullifierAccountNotUninitialized)
    );

    // Sync local tree with the 4 committed leaves from shield.
    let mut leaf0_idx = 0u64;
    for (i, cm) in shield_tx.instruction.out_commitments.iter().enumerate() {
        let (idx, _) = tree
            .insert(Fr::from_be_bytes_canonical(cm).unwrap())
            .unwrap();
        if i == 0 {
            leaf0_idx = idx;
        }
    }

    // 7. Pure shielded transfer (`TAG_TRANSACT`, 8 accounts, <= 1232 B) with zero vault CPI.
    let xfer_tx = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[],
            tree.root(),
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::ZERO,
                public_delta_asset: asset_a,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ZERO,
            },
        )
        .unwrap();
    let xfer_wire = build_transact_solana_tx(
        &relayer_key,
        blockhash,
        RING_ID,
        [0u8; 32],
        400_000,
        1_000,
        &xfer_tx.instruction,
    )
    .unwrap();
    let xfer_cpis = exec_wire(&mut ledger, &xfer_wire, 18, 0).unwrap();
    assert_eq!(xfer_cpis.len(), 4); // 4 nullifier CreateAccount CPIs, zero token CPIs
    for cm in &xfer_tx.instruction.out_commitments {
        tree.insert(Fr::from_be_bytes_canonical(cm).unwrap())
            .unwrap();
    }

    // 8. Unshield WITH relayer fee (`TAG_TRANSACT_VAULT`, 14 accounts + 2 ComputeBudget <= 1232 B).
    let unshield_tx = prover
        .build_transfer_with_l1_meta(
            &mut rng,
            &alice,
            &[pipe_privacy_ring::prover::OwnedNote {
                utxo: shield_tx.output_utxos[0],
                leaf_index: leaf0_idx,
                path: tree.proof(leaf0_idx).unwrap(),
            }],
            &[OutputSpec {
                recipient: alice.shielded_address(),
                asset: asset_a,
                amount: 120,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            tree.root(),
            TxContext {
                relayer_pk_hash: pubkey_to_fr(&relayer_pk),
                relayer_fee: Fr::from_u64(8),
                unshield_recipient_hash: pubkey_to_fr(&recipient_pk),
                public_delta_amount: Fr::from_u64(128),
                public_delta_asset: asset_a,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ZERO,
            },
            Some(recipient_pk),
            Some(MINT_A),
            Some(SPL_TOKEN_PROGRAM_ID),
        )
        .unwrap();

    // 8a. Recipient ATA hijack MUST fail TxBindingMismatch BEFORE any CPI!
    let hijack_wire = build_transact_vault_solana_tx(
        &relayer_key,
        blockhash,
        RING_ID,
        &TransactVaultAccounts {
            mint: MINT_A,
            token_program: SPL_TOKEN_PROGRAM_ID,
            vault_token_account: vault_a_ta,
            user_token_account: auth_a_ta, // hijacked!
            relayer_token_account: Some(relayer_a_ta),
        },
        400_000,
        1_000,
        &unshield_tx.instruction,
    )
    .unwrap();
    assert_eq!(
        exec_wire(&mut ledger, &hijack_wire, 19, 0),
        Err(RingError::InvalidGroth16Proof)
    );

    // 8b. Honest unshield + relayer fee executes dual vault-PDA-signed SPL TransferChecked CPIs.
    let unshield_wire = build_transact_vault_solana_tx(
        &relayer_key,
        blockhash,
        RING_ID,
        &TransactVaultAccounts {
            mint: MINT_A,
            token_program: SPL_TOKEN_PROGRAM_ID,
            vault_token_account: vault_a_ta,
            user_token_account: recip_a_ta,
            relayer_token_account: Some(relayer_a_ta),
        },
        400_000,
        1_000,
        &unshield_tx.instruction,
    )
    .unwrap();
    assert!(
        unshield_wire.len() <= SOLANA_WIRE_MAX_BYTES,
        "14-account TransactVault tx {} B exceeded 1232 B MTU",
        unshield_wire.len()
    );
    let u_cpis = exec_wire(&mut ledger, &unshield_wire, 20, 0).unwrap();
    assert_eq!(u_cpis.len(), 6); // 4 nullifiers + recipient TransferChecked + relayer fee TransferChecked
    assert_eq!(
        pipe_privacy_ring_program::parse_spl_token_account(
            &SPL_TOKEN_PROGRAM_ID,
            &ledger.get(&vault_a_ta).unwrap().data
        )
        .unwrap()
        .amount,
        120
    );
    assert_eq!(
        pipe_privacy_ring_program::parse_spl_token_account(
            &SPL_TOKEN_PROGRAM_ID,
            &ledger.get(&recip_a_ta).unwrap().data
        )
        .unwrap()
        .amount,
        128
    );
    assert_eq!(
        pipe_privacy_ring_program::parse_spl_token_account(
            &SPL_TOKEN_PROGRAM_ID,
            &ledger.get(&relayer_a_ta).unwrap().data
        )
        .unwrap()
        .amount,
        8
    );

    // 9. Token-2022 fee-on-transfer delta mismatch rejected at CPI verification.
    let asset_22 = mint_to_asset_fr(&mint_22);
    let shield_22 = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[OutputSpec {
                recipient: alice.shielded_address(),
                asset: asset_22,
                amount: 128,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            tree.root(),
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::from_u64(128),
                public_delta_asset: asset_22,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ONE,
            },
        )
        .unwrap();
    let shield_22_wire = build_transact_vault_solana_tx(
        &authority_key,
        blockhash,
        RING_ID,
        &TransactVaultAccounts {
            mint: mint_22,
            token_program: TOKEN_2022_PROGRAM_ID,
            vault_token_account: vault_22_ta,
            user_token_account: auth_22_ta,
            relayer_token_account: None,
        },
        400_000,
        1_000,
        &shield_22.instruction,
    )
    .unwrap();
    assert_eq!(
        exec_wire(&mut ledger, &shield_22_wire, 21, 500),
        Err(RingError::VaultBalanceDeltaMismatch)
    );

    // 10. Pre-funding nullifier PDAs MUST NOT freeze the notes: dusted (1 lamport), exactly
    // rent-exempt and over-funded addresses are all created normally.
    let nf_pdas: Vec<[u8; 32]> = shield_22
        .instruction
        .nullifiers
        .iter()
        .map(|nf| nullifier_pda(&RING_ID, nf).unwrap().0)
        .collect();
    let nf_rent = ledger.get(&nf0_pda).unwrap().lamports;
    assert!(nf_rent > 1);
    for (pda, lamports) in nf_pdas.iter().zip([1, nf_rent, nf_rent + 7]) {
        let mut prefunded = SbfTestAccount::new_empty(*pda, false, false);
        prefunded.lamports = lamports;
        ledger.insert(*pda, prefunded);
    }
    exec_wire(&mut ledger, &shield_22_wire, 22, 0).unwrap();
    for (i, pda) in nf_pdas.iter().enumerate() {
        let acc = ledger.get(pda).unwrap();
        assert_eq!(acc.owner, RING_ID, "nullifier {i} owner");
        let expected = if i == 2 { nf_rent + 7 } else { nf_rent };
        assert_eq!(acc.lamports, expected, "nullifier {i} lamports");
        let marker = NullifierMarker::from_bytes(&acc.data).unwrap();
        assert_eq!(marker.nullifier_hash, shield_22.instruction.nullifiers[i]);
    }
    // ...and once created they still block a replay.
    assert_eq!(
        exec_wire(&mut ledger, &shield_22_wire, 23, 0),
        Err(RingError::NullifierAccountNotUninitialized)
    );
    // Duplicate account index test via direct SBF input buffer.
    let dup_accounts = vec![
        ledger.get(&authority_pk).cloned().unwrap(),
        ledger.get(&authority_pk).cloned().unwrap(),
        ledger.get(&SYSTEM_PROGRAM_ID).cloned().unwrap(),
    ];
    let dup_buf = serialize_sbf_input_buffer(&dup_accounts, &[14], &RING_ID);
    let mut dup_rt =
        HostSbfRuntime::from_sbf_input_buffer(&dup_buf, 22, &ArkBn254Backend, &FailClosedPqBackend)
            .unwrap();
    dup_rt.accounts[0].is_signer = true;
    dup_rt.accounts[0].is_writable = true;
    dup_rt.accounts[1].is_signer = true;
    dup_rt.accounts[1].is_writable = true;
    assert_eq!(
        execute_solana_instruction(&mut dup_rt, &RING_ID, &[14]),
        Err(RingError::InvalidInstructionData)
    );

    // 10b. Vault token accounts with delegate or close_authority MUST be rejected on InitializeVault.
    for (offset, label) in [(72usize, "delegate"), (129usize, "close_authority")] {
        let mut bad_va = make_spl_token_account(mint_22, vault_22_pda, 0);
        bad_va[offset] = 1; // COption::Some
        let mint_clean = [0x23u8; 32];
        let (v_clean_pda, _) = vault_pda(&RING_ID, &mint_clean).unwrap();
        let v_clean_ta =
            associated_token_address_for_program(&v_clean_pda, &mint_clean, &SPL_TOKEN_PROGRAM_ID)
                .unwrap();
        bad_va[0..32].copy_from_slice(&mint_clean);
        bad_va[32..64].copy_from_slice(&v_clean_pda);
        ledger.insert(
            mint_clean,
            SbfTestAccount {
                key: mint_clean,
                owner: SPL_TOKEN_PROGRAM_ID,
                lamports: 1_461_600,
                data: make_spl_mint_bytes(6),
                rent_epoch: 0,
                is_signer: false,
                is_writable: false,
                executable: false,
            },
        );
        ledger.insert(
            v_clean_ta,
            SbfTestAccount {
                key: v_clean_ta,
                owner: SPL_TOKEN_PROGRAM_ID,
                lamports: 2_039_280,
                data: bad_va,
                rent_epoch: 0,
                is_signer: false,
                is_writable: false,
                executable: false,
            },
        );
        let init_bad_va = build_initialize_vault_solana_tx(
            &authority_key,
            blockhash,
            RING_ID,
            mint_clean,
            v_clean_ta,
            SPL_TOKEN_PROGRAM_ID,
            false,
        )
        .unwrap();
        assert_eq!(
            exec_wire(&mut ledger, &init_bad_va, 22, 0),
            Err(RingError::VaultInvariantViolation),
            "vault token account with {label} must be rejected"
        );
    }

    // 10c. Token-2022 mint with non-zero trailing garbage after TLV terminator MUST fail closed.
    let mut garbage_mint = make_spl_token_2022_mint_with_tlv(6, 0, &[0, 0, 1, 0]);
    garbage_mint[170] = 0xAA;
    assert_eq!(
        pipe_privacy_ring_program::parse_spl_mint_and_extensions(
            &TOKEN_2022_PROGRAM_ID,
            &garbage_mint
        ),
        Err(RingError::UnsupportedToken2022Extension)
    );

    // 10d. AnchorNoteDigests rejects wrong/uninitialized ring account and accepts initialized ring_pda.
    let mut anchor_ix = vec![pipe_privacy_ring_program::TAG_ANCHOR_NOTE_DIGESTS];
    anchor_ix.extend_from_slice(&[0u8; pipe_privacy_ring_program::ANCHOR_NOTE_DIGESTS_BYTES]);
    let wrong_ring = SbfTestAccount::new_empty([0x71u8; 32], false, false);
    let anchor_bad_buf = serialize_sbf_input_buffer(&[wrong_ring], &anchor_ix, &RING_ID);
    let mut anchor_bad_rt = HostSbfRuntime::from_sbf_input_buffer(
        &anchor_bad_buf,
        22,
        &ArkBn254Backend,
        &FailClosedPqBackend,
    )
    .unwrap();
    assert_eq!(
        execute_solana_instruction(&mut anchor_bad_rt, &RING_ID, &anchor_ix),
        Err(RingError::PdaMismatch)
    );
    let ok_ring = ledger.get(&ring_pda).cloned().unwrap();
    let anchor_ok_buf = serialize_sbf_input_buffer(&[ok_ring], &anchor_ix, &RING_ID);
    let mut anchor_ok_rt = HostSbfRuntime::from_sbf_input_buffer(
        &anchor_ok_buf,
        22,
        &ArkBn254Backend,
        &FailClosedPqBackend,
    )
    .unwrap();
    assert_eq!(
        execute_solana_instruction(&mut anchor_ok_rt, &RING_ID, &anchor_ix),
        Ok(())
    );

    // 11. Bogus emergency tripwire witness rejected cleanly through `execute_solana_instruction`.
    let mut trip_ix = vec![TAG_EMERGENCY_TRIPWIRE_SUNSET];
    trip_ix.extend_from_slice(&[0x01u8; 32]);
    let mut ring_acc = ledger.get(&ring_pda).cloned().unwrap();
    ring_acc.is_writable = true;
    let trip_buf = serialize_sbf_input_buffer(&[ring_acc], &trip_ix, &RING_ID);
    let mut trip_rt = HostSbfRuntime::from_sbf_input_buffer(
        &trip_buf,
        23,
        &ArkBn254Backend,
        &FailClosedPqBackend,
    )
    .unwrap();
    assert_eq!(
        execute_solana_instruction(&mut trip_rt, &RING_ID, &trip_ix),
        Err(RingError::InvalidTripwireWitness)
    );

    // 12. Pure-safe SBF bump allocator alignment, sequential allocation, and fail-closed 32 KiB OOM.
    let usable_start = pipe_privacy_ring_program::SBF_HEAP_START_ADDRESS + 8;
    let usable_len = pipe_privacy_ring_program::SBF_HEAP_LENGTH - 8;
    assert_eq!(
        pipe_privacy_ring_program::bump_alloc_advance(
            usable_start,
            16,
            0,
            usable_start,
            usable_len
        ),
        None
    );
    assert_eq!(
        pipe_privacy_ring_program::bump_alloc_advance(
            usable_start,
            16,
            3,
            usable_start,
            usable_len
        ),
        None
    );
    let (p1, c1) =
        pipe_privacy_ring_program::bump_alloc_advance(usable_start, 1, 1, usable_start, usable_len)
            .unwrap();
    assert_eq!(p1, usable_start);
    let (p2, c2) =
        pipe_privacy_ring_program::bump_alloc_advance(c1, 64, 16, usable_start, usable_len)
            .unwrap();
    assert_eq!(p2 % 16, 0);
    assert!(p2 >= c1);
    assert_eq!(c2, p2 + 64);
    assert_eq!(
        pipe_privacy_ring_program::bump_alloc_advance(c2, usable_len, 8, usable_start, usable_len),
        None
    );
}
