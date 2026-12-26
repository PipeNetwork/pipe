//! Comprehensive security & property-based test suite for `pipe-privacy-ring`
//! backed by REAL BN254 Groth16 proofs, multi-party Phase-2 ceremonies,
//! multi-operator route diversity, active cover traffic, and compact Solana L1 txs.

use ed25519_dalek::{Signature, SigningKey, Verifier};
use pipe_privacy_ring::{
    ceremony::{
        contribute_phase2, devnet_ceremony_bundle, devnet_verifying_key, init_ceremony,
        verify_ceremony_transcript, CeremonyKeyBundle,
    },
    encryption::{encrypt_note, trial_decrypt_note, NOTE_MEMO_LEN},
    field::{is_canonical_fq_be, is_canonical_fr_be, Fr, FQ_MODULUS_BE, FR_MODULUS_BE},
    groth16::{fr_to_ark, g1_from_eip197, g2_from_eip197, vk_from_wire, ArkBn254Backend},
    onion::{
        build_cover_onion_packet, build_onion_packet, peel_onion_layer, validate_route_diversity,
        MixJitterBatcher, MixJitterConfig, MixNodeIdentity, OnionAction, OnionMixPacket,
        RouteDiversityPolicy, ONION_PACKET_BYTES,
    },
    poseidon::{
        poseidon_sponge, DOMAIN_BINDING, DOMAIN_DUMMY_NULLIFIER, DOMAIN_NULLIFIER, DOMAIN_UTXO,
    },
    prover::{
        mint_to_asset_fr, pubkey_to_fr, split_power_of_two_buckets, ClientProver, OutputSpec,
        OwnedNote, PaddedProofEnvelope, ShieldedKeypair, PADDED_ENVELOPE_BYTES,
    },
    r1cs::verify_r1cs_witness,
    sbpf_preverify::EdgeSbpfPreVerifier,
    solana_l1::{build_transact_solana_tx, SOLANA_WIRE_MAX_BYTES},
    state::{
        derive_nullifier_pda, nullifier_pda_seeds, DepositLimits, MerkleRootRingBuffer,
        NullifierMarker, RingState, Token2022Extension, VaultAccountingState,
        SHIELDED_TX_INSTRUCTION_BYTES,
    },
    store::{decrypt_pipeenc2, encrypt_pipeenc2, ShieldedWalletState},
    utxo::{
        compute_nullifier, dummy_nullifier, owner_pk_hash, real_nullifier, tx_binding_hash,
        utxo_hash, DenominationPolicy, InputWitness, MerkleTree, PublicInputs, TransitionWitness,
        TxContext, Utxo, MAX_N_IN, MAX_N_OUT, ROOT_HISTORY_SIZE,
    },
    verifier::{verify_groth16_proof, verify_shielded_transfer},
};
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};
use std::collections::HashSet;
use std::sync::Arc;

const RING_ID: [u8; 32] = [0x50u8; 32];
const MINT_A: [u8; 32] = [0xAAu8; 32];

fn ring_fp_be() -> [u8; 32] {
    pubkey_to_fr(&RING_ID).to_be_bytes()
}

fn make_ring_fixture() -> (ClientProver, MerkleTree, MerkleRootRingBuffer) {
    let prover = ClientProver::new_devnet(RING_ID, DenominationPolicy::Unrestricted);
    let tree = MerkleTree::new();
    let mut roots = MerkleRootRingBuffer::default();
    roots.initialize(tree.root().to_be_bytes());
    (prover, tree, roots)
}

#[test]
fn test_01_lean4_rust_poseidon_cross_language_vectors() {
    let v_merkle = poseidon_sponge(
        pipe_privacy_ring::DOMAIN_MERKLE,
        &[Fr::from_u64(1), Fr::from_u64(2)],
    );
    let v_utxo = utxo_hash(&Utxo {
        owner_pk_hash: owner_pk_hash(Fr::from_u64(42)),
        asset: Fr::from_u64(1),
        amount: Fr::from_u64(100),
        blinding: Fr::from_u64(7),
        ring_program_id: Fr::from_u64(999),
        epk_x: Fr::from_u64(11),
        epk_y: Fr::from_u64(12),
        ciphertext_hash: Fr::from_u64(13),
    });
    let nf_real = real_nullifier(Fr::from_u64(42), v_utxo, Fr::from_u64(0));
    let nf_dummy = dummy_nullifier(Fr::from_u64(42), v_utxo, Fr::from_u64(0));
    assert_ne!(nf_real, nf_dummy);
    assert_eq!(
        compute_nullifier(Fr::ZERO, Fr::from_u64(42), v_utxo, Fr::from_u64(0)),
        nf_real
    );
    assert_eq!(
        compute_nullifier(Fr::ONE, Fr::from_u64(42), v_utxo, Fr::from_u64(0)),
        nf_dummy
    );
    assert_ne!(DOMAIN_NULLIFIER, DOMAIN_DUMMY_NULLIFIER);
    assert_ne!(DOMAIN_UTXO, DOMAIN_BINDING);
    assert_ne!(v_merkle, Fr::ZERO);
    let be = v_utxo.to_be_bytes();
    assert!(is_canonical_fr_be(&be));
    assert_eq!(Fr::from_be_bytes_canonical(&be), Some(v_utxo));
}

#[test]
fn test_02_overflow_boundaries_40_inputs_exact_nat_conservation() {
    let mut tree = MerkleTree::new();
    let sk = Fr::from_u64(1234);
    let owner = owner_pk_hash(sk);
    let asset = mint_to_asset_fr(&MINT_A);
    let prog = pubkey_to_fr(&RING_ID);
    let max_amt = u64::MAX;

    let mut utxos = Vec::with_capacity(MAX_N_IN);
    let mut leaves = Vec::with_capacity(MAX_N_IN);
    for i in 0..MAX_N_IN {
        let u = Utxo {
            owner_pk_hash: owner,
            asset,
            amount: Fr::from_u64(max_amt),
            blinding: Fr::from_u64(i as u64 + 1),
            ring_program_id: prog,
            epk_x: Fr::ZERO,
            epk_y: Fr::ZERO,
            ciphertext_hash: Fr::ZERO,
        };
        let (idx, _) = tree.insert(utxo_hash(&u)).unwrap();
        utxos.push(u);
        leaves.push(idx);
    }
    let root = tree.root();
    let mut inputs = Vec::with_capacity(MAX_N_IN);
    let mut nullifiers = Vec::with_capacity(MAX_N_IN);
    for i in 0..MAX_N_IN {
        let cm = utxo_hash(&utxos[i]);
        let idx = leaves[i];
        nullifiers.push(real_nullifier(sk, cm, Fr::from_u64(idx)));
        inputs.push(InputWitness {
            is_dummy: Fr::ZERO,
            utxo: utxos[i],
            nullifier_sk: sk,
            owner_diversifier: Fr::ZERO,
            leaf_index: Fr::from_u64(idx),
            path: tree.proof(idx).unwrap(),
        });
    }
    let out_commitments: Vec<Fr> = utxos.iter().map(utxo_hash).collect();
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::ZERO,
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(10_000),
        is_shield: Fr::ZERO,
    };
    let pub_in = PublicInputs::<MAX_N_IN, MAX_N_OUT> {
        merkle_root: root,
        ring_program_id: prog,
        tx_binding_hash: tx_binding_hash(&ctx),
        nullifiers: nullifiers.try_into().unwrap(),
        out_commitments: out_commitments.try_into().unwrap(),
    };
    let wit = TransitionWitness::<MAX_N_IN, MAX_N_OUT> {
        inputs: inputs.try_into().unwrap(),
        outputs: utxos.try_into().unwrap(),
        tx_ctx: ctx,
    };
    assert!(verify_r1cs_witness(&pub_in, &wit).is_ok());

    let mut bad_wit = wit.clone();
    bad_wit.outputs[0].amount = Fr::from_u64(max_amt - 1);
    let mut bad_pub = pub_in;
    bad_pub.out_commitments[0] = utxo_hash(&bad_wit.outputs[0]);
    assert!(verify_r1cs_witness(&bad_pub, &bad_wit).is_err());
}

#[test]
fn test_03_non_canonical_field_and_curve_encodings_rejected_before_pairing() {
    let mut rng = StdRng::seed_from_u64(7);
    let (prover, tree, roots) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::from_u64(64),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(10_000),
        is_shield: Fr::ONE,
    };
    let out = OutputSpec {
        recipient: alice.shielded_address(),
        asset,
        amount: 64,
        memo: [0u8; NOTE_MEMO_LEN],
    };
    let tx = prover
        .build_transfer(&mut rng, &alice, &[], &[out], tree.root(), ctx)
        .unwrap();

    assert!(!is_canonical_fr_be(&FR_MODULUS_BE));
    assert!(!is_canonical_fq_be(&FQ_MODULUS_BE));

    let fp = ring_fp_be();
    let mut bad_scalar = tx.instruction;
    bad_scalar.nullifiers[0] = FR_MODULUS_BE;
    let err = verify_shielded_transfer(
        &ArkBn254Backend,
        &prover.vk,
        &fp,
        &roots,
        &|_| false,
        10,
        &bad_scalar,
    )
    .unwrap_err();
    assert_eq!(err.sbpf_code(), 1);

    let mut bad_pt = tx.instruction;
    bad_pt.proof.a[0..32].copy_from_slice(&FQ_MODULUS_BE);
    let err = verify_shielded_transfer(
        &ArkBn254Backend,
        &prover.vk,
        &fp,
        &roots,
        &|_| false,
        10,
        &bad_pt,
    )
    .unwrap_err();
    assert_eq!(err.sbpf_code(), 2);

    // Program ID mismatch rejected before pairing.
    let wrong_fp = pubkey_to_fr(&[0x99u8; 32]).to_be_bytes();
    let err = verify_shielded_transfer(
        &ArkBn254Backend,
        &prover.vk,
        &wrong_fp,
        &roots,
        &|_| false,
        10,
        &tx.instruction,
    )
    .unwrap_err();
    assert_eq!(err, pipe_privacy_ring::RingError::ProgramIdMismatch);

    let res = verify_groth16_proof(
        &ArkBn254Backend,
        &prover.vk,
        &tx.instruction.proof,
        &[FR_MODULUS_BE; 11],
    );
    assert!(res.is_err());
}

#[test]
fn test_04_dummy_only_cover_transaction_succeeds_uniformly() {
    let mut rng = StdRng::seed_from_u64(42);
    let (prover, tree, roots) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::ZERO,
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(5_000),
        is_shield: Fr::ZERO,
    };
    let cover = prover
        .build_transfer(&mut rng, &alice, &[], &[], tree.root(), ctx)
        .unwrap();
    assert_eq!(cover.envelope.as_bytes().len(), PADDED_ENVELOPE_BYTES);
    assert_eq!(
        cover.instruction.to_bytes().len(),
        SHIELDED_TX_INSTRUCTION_BYTES
    );
    assert!(verify_shielded_transfer(
        &ArkBn254Backend,
        &prover.vk,
        &ring_fp_be(),
        &roots,
        &|_| false,
        100,
        &cover.instruction,
    )
    .is_ok());
}

#[test]
fn test_05_double_spend_duplicate_and_cross_program_rejected() {
    let mut rng = StdRng::seed_from_u64(9);
    let (prover, tree, roots) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::ZERO,
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(5_000),
        is_shield: Fr::ZERO,
    };
    let tx = prover
        .build_transfer(&mut rng, &alice, &[], &[], tree.root(), ctx)
        .unwrap();

    let mut spent = HashSet::new();
    spent.insert(tx.instruction.nullifiers[0]);
    let err = verify_shielded_transfer(
        &ArkBn254Backend,
        &prover.vk,
        &ring_fp_be(),
        &roots,
        &|nf| spent.contains(nf),
        100,
        &tx.instruction,
    )
    .unwrap_err();
    assert_eq!(err.sbpf_code(), 5);

    let mut dup = tx.instruction;
    dup.nullifiers[1] = dup.nullifiers[0];
    let err = verify_shielded_transfer(
        &ArkBn254Backend,
        &prover.vk,
        &ring_fp_be(),
        &roots,
        &|_| false,
        100,
        &dup,
    )
    .unwrap_err();
    assert_eq!(err.sbpf_code(), 5);

    let other_prog = [0x99u8; 32];
    assert_ne!(
        derive_nullifier_pda(&RING_ID, &tx.instruction.nullifiers[0], 254),
        derive_nullifier_pda(&other_prog, &tx.instruction.nullifiers[0], 254)
    );
    assert_eq!(
        nullifier_pda_seeds(&RING_ID, &tx.instruction.nullifiers[0])[0],
        b"nullifier"
    );
    let marker = NullifierMarker {
        discriminator: *b"ARNGNULL",
        spent_slot: 123,
        bump: 254,
        _pad: [0u8; 7],
        nullifier_hash: tx.instruction.nullifiers[0],
        ring_program_id: RING_ID,
    };
    assert_eq!(
        NullifierMarker::from_bytes(&marker.to_bytes()).unwrap(),
        marker
    );
}

#[test]
fn test_06_relayer_anti_malleability_every_tx_context_field() {
    let mut rng = StdRng::seed_from_u64(11);
    let (prover, tree, roots) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let ctx = TxContext {
        relayer_pk_hash: Fr::from_u64(1),
        relayer_fee: Fr::from_u64(2),
        unshield_recipient_hash: Fr::from_u64(3),
        public_delta_amount: Fr::from_u64(100),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(5_000),
        is_shield: Fr::ONE,
    };
    let out = OutputSpec {
        recipient: alice.shielded_address(),
        asset,
        amount: 98,
        memo: [0u8; NOTE_MEMO_LEN],
    };
    let tx = prover
        .build_transfer(&mut rng, &alice, &[], &[out], tree.root(), ctx)
        .unwrap();

    for field in 0..7 {
        let mut tampered = tx.instruction;
        let one = Fr::from_u64(99).to_be_bytes();
        match field {
            0 => tampered.relayer_pk_hash = one,
            1 => tampered.relayer_fee = one,
            2 => tampered.public_delta_amount = one,
            3 => tampered.public_delta_asset = one,
            4 => tampered.unshield_recipient_hash = one,
            5 => tampered.expiry_slot = Fr::from_u64(6_000).to_be_bytes(),
            _ => tampered.is_shield = Fr::ZERO.to_be_bytes(),
        }
        let err = verify_shielded_transfer(
            &ArkBn254Backend,
            &prover.vk,
            &ring_fp_be(),
            &roots,
            &|_| false,
            100,
            &tampered,
        )
        .unwrap_err();
        assert_eq!(err.sbpf_code(), 6);
    }
}

#[test]
fn test_07_expired_proof_rejected() {
    let mut rng = StdRng::seed_from_u64(13);
    let (prover, tree, roots) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::ZERO,
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(500),
        is_shield: Fr::ZERO,
    };
    let tx = prover
        .build_transfer(&mut rng, &alice, &[], &[], tree.root(), ctx)
        .unwrap();
    let err = verify_shielded_transfer(
        &ArkBn254Backend,
        &prover.vk,
        &ring_fp_be(),
        &roots,
        &|_| false,
        501,
        &tx.instruction,
    )
    .unwrap_err();
    assert_eq!(err.sbpf_code(), 3);
}

#[test]
fn test_08_token_2022_extensions_and_fee_on_transfer_delta_checks() {
    let mut vault = VaultAccountingState::default();
    assert!(vault
        .validate_token2022_extensions(&[Token2022Extension::TransferHook])
        .is_err());
    assert!(vault
        .validate_token2022_extensions(&[Token2022Extension::PermanentDelegate])
        .is_err());
    assert!(vault
        .validate_token2022_extensions(&[Token2022Extension::NonTransferable])
        .is_err());
    assert!(vault
        .validate_token2022_extensions(&[Token2022Extension::DefaultAccountStateFrozen])
        .is_err());
    assert!(vault
        .validate_token2022_extensions(&[Token2022Extension::TransferFeeConfig])
        .is_err());

    vault.allow_verified_fee_delta = 1;
    assert!(vault
        .validate_token2022_extensions(&[Token2022Extension::TransferFeeConfig])
        .is_ok());

    // A vault without limits takes no deposits. A limited one takes them exactly up to the limit.
    assert_eq!(
        vault.apply_verified_transfer(true, 1000, 0, 0, 1000),
        Err(pipe_privacy_ring::RingError::DepositLimitExceeded)
    );
    vault.set_deposit_limits(&DepositLimits {
        max_deposit: 1000,
        max_total: 100_000,
        guardian: [0; 32],
    });
    assert!(vault
        .apply_verified_transfer(true, 1000, 0, 0, 1000)
        .is_ok());
    // Shield with nonzero relayer_fee MUST be rejected to keep vault delta 1-to-1.
    assert_eq!(
        vault.apply_verified_transfer(true, 1000, 10, 1000, 2000),
        Err(pipe_privacy_ring::RingError::VaultInvariantViolation)
    );
    assert_eq!(
        vault.apply_verified_transfer(true, 1000, 10, 1000, 1990),
        Err(pipe_privacy_ring::RingError::VaultInvariantViolation)
    );
    // Single canonical domain-separated `pubkey_to_fr` across `utxo` and `prover`.
    assert_eq!(
        pipe_privacy_ring::utxo::pubkey_to_fr(&RING_ID),
        pubkey_to_fr(&RING_ID)
    );
    assert!(vault
        .apply_verified_transfer(true, 1000, 0, 1000, 1990)
        .is_err());
    assert!(vault
        .apply_verified_transfer(false, 400, 10, 1000, 590)
        .is_ok());
    assert_eq!(vault.tracked_balance, 590);
}

#[test]
fn test_08b_deposit_limits_pause_and_authority() {
    use pipe_privacy_ring::RingError::{
        DepositLimitExceeded, DepositsPaused, UnauthorizedAuthority,
    };
    let (authority, guardian, stranger) = ([1; 32], [2; 32], [3; 32]);
    let mut vault = VaultAccountingState::default();
    let limits = DepositLimits {
        max_deposit: 100,
        max_total: 150,
        guardian,
    };
    vault.set_deposit_limits(&limits);
    let deposit = |v: &mut VaultAccountingState, amount: u64| {
        let before = v.tracked_balance;
        v.apply_verified_transfer(true, amount, 0, before, before + amount)
    };
    assert_eq!(deposit(&mut vault, 101), Err(DepositLimitExceeded));
    assert_eq!(deposit(&mut vault, 100), Ok(()));
    assert_eq!(deposit(&mut vault, 51), Err(DepositLimitExceeded));
    assert_eq!(deposit(&mut vault, 50), Ok(()));

    let pause = |v: &mut VaultAccountingState, who: [u8; 32], on: bool| {
        v.set_deposits_paused(&who, &authority, on)
    };
    assert_eq!(
        pause(&mut vault, stranger, true),
        Err(UnauthorizedAuthority)
    );
    assert_eq!(pause(&mut vault, guardian, true), Ok(()));
    assert_eq!(
        pause(&mut vault, guardian, false),
        Err(UnauthorizedAuthority)
    );
    vault.max_total = u64::MAX;
    assert_eq!(deposit(&mut vault, 1), Err(DepositsPaused));
    // Withdrawals are neither paused nor limited, and survive a round trip through the account.
    let mut vault = VaultAccountingState::from_bytes(&vault.to_bytes()).unwrap();
    vault.set_deposit_limits(&DepositLimits::default());
    assert_eq!(vault.deposits_paused, 1);
    assert_eq!(vault.apply_verified_transfer(false, 150, 0, 150, 0), Ok(()));
    assert_eq!(pause(&mut vault, authority, false), Ok(()));
    // With no guardian, nobody can sign for the all-zero key.
    assert_eq!(pause(&mut vault, [0; 32], true), Err(UnauthorizedAuthority));

    let mut ring = RingState {
        initialized: 1,
        upgrade_authority: authority,
        ..RingState::default()
    };
    assert_eq!(
        ring.propose_authority(&stranger, stranger),
        Err(UnauthorizedAuthority)
    );
    assert_eq!(ring.accept_authority(&[0; 32]), Err(UnauthorizedAuthority));
    ring.propose_authority(&authority, guardian).unwrap();
    assert_eq!(ring.accept_authority(&stranger), Err(UnauthorizedAuthority));
    ring.accept_authority(&guardian).unwrap();
    assert_eq!(ring.upgrade_authority, guardian);
    assert_eq!(ring.accept_authority(&guardian), Err(UnauthorizedAuthority));
}

#[test]
fn test_09_root_ring_buffer_wraparound_and_zero_rejection() {
    let mut ring = MerkleRootRingBuffer::default();
    let r0 = Fr::from_u64(1).to_be_bytes();
    ring.initialize(r0);
    assert!(!ring.contains_root(&[0u8; 32]));
    assert!(ring.contains_root(&r0));

    for i in 2..=(ROOT_HISTORY_SIZE as u64 + 10) {
        ring.push_root(Fr::from_u64(i).to_be_bytes());
    }
    assert!(!ring.contains_root(&r0));
    assert!(ring.contains_root(&Fr::from_u64(ROOT_HISTORY_SIZE as u64 + 10).to_be_bytes()));
    assert!(!ring.contains_root(&[0u8; 32]));

    let mut rs = RingState::default();
    rs.initialize(
        RING_ID,
        pubkey_to_fr(&RING_ID),
        [0u8; 32],
        [0x11u8; 32],
        0,
        DenominationPolicy::PowerOfTwo,
        255,
    )
    .unwrap();
    let (idx, _) = rs.insert_leaf(Fr::from_u64(777)).unwrap();
    assert_eq!(idx, 0);
}

#[test]
fn test_10_x25519_chacha20_poly1305_trial_decryption() {
    let mut rng = StdRng::seed_from_u64(101);
    let alice = ShieldedKeypair::generate(&mut rng);
    let bob = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let prog_fr = pubkey_to_fr(&RING_ID);
    let (utxo, payload) = encrypt_note(
        &mut rng,
        &bob.viewing_pk,
        bob.owner_pk_hash,
        asset,
        Fr::from_u64(512),
        Fr::from_u64(9999),
        &RING_ID,
        prog_fr,
        *b"hello-pipe-ring!",
    );
    let cm = utxo_hash(&utxo);
    let (dec_u, dec_n) = trial_decrypt_note(&bob.viewing_sk, &RING_ID, &payload, cm).unwrap();
    assert_eq!(dec_u, utxo);
    assert_eq!(dec_n.memo, *b"hello-pipe-ring!");
    assert!(trial_decrypt_note(&alice.viewing_sk, &RING_ID, &payload, cm).is_none());
    assert!(trial_decrypt_note(&bob.viewing_sk, &RING_ID, &payload, Fr::from_u64(1)).is_none());
}

#[test]
fn test_11_denomination_bucket_policy_and_real_groth16_transfers() {
    assert_eq!(split_power_of_two_buckets(13), vec![8, 4, 1]);
    assert!(DenominationPolicy::PowerOfTwo.is_valid_delta(256));
    assert!(!DenominationPolicy::PowerOfTwo.is_valid_delta(255));

    let mut rng = StdRng::seed_from_u64(0xC0FFEE);
    let (prover, mut tree, mut roots) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let bob = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);

    let mut balance = 10_000u64;
    let shield_ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::from_u64(balance),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(50_000),
        is_shield: Fr::ONE,
    };
    let shield_tx = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[OutputSpec {
                recipient: alice.shielded_address(),
                asset,
                amount: balance,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            tree.root(),
            shield_ctx,
        )
        .unwrap();
    let mut active_idx = 0u64;
    for u in &shield_tx.output_utxos {
        let (idx, new_root) = tree.insert(utxo_hash(u)).unwrap();
        roots.push_root(new_root.to_be_bytes());
        if u.amount == Fr::from_u64(balance) {
            active_idx = idx;
        }
    }
    let mut current_note = OwnedNote {
        utxo: shield_tx.output_utxos[0],
        leaf_index: active_idx,
        path: tree.proof(active_idx).unwrap(),
    };
    let mut active_owner = alice.clone();
    let mut spent = HashSet::new();

    for step in 0..6u64 {
        let recipient = if step % 2 == 0 { &bob } else { &alice };
        let fee = rng.gen_range(0..=10.min(balance.saturating_sub(1)));
        let max_send = (balance - fee).clamp(1, 1000);
        let send_amt = rng.gen_range(1..=max_send);
        let change_amt = balance - fee - send_amt;
        let ctx = TxContext {
            relayer_pk_hash: Fr::ZERO,
            relayer_fee: Fr::from_u64(fee),
            unshield_recipient_hash: Fr::ZERO,
            public_delta_amount: Fr::ZERO,
            public_delta_asset: asset,
            expiry_slot: Fr::from_u64(50_000 + step),
            is_shield: Fr::ZERO,
        };
        let mut outs = vec![OutputSpec {
            recipient: recipient.shielded_address(),
            asset,
            amount: send_amt,
            memo: [0u8; NOTE_MEMO_LEN],
        }];
        if change_amt > 0 {
            outs.push(OutputSpec {
                recipient: active_owner.shielded_address(),
                asset,
                amount: change_amt,
                memo: [0u8; NOTE_MEMO_LEN],
            });
        }
        let tx = prover
            .build_transfer(
                &mut rng,
                &active_owner,
                &[current_note.clone()],
                &outs,
                tree.root(),
                ctx,
            )
            .unwrap();
        assert!(verify_shielded_transfer(
            &ArkBn254Backend,
            &prover.vk,
            &ring_fp_be(),
            &roots,
            &|nf| spent.contains(nf),
            100 + step,
            &tx.instruction,
        )
        .is_ok());
        for nf in &tx.instruction.nullifiers {
            spent.insert(*nf);
        }
        let mut next_idx = 0u64;
        for (k, u) in tx.output_utxos.iter().enumerate() {
            let (idx, new_root) = tree.insert(utxo_hash(u)).unwrap();
            roots.push_root(new_root.to_be_bytes());
            if k == 0 {
                next_idx = idx;
            }
        }
        balance = send_amt;
        active_owner = recipient.clone();
        current_note = OwnedNote {
            utxo: tx.output_utxos[0],
            leaf_index: next_idx,
            path: tree.proof(next_idx).unwrap(),
        };
    }
}

#[test]
fn test_12_multihop_onion_diversity_cover_and_jitter_batcher() {
    let mut rng = StdRng::seed_from_u64(99);
    let (prover, tree, _) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::ZERO,
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(50_000),
        is_shield: Fr::ZERO,
    };
    let tx = prover
        .build_transfer(&mut rng, &alice, &[], &[], tree.root(), ctx)
        .unwrap();

    let h1 = MixNodeIdentity::generate(&mut rng, "http://127.0.0.1:7001".to_string());
    let h2 = MixNodeIdentity::generate(&mut rng, "http://127.0.0.1:7002".to_string());
    let h3 = MixNodeIdentity::generate(&mut rng, "http://127.0.0.1:7003".to_string());
    let mut d1 = h1.descriptor();
    let mut d2 = h2.descriptor();
    let mut d3 = h3.descriptor();
    d1.vk_sha256 = "aa".repeat(32);
    d2.vk_sha256 = "aa".repeat(32);
    d3.vk_sha256 = "aa".repeat(32);
    let descs = vec![d1.clone(), d2.clone(), d3.clone()];

    // Single hop rejected.
    assert!(build_onion_packet(&mut rng, &descs[..1], &tx.envelope).is_err());

    // Multi-operator diversity enforcement checks.
    assert!(validate_route_diversity(&descs, RouteDiversityPolicy::StrictMultiOperator).is_err());
    assert!(validate_route_diversity(&descs, RouteDiversityPolicy::AllowLocalTest).is_ok());
    let mut dup_op = descs.clone();
    dup_op[1].operator_id = dup_op[0].operator_id.clone();
    assert!(validate_route_diversity(&dup_op, RouteDiversityPolicy::AllowLocalTest).is_err());
    let mut bad_vk = descs.clone();
    bad_vk[2].vk_sha256 = "bb".repeat(32);
    assert!(validate_route_diversity(&bad_vk, RouteDiversityPolicy::AllowLocalTest).is_err());
    let mut https_descs = descs.clone();
    https_descs[0].endpoint_url = "https://pop1.example.net".to_string();
    https_descs[1].endpoint_url = "https://pop2.example.net".to_string();
    https_descs[2].endpoint_url = "https://pop3.example.net".to_string();
    assert!(
        validate_route_diversity(&https_descs, RouteDiversityPolicy::StrictMultiOperator).is_ok()
    );
    let mut same_host = https_descs.clone();
    same_host[1].endpoint_url = "https://pop1.example.net:6882".to_string();
    assert!(
        validate_route_diversity(&same_host, RouteDiversityPolicy::StrictMultiOperator).is_err()
    );

    // 3-hop real onion peel end-to-end.
    let pkt1 = build_onion_packet(&mut rng, &descs, &tx.envelope).unwrap();
    assert_eq!(pkt1.as_bytes().len(), ONION_PACKET_BYTES);
    // Outer hop tag must be randomized (never cleartext 0/1/2) and inner length must be masked.
    assert_ne!(&pkt1.bytes[8..12], &0u32.to_le_bytes());
    let hdr_len = pipe_privacy_ring::onion::ONION_HEADER_BYTES;
    let raw_len_prefix = u32::from_le_bytes(pkt1.bytes[hdr_len..hdr_len + 4].try_into().unwrap());
    assert!(
        raw_len_prefix > pipe_privacy_ring::onion::ONION_CIPHERTEXT_BYTES as u32
            || raw_len_prefix < 4096,
        "expected masked length prefix, got {raw_len_prefix}"
    );
    let mut bad = pkt1.clone();
    bad.bytes[ONION_PACKET_BYTES - 1] ^= 0x01;
    assert!(peel_onion_layer(&mut rng, &h1, &bad).is_err());

    let pkt2 = match peel_onion_layer(&mut rng, &h1, &pkt1).unwrap() {
        OnionAction::Forward {
            next_hop_url,
            next_packet,
        } => {
            assert_eq!(next_hop_url, "http://127.0.0.1:7002");
            next_packet
        }
        _ => panic!("expected Forward from hop 1"),
    };
    let pkt2_rt = OnionMixPacket::from_bytes(pkt2.as_bytes()).unwrap();
    let pkt3 = match peel_onion_layer(&mut rng, &h2, &pkt2_rt).unwrap() {
        OnionAction::Forward {
            next_hop_url,
            next_packet,
        } => {
            assert_eq!(next_hop_url, "http://127.0.0.1:7003");
            next_packet
        }
        _ => panic!("expected Forward from hop 2"),
    };
    match peel_onion_layer(&mut rng, &h3, &pkt3).unwrap() {
        OnionAction::ExitSubmit {
            envelope,
            total_hops,
        } => {
            assert_eq!(total_hops, 3);
            assert_eq!(*envelope, tx.envelope);
        }
        _ => panic!("expected ExitSubmit from hop 3"),
    }

    // Active cover onion packet peels identically to `DropCover`.
    let cov1 =
        build_cover_onion_packet(&mut rng, &descs, RouteDiversityPolicy::AllowLocalTest).unwrap();
    assert_eq!(cov1.as_bytes().len(), ONION_PACKET_BYTES);
    let cov2 = match peel_onion_layer(&mut rng, &h1, &cov1).unwrap() {
        OnionAction::Forward { next_packet, .. } => next_packet,
        _ => panic!("expected Forward for cover hop 1"),
    };
    let cov3 = match peel_onion_layer(&mut rng, &h2, &cov2).unwrap() {
        OnionAction::Forward { next_packet, .. } => next_packet,
        _ => panic!("expected Forward for cover hop 2"),
    };
    match peel_onion_layer(&mut rng, &h3, &cov3).unwrap() {
        OnionAction::DropCover { total_hops } => assert_eq!(total_hops, 3),
        _ => panic!("expected DropCover at exit hop"),
    }

    // Jitter batcher pads & shuffles.
    let mut batcher = MixJitterBatcher::new(MixJitterConfig {
        min_jitter_ms: 100,
        max_jitter_ms: 500,
        target_batch_size: 4,
    });
    batcher.enqueue(&mut rng, 1_000, tx.envelope.clone());
    assert!(batcher.flush_ready(&mut rng, 1_050, true).is_empty());
    assert_eq!(batcher.flush_ready(&mut rng, 2_000, true).len(), 4);
}

#[test]
fn test_13_lean_compiled_sbpf_preverifier_and_pipeenc2_store() {
    let mut rng = StdRng::seed_from_u64(55);
    let (prover, tree, roots) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::ZERO,
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(5_000),
        is_shield: Fr::ZERO,
    };
    let tx = prover
        .build_transfer(&mut rng, &alice, &[], &[], tree.root(), ctx)
        .unwrap();

    let pre = EdgeSbpfPreVerifier::new(RING_ID, prover.vk.clone()).unwrap();
    let ok = pre
        .preverify(&roots, &|_| false, 100, tx.envelope.as_bytes())
        .unwrap();
    assert_eq!(ok.tx_binding_hash, tx.tx_binding_hash.to_be_bytes());
    assert!(ok.sbpf_cu_used > 0);

    let mut bad_env = tx.envelope.bytes;
    bad_env[0] = b'X';
    assert!(pre.preverify(&roots, &|_| false, 100, &bad_env).is_err());

    let ct = encrypt_pipeenc2(b"shielded-secret-state", "correct-horse").unwrap();
    assert_eq!(&ct[0..8], b"PIPEENC2");
    assert_eq!(ct[8], 2);
    assert_eq!(
        &decrypt_pipeenc2(&ct, "correct-horse").unwrap()[..],
        b"shielded-secret-state"
    );
    assert!(decrypt_pipeenc2(&ct, "wrong-password").is_err());
    assert!(decrypt_pipeenc2(&ct[..ct.len() - 1], "correct-horse").is_err());
    let mut ext = ct.clone();
    ext.push(0);
    assert!(decrypt_pipeenc2(&ext, "correct-horse").is_err());
    let mut v1 = ct.clone();
    v1[8] = 1;
    assert!(decrypt_pipeenc2(&v1, "correct-horse").is_err());

    let tmp = tempfile::tempdir().unwrap();
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let wallet = ShieldedWalletState::new(seed, RING_ID);
    let path = wallet.save_encrypted(tmp.path(), "pw-12345").unwrap();
    assert!(path.exists());
    let loaded = ShieldedWalletState::load_encrypted(tmp.path(), "pw-12345").unwrap();
    assert_eq!(loaded.master_seed().unwrap(), seed);
    assert!(PaddedProofEnvelope::from_bytes(&bad_env).is_none());
}

#[test]
fn test_14_eip197_ark_groth16_parity_and_tamper_rejection() {
    use ark_bn254::Bn254;
    use ark_groth16::{prepare_verifying_key, Groth16, Proof};
    let mut rng = StdRng::seed_from_u64(1414);
    let (prover, tree, _) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: Fr::ZERO,
        public_delta_amount: Fr::from_u64(128),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(9_000),
        is_shield: Fr::ONE,
    };
    let tx = prover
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
            tree.root(),
            ctx,
        )
        .unwrap();

    let mut pub_be = Vec::with_capacity(11);
    pub_be.push(tx.instruction.merkle_root);
    pub_be.push(tx.instruction.ring_program_id_fp);
    pub_be.push(tx.instruction.tx_binding_hash);
    pub_be.extend_from_slice(&tx.instruction.nullifiers);
    pub_be.extend_from_slice(&tx.instruction.out_commitments);

    // 1. Verify via our EIP-197 no_std verifier (`ArkBn254Backend`).
    assert!(
        verify_groth16_proof(&ArkBn254Backend, &prover.vk, &tx.instruction.proof, &pub_be).is_ok()
    );

    // 2. Verify the exact same EIP-197 proof & VK via native `ark_groth16::Groth16::verify_proof`.
    let ark_vk = vk_from_wire(&prover.vk).unwrap();
    let pvk = prepare_verifying_key(&ark_vk);
    let ark_proof = Proof::<Bn254> {
        a: g1_from_eip197(&tx.instruction.proof.a).unwrap(),
        b: g2_from_eip197(&tx.instruction.proof.b).unwrap(),
        c: g1_from_eip197(&tx.instruction.proof.c).unwrap(),
    };
    let pub_ark: Vec<_> = pub_be
        .iter()
        .map(|b| fr_to_ark(Fr::from_be_bytes_canonical(b).unwrap()))
        .collect();
    assert!(Groth16::<Bn254>::verify_proof(&pvk, &ark_proof, &pub_ark).unwrap());

    // 3. Flipping 1 byte of a public input MUST fail real BN254 pairing check.
    let mut bad_pub = pub_be.clone();
    bad_pub[6][31] ^= 1;
    assert!(verify_groth16_proof(
        &ArkBn254Backend,
        &prover.vk,
        &tx.instruction.proof,
        &bad_pub
    )
    .is_err());
}

#[test]
fn test_15_phase2_ceremony_signatures_persistence_and_tamper_detection() {
    let mut rng = StdRng::seed_from_u64(1515);
    let mut bundle = init_ceremony(&mut rng, "genesis-node").unwrap();
    let ed_key = SigningKey::from_bytes(&[0x41u8; 32]);
    let pq_seed = [0x42u8; 32];
    contribute_phase2(
        &mut bundle,
        &mut rng,
        "alice",
        Some((&ed_key, Some(&pq_seed))),
    )
    .unwrap();
    contribute_phase2(&mut bundle, &mut rng, "bob", None).unwrap();
    assert_eq!(bundle.transcript.contributions.len(), 3);
    assert_eq!(bundle.transcript.num_public_inputs, 11);

    let dir = tempfile::tempdir().unwrap();
    bundle.save_to_dir(dir.path()).unwrap();
    let reloaded = CeremonyKeyBundle::load_from_dir(dir.path()).unwrap();
    assert_eq!(reloaded.vk_sha256, bundle.vk_sha256);

    // Proof generated with final Phase-2 key MUST verify against reloaded VK.
    let prover = ClientProver::new_with_ceremony(
        RING_ID,
        Arc::new(reloaded.pk.clone()),
        reloaded.vk.clone(),
        DenominationPolicy::Unrestricted,
    );
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let tree = MerkleTree::new();
    let tx = prover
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
                public_delta_asset: asset,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ZERO,
            },
        )
        .unwrap();
    let mut roots = MerkleRootRingBuffer::default();
    roots.initialize(tree.root().to_be_bytes());
    assert!(verify_shielded_transfer(
        &ArkBn254Backend,
        &reloaded.vk,
        &ring_fp_be(),
        &roots,
        &|_| false,
        10,
        &tx.instruction,
    )
    .is_ok());

    // Tampered transcript contribution MUST fail pairing verification.
    let mut bad_tx = reloaded.transcript.clone();
    bad_tx.contributions[1].r_g1_eip197_hex = bad_tx.contributions[2].r_g1_eip197_hex.clone();
    assert!(verify_ceremony_transcript(&bad_tx, &reloaded.vk).is_err());

    // Stripping signature or pubkey from a signed contribution MUST fail verification.
    let mut stripped_pok = reloaded.transcript.clone();
    stripped_pok.contributions[1].r_pok = None;
    assert!(verify_ceremony_transcript(&stripped_pok, &reloaded.vk).is_err());
    let mut stripped_sig = reloaded.transcript.clone();
    stripped_sig.contributions[1].ed25519_sig_hex = None;
    assert!(verify_ceremony_transcript(&stripped_sig, &reloaded.vk).is_err());
    let mut stripped_pk = reloaded.transcript.clone();
    stripped_pk.contributions[1].ed25519_pubkey_hex = None;
    stripped_pk.contributions[1].ed25519_sig_hex = None;
    assert!(verify_ceremony_transcript(&stripped_pk, &reloaded.vk).is_err());
    let mut stripped_pq = reloaded.transcript.clone();
    stripped_pq.contributions[1].mldsa65_sig_hex = None;
    assert!(verify_ceremony_transcript(&stripped_pq, &reloaded.vk).is_err());

    // Single-party `init_ceremony` (no Phase-1 PTAU) MUST be rejected for production.
    let srs = {
        use pipe_privacy_ring::ceremony::init_phase1_ptau;
        init_phase1_ptau(2, &mut rng, "p1", None).unwrap().0
    };
    let refused = pipe_privacy_ring::ceremony::verify_ceremony_for_production(&reloaded, &srs, 1);
    let refused = refused.unwrap_err().to_string();
    assert!(refused.contains("another Phase-1"), "{refused}");

    // Swapping pk.ark from another ceremony MUST fail `load_from_dir` and `verify_pk_matches_vk`.
    let dev = devnet_ceremony_bundle();
    assert!(pipe_privacy_ring::ceremony::verify_pk_matches_vk(&dev.pk, &reloaded.vk).is_err());
    let bad_dir = tempfile::tempdir().unwrap();
    bundle.save_to_dir(bad_dir.path()).unwrap();
    let mut dev_pk_bytes = Vec::new();
    ark_serialize::CanonicalSerialize::serialize_compressed(&dev.pk, &mut dev_pk_bytes).unwrap();
    std::fs::write(
        bad_dir
            .path()
            .join(pipe_privacy_ring::ceremony::PK_FILE_NAME),
        &dev_pk_bytes,
    )
    .unwrap();
    assert!(CeremonyKeyBundle::load_from_dir(bad_dir.path()).is_err());

    // Devnet bundle always verifies cleanly and matches the embedded lightweight VK.
    assert!(verify_ceremony_transcript(&dev.transcript, &dev.vk).is_ok());
    assert_eq!(devnet_verifying_key(), &dev.vk);
    assert_eq!(devnet_verifying_key().hash(), dev.vk.hash());
}

#[test]
fn test_23_phase1_ptau_to_phase2_real_groth16_production_ceremony() {
    use ark_bn254::Fr as ArkFr;
    use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
    use pipe_privacy_ring::ceremony::{
        contribute_phase1_ptau, contribute_phase2, init_phase1_ptau,
        init_phase2_from_ptau_for_circuit, verify_ceremony_for_production_with_circuit,
        verify_phase1_transcript, PowersOfTauSrs,
    };

    // Simple non-trivial R1CS circuit: x * y = z (public input z, private witnesses x, y).
    #[derive(Clone)]
    struct MulCircuit {
        x: Option<ArkFr>,
        y: Option<ArkFr>,
        z: Option<ArkFr>,
    }
    impl ConstraintSynthesizer<ArkFr> for MulCircuit {
        fn generate_constraints(
            self,
            cs: ConstraintSystemRef<ArkFr>,
        ) -> Result<(), SynthesisError> {
            let x = cs.new_witness_variable(|| self.x.ok_or(SynthesisError::AssignmentMissing))?;
            let y = cs.new_witness_variable(|| self.y.ok_or(SynthesisError::AssignmentMissing))?;
            let z = cs.new_input_variable(|| self.z.ok_or(SynthesisError::AssignmentMissing))?;
            cs.enforce_r1cs_constraint(
                || ark_relations::gr1cs::LinearCombination(vec![(ArkFr::from(1u64), x)]),
                || ark_relations::gr1cs::LinearCombination(vec![(ArkFr::from(1u64), y)]),
                || ark_relations::gr1cs::LinearCombination(vec![(ArkFr::from(1u64), z)]),
            )
        }
    }

    let mut rng = StdRng::seed_from_u64(2323);
    let ed_a = SigningKey::from_bytes(&[0x61u8; 32]);
    let pq_a = [0x62u8; 32];
    let ed_b = SigningKey::from_bytes(&[0x63u8; 32]);
    let pq_b = [0x64u8; 32];

    // 2-party Phase-1 Powers-of-Tau ceremony (power = 4 => domain up to 16).
    let (mut srs, mut p1_tx) =
        init_phase1_ptau(4, &mut rng, "p1-alice", Some((&ed_a, Some(&pq_a)))).unwrap();
    contribute_phase1_ptau(
        &mut srs,
        &mut p1_tx,
        &mut rng,
        "p1-bob",
        Some((&ed_b, Some(&pq_b))),
    )
    .unwrap();
    verify_phase1_transcript(&p1_tx, &srs).unwrap();

    // Persist and reload PTAU SRS (verifies compressed subgroup checks + pairings).
    let dir = tempfile::tempdir().unwrap();
    let ptau_path = dir.path().join("phase1.ptau");
    srs.save_to_file(&ptau_path).unwrap();
    let reloaded_srs = PowersOfTauSrs::load_from_file(&ptau_path).unwrap();
    assert_eq!(reloaded_srs.sha256(), srs.sha256());

    // Specialize Phase-1 SRS into Phase-2 Groth16 keys WITHOUT touching (τ, α, β).
    let mut bundle = init_phase2_from_ptau_for_circuit(
        MulCircuit {
            x: None,
            y: None,
            z: None,
        },
        "mul-test-v1",
        &reloaded_srs,
        "phase1.ptau",
        &mut rng,
        "p2-alice",
        Some((&ed_a, Some(&pq_a))),
    )
    .unwrap();
    contribute_phase2(&mut bundle, &mut rng, "p2-bob", Some((&ed_b, Some(&pq_b)))).unwrap();
    let empty = MulCircuit {
        x: None,
        y: None,
        z: None,
    };
    let verify = |bundle: &CeremonyKeyBundle, srs: &PowersOfTauSrs, least| {
        let circuit = empty.clone();
        verify_ceremony_for_production_with_circuit(bundle, circuit, "mul-test-v1", srs, least)
            .map_err(|e| e.to_string())
    };
    verify(&bundle, &srs, 2).unwrap();
    assert!(verify(&bundle, &srs, 3)
        .unwrap_err()
        .contains("insufficient"));

    // Somebody starts the ceremony from secrets of their own, but names the agreed file. The
    // others contribute honestly. Those secrets would be enough to forge proofs.
    let (own_srs, _) = init_phase1_ptau(4, &mut rng, "p1-mallory", None).unwrap();
    let ed_m = SigningKey::from_bytes(&[0x65u8; 32]);
    let mallory: Option<(&SigningKey, Option<&[u8; 32]>)> = Some((&ed_m, Some(&pq_a)));
    let mut forged = init_phase2_from_ptau_for_circuit(
        empty.clone(),
        "mul-test-v1",
        &own_srs,
        "phase1.ptau",
        &mut rng,
        "p2-mallory",
        mallory,
    )
    .unwrap();
    contribute_phase2(&mut forged, &mut rng, "p2-bob", Some((&ed_b, Some(&pq_b)))).unwrap();
    verify(&forged, &own_srs, 2).unwrap();
    let honest_looking = bundle.transcript.clone();
    assert!(verify(&forged, &srs, 2)
        .unwrap_err()
        .contains("another Phase-1"));
    forged.transcript.phase1_ptau_sha256 = honest_looking.phase1_ptau_sha256.clone();
    assert!(verify(&forged, &srs, 2).unwrap_err().contains("start from"));
    // Even a transcript that names it everywhere does not help: the key itself is compared.
    let mut swapped = forged;
    swapped.pk.vk.delta_g2 = bundle.pk.vk.delta_g2;
    swapped.pk.delta_g1 = bundle.pk.delta_g1;
    swapped.pk.beta_g1 = bundle.pk.beta_g1;
    swapped.pk.vk.beta_g2 = bundle.pk.vk.beta_g2;
    swapped.vk = pipe_privacy_ring::groth16::vk_to_wire(&swapped.pk.vk);
    swapped.vk_sha256 = hex::encode(swapped.vk.hash());
    swapped.transcript = honest_looking;
    swapped.transcript.vk_sha256 = swapped.vk_sha256.clone();
    assert!(verify(&swapped, &srs, 2)
        .unwrap_err()
        .contains("not made from"));

    // A wrong point among those divided by delta, and one participant counted twice.
    let rebuild = |b: &CeremonyKeyBundle| CeremonyKeyBundle {
        pk: b.pk.clone(),
        vk: b.vk.clone(),
        vk_sha256: b.vk_sha256.clone(),
        transcript: b.transcript.clone(),
    };
    let mut bent = rebuild(&bundle);
    bent.pk.h_query[1] = bent.pk.h_query[0];
    assert!(verify(&bent, &srs, 2).unwrap_err().contains("h or l"));
    let mut twice = rebuild(&bundle);
    contribute_phase2(&mut twice, &mut rng, "p2-carol", Some((&ed_b, Some(&pq_b)))).unwrap();
    assert!(verify(&twice, &srs, 3).unwrap_err().contains("same key"));

    // Real BN254 Groth16 proof generated from PTAU-specialized pk MUST verify on ArkBn254Backend!
    use ark_snark::SNARK as _;
    let proof = ark_groth16::Groth16::<ark_bn254::Bn254>::prove(
        &bundle.pk,
        MulCircuit {
            x: Some(ArkFr::from(7u64)),
            y: Some(ArkFr::from(11u64)),
            z: Some(ArkFr::from(77u64)),
        },
        &mut rng,
    )
    .unwrap();
    let wire_proof = pipe_privacy_ring::groth16::proof_to_bytes(&proof);
    let pub_ok = [Fr::from_u64(77).to_be_bytes()];
    pipe_privacy_ring::verifier::verify_groth16_proof(
        &ArkBn254Backend,
        &bundle.vk,
        &wire_proof,
        &pub_ok,
    )
    .unwrap();
    let pub_bad = [Fr::from_u64(78).to_be_bytes()];
    assert!(pipe_privacy_ring::verifier::verify_groth16_proof(
        &ArkBn254Backend,
        &bundle.vk,
        &wire_proof,
        &pub_bad,
    )
    .is_err());

    // Tampered Phase-1 alpha transition MUST be rejected by `verify_phase1_transcript`
    // even when the forged SRS still satisfies internal `verify_pairings()`.
    let mut evil_srs = srs.clone();
    let evil_alpha = ArkFr::from(9999u64);
    evil_srs.alpha_tau_g1 = evil_srs
        .tau_g1
        .iter()
        .take(1usize << evil_srs.power)
        .map(|p| ark_ec::CurveGroup::into_affine(ark_bn254::G1Projective::from(*p) * evil_alpha))
        .collect();
    evil_srs.verify_pairings().unwrap();
    assert!(verify_phase1_transcript(&p1_tx, &evil_srs).is_err());

    // Tampered Phase-1 Schnorr PoK MUST fail verification.
    let mut bad_p1 = p1_tx.clone();
    bad_p1.contributions[1].alpha_pok = bad_p1.contributions[1].tau_pok.clone();
    assert!(verify_phase1_transcript(&bad_p1, &srs).is_err());

    // Non-BN254 prime in Hermez `.ptau` header MUST be rejected.
    let mut fake_ptau = Vec::new();
    fake_ptau.extend_from_slice(b"ptau");
    fake_ptau.extend_from_slice(&1u32.to_le_bytes()); // version 1
    fake_ptau.extend_from_slice(&1u32.to_le_bytes()); // 1 section
    fake_ptau.extend_from_slice(&1u32.to_le_bytes()); // header section id
    fake_ptau.extend_from_slice(&(44u64).to_le_bytes()); // section size
    fake_ptau.extend_from_slice(&32u32.to_le_bytes()); // n8 = 32
    fake_ptau.extend_from_slice(&[0x11u8; 32]); // WRONG prime (not BN254 Fq)
    fake_ptau.extend_from_slice(&4u32.to_le_bytes()); // power
    fake_ptau.extend_from_slice(&4u32.to_le_bytes()); // ceremony power
    assert!(PowersOfTauSrs::from_hermez_ptau_bytes(&fake_ptau, 4).is_err());
}

#[test]
fn test_16_compact_solana_l1_wire_tx_mtu_and_signature() {
    let mut rng = StdRng::seed_from_u64(1616);
    let (prover, tree, _) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);
    let tx = prover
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
                public_delta_asset: asset,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ZERO,
            },
        )
        .unwrap();

    let fee_payer = SigningKey::from_bytes(&[0x77u8; 32]);
    let blockhash = [0x88u8; 32];
    let wire = build_transact_solana_tx(
        &fee_payer,
        blockhash,
        RING_ID,
        [0x11u8; 32],
        400_000,
        1_000,
        &tx.instruction,
    )
    .unwrap();
    assert!(
        wire.len() <= SOLANA_WIRE_MAX_BYTES,
        "Transact tx {} bytes exceeds 1232 MTU",
        wire.len()
    );
    assert_eq!(wire[0], 1);
    let sig = Signature::from_bytes(wire[1..65].try_into().unwrap());
    fee_payer.verifying_key().verify(&wire[65..], &sig).unwrap();

    let notes_raw: [[u8; 236]; 4] = core::array::from_fn(|i| tx.encrypted_notes[i].to_bytes());
    check_note_publication(1, notes_raw.concat());

    // Verify 14-account TransactVault + setup txs fit within 1232 B and round-trip Ed25519 decoding.
    let vault_wire = pipe_privacy_ring::solana_l1::build_transact_vault_solana_tx(
        &fee_payer,
        blockhash,
        RING_ID,
        &pipe_privacy_ring::solana_l1::TransactVaultAccounts {
            mint: MINT_A,
            token_program: pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID,
            vault_token_account: [0x21u8; 32],
            user_token_account: [0x22u8; 32],
            relayer_token_account: Some([0x23u8; 32]),
        },
        400_000,
        1_000,
        &tx.instruction,
    )
    .unwrap();
    assert!(
        vault_wire.len() <= SOLANA_WIRE_MAX_BYTES,
        "14-account TransactVault tx {} bytes exceeds 1232 MTU",
        vault_wire.len()
    );
    let dec_vault = pipe_privacy_ring::solana_l1::decode_legacy_solana_tx(&vault_wire).unwrap();
    assert_eq!(dec_vault.instructions.len(), 3);
    assert_eq!(dec_vault.instructions[2].accounts.len(), 14);
    assert_eq!(
        dec_vault.instructions[2].data[0],
        pipe_privacy_ring::solana_l1::IX_TAG_TRANSACT_VAULT
    );

    let expand_wire = pipe_privacy_ring::solana_l1::build_expand_root_buffer_solana_tx(
        &fee_payer, blockhash, RING_ID,
    )
    .unwrap();
    assert!(expand_wire.len() <= SOLANA_WIRE_MAX_BYTES);
    let init_wire = pipe_privacy_ring::solana_l1::build_initialize_solana_tx(
        &fee_payer,
        blockhash,
        RING_ID,
        [0x33u8; 32],
        fee_payer.verifying_key().to_bytes(),
        100,
        DenominationPolicy::PowerOfTwo as u8,
    )
    .unwrap();
    assert!(init_wire.len() <= SOLANA_WIRE_MAX_BYTES);
    let vk_txs = pipe_privacy_ring::solana_l1::build_upload_vk_chunk_solana_txs(
        &fee_payer,
        blockhash,
        RING_ID,
        pipe_privacy_ring::ceremony::devnet_verifying_key(),
    )
    .unwrap();
    assert_eq!(vk_txs.len(), 2);
    for w in &vk_txs {
        assert!(w.len() <= SOLANA_WIRE_MAX_BYTES);
        pipe_privacy_ring::solana_l1::decode_legacy_solana_tx(w).unwrap();
    }
    let init_vault_wire = pipe_privacy_ring::solana_l1::build_initialize_vault_solana_tx(
        &fee_payer,
        blockhash,
        RING_ID,
        MINT_A,
        [0x21u8; 32],
        pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID,
        false,
        &DepositLimits::default(),
    )
    .unwrap();
    assert!(init_vault_wire.len() <= SOLANA_WIRE_MAX_BYTES);
    pipe_privacy_ring::solana_l1::decode_legacy_solana_tx(&init_vault_wire).unwrap();

    // Verify in-slice MerkleRootRingBuffer matches struct implementation bit-for-bit.
    let mut buf_struct = MerkleRootRingBuffer::default();
    buf_struct.initialize([0x01u8; 32]);
    let mut buf_slice = vec![0u8; MerkleRootRingBuffer::SERIALIZED_LEN];
    MerkleRootRingBuffer::init_in_slice(&mut buf_slice, [0x01u8; 32]).unwrap();
    assert!(MerkleRootRingBuffer::contains_root_in_slice(&buf_slice, &[0x01u8; 32]).unwrap());
    assert!(!MerkleRootRingBuffer::contains_root_in_slice(&buf_slice, &[0u8; 32]).unwrap());
    for i in 1u32..1030 {
        let mut r = [0u8; 32];
        r[28..32].copy_from_slice(&i.to_be_bytes());
        buf_struct.push_root(r);
        MerkleRootRingBuffer::push_root_in_slice(&mut buf_slice, r).unwrap();
    }
    let mut evicted = [0u8; 32];
    evicted[28..32].copy_from_slice(&1u32.to_be_bytes());
    assert!(!buf_struct.contains_root(&evicted));
    assert!(!MerkleRootRingBuffer::contains_root_in_slice(&buf_slice, &evicted).unwrap());
    let mut retained = [0u8; 32];
    retained[28..32].copy_from_slice(&1029u32.to_be_bytes());
    assert!(buf_struct.contains_root(&retained));
    assert!(MerkleRootRingBuffer::contains_root_in_slice(&buf_slice, &retained).unwrap());
}

#[test]
fn test_17_constant_time_and_side_channel_regression() {
    let mut rng = StdRng::seed_from_u64(1717);
    let alice = ShieldedKeypair::generate(&mut rng);
    let bob = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);

    // 1. Canonical boundary checks across zero, max-valid, modulus, and all-ones.
    assert!(is_canonical_fr_be(&[0u8; 32]));
    assert!(!is_canonical_fr_be(&FR_MODULUS_BE));
    assert!(!is_canonical_fr_be(&[0xffu8; 32]));
    assert!(is_canonical_fq_be(&[0u8; 32]));
    assert!(!is_canonical_fq_be(&FQ_MODULUS_BE));
    assert!(!is_canonical_fq_be(&[0xffu8; 32]));

    // 1b. Branchless Fr arithmetic identities (sub, neg, inv, inv_or_zero, pow_limbs, neg_fq_be).
    let a = Fr::from_u64(12_345);
    let b = Fr::from_u64(67_890);
    assert_eq!(a.sub(b).add(b), a);
    assert_eq!((a - b) + b, a);
    assert_eq!(Fr::ZERO.neg(), Fr::ZERO);
    assert_eq!(a.add(a.neg()), Fr::ZERO);
    assert_eq!(a + (-a), Fr::ZERO);
    assert_eq!(Fr::ZERO.inv(), None);
    assert_eq!(Fr::ZERO.inv_or_zero(), Fr::ZERO);
    assert_eq!(a.mul(a.inv().unwrap()), Fr::ONE);
    assert_eq!(a.pow_limbs([7, 0, 0, 0]), a.pow_u64(7));
    assert_eq!(
        pipe_privacy_ring::field::neg_fq_be(&[0u8; 32]),
        Some([0u8; 32])
    );
    let mut one_fq = [0u8; 32];
    one_fq[31] = 1;
    let neg_one_fq = pipe_privacy_ring::field::neg_fq_be(&one_fq).unwrap();
    assert_eq!(
        pipe_privacy_ring::field::neg_fq_be(&neg_one_fq),
        Some(one_fq)
    );
    assert_eq!(pipe_privacy_ring::field::neg_fq_be(&FQ_MODULUS_BE), None);

    // 2. Uniform 64-note bucket scanning visits every slot without early return.
    let mut candidates = Vec::with_capacity(64);
    for i in 0..64u64 {
        let recipient = if i == 0 || i == 63 { &alice } else { &bob };
        let (u, payload) = encrypt_note(
            &mut rng,
            &recipient.viewing_pk,
            recipient.owner_pk_hash,
            asset,
            Fr::from_u64(i + 1),
            Fr::from_u64(1000 + i),
            &RING_ID,
            pubkey_to_fr(&RING_ID),
            [0u8; NOTE_MEMO_LEN],
        );
        candidates.push((i, payload, utxo_hash(&u)));
    }
    let found = pipe_privacy_ring::encryption::trial_decrypt_bucket_uniform(
        &alice.viewing_sk,
        &RING_ID,
        &candidates,
    );
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].0, 0);
    assert_eq!(found[1].0, 63);

    // 3. Welch's t-test timing-distribution check on constant-time 1024-root ring buffer scan
    //    and branchless `is_canonical_fr_be`.
    let mut ring_buf = MerkleRootRingBuffer::default();
    let first_root = [0x01u8; 32];
    ring_buf.initialize(first_root);
    for i in 1..1024u32 {
        let mut r = [0u8; 32];
        r[0..4].copy_from_slice(&(i + 1).to_be_bytes());
        ring_buf.push_root(r);
    }
    let last_root = {
        let mut r = [0u8; 32];
        r[0..4].copy_from_slice(&1024u32.to_be_bytes());
        r
    };
    let miss_root = [0xeeu8; 32];
    assert!(ring_buf.contains_root(&first_root));
    assert!(ring_buf.contains_root(&last_root));
    assert!(!ring_buf.contains_root(&miss_root));

    let welch_t = |a: &[f64], b: &[f64]| -> f64 {
        let mean = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
        let var = |xs: &[f64], m: f64| {
            xs.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (xs.len() as f64 - 1.0)
        };
        let ma = mean(a);
        let mb = mean(b);
        let va = var(a, ma);
        let vb = var(b, mb);
        let denom = ((va / a.len() as f64) + (vb / b.len() as f64)).sqrt();
        if denom == 0.0 {
            0.0
        } else {
            (ma - mb).abs() / denom
        }
    };
    let n_trials = 60usize;
    let inner_reps = 32usize;
    let mut s_hit = Vec::with_capacity(n_trials);
    let mut s_miss = Vec::with_capacity(n_trials);
    for _ in 0..8 {
        std::hint::black_box(ring_buf.contains_root(&first_root));
        std::hint::black_box(ring_buf.contains_root(&miss_root));
    }
    for i in 0..n_trials {
        let t0 = std::time::Instant::now();
        let mut acc = 0usize;
        for _ in 0..inner_reps {
            acc += usize::from(std::hint::black_box(ring_buf.contains_root(&first_root)));
        }
        std::hint::black_box(acc);
        let d_hit = t0.elapsed().as_nanos() as f64;
        let t1 = std::time::Instant::now();
        let mut acc2 = 0usize;
        for _ in 0..inner_reps {
            acc2 += usize::from(std::hint::black_box(ring_buf.contains_root(&miss_root)));
        }
        std::hint::black_box(acc2);
        let d_miss = t1.elapsed().as_nanos() as f64;
        if i % 2 == 0 {
            s_hit.push(d_hit);
            s_miss.push(d_miss);
        } else {
            s_miss.push(d_miss);
            s_hit.push(d_hit);
        }
    }
    let t_stat = welch_t(&s_hit, &s_miss);
    assert!(
        t_stat < 12.0,
        "contains_root Welch |t| too high: t={t_stat:.2}"
    );
    // Verify branchless `lt_be_32` exact ordering around modulus boundary.
    let mut max_valid = FR_MODULUS_BE;
    max_valid[31] -= 1;
    assert!(is_canonical_fr_be(&max_valid));
    assert!(!is_canonical_fr_be(&FR_MODULUS_BE));
    assert!(Fr::from_be_bytes_canonical(&max_valid).is_some());
    assert!(Fr::from_be_bytes_canonical(&FR_MODULUS_BE).is_none());
}

#[test]
fn test_18_wallet_restore_link_or_wait_and_expiry_bounds() {
    use pipe_privacy_ring::store::{
        PendingSpend, ShieldedWalletState, DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        DEFAULT_RESTORE_WAIT_SLOTS,
    };

    let seed = [0x42u8; 32];
    let mut restored =
        ShieldedWalletState::restore_from_seed(seed, RING_ID, 500, DEFAULT_RESTORE_WAIT_SLOTS);
    assert_eq!(restored.restored_at_slot, Some(500));
    let until = 500 + DEFAULT_RESTORE_WAIT_SLOTS;
    assert_eq!(restored.restore_wait_until_slot, until);
    assert_eq!(restored.check_restore_wait_guard(500), Err(until - 500));
    assert_eq!(restored.check_restore_wait_guard(until - 1), Err(1));
    assert_eq!(restored.check_restore_wait_guard(until), Ok(()));

    // Pending spend locks nullifier while active and unlocks when expired unmined.
    let mut nf_note = pipe_privacy_ring::store::StoredNote {
        leaf_index: 0,
        mint_hex: String::new(),
        owner_pk_hash_hex: String::new(),
        asset_hex: "cc".repeat(32),
        amount: 64,
        blinding_hex: String::new(),
        ring_program_id_hex: String::new(),
        epk_x_hex: String::new(),
        epk_y_hex: String::new(),
        ciphertext_hash_hex: String::new(),
        commitment_hex: String::new(),
        nullifier_hex: "bb".repeat(32),
        spent: false,
        created_at_unix: 0,
        created_slot: 0,
    };
    restored.notes.push(nf_note.clone());
    restored.record_pending_spend(PendingSpend {
        tx_binding_hash_hex: "aa".repeat(32),
        nullifiers_hex: vec!["bb".repeat(32)],
        out_commitments_hex: vec!["dd".repeat(32)],
        expiry_slot: 600,
        submitted_at_unix: 1_700_000_000,
        amount: 64,
        asset_hex: "cc".repeat(32),
    });
    assert!(restored.is_nullifier_pending(&"bb".repeat(32)));
    assert_eq!(restored.balance_for_asset(None), 0);
    restored.reconcile_pending_spends(600);
    assert!(restored.is_nullifier_pending(&"bb".repeat(32)));
    restored.reconcile_pending_spends(601);
    assert!(!restored.is_nullifier_pending(&"bb".repeat(32)));
    // Unmined expired spend becomes spendable again.
    assert_eq!(restored.balance_for_asset(None), 64);
    // Once nullifier lands on-chain, reconcile permanently marks spent = true.
    restored.spent_nullifiers_hex.insert("bb".repeat(32));
    restored.reconcile_pending_spends(602);
    assert!(restored.notes[0].spent);
    assert_eq!(restored.balance_for_asset(None), 0);
    nf_note.spent = true;
    assert!(nf_note.spent);

    // Strict expiry_slot bounds.
    assert!(ShieldedWalletState::validate_expiry_slot(
        100,
        100,
        DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        false
    )
    .is_err());
    assert!(ShieldedWalletState::validate_expiry_slot(
        100,
        100 + DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        false
    )
    .is_ok());
    assert!(ShieldedWalletState::validate_expiry_slot(
        100,
        101 + DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        false
    )
    .is_err());
    assert!(ShieldedWalletState::validate_expiry_slot(
        100,
        5000,
        DEFAULT_MAX_EXPIRY_SLOT_DELTA,
        true
    )
    .is_ok());
}

#[test]
fn test_19_hybrid_mlkem768_x25519_note_encryption_and_prv2_onion() {
    use pipe_privacy_ring::{
        encryption::{
            encrypt_note_hybrid, trial_decrypt_hybrid_bucket_uniform, trial_decrypt_note_hybrid,
        },
        onion::{build_cover_onion_packet_v2, build_onion_packet_v2_with_policy},
        prover::{HybridOutputSpec, PaddedProofEnvelopeV2, RecipientAddress, ShieldedAddressV2},
    };

    let mut rng = StdRng::seed_from_u64(1919);
    let (prover, tree, _) = make_ring_fixture();
    let alice = ShieldedKeypair::generate(&mut rng);
    let bob = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);

    // 1. Address v2 roundtrip (ppriv2...) & unified RecipientAddress decoder.
    let bob_v2 = bob.shielded_address_v2();
    let enc_v2 = bob_v2.encode();
    assert!(enc_v2.starts_with("ppriv2"));
    assert_eq!(ShieldedAddressV2::decode(&enc_v2).unwrap(), bob_v2);
    assert!(matches!(
        RecipientAddress::decode(&enc_v2),
        Some(RecipientAddress::V2(_))
    ));
    assert!(matches!(
        RecipientAddress::decode(&bob.shielded_address().encode()),
        Some(RecipientAddress::V1(_))
    ));

    // 2. Direct parity check: aws-lc-rs ML-KEM-768 encapsulate <-> ml-kem from_seed decapsulate.
    let (utxo, hybrid_note) = encrypt_note_hybrid(
        &mut rng,
        &bob.viewing_pk,
        &bob.viewing_mlkem768_pk,
        bob.owner_pk_hash,
        asset,
        Fr::from_u64(256),
        Fr::from_u64(777),
        &RING_ID,
        pubkey_to_fr(&RING_ID),
        *b"pipe-pq-note-v2!",
    )
    .unwrap();
    let cm = utxo_hash(&utxo);
    let bob_dk = bob.mlkem768_decapsulation_key();
    let (dec_utxo, dec) =
        trial_decrypt_note_hybrid(&bob.viewing_sk, &bob_dk, &RING_ID, &hybrid_note, cm).unwrap();
    assert_eq!(dec_utxo, utxo);
    assert_eq!(dec.amount, Fr::from_u64(256));
    assert_eq!(&dec.memo, b"pipe-pq-note-v2!");
    // Wrong recipient must fail.
    let alice_dk = alice.mlkem768_decapsulation_key();
    assert!(
        trial_decrypt_note_hybrid(&alice.viewing_sk, &alice_dk, &RING_ID, &hybrid_note, cm)
            .is_none()
    );
    // Single-bit flip in ML-KEM-768 ciphertext must fail (authenticated via AAD + KDF + commitment).
    let mut tampered = hybrid_note.clone();
    tampered.mlkem_ct[0] ^= 0x01;
    assert!(trial_decrypt_note_hybrid(&bob.viewing_sk, &bob_dk, &RING_ID, &tampered, cm).is_none());

    let bucket_hits = trial_decrypt_hybrid_bucket_uniform(
        &bob.viewing_sk,
        &bob_dk,
        &RING_ID,
        &[(0, tampered, cm), (1, hybrid_note.clone(), cm)],
    );
    assert_eq!(bucket_hits.len(), 1);
    assert_eq!(bucket_hits[0].0, 1);

    // 3. Full real BN254 Groth16 PRV2 (6656 B) shield wrapped in a 3-hop 16384 B onion packet.
    let tx_v2 = prover
        .build_transfer_hybrid(
            &mut rng,
            &alice,
            &[],
            &[HybridOutputSpec {
                recipient: bob_v2,
                asset,
                amount: 256,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            tree.root(),
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::from_u64(256),
                public_delta_asset: asset,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ONE,
            },
        )
        .unwrap();
    assert_eq!(
        PaddedProofEnvelopeV2::from_bytes(tx_v2.envelope.as_bytes()).unwrap(),
        *tx_v2.envelope
    );

    let h1 = MixNodeIdentity::generate(&mut rng, "https://hop1.example.net".into());
    let h2 = MixNodeIdentity::generate(&mut rng, "https://hop2.example.net".into());
    let h3 = MixNodeIdentity::generate(&mut rng, "https://hop3.example.net".into());
    let descs = vec![h1.descriptor(), h2.descriptor(), h3.descriptor()];
    let onion_v2 = build_onion_packet_v2_with_policy(
        &mut rng,
        &descs,
        &tx_v2.envelope,
        RouteDiversityPolicy::StrictMultiOperator,
    )
    .unwrap();
    assert_eq!(onion_v2.as_bytes().len(), ONION_PACKET_BYTES);

    let a1 = peel_onion_layer(&mut rng, &h1, &onion_v2).unwrap();
    let p2 = match a1 {
        OnionAction::Forward { next_packet, .. } => *next_packet,
        other => panic!("expected Forward, got {other:?}"),
    };
    let a2 = peel_onion_layer(&mut rng, &h2, &p2).unwrap();
    let p3 = match a2 {
        OnionAction::Forward { next_packet, .. } => *next_packet,
        other => panic!("expected Forward, got {other:?}"),
    };
    match peel_onion_layer(&mut rng, &h3, &p3).unwrap() {
        OnionAction::ExitSubmitV2 {
            envelope,
            total_hops,
        } => {
            assert_eq!(total_hops, 3);
            assert_eq!(*envelope, *tx_v2.envelope);
        }
        other => panic!("expected ExitSubmitV2, got {other:?}"),
    }

    // Indistinguishable v2 cover packet fits in the exact same 16384 B frame.
    let cov_v2 =
        build_cover_onion_packet_v2(&mut rng, &descs, RouteDiversityPolicy::StrictMultiOperator)
            .unwrap();
    assert_eq!(cov_v2.as_bytes().len(), ONION_PACKET_BYTES);
    let c2 = match peel_onion_layer(&mut rng, &h1, &cov_v2).unwrap() {
        OnionAction::Forward { next_packet, .. } => *next_packet,
        other => panic!("expected Forward, got {other:?}"),
    };
    let c3 = match peel_onion_layer(&mut rng, &h2, &c2).unwrap() {
        OnionAction::Forward { next_packet, .. } => *next_packet,
        other => panic!("expected Forward, got {other:?}"),
    };
    assert!(matches!(
        peel_onion_layer(&mut rng, &h3, &c3).unwrap(),
        OnionAction::DropCover { total_hops: 3 }
    ));

    let bundle = tx_v2.encrypted_notes.iter().flat_map(|n| n.to_bytes());
    check_note_publication(2, bundle.collect());
}

/// Published notes fit into transactions and come back intact, whatever order they land in and
/// whatever others publish for the same transfer.
fn check_note_publication(note_version: u8, bytes: Vec<u8>) {
    use pipe_privacy_ring::solana_l1::{
        build_publish_notes_solana_txs, decode_legacy_solana_tx, NoteBundle, NoteBundleAssembler,
    };
    let (honest, attacker) = (
        SigningKey::from_bytes(&[0x77; 32]),
        SigningKey::from_bytes(&[0x78; 32]),
    );
    let bundle = NoteBundle {
        first_nullifier: [9; 32],
        note_version,
        bytes,
    };
    let garbage = NoteBundle {
        bytes: vec![0xAA; bundle.bytes.len()],
        ..bundle.clone()
    };
    let publish = |key: &SigningKey, b: &NoteBundle| -> Vec<([u8; 32], Vec<u8>)> {
        let txs = build_publish_notes_solana_txs(key, [0x88; 32], RING_ID, b, u64::MAX).unwrap();
        txs.iter()
            .map(|w| {
                assert!(w.len() <= SOLANA_WIRE_MAX_BYTES);
                let ix = decode_legacy_solana_tx(w).unwrap().instructions.remove(2);
                (key.verifying_key().to_bytes(), ix.data)
            })
            .collect()
    };
    let mut pool = NoteBundleAssembler::default();
    let mut found = Vec::new();
    let honest_txs = publish(&honest, &bundle);
    let bad_txs = publish(&attacker, &garbage);
    for ((payer, data), (bad_payer, bad)) in honest_txs.iter().rev().zip(&bad_txs) {
        found.extend(pool.push(bad_payer, bad));
        found.extend(pool.push(payer, &data[..data.len() - 1])); // truncated copy is ignored
        found.extend(pool.push(payer, data));
    }
    found.sort_by_key(|b| b == &garbage);
    assert_eq!(found, [bundle, garbage]);
}

#[test]
fn test_20_pq_sponge_epoch_nullifier_pruning_and_classical_sunset() {
    use pipe_privacy_ring::{
        epoch_nullifier::{
            verify_epoch_non_membership, EpochNullifierAccumulator, SortedEpochTree,
        },
        pq_sponge::{
            pq_epoch_nullifier, pq_sponge_hash, PQ_DOMAIN_MERKLE, PQ_DOMAIN_UTXO,
            PQ_SPONGE_CAPACITY_BITS, PQ_SPONGE_QUANTUM_EXPONENT,
        },
        state::{
            RingState, VERIFIER_MODE_DUAL_MIGRATION, VERIFIER_MODE_V1_GROTH16_ONLY,
            VERIFIER_MODE_V2_PQ_ONLY,
        },
    };

    // 1. Wide PQ sponge capacity >= 512 bits (~170-bit quantum indifferentiability).
    assert_eq!(PQ_SPONGE_CAPACITY_BITS, 512);
    const { assert!(PQ_SPONGE_QUANTUM_EXPONENT >= 170) };
    let h1 = pq_sponge_hash(PQ_DOMAIN_UTXO, &[[1u8; 32]]);
    let h2 = pq_sponge_hash(PQ_DOMAIN_MERKLE, &[[1u8; 32]]);
    assert_ne!(h1, h2);

    // 2. Tachyon-style epoch nullifier rotation & pruned non-membership proofs.
    let sk = [0x11u8; 32];
    let cm = [0x22u8; 32];
    let nf_ep0 = pq_epoch_nullifier(&sk, &cm, 7, 0);
    let nf_ep1 = pq_epoch_nullifier(&sk, &cm, 7, 1);
    let nf_ep2 = pq_epoch_nullifier(&sk, &cm, 7, 2);
    let nf_ep3 = pq_epoch_nullifier(&sk, &cm, 7, 3);
    assert_ne!(nf_ep0, nf_ep1);

    let spent_other = [0x44u8; 32];
    let mut acc = EpochNullifierAccumulator::new();
    acc.insert_live(0, spent_other).unwrap();
    let root_ep0 = acc.seal_and_prune_epoch(0, 3);
    let _root_ep1 = acc.seal_and_prune_epoch(1, 3);
    assert!(!acc.live_epochs.contains_key(&0));
    assert_eq!(acc.pruned_roots.get(&0), Some(&root_ep0));

    let tree0 = SortedEpochTree::from_nullifiers(0, [spent_other]);
    let nm_proof0 = tree0.prove_non_membership(&nf_ep0).unwrap();
    verify_epoch_non_membership(&root_ep0, &nf_ep0, &nm_proof0).unwrap();
    let tree1 = SortedEpochTree::from_nullifiers(1, []);
    let nm_proof1 = tree1.prove_non_membership(&nf_ep1).unwrap();
    // Present nullifier MUST fail proof generation & verification.
    assert!(tree0.prove_non_membership(&spent_other).is_err());
    assert!(verify_epoch_non_membership(&root_ep0, &spent_other, &nm_proof0).is_err());
    // Wrong epoch / depth commitment substitution MUST fail verification.
    let mut wrong_epoch_proof = nm_proof0.clone();
    wrong_epoch_proof.epoch = 99;
    assert!(verify_epoch_non_membership(&root_ep0, &nf_ep0, &wrong_epoch_proof).is_err());
    // Tampered leaf_count or out-of-range index MUST fail verification.
    let mut bad_count_proof = nm_proof0.clone();
    bad_count_proof.leaf_count += 1;
    assert!(verify_epoch_non_membership(&root_ep0, &nf_ep0, &bad_count_proof).is_err());
    let mut bad_idx_proof = nm_proof0.clone();
    bad_idx_proof.left_index = bad_idx_proof.leaf_count;
    assert!(verify_epoch_non_membership(&root_ep0, &nf_ep0, &bad_idx_proof).is_err());
    // Re-sealing an already pruned epoch MUST be idempotent (never erase spent nullifiers!).
    assert_eq!(acc.seal_and_prune_epoch(0, 4), root_ep0);
    assert_eq!(acc.pruned_roots.get(&0), Some(&root_ep0));
    // Late live insertion into an already-sealed epoch MUST fail closed.
    assert_eq!(
        acc.insert_live(0, [0x99u8; 32]),
        Err(pipe_privacy_ring::RingError::ProofExpired)
    );

    // Missing prev_epoch_nf MUST fail closed.
    assert!(acc
        .verify_and_record_spend(
            0,
            3,
            nf_ep3,
            None,
            None,
            &[(nm_proof0.clone(), nf_ep0), (nm_proof1.clone(), nf_ep1)],
        )
        .is_err());
    // Already spent in retained previous live epoch (e - 1 = 2) MUST fail closed.
    acc.insert_live(2, nf_ep2).unwrap();
    assert!(acc
        .verify_and_record_spend(
            0,
            3,
            nf_ep3,
            Some(nf_ep2),
            None,
            &[(nm_proof0.clone(), nf_ep0), (nm_proof1.clone(), nf_ep1)],
        )
        .is_err());
    // Missing pruned epoch root (epoch 0 missing) MUST fail closed.
    let mut acc_missing = EpochNullifierAccumulator::new();
    acc_missing.seal_and_prune_epoch(1, 3);
    assert_eq!(
        acc_missing.verify_and_record_spend(
            0,
            3,
            nf_ep3,
            Some(nf_ep2),
            None,
            &[(nm_proof1.clone(), nf_ep1)],
        ),
        Err(pipe_privacy_ring::RingError::UnknownMerkleRoot)
    );

    // Valid spend at epoch 3 checks retained epoch 2 + pruned epochs 0 & 1 and records live nf_ep3.
    let nf_ep2_clean = pq_epoch_nullifier(&sk, &cm, 8, 2);
    acc.verify_and_record_spend(
        0,
        3,
        nf_ep3,
        Some(nf_ep2_clean),
        None,
        &[(nm_proof0, nf_ep0), (nm_proof1, nf_ep1)],
    )
    .unwrap();
    assert!(acc
        .verify_and_record_spend(0, 3, nf_ep3, Some(nf_ep2_clean), None, &[])
        .is_err());

    // 3. Versioned RingState verifier migration, authority, grace period, and irreversible sunset.
    let authority = [0x12u8; 32];
    let stranger = [0x34u8; 32];
    let mut ring = RingState::default();
    assert_eq!(
        ring.initialize(
            RING_ID,
            pubkey_to_fr(&RING_ID),
            [0xaa; 32],
            [0u8; 32],
            100,
            DenominationPolicy::PowerOfTwo,
            255,
        ),
        Err(pipe_privacy_ring::RingError::UnauthorizedAuthority)
    );
    ring.initialize(
        RING_ID,
        pubkey_to_fr(&RING_ID),
        [0xaa; 32],
        authority,
        100,
        DenominationPolicy::PowerOfTwo,
        255,
    )
    .unwrap();
    assert_eq!(ring.verifier_mode, VERIFIER_MODE_V1_GROTH16_ONLY);
    assert_eq!(ring.classical_sunset, 0);
    // Cannot sunset before registering PQ verifier key.
    assert_eq!(
        ring.sunset_classical_groth16(&authority, 1_000),
        Err(pipe_privacy_ring::RingError::PqVerifierNotActive)
    );
    // Unauthorized proposal rejected.
    assert_eq!(
        ring.propose_pq_verifier_upgrade(&stranger, [0xbb; 32], 400),
        Err(pipe_privacy_ring::RingError::UnauthorizedAuthority)
    );
    // Cannot propose all-zero PQ key.
    assert!(ring
        .propose_pq_verifier_upgrade(&authority, [0u8; 32], 400)
        .is_err());
    // Step 1: propose PQ verifier upgrade at slot 400 (timelock = 100 slots).
    ring.propose_pq_verifier_upgrade(&authority, [0xbb; 32], 400)
        .unwrap();
    assert_eq!(ring.pq_verifier_active, 0);
    assert_eq!(ring.pending_pq_vk_hash, [0xbb; 32]);
    // Early activation before timelock (400 + 100 = 500) MUST fail.
    assert_eq!(
        ring.activate_pq_verifier_migration(&authority, 499),
        Err(pipe_privacy_ring::RingError::MigrationGracePeriodActive)
    );
    // Step 2: activate at slot 500.
    ring.activate_pq_verifier_migration(&authority, 500)
        .unwrap();
    assert_eq!(ring.verifier_mode, VERIFIER_MODE_DUAL_MIGRATION);
    assert_eq!(ring.pq_verifier_active, 1);
    assert_eq!(ring.pending_pq_vk_hash, [0u8; 32]);
    assert_eq!(ring.version, 2);
    // Early sunset before grace period (500 + 100 = 600) MUST fail.
    assert_eq!(
        ring.sunset_classical_groth16(&authority, 599),
        Err(pipe_privacy_ring::RingError::MigrationGracePeriodActive)
    );
    // Authorized sunset at slot 600 succeeds.
    ring.sunset_classical_groth16(&authority, 600).unwrap();
    assert_eq!(ring.verifier_mode, VERIFIER_MODE_V2_PQ_ONLY);
    assert_eq!(ring.classical_sunset, 1);
    // Irreversible: cannot re-enter dual migration after sunset.
    assert!(ring
        .propose_pq_verifier_upgrade(&authority, [0xcc; 32], 700)
        .is_err());
    assert_eq!(
        pipe_privacy_ring::RingError::ClassicalVerifierSunset.sbpf_code(),
        9
    );
}

#[test]
fn test_21_p0_p1_xwing_ivk_diversified_and_mainnet_vk_guard() {
    use pipe_privacy_ring::{
        ceremony::{devnet_verifying_key, ensure_non_devnet_vk_for_mainnet},
        encryption::{
            encrypt_note_hybrid, trial_decrypt_diversified_bucket_uniform, DIVERSIFIER_POOL_SIZE,
        },
        prover::IncomingViewingKey,
        solana_l1::decode_ring_state_account,
        state::RingState,
    };

    let mut rng = StdRng::seed_from_u64(2121);
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&MINT_A);

    // 1. Sender rejects low-order X25519 recipient public key (all-zero).
    assert!(encrypt_note_hybrid(
        &mut rng,
        &[0u8; 32],
        &alice.viewing_mlkem768_pk,
        alice.owner_pk_hash,
        asset,
        Fr::from_u64(10),
        Fr::from_u64(20),
        &RING_ID,
        pubkey_to_fr(&RING_ID),
        [0u8; NOTE_MEMO_LEN],
    )
    .is_err());

    // 2. Low-order hop X25519 key rejected in onion packet builder.
    let h1 = MixNodeIdentity::generate(&mut rng, "https://h1.example.net".into());
    let h2 = MixNodeIdentity::generate(&mut rng, "https://h2.example.net".into());
    let mut bad_h1 = h1.descriptor();
    bad_h1.x25519_pubkey_hex = "00".repeat(32);
    let (prover, tree, _) = make_ring_fixture();
    let tx = prover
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
                public_delta_asset: asset,
                expiry_slot: Fr::from_u64(5000),
                is_shield: Fr::ZERO,
            },
        )
        .unwrap();
    assert!(build_onion_packet(&mut rng, &[bad_h1, h2.descriptor()], &tx.envelope).is_err());

    // 3. Watch-only IncomingViewingKey roundtrip + T=8 unlinkable diversified ppriv2 addresses.
    let ivk = alice.incoming_viewing_key();
    let ivk_str = ivk.encode();
    assert!(ivk_str.starts_with("pivk1"));
    let ivk_dec = IncomingViewingKey::decode(&ivk_str).unwrap();
    assert!(ivk_dec.diversified_address_v2(8).is_err());
    assert!(ivk_dec.owns_owner_pk_hash(&alice.owner_pk_hash.to_be_bytes()));
    assert!(!ivk_dec.owns_owner_pk_hash(&[0x42u8; 32]));

    let mut seen_x = std::collections::BTreeSet::new();
    let mut seen_owners = std::collections::BTreeSet::new();
    let mut seen_ml = std::collections::BTreeSet::new();
    let mut candidates = Vec::new();
    for idx in 0..DIVERSIFIER_POOL_SIZE as u8 {
        let addr = alice.diversified_address_v2(idx).unwrap();
        assert!(addr.encode().starts_with("ppriv2"));
        assert!(seen_x.insert(addr.viewing_pk));
        assert!(seen_owners.insert(addr.owner_pk_hash));
        assert!(ivk_dec.owns_owner_pk_hash(&addr.owner_pk_hash));
        assert!(seen_ml.insert(addr.viewing_mlkem768_pk));
        assert_eq!(
            ivk_dec.diversified_address_v2(idx).unwrap().owner_pk_hash,
            addr.owner_pk_hash
        );
        let (u, payload) = encrypt_note_hybrid(
            &mut rng,
            &addr.viewing_pk,
            &addr.viewing_mlkem768_pk,
            addr.owner_fr(),
            asset,
            Fr::from_u64(100 + idx as u64),
            Fr::from_u64(900 + idx as u64),
            &RING_ID,
            pubkey_to_fr(&RING_ID),
            [idx; NOTE_MEMO_LEN],
        )
        .unwrap();
        candidates.push((idx as u64, payload, utxo_hash(&u)));
    }
    let pool = ivk_dec.expanded_hybrid_pool();
    let hits = trial_decrypt_diversified_bucket_uniform(&pool, &RING_ID, &candidates);
    assert_eq!(hits.len(), DIVERSIFIER_POOL_SIZE);

    // 3b. Spend a note encrypted to diversified address #3 in a real BN254 Groth16 proof!
    let div_addr3 = alice.diversified_address_v2(3).unwrap();
    let mut div_tree = MerkleTree::new();
    let div_note_u = hits[3].1;
    let div_cm = utxo_hash(&div_note_u);
    let (div_leaf_idx, div_root) = div_tree.insert(div_cm).unwrap();
    let div_path = div_tree.proof(div_leaf_idx).unwrap();
    let div_tx = prover
        .build_transfer_hybrid(
            &mut rng,
            &alice,
            &[OwnedNote {
                utxo: div_note_u,
                leaf_index: div_leaf_idx,
                path: div_path,
            }],
            &[pipe_privacy_ring::prover::HybridOutputSpec {
                recipient: alice.diversified_address_v2(5).unwrap(),
                asset,
                amount: 103,
                memo: [5u8; NOTE_MEMO_LEN],
            }],
            div_root,
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::ZERO,
                public_delta_asset: asset,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ZERO,
            },
        )
        .unwrap();
    assert_ne!(div_addr3.owner_pk_hash, alice.owner_pk_hash.to_be_bytes());
    // Ephemeral burn-key dummy outputs: Alice's IVK MUST decrypt only the 1 real output,
    // never the 3 dummy padding notes.
    let tx_candidates: Vec<_> = (0..4)
        .map(|i| {
            (
                i as u64,
                div_tx.encrypted_notes[i].clone(),
                Fr::from_be_bytes_canonical(&div_tx.instruction.out_commitments[i]).unwrap(),
            )
        })
        .collect();
    let tx_hits = trial_decrypt_diversified_bucket_uniform(&pool, &RING_ID, &tx_candidates);
    assert_eq!(tx_hits.len(), 1);
    assert_eq!(tx_hits[0].2.amount, Fr::from_u64(103));
    let mut div_roots = MerkleRootRingBuffer::default();
    div_roots.initialize(div_root.to_be_bytes());
    pipe_privacy_ring::verifier::verify_shielded_transfer(
        &pipe_privacy_ring::groth16::ArkBn254Backend,
        &prover.vk,
        &pubkey_to_fr(&RING_ID).to_be_bytes(),
        &div_roots,
        &|_| false,
        100,
        &div_tx.instruction,
    )
    .unwrap();

    // 4. Mainnet rejects embedded devnet verifying key; devnet accepts it.
    let dvk = devnet_verifying_key();
    assert!(ensure_non_devnet_vk_for_mainnet(dvk, "mainnet").is_err());
    assert!(ensure_non_devnet_vk_for_mainnet(dvk, "MAINNET").is_err());
    assert!(ensure_non_devnet_vk_for_mainnet(dvk, "devnet").is_ok());

    // 5. RingState byte-layout parity with `decode_ring_state_account`.
    let mut rs = RingState::default();
    rs.initialize(
        RING_ID,
        pubkey_to_fr(&RING_ID),
        [0x11; 32],
        [0x22; 32],
        1234,
        DenominationPolicy::PowerOfTwo,
        255,
    )
    .unwrap();
    rs.propose_pq_verifier_upgrade(&[0x22; 32], [0x33; 32], 100)
        .unwrap();
    rs.activate_pq_verifier_migration(&[0x22; 32], 1334)
        .unwrap();
    let mut bytes = Vec::with_capacity(std::mem::size_of::<RingState>());
    bytes.extend_from_slice(&rs.discriminator);
    bytes.push(rs.version);
    bytes.push(rs.denomination_policy);
    bytes.push(rs.in_flight);
    bytes.push(rs.bump);
    bytes.push(rs.initialized);
    bytes.push(rs.verifier_mode);
    bytes.push(rs.classical_sunset);
    bytes.push(rs.pq_verifier_active);
    bytes.extend_from_slice(&rs.ring_program_id);
    bytes.extend_from_slice(&rs.ring_program_id_fp);
    bytes.extend_from_slice(&rs.vk_hash);
    bytes.extend_from_slice(&rs.pq_vk_hash);
    bytes.extend_from_slice(&rs.pending_pq_vk_hash);
    bytes.extend_from_slice(&rs.upgrade_authority);
    bytes.extend_from_slice(&rs.pq_proposal_slot.to_le_bytes());
    bytes.extend_from_slice(&rs.pq_upgrade_slot.to_le_bytes());
    bytes.extend_from_slice(&rs.min_migration_slots.to_le_bytes());
    bytes.extend_from_slice(&rs.next_leaf_index.to_le_bytes());
    bytes.extend_from_slice(&rs.total_nullifiers_spent.to_le_bytes());
    for s in &rs.filled_subtrees {
        bytes.extend_from_slice(s);
    }
    bytes.extend_from_slice(&rs.current_root);
    assert!(decode_ring_state_account(&bytes).is_err(), "truncated");
    bytes.extend_from_slice(&[0x33; 32]);
    let decoded = decode_ring_state_account(&bytes).unwrap();
    assert_eq!(decoded.pending_authority, [0x33; 32]);
    assert_eq!(decoded.version, 2);
    assert_eq!(decoded.pq_verifier_active, 1);
    assert_eq!(decoded.pending_pq_vk_hash, [0u8; 32]);
    assert_eq!(decoded.upgrade_authority, [0x22; 32]);
    assert_eq!(decoded.pq_proposal_slot, 100);
    assert_eq!(decoded.pq_upgrade_slot, 1334);
    assert_eq!(decoded.min_migration_slots, 1234);
    assert_eq!(decoded.current_root, rs.current_root);
}

#[test]
fn test_22_v2_privacy_pass_quorum_vrf_and_pq_proof_buffer() {
    use pipe_privacy_ring::{
        privacy_pass::{AnonymousMixPass, MixPassIssuer, PassEpochTree, PassSecret},
        quorum::{
            sign_governance_proposal, verify_governance_quorum, QuorumAttestation, WitnessMember,
            WitnessQuorumConfig,
        },
        state::{FailClosedPqBackend, PqProofBackend, PqProofBufferAccount, MAX_PQ_CHUNK_BYTES},
        vrf_route::{
            create_beacon_commit, finalize_commit_reveal_beacon,
            select_diverse_mix_route_from_directory, sign_mix_directory_member, SignedMixDirectory,
        },
    };

    let mut rng = StdRng::seed_from_u64(2222);

    // 1. Real ZK global-epoch anonymous mix pass (shared root, zero leaked leaf/preimage).
    let issuer = MixPassIssuer::from_seeds([0x41; 32], [0x42; 32]).unwrap();
    let mut epoch_tree = PassEpochTree::new(7);
    let s_alice = PassSecret::generate(&mut rng);
    let s_bob = PassSecret::generate(&mut rng);
    let idx_a = epoch_tree.insert(s_alice.commitment()).unwrap();
    let idx_b = epoch_tree.insert(s_bob.commitment()).unwrap();
    let root = epoch_tree.root();
    let cert = issuer.sign_epoch_root(7, &root, 2_000_000_000).unwrap();
    let ctx_a = pipe_privacy_ring::privacy_pass::pass_context_from_packet_bytes(b"packet-a");
    let ctx_b = pipe_privacy_ring::privacy_pass::pass_context_from_packet_bytes(b"packet-b");
    let pass_a = AnonymousMixPass::prove(
        &mut rng,
        &s_alice,
        idx_a,
        &epoch_tree.merkle_path(idx_a).unwrap(),
        &cert,
        ctx_a,
    )
    .unwrap();
    let pass_b = AnonymousMixPass::prove(
        &mut rng,
        &s_bob,
        idx_b,
        &epoch_tree.merkle_path(idx_b).unwrap(),
        &cert,
        ctx_b,
    )
    .unwrap();
    assert_eq!(pass_a.epoch_root_hex, pass_b.epoch_root_hex);
    assert_ne!(pass_a.pass_nullifier_hex, pass_b.pass_nullifier_hex);
    let nf = pass_a
        .verify(
            &issuer.ed25519_pubkey(),
            &issuer.mldsa65_pubkey_hex,
            ctx_a,
            1_900_000_000,
        )
        .unwrap();
    assert_eq!(hex::encode(nf), pass_a.pass_nullifier_hex);
    // Hijacking / substituting pass onto a different onion packet MUST fail.
    assert!(pass_a
        .verify(
            &issuer.ed25519_pubkey(),
            &issuer.mldsa65_pubkey_hex,
            ctx_b,
            1_900_000_000,
        )
        .is_err());
    // Mainnet MUST reject deterministic devnet pass VK, accept independent setup VK.
    assert!(
        pipe_privacy_ring::privacy_pass::ensure_non_devnet_pass_vk_for_mainnet(
            &pipe_privacy_ring::privacy_pass::pass_circuit_keys().1,
            "mainnet",
        )
        .is_err()
    );
    let (_ind_pk, ind_vk) =
        pipe_privacy_ring::privacy_pass::setup_pass_circuit_with_rng(&mut rng).unwrap();
    assert!(
        pipe_privacy_ring::privacy_pass::ensure_non_devnet_pass_vk_for_mainnet(&ind_vk, "mainnet")
            .is_ok()
    );
    assert!(pass_a
        .verify(
            &issuer.ed25519_pubkey(),
            &issuer.mldsa65_pubkey_hex,
            ctx_a,
            2_000_000_001
        )
        .is_err());
    let mut tampered = pass_a.clone();
    tampered.pass_nullifier_hex = pass_b.pass_nullifier_hex.clone();
    assert!(tampered
        .verify(
            &issuer.ed25519_pubkey(),
            &issuer.mldsa65_pubkey_hex,
            ctx_a,
            1_900_000_000
        )
        .is_err());

    // 2. Hybrid 2-of-3 Ed25519 + ML-DSA-65 quorum (000001-threshold-ml-dsa pattern).
    let make_member = |id: &str, seed: u8| {
        let ed = SigningKey::from_bytes(&[seed; 32]);
        let pq_seed = [seed.wrapping_add(10); 32];
        let pq_pk = pipe_pq::mldsa::mldsa65_pubkey_hex(&pq_seed).unwrap();
        let member = WitnessMember {
            id: id.to_string(),
            ed25519_pk_hex: hex::encode(ed.verifying_key().to_bytes()),
            mldsa65_pk_hex: pq_pk,
        };
        (member, ed, pq_seed)
    };
    let (m1, e1, p1) = make_member("op-a", 1);
    let (m2, e2, p2) = make_member("op-b", 2);
    let (m3, _e3, _p3) = make_member("op-c", 3);
    let cfg = WitnessQuorumConfig {
        threshold: 2,
        members: vec![m1, m2, m3],
    };
    let s1 = sign_governance_proposal("op-a", &e1, &p1, 5, &RING_ID, &[0xBB; 32]).unwrap();
    let s2 = sign_governance_proposal("op-b", &e2, &p2, 5, &RING_ID, &[0xBB; 32]).unwrap();
    let ok_att = QuorumAttestation {
        signatures: vec![s1.clone(), s2],
    };
    assert_eq!(
        verify_governance_quorum(&cfg, 5, &RING_ID, &[0xBB; 32], &ok_att).unwrap(),
        2
    );
    let dup_att = QuorumAttestation {
        signatures: vec![s1.clone(), s1],
    };
    assert!(verify_governance_quorum(&cfg, 5, &RING_ID, &[0xBB; 32], &dup_att).is_err());
    // Duplicate Ed25519 or ML-DSA-65 pubkey under different member IDs MUST fail validation.
    let mut dup_ed_cfg = cfg.clone();
    dup_ed_cfg.members[1].ed25519_pk_hex = dup_ed_cfg.members[0].ed25519_pk_hex.to_uppercase();
    assert!(dup_ed_cfg.validate().is_err());
    let mut dup_pq_cfg = cfg.clone();
    dup_pq_cfg.members[2].mldsa65_pk_hex = dup_pq_cfg.members[0].mldsa65_pk_hex.clone();
    assert!(dup_pq_cfg.validate().is_err());

    // Bounded proto3 repeated field decoding rejects > 1024 root_history entries.
    let mut oversized_roots_wire = Vec::new();
    for _ in 0..=pipe_privacy_ring::proto_wire::MAX_PROTO_ROOT_HISTORY {
        oversized_roots_wire.extend_from_slice(&[0x22, 0x00]); // field 4, bytes len 0
    }
    assert_eq!(
        pipe_privacy_ring::proto_wire::MerkleRootsResponseProto::decode(&oversized_roots_wire),
        Err(pipe_privacy_ring::proto_wire::WireError::FrameTooLarge)
    );

    // 3. Quorum-signed mix directory + client-local RNG route sampling + commit-reveal beacon.
    let mut nodes = Vec::new();
    for i in 0..5u8 {
        let h = MixNodeIdentity::generate(&mut rng, format!("https://pop{i}.example.net"));
        nodes.push(h.descriptor());
    }
    // Include an http:// loopback entry in the mixed directory to verify policy pre-filtering
    // prevents it from poisoning chosen[0] under StrictMultiOperator.
    let bad_http = MixNodeIdentity::generate(&mut rng, "http://127.0.0.1:9000".to_string());
    nodes.insert(0, bad_http.descriptor());
    let dir_sig1 = sign_mix_directory_member("op-a", &e1, &p1, 4, 2_000_000_000, &nodes).unwrap();
    let dir_sig2 = sign_mix_directory_member("op-b", &e2, &p2, 4, 2_000_000_000, &nodes).unwrap();
    let signed_dir = SignedMixDirectory {
        epoch: 4,
        expiry_unix: 2_000_000_000,
        nodes,
        attestation: QuorumAttestation {
            signatures: vec![dir_sig1, dir_sig2],
        },
    };
    for _ in 0..20 {
        let route = select_diverse_mix_route_from_directory(
            &mut rng,
            &signed_dir,
            &cfg,
            1_900_000_000,
            3,
            RouteDiversityPolicy::StrictMultiOperator,
        )
        .unwrap();
        assert_eq!(route.len(), 3);
        assert!(route.iter().all(|n| n.endpoint_url.starts_with("https://")));
    }
    let bad_dir = SignedMixDirectory {
        attestation: QuorumAttestation {
            signatures: vec![signed_dir.attestation.signatures[0].clone()],
        },
        ..signed_dir.clone()
    };
    assert!(select_diverse_mix_route_from_directory(
        &mut rng,
        &bad_dir,
        &cfg,
        1_900_000_000,
        3,
        RouteDiversityPolicy::StrictMultiOperator,
    )
    .is_err());

    // Skewed Sybil directory (1 operator with 20 nodes + 2 honest operators) still yields 3 distinct operators.
    let mut sybil_nodes = Vec::new();
    for i in 0..20u8 {
        let mut d = MixNodeIdentity::generate(&mut rng, format!("https://sybil{i}.example.net"))
            .descriptor();
        d.operator_id = "sybil-op".to_string();
        sybil_nodes.push(d);
    }
    for i in 0..2u8 {
        sybil_nodes.push(
            MixNodeIdentity::generate(&mut rng, format!("https://honest{i}.example.net"))
                .descriptor(),
        );
    }
    let sd1 = sign_mix_directory_member("op-a", &e1, &p1, 5, 2_000_000_000, &sybil_nodes).unwrap();
    let sd2 = sign_mix_directory_member("op-b", &e2, &p2, 5, 2_000_000_000, &sybil_nodes).unwrap();
    let sybil_dir = SignedMixDirectory {
        epoch: 5,
        expiry_unix: 2_000_000_000,
        nodes: sybil_nodes,
        attestation: QuorumAttestation {
            signatures: vec![sd1, sd2],
        },
    };
    let sroute = select_diverse_mix_route_from_directory(
        &mut rng,
        &sybil_dir,
        &cfg,
        1_900_000_000,
        3,
        RouteDiversityPolicy::StrictMultiOperator,
    )
    .unwrap();
    assert_eq!(sroute.len(), 3);

    let (c1, r1) = create_beacon_commit(&cfg, 9, "op-a", &e1, &p1, &[0xA1; 32]).unwrap();
    let (c2, r2) = create_beacon_commit(&cfg, 9, "op-b", &e2, &p2, &[0xB2; 32]).unwrap();
    let out1 = finalize_commit_reveal_beacon(
        &cfg,
        9,
        &[c1.clone(), c2.clone()],
        &[r1.clone(), r2.clone()],
    )
    .unwrap();
    let out2 = finalize_commit_reveal_beacon(
        &cfg,
        9,
        &[c2.clone(), c1.clone()],
        &[r2.clone(), r1.clone()],
    )
    .unwrap();
    assert_eq!(out1, out2);
    // Cross-quorum commit replay (different threshold) MUST fail.
    let alt_cfg = WitnessQuorumConfig {
        threshold: 3,
        members: cfg.members.clone(),
    };
    assert!(finalize_commit_reveal_beacon(
        &alt_cfg,
        9,
        &[c1.clone(), c2.clone()],
        &[r1.clone(), r2.clone()],
    )
    .is_err());
    let mut bad_r = r2;
    bad_r.entropy_hex = hex::encode([0xFF; 32]);
    assert!(finalize_commit_reveal_beacon(&cfg, 9, &[c1, c2], &[r1, bad_r]).is_err());

    // 4. Chunked PQ proof buffer enforces sequential offsets, one-time consumption, & fail-closed backend.
    let full_proof = vec![0xABu8; 2_500];
    let digest = PqProofBufferAccount::compute_digest(&full_proof);
    let mut buf = PqProofBufferAccount::default();
    buf.init(
        RING_ID,
        [0x44; 32],
        full_proof.len() as u32,
        digest,
        [0x55; 32],
    )
    .unwrap();
    // Out-of-order / skipped offset MUST fail.
    assert!(buf.write_chunk(&[0x44; 32], 10, &full_proof[..32]).is_err());
    let mut off = 0usize;
    for chunk in full_proof.chunks(MAX_PQ_CHUNK_BYTES) {
        buf.write_chunk(&[0x44; 32], off as u32, chunk).unwrap();
        // Overlapping write at offset 0 MUST fail.
        assert!(buf.write_chunk(&[0x44; 32], 0, &full_proof[..4]).is_err());
        off += chunk.len();
    }
    buf.verify_digest().unwrap();
    assert_eq!(
        FailClosedPqBackend.verify_pq_proof(&[0x99; 32], &[[0x11; 32]], &buf.data),
        Err(pipe_privacy_ring::RingError::PqVerifierNotActive)
    );
    buf.mark_consumed();
    assert_eq!(buf.consumed, 1);
    assert!(buf.data.is_empty());
    assert!(buf.verify_digest().is_err());
}

#[test]
fn test_24_cycle6_batched_merkle_x25519_v1_and_pass_cohort() {
    use pipe_privacy_ring::{
        encryption::{encrypt_note_checked, NOTE_MEMO_LEN},
        field::Fr,
        privacy_pass::{
            MixPassIssuer, PassEpochTree, PassSecret, PrivacyPassError, DEFAULT_MIN_PASS_COHORT,
        },
        state::RingState,
        utxo::DenominationPolicy,
    };

    // 1. Batched 27-perm insert_leaves_4 matches 4x insert_leaf bit-for-bit across 5 batches (20 leaves).
    let mut ring_seq = RingState::default();
    ring_seq
        .initialize(
            RING_ID,
            Fr::from_u64(42),
            [0xAA; 32],
            [0xBB; 32],
            216_000,
            DenominationPolicy::PowerOfTwo,
            255,
        )
        .unwrap();
    let mut ring_batch = ring_seq;
    for batch in 0..5u64 {
        let leaves = [
            Fr::from_u64(batch * 4 + 1),
            Fr::from_u64(batch * 4 + 2),
            Fr::from_u64(batch * 4 + 3),
            Fr::from_u64(batch * 4 + 4),
        ];
        let mut last_seq_root = Fr::ZERO;
        for (i, &l) in leaves.iter().enumerate() {
            let (idx, r) = ring_seq.insert_leaf(l).unwrap();
            assert_eq!(idx, batch * 4 + i as u64);
            last_seq_root = r;
        }
        let (first_idx, batch_root) = ring_batch.insert_leaves_4(leaves).unwrap();
        assert_eq!(first_idx, batch * 4);
        assert_eq!(batch_root, last_seq_root);
        assert_eq!(ring_batch.current_root, ring_seq.current_root);
        assert_eq!(ring_batch.next_leaf_index, ring_seq.next_leaf_index);
        assert_eq!(ring_batch.filled_subtrees, ring_seq.filled_subtrees);
    }

    // 2. Unaligned fallback (after 1 single insert) also matches sequential insert_leaf x4.
    let mut ring_u_seq = ring_seq;
    let mut ring_u_batch = ring_batch;
    ring_u_seq.insert_leaf(Fr::from_u64(999)).unwrap();
    ring_u_batch.insert_leaf(Fr::from_u64(999)).unwrap();
    let extra = [
        Fr::from_u64(1001),
        Fr::from_u64(1002),
        Fr::from_u64(1003),
        Fr::from_u64(1004),
    ];
    for &l in &extra {
        ring_u_seq.insert_leaf(l).unwrap();
    }
    ring_u_batch.insert_leaves_4(extra).unwrap();
    assert_eq!(ring_u_batch.current_root, ring_u_seq.current_root);
    assert_eq!(ring_u_batch.filled_subtrees, ring_u_seq.filled_subtrees);

    // 3. v1 encrypt_note_checked rejects all-zero and order-8 low-order X25519 keys.
    let mut rng = StdRng::seed_from_u64(0xC6_0001);
    let order8_pk: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    for bad_pk in [[0u8; 32], order8_pk] {
        assert_eq!(
            encrypt_note_checked(
                &mut rng,
                &bad_pk,
                Fr::from_u64(7),
                Fr::from_u64(1),
                Fr::from_u64(64),
                Fr::from_u64(99),
                &RING_ID,
                Fr::from_u64(42),
                [0u8; NOTE_MEMO_LEN],
            ),
            Err(pipe_privacy_ring::RingError::InvalidInstructionData)
        );
    }

    // 4. MixPassIssuer::sign_epoch_tree enforces minimum anonymity cohort size.
    let issuer = MixPassIssuer::from_seeds([0x31; 32], [0x32; 32]).unwrap();
    let mut tree = PassEpochTree::new(7);
    for _ in 0..(DEFAULT_MIN_PASS_COHORT - 1) {
        let s = PassSecret::generate(&mut rng);
        tree.insert(s.commitment()).unwrap();
    }
    match issuer.sign_epoch_tree(&tree, 2_000_000_000, DEFAULT_MIN_PASS_COHORT) {
        Err(PrivacyPassError::InsufficientAnonymityCohort { have, min }) => {
            assert_eq!(have, DEFAULT_MIN_PASS_COHORT - 1);
            assert_eq!(min, DEFAULT_MIN_PASS_COHORT);
        }
        other => panic!("expected InsufficientAnonymityCohort, got {other:?}"),
    }
    tree.insert(PassSecret::generate(&mut rng).commitment())
        .unwrap();
    let cert = issuer
        .sign_epoch_tree(&tree, 2_000_000_000, DEFAULT_MIN_PASS_COHORT)
        .unwrap();
    assert_eq!(cert.epoch_id, 7);
    assert_eq!(cert.epoch_root_hex, hex::encode(tree.root()));
}
