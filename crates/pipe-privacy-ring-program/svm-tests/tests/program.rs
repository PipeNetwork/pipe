use pipe_privacy_ring::{
    solana_l1::*,
    state::{DepositLimits, TOKEN_2022_PROGRAM_ID, WITHDRAWALS_ONLY_FROM_LEAF},
    RingError,
};
use pipe_privacy_ring_svm_tests::*;
use solana_address::Address;

/// Ceilings with some room for change. Solana allows 1.4M per transaction; a relayer's request
/// (`DEFAULT_COMPUTE_UNIT_LIMIT`) is lower.
const MAX_CU: u64 = 480_000;

fn admin_wire(ring: &Ring, key: &SigningKey, action: AdminAction) -> Vec<u8> {
    let ix = action.instruction(&RING, &key.verifying_key().to_bytes());
    build_and_sign_legacy_tx(key, ring.bh(), &[ix.unwrap()]).unwrap()
}

fn assert_code(outcome: Outcome, expected: RingError) {
    assert_eq!(error_code(&outcome), Some(expected as u32), "{outcome:?}");
}

#[test]
fn every_transaction_fits_the_compute_budget() {
    let mut ring = Ring::new(1);
    let mut report = Vec::new();
    let (cu, _) = ring.deposit(64).unwrap();
    report.push(("deposit", cu));

    // Anybody can send lamports to the addresses a transfer will create.
    let (ix, utxos) = ring.prove(&[], &[64], 64, 0, true);
    for nf in &ix.nullifiers {
        ring.fund(nullifier_pda(&RING, nf).unwrap().0, 900_000);
    }
    let wire = ring.wire(&ix);
    report.push(("deposit, pre-funded nullifiers", ring.send(&wire).unwrap()));
    let notes = ring.apply(&ix, &utxos);

    let (ix, utxos) = ring.prove(&notes, &[64], 0, 0, false);
    let wire = ring.wire(&ix);
    report.push(("private transfer", ring.send(&wire).unwrap()));
    assert_code(
        ring.send(&wire),
        RingError::NullifierAccountNotUninitialized,
    );
    let notes = ring.apply(&ix, &utxos);
    assert_eq!(ring.state().current_root, ring.tree.root().to_be_bytes());

    // Most expensive case: withdrawal and fee, proven against the oldest of 1024 roots.
    let buffer = root_buffer_pda(&RING).unwrap().0;
    let mut account = ring.svm.get_account(&Address::from(buffer)).unwrap();
    for slot in 0..1024usize {
        let mut root = [0x11u8; 32];
        root[..8].copy_from_slice(&(slot as u64 + 1).to_le_bytes());
        account.data[32 + slot * 32..64 + slot * 32].copy_from_slice(&root);
    }
    let (head, oldest) = (5u32, 6usize);
    let root = ring.tree.root().to_be_bytes();
    account.data[32 + oldest * 32..64 + oldest * 32].copy_from_slice(&root);
    account.data[8..12].copy_from_slice(&head.to_le_bytes());
    account.data[12..16].copy_from_slice(&1024u32.to_le_bytes());
    ring.svm
        .set_account(Address::from(buffer), account)
        .unwrap();
    let (cu, _) = ring.transact(&notes, &[29], 32, 3, false).unwrap();
    report.push(("withdrawal + fee, oldest root", cu));
    assert_eq!(ring.tokens(&vault_address()), 128 - 35);
    assert_eq!(ring.tokens(&USER), 32);

    for (label, cu) in &report {
        println!("{label:<34} {cu:>8} CU");
    }
    for (label, cu) in report {
        assert!(cu <= MAX_CU, "{label} uses {cu} CU, ceiling is {MAX_CU}");
    }
}

#[test]
fn deposits_are_capped_and_pausable_but_withdrawals_are_not() {
    let mut ring = Ring::new(2);
    let guardian = SigningKey::from_bytes(&[0x33; 32]);
    let stranger = SigningKey::from_bytes(&[0x34; 32]);
    for key in [&guardian, &stranger] {
        ring.fund(key.verifying_key().to_bytes(), 1_000_000_000);
    }
    let limits = DepositLimits {
        max_deposit: 32,
        max_total: 40,
        guardian: guardian.verifying_key().to_bytes(),
    };
    let set = |ring: &Ring, key: &SigningKey| {
        admin_wire(
            ring,
            key,
            AdminAction::SetDepositLimits { mint: MINT, limits },
        )
    };
    let pause = |ring: &Ring, key: &SigningKey, on: bool| {
        admin_wire(
            ring,
            key,
            AdminAction::SetDepositsPaused {
                mint: MINT,
                paused: on,
            },
        )
    };
    for key in [&stranger, &guardian] {
        let w = set(&ring, key);
        assert_code(ring.send(&w), RingError::UnauthorizedAuthority);
    }
    let authority = ring.payer.clone();
    let w = set(&ring, &authority);
    ring.send(&w).unwrap();

    let refused = ring.deposit(64).map(|r| r.0);
    assert_code(refused, RingError::DepositLimitExceeded);
    let (_, notes) = ring.deposit(32).unwrap();
    let refused = ring.deposit(16).map(|r| r.0); // 48 > 40 in total
    assert_code(refused, RingError::DepositLimitExceeded);
    ring.deposit(8).unwrap();

    let w = pause(&ring, &stranger, true);
    assert_code(ring.send(&w), RingError::UnauthorizedAuthority);
    let w = pause(&ring, &guardian, true);
    ring.send(&w).unwrap();
    let w = pause(&ring, &guardian, false);
    assert_code(ring.send(&w), RingError::UnauthorizedAuthority);

    // Paused, and with every limit at zero, funds can still move and leave.
    let nothing = AdminAction::SetDepositLimits {
        mint: MINT,
        limits: DepositLimits::default(),
    };
    let w = admin_wire(&ring, &authority, nothing);
    ring.send(&w).unwrap();
    let (_, notes) = ring.transact(&notes, &[20, 12], 0, 0, false).unwrap();
    ring.transact(&notes, &[], 32, 0, false).unwrap();
    assert_eq!(ring.tokens(&USER), 32);

    let w = set(&ring, &authority);
    ring.send(&w).unwrap();
    let refused = ring.deposit(8).map(|r| r.0);
    assert_code(refused, RingError::DepositsPaused);
    let w = pause(&ring, &authority, false);
    ring.send(&w).unwrap();
    ring.deposit(8).unwrap();
}

/// Replace a counter in an account of the program.
fn set_counter(ring: &mut Ring, key: [u8; 32], at: usize, value: u64) {
    let mut account = ring.svm.get_account(&Address::from(key)).unwrap();
    account.data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    ring.svm.set_account(Address::from(key), account).unwrap();
}

#[test]
fn a_nearly_full_tree_still_pays_out() {
    let mut ring = Ring::new(5);
    let (_, notes) = ring.deposit(64).unwrap();
    let state = ring_state_pda(&RING).unwrap().0;
    set_counter(&mut ring, state, 232, WITHDRAWALS_ONLY_FROM_LEAF - 4);
    // From here on the tree on chain is another one than the test's. The root from before stays
    // valid, so prove everything against that.
    let try_it = |ring: &mut Ring, inputs: &[Note], out: &[u64], public, fee, is_deposit| {
        let (ix, _) = ring.prove(inputs, out, public, fee, is_deposit);
        let wire = ring.wire(&ix);
        ring.send(&wire)
    };
    try_it(&mut ring, &[], &[8], 8, 0, true).unwrap();
    assert_eq!(ring.state().next_leaf_index, WITHDRAWALS_ONLY_FROM_LEAF);
    for (inputs, out, public, fee, is_deposit) in [
        (&[][..], &[8][..], 8, 0, true),
        (&[], &[], 0, 0, false), // costs nothing but rent, so anybody could fill the tree with it
        (&notes, &[64], 0, 0, false),
        (&notes, &[61], 0, 3, false),
    ] {
        let refused = try_it(&mut ring, inputs, out, public, fee, is_deposit);
        assert_code(refused, RingError::MerkleTreeFull);
    }
    try_it(&mut ring, &notes, &[29], 32, 3, false).unwrap();
    assert_eq!(ring.tokens(&USER), 32);
}

#[test]
fn lifetime_totals_may_wrap_around() {
    let mut ring = Ring::new(6);
    for at in [176, 184] {
        set_counter(&mut ring, vault_address(), at, u64::MAX - 10);
    }
    let (_, notes) = ring.deposit(32).unwrap();
    assert_eq!(ring.vault().total_shielded, 21);
    ring.transact(&notes, &[], 32, 0, false).unwrap();
    assert_eq!(ring.vault().total_unshielded, 21);
    assert_eq!(ring.vault().tracked_balance, 0);
}

#[test]
fn authority_is_handed_over_in_two_steps() {
    let mut ring = Ring::new(3);
    let old = ring.payer.clone();
    let new = SigningKey::from_bytes(&[0x35; 32]);
    let new_pk = new.verifying_key().to_bytes();
    ring.fund(new_pk, 1_000_000_000);
    let change = |ring: &Ring, key: &SigningKey, to: Option<[u8; 32]>| {
        admin_wire(
            ring,
            key,
            to.map_or(AdminAction::AcceptAuthority, AdminAction::ProposeAuthority),
        )
    };
    for (key, to) in [(&new, None), (&new, Some(new_pk)), (&old, None)] {
        let w = change(&ring, key, to);
        assert_code(ring.send(&w), RingError::UnauthorizedAuthority);
    }
    // An offer can be withdrawn.
    for to in [new_pk, [0; 32]] {
        let w = change(&ring, &old, Some(to));
        ring.send(&w).unwrap();
        assert_eq!(ring.state().pending_authority, to);
    }
    let w = change(&ring, &new, None);
    assert_code(ring.send(&w), RingError::UnauthorizedAuthority);

    let w = change(&ring, &old, Some(new_pk));
    ring.send(&w).unwrap();
    assert_eq!(ring.state().upgrade_authority, ring.payer_pk()); // still the old one
    let w = change(&ring, &new, None);
    ring.send(&w).unwrap();
    assert_eq!(ring.state().upgrade_authority, new_pk);
    assert_eq!(ring.state().pending_authority, [0; 32]);
    let w = change(&ring, &old, Some(ring.payer_pk()));
    assert_code(ring.send(&w), RingError::UnauthorizedAuthority);
    // The verifying key stored behind the ring state is untouched.
    ring.deposit(8).unwrap();
}

/// The deployed program has no post-quantum verifier, so nobody may be able to switch to one:
/// that would lock the vault forever.
#[test]
fn deployed_program_refuses_upgrade_paths() {
    let mut ring = Ring::new(4);
    let accounts = |ring: &Ring| {
        let mut metas = vec![SolanaAccountMeta {
            pubkey: ring.payer_pk(),
            is_signer: true,
            is_writable: true,
        }];
        metas.push(SolanaAccountMeta {
            pubkey: ring_state_pda(&RING).unwrap().0,
            is_signer: false,
            is_writable: true,
        });
        metas
    };
    let before = ring.data(ring_state_pda(&RING).unwrap().0);
    // propose, sunset, tripwire, init buffer, upload chunk, transact, activate
    for (tag, len) in [
        (5, 32),
        (6, 0),
        (7, 32),
        (8, 68),
        (9, 100),
        (10, 377),
        (11, 0),
    ] {
        let mut data = vec![tag];
        data.resize(1 + len, 7);
        let ix = SolanaInstruction {
            program_id: RING,
            accounts: accounts(&ring),
            data,
        };
        let w = build_and_sign_legacy_tx(&ring.payer, ring.bh(), &[ix]).unwrap();
        assert_code(ring.send(&w), RingError::PqVerifierNotActive);
    }
    assert_eq!(ring.data(ring_state_pda(&RING).unwrap().0), before);

    let outcome = ring.init_vault(TOKEN_2022_PROGRAM_ID);
    assert_code(outcome, RingError::InvalidCpiProgram);
}

#[test]
fn only_the_deployer_can_initialize() {
    let mut ring = Ring::empty(5);
    let stranger = SigningKey::from_bytes(&[0x36; 32]);
    let pk = stranger.verifying_key().to_bytes();
    ring.fund(pk, 10_000_000_000);
    for step in 0..4 {
        let w = build_expand_root_buffer_solana_tx_step(&stranger, ring.bh(), RING, step);
        ring.send(&w.unwrap()).unwrap();
    }
    let w = build_initialize_solana_tx(&stranger, ring.bh(), RING, [7; 32], pk, 100, 1);
    assert_code(ring.send(&w.unwrap()), RingError::UnauthorizedAuthority);
}

#[test]
fn published_notes_cost_little() {
    let mut ring = Ring::empty(6);
    let bundle = NoteBundle {
        first_nullifier: [9; 32],
        note_version: 2,
        bytes: vec![0xAB; 4 * pipe_privacy_ring::encryption::HYBRID_NOTE_WIRE_LEN],
    };
    let txs = build_publish_notes_solana_txs(&ring.payer, ring.bh(), RING, &bundle, 1_000).unwrap();
    assert_eq!(txs.len(), 6);
    let blockhash = ring.svm.latest_blockhash();
    assert_eq!(blockhash.to_bytes(), ring.bh());
    for w in txs {
        let tx = bincode::deserialize::<solana_transaction::versioned::VersionedTransaction>(&w);
        let meta = ring.svm.send_transaction(tx.unwrap()).unwrap();
        assert!(meta.compute_units_consumed < u64::from(PUBLISH_NOTES_COMPUTE_UNITS));
    }
}
