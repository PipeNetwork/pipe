//! A deposit's opening must survive without any ciphertext: these tests cover the wallet side of
//! direct L1 shields, where the random blinding factor exists only in the local wallet file.

use pipe_privacy_ring::{
    field::Fr,
    prover::{mint_to_asset_fr, pubkey_to_fr, ShieldedKeypair},
    store::ShieldedWalletState,
    utxo::{compute_nullifier, utxo_hash, Utxo},
};

const RING: [u8; 32] = [0x50; 32];
const MINT: [u8; 32] = [0x21; 32];

fn note(owner: Fr, amount: u64, blinding: u64) -> Utxo {
    Utxo {
        owner_pk_hash: owner,
        asset: mint_to_asset_fr(&MINT),
        amount: Fr::from_u64(amount),
        blinding: Fr::from_u64(blinding),
        ring_program_id: pubkey_to_fr(&RING),
        epk_x: Fr::from_u64(11),
        epk_y: Fr::from_u64(12),
        ciphertext_hash: Fr::from_u64(13),
    }
}

fn hex_cm(u: &Utxo) -> String {
    hex::encode(utxo_hash(u).to_be_bytes())
}

#[test]
fn deposit_is_recovered_from_the_encrypted_wallet_without_ciphertext() {
    let kp = ShieldedKeypair::from_seed([7; 32]);
    let ivk = kp.incoming_viewing_key();
    let mine = note(kp.owner_pk_hash, 64, 1001);
    let theirs = note(Fr::from_u64(999), 32, 1002);
    let padding = note(kp.owner_pk_hash, 0, 1003);

    let dir = tempfile::tempdir().unwrap();
    let mut w = ShieldedWalletState::new([7; 32], RING);
    let added = w.record_pending_outputs(
        &[mine, theirs, padding],
        |pk| ivk.owns_owner_pk_hash(pk),
        &MINT,
        500,
        1,
    );
    assert_eq!(added, 1, "only our own non-zero output is tracked");
    // Recording the same output again (e.g. a retry) must not duplicate it.
    assert_eq!(
        w.record_pending_outputs(&[mine], |pk| ivk.owns_owner_pk_hash(pk), &MINT, 500, 1),
        0
    );
    w.save_encrypted(dir.path(), "pw").unwrap();
    drop(w);

    let mut w = ShieldedWalletState::load_encrypted(dir.path(), "pw").unwrap();
    assert_eq!(
        w.balance_for_asset(None),
        0,
        "not spendable before it lands"
    );

    // The transaction has not landed (or the PoP lags), even long after expiry: keep the opening.
    w.synced_commitments_hex.push(hex_cm(&theirs));
    assert_eq!(w.resolve_pending_outputs(kp.nullifier_sk, 1_000_000), 0);
    assert_eq!(w.pending_outputs.len(), 1);

    // It lands at leaf 1.
    w.synced_commitments_hex.push(hex_cm(&mine));
    assert_eq!(w.resolve_pending_outputs(kp.nullifier_sk, 600), 1);
    assert!(w.pending_outputs.is_empty());
    assert_eq!(w.balance_for_asset(None), 64);
    let n = &w.notes[0];
    assert_eq!(n.leaf_index, 1);
    let utxo = n.to_utxo().unwrap();
    assert_eq!(utxo_hash(&utxo), utxo_hash(&mine), "opening is intact");
    let nf = compute_nullifier(Fr::ZERO, kp.nullifier_sk, utxo_hash(&mine), Fr::from_u64(1));
    assert_eq!(n.nullifier_hex, hex::encode(nf.to_be_bytes()));

    // Idempotent on the next sync.
    assert_eq!(w.resolve_pending_outputs(kp.nullifier_sk, 601), 0);
    assert_eq!(w.balance_for_asset(None), 64);
}

#[test]
fn recovered_note_already_spent_on_chain_is_marked_spent() {
    let kp = ShieldedKeypair::from_seed([8; 32]);
    let ivk = kp.incoming_viewing_key();
    let mine = note(kp.owner_pk_hash, 16, 5);
    let mut w = ShieldedWalletState::new([8; 32], RING);
    w.record_pending_outputs(&[mine], |pk| ivk.owns_owner_pk_hash(pk), &MINT, 9, 1);
    let nf = compute_nullifier(Fr::ZERO, kp.nullifier_sk, utxo_hash(&mine), Fr::ZERO);
    w.spent_nullifiers_hex.insert(hex::encode(nf.to_be_bytes()));
    w.synced_commitments_hex.push(hex_cm(&mine));
    assert_eq!(w.resolve_pending_outputs(kp.nullifier_sk, 10), 1);
    assert!(w.notes[0].spent);
    assert_eq!(w.balance_for_asset(None), 0);
}

#[test]
fn wallets_written_before_pending_outputs_existed_still_load() {
    let w = ShieldedWalletState::new([9; 32], RING);
    let mut v = serde_json::to_value(&w).unwrap();
    v.as_object_mut().unwrap().remove("pending_outputs");
    let old: ShieldedWalletState = serde_json::from_value(v).unwrap();
    assert!(old.pending_outputs.is_empty());
}
