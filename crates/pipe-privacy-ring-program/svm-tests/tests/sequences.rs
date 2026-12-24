//! Random sequences of deposits, transfers and withdrawals, mixed with replays, forgeries and
//! refused deposits, against a simple model of who owns what.

use pipe_privacy_ring_svm_tests::*;
use rand::{rngs::StdRng, Rng, SeedableRng};

/// Accounts whose contents a refused transaction must not change.
fn snapshot(ring: &Ring) -> (Vec<u8>, Vec<u8>, [u64; 3]) {
    let state = pipe_privacy_ring::solana_l1::ring_state_pda(&RING)
        .unwrap()
        .0;
    let balances = [vault_address(), USER, ring.payer_pk()].map(|o| ring.tokens(&o));
    (ring.data(state), ring.data(vault_address()), balances)
}

/// The vault holds exactly the unspent notes, and wallets can follow the on-chain tree.
fn check(ring: &Ring, notes: &[Note], supply: u64) {
    let owed: u64 = notes.iter().map(|n| n.amount).sum();
    let vault = ring.vault();
    assert_eq!(ring.tokens(&vault_address()), owed);
    assert_eq!(vault.tracked_balance, owed);
    assert_eq!(vault.total_shielded - vault.total_unshielded, owed);
    assert_eq!(ring.state().current_root, ring.tree.root().to_be_bytes());
    let total: u64 = [vault_address(), USER, ring.payer_pk()]
        .iter()
        .map(|o| ring.tokens(o))
        .sum();
    assert_eq!(total, supply);
}

fn largest_power_of_two(n: u64) -> u64 {
    1 << (63 - n.leading_zeros())
}

fn run(seed: u64, steps: usize) {
    println!("seed {seed}");
    let mut ring = Ring::new(seed);
    let mut dice = StdRng::seed_from_u64(seed ^ 0x5eed);
    let mut notes: Vec<Note> = Vec::new();
    let mut landed: Vec<Vec<u8>> = Vec::new();
    let supply = ring.tokens(&ring.payer_pk());
    for step in 0..steps {
        let mut inputs = Vec::new();
        let op = if notes.is_empty() {
            0
        } else {
            dice.gen_range(0..4)
        };
        if op > 0 {
            for _ in 0..dice.gen_range(1..=notes.len().min(4)) {
                inputs.push(notes.swap_remove(dice.gen_range(0..notes.len())));
            }
        }
        let sum: u64 = inputs.iter().map(|n| n.amount).sum();
        let (public, fee) = match op {
            0 => (1 << dice.gen_range(0..=6), 0),
            1 => (0, 0),
            2 => (0, dice.gen_range(0..=sum.min(3))),
            _ => {
                let public = largest_power_of_two(sum);
                (public, dice.gen_range(0..=(sum - public).min(3)))
            }
        };
        let private = if op == 0 { public } else { sum - public - fee };
        // Split what stays private at a random point.
        let first = dice.gen_range(0..=private);
        let outputs: Vec<u64> = [first, private - first]
            .into_iter()
            .filter(|a| *a > 0)
            .collect();
        let (ix, utxos) = ring.prove(&inputs, &outputs, public, fee, op == 0);
        let wire = ring.wire(&ix);

        // A forged copy first: change any one byte of the public inputs or the proof.
        let before = snapshot(&ring);
        let mut forged = ix;
        match dice.gen_range(0..5) {
            0 => forged.proof.a[dice.gen_range(0..64)] ^= 1,
            1 => forged.proof.b[dice.gen_range(0..128)] ^= 1,
            2 => forged.nullifiers[dice.gen_range(0..4)][31] ^= 1,
            3 => forged.out_commitments[dice.gen_range(0..4)][31] ^= 1,
            _ => forged.expiry_slot[31] ^= 1,
        }
        let forged = ring.wire(&forged);
        assert!(ring.send(&forged).is_err(), "step {step}: forgery accepted");
        assert_eq!(snapshot(&ring), before);

        let cu = ring
            .send(&wire)
            .unwrap_or_else(|e| panic!("step {step}, op {op}: {e}"));
        assert!(cu <= 480_000);
        notes.extend(ring.apply(&ix, &utxos));
        landed.push(wire);
        check(&ring, &notes, supply);

        // Replaying any earlier transaction changes nothing.
        let before = snapshot(&ring);
        let old = landed[dice.gen_range(0..landed.len())].clone();
        assert!(ring.send(&old).is_err(), "step {step}: replay accepted");
        assert_eq!(snapshot(&ring), before);
    }
    // No note is stuck: everything can be withdrawn.
    while !notes.is_empty() {
        let inputs: Vec<Note> = notes.drain(..notes.len().min(4)).collect();
        let sum: u64 = inputs.iter().map(|n| n.amount).sum();
        let public = largest_power_of_two(sum);
        let change: Vec<u64> = Some(sum - public).filter(|c| *c > 0).into_iter().collect();
        let (_, rest) = ring.transact(&inputs, &change, public, 0, false).unwrap();
        notes.extend(rest);
        check(&ring, &notes, supply);
    }
    assert_eq!(ring.tokens(&vault_address()), 0);
}

/// `PIPE_PRIVACY_SEQUENCE_SEED` runs one other sequence; CI passes a fresh one every night.
#[test]
fn random_sequences_keep_the_books_balanced() {
    let seed = std::env::var("PIPE_PRIVACY_SEQUENCE_SEED").ok();
    let steps = std::env::var("PIPE_PRIVACY_SEQUENCE_STEPS").ok();
    run(
        seed.map_or(7, |s| s.parse().expect("seed")),
        steps.map_or(16, |s| s.parse().expect("steps")),
    );
}
