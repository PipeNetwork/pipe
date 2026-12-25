//! What does the time tell that a wallet takes? Edges see the pauses between its requests.
//!
//! On 2026-12-25: a payment takes the same time for 1, 2 and 4 notes, to about 1 %. A note of ours
//! takes 0.1 ms longer than another, which is why `pipe privacy sync` decrypts none before the edge
//! has answered everything.
//!
//! Slow and only meaningful in a release build:
//! `cargo test --release -p pipe-privacy-ring --test timing -- --ignored --nocapture`

use pipe_privacy_ring::{
    encryption::{encrypt_note_hybrid, trial_decrypt_diversified_bucket_uniform},
    field::Fr,
    prover::{ClientProver, HybridOutputSpec, OwnedNote, ShieldedAddressV2, ShieldedKeypair},
    utxo::{utxo_hash, DenominationPolicy, MerkleTree, TxContext},
};
use rand::{rngs::StdRng, SeedableRng};

const RING_ID: [u8; 32] = [7u8; 32];

/// CPU time of this process in milliseconds. Other programs do not disturb it much.
fn cpu_ms() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let after_name = stat.rsplit(')').next().unwrap();
    let fields: Vec<&str> = after_name.split_whitespace().collect();
    let ticks = |i: usize| fields[i].parse::<u64>().unwrap();
    (ticks(11) + ticks(12)) * 10
}

/// Run the cases in turn, `rounds` times. Prints and returns the median of each in milliseconds.
fn compare(rounds: usize, cases: &mut [(&str, &mut dyn FnMut())]) -> Vec<u64> {
    let mut times = vec![Vec::new(); cases.len()];
    for _ in 0..rounds {
        for (i, (_, run)) in cases.iter_mut().enumerate() {
            let start = cpu_ms();
            run();
            times[i].push(cpu_ms() - start);
        }
    }
    let mut medians = Vec::new();
    for ((name, _), t) in cases.iter().zip(&mut times) {
        t.sort_unstable();
        println!("{name}: median {} ms, all {t:?}", t[rounds / 2]);
        medians.push(t[rounds / 2]);
    }
    medians
}

fn note(rng: &mut StdRng, to: &ShieldedAddressV2, n: u64) -> OwnedNote {
    let (utxo, _) = encrypt_note_hybrid(
        rng,
        &to.viewing_pk,
        &to.viewing_mlkem768_pk,
        to.owner_fr(),
        Fr::ZERO,
        Fr::from_u64(1_000_000_007 * (n + 1)),
        Fr::from_u64(n + 1),
        &RING_ID,
        ClientProver::new_devnet(RING_ID, DenominationPolicy::Unrestricted).ring_program_id_fr,
        [0; 16],
    )
    .unwrap();
    OwnedNote {
        utxo,
        leaf_index: n,
        path: pipe_privacy_ring::utxo::MerklePath::zero(),
    }
}

#[test]
#[ignore = "a measurement, for release builds"]
fn proving_does_not_tell_how_many_notes_are_spent() {
    let mut rng = StdRng::seed_from_u64(1);
    let prover = ClientProver::new_devnet(RING_ID, DenominationPolicy::Unrestricted);
    let alice = ShieldedKeypair::from_seed([1; 32]);
    let bob = ShieldedKeypair::from_seed([2; 32]).shielded_address_v2();
    let mut notes: Vec<_> = (0..4)
        .map(|n| note(&mut rng, &alice.shielded_address_v2(), n))
        .collect();
    let mut tree = MerkleTree::new();
    for n in &notes {
        tree.insert(utxo_hash(&n.utxo)).unwrap();
    }
    for n in &mut notes {
        n.path = tree.proof(n.leaf_index).unwrap();
    }
    let mut pay = |inputs: usize| {
        let total: u64 = (1..=inputs as u64).map(|n| 1_000_000_007 * n).sum();
        let out = |amount| HybridOutputSpec {
            recipient: bob.clone(),
            asset: Fr::ZERO,
            amount,
            memo: [0; 16],
        };
        let outs = match total {
            0 => vec![],
            t => vec![out(t / 3), out(t - t / 3)],
        };
        let ctx = TxContext {
            relayer_pk_hash: Fr::ZERO,
            relayer_fee: Fr::ZERO,
            unshield_recipient_hash: Fr::ZERO,
            public_delta_amount: Fr::ZERO,
            public_delta_asset: Fr::ZERO,
            expiry_slot: Fr::from_u64(1000),
            is_shield: Fr::ZERO,
        };
        prover
            .build_transfer_hybrid(&mut rng, &alice, &notes[..inputs], &outs, tree.root(), ctx)
            .unwrap();
    };
    pay(1);
    let pay = std::cell::RefCell::new(pay);
    let t = compare(
        9,
        &mut [
            ("1 note", &mut || pay.borrow_mut()(1)),
            ("2 notes", &mut || pay.borrow_mut()(2)),
            ("4 notes", &mut || pay.borrow_mut()(4)),
        ],
    );
    let more = t[2] as f64 / t[0] as f64 - 1.0;
    println!("4 notes against 1: {:+.1} %", more * 100.0);
    assert!(more.abs() < 0.03, "the time tells how many notes are spent");
}

#[test]
#[ignore = "a measurement, for release builds"]
fn time_to_try_notes() {
    let mut rng = StdRng::seed_from_u64(2);
    let alice = ShieldedKeypair::from_seed([1; 32]);
    let bob = ShieldedKeypair::from_seed([2; 32]);
    let program = pipe_privacy_ring::prover::pubkey_to_fr(&RING_ID);
    let mut bucket = |to: &ShieldedAddressV2| {
        let (utxo, wire) = encrypt_note_hybrid(
            &mut rng,
            &to.viewing_pk,
            &to.viewing_mlkem768_pk,
            to.owner_fr(),
            Fr::ZERO,
            Fr::from_u64(5),
            Fr::from_u64(6),
            &RING_ID,
            program,
            [0; 16],
        )
        .unwrap();
        vec![(0, wire, utxo_hash(&utxo)); 200]
    };
    let mine = bucket(&alice.shielded_address_v2());
    let other = bucket(&bob.shielded_address_v2());
    let pool = alice.incoming_viewing_key().expanded_hybrid_pool();
    let try_all = |b: &[_], expect: usize| {
        let found = trial_decrypt_diversified_bucket_uniform(&pool, &RING_ID, b);
        assert_eq!(found.len(), expect);
    };
    let t = compare(
        9,
        &mut [
            ("200 of ours", &mut || try_all(&mine, 200)),
            ("200 of others", &mut || try_all(&other, 0)),
        ],
    );
    println!("each of ours: {:+.0} us", (t[0] as f64 - t[1] as f64) * 5.0);
}
