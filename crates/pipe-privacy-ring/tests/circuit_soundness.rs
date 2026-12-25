//! Can somebody prove a transfer that is not allowed? A missing constraint would not fail any test
//! that uses honest provers, and would let anyone create money.
//!
//! 1. `every_wire_follows_from_the_private_inputs` walks the constraint system itself. For all
//!    assignments, not just sampled ones, the private inputs leave a dishonest prover no choice in
//!    any other wire. So the honest prover's wires are the only candidates, and
//! 2. `the_circuit_accepts_exactly_the_allowed_transfers` may compare just those with the rules,
//!    written down here a second time, on valid transfers and on forged ones.

use ark_bn254::Fr as ArkFr;
use ark_ff::{AdditiveGroup, Field, PrimeField, Zero};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem};
use pipe_privacy_ring::{
    field::Fr,
    groth16::AnonRingCircuit,
    utxo::{
        compute_nullifier, merkle_root_from_index, owner_pk_hash_diversified, tx_binding_hash,
        utxo_hash, InputWitness, MerkleTree, PublicInputs, TransitionWitness, TxContext, Utxo,
    },
    MERKLE_DEPTH,
};
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};
use std::collections::{BTreeMap, HashMap};

type Public = PublicInputs<4, 4>;
type Witness = TransitionWitness<4, 4>;

const PRIVATE_INPUTS: usize = 4 * (1 + 8 + 2 + 1 + MERKLE_DEPTH) + 4 * 8 + 7;

fn random_fr(rng: &mut StdRng) -> Fr {
    let mut b = [0u8; 32];
    rng.fill_bytes(&mut b[1..]);
    Fr::from_be_bytes_canonical(&b).unwrap()
}

fn utxo_fields(u: &mut Utxo) -> [&mut Fr; 8] {
    [
        &mut u.owner_pk_hash,
        &mut u.asset,
        &mut u.amount,
        &mut u.blinding,
        &mut u.ring_program_id,
        &mut u.epk_x,
        &mut u.epk_y,
        &mut u.ciphertext_hash,
    ]
}

/// Everything the prover chooses.
fn private_inputs(w: &mut Witness) -> Vec<&mut Fr> {
    let mut all = Vec::with_capacity(PRIVATE_INPUTS);
    for i in &mut w.inputs {
        all.push(&mut i.is_dummy);
        all.extend(utxo_fields(&mut i.utxo));
        all.extend([
            &mut i.nullifier_sk,
            &mut i.owner_diversifier,
            &mut i.leaf_index,
        ]);
        all.extend(&mut i.path.siblings);
    }
    for o in &mut w.outputs {
        all.extend(utxo_fields(o));
    }
    let c = &mut w.tx_ctx;
    all.extend([
        &mut c.relayer_pk_hash,
        &mut c.relayer_fee,
        &mut c.unshield_recipient_hash,
        &mut c.public_delta_amount,
        &mut c.public_delta_asset,
        &mut c.expiry_slot,
        &mut c.is_shield,
    ]);
    assert_eq!(all.len(), PRIVATE_INPUTS);
    all
}

/// What the verifier sees if the prover states it truthfully. The root and the program are not the
/// prover's to choose.
fn public_of(w: &Witness, merkle_root: Fr, ring_program_id: Fr) -> Public {
    Public {
        merkle_root,
        ring_program_id,
        tx_binding_hash: tx_binding_hash(&w.tx_ctx),
        nullifiers: core::array::from_fn(|i| {
            let n = &w.inputs[i];
            let cm = utxo_hash(&n.utxo);
            // As the circuit has it: a value other than 0 or 1 gives some other domain.
            compute_nullifier(n.is_dummy, n.nullifier_sk, cm, n.leaf_index)
        }),
        out_commitments: core::array::from_fn(|j| utxo_hash(&w.outputs[j])),
    }
}

// ---------------------------------------------------------------- 1. the constraint system

/// A linear combination: wire -> coefficient. Wire 0 is the constant one.
type Row = BTreeMap<usize, ArkFr>;

fn known(row: &Row, is_known: &[bool]) -> bool {
    row.keys().all(|w| is_known[*w])
}

/// `row` if it is a constant other than zero.
fn constant(row: &Row) -> Option<ArkFr> {
    (row.len() == 1).then(|| row.get(&0).copied()).flatten()
}

/// `k * a - c`
fn minus(k: ArkFr, a: &Row, c: &Row) -> Row {
    let mut sum: Row = a.iter().map(|(w, x)| (*w, k * x)).collect();
    for (w, x) in c {
        *sum.entry(*w).or_insert(ArkFr::ZERO) -= x;
    }
    sum.retain(|_, x| !x.is_zero());
    sum
}

fn single(row: &Row) -> Option<usize> {
    match row.iter().next() {
        Some((w, c)) if row.len() == 1 && *w != 0 && *c == ArkFr::ONE => Some(*w),
        _ => None,
    }
}

#[test]
fn every_wire_follows_from_the_private_inputs() {
    let mut rng = StdRng::seed_from_u64(1);
    let mut w = a_transfer(&mut rng).1;
    // Values that occur only once show which wires are the private inputs. They need not be valid:
    // the constraints are the same for all.
    let values: Vec<ArkFr> = private_inputs(&mut w)
        .into_iter()
        .map(|f| {
            *f = random_fr(&mut rng);
            to_ark(*f)
        })
        .collect();
    let public = public_of(&w, random_fr(&mut rng), random_fr(&mut rng));
    let cs = ConstraintSystem::<ArkFr>::new_ref();
    AnonRingCircuit::from_witness(&public, &w)
        .generate_constraints(cs.clone())
        .unwrap();
    cs.finalize();
    let instance = cs.num_instance_variables();
    let wires = instance + cs.num_witness_variables();
    let matrices = cs.to_matrices().unwrap();
    assert_eq!(matrices.len(), 1, "another kind of constraint");
    let matrices = matrices.into_values().next().unwrap();
    let row = |m: usize, i: usize| {
        let mut row = Row::new();
        for (c, w) in &matrices[m][i] {
            *row.entry(*w).or_insert(ArkFr::ZERO) += c;
        }
        row.retain(|_, c| !c.is_zero());
        row
    };
    let constraints: Vec<[Row; 3]> = (0..cs.num_constraints())
        .map(|i| [row(0, i), row(1, i), row(2, i)])
        .collect();
    assert!(constraints.len() > 40_000, "{}", constraints.len());

    let mut is_known = vec![false; wires];
    is_known[0] = true;
    let assignment = cs.witness_assignment().unwrap();
    let mut first = HashMap::new();
    for (i, v) in assignment.iter().enumerate() {
        first.entry(*v).or_insert(instance + i);
    }
    for v in &values {
        assert!(!std::mem::replace(&mut is_known[first[v]], true));
    }

    // b * (b - 1) = 0
    let mut is_bit = vec![false; wires];
    // d * e = 0, by d
    let mut zero_products: HashMap<Vec<(usize, ArkFr)>, usize> = HashMap::new();
    let key = |r: &Row| r.iter().map(|(w, c)| (*w, *c)).collect::<Vec<_>>();
    for [a, b, c] in &constraints {
        if !c.is_empty() {
            continue;
        }
        if let Some(bit) = single(a) {
            if *b == Row::from([(0, -ArkFr::ONE), (bit, ArkFr::ONE)]) {
                is_bit[bit] = true;
            }
        }
        if let Some(e) = single(b) {
            zero_products.insert(key(a), e);
        }
    }
    let powers_of_two: HashMap<ArkFr, usize> = std::iter::successors(Some(ArkFr::ONE), |x| {
        Some(x.double()) // up to 2^200: far from the modulus, so sums of bits cannot wrap around
    })
    .take(200)
    .enumerate()
    .map(|(i, x)| (x, i))
    .collect();

    // Which wires does a constraint determine, given the known ones?
    let determined = |[a, b, c]: &[Row; 3], is_known: &[bool]| -> Vec<usize> {
        // Constant times row, equal to row: a linear equation.
        let linear = match (constant(a), constant(b)) {
            _ if a.is_empty() || b.is_empty() => Some(c.clone()),
            (Some(k), _) => Some(minus(k, b, c)),
            (_, Some(k)) => Some(minus(k, a, c)),
            _ => None,
        };
        if let Some(sum) = linear {
            let open: Vec<_> = sum.iter().filter(|(w, _)| !is_known[**w]).collect();
            let mut seen = std::collections::HashSet::new();
            let binary = |sign: ArkFr| {
                open.iter()
                    .all(|(w, c)| is_bit[**w] && powers_of_two.contains_key(&(sign * **c)))
            };
            if open.len() == 1
                || (open.iter().all(|(_, c)| seen.insert(**c))
                    && (binary(ArkFr::ONE) || binary(-ArkFr::ONE)))
            {
                return open.into_iter().map(|(w, _)| *w).collect();
            }
            return Vec::new();
        }
        if !known(a, is_known) {
            return Vec::new();
        }
        let open: Vec<usize> = c.keys().filter(|w| !is_known[**w]).copied().collect();
        if known(b, is_known) && open.len() == 1 {
            return open;
        }
        // d * inv = 1 - e together with d * e = 0: e is 1 if d = 0, and 0 otherwise.
        if let Some(&e) = zero_products.get(&key(a)) {
            if single(b).is_some() && *c == Row::from([(0, ArkFr::ONE), (e, -ArkFr::ONE)]) {
                return vec![e];
            }
        }
        Vec::new()
    };
    let mut open: Vec<&[Row; 3]> = constraints.iter().collect();
    loop {
        let before = open.len();
        open.retain(|constraint| {
            for w in determined(constraint, &is_known) {
                is_known[w] = true;
            }
            !constraint.iter().all(|r| known(r, &is_known))
        });
        if open.len() == before {
            break;
        }
    }

    // What is left: the root, which the program compares with its own, ...
    assert!(!is_known[1]);
    assert!(is_known[2..instance].iter().all(|k| *k));
    // ... and one helper per comparison of two assets. Its value does not matter: no other
    // constraint uses it.
    let free: Vec<usize> = (instance..wires).filter(|w| !is_known[*w]).collect();
    assert_eq!(free.len(), 9 * 9, "a wire the prover may choose");
    let mut uses = vec![0; wires];
    for w in constraints.iter().flatten().flat_map(|r| r.keys()) {
        uses[*w] += 1;
    }
    assert!(free.iter().all(|w| uses[*w] <= 1));
}

// ---------------------------------------------------------------- 2. the rules

fn to_ark(f: Fr) -> ArkFr {
    ArkFr::from_be_bytes_mod_order(&f.to_be_bytes())
}

fn below(f: Fr, bits: u32) -> Option<u64> {
    let b = f.to_be_bytes();
    let v = u64::from_be_bytes(b[24..].try_into().unwrap());
    (b[..24] == [0; 24] && (bits == 64 || v >> bits == 0)).then_some(v)
}

/// The rules of a private transfer, in integers. `None` if one is broken.
fn check(p: &Public, w: &Witness) -> Option<()> {
    let rule = |ok: bool| ok.then_some(());
    let bit = |f: Fr| rule(f == Fr::ZERO || f == Fr::ONE);
    let mut sums: HashMap<[u8; 32], i128> = HashMap::new();
    let mut add = |asset: Fr, amount: i128| *sums.entry(asset.to_be_bytes()).or_default() += amount;
    for (n, nullifier) in w.inputs.iter().zip(&p.nullifiers) {
        let amount = below(n.utxo.amount, 64)?;
        let leaf = below(n.leaf_index, MERKLE_DEPTH as u32)?;
        let commitment = utxo_hash(&n.utxo);
        bit(n.is_dummy)?;
        if n.is_dummy == Fr::ONE {
            rule(amount == 0)?;
        } else {
            rule(merkle_root_from_index(commitment, leaf, &n.path) == p.merkle_root)?;
        }
        rule(n.utxo.ring_program_id == p.ring_program_id)?;
        let owner = owner_pk_hash_diversified(n.nullifier_sk, n.owner_diversifier);
        rule(n.utxo.owner_pk_hash == owner)?;
        rule(
            compute_nullifier(n.is_dummy, n.nullifier_sk, commitment, n.leaf_index) == *nullifier,
        )?;
        add(n.utxo.asset, amount.into());
    }
    for (o, commitment) in w.outputs.iter().zip(&p.out_commitments) {
        rule(o.ring_program_id == p.ring_program_id)?;
        rule(utxo_hash(o) == *commitment)?;
        add(o.asset, -i128::from(below(o.amount, 64)?));
    }
    let c = &w.tx_ctx;
    bit(c.is_shield)?;
    below(c.expiry_slot, 64)?;
    rule(tx_binding_hash(c) == p.tx_binding_hash)?;
    let public: i128 = below(c.public_delta_amount, 64)?.into();
    let shield = c.is_shield == Fr::ONE;
    add(c.public_delta_asset, if shield { public } else { -public });
    add(c.public_delta_asset, -i128::from(below(c.relayer_fee, 64)?));
    rule(sums.values().all(|s| *s == 0))
}

fn accepted(p: &Public, w: &Witness) -> bool {
    let cs = ConstraintSystem::<ArkFr>::new_ref();
    AnonRingCircuit::from_witness(p, w)
        .generate_constraints(cs.clone())
        .unwrap();
    cs.is_satisfied().unwrap()
}

/// A valid transfer of up to four notes in up to two assets, with a deposit or a withdrawal.
fn a_transfer(rng: &mut StdRng) -> (Public, Witness) {
    let program = random_fr(rng);
    let assets = [random_fr(rng), random_fr(rng)];
    let real = rng.gen_range(0..=4);
    let two_assets = rng.gen_bool(0.5);
    let mut held = [0u128; 2];
    let mut tree = MerkleTree::new();
    for _ in 0..rng.gen_range(0..9) {
        tree.insert(random_fr(rng)).unwrap();
    }
    let mut inputs: Vec<InputWitness> = (0..4)
        .map(|i| {
            let kind = usize::from(two_assets && rng.gen_bool(0.5));
            let is_real = i < real;
            let (nullifier_sk, owner_diversifier) = (random_fr(rng), random_fr(rng));
            let amount = if is_real {
                rng.gen_range(0..1u64 << 62)
            } else {
                0
            };
            held[kind] += u128::from(amount);
            let mut n = InputWitness {
                is_dummy: if is_real { Fr::ZERO } else { Fr::ONE },
                utxo: a_note(rng, assets[kind], amount, program),
                nullifier_sk,
                owner_diversifier,
                leaf_index: Fr::from_u64(rng.gen_range(0..1 << MERKLE_DEPTH)),
                path: Default::default(),
            };
            n.utxo.owner_pk_hash = owner_pk_hash_diversified(nullifier_sk, owner_diversifier);
            if is_real {
                let leaf = tree.insert(utxo_hash(&n.utxo)).unwrap().0;
                n.leaf_index = Fr::from_u64(leaf);
            }
            n
        })
        .collect();
    for n in &mut inputs {
        let leaf = below(n.leaf_index, 64).unwrap();
        match tree.proof(leaf) {
            Some(path) if n.is_dummy == Fr::ZERO => n.path = path,
            _ => n.path.siblings.fill_with(|| random_fr(rng)),
        }
    }

    // The public amount and the fee are in the first asset.
    let is_shield = rng.gen_bool(0.5);
    let public = if is_shield {
        rng.gen_range(0..1u64 << 62)
    } else {
        rng.gen_range(0..=held[0].min(u64::MAX.into())) as u64
    };
    if is_shield {
        held[0] += u128::from(public);
    } else {
        held[0] -= u128::from(public);
    }
    let fee = rng.gen_range(0..=held[0].min(1 << 40)) as u64;
    held[0] -= u128::from(fee);
    // Two outputs per asset: 5 * 2^62 at most, so neither exceeds 64 bits.
    let mut outputs = Vec::new();
    for (sum, asset) in held.into_iter().zip(assets) {
        let first = rng.gen_range(sum / 3..=sum / 2);
        for amount in [first, sum - first] {
            outputs.push(a_note(rng, asset, amount.try_into().unwrap(), program));
        }
    }
    let w = Witness {
        inputs: inputs.try_into().ok().unwrap(),
        outputs: outputs.try_into().ok().unwrap(),
        tx_ctx: TxContext {
            relayer_pk_hash: random_fr(rng),
            relayer_fee: Fr::from_u64(fee),
            unshield_recipient_hash: random_fr(rng),
            public_delta_amount: Fr::from_u64(public),
            public_delta_asset: assets[0],
            expiry_slot: Fr::from_u64(rng.gen()),
            is_shield: Fr::from_u64(is_shield.into()),
        },
    };
    (public_of(&w, tree.root(), program), w)
}

fn a_note(rng: &mut StdRng, asset: Fr, amount: u64, ring_program_id: Fr) -> Utxo {
    Utxo {
        owner_pk_hash: random_fr(rng),
        asset,
        amount: Fr::from_u64(amount),
        blinding: random_fr(rng),
        ring_program_id,
        epk_x: random_fr(rng),
        epk_y: random_fr(rng),
        ciphertext_hash: random_fr(rng),
    }
}

fn two_to_the(n: u32) -> Fr {
    (0..n).fold(Fr::ONE, |x, _| x + x)
}

/// Ways to get more out than went in, for somebody who is free to choose every private value.
fn forge(rng: &mut StdRng, w: &mut Witness) {
    let extra = Fr::from_u64(rng.gen_range(1..1 << 40));
    let (i, j) = (rng.gen_range(0..4), rng.gen_range(0..3));
    match rng.gen_range(0..12) {
        // More than there is, or less than nothing.
        0 => w.outputs[j].amount = w.outputs[j].amount + extra,
        1 => {
            w.outputs[j].asset = w.outputs[j + 1].asset;
            w.outputs[j].amount = w.outputs[j].amount + extra;
            w.outputs[j + 1].amount = Fr::ZERO - extra;
        }
        // Amounts that wrap around in 64 bits.
        2 => w.outputs[j].amount = w.outputs[j].amount + two_to_the(64),
        3 => w.inputs[i].utxo.amount = w.inputs[i].utxo.amount + extra,
        // A dummy with money, or a note that is not in the tree.
        4 => {
            w.inputs[i].is_dummy = Fr::ONE;
            w.inputs[i].utxo.amount = extra;
            w.outputs[0].amount = w.outputs[0].amount + extra;
        }
        5 => {
            w.inputs[i].is_dummy = Fr::from_u64(rng.gen_range(2..9));
            w.inputs[i].utxo.amount = extra;
            w.outputs[0].amount = w.outputs[0].amount + extra;
        }
        6 => {
            w.inputs[i].is_dummy = Fr::ZERO;
            w.inputs[i].utxo.amount = extra;
            w.outputs[0].amount = w.outputs[0].amount + extra;
        }
        // The same note at another place, which would give it a second nullifier.
        7 => w.inputs[i].leaf_index = w.inputs[i].leaf_index + two_to_the(MERKLE_DEPTH as u32),
        8 => w.inputs[i].leaf_index = w.inputs[i].leaf_index + Fr::ONE,
        // Something worthless for something valuable.
        9 => w.outputs[j].asset = random_fr(rng),
        // A deposit that counts twice, or a negative fee.
        10 => {
            w.tx_ctx.is_shield = Fr::from_u64(2);
            let paid = w.tx_ctx.public_delta_amount;
            w.outputs[0].amount = w.outputs[0].amount + paid;
        }
        _ => {
            w.tx_ctx.relayer_fee = w.tx_ctx.relayer_fee - extra - Fr::from_u64(1 << 41);
            w.outputs[0].amount = w.outputs[0].amount + extra + Fr::from_u64(1 << 41);
        }
    }
}

#[test]
fn the_circuit_accepts_exactly_the_allowed_transfers() {
    // Every private value altered on its own, with the public values left alone and with matching
    // ones; then the forgeries above.
    const SWEEP: usize = 2 * PRIVATE_INPUTS;
    const CASES: usize = SWEEP + 240;
    let next = std::sync::atomic::AtomicUsize::new(0);
    let accepted_changes = std::sync::atomic::AtomicUsize::new(0);
    let work = || loop {
        use std::sync::atomic::Ordering::Relaxed;
        let case = next.fetch_add(1, Relaxed);
        if case >= CASES {
            return;
        }
        let mut rng = StdRng::seed_from_u64(case as u64);
        let (public, mut w) = a_transfer(&mut rng);
        if case.is_multiple_of(8) {
            assert_eq!(
                check(&public, &w),
                Some(()),
                "case {case}: not a valid transfer"
            );
            assert!(
                accepted(&public, &w),
                "case {case}: refused a valid transfer"
            );
        }
        let restate = if case < SWEEP {
            let by = [Fr::ONE, Fr::ZERO - Fr::ONE, random_fr(&mut rng)][rng.gen_range(0..3)];
            let field = &mut private_inputs(&mut w)[case / 2];
            **field = **field + by;
            case % 2 == 1
        } else {
            forge(&mut rng, &mut w);
            true
        };
        let public = if restate {
            public_of(&w, public.merkle_root, public.ring_program_id)
        } else {
            public
        };
        let allowed = check(&public, &w).is_some();
        assert_eq!(accepted(&public, &w), allowed, "case {case}");
        assert!(
            restate || !allowed || is_path_of_a_dummy(case / 2, &w),
            "case {case}"
        );
        if case >= SWEEP {
            assert!(!allowed || harmless(&w), "case {case}: money from nothing");
        }
        accepted_changes.fetch_add(allowed.into(), Relaxed);
    };
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(2, |n| n.get().min(4)) {
            s.spawn(work);
        }
    });
    // Blinding factors, recipients and the like may be anything.
    let changes = accepted_changes.into_inner();
    assert!((60..CASES / 2).contains(&changes), "{changes}");
}

/// The only private values that are not bound to anything public.
fn is_path_of_a_dummy(field: usize, w: &Witness) -> bool {
    let per_input = 12 + MERKLE_DEPTH;
    field < 4 * per_input
        && field % per_input >= 12
        && w.inputs[field / per_input].is_dummy == Fr::ONE
}

/// Some forgeries turn out to change nothing that matters, e.g. where a dummy pretends to be, or
/// what an empty output is of.
fn harmless(w: &Witness) -> bool {
    let sum = |amounts: &mut dyn Iterator<Item = Fr>| amounts.fold(Fr::ZERO, |a, b| a + b);
    let c = &w.tx_ctx;
    let paid_in = c.is_shield * c.public_delta_amount;
    let paid_out = c.public_delta_amount - paid_in + c.relayer_fee;
    sum(&mut w.inputs.iter().map(|i| i.utxo.amount)) + paid_in
        == sum(&mut w.outputs.iter().map(|o| o.amount)) + paid_out
}
