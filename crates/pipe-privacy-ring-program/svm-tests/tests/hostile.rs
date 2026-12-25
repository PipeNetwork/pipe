//! A stranger sends the deployable program thousands of valid instructions with something altered:
//! accounts swapped for others, forged or missing, and data changed, cut or extended.
//!
//! Whatever the program accepts may only have the effect of the unaltered instruction, or none.

use pipe_privacy_ring::{
    solana_l1::*,
    state::{BPF_LOADER_UPGRADEABLE_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID},
};
use pipe_privacy_ring_svm_tests::*;
use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
use solana_address::Address;
use solana_transaction::versioned::VersionedTransaction;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

type Key = [u8; 32];

/// Program of the attacker's own, which owns forged accounts.
const FOREIGN: Key = [0x99; 32];
const SYSTEM: Key = [0; 32];

fn instructions(wire: &[u8]) -> Vec<SolanaInstruction> {
    let tx: VersionedTransaction = bincode::deserialize(wire).unwrap();
    let (keys, header) = (tx.message.static_account_keys(), tx.message.header());
    let signers = usize::from(header.num_required_signatures);
    let meta = |i: &u8| {
        let i = usize::from(*i);
        let read_only = if i < signers {
            i >= signers - usize::from(header.num_readonly_signed_accounts)
        } else {
            i >= keys.len() - usize::from(header.num_readonly_unsigned_accounts)
        };
        SolanaAccountMeta {
            pubkey: keys[i].to_bytes(),
            is_signer: i < signers,
            is_writable: !read_only,
        }
    };
    let ixs = tx.message.instructions().iter();
    ixs.map(|ix| SolanaInstruction {
        program_id: keys[usize::from(ix.program_id_index)].to_bytes(),
        accounts: ix.accounts.iter().map(meta).collect(),
        data: ix.data.clone(),
    })
    .collect()
}

/// `(lamports, owner, data)` of every account that matters. New accounts do not.
type State = BTreeMap<Key, (u64, Key, Vec<u8>)>;

struct Attack {
    ring: Ring,
    watched: Vec<Key>,
    /// What an attacker may pass instead of the right account.
    pool: Vec<Key>,
}

impl Attack {
    fn state(&self) -> State {
        let read = |k: &Key| {
            let a = self.ring.svm.get_account(&Address::from(*k))?;
            Some((*k, (a.lamports, a.owner.to_bytes(), a.data)))
        };
        self.watched.iter().filter_map(read).collect()
    }

    fn forge(&mut self, ixs: &[SolanaInstruction], dice: &mut StdRng) -> Vec<SolanaInstruction> {
        let mut ixs = ixs.to_vec();
        let at = ixs.iter().position(|ix| ix.program_id == RING).unwrap();
        let ix = &mut ixs[at];
        for _ in 0..[1, 1, 1, 2, 4][dice.gen_range(0..5)] {
            let accounts = ix.accounts.len();
            match dice.gen_range(0..10) {
                0..=3 if accounts > 0 => {
                    // The attacker signs only for itself.
                    let other = *self.pool.choose(dice).unwrap();
                    let meta = &mut ix.accounts[dice.gen_range(0..accounts)];
                    meta.pubkey = other;
                    meta.is_signer = false;
                }
                4 if accounts > 0 => {
                    let i = dice.gen_range(0..accounts);
                    ix.accounts[i].is_writable ^= true;
                }
                5 if accounts > 1 => {
                    ix.accounts
                        .swap(dice.gen_range(0..accounts), dice.gen_range(0..accounts));
                }
                6 if accounts > 0 => {
                    let i = dice.gen_range(0..accounts);
                    if dice.gen_bool(0.5) {
                        ix.accounts.remove(i);
                    } else {
                        let again = ix.accounts[dice.gen_range(0..accounts)];
                        ix.accounts.insert(i, again);
                    }
                }
                7 if !ix.data.is_empty() => {
                    let i = dice.gen_range(0..ix.data.len());
                    ix.data[i] = [0, 1, 0xff, dice.gen()][dice.gen_range(0..4)];
                }
                8 if !ix.data.is_empty() => {
                    if dice.gen_bool(0.5) {
                        ix.data.truncate(dice.gen_range(0..ix.data.len()));
                    } else {
                        ix.data.extend([0; 64][..dice.gen_range(1..64)].iter());
                    }
                }
                _ if !ix.data.is_empty() => ix.data[0] = dice.gen_range(0..20),
                _ => {}
            }
        }
        ixs
    }
}

/// `PIPE_PRIVACY_HOSTILE_SEED` and `PIPE_PRIVACY_HOSTILE_SECONDS` run it differently.
#[test]
fn altered_instructions_do_nothing_new() {
    let var = |name: &str| std::env::var(name).ok().map(|v| v.parse::<u64>().unwrap());
    let seed = var("PIPE_PRIVACY_HOSTILE_SEED").unwrap_or(1);
    let time = Duration::from_secs(var("PIPE_PRIVACY_HOSTILE_SECONDS").unwrap_or(30));
    println!("seed {seed}, {time:?}");
    let mut dice = StdRng::seed_from_u64(seed);

    let mut ring = Ring::new(seed);
    let authority = ring.payer_pk();
    let mut notes = ring.deposit(64).unwrap().1;
    notes.extend(ring.deposit(32).unwrap().1);
    // From here on, everything is signed by somebody without any rights.
    let attacker = SigningKey::from_bytes(&[0x77; 32]);
    let me = attacker.verifying_key().to_bytes();
    ring.payer = attacker.clone();
    ring.fund(me, 100_000_000_000);
    ring.put(ata(&me), SPL_TOKEN_PROGRAM_ID, token_account(me, 1_000));

    let (state, roots) = (
        ring_state_pda(&RING).unwrap().0,
        root_buffer_pda(&RING).unwrap().0,
    );
    let vault = vault_address();
    let mut watched = vec![state, roots, vault, MINT, authority];
    // Not the attacker's own: it may pay a deposit from any account it has. What it could gain is
    // missing elsewhere, because SPL Token keeps the sum.
    watched.extend([vault, USER, authority].map(|o| ata(&o)));

    let (deposit, _) = ring.prove(&[], &[16], 16, 0, true);
    let (transfer, _) = ring.prove(&notes[..1], &[60, 4], 0, 0, false);
    let (withdrawal, _) = ring.prove(&notes, &[29], 64, 3, false);
    let admin = |action: AdminAction| {
        let ix = action.instruction(&RING, &me).unwrap();
        build_and_sign_legacy_tx(&attacker, ring.bh(), &[ix]).unwrap()
    };
    let bundle = pipe_privacy_ring::ceremony::devnet_ceremony_bundle();
    let notes_to_publish = NoteBundle {
        first_nullifier: transfer.nullifiers[0],
        note_version: 2,
        bytes: vec![7; 4 * pipe_privacy_ring::encryption::HYBRID_NOTE_WIRE_LEN],
    };
    let mut wires = vec![
        ring.wire(&deposit),
        ring.wire(&transfer),
        ring.wire(&withdrawal),
        admin(AdminAction::SetDepositLimits {
            mint: MINT,
            limits: LIMITS,
        }),
        admin(AdminAction::SetDepositsPaused {
            mint: MINT,
            paused: true,
        }),
        admin(AdminAction::ProposeAuthority(me)),
        admin(AdminAction::AcceptAuthority),
        build_initialize_solana_tx(&attacker, ring.bh(), RING, bundle.vk.hash(), me, 100, 1)
            .unwrap(),
        build_expand_root_buffer_solana_tx_step(&attacker, ring.bh(), RING, 1).unwrap(),
        build_initialize_vault_solana_tx(
            &attacker,
            ring.bh(),
            RING,
            MINT,
            ata(&me),
            SPL_TOKEN_PROGRAM_ID,
            false,
            &LIMITS,
        )
        .unwrap(),
    ];
    let vk = build_upload_vk_chunk_solana_txs(&attacker, ring.bh(), RING, &bundle.vk).unwrap();
    wires.extend(vk);
    let publish =
        build_publish_notes_solana_txs(&attacker, ring.bh(), RING, &notes_to_publish, 1).unwrap();
    wires.push(publish[0].clone());
    let corpus: Vec<Vec<SolanaInstruction>> = wires.iter().map(|w| instructions(w)).collect();
    // The verifying key and whatever else the setup made.
    for meta in corpus.iter().flatten().flat_map(|ix| &ix.accounts) {
        let exists = ring.svm.get_account(&Address::from(meta.pubkey)).is_some();
        if exists && ![me, ata(&me)].contains(&meta.pubkey) && !watched.contains(&meta.pubkey) {
            watched.push(meta.pubkey);
        }
    }

    // Look-alikes: the ring's own accounts under another owner, some naming the attacker.
    let mut pool = watched.clone();
    for (i, key) in [state, roots, vault, ata(&vault), MINT]
        .into_iter()
        .enumerate()
    {
        let genuine = ring.data(key);
        let mut mine = genuine.clone();
        for at in 0..mine.len().saturating_sub(31) {
            if mine[at..at + 32] == authority {
                mine[at..at + 32].copy_from_slice(&me);
            }
        }
        for (j, (owner, data)) in [(FOREIGN, genuine), (FOREIGN, mine.clone()), (SYSTEM, mine)]
            .into_iter()
            .enumerate()
        {
            let fake = [0xa0 + (i * 3 + j) as u8; 32];
            ring.put(fake, owner, data);
            pool.push(fake);
        }
    }
    for owner in [me, vault] {
        let fake = [owner[0] ^ 0x5a; 32];
        ring.put(fake, SPL_TOKEN_PROGRAM_ID, token_account(owner, 500));
        pool.push(fake);
    }
    for ix in [&deposit, &transfer, &withdrawal] {
        for nf in &ix.nullifiers {
            pool.push(nullifier_pda(&RING, nf).unwrap().0);
        }
    }
    pool.extend([
        me,
        ata(&me),
        RING,
        SYSTEM,
        SPL_TOKEN_PROGRAM_ID,
        TOKEN_2022_PROGRAM_ID,
        BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
        FOREIGN,
        [0x42; 32],
    ]);

    let mut attack = Attack {
        ring,
        watched,
        pool,
    };
    let start = attack.ring.svm.clone();
    let untouched = attack.state();
    // What each instruction does if nothing is altered.
    let intended: Vec<Option<State>> = corpus
        .iter()
        .map(|ixs| {
            attack.ring.svm = start.clone();
            let wire = build_and_sign_legacy_tx(&attacker, attack.ring.bh(), ixs).unwrap();
            attack.ring.send(&wire).ok().map(|_| attack.state())
        })
        .collect();
    let works: Vec<bool> = intended.iter().map(Option::is_some).collect();
    assert!(works[..3].iter().all(|w| *w), "the proofs are valid");
    assert!(!works[3..8].iter().any(|w| *w), "a stranger may administer");

    let (mut sent, mut accepted) = (0u64, 0u64);
    let mut refusals = BTreeMap::<String, u64>::new();
    let clock = Instant::now();
    attack.ring.svm = start.clone();
    while clock.elapsed() < time {
        let case = dice.gen_range(0..corpus.len());
        let ixs = attack.forge(&corpus[case], &mut dice);
        let Ok(wire) = build_and_sign_legacy_tx(&attacker, attack.ring.bh(), &ixs) else {
            continue; // longer than a transaction may be
        };
        sent += 1;
        match attack.ring.send(&wire) {
            Err(e) => *refusals.entry(e).or_default() += 1,
            Ok(_) => {
                accepted += 1;
                let now = attack.state();
                let fine = now == untouched || intended[case].as_ref() == Some(&now);
                let ix = ixs.iter().find(|ix| ix.program_id == RING).unwrap();
                assert!(
                    fine,
                    "instruction {case}, altered, did something else: {ix:?}"
                );
                attack.ring.svm = start.clone();
            }
        }
    }
    assert!(
        attack.state() == untouched,
        "a refused transaction left a trace"
    );
    println!("{sent} sent, {accepted} accepted without a new effect");
    for (why, n) in &refusals {
        println!("{n:>7} {why}");
    }
    // The alterations must reach different checks, not all fail at the first.
    assert!(
        sent > 300 && refusals.len() >= 12,
        "{sent}, {}",
        refusals.len()
    );
}
