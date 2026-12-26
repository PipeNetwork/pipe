# Privacy Ring: brief for auditors

A shielded pool for one SPL token on Solana. Deposits, private transfers (4 notes in, 4 out) and
withdrawals carry a Groth16 proof over BN254. Edge PoPs relay transfers through 2 or 3 mix hops and
serve the ring's history to wallets. No outside party has reviewed any of this yet.

The claims, what each rests on, and the known limits are in `lean/pipe-lean-sbpf/SOUNDNESS.md`.
Launch and operation are in `docs/privacy-ring-runbook.md`.

## Scope, most important first

| Part | Files | A bug could |
| --- | --- | --- |
| Circuit | `crates/pipe-privacy-ring/src/{groth16,utxo,poseidon,poseidon_constants}.rs` | create money, unnoticed |
| Program | `crates/pipe-privacy-ring-program/src/`; `crates/pipe-privacy-ring/src/{verifier,state,solana_l1,syscalls,field}.rs` | empty the vault, or lock it |
| Key ceremony | `crates/pipe-privacy-ring/src/ceremony.rs` | allow forged proofs |
| Wallet | `src/privacy.rs`, `src/privacy/`, `crates/pipe-privacy-ring/src/{store,prover,encryption}.rs` | lose or reveal a user's notes, or pay twice |
| Edge and mixing | `crates/pipe-edge/src/{privacy,privacy_l1}.rs`, `crates/pipe-privacy-ring/src/onion.rs` | reveal who pays whom, or drain relayer keys |

Out of scope, because the first launch does not use them: `epoch_nullifier.rs`, `quorum.rs`,
`vrf_route.rs`, `privacy_pass.rs` (the edge can check such passes, but no setting turns that on),
the wallet's `--witness-quorum-file`, and the post-quantum instructions (tags 5 to 11). Please
confirm that the deployable program really refuses the last, and Token-2022 vaults.

## What must hold

1. The vault never holds less than all unspent notes are worth together.
2. A note is spent at most once, and only by its owner.
3. Nobody can stop withdrawals: not the authority, not the guardian. Exceptions are the upgrade
   authority and a mint's freeze authority.
4. Nobody can change what a proof commits to: recipient, amount, fee, relayer, token, expiry.
5. A dishonest edge or relayer can delay, but not steal, and cannot make a wallet pay twice.
6. An edge does not learn which notes belong to a wallet. No single mix hop learns both ends.

## Where we would look first

- `is_dummy` switches off membership and ownership of an input. It must be 0 or 1, and a dummy
  must be worth nothing.
- Range checks: 64 bits for amounts and the fee, `MERKLE_DEPTH` for the leaf index. Without the
  latter a note would have several nullifiers.
- `poseidon.rs` hashes pairs with zero capacity to match `sol_poseidon`. Domains are separated by
  the inputs. Is that enough everywhere it is used?
- The `unsafe` code. Account parsing and CPIs are in `sbf_runtime.rs`; the rest are syscalls in
  `pda.rs`, `poseidon.rs`, `verifier.rs` and `syscalls.rs`. None of it uses `solana-program`.
- Nullifier accounts may have been given SOL before they are created.
- A wallet decides whether a payment landed (`store.rs`: `reconcile_pending_spends`,
  `settle_at_checkpoint`). Calling a landed payment failed makes the user pay twice.
- The ceremony's Phase 1 import, its contribution proofs, and `verify_starting_point`: the first
  key is computed again and compared, since a transcript can name any Phase 1.
- What a payment shows on chain could identify the payer: the Merkle root (`spend_anchor`) and the
  expiry (`default_expiry_slot`) are made the same for many wallets.

## Known limits

- With one RPC node a wallet believes that node. `--l1-check-rpc-url` adds a second.
- The tree holds 2^26 notes, about 16.7 million transactions. After three quarters of that the
  program accepts only withdrawals, and a new ring is needed.
- Small pools hide little; see the runbook.
- A wallet's IP address is visible to the edge it uses, and to its mix hops whenever it syncs. The
  last hop sees it right before a payment if the wallet has not asked that hop for ten minutes.
- Groth16 and the BN254 curve are not post-quantum. Note encryption is hybrid.
- Machine-checked proofs in `lean/` are about a model, not about the Rust code.

## Reproduce

Linux x86-64. The program builds to the same hash everywhere:

```sh
scripts/build-privacy-program.sh
cargo test --release -p pipe-privacy-ring              # circuit_soundness, security_suite, ...
cargo test --release -p pipe --test privacy_cli_e2e --test privacy_chain_recovery
cargo test --release -p pipe-edge privacy
(cd crates/pipe-privacy-ring-program/svm-tests && cargo test)   # the deployable program
scripts/test-privacy-mutants.sh                        # hours: 41 broken checks, all noticed
scripts/test-privacy-localnet.sh                       # a launch, on a local validator
scripts/test-privacy-cluster.py                        # several validators, with failures
```

`PIPE_PRIVACY_HOSTILE_SEED` and `PIPE_PRIVACY_HOSTILE_SECONDS` make the attack test on the program
run longer and differently. Fuzz targets are `fuzz/fuzz_targets/privacy_*.rs`.
