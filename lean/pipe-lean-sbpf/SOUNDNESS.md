# Soundness & Trust Boundary (`pipe-lean-sbpf` / `AnonRing`)

Modeled on the claim-classification rubric used in [`anthropics/crypto-notes` (`000012-pq-zcash/SOUNDNESS.md`)](https://github.com/anthropics/crypto-notes/tree/main/notes/000012-pq-zcash/SOUNDNESS.md). Every theorem audited by `lake exe pipe-lean-sbpf audit-lib` depends **only** on Lean's three standard axioms (`propext`, `Quot.sound`, `Classical.choice`) — zero `sorry`, `admit`, `native_decide`, or custom `axiom` declarations.

## Claim Terms

| Word | Meaning |
|---|---|
| **proved** | Machine-checked Lean 4 theorem accepted by Lean's kernel using only `{propext, Quot.sound, Classical.choice}`. |
| **checked** | Verified mechanically by a non-theorem tool (e.g., `Scripts/test_canaries.sh`, `scripts/test-privacy-mutants.sh`, `cargo deny`, `clippy -D warnings`). |
| **tested** | Exercised on concrete vectors and E2E harnesses in Rust (`security_suite`, `svm_processor_e2e`, `privacy_edge_e2e`, `privacy_cli_e2e`). |
| **assumed** | Cryptographic or operational assumption (`A1`–`A5`) explicitly NOT proved inside Lean. |
| **trusted** | Tool, compiler, runtime, or host component (`T1`–`T5`) whose bug would weaken the guarantee. |

## Machine-Checked Theorems (`audit-lib`: 20 theorems)

**How hash security enters.** Poseidon has collisions (`poseidon_collision_exists` proves it), so
"Poseidon is collision-free" is false. A theorem assuming it would be vacuous: it would prove
anything. Earlier versions of these theorems took exactly that hypothesis. Each theorem that
relies on the hash now concludes: *the property holds, or these two specific hash inputs, named in
the statement and built from the theorem's own data, collide*. Breaking the property therefore
means exhibiting a collision, which A2 assumes nobody can do.

| Claim | Status | Rests On | Theorem |
|---|---|---|---|
| sBPF instruction encode/decode round-trip | proved | T1 | `PipeSbpf.Proofs.decode_encode_insn` |
| Compiled sBPF programs only invoke allowlisted syscalls | proved | T1 | `PipeSbpf.Proofs.compile_syscalls_allowed` |
| Zero fuel halts without stepping | proved | T1 | `PipeSbpf.Proofs.exec_fuel_zero` |
| Halted sBPF VM state is stable | proved | T1 | `PipeSbpf.Proofs.exec_halted_stable` |
| Compiled SBPFv3 ELF meets minimum header/section bounds | proved | T1 | `PipeSbpf.Proofs.elf_min_size` |
| Canonical `< p` BN254 scalar byte decoding is injective | proved | T1 | `AnonRing.canonical_encoding_injective` |
| 64-bit / 26-bit binary range-check constraints are sound | proved | T1 | `AnonRing.range_check_soundness` |
| Multi-asset balance conservation cannot wrap/overflow in `Fr` | proved | T1 | `AnonRing.no_overflow_multi_asset_conservation` |
| Two valid spends of the same note at the same leaf publish the same nullifier, or a Poseidon collision can be read off the witnesses | proved | A2, T1 | `AnonRing.no_double_spend_soundness` |
| The same holds for two spends of the same leaf under the same Merkle root (Merkle binding) | proved | A2, T1 | `AnonRing.no_double_spend_from_merkle_root` |
| Poseidon collisions exist (so collision-freeness can never be assumed) | proved | T1 | `AnonRing.poseidon_collision_exists` |
| Distinct private owner diversifiers yield distinct `owner_pk_hash` values, or a named collision (distinctness only, not unlinkability) | proved | A2, T1 | `AnonRing.diversified_owner_unlinkable_distinct` |
| Changing any `TxContext` field changes `tx_binding_hash`, or the inputs of one of its seven pair hashes collide | proved | A2, T1 | `AnonRing.relayer_anti_malleability` |
| Dummy inputs carry amount 0, do not affect balances, and cannot share a nullifier with a real input without a collision. That observers cannot tell them apart is *not* proved | proved | A2, T1 | `AnonRing.dummy_utxo_indistinguishability` |
| Constant-shape `(N_IN, N_OUT)` circuit soundness | proved | T1 | `AnonRing.circuit_soundness` |
| Constant-shape `(N_IN, N_OUT)` circuit completeness | proved | T1 | `AnonRing.circuit_completeness` |
| A Lean model of the verifier (`evalVerifierCode`, returned through a two-instruction sBPF program) accepts iff `AnonRingVerifierSpec` holds. This is **not** a proof about the Rust verifier or the deployed bytecode; their agreement with the model is tested only (T2) | proved | T1 | `AnonRing.SbpfBridge.verifier_model_iff_spec` |
| Once `classical_sunset = true`, the verifier model always rejects v1 Groth16 with code `9` | proved | T1 | `AnonRing.SbpfBridge.sunset_rejects_v1_groth16` |
| In a strictly sorted epoch nullifier list, `xs[i] < target < xs[i+1]` implies `target ∉ xs` | proved | T1 | `AnonRing.EpochNullifier.sorted_adjacent_implies_absent` |
| Epoch accumulator checking `e`, `e - 1`, and strictly sorted pruned epochs prevents double-spend across `[noteCreatedEpoch, e]` | proved | T1 | `AnonRing.EpochNullifier.epoch_accumulator_prevents_double_spend` |

## What Is Checked / Tested (Not Proved in Lean)

| Component | Status | Rests On | Verification |
|---|---|---|---|
| `AnonRingCircuit<4,4>` GR1CS/R1CS Rust synthesis (with private `owner_diversifier`) & EIP-197 G1/G2 parity | tested | T2, T3 | `security_suite::test_14`, `test_21` |
| Phase-1 Powers-of-Tau SRS (`.ptau` BN254 `Fq` check + `a·G2`/`α` transition pairing) & Phase-2 multi-party ceremony transcript (`r_pok` + `tau`/`alpha`/`beta` BGM17 Schnorr PoKs, ephemeral ML-DSA-65 signing, `pk`/`vk` pairing consistency, mainnet devnet-VK guard) | tested | A3, T2 | `security_suite::test_15`, `test_21`, `test_23` |
| Constant-shape `PRV1` / `PRV2` Edge sBPF ELF (`Examples/PrivacyPreVerifier.lean`), raw `unshield_recipient_pubkey` binding, & ephemeral burn-key dummy outputs | proved (safety) + tested (exec) | T1, T2 | `Scripts/test_canaries.sh`, `sbpf_preverify.rs`, `security_suite::test_21`, `privacy_edge_e2e.rs` |
| Rust `pipe-privacy-ring-program`: live Solana SBF `cdylib`, bump allocator (`SBF_HEAP_START_ADDRESS = 0x300000000`, `32 KiB`), `sol_panic_` handler, `entrypoint` & ABI runtime (`sbf_runtime.rs`, System `CreateAccount`/`realloc`, SPL Token & Token-2022 `TransferChecked` CPI, fail-closed TLV parser, vault-aware `<= 1232` B `TAG_TRANSACT_VAULT`), `sol_poseidon` hashing + batched 27-hash `RingState::insert_leaves_4`, multi-asset vault binding (`asset_id_fp`, `token_program`, `discriminator`), 1-to-1 shield fee rejection (`relayer_fee == 0`), 2-step timelocked PQ upgrade (`ProposePqVerifier → ActivatePqVerifier`), hardcoded NUMS `BN254_TRIPWIRE_CHALLENGE_G1`, sequential one-time `PqProofBufferAccount`, `FailClosedPqBackend` (test transcript stub strictly `#[cfg(test)]`), `InitializeVault` dispatch | tested | T2, T3, T4 | `svm_processor_e2e.rs`, `security_suite::test_08`, `test_16` |
| X-Wing PK-bound hybrid `ML-KEM-768 + X25519` note/onion encryption, randomized `hop_tag` + masked `inner_len` in `16,384`-byte onion frames, sender low-order X25519 checks (`encrypt_note_checked` + `encrypt_note_hybrid`), authenticated post-peel onion replay cache (`rotate_replay_epoch`), non-custodial direct L1 `shield --payer-keypair` & `admin init-ring`/`init-vault` CLI, `strict_l1_confirmed_tree` staging, `allow_relayer_funded_shields` guard, hop-PK AAD, uncached ephemeral ML-DSA signing, async jitter forwarding, strict PQ-only TLS 1.3 privacy HTTP clients, & uniform `{"accepted": true}` response | tested | A4, A5, T2 | `encryption::tests`, `security_suite::test_12`, `test_19`, `test_21`, `privacy_edge_e2e.rs`, `privacy_cli_e2e.rs` |
| Local Merkle witnesses (`/witness` `410 Gone`), pinned hybrid `Ed25519 + ML-DSA-65` `/roots`, `/notes`, `/nullifiers`, CLI `--witness-quorum-file` (distinct pubkeys + median freshness-lag check) & `--l1-rpc-url` cross-check, strict PQ-TLS Solana RPC client + RFC1918/CGNAT/ULA/IPv4-mapped SSRF guard + fail-closed Geyser `root_buffer_pda` & `nullifier_pda` checks (Geyser input is ignored when L1 decides what is spent), `DEFAULT_COMPUTE_UNIT_LIMIT = 1_200_000`, poisoned-note `owns_owner_pk_hash` rejection, `Zeroizing` `PIPEENC2` chunk decryption & `0700` wallet dir, safe `PendingSpend` lifecycle | tested | T2, T5 | `security_suite::test_18`, `test_21`, `privacy_edge_e2e.rs`, `privacy_cli_e2e.rs` |
| Launch restrictions of the on-chain build: post-quantum instructions (tags 5–11) and Token-2022 vaults are refused, so no authority can switch the verifier and strand the vault; deposit caps per transaction and in total, deposit-only pause by authority or guardian, withdrawals never limited, and the last quarter of the tree kept for them; two-step authority hand-over | tested on the deployable binary | T2, T3 | `svm-tests/tests/program.rs`, `security_suite::test_08b` |
| Random transaction sequences (deposits, transfers, fees, withdrawals, forgeries, replays): vault balance equals unspent notes after every step, refused transactions change nothing, every note can be withdrawn at the end | tested on the deployable binary | T2 | `svm-tests/tests/sequences.rs` |
| Encrypted notes are published on L1 (`PublishNotes`) and wallets rebuild from seed + finalized L1 data alone; an RPC node that omits transfers is detected through `next_leaf_index` and the root history; garbage bundles are told apart by decryption | tested | A4, A5 | `privacy_chain_recovery.rs`, `privacy.rs::settlement_tests`, `scripts/test-privacy-localnet.sh` |
| What an edge says is checked: notes exist only at leaves of the tree that Solana confirms, whether and until when a payment can land comes from Solana (from the more cautious of two nodes, if two are given), and an edge on another computer is not used without a Solana node | tested | A4 | `privacy.rs::tests`, `privacy_chain_recovery.rs` |
| What a payment shows on chain is the same for many wallets where possible: its Merkle root (`spend_anchor`) and its expiry (`default_expiry_slot`); this is a mitigation, not a proof of unlinkability | tested | — | `store.rs::tests` |
| Watch-only Incoming Viewing Key (`pivk1...`) & truly unlinkable `T = 8` diversified `ppriv2...` addresses (distinct `owner_pk_hash`, `viewing_pk`, and `viewing_mlkem768_pk`, spendable in-circuit) | tested | A2, A4, T2 | `security_suite::test_21`, `privacy_cli_e2e.rs` |
| Global-epoch ZK `AnonymousMixPass` (`PassMembershipCircuit` depth 10, `DEFAULT_MIN_PASS_COHORT = 32` via `MixPassIssuer::sign_epoch_tree`, `request_context` bound on both HTTP `/onion` and gRPC `ForwardOnionHop`, persistent active-epoch pass-nullifier journal, independent setup & mainnet devnet-VK guard), `t`-of-`n` hybrid `SignedMixDirectory` (distinct pubkeys, policy pre-filter, operator-first unbiased local `OsRng` routing), quorum-bound `CommitRevealBeacon` (`q_digest` bound into output), bounded `proto_wire` decoding | tested | A1 (ZK pass soundness), A2, A4, T2 | `security_suite::test_22`, `privacy_edge_e2e.rs` |
| Branchless `Fr`/`Fq` ops with `subtle::ConditionallySelectable` barriers (`lt_be_32`, `lt_limbs`, `sub_modulus_if_ge`, `mont_reduce`, `ct_add`, `ct_sub`, `ct_neg`, `ct_mul`, `pow_limbs`, `inv_or_zero`, `neg_fq_be`, Montgomery `mont_add`/`mont_mul`/`mont_sbox5`/`mont_dot3`), Welch's *t*-test regression, per-worker Tokio `SSBD` | tested | T3, T5 | `security_suite::test_17`, `src/main.rs` |
| Wide `c = 512` PQ sponge (`SHAKE256`), non-duplicated empty-slot epoch tree padding, `(epoch, depth, leaf_count)`-committed roots, idempotent `seal_and_prune_epoch`, fail-closed `e - 1` & pruned root checks | tested | A2 (`c=512`), T2 | `security_suite::test_20` |
| The Rust circuit leaves a prover no freedom beyond the private inputs: they determine every other wire, for all assignments, except 81 helpers that no other constraint uses | checked | T2, T3 | `circuit_soundness::every_wire_follows_from_the_private_inputs` |
| On valid, altered and forged transfers, the Rust circuit accepts exactly those that a separate statement of the rules allows | tested | T2, T3 | `circuit_soundness::the_circuit_accepts_exactly_the_allowed_transfers` |
| Adversarial Lean source rejection + 5 spec-mutation fail-closed canaries | checked | T1 | `Scripts/test_canaries.sh` |
| Proving takes the same CPU time for 1, 2 and 4 spent notes (to about 1 %, release build). Trying a note of one's own takes about 0.1 ms longer than another's; `pipe privacy sync` therefore decrypts only after the edge has answered everything. For more than 65,536 notes at once it decrypts in between, and a pause can then tell that one of so many is the wallet's | measured; the order of the requests has no test | T3 | `crates/pipe-privacy-ring/tests/timing.rs` |
| High-severity Rust security-mutant kill suite (41 mutants) | checked | T2, T3 | `scripts/test-privacy-mutants.sh` |

## Explicit Known Boundaries (v2 Milestone)

1. **`EpochNullifierAccumulator` cross-epoch circuit binding:** `verify_and_record_spend` currently accepts `note_created_epoch` in plaintext and assumes caller-supplied nullifiers match across epochs. In production v2 PQ-ZK (`EpochSpendProofInputs`), `note_created_epoch` must remain private and cross-epoch nullifier derivation (`nf_ep = pq_epoch_nullifier(sk, cm, idx, ep)`) must be proved in-circuit.
2. **`AnonymousMixPass` soundness:** Zero-knowledge hiding of `(secret, leaf_index)` inside the shared global epoch root is statistical/perfect (PQ-safe); soundness currently uses classical BN254 Groth16 until replaced by a PQ-VOPRF (`000005` Sylvanite) or STARK/WHIR proof system.
3. **`CommitRevealBeacon` bias:** Multi-party commit-reveal eliminates single-signer ML-DSA grinding for public committee beacons, but carries standard 1-bit last-revealer abort bias (client mix-route selection avoids this entirely by using local `OsRng` over a quorum-signed directory).
4. **Live Solana deployment & real PQ ZK backend:** `pipe-privacy-ring-program` builds for `sbpfv3-solana-solana`, the only SBPF version mainnet still accepts in deployments (SIMD-0500), and runs in LiteSVM with mainnet features, real SPL Token CPIs and real Groth16 proofs. Measured there, a deposit or private transfer costs about 0.4M CU and an unshield with a relayer fee against the oldest of 1024 roots 0.42M, against a 1.4M cap. This relies on hashing on-chain only through the native `sol_poseidon` syscall (`hash_pair`, 786 CU); one permutation computed in SBF code costs about 1.24M CU. Deployment to a public cluster, the operational multi-party Phase-1/Phase-2 ceremony, and replacing `FailClosedPqBackend` with an audited STARK/WHIR/lattice verifier remain milestones.
5. **What the program does not prove about published notes.** The proof does not cover the ciphertexts, and `PublishNotes` accepts any bytes from anybody. Edges therefore keep several versions per note and wallets try them all. A relayer that withholds or garbles notes can delay a recipient until the sender publishes them (`pipe privacy publish-notes`); it cannot steal or destroy a note. The recipient cannot tell the difference between "withheld" and "never sent".
6. **Trust in the RPC node.** With one Solana RPC node, a wallet trusts it for the current root and leaf count; a node that lies consistently about both can hide recent transfers. With a second one (`--l1-check-rpc-url`), both would have to lie (`privacy_chain_recovery::a_second_solana_node_notices_what_the_first_one_hides`). Use nodes of different operators.
7. **Mint issuer.** If the mint has a freeze authority (e.g. USDC), its issuer can freeze the vault's token account and thereby every withdrawal. No program can prevent this. `pipe privacy admin audit` reports it.
8. **Upgrade authority.** Until the program is made immutable, whoever holds the upgrade authority can replace it and take the vault. This is why the runbook puts it behind a multisig with a time delay.
9. **Small pools hide little.** In `scripts/privacy-pool-sim.py`, an observer links about one in four withdrawals of the deposited amount after 100 further transfers, and about one in ten after 300. The wallet warns below 300.
10. **LLVM CT codegen:** Branchless arithmetic + `ConditionallySelectable` reduce source-level branches in `field.rs`; release-binary disassembly / `dudect` verification across target microarchitectures remains an ongoing audit practice (`000001/bench/ct`).

## Assumptions (`A1`–`A5`)

- **A1 (BN254 Groth16 Soundness — Classical):** Knowledge soundness of BN254 Groth16 over `ark-groth16` and Solana `alt_bn128` holds classically. Zero-knowledge hiding is statistical/perfect (immune to harvest-now-decrypt-later), while soundness is **not** post-quantum — hence the 2-step timelocked PQ upgrade, hardcoded NUMS BN254 tripwire, and fail-closed `process_transact_pq` transition path.
- **A2 (Sponge Indifferentiability & Quantum Capacity Caveat):**
  - *v1 BN254 Poseidon (`t = 3`, `c ≈ 254` bits):* Assumed infeasible to find collisions classically (`~2^127` work). In Lean this enters only through the explicit "or these inputs collide" conclusions described above; the hiding properties Poseidon also provides (dummy/real indistinguishability, unlinkable diversified addresses) are assumed, not proved. Per `anthropics/crypto-notes/000094-sponge-quantum-indifferentiable`, a sponge with capacity `c` achieves `~2^(c/3)` quantum indifferentiability (`~2^82`–`2^85`). Acceptable for v1 BN254 only.
  - *v2 PQ Sponge (`pq_sponge.rs`, SHAKE256, `c = 512` bits):* Achieves `~2^167`–`2^170` quantum indifferentiability against superposition queries under the same `15√(q³/2^c)` bound, with pairwise-distinct domain separation for leaves, internal nodes, root commitments, directories, and beacons.
- **A3 (Phase-2 Ceremony 1-of-N Honesty):** At least one Phase-2 ceremony contributor honestly sampled and zeroized their trapdoor randomness `δ`, and at least one contributor to the public Phase 1 did so with theirs. The transcript alone does not show which Phase 1 a key was made from, so `ceremony verify --require-production --ptau-file` computes the first key again from the file and this circuit and compares it. That the file is the agreed one rests on comparing its published hash. Production deployments (`PIPE_PRIVACY_NETWORK=mainnet`) hard-reject the embedded `devnet_verifying_key()`.
- **A4 (Hybrid PQ Transport, Note & Signature Confidentiality/Authenticity):** `X25519 + ML-KEM-768` (FIPS 203) with X-Wing-style recipient public-key binding provides IND-CCA2 confidentiality as long as *either* ECDH or Module-LWE remains hard; `Ed25519 + ML-DSA-65` (FIPS 204) provides EUF-CMA authenticity as long as *either* remains hard.
- **A5 (Fresh Hedged OS Entropy):** Client proof blinding, ephemeral onion keys, route sampling, pass secrets, and note encryption draw fresh entropy from `OsRng`.

## Trusted Base (`T1`–`T5`)

- **T1 (Lean 4 Kernel):** Soundness of Lean 4's type checker and `lake` build tooling.
- **T2 (Rust Implementation Parity):** Equivalence between the Lean 4 `AnonRing` specification and the Rust implementations in `pipe-privacy-ring`, `pipe-privacy-ring-program`, `pipe-edge`, and `ark-groth16` (tested and mutation-checked, and for the circuit checked wire by wire; not compiled from a single verified source or proved at sBPF bytecode level).
- **T3 (`rustc` / LLVM Toolchain):** Absence of miscompilations or secret-dependent branch/load insertion during optimization.
- **T4 (Solana Runtime & `alt_bn128` Syscall):** Correctness of Solana validator execution, PDA derivation, rent enforcement, and EIP-197 BN254 pairing precompile.
- **T5 (Host OS & Microarchitecture):** Process isolation, filesystem `0600` permissions on `wallet.enc`, and per-worker speculative-execution mitigations (`SSBD` applied on every Tokio worker via `on_thread_start` on Linux).
