# Privacy Ring runbook

How to launch, watch and, if needed, stop a Privacy Ring. `scripts/test-privacy-localnet.sh` runs
the same steps against a throwaway validator. `scripts/test-privacy-cluster.py` runs a ring under
load on several validators while validators, edges and the network between them fail. Run both
before touching a public cluster.

Then run the first script on devnet, which keeps the ring's keys in `WORK_DIR`:

```sh
RPC_URL=https://api.devnet.solana.com DEPLOYER=key.json WORK_DIR=devnet-ring scripts/test-privacy-localnet.sh
```

## Before mainnet

All of these must be true. None can be replaced by a passing test suite.

- [ ] An independent auditor has reviewed the circuit, the program, the wallet and the edge, and
      every finding is fixed. `docs/privacy-ring-audit.md` is the brief to give them.
- [ ] The key ceremony ran after the last circuit change, with independent participants
      (see below).
- [ ] The multisig exists, with a time delay, and its members have practised signing.
- [ ] Somebody holds the guardian key and can be reached at any hour.
- [ ] Legal advice on operating a privacy pool has been taken for every operator's jurisdiction.
- [ ] The local rehearsal and the cluster test pass, and the ring has run on devnet for some weeks under load.

## Build

```sh
scripts/build-privacy-program.sh
```

The result is SBPF v3. Mainnet refuses to deploy anything older (SIMD-0500, active since December
2026). Test validators do not check this for programs given with `--upgradeable-program`, so always
rehearse with `solana program deploy`.

The toolchain is pinned by SHA-256 and source paths are removed from the binary, so two people who
build the same commit on Linux x86-64 get the same hash. Have at least two do so. After deployment
compare it with the chain:

```sh
solana program dump PROGRAM_ID deployed.so
python3 -c 'import hashlib;print(hashlib.sha256(open("deployed.so","rb").read().rstrip(b"\0")).hexdigest())'
```

That must equal the "on-chain hash" the build script printed.

## Key ceremony

The verifying key is only safe if at least one participant destroyed their randomness, and if it was
made from a public powers-of-tau file. Whoever starts from a file of their own can forge proofs
forever, whatever the others contribute, so everybody checks that against their own copy:

```sh
pipe privacy ceremony init --out-dir ceremony --ptau-file FILE.ptau \
  --contributor NAME --signing-key-file my-key
pipe privacy ceremony contribute --dir ceremony --ptau-file FILE.ptau \
  --contributor NAME --signing-key-file my-key
pipe privacy ceremony verify --dir ceremony --ptau-file FILE.ptau --require-production \
  --min-contributions N
```

`init` is run once and is the first contribution; every other participant runs `contribute`. The
signing key is made on first use. Keep it until the end.

Before that, agree on the commit and the `.ptau` file and publish both hashes. The circuit needs
2^16 powers: take the file for exactly that size, since a larger one only makes every step slower.
Even so each step takes minutes. Then, one after the other, every participant:

1. builds `pipe` from that commit on a machine of their own, ideally one that is wiped afterwards;
2. downloads the `.ptau` file from its public source, not from another participant, and compares its
   hash with the published one;
3. receives the directory and runs `contribute`, which refuses if the key was not made from that
   file and this circuit;
4. publishes, where the others can see it, the public key and transcript hash that were printed next
   to their name, and the SHA-256 of every file they pass on;
5. sends the directory to the next one, and wipes the machine, except for the signing key.

At least three participants who would not plot together, not all from one organization. At the end
each of them runs `verify` again. It lists all contributions: they compare names, public keys and
transcript hashes with what everybody published.

Publish the transcript. Any later change to the circuit needs a new ceremony, and a new ring.

## Launch

Keys: **deployer** (used once), **multisig** vault (e.g. Squads, with a time delay), **guardian**
(a single key that can only pause deposits), one **relayer** key per edge (holds SOL for fees only).

1. Deploy with the deployer key: `solana program deploy pipe_privacy_ring_program.so`.
2. Create the token accounts of the vault, the relayers and the depositors
   (`spl-token create-account MINT --owner ...`). `admin init-vault --dry-run` prints the vault
   address.
3. Set up. Only the program's upgrade authority can do this, so nobody can get there first:

   ```sh
   pipe privacy admin init-ring  --network mainnet --vk-file ceremony/vk.json --payer-keypair deployer.json
   pipe privacy admin init-vault --mint MINT --max-deposit A --max-total B --guardian GUARDIAN --payer-keypair deployer.json
   ```

   Start with a total you could afford to lose. Use one plain SPL token; the program refuses
   Token-2022. Prefer a mint without a freeze authority: an issuer who freezes the vault stops all
   withdrawals.
4. Hand over. The multisig must accept, so a mistyped address cannot lock anybody out:

   ```sh
   pipe privacy admin propose-authority --new-authority MULTISIG --payer-keypair deployer.json
   pipe privacy admin accept-authority --propose-for MULTISIG    # prints the instruction to approve
   solana program set-upgrade-authority PROGRAM_ID --new-upgrade-authority MULTISIG --skip-new-upgrade-authority-signer-check
   ```

   The last command takes effect at once and cannot be undone. Check the address twice.
5. Audit. It must report no problems before the first deposit:

   ```sh
   pipe privacy admin audit --network mainnet --vk-file ceremony/vk.json --mint MINT \
     --expect-authority MULTISIG --expect-upgrade-authority MULTISIG --check-edge https://...
   ```

Every later change (`set-limits`, `resume-deposits`, ...) takes `--propose-for MULTISIG` to print
the instruction for the multisig. Raise the caps in steps, and only after quiet weeks.

## Edges

| Variable | Meaning |
| --- | --- |
| `PIPE_PRIVACY_SOLANA_RPC_URL` | RPC node. It must keep the full history of the ring; many public ones do not. Give edges different providers. |
| `PIPE_PRIVACY_RELAYER_KEYPAIR` | Pays transaction fees, and earns relayer fees. Without it the edge serves data but does not submit. Give every edge its own key. |
| `PIPE_PRIVACY_MIN_RELAYER_FEE` | `MINT:ATOMS[,MINT:ATOMS...]`. **Always set it.** Otherwise anybody can drain the relayer key with transfers that pay nothing. Wallets read it before they send. |
| `PIPE_PRIVACY_PUBLISH_NOTES` | On by default: put encrypted notes on chain (six more transactions per transfer). Set the relayer fee to cover it. Turning it off means recipients depend on this edge's disk. |
| `PIPE_PRIVACY_RPC_CONCURRENCY` | Transactions fetched at once from the RPC node (16; at most 256). Raise it as far as your node allows: it decides how much spam an edge can outrun. |
| `PIPE_PRIVACY_NOTE_PEERS` | Other edges to ask for missing ciphertexts. |
| `PIPE_PRIVACY_VK_FILE`, `PIPE_PRIVACY_NETWORK`, `PIPE_PRIVACY_PROGRAM_ID` | Which ring to serve. |

`<cache>/privacy/notes.jsonl` holds ciphertexts that are not on chain yet, and which transfers this
edge broadcast. Keep it across restarts. It shrinks by itself once the notes are on chain. An edge keeps about 11 KB of memory per transfer.

Every transfer creates four small accounts on Solana, which mark its inputs as spent and stay
forever. The relayer pays for them, usually far more than the fees. The price depends on the rent
Solana charges, which changed in 2026: ask the cluster with `solana rent 88`, times four. Set the
minimum relayer fee to cover it, and alert well before the relayer key runs out of SOL.

## What users need to know

- **Back up the seed** before putting money in: `pipe privacy export-seed --out FILE`, then move the
  file somewhere offline. If the wallet or its passphrase is lost, only that file brings the money
  back, and whoever reads it can take the money.
- **Name a Solana node of your own choice** with `--l1-rpc-url` (or `PIPE_PRIVACY_L1_RPC_URL`), and
  a second one of another operator with `--l1-check-rpc-url`. The wallet refuses to work with an
  edge on another computer without the first: that edge could claim that payments landed, or that
  notes exist.
- **Sync regularly, not only before paying**, and name the hops once:
  `pipe privacy sync --hop-url HOP1 --hop-url HOP2`. The wallet then has their keys and need not
  contact the last hop right before a payment, which would show it who is paying.
- **Compare payments by `payment_id`**, which `send` prints and `sync` repeats when the payment has
  landed or expired. The `tx_binding_hash_hex` next to it is the same for many payments.
- **The pool hides a payment only among other payments.** While few people use it, or right after a
  deposit, somebody who watches can guess. The wallet warns when few transfers happened since a note
  was made. Waiting helps, and so do common amounts.

## Watch

Run the `admin audit` command above every minute or so. It exits with an error, and says why, if

- the vault holds less than it owes, or its books do not add up,
- the root the program stores is missing from its own history,
- an authority, the verifying key or the verifier mode is not what it should be, or an authority
  hand-over is pending,
- the mint's issuer froze the vault, or a vault has no cap or no guardian,
- an edge serves a tree that is not on chain, is behind, cannot be reached, or has transactions
  that do not settle.

Also alert on the relayers' SOL balances and on failed ring transactions.

## Incidents

**Anything unexplained: pause first, ask later.** The guardian does this alone, in seconds:

```sh
pipe privacy admin pause-deposits --mint MINT --payer-keypair guardian.json
```

Withdrawals and private transfers keep working. Nobody can stop those, on purpose.

- **The vault owes more than it holds, or a forged proof is suspected.** Pause. Withdrawals cannot
  be paused, so the only stronger measure is a program upgrade through the multisig, whose delay
  starts when it is proposed: propose it at once, decide during the delay. Tell users what is
  happening; the delay is theirs to leave in.
- **An authority changed or a hand-over is pending that nobody proposed.** A key has leaked. Pause.
  If the ring authority is still yours, withdraw the offer by proposing the all-zero key
  (`11111111111111111111111111111111`), then move to new keys.
- **An edge serves a wrong tree.** Its RPC node has gaps or lies. Take it out, point it at another
  node and restart; it rebuilds from the chain.
- **Transactions do not settle.** Check the relayer's SOL first, then its RPC node, then priority
  fees (`PIPE_PRIVACY_PRIORITY_FEE_MICROLAMPORTS`). Unsettled payments expire after about two
  minutes. `pipe privacy sync --l1-rpc-url URL` then says so and releases the money; nobody should
  pay again before. Without a Solana RPC node the wallet keeps the money reserved, because an edge
  alone could hide that a payment landed, and have it made twice. A Solana node could lie as well;
  `--l1-check-rpc-url`, with a node of another operator, notices that.
- **Edges fall behind although their RPC nodes work.** Somebody may be sending transactions that
  mention the ring's accounts. An edge has to look at those that land within a few seconds of a real
  transfer, and skips the rest. So it only falls behind while more of them arrive than it can fetch,
  each at a transaction fee. Payments expire at worst; nothing is lost. Raise
  `PIPE_PRIVACY_RPC_CONCURRENCY`, and use RPC nodes that allow more requests per second.
- **An edge's RPC node has stopped.** After 30 seconds without a new finalized slot the edge says so
  (`l1_stalled` in `/capability`, and `audit --check-edge`). Wallets then refuse to pay through it
  as the last hop, before they reserve anything. Payments it accepted just before are delivered if
  the node returns in time, and expire otherwise. If all edges say this at once, Solana itself has
  stopped.
- **The ring is nearly full.** It has room for 2^26 notes, four per transaction. `admin audit` warns
  when half of the room for payments is used. When three quarters of the tree are full the program
  refuses deposits and transfers (`MerkleTreeFull`) and accepts only withdrawals, so that everybody
  can still leave. Launch a new ring well before, and ask users to move.
- **An edge is gone.** Its users switch with `--edge-url` and `--hop-url`. A wallet accepts an edge
  it has never used only if it can compare the edge's tree with Solana, so they also pass
  `--l1-rpc-url`. Payments that were waiting inside the lost edge expire after about two minutes.
- **An edge has new witness keys.** Wallets that used it refuse it, because somebody may be
  impersonating it. Keep the edge's node key across reinstallations. If it is lost, publish the new
  keys where users can check them; they pass them once with `--witness-ed25519-pubkey` and
  `--witness-mldsa65-pubkey`.
- **All edges are gone.** Users lose nothing: `pipe privacy restore --from-l1 --seed-file FILE
  --l1-rpc-url URL` rebuilds a wallet from its seed. Spending needs two edges again.
- **A recipient does not see a payment.** They run `pipe privacy sync --from-l1`. If it is still
  missing, the relayer did not publish the notes; the sender runs `pipe privacy publish-notes`.

Resume with `admin resume-deposits` through the multisig, after the cause is understood and
`admin audit` is clean. Write down what happened.
