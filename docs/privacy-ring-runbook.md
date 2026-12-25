# Privacy Ring runbook

How to launch, watch and, if needed, stop a Privacy Ring. `scripts/test-privacy-localnet.sh` runs
the same steps against a throwaway validator; run it before touching a public cluster.

## Before mainnet

All of these must be true. None can be replaced by a passing test suite.

- [ ] An independent auditor has reviewed the circuit, the program, the wallet and the edge, and
      every finding is fixed.
- [ ] The key ceremony ran after the last circuit change, with independent participants
      (see below).
- [ ] The multisig exists, with a time delay, and its members have practised signing.
- [ ] Somebody holds the guardian key and can be reached at any hour.
- [ ] Legal advice on operating a privacy pool has been taken for every operator's jurisdiction.
- [ ] The local rehearsal passes, and the ring has run on devnet for some weeks under load.

## Build

```sh
scripts/build-privacy-program.sh
```

The toolchain is pinned by SHA-256 and source paths are removed from the binary, so two people who
build the same commit on Linux x86-64 get the same hash. Have at least two do so. After deployment
compare it with the chain:

```sh
solana program dump PROGRAM_ID deployed.so
python3 -c 'import hashlib;print(hashlib.sha256(open("deployed.so","rb").read().rstrip(b"\0")).hexdigest())'
```

That must equal the "on-chain hash" the build script printed.

## Key ceremony

The verifying key is only safe if at least one participant destroyed their randomness. Start from
a public powers-of-tau file, never without `--ptau-file` on mainnet:

```sh
pipe privacy ceremony init --out-dir ceremony --ptau-file FILE.ptau --contributor NAME
pipe privacy ceremony contribute --dir ceremony --contributor NAME   # each participant, in turn
pipe privacy ceremony verify --dir ceremony --require-production --min-contributions N
```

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
forever. The relayer pays for them: about 0.006 SOL per transfer, far more than the fees. Set the
minimum relayer fee to cover it, and alert well before the relayer key runs out of SOL.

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
  minutes. `pipe privacy sync` then says so and releases the money; nobody should pay again before.
- **Edges fall behind although their RPC nodes work.** Somebody may be sending transactions that
  mention the ring's accounts. An edge has to look at those that land within a few seconds of a real
  transfer, and skips the rest. So it only falls behind while more of them arrive than it can fetch,
  each at a transaction fee. Payments expire at worst; nothing is lost. Raise
  `PIPE_PRIVACY_RPC_CONCURRENCY`, and use RPC nodes that allow more requests per second.
- **All edges are gone.** Users lose nothing: `pipe privacy restore --from-l1 --seed-file FILE
  --l1-rpc-url URL` rebuilds a wallet from its seed. Spending needs two edges again.
- **A recipient does not see a payment.** They run `pipe privacy sync --from-l1`. If it is still
  missing, the relayer did not publish the notes; the sender runs `pipe privacy publish-notes`.

Resume with `admin resume-deposits` through the multisig, after the cause is understood and
`admin audit` is clean. Write down what happened.
