# `@pipe-network/solana-grpc` (TypeScript / Node.js SDK)

Zero-sidecar direct-to-edge Solana gRPC streaming SDK built on Node.js native `node:http2`, `node:tls`, and `node:crypto`.

## Security & Speed
- **Zero `psol_` exposure**: Your `psol_...` API key is sent strictly to Lattice `POST /v1/solana/stream/session` to exchange for a short-lived (30m) Witness-signed `StreamSessionGrant` bound to an ephemeral in-memory Ed25519 mTLS client cert.
- **Direct SPKI Pinning**: Pins each Pipe Edge node's Ed25519 leaf SPKI (`node_pubkey`) during TLS 1.3 `checkServerIdentity` — no DNS or CA certificates required.
- **Top-3 Tip-Latency Racing + Sub-50ms Hot Failover**: Races top 3 ranked nodes on `origin_lag_ms + edge_rtt`, pins fastest primary + warm standby, and automatically fails over on disconnect, tampered `origin_sig`, or dropped `seq_no`.
- **Edge-Side Local Geyser Filtering + Dual-Stream Dedup**: Live `updateFilter(...)` mid-stream and opt-in `dualStream: true` active-active deduplication.

## Quick Start

```ts
import { PipeSolanaStreamClient, SubscribeRequests } from "@pipe-network/solana-grpc";

const client = await PipeSolanaStreamClient.connect({
  apiKey: process.env.PIPE_SOLANA_API_KEY!,
  region: "us-east",
  dualStream: true,
});

const stream = await client.subscribe(
  SubscribeRequests.geyserFiltered({
    accounts: ["11111111111111111111111111111111"],
    accountUpdates: true,
    commitment: "confirmed",
  })
);

for await (const event of stream) {
  if (event.kind === "frame") {
    console.log("Verified slot", event.frame.slot, "seq", event.frame.seqNo);
  }
}
```
