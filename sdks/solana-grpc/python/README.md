# `pipe-solana-grpc` (Python SDK)

Direct-to-edge Solana gRPC streaming over mutual TLS 1.3 (`h2`) with **zero sidecars** and **zero `psol_` API key exposure** to community Pipe Edge nodes.

## Features
- **Ephemeral in-memory Ed25519 mTLS**: your `psol_` API key is sent strictly to Lattice `POST /v1/solana/stream/session` to mint a short-lived (30 min) Witness-signed `StreamSessionGrant` bound cryptographically to an in-memory Ed25519 keypair.
- **Node SPKI Pinning**: pins each candidate Pipe node's Ed25519 leaf SPKI (`node_pubkey`) directly.
- **Top-3 Tip-Latency Racing & Sub-50ms Failover**: races top-3 nodes on `origin_lag_ms + edge_rtt`, pins primary + warm standby, and hot-fails over on disconnect, forged `origin_sig`, or dropped `seq_no`.
- **Edge-Side Local Geyser Filtering**: stream `geyser_filtered` with live `update_filter(...)` preserving untouched `origin_sig`.
- **Opt-In Dual-Stream Dedup (`dual_stream=True`)**: active-active racing across 2 independent Pipe nodes deduplicated by `(slot, seq_no)`.

## Quick Start

```python
import asyncio
from pipe_solana_grpc import GeyserFilter, PipeSolanaStreamClient, SubscribeRequest

async def main():
    client = await PipeSolanaStreamClient.connect(
        api_key="psol_...",
        region="us-east",
        dual_stream=True,
    )
    stream = await client.subscribe(
        SubscribeRequest.geyser_filtered(
            GeyserFilter(
                accounts=["11111111111111111111111111111111"],
                account_updates=True,
                commitment="confirmed",
            )
        )
    )
    async for event in stream:
        print(event.kind, event.slot, event.seq_no)

asyncio.run(main())
```
