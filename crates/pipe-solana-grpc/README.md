# `pipe-solana-grpc` (Rust SDK)

Zero-sidecar direct-to-edge Solana gRPC streaming client over mutual **PQ TLS 1.3** (`X25519MLKEM768` + `h2`) with optional `zstd` compression.

## Security & Performance Properties
- **Zero `psol_` Exposure**: Customer `psol_` API keys are sent strictly to Lattice `POST /v1/solana/stream/session` to mint a short-lived (30m) Witness-signed `StreamSessionGrant` (Ed25519 + ML-DSA-65) bound cryptographically to an ephemeral in-memory Ed25519 mTLS client cert (`zeroize` on drop, zero disk writes).
- **Direct Node SPKI Pinning**: Pins each Pipe Edge node's Ed25519 leaf SPKI (`node_pubkey`) from Lattice's directory.
- **Top-3 Tip-Latency Racing + Sub-50ms Hot Failover**: Races top 3 ranked nodes on `origin_lag_ms + edge_rtt`, pins fastest primary + warm standby, and automatically fails over on disconnect, tampered `origin_sig`, dropped `seq_no` censorship gaps, or slot lag.
- **Edge-Side Local Yellowstone Geyser Filtering**: Subscribes to `geyser_filtered` with live mid-stream `update_filter(GeyserFilter)` without touching `SignedFrame.payload` or `origin_sig`.
- **Opt-In Active-Active Dual-Stream Deduplication**: Enable `dual_stream = true` to race 2 independent Pipe nodes simultaneously deduplicated by `(slot, seq_no)`.
- **Fraud-Proof Delivery Receipts**: Automatically countersigns `DeliveryReceipt` frames proving exact received bytes/frames.

## Quick Start

```rust
use pipe_solana_grpc::{
    GeyserFilter, PipeSolanaStreamClient, PipeSolanaStreamConfig, StreamEvent, SubscribeRequest,
};

#[tokio::main]
async fn main() -> pipe_solana_grpc::Result<()> {
    let mut cfg = PipeSolanaStreamConfig::new(std::env::var("PIPE_SOLANA_API_KEY").unwrap());
    cfg.region = Some("us-east".into());
    cfg.dual_stream = true;

    let client = PipeSolanaStreamClient::connect(cfg).await?;
    let mut stream = client
        .subscribe(SubscribeRequest::geyser_filtered(GeyserFilter {
            accounts: vec!["11111111111111111111111111111111".into()],
            account_updates: true,
            commitment: "confirmed".into(),
            ..Default::default()
        }))
        .await?;

    while let Some(ev) = stream.next().await {
        if let StreamEvent::Frame { frame, node_pubkey } = ev {
            println!("verified slot={} seq={} from={}", frame.slot, frame.seq_no, &node_pubkey[..8]);
        }
    }
    Ok(())
}
```
