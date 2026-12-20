# Pipe Network Solana gRPC Edge Streaming SDKs

Direct-to-edge, zero-sidecar SDKs implementing `/pipe.edge.v1.StreamRouter/Subscribe` (defined in [../../proto/pipe_edge_stream.proto](../../proto/pipe_edge_stream.proto)) across all 4 languages:

| Language | Path | Transport | Golden Vectors |
|---|---|---|---|
| **Rust** | [`crates/pipe-solana-grpc`](../../crates/pipe-solana-grpc) | Mutual PQ TLS 1.3 (`X25519MLKEM768` + `h2`) + `zstd` | Verified against `golden-vectors.json` |
| **TypeScript / Node.js** | [`sdks/solana-grpc/ts`](./ts) | Node native `node:http2` + `node:tls` (TLS 1.3 mTLS) + optional `fzstd` | Verified against `golden-vectors.json` |
| **Go** | [`sdks/solana-grpc/go`](./go) | `crypto/tls` (TLS 1.3 / `X25519MLKEM768` on Go 1.24+) + `http2` + `zstd` | Verified against `golden-vectors.json` |
| **Python** | [`sdks/solana-grpc/python`](./python) | Async `ssl` TLS 1.3 mTLS + `h2` + `zstandard` | Verified against `golden-vectors.json` |

All four SDKs verify byte-for-byte identical Proto3 wire encodings and Ed25519 signing payloads against [golden-vectors.json](./golden-vectors.json).
