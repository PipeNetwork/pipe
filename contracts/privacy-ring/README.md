# Privacy Ring Edge Discovery Contract

This directory holds the pinned JSON Schema for advertising privacy-capable Pipe Edge PoPs
(`GET /_pipe/privacy/v1/capability` and control-plane directory entries) without altering the
existing pinned OpenAPI release manifests under `contracts/openapi/`.

- [`edge-discovery.schema.json`](edge-discovery.schema.json): JSON Schema (draft 2020-12) for
  `EdgePrivacyCapability` records advertising hybrid `X25519MLKEM768` mix keys, `ML-DSA-65`
  fingerprints, the Lean-verified `pipe-sbpf` pre-verifier ELF digest, fixed padding sizes, and
  multi-hop routing constraints.
- Matching protobuf wire contract: [`proto/pipe_privacy_ring.proto`](../../proto/pipe_privacy_ring.proto).
