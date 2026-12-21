# Private storage v1 lab protocol

Historical fixture only. For the network implementation see [pipe-private](../pipe-private/README.md) and [the signed wire protocol](../pipe-storage-wire/README.md). The two formats are incompatible.

This draft describes the Unix-only `p2p-lab` feature. Use generated test data only. The demo trusts the local OS, administrator, enrollment files, coordinator and client binaries. Processes run under the same user. Anyone with local file access can read lab credentials. It provides no isolation from that user.

## Format

A version contains random independent 32-byte file and version IDs in lowercase hex, clear byte size and a SHA-384 commitment. A fresh random AES-256 key encrypts one immutable version. Split into 4,194,304-byte chunks. An empty file has one authenticated empty chunk. Encode each 96-bit IV as four zero bytes followed by the unsigned 64-bit big-endian chunk index. GCM appends a 16-byte tag. Additional data is the UTF-8 string below with decimal integers, no padding or trailing newline.

```
pipe-storage-v1/chunk/{file}/{id}/{size}/{index}
```

Hash the literal UTF-8 prefix `pipe-storage-v1/leaves` followed by the ordered concatenation of 48-byte SHA-384 digests of ciphertext chunks with tags. Use SHA-384 for the outer hash and lowercase hex for the resulting root. This flat commitment allows incremental hashing and whole-file verification. It lacks range proofs. Native resume reuses an immutable encrypted disk spool. A new source always gets a new key and version. Budget at least one file of free local scratch capacity.

The private envelope has a 12-byte random IV, 512 encrypted bytes and a 16-byte GCM tag under the account master key. Bytes 0–31 contain the file key, byte 32 gives the UTF-8 filename length and the following bytes contain the filename and zero padding. Never use this name as a destination without validation. The native CLI requires an explicit destination. Envelope additional data follows this template.

```
pipe-storage-v1/envelope/{file}/{id}/{size}/{root}
```

The manifest signature covers compact serde_json serialization of the tuple `("pipe-storage-v1/manifest",version,envelope_hex)`. Version field order is file, id, size, root. Both Ed25519 and ML-DSA-65 signatures must verify under pinned public keys. A version lookup must equal the requested immutable ID. The protocol has no mutable latest-version pointer. The recovery kit holds random master and signing secrets plus a signed master-key digest. Recovery requires the pinned account public keys. Authorization separately requires a locally issued device token. Revocation stops new grants but cannot invalidate cached keys, existing tickets or plaintext. The demo uses private local files. Production needs protected key storage, trusted-device exchange, rotation, and independent review.

## Transport and storage

The client sends length-prefixed JSON over a private Unix socket. The coordinator accepts Reserve, Renew, Abort, Commit, Read, ReadRange, Entries and Status. The unsigned big-endian 32-bit frame length cannot exceed 65,536 bytes. One signed envelope has exactly 540 bytes. Neither raw file objects nor arbitrary application metadata are request variants. The coordinator observes account public keys, device tokens, opaque identifiers, exact sizes, timing, ciphertext commitments, assignments, receipts and usage. Nodes see assignments, sizes, ciphertext and network metadata.

QUIC addresses are hardcoded to loopback. TLS 1.3 uses the pipe-storage-v1 ALPN and only X25519MLKEM768 for key exchange via the AWS-LC provider. Certificate authentication remains classical. Each node has a separate certificate, signing identity, configured logical capacity and private disk directory. The operator inventory supplies the trusted certificate for each endpoint. Ed25519 grants cover the account, node, operation, complete version, expiry and random challenge. Copy additionally binds the destination descriptor by SHA-384. Grants expire in at most 120 seconds. A range request authorizes only the covering chunk interval. There is no cumulative retry meter. The client sends a chunk hash before bytes. A matching durable copy skips the body. Nodes sync temporary files and their parent directories and use no-clobber publication. Startup reconstructs reservations from version records.

The primary verifies the complete commitment before copying directly to peers. Each selected node separately recomputes the commitment and signs a fresh Prove grant under the stored-receipt domain. Both signatures are mandatory. The coordinator persists one record per version. An upload stays pending until all three proofs arrive. It then durably records an irreversible finalization decision and requests signed pins. Publication requires three verified pins. A restart resumes finalization and repairs failed placements. Nodes reject release of a pinned version. Each store has an exclusive writer lock. Health probes run every five seconds and trigger immediate replacement in this simulation. Signed node self-reports do not establish independent physical possession. No economic settlement depends on them.

## Native lab commands

With the private lab directory configured, use the returned immutable version ID with these commands.

```sh
pipe storage status
pipe storage list --search invoice
pipe storage download "$id" preview.bin --range bytes=1048576-2097151
pipe storage download "$id" tail.bin --range bytes=-4096
pipe storage renew-upload "$id"
pipe storage resume-upload "$id"
pipe storage abort-upload "$id"
```

The coordinator pages up to six signed envelopes at a time. The client verifies signatures and decrypts names locally. Only the cursor travels with the request. Listing prints one JSON object per line. Range ends are inclusive. Each chunk is independently authenticated before cropping. Reading all chunks also verifies the flat commitment. Partial reads have no Merkle inclusion proof. The coordinator observes requested ranges. Storage peers see the covering chunk indices.

Renewal extends a pending reservation to 24 hours from the request and prints its Unix expiration. Cancellation is permanent for that version and discards the local encrypted spool on the requesting device after the coordinator accepts. Expiration does not reach into offline clients. In both cases, the coordinator retains quota until each assigned node has durably fenced the version, removed any pending chunks and returned a verified release acknowledgement. The fence rejects stale tickets after restart. A missing or disqualified peer keeps its cleanup outstanding. The lab retains fences and terminal metadata indefinitely.

## Integration limits

The checked-out Pipe revision contains CLI and managed storage workflows. Its tracked github/main branch has pipe-pq and pipe-bittorrent at a55ff45, but neither crate exists at the local base revision. Consolidate the hybrid group policy with pipe-pq on integration. This lab uses Quinn, rustls, RustCrypto, ed25519-dalek and ml-dsa. The existing S3 and durable object formats stay isolated. The lab assumes trusted endpoint selection, has no defenses against a malicious local coordinator and cannot certify provider identity. No public tracker, swarm index, relay, cloud endpoint or object gateway participates.

The 1 TiB bound checks arithmetic only. Full scans, serialized requests, short timeouts, local spooling and a single writer limit practical size. Pending reservations expire after 24 hours unless renewed. Committed-file retirement, anti-rollback for mutable entries, independent audits, parallel range reads, hybrid device establishment and versioned key hierarchy remain open. Never use a local build or these lab identities for fleet enrollment.
