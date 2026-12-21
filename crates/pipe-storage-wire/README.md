# Private storage wire v1

This crate defines the metadata language shared by the native client,
Pipe Nodes and Lattice. Keep the vendored Lattice copy synchronized.
The browser implementation is under `src/lib/private-storage` in the
landing repository. This is a pre-release format. Freeze versioning,
test vectors and independent review before accepting real data.

## Message rules

* UTF-8 compact JSON. Sign `["pipe-storage-v1",domain,realm,value]` with
  every object recursively sorted by key. The protocol uses fixed ASCII
  field names, integer times in Unix seconds, lowercase hexadecimal fixed
  fields and typed, bounded structures. Preserve null versus absent fields
  according to the wire type. Reject unknown fields. Identifiers are 32 bytes,
  commitments are 48 bytes and ordinary generated IDs use fresh randomness.
* Both signatures over the identical canonical message must verify. Keys
  contain 32-byte Ed25519 and 1,952-byte ML-DSA-65 public keys. Signatures
  contain 64-byte and 3,309-byte values respectively. See [the implementation](src/crypto.rs)
  and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). Use distinct
  authority, reviewer, witness, node, device and customer root identities.
  Never treat a wallet signature as a file key.
* Control requests bind the signer, nonce, creation time and typed call.
  Match the command to its one allowed HTTP path under `/v1/storage/p2p`.
  The server limits clock skew to 30 seconds and records replay state.
  Signed replies bind the request nonce. A negotiated empty 204 may
  acknowledge a narrow set of advisory or idle calls with the same nonce.
  It never conveys a grant, commit, inspection result or authorization.
  Limit the request to 64 KiB and the response to 192 KiB.
* `X-Pipe-Compact: v2` negotiates public block reuse. At most 32 digest
  hints follow the version, comma separated. In the response only `pq`
  fields may use `@` with standard base64 or `$` with a SHA-256 block ID.
  Expand in sorted-key traversal order, recheck size and identity, then
  verify both signatures before caching. A signed unchanged-page digest
  permits reuse of the exact device's previously verified entries only
  after fresh authorization. There is no chunk or generic binary HTTP API.

## File format

A version binds drive, encryption epoch, file ID, immutable version ID,
size and Merkle root. Generate 32 fresh random bytes for every preparation
and derive a separate AES-256-GCM file key as described below. Encrypt chunks once. Use a 96-bit nonce
of four zero bytes followed by the big-endian unsigned 64-bit index.
Associated data is the UTF-8 string returned by `Version::aad`. Each
4,194,304-byte plaintext chunk, or shorter final chunk, has a 16-byte tag.
Empty files have one tagged empty chunk. The maximum is 2^40 plaintext bytes.
Never re-encrypt different input under a resumed key. Resume only from
the immutable local ciphertext journal.

For leaf i, concatenate `pipe-storage-v1/leaf`, one NUL, the index and
ciphertext length as unsigned big-endian 64-bit integers, then the
SHA-384 digest of the ciphertext including its tag. SHA-384 of this
concatenation is the leaf. The parent input is `pipe-storage-v1/branch`,
one NUL and the ordered left and right 48-byte values. Hash it with
SHA-384. Duplicate the last entry of an odd level. Reject the wrong
proof depth, padding sibling, size, position or root. See [tree.rs](src/tree.rs).

The signed manifest contains the version, writer and fixed 540-byte
envelope. A fresh 12-byte nonce precedes a 512-byte encrypted structure
and 16-byte tag. The structure holds format byte 2, the 32 random bytes, the
UTF-8 path length as a big-endian u16, up to 477 path bytes and zero
padding. `Version::binding` authenticates the root and the version context.
Wrapping keys are isolated by realm, epoch and version via HKDF-SHA-384.

Use [HKDF-SHA-384](https://www.rfc-editor.org/rfc/rfc5869.html) with
32-byte outputs for both steps. The folder key uses the 32-byte drive
epoch key as input, raw realm ID as salt and UTF-8
`pipe-storage-v1/private/folder/{drive}/{epoch}{parent}` as info.
The parent is the original encrypted path through its last slash,
including the slash, without Unicode normalization. The root is `/`.
The file key uses the folder key as input, the 32 random envelope
bytes as salt and UTF-8
`pipe-storage-v1/private/file-key/{drive}/{epoch}/{file}/{id}/{size}`
as info. IDs are lowercase hexadecimal and integers are unsigned decimal
without leading zeroes. The root commitment is only available after
encryption. It is bound to the envelope by its authenticated data.
Readers also accept format byte 1, whose 32 bytes are the raw file key.
Reject unknown envelope versions. Only the original immutable envelope
determines the file key. A move changes the name and keeps the same
ciphertext. Folder-level access grants are outside this release.

A rename advances the signed revision head with a separate encrypted
path, previous head and revision counter. The server checks the old
head atomically. Clients check their local history on every read.
A clean device without a trusted prior head cannot detect all omissions
or a complete rollback by a compromised coordination service.

## Capabilities and data

The client checks the full peer evidence and authority ticket before
dialing a literal IP. A ticket fixes the subject, exact destination,
operation, optional single dedicated relay, version, interval of up to
64 chunks, byte allowance and deadline of at most 120 seconds. A new
signed presentation binds the ticket, index and live channel. Native
bindings use the TLS exporter. Browser bindings use a fresh signed
answer with ICE credentials and DTLS fingerprint. The peer checks
expiry, proof of possession and a durable spent bitmap. Relay forwarding
carries the original customer proof plus a separate relay presentation
on the pinned second hop. The destination is already in the ticket.

Peer-only messages use a length-prefixed JSON header and an operation-
specific body. Transfer data carries the expected 48-byte siblings from
leaf to root followed by exactly the expected ciphertext and tag.
The node verifies the commitment before durable storage. The customer
also verifies AEAD before delivering plaintext. The coordinator receives
signed lease results, digests and bounded delivery masks. An auditor
checks a real peer read and the holder's signed digest over the fresh
challenge and ciphertext. Sampling does not prove continuous possession.

## Recovery and boundaries

The wallet identifies the customer. A separate random 256-bit recovery
secret derives the drive's signing root and epoch material. Devices have
their own signing identities. Pairing transports an approved epoch history
in a customer-carried envelope using X-Wing and AES-256-GCM. Delegation
is one level deep and requires a fresh, active, kit-enrolled parent. Compare
both short-lived codes separately. Review [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final),
[the X-Wing draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
and [the implementation's review status](https://docs.rs/x-wing/latest/x_wing/).
End-to-end post-quantum assurance requires independent review of the
complete implementation, including session authentication and browser delivery.

A holder sees ciphertext, IDs, sizes, timing and peer addresses. A relay can
observe endpoints and timing. Lattice can associate the customer with
opaque versions, sizes, access patterns, devices, assignments and receipts.
A malicious node can lie, censor or retain copies. Witnesses can collude.
A compromised client or script origin can read plaintext. The privacy
boundary depends on trusted clients, isolated code delivery, endpoint
review, independent audits, separate failure domains and active monitoring.
Rotation protects future epochs. Neither deletion nor revocation can
recall plaintext or keys a participant has already copied.
