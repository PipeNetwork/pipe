# Pipe private storage v1

This is the opt-in native client and node. The protocol is under
[pipe-storage-wire](../pipe-storage-wire/README.md). The older
`p2p-lab` feature uses an incompatible, synthetic-only file store.

Private candidate binaries refuse legacy storage commands and bucket
setup even before a policy is installed. The ordinary CLI also refuses
them when a private storage environment variable selects this profile.
Keep historical recovery tools and credentials in a separate profile.

The private feature is disabled in default builds. Build a debug client for
local synthetic tests with `cargo +1.97.1 build --locked --features private-storage --bin pipe`.
Use signed CI releases on enrolled hosts. An eligible public network also
requires a signed network policy, an approved Lattice release and an
authenticated customer with synthetic quota. No public
deployment, financial settlement or deletion of legacy storage is implied.

## A first transfer

Provision an isolated CLI profile and a canonical, private `PIPE_STORAGE_HOME`
on persistent disk. Pin `PIPE_STORAGE_POLICY` to the absolute path of the
reviewed policy. Set the CLI's `PIPE_CONTROL_API_URL` to the approved
coordinator origin. Keep the machine clock synchronized. A different origin,
realm, trust anchor or older review requires investigation. Never delete a
checkpoint to make a transfer pass.

On Windows, keep private state, policy and any vault credential on a local
drive inside a directory restricted to the service account and trusted
administrators. Review effective ACLs and inheritance on every private
export and on the parent directories before use. The CLI recognizes the
[extended drive prefix](https://doc.rust-lang.org/std/fs/fn.canonicalize.html)
on canonical paths. It checks reparse points, file identity and additional
links to protected files. Those checks cannot establish a private Windows
ACL or prove that a mapped drive is local. On Unix, use a canonical path
with no symlink aliases and an owner-only private directory.

Use the OS keychain on supported macOS and Windows clients. On Linux enter
a separate strong passphrase at the terminal. For headless devices,
`PIPE_STORAGE_PASSPHRASE_FILE` selects an absolute owner-only credential
file outside both the CLI state and storage profiles. Use a secret manager
to provision it. The file takes precedence over a keychain. Do not put a
secret, recovery kit or session token in command arguments or logs. Keep
both a secure offline copy of the kit and a recovery procedure.

```sh
umask 077
pipe storage login
pipe storage recovery export "$OFFLINE_KIT"
pipe storage init --kit "$OFFLINE_KIT"
pipe storage devices
pipe storage upload ./demo.mp4 --path /videos/demo.mp4
pipe storage upload ./photos --recursive
pipe storage list /videos/
pipe storage search demo
pipe storage inspect "$VERSION" --export "$OFFLINE_MANIFEST"
pipe storage download "$VERSION" ./verified.mp4
pipe storage download "$VERSION" ./excerpt --range bytes=4194297-4194380
pipe storage status
```

The interactive confirmation asks for the last 12 characters of the saved
kit. `--no-browser` prints the authorization instructions for login. An API
key cannot replace the customer session. The CLI requests `storage.read` and
`storage.write`. Private commands do not ask for a bucket, S3 credential or
presigned URL. The normal customer profile and legacy APIs stay isolated.
Keep command output private because listing and inspection decrypt paths.

* Upload prepares an immutable encrypted journal on local disk. Allow space
  for the complete ciphertext, leaf index, metadata and disk safety margin.
  The native format supports up to 1 TiB per version. Test the intended size,
  available time, quota and link rate in the target environment.
* A single-copy launch can return a published result with one signed pin.
  Keep the original. Loss of that node can make the file unrecoverable.
  Only three independently audited copies produce the durable status. On a pause, retain the
  journal and run `pipe storage resume "$VERSION"` on the same device.
  If the process lost its output, `pipe storage pending` lists up to 32
  journals. Continue with `--after "$NEXT"` when a next ID is present.
  A null header means this device cannot verify the local record. Preserve
  it. An authenticated header alone does not prove the data or network state.
  Check status with `pipe storage inspect "$VERSION"`. The initial window
  is 24 hours. Use `renew` or `abort` with the version before the pinning
  boundary. Space remains charged until cleanup receipts arrive.
* Downloads require an unused destination. Data passes chunk and content
  authentication before reaching a temporary file. A successful sync and
  no-clobber rename complete the operation. Byte ranges accept an inclusive
  end, an open end or a suffix. A range fetch authenticates full covering
  chunks, including both sides of a boundary.
* Rename and move are encrypted metadata updates. Use
  `pipe storage move "$VERSION" /archive/demo.mp4 --expected "$HEAD"` with
  the latest head from inspect or list. An old head fails closed.
* `inspect --export` contains signed, encrypted metadata for reconciliation.
  It does not contain replica data or grant offline network access. Keep
  it private and backed up outside the profile.

## Recover, pair and retire

Recover on a clean, signed-in device with `pipe storage recover --kit "$OFFLINE_KIT"`.
Use `pipe storage rotate --kit "$OFFLINE_KIT"` to revoke earlier devices and
move future writes into a fresh epoch. Finish pending work first. Rotation
does not remove historical keys or plaintext already obtained by another
device. Existing short-lived grants can remain usable until expiry. If the
kit itself is compromised, stop using that drive and follow the recovery
runbook. Loss of every authorized device and the kit is unrecoverable.

A trusted device enrolled from a kit can approve a new device without
copying the root secret. Both devices need an authenticated customer session.
Carry each document privately between devices and independently compare
each 24-character code on the originating screen. Do not accept a code
sent together with a document by an untrusted intermediary.

```sh
# New device
pipe storage pair request "$REQUEST"
# Existing device
pipe storage pair approve "$REQUEST" "$APPROVAL"
# New device
pipe storage pair accept "$APPROVAL"
```

The short-lived request has a local private counterpart. Do not replace
that state or request another pairing while awaiting approval. A paired
device gets existing epoch keys. It cannot grant another device access,
approve deletion or derive the next epoch. Treat this draft hybrid
pairing protocol as pending independent review.

Use `pipe storage surplus "$VERSION"` to inspect historical holders after
repair. `pipe storage release-extra "$VERSION" --node "$OLD_NODE" --kit "$OFFLINE_KIT"`
requests removal of a single surplus replica. The client first verifies a
sample from each of three other independent current holders over direct
connections. The server rechecks that set before issuing the short-lived
order. An offline prior holder can still owe space. Retry with a new
authorization after expiry if required.

`pipe storage delete "$VERSION" --kit "$OFFLINE_KIT"` authorizes permanent
retirement of **all** copies of the specified version. Wait for all node
receipts. A receipt cannot prove a malicious host erased an independent
copy. This operation never deletes a legacy original.

## Run a node

Reserve a dedicated filesystem and service identity. Keep the node
profile separate from customer profiles, cloud services, caches and
compute workloads. Allocate room for the advertised capacity plus at
least 10 percent and 64 MiB of headroom. Retain operational margin for
filesystem metadata, journals and recovery. Maintain at-rest disk protection.

```sh
pipe node storage enable --capacity 500GB --address "$PUBLIC_SOCKET" \
  --coordinator "$PIPE_CONTROL_API_URL" --roles storage --webrtc
pipe node storage serve
```

`enable` creates a persistent identity and registers an untrusted candidate.
Use `register` after a failed registration to preserve the original identity.
Keep `identity.seed` private. In open enrollment the coordinator verifies the
source IP, exclusion feeds, routing information and descriptor. Serving
renews the address admission automatically. Only legacy policies with
external reviewers need `qualify` before serving.

* Use a literal address and port. Native connections use QUIC on UDP.
  `--any-interface` supports a reviewed, statically mapped public address.
  `--webrtc` uses the next UDP port for ICE-lite, or UDP 8443 when the
  dedicated relay uses port 443. Open enrollment supports direct NAT traversal.
  Clients can use Cloudflare STUN to discover their UDP port. The coordinator
  uses the observed HTTPS address and a live signed grant for one empty UDP
  datagram. Forward both UDP ports for restrictive networks. STUN carries
  no customer data. There is no TURN fallback.
* Use `--roles auditor` for an independent auditing service. Use
  `--roles relay --webrtc` for a dedicated relay. It forwards authorized
  ciphertext to another approved node, holds bounded buffers and retains
  only operational records. Native relay transport uses TLS over TCP on the
  advertised port, including 443. Give the service only the bind privileges
  it needs. Restrict ingress, egress and aggregate traffic externally too.
* A dedicated relay may instead select `--roles relay --webrtc-tcp`.
  This exposes passive WebRTC over TCP on the next port. With primary
  443 that is TCP 8443, and with primary 8443 it is TCP 443. Open the
  exact reviewed ports only. The browser still uses DTLS and DataChannels.
  Passive ICE-TCP needs its own qualification and browser support. It
  cannot tunnel through an HTTP-only proxy. Choose separate relay
  identities for UDP and TCP WebRTC coverage.
* Clients prefer direct routes and then a qualified independent relay.
  A short read starts with one direct handshake. If that stalls, another
  eligible peer can connect without receiving a duplicate chunk request.
  The initial direct setup has a two-second budget. A later direct retry
  uses the normal timeout. After successful relay transfer the same
  transfer can prefer a fresh relay grant for up to one minute.
  `PIPE_STORAGE_RELAY_ONLY=1` requires an eligible relay for native customer
  transfers. An unreachable or unqualified network pauses the transfer.
* Check `pipe node storage status`, `health` and `earnings`. Earnings are
  shadow quantities with no cash value. Rotate signed policies and node
  assessments before expiry. The listener rechecks them while running.
  Scrub or read corruption raises a persistent local drain alarm.
* To retire, issue `pipe node storage drain` and keep serving until repair
  and owner-authorized cleanup reconcile every retention. Check the
  statement and the local store. Stop the listener before `disable`.
  Never reset a damaged profile, discard replay state, wipe a retained
  disk or downgrade a binary past its committed format.

## Recover an approved legacy export

Keep the original on a customer-controlled or approved independent non-GCP
device. No S3 keys or fallback are part of the private profile. After owner
and original-source verification, request an offline review with
`pipe storage migrate request FILE --record ID --host HOST --request PLAN`.
Use the existing stable inventory ID. Compare the full review digest.
Two independent custodians must verify and approve the exact plan.

Run `pipe storage migrate apply FILE --permit PERMIT --path /archive/file --confirm REVIEW --receipt RECEIPT`
from the requesting profile. Keep the signed receipt private. A retry
uses the same version and can reconcile an already completed transfer.
The original is preserved. Follow the Fleetplane recovery procedure for
receipt verification and conflicts. Public routes remain on hold.

## Candidate and rollback checks

The `private_storage_candidate` input in the CI release qualification
workflow produces separate private-v1 archives and provenance. The
ordinary archive cannot serve these profiles. Check the exact signed
candidate, provenance, release approval and host binding before use.
A locally packaged development snapshot is only a test fixture.
`pipe --no-input node storage compatibility` must return
`{"private_storage_v1":true}`. The installers keep a format marker in
the prefix and reject an incompatible replacement or rollback. Keep the
marker and a tested compatible rollback even when service is stopped.

See [the Rust SDK example](src/lib.rs) and the Fleetplane
`deploy/pipe-storage` runbooks for tests, admission, network accounting,
recovery and rollback procedures.
