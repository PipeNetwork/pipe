# Pipe BitTorrent & Paid WebSeed Security Operations Runbook

This runbook documents production key management, required control-plane environment variables, incident-response kill-switches, and operational alerts for the public open-weight BitTorrent swarm (`pipe-bt-v1`) and top-of-funnel Paid WebSeed / LovePIPE Boost service.

---

## 1. Zero-Ceremony Signing Keys, Auto-JWKS Sync & Optional Pinning

### Default Mode: Zero Key Ceremony (Recommended)
No manual witness key ceremony or compiled-in public keys are required to deploy or ship `pipe` or `lattice`:
1. **Control Plane & Origin Signer (`lattice-control-plane`):** Automatically reuses the control plane's existing `LATTICE_CONTROL_PLANE_SIGNING_KEY_FILE` (deriving both Ed25519 and FIPS 204 `ML-DSA-65` keys from that root seed) to sign BitTorrent manifests, Edge CDN policies, and `edge-origin-signer` response envelopes, and publishes its active public keys (`public_key_hex` + `pq_pubkey_sha256`) at `GET /v1/models/swarm/witness-keys`.
2. **Pipe CLI, Seeder Daemon, `pipe-edge` & Regional `edge-gateway`:** With `PINNED_PIPE_WITNESS_KEYS = &[]` and `PINNED_PIPE_PQ_WITNESS_SHA256 = &[]` (default), clients automatically fetch live Ed25519 + `ML-DSA-65` keys from `GET /v1/models/swarm/witness-keys` over PQ TLS 1.3 (`X25519MLKEM768` + 256-bit AEAD), persist them in `<data_dir>/trusted-witness-keys.json` (mode `0600`, keyed by normalized API origin), and enforce BOTH Ed25519 and `ML-DSA-65` signatures automatically. If the API is later unreachable, clients fall back to the cached keys to verify static `catalog.jsonl` mirrors and BEP-44 DHT records offline.
3. **Health Check:** Run `python3 scripts/setup-bt-swarm.py doctor --api-url https://api.pipedev.network/control-api --require-pq` to verify the live JWKS endpoint, pricing, and swarm stats.

### Optional: Dedicated Witness Key & Static Enterprise Pinning
For air-gapped or strictly static-pinned deployments where operators want a separate key from `LATTICE_CONTROL_PLANE_SIGNING_KEY_FILE` or compile-time/CLI pinning (`--witness-key`, `PIPE_BT_WITNESS_KEYS`, `PIPE_BT_PQ_WITNESS_KEYS`, `LATTICE_EDGE_WITNESS_PUBKEYS`):

#### Option A: Provision Dedicated Witness Key on the Lattice Host Over SSH (Private Keys Never Leave the Server)
From the `lattice` repo (automatically generates `0600` primary + standby Ed25519 keys + submit token on the remote host, installs systemd `LoadCredential=` drop-ins for `lattice-control-api.service` and `lattice-model-worker.service`, runs `migrate-models` + `preflight`, restarts, verifies live `/v1/models/swarm/*`, and optionally pins public keys into your local `pipe` repo):
```bash
python3 scripts/setup-models-swarm.py \
  --ssh-host root@<CONTROL_PLANE_HOST> \
  --trusted-proxy-cidrs "127.0.0.1/32,10.0.0.0/8" \
  --egress-wallet "<optional_64hex_platform_wallet>" \
  --install-systemd --migrate --preflight --restart \
  --verify-url https://api.pipedev.network/control-api \
  --pipe-repo /path/to/pipe
```

#### Option B: Local / Single-Host Bootstrap & Pinning
From the `pipe` repo (refuses any secrets path inside a git repository):
```bash
python3 scripts/setup-bt-swarm.py init \
  --secrets-dir /etc/lattice-control-api \
  --systemd-dropin /etc/systemd/system/lattice-control-api.service.d/10-bt-swarm.conf \
  --trusted-proxy-cidrs "127.0.0.1/32,10.0.0.0/8" \
  --pin-manifest --verify
```
Or run directly on the server with the `lattice-control-plane` binary itself:
```bash
lattice-control-plane bt-swarm-bootstrap \
  --dir /etc/lattice-control-api \
  --systemd-dropin /etc/systemd/system/lattice-control-api.service.d/10-bt-swarm.conf \
  --trusted-proxy-cidrs "127.0.0.1/32,10.0.0.0/8"
```
Then pin the printed public keys into `pipe` (or pull them from the live API) and verify end-to-end:
```bash
python3 scripts/setup-bt-swarm.py pin --from-url https://api.pipedev.network/control-api --verify
python3 scripts/setup-bt-swarm.py doctor --api-url https://api.pipedev.network/control-api
```

### Automated Zero-Downtime Witness Key Rotation
Promotes the pre-pinned `standby` key to `primary`, archives the previous primary (`bt-witness-retired-<ts>.key`, `0600`), generates a fresh `standby` key, keeps the retired public key in `LATTICE_MODELS_WITNESS_EXTRA_PUBKEYS` during overlap, and updates `bt-swarm.env` + `manifest.rs`:
```bash
# On the production host (or via setup-models-swarm.py --rotate ...):
lattice-control-plane bt-swarm-bootstrap --dir /etc/lattice-control-api --rotate \
  --systemd-dropin /etc/systemd/system/lattice-control-api.service.d/10-bt-swarm.conf
# Or locally via Pipe script:
python3 scripts/setup-bt-swarm.py rotate --secrets-dir /etc/lattice-control-api --pin-manifest --verify
```

### Manual Key Generation Reference
1. Generate the primary and standby Ed25519 witness signing keys (`0600` permissions):
   ```bash
   lattice-control-plane bt-witness-keygen /etc/lattice-control-api/bt-witness-primary.key
   lattice-control-plane bt-witness-keygen /etc/lattice-control-api/bt-witness-standby.key
   ```
2. Optionally pin **both** Ed25519 and `ML-DSA-65` fingerprints into `PINNED_PIPE_WITNESS_KEYS` / `PINNED_PIPE_PQ_WITNESS_SHA256` via `python3 scripts/setup-bt-swarm.py pin --from-url https://api.pipedev.network/control-api --verify` (or return to zero-ceremony JWKS mode with `pin --clear`).
3. Release and CI workflows enforce `./scripts/check-bt-release-security.sh`, verifying zero placeholder keys, intact JWKS auto-sync (or valid paired Ed25519 + ML-DSA-65 static pins), and all post-quantum supply-chain invariants.

### Emergency Witness Key Revocation
If a signing key is ever suspected compromised:
1. Rotate `LATTICE_CONTROL_PLANE_SIGNING_KEY_FILE` (or `LATTICE_MODELS_WITNESS_KEY_FILE`) immediately and re-sign active catalog archives — zero-ceremony clients automatically pick up the rotated key on their next HTTPS JWKS sync.
2. Operators and CI pipelines can immediately reject the compromised key locally:
   ```bash
   export PIPE_BT_REVOKED_WITNESS_KEYS="<compromised_pubkey_64hex>"
   ```
3. If you compiled static pins into `PINNED_PIPE_WITNESS_KEYS`, ship a patch removing the compromised key (or switch to zero-ceremony mode).

---

## 2. Production Environment Variables (`lattice-control-plane`)

| Variable | Recommended Production Value | Purpose |
| --- | --- | --- |
| `LATTICE_CONTROL_PLANE_SIGNING_KEY_FILE` | `/etc/lattice/control-plane-signing-key` (`0600`) | Default Ed25519 + derived `ML-DSA-65` signing key reused automatically for BitTorrent manifests, Edge policies, and `edge-origin-signer` (zero ceremony). |
| `LATTICE_MODELS_WITNESS_KEY_FILE` | *(optional override)* | Optional dedicated Ed25519 witness key file (`0600`). Startup **aborts** if set and unreadable/malformed. |
| `LATTICE_MODELS_WITNESS_ID` | `pipe-witness-2026a` | Human-readable witness identifier embedded in signatures. |
| `LATTICE_MODELS_WITNESS_EXTRA_PUBKEYS` | `<standby_64hex>` | Optional standby/previous witness public keys advertised on `/v1/models/swarm/witness-keys`. |
| `LATTICE_MODELS_WITNESS_SUBMIT_TOKEN` | 64+ random bytes | Constant-time Bearer token required for `POST /v1/models/swarm/submit`. |
| `LATTICE_MODELS_SWARM_AUTO_LIST` | unset *(default)* | Unset: a user's public model is added to the community swarm only after an operator approves it (section 3). `1` lists public models without review; rejections still hold. |
| `LATTICE_MODELS_SWARM_PUBLISHER_MAX_ARCHIVES` | `10` *(default)* | Most archives one publisher (the wallet owning the model's namespace) may have listed at once; `0` = no limit. |
| `LATTICE_MODELS_SWARM_PUBLISHER_MAX_BYTES` | `214748364800` *(default, 200 GiB)* | Most bytes one publisher may have listed at once; `0` = no limit. Refusals count in `lattice_control_plane_swarm_publisher_limit_refusals_total`. |
| `LATTICE_TRUST_PROXY_HEADERS` | `1` (behind edge proxy) | Enables forwarded client IP resolution. |
| `LATTICE_TRUSTED_PROXY_CIDRS` | Exact edge proxy CIDRs (e.g. `127.0.0.1/32,10.0.0.0/8`) | **Required** when `LATTICE_TRUST_PROXY_HEADERS=1`. Non-proxy peers cannot spoof `X-Forwarded-For` / `CF-Connecting-IP` (fail-closed to socket IP). |
| `LATTICE_TRUSTED_PROXY_HOPS` | `1` (or exact proxy hop count) | Right-to-left `X-Forwarded-For` hop peel count. |
| `LATTICE_MODELS_CHALLENGE_SEEDERS` | `1` *(default)* | Active ~16.5 KiB BEP-52 TCP proof-of-storage challenges on seeder heartbeats. |
| `LATTICE_MODELS_REQUIRE_VERIFIED_SEEDERS` | `1` *(default)* | Only counts actively BEP-52-verified seeders (`verified_at > now() - 6h`) in catalog and endangered stats. Either way an archive's seeders are counted at most once per IPv4 /24 or IPv6 /44 (see below). |
| `LATTICE_MODELS_WEBSEED_MAX_INFLIGHT` | `256` *(default, 16..=2048)* | Global concurrent WebSeed streaming cap (returns `503 Retry-After: 2` before debiting Turbo bytes). |
| `LATTICE_MODELS_TRACKER_UDP_BIND` | `0.0.0.0:6969` | Enables BEP-15 UDP tracker (or run standalone `lattice-control-plane bt-tracker`). |
| `LATTICE_MODELS_DHT_PUBLISH` | `1` | Publishes signed BEP-44 DHT pointers on publish + every 30 minutes. |

---

## 3. Incident-Response Kill-Switches

### Review a User's Model Before the Swarm Carries It
A public model a user publishes waits for review. The swarm lists it only once an operator approves it, unless `LATTICE_MODELS_SWARM_AUTO_LIST=1`. The review routes sit under `/v1/operator`, which the ingress blocks: call them on the private origin with the admin bearer.
```sh
# The queue: tagged, published revisions of public models with no decision yet, oldest first.
curl -H "Authorization: Bearer $ADMIN" "$ORIGIN/v1/operator/models/swarm/reviews"
# Approve (optionally at another tier; user models default to 5, curated to 1) or reject.
curl -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"decision":"approved","note":"apache-2.0, matches upstream"}' \
  "$ORIGIN/v1/operator/models/swarm/reviews/<revision_id>"
curl -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"decision":"rejected","note":"not redistributable"}' \
  "$ORIGIN/v1/operator/models/swarm/reviews/<revision_id>"
```
* Check before approving: the license, whether the uploader may redistribute it (`redistribution_confirmed` is only the owner's own word), and `safety_status` (an approval refuses files that can run code when loaded).
* Rejecting a listed revision delists it at once (`delisted_reason = 'review_rejected'`), and neither the worker, the owner republishing, nor a visibility change lists it again. Approving it later lists it again. For a user's model, this is the takedown to use; the SQL below covers any archive, curated ones included.
* `?state=approved` / `?state=rejected` lists past decisions with their notes.

### Immediately Delist a Model Archive (DMCA / Malware / Safety)
```sql
UPDATE pipe_models.swarm_archives
SET delisted_at = now(), updated_at = now()
WHERE infohash_v2 = '<64_hex_infohash_v2>';
```
* Immediately stops WebSeed blob serving (`/v1/models/swarm/blobs/...`), `.torrent`/manifest downloads, and removes the archive from catalog endpoints (origin cache expires within 15s).
* Pipe's tracker stops introducing peers for the archive: announces for it are not recorded and get no peers. Making the model private through the API takes effect at once; the SQL above takes effect at the tracker's next database sync (at most 5 minutes).
* The takedown stays: the model worker does not list the archive again, re-publishing the same revision (or the same bytes under another revision or tag) does not list it again, and neither does the owner making the model private and public again, nor resubmitting a community archive through `/v1/models/swarm/submit` (refused with `409 archive_delisted`). A delisting with `delisted_reason = 'model_not_public'` is the owner's own (model made private or deleted) and is undone when the model is public again; a delisting with no reason is an operator's. To list a taken-down archive again: `UPDATE pipe_models.swarm_archives SET delisted_at = NULL, updated_at = now() WHERE infohash_v2 = '<64_hex_infohash_v2>';`
* Community nodes stop serving it on their next reconciliation (`poll_interval_secs`, default 5 minutes) and say so on stderr. They keep the files until the operator runs `pipe bt prune --delisted`, so listing the archive again resumes serving without a download; nodes started with `--sync-delistings` delete the files instead. An archive the operator pinned keeps being served: that is the operator's own choice.
* Copies already downloaded, and swarms on other trackers or the public DHT, cannot be recalled; the delisting stops Pipe's catalog, WebSeed, tracker and current nodes from distributing it.

### Immediately Revoke an Abusive WebSeed Lease
```sql
UPDATE pipe_models.swarm_leases
SET revoked_at = now(), updated_at = now()
WHERE id = '<lease_uuid>';
-- Or revoke all leases for a wallet:
UPDATE pipe_models.swarm_leases
SET revoked_at = now(), updated_at = now()
WHERE payer_wallet = '<64_hex_wallet>' AND revoked_at IS NULL;
```
* Enforced immediately on the next `GET`/`HEAD` (`finalize_webseed_grant` checks `revoked_at IS NULL`).

### Emergency WebSeed Shedding / Free Tier Throttle
* Lower `LATTICE_MODELS_WEBSEED_MAX_INFLIGHT=16` or `LATTICE_MODELS_SWARM_FREE_RPM=1` and restart `lattice-control-plane` to shed origin egress while keeping P2P trackers, DHT, and catalog online.

### Static Mirror Integrity
* Always run [`deploy/sync-catalog-mirror.sh`](../deploy/sync-catalog-mirror.sh) to mirror `catalog.jsonl`, `.torrent`, and `.manifest.json`. It enforces same-origin HTTPS, disables redirects, caps artifacts at 2 MiB, and cryptographically verifies `SHA-256(bencoded info) == infohash_v2` before atomic rename.

---

## 4. Operational Monitoring, Prometheus Metrics & Edge Routing

### Prometheus Metrics (`lattice-control-plane`)

| Metric | Type | Labels | What It Tracks |
| --- | --- | --- | --- |
| `lattice_control_plane_swarm_webseed_requests_total` | counter | `tier`, `outcome` (`ok`, `busy`, `rate_limited`, `concurrency_limit`, `exhausted`, `upstream_error`) | WebSeed requests & error/shedding breakdown across `free`, `pipe_boost`, and `paid_turbo` |
| `lattice_control_plane_swarm_webseed_bytes_total` | counter | `tier` | Actual streamed WebSeed egress bytes delivered per tier |
| `lattice_control_plane_swarm_webseed_rejections_total` | counter | `tier`, `reason` (`rate_limited`, `concurrency_limit`, `exhausted`, `expired`, `invalid_lease`) | Detailed WebSeed admission rejections |
| `lattice_control_plane_swarm_webseed_refunds_bytes_total` | counter | *(none)* | Undelivered Paid Turbo bytes automatically refunded on upstream S3 failures |
| `lattice_control_plane_swarm_leases_created_total` | counter | `tier`, `source` (`lovepipe`, `account_credit`, `x402`) | Newly minted `pipe_boost` and `paid_turbo` leases |
| `lattice_control_plane_swarm_turbo_revenue_atoms_total` | counter | `source` (`account_credit`, `x402`) | Settled Paid Turbo USDC revenue in 6-decimal integer atoms |
| `lattice_control_plane_swarm_challenges_total` | counter | `outcome` (`pass`, `fail`, `cache_hit`, `cache_miss`) | Active ~16.5 KiB BEP-52 seeder proof-of-storage outcomes & `ChallengeIndex` LRU cache hit ratio |
| `lattice_control_plane_swarm_heartbeats_total` | counter | `outcome` (`ok`, `sybil_limit`, `rate_limited`, `unauthorized`) | Seeder heartbeat intake & anti-Sybil rejections |
| `lattice_control_plane_bt_tracker_announces_total` | counter | `transport` (`udp`, `http`), `family` (`ipv4`, `ipv6`, `rate_limited`) | BEP-15 UDP and compact HTTP tracker announce throughput |
| `lattice_control_plane_bt_tracker_active_swarms` | gauge | *(none)* | Live swarms currently tracked in memory |
| `lattice_control_plane_bt_tracker_active_peers` | gauge | *(none)* | Live peer entries across all tracked swarms |

### Key Alert Conditions
* **WebSeed 503 (`webseed_busy`) spikes:** `rate(lattice_control_plane_swarm_webseed_requests_total{outcome="busy"}[5m]) > 0` indicates `LATTICE_MODELS_WEBSEED_MAX_INFLIGHT` saturation or S3 upstream degradation.
* **Paid Turbo S3 Refunds:** `increase(lattice_control_plane_swarm_webseed_refunds_bytes_total[15m]) > 0` indicates mid-stream S3 read failures/truncations impacting paid buyers.
* **WebSeed 429 vs 402 ratio:** sustained `rate_limited` rejections from a single CIDR may indicate free-tier scraping; check `LATTICE_TRUSTED_PROXY_CIDRS` if all traffic maps to one proxy IP.
* **Heartbeat `sybil_limit` & BEP-52 challenge `fail` ratio:** rising `outcome="fail"` indicates Sybil spoofing or blocked inbound TCP port `6881` on community nodes; `cache_hit` should stay >95% for active swarms (backed by the 256-entry `ChallengeIndex` LRU cache).
* **x402 `too_many_payment_invoices` (429) or `credit_spend_race` (409) spikes:** indicates unauthenticated quote-spam attempts against `POST /v1/models/swarm/leases`.
* **Control-plane RSS memory during Paid Turbo load:** should stay flat under streaming WebSeed (~256 KiB/active stream across 4 chunks); unexpected growth indicates a downstream buffer regression.

### Tracker Reverse Proxy & CDN Aligned-Range Caching
* Use `lattice/deploy/Caddyfile.bt-tracker` to terminate HTTPS for `https://tracker.pipedev.network/announce` -> local `/v1/models/swarm/announce` (preserving `X-Forwarded-For` with `LATTICE_TRUSTED_PROXY_CIDRS`), while opening **UDP 6969** directly to `lattice-control-plane bt-tracker` on the host firewall.
* Free and PIPE Boost WebSeed responses emit `Cache-Control: public, max-age=31536000, immutable` on content-addressed `/v1/models/swarm/blobs/{infohash_v2}/{path}` URLs, while Paid Turbo emits `Cache-Control: private, no-store`. Placing a Range-aware CDN/cache (e.g. Cloudflare Cache Rules or Nginx `slice 4m;`) in front of requests without `X-Pipe-Swarm-Lease` offloads hot anonymous 4 MiB piece requests from S3 egress without bypassing Paid Turbo metering.

---

## 5. Pipe Unified Edge CDN (Solana RPC, Public REST & gRPC Fan-Out)

Community and Pipe-owned nodes running `pipe bt seed` automatically launch the embedded `pipe-edge` HTTP/1.1 + HTTP/2 (`h2c`) plane on TCP port `6882` (auto-disabled in `--standalone` or with `--no-edge`). Storage is automatically carved out of the operator's single `storage_budget_bytes` (up to 20%, capped at 50 GiB for the LRU edge cache; 80%+ for BitTorrent open-weight AI models and Solana snapshots) and upload egress shares the same `RateLimiter`.

### Database Schema & Rollout Gate (`0003_edge_cdn.sql`)
* `lattice-control-plane migrate-models` automatically migrates `pipe_models` from `v2` to `v3`, adding `pipe_models.edge_nodes` and `pipe_models.edge_policies`.
* **Fail-safe Rollout:** `LATTICE_EDGE_ROLLOUT_MODE` defaults to `allowlist` (only Pipe-owned nodes explicitly enrolled via `POST /v1/edge/nodes/allowlist` with Admin Bearer auth appear in `GET /v1/edge/directory`). Once verified in production, switch to `LATTICE_EDGE_ROLLOUT_MODE=tier1_verified` to admit actively probed public Tier-1 community nodes.
* **Zero-Trust Cryptographic Integrity:**
  * Every edge policy (`GET /v1/edge/policy`) is Ed25519-signed with `pipe-edge-policy-v1\n` by Pipe's witness key and strictly verified by each node before activating any origin route (SSRF-guarded to HTTPS public endpoints).
  * Every cached REST, Solana RPC, and gRPC payload carries Pipe's Ed25519 origin envelope (`X-Pipe-Edge-*`, domain `pipe-edge-resp-v1\n`) signed by `lattice-control-plane edge-origin-signer` (or Pipe's origin directly). Regional gateways (`lattice-control-plane edge-gateway`, deployed via `lattice/deploy/lattice-edge-gateway.service`) verify every signature and freshness window before returning responses to stock TLS clients, penalizing tampered nodes for 60s and falling back transparently to origin.
  * Write RPC methods (`sendTransaction`, `simulateTransaction`, `requestAirdrop`), JSON-RPC batches, and any request with `Authorization`, `Cookie`, or `X-Api-Key` headers **always** bypass edge caching and go directly to Pipe's origin.
  * Node-to-origin cache fills are Ed25519-authenticated with `X-Pipe-Node-Pubkey`, `X-Pipe-Node-Ts` (±60s window), and `X-Pipe-Node-Sig` (`pipe-edge-origin-v1\n`).

### Edge CDN Environment Variables & Snapshot Swarm Auto-Publishing

| Variable | Component | Purpose |
| --- | --- | --- |
| `LATTICE_EDGE_ROLLOUT_MODE` | `lattice-control-plane` | `allowlist` *(default, Pipe-only)* or `tier1_verified` *(public Tier-1 nodes)* |
| `LATTICE_EDGE_SOLANA_RPC_ORIGIN` | `lattice-control-plane` / `edge-gateway` | Signed Solana RPC origin URL (HTTPS in prod) |
| `LATTICE_EDGE_REST_API_ORIGIN` | `lattice-control-plane` / `edge-gateway` | Signed public REST API origin URL |
| `LATTICE_EDGE_GRPC_ORIGIN` | `lattice-control-plane` / `edge-gateway` | Signed unary + server-streaming gRPC origin URL |
| `LATTICE_EDGE_ALLOW_DIRECT_SOLANA` | `lattice-control-plane` | `1` *(default)* permits rate-limited direct `h2c`/HTTP reads for signed public Solana data |
| `LATTICE_EDGE_GATEWAY_BIND` / `LATTICE_EDGE_CONTROL_URL` / `LATTICE_EDGE_REGION` / `LATTICE_EDGE_WITNESS_PUBKEYS` | `edge-gateway` | Regional stateless TLS/reverse gateway bind, control-plane directory URL, region affinity, and optional static witness pins (auto-synced over HTTPS JWKS when unset) |
| `LATTICE_EDGE_SIGNER_BIND` / `LATTICE_EDGE_SIGNER_ROUTE_ID` / `LATTICE_EDGE_SIGNER_UPSTREAM_URL` / `LATTICE_EDGE_SIGNER_TTL_MS` / `LATTICE_EDGE_SIGNER_ALLOWED_NODES` | `edge-origin-signer` | Reverse-proxy origin signer wrapping stock Agave RPC / REST origins with `X-Pipe-Edge-*` envelopes |
| `PIPE_SOLANA_BT_SWARM_PUBLISH` | `pipe-solana` | Set to `1` to stream-pack new Solana snapshots (~4 MiB RAM) into BEP-52 hybrid `.torrent` + manifest and submit to `/v1/models/swarm/submit` (`PIPE_SOLANA_BT_SWARM_SUBMIT_URL`, `PIPE_SOLANA_BT_SWARM_SUBMIT_TOKEN`, `PIPE_SOLANA_BT_SWARM_NAMESPACE`, `PIPE_SOLANA_BT_SWARM_PRIORITY_TIER`) |

### Edge CDN Prometheus Metrics

| Metric | Type | Labels | What It Tracks |
| --- | --- | --- | --- |
| `lattice_control_plane_edge_probes_total` | counter | `outcome` (`pass`, `fail`, `ssrf_blocked`, `cooldown`) | Active Tier-1 `/_pipe/edge/health` Ed25519 + RTT probe outcomes |
| `lattice_control_plane_edge_active_nodes` | gauge | `tier` (`allowlist`, `tier1`) | Live healthy Pipe Edge nodes eligible for regional gateway routing |

### Emergency Edge Kill-Switches
* **Instant global rollback to Pipe-only nodes:** set `LATTICE_EDGE_ROLLOUT_MODE=allowlist` and restart `lattice-control-plane`, or post an empty `origins: []` policy via `POST /v1/edge/policy` (nodes pick it up on the next refresh cycle and stop serving edge routes).
* **Evict a single misbehaving node immediately:**
  ```sql
  UPDATE pipe_models.edge_nodes
  SET allowlisted = FALSE, tier = 'bulk_only', updated_at = now()
  WHERE node_pubkey = '<64_hex_node_pubkey>';
  ```

---

## 6. Post-Quantum Cryptographic Posture (Pipe CLI & Pipe Nodes)

All Pipe CLI, BitTorrent seeder, and Edge CDN cryptography is unified on `aws-lc-rs` via `crates/pipe-pq` (mirroring Lattice's `lattice-tls` and `lattice-control-plane-api::pq_sig` bit-for-bit):

* **Transport Layer Security (HTTPS, Edge CDN TLS 1.3 & `rediss://` KV):** `X25519MLKEM768` (preferred) and `SECP256R1MLKEM768` hybrid post-quantum key exchange with strictly **256-bit AEAD cipher suites** (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_*_AES_256_GCM_SHA384`/`CHACHA20_POLY1305_SHA256`). All `AES-128` suites and classical `ring` are eliminated from the compiled graph (enforced in `scripts/check-bt-release-security.sh`). Set `PIPE_TLS_REQUIRE_PQ=1` (Pipe) / `LATTICE_TLS_REQUIRE_PQ=1` (Lattice) for strict **TLS 1.3 + ML-KEM-only** transport with zero classical ECDHE fallback. Zero-config `pipe bt seed` nodes automatically serve node-bound PQ TLS 1.3 (`X25519MLKEM768` + `TLS13_AES_256_GCM_SHA384`) alongside `h2c` on port `6882` (or enforce TLS-only with `PIPE_EDGE_REQUIRE_TLS=1` or `--edge-tls-cert`/`--edge-tls-key`), and `edge-gateway` connects over SPKI-pinned PQ TLS 1.3 with `LATTICE_EDGE_GATEWAY_USE_TLS=1`. `deploy/Caddyfile.bt-tracker` enforces `protocols tls1.3` without classical `curves` overrides so Go 1.24+ preserves `X25519MLKEM768`.
* **Local Secret Storage & SSH:** Linux credential storage avoids D-Bus Secret Service (`dh-ietf1024-sha256-aes128-cbc-pkcs7`) and uses Pipe's `PIPESEC3` **Argon2id + `AES-256-GCM`** store directly. Compute SSH (`pipe vm connect`/`exec`) negotiates OpenSSH PQ KEX (`mlkem768x25519-sha256` / `sntrup761x25519-sha512@openssh.com`, fail-closed under `PIPE_SSH_REQUIRE_PQ_KEX=1`), restricts ciphers to `chacha20-poly1305@openssh.com` / `aes256-gcm@openssh.com` and MACs to SHA-2 ETM, and rejects legacy `ssh-rsa` host keys. `pipe vm create` rejects legacy `ssh-rsa`/`ssh-dss` keys and auto-discovery skips `id_rsa`.
* **Hybrid `Ed25519 + FIPS 204 ML-DSA-65` Signatures & CRQC Key Pinning:** Pipe derives one canonical `ML-DSA-65` keypair per identity (`pipe-witness-mldsa65-v1\n`, `pipe-node-mldsa65-v1\n`, `pipe-wallet-mldsa65-v1\n`) while every signed message carries a distinct protocol domain prefix. Model witness manifests (`WitnessSignature.pq_signature`), seeder heartbeats (`HeartbeatPayload.pq_signature`), node account links (`LinkNodeRequest.pq_signature`), LovePIPE/Turbo lease wallet proofs (`CreateLeaseRequest.pq_signature`), CLI wallet auth logins (`X-Pipe-Wallet-Pq-*` headers on `/v1/cli/auth/wallet/session` and `/v1/customer/cli/auth/session`, strict under `LATTICE_CLI_REQUIRE_PQ=1`), edge policies (`SignedEdgePolicy.pq_signature`), origin response envelopes (`X-Pipe-Edge-Pq-Pubkey`/`X-Pipe-Edge-Pq-Sig`), node origin-fill requests (`X-Pipe-Node-Pq-Pubkey`/`X-Pipe-Node-Pq-Sig`), and Tier-1 `/_pipe/edge/health` probes all carry `ML-DSA-65` co-signatures and fail closed on any invalid signature.
  * **Witness PQ Fingerprints:** In zero-ceremony mode (default), `GET /v1/models/swarm/witness-keys` advertises both `public_key_hex` and `pq_pubkey_sha256`, and Pipe CLI / `pipe-edge` / `edge-gateway` automatically sync, cache (`0600`), and enforce BOTH Ed25519 and `ML-DSA-65` fingerprints over PQ TLS 1.3 (`X25519MLKEM768` + 256-bit AEAD). For static enterprise pinning, `python3 scripts/setup-bt-swarm.py pin --from-url ...` pins both `PINNED_PIPE_WITNESS_KEYS` and `PINNED_PIPE_PQ_WITNESS_SHA256`, preventing a CRQC that breaks Ed25519 from substituting an attacker-generated `ML-DSA-65` key.
  * **Per-Node & Per-Wallet PQ Fingerprints:** Lattice persists and pins each node's `ML-DSA-65` SHA-256 fingerprint in Postgres (`pipe_models.node_pq_keys` and `pipe_models.edge_nodes.pq_pubkey_sha256`, written inside `strict_activation` transactions) on first verified heartbeat, link, health probe, or admin allowlist (`POST /v1/edge/nodes/allowlist`), and persists each customer wallet's `ML-DSA-65` SHA-256 fingerprint in core table `wallet_pq_keys` (`0047_wallet_pq_keys.sql`) across CLI logins and LovePIPE/Turbo lease wallet proofs (blocking both CRQC key-substitution and header-stripping downgrades). `edge-origin-signer` also supports `LATTICE_EDGE_SIGNER_ALLOWED_PQ_NODES`.
* **Post-Quantum Bearer Leases, BEP-44 Strict PQ Gate & SHA-1 Elimination:** Paid Turbo / PIPE Boost bearer tokens are minted as `pbt_lease_v2_` using 256-bit **`HMAC-SHA256`** (`aws-lc-rs`); any remaining legacy v1 Ed25519 token usage increments `lattice_control_plane_swarm_legacy_v1_lease_uses_total`. BEP-5 DHT write tokens use 256-bit **`HMAC-SHA256`** (zero SHA-1 in `dht.rs`), `dht_publish.rs` ephemeral node IDs use truncated `SHA-256`, `storage.rs` skips runtime SHA-1 piece hashing whenever BEP-52 SHA-256 is present, `index_hf` supports 64-hex Git SHA-256 OIDs and fails closed on non-SHA-256 LFS OIDs, and standalone SHA-1-only BitTorrent v1 torrents & magnets are rejected by default (override only with `PIPE_BT_ALLOW_LEGACY_V1_SHA1=1`). Because Mainline DHT BEP-44 enforces a 1,000-byte payload ceiling and cannot carry 3.3 KiB `ML-DSA-65` signatures, BEP-44 fallback fails closed whenever strict PQ witness mode (`PIPE_BT_REQUIRE_PQ_WITNESS=1` or pinned `PIPE_BT_PQ_WITNESS_KEYS`) is active.
* **Strict PQ Enforcement Toggles:** Set `PIPE_TLS_REQUIRE_PQ=1`, `LATTICE_TLS_REQUIRE_PQ=1`, `PIPE_EDGE_REQUIRE_TLS=1`, `LATTICE_EDGE_GATEWAY_USE_TLS=1`, `PIPE_SSH_REQUIRE_PQ_KEX=1`, `LATTICE_CLI_REQUIRE_PQ=1`, `PIPE_BT_REQUIRE_PQ_WITNESS=1` + `PIPE_BT_PQ_WITNESS_KEYS=<sha256,...>`, `PIPE_EDGE_REQUIRE_PQ=1` + `PIPE_EDGE_PQ_WITNESS_KEYS=<sha256,...>`, `LATTICE_MODELS_REQUIRE_PQ=1`, `LATTICE_EDGE_REQUIRE_PQ=1` + `LATTICE_EDGE_PQ_WITNESS_KEYS=<sha256,...>`, and `LATTICE_EDGE_SIGNER_ALLOWED_PQ_NODES=<sha256,...>` once all deployed witnesses and nodes are upgraded.

---

## 7. Pipe Node Telemetry & Fleet Observability (`0004_node_telemetry.sql`)

Running `lattice-control-plane migrate-models` upgrades `pipe_models` from `v3` to `v4`, adding `pipe_models.node_telemetry_latest`, `pipe_models.node_telemetry_samples` (bounded 7-day time-series history throttled to 1 sample / 5 min per source), and `pipe_models.edge_gateway_node_metrics`.

### Trust Separation: Self-Reported vs. Server-Measured
* **Self-Reported Advisory Telemetry (from signed `POST /v1/models/swarm/heartbeat`):** OS, architecture, `pipe` version, CPU cores/model/usage/load averages, optional GPU model, host RAM total/available & process RSS, host disk total/available & drive type (`nvme`/`ssd`/`hdd`), IPv6 & UPnP/NAT-PMP status, BitTorrent active/complete swarms, connected peers, DHT routing nodes, observed upload/download throughput (plus Linux host `/proc/net/dev` RX/TX bps), and companion Edge CDN cache/gRPC stats. Strictly bounded and clamped on ingest; never trusted alone for routing or payouts.
* **Server-Measured Verified Telemetry:**
  * Active BEP-52 16 KiB storage-proof RTT (`bep52_challenge_rtt_ms`, EWMA) and cumulative pass/fail counters (`lattice_control_plane_swarm_challenge_rtt_ms`).
  * Active `/_pipe/edge/health` probe RTT, TLS status, policy version, cache hits/misses, RAM/disk usage, bytes served, and gRPC feeds/subscribers (`lattice_control_plane_edge_probe_rtt_ms`).
  * Real-traffic regional `edge-gateway` per-node `rtt_p50_ms`, `rtt_p95_ms`, `rtt_avg_ms`, `measured_bps`, `requests_ok`/`requests_err`, and `sig_failures` flushed every 30s to `POST /v1/edge/gateway/telemetry` (Bearer `LATTICE_EDGE_GATEWAY_TELEMETRY_TOKEN` or `LATTICE_CONTROL_PLANE_ADMIN_TOKEN`), also used to rank regional `GET /v1/edge/directory?region=<r>` nodes by real p50 latency.

### Operator Fleet APIs (Admin Bearer Required, `Cache-Control: private, no-store`)
* `GET /v1/models/swarm/fleet/summary` — Fleet-wide capacity (online nodes, CPU cores, RAM, host disk, storage budget/used), traffic, median server-measured latencies (BEP-52, probe, gateway p50), and OS/region/version/disk breakdowns.
* `GET /v1/models/swarm/fleet/nodes?region=&os=&tier=&online_only=&limit=&offset=` — Paginated node inventory separating `identity`, `self_reported`, and `server_measured` (including per-region gateway latency array).
* `GET /v1/models/swarm/fleet/nodes/{node_pubkey}?hours=24&limit=288` — Single-node deep dive with full hardware/runtime metrics, per-region gateway performance, seeded archives, and time-series `samples`.

---

## 8. Selective Multi-WASM Workloads & Solana Unstaked Cluster Programs (`0005_wasm_workloads.sql`)

Running `lattice-control-plane migrate-models` upgrades `pipe_models` from `v4` to `v5`, adding `pipe_models.node_geo_network`, `pipe_models.wasm_programs`, `pipe_models.wasm_assignments`, and `pipe_models.node_workload_status`.

### Signing, Rollout & Hard Node Sandbox Ceilings
* **Hybrid `Ed25519 + FIPS 204 ML-DSA-65` Assignment Bundles:** Every node's active workload bundle (`GET /v1/models/swarm/workloads/assigned`, authenticated with the node's Ed25519 + `ML-DSA-65` headers) is bound to `node_pubkey` with a short expiry window and signed with domain `pipe-wasm-assignment-v1\n` using Lattice's zero-ceremony control-plane signing key by default (or optional dedicated `LATTICE_WASM_SIGNING_KEY_FILE`, discovered via `GET /v1/models/swarm/workloads/keys` or pinned via `PIPE_WASM_SIGNING_KEYS` / `PIPE_WASM_PQ_SIGNING_KEYS`).
* **Zero-Cost Heartbeat Sync:** `POST /v1/models/swarm/heartbeat` returns `workloads_etag`. Nodes stay completely idle (`active_count: 0`, zero extra HTTP traffic) until `workloads_etag` changes, at which point `pipe-wasm` reconciles additions, updates, and instant revocations (terminating removed instances within ~100ms via Wasmtime epoch interruption).
* **Safe Default Manual Allowlist Rollout:** New assignment rules default to `rollout_mode = 'allowlist'` so admins review node metrics and explicitly enroll specific Pipe nodes into each WASM program. Automatic `rollout_mode = 'predicate'` targeting (GeoIP/ASN MMDB, UDP reachability probes, diversity caps) is disabled by default unless `LATTICE_WASM_ALLOW_PREDICATE_ROLLOUT=1` is set on Lattice.
* **Enrolled-Only Binary Downloads:** Pipe nodes attach signed Ed25519 + `ML-DSA-65` identity headers when downloading assigned `.wasm` binaries from their control-plane `api_url`. Setting `LATTICE_WASM_REQUIRE_ASSIGNED_DOWNLOAD=1` on Lattice rejects unauthenticated or unassigned downloads (`401`/`403`) and serves binaries with `Cache-Control: private, no-store`.
* **Non-Overridable Node Ceilings (`crates/pipe-wasm`):** Enabled automatically in `pipe bt seed` (auto-disabled in `--standalone` or `--no-workloads`). Every WASM instance executes in an isolated Wasmtime Cranelift JIT `Store` with strict `StoreLimits` RAM cap (`--workload-max-ram`, default 512 MiB), chrooted symlink-rejected scratch disk cap carved out of `--budget` (`--workload-max-disk`), zero host filesystem or private-key access, shared `RateLimiter` egress cap (`--max-upload`), and strict `is_non_public_ip` UDP/HTTP egress firewalling.

### WASM Workload Programs (Maintained & Published from Lattice)
The Pipe node repository ships only the sandboxed Wasmtime runtime and `"pipe"` host ABI (`crates/pipe-wasm`). Guest WASM programs are maintained, built (`wasm32-unknown-unknown --release`), and published privately by the Lattice control plane into `POST /v1/models/swarm/workloads/programs`, then enrolled onto selected Pipe nodes by admins.

### Admin Workload APIs (Admin Bearer Required, `Cache-Control: private, no-store`)
* `POST /v1/models/swarm/workloads/programs` — Upload a `.wasm` binary (up to 16 MiB), capability bounds, and metadata (computes authoritative SHA-256).
* `GET /v1/models/swarm/workloads/programs` / `POST /v1/models/swarm/workloads/programs/{program_id}/{version}/revoke` — List or globally revoke a WASM program version (immediately invalidates `workloads_etag` on all assigned nodes).
* `POST /v1/models/swarm/workloads/assignments` / `GET /v1/models/swarm/workloads/assignments` — Create/update workload assignment definitions (`allowlist` by default).
* `POST /v1/models/swarm/workloads/assignments/{assignment_id}/nodes` / `DELETE /v1/models/swarm/workloads/assignments/{assignment_id}/nodes/{node_pubkey}` — Atomically enroll or unenroll specific Pipe nodes into an assignment.
* `GET /v1/models/swarm/workloads/assignments/{assignment_id}/status` — Inspect live per-node runtime status, restarts, resource usage, custom metrics, and errors for an assignment.
* `POST /v1/models/swarm/workloads/assignments/preview` — Dry-run a targeting rule against the live fleet before rolling out.

---

## 9. Permissionless Node Hardening: Rollout Order & Settings

Upgrade the control plane first, then nodes, then switch on the opt-in settings. A setting marked *opt-in* is rejected (fail closed) by nodes that predate it.

### Release Root of Trust (`pipe` builds)
* Build release binaries with `PIPE_BT_BUILD_WITNESS_ANCHOR_KEYS` (comma-separated witness Ed25519 public keys) and `PIPE_BT_BUILD_PQ_WITNESS_ANCHOR_SHA256` set, and gate the release on `scripts/check-bt-release-security.sh --require-pins`. A binary without compiled-in anchors trusts whatever key set the API serves on first contact.
* Witness and workload-signer key sets only change when the new set is endorsed by a key the node already trusts (`keyset` on `/v1/models/swarm/witness-keys` and on the workload signing-keys endpoint). To hand over to a new root, list endorsements from the outgoing key in `LATTICE_SWARM_WITNESS_KEYSET_ENDORSEMENTS`. `PIPE_BT_ALLOW_UNSIGNED_WITNESS_ROTATION=1` on a node restores the old overlap rule for one recovery; do not leave it set.
* Nodes remember the newest signed manifest per model name in `<data_dir>/name-floors.json` and refuse an older one that names different content.
* **Dependencies and parsers.** CI runs `cargo deny --locked check -W unmaintained` (`deny.toml`: RustSec advisories, licenses, sources) on every PR; a release should not ship while it fails. Any ignored advisory is listed in `deny.toml` with its reason. A nightly workflow (`.github/workflows/fuzz.yml`) fuzzes 26 network-facing parsers in `fuzz/` (bencode, peer wire, extension handshake, DHT, uTP, torrents, catalog and manifest JSON, edge and workload documents); reproduce a crash with `cargo +nightly fuzz run <target> <file>`. Wasmtime is on the 48.x long-term-support line, and the engine pins off WebAssembly proposals Pipe's workloads do not use (multi-memory, memory64, custom page sizes, wide arithmetic), so an upgrade cannot widen them unnoticed.

### Control Plane (`lattice-control-plane`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `LATTICE_MODELS_REQUIRE_NODE_STAKE` | on | With LovePIPE verification configured **and** `optional/models/0006_node_admission.sql` installed, only allowlisted nodes or nodes linked to a wallet with a stake verified in the last 6 hours enter the open Edge directory and predicate workload placement. Installing `0006` therefore activates the gate: link and stake nodes first, or set this to `0`. |
| `LATTICE_MODELS_STAKED_NODES_PER_WALLET` | `8` (1–64) | Nodes one staked wallet can qualify (oldest first). |
| `LATTICE_MODELS_NEW_NODES_PER_IP_PER_DAY` / `LATTICE_MODELS_NEW_NODES_PER_PREFIX_PER_DAY` | `8` / `48` | Durable caps on new node identities per address and per IPv4 /24 (IPv6 /32). |
| `LATTICE_MODELS_UNVERIFIED_NODE_MAX_SEEDER_ROWS` | `64` | Archives a node may report before one of them has passed a storage challenge. |
| `LATTICE_MODELS_REQUIRE_SEEDER_IDENTITY_PROOF` | off *(opt-in)* | Storage challenges fail unless the seeder proves it holds the heartbeat key (`pipe_id` extension). Turn on once nodes are upgraded; a node that has proved once must keep proving. |
| `LATTICE_MODELS_REQUIRE_HEARTBEAT_V3` | off *(opt-in)* | Heartbeats must carry the `pipe-bt-heartbeat-v3` signature (Ed25519, plus ML-DSA-65 for nodes that sign with it), which also covers the self-reported `telemetry` and `workload` reports that the v1 and v2 signatures leave out. Without it, a node that has never sent v3 (a release from before it) is still accepted; a node seen sending v3 must keep sending it until the control plane restarts. Turn on once nodes are upgraded. |
| `LATTICE_MODELS_MAX_CREDITED_UPLOAD_BPS` | `125000000` | Ceiling on self-reported upload credit. These counters are self-asserted: never pay on them. Pay only on `swarm-service-report` (below). |
| `LATTICE_MODELS_SWARM_ALLOW_UNSAFE_FORMATS` | off | Off: archives whose files can run code when loaded (pickle-family weights such as `.bin`/`.pt`/`.pkl`, Keras/HDF5, bundled `.py` or native libraries) are kept out of the community swarm, both at publish and at `/v1/models/swarm/submit`, and an unsafe archive already delisted is never re-listed. Such models stay downloadable from their owner's storage. Refusals count in `lattice_control_plane_swarm_unsafe_format_refusals_total{path}`. Archives listed before this gate keep their listing: find them with `SELECT infohash_v2, namespace, name FROM pipe_models.swarm_archives WHERE safety_status <> 'safe' AND delisted_at IS NULL` and delist them (section 3). |
| `LATTICE_WASM_REQUIRE_ASSIGNED_DOWNLOAD` | off *(opt-in)* | Require signed node headers (`x-pipe-node-*`) and active assignment membership on `GET /v1/models/swarm/workloads/programs/{program_id}/{version}.wasm`, returning `Cache-Control: private, no-store`. Turn on once deployed Pipe nodes upgrade to sign program downloads. |
| `LATTICE_WASM_ALLOW_PREDICATE_ROLLOUT` | off | Off: only explicit `allowlist` node enrollment is allowed (manual admin selection). Set to `1` to enable automatic `predicate` fleet targeting. |
| `LATTICE_WASM_PREDICATE_MAX_NODES` | `64` | Ceiling on nodes one predicate-mode workload assignment can reach. Predicate mode refuses configs that look like they carry credentials. |
| `LATTICE_EDGE_SIGNER_KEY_FILE` / `LATTICE_EDGE_SIGNER_ID` | unset | Dedicated response-signing key for `edge-origin-signer`, so the internet-facing signer no longer holds the key that signs policies, manifests and workloads. Generate with `bt-witness-keygen <path>`. |
| `LATTICE_EDGE_RESPONSE_SIGNER_KEYS` | unset *(opt-in)* | `<ed25519 hex>[:<pq sha256>]`, comma-separated. Published in the signed Edge policy; nodes and gateways then accept response envelopes only from these keys. |
| `LATTICE_EDGE_STREAM_NODE_PUBKEYS` | unset *(opt-in)* | Node keys allowed to serve streaming gRPC routes. Stream frames are not individually signed, so keep this list to nodes you operate. |

Three consecutive conclusive challenge failures (counted at most once per 5 minutes) distrust a node for 6 hours. A failure is conclusive only when the node itself supplied evidence against it: leaf hashes or block data that do not verify, a wrong or malformed `pipe_id` proof, or a missing protocol feature the challenge needs. Deadlines, `HashReject`/`RejectRequest`, refused or dropped connections and a late extended handshake are inconclusive: third parties (other peers sharing the node's upload fair share or leaf-hash workers) and the verifier's own stalls can cause them, so they add no strike and clear no verification; the archive's verification simply lapses after 6 hours without a pass. `lattice_control_plane_swarm_challenge_strikes_total` counts conclusive failures. The tracker pins recently verified seeders ahead of announced peers and caps announced peers per /24.

A storage challenge proves that an endpoint can serve an archive, not that it keeps a copy of its own: a node that relays challenged blocks from an honest copy nearby answers inside the RTT-relative deadlines (the cluster lab's dishonest-node scenario shows it). Closing that needs node-unique sealed replicas, which would double every seeder's disk use and need a new wire protocol. What a relay can gain is bounded instead:

- **Seeder counts.** The catalog's `active_seeders` and the endangered-archive count are counted once per IPv4 /24 or IPv6 /44, the buckets the service ledger credits copies by, so identities on one network count once and every extra count costs a network of its own. Nodes treat the counts as hints and never evict on them alone (`budget.rs`).
- **Tracker.** At most 8 of a swarm's 64 protected slots go to one /24 (IPv6 /32), oldest verification first.
- **Rewards.** The service ledger credits an archive once per network and per wallet a day and records each node's slowest block against its handshake RTT for review (`slow_block`).
- **Availability.** The launch availability check counts only operator-run copies, never community ones.

Storage challenges are admitted through a fair queue, not first come, first served. Staked nodes (grouped by wallet), nodes re-verifying an archive and new nodes (both grouped by IPv4 /24 or IPv6 /44) wait in three lanes. Staked nodes get half the turns when all three are waiting. Inside a lane every wallet or network gets one turn per round, so many identities on one network or wallet wait behind each other, not in front of everybody else. Watch `lattice_control_plane_swarm_challenge_queue_len`, `lattice_control_plane_swarm_challenge_queue_wait_seconds{lane}` and the `queue_group_full` / `queue_lane_full` reasons of `lattice_control_plane_swarm_challenge_skips_total`.

**Seeding credit (no rewards are paid today).** With `optional/models/0007_service_ledger.sql` installed, every passed challenge is recorded per UTC day, archive and node, with timings, and conclusive failures and distrusts forfeit the day. `lattice-control-plane swarm-service-report --day YYYY-MM-DD [--min-identity-age-days 7] [--min-windows 3]` (read-only, needs `DATABASE_URL`) prints the copies a reward could pay for. A copy counts only if:
* every pass carried the `pipe_id` identity proof;
* the node's wallet had a verified stake;
* the identity is at least 7 days old;
* the archive was proved in 3 of the day's four 6-hour windows;
* nothing was forfeited.

At most one copy per archive counts per wallet and per network. Challenges prove a node can serve an archive, not that it keeps its own copy, so this is the strongest limit available without sealed replicas. `slow_block` flags a block that took far longer than the handshake RTT (a possible relay) for manual review. The report reads only server-measured data, never node-reported counters. Treat it as input to a reviewed payout, not as one.

**Availability without community nodes.** At launch the community swarm only speeds downloads up. `DATABASE_URL=... lattice-control-plane swarm-availability-report --operator-wallet <wallet> [--operator-wallet ...] [--min-operator-networks 2]` lists every listed archive that has no WebSeed, or whose copies on Pipe-run nodes (linked to an operator wallet, or allowlisted for the edge) passed storage challenges on fewer than 2 distinct networks (IPv4 /24, IPv6 /44) in the last 6 hours. It reads only server-verified state and exits with status 2 when any archive falls short. Run it before opening seeding to everyone and on a schedule afterwards.

**Leaderboard privacy.** A node's linked account is its owner's wallet, and a node's IP address is public through the swarm. The public leaderboard therefore shows `linked: true` and leaves `linked_account` empty, unless the owner linked with `pipe bt init --link-account --show-account-publicly` (or the same on `pipe bt seed`). Linking again without the flag hides it. The choice is stored in `swarm_nodes.show_account_publicly` (`0007_service_ledger.sql`); without that schema no account is shown. Admin telemetry is unchanged.

### Gateway ↔ Node Authentication
Gateways fetch a witness-signed credential from `POST /v1/edge/gateway/credential` (gateway telemetry bearer) and present it to nodes, which then budget each gateway separately instead of treating all gateway traffic as one client. Nodes answer overload with `x-pipe-edge-overload: 1`; gateways back off without penalising the node.

### Node (`pipe bt seed`)
* `--workload-max-cpu <percent>` (default 50, 5–100) and `--workload-max-total-cpu <percent>` (default min(200, 50 × available cores), 5–800) cap WASM workload CPU per workload and in total; config keys `workload_max_cpu_percent` / `workload_max_total_cpu_percent`.
* `--workload-max-egress <rate>` (default 8MiB/s, never unlimited) caps each WASM workload's UDP and HTTP-serving egress; an assignment's `max_egress_bps` can only lower it. Config key `workload_max_egress_bps`.
* **Trusted origins.** The edge proxy and WASM workloads contact only `pipe.network`, `pipedev.network`, their subdomains, and the host of the node's own `api_url`. That covers edge route origins, workload binary downloads and workload HTTP fetches; the node's own control-plane calls are unaffected. A signed policy or assignment that names another host is refused by the node: routes are not served (and a warning names them), and fetches fail. This is the node's own check, independent of the signing keys. `--trust-origin-domain <domain>` (repeatable; config key `trusted_origin_domains`) adds a domain, and `any` restores any public host; the private-address and HTTPS checks apply either way. `LATTICE_EDGE_*_ORIGIN` and `PIPE_SOLANA_BT_SWARM_WEBSEED_BASE` are on `pipedev.network`; an origin moved to any other domain is refused by nodes until a release (or the operator) trusts that domain. Workload UDP is not covered (Solana traffic goes to validators by IP); it stays limited to public addresses and `--workload-max-egress`.
* **Damaged copies.** When a storage challenge finds data in a node's copy that does not hash correctly (bit rot, a bad disk, files changed by hand), the heartbeat reply names the archive (`seeder_challenge.data_mismatch_archives`, for an hour). The node then re-hashes that archive from disk and fetches the damaged pieces again, at most once per archive every 6 hours, and says so on stderr. A node's own fast-resume check trusts file size and modification time, so this is how damage that left both alone gets repaired. Challenges sample 3 blocks, so small damage can take several challenges to show up.
* **Scrubbing.** Each node also hashes every archive it holds again on its own, once every 14 days per archive (`--scrub-interval-days`, 0 turns it off), one archive at a time and reading at most 50 MB/s (`--scrub-max-read`). The swarm keeps serving meanwhile. Pieces that no longer match stop being served and are fetched again: the swarm restarts from a fast-resume snapshot that leaves them out, so only they are downloaded. A scrub whose swarm stops or restarts meanwhile is dropped and runs again later. The first scrub of an archive is due 14 days after the node adopted it, because every piece was hashed when it arrived; the full re-hash after a failed storage challenge also counts as a scrub. `pipe bt scrub [archive]` queues one now; `pipe bt status` shows progress and each archive's `scrubbed_at`. This catches damage that challenges only sample, on the node's own schedule, without waiting for the control plane.
* **Operator messages.** `pipe bt seed` reports on stderr when heartbeats keep failing (with the control plane's reason, such as too many node identities on one IP) and when the control plane starts or stops distrusting the node. When the control plane refuses a heartbeat with `Retry-After`, the node waits at least that long before the next one, then returns to its normal pace once a heartbeat is accepted. Uploads a refused heartbeat would have reported go into the next accepted one. One heartbeat reports at most 512 archives (the control plane refuses a longer list), so a node stops adopting archives at 512; if the operator pins or seeds more by hand, its heartbeats report them in turns and it says so once. Past three turns (1,536 archives at the default 5-minute poll), each archive is counted as a seeder only part of the time.
* **Model formats.** `pipe bt pull` refuses, before downloading, an archive whose selected files can run code when loaded, and names them. Pull only the safe files (`--include '*.safetensors'`, `--quant`) or pass `--allow-unsafe-formats`. The local Hugging Face proxy is exempt, because it serves exactly the file a client asks for. `pipe bt index-hf` leaves such files out of the archive unless given `--include-unsafe-files`, and fails if no safe weights remain. Keras/HDF5 (`.h5`, `.hdf5`, `.keras`) now counts as unsafe, like pickle.
* No setting is needed for the DHT (BEP-42 node IDs, verified-reply routing table), peer-slot fairness or the uTP handshake checks.
  * **Upload split:** the upload limit is divided only among peers that asked for data in the last 5 s, and only while the limit is actually reached, so idle or barely active connections cannot slow the peers that download. (Before, every connected socket took an equal share: 20 idle connections stalled a 64 MiB download that otherwise took 7 s.)
  * **DHT:** our external address (and with it the BEP-42 node ID) is only adopted once at least 10 distinct /24s of routing-table nodes that had answered us before agree, and two thirds of recent votes match. A fleet that bootstraps only from itself inside one /24 keeps random node IDs; announces still go to explicitly configured bootstrap networks.
  * **Peer slots:** at most 4 peers per /24 and 2 per IP per swarm. A full swarm admits a newcomer at once on probation (up to 4 sessions above the cap). Only a newcomer still connected after 10 s takes the slot of the lowest-value peer, from the same IP or /24 when those are what is full. A storage challenge (1–5 s) therefore never evicts anyone and is never refused for a full swarm.
  * **Hash requests:** uncached BEP-52 hash requests are answered first and charged to the peer's later uploads. That keeps the control plane's challenge deadline honest on throttled nodes. Unpaid computes are capped per swarm (2/s, burst 8); past that, they are charged up front again.
