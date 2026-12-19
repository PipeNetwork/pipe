# Pipe BitTorrent (`pipe bt`) — Architecture Design & Canonical Packing RFC

**Status:** Draft v1  
**Scope:** Public open-weight model distribution and community storage/bandwidth delegation inside the single `pipe` binary.  
**Boundary:** Pipe S3 and private customer workspaces remain the transport and storage layer for private customer data and paid workloads. `pipe bt` serves **public open-weight models only** in v1.

---

## 1. Goals & Core Design Principles

1. **Dual-mode operation (with and without `api.pipedev.network`):**
   - **Connected mode:** Discovers public models and swarm health from `api.pipedev.network`, announces to Pipe's UDP/HTTP tracker, falls back to Pipe CDN/S3 or upstream HTTP **BEP-19 WebSeeds** for Day-1 availability, auto-adopts endangered models within the operator's disk/bandwidth budget, and reports anonymous (or opt-in linked) node heartbeats.
   - **Standalone / outage-proof mode:** Works with zero Pipe API reachability and zero Pipe login—pulls and seeds directly via `.torrent` files, `magnet:` URIs, local `catalog.jsonl` mirrors, Mainline DHT (**BEP-5**), PEX (**BEP-11**), and serverless signed **BEP-44** DHT catalog pointers. Packs, verifies, and indexes Hugging Face repositories offline/directly.
2. **Dual model ingestion:**
   - **Pipe-published public models:** Created via `pipe models upload --public` (model-level visibility). Published revisions automatically get canonical `.torrent` metadata, Ed25519 witness attestations, Pipe S3/CDN BEP-19 WebSeed URLs, and BEP-44 DHT pointers.
   - **External / Hugging Face open-weight models:** Indexed with a zero-disk streaming indexer (`pipe bt index-hf <hf-repo>`) in fixed memory (~64 MiB RAM), emitting canonical `.torrent` + manifest files locally or submitting them to `api.pipedev.network`, with upstream HF/mirror HTTP endpoints as WebSeeds.
3. **Pure-Rust, zero external BitTorrent crates:**
   - Implemented in a dedicated workspace crate `crates/pipe-bittorrent` compiled into the single `pipe` binary across all five native release targets (`x86_64`/`aarch64` Linux, `x86_64`/`aarch64` macOS, `x86_64` Windows).
   - No third-party BitTorrent client libraries or C/C++ FFI; builds directly on Pipe's existing pure-Rust async stack (`tokio`, `reqwest`, `sha2`, `ed25519-dalek`, plus pure-Rust `sha1` for v1 compatibility and DHT node IDs).
4. **Local sovereignty & strict safety boundaries:**
   - P2P weights and state live strictly outside Pipe's encrypted credential/wallet state directory.
   - Public BitTorrent traffic never transmits Pipe auth tokens or S3 credentials.
   - Delistings on `api.pipedev.network` stop new adoptions but never remotely wipe already-seeded weights from operator disks unless the operator explicitly opts in (`--sync-delistings`) or runs `pipe bt prune`.
   - Ed25519 witness attestation is required for automatic catalog adoption and BEP-44 DHT resolution; auto-seeding restricts to safe weight formats (`gguf`, `safetensors`, `mlx`) by default.

---

## 2. System Architecture

```mermaid
flowchart LR
    subgraph Local["Local Machine (Single `pipe` Binary)"]
        CLI["`pipe bt ...` / `pipe models pull`"]
        IPC["Local IPC\n(Unix Socket 0600 / Win Named Pipe)"]
        Daemon["Seeder & Pull Runtime\n(`crates/pipe-bittorrent`)"]
        Engine["Custom Engine\nTCP + uTP (BEP-29)\nBEP-52 + BEP-19 Picker"]
        Mux["Single UDP Mux\n(KRPC BEP-5/44 + uTP + BEP-15)"]
        Disk["Isolated Data Dir\n(`bt-config.json`, weights, state)"]

        CLI <--> IPC <--> Daemon
        Daemon --> Engine
        Engine <--> Mux
        Engine <--> Disk
    end

    subgraph PipeNet["Pipe Network (Optional / Accelerated)"]
        API["Control API\n`api.pipedev.network/v1/models/swarm`"]
        Tracker["Pipe Tracker\n`udp://tracker.pipedev.network:6969`\n`https://tracker.pipedev.network/announce`"]
        WebSeedPipe["Pipe CDN / S3 WebSeed\n`https://models.pipedev.network/...`"]
    end

    subgraph PublicNet["Public / Serverless Network"]
        DHT["Mainline DHT\n(BEP-5 Peers + BEP-44 Signed Pointers)"]
        Peers["BitTorrent Peers\n(TCP / uTP + PEX)"]
        WebSeedHF["Upstream HF / Mirror\n(BEP-19 HTTP WebSeed)"]
    end

    Daemon <-->|"Catalog, Witnessed Manifests,\nHeartbeats (optional)"| API
    Mux <-->|"BEP-15 Announce"| Tracker
    Mux <-->|"BEP-5 / BEP-44"| DHT
    Mux <-->|"uTP Peer Wire"| Peers
    Engine <-->|"TCP Peer Wire"| Peers
    Engine -->|"HTTP Range (BEP-19)"| WebSeedPipe
    Engine -->|"HTTP Range (BEP-19)"| WebSeedHF
```

---

## 3. Pipe Canonical Packing Specification (`pipe-bt-v1`)

Pipe defines its own deterministic **Hybrid BitTorrent v1 + v2 (`BEP-52` + `BEP-47`)** packing format so Pipe owns its swarm namespace, naming rules, and evolution independently while maintaining full cryptographic integrity and interoperability with standard BitTorrent v1/v2 clients.

### 3.1 Core Determinism Invariant

Given identical model files and canonical root name:
- Any two machines running `pipe bt pack`, `pipe bt index-hf`, or Pipe's backend verification worker produce the **exact same bencoded `info` dictionary**, and therefore identical `infohash_v2` (`SHA-256(bencode(info))`) and `infohash_v1` (`SHA-1(bencode(info))`).
- Non-deterministic metadata (`announce`, `announce-list`, `url-list`, `creation date`, `created by`, `comment`) lives strictly outside `info`.

### 3.2 Canonical Root Name (`info.name`)

| Source | Canonical `info.name` | Example |
| :--- | :--- | :--- |
| Pipe-published public model | `pipe--<namespace>--<name>@<manifest_sha256_12>` | `pipe--acme--coder-7b@9f3c1a2b4d5e` |
| Hugging Face indexed model | `pipe-hf--<org>--<repo>@<git_commit_12>` | `pipe-hf--qwen--qwen3-0.6b-fp8@a09a35458c70` |
| Standalone local pack (`--name`) | Validated `<namespace>--<name>[@<tag_or_hash>]` | `local--my-mlx-model@v1` |

All components are lowercased ASCII (`[a-z0-9._-]`) except the `--` and `@` separators.

### 3.3 File Collection, Normalization & Ordering

1. **Path rules:** Forward slashes (`/`) only, relative to the package root, UTF-8 encoded, no leading `/` or `./`, no `..`, no empty segments, no trailing `.` or space—sharing the validation rules from [models.rs](file:///Users/david/pipe/src/models.rs#L897-L911).
2. **Excluded entries:** Hidden files/directories (leading `.`, including `.git/`, `.huggingface/`, `.DS_Store`), `Thumbs.db`, `*.tmp`, `*.part`, and Pipe sidecar files (`*.pipe.torrent`, `*.pipe.manifest.json`).
3. **Symlinks:** Rejected on local publish (`pipe models upload` and `pipe bt pack` by default); `--dereference-symlinks` may be explicitly enabled for local HF cache trees.
4. **Limits:** Maximum 2,048 files per model revision; maximum 512 bytes per relative path; zero-byte directories omitted.
5. **Ordering:** Strictly sorted in ascending raw UTF-8 byte order of the normalized relative path.

### 3.4 Deterministic Piece Length Formula

Piece length $L$ is a power of two (minimum `16 KiB` BEP-52 leaf block size), chosen deterministically from total payload bytes $S$:

| Total Payload Size $S$ | Piece Length $L$ |
| :--- | :--- |
| $S \le 64\text{ MiB}$ | `256 KiB` (`262144`) |
| $64\text{ MiB} < S \le 512\text{ MiB}$ | `1 MiB` (`1048576`) |
| $512\text{ MiB} < S \le 4\text{ GiB}$ | `4 MiB` (`4194304`) |
| $4\text{ GiB} < S \le 32\text{ GiB}$ | `8 MiB` (`8388608`) |
| $S > 32\text{ GiB}$ | `16 MiB` (`16777216`) |

### 3.5 Hybrid BEP-52 + BEP-47 Layout

- **BEP-52 Merkle trees (`info["file tree"]` + top-level `piece layers`):**
  - Leaf block size is strictly `16 KiB` (`16384` bytes).
  - Each non-empty file produces a 32-byte `pieces root` by hashing 16 KiB blocks with SHA-256, padding the leaf layer with `0x00 * 32` to the next power of two (at least `L / 16384` when `file_len > L`), and hashing pairs `SHA-256(left || right)`.
  - Files strictly larger than $L$ emit their piece-layer hash concatenation under `piece layers[pieces_root]`.
  - Zero-byte files have `length: 0` and omit `pieces root`.
- **BEP-47 hybrid v1 alignment (`info["files"]` + `info["pieces"]`):**
  - Every non-final file whose length is not a multiple of $L$ is followed by a virtual padding entry at `[".pad", "<pad_length>"]` with `"attr": "p"` and `"length": pad_length`, ensuring every real file starts on a piece boundary.
  - `info["pieces"]` stores concatenated 20-byte SHA-1 hashes of each aligned piece (padding bytes zero-filled).
- **Mandatory `info` keys (canonical lexicographical bencode order):**
  `file tree`, `files`, `meta version` (`2`), `name`, `piece length`, `pieces`.
- **Public-only invariant:** `private` key MUST be omitted in v1 public torrents.

### 3.6 Format Safety Audit

Every manifest classifies the archive automatically based on file extensions:

| Classification | Trigger Extensions | Auto-Seeding Default | Pull Behavior |
| :--- | :--- | :--- | :--- |
| `safe` | `.gguf`, `.safetensors`, `.npz`, `.npy`, `.json`, `.txt`, `.md`, `.model`, `.tiktoken`, `LICENSE*` | **Allowed** | Clean pull |
| `caution_pickle` | `.pkl`, `.pickle`, `.pt`, `.pth`, `.bin`, `.ckpt`, `.joblib` | **Skipped** unless `--allow-unsafe-formats` | Prints explicit warning + JSON field |
| `has_python_code` | `.py`, `.pyc`, `.pyo`, `.so`, `.dll`, `.dylib` | **Skipped** unless `--allow-unsafe-formats` | Prints explicit warning + JSON field |

### 3.7 Manifest Schema & Ed25519 Witness Attestation

Sidecar `*.pipe.manifest.json` (canonical schema version `1`):

```json
{
  "schema_version": 1,
  "canonical_spec": "pipe-bt-v1",
  "source": "pipe",
  "namespace": "acme",
  "name": "coder-7b",
  "tag": "latest",
  "revision": "9f3c1a2b4d5e...",
  "torrent_name": "pipe--acme--coder-7b@9f3c1a2b4d5e",
  "infohash_v2": "<64-hex>",
  "infohash_v1": "<40-hex>",
  "piece_length": 8388608,
  "total_bytes": 4651234567,
  "formats": ["gguf"],
  "safety": {
    "status": "safe",
    "caution_pickle": false,
    "has_python_code": false
  },
  "files": [
    {
      "path": "model-q4_k_m.gguf",
      "size_bytes": 4651234567,
      "sha256": "<64-hex>",
      "pieces_root": "<64-hex>"
    }
  ],
  "webseeds": [
    "https://models.pipedev.network/v1/blobs/pipe--acme--coder-7b@9f3c1a2b4d5e/"
  ],
  "trackers": [
    "udp://tracker.pipedev.network:6969/announce",
    "https://tracker.pipedev.network/announce"
  ],
  "witnesses": [
    {
      "witness_id": "pipe-witness-1",
      "public_key_hex": "<64-hex>",
      "signed_at": "2026-12-12T18:00:00Z",
      "signature_hex": "<128-hex>"
    }
  ]
}
```

- **Witness signature preimage (domain-separated):**
  ```text
  pipe-bt-witness-v1\n
  <witness_id>\n
  <signed_at_rfc3339_utc>\n
  <manifest_canonical_sha256_hex>
  ```
  where `manifest_canonical_sha256_hex` is the SHA-256 of the canonical JSON serialization of the manifest with the `witnesses` array removed and all object keys sorted recursively.
- **Strict Ed25519 verification:** Reject non-canonical encodings and small-order torsion keys using `ed25519_dalek::VerifyingKey::verify_strict`. Pinned Pipe witness public keys are compiled into `pipe` (with support for key rotation via multiple pinned keys and `--witness-key <hex>` override for independent witnesses).

### 3.8 Serverless BEP-44 Signed DHT Pointers (v1)

To resolve `namespace/name` (or `hf:org/repo`) with zero DNS and zero HTTP calls to `api.pipedev.network`:
- **Target derivation:** Standard BEP-44 `target = SHA-1(public_key || salt)` using Pipe's pinned witness Ed25519 public key(s).
- **Deterministic 24-byte salt:**
  ```text
  "pbt1" || SHA-256("pipe-bt-bep44-v1:" || canonical_key)[0..20]
  ```
  where `canonical_key` is `pipe:<namespace>/<name>:<tag>` (e.g. `pipe:acme/coder-7b:latest`) or `hf:<org>/<repo>`.
- **Compact bencoded value (`<= 256` bytes, well within BEP-44's 1000-byte limit):**
  - `v`: `1` (integer)
  - `i2`: 32 raw bytes (`infohash_v2`)
  - `i1`: 20 raw bytes (`infohash_v1`)
  - `sz`: total payload bytes (integer)
  - `sf`: safety bitmask (`0 = safe`, `1 = caution_pickle`, `2 = has_python_code`)
  - `ts`: Unix timestamp seconds (integer)
- **Keyless republishing:** Any seeder that holds a valid pre-signed BEP-44 envelope `(k, salt, seq, v, sig)` from the catalog can periodically refresh (`put`) it on Mainline DHT without holding any private key, keeping pointers alive even if `api.pipedev.network` goes offline for weeks.

---

## 4. Custom Pure-Rust Engine (`crates/pipe-bittorrent`)

### 4.1 Crate Dependencies

No external BitTorrent libraries. All dependencies are pure Rust and already in or aligned with Pipe's workspace:
- `tokio` (`net`, `fs`, `io-util`, `sync`, `time`, `signal`, `rt-multi-thread`)
- `reqwest` (`rustls-tls`, `stream`, `json`)
- `sha2`, `sha1` (RustCrypto pure-Rust)
- `ed25519-dalek`
- `bytes`, `hex`, `rand`, `serde`, `serde_json`, `chrono`, `thiserror`, `anyhow`, `walkdir`

### 4.2 Module Breakdown

| Module | Responsibility |
| :--- | :--- |
| `bencode.rs` | Strict canonical bencode encoder/decoder (enforces sorted dict keys, rejects leading zeros / malformed integers, preserves raw `info` slice for exact infohash hashing, bounded recursion depth). |
| `merkle.rs` | 16 KiB SHA-256 Merkle tree builder, streaming file block hasher, incremental piece-layer & proof verifier (BEP-52). |
| `pack.rs` | Deterministic directory walker, `.pad` generator, Hybrid v1+v2 `.torrent` builder/parser, magnet URI parser/formatter, offline verifier. |
| `manifest.rs` | `pipe.manifest.json` structs, format safety auditor, canonical digest + strict Ed25519 witness signing & verification. |
| `index_hf.rs` | Zero-disk streaming Hugging Face repo indexer: queries HF tree API at pinned commit SHA, streams each file over HTTPS into `merkle.rs` + SHA-1 piece hasher in fixed RAM (~64 MiB buffer cap), builds canonical `.torrent` + manifest with HF WebSeeds, optionally submits to Pipe API. |
| `udp_mux.rs` | Single bound UDP socket (`6881/udp` default, configurable) demultiplexing incoming datagrams by wire framing: `0x64` (`'d'`) → KRPC DHT; valid uTP v1 header (`(b[0] & 0x0f) == 1 && (b[0] >> 4) <= 4`) → uTP connection table; matching transaction ID → BEP-15 UDP tracker client. Sharing one UDP socket preserves a single NAT mapping across DHT and uTP. |
| `dht.rs` | From-scratch Kademlia Mainline DHT (**BEP-5** `ping`, `find_node`, `get_peers`, `announce_peer` + **BEP-44** `get` / `put` mutable items with Ed25519 verification & `seq`/`cas` checks). Bounded routing table (160 k-buckets, k=8), rotating announce tokens, strict reply rate-limiting to prevent UDP amplification abuse. |
| `utp.rs` | From-scratch **BEP-29** uTP v1 over `udp_mux.rs`: connection state machine (`ST_SYN`, `ST_STATE`, `ST_DATA`, `ST_FIN`, `ST_RESET`), selective ACKs, LEDBAT delay-based congestion control (polite to home uplinks), exposed as `AsyncRead + AsyncWrite` stream identical to `TcpStream`. |
| `peer_wire.rs` | Unified BitTorrent peer protocol over `TcpStream` or `UtpStream`: handshake (`infohash_v1` + v2 truncated `infohash_v2[..20]` hybrid negotiation), **BEP-10** extension handshake, **BEP-9** `ut_metadata` (magnet metadata fetch), **BEP-11** `ut_pex`, **BEP-3** choke/unchoke/interested/have/bitfield/request/piece/cancel, and **BEP-52** `hash_request`/`hashes`/`hash_reject` (message IDs 21–23) for v2 block-level Merkle proofs. |
| `tracker.rs` | **BEP-15** UDP tracker client (connect/announce/scrape over `udp_mux.rs`) + compact HTTP/HTTPS tracker client (**BEP-3/23**). |
| `webseed.rs` | **BEP-19** HTTP/HTTPS WebSeed worker pool using `reqwest` Range requests. Maps piece offsets directly onto aligned file byte ranges (zero cross-file ambiguity thanks to BEP-47 padding), streams 16 KiB blocks straight into `merkle.rs` verification, enforces TLS + redirect/host safety checks. |
| `picker.rs` | Unified **piece + 16 KiB block scheduler** coordinating both P2P peers (`peer_wire.rs`) and HTTP WebSeeds (`webseed.rs`) simultaneously: rarest-first for P2P, endgame dedup, automatic WebSeed activation when peer count is 0 or aggregate P2P throughput falls below a configurable floor, and immediate `HAVE` broadcast to connected peers as soon as each piece passes SHA-256 Merkle verification. |
| `rate_limit.rs` | Token-bucket global upload & download rate limiters (shared across TCP, uTP, and WebSeed), plus peer connection & active swarm caps. |
| `storage.rs` | Async file-mapped piece/block storage with atomic write-and-verify, path-traversal enforcement, and resume bitfield persistence. |
| `budget.rs` | Disk accounting, `STORAGE_BUDGET` hard ceiling, free-space floor check (`statvfs` on Unix / `GetDiskFreeSpaceExW` on Windows), endangered-first candidate scorer, and rebalance planner. |
| `catalog.rs` | Client for `api.pipedev.network/v1/models/swarm`, static `catalog.jsonl` reader, and BEP-44 DHT fallback resolver. |
| `ipc.rs` | Cross-platform local control server/client: Unix domain socket (`0600`) at `<data_dir>/pipe-bt.sock` on Linux/macOS, owner-only named pipe (`\\.\pipe\pipe-bt-<hash>`) on Windows. Line-delimited JSON-RPC for `status`, `pin`, `unpin`, `prune`, `stop`. |
| `daemon.rs` | Long-running foreground coordinator tying together `ipc`, `budget`, `catalog`, `dht` (including periodic BEP-44 keyless refresh), `tracker`, `peer_wire`, `webseed`, and heartbeats. Handles `SIGINT`/`SIGTERM` cleanly. |

### 4.3 Security & Abuse Hardening for the Custom Network Stack

Because we are writing the network protocols from scratch in Rust:
- **Zero-amplification UDP:** KRPC DHT responses are capped in size and token-validated; invalid/oversized UDP packets (> 2048 bytes) are dropped immediately before parsing; per-IP token buckets rate-limit unsolicited `ST_SYN` / KRPC queries.
- **Strict memory bounds:** Cap max concurrent peer connections (default 64 global / 32 per swarm), max in-flight metadata size (16 MiB), max bencode nesting depth (32), and fixed block buffer pools.
- **Per-block corruption isolation:** With BEP-52 16 KiB Merkle verification, a malicious peer injecting a bad 16 KiB block is detected and disconnected immediately rather than corrupting an entire 16 MiB piece.
- **WebSeed SSRF protection:** Reject private/loopback/link-local WebSeed IPs (unless explicitly allowed for local testing), require HTTPS, disable open redirects to non-HTTPS or private hosts, and cap redirects.

---

## 5. Pipe Control Plane & Backend API (`api.pipedev.network`)

### 5.1 Model Visibility on Existing Customer Model API

Minimal additive change to `POST /v1/customer/models` (in [src/models.rs](file:///Users/david/pipe/src/models.rs#L328-L345)):
- Add `"visibility": "private" | "public"` (defaults to `"private"`).
- Visibility is **immutable** once set on a model (attempting `pipe models upload --public` against an existing `private` model fails loudly, preventing accidental leakage of private weights onto public BitTorrent/DHT).
- When `pipe models publish` publishes a tag on a `public` model, the Pipe verification worker:
  1. Generates the canonical `pipe-bt-v1` `.torrent` and `manifest.json` from the verified revision blobs.
  2. Attaches Pipe's public CDN/S3 BEP-19 WebSeed URL (`https://models.pipedev.network/...`) and Pipe tracker URLs.
  3. Signs the manifest and a BEP-44 mutable DHT record with Pipe's witness Ed25519 key.
  4. Publishes the entry to `/v1/models/swarm` and pushes the BEP-44 pointer to Mainline DHT.

### 5.2 New Public Swarm Endpoints (Unauthenticated Reads)

All public endpoints live under `/v1/models/swarm` and **never require or accept customer auth tokens** (except optional signed account-link proofs on `/heartbeat` or authorized witness tokens on `/submit`):

| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /v1/models/swarm` | None | Paginated swarm catalog (`?q=&format=&tier=&safety=safe&after=&limit=`). Returns model metadata, `infohash_v2`, `infohash_v1`, `total_bytes`, `priority_tier`, `active_seeders`, `safety`, `torrent_url`, `manifest_url`, `magnet_uri`, `bep44_record`, and `witnesses`. |
| `GET /v1/models/swarm/catalog.jsonl` | None | Full newline-delimited catalog snapshot for offline mirroring and standalone sync. |
| `GET /v1/models/swarm/{infohash_v2}.torrent` | None | Canonical bencoded Hybrid v1+v2 `.torrent` file (immutable, long-lived CDN cache). |
| `GET /v1/models/swarm/{infohash_v2}.manifest.json` | None | Signed `pipe.manifest.json` with per-file SHA-256, Merkle roots, safety audit, and Ed25519 witness signatures. |
| `POST /v1/models/swarm/submit` | Witness / CLI token | Submit a `pipe bt index-hf` generated `.torrent` + manifest for backend verification/co-signing and inclusion in the public catalog. |
| `POST /v1/models/swarm/heartbeat` | Signed node Ed25519 (optional Pipe account link) | Reports `node_pubkey`, `region`, `storage_budget_bytes`, `used_bytes`, `max_upload_bps`, active `seeding` infohashes, and delta bytes uploaded. Used for swarm health / endangered-first metrics and optional contributor stats. |

### 5.3 Tracker & WebSeed Infrastructure

- **Pipe Tracker:** `udp://tracker.pipedev.network:6969/announce` (BEP-15 UDP) + `https://tracker.pipedev.network/announce` (HTTPS fallback for restrictive firewalls). Periodically exports active seeder counts (`left=0`) per `infohash_v1`/`infohash_v2` into the catalog's `active_seeders` field.
- **Pipe WebSeed Origin:** Public read-only CDN/S3 endpoint supporting HTTP `GET` with `Range` headers (`Accept-Ranges: bytes`) mapped by `<torrent_name>/<relative_path>`.

*(Note: New endpoints will be added to `contracts/openapi/` and `contracts/coverage.json` so `python scripts/cli-coverage.py --check` stays green.)*

---

## 6. CLI Specification & Local State Layout

### 6.1 Isolated Data Directory

All BitTorrent config, state, weights, and local IPC live under `dirs::data_local_dir()/pipe/bt` (overridable via `--data-dir` or `PIPE_BT_DATA_DIR`), strictly separated from Pipe's credential store (`client.secrets.state_directory()`):

```text
<data_dir>/
  bt-config.json        # Created by `pipe bt init` (budget, caps, port, strategy, flags)
  node-key.ed25519      # Anonymous persistent node identity (0600 permissions)
  state.json            # Adopted/pinned torrents, resume bitfields, local BEP-44 envelopes
  pipe-bt.sock          # Unix domain socket (0600); Windows uses \\.\pipe\pipe-bt-<hash>
  torrents/             # Cached .torrent and .manifest.json files
  data/                 # Model weight directories keyed by canonical torrent name
```

### 6.2 `pipe bt init` & `bt-config.json`

Interactive first-run wizard (`pipe bt init`):
1. Detects target filesystem free disk space and asks for `--data-dir` and `--storage-budget` (suggests a safe fraction while enforcing a hard minimum free-space floor of `max(25 GiB, 15% of volume)`).
2. Prompts for `--max-upload` (suggests `10MB/s`) and `--max-download` (suggests `50MB/s`), listen port (`6881`, TCP + UDP), adoption strategy (`endangered-first`), and whether to enable Pipe API catalog sync vs `--standalone`.
3. Optionally asks whether to link the local node identity to the currently logged-in Pipe account (`--link-account`, off by default).
4. Writes `bt-config.json`. Fully scriptable with `--no-input` and explicit flags for Docker/CI/VPS provisioning.

### 6.3 Command Surface

All commands support global `--output json|jsonl`, `--json`, and `--no-input`, and **require no `pipe login`** (except `pipe models upload --public` and opt-in `--link-account`):

```sh
# 1. Setup & Contributor Delegation Daemon (foreground; systemd/launchd/Docker friendly)
pipe bt init [--data-dir PATH] [--storage-budget 250GB] [--max-upload 10MB] [--standalone]
pipe bt seed [--config PATH] [--standalone] [--storage-budget ...] [--max-upload ...] \
             [--strategy endangered-first|popular|pinned-only] [--allow-unsafe-formats] \
             [--sync-delistings] [--scrub-interval-days 14] [--scrub-max-read 50MB] \
             [--dht-bootstrap HOST:PORT,...|none] [--link-account]
# --dht-bootstrap (also on `pipe bt pull`; env PIPE_BT_DHT_BOOTSTRAP) replaces the public DHT
# routers (router.bittorrent.com and others) with your own nodes, or with `none` skips
# bootstrapping, for private test networks that must not join the public DHT.

# 2. Local Control Commands (via Unix socket / Windows named pipe)
pipe bt status [--output json]
pipe bt pin <namespace/name[@tag] | infohash_v2 | path.torrent | magnet:...>
pipe bt unpin <id>
pipe bt scrub [id]             # hash an archive's files again now and fetch damaged pieces
pipe bt prune [--delisted] [--yes]
pipe bt stop

# 3. Pulling Public Models (P2P + BEP-19 WebSeed fallback, zero login required)
pipe models pull <namespace/name[@tag]> [--out DIR] [--include "*.gguf"] \
                 [--seed] [--max-upload 5MB] [--dht] [--no-webseed]
pipe bt pull <magnet:... | file.torrent | infohash_v2> [--out DIR] \
             [--include GLOB] [--seed] [--witness-key HEX]

# 4. Canonical Packing, Offline Verification & Zero-Disk HF Indexing
pipe bt pack <dir-or-gguf> --name <ns/name> [--out FILE.torrent] [--manifest FILE.json]
pipe bt verify <dir> --torrent <FILE.torrent> [--manifest <FILE.json>] [--witness-key HEX]
pipe bt index-hf <org/repo> [--revision SHA] [--out-dir DIR] [--submit]

# 5. Publishing a Public Pipe Model
pipe models upload ./my-mlx-model --namespace acme --name coder --license apache-2.0 --public --publish
```

### 6.4 Diagnostics (`pipe doctor`)

Extend [src/doctor.rs](file:///Users/david/pipe/src/doctor.rs) with a `bittorrent` section (redacted, zero credentials): whether `bt-config.json` is initialized, daemon running status via IPC, configured budget vs used bytes, UDP/TCP port reachability, DHT routing table size, and active swarm count.

---

## 7. Seeder Scheduling, Rebalancing & Attribution

1. **Priority order:**
   - **Tier P0 (Pinned):** Operator-pinned models (`pipe bt pin`) and locally added torrents are never automatically evicted.
   - **Tier P1 (Endangered):** Signed `safe` catalog models with `active_seeders < 3` (highest `priority_tier` first, then lowest seeder count that fits remaining budget + free-space floor).
   - **Tier P2 (General):** Under-replicated signed `safe` catalog models (`active_seeders < 10`) fitting remaining budget.
2. **Rebalancing (`rebalance: true` default):**
   - Triggered only when an Endangered (`< 3` seeders) model cannot fit in remaining budget.
   - Evicts the most over-replicated auto-adopted model with `active_seeders > 25` that has been held for at least `min_hold_duration` (default `60m`).
   - Never evicts pinned models or triggers if `api.pipedev.network` is unreachable.
3. **Delisting:**
   - If a previously adopted model disappears from `/v1/models/swarm`, the daemon marks it `delisted_remote` in `state.json`, stops counting it as an auto-rebalance candidate, and **stops serving it** unless the operator pinned it. Its files stay on disk until the operator runs `pipe bt prune --delisted`, or are deleted at once with `--sync-delistings`. If it is listed again, the node serves it again from the same files.
4. **Optional account attribution (`--link-account`):**
   - Generates a one-time signed link proof binding `node_pubkey` (from `node-key.ed25519`) to the authenticated Pipe account/wallet via `POST /v1/models/swarm/nodes/link`.
   - Ongoing heartbeats are signed only with `node-key.ed25519`—no Pipe session token is ever stored in the BitTorrent daemon or sent over P2P. This gives clean hooks for future node dashboards and verifiable incentive protocols without compromising anonymous defaults.

---

## 8. Implementation Milestones & Verification Plan

### Milestone 1 — Canonical Core & Zero-Disk Indexer (100% Offline / Standalone)
- Scaffold `crates/pipe-bittorrent` in workspace [Cargo.toml](file:///Users/david/pipe/Cargo.toml).
- Implement `bencode.rs`, `merkle.rs`, `pack.rs`, `manifest.rs`, and `index_hf.rs`.
- Wire `pipe bt pack`, `pipe bt verify`, and `pipe bt index-hf` into [src/cli.rs](file:///Users/david/pipe/src/cli.rs).
- **Tests:** Golden determinism vectors (identical `infohash_v1`/`infohash_v2` across platforms/file-orderings), BEP-52 Merkle tree unit tests against spec test vectors, path traversal/symlink/pickle rejection tests, mocked HTTP streaming `index-hf` memory-bound test.

### Milestone 2 — Custom P2P Wire Engine (TCP + uTP + BEP-52 + BEP-19 WebSeed)
- Implement `udp_mux.rs`, `utp.rs` (BEP-29), `peer_wire.rs` (BEP-3/9/10/11/52), `tracker.rs` (BEP-15 + HTTP), `webseed.rs`, `picker.rs`, `rate_limit.rs`, and `storage.rs`.
- Wire `pipe bt pull <magnet|torrent>` (standalone mode).
- **Tests:** In-process multi-node loopback swarm tests (TCP peer-to-peer, uTP peer-to-peer, bad-16KiB-block corruption isolation, 0-seeder BEP-19 WebSeed hydration with `wiremock`, concurrent P2P + WebSeed piece multiplexing, upload/download rate-limit accuracy).

### Milestone 3 — Custom KRPC DHT (BEP-5 + BEP-44)
- Implement `dht.rs` over `udp_mux.rs` (routing table, `get_peers`/`announce_peer`, BEP-44 mutable `get`/`put` with Ed25519 strict verification, keyless republishing, anti-amplification rate limits).
- Wire `--dht` serverless resolution on `pipe bt pull` and `pipe models pull`.
- **Tests:** Local simulated multi-node DHT cluster tests for peer discovery and BEP-44 publish/fetch/version-monotonicity/invalid-signature rejection.

### Milestone 4 — Seeder Daemon, Budget Engine, IPC & `pipe bt init`
- Implement `budget.rs`, `ipc.rs` (Unix socket + Windows named pipe), `daemon.rs`, and interactive/`--no-input` `pipe bt init`.
- Wire `pipe bt seed`, `status`, `pin`, `unpin`, `prune`, `stop`, and `pipe doctor` integration.
- **Tests:** Quota enforcement, free-space floor refusal, endangered-first adoption & over-replicated rebalance simulations, local sovereignty during simulated API outage/delisting, cross-platform IPC round-trip tests.

### Milestone 5 — Pipe API Integration (`api.pipedev.network`)
- Implement `catalog.rs` and `pipe models upload --public` + `pipe models pull <ns/name>`.
- Coordinate control-plane OpenAPI updates in `contracts/openapi/` + `contracts/coverage.json` (`cli-coverage.py --check`), Pipe tracker deployment, and pinned witness public keys.
- Full 5-target CI verification (`cargo fmt`, `cargo clippy -- -D warnings`, `cargo test --workspace`).

### Deferred to v2 (Format-Compatible with v1)
- `pipe bt cross-seed` (zero-copy SHA-256 matching of local HF/MLX/Ollama/LM Studio caches)
- `--watch-dir` external BitTorrent client handoff (qBittorrent / Transmission / `aria2c`)
- Piece-aligned slice seeding for multi-TB archives (enabled cleanly by v1's BEP-47 alignment)
- Local `HF_ENDPOINT` proxy (`pipe bt proxy`)
