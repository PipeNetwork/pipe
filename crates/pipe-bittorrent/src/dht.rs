//! Pure-Rust Kademlia Mainline DHT (BEP-5) with BEP-44 Ed25519 signed mutable items.
//!
//! Runs over the shared `UdpMux` socket alongside uTP and BEP-15 trackers, enforcing
//! strict per-IP anti-amplification rate limits, rotating announce tokens, strict Ed25519
//! signature checks (`verify_strict`), and keyless BEP-44 envelope republishing.

use crate::bencode::{self, Value as BValue};
use crate::error::{BtError, Result};
use crate::manifest::{
    bep44_salt, bep44_signable_bytes, bep44_target, parse_hex_32, Bep44Envelope, Bep44Pointer,
    BEP44_MAX_VALUE_BYTES,
};
use crate::udp_mux::UdpMux;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Mutex};

pub const DEFAULT_DHT_BOOTSTRAP: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
];

const K_BUCKET_SIZE: usize = 8;
const MAX_STORED_INFOHASHES: usize = 2048;
const MAX_PEERS_PER_INFOHASH: usize = 64;
const MAX_PEERS_PER_IP_PER_INFOHASH: usize = 2;
const MAX_INFOHASHES_PER_IP: usize = 64;
const MAX_GET_PEERS_VALUES: usize = 16;
const MAX_STORED_MUTABLE_ITEMS: usize = 1024;
const MAX_MUTABLE_ITEMS_PER_IP: usize = 16;
const MAX_TID_LEN: usize = 16;
const MAX_QUERIES_PER_IP_PER_SEC: u32 = 15;
const MAX_AMPLIFYING_QUERIES_PER_IP_PER_SEC: u32 = 10;
const MAX_GLOBAL_QUERIES_PER_SEC: u32 = 1000;
const RPC_TIMEOUT: Duration = Duration::from_secs(2);
/// Reply bytes we send one address (an IPv4 address, an IPv6 /48) per second, and everyone per
/// second (`ReplyByteBudget`). Query counts alone left room for reflection: with one stored
/// BEP-44 value, an ~85-byte `get` with a forged source comes back at the victim as ~1.2 KB.
/// A peer asking at the amplifying-query cap needs about 4 KB a second.
const MAX_REPLY_BYTES_PER_IP_PER_SEC: usize = 8 * 1024;
const MAX_REPLY_BYTES_PER_SEC: usize = 512 * 1024;
const MAX_REPLY_BUDGET_IPS: usize = 4096;

/// Per-second byte budget for query replies; see `MAX_REPLY_BYTES_PER_IP_PER_SEC`.
#[derive(Default)]
struct ReplyByteBudget {
    window_start: Option<Instant>,
    sent: usize,
    per_ip: HashMap<IpAddr, usize>,
}

impl ReplyByteBudget {
    fn allow(&mut self, raw_ip: IpAddr, bytes: usize, now: Instant) -> bool {
        if raw_ip.is_loopback() {
            return true;
        }
        if self
            .window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= Duration::from_secs(1))
        {
            self.window_start = Some(now);
            self.sent = 0;
            self.per_ip.clear();
        }
        if self.sent.saturating_add(bytes) > MAX_REPLY_BYTES_PER_SEC {
            return false;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        let used = self.per_ip.get(&ip).copied();
        if used.is_none() && self.per_ip.len() >= MAX_REPLY_BUDGET_IPS {
            return false;
        }
        let used = used.unwrap_or(0).saturating_add(bytes);
        if used > MAX_REPLY_BYTES_PER_IP_PER_SEC {
            return false;
        }
        self.per_ip.insert(ip, used);
        self.sent += bytes;
        true
    }
}

/// Non-BEP-42-compliant nodes may hold at most this many slots of a K-bucket once at least one
/// compliant node is known in that bucket (and at most this many of the `K` announce targets
/// when enough compliant token holders exist).
const MAX_NONCOMPLIANT_PER_BUCKET: usize = K_BUCKET_SIZE / 2;
/// Consecutive unanswered queries after which a routing-table entry is considered bad
/// (deprioritised as a lookup seed and preferred as the eviction-ping victim).
const NODE_BAD_FAILURES: u8 = 2;
/// Bounded queue of "ping the incumbent, evict only if it stays silent" replacement requests.
const MAX_PENDING_EVICTIONS: usize = 64;
const EVICTION_PINGS_PER_BATCH: usize = 8;
/// Parallel queries per iterative lookup round.
const LOOKUP_ALPHA: usize = 4;
/// Hard upper bound on queries per iterative lookup (previously a fixed 5 rounds x 4 = 20).
const MAX_LOOKUP_QUERIES: usize = 24;
/// No new lookup round starts after this much wall-clock time (previously <= 5 x 2s).
const LOOKUP_DEADLINE: Duration = Duration::from_secs(10);
const MAX_LOOKUP_CANDIDATES: usize = 256;
/// New candidates (or improved ID claims, see `LookupState::reclaim`) one responder may
/// contribute to one lookup.
const MAX_LOOKUP_REFERRALS_PER_RESPONDER: usize = 8;
/// Live (pending, in flight or answered) candidates per normalized IP (IPv4 address / IPv6
/// /48) in one lookup. Only one is ever in flight or answered at a time; a failed candidate
/// frees its slot, so dead referrals cannot shadow the real node behind the same address.
const MAX_LOOKUP_CANDIDATES_PER_IP: usize = 2;
/// Live candidates per IPv4 /24 (IPv6 /48) in one lookup (failed ones free their slot).
const MAX_LOOKUP_CANDIDATES_PER_PREFIX: usize = 4;
/// Candidates in flight or answered per IPv4 /24 (IPv6 /48) per lookup.
const MAX_LOOKUP_ACTIVE_PER_PREFIX: usize = 2;
/// `announce_peer` / `put` targets per IPv4 /24 (IPv6 /48).
const MAX_ANNOUNCE_TARGETS_PER_PREFIX: usize = 2;
/// Distinct voter /24s (IPv4) or /48s (IPv6) that must report the same external address
/// (BEP-42 `ip`) before we believe it. Only routing-table entries that had answered us before
/// vote (see `note_verified_reply`).
const EXTERNAL_IP_MIN_VOTERS: usize = 10;
/// ...and they must be at least this fraction (numerator, denominator) of the recent
/// same-family votes.
const EXTERNAL_IP_MIN_AGREEMENT: (usize, usize) = (2, 3);
const MAX_EXTERNAL_IP_VOTES: usize = 128;
const EXTERNAL_IP_VOTE_TTL: Duration = Duration::from_secs(3600);
/// Minimum spacing between BEP-42 node-ID regenerations after the first one.
const NODE_ID_CHANGE_MIN_INTERVAL: Duration = Duration::from_secs(600);
/// `find_node` toward our own ID (BEP-5 bucket refresh) at least this often, and right after
/// every node-ID change (re-bucketing collapses the table around the new ID).
const SELF_REFRESH_INTERVAL: Duration = Duration::from_secs(900);
/// ...and more often while no external address is agreed yet: those lookups query routing-table
/// entries, whose answers are the only votes that count.
const SELF_REFRESH_INTERVAL_UNSETTLED: Duration = Duration::from_secs(300);
const SELF_REFRESH_ROUNDS: usize = 4;
/// Operator-configured bootstrap networks remembered for `select_announce_targets`.
const MAX_CONFIGURED_BOOTSTRAP_PREFIXES: usize = 64;

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// CRC-32C (Castagnoli, polynomial 0x1EDC6F41, reflected 0x82F63B78) as required by BEP-42.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Addresses BEP-42 exempts from the node-ID restriction (local networks, where the node
/// cannot know or be bound to a public address): 10/8, 172.16/12, 192.168/16, 169.254/16,
/// 127/8 and their IPv6 analogues (loopback, link-local, unique-local).
fn bep42_is_exempt_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

/// BEP-42 CRC-32C over the masked address (IPv4 mask `0x030f3fff`; IPv6 mask
/// `0x0103070f1f3f7fff` over the high 64 bits) with the 3-bit `r` folded into the top byte.
fn bep42_ip_crc(ip: IpAddr, r: u8) -> u32 {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            const MASK: [u8; 4] = [0x03, 0x0f, 0x3f, 0xff];
            let mut o = v4.octets();
            for (b, m) in o.iter_mut().zip(MASK) {
                *b &= m;
            }
            o[0] |= (r & 0x7) << 5;
            crc32c(&o)
        }
        IpAddr::V6(v6) => {
            const MASK: [u8; 8] = [0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff];
            let mut o = [0u8; 8];
            o.copy_from_slice(&v6.octets()[..8]);
            for (b, m) in o.iter_mut().zip(MASK) {
                *b &= m;
            }
            o[0] |= (r & 0x7) << 5;
            crc32c(&o)
        }
    }
}

/// BEP-42: does `id` carry the 21-bit prefix its holder's address `ip` forces
/// (`r = id[19] & 0x7`, top 21 bits of CRC-32C of the masked address)? Local-network
/// addresses are exempt, as in the BEP. The public Mainline DHT does not universally comply,
/// so this is a preference signal (bucket slots, lookup ordering, announce targets), never a
/// reason to ignore a node outright.
pub fn bep42_node_id_matches_ip(id: &[u8; 20], ip: IpAddr) -> bool {
    if bep42_is_exempt_ip(ip) {
        return true;
    }
    let crc = bep42_ip_crc(ip, id[19] & 0x7);
    id[0] == (crc >> 24) as u8
        && id[1] == (crc >> 16) as u8
        && (id[2] & 0xf8) == ((crc >> 8) as u8 & 0xf8)
}

/// Build a node ID that satisfies BEP-42 for `ip` using `entropy` for every unconstrained bit.
fn bep42_node_id_for_ip(ip: IpAddr, entropy: [u8; 20]) -> [u8; 20] {
    let mut id = entropy;
    let crc = bep42_ip_crc(ip, id[19] & 0x7);
    id[0] = (crc >> 24) as u8;
    id[1] = (crc >> 16) as u8;
    id[2] = ((crc >> 8) as u8 & 0xf8) | (id[2] & 0x07);
    id
}

/// Network-diversity bucket: IPv4 /24 or IPv6 /48 (via the crate-wide normalisation helper).
pub(crate) fn diversity_prefix(ip: IpAddr) -> IpAddr {
    match crate::webseed::normalize_rate_limit_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], 0))
        }
        v6 => v6,
    }
}

/// Prefix that the per-/24 (/48) lookup and announce caps count against. Loopback and
/// private/LAN addresses are not capped per prefix (only per IP, as before): internet
/// responders cannot refer us to them (`is_allowed_dht_referral`), and a local cluster
/// legitimately lives in one subnet.
fn capped_prefix(ip: IpAddr) -> Option<IpAddr> {
    (!crate::webseed::is_non_public_ip(ip)).then(|| diversity_prefix(ip))
}

/// Decode the BEP-42 `ip` field of a response (compact address, with or without the port).
fn parse_compact_ip(raw: &[u8]) -> Option<IpAddr> {
    match raw.len() {
        4 | 6 => Some(IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))),
        16 | 18 => {
            let octets: [u8; 16] = raw[..16].try_into().ok()?;
            Some(canonical_ip(IpAddr::V6(std::net::Ipv6Addr::from(octets))))
        }
        _ => None,
    }
}

/// BEP-42 `ip` value we attach to responses: the requester's compact address and port.
fn encode_compact_addr(addr: SocketAddr) -> Vec<u8> {
    let addr = crate::udp_mux::canonicalize_udp_addr(addr);
    let mut out = Vec::with_capacity(18);
    match addr.ip() {
        IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

/// Permit referrals to non-public IPs ONLY when the responder itself is loopback (local tests).
fn is_allowed_dht_referral(responder: SocketAddr, referred: SocketAddr) -> bool {
    referred.port() != 0
        && (responder.ip().is_loopback() || !crate::webseed::is_non_public_ip(referred.ip()))
}

/// Select up to `max_batch` unqueried DHT lookup candidates (in the order given) enforcing at
/// most one candidate per normalized IP (`/48` for IPv6, exempting loopback for local tests)
/// so a single host cannot take several queries of a round across multiple ports.
fn select_diverse_lookup_batch(
    candidates: &[(SocketAddr, [u8; 20])],
    queried: &mut HashSet<SocketAddr>,
    queried_ips: &mut HashSet<IpAddr>,
    max_batch: usize,
) -> Vec<SocketAddr> {
    let mut batch: Vec<SocketAddr> = Vec::with_capacity(max_batch);
    for &(addr, _) in candidates {
        if queried.contains(&addr) {
            continue;
        }
        if !addr.ip().is_loopback() {
            let norm = crate::webseed::normalize_rate_limit_ip(addr.ip());
            if !queried_ips.insert(norm) {
                continue;
            }
        }
        queried.insert(addr);
        batch.push(addr);
        if batch.len() >= max_batch {
            break;
        }
    }
    batch
}

/// Order write-token holders by XOR distance to `target`, keeping one per normalized IP.
fn dedup_tokens_by_ip(
    mut tokens: Vec<([u8; 20], SocketAddr, Vec<u8>)>,
    target: &[u8; 20],
) -> Vec<([u8; 20], SocketAddr, Vec<u8>)> {
    tokens.sort_by_key(|(id, _, _)| xor_distance(id, target));
    let mut seen_ips: HashSet<IpAddr> = HashSet::new();
    let mut out = Vec::with_capacity(tokens.len());
    for (id, addr, tok) in tokens {
        if !addr.ip().is_loopback() {
            let norm = crate::webseed::normalize_rate_limit_ip(addr.ip());
            if !seen_ips.insert(norm) {
                continue;
            }
        }
        out.push((id, addr, tok));
    }
    out
}

/// Choose the (at most `k`) nodes an `announce_peer` / BEP-44 `put` is sent to, from the
/// verified token holders of a finished lookup:
/// - closest first, one per normalized IP and at most `MAX_ANNOUNCE_TARGETS_PER_PREFIX` per
///   IPv4 /24 (IPv6 /48);
/// - BEP-42-compliant nodes are never crowded out: non-compliant nodes take at most half of
///   the `k` slots whenever at least `k / 2` compliant token holders exist (and at most
///   `k - compliant` otherwise), because a non-compliant ID can be minted adjacent to any
///   target for free;
/// - a result made up solely of non-compliant nodes inside one /24 (/48) is discarded: that
///   is what an eclipsed lookup looks like, and storing there helps nobody. The exception is a
///   network in `configured_prefixes`, i.e. one the operator explicitly configured as DHT
///   bootstrap (`DhtNode::bootstrap`): a Pipe fleet on public addresses inside one /24 that
///   bootstraps only from itself never hears from the `EXTERNAL_IP_MIN_VOTERS` distinct
///   networks it takes to adopt BEP-42 IDs, so its nodes keep random (non-compliant) IDs and
///   would otherwise never find anywhere to announce.
fn select_announce_targets(
    tokens: Vec<([u8; 20], SocketAddr, Vec<u8>)>,
    target: &[u8; 20],
    k: usize,
    configured_prefixes: &HashSet<IpAddr>,
) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut per_prefix: HashMap<IpAddr, usize> = HashMap::new();
    let diverse: Vec<([u8; 20], SocketAddr, Vec<u8>, bool)> = dedup_tokens_by_ip(tokens, target)
        .into_iter()
        .filter(|(_, addr, _)| {
            let Some(prefix) = capped_prefix(addr.ip()) else {
                return true;
            };
            let n = per_prefix.entry(prefix).or_insert(0);
            *n += 1;
            *n <= MAX_ANNOUNCE_TARGETS_PER_PREFIX
        })
        .map(|(id, addr, tok)| {
            let compliant = bep42_node_id_matches_ip(&id, addr.ip());
            (id, addr, tok, compliant)
        })
        .collect();
    let compliant_total = diverse.iter().filter(|t| t.3).count();
    let max_noncompliant = k - compliant_total.min(k - k / 2);
    let mut noncompliant_taken = 0usize;
    let mut out: Vec<(SocketAddr, Vec<u8>, bool)> = Vec::with_capacity(k);
    for (_, addr, tok, compliant) in diverse {
        if out.len() >= k {
            break;
        }
        if !compliant {
            if noncompliant_taken >= max_noncompliant {
                continue;
            }
            noncompliant_taken += 1;
        }
        out.push((addr, tok, compliant));
    }
    let all_noncompliant = !out.is_empty() && out.iter().all(|t| !t.2);
    if all_noncompliant {
        if let Some(first) = capped_prefix(out[0].0.ip()) {
            if !configured_prefixes.contains(&first)
                && out.iter().all(|t| capped_prefix(t.0.ip()) == Some(first))
            {
                return Vec::new();
            }
        }
    }
    out.into_iter().map(|(addr, tok, _)| (addr, tok)).collect()
}

fn shared_prefix_bits(a: &[u8; 20], b: &[u8; 20]) -> u32 {
    let mut bits = 0u32;
    for i in 0..20 {
        let x = a[i] ^ b[i];
        if x != 0 {
            return bits + x.leading_zeros();
        }
        bits += 8;
    }
    bits
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeState {
    Pending,
    InFlight,
    Responded,
    Failed,
}

#[derive(Clone, Debug)]
struct LookupCandidate {
    addr: SocketAddr,
    /// The ID our routing table, a referrer or the node itself gave for `addr`. A candidate
    /// only counts as "responded" when the node at `addr` answers under exactly this ID.
    id: [u8; 20],
    compliant: bool,
    /// `id` is the node's own: it answered us under it (routing-table seed, re-key after a
    /// mismatching answer, or an answer in this lookup), so its BEP-42 compliance is real.
    /// Otherwise `id` is hearsay from `referrer`.
    verified: bool,
    /// The responder whose referral supplied the current, unverified `id`.
    referrer: Option<SocketAddr>,
    state: ProbeState,
    /// Already re-queued once under the ID the node itself reported (see `on_response`).
    rekeyed: bool,
}

/// The nodes one responder referred us to: (claimed ID, address).
type Referrals = Vec<([u8; 20], SocketAddr)>;

/// How the referrals of one responder have fared so far in one lookup.
#[derive(Clone, Copy, Debug, Default)]
struct ReferrerRecord {
    answered: usize,
    failed: usize,
}

/// Pure state machine for one iterative lookup (`find_node` / `get_peers` / `get`).
///
/// Candidates are ordered by the ID somebody else *claimed* for them, so every rule here
/// exists to stop a responder from steering the lookup with invented neighbours:
/// - a responder contributes at most `MAX_LOOKUP_REFERRALS_PER_RESPONDER` new candidates
///   (or improved claims);
/// - one candidate per address, under the CLOSEST ID claimed for it until the node has
///   answered for itself: a referrer that lists an honest node under a far invented ID cannot
///   bury it, and a close lie is corrected by the node's own answer (below);
/// - at most `MAX_LOOKUP_CANDIDATES_PER_IP` live candidates per normalized IP and
///   `MAX_LOOKUP_CANDIDATES_PER_PREFIX` per IPv4 /24 (IPv6 /48), with only one per IP and
///   `MAX_LOOKUP_ACTIVE_PER_PREFIX` per prefix in flight or answered at any time. A failed
///   candidate frees its slots, so dead referrals cannot shadow the real node behind the same
///   address or network for the rest of the lookup; queries to one IP stay sequential, so the
///   lookup deadline still bounds how often one address is tried;
/// - half of every round goes to the closest BEP-42-compliant candidates (whose top 21 ID
///   bits are dictated by their address), so free-to-mint non-compliant IDs "adjacent" to the
///   target cannot consume the whole query budget. Compliance of a referral is only a claim
///   (anyone can name a third-party address with an ID that is valid for it), so that lane is
///   open to nodes that answered us under their ID, and to at most one unverified referral
///   per referrer per round, from referrers whose referrals have not failed more often than
///   they answered;
/// - a node that answers under a different ID than the one it was referred with is not
///   counted and its referrals are discarded. It is re-queued (once) under the ID it reported
///   itself, at the distance that ID really has: otherwise anybody could remove an honest
///   node from a lookup simply by referring its address under an invented ID first;
/// - the lookup ends when the `K` closest live candidates (overall, and among those in the
///   compliant lane) have all answered, or after `max_queries` queries, whichever comes first.
struct LookupState {
    target: [u8; 20],
    self_id: [u8; 20],
    cands: Vec<LookupCandidate>,
    known: HashSet<SocketAddr>,
    queried: HashSet<SocketAddr>,
    /// Normalized IPs with a candidate in flight or answered (or queried outside the lookup).
    queried_ips: HashSet<IpAddr>,
    /// Normalized IPs with an answered candidate (or queried outside the lookup): one node per
    /// IP per lookup, so no further candidates are admitted there.
    answered_ips: HashSet<IpAddr>,
    /// Live (pending, in flight or answered) candidates per normalized IP / capped prefix.
    per_ip: HashMap<IpAddr, usize>,
    per_prefix: HashMap<IpAddr, usize>,
    active_per_prefix: HashMap<IpAddr, usize>,
    referrers: HashMap<SocketAddr, ReferrerRecord>,
    queries_sent: usize,
    max_queries: usize,
}

impl LookupState {
    fn new(target: [u8; 20], self_id: [u8; 20], max_queries: usize) -> Self {
        Self {
            target,
            self_id,
            cands: Vec::new(),
            known: HashSet::new(),
            queried: HashSet::new(),
            queried_ips: HashSet::new(),
            answered_ips: HashSet::new(),
            per_ip: HashMap::new(),
            per_prefix: HashMap::new(),
            active_per_prefix: HashMap::new(),
            referrers: HashMap::new(),
            queries_sent: 0,
            max_queries,
        }
    }

    /// Record an address that was already queried outside this state machine (bootstrap seeds).
    fn mark_queried(&mut self, addr: SocketAddr) {
        let addr = crate::udp_mux::canonicalize_udp_addr(addr);
        self.queried.insert(addr);
        if !addr.ip().is_loopback() {
            let norm = crate::webseed::normalize_rate_limit_ip(addr.ip());
            self.queried_ips.insert(norm);
            self.answered_ips.insert(norm);
        }
    }

    /// Admit a routing-table seed: a node that has answered us under `id` before.
    fn admit(&mut self, id: [u8; 20], addr: SocketAddr) -> bool {
        self.admit_claim(id, addr, None)
    }

    /// Admit `addr` under `id`, as claimed by `referrer` (`None`: the node's own, verified ID).
    fn admit_claim(
        &mut self,
        id: [u8; 20],
        addr: SocketAddr,
        referrer: Option<SocketAddr>,
    ) -> bool {
        let addr = crate::udp_mux::canonicalize_udp_addr(addr);
        if addr.port() == 0 || id == self.self_id || self.queried.contains(&addr) {
            return false;
        }
        if self.known.contains(&addr) {
            return self.reclaim(id, addr, referrer);
        }
        if !addr.ip().is_loopback() {
            let norm = crate::webseed::normalize_rate_limit_ip(addr.ip());
            let prefix = capped_prefix(addr.ip());
            if self.answered_ips.contains(&norm)
                || self.per_ip.get(&norm).copied().unwrap_or(0) >= MAX_LOOKUP_CANDIDATES_PER_IP
                || prefix.is_some_and(|p| {
                    self.per_prefix.get(&p).copied().unwrap_or(0)
                        >= MAX_LOOKUP_CANDIDATES_PER_PREFIX
                })
            {
                return false;
            }
            *self.per_ip.entry(norm).or_insert(0) += 1;
            if let Some(p) = prefix {
                *self.per_prefix.entry(p).or_insert(0) += 1;
            }
        }
        self.known.insert(addr);
        self.cands.push(LookupCandidate {
            addr,
            id,
            compliant: bep42_node_id_matches_ip(&id, addr.ip()),
            verified: referrer.is_none(),
            referrer,
            state: ProbeState::Pending,
            rekeyed: false,
        });
        true
    }

    /// Another claim for an address that is already a candidate. While the candidate is
    /// pending and its ID is hearsay, the closest claim wins (and a verified ID beats any
    /// hearsay); the node's own answer then confirms that claim or re-keys it to the truth
    /// (`on_response`). So a far lie cannot keep a close honest node out of the lookup, and a
    /// close lie costs one query. A verified ID is never overwritten by hearsay.
    fn reclaim(&mut self, id: [u8; 20], addr: SocketAddr, referrer: Option<SocketAddr>) -> bool {
        let target = self.target;
        let Some(c) = self
            .cands
            .iter_mut()
            .find(|c| c.addr == addr && c.state == ProbeState::Pending)
        else {
            return false;
        };
        let better = !c.verified
            && (referrer.is_none() || xor_distance(&id, &target) < xor_distance(&c.id, &target));
        if !better {
            return false;
        }
        c.id = id;
        c.compliant = bep42_node_id_matches_ip(&id, addr.ip());
        c.verified = referrer.is_none();
        c.referrer = referrer;
        true
    }

    /// Admit the referrals of ONE responder (closest first), capped per responder.
    fn add_referrals(
        &mut self,
        referrer: SocketAddr,
        mut referrals: Vec<([u8; 20], SocketAddr)>,
    ) -> usize {
        let referrer = crate::udp_mux::canonicalize_udp_addr(referrer);
        referrals.sort_by_key(|(id, _)| xor_distance(id, &self.target));
        let mut added = 0usize;
        for (id, addr) in referrals {
            if added >= MAX_LOOKUP_REFERRALS_PER_RESPONDER {
                break;
            }
            if self.admit_claim(id, addr, Some(referrer)) {
                added += 1;
            }
        }
        self.enforce_candidate_cap();
        added
    }

    fn enforce_candidate_cap(&mut self) {
        let mut pending: Vec<[u8; 20]> = self
            .cands
            .iter()
            .filter(|c| c.state == ProbeState::Pending)
            .map(|c| xor_distance(&c.id, &self.target))
            .collect();
        if pending.len() <= MAX_LOOKUP_CANDIDATES {
            return;
        }
        pending.sort_unstable();
        let cutoff = pending[MAX_LOOKUP_CANDIDATES - 1];
        let target = self.target;
        let mut dropped = Vec::new();
        self.cands.retain(|c| {
            let keep = c.state != ProbeState::Pending || xor_distance(&c.id, &target) <= cutoff;
            if !keep {
                dropped.push(c.addr);
            }
            keep
        });
        for addr in dropped {
            self.known.remove(&addr);
            self.forget_live(addr.ip());
        }
    }

    /// A live candidate at `ip` is gone (failed or dropped): free its admission slots.
    fn forget_live(&mut self, ip: IpAddr) {
        if ip.is_loopback() {
            return;
        }
        let norm = crate::webseed::normalize_rate_limit_ip(ip);
        if let Some(n) = self.per_ip.get_mut(&norm) {
            *n = n.saturating_sub(1);
        }
        if let Some(n) = capped_prefix(ip).and_then(|p| self.per_prefix.get_mut(&p)) {
            *n = n.saturating_sub(1);
        }
    }

    /// A pending candidate that the per-IP / per-prefix activity limits currently allow.
    fn selectable(&self, c: &LookupCandidate) -> bool {
        if c.state != ProbeState::Pending {
            return false;
        }
        if c.addr.ip().is_loopback() {
            return true;
        }
        !self
            .queried_ips
            .contains(&crate::webseed::normalize_rate_limit_ip(c.addr.ip()))
            && capped_prefix(c.addr.ip()).is_none_or(|p| {
                self.active_per_prefix.get(&p).copied().unwrap_or(0) < MAX_LOOKUP_ACTIVE_PER_PREFIX
            })
    }

    /// More of `referrer`'s referrals in this lookup failed (no answer, or an answer under
    /// another ID) than answered.
    fn referrer_demoted(&self, referrer: SocketAddr) -> bool {
        self.referrers
            .get(&referrer)
            .is_some_and(|r| r.failed > r.answered)
    }

    /// Is `c`'s BEP-42 compliance worth a place in the compliant lane? Only if the ID is the
    /// node's own, or vouched for by a referrer that has not been demoted.
    fn lane_compliant(&self, c: &LookupCandidate) -> bool {
        c.compliant && (c.verified || c.referrer.is_none_or(|r| !self.referrer_demoted(r)))
    }

    /// Query order: alternate between the compliant lane (closest first; nodes that answered
    /// us under their ID, plus at most one unverified referral per referrer) and the closest
    /// candidate overall (compliant-lane candidates first among those sharing the same number
    /// of leading bits with the target), skipping anything beyond a prefix's remaining
    /// activity quota.
    fn ordered_selectable(&self) -> Vec<(SocketAddr, [u8; 20])> {
        let mut all: Vec<(&LookupCandidate, bool)> = self
            .cands
            .iter()
            .filter(|c| self.selectable(c))
            .map(|c| (c, self.lane_compliant(c)))
            .collect();
        all.sort_by_key(|(c, lane)| {
            (
                std::cmp::Reverse(shared_prefix_bits(&c.id, &self.target)),
                !*lane,
                xor_distance(&c.id, &self.target),
            )
        });
        let mut lane_cands: Vec<&LookupCandidate> = all
            .iter()
            .filter(|(_, lane)| *lane)
            .map(|(c, _)| *c)
            .collect();
        lane_cands.sort_by_key(|c| xor_distance(&c.id, &self.target));
        let mut lane_referrers: HashSet<SocketAddr> = HashSet::new();
        lane_cands.retain(|c| match c.referrer {
            Some(r) if !c.verified => lane_referrers.insert(r),
            _ => true,
        });

        let mut out = Vec::with_capacity(all.len());
        let mut seen: HashSet<SocketAddr> = HashSet::new();
        let mut planned_ips: HashSet<IpAddr> = HashSet::new();
        let mut planned_per_prefix: HashMap<IpAddr, usize> = HashMap::new();
        let mut push = |c: &LookupCandidate| {
            if seen.contains(&c.addr) {
                return;
            }
            if !c.addr.ip().is_loopback() {
                let norm = crate::webseed::normalize_rate_limit_ip(c.addr.ip());
                if planned_ips.contains(&norm) {
                    return;
                }
                if let Some(prefix) = capped_prefix(c.addr.ip()) {
                    let active = self.active_per_prefix.get(&prefix).copied().unwrap_or(0);
                    let planned = planned_per_prefix.entry(prefix).or_insert(0);
                    if active + *planned >= MAX_LOOKUP_ACTIVE_PER_PREFIX {
                        return;
                    }
                    *planned += 1;
                }
                planned_ips.insert(norm);
            }
            seen.insert(c.addr);
            out.push((c.addr, c.id));
        };
        for (i, (c, _)) in all.iter().enumerate() {
            if let Some(preferred) = lane_cands.get(i) {
                push(preferred);
            }
            push(c);
        }
        out
    }

    /// The `K` closest live candidates, overall and in the compliant lane, have all answered.
    fn converged(&self) -> bool {
        let mut live: Vec<&LookupCandidate> = self
            .cands
            .iter()
            .filter(|c| c.state == ProbeState::Responded || self.selectable(c))
            .collect();
        live.sort_by_key(|c| xor_distance(&c.id, &self.target));
        live.iter()
            .take(K_BUCKET_SIZE)
            .all(|c| c.state == ProbeState::Responded)
            && live
                .iter()
                .filter(|c| self.lane_compliant(c))
                .take(K_BUCKET_SIZE)
                .all(|c| c.state == ProbeState::Responded)
    }

    /// Next addresses to query (with the ID each must answer under); empty when the lookup is
    /// finished. Callers must report every returned address via `on_response`/`on_failure`.
    fn next_batch(&mut self, alpha: usize) -> Vec<(SocketAddr, [u8; 20])> {
        let room = self
            .max_queries
            .saturating_sub(self.queries_sent)
            .min(alpha);
        if room == 0 || self.converged() {
            return Vec::new();
        }
        let ordered = self.ordered_selectable();
        let picked =
            select_diverse_lookup_batch(&ordered, &mut self.queried, &mut self.queried_ips, room);
        let mut out = Vec::with_capacity(picked.len());
        for addr in picked {
            if let Some(c) = self.cands.iter_mut().find(|c| c.addr == addr) {
                c.state = ProbeState::InFlight;
                if let Some(prefix) = capped_prefix(addr.ip()) {
                    *self.active_per_prefix.entry(prefix).or_insert(0) += 1;
                }
                out.push((addr, c.id));
            }
        }
        self.queries_sent += out.len();
        out
    }

    /// Returns true only when `addr` was queried and answered under the ID it was referred
    /// with. On a mismatch the caller must discard the response's referrals and must not treat
    /// the node as close: the candidate is failed, or - the first time, when the node reported
    /// a usable ID of its own - put back in the queue under that ID, to be asked again and
    /// judged by where it really sits.
    fn on_response(&mut self, addr: SocketAddr, responder_id: Option<[u8; 20]>) -> bool {
        let addr = crate::udp_mux::canonicalize_udp_addr(addr);
        let Some(pos) = self
            .cands
            .iter()
            .position(|c| c.addr == addr && c.state == ProbeState::InFlight)
        else {
            return false;
        };
        if responder_id != Some(self.cands[pos].id) {
            self.note_referral_outcome(pos, false);
            if let Some(actual) = responder_id {
                if !self.cands[pos].rekeyed && actual != self.self_id {
                    self.release_activity(pos);
                    let c = &mut self.cands[pos];
                    c.id = actual;
                    c.compliant = bep42_node_id_matches_ip(&actual, addr.ip());
                    c.verified = true;
                    c.referrer = None;
                    c.rekeyed = true;
                    c.state = ProbeState::Pending;
                    self.queried.remove(&addr);
                    return false;
                }
            }
            self.fail(pos);
            return false;
        }
        self.note_referral_outcome(pos, true);
        let c = &mut self.cands[pos];
        c.state = ProbeState::Responded;
        c.verified = true;
        if !addr.ip().is_loopback() {
            self.answered_ips
                .insert(crate::webseed::normalize_rate_limit_ip(addr.ip()));
        }
        true
    }

    fn on_failure(&mut self, addr: SocketAddr) {
        let addr = crate::udp_mux::canonicalize_udp_addr(addr);
        if let Some(pos) = self
            .cands
            .iter()
            .position(|c| c.addr == addr && c.state == ProbeState::InFlight)
        {
            self.note_referral_outcome(pos, false);
            self.fail(pos);
        }
    }

    fn note_referral_outcome(&mut self, pos: usize, answered: bool) {
        let c = &self.cands[pos];
        if c.verified {
            return;
        }
        if let Some(r) = c.referrer {
            let rec = self.referrers.entry(r).or_default();
            if answered {
                rec.answered += 1;
            } else {
                rec.failed += 1;
            }
        }
    }

    /// Free the per-IP / per-prefix activity slot of an in-flight candidate.
    fn release_activity(&mut self, pos: usize) {
        let ip = self.cands[pos].addr.ip();
        if !ip.is_loopback() {
            self.queried_ips
                .remove(&crate::webseed::normalize_rate_limit_ip(ip));
            if let Some(n) = capped_prefix(ip).and_then(|p| self.active_per_prefix.get_mut(&p)) {
                *n = n.saturating_sub(1);
            }
        }
    }

    /// Fail an in-flight candidate and free all of its slots (activity and admission), so a
    /// later referral of the real node behind the same address or network is still admitted
    /// and tried: a bogus referral must not be able to shadow it.
    fn fail(&mut self, pos: usize) {
        self.release_activity(pos);
        self.cands[pos].state = ProbeState::Failed;
        self.forget_live(self.cands[pos].addr.ip());
    }

    #[cfg(test)]
    fn closest_responded(&self, k: usize) -> Vec<SocketAddr> {
        let mut done: Vec<&LookupCandidate> = self
            .cands
            .iter()
            .filter(|c| c.state == ProbeState::Responded)
            .collect();
        done.sort_by_key(|c| xor_distance(&c.id, &self.target));
        done.into_iter().take(k).map(|c| c.addr).collect()
    }
}

#[derive(Clone, Debug)]
struct NodeEntry {
    id: [u8; 20],
    addr: SocketAddr,
    last_seen: Instant,
    /// Consecutive queries of ours this node left unanswered (reset when it answers).
    fail_count: u8,
}

impl NodeEntry {
    fn new(id: [u8; 20], addr: SocketAddr) -> Self {
        Self {
            id,
            addr,
            last_seen: Instant::now(),
            fail_count: 0,
        }
    }

    fn is_bad(&self) -> bool {
        self.fail_count >= NODE_BAD_FAILURES
    }

    fn is_bep42(&self) -> bool {
        bep42_node_id_matches_ip(&self.id, self.addr.ip())
    }
}

/// "The incumbent `stale` node must fail a fresh ping before `new` may take its slot."
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingEviction {
    stale_id: [u8; 20],
    stale_addr: SocketAddr,
    new_id: [u8; 20],
    new_addr: SocketAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum InsertOutcome {
    Inserted,
    Refreshed,
    Rejected,
    /// The slot is contended by a live-until-proven-dead incumbent.
    NeedsPing(PendingEviction),
}

#[derive(Clone, Debug)]
struct StoredMutable {
    public_key: [u8; 32],
    salt: Vec<u8>,
    seq: i64,
    value_bencode: Vec<u8>,
    signature: [u8; 64],
    stored_at: Instant,
    owner_ip: IpAddr,
}

struct IpRateBucket {
    window_start: Instant,
    count: u32,
}

struct DhtState {
    buckets: Vec<Vec<NodeEntry>>,
    peers: HashMap<[u8; 20], Vec<(SocketAddr, Instant)>>,
    /// Latest announce timestamp per stored infohash for O(1)-per-infohash LRU eviction.
    peer_last_updated: HashMap<[u8; 20], Instant>,
    /// Secondary index mapping normalized non-loopback IP bucket -> `{info_hash -> latest_ts}`
    /// so `announce_peer` enforces `MAX_INFOHASHES_PER_IP` in O(MAX_INFOHASHES_PER_IP) instead of
    /// scanning all `MAX_STORED_INFOHASHES * MAX_PEERS_PER_INFOHASH` entries under lock.
    peer_infohashes_by_ip: HashMap<IpAddr, HashMap<[u8; 20], Instant>>,
    /// Cooldown timestamp bounding full `peers` + `peer_infohashes_by_ip` expiry sweeps to at
    /// most once per 30s when the announce table is saturated at `MAX_STORED_INFOHASHES`.
    last_peer_sweep: Option<Instant>,
    mutable_items: HashMap<[u8; 20], StoredMutable>,
    /// Locally-published BEP-44 records isolated from external `put` eviction so untrusted DHT
    /// peers cannot evict our own witness-signed pointers.
    pinned_mutable_items: HashMap<[u8; 20], StoredMutable>,
    token_secret_cur: [u8; 32],
    token_secret_prev: [u8; 32],
    token_rotated_at: Instant,
    ip_rates: HashMap<IpAddr, IpRateBucket>,
    ip_rates_order: std::collections::VecDeque<IpAddr>,
    amp_ip_rates: HashMap<IpAddr, IpRateBucket>,
    amp_ip_rates_order: std::collections::VecDeque<IpAddr>,
    global_rate: IpRateBucket,
    /// Contended bucket slots awaiting a liveness ping of the incumbent.
    pending_evictions: std::collections::VecDeque<PendingEviction>,
    /// BEP-42 `ip` reports: responder /24 (IPv4) and /48 (IPv6) -> (address it saw us at, when),
    /// kept in separate family tables so IPv6 voters cannot evict IPv4 quorum votes.
    external_ip_votes: HashMap<IpAddr, (IpAddr, Instant)>,
    external_ip_votes_order: std::collections::VecDeque<IpAddr>,
    external_ip_votes_v6: HashMap<IpAddr, (IpAddr, Instant)>,
    external_ip_votes_v6_order: std::collections::VecDeque<IpAddr>,
    external_v4: Option<IpAddr>,
    external_v6: Option<IpAddr>,
    /// No node-ID change before this instant (`NODE_ID_CHANGE_MIN_INTERVAL` after the last).
    node_id_change_not_before: Option<Instant>,
    /// Our node ID changed: refill the buckets around it with a `find_node` toward it.
    self_refresh_due: bool,
    last_self_refresh: Instant,
    /// IPv4 /24s (IPv6 /48s) of operator-configured bootstrap nodes, see
    /// `select_announce_targets`.
    configured_bootstrap_prefixes: HashSet<IpAddr>,
}

impl DhtState {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            buckets: vec![Vec::new(); 160],
            peers: HashMap::new(),
            peer_last_updated: HashMap::new(),
            peer_infohashes_by_ip: HashMap::new(),
            last_peer_sweep: None,
            mutable_items: HashMap::new(),
            pinned_mutable_items: HashMap::new(),
            token_secret_cur: rand::random(),
            token_secret_prev: rand::random(),
            token_rotated_at: now,
            ip_rates: HashMap::new(),
            ip_rates_order: std::collections::VecDeque::new(),
            amp_ip_rates: HashMap::new(),
            amp_ip_rates_order: std::collections::VecDeque::new(),
            global_rate: IpRateBucket {
                window_start: now,
                count: 0,
            },
            pending_evictions: std::collections::VecDeque::new(),
            external_ip_votes: HashMap::new(),
            external_ip_votes_order: std::collections::VecDeque::new(),
            external_ip_votes_v6: HashMap::new(),
            external_ip_votes_v6_order: std::collections::VecDeque::new(),
            external_v4: None,
            external_v6: None,
            node_id_change_not_before: None,
            self_refresh_due: false,
            last_self_refresh: now,
            configured_bootstrap_prefixes: HashSet::new(),
        }
    }

    fn allow_query_from(&mut self, raw_ip: IpAddr, amplifying: bool) -> bool {
        if raw_ip.is_loopback() {
            return true;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        let now = Instant::now();

        // 1. Check already-tracked per-IP caps BEFORE global quota so one noisy IP cannot burn
        //    `global_rate` and black out honest DHT peers.
        if let Some(entry) = self.ip_rates.get_mut(&ip) {
            if now.duration_since(entry.window_start) >= Duration::from_secs(1) {
                entry.window_start = now;
                entry.count = 0;
            }
            if entry.count >= MAX_QUERIES_PER_IP_PER_SEC {
                return false;
            }
        }
        if amplifying {
            if let Some(amp) = self.amp_ip_rates.get_mut(&ip) {
                if now.duration_since(amp.window_start) >= Duration::from_secs(1) {
                    amp.window_start = now;
                    amp.count = 0;
                }
                if amp.count >= MAX_AMPLIFYING_QUERIES_PER_IP_PER_SEC {
                    return false;
                }
            }
        }

        // 2. Check global query cap BEFORE inserting new spoofed IPs into per-IP maps, so a
        //    spoofed-source flood from random IPs is dropped in O(1) with zero map churn.
        if now.duration_since(self.global_rate.window_start) >= Duration::from_secs(1) {
            self.global_rate.window_start = now;
            self.global_rate.count = 0;
        }
        if self.global_rate.count >= MAX_GLOBAL_QUERIES_PER_SEC {
            return false;
        }

        // 3. O(1) FIFO ring insert/increment (zero O(4096) `retain` + `min_by_key` scans).
        if !self.ip_rates.contains_key(&ip) {
            while self.ip_rates.len() >= 4096 {
                if let Some(oldest_ip) = self.ip_rates_order.pop_front() {
                    self.ip_rates.remove(&oldest_ip);
                } else {
                    break;
                }
            }
            self.ip_rates_order.push_back(ip);
            self.ip_rates.insert(
                ip,
                IpRateBucket {
                    window_start: now,
                    count: 1,
                },
            );
        } else if let Some(e) = self.ip_rates.get_mut(&ip) {
            e.count += 1;
        }

        if amplifying {
            if !self.amp_ip_rates.contains_key(&ip) {
                while self.amp_ip_rates.len() >= 4096 {
                    if let Some(oldest_ip) = self.amp_ip_rates_order.pop_front() {
                        self.amp_ip_rates.remove(&oldest_ip);
                    } else {
                        break;
                    }
                }
                self.amp_ip_rates_order.push_back(ip);
                self.amp_ip_rates.insert(
                    ip,
                    IpRateBucket {
                        window_start: now,
                        count: 1,
                    },
                );
            } else if let Some(a) = self.amp_ip_rates.get_mut(&ip) {
                a.count += 1;
            }
        }
        self.global_rate.count += 1;
        true
    }

    /// Offer a node that has just ANSWERED one of our own queries (a response matching a
    /// transaction we sent to `addr`) to the routing table. Nothing else may call this: a
    /// valid announce/put token only proves the sender owns its IP, not that it is a usable
    /// DHT node under the ID it picked for itself.
    ///
    /// Rules, in order:
    /// 1. One identity per endpoint: if `addr` now answers under a different ID, its old
    ///    entries are dropped (wherever they were bucketed).
    /// 2. A live entry is never displaced because it is old, because another address claims
    ///    its ID, or because another endpoint behind the same IP (IPv6 /48) shows up. Such a
    ///    newcomer only gets `NeedsPing`: the incumbent is pinged and evicted only if it stays
    ///    silent (standard Kademlia).
    /// 3. BEP-42: a non-compliant newcomer never displaces a compliant entry, and
    ///    non-compliant nodes hold at most `MAX_NONCOMPLIANT_PER_BUCKET` slots of a bucket in
    ///    which a compliant node is known (the surplus is dropped the moment the first
    ///    compliant node is admitted, see `trim_noncompliant`). With the bucket full and that
    ///    share respected, a compliant newcomer too must wait for an incumbent (non-compliant
    ///    ones first) to fail a ping.
    fn insert_node(&mut self, self_id: &[u8; 20], id: [u8; 20], addr: SocketAddr) -> InsertOutcome {
        if id == *self_id || addr.port() == 0 {
            return InsertOutcome::Rejected;
        }
        let Some(b_idx) = bucket_index(self_id, &id) else {
            return InsertOutcome::Rejected;
        };
        let addr_bucket = crate::webseed::normalize_rate_limit_ip(addr.ip());
        let is_loopback = addr.ip().is_loopback();
        let new_compliant = bep42_node_id_matches_ip(&id, addr.ip());

        // 1. The endpoint itself told us its current ID; any other ID we hold for it is gone.
        for bucket in &mut self.buckets {
            bucket.retain(|n| n.addr != addr || n.id == id);
        }
        let bucket = &mut self.buckets[b_idx];

        if let Some(pos) = bucket.iter().position(|n| n.id == id && n.addr == addr) {
            bucket.remove(pos);
            bucket.push(NodeEntry::new(id, addr));
            return InsertOutcome::Refreshed;
        }

        // 2. Node-ID hijack guard / one slot per normalized IP per bucket: the incumbent keeps
        //    its slot unless it fails a fresh ping (and never loses it to a less trusted class).
        let contended = bucket.iter().position(|n| n.id == id).or_else(|| {
            bucket.iter().position(|n| {
                !is_loopback && crate::webseed::normalize_rate_limit_ip(n.addr.ip()) == addr_bucket
            })
        });
        if let Some(pos) = contended {
            let incumbent = &bucket[pos];
            if !new_compliant && incumbent.is_bep42() {
                return InsertOutcome::Rejected;
            }
            return InsertOutcome::NeedsPing(PendingEviction {
                stale_id: incumbent.id,
                stale_addr: incumbent.addr,
                new_id: id,
                new_addr: addr,
            });
        }

        // 3. Admission by BEP-42 class.
        let noncompliant = bucket.iter().filter(|n| !n.is_bep42()).count();
        let has_compliant = noncompliant < bucket.len();
        if bucket.len() < K_BUCKET_SIZE {
            if !new_compliant && has_compliant && noncompliant >= MAX_NONCOMPLIANT_PER_BUCKET {
                return InsertOutcome::Rejected;
            }
            bucket.push(NodeEntry::new(id, addr));
            if new_compliant {
                Self::trim_noncompliant(bucket);
            }
            return InsertOutcome::Inserted;
        }
        if new_compliant && noncompliant > MAX_NONCOMPLIANT_PER_BUCKET {
            // A compliant node is now known for this full bucket: non-compliant entries give
            // up everything beyond their half, worst (most failures, then stalest) first.
            bucket.push(NodeEntry::new(id, addr));
            Self::trim_noncompliant(bucket);
            return InsertOutcome::Inserted;
        }
        if !new_compliant && has_compliant && noncompliant > MAX_NONCOMPLIANT_PER_BUCKET {
            return InsertOutcome::Rejected;
        }
        // Full bucket: pick the incumbent that must prove it is still alive. A non-compliant
        // newcomer may only ever challenge non-compliant entries.
        let victim = bucket
            .iter()
            .filter(|n| new_compliant || !n.is_bep42())
            .min_by_key(|n| (n.is_bep42(), std::cmp::Reverse(n.fail_count), n.last_seen));
        match victim {
            Some(v) => InsertOutcome::NeedsPing(PendingEviction {
                stale_id: v.id,
                stale_addr: v.addr,
                new_id: id,
                new_addr: addr,
            }),
            None => InsertOutcome::Rejected,
        }
    }

    /// Once a BEP-42-compliant node is known in a bucket, non-compliant nodes (whose IDs cost
    /// nothing to mint anywhere in the ID space) hold at most `MAX_NONCOMPLIANT_PER_BUCKET` of
    /// its slots; the surplus goes, worst (most failed queries, then least recently seen) first.
    fn trim_noncompliant(bucket: &mut Vec<NodeEntry>) {
        if bucket.iter().all(|n| !n.is_bep42()) {
            return;
        }
        while bucket.iter().filter(|n| !n.is_bep42()).count() > MAX_NONCOMPLIANT_PER_BUCKET {
            let Some(victim) = bucket
                .iter()
                .enumerate()
                .filter(|(_, n)| !n.is_bep42())
                .min_by_key(|(_, n)| (std::cmp::Reverse(n.fail_count), n.last_seen))
                .map(|(i, _)| i)
            else {
                break;
            };
            bucket.remove(victim);
        }
    }

    /// Queue an eviction ping (bounded, one per incumbent). Returns true when queued.
    fn queue_eviction(&mut self, ev: PendingEviction) -> bool {
        if self.pending_evictions.len() >= MAX_PENDING_EVICTIONS
            || self
                .pending_evictions
                .iter()
                .any(|p| p.stale_addr == ev.stale_addr || p.new_addr == ev.new_addr)
        {
            return false;
        }
        self.pending_evictions.push_back(ev);
        true
    }

    /// The incumbent of `ev` stayed silent on a fresh ping: drop it and offer its slot to the
    /// newcomer (which answered us moments ago), re-checking every admission rule.
    fn apply_eviction(&mut self, self_id: &[u8; 20], ev: &PendingEviction) -> bool {
        let new_compliant = bep42_node_id_matches_ip(&ev.new_id, ev.new_addr.ip());
        for bucket in &mut self.buckets {
            if let Some(pos) = bucket
                .iter()
                .position(|n| n.id == ev.stale_id && n.addr == ev.stale_addr)
            {
                if !new_compliant && bucket[pos].is_bep42() {
                    return false;
                }
                bucket.remove(pos);
                break;
            }
        }
        matches!(
            self.insert_node(self_id, ev.new_id, ev.new_addr),
            InsertOutcome::Inserted | InsertOutcome::Refreshed
        )
    }

    /// One of our queries to `addr` went unanswered.
    fn note_query_failed(&mut self, addr: SocketAddr) {
        for bucket in &mut self.buckets {
            for n in bucket.iter_mut().filter(|n| n.addr == addr) {
                n.fail_count = n.fail_count.saturating_add(1);
            }
        }
    }

    /// Routing-table seeds for one of our own lookups: closest first, but nodes that have
    /// stopped answering only once nothing better is left.
    fn lookup_seeds(&self, target: &[u8; 20], limit: usize) -> Vec<NodeEntry> {
        let mut all = self.closest_nodes(target, usize::MAX);
        all.sort_by_key(NodeEntry::is_bad);
        all.truncate(limit);
        all
    }

    /// Re-file every entry after our own node ID changed (bucket indices are relative to it).
    fn rebucket(&mut self, new_self_id: &[u8; 20]) {
        let mut all: Vec<NodeEntry> = self.buckets.iter_mut().flat_map(|b| b.drain(..)).collect();
        all.sort_by_key(|n| (n.is_bad(), !n.is_bep42(), std::cmp::Reverse(n.last_seen)));
        for n in all {
            let Some(idx) = bucket_index(new_self_id, &n.id) else {
                continue;
            };
            let bucket = &mut self.buckets[idx];
            let ip = crate::webseed::normalize_rate_limit_ip(n.addr.ip());
            if bucket.len() >= K_BUCKET_SIZE
                || (!n.addr.ip().is_loopback()
                    && bucket
                        .iter()
                        .any(|e| crate::webseed::normalize_rate_limit_ip(e.addr.ip()) == ip))
            {
                continue;
            }
            bucket.push(n);
        }
        for bucket in &mut self.buckets {
            Self::trim_noncompliant(bucket);
        }
        self.pending_evictions.clear();
    }

    /// A routing-table entry for exactly this node (same ID at the same endpoint) exists, i.e.
    /// it has answered one of our queries before.
    fn has_node(&self, id: &[u8; 20], addr: SocketAddr) -> bool {
        self.buckets
            .iter()
            .flatten()
            .any(|n| n.id == *id && n.addr == addr)
    }

    /// Record what a routing-table node answering one of OUR queries says our external address
    /// is (BEP-42 `ip`; the caller enforces that only nodes that had answered us before vote).
    /// Returns the address once at least `EXTERNAL_IP_MIN_VOTERS` distinct voter /24s (IPv6
    /// /48s), and at least `EXTERNAL_IP_MIN_AGREEMENT` of the recent same-family votes, agree
    /// on a value that differs from what we believed so far.
    ///
    /// Nodes on one /24 count once, so a Pipe fleet on public addresses inside one /24 that
    /// only ever talks to itself never reaches the quorum and keeps random node IDs (harmless
    /// inside the fleet; see `select_announce_targets` for how its announces still land).
    fn note_external_ip_vote(
        &mut self,
        responder: SocketAddr,
        claimed: IpAddr,
        now: Instant,
    ) -> Option<IpAddr> {
        let responder_ip = canonical_ip(responder.ip());
        let claimed = canonical_ip(claimed);
        if crate::webseed::is_non_public_ip(responder_ip)
            || crate::webseed::is_non_public_ip(claimed)
            || responder_ip.is_ipv4() != claimed.is_ipv4()
        {
            return None;
        }
        let voter = diversity_prefix(responder_ip);
        let (votes, order) = if claimed.is_ipv4() {
            (
                &mut self.external_ip_votes,
                &mut self.external_ip_votes_order,
            )
        } else {
            (
                &mut self.external_ip_votes_v6,
                &mut self.external_ip_votes_v6_order,
            )
        };
        if !votes.contains_key(&voter) {
            if votes.len() >= MAX_EXTERNAL_IP_VOTES {
                // Prune expired votes before evicting active entries.
                votes
                    .retain(|_, (_, at)| now.saturating_duration_since(*at) < EXTERNAL_IP_VOTE_TTL);
                order.retain(|k| votes.contains_key(k));
            }
            while votes.len() >= MAX_EXTERNAL_IP_VOTES {
                match order.pop_front() {
                    Some(old) => {
                        votes.remove(&old);
                    }
                    None => votes.clear(),
                }
            }
            order.push_back(voter);
        }
        votes.insert(voter, (claimed, now));

        let mut agree = 0usize;
        let mut total = 0usize;
        for (ip, at) in votes.values() {
            if now.saturating_duration_since(*at) >= EXTERNAL_IP_VOTE_TTL {
                continue;
            }
            total += 1;
            if *ip == claimed {
                agree += 1;
            }
        }
        let (num, den) = EXTERNAL_IP_MIN_AGREEMENT;
        if agree < EXTERNAL_IP_MIN_VOTERS || agree * den < total * num {
            return None;
        }
        let slot = if claimed.is_ipv4() {
            &mut self.external_v4
        } else {
            &mut self.external_v6
        };
        if *slot == Some(claimed) {
            return None;
        }
        *slot = Some(claimed);
        Some(claimed)
    }

    /// The address our node ID should be derived from: the agreed IPv4 address when there is
    /// one (most of the Mainline DHT is IPv4, and a node can carry only one ID), else the agreed
    /// IPv6 address.
    fn preferred_external_ip(&self) -> Option<IpAddr> {
        self.external_v4.or(self.external_v6)
    }

    /// Time for a `find_node` toward our own ID: right after an ID change, else periodically
    /// (BEP-5 bucket refresh; sooner while no external address is agreed, because those
    /// lookups query routing-table nodes, whose answers are the only external-address votes).
    /// Never from an empty table: the daemon re-bootstraps that.
    fn self_refresh_wanted(&self, now: Instant) -> bool {
        if self.routing_table_size() == 0 {
            return false;
        }
        let interval = if self.preferred_external_ip().is_some() {
            SELF_REFRESH_INTERVAL
        } else {
            SELF_REFRESH_INTERVAL_UNSETTLED
        };
        self.self_refresh_due || now.saturating_duration_since(self.last_self_refresh) >= interval
    }

    fn closest_nodes(&self, target: &[u8; 20], limit: usize) -> Vec<NodeEntry> {
        let mut all: Vec<NodeEntry> = self
            .buckets
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect();
        all.sort_by_key(|n| xor_distance(&n.id, target));
        all.truncate(limit);
        all
    }

    /// Select up to `k` closest IPv4 nodes and/or up to `k` closest IPv6 nodes independently
    /// (BEP-32) so IPv6 Sybils closer to `target` can NEVER eclipse IPv4 `nodes` referrals.
    fn closest_nodes_by_family(
        &self,
        target: &[u8; 20],
        want_v4: bool,
        want_v6: bool,
        k: usize,
    ) -> (Vec<NodeEntry>, Vec<NodeEntry>) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for bucket in &self.buckets {
            for n in bucket {
                let canon = crate::udp_mux::canonicalize_udp_addr(n.addr);
                if canon.is_ipv4() {
                    if want_v4 {
                        v4.push(n.clone());
                    }
                } else if want_v6 {
                    v6.push(n.clone());
                }
            }
        }
        if want_v4 {
            v4.sort_by_key(|n| xor_distance(&n.id, target));
            v4.truncate(k);
        }
        if want_v6 {
            v6.sort_by_key(|n| xor_distance(&n.id, target));
            v6.truncate(k);
        }
        (v4, v6)
    }

    fn routing_table_size(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    fn maybe_rotate_tokens(&mut self) {
        if self.token_rotated_at.elapsed() >= Duration::from_secs(300) {
            self.token_secret_prev = self.token_secret_cur;
            self.token_secret_cur = rand::random();
            self.token_rotated_at = Instant::now();
        }
    }

    fn issue_token(&mut self, ip: IpAddr) -> Vec<u8> {
        self.maybe_rotate_tokens();
        compute_token(ip, &self.token_secret_cur)
    }

    fn verify_token(&mut self, ip: IpAddr, token: &[u8]) -> bool {
        self.maybe_rotate_tokens();
        token == compute_token(ip, &self.token_secret_cur).as_slice()
            || token == compute_token(ip, &self.token_secret_prev).as_slice()
    }

    #[allow(clippy::too_many_arguments)]
    fn store_mutable_item(
        &mut self,
        from_ip: IpAddr,
        target: [u8; 20],
        public_key: [u8; 32],
        salt: Vec<u8>,
        seq: i64,
        cas: Option<i64>,
        value_bencode: Vec<u8>,
        signature: [u8; 64],
    ) -> std::result::Result<(), (i64, &'static str)> {
        let owner_ip = crate::webseed::normalize_rate_limit_ip(from_ip);
        let is_update = self.mutable_items.contains_key(&target);
        if let Some(existing) = self.mutable_items.get(&target) {
            if let Some(expected_cas) = cas {
                if existing.seq != expected_cas {
                    return Err((301, "CAS mismatch"));
                }
            }
            if seq < existing.seq {
                return Err((302, "sequence number less than current"));
            }
        }
        if !is_update && !from_ip.is_loopback() {
            let same_owner = self
                .mutable_items
                .values()
                .filter(|it| {
                    it.owner_ip == owner_ip && it.stored_at.elapsed() < Duration::from_secs(7200)
                })
                .count();
            if same_owner >= MAX_MUTABLE_ITEMS_PER_IP {
                return Err((202, "per-IP mutable item quota exceeded"));
            }
        }
        if self.mutable_items.len() >= MAX_STORED_MUTABLE_ITEMS && !is_update {
            self.mutable_items
                .retain(|_, it| it.stored_at.elapsed() < Duration::from_secs(7200));
            if self.mutable_items.len() >= MAX_STORED_MUTABLE_ITEMS {
                if let Some(oldest) = self
                    .mutable_items
                    .iter()
                    .min_by_key(|(_, it)| it.stored_at)
                    .map(|(k, _)| *k)
                {
                    self.mutable_items.remove(&oldest);
                }
            }
        }
        self.mutable_items.insert(
            target,
            StoredMutable {
                public_key,
                salt,
                seq,
                value_bencode,
                signature,
                stored_at: Instant::now(),
                owner_ip,
            },
        );
        Ok(())
    }
}

type PendingRpcMap = HashMap<(SocketAddr, Vec<u8>), oneshot::Sender<BValue>>;
const MAX_PENDING_DHT_RPCS: usize = 1024;
const MAX_PINNED_MUTABLE_ITEMS: usize = 512;

struct PendingDhtGuard {
    map: Arc<std::sync::Mutex<PendingRpcMap>>,
    mux: Arc<UdpMux>,
    key: (SocketAddr, Vec<u8>),
}

impl Drop for PendingDhtGuard {
    fn drop(&mut self) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
        self.mux.unregister_dht_pending(self.key.0, &self.key.1);
    }
}

/// Custom BEP-5 + BEP-44 Kademlia Mainline DHT node running over `UdpMux`.
pub struct DhtNode {
    /// Our node ID. Starts random and is replaced by a BEP-42-compliant ID once enough
    /// distinct responders agree on our external address. Only written while `state` is
    /// locked, so code that reads it under the `state` lock sees a consistent routing table.
    id: std::sync::RwLock<[u8; 20]>,
    mux: Arc<UdpMux>,
    state: Arc<Mutex<DhtState>>,
    pending: Arc<std::sync::Mutex<PendingRpcMap>>,
    reply_budget: std::sync::Mutex<ReplyByteBudget>,
    evict_notify: Arc<tokio::sync::Notify>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl DhtNode {
    pub fn start(mux: Arc<UdpMux>, mut dht_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>) -> Arc<Self> {
        let id: [u8; 20] = rand::random();
        let state = Arc::new(Mutex::new(DhtState::new()));
        let pending: Arc<std::sync::Mutex<PendingRpcMap>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));

        let node = Arc::new(Self {
            id: std::sync::RwLock::new(id),
            mux: mux.clone(),
            state: state.clone(),
            pending: pending.clone(),
            reply_budget: std::sync::Mutex::new(ReplyByteBudget::default()),
            evict_notify: Arc::new(tokio::sync::Notify::new()),
            tasks: Mutex::new(Vec::new()),
        });

        // Use Weak<DhtNode> so dropping the last external Arc<DhtNode> breaks the cycle and
        // triggers Drop (aborting the background tasks) even if `shutdown().await` was skipped
        // on error.
        let weak_node = Arc::downgrade(&node);
        let task = tokio::spawn(async move {
            while let Some((from, raw)) = dht_rx.recv().await {
                let Some(node_ref) = weak_node.upgrade() else {
                    break;
                };
                if let Ok(msg) = bencode::decode_lenient(&raw) {
                    node_ref.handle_packet(from, msg).await;
                }
            }
        });
        // Eviction pings, postponed node-ID changes and self-refresh lookups run on their own
        // task so they never delay the lookup (or the packet loop) that triggered them.
        let weak_maint = Arc::downgrade(&node);
        let notify = node.evict_notify.clone();
        let maint = tokio::spawn(async move {
            loop {
                let _ = tokio::time::timeout(Duration::from_secs(30), notify.notified()).await;
                let Some(node_ref) = weak_maint.upgrade() else {
                    break;
                };
                node_ref.maintenance_tick().await;
            }
        });
        if let Ok(mut guard) = node.tasks.try_lock() {
            guard.push(task);
            guard.push(maint);
        }
        node
    }

    pub fn node_id(&self) -> [u8; 20] {
        self.id()
    }

    fn id(&self) -> [u8; 20] {
        *self.id.read().unwrap_or_else(|e| e.into_inner())
    }

    /// The external address enough distinct DHT responders agree we have (BEP-42 `ip`), if any.
    pub async fn external_ip(&self) -> Option<IpAddr> {
        self.state.lock().await.preferred_external_ip()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.mux.local_addr()
    }

    pub async fn routing_table_size(&self) -> usize {
        self.state.lock().await.routing_table_size()
    }

    /// Bootstrap the routing table from operator-configured seed nodes. Their IPv4 /24s (IPv6
    /// /48s) are remembered as trusted networks for `select_announce_targets`.
    pub async fn bootstrap(&self, seeds: &[SocketAddr]) -> usize {
        {
            let mut st = self.state.lock().await;
            for seed in seeds {
                if st.configured_bootstrap_prefixes.len() >= MAX_CONFIGURED_BOOTSTRAP_PREFIXES {
                    break;
                }
                if let Some(prefix) = capped_prefix(seed.ip()) {
                    st.configured_bootstrap_prefixes.insert(prefix);
                }
            }
        }
        self.bootstrap_from(seeds).await
    }

    async fn bootstrap_from(&self, seeds: &[SocketAddr]) -> usize {
        let own = self.id();
        let futs = seeds
            .iter()
            .map(|&seed| async move { (seed, self.rpc_find_node(seed, own).await) });
        // Per-responder caps apply exactly as inside a lookup: one seed cannot flood it.
        let referred: Vec<(SocketAddr, Referrals)> = futures_util::future::join_all(futs)
            .await
            .into_iter()
            .filter_map(|(seed, res)| res.ok().map(|referrals| (seed, referrals)))
            .collect();
        // Up to 2 rounds of find_node toward our own ID to verify and populate nearby buckets.
        self.iterative_find_nodes(self.id(), 2, referred, seeds)
            .await;
        // The nodes that answered so far have earned routing-table slots but have not voted on
        // our external address yet (first answers never count): let the maintenance task run a
        // table-seeded refresh soon, whose answers do.
        {
            let mut st = self.state.lock().await;
            if st.preferred_external_ip().is_none() {
                st.self_refresh_due = true;
            }
        }
        self.routing_table_size().await
    }

    fn want_arg(&self) -> BValue {
        if self.mux.is_dual_stack() {
            BValue::List(vec![BValue::str("n4"), BValue::str("n6")])
        } else if self.mux.local_addr().is_ipv6() {
            BValue::List(vec![BValue::str("n6")])
        } else {
            BValue::List(vec![BValue::str("n4")])
        }
    }

    fn parse_referral_nodes(&self, r: &BValue) -> Vec<([u8; 20], SocketAddr)> {
        let reachable = |addr: SocketAddr| {
            self.mux.is_dual_stack() || addr.is_ipv4() == self.mux.local_addr().is_ipv4()
        };
        let mut out = Vec::new();
        if self.mux.is_dual_stack() || self.mux.local_addr().is_ipv4() {
            if let Some(nodes_raw) = r.dict_get(b"nodes").and_then(BValue::as_bytes) {
                out.extend(
                    parse_compact_nodes(nodes_raw)
                        .into_iter()
                        .filter(|(_, addr)| reachable(*addr))
                        .take(16),
                );
            }
        }
        if self.mux.local_addr().is_ipv6() {
            if let Some(nodes6_raw) = r.dict_get(b"nodes6").and_then(BValue::as_bytes) {
                out.extend(
                    parse_compact_nodes6(nodes6_raw)
                        .into_iter()
                        .filter(|(_, addr)| reachable(*addr))
                        .take(16),
                );
            }
        }
        out
    }

    /// Resolve DNS bootstrap hostnames (e.g. `DEFAULT_DHT_BOOTSTRAP`) in parallel and bootstrap,
    /// matching our bound socket address family (including BOTH IPv6 and IPv4 addresses on
    /// dual-stack wildcard `[::]` so hosts without external IPv6 routing still bootstrap via IPv4).
    pub async fn bootstrap_hosts(&self, hosts: &[&str]) -> usize {
        let local = self.mux.local_addr();
        let is_v6 = local.is_ipv6();
        let is_dual_wildcard = self.mux.is_dual_stack();
        let futs = hosts.iter().map(|&host| async move {
            let mut picked = Vec::new();
            let Ok(Ok(iter)) =
                tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host(host)).await
            else {
                return picked;
            };
            let addrs: Vec<SocketAddr> = iter.collect();
            if is_v6 {
                if let Some(v6) = addrs.iter().copied().find(SocketAddr::is_ipv6) {
                    picked.push(crate::udp_mux::canonicalize_udp_addr(v6));
                }
                if is_dual_wildcard {
                    if let Some(v4) = addrs.iter().copied().find(SocketAddr::is_ipv4) {
                        let c = crate::udp_mux::canonicalize_udp_addr(v4);
                        if !picked.contains(&c) {
                            picked.push(c);
                        }
                    }
                }
            } else if let Some(v4) = addrs.into_iter().find(SocketAddr::is_ipv4) {
                picked.push(crate::udp_mux::canonicalize_udp_addr(v4));
            }
            picked
        });
        let addrs: Vec<SocketAddr> = futures_util::future::join_all(futs)
            .await
            .into_iter()
            .flatten()
            .collect();
        // Public routers are not operator-configured networks (see `bootstrap`).
        self.bootstrap_from(&addrs).await
    }

    /// BEP-5 `get_peers`: iteratively discover peers for `info_hash`.
    pub async fn get_peers(&self, info_hash: [u8; 20]) -> Vec<SocketAddr> {
        let (peers, _) = self.lookup_peers_internal(info_hash).await;
        peers
    }

    /// BEP-5 `announce_peer`: announce our listen port to the `k` closest DHT nodes in parallel.
    pub async fn announce_peer(&self, info_hash: [u8; 20], port: u16) -> usize {
        let (_, announced) = self.get_and_announce_peers(info_hash, port).await;
        announced
    }

    /// Combined BEP-5 `get_peers` + `announce_peer` in a single iterative DHT lookup, halving
    /// lookup latency and UDP traffic during periodic swarm refreshes.
    pub async fn get_and_announce_peers(
        &self,
        info_hash: [u8; 20],
        port: u16,
    ) -> (Vec<SocketAddr>, usize) {
        let (peers, closest_tokens) = self.lookup_peers_internal(info_hash).await;
        let futs = closest_tokens
            .into_iter()
            .take(K_BUCKET_SIZE)
            .map(|(addr, token)| {
                let mut a = BTreeMap::new();
                a.insert(b"id".to_vec(), BValue::Bytes(self.id().to_vec()));
                a.insert(b"implied_port".to_vec(), BValue::Int(0));
                a.insert(b"info_hash".to_vec(), BValue::Bytes(info_hash.to_vec()));
                a.insert(b"port".to_vec(), BValue::Int(port as i64));
                a.insert(b"token".to_vec(), BValue::Bytes(token));
                async move { self.send_query(addr, "announce_peer", a).await.is_ok() }
            });
        let announced = futures_util::future::join_all(futs)
            .await
            .into_iter()
            .filter(|&ok| ok)
            .count();
        (peers, announced)
    }

    /// BEP-44 keyless `put`: verify a pre-signed `Bep44Envelope` locally and store/refresh it
    /// on the `k` closest DHT nodes.
    pub async fn put_mutable(&self, envelope: &Bep44Envelope) -> Result<usize> {
        let (pk, salt, val_bytes) = envelope.verify()?;
        let val_bencode = bencode::decode_lenient(&val_bytes)?;
        let target = bep44_target(&pk, &salt);
        let sig_bytes = crate::manifest::parse_hex_64(&envelope.signature_hex)?;

        // Store locally in the isolated `pinned_mutable_items` table (enforcing monotonic `seq`
        // and bounded capacity) so external DHT `put`s can never evict our published records.
        {
            let mut st = self.state.lock().await;
            let should_store = st
                .pinned_mutable_items
                .get(&target)
                .is_none_or(|prev| envelope.seq >= prev.seq);
            if should_store {
                if st.pinned_mutable_items.len() >= MAX_PINNED_MUTABLE_ITEMS
                    && !st.pinned_mutable_items.contains_key(&target)
                {
                    if let Some(oldest) = st
                        .pinned_mutable_items
                        .iter()
                        .min_by_key(|(_, it)| it.stored_at)
                        .map(|(k, _)| *k)
                    {
                        st.pinned_mutable_items.remove(&oldest);
                    }
                }
                st.pinned_mutable_items.insert(
                    target,
                    StoredMutable {
                        public_key: pk,
                        salt: salt.clone(),
                        seq: envelope.seq,
                        value_bencode: val_bytes.clone(),
                        signature: sig_bytes,
                        stored_at: Instant::now(),
                        owner_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    },
                );
            }
        }

        let (_, tokens) = self.lookup_mutable_internal(target, &pk, &salt).await;
        let futs = tokens.into_iter().take(K_BUCKET_SIZE).map(|(addr, token)| {
            let mut a = BTreeMap::new();
            a.insert(b"id".to_vec(), BValue::Bytes(self.id().to_vec()));
            a.insert(b"k".to_vec(), BValue::Bytes(pk.to_vec()));
            if !salt.is_empty() {
                a.insert(b"salt".to_vec(), BValue::Bytes(salt.clone()));
            }
            a.insert(b"seq".to_vec(), BValue::Int(envelope.seq));
            a.insert(b"sig".to_vec(), BValue::Bytes(sig_bytes.to_vec()));
            a.insert(b"token".to_vec(), BValue::Bytes(token));
            a.insert(b"v".to_vec(), val_bencode.clone());
            async move { self.send_query(addr, "put", a).await.is_ok() }
        });
        let stored_count = futures_util::future::join_all(futs)
            .await
            .into_iter()
            .filter(|&ok| ok)
            .count();
        Ok(stored_count)
    }

    /// BEP-44 `get`: fetch and strictly Ed25519-verify the newest mutable item for `(pk, salt)`.
    pub async fn get_mutable(
        &self,
        public_key: &[u8; 32],
        salt: &[u8],
    ) -> Result<Option<Bep44Envelope>> {
        let target = bep44_target(public_key, salt);
        let (best, _) = self.lookup_mutable_internal(target, public_key, salt).await;
        Ok(best)
    }

    /// Resolve a `pipe-bt-v1` canonical key (e.g. `pipe:acme/coder:latest` or `hf:qwen/tiny`)
    /// directly from Mainline DHT using pinned Ed25519 witness public keys — zero DNS/HTTP.
    pub async fn resolve_pointer(
        &self,
        canonical_key: &str,
        trusted_witness_keys: &[String],
    ) -> Result<Option<(Bep44Pointer, Bep44Envelope, String)>> {
        let salt = bep44_salt(canonical_key);
        let revoked = crate::manifest::revoked_witness_keys();
        let mut seen = HashSet::new();
        let mut best: Option<(Bep44Pointer, Bep44Envelope, String)> = None;
        for pk_hex in trusted_witness_keys {
            let pk_norm = pk_hex.trim().to_ascii_lowercase();
            if revoked.contains(&pk_norm) || !seen.insert(pk_norm.clone()) {
                continue;
            }
            let Ok(pk) = parse_hex_32(&pk_norm) else {
                continue;
            };
            if let Ok(Some(env)) = self.get_mutable(&pk, &salt).await {
                if let Ok((_, _, val_bytes)) = env.verify() {
                    if let Ok(ptr) = Bep44Pointer::decode_bencode(&val_bytes) {
                        let replace = best.as_ref().is_none_or(|(prev_ptr, prev_env, prev_pk)| {
                            if prev_pk == &pk_norm {
                                env.seq > prev_env.seq
                            } else {
                                (ptr.timestamp, env.seq) > (prev_ptr.timestamp, prev_env.seq)
                            }
                        });
                        if replace {
                            best = Some((ptr, env, pk_norm));
                        }
                    }
                }
            }
        }
        Ok(best)
    }

    /// Drive one iterative lookup through `LookupState` (see there for the hardening rules).
    /// `on_reply(addr, responder_id, id_ok, r)` is called for every well-formed response;
    /// `id_ok` is false when the responder answered under a different ID than the one it was
    /// referred with, in which case its referrals are discarded here and the caller must not
    /// treat it as a close node (self-verifying payloads such as signed BEP-44 items may
    /// still be used). `referred` holds referrals obtained before the lookup, per referrer.
    #[allow(clippy::too_many_arguments)]
    async fn run_lookup<F>(
        &self,
        target: [u8; 20],
        method: &str,
        target_key: &[u8],
        referred: Vec<(SocketAddr, Referrals)>,
        already_queried: &[SocketAddr],
        max_queries: usize,
        mut on_reply: F,
    ) where
        F: FnMut(SocketAddr, [u8; 20], bool, &BValue),
    {
        let mut lookup = LookupState::new(target, self.id(), max_queries);
        for &addr in already_queried {
            lookup.mark_queried(addr);
        }
        // Routing-table seeds first: they answered us before, referrals have proven nothing.
        let seeds = self
            .state
            .lock()
            .await
            .lookup_seeds(&target, K_BUCKET_SIZE * 2);
        for n in seeds {
            lookup.admit(n.id, n.addr);
        }
        for (referrer, referrals) in referred {
            lookup.add_referrals(referrer, referrals);
        }
        let deadline = Instant::now() + LOOKUP_DEADLINE;
        while Instant::now() < deadline {
            let batch = lookup.next_batch(LOOKUP_ALPHA);
            if batch.is_empty() {
                break;
            }
            let futs = batch.into_iter().map(|(addr, _)| {
                let mut a = BTreeMap::new();
                a.insert(b"id".to_vec(), BValue::Bytes(self.id().to_vec()));
                a.insert(target_key.to_vec(), BValue::Bytes(target.to_vec()));
                a.insert(b"want".to_vec(), self.want_arg());
                async move { (addr, self.send_query(addr, method, a).await) }
            });
            for (addr, res) in futures_util::future::join_all(futs).await {
                let Some(r) = res.as_ref().ok().and_then(|resp| resp.dict_get(b"r")) else {
                    lookup.on_failure(addr);
                    continue;
                };
                let responder_id = r
                    .dict_get(b"id")
                    .and_then(BValue::as_bytes)
                    .and_then(|b| <[u8; 20]>::try_from(b).ok());
                let id_ok = lookup.on_response(addr, responder_id);
                if let Some(rid) = responder_id {
                    on_reply(addr, rid, id_ok, r);
                }
                if !id_ok {
                    continue;
                }
                let referrals: Vec<([u8; 20], SocketAddr)> = self
                    .parse_referral_nodes(r)
                    .into_iter()
                    .filter(|(_, naddr)| is_allowed_dht_referral(addr, *naddr))
                    .collect();
                lookup.add_referrals(addr, referrals);
            }
        }
    }

    async fn lookup_peers_internal(
        &self,
        info_hash: [u8; 20],
    ) -> (Vec<SocketAddr>, Vec<(SocketAddr, Vec<u8>)>) {
        let mut peers: HashSet<SocketAddr> = HashSet::new();
        let mut tokens: Vec<([u8; 20], SocketAddr, Vec<u8>)> = Vec::new();
        self.run_lookup(
            info_hash,
            "get_peers",
            b"info_hash",
            Vec::new(),
            &[],
            MAX_LOOKUP_QUERIES,
            |addr, nid, id_ok, r| {
                if !id_ok {
                    return;
                }
                if let Some(tok) = r.dict_get(b"token").and_then(BValue::as_bytes) {
                    tokens.push((nid, addr, tok.to_vec()));
                }
                if let Some(values) = r.dict_get(b"values").and_then(BValue::as_list) {
                    const MAX_PEERS_PER_RESPONDER: usize = 16;
                    let mut from_this_responder = 0usize;
                    let mut seen_resp_ips: HashSet<IpAddr> = HashSet::new();
                    'vals: for v in values.iter().take(64) {
                        if let Some(raw) = v.as_bytes() {
                            let parsed_peers = if raw.len() == 18 {
                                crate::tracker::parse_compact_peers_v6(raw)
                            } else {
                                crate::tracker::parse_compact_peers_v4(raw)
                            };
                            for p in parsed_peers
                                .into_iter()
                                .map(crate::udp_mux::canonicalize_udp_addr)
                            {
                                if !is_allowed_dht_referral(addr, p) {
                                    continue;
                                }
                                if !p.ip().is_loopback()
                                    && !seen_resp_ips
                                        .insert(crate::webseed::normalize_rate_limit_ip(p.ip()))
                                {
                                    continue;
                                }
                                if peers.insert(p) {
                                    from_this_responder += 1;
                                    if from_this_responder >= MAX_PEERS_PER_RESPONDER {
                                        break 'vals;
                                    }
                                }
                            }
                        }
                    }
                }
            },
        )
        .await;
        let configured = self.configured_bootstrap_prefixes().await;
        let targets = select_announce_targets(tokens, &info_hash, K_BUCKET_SIZE, &configured);
        (peers.into_iter().collect(), targets)
    }

    async fn configured_bootstrap_prefixes(&self) -> HashSet<IpAddr> {
        self.state
            .lock()
            .await
            .configured_bootstrap_prefixes
            .clone()
    }

    async fn lookup_mutable_internal(
        &self,
        target: [u8; 20],
        expected_pk: &[u8; 32],
        expected_salt: &[u8],
    ) -> (Option<Bep44Envelope>, Vec<(SocketAddr, Vec<u8>)>) {
        // Check local pinned & external stores first (preferring higher seq)
        let mut best: Option<Bep44Envelope> = {
            let st = self.state.lock().await;
            let mut chosen: Option<&StoredMutable> = None;
            for candidate in [
                st.pinned_mutable_items.get(&target),
                st.mutable_items.get(&target),
            ]
            .into_iter()
            .flatten()
            {
                if candidate.public_key == *expected_pk
                    && candidate.salt == expected_salt
                    && chosen.is_none_or(|prev| candidate.seq > prev.seq)
                {
                    chosen = Some(candidate);
                }
            }
            chosen.map(|item| Bep44Envelope {
                public_key_hex: hex::encode(item.public_key),
                salt_hex: hex::encode(&item.salt),
                seq: item.seq,
                value_bencode_hex: hex::encode(&item.value_bencode),
                signature_hex: hex::encode(item.signature),
            })
        };

        let mut tokens: Vec<([u8; 20], SocketAddr, Vec<u8>)> = Vec::new();
        self.run_lookup(
            target,
            "get",
            b"target",
            Vec::new(),
            &[],
            MAX_LOOKUP_QUERIES,
            |addr, nid, id_ok, r| {
                if id_ok {
                    if let Some(tok) = r.dict_get(b"token").and_then(BValue::as_bytes) {
                        tokens.push((nid, addr, tok.to_vec()));
                    }
                }
                // A signed item verifies itself, whoever handed it to us.
                if let (Some(k), Some(seq), Some(sig), Some(v)) = (
                    r.dict_get(b"k").and_then(BValue::as_bytes),
                    r.dict_get(b"seq").and_then(BValue::as_int),
                    r.dict_get(b"sig").and_then(BValue::as_bytes),
                    r.dict_get(b"v"),
                ) {
                    if k == expected_pk.as_slice() && sig.len() == 64 {
                        let v_enc = bencode::encode(v);
                        let env = Bep44Envelope {
                            public_key_hex: hex::encode(k),
                            salt_hex: hex::encode(expected_salt),
                            seq,
                            value_bencode_hex: hex::encode(&v_enc),
                            signature_hex: hex::encode(sig),
                        };
                        if env.verify().is_ok()
                            && best.as_ref().is_none_or(|prev| env.seq > prev.seq)
                        {
                            best = Some(env);
                        }
                    }
                }
            },
        )
        .await;
        let configured = self.configured_bootstrap_prefixes().await;
        let targets = select_announce_targets(tokens, &target, K_BUCKET_SIZE, &configured);
        (best, targets)
    }

    /// `find_node` toward `target` for at most `rounds` rounds of `LOOKUP_ALPHA` queries.
    /// Nodes enter the routing table only by answering (see `send_query`).
    async fn iterative_find_nodes(
        &self,
        target: [u8; 20],
        rounds: usize,
        referred: Vec<(SocketAddr, Referrals)>,
        already_queried: &[SocketAddr],
    ) {
        self.run_lookup(
            target,
            "find_node",
            b"target",
            referred,
            already_queried,
            rounds * LOOKUP_ALPHA,
            |_, _, _, _| {},
        )
        .await;
    }

    /// Query `addr` for nodes close to `target`. Only `addr` itself can enter the routing table
    /// (by answering, see `send_query`); returned referrals are NOT blindly inserted into
    /// K-buckets so a single malicious responder cannot poison the routing table with bogus nodes.
    async fn rpc_find_node(
        &self,
        addr: SocketAddr,
        target: [u8; 20],
    ) -> Result<Vec<([u8; 20], SocketAddr)>> {
        let mut a = BTreeMap::new();
        a.insert(b"id".to_vec(), BValue::Bytes(self.id().to_vec()));
        a.insert(b"target".to_vec(), BValue::Bytes(target.to_vec()));
        a.insert(b"want".to_vec(), self.want_arg());
        let resp = self.send_query(addr, "find_node", a).await?;
        let mut referrals = Vec::new();
        if let Some(r) = resp.dict_get(b"r") {
            for (nid, naddr) in self.parse_referral_nodes(r) {
                if is_allowed_dht_referral(addr, naddr) {
                    referrals.push((nid, naddr));
                }
            }
        }
        Ok(referrals)
    }

    /// Liveness probe used before a contended routing-table slot changes hands.
    async fn ping(&self, addr: SocketAddr, expected_id: [u8; 20]) -> bool {
        let mut a = BTreeMap::new();
        a.insert(b"id".to_vec(), BValue::Bytes(self.id().to_vec()));
        match self.send_query(addr, "ping", a).await {
            Ok(reply) => {
                reply
                    .dict_get(b"r")
                    .and_then(|r| r.dict_get(b"id"))
                    .and_then(BValue::as_bytes)
                    == Some(expected_id.as_slice())
            }
            Err(_) => false,
        }
    }

    /// Standard Kademlia replacement: ping the incumbent of each contended slot (twice, so a
    /// single lost datagram never evicts a healthy node) and hand the slot to the newcomer
    /// only if the incumbent stays silent.
    async fn process_pending_evictions(&self) {
        let batch: Vec<PendingEviction> = {
            let mut st = self.state.lock().await;
            let n = st.pending_evictions.len().min(EVICTION_PINGS_PER_BATCH);
            st.pending_evictions.drain(..n).collect()
        };
        let more = batch.len() == EVICTION_PINGS_PER_BATCH;
        let futs = batch.into_iter().map(|ev| async move {
            let alive = self.ping(ev.stale_addr, ev.stale_id).await
                || self.ping(ev.stale_addr, ev.stale_id).await;
            if !alive {
                let mut st = self.state.lock().await;
                let self_id = self.id();
                st.apply_eviction(&self_id, &ev);
            }
        });
        futures_util::future::join_all(futs).await;
        if more {
            self.evict_notify.notify_one();
        }
    }

    /// One pass of the maintenance task: eviction pings, a node-ID change that had to wait for
    /// `NODE_ID_CHANGE_MIN_INTERVAL`, and the self-refresh lookup when one is due.
    async fn maintenance_tick(&self) {
        self.process_pending_evictions().await;
        let refresh = {
            let mut st = self.state.lock().await;
            self.adopt_bep42_node_id(&mut st);
            st.self_refresh_wanted(Instant::now())
        };
        if refresh {
            self.refresh_own_neighbourhood().await;
        }
    }

    /// `find_node` toward our own ID, seeded from the routing table: refills the buckets
    /// around a new ID after `rebucket`, refreshes the table, and - since it queries nodes
    /// that have answered us before - collects external-address votes.
    async fn refresh_own_neighbourhood(&self) {
        {
            let mut st = self.state.lock().await;
            st.self_refresh_due = false;
            st.last_self_refresh = Instant::now();
        }
        self.iterative_find_nodes(self.id(), SELF_REFRESH_ROUNDS, Vec::new(), &[])
            .await;
    }

    /// Book-keeping for a response that matched a transaction we sent to `from` (the only
    /// event that proves `from` is a reachable DHT node under the ID it reports):
    /// routing-table admission, the BEP-42 external-address vote, and adopting a compliant
    /// node ID once (or whenever, rate permitting) the agreed address says ours is not.
    ///
    /// Only a node that already held a routing-table entry under the same ID at the same
    /// endpoint - i.e. one that had answered us before and earned a slot - votes. A node we
    /// were referred to moments ago (by anybody, possibly by the attacker that runs it) has
    /// proven nothing yet, and its first answer only makes it a routing-table candidate.
    async fn note_verified_reply(&self, from: SocketAddr, reply: &BValue) {
        let responder_id = reply
            .dict_get(b"r")
            .and_then(|r| r.dict_get(b"id"))
            .and_then(BValue::as_bytes)
            .and_then(|b| <[u8; 20]>::try_from(b).ok());
        let claimed_ip = reply
            .dict_get(b"ip")
            .and_then(BValue::as_bytes)
            .and_then(parse_compact_ip);
        let from = crate::udp_mux::canonicalize_udp_addr(from);
        let mut wake_maintenance = false;
        {
            let mut st = self.state.lock().await;
            let self_id = self.id();
            if let Some(rid) = responder_id {
                let known_voter = st.has_node(&rid, from);
                if let InsertOutcome::NeedsPing(ev) = st.insert_node(&self_id, rid, from) {
                    wake_maintenance = st.queue_eviction(ev);
                }
                if let Some(ip) = claimed_ip.filter(|_| known_voter) {
                    st.note_external_ip_vote(from, ip, Instant::now());
                }
            }
            // Checked on every verified reply (and every maintenance tick), not only when the
            // agreed address changes: a change that had to wait for the minimum interval
            // must still happen once the interval is over.
            if self.adopt_bep42_node_id(&mut st) {
                wake_maintenance = true;
            }
        }
        if wake_maintenance {
            self.evict_notify.notify_one();
        }
    }

    /// Switch to a BEP-42-compliant node ID for our agreed external address (IPv4 preferred,
    /// see `preferred_external_ip`). A no-op when the current ID already complies, or until
    /// `NODE_ID_CHANGE_MIN_INTERVAL` has passed since the previous change. Every change
    /// re-files the routing table and schedules a self-refresh lookup to refill it. Returns
    /// true when the ID changed.
    fn adopt_bep42_node_id(&self, st: &mut DhtState) -> bool {
        let Some(ip) = st.preferred_external_ip() else {
            return false;
        };
        let current = self.id();
        let now = Instant::now();
        if bep42_node_id_matches_ip(&current, ip)
            || st.node_id_change_not_before.is_some_and(|t| now < t)
        {
            return false;
        }
        let new_id = bep42_node_id_for_ip(ip, rand::random());
        st.rebucket(&new_id);
        st.node_id_change_not_before = Some(now + NODE_ID_CHANGE_MIN_INTERVAL);
        st.self_refresh_due = true;
        *self.id.write().unwrap_or_else(|e| e.into_inner()) = new_id;
        true
    }

    async fn send_query(
        &self,
        target: SocketAddr,
        method: &str,
        args: BTreeMap<Vec<u8>, BValue>,
    ) -> Result<BValue> {
        let target = crate::udp_mux::canonicalize_udp_addr(target);
        let tid_arr: [u8; 4] = rand::random();
        let tid = tid_arr.to_vec();
        let mut msg = BTreeMap::new();
        msg.insert(b"a".to_vec(), BValue::Dict(args));
        msg.insert(b"q".to_vec(), BValue::str(method));
        msg.insert(b"t".to_vec(), BValue::Bytes(tid.clone()));
        msg.insert(b"y".to_vec(), BValue::str("q"));
        let wire = bencode::encode(&BValue::Dict(msg));

        let (tx, rx) = oneshot::channel();
        let key = (target, tid);
        {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_PENDING_DHT_RPCS {
                map.retain(|_, sender| !sender.is_closed());
                if map.len() >= MAX_PENDING_DHT_RPCS {
                    return Err(BtError::Dht("too many pending DHT RPCs".into()));
                }
            }
            map.insert(key.clone(), tx);
        }
        self.mux.register_dht_pending(target, &key.1);
        let _guard = PendingDhtGuard {
            map: self.pending.clone(),
            mux: self.mux.clone(),
            key,
        };
        self.mux.send_to(&wire, target).await?;
        match tokio::time::timeout(RPC_TIMEOUT, rx).await {
            Ok(Ok(reply)) => {
                if reply.dict_get(b"y").and_then(BValue::as_str) != Some("r") {
                    return Err(BtError::Dht(format!(
                        "DHT {method} to {target} returned KRPC error"
                    )));
                }
                self.note_verified_reply(target, &reply).await;
                Ok(reply)
            }
            Ok(Err(_)) => Err(BtError::Dht("DHT RPC channel closed".into())),
            Err(_) => {
                self.state.lock().await.note_query_failed(target);
                Err(BtError::Dht(format!("DHT {method} to {target} timed out")))
            }
        }
    }

    async fn handle_packet(&self, from: SocketAddr, msg: BValue) {
        let Some(y) = msg.dict_get(b"y").and_then(BValue::as_str) else {
            return;
        };
        let Some(tid) = msg.dict_get(b"t").and_then(BValue::as_bytes) else {
            return;
        };
        if tid.is_empty() || tid.len() > MAX_TID_LEN {
            return;
        }
        match y {
            "r" | "e" => {
                let sender = self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&(from, tid.to_vec()));
                if let Some(tx) = sender {
                    let _ = tx.send(msg);
                }
            }
            "q" => {
                let q = msg.dict_get(b"q").and_then(BValue::as_str).unwrap_or("");
                let amplifying = matches!(q, "get" | "get_peers" | "find_node");
                let allowed = self
                    .state
                    .lock()
                    .await
                    .allow_query_from(from.ip(), amplifying);
                if !allowed {
                    return;
                }
                self.handle_query(from, tid.to_vec(), &msg).await;
            }
            _ => {}
        }
    }

    async fn handle_query(&self, from: SocketAddr, tid: Vec<u8>, msg: &BValue) {
        let Some(q) = msg.dict_get(b"q").and_then(BValue::as_str) else {
            return;
        };
        let Some(a) = msg.dict_get(b"a") else {
            return;
        };
        // The sender's self-chosen ID is validated for shape only. An inbound query (even one
        // carrying a valid write token, which proves nothing but IP ownership) never puts its
        // sender into the routing table; only answering OUR queries does (see `send_query`).
        if a.dict_get(b"id")
            .and_then(BValue::as_bytes)
            .is_none_or(|b| b.len() != 20)
        {
            return;
        }
        let own_id = self.id();

        match q {
            "ping" => {
                let mut r = BTreeMap::new();
                r.insert(b"id".to_vec(), BValue::Bytes(own_id.to_vec()));
                self.send_response(from, tid, r).await;
            }
            "find_node" => {
                let Some(target) = a
                    .dict_get(b"target")
                    .and_then(BValue::as_bytes)
                    .and_then(|b| <[u8; 20]>::try_from(b).ok())
                else {
                    return;
                };
                let (want_v4, want_v6) = parse_want(a, from);
                let (nodes4, nodes6) = self.state.lock().await.closest_nodes_by_family(
                    &target,
                    want_v4,
                    want_v6,
                    K_BUCKET_SIZE,
                );
                let mut r = BTreeMap::new();
                r.insert(b"id".to_vec(), BValue::Bytes(own_id.to_vec()));
                if want_v4 {
                    r.insert(
                        b"nodes".to_vec(),
                        BValue::Bytes(encode_compact_nodes(&nodes4)),
                    );
                }
                if want_v6 {
                    r.insert(
                        b"nodes6".to_vec(),
                        BValue::Bytes(encode_compact_nodes6(&nodes6)),
                    );
                }
                self.send_response(from, tid, r).await;
            }
            "get_peers" => {
                let Some(info_hash) = a
                    .dict_get(b"info_hash")
                    .and_then(BValue::as_bytes)
                    .and_then(|b| <[u8; 20]>::try_from(b).ok())
                else {
                    return;
                };
                let (want_v4, want_v6) = parse_want(a, from);
                let (token, values, nodes4, nodes6) = {
                    let mut st = self.state.lock().await;
                    let token = st.issue_token(from.ip());
                    let now = Instant::now();
                    let mut v4_vals: Vec<BValue> = Vec::new();
                    let mut v6_vals: Vec<BValue> = Vec::new();
                    if let Some(list) = st.peers.get(&info_hash) {
                        for (addr, ts) in list {
                            if now.duration_since(*ts) >= Duration::from_secs(1800) {
                                continue;
                            }
                            match crate::udp_mux::canonicalize_udp_addr(*addr) {
                                SocketAddr::V4(v4) if want_v4 => {
                                    let mut b = [0u8; 6];
                                    b[..4].copy_from_slice(&v4.ip().octets());
                                    b[4..6].copy_from_slice(&v4.port().to_be_bytes());
                                    v4_vals.push(BValue::Bytes(b.to_vec()));
                                }
                                SocketAddr::V6(v6) if want_v6 => {
                                    let mut b = [0u8; 18];
                                    b[..16].copy_from_slice(&v6.ip().octets());
                                    b[16..18].copy_from_slice(&v6.port().to_be_bytes());
                                    v6_vals.push(BValue::Bytes(b.to_vec()));
                                }
                                _ => {}
                            }
                        }
                    }
                    let values: Vec<BValue> = if want_v4 && want_v6 {
                        let half = MAX_GET_PEERS_VALUES / 2;
                        let take_v4 = v4_vals.len().min(half);
                        let take_v6 = v6_vals.len().min(half);
                        let rem = MAX_GET_PEERS_VALUES - take_v4 - take_v6;
                        let extra_v4 = (v4_vals.len() - take_v4).min(rem);
                        let extra_v6 = (v6_vals.len() - take_v6).min(rem - extra_v4);
                        let mut out = Vec::with_capacity(take_v4 + extra_v4 + take_v6 + extra_v6);
                        out.extend(v4_vals.into_iter().take(take_v4 + extra_v4));
                        out.extend(v6_vals.into_iter().take(take_v6 + extra_v6));
                        out
                    } else if want_v4 {
                        v4_vals.into_iter().take(MAX_GET_PEERS_VALUES).collect()
                    } else {
                        v6_vals.into_iter().take(MAX_GET_PEERS_VALUES).collect()
                    };
                    let node_limit = if values.is_empty() { K_BUCKET_SIZE } else { 4 };
                    let (nodes4, nodes6) =
                        st.closest_nodes_by_family(&info_hash, want_v4, want_v6, node_limit);
                    (token, values, nodes4, nodes6)
                };
                let mut r = BTreeMap::new();
                r.insert(b"id".to_vec(), BValue::Bytes(own_id.to_vec()));
                r.insert(b"token".to_vec(), BValue::Bytes(token));
                if !values.is_empty() {
                    r.insert(b"values".to_vec(), BValue::List(values));
                }
                if want_v4 && !nodes4.is_empty() {
                    r.insert(
                        b"nodes".to_vec(),
                        BValue::Bytes(encode_compact_nodes(&nodes4)),
                    );
                }
                if want_v6 && !nodes6.is_empty() {
                    r.insert(
                        b"nodes6".to_vec(),
                        BValue::Bytes(encode_compact_nodes6(&nodes6)),
                    );
                }
                self.send_response(from, tid, r).await;
            }
            "announce_peer" => {
                let Some(info_hash) = a
                    .dict_get(b"info_hash")
                    .and_then(BValue::as_bytes)
                    .and_then(|b| <[u8; 20]>::try_from(b).ok())
                else {
                    return;
                };
                let Some(token) = a.dict_get(b"token").and_then(BValue::as_bytes) else {
                    return;
                };
                let implied = a
                    .dict_get(b"implied_port")
                    .and_then(BValue::as_int)
                    .unwrap_or(0)
                    != 0;
                let port = if implied {
                    from.port()
                } else {
                    a.dict_get(b"port")
                        .and_then(BValue::as_int)
                        .and_then(|p| u16::try_from(p).ok())
                        .unwrap_or(0)
                };
                if port == 0 {
                    return;
                }
                let ok = {
                    let mut st = self.state.lock().await;
                    if !st.verify_token(from.ip(), token) {
                        false
                    } else {
                        let canon_from = crate::udp_mux::canonicalize_udp_addr(from);
                        // Accept BOTH IPv4 (including IPv4-mapped canonicalized to IPv4) AND
                        // native IPv6 peers under the exact same `/48` per-IP caps.
                        let peer_ip = canon_from.ip();
                        let now = Instant::now();
                        let from_bucket = crate::webseed::normalize_rate_limit_ip(peer_ip);
                        let same_ip_infohashes = if peer_ip.is_loopback() {
                            0
                        } else if let Some(ip_ihs) = st.peer_infohashes_by_ip.get_mut(&from_bucket)
                        {
                            ip_ihs.retain(|_, ts| {
                                now.duration_since(*ts) < Duration::from_secs(1800)
                            });
                            let count = ip_ihs.keys().filter(|ih| **ih != info_hash).count();
                            if ip_ihs.is_empty() {
                                st.peer_infohashes_by_ip.remove(&from_bucket);
                            }
                            count
                        } else {
                            0
                        };
                        if same_ip_infohashes >= MAX_INFOHASHES_PER_IP {
                            false
                        } else {
                            if st.peers.len() >= MAX_STORED_INFOHASHES
                                && !st.peers.contains_key(&info_hash)
                            {
                                let should_sweep = st.last_peer_sweep.is_none_or(|last| {
                                    now.saturating_duration_since(last) >= Duration::from_secs(30)
                                });
                                if should_sweep {
                                    st.last_peer_sweep = Some(now);
                                    let mut removed_ihs: Vec<[u8; 20]> = Vec::new();
                                    st.peers.retain(|ih, list| {
                                        list.retain(|(_, ts)| {
                                            now.duration_since(*ts) < Duration::from_secs(1800)
                                        });
                                        if list.is_empty() {
                                            removed_ihs.push(*ih);
                                            false
                                        } else {
                                            true
                                        }
                                    });
                                    for ih in removed_ihs {
                                        st.peer_last_updated.remove(&ih);
                                    }
                                    // Prune any expired secondary-index entries when doing a table sweep.
                                    let DhtState {
                                        peers,
                                        peer_infohashes_by_ip,
                                        ..
                                    } = &mut *st;
                                    peer_infohashes_by_ip.retain(|_, ihs| {
                                        ihs.retain(|ih, ts| {
                                            now.duration_since(*ts) < Duration::from_secs(1800)
                                                && peers.contains_key(ih)
                                        });
                                        !ihs.is_empty()
                                    });
                                }
                                if st.peers.len() >= MAX_STORED_INFOHASHES {
                                    if let Some(oldest_ih) = st
                                        .peer_last_updated
                                        .iter()
                                        .min_by_key(|(_, ts)| **ts)
                                        .map(|(k, _)| *k)
                                        .or_else(|| st.peers.keys().next().copied())
                                    {
                                        if let Some(evicted_list) = st.peers.remove(&oldest_ih) {
                                            for (addr, _) in evicted_list {
                                                let ip = addr.ip();
                                                if !ip.is_loopback() {
                                                    let b =
                                                        crate::webseed::normalize_rate_limit_ip(ip);
                                                    if let Some(ihs) =
                                                        st.peer_infohashes_by_ip.get_mut(&b)
                                                    {
                                                        ihs.remove(&oldest_ih);
                                                        if ihs.is_empty() {
                                                            st.peer_infohashes_by_ip.remove(&b);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        st.peer_last_updated.remove(&oldest_ih);
                                    }
                                }
                            }
                            let peer_addr = SocketAddr::new(peer_ip, port);
                            let mut evicted_buckets: Vec<IpAddr> = Vec::new();
                            {
                                let list = st.peers.entry(info_hash).or_default();
                                list.retain(|(a, ts)| {
                                    let keep = *a != peer_addr
                                        && now.duration_since(*ts) < Duration::from_secs(1800);
                                    if !keep && !a.ip().is_loopback() {
                                        evicted_buckets
                                            .push(crate::webseed::normalize_rate_limit_ip(a.ip()));
                                    }
                                    keep
                                });
                                if !peer_ip.is_loopback() {
                                    let same_ip_ports = list
                                        .iter()
                                        .filter(|(a, _)| {
                                            crate::webseed::normalize_rate_limit_ip(a.ip())
                                                == from_bucket
                                        })
                                        .count();
                                    if same_ip_ports >= MAX_PEERS_PER_IP_PER_INFOHASH {
                                        if let Some(pos) = list.iter().position(|(a, _)| {
                                            crate::webseed::normalize_rate_limit_ip(a.ip())
                                                == from_bucket
                                        }) {
                                            list.remove(pos);
                                        }
                                    }
                                }
                                if list.len() >= MAX_PEERS_PER_INFOHASH {
                                    let (evicted_addr, _) = list.remove(0);
                                    if !evicted_addr.ip().is_loopback() {
                                        evicted_buckets.push(
                                            crate::webseed::normalize_rate_limit_ip(
                                                evicted_addr.ip(),
                                            ),
                                        );
                                    }
                                }
                                list.push((peer_addr, now));
                            }
                            if !evicted_buckets.is_empty() {
                                let DhtState {
                                    peers,
                                    peer_infohashes_by_ip,
                                    ..
                                } = &mut *st;
                                if let Some(list) = peers.get(&info_hash) {
                                    for b in evicted_buckets {
                                        let still_present = list.iter().any(|(a, _)| {
                                            !a.ip().is_loopback()
                                                && crate::webseed::normalize_rate_limit_ip(a.ip())
                                                    == b
                                        });
                                        if !still_present {
                                            if let Some(ihs) = peer_infohashes_by_ip.get_mut(&b) {
                                                ihs.remove(&info_hash);
                                                if ihs.is_empty() {
                                                    peer_infohashes_by_ip.remove(&b);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            st.peer_last_updated.insert(info_hash, now);
                            if !peer_ip.is_loopback() {
                                st.peer_infohashes_by_ip
                                    .entry(from_bucket)
                                    .or_default()
                                    .insert(info_hash, now);
                            }
                            true
                        }
                    }
                };
                if ok {
                    let mut r = BTreeMap::new();
                    r.insert(b"id".to_vec(), BValue::Bytes(own_id.to_vec()));
                    self.send_response(from, tid, r).await;
                }
            }
            "get" => {
                let Some(target) = a
                    .dict_get(b"target")
                    .and_then(BValue::as_bytes)
                    .and_then(|b| <[u8; 20]>::try_from(b).ok())
                else {
                    return;
                };
                let req_seq = a.dict_get(b"seq").and_then(BValue::as_int);
                let (want_v4, want_v6) = parse_want(a, from);
                let (token, nodes4, nodes6, maybe_item) = {
                    let mut st = self.state.lock().await;
                    let token = st.issue_token(from.ip());
                    let pinned = st.pinned_mutable_items.get(&target).cloned();
                    let ext = st
                        .mutable_items
                        .get(&target)
                        .filter(|it| it.stored_at.elapsed() < Duration::from_secs(7200))
                        .cloned();
                    let item = match (pinned, ext) {
                        (Some(p), Some(e)) => Some(if e.seq > p.seq { e } else { p }),
                        (Some(p), None) => Some(p),
                        (None, Some(e)) => Some(e),
                        (None, None) => None,
                    };
                    // Keep referrals bounded when also returning `v` (matching `get_peers`), while
                    // still returning Kademlia referrals so lookups and `put` updates never hit
                    // stale dead ends on nodes holding older revisions.
                    let include_value = item
                        .as_ref()
                        .is_some_and(|it| req_seq.is_none_or(|s| it.seq > s));
                    let node_limit = if include_value { 4 } else { K_BUCKET_SIZE };
                    let (nodes4, nodes6) =
                        st.closest_nodes_by_family(&target, want_v4, want_v6, node_limit);
                    (token, nodes4, nodes6, item)
                };
                let mut r = BTreeMap::new();
                r.insert(b"id".to_vec(), BValue::Bytes(own_id.to_vec()));
                r.insert(b"token".to_vec(), BValue::Bytes(token));
                if want_v4 && !nodes4.is_empty() {
                    r.insert(
                        b"nodes".to_vec(),
                        BValue::Bytes(encode_compact_nodes(&nodes4)),
                    );
                }
                if want_v6 && !nodes6.is_empty() {
                    r.insert(
                        b"nodes6".to_vec(),
                        BValue::Bytes(encode_compact_nodes6(&nodes6)),
                    );
                }
                if let Some(it) = maybe_item {
                    r.insert(b"k".to_vec(), BValue::Bytes(it.public_key.to_vec()));
                    r.insert(b"seq".to_vec(), BValue::Int(it.seq));
                    r.insert(b"sig".to_vec(), BValue::Bytes(it.signature.to_vec()));
                    if req_seq.is_none_or(|s| it.seq > s) {
                        if let Ok(val) = bencode::decode_lenient(&it.value_bencode) {
                            r.insert(b"v".to_vec(), val);
                        }
                    }
                }
                self.send_response(from, tid, r).await;
            }
            "put" => {
                let Some(token) = a.dict_get(b"token").and_then(BValue::as_bytes) else {
                    return;
                };
                // SECURITY: Verify rotating IP token BEFORE sending errors or running Ed25519
                // verification so spoofed `put` floods trigger 0 bytes reflected and 0 sig CPU.
                {
                    let mut st = self.state.lock().await;
                    if !st.verify_token(from.ip(), token) {
                        return;
                    }
                }
                let Some(k_bytes) = a
                    .dict_get(b"k")
                    .and_then(BValue::as_bytes)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                else {
                    self.send_error(from, tid, 203, "missing 32-byte key").await;
                    return;
                };
                let Some(sig_bytes) = a
                    .dict_get(b"sig")
                    .and_then(BValue::as_bytes)
                    .and_then(|b| <[u8; 64]>::try_from(b).ok())
                else {
                    self.send_error(from, tid, 206, "missing 64-byte signature")
                        .await;
                    return;
                };
                let Some(seq) = a.dict_get(b"seq").and_then(BValue::as_int) else {
                    self.send_error(from, tid, 203, "missing seq").await;
                    return;
                };
                let Some(v) = a.dict_get(b"v") else {
                    self.send_error(from, tid, 203, "missing value").await;
                    return;
                };
                let salt = a
                    .dict_get(b"salt")
                    .and_then(BValue::as_bytes)
                    .unwrap_or(&[])
                    .to_vec();
                if salt.len() > 64 {
                    self.send_error(from, tid, 207, "salt too big").await;
                    return;
                }
                let val_enc = bencode::encode(v);
                if val_enc.len() > BEP44_MAX_VALUE_BYTES {
                    self.send_error(from, tid, 205, "message too big").await;
                    return;
                }
                let Ok(vk) = VerifyingKey::from_bytes(&k_bytes) else {
                    self.send_error(from, tid, 206, "invalid key").await;
                    return;
                };
                let sig = Signature::from_bytes(&sig_bytes);
                let sign_buf = bep44_signable_bytes(&salt, seq, &val_enc);
                if vk.verify_strict(&sign_buf, &sig).is_err() {
                    self.send_error(from, tid, 206, "invalid signature").await;
                    return;
                }
                let cas = a.dict_get(b"cas").and_then(BValue::as_int);
                let target = bep44_target(&k_bytes, &salt);

                let store_res = self.state.lock().await.store_mutable_item(
                    from.ip(),
                    target,
                    k_bytes,
                    salt,
                    seq,
                    cas,
                    val_enc,
                    sig_bytes,
                );
                match store_res {
                    Ok(()) => {
                        let mut r = BTreeMap::new();
                        r.insert(b"id".to_vec(), BValue::Bytes(own_id.to_vec()));
                        self.send_response(from, tid, r).await;
                    }
                    Err((code, text)) => self.send_error(from, tid, code, text).await,
                }
            }
            _ => {}
        }
    }

    async fn send_response(&self, to: SocketAddr, tid: Vec<u8>, r: BTreeMap<Vec<u8>, BValue>) {
        let mut msg = BTreeMap::new();
        // BEP-42: tell the requester which address we see it at, so it can derive a compliant
        // node ID (we learn our own external address the same way).
        msg.insert(b"ip".to_vec(), BValue::Bytes(encode_compact_addr(to)));
        msg.insert(b"r".to_vec(), BValue::Dict(r));
        msg.insert(b"t".to_vec(), BValue::Bytes(tid));
        msg.insert(b"y".to_vec(), BValue::str("r"));
        let wire = bencode::encode(&BValue::Dict(msg));
        if !self
            .reply_budget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow(to.ip(), wire.len(), Instant::now())
        {
            return;
        }
        let _ = self.mux.send_to(&wire, to).await;
    }

    async fn send_error(&self, to: SocketAddr, tid: Vec<u8>, code: i64, text: &str) {
        let mut msg = BTreeMap::new();
        msg.insert(
            b"e".to_vec(),
            BValue::List(vec![BValue::Int(code), BValue::str(text)]),
        );
        msg.insert(b"t".to_vec(), BValue::Bytes(tid));
        msg.insert(b"y".to_vec(), BValue::str("e"));
        let wire = bencode::encode(&BValue::Dict(msg));
        let _ = self.mux.send_to(&wire, to).await;
    }

    pub async fn shutdown(&self) {
        for h in self.tasks.lock().await.drain(..) {
            h.abort();
        }
    }

    pub fn abort_sync(&self) {
        if let Ok(mut guard) = self.tasks.try_lock() {
            for h in guard.drain(..) {
                h.abort();
            }
        }
    }
}

impl Drop for DhtNode {
    fn drop(&mut self) {
        self.abort_sync();
    }
}

/// Parse BEP-32 `want` argument (`["n4"]`, `["n6"]`, or `["n4", "n6"]`), defaulting to the
/// sender's canonical address family when omitted or empty.
fn parse_want(a: &BValue, from: SocketAddr) -> (bool, bool) {
    let canon_from = crate::udp_mux::canonicalize_udp_addr(from);
    if let Some(list) = a.dict_get(b"want").and_then(BValue::as_list) {
        let mut want_v4 = false;
        let mut want_v6 = false;
        for item in list {
            match item.as_bytes() {
                Some(b"n4") => want_v4 = true,
                Some(b"n6") => want_v6 = true,
                _ => {}
            }
        }
        if want_v4 || want_v6 {
            return (want_v4, want_v6);
        }
    }
    (canon_from.is_ipv4(), canon_from.is_ipv6())
}

fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn bucket_index(a: &[u8; 20], b: &[u8; 20]) -> Option<usize> {
    for i in 0..20 {
        let x = a[i] ^ b[i];
        if x != 0 {
            let leading = x.leading_zeros() as usize;
            return Some(159 - (i * 8 + leading));
        }
    }
    None
}

fn compute_token(ip: IpAddr, secret: &[u8; 32]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts 32-byte key");
    mac.update(b"pipe-dht-token-v2\n");
    match ip {
        IpAddr::V4(v4) => mac.update(&v4.octets()),
        IpAddr::V6(v6) => mac.update(&v6.octets()),
    }
    mac.finalize().into_bytes()[..16].to_vec()
}

fn encode_compact_nodes(nodes: &[NodeEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nodes.len() * 26);
    for n in nodes {
        if let SocketAddr::V4(v4) = crate::udp_mux::canonicalize_udp_addr(n.addr) {
            out.extend_from_slice(&n.id);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
    }
    out
}

fn encode_compact_nodes6(nodes: &[NodeEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for n in nodes {
        if let SocketAddr::V6(v6) = crate::udp_mux::canonicalize_udp_addr(n.addr) {
            out.extend_from_slice(&n.id);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out
}

fn parse_compact_nodes(raw: &[u8]) -> Vec<([u8; 20], SocketAddr)> {
    raw.as_chunks::<26>()
        .0
        .iter()
        .filter_map(|c| {
            let id: [u8; 20] = c[0..20].try_into().ok()?;
            let ip = Ipv4Addr::new(c[20], c[21], c[22], c[23]);
            let port = u16::from_be_bytes([c[24], c[25]]);
            (port != 0).then(|| (id, SocketAddr::new(IpAddr::V4(ip), port)))
        })
        .collect()
}

fn parse_compact_nodes6(raw: &[u8]) -> Vec<([u8; 20], SocketAddr)> {
    raw.as_chunks::<38>()
        .0
        .iter()
        .filter_map(|c| {
            let id: [u8; 20] = c[0..20].try_into().ok()?;
            let octets: [u8; 16] = c[20..36].try_into().ok()?;
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([c[36], c[37]]);
            (port != 0).then(|| {
                (
                    id,
                    crate::udp_mux::canonicalize_udp_addr(SocketAddr::new(IpAddr::V6(ip), port)),
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_bytes_are_budgeted_per_address_and_overall() {
        let mut budget = ReplyByteBudget::default();
        let t0 = Instant::now();
        let victim: IpAddr = "198.51.100.7".parse().unwrap();
        // A victim gets at most its per-address share, whatever the query count.
        let mut sent = 0;
        while budget.allow(victim, 1_200, t0) {
            sent += 1_200;
        }
        assert!(sent <= MAX_REPLY_BYTES_PER_IP_PER_SEC);
        assert!(sent + 1_200 > MAX_REPLY_BYTES_PER_IP_PER_SEC);
        assert!(budget.allow("198.51.100.8".parse().unwrap(), 1_200, t0));
        assert!(budget.allow("127.0.0.1".parse().unwrap(), 1 << 30, t0));
        // A new second, a new budget.
        assert!(budget.allow(victim, 1_200, t0 + Duration::from_secs(1)));
        // Spread over many addresses, the total stays bounded.
        let mut spread = ReplyByteBudget::default();
        let mut total = 0;
        for i in 0..100_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i));
            if spread.allow(ip, 1_200, t0) {
                total += 1_200;
            }
        }
        assert!(total <= MAX_REPLY_BYTES_PER_SEC);
        assert!(spread.per_ip.len() <= MAX_REPLY_BUDGET_IPS);
    }
    use crate::manifest::SafetyStatus;
    use ed25519_dalek::SigningKey;

    #[tokio::test]
    async fn local_dht_cluster_discovers_peers_and_verifies_bep44_pointers() {
        // Spin up a 4-node in-process DHT cluster on loopback
        let mut nodes = Vec::new();
        let mut muxes = Vec::new();
        for _ in 0..4 {
            let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let dht = DhtNode::start(ch.mux.clone(), ch.dht_rx);
            muxes.push(ch.mux);
            nodes.push(dht);
        }
        // Chain bootstrap: node1 -> node0, node2 -> node1, node3 -> node2, node0 -> node1
        // (because unverified inbound queries never poison K-buckets, node0 verifies node1 via bootstrap)
        assert!(nodes[1].bootstrap(&[nodes[0].local_addr()]).await >= 1);
        assert!(nodes[0].bootstrap(&[nodes[1].local_addr()]).await >= 1);
        assert!(nodes[2].bootstrap(&[nodes[1].local_addr()]).await >= 2);
        assert!(nodes[3].bootstrap(&[nodes[2].local_addr()]).await >= 2);

        // 1. BEP-5 announce_peer + get_peers across hops
        let info_hash = [0x55u8; 20];
        let announced = nodes[0].announce_peer(info_hash, 16881).await;
        assert!(announced >= 1);
        let found_peers = nodes[3].get_peers(info_hash).await;
        assert!(
            found_peers.iter().any(|p| p.port() == 16881),
            "expected peer port 16881 in {found_peers:?}"
        );

        // 2. BEP-44 signed mutable pointer put + monotonic update + resolve_pointer
        let witness_key = SigningKey::from_bytes(&[42u8; 32]);
        let witness_pk_hex = hex::encode(witness_key.verifying_key().to_bytes());
        let salt = bep44_salt("pipe:acme/qwen-tiny:latest");

        let ptr_v1 = Bep44Pointer {
            version: 1,
            infohash_v2: [0x11; 32],
            infohash_v1: [0x22; 20],
            total_bytes: 123_456,
            safety: SafetyStatus::Safe,
            timestamp: 1_700_000_000,
        };
        let env_v1 =
            Bep44Envelope::sign(&witness_key, &salt, 1, &ptr_v1.encode_bencode().unwrap()).unwrap();
        assert!(nodes[0].put_mutable(&env_v1).await.unwrap() >= 1);

        let (resolved, env_got, got_pk) = nodes[3]
            .resolve_pointer(
                "pipe:acme/qwen-tiny:latest",
                std::slice::from_ref(&witness_pk_hex),
            )
            .await
            .unwrap()
            .expect("BEP-44 pointer should resolve from node 3");
        assert_eq!(resolved, ptr_v1);
        assert_eq!(env_got.seq, 1);
        assert_eq!(got_pk, witness_pk_hex);

        // Update to seq=2 and verify monotonic upgrade
        let ptr_v2 = Bep44Pointer {
            infohash_v2: [0x33; 32],
            ..ptr_v1
        };
        let env_v2 =
            Bep44Envelope::sign(&witness_key, &salt, 2, &ptr_v2.encode_bencode().unwrap()).unwrap();
        assert!(nodes[1].put_mutable(&env_v2).await.unwrap() >= 1);

        let (resolved2, env_got2, _) = nodes[3]
            .resolve_pointer("pipe:acme/qwen-tiny:latest", &[witness_pk_hex])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resolved2.infohash_v2, [0x33; 32]);
        assert_eq!(env_got2.seq, 2);

        // Tampered envelope must be rejected before sending
        let mut tampered = env_v2.clone();
        tampered.seq = 99;
        assert!(nodes[2].put_mutable(&tampered).await.is_err());

        for n in &nodes {
            n.shutdown().await;
        }
        for m in &muxes {
            m.shutdown().await;
        }
    }

    #[tokio::test]
    #[ignore = "requires outbound UDP internet access to public Mainline DHT routers"]
    async fn live_internet_mainline_dht_bootstrap_smoke() {
        let ch = UdpMux::bind("0.0.0.0:0".parse().unwrap()).await.unwrap();
        let dht = DhtNode::start(ch.mux.clone(), ch.dht_rx);
        let started = Instant::now();
        let count = dht.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
        println!(
            "bootstrap: {count} routing-table nodes in {:?}",
            started.elapsed()
        );
        assert!(
            count > 0,
            "expected >= 1 Mainline DHT node from public routers"
        );
        // What the maintenance task does next (only routing-table nodes vote on our address),
        // then a few ordinary lookups, which must terminate within the deadline.
        dht.refresh_own_neighbourhood().await;
        for i in 0..3 {
            let target: [u8; 20] = rand::random();
            let t = Instant::now();
            let peers = dht.get_peers(target).await;
            let took = t.elapsed();
            println!(
                "get_peers #{i}: {} peers in {took:?}; table={}",
                peers.len(),
                dht.routing_table_size().await
            );
            assert!(
                took < LOOKUP_DEADLINE + RPC_TIMEOUT * 2,
                "lookup must terminate"
            );
        }
        let id = dht.node_id();
        let (external, votes, compliant_entries, entries) = {
            let st = dht.state.lock().await;
            let all = st.closest_nodes(&id, usize::MAX);
            (
                st.preferred_external_ip(),
                st.external_ip_votes.len() + st.external_ip_votes_v6.len(),
                all.iter().filter(|n| n.is_bep42()).count(),
                all.len(),
            )
        };
        println!(
            "external ip {external:?} from {votes} voter networks; own id BEP-42 compliant: {}; \
             table {entries} entries, {compliant_entries} compliant",
            external.is_some_and(|ip| bep42_node_id_matches_ip(&id, ip))
        );
        dht.shutdown().await;
        ch.mux.shutdown().await;
    }

    #[tokio::test]
    async fn dht_blocks_ssrf_referrals_invalid_token_reflection_and_routing_poisoning() {
        // 1. Public responder MUST NOT refer client to loopback, RFC-1918, metadata, or CGNAT
        let pub_node: SocketAddr = "198.51.100.10:6881".parse().unwrap();
        assert!(!is_allowed_dht_referral(
            pub_node,
            "127.0.0.1:6881".parse().unwrap()
        ));
        assert!(!is_allowed_dht_referral(
            pub_node,
            "10.0.0.5:6881".parse().unwrap()
        ));
        assert!(!is_allowed_dht_referral(
            pub_node,
            "169.254.169.254:80".parse().unwrap()
        ));
        assert!(!is_allowed_dht_referral(
            pub_node,
            "100.64.0.1:6881".parse().unwrap()
        ));
        assert!(is_allowed_dht_referral(
            pub_node,
            "203.0.113.7:6881".parse().unwrap()
        ));
        // Loopback responder is allowed to refer loopback in local test clusters
        assert!(is_allowed_dht_referral(
            "127.0.0.1:6881".parse().unwrap(),
            "127.0.0.1:6882".parse().unwrap()
        ));

        // 2. Unverified inbound queries & bad-token put/announce_peer emit 0 reflection & never poison K-buckets
        let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let dht = DhtNode::start(ch.mux.clone(), ch.dht_rx);
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Spoofed `put` with bogus token and missing key -> MUST be silently dropped (0 bytes reflected)
        let mut a_put = BTreeMap::new();
        a_put.insert(b"id".to_vec(), BValue::Bytes(vec![0x77; 20]));
        a_put.insert(b"token".to_vec(), BValue::Bytes(b"badtoken".to_vec()));
        let mut q_put = BTreeMap::new();
        q_put.insert(b"a".to_vec(), BValue::Dict(a_put));
        q_put.insert(b"q".to_vec(), BValue::str("put"));
        q_put.insert(b"t".to_vec(), BValue::Bytes(b"t1".to_vec()));
        q_put.insert(b"y".to_vec(), BValue::str("q"));
        probe
            .send_to(&bencode::encode(&BValue::Dict(q_put)), dht.local_addr())
            .await
            .unwrap();

        // Oversized tid (> MAX_TID_LEN) ping -> MUST be silently dropped
        let mut a_ping = BTreeMap::new();
        a_ping.insert(b"id".to_vec(), BValue::Bytes(vec![0x88; 20]));
        let mut q_big_tid = BTreeMap::new();
        q_big_tid.insert(b"a".to_vec(), BValue::Dict(a_ping));
        q_big_tid.insert(b"q".to_vec(), BValue::str("ping"));
        q_big_tid.insert(b"t".to_vec(), BValue::Bytes(vec![b'A'; 64]));
        q_big_tid.insert(b"y".to_vec(), BValue::str("q"));
        probe
            .send_to(&bencode::encode(&BValue::Dict(q_big_tid)), dht.local_addr())
            .await
            .unwrap();

        let mut buf = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), probe.recv_from(&mut buf))
                .await
                .is_err(),
            "bad-token put and oversized-tid queries must emit zero reflection bytes"
        );
        // Unverified queries must NOT have inserted spoofed node IDs into routing table
        assert_eq!(dht.routing_table_size().await, 0);

        // 3. Per-IP amplifying query rate cap throttles non-loopback floods
        let mut st = DhtState::new();
        let attacker: IpAddr = "198.51.100.88".parse().unwrap();
        for _ in 0..MAX_AMPLIFYING_QUERIES_PER_IP_PER_SEC {
            assert!(st.allow_query_from(attacker, true));
        }
        assert!(
            !st.allow_query_from(attacker, true),
            "amplifying DHT queries past per-IP cap must be dropped"
        );

        dht.shutdown().await;
        ch.mux.shutdown().await;
    }

    #[tokio::test]
    async fn adversarial_dht_krpc_fuzz_corpus_never_panics_or_reflects() {
        let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let dht = DhtNode::start(ch.mux.clone(), ch.dht_rx);
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut x = 0xA076_1D64_78BD_642Fu64;
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x as usize) % 200;
            let mut pkt = vec![0u8; len];
            for b in &mut pkt {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x & 0xff) as u8;
            }
            let _ = probe.send_to(&pkt, dht.local_addr()).await;
        }
        let mut buf = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(150), probe.recv_from(&mut buf))
                .await
                .is_err(),
            "random garbage KRPC datagrams must not cause reflection or panic"
        );
        dht.shutdown().await;
        ch.mux.shutdown().await;
    }

    #[test]
    fn dht_blocks_bucket_eclipse_global_blackout_and_ipv6_64_rate_bypass() {
        let mut st = DhtState::new();
        let self_id = [0u8; 20];

        // 1. Single public IP (or IPv6 /64) using 16 different UDP ports can occupy at most
        //    1 slot in a Kademlia bucket, preventing 8-slot bucket eclipse.
        for port in 10_000u16..10_016 {
            let mut node_id = [0x80u8; 20];
            node_id[19] = (port & 0xff) as u8;
            let addr: SocketAddr = format!("198.51.100.50:{port}").parse().unwrap();
            st.insert_node(&self_id, node_id, addr);
        }
        assert_eq!(
            st.routing_table_size(),
            1,
            "single IP across many ports must occupy at most 1 slot per Kademlia bucket"
        );

        // 2. Single flooding IP hits per-IP cap WITHOUT burning global_rate for honest peers
        let flooder: IpAddr = "203.0.113.66".parse().unwrap();
        let mut allowed_flooder = 0u32;
        for _ in 0..2000 {
            if st.allow_query_from(flooder, false) {
                allowed_flooder += 1;
            }
        }
        assert_eq!(allowed_flooder, MAX_QUERIES_PER_IP_PER_SEC);
        assert_eq!(st.global_rate.count, MAX_QUERIES_PER_IP_PER_SEC);

        let honest: IpAddr = "198.51.100.10".parse().unwrap();
        assert!(
            st.allow_query_from(honest, false),
            "honest peer must not be blacked out by single-IP UDP flood"
        );

        // 3. Different addresses inside the same IPv6 /64 share one per-IP budget
        let mut v6_allowed = 0u32;
        for host in 1u16..=40 {
            let v6: IpAddr = format!("2001:db8:99:1::{host:x}").parse().unwrap();
            if st.allow_query_from(v6, false) {
                v6_allowed += 1;
            }
        }
        assert_eq!(v6_allowed, MAX_QUERIES_PER_IP_PER_SEC);

        // 4. Single IPv6 /64 is capped at MAX_MUTABLE_ITEMS_PER_IP BEP-44 items so it cannot
        //    flush existing Pipe witness pointers from `mutable_items`.
        let witness_target = [0xAAu8; 20];
        st.store_mutable_item(
            "198.51.100.1".parse().unwrap(),
            witness_target,
            [1u8; 32],
            b"pbt1".to_vec(),
            1,
            None,
            b"d1:vi1ee".to_vec(),
            [2u8; 64],
        )
        .unwrap();
        let mut stored_by_attacker = 0usize;
        for i in 0u16..(MAX_MUTABLE_ITEMS_PER_IP as u16 + 10) {
            let mut tgt = [0u8; 20];
            tgt[..2].copy_from_slice(&i.to_be_bytes());
            let attacker_v6: IpAddr = format!("2001:db8:bad:1::{:x}", i + 1).parse().unwrap();
            if st
                .store_mutable_item(
                    attacker_v6,
                    tgt,
                    [3u8; 32],
                    vec![],
                    1,
                    None,
                    b"d1:vi1ee".to_vec(),
                    [4u8; 64],
                )
                .is_ok()
            {
                stored_by_attacker += 1;
            }
        }
        assert_eq!(stored_by_attacker, MAX_MUTABLE_ITEMS_PER_IP);
        assert!(st.mutable_items.contains_key(&witness_target));
    }

    #[test]
    fn compute_token_uses_256bit_hmac_sha256_and_rotates() {
        let ip_a: IpAddr = "198.51.100.10".parse().unwrap();
        let ip_b: IpAddr = "198.51.100.11".parse().unwrap();
        let ip_v6: IpAddr = "2001:db8::42".parse().unwrap();
        let secret_1 = [0x11u8; 32];
        let secret_2 = [0x22u8; 32];

        let t_a1 = compute_token(ip_a, &secret_1);
        let t_a1_again = compute_token(ip_a, &secret_1);
        let t_b1 = compute_token(ip_b, &secret_1);
        let t_a2 = compute_token(ip_a, &secret_2);
        let t_v6 = compute_token(ip_v6, &secret_1);

        assert_eq!(t_a1.len(), 16, "HMAC-SHA256 write token must be 16 bytes");
        assert_eq!(t_a1, t_a1_again);
        assert_ne!(t_a1, t_b1, "tokens must bind to peer IP");
        assert_ne!(t_a1, t_a2, "tokens must bind to 256-bit secret");
        assert_ne!(t_a1, t_v6, "IPv4 and IPv6 tokens must be distinct");

        // Verify DhtState current + previous secret rotation window
        let mut st = DhtState::new();
        let tok_initial = st.issue_token(ip_a);
        assert!(st.verify_token(ip_a, &tok_initial));
        assert!(!st.verify_token(ip_b, &tok_initial));

        // First rotation: previous secret still verifies old token; new secret issues distinct token
        st.token_secret_prev = st.token_secret_cur;
        st.token_secret_cur = [0x77u8; 32];
        let tok_rotated = st.issue_token(ip_a);
        assert_ne!(tok_initial, tok_rotated);
        assert!(st.verify_token(ip_a, &tok_initial));
        assert!(st.verify_token(ip_a, &tok_rotated));

        // Second rotation: initial token expires while rotated token remains valid
        st.token_secret_prev = st.token_secret_cur;
        st.token_secret_cur = [0x88u8; 32];
        assert!(!st.verify_token(ip_a, &tok_initial));
        assert!(st.verify_token(ip_a, &tok_rotated));
    }

    #[test]
    fn dht_lookup_batch_enforces_per_ip_diversity_against_eclipse() {
        let mut candidates: Vec<(SocketAddr, [u8; 20])> = Vec::new();
        // 6 Sybil ports on the same IPv4 address with closest XOR IDs
        for port in 6881u16..6887 {
            candidates.push((format!("198.51.100.10:{port}").parse().unwrap(), [0u8; 20]));
        }
        // 2 IPv6 siblings inside the same /48
        candidates.push(("[2001:db8:aaaa:1::1]:6881".parse().unwrap(), [1u8; 20]));
        candidates.push(("[2001:db8:aaaa:2::1]:6881".parse().unwrap(), [2u8; 20]));
        // 2 honest distinct public IPv4 peers
        let honest_1: SocketAddr = "203.0.113.1:6881".parse().unwrap();
        let honest_2: SocketAddr = "203.0.113.2:6881".parse().unwrap();
        candidates.push((honest_1, [3u8; 20]));
        candidates.push((honest_2, [4u8; 20]));

        let mut queried = HashSet::new();
        let mut queried_ips = HashSet::new();
        let batch = select_diverse_lookup_batch(&candidates, &mut queried, &mut queried_ips, 4);
        assert_eq!(batch.len(), 4);
        assert_eq!(batch[0], "198.51.100.10:6881".parse().unwrap());
        assert_eq!(batch[1], "[2001:db8:aaaa:1::1]:6881".parse().unwrap());
        assert_eq!(batch[2], honest_1);
        assert_eq!(batch[3], honest_2);
    }

    #[test]
    fn dht_insert_node_blocks_fresh_node_id_ip_hijack_and_caps_per_bucket_ip() {
        let mut st = DhtState::new();
        let self_id = [0x01u8; 20];
        let victim_id = [0x5Au8; 20];
        let victim_addr: SocketAddr = "198.51.100.10:6881".parse().unwrap();
        let attacker_addr: SocketAddr = "203.0.113.99:6881".parse().unwrap();
        st.insert_node(&self_id, victim_id, victim_addr);
        // Attacker attempting to hijack a fresh node_id to another IP within 15 minutes is ignored
        st.insert_node(&self_id, victim_id, attacker_addr);
        let closest = st.closest_nodes(&victim_id, 8);
        assert_eq!(closest.len(), 1);
        assert_eq!(closest[0].addr, victim_addr);

        // Same IPv4 trying to fill a bucket with distinct node IDs is capped at 1 slot per bucket
        for i in 1u8..=6 {
            let mut sibling_id = victim_id;
            sibling_id[19] ^= i; // same k-bucket as victim_id
            let same_ip_other_port: SocketAddr = format!("198.51.100.10:{}", 6881 + u16::from(i))
                .parse()
                .unwrap();
            st.insert_node(&self_id, sibling_id, same_ip_other_port);
        }
        assert_eq!(
            st.closest_nodes(&victim_id, 8).len(),
            1,
            "same IPv4 host must occupy at most 1 slot in a K-bucket"
        );
    }

    #[test]
    fn dht_dedup_tokens_by_ip_caps_sybil_ports_and_ipv6_48() {
        let target = [0u8; 20];
        let raw = vec![
            (
                [1u8; 20],
                "198.51.100.10:6881".parse().unwrap(),
                b"t1".to_vec(),
            ),
            (
                [2u8; 20],
                "198.51.100.10:6882".parse().unwrap(),
                b"t2".to_vec(),
            ),
            (
                [3u8; 20],
                "198.51.100.10:6883".parse().unwrap(),
                b"t3".to_vec(),
            ),
            (
                [4u8; 20],
                "[2001:db8:beef:1::1]:6881".parse().unwrap(),
                b"v6a".to_vec(),
            ),
            (
                [5u8; 20],
                "[2001:db8:beef:99::2]:6882".parse().unwrap(),
                b"v6b".to_vec(),
            ),
            (
                [6u8; 20],
                "203.0.113.5:6881".parse().unwrap(),
                b"honest".to_vec(),
            ),
        ];
        let deduped = dedup_tokens_by_ip(raw, &target);
        assert_eq!(
            deduped.len(),
            3,
            "expected 1 token per normalized IP/prefix: {deduped:?}"
        );
    }

    #[test]
    fn bep32_parse_want_and_closest_nodes_by_family_prevent_ipv6_sybil_eclipse() {
        let v4_from: SocketAddr = "198.51.100.1:6881".parse().unwrap();
        let v6_from: SocketAddr = "[2001:db8::1]:6881".parse().unwrap();
        let mapped_from: SocketAddr = "[::ffff:198.51.100.1]:6881".parse().unwrap();

        let empty_dict = BValue::Dict(BTreeMap::new());
        assert_eq!(parse_want(&empty_dict, v4_from), (true, false));
        assert_eq!(parse_want(&empty_dict, v6_from), (false, true));
        assert_eq!(parse_want(&empty_dict, mapped_from), (true, false));

        let mut want_empty = BTreeMap::new();
        want_empty.insert(b"want".to_vec(), BValue::List(vec![]));
        assert_eq!(
            parse_want(&BValue::Dict(want_empty), v4_from),
            (true, false)
        );

        let mut want_both = BTreeMap::new();
        want_both.insert(
            b"want".to_vec(),
            BValue::List(vec![BValue::str("n4"), BValue::str("n6")]),
        );
        assert_eq!(parse_want(&BValue::Dict(want_both), v4_from), (true, true));

        let mut want_n6 = BTreeMap::new();
        want_n6.insert(b"want".to_vec(), BValue::List(vec![BValue::str("n6")]));
        assert_eq!(parse_want(&BValue::Dict(want_n6), v4_from), (false, true));

        // Insert 8 closer IPv6 Sybils (bucket 7) + 4 farther IPv4 nodes (bucket 16):
        // `closest_nodes_by_family` must return ALL 4 IPv4 nodes independently of IPv6 Sybils!
        let mut st = DhtState::new();
        let self_id = [0x00u8; 20];
        let target = [0x00u8; 20];
        for i in 0u8..8 {
            let mut v6_id = [0x00u8; 20];
            v6_id[19] = 0x80 | i; // bucket 7, closer to target
            let v6_addr: SocketAddr = format!("[2001:db8:{:x}::1]:6881", i + 1).parse().unwrap();
            st.insert_node(&self_id, v6_id, v6_addr);
        }
        for i in 0u8..4 {
            let mut v4_id = [0x00u8; 20];
            v4_id[17] = 1; // bucket 16, farther from target than all 8 IPv6 nodes
            v4_id[19] = i + 1;
            let v4_addr: SocketAddr = format!("203.0.113.{}:6881", i + 10).parse().unwrap();
            st.insert_node(&self_id, v4_id, v4_addr);
        }

        let (v4_only, v6_none) = st.closest_nodes_by_family(&target, true, false, K_BUCKET_SIZE);
        assert_eq!(
            v4_only.len(),
            4,
            "IPv6 Sybils must never eclipse IPv4 referrals"
        );
        assert!(v4_only.iter().all(|n| n.addr.is_ipv4()));
        assert!(v6_none.is_empty());

        let (v4_both, v6_both) = st.closest_nodes_by_family(&target, true, true, K_BUCKET_SIZE);
        assert_eq!(v4_both.len(), 4);
        assert_eq!(v6_both.len(), 8);
        assert!(v6_both.iter().all(|n| n.addr.is_ipv6()));
    }

    #[tokio::test]
    async fn parse_referral_nodes_filters_unreachable_families_and_native_ipv6_announce_get_peers()
    {
        let Ok(ch_a) = UdpMux::bind("[::1]:0".parse().unwrap()).await else {
            // Skip gracefully on IPv6-disabled hosts
            return;
        };
        let Ok(ch_b) = UdpMux::bind("[::1]:0".parse().unwrap()).await else {
            ch_a.mux.shutdown().await;
            return;
        };
        let dht_a = DhtNode::start(ch_a.mux.clone(), ch_a.dht_rx);
        let dht_b = DhtNode::start(ch_b.mux.clone(), ch_b.dht_rx);

        // Verify IPv6-only socket filters out IPv4 `nodes` and IPv4-mapped `nodes6` referrals
        let v4_entry = NodeEntry {
            id: [0x11u8; 20],
            addr: "203.0.113.5:6881".parse().unwrap(),
            last_seen: Instant::now(),
            fail_count: 0,
        };
        let v6_entry = NodeEntry {
            id: [0x22u8; 20],
            addr: "[2001:db8::5]:6881".parse().unwrap(),
            last_seen: Instant::now(),
            fail_count: 0,
        };
        let mut nodes6_with_mapped = encode_compact_nodes6(std::slice::from_ref(&v6_entry));
        // Append an IPv4-mapped entry inside nodes6 (`::ffff:203.0.113.9:6881`)
        nodes6_with_mapped.extend_from_slice(&[0x33u8; 20]);
        let mapped_v6: std::net::Ipv6Addr = "::ffff:203.0.113.9".parse().unwrap();
        nodes6_with_mapped.extend_from_slice(&mapped_v6.octets());
        nodes6_with_mapped.extend_from_slice(&6881u16.to_be_bytes());

        let mut r_dict = BTreeMap::new();
        r_dict.insert(
            b"nodes".to_vec(),
            BValue::Bytes(encode_compact_nodes(&[v4_entry])),
        );
        r_dict.insert(b"nodes6".to_vec(), BValue::Bytes(nodes6_with_mapped));
        let parsed = dht_a.parse_referral_nodes(&BValue::Dict(r_dict));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].1, v6_entry.addr);

        // Native IPv6 `bootstrap` + `announce_peer` + `get_peers` over `[::1]`
        assert!(dht_b.bootstrap(&[dht_a.local_addr()]).await >= 1);
        let ih = [0x99u8; 20];
        let announced = dht_b.announce_peer(ih, 17777).await;
        assert!(announced >= 1, "native IPv6 announce_peer must succeed");

        let peers = dht_a.get_peers(ih).await;
        // Also query directly from dht_b to dht_a so get_peers exercises wire 18-byte `values`
        let peers_remote = dht_b.get_peers(ih).await;
        let combined: Vec<SocketAddr> = peers.into_iter().chain(peers_remote).collect();
        assert!(
            combined.iter().any(|p| p.is_ipv6() && p.port() == 17777),
            "native IPv6 get_peers must return 18-byte compact IPv6 peer: {combined:?}"
        );

        dht_a.shutdown().await;
        dht_b.shutdown().await;
        ch_a.mux.shutdown().await;
        ch_b.mux.shutdown().await;
    }

    // ---- eclipse-resistance hardening -------------------------------------------------

    fn id_from_hex(hex_id: &str) -> [u8; 20] {
        hex::decode(hex_id).unwrap().try_into().unwrap()
    }

    /// A BEP-42-compliant ID for `ip` whose top bit is set (bucket 159 for a self ID of zeros).
    fn compliant_top_bucket_id(ip: &str, salt: u8) -> [u8; 20] {
        let ip: IpAddr = ip.parse().unwrap();
        for r in 0u8..8 {
            let mut entropy = [salt; 20];
            entropy[19] = (salt & 0xf8) | r;
            let id = bep42_node_id_for_ip(ip, entropy);
            if id[0] & 0x80 != 0 {
                assert!(bep42_node_id_matches_ip(&id, ip));
                return id;
            }
        }
        panic!("no top-bucket BEP-42 id for {ip}");
    }

    /// A non-compliant ID for `ip` whose top bit is set.
    fn noncompliant_top_bucket_id(ip: &str, salt: u8) -> [u8; 20] {
        let ip: IpAddr = ip.parse().unwrap();
        let mut id = [salt; 20];
        id[0] |= 0x80;
        while bep42_node_id_matches_ip(&id, ip) {
            id[1] = id[1].wrapping_add(1);
        }
        id
    }

    fn sock(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn crc32c_and_bep42_node_id_match_published_vectors() {
        // CRC-32C (Castagnoli) check value.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);

        // BEP-42 "Node ID restriction" example table.
        let vectors = [
            ("124.31.75.21", "5fbfbff10c5d6a4ec8a88e4c6ab4c28b95eee401"),
            ("21.75.31.124", "5a3ce9c14e7a08645677bbd1cfe7d8f956d53256"),
            ("65.23.51.170", "a5d43220bc8f112a3d426c84764f8c2a1150e616"),
            ("84.124.73.14", "1b0321dd1bb1fe518101ceef99462b947a01ff41"),
            ("43.213.53.83", "e56f6cbf5b7c4be0237986d5243b87aa6d51305a"),
        ];
        for (ip, hex_id) in vectors {
            let ip: IpAddr = ip.parse().unwrap();
            let id = id_from_hex(hex_id);
            assert!(
                bep42_node_id_matches_ip(&id, ip),
                "{ip} must match {hex_id}"
            );
            // The same ID is NOT valid for a different address...
            assert!(!bep42_node_id_matches_ip(
                &id,
                "198.51.100.77".parse().unwrap()
            ));
            // ...nor is a different 21-bit prefix valid for this address.
            let mut wrong = id;
            wrong[0] ^= 0x40;
            assert!(!bep42_node_id_matches_ip(&wrong, ip));
            // Only the top 21 bits and `r` are constrained.
            let mut free_bits = id;
            free_bits[2] ^= 0x07;
            free_bits[10] ^= 0xff;
            assert!(bep42_node_id_matches_ip(&free_bits, ip));
            // IPv4-mapped form of the same address is the same address.
            if let IpAddr::V4(v4) = ip {
                assert!(bep42_node_id_matches_ip(
                    &id,
                    IpAddr::V6(v4.to_ipv6_mapped())
                ));
            }
        }

        // Local-network addresses are exempt, exactly as the BEP lists them.
        let any_id = [0xABu8; 20];
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.9.9",
            "192.168.1.1",
            "169.254.7.7",
            "::1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(
                bep42_node_id_matches_ip(&any_id, ip.parse().unwrap()),
                "{ip}"
            );
        }
        assert!(!bep42_node_id_matches_ip(
            &any_id,
            "8.8.8.8".parse().unwrap()
        ));

        // IPv6 known answers. BEP-42 publishes no IPv6 table, so these were computed outside
        // this code base: a bitwise (table-free) CRC-32C in Python that reproduces the IPv4
        // table above, applied to the high 64 bits masked with 0x0103070f1f3f7fff and `r`
        // folded into the top 3 bits, with entropy 112233..334440 | r.
        let v6_vectors = [
            (
                "2001:4860:4860::8888",
                "f32b03445566778899aabbccddeeff1122334440",
            ),
            (
                "2001:4860:4860::8888",
                "ca2af3445566778899aabbccddeeff1122334445",
            ),
            (
                "2606:4700:4700::1111",
                "c367ab445566778899aabbccddeeff1122334440",
            ),
            (
                "2606:4700:4700::1111",
                "fa665b445566778899aabbccddeeff1122334445",
            ),
            (
                "2a00:1450:4001:80b::200e",
                "9f017b445566778899aabbccddeeff1122334440",
            ),
            (
                "2a00:1450:4001:80b::200e",
                "a6008b445566778899aabbccddeeff1122334445",
            ),
        ];
        for (ip, hex_id) in v6_vectors {
            let ip: IpAddr = ip.parse().unwrap();
            let expected = id_from_hex(hex_id);
            let mut entropy = id_from_hex("112233445566778899aabbccddeeff1122334440");
            entropy[19] = expected[19];
            assert_eq!(bep42_node_id_for_ip(ip, entropy), expected, "{ip}");
            assert!(bep42_node_id_matches_ip(&expected, ip), "{ip}");
            let mut wrong = expected;
            wrong[1] ^= 0x01;
            assert!(!bep42_node_id_matches_ip(&wrong, ip), "{ip}");
        }
        // The IPv6 mask: bits it clears (e.g. the top 7 bits of byte 0, bit 2 of byte 1) and
        // the low 64 bits do not matter; bits it keeps (bit 0 of bytes 0, 1, 6, 7) do.
        let base: std::net::Ipv6Addr = "2a00:1450:4001:80b::200e".parse().unwrap();
        let id = id_from_hex("9f017b445566778899aabbccddeeff1122334440");
        let flip = |bit: u32| IpAddr::V6(std::net::Ipv6Addr::from(u128::from(base) ^ (1 << bit)));
        for masked_out in [127, 126, 121, 114, 0, 40, 63] {
            assert!(
                bep42_node_id_matches_ip(&id, flip(masked_out)),
                "bit {masked_out}"
            );
        }
        for kept in [120, 64, 112, 72] {
            assert!(!bep42_node_id_matches_ip(&id, flip(kept)), "bit {kept}");
        }

        // Generated IDs comply for IPv4 and IPv6 (only the high 64 bits of IPv6 matter).
        for seed in 0u8..32 {
            let v4: IpAddr = format!("203.0.113.{seed}").parse().unwrap();
            let id4 = bep42_node_id_for_ip(v4, [seed.wrapping_mul(37); 20]);
            assert!(bep42_node_id_matches_ip(&id4, v4));
            let v6: IpAddr = format!("2001:db8:{seed:x}:1::7").parse().unwrap();
            let id6 = bep42_node_id_for_ip(v6, [seed.wrapping_mul(91); 20]);
            assert!(bep42_node_id_matches_ip(&id6, v6));
            let same_64: IpAddr = format!("2001:db8:{seed:x}:1::ffff").parse().unwrap();
            assert!(bep42_node_id_matches_ip(&id6, same_64));
        }
    }

    #[tokio::test]
    async fn valid_token_announce_and_put_never_insert_the_sender_and_responses_carry_ip() {
        let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let dht = DhtNode::start(ch.mux.clone(), ch.dht_rx);
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe.local_addr().unwrap();
        let sender_id = vec![0x42u8; 20];

        async fn rpc(
            probe: &tokio::net::UdpSocket,
            to: SocketAddr,
            q: &str,
            a: BTreeMap<Vec<u8>, BValue>,
        ) -> BValue {
            let mut m = BTreeMap::new();
            m.insert(b"a".to_vec(), BValue::Dict(a));
            m.insert(b"q".to_vec(), BValue::str(q));
            m.insert(b"t".to_vec(), BValue::Bytes(b"tt".to_vec()));
            m.insert(b"y".to_vec(), BValue::str("q"));
            probe
                .send_to(&bencode::encode(&BValue::Dict(m)), to)
                .await
                .unwrap();
            let mut buf = [0u8; 1500];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), probe.recv_from(&mut buf))
                .await
                .expect("DHT node must answer")
                .unwrap();
            bencode::decode_lenient(&buf[..n]).unwrap()
        }

        // get_peers -> token; the response tells us (BEP-42 `ip`) the address it saw us at.
        let mut a = BTreeMap::new();
        a.insert(b"id".to_vec(), BValue::Bytes(sender_id.clone()));
        a.insert(b"info_hash".to_vec(), BValue::Bytes(vec![0x66; 20]));
        let resp = rpc(&probe, dht.local_addr(), "get_peers", a).await;
        assert_eq!(
            resp.dict_get(b"ip").and_then(BValue::as_bytes),
            Some(encode_compact_addr(probe_addr).as_slice())
        );
        assert_eq!(
            parse_compact_ip(resp.dict_get(b"ip").and_then(BValue::as_bytes).unwrap()),
            Some(probe_addr.ip())
        );
        let token = resp
            .dict_get(b"r")
            .and_then(|r| r.dict_get(b"token"))
            .and_then(BValue::as_bytes)
            .unwrap()
            .to_vec();

        // announce_peer with a VALID token is stored and acknowledged...
        let mut a = BTreeMap::new();
        a.insert(b"id".to_vec(), BValue::Bytes(sender_id.clone()));
        a.insert(b"info_hash".to_vec(), BValue::Bytes(vec![0x66; 20]));
        a.insert(b"port".to_vec(), BValue::Int(7777));
        a.insert(b"token".to_vec(), BValue::Bytes(token.clone()));
        let resp = rpc(&probe, dht.local_addr(), "announce_peer", a).await;
        assert_eq!(resp.dict_get(b"y").and_then(BValue::as_str), Some("r"));
        assert!(dht.state.lock().await.peers.contains_key(&[0x66; 20]));

        // ...and so is a valid signed BEP-44 put...
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let env = Bep44Envelope::sign(&key, b"s", 1, b"5:hello").unwrap();
        let mut a = BTreeMap::new();
        a.insert(b"id".to_vec(), BValue::Bytes(sender_id.clone()));
        a.insert(
            b"k".to_vec(),
            BValue::Bytes(key.verifying_key().to_bytes().to_vec()),
        );
        a.insert(b"salt".to_vec(), BValue::Bytes(b"s".to_vec()));
        a.insert(b"seq".to_vec(), BValue::Int(1));
        a.insert(
            b"sig".to_vec(),
            BValue::Bytes(hex::decode(&env.signature_hex).unwrap()),
        );
        a.insert(b"token".to_vec(), BValue::Bytes(token));
        a.insert(b"v".to_vec(), BValue::Bytes(b"hello".to_vec()));
        let resp = rpc(&probe, dht.local_addr(), "put", a).await;
        assert_eq!(resp.dict_get(b"y").and_then(BValue::as_str), Some("r"));
        assert_eq!(dht.state.lock().await.mutable_items.len(), 1);

        // ...but neither puts the sender (which never answered a query of OURS) in the table.
        assert_eq!(
            dht.routing_table_size().await,
            0,
            "a write token proves IP ownership, not routing-table worthiness"
        );

        dht.shutdown().await;
        ch.mux.shutdown().await;
    }

    #[test]
    fn full_bucket_never_evicts_live_entries_for_age_only_after_a_failed_ping() {
        let mut st = DhtState::new();
        let self_id = [0u8; 20];
        // Private (BEP-42-exempt, hence equally trusted) nodes filling bucket 159.
        let node = |i: u8| {
            let mut id = [0x80u8; 20];
            id[19] = i;
            (id, sock(&format!("10.0.{i}.1:6881")))
        };
        for i in 0..8u8 {
            let (id, addr) = node(i);
            assert_eq!(st.insert_node(&self_id, id, addr), InsertOutcome::Inserted);
        }
        // Node 3 was last seen two hours before every other incumbent. The routing table only
        // ever compares `last_seen` values with each other (there is no wall-clock staleness
        // rule), so building the ages forward from one base instant tests exactly that, on
        // any machine: `Instant::checked_sub` of two hours fails when the clock (boot time on
        // Linux and macOS) is younger than that.
        let base = Instant::now();
        for n in &mut st.buckets[159] {
            n.last_seen = base + Duration::from_secs(7200);
        }
        st.buckets[159]
            .iter_mut()
            .find(|n| n.id == node(3).0)
            .unwrap()
            .last_seen = base;
        let (new_id, new_addr) = node(100);
        let outcome = st.insert_node(&self_id, new_id, new_addr);
        let InsertOutcome::NeedsPing(ev) = outcome else {
            panic!("an old-but-unverified-dead entry must not be replaced: {outcome:?}");
        };
        assert_eq!(st.routing_table_size(), 8);
        assert!(st.buckets[159].iter().all(|n| n.id != new_id));
        assert_eq!(ev.new_id, new_id);
        assert_eq!(
            ev.stale_id,
            node(3).0,
            "least recently seen is pinged first"
        );

        // Recorded query failures make a node the preferred victim and a last-resort seed.
        let (dead_id, dead_addr) = node(6);
        st.note_query_failed(dead_addr);
        st.note_query_failed(dead_addr);
        let InsertOutcome::NeedsPing(ev2) = st.insert_node(&self_id, new_id, new_addr) else {
            panic!("still contended");
        };
        assert_eq!(ev2.stale_id, dead_id);
        let seeds = st.lookup_seeds(&dead_id, 8);
        assert_eq!(
            seeds.last().unwrap().id,
            dead_id,
            "bad nodes seed lookups last"
        );
        assert_eq!(st.closest_nodes(&dead_id, 1)[0].id, dead_id);

        // An incumbent that answers (refresh) resets its failures and keeps its slot.
        assert_eq!(
            st.insert_node(&self_id, dead_id, dead_addr),
            InsertOutcome::Refreshed
        );
        assert!(st.buckets[159].iter().all(|n| n.fail_count == 0));

        // Only when the pinged incumbent stays silent does the newcomer take its slot.
        assert!(st.queue_eviction(ev2.clone()));
        assert!(
            !st.queue_eviction(ev2.clone()),
            "one pending ping per incumbent"
        );
        assert!(st.apply_eviction(&self_id, &ev2));
        assert_eq!(st.routing_table_size(), 8);
        assert!(st.buckets[159].iter().any(|n| n.id == new_id));
        assert!(st.buckets[159].iter().all(|n| n.id != dead_id));
    }

    #[test]
    fn node_id_hijack_same_ip_sibling_and_identity_change_rules() {
        let mut st = DhtState::new();
        let self_id = [0u8; 20];
        let mut victim_id = [0x80u8; 20];
        victim_id[19] = 1;
        let victim_addr = sock("10.0.1.1:6881");
        st.insert_node(&self_id, victim_id, victim_addr);

        // Another address claiming the victim's ID must wait for the victim to fail a ping,
        // however long ago the victim was last seen. `insert_node` never compares an entry's
        // age with the current time (it only orders `last_seen` values, see the full-bucket
        // test), so this holds unconditionally;
        // the old version backdated the victim with `Instant::checked_sub`, which silently did
        // nothing on a machine up for less than two hours. The claim must not refresh it either.
        let base = st.buckets[159][0].last_seen;
        let thief = sock("10.0.2.2:6881");
        let InsertOutcome::NeedsPing(ev) = st.insert_node(&self_id, victim_id, thief) else {
            panic!("ID hijack must not replace the holder directly");
        };
        assert_eq!((ev.stale_addr, ev.new_addr), (victim_addr, thief));
        assert_eq!(st.closest_nodes(&victim_id, 8)[0].addr, victim_addr);
        assert_eq!(
            st.buckets[159][0].last_seen, base,
            "a contested claim is no refresh"
        );

        // Another endpoint behind the same IP (different port, different ID) likewise.
        let mut sibling_id = victim_id;
        sibling_id[19] = 2;
        let sibling = sock("10.0.1.1:7000");
        assert!(matches!(
            st.insert_node(&self_id, sibling_id, sibling),
            InsertOutcome::NeedsPing(_)
        ));
        assert_eq!(st.routing_table_size(), 1);

        // The SAME endpoint answering under a new ID has simply changed identity: exactly one
        // entry remains for it, even when the new ID belongs in a different bucket.
        let mut far_id = [0x00u8; 20];
        far_id[10] = 1; // bucket 79
        assert_eq!(
            st.insert_node(&self_id, far_id, victim_addr),
            InsertOutcome::Inserted
        );
        assert_eq!(st.routing_table_size(), 1);
        assert_eq!(st.closest_nodes(&far_id, 8)[0].id, far_id);
    }

    #[test]
    fn bep42_bucket_rules_prefer_compliant_nodes_without_rejecting_the_rest() {
        let self_id = [0u8; 20];
        let nc = |i: u8| {
            let ip = format!("198.51.{i}.9");
            (
                noncompliant_top_bucket_id(&ip, i),
                sock(&format!("{ip}:6881")),
            )
        };
        let ok = |i: u8| {
            let ip = format!("203.0.{i}.9");
            (compliant_top_bucket_id(&ip, i), sock(&format!("{ip}:6881")))
        };
        let nc_count = |st: &DhtState| st.buckets[159].iter().filter(|n| !n.is_bep42()).count();

        // 1. With no compliant node known, non-compliant nodes may fill the whole bucket: the
        //    public Mainline DHT does not universally comply.
        let mut st = DhtState::new();
        for i in 0..8u8 {
            let (id, addr) = nc(i);
            assert_eq!(st.insert_node(&self_id, id, addr), InsertOutcome::Inserted);
        }
        assert_eq!(nc_count(&st), 8);

        // 2. The moment one compliant node is known in the bucket, non-compliant nodes are cut
        //    back to half of it (most-failed / stalest first) and the other half is reserved
        //    for compliant nodes...
        let failing = nc(2).1;
        st.note_query_failed(failing);
        for i in 0..4u8 {
            let (id, addr) = ok(i);
            assert_eq!(st.insert_node(&self_id, id, addr), InsertOutcome::Inserted);
            assert_eq!(nc_count(&st), MAX_NONCOMPLIANT_PER_BUCKET);
            assert_eq!(
                st.routing_table_size(),
                MAX_NONCOMPLIANT_PER_BUCKET + usize::from(i) + 1
            );
        }
        assert_eq!(st.routing_table_size(), 8);
        assert!(st.buckets[159].iter().all(|n| n.addr != failing));
        let (late_nc_id, late_nc_addr) = nc(60);
        assert!(matches!(
            st.insert_node(&self_id, late_nc_id, late_nc_addr),
            InsertOutcome::NeedsPing(_)
        ));

        // 3. ...after which even a compliant newcomer must wait for an incumbent to fail a
        //    ping, and the incumbent challenged first is a non-compliant one.
        let (id5, addr5) = ok(5);
        let InsertOutcome::NeedsPing(ev) = st.insert_node(&self_id, id5, addr5) else {
            panic!("live entries are not replaced without a failed ping");
        };
        assert!(!bep42_node_id_matches_ip(&ev.stale_id, ev.stale_addr.ip()));

        // 4. A non-compliant newcomer may only ever challenge a non-compliant entry...
        let (nid, naddr) = nc(50);
        let InsertOutcome::NeedsPing(ev_nc) = st.insert_node(&self_id, nid, naddr) else {
            panic!("non-compliant newcomer challenges a non-compliant incumbent");
        };
        assert!(!bep42_node_id_matches_ip(
            &ev_nc.stale_id,
            ev_nc.stale_addr.ip()
        ));
        // ...and is turned away outright by an all-compliant bucket.
        let mut all_ok = DhtState::new();
        for i in 0..8u8 {
            let (id, addr) = ok(i);
            assert_eq!(
                all_ok.insert_node(&self_id, id, addr),
                InsertOutcome::Inserted
            );
        }
        assert_eq!(
            all_ok.insert_node(&self_id, nid, naddr),
            InsertOutcome::Rejected
        );
        // Even a silent compliant incumbent is not handed to a non-compliant newcomer.
        let compliant_incumbent = all_ok.buckets[159][0].clone();
        assert!(!all_ok.apply_eviction(
            &self_id,
            &PendingEviction {
                stale_id: compliant_incumbent.id,
                stale_addr: compliant_incumbent.addr,
                new_id: nid,
                new_addr: naddr,
            }
        ));
        assert_eq!(all_ok.routing_table_size(), 8);

        // 5. In a bucket with room, non-compliant nodes stop at half once a compliant node is
        //    known, while compliant nodes keep being admitted.
        let mut st = DhtState::new();
        let (cid, caddr) = ok(0);
        st.insert_node(&self_id, cid, caddr);
        for i in 0..6u8 {
            let (id, addr) = nc(i);
            let expected = if (i as usize) < MAX_NONCOMPLIANT_PER_BUCKET {
                InsertOutcome::Inserted
            } else {
                InsertOutcome::Rejected
            };
            assert_eq!(st.insert_node(&self_id, id, addr), expected);
        }
        let (cid2, caddr2) = ok(1);
        assert_eq!(
            st.insert_node(&self_id, cid2, caddr2),
            InsertOutcome::Inserted
        );
        assert_eq!(nc_count(&st), MAX_NONCOMPLIANT_PER_BUCKET);
        assert_eq!(st.routing_table_size(), 6);
    }

    #[test]
    fn external_ip_needs_ten_distinct_networks_and_two_thirds_agreement() {
        let mut st = DhtState::new();
        let now = Instant::now();
        let ours: IpAddr = "203.0.113.50".parse().unwrap();
        let lie: IpAddr = "198.51.100.1".parse().unwrap();
        let honest = |i: u8| sock(&format!("31.{i}.7.9:6881"));
        let liar = |i: u8| sock(&format!("37.{i}.7.9:6881"));

        // Many responders inside ONE /24 are one voter.
        for host in 1..=20u8 {
            assert_eq!(
                st.note_external_ip_vote(sock(&format!("192.0.2.{host}:6881")), lie, now),
                None
            );
        }
        // Non-public claims, non-public responders and cross-family claims are ignored.
        assert_eq!(
            st.note_external_ip_vote(sock("8.8.8.8:1"), "10.0.0.5".parse().unwrap(), now),
            None
        );
        assert_eq!(
            st.note_external_ip_vote(sock("127.0.0.1:1"), ours, now),
            None
        );
        assert_eq!(
            st.note_external_ip_vote(sock("[2001:db8::1]:1"), ours, now),
            None
        );
        assert_eq!(st.external_ip_votes.len(), 1);

        // Nine agreeing networks are not enough (the old quorum was three)...
        for i in 0..9 {
            assert_eq!(st.note_external_ip_vote(honest(i), ours, now), None);
        }
        assert_eq!(st.preferred_external_ip(), None);
        // ...the tenth (10 of 11 votes) settles it, exactly once.
        assert_eq!(st.note_external_ip_vote(honest(9), ours, now), Some(ours));
        assert_eq!(st.note_external_ip_vote(honest(10), ours, now), None);
        assert_eq!(st.preferred_external_ip(), Some(ours));

        // Ten colluding networks (a quorum of their own) cannot overturn it: a value also
        // needs two thirds of all recent votes (here 10 of 21).
        for i in 0..9 {
            assert_eq!(st.note_external_ip_vote(liar(i), lie, now), None, "{i}");
        }
        assert_eq!(st.preferred_external_ip(), Some(ours));
        // A real address change is followed once two thirds of the voters report it.
        for i in 9..20 {
            assert_eq!(st.note_external_ip_vote(liar(i), lie, now), None, "{i}");
        }
        assert_eq!(st.note_external_ip_vote(liar(20), lie, now), Some(lie));

        // Votes expire.
        let later = now + EXTERNAL_IP_VOTE_TTL;
        assert_eq!(st.note_external_ip_vote(honest(50), ours, later), None);

        // IPv4 is preferred over an IPv6 consensus for deriving the node ID.
        let ours6: IpAddr = "2001:db8:7::1".parse().unwrap();
        for i in 1..=10u8 {
            st.note_external_ip_vote(sock(&format!("[2001:db8:{i}::9]:1")), ours6, now);
        }
        assert_eq!(st.external_v6, Some(ours6));
        assert_eq!(st.preferred_external_ip(), Some(lie));
        assert!(st.external_ip_votes.len() <= MAX_EXTERNAL_IP_VOTES);
    }

    /// A KRPC response from node `id` that (optionally) says it sees us at `ours`.
    fn reply_seeing_us_at(id: [u8; 20], ours: Option<IpAddr>) -> BValue {
        let mut r = BTreeMap::new();
        r.insert(b"id".to_vec(), BValue::Bytes(id.to_vec()));
        let mut m = BTreeMap::new();
        if let Some(ip) = ours {
            m.insert(
                b"ip".to_vec(),
                BValue::Bytes(encode_compact_addr(SocketAddr::new(ip, 6881))),
            );
        }
        m.insert(b"r".to_vec(), BValue::Dict(r));
        m.insert(b"y".to_vec(), BValue::str("r"));
        BValue::Dict(m)
    }

    /// `n` public IPv4 nodes in distinct /24s (`a.<i>.7.9`) whose IDs land in distinct buckets
    /// relative to `own` (flipping bit `first_bit + i`), so all of them fit in the table.
    fn table_nodes(own: [u8; 20], a: u8, first_bit: u8, n: u8) -> Vec<([u8; 20], SocketAddr)> {
        (0..n)
            .map(|i| {
                let bit = first_bit + i;
                let mut id = own;
                id[usize::from(bit / 8)] ^= 0x80 >> (bit % 8);
                (id, sock(&format!("{a}.{i}.7.9:6881")))
            })
            .collect()
    }

    /// Every node answers two of our queries; only the second answer is a vote.
    async fn answer_twice(dht: &DhtNode, nodes: &[([u8; 20], SocketAddr)], ours: IpAddr) {
        for _ in 0..2 {
            for &(id, addr) in nodes {
                dht.note_verified_reply(addr, &reply_seeing_us_at(id, Some(ours)))
                    .await;
            }
        }
    }

    /// A node whose background tasks are stopped, so a test can drive its book-keeping
    /// (`note_verified_reply`, `maintenance_tick`) directly and deterministically.
    async fn quiet_node() -> (Arc<DhtNode>, Arc<UdpMux>) {
        let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let dht = DhtNode::start(ch.mux.clone(), ch.dht_rx);
        dht.shutdown().await;
        (dht, ch.mux)
    }

    #[tokio::test]
    async fn only_nodes_that_answered_before_vote_and_adoption_rebuckets_and_schedules_refill() {
        let (dht, mux) = quiet_node().await;
        let ours: IpAddr = "203.0.113.50".parse().unwrap();
        let lie: IpAddr = "198.51.100.1".parse().unwrap();
        let before = dht.node_id();
        // 40 nodes from 40 networks answer us for the first time and claim the lie (what an
        // attacker's own referrals do): they become routing-table entries, but nobody votes.
        let fresh = table_nodes(before, 37, 0, 40);
        for &(id, addr) in &fresh {
            dht.note_verified_reply(addr, &reply_seeing_us_at(id, Some(lie)))
                .await;
        }
        {
            let st = dht.state.lock().await;
            assert_eq!(st.routing_table_size(), 40);
            assert!(st.external_ip_votes.is_empty());
        }
        // Ten other table nodes answer twice; their second answers vote. Nine are not enough...
        let honest: Vec<_> = table_nodes(before, 31, 0, 10)
            .into_iter()
            .map(|(mut id, addr)| {
                id[19] ^= 0x5a; // same buckets as `fresh`, different IDs
                (id, addr)
            })
            .collect();
        answer_twice(&dht, &honest[..9], ours).await;
        assert_eq!(dht.state.lock().await.external_ip_votes.len(), 9);
        assert_eq!(dht.external_ip().await, None);
        assert_eq!(dht.node_id(), before);
        // ...the tenth settles our address, and we adopt a compliant ID at once.
        answer_twice(&dht, &honest[9..], ours).await;
        let after = dht.node_id();
        assert!(bep42_node_id_matches_ip(&after, ours));
        assert_eq!(dht.external_ip().await, Some(ours));
        {
            let st = dht.state.lock().await;
            for (idx, bucket) in st.buckets.iter().enumerate() {
                for n in bucket {
                    assert_eq!(bucket_index(&after, &n.id), Some(idx));
                }
            }
            // Relative to the new ID most old entries share one bucket, which holds K of them.
            let size = st.routing_table_size();
            assert!(
                (K_BUCKET_SIZE..50).contains(&size),
                "entries survive re-bucketing up to bucket capacity: {size}"
            );
            assert!(
                st.self_refresh_due,
                "an ID change schedules a find_node(self) refill"
            );
            assert!(st.self_refresh_wanted(Instant::now()));
        }
        // Already compliant: further answers change nothing (no gratuitous ID churn).
        answer_twice(&dht, &honest, ours).await;
        assert_eq!(dht.node_id(), after);
        mux.shutdown().await;
    }

    /// Regression (review finding 3): an address change agreed within
    /// NODE_ID_CHANGE_MIN_INTERVAL of the previous ID change used to be recorded and then
    /// never acted on, leaving the node non-compliant for good.
    #[tokio::test]
    async fn postponed_node_id_change_is_applied_once_the_interval_has_passed() {
        let (dht, mux) = quiet_node().await;
        let a: IpAddr = "203.0.113.50".parse().unwrap();
        let b: IpAddr = "198.51.100.77".parse().unwrap();
        answer_twice(&dht, &table_nodes(dht.node_id(), 31, 0, 10), a).await;
        let id_a = dht.node_id();
        assert!(bep42_node_id_matches_ip(&id_a, a));
        // Minutes later our address changes to B, and two thirds of all recent votes (20 of
        // 30) come to report it: B is agreed, but the ID may not change again yet.
        let b_voters = table_nodes(id_a, 41, 40, 24);
        answer_twice(&dht, &b_voters, b).await;
        assert_eq!(dht.external_ip().await, Some(b));
        assert_eq!(
            dht.node_id(),
            id_a,
            "NODE_ID_CHANGE_MIN_INTERVAL is respected"
        );
        // The interval passes; the next verified reply (no vote needed) moves us to B.
        dht.state.lock().await.node_id_change_not_before = Some(Instant::now());
        let (id, addr) = b_voters[0];
        dht.note_verified_reply(addr, &reply_seeing_us_at(id, None))
            .await;
        let id_b = dht.node_id();
        assert!(bep42_node_id_matches_ip(&id_b, b));
        assert!(dht.state.lock().await.self_refresh_due);
        mux.shutdown().await;
    }

    /// Regression (review finding 3, dual stack): an IPv6 consensus reached first used to
    /// pin an IPv6-derived ID for good, although the ID should follow the IPv4 address that
    /// most of the Mainline DHT checks it against.
    #[tokio::test]
    async fn dual_stack_moves_to_ipv4_derived_id_on_the_maintenance_tick() {
        let (dht, mux) = quiet_node().await;
        let v4: IpAddr = "203.0.113.50".parse().unwrap();
        let v6: IpAddr = "2001:db8:aa::5".parse().unwrap();
        let own = dht.node_id();
        let v6_voters: Vec<_> = (0..10u8)
            .map(|i| {
                let mut id = own;
                id[0] ^= 0x80 >> i.min(7);
                id[1] ^= i;
                (id, sock(&format!("[2001:db8:{i}::1]:6881")))
            })
            .collect();
        answer_twice(&dht, &v6_voters, v6).await;
        let id6 = dht.node_id();
        assert!(bep42_node_id_matches_ip(&id6, v6));
        // IPv4 is agreed moments later: preferred at once, adopted once the interval is over.
        answer_twice(&dht, &table_nodes(id6, 31, 40, 10), v4).await;
        assert_eq!(dht.external_ip().await, Some(v4));
        assert_eq!(dht.node_id(), id6);
        // No reply arrives at all: the maintenance tick alone applies the change (and runs
        // the refill lookup; this node is bound to loopback, so nothing reaches the public
        // voter addresses).
        dht.state.lock().await.node_id_change_not_before = Some(Instant::now());
        dht.maintenance_tick().await;
        assert!(bep42_node_id_matches_ip(&dht.node_id(), v4));
        assert!(!dht.state.lock().await.self_refresh_due, "the refill ran");
        mux.shutdown().await;
    }

    /// Review finding 4: every ID change re-files (and so collapses) the routing table; a
    /// `find_node` toward the new ID must refill the buckets around it.
    #[tokio::test]
    async fn node_id_change_is_followed_by_a_find_node_self_refill() {
        let mut nodes = Vec::new();
        let mut muxes = Vec::new();
        for _ in 0..3 {
            let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            nodes.push(DhtNode::start(ch.mux.clone(), ch.dht_rx));
            muxes.push(ch.mux);
        }
        let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
        // A knows only B; B knows C.
        b.state
            .lock()
            .await
            .insert_node(&b.node_id(), c.node_id(), c.local_addr());
        a.state
            .lock()
            .await
            .insert_node(&a.node_id(), b.node_id(), b.local_addr());
        // Our external address has been agreed (loopback responders cannot vote, see above).
        let ours: IpAddr = "203.0.113.50".parse().unwrap();
        a.state.lock().await.external_v4 = Some(ours);
        a.maintenance_tick().await;
        let new_id = a.node_id();
        assert!(bep42_node_id_matches_ip(&new_id, ours));
        let st = a.state.lock().await;
        let table = st.closest_nodes(&new_id, usize::MAX);
        assert!(
            table.iter().any(|n| n.addr == c.local_addr()),
            "the refill found C through B: {table:?}"
        );
        assert!(!st.self_refresh_due);
        drop(st);
        for n in &nodes {
            n.shutdown().await;
        }
        for m in &muxes {
            m.shutdown().await;
        }
    }

    #[tokio::test]
    async fn eviction_ping_keeps_answering_incumbent_and_replaces_silent_one() {
        let ch_a = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let ch_live = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let ch_new = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let a = DhtNode::start(ch_a.mux.clone(), ch_a.dht_rx);
        let live = DhtNode::start(ch_live.mux.clone(), ch_live.dht_rx);
        let newcomer = DhtNode::start(ch_new.mux.clone(), ch_new.dht_rx);
        // A bound-but-mute UDP socket: a node that stopped answering.
        let mute = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mute_addr = mute.local_addr().unwrap();
        let mute_id: [u8; 20] = rand::random();
        let a_id = a.node_id();
        {
            let mut st = a.state.lock().await;
            st.insert_node(&a_id, live.node_id(), live.local_addr());
            st.insert_node(&a_id, mute_id, mute_addr);
            assert!(st.queue_eviction(PendingEviction {
                stale_id: live.node_id(),
                stale_addr: live.local_addr(),
                new_id: [0x77; 20],
                new_addr: sock("127.0.0.1:9"),
            }));
            assert!(st.queue_eviction(PendingEviction {
                stale_id: mute_id,
                stale_addr: mute_addr,
                new_id: newcomer.node_id(),
                new_addr: newcomer.local_addr(),
            }));
        }
        a.process_pending_evictions().await;
        {
            let st = a.state.lock().await;
            let all = st.closest_nodes(&a_id, usize::MAX);
            assert!(
                all.iter().any(|n| n.id == live.node_id()),
                "an incumbent that answers its ping keeps the slot"
            );
            assert!(all.iter().all(|n| n.id != [0x77; 20]));
            assert!(
                all.iter().all(|n| n.addr != mute_addr),
                "a silent incumbent is evicted"
            );
            assert!(all.iter().any(|n| n.id == newcomer.node_id()));
            assert!(st.pending_evictions.is_empty());
        }
        for n in [&a, &live, &newcomer] {
            n.shutdown().await;
        }
        for m in [&ch_a.mux, &ch_live.mux, &ch_new.mux] {
            m.shutdown().await;
        }
    }

    /// Distinct private addresses: BEP-42-exempt (equally trusted), one candidate per IP.
    fn lan_candidate(i: u16, dist_byte: u8) -> ([u8; 20], SocketAddr) {
        let mut id = [0u8; 20];
        id[0] = dist_byte;
        id[18] = (i >> 8) as u8;
        id[19] = i as u8;
        (id, sock(&format!("10.{}.{}.1:6881", i >> 8, i & 0xff)))
    }

    #[test]
    fn lookup_terminates_when_k_closest_have_answered_and_never_exceeds_query_budget() {
        let target = [0u8; 20];
        // 12 honest candidates; the lookup must stop after the 8 closest answered.
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        for i in 0..12u16 {
            let (id, addr) = lan_candidate(i, 0x10 + i as u8);
            assert!(lk.admit(id, addr));
        }
        let mut rounds = 0;
        loop {
            let batch = lk.next_batch(LOOKUP_ALPHA);
            if batch.is_empty() {
                break;
            }
            assert!(batch.len() <= LOOKUP_ALPHA);
            rounds += 1;
            for (addr, id) in batch {
                assert!(lk.on_response(addr, Some(id)));
            }
        }
        assert_eq!(rounds, 2);
        assert_eq!(lk.queries_sent, K_BUCKET_SIZE);
        assert!(lk.converged());
        assert_eq!(lk.closest_responded(K_BUCKET_SIZE).len(), K_BUCKET_SIZE);

        // Adversarial: every response refers 16 fresh, ever-closer candidates. The lookup
        // still ends, having sent at most MAX_LOOKUP_QUERIES queries, with at most 8 new
        // candidates accepted per responder.
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        let (id, addr) = lan_candidate(0, 0xF0);
        lk.admit(id, addr);
        let mut next = 1u16;
        let mut rounds = 0;
        loop {
            let batch = lk.next_batch(LOOKUP_ALPHA);
            if batch.is_empty() {
                break;
            }
            rounds += 1;
            assert!(rounds <= MAX_LOOKUP_QUERIES, "lookup must terminate");
            for (addr, id) in batch {
                assert!(lk.on_response(addr, Some(id)));
                let closer = (0xE0u16.saturating_sub(next / 8)) as u8;
                let referrals: Vec<_> = (0..16)
                    .map(|_| {
                        next += 1;
                        lan_candidate(next, closer)
                    })
                    .collect();
                assert_eq!(
                    lk.add_referrals(addr, referrals),
                    MAX_LOOKUP_REFERRALS_PER_RESPONDER
                );
            }
        }
        assert_eq!(lk.queries_sent, MAX_LOOKUP_QUERIES);
        assert!(lk.next_batch(LOOKUP_ALPHA).is_empty());
        assert!(lk.cands.len() <= 1 + MAX_LOOKUP_QUERIES * MAX_LOOKUP_REFERRALS_PER_RESPONDER);
    }

    #[test]
    fn lookup_rejects_responder_id_mismatch_and_ignores_self_and_duplicates() {
        let target = [0u8; 20];
        let self_id = [0xEE; 20];
        let referrer = sock("10.200.0.1:6881");
        let mut lk = LookupState::new(target, self_id, MAX_LOOKUP_QUERIES);
        let (liar_id, liar_addr) = lan_candidate(1, 0x01); // referred as "adjacent" to target
        let (honest_id, honest_addr) = lan_candidate(2, 0x40);
        assert!(lk.admit_claim(liar_id, liar_addr, Some(referrer)));
        assert!(lk.admit_claim(honest_id, honest_addr, Some(referrer)));
        assert!(
            !lk.admit_claim(honest_id, honest_addr, Some(referrer)),
            "duplicate address"
        );
        assert!(
            !lk.admit(self_id, sock("10.9.9.9:6881")),
            "never query ourselves"
        );
        assert!(!lk.admit([1; 20], sock("10.9.9.8:0")), "port 0");

        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch.len(), 2);
        // The "adjacent" node answers, but under another ID than it was referred with: the
        // response does not count, and (the caller) discards its referrals.
        let actual_id = [0x99; 20];
        assert!(!lk.on_response(liar_addr, Some(actual_id)));
        assert!(lk.on_response(honest_addr, Some(honest_id)));
        assert_eq!(lk.closest_responded(8), vec![honest_addr]);
        // A response without any ID, or from an address we never queried, counts for nothing.
        let (id3, addr3) = lan_candidate(3, 0x50);
        lk.admit(id3, addr3);
        assert!(!lk.on_response(addr3, Some(id3)), "not in flight yet");
        // The mismatching node is asked once more, now under the ID it reported itself - so a
        // referrer cannot delete an honest node from a lookup by lying about its ID - and is
        // then ranked by that real (here: far) ID instead of the adjacent one invented for it.
        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch.len(), 2);
        assert!(batch.contains(&(addr3, id3)));
        assert!(batch.contains(&(liar_addr, actual_id)));
        assert!(!lk.on_response(addr3, None));
        assert!(lk.on_response(liar_addr, Some(actual_id)));
        assert_eq!(lk.closest_responded(8), vec![honest_addr, liar_addr]);
        // Failed addresses are never re-admitted through later referrals.
        assert!(!lk.admit(liar_id, liar_addr));
        assert!(!lk.admit(id3, addr3));
        assert!(lk.next_batch(LOOKUP_ALPHA).is_empty());

        // A node that reports a different ID every time gets exactly one second chance.
        let mut lk = LookupState::new(target, self_id, MAX_LOOKUP_QUERIES);
        lk.admit(liar_id, liar_addr);
        assert_eq!(lk.next_batch(LOOKUP_ALPHA), vec![(liar_addr, liar_id)]);
        assert!(!lk.on_response(liar_addr, Some([0x91; 20])));
        assert_eq!(lk.next_batch(LOOKUP_ALPHA), vec![(liar_addr, [0x91; 20])]);
        assert!(!lk.on_response(liar_addr, Some([0x92; 20])));
        assert!(lk.next_batch(LOOKUP_ALPHA).is_empty());
        assert!(lk.closest_responded(8).is_empty());
        assert_eq!(lk.queries_sent, 2);
        // Reporting OUR id, or none at all, earns no second chance.
        let mut lk = LookupState::new(target, self_id, MAX_LOOKUP_QUERIES);
        lk.admit(liar_id, liar_addr);
        lk.admit(honest_id, honest_addr);
        lk.next_batch(LOOKUP_ALPHA);
        assert!(!lk.on_response(liar_addr, Some(self_id)));
        assert!(!lk.on_response(honest_addr, None));
        assert!(lk.next_batch(LOOKUP_ALPHA).is_empty());

        // The opposite lie: an honest node listed under a FAR invented ID (so it would sort
        // last and never be asked) before an honest responder refers it under its real, close
        // ID. The closest claim wins, so the node is asked under its real ID and counts.
        let mut lk = LookupState::new(target, self_id, MAX_LOOKUP_QUERIES);
        let (close_id, close_addr) = lan_candidate(7, 0x01);
        let (mid_id, mid_addr) = lan_candidate(8, 0x30);
        let attacker = sock("10.66.0.1:6881");
        let honest_referrer = sock("10.77.0.1:6881");
        assert_eq!(
            lk.add_referrals(attacker, vec![([0xF0; 20], close_addr)]),
            1
        );
        assert!(lk.admit(mid_id, mid_addr));
        assert_eq!(
            lk.add_referrals(honest_referrer, vec![(close_id, close_addr)]),
            1,
            "the closer claim replaces the far one"
        );
        // A later, farther claim does not undo it; nor does any hearsay touch a verified ID.
        assert_eq!(
            lk.add_referrals(attacker, vec![([0xF1; 20], close_addr)]),
            0
        );
        assert_eq!(lk.add_referrals(attacker, vec![([0x00; 20], mid_addr)]), 0);
        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch[0], (close_addr, close_id));
        assert!(batch.contains(&(mid_addr, mid_id)));
        assert!(lk.on_response(close_addr, Some(close_id)));
        assert!(lk.on_response(mid_addr, Some(mid_id)));
        assert_eq!(lk.closest_responded(8), vec![close_addr, mid_addr]);
        // And a CLOSER lie about a pending honest node costs one query, then the node is
        // judged under the ID it reports, while the liar loses credit as a referrer.
        let mut lk = LookupState::new(target, self_id, MAX_LOOKUP_QUERIES);
        let (real_id, real_addr) = lan_candidate(9, 0x40);
        lk.add_referrals(honest_referrer, vec![(real_id, real_addr)]);
        lk.add_referrals(attacker, vec![([0x00; 20], real_addr)]);
        assert_eq!(lk.next_batch(LOOKUP_ALPHA), vec![(real_addr, [0x00; 20])]);
        assert!(!lk.on_response(real_addr, Some(real_id)));
        assert!(lk.referrer_demoted(attacker));
        assert_eq!(lk.next_batch(LOOKUP_ALPHA), vec![(real_addr, real_id)]);
        assert!(lk.on_response(real_addr, Some(real_id)));
        assert_eq!(lk.closest_responded(8), vec![real_addr]);
    }

    #[test]
    fn lookup_caps_live_candidates_per_ip_and_prefix_and_frees_them_on_failure() {
        let target = [0u8; 20];
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        let id = |n: u8| {
            let mut id = [0u8; 20];
            id[19] = n;
            id
        };
        let attacker = sock("192.0.2.66:6881");
        let honest = sock("192.0.2.77:6881");
        let host7: IpAddr = "198.51.100.7".parse().unwrap();
        // One responder lists 6 ports on one public IP plus 6 more hosts of the same /24.
        let mut referrals = Vec::new();
        for port in 0..6u16 {
            referrals.push((
                id(port as u8 + 1),
                sock(&format!("198.51.100.7:{}", 7000 + port)),
            ));
        }
        for host in 20..26u8 {
            referrals.push((id(host), sock(&format!("198.51.100.{host}:6881"))));
        }
        let added = lk.add_referrals(attacker, referrals);
        assert_eq!(added, MAX_LOOKUP_CANDIDATES_PER_PREFIX);
        let on_ip = lk.cands.iter().filter(|c| c.addr.ip() == host7).count();
        assert_eq!(on_ip, MAX_LOOKUP_CANDIDATES_PER_IP);

        // Only one per IP and two per /24 are ever in flight / answered at once.
        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch.len(), MAX_LOOKUP_ACTIVE_PER_PREFIX);
        let ips: HashSet<IpAddr> = batch.iter().map(|(a, _)| a.ip()).collect();
        assert_eq!(ips.len(), batch.len());
        let first_on_ip = batch
            .iter()
            .find(|(a, _)| a.ip() == host7)
            .copied()
            .expect("closest claimed ID is on 198.51.100.7");
        let other = batch
            .iter()
            .find(|(a, _)| *a != first_on_ip.0)
            .copied()
            .unwrap();
        // While they are in flight (or once answered) nothing else from the /24 is selectable.
        assert!(lk.ordered_selectable().is_empty());
        assert!(lk.on_response(other.0, Some(other.1)));
        // The bogus referrals for the IP fail one after the other (never two at once)...
        lk.on_failure(first_on_ip.0);
        let retry = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].0.ip(), host7);
        assert_ne!(retry[0].0, first_on_ip.0);
        lk.on_failure(retry[0].0);
        // ...and do not shadow the real node behind that address: referred by an honest
        // responder afterwards, it is admitted, asked and counted.
        let real = (id(7), sock("198.51.100.7:6881"));
        assert_eq!(lk.add_referrals(honest, vec![real]), 1);
        assert_eq!(lk.next_batch(LOOKUP_ALPHA), vec![(real.1, real.0)]);
        assert!(lk.on_response(real.1, Some(real.0)));
        assert!(lk.closest_responded(8).contains(&real.1));
        // One answering node per IP per lookup: nothing more is admitted there.
        assert!(!lk.admit(id(99), sock("198.51.100.7:9999")));
        // A private/LAN subnet is not prefix-capped (only per IP): a local cluster in one
        // /24 stays fully usable, exactly as before.
        let mut lan = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        for host in 1..=8u8 {
            assert!(lan.admit(id(host), sock(&format!("10.1.2.{host}:6881"))));
        }
        assert_eq!(lan.next_batch(LOOKUP_ALPHA).len(), LOOKUP_ALPHA);
        // IPv6: one /48 is one address for every purpose.
        let mut v6 = Vec::new();
        for i in 1..=6u16 {
            v6.push((
                id(100 + i as u8),
                sock(&format!("[2001:db8:5:{i}::1]:6881")),
            ));
        }
        assert_eq!(lk.add_referrals(attacker, v6), MAX_LOOKUP_CANDIDATES_PER_IP);
        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch.iter().filter(|(a, _)| a.is_ipv6()).count(), 1);
    }

    /// Regression (review finding 1b): dead referrals on an honest node's IP and /24 used to
    /// consume the admission counters for the rest of the lookup.
    #[test]
    fn lookup_failed_bogus_referrals_never_shadow_the_real_nodes() {
        let target = [0x80u8; 20];
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        let near = |n: u8| {
            let mut id = target;
            id[19] = n;
            id
        };
        // Attacker: 2 dead ports on the honest node's IP, 2 dead hosts in its /24, plus 2
        // dead ports on another honest IP in a different /24.
        let bogus = vec![
            (near(1), sock("198.51.100.7:1111")),
            (near(2), sock("198.51.100.7:2222")),
            (near(3), sock("198.51.100.8:6881")),
            (near(4), sock("198.51.100.9:6881")),
            (near(5), sock("203.0.113.5:1111")),
            (near(6), sock("203.0.113.5:2222")),
        ];
        assert_eq!(lk.add_referrals(sock("192.0.2.66:6881"), bogus), 6);
        let honest_referrer = sock("192.0.2.77:6881");
        loop {
            let b = lk.next_batch(LOOKUP_ALPHA);
            if b.is_empty() {
                break;
            }
            for (a, _) in b {
                lk.on_failure(a);
            }
        }
        // An honest responder now refers the real nodes: all are admitted and asked.
        let honest = vec![
            ([0x81u8; 20], sock("198.51.100.7:6881")),
            ([0x82u8; 20], sock("198.51.100.200:6881")),
            ([0x83u8; 20], sock("203.0.113.5:6881")),
        ];
        assert_eq!(lk.add_referrals(honest_referrer, honest.clone()), 3);
        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch.len(), 3);
        for (id, addr) in &honest {
            assert!(batch.contains(&(*addr, *id)));
            assert!(lk.on_response(*addr, Some(*id)));
        }
        assert!(lk.converged());
        assert_eq!(lk.closest_responded(8).len(), 3);

        // Same round: an honest referral processed while a dead port on the same IP is still
        // in flight (responses are handled in batch order) is admitted, held back only from
        // being queried in parallel with it, and asked once the dead port has failed.
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        lk.add_referrals(
            sock("192.0.2.66:6881"),
            vec![(near(1), sock("198.51.100.7:1111"))],
        );
        assert_eq!(
            lk.next_batch(LOOKUP_ALPHA),
            vec![(sock("198.51.100.7:1111"), near(1))]
        );
        let real = ([0x81u8; 20], sock("198.51.100.7:6881"));
        assert_eq!(lk.add_referrals(honest_referrer, vec![real]), 1);
        assert!(lk.ordered_selectable().is_empty());
        lk.on_failure(sock("198.51.100.7:1111"));
        assert_eq!(lk.next_batch(LOOKUP_ALPHA), vec![(real.1, real.0)]);
    }

    /// Regression (review finding 1a): an attacker that crawled the true closest nodes lists
    /// their real addresses under a far invented ID; the first claim used to stick, so they
    /// sorted last and the lookup converged without ever asking them.
    #[test]
    fn lookup_reaches_true_closest_nodes_despite_far_id_poisoning() {
        let target = [0x80u8; 20];
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        // True K closest honest nodes: 8 public /24s, ~150 shared bits with the target.
        let closest: Vec<([u8; 20], SocketAddr)> = (0..8u8)
            .map(|i| {
                let mut id = target;
                id[19] = i + 1;
                (id, sock(&format!("203.0.{}.9:6881", 10 + i)))
            })
            .collect();
        // Medium honest nodes (~8 shared bits).
        let medium: Vec<([u8; 20], SocketAddr)> = (0..8u8)
            .map(|i| {
                let mut id = target;
                id[1] ^= 0x80;
                id[19] = i;
                (id, sock(&format!("185.1.{}.9:6881", 10 + i)))
            })
            .collect();
        let attacker = ([0x81u8; 20], sock("192.0.99.1:6881"));
        let mid = ([0x90u8; 20], sock("100.200.0.1:6881"));
        lk.admit(attacker.0, attacker.1);
        lk.admit(mid.0, mid.1);
        let real_id = |a: SocketAddr| {
            closest
                .iter()
                .chain(medium.iter())
                .find(|(_, x)| *x == a)
                .map(|(i, _)| *i)
        };
        let mut queried_closest = HashSet::new();
        let mut first = true;
        loop {
            let b = lk.next_batch(LOOKUP_ALPHA);
            if b.is_empty() {
                break;
            }
            for (a, expected) in b {
                if closest.iter().any(|(_, h)| *h == a) {
                    queried_closest.insert(a);
                }
                let id = real_id(a).unwrap_or(expected);
                if !lk.on_response(a, Some(id)) {
                    continue;
                }
                if a == attacker.1 {
                    let poison: Vec<_> = closest
                        .iter()
                        .map(|(_, addr)| ([0x7f; 20], *addr))
                        .collect();
                    lk.add_referrals(a, poison);
                } else {
                    // Every honest node refers the true closest nodes (and, the first time,
                    // the medium ones).
                    let mut refs = closest.clone();
                    if first {
                        refs.extend(medium.iter().cloned());
                        first = false;
                    }
                    lk.add_referrals(a, refs);
                }
            }
        }
        assert_eq!(queried_closest.len(), closest.len());
        assert!(lk.converged());
        let mut got = lk.closest_responded(K_BUCKET_SIZE);
        let mut want: Vec<SocketAddr> = closest.iter().map(|(_, a)| *a).collect();
        got.sort();
        want.sort();
        assert_eq!(got, want);
        assert!(lk.queries_sent <= MAX_LOOKUP_QUERIES);
    }

    #[test]
    fn lookup_reserves_half_of_each_round_for_closest_bep42_compliant_candidates() {
        let target = [0x80u8; 20];
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        // 8 non-compliant Sybils with IDs minted right next to the target, referred to us...
        let mut sybils = Vec::new();
        for i in 0..8u8 {
            let ip = format!("198.51.{i}.9");
            let mut id = target;
            id[19] = i + 1;
            assert!(!bep42_node_id_matches_ip(&id, ip.parse().unwrap()));
            sybils.push((id, sock(&format!("{ip}:6881"))));
        }
        assert_eq!(lk.add_referrals(sock("192.0.2.66:6881"), sybils.clone()), 8);
        // ...and 4 compliant nodes from our routing table whose (address-dictated) IDs are
        // much farther away.
        let mut compliant = Vec::new();
        for i in 0..4u8 {
            let ip = format!("203.0.{i}.9");
            compliant.push((compliant_top_bucket_id(&ip, i), sock(&format!("{ip}:6881"))));
        }
        for &(id, addr) in &compliant {
            assert!(lk.admit(id, addr));
        }

        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch.len(), LOOKUP_ALPHA);
        let compliant_in_batch = batch
            .iter()
            .filter(|(a, _)| compliant.iter().any(|(_, c)| c == a))
            .count();
        assert_eq!(compliant_in_batch, LOOKUP_ALPHA / 2);
        // Sybils that answer do not end the lookup while closer compliant nodes are unasked.
        for (addr, id) in batch {
            assert!(lk.on_response(addr, Some(id)));
        }
        assert!(!lk.converged());
        let batch = lk.next_batch(LOOKUP_ALPHA);
        let compliant_in_batch = batch
            .iter()
            .filter(|(a, _)| compliant.iter().any(|(_, c)| c == a))
            .count();
        assert_eq!(compliant_in_batch, 2);

        // Among equally-close candidates (same shared prefix length) compliant ones go first.
        let mut lk = LookupState::new([0u8; 20], [0xEE; 20], MAX_LOOKUP_QUERIES);
        let c_ip = "203.0.113.9";
        let c_id = compliant_top_bucket_id(c_ip, 3);
        let mut n_id = c_id;
        n_id[19] ^= 0x10; // same leading bits, marginally "closer" or farther
        n_id[1] ^= 0x01;
        let n_ip: IpAddr = "198.51.100.9".parse().unwrap();
        assert!(!bep42_node_id_matches_ip(&n_id, n_ip));
        lk.admit(n_id, SocketAddr::new(n_ip, 6881));
        lk.admit(c_id, sock(&format!("{c_ip}:6881")));
        assert_eq!(lk.ordered_selectable()[0].1, c_id);

        // Compliance is only a claim until the node answers: a referrer can name any public
        // address with an ID that is BEP-42-valid for it and adjacent to the target. Such
        // referrals get at most one lane slot per referrer per round, and none once the
        // referrer's referrals have failed more often than they answered. (They still compete
        // by distance in the other half, like any referral.)
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        let fakes = fake_compliant_referrals(&target, 4);
        let referrer = sock("192.0.2.66:6881");
        assert_eq!(lk.add_referrals(referrer, fakes.clone()), 4);
        for &(id, addr) in &compliant {
            lk.admit(id, addr);
        }
        let is_fake = |a: &SocketAddr| fakes.iter().any(|(_, f)| f == a);
        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch.iter().filter(|(a, _)| is_fake(a)).count(), 2);
        assert_eq!(batch.iter().filter(|(a, _)| !is_fake(a)).count(), 2);
        for (a, id) in batch {
            if is_fake(&a) {
                lk.on_failure(a); // a third party's address: nobody answers
            } else {
                assert!(lk.on_response(a, Some(id)));
            }
        }
        assert!(lk.referrer_demoted(referrer));
        assert!(lk
            .cands
            .iter()
            .filter(|c| is_fake(&c.addr))
            .all(|c| !lk.lane_compliant(c)));
        // The two remaining routing-table nodes (compliant, answered us before) keep the lane.
        let batch = lk.next_batch(LOOKUP_ALPHA);
        assert_eq!(batch.iter().filter(|(a, _)| !is_fake(a)).count(), 2);
    }

    /// `n` public addresses, one per /24, each with a BEP-42-valid ID sharing at least 16
    /// leading bits with `target` (what an attacker finds by searching the address space).
    fn fake_compliant_referrals(target: &[u8; 20], n: usize) -> Vec<([u8; 20], SocketAddr)> {
        let mut fakes = Vec::new();
        let mut ip_u32: u32 = u32::from(Ipv4Addr::new(45, 0, 0, 1));
        while fakes.len() < n {
            // Next /24, and a different last octet (the BEP-42 mask keeps all of its bits).
            ip_u32 = ip_u32.wrapping_add(257);
            let ip = IpAddr::V4(Ipv4Addr::from(ip_u32));
            if crate::webseed::is_non_public_ip(ip) {
                continue;
            }
            for r in 0..8u8 {
                let mut entropy = *target;
                entropy[19] = (target[19] & 0xf8) | r;
                let id = bep42_node_id_for_ip(ip, entropy);
                if shared_prefix_bits(&id, target) >= 16 {
                    assert!(bep42_node_id_matches_ip(&id, ip));
                    fakes.push((id, SocketAddr::new(ip, 6881)));
                    break;
                }
            }
        }
        fakes
    }

    /// Regression (review finding 2): the compliant half of every round used to go to
    /// referrals merely CLAIMED to be compliant, so two answering Sybils could spend the
    /// lookup's deadline on dead third-party addresses while honest compliant nodes from our
    /// routing table waited.
    #[test]
    fn lookup_compliant_lane_is_not_captured_by_fake_compliant_referrals() {
        let target: [u8; 20] = [
            0x5a, 0x3c, 0xe9, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02,
        ];
        let fakes = fake_compliant_referrals(&target, 16);
        let mut lk = LookupState::new(target, [0xEE; 20], MAX_LOOKUP_QUERIES);
        // Routing-table seeds: 2 non-compliant Sybils adjacent to the target, 6 honest
        // compliant nodes.
        let mut sybils = Vec::new();
        for i in 0..2u8 {
            let mut id = target;
            id[19] ^= 0x80 | i;
            sybils.push((id, sock(&format!("192.0.{}.10:6881", 50 + i))));
        }
        let mut honest = Vec::new();
        for i in 0..6u8 {
            let ip: IpAddr = format!("100.{}.7.9", 128 + i).parse().unwrap();
            let id = bep42_node_id_for_ip(ip, [i.wrapping_mul(29); 20]);
            assert!(bep42_node_id_matches_ip(&id, ip));
            honest.push((id, SocketAddr::new(ip, 6881)));
        }
        for &(id, a) in sybils.iter().chain(honest.iter()) {
            lk.admit(id, a);
        }
        let mut fake_chunks = fakes.chunks(8);
        let mut honest_queried = 0;
        let mut fake_queried = 0;
        // Each round in which a query times out costs RPC_TIMEOUT: LOOKUP_DEADLINE allows
        // this many such rounds.
        let rounds = (LOOKUP_DEADLINE.as_secs() / RPC_TIMEOUT.as_secs()) as usize;
        for _ in 0..rounds {
            let b = lk.next_batch(LOOKUP_ALPHA);
            if b.is_empty() {
                break;
            }
            for (a, id) in b {
                if sybils.iter().any(|(_, s)| *s == a) {
                    assert!(lk.on_response(a, Some(id)));
                    if let Some(chunk) = fake_chunks.next() {
                        lk.add_referrals(a, chunk.to_vec());
                    }
                } else if honest.iter().any(|(_, h)| *h == a) {
                    honest_queried += 1;
                    assert!(lk.on_response(a, Some(id)));
                } else {
                    fake_queried += 1;
                    lk.on_failure(a); // third-party IP, no DHT node there
                }
            }
        }
        assert_eq!(
            honest_queried,
            honest.len(),
            "every honest compliant seed is asked"
        );
        assert!(fake_queried < rounds * LOOKUP_ALPHA - 2, "{fake_queried}");
    }

    #[test]
    fn announce_targets_cannot_be_only_noncompliant_nodes_of_one_network() {
        let target = [0x80u8; 20];
        let near = |n: u8| {
            let mut id = target;
            id[19] = n;
            id
        };
        let none = HashSet::new();
        // 1. Eclipse shape: only non-compliant token holders, all in one /24 -> announce nowhere.
        let one_net: Vec<_> = (1..=5u8)
            .map(|h| (near(h), sock(&format!("198.51.100.{h}:6881")), vec![h]))
            .collect();
        assert!(select_announce_targets(one_net.clone(), &target, K_BUCKET_SIZE, &none).is_empty());
        let one_v6 = vec![(near(1), sock("[2001:db8:1:2::3]:6881"), vec![1])];
        assert!(select_announce_targets(one_v6, &target, K_BUCKET_SIZE, &none).is_empty());
        // ...unless that /24 is a network the operator configured as DHT bootstrap: a Pipe
        // fleet on one public /24 that bootstraps only from itself never gathers the votes to
        // adopt BEP-42 IDs, and must still be able to announce to itself (at most 2 per /24).
        let fleet: HashSet<IpAddr> = [diversity_prefix("198.51.100.1".parse().unwrap())].into();
        let picked = select_announce_targets(one_net, &target, K_BUCKET_SIZE, &fleet);
        assert_eq!(picked.len(), MAX_ANNOUNCE_TARGETS_PER_PREFIX);

        // 2. Non-compliant nodes spread over several networks are still usable (the public DHT
        //    is not universally compliant), at most 2 per /24.
        let mut spread: Vec<_> = (1..=5u8)
            .map(|h| (near(h), sock(&format!("198.51.100.{h}:6881")), vec![h]))
            .collect();
        spread.push((near(9), sock("192.0.2.1:6881"), vec![9]));
        let picked = select_announce_targets(spread, &target, K_BUCKET_SIZE, &none);
        assert_eq!(picked.len(), MAX_ANNOUNCE_TARGETS_PER_PREFIX + 1);

        // 3. Ten adjacent non-compliant Sybils (distinct networks) cannot crowd out compliant
        //    token holders: they get at most half of the K slots.
        let mut tokens = Vec::new();
        for i in 0..10u8 {
            tokens.push((
                near(i + 1),
                sock(&format!("198.51.{i}.9:6881")),
                b"nc".to_vec(),
            ));
        }
        for i in 0..6u8 {
            let ip = format!("203.0.{i}.9");
            tokens.push((
                compliant_top_bucket_id(&ip, i),
                sock(&format!("{ip}:6881")),
                b"ok".to_vec(),
            ));
        }
        let picked = select_announce_targets(tokens, &target, K_BUCKET_SIZE, &none);
        assert_eq!(picked.len(), K_BUCKET_SIZE);
        assert_eq!(
            picked.iter().filter(|(_, t)| t == b"nc").count(),
            MAX_NONCOMPLIANT_PER_BUCKET
        );
        assert_eq!(picked.iter().filter(|(_, t)| t == b"ok").count(), 4);
        // Closest first within what was admitted.
        assert_eq!(picked[0].0, sock("198.51.0.9:6881"));

        // 4. With fewer compliant holders than half, non-compliant ones fill the remainder.
        let mut tokens = Vec::new();
        for i in 0..10u8 {
            tokens.push((
                near(i + 1),
                sock(&format!("198.51.{i}.9:6881")),
                b"nc".to_vec(),
            ));
        }
        tokens.push((
            compliant_top_bucket_id("203.0.1.9", 1),
            sock("203.0.1.9:6881"),
            b"ok".to_vec(),
        ));
        let picked = select_announce_targets(tokens, &target, K_BUCKET_SIZE, &none);
        assert_eq!(picked.len(), K_BUCKET_SIZE);
        assert_eq!(picked.iter().filter(|(_, t)| t == b"ok").count(), 1);

        // 5. Loopback/private clusters (BEP-42-exempt) are unaffected.
        let local: Vec<_> = (1..=3u16)
            .map(|p| {
                (
                    near(p as u8),
                    sock(&format!("127.0.0.1:{}", 7000 + p)),
                    vec![1],
                )
            })
            .collect();
        assert_eq!(
            select_announce_targets(local, &target, K_BUCKET_SIZE, &none).len(),
            3
        );
    }
}
