//! Storage budget enforcement, free-disk floor checks, endangered-first adoption planner,
//! over-replicated rebalancing, and local sovereignty guards.
//!
//! # Catalog seeder counts are claims, not facts
//!
//! `SwarmCatalogEntry::active_seeders` is whatever the control plane counted from node
//! heartbeats. In a permissionless network a few machines can register many identities and make
//! any archive look over-replicated (or keep one looking endangered as bait). Adoption only
//! ever adds data, so a wrong count there costs priority, not data. Eviction destroys a replica,
//! so the rebalancer treats the counts as a hint and bounds what they can do on their own:
//!
//! - counts above [`plausible_seeder_cap`] are read as the cap, so an absurd number cannot steer
//!   which archive goes first;
//! - among equally "over-replicated" archives the most recently adopted goes first, so
//!   different nodes do not all drop the same archive;
//! - the longest-held half (by bytes) of a node's unpinned, catalog-listed archives is a
//!   protected core that catalog counts can never evict ([`PROTECTED_CORE_PERCENT`]);
//! - hysteresis ([`REBALANCE_HYSTERESIS_HOLD_PERIODS`]): an archive is only a victim once it
//!   has been held that many `min_hold_secs` periods, and an archive evicted for rebalancing is
//!   not adopted again for as long, so counts that flip back and forth cannot make the node
//!   download and delete the same data every reconcile period;
//! - what the node observed itself ([`LocalSwarmEvidence`], optional) overrides the catalog: an
//!   archive it served a real volume of recently ([`recent_upload_threshold_bytes`]) stays, and
//!   while it has not measured its uploads for a full window yet nothing is evicted at all.
//!
//! Seeder counts the node could sample itself (DHT `get_peers`, PEX, tracker replies) are not
//! used: in a permissionless network those are as easy to inflate with many addresses as the
//! catalog's counts are.

use crate::catalog::{SwarmCatalogEntry, MAX_HEARTBEAT_REPORTS};
use crate::config::{AdoptionStrategy, BtConfig};
use crate::error::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiskHeadroom {
    pub volume_total_bytes: u64,
    pub volume_available_bytes: u64,
    pub required_free_floor_bytes: u64,
    pub headroom_above_floor_bytes: u64,
}

/// Measure filesystem free space at `path` and compute remaining safe headroom above the
/// `max(min_free_space_bytes, min_free_percent * volume_total)` floor.
pub fn measure_disk_headroom(path: &Path, cfg: &BtConfig) -> Result<DiskHeadroom> {
    std::fs::create_dir_all(path)?;
    let total = fs2::total_space(path)?;
    let avail = fs2::available_space(path)?;
    let safe_pct = if cfg.min_free_percent.is_finite() {
        cfg.min_free_percent.clamp(0.0, 100.0)
    } else {
        15.0
    };
    let pct_floor = ((total as f64) * (safe_pct / 100.0)).round() as u64;
    let floor = cfg.min_free_space_bytes.max(pct_floor);
    Ok(DiskHeadroom {
        volume_total_bytes: total,
        volume_available_bytes: avail,
        required_free_floor_bytes: floor,
        headroom_above_floor_bytes: avail.saturating_sub(floor),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManagedArchive {
    pub infohash_v2: String,
    pub infohash_v1: String,
    pub torrent_name: String,
    pub namespace: String,
    pub name: String,
    pub tag: String,
    pub total_bytes: u64,
    pub pinned: bool,
    pub delisted_remote: bool,
    pub adopted_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bep44_record: Option<crate::manifest::Bep44Envelope>,
    /// Empty means seeding the whole archive; non-empty means piece-aligned BEP-47 slice seeding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slice_files: Vec<String>,
    /// When every piece of the archive on disk was last hashed again (the periodic scrub).
    /// `None` until the first scrub, which is due a scrub interval after `adopted_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrubbed_at: Option<DateTime<Utc>>,
    /// BEP-27 private torrent flag: excluded from public control-plane heartbeats, catalog
    /// delisting actions, and `--watch-dir` exports.
    #[serde(default)]
    pub is_private: bool,
}

/// Share (percent of bytes) of a node's unpinned, catalog-listed archives that forms the
/// protected core: the longest-held archives up to this share are never evicted for
/// rebalancing on the strength of catalog seeder counts alone.
pub const PROTECTED_CORE_PERCENT: u64 = 50;

/// An archive this node served a real volume of (see [`recent_upload_threshold_bytes`]) within
/// this many seconds is never a rebalancing victim (only known when the caller supplies
/// [`LocalSwarmEvidence::last_upload_at`]).
pub const RECENT_UPLOAD_PROTECTION_SECS: i64 = 6 * 3600;

/// Smallest upload volume within [`RECENT_UPLOAD_PROTECTION_SECS`] that marks an archive as in
/// use. A ut_metadata exchange or a few 16 KiB blocks served to a DHT crawler are far below it.
pub const MIN_RECENT_UPLOAD_BYTES: u64 = 8 * 1024 * 1024;
/// ... and for large archives at least this fraction (1/N) of the archive ...
pub const RECENT_UPLOAD_ARCHIVE_FRACTION: u64 = 100;
/// ... but never more than this.
pub const MAX_RECENT_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024;

/// Rebalancing hysteresis, in `min_hold_secs` periods: an archive adopted more recently than
/// this is never a rebalancing victim, and an archive evicted for rebalancing more recently than
/// this is not adopted again. With the default one-hour `min_hold_secs` that is one day, which
/// bounds how often forged seeder counts can make a node re-download the same slot.
pub const REBALANCE_HYSTERESIS_HOLD_PERIODS: u64 = 24;

/// Catalog seeder counts above this are treated as exactly this value: four times the
/// over-replication threshold, and at least 100.
pub fn plausible_seeder_cap(cfg: &BtConfig) -> u32 {
    cfg.over_replicated_threshold.saturating_mul(4).max(100)
}

/// Upload volume within [`RECENT_UPLOAD_PROTECTION_SECS`] that makes an archive of
/// `total_bytes` count as recently uploaded: 1% of it, at least 8 MiB and at most 1 GiB, and
/// never more than one full copy of a small archive.
pub fn recent_upload_threshold_bytes(total_bytes: u64) -> u64 {
    (total_bytes / RECENT_UPLOAD_ARCHIVE_FRACTION)
        .clamp(MIN_RECENT_UPLOAD_BYTES, MAX_RECENT_UPLOAD_BYTES)
        .min(total_bytes.max(1))
}

/// Seconds a rebalancing decision holds (see [`REBALANCE_HYSTERESIS_HOLD_PERIODS`]).
pub fn rebalance_hold_secs(cfg: &BtConfig) -> i64 {
    i64::try_from(
        cfg.min_hold_secs
            .saturating_mul(REBALANCE_HYSTERESIS_HOLD_PERIODS),
    )
    .unwrap_or(i64::MAX)
}

/// What this node observed about its own swarms and did itself. Unlike catalog counts, none of
/// it can be changed by other parties' reports to the control plane. Every map is keyed by
/// `infohash_v2`. The default (no evidence) leaves the catalog-only planner unchanged.
#[derive(Clone, Debug, Default)]
pub struct LocalSwarmEvidence {
    /// Archives this node served at least [`recent_upload_threshold_bytes`] of within
    /// [`RECENT_UPLOAD_PROTECTION_SECS`], with the time of that upload (see
    /// [`UploadLedger::recent_uploads`]).
    pub last_upload_at: HashMap<String, DateTime<Utc>>,
    /// `true` while the node has not measured its uploads for a whole
    /// [`RECENT_UPLOAD_PROTECTION_SECS`] window (first start, upgrade, after downtime). A missing
    /// [`Self::last_upload_at`] entry then means "unknown", not "no demand", so no archive is
    /// evicted for rebalancing until the window is covered.
    pub upload_window_incomplete: bool,
    /// When this node evicted an archive for rebalancing; such an archive is not adopted again
    /// within [`rebalance_hold_secs`].
    pub rebalance_evicted_at: HashMap<String, DateTime<Utc>>,
}

/// Width of one [`UploadLedger`] bucket.
pub const UPLOAD_LEDGER_BUCKET_SECS: i64 = 15 * 60;

/// Upload volume this node served per archive, in [`UPLOAD_LEDGER_BUCKET_SECS`] buckets covering
/// the last [`RECENT_UPLOAD_PROTECTION_SECS`]. It is persisted with the daemon state, so a
/// restart neither wipes it nor makes the first reconcile after start read "no data" as "no
/// demand".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadLedger {
    /// Unix time since which uploads have been sampled without a gap (`None`: never).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_since: Option<i64>,
    /// Unix time of the last sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sample_at: Option<i64>,
    /// `infohash_v2` -> `(bucket start, bytes uploaded)`, oldest first.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub buckets: HashMap<String, Vec<(i64, u64)>>,
}

impl UploadLedger {
    /// Start a sampling pass at `now`. When the previous sample is more than `max_gap_secs` old
    /// (the daemon was down, or this is the first sample ever) nothing is known about the gap,
    /// so the observation window starts again at `now`.
    pub fn begin_sample(&mut self, now: DateTime<Utc>, max_gap_secs: i64) {
        let now = now.timestamp();
        let continuous = self
            .last_sample_at
            .is_some_and(|last| now >= last && now - last <= max_gap_secs);
        if !continuous || self.observed_since.is_none() {
            self.observed_since = Some(now);
        }
        self.last_sample_at = Some(now);
    }

    /// Record `bytes` uploaded for `infohash_v2` since the previous sample.
    pub fn record(&mut self, infohash_v2: &str, bytes: u64, now: DateTime<Utc>) {
        if bytes == 0 {
            return;
        }
        let ts = now.timestamp();
        let start = ts - ts.rem_euclid(UPLOAD_LEDGER_BUCKET_SECS);
        let buckets = self.buckets.entry(infohash_v2.to_owned()).or_default();
        match buckets.last_mut() {
            Some((at, total)) if *at == start => *total = total.saturating_add(bytes),
            _ => buckets.push((start, bytes)),
        }
    }

    /// Forget buckets that left the window and archives for which `keep` is false.
    pub fn prune(&mut self, now: DateTime<Utc>, keep: impl Fn(&str) -> bool) {
        let oldest = now.timestamp() - RECENT_UPLOAD_PROTECTION_SECS - UPLOAD_LEDGER_BUCKET_SECS;
        self.buckets.retain(|ih, buckets| {
            buckets.retain(|(at, _)| *at >= oldest);
            !buckets.is_empty() && keep(ih)
        });
    }

    /// `false` until uploads have been sampled without a gap for a whole
    /// [`RECENT_UPLOAD_PROTECTION_SECS`] window.
    pub fn covers_window(&self, now: DateTime<Utc>) -> bool {
        self.observed_since
            .is_some_and(|since| now.timestamp() - since >= RECENT_UPLOAD_PROTECTION_SECS)
    }

    /// The managed archives this node served at least [`recent_upload_threshold_bytes`] of
    /// within the window, with the start of the newest bucket that counted.
    pub fn recent_uploads(
        &self,
        managed: &HashMap<String, ManagedArchive>,
        now: DateTime<Utc>,
    ) -> HashMap<String, DateTime<Utc>> {
        let window_start = now.timestamp() - RECENT_UPLOAD_PROTECTION_SECS;
        let mut out = HashMap::new();
        for (ih, buckets) in &self.buckets {
            let Some(arch) = managed.get(ih) else {
                continue;
            };
            let mut volume = 0u64;
            let mut newest = None;
            for &(at, bytes) in buckets {
                if at + UPLOAD_LEDGER_BUCKET_SECS > window_start {
                    volume = volume.saturating_add(bytes);
                    newest = Some(at.max(window_start).min(now.timestamp()));
                }
            }
            if volume >= recent_upload_threshold_bytes(arch.total_bytes) {
                if let Some(at) = newest.and_then(|at| DateTime::<Utc>::from_timestamp(at, 0)) {
                    out.insert(ih.clone(), at);
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcilePlan {
    /// Infohash v2s to adopt in full from the catalog.
    pub adopt: Vec<String>,
    /// `(infohash_v2, max_slice_bytes)` for models larger than remaining budget that qualify for
    /// piece-aligned BEP-47 slice seeding.
    pub adopt_slices: Vec<(String, u64)>,
    /// Infohash v2s to evict to make room for endangered models (rebalancing) or delisting sync.
    pub evict: Vec<String>,
    /// Subset of `evict` caused by remote delisting sync (separate from rebalancing evictions).
    pub delisted_evict: Vec<String>,
    /// Per-replacement rebalancing plan: `(adopt_infohash_v2, victim_infohash_v2s)` so each
    /// victim set is evicted ONLY if its specific replacement passes witness verification.
    pub rebalance_replacements: Vec<(String, Vec<String>)>,
    /// Infohash v2s that disappeared from the remote catalog (marked `delisted_remote`, kept locally by default).
    pub mark_delisted: Vec<String>,
    /// Infohash v2s that reappeared in the catalog and should clear `delisted_remote`.
    pub clear_delisted: Vec<String>,
}

/// Deterministically select a BEP-47 file/piece-aligned slice of `files` (each `(path, size_bytes)`)
/// that fits within `max_bytes`, rotated by `SHA-256(node_pubkey || infohash_v2)` so volunteer
/// nodes naturally cover complementary shards of a multi-TB archive.
pub fn select_deterministic_slice(
    node_pubkey: &str,
    infohash_v2: &str,
    files: &[(String, u64)],
    max_bytes: u64,
) -> (Vec<String>, u64) {
    use sha2::{Digest, Sha256};
    if files.is_empty() || max_bytes == 0 {
        return (Vec::new(), 0);
    }
    let mut h = Sha256::new();
    h.update(node_pubkey.as_bytes());
    h.update(b":");
    h.update(infohash_v2.as_bytes());
    let digest = h.finalize();
    let offset =
        u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8])) as usize % files.len();

    let mut chosen = Vec::new();
    let mut sum = 0u64;
    for i in 0..files.len() {
        let (path, size) = &files[(offset + i) % files.len()];
        if *size == 0 || sum.saturating_add(*size) <= max_bytes {
            chosen.push(path.clone());
            sum = sum.saturating_add(*size);
        }
    }
    (chosen, sum)
}

/// Pure, deterministic scheduling & rebalancing planner.
///
/// Invariants:
/// - Never exceeds `cfg.storage_budget_bytes`.
/// - Never breaches `disk_headroom_bytes` (free-space floor).
/// - Never evicts `pinned` archives.
/// - Never deletes remotely delisted archives unless `cfg.sync_delistings == true`.
/// - Only adopts `safe` format archives unless `cfg.allow_unsafe_formats == true`.
/// - Never evicts the protected core (see the module docs) because of catalog seeder counts.
pub fn plan_reconciliation(
    cfg: &BtConfig,
    managed: &HashMap<String, ManagedArchive>,
    catalog: &[SwarmCatalogEntry],
    disk_headroom_bytes: u64,
    now: DateTime<Utc>,
) -> ReconcilePlan {
    plan_reconciliation_with_options(
        cfg,
        managed,
        catalog,
        disk_headroom_bytes,
        now,
        true,
        &HashSet::new(),
    )
}

/// Extended reconciliation planner supporting truncated-catalog protection (`complete_catalog`)
/// and skipping previously un-sliceable oversized models (`unsliceable_ihs`).
pub fn plan_reconciliation_with_options(
    cfg: &BtConfig,
    managed: &HashMap<String, ManagedArchive>,
    catalog: &[SwarmCatalogEntry],
    disk_headroom_bytes: u64,
    now: DateTime<Utc>,
    complete_catalog: bool,
    unsliceable_ihs: &HashSet<String>,
) -> ReconcilePlan {
    plan_reconciliation_with_evidence(
        cfg,
        managed,
        catalog,
        disk_headroom_bytes,
        now,
        complete_catalog,
        unsliceable_ihs,
        &LocalSwarmEvidence::default(),
    )
}

/// The longest-held archives covering [`PROTECTED_CORE_PERCENT`] of the bytes of all unpinned,
/// non-delisted, catalog-listed archives. Oldest first, and the archive that crosses the share
/// is included, so the oldest archive is always protected however large it is (a node holding
/// a single archive protects it). Pinned and delisted archives are never rebalancing victims
/// anyway and do not count.
fn protected_core<'a>(
    managed: &'a HashMap<String, ManagedArchive>,
    catalog_map: &HashMap<&str, &SwarmCatalogEntry>,
) -> HashSet<&'a str> {
    let mut held: Vec<&ManagedArchive> = managed
        .values()
        .filter(|m| !m.pinned && !m.delisted_remote)
        .filter(|m| catalog_map.contains_key(m.infohash_v2.as_str()))
        .collect();
    held.sort_by(|a, b| {
        a.adopted_at
            .cmp(&b.adopted_at)
            .then_with(|| a.infohash_v2.cmp(&b.infohash_v2))
    });
    let total: u128 = held.iter().map(|m| u128::from(m.total_bytes)).sum();
    let share = total * u128::from(PROTECTED_CORE_PERCENT) / 100;
    let mut protected = HashSet::new();
    let mut kept: u128 = 0;
    for m in held {
        if !protected.is_empty() && kept >= share {
            break;
        }
        kept += u128::from(m.total_bytes);
        protected.insert(m.infohash_v2.as_str());
    }
    protected
}

/// [`plan_reconciliation_with_options`] plus the node's own observations and history, which take
/// precedence over catalog seeder counts:
/// - an archive the node served a real volume of within [`RECENT_UPLOAD_PROTECTION_SECS`] is
///   never evicted;
/// - while [`LocalSwarmEvidence::upload_window_incomplete`] is set nothing is evicted for
///   rebalancing;
/// - an archive the node evicted for rebalancing within [`rebalance_hold_secs`] is not adopted.
///
/// With an empty [`LocalSwarmEvidence`] this is exactly `plan_reconciliation_with_options`.
#[allow(clippy::too_many_arguments)]
pub fn plan_reconciliation_with_evidence(
    cfg: &BtConfig,
    managed: &HashMap<String, ManagedArchive>,
    catalog: &[SwarmCatalogEntry],
    disk_headroom_bytes: u64,
    now: DateTime<Utc>,
    complete_catalog: bool,
    unsliceable_ihs: &HashSet<String>,
    evidence: &LocalSwarmEvidence,
) -> ReconcilePlan {
    let unsliceable_caps: HashMap<String, u64> = unsliceable_ihs
        .iter()
        .map(|ih| (ih.clone(), u64::MAX))
        .collect();
    plan_reconciliation_with_signed_headroom(
        cfg,
        managed,
        catalog,
        i128::from(disk_headroom_bytes),
        now,
        complete_catalog,
        &unsliceable_caps,
        evidence,
    )
}

/// Like [`plan_reconciliation_with_evidence`], accepting a signed `net_disk_headroom_bytes`
/// (`headroom_above_floor - pending_downloads`) so an existing pending-download deficit is never
/// clamped to zero before adding eviction credit during rebalancing, and `unsliceable_max_cap`
/// recording the largest `slice_cap` at which an archive previously had no fitting file (so
/// freeing space or raising budget automatically retries slicing).
#[allow(clippy::too_many_arguments)]
pub fn plan_reconciliation_with_signed_headroom(
    cfg: &BtConfig,
    managed: &HashMap<String, ManagedArchive>,
    catalog: &[SwarmCatalogEntry],
    net_disk_headroom_bytes: i128,
    now: DateTime<Utc>,
    complete_catalog: bool,
    unsliceable_max_cap: &HashMap<String, u64>,
    evidence: &LocalSwarmEvidence,
) -> ReconcilePlan {
    let mut plan = ReconcilePlan::default();
    let catalog_map: HashMap<&str, &SwarmCatalogEntry> = catalog
        .iter()
        .map(|e| (e.infohash_v2.as_str(), e))
        .collect();

    // 1. Detect remotely delisted archives ONLY on a complete catalog snapshot (local sovereignty
    //    by default), and clear stale `delisted_remote` flags when archives reappear.
    let mut projected_used: u64 = managed.values().map(|m| m.total_bytes).sum();
    let mut evicted: HashSet<String> = HashSet::new();
    for (ih, arch) in managed {
        if catalog_map.contains_key(ih.as_str()) {
            if arch.delisted_remote {
                plan.clear_delisted.push(ih.clone());
            }
        } else if complete_catalog && !arch.pinned && !arch.is_private {
            if cfg.sync_delistings {
                plan.evict.push(ih.clone());
                plan.delisted_evict.push(ih.clone());
                evicted.insert(ih.clone());
                projected_used = projected_used.saturating_sub(arch.total_bytes);
            } else if !arch.delisted_remote {
                plan.mark_delisted.push(ih.clone());
            }
        }
    }

    if cfg.strategy == AdoptionStrategy::PinnedOnly {
        return plan;
    }

    // 2. Filter eligible candidates not yet managed (allow >budget models when slice seeding is enabled)
    let hold_secs = rebalance_hold_secs(cfg);
    let mut candidates: Vec<&SwarmCatalogEntry> = catalog
        .iter()
        .filter(|e| !managed.contains_key(&e.infohash_v2))
        // Hysteresis: what rebalancing evicted stays out for a while, so counts that flip back
        // cannot make the node download it again right away.
        .filter(|e| {
            evidence
                .rebalance_evicted_at
                .get(&e.infohash_v2)
                .is_none_or(|at| now.signed_duration_since(*at).num_seconds() >= hold_secs)
        })
        .filter(|e| cfg.allow_unsafe_formats || e.safety.status.is_safe())
        .filter(|e| {
            cfg.format_filter.is_empty()
                || e.formats.iter().any(|fmt| {
                    cfg.format_filter
                        .iter()
                        .any(|want| fmt.eq_ignore_ascii_case(want))
                })
        })
        .filter(|e| {
            cfg.max_priority_tier
                .is_none_or(|max_tier| e.priority_tier <= max_tier)
        })
        .filter(|e| {
            e.total_bytes > 0
                && (e.total_bytes <= cfg.storage_budget_bytes
                    || (cfg.enable_slices
                        && cfg.enable_p2p
                        && unsliceable_max_cap
                            .get(&e.infohash_v2)
                            .is_none_or(|&failed_cap| cfg.storage_budget_bytes > failed_cap)
                        && e.active_seeders < cfg.endangered_threshold))
        })
        .collect();

    let seeder_cap = plausible_seeder_cap(cfg);
    match cfg.strategy {
        AdoptionStrategy::EndangeredFirst => {
            candidates.sort_by_key(|e| {
                let is_endangered = if e.active_seeders < cfg.endangered_threshold {
                    0u8
                } else {
                    1u8
                };
                (
                    is_endangered,
                    e.priority_tier,
                    e.active_seeders.min(seeder_cap),
                    e.total_bytes,
                )
            });
        }
        AdoptionStrategy::Popular => {
            candidates.sort_by_key(|e| {
                (
                    e.priority_tier,
                    std::cmp::Reverse(e.active_seeders.min(seeder_cap)),
                    e.total_bytes,
                )
            });
        }
        AdoptionStrategy::PinnedOnly => return plan,
    }

    let mut remaining_disk: i128 = net_disk_headroom_bytes;
    let core = protected_core(managed, &catalog_map);
    // Cap rebalancing evictions per reconcile tick so transient catalog jitter or compromised
    // active_seeders counts cannot wipe an operator's entire cache in one pass.
    const MAX_REBALANCE_EVICTIONS_PER_TICK: usize = 2;
    let mut rebalance_evictions_this_tick: usize = 0;

    // 3. Adopt candidates that fit within remaining budget & free-space headroom;
    //    if an endangered model doesn't fit and rebalance is enabled (only against a complete
    //    primary catalog snapshot, never a static failover mirror), evict over-replicated (>25)
    //    non-pinned archives past `min_hold_secs`.
    for cand in candidates {
        // Past the archives one heartbeat can report, only one-for-one rebalancing swaps.
        let planned_archives = managed.len().saturating_sub(evicted.len())
            + plan.adopt.len()
            + plan.adopt_slices.len();
        let room_for_another = planned_archives < MAX_HEARTBEAT_REPORTS;
        let budget_avail = cfg.storage_budget_bytes.saturating_sub(projected_used);
        let cand_bytes = i128::from(cand.total_bytes);
        if room_for_another && cand.total_bytes <= budget_avail && cand_bytes <= remaining_disk {
            plan.adopt.push(cand.infohash_v2.clone());
            projected_used = projected_used.saturating_add(cand.total_bytes);
            remaining_disk = remaining_disk.saturating_sub(cand_bytes);
            continue;
        }

        // Rebalance first to rescue whole endangered models (`active_seeders < endangered_threshold`)
        if cfg.rebalance
            && complete_catalog
            && !evidence.upload_window_incomplete
            && rebalance_evictions_this_tick < MAX_REBALANCE_EVICTIONS_PER_TICK
            && cand.active_seeders < cfg.endangered_threshold
        {
            let mut evictable: Vec<(&ManagedArchive, u32)> = managed
                .values()
                .filter(|m| !m.pinned && !m.delisted_remote && !evicted.contains(&m.infohash_v2))
                .filter(|m| !core.contains(m.infohash_v2.as_str()))
                // Hysteresis: only archives held for several hold periods are victims.
                .filter(|m| now.signed_duration_since(m.adopted_at).num_seconds() >= hold_secs)
                // The node's own observations outrank the catalog's claim.
                .filter(|m| {
                    evidence
                        .last_upload_at
                        .get(&m.infohash_v2)
                        .is_none_or(|at| {
                            now.signed_duration_since(*at).num_seconds()
                                >= RECENT_UPLOAD_PROTECTION_SECS
                        })
                })
                .filter_map(|m| {
                    let entry = catalog_map.get(m.infohash_v2.as_str())?;
                    let seeders = entry.active_seeders.min(seeder_cap);
                    (seeders > cfg.over_replicated_threshold).then_some((m, seeders))
                })
                .collect();
            // Most over-replicated first; ties (including everything at the plausibility cap)
            // go to the most recently adopted archive, which differs from node to node.
            evictable.sort_by(|(a, a_seeders), (b, b_seeders)| {
                b_seeders
                    .cmp(a_seeders)
                    .then_with(|| b.adopted_at.cmp(&a.adopted_at))
                    .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                    .then_with(|| a.infohash_v2.cmp(&b.infohash_v2))
            });

            let max_additional_evictions =
                MAX_REBALANCE_EVICTIONS_PER_TICK.saturating_sub(rebalance_evictions_this_tick);
            let mut freed = 0u64;
            let mut chosen = Vec::new();
            for (victim, _) in evictable.into_iter().take(max_additional_evictions) {
                chosen.push(victim.infohash_v2.clone());
                freed = freed.saturating_add(victim.total_bytes);
                let new_budget_avail = cfg
                    .storage_budget_bytes
                    .saturating_sub(projected_used.saturating_sub(freed));
                let new_disk_avail = remaining_disk.saturating_add(i128::from(freed));
                if cand.total_bytes <= new_budget_avail && cand_bytes <= new_disk_avail {
                    break;
                }
            }
            let new_budget_avail = cfg
                .storage_budget_bytes
                .saturating_sub(projected_used.saturating_sub(freed));
            let new_disk_avail = remaining_disk.saturating_add(i128::from(freed));
            if !chosen.is_empty()
                && cand.total_bytes <= new_budget_avail
                && cand_bytes <= new_disk_avail
            {
                rebalance_evictions_this_tick =
                    rebalance_evictions_this_tick.saturating_add(chosen.len());
                for ih in &chosen {
                    evicted.insert(ih.clone());
                    plan.evict.push(ih.clone());
                }
                plan.rebalance_replacements
                    .push((cand.infohash_v2.clone(), chosen));
                projected_used = projected_used
                    .saturating_sub(freed)
                    .saturating_add(cand.total_bytes);
                remaining_disk = remaining_disk
                    .saturating_add(i128::from(freed))
                    .saturating_sub(cand_bytes);
                plan.adopt.push(cand.infohash_v2.clone());
                continue;
            }
        }

        // Fall back to BEP-47 piece-aligned slice seeding when an endangered archive exceeds remaining budget
        let positive_disk = u64::try_from(remaining_disk.max(0)).unwrap_or(u64::MAX);
        let slice_cap = cfg
            .storage_budget_bytes
            .saturating_sub(projected_used)
            .min(positive_disk);
        if room_for_another
            && cfg.enable_slices
            && cfg.enable_p2p
            && unsliceable_max_cap
                .get(&cand.infohash_v2)
                .is_none_or(|&failed_cap| slice_cap > failed_cap)
            && cand.total_bytes > slice_cap
            && slice_cap > 0
            && cand.active_seeders < cfg.endangered_threshold
        {
            plan.adopt_slices
                .push((cand.infohash_v2.clone(), slice_cap));
            projected_used = projected_used.saturating_add(slice_cap);
            remaining_disk = remaining_disk.saturating_sub(i128::from(slice_cap));
        }
    }

    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{SafetyAudit, SafetyStatus};
    use chrono::Duration;

    fn mk_entry(ih: &str, size: u64, seeders: u32, safe: bool) -> SwarmCatalogEntry {
        SwarmCatalogEntry {
            namespace: "acme".into(),
            name: ih.into(),
            tag: "latest".into(),
            tags: vec![],
            revision: "rev1".into(),
            torrent_name: format!("pipe--acme--{ih}@rev1"),
            infohash_v2: ih.into(),
            infohash_v1: "00".repeat(20),
            total_bytes: size,
            priority_tier: 0,
            active_seeders: seeders,
            formats: vec!["gguf".into()],
            safety: SafetyAudit {
                status: if safe {
                    SafetyStatus::Safe
                } else {
                    SafetyStatus::CautionPickle
                },
                caution_pickle: !safe,
                has_python_code: false,
                flagged_files: Vec::new(),
            },
            torrent_url: "/t".into(),
            manifest_url: "/m".into(),
            magnet_uri: String::new(),
            webseeds: vec![],
            bep44_record: None,
            witnesses: vec![],
        }
    }

    #[test]
    fn enforces_budget_safety_sovereignty_and_rebalancing() {
        let cfg = BtConfig {
            storage_budget_bytes: 100,
            min_hold_secs: 60,
            ..BtConfig::default()
        };
        let now = Utc::now();

        let mut managed = HashMap::new();
        // The node's longest-held listed archive is its protected core and is never evicted on
        // catalog counts; the budget leaves room for it next to the other two.
        let rebalance = BtConfig {
            storage_budget_bytes: 160,
            ..cfg.clone()
        };
        managed.insert(
            "long_held".into(),
            mk_managed("long_held", 60, now - Duration::days(30)),
        );
        // Over-replicated archive held for more than REBALANCE_HYSTERESIS_HOLD_PERIODS x 60s ->
        // eligible for eviction
        managed.insert(
            "over".into(),
            ManagedArchive {
                infohash_v2: "over".into(),
                infohash_v1: String::new(),
                torrent_name: "over".into(),
                namespace: "acme".into(),
                name: "over".into(),
                tag: "latest".into(),
                total_bytes: 60,
                pinned: false,
                delisted_remote: false,
                adopted_at: now - Duration::hours(1),
                bep44_record: None,
                slice_files: Vec::new(),
                scrubbed_at: None,
                is_private: false,
            },
        );
        // Delisted archive -> MUST NOT be evicted when sync_delistings == false
        managed.insert(
            "delisted".into(),
            ManagedArchive {
                infohash_v2: "delisted".into(),
                infohash_v1: String::new(),
                torrent_name: "delisted".into(),
                namespace: "acme".into(),
                name: "delisted".into(),
                tag: "latest".into(),
                total_bytes: 30,
                pinned: false,
                delisted_remote: false,
                adopted_at: now - Duration::seconds(300),
                bep44_record: None,
                slice_files: Vec::new(),
                scrubbed_at: None,
                is_private: false,
            },
        );

        let catalog = vec![
            mk_entry("long_held", 60, 10, true),
            mk_entry("over", 60, 40, true),
            mk_entry("unsafe_pickle", 10, 1, false),
            mk_entry("endangered", 50, 1, true),
        ];

        let plan = plan_reconciliation(&rebalance, &managed, &catalog, 500, now);
        assert_eq!(plan.mark_delisted, vec!["delisted"]);
        assert_eq!(plan.evict, vec!["over"]);
        assert_eq!(plan.adopt, vec!["endangered"]);
        // Unsafe pickle archive skipped by default
        assert!(!plan.adopt.contains(&"unsafe_pickle".to_string()));

        // Oversized endangered archive triggers BEP-47 slice adoption
        let huge_catalog = vec![mk_entry("huge_endangered", 500, 1, true)];
        let slice_plan = plan_reconciliation(&cfg, &HashMap::new(), &huge_catalog, 500, now);
        assert!(slice_plan.adopt.is_empty());
        assert_eq!(
            slice_plan.adopt_slices,
            vec![("huge_endangered".to_string(), 100)]
        );

        let files = vec![
            ("shard-01.safetensors".to_string(), 40),
            ("shard-02.safetensors".to_string(), 40),
            ("shard-03.safetensors".to_string(), 40),
        ];
        let (chosen, sum) = select_deterministic_slice("node-a", "huge_endangered", &files, 85);
        assert_eq!(chosen.len(), 2);
        assert_eq!(sum, 80);
    }

    fn mk_managed(ih: &str, size: u64, adopted_at: DateTime<Utc>) -> ManagedArchive {
        ManagedArchive {
            infohash_v2: ih.into(),
            infohash_v1: String::new(),
            torrent_name: ih.into(),
            namespace: "acme".into(),
            name: ih.into(),
            tag: "latest".into(),
            total_bytes: size,
            pinned: false,
            delisted_remote: false,
            adopted_at,
            bep44_record: None,
            slice_files: Vec::new(),
            scrubbed_at: None,
            is_private: false,
        }
    }

    fn managed_of(items: &[(&str, u64, DateTime<Utc>)]) -> HashMap<String, ManagedArchive> {
        items
            .iter()
            .map(|(ih, size, at)| ((*ih).to_string(), mk_managed(ih, *size, *at)))
            .collect()
    }

    fn rebalance_cfg(budget: u64) -> BtConfig {
        BtConfig {
            storage_budget_bytes: budget,
            min_hold_secs: 3600,
            enable_slices: false,
            ..BtConfig::default()
        }
    }

    #[test]
    fn inflated_seeder_counts_never_evict_the_long_held_core() {
        let cfg = rebalance_cfg(160);
        let start = Utc::now();
        // A full node: four archives of 40 adopted one day apart, a..d oldest to newest.
        let mut managed = managed_of(&[
            ("a", 40, start - Duration::days(5)),
            ("b", 40, start - Duration::days(4)),
            ("c", 40, start - Duration::days(3)),
            ("d", 40, start - Duration::days(2)),
        ]);
        // The catalog claims everything the node holds is massively over-replicated and keeps
        // presenting a fresh "endangered" archive every tick, for most of a day.
        let mut now = start;
        let mut downloads = 0;
        for round in 0..12 {
            let bait = format!("bait{round}");
            let mut catalog: Vec<SwarmCatalogEntry> = managed
                .keys()
                .map(|ih| mk_entry(ih, 40, 5_000, true))
                .collect();
            catalog.push(mk_entry(&bait, 40, 0, true));
            let plan = plan_reconciliation(&cfg, &managed, &catalog, 1_000, now);
            assert!(
                !plan.evict.iter().any(|ih| ih == "a" || ih == "b"),
                "round {round}: protected core evicted: {:?}",
                plan.evict
            );
            assert!(plan.evict.len() <= 1, "one 40-byte victim is enough");
            // Apply the plan the way the daemon would.
            for ih in &plan.evict {
                managed.remove(ih);
            }
            for ih in &plan.adopt {
                downloads += 1;
                managed.insert(ih.clone(), mk_managed(ih, 40, now));
            }
            now += Duration::hours(2);
        }
        assert!(managed.contains_key("a") && managed.contains_key("b"));
        // Rebalancing still works, but each unprotected slot turns over at most once per
        // hysteresis period: `d` and then `c` were replaced, and the freshly adopted baits are
        // not victims before they have been held for a day (without hysteresis the newest slot
        // was re-downloaded every round, 12 times).
        assert_eq!(downloads, 2);
        assert!(!managed.contains_key("c") && !managed.contains_key("d"));
        assert!(managed.contains_key("bait0") && managed.contains_key("bait1"));
        assert_eq!(managed.len(), 4);
        let total: u64 = managed.values().map(|m| m.total_bytes).sum();
        assert!(total <= cfg.storage_budget_bytes);
    }

    #[test]
    fn protected_core_is_the_oldest_half_by_bytes_including_oversized_archives() {
        let now = Utc::now();
        let catalog: Vec<SwarmCatalogEntry> = ["only", "big_oldest", "a", "b", "c", "x", "y"]
            .iter()
            .chain(["z", "pinned"].iter())
            .map(|ih| mk_entry(ih, 1, 40, true))
            .collect();
        let catalog_map: HashMap<&str, &SwarmCatalogEntry> = catalog
            .iter()
            .map(|e| (e.infohash_v2.as_str(), e))
            .collect();

        // A node holding a single archive protects it (it used to have no core at all, so the
        // one archive it had held for months could go on catalog counts alone).
        let single = managed_of(&[("only", 70, now - Duration::days(300))]);
        assert_eq!(
            protected_core(&single, &catalog_map),
            HashSet::from(["only"])
        );

        let mut managed = managed_of(&[
            ("big_oldest", 60, now - Duration::days(9)),
            ("x", 20, now - Duration::days(8)),
            ("y", 20, now - Duration::days(7)),
            ("z", 20, now - Duration::days(6)),
        ]);
        managed.insert("pinned".into(), {
            let mut m = mk_managed("pinned", 500, now - Duration::days(30));
            m.pinned = true;
            m
        });
        managed.insert(
            "unlisted".into(),
            mk_managed("unlisted", 500, now - Duration::days(30)),
        );
        // Rebalanceable bytes: 60 + 20 + 20 + 20 = 120, share 60. The oldest archive takes all
        // of it; pinned and unlisted archives do not count.
        assert_eq!(
            protected_core(&managed, &catalog_map),
            HashSet::from(["big_oldest"])
        );
        // An oldest archive larger than the whole share is still protected (it used to be
        // skipped, and the younger x, y, z protected instead).
        managed.get_mut("big_oldest").unwrap().total_bytes = 100;
        assert_eq!(
            protected_core(&managed, &catalog_map),
            HashSet::from(["big_oldest"])
        );
        // The archive that crosses the share belongs to the core; younger ones do not fill it.
        // 30 + 40 + 30 + 20 = 120, share 60: a (30) and then b (40, crossing it).
        let crossing = managed_of(&[
            ("a", 30, now - Duration::days(9)),
            ("b", 40, now - Duration::days(8)),
            ("c", 30, now - Duration::days(7)),
            ("x", 20, now - Duration::days(6)),
        ]);
        assert_eq!(
            protected_core(&crossing, &catalog_map),
            HashSet::from(["a", "b"])
        );

        assert!(protected_core(&HashMap::new(), &catalog_map).is_empty());
    }

    #[test]
    fn a_single_long_held_archive_is_not_evicted_on_forged_counts() {
        let cfg = rebalance_cfg(100);
        let now = Utc::now();
        let managed = managed_of(&[("only", 70, now - Duration::days(300))]);
        let catalog = vec![
            mk_entry("only", 70, 5_000, true),
            mk_entry("bait", 40, 0, true),
        ];
        let plan = plan_reconciliation(&cfg, &managed, &catalog, 1_000, now);
        assert!(plan.evict.is_empty(), "evicted {:?}", plan.evict);
        assert!(plan.adopt.is_empty());

        // Nor the oldest archive when it is more than half of the bytes.
        let managed = managed_of(&[
            ("old_big", 60, now - Duration::days(300)),
            ("young", 40, now - Duration::days(2)),
        ]);
        let catalog = vec![
            mk_entry("old_big", 60, 5_000, true),
            mk_entry("young", 40, 5_000, true),
            mk_entry("bait", 50, 0, true),
        ];
        let plan = plan_reconciliation(&cfg, &managed, &catalog, 1_000, now);
        assert!(!plan.evict.contains(&"old_big".to_string()), "{plan:?}");
    }

    /// Apply `plan` the way the daemon does, recording rebalancing evictions in `evidence`.
    /// Returns the number of archives downloaded.
    fn apply_plan(
        plan: &ReconcilePlan,
        managed: &mut HashMap<String, ManagedArchive>,
        evidence: &mut LocalSwarmEvidence,
        size: u64,
        now: DateTime<Utc>,
    ) -> usize {
        for (_, victims) in &plan.rebalance_replacements {
            for ih in victims {
                evidence.rebalance_evicted_at.insert(ih.clone(), now);
            }
        }
        for ih in &plan.evict {
            managed.remove(ih);
        }
        for ih in &plan.adopt {
            managed.insert(ih.clone(), mk_managed(ih, size, now));
        }
        plan.adopt.len()
    }

    #[test]
    fn counts_flipping_back_and_forth_cannot_churn_a_slot_every_hold_period() {
        let cfg = rebalance_cfg(160);
        let hold = Duration::seconds(rebalance_hold_secs(&cfg));
        assert_eq!(hold, Duration::days(1));
        let start = Utc::now();
        let mut managed = managed_of(&[
            ("core1", 40, start - Duration::days(30)),
            ("core2", 40, start - Duration::days(29)),
            ("keep", 40, start - Duration::days(28)),
            ("X", 40, start - Duration::days(2)),
        ]);
        let mut evidence = LocalSwarmEvidence::default();
        let mut adopted_at: HashMap<String, Vec<DateTime<Utc>>> = HashMap::new();
        let mut downloads = 0;
        let mut now = start;
        // Three days of reconcile rounds just past `min_hold_secs` apart. Whichever of X / Y
        // the node holds is reported as massively over-replicated, the other as having no
        // seeder at all.
        while now < start + Duration::days(3) {
            let (held, other) = if managed.contains_key("X") {
                ("X", "Y")
            } else {
                ("Y", "X")
            };
            let mut catalog: Vec<SwarmCatalogEntry> = ["core1", "core2", "keep"]
                .iter()
                .map(|ih| mk_entry(ih, 40, 10, true))
                .collect();
            catalog.push(mk_entry(held, 40, 5_000, true));
            catalog.push(mk_entry(other, 40, 0, true));
            let plan = plan_reconciliation_with_evidence(
                &cfg,
                &managed,
                &catalog,
                1_000,
                now,
                true,
                &HashSet::new(),
                &evidence,
            );
            for ih in &plan.adopt {
                adopted_at.entry(ih.clone()).or_default().push(now);
            }
            downloads += apply_plan(&plan, &mut managed, &mut evidence, 40, now);
            now += Duration::seconds(3600 + 300);
        }
        // Without hysteresis this was one full re-download every round (67 of them).
        assert!(downloads <= 3, "{downloads} downloads in three days");
        for (ih, times) in &adopted_at {
            for pair in times.windows(2) {
                assert!(
                    pair[1] - pair[0] >= hold,
                    "{ih} re-adopted after {:?}",
                    pair[1] - pair[0]
                );
            }
        }
        assert!(managed.contains_key("keep") && managed.contains_key("core1"));
    }

    #[test]
    fn adoption_stops_at_the_archives_one_heartbeat_can_report() {
        let cfg = rebalance_cfg(1_000_000);
        let now = Utc::now();
        let plan_with = |held: usize| {
            // Held archives, oldest first, all over-replicated; the newest are rebalancing
            // victims (outside the long-held core, past the hold period).
            let mut managed = HashMap::new();
            let mut catalog = Vec::new();
            for i in 0..held {
                let ih = format!("held{i:04}");
                let adopted = now - Duration::hours(2_000 - i as i64);
                managed.insert(ih.clone(), mk_managed(&ih, 1, adopted));
                catalog.push(mk_entry(&ih, 1, 30, true));
            }
            catalog.push(mk_entry("endangered", 1, 0, true));
            catalog.push(mk_entry("plain0", 1, 5, true));
            catalog.push(mk_entry("plain1", 1, 5, true));
            plan_reconciliation_with_evidence(
                &cfg,
                &managed,
                &catalog,
                1_000_000,
                now,
                true,
                &HashSet::new(),
                &LocalSwarmEvidence::default(),
            )
        };

        // One below the cap: one more archive, and nothing evicted for it.
        let plan = plan_with(MAX_HEARTBEAT_REPORTS - 1);
        assert_eq!(plan.adopt, vec!["endangered"], "{plan:?}");
        assert!(plan.evict.is_empty() && plan.rebalance_replacements.is_empty());

        // At the cap: an endangered archive still gets in, but only in place of another.
        let plan = plan_with(MAX_HEARTBEAT_REPORTS);
        assert_eq!(plan.adopt, vec!["endangered"], "{plan:?}");
        assert_eq!(plan.rebalance_replacements.len(), 1, "{plan:?}");
        assert_eq!(plan.evict.len(), 1, "{plan:?}");
        assert!(plan.adopt_slices.is_empty());
    }

    #[test]
    fn rebalancing_does_not_readopt_what_it_just_evicted() {
        let cfg = rebalance_cfg(1_000);
        let now = Utc::now();
        let catalog = vec![mk_entry("again", 40, 0, true)];
        let mut evidence = LocalSwarmEvidence::default();
        evidence
            .rebalance_evicted_at
            .insert("again".into(), now - Duration::hours(23));
        let plan = plan_reconciliation_with_evidence(
            &cfg,
            &HashMap::new(),
            &catalog,
            1_000,
            now,
            true,
            &HashSet::new(),
            &evidence,
        );
        assert!(plan.adopt.is_empty(), "{plan:?}");
        evidence
            .rebalance_evicted_at
            .insert("again".into(), now - Duration::hours(25));
        let plan = plan_reconciliation_with_evidence(
            &cfg,
            &HashMap::new(),
            &catalog,
            1_000,
            now,
            true,
            &HashSet::new(),
            &evidence,
        );
        assert_eq!(plan.adopt, vec!["again"]);
    }

    #[test]
    fn implausible_seeder_counts_are_capped_and_cannot_pick_the_victim() {
        let cfg = rebalance_cfg(240);
        assert_eq!(plausible_seeder_cap(&cfg), 100);
        assert_eq!(
            plausible_seeder_cap(&BtConfig {
                over_replicated_threshold: 60,
                ..BtConfig::default()
            }),
            240
        );
        let now = Utc::now();
        // `old1`/`old2` form the protected core (120 of 240 bytes: exactly the share).
        let managed = managed_of(&[
            ("old1", 60, now - Duration::days(9)),
            ("old2", 60, now - Duration::days(8)),
            ("target", 40, now - Duration::days(3)),
            ("newer", 40, now - Duration::days(2) - Duration::hours(1)),
            ("newest", 40, now - Duration::days(2)),
        ]);
        let catalog_with = |target_seeders: u32, newer_seeders: u32| {
            vec![
                mk_entry("old1", 60, 30, true),
                mk_entry("old2", 60, 30, true),
                mk_entry("target", 40, target_seeders, true),
                mk_entry("newer", 40, newer_seeders, true),
                mk_entry("newest", 40, 101, true),
                mk_entry("endangered", 40, 0, true),
            ]
        };
        // Below the cap the higher count still goes first.
        let plan = plan_reconciliation(&cfg, &managed, &catalog_with(90, 60), 1_000, now);
        assert_eq!(plan.adopt, vec!["endangered"]);
        // `newest` (101 -> 100) outranks 90 and 60.
        assert_eq!(plan.evict, vec!["newest"]);
        // An absurd count for `target` does not single it out: everything at or above the cap
        // ties, and the most recently adopted archive goes first.
        let plan = plan_reconciliation(&cfg, &managed, &catalog_with(4_000_000, 100), 1_000, now);
        assert_eq!(plan.evict, vec!["newest"]);
        assert_eq!(
            plan.rebalance_replacements,
            vec![("endangered".to_string(), vec!["newest".to_string()])]
        );

        // The Popular strategy's adoption order cannot be bought with an absurd count either:
        // both read as the cap, so the smaller archive is adopted first.
        let popular = BtConfig {
            storage_budget_bytes: 100,
            strategy: AdoptionStrategy::Popular,
            ..BtConfig::default()
        };
        let catalog = vec![
            mk_entry("inflated", 30, 4_000_000, true),
            mk_entry("popular", 20, 150, true),
        ];
        let plan = plan_reconciliation(&popular, &HashMap::new(), &catalog, 1_000, now);
        assert_eq!(plan.adopt, vec!["popular", "inflated"]);
    }

    /// An [`UploadLedger`] that has been sampling every 5 minutes for `hours`, recording
    /// `per_sample` bytes for each of `uploads` at every sample.
    fn ledger_sampled_for(hours: i64, uploads: &[(&str, u64)], now: DateTime<Utc>) -> UploadLedger {
        let mut ledger = UploadLedger::default();
        let mut t = now - Duration::hours(hours);
        while t <= now {
            ledger.begin_sample(t, 30 * 60);
            for (ih, per_sample) in uploads {
                ledger.record(ih, *per_sample, t);
            }
            t += Duration::minutes(5);
        }
        ledger
    }

    fn evidence_from(
        ledger: &UploadLedger,
        managed: &HashMap<String, ManagedArchive>,
        now: DateTime<Utc>,
    ) -> LocalSwarmEvidence {
        LocalSwarmEvidence {
            last_upload_at: ledger.recent_uploads(managed, now),
            upload_window_incomplete: !ledger.covers_window(now),
            ..LocalSwarmEvidence::default()
        }
    }

    #[test]
    fn local_evidence_outranks_catalog_counts() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        let cfg = BtConfig {
            storage_budget_bytes: 160 * GIB,
            min_hold_secs: 3600,
            enable_slices: false,
            ..BtConfig::default()
        };
        let now = Utc::now();
        let managed = managed_of(&[
            ("a", 40 * GIB, now - Duration::days(5)),
            ("b", 40 * GIB, now - Duration::days(4)),
            ("c", 40 * GIB, now - Duration::days(3)),
            ("d", 40 * GIB, now - Duration::days(2)),
        ]);
        // Every archive is "over-replicated" according to the catalog.
        let catalog = vec![
            mk_entry("a", 40 * GIB, 40, true),
            mk_entry("b", 40 * GIB, 40, true),
            mk_entry("c", 40 * GIB, 40, true),
            mk_entry("d", 40 * GIB, 40, true),
            mk_entry("endangered", 40 * GIB, 0, true),
        ];
        let plan_with = |evidence: &LocalSwarmEvidence| {
            plan_reconciliation_with_evidence(
                &cfg,
                &managed,
                &catalog,
                1_000 * GIB,
                now,
                true,
                &HashSet::new(),
                evidence,
            )
        };

        // No evidence: identical to the evidence-free planner (newest unprotected archive).
        let baseline = plan_with(&LocalSwarmEvidence::default());
        assert_eq!(
            baseline,
            plan_reconciliation_with_options(
                &cfg,
                &managed,
                &catalog,
                1_000 * GIB,
                now,
                true,
                &HashSet::new()
            )
        );
        assert_eq!(baseline.evict, vec!["d"]);

        // A DHT crawler pulls a 16 KiB block (or ut_metadata) of `d` every five minutes for a
        // day: some upload in every sample, but nothing like real use. It does not protect `d`
        // (it used to: any upload at all counted).
        let trickle = ledger_sampled_for(24, &[("d", 16 * 1024)], now);
        let evidence = evidence_from(&trickle, &managed, now);
        assert!(evidence.last_upload_at.is_empty());
        assert_eq!(plan_with(&evidence).evict, vec!["d"]);

        // The node served `d` for real (512 MiB over the last hour, more than 1% of it): `d`
        // stays and the next unprotected archive goes, whatever the catalog says.
        let mut served = ledger_sampled_for(24, &[], now);
        for minutes in [45, 30, 15, 0] {
            served.record("d", 128 * MIB, now - Duration::minutes(minutes));
        }
        let evidence = evidence_from(&served, &managed, now);
        assert!(evidence.last_upload_at.contains_key("d"));
        assert_eq!(plan_with(&evidence).evict, vec!["c"]);
        // Both unprotected archives in real use: nothing is evicted and the endangered archive
        // is simply not adopted this tick.
        for minutes in [45, 30, 15, 0] {
            served.record("c", 128 * MIB, now - Duration::minutes(minutes));
        }
        let plan = plan_with(&evidence_from(&served, &managed, now));
        assert!(plan.evict.is_empty() && plan.adopt.is_empty());
        // Volume served more than the window ago does not protect.
        let later = now + Duration::hours(7);
        let evidence = evidence_from(&served, &managed, later);
        assert!(!evidence.upload_window_incomplete && evidence.last_upload_at.is_empty());

        // A node that has not measured its uploads for a whole window (just started, upgraded,
        // or back from downtime) does not read "no data" as "no demand": nothing is evicted.
        let fresh = ledger_sampled_for(1, &[], now);
        let evidence = evidence_from(&fresh, &managed, now);
        assert!(evidence.upload_window_incomplete);
        assert!(plan_with(&evidence).evict.is_empty());
        // A gap in sampling (the daemon was down) restarts the window.
        let mut gap = ledger_sampled_for(24, &[], now - Duration::hours(2));
        gap.begin_sample(now, 30 * 60);
        assert!(!gap.covers_window(now));
        assert!(gap.covers_window(now + Duration::hours(6)));
    }

    #[test]
    fn upload_threshold_is_a_real_volume_and_ledger_round_trips() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(recent_upload_threshold_bytes(100 * MIB), 8 * MIB);
        assert_eq!(recent_upload_threshold_bytes(4 * MIB), 4 * MIB);
        assert_eq!(
            recent_upload_threshold_bytes(10 * 1024 * MIB),
            10 * 1024 * MIB / 100
        );
        assert_eq!(
            recent_upload_threshold_bytes(u64::MAX),
            MAX_RECENT_UPLOAD_BYTES
        );

        let now = Utc::now();
        let mut ledger = ledger_sampled_for(7, &[("a", MIB), ("gone", MIB)], now);
        // Old buckets and archives no longer held are forgotten.
        ledger.prune(now, |ih| ih == "a");
        assert_eq!(ledger.buckets.len(), 1);
        assert!(ledger.buckets["a"].len() <= 26);
        let oldest = ledger.buckets["a"][0].0;
        assert!(
            now.timestamp() - oldest <= RECENT_UPLOAD_PROTECTION_SECS + UPLOAD_LEDGER_BUCKET_SECS
        );
        let json = serde_json::to_string(&ledger).unwrap();
        assert_eq!(serde_json::from_str::<UploadLedger>(&json).unwrap(), ledger);
    }

    #[test]
    fn disk_headroom_sanitizes_invalid_min_free_percent() {
        let dir = tempfile::tempdir().unwrap();
        for bad_pct in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -25.0, 250.0] {
            let cfg = BtConfig {
                min_free_space_bytes: 0,
                min_free_percent: bad_pct,
                ..BtConfig::default()
            };
            let hr = measure_disk_headroom(dir.path(), &cfg).unwrap();
            assert!(
                hr.required_free_floor_bytes <= hr.volume_total_bytes,
                "min_free_percent={bad_pct} must clamp safely within volume size"
            );
        }
    }

    #[test]
    fn reconciliation_honors_format_filter_and_max_priority_tier_presets() {
        let now = Utc::now();
        let mut gguf_t0 = mk_entry("gguf_t0", 20, 1, true);
        gguf_t0.formats = vec!["gguf".into()];
        gguf_t0.priority_tier = 0;

        let mut safe_t1 = mk_entry("safe_t1", 20, 1, true);
        safe_t1.formats = vec!["safetensors".into()];
        safe_t1.priority_tier = 1;

        let mut gguf_t3 = mk_entry("gguf_t3", 20, 1, true);
        gguf_t3.formats = vec!["gguf".into()];
        gguf_t3.priority_tier = 3;

        let catalog = vec![gguf_t0, safe_t1, gguf_t3];

        let cfg_gguf = BtConfig {
            storage_budget_bytes: 100,
            format_filter: vec!["gguf".into()],
            ..BtConfig::default()
        };
        let plan_gguf = plan_reconciliation(&cfg_gguf, &HashMap::new(), &catalog, 500, now);
        assert_eq!(plan_gguf.adopt, vec!["gguf_t0", "gguf_t3"]);

        let cfg_top = BtConfig {
            storage_budget_bytes: 100,
            max_priority_tier: Some(1),
            ..BtConfig::default()
        };
        let plan_top = plan_reconciliation(&cfg_top, &HashMap::new(), &catalog, 500, now);
        assert_eq!(plan_top.adopt, vec!["gguf_t0", "safe_t1"]);
    }

    #[test]
    fn unsliceable_archive_retries_when_available_slice_cap_grows() {
        let now = Utc::now();
        let big = mk_entry("big_endangered", 1000, 1, true);
        let catalog = vec![big];
        let cfg = BtConfig {
            storage_budget_bytes: 500,
            enable_slices: true,
            enable_p2p: true,
            ..BtConfig::default()
        };
        let mut failed_caps = HashMap::new();
        failed_caps.insert("big_endangered".to_owned(), 200);

        // With only 200 B headroom (<= recorded failed cap 200), slicing is skipped.
        let plan_still_small = plan_reconciliation_with_signed_headroom(
            &cfg,
            &HashMap::new(),
            &catalog,
            200,
            now,
            true,
            &failed_caps,
            &LocalSwarmEvidence::default(),
        );
        assert!(plan_still_small.adopt_slices.is_empty());

        // Once disk headroom grows to 400 B (> 200), slicing automatically retries.
        let plan_bigger = plan_reconciliation_with_signed_headroom(
            &cfg,
            &HashMap::new(),
            &catalog,
            400,
            now,
            true,
            &failed_caps,
            &LocalSwarmEvidence::default(),
        );
        assert_eq!(
            plan_bigger.adopt_slices,
            vec![("big_endangered".to_owned(), 400)]
        );
    }
}
