//! Private storage v1. Only typed metadata, commitments, capabilities and
//! operational evidence belong here. This crate is also built by Lattice.
#![forbid(unsafe_code)]

use anyhow::{ensure, Result};
pub use crypto::*;
pub use messages::*;
pub use policy::*;
use serde::{Deserialize, Serialize};
pub use tree::*;

pub mod compact;
mod crypto;
mod messages;
mod policy;
mod signal;
pub use signal::*;
mod restore;
mod tree;
pub use restore::*;

pub const PROTOCOL: &str = "pipe-storage-v1";
pub const CLOCK_SKEW: u64 = 30;
pub const GRANT_TTL: u64 = 120;
pub const RESERVATION_TTL: u64 = 86400;
pub const CHUNK: u64 = 4 * 1024 * 1024;
pub const MAX_FILE: u64 = 1 << 40;
pub const GROUP: u64 = 64;
pub const MAX_METADATA: usize = 64 * 1024;
pub const MAX_RESPONSE: usize = 192 * 1024;
pub const HEARTBEAT: u64 = 30;
pub const SUSPECT: u64 = 3 * HEARTBEAT;

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// No hosts, customer names, free-form strings or codec extensions are accepted.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub drive: Id,
    pub epoch: u32,
    pub file: Id,
    pub id: Id,
    pub size: u64,
    pub root: Hash,
}
impl Version {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.size <= MAX_FILE
                && self.epoch > 0
                && self.drive != Id::ZERO
                && self.file != Id::ZERO
                && self.id != Id::ZERO
                && self.root != Hash::ZERO,
            "invalid version"
        );
        Ok(())
    }
    pub fn count(&self) -> u64 {
        self.size.div_ceil(CHUNK).max(1)
    }
    pub fn length(&self, i: u64) -> Result<u64> {
        ensure!(
            self.size <= MAX_FILE && i < self.count(),
            "index out of bounds"
        );
        Ok((self.size - i * CHUNK).min(CHUNK) + 16)
    }
    pub fn reserved(&self) -> u64 {
        self.size + 16 * self.count()
    }
    /// Physical reservation on each node, including the minimum charge
    /// for an object record. Independent of customer logical usage.
    pub fn footprint(&self) -> u64 {
        self.reserved().max(16 * 1024)
    }
    pub fn bytes(&self, first: u64, end: u64) -> Result<u64> {
        ensure!(
            self.size <= MAX_FILE && first < end && end <= self.count(),
            "invalid interval"
        );
        Ok((end * CHUNK).min(self.size) - first * CHUNK + 16 * (end - first))
    }
    pub fn aad(&self, i: u64) -> String {
        format!(
            "{PROTOCOL}/private/chunk/{}/{}/{}/{}/{}/{i}",
            self.drive, self.epoch, self.file, self.id, self.size
        )
    }
    pub fn binding(&self) -> String {
        format!(
            "{PROTOCOL}/private/envelope/{}/{}/{}/{}/{}/{}",
            self.drive, self.epoch, self.file, self.id, self.size, self.root
        )
    }
}
