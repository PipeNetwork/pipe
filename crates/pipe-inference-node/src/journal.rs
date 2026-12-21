//! Durable receipt journal (0600 JSONL) and bounded request-id replay guard.

use crate::wire;
use anyhow::Result;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::{fs, io::Write};

/// Tracks accepted `(request_id -> expires_at)` entries to prevent replays
/// within `wire::MAX_REQUEST_SECONDS`.
#[derive(Default)]
pub struct ReplayGuard {
    seen: Mutex<HashMap<String, u64>>,
}

impl ReplayGuard {
    pub fn check_and_record(&self, request_id: &str, expires_at: u64, now: u64) -> bool {
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 4_096 {
            guard.retain(|_, exp| *exp >= now);
        }
        if let Some(&prev_exp) = guard.get(request_id) {
            if prev_exp >= now {
                return false;
            }
        }
        guard.insert(request_id.to_owned(), expires_at);
        true
    }
}

/// Durable pending-receipt queue written with mode 0600.
pub struct ReceiptJournal {
    path: PathBuf,
    entries: Mutex<Vec<wire::SignedReceipt>>,
}

impl ReceiptJournal {
    pub fn open(state_dir: &Path) -> Result<Self> {
        fs::create_dir_all(state_dir)?;
        let path = state_dir.join("inference-receipts.jsonl");
        let mut entries = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path)?;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<wire::SignedReceipt>(trimmed) {
                    entries.push(rec);
                }
            }
        }
        Ok(Self {
            path,
            entries: Mutex::new(entries),
        })
    }

    pub fn push(&self, receipt: wire::SignedReceipt) -> Result<()> {
        let line = serde_json::to_string(&receipt)?;
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(receipt);
        append_private_line(&self.path, &line)
    }

    pub fn snapshot(&self, max: usize) -> Vec<wire::SignedReceipt> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().take(max).cloned().collect()
    }

    pub fn pending_count(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Removes receipts whose `request_id` is in `remove_ids` and atomically rewrites the file.
    pub fn remove(&self, remove_ids: &[String]) -> Result<()> {
        if remove_ids.is_empty() {
            return Ok(());
        }
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|r| !remove_ids.iter().any(|id| id == &r.receipt.request_id));
        let mut buf = String::new();
        for r in guard.iter() {
            buf.push_str(&serde_json::to_string(r)?);
            buf.push('\n');
        }
        write_private_atomic(&self.path, buf.as_bytes())
    }
}

fn append_private_line(path: &Path, line: &str) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")?;
    f.flush()?;
    Ok(())
}

pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.flush()?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}
