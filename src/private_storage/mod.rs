//! Explicit private-network feature. A pinned policy is required even for a
//! test realm. The node command is dispatched before opening customer state.
use anyhow::{ensure, Context, Result};
use pipe_private::{wire::*, *};
use serde::{Deserialize, Serialize};
use serde_json::json;
#[cfg(unix)]
use std::fs::File;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;
mod customer;
mod node;
pub use customer::{customer, CustomerCommands};
pub use node::{node, NodeCommands};

fn protected_file(path: &Path, max: u64, private: bool) -> Result<Zeroizing<Vec<u8>>> {
    let file = local::read_file(path, private)?;
    let info = file.metadata()?;
    ensure!(info.len() <= max, "oversized configuration file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(info.mode() & 0o022 == 0, "insecure file permissions");
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(info.len() as usize));
    file.take(max + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == info.len(),
        "configuration changed during read"
    );
    Ok(bytes)
}
fn policy_path() -> Result<PathBuf> {
    let path = PathBuf::from(
        std::env::var_os("PIPE_STORAGE_POLICY")
            .context("private storage is disabled without PIPE_STORAGE_POLICY")?,
    );
    local::canonical_profile_path(&path)
        .context("a pinned policy requires a canonical absolute path")
}
fn policy() -> Result<Arc<Policy>> {
    let p: Policy =
        serde_json::from_slice(&protected_file(&policy_path()?, 4 * 1024 * 1024, false)?)?;
    p.check(now())?;
    Ok(Arc::new(p))
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Reviewed {
    anchor: Id,
    issued: u64,
    digest: Id,
}
fn record_policy(dir: &Path, p: &Policy) -> Result<Id> {
    let next = Reviewed {
        anchor: p.anchor()?,
        issued: p.issued,
        digest: p.snapshot()?,
    };
    let lockpath = dir.join(".policy-lock");
    let _lock = local::lock_file(&lockpath)?;
    let file = dir.join("reviewed.json");
    if file.try_exists()? {
        let current: Reviewed = serde_json::from_slice(&protected_file(&file, 4096, true)?)?;
        if current == next {
            return Ok(next.digest);
        }
        ensure!(
            current.anchor == next.anchor && current.issued < next.issued,
            "network policy rollback or trust change"
        );
    }
    crate::keyring::atomic_private_write(&file, &serde_json::to_vec(&next)?)?;
    Ok(next.digest)
}
fn home() -> Result<PathBuf> {
    let dir = if let Some(p) = std::env::var_os("PIPE_STORAGE_HOME") {
        PathBuf::from(p)
    } else {
        dirs::data_local_dir()
            .context("set PIPE_STORAGE_HOME")?
            .join("pipe")
            .join("private-v1")
    };
    ensure!(dir.is_absolute(), "storage home must be absolute");
    Ok(dir)
}
fn directory(path: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)?;
    local::private_dir(path)
}
fn new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut f = tempfile::NamedTempFile::new_in(parent)?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    f.persist_noclobber(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}
fn print<T: Serialize>(v: &T) -> Result<()> {
    use std::io::stdout;
    let mut f = stdout().lock();
    serde_json::to_writer(&mut f, v)?;
    f.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::Cli;
    use clap::Parser;
    #[test]
    fn private_commands_do_not_conflict_with_global_arguments() {
        for args in [
            vec!["storage", "recovery", "export", "kit"],
            vec!["storage", "init", "--kit", "key"],
            vec!["storage", "upload", "p"],
            vec!["storage", "download", &"a".repeat(64), "file"],
            vec!["storage", "search", "name"],
            vec!["storage", "resume", &"b".repeat(64)],
            vec![
                "node",
                "storage",
                "enable",
                "--capacity",
                "500GB",
                "--coordinator",
                "https://example.org/control-api",
                "--address",
                "127.0.0.1:43210",
            ],
            vec!["node", "storage", "serve"],
        ] {
            Cli::try_parse_from(["pipe", "--json"].into_iter().chain(args)).unwrap();
        }
    }
}
