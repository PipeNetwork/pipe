//! Local monotonic view, keyed by opaque version. This detects replays for
//! previously seen entries. It cannot prove completeness to a fresh device.
use super::*;
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

#[derive(Default)]
pub(crate) struct History {
    memory: Mutex<BTreeMap<Id, Option<Checkpoint>>>,
    dir: Option<PathBuf>,
}
impl History {
    pub fn disk(dir: PathBuf) -> Result<Self> {
        crate::local::private_dir(&dir)?;
        Ok(Self {
            dir: Some(dir),
            ..Self::default()
        })
    }
    pub fn remember(&self, e: &Entry, realm: Id) -> Result<()> {
        self.update(
            e.manifest.body.version.id,
            Some(e.checkpoint(realm)?),
            e.change.as_ref().map(|c| c.revision.body.previous),
        )
    }
    pub fn retire(&self, id: Id) -> Result<()> {
        self.update(id, None, None)
    }
    fn update(&self, id: Id, next: Option<Checkpoint>, previous: Option<Id>) -> Result<()> {
        let valid = |seen: &Option<Checkpoint>| -> Result<()> {
            if let Some(n) = &next {
                ensure!(
                    seen.as_ref().is_some_and(|s| s.accepts(n, previous)),
                    "metadata rollback or conflicting revision"
                );
            }
            Ok(())
        };
        let Some(dir) = &self.dir else {
            let mut state = self
                .memory
                .lock()
                .map_err(|_| anyhow::anyhow!("history unavailable"))?;
            if let Some(old) = state.get(&id) {
                valid(old)?;
            }
            state.insert(id, next);
            return Ok(());
        };
        let lock_path = dir.join(".lock");
        let _lock = crate::local::lock_file(&lock_path)?;
        let file = dir.join(id.to_string());
        if let Some(old) = read(&file)? {
            valid(&old)?;
            if old == next {
                return Ok(());
            }
        }
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&serde_json::to_vec(&next)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&file).map_err(|e| e.error)?;
        spool::fsync_dir(dir)
    }
}
fn read(path: &Path) -> Result<Option<Option<Checkpoint>>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => ensure!(meta.is_file() && meta.len() <= 512, "unsafe checkpoint"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut b = vec![];
    crate::local::read_file(path, true)?
        .take(513)
        .read_to_end(&mut b)?;
    ensure!(b.len() <= 512, "oversized checkpoint");
    Ok(Some(serde_json::from_slice(&b)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rollback_forks_and_tombstones_survive_restart() -> Result<()> {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
        }
        let reopen = || History::disk(temp.path().to_owned());
        let base = Id::random();
        let version = Id::random();
        let a = Checkpoint {
            base,
            head: base,
            number: 0,
            epoch: 1,
        };
        let b = Checkpoint {
            head: Id::random(),
            number: 1,
            ..a.clone()
        };
        let c = Checkpoint {
            head: Id::random(),
            number: 1,
            ..a.clone()
        };
        reopen()?.update(version, Some(a.clone()), None)?;
        assert!(reopen()?
            .update(version, Some(b.clone()), Some(Id::random()))
            .is_err());
        reopen()?.update(version, Some(b.clone()), Some(base))?;
        assert!(reopen()?.update(version, Some(c), Some(base)).is_err());
        assert!(reopen()?.update(version, Some(a), None).is_err());
        reopen()?.retire(version)?;
        assert!(reopen()?.update(version, Some(b), Some(base)).is_err());
        Ok(())
    }
}
