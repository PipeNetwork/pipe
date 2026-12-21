//! Open the descriptor we validated. Private state is kept in a directory
//! controlled by the service account. Regular user uploads may have other
//! owners, but a FIFO, special file or a link is never a valid source.
use anyhow::{ensure, Result};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    fs::{File, Metadata, OpenOptions},
    path::{Path, PathBuf},
};

fn owner_only(m: &Metadata) -> bool {
    #[cfg(unix)]
    {
        m.mode() & 0o077 == 0 && m.uid() == rustix::process::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        // Other platforms rely on the profile's operating-system ACLs.
        let _ = m;
        true
    }
}

/// Check the supplied path before using its canonical form for comparisons.
/// Windows canonicalization adds an extended drive prefix to ordinary local
/// paths. Accept that spelling change only, never a link or network share.
pub fn canonical_profile_path(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "expected an absolute profile path");
    ensure!(
        !path
            .components()
            .any(|p| matches!(p, std::path::Component::ParentDir)),
        "parent references are not canonical profile paths"
    );
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        ensure!(
            matches!(path.components().next(),Some(Component::Prefix(p))
                if matches!(p.kind(),Prefix::Disk(_) | Prefix::VerbatimDisk(_))),
            "private storage requires a local drive path"
        );
        for parent in path.ancestors() {
            reject_redirect(&parent.symlink_metadata()?)?;
        }
    }
    let resolved = path.canonicalize()?;
    #[cfg(windows)]
    let matches = path == resolved || dunce::simplified(&resolved) == path;
    #[cfg(not(windows))]
    let matches = path == resolved;
    ensure!(matches, "profile path changed during canonicalization");
    Ok(resolved)
}

#[cfg(windows)]
fn reject_redirect(m: &Metadata) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    ensure!(
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "storage path is redirected"
    );
    Ok(())
}

pub fn private_dir(dir: &Path) -> Result<()> {
    canonical_profile_path(dir)?;
    let metadata = dir.symlink_metadata()?;
    ensure!(
        metadata.is_dir() && owner_only(&metadata),
        "private state requires a canonical owner-only directory"
    );
    Ok(())
}

fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        o.mode(0o600)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32);
    }
    o
}

fn check_file(path: &Path, file: &File, original: Option<&Metadata>, private: bool) -> Result<()> {
    let live = file.metadata()?;
    let named = path.symlink_metadata()?;
    ensure!(live.is_file() && named.is_file(), "expected a regular file");
    #[cfg(unix)]
    {
        let same = |m: &Metadata| (m.dev(), m.ino()) == (live.dev(), live.ino());
        ensure!(
            same(&named) && original.is_none_or(same),
            "file changed while opening"
        );
        ensure!(
            !private || live.nlink() == 1,
            "private state has another link"
        );
    }
    #[cfg(windows)]
    {
        use winapi_util::file::{information, typ};
        reject_redirect(&live)?;
        reject_redirect(&named)?;
        if let Some(m) = original {
            reject_redirect(m)?;
        }
        ensure!(typ(file)?.is_disk(), "expected a disk file");
        let current = information(file)?;
        let second = options().open(path)?;
        reject_redirect(&second.metadata()?)?;
        let check = information(&second)?;
        ensure!(
            current.volume_serial_number() == check.volume_serial_number()
                && current.file_index() == check.file_index(),
            "file changed while opening"
        );
        ensure!(
            !private || current.number_of_links() == 1,
            "private state has another link"
        );
    }
    #[cfg(not(any(unix, windows)))]
    let _ = original;
    ensure!(
        !private || owner_only(&live),
        "insecure private state permissions"
    );
    Ok(())
}

pub fn read_file(path: &Path, private: bool) -> Result<File> {
    let m = path.symlink_metadata()?;
    #[cfg(windows)]
    reject_redirect(&m)?;
    ensure!(m.is_file(), "expected a regular file");
    let file = options().open(path)?;
    check_file(path, &file, Some(&m), private)?;
    Ok(file)
}

pub fn lock_file(path: &Path) -> Result<File> {
    let file = options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    check_file(path, &file, None, true)?;
    fs2::FileExt::lock_exclusive(&file)?;
    check_file(path, &file, None, true)?;
    Ok(file)
}

pub(crate) fn database(path: &Path, create: bool) -> Result<File> {
    let original = if create {
        None
    } else {
        Some(path.symlink_metadata()?)
    };
    if let Some(m) = original.as_ref() {
        ensure!(
            m.is_file() && m.len() > 0,
            "empty or missing storage database"
        );
    }
    let file = options().write(true).create_new(create).open(path)?;
    check_file(path, &file, original.as_ref(), true)?;
    if create {
        file.sync_all()?;
    } else {
        ensure!(file.metadata()?.len() > 0, "truncated storage database");
    }
    Ok(file)
}

#[cfg(test)]
mod common_tests {
    use super::*;
    #[test]
    fn canonical_profile_rejects_an_alias_and_multiple_links() -> Result<()> {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let path = dir.path();
        assert_eq!(canonical_profile_path(path)?, path.canonicalize()?);
        #[cfg(windows)]
        assert_eq!(
            canonical_profile_path(dunce::simplified(path))?,
            path.canonicalize()?
        );
        let child = path.join("child");
        std::fs::create_dir(&child)?;
        // PathBuf::push normalizes ".." on Windows verbatim paths. Preserve
        // the actual spelling received from a configuration file instead.
        let mut alias = child.as_os_str().to_owned();
        alias.push(std::path::MAIN_SEPARATOR_STR);
        alias.push("..");
        assert!(canonical_profile_path(Path::new(&alias)).is_err());
        assert!(canonical_profile_path(Path::new(".")).is_err());
        let data = path.join("private-state");
        drop(database(&data, true)?);
        drop(read_file(&data, true)?);
        std::fs::hard_link(&data, child.join("alias"))?;
        assert!(read_file(&data, true).is_err());
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };
    #[test]
    fn private_state_refuses_links_permissive_modes_and_implicit_initialization() -> Result<()> {
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let dir = tmp.path();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        private_dir(dir)?;
        let path = dir.join("private");
        assert!(database(&path, false).is_err());
        drop(database(&path, true)?);
        assert!(database(&path, false).is_err());
        fs::write(&path, b"fixture")?;
        let link = dir.join("link");
        symlink(&path, &link)?;
        assert!(read_file(&link, false).is_err());
        assert!(lock_file(&link).is_err());
        assert!(database(&link, false).is_err());
        drop(read_file(&path, true)?);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(read_file(&path, true).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        fs::hard_link(&path, dir.join("copy"))?;
        assert!(read_file(&path, true).is_err());
        assert!(database(&path, false).is_err());
        Ok(())
    }
}
