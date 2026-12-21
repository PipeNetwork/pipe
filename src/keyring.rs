use anyhow::{anyhow, Context, Result};
use fs2::FileExt;
#[cfg(not(test))]
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
#[cfg(not(test))]
use std::io::IsTerminal;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const SERVICE: &str = "pipe-cli-v2";

#[derive(Default, Serialize, Deserialize)]
struct FallbackFile {
    secrets: BTreeMap<String, String>,
}

impl Drop for FallbackFile {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        for value in self.secrets.values_mut() {
            value.zeroize();
        }
    }
}

#[derive(Clone)]
enum CachedSecret {
    /// Value read from the backing store (`None` means confirmed absent from the OS keychain
    /// while native access was healthy, or native keyring is disabled).
    Value(Option<zeroize::Zeroizing<String>>),
    /// Key was absent from the local fallback store after the OS keychain failed; reads return
    /// `Ok(None)` so failover flows can proceed, while `delete()` still fails closed against the
    /// unreachable OS keychain so an older copy cannot silently resurrect later.
    NativeFallbackMiss,
    Error(String),
}

pub struct SecretStore {
    profile: String,
    fallback: PathBuf,
    #[cfg(not(test))]
    machine_key: PathBuf,
    directory: PathBuf,
    native: bool,
    cache: Mutex<BTreeMap<String, CachedSecret>>,
    fallback_only: Mutex<BTreeSet<String>>,
    native_error: Mutex<Option<String>>,
    fallback_password: Mutex<Option<zeroize::Zeroizing<String>>>,
}

impl SecretStore {
    pub fn new(profile: impl Into<String>) -> Self {
        let profile = profile.into();
        let root = std::env::var_os("PIPE_CLI_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                dirs::config_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("pipe")
            });
        Self::at(root, profile, native_keyring_enabled())
    }
    pub fn at(root: PathBuf, profile: String, native: bool) -> Self {
        let namespace = crate::sigv4::sha256_hex(profile.as_bytes());
        Self {
            profile,
            fallback: root.join("secrets.json"),
            #[cfg(not(test))]
            machine_key: root.join("secrets.key"),
            directory: root.join("state").join(namespace),
            native,
            cache: Mutex::new(BTreeMap::new()),
            fallback_only: Mutex::new(BTreeSet::new()),
            native_error: Mutex::new(None),
            fallback_password: Mutex::new(None),
        }
    }
    pub fn state_directory(&self) -> &Path {
        &self.directory
    }
    pub fn command_lock(&self) -> Result<File> {
        fs::create_dir_all(&self.directory)?;
        let file = private_open(&self.directory.join("command.lock"))?;
        file.try_lock_exclusive()
            .context("another command is using this profile; retry when it finishes")?;
        Ok(file)
    }
    fn name(&self, key: &str) -> String {
        format!("{}:{key}", self.profile)
    }
    fn entry(&self, key: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, &self.name(key)).map_err(|_| anyhow!("OS keyring unavailable"))
    }

    /// Private file decryption keys must remain independent of the CLI
    /// session store, including its local machine-key fallback.
    #[cfg(feature = "private-storage")]
    pub(crate) fn storage_keychain(&self, key: &str) -> Result<Option<keyring::Entry>> {
        if self.native {
            Ok(Some(self.entry(key)?))
        } else {
            Ok(None)
        }
    }

    #[cfg(feature = "private-storage")]
    pub(crate) fn credential_directory(&self) -> &Path {
        self.fallback
            .parent()
            .expect("configured secrets directory")
    }

    fn cached(&self, key: &str) -> Result<Option<CachedSecret>> {
        self.cache
            .lock()
            .map_err(|_| anyhow!("secret cache unavailable"))
            .map(|cache| cache.get(key).cloned())
    }

    fn cache_value(&self, key: &str, value: Option<String>) -> Result<()> {
        self.cache
            .lock()
            .map_err(|_| anyhow!("secret cache unavailable"))?
            .insert(
                key.to_owned(),
                CachedSecret::Value(value.map(zeroize::Zeroizing::new)),
            );
        Ok(())
    }

    /// Evict a key from the in-memory cache so the next `get()` reloads fresh state from disk
    /// or the OS keychain (e.g. after acquiring a cross-process `command_lock()`).
    pub fn invalidate(&self, key: &str) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.remove(key);
        }
    }

    fn cache_error(&self, key: &str, message: String) -> Result<()> {
        self.cache
            .lock()
            .map_err(|_| anyhow!("secret cache unavailable"))?
            .insert(key.to_owned(), CachedSecret::Error(message));
        Ok(())
    }

    fn native_failure(&self, operation: &str, error: &keyring::Error) -> String {
        let message = format!(
            "OS keychain access failed while {operation} Pipe CLI credentials ({error}); using the private local credential store instead"
        );
        if let Ok(mut failure) = self.native_error.lock() {
            if failure.is_none() {
                *failure = Some(message.clone());
            }
            return failure.clone().unwrap_or(message);
        }
        message
    }

    fn native_failure_message(&self) -> Option<String> {
        self.native_error
            .lock()
            .ok()
            .and_then(|failure| failure.clone())
    }

    fn warn_native_fallback(message: &str) {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| eprintln!("warning: {message}"));
    }

    fn cache_native_fallback_miss(&self, key: &str) -> Result<()> {
        self.cache
            .lock()
            .map_err(|_| anyhow!("secret cache unavailable"))?
            .insert(key.to_owned(), CachedSecret::NativeFallbackMiss);
        Ok(())
    }

    /// Verify that credential storage (native OS keychain or the encrypted local fallback store)
    /// is writable before issuing a remote session or automation credential, without leaving
    /// probe artifacts behind or weakening fail-closed OS keychain deletion semantics.
    pub fn probe_writable(&self) -> Result<()> {
        if self.native && self.native_failure_message().is_none() {
            if let Ok(entry) = self.entry("storage-probe") {
                match entry.set_password("ready") {
                    Ok(()) => {
                        let _ = entry.delete_credential();
                        return Ok(());
                    }
                    Err(error) => {
                        let _ = self.native_failure("saving", &error);
                    }
                }
            }
        }
        let _password = self.password()?.ok_or_else(|| {
            if let Some(message) = self.native_failure_message() {
                anyhow!(message)
            } else {
                anyhow!(
                    "could not initialize the private local credential store; set PIPE_CLI_SECRET_PASSWORD for noninteractive use"
                )
            }
        })?;
        let parent = self.fallback.parent().context("missing secret directory")?;
        fs::create_dir_all(parent)?;
        let lock = private_open(&parent.join("secrets.lock"))?;
        lock.lock_exclusive()?;
        let _ = self.load_fallback()?;
        let probe = tempfile::NamedTempFile::new_in(parent)?;
        probe.close()?;
        Ok(())
    }

    pub fn get(&self, key: &str) -> Result<Option<String>> {
        if let Some(cached) = self.cached(key)? {
            return match cached {
                CachedSecret::Value(value) => Ok(value.map(|v| v.as_str().to_owned())),
                CachedSecret::NativeFallbackMiss => Ok(None),
                CachedSecret::Error(message) => Err(anyhow!(message)),
            };
        }
        // A fallback record may be newer than a keyring entry whose update failed.
        if let Some(value) = self.load_fallback()?.secrets.get(&self.name(key)).cloned() {
            self.cache_value(key, Some(value.clone()))?;
            return Ok(Some(value));
        }
        if self.native {
            if let Some(message) = self.native_failure_message() {
                if self.password()?.is_some() {
                    Self::warn_native_fallback(&message);
                    self.cache_native_fallback_miss(key)?;
                    return Ok(None);
                }
                self.cache_error(key, message.clone())?;
                return Err(anyhow!(message));
            }
            let entry = match self.entry(key) {
                Ok(entry) => entry,
                Err(error) => {
                    let message = error.to_string();
                    if self.password()?.is_some() {
                        Self::warn_native_fallback(&message);
                        self.cache_native_fallback_miss(key)?;
                        return Ok(None);
                    }
                    self.cache_error(key, message.clone())?;
                    return Err(anyhow!(message));
                }
            };
            match entry.get_password() {
                Ok(value) => {
                    self.cache_value(key, Some(value.clone()))?;
                    return Ok(Some(value));
                }
                Err(keyring::Error::NoEntry) => {
                    self.cache_value(key, None)?;
                    return Ok(None);
                }
                Err(error) => {
                    let message = self.native_failure("reading", &error);
                    if self.password()?.is_some() {
                        Self::warn_native_fallback(&message);
                        self.cache_native_fallback_miss(key)?;
                        return Ok(None);
                    }
                    self.cache_error(key, message.clone())?;
                    return Err(anyhow!(message));
                }
            }
        }
        self.cache_value(key, None)?;
        Ok(None)
    }
    pub fn set(&self, key: &str, value: &str) -> Result<()> {
        let cached = self.cached(key)?;
        let known_absent_from_native = matches!(cached.as_ref(), Some(CachedSecret::Value(None)))
            || self
                .fallback_only
                .lock()
                .ok()
                .is_some_and(|set| set.contains(key));
        if let Some(cached_value) = cached.clone() {
            match cached_value {
                CachedSecret::Value(Some(existing)) if existing.as_str() == value => {
                    return Ok(());
                }
                CachedSecret::Error(message) => {
                    if self.password()?.is_none() {
                        return Err(anyhow!(message));
                    }
                }
                CachedSecret::Value(_) | CachedSecret::NativeFallbackMiss => {}
            }
        }
        if self.native && self.native_failure_message().is_none() {
            let entry = match self.entry(key) {
                Ok(entry) => entry,
                Err(error) => {
                    let message = error.to_string();
                    if !matches!(cached.as_ref(), Some(CachedSecret::Value(_))) {
                        self.cache_error(key, message.clone())?;
                    }
                    return if self.password()?.is_none() {
                        Err(anyhow!(message))
                    } else {
                        self.update_fallback(key, Some(value))?;
                        if known_absent_from_native {
                            if let Ok(mut set) = self.fallback_only.lock() {
                                set.insert(key.to_owned());
                            }
                        }
                        self.cache_value(key, Some(value.to_owned()))
                    };
                }
            };
            match entry.set_password(value) {
                Ok(()) => {
                    if let Ok(mut set) = self.fallback_only.lock() {
                        set.remove(key);
                    }
                    if self.fallback.exists() {
                        self.update_fallback(key, None)?;
                    }
                    self.cache_value(key, Some(value.to_owned()))?;
                    return Ok(());
                }
                Err(error) => {
                    let message = self.native_failure("saving", &error);
                    if !matches!(cached.as_ref(), Some(CachedSecret::Value(_))) {
                        self.cache_error(key, message.clone())?;
                    }
                    if self.password()?.is_none() {
                        return Err(anyhow!(message));
                    }
                }
            }
        }
        if self.password()?.is_none() {
            if let Some(message) = self.native_failure_message() {
                return Err(anyhow!(message));
            }
            return Err(anyhow!("could not initialize the private local credential store; set PIPE_CLI_SECRET_PASSWORD for noninteractive use"));
        }
        self.update_fallback(key, Some(value))?;
        if known_absent_from_native {
            if let Ok(mut set) = self.fallback_only.lock() {
                set.insert(key.to_owned());
            }
        }
        self.cache_value(key, Some(value.to_owned()))
    }
    pub fn delete(&self, key: &str) -> Result<()> {
        let already_missing = matches!(self.cached(key)?, Some(CachedSecret::Value(None)));
        let was_fallback_only = self
            .fallback_only
            .lock()
            .ok()
            .is_some_and(|mut set| set.remove(key));
        let mut native_err: Option<anyhow::Error> = None;
        if self.native && !already_missing && !was_fallback_only {
            if let Some(message) = self.native_failure_message() {
                native_err = Some(anyhow!(message));
            } else {
                match self.entry(key) {
                    Ok(entry) => match entry.delete_credential() {
                        Ok(()) | Err(keyring::Error::NoEntry) => {}
                        Err(error) => {
                            let message = self.native_failure("removing", &error);
                            native_err = Some(anyhow!(message));
                        }
                    },
                    Err(error) => {
                        native_err = Some(anyhow!(error.to_string()));
                    }
                }
            }
        }
        let removed_from_fallback = if self.fallback.exists() {
            self.update_fallback(key, None)?
        } else {
            false
        };
        // Always clear or invalidate the in-memory cache before returning any error so a deleted
        // secret (such as a consumed single-use refresh token) is never replayed from RAM.
        if native_err.is_none() || was_fallback_only {
            self.cache_value(key, None)?;
        } else if let Ok(mut cache) = self.cache.lock() {
            cache.remove(key);
        }
        // Fail closed if the OS keychain could not be checked/cleared: even when a newer copy was
        // removed from `secrets.json`, an older credential may still reside in the OS keychain and
        // would resurrect once unlocked.
        if let Some(err) = native_err {
            if removed_from_fallback {
                return Err(err.context(format!(
                    "removed '{key}' from the local credential store, but failed to clear OS keychain"
                )));
            }
            return Err(err);
        }
        Ok(())
    }
    fn password(&self) -> Result<Option<zeroize::Zeroizing<String>>> {
        if let Ok(password) = std::env::var("PIPE_CLI_SECRET_PASSWORD") {
            let password = zeroize::Zeroizing::new(password);
            if password.len() < 12 {
                return Err(anyhow!(
                    "PIPE_CLI_SECRET_PASSWORD must contain at least 12 characters"
                ));
            }
            return Ok(Some(password));
        }
        #[cfg(not(test))]
        if self.has_machine_store() {
            if let Some(password) = self.machine_password() {
                return Ok(Some(password));
            }
        }
        if let Ok(password) = self.fallback_password.lock() {
            if let Some(password) = password.as_ref() {
                return Ok(Some(zeroize::Zeroizing::new(password.as_str().to_owned())));
            }
        }
        #[cfg(not(test))]
        if !crate::output::no_input() && self.uses_machine_key() {
            if let Some(password) = self.machine_password() {
                return Ok(Some(password));
            }
        }
        #[cfg(test)]
        {
            Ok(Some(zeroize::Zeroizing::new(
                "unit-test-only-fallback-password".to_owned(),
            )))
        }
        #[cfg(not(test))]
        {
            Ok(self.prompt_password())
        }
    }

    #[cfg(not(test))]
    fn has_machine_store(&self) -> bool {
        self.machine_key.is_file()
            && fs::read(&self.fallback)
                .map(|bytes| bytes.starts_with(b"PIPESEC3"))
                .unwrap_or(false)
    }

    #[cfg(not(test))]
    fn uses_machine_key(&self) -> bool {
        match fs::read(&self.fallback) {
            Ok(bytes) if bytes.starts_with(b"PIPESEC3") => self.machine_key.is_file(),
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }

    #[cfg(not(test))]
    fn machine_password(&self) -> Option<zeroize::Zeroizing<String>> {
        if let Some(existing) = read_validated_machine_key(&self.machine_key) {
            return Some(existing);
        }
        let parent = self
            .machine_key
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent).ok()?;
        let lock = private_open(&parent.join("secrets.key.lock")).ok()?;
        lock.lock_exclusive().ok()?;
        if let Some(existing) = read_validated_machine_key(&self.machine_key) {
            return Some(existing);
        }
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *bytes);
        let encoded = zeroize::Zeroizing::new(hex::encode(bytes.as_slice()));
        match create_private_new(&self.machine_key, &*bytes) {
            Ok(true) => Some(encoded),
            Ok(false) => read_validated_machine_key(&self.machine_key),
            Err(_) => None,
        }
    }

    #[cfg(not(test))]
    fn prompt_password(&self) -> Option<zeroize::Zeroizing<String>> {
        // Only older passphrase-protected stores need a prompt. New headless
        // stores use a private machine key and never ask the user to invent a
        // second password.
        if crate::output::no_input() || !std::io::stdin().is_terminal() {
            return None;
        }
        let encrypted_store = self.fallback.is_file()
            && fs::read(&self.fallback)
                .map(|bytes| bytes.starts_with(b"PIPESEC3"))
                .unwrap_or(false);
        if !encrypted_store {
            return None;
        }
        let prompt = "Encrypted Pipe CLI store password: ";
        let password = match rpassword::prompt_password(prompt) {
            Ok(password) if password.len() >= 12 => password,
            Ok(_) => {
                eprintln!("encrypted store password must contain at least 12 characters");
                return None;
            }
            Err(error) => {
                eprintln!("could not read encrypted store password: {error}");
                return None;
            }
        };
        let password = zeroize::Zeroizing::new(password);
        if let Ok(mut cached) = self.fallback_password.lock() {
            *cached = Some(zeroize::Zeroizing::new(password.as_str().to_owned()));
        }
        Some(password)
    }
    fn warn() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            eprintln!("warning: OS keyring unavailable; reading a legacy secret file; its next update will use the private machine-key store")
        });
    }
    fn load_fallback(&self) -> Result<FallbackFile> {
        if !self.fallback.exists() {
            return Ok(FallbackFile::default());
        }
        let metadata = fs::symlink_metadata(&self.fallback)?;
        if !metadata.is_file() {
            return Err(anyhow!("secret file must be a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(anyhow!("secret file permissions must be 0600"));
            }
        }
        let bytes = zeroize::Zeroizing::new(fs::read(&self.fallback)?);
        let clear = if bytes.starts_with(b"PIPESEC3") {
            let password = self.password()?.ok_or_else(|| {
                anyhow!("could not unlock the encrypted local credential store; set PIPE_CLI_SECRET_PASSWORD or restore its local key")
            })?;
            crate::secretbox::open(&bytes, &password)?
        } else {
            Self::warn();
            bytes.to_vec()
        };
        let clear = zeroize::Zeroizing::new(clear);
        serde_json::from_slice(&clear).context("invalid secret file")
    }
    fn update_fallback(&self, key: &str, value: Option<&str>) -> Result<bool> {
        let parent = self.fallback.parent().context("missing secret directory")?;
        fs::create_dir_all(parent)?;
        let lock = private_open(&parent.join("secrets.lock"))?;
        lock.lock_exclusive()?;
        let mut file = self.load_fallback()?;
        let existed = match value {
            Some(value) => file
                .secrets
                .insert(self.name(key), value.to_owned())
                .is_some(),
            None => file.secrets.remove(&self.name(key)).is_some(),
        };
        let data = zeroize::Zeroizing::new(serde_json::to_vec(&file)?);
        let password = self
            .password()?
            .ok_or_else(|| anyhow!("could not initialize the private local credential store"))?;
        let sealed = crate::secretbox::seal(&data, &password)?;
        atomic_private_write(&self.fallback, &sealed)?;
        Ok(existed)
    }
}

#[cfg(not(test))]
fn read_validated_machine_key(path: &Path) -> Option<zeroize::Zeroizing<String>> {
    use std::io::Read as _;
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != 32 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    let mut file = OpenOptions::new().read(true).open(path).ok()?;
    let open_md = file.metadata().ok()?;
    if !open_md.is_file() || open_md.len() != 32 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if open_md.permissions().mode() & 0o077 != 0
            || open_md.dev() != metadata.dev()
            || open_md.ino() != metadata.ino()
        {
            return None;
        }
    }
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    file.read_exact(&mut *bytes).ok()?;
    Some(zeroize::Zeroizing::new(hex::encode(bytes.as_slice())))
}

fn private_open(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn native_keyring_enabled() -> bool {
    if std::env::var_os("PIPE_DISABLE_KEYRING").is_some() {
        return false;
    }
    // Use OS-native keychains on macOS and Windows only. On Linux and other Unix
    // systems, avoid the legacy D-Bus Secret Service transport (which negotiates
    // 1024-bit DH + AES-128-CBC) and use Pipe's local PIPESEC3 store
    // (Argon2id + AES-256-GCM with a 0600 256-bit machine key) directly.
    cfg!(any(target_os = "macos", target_os = "windows"))
}

/// Create a private file atomically without replacing a key another process may already
/// have generated for the same local credential store (and without ever leaving a 0-byte
/// truncated key file behind on crash).
#[cfg(not(test))]
fn create_private_new(path: &Path, data: &[u8]) -> Result<bool> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temporary.write_all(data)?;
    temporary.as_file().sync_all()?;
    let created = match fs::hard_link(temporary.path(), path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(error.into()),
    };
    let _ = temporary.close();
    if created {
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
    }
    Ok(created)
}

pub fn atomic_private_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(data)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_roundtrip_is_private_and_isolates_profiles() {
        let root = tempfile::tempdir().unwrap();
        let a = SecretStore::at(root.path().into(), "a".into(), false);
        let b = SecretStore::at(root.path().into(), "b".into(), false);
        a.set("token", "test-token").unwrap();
        assert_eq!(a.get("token").unwrap().as_deref(), Some("test-token"));
        assert!(b.get("token").unwrap().is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&a.fallback).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        a.delete("token").unwrap();
        assert!(a.get("token").unwrap().is_none());
    }

    #[test]
    fn cached_values_survive_backing_file_changes_until_deleted() {
        let root = tempfile::tempdir().unwrap();
        let store = SecretStore::at(root.path().into(), "cache".into(), false);
        store.set("token", "cached-token").unwrap();
        assert_eq!(store.get("token").unwrap().as_deref(), Some("cached-token"));

        fs::remove_file(&store.fallback).unwrap();
        assert_eq!(store.get("token").unwrap().as_deref(), Some("cached-token"));

        store.delete("token").unwrap();
        assert!(store.get("token").unwrap().is_none());
    }

    #[test]
    fn legacy_plaintext_migration_and_delete_leave_no_plaintext_backup() {
        let root = tempfile::tempdir().unwrap();
        let store = SecretStore::at(root.path().into(), "legacy".into(), false);
        atomic_private_write(
            &store.fallback,
            br#"{"secrets":{"legacy:token":"secret-value"}}"#,
        )
        .unwrap();
        assert_eq!(store.get("token").unwrap().as_deref(), Some("secret-value"));
        store.set("other", "v2").unwrap();
        store.delete("token").unwrap();
        for entry in fs::read_dir(root.path()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with("secrets.backup-"),
                "legacy migration/delete must never leave plaintext backup file: {name}"
            );
        }
    }

    #[test]
    fn native_failure_allows_fallback_reads_and_writes_while_delete_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let store = SecretStore::at(root.path().into(), "failover".into(), true);
        // Simulate a locked/unavailable OS keychain latch.
        *store.native_error.lock().unwrap() = Some("simulated locked OS keychain".to_owned());

        // `probe_writable()` must succeed via the local fallback store.
        store.probe_writable().unwrap();

        // Reading a missing key after native failure must return `Ok(None)` so login/session
        // flows can proceed into the local encrypted fallback store.
        assert_eq!(store.get("session").unwrap(), None);

        // Saving a key via fallback succeeds and is readable...
        store.set("session", "new-session").unwrap();
        assert_eq!(
            store.get("session").unwrap().as_deref(),
            Some("new-session")
        );

        // ...but deleting it MUST still fail closed because the key was never confirmed absent
        // from the locked OS keychain, while still removing it from the local fallback file.
        let err = store.delete("session").unwrap_err();
        assert!(
            err.to_string().contains("failed to clear OS keychain"),
            "unexpected delete error: {err}"
        );
        assert_eq!(store.get("session").unwrap(), None);
    }
}
