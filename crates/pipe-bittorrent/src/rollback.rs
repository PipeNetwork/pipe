//! Rollback floors for mutable names.
//!
//! A witness signature on a manifest never expires, and a BEP-44 record stays valid for as long
//! as its key does. Whoever can answer a name lookup (`namespace/name@tag`, or a DHT pointer)
//! can therefore answer with an OLDER, still correctly signed statement: a superseded revision,
//! or one whose safety audit predates a later finding.
//!
//! The node remembers, per name, the newest statement it has accepted and refuses a different
//! statement that is older. The record lives in `<data_dir>/name-floors.json`.
//!
//! This is a floor, not a freshness proof: a node that has never resolved a name has nothing to
//! compare against, and a name that is simply withheld looks the same as one that has not
//! changed.

use crate::error::{BtError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const FLOORS_FILE: &str = "name-floors.json";
const MAX_FLOOR_ENTRIES: usize = 4096;
const MAX_FLOORS_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_NAME_KEY_BYTES: usize = 512;
const MAX_IDENTITY_BYTES: usize = 128;
const FLOOR_TOUCH_INTERVAL_SECS: i64 = 3600;

/// Serialises read-modify-write of the floors file within this process.
static FLOORS_IO: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Floor {
    /// Version of the newest accepted statement (witness `signed_at` as unix seconds for a
    /// manifest, `seq` for a BEP-44 record).
    version: i64,
    /// What that statement named (the v2 infohash, lowercase hex).
    identity: String,
    updated_at_unix: i64,
}

#[derive(Default, Serialize, Deserialize)]
struct FloorsFile {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    names: BTreeMap<String, Floor>,
}

/// Floor key of a catalog model name (`namespace/name@tag`).
pub fn manifest_name_key(namespace: &str, name: &str, tag: &str) -> String {
    format!(
        "manifest:{}/{}@{}",
        namespace.to_ascii_lowercase(),
        name.to_ascii_lowercase(),
        tag.to_ascii_lowercase()
    )
}

/// Shared floating floor key for tagless / default-branch (`latest` / `main`) lookups of
/// `namespace/name`, preventing tag-withholding or HTTPS↔DHT rollback splits across `@latest` and `@main`.
pub fn manifest_floating_name_key(namespace: &str, name: &str) -> String {
    format!(
        "manifest:{}/{}",
        namespace.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    )
}

/// Floor key of a BEP-44 mutable pointer (`dht_key` is the lookup key, e.g. `pipe:ns/name:tag`).
pub fn bep44_name_key(dht_key: &str, signer_pubkey_hex: &str) -> String {
    format!(
        "bep44:{}:{}",
        signer_pubkey_hex.trim().to_ascii_lowercase(),
        dht_key.to_ascii_lowercase()
    )
}

fn floors_path(data_dir: &Path) -> PathBuf {
    data_dir.join(FLOORS_FILE)
}

fn load(path: &Path) -> FloorsFile {
    // An unreadable or malformed file is treated as "nothing seen yet": the floors are a second
    // line of defence, and a corrupt file must not stop the node from resolving names at all.
    crate::storage::read_regular_file_bounded_nofollow(
        path,
        MAX_FLOORS_FILE_BYTES,
        "name rollback floors",
    )
    .ok()
    .and_then(|raw| serde_json::from_slice::<FloorsFile>(&raw).ok())
    .unwrap_or_default()
}

/// `Ok(true)` when the floor should be (re)written, `Ok(false)` when nothing changes.
fn decide(
    prev: Option<&Floor>,
    version: i64,
    identity: &str,
    now: i64,
) -> std::result::Result<bool, String> {
    let Some(prev) = prev else {
        return Ok(true);
    };
    if prev.identity == identity {
        return Ok(version > prev.version
            || now.saturating_sub(prev.updated_at_unix) >= FLOOR_TOUCH_INTERVAL_SECS);
    }
    if version < prev.version {
        return Err(format!(
            "it is older ({version}) than the statement already accepted ({}) and names different content",
            prev.version
        ));
    }
    Ok(true)
}

/// Refuse `(version, identity)` for `key` if a NEWER statement naming different content was
/// already accepted; otherwise remember it as the newest.
///
/// Two different statements with the same version cannot be ordered and are both accepted.
pub fn check_and_advance(data_dir: &Path, key: &str, version: i64, identity: &str) -> Result<()> {
    check_and_advance_all(data_dir, &[(key, version)], identity)
}

/// Atomically verify and advance multiple rollback floor keys for the same `identity` under a
/// single lock & disk write. If ANY `(key, version)` violates an existing floor, NO keys are
/// modified on disk.
pub fn check_and_advance_all(
    data_dir: &Path,
    entries: &[(&str, i64)],
    identity: &str,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    for (key, _) in entries {
        if key.is_empty() || key.len() > MAX_NAME_KEY_BYTES {
            return Err(BtError::Integrity(
                "name is too long to track a rollback floor for".into(),
            ));
        }
    }
    let identity = identity.trim().to_ascii_lowercase();
    if identity.is_empty() || identity.len() > MAX_IDENTITY_BYTES {
        return Err(BtError::Integrity(
            "identity is invalid or too long to track a rollback floor for".into(),
        ));
    }
    let path = floors_path(data_dir);
    let _io = FLOORS_IO.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = crate::config::lock_sidecar_file(&path)?;
    let mut file = load(&path);
    let now = chrono::Utc::now().timestamp();

    // Pass 1: validate EVERY key before mutating or writing any floor entry.
    let mut updates: Vec<(String, i64)> = Vec::with_capacity(entries.len());
    for &(key, version) in entries {
        let prev = file.names.get(key);
        match decide(prev, version, &identity, now) {
            Err(why) => {
                return Err(BtError::Integrity(format!(
                    "refusing rollback of '{key}': {why}"
                )));
            }
            Ok(false) => {}
            Ok(true) => {
                let effective_version = match prev {
                    Some(p) if p.identity == identity => p.version.max(version),
                    _ => version,
                };
                updates.push((key.to_owned(), effective_version));
            }
        }
    }
    if updates.is_empty() {
        return Ok(());
    }

    // Pass 2: apply all updates atomically and persist once.
    file.schema_version = 1;
    let protected: std::collections::HashSet<&str> = entries.iter().map(|(k, _)| *k).collect();
    for (key, effective_version) in updates {
        file.names.insert(
            key,
            Floor {
                version: effective_version,
                identity: identity.clone(),
                updated_at_unix: now,
            },
        );
    }
    while file.names.len() > MAX_FLOOR_ENTRIES {
        let Some(oldest) = file
            .names
            .iter()
            .filter(|(k, _)| !protected.contains(k.as_str()))
            .min_by_key(|(_, f)| f.updated_at_unix)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        file.names.remove(&oldest);
    }
    let mut bytes = serde_json::to_vec(&file)?;
    while bytes.len() > MAX_FLOORS_FILE_BYTES {
        let Some(oldest) = file
            .names
            .iter()
            .filter(|(k, _)| !protected.contains(k.as_str()))
            .min_by_key(|(_, f)| f.updated_at_unix)
            .map(|(k, _)| k.clone())
        else {
            return Err(BtError::Integrity(
                "rollback floor entry exceeds maximum file size".into(),
            ));
        };
        file.names.remove(&oldest);
        bytes = serde_json::to_vec(&file)?;
    }
    crate::config::write_private_file(&path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_statement_for_different_content_is_refused_and_floor_persists() {
        let tmp = tempfile::tempdir().unwrap();
        let key = manifest_name_key("Acme", "Tiny", "latest");
        assert_eq!(key, "manifest:acme/tiny@latest");
        let (old, new) = ("aa".repeat(32), "bb".repeat(32));

        // First sighting, then a newer revision.
        check_and_advance(tmp.path(), &key, 100, &old).unwrap();
        check_and_advance(tmp.path(), &key, 200, &new).unwrap();
        // Replaying the superseded revision is refused; the current one stays fine, also when
        // presented with an older attestation of the same content or in another letter case.
        let err = check_and_advance(tmp.path(), &key, 100, &old).unwrap_err();
        assert!(matches!(err, BtError::Integrity(_)), "{err}");
        check_and_advance(tmp.path(), &key, 200, &new).unwrap();
        check_and_advance(tmp.path(), &key, 150, &new.to_ascii_uppercase()).unwrap();
        // An unversioned statement (unparseable time) cannot displace a versioned one.
        assert!(check_and_advance(tmp.path(), &key, 0, &old).is_err());
        // Same version, different content: cannot be ordered, accepted.
        check_and_advance(tmp.path(), &key, 200, &old).unwrap();
        // Other names and other tags are independent.
        check_and_advance(
            tmp.path(),
            &manifest_name_key("acme", "tiny", "v1"),
            50,
            &old,
        )
        .unwrap();
        check_and_advance(
            tmp.path(),
            &bep44_name_key("pipe:acme/tiny:latest", &"CC".repeat(32)),
            3,
            &old,
        )
        .unwrap();
        assert!(check_and_advance(
            tmp.path(),
            &bep44_name_key("pipe:acme/tiny:latest", &"cc".repeat(32)),
            2,
            &new
        )
        .is_err());

        // The floor survives a restart (it is read back from disk on every call).
        let raw = std::fs::read(floors_path(tmp.path())).unwrap();
        let parsed: FloorsFile = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed.names[&key].version, 200);
        assert_eq!(parsed.names.len(), 3);
    }

    #[test]
    fn corrupt_or_oversized_state_is_ignored_and_the_table_is_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(floors_path(tmp.path()), b"{not json").unwrap();
        check_and_advance(tmp.path(), "manifest:a/b@latest", 5, &"aa".repeat(32)).unwrap();
        assert!(check_and_advance(tmp.path(), "manifest:a/b@latest", 4, &"bb".repeat(32)).is_err());
        assert!(check_and_advance(tmp.path(), &"k".repeat(600), 1, "x").is_err());
        assert!(check_and_advance(tmp.path(), "", 1, "x").is_err());

        let mut file = FloorsFile::default();
        for i in 0..MAX_FLOOR_ENTRIES + 10 {
            file.names.insert(
                format!("manifest:n/{i}@latest"),
                Floor {
                    version: 1,
                    identity: "aa".repeat(32),
                    updated_at_unix: i as i64,
                },
            );
        }
        std::fs::write(floors_path(tmp.path()), serde_json::to_vec(&file).unwrap()).unwrap();
        check_and_advance(tmp.path(), "manifest:new/one@latest", 1, &"aa".repeat(32)).unwrap();
        let parsed: FloorsFile =
            serde_json::from_slice(&std::fs::read(floors_path(tmp.path())).unwrap()).unwrap();
        assert_eq!(parsed.names.len(), MAX_FLOOR_ENTRIES);
        assert!(parsed.names.contains_key("manifest:new/one@latest"));
        assert!(!parsed.names.contains_key("manifest:n/0@latest"));
    }

    #[test]
    fn manifest_name_key_normalizes_tag_case() {
        let tmp = tempfile::tempdir().unwrap();
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        assert_eq!(
            manifest_name_key("Acme", "Model", "Q4_K_M"),
            manifest_name_key("acme", "model", "q4_k_m")
        );
        check_and_advance(
            tmp.path(),
            &manifest_name_key("Acme", "Model", "Q4_K_M"),
            200,
            &a,
        )
        .unwrap();
        assert!(check_and_advance(
            tmp.path(),
            &manifest_name_key("acme", "model", "q4_k_m"),
            100,
            &b
        )
        .is_err());
    }
}
