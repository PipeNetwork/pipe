//! The recovery secret has 256 bits of local randomness. Only a person
//! holding the kit can derive the root or a later drive epoch. The encrypted
//! device vault contains a separate signer and historical epoch keys.
use super::*;
mod pair;
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use anyhow::Context;
use hkdf::Hkdf;
pub use pair::{PairFile, Pairing, MAX_PAIR_FILE};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha384;
use std::sync::Arc;
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"PIPE-DEVICE-1\0";
const FORMAT: u8 = 1;
const FOLDER_ENVELOPE: u8 = 2;
const MAX_PATH: usize = 477;

fn secret<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut b = Zeroizing::new([0; N]);
    OsRng.fill_bytes(&mut *b);
    b
}
fn expand<const N: usize>(secret: &[u8], realm: Id, info: &str) -> Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0; N]);
    Hkdf::<Sha384>::new(Some(&realm.0), secret)
        .expand(info.as_bytes(), &mut *b)
        .map_err(|_| anyhow::anyhow!("key derivation failed"))?;
    Ok(b)
}
fn seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], bytes: &mut Vec<u8>) -> Result<()> {
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid key"))?
        .encrypt_in_place(&Nonce::from(*nonce), aad, bytes)
        .map_err(|_| anyhow::anyhow!("encryption failed"))
}
fn open(key: &[u8], nonce: &[u8; 12], aad: &[u8], bytes: &mut Vec<u8>) -> Result<()> {
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid key"))?
        .decrypt_in_place(&Nonce::from(*nonce), aad, bytes)
        .map_err(|_| anyhow::anyhow!("authentication failed"))
}
fn wrapping_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    use argon2::{Algorithm, Argon2, Params, Version as Variant};
    ensure!(
        (12..=1024).contains(&password.len()),
        "use a vault password of 12 to 1024 bytes"
    );
    let params = Params::new(65536, 3, 1, Some(32))
        .map_err(|_| anyhow::anyhow!("invalid Argon2id settings"))?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Variant::V0x13, params)
        .hash_password_into(password, salt, &mut *key)
        .map_err(|_| anyhow::anyhow!("device protection failed"))?;
    Ok(key)
}

pub struct Kit {
    pub realm: Id,
    pub owner: Id,
    secret: Zeroizing<[u8; 32]>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EnrollMode {
    Create,
    Recover,
    Rotate,
}
impl Kit {
    pub fn generate(realm: Id, owner: Id) -> Self {
        Self {
            realm,
            owner,
            secret: secret(),
        }
    }
    pub fn encode(&self) -> Zeroizing<String> {
        let mut output = Zeroizing::new(format!("pipebox-v1/{}/{}/", self.realm, self.owner));
        let secret = Zeroizing::new(hex::encode(&self.secret[..]));
        output.push_str(&secret);
        let check = Id::digest(output.as_bytes());
        output.push('/');
        output.push_str(&hex::encode(&check.0[..6]));
        output
    }
    pub fn parse(value: &str) -> Result<Self> {
        let text = value.trim();
        ensure!(text.len() == 218, "invalid recovery kit");
        let parts = text.split('/').collect::<Vec<_>>();
        ensure!(
            parts.len() == 5 && parts[0] == "pipebox-v1",
            "invalid recovery kit"
        );
        let mut secret = Zeroizing::new([0; 32]);
        hex::decode_to_slice(parts[3], &mut *secret)
            .map_err(|_| anyhow::anyhow!("invalid recovery kit"))?;
        let k = Self {
            realm: parts[1].parse()?,
            owner: parts[2].parse()?,
            secret,
        };
        ensure!(k.encode().as_str() == text, "incorrect recovery checksum");
        Ok(k)
    }
    fn root(&self) -> Result<Identity> {
        let seed = expand::<64>(
            &*self.secret,
            self.realm,
            &format!("{PROTOCOL}/private/root/{}", self.owner),
        )?;
        Identity::from_seed(&*seed)
    }
    pub fn drive(&self) -> Result<Drive> {
        Ok(Drive {
            owner: self.owner,
            root: self.root()?.keys(),
        })
    }
    fn issue(&self, epoch: u32) -> Result<Credentials> {
        ensure!((1..=1024).contains(&epoch), "invalid epoch");
        let drive = self.drive()?;
        let id = drive.id(self.realm)?;
        let seed = Identity::generate_seed();
        let signer = Arc::new(Identity::from_seed(&*seed)?);
        let cert = Signed::issue(
            &self.root()?,
            "device",
            self.realm,
            Device {
                issuer: None,
                drive: id,
                epoch,
                keys: signer.keys(),
            },
        )?;
        let mut keys = Zeroizing::new(Vec::with_capacity(epoch as usize * 32));
        for i in 1..=epoch {
            let key = expand::<32>(
                &*self.secret,
                self.realm,
                &format!("{PROTOCOL}/private/epoch/{id}/{i}"),
            )?;
            keys.extend_from_slice(&*key);
        }
        Ok(Credentials {
            realm: self.realm,
            drive,
            cert,
            seed,
            signer,
            keys,
        })
    }
    /// Read back a saved kit, confirm its trailing code and prove possession
    /// independently of the wallet. Persist protected credentials before
    /// submitting enrollment, so a lost response can be retried unchanged.
    pub async fn prepare(
        &self,
        control: &Control,
        account: &dyn Account,
        mode: EnrollMode,
        code: &str,
    ) -> Result<Credentials> {
        ensure!(
            self.realm == control.policy().realm && self.owner == account.owner()?,
            "kit belongs to another account or network"
        );
        ensure!(
            code.len() == 12 && self.encode().rsplit('/').next() == Some(code),
            "confirm the last 12 characters of the saved recovery kit"
        );
        let reply = control
            .customer(
                account,
                &self.root()?,
                CustomerCall::Recover {
                    drive: self.drive()?,
                },
            )
            .await?;
        let Reply::Epoch(current) = reply else {
            anyhow::bail!("invalid epoch reply")
        };
        let epoch = match (mode, current) {
            (EnrollMode::Create, 0) => 1,
            (EnrollMode::Recover, 1..=1024) => current,
            (EnrollMode::Rotate, 1..=1023) => current + 1,
            _ => anyhow::bail!("drive already exists, is missing or has reached its epoch limit"),
        };
        self.issue(epoch)
    }
    pub(crate) fn release_extra(
        &self,
        device: &Credentials,
        v: &Version,
        node: Id,
        retained: [Id; 3],
    ) -> Result<Signed<Surplus>> {
        ensure!(
            self.realm == device.realm && self.drive()? == device.drive,
            "wrong recovery kit"
        );
        let issued = now();
        let consent = Signed::issue(
            &self.root()?,
            "release-extra",
            self.realm,
            Surplus {
                drive: v.drive,
                epoch: device.cert.body.epoch,
                version: v.id,
                root: v.root,
                node,
                retained,
                issued,
                expires: issued + RELEASE_TTL,
            },
        )?;
        consent.check_release(self.realm, &device.drive, v, issued)?;
        Ok(consent)
    }
    pub(crate) fn retire(&self, device: &Credentials, v: &Version) -> Result<Signed<Retirement>> {
        ensure!(
            self.realm == device.realm
                && self.drive()? == device.drive
                && v.drive == device.cert.body.drive,
            "wrong recovery kit"
        );
        Signed::issue(
            &self.root()?,
            "retire",
            self.realm,
            Retirement {
                drive: v.drive,
                epoch: device.cert.body.epoch,
                version: v.id,
                root: v.root,
            },
        )
    }
}

pub struct Credentials {
    pub(crate) realm: Id,
    pub(crate) drive: Drive,
    pub(crate) cert: Certificate,
    pub(crate) signer: Arc<Identity>,
    seed: Zeroizing<[u8; 64]>,
    keys: Zeroizing<Vec<u8>>,
}
impl Credentials {
    pub fn certificate(&self) -> &Certificate {
        &self.cert
    }
    pub fn drive(&self) -> &Drive {
        &self.drive
    }
    pub fn realm(&self) -> Id {
        self.realm
    }
    pub async fn enroll(&self, c: &Control, a: &dyn Account, rotate: bool) -> Result<()> {
        ensure!(
            self.realm == c.policy().realm && a.owner()? == self.drive.owner,
            "wrong drive context"
        );
        let drive = self.drive.clone();
        let certificate = self.cert.clone();
        let call = if rotate {
            CustomerCall::Rotate { drive, certificate }
        } else {
            CustomerCall::Enroll { drive, certificate }
        };
        ensure!(
            matches!(c.customer(a, &self.signer, call).await?, Reply::Accepted),
            "device enrollment failed"
        );
        Ok(())
    }
    pub fn protect(&self, password: &[u8]) -> Result<Vec<u8>> {
        let proof = serde_json::to_vec(&(&self.realm, &self.drive, &self.cert))?;
        let mut data = Zeroizing::new(Vec::with_capacity(
            4 + proof.len() + 64 + self.keys.len() + 16,
        ));
        data.extend_from_slice(&(proof.len() as u32).to_be_bytes());
        data.extend_from_slice(&proof);
        data.extend_from_slice(&*self.seed);
        data.extend_from_slice(&self.keys);
        let salt = secret::<16>();
        let nonce = secret::<12>();
        let key = wrapping_key(password, &*salt)?;
        seal(&*key, &nonce, MAGIC, &mut data)?;
        Ok([MAGIC, &*salt, &*nonce, &data].concat())
    }

    pub fn unlock(blob: &[u8], password: &[u8]) -> Result<Self> {
        ensure!(
            blob.starts_with(MAGIC) && (128..=65536).contains(&blob.len()),
            "invalid device vault"
        );
        let b = &blob[MAGIC.len()..];
        let key = wrapping_key(password, &b[..16])?;
        let mut data = Zeroizing::new(b[28..].to_vec());
        open(&*key, b[16..28].try_into()?, MAGIC, &mut data)?;
        let n = u32::from_be_bytes(data[..4].try_into()?) as usize;
        ensure!(n <= data.len().saturating_sub(68), "truncated vault");
        let (realm, drive, cert): (Id, Drive, Certificate) =
            serde_json::from_slice(&data[4..4 + n])?;
        drive.check(realm, &cert)?;
        let mut seed = Zeroizing::new([0; 64]);
        seed.copy_from_slice(&data[4 + n..68 + n]);
        let signer = Arc::new(Identity::from_seed(&*seed)?);
        let keys = Zeroizing::new(data[68 + n..].to_vec());
        ensure!(
            signer.keys() == cert.body.keys && keys.len() == cert.body.epoch as usize * 32,
            "wrong device key"
        );
        Ok(Self {
            realm,
            drive,
            cert,
            signer,
            seed,
            keys,
        })
    }
    fn epoch_key(&self, v: &Version) -> Result<&[u8]> {
        ensure!(
            v.drive == self.cert.body.drive && (1..=self.cert.body.epoch).contains(&v.epoch),
            "inaccessible epoch"
        );
        let end = v.epoch as usize * 32;
        Ok(&self.keys[end - 32..end])
    }

    // A revision changes the displayed path only. Always derive from the
    // original encrypted parent, including its trailing slash (root is "/").
    fn file_key(&self, v: &Version, original: &str, salt: &[u8; 32]) -> Result<FileKey> {
        valid_path(original)?;
        let parent = &original[..=original.rfind('/').context("invalid private path")?];
        let folder = expand::<32>(
            self.epoch_key(v)?,
            self.realm,
            &format!("{PROTOCOL}/private/folder/{}/{}{parent}", v.drive, v.epoch),
        )?;
        // The Merkle root is computed after encryption and authenticated
        // separately by the envelope. Bind all inputs already known here.
        let info = format!(
            "{PROTOCOL}/private/file-key/{}/{}/{}/{}/{}",
            v.drive, v.epoch, v.file, v.id, v.size
        );
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha384>::new(Some(salt), &*folder)
            .expand(info.as_bytes(), &mut *key)
            .map_err(|_| anyhow::anyhow!("key derivation failed"))?;
        Ok(FileKey(key))
    }

    pub(crate) fn prepare_key(&self, v: &Version, path: &str) -> Result<PreparedKey> {
        ensure!(self.cert.body.epoch == v.epoch, "wrong writer epoch");
        let salt = secret::<32>();
        Ok(PreparedKey {
            key: self.file_key(v, path, &salt)?,
            salt,
        })
    }

    fn envelope_key(&self, v: &Version) -> Result<Zeroizing<[u8; 32]>> {
        v.validate()?;
        expand(
            self.epoch_key(v)?,
            self.realm,
            &format!("{PROTOCOL}/private/wrap/{}", v.id),
        )
    }
    pub(crate) fn manifest(&self, v: Version, path: &str, key: &PreparedKey) -> Result<Manifest> {
        valid_path(path)?;
        ensure!(self.cert.body.epoch == v.epoch, "wrong writer epoch");
        let mut data = Zeroizing::new(Vec::with_capacity(528));
        data.push(FOLDER_ENVELOPE);
        data.extend_from_slice(&*key.salt);
        data.extend_from_slice(&(path.len() as u16).to_be_bytes());
        data.extend_from_slice(path.as_bytes());
        data.resize(512, 0);
        let nonce = secret::<12>();
        let k = self.envelope_key(&v)?;
        seal(&*k, &nonce, v.binding().as_bytes(), &mut data)?;
        let envelope = Block::new(&[nonce.as_slice(), data.as_slice()].concat())?;
        Signed::issue(
            &self.signer,
            "manifest",
            self.realm,
            Metadata {
                version: v,
                envelope,
                writer: self.signer.id(),
            },
        )
    }
    fn revision_key(&self, v: &Version, epoch: u32, number: u32) -> Result<Zeroizing<[u8; 32]>> {
        ensure!(
            (v.epoch..=self.cert.body.epoch).contains(&epoch) && epoch > 0,
            "inaccessible revision"
        );
        let end = epoch as usize * 32;
        expand(
            &self.keys[end - 32..end],
            self.realm,
            &format!("{PROTOCOL}/private/rename/{}/{number}", v.id),
        )
    }
    fn revision_aad(v: &Version, epoch: u32, number: u32, previous: Id) -> String {
        format!("{}/revision/{epoch}/{number}/{previous}", v.binding())
    }
    pub(crate) fn rename(&self, entry: &Entry, path: &str) -> Result<Change> {
        valid_path(path)?;
        self.decrypt_metadata(entry)?;
        let old = entry.checkpoint(self.realm)?;
        let v = &entry.manifest.body.version;
        let epoch = self.cert.body.epoch;
        let number = old
            .number
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("revision limit"))?;
        let key = self.revision_key(v, epoch, number)?;
        let nonce = secret::<12>();
        let mut clear = Zeroizing::new(Vec::with_capacity(528));
        clear.push(FORMAT);
        clear.extend_from_slice(&(path.len() as u16).to_be_bytes());
        clear.extend_from_slice(path.as_bytes());
        clear.resize(512, 0);
        seal(
            &*key,
            &nonce,
            Self::revision_aad(v, epoch, number, old.head).as_bytes(),
            &mut clear,
        )?;
        let envelope = Block::new(&[nonce.as_slice(), clear.as_slice()].concat())?;
        let revision = Signed::issue(
            &self.signer,
            "revision",
            self.realm,
            Revision {
                version: v.id,
                base: old.base,
                previous: old.head,
                number,
                epoch,
                writer: self.signer.id(),
                envelope,
            },
        )?;
        Ok(Change {
            revision,
            certificate: self.cert.clone(),
        })
    }
    pub(crate) fn decrypt_metadata(&self, entry: &Entry) -> Result<(String, FileKey)> {
        entry.check(self.realm, &self.drive)?;
        let v = &entry.manifest.body.version;
        let k = self.envelope_key(v)?;
        let b = entry.manifest.body.envelope.bytes();
        let mut data = Zeroizing::new(b[12..].to_vec());
        open(&*k, b[..12].try_into()?, v.binding().as_bytes(), &mut data)?;
        let n = u16::from_be_bytes(data[33..35].try_into()?) as usize;
        ensure!(
            matches!(data[0], FORMAT | FOLDER_ENVELOPE)
                && n <= MAX_PATH
                && data[35 + n..].iter().all(|&b| b == 0),
            "unknown metadata format"
        );
        let path = std::str::from_utf8(&data[35..35 + n])?;
        valid_path(path)?;
        let material: &[u8; 32] = data[1..33].try_into()?;
        let key = if data[0] == FOLDER_ENVELOPE {
            self.file_key(v, path, material)?
        } else {
            // Earlier journals wrapped the independent file key directly.
            FileKey(Zeroizing::new(*material))
        };
        let path = if let Some(edit) = &entry.change {
            let r = &edit.revision.body;
            let k = self.revision_key(v, r.epoch, r.number)?;
            let b = r.envelope.bytes();
            let mut edit = Zeroizing::new(b[12..].to_vec());
            open(
                &*k,
                b[..12].try_into()?,
                Self::revision_aad(v, r.epoch, r.number, r.previous).as_bytes(),
                &mut edit,
            )?;
            let n = u16::from_be_bytes(edit[1..3].try_into()?) as usize;
            ensure!(
                edit[0] == FORMAT && n <= MAX_PATH && edit[3 + n..].iter().all(|&b| b == 0),
                "invalid revision"
            );
            let new_path = std::str::from_utf8(&edit[3..3 + n])?;
            valid_path(new_path)?;
            new_path.to_owned()
        } else {
            path.to_owned()
        };
        Ok((path, key))
    }
}
/// Paths are UTF-8 display names. Never join a peer-supplied name onto a
/// filesystem path. The caller always selects the output path.
pub fn valid_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/')
            && path.len() <= MAX_PATH
            && !path.contains('\\')
            && !path
                .chars()
                .any(|c| c.is_control()
                    || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
            && path[1..]
                .split('/')
                .all(|p| !matches!(p, "" | "." | "..") && p.len() <= 255),
        "invalid private path"
    );
    Ok(())
}

pub(crate) struct PreparedKey {
    pub(crate) key: FileKey,
    salt: Zeroizing<[u8; 32]>,
}

pub(crate) struct FileKey(Zeroizing<[u8; 32]>);
impl FileKey {
    #[cfg(test)]
    fn random() -> Self {
        Self(secret())
    }
    fn nonce(i: u64) -> [u8; 12] {
        let mut b = [0; 12];
        b[4..].copy_from_slice(&i.to_be_bytes());
        b
    }
    /// The writer is private to the one-pass spool. Resume reads immutable
    /// ciphertext and never encrypts different input under the same nonce.
    pub(crate) fn encrypt(&self, v: &Version, i: u64, b: &mut Vec<u8>) -> Result<()> {
        ensure!(b.len() as u64 + 16 == v.length(i)?, "source size changed");
        seal(&*self.0, &Self::nonce(i), v.aad(i).as_bytes(), b)
    }
    pub(crate) fn decrypt(&self, v: &Version, i: u64, c: Chunk) -> Result<Zeroizing<Vec<u8>>> {
        c.check(v, i)?;
        let mut b = Zeroizing::new(c.bytes);
        open(&*self.0, &Self::nonce(i), v.aad(i).as_bytes(), &mut b)?;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_discovery_is_paged_and_does_not_trust_record_names() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().canonicalize()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let kit = Kit::generate(Id::random(), Id::random());
        let cred = kit.issue(1)?;
        let j = Journal::prepare(
            &mut std::io::Cursor::new(b"abc"),
            "/demo",
            3,
            &dir,
            &cred,
            &Transfer::default(),
        )?;
        let id = j.version().id;
        drop(j);
        let page = Journal::pending(&dir, None, &cred)?;
        assert_eq!(page.uploads.len(), 1);
        assert_eq!(page.uploads[0].id, id);
        let header = page.uploads[0].header.as_ref().unwrap();
        assert_eq!((&*header.path, header.size), ("/demo", 3));
        assert!(page.next.is_none());
        assert!(Journal::pending(&dir, None, &kit.issue(1)?)?.uploads[0]
            .header
            .is_none());
        for i in 1..=35 {
            std::fs::copy(
                Journal::location(&dir, id),
                Journal::location(&dir, Fixed([i; 32])),
            )?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            Journal::location(&dir, id),
            Journal::location(&dir, Id::ZERO),
        )?;
        std::fs::write(dir.join("incomplete.pbu"), [])?;
        let first = Journal::pending(&dir, None, &cred)?;
        assert_eq!(first.uploads.len(), 32);
        assert_eq!(first.next, Some(first.uploads[31].id));
        let second = Journal::pending(&dir, first.next, &cred)?;
        assert!(second.next.is_none());
        assert_eq!(second.uploads.len(), 4 + usize::from(cfg!(unix)));
        let all = first
            .uploads
            .into_iter()
            .chain(second.uploads)
            .collect::<Vec<_>>();
        assert!(all.windows(2).all(|w| w[0].id < w[1].id));
        assert!(all.iter().all(|a| a.header.is_some() == (a.id == id)));
        Ok(())
    }

    #[test]
    fn recovery_and_revocation_separate_keys() -> Result<()> {
        let kit = Kit::generate(Id::random(), Id::random());
        let saved = kit.encode();
        assert_eq!(saved.len(), 218);
        let backup = Kit::parse(&saved)?;
        let a = kit.issue(1)?;
        let b = backup.issue(1)?;
        assert_ne!(a.signer.id(), b.signer.id());
        let next = backup.issue(2)?;
        let old = Version {
            drive: a.cert.body.drive,
            epoch: 1,
            file: Id::random(),
            id: Id::random(),
            size: 10,
            root: Hash::digest(b"commitment"),
        };
        let prepared = a.prepare_key(&old, "/one/秘密")?;
        let k = &prepared.key;
        assert!(a.file_key(&old, "/one/other", &prepared.salt)?.0 == k.0);
        assert!(a.file_key(&old, "/two/秘密", &prepared.salt)?.0 != k.0);
        assert!(a.prepare_key(&old, "/one/秘密")?.key.0 != k.0);
        let different = Version {
            id: Id::random(),
            ..old.clone()
        };
        assert!(a.file_key(&different, "/one/秘密", &prepared.salt)?.0 != k.0);
        let m = Entry {
            change: None,
            manifest: a.manifest(old.clone(), "/one/秘密", &prepared)?,
            certificate: a.cert.clone(),
        };
        for device in [&a, &b, &next] {
            let (path, key) = device.decrypt_metadata(&m)?;
            assert_eq!(path, "/one/秘密");
            assert!(key.0 == k.0);
        }
        // A version-1 journal has the raw file key in the fixed field.
        let mut previous = m.clone();
        let header = &mut previous.manifest.body;
        let wrapping = a.envelope_key(&old)?;
        let nonce = secret::<12>();
        let mut clear = Zeroizing::new(vec![0; 512]);
        clear[0] = 1;
        clear[1..33].copy_from_slice(&*k.0);
        clear[33..35].copy_from_slice(&4u16.to_be_bytes());
        clear[35..39].copy_from_slice(b"/old");
        seal(&*wrapping, &nonce, old.binding().as_bytes(), &mut clear)?;
        header.envelope = Block::new(&[nonce.as_slice(), clear.as_slice()].concat())?;
        previous.manifest = Signed::issue(&a.signer, "manifest", a.realm, previous.manifest.body)?;
        let (name, recovered) = next.decrypt_metadata(&previous)?;
        assert_eq!(name, "/old");
        assert!(recovered.0 == k.0);

        let mut edit = m.clone();
        let first = b.rename(&m, "/moved/秘密")?;
        edit.apply(a.realm, &a.drive, first.clone())?;
        assert!(edit.apply(a.realm, &a.drive, first).is_err());
        let (path, key) = a.decrypt_metadata(&edit)?;
        assert_eq!(path, "/moved/秘密");
        assert!(key.0 == k.0);
        let last = next.rename(&edit, "/rotated/name")?;
        edit.apply(a.realm, &a.drive, last)?;
        assert!(b.decrypt_metadata(&edit).is_err());
        assert_eq!(next.decrypt_metadata(&edit)?.0, "/rotated/name");
        assert_eq!(edit.manifest, m.manifest);
        edit.change.as_mut().unwrap().revision.body.number = 23;
        assert!(next.decrypt_metadata(&edit).is_err());
        let new = Version {
            epoch: 2,
            id: Id::random(),
            ..old
        };
        let fresh = next.prepare_key(&new, "/other")?;
        let new_entry = Entry {
            change: None,
            manifest: next.manifest(new, "/other", &fresh)?,
            certificate: next.cert.clone(),
        };
        assert!(a.decrypt_metadata(&new_entry).is_err());
        let alien = Kit::generate(kit.realm, kit.owner).issue(1)?;
        assert!(alien.decrypt_metadata(&m).is_err());
        let mut tamper = m;
        tamper.manifest.body.version.id = Id::random();
        tamper.manifest = Signed::issue(&a.signer, "manifest", a.realm, tamper.manifest.body)?;
        assert!(b.decrypt_metadata(&tamper).is_err());
        Ok(())
    }

    #[test]
    fn encrypted_vault_separates_credentials_from_kit() -> Result<()> {
        let kit = Kit::generate(Id::random(), Id::random());
        let a = kit.issue(3)?;
        let pass = b"synthetic-vault-test-secret";
        let mut blob = a.protect(pass)?;
        assert!(!blob
            .windows(32)
            .any(|b| b == &kit.secret[..] || b == &a.seed[..32] || b == &a.keys[..32]));
        let out = Credentials::unlock(&blob, pass)?;
        assert_eq!(out.cert, a.cert);
        assert!(Credentials::unlock(&blob, b"another-passphrase").is_err());
        blob[1024] ^= 1;
        assert!(Credentials::unlock(&blob, pass).is_err());
        Ok(())
    }

    #[test]
    fn immutable_resume_missing_reordered_corrupt_and_zero_byte_chunks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let kit = Kit::generate(Id::random(), Id::random());
        let a = kit.issue(1)?;
        let b = kit.issue(1)?;
        for size in [0, 17, CHUNK + 13] {
            let input = vec![0x99; size as usize];
            let j = Journal::prepare(
                &mut input.as_slice(),
                "/private.jpg",
                size,
                dir.path(),
                &a,
                &Transfer::default(),
            )?;
            let v = j.version().clone();
            let file = Journal::location(dir.path(), v.id);
            drop(j);
            let raw = std::fs::read(&file)?;
            assert!(!raw
                .windows(11)
                .any(|w| w == b"private.jpg" || w == [0x99; 11]));
            let j = Journal::open(dir.path(), v.id, &a)?;
            let (_, k) = b.decrypt_metadata(j.entry())?;
            for i in 0..v.count() {
                let c = j.chunk(i)?;
                let out = k.decrypt(&v, i, c.clone())?;
                assert_eq!(
                    out.as_slice(),
                    &input[(i * CHUNK) as usize..((i + 1) * CHUNK).min(size) as usize]
                );
                assert!(FileKey::random().decrypt(&v, i, c.clone()).is_err());
                assert!(k.decrypt(&v, i + 1, c.clone()).is_err());
                let mut bad = c;
                bad.bytes[0] ^= 1;
                assert!(k.decrypt(&v, i, bad).is_err());
            }
            drop(j);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&file)?
                .set_len(raw.len() as u64 - 1)?;
            assert!(Journal::open(dir.path(), v.id, &a).is_err());
        }
        for bad in [
            "file",
            "/../file",
            "/root//file",
            "/a\\b",
            "/over\u{202e}ride",
            "/bad\n",
            "/",
        ] {
            assert!(valid_path(bad).is_err());
        }
        Ok(())
    }
}
