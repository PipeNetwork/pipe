//! Private, immutable resume record. The plaintext key and source path are
//! never serialized. One pass writes ciphertext plus paged leaf commitments.
//! Resuming reads solely from the completed record, regardless of any changes
//! to the original file. A partial preparation has no reservation or reused key.
use super::*;
use sha2::{Digest, Sha384};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"PBOXUP1\0";
const OFFSET: u64 = 32768;
const MAX_PAGE: usize = GROUP as usize;

fn collapse(
    mut layer: Vec<Hash>,
    mut position: usize,
    levels: usize,
    path: &mut Vec<Hash>,
) -> Hash {
    for _ in 0..levels {
        path.push(*layer.get(position ^ 1).unwrap_or(&layer[position]));
        for i in 0..layer.len().div_ceil(2) {
            let left = layer[i * 2];
            let right = layer.get(i * 2 + 1).copied().unwrap_or(left);
            layer[i] = branch(left, right);
        }
        layer.truncate(layer.len().div_ceil(2));
        position /= 2;
    }
    layer[0]
}
fn page_root(leaves: Vec<Hash>, count: u64) -> Hash {
    collapse(leaves, 0, depth(count.min(GROUP)), &mut vec![])
}
fn top(pages: &[Hash]) -> Hash {
    collapse(pages.to_vec(), 0, depth(pages.len() as u64), &mut vec![])
}
fn leaves(f: &mut File, n: u64) -> Result<Vec<Hash>> {
    ensure!((1..=GROUP).contains(&n), "invalid page length");
    let mut h = vec![Hash::ZERO; n as usize];
    for leaf in &mut h {
        f.read_exact(&mut leaf.0)?;
    }
    Ok(h)
}
fn proof(lower: Vec<Hash>, upper: &[Hash], count: u64, i: u64) -> Vec<Hash> {
    let mut path = Vec::with_capacity(depth(count));
    collapse(
        lower,
        (i % GROUP) as usize,
        depth(count.min(GROUP)),
        &mut path,
    );
    collapse(
        upper.to_vec(),
        (i / GROUP) as usize,
        depth(upper.len() as u64),
        &mut path,
    );
    path
}
pub(crate) fn fsync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Locally staged records. Coordinator state may have changed since the
/// last attempt. A missing header denotes a record that cannot be verified
/// by the current device. Never discard or resume it automatically.
#[derive(serde::Serialize, Debug)]
pub struct PendingUpload {
    pub id: Id,
    pub header: Option<PendingHeader>,
}
#[derive(serde::Serialize, Debug)]
pub struct PendingHeader {
    pub path: String,
    pub size: u64,
}
#[derive(serde::Serialize, Debug)]
pub struct LocalUploads {
    pub uploads: Vec<PendingUpload>,
    pub next: Option<Id>,
}

pub struct Journal {
    file: Mutex<File>,
    entry: Entry,
    pages: Vec<Hash>,
}
impl Journal {
    pub fn location(dir: &Path, id: Id) -> PathBuf {
        dir.join(format!("{id}.pbu"))
    }
    pub fn entry(&self) -> &Entry {
        &self.entry
    }
    pub fn version(&self) -> &Version {
        &self.entry.manifest.body.version
    }
    pub(crate) fn prepare(
        reader: &mut impl Read,
        path: &str,
        size: u64,
        dir: &Path,
        cred: &Credentials,
        tx: &Transfer,
    ) -> Result<Self> {
        Self::prepare_bound(reader, path, size, dir, cred, tx, None)
    }
    pub(crate) fn prepare_bound(
        reader: &mut impl Read,
        path: &str,
        size: u64,
        dir: &Path,
        cred: &Credentials,
        tx: &Transfer,
        restore: Option<&RestorePlan>,
    ) -> Result<Self> {
        valid_path(path)?;
        let mut digest = restore.map(|_| Sha384::new());
        ensure!(size <= MAX_FILE, "private file limit is 1 TiB");
        let mut v = Version {
            drive: cred.cert.body.drive,
            epoch: cred.cert.body.epoch,
            file: Id::random(),
            id: match restore {
                Some(plan) => plan.version(cred.realm)?,
                None => Id::random(),
            },
            size,
            root: Hash::ZERO,
        };
        let total = OFFSET + v.reserved() + 48 * v.count();
        ensure!(
            fs2::available_space(dir)? >= total + 16 * 1024 * 1024,
            "insufficient disk for the encrypted resume file"
        );
        let mut tmp = NamedTempFile::new_in(dir)?;
        let mut index = tempfile::tempfile_in(dir)?;
        let k = cred.prepare_key(&v, path)?;
        let mut pages = vec![];
        let mut page = Vec::with_capacity(MAX_PAGE);
        let mut b = Zeroizing::new(Vec::with_capacity(CHUNK as usize + 16));
        tmp.seek(SeekFrom::Start(OFFSET))?;
        tx.emit(Stage::Encrypting, &v, 0, 0)?;
        for i in 0..v.count() {
            tx.check()?;
            b.resize((v.length(i)? - 16) as usize, 0);
            reader.read_exact(&mut b)?;
            // A paired device may read this file. Never turn possession
            // of the drive's current keys into possession of its root.
            if i == 0 && size <= 1024 {
                ensure!(
                    !std::str::from_utf8(&b).is_ok_and(|s| {
                        let s = s.trim();
                        s.len() == 218 && s.starts_with("pipebox-v1/")
                    }),
                    "keep recovery kits offline"
                );
            }
            if let Some(hash) = digest.as_mut() {
                hash.update(&*b);
            }
            k.key.encrypt(&v, i, &mut b)?;
            tmp.write_all(&b)?;
            let h = leaf(i, b.len() as u64, Hash::digest(&b));
            index.write_all(&h.0)?;
            page.push(h);
            if page.len() == MAX_PAGE || i + 1 == v.count() {
                pages.push(page_root(std::mem::take(&mut page), v.count()));
            }
            tx.emit(Stage::Encrypting, &v, ((i + 1) * CHUNK).min(size), 0)?;
        }
        let mut eof = [0; 1];
        ensure!(reader.read(&mut eof)? == 0, "source grew during encryption");
        if let (Some(hash), Some(plan)) = (digest, restore) {
            let source = Hash::from_slice(&hash.finalize())?;
            ensure!(
                plan.size == size
                    && RestorePlan::commitment(cred.realm, plan.record, size, source)?
                        == plan.original,
                "source differs from the approved legacy record"
            );
        }
        index.rewind()?;
        std::io::copy(&mut index, &mut tmp)?;
        v.root = top(&pages);
        let entry = Entry {
            change: None,
            manifest: cred.manifest(v.clone(), path, &k)?,
            certificate: cred.cert.clone(),
        };
        let head = serde_json::to_vec(&entry)?;
        ensure!(head.len() as u64 <= OFFSET - 12, "invalid upload record");
        tmp.rewind()?;
        tmp.write_all(MAGIC)?;
        tmp.write_all(&(head.len() as u32).to_be_bytes())?;
        tmp.write_all(&head)?;
        ensure!(tmp.as_file().metadata()?.len() == total, "incomplete spool");
        tmp.as_file().sync_all()?;
        let file = tmp
            .persist_noclobber(Self::location(dir, v.id))
            .map_err(|e| e.error)?;
        fsync_dir(dir)?;
        Ok(Self {
            file: Mutex::new(file),
            entry,
            pages,
        })
    }

    /// Discover handles after a crash without contacting the coordinator or
    /// scanning every leaf. Full Merkle verification still runs on resume.
    pub fn pending(dir: &Path, after: Option<Id>, cred: &Credentials) -> Result<LocalUploads> {
        const LIMIT: usize = 32;
        crate::local::private_dir(dir)?;
        let mut ids = std::collections::BTreeSet::new();
        for file in std::fs::read_dir(dir)? {
            let name = file?.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_suffix(".pbu"))
                .and_then(|s| s.parse::<Id>().ok())
            else {
                continue;
            };
            if after.is_none_or(|a| id > a) {
                ids.insert(id);
                if ids.len() > LIMIT + 1 {
                    ids.pop_last();
                }
            }
        }
        let next = if ids.len() > LIMIT {
            ids.pop_last();
            ids.last().copied()
        } else {
            None
        };
        let uploads = ids
            .into_iter()
            .map(|id| {
                let header =
                    Self::header(dir, id, cred)
                        .ok()
                        .map(|(_, entry, path)| PendingHeader {
                            path,
                            size: entry.manifest.body.version.size,
                        });
                PendingUpload { id, header }
            })
            .collect();
        Ok(LocalUploads { uploads, next })
    }

    fn header(dir: &Path, id: Id, cred: &Credentials) -> Result<(File, Entry, String)> {
        let path = Self::location(dir, id);
        let mut file = crate::local::read_file(&path, true)?;
        let mut head = [0; 12];
        file.read_exact(&mut head)?;
        let n = u32::from_be_bytes(head[8..].try_into()?) as usize;
        ensure!(
            &head[..8] == MAGIC && n <= OFFSET as usize - 12,
            "invalid upload format"
        );
        let mut json = vec![0; n];
        file.read_exact(&mut json)?;
        let entry: Entry = serde_json::from_slice(&json)?;
        let (name, _) = cred.decrypt_metadata(&entry)?;
        let v = &entry.manifest.body.version;
        ensure!(
            entry.change.is_none()
                && entry.certificate.body == cred.cert.body
                && v.id == id
                && file.metadata()?.len() == OFFSET + v.reserved() + 48 * v.count(),
            "wrong or truncated journal"
        );
        Ok((file, entry, name))
    }

    pub fn open(dir: &Path, id: Id, cred: &Credentials) -> Result<Self> {
        let (mut file, entry, _) = Self::header(dir, id, cred)?;
        let v = &entry.manifest.body.version;
        file.seek(SeekFrom::Start(OFFSET + v.reserved()))?;
        let mut pages = vec![];
        for first in (0..v.count()).step_by(MAX_PAGE) {
            pages.push(page_root(
                leaves(&mut file, (v.count() - first).min(GROUP))?,
                v.count(),
            ));
        }
        ensure!(top(&pages) == v.root, "journal root mismatch");
        Ok(Self {
            file: Mutex::new(file),
            entry,
            pages,
        })
    }
    pub fn chunk(&self, i: u64) -> Result<Chunk> {
        let v = self.version();
        let mut bytes = vec![0; v.length(i)? as usize];
        let mut f = self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("journal busy"))?;
        f.seek(SeekFrom::Start(OFFSET + i * (CHUNK + 16)))?;
        f.read_exact(&mut bytes)?;
        let first = i / GROUP * GROUP;
        f.seek(SeekFrom::Start(OFFSET + v.reserved() + first * 48))?;
        let page = leaves(&mut f, (v.count() - first).min(GROUP))?;
        drop(f);
        let c = Chunk {
            bytes,
            path: proof(page, &self.pages, v.count(), i),
        };
        c.check(v, i)?;
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paginated_witness_including_partial_final_page_and_one_tib() -> Result<()> {
        for n in [
            1, 2, 3, 9, 33, 63, 64, 65, 99, 128, 129, 256, 257, 262143, 262144,
        ] {
            let mut v = Version {
                drive: Id::random(),
                epoch: 1,
                file: Id::random(),
                id: Id::random(),
                size: n * CHUNK,
                root: Hash::ZERO,
            };
            // Only a page at a time is needed, even at maximum cardinality.
            let h = Hash::digest(b"test");
            let page = |a: u64| {
                (a..(a + GROUP).min(n))
                    .map(|i| leaf(i, CHUNK + 16, h))
                    .collect::<Vec<_>>()
            };
            let pages = (0..n)
                .step_by(MAX_PAGE)
                .map(|a| page_root(page(a), n))
                .collect::<Vec<_>>();
            v.root = top(&pages);
            for i in [0, n / 2, n - 1] {
                verify_path(&v, i, h, &proof(page(i / GROUP * GROUP), &pages, n, i))?;
            }
        }
        Ok(())
    }
}
