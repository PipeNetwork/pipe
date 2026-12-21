//! A private redb file owned by one node and realm. A write transaction
//! commits the chunk, proof, occupancy and counters together. No untrusted
//! field is ever interpreted as a path. No background eviction.
use super::*;
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("private_v1");
const OBJECTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("versions");
const PARTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ciphertext");
const USED: TableDefinition<&[u8], u64> = TableDefinition::new("spent");
const OUTBOX: TableDefinition<&[u8], u64> = TableDefinition::new("delivery_outbox");
fn delivery_key(expires: u64, id: Id) -> [u8; 40] {
    let mut k = [0; 40];
    k[..8].copy_from_slice(&expires.to_be_bytes());
    k[8..].copy_from_slice(&id.0);
    k
}
// Leave room for the B-tree entry on a 1 MiB extent. Prevent a 16-byte
// authentication tag from nearly doubling the physical footprint.
const PART: usize = 1024 * 1024 - 8192;
const MIN_FREE: u64 = 64 * 1024 * 1024;
const MAX_SPENT: u64 = 65_536;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    pub capacity: u64,
    pub reserved: u64,
    pub used: u64,
    pub pinned: u64,
    pub versions: u64,
    pub retired: u64,
    pub scrubbed: u64,
    /// Sticky local alarm. A read and a scrub can detect the same damage.
    pub corrupt: u64,
    pub incoming: u64,
    pub outgoing: u64,
    pub repaired: u64,
    #[serde(default)]
    pub relayed: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: u32,
    realm: Id,
    descriptor: Id,
    stats: Stats,
    cursor: Vec<u8>,
    high_time: u64,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
enum State {
    Staging,
    Sealed,
    Pinned,
    Removing,
    Removed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    version: Version,
    state: State,
    chunks: u64,
    bytes: u64,
    erase_at: u64,
}

pub struct Store {
    db: Database,
    file: PathBuf,
}

fn key(version: Id, i: u64, part: u8) -> [u8; 41] {
    let mut k = [0; 41];
    k[..32].copy_from_slice(&version.0);
    k[32..40].copy_from_slice(&i.to_be_bytes());
    k[40] = part;
    k
}

fn charge(v: &Version) -> u64 {
    v.footprint()
}

fn header(tx: &redb::WriteTransaction) -> Result<Header> {
    let t = tx.open_table(META)?;
    let g = t
        .get("header")?
        .ok_or_else(|| anyhow::anyhow!("missing storage header"))?;
    Ok(serde_json::from_slice(g.value())?)
}
fn save(tx: &redb::WriteTransaction, h: &Header) -> Result<()> {
    tx.open_table(META)?
        .insert("header", serde_json::to_vec(h)?.as_slice())?;
    Ok(())
}
fn lookup(
    t: &impl ReadableTable<&'static [u8], &'static [u8]>,
    v: &Version,
) -> Result<Option<Object>> {
    let Some(g) = t.get(&v.id.0[..])? else {
        return Ok(None);
    };
    let obj: Object = serde_json::from_slice(g.value())?;
    ensure!(obj.version == *v, "version conflict");
    Ok(Some(obj))
}
fn put_obj(tx: &redb::WriteTransaction, obj: &Object) -> Result<()> {
    tx.open_table(OBJECTS)?
        .insert(&obj.version.id.0[..], serde_json::to_vec(obj)?.as_slice())?;
    Ok(())
}

fn read_chunk(
    t: &impl ReadableTable<&'static [u8], &'static [u8]>,
    v: &Version,
    i: u64,
) -> Result<Chunk> {
    let proof = depth(v.count()) * 48;
    let length = v.length(i)? as usize;
    let mut bytes = Vec::with_capacity(length);
    let mut path = Vec::with_capacity(proof / 48);
    for part in 0..(length + proof).div_ceil(PART) {
        let g = t
            .get(key(v.id, i, part as u8).as_slice())?
            .ok_or_else(|| anyhow::anyhow!("missing data"))?;
        let data = g.value();
        ensure!(
            data.len() == (length + proof - PART * part).min(PART),
            "bad extent length"
        );
        if part == 0 {
            for b in data[..proof].as_chunks::<48>().0 {
                path.push(Hash::from_slice(b)?);
            }
            bytes.extend_from_slice(&data[proof..]);
        } else {
            bytes.extend_from_slice(data);
        }
    }
    let chunk = Chunk { path, bytes };
    chunk.check(v, i)?;
    Ok(chunk)
}

impl Store {
    /// This constructor never initializes an absent database on restart.
    /// The caller has already locked down the node's dedicated directory.
    pub fn open(dir: &Path, realm: Id, node: &Node, create: bool) -> Result<Self> {
        crate::local::private_dir(dir)?;
        let file = dir.join("storage-v1.redb");
        if create {
            ensure!(
                fs2::available_space(dir)? >= MIN_FREE + node.capacity + node.capacity / 10,
                "insufficient disk"
            );
        }
        let handle = crate::local::database(&file, create)?;
        let mut builder = Database::builder();
        builder.set_cache_size(32 * 1024 * 1024);
        // Restart has already required a nonempty, existing, validated file.
        let db = builder.create_file(handle)?;
        let descriptor = node.fingerprint(realm)?;
        if create {
            let tx = db.begin_write()?;
            tx.open_table(OBJECTS)?;
            tx.open_table(PARTS)?;
            tx.open_table(USED)?;
            save(
                &tx,
                &Header {
                    format: 1,
                    realm,
                    descriptor,
                    stats: Stats {
                        capacity: node.capacity,
                        ..Default::default()
                    },
                    cursor: vec![],
                    high_time: now(),
                },
            )?;
            tx.commit()?;
            #[cfg(unix)]
            std::fs::File::open(dir)?.sync_all()?;
        }
        let tx = db.begin_write()?;
        let h = header(&tx)?;
        ensure!(
            h.format == 1
                && h.realm == realm
                && h.descriptor == descriptor
                && h.stats.capacity == node.capacity
                && h.stats.reserved <= h.stats.capacity
                && h.stats.used <= h.stats.reserved,
            "wrong or damaged storage namespace"
        );
        tx.open_table(OUTBOX)?;
        tx.commit()?;
        Ok(Self { db, file })
    }

    pub(crate) fn matches(&self, realm: Id, node: &Node) -> Result<bool> {
        let t = self.db.begin_read()?.open_table(META)?;
        let guard = t
            .get("header")?
            .ok_or_else(|| anyhow::anyhow!("missing header"))?;
        let h: Header = serde_json::from_slice(guard.value())?;
        Ok(h.realm == realm && h.descriptor == node.fingerprint(realm)?)
    }

    pub fn stats(&self) -> Result<Stats> {
        let t = self.db.begin_read()?.open_table(META)?;
        let guard = t
            .get("header")?
            .ok_or_else(|| anyhow::anyhow!("missing header"))?;
        Ok(serde_json::from_slice::<Header>(guard.value())?.stats)
    }

    pub fn available(&self) -> Result<u64> {
        let s = self.stats()?;
        let physical = fs2::available_space(&self.file)?
            .saturating_sub(MIN_FREE)
            .saturating_sub(s.reserved.saturating_sub(s.used));
        Ok((s.capacity - s.reserved).min(physical.saturating_mul(9) / 10))
    }

    // Charge a capability before sending any data. A slow reader or a crash
    // can spend an index, never reuse it. A fresh signed grant can retry.
    pub(crate) fn spend(&self, t: &Ticket, realm: Id, i: u64) -> Result<()> {
        let g = &t.body;
        ensure!(
            (g.first..g.end).contains(&i) && g.end - g.first <= 64,
            "outside capability"
        );
        let k = delivery_key(g.expires, t.id(realm)?);
        let tx = self.db.begin_write()?;
        let mut h = header(&tx)?;
        let at = now();
        ensure!(
            at + CLOCK_SKEW >= h.high_time && g.expires > at && g.expires > h.high_time,
            "stale permission"
        );
        h.high_time = h.high_time.max(at);
        let mut table = tx.open_table(USED)?;
        for _ in 0..32 {
            let expired = match table.first()? {
                Some((old, _)) => u64::from_be_bytes(old.value()[..8].try_into()?) <= h.high_time,
                None => false,
            };
            if !expired {
                break;
            }
            table.pop_first()?;
        }
        let prior = table.get(k.as_slice())?.map(|g| g.value());
        ensure!(
            prior.is_some() || table.len()? < MAX_SPENT,
            "too many active grants"
        );
        let mask = prior.unwrap_or(0);
        let bit = 1u64 << (i - g.first);
        ensure!(mask & bit == 0, "spent permission");
        table.insert(k.as_slice(), mask | bit)?;
        drop(table);
        save(&tx, &h)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn contains(&self, v: &Version, i: u64) -> Result<bool> {
        v.length(i)?;
        let tx = self.db.begin_read()?;
        if let Some(o) = lookup(&tx.open_table(OBJECTS)?, v)? {
            ensure!(o.state == State::Staging, "closed upload");
            let t = tx.open_table(PARTS)?;
            if t.get(key(v.id, i, 0).as_slice())?.is_some() {
                read_chunk(&t, v, i)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn write(
        &self,
        v: &Version,
        i: u64,
        chunk: &Chunk,
        expires: u64,
        repair: bool,
    ) -> Result<()> {
        chunk.check(v, i)?;
        let tx = self.db.begin_write()?;
        let mut h = header(&tx)?;
        let mut o = if let Some(o) = lookup(&tx.open_table(OBJECTS)?, v)? {
            o
        } else {
            ensure!(
                charge(v) <= h.stats.capacity - h.stats.reserved && self.available()? >= charge(v),
                "capacity exhausted"
            );
            h.stats.reserved += charge(v);
            h.stats.versions += 1;
            Object {
                version: v.clone(),
                state: State::Staging,
                chunks: 0,
                bytes: 0,
                erase_at: 0,
            }
        };
        ensure!(o.state == State::Staging, "write to closed version");
        let mut table = tx.open_table(PARTS)?;
        if table.get(key(v.id, i, 0).as_slice())?.is_some() {
            // A failed acknowledgement can lead to a duplicate. Do not
            // overwrite a durable record, even with other authorized bytes.
            read_chunk(&table, v, i)?;
            return Ok(());
        }
        ensure!(
            fs2::available_space(&self.file)? >= MIN_FREE + 2 * v.length(i)?,
            "disk pressure"
        );
        let proof = chunk.path.len() * 48;
        let len = chunk.bytes.len() + proof;
        for j in 0..len.div_ceil(PART) {
            let k = key(v.id, i, j as u8);
            let mut g = table.insert_reserve(k.as_slice(), (len - j * PART).min(PART) as u32)?;
            let data: &mut [u8] = g.as_mut();
            let start = if j == 0 { proof } else { 0 };
            if j == 0 {
                for (b, p) in data[..proof]
                    .as_chunks_mut::<48>()
                    .0
                    .iter_mut()
                    .zip(&chunk.path)
                {
                    b.copy_from_slice(&p.0)
                }
            }
            let offset = (j * PART).saturating_sub(proof);
            let n = data.len() - start;
            data[start..].copy_from_slice(&chunk.bytes[offset..offset + n]);
        }
        drop(table);
        let size = chunk.bytes.len() as u64;
        o.chunks += 1;
        o.bytes += size;
        h.stats.used += size;
        h.stats.incoming = h.stats.incoming.saturating_add(size);
        if repair {
            h.stats.repaired = h.stats.repaired.saturating_add(size)
        }
        ensure!(
            o.chunks <= v.count() && o.bytes <= v.reserved() && now() < expires,
            "closed or expired"
        );
        put_obj(&tx, &o)?;
        save(&tx, &h)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn read(&self, v: &Version, i: u64, op: &Operation) -> Result<Chunk> {
        let tx = self.db.begin_read()?;
        let obj = lookup(&tx.open_table(OBJECTS)?, v)?
            .ok_or_else(|| anyhow::anyhow!("missing version"))?;
        ensure!(
            obj.state == State::Pinned
                || (obj.state == State::Sealed
                    && matches!(
                        op,
                        Operation::Replicate | Operation::Repair | Operation::Audit { .. }
                    )),
            "unavailable version"
        );
        // Malformed client indices cannot force a node into drain. The
        // descriptor above must match an actual sealed or pinned object.
        v.length(i)?;
        let result = read_chunk(&tx.open_table(PARTS)?, v, i);
        drop(tx);
        if result.is_err() {
            let tx = self.db.begin_write()?;
            let mut h = header(&tx)?;
            if h.stats.corrupt == 0 {
                h.stats.corrupt = 1;
                // Count this failed validation even if no scheduled scrub
                // has run yet. The heartbeat requires corrupt <= scrubbed.
                h.stats.scrubbed = h.stats.scrubbed.saturating_add(1);
                save(&tx, &h)?;
                tx.commit()?;
            }
        }
        result
    }

    // A crash can lose a shadow measurement but never creates an additional
    // authorization. This outbox stores no file bytes, names or addresses.
    pub(crate) fn delivered(&self, expires: u64, d: Delivery) -> Result<()> {
        let k = delivery_key(expires, d.ticket);
        let tx = self.db.begin_write()?;
        let spent = tx
            .open_table(USED)?
            .get(k.as_slice())?
            .map(|b| b.value())
            .unwrap_or(0);
        ensure!(d.bits() != 0 && d.bits() & !spent == 0, "unspent delivery");
        let mut out = tx.open_table(OUTBOX)?;
        let prior = out.get(k.as_slice())?.map(|b| b.value());
        if prior.is_some() || out.len()? < MAX_SPENT {
            out.insert(k.as_slice(), prior.unwrap_or(0) | d.bits())?;
        }
        drop(out);
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn pending_deliveries(&self) -> Result<Vec<(u64, Delivery)>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(OUTBOX)?;
        let mut batch = Vec::new();
        for item in table.iter()?.take(8) {
            let (k, bits) = item?;
            let key = k.value();
            ensure!(key.len() == 40, "invalid delivery record");
            batch.push((
                u64::from_be_bytes(key[..8].try_into()?),
                Delivery::new(Id::from_slice(&key[8..])?, bits.value()),
            ));
        }
        Ok(batch)
    }
    pub(crate) fn acknowledged(&self, batch: &[(u64, Delivery)]) -> Result<()> {
        let tx = self.db.begin_write()?;
        let mut table = tx.open_table(OUTBOX)?;
        for &(expires, d) in batch {
            let k = delivery_key(expires, d.ticket);
            let remaining = table
                .get(k.as_slice())?
                .map(|v| v.value() & !d.bits())
                .unwrap_or(0);
            if remaining == 0 {
                table.remove(k.as_slice())?;
            } else {
                table.insert(k.as_slice(), remaining)?;
            }
        }
        drop(table);
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn record_relayed(&self, amount: u64) -> Result<()> {
        let tx = self.db.begin_write()?;
        let mut h = header(&tx)?;
        h.stats.relayed = h.stats.relayed.saturating_add(amount);
        save(&tx, &h)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn record_sent(&self, amount: u64) -> Result<()> {
        let tx = self.db.begin_write()?;
        let mut h = header(&tx)?;
        h.stats.outgoing = h.stats.outgoing.saturating_add(amount);
        save(&tx, &h)?;
        tx.commit()?;
        Ok(())
    }

    // Every index was range checked, proved under the same immutable root
    // and counted exactly once, in the transaction persisting the body.
    pub(crate) fn confirm(&self, v: &Version, pin: bool, expires: u64) -> Result<()> {
        let tx = self.db.begin_write()?;
        let mut h = header(&tx)?;
        let mut o = lookup(&tx.open_table(OBJECTS)?, v)?
            .ok_or_else(|| anyhow::anyhow!("version missing"))?;
        ensure!(
            o.chunks == v.count() && o.bytes == v.reserved() && now() < expires,
            "incomplete version"
        );
        match (o.state, pin) {
            (State::Staging, false) => o.state = State::Sealed,
            (State::Sealed, true) => {
                o.state = State::Pinned;
                h.stats.pinned += o.bytes;
            }
            (State::Pinned, _) | (State::Sealed, false) => return Ok(()),
            _ => anyhow::bail!("illegal retention transition"),
        }
        put_obj(&tx, &o)?;
        save(&tx, &h)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn remove(
        &self,
        v: &Version,
        customer_authorized: bool,
        expires: u64,
    ) -> Result<()> {
        // First transaction closes the version permanently. Bounded follow-up
        // transactions make erasure resumable after interruption or restart.
        let tx = self.db.begin_write()?;
        let mut h = header(&tx)?;
        ensure!(now() < expires, "expired retirement");
        let mut o = lookup(&tx.open_table(OBJECTS)?, v)?.unwrap_or(Object {
            version: v.clone(),
            state: State::Removed,
            chunks: 0,
            bytes: 0,
            erase_at: 0,
        });
        ensure!(
            o.state != State::Pinned || customer_authorized,
            "pinned data requires owner retirement"
        );
        if o.state == State::Pinned {
            h.stats.pinned -= o.bytes
        }
        if !matches!(o.state, State::Removed | State::Removing) {
            o.state = State::Removing;
        }
        put_obj(&tx, &o)?;
        save(&tx, &h)?;
        tx.commit()?;
        if o.state == State::Removed {
            return Ok(());
        }
        loop {
            let tx = self.db.begin_write()?;
            let mut o = lookup(&tx.open_table(OBJECTS)?, v)?
                .ok_or_else(|| anyhow::anyhow!("missing tombstone"))?;
            if o.state == State::Removed {
                return Ok(());
            }
            ensure!(o.state == State::Removing, "invalid tombstone");
            let end = (o.erase_at + 16).min(v.count());
            let mut t = tx.open_table(PARTS)?;
            t.retain_in(
                key(v.id, o.erase_at, 0).as_slice()..key(v.id, end, 0).as_slice(),
                |_, _| false,
            )?;
            drop(t);
            o.erase_at = end;
            if end == v.count() {
                let mut h = header(&tx)?;
                h.stats.versions -= 1;
                h.stats.retired += 1;
                h.stats.reserved -= charge(v);
                h.stats.used -= o.bytes;
                o.bytes = 0;
                o.chunks = 0;
                o.state = State::Removed;
                save(&tx, &h)?;
            }
            put_obj(&tx, &o)?;
            tx.commit()?;
            if end == v.count() {
                return Ok(());
            }
        }
    }

    /// At most one chunk per call. A corrupt copy is never served, even
    /// before the next scrub, because every read checks the commitment.
    pub fn scrub(&self) -> Result<()> {
        let tx = self.db.begin_write()?;
        let mut h = header(&tx)?;
        // Walk the expected object inventory. Walking only extant parts
        // would silently skip a wholly missing encrypted chunk.
        ensure!(
            h.cursor.is_empty() || h.cursor.len() == 41,
            "corrupt scrub cursor"
        );
        let start = h.cursor.get(..32).unwrap_or(&[]).to_vec();
        let mut err = None;
        {
            let objects = tx.open_table(OBJECTS)?;
            let parts = tx.open_table(PARTS)?;
            let mut rows = objects.range(start.as_slice()..)?;
            for _ in 0..256 {
                let Some(row) = rows.next() else {
                    h.cursor.clear();
                    break;
                };
                let (k, record) = row?;
                let id = Id::from_slice(k.value())?;
                let object: Object = serde_json::from_slice(record.value())?;
                ensure!(object.version.id == id, "damaged version index");
                let i = if h.cursor.starts_with(k.value()) {
                    u64::from_be_bytes(h.cursor[32..40].try_into()?)
                } else {
                    0
                };
                if !matches!(object.state, State::Pinned | State::Sealed)
                    || i >= object.version.count()
                {
                    h.cursor = key(id, object.version.count(), 0).to_vec();
                    continue;
                }
                if let Err(e) = read_chunk(&parts, &object.version, i) {
                    h.stats.corrupt = h.stats.corrupt.max(1);
                    err = Some(e);
                }
                h.cursor = key(id, i + 1, 0).to_vec();
                h.stats.scrubbed = h.stats.scrubbed.saturating_add(1);
                break;
            }
        }
        save(&tx, &h)?;
        tx.commit()?;
        if let Some(e) = err {
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    /// Only built into the test executable. The harness supplies a detached
    /// copy from a stopped, loopback-only synthetic node. There is no fault
    /// switch, test key, or data mutation command in the node binary.
    #[test]
    #[ignore = "requires the disposable verify_network fixture"]
    fn damaged_copy() -> Result<()> {
        let dir = std::env::current_dir()?;
        crate::local::private_dir(&dir)?;
        ensure!(
            dir.parent() == Some(std::path::Path::new("/tmp"))
                && dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with("pipe-private-"))
        );
        let review = dir.join("fixture");
        let policy: Policy =
            serde_json::from_reader(crate::local::read_file(&review.join("policy.json"), true)?)?;
        ensure!(policy.network == Network::Loopback);
        let id = std::env::var("PIPE_TEST_ACTOR")?.parse::<Id>()?;
        let peer: Peer = serde_json::from_reader(crate::local::read_file(
            &review.join(format!("{id}.peer")),
            true,
        )?)?;
        policy.check(now())?;
        policy.verify(&peer, now())?;
        ensure!(peer.id() == id && peer.node.address.ip().is_loopback() && peer.node.storage);
        let v = std::env::var("PIPE_TEST_VERSION")?.parse::<Id>()?;
        let f = crate::local::database(&dir.join("isolated-copy.redb"), false)?;
        let db = Database::builder().create_file(f)?;
        let tx = db.begin_write()?;
        let mut h = header(&tx)?;
        ensure!(
            h.realm == policy.realm
                && h.descriptor == peer.node.fingerprint(policy.realm)?
                && h.stats.versions == 1
                && h.stats.corrupt == 0
        );
        let item: Object =
            serde_json::from_slice(tx.open_table(OBJECTS)?.get(&v.0[..])?.unwrap().value())?;
        ensure!(item.state == State::Pinned && item.version.id == v);
        let mut table = tx.open_table(PARTS)?;
        read_chunk(&table, &item.version, 0)?;
        let first = key(v, 0, 0);
        match std::env::var("PIPE_TEST_DAMAGE")?.as_str() {
            "missing" => {
                table.retain_in(first.as_slice()..key(v, 1, 0).as_slice(), |_, _| false)?
            }
            "corrupt" => {
                let mut data = table.get(first.as_slice())?.unwrap().value().to_vec();
                let i = data.len() - 1;
                data[i] ^= 1;
                table.insert(first.as_slice(), data.as_slice())?;
            }
            _ => anyhow::bail!("unknown synthetic fault"),
        }
        ensure!(read_chunk(&table, &item.version, 0).is_err());
        drop(table);
        h.cursor.clear();
        save(&tx, &h)?;
        tx.commit()?;
        Ok(())
    }

    fn setup() -> Result<(TempDir, Node, Version, [Chunk; 2])> {
        let dir = tempfile::Builder::new()
            .prefix("pipe-private-test-")
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let k = Identity::from_seed(&*Identity::generate_seed())?;
        let node = Node {
            keys: k.keys(),
            address: "127.0.0.1:13456".parse()?,
            storage: true,
            relay: false,
            webrtc: false,
            rtc_tcp: false,
            auditor: false,
            tls: Id::random(),
            capacity: MIN_CAPACITY,
            generation: 1,
        };
        let a = vec![14; CHUNK as usize + 16];
        let b = vec![37; 27];
        let l = leaf(0, a.len() as u64, Hash::digest(&a));
        let r = leaf(1, b.len() as u64, Hash::digest(&b));
        let v = Version {
            drive: Id::random(),
            epoch: 1,
            file: Id::random(),
            id: Id::random(),
            size: CHUNK + 11,
            root: branch(l, r),
        };
        Ok((
            dir,
            node,
            v,
            [
                Chunk {
                    path: vec![r],
                    bytes: a,
                },
                Chunk {
                    path: vec![l],
                    bytes: b,
                },
            ],
        ))
    }

    #[test]
    fn restart_pin_retire_and_fence() -> Result<()> {
        let (dir, node, v, [a, b]) = setup()?;
        let realm = Id::random();
        let expiry = now() + 120;
        let db = Store::open(dir.path(), realm, &node, true)?;
        assert!(Store::open(dir.path(), realm, &node, false).is_err());
        assert!(db.write(&v, 0, &a, now(), false).is_err());
        assert_eq!(db.stats()?.reserved, 0);
        db.write(&v, 1, &b, expiry, false)?;
        assert!(db.confirm(&v, false, expiry).is_err());
        assert!(db.contains(&v, 1)?);
        drop(db);
        assert!(Store::open(dir.path(), Id::random(), &node, false).is_err());
        let db = Store::open(dir.path(), realm, &node, false)?;
        assert_eq!(db.stats()?.reserved, v.reserved());
        assert!(db.write(&v, 0, &b, expiry, false).is_err());
        db.write(&v, 0, &a, expiry, false)?;
        db.write(&v, 0, &a, expiry, false)?;
        assert_eq!(db.stats()?.used, v.reserved());
        assert!(db.confirm(&v, true, expiry).is_err());
        db.confirm(&v, false, expiry)?;
        assert!(db.read(&v, 0, &Operation::Download).is_err());
        assert_eq!(db.read(&v, 0, &Operation::Replicate)?.bytes, a.bytes);
        db.confirm(&v, true, expiry)?;
        drop(db);
        let db = Store::open(dir.path(), realm, &node, false)?;
        assert_eq!(db.stats()?.pinned, v.reserved());
        assert!(db.remove(&v, false, expiry).is_err());
        assert_eq!(db.read(&v, 1, &Operation::Download)?.bytes, b.bytes);
        db.scrub()?;
        db.scrub()?;
        assert_eq!(db.stats()?.scrubbed, 2);
        db.remove(&v, true, expiry)?;
        db.remove(&v, true, expiry)?;
        assert_eq!(db.stats()?.reserved, 0);
        assert!(db.read(&v, 0, &Operation::Download).is_err());
        assert!(db.write(&v, 0, &a, expiry, false).is_err());
        assert_eq!(db.stats()?.retired, 1);
        Ok(())
    }

    #[test]
    fn capacity_cancellation_and_replay_survive_restart() -> Result<()> {
        let (dir, node, v, [_, b]) = setup()?;
        let realm = Id::random();
        let db = Store::open(dir.path(), realm, &node, true)?;
        let mut versions = vec![];
        for _ in 0..3 {
            let obj = Version {
                id: Id::random(),
                ..v.clone()
            };
            db.write(&obj, 1, &b, now() + 120, false)?;
            versions.push(obj);
        }
        assert!(db.write(&v, 1, &b, now() + 120, false).is_err());
        db.remove(&versions[0], false, now() + 120)?;
        db.write(&v, 1, &b, now() + 120, false)?;
        let k = Identity::from_seed(&*Identity::generate_seed())?;
        let t = Signed::issue(
            &k,
            "capability",
            realm,
            Grant {
                relay: None,
                nonce: Id::random(),
                subject: k.keys(),
                target: node.fingerprint(realm)?,
                version: v.clone(),
                op: Operation::Upload,
                first: 0,
                end: 2,
                max_bytes: v.reserved(),
                issued: now(),
                expires: now() + 120,
            },
        )?;
        db.spend(&t, realm, 1)?;
        let ticket = t.id(realm)?;
        let expires = t.body.expires;
        assert!(db.delivered(expires, Delivery::new(ticket, 1)).is_err());
        db.delivered(expires, Delivery::new(ticket, 2))?;
        drop(db);
        let db = Store::open(dir.path(), realm, &node, false)?;
        assert!(db.spend(&t, realm, 1).is_err());
        let snapshot = db.pending_deliveries()?;
        assert_eq!(snapshot, vec![(expires, Delivery::new(ticket, 2))]);
        db.spend(&t, realm, 0)?;
        db.delivered(expires, Delivery::new(ticket, 1))?;
        db.acknowledged(&snapshot)?;
        db.acknowledged(&snapshot)?;
        assert_eq!(
            db.pending_deliveries()?,
            vec![(expires, Delivery::new(ticket, 1))]
        );
        db.acknowledged(&db.pending_deliveries()?)?;
        assert!(db.pending_deliveries()?.is_empty());
        assert!(db.spend(&t, realm, 2).is_err());
        assert!(db.write(&versions[0], 1, &b, now() + 120, false).is_err());
        Ok(())
    }

    #[test]
    fn wholly_missing_chunk_is_detected_and_persists_after_restart() -> Result<()> {
        let (dir, node, v, [a, b]) = setup()?;
        let realm = Id::random();
        let db = Store::open(dir.path(), realm, &node, true)?;
        db.write(&v, 0, &a, now() + 120, false)?;
        db.write(&v, 1, &b, now() + 120, false)?;
        db.confirm(&v, false, now() + 120)?;
        db.confirm(&v, true, now() + 120)?;
        db.scrub()?;
        let tx = db.db.begin_write()?;
        tx.open_table(PARTS)?.remove(key(v.id, 1, 0).as_slice())?;
        tx.commit()?;
        drop(db);
        let db = Store::open(dir.path(), realm, &node, false)?;
        assert!(db.scrub().is_err());
        assert!(db.read(&v, 1, &Operation::Download).is_err());
        drop(db);
        let db = Store::open(dir.path(), realm, &node, false)?;
        assert_eq!(db.stats()?.corrupt, 1);
        assert_eq!(db.stats()?.pinned, v.reserved());
        assert!(db.remove(&v, false, now() + 120).is_err());
        Ok(())
    }

    #[test]
    fn bitrot_never_served() -> Result<()> {
        let (dir, node, v, [a, b]) = setup()?;
        let db = Store::open(dir.path(), Id::random(), &node, true)?;
        db.write(&v, 0, &a, now() + 120, false)?;
        db.write(&v, 1, &b, now() + 120, false)?;
        db.confirm(&v, false, now() + 120)?;
        db.confirm(&v, true, now() + 120)?;
        let tx = db.db.begin_write()?;
        tx.open_table(PARTS)?
            .insert(key(v.id, 0, 0).as_slice(), &[0; 20][..])?;
        tx.commit()?;
        assert!(db.read(&v, v.count(), &Operation::Download).is_err());
        assert_eq!(db.stats()?.corrupt, 0);
        assert!(db.read(&v, 0, &Operation::Download).is_err());
        assert_eq!(db.stats()?.corrupt, 1);
        assert_eq!(db.stats()?.scrubbed, 1);
        assert!(db.scrub().is_err());
        assert_eq!(db.stats()?.corrupt, 1);
        Ok(())
    }
}
