//! Local qualification harness for pipe-storage-v1. No public network endpoints.
use anyhow::{ensure, Result};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use ml_dsa::{Keypair, MlDsa65};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{
    fs,
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(unix)]
pub mod client;
pub mod peer;
pub mod range;
pub use range::ByteRange;

pub const CHUNK: u64 = 4 * 1024 * 1024;
pub const LIMIT: u64 = 1 << 40;
pub const WINDOW: u64 = 24 * 60 * 60;
pub const TTL: u64 = 120;
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub fn random() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}
pub fn encoded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}
pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_reader(fs::File::open(path)?)?)
}
// Windows cannot open directories as regular files. The local lab always
// flushes its files before publishing, with a directory flush on Unix.
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
pub fn persist(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    if replace {
        f.persist(path)?;
    } else {
        f.persist_noclobber(path)?;
    }
    sync_dir(dir)
}
pub async fn send<T: Serialize>(s: &mut (impl AsyncWrite + Unpin), value: &T) -> Result<()> {
    let data = encoded(value)?;
    ensure!(data.len() <= 65536, "metadata too large");
    s.write_u32(data.len() as u32).await?;
    s.write_all(&data).await?;
    Ok(())
}
pub async fn receive<T: DeserializeOwned>(s: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let n = s.read_u32().await?;
    ensure!(n <= 65536, "metadata too large");
    let mut buf = vec![0; n as usize];
    s.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}
pub fn bytes32(s: &str) -> Result<[u8; 32]> {
    let mut b = [0; 32];
    hex::decode_to_slice(s, &mut b)?;
    ensure!(hex::encode(b) == s, "noncanonical id");
    Ok(b)
}
pub fn public(seed: &str) -> Result<String> {
    Ok(hex::encode(
        SigningKey::from_bytes(&bytes32(seed)?)
            .verifying_key()
            .as_bytes(),
    ))
}
pub fn sign(seed: &str, msg: &[u8]) -> Result<String> {
    Ok(hex::encode(
        SigningKey::from_bytes(&bytes32(seed)?).sign(msg).to_bytes(),
    ))
}
pub fn verify(key: &str, msg: &[u8], sig: &str) -> Result<()> {
    Ok(VerifyingKey::from_bytes(&bytes32(key)?)?.verify_strict(
        msg,
        &ed25519_dalek::Signature::from_slice(&hex::decode(sig)?)?,
    )?)
}

#[derive(Serialize, Deserialize)]
pub struct Identity {
    ed: [u8; 32],
    pq: [u8; 32],
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Keys {
    pub ed: String,
    pub pq: String,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    ed: String,
    pq: String,
}
impl Drop for Identity {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ed.zeroize();
        self.pq.zeroize();
    }
}
impl Identity {
    pub fn generate() -> Self {
        Self {
            ed: rand::random(),
            pq: rand::random(),
        }
    }
    fn pq(&self) -> ml_dsa::SigningKey<MlDsa65> {
        ml_dsa::SigningKey::from_seed(&self.pq.into())
    }
    pub fn keys(&self) -> Keys {
        Keys {
            ed: hex::encode(SigningKey::from_bytes(&self.ed).verifying_key().as_bytes()),
            pq: hex::encode(self.pq().verifying_key().encode()),
        }
    }
    pub fn attest(&self, msg: &[u8]) -> Result<Signature> {
        let sig: ml_dsa::Signature<MlDsa65> = ml_dsa::Signer::sign(&self.pq(), msg);
        Ok(Signature {
            ed: hex::encode(SigningKey::from_bytes(&self.ed).sign(msg).to_bytes()),
            pq: hex::encode(sig.encode()),
        })
    }
}
impl Keys {
    pub fn check(&self, msg: &[u8], sig: &Signature) -> Result<()> {
        verify(&self.ed, msg, &sig.ed)?;
        let pk = hex::decode(&self.pq)?;
        let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(
            pk.as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid ML-DSA key"))?,
        );
        let sig = ml_dsa::Signature::<MlDsa65>::try_from(hex::decode(&sig.pq)?.as_slice())
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA signature"))?;
        ml_dsa::Verifier::verify(&key, msg, &sig)
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA signature"))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub file: String,
    pub id: String,
    pub size: u64,
    pub root: String,
}
impl Version {
    pub fn validate(&self) -> Result<()> {
        bytes32(&self.id)?;
        bytes32(&self.file)?;
        ensure!(
            self.size <= LIMIT && hex::decode(&self.root)?.len() == 48,
            "invalid version"
        );
        Ok(())
    }
    pub fn count(&self) -> u64 {
        self.size.div_ceil(CHUNK).max(1)
    }
    pub fn length(&self, index: u64) -> Result<usize> {
        ensure!(index < self.count(), "chunk out of bounds");
        Ok(((self.size - index * CHUNK).min(CHUNK) + 16) as usize)
    }
    pub fn reserved(&self) -> u64 {
        self.size + 16 * self.count()
    }
    pub fn aad(&self, i: u64) -> String {
        format!(
            "pipe-storage-v1/chunk/{}/{}/{}/{i}",
            self.file, self.id, self.size
        )
    }
}
pub fn commitment() -> Sha384 {
    Sha384::new_with_prefix(b"pipe-storage-v1/leaves")
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: Version,
    pub envelope: String,
    pub signature: Signature,
}
impl Manifest {
    pub fn message(v: &Version, envelope: &str) -> Result<Vec<u8>> {
        encoded(&("pipe-storage-v1/manifest", v, envelope))
    }
    pub fn check(&self, keys: &Keys) -> Result<()> {
        self.version.validate()?;
        ensure!(
            hex::decode(&self.envelope)?.len() == 540,
            "invalid envelope"
        );
        keys.check(
            &Self::message(&self.version, &self.envelope)?,
            &self.signature,
        )
    }
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub port: u16,
    pub cert: String,
    pub keys: Keys,
    pub capacity: u64,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub enum Op {
    Put,
    Get,
    GetChunks { first: u64, end: u64 },
    Prove,
    Pin,
    Release,
    Copy(String),
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub account: String,
    pub node: String,
    pub version: Version,
    pub op: Op,
    pub until: u64,
    pub challenge: String,
}
impl Grant {
    pub fn message(&self) -> Result<Vec<u8>> {
        encoded(&("pipe-storage-v1/grant", self))
    }
    pub fn receipt(&self) -> Result<Vec<u8>> {
        let domain = match self.op {
            Op::Release => "pipe-storage-v1/released",
            Op::Pin => "pipe-storage-v1/pinned",
            _ => "pipe-storage-v1/stored",
        };
        encoded(&(domain, self))
    }
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub grant: Grant,
    pub sig: String,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub peer: Peer,
    pub ticket: Ticket,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Reserve(Manifest),
    Commit(String),
    Abort(String),
    Renew { id: String, until: u64 },
    Read(String),
    ReadRange { id: String, range: ByteRange },
    Entries { after: Option<String> },
    Status,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub token: String,
    pub request: Request,
}
#[derive(Serialize, Deserialize)]
pub enum Reply {
    Assigned(Route),
    Published,
    Finalizing,
    CleanupQueued,
    Renewed(u64),
    Download(Manifest, Vec<Route>),
    Entries(Vec<Manifest>),
    Health {
        files: usize,
        replicas: usize,
        shadow_bytes: u64,
        pending: usize,
        finalizing: usize,
        cleanup_nodes: usize,
        reserved_bytes: u64,
        under_replicated: usize,
    },
    Rejected,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hybrid_signatures_require_both_halves() -> Result<()> {
        let a = Identity::generate();
        let b = Identity::generate();
        let mut proof = a.attest(b"challenge")?;
        let keys = a.keys();
        keys.check(b"challenge", &proof)?;
        assert!(keys.check(b"replay", &proof).is_err());
        proof.pq = b.attest(b"challenge")?.pq;
        assert!(keys.check(b"challenge", &proof).is_err());
        Ok(())
    }
    #[test]
    fn version_bounds() -> Result<()> {
        let mut v = Version {
            file: random(),
            id: random(),
            size: 0,
            root: "00".repeat(48),
        };
        assert_eq!(v.length(0)?, 16);
        assert!(v.length(1).is_err());
        v.size = LIMIT;
        assert_eq!(v.count(), 262144);
        v.size += 1;
        assert!(v.validate().is_err());
        v.id = "../".repeat(20);
        v.size = 0;
        assert!(v.validate().is_err());
        Ok(())
    }
    #[test]
    fn closed_control_messages() {
        for bad in [
            r#"{"token":"x","request":"Status","payload":"AA=="}"#,
            r#"{"token":"x","request":{"Put":"AA=="}}"#,
        ] {
            assert!(serde_json::from_str::<Auth>(bad).is_err());
        }
    }
}
