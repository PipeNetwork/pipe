use super::*;
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserializer, Serializer};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};
use zeroize::Zeroizing;

fn decode<const N: usize>(s: &str) -> Result<Vec<u8>> {
    ensure!(
        s.len() == 2 * N
            && s.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "invalid fixed-width field"
    );
    Ok(hex::decode(s)?)
}

#[derive(Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fixed<const N: usize>(pub [u8; N]);
pub type Id = Fixed<32>;
pub type Hash = Fixed<48>;
impl<const N: usize> Fixed<N> {
    pub const ZERO: Self = Self([0; N]);
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        Ok(Self(b.try_into()?))
    }
}
impl Id {
    pub fn random() -> Self {
        let mut id = Self::ZERO;
        OsRng.fill_bytes(&mut id.0);
        id
    }
    pub fn digest(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}
impl Hash {
    pub fn digest(bytes: &[u8]) -> Self {
        // Multi-MiB chunk commitments share the TLS/signature backend.
        // Keep independent verification at the disk and client boundaries.
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes);
        let mut out = Self::ZERO;
        out.0.copy_from_slice(digest.as_ref());
        out
    }
}
impl<const N: usize> FromStr for Fixed<N> {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::from_slice(&decode::<N>(s)?)
    }
}
impl<const N: usize> fmt::Display for Fixed<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}
impl<const N: usize> fmt::Debug for Fixed<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", N)
    }
}
impl<const N: usize> Serialize for Fixed<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
impl<'de, const N: usize> Deserialize<'de> for Fixed<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Keep large keys and signatures out of async stack frames.
#[derive(Clone, PartialEq, Eq)]
pub struct Block<const N: usize>(Box<[u8]>);
impl<const N: usize> Block<N> {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == N, "invalid fixed-width block");
        Ok(Self(Box::from(bytes)))
    }
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}
impl<const N: usize> fmt::Debug for Block<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", N)
    }
}
impl<const N: usize> Serialize for Block<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(&self.0))
    }
}
impl<'de, const N: usize> Deserialize<'de> for Block<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let b = decode::<N>(&String::deserialize(d)?).map_err(serde::de::Error::custom)?;
        Ok(Self(b.into_boxed_slice()))
    }
}

/// The signed schema uses ASCII object keys, no floats, no implicit defaults
/// and only exact JS-safe integers. Never sign a raw incoming JSON value.
pub fn canonical<T: Serialize>(domain: &str, realm: Id, value: &T) -> Result<Vec<u8>> {
    let mut v = serde_json::to_value((PROTOCOL, domain, realm, value))?;
    v.sort_all_objects();
    Ok(serde_json::to_vec(&v)?)
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Keys {
    pub ed: Id,
    pub pq: Block<1952>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub ed: Fixed<64>,
    pub pq: Block<3309>,
}
impl Keys {
    pub fn check(&self) -> Result<()> {
        let key = VerifyingKey::from_bytes(&self.ed.0)?;
        ensure!(
            !key.is_weak()
                && key.to_bytes() == self.ed.0
                && self.pq.bytes().iter().any(|b| *b != 0),
            "invalid signing keys"
        );
        Ok(())
    }
    pub fn independent(&self, other: &Self) -> bool {
        self.ed != other.ed && self.pq != other.pq
    }
    pub fn verify<T: Serialize>(
        &self,
        domain: &str,
        realm: Id,
        value: &T,
        sig: &Signature,
    ) -> Result<()> {
        self.check()?;
        let m = canonical(domain, realm, value)?;
        VerifyingKey::from_bytes(&self.ed.0)?
            .verify_strict(&m, &ed25519_dalek::Signature::from_bytes(&sig.ed.0))?;
        UnparsedPublicKey::new(&ML_DSA_65, self.pq.bytes())
            .verify(&m, sig.pq.bytes())
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA signature"))
    }
}

/// Two independent seeds. Keep the caller's serialized form in protected
/// credential storage. Never derive a signing identity from a wallet signature.
pub struct Identity {
    ed: SigningKey,
    pq: PqdsaKeyPair,
}
impl Identity {
    pub fn generate_seed() -> Zeroizing<[u8; 64]> {
        let mut seed = Zeroizing::new([0; 64]);
        OsRng.fill_bytes(&mut *seed);
        seed
    }
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        ensure!(
            seed.len() == 64 && seed[..32] != seed[32..],
            "invalid signing material"
        );
        let ed = SigningKey::from_bytes(seed[..32].try_into()?);
        let pq = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed[32..])
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA signing material"))?;
        Ok(Self { ed, pq })
    }
    pub fn id(&self) -> Id {
        Fixed(self.ed.verifying_key().to_bytes())
    }
    pub fn keys(&self) -> Keys {
        Keys {
            ed: self.id(),
            pq: Block::new(self.pq.public_key().as_ref()).expect("ML-DSA-65 key length"),
        }
    }
    pub fn sign<T: Serialize>(&self, domain: &str, realm: Id, value: &T) -> Result<Signature> {
        let m = canonical(domain, realm, value)?;
        let mut buf = [0u8; 3309];
        let len = self
            .pq
            .sign(&m, &mut buf)
            .map_err(|_| anyhow::anyhow!("ML-DSA signing failed"))?;
        Ok(Signature {
            ed: Fixed(self.ed.sign(&m).to_bytes()),
            pq: Block::new(&buf[..len])?,
        })
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Signed<T> {
    pub body: T,
    pub signature: Signature,
}
impl<T: Serialize> Signed<T> {
    pub fn issue(key: &Identity, domain: &str, realm: Id, body: T) -> Result<Self> {
        let signature = key.sign(domain, realm, &body)?;
        Ok(Self { body, signature })
    }
    pub fn verify(&self, key: &Keys, domain: &str, realm: Id) -> Result<()> {
        key.verify(domain, realm, &self.body, &self.signature)
    }
}

#[cfg(test)]
mod compatibility {
    use super::*;
    use sha2::Sha384;

    #[test]
    fn chunk_digest_matches_rustcrypto() {
        let sample = vec![0xa7; CHUNK as usize + 16];
        for n in [0, 16, 127, 128, 129, sample.len()] {
            assert_eq!(
                Hash::digest(&sample[..n]).0,
                <[u8; 48]>::from(Sha384::digest(&sample[..n]))
            );
        }
    }
}
