//! Customer-carried enrollment files only. Lattice receives the ordinary
//! dual-signed enrollment and public issuer proof, never the exchange files,
//! KEM secret or epoch keys. First use requires comparing fingerprints on
//! the two devices via a separate authenticated channel.
use super::*;
use serde::{Deserialize, Serialize};
use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, EncapsulationKey,
    KeyExport, TryDecapsulate,
};
use zeroize::Zeroize;

const PAIR_MAGIC: &[u8] = b"PIPE-PAIR-1\0";
pub const MAX_PAIR_FILE: usize = 112 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invitation {
    realm: Id,
    owner: Id,
    keys: Keys,
    recipient: Block<1216>,
    expires: u64,
}
impl Invitation {
    fn id(&self) -> Result<Id> {
        Ok(Id::digest(&canonical("pair-id", self.realm, self)?))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    realm: Id,
    drive: Drive,
    certificate: Certificate,
    encapsulation: Block<1120>,
    nonce: Fixed<12>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capsule {
    header: Envelope,
    sealed: String,
}
impl Capsule {
    fn id(&self) -> Result<Id> {
        Ok(Id::digest(&canonical(
            "pair-approval",
            self.header.realm,
            self,
        )?))
    }
}
fn short(id: Id) -> String {
    hex::encode(&id.0[..12])
}
fn fresh(expires: u64) -> Result<()> {
    let t = now();
    ensure!(
        t < expires && expires <= t + PAIR_LIFETIME + CLOCK_SKEW,
        "expired pairing"
    );
    Ok(())
}
fn parse<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T> {
    ensure!(
        !data.is_empty() && data.len() <= MAX_PAIR_FILE,
        "invalid pairing file"
    );
    serde_json::from_slice(data).map_err(|_| anyhow::anyhow!("invalid pairing file"))
}
/// The code is provided separately for human confirmation. Never take it
/// from a field of the transferred document.
pub struct PairFile {
    pub bytes: Vec<u8>,
    pub code: String,
    pub expires: u64,
}
pub struct Pairing {
    realm: Id,
    owner: Id,
    expires: u64,
    seeds: Zeroizing<[u8; 96]>,
}
impl Pairing {
    pub fn new(realm: Id, owner: Id) -> Self {
        Self {
            realm,
            owner,
            expires: now() + PAIR_LIFETIME,
            seeds: secret(),
        }
    }
    fn receiver(&self) -> DecapsulationKeyRejectNonContrib {
        DecapsulationKeyRejectNonContrib::from(
            <[u8; 32]>::try_from(&self.seeds[64..]).expect("fixed size"),
        )
    }
    fn invitation(&self) -> Result<(Invitation, Identity)> {
        fresh(self.expires)?;
        let signer = Identity::from_seed(&self.seeds[..64])?;
        let ek = self.receiver().encapsulation_key().to_bytes();
        let req = Invitation {
            realm: self.realm,
            owner: self.owner,
            keys: signer.keys(),
            recipient: Block::new(&ek)?,
            expires: self.expires,
        };
        Ok((req, signer))
    }
    pub fn request(&self) -> Result<PairFile> {
        let (request, signer) = self.invitation()?;
        let code = short(request.id()?);
        let signed = Signed::issue(&signer, "pair-request", self.realm, request)?;
        Ok(PairFile {
            bytes: serde_json::to_vec(&signed)?,
            code,
            expires: self.expires,
        })
    }
    pub fn protect(&self, password: &[u8]) -> Result<Vec<u8>> {
        let mut data = Zeroizing::new(Vec::with_capacity(184));
        data.extend_from_slice(&self.realm.0);
        data.extend_from_slice(&self.owner.0);
        data.extend_from_slice(&self.expires.to_be_bytes());
        data.extend_from_slice(&*self.seeds);
        let salt = secret::<16>();
        let nonce = secret::<12>();
        let key = wrapping_key(password, &*salt)?;
        seal(&*key, &nonce, PAIR_MAGIC, &mut data)?;
        Ok([PAIR_MAGIC, &*salt, &*nonce, &data].concat())
    }
    pub fn unlock(blob: &[u8], password: &[u8], realm: Id, owner: Id) -> Result<Self> {
        ensure!(
            blob.starts_with(PAIR_MAGIC) && blob.len() == PAIR_MAGIC.len() + 28 + 184,
            "invalid pairing vault"
        );
        let b = &blob[PAIR_MAGIC.len()..];
        let key = wrapping_key(password, &b[..16])?;
        let mut data = Zeroizing::new(b[28..].to_vec());
        open(&*key, b[16..28].try_into()?, PAIR_MAGIC, &mut data)?;
        ensure!(
            data[..32] == realm.0 && data[32..64] == owner.0,
            "wrong pairing account"
        );
        let expires = u64::from_be_bytes(data[64..72].try_into()?);
        fresh(expires)?;
        let mut seeds = Zeroizing::new([0; 96]);
        seeds.copy_from_slice(&data[72..]);
        Ok(Self {
            realm,
            owner,
            expires,
            seeds,
        })
    }
    /// Accept only the response for this signing device, owner, realm,
    /// single-use KEM recipient and still live enrollment deadline.
    pub fn accept(self, raw: &[u8], code: &str) -> Result<Credentials> {
        let reply: Signed<Capsule> = parse(raw)?;
        let h = &reply.body.header;
        let (request, signer) = self.invitation()?;
        let cert = &h.certificate;
        let issuer = cert
            .body
            .issuer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing pairing approval"))?;
        ensure!(
            h.realm == self.realm
                && h.drive.owner == self.owner
                && cert.body.keys == signer.keys()
                && issuer.expires == self.expires
                && issuer.request == request.id()?
                && short(reply.body.id()?) == code,
            "wrong pairing approval"
        );
        h.drive.check(self.realm, cert)?;
        reply.verify(&issuer.keys, "pair-package", self.realm)?;
        let ct = Ciphertext::try_from(h.encapsulation.bytes())
            .map_err(|_| anyhow::anyhow!("invalid encapsulation"))?;
        let mut shared = self
            .receiver()
            .try_decapsulate(&ct)
            .map_err(|_| anyhow::anyhow!("pairing failed"))?;
        let key = Zeroizing::new(<[u8; 32]>::try_from(shared.as_slice())?);
        shared.as_mut_slice().zeroize();
        ensure!(
            reply.body.sealed.len() == (cert.body.epoch as usize * 32 + 16) * 2,
            "unexpected epoch count"
        );
        let mut keys = Zeroizing::new(hex::decode(&reply.body.sealed)?);
        open(
            &*key,
            &h.nonce.0,
            &canonical("pair-envelope", self.realm, h)?,
            &mut keys,
        )?;
        let mut seed = Zeroizing::new([0; 64]);
        seed.copy_from_slice(&self.seeds[..64]);
        Ok(Credentials {
            realm: self.realm,
            drive: h.drive.clone(),
            cert: cert.clone(),
            seed,
            signer: Arc::new(signer),
            keys,
        })
    }
}

impl Credentials {
    /// Authenticate a staged enrollment again on retry. An expired approval
    /// is only useful if the coordinator already admitted this device.
    pub fn check_pairing(&self, raw: &[u8], code: &str) -> Result<()> {
        let reply: Signed<Capsule> = parse(raw)?;
        let header = &reply.body.header;
        ensure!(
            self.realm == header.realm
                && self.drive == header.drive
                && self.cert == header.certificate
                && short(reply.body.id()?) == code,
            "wrong pairing approval"
        );
        let issuer = self
            .cert
            .body
            .issuer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing pairing approval"))?;
        reply.verify(&issuer.keys, "pair-package", self.realm)?;
        Ok(())
    }

    pub async fn approve_pairing(
        &self,
        control: &Control,
        account: &dyn Account,
        request: &[u8],
        code: &str,
    ) -> Result<PairFile> {
        ensure!(
            account.owner()? == self.drive.owner && control.policy().realm == self.realm,
            "wrong pairing account"
        );
        let status = control
            .customer(account, &self.signer, CustomerCall::Devices)
            .await?;
        ensure!(
            matches!(status,Reply::DeviceList(devices) if devices.len()<8 && devices.contains(&self.cert)),
            "inactive approving device or device limit"
        );
        self.pair(request, code)
    }
    fn pair(&self, raw: &[u8], code: &str) -> Result<PairFile> {
        let request: Signed<Invitation> = parse(raw)?;
        let r = &request.body;
        fresh(r.expires)?;
        let id = r.id()?;
        ensure!(
            self.cert.body.issuer.is_none()
                && r.realm == self.realm
                && r.owner == self.drive.owner
                && short(id) == code,
            "wrong pairing request or unauthorized device"
        );
        request.verify(&r.keys, "pair-request", self.realm)?;
        let cert = Signed::issue(
            &self.signer,
            "paired-device",
            self.realm,
            Device {
                drive: self.cert.body.drive,
                epoch: self.cert.body.epoch,
                keys: r.keys.clone(),
                issuer: Some(DeviceIssuer {
                    keys: self.signer.keys(),
                    signature: self.cert.signature.clone(),
                    request: id,
                    expires: r.expires,
                }),
            },
        )?;
        self.drive.check(self.realm, &cert)?;
        let recipient = EncapsulationKey::try_from(r.recipient.bytes())
            .map_err(|_| anyhow::anyhow!("invalid recipient"))?;
        let (ct, mut shared) = recipient.encapsulate();
        let key = Zeroizing::new(<[u8; 32]>::try_from(shared.as_slice())?);
        shared.as_mut_slice().zeroize();
        let header = Envelope {
            realm: self.realm,
            drive: self.drive.clone(),
            certificate: cert,
            encapsulation: Block::new(&ct)?,
            nonce: Fixed(*secret()),
        };
        let mut keys = Zeroizing::new(Vec::with_capacity(self.keys.len() + 16));
        keys.extend_from_slice(&self.keys);
        seal(
            &*key,
            &header.nonce.0,
            &canonical("pair-envelope", self.realm, &header)?,
            &mut keys,
        )?;
        let body = Capsule {
            header,
            sealed: hex::encode(&*keys),
        };
        let code = short(body.id()?);
        let packet = Signed::issue(&self.signer, "pair-package", self.realm, body)?;
        let bytes = serde_json::to_vec(&packet)?;
        ensure!(bytes.len() <= MAX_PAIR_FILE, "oversized pairing file");
        Ok(PairFile {
            bytes,
            code,
            expires: r.expires,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approved_child_has_the_same_history_but_no_delegation_or_future_keys() -> Result<()> {
        let kit = Kit::generate(Id::random(), Id::random());
        let parent = kit.issue(2)?;
        let pending = Pairing::new(kit.realm, kit.owner);
        let file = pending.request()?;
        assert!(parent.pair(&file.bytes, "0000").is_err());
        let other = Pairing::new(kit.realm, Id::random()).request()?;
        assert!(parent.pair(&other.bytes, &other.code).is_err());
        let grant = parent.pair(&file.bytes, &file.code)?;
        assert!(Pairing::new(kit.realm, kit.owner)
            .accept(&grant.bytes, &grant.code)
            .is_err());
        let pass = b"synthetic private password";
        let encrypted = pending.protect(pass)?;
        assert!(Pairing::unlock(&encrypted, pass, kit.realm, Id::random()).is_err());
        assert!(Pairing::unlock(
            &encrypted,
            b"wrong synthetic password",
            kit.realm,
            kit.owner
        )
        .is_err());
        let other = Pairing::unlock(&encrypted, pass, kit.realm, kit.owner)?;
        let mut forged: Signed<Capsule> = parse(&grant.bytes)?;
        let flip = if forged.body.sealed.starts_with('0') {
            "1"
        } else {
            "0"
        };
        forged.body.sealed.replace_range(..1, flip);
        let wrong = short(forged.body.id()?);
        assert!(other.accept(&serde_json::to_vec(&forged)?, &wrong).is_err());
        let child = pending.accept(&grant.bytes, &grant.code)?;
        assert!(child.cert.body.keys.independent(&parent.cert.body.keys));
        assert!(child.keys.as_slice() == parent.keys.as_slice());
        assert!(child.pair(&file.bytes, &file.code).is_err());
        child.check_pairing(&grant.bytes, &grant.code)?;
        assert!(child.check_pairing(&grant.bytes, "0000").is_err());
        assert!(child.check_pairing(&file.bytes, &grant.code).is_err());
        let next = kit.issue(3)?;
        assert!(next.keys.len() > child.keys.len());
        let mut cert = child.cert.clone();
        cert.body.epoch = 3;
        assert!(kit.drive()?.check(kit.realm, &cert).is_err());
        let mut late = Pairing::new(kit.realm, kit.owner);
        late.expires = now();
        assert!(late.request().is_err());
        Ok(())
    }
    #[test]
    fn largest_paired_credential_fits_every_metadata_bound() -> Result<()> {
        let kit = Kit::generate(Id::random(), Id::random());
        let parent = kit.issue(1024)?;
        let pending = Pairing::new(kit.realm, kit.owner);
        let file = pending.request()?;
        let grant = parent.pair(&file.bytes, &file.code)?;
        let child = pending.accept(&grant.bytes, &grant.code)?;
        let device = child.protect(b"another synthetic password")?;
        assert!(device.len() <= 65536);
        let v = Version {
            drive: child.cert.body.drive,
            epoch: 1024,
            file: Id::random(),
            id: Id::random(),
            size: MAX_FILE,
            root: Hash::digest(b"fixture"),
        };
        let prepared = child.prepare_key(&v, "/name")?;
        let mut entry = Entry {
            certificate: child.cert.clone(),
            manifest: child.manifest(v, "/name", &prepared)?,
            change: None,
        };
        entry.change = Some(child.rename(&entry, "/other")?);
        for result in [
            Reply::Entries(vec![entry; PAGE_SIZE]),
            Reply::DeviceList(vec![child.cert.clone(); 8]),
        ] {
            let signed = Signed::issue(
                &parent.signer,
                "response",
                kit.realm,
                Response {
                    nonce: Id::random(),
                    at: now(),
                    result,
                },
            )?;
            assert!(serde_json::to_vec(&signed)?.len() <= MAX_RESPONSE);
        }
        let auth = Packet::request(
            &child.signer,
            kit.realm,
            "customer",
            now(),
            CustomerCall::Enroll {
                drive: child.drive.clone(),
                certificate: child.cert.clone(),
            },
        )?;
        assert!(serde_json::to_vec(&auth)?.len() <= MAX_METADATA);
        Ok(())
    }
}
