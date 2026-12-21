//! Optional, per-session HTTP representation of a signed control response.
//! Only the two fixed-width, public ML-DSA fields have a compact form.
//! No server cache, arbitrary dictionary, recursive references or cross-user
//! state. Reconstruct the original message before verifying both signatures.
use super::*;
use anyhow::Context;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::sync::Arc;

pub const HEADER: &str = "x-pipe-compact";
const MAX_HINTS: usize = 32;
pub const VERSION: &str = "v2";
type Item = (Id, Arc<str>);

pub struct Offer(Vec<Id>, &'static str);
impl Offer {
    pub fn parse(h: &str) -> Result<Self> {
        ensure!(h.len() <= VERSION.len() + 65 * MAX_HINTS, "too many hints");
        let mut parts = h.split(',');
        let version = match parts.next() {
            Some("v1") => "v1",
            Some(VERSION) => VERSION,
            _ => anyhow::bail!("unknown metadata encoding"),
        };
        let mut hints = Vec::new();
        for part in parts {
            let id: Id = part.parse()?;
            ensure!(!hints.contains(&id), "duplicate hint");
            hints.push(id);
        }
        Ok(Self(hints, version))
    }
    pub fn version(&self) -> &'static str {
        self.1
    }

    pub fn encode(&self, response: &Signed<Response>) -> Result<Vec<u8>> {
        let mut body = serde_json::to_value(response)?;
        // v2 also permits references to previously emitted public blocks
        // in this response. No client or server cache is required for these.
        let mut known = self.0.clone();
        visit(&mut body, 0, &mut |s| {
            ensure!(matches!(s.len(), 3904 | 6618), "bad public block");
            let b = hex::decode(s.as_bytes())?;
            let id = Id::digest(&b);
            *s = if known.contains(&id) {
                format!("${}", id)
            } else {
                if self.1 == VERSION {
                    known.push(id);
                }
                format!("@{}", STANDARD.encode(b))
            };
            Ok(())
        })?;
        let bytes = serde_json::to_vec(&body)?;
        ensure!(bytes.len() <= MAX_RESPONSE, "reply too long");
        Ok(bytes)
    }
}

fn visit(v: &mut Value, depth: usize, f: &mut impl FnMut(&mut String) -> Result<()>) -> Result<()> {
    ensure!(depth <= 24, "nested metadata");
    match v {
        Value::Array(a) => {
            ensure!(a.len() <= 16, "invalid metadata array");
            for v in a {
                visit(v, depth + 1, f)?;
            }
        }
        Value::Object(o) => {
            // The two clients can use different serde_json feature sets.
            // Traverse by key, independent of their object insertion order.
            let mut fields = o.iter_mut().collect::<Vec<_>>();
            fields.sort_unstable_by(|a, b| a.0.cmp(b.0));
            for (k, v) in fields {
                if k == "pq" {
                    let Value::String(s) = v else {
                        anyhow::bail!("invalid public field")
                    };
                    f(s)?;
                } else {
                    visit(v, depth + 1, f)?;
                }
            }
        }
        _ => (),
    };
    Ok(())
}

/// Clone before starting a request. In-flight requests keep a stable snapshot
/// even when another authenticated response advances the cache.
#[derive(Default, Clone)]
pub struct Dictionary(Vec<Item>);
pub struct Verified(Vec<Item>);
impl Dictionary {
    pub fn offer(&self) -> String {
        let mut header = VERSION.to_owned();
        for (id, _) in &self.0 {
            header.push(',');
            header.push_str(&id.to_string());
        }
        header
    }
    pub fn merge(&mut self, items: Verified) {
        for item in items.0 {
            self.0.retain(|x| x.0 != item.0);
            self.0.push(item);
            if self.0.len() > MAX_HINTS {
                self.0.remove(0);
            }
        }
    }
    pub fn open(&self, p: &Policy, nonce: Id, at: u64, raw: &[u8]) -> Result<(Reply, Verified)> {
        ensure!(raw.len() <= MAX_RESPONSE, "reply too long");
        let mut record: Value = serde_json::from_slice(raw)?;
        let mut length = raw.len();
        let mut items = Vec::new();
        for name in ["body", "signature"] {
            let target = record.get_mut(name).context("missing response field")?;
            visit(target, 0, &mut |s| {
                let item = if let Some(id) = s.strip_prefix('$') {
                    let id: Id = id.parse()?;
                    self.0
                        .iter()
                        .chain(items.iter())
                        .find(|i| i.0 == id)
                        .cloned()
                        .context("unknown block")?
                } else {
                    let b = s.strip_prefix('@').context("missing block")?;
                    ensure!(matches!(b.len(), 2604 | 4412), "bad block length");
                    let data = STANDARD.decode(b)?;
                    ensure!(matches!(data.len(), 1952 | 3309), "bad block width");
                    (Id::digest(&data), Arc::<str>::from(hex::encode(data)))
                };
                length = length.checked_sub(s.len()).context("length")? + item.1.len();
                ensure!(length <= MAX_RESPONSE, "oversized expanded metadata");
                *s = item.1.to_string();
                // The outer response signature is unique to every request.
                if name == "body" {
                    items.push(item);
                }
                Ok(())
            })?;
        }
        let signed: Signed<Response> = serde_json::from_value(record)?;
        Ok((signed.open(p, nonce, at)?, Verified(items)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_dictionary_can_verify_an_independent_repeated_block() -> Result<()> {
        let authority = Identity::from_seed(&*Identity::generate_seed())?;
        let p = Policy {
            network: Network::Loopback,
            realm: Id::random(),
            authority: authority.keys(),
            issued: 1,
            expires: 5,
            witnesses: vec![],
            inventory: None,
            denied: vec![],
            revoked: vec![],
            allocations: vec![],
            min_mbps: 1,
            min_uptime_ppm: 1,
        };
        let d = Device {
            drive: Id::random(),
            epoch: 1,
            keys: authority.keys(),
            issuer: None,
        };
        let c = Signed::issue(&authority, "device", p.realm, d)?;
        let nonce = Id::random();
        let result = Reply::DeviceList(vec![c.clone(), c]);
        let signed = Signed::issue(
            &authority,
            "response",
            p.realm,
            Response {
                nonce,
                at: 2,
                result,
            },
        )?;
        let old = Offer::parse("v1")?.encode(&signed)?;
        let compact = Offer::parse(VERSION)?.encode(&signed)?;
        assert!(compact.len() + 6500 < old.len());
        let mut dictionary = Dictionary::default();
        let (_, items) = dictionary.open(&p, nonce, 2, &compact)?;
        dictionary.merge(items);
        let warm = Offer::parse(&dictionary.offer())?.encode(&signed)?;
        assert!(warm.len() + 6500 < compact.len());
        assert!(Dictionary::default().open(&p, nonce, 2, &warm).is_err());
        dictionary.open(&p, nonce, 2, &warm)?;
        assert!(dictionary.open(&p, Id::random(), 2, &warm).is_err());
        let mut forged: Value = serde_json::from_slice(&compact)?;
        forged["body"]["result"]["device_list"][1]["body"]["keys"]["pq"] =
            serde_json::json!(format!("${}", Id::random()));
        assert!(dictionary
            .open(&p, nonce, 2, &serde_json::to_vec(&forged)?)
            .is_err());
        Ok(())
    }
    #[test]
    fn bounded_canonical_offer() {
        let header = format!("v1,{}", Id::random());
        assert!(Offer::parse(&header).is_ok());
        assert!(Offer::parse(&format!("{}{}", header, &header[2..])).is_err());
        assert!(Offer::parse(&format!("v1{}", ",0".repeat(2000))).is_err());
        assert_eq!(Offer::parse("v2").unwrap().version(), "v2");
        assert_eq!(Offer::parse("v1").unwrap().version(), "v1");
        for bad in ["v3", "v1,", "", " v1", "v1,*"] {
            assert!(Offer::parse(bad).is_err());
        }
    }
}
