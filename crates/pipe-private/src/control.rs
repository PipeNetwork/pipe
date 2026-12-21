//! Only closed-schema requests are sent to the coordinator. No method
//! accepts a body, object URL, header map, file name, proof or chunk.
use super::*;
use async_trait::async_trait;
use reqwest::{header, redirect, Url};
use serde::Serialize;
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("customer authentication required")]
    Login,
    #[error("storage authorization rejected")]
    Denied,
    #[error("storage entry not found")]
    Missing,
    #[error("storage request conflicts with current state or quota")]
    Conflict,
    #[error("storage coordinator temporarily unavailable")]
    Unavailable,
    #[error("invalid storage metadata")]
    Protocol,
}

/// A helper for the existing authentication provider. The origin must
/// match the account session even when following a configuration change.
#[async_trait]
pub trait Account: Send + Sync {
    fn owner(&self) -> Result<Id>;
    fn origin(&self) -> &str;
    async fn token(&self, refresh: bool) -> Result<Zeroizing<String>>;
}

/// Keep retry timers separate. A busy signaling or candidate lane must
/// never silence heartbeats, block a pending job report, or delay repair.
#[derive(Default)]
struct RetryTimers([AtomicU64; 6]);
impl RetryTimers {
    fn key(&self, path: &str) -> &AtomicU64 {
        &self.0[match path {
            "nodes/heartbeat" => 0,
            "nodes/poll" => 1,
            "nodes/receipt" => 2,
            "nodes/register" | "nodes/qualify" => 3,
            "nodes/signals" | "nodes/signals/answer" | "nodes/signals/closed" => 4,
            _ => 5,
        }]
    }
    fn blocked(&self, path: &str, at: u64) -> bool {
        self.key(path).load(Ordering::Relaxed) > at
    }
    fn defer(&self, path: &str, at: u64, retry_after: Option<&str>) {
        let wait = retry_after
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(2)
            .clamp(1, 3600);
        self.key(path)
            .fetch_max(at.saturating_add(wait), Ordering::Relaxed);
    }
}

pub struct Control {
    policy: Arc<Policy>,
    origin: String,
    http: reqwest::Client,
    retry: RetryTimers,
    dictionary: std::sync::Mutex<compact::Dictionary>,
}

impl Control {
    pub fn new(policy: Arc<Policy>, origin: &str) -> Result<Arc<Self>> {
        policy.check(now())?;
        let url = Url::parse(origin)?;
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && matches!(url.path(), "/" | "/control-api" | "/control-api/")
                && url.host().is_some()
                && url.as_str().trim_end_matches('/') == origin.trim_end_matches('/'),
            "invalid control origin"
        );
        let ip = url
            .host_str()
            .and_then(|h| h.trim_matches(&['[', ']'][..]).parse::<IpAddr>().ok());
        match policy.network {
            Network::Loopback => ensure!(
                url.scheme() == "http" && ip.is_some_and(|ip| ip.is_loopback()),
                "test coordinator must be loopback"
            ),
            Network::Public => ensure!(
                url.scheme() == "https"
                    && url.port_or_known_default() == Some(443)
                    && policy.control_origin(origin),
                "unapproved HTTPS control origin"
            ),
        }
        pipe_pq::tls::install_default();
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .referer(false)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .build()?;
        Ok(Arc::new(Self {
            policy,
            origin: origin.trim_end_matches('/').to_owned(),
            http,
            retry: RetryTimers::default(),
            dictionary: Default::default(),
        }))
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    async fn post<T: Serialize>(
        &self,
        path: &str,
        packet: &Packet<T>,
        token: Option<&str>,
        minimal: Option<Reply>,
    ) -> Result<Reply> {
        self.policy.check_time(now())?;
        let bytes = serde_json::to_vec(packet)?;
        ensure!(bytes.len() <= MAX_METADATA, "oversized control request");
        let url = format!("{}/v1/storage/p2p/{}", self.origin, path);
        let repeated = matches!(
            path,
            "entries" | "devices" | "nodes/poll" | "nodes/signals" | "relays"
        ) || path.ends_with("/assignments")
            || path.ends_with("/peers")
            || path.ends_with("/manifest")
            || path.ends_with("/metadata");
        let dictionary = if repeated {
            self.dictionary
                .lock()
                .map_err(|_| ControlError::Protocol)?
                .clone()
        } else {
            compact::Dictionary::default()
        };
        let mut req = self
            .http
            .post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .header(compact::HEADER, dictionary.offer())
            .body(bytes);
        if matches!(path, "nodes/poll" | "nodes/signals") {
            req = req.timeout(Duration::from_secs(29));
        }
        if minimal.is_some() {
            req = req.header("prefer", "return=minimal");
        }
        if let Some(token) = token {
            req = req.bearer_auth(token);
        }
        let mut response = req.send().await.map_err(|_| ControlError::Unavailable)?;
        match response.status().as_u16() {
            200 => (),
            204 => {
                let advisory = minimal.ok_or(ControlError::Protocol)?;
                ensure!(
                    response
                        .headers()
                        .get("x-pipe-request")
                        .and_then(|x| x.to_str().ok())
                        .is_some_and(|s| s == packet.body.nonce.to_string())
                        && response.content_length().unwrap_or(0) == 0,
                    ControlError::Protocol
                );
                return Ok(advisory);
            }
            401 => return Err(ControlError::Login.into()),
            403 => return Err(ControlError::Denied.into()),
            404 => return Err(ControlError::Missing.into()),
            409 => return Err(ControlError::Conflict.into()),
            429 => {
                self.retry.defer(
                    path,
                    now(),
                    response
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|s| s.to_str().ok()),
                );
                return Err(ControlError::Unavailable.into());
            }
            408 | 500..=599 => return Err(ControlError::Unavailable.into()),
            _ => return Err(ControlError::Protocol.into()),
        }
        ensure!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|h| h == "application/json")
                && !response.headers().contains_key(header::CONTENT_ENCODING)
                && response
                    .content_length()
                    .is_none_or(|n| n <= MAX_RESPONSE as u64),
            "invalid storage response"
        );
        let compact = response
            .headers()
            .get(compact::HEADER)
            .is_some_and(|v| v == compact::VERSION);
        let mut b = Vec::new();
        while let Some(part) = response
            .chunk()
            .await
            .map_err(|_| ControlError::Unavailable)?
        {
            ensure!(
                part.len() <= MAX_RESPONSE - b.len(),
                "oversized storage response"
            );
            b.extend_from_slice(&part);
        }
        if compact {
            let (reply, verified) = dictionary
                .open(&self.policy, packet.body.nonce, now(), &b)
                .map_err(|_| ControlError::Protocol)?;
            if repeated {
                self.dictionary
                    .lock()
                    .map_err(|_| ControlError::Protocol)?
                    .merge(verified);
            }
            return Ok(reply);
        }
        let reply: Signed<Response> =
            serde_json::from_slice(&b).map_err(|_| ControlError::Protocol)?;
        reply
            .open(&self.policy, packet.body.nonce, now())
            .map_err(|_| ControlError::Protocol.into())
    }
    pub(crate) async fn rendezvous(&self, k: &Identity, claim: Rendezvous) -> Result<()> {
        let pkt = Packet::request(k, self.policy.realm, "rendezvous", now(), claim)?;
        let response = self
            .post("rendezvous", &pkt, None, Some(Reply::Accepted))
            .await?;
        ensure!(matches!(response, Reply::Accepted), ControlError::Protocol);
        Ok(())
    }
    pub async fn node(&self, k: &Identity, call: NodeCall) -> Result<Reply> {
        let path = format!("nodes/{}", call.endpoint());
        ensure!(!self.retry.blocked(&path, now()), ControlError::Unavailable);
        let advisory = match &call {
            NodeCall::Poll { .. } | NodeCall::Signals { .. } => Some(Reply::Idle),
            NodeCall::Heartbeat {
                health: Some(_), ..
            }
            | NodeCall::Heartbeat { drain: false, .. }
            | NodeCall::Disconnect { .. }
            | NodeCall::Answer { .. } => Some(Reply::Accepted),
            _ => None,
        };
        let pkt = Packet::request(k, self.policy.realm, "node", now(), call)?;
        self.post(&path, &pkt, None, advisory).await
    }
    pub async fn customer(
        &self,
        a: &dyn Account,
        k: &Identity,
        call: CustomerCall,
    ) -> Result<Reply> {
        ensure!(
            a.origin().trim_end_matches('/') == self.origin,
            "session belongs to another control origin"
        );
        let path = call.endpoint();
        ensure!(!self.retry.blocked(&path, now()), ControlError::Unavailable);
        for refresh in [false, true] {
            let token = a.token(refresh).await?;
            ensure!(!token.is_empty() && token.len() <= 4096, "invalid session");
            let pkt = Packet::request(k, self.policy.realm, "customer", now(), call.clone())?;
            let advisory = match &call {
                CustomerCall::Watch(_) | CustomerCall::Answer { .. } => Some(Reply::Idle),
                CustomerCall::Offer { .. } | CustomerCall::Issue { .. } => Some(Reply::Accepted),
                _ => None,
            };
            match self.post(&path, &pkt, Some(&token), advisory).await {
                Err(e) if !refresh && matches!(e.downcast_ref(), Some(ControlError::Login)) => (),
                res => return res,
            }
        }
        Err(ControlError::Login.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limits_preserve_recovery_channels_and_have_bounded_lifetimes() {
        let retry = RetryTimers::default();
        retry.defer("nodes/signals", 100, Some("5000"));
        retry.defer("nodes/signals/answer", 101, None);
        assert!(retry.blocked("nodes/signals", 3699));
        assert!(!retry.blocked("nodes/signals", 3700));
        retry.defer("nodes/poll", 200, Some("10"));
        for path in [
            "nodes/heartbeat",
            "nodes/receipt",
            "nodes/qualify",
            "nodes/delivery",
        ] {
            assert!(!retry.blocked(path, 201));
        }
        assert!(retry.blocked("nodes/poll", 209));
        assert!(!retry.blocked("nodes/poll", 210));
        retry.defer("entries", 20, Some("invalid"));
        assert!(retry.blocked("devices", 21));
        assert!(!retry.blocked("devices", 22));
    }
}
