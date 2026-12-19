//! Which origin hosts this node will contact on someone else's behalf.
//!
//! A community node proxies edge traffic to the origins named in the signed edge policy, and
//! runs signed WASM workloads that may fetch over HTTP. Both are signed by Pipe Network, so in
//! normal operation they only ever reach Pipe Network's own services. This is a second, local
//! line: even if a policy or workload signing key were stolen, a node would still refuse to
//! proxy to, or fetch from, a host outside the list it was started with. Without it, the
//! network could be turned into an open proxy or an HTTP flood aimed at someone else.
//!
//! At launch the list is Pipe Network's domains plus the host of the node's own control-plane
//! API. An operator can add domains, or allow any public host, which a later release may make
//! the default as other workloads are admitted.
//!
//! The list is installed once per process by `pipe bt seed`. A process that never installs
//! one (a library embedder or a unit test) keeps the previous behaviour: any public host.

use std::sync::{Arc, RwLock};

/// Domains (and their subdomains) that belong to Pipe Network.
pub const PIPE_NETWORK_ORIGIN_DOMAINS: &[&str] = &["pipe.network", "pipedev.network"];

/// The value that lets edge routes and workloads reach any public host.
pub const ANY_ORIGIN: &str = "any";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginTrust {
    /// Any public host (the SSRF checks for private and loopback addresses still apply).
    Any,
    /// Only these domains and their subdomains, lowercase, without a trailing dot.
    Domains(Vec<String>),
}

impl OriginTrust {
    /// Pipe Network's domains, plus the host of `api_url` and any `extra` domains. An entry of
    /// [`ANY_ORIGIN`] (or `*`) in `extra` allows any public host.
    pub fn for_node(api_url: &str, extra: &[String]) -> Result<Self, String> {
        let mut domains: Vec<String> = PIPE_NETWORK_ORIGIN_DOMAINS
            .iter()
            .map(|d| (*d).to_owned())
            .collect();
        for raw in extra {
            let raw = raw.trim();
            if raw.eq_ignore_ascii_case(ANY_ORIGIN) || raw == "*" {
                return Ok(Self::Any);
            }
            domains.push(normalize_domain(raw)?);
        }
        if let Some(host) = url::Url::parse(api_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
        {
            // An IP-literal API host cannot be matched as a domain; it stays reachable for the
            // node's own control-plane calls, which never go through this check.
            if let Ok(d) = normalize_domain(&host) {
                domains.push(d);
            }
        }
        domains.sort();
        domains.dedup();
        Ok(Self::Domains(domains))
    }

    /// Whether `host` (a DNS name or an IP literal) may be contacted.
    pub fn allows_host(&self, host: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Domains(domains) => {
                let host = host
                    .trim_matches(|c| c == '[' || c == ']')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                // A bare IP address can never prove it belongs to a trusted domain.
                if host.parse::<std::net::IpAddr>().is_ok() {
                    return false;
                }
                domains.iter().any(|d| {
                    host == *d
                        || host
                            .strip_suffix(d.as_str())
                            .is_some_and(|rest| rest.ends_with('.'))
                })
            }
        }
    }

    /// A short description for logs and status output.
    pub fn describe(&self) -> String {
        match self {
            Self::Any => "any public host".to_owned(),
            Self::Domains(d) => d.join(", "),
        }
    }
}

fn normalize_domain(raw: &str) -> Result<String, String> {
    let d = raw
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let valid = !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // An IP address is not a domain (a top-level label is never all digits).
        && !d.rsplit('.').next().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()));
    if valid {
        Ok(d)
    } else {
        Err(format!(
            "'{raw}' is not a domain name (use e.g. example.com, or '{ANY_ORIGIN}' for any public host)"
        ))
    }
}

static INSTALLED: RwLock<Option<Arc<OriginTrust>>> = RwLock::new(None);

/// Set the origin list for this process. `pipe bt seed` calls this before it starts the edge
/// proxy or any workload.
pub fn install(trust: OriginTrust) {
    *INSTALLED.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(trust));
}

/// The origin list in force: whatever was installed, otherwise [`OriginTrust::Any`].
pub fn current() -> Arc<OriginTrust> {
    INSTALLED
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| Arc::new(OriginTrust::Any))
}

/// Refuse `url` unless its host is on the installed list. Loopback hosts pass when
/// `allow_loopback` is set (local development and tests, where the caller has already decided
/// loopback is acceptable).
pub fn check_url(url: &url::Url, allow_loopback: bool) -> Result<(), String> {
    let Some(host) = url.host_str() else {
        return Err("URL has no host".into());
    };
    let trust = current();
    if trust.allows_host(host) {
        return Ok(());
    }
    if allow_loopback && is_loopback_host(host) {
        return Ok(());
    }
    Err(format!(
        "{host} is not a trusted origin for this node (trusted: {}; widen with --trust-origin-domain)",
        trust.describe()
    ))
}

fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_network_domains_and_their_subdomains_are_trusted_and_nothing_else() {
        let t = OriginTrust::for_node("https://api.pipedev.network/control-api", &[]).unwrap();
        for ok in [
            "pipe.network",
            "rpc.pipe.network",
            "a.b.pipedev.network",
            "API.PIPEDEV.NETWORK.",
        ] {
            assert!(t.allows_host(ok), "{ok} should be trusted");
        }
        for bad in [
            "evilpipe.network",
            "pipe.network.evil.com",
            "pipedev.network.attacker.io",
            "example.com",
            "1.2.3.4",
            "[2001:db8::1]",
            "network",
        ] {
            assert!(!t.allows_host(bad), "{bad} must not be trusted");
        }
    }

    #[test]
    fn operator_can_add_a_domain_or_allow_any_public_host() {
        let extra = vec!["*.Example.org".to_owned()];
        let t = OriginTrust::for_node("https://api.pipedev.network", &extra).unwrap();
        assert!(t.allows_host("cdn.example.org"));
        assert!(t.allows_host("pipe.network"));
        assert!(!t.allows_host("example.com"));

        let t = OriginTrust::for_node("https://api.pipedev.network", &["ANY".to_owned()]).unwrap();
        assert_eq!(t, OriginTrust::Any);
        assert!(t.allows_host("example.com"));

        assert!(OriginTrust::for_node("https://x", &["not a domain".to_owned()]).is_err());
        assert!(OriginTrust::for_node("https://x", &["com".to_owned()]).is_err());
        assert!(OriginTrust::for_node("https://x", &["10.0.0.1".to_owned()]).is_err());
    }

    #[test]
    fn a_self_hosted_control_plane_host_is_trusted() {
        let t = OriginTrust::for_node("https://cp.staging.example.net/api", &[]).unwrap();
        assert!(t.allows_host("cp.staging.example.net"));
        assert!(!t.allows_host("staging.example.net"));
        // An IP-literal API URL adds nothing.
        let t = OriginTrust::for_node("http://127.0.0.1:8080", &[]).unwrap();
        assert_eq!(
            t,
            OriginTrust::Domains(vec!["pipe.network".into(), "pipedev.network".into()])
        );
    }

    #[test]
    fn check_url_lets_loopback_through_only_when_the_caller_allows_it() {
        // Checked against an explicit list so the global stays untouched for other tests.
        let t = OriginTrust::for_node("https://api.pipedev.network", &[]).unwrap();
        let lo = url::Url::parse("http://127.0.0.1:9000/x").unwrap();
        assert!(!t.allows_host(lo.host_str().unwrap()));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("foo.localhost."));
        assert!(!is_loopback_host("localhost.example.com"));
    }
}
