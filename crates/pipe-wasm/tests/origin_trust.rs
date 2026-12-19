//! A node started with Pipe Network's trusted origin domains will not download a workload
//! binary from, or let a workload fetch from, any other host. Its own process, because the
//! list is process-wide.

use pipe_bittorrent::origin_trust::{install, OriginTrust};
use pipe_wasm::manifest::validate_workload_fetch_url;

fn url(s: &str) -> reqwest::Url {
    reqwest::Url::parse(s).unwrap()
}

#[test]
fn workloads_fetch_only_from_trusted_origins_once_a_node_installs_its_list() {
    assert!(validate_workload_fetch_url(&url("https://example.com/x"), false).is_ok());

    install(OriginTrust::for_node("https://api.pipedev.network/control-api", &[]).unwrap());
    assert!(validate_workload_fetch_url(
        &url("https://api.pipedev.network/v1/models/swarm/workloads/programs/a/1.wasm"),
        false
    )
    .is_ok());
    assert!(
        validate_workload_fetch_url(&url("https://mirror.pipedev.network/snap.tar"), false).is_ok()
    );
    for bad in [
        "https://example.com/x",
        "https://1.1.1.1/",
        "https://pipedev.network.evil.io/",
    ] {
        let err = validate_workload_fetch_url(&url(bad), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a trusted origin"), "{bad}: {err}");
    }
    assert!(validate_workload_fetch_url(&url("http://127.0.0.1:8080/a.wasm"), true).is_ok());
    assert!(validate_workload_fetch_url(&url("http://127.0.0.1:8080/a.wasm"), false).is_err());
}
