//! A node started with Pipe Network's trusted origin domains refuses to proxy elsewhere, even
//! when a signed policy names another host. Its own process, because the list is process-wide.

use pipe_bittorrent::origin_trust::{install, OriginTrust};
use pipe_edge::policy::validate_route_origin;

#[test]
fn edge_routes_reach_only_trusted_origins_once_a_node_installs_its_list() {
    // Nothing installed: the library keeps its old behaviour (any public host).
    assert!(validate_route_origin("https://rpc.example.com/", false).is_ok());

    install(OriginTrust::for_node("https://api.pipedev.network/control-api", &[]).unwrap());
    for ok in [
        "https://rpc-origin.pipedev.network/",
        "https://grpc.pipe.network",
        "https://api.pipedev.network/v1/",
    ] {
        assert!(validate_route_origin(ok, false).is_ok(), "{ok}");
    }
    for bad in [
        "https://rpc.example.com/",
        "https://pipe.network.attacker.io/",
        "https://8.8.8.8/",
    ] {
        let err = validate_route_origin(bad, false).unwrap_err().to_string();
        assert!(err.contains("not a trusted origin"), "{bad}: {err}");
    }
    // Local development keeps working against a loopback origin.
    assert!(validate_route_origin("http://127.0.0.1:9000/", true).is_ok());
    // The SSRF checks still come first.
    assert!(validate_route_origin("https://169.254.169.254/", false).is_err());

    install(OriginTrust::for_node("https://api.pipedev.network", &["any".into()]).unwrap());
    assert!(validate_route_origin("https://rpc.example.com/", false).is_ok());
}
