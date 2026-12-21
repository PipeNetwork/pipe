use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::future::BoxFuture;
use pipe_inference_node::{
    backend::{BackendBody, BackendResponse, InferenceBackend, ObservedUsage},
    crypto::{self, NodeIdentity},
    journal::{ReceiptJournal, ReplayGuard},
    tunnel::{self, DispatchContext},
    wire,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

struct StubBackend;

impl InferenceBackend for StubBackend {
    fn capacities(&self) -> Vec<wire::ModelCapacity> {
        vec![wire::ModelCapacity {
            model: "pipe/stub".into(),
            backend: "cpu".into(),
            revision_sha256: None,
            slots: 2,
            active: 0,
            queued: 0,
            context_tokens: 1024,
            max_output_tokens: 256,
            decode_milli_tps: Some(42_000),
            price: None,
        }]
    }

    fn version(&self) -> String {
        "stub/v2".into()
    }

    fn handle_request<'a>(
        &'a self,
        _path: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, anyhow::Result<BackendResponse>> {
        Box::pin(async move {
            let v: serde_json::Value = serde_json::from_slice(&body)?;
            let stream = v["stream"].as_bool().unwrap_or(false);
            if stream {
                let (tx, rx) = tokio::sync::mpsc::channel(8);
                let usage = Arc::new(std::sync::Mutex::new(ObservedUsage {
                    prompt_tokens: 10,
                    cached_tokens: 2,
                    completion_tokens: 4,
                    finish_reason: "stop".into(),
                    observed: true,
                }));
                tokio::spawn(async move {
                    let _ = tx
                        .send(Bytes::from_static(
                            b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
                        ))
                        .await;
                    let _ = tx.send(Bytes::from_static(b"data: [DONE]\n\n")).await;
                });
                return Ok(BackendResponse {
                    status: 200,
                    content_type: "text/event-stream".into(),
                    body: BackendBody::Stream { rx, usage },
                });
            }
            Ok(BackendResponse {
                status: 200,
                content_type: "application/json".into(),
                body: BackendBody::Full {
                    bytes: Bytes::from_static(br#"{"id":"x","choices":[{"message":{"content":"hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"prompt_tokens_details":{"cached_tokens":2}}}"#),
                    usage: ObservedUsage {
                        prompt_tokens: 10,
                        cached_tokens: 2,
                        completion_tokens: 4,
                        finish_reason: "stop".into(),
                        observed: true,
                    },
                },
            })
        })
    }
}

fn gateway_pq_keys(gw_key: &SigningKey) -> (String, [u8; 32]) {
    let seed =
        pipe_pq::mldsa::derive_mldsa_seed(wire::INFERENCE_GATEWAY_MLDSA_DOMAIN, &gw_key.to_bytes());
    let pk = pipe_pq::mldsa::mldsa65_pubkey_hex(&seed).unwrap();
    (pk, seed)
}

fn sign_gw_headers(
    gw_key: &SigningKey,
    gw_pq_seed: &[u8; 32],
    node_pub: &str,
    path: &str,
    request_id: &str,
    expires: u64,
    body: &[u8],
) -> Vec<(String, String)> {
    let gw_pub = wire::hex_encode(&gw_key.verifying_key().to_bytes());
    let msg = wire::gateway_request_signing_bytes(
        "POST", path, request_id, &gw_pub, node_pub, expires, body,
    );
    let ed_sig = wire::hex_encode(&gw_key.sign(&msg).to_bytes());
    let (_pk, pq_sig) = pipe_pq::mldsa::sign_mldsa65_hex(gw_pq_seed, &msg).unwrap();
    let pq_hdr = wire::pq_sig_header_encode_hex(&pq_sig).unwrap();
    vec![
        (wire::GATEWAY_HEADER.into(), gw_pub),
        (wire::REQUEST_ID_HEADER.into(), request_id.into()),
        (wire::EXPIRES_HEADER.into(), expires.to_string()),
        (wire::SIGNATURE_HEADER.into(), ed_sig),
        (wire::PQ_SIGNATURE_HEADER.into(), pq_hdr),
    ]
}

#[test]
fn hybrid_gateway_verification_rejects_tamper_and_customer_auth() {
    let node = NodeIdentity::from_signing_key(SigningKey::from_bytes(&[1u8; 32])).unwrap();
    let gw_key = SigningKey::from_bytes(&[2u8; 32]);
    let gw_pub = wire::hex_encode(&gw_key.verifying_key().to_bytes());
    let (gw_pq, gw_pq_seed) = gateway_pq_keys(&gw_key);
    let gateways = vec![wire::GatewayInfo {
        pubkey: gw_pub,
        pq_pubkey: gw_pq,
        tunnel_addr: None,
        region: Some("us-west".into()),
    }];
    let now = crypto::now_unix();
    let expires = now + 60;
    let body = br#"{"model":"pipe/stub","messages":[{"role":"user","content":"hi"}]}"#;
    let req_id = Uuid::new_v4().to_string();
    let hdrs = sign_gw_headers(
        &gw_key,
        &gw_pq_seed,
        &node.pubkey_hex,
        "/v1/chat/completions",
        &req_id,
        expires,
        body,
    );
    let map: HashMap<String, String> = hdrs.into_iter().collect();
    crypto::verify_gateway_request(
        "POST",
        "/v1/chat/completions",
        &node.pubkey_hex,
        &gateways,
        |k| map.get(k).map(String::as_str),
        body,
        now,
    )
    .expect("valid hybrid request");

    // Stray Authorization header refused.
    let mut with_auth = map.clone();
    with_auth.insert("authorization".into(), "Bearer secret".into());
    assert!(crypto::verify_gateway_request(
        "POST",
        "/v1/chat/completions",
        &node.pubkey_hex,
        &gateways,
        |k| with_auth.get(k).map(String::as_str),
        body,
        now,
    )
    .is_err());

    // Tampered ML-DSA-65 signature refused.
    let mut bad_pq = map.clone();
    let orig = bad_pq.get(wire::PQ_SIGNATURE_HEADER).unwrap().clone();
    let flipped = if orig.starts_with('A') { 'B' } else { 'A' };
    bad_pq.insert(
        wire::PQ_SIGNATURE_HEADER.into(),
        format!("{flipped}{}", &orig[1..]),
    );
    assert!(crypto::verify_gateway_request(
        "POST",
        "/v1/chat/completions",
        &node.pubkey_hex,
        &gateways,
        |k| bad_pq.get(k).map(String::as_str),
        body,
        now,
    )
    .is_err());
}

#[derive(Debug)]
struct AnyNode(rustls::crypto::WebPkiSupportedAlgorithms);

impl ClientCertVerifier for AnyNode {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        ee: &CertificateDer<'_>,
        inter: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if inter.is_empty() && wire::tunnel_spki_pubkey(ee).is_some() {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General("bad raw pubkey".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls1.3 only".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            msg,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.0,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn quic_x25519mlkem768_tunnel_serves_stream_and_records_hybrid_receipt() {
    let gw_key = SigningKey::from_bytes(&[7u8; 32]);
    let gw_id = NodeIdentity::from_signing_key(gw_key.clone()).unwrap();
    let gw_pub = gw_id.pubkey_hex.clone();
    let (gw_pq, gw_pq_seed) = gateway_pq_keys(&gw_key);

    let provider = crypto::quic_crypto_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(AnyNode(
            provider.signature_verification_algorithms,
        )))
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(
                gw_id.certified_key(&provider).unwrap(),
            ),
        ));
    tls.alpn_protocols = vec![wire::TUNNEL_ALPN.to_vec()];
    let quic_srv = quinn::crypto::rustls::QuicServerConfig::with_initial(
        Arc::new(tls),
        crypto::quic_initial_suite(),
    )
    .unwrap();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic_srv)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_addr = server.local_addr().unwrap();

    let node_id = NodeIdentity::from_signing_key(SigningKey::from_bytes(&[9u8; 32])).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let journal = Arc::new(ReceiptJournal::open(tmp.path()).unwrap());
    let ctx = Arc::new(DispatchContext {
        identity: node_id.clone(),
        backend: Arc::new(StubBackend),
        journal: Arc::clone(&journal),
        replay: Arc::new(ReplayGuard::default()),
        gateways: Arc::new(RwLock::new(vec![wire::GatewayInfo {
            pubkey: gw_pub.clone(),
            pq_pubkey: gw_pq,
            tunnel_addr: Some(server_addr.to_string()),
            region: Some("local".into()),
        }])),
        receipt_notify: Arc::new(Notify::new()),
    });

    let node_ctx = Arc::clone(&ctx);
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(
        tunnel::build_client_config(&node_id, gw_key.verifying_key().to_bytes()).unwrap(),
    );
    let node_conn = client.connect(server_addr, "localhost").unwrap();
    let srv_accept = tokio::spawn(async move {
        let incoming = server.accept().await.unwrap();
        incoming.await.unwrap()
    });
    let node_conn = tokio::time::timeout(Duration::from_secs(10), node_conn)
        .await
        .unwrap()
        .unwrap();
    let srv_conn = tokio::time::timeout(Duration::from_secs(10), srv_accept)
        .await
        .unwrap()
        .unwrap();
    tokio::spawn(tunnel::serve_connection(node_ctx, node_conn));

    let body =
        br#"{"model":"pipe/stub","messages":[{"role":"user","content":"hi"}],"stream":true}"#;
    let req_id = Uuid::new_v4().to_string();
    let hdrs = sign_gw_headers(
        &gw_key,
        &gw_pq_seed,
        &node_id.pubkey_hex,
        "/v1/chat/completions",
        &req_id,
        crypto::now_unix() + 60,
        body,
    );
    let (mut send, mut recv) = srv_conn.open_bi().await.unwrap();
    let mut raw = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: tunnel\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in hdrs {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("Connection: close\r\n\r\n");
    send.write_all(raw.as_bytes()).await.unwrap();
    send.write_all(body).await.unwrap();
    send.finish().unwrap();

    let resp = recv.read_to_end(1 << 20).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "{resp_str}");
    assert!(resp_str.contains("data: [DONE]"), "{resp_str}");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let pending = journal.snapshot(10);
    assert_eq!(pending.len(), 1);
    let signed = &pending[0];
    assert_eq!(signed.receipt.request_id, req_id);
    assert_eq!(signed.receipt.prompt_tokens, 10);
    assert_eq!(signed.receipt.completion_tokens, 4);
    let rmsg = wire::receipt_signing_bytes(&signed.receipt);
    assert!(crypto::verify_ed25519_hex(
        &node_id.pubkey_hex,
        &rmsg,
        &signed.signature
    ));
    assert!(crypto::verify_mldsa65_hex(
        &node_id.pq_pubkey_hex,
        &rmsg,
        &signed.pq_signature
    ));
}

#[test]
fn is_loopback_http_url_blocks_userinfo_and_ssrf_bypasses() {
    use pipe_inference_node::backend::is_loopback_http_url;
    assert!(is_loopback_http_url("http://127.0.0.1:8080"));
    assert!(is_loopback_http_url("https://localhost:8443/v1"));
    assert!(is_loopback_http_url("http://[::1]:8080"));
    // Bypass attempts must fail closed.
    assert!(!is_loopback_http_url("http://127.0.0.1:8080@evil.com"));
    assert!(!is_loopback_http_url("http://localhost@evil.com"));
    assert!(!is_loopback_http_url("http://[::1]@evil.com"));
    assert!(!is_loopback_http_url("http://127.0.0.1.evil.com:8080"));
    assert!(!is_loopback_http_url("http://10.0.0.1:8080"));
    assert!(!is_loopback_http_url("http://127.0.0.1:8080?x=1"));
    assert!(!is_loopback_http_url("http://127.0.0.1:8080#frag"));
    assert!(!is_loopback_http_url("file:///etc/passwd"));
}

#[test]
fn validate_control_url_enforces_https_for_non_loopback() {
    use pipe_inference_node::validate_control_url;
    assert!(validate_control_url("https://api.pipenetwork.com/", false).is_ok());
    assert!(validate_control_url("http://127.0.0.1:8080", false).is_ok());
    assert!(validate_control_url("http://[::1]:8080", false).is_ok());
    assert!(validate_control_url("http://api.pipenetwork.com", false).is_err());
    assert!(validate_control_url("http://api.pipenetwork.com", true).is_ok());
    assert!(validate_control_url("https://user:pass@api.pipenetwork.com", true).is_err());
    assert!(validate_control_url("https://api.pipenetwork.com?foo=bar", false).is_err());
}

#[test]
fn receipt_journal_partitions_permanent_vs_transient_rejections() {
    use pipe_inference_node::partition_receipt_removals;
    let node = NodeIdentity::from_signing_key(SigningKey::from_bytes(&[3u8; 32])).unwrap();
    let gw = "a".repeat(64);
    let make = |id: &str, finished_at: u64| {
        node.sign_receipt(wire::Receipt {
            request_id: id.into(),
            gateway: gw.clone(),
            node: node.pubkey_hex.clone(),
            model: "pipe/stub".into(),
            prompt_tokens: 1,
            cached_tokens: 0,
            completion_tokens: 1,
            finish_reason: "stop".into(),
            status: 200,
            started_at: finished_at,
            finished_at,
        })
        .unwrap()
    };
    let now = 1_700_000_500;
    let batch = vec![
        make("11111111-1111-4111-8111-111111111111", now - 10), // accepted
        make("22222222-2222-4222-8222-222222222222", now - 10), // permanent
        make("33333333-3333-4333-8333-333333333333", now - 10), // transient fresh
        make("44444444-4444-4444-8444-444444444444", now - 400), // transient expired
    ];
    let rejected = vec![
        wire::ReceiptRejection {
            request_id: "22222222-2222-4222-8222-222222222222".into(),
            reason: "bad_signature".into(),
        },
        wire::ReceiptRejection {
            request_id: "33333333-3333-4333-8333-333333333333".into(),
            reason: "unknown_request".into(),
        },
        wire::ReceiptRejection {
            request_id: "44444444-4444-4444-8444-444444444444".into(),
            reason: "unknown_request".into(),
        },
    ];
    let (remove, dropped, retained) = partition_receipt_removals(&batch, &rejected, now);
    assert_eq!(remove.len(), 3);
    assert!(remove.contains(&"11111111-1111-4111-8111-111111111111".to_string()));
    assert!(remove.contains(&"22222222-2222-4222-8222-222222222222".to_string()));
    assert!(remove.contains(&"44444444-4444-4444-8444-444444444444".to_string()));
    assert_eq!(dropped, 2);
    assert_eq!(retained, 1);
}

#[tokio::test]
async fn direct_http_rejects_oversized_body_with_413() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let node_id = NodeIdentity::from_signing_key(SigningKey::from_bytes(&[4u8; 32])).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let ctx = Arc::new(DispatchContext {
        identity: node_id,
        backend: Arc::new(StubBackend),
        journal: Arc::new(ReceiptJournal::open(tmp.path()).unwrap()),
        replay: Arc::new(ReplayGuard::default()),
        gateways: Arc::new(RwLock::new(Vec::new())),
        receipt_notify: Arc::new(Notify::new()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let svc = hyper::service::service_fn(move |req| {
            let ctx = Arc::clone(&ctx);
            async move { pipe_inference_node::runner::handle_direct_http(ctx, req).await }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10))
            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
            .await;
    });
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let oversized = 16 * 1024 * 1024 + 1024;
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {oversized}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(head.as_bytes()).await.unwrap();
    let chunk = vec![b'a'; 64 * 1024];
    let mut remaining = oversized;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        if sock.write_all(&chunk[..n]).await.is_err() {
            break;
        }
        remaining -= n;
    }
    let mut resp = Vec::new();
    let _ = sock.read_to_end(&mut resp).await;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 413"), "{resp_str}");
}

#[tokio::test]
async fn serve_local_http_serves_health_and_chat_with_timer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = tempfile::tempdir().unwrap();
    let port_file = tmp.path().join("serve-local.url");
    let pf_bg = port_file.clone();
    let token = "test-secret-token";
    let server = tokio::spawn(async move {
        let _ = pipe_inference_node::serve_local_http(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(StubBackend),
            Some(&pf_bg),
            Some(token.to_owned()),
        )
        .await;
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let base_url = loop {
        if let Ok(raw) = std::fs::read_to_string(&port_file) {
            let trimmed = raw.trim().to_owned();
            if trimmed.starts_with("http://127.0.0.1:") {
                break trimmed;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for serve-local.url"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let addr = base_url.strip_prefix("http://").unwrap();

    // Missing bearer token -> 401 Unauthorized.
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut unauth = Vec::new();
    sock.read_to_end(&mut unauth).await.unwrap();
    assert!(
        String::from_utf8_lossy(&unauth).starts_with("HTTP/1.1 401"),
        "{}",
        String::from_utf8_lossy(&unauth)
    );

    // Wrong bearer token -> 401 Unauthorized.
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut wrong = Vec::new();
    sock.read_to_end(&mut wrong).await.unwrap();
    assert!(
        String::from_utf8_lossy(&wrong).starts_with("HTTP/1.1 401"),
        "{}",
        String::from_utf8_lossy(&wrong)
    );

    // GET /health with valid bearer token -> 200 OK.
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut health_raw = Vec::new();
    sock.read_to_end(&mut health_raw).await.unwrap();
    let health_str = String::from_utf8_lossy(&health_raw);
    assert!(health_str.starts_with("HTTP/1.1 200 OK"), "{health_str}");
    assert!(health_str.contains("\"ok\":true"), "{health_str}");

    // POST /v1/chat/completions with valid bearer token -> 200 OK.
    let body = r#"{"model":"pipe/stub","messages":[{"role":"user","content":"hi"}]}"#;
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut chat_raw = Vec::new();
    sock.read_to_end(&mut chat_raw).await.unwrap();
    let chat_str = String::from_utf8_lossy(&chat_raw);
    assert!(chat_str.starts_with("HTTP/1.1 200 OK"), "{chat_str}");
    assert!(chat_str.contains("\"hello\""), "{chat_str}");
    server.abort();
}

#[tokio::test]
async fn direct_http_streams_sse_and_records_receipt() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let gw_key = SigningKey::from_bytes(&[17u8; 32]);
    let gw_pub = wire::hex_encode(&gw_key.verifying_key().to_bytes());
    let (gw_pq, gw_pq_seed) = gateway_pq_keys(&gw_key);
    let node_id = NodeIdentity::from_signing_key(SigningKey::from_bytes(&[18u8; 32])).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let journal = Arc::new(ReceiptJournal::open(tmp.path()).unwrap());
    let ctx = Arc::new(DispatchContext {
        identity: node_id.clone(),
        backend: Arc::new(StubBackend),
        journal: Arc::clone(&journal),
        replay: Arc::new(ReplayGuard::default()),
        gateways: Arc::new(RwLock::new(vec![wire::GatewayInfo {
            pubkey: gw_pub,
            pq_pubkey: gw_pq,
            tunnel_addr: None,
            region: Some("local".into()),
        }])),
        receipt_notify: Arc::new(Notify::new()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let svc = hyper::service::service_fn(move |req| {
            let ctx = Arc::clone(&ctx);
            async move { pipe_inference_node::runner::handle_direct_http(ctx, req).await }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10))
            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
            .await;
    });
    let body =
        br#"{"model":"pipe/stub","messages":[{"role":"user","content":"hi"}],"stream":true}"#;
    let req_id = Uuid::new_v4().to_string();
    let hdrs = sign_gw_headers(
        &gw_key,
        &gw_pq_seed,
        &node_id.pubkey_hex,
        "/v1/chat/completions",
        &req_id,
        crypto::now_unix() + 60,
        body,
    );
    let mut raw = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in hdrs {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("Connection: close\r\n\r\n");
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(raw.as_bytes()).await.unwrap();
    sock.write_all(body).await.unwrap();
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "{resp_str}");
    assert!(resp_str.contains("data: [DONE]"), "{resp_str}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let pending = journal.snapshot(10);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].receipt.request_id, req_id);
}

#[cfg(unix)]
#[tokio::test]
async fn tee_attest_once_executes_helper_and_submits_bound_quote() {
    use http_body_util::{BodyExt, Full};
    use std::os::unix::fs::PermissionsExt;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let node_id = NodeIdentity::from_signing_key(SigningKey::from_bytes(&[21u8; 32])).unwrap();
    let nonce = "44".repeat(32);
    let measurement = "ab".repeat(48);
    let expected_report =
        wire::tee_binding_sha256(&node_id.pubkey_hex, &node_id.pq_pubkey_sha256, &nonce);

    let tmp = tempfile::tempdir().unwrap();
    let helper_path = tmp.path().join("tee-helper.sh");
    let script = format!(
        "#!/bin/sh\nset -e\ntest \"$PIPE_TEE_PLATFORM\" = \"tdx_nvidia_cc\"\ntest \"$PIPE_TEE_CHALLENGE_NONCE\" = \"{nonce}\"\ntest \"$PIPE_TEE_REPORT_DATA_HEX\" = \"{expected_report}\"\nprintf '{{\"measurement_hex\":\"{measurement}\",\"evidence_b64\":\"QUJDRA==\"}}'\n"
    );
    std::fs::write(&helper_path, script).unwrap();
    let mut perms = std::fs::metadata(&helper_path).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(&helper_path, perms).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_attest = Arc::new(std::sync::Mutex::new(None::<wire::TeeAttestRequest>));
    let seen_bg = Arc::clone(&seen_attest);
    let node_pub = node_id.pubkey_hex.clone();
    let node_pq = node_id.pq_pubkey_hex.clone();
    let nonce_srv = nonce.clone();
    let meas_srv = measurement.clone();
    let report_srv = expected_report.clone();

    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let seen = Arc::clone(&seen_bg);
            let node_pub = node_pub.clone();
            let node_pq = node_pq.clone();
            let nonce_srv = nonce_srv.clone();
            let meas_srv = meas_srv.clone();
            let report_srv = report_srv.clone();
            let svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let seen = Arc::clone(&seen);
                    let node_pub = node_pub.clone();
                    let node_pq = node_pq.clone();
                    let nonce_srv = nonce_srv.clone();
                    let meas_srv = meas_srv.clone();
                    let report_srv = report_srv.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let headers = req.headers().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let ts: u64 = headers[wire::TIMESTAMP_HEADER]
                            .to_str()
                            .unwrap()
                            .parse()
                            .unwrap();
                        let msg = wire::node_call_signing_bytes("POST", &path, ts, &body);
                        assert!(crypto::verify_ed25519_hex(
                            &node_pub,
                            &msg,
                            headers[wire::SIGNATURE_HEADER].to_str().unwrap()
                        ));
                        let pq_sig = wire::pq_sig_header_decode_hex(
                            headers[wire::PQ_SIGNATURE_HEADER].to_str().unwrap(),
                        )
                        .unwrap();
                        assert!(crypto::verify_mldsa65_hex(&node_pq, &msg, &pq_sig));
                        let payload = if path == wire::TEE_CHALLENGE_PATH {
                            serde_json::to_vec(&wire::TeeChallengeResponse {
                                protocol: wire::PROTOCOL.into(),
                                nonce: nonce_srv,
                                report_data_sha256: report_srv,
                                expires_at: crypto::now_unix() + 120,
                            })
                            .unwrap()
                        } else {
                            assert_eq!(path, wire::TEE_ATTEST_PATH);
                            let req_json: wire::TeeAttestRequest =
                                serde_json::from_slice(&body).unwrap();
                            *seen.lock().unwrap() = Some(req_json);
                            serde_json::to_vec(&wire::TeeAttestResponse {
                                protocol: wire::PROTOCOL.into(),
                                node_pubkey: node_pub,
                                platform: "tdx_nvidia_cc".into(),
                                measurement_hex: meas_srv,
                                tcb_version: "tdx-1.5".into(),
                                attested_at: crypto::now_unix(),
                                expires_at: crypto::now_unix() + 600,
                            })
                            .unwrap()
                        };
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header(http::header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap(),
                        )
                    }
                });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        }
    });

    let resp = pipe_inference_node::attest_tee_once(
        &format!("http://{addr}"),
        &node_id,
        &pipe_inference_node::TeeNodeConfig {
            platform: "tdx_nvidia_cc".into(),
            helper_bin: helper_path,
        },
        false,
    )
    .await
    .expect("tee_attest_once succeeds");
    assert_eq!(resp.platform, "tdx_nvidia_cc");
    assert_eq!(resp.measurement_hex, measurement);
    let submitted = seen_attest.lock().unwrap().clone().unwrap();
    assert_eq!(submitted.challenge_nonce, nonce);
    assert_eq!(submitted.evidence_b64, "QUJDRA==");
    srv.abort();
}

#[test]
fn usage_sse_accumulator_handles_crlf_split_utf8_and_unterminated_eof() {
    use pipe_inference_node::backend::UsageSseAccumulator;
    let mut acc = UsageSseAccumulator::default();
    let usage = Arc::new(std::sync::Mutex::new(
        pipe_inference_node::ObservedUsage::default(),
    ));
    // Multi-byte UTF-8 character "é" (0xC3 0xA9) split across chunks, CRLF delimiter.
    let part1 = b"data: {\"choices\":[{\"delta\":{\"content\":\"caf\xc3";
    let part2 = b"\xa9\"},\"finish_reason\":\"stop\"}]}\r\n\r\n";
    // Final usage event without trailing separator (flushed at clean EOF).
    let tail = b"data: {\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7}}";
    acc.feed("/v1/chat/completions", part1, &usage);
    acc.feed("/v1/chat/completions", part2, &usage);
    acc.feed("/v1/chat/completions", tail, &usage);
    assert!(!usage.lock().unwrap().observed);
    acc.finish("/v1/chat/completions", &usage);
    let got = usage.lock().unwrap().clone();
    assert!(got.observed);
    assert_eq!(got.prompt_tokens, 11);
    assert_eq!(got.completion_tokens, 7);
    assert_eq!(got.finish_reason, "stop");
}

#[cfg(unix)]
#[tokio::test]
async fn run_tee_helper_times_out_and_kills_hung_child() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let helper = tmp.path().join("hung-tee.sh");
    let pid_file = tmp.path().join("helper.pid");
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\necho $$ > \"{}\"\nsleep 30\n",
            pid_file.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();

    let started = std::time::Instant::now();
    let err = pipe_inference_node::run_tee_helper(
        &helper,
        "tdx",
        "nonce",
        &"00".repeat(32),
        &"11".repeat(32),
        &"22".repeat(32),
        std::time::Duration::from_millis(300),
    )
    .await
    .expect_err("hung helper must time out");
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
