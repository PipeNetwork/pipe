use bytes::Bytes;
use pipe_sbpf::{
    verify_sbpf_elf, HttpInputMeta, NodeSbpfBudget, SbpfLimits, SbpfRuntime, StreamInputMeta,
    StreamVerdict, MAX_ELF_BYTES,
};
use serde_json::Value;

const HTTP_HELLO_ELF: &[u8] = include_bytes!("fixtures/http_hello.so");
const HTTP_HELLO_ATT: &str = include_str!("fixtures/http_hello.attestation.json");

const STREAM_FILTER_ELF: &[u8] = include_bytes!("fixtures/stream_filter.so");
const STREAM_FILTER_ATT: &str = include_str!("fixtures/stream_filter.attestation.json");

#[test]
fn lean_compiled_http_hello_runs_in_solana_sbpf() {
    let att: Value = serde_json::from_str(HTTP_HELLO_ATT).expect("valid attestation JSON");
    assert_eq!(att["schema"], "pipe.lean-attestation/v1");
    assert_eq!(att["verified"], true);
    let cu_bound = att["static_cu_bound"].as_u64().expect("cu_bound");

    let info =
        verify_sbpf_elf(HTTP_HELLO_ELF, MAX_ELF_BYTES).expect("solana-sbpf accepts Lean ELF");
    assert_eq!(info.sbpf_version, "V3");
    assert_eq!(info.sha256, att["elf_sha256"].as_str().unwrap());

    let rt = SbpfRuntime::new(NodeSbpfBudget::default()).unwrap();
    let sha = rt.load_module(HTTP_HELLO_ELF).unwrap();
    let res = rt
        .execute_http_sync(
            &sha,
            "lean-tenant:http-hello",
            &[],
            &HttpInputMeta {
                method: "GET",
                path: "/hello",
                query: "",
                headers: &[],
            },
            b"",
            &SbpfLimits::for_http(100_000, 1024 * 1024, true),
        )
        .expect("Lean HTTP program executed cleanly");

    assert_eq!(res.return_code, 0);
    assert_eq!(res.output.status, 200);
    assert_eq!(
        res.output.body,
        Bytes::from_static(br#"{"ok":true,"runtime":"pipe-lean-sbpf"}"#)
    );
    assert_eq!(
        res.output.headers,
        vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("x-verified-by".to_owned(), "lean4".to_owned()),
        ]
    );
    assert_eq!(res.logs, vec!["http-hello served".to_owned()]);
    assert!(res.cu_used > 0 && res.cu_used <= cu_bound);
}

#[test]
fn lean_compiled_stream_filter_pass_drop_emit_and_map() {
    let att: Value = serde_json::from_str(STREAM_FILTER_ATT).expect("valid attestation JSON");
    assert_eq!(att["schema"], "pipe.lean-attestation/v1");
    assert_eq!(att["verified"], true);
    let cu_bound = att["static_cu_bound"].as_u64().expect("cu_bound");

    let info =
        verify_sbpf_elf(STREAM_FILTER_ELF, MAX_ELF_BYTES).expect("solana-sbpf accepts Lean ELF");
    assert_eq!(info.sbpf_version, "V3");
    assert_eq!(info.sha256, att["elf_sha256"].as_str().unwrap());

    let rt = SbpfRuntime::new(NodeSbpfBudget::default()).unwrap();
    let sha = rt.load_module(STREAM_FILTER_ELF).unwrap();
    let meta = StreamInputMeta {
        slot: 500_000,
        seq_no: 12,
        origin_ts_ms: 1_760_000_000_000,
        payload_kind: 3,
        frame_flags: 0,
        feed_id: "feed",
    };
    let limits = SbpfLimits::for_stream(200_000, 1024 * 1024, true);

    let pass = rt
        .execute_stream_frame_sync(&sha, "lean-t1:filter", &[], &meta, b"ok-frame", &limits)
        .unwrap();
    assert_eq!(pass.verdict, StreamVerdict::Pass);
    assert!(pass.cu_used > 0 && pass.cu_used <= cu_bound);

    let drop = rt
        .execute_stream_frame_sync(&sha, "lean-t1:filter", &[], &meta, b"drop-me", &limits)
        .unwrap();
    assert_eq!(drop.verdict, StreamVerdict::Drop);
    assert_eq!(drop.logs, vec!["dropped frame".to_owned()]);
    assert!(drop.cu_used > 0 && drop.cu_used <= cu_bound);

    let emit = rt
        .execute_stream_frame_sync(&sha, "lean-t1:filter", &[], &meta, b"emit-me", &limits)
        .unwrap();
    assert_eq!(
        emit.verdict,
        StreamVerdict::Emit(Bytes::from_static(b"lean-emit"))
    );
    assert_eq!(emit.logs, vec!["emitted frame".to_owned()]);
    assert!(emit.cu_used > 0 && emit.cu_used <= cu_bound);

    // Confirm Lean program populated ephemeral map and isolated from other tenants.
    assert_eq!(
        rt.map_store().get("lean-t1:filter", b"last_event"),
        Some(b"emit".to_vec())
    );
    assert_eq!(
        rt.map_store().get("other-tenant:filter", b"last_event"),
        None
    );
}
