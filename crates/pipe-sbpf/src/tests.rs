use crate::{
    abi::{
        encode_http_input, sanitize_response_headers, HttpInputMeta, StreamInputMeta, StreamVerdict,
    },
    error::SbpfError,
    limits::{NodeSbpfBudget, SbpfLimits, MAX_ELF_BYTES},
    loader::{LazyElfLoader, LazyElfLoaderOptions},
    map::ProgramMapStore,
    runtime::SbpfRuntime,
    verifier::verify_sbpf_elf,
};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use solana_sbpf::ebpf::{self, hash_symbol_name, Insn, MM_BYTECODE_START, MM_RODATA_START};
use std::sync::Arc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Build a minimal valid SBPFv3 ELF64 `.so` matching `solana-sbpf 0.32`'s strict parser.
pub(crate) fn build_sbpfv3_elf(rodata: &[u8], code: &[u8]) -> Vec<u8> {
    assert_eq!(code.len() % 8, 0);
    let mut ro_padded = rodata.to_vec();
    while !ro_padded.len().is_multiple_of(8) {
        ro_padded.push(0);
    }
    let has_ro = !ro_padded.is_empty();
    let phnum: u16 = if has_ro { 2 } else { 1 };
    let ehdr_len: usize = 64;
    let phdr_len: usize = 56;
    let headers_end = ehdr_len + phdr_len * (phnum as usize);
    let ro_off = headers_end;
    let text_off = ro_off + ro_padded.len();
    let total = text_off + code.len();

    let mut out = vec![0u8; total];
    // Elf64_Ehdr
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[7] = 0; // ELFOSABI_NONE
    out[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    out[18..20].copy_from_slice(&247u16.to_le_bytes()); // EM_BPF
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out[24..32].copy_from_slice(&MM_BYTECODE_START.to_le_bytes()); // e_entry
    out[32..40].copy_from_slice(&(ehdr_len as u64).to_le_bytes()); // e_phoff
    out[48..52].copy_from_slice(&3u32.to_le_bytes()); // e_flags = SBPFv3
    out[52..54].copy_from_slice(&(ehdr_len as u16).to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&(phdr_len as u16).to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&phnum.to_le_bytes()); // e_phnum

    let write_phdr = |buf: &mut [u8], idx: usize, flags: u32, off: u64, vaddr: u64, sz: u64| {
        let base = ehdr_len + idx * phdr_len;
        buf[base..base + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&vaddr.to_le_bytes()); // p_paddr
        buf[base + 32..base + 40].copy_from_slice(&sz.to_le_bytes()); // p_filesz
        buf[base + 40..base + 48].copy_from_slice(&sz.to_le_bytes()); // p_memsz
        buf[base + 48..base + 56].copy_from_slice(&8u64.to_le_bytes()); // p_align
    };

    if has_ro {
        write_phdr(
            &mut out,
            0,
            4,
            ro_off as u64,
            MM_RODATA_START,
            ro_padded.len() as u64,
        ); // PF_R
        write_phdr(
            &mut out,
            1,
            1,
            text_off as u64,
            MM_BYTECODE_START,
            code.len() as u64,
        ); // PF_X
        out[ro_off..ro_off + ro_padded.len()].copy_from_slice(&ro_padded);
    } else {
        write_phdr(
            &mut out,
            0,
            1,
            text_off as u64,
            MM_BYTECODE_START,
            code.len() as u64,
        ); // PF_X
    }
    out[text_off..text_off + code.len()].copy_from_slice(code);
    out
}

fn insn(opc: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    Insn {
        ptr: 0,
        opc,
        dst,
        src,
        off,
        imm: imm as i64,
    }
    .to_array()
}

fn emit_code(insns: &[[u8; 8]]) -> Vec<u8> {
    let mut v = Vec::with_capacity(insns.len() * 8);
    for i in insns {
        v.extend_from_slice(i);
    }
    v
}

#[test]
fn verify_accepts_valid_and_rejects_unknown_syscall() {
    let code = emit_code(&[
        insn(ebpf::MOV64_IMM, 0, 0, 0, 0),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let elf = build_sbpfv3_elf(&[], &code);
    let info = verify_sbpf_elf(&elf, MAX_ELF_BYTES).expect("valid elf");
    assert_eq!(info.insn_count, 2);
    assert_eq!(info.sbpf_version, "V3");

    // Unknown static syscall must be rejected.
    let bad_hash = hash_symbol_name(b"sol_evil_host_exec") as i32;
    let bad_code = emit_code(&[
        insn(ebpf::CALL_IMM, 0, 0, 0, bad_hash),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let bad_elf = build_sbpfv3_elf(&[], &bad_code);
    let err = verify_sbpf_elf(&bad_elf, MAX_ELF_BYTES).unwrap_err();
    assert!(matches!(err, SbpfError::VerificationFailed(_)));
}

#[test]
fn http_program_sets_output_meta_and_logs() {
    let msg = b"hello from sbpf";
    let mut ro = Vec::new();
    ro.extend_from_slice(msg); // offset 0..15
    while ro.len() % 8 != 0 {
        ro.push(0);
    }
    let meta_off = ro.len() as i32;
    // status 201, 2 headers: ("content-type", "text/plain"), ("set-cookie", "evil=1")
    ro.extend_from_slice(&201u16.to_le_bytes());
    ro.extend_from_slice(&2u16.to_le_bytes());
    ro.extend_from_slice(&12u16.to_le_bytes());
    ro.extend_from_slice(&10u16.to_le_bytes());
    ro.extend_from_slice(b"content-typetext/plain");
    ro.extend_from_slice(&10u16.to_le_bytes());
    ro.extend_from_slice(&6u16.to_le_bytes());
    ro.extend_from_slice(b"set-cookieevil=1");
    let meta_len = (ro.len() - meta_off as usize) as i32;

    let set_out = hash_symbol_name(b"pipe_set_output") as i32;
    let set_meta = hash_symbol_name(b"pipe_set_http_meta") as i32;
    let log_fn = hash_symbol_name(b"pipe_log") as i32;

    let code = emit_code(&[
        // pipe_set_output(0, 15)
        insn(ebpf::MOV64_IMM, 1, 0, 0, 0),
        insn(ebpf::MOV64_IMM, 2, 0, 0, msg.len() as i32),
        insn(ebpf::CALL_IMM, 0, 0, 0, set_out),
        // pipe_set_http_meta(meta_off, meta_len)
        insn(ebpf::MOV64_IMM, 1, 0, 0, meta_off),
        insn(ebpf::MOV64_IMM, 2, 0, 0, meta_len),
        insn(ebpf::CALL_IMM, 0, 0, 0, set_meta),
        // pipe_log(0, 15)
        insn(ebpf::MOV64_IMM, 1, 0, 0, 0),
        insn(ebpf::MOV64_IMM, 2, 0, 0, msg.len() as i32),
        insn(ebpf::CALL_IMM, 0, 0, 0, log_fn),
        insn(ebpf::MOV64_IMM, 0, 0, 0, 0),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let elf = build_sbpfv3_elf(&ro, &code);
    let rt = SbpfRuntime::new(NodeSbpfBudget::default()).unwrap();
    let sha = rt.load_module(&elf).unwrap();

    let res = rt
        .execute_http_sync(
            &sha,
            "tenant-a:prog-1",
            b"{}",
            &HttpInputMeta {
                method: "POST",
                path: "/hello",
                query: "a=1",
                headers: &[],
            },
            b"ping",
            &SbpfLimits::for_http(100_000, 1024 * 1024, true),
        )
        .unwrap();

    assert_eq!(res.output.status, 201);
    assert_eq!(res.output.body, Bytes::from_static(msg));
    assert_eq!(
        res.output.headers,
        vec![("content-type".into(), "text/plain".into())]
    );
    assert_eq!(res.logs, vec!["hello from sbpf".to_string()]);
    assert!(res.cu_used > 0);
}

#[test]
fn stream_program_pass_drop_emit_and_map_isolation() {
    // Reads first byte of payload:
    // config_len=0, meta_len = 36 + feed_len(4) = 40 -> payload starts at r1 + 32 + 40 = r1 + 72.
    // If payload[0] == 'd' -> DROP (1)
    // If payload[0] == 'e' -> EMIT "hit" (2)
    // Otherwise -> PASS (0)
    let ro = b"hit";
    let set_out = hash_symbol_name(b"pipe_set_output") as i32;
    let map_put = hash_symbol_name(b"pipe_map_put") as i32;
    let key_off = 8i32;
    let mut ro_full = Vec::new();
    ro_full.extend_from_slice(ro);
    while ro_full.len() < 8 {
        ro_full.push(0);
    }
    ro_full.extend_from_slice(b"k1"); // offset 8

    let code = emit_code(&[
        // r6 = *(u8*)(r1 + 72)
        insn(ebpf::LD_B_REG, 6, 1, 72, 0),
        // if r6 == 'd' (100) goto drop (+6)
        insn(ebpf::JEQ64_IMM, 6, 0, 6, b'd' as i32),
        // if r6 == 'e' (101) goto emit (+1)
        insn(ebpf::JEQ64_IMM, 6, 0, 1, b'e' as i32),
        // pass: r0 = 0; exit
        insn(ebpf::MOV64_IMM, 0, 0, 0, 0),
        insn(ebpf::EXIT, 0, 0, 0, 0),
        // emit: set_output(0, 3); map_put(8, 2, 0, 3); r0 = 2; exit
        insn(ebpf::MOV64_IMM, 1, 0, 0, 0),
        insn(ebpf::MOV64_IMM, 2, 0, 0, 3),
        insn(ebpf::CALL_IMM, 0, 0, 0, set_out),
        insn(ebpf::MOV64_IMM, 1, 0, 0, key_off),
        insn(ebpf::MOV64_IMM, 2, 0, 0, 2),
        insn(ebpf::MOV64_IMM, 3, 0, 0, 0),
        insn(ebpf::MOV64_IMM, 4, 0, 0, 3),
        insn(ebpf::CALL_IMM, 0, 0, 0, map_put),
        insn(ebpf::MOV64_IMM, 0, 0, 0, 2),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    // Fix jump offset for 'd' and 'e' cleanly.
    let drop_pc = 13usize;
    let code_fixed = emit_code(&[
        // 0: r6 = payload[0]
        insn(ebpf::LD_B_REG, 6, 1, 72, 0),
        // 1: if r6 == 'd' goto 13 (off = 13 - 2 = 11)
        insn(ebpf::JEQ64_IMM, 6, 0, (drop_pc - 2) as i16, b'd' as i32),
        // 2: if r6 == 'e' goto 5 (off = 5 - 3 = 2)
        insn(ebpf::JEQ64_IMM, 6, 0, 2, b'e' as i32),
        // 3: r0 = 0
        insn(ebpf::MOV64_IMM, 0, 0, 0, 0),
        // 4: exit
        insn(ebpf::EXIT, 0, 0, 0, 0),
        // 5: r1 = 0, r2 = 3, call set_output
        insn(ebpf::MOV64_IMM, 1, 0, 0, 0),
        insn(ebpf::MOV64_IMM, 2, 0, 0, 3),
        insn(ebpf::CALL_IMM, 0, 0, 0, set_out),
        // 8: map_put(key_off, 2, 0, 3) -> WAIT: keep r1..r4
        insn(ebpf::MOV64_IMM, 1, 0, 0, key_off),
        insn(ebpf::MOV64_IMM, 2, 0, 0, 2),
        insn(ebpf::MOV64_IMM, 3, 0, 0, 0),
        insn(ebpf::MOV64_IMM, 4, 0, 0, 3),
        insn(ebpf::CALL_IMM, 0, 0, 0, map_put),
        // 13: drop label -> WAIT separate emit exit!
        insn(ebpf::MOV64_IMM, 0, 0, 0, 2),
        insn(ebpf::EXIT, 0, 0, 0, 0),
        insn(ebpf::MOV64_IMM, 0, 0, 0, 1),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let _ = code;
    let mut code_final = code_fixed;
    // Patch pc=1 jump target to pc=15 (drop): off = 15 - 2 = 13.
    code_final[8..16].copy_from_slice(&insn(ebpf::JEQ64_IMM, 6, 0, 13, b'd' as i32));

    let elf = build_sbpfv3_elf(&ro_full, &code_final);
    let rt = SbpfRuntime::new(NodeSbpfBudget::default()).unwrap();
    let sha = rt.load_module(&elf).unwrap();
    let meta = StreamInputMeta {
        slot: 42,
        seq_no: 7,
        origin_ts_ms: 1_700_000_000_000,
        payload_kind: 3,
        frame_flags: 0,
        feed_id: "feed",
    };
    let limits = SbpfLimits::for_stream(200_000, 1024 * 1024, false);

    let pass = rt
        .execute_stream_frame_sync(&sha, "t1:p1", &[], &meta, b"ok", &limits)
        .unwrap();
    assert_eq!(pass.verdict, StreamVerdict::Pass);

    let drop = rt
        .execute_stream_frame_sync(&sha, "t1:p1", &[], &meta, b"drop", &limits)
        .unwrap();
    assert_eq!(drop.verdict, StreamVerdict::Drop);

    let emit = rt
        .execute_stream_frame_sync(&sha, "t1:p1", &[], &meta, b"emit", &limits)
        .unwrap();
    assert_eq!(
        emit.verdict,
        StreamVerdict::Emit(Bytes::from_static(b"hit"))
    );

    // Map isolation: t1:p1 has "k1" = "hit", t2:p1 does NOT.
    assert_eq!(rt.map_store().get("t1:p1", b"k1"), Some(b"hit".to_vec()));
    assert_eq!(rt.map_store().get("t2:p1", b"k1"), None);
}

#[test]
fn cu_limit_and_oob_memory_trap_safely() {
    // Tight loop: r6 = 0; loop: r6 += 1; ja -2
    let loop_code = emit_code(&[
        insn(ebpf::MOV64_IMM, 6, 0, 0, 0),
        insn(ebpf::ADD64_IMM, 6, 0, 0, 1),
        insn(ebpf::JA, 0, 0, -2, 0),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let loop_elf = build_sbpfv3_elf(&[], &loop_code);
    let rt = SbpfRuntime::new(NodeSbpfBudget::default()).unwrap();
    let sha = rt.load_module(&loop_elf).unwrap();
    let err = rt
        .execute_http_sync(
            &sha,
            "t1:loop",
            &[],
            &HttpInputMeta::default(),
            &[],
            &SbpfLimits::for_http(500, 0, false),
        )
        .unwrap_err();
    assert!(matches!(err, SbpfError::CuLimitExceeded { .. }));

    // OOB memory read must trap cleanly.
    let oob_code = emit_code(&[
        insn(ebpf::LD_DW_REG, 0, 1, 20000, 0),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let oob_elf = build_sbpfv3_elf(&[], &oob_code);
    let oob_sha = rt.load_module(&oob_elf).unwrap();
    let err = rt
        .execute_http_sync(
            &oob_sha,
            "t1:oob",
            &[],
            &HttpInputMeta::default(),
            &[],
            &SbpfLimits::for_http(10_000, 0, false),
        )
        .unwrap_err();
    assert!(matches!(err, SbpfError::Trap(_)));

    // Write to immutable input envelope (MM_INPUT_START) must trap cleanly.
    let ro_code = emit_code(&[
        insn(ebpf::ST_B_IMM, 1, 0, 0, 42),
        insn(ebpf::MOV64_IMM, 0, 0, 0, 0),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let ro_elf = build_sbpfv3_elf(&[], &ro_code);
    let ro_sha = rt.load_module(&ro_elf).unwrap();
    let err = rt
        .execute_http_sync(
            &ro_sha,
            "t1:ro",
            &[],
            &HttpInputMeta::default(),
            b"immutable",
            &SbpfLimits::for_http(10_000, 0, false),
        )
        .unwrap_err();
    assert!(matches!(err, SbpfError::Trap(_)));
}

#[test]
fn map_lru_eviction_and_header_sanitization() {
    let budget = NodeSbpfBudget::with_caps(1024 * 1024, 512, 4);
    let store = ProgramMapStore::new(budget);
    assert!(store.put("a", b"k1", &[1u8; 64], 200));
    assert!(store.put("a", b"k2", &[2u8; 64], 200));
    // k1 evicted due to per-program 200-byte limit.
    assert!(store.get("a", b"k1").is_none());
    assert_eq!(store.get("a", b"k2"), Some(vec![2u8; 64]));
    assert!(store.del("a", b"k2"));
    assert_eq!(store.used_bytes(), 0);

    let sanitized = sanitize_response_headers(vec![
        ("Content-Type".into(), "application/json".into()),
        ("Set-Cookie".into(), "a=b".into()),
        ("X-Pipe-Internal".into(), "spoof".into()),
        ("X-Custom".into(), "ok".into()),
        ("X-Bad".into(), "line1\r\nX-Injected: 1".into()),
    ]);
    assert_eq!(
        sanitized,
        vec![
            ("content-type".into(), "application/json".into()),
            ("x-custom".into(), "ok".into()),
        ]
    );
}

#[test]
fn crypto_syscalls_sha256_blake3_ed25519() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let msg = b"pipe-sbpf-crypto";
    let sig = sk.sign(msg).to_bytes();

    let mut ro = Vec::new();
    ro.extend_from_slice(&pk); // 0..32
    ro.extend_from_slice(&sig); // 32..96
    ro.extend_from_slice(msg); // 96..112

    let sha_fn = hash_symbol_name(b"pipe_sha256") as i32;
    let b3_fn = hash_symbol_name(b"pipe_blake3") as i32;
    let ed_fn = hash_symbol_name(b"pipe_ed25519_verify") as i32;
    let set_out = hash_symbol_name(b"pipe_set_output") as i32;

    // Write sha256 to [r10-64..r10-32], blake3 to [r10-32..r10], return ed25519 result.
    let code = emit_code(&[
        // r6 = r10 - 64
        insn(ebpf::MOV64_REG, 6, 10, 0, 0),
        insn(ebpf::ADD64_IMM, 6, 0, 0, -64),
        insn(ebpf::MOV64_IMM, 1, 0, 0, 96),
        insn(ebpf::MOV64_IMM, 2, 0, 0, msg.len() as i32),
        insn(ebpf::MOV64_REG, 3, 6, 0, 0),
        insn(ebpf::CALL_IMM, 0, 0, 0, sha_fn),
        // blake3
        insn(ebpf::MOV64_IMM, 1, 0, 0, 96),
        insn(ebpf::MOV64_IMM, 2, 0, 0, msg.len() as i32),
        insn(ebpf::MOV64_REG, 3, 6, 0, 0),
        insn(ebpf::ADD64_IMM, 3, 0, 0, 32),
        insn(ebpf::CALL_IMM, 0, 0, 0, b3_fn),
        // set_output(r6, 64)
        insn(ebpf::MOV64_REG, 1, 6, 0, 0),
        insn(ebpf::MOV64_IMM, 2, 0, 0, 64),
        insn(ebpf::CALL_IMM, 0, 0, 0, set_out),
        // ed25519_verify(0, 32, 96, len)
        insn(ebpf::MOV64_IMM, 1, 0, 0, 0),
        insn(ebpf::MOV64_IMM, 2, 0, 0, 32),
        insn(ebpf::MOV64_IMM, 3, 0, 0, 96),
        insn(ebpf::MOV64_IMM, 4, 0, 0, msg.len() as i32),
        insn(ebpf::CALL_IMM, 0, 0, 0, ed_fn),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let elf = build_sbpfv3_elf(&ro, &code);
    let rt = SbpfRuntime::new(NodeSbpfBudget::default()).unwrap();
    let sha = rt.load_module(&elf).unwrap();
    let res = rt
        .execute_http_sync(
            &sha,
            "t1:crypto",
            &[],
            &HttpInputMeta::default(),
            &[],
            &SbpfLimits::for_http(100_000, 0, false),
        )
        .unwrap();
    assert_eq!(res.return_code, 0);
    let expected_sha = Sha256::digest(msg);
    let expected_b3 = blake3::hash(msg);
    assert_eq!(&res.output.body[..32], &expected_sha[..]);
    assert_eq!(&res.output.body[32..64], expected_b3.as_bytes());
}

#[tokio::test]
async fn lazy_loader_fetches_verifies_and_caches_elf() {
    let code = emit_code(&[
        insn(ebpf::MOV64_IMM, 0, 0, 0, 0),
        insn(ebpf::EXIT, 0, 0, 0, 0),
    ]);
    let elf = build_sbpfv3_elf(&[], &code);
    let digest = hex::encode(Sha256::digest(&elf));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/internal/solana/programs/blob/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(elf.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let rt = Arc::new(SbpfRuntime::new(NodeSbpfBudget::default()).unwrap());
    let mut opts = LazyElfLoaderOptions::new(
        server.uri(),
        tmp.path().to_path_buf(),
        Arc::new(SigningKey::from_bytes(&[9u8; 32])),
    );
    opts.allow_loopback = true;
    let loader = LazyElfLoader::new(opts, rt.clone()).unwrap();

    loader.ensure_loaded(&digest).await.unwrap();
    assert!(rt.has_module(&digest));
    // Second call hits RAM cache, zero additional HTTP requests.
    loader.ensure_loaded(&digest).await.unwrap();

    // Tampered blob must be rejected.
    let bad_digest = "a".repeat(64);
    Mock::given(method("GET"))
        .and(path(format!("/internal/solana/programs/blob/{bad_digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(elf))
        .mount(&server)
        .await;
    let err = loader.ensure_loaded(&bad_digest).await.unwrap_err();
    assert!(matches!(err, SbpfError::Sha256Mismatch { .. }));

    // Sanity check input encoder is accessible.
    let enc = encode_http_input(&[], &HttpInputMeta::default(), b"hi", 0).unwrap();
    assert!(enc.len() >= 40);
}
