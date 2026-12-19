//! Shared post-quantum hybrid, 256-bit-only `rustls` `CryptoProvider` for Pipe.
//!
//! Mirrors Lattice's `lattice-tls` security posture bit-for-bit:
//! - Backed by `aws-lc-rs` instead of `ring`.
//! - Strictly prefers post-quantum hybrid key exchange (`X25519MLKEM768`, then
//!   `SECP256R1MLKEM768`) before classical ECDHE fallbacks (`X25519`, `SECP256R1`,
//!   `SECP384R1`) for peers that have not yet enabled ML-KEM.
//! - Disables all 128-bit symmetric cipher suites (`TLS13_AES_128_GCM_SHA256`,
//!   `TLS_ECDHE_*_AES_128_GCM_SHA256`), negotiating only 256-bit AEAD suites
//!   (`AES-256-GCM` and `ChaCha20-Poly1305`) for post-quantum Grover resistance.

use crate::mldsa::PqError;
use ::aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;

/// Returns true when strict post-quantum-only TLS 1.3 transport enforcement is requested
/// (`PIPE_TLS_REQUIRE_PQ=1`), disabling all classical ECDHE groups and TLS 1.2 suites.
pub fn strict_pq_tls_enabled() -> bool {
    matches!(
        std::env::var("PIPE_TLS_REQUIRE_PQ")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Returns a strict TLS 1.3 post-quantum-only `CryptoProvider` backed by `aws-lc-rs`:
/// - Key exchange: `X25519MLKEM768` and `SECP256R1MLKEM768` ONLY (zero classical ECDHE fallback).
/// - Cipher suites: `TLS13_AES_256_GCM_SHA384` and `TLS13_CHACHA20_POLY1305_SHA256` ONLY
///   (zero TLS 1.2, zero RSA/ECDHE classical suites, zero AES-128).
pub fn strict_pq_provider() -> CryptoProvider {
    let mut base = aws_lc_rs::default_provider();
    base.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ];
    base.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    base
}

/// Returns `Arc<CryptoProvider>` for strict TLS 1.3 + ML-KEM-only connections.
pub fn arc_strict_pq_provider() -> Arc<CryptoProvider> {
    Arc::new(strict_pq_provider())
}

/// Returns a `rustls` `CryptoProvider` backed by `aws-lc-rs` with
/// `X25519MLKEM768` preferred first and all `AES-128` cipher suites removed.
/// When `PIPE_TLS_REQUIRE_PQ=1` is set, delegates to [`strict_pq_provider`] (zero classical
/// ECDHE or TLS 1.2 fallback).
pub fn provider() -> CryptoProvider {
    if strict_pq_tls_enabled() {
        return strict_pq_provider();
    }
    let mut base = aws_lc_rs::default_provider();
    base.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP256R1MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    base.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    base
}

/// Returns `Arc<CryptoProvider>` configured with post-quantum hybrid KEM and
/// 256-bit-only cipher suites.
pub fn arc_provider() -> Arc<CryptoProvider> {
    Arc::new(provider())
}

/// Idempotently installs the post-quantum hybrid, 256-bit-only provider as the
/// process-wide `rustls` default (used by `reqwest`, `tokio-rustls`, and all
/// `ClientConfig::builder()` / `ServerConfig::builder()` callers).
pub fn install_default() {
    let _ = provider().install_default();
}

/// Minimal RFC 5280 + RFC 8410 Ed25519 X.509 v3 DER helpers shared between zero-config
/// node-bound PQ TLS (`pipe-edge`) and live PQ TLS handshake tests.
pub(crate) mod x509_ed25519 {
    use super::*;

    pub(crate) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 6);
        out.push(tag);
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xFFFF {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        } else if len <= 0xFF_FFFF {
            out.push(0x83);
            out.push((len >> 16) as u8);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        } else {
            out.push(0x84);
            out.push(((len >> 24) & 0xFF) as u8);
            out.push(((len >> 16) & 0xFF) as u8);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    pub(crate) fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    pub(crate) fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0x00); // 0 unused bits
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    pub(crate) fn der_cn_name(cn: &str) -> Vec<u8> {
        let oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = der_tlv(0x0C, cn.as_bytes());
        let atv = der_seq(&[&oid, &val]);
        let rdn = der_tlv(0x31, &atv);
        der_seq(&[&rdn])
    }

    pub(crate) fn der_extension(oid_bytes: &[u8], critical: bool, extn_value: &[u8]) -> Vec<u8> {
        let oid = der_tlv(0x06, oid_bytes);
        let val = der_tlv(0x04, extn_value);
        if critical {
            let crit = der_tlv(0x01, &[0xFF]);
            der_seq(&[&oid, &crit, &val])
        } else {
            der_seq(&[&oid, &val])
        }
    }

    pub(crate) fn ed25519_alg_id() -> Vec<u8> {
        // RFC 8410 Ed25519 OID 1.3.101.112 = 2B 65 70 (no parameters)
        let oid = der_tlv(0x06, &[0x2B, 0x65, 0x70]);
        der_seq(&[&oid])
    }

    /// Encode a raw 32-byte Ed25519 seed as an RFC 8410 §7 PKCS#8 v1 DER document (48 bytes).
    pub(crate) fn ed25519_seed_to_pkcs8_v1_der(seed: &[u8; 32]) -> Vec<u8> {
        const PREFIX: [u8; 16] = [
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&PREFIX);
        out.extend_from_slice(seed);
        out
    }

    pub(crate) fn build_ed25519_x509(
        serial: &[u8],
        issuer_cn: &str,
        subject_cn: &str,
        subject_pub: &[u8],
        extensions: &[Vec<u8>],
        issuer_key: &Ed25519KeyPair,
    ) -> CertificateDer<'static> {
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
        let serial_der = der_tlv(0x02, serial);
        let sig_alg = ed25519_alg_id();
        let issuer = der_cn_name(issuer_cn);
        let not_before = der_tlv(0x17, b"240101000000Z");
        let not_after = der_tlv(0x17, b"490101000000Z");
        let validity = der_seq(&[&not_before, &not_after]);
        let subject = der_cn_name(subject_cn);
        let spki = der_seq(&[&sig_alg, &der_bit_string(subject_pub)]);

        let ext_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
        let exts_explicit = der_tlv(0xA3, &der_seq(&ext_refs));

        let tbs = der_seq(&[
            &version,
            &serial_der,
            &sig_alg,
            &issuer,
            &validity,
            &subject,
            &spki,
            &exts_explicit,
        ]);
        let sig = issuer_key.sign(&tbs);
        let cert = der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.as_ref())]);
        CertificateDer::from(cert)
    }
}

/// Deterministically generate a self-signed Ed25519 X.509 v3 server certificate bound to a Pipe
/// node's 32-byte Ed25519 identity seed (`node-key.ed25519`), enabling zero-config PQ TLS 1.3
/// (`X25519MLKEM768` + `AES-256-GCM`) on community `pipe-edge` nodes without CA/DNS setup.
///
/// The certificate's SubjectPublicKeyInfo contains the exact raw 32-byte `node_pubkey` so regional
/// gateways and active probes can cryptographically pin the TLS leaf to the node's identity.
pub fn generate_node_self_signed_tls_cert(
    node_ed25519_seed: &[u8; 32],
    san_dns: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), PqError> {
    use x509_ed25519::*;

    let pkcs8 = ed25519_seed_to_pkcs8_v1_der(node_ed25519_seed);
    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8).map_err(|_| {
        PqError::InvalidSignature("invalid Ed25519 node seed for PQ TLS cert".into())
    })?;
    let pub_bytes = kp.public_key().as_ref();
    let pub_hex = hex::encode(pub_bytes);

    // Positive 8-byte serial derived from the public key prefix (clear MSB to guarantee positive DER INTEGER)
    let mut serial = [0u8; 8];
    serial.copy_from_slice(&pub_bytes[..8]);
    serial[0] &= 0x7F;
    if serial[0] == 0 {
        serial[0] = 0x01;
    }

    let bc_ee = der_seq(&[]);
    let ku_ee = der_tlv(0x03, &[0x07, 0x80]); // digitalSignature
    let eku = der_seq(&[&der_tlv(
        0x06,
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
    )]);
    let san_localhost = der_tlv(0x82, b"localhost");
    let san_ip4 = der_tlv(0x87, &[127, 0, 0, 1]);
    let san_ip6 = der_tlv(0x87, &std::net::Ipv6Addr::LOCALHOST.octets());
    let mut san_entries: Vec<Vec<u8>> = Vec::with_capacity(4);
    let trimmed_san = san_dns.trim();
    if !trimmed_san.is_empty() && !trimmed_san.eq_ignore_ascii_case("localhost") {
        let ip_candidate = trimmed_san
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed_san);
        if let Ok(ip) = ip_candidate.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) if v4 != std::net::Ipv4Addr::LOCALHOST => {
                    san_entries.push(der_tlv(0x87, &v4.octets()));
                }
                std::net::IpAddr::V6(v6) if v6 != std::net::Ipv6Addr::LOCALHOST => {
                    san_entries.push(der_tlv(0x87, &v6.octets()));
                }
                _ => {}
            }
        } else {
            san_entries.push(der_tlv(0x82, trimmed_san.as_bytes()));
        }
    }
    san_entries.push(san_localhost);
    san_entries.push(san_ip4);
    san_entries.push(san_ip6);
    let san_refs: Vec<&[u8]> = san_entries.iter().map(Vec::as_slice).collect();
    let san = der_seq(&san_refs);
    let exts = vec![
        der_extension(&[0x55, 0x1D, 0x13], true, &bc_ee),
        der_extension(&[0x55, 0x1D, 0x0F], true, &ku_ee),
        der_extension(&[0x55, 0x1D, 0x25], false, &eku),
        der_extension(&[0x55, 0x1D, 0x11], false, &san),
    ];
    let cn = format!("pipe-node-{}", &pub_hex[..16]);
    let cert = build_ed25519_x509(&serial, &cn, &cn, pub_bytes, &exts, &kp);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8));
    Ok((vec![cert], key))
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Parse a single strict ASN.1 DER TLV `(tag, full_tlv, value, remainder)`.
/// Rejects indefinite lengths, >4-byte lengths, non-minimal long lengths, and truncated values.
fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let len_bytes = input.get(2..2 + num_octets)?;
        if len_bytes[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return None;
        }
        (2 + num_octets, len)
    };
    let end = header_len.checked_add(value_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[header_len..end], &input[end..]))
}

/// Extract the raw 32-byte Ed25519 public key strictly from `TBSCertificate.subjectPublicKeyInfo`
/// of a DER-encoded X.509 certificate (RFC 5280 / RFC 8410).
///
/// SECURITY: Never uses a raw substring scan over `cert_der`, preventing MitM attacks that plant
/// a victim's SPKI bytes inside `issuer`/`subject` (which precede `subjectPublicKeyInfo` in DER).
pub fn extract_ed25519_spki_pubkey(cert_der: &[u8]) -> Option<[u8; 32]> {
    // RFC 8410 Ed25519 SPKI fixed prefix (12 bytes + 32-byte pubkey = 44-byte SEQUENCE):
    // 30 2A 30 05 06 03 2B 65 70 03 21 00 <32-byte pubkey>
    const SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let (cert_tag, _, cert_val, trailing) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !trailing.is_empty() {
        return None;
    }
    let (tbs_tag, _, mut tbs, after_tbs) = read_der_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Validate outer Certificate structure: signatureAlgorithm (SEQUENCE 0x30),
    // signatureValue (BIT STRING 0x03 with 0 unused bits), and empty remainder.
    let (sig_alg_tag, _, _, after_sig_alg) = read_der_tlv(after_tbs)?;
    if sig_alg_tag != 0x30 {
        return None;
    }
    let (sig_val_tag, _, sig_val, after_sig_val) = read_der_tlv(after_sig_alg)?;
    if sig_val_tag != 0x03 || sig_val.first() != Some(&0x00) || !after_sig_val.is_empty() {
        return None;
    }
    // Optional explicit [0] version (v2/v3)
    if tbs.first() == Some(&0xA0) {
        let (_, _, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber (INTEGER 0x02), signature (SEQUENCE 0x30), issuer (0x30), validity (0x30), subject (0x30)
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, _, rest) = read_der_tlv(tbs)?;
        if tag != expected_tag {
            return None;
        }
        tbs = rest;
    }
    // subjectPublicKeyInfo (SEQUENCE 0x30)
    let (spki_tag, spki_tlv, _, _) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 || spki_tlv.len() != 44 || !spki_tlv.starts_with(&SPKI_PREFIX) {
        return None;
    }
    spki_tlv[12..44].try_into().ok()
}

#[cfg(any(test, feature = "test-certs"))]
pub mod test_certs {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    /// Ephemeral Ed25519 CA + server certificate bundle for live PQ TLS 1.3 tests
    /// (valid for `DNS:localhost` and `IP:127.0.0.1`, 2024–2049).
    pub struct TestTlsBundle {
        pub ca_cert_der: CertificateDer<'static>,
        pub server_cert_der: CertificateDer<'static>,
        pub server_key_pkcs8: Vec<u8>,
    }

    impl TestTlsBundle {
        pub fn server_cert_chain(&self) -> Vec<CertificateDer<'static>> {
            vec![self.server_cert_der.clone(), self.ca_cert_der.clone()]
        }

        pub fn server_private_key(&self) -> PrivateKeyDer<'static> {
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key_pkcs8.clone()))
        }

        pub fn root_cert_store(&self) -> rustls::RootCertStore {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(self.ca_cert_der.clone())
                .expect("valid ephemeral test CA cert");
            roots
        }

        pub fn server_chain_pem(&self) -> String {
            format!(
                "{}{}",
                encode_pem("CERTIFICATE", self.server_cert_der.as_ref()),
                encode_pem("CERTIFICATE", self.ca_cert_der.as_ref())
            )
        }

        pub fn server_key_pem(&self) -> String {
            encode_pem("PRIVATE KEY", &self.server_key_pkcs8)
        }
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 5);
        out.push(tag);
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0x00); // 0 unused bits
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn der_cn_name(cn: &str) -> Vec<u8> {
        // OID 2.5.4.3 (commonName) = 55 04 03
        let oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = der_tlv(0x0C, cn.as_bytes());
        let atv = der_seq(&[&oid, &val]);
        let rdn = der_tlv(0x31, &atv);
        der_seq(&[&rdn])
    }

    fn der_extension(oid_bytes: &[u8], critical: bool, extn_value: &[u8]) -> Vec<u8> {
        let oid = der_tlv(0x06, oid_bytes);
        let val = der_tlv(0x04, extn_value);
        if critical {
            let crit = der_tlv(0x01, &[0xFF]);
            der_seq(&[&oid, &crit, &val])
        } else {
            der_seq(&[&oid, &val])
        }
    }

    fn ed25519_alg_id() -> Vec<u8> {
        // RFC 8410 Ed25519 OID 1.3.101.112 = 2B 65 70 (no parameters)
        let oid = der_tlv(0x06, &[0x2B, 0x65, 0x70]);
        der_seq(&[&oid])
    }

    fn build_ed25519_x509(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_pub: &[u8],
        extensions: &[Vec<u8>],
        issuer_key: &Ed25519KeyPair,
    ) -> CertificateDer<'static> {
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
        let serial_der = der_tlv(0x02, &[serial]);
        let sig_alg = ed25519_alg_id();
        let issuer = der_cn_name(issuer_cn);
        let not_before = der_tlv(0x17, b"240101000000Z");
        let not_after = der_tlv(0x17, b"490101000000Z");
        let validity = der_seq(&[&not_before, &not_after]);
        let subject = der_cn_name(subject_cn);
        let spki = der_seq(&[&sig_alg, &der_bit_string(subject_pub)]);

        let ext_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
        let exts_explicit = der_tlv(0xA3, &der_seq(&ext_refs));

        let tbs = der_seq(&[
            &version,
            &serial_der,
            &sig_alg,
            &issuer,
            &validity,
            &subject,
            &spki,
            &exts_explicit,
        ]);
        let sig = issuer_key.sign(&tbs);
        let cert = der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.as_ref())]);
        CertificateDer::from(cert)
    }

    /// Generate an ephemeral 2-cert Ed25519 chain (CA + `localhost`/`127.0.0.1` server leaf)
    /// purely in memory using `aws-lc-rs`.
    pub fn generate_test_tls_bundle() -> TestTlsBundle {
        let rng = SystemRandom::new();
        let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate CA Ed25519 key");
        let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).expect("parse CA key");

        let srv_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate server Ed25519 key");
        let srv_kp = Ed25519KeyPair::from_pkcs8(srv_pkcs8.as_ref()).expect("parse server key");

        // CA extensions: basicConstraints(cA=true, critical) + keyUsage(keyCertSign=bit 5, critical)
        let bc_ca = der_seq(&[&der_tlv(0x01, &[0xFF])]);
        let ku_ca = der_tlv(0x03, &[0x02, 0x04]); // 2 unused bits, bit 5 (0x04) = keyCertSign
        let ca_exts = vec![
            der_extension(&[0x55, 0x1D, 0x13], true, &bc_ca),
            der_extension(&[0x55, 0x1D, 0x0F], true, &ku_ca),
        ];
        let ca_cert_der = build_ed25519_x509(
            1,
            "Pipe PQ Test CA",
            "Pipe PQ Test CA",
            ca_kp.public_key().as_ref(),
            &ca_exts,
            &ca_kp,
        );

        // Server leaf extensions: basicConstraints(cA=false) + keyUsage(digitalSignature=bit 0)
        // + extKeyUsage(id-kp-serverAuth 1.3.6.1.5.5.7.3.1) + SAN(DNS:localhost, IP:127.0.0.1)
        let bc_ee = der_seq(&[]);
        let ku_ee = der_tlv(0x03, &[0x07, 0x80]); // bit 0 = digitalSignature
        let eku = der_seq(&[&der_tlv(
            0x06,
            &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
        )]);
        let san_dns = der_tlv(0x82, b"localhost");
        let san_ip = der_tlv(0x87, &[127, 0, 0, 1]);
        let san = der_seq(&[&san_dns, &san_ip]);
        let leaf_exts = vec![
            der_extension(&[0x55, 0x1D, 0x13], true, &bc_ee),
            der_extension(&[0x55, 0x1D, 0x0F], true, &ku_ee),
            der_extension(&[0x55, 0x1D, 0x25], false, &eku),
            der_extension(&[0x55, 0x1D, 0x11], false, &san),
        ];
        let server_cert_der = build_ed25519_x509(
            2,
            "Pipe PQ Test CA",
            "localhost",
            srv_kp.public_key().as_ref(),
            &leaf_exts,
            &ca_kp,
        );

        TestTlsBundle {
            ca_cert_der,
            server_cert_der,
            server_key_pkcs8: srv_pkcs8.as_ref().to_vec(),
        }
    }

    fn encode_pem(label: &str, der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
        for chunk in der.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            b64.push(TABLE[(b0 >> 2) as usize] as char);
            b64.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                b64.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                b64.push('=');
            }
            if chunk.len() > 2 {
                b64.push(TABLE[(b2 & 0x3F) as usize] as char);
            } else {
                b64.push('=');
            }
        }
        let mut pem = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str(&format!("-----END {label}-----\n"));
        pem
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{
        CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, ServerConfig,
        ServerConnection,
    };
    use std::io::{Read, Write};

    #[test]
    fn provider_prefers_mlkem_hybrid_and_forbids_aes_128() {
        let p = provider();
        assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(p.kx_groups[1].name(), NamedGroup::secp256r1MLKEM768);
        for suite in &p.cipher_suites {
            let name = format!("{:?}", suite.suite());
            assert!(
                !name.contains("AES_128"),
                "AES-128 cipher suite must be disabled: {name}"
            );
        }
        assert!(p
            .cipher_suites
            .iter()
            .any(|s| s.suite() == CipherSuite::TLS13_AES_256_GCM_SHA384));
        assert!(p
            .cipher_suites
            .iter()
            .any(|s| s.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
    }

    #[test]
    fn install_default_is_idempotent() {
        install_default();
        install_default();
        let installed = CryptoProvider::get_default().expect("default provider installed");
        assert_eq!(installed.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

    fn drive_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        let mut buf = Vec::new();
        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            if client.wants_write() {
                client.write_tls(&mut buf).unwrap();
                let mut slice = buf.as_slice();
                server.read_tls(&mut slice).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            if server.wants_write() {
                server.write_tls(&mut buf).unwrap();
                let mut slice = buf.as_slice();
                client.read_tls(&mut slice).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
    }

    #[test]
    fn live_tls13_handshake_negotiates_x25519mlkem768_and_aes256gcm() {
        let bundle = test_certs::generate_test_tls_bundle();
        let server_cfg = ServerConfig::builder_with_provider(arc_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(bundle.server_cert_chain(), bundle.server_private_key())
            .unwrap();
        let client_cfg = ClientConfig::builder_with_provider(arc_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(bundle.root_cert_store())
            .with_no_client_auth();

        let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();

        drive_handshake(&mut client, &mut server);

        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .expect("negotiated kx group")
                .name(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            client
                .negotiated_cipher_suite()
                .expect("negotiated cipher suite")
                .suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .expect("server kx group")
                .name(),
            NamedGroup::X25519MLKEM768
        );

        // Verify encrypted application data round-trip across the PQ TLS session
        let msg = b"pipe-pq-x25519mlkem768-ok";
        client.writer().write_all(msg).unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let mut wire_slice = wire.as_slice();
        server.read_tls(&mut wire_slice).unwrap();
        server.process_new_packets().unwrap();
        let mut recv = vec![0u8; msg.len()];
        server.reader().read_exact(&mut recv).unwrap();
        assert_eq!(recv, msg);
    }

    #[test]
    fn pq_server_rejects_aes_128_only_client() {
        let bundle = test_certs::generate_test_tls_bundle();
        let server_cfg = ServerConfig::builder_with_provider(arc_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(bundle.server_cert_chain(), bundle.server_private_key())
            .unwrap();

        let mut aes128_only = aws_lc_rs::default_provider();
        aes128_only.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(aes128_only))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(bundle.root_cert_store())
            .with_no_client_auth();

        let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();

        let mut buf = Vec::new();
        client.write_tls(&mut buf).unwrap();
        let mut slice = buf.as_slice();
        server.read_tls(&mut slice).unwrap();
        let err = server
            .process_new_packets()
            .expect_err("AES-128-only client must be rejected by 256-bit PQ server");
        let msg = err.to_string();
        assert!(
            msg.contains("Cipher") || msg.contains("cipher") || msg.contains("Inappropriate"),
            "unexpected error for AES-128-only client: {msg}"
        );
    }

    #[test]
    fn strict_pq_provider_enforces_mlkem_and_rejects_classical_x25519_client() {
        let sp = strict_pq_provider();
        assert_eq!(sp.kx_groups.len(), 2);
        assert_eq!(sp.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(sp.kx_groups[1].name(), NamedGroup::secp256r1MLKEM768);
        assert_eq!(sp.cipher_suites.len(), 2);
        assert_eq!(
            sp.cipher_suites[0].suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            sp.cipher_suites[1].suite(),
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        );

        let bundle = test_certs::generate_test_tls_bundle();
        let server_cfg = ServerConfig::builder_with_provider(arc_strict_pq_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(bundle.server_cert_chain(), bundle.server_private_key())
            .unwrap();

        // 1. Classical X25519-only client MUST be rejected by strict PQ server
        let mut classical_only = aws_lc_rs::default_provider();
        classical_only.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        classical_only.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
        let classical_client_cfg = ClientConfig::builder_with_provider(Arc::new(classical_only))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(bundle.root_cert_store())
            .with_no_client_auth();
        let mut server = ServerConnection::new(Arc::new(server_cfg.clone())).unwrap();
        let mut classical_client = ClientConnection::new(
            Arc::new(classical_client_cfg),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut buf = Vec::new();
        classical_client.write_tls(&mut buf).unwrap();
        let mut slice = buf.as_slice();
        server.read_tls(&mut slice).unwrap();
        assert!(
            server.process_new_packets().is_err(),
            "classical X25519-only client must be rejected under strict ML-KEM mode"
        );

        // 2. Strict PQ client negotiates X25519MLKEM768 + TLS13_AES_256_GCM_SHA384 cleanly
        let pq_client_cfg = ClientConfig::builder_with_provider(arc_strict_pq_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(bundle.root_cert_store())
            .with_no_client_auth();
        let mut pq_server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
        let mut pq_client = ClientConnection::new(
            Arc::new(pq_client_cfg),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        drive_handshake(&mut pq_client, &mut pq_server);
        assert_eq!(
            pq_client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            pq_client.negotiated_cipher_suite().unwrap().suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384
        );
    }

    #[test]
    fn node_self_signed_tls_cert_binds_exact_ed25519_pubkey() {
        let seed = [0x3Au8; 32];
        let (certs, _key) = generate_node_self_signed_tls_cert(&seed, "edge.pipe.local").unwrap();
        assert_eq!(certs.len(), 1);
        let extracted = extract_ed25519_spki_pubkey(certs[0].as_ref()).expect("Ed25519 SPKI");
        let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(
            &x509_ed25519::ed25519_seed_to_pkcs8_v1_der(&seed),
        )
        .unwrap();
        assert_eq!(extracted.as_slice(), kp.public_key().as_ref());
    }

    #[test]
    fn extract_ed25519_spki_ignores_spoofed_spki_bytes_in_subject() {
        // Construct a valid Ed25519 X.509 cert whose subject CN embeds a VICTIM's exact 44-byte
        // RFC 8410 Ed25519 SPKI bytes while the actual `subjectPublicKeyInfo` holds the ATTACKER's
        // key. The strict DER parser MUST extract ONLY the real `subjectPublicKeyInfo` key.
        let victim_seed = [0x11u8; 32];
        let attacker_seed = [0x99u8; 32];
        let victim_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(
            &x509_ed25519::ed25519_seed_to_pkcs8_v1_der(&victim_seed),
        )
        .unwrap();
        let attacker_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(
            &x509_ed25519::ed25519_seed_to_pkcs8_v1_der(&attacker_seed),
        )
        .unwrap();

        let mut victim_spki = Vec::with_capacity(44);
        victim_spki.extend_from_slice(&[
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
        ]);
        victim_spki.extend_from_slice(victim_kp.public_key().as_ref());

        // Build DER cert with victim_spki embedded raw inside `subject` OCTET STRING TLV
        let der_tlv = |tag: u8, content: &[u8]| -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 0x80 {
                out.push(len as u8);
            } else if len <= 0xFF {
                out.push(0x81);
                out.push(len as u8);
            } else {
                out.push(0x82);
                out.push((len >> 8) as u8);
                out.push((len & 0xFF) as u8);
            }
            out.extend_from_slice(content);
            out
        };
        let der_seq = |parts: &[&[u8]]| -> Vec<u8> {
            let mut b = Vec::new();
            for p in parts {
                b.extend_from_slice(p);
            }
            der_tlv(0x30, &b)
        };
        let oid_ed = der_seq(&[&der_tlv(0x06, &[0x2B, 0x65, 0x70])]);
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let issuer = der_seq(&[&der_tlv(0x04, &victim_spki)]);
        let validity = der_seq(&[
            &der_tlv(0x17, b"240101000000Z"),
            &der_tlv(0x17, b"490101000000Z"),
        ]);
        let subject = der_seq(&[&der_tlv(0x04, &victim_spki)]);
        let mut att_bs = vec![0x00u8];
        att_bs.extend_from_slice(attacker_kp.public_key().as_ref());
        let attacker_spki = der_seq(&[&oid_ed, &der_tlv(0x03, &att_bs)]);
        let tbs = der_seq(&[
            &version,
            &serial,
            &oid_ed,
            &issuer,
            &validity,
            &subject,
            &attacker_spki,
        ]);
        let sig = attacker_kp.sign(&tbs);
        let mut sig_bs = vec![0x00u8];
        sig_bs.extend_from_slice(sig.as_ref());
        let cert_der = der_seq(&[&tbs, &oid_ed, &der_tlv(0x03, &sig_bs)]);

        let extracted = extract_ed25519_spki_pubkey(&cert_der).expect("valid attacker SPKI");
        assert_eq!(extracted.as_slice(), attacker_kp.public_key().as_ref());
        assert_ne!(extracted.as_slice(), victim_kp.public_key().as_ref());
        // Trailing junk after Certificate SEQUENCE must be rejected
        let mut with_junk = cert_der.clone();
        with_junk.push(0x00);
        assert!(extract_ed25519_spki_pubkey(&with_junk).is_none());
    }
}
