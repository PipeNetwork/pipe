//! Post-quantum TLS 1.3 (`X25519MLKEM768` + 256-bit AEAD via `pipe-pq`) peer wire transport
//! multiplexed on the exact same TCP listen port as standard plaintext BitTorrent via first-byte
//! peek (`0x16` = TLS ClientHello vs `0x13` = BitTorrent protocol handshake).
//!
//! Capabilities:
//! - Defeats ISP DPI throttling/blocking of plaintext BitTorrent handshakes between Pipe nodes
//!   with zero RC4 and zero weak 768-bit DH (standard MSE/PE is intentionally avoided).
//! - Remains 100% compatible with standard third-party BitTorrent clients (qBittorrent,
//!   libtorrent, Transmission) on the exact same port in `PeerEncryptionMode::Prefer`.
//! - Performs mutual Ed25519 certificate authentication (`pipe_pq::tls::generate_node_self_signed_tls_cert`
//!   and `extract_ed25519_spki_pubkey`) so private/team swarms (`PeerEncryptionMode::Require` with
//!   `allowed_peer_pubkeys`) cryptographically authenticate every peer before any BitTorrent
//!   handshake or model piece leaves the node.

use crate::error::{BtError, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const PIPE_BT_TLS_ALPN: &[u8] = b"pipe-bt/1";

/// Peer transport encryption policy for TCP BitTorrent peer connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerEncryptionMode {
    /// Default: try PQ TLS 1.3 first on outbound TCP, seamlessly falling back to plaintext for
    /// standard third-party BitTorrent clients; accept both PQ TLS 1.3 and plaintext inbound.
    #[default]
    Prefer,
    /// Outbound dials plaintext TCP/uTP directly (inbound still accepts PQ TLS 1.3 transparently).
    Plaintext,
    /// Strictly require PQ TLS 1.3 on all inbound and outbound peer sessions (reject plaintext TCP
    /// and unencrypted uTP). Required for private/team peer-allowlisted swarms.
    Require,
}

impl PeerEncryptionMode {
    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prefer" | "auto" => Ok(Self::Prefer),
            "plaintext" | "plain" | "none" | "off" => Ok(Self::Plaintext),
            "require" | "strict" | "tls" => Ok(Self::Require),
            other => Err(BtError::Protocol(format!(
                "invalid peer encryption mode '{other}' (expected prefer, plaintext, or require)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::Plaintext => "plaintext",
            Self::Require => "require",
        }
    }
}

/// Pre-built PQ TLS 1.3 acceptor + connector bound to a node's 32-byte Ed25519 identity key.
#[derive(Clone)]
pub struct PeerTlsMaterial {
    pub node_pubkey: [u8; 32],
    pub acceptor: TlsAcceptor,
    pub connector: TlsConnector,
}

impl PeerTlsMaterial {
    pub fn from_ed25519_seed(seed: &[u8; 32]) -> Result<Self> {
        let provider = pipe_pq::tls::arc_strict_pq_provider();
        let (certs, key) = pipe_pq::tls::generate_node_self_signed_tls_cert(seed, "localhost")
            .map_err(|e| BtError::Protocol(format!("generate peer PQ TLS cert: {e}")))?;
        let node_pubkey =
            pipe_pq::tls::extract_ed25519_spki_pubkey(certs[0].as_ref()).ok_or_else(|| {
                BtError::Protocol("failed extracting Ed25519 pubkey from peer cert".into())
            })?;

        let client_verifier = Arc::new(PeerEd25519ClientVerifier);
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| BtError::Protocol(format!("peer TLS server versions: {e}")))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(certs.clone(), key.clone_key())
            .map_err(|e| BtError::Protocol(format!("peer TLS server cert: {e}")))?;
        server_cfg.alpn_protocols = vec![PIPE_BT_TLS_ALPN.to_vec()];
        // Disable TLS 1.3 resumption tickets: every peer-to-peer connection performs a fresh
        // ML-KEM hybrid handshake and authenticates the remote Ed25519 leaf cert directly.
        server_cfg.send_tls13_tickets = 0;

        let server_verifier = Arc::new(PeerEd25519ServerVerifier);
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| BtError::Protocol(format!("peer TLS client versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(server_verifier)
            .with_client_auth_cert(certs, key)
            .map_err(|e| BtError::Protocol(format!("peer TLS client cert: {e}")))?;
        client_cfg.alpn_protocols = vec![PIPE_BT_TLS_ALPN.to_vec()];
        // Disable client-side session resumption so tickets/identity state can never leak or be
        // reused across distinct peers.
        client_cfg.resumption = rustls::client::Resumption::disabled();

        Ok(Self {
            node_pubkey,
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            connector: TlsConnector::from(Arc::new(client_cfg)),
        })
    }
}

/// Returns true iff the completed TLS 1.3 handshake negotiated a hybrid post-quantum ML-KEM key
/// exchange group (`X25519MLKEM768` or `secp256r1MLKEM768`), never classical ECDHE.
pub fn is_hybrid_pq_kx_group(kx: Option<&'static dyn rustls::crypto::SupportedKxGroup>) -> bool {
    matches!(
        kx.map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768 | rustls::NamedGroup::secp256r1MLKEM768)
    )
}

/// Extract the verified Ed25519 peer public key from a completed TLS 1.3 handshake's peer leaf cert.
pub fn peer_pubkey_from_certs(certs: Option<&[CertificateDer<'_>]>) -> Option<[u8; 32]> {
    let leaf = certs?.first()?;
    pipe_pq::tls::extract_ed25519_spki_pubkey(leaf.as_ref())
}

fn parse_strong_ed25519_key(bytes: &[u8; 32]) -> std::result::Result<VerifyingKey, String> {
    let vk = VerifyingKey::from_bytes(bytes)
        .map_err(|e| format!("not a valid Ed25519 curve point: {e}"))?;
    if vk.is_weak() {
        return Err("Ed25519 public key is a weak small-order torsion point".into());
    }
    Ok(vk)
}

/// Parse a list of 64-hex Ed25519 peer public keys into an allowlist set.
pub fn parse_allowed_peer_pubkeys(raw: &[String]) -> Result<HashSet<[u8; 32]>> {
    let mut out = HashSet::with_capacity(raw.len());
    for entry in raw {
        let clean = entry.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return Err(BtError::Protocol(
                "allowed peer Ed25519 pubkey must not be empty".into(),
            ));
        }
        let bytes = hex::decode(&clean).map_err(|e| {
            BtError::Protocol(format!(
                "invalid allowed peer Ed25519 pubkey '{entry}': {e}"
            ))
        })?;
        if bytes.len() != 32 {
            return Err(BtError::Protocol(format!(
                "allowed peer Ed25519 pubkey '{entry}' must be 64 hex chars (32 bytes)"
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        parse_strong_ed25519_key(&arr).map_err(|e| {
            BtError::Protocol(format!(
                "allowed peer Ed25519 pubkey '{entry}' rejected: {e}"
            ))
        })?;
        out.insert(arr);
    }
    Ok(out)
}

fn verify_tls13_ed25519_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> std::result::Result<HandshakeSignatureValid, TlsError> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(TlsError::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ));
    }
    let pk_bytes = pipe_pq::tls::extract_ed25519_spki_pubkey(cert.as_ref()).ok_or(
        TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding),
    )?;
    let vk = parse_strong_ed25519_key(&pk_bytes)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let sig_arr: [u8; 64] = dss
        .signature()
        .try_into()
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
    Ok(HandshakeSignatureValid::assertion())
}

#[derive(Debug)]
struct PeerEd25519ServerVerifier;

impl ServerCertVerifier for PeerEd25519ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let pk_bytes = pipe_pq::tls::extract_ed25519_spki_pubkey(end_entity.as_ref()).ok_or(
            TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        parse_strong_ed25519_key(&pk_bytes)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_ed25519_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
struct PeerEd25519ClientVerifier;

impl ClientCertVerifier for PeerEd25519ClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        let pk_bytes = pipe_pq::tls::extract_ed25519_spki_pubkey(end_entity.as_ref()).ok_or(
            TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        parse_strong_ed25519_key(&pk_bytes)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_ed25519_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn mutual_pq_tls13_peer_handshake_authenticates_both_node_pubkeys() {
        let srv_mat = PeerTlsMaterial::from_ed25519_seed(&[0x41u8; 32]).unwrap();
        let cli_mat = PeerTlsMaterial::from_ed25519_seed(&[0x42u8; 32]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acc = srv_mat.acceptor.clone();
        let expected_cli_pk = cli_mat.node_pubkey;
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acc.accept(tcp).await.unwrap();
            let cli_pk = peer_pubkey_from_certs(tls.get_ref().1.peer_certificates()).unwrap();
            assert_eq!(cli_pk, expected_cli_pk);
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(PIPE_BT_TLS_ALPN));
            assert!(is_hybrid_pq_kx_group(
                tls.get_ref().1.negotiated_key_exchange_group()
            ));
            let mut buf = [0u8; 5];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            tls.write_all(b"world").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::IpAddress(addr.ip().into());
        let mut tls = cli_mat.connector.connect(server_name, tcp).await.unwrap();
        assert!(is_hybrid_pq_kx_group(
            tls.get_ref().1.negotiated_key_exchange_group()
        ));
        let srv_pk = peer_pubkey_from_certs(tls.get_ref().1.peer_certificates()).unwrap();
        assert_eq!(srv_pk, srv_mat.node_pubkey);
        tls.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");
        srv_task.await.unwrap();
    }
}
