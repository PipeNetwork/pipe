package pipegrpc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	StreamPopSigningDomain         = "pipe-solana-stream-pop-v1\n"
	StreamReceiptSigningDomain     = "pipe-edge-stream-receipt-v1\n"
	StreamFrameSigningDomain       = "pipe-edge-stream-frame-v1\n"
	StreamSlotSummarySigningDomain = "pipe-edge-stream-slot-v1\n"
)

// EphemeralClientIdentity holds an in-memory Ed25519 keypair and self-signed TLS 1.3 mTLS cert.
type EphemeralClientIdentity struct {
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	PubkeyHex  string
	TLSCert    tls.Certificate
}

func GenerateEphemeralIdentity() (*EphemeralClientIdentity, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return IdentityFromSeed(seed)
}

func IdentityFromSeed(seed []byte) (*EphemeralClientIdentity, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("Ed25519 seed must be 32 bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "pipe-client"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create ephemeral mTLS cert: %w", err)
	}
	return &EphemeralClientIdentity{
		PrivateKey: priv,
		PublicKey:  pub,
		PubkeyHex:  hex.EncodeToString(pub),
		TLSCert: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		},
	}, nil
}

func StreamPopSigningMessage(clientPubkeyHex string, tsUnix int64) string {
	return fmt.Sprintf("%s%s\n%d", StreamPopSigningDomain, strings.ToLower(clientPubkeyHex), tsUnix)
}

func (id *EphemeralClientIdentity) SignPop(tsUnix int64) string {
	msg := StreamPopSigningMessage(id.PubkeyHex, tsUnix)
	return hex.EncodeToString(ed25519.Sign(id.PrivateKey, []byte(msg)))
}

func StreamReceiptSigningMessage(
	sessionID, nodePubkey, feedID string,
	seqHighWater, framesReceived, bytesReceived uint64,
	tsMs int64,
) string {
	return fmt.Sprintf(
		"%s%s\n%s\n%s\n%d\n%d\n%d\n%d",
		StreamReceiptSigningDomain,
		sessionID,
		strings.ToLower(strings.TrimSpace(nodePubkey)),
		feedID,
		seqHighWater,
		framesReceived,
		bytesReceived,
		tsMs,
	)
}

func (id *EphemeralClientIdentity) SignDeliveryReceipt(
	sessionID, nodePubkey, feedID string,
	seqHighWater, framesReceived, bytesReceived uint64,
	tsMs int64,
) *DeliveryReceiptMsg {
	nodeNorm := strings.ToLower(strings.TrimSpace(nodePubkey))
	msg := StreamReceiptSigningMessage(sessionID, nodeNorm, feedID, seqHighWater, framesReceived, bytesReceived, tsMs)
	sig := ed25519.Sign(id.PrivateKey, []byte(msg))
	return &DeliveryReceiptMsg{
		SessionID:      sessionID,
		NodePubkey:     nodeNorm,
		FeedID:         feedID,
		SeqHighWater:   seqHighWater,
		FramesReceived: framesReceived,
		BytesReceived:  bytesReceived,
		TsMs:           tsMs,
		ClientSig:      sig,
	}
}

func StreamFrameSigningBytes(
	feedID string,
	slot, seqNo uint64,
	originTsMs int64,
	payloadKind uint32,
	payload []byte,
) []byte {
	h := sha256.Sum256(payload)
	out := make([]byte, 0, len(StreamFrameSigningDomain)+len(feedID)+1+28+32)
	out = append(out, StreamFrameSigningDomain...)
	out = append(out, feedID...)
	out = append(out, '\n')
	var meta [28]byte
	binary.BigEndian.PutUint64(meta[0:8], slot)
	binary.BigEndian.PutUint64(meta[8:16], seqNo)
	binary.BigEndian.PutUint64(meta[16:24], uint64(originTsMs))
	binary.BigEndian.PutUint32(meta[24:28], payloadKind)
	out = append(out, meta[:]...)
	out = append(out, h[:]...)
	return out
}

func StreamSlotSummarySigningBytes(
	feedID string,
	slot, lastSeqNo uint64,
	totalItems uint32,
	itemsRoot []byte,
) ([]byte, error) {
	if len(itemsRoot) != 32 {
		return nil, errors.New("itemsRoot must be 32 bytes")
	}
	out := make([]byte, 0, len(StreamSlotSummarySigningDomain)+len(feedID)+1+20+32)
	out = append(out, StreamSlotSummarySigningDomain...)
	out = append(out, feedID...)
	out = append(out, '\n')
	var meta [20]byte
	binary.BigEndian.PutUint64(meta[0:8], slot)
	binary.BigEndian.PutUint64(meta[8:16], lastSeqNo)
	binary.BigEndian.PutUint32(meta[16:20], totalItems)
	out = append(out, meta[:]...)
	out = append(out, itemsRoot...)
	return out, nil
}

func VerifySignedFrameOriginSig(frame *SignedFrame, trustedOrigins map[string]struct{}) error {
	pkNorm := strings.ToLower(strings.TrimSpace(frame.OriginPubkey))
	if len(trustedOrigins) > 0 {
		if _, ok := trustedOrigins[pkNorm]; !ok {
			return fmt.Errorf("untrusted origin_pubkey %q", pkNorm)
		}
	}
	pk, err := hex.DecodeString(pkNorm)
	if err != nil || len(pk) != ed25519.PublicKeySize {
		return errors.New("invalid SignedFrame origin_pubkey")
	}
	if len(frame.OriginSig) != ed25519.SignatureSize {
		return errors.New("SignedFrame origin_sig must be 64 bytes")
	}
	msg := StreamFrameSigningBytes(
		frame.FeedID, frame.Slot, frame.SeqNo, frame.OriginTsMs, frame.PayloadKind, frame.Payload,
	)
	if !ed25519.Verify(ed25519.PublicKey(pk), msg, frame.OriginSig) {
		return errors.New("SignedFrame Ed25519 origin_sig verification failed")
	}
	return nil
}

func VerifySlotSummaryOriginSig(summary *SlotSummary, trustedOrigins map[string]struct{}) error {
	pkNorm := strings.ToLower(strings.TrimSpace(summary.OriginPubkey))
	if len(trustedOrigins) > 0 {
		if _, ok := trustedOrigins[pkNorm]; !ok {
			return fmt.Errorf("untrusted SlotSummary origin_pubkey %q", pkNorm)
		}
	}
	pk, err := hex.DecodeString(pkNorm)
	if err != nil || len(pk) != ed25519.PublicKeySize {
		return errors.New("invalid SlotSummary origin_pubkey")
	}
	if len(summary.OriginSig) != ed25519.SignatureSize {
		return errors.New("SlotSummary origin_sig must be 64 bytes")
	}
	msg, err := StreamSlotSummarySigningBytes(
		summary.FeedID, summary.Slot, summary.LastSeqNo, summary.TotalItems, summary.ItemsRoot,
	)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pk), msg, summary.OriginSig) {
		return errors.New("SlotSummary Ed25519 origin_sig verification failed")
	}
	return nil
}

func VerifySolanaShredSignature(shredBytes []byte, leaderPubkey ed25519.PublicKey) error {
	if len(shredBytes) <= ed25519.SignatureSize {
		return errors.New("Solana shred payload too short (< 65 bytes)")
	}
	if len(leaderPubkey) != ed25519.PublicKeySize {
		return errors.New("leader pubkey must be 32 bytes")
	}
	if !ed25519.Verify(leaderPubkey, shredBytes[64:], shredBytes[:64]) {
		return errors.New("Solana shred leader Ed25519 signature invalid")
	}
	return nil
}

// BuildPinnedNodeTLSConfig builds a mutual TLS 1.3 (`h2`) config pinning the Pipe Edge node's
// exact 32-byte Ed25519 leaf SPKI (`expectedNodePubkeyHex`).
func (id *EphemeralClientIdentity) BuildPinnedNodeTLSConfig(expectedNodePubkeyHex string) (*tls.Config, error) {
	expectedPk, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(expectedNodePubkeyHex)))
	if err != nil || len(expectedPk) != ed25519.PublicKeySize {
		return nil, errors.New("invalid expected node Ed25519 pubkey hex")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
		Certificates:       []tls.Certificate{id.TLSCert},
		InsecureSkipVerify: true, // Strictly verified by exact Ed25519 SPKI pin in VerifyPeerCertificate!
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("edge node presented no TLS certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse edge node leaf cert: %w", err)
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || !bytes.Equal(pub, expectedPk) {
				return errors.New("edge node Ed25519 SPKI pin mismatch (possible MITM)")
			}
			return nil
		},
	}, nil
}
