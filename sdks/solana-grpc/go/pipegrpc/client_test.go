package pipegrpc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type goldenVectors struct {
	OriginSeedHex         string `json:"origin_seed_hex"`
	OriginPubkey          string `json:"origin_pubkey"`
	ClientSeedHex         string `json:"client_seed_hex"`
	ClientPubkey          string `json:"client_pubkey"`
	PopTsUnix             int64  `json:"pop_ts_unix"`
	PopSigHex             string `json:"pop_sig_hex"`
	FeedID                string `json:"feed_id"`
	Slot                  uint64 `json:"slot"`
	SeqNo                 uint64 `json:"seq_no"`
	OriginTsMs            int64  `json:"origin_ts_ms"`
	PayloadKind           uint32 `json:"payload_kind"`
	PayloadUTF8           string `json:"payload_utf8"`
	Flags                 uint32 `json:"flags"`
	FrameSignBytesHex     string `json:"frame_sign_bytes_hex"`
	FrameOriginSigHex     string `json:"frame_origin_sig_hex"`
	SummaryTotalItems     uint32 `json:"summary_total_items"`
	SummaryItemsRootHex   string `json:"summary_items_root_hex"`
	SummarySignBytesHex   string `json:"summary_sign_bytes_hex"`
	SummarySigHex         string `json:"summary_sig_hex"`
	ReceiptSessionID      string `json:"receipt_session_id"`
	ReceiptNodePubkey     string `json:"receipt_node_pubkey"`
	ReceiptFramesReceived uint64 `json:"receipt_frames_received"`
	ReceiptBytesReceived  uint64 `json:"receipt_bytes_received"`
	ReceiptTsMs           int64  `json:"receipt_ts_ms"`
	ReceiptSignMsg        string `json:"receipt_sign_msg"`
	ReceiptClientSigHex   string `json:"receipt_client_sig_hex"`
	SubClientMsgHex       string `json:"sub_client_msg_hex"`
	FrameServerMsgHex     string `json:"frame_server_msg_hex"`
}

func TestCrossLanguageGoldenVectorsMatchRustByteForByte(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "golden-vectors.json"))
	if err != nil {
		t.Fatalf("read golden-vectors.json: %v", err)
	}
	var v goldenVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal golden-vectors.json: %v", err)
	}

	originSeed, _ := hex.DecodeString(v.OriginSeedHex)
	clientSeed, _ := hex.DecodeString(v.ClientSeedHex)
	origin, err := IdentityFromSeed(originSeed)
	if err != nil {
		t.Fatalf("origin identity: %v", err)
	}
	client, err := IdentityFromSeed(clientSeed)
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	if origin.PubkeyHex != v.OriginPubkey {
		t.Fatalf("origin pubkey mismatch: got %s want %s", origin.PubkeyHex, v.OriginPubkey)
	}
	if client.PubkeyHex != v.ClientPubkey {
		t.Fatalf("client pubkey mismatch: got %s want %s", client.PubkeyHex, v.ClientPubkey)
	}
	if got := client.SignPop(v.PopTsUnix); got != v.PopSigHex {
		t.Fatalf("pop sig mismatch: got %s want %s", got, v.PopSigHex)
	}

	payload := []byte(v.PayloadUTF8)
	frameSign := StreamFrameSigningBytes(v.FeedID, v.Slot, v.SeqNo, v.OriginTsMs, v.PayloadKind, payload)
	if got := hex.EncodeToString(frameSign); got != v.FrameSignBytesHex {
		t.Fatalf("frame_sign_bytes mismatch: got %s want %s", got, v.FrameSignBytesHex)
	}
	frameSig := ed25519.Sign(origin.PrivateKey, frameSign)
	if got := hex.EncodeToString(frameSig); got != v.FrameOriginSigHex {
		t.Fatalf("frame_origin_sig mismatch: got %s want %s", got, v.FrameOriginSigHex)
	}

	frame := &SignedFrame{
		FeedID:       v.FeedID,
		Slot:         v.Slot,
		SeqNo:        v.SeqNo,
		OriginTsMs:   v.OriginTsMs,
		PayloadKind:  v.PayloadKind,
		Payload:      payload,
		OriginPubkey: v.OriginPubkey,
		OriginSig:    frameSig,
		Flags:        v.Flags,
	}
	trusted := map[string]struct{}{v.OriginPubkey: {}}
	if err := VerifySignedFrameOriginSig(frame, trusted); err != nil {
		t.Fatalf("VerifySignedFrameOriginSig failed: %v", err)
	}
	tampered := *frame
	tampered.Payload = append([]byte("X"), payload[1:]...)
	if err := VerifySignedFrameOriginSig(&tampered, trusted); err == nil {
		t.Fatal("tampered SignedFrame MUST fail verification")
	}

	root, _ := hex.DecodeString(v.SummaryItemsRootHex)
	sumSign, err := StreamSlotSummarySigningBytes(v.FeedID, v.Slot, v.SeqNo, v.SummaryTotalItems, root)
	if err != nil {
		t.Fatalf("StreamSlotSummarySigningBytes: %v", err)
	}
	if got := hex.EncodeToString(sumSign); got != v.SummarySignBytesHex {
		t.Fatalf("summary_sign_bytes mismatch")
	}
	sumSig := ed25519.Sign(origin.PrivateKey, sumSign)
	if got := hex.EncodeToString(sumSig); got != v.SummarySigHex {
		t.Fatalf("summary_sig mismatch")
	}
	if err := VerifySlotSummaryOriginSig(&SlotSummary{
		FeedID:       v.FeedID,
		Slot:         v.Slot,
		LastSeqNo:    v.SeqNo,
		TotalItems:   v.SummaryTotalItems,
		ItemsRoot:    root,
		OriginPubkey: v.OriginPubkey,
		OriginSig:    sumSig,
	}, trusted); err != nil {
		t.Fatalf("VerifySlotSummaryOriginSig failed: %v", err)
	}

	rMsg := StreamReceiptSigningMessage(
		v.ReceiptSessionID, v.ReceiptNodePubkey, v.FeedID, v.SeqNo,
		v.ReceiptFramesReceived, v.ReceiptBytesReceived, v.ReceiptTsMs,
	)
	if rMsg != v.ReceiptSignMsg {
		t.Fatalf("receipt_sign_msg mismatch")
	}
	rec := client.SignDeliveryReceipt(
		v.ReceiptSessionID, v.ReceiptNodePubkey, v.FeedID, v.SeqNo,
		v.ReceiptFramesReceived, v.ReceiptBytesReceived, v.ReceiptTsMs,
	)
	if got := hex.EncodeToString(rec.ClientSig); got != v.ReceiptClientSigHex {
		t.Fatalf("receipt_client_sig mismatch")
	}

	subReq := GeyserFilteredRequest(&GeyserFilter{
		Accounts:       []string{"11111111111111111111111111111111"},
		Programs:       []string{"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"},
		Slots:          true,
		Transactions:   true,
		AccountUpdates: true,
		Commitment:     "confirmed",
	})
	subWire := EncodeStreamClientMessage(StreamClientMessage{Subscribe: &subReq})
	if got := hex.EncodeToString(subWire); got != v.SubClientMsgHex {
		t.Fatalf("sub_client_msg mismatch: got %s want %s", got, v.SubClientMsgHex)
	}

	srvWire := EncodeStreamServerMessage(StreamServerMessage{Frame: frame})
	if got := hex.EncodeToString(srvWire); got != v.FrameServerMsgHex {
		t.Fatalf("frame_server_msg mismatch: got %s want %s", got, v.FrameServerMsgHex)
	}
	decoded, err := DecodeStreamServerMessage(srvWire)
	if err != nil || decoded.Frame == nil || decoded.Frame.Slot != v.Slot || decoded.Frame.SeqNo != v.SeqNo {
		t.Fatalf("DecodeStreamServerMessage roundtrip mismatch: %v", err)
	}

	var grpcBuf bytes.Buffer
	grpcBuf.Write(EncodeGrpcFrame(srvWire))
	msgs, err := DrainGrpcServerMessages(&grpcBuf, false, nil)
	if err != nil || len(msgs) != 1 || grpcBuf.Len() != 0 {
		t.Fatalf("DrainGrpcServerMessages failed: len=%d err=%v", len(msgs), err)
	}
}

func TestShredCensorshipAndDedup(t *testing.T) {
	leaderSeed := bytes.Repeat([]byte{0x33}, 32)
	leader, _ := IdentityFromSeed(leaderSeed)
	body := []byte("SOLANA_SHRED_ENTRIES_PAYLOAD")
	shred := append(ed25519.Sign(leader.PrivateKey, body), body...)
	if err := VerifySolanaShredSignature(shred, leader.PublicKey); err != nil {
		t.Fatalf("valid shred rejected: %v", err)
	}
	shred[len(shred)-1] ^= 0xff
	if err := VerifySolanaShredSignature(shred, leader.PublicKey); err == nil {
		t.Fatal("tampered shred MUST fail verification")
	}

	seq := NewCanonicalSeqVerifier(true)
	if err := seq.Check(1); err != nil {
		t.Fatal(err)
	}
	if err := seq.Check(2); err != nil {
		t.Fatal(err)
	}
	if err := seq.Check(4); err == nil {
		t.Fatal("seq gap 2 -> 4 MUST be rejected")
	}

	dedup := NewBoundedDedup(2)
	if !dedup.InsertIfNew(100, 1) || dedup.InsertIfNew(100, 1) {
		t.Fatal("dedup duplicate detection failed")
	}
	if !dedup.InsertIfNew(100, 2) || !dedup.InsertIfNew(100, 3) || !dedup.InsertIfNew(100, 1) {
		t.Fatal("dedup eviction failed")
	}
}
