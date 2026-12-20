package pipegrpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/http2"
)

const dedupWindowCap = 16384

type PqDetachedSignature struct {
	Algorithm    string `json:"algorithm"`
	PubkeyHex    string `json:"pubkey_hex"`
	SignatureHex string `json:"signature_hex"`
}

type StreamSessionGrant struct {
	V            uint32               `json:"v"`
	SessionID    string               `json:"session_id"`
	ClientPubkey string               `json:"client_pubkey"`
	AllowedNodes []string             `json:"allowed_nodes"`
	AllowedFeeds []string             `json:"allowed_feeds"`
	MaxStreams   uint32               `json:"max_streams"`
	MaxBytes     uint64               `json:"max_bytes"`
	DualStream   bool                 `json:"dual_stream"`
	IssuedAtMs   int64                `json:"issued_at_ms"`
	ExpiresAtMs  int64                `json:"expires_at_ms"`
	WitnessID    string               `json:"witness_id"`
	PublicKeyHex string               `json:"public_key_hex"`
	SignatureHex string               `json:"signature_hex"`
	PqSignature  *PqDetachedSignature `json:"pq_signature,omitempty"`
}

func (g StreamSessionGrant) EncodeHeader() (string, error) {
	raw, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

type EdgeNodeCandidate struct {
	NodePubkey  string `json:"node_pubkey"`
	Region      string `json:"region"`
	EdgeIP      string `json:"edge_ip"`
	EdgePort    uint16 `json:"edge_port"`
	RttMs       *int   `json:"rtt_ms,omitempty"`
	UpstreamPop string `json:"upstream_pop,omitempty"`
}

func (n EdgeNodeCandidate) Addr() string {
	host := strings.Trim(strings.TrimSpace(n.EdgeIP), "[]")
	return net.JoinHostPort(host, fmt.Sprintf("%d", n.EdgePort))
}

type SessionEnrollmentResponse struct {
	Grant                StreamSessionGrant  `json:"grant"`
	Nodes                []EdgeNodeCandidate `json:"nodes"`
	GatewayFallbackURL   string              `json:"gateway_fallback_url,omitempty"`
	TrustedOriginPubkeys []string            `json:"trusted_origin_pubkeys,omitempty"`
}

type Config struct {
	APIKey               string
	LatticeURL           string
	Region               string
	TrustedOriginPubkeys []string
	DualStream           bool
	WantZstd             bool
	ConnectTimeout       time.Duration
	ReceiptIntervalBytes uint64
}

type EventKind string

const (
	EventFrame       EventKind = "frame"
	EventSlotSummary EventKind = "slot_summary"
	EventFailover    EventKind = "failover"
)

type StreamEvent struct {
	Kind           EventKind
	NodePubkey     string
	Frame          *SignedFrame
	SlotSummary    *SlotSummary
	FailoverFrom   string
	FailoverReason string
}

type BoundedDedup struct {
	cap   int
	seen  map[[2]uint64]struct{}
	order [][2]uint64
}

func NewBoundedDedup(cap int) *BoundedDedup {
	if cap <= 0 {
		cap = dedupWindowCap
	}
	return &BoundedDedup{
		cap:   cap,
		seen:  make(map[[2]uint64]struct{}, 1024),
		order: make([][2]uint64, 0, 1024),
	}
}

func (d *BoundedDedup) InsertIfNew(slot, seqNo uint64) bool {
	k := [2]uint64{slot, seqNo}
	if _, ok := d.seen[k]; ok {
		return false
	}
	d.seen[k] = struct{}{}
	d.order = append(d.order, k)
	if len(d.order) > d.cap {
		old := d.order[0]
		d.order = d.order[1:]
		delete(d.seen, old)
	}
	return true
}

type CanonicalSeqVerifier struct {
	canonical bool
	hasLast   bool
	lastSeq   uint64
}

func NewCanonicalSeqVerifier(canonical bool) *CanonicalSeqVerifier {
	return &CanonicalSeqVerifier{canonical: canonical}
}

func (v *CanonicalSeqVerifier) Check(seqNo uint64) error {
	if !v.canonical {
		return nil
	}
	if v.hasLast && seqNo != v.lastSeq+1 {
		return fmt.Errorf("non-monotonic seq_no gap detected (expected %d, got %d)", v.lastSeq+1, seqNo)
	}
	v.hasLast = true
	v.lastSeq = seqNo
	return nil
}

func EnrollStreamSession(
	ctx context.Context,
	latticeURL, apiKey string,
	identity *EphemeralClientIdentity,
	region string,
	dualStream bool,
) (*SessionEnrollmentResponse, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, errors.New("APIKey must not be empty")
	}
	if latticeURL == "" {
		latticeURL = "https://api.pipe.network"
	}
	nowUnix := time.Now().Unix()
	reqBody := map[string]any{
		"client_pubkey": identity.PubkeyHex,
		"pop_ts_unix":   nowUnix,
		"pop_sig_hex":   identity.SignPop(nowUnix),
		"dual_stream":   dualStream,
	}
	if r := strings.TrimSpace(region); r != "" {
		reqBody["region"] = r
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	url := strings.TrimRight(latticeURL, "/") + "/v1/solana/stream/session"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	req.Header.Set("Content-Type", "application/json")
	httpCli := &http.Client{Timeout: 15 * time.Second}
	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("Lattice session enrollment HTTP %d: %s", resp.StatusCode, string(body))
	}
	var out SessionEnrollmentResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

type liveNodeLink struct {
	node        EdgeNodeCandidate
	tipScoreMs  int64
	edgeRttMs   int64
	headSlot    uint64
	zstdEnabled bool
	emitToApp   atomic.Bool
	pw          *io.PipeWriter
	resp        *http.Response
	zstdDec     *zstd.Decoder
	buf         bytes.Buffer
	early       []DecodedGrpcMessage
	writeMu     sync.Mutex
	cancel      context.CancelFunc
}

func (l *liveNodeLink) sendClientMsg(msg StreamClientMessage) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	_, err := l.pw.Write(EncodeGrpcFrame(EncodeStreamClientMessage(msg)))
	return err
}

func (l *liveNodeLink) close() {
	l.cancel()
	_ = l.pw.Close()
	if l.resp != nil && l.resp.Body != nil {
		_ = l.resp.Body.Close()
	}
	if l.zstdDec != nil {
		l.zstdDec.Close()
	}
}

func dialAndProbeNode(
	parentCtx context.Context,
	node EdgeNodeCandidate,
	grant StreamSessionGrant,
	identity *EphemeralClientIdentity,
	subReq SubscribeRequest,
	timeout time.Duration,
) (*liveNodeLink, error) {
	tlsCfg, err := identity.BuildPinnedNodeTLSConfig(node.NodePubkey)
	if err != nil {
		return nil, err
	}
	grantHdr, err := grant.EncodeHeader()
	if err != nil {
		return nil, err
	}
	transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: timeout}
			rawConn, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(rawConn, tlsCfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
	}

	ctx, cancel := context.WithCancel(parentCtx)
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+node.Addr()+StreamRouterPath, pr)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("content-type", "application/grpc")
	req.Header.Set("te", "trailers")
	req.Header.Set(HdrStreamGrant, grantHdr)
	if subReq.WantZstd {
		req.Header.Set("grpc-accept-encoding", "zstd,identity")
	} else {
		req.Header.Set("grpc-accept-encoding", "identity")
	}

	pingSent := time.Now()
	go func() {
		subWire := EncodeGrpcFrame(EncodeStreamClientMessage(StreamClientMessage{Subscribe: &subReq}))
		pingWire := EncodeGrpcFrame(EncodeStreamClientMessage(StreamClientMessage{
			Ping: &PingMsg{ID: 1, ClientTsMs: time.Now().UnixMilli()},
		}))
		_, _ = pw.Write(append(subWire, pingWire...))
	}()

	resp, err := transport.RoundTrip(req)
	if err != nil {
		cancel()
		_ = pw.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, fmt.Errorf("edge node returned HTTP %d", resp.StatusCode)
	}
	if gs := strings.TrimSpace(resp.Header.Get("grpc-status")); gs != "" && gs != "0" {
		gm := resp.Header.Get("grpc-message")
		cancel()
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, fmt.Errorf("edge node rejected stream grpc-status=%s: %s", gs, gm)
	}
	zstdEnabled := strings.EqualFold(strings.TrimSpace(resp.Header.Get("grpc-encoding")), "zstd")
	zdec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(MaxGrpcFrameSize))
	if err != nil {
		cancel()
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, err
	}

	link := &liveNodeLink{
		node:        node,
		edgeRttMs:   500,
		zstdEnabled: zstdEnabled,
		pw:          pw,
		resp:        resp,
		zstdDec:     zdec,
		cancel:      cancel,
	}

	// Read until initial Pong(id=1) (buffering any early frames so zero frames are dropped).
	tmp := make([]byte, 32*1024)
	for len(link.early) < 16 {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			link.buf.Write(tmp[:n])
			msgs, derr := DrainGrpcServerMessages(&link.buf, zstdEnabled, zdec)
			if derr != nil {
				link.close()
				return nil, derr
			}
			gotPong := false
			for _, m := range msgs {
				if m.Msg.Pong != nil && m.Msg.Pong.ID == 1 {
					rtt := time.Since(pingSent).Milliseconds()
					if rtt < 1 {
						rtt = 1
					}
					link.edgeRttMs = rtt
					lag := m.Msg.Pong.OriginLagMs
					if lag < 0 {
						lag = 0
					}
					link.tipScoreMs = rtt + lag
					link.headSlot = m.Msg.Pong.HeadSlot
					gotPong = true
				} else {
					link.early = append(link.early, m)
				}
			}
			if gotPong {
				return link, nil
			}
		}
		if rerr != nil {
			link.close()
			return nil, rerr
		}
	}
	link.tipScoreMs = link.edgeRttMs
	return link, nil
}

type Client struct {
	cfg            Config
	identity       *EphemeralClientIdentity
	enrollment     *SessionEnrollmentResponse
	trustedOrigins map[string]struct{}
}

func Connect(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.LatticeURL == "" {
		cfg.LatticeURL = "https://api.pipe.network"
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 5 * time.Second
	}
	if cfg.ReceiptIntervalBytes == 0 {
		cfg.ReceiptIntervalBytes = 1024 * 1024
	}
	ident, err := GenerateEphemeralIdentity()
	if err != nil {
		return nil, err
	}
	enr, err := EnrollStreamSession(ctx, cfg.LatticeURL, cfg.APIKey, ident, cfg.Region, cfg.DualStream)
	if err != nil {
		return nil, err
	}
	return NewClientFromEnrollment(cfg, ident, enr), nil
}

func NewClientFromEnrollment(
	cfg Config,
	identity *EphemeralClientIdentity,
	enrollment *SessionEnrollmentResponse,
) *Client {
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 5 * time.Second
	}
	if cfg.ReceiptIntervalBytes == 0 {
		cfg.ReceiptIntervalBytes = 1024 * 1024
	}
	origins := make(map[string]struct{})
	for _, k := range append(cfg.TrustedOriginPubkeys, enrollment.TrustedOriginPubkeys...) {
		if norm := strings.ToLower(strings.TrimSpace(k)); norm != "" {
			origins[norm] = struct{}{}
		}
	}
	return &Client{
		cfg:            cfg,
		identity:       identity,
		enrollment:     enrollment,
		trustedOrigins: origins,
	}
}

type StreamHandle struct {
	events   chan StreamEvent
	cancel   context.CancelFunc
	mu       sync.Mutex
	primary  *liveNodeLink
	standby  *liveNodeLink
	subReq   SubscribeRequest
	closed   bool
}

func (h *StreamHandle) Events() <-chan StreamEvent { return h.events }

func (h *StreamHandle) UpdateFilter(f *GeyserFilter) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subReq.Filter = f
	msg := StreamClientMessage{FilterUpdate: f}
	err := h.primary.sendClientMsg(msg)
	if h.standby != nil {
		_ = h.standby.sendClientMsg(msg)
	}
	return err
}

func (h *StreamHandle) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	p, s := h.primary, h.standby
	h.mu.Unlock()
	h.cancel()
	if p != nil {
		p.close()
	}
	if s != nil {
		s.close()
	}
}

func (c *Client) Subscribe(ctx context.Context, req SubscribeRequest) (*StreamHandle, error) {
	if len(c.enrollment.Nodes) == 0 {
		return nil, errors.New("no Pipe Edge nodes returned in session")
	}
	nRace := len(c.enrollment.Nodes)
	if nRace > 3 {
		nRace = 3
	}
	type raceRes struct {
		link *liveNodeLink
		err  error
	}
	resCh := make(chan raceRes, nRace)
	for i := 0; i < nRace; i++ {
		cand := c.enrollment.Nodes[i]
		rCopy := req
		rCopy.StreamSlot = uint32(i)
		go func() {
			l, err := dialAndProbeNode(ctx, cand, c.enrollment.Grant, c.identity, rCopy, c.cfg.ConnectTimeout)
			resCh <- raceRes{link: l, err: err}
		}()
	}

	var connected []*liveNodeLink
	var lastErr error
	for i := 0; i < nRace; i++ {
		r := <-resCh
		if r.err != nil {
			lastErr = r.err
		} else {
			connected = append(connected, r.link)
		}
	}
	if len(connected) == 0 {
		return nil, fmt.Errorf("all candidate Pipe Edge nodes failed: %w", lastErr)
	}
	sort.Slice(connected, func(i, j int) bool {
		if connected[i].tipScoreMs != connected[j].tipScoreMs {
			return connected[i].tipScoreMs < connected[j].tipScoreMs
		}
		if connected[i].headSlot != connected[j].headSlot {
			return connected[i].headSlot > connected[j].headSlot
		}
		return connected[i].edgeRttMs < connected[j].edgeRttMs
	})
	primary := connected[0]
	var standby *liveNodeLink
	if len(connected) > 1 {
		standby = connected[1]
	}
	for i := 2; i < len(connected); i++ {
		connected[i].close()
	}

	runCtx, cancel := context.WithCancel(ctx)
	h := &StreamHandle{
		events:  make(chan StreamEvent, 256),
		cancel:  cancel,
		primary: primary,
		standby: standby,
		subReq:  req,
	}
	dualActive := c.cfg.DualStream && c.enrollment.Grant.DualStream && standby != nil
	go c.supervise(runCtx, h, dualActive)
	return h, nil
}

func (c *Client) supervise(ctx context.Context, h *StreamHandle, dualActive bool) {
	defer close(h.events)
	dedup := NewBoundedDedup(dedupWindowCap)
	var dedupMu sync.Mutex

	h.primary.emitToApp.Store(true)
	if h.standby != nil {
		h.standby.emitToApp.Store(dualActive)
	}

	type nodeErr struct {
		link   *liveNodeLink
		reason string
	}
	errCh := make(chan nodeErr, 2)

	pump := func(link *liveNodeLink) {
		seqVer := NewCanonicalSeqVerifier(h.subReq.IsCanonicalMonotonic())
		var feedID string
		var seqHW, framesRecv, bytesRecv, receiptedBytes uint64

		handleMsg := func(m DecodedGrpcMessage) error {
			switch {
			case m.Msg.Frame != nil:
				f := m.Msg.Frame
				if err := VerifySignedFrameOriginSig(f, c.trustedOrigins); err != nil {
					return err
				}
				if err := seqVer.Check(f.SeqNo); err != nil {
					return err
				}
				if f.FeedID != "" {
					feedID = f.FeedID
				}
				if f.SeqNo > seqHW {
					seqHW = f.SeqNo
				}
				framesRecv++
				bytesRecv += uint64(m.WireBytes)
				if feedID != "" && bytesRecv-receiptedBytes >= c.cfg.ReceiptIntervalBytes {
					rec := c.identity.SignDeliveryReceipt(
						c.enrollment.Grant.SessionID,
						link.node.NodePubkey,
						feedID,
						seqHW,
						framesRecv,
						bytesRecv,
						time.Now().UnixMilli(),
					)
					_ = link.sendClientMsg(StreamClientMessage{Receipt: rec})
					receiptedBytes = bytesRecv
				}
				if link.emitToApp.Load() {
					dedupMu.Lock()
					isNew := dedup.InsertIfNew(f.Slot, f.SeqNo)
					dedupMu.Unlock()
					if isNew {
						select {
						case h.events <- StreamEvent{Kind: EventFrame, NodePubkey: link.node.NodePubkey, Frame: f}:
						case <-ctx.Done():
							return ctx.Err()
						}
					}
				}
			case m.Msg.SlotSummary != nil:
				s := m.Msg.SlotSummary
				if err := VerifySlotSummaryOriginSig(s, c.trustedOrigins); err != nil {
					return err
				}
				if link.emitToApp.Load() {
					select {
					case h.events <- StreamEvent{Kind: EventSlotSummary, NodePubkey: link.node.NodePubkey, SlotSummary: s}:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
			case m.Msg.Error != nil && m.Msg.Error.Fatal:
				return fmt.Errorf("node fatal error %d: %s", m.Msg.Error.Code, m.Msg.Error.Message)
			}
			return nil
		}

		for _, em := range link.early {
			if err := handleMsg(em); err != nil {
				errCh <- nodeErr{link: link, reason: err.Error()}
				return
			}
		}
		tmp := make([]byte, 64*1024)
		for {
			n, rerr := link.resp.Body.Read(tmp)
			if n > 0 {
				link.buf.Write(tmp[:n])
				msgs, derr := DrainGrpcServerMessages(&link.buf, link.zstdEnabled, link.zstdDec)
				if derr != nil {
					errCh <- nodeErr{link: link, reason: derr.Error()}
					return
				}
				for _, m := range msgs {
					if err := handleMsg(m); err != nil {
						errCh <- nodeErr{link: link, reason: err.Error()}
						return
					}
				}
			}
			if rerr != nil {
				errCh <- nodeErr{link: link, reason: rerr.Error()}
				return
			}
		}
	}

	go pump(h.primary)
	if h.standby != nil {
		go pump(h.standby)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case ne := <-errCh:
			h.mu.Lock()
			if ne.link == h.primary {
				failedPk := h.primary.node.NodePubkey
				h.primary.close()
				if h.standby != nil {
					promoted := h.standby
					h.standby = nil
					promoted.emitToApp.Store(true)
					h.primary = promoted
					h.mu.Unlock()
					select {
					case h.events <- StreamEvent{
						Kind:           EventFailover,
						NodePubkey:     promoted.node.NodePubkey,
						FailoverFrom:   failedPk,
						FailoverReason: ne.reason,
					}:
					case <-ctx.Done():
						return
					}
					continue
				}
				h.mu.Unlock()
				return
			}
			if ne.link == h.standby && h.standby != nil {
				h.standby.close()
				h.standby = nil
			}
			h.mu.Unlock()
		}
	}
}
