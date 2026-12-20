package pipegrpc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	StreamRouterPath = "/pipe.edge.v1.StreamRouter/Subscribe"
	HdrStreamGrant   = "x-pipe-stream-grant"
	MaxGrpcFrameSize = 16 * 1024 * 1024

	PayloadKindShred        uint32 = 1
	PayloadKindTraderSignal uint32 = 2
	PayloadKindGeyserUpdate uint32 = 3

	FrameFlagFilteredSubset    uint32 = 0x01
	FrameFlagLeaderSignedShred uint32 = 0x02
)

type GeyserFilter struct {
	Accounts       []string
	Programs       []string
	Owners         []string
	Slots          bool
	Transactions   bool
	AccountUpdates bool
	Blocks         bool
	IncludeVotes   bool
	IncludeFailed  bool
	Commitment     string
}

type SubscribeRequest struct {
	FeedKind                string
	UpstreamPath            string
	InitialSubscribePayload []byte
	Filter                  *GeyserFilter
	FromSlot                uint64
	WantZstd                bool
	StreamSlot              uint32
}

func ShredstreamRequest() SubscribeRequest {
	return SubscribeRequest{
		FeedKind:     "shredstream",
		UpstreamPath: "/shredstream.ShredstreamProxy/SubscribeEntries",
		WantZstd:     true,
	}
}

func TraderSignalsRequest() SubscribeRequest {
	return SubscribeRequest{
		FeedKind:     "trader_signals",
		UpstreamPath: "/pipe.trader.v1.PipeTraderSignals/Subscribe",
		WantZstd:     true,
	}
}

func GeyserSharedRequest() SubscribeRequest {
	return SubscribeRequest{
		FeedKind:     "geyser_shared",
		UpstreamPath: "/geyser.Geyser/Subscribe",
		WantZstd:     true,
	}
}

func GeyserFilteredRequest(f *GeyserFilter) SubscribeRequest {
	return SubscribeRequest{
		FeedKind:     "geyser_filtered",
		UpstreamPath: "/geyser.Geyser/Subscribe",
		Filter:       f,
		WantZstd:     true,
	}
}

func (s SubscribeRequest) IsCanonicalMonotonic() bool {
	return !strings.EqualFold(strings.TrimSpace(s.FeedKind), "geyser_filtered")
}

type PingMsg struct {
	ID         int64
	ClientTsMs int64
}

type DeliveryReceiptMsg struct {
	SessionID      string
	NodePubkey     string
	FeedID         string
	SeqHighWater   uint64
	FramesReceived uint64
	BytesReceived  uint64
	TsMs           int64
	ClientSig      []byte
}

type StreamClientMessage struct {
	Subscribe    *SubscribeRequest
	FilterUpdate *GeyserFilter
	Ping         *PingMsg
	Receipt      *DeliveryReceiptMsg
}

type SignedFrame struct {
	FeedID       string
	Slot         uint64
	SeqNo        uint64
	OriginTsMs   int64
	PayloadKind  uint32
	Payload      []byte
	OriginPubkey string
	OriginSig    []byte
	Flags        uint32
}

type PongMsg struct {
	ID          int64
	ClientTsMs  int64
	NodeTsMs    int64
	HeadSlot    uint64
	OriginLagMs int64
}

type SlotSummary struct {
	FeedID       string
	Slot         uint64
	LastSeqNo    uint64
	TotalItems   uint32
	ItemsRoot    []byte
	OriginPubkey string
	OriginSig    []byte
}

type StreamErrorMsg struct {
	Code    uint32
	Message string
	Fatal   bool
}

type StreamServerMessage struct {
	Frame       *SignedFrame
	Pong        *PongMsg
	SlotSummary *SlotSummary
	Error       *StreamErrorMsg
}

func pbAppendVarint(b []byte, v uint64) []byte {
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v == 0 {
			return append(b, c)
		}
		b = append(b, c|0x80)
	}
}

func pbAppendTag(b []byte, field uint32, wt byte) []byte {
	return pbAppendVarint(b, (uint64(field)<<3)|uint64(wt))
}

func pbAppendBytes(b []byte, field uint32, data []byte) []byte {
	if len(data) == 0 {
		return b
	}
	b = pbAppendTag(b, field, 2)
	b = pbAppendVarint(b, uint64(len(data)))
	return append(b, data...)
}

func pbAppendSubmsg(b []byte, field uint32, sub []byte) []byte {
	b = pbAppendTag(b, field, 2)
	b = pbAppendVarint(b, uint64(len(sub)))
	return append(b, sub...)
}

func pbAppendUint64(b []byte, field uint32, v uint64) []byte {
	if v == 0 {
		return b
	}
	b = pbAppendTag(b, field, 0)
	return pbAppendVarint(b, v)
}

func pbAppendBool(b []byte, field uint32, v bool) []byte {
	if !v {
		return b
	}
	b = pbAppendTag(b, field, 0)
	return append(b, 1)
}

func pbReadVarint(data []byte, pos *int) (uint64, error) {
	var val uint64
	var shift uint
	for *pos < len(data) {
		c := data[*pos]
		*pos++
		val |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return val, nil
		}
		shift += 7
		if shift >= 64 {
			return 0, errors.New("protobuf varint overflow")
		}
	}
	return 0, errors.New("truncated protobuf varint")
}

func pbReadLenDelim(data []byte, pos *int) ([]byte, error) {
	n, err := pbReadVarint(data, pos)
	if err != nil {
		return nil, err
	}
	if n > uint64(len(data)-*pos) {
		return nil, errors.New("truncated protobuf length-delimited field")
	}
	end := *pos + int(n)
	out := data[*pos:end]
	*pos = end
	return out, nil
}

func pbSkipField(data []byte, pos *int, wt byte) error {
	switch wt {
	case 0:
		_, err := pbReadVarint(data, pos)
		return err
	case 1:
		if *pos+8 > len(data) {
			return errors.New("truncated 64-bit protobuf field")
		}
		*pos += 8
		return nil
	case 2:
		_, err := pbReadLenDelim(data, pos)
		return err
	case 5:
		if *pos+4 > len(data) {
			return errors.New("truncated 32-bit protobuf field")
		}
		*pos += 4
		return nil
	default:
		return fmt.Errorf("unsupported protobuf wire type %d", wt)
	}
}

func EncodeGeyserFilter(f *GeyserFilter) []byte {
	if f == nil {
		return nil
	}
	var out []byte
	for _, a := range f.Accounts {
		out = pbAppendBytes(out, 1, []byte(a))
	}
	for _, p := range f.Programs {
		out = pbAppendBytes(out, 2, []byte(p))
	}
	for _, o := range f.Owners {
		out = pbAppendBytes(out, 3, []byte(o))
	}
	out = pbAppendBool(out, 4, f.Slots)
	out = pbAppendBool(out, 5, f.Transactions)
	out = pbAppendBool(out, 6, f.AccountUpdates)
	out = pbAppendBool(out, 7, f.Blocks)
	out = pbAppendBool(out, 8, f.IncludeVotes)
	out = pbAppendBool(out, 9, f.IncludeFailed)
	out = pbAppendBytes(out, 10, []byte(f.Commitment))
	return out
}

func EncodeStreamClientMessage(msg StreamClientMessage) []byte {
	var out []byte
	switch {
	case msg.Subscribe != nil:
		s := msg.Subscribe
		var sub []byte
		sub = pbAppendBytes(sub, 1, []byte(s.FeedKind))
		sub = pbAppendBytes(sub, 2, []byte(s.UpstreamPath))
		sub = pbAppendBytes(sub, 3, s.InitialSubscribePayload)
		if s.Filter != nil {
			sub = pbAppendSubmsg(sub, 4, EncodeGeyserFilter(s.Filter))
		}
		sub = pbAppendUint64(sub, 5, s.FromSlot)
		sub = pbAppendBool(sub, 6, s.WantZstd)
		sub = pbAppendUint64(sub, 7, uint64(s.StreamSlot))
		out = pbAppendSubmsg(out, 1, sub)
	case msg.FilterUpdate != nil:
		var upd []byte
		upd = pbAppendSubmsg(upd, 1, EncodeGeyserFilter(msg.FilterUpdate))
		out = pbAppendSubmsg(out, 2, upd)
	case msg.Ping != nil:
		var p []byte
		p = pbAppendUint64(p, 1, uint64(msg.Ping.ID))
		p = pbAppendUint64(p, 2, uint64(msg.Ping.ClientTsMs))
		out = pbAppendSubmsg(out, 3, p)
	case msg.Receipt != nil:
		r := msg.Receipt
		var rec []byte
		rec = pbAppendBytes(rec, 1, []byte(r.SessionID))
		rec = pbAppendBytes(rec, 2, []byte(r.NodePubkey))
		rec = pbAppendBytes(rec, 3, []byte(r.FeedID))
		rec = pbAppendUint64(rec, 4, r.SeqHighWater)
		rec = pbAppendUint64(rec, 5, r.FramesReceived)
		rec = pbAppendUint64(rec, 6, r.BytesReceived)
		rec = pbAppendUint64(rec, 7, uint64(r.TsMs))
		rec = pbAppendBytes(rec, 8, r.ClientSig)
		out = pbAppendSubmsg(out, 4, rec)
	}
	return out
}

func EncodeStreamServerMessage(msg StreamServerMessage) []byte {
	var out []byte
	switch {
	case msg.Frame != nil:
		f := msg.Frame
		var sub []byte
		sub = pbAppendBytes(sub, 1, []byte(f.FeedID))
		sub = pbAppendUint64(sub, 2, f.Slot)
		sub = pbAppendUint64(sub, 3, f.SeqNo)
		sub = pbAppendUint64(sub, 4, uint64(f.OriginTsMs))
		sub = pbAppendUint64(sub, 5, uint64(f.PayloadKind))
		sub = pbAppendBytes(sub, 6, f.Payload)
		sub = pbAppendBytes(sub, 7, []byte(f.OriginPubkey))
		sub = pbAppendBytes(sub, 8, f.OriginSig)
		sub = pbAppendUint64(sub, 9, uint64(f.Flags))
		out = pbAppendSubmsg(out, 1, sub)
	case msg.Pong != nil:
		p := msg.Pong
		var sub []byte
		sub = pbAppendUint64(sub, 1, uint64(p.ID))
		sub = pbAppendUint64(sub, 2, uint64(p.ClientTsMs))
		sub = pbAppendUint64(sub, 3, uint64(p.NodeTsMs))
		sub = pbAppendUint64(sub, 4, p.HeadSlot)
		sub = pbAppendUint64(sub, 5, uint64(p.OriginLagMs))
		out = pbAppendSubmsg(out, 2, sub)
	case msg.SlotSummary != nil:
		s := msg.SlotSummary
		var sub []byte
		sub = pbAppendBytes(sub, 1, []byte(s.FeedID))
		sub = pbAppendUint64(sub, 2, s.Slot)
		sub = pbAppendUint64(sub, 3, s.LastSeqNo)
		sub = pbAppendUint64(sub, 4, uint64(s.TotalItems))
		sub = pbAppendBytes(sub, 5, s.ItemsRoot)
		sub = pbAppendBytes(sub, 6, []byte(s.OriginPubkey))
		sub = pbAppendBytes(sub, 7, s.OriginSig)
		out = pbAppendSubmsg(out, 3, sub)
	case msg.Error != nil:
		e := msg.Error
		var sub []byte
		sub = pbAppendUint64(sub, 1, uint64(e.Code))
		sub = pbAppendBytes(sub, 2, []byte(e.Message))
		sub = pbAppendBool(sub, 3, e.Fatal)
		out = pbAppendSubmsg(out, 4, sub)
	}
	return out
}

func DecodeStreamServerMessage(data []byte) (*StreamServerMessage, error) {
	pos := 0
	var out *StreamServerMessage
	for pos < len(data) {
		tag, err := pbReadVarint(data, &pos)
		if err != nil {
			return nil, err
		}
		field := uint32(tag >> 3)
		wt := byte(tag & 7)
		switch {
		case field == 1 && wt == 2:
			sub, err := pbReadLenDelim(data, &pos)
			if err != nil {
				return nil, err
			}
			f := &SignedFrame{}
			sp := 0
			for sp < len(sub) {
				stag, err := pbReadVarint(sub, &sp)
				if err != nil {
					return nil, err
				}
				sf, swt := uint32(stag>>3), byte(stag&7)
				switch {
				case sf == 1 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					f.FeedID = string(b)
				case sf == 2 && swt == 0:
					f.Slot, err = pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
				case sf == 3 && swt == 0:
					f.SeqNo, err = pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
				case sf == 4 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					f.OriginTsMs = int64(v)
				case sf == 5 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					f.PayloadKind = uint32(v)
				case sf == 6 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					f.Payload = append([]byte(nil), b...)
				case sf == 7 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					f.OriginPubkey = string(b)
				case sf == 8 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					f.OriginSig = append([]byte(nil), b...)
				case sf == 9 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					f.Flags = uint32(v)
				default:
					if err := pbSkipField(sub, &sp, swt); err != nil {
						return nil, err
					}
				}
			}
			out = &StreamServerMessage{Frame: f}
		case field == 2 && wt == 2:
			sub, err := pbReadLenDelim(data, &pos)
			if err != nil {
				return nil, err
			}
			p := &PongMsg{}
			sp := 0
			for sp < len(sub) {
				stag, err := pbReadVarint(sub, &sp)
				if err != nil {
					return nil, err
				}
				sf, swt := uint32(stag>>3), byte(stag&7)
				switch {
				case sf == 1 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					p.ID = int64(v)
				case sf == 2 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					p.ClientTsMs = int64(v)
				case sf == 3 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					p.NodeTsMs = int64(v)
				case sf == 4 && swt == 0:
					p.HeadSlot, err = pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
				case sf == 5 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					p.OriginLagMs = int64(v)
				default:
					if err := pbSkipField(sub, &sp, swt); err != nil {
						return nil, err
					}
				}
			}
			out = &StreamServerMessage{Pong: p}
		case field == 3 && wt == 2:
			sub, err := pbReadLenDelim(data, &pos)
			if err != nil {
				return nil, err
			}
			s := &SlotSummary{}
			sp := 0
			for sp < len(sub) {
				stag, err := pbReadVarint(sub, &sp)
				if err != nil {
					return nil, err
				}
				sf, swt := uint32(stag>>3), byte(stag&7)
				switch {
				case sf == 1 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					s.FeedID = string(b)
				case sf == 2 && swt == 0:
					s.Slot, err = pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
				case sf == 3 && swt == 0:
					s.LastSeqNo, err = pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
				case sf == 4 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					s.TotalItems = uint32(v)
				case sf == 5 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					s.ItemsRoot = append([]byte(nil), b...)
				case sf == 6 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					s.OriginPubkey = string(b)
				case sf == 7 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					s.OriginSig = append([]byte(nil), b...)
				default:
					if err := pbSkipField(sub, &sp, swt); err != nil {
						return nil, err
					}
				}
			}
			out = &StreamServerMessage{SlotSummary: s}
		case field == 4 && wt == 2:
			sub, err := pbReadLenDelim(data, &pos)
			if err != nil {
				return nil, err
			}
			e := &StreamErrorMsg{}
			sp := 0
			for sp < len(sub) {
				stag, err := pbReadVarint(sub, &sp)
				if err != nil {
					return nil, err
				}
				sf, swt := uint32(stag>>3), byte(stag&7)
				switch {
				case sf == 1 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					e.Code = uint32(v)
				case sf == 2 && swt == 2:
					b, err := pbReadLenDelim(sub, &sp)
					if err != nil {
						return nil, err
					}
					e.Message = string(b)
				case sf == 3 && swt == 0:
					v, err := pbReadVarint(sub, &sp)
					if err != nil {
						return nil, err
					}
					e.Fatal = v != 0
				default:
					if err := pbSkipField(sub, &sp, swt); err != nil {
						return nil, err
					}
				}
			}
			out = &StreamServerMessage{Error: e}
		default:
			if err := pbSkipField(data, &pos, wt); err != nil {
				return nil, err
			}
		}
	}
	if out == nil {
		return nil, errors.New("empty StreamServerMessage")
	}
	return out, nil
}

func EncodeGrpcFrame(payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = 0
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

type DecodedGrpcMessage struct {
	Msg       *StreamServerMessage
	WireBytes int
}

func DrainGrpcServerMessages(buf *bytes.Buffer, zstdEnabled bool, dec *zstd.Decoder) ([]DecodedGrpcMessage, error) {
	var out []DecodedGrpcMessage
	for buf.Len() >= 5 {
		raw := buf.Bytes()
		compressed := raw[0]
		if compressed > 1 || (compressed == 1 && !zstdEnabled) {
			return nil, fmt.Errorf("unsupported gRPC compression flag %d", compressed)
		}
		length := int(binary.BigEndian.Uint32(raw[1:5]))
		if length > MaxGrpcFrameSize {
			return nil, fmt.Errorf("gRPC frame length %d exceeds %d cap", length, MaxGrpcFrameSize)
		}
		total := 5 + length
		if buf.Len() < total {
			break
		}
		frame := make([]byte, total)
		_, _ = buf.Read(frame)
		payload := frame[5:]
		if compressed == 1 {
			if dec == nil {
				return nil, errors.New("zstd decoder unavailable")
			}
			var err error
			payload, err = dec.DecodeAll(payload, nil)
			if err != nil {
				return nil, fmt.Errorf("zstd decompress: %w", err)
			}
			if len(payload) > MaxGrpcFrameSize {
				return nil, errors.New("decompressed zstd frame exceeded 16 MiB cap")
			}
		}
		msg, err := DecodeStreamServerMessage(payload)
		if err != nil {
			return nil, err
		}
		out = append(out, DecodedGrpcMessage{Msg: msg, WireBytes: total})
	}
	return out, nil
}
