# `pipegrpc` (Go SDK)

Zero-sidecar direct-to-edge Solana gRPC streaming SDK in Go using `crypto/tls` (TLS 1.3 + `X25519MLKEM768` on Go 1.25+), `crypto/ed25519`, `golang.org/x/net/http2`, and bounded `zstd` framing.

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/PipeNetwork/pipe/sdks/solana-grpc/go/pipegrpc"
)

func main() {
	ctx := context.Background()
	client, err := pipegrpc.Connect(ctx, pipegrpc.Config{
		APIKey:     os.Getenv("PIPE_SOLANA_API_KEY"),
		Region:     "us-east",
		DualStream: true,
	})
	if err != nil {
		panic(err)
	}

	stream, err := client.Subscribe(ctx, pipegrpc.GeyserFilteredRequest(&pipegrpc.GeyserFilter{
		Accounts:       []string{"11111111111111111111111111111111"},
		AccountUpdates: true,
		Commitment:     "confirmed",
	}))
	if err != nil {
		panic(err)
	}
	defer stream.Close()

	for ev := range stream.Events() {
		if ev.Kind == pipegrpc.EventFrame {
			fmt.Printf("verified slot=%d seq=%d bytes=%d\n", ev.Frame.Slot, ev.Frame.SeqNo, len(ev.Frame.Payload))
		}
	}
}
```
