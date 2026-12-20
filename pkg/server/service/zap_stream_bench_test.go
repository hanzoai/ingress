// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

type blockingZapBenchStream struct {
	chunks [][]byte
	idx    int
	block  chan struct{}
	ctx    context.Context
}

func (f *blockingZapBenchStream) Send([]byte) error       { return nil }
func (f *blockingZapBenchStream) CloseSend() error        { return nil }
func (f *blockingZapBenchStream) Context() context.Context { return f.ctx }
func (f *blockingZapBenchStream) Recv() ([]byte, error) {
	if f.idx < len(f.chunks) {
		b := f.chunks[f.idx]
		f.idx++
		return b, nil
	}
	<-f.block
	return nil, io.EOF
}

func TestZapStreamPump_ReusedTimerEnforcesReadTimeout(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	st := &blockingZapBenchStream{
		chunks: [][]byte{[]byte("chunk-1\n"), []byte("chunk-2\n")},
		block:  block,
		ctx:    context.Background(),
	}
	pump := newStreamPump(st)
	body := &zapMuxStreamBody{
		pump:        pump,
		ctx:         context.Background(),
		readTimeout: 40 * time.Millisecond,
	}
	defer func() { _ = body.Close() }()

	buf := make([]byte, 64)
	for _, want := range []string{"chunk-1\n", "chunk-2\n"} {
		n, err := body.Read(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("Read() = %q, %v; want %q, nil", string(buf[:n]), err, want)
		}
	}
	_, err := body.Read(buf)
	if err == nil || !strings.Contains(err.Error(), "stream read timeout") {
		t.Fatalf("expected stream read timeout error, got %v", err)
	}
}

type fakeZapBenchStream struct {
	chunks [][]byte
	idx    int
	ctx    context.Context
}

func (f *fakeZapBenchStream) Send([]byte) error       { return nil }
func (f *fakeZapBenchStream) CloseSend() error        { return nil }
func (f *fakeZapBenchStream) Context() context.Context { return f.ctx }
func (f *fakeZapBenchStream) Recv() ([]byte, error) {
	if f.idx >= len(f.chunks) {
		return nil, io.EOF
	}
	b := f.chunks[f.idx]
	f.idx++
	return b, nil
}

func BenchmarkZapMuxStreamBody_64Chunks(b *testing.B) {
	chunk := []byte(`data: {"id":"chatcmpl-bench","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"tok "}}]}` + "\n\n")
	chunks := make([][]byte, 64)
	for i := range chunks {
		chunks[i] = chunk
	}
	ctx := context.Background()
	buf := make([]byte, 4096)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st := &fakeZapBenchStream{chunks: chunks, ctx: ctx}
		pump := newStreamPump(st)
		body := &zapMuxStreamBody{
			pump:        pump,
			ctx:         ctx,
			readTimeout: 30 * time.Second,
		}
		for {
			_, err := body.Read(buf)
			if err == io.EOF {
				break
			}
			if err != nil {
				b.Fatal(err)
			}
		}
		_ = body.Close()
	}
}
