package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
	"time"

	"hanzo.ai/ha/lease"
)

func BenchmarkHanzodLeaseStore_PurePQZAP_Get(b *testing.B) {
	var fakeT testing.T
	srvTLS, cliTLS := makeIngressPurePQPKI(&fakeT)
	if fakeT.Failed() {
		b.Fatal("makeIngressPurePQPKI failed")
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	want := lease.WriterLease{
		Key:       "/hanzo/ha/pg/writer",
		Node:      "dgx",
		Addr:      "10.42.0.10:5432",
		Epoch:     42,
		TTLSec:    30,
		ExpiresAt: time.Now().UTC().Add(30 * time.Second),
		UpdatedAt: time.Now().UTC(),
	}
	wantBytes, _ := json.Marshal(want)
	rpay := encodeTestIngressLeaseResp(true, true, zapLeaseErrOK, 99, wantBytes, "")

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hs, err := readLEFrame(conn)
				if err != nil {
					return
				}
				if _, ok := decodeZAPNodeIDHandshake(hs); !ok {
					return
				}
				if err := writeLEFrame(conn, encodeZAPNodeIDHandshake("mock-hanzod")); err != nil {
					return
				}
				for {
					raw, err := readLEFrame(conn)
					if err != nil {
						return
					}
					corrID, flag, inner, ok := unwrapZAPCorrelated(raw)
					if !ok || flag != zapReqFlagReq {
						return
					}
					op, _, ok := decodeZAPRaw(inner)
					if !ok || op != zapOpLeaseGet {
						return
					}
					if err := writeLEFrame(conn, wrapZAPCorrelated(corrID, zapReqFlagResp, encodeZAPRaw(zapOpLeaseGetResp, rpay))); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	store, err := newHanzodLeaseStore([]string{"zap+pq://" + ln.Addr().String()}, cliTLS, "", true, true)
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	// Warm up persistent Pure-PQ mTLS connection.
	if rec, err := store.Get(ctx, want.Key); err != nil || !rec.Exists || rec.Lease.Epoch != 42 {
		b.Fatalf("warmup failed: rec=%+v err=%v", rec, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec, err := store.Get(ctx, want.Key)
		if err != nil || !rec.Exists {
			b.Fatalf("Get failed: rec=%+v err=%v", rec, err)
		}
	}
}

func BenchmarkZAPLeaseWire_EncodeDecode(b *testing.B) {
	want := lease.WriterLease{
		Key:   "/hanzo/ha/pg/writer",
		Node:  "dgx",
		Addr:  "10.42.0.10:5432",
		Epoch: 42,
	}
	wantBytes, _ := json.Marshal(want)
	rpay := encodeTestIngressLeaseResp(true, true, zapLeaseErrOK, 99, wantBytes, "")
	respWire := wrapZAPCorrelated(7, zapReqFlagResp, encodeZAPRaw(zapOpLeaseGetResp, rpay))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := wrapZAPCorrelated(7, zapReqFlagReq, encodeZAPRaw(zapOpLeaseGet, encodeZAPLeaseGetReq("/hanzo/ha/pg/writer")))
		if len(req) == 0 {
			b.Fatal("empty req")
		}
		_, flag, inner, ok := unwrapZAPCorrelated(respWire)
		if !ok || flag != zapReqFlagResp {
			b.Fatal("unwrap failed")
		}
		op, pay, ok := decodeZAPRaw(inner)
		if !ok || op != zapOpLeaseGetResp {
			b.Fatal("decode raw failed")
		}
		parsed, ok := decodeZAPLeaseResp(pay)
		if !ok || !parsed.Exists {
			b.Fatal("decode resp failed")
		}
		_ = binary.LittleEndian
	}
}
