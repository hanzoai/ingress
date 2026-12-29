package quasarha

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	haingress "hanzo.ai/ha/ingress"
)

func TestHTTPWriterLogsTransitionsWithoutDrainedSockets(t *testing.T) {
	var buf bytes.Buffer
	p := New(nil, nil)
	logger := zerolog.New(&buf)
	p.writerLogger = &logger
	r := haingress.Route{Name: "git-http", Protocol: haingress.ProtocolHTTP, Mode: haingress.ModePinnedWriter, LeaseKey: "git", FencedClosed: true, Error: "lease store read failed: private-detail"}
	for range 3 {
		require.Empty(t, p.admitRoute(r))
	}
	require.Equal(t, 1, strings.Count(buf.String(), "Writer route fenced closed"))
	require.Contains(t, buf.String(), `"drainedConnections":0`)
	require.Contains(t, buf.String(), `"reason":"lease store read failed"`)
	require.NotContains(t, buf.String(), "private-detail")
	r.FencedClosed = false
	r.Error = ""
	r.WriterEpoch = 2
	r.ExpiresAt = time.Now().Add(time.Minute)
	r.Backends = []haingress.Backend{{Address: "127.0.0.1:3030", NodeID: "local", Healthy: true}}
	for range 2 {
		require.Len(t, p.admitRoute(r), 1)
	}
	require.Equal(t, 1, strings.Count(buf.String(), "Writer route recovered"))
	r.FencedClosed = true
	r.Error = "active lease holder failed live probe"
	require.Empty(t, p.admitRoute(r))
	require.Contains(t, buf.String(), `"reason":"writer probe failed"`)
	require.Equal(t, 2, strings.Count(buf.String(), "Writer route fenced closed"))
}
