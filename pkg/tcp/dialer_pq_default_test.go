package tcp

import (
	"crypto/tls"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/types"
)

func TestTLSDefaultStrictPQWithoutOptInFlag(t *testing.T) {
	cert, err := tls.X509KeyPair(LocalhostCert, LocalhostKey)
	require.NoError(t, err)

	pqRaw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	pqLn := tls.NewListener(pqRaw, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	})
	defer pqLn.Close()
	go fakeServer(t, pqLn)

	classicalRaw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	classicalLn := tls.NewListener(classicalRaw, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	defer classicalLn.Close()
	go fakeServer(t, classicalLn)

	// Zero PQ opt-in flags (RequirePQ: false, PurePQ: false).
	dm := NewDialerManager(nil)
	dm.Update(map[string]*dynamic.TCPServersTransport{
		"default-tls": {
			TLS: &dynamic.TLSClientConfig{
				ServerName: "example.com",
				RootCAs:    []types.FileOrContent{types.FileOrContent(LocalhostCert)},
			},
		},
	})
	dialer, err := dm.Build(&dynamic.TCPServersLoadBalancer{ServersTransport: "default-tls"}, true)
	require.NoError(t, err)

	conn, err := dialer.Dial("tcp", pqRaw.Addr().String(), nil)
	require.NoError(t, err)
	tc := conn.(*tls.Conn)
	assert.Equal(t, uint16(tls.VersionTLS13), tc.ConnectionState().Version)
	assert.Equal(t, tls.MLKEM1024, tc.ConnectionState().CurveID)
	_ = conn.Close()

	// Classical-only server MUST be rejected fail-closed out of the box.
	_, err = dialer.Dial("tcp", classicalRaw.Addr().String(), nil)
	require.Error(t, err)
}
