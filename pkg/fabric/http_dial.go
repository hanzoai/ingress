// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package fabric

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/hanzozt/channel/v4"
)

// HTTPDialer is used only for establishing an HTTP backend circuit. An
// unanswered fabric connect can consume the SDK's entire five-second default.
// Reserve its final second for one new circuit to the same authorized service.
// No request, TLS handshake or stream is ever repeated here.
func HTTPDialer(direct *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		service, ok := ServiceName(addr)
		if !ok {
			return direct.DialContext(ctx, network, addr)
		}
		const budget = 5 * time.Second
		limit := budget
		if direct.Timeout > 0 {
			limit = min(limit, direct.Timeout)
		}
		whole, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		deadline, _ := whole.Deadline()
		dial := currentDial()
		attempt := whole
		// A shorter caller or transport deadline stays a single attempt.
		if parent, ok := ctx.Deadline(); limit == budget && (!ok || parent.After(deadline)) {
			first, stop := context.WithDeadline(whole, deadline.Add(-time.Second))
			defer stop()
			attempt = first
		}
		if err := whole.Err(); err != nil {
			return nil, err
		}
		// Never race two dials. Only a nil connection and a typed channel
		// deadline qualify. An authentication, policy or controller error is final.
		conn, err := dial(attempt, service)
		if attempt != whole && conn == nil && channel.IsTimeout(err) && errors.Is(err, context.DeadlineExceeded) && whole.Err() == nil {
			conn, err = dial(whole, service)
		}
		// The SDK can return a connection just as the caller is canceled. Own
		// its cleanup until a successful handoff to the HTTP transport.
		if err == nil {
			err = whole.Err()
		}
		if err != nil && conn != nil {
			_ = conn.Close()
			conn = nil
		}
		return conn, err
	}
}
