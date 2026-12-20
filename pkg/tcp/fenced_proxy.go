package tcp

import (
	"errors"
	"time"

	"github.com/rs/zerolog/log"
	"hanzo.ai/ha"
	haingress "hanzo.ai/ha/ingress"
	"hanzo.ai/ha/quasarha"
)

// FencedProxyOptions configures optional Quasar certificate, lease expiry, and
// monotonic epoch fencing checks on a FencedProxy.
type FencedProxyOptions struct {
	RouteName string
	Epoch     uint64
	Tracker   *haingress.EpochConnectionTracker
	Lease     *ha.Lease
	Fence     *ha.EpochFence
	Authority *quasarha.Authority
	Cert      *quasarha.LeaseCertificate
	// ExpiresAt optionally enforces hard lease expiration on the TCP hot path:
	// when non-zero, any connection arriving at or after ExpiresAt is rejected
	// fail-closed without dialing the backend.
	ExpiresAt time.Time
	// ExpiresAtFunc optionally reads a live-updated lease expiration timestamp
	// (for example from an atomic timestamp updated on lease renewal without
	// rebuilding dynamic router configuration). When non-nil and returning a
	// non-zero time, it supersedes the static ExpiresAt snapshot.
	ExpiresAtFunc func() time.Time
	// Now optionally overrides time.Now for deterministic expiry testing.
	Now func() time.Time
}

// FencedProxy wraps a TCP Handler with Quasar-backed monotonic epoch fencing
// and active stale-connection draining via ha/ingress.EpochConnectionTracker.
//
// Whenever the pinned writer advances to a higher epoch (or fails closed to
// epoch 0 on quorum loss), EpochConnectionTracker.AdvanceEpoch closes every
// active client connection registered under a superseded epoch, interrupting
// ongoing TCP copies and preventing split-brain writes to a deposed primary.
type FencedProxy struct {
	next          Handler
	routeName     string
	epoch         uint64
	tracker       *haingress.EpochConnectionTracker
	lease         *ha.Lease
	fence         *ha.EpochFence
	authority     *quasarha.Authority
	cert          *quasarha.LeaseCertificate
	certErr       error
	expiresAt     time.Time
	expiresAtFunc func() time.Time
	now           func() time.Time
}

// NewFencedProxy wraps next with epoch fencing and active connection draining.
func NewFencedProxy(next Handler, opts FencedProxyOptions) (*FencedProxy, error) {
	if next == nil {
		return nil, errors.New("tcp: fenced proxy requires a non-nil handler")
	}
	if opts.RouteName == "" {
		return nil, errors.New("tcp: fenced proxy requires a route name")
	}
	if opts.Epoch == 0 {
		return nil, errors.New("tcp: fenced proxy requires a positive epoch")
	}
	if opts.Tracker == nil {
		return nil, errors.New("tcp: fenced proxy requires an epoch connection tracker")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	// Cert, lease, and authority on a FencedProxy instance are immutable, so
	// verify the Quasar certificate once here rather than repeating ML-DSA-65
	// signature verification on every accepted TCP connection.
	var certErr error
	if opts.Authority != nil {
		if opts.Lease != nil {
			certErr = opts.Authority.VerifyBoundLeaseGrant(opts.Cert, *opts.Lease)
		} else {
			certErr = opts.Authority.VerifyLeaseCert(opts.Cert)
		}
	}
	return &FencedProxy{
		next:          next,
		routeName:     opts.RouteName,
		epoch:         opts.Epoch,
		tracker:       opts.Tracker,
		lease:         opts.Lease,
		fence:         opts.Fence,
		authority:     opts.Authority,
		cert:          opts.Cert,
		certErr:       certErr,
		expiresAt:     opts.ExpiresAt.UTC(),
		expiresAtFunc: opts.ExpiresAtFunc,
		now:           nowFn,
	}, nil
}

// ServeTCP admits conn iff the route is not fenced closed, the lease has not
// expired, the optional Quasar certificate is validly bound, and the epoch is
// current. Admitted connections are registered in the tracker for active
// failover draining and forwarded to next. Stale, expired, fenced, or
// uncertified connections are closed immediately without dialing any backend.
func (p *FencedProxy) ServeTCP(conn WriteCloser) {
	if p.tracker.IsFenced(p.routeName) {
		log.Warn().
			Str("route", p.routeName).
			Uint64("epoch", p.epoch).
			Msg("Rejecting TCP connection: writer route is fenced closed")
		_ = conn.Close()
		return
	}

	exp := p.expiresAt
	if p.expiresAtFunc != nil {
		if live := p.expiresAtFunc(); !live.IsZero() {
			exp = live.UTC()
		}
	}
	if !exp.IsZero() && !p.now().UTC().Before(exp) {
		log.Warn().
			Str("route", p.routeName).
			Uint64("epoch", p.epoch).
			Time("expiresAt", exp).
			Msg("Rejecting TCP connection: writer lease expired")
		_ = conn.Close()
		return
	}

	if p.certErr != nil {
		log.Warn().
			Err(p.certErr).
			Str("route", p.routeName).
			Uint64("epoch", p.epoch).
			Msg("Rejecting TCP connection: invalid Quasar lease certificate")
		_ = conn.Close()
		return
	}

	if p.fence != nil && p.lease != nil {
		if err := p.fence.Admit(*p.lease); err != nil {
			log.Warn().
				Err(err).
				Str("route", p.routeName).
				Uint64("epoch", p.epoch).
				Msg("Rejecting TCP connection: stale fencing epoch")
			_ = conn.Close()
			return
		}
	}

	if err := p.tracker.Register(p.routeName, p.epoch, conn); err != nil {
		log.Warn().
			Err(err).
			Str("route", p.routeName).
			Uint64("epoch", p.epoch).
			Msg("Rejecting TCP connection: superseded or fenced writer epoch")
		_ = conn.Close()
		return
	}
	defer p.tracker.Unregister(p.routeName, conn)

	p.next.ServeTCP(conn)
}
