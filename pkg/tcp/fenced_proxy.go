package tcp

import (
	"errors"

	"github.com/hanzoai/ha"
	haingress "github.com/hanzoai/ha/ingress"
	"github.com/hanzoai/ha/quasarha"
	"github.com/rs/zerolog/log"
)

// FencedProxyOptions configures optional Quasar certificate and monotonic epoch
// fencing checks on a FencedProxy.
type FencedProxyOptions struct {
	RouteName string
	Epoch     uint64
	Tracker   *haingress.EpochConnectionTracker
	Lease     *ha.Lease
	Fence     *ha.EpochFence
	Authority *quasarha.Authority
	Cert      *quasarha.LeaseCertificate
}

// FencedProxy wraps a TCP Handler with Quasar-backed monotonic epoch fencing
// and active stale-connection draining via ha/ingress.EpochConnectionTracker.
//
// Whenever the pinned writer advances to a higher epoch (or fails closed to
// epoch 0 on quorum loss), EpochConnectionTracker.AdvanceEpoch closes every
// active client connection registered under a superseded epoch, interrupting
// ongoing TCP copies and preventing split-brain writes to a deposed primary.
type FencedProxy struct {
	next      Handler
	routeName string
	epoch     uint64
	tracker   *haingress.EpochConnectionTracker
	lease     *ha.Lease
	fence     *ha.EpochFence
	authority *quasarha.Authority
	cert      *quasarha.LeaseCertificate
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
	return &FencedProxy{
		next:      next,
		routeName: opts.RouteName,
		epoch:     opts.Epoch,
		tracker:   opts.Tracker,
		lease:     opts.Lease,
		fence:     opts.Fence,
		authority: opts.Authority,
		cert:      opts.Cert,
	}, nil
}

// ServeTCP admits conn iff the proxy's epoch and optional Quasar certificate
// are current, registers conn in the tracker for active failover draining, and
// forwards to the wrapped TCP handler. Stale or uncertified connections are
// closed immediately without dialing any backend.
func (p *FencedProxy) ServeTCP(conn WriteCloser) {
	if p.authority != nil {
		if err := p.authority.VerifyLeaseCert(p.cert); err != nil {
			log.Warn().
				Err(err).
				Str("route", p.routeName).
				Uint64("epoch", p.epoch).
				Msg("Rejecting TCP connection: invalid Quasar lease certificate")
			_ = conn.Close()
			return
		}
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
			Msg("Rejecting TCP connection: superseded writer epoch")
		_ = conn.Close()
		return
	}
	defer p.tracker.Unregister(p.routeName, conn)

	p.next.ServeTCP(conn)
}
