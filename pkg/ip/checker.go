package ip

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Checker allows to check that addresses are in a trusted IPs.
type Checker struct {
	authorizedIPs      []*net.IP
	authorizedIPsNet   []*net.IPNet
	authorizedAddrs    []netip.Addr
	authorizedPrefixes []netip.Prefix
}

// NewChecker builds a new Checker given a list of CIDR-Strings to trusted IPs.
func NewChecker(trustedIPs []string) (*Checker, error) {
	if len(trustedIPs) == 0 {
		return nil, errors.New("no trusted IPs provided")
	}

	checker := &Checker{}

	for _, ipMask := range trustedIPs {
		if ipAddr := net.ParseIP(ipMask); ipAddr != nil {
			checker.authorizedIPs = append(checker.authorizedIPs, &ipAddr)
			if addr, ok := netip.AddrFromSlice(ipAddr); ok {
				checker.authorizedAddrs = append(checker.authorizedAddrs, addr.Unmap())
			}
			continue
		}

		_, ipAddr, err := net.ParseCIDR(ipMask)
		if err != nil {
			return nil, fmt.Errorf("parsing CIDR trusted IPs %s: %w", ipAddr, err)
		}
		checker.authorizedIPsNet = append(checker.authorizedIPsNet, ipAddr)
		if pfx, err := netip.ParsePrefix(ipMask); err == nil {
			if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
			}
			checker.authorizedPrefixes = append(checker.authorizedPrefixes, pfx)
		}
	}

	return checker, nil
}

// IsAuthorized checks if provided request is authorized by the trusted IPs.
func (ip *Checker) IsAuthorized(addr string) error {
	var invalidMatches []string

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}

	ok, err := ip.Contains(host)
	if err != nil {
		return err
	}

	if !ok {
		invalidMatches = append(invalidMatches, addr)
		return fmt.Errorf("%q matched none of the trusted IPs", strings.Join(invalidMatches, ", "))
	}

	return nil
}

// IsTrustedAddr reports whether addr (host:port or bare IP) matches any trusted
// IP or CIDR without allocating error strings on the untrusted path.
func (ip *Checker) IsTrustedAddr(addr string) bool {
	if len(addr) == 0 {
		return false
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ip.containsAddr(ap.Addr())
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return ip.containsAddr(a)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.containsAddr(a)
}

func (ip *Checker) containsAddr(addr netip.Addr) bool {
	a := addr.WithZone("").Unmap()
	for _, authorized := range ip.authorizedAddrs {
		if authorized == a {
			return true
		}
	}
	for _, pfx := range ip.authorizedPrefixes {
		if pfx.Contains(a) {
			return true
		}
	}
	return false
}

// Contains checks if provided address is in the trusted IPs.
func (ip *Checker) Contains(addr string) (bool, error) {
	if len(addr) == 0 {
		return false, errors.New("empty IP address")
	}

	parsedAddr, err := netip.ParseAddr(addr)
	if err != nil {
		return false, fmt.Errorf("unable to parse address: %s: can't parse IP from address %s", addr, addr)
	}

	return ip.containsAddr(parsedAddr), nil
}

// ContainsIP checks if provided address is in the trusted IPs.
func (ip *Checker) ContainsIP(addr net.IP) bool {
	for _, authorizedIP := range ip.authorizedIPs {
		if authorizedIP.Equal(addr) {
			return true
		}
	}

	for _, authorizedNet := range ip.authorizedIPsNet {
		if authorizedNet.Contains(addr) {
			return true
		}
	}

	return false
}
