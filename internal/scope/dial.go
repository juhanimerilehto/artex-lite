package scope

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// DeniedError is returned by DialContext when the gate refuses a target.
type DeniedError struct{ Decision Decision }

func (e *DeniedError) Error() string { return "scope: " + e.Decision.String() }

// IsDenied reports whether err is a scope denial.
func IsDenied(err error) bool {
	var d *DeniedError
	return errors.As(err, &d)
}

// DialContext returns a dial function for http.Transport and similar users.
// It checks the host with the gate, then dials only the approved addresses,
// so a DNS answer that changes after the check (rebinding) is never used.
// A nil base means a zero net.Dialer.
func (g *Gate) DialContext(base *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{}
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("scope: %w", err)
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("scope: bad port %q", portStr)
		}
		d := g.Check(ctx, host)
		if !d.Allowed {
			return nil, &DeniedError{Decision: d}
		}
		var lastErr error
		for _, a := range d.Addrs {
			if !familyOK(network, a) {
				continue
			}
			conn, err := base.DialContext(ctx, network, netip.AddrPortFrom(a, uint16(port)).String())
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("scope: no approved %s address for %s", network, host)
		}
		return nil, lastErr
	}
}

func familyOK(network string, a netip.Addr) bool {
	switch network {
	case "tcp4", "udp4":
		return a.Is4()
	case "tcp6", "udp6":
		return a.Is6()
	default:
		return true
	}
}
