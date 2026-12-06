package chrometls

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// tcpFingerprintProfile describes the subset of TCP/IP behaviour that can be
// tuned through net.Dialer.Control. Each host build supplies its own profile.
type tcpFingerprintProfile struct {
	ttl         int
	mtu         int
	windowScale uint8
}

func (p tcpFingerprintProfile) validate() error {
	if p.ttl < 1 || p.ttl > 255 {
		return fmt.Errorf("chrometls: TCP fingerprint TTL %d is outside 1..255", p.ttl)
	}
	// Minimum non-zero MTU must leave at least Linux's TCP_MIN_MSS (88 bytes)
	// after a 60-byte IPv6+TCP header.
	if p.mtu != 0 && p.mtu < 148 {
		return fmt.Errorf("chrometls: TCP fingerprint MTU %d is too small", p.mtu)
	}
	if p.windowScale > 14 {
		return fmt.Errorf("chrometls: TCP fingerprint window scale %d is outside 0..14", p.windowScale)
	}
	return nil
}

func tcpFingerprintIPVersion(network, address string) (ipv6, ok bool) {
	switch network {
	case "tcp4":
		return false, true
	case "tcp6":
		if host, _, err := net.SplitHostPort(address); err == nil {
			if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().Is4() {
				return false, true
			}
		}
		return true, true
	default:
		return false, false
	}
}

// dialerWithTCPFingerprint installs the build-selected control without
// changing the caller's net.Dialer. Built-in fingerprint settings run first so
// an application callback can deliberately override an individual socket
// option.
//
// Review gates:
//   - Keep the platform implementation of controlTCPFingerprint in exactly one
//     build-tagged file. Multiple definitions break compilation; an untagged
//     definition would silently replace the local-platform guarantee.
//   - Preserve net.Dialer semantics: ControlContext takes precedence over
//     Control when both are set. Do not invoke both application callbacks.
//   - Clone nd before assigning callbacks. Mutating a caller-owned dialer can
//     race with concurrent dials and violates the net.Dialer-style API.
//   - When disabled is true, do not install the built-in control and do not
//     discard an application's existing Control or ControlContext.
//   - Keep the built-in callback ahead of the application callback. This lets
//     callers explicitly override a profile field without losing the rest of
//     the local Chrome setup.
func dialerWithTCPFingerprint(nd *net.Dialer, disabled bool) *net.Dialer {
	if disabled {
		if nd == nil {
			return &net.Dialer{}
		}
		return nd
	}
	if nd == nil {
		return &net.Dialer{Control: controlTCPFingerprint}
	}

	cloned := *nd
	switch {
	case cloned.ControlContext != nil:
		userControl := cloned.ControlContext
		cloned.ControlContext = func(
			ctx context.Context, network, address string, c syscall.RawConn,
		) error {
			if err := controlTCPFingerprint(network, address, c); err != nil {
				return err
			}
			return userControl(ctx, network, address, c)
		}
	case cloned.Control != nil:
		userControl := cloned.Control
		cloned.Control = func(network, address string, c syscall.RawConn) error {
			if err := controlTCPFingerprint(network, address, c); err != nil {
				return err
			}
			return userControl(network, address, c)
		}
	default:
		cloned.Control = controlTCPFingerprint
	}
	return &cloned
}
