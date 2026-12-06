//go:build windows

package chrometls

import (
	"errors"
	"fmt"
	"syscall"
)

// controlTCPFingerprint adjusts the local Windows stack before connect.
//
// Review gates:
//   - Winsock documents IP_TTL and IPV6_UNICAST_HOPS as settable. Do not add
//     TCP_WINDOW_CLAMP: it is a Linux-specific option.
//   - Do not add TCP_MAXSEG merely because a constant exists in a Windows
//     header or helper package. Microsoft does not document a per-socket
//     setter, and attempting it would turn best-effort into a dial failure.
//   - profile.mtu and profile.windowScale are target metadata only in this
//     implementation. The native Windows stack supplies SYN MSS and window
//     scale for local Chrome. Keep comments and docs consistent with that
//     distinction.
//   - Use IPV6_UNICAST_HOPS, not the multicast hop option, so the SYN's hop
//     limit changes.
//   - Keep this file Windows-only and do not mutate registry/global TCP
//     settings. Dialer must remain per-socket and work without elevation.
//   - Preserve the same-kernel guarantee: Windows option order, IP ID policy,
//     and retransmit behaviour must come from Windows itself.
func controlTCPFingerprint(network, _ string, c syscall.RawConn) error {
	ipv6, ok := tcpFingerprintIPVersion(network)
	if !ok {
		return nil
	}
	if c == nil {
		return errors.New("chrometls: nil syscall.RawConn")
	}

	profile := tcpFingerprintProfile{ttl: 128, mtu: 1500, windowScale: 8}
	if err := profile.validate(); err != nil {
		return err
	}

	var optionErrs []error
	controlErr := c.Control(func(fd uintptr) {
		s := syscall.Handle(fd)
		note := func(op string, err error) {
			if err != nil {
				optionErrs = append(optionErrs, fmt.Errorf("chrometls: %s: %w", op, err))
			}
		}

		if ipv6 {
			note("set IPv6 unicast hop limit", syscall.SetsockoptInt(
				s, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, profile.ttl,
			))
		} else {
			note("set IPv4 TTL", syscall.SetsockoptInt(
				s, syscall.IPPROTO_IP, syscall.IP_TTL, profile.ttl,
			))
		}

		// Winsock has no documented per-socket MSS or window-scale setter.
		// The native Windows stack supplies those fields for local Chrome.
	})
	return errors.Join(append([]error{controlErr}, optionErrs...)...)
}
