//go:build darwin

package chrometls

import (
	"errors"
	"fmt"
	"syscall"
)

// controlTCPFingerprint adjusts the local macOS stack before connect.
//
// Review gates:
//   - Do not add TCP_MAXSEG as an attempted SYN MSS override. XNU's outgoing
//     SYN MSS comes from tcp_mssopt and the route MTU; pre-connect TCP_MAXSEG
//     does not change the advertised option. Adding it requires packet-capture
//     evidence from a supported macOS release and a comment updating this gate.
//   - XNU chooses at least tcp_win_scale (currently 3) and derives the requested
//     scale from SO_RCVBUF when the buffer is user-sized. A value in
//     (65536<<(n-1), 65536<<n] selects n for the usual n >= 3 range.
//     Verify this formula against XNU tcp_get_max_rwinscale before changing the
//     profile or socket-option value.
//   - SO_RCVBUF both influences window scaling and caps the receive socket
//     buffer. It is an intentional fingerprint/throughput tradeoff, not merely
//     a window-scale setter. Do not remove the cap note from user-facing docs.
//   - Keep IPv4 TTL and IPv6 unicast hop limit separate. Do not use multicast
//     hop options, which do not affect the SYN.
//   - Keep this file Darwin-only. Native XNU supplies MSS, TCP option order,
//     IP ID policy, and retransmit behaviour for local Chrome.
func controlTCPFingerprint(network, _ string, c syscall.RawConn) error {
	ipv6, ok := tcpFingerprintIPVersion(network)
	if !ok {
		return nil
	}
	if c == nil {
		return errors.New("chrometls: nil syscall.RawConn")
	}

	profile := tcpFingerprintProfile{ttl: 64, mtu: 1500, windowScale: 6}
	if err := profile.validate(); err != nil {
		return err
	}

	var optionErrs []error
	controlErr := c.Control(func(fd uintptr) {
		s := int(fd)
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

		// XNU advertises the route MTU-derived MSS in the SYN (tcp_mssopt),
		// so TCP_MAXSEG is intentionally omitted. The kernel derives window
		// scaling from the receive socket buffer; SO_RCVBUF approximates it.
		note("set receive buffer for window scale", syscall.SetsockoptInt(
			s, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 65535<<profile.windowScale,
		))
	})
	return errors.Join(append([]error{controlErr}, optionErrs...)...)
}
