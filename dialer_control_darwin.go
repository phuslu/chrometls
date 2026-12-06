//go:build darwin

package chrometls

import (
	"errors"
	"syscall"
)

// TCPDialerControl adjusts the local macOS stack before connect. Dialer
// installs it automatically; it is exported for callers that manage their own
// net.Dialer.
//
// Review gates:
//   - Do not add TCP_MAXSEG as an attempted SYN MSS override. XNU's outgoing
//     SYN MSS comes from tcp_mssopt and the route MTU; pre-connect TCP_MAXSEG
//     does not change the advertised option. Adding it requires packet-capture
//     evidence from a supported macOS release and a comment updating this gate.
//   - XNU chooses at least tcp_win_scale (currently 3) and derives the requested
//     scale from SO_RCVBUF when the buffer is user-sized by looping while
//     (TCP_MAXWIN << scale) < limit (with TCP_MAXWIN == 65535). A value in
//     (65535<<(n-1), 65535<<n] selects n for the usual n >= 3 range.
//     Verify this formula against XNU tcp_set_max_rwinscale before changing the
//     profile or socket-option value.
//   - SO_RCVBUF sets SB_USRSIZE and clears SB_AUTOSIZE, fixing the per-socket
//     receive buffer ceiling (sb_hiwat) and disabling XNU receive-buffer
//     auto-tuning. It is an intentional fingerprint/throughput tradeoff, not
//     merely a window-scale setter. Do not remove the cap note from user-facing
//     docs.
//   - Apply each independent socket option on a best-effort basis and ignore
//     per-option setsockopt failures (such as ENOBUFS when kern.ipc.maxsockbuf
//     is smaller than the requested SO_RCVBUF), while still returning structural
//     c.Control errors.
//   - Keep IPv4 TTL and IPv6 unicast hop limit separate. Do not use multicast
//     hop options, which do not affect the SYN.
//   - Keep this file Darwin-only. Native XNU supplies MSS, TCP option order,
//     IP ID policy, and retransmit behaviour for local Chrome.
func TCPDialerControl(network, address string, c syscall.RawConn) error {
	ipv6, ok := tcpFingerprintIPVersion(network, address)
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

	return c.Control(func(fd uintptr) {
		s := int(fd)

		if ipv6 {
			_ = syscall.SetsockoptInt(
				s, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, profile.ttl,
			)
		} else {
			_ = syscall.SetsockoptInt(
				s, syscall.IPPROTO_IP, syscall.IP_TTL, profile.ttl,
			)
		}

		// XNU advertises the route MTU-derived MSS in the SYN (tcp_mssopt),
		// so TCP_MAXSEG is intentionally omitted. The kernel derives window
		// scaling from the receive socket buffer; SO_RCVBUF approximates it.
		_ = syscall.SetsockoptInt(
			s, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 65535<<profile.windowScale,
		)
	})
}
