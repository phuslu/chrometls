//go:build linux

package chrometls

import (
	"errors"
	"syscall"
)

// TCPDialerControl adjusts the local Linux stack before connect. Dialer
// installs it automatically; it is exported for callers that manage their own
// net.Dialer.
//
// Review gates:
//   - Keep this implementation Linux-only. A Linux socket cannot acquire the
//     Windows or macOS option order, IP ID policy, or SYN retransmit behaviour;
//     exposing a cross-platform target selector would overstate the guarantee.
//   - This callback must run before connect. Linux TCP_MAXSEG changes the
//     advertised SYN MSS only when set before connection establishment.
//   - Treat profile.mtu as the path MTU used to derive payload MSS
//     (IPv4: MTU-40, IPv6: MTU-60). Do not pass the MTU itself to TCP_MAXSEG.
//     Linux may still select a smaller effective MSS when the route MTU is
//     smaller; a socket option cannot enlarge the path MSS.
//   - TCP_WINDOW_CLAMP requests a scale via Linux's ilog2(space)-15 formula.
//     65535<<n sits at the top of the scale-n range (ilog2(65535<<n)-15 == n),
//     and max(tcp_rmem[2], rmem_max) must be at least 1<<(15+n) (32768<<n,
//     4 MiB for n == 7) or Linux chooses a smaller scale. Do not document the
//     requested scale as guaranteed without checking those sysctls or capturing
//     the SYN.
//   - Do not depend on CAP_NET_ADMIN, SO_RCVBUFFORCE, sysctl writes, raw
//     sockets, or eBPF. The default Dialer path must remain unprivileged.
//   - Apply each independent socket option on a best-effort basis and ignore
//     per-option setsockopt failures (for example MPTCP sockets or restricted
//     sandboxes), while still returning structural c.Control errors.
//   - The Linux TCP option order and non-tunable SYN fields are expected to
//     match local Chrome because both use this same kernel. Do not emulate a
//     different OS here.
func TCPDialerControl(network, address string, c syscall.RawConn) error {
	return applyTCPFingerprintLinux(
		network, address, c, tcpFingerprintProfile{ttl: 64, mtu: 1500, windowScale: 7},
	)
}

func applyTCPFingerprintLinux(
	network, address string, c syscall.RawConn, profile tcpFingerprintProfile,
) error {
	ipv6, ok := tcpFingerprintIPVersion(network, address)
	if !ok {
		return nil
	}
	if c == nil {
		return errors.New("chrometls: nil syscall.RawConn")
	}
	if err := profile.validate(); err != nil {
		return err
	}

	headerLen := 40
	if ipv6 {
		headerLen = 60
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

		if profile.mtu > 0 {
			_ = syscall.SetsockoptInt(
				s, syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, profile.mtu-headerLen,
			)
		}

		// Linux derives the advertised scale from ilog2(space)-15, where space
		// is bounded by min(max(tcp_rmem[2], rmem_max), window_clamp).
		// 65535<<n sits at the top of the scale-n bucket; Linux selects n when
		// max(tcp_rmem[2], rmem_max) is at least 1<<(15+n).
		_ = syscall.SetsockoptInt(
			s, syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP,
			65535<<profile.windowScale,
		)
	})
}
