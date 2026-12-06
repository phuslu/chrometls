//go:build !linux && !windows && !darwin

package chrometls

import "syscall"

// TCPDialerControl is the intentional no-op fallback for platforms without a
// reviewed local TCP profile. Dialer installs it automatically; it is exported
// for callers that manage their own net.Dialer.
//
// Review gates:
//   - Return nil so an otherwise supported build keeps normal net.Dialer
//     behaviour. Returning an error here would break all dials on the fallback
//     platform merely because fingerprinting is unavailable.
//   - Keep the build constraint complementary to Linux, Windows, and Darwin.
//     The _zzz.go suffix is not a recognized GOOS suffix, so the explicit tag is
//     what prevents duplicate TCPDialerControl definitions.
//   - A future implementation must profile only its own host kernel. Remove
//     that platform from this constraint instead of creating a cross-platform
//     selector.
func TCPDialerControl(_, _ string, _ syscall.RawConn) error {
	return nil
}
