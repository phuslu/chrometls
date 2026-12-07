package chrometls

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"slices"
)

// ClientHelloInfo summarizes the ClientHello message sent by a TLS client.
// It embeds crypto/tls.ClientHelloInfo so callers can pass &hello.ClientHelloInfo
// directly to crypto/tls-compatible helpers (such as x/crypto/acme/autocert or
// JA4 fingerprinters), while providing Context() and Raw without relying on
// unexported crypto/tls fields.
//
// Lifetime: each *ClientHelloInfo passed to ServerConfig.GetConfigForClient or
// ServerConfig.GetCertificate is allocated for that handshake and is never
// reused, pooled, or mutated by chrometls. Callers may safely retain the
// pointer or any of its slices beyond the callback, for the lifetime of the
// connection or longer. Call Clone if you need an independent mutable copy or
// want a compact copy detached from the internal parsing slab.
type ClientHelloInfo struct {
	tls.ClientHelloInfo

	// Raw contains the raw ClientHello handshake message body bytes (starting at
	// client_version, without the 4-byte TLS handshake header).
	Raw []byte

	ctx context.Context
}

// Context returns the context of the handshake in progress.
func (c *ClientHelloInfo) Context() context.Context {
	if c == nil || c.ctx == nil {
		return context.Background()
	}
	return c.ctx
}

// Clone returns a deep copy of c with independently allocated slices.
// It returns nil if c is nil.
func (c *ClientHelloInfo) Clone() *ClientHelloInfo {
	if c == nil {
		return nil
	}
	return &ClientHelloInfo{
		ClientHelloInfo: tls.ClientHelloInfo{
			CipherSuites:      slices.Clone(c.CipherSuites),
			ServerName:        c.ServerName,
			SupportedCurves:   slices.Clone(c.SupportedCurves),
			SupportedPoints:   slices.Clone(c.SupportedPoints),
			SignatureSchemes:  slices.Clone(c.SignatureSchemes),
			SupportedProtos:   slices.Clone(c.SupportedProtos),
			SupportedVersions: slices.Clone(c.SupportedVersions),
			Extensions:        slices.Clone(c.Extensions),
			Conn:              c.Conn,
			HelloRetryRequest: c.HelloRetryRequest,
		},
		Raw: bytes.Clone(c.Raw),
		ctx: c.ctx,
	}
}

const (
	extServerName          uint16 = 0x0000
	extSupportedGroups     uint16 = 0x000a
	extECPointFormats      uint16 = 0x000b
	extSignatureAlgorithms uint16 = 0x000d
	extALPN                uint16 = 0x0010
	extSupportedVersions   uint16 = 0x002b
)

type clientHelloSlab struct {
	info    ClientHelloInfo
	rawBuf  [2048]byte
	ciphers [32]uint16
	exts    [24]uint16
	curves  [12]tls.CurveID
	sigs    [20]tls.SignatureScheme
	vers    [8]uint16
	points  [4]uint8
	protos  [4]string
}

func internALPN(b []byte) string {
	switch string(b) {
	case "h2":
		return "h2"
	case "http/1.1":
		return "http/1.1"
	case "http/1.0":
		return "http/1.0"
	case "acme-tls/1":
		return "acme-tls/1"
	default:
		return string(b)
	}
}

// parseServerClientHello parses a raw TLS ClientHello message body (as exposed
// by BoringSSL's SSL_CLIENT_HELLO.client_hello) into a ClientHelloInfo.
// GREASE values and wire ordering are preserved to match crypto/tls.
// raw is copied into the returned ClientHelloInfo.Raw so callers may reuse
// raw immediately after parseServerClientHello returns.
func parseServerClientHello(raw []byte, conn net.Conn, ctx context.Context) *ClientHelloInfo {
	slab := new(clientHelloSlab)
	info := &slab.info
	info.Conn = conn
	info.ctx = ctx
	if len(raw) > 0 {
		if len(raw) <= len(slab.rawBuf) {
			copy(slab.rawBuf[:len(raw)], raw)
			info.Raw = slab.rawBuf[:len(raw):len(raw)]
		} else {
			owned := make([]byte, len(raw))
			copy(owned, raw)
			info.Raw = owned
		}
	}

	// Minimum ClientHello body: version(2) + random(32) + session_id_len(1)
	// + cipher_suites_len(2) + compression_methods_len(1) = 38 bytes.
	if len(raw) < 38 {
		return info
	}

	legacyVersion := binary.BigEndian.Uint16(raw[0:2])
	off := 2 + 32 // skip legacy_version and random

	// legacy_session_id
	sessionIDLen := int(raw[off])
	off++
	if off+sessionIDLen > len(raw) {
		return info
	}
	off += sessionIDLen

	// cipher_suites
	if off+2 > len(raw) {
		return info
	}
	ciphersLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if ciphersLen%2 != 0 || off+ciphersLen > len(raw) {
		return info
	}
	if ciphersLen > 0 {
		n := ciphersLen / 2
		var ciphers []uint16
		if n <= len(slab.ciphers) {
			ciphers = slab.ciphers[:n:n]
		} else {
			ciphers = make([]uint16, n)
		}
		for i := range ciphers {
			ciphers[i] = binary.BigEndian.Uint16(raw[off+i*2 : off+i*2+2])
		}
		info.CipherSuites = ciphers
	}
	off += ciphersLen

	// legacy_compression_methods
	if off >= len(raw) {
		return info
	}
	compLen := int(raw[off])
	off++
	if off+compLen > len(raw) {
		return info
	}
	off += compLen

	// extensions (optional)
	if off+2 <= len(raw) {
		extsLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
		off += 2
		if off+extsLen <= len(raw) {
			extEnd := off + extsLen
			info.Extensions = slab.exts[:0]
			for off+4 <= extEnd {
				extType := binary.BigEndian.Uint16(raw[off : off+2])
				extDataLen := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
				off += 4
				if off+extDataLen > extEnd {
					break
				}
				extData := raw[off : off+extDataLen]
				off += extDataLen

				info.Extensions = append(info.Extensions, extType)

				switch extType {
				case extServerName:
					info.ServerName = parseServerNameExtension(extData)
				case extSupportedGroups:
					info.SupportedCurves = parseSupportedGroupsExtension(extData, slab.curves[:0])
				case extECPointFormats:
					info.SupportedPoints = parseECPointFormatsExtension(extData, slab.points[:0])
				case extSignatureAlgorithms:
					info.SignatureSchemes = parseSignatureAlgorithmsExtension(extData, slab.sigs[:0])
				case extALPN:
					info.SupportedProtos = parseALPNExtension(extData, slab.protos[:0])
				case extSupportedVersions:
					info.SupportedVersions = parseSupportedVersionsExtension(extData, slab.vers[:0])
				}
			}
			info.Extensions = info.Extensions[:len(info.Extensions):len(info.Extensions)]
		}
	}

	if len(info.SupportedVersions) == 0 {
		info.SupportedVersions = supportedVersionsFromMax(legacyVersion, slab.vers[:0])
	}

	return info
}

func parseServerNameExtension(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return ""
	}
	pos := 2
	end := 2 + listLen
	for pos+3 <= end {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return ""
		}
		if nameType == 0 {
			name := data[pos : pos+nameLen]
			if len(name) > 0 && name[len(name)-1] == '.' {
				name = name[:len(name)-1]
			}
			return string(name)
		}
		pos += nameLen
	}
	return ""
}

func parseSupportedGroupsExtension(data []byte, dst []tls.CurveID) []tls.CurveID {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 || 2+listLen > len(data) {
		return nil
	}
	n := listLen / 2
	var out []tls.CurveID
	if n <= cap(dst) {
		out = dst[:n:n]
	} else {
		out = make([]tls.CurveID, n)
	}
	for i := range out {
		out[i] = tls.CurveID(binary.BigEndian.Uint16(data[2+i*2 : 2+i*2+2]))
	}
	return out
}

func parseECPointFormatsExtension(data []byte, dst []uint8) []uint8 {
	if len(data) < 1 {
		return nil
	}
	listLen := int(data[0])
	if 1+listLen > len(data) {
		return nil
	}
	var out []uint8
	if listLen <= cap(dst) {
		out = dst[:listLen:listLen]
	} else {
		out = make([]uint8, listLen)
	}
	copy(out, data[1:1+listLen])
	return out
}

func parseSignatureAlgorithmsExtension(data []byte, dst []tls.SignatureScheme) []tls.SignatureScheme {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 || 2+listLen > len(data) {
		return nil
	}
	n := listLen / 2
	var out []tls.SignatureScheme
	if n <= cap(dst) {
		out = dst[:n:n]
	} else {
		out = make([]tls.SignatureScheme, n)
	}
	for i := range out {
		out[i] = tls.SignatureScheme(binary.BigEndian.Uint16(data[2+i*2 : 2+i*2+2]))
	}
	return out
}

func parseALPNExtension(data []byte, dst []string) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return nil
	}
	pos := 2
	end := 2 + listLen
	protos := dst[:0]
	for pos < end {
		plen := int(data[pos])
		pos++
		if plen == 0 || pos+plen > end {
			if len(protos) == 0 {
				return nil
			}
			return protos
		}
		protos = append(protos, internALPN(data[pos:pos+plen]))
		pos += plen
	}
	if len(protos) == 0 {
		return nil
	}
	return protos[:len(protos):len(protos)]
}

func parseSupportedVersionsExtension(data []byte, dst []uint16) []uint16 {
	if len(data) < 1 {
		return nil
	}
	listLen := int(data[0])
	if listLen%2 != 0 || 1+listLen > len(data) {
		return nil
	}
	n := listLen / 2
	var out []uint16
	if n <= cap(dst) {
		out = dst[:n:n]
	} else {
		out = make([]uint16, n)
	}
	for i := range out {
		out[i] = binary.BigEndian.Uint16(data[1+i*2 : 1+i*2+2])
	}
	return out
}

func supportedVersionsFromMax(maxVersion uint16, dst []uint16) []uint16 {
	all := [...]uint16{tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}
	out := dst[:0]
	for _, v := range all {
		if v <= maxVersion {
			out = append(out, v)
		}
	}
	return out[:len(out):len(out)]
}
