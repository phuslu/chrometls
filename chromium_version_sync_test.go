package chrometls_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/phuslu/chrometls/http2"
)

// TestChromiumVersionSync guards against partial Chromium upgrades:
// CHROMIUM_VERSION, http2.ChromeFingerprintVersion, Chrome Root Store files,
// libchrometls/chrome_tls.cc's audited snapshot header, and the embedded native
// libraries' version metadata must all match.
func TestChromiumVersionSync(t *testing.T) {
	rawVer, err := os.ReadFile("CHROMIUM_VERSION")
	if err != nil {
		t.Fatalf("read CHROMIUM_VERSION: %v", err)
	}
	version := strings.TrimSpace(string(rawVer))
	major, minor, buildNum, patch := parseFourPartVersion(t, version)

	if got := http2.ChromeFingerprintVersion; got != version {
		t.Errorf("http2.ChromeFingerprintVersion = %q, want %q (from CHROMIUM_VERSION)", got, version)
	}

	// Verify Chrome Root Store generated files match the Chromium major version.
	wantMajorMarker := fmt.Sprintf("Chromium %d's", major)
	for _, name := range []string{"chrome_defaults.go", "chrome_trust_anchors.go"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Errorf("read %s: %v", name, err)
			continue
		}
		if !strings.Contains(string(data), wantMajorMarker) {
			t.Errorf("%s does not reference %q", name, wantMajorMarker)
		}
	}

	// Verify libchrometls/chrome_tls.cc audited snapshot header matches CHROMIUM_VERSION
	// and checked-out submodule commits.
	ccData, err := os.ReadFile(filepath.Join("libchrometls", "chrome_tls.cc"))
	if err != nil {
		t.Fatalf("read libchrometls/chrome_tls.cc: %v", err)
	}
	ccText := string(ccData)
	checkSnapshotField(t, ccText, "Chromium", version)
	if rev, ok := gitHeadIfRepo("boringssl"); ok {
		checkSnapshotField(t, ccText, "BoringSSL", rev)
	}
	if rev, ok := gitHeadIfRepo("brotli"); ok {
		checkSnapshotField(t, ccText, "Brotli", rev)
	}

	// Verify all bundled native libraries exist and carry matching version metadata.
	embedded := []string{
		"chrometls-linux-amd64.so",
		"chrometls-linux-arm64.so",
		"chrometls-linux-arm.so",
		"chrometls-darwin-amd64.dylib",
		"chrometls-darwin-arm64.dylib",
		"chrometls-windows-amd64.dll",
		"chrometls-windows-arm64.dll",
	}
	wantDarwinVer := fmt.Sprintf("%d.%d.0", major, minor)
	wantUTF16 := encodeUTF16LE(version)
	for _, name := range embedded {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Errorf("read %s: %v", name, err)
			continue
		}
		if len(data) == 0 {
			t.Errorf("%s is empty", name)
			continue
		}
		switch filepath.Ext(name) {
		case ".dylib":
			gotVer, err := readMachOCurrentVersion(data)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if gotVer != wantDarwinVer {
				t.Errorf("%s: LC_ID_DYLIB current_version = %q, want %q (rebuild with `cd libchrometls && zig build embed`)", name, gotVer, wantDarwinVer)
			}
		case ".dll":
			fileVer, prodVer, err := readPEFixedVersions(data)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			wantFixed := fmt.Sprintf("%d.%d.%d.%d", major, minor, buildNum, patch)
			if fileVer != wantFixed || prodVer != wantFixed {
				t.Errorf("%s: VS_FIXEDFILEINFO FILEVERSION=%q PRODUCTVERSION=%q, want %q (rebuild with `cd libchrometls && zig build embed`)", name, fileVer, prodVer, wantFixed)
			}
			if bytes.Count(data, wantUTF16) < 2 {
				t.Errorf("%s: VERSIONINFO UTF-16LE string table missing %q", name, version)
			}
		}
	}
}

func parseFourPartVersion(t *testing.T, v string) (uint16, uint16, uint16, uint16) {
	t.Helper()
	parts := strings.Split(v, ".")
	if len(parts) != 4 {
		t.Fatalf("invalid CHROMIUM_VERSION %q: want 4 dot-separated numbers", v)
	}
	var out [4]uint16
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			t.Fatalf("invalid CHROMIUM_VERSION %q component %q: %v", v, p, err)
		}
		out[i] = uint16(n)
	}
	return out[0], out[1], out[2], out[3]
}

func checkSnapshotField(t *testing.T, text, label, want string) {
	t.Helper()
	re := regexp.MustCompile(`(?m)^//\s+` + regexp.QuoteMeta(label) + `\s+(\S+)`)
	m := re.FindStringSubmatch(text)
	if len(m) != 2 {
		t.Errorf("libchrometls/chrome_tls.cc: missing audited snapshot line for %s", label)
		return
	}
	if m[1] != want {
		t.Errorf("libchrometls/chrome_tls.cc: audited %s = %q, want %q", label, m[1], want)
	}
}

func gitHeadIfRepo(dir string) (string, bool) {
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		return "", false
	}
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

func readMachOCurrentVersion(data []byte) (string, error) {
	if len(data) < 32 {
		return "", fmt.Errorf("file too short for Mach-O header")
	}
	if magic := binary.LittleEndian.Uint32(data[0:4]); magic != 0xfeedfacf {
		return "", fmt.Errorf("unexpected Mach-O magic 0x%08x", magic)
	}
	ncmds := binary.LittleEndian.Uint32(data[16:20])
	off := 32
	for range ncmds {
		if off+8 > len(data) {
			break
		}
		cmd := binary.LittleEndian.Uint32(data[off : off+4])
		cmdsize := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		if cmd == 0xd && off+24 <= len(data) { // LC_ID_DYLIB
			cur := binary.LittleEndian.Uint32(data[off+16 : off+20])
			return fmt.Sprintf("%d.%d.%d", cur>>16, (cur>>8)&0xff, cur&0xff), nil
		}
		if cmdsize <= 0 {
			break
		}
		off += cmdsize
	}
	return "", fmt.Errorf("LC_ID_DYLIB load command not found")
}

func readPEFixedVersions(data []byte) (string, string, error) {
	sig := []byte{0xbd, 0x04, 0xef, 0xfe} // 0xFEEF04BD
	idx := bytes.Index(data, sig)
	if idx == -1 || idx+24 > len(data) {
		return "", "", fmt.Errorf("VS_FIXEDFILEINFO signature not found")
	}
	fms := binary.LittleEndian.Uint32(data[idx+8 : idx+12])
	fls := binary.LittleEndian.Uint32(data[idx+12 : idx+16])
	pms := binary.LittleEndian.Uint32(data[idx+16 : idx+20])
	pls := binary.LittleEndian.Uint32(data[idx+20 : idx+24])
	fileVer := fmt.Sprintf("%d.%d.%d.%d", fms>>16, fms&0xffff, fls>>16, fls&0xffff)
	prodVer := fmt.Sprintf("%d.%d.%d.%d", pms>>16, pms&0xffff, pls>>16, pls&0xffff)
	return fileVer, prodVer, nil
}

func encodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:], v)
	}
	return buf
}
