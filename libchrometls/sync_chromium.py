#!/usr/bin/env python3
"""Sync chrometls pins and Chrome Root Store data against an upstream Chromium tag.

Examples:
  # Inspect the latest Chromium Stable release without modifying files:
  python3 libchrometls/sync_chromium.py --latest-stable --check

  # Inspect a specific Chromium release tag:
  python3 libchrometls/sync_chromium.py 158.0.8127.108 --check

  # Update CHROMIUM_VERSION, boringssl/brotli submodules, and trust anchors:
  python3 libchrometls/sync_chromium.py 158.0.8127.108 --apply

  # Regenerate chrome_defaults.go and chrome_trust_anchors.go for current version:
  python3 libchrometls/sync_chromium.py --regen-trust-anchors

  # Show unified diffs of Chromium TLS/HTTP2/UA audit files between current and target:
  python3 libchrometls/sync_chromium.py 158.0.8127.108 --diff-audit

  # Verify local version pins, snapshot headers, and embedded binary metadata (offline):
  python3 libchrometls/sync_chromium.py --verify
"""

from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import json
import os
import pathlib
import re
import struct
import subprocess
import sys
import urllib.error
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CHROMIUM_VERSION_FILE = REPO_ROOT / "CHROMIUM_VERSION"
BORINGSSL_DIR = REPO_ROOT / "boringssl"
BROTLI_DIR = REPO_ROOT / "brotli"
CHROME_DEFAULTS_FILE = REPO_ROOT / "chrome_defaults.go"
CHROME_TRUST_ANCHORS_FILE = REPO_ROOT / "chrome_trust_anchors.go"
CHROME_TLS_CC_FILE = REPO_ROOT / "libchrometls" / "chrome_tls.cc"
HTTP2_FINGERPRINT_FILE = REPO_ROOT / "http2" / "chrome_fingerprint.go"

EMBEDDED_LIBS = [
    "chrometls-linux-amd64.so",
    "chrometls-linux-arm64.so",
    "chrometls-linux-arm.so",
    "chrometls-darwin-amd64.dylib",
    "chrometls-darwin-arm64.dylib",
    "chrometls-windows-amd64.dll",
    "chrometls-windows-arm64.dll",
]

CHROMIUM_DASH_STABLE_URL = (
    "https://chromiumdash.appspot.com/fetch_releases"
    "?channel=Stable&platform=Linux&num=1"
)

AUDIT_FILES = [
    "net/socket/ssl_client_socket_impl.cc",
    "net/ssl/ssl_config_service.cc",
    "net/ssl/cert_compression.cc",
    "net/base/features.cc",
    "net/http/http_network_session.cc",
    "net/spdy/spdy_session.cc",
    "components/embedder_support/user_agent_utils.cc",
]


def http_get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "chrometls-sync/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_latest_stable_version() -> str:
    data = json.loads(http_get(CHROMIUM_DASH_STABLE_URL).decode("utf-8"))
    if not data or "version" not in data[0]:
        raise RuntimeError(f"unexpected Chromium Dash response: {data!r}")
    return data[0]["version"]


def fetch_chromium_file(version: str, rel_path: str, source: str = "auto") -> bytes:
    """Fetch a single file from upstream Chromium at the given release tag."""
    rel_path = rel_path.lstrip("/")
    errors: list[str] = []

    if source == "auto":
        order = ("github", "googlesource")
    else:
        order = (source,)

    for backend in order:
        try:
            if backend == "github":
                url = (
                    f"https://raw.githubusercontent.com/chromium/chromium/"
                    f"{version}/{rel_path}"
                )
                return http_get(url)
            if backend == "googlesource":
                url = (
                    f"https://chromium.googlesource.com/chromium/src/+/"
                    f"{version}/{rel_path}?format=TEXT"
                )
                return base64.b64decode(http_get(url))
            raise ValueError(f"unknown source backend: {backend}")
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            errors.append(f"{backend}: {exc}")

    raise RuntimeError(
        f"failed to fetch Chromium {version}:{rel_path} ({'; '.join(errors)})"
    )


def parse_chrome_version(text: str) -> str:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()
    parts = [fields[k] for k in ("MAJOR", "MINOR", "BUILD", "PATCH")]
    return ".".join(parts)


def parse_boringssl_revision(deps_text: str) -> str:
    m = re.search(
        r"""['"]boringssl_revision['"]\s*:\s*['"]([0-9a-f]{40})['"]""",
        deps_text,
    )
    if not m:
        raise RuntimeError("could not find boringssl_revision in DEPS")
    return m.group(1)


def parse_brotli_revision(readme_text: str) -> str:
    for key in ("Revision", "Version"):
        m = re.search(rf"^{key}:\s*([0-9a-f]{{40}})\s*$", readme_text, re.MULTILINE)
        if m:
            return m.group(1)
    raise RuntimeError(
        "could not find 40-hex Revision/Version in third_party/brotli/README.chromium"
    )


def decode_proto_bytes_literal(raw: str) -> bytes:
    """Decode a protobuf text-format byte-string literal body (without outer quotes)."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\":
            out.append(ord(ch))
            i += 1
            continue
        i += 1
        if i >= n:
            raise ValueError(f"trailing backslash in proto string: {raw!r}")
        esc = raw[i]
        if esc == "x" or esc == "X":
            hex_digits = raw[i + 1 : i + 3]
            if len(hex_digits) != 2:
                raise ValueError(f"short hex escape in proto string: {raw!r}")
            out.append(int(hex_digits, 16))
            i += 3
        elif esc in "01234567":
            oct_digits = esc
            i += 1
            for _ in range(2):
                if i < n and raw[i] in "01234567":
                    oct_digits += raw[i]
                    i += 1
                else:
                    break
            out.append(int(oct_digits, 8))
        else:
            simple = {
                "a": 0x07,
                "b": 0x08,
                "f": 0x0C,
                "n": 0x0A,
                "r": 0x0D,
                "t": 0x09,
                "v": 0x0B,
                "\\": 0x5C,
                "'": 0x27,
                '"': 0x22,
            }
            if esc not in simple:
                raise ValueError(f"unsupported escape \\{esc} in proto string: {raw!r}")
            out.append(simple[esc])
            i += 1
    return bytes(out)


def parse_root_store_textproto(text: str) -> tuple[int, list[bytes], list[dict[str, str]]]:
    """Parse version_major, all requested trust_anchor_ids, and tls_trust_anchor additional_certs."""
    ver_m = re.search(r"^\s*version_major:\s*(\d+)\s*$", text, re.MULTILINE)
    if not ver_m:
        raise RuntimeError("could not find version_major in root_store.textproto")
    version_major = int(ver_m.group(1))

    trust_anchor_ids: list[bytes] = []
    tls_intermediates: list[dict[str, str]] = []

    lines = text.splitlines()
    i = 0
    last_comment = ""
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("#"):
            last_comment = stripped.lstrip("#").strip()
            i += 1
            continue
        if stripped == "":
            last_comment = ""
            i += 1
            continue

        block_m = re.match(r"^(trust_anchors|additional_certs)\s*\{\s*$", stripped)
        if not block_m:
            i += 1
            continue

        block_kind = block_m.group(1)
        block_comment = last_comment
        last_comment = ""
        depth = 1
        block_lines: list[str] = []
        i += 1
        while i < len(lines) and depth > 0:
            line = lines[i]
            # Count braces outside quoted strings / comments.
            code = line.split("#", 1)[0]
            depth += code.count("{") - code.count("}")
            if depth > 0:
                block_lines.append(line)
            i += 1

        block_text = "\n".join(block_lines)
        id_m = re.search(
            r'trust_anchor_id:\s*"([^"]+)"(?:\s*(#.*))?',
            block_text,
        )
        sha_m = re.search(r'sha256_hex:\s*"([0-9a-fA-F]{64})"', block_text)
        is_tls_anchor = bool(
            re.search(r"\btls_trust_anchor:\s*true\b", block_text)
        )

        if block_kind == "trust_anchors" and id_m:
            trust_anchor_ids.append(decode_proto_bytes_literal(id_m.group(1)))
        elif block_kind == "additional_certs" and is_tls_anchor:
            if id_m:
                trust_anchor_ids.append(decode_proto_bytes_literal(id_m.group(1)))
            if not sha_m:
                raise RuntimeError(
                    f"additional_certs with tls_trust_anchor=true missing sha256_hex: {block_text}"
                )
            oid_comment = (id_m.group(2).strip() if id_m and id_m.group(2) else "")
            tls_intermediates.append(
                {
                    "subject": block_comment,
                    "oid_comment": oid_comment,
                    "sha256_hex": sha_m.group(1).lower(),
                }
            )

    # Deduplicate and sort lexicographically by raw Trust Anchor ID bytes,
    # matching net::x509_util::EncodeTlsRequestedTrustAnchorIDList.
    trust_anchor_ids = sorted(set(trust_anchor_ids))
    return version_major, trust_anchor_ids, tls_intermediates


def parse_pem_certs_by_sha256(pem_text: str) -> dict[str, str]:
    """Return mapping of lowercase sha256 hex -> single-line DER base64."""
    certs: dict[str, str] = {}
    pattern = re.compile(
        r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----",
        re.DOTALL,
    )
    for m in pattern.finditer(pem_text):
        b64 = "".join(m.group(1).split())
        der = base64.b64decode(b64)
        digest = hashlib.sha256(der).hexdigest()
        certs[digest] = b64
    return certs


def format_chrome_defaults_go(
    major_version: int, root_store_version: int, trust_anchor_ids: list[bytes]
) -> str:
    lines = [
        "package chrometls",
        "",
        "// chromeTrustAnchorIDs is the encoded TLS Requested Trust Anchor IDs list from",
        f"// Chromium {major_version}'s compiled-in Chrome Root Store (root_store version {root_store_version}). Each",
        "// ID is length-prefixed and the list is lexicographically sorted, matching",
        "// net::x509_util::EncodeTlsRequestedTrustAnchorIDList.",
        "var chromeTrustAnchorIDs = []byte{",
    ]
    for tid in trust_anchor_ids:
        if len(tid) == 0 or len(tid) > 255:
            raise RuntimeError(f"invalid Trust Anchor ID length: {len(tid)}")
        encoded = bytes([len(tid)]) + tid
        hex_items = ", ".join(f"0x{b:02x}" for b in encoded)
        lines.append(f"\t{hex_items},")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def format_chrome_trust_anchors_go(
    major_version: int,
    root_store_version: int,
    intermediates: list[dict[str, str]],
    certs_by_sha256: dict[str, str],
) -> str:
    lines = [
        "package chrometls",
        "",
        "import (",
        '\t"crypto/x509"',
        '\t"encoding/base64"',
        '\t"sync"',
        ")",
        "",
        f"// chromeTrustAnchorIntermediateDERBase64 contains the {len(intermediates)} intermediate CA",
        f"// certificates advertised in chromeTrustAnchorIDs from Chromium {major_version}'s",
        f"// compiled-in Chrome Root Store (root_store version {root_store_version}, additional_certs with",
        "// tls_trust_anchor: true).",
        "//",
        "// Servers honoring the TLS trust_anchors extension may omit these",
        "// intermediates and send leaf-only chains. Adding them to",
        "// x509.VerifyOptions.Intermediates (never Roots) allows verification to",
        "// succeed only when they still chain to a root trusted by Roots/system CAs.",
        "var chromeTrustAnchorIntermediateDERBase64 = []string{",
    ]
    for entry in intermediates:
        sha = entry["sha256_hex"]
        if sha not in certs_by_sha256:
            raise RuntimeError(
                f"certificate sha256={sha} not found in additional.certs"
            )
        subject = entry["subject"] or "(unknown)"
        oid = entry["oid_comment"]
        meta = f"{oid}, sha256={sha}" if oid else f"sha256={sha}"
        lines.append(f"\t// {subject} ({meta})")
        lines.append(f'\t"{certs_by_sha256[sha]}",')
    lines.extend(
        [
            "}",
            "",
            "var chromeTrustAnchorIntermediates = sync.OnceValue(func() []*x509.Certificate {",
            "\tcerts := make([]*x509.Certificate, 0, len(chromeTrustAnchorIntermediateDERBase64))",
            "\tfor _, b64 := range chromeTrustAnchorIntermediateDERBase64 {",
            "\t\tder, err := base64.StdEncoding.DecodeString(b64)",
            "\t\tif err != nil {",
            "\t\t\tcontinue",
            "\t\t}",
            "\t\tcert, err := x509.ParseCertificate(der)",
            "\t\tif err != nil {",
            "\t\t\tcontinue",
            "\t\t}",
            "\t\tcerts = append(certs, cert)",
            "\t}",
            "\treturn certs",
            "})",
            "",
        ]
    )
    return "\n".join(lines)


def git_rev_parse(repo_dir: pathlib.Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def git_checkout_revision(repo_dir: pathlib.Path, rev: str) -> None:
    check = subprocess.run(
        ["git", "-C", str(repo_dir), "cat-file", "-e", f"{rev}^{{commit}}"],
        capture_output=True,
    )
    if check.returncode != 0:
        subprocess.run(
            ["git", "-C", str(repo_dir), "fetch", "origin", rev],
            check=True,
        )
    subprocess.run(
        ["git", "-C", str(repo_dir), "checkout", "--detach", rev],
        check=True,
    )


def read_current_chromium_version() -> str:
    return CHROMIUM_VERSION_FILE.read_text(encoding="utf-8").strip()


def regen_trust_anchors(version: str, source: str) -> tuple[int, int, int]:
    major = int(version.split(".")[0])
    root_store_text = fetch_chromium_file(
        version, "net/data/ssl/chrome_root_store/root_store.textproto", source
    ).decode("utf-8")
    additional_certs_text = fetch_chromium_file(
        version, "net/data/ssl/chrome_root_store/additional.certs", source
    ).decode("utf-8")

    root_store_version, trust_anchor_ids, intermediates = parse_root_store_textproto(
        root_store_text
    )
    certs_by_sha256 = parse_pem_certs_by_sha256(additional_certs_text)

    CHROME_DEFAULTS_FILE.write_text(
        format_chrome_defaults_go(major, root_store_version, trust_anchor_ids),
        encoding="utf-8",
    )
    CHROME_TRUST_ANCHORS_FILE.write_text(
        format_chrome_trust_anchors_go(
            major, root_store_version, intermediates, certs_by_sha256
        ),
        encoding="utf-8",
    )
    return root_store_version, len(trust_anchor_ids), len(intermediates)


def read_macho_dylib_current_version(path: pathlib.Path) -> str:
    data = path.read_bytes()
    if len(data) < 32:
        raise RuntimeError(f"{path.name}: file too short for Mach-O header")
    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != 0xFEEDFACF:
        raise RuntimeError(f"{path.name}: unexpected Mach-O magic 0x{magic:08x}")
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0xD and off + 24 <= len(data):  # LC_ID_DYLIB
            _, _, cur_ver, _ = struct.unpack_from("<IIII", data, off + 8)
            return f"{cur_ver >> 16}.{(cur_ver >> 8) & 0xFF}.{cur_ver & 0xFF}"
        if cmdsize == 0:
            break
        off += cmdsize
    raise RuntimeError(f"{path.name}: LC_ID_DYLIB load command not found")


def read_pe_fixed_versions(path: pathlib.Path) -> tuple[str, str, int]:
    data = path.read_bytes()
    idx = data.find(struct.pack("<I", 0xFEEF04BD))
    if idx == -1 or idx + 24 > len(data):
        raise RuntimeError(f"{path.name}: VS_FIXEDFILEINFO signature not found")
    _, _, fms, fls, pms, pls = struct.unpack_from("<IIIIII", data, idx)
    file_ver = f"{fms >> 16}.{fms & 0xFFFF}.{fls >> 16}.{fls & 0xFFFF}"
    prod_ver = f"{pms >> 16}.{pms & 0xFFFF}.{pls >> 16}.{pls & 0xFFFF}"
    return file_ver, prod_ver, idx


def verify_workspace() -> int:
    errors: list[str] = []
    version = read_current_chromium_version()
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)", version)
    if not m:
        print(f"FAIL: invalid CHROMIUM_VERSION {version!r}", file=sys.stderr)
        return 1
    major, minor, _build, _patch = (int(x) for x in m.groups())
    want_darwin_ver = f"{major}.{minor}.0"

    # 1. http2/chrome_fingerprint.go version pin
    h2_text = HTTP2_FINGERPRINT_FILE.read_text(encoding="utf-8")
    h2_m = re.search(r'const\s+ChromeFingerprintVersion\s*=\s*"([^"]+)"', h2_text)
    if not h2_m or h2_m.group(1) != version:
        got = h2_m.group(1) if h2_m else "(missing)"
        errors.append(
            f"http2/chrome_fingerprint.go: ChromeFingerprintVersion={got!r}, want {version!r}"
        )

    # 2. libchrometls/chrome_tls.cc audited snapshot header vs CHROMIUM_VERSION and submodules
    cc_text = CHROME_TLS_CC_FILE.read_text(encoding="utf-8")
    cur_bssl = git_rev_parse(BORINGSSL_DIR)
    cur_brotli = git_rev_parse(BROTLI_DIR)
    for label, expected in (
        ("Chromium", version),
        ("BoringSSL", cur_bssl),
        ("Brotli", cur_brotli),
    ):
        snap_m = re.search(rf"//\s+{label}\s+(\S+)", cc_text)
        if not snap_m or snap_m.group(1) != expected:
            got = snap_m.group(1) if snap_m else "(missing)"
            errors.append(
                f"libchrometls/chrome_tls.cc: audited {label}={got!r}, want {expected!r}"
            )

    # 3. Chrome Root Store generated Go files mention current Chromium major
    for path in (CHROME_DEFAULTS_FILE, CHROME_TRUST_ANCHORS_FILE):
        txt = path.read_text(encoding="utf-8")
        if f"Chromium {major}'s" not in txt:
            errors.append(f"{path.name}: header does not reference Chromium {major}")

    # 4. Embedded native libraries exist and carry matching version metadata
    ver_u16 = version.encode("utf-16le")
    for name in EMBEDDED_LIBS:
        p = REPO_ROOT / name
        if not p.exists() or p.stat().st_size == 0:
            errors.append(f"{name}: missing or empty embedded library")
            continue
        if name.endswith(".dylib"):
            try:
                got_ver = read_macho_dylib_current_version(p)
                if got_ver != want_darwin_ver:
                    errors.append(
                        f"{name}: LC_ID_DYLIB current_version={got_ver!r}, want {want_darwin_ver!r}"
                    )
            except Exception as exc:
                errors.append(str(exc))
        elif name.endswith(".dll"):
            try:
                file_ver, prod_ver, _ = read_pe_fixed_versions(p)
                if file_ver != version or prod_ver != version:
                    errors.append(
                        f"{name}: VS_FIXEDFILEINFO FILEVERSION={file_ver!r} PRODUCTVERSION={prod_ver!r}, want {version!r}"
                    )
                if p.read_bytes().count(ver_u16) < 2:
                    errors.append(
                        f"{name}: VERSIONINFO UTF-16LE string table missing {version!r}"
                    )
            except Exception as exc:
                errors.append(str(exc))

    if errors:
        print("Verification FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Verification OK: Chromium {version}, BoringSSL {cur_bssl[:12]}, "
        f"Brotli {cur_brotli[:12]}, {len(EMBEDDED_LIBS)} embedded libraries."
    )
    return 0


def diff_audit_files(old_version: str, new_version: str, source: str) -> None:
    any_diff = False
    for rel_path in AUDIT_FILES:
        old_lines = (
            fetch_chromium_file(old_version, rel_path, source)
            .decode("utf-8", errors="replace")
            .splitlines(keepends=True)
        )
        new_lines = (
            fetch_chromium_file(new_version, rel_path, source)
            .decode("utf-8", errors="replace")
            .splitlines(keepends=True)
        )
        diff = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"chromium/{old_version}/{rel_path}",
                tofile=f"chromium/{new_version}/{rel_path}",
            )
        )
        if diff:
            any_diff = True
            sys.stdout.writelines(diff)
    if not any_diff:
        print(f"No differences in {len(AUDIT_FILES)} Chromium audit files.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync chrometls BoringSSL/Brotli pins and Chrome Root Store data with Chromium."
    )
    parser.add_argument(
        "version",
        nargs="?",
        help="Chromium release tag (e.g. 158.0.8127.108). Defaults to CHROMIUM_VERSION.",
    )
    parser.add_argument(
        "--latest-stable",
        action="store_true",
        help="Resolve the latest Chromium Stable version via Chromium Dash.",
    )
    parser.add_argument(
        "--source",
        choices=("auto", "github", "googlesource"),
        default="auto",
        help="Upstream Chromium file source (default: auto).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Inspect target version pins without modifying the workspace.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Update CHROMIUM_VERSION, submodules, and Chrome Root Store Go files.",
    )
    parser.add_argument(
        "--regen-trust-anchors",
        action="store_true",
        help="Only regenerate chrome_defaults.go and chrome_trust_anchors.go.",
    )
    parser.add_argument(
        "--diff-audit",
        action="store_true",
        help="Print unified diff of Chromium TLS/HTTP2/UA audit files vs current CHROMIUM_VERSION.",
    )
    parser.add_argument(
        "--audit-dir",
        type=pathlib.Path,
        help="Optional directory to save downloaded Chromium audit files.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Offline check that version pins, audited snapshot header, and embedded binary metadata all match.",
    )
    args = parser.parse_args()

    if args.verify and not (args.apply or args.check or args.diff_audit or args.regen_trust_anchors):
        return verify_workspace()

    current_version = read_current_chromium_version()
    if args.latest_stable:
        target_version = fetch_latest_stable_version()
    elif args.version:
        target_version = args.version.strip()
    else:
        target_version = current_version

    if args.regen_trust_anchors and not (args.apply or args.check or args.diff_audit):
        rs_ver, n_ids, n_certs = regen_trust_anchors(target_version, args.source)
        print(
            f"Regenerated trust anchors for Chromium {target_version} "
            f"(root_store v{rs_ver}, {n_ids} IDs, {n_certs} intermediates)."
        )
        return 0

    if args.diff_audit:
        diff_audit_files(current_version, target_version, args.source)
        if not (args.apply or args.check or args.audit_dir):
            return 0

    if args.audit_dir:
        for rel_path in AUDIT_FILES:
            content = fetch_chromium_file(target_version, rel_path, args.source)
            dst = args.audit_dir / rel_path
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(content)
        print(f"Saved {len(AUDIT_FILES)} audit files into {args.audit_dir}")

    version_txt = fetch_chromium_file(
        target_version, "chrome/VERSION", args.source
    ).decode("utf-8")
    parsed_version = parse_chrome_version(version_txt)
    if parsed_version != target_version:
        raise RuntimeError(
            f"chrome/VERSION mismatch: expected {target_version}, got {parsed_version}"
        )

    deps_text = fetch_chromium_file(target_version, "DEPS", args.source).decode("utf-8")
    target_bssl = parse_boringssl_revision(deps_text)

    brotli_readme = fetch_chromium_file(
        target_version, "third_party/brotli/README.chromium", args.source
    ).decode("utf-8")
    target_brotli = parse_brotli_revision(brotli_readme)

    cur_bssl = git_rev_parse(BORINGSSL_DIR)
    cur_brotli = git_rev_parse(BROTLI_DIR)

    print(f"Chromium : {current_version} -> {target_version}")
    print(f"BoringSSL: {cur_bssl} -> {target_bssl}")
    print(f"Brotli   : {cur_brotli} -> {target_brotli}")

    if not args.apply:
        if not args.check:
            print("\nDry run complete. Pass --apply to update pins and regenerate trust anchors.")
        return 0

    CHROMIUM_VERSION_FILE.write_text(f"{target_version}\n", encoding="utf-8")
    if cur_bssl != target_bssl:
        git_checkout_revision(BORINGSSL_DIR, target_bssl)
    if cur_brotli != target_brotli:
        git_checkout_revision(BROTLI_DIR, target_brotli)

    rs_ver, n_ids, n_certs = regen_trust_anchors(target_version, args.source)
    print(
        f"Updated CHROMIUM_VERSION, submodules, and Chrome Root Store "
        f"(root_store v{rs_ver}, {n_ids} IDs, {n_certs} intermediates)."
    )
    print(
        "\nNext steps:\n"
        "  1. Audit upstream Chromium diffs (--diff-audit) against libchrometls/chrome_tls.cc and http2/chrome_fingerprint.go\n"
        "  2. Update 'Last audited snapshot' in libchrometls/chrome_tls.cc and ChromeFingerprintVersion in http2/chrome_fingerprint.go\n"
        "     (User-Agent and Sec-CH-UA GREASE are derived from ChromeFingerprintVersion automatically)\n"
        "  3. Rebuild native libraries: cd libchrometls && zig build embed\n"
        "  4. Verify alignment and run tests: python3 libchrometls/sync_chromium.py --verify && go test -count=1 ./..."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
