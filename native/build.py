#!/usr/bin/env python3
"""Build libchrometls shared library from naiveproxy's BoringSSL + Brotli.

Supports cross-compilation via `zig cc` / `zig c++` for:
  - linux_amd64   (x86_64-linux-gnu.2.17   -> chrometls-linux-amd64.so)
  - linux_arm64   (aarch64-linux-gnu.2.17  -> chrometls-linux-arm64.so)
  - linux_arm     (arm-linux.2.17-gnueabihf, GOARM=7 -> chrometls-linux-arm.so)
  - darwin_amd64  (x86_64-macos.11.0       -> chrometls-darwin-amd64.dylib)
  - darwin_arm64  (aarch64-macos.11.0      -> chrometls-darwin-arm64.dylib)
  - windows_amd64 (x86_64-windows-gnu      -> chrometls-windows-amd64.dll)
  - windows_arm64 (aarch64-windows-gnu     -> chrometls-windows-arm64.dll)

Falls back to system `cc` / `c++` for native host builds when `zig` is absent.
Use `--embed` to rebuild all preset platforms and refresh internal/bssl.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Moving the naiveproxy submodule also moves its Chromium, BoringSSL, and Brotli
# snapshot. Follow the dependency review gate in native/chrome_tls.cc before
# changing the submodule commit or refreshing embedded libraries.
BSSL_ROOT = ROOT / "naiveproxy" / "src" / "third_party" / "boringssl" / "src"
BROTLI_ROOT = ROOT / "naiveproxy" / "src" / "third_party" / "brotli"
NATIVE_DIR = ROOT / "native"
BSSL_DIR = ROOT / "internal" / "bssl"
LIB_DIR = BSSL_DIR / "lib"
OBJ_DIR = NATIVE_DIR / ".build"

PLATFORMS = {
    "linux_amd64": {
        "zig_target": "x86_64-linux-gnu.2.17",
        "extra_flags": [],
        "os": "linux",
        "filename": "chrometls-linux-amd64.so",
    },
    "linux_arm64": {
        "zig_target": "aarch64-linux-gnu.2.17",
        "extra_flags": [],
        "os": "linux",
        "filename": "chrometls-linux-arm64.so",
    },
    "linux_arm": {
        "zig_target": "arm-linux.2.17-gnueabihf",
        "extra_flags": [],
        "os": "linux",
        "filename": "chrometls-linux-arm.so",
    },
    "darwin_amd64": {
        "zig_target": "x86_64-macos.11.0",
        "extra_flags": ["-DTARGET_OS_OSX=1", "-DOPENSSL_MACOS"],
        "os": "darwin",
        "filename": "chrometls-darwin-amd64.dylib",
    },
    "darwin_arm64": {
        "zig_target": "aarch64-macos.11.0",
        "extra_flags": ["-mcpu=apple_m1", "-DTARGET_OS_OSX=1", "-DOPENSSL_MACOS"],
        "os": "darwin",
        "filename": "chrometls-darwin-arm64.dylib",
    },
    "windows_amd64": {
        "zig_target": "x86_64-windows-gnu",
        "extra_flags": [
            "-DWIN32_LEAN_AND_MEAN",
            "-DNOMINMAX",
            "-D_CRT_SECURE_NO_WARNINGS",
        ],
        "os": "windows",
        "filename": "chrometls-windows-amd64.dll",
    },
    "windows_arm64": {
        "zig_target": "aarch64-windows-gnu",
        "extra_flags": [
            "-DWIN32_LEAN_AND_MEAN",
            "-DNOMINMAX",
            "-D_CRT_SECURE_NO_WARNINGS",
        ],
        "os": "windows",
        "filename": "chrometls-windows-arm64.dll",
    },
}

BROTLI_SRCS = [
    "common/constants.c",
    "common/context.c",
    "common/dictionary.c",
    "common/platform.c",
    "common/shared_dictionary.c",
    "common/transform.c",
    "dec/bit_reader.c",
    "dec/decode.c",
    "dec/huffman.c",
    "dec/prefix.c",
    "dec/state.c",
    "dec/static_init.c",
]

# Release libraries prioritize footprint. Per-function/data sections let the
# linker discard unused BoringSSL server, DTLS, and certificate paths.
RELEASE_COMPILE_FLAGS = [
    "-Os",
    "-fvisibility=hidden",
    "-ffunction-sections",
    "-fdata-sections",
    "-fno-asynchronous-unwind-tables",
    "-fno-unwind-tables",
]


def detect_toolchain(zig_target: str | None, force_system: bool):
    if zig_target:
        if not shutil.which("zig"):
            sys.exit(
                f"Cross-compiling for target '{zig_target}' requires `zig` on PATH."
            )
        return (
            ["zig", "cc", "-target", zig_target],
            ["zig", "c++", "-target", zig_target],
            True,
        )

    if not force_system and not os.environ.get("CC") and shutil.which("zig"):
        return ["zig", "cc"], ["zig", "c++"], True

    cc = shlex.split(os.environ.get("CC", "cc"))
    cxx = shlex.split(os.environ.get("CXX", "c++"))
    return cc, cxx, False


def detect_target_os(zig_target: str | None) -> str:
    if zig_target:
        if "windows" in zig_target:
            return "windows"
        if "macos" in zig_target or "darwin" in zig_target:
            return "darwin"
        return "linux"
    sysname = platform.system().lower()
    if sysname == "darwin":
        return "darwin"
    if sysname == "windows":
        return "windows"
    return "linux"


def detect_target_arch(zig_target: str | None) -> str:
    if zig_target:
        arch = zig_target.split("-", 1)[0].lower()
        if arch in ("x86_64", "amd64"):
            return "amd64"
        if arch in ("aarch64", "arm64"):
            return "arm64"
        return arch
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    if machine in ("i386", "i486", "i586", "i686", "x86"):
        return "386"
    if machine.startswith("arm"):
        return "arm"
    return machine


def platform_filename(target_os: str, target_arch: str) -> str:
    if target_os == "darwin":
        ext = "dylib"
    elif target_os == "windows":
        ext = "dll"
    else:
        ext = "so"
    return f"chrometls-{target_os}-{target_arch}.{ext}"


def compile_one(job):
    cmd, src, obj = job
    if obj.exists() and obj.stat().st_mtime >= src.stat().st_mtime:
        return None
    obj.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        return f"FAILED: {' '.join(cmd)}\n{res.stdout}"
    return None


def build_target(
    sources_data: dict,
    zig_target: str | None,
    extra_flags: list[str],
    out_path: Path,
    obj_dir_root: Path,
    no_asm: bool,
    force_system: bool,
    jobs_count: int,
    label: str,
):
    cc, cxx, using_zig = detect_toolchain(zig_target, force_system)
    target_os = detect_target_os(zig_target)
    target_arch = detect_target_arch(zig_target)
    is_windows = target_os == "windows"
    is_macos = target_os == "darwin"
    # Windows x86_64 uses NASM sources, which this portable build does not run.
    # Windows ARM64 has GNU assembly and can use BoringSSL's optimized paths.
    use_no_asm = no_asm or (is_windows and target_arch == "amd64")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tc_key = hashlib.sha256(
        json.dumps(
            [cc, cxx, zig_target, extra_flags, use_no_asm, RELEASE_COMPILE_FLAGS]
        ).encode()
    ).hexdigest()[:12]
    obj_dir = obj_dir_root / f"obj-{label}-{tc_key}"

    includes = [
        f"-I{NATIVE_DIR}",
        f"-I{BSSL_ROOT / 'include'}",
        f"-I{BSSL_ROOT}",
        f"-I{BROTLI_ROOT / 'include'}",
    ]
    common_flags = RELEASE_COMPILE_FLAGS.copy() + extra_flags
    if not is_windows:
        common_flags.append("-fPIC")
    if use_no_asm:
        common_flags.append("-DOPENSSL_NO_ASM")

    c_flags = common_flags + ["-std=c11"] + includes
    cxx_flags = common_flags + [
        "-std=c++17",
        "-fno-exceptions",
        "-fno-rtti",
        "-fvisibility-inlines-hidden",
        "-DOPENSSL_SMALL",
    ] + includes
    asm_flags = common_flags + includes

    jobs = []
    objs = []

    def add_job(compiler, flags, src: Path, tag: str):
        h = hashlib.sha1(f"{tag}:{src}".encode()).hexdigest()[:10]
        obj = obj_dir / f"{src.stem}_{h}.o"
        objs.append(obj)
        jobs.append((compiler + flags + ["-c", str(src), "-o", str(obj)], src, obj))

    # Wrapper
    add_job(cxx, cxx_flags, NATIVE_DIR / "chrome_tls.cc", "native")

    # Brotli
    for rel in BROTLI_SRCS:
        add_job(cc, c_flags, BROTLI_ROOT / rel, "brotli")

    # BoringSSL
    for group in ("bcm", "crypto", "ssl"):
        for rel in sources_data[group].get("srcs", []):
            add_job(cxx, cxx_flags, BSSL_ROOT / rel, group)
        if not use_no_asm:
            for rel in sources_data[group].get("asm", []):
                add_job(cc, asm_flags, BSSL_ROOT / rel, group)

    print(
        f"[{label}] Building {out_path} with {' '.join(cxx)} "
        f"({len(jobs)} units, jobs={jobs_count}, asm={'off' if use_no_asm else 'on'})..."
    )

    errors = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs_count) as pool:
        for err in pool.map(compile_one, jobs):
            if err:
                errors.append(err)
                if len(errors) >= 3:
                    break

    if errors:
        for e in errors:
            print(e, file=sys.stderr)
        sys.exit(1)

    link_cmd = cxx + ["-shared"]
    if extra_flags:
        # Pass target CPU flags like -mcpu=apple_m1 to the linker driver as well.
        link_cmd += [f for f in extra_flags if f.startswith("-m")]
    link_cmd += ["-o", str(out_path)] + [str(o) for o in objs]

    if is_macos:
        exp_file = NATIVE_DIR / "chrome_tls.darwin.exp"
        link_cmd += [
            f"-Wl,-install_name,@rpath/{platform_filename(target_os, target_arch)}",
            f"-Wl,-exported_symbols_list,{exp_file}",
            # Only the chrome_tls_* ABI is reachable from Go.
            "-Wl,-dead_strip",
            "-Wl,-S",
        ]
    elif is_windows:
        # MinGW/lld does not enable function-level dead stripping by default.
        link_cmd += ["-Wl,--gc-sections", "-lws2_32", "-ladvapi32"]
    else:
        version_script = NATIVE_DIR / "chrome_tls.map"
        link_cmd += [
            "-lpthread",
            "-Wl,--gc-sections",
            f"-Wl,--version-script={version_script}",
            "-Wl,-s",
        ]
        if not using_zig:
            # Prefer static libstdc++/libgcc so the .so has minimal runtime deps.
            # Zig's linker rejects --exclude-libs; the version script already
            # restricts the exported ABI to chrome_tls_*.
            link_cmd += [
                "-Wl,--exclude-libs,ALL",
                "-static-libstdc++",
                "-static-libgcc",
            ]

    print(f"[{label}] Linking {out_path}...")
    res = subprocess.run(link_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        print(res.stdout, file=sys.stderr)
        sys.exit(res.returncode)

    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"[{label}] Built {out_path} ({size_mb:.2f} MiB)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-o", "--output", help="Output shared library path (single target only)")
    parser.add_argument("--target", help="Explicit Zig target triple (e.g. x86_64-linux-gnu.2.17)")
    parser.add_argument(
        "--platform",
        help="Preset platform(s): all, or comma-separated list of "
        + ", ".join(PLATFORMS.keys()),
    )
    parser.add_argument(
        "--embed",
        action="store_true",
        help="Build all platforms and refresh the libraries embedded by internal/bssl",
    )
    parser.add_argument("--no-asm", action="store_true", help="Disable BoringSSL assembly")
    parser.add_argument("--system-cc", action="store_true", help="Use system CC/CXX instead of zig")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("--build-dir", default=str(LIB_DIR), help="Shared library output directory")
    parser.add_argument("--obj-dir", default=str(OBJ_DIR), help="Object cache directory")
    args = parser.parse_args()

    sources_json = BSSL_ROOT / "gen" / "sources.json"
    if not sources_json.exists():
        sys.exit(f"Missing {sources_json}. Run: git submodule update --init --depth=1")

    sources_data = json.loads(sources_json.read_text())
    build_dir = Path(args.build_dir)
    obj_dir = Path(args.obj_dir)

    if args.embed:
        if args.platform or args.output or args.target:
            sys.exit("--embed cannot be combined with --platform, --output, or --target")
        selected = list(PLATFORMS.keys())
    elif args.platform:
        if args.platform == "all":
            selected = list(PLATFORMS.keys())
        else:
            selected = [p.strip() for p in args.platform.split(",") if p.strip()]
            for p in selected:
                if p not in PLATFORMS:
                    sys.exit(
                        f"Unknown platform '{p}'. Valid: all, {', '.join(PLATFORMS.keys())}"
                    )
        if args.output and len(selected) > 1:
            sys.exit("-o/--output cannot be combined with multiple platforms")

    if args.embed or args.platform:
        for plat in selected:
            spec = PLATFORMS[plat]
            out_path = (
                Path(args.output)
                if args.output
                else (build_dir / plat / spec["filename"])
            )
            build_target(
                sources_data=sources_data,
                zig_target=spec["zig_target"],
                extra_flags=list(spec["extra_flags"]),
                out_path=out_path,
                obj_dir_root=obj_dir,
                no_asm=args.no_asm,
                force_system=False,
                jobs_count=args.jobs,
                label=plat,
            )
            if args.embed:
                embedded_path = BSSL_DIR / spec["filename"]
                # Keep the embedded file's existing permission mode stable;
                # linker outputs may be executable while the checked-in blobs
                # are not.
                shutil.copyfile(out_path, embedded_path)
                print(f"[embed] Updated {embedded_path}")
        return

    target_os = detect_target_os(args.target)
    target_arch = detect_target_arch(args.target)
    out_path = (
        Path(args.output)
        if args.output
        else (build_dir / platform_filename(target_os, target_arch))
    )
    extra_flags = []
    if args.target and ("macos" in args.target or "darwin" in args.target):
        extra_flags += ["-DTARGET_OS_OSX=1", "-DOPENSSL_MACOS"]
        if "aarch64" in args.target:
            extra_flags.append("-mcpu=apple_m1")

    build_target(
        sources_data=sources_data,
        zig_target=args.target,
        extra_flags=extra_flags,
        out_path=out_path,
        obj_dir_root=obj_dir,
        no_asm=args.no_asm,
        force_system=args.system_cc,
        jobs_count=args.jobs,
        label=args.target or "host",
    )


if __name__ == "__main__":
    main()
