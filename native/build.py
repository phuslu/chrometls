#!/usr/bin/env python3
"""Build libchrometls shared library from naiveproxy's BoringSSL + Brotli.

Prefers `zig cc` / `zig c++` when `zig` is on PATH (or CC/CXX env vars are set),
and falls back to system `cc` / `c++` (e.g. gcc/g++ or clang/clang++).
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
BSSL_ROOT = ROOT / "naiveproxy" / "src" / "third_party" / "boringssl" / "src"
BROTLI_ROOT = ROOT / "naiveproxy" / "src" / "third_party" / "brotli"
NATIVE_DIR = ROOT / "native"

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


def detect_toolchain(zig_target: str | None, force_system: bool):
    if not force_system and not os.environ.get("CC") and shutil.which("zig"):
        base_cc = ["zig", "cc"]
        base_cxx = ["zig", "c++"]
        if zig_target:
            base_cc += ["-target", zig_target]
            base_cxx += ["-target", zig_target]
        return base_cc, base_cxx, True

    cc = shlex.split(os.environ.get("CC", "cc"))
    cxx = shlex.split(os.environ.get("CXX", "c++"))
    return cc, cxx, False


def default_output_name(zig_target: str | None) -> str:
    if zig_target:
        if "windows" in zig_target:
            return "chrometls.dll"
        if "macos" in zig_target or "darwin" in zig_target:
            return "libchrometls.dylib"
        return "libchrometls.so"
    sysname = platform.system().lower()
    if sysname == "darwin":
        return "libchrometls.dylib"
    if sysname == "windows":
        return "chrometls.dll"
    return "libchrometls.so"


def compile_one(job):
    cmd, src, obj = job
    if obj.exists() and obj.stat().st_mtime >= src.stat().st_mtime:
        return None
    obj.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        return f"FAILED: {' '.join(cmd)}\n{res.stdout}"
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-o", "--output", help="Output shared library path")
    parser.add_argument("--target", help="Zig target triple (e.g. x86_64-linux-gnu.2.17)")
    parser.add_argument("--no-asm", action="store_true", help="Disable BoringSSL assembly")
    parser.add_argument("--system-cc", action="store_true", help="Use system CC/CXX instead of zig")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("--build-dir", default=str(ROOT / "build"))
    args = parser.parse_args()

    sources_json = BSSL_ROOT / "gen" / "sources.json"
    if not sources_json.exists():
        sys.exit(f"Missing {sources_json}. Ensure naiveproxy checkout is present.")

    cc, cxx, using_zig = detect_toolchain(args.target, args.system_cc)
    out_path = Path(args.output) if args.output else (Path(args.build_dir) / default_output_name(args.target))
    out_path.parent.mkdir(parents=True, exist_ok=True)

    tc_key = hashlib.sha256(
        json.dumps([cc, cxx, args.target, args.no_asm]).encode()
    ).hexdigest()[:12]
    obj_dir = Path(args.build_dir) / f"obj-{tc_key}"

    is_windows = (args.target and "windows" in args.target) or (
        not args.target and platform.system().lower() == "windows"
    )
    is_macos = (args.target and ("macos" in args.target or "darwin" in args.target)) or (
        not args.target and platform.system().lower() == "darwin"
    )
    use_no_asm = args.no_asm or is_windows

    includes = [
        f"-I{NATIVE_DIR}",
        f"-I{BSSL_ROOT / 'include'}",
        f"-I{BSSL_ROOT}",
        f"-I{BROTLI_ROOT / 'include'}",
    ]
    common_flags = ["-O2", "-fvisibility=hidden"]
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

    data = json.loads(sources_json.read_text())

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
        for rel in data[group].get("srcs", []):
            add_job(cxx, cxx_flags, BSSL_ROOT / rel, group)
        if not use_no_asm:
            for rel in data[group].get("asm", []):
                add_job(cc, asm_flags, BSSL_ROOT / rel, group)

    print(
        f"Building {out_path.name} with {' '.join(cxx)} "
        f"({len(jobs)} units, jobs={args.jobs}, asm={'off' if use_no_asm else 'on'})..."
    )

    errors = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for err in pool.map(compile_one, jobs):
            if err:
                errors.append(err)
                if len(errors) >= 3:
                    break

    if errors:
        for e in errors:
            print(e, file=sys.stderr)
        sys.exit(1)

    link_cmd = cxx + ["-shared", "-o", str(out_path)] + [str(o) for o in objs]
    if is_macos:
        link_cmd += ["-Wl,-install_name,@rpath/libchrometls.dylib"]
    elif is_windows:
        link_cmd += ["-lws2_32", "-ladvapi32"]
    else:
        version_script = NATIVE_DIR / "chrome_tls.map"
        link_cmd += [
            "-lpthread",
            "-Wl,--gc-sections",
            "-Wl,--exclude-libs,ALL",
            f"-Wl,--version-script={version_script}",
        ]
        if not using_zig:
            # Prefer static libstdc++/libgcc so the .so has minimal runtime deps.
            link_cmd += ["-static-libstdc++", "-static-libgcc"]

    print(f"Linking {out_path}...")
    res = subprocess.run(link_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        print(res.stdout, file=sys.stderr)
        sys.exit(res.returncode)

    if not is_windows and shutil.which("strip"):
        subprocess.run(["strip", "-x", str(out_path)], check=False)

    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"Built {out_path} ({size_mb:.2f} MiB)")


if __name__ == "__main__":
    main()
