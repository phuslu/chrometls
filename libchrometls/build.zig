const std = @import("std");

const SourcesJson = struct {
    bcm: TargetSources,
    crypto: TargetSources,
    ssl: TargetSources,
};

const TargetSources = struct {
    srcs: []const []const u8 = &.{},
    @"asm": []const []const u8 = &.{},
};

const CrossTarget = struct {
    name: []const u8,
    artifact: []const u8,
    query: std.Target.Query,
};

const ProjectVersion = struct {
    major: u16,
    minor: u16,
    build: u16,
    patch: u16,
    text: []const u8,

    fn darwin(self: ProjectVersion) std.SemanticVersion {
        // LC_ID_DYLIB stores xxxx.yy.zz. Chromium's 4-digit build component
        // (for example, 8127) cannot be represented, so expose the stable
        // major/minor ABI line.
        return .{
            .major = self.major,
            .minor = self.minor,
            .patch = 0,
        };
    }
};

const cross_targets = [_]CrossTarget{
    .{
        .name = "linux_amd64",
        .artifact = "chrometls-linux-amd64.so",
        .query = .{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .gnu,
            .glibc_version = .{ .major = 2, .minor = 17, .patch = 0 },
        },
    },
    .{
        .name = "linux_arm64",
        .artifact = "chrometls-linux-arm64.so",
        .query = .{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
            .abi = .gnu,
            .glibc_version = .{ .major = 2, .minor = 17, .patch = 0 },
        },
    },
    .{
        .name = "linux_arm",
        .artifact = "chrometls-linux-arm.so",
        .query = .{
            .cpu_arch = .arm,
            .os_tag = .linux,
            .abi = .gnueabihf,
            .glibc_version = .{ .major = 2, .minor = 17, .patch = 0 },
            // GOARM=7 requires ARMv7-A, but not NEON. Keep a conservative
            // VFPv3-D16 baseline so the library also runs on non-NEON systems.
            .cpu_features_add = std.Target.arm.featureSet(&.{
                .aclass,
                .has_v7,
                .vfp3d16,
            }),
            .cpu_features_sub = std.Target.arm.featureSet(&.{
                .neon,
                .neon_fpmovs,
                .neonfp,
                .splat_vfp_neon,
            }),
        },
    },
    .{
        .name = "darwin_amd64",
        .artifact = "chrometls-darwin-amd64.dylib",
        .query = .{
            .cpu_arch = .x86_64,
            .os_tag = .macos,
            .os_version_min = .{ .semver = .{ .major = 11, .minor = 0, .patch = 0 } },
        },
    },
    .{
        .name = "darwin_arm64",
        .artifact = "chrometls-darwin-arm64.dylib",
        .query = .{
            .cpu_arch = .aarch64,
            .os_tag = .macos,
            // Apple Silicon guarantees NEON + AES + SHA2, which BoringSSL's
            // crypto/cpu_aarch64_apple.cc checks statically at compile time.
            .cpu_model = .{ .explicit = &std.Target.aarch64.cpu.apple_m1 },
            .os_version_min = .{ .semver = .{ .major = 11, .minor = 0, .patch = 0 } },
        },
    },
    .{
        .name = "windows_amd64",
        .artifact = "chrometls-windows-amd64.dll",
        .query = .{
            .cpu_arch = .x86_64,
            .os_tag = .windows,
            .abi = .gnu,
        },
    },
    .{
        .name = "windows_arm64",
        .artifact = "chrometls-windows-arm64.dll",
        .query = .{
            .cpu_arch = .aarch64,
            .os_tag = .windows,
            .abi = .gnu,
        },
    },
};

fn libraryArtifactName(b: *std.Build, target: std.Build.ResolvedTarget) []const u8 {
    const target_os = switch (target.result.os.tag) {
        .linux => "linux",
        .macos => "darwin",
        .windows => "windows",
        else => @tagName(target.result.os.tag),
    };
    const target_arch = switch (target.result.cpu.arch) {
        .x86_64 => "amd64",
        .aarch64 => "arm64",
        .arm => "arm",
        .x86 => "386",
        else => @tagName(target.result.cpu.arch),
    };
    const ext = switch (target.result.os.tag) {
        .macos => "dylib",
        .windows => "dll",
        else => "so",
    };
    return b.fmt("chrometls-{s}-{s}.{s}", .{ target_os, target_arch, ext });
}

const brotli_srcs = [_][]const u8{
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
};

// Keep CHROMIUM_VERSION, boringssl, and brotli aligned with the same Chromium
// release. Follow the dependency review gate in libchrometls/chrome_tls.cc.
const bssl_root = "../boringssl";
const brotli_root = "../brotli/c";
const embedded_dir = "..";

fn readConfigFile(b: *std.Build, path: []const u8) ![]u8 {
    // Register configure-phase inputs with Zig 0.17+'s build-graph cache so
    // bumping CHROMIUM_VERSION or boringssl/gen/sources.json invalidates the
    // cached configure graph even when build.zig itself is unchanged.
    if (@hasDecl(std.Build, "dependOnFileContents")) {
        b.dependOnFileContents(b.path(path));
    }
    const builtin = @import("builtin");
    const has_new_io = comptime std.SemanticVersion.order(
        builtin.zig_version,
        .{ .major = 0, .minor = 17, .patch = 0 },
    ) != .lt;
    if (has_new_io) {
        return std.Io.Dir.cwd().readFileAlloc(
            b.graph.io,
            path,
            b.allocator,
            .limited(4 * 1024 * 1024),
        );
    }
    return std.fs.cwd().readFileAlloc(b.allocator, path, 4 * 1024 * 1024);
}

fn readProjectVersion(b: *std.Build) !ProjectVersion {
    const bytes = try readConfigFile(b, "../CHROMIUM_VERSION");
    const text = std.mem.trim(u8, bytes, " \t\r\n");
    var it = std.mem.splitScalar(u8, text, '.');
    const major = try std.fmt.parseUnsigned(u16, it.next() orelse return error.InvalidVersion, 10);
    const minor = try std.fmt.parseUnsigned(u16, it.next() orelse return error.InvalidVersion, 10);
    const build_number = try std.fmt.parseUnsigned(u16, it.next() orelse return error.InvalidVersion, 10);
    const patch = try std.fmt.parseUnsigned(u16, it.next() orelse return error.InvalidVersion, 10);
    if (it.next() != null) return error.InvalidVersion;
    return .{
        .major = major,
        .minor = minor,
        .build = build_number,
        .patch = patch,
        .text = text,
    };
}

fn emptyStringList() std.ArrayListUnmanaged([]const u8) {
    const List = std.ArrayListUnmanaged([]const u8);
    // Zig 0.17 requires the explicit `.empty` initializer.
    return if (@hasDecl(List, "empty")) List.empty else .{};
}

fn buildChromeTLSLib(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    srcs: SourcesJson,
    no_asm: bool,
    openssl_small: bool,
    strip: bool,
    version: ProjectVersion,
) !*std.Build.Step.Compile {
    const is_windows = target.result.os.tag == .windows;
    const is_macos = target.result.os.tag == .macos;
    const is_linux = target.result.os.tag == .linux;
    // BoringSSL's Windows x86_64 assembly uses NASM syntax. The Zig build does
    // not invoke NASM, but Windows ARM64 uses GNU assembly and supports ASM.
    const use_no_asm = no_asm or
        (is_windows and target.result.cpu.arch == .x86_64);

    const lib = if (@hasDecl(std.Build, "addLibrary")) blk: {
        const mod = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .link_libcpp = true,
            .strip = strip,
        });
        break :blk b.addLibrary(.{
            .name = "chrometls",
            .linkage = .dynamic,
            .root_module = mod,
        });
    } else blk: {
        const l = b.addSharedLibrary(.{
            .name = "chrometls",
            .target = target,
            .optimize = optimize,
            .strip = strip,
        });
        l.linkLibC();
        l.linkLibCpp();
        break :blk l;
    };
    if (is_macos) {
        lib.version = version.darwin();
    }

    lib.root_module.addIncludePath(b.path(bssl_root ++ "/include"));
    lib.root_module.addIncludePath(b.path(bssl_root));
    lib.root_module.addIncludePath(b.path(brotli_root ++ "/include"));

    var cxx_flags = emptyStringList();
    // Keep unused BoringSSL server, DTLS, and certificate paths discardable.
    try cxx_flags.appendSlice(b.allocator, &.{
        "-std=c++17",
        "-fno-exceptions",
        "-fno-rtti",
        "-fvisibility=hidden",
        "-fvisibility-inlines-hidden",
        "-fno-strict-aliasing",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
    });
    if (openssl_small) {
        try cxx_flags.append(b.allocator, "-DOPENSSL_SMALL");
    }
    if (is_linux) {
        // BoringSSL requires XSI feature-test visibility for pthread_rwlock_t.
        try cxx_flags.append(b.allocator, "-D_XOPEN_SOURCE=700");
    }
    if (is_macos) {
        try cxx_flags.appendSlice(b.allocator, &.{
            "-DTARGET_OS_OSX=1",
            "-DOPENSSL_MACOS",
        });
    }
    if (is_windows) {
        try cxx_flags.appendSlice(b.allocator, &.{
            "-DWIN32_LEAN_AND_MEAN",
            "-DNOMINMAX",
            "-D_CRT_SECURE_NO_WARNINGS",
        });
    }
    if (use_no_asm) {
        try cxx_flags.append(b.allocator, "-DOPENSSL_NO_ASM");
    }

    var c_flags = emptyStringList();
    try c_flags.appendSlice(b.allocator, &.{
        "-std=c11",
        "-fvisibility=hidden",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
    });
    if (is_windows) {
        try c_flags.appendSlice(b.allocator, &.{
            "-DWIN32_LEAN_AND_MEAN",
            "-DNOMINMAX",
            "-D_CRT_SECURE_NO_WARNINGS",
        });
    }

    var asm_flags = emptyStringList();
    try asm_flags.appendSlice(b.allocator, &.{
        "-fvisibility=hidden",
    });
    if (is_macos) {
        try asm_flags.appendSlice(b.allocator, &.{
            "-DTARGET_OS_OSX=1",
            "-DOPENSSL_MACOS",
        });
    }

    // Wrapper
    lib.root_module.addCSourceFile(.{
        .file = b.path("chrome_tls.cc"),
        .flags = cxx_flags.items,
    });

    // Brotli decoder
    for (brotli_srcs) |rel| {
        const full = b.fmt("{s}/{s}", .{ brotli_root, rel });
        lib.root_module.addCSourceFile(.{
            .file = b.path(full),
            .flags = c_flags.items,
        });
    }

    // BoringSSL: bcm + crypto + ssl
    const groups = [_]TargetSources{ srcs.bcm, srcs.crypto, srcs.ssl };
    for (groups) |grp| {
        for (grp.srcs) |rel| {
            const full = b.fmt("{s}/{s}", .{ bssl_root, rel });
            lib.root_module.addCSourceFile(.{
                .file = b.path(full),
                .flags = cxx_flags.items,
            });
        }
        if (!use_no_asm) {
            for (grp.@"asm") |rel| {
                const full = b.fmt("{s}/{s}", .{ bssl_root, rel });
                lib.root_module.addCSourceFile(.{
                    .file = b.path(full),
                    .flags = asm_flags.items,
                });
            }
        }
    }

    if (@hasField(std.Build.Step.Compile, "link_function_sections")) {
        lib.link_function_sections = true;
    }
    if (@hasField(std.Build.Step.Compile, "link_data_sections")) {
        lib.link_data_sections = true;
    }
    if (@hasField(std.Build.Step.Compile, "link_gc_sections")) {
        lib.link_gc_sections = true;
    }

    if (is_linux) {
        lib.root_module.linkSystemLibrary("pthread", .{});
        if (@hasField(std.Build.Step.Compile, "version_script")) {
            lib.version_script = b.path("chrome_tls.map");
        } else if (@hasDecl(std.Build.Step.Compile, "setVersionScript")) {
            lib.setVersionScript(b.path("chrome_tls.map"));
        }
    } else if (is_macos) {
        lib.install_name = b.fmt("@rpath/{s}", .{libraryArtifactName(b, target)});
    } else if (is_windows) {
        lib.root_module.linkSystemLibrary("ws2_32", .{});
        lib.root_module.linkSystemLibrary("advapi32", .{});

        var rc_flags = emptyStringList();
        try rc_flags.appendSlice(b.allocator, &.{
            b.fmt("-DCHROMETLS_VERSION_MAJOR={d}", .{version.major}),
            b.fmt("-DCHROMETLS_VERSION_MINOR={d}", .{version.minor}),
            b.fmt("-DCHROMETLS_VERSION_BUILD={d}", .{version.build}),
            b.fmt("-DCHROMETLS_VERSION_PATCH={d}", .{version.patch}),
            b.fmt("-DCHROMETLS_VERSION_STRING=\"{s}\"", .{version.text}),
        });
        lib.root_module.addWin32ResourceFile(.{
            .file = b.path("version.rc"),
            .flags = rc_flags.items,
        });
    }

    return lib;
}

pub fn build(b: *std.Build) !void {
    const target = b.standardTargetOptions(.{});
    const preferred_optimize: std.builtin.Optimize = if (@hasDecl(
        std.builtin.Optimize,
        "fast",
    )) .fast else .ReleaseFast;
    const optimize = b.option(
        std.builtin.Optimize,
        "optimize",
        "Optimization mode (default: speed-optimized release)",
    ) orelse preferred_optimize;
    const no_asm = b.option(bool, "no-asm", "Disable BoringSSL assembly optimizations") orelse false;
    const openssl_small = b.option(
        bool,
        "openssl-small",
        "Optimize BoringSSL for code size instead of speed",
    ) orelse false;
    // Zig 0.17 renamed optimize enum tags to lowercase; compare by tag name so
    // this file continues to work with both old and new std.Build APIs.
    const optimize_tag = @tagName(optimize);
    const is_debug = std.mem.eql(u8, optimize_tag, "Debug") or std.mem.eql(u8, optimize_tag, "debug");
    const strip = b.option(bool, "strip", "Strip debug symbols from output library") orelse !is_debug;

    // Parse BoringSSL's official gen/sources.json directly from the boringssl submodule.
    const sources_bytes = try readConfigFile(b, bssl_root ++ "/gen/sources.json");
    const parsed = try std.json.parseFromSlice(SourcesJson, b.allocator, sources_bytes, .{
        .ignore_unknown_fields = true,
    });
    const srcs = parsed.value;
    const version = try readProjectVersion(b);

    // Default step: build for host or user-specified -Dtarget.
    const default_lib = try buildChromeTLSLib(
        b,
        target,
        optimize,
        srcs,
        no_asm,
        openssl_small,
        strip,
        version,
    );
    const host_install = b.addInstallFileWithDir(
        default_lib.getEmittedBin(),
        .{ .custom = "lib" },
        libraryArtifactName(b, target),
    );
    b.getInstallStep().dependOn(&host_install.step);

    // Cross-compilation steps for all bundled native library targets.
    const all_step = b.step("all", "Cross-compile libchrometls for all bundled platforms");
    const embed_step = b.step(
        "embed",
        "Build all bundled platforms and refresh the top-level embedded libraries",
    );
    const embedded_sources = b.addUpdateSourceFiles();
    embed_step.dependOn(&embedded_sources.step);
    embed_step.dependOn(all_step);

    for (cross_targets) |ct| {
        const resolved = b.resolveTargetQuery(ct.query);
        const cross_lib = try buildChromeTLSLib(
            b,
            resolved,
            optimize,
            srcs,
            no_asm,
            openssl_small,
            strip,
            version,
        );
        const install = b.addInstallFileWithDir(
            cross_lib.getEmittedBin(),
            .{ .custom = "lib" },
            ct.artifact,
        );

        const plat_step = b.step(ct.name, b.fmt("Cross-compile libchrometls for {s}", .{ct.name}));
        plat_step.dependOn(&install.step);
        all_step.dependOn(&install.step);
        embedded_sources.addCopyFileToSource(
            cross_lib.getEmittedBin(),
            b.pathJoin(&.{ embedded_dir, ct.artifact }),
        );
    }
}
