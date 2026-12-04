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

pub fn build(b: *std.Build) !void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseFast });
    const no_asm = b.option(bool, "no-asm", "Disable BoringSSL assembly optimizations") orelse false;

    const bssl_root = "naiveproxy/src/third_party/boringssl/src";
    const brotli_root = "naiveproxy/src/third_party/brotli";

    // Parse BoringSSL's official gen/sources.json directly from naiveproxy checkout.
    const sources_bytes = try std.fs.cwd().readFileAlloc(
        b.allocator,
        bssl_root ++ "/gen/sources.json",
        4 * 1024 * 1024,
    );
    const parsed = try std.json.parseFromSlice(SourcesJson, b.allocator, sources_bytes, .{
        .ignore_unknown_fields = true,
    });
    const srcs = parsed.value;

    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .link_libcpp = true,
    });

    const lib = b.addLibrary(.{
        .name = "chrometls",
        .linkage = .dynamic,
        .root_module = mod,
    });

    mod.addIncludePath(b.path("native"));
    mod.addIncludePath(b.path(bssl_root ++ "/include"));
    mod.addIncludePath(b.path(bssl_root));
    mod.addIncludePath(b.path(brotli_root ++ "/include"));

    const is_windows = target.result.os.tag == .windows;
    const use_no_asm = no_asm or is_windows;

    var cxx_flags: std.ArrayListUnmanaged([]const u8) = .{};
    try cxx_flags.appendSlice(b.allocator, &.{
        "-std=c++17",
        "-fno-exceptions",
        "-fno-rtti",
        "-fvisibility=hidden",
        "-fvisibility-inlines-hidden",
        "-DOPENSSL_SMALL",
    });
    if (use_no_asm) {
        try cxx_flags.append(b.allocator, "-DOPENSSL_NO_ASM");
    }

    var c_flags: std.ArrayListUnmanaged([]const u8) = .{};
    try c_flags.appendSlice(b.allocator, &.{
        "-std=c11",
        "-fvisibility=hidden",
    });

    var asm_flags: std.ArrayListUnmanaged([]const u8) = .{};
    try asm_flags.appendSlice(b.allocator, &.{
        "-fvisibility=hidden",
    });

    // Wrapper
    mod.addCSourceFile(.{
        .file = b.path("native/chrome_tls.cc"),
        .flags = cxx_flags.items,
    });

    // Brotli decoder
    for (brotli_srcs) |rel| {
        const full = b.fmt("{s}/{s}", .{ brotli_root, rel });
        mod.addCSourceFile(.{
            .file = b.path(full),
            .flags = c_flags.items,
        });
    }

    // BoringSSL: bcm + crypto + ssl
    const groups = [_]TargetSources{ srcs.bcm, srcs.crypto, srcs.ssl };
    for (groups) |grp| {
        for (grp.srcs) |rel| {
            const full = b.fmt("{s}/{s}", .{ bssl_root, rel });
            mod.addCSourceFile(.{
                .file = b.path(full),
                .flags = cxx_flags.items,
            });
        }
        if (!use_no_asm) {
            for (grp.@"asm") |rel| {
                const full = b.fmt("{s}/{s}", .{ bssl_root, rel });
                mod.addCSourceFile(.{
                    .file = b.path(full),
                    .flags = asm_flags.items,
                });
            }
        }
    }

    if (target.result.os.tag == .linux) {
        mod.linkSystemLibrary("pthread", .{});
    } else if (is_windows) {
        mod.linkSystemLibrary("ws2_32", .{});
        mod.linkSystemLibrary("advapi32", .{});
    }

    b.installArtifact(lib);
}
