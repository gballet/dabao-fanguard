const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // -Drelease builds ReleaseSafe: bounds checks on slices stay on, which is
    // the point of doing the string handling in Zig.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });

    // One definition of the types shared by the C and Zig sides.
    const header = b.addTranslateC(.{
        .root_source_file = b.path("src/fanguard.h"),
        .target = target,
        .optimize = optimize,
    }).createModule();

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "fanguard_h", .module = header }},
    });
    // The event loop, and the part that talks to the system it is built for:
    // fanotify on Linux, Endpoint Security on macOS.
    const os = target.result.os.tag;
    mod.addCSourceFiles(.{
        .files = &.{ "src/daemon.c", switch (os) {
            .linux => "src/linux.c",
            .macos => "src/macos.c",
            else => @panic("fanguard runs on Linux and on macOS"),
        } },
        .flags = &.{
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            if (os == .macos) "-D_DARWIN_C_SOURCE" else "-D_POSIX_C_SOURCE=200809L",
        },
    });
    if (os == .macos) {
        // On a Mac, Zig finds the SDK of the Xcode command line tools by
        // itself. Anywhere else, name one: -Dmacos-sdk=.../MacOSX.sdk
        if (b.option([]const u8, "macos-sdk", "The macOS SDK to build against, when not on a Mac")) |sdk| {
            mod.addSystemIncludePath(.{ .cwd_relative = b.pathJoin(&.{ sdk, "usr/include" }) });
            mod.addLibraryPath(.{ .cwd_relative = b.pathJoin(&.{ sdk, "usr/lib" }) });
        }
        mod.linkSystemLibrary("EndpointSecurity", .{});
        mod.linkSystemLibrary("bsm", .{});
    }
    const exe = b.addExecutable(.{
        .name = "dabao-fanguard",
        .root_module = mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    const run_step = b.step("run", "Run the daemon");
    run_step.dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run unit tests");
    for ([_][]const u8{ "src/text.zig", "src/args.zig", "src/dongle.zig", "src/config.zig", "src/slh_dsa.zig", "src/paths.zig" }) |root| {
        const tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path(root),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
                .imports = &.{.{ .name = "fanguard_h", .module = header }},
            }),
        });
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
}
