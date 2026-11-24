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
    mod.addCSourceFile(.{
        .file = b.path("src/daemon.c"),
        .flags = &.{
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-D_POSIX_C_SOURCE=200809L",
        },
    });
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
    for ([_][]const u8{
        "src/text.zig",
        "src/args.zig",
        "src/dongle.zig",
        "src/config.zig",
        "src/control.zig",
    }) |root| {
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
