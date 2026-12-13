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
    const c_flags: []const []const u8 = &.{
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-D_POSIX_C_SOURCE=200809L",
    };
    mod.addCSourceFile(.{ .file = b.path("src/daemon.c"), .flags = c_flags });
    const exe = b.addExecutable(.{
        .name = "dabao-fanguard",
        .root_module = mod,
    });
    b.installArtifact(exe);

    // The camera helper: takes the pictures for a dongle that has a face
    // enrolled. Its root holds the face detector's cascade; the rest is C.
    const cam = b.createModule(.{
        .root_source_file = b.path("src/facecam.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    cam.addCSourceFiles(.{ .files = &.{ "src/facecam.c", "src/facecrop.c" }, .flags = c_flags });
    // The detector is somebody else's code (src/pico): its warnings are not
    // ours to fix.
    cam.addCSourceFile(.{ .file = b.path("src/pico/picornt.c"), .flags = &.{"-std=c11"} });
    b.installArtifact(b.addExecutable(.{
        .name = "fanguard-facecam",
        .root_module = cam,
    }));

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    const run_step = b.step("run", "Run the daemon");
    run_step.dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run unit tests");
    for ([_][]const u8{ "src/text.zig", "src/args.zig", "src/dongle.zig", "src/config.zig" }) |root| {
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
