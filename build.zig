const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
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
        // .root_source_file = b.path("src/main.zig"),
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

    // const tests = b.addTest(.{
    //     .root_source_file = b.path("src/main.zig"),
    //     .target = target,
    //     .optimize = optimize,
    // });
    // tests.linkLibC();
    // tests.addCSourceFile(.{
    //     .file = b.path("src/daemon.c"),
    //     .flags = &.{
    //         "-std=c11",
    //         "-Wall",
    //         "-Wextra",
    //         "-Werror",
    //         "-D_POSIX_C_SOURCE=200809L",
    //     },
    // });

    // const run_tests = b.addRunArtifact(tests);
    // const test_step = b.step("test", "Run unit tests");
    // test_step.dependOn(&run_tests.step);
}
