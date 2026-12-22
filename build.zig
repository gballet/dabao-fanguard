const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // -Drelease builds ReleaseSafe: bounds checks on slices stay on, which is
    // the point of doing the string handling in Zig.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });
    const safecc = b.option(
        bool,
        "safecc",
        "Compile src/daemon.c with the Safe C compiler, in a container (needs podman)",
    ) orelse false;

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
    const cflags = [_][]const u8{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-D_POSIX_C_SOURCE=200809L" };
    if (safecc) {
        // safe-c/safecc runs the compiler in a container, with the checks of
        // Safe C on: it refuses what it cannot show to be memory safe, and
        // what it compiles stops at an access out of bounds.
        const arch = switch (target.result.cpu.arch) {
            .x86_64 => "x86_64",
            .aarch64 => "aarch64",
            else => @panic("-Dsafecc: only x86_64 and aarch64"),
        };
        if (target.result.os.tag != .linux or !target.result.abi.isGnu())
            @panic("-Dsafecc: only Linux with glibc");
        const cc = b.addSystemCommand(&.{b.pathFromRoot("safe-c/safecc")});
        cc.setName("safecc src/daemon.c");
        cc.addArg(b.fmt("--target={s}-linux-gnu", .{arch}));
        cc.addArgs(&cflags);
        cc.addArgs(if (optimize == .Debug) &.{ "-O0", "-g" } else &.{"-O2"});
        cc.addArgs(&.{ "-fPIE", "-fstack-protector-strong", "-c", "src/daemon.c", "-o", "-" });
        // What the compiler reads, for the cache: it gets no path from here.
        for ([_][]const u8{
            "src/daemon.c",              "src/fanguard.h",
            "safe-c/safecc",             "safe-c/Containerfile",
            "safe-c/types/dirent.h",     "safe-c/types/grp.h",
            "safe-c/types/signal.h",     "safe-c/types/stdlib.h",
            "safe-c/types/string.h",     "safe-c/types/termios.h",
            "safe-c/types/unistd.h",     "safe-c/types/sys/fanotify.h",
            "safe-c/types/sys/random.h", "safe-c/types/sys/stat.h",
            "safe-c/types/sys/statfs.h",
        }) |input| cc.addFileInput(b.path(input));
        mod.addObjectFile(cc.captureStdOut(.{ .basename = "daemon.o" }));
    } else {
        // Any C compiler takes Safe C: src/safec.h turns what it adds to C
        // into nothing. Nothing is checked then.
        mod.addCSourceFile(.{ .file = b.path("src/daemon.c"), .flags = &cflags });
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
