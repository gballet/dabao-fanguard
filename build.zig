const std = @import("std");

// What fanguard asks of the system it is built for is declared in that
// system's own headers. They are translated when fanguard is built, into the
// module "sys": the types, the numbers and the functions are then the
// system's own, and not copies of them that could differ.
const linux_headers =
    \\#define _GNU_SOURCE
    \\#include <dirent.h>
    \\#include <errno.h>
    \\#include <fcntl.h>
    \\#include <grp.h>
    \\#include <limits.h>
    \\#include <linux/capability.h>
    \\#include <poll.h>
    \\#include <pwd.h>
    \\#include <signal.h>
    \\#include <stdlib.h>
    \\#include <string.h>
    \\#include <sys/fanotify.h>
    \\#include <sys/ioctl.h>
    \\#include <sys/random.h>
    \\#include <sys/stat.h>
    \\#include <sys/statfs.h>
    \\#include <sys/syscall.h>
    \\#include <sys/sysmacros.h>
    \\#include <sys/wait.h>
    \\#include <termios.h>
    \\#include <time.h>
    \\#include <unistd.h>
    \\
;
// Of Endpoint Security, the types and the messages only. Its functions are
// in ESClient.h, next to a handler that is a block, which is not C and does
// not translate: src/macos.zig declares the few that it calls.
//
// The structs of Mach messages have bit fields and are packed, which the
// translation does not do as the compilers do. On arm64 their header checks
// their sizes, with the macro that mach/port.h defines, and that would fail
// the build: the macro is made to check nothing. fanguard uses none of
// those structs.
const macos_headers =
    \\#define _DARWIN_C_SOURCE
    \\#include <mach/port.h>
    \\#undef xnu_static_assert_struct_size
    \\#define xnu_static_assert_struct_size(name, size) _Static_assert(1, "not checked")
    \\#define __ENDPOINT_SECURITY_INDIRECT__
    \\#include <EndpointSecurity/ESTypes.h>
    \\#include <EndpointSecurity/ESMessage.h>
    \\#include <bsm/libbsm.h>
    \\#include <errno.h>
    \\#include <fcntl.h>
    \\#include <libproc.h>
    \\#include <limits.h>
    \\#include <mach/mach_time.h>
    \\#include <poll.h>
    \\#include <pthread.h>
    \\#include <pwd.h>
    \\#include <signal.h>
    \\#include <stdlib.h>
    \\#include <string.h>
    \\#include <sys/ioctl.h>
    \\#include <sys/random.h>
    \\#include <sys/select.h>
    \\#include <sys/stat.h>
    \\#include <sys/wait.h>
    \\#include <termios.h>
    \\#include <time.h>
    \\#include <unistd.h>
    \\#include <uuid/uuid.h>
    \\
;

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // -Drelease builds ReleaseSafe: bounds checks on slices stay on, which is
    // the point of doing the string handling in Zig.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });

    const os = target.result.os.tag;
    const headers = b.addTranslateC(.{
        .root_source_file = b.addWriteFiles().add("sys.h", switch (os) {
            .linux => linux_headers,
            .macos => macos_headers,
            else => @panic("fanguard runs on Linux and on macOS"),
        }),
        .target = target,
        // As for a build without optimisation, whatever fanguard is built
        // with: optimised, glibc's headers wrap some functions in checks
        // that are C to compile, not declarations to translate.
        .optimize = .Debug,
    });
    const sys = headers.createModule();

    // src/main.zig, and with it the event loop (src/daemon.zig) and the part
    // that talks to the system: fanotify on Linux (src/linux.zig), Endpoint
    // Security on macOS (src/macos.zig).
    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "sys", .module = sys }},
    });
    if (os == .macos) {
        // On a Mac, Zig finds the SDK of the Xcode command line tools by
        // itself. Anywhere else, name one: -Dmacos-sdk=.../MacOSX.sdk
        if (b.option([]const u8, "macos-sdk", "The macOS SDK to build against, when not on a Mac")) |sdk| {
            const include: std.Build.LazyPath = .{ .cwd_relative = b.pathJoin(&.{ sdk, "usr/include" }) };
            headers.addSystemIncludePath(include);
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
            }),
        });
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
}
