//! fanguard entry point: parses the command line (src/args.zig), reads the
//! configuration file (src/config.zig) and runs the daemon (src/daemon.zig)
//! with the result.

const std = @import("std");
const args = @import("args.zig");
const config = @import("config.zig");
const daemon = @import("daemon.zig");

fn writeAll(fd: c_int, bytes: []const u8) void {
    var rest = bytes;
    while (rest.len > 0) {
        const n = std.c.write(fd, rest.ptr, rest.len);
        if (n <= 0) {
            if (n < 0 and std.c._errno().* == @intFromEnum(std.c.E.INTR)) continue;
            return;
        }
        rest = rest[@intCast(n)..];
    }
}

fn complain(parts: []const []const u8) void {
    writeAll(2, "fanguard: ");
    for (parts) |part| writeAll(2, part);
    writeAll(2, "\n");
}

/// Adds the profiles and paths in the configuration file to `profiles`.
/// Returns false after saying on stderr what is wrong.
fn loadConfig(gpa: std.mem.Allocator, o: *const args.Options, profiles: *config.Profiles) error{OutOfMemory}!bool {
    const file: [:0]const u8 = o.config orelse args.default_config;
    const buf = try gpa.alloc(u8, config.max_size + 1);
    defer gpa.free(buf);
    const text = daemon.readTrustedFile("configuration", file, buf) orelse {
        if (o.config == null)
            complain(&.{"give the paths to watch on the command line, or list them in that file"});
        return false;
    };
    var msg: [512]u8 = undefined;
    if (try config.parse(gpa, text, profiles, &msg)) |problem| {
        complain(&.{ file, ": ", problem });
        return false;
    }
    if (profiles.pathCount() == 0) {
        complain(&.{ file, " lists no paths, so there is nothing to watch" });
        return false;
    }
    return true;
}

fn run(gpa: std.mem.Allocator, o: *const args.Options) error{OutOfMemory}!u8 {
    var profiles: config.Profiles = .{};
    if (o.paths.items.len > 0) {
        const default = (try profiles.get(gpa, config.default_profile)).?;
        try default.paths.appendSlice(gpa, o.paths.items);
    }
    // Read here, before the daemon puts any mark on a file.
    if (o.enroll == null and (o.config != null or o.paths.items.len == 0)) {
        if (!try loadConfig(gpa, o, &profiles)) return 1;
    }
    if (o.list_profiles) {
        for (profiles.items[0..profiles.len]) |p| {
            writeAll(1, p.name);
            writeAll(1, "\n");
        }
        return 0;
    }
    return daemon.run(.{
        .approver = o.approver,
        .run_as = o.run_as,
        .timeout_s = o.timeout_s,
        .cache_s = o.cache_s,
        .recursive = o.recursive,
        .dongle = o.dongle.?, // args.parse requires it
        .key_dir = o.key_dir orelse args.default_key_dir,
        .enroll = o.enroll,
        .profiles = profiles.items[0..profiles.len],
    });
}

pub fn main(init: std.process.Init.Minimal) u8 {
    const gpa = std.heap.c_allocator;
    const argv = init.args.vector;
    var o: args.Options = .{};
    var msg: [512]u8 = undefined;
    const result = args.parse(gpa, argv[@min(1, argv.len)..], &o, &msg) catch {
        complain(&.{"out of memory"});
        return 1;
    };
    switch (result) {
        .help => {
            writeAll(1, args.usage);
            return 0;
        },
        .invalid => |text| {
            complain(&.{text});
            writeAll(2, "\n");
            writeAll(2, args.usage);
            return 2;
        },
        .run => {},
    }
    return run(gpa, &o) catch {
        complain(&.{"out of memory"});
        return 1;
    };
}
