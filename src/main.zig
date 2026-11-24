//! fanguard entry point: parses the command line (src/args.zig), reads the
//! configuration file (src/config.zig) and runs the C daemon core
//! (src/daemon.c) with the result. With --switch or --status it instead
//! passes one command to the daemon that is already running.

const std = @import("std");
const c = @import("fanguard_h");
const args = @import("args.zig");
const config = @import("config.zig");

comptime {
    // the fg_* helpers daemon.c calls
    _ = @import("text.zig");
    _ = @import("dongle.zig");
    _ = @import("control.zig");
}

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
    const file: [:0]const u8 = o.config orelse c.DEFAULT_CONFIG;
    const buf = try gpa.alloc(u8, config.max_size + 1);
    defer gpa.free(buf);
    const len = c.fg_read_trusted_file("configuration", file.ptr, buf.ptr, buf.len);
    if (len < 0) {
        if (o.config == null)
            complain(&.{"give the paths to watch on the command line, or list them in that file"});
        return false;
    }
    var msg: [512]u8 = undefined;
    if (try config.parse(gpa, buf[0..@intCast(len)], profiles, &msg)) |problem| {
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
    const socket: [:0]const u8 = o.socket orelse c.DEFAULT_SOCKET;
    const key_dir: [:0]const u8 = o.key_dir orelse c.DEFAULT_KEY_DIR;
    if (o.isClient()) {
        var buf: [64]u8 = undefined;
        const command: [:0]const u8 = if (o.switch_to) |name|
            std.fmt.bufPrintZ(&buf, "switch {s}\n", .{name}) catch unreachable // args checked the name
        else
            "status\n";
        return @intCast(c.fg_control(socket.ptr, command.ptr));
    }

    var profiles: config.Profiles = .{};
    if (o.paths.items.len > 0) {
        const default = (try profiles.get(gpa, c.FG_DEFAULT_PROFILE)).?;
        try default.paths.appendSlice(gpa, o.paths.items);
    }
    // Read here, before fg_run() puts any mark on a file.
    if (o.enroll == null and (o.config != null or o.paths.items.len == 0)) {
        if (!try loadConfig(gpa, o, &profiles)) return 1;
    }
    var list: [c.FG_MAX_PROFILES]c.struct_fg_profile_config = undefined;
    for (profiles.items[0..profiles.len], list[0..profiles.len]) |p, *out| {
        out.* = .{ .name = p.name.ptr, .paths = @ptrCast(p.paths.items.ptr), .n_paths = p.paths.items.len };
    }

    const cfg: c.struct_fg_config = .{
        .approver = o.approver.ptr,
        .run_as = if (o.run_as) |u| u.ptr else null,
        .timeout_s = o.timeout_s,
        .cache_s = o.cache_s,
        .recursive = o.recursive,
        .dongle = if (o.dongle) |d| d.ptr else null,
        .key_dir = key_dir.ptr,
        .enroll = if (o.enroll) |e| e.ptr else null,
        .socket = socket.ptr,
        .profiles = &list,
        .n_profiles = profiles.len,
    };
    return @intCast(c.fg_run(&cfg));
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
