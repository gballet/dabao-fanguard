//! fanguard entry point: parses the command line (src/args.zig) and runs the
//! C daemon core (src/daemon.c) with the result.

const std = @import("std");
const c = @import("fanguard_h");
const args = @import("args.zig");

comptime {
    // the fg_* helpers daemon.c calls
    _ = @import("text.zig");
    _ = @import("dongle.zig");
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

pub fn main(init: std.process.Init.Minimal) u8 {
    const argv = init.args.vector;
    var o: args.Options = .{};
    var msg: [512]u8 = undefined;
    const result = args.parse(std.heap.c_allocator, argv[@min(1, argv.len)..], &o, &msg) catch {
        writeAll(2, "fanguard: out of memory\n");
        return 1;
    };
    switch (result) {
        .help => {
            writeAll(1, args.usage);
            return 0;
        },
        .invalid => |text| {
            writeAll(2, "fanguard: ");
            writeAll(2, text);
            writeAll(2, "\n\n");
            writeAll(2, args.usage);
            return 2;
        },
        .run => {},
    }

    const cfg: c.struct_fg_config = .{
        .approver = o.approver.ptr,
        .run_as = if (o.run_as) |u| u.ptr else null,
        .timeout_s = o.timeout_s,
        .cache_s = o.cache_s,
        .recursive = o.recursive,
        .dongle = if (o.dongle) |d| d.ptr else null,
        .dongle_key = if (o.dongle_key) |k| k.ptr else c.DEFAULT_DONGLE_KEY,
        .enroll = o.enroll,
        .paths = @ptrCast(o.paths.items.ptr),
        .n_paths = o.paths.items.len,
    };
    return @intCast(c.fg_run(&cfg));
}
