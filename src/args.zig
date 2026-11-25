//! Command-line parsing. Arguments are read as slices; numbers must parse
//! completely and fit their range, and the approver path must be absolute.

const std = @import("std");
const c = @import("fanguard_h");

pub const usage =
    \\usage: fanguard [options] [PATH...]
    \\       fanguard --dongle DEV [--dongle-key FILE] --enroll
    \\
    \\Ask for approval whenever a watched file is opened or executed.
    \\A directory PATH covers the files directly inside it, including
    \\ones added later. A covered file stays covered if it is
    \\hard-linked or moved elsewhere, until it is deleted or fanguard
    \\stops. Files linked or moved in are followed a moment after they
    \\arrive, and only with Linux 5.9+ and CAP_DAC_READ_SEARCH.
    \\
    \\The paths to watch come from the command line, from the file given
    \\with --config, or from both. With neither, they come from
++ " " ++ c.DEFAULT_CONFIG ++ ".\n" ++
    \\One that cannot be watched, because it does not exist for instance,
    \\is not protected: fanguard watches the others and has the approval
    \\program warn the user.
    \\
    \\Without --dongle, the approval program decides: exit status 0 allows.
    \\With --dongle, only a press of the dongle's button allows; the
    \\approval program shows what is asked for and can only deny (exit
    \\status other than 0).
    \\
    \\  -f, --config FILE    watch the paths listed in FILE: a JSON array of
    \\                       absolute paths, like ["/home/me/.ssh"]. FILE
    \\                       must be root's, and writable only by root
    \\  -a, --approver PROG  approval program (absolute path)
    \\                       default:
++ " " ++ c.DEFAULT_APPROVER ++ "\n" ++
    \\  -u, --user USER      run the approver as USER (needed for a GUI dialog)
    \\  -t, --timeout SEC    deny if no answer within SEC seconds (default 30)
    \\  -c, --cache SEC      reuse a decision for the same process+file
    \\                       for SEC seconds (default 5, 0 = off); with
    \\                       --dongle only denials are reused
    \\  -r, --recursive      also watch every subdirectory, including
    \\                       ones added later
    \\  -d, --dongle DEV     serial device of the fanguard dongle, e.g.
    \\                       /dev/serial/by-id/usb-Baochip_...
    \\  -k, --dongle-key FILE  the dongle's public key (absolute path)
    \\                       default:
++ " " ++ c.DEFAULT_DONGLE_KEY ++ "\n" ++
    \\      --enroll         read the public key from the dongle, confirm it
    \\                       with a button press, write it to the key file
    \\                       and exit
    \\  -h, --help           show this help
    \\
;

pub const Options = struct {
    approver: [:0]const u8 = c.DEFAULT_APPROVER,
    run_as: ?[:0]const u8 = null,
    timeout_s: i32 = 30,
    cache_s: i32 = 5,
    recursive: bool = false,
    config: ?[:0]const u8 = null,
    dongle: ?[:0]const u8 = null,
    dongle_key: ?[:0]const u8 = null,
    enroll: bool = false,
    paths: std.ArrayList([*:0]const u8) = .empty,
};

pub const Result = union(enum) {
    run,
    help,
    /// A message for stderr; the caller adds the usage hint.
    invalid: []const u8,
};

const Opt = enum { config, approver, user, timeout, cache, recursive, dongle, @"dongle-key", enroll, help };

fn shortOpt(ch: u8) ?Opt {
    return switch (ch) {
        'f' => .config,
        'a' => .approver,
        'u' => .user,
        't' => .timeout,
        'c' => .cache,
        'r' => .recursive,
        'd' => .dongle,
        'k' => .@"dongle-key",
        'h' => .help,
        else => null,
    };
}

fn takesValue(opt: Opt) bool {
    return switch (opt) {
        .config, .approver, .user, .timeout, .cache, .dongle, .@"dongle-key" => true,
        .recursive, .enroll, .help => false,
    };
}

/// Applies an option that takes no value; true if it asks for the help text.
fn flag(o: *Options, opt: Opt) bool {
    switch (opt) {
        .help => return true,
        .recursive => o.recursive = true,
        .enroll => o.enroll = true,
        .config, .approver, .user, .timeout, .cache, .dongle, .@"dongle-key" => unreachable,
    }
    return false;
}

/// Parses `args` (without the program name) into `o`. Options and paths may
/// be mixed, as with GNU getopt; "--" ends the options. `msg` holds the text
/// of an `.invalid` result.
pub fn parse(
    gpa: std.mem.Allocator,
    args: []const [*:0]const u8,
    o: *Options,
    msg: []u8,
) std.mem.Allocator.Error!Result {
    var i: usize = 0;
    var only_paths = false;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.span(args[i]);
        if (only_paths or arg.len < 2 or arg[0] != '-') {
            try o.paths.append(gpa, args[i]);
            continue;
        }
        if (std.mem.eql(u8, arg, "--")) {
            only_paths = true;
            continue;
        }

        if (arg[1] == '-') { // --name or --name=value
            const body = arg[2..];
            const eq = std.mem.indexOfScalar(u8, body, '=');
            const opt = std.meta.stringToEnum(Opt, body[0 .. eq orelse body.len]) orelse
                return invalid(msg, "unknown option {s}", .{arg});
            if (!takesValue(opt)) {
                if (eq != null) return invalid(msg, "option --{t} takes no value", .{opt});
                if (flag(o, opt)) return .help;
                continue;
            }
            const value: [:0]const u8 = if (eq) |e| body[e + 1 ..] else blk: {
                i += 1;
                if (i == args.len) return invalid(msg, "option --{t} needs a value", .{opt});
                break :blk std.mem.span(args[i]);
            };
            if (try apply(o, opt, value, msg)) |r| return r;
            continue;
        }

        // -abc: flags, the last of which may take the rest as its value
        var k: usize = 1;
        while (k < arg.len) : (k += 1) {
            const opt = shortOpt(arg[k]) orelse
                return invalid(msg, "unknown option -{c}", .{arg[k]});
            if (!takesValue(opt)) {
                if (flag(o, opt)) return .help;
                continue;
            }
            const value: [:0]const u8 = if (k + 1 < arg.len) arg[k + 1 ..] else blk: {
                i += 1;
                if (i == args.len) return invalid(msg, "option -{c} needs a value", .{arg[k]});
                break :blk std.mem.span(args[i]);
            };
            if (try apply(o, opt, value, msg)) |r| return r;
            break;
        }
    }

    if (o.approver.len == 0 or o.approver[0] != '/')
        return invalid(msg, "approver path must be absolute: {s}", .{o.approver});
    if (o.dongle_key) |key| {
        if (o.dongle == null) return invalid(msg, "--dongle-key needs --dongle", .{});
        if (key.len == 0 or key[0] != '/')
            return invalid(msg, "dongle key path must be absolute: {s}", .{key});
    }
    if (o.config) |file| {
        if (file.len == 0 or file[0] != '/')
            return invalid(msg, "configuration file path must be absolute: {s}", .{file});
    }
    if (o.enroll) {
        if (o.dongle == null) return invalid(msg, "--enroll needs --dongle", .{});
        if (o.paths.items.len != 0 or o.config != null)
            return invalid(msg, "--enroll takes no PATH and no --config", .{});
    }
    return .run;
}

fn apply(o: *Options, opt: Opt, value: [:0]const u8, msg: []u8) std.mem.Allocator.Error!?Result {
    switch (opt) {
        .config => o.config = value,
        .approver => o.approver = value,
        .user => o.run_as = value,
        .timeout => o.timeout_s = seconds(value, 1) orelse
            return invalid(msg, "--timeout needs a whole number of seconds >= 1, not '{s}'", .{value}),
        .cache => o.cache_s = seconds(value, 0) orelse
            return invalid(msg, "--cache needs a whole number of seconds >= 0, not '{s}'", .{value}),
        .dongle => o.dongle = value,
        .@"dongle-key" => o.dongle_key = value,
        .recursive, .enroll, .help => unreachable,
    }
    return null;
}

fn seconds(value: []const u8, min: i32) ?i32 {
    const n = std.fmt.parseInt(i32, value, 10) catch return null;
    return if (n >= min) n else null;
}

fn invalid(msg: []u8, comptime fmt: []const u8, args: anytype) Result {
    // A message cut short is still better than none.
    return .{ .invalid = std.fmt.bufPrint(msg, fmt, args) catch msg };
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

fn parseTest(o: *Options, args: []const [*:0]const u8) !Result {
    var msg: [256]u8 = undefined;
    const r = try parse(testing.allocator, args, o, &msg);
    // Keep the message valid after `msg` goes out of scope.
    return switch (r) {
        .invalid => .{ .invalid = "invalid" },
        else => r,
    };
}

test "short, long, attached and mixed options" {
    var o: Options = .{};
    defer o.paths.deinit(testing.allocator);
    const r = try parseTest(&o, &.{ "/a", "-rt5", "--cache=0", "-a", "/x/ok", "--user", "me", "/b" });
    try testing.expectEqual(Result.run, r);
    try testing.expect(o.recursive);
    try testing.expectEqual(@as(i32, 5), o.timeout_s);
    try testing.expectEqual(@as(i32, 0), o.cache_s);
    try testing.expectEqualStrings("/x/ok", o.approver);
    try testing.expectEqualStrings("me", o.run_as.?);
    try testing.expectEqual(@as(usize, 2), o.paths.items.len);
    try testing.expectEqualStrings("/b", std.mem.span(o.paths.items[1]));
}

test "numbers must parse completely and be in range" {
    for ([_][]const [*:0]const u8{
        &.{ "-t", "5s", "/a" },
        &.{ "-t", "0", "/a" },
        &.{ "-c", "-1", "/a" },
        &.{ "--timeout=99999999999", "/a" },
        &.{ "--timeout=", "/a" },
    }) |args| {
        var o: Options = .{};
        defer o.paths.deinit(testing.allocator);
        try testing.expect(try parseTest(&o, args) == .invalid);
    }
}

test "missing values, unknown options, relative approver or config" {
    for ([_][]const [*:0]const u8{
        &.{ "/a", "-t" },
        &.{ "/a", "--approver" },
        &.{ "-x", "/a" },
        &.{ "--recursive=yes", "/a" },
        &.{ "-a", "approve.sh", "/a" },
        &.{ "-f", "protected.json" },
        &.{ "--enroll", "-d", "/dev/ttyACM0", "-f", "/etc/p.json" },
    }) |args| {
        var o: Options = .{};
        defer o.paths.deinit(testing.allocator);
        try testing.expect(try parseTest(&o, args) == .invalid);
    }
}

test "-- ends options and -h asks for help" {
    var o: Options = .{};
    defer o.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&o, &.{ "--", "-r", "-" }));
    try testing.expect(!o.recursive);
    try testing.expectEqual(@as(usize, 2), o.paths.items.len);

    var h: Options = .{};
    defer h.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.help, try parseTest(&h, &.{ "/a", "-rh" }));
}

test "dongle options" {
    var o: Options = .{};
    defer o.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&o, &.{ "-d", "/dev/ttyACM0", "--dongle-key=/etc/k", "/a" }));
    try testing.expectEqualStrings("/dev/ttyACM0", o.dongle.?);
    try testing.expectEqualStrings("/etc/k", o.dongle_key.?);
    try testing.expect(!o.enroll);

    var e: Options = .{};
    defer e.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&e, &.{ "--enroll", "--dongle", "/dev/ttyACM0" }));
    try testing.expect(e.enroll and e.dongle_key == null);

    for ([_][]const [*:0]const u8{
        &.{ "--enroll", "/a" },
        &.{ "--enroll", "-d", "/dev/ttyACM0", "/a" },
        &.{ "-k", "/etc/k", "/a" },
        &.{ "-d", "/dev/ttyACM0", "-k", "relative.pub", "/a" },
    }) |args| {
        var bad: Options = .{};
        defer bad.paths.deinit(testing.allocator);
        try testing.expect(try parseTest(&bad, args) == .invalid);
    }
}

test "paths may come from a configuration file instead of the command line" {
    var none: Options = .{};
    defer none.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&none, &.{"-r"}));
    try testing.expect(none.config == null and none.paths.items.len == 0);

    var both: Options = .{};
    defer both.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&both, &.{ "--config=/etc/p.json", "/a" }));
    try testing.expectEqualStrings("/etc/p.json", both.config.?);
    try testing.expectEqual(@as(usize, 1), both.paths.items.len);
}
