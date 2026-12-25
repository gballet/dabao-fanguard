//! Command-line parsing. Arguments are read as slices; numbers must parse
//! completely and fit their range, paths that the daemon keeps using must be
//! absolute, and profile names must be well-formed.

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config.zig");

const macos = builtin.os.tag == .macos;

pub const default_approver = if (macos)
    // Not under /usr/local, which on a Mac is often the user's to write.
    "/Library/Fanguard/approve-dialog.sh"
else
    "/usr/local/lib/fanguard/approve-dialog.sh";
pub const default_config = "/etc/fanguard/protected.json";
pub const default_key_dir = "/etc/fanguard";

/// How far a covered file is followed is up to the kernel: see src/linux.zig
/// and src/macos.zig.
const follows = if (macos)
    \\A directory PATH covers the files directly inside it, including
    \\ones added later. A covered file stays covered where it is renamed,
    \\hard-linked or cloned to, until fanguard stops. It is not covered
    \\under another name that it had before fanguard started (a second
    \\hard link).
else
    \\A directory PATH covers the files directly inside it, including
    \\ones added later. A covered file stays covered if it is
    \\hard-linked or moved elsewhere, until it is deleted or fanguard
    \\stops. Files linked or moved in are followed a moment after they
    \\arrive, and only with Linux 5.9+ and CAP_DAC_READ_SEARCH.
;

/// On macOS the approver stays root, and shows its dialog as the user.
const user_option = if (macos)
    \\  -u, --user USER      show the approver's dialog to USER (default:
    \\                       whoever is logged in at the screen)
else
    \\  -u, --user USER      run the approver as USER (needed for a GUI dialog)
;

const dongle_example = if (macos) "/dev/cu.usbmodem..." else "/dev/serial/by-id/usb-Baochip_...";

pub const usage =
    \\usage: fanguard --dongle DEV [options] [PATH...]
    \\       fanguard --dongle DEV [--key-dir DIR] --enroll PROFILE
    \\
    \\Ask for approval whenever a watched file is opened or executed.
    \\
++ follows ++
    \\
    \\
    \\Watched files are grouped into profiles. The configuration file
    \\names them; a PATH on the command line belongs to profile
++ " \"" ++ config.default_profile ++ "\".\n" ++
    \\With neither PATH nor --config, the configuration is read from
++ " " ++ default_config ++ ".\n" ++
    \\A path that cannot be watched, because it does not exist for
    \\instance, is not protected: fanguard watches the others and has the
    \\approval program warn the user.
    \\
    \\Only the fanguard dongle can approve: its button held down for 2
    \\seconds allows, pressed briefly it denies. The approval program shows
    \\what is asked for and can only deny (exit status other than 0). The
    \\dongle has a key for each profile: the approval program is told which
    \\profile the file belongs to, and that profile's key signs when the
    \\button is held down.
    \\
    \\  -f, --config FILE    watch the paths listed in FILE, a JSON file like
    \\                       {"profiles": {"work": {"paths": ["/home/me/w"]}}}
    \\                       FILE must be root's, and writable only by root
    \\  -a, --approver PROG  approval program (absolute path)
    \\                       default:
++ " " ++ default_approver ++ "\n" ++ user_option ++
    \\
    \\  -t, --timeout SEC    deny if no answer within SEC seconds (default 30)
    \\  -c, --cache SEC      reuse a denial for the same process+file
    \\                       for SEC seconds (default 5, 0 = off); an
    \\                       approval is never reused
    \\  -r, --recursive      also watch every subdirectory, including
    \\                       ones added later
    \\  -d, --dongle DEV     serial device of the fanguard dongle (required),
    \\                       e.g.
++ " " ++ dongle_example ++
    \\
    \\  -k, --key-dir DIR    where PROFILE.pub, the public key of each
    \\                       profile's dongle key, is kept (absolute path)
    \\                       default:
++ " " ++ default_key_dir ++ "\n" ++
    \\      --enroll PROFILE read that profile's public key from the dongle,
    \\                       confirm it by holding the button down, write it
    \\                       to the key directory and exit
    \\      --list-profiles  read the configuration as when watching, print
    \\                       the name of each profile, one per line, and exit
    \\  -h, --help           show this help
    \\
;

pub const Options = struct {
    approver: [:0]const u8 = default_approver,
    run_as: ?[:0]const u8 = null,
    timeout_s: i32 = 30,
    cache_s: i32 = 5,
    recursive: bool = false,
    config: ?[:0]const u8 = null,
    dongle: ?[:0]const u8 = null,
    key_dir: ?[:0]const u8 = null,
    /// The profile to enrol, instead of running the daemon.
    enroll: ?[:0]const u8 = null,
    /// Print the profiles' names instead of running the daemon.
    list_profiles: bool = false,
    paths: std.ArrayList([*:0]const u8) = .empty,
};

pub const Result = union(enum) {
    run,
    help,
    /// A message for stderr; the caller adds the usage hint.
    invalid: []const u8,
};

const Opt = enum {
    config,
    approver,
    user,
    timeout,
    cache,
    recursive,
    dongle,
    @"key-dir",
    enroll,
    @"list-profiles",
    help,
};

fn shortOpt(ch: u8) ?Opt {
    return switch (ch) {
        'f' => .config,
        'a' => .approver,
        'u' => .user,
        't' => .timeout,
        'c' => .cache,
        'r' => .recursive,
        'd' => .dongle,
        'k' => .@"key-dir",
        'h' => .help,
        else => null,
    };
}

fn takesValue(opt: Opt) bool {
    return switch (opt) {
        .recursive, .@"list-profiles", .help => false,
        else => true,
    };
}

/// Applies an option that takes no value; true if it asks for the help text.
fn flag(o: *Options, opt: Opt) bool {
    switch (opt) {
        .help => return true,
        .recursive => o.recursive = true,
        .@"list-profiles" => o.list_profiles = true,
        else => unreachable,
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
    for ([_]struct { []const u8, ?[:0]const u8 }{
        .{ "configuration file", o.config },
        .{ "dongle device", o.dongle },
        .{ "key directory", o.key_dir },
    }) |path| {
        const value = path[1] orelse continue;
        if (value.len == 0 or value[0] != '/')
            return invalid(msg, "{s} path must be absolute: {s}", .{ path[0], value });
    }
    // Listing the profiles approves nothing: the installer does it before
    // any key is enrolled.
    if (o.dongle == null and !o.list_profiles)
        return invalid(msg, "--dongle DEV is required: only the dongle can approve", .{});
    if (o.enroll) |name| {
        if (o.paths.items.len != 0 or o.config != null)
            return invalid(msg, "--enroll takes no PATH and no --config", .{});
        if (!config.validProfile(name)) return invalid(msg, "not a profile name: {s}", .{name});
    }
    if (o.list_profiles and o.enroll != null)
        return invalid(msg, "--list-profiles and --enroll do not go together", .{});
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
        .@"key-dir" => o.key_dir = value,
        .enroll => o.enroll = value,
        .recursive, .@"list-profiles", .help => unreachable,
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
    const r = try parseTest(&o, &.{ "/a", "-rt5", "--cache=0", "-a", "/x/ok", "--user", "me", "-d", "/dev/ttyACM0", "/b" });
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
        &.{ "-t", "5s", "-d", "/dev/ttyACM0", "/a" },
        &.{ "-t", "0", "-d", "/dev/ttyACM0", "/a" },
        &.{ "-c", "-1", "-d", "/dev/ttyACM0", "/a" },
        &.{ "--timeout=99999999999", "-d", "/dev/ttyACM0", "/a" },
        &.{ "--timeout=", "-d", "/dev/ttyACM0", "/a" },
    }) |args| {
        var o: Options = .{};
        defer o.paths.deinit(testing.allocator);
        try testing.expect(try parseTest(&o, args) == .invalid);
    }
}

test "missing values, unknown options, relative approver or config" {
    for ([_][]const [*:0]const u8{
        &.{ "-d", "/dev/ttyACM0", "/a", "-t" },
        &.{ "-d", "/dev/ttyACM0", "/a", "--approver" },
        &.{ "-d", "/dev/ttyACM0", "-x", "/a" },
        &.{ "-d", "/dev/ttyACM0", "--recursive=yes", "/a" },
        &.{ "-d", "/dev/ttyACM0", "-a", "approve.sh", "/a" },
        &.{ "-d", "/dev/ttyACM0", "-f", "protected.json" },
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
    try testing.expectEqual(Result.run, try parseTest(&o, &.{ "-d", "/dev/ttyACM0", "--", "-r", "-" }));
    try testing.expect(!o.recursive);
    try testing.expectEqual(@as(usize, 2), o.paths.items.len);

    var h: Options = .{};
    defer h.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.help, try parseTest(&h, &.{ "/a", "-rh" }));

    // help needs no dongle
    var hd: Options = .{};
    defer hd.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.help, try parseTest(&hd, &.{"--help"}));
}

test "dongle options" {
    var o: Options = .{};
    defer o.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&o, &.{ "-d", "/dev/ttyACM0", "--key-dir=/etc/k", "/a" }));
    try testing.expectEqualStrings("/dev/ttyACM0", o.dongle.?);
    try testing.expectEqualStrings("/etc/k", o.key_dir.?);
    try testing.expect(o.enroll == null);

    var e: Options = .{};
    defer e.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&e, &.{ "--enroll", "work", "--dongle", "/dev/ttyACM0" }));
    try testing.expectEqualStrings("work", e.enroll.?);

    for ([_][]const [*:0]const u8{
        &.{ "--enroll", "work" },
        &.{ "--enroll", "work", "-d", "/dev/ttyACM0", "/a" },
        &.{ "--enroll", "My Work", "-d", "/dev/ttyACM0" },
        &.{ "--enroll", "-d", "/dev/ttyACM0" },
        &.{ "-k", "/etc/k", "/a" },
        &.{ "-d", "/dev/ttyACM0", "-k", "relative", "/a" },
        &.{ "-d", "ttyACM0", "/a" },
        &.{ "--enroll", "work", "-d", "dev/ttyACM0" },
    }) |args| {
        var bad: Options = .{};
        defer bad.paths.deinit(testing.allocator);
        try testing.expect(try parseTest(&bad, args) == .invalid);
    }
}

test "nothing runs without a dongle: only the dongle can approve" {
    for ([_][]const [*:0]const u8{
        &.{"/a"},
        &.{},
        &.{ "-f", "/etc/p.json" },
        &.{ "-a", "/x/ok", "-u", "me", "/a" },
    }) |args| {
        var o: Options = .{};
        defer o.paths.deinit(testing.allocator);
        try testing.expect(try parseTest(&o, args) == .invalid);
    }
}

test "paths may come from a configuration file instead of the command line" {
    var none: Options = .{};
    defer none.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&none, &.{ "-r", "-d", "/dev/ttyACM0" }));
    try testing.expect(none.config == null and none.paths.items.len == 0);

    var both: Options = .{};
    defer both.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&both, &.{ "--config=/etc/p.json", "-d", "/dev/ttyACM0", "/a" }));
    try testing.expectEqualStrings("/etc/p.json", both.config.?);
    try testing.expectEqual(@as(usize, 1), both.paths.items.len);
}

test "--list-profiles" {
    var o: Options = .{};
    defer o.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&o, &.{ "--list-profiles", "-f", "/etc/p.json" }));
    try testing.expect(o.list_profiles);

    var bad: Options = .{};
    defer bad.paths.deinit(testing.allocator);
    try testing.expect(try parseTest(&bad, &.{ "--list-profiles=yes", "-f", "/etc/p.json" }) == .invalid);
    var both: Options = .{};
    defer both.paths.deinit(testing.allocator);
    try testing.expect(try parseTest(&both, &.{ "--list-profiles", "--enroll", "work", "-d", "/dev/ttyACM0" }) == .invalid);
}
