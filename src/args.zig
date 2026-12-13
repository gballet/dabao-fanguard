//! Command-line parsing. Arguments are read as slices; numbers must parse
//! completely and fit their range, paths that the daemon keeps using must be
//! absolute, and profile names must be well-formed.

const std = @import("std");
const c = @import("fanguard_h");
const config = @import("config.zig");

pub const usage =
    \\usage: fanguard --dongle DEV [options] [PATH...]
    \\       fanguard --dongle DEV [--key-dir DIR] --enroll PROFILE
    \\       fanguard --dongle DEV --camera VIDEO --face-enroll
    \\       fanguard --dongle DEV --face-forget
    \\
    \\Ask for approval whenever a watched file is opened or executed.
    \\A directory PATH covers the files directly inside it, including
    \\ones added later. A covered file stays covered if it is
    \\hard-linked or moved elsewhere, until it is deleted or fanguard
    \\stops. Files linked or moved in are followed a moment after they
    \\arrive, and only with Linux 5.9+ and CAP_DAC_READ_SEARCH.
    \\
    \\Watched files are grouped into profiles. The configuration file
    \\names them; a PATH on the command line belongs to profile
++ " \"" ++ c.FG_DEFAULT_PROFILE ++ "\".\n" ++
    \\With neither PATH nor --config, the configuration is read from
++ " " ++ c.DEFAULT_CONFIG ++ ".\n" ++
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
++ " " ++ c.DEFAULT_APPROVER ++ "\n" ++
    \\  -u, --user USER      run the approver as USER (needed for a GUI dialog)
    \\  -t, --timeout SEC    deny if no answer within SEC seconds (default 30)
    \\  -c, --cache SEC      reuse a denial for the same process+file
    \\                       for SEC seconds (default 5, 0 = off); an
    \\                       approval is never reused
    \\  -r, --recursive      also watch every subdirectory, including
    \\                       ones added later
    \\  -d, --dongle DEV     serial device of the fanguard dongle (required),
    \\                       e.g. /dev/serial/by-id/usb-Baochip_...
    \\  -k, --key-dir DIR    where PROFILE.pub, the public key of each
    \\                       profile's dongle key, is kept (absolute path)
    \\                       default:
++ " " ++ c.DEFAULT_KEY_DIR ++ "\n" ++
    \\      --enroll PROFILE read that profile's public key from the dongle,
    \\                       confirm it by holding the button down, write it
    \\                       to the key directory and exit
    \\      --list-profiles  read the configuration as when watching, print
    \\                       the name of each profile, one per line, and exit
    \\
    \\A dongle on which a face is enrolled approves only if, besides the
    \\button, it sees that face in a picture. The pictures are this
    \\computer's: fanguard takes them with the camera named by --camera
    \\while a request waits. So the check tells who is at the desk only as
    \\far as this computer can be believed.
    \\
    \\      --camera VIDEO   video device that sees who is at the desk, e.g.
    \\                       /dev/video0
    \\      --face-helper PROG
    \\                       the program that takes its pictures (absolute
    \\                       path); default:
++ " " ++ c.DEFAULT_FACE_HELPER ++ "\n" ++
    \\      --face-enroll    have the dongle enrol the face that the camera
    \\                       sees, in place of any other: look at the camera
    \\                       and hold the button down; then exit
    \\      --face-forget    have the dongle forget the enrolled face, with
    \\                       the button held down, and exit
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
    key_dir: ?[:0]const u8 = null,
    /// The profile to enrol, instead of running the daemon.
    enroll: ?[:0]const u8 = null,
    /// Print the profiles' names instead of running the daemon.
    list_profiles: bool = false,
    camera: ?[:0]const u8 = null,
    face_helper: [:0]const u8 = c.DEFAULT_FACE_HELPER,
    /// Enrol the face that the camera sees, or have the dongle forget the
    /// one it has, instead of running the daemon.
    face_enroll: bool = false,
    face_forget: bool = false,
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
    camera,
    @"face-helper",
    @"face-enroll",
    @"face-forget",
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
        .recursive, .@"list-profiles", .@"face-enroll", .@"face-forget", .help => false,
        else => true,
    };
}

/// Applies an option that takes no value; true if it asks for the help text.
fn flag(o: *Options, opt: Opt) bool {
    switch (opt) {
        .help => return true,
        .recursive => o.recursive = true,
        .@"list-profiles" => o.list_profiles = true,
        .@"face-enroll" => o.face_enroll = true,
        .@"face-forget" => o.face_forget = true,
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
    if (o.face_helper.len == 0 or o.face_helper[0] != '/')
        return invalid(msg, "face helper path must be absolute: {s}", .{o.face_helper});
    for ([_]struct { []const u8, ?[:0]const u8 }{
        .{ "configuration file", o.config },
        .{ "dongle device", o.dongle },
        .{ "key directory", o.key_dir },
        .{ "camera device", o.camera },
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
    // What is done instead of watching: one thing at a time, and none of
    // them with files to watch.
    const instead = [_]struct { []const u8, bool }{
        .{ "--enroll", o.enroll != null },
        .{ "--face-enroll", o.face_enroll },
        .{ "--face-forget", o.face_forget },
        .{ "--list-profiles", o.list_profiles },
    };
    var chosen: ?[]const u8 = null;
    for (instead) |one| {
        if (!one[1]) continue;
        if (chosen) |other| return invalid(msg, "{s} and {s} do not go together", .{ other, one[0] });
        chosen = one[0];
    }
    if ((o.face_enroll or o.face_forget) and (o.paths.items.len != 0 or o.config != null))
        return invalid(msg, "{s} takes no PATH and no --config", .{chosen.?});
    if (o.face_enroll and o.camera == null)
        return invalid(msg, "--face-enroll needs --camera VIDEO: the camera that sees the face", .{});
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
        .camera => o.camera = value,
        .@"face-helper" => o.face_helper = value,
        .recursive, .@"list-profiles", .@"face-enroll", .@"face-forget", .help => unreachable,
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

test "the camera, and the face that the dongle is to know" {
    var o: Options = .{};
    defer o.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&o, &.{ "-d", "/dev/ttyACM0", "--camera", "/dev/video0", "/a" }));
    try testing.expectEqualStrings("/dev/video0", o.camera.?);
    try testing.expectEqualStrings(c.DEFAULT_FACE_HELPER, o.face_helper);
    try testing.expect(!o.face_enroll and !o.face_forget);

    var e: Options = .{};
    defer e.paths.deinit(testing.allocator);
    const enrol: []const [*:0]const u8 = &.{ "--face-enroll", "--camera=/dev/video2", "-d", "/dev/ttyACM0", "--face-helper", "/x/cam" };
    try testing.expectEqual(Result.run, try parseTest(&e, enrol));
    try testing.expect(e.face_enroll);
    try testing.expectEqualStrings("/x/cam", e.face_helper);

    // forgetting needs no camera
    var f: Options = .{};
    defer f.paths.deinit(testing.allocator);
    try testing.expectEqual(Result.run, try parseTest(&f, &.{ "--face-forget", "-d", "/dev/ttyACM0" }));
    try testing.expect(f.face_forget and f.camera == null);

    for ([_][]const [*:0]const u8{
        &.{ "--face-enroll", "-d", "/dev/ttyACM0" },
        &.{ "--face-enroll", "--camera", "/dev/video0" },
        &.{ "--face-enroll", "--camera", "/dev/video0", "-d", "/dev/ttyACM0", "/a" },
        &.{ "--face-forget", "-d", "/dev/ttyACM0", "-f", "/etc/p.json" },
        &.{ "--face-enroll", "--face-forget", "--camera", "/dev/video0", "-d", "/dev/ttyACM0" },
        &.{ "--face-forget", "--enroll", "work", "-d", "/dev/ttyACM0" },
        &.{ "--face-forget=yes", "-d", "/dev/ttyACM0" },
        &.{ "-d", "/dev/ttyACM0", "--camera", "video0", "/a" },
        &.{ "-d", "/dev/ttyACM0", "--camera", "/dev/video0", "--face-helper", "cam", "/a" },
        &.{ "-d", "/dev/ttyACM0", "/a", "--camera" },
    }) |args| {
        var bad: Options = .{};
        defer bad.paths.deinit(testing.allocator);
        try testing.expect(try parseTest(&bad, args) == .invalid);
    }
}
