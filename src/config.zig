//! The configuration file: the paths fanguard protects, grouped into
//! profiles. JSON, e.g.
//!
//!   {
//!     "profiles": {
//!       "personal": { "paths": ["/home/me/.ssh"] },
//!       "work":     { "paths": ["/home/me/work/secrets"] }
//!     }
//!   }
//!
//! Each path is absolute and means what a PATH on the command line means: a
//! file, or a folder and the files directly inside it.

const std = @import("std");

/// Protected files are grouped into profiles, named in the configuration.
/// Every request names the profile of its file, and the dongle has a key of
/// its own for each profile that signs for it.
pub const max_profiles = 4;
/// The longest profile name.
pub const profile_max = 16;
/// The profile of the paths given on the command line.
pub const default_profile = "personal";

/// Larger files are refused.
pub const max_size = 1 << 20;

/// A profile name: 1 to 16 of a-z, 0-9, '-' and '_'. It is shown to the
/// user, names the key file (PROFILE.pub) and is sent to the dongle.
pub fn validProfile(name: []const u8) bool {
    if (name.len == 0 or name.len > profile_max) return false;
    for (name) |ch| switch (ch) {
        'a'...'z', '0'...'9', '-', '_' => {},
        else => return false,
    };
    return true;
}

pub const Profile = struct {
    name: [:0]const u8,
    paths: std.ArrayList([*:0]const u8) = .empty,
};

/// The profiles and their paths, from the command line and the file. Names
/// and paths are copies that are never freed.
pub const Profiles = struct {
    items: [max_profiles]Profile = undefined,
    len: usize = 0,

    pub fn find(self: *Profiles, name: []const u8) ?*Profile {
        for (self.items[0..self.len]) |*p| {
            if (std.mem.eql(u8, p.name, name)) return p;
        }
        return null;
    }

    /// The profile with this name, added if it is new; null if there is no
    /// room for another.
    pub fn get(self: *Profiles, gpa: std.mem.Allocator, name: []const u8) std.mem.Allocator.Error!?*Profile {
        if (self.find(name)) |p| return p;
        if (self.len == self.items.len) return null;
        self.items[self.len] = .{ .name = try gpa.dupeZ(u8, name) };
        self.len += 1;
        return &self.items[self.len - 1];
    }

    pub fn pathCount(self: *const Profiles) usize {
        var n: usize = 0;
        for (self.items[0..self.len]) |p| n += p.paths.items.len;
        return n;
    }
};

const File = struct {
    profiles: std.json.ArrayHashMap(struct { paths: []const []const u8 }),
};

/// Adds the profiles and paths in `text` to `profiles`. Returns null, or what
/// is wrong with the file (`msg` holds the text); nothing is added then.
pub fn parse(
    gpa: std.mem.Allocator,
    text: []const u8,
    profiles: *Profiles,
    msg: []u8,
) std.mem.Allocator.Error!?[]const u8 {
    var scanner = std.json.Scanner.initCompleteInput(gpa, text);
    defer scanner.deinit();
    var where: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&where);
    const parsed = std.json.parseFromTokenSource(File, gpa, &scanner, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return problem(
            msg,
            "line {d}, column {d}: expected {{\"profiles\": {{\"NAME\": {{\"paths\": [\"/absolute/path\"]}}}}}}",
            .{ where.getLine(), where.getColumn() },
        ),
    };
    defer parsed.deinit();
    const map = parsed.value.profiles.map;

    var new: usize = 0;
    for (map.keys(), map.values()) |name, profile| {
        if (!validProfile(name))
            return problem(msg, "\"{s}\" cannot be a profile name: use 1 to {d} of a-z, 0-9, '-' and '_'", .{
                name, profile_max,
            });
        if (profiles.find(name) == null) new += 1;
        for (profile.paths, 1..) |path, n| {
            if (path.len == 0 or path[0] != '/')
                return problem(msg, "profile \"{s}\": entry {d} is not an absolute path: \"{s}\"", .{ name, n, path });
            if (std.mem.indexOfScalar(u8, path, 0) != null)
                return problem(msg, "profile \"{s}\": entry {d} contains a NUL character", .{ name, n });
        }
    }
    if (new > profiles.items.len - profiles.len)
        return problem(msg, "too many profiles: at most {d}", .{profiles.items.len});

    for (map.keys(), map.values()) |name, profile| {
        const p = (try profiles.get(gpa, name)).?;
        try p.paths.ensureUnusedCapacity(gpa, profile.paths.len);
        for (profile.paths) |path|
            p.paths.appendAssumeCapacity(try gpa.dupeZ(u8, path));
    }
    return null;
}

fn problem(msg: []u8, comptime fmt: []const u8, args: anytype) []const u8 {
    // A message cut short is still better than none.
    return std.fmt.bufPrint(msg, fmt, args) catch msg;
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

const Parsed = struct {
    arena: std.heap.ArenaAllocator = .init(testing.allocator),
    profiles: Profiles = .{},
    msg: [256]u8 = undefined,
    problem: ?[]const u8 = null,

    fn deinit(self: *Parsed) void {
        self.arena.deinit();
    }

    fn parse(self: *Parsed, text: []const u8) !void {
        self.problem = try config_parse(self.arena.allocator(), text, &self.profiles, &self.msg);
    }

    fn paths(self: *Parsed, name: []const u8) [][*:0]const u8 {
        return self.profiles.find(name).?.paths.items;
    }
};
const config_parse = parse;

test "profiles with their paths, added to what is there" {
    var p: Parsed = .{};
    defer p.deinit();
    const personal = (try p.profiles.get(p.arena.allocator(), "personal")).?;
    try personal.paths.append(p.arena.allocator(), "/from/the/command/line");
    try p.parse(
        \\{
        \\  "profiles": {
        \\    "personal": { "paths": ["/home/me/.ssh"] },
        \\    "work": { "paths": ["/home/me/work", "/etc/with \"quote\" and \u00e9"] },
        \\    "spare": { "paths": [] }
        \\  }
        \\}
    );
    try testing.expectEqual(@as(?[]const u8, null), p.problem);
    try testing.expectEqual(@as(usize, 3), p.profiles.len);
    try testing.expectEqual(@as(usize, 2), p.paths("personal").len);
    try testing.expectEqualStrings("/home/me/.ssh", std.mem.span(p.paths("personal")[1]));
    try testing.expectEqualStrings("/etc/with \"quote\" and \xc3\xa9", std.mem.span(p.paths("work")[1]));
    try testing.expectEqual(@as(usize, 0), p.paths("spare").len);
    try testing.expectEqual(@as(usize, 4), p.profiles.pathCount());
}

test "anything of another shape is refused, with its position" {
    for ([_][]const u8{
        "",
        "[\"/home/me/.ssh\"]",
        "{}",
        "{\"profiles\": [\"/a\"]}",
        "{\"profiles\": {\"work\": [\"/a\"]}}",
        "{\"profiles\": {\"work\": {}}}",
        "{\"profiles\": {\"work\": {\"paths\": [\"/a\", 3]}}}",
        "{\"profiles\": {\"work\": {\"paths\": [\"/a\"], \"key\": \"x\"}}}",
        "{\"profiles\": {\"work\": {\"paths\": [\"/a\"]}, \"work\": {\"paths\": [\"/b\"]}}}",
        "{\"profiles\": {}, \"other\": 1}",
        "{\"profiles\": {}} {}",
        "{\"profiles\": {",
    }) |text| {
        var p: Parsed = .{};
        defer p.deinit();
        try p.parse(text);
        try testing.expect(std.mem.indexOf(u8, p.problem.?, "expected {\"profiles\": ") != null);
        try testing.expectEqual(@as(usize, 0), p.profiles.len);
    }

    var p: Parsed = .{};
    defer p.deinit();
    try p.parse("{\n\"profiles\": {\n\"work\": 3\n}}");
    try testing.expect(std.mem.startsWith(u8, p.problem.?, "line 3, "));
}

test "bad names and paths are refused, and nothing is added" {
    for ([_][2][]const u8{
        .{ "{\"profiles\": {\"work\": {\"paths\": [\"/a\", \"relative/path\"]}}}", "profile \"work\": entry 2 is not an absolute path" },
        .{ "{\"profiles\": {\"work\": {\"paths\": [\"\"]}}}", "profile \"work\": entry 1 is not an absolute path" },
        .{ "{\"profiles\": {\"work\": {\"paths\": [\"/a\\u0000b\"]}}}", "profile \"work\": entry 1 contains a NUL" },
        .{ "{\"profiles\": {\"ok\": {\"paths\": [\"/a\"]}, \"My Work\": {\"paths\": []}}}", "\"My Work\" cannot be a profile name" },
        .{ "{\"profiles\": {\"\": {\"paths\": [\"/a\"]}}}", "\"\" cannot be a profile name" },
        .{ "{\"profiles\": {\"a\": {\"paths\": []}, \"b\": {\"paths\": []}, \"c\": {\"paths\": []}, \"d\": {\"paths\": []}, \"e\": {\"paths\": []}}}", "too many profiles" },
    }) |case| {
        var p: Parsed = .{};
        defer p.deinit();
        try p.parse(case[0]);
        try testing.expect(std.mem.startsWith(u8, p.problem.?, case[1]));
        try testing.expectEqual(@as(usize, 0), p.profiles.len);
    }
}

test "the profile table has room for max_profiles" {
    var p: Parsed = .{};
    defer p.deinit();
    for ([_][]const u8{ "a", "b", "c", "d" }) |name|
        try testing.expect(try p.profiles.get(p.arena.allocator(), name) != null);
    try testing.expect(try p.profiles.get(p.arena.allocator(), "a") != null);
    try testing.expect(try p.profiles.get(p.arena.allocator(), "e") == null);
}

test "profile names" {
    for ([_][]const u8{ "personal", "work", "a", "side-job_2", "0123456789abcdef" }) |name|
        try testing.expect(validProfile(name));
    for ([_][]const u8{ "", "Work", "my work", "a/b", "..", "0123456789abcdefg", "caf\xc3\xa9", "x\n" }) |name|
        try testing.expect(!validProfile(name));
}
