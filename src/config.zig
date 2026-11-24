//! The configuration file: the paths fanguard protects, as a JSON array of
//! strings, e.g.
//!
//!   ["/home/me/.ssh", "/home/me/.config/gh/hosts.yml"]
//!
//! Each entry is an absolute path and means what a PATH on the command line
//! means: a file, or a folder and the files directly inside it.

const std = @import("std");

/// Larger files are refused.
pub const max_size = 1 << 20;

/// Appends the paths listed in `text` to `paths`, as NUL-terminated copies
/// that are never freed. Returns null, or what is wrong with the file (`msg`
/// holds the text); nothing is appended then.
pub fn parse(
    gpa: std.mem.Allocator,
    text: []const u8,
    paths: *std.ArrayList([*:0]const u8),
    msg: []u8,
) std.mem.Allocator.Error!?[]const u8 {
    var scanner = std.json.Scanner.initCompleteInput(gpa, text);
    defer scanner.deinit();
    var where: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&where);
    const parsed = std.json.parseFromTokenSource([]const []const u8, gpa, &scanner, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return problem(
            msg,
            "line {d}, column {d}: expected a JSON array of strings, like [\"/home/me/.ssh\"]",
            .{ where.getLine(), where.getColumn() },
        ),
    };
    defer parsed.deinit();

    for (parsed.value, 1..) |path, n| {
        if (path.len == 0 or path[0] != '/')
            return problem(msg, "entry {d} is not an absolute path: \"{s}\"", .{ n, path });
        if (std.mem.indexOfScalar(u8, path, 0) != null)
            return problem(msg, "entry {d} contains a NUL character", .{n});
    }
    try paths.ensureUnusedCapacity(gpa, parsed.value.len);
    for (parsed.value) |path|
        paths.appendAssumeCapacity(try gpa.dupeZ(u8, path));
    return null;
}

fn problem(msg: []u8, comptime fmt: []const u8, args: anytype) []const u8 {
    // A message cut short is still better than none.
    return std.fmt.bufPrint(msg, fmt, args) catch msg;
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

const Parsed = struct {
    paths: std.ArrayList([*:0]const u8) = .empty,
    msg: [256]u8 = undefined,
    problem: ?[]const u8 = null,

    fn deinit(self: *Parsed) void {
        for (self.paths.items) |p| testing.allocator.free(std.mem.span(p));
        self.paths.deinit(testing.allocator);
    }
};

fn parseTest(p: *Parsed, text: []const u8) !void {
    p.problem = try parse(testing.allocator, text, &p.paths, &p.msg);
}

test "an array of absolute paths, appended after what is there" {
    var p: Parsed = .{};
    defer p.deinit();
    try p.paths.append(testing.allocator, try testing.allocator.dupeZ(u8, "/first"));
    try parseTest(&p, "[\n  \"/home/me/.ssh\",\n  \"/etc/with \\\"quote\\\" and \\u00e9\"\n]\n");
    try testing.expectEqual(@as(?[]const u8, null), p.problem);
    try testing.expectEqual(@as(usize, 3), p.paths.items.len);
    try testing.expectEqualStrings("/home/me/.ssh", std.mem.span(p.paths.items[1]));
    try testing.expectEqualStrings("/etc/with \"quote\" and \xc3\xa9", std.mem.span(p.paths.items[2]));
}

test "an empty array lists nothing" {
    var p: Parsed = .{};
    defer p.deinit();
    try parseTest(&p, " [ ] ");
    try testing.expectEqual(@as(?[]const u8, null), p.problem);
    try testing.expectEqual(@as(usize, 0), p.paths.items.len);
}

test "anything but an array of strings is refused, with its position" {
    for ([_][]const u8{
        "",
        "\"/home/me/.ssh\"",
        "{\"paths\": [\"/a\"]}",
        "[\"/a\", 3]",
        "[\"/a\", [\"/b\"]]",
        "[\"/a\",]",
        "[\"/a\"] [\"/b\"]",
        "[\"/a\"",
        "# comment\n[\"/a\"]",
    }) |text| {
        var p: Parsed = .{};
        defer p.deinit();
        try parseTest(&p, text);
        try testing.expect(std.mem.indexOf(u8, p.problem.?, "expected a JSON array of strings") != null);
        try testing.expectEqual(@as(usize, 0), p.paths.items.len);
    }

    var p: Parsed = .{};
    defer p.deinit();
    try parseTest(&p, "[\n  \"/a\",\n  3\n]");
    try testing.expect(std.mem.startsWith(u8, p.problem.?, "line 3, "));
}

test "entries that are not absolute paths are refused, and nothing is added" {
    for ([_][]const u8{
        "[\"/a\", \"relative/path\"]",
        "[\"/a\", \"\"]",
        "[\"/a\", \"~/.ssh\"]",
        "[\"/a\", \"/b\\u0000c\"]",
    }) |text| {
        var p: Parsed = .{};
        defer p.deinit();
        try parseTest(&p, text);
        try testing.expect(std.mem.startsWith(u8, p.problem.?, "entry 2 "));
        try testing.expectEqual(@as(usize, 0), p.paths.items.len);
    }
}
