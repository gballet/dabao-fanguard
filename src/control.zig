//! Profile names, and the commands the daemon accepts on its control socket.
//! Any local user can connect to that socket, so a command line is parsed
//! here, on a slice, before daemon.c acts on it.
//!
//!   status          which profile is active?
//!   switch NAME     activate profile NAME, or none for "none"

const std = @import("std");
const c = @import("fanguard_h");

pub const no_profile = c.FG_NO_PROFILE;

/// A profile name: 1 to 16 of a-z, 0-9, '-' and '_'; "none" is taken.
pub fn validProfile(name: []const u8) bool {
    if (name.len == 0 or name.len > c.FG_PROFILE_MAX) return false;
    for (name) |ch| switch (ch) {
        'a'...'z', '0'...'9', '-', '_' => {},
        else => return false,
    };
    return !std.mem.eql(u8, name, no_profile);
}

pub const Command = union(enum) {
    status,
    /// A valid profile name, or "none".
    @"switch": []const u8,
};

pub fn parse(line: []const u8) ?Command {
    var words = std.mem.tokenizeAny(u8, line, " \r\n");
    const verb = words.next() orelse return null;
    const arg = words.next();
    if (words.next() != null) return null;
    if (std.mem.eql(u8, verb, "status")) return if (arg == null) .status else null;
    if (std.mem.eql(u8, verb, "switch")) {
        const name = arg orelse return null;
        if (!validProfile(name) and !std.mem.eql(u8, name, no_profile)) return null;
        return .{ .@"switch" = name };
    }
    return null;
}

// ------------------------------------------------------------ C exports

fn slice(s: c.struct_fg_str) []const u8 {
    if (s.len == 0) return &.{};
    return s.ptr[0..s.len];
}

export fn fg_valid_profile(name: c.struct_fg_str) bool {
    return validProfile(slice(name));
}

export fn fg_parse_control(line: c.struct_fg_str, profile: [*c]c.struct_fg_str) c.enum_fg_control {
    switch (parse(slice(line)) orelse return c.FG_CONTROL_INVALID) {
        .status => return c.FG_CONTROL_STATUS,
        .@"switch" => |name| {
            profile.* = .{ .ptr = name.ptr, .len = name.len };
            return c.FG_CONTROL_SWITCH;
        },
    }
}

comptime {
    for (.{
        .{ fg_valid_profile, c.fg_valid_profile },
        .{ fg_parse_control, c.fg_parse_control },
    }) |pair| {
        if (@TypeOf(pair[0]) != @TypeOf(pair[1]))
            @compileError("export does not match fanguard.h: " ++ @typeName(@TypeOf(pair[0])));
    }
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

test "profile names" {
    for ([_][]const u8{ "personal", "work", "a", "side-job_2", "0123456789abcdef" }) |name|
        try testing.expect(validProfile(name));
    for ([_][]const u8{ "", "none", "Work", "my work", "a/b", "..", "0123456789abcdefg", "caf\xc3\xa9", "x\n" }) |name|
        try testing.expect(!validProfile(name));
}

test "control commands" {
    try testing.expectEqual(Command.status, parse("status\n").?);
    try testing.expectEqualStrings("work", parse("switch work\n").?.@"switch");
    try testing.expectEqualStrings("none", parse("  switch   none\r\n").?.@"switch");
    for ([_][]const u8{
        "",
        "\n",
        "status now",
        "switch",
        "switch Work",
        "switch work now",
        "switch ../../etc",
        "reboot",
        "switch \x00",
    }) |line|
        try testing.expectEqual(@as(?Command, null), parse(line));
}
