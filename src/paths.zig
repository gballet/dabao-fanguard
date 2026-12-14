//! The watched paths on macOS. Endpoint Security selects the events it
//! sends by the path of the file they are about, and each event names its
//! file by path, so there the watched files are a list of paths: the ones the
//! user named, and the ones that their files have been renamed, linked or
//! cloned to since. src/macos.c asks this list about every event; the paths
//! in events come from the kernel and are read here, as slices.
//!
//! A path is watched as the kernel spells it (what fcntl(F_GETPATH) returns):
//! absolute, with no symlink in it, compared byte for byte.

const std = @import("std");
const c = @import("fanguard_h");

/// The most paths that can be watched: those named, and those followed.
pub const max_roots = 1024;
/// The longest path that can be watched. Events can carry longer ones.
pub const max_path = 4096;

/// Tells the kernel to send the events about `path`; with `prefix`, also
/// those about every path that starts with it.
pub const Select = *const fn (path: [*c]const u8, prefix: bool) callconv(.c) void;

const Root = struct {
    /// Owned. Without a slash at the end, so the root folder is "".
    path: []u8,
    profile: u5,
    /// A folder covers the files directly inside it; with `recursive`, all
    /// the files below it. Anything else covers itself.
    is_dir: bool,
    /// Not named by the user: where something watched went. Such a path
    /// moves along when its file is renamed again; a named one stays.
    followed: bool,
};

fn bit(profile: u5) u32 {
    return @as(u32, 1) << profile;
}

fn trimSlashes(path: []const u8) []const u8 {
    var end = path.len;
    while (end > 0 and path[end - 1] == '/') end -= 1;
    return path[0..end];
}

/// What is left of `path` below the folder `dir`, if it is inside it.
fn below(dir: []const u8, path: []const u8) ?[]const u8 {
    if (path.len <= dir.len + 1 or path[dir.len] != '/' or !std.mem.startsWith(u8, path, dir))
        return null;
    return path[dir.len + 1 ..];
}

/// `parts` one after the other in `buf`, or null if that is longer than a
/// watched path.
fn concat(buf: *[max_path]u8, parts: []const []const u8) ?[]const u8 {
    var len: usize = 0;
    for (parts) |part| {
        if (part.len > max_path - len) return null;
        @memcpy(buf[len..][0..part.len], part);
        len += part.len;
    }
    return buf[0..len];
}

/// `path` with a NUL after it, for the kernel; the root folder as "/".
fn terminated(buf: *[max_path + 1]u8, path: []const u8) [*c]const u8 {
    if (path.len == 0) return "/";
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return buf;
}

/// Has the kernel send the events about `path`, and about each folder on the
/// way to it: when one of those is renamed, what is watched goes with it.
fn select(path: []const u8, is_dir: bool, tell: Select) void {
    var buf: [max_path + 1]u8 = undefined;
    if (is_dir) tell(terminated(&buf, path), true);
    var end = path.len;
    while (end > 0) {
        tell(terminated(&buf, path[0..end]), false);
        end = std.mem.lastIndexOfScalar(u8, path[0..end], '/') orelse 0;
    }
}

pub const Set = struct {
    gpa: std.mem.Allocator,
    /// Folders cover what is in their subfolders too.
    recursive: bool = false,
    roots: std.ArrayList(Root) = .empty,

    pub fn deinit(self: *Set) void {
        for (self.roots.items) |r| self.gpa.free(r.path);
        self.roots.deinit(self.gpa);
    }

    fn covers(self: *const Set, r: Root, path: []const u8) bool {
        if (!r.is_dir) return std.mem.eql(u8, r.path, path);
        const rest = below(r.path, path) orelse return false;
        return self.recursive or std.mem.indexOfScalar(u8, rest, '/') == null;
    }

    /// Which profiles watch the file at `path`: bit i is set for profile i.
    /// A folder is not a file: ask about the files in it.
    pub fn cover(self: *const Set, path: []const u8) u32 {
        var mask: u32 = 0;
        for (self.roots.items) |r| {
            if (self.covers(r, path)) mask |= bit(r.profile);
        }
        return mask;
    }

    /// Is the folder at `path` one that `profile` watches all the way down,
    /// or inside one?
    fn inWatchedTree(self: *const Set, profile: u5, path: []const u8) bool {
        if (!self.recursive) return false;
        for (self.roots.items) |r| {
            if (r.is_dir and r.profile == profile and
                (std.mem.eql(u8, r.path, path) or below(r.path, path) != null)) return true;
        }
        return false;
    }

    /// Watches `path` for `profile`: the file there, or the files in the
    /// folder there. False if there is no room for it, or it is no path that
    /// can be watched.
    pub fn add(self: *Set, profile: u5, path: []const u8, is_dir: bool, tell: Select) bool {
        return self.put(profile, path, is_dir, false, tell);
    }

    fn put(self: *Set, profile: u5, raw: []const u8, is_dir: bool, followed: bool, tell: Select) bool {
        if (raw.len == 0 or raw[0] != '/') return false;
        const path = trimSlashes(raw);
        if (path.len > max_path) return false;
        for (self.roots.items) |r| {
            if (r.profile == profile and r.is_dir == is_dir and std.mem.eql(u8, r.path, path)) return true;
        }
        if (self.roots.items.len >= max_roots) return false;
        const copy = self.gpa.dupe(u8, path) catch return false;
        self.roots.append(self.gpa, .{ .path = copy, .profile = profile, .is_dir = is_dir, .followed = followed }) catch {
            self.gpa.free(copy);
            return false;
        };
        select(copy, is_dir, tell);
        return true;
    }

    /// What is at `from` is about to be at `to_dir`/`to_name` (or at `to_dir`
    /// itself, if `to_name` is empty): as well, for a hard link, a clone or
    /// an exchange of contents; instead, with `gone`, for a rename. Whatever
    /// is watched at `from` is watched there too from now on, for the same
    /// profiles.
    ///
    /// False if it cannot all be followed, for want of room or because a
    /// path gets too long: the caller must then not let it happen, or a
    /// watched file would be readable at its new place without being asked
    /// about.
    pub fn follow(
        self: *Set,
        from_raw: []const u8,
        from_is_dir: bool,
        to_dir: []const u8,
        to_name: []const u8,
        gone: bool,
        tell: Select,
    ) bool {
        const from = trimSlashes(from_raw);
        var to_buf: [max_path]u8 = undefined;
        const to = concat(&to_buf, if (to_name.len == 0)
            &.{trimSlashes(to_dir)}
        else
            &.{ trimSlashes(to_dir), "/", to_name });

        // The profiles that watch `from` through a folder that holds it.
        var held: u32 = 0;
        for (self.roots.items) |r| {
            if (!r.is_dir) continue;
            const inside = if (from_is_dir) self.recursive and below(r.path, from) != null else self.covers(r, from);
            if (inside) held |= bit(r.profile);
        }

        // What is watched by a path of its own: `from` itself, or, if it is
        // a folder, something below it.
        const n = self.roots.items.len;
        for (0..n) |i| {
            const r = self.roots.items[i];
            const rest: []const u8 = if (std.mem.eql(u8, r.path, from))
                ""
            else if (from_is_dir and below(from, r.path) != null)
                r.path[from.len..]
            else
                continue;
            var new_buf: [max_path]u8 = undefined;
            const new = concat(&new_buf, &.{ to orelse return false, rest }) orelse return false;
            if (gone and r.followed) {
                const copy = self.gpa.dupe(u8, new) catch return false;
                self.gpa.free(r.path);
                self.roots.items[i].path = copy;
                select(copy, r.is_dir, tell);
            } else if (!self.put(r.profile, new, r.is_dir, true, tell)) return false;
        }

        var profile: u5 = 0;
        while (profile < c.FG_MAX_PROFILES) : (profile += 1) {
            if (held & bit(profile) == 0) continue;
            const t = to orelse return false;
            const already = if (from_is_dir) self.inWatchedTree(profile, t) else self.cover(t) & bit(profile) != 0;
            if (!already and !self.put(profile, t, from_is_dir, true, tell)) return false;
        }
        return true;
    }
};

// ------------------------------------------------------------ C exports

var watched: Set = .{ .gpa = std.heap.c_allocator };

fn slice(s: c.struct_fg_str) []const u8 {
    if (s.len == 0) return &.{};
    return s.ptr[0..s.len];
}

export fn fg_paths_init(recursive: bool) void {
    watched.recursive = recursive;
}

export fn fg_paths_add(profile: u32, path: c.struct_fg_str, is_dir: bool, tell: c.fg_select_fn) bool {
    if (profile >= c.FG_MAX_PROFILES) return false;
    return watched.add(@intCast(profile), slice(path), is_dir, tell.?);
}

export fn fg_paths_cover(path: c.struct_fg_str) u32 {
    return watched.cover(slice(path));
}

export fn fg_paths_follow(
    from: c.struct_fg_str,
    from_is_dir: bool,
    to_dir: c.struct_fg_str,
    to_name: c.struct_fg_str,
    gone: bool,
    tell: c.fg_select_fn,
) bool {
    return watched.follow(slice(from), from_is_dir, slice(to_dir), slice(to_name), gone, tell.?);
}

// Each export must match its declaration in fanguard.h exactly.
comptime {
    for (.{
        .{ fg_paths_init, c.fg_paths_init },
        .{ fg_paths_add, c.fg_paths_add },
        .{ fg_paths_cover, c.fg_paths_cover },
        .{ fg_paths_follow, c.fg_paths_follow },
    }) |pair| {
        if (@TypeOf(pair[0]) != @TypeOf(pair[1]))
            @compileError("export does not match fanguard.h: " ++ @typeName(@TypeOf(pair[0])));
    }
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

/// What the kernel was told to select, as "L path" or "P path" lines.
var told: std.ArrayList(u8) = .empty;

fn tellTest(path: [*c]const u8, prefix: bool) callconv(.c) void {
    told.appendSlice(testing.allocator, if (prefix) "P " else "L ") catch @panic("out of memory");
    told.appendSlice(testing.allocator, std.mem.span(path)) catch @panic("out of memory");
    told.append(testing.allocator, '\n') catch @panic("out of memory");
}

fn testSet(recursive: bool) Set {
    told.clearRetainingCapacity();
    return .{ .gpa = testing.allocator, .recursive = recursive };
}

fn done(set: *Set) void {
    set.deinit();
    told.deinit(testing.allocator);
    told = .empty;
}

test "a file is watched by its own path only" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(0, "/Users/me/.netrc", false, tellTest));
    try testing.expectEqual(@as(u32, 1), set.cover("/Users/me/.netrc"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.netrc2"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.netrc/x"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me"));
    try testing.expectEqual(@as(u32, 0), set.cover(""));
}

test "a folder covers the files directly inside it, and with recursive all below" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(1, "/Users/me/.ssh/", true, tellTest));
    try testing.expectEqual(@as(u32, 2), set.cover("/Users/me/.ssh/id_ed25519"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh/keys/id"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh/"));
    // The kernel's prefix match takes this one in; the list does not.
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh2/id"));
    set.recursive = true;
    try testing.expectEqual(@as(u32, 2), set.cover("/Users/me/.ssh/keys/id"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh2/keys/id"));
}

test "the kernel is told about a path and every folder on the way to it" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(0, "/Users/me/.ssh", true, tellTest));
    try testing.expectEqualStrings("P /Users/me/.ssh\nL /Users/me/.ssh\nL /Users/me\nL /Users\n", told.items);
    told.clearRetainingCapacity();
    try testing.expect(set.add(0, "/f", false, tellTest));
    try testing.expectEqualStrings("L /f\n", told.items);
    // Named twice: watched once, and nothing more to tell.
    told.clearRetainingCapacity();
    try testing.expect(set.add(0, "/f", false, tellTest));
    try testing.expectEqualStrings("", told.items);
    try testing.expectEqual(@as(usize, 2), set.roots.items.len);
}

test "the root folder can be watched" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(0, "/", true, tellTest));
    try testing.expectEqualStrings("P /\n", told.items);
    try testing.expectEqual(@as(u32, 1), set.cover("/etc"));
    try testing.expectEqual(@as(u32, 0), set.cover("/etc/passwd"));
}

test "what is no absolute path, or too long a one, is not watched" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(!set.add(0, "", false, tellTest));
    try testing.expect(!set.add(0, "relative/path", false, tellTest));
    const long = "/" ++ "x" ** max_path;
    try testing.expect(!set.add(0, long, false, tellTest));
    try testing.expect(set.add(0, long[0..max_path], false, tellTest));
}

test "a file that is two profiles' is watched for both" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(0, "/w", true, tellTest));
    try testing.expect(set.add(2, "/w/key", false, tellTest));
    try testing.expectEqual(@as(u32, 0b101), set.cover("/w/key"));
    try testing.expectEqual(@as(u32, 0b001), set.cover("/w/other"));
}

test "a named file stays watched where it is renamed to, and at its old path" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(0, "/h/.netrc", false, tellTest));
    told.clearRetainingCapacity();
    try testing.expect(set.follow("/h/.netrc", false, "/tmp", "x", true, tellTest));
    try testing.expectEqualStrings("L /tmp/x\nL /tmp\n", told.items);
    try testing.expectEqual(@as(u32, 1), set.cover("/tmp/x"));
    // Whatever is written to the name that the user gave is watched too.
    try testing.expectEqual(@as(u32, 1), set.cover("/h/.netrc"));

    // Where it went moves along with it, instead of piling up.
    try testing.expect(set.follow("/tmp/x", false, "/var", "y", true, tellTest));
    try testing.expectEqual(@as(u32, 1), set.cover("/var/y"));
    try testing.expectEqual(@as(u32, 0), set.cover("/tmp/x"));
    try testing.expectEqual(@as(usize, 2), set.roots.items.len);
}

test "a hard link to a file in a watched folder is watched; the file stays so" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(1, "/h/.ssh", true, tellTest));
    try testing.expect(set.follow("/h/.ssh/id", false, "/tmp", "link", false, tellTest));
    try testing.expectEqual(@as(u32, 2), set.cover("/tmp/link"));
    try testing.expectEqual(@as(u32, 2), set.cover("/h/.ssh/id"));
    // A second link to that one, and both names stay watched.
    try testing.expect(set.follow("/tmp/link", false, "/tmp", "again", false, tellTest));
    try testing.expectEqual(@as(u32, 2), set.cover("/tmp/link"));
    try testing.expectEqual(@as(u32, 2), set.cover("/tmp/again"));
}

test "a rename inside a watched folder, or into one, adds nothing" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(0, "/h/.ssh", true, tellTest));
    try testing.expect(set.follow("/h/.ssh/id.tmp", false, "/h/.ssh", "id", true, tellTest));
    try testing.expect(set.follow("/tmp/new", false, "/h/.ssh", "id", true, tellTest));
    try testing.expectEqual(@as(usize, 1), set.roots.items.len);
    try testing.expectEqual(@as(u32, 0), set.cover("/tmp/new"));
}

test "renaming a folder on the way to a watched path takes the watch along" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(0, "/h/.config/gh/hosts.yml", false, tellTest));
    try testing.expect(set.add(1, "/h/.config/keys", true, tellTest));
    try testing.expect(set.follow("/h/.config", true, "/h", ".c", true, tellTest));
    try testing.expectEqual(@as(u32, 1), set.cover("/h/.c/gh/hosts.yml"));
    try testing.expectEqual(@as(u32, 2), set.cover("/h/.c/keys/a"));
    // The watched folder itself, and onto a name that exists.
    try testing.expect(set.follow("/h/.c/keys", true, "/tmp/k", "", true, tellTest));
    try testing.expectEqual(@as(u32, 2), set.cover("/tmp/k/a"));
    try testing.expectEqual(@as(u32, 0), set.cover("/tmp/k/sub/a"));
}

test "a subfolder is followed out of a folder watched all the way down, only" {
    var set = testSet(true);
    defer done(&set);
    try testing.expect(set.add(0, "/h/w", true, tellTest));
    try testing.expect(set.follow("/h/w/sub", true, "/tmp", "sub", true, tellTest));
    try testing.expectEqual(@as(u32, 1), set.cover("/tmp/sub/deep/file"));
    // Moved about inside the watched folder: already covered.
    const n = set.roots.items.len;
    try testing.expect(set.follow("/h/w/a", true, "/h/w/b", "a", true, tellTest));
    try testing.expectEqual(n, set.roots.items.len);

    var flat = testSet(false);
    defer flat.deinit();
    try testing.expect(flat.add(0, "/h/w", true, tellTest));
    try testing.expect(flat.follow("/h/w/sub", true, "/tmp", "sub", true, tellTest));
    try testing.expectEqual(@as(u32, 0), flat.cover("/tmp/sub/file"));
    try testing.expectEqual(@as(usize, 1), flat.roots.items.len);
}

test "what has nothing to do with a watched path is not followed" {
    var set = testSet(true);
    defer done(&set);
    try testing.expect(set.add(0, "/h/.ssh", true, tellTest));
    try testing.expect(set.follow("/h/.ssh2/id", false, "/tmp", "id", true, tellTest));
    try testing.expect(set.follow("/h/.ss", true, "/tmp", "d", true, tellTest));
    // Too long to be followed, but nothing watched is involved.
    try testing.expect(set.follow("/h/other", false, "/" ++ "x" ** max_path, "y", true, tellTest));
    try testing.expectEqual(@as(usize, 1), set.roots.items.len);
}

test "a move that cannot be followed is reported, so that it can be refused" {
    var set = testSet(false);
    defer done(&set);
    try testing.expect(set.add(0, "/h/.ssh", true, tellTest));
    try testing.expect(set.add(0, "/h/.netrc", false, tellTest));
    const long = "/" ++ "x" ** max_path;
    try testing.expect(!set.follow("/h/.ssh/id", false, long, "id", false, tellTest));
    try testing.expect(!set.follow("/h/.netrc", false, long, "", true, tellTest));
    try testing.expect(!set.follow("/h", true, long, "", true, tellTest));

    var name: [32]u8 = undefined;
    var i: usize = 0;
    while (set.roots.items.len < max_roots) : (i += 1) {
        const to = try std.fmt.bufPrint(&name, "l{d}", .{i});
        try testing.expect(set.follow("/h/.ssh/id", false, "/tmp", to, false, tellTest));
    }
    try testing.expect(!set.follow("/h/.ssh/id", false, "/tmp", "one-too-many", false, tellTest));
    try testing.expectEqual(@as(u32, 0), set.cover("/tmp/one-too-many"));
    // Still fine where no room is needed.
    try testing.expect(set.follow("/h/.ssh/a", false, "/h/.ssh", "b", true, tellTest));
}
