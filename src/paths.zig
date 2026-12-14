//! The watched files on macOS. Endpoint Security names the file of an event
//! by its path, and by its device and inode number. Neither is enough alone:
//! a file that does not exist yet has no number, and not every way for a file
//! to change its path is reported (renamex_np() with RENAME_SWAP is not). So
//! a file is watched if it is at a watched path, or is a file that was noted:
//!
//! - the paths are the ones the user named, and the ones that what was there
//!   has been renamed or linked to since;
//! - a file is noted when it is seen at a watched path, and is watched from
//!   then on wherever it turns up.
//!
//! src/macos.c asks about the file of every event; the paths in events come
//! from the kernel and are read here, as slices.
//!
//! A path is watched as the kernel spells it (what fcntl(F_GETPATH) returns):
//! absolute, with no symlink in it, compared byte for byte.

const std = @import("std");
const c = @import("fanguard_h");

/// The most paths that can be watched: those named, and those followed.
pub const max_roots = 1024;
/// The longest path that can be watched. Events can carry longer ones.
pub const max_path = 4096;

/// A file, as the kernel tells files apart: st_dev and st_ino.
pub const File = struct { dev: u64, ino: u64 };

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

pub const Set = struct {
    gpa: std.mem.Allocator,
    /// Folders cover what is in their subfolders too.
    recursive: bool = false,
    roots: std.ArrayList(Root) = .empty,
    /// The files that were noted, and the profiles that watch each: bit i
    /// for profile i.
    files: std.AutoHashMapUnmanaged(File, u32) = .empty,
    /// The devices that those files are on.
    devices: std.ArrayList(u64) = .empty,

    pub fn deinit(self: *Set) void {
        for (self.roots.items) |r| self.gpa.free(r.path);
        self.roots.deinit(self.gpa);
        self.files.deinit(self.gpa);
        self.devices.deinit(self.gpa);
    }

    fn covers(self: *const Set, r: Root, path: []const u8) bool {
        if (!r.is_dir) return std.mem.eql(u8, r.path, path);
        const rest = below(r.path, path) orelse return false;
        return self.recursive or std.mem.indexOfScalar(u8, rest, '/') == null;
    }

    /// Which profiles watch the path `path`, whatever file is there: bit i
    /// is set for profile i. A folder is not a file: ask about the files in
    /// it.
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
    pub fn add(self: *Set, profile: u5, path: []const u8, is_dir: bool) bool {
        return self.put(profile, path, is_dir, false);
    }

    fn put(self: *Set, profile: u5, raw: []const u8, is_dir: bool, followed: bool) bool {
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
        return true;
    }

    /// From now on `file` is watched for `profiles` (bit i: profile i),
    /// whatever its path. False if there is no memory to note it.
    pub fn note(self: *Set, file: File, profiles: u32) bool {
        if (profiles == 0) return true;
        if (self.files.getPtr(file)) |known| {
            known.* |= profiles;
            return true;
        }
        if (!self.onDevice(file.dev)) self.devices.append(self.gpa, file.dev) catch return false;
        self.files.put(self.gpa, file, profiles) catch return false;
        return true;
    }

    /// Which profiles watch `file`, which is at `path` now: those that watch
    /// the path, and those that the file was noted for. A file at a watched
    /// path is noted, so that it stays watched when it leaves it unseen.
    /// Null if there is no memory for that: the caller must then keep the
    /// file shut.
    pub fn watching(self: *Set, path: []const u8, file: File) ?u32 {
        if (!self.note(file, self.cover(path))) return null;
        return self.files.get(file) orelse 0;
    }

    /// Is a noted file on the device `dev`?
    pub fn onDevice(self: *const Set, dev: u64) bool {
        return std.mem.indexOfScalar(u64, self.devices.items, dev) != null;
    }

    /// What is at `from` is about to be at `to_dir`/`to_name` (or at `to_dir`
    /// itself, if `to_name` is empty): as well, for a hard link or the clone
    /// of a folder; instead, with `gone`, for a rename. It is the file
    /// `file`, or a folder if that is null. Whatever is watched at `from` is
    /// watched there too from now on, for the same profiles; and a file is
    /// noted for the profiles that watch either path.
    ///
    /// False if it cannot all be followed, for want of room or because a
    /// path gets too long: the caller must then not let it happen, or a
    /// watched file would be readable at its new place without being asked
    /// about.
    pub fn follow(
        self: *Set,
        from_raw: []const u8,
        file: ?File,
        to_dir: []const u8,
        to_name: []const u8,
        gone: bool,
    ) bool {
        const from = trimSlashes(from_raw);
        const from_is_dir = file == null;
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
            } else if (!self.put(r.profile, new, r.is_dir, true)) return false;
        }

        var profile: u5 = 0;
        while (profile < c.FG_MAX_PROFILES) : (profile += 1) {
            if (held & bit(profile) == 0) continue;
            const t = to orelse return false;
            const already = if (from_is_dir) self.inWatchedTree(profile, t) else self.cover(t) & bit(profile) != 0;
            if (!already and !self.put(profile, t, from_is_dir, true)) return false;
        }

        if (file) |f| {
            var profiles = self.cover(from);
            if (to) |t| profiles |= self.cover(t);
            if (!self.note(f, profiles)) return false;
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

export fn fg_paths_add(profile: u32, path: c.struct_fg_str, is_dir: bool) bool {
    if (profile >= c.FG_MAX_PROFILES) return false;
    return watched.add(@intCast(profile), slice(path), is_dir);
}

export fn fg_paths_note(dev: u64, ino: u64, profiles: u32) bool {
    return watched.note(.{ .dev = dev, .ino = ino }, profiles);
}

export fn fg_paths_watching(path: c.struct_fg_str, dev: u64, ino: u64, profiles: [*c]u32) bool {
    profiles.* = watched.watching(slice(path), .{ .dev = dev, .ino = ino }) orelse return false;
    return true;
}

export fn fg_paths_on_device(dev: u64) bool {
    return watched.onDevice(dev);
}

export fn fg_paths_follow(
    from: c.struct_fg_str,
    from_is_dir: bool,
    dev: u64,
    ino: u64,
    to_dir: c.struct_fg_str,
    to_name: c.struct_fg_str,
    gone: bool,
) bool {
    const file: ?File = if (from_is_dir) null else .{ .dev = dev, .ino = ino };
    return watched.follow(slice(from), file, slice(to_dir), slice(to_name), gone);
}

// Each export must match its declaration in fanguard.h exactly.
comptime {
    for (.{
        .{ fg_paths_init, c.fg_paths_init },
        .{ fg_paths_add, c.fg_paths_add },
        .{ fg_paths_note, c.fg_paths_note },
        .{ fg_paths_watching, c.fg_paths_watching },
        .{ fg_paths_on_device, c.fg_paths_on_device },
        .{ fg_paths_follow, c.fg_paths_follow },
    }) |pair| {
        if (@TypeOf(pair[0]) != @TypeOf(pair[1]))
            @compileError("export does not match fanguard.h: " ++ @typeName(@TypeOf(pair[0])));
    }
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

fn testSet(recursive: bool) Set {
    return .{ .gpa = testing.allocator, .recursive = recursive };
}

fn inode(ino: u64) File {
    return .{ .dev = 1, .ino = ino };
}

test "a file is watched by its own path only" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/Users/me/.netrc", false));
    try testing.expectEqual(@as(u32, 1), set.cover("/Users/me/.netrc"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.netrc2"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.netrc/x"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me"));
    try testing.expectEqual(@as(u32, 0), set.cover(""));
}

test "a folder covers the files directly inside it, and with recursive all below" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(1, "/Users/me/.ssh/", true));
    try testing.expectEqual(@as(u32, 2), set.cover("/Users/me/.ssh/id_ed25519"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh/keys/id"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh/"));
    // A name that only starts like the folder's.
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh2/id"));
    set.recursive = true;
    try testing.expectEqual(@as(u32, 2), set.cover("/Users/me/.ssh/keys/id"));
    try testing.expectEqual(@as(u32, 0), set.cover("/Users/me/.ssh2/keys/id"));
}

test "a path named twice is watched once" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/f", false));
    try testing.expect(set.add(0, "/f", false));
    try testing.expectEqual(@as(usize, 1), set.roots.items.len);
}

test "the root folder can be watched" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/", true));
    try testing.expectEqual(@as(u32, 1), set.cover("/etc"));
    try testing.expectEqual(@as(u32, 0), set.cover("/etc/passwd"));
}

test "what is no absolute path, or too long a one, is not watched" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(!set.add(0, "", false));
    try testing.expect(!set.add(0, "relative/path", false));
    const long = "/" ++ "x" ** max_path;
    try testing.expect(!set.add(0, long, false));
    try testing.expect(set.add(0, long[0..max_path], false));
}

test "a file that is two profiles' is watched for both" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/w", true));
    try testing.expect(set.add(2, "/w/key", false));
    try testing.expectEqual(@as(u32, 0b101), set.cover("/w/key"));
    try testing.expectEqual(@as(u32, 0b001), set.cover("/w/other"));
}

test "a named file stays watched where it is renamed to, and at its old path" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/h/.netrc", false));
    try testing.expect(set.follow("/h/.netrc", inode(1), "/tmp", "x", true));
    try testing.expectEqual(@as(u32, 1), set.cover("/tmp/x"));
    // Whatever is written to the name that the user gave is watched too.
    try testing.expectEqual(@as(u32, 1), set.cover("/h/.netrc"));

    // Where it went moves along with it, instead of piling up.
    try testing.expect(set.follow("/tmp/x", inode(1), "/var", "y", true));
    try testing.expectEqual(@as(u32, 1), set.cover("/var/y"));
    try testing.expectEqual(@as(u32, 0), set.cover("/tmp/x"));
    try testing.expectEqual(@as(usize, 2), set.roots.items.len);
}

test "a hard link to a file in a watched folder is watched; the file stays so" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(1, "/h/.ssh", true));
    try testing.expect(set.follow("/h/.ssh/id", inode(1), "/tmp", "link", false));
    try testing.expectEqual(@as(u32, 2), set.cover("/tmp/link"));
    try testing.expectEqual(@as(u32, 2), set.cover("/h/.ssh/id"));
    // A second link to that one, and both names stay watched.
    try testing.expect(set.follow("/tmp/link", inode(1), "/tmp", "again", false));
    try testing.expectEqual(@as(u32, 2), set.cover("/tmp/link"));
    try testing.expectEqual(@as(u32, 2), set.cover("/tmp/again"));
}

test "a rename inside a watched folder, or into one, adds nothing" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/h/.ssh", true));
    try testing.expect(set.follow("/h/.ssh/id.tmp", inode(1), "/h/.ssh", "id", true));
    try testing.expect(set.follow("/tmp/new", inode(1), "/h/.ssh", "id", true));
    try testing.expectEqual(@as(usize, 1), set.roots.items.len);
    try testing.expectEqual(@as(u32, 0), set.cover("/tmp/new"));
}

test "renaming a folder on the way to a watched path takes the watch along" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/h/.config/gh/hosts.yml", false));
    try testing.expect(set.add(1, "/h/.config/keys", true));
    try testing.expect(set.follow("/h/.config", null, "/h", ".c", true));
    try testing.expectEqual(@as(u32, 1), set.cover("/h/.c/gh/hosts.yml"));
    try testing.expectEqual(@as(u32, 2), set.cover("/h/.c/keys/a"));
    // The watched folder itself, and onto a name that exists.
    try testing.expect(set.follow("/h/.c/keys", null, "/tmp/k", "", true));
    try testing.expectEqual(@as(u32, 2), set.cover("/tmp/k/a"));
    try testing.expectEqual(@as(u32, 0), set.cover("/tmp/k/sub/a"));
}

test "a subfolder is followed out of a folder watched all the way down, only" {
    var set = testSet(true);
    defer set.deinit();
    try testing.expect(set.add(0, "/h/w", true));
    try testing.expect(set.follow("/h/w/sub", null, "/tmp", "sub", true));
    try testing.expectEqual(@as(u32, 1), set.cover("/tmp/sub/deep/file"));
    // Moved about inside the watched folder: already covered.
    const n = set.roots.items.len;
    try testing.expect(set.follow("/h/w/a", null, "/h/w/b", "a", true));
    try testing.expectEqual(n, set.roots.items.len);

    var flat = testSet(false);
    defer flat.deinit();
    try testing.expect(flat.add(0, "/h/w", true));
    try testing.expect(flat.follow("/h/w/sub", null, "/tmp", "sub", true));
    try testing.expectEqual(@as(u32, 0), flat.cover("/tmp/sub/file"));
    try testing.expectEqual(@as(usize, 1), flat.roots.items.len);
}

test "what has nothing to do with a watched path is not followed" {
    var set = testSet(true);
    defer set.deinit();
    try testing.expect(set.add(0, "/h/.ssh", true));
    try testing.expect(set.follow("/h/.ssh2/id", inode(1), "/tmp", "id", true));
    try testing.expect(set.follow("/h/.ss", null, "/tmp", "d", true));
    // Too long to be followed, but nothing watched is involved.
    try testing.expect(set.follow("/h/other", inode(1), "/" ++ "x" ** max_path, "y", true));
    try testing.expectEqual(@as(usize, 1), set.roots.items.len);
}

test "a move that cannot be followed is reported, so that it can be refused" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/h/.ssh", true));
    try testing.expect(set.add(0, "/h/.netrc", false));
    const long = "/" ++ "x" ** max_path;
    try testing.expect(!set.follow("/h/.ssh/id", inode(1), long, "id", false));
    try testing.expect(!set.follow("/h/.netrc", inode(1), long, "", true));
    try testing.expect(!set.follow("/h", null, long, "", true));

    var name: [32]u8 = undefined;
    var i: usize = 0;
    while (set.roots.items.len < max_roots) : (i += 1) {
        const to = try std.fmt.bufPrint(&name, "l{d}", .{i});
        try testing.expect(set.follow("/h/.ssh/id", inode(1), "/tmp", to, false));
    }
    try testing.expect(!set.follow("/h/.ssh/id", inode(1), "/tmp", "one-too-many", false));
    try testing.expectEqual(@as(u32, 0), set.cover("/tmp/one-too-many"));
    // Still fine where no room is needed.
    try testing.expect(set.follow("/h/.ssh/a", inode(1), "/h/.ssh", "b", true));
}

test "a file seen at a watched path is watched wherever it turns up" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/h/key", false));
    try testing.expectEqual(@as(?u32, 0), set.watching("/h/mine", inode(2)));
    try testing.expectEqual(@as(?u32, 1), set.watching("/h/key", inode(1)));
    // The two swap names, which no event reports.
    try testing.expectEqual(@as(?u32, 1), set.watching("/h/mine", inode(1)));
    try testing.expectEqual(@as(?u32, 1), set.watching("/h/key", inode(2)));
    // And back: by now both have been at the watched path.
    try testing.expectEqual(@as(?u32, 1), set.watching("/h/mine", inode(2)));
    // The same number on another device is another file.
    try testing.expectEqual(@as(?u32, 0), set.watching("/h/mine", .{ .dev = 2, .ino = 1 }));
}

test "a noted file is watched for every profile that has watched it" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(0, "/a", true));
    try testing.expect(set.add(3, "/b", true));
    try testing.expectEqual(@as(?u32, 0b0001), set.watching("/a/f", inode(1)));
    try testing.expectEqual(@as(?u32, 0b1001), set.watching("/b/f", inode(1)));
    try testing.expectEqual(@as(?u32, 0b1001), set.watching("/tmp/f", inode(1)));
    try testing.expect(set.onDevice(1));
    // A file that nobody watches is not kept, nor is its device.
    try testing.expectEqual(@as(?u32, 0), set.watching("/tmp/g", .{ .dev = 2, .ino = 5 }));
    try testing.expect(!set.onDevice(2));
    try testing.expectEqual(@as(u32, 1), set.files.count());
}

test "a file renamed or linked into a watched folder is noted before it gets there" {
    var set = testSet(false);
    defer set.deinit();
    try testing.expect(set.add(1, "/h/.ssh", true));
    try testing.expect(set.follow("/tmp/new", inode(1), "/h/.ssh", "id", true));
    try testing.expect(set.follow("/tmp/other", inode(2), "/h/.ssh", "link", false));
    // Swapped out again, unseen.
    try testing.expectEqual(@as(?u32, 2), set.watching("/tmp/a", inode(1)));
    try testing.expectEqual(@as(?u32, 2), set.watching("/tmp/other", inode(2)));
    // What was never at a watched path is not noted, nor is a folder.
    try testing.expect(set.follow("/tmp/x", inode(3), "/tmp", "y", true));
    try testing.expectEqual(@as(?u32, 0), set.watching("/tmp/y", inode(3)));
    try testing.expect(set.follow("/tmp/d", null, "/h/.ssh", "d", true));
    try testing.expectEqual(@as(u32, 2), set.files.count());
}

test "a file that cannot be noted is reported, so that it can be kept shut" {
    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    var set: Set = .{ .gpa = failing.allocator() };
    defer set.deinit();
    try testing.expect(set.add(0, "/h/.ssh", true));
    failing.fail_index = failing.alloc_index;
    try testing.expectEqual(@as(?u32, null), set.watching("/h/.ssh/id", inode(1)));
    try testing.expect(!set.follow("/tmp/new", inode(2), "/h/.ssh", "id", true));
    try testing.expect(!set.note(inode(3), 1));
    // Nothing to note: nothing that can fail.
    try testing.expectEqual(@as(?u32, 0), set.watching("/tmp/other", inode(4)));
}
