//! Parsing and formatting of the strings fanguard gets from outside: /proc,
//! readlink(), the kernel's event records. Everything works on slices, so an
//! overlong or unterminated input ends in a clean error or a bounds-check
//! panic, never in a write past a buffer. daemon.c calls the `fg_*` exports
//! declared in fanguard.h.

const std = @import("std");
const c = @import("fanguard_h");

const hex_upper = "0123456789ABCDEF";
const hex_lower = "0123456789abcdef";

fn needsEscape(b: u8) bool {
    return b < 0x20 or b == 0x7f or b == '%';
}

/// Percent-encodes control characters and '%', so every request field stays
/// on one line and the request has exactly one byte representation to sign.
/// Stops before an escape that would not fit; returns the bytes written.
pub fn escape(in: []const u8, out: []u8) usize {
    var o: usize = 0;
    for (in) |b| {
        if (needsEscape(b)) {
            if (out.len - o < 3) break;
            out[o..][0..3].* = .{ '%', hex_upper[b >> 4], hex_upper[b & 0xf] };
            o += 3;
        } else {
            if (out.len - o < 1) break;
            out[o] = b;
            o += 1;
        }
    }
    return o;
}

fn writeEscaped(w: *std.Io.Writer, in: []const u8) std.Io.Writer.Error!void {
    for (in) |b| {
        if (needsEscape(b))
            try w.writeAll(&.{ '%', hex_upper[b >> 4], hex_upper[b & 0xf] })
        else
            try w.writeByte(b);
    }
}

/// Parent pid from /proc/PID/stat ("pid (comm) state ppid ..."). comm may
/// contain spaces and parentheses, so the fields start after the last ')'.
pub fn parsePpid(stat: []const u8) ?i32 {
    const close = std.mem.lastIndexOfScalar(u8, stat, ')') orelse return null;
    var fields = std.mem.tokenizeAny(u8, stat[close + 1 ..], " \n");
    _ = fields.next() orelse return null; // state
    return std.fmt.parseInt(i32, fields.next() orelse return null, 10) catch null;
}

/// The rest of the /proc/PID/status line that starts with `name`.
fn statusField(status: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, status, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, name))
            return line[name.len..];
    }
    return null;
}

/// Effective uid from /proc/PID/status ("Uid:\treal\teffective\tsaved\tfs").
pub fn parseEuid(status: []const u8) ?u32 {
    var ids = std.mem.tokenizeAny(u8, statusField(status, "Uid:") orelse return null, " \t");
    _ = ids.next() orelse return null; // real
    return std.fmt.parseInt(u32, ids.next() orelse return null, 10) catch null;
}

/// Effective capability set from /proc/PID/status ("CapEff:\t<hex>").
pub fn parseCapEff(status: []const u8) ?u64 {
    const value = std.mem.trim(u8, statusField(status, "CapEff:") orelse return null, " \t");
    return std.fmt.parseInt(u64, value, 16) catch null;
}

/// Writes "dir/name" and a NUL terminator; null if that does not fit.
pub fn joinPath(dir: []const u8, name: []const u8, out: []u8) ?[:0]u8 {
    return std.fmt.bufPrintZ(out, "{s}/{s}", .{ dir, name }) catch null;
}

pub const Component = struct { start: usize, end: usize };

/// The next component of `path` after byte `from`: the bytes after the next
/// run of slashes, up to the slash (or end) that follows them. null when
/// only slashes, or nothing, are left. path[0..end] is then the path up to
/// and including that component, and path[0..start] the folder holding it.
pub fn nextComponent(path: []const u8, from: usize) ?Component {
    var start = @min(from, path.len);
    while (start < path.len and path[start] == '/') start += 1;
    if (start == path.len) return null;
    const end = std.mem.indexOfScalarPos(u8, path, start, '/') orelse path.len;
    return .{ .start = start, .end = end };
}

// Layout of the record after a FAN_REPORT_DFID_NAME event (linux/fanotify.h):
//   struct fanotify_event_info_header { u8 info_type; u8 pad; u16 len; }
//   __kernel_fsid_t fsid;                                    (8 bytes)
//   struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[]; }
//   the entry name, then a NUL, then padding up to `len`.
const info_len_offset = 2;
const handle_bytes_offset = 4 + 8;
const handle_data_offset = handle_bytes_offset + 8;

/// Returns the entry name in a DFID_NAME record of type `info_type`, or null
/// if the record is malformed: shorter than it claims, a handle that runs
/// past its end, or a name without a NUL inside it.
pub fn dfidName(record: []const u8, info_type: u8) ?[:0]const u8 {
    if (record.len < handle_data_offset or record[0] != info_type) return null;
    const len = std.mem.readInt(u16, record[info_len_offset..][0..2], .native);
    if (len < handle_data_offset or len > record.len) return null;
    const body = record[0..len];
    const handle_bytes = std.mem.readInt(u32, body[handle_bytes_offset..][0..4], .native);
    if (handle_bytes >= body.len - handle_data_offset) return null; // no room for a name
    const start = handle_data_offset + handle_bytes;
    const nul = std.mem.indexOfScalarPos(u8, body, start, 0) orelse return null;
    if (nul == start) return null;
    return body[start..nul :0];
}

pub const Request = struct {
    nonce: []const u8, // random bytes, written in hex
    time: i64,
    host: []const u8, // /etc/machine-id
    profile: []const u8, // a name checked by config.validProfile()
    op: []const u8,
    path: []const u8,
    comm: []const u8, // contents of /proc/PID/comm; only the first line is used
    exe: []const u8,
    dev_major: u32,
    dev_minor: u32,
    fsid: u64,
    ino: u64,
    size: i64,
    ctime_s: i64,
    ctime_ns: u32,
    pid: i32,
    ppid: i32,
    uid: i64,
};

/// The canonical request: "key=value" lines; host, path, comm and exe are
/// escaped. The approver reads it on stdin, and the dongle signs its
/// SHA-256. It names the machine (host), the profile the file belongs to,
/// the file (dev, fsid, ino) and the version of the file (size, ctime) the
/// approval is for; the nonce makes every request different, so a signature
/// cannot be used twice.
pub fn buildRequest(r: Request, out: []u8) ?[]u8 {
    var w: std.Io.Writer = .fixed(out);
    writeRequest(&w, r) catch return null;
    return w.buffered();
}

fn writeRequest(w: *std.Io.Writer, r: Request) std.Io.Writer.Error!void {
    try w.writeAll("fanguard-request-v3\nnonce=");
    for (r.nonce) |b|
        try w.writeAll(&.{ hex_lower[b >> 4], hex_lower[b & 0xf] });
    try w.print("\ntime={d}\nhost=", .{r.time});
    try writeEscaped(w, r.host);
    try w.print("\nprofile={s}\nop={s}\npath=", .{ r.profile, r.op });
    try writeEscaped(w, r.path);
    try w.print("\ndev={d}:{d}\nfsid={x:0>16}\nino={d}\nsize={d}\nctime={d}.{d:0>9}\n", .{
        r.dev_major, r.dev_minor, r.fsid, r.ino, r.size, r.ctime_s, r.ctime_ns,
    });
    try w.print("pid={d}\nppid={d}\nuid={d}\ncomm=", .{ r.pid, r.ppid, r.uid });
    const comm_end = std.mem.indexOfScalar(u8, r.comm, '\n') orelse r.comm.len;
    try writeEscaped(w, r.comm[0..comm_end]);
    try w.writeAll("\nexe=");
    try writeEscaped(w, r.exe);
    try w.writeByte('\n');
}

// ------------------------------------------------------------ C exports

fn span(ptr: [*c]const u8, len: usize) []const u8 {
    if (len == 0) return &.{};
    return ptr[0..len];
}

fn slice(s: c.struct_fg_str) []const u8 {
    return span(s.ptr, s.len);
}

fn str(s: []const u8) c.struct_fg_str {
    return .{ .ptr = s.ptr, .len = s.len };
}

export fn fg_escape(in: c.struct_fg_str, out: [*c]u8, cap: usize) usize {
    if (cap == 0) return 0;
    const n = escape(slice(in), out[0 .. cap - 1]);
    out[n] = 0;
    return n;
}

export fn fg_parse_ppid(stat: c.struct_fg_str) i32 {
    return parsePpid(slice(stat)) orelse -1;
}

export fn fg_parse_euid(status: c.struct_fg_str) i64 {
    return parseEuid(slice(status)) orelse -1;
}

export fn fg_parse_cap_eff(status: c.struct_fg_str, eff: [*c]u64) bool {
    eff.* = parseCapEff(slice(status)) orelse return false;
    return true;
}

export fn fg_join_path(dir: c.struct_fg_str, name: c.struct_fg_str, out: [*c]u8, cap: usize) usize {
    if (cap == 0) return 0;
    const path = joinPath(slice(dir), slice(name), out[0..cap]) orelse return 0;
    return path.len;
}

export fn fg_next_component(path: c.struct_fg_str, from: usize, start: [*c]usize, end: [*c]usize) bool {
    const comp = nextComponent(slice(path), from) orelse return false;
    start.* = comp.start;
    end.* = comp.end;
    return true;
}

export fn fg_dfid_name(record: c.struct_fg_str, info_type: u8, name: [*c]c.struct_fg_str) bool {
    name.* = str(dfidName(slice(record), info_type) orelse return false);
    return true;
}

export fn fg_build_request(req: [*c]const c.struct_fg_request, out: [*c]u8, cap: usize) usize {
    if (cap == 0) return 0;
    const r = req.*;
    const built = buildRequest(.{
        .nonce = span(r.nonce, r.nonce_len),
        .time = r.time,
        .host = span(r.host, r.host_len),
        .profile = span(r.profile, r.profile_len),
        .op = span(r.op, r.op_len),
        .path = span(r.path, r.path_len),
        .comm = span(r.comm, r.comm_len),
        .exe = span(r.exe, r.exe_len),
        .dev_major = r.dev_major,
        .dev_minor = r.dev_minor,
        .fsid = r.fsid,
        .ino = r.ino,
        .size = r.size,
        .ctime_s = r.ctime_s,
        .ctime_ns = r.ctime_ns,
        .pid = r.pid,
        .ppid = r.ppid,
        .uid = r.uid,
    }, out[0..cap]) orelse return 0;
    return built.len;
}

// Each export must match its declaration in fanguard.h exactly.
comptime {
    for (.{
        .{ fg_escape, c.fg_escape },
        .{ fg_parse_ppid, c.fg_parse_ppid },
        .{ fg_parse_euid, c.fg_parse_euid },
        .{ fg_parse_cap_eff, c.fg_parse_cap_eff },
        .{ fg_join_path, c.fg_join_path },
        .{ fg_dfid_name, c.fg_dfid_name },
        .{ fg_build_request, c.fg_build_request },
    }) |pair| {
        if (@TypeOf(pair[0]) != @TypeOf(pair[1]))
            @compileError("export does not match fanguard.h: " ++ @typeName(@TypeOf(pair[0])));
    }
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

test "escape encodes control bytes and percent" {
    var buf: [64]u8 = undefined;
    const n = escape("a%b\nc\x7f", &buf);
    try testing.expectEqualStrings("a%25b%0Ac%7F", buf[0..n]);
}

test "escape never splits an escape at the end of the buffer" {
    var buf: [4]u8 = undefined;
    try testing.expectEqualStrings("ab", buf[0..escape("ab\n", &buf)]);
    try testing.expectEqualStrings("a%0A", buf[0..escape("a\nb", &buf)]);
}

test "fg_escape always NUL-terminates inside cap" {
    var buf: [5]u8 = .{ 'x', 'x', 'x', 'x', 'x' };
    const n = fg_escape(str("abcdefgh"), &buf, buf.len);
    try testing.expectEqual(@as(usize, 4), n);
    try testing.expectEqualStrings("abcd\x00", &buf);
}

test "parsePpid skips a comm with spaces and parentheses" {
    try testing.expectEqual(@as(?i32, 42), parsePpid("7 (a) (b c)) S 42 7 7 0 -1\n"));
    try testing.expectEqual(@as(?i32, null), parsePpid("7 (cut"));
    try testing.expectEqual(@as(?i32, null), parsePpid("7 (x) S"));
    try testing.expectEqual(@as(?i32, null), parsePpid("7 (x) S 99999999999"));
}

test "parseEuid and parseCapEff read their own lines only" {
    const status = "Name:\tcat\nUid:\t1000\t0\t0\t0\nGid:\t5\t5\t5\t5\nCapEff:\t000001ffffffffff\n";
    try testing.expectEqual(@as(?u32, 0), parseEuid(status));
    try testing.expectEqual(@as(?u64, 0x1ffffffffff), parseCapEff(status));
    try testing.expectEqual(@as(?u32, null), parseEuid("Name:\tcat\nXUid:\t1\t2\n"));
    try testing.expectEqual(@as(?u64, null), parseCapEff("CapEff:\tzz\n"));
}

test "joinPath needs room for the NUL" {
    var buf: [6]u8 = undefined;
    try testing.expectEqualStrings("ab/cd", joinPath("ab", "cd", &buf).?);
    try testing.expectEqual(@as(?[:0]u8, null), joinPath("ab", "cde", &buf));
}

test "nextComponent walks a path one entry at a time" {
    const path = "/usr//local/lib/";
    var parts: [4][]const u8 = undefined;
    var parents: [4][]const u8 = undefined;
    var n: usize = 0;
    var end: usize = 0;
    while (nextComponent(path, end)) |comp| : (n += 1) {
        parts[n] = path[0..comp.end];
        parents[n] = path[0..comp.start];
        end = comp.end;
    }
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expectEqualStrings("/usr", parts[0]);
    try testing.expectEqualStrings("/usr//local", parts[1]);
    try testing.expectEqualStrings("/usr//local/lib", parts[2]);
    try testing.expectEqualStrings("/", parents[0]);
    try testing.expectEqualStrings("/usr//", parents[1]);
    try testing.expectEqualStrings("/usr//local/", parents[2]);
}

test "nextComponent has nothing for the root, an empty path or an offset past the end" {
    try testing.expectEqual(@as(?Component, null), nextComponent("/", 0));
    try testing.expectEqual(@as(?Component, null), nextComponent("///", 0));
    try testing.expectEqual(@as(?Component, null), nextComponent("", 0));
    try testing.expectEqual(@as(?Component, null), nextComponent("/a", 99));
    const rel = nextComponent("a/b", 0).?;
    try testing.expectEqual(@as(usize, 0), rel.start);
    try testing.expectEqual(@as(usize, 1), rel.end);
}

fn dfidRecord(buf: []u8, len: u16, handle_bytes: u32, name: []const u8) []u8 {
    @memset(buf, 0);
    buf[0] = 2;
    std.mem.writeInt(u16, buf[info_len_offset..][0..2], len, .native);
    std.mem.writeInt(u32, buf[handle_bytes_offset..][0..4], handle_bytes, .native);
    @memcpy(buf[handle_data_offset + handle_bytes ..][0..name.len], name);
    return buf;
}

test "dfidName returns the name of a well-formed record" {
    var buf: [40]u8 = undefined;
    const rec = dfidRecord(&buf, 40, 8, "id_rsa");
    try testing.expectEqualStrings("id_rsa", dfidName(rec, 2).?);
    try testing.expectEqual(@as(?[:0]const u8, null), dfidName(rec, 1));
}

test "dfidName rejects records that overrun" {
    var buf: [40]u8 = undefined;
    // claims more bytes than were read
    try testing.expectEqual(@as(?[:0]const u8, null), dfidName(dfidRecord(&buf, 41, 8, "x"), 2));
    // handle runs to the end of the record
    try testing.expectEqual(@as(?[:0]const u8, null), dfidName(dfidRecord(&buf, 40, 20, ""), 2));
    // name without a NUL inside the record
    try testing.expectEqual(@as(?[:0]const u8, null), dfidName(dfidRecord(&buf, 40, 8, "abcdefghijkl"), 2));
    // too short to hold a header
    try testing.expectEqual(@as(?[:0]const u8, null), dfidName(buf[0..10], 2));
}

const sample: Request = .{
    .nonce = &.{ 0x00, 0xab, 0xff },
    .time = 1700000000,
    .host = "0123abcd",
    .profile = "work",
    .op = "open",
    .path = "/home/u/.ssh/id\nrsa",
    .comm = "cat\n",
    .exe = "/usr/bin/cat",
    .dev_major = 8,
    .dev_minor = 1,
    .fsid = 0xabc00000001,
    .ino = 1234,
    .size = 411,
    .ctime_s = 1699999999,
    .ctime_ns = 5000,
    .pid = 10,
    .ppid = 9,
    .uid = 1000,
};

test "buildRequest writes the canonical request" {
    var buf: [512]u8 = undefined;
    try testing.expectEqualStrings(
        "fanguard-request-v3\n" ++
            "nonce=00abff\n" ++
            "time=1700000000\n" ++
            "host=0123abcd\n" ++
            "profile=work\n" ++
            "op=open\n" ++
            "path=/home/u/.ssh/id%0Arsa\n" ++
            "dev=8:1\n" ++
            "fsid=00000abc00000001\n" ++
            "ino=1234\n" ++
            "size=411\n" ++
            "ctime=1699999999.000005000\n" ++
            "pid=10\n" ++
            "ppid=9\n" ++
            "uid=1000\n" ++
            "comm=cat\n" ++
            "exe=/usr/bin/cat\n",
        buildRequest(sample, &buf).?,
    );
}

test "buildRequest refuses a buffer that is too small" {
    var buf: [100]u8 = undefined;
    try testing.expectEqual(@as(?[]u8, null), buildRequest(sample, &buf));
}
