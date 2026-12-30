//! fanguard - approval daemon for watched files.
//!
//! Watches files and directories through the kernel: with fanotify
//! *permission* events on Linux (src/linux.zig), with Endpoint Security on
//! macOS (src/macos.zig). When a watched file is opened (or exec'd), the
//! kernel holds the opening process until this daemon answers.
//!
//! Watched files are grouped into profiles. Every decision starts from a
//! canonical request: "key=value" lines naming the machine, the profile, the
//! file and the process, with a fresh random nonce. Only the fanguard dongle
//! can approve: it gets the SHA-256 of the request and signs it when its
//! button is held down for 2 seconds; a short press denies. Only a signature
//! that verifies under the public key enrolled for the file's profile allows.
//! An external "approver" program runs alongside, to show the request (on
//! stdin) to the user, and can only deny (exit status other than 0). So an
//! approver that has been tampered with cannot approve anything, and an old
//! signature cannot be used again (the nonce is new every time). The access
//! is denied after --timeout seconds.
//!
//! The dongle has a key for each profile. A request names the profile of its
//! file, the approver shows that name to the user, and the dongle is asked to
//! sign with that profile's key.
//!
//! This file holds the event loop, the dongle and the approver, for both
//! systems, and says what it asks of the file for each: see `watch`. What
//! the system itself is asked comes from its own headers, as the module
//! "sys" (see build.zig). Everything that comes from outside as text (the
//! command line, the configuration file, /proc, readlink(), kernel event
//! records, the dongle) is parsed and formatted on bounds-checked slices, in
//! the modules that this one imports.

const std = @import("std");
const builtin = @import("builtin");
const c = @import("sys");
const config = @import("config.zig");
const dongle = @import("dongle.zig");
const text = @import("text.zig");

const macos = builtin.os.tag == .macos;

/// The part of fanguard that talks to the system. It has:
///
/// - `needs_root`, why fanguard must be root here, and `unit`, what
///   `start` counts;
/// - `ProfileState` and `EventState`: what it keeps with each profile, and
///   with each event;
/// - `init() bool`: gets ready to watch; nothing is watched yet. False,
///   after saying why on stderr, if this system does not let fanguard watch;
/// - `add(p, path) bool`: watches, in profile p, a path named on the
///   command line or in the configuration file. False, after logging why,
///   if it cannot be watched;
/// - `start() ?usize`: to be called once every path has been given. How
///   many `unit` there are; or null, after saying why on stderr, if nothing
///   can be watched;
/// - `max_fds`, the most descriptors that `poll` fills;
/// - `poll(fds) usize`: fills fds with the descriptors that events arrive
///   on, and returns how many that is;
/// - `serve(fds)`: serves what was reported on those descriptors: answers
///   the events that can be answered at once, and queues the others with
///   `eventPush`;
/// - `busy() bool`: is there more to do, whether or not a descriptor says
///   so?
/// - `stat(ev, st) bool`: the file of an event. False if it cannot be
///   examined;
/// - `describe(ev, a) bool`: who opens what, as far as the system tells.
///   Valid until the event is answered. False if the file cannot be
///   examined;
/// - `respond(ev, allow)`: answers the kernel, once for each event;
/// - `stop()`: denies every event that still waits, and stops watching:
///   from here on everything is allowed again;
/// - `parentOf(pid)`: the parent of a process, or -1;
/// - `selfExe(buf, running)`: the path of the executable that is running,
///   and which file that is;
/// - `hostId(buf)`: what tells this machine from others, the "host" of a
///   request; null if there is nothing.
pub const watch = switch (builtin.os.tag) {
    .linux => @import("linux.zig"),
    .macos => @import("macos.zig"),
    else => @compileError("fanguard runs on Linux and on macOS"),
};

pub const gpa = std.heap.c_allocator;
pub const Stat = c.struct_stat;
pub const Pollfd = c.struct_pollfd;
pub const path_max: usize = c.PATH_MAX;

const cache_slots = 256;
const req_max = 32768; // must stay below the pipe capacity (64 KiB)
const dongle_resend_ms = 500; // repeat a command the dongle has not confirmed
const dongle_check_ms = 1000; // wait for each key when checking a dongle
/// How long before its deadline an event has its answer: with less than this
/// left, the daemon no longer asks, and denies. It is the longest that the
/// event loop stays away from the queue, checking a dongle just plugged in
/// (`dongle_check_ms` for each profile), and a second to spare.
const answer_margin_ms = dongle_check_ms * config.max_profiles + 1000;
/// How the log says who sees the approver; see `execApprover`.
const approver_user = if (macos) " shown to " else " running as ";

/// What src/main.zig made of the command line and the configuration file.
pub const Config = struct {
    approver: [:0]const u8, // absolute path
    run_as: ?[:0]const u8, // null: run the approver as root
    timeout_s: i32, // > 0
    cache_s: i32, // >= 0
    recursive: bool,
    dongle: [:0]const u8, // serial device of the dongle, the only approver
    key_dir: [:0]const u8, // holds PROFILE.pub, each dongle key's public half
    enroll: ?[:0]const u8, // profile whose key to write there, then exit
    profiles: []const config.Profile,
};

pub const Settings = struct {
    approver: [:0]const u8 = "",
    run_as: ?[:0]const u8 = null, // the user who sees the approver (for the GUI)
    uid: c.uid_t = 0,
    gid: c.gid_t = 0,
    home: [:0]const u8 = "",
    groups: []c.gid_t = &.{},
    timeout_s: i32 = 0,
    cache_s: i32 = 0,
    recursive: bool = false,
    dongle: [:0]const u8 = "", // serial device of the dongle, the only approver
    key_dir: [:0]const u8 = "", // holds PROFILE.pub for each profile
};
pub var cfg: Settings = .{};

/// A group of watched files, with a key of its own on the dongle.
///
/// On Linux each profile has fanotify groups of its own, so the descriptor
/// an event arrives on says which profile the file belongs to. That holds
/// wherever the file goes: a mark follows its file through links and
/// renames, and disappears with it. On macOS the paths of each profile are
/// kept in src/paths.zig. Either way, a file that ends up watched by two
/// profiles needs the approval of both.
pub const Profile = struct {
    name: [:0]const u8,
    pubkey: [dongle.pubkey_len]u8 = undefined, // the dongle's key for this profile
    watch: watch.ProfileState = .{},
};

pub var profiles: [config.max_profiles]Profile = undefined;
pub var n_profiles: usize = 0;
pub var self_pid: c.pid_t = 0;
var approver_pid: c.pid_t = 0; // nonzero while an approver is running
var stop: std.atomic.Value(bool) = .init(false);
var machine_id: [64]u8 = undefined; // from watch.hostId(), read at startup
var host: []const u8 = "?";

/// Has fanguard been told to stop?
pub fn stopping() bool {
    return stop.load(.monotonic);
}

// ------------------------------------------------------------------ util

pub fn errno() c_int {
    return std.c._errno().*;
}

/// What went wrong in the call to the system that has just failed.
pub fn errstr() []const u8 {
    return std.mem.span(@as([*:0]const u8, c.strerror(errno())));
}

fn writeAll(fd: c_int, bytes: []const u8) void {
    var rest = bytes;
    while (rest.len > 0) {
        const n = c.write(fd, rest.ptr, rest.len);
        if (n < 0) {
            if (errno() == c.EINTR) continue;
            return; // EPIPE: the approver ignored stdin, which is fine
        }
        rest = rest[@intCast(n)..];
    }
}

/// Room for a line that names two paths, escaped.
const line_max = 6 * path_max + 512;

/// A line in the log, with the time. It goes out in one piece: on macOS two
/// threads log. A line that is too long is cut short.
pub fn logmsg(comptime fmt: []const u8, args: anytype) void {
    var buf: [line_max]u8 = undefined;
    var w: std.Io.Writer = .fixed(buf[0 .. buf.len - 1]);
    var t = c.time(null);
    var tm: c.struct_tm = undefined;
    var ts: [32]u8 = undefined;
    _ = c.localtime_r(&t, &tm);
    const n = c.strftime(&ts, ts.len, "%F %T", &tm);
    w.print("[{s}] ", .{ts[0..n]}) catch {};
    w.print(fmt, args) catch {};
    const len = w.buffered().len;
    buf[len] = '\n';
    writeAll(2, buf[0 .. len + 1]);
}

/// On stderr, as it is.
pub fn say(comptime fmt: []const u8, args: anytype) void {
    var buf: [line_max]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    w.print(fmt, args) catch {};
    writeAll(2, w.buffered());
}

/// On stderr, for whoever started fanguard: what keeps it from running.
pub fn complain(comptime fmt: []const u8, args: anytype) void {
    say("fanguard: " ++ fmt ++ "\n", args);
}

pub fn nowMs() i64 {
    var ts: c.struct_timespec = undefined;
    _ = c.clock_gettime(c.CLOCK_MONOTONIC, &ts);
    return @as(i64, ts.tv_sec) * 1000 + @divTrunc(@as(i64, ts.tv_nsec), 1_000_000);
}

/// Reads up to buf.len bytes of a small file such as /proc/PID/status.
pub fn readSmall(path: [*:0]const u8, buf: []u8) ?[]u8 {
    const fd = c.open(path, c.O_RDONLY | c.O_CLOEXEC);
    if (fd < 0) return null;
    defer _ = c.close(fd);
    const n = c.read(fd, buf.ptr, buf.len);
    return if (n < 0) null else buf[0..@intCast(n)];
}

/// The target of a symlink such as /proc/self/fd/N, in buf. Null if it
/// cannot be read or does not fit.
pub fn readLink(path: [*:0]const u8, buf: []u8) ?[]u8 {
    const n = c.readlink(path, buf.ptr, buf.len);
    if (n < 0 or @as(usize, @intCast(n)) >= buf.len) return null;
    return buf[0..@intCast(n)];
}

/// What kind of file it is: one of S_IFREG, S_IFDIR and so on.
pub fn fileType(st: *const Stat) u32 {
    return @as(u32, st.st_mode) & @as(u32, c.S_IFMT);
}

pub fn isReg(st: *const Stat) bool {
    return fileType(st) == c.S_IFREG;
}

pub fn isDir(st: *const Stat) bool {
    return fileType(st) == c.S_IFDIR;
}

/// Does the file's mode have one of these bits?
fn modeHas(st: *const Stat, comptime bits: u32) bool {
    return @as(u32, st.st_mode) & bits != 0;
}

fn isDescendantOf(pid: c.pid_t, ancestor: c.pid_t) bool {
    var p = pid;
    var depth: usize = 0;
    while (p > 1 and depth < 64) : (depth += 1) {
        if (p == ancestor) return true;
        p = watch.parentOf(p);
    }
    return false;
}

/// The running approver and everything it spawns must be answered at once:
/// they would otherwise wait on the very request they are showing, until the
/// timeout. It must not get at a watched file without a press, like anyone
/// else, so the answer is no. True, after logging it, if pid is one of them.
pub fn fromApprover(pid: c.pid_t) bool {
    if (approver_pid <= 0 or !isDescendantOf(pid, approver_pid)) return false;
    logmsg("denied: the approver (pid {d}) tried to open a watched file", .{pid});
    return true;
}

/// poll(2), for descriptors to read from. On macOS poll() does not serve
/// devices (see its manual page), and the dongle is one: select(2) does.
fn waitFds(fds: []Pollfd, timeout_ms: c_int) c_int {
    if (!macos) return c.poll(fds.ptr, fds.len, timeout_ms);

    var rd: c.fd_set = std.mem.zeroes(c.fd_set);
    const bits = @bitSizeOf(@TypeOf(rd.fds_bits[0]));
    var max: c_int = -1;
    for (fds) |*p| {
        p.revents = 0;
        if (p.fd < 0) continue;
        const fd: usize = @intCast(p.fd);
        if (fd >= rd.fds_bits.len * bits) {
            std.c._errno().* = c.EINVAL;
            return -1;
        }
        rd.fds_bits[fd / bits] |= @bitCast(@as(u32, 1) << @intCast(fd % bits));
        max = @max(max, p.fd);
    }
    var tv: c.struct_timeval = .{ .tv_sec = @divTrunc(timeout_ms, 1000), .tv_usec = @rem(timeout_ms, 1000) * 1000 };
    const r = c.select(max + 1, &rd, null, null, if (timeout_ms < 0) null else &tv);
    if (r > 0) for (fds) |*p| {
        if (p.fd < 0) continue;
        const fd: usize = @intCast(p.fd);
        if (@as(u32, @bitCast(rd.fds_bits[fd / bits])) >> @intCast(fd % bits) & 1 != 0) p.revents = c.POLLIN;
    };
    return r;
}

// ----------------------------------------------------------- event queue

/// One open or exec of a watched file: the kernel holds the process until
/// `watch.respond` has answered.
pub const Event = struct {
    /// Null once the event has been answered while it was in the queue.
    profile: ?*const Profile,
    pid: c.pid_t,
    is_exec: bool,
    /// When the kernel stops waiting for the answer, on the clock of
    /// `nowMs`; the largest there is if it waits for as long as it takes, as
    /// fanotify does. Endpoint Security kills a client that has not answered
    /// by then.
    deadline: i64,
    sys: watch.EventState,
};

var queue: std.ArrayList(Event) = .empty;
var queue_head: usize = 0;

/// Queues an event for the dongle's decision. If there is no memory left to
/// queue it, it is denied.
pub fn eventPush(ev: Event) void {
    if (queue.items.len == queue.capacity and queue_head > 0) { // compact
        const left = queue.items.len - queue_head;
        std.mem.copyForwards(Event, queue.items[0..left], queue.items[queue_head..]);
        queue.shrinkRetainingCapacity(left);
        queue_head = 0;
    }
    queue.append(gpa, ev) catch watch.respond(&ev, false); // fail closed
}

/// Takes the next event that still waits for its answer off the queue.
pub fn eventPop() ?Event {
    while (queue_head < queue.items.len) {
        const ev = queue.items[queue_head];
        queue_head += 1;
        if (ev.profile != null) return ev; // or queueExpire() has answered it
    }
    queue.clearRetainingCapacity();
    queue_head = 0;
    return null;
}

const too_late = "the system would not wait any longer for an answer";

/// Denies the queued events that have `answer_margin_ms` or less until their
/// deadline: there is no time left to ask about them. A daemon that misses a
/// deadline is killed, and with it gone every open is allowed. Returns when
/// the next event is due; with fanotify, which sets no deadline, never.
fn queueExpire() i64 {
    const now = nowMs();
    var next: i64 = std.math.maxInt(i64);
    for (queue.items[queue_head..]) |*ev| {
        if (ev.profile == null) continue;
        const due = ev.deadline -| answer_margin_ms;
        if (due > now) {
            next = @min(next, due);
            continue;
        }
        logmsg("denied: pid {d}, behind other requests: {s}", .{ ev.pid, too_late });
        watch.respond(ev, false);
        ev.profile = null;
    }
    return next;
}

// ------------------------------------------------------- decision cache
// Short-lived per-(profile, pid, inode) memory of denials, so a program that
// opens the same file several times in a row after a denial does not produce
// a burst of prompts. Approvals are never remembered: every access needs a
// press of its own. A file marked by two profiles is asked about for each of
// them, and a denial for one is not a denial for the other.

const CacheEnt = struct {
    profile: ?*const Profile = null,
    pid: c.pid_t = 0,
    dev: c.dev_t = 0,
    ino: c.ino_t = 0,
    expires: i64 = 0,
};

var cache = [_]CacheEnt{.{}} ** cache_slots;

fn cacheDenied(p: *const Profile, pid: c.pid_t, dev: c.dev_t, ino: c.ino_t) bool {
    const t = nowMs();
    for (&cache) |*e| {
        if (e.expires > t and e.profile == p and e.pid == pid and e.dev == dev and e.ino == ino) return true;
    }
    return false;
}

fn cacheDeny(p: *const Profile, pid: c.pid_t, dev: c.dev_t, ino: c.ino_t, ttl_s: i32) void {
    if (ttl_s <= 0) return;
    const t = nowMs();
    var slot = &cache[0];
    for (&cache) |*e| {
        if (e.expires <= t) {
            slot = e;
            break;
        }
        if (e.expires < slot.expires) slot = e;
    }
    slot.* = .{ .profile = p, .pid = pid, .dev = dev, .ino = ino, .expires = t + @as(i64, ttl_s) * 1000 };
}

// ------------------------------------------------------ exec follow-ups
//
// One exec is several opens of the same file by the same process: on Linux
// the kernel raises FAN_OPEN_EXEC_PERM and then, from that same open, a plain
// FAN_OPEN_PERM; on either system a script is then opened once more, by its
// interpreter. So an allowed exec covers the next `exec_follow_ups` opens of
// that file by that process in the same profile, each once and only for a
// moment. Anything else asks again: another process, another file, another
// exec, another profile.
const exec_follow_ups = 2;
const exec_follow_ms = 2000;
const exec_grant_slots = 8;

const ExecGrant = struct {
    profile: ?*const Profile = null,
    pid: c.pid_t = 0,
    dev: c.dev_t = 0,
    ino: c.ino_t = 0,
    left: u32 = 0, // follow-up opens not used yet
    expires: i64 = 0,
};

var exec_grants = [_]ExecGrant{.{}} ** exec_grant_slots;

fn execGrantPut(p: *const Profile, pid: c.pid_t, dev: c.dev_t, ino: c.ino_t) void {
    const t = nowMs();
    var slot = &exec_grants[0];
    for (&exec_grants) |*g| {
        if (g.left == 0 or g.expires <= t) {
            slot = g;
            break;
        }
        if (g.expires < slot.expires) slot = g;
    }
    slot.* = .{ .profile = p, .pid = pid, .dev = dev, .ino = ino, .left = exec_follow_ups, .expires = t + exec_follow_ms };
}

/// Uses up one of the opens that an exec which was allowed has paid for, if
/// process pid has one left in profile p for that file.
pub fn execGrantTake(p: *const Profile, pid: c.pid_t, dev: c.dev_t, ino: c.ino_t) bool {
    const t = nowMs();
    for (&exec_grants) |*g| {
        if (g.left > 0 and g.expires > t and g.profile == p and g.pid == pid and g.dev == dev and g.ino == ino) {
            g.left -= 1;
            return true;
        }
    }
    return false;
}

// --------------------------------------------------------------- dongle
//
// The dongle is a serial device (USB CDC-ACM) that only this daemon opens;
// dongle/fanguard-dongle-core documents the protocol. The lines it sends are
// read by `feed` in src/dongle.zig, which also checks signatures.
//
// Neither the device nor the approver may be on a path that is itself
// watched: this daemon would wait for its own approval when opening the
// device, and the approver is denied every watched file, itself included.

var dongle_fd: c_int = -1;

const Reply = struct {
    armed: bool = false, // the dongle has the request, waiting for the button
    approved: bool = false, // button held down, signature verified
    refused: bool = false, // button pressed briefly: the user says no
    denied: bool = false, // the dongle gave up on the request
    bad_signature: bool = false, // signed by a key other than the expected one
    incomplete: bool = false, // signed, but the signature arrived garbled
    pubkey: bool = false, // the dongle reported the key of the profile asked about
    old_firmware: bool = false, // it reported a key as firmware from before SLH-DSA does
    err: bool = false, // the dongle did not take a command

    fn answered(r: Reply) bool {
        return r.approved or r.refused or r.denied or r.bad_signature or r.incomplete or r.pubkey or
            r.old_firmware;
    }
};

fn dongleClose() void {
    if (dongle_fd >= 0) _ = c.close(dongle_fd);
    dongle_fd = -1;
}

/// The number of a request to a device, as ioctl() takes it.
fn request(comptime number: anytype) c_ulong {
    return @intCast(number);
}

/// Has the dongle been unplugged since it was opened?
fn dongleGone() bool {
    if (macos) {
        // select() has no word for it; a device that is gone answers nothing.
        var queued: c_int = 0;
        return c.ioctl(dongle_fd, request(c.FIONREAD), &queued) < 0;
    }
    var p: Pollfd = .{ .fd = dongle_fd, .events = 0, .revents = 0 };
    return c.poll(&p, 1, 0) > 0 and p.revents & (c.POLLHUP | c.POLLERR | c.POLLNVAL) != 0;
}

/// Makes sure the dongle is open, reopening it if it was unplugged.
fn dongleReady() bool {
    if (dongle_fd >= 0 and dongleGone()) dongleClose();
    if (dongle_fd >= 0) return true;

    const fd = c.open(cfg.dongle, c.O_RDWR | c.O_NOCTTY | c.O_NONBLOCK | c.O_CLOEXEC);
    if (fd < 0) {
        logmsg("cannot open dongle {f}: {s}", .{ text.esc(cfg.dongle), errstr() });
        return false;
    }
    // Checked on every open, since the device comes back with every replug.
    // Whoever else can write to it can send the dongle commands (or, during
    // --enroll, answer in its place); whoever else can read it sees what it
    // signs. On Linux the udev rule makes it root's, mode 0600.
    //
    // macOS has no such rule, and lets anyone open a serial device: take
    // this one for root. TIOCEXCL, below, then keeps the others away from
    // its second name too (/dev/tty.* for /dev/cu.*). A program that had it
    // open before stays: it can get in the way, but no signature that it
    // obtains answers a request of this daemon's.
    if (macos) _ = c.fchmod(fd, c.S_IRUSR | c.S_IWUSR);
    var st: Stat = undefined;
    if (c.fstat(fd, &st) < 0 or fileType(&st) != c.S_IFCHR or st.st_uid != 0 or
        modeHas(&st, c.S_IRWXG | c.S_IRWXO))
    {
        logmsg("refusing dongle {f}: it must be a character device that only root " ++
            "can read and write (on Linux, see dongle/70-fanguard-dongle.rules)", .{text.esc(cfg.dongle)});
        _ = c.close(fd);
        return false;
    }
    var t: c.struct_termios = undefined;
    if (c.tcgetattr(fd, &t) == 0) {
        // Raw bytes, no modem control, and nobody else may open it.
        c.cfmakeraw(&t);
        t.c_cflag |= @as(c.tcflag_t, c.CLOCAL | c.CREAD);
        if (c.tcsetattr(fd, c.TCSANOW, &t) < 0 or c.ioctl(fd, request(c.TIOCEXCL)) < 0) {
            logmsg("cannot set up dongle {f}: {s}", .{ text.esc(cfg.dongle), errstr() });
            _ = c.close(fd);
            return false;
        }
        _ = c.tcflush(fd, c.TCIOFLUSH);
    }
    dongle.reset();
    dongle_fd = fd;
    if (!dongleIsEnrolled()) {
        dongleClose();
        return false;
    }
    return true;
}

fn dongleSend(cmd: []const u8) void {
    if (dongle_fd < 0) return;
    // A command that does not go out whole is repeated or times out.
    if (c.write(dongle_fd, cmd.ptr, cmd.len) < 0 and errno() != c.EAGAIN and errno() != c.EINTR) {
        logmsg("dongle: {s}", .{errstr()});
        dongleClose();
    }
}

/// Reads what the dongle sent, once, and records in r what it says about
/// what is expected. A public key it reports is stored in pubkey_out.
fn dongleRead(expect: dongle.Expect, pubkey_out: ?*[dongle.pubkey_len]u8, r: *Reply) void {
    var buf: [512]u8 = undefined;
    const n = c.read(dongle_fd, &buf, buf.len);
    if (n < 0 and (errno() == c.EAGAIN or errno() == c.EINTR)) return;
    if (n <= 0) {
        logmsg("dongle disconnected", .{});
        dongleClose();
        return;
    }
    var bytes: []const u8 = buf[0..@intCast(n)];
    var reason: []const u8 = "";
    while (true) switch (dongle.feed(&bytes, expect, pubkey_out, &reason)) {
        .none => return,
        .armed => r.armed = true,
        .approved => r.approved = true,
        .refused => r.refused = true,
        .denied => r.denied = true,
        .bad_signature => r.bad_signature = true,
        .incomplete => r.incomplete = true,
        .pubkey => r.pubkey = true,
        .old_firmware => r.old_firmware = true,
        .err => {
            // Said once: the command is repeated until it is taken.
            if (!r.err)
                logmsg("dongle: it did not take a command ({f}); if that goes on, its " ++
                    "firmware is older than this fanguard: flash it again (see " ++
                    "README.md)", .{text.esc(reason)});
            r.err = true;
        },
    };
}

/// Sends cmd, again every `dongle_resend_ms` until the dongle confirms it,
/// and waits for an answer. Nothing else is served meanwhile: it is used
/// before the marks exist, or for the short check of a dongle just opened.
/// False if no answer came in time.
fn dongleAsk(cmd: []const u8, expect: dongle.Expect, pubkey_out: ?*[dongle.pubkey_len]u8, timeout_ms: i64, r: *Reply) bool {
    const deadline = nowMs() + timeout_ms;
    var resend_at: i64 = 0;
    r.* = .{};
    while (!stopping() and dongle_fd >= 0) {
        const now = nowMs();
        if (now >= deadline) break;
        if (!r.armed and now >= resend_at) {
            dongleSend(cmd);
            resend_at = now + dongle_resend_ms;
        }
        var p = [1]Pollfd{.{ .fd = dongle_fd, .events = c.POLLIN, .revents = 0 }};
        if (waitFds(&p, @intCast(@min(deadline - now, dongle_resend_ms))) > 0)
            dongleRead(expect, pubkey_out, r);
        if (r.answered()) return true;
    }
    return false;
}

/// Is the dongle just opened the enrolled one? It is asked for its key of
/// each profile, which must be the key enrolled for that profile. Another
/// dongle could not approve anything anyway (its signatures do not verify),
/// but it is refused here, as soon as it is plugged in, rather than at the
/// first press. Each answer takes milliseconds; only a device that does not
/// answer makes the event loop wait, `dongle_check_ms` per profile.
fn dongleIsEnrolled() bool {
    for (profiles[0..n_profiles]) |*p| {
        var cmd: [dongle.cmd_max]u8 = undefined;
        var key: [dongle.pubkey_len]u8 = undefined;
        var r: Reply = .{};
        if (!dongleAsk(dongle.pubkeyCmd(p.name, &cmd) orelse "", .{ .profile = p.name }, &key, dongle_check_ms, &r) or
            !r.pubkey)
        {
            if (r.old_firmware)
                logmsg("refusing dongle {f}: its firmware is from before the post-quantum " ++
                    "signatures and must be flashed again (see README.md)", .{text.esc(cfg.dongle)})
            else
                logmsg("refusing dongle {f}: it reports no key for profile \"{s}\"", .{ text.esc(cfg.dongle), p.name });
            return false;
        }
        if (!std.mem.eql(u8, &key, &p.pubkey)) {
            logmsg("refusing dongle {f}: its key for profile \"{s}\" is not the enrolled " ++
                "one, so this is not the enrolled dongle", .{ text.esc(cfg.dongle), p.name });
            return false;
        }
    }
    return true;
}

/// --enroll: stores the public key that the dongle on cfg.dongle has for a
/// profile in the key directory. A signature over a random challenge, which
/// needs the button held down, shows that the dongle holds the matching
/// private key and that the button works.
fn enroll(name: [:0]const u8) u8 {
    var pubkey: [dongle.pubkey_len]u8 = undefined;
    var challenge: [dongle.digest_len]u8 = undefined;
    var path_buf: [path_max]u8 = undefined;
    var cmd: [dongle.cmd_max]u8 = undefined;
    var r: Reply = .{};

    const path = dongle.keyPath(cfg.key_dir, name, &path_buf) orelse {
        complain("the key directory path is too long", .{});
        return 1;
    };
    if (c.access(path, c.F_OK) == 0) {
        complain("{s} already exists; remove it to enroll another dongle", .{path});
        return 1;
    }
    // Whoever can write to the key's folder could swap the key afterwards.
    requireRootOnly("dongle key", path, true);
    if (!dongleReady()) return 1;
    if (!dongleAsk(dongle.pubkeyCmd(name, &cmd) orelse "", .{ .profile = name }, &pubkey, 5000, &r) or
        !r.pubkey)
    {
        if (r.old_firmware)
            complain("the firmware of the dongle on {s} is from before the post-quantum " ++
                "signatures and must be flashed again (see README.md)", .{cfg.dongle})
        else
            complain("the dongle on {s} has no key for a profile \"{s}\", or does not answer", .{ cfg.dongle, name });
        return 1;
    }
    if (c.getentropy(&challenge, challenge.len) < 0) return 1;
    const sign = dongle.signCmd(name, &challenge, "", &cmd) orelse "";
    say("Hold the dongle's button down for 2 seconds to confirm (within {d} seconds)...\n", .{cfg.timeout_s});
    const answered = dongleAsk(sign, .{ .digest = &challenge, .pubkey = &pubkey }, null, @as(i64, cfg.timeout_s) * 1000, &r);
    if (!r.approved) {
        if (!answered) dongleSend(dongle.cancel_cmd);
        complain("{s}, nothing enrolled", .{
            if (r.bad_signature)
                "the dongle's signature does not match its key"
            else if (r.incomplete)
                "the dongle's signature arrived incomplete over USB; try again"
            else if (r.refused)
                "the button was let go too soon"
            else
                "the button was not held down",
        });
        return 1;
    }

    var hex: [2 * dongle.pubkey_len + 1]u8 = undefined;
    const line = std.fmt.bufPrint(&hex, "{x}\n", .{&pubkey}) catch unreachable;
    const fd = c.open(path, c.O_WRONLY | c.O_CREAT | c.O_EXCL | c.O_CLOEXEC, @as(c_int, 0o644));
    if (fd < 0 or c.write(fd, line.ptr, line.len) != @as(isize, @intCast(line.len)) or c.close(fd) < 0) {
        complain("cannot write {s}: {s}", .{ path, errstr() });
        return 1;
    }
    say("Enrolled the dongle's key for profile \"{s}\", {s}, in {s}\n", .{ name, line[0 .. line.len - 1], path });
    return 0;
}

/// Reads a file that fanguard takes its orders from (the list of protected
/// paths, a dongle public key) into buf. Whoever can write such a file can
/// switch the protection off, so it must be a regular file owned by root
/// that only root can write. `what` names the file in messages. Returns
/// what was read, which is less than buf holds, or null after saying on
/// stderr what is wrong.
pub fn readTrustedFile(what: []const u8, path: [:0]const u8, buf: []u8) ?[]u8 {
    // A missing file is reported below, as a file that cannot be read.
    if (!rootOnlyPathOk(what, path, true)) return null;
    const fd = c.open(path, c.O_RDONLY | c.O_CLOEXEC);
    if (fd < 0) {
        complain("cannot read {s} {s}: {s}", .{ what, path, errstr() });
        return null;
    }
    defer _ = c.close(fd);
    var st: Stat = undefined;
    if (c.fstat(fd, &st) < 0) {
        complain("cannot read {s} {s}: {s}", .{ what, path, errstr() });
        return null;
    }
    if (!isReg(&st) or st.st_uid != 0 or modeHas(&st, c.S_IWGRP | c.S_IWOTH)) {
        complain("{s} {s} must be a file owned by root that only root can write", .{ what, path });
        return null;
    }
    var len: usize = 0;
    while (len < buf.len) {
        const n = c.read(fd, buf.ptr + len, buf.len - len);
        if (n < 0) {
            if (errno() == c.EINTR) continue;
            complain("cannot read {s} {s}: {s}", .{ what, path, errstr() });
            return null;
        }
        if (n == 0) break;
        len += @intCast(n);
    }
    if (len == buf.len) {
        complain("{s} {s} is too large", .{ what, path });
        return null;
    }
    return buf[0..len];
}

/// Reads the public key enrolled for a profile. Whoever can replace that
/// file can approve every request with a dongle of their own.
fn loadDongleKey(p: *Profile) void {
    var path_buf: [path_max]u8 = undefined;
    var buf: [256]u8 = undefined;
    const path = dongle.keyPath(cfg.key_dir, p.name, &path_buf);
    const key = if (path) |file| readTrustedFile("dongle key", file, &buf) else null;
    p.pubkey = dongle.parsePubkey(key orelse {
        complain("profile \"{s}\" has no usable dongle key; see --enroll", .{p.name});
        std.process.exit(1);
    }) orelse {
        complain("{s} does not hold a dongle public key (a key enrolled before " ++
            "post-quantum signatures, Ed25519 alone, must be enrolled again)", .{path.?});
        std.process.exit(1);
    };
}

// ------------------------------------------------------------- approver

/// The signal is handled as when the process started (with null: ignored).
fn onSignal(sig: std.posix.SIG, handler: ?std.posix.Sigaction.handler_fn) void {
    // no SA_RESTART: a signal interrupts a wait
    std.posix.sigaction(sig, &.{ .handler = .{ .handler = handler }, .mask = std.posix.sigemptyset(), .flags = 0 }, null);
}

/// In the child: becomes the approver.
fn execApprover(in_fd: c_int) noreturn {
    _ = c.setpgid(0, 0); // own process group, so that all of it can be killed
    onSignal(.PIPE, std.posix.SIG.DFL);
    if (c.dup2(in_fd, c.STDIN_FILENO) < 0) c._exit(127);
    // On macOS the approver stays root: from a daemon, only root reaches a
    // user's desktop (launchctl asuser). It is the approver that steps
    // down, to the user in $FANGUARD_USER; see macos/approver.sh.
    if (!macos) if (cfg.run_as) |user| {
        if (c.setgroups(cfg.groups.len, cfg.groups.ptr) < 0 or c.setgid(cfg.gid) < 0 or c.setuid(cfg.uid) < 0)
            c._exit(127);
        _ = c.setenv("HOME", cfg.home, 1);
        _ = c.setenv("USER", user, 1);
        _ = c.setenv("LOGNAME", user, 1);
    };
    _ = c.execl(cfg.approver, cfg.approver, @as(?[*:0]const u8, null));
    c._exit(127);
}

/// Starts the approver, with the read end of a pipe as its standard input;
/// `to` is the other end. `mode` tells it what it is showing and what its
/// exit status means; see approver.sh. Returns its pid, or -1.
fn startApprover(mode: [*:0]const u8, profile: [*:0]const u8, to: *c_int) c.pid_t {
    var in: [2]c_int = undefined;
    if (c.pipe(&in) < 0) return -1;
    _ = c.fcntl(in[0], c.F_SETFD, @as(c_int, c.FD_CLOEXEC));
    _ = c.fcntl(in[1], c.F_SETFD, @as(c_int, c.FD_CLOEXEC));
    // For the approver. Set here rather than in the child: on macOS this
    // process has a second thread, and the child of such a process can
    // count on little more than exec.
    _ = c.setenv("FANGUARD_APPROVAL", mode, 1);
    _ = c.setenv("FANGUARD_PROFILE", profile, 1);
    const pid = c.fork();
    if (pid < 0) {
        const err = errno();
        _ = c.close(in[0]);
        _ = c.close(in[1]);
        std.c._errno().* = err;
        return -1;
    }
    if (pid == 0) execApprover(in[0]);
    _ = c.close(in[0]);
    to.* = in[1];
    return pid;
}

/// A descriptor that turns readable when process pid exits; or -1, and then
/// whoever waits for the process has to look now and then.
fn exitFd(pid: c.pid_t) c_int {
    if (builtin.os.tag != .linux) return -1;
    return @intCast(c.syscall(c.SYS_pidfd_open, pid, @as(c_int, 0)));
}

/// The exit status of a process that has ended by itself; null if a signal
/// ended it.
fn exitStatus(status: c_int) ?c_int {
    return if (c.WIFEXITED(status)) c.WEXITSTATUS(status) else null;
}

/// May the file of ev that req describes be accessed? Only the dongle can
/// say yes: with its button held down, it signs with the key of the file's
/// profile. A short press denies, and so can the approver, which shows the
/// request. The dongle gets the file's path as well, for its own screen.
fn decide(ev: *const Event, path: []const u8, req: []const u8) bool {
    const p = ev.profile.?;
    // First, as checking a dongle just plugged in takes a while.
    _ = queueExpire();
    if (!dongleReady()) {
        logmsg("  -> DENIED (dongle not connected)", .{});
        return false;
    }
    var deadline = nowMs() + @as(i64, cfg.timeout_s) * 1000;
    var resend_at: i64 = 0;
    // The kernel may want its answer sooner than the user is given.
    const rushed = ev.deadline -| answer_margin_ms < deadline;
    if (rushed) deadline = ev.deadline - answer_margin_ms;
    if (deadline <= nowMs()) {
        logmsg("  -> DENIED ({s})", .{too_late});
        return false;
    }
    const digest = dongle.sha256(req);
    var sign_buf: [dongle.cmd_max]u8 = undefined;
    const sign_cmd = dongle.signCmd(p.name, &digest, path, &sign_buf) orelse "";
    const expect: dongle.Expect = .{ .digest = &digest, .pubkey = &p.pubkey, .path = path };

    var to: c_int = -1;
    const pid = startApprover("dongle", p.name, &to);
    if (pid < 0) {
        logmsg("  -> DENIED (cannot start the approver: {s})", .{errstr()});
        return false;
    }
    approver_pid = pid;
    writeAll(to, req);
    _ = c.close(to);

    const pidfd = exitFd(pid); // if < 0: poll every 100 ms
    var status: c_int = 0;
    var exited = false; // the approver has exited and been reaped
    var allow = false;
    var why: ?[]const u8 = null; // set once the decision is made
    var reply: Reply = .{};

    // While the user decides, keep reading events: the approver's own
    // accesses are answered at once, all others are queued for later.
    while (why == null) {
        const now = nowMs();
        const left = deadline - now;
        if (stopping())
            why = "interrupted"
        else if (left <= 0)
            why = if (rushed)
                too_late
            else if (reply.err and !reply.armed)
                "the dongle did not take the request"
            else
                "the button was not touched in time"
        else if (dongle_fd < 0)
            why = "dongle not connected";
        if (why != null) break;
        if (!reply.armed and now >= resend_at) {
            dongleSend(sign_cmd);
            resend_at = now + dongle_resend_ms;
        }

        var fds: [watch.max_fds + 2]Pollfd = undefined;
        const n = watch.poll(&fds);
        fds[n] = .{ .fd = if (exited) -1 else pidfd, .events = c.POLLIN, .revents = 0 };
        fds[n + 1] = .{ .fd = dongle_fd, .events = c.POLLIN, .revents = 0 };
        var wait = left;
        if (!exited and pidfd < 0) wait = @min(wait, 100);
        if (!reply.armed) wait = @min(wait, dongle_resend_ms);
        // Not past the moment that a queued event must be denied.
        wait = @min(wait, @max(queueExpire() -| now, 0));
        if (watch.busy()) wait = 0;
        if (waitFds(fds[0 .. n + 2], @intCast(@min(wait, std.math.maxInt(c_int)))) < 0) {
            if (errno() == c.EINTR) continue;
            logmsg("poll: {s}", .{errstr()});
            why = "internal error";
            break;
        }
        watch.serve(fds[0..n]);

        if (!exited and c.waitpid(pid, &status, c.WNOHANG) == pid) {
            exited = true;
            // Exit status 0 only means that the notice is gone.
            if (exitStatus(status) != 0) why = "approver denied";
        }
        // After the approver, so that its denial stands even if a
        // signature arrived at the same moment.
        if (why == null and fds[n + 1].revents != 0) {
            dongleRead(expect, null, &reply);
            if (reply.approved) {
                allow = true;
                why = "button held down";
            } else if (reply.refused) {
                why = "denied with the button";
            } else if (reply.incomplete) {
                why = "the button approved, but the dongle's post-quantum signature " ++
                    "arrived incomplete over USB";
            } else if (reply.bad_signature) {
                why = "the dongle's signature does not verify: not the enrolled key, " ++
                    "or a firmware older than this fanguard";
            } else if (reply.denied) {
                why = "the dongle gave up";
            }
        }
    }

    if (!allow) dongleSend(dongle.cancel_cmd);
    if (!exited) {
        _ = c.kill(-pid, c.SIGKILL);
        _ = c.waitpid(pid, &status, 0);
    }
    if (pidfd >= 0) _ = c.close(pidfd);
    approver_pid = 0;
    logmsg("  -> {s} ({s})", .{ if (allow) "ALLOWED" else "DENIED", why.? });
    return allow;
}

// -------------------------------------------------------------- warning

// The paths that were named but are not watched, as the approver gets them:
// one "unwatched=PATH" line each. Smaller than what a pipe holds, so that
// writing it to an approver that does not read cannot block; paths that do
// not fit are counted, and logged, but not listed.
var unwatched: [32 * 1024]u8 = undefined;
var unwatched_len: usize = 0;
var n_unwatched: usize = 0;

fn noteUnwatched(path: []const u8) void {
    n_unwatched += 1;
    const line = std.fmt.bufPrint(unwatched[unwatched_len..], "unwatched={f}\n", .{text.esc(path)}) catch return;
    unwatched_len += line.len;
}

// The approver that is out to warn the user, while it runs. It may run for
// long: started at boot, it has nobody to tell until the user logs in.
var warner_pid: c.pid_t = 0;
var warner_fd: c_int = -1; // its pidfd: readable once it has exited

/// Has the approver program tell the user which paths are not watched: a
/// line in the log of a daemon in the background is a line nobody reads.
/// Does not wait for it.
fn warnUser() void {
    var head_buf: [64]u8 = undefined;
    const head = std.fmt.bufPrint(&head_buf, "fanguard-warning-v1\ncount={d}\n", .{n_unwatched}) catch unreachable;
    var to: c_int = -1;
    const pid = startApprover("warning", "", &to); // about paths of any profile
    if (pid < 0) {
        logmsg("warning: cannot start the approver to show this to the user: {s}", .{errstr()});
        return;
    }
    // Also here, so that stopWarner() finds the group however soon.
    _ = c.setpgid(pid, pid);
    writeAll(to, head);
    writeAll(to, unwatched[0..unwatched_len]);
    _ = c.close(to);
    warner_pid = pid;
    warner_fd = exitFd(pid);
}

/// Reaps the warning approver if it is done, or with `now` set kills it:
/// a warning from a fanguard that has stopped would no longer be true.
fn stopWarner(now: bool) void {
    if (warner_pid == 0) return;
    if (now) _ = c.kill(-warner_pid, c.SIGKILL);
    var r: c.pid_t = undefined;
    while (true) {
        r = c.waitpid(warner_pid, null, if (now) 0 else c.WNOHANG);
        if (!(r < 0 and errno() == c.EINTR)) break;
    }
    if (r == 0) return; // still at it
    warner_pid = 0;
    if (warner_fd >= 0) _ = c.close(warner_fd);
    warner_fd = -1;
}

// -------------------------------------------------------- one decision

/// Who opens what, as far as the system tells: the rest of a request.
pub const Access = struct {
    // "?" if unknown; see text.Request
    path: []const u8 = "?",
    exe: []const u8 = "?",
    comm: []const u8 = "?",
    fsid: u64 = 0,
    ppid: c.pid_t = -1,
    uid: i64 = -1,
    // for the above
    path_buf: [path_max]u8 = undefined,
    exe_buf: [path_max]u8 = undefined,
    comm_buf: [64]u8 = undefined,
};

var req_buf: [req_max]u8 = undefined;

fn handleEvent(ev: *const Event) void {
    const p = ev.profile.?;
    var st: Stat = undefined;
    if (!watch.stat(ev, &st)) return watch.respond(ev, false);
    if (cacheDenied(p, ev.pid, st.st_dev, st.st_ino)) return watch.respond(ev, false);

    const op = if (ev.is_exec) "exec" else "open";

    var rnd: [16]u8 = undefined;
    var a: Access = .{};
    if (c.getentropy(&rnd, rnd.len) < 0 or !watch.describe(ev, &a)) return watch.respond(ev, false);

    const ctime = if (macos) st.st_ctimespec else st.st_ctim;
    const req = text.buildRequest(.{
        .nonce = &rnd,
        .time = c.time(null),
        .host = host,
        .profile = p.name,
        .op = op,
        .path = a.path,
        .comm = a.comm,
        .exe = a.exe,
        .dev_major = @intCast(c.major(st.st_dev)),
        .dev_minor = @intCast(c.minor(st.st_dev)),
        .fsid = a.fsid,
        .ino = st.st_ino,
        .size = st.st_size,
        .ctime_s = ctime.tv_sec,
        .ctime_ns = @intCast(ctime.tv_nsec),
        .pid = ev.pid,
        .ppid = a.ppid,
        .uid = a.uid,
    }, &req_buf) orelse return watch.respond(ev, false);

    logmsg("request: {s} {f} (profile {s}) by pid {d} ({f})", .{ op, text.esc(a.path), p.name, ev.pid, text.esc(a.exe) });
    const allow = decide(ev, a.path, req);
    // The answer ends the event, and with it what `a` points into.
    watch.respond(ev, allow);

    if (!allow) cacheDeny(p, ev.pid, st.st_dev, st.st_ino, cfg.cache_s);
    if (allow and ev.is_exec) execGrantPut(p, ev.pid, st.st_dev, st.st_ino);
}

// ------------------------------------------------------ self-protection
//
// fanguard trusts a few files: its own executable, the approver, the
// enrolled public keys and the dongle's device. Whoever can change one of
// them gets past fanguard: an approver they wrote runs their code at every
// request (as root without --user), a key of theirs lets their own dongle
// sign, and an executable of theirs is what root starts next time. So each
// must be root's and writable only by root,
// and so must every folder on the way to it: whoever can write to a folder
// can rename the file in it away and put another in its place, whatever the
// file's own mode. A folder that others may write to is fine if it has the
// sticky bit, as /tmp does: then only the owner of an entry, root here, can
// rename or remove it. Symlinks on the way must be root's too, and the path
// to their target is checked the same way.
//
// This is checked at startup, before any mark exists. Once these files are
// safe from other users, only root can change them; fanguard does not try
// to defend against root.

const max_links = 16; // symlinks followed while checking one path
const others_write = c.S_IWGRP | c.S_IWOTH;

/// On macOS every serial device can be opened by anyone when it appears, and
/// there is no udev rule to say otherwise. dongleReady() takes the dongle's
/// for root each time it opens it, and looks at it then. Nothing else that
/// fanguard trusts may be a device.
fn deviceTakenOnOpen(st: *const Stat) bool {
    return macos and fileType(st) == c.S_IFCHR;
}

fn failWhy(why: *std.Io.Writer, comptime fmt: []const u8, path: []const u8) bool {
    why.print(fmt, .{text.esc(path)}) catch {};
    return false;
}

/// Checks every entry on the way to path, the last one included; if
/// may_be_missing, the last one need not exist (yet). On failure, says why
/// in `why`.
fn rootOnlyPath(path: []const u8, may_be_missing: bool, links: *u32, why: *std.Io.Writer) bool {
    var prefix: [path_max]u8 = undefined;
    var st: Stat = undefined;
    if (path.len == 0 or path[0] != '/' or path.len >= prefix.len) {
        why.print("not an absolute path of at most {d} bytes", .{path_max - 1}) catch {};
        return false;
    }
    if (c.stat("/", &st) < 0 or st.st_uid != 0 or modeHas(&st, others_write))
        return failWhy(why, "{f} can be written by users other than root", "/");

    var end: usize = 0;
    while (text.nextComponent(path, end)) |comp| {
        end = comp.end;
        const last = text.nextComponent(path, end) == null;
        @memcpy(prefix[0..end], path[0..end]);
        prefix[end] = 0;
        const here = prefix[0..end :0];
        if (c.lstat(here, &st) < 0) {
            if (last and may_be_missing and errno() == c.ENOENT) return true;
            why.print("cannot check {f}: {s}", .{ text.esc(here), errstr() }) catch {};
            return false;
        }
        if (st.st_uid != 0) return failWhy(why, "{f} is not owned by root", here);

        if (fileType(&st) == c.S_IFLNK) {
            // A symlink's own mode means nothing; where it points must
            // pass the same test.
            var target: [path_max]u8 = undefined;
            var joined: [path_max]u8 = undefined;
            links.* += 1;
            if (links.* > max_links) return failWhy(why, "too many symlinks on the way to {f}", here);
            var t: []const u8 = readLink(here, &target) orelse "";
            if (t.len == 0) return failWhy(why, "cannot read symlink {f}", here);
            // Relative to the folder that holds the link.
            if (t[0] != '/') t = text.joinPath(prefix[0..comp.start], t, &joined) orelse
                return failWhy(why, "path too long behind {f}", here);
            if (!rootOnlyPath(t, may_be_missing and last, links, why)) return false;
        } else if (modeHas(&st, others_write) and
            !(isDir(&st) and modeHas(&st, c.S_ISVTX) and !last) and
            !(last and deviceTakenOnOpen(&st)))
        {
            return failWhy(why, "{f} can be written by users other than root", here);
        }
    }
    return true;
}

/// False, after saying why on stderr, if `path` (the `what` of fanguard) is
/// not safe from other users.
fn rootOnlyPathOk(what: []const u8, path: []const u8, may_be_missing: bool) bool {
    var buf: [path_max * 3 + 64]u8 = undefined;
    var why: std.Io.Writer = .fixed(&buf);
    var links: u32 = 0;
    if (rootOnlyPath(path, may_be_missing, &links, &why)) return true;
    complain("{s} {f} is not protected from other users: {s}", .{ what, text.esc(path), why.buffered() });
    return false;
}

fn requireRootOnly(what: []const u8, path: []const u8, may_be_missing: bool) void {
    if (!rootOnlyPathOk(what, path, may_be_missing)) std.process.exit(1);
}

/// The executable that is running must be the one at the path checked.
fn checkSelf() void {
    var buf: [path_max]u8 = undefined;
    var running: Stat = undefined;
    var on_disk: Stat = undefined;
    const exe = watch.selfExe(&buf, &running) orelse {
        complain("cannot find my own executable: {s}", .{errstr()});
        std.process.exit(1);
    };
    requireRootOnly("executable", exe, false);
    if (c.stat(exe, &on_disk) < 0 or on_disk.st_dev != running.st_dev or on_disk.st_ino != running.st_ino) {
        complain("executable {f} was replaced while starting", .{text.esc(exe)});
        std.process.exit(1);
    }
}

fn checkApprover() void {
    var st: Stat = undefined;
    if (c.stat(cfg.approver, &st) < 0 or !isReg(&st) or !modeHas(&st, c.S_IXUSR)) {
        complain("approver {s} is not an executable file", .{cfg.approver});
        std.process.exit(1);
    }
    requireRootOnly("approver", cfg.approver, false);
}

// ------------------------------------------------------------- setup

fn resolveUser(user: [:0]const u8) void {
    const pw = c.getpwnam(user) orelse {
        complain("unknown user {s}", .{user});
        std.process.exit(1);
    };
    cfg.uid = pw.*.pw_uid;
    cfg.gid = pw.*.pw_gid;
    const home = gpa.dupeZ(u8, std.mem.span(@as([*:0]const u8, pw.*.pw_dir))) catch null;

    if (macos) {
        // The approver stays root there, and is told who is to see it: see
        // execApprover().
        _ = c.setenv("FANGUARD_USER", user, 1);
        cfg.home = home orelse "";
        return;
    }
    // Resolve supplementary groups now, so the forked child does not have
    // to read /etc/group (which might itself be a watched file).
    var ng: c_int = 0;
    _ = c.getgrouplist(user, cfg.gid, null, &ng);
    const groups = gpa.alloc(c.gid_t, @intCast(@max(ng, 1))) catch null;
    if (home == null or groups == null or c.getgrouplist(user, cfg.gid, groups.?.ptr, &ng) < 0) {
        complain("cannot resolve groups of {s}", .{user});
        std.process.exit(1);
    }
    cfg.home = home.?;
    cfg.groups = groups.?[0..@intCast(ng)];
}

fn stopOnSignal(_: std.posix.SIG) callconv(.c) void {
    stop.store(true, .monotonic);
}

/// Runs the daemon until SIGINT/SIGTERM; returns the process exit status.
pub fn run(conf: Config) u8 {
    cfg = .{
        .approver = conf.approver,
        .run_as = conf.run_as,
        .timeout_s = conf.timeout_s,
        .cache_s = conf.cache_s,
        .recursive = conf.recursive,
        .dongle = conf.dongle,
        .key_dir = conf.key_dir,
    };
    if (c.geteuid() != 0) {
        complain("must run as root ({s})", .{watch.needs_root});
        return 1;
    }

    // Everything that may read files from disk happens before the marks
    // exist: this daemon must never open a watched file itself, because it
    // would then be blocked waiting for its own answer.
    checkSelf();
    if (conf.enroll == null) checkApprover();
    // The device may be unplugged now; dongleReady() checks the device
    // itself each time it opens it.
    requireRootOnly("dongle", cfg.dongle, true);
    if (cfg.run_as) |user| resolveUser(user);
    c.tzset();
    self_pid = c.getpid();
    if (watch.hostId(&machine_id)) |id| host = id;

    onSignal(.INT, stopOnSignal);
    onSignal(.TERM, stopOnSignal);
    onSignal(.PIPE, std.posix.SIG.IGN);

    if (conf.enroll) |name| return enroll(name);

    n_profiles = @min(conf.profiles.len, profiles.len);
    for (profiles[0..n_profiles], conf.profiles[0..n_profiles]) |*p, named| {
        p.* = .{ .name = named.name };
        loadDongleKey(p);
    }
    if (!dongleReady()) logmsg("warning: every request is denied until the dongle is connected", .{});

    if (!watch.init()) return 1;
    var n_paths: usize = 0;
    for (profiles[0..n_profiles], conf.profiles[0..n_profiles]) |*p, named| {
        n_paths += named.paths.items.len;
        for (named.paths.items) |path| {
            if (!watch.add(p, std.mem.span(path))) noteUnwatched(std.mem.span(path));
        }
    }
    // Stopping here would leave the other paths without protection too, so
    // carry on with those, and make sure the user hears about the rest:
    // even with nothing left to watch, stay up for that.
    if (n_unwatched > 0) {
        logmsg("warning: {d} of the {d} path(s) to watch cannot be watched and " ++
            "are NOT protected", .{ n_unwatched, n_paths });
        warnUser();
    }
    const n_watched = watch.start() orelse {
        stopWarner(true);
        return 1;
    };
    logmsg("fanguard: {d} {s} active in {d} profile(s), approver {s}{s}{s}, approval by dongle", .{
        n_watched,                                     watch.unit,
        n_profiles,                                    cfg.approver,
        if (cfg.run_as != null) approver_user else "", cfg.run_as orelse "",
    });

    while (!stopping()) {
        while (!stopping()) handleEvent(&(eventPop() orelse break));
        if (stopping()) break;
        stopWarner(false);
        var fds: [watch.max_fds + 1]Pollfd = undefined;
        const n = watch.poll(&fds);
        fds[n] = .{ .fd = warner_fd, .events = c.POLLIN, .revents = 0 };
        // A warner without a descriptor is looked after now and then.
        const wait: c_int = if (watch.busy()) 0 else if (warner_pid != 0 and warner_fd < 0) 1000 else -1;
        if (waitFds(fds[0 .. n + 1], wait) < 0) {
            if (errno() == c.EINTR) continue;
            say("poll: {s}\n", .{errstr()});
            break;
        }
        watch.serve(fds[0..n]);
    }

    // Deny whatever is still queued. From here on everything is allowed
    // again.
    watch.stop();
    stopWarner(true);
    dongleClose();
    logmsg("fanguard: stopped", .{});
    return 0;
}
