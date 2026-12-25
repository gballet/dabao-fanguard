//! fanguard on Linux: fanotify *permission* events, and /proc for who is
//! asking. When a watched file is opened (or exec'd), the kernel holds the
//! opening process until src/daemon.zig has an answer; see `watch` there for
//! what this file gives it.
//!
//! Needs root: CAP_SYS_ADMIN for fanotify, plus CAP_DAC_READ_SEARCH
//! (open_by_handle_at) to follow files linked or moved in after startup.
//! Linux >= 5.3 (pidfd); FAN_OPEN_EXEC_PERM is used when the kernel supports
//! it (5.0+), and new files are followed when it supports
//! FAN_REPORT_DFID_NAME (5.9+). The kernel must be built with
//! CONFIG_FANOTIFY_ACCESS_PERMISSIONS (Debian, Ubuntu and Fedora kernels
//! are; Docker Desktop's is not).

const std = @import("std");
const c = @import("sys");
const config = @import("config.zig");
const daemon = @import("daemon.zig");
const text = @import("text.zig");

const Event = daemon.Event;
const Profile = daemon.Profile;
const Stat = daemon.Stat;
const errno = daemon.errno;
const errstr = daemon.errstr;
const logmsg = daemon.logmsg;
const esc = text.esc;
const gpa = daemon.gpa;
const path_max = daemon.path_max;

const max_fs = 16;
const scan_budget = 256; // folder entries scanned per event-loop turn

pub const needs_root = "fanotify permission events need CAP_SYS_ADMIN";
pub const unit = "mark(s)";

/// The fanotify groups of a profile.
pub const ProfileState = struct {
    fan_fd: c_int = -1, // permission events
    notif_fd: c_int = -1, // reports new files and folders; -1 if unsupported
};

pub const EventState = struct {
    fd: c_int, // the file, from fanotify
};

const open_perm: u64 = c.FAN_OPEN_PERM;
const open_exec_perm: u64 = c.FAN_OPEN_EXEC_PERM;
var perm_mask: u64 = 0; // permission events we subscribe to
var n_marks: usize = 0;

// ------------------------------------------------------- kernel response

fn answer(p: *const Profile, fd: c_int, allow: bool) void {
    const r: c.struct_fanotify_response = .{ .fd = fd, .response = @as(u32, if (allow) c.FAN_ALLOW else c.FAN_DENY) };
    if (c.write(p.watch.fan_fd, &r, @sizeOf(@TypeOf(r))) != @sizeOf(@TypeOf(r)))
        logmsg("warning: failed to send response: {s}", .{errstr()});
    _ = c.close(fd);
}

// --------------------------------------------------------------- marks

/// Adds a permission mark for profile p on dirfd/name, or on dirfd itself if
/// name is null. On a directory, FAN_EVENT_ON_CHILD covers the files
/// directly inside it. Opening the directory itself (ls) is not reported (no
/// FAN_ONDIR).
fn mark(p: *const Profile, dirfd: c_int, name: ?[*:0]const u8, is_dir: bool, label: []const u8) bool {
    while (true) {
        const mask = perm_mask | @as(u64, if (is_dir) c.FAN_EVENT_ON_CHILD else 0);
        const flags = @as(c_uint, c.FAN_MARK_ADD) | @as(c_uint, if (name != null) c.FAN_MARK_DONT_FOLLOW else 0) |
            @as(c_uint, if (is_dir) c.FAN_MARK_ONLYDIR else 0);
        if (c.fanotify_mark(p.watch.fan_fd, flags, mask, dirfd, name) == 0) {
            n_marks += 1;
            return true;
        }
        if (errno() == c.EINVAL and perm_mask & open_exec_perm != 0) {
            logmsg("note: kernel lacks FAN_OPEN_EXEC_PERM, watching opens only", .{});
            perm_mask &= ~open_exec_perm;
            continue;
        }
        const err = errno();
        logmsg("cannot watch {f}: {s}{s}", .{
            esc(label),
            errstr(),
            if (err == c.EINVAL) " (kernel built without CONFIG_FANOTIFY_ACCESS_PERMISSIONS?)" else "",
        });
        return false;
    }
}

/// Every open of a watched file passes here, the approver's included, before
/// the open returns. A regular file gets a mark of its own, in the profile
/// it was reached through, so it stays protected, and in that profile, if it
/// is later linked or moved elsewhere; this covers files created with open()
/// right away. Returns false if fd cannot be examined.
fn statAndMark(p: *const Profile, fd: c_int, st: *Stat) bool {
    if (c.fstat(fd, st) < 0) return false;
    if (daemon.isReg(st)) {
        var buf: [48]u8 = undefined;
        const label = std.fmt.bufPrint(&buf, "inode {d}", .{st.st_ino}) catch unreachable;
        _ = mark(p, fd, null, false, label);
    }
    return true;
}

// -------------------------------------------------------- reading events

const Metadata = c.struct_fanotify_event_metadata;

/// What one read from a fanotify group gave: events one after another, each
/// as long as it says.
const Events = struct {
    buf: [8192]u8 align(@alignOf(Metadata)) = undefined,
    len: usize = 0,
    at: usize = 0,

    const Entry = struct {
        meta: Metadata,
        /// What follows the metadata in the event.
        rest: []const u8,
    };

    /// The next event; null when there is none left that is whole. The
    /// kernel puts an event at a multiple of 4 bytes, which is not where
    /// the metadata, with its 64-bit mask, may be pointed at: it is copied.
    fn next(self: *Events) ?Entry {
        const left = self.buf[self.at..self.len];
        if (left.len < @sizeOf(Metadata)) return null;
        const meta = std.mem.bytesToValue(Metadata, left[0..@sizeOf(Metadata)]);
        if (meta.event_len < @sizeOf(Metadata) or meta.event_len > left.len) return null;
        if (meta.vers != c.FANOTIFY_METADATA_VERSION) {
            logmsg("fatal: fanotify ABI version mismatch", .{});
            std.process.exit(1);
        }
        self.at += meta.event_len;
        const rest = if (meta.metadata_len < meta.event_len) left[meta.metadata_len..meta.event_len] else left[0..0];
        return .{ .meta = meta, .rest = rest };
    }
};

fn drainEvents(p: *const Profile) void {
    var events: Events = .{};
    while (true) {
        const len = c.read(p.watch.fan_fd, &events.buf, events.buf.len);
        if (len < 0) {
            if (errno() == c.EINTR) continue;
            if (errno() != c.EAGAIN) logmsg("read(fanotify): {s}", .{errstr()});
            return;
        }
        if (len == 0) return;
        events.len = @intCast(len);
        events.at = 0;

        while (events.next()) |event| {
            const m = &event.meta;
            if (m.fd == c.FAN_NOFD) {
                logmsg("warning: fanotify queue overflow", .{});
                continue;
            }
            if (m.mask & perm_mask == 0) {
                _ = c.close(m.fd);
                continue;
            }
            var st: Stat = undefined;
            if (m.pid == daemon.self_pid) {
                _ = statAndMark(p, m.fd, &st);
                answer(p, m.fd, true);
                continue;
            }
            if (daemon.fromApprover(m.pid)) {
                _ = statAndMark(p, m.fd, &st);
                answer(p, m.fd, false);
                continue;
            }
            const is_exec = m.mask & open_exec_perm != 0;
            if (!is_exec and c.fstat(m.fd, &st) == 0 and daemon.execGrantTake(p, m.pid, st.st_dev, st.st_ino)) {
                answer(p, m.fd, true);
                continue;
            }
            daemon.eventPush(.{
                .profile = p,
                .pid = m.pid,
                .is_exec = is_exec,
                .deadline = std.math.maxInt(i64),
                .sys = .{ .fd = m.fd },
            });
        }
    }
}

pub const max_fds = 2 * config.max_profiles;

pub fn poll(fds: []daemon.Pollfd) usize {
    for (daemon.profiles[0..daemon.n_profiles], 0..) |*p, i| {
        fds[2 * i] = .{ .fd = p.watch.fan_fd, .events = c.POLLIN, .revents = 0 };
        fds[2 * i + 1] = .{ .fd = p.watch.notif_fd, .events = c.POLLIN, .revents = 0 };
    }
    return 2 * daemon.n_profiles;
}

/// Marks new files, answers or queues permission events, and scans a slice
/// of the folders still to do.
pub fn serve(fds: []const daemon.Pollfd) void {
    for (daemon.profiles[0..daemon.n_profiles], 0..) |*p, i| {
        if (fds[2 * i + 1].revents & c.POLLIN != 0) drainNotifications(p);
    }
    for (daemon.profiles[0..daemon.n_profiles], 0..) |*p, i| {
        if (fds[2 * i].revents & c.POLLIN != 0) drainEvents(p);
    }
    scanStep(scan_budget);
}

// ----------------------------------------------------------- marking
//
// A mark on a folder only covers opens made *through* that folder. A process
// running as the file's owner can hard-link or rename a protected file to
// somewhere else without opening it, then open it there and never be asked.
// So every protected file also gets a mark of its own (an inode mark), which
// follows the file through links and renames. The file keeps that mark,
// wherever it goes, until it is deleted or fanguard stops.
//
// Files and folders that appear after startup are marked two ways:
//   - a file created with open() raises a permission event in its folder,
//     and statAndMark() marks it before that open returns;
//   - a second, notification-only fanotify group reports entries that are
//     created, linked or moved into a watched folder, and followNew()
//     marks them (and, with --recursive, queues new folders for scanning).
// An entry linked or moved in can be linked out again before its report is
// handled. That window is short, but it exists.

/// A filesystem's id, as statfs() and fanotify's reports give it.
const Fsid = [8]u8;

comptime {
    std.debug.assert(@sizeOf(c.fsid_t) == @sizeOf(Fsid));
}

// open_by_handle_at() needs an fd on the same filesystem as the handle. It
// must not be O_PATH (the kernel rejects those here). Opening a watched
// folder is safe: folder opens are not reported without FAN_ONDIR.
const FsRef = struct { fsid: Fsid, fd: c_int };
var fs_refs: [max_fs]FsRef = undefined;
var n_fs_refs: usize = 0;

fn rememberFs(dir: [*:0]const u8) void {
    const fd = c.open(dir, c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW | c.O_CLOEXEC);
    if (fd < 0) return;
    var sfs: c.struct_statfs = undefined;
    if (c.fstatfs(fd, &sfs) == 0) {
        const fsid = std.mem.toBytes(sfs.f_fsid);
        for (fs_refs[0..n_fs_refs]) |ref| {
            if (std.mem.eql(u8, &ref.fsid, &fsid)) break;
        } else if (n_fs_refs == max_fs) {
            logmsg("warning: too many filesystems; new files under {f} are " ++
                "covered only through their folder", .{esc(std.mem.span(dir))});
        } else {
            fs_refs[n_fs_refs] = .{ .fsid = fsid, .fd = fd };
            n_fs_refs += 1;
            return;
        }
    }
    _ = c.close(fd);
}

fn followFolder(p: *const Profile, dir: [:0]const u8) void {
    if (p.watch.notif_fd < 0) return;
    if (c.fanotify_mark(
        p.watch.notif_fd,
        c.FAN_MARK_ADD | c.FAN_MARK_ONLYDIR | c.FAN_MARK_DONT_FOLLOW,
        c.FAN_CREATE | c.FAN_MOVED_TO | c.FAN_ONDIR,
        c.AT_FDCWD,
        dir,
    ) < 0) {
        logmsg("warning: cannot follow new files in {f}: {s}", .{ esc(dir), errstr() });
        return;
    }
    rememberFs(dir);
}

// Folders still to be listed. Scanning runs in slices of `scan_budget`
// entries, so a large folder added at run time does not hold up permission
// events, approver deadlines or shutdown. Each folder is marked and followed
// when it is queued, before it is listed, so entries created meanwhile are
// either listed or reported. Only stats and lists: it never opens a file, so
// it cannot block on its own marks.
const ScanJob = struct {
    profile: *const Profile,
    path: [:0]u8,
    dev: c.dev_t, // stay on this filesystem
};
var scan_queue: std.ArrayList(ScanJob) = .empty;
var scan_cur: ScanJob = undefined;
var scan_dir: ?*c.DIR = null; // listing of scan_cur, if one is in progress

fn scanPending() bool {
    return scan_dir != null or scan_queue.items.len > 0;
}

/// Marks and follows a folder and queues it to be listed. Returns false,
/// after logging why, if the folder is not watched.
fn scanPush(p: *const Profile, path: []const u8, dev: c.dev_t) bool {
    const copy = gpa.dupeZ(u8, path) catch return outOfMemory(path);
    scan_queue.ensureUnusedCapacity(gpa, 1) catch {
        gpa.free(copy);
        return outOfMemory(path);
    };
    if (!mark(p, c.AT_FDCWD, copy, true, copy)) {
        gpa.free(copy);
        return false;
    }
    followFolder(p, copy);
    scan_queue.appendAssumeCapacity(.{ .profile = p, .path = copy, .dev = dev });
    return true;
}

fn outOfMemory(path: []const u8) bool {
    logmsg("warning: out of memory, not watching {f}", .{esc(path)});
    return false;
}

/// Starts listing the next queued folder. A folder that cannot be listed
/// keeps its mark, so its files are still covered through it.
fn scanNextDir() void {
    while (scan_dir == null) {
        scan_cur = scan_queue.pop() orelse return;
        const fd = c.open(scan_cur.path, c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW | c.O_CLOEXEC);
        if (fd >= 0) {
            scan_dir = c.fdopendir(fd);
            if (scan_dir != null) return;
        }
        logmsg("warning: cannot list {f}: {s}; its files are covered " ++
            "only through it", .{ esc(scan_cur.path), errstr() });
        if (fd >= 0) _ = c.close(fd);
        gpa.free(scan_cur.path);
    }
}

fn scanStep(budget: usize) void {
    var left = budget;
    while (left > 0 and !daemon.stopping()) : (left -= 1) {
        if (scan_dir == null) scanNextDir();
        const dir = scan_dir orelse return;
        std.c._errno().* = 0;
        const de: *c.struct_dirent = c.readdir(dir) orelse {
            if (errno() != 0) logmsg("warning: cannot list {f}: {s}", .{ esc(scan_cur.path), errstr() });
            _ = c.closedir(dir);
            scan_dir = null;
            gpa.free(scan_cur.path);
            continue;
        };
        const entry: [*:0]const u8 = @ptrCast(&de.d_name);
        const name = std.mem.span(entry);
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
        var st: Stat = undefined;
        if (c.fstatat(c.dirfd(dir), entry, &st, c.AT_SYMLINK_NOFOLLOW) < 0) continue; // already gone
        const is_dir = daemon.isDir(&st);
        if (!daemon.isReg(&st) and !(is_dir and daemon.cfg.recursive and st.st_dev == scan_cur.dev)) continue;
        var buf: [path_max]u8 = undefined;
        const path = text.joinPath(scan_cur.path, name, &buf) orelse {
            logmsg("warning: path too long, not watching {f}", .{esc(name)});
            continue;
        };
        if (is_dir)
            _ = scanPush(scan_cur.profile, path, st.st_dev)
        else
            _ = mark(scan_cur.profile, c.dirfd(dir), entry, false, path);
    }
}

pub fn add(p: *const Profile, named: [:0]const u8) bool {
    // Resolve symlinks in a path that was named; inside a folder, the scan
    // does not follow them.
    var buf: [path_max]u8 = undefined;
    var st: Stat = undefined;
    if (c.realpath(named, &buf) == null or c.stat(&buf, &st) < 0) {
        logmsg("cannot watch {f}: {s}", .{ esc(named), errstr() });
        return false;
    }
    const real = std.mem.span(@as([*:0]const u8, @ptrCast(&buf)));
    if (daemon.isDir(&st)) return scanPush(p, real, st.st_dev);
    return mark(p, c.AT_FDCWD, real, false, real);
}

// The record of a new entry: struct fanotify_event_info_fid, which is a
// header of 4 bytes and the filesystem's id, then the folder's handle (a
// struct file_handle), then the entry's name; text.dfidName() has checked it.
const record_fsid = 4;
const record_handle = record_fsid + @sizeOf(Fsid);

comptime {
    std.debug.assert(@offsetOf(c.struct_fanotify_event_info_fid, "fsid") == record_fsid);
    std.debug.assert(@sizeOf(c.struct_fanotify_event_info_fid) == record_handle);
}

/// name: the entry name from the event record, checked by text.dfidName().
fn followNew(p: *const Profile, record: []const u8, name: [:0]const u8) void {
    const fsid = record[record_fsid..record_handle];
    const mnt = for (fs_refs[0..n_fs_refs]) |ref| {
        if (std.mem.eql(u8, &ref.fsid, fsid)) break ref.fd;
    } else return;
    // A copy of the handle (two numbers, then as many bytes as the first
    // says, which text.dfidName() found to be there), where the numbers are
    // as open_by_handle_at() must find them: in the buffer, they need not be.
    const head = @sizeOf(c.struct_file_handle);
    var handle: [head + c.MAX_HANDLE_SZ]u8 align(@alignOf(c.struct_file_handle)) = undefined;
    const size = head + @as(usize, std.mem.readInt(u32, record[record_handle..][0..4], .native));
    if (size > handle.len) return;
    @memcpy(handle[0..size], record[record_handle..][0..size]);
    const dfd = c.open_by_handle_at(mnt, @ptrCast(&handle), c.O_PATH | c.O_DIRECTORY | c.O_CLOEXEC);
    if (dfd < 0) {
        // ESTALE: the folder is already gone. Anything else (EPERM without
        // CAP_DAC_READ_SEARCH, EMFILE, ...) leaves the new entry unmarked,
        // so say so.
        if (errno() != c.ESTALE) logmsg("warning: cannot follow new entry {f}: {s}", .{ esc(name), errstr() });
        return;
    }
    defer _ = c.close(dfd);

    var st: Stat = undefined;
    if (c.fstatat(dfd, name, &st, c.AT_SYMLINK_NOFOLLOW) != 0) return;
    const is_reg = daemon.isReg(&st);
    if (!is_reg and !(daemon.isDir(&st) and daemon.cfg.recursive)) return;

    var lnk: [64]u8 = undefined;
    var dir_buf: [path_max]u8 = undefined;
    var path_buf: [path_max]u8 = undefined;
    const dir = daemon.readLink(std.fmt.bufPrintZ(&lnk, "/proc/self/fd/{d}", .{dfd}) catch unreachable, &dir_buf);
    const full = if (dir) |d| text.joinPath(d, name, &path_buf) else null;
    if (is_reg) {
        _ = mark(p, dfd, name, false, full orelse name);
    } else if (full) |folder| {
        _ = scanPush(p, folder, st.st_dev);
    } else {
        logmsg("warning: path too long, not watching {f}", .{esc(name)});
    }
}

/// Handles one buffer of reports per call. Whatever is left keeps the
/// descriptor readable, so the event loop comes back to it after serving
/// permission events and deadlines.
fn drainNotifications(p: *Profile) void {
    var events: Events = .{};
    const len = while (true) {
        const n = c.read(p.watch.notif_fd, &events.buf, events.buf.len);
        if (!(n < 0 and errno() == c.EINTR)) break n;
    };
    if (len < 0) {
        if (errno() != c.EAGAIN) {
            // Not expected for a group that reports no fds; stop rather
            // than spin on a descriptor that stays readable.
            logmsg("warning: read(fanotify notifications): {s}; no longer " ++
                "following new files of profile {s}", .{ errstr(), p.name });
            _ = c.close(p.watch.notif_fd);
            p.watch.notif_fd = -1;
        }
        return;
    }
    events.len = @intCast(len);
    while (events.next()) |event| {
        const name = text.dfidName(event.rest, c.FAN_EVENT_INFO_TYPE_DFID_NAME) orelse continue;
        followNew(p, event.rest, name);
    }
}

// ---------------------------------------------------- start and stop

/// open_by_handle_at(), which followNew() relies on, needs
/// CAP_DAC_READ_SEARCH. Root has it unless a service manager dropped it.
fn hasCap(cap: u6) bool {
    var buf: [8192]u8 = undefined;
    const status = daemon.readSmall("/proc/self/status", &buf) orelse return false;
    const eff = text.parseCapEff(status) orelse return false;
    return eff >> cap & 1 != 0;
}

pub fn init() bool {
    var follow = hasCap(c.CAP_DAC_READ_SEARCH);
    if (!follow) logmsg("note: no CAP_DAC_READ_SEARCH, cannot follow new files", .{});
    for (daemon.profiles[0..daemon.n_profiles]) |*p| {
        // FAN_UNLIMITED_QUEUE matters: when the queue overflows, the kernel
        // drops permission events, and a dropped event means the access is
        // allowed.
        p.watch.fan_fd = c.fanotify_init(
            c.FAN_CLASS_CONTENT | c.FAN_CLOEXEC | c.FAN_NONBLOCK | c.FAN_UNLIMITED_QUEUE | c.FAN_UNLIMITED_MARKS,
            c.O_RDONLY | c.O_LARGEFILE | c.O_CLOEXEC,
        );
        if (p.watch.fan_fd < 0) {
            daemon.say("fanotify_init: {s}\n", .{errstr()});
            return false;
        }
        if (!follow) continue;
        p.watch.notif_fd = c.fanotify_init(
            c.FAN_CLASS_NOTIF | c.FAN_CLOEXEC | c.FAN_NONBLOCK | c.FAN_UNLIMITED_QUEUE | c.FAN_UNLIMITED_MARKS |
                c.FAN_REPORT_DFID_NAME,
            c.O_RDONLY | c.O_CLOEXEC,
        );
        if (p.watch.notif_fd < 0) {
            logmsg("note: kernel cannot report new files (needs Linux 5.9)", .{});
            follow = false;
        }
    }
    if (!follow)
        logmsg("note: files linked or moved into a watched folder later " ++
            "are covered only through that folder", .{});

    perm_mask = open_perm | open_exec_perm;
    return true;
}

/// Lists the folders that were named, to mark the files in them.
pub fn start() ?usize {
    while (scanPending() and !daemon.stopping()) scanStep(scan_budget);
    return n_marks;
}

pub fn busy() bool {
    return scanPending();
}

/// Closing the groups removes the marks.
pub fn stop() void {
    for (daemon.profiles[0..daemon.n_profiles]) |*p| drainEvents(p);
    while (daemon.eventPop()) |ev| answer(ev.profile.?, ev.sys.fd, false);
    for (daemon.profiles[0..daemon.n_profiles]) |*p| _ = c.close(p.watch.fan_fd);
}

// ------------------------------------------------------- one event

pub fn stat(ev: *const Event, st: *Stat) bool {
    return statAndMark(ev.profile.?, ev.sys.fd, st);
}

fn euidOf(pid: c.pid_t) i64 {
    var name: [64]u8 = undefined;
    var buf: [4096]u8 = undefined;
    const status = daemon.readSmall(std.fmt.bufPrintZ(&name, "/proc/{d}/status", .{pid}) catch unreachable, &buf) orelse
        return -1;
    return text.parseEuid(status) orelse -1;
}

pub fn describe(ev: *const Event, a: *daemon.Access) bool {
    var name: [64]u8 = undefined;
    if (daemon.readLink(std.fmt.bufPrintZ(&name, "/proc/self/fd/{d}", .{ev.sys.fd}) catch unreachable, &a.path_buf)) |link|
        a.path = link;
    if (daemon.readLink(std.fmt.bufPrintZ(&name, "/proc/{d}/exe", .{ev.pid}) catch unreachable, &a.exe_buf)) |link|
        a.exe = link;
    if (daemon.readSmall(std.fmt.bufPrintZ(&name, "/proc/{d}/comm", .{ev.pid}) catch unreachable, &a.comm_buf)) |comm| {
        if (comm.len > 0) a.comm = comm;
    }

    var sfs: c.struct_statfs = undefined;
    if (c.fstatfs(ev.sys.fd, &sfs) < 0) return false;
    a.fsid = @bitCast(std.mem.toBytes(sfs.f_fsid));
    a.ppid = parentOf(ev.pid);
    a.uid = euidOf(ev.pid);
    return true;
}

pub fn respond(ev: *const Event, allow: bool) void {
    answer(ev.profile.?, ev.sys.fd, allow);
}

// ------------------------------------------------------------- /proc

pub fn parentOf(pid: c.pid_t) c.pid_t {
    var name: [64]u8 = undefined;
    var buf: [1024]u8 = undefined;
    const stat_text = daemon.readSmall(std.fmt.bufPrintZ(&name, "/proc/{d}/stat", .{pid}) catch unreachable, &buf) orelse
        return -1;
    return text.parsePpid(stat_text) orelse -1;
}

pub fn selfExe(buf: []u8, running: *Stat) ?[:0]u8 {
    const exe = daemon.readLink("/proc/self/exe", buf[0 .. buf.len - 1]) orelse return null;
    if (c.stat("/proc/self/exe", running) < 0) return null;
    buf[exe.len] = 0;
    return buf[0..exe.len :0];
}

pub fn hostId(buf: []u8) ?[]const u8 {
    var id: []const u8 = daemon.readSmall("/etc/machine-id", buf) orelse return null;
    while (id.len > 0 and id[id.len - 1] <= ' ') id = id[0 .. id.len - 1];
    return if (id.len > 0) id else null;
}
