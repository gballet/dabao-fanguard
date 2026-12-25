//! fanguard on macOS: Endpoint Security for the opens and execs of watched
//! files, and for who is asking. See `watch` in src/daemon.zig for what this
//! file gives it. Where it differs from fanotify (src/linux.zig):
//!
//! - Events are selected by path, not by file. The client turns its "muting"
//!   of target paths around (es_invert_muting), so that it is sent the
//!   events about the paths it names and no others; it names the watched
//!   paths, and every folder on the way to them. src/paths.zig keeps that
//!   list, and says which profiles watch the file of an event. For a watched
//!   file to stay watched wherever it goes, the renames, hard links and
//!   clones of what is on the list are held as well, and the new path is put
//!   on the list before they are let through. A name that a file already had
//!   when fanguard started (a second hard link) is not known, and not
//!   watched.
//!
//! - Events arrive one at a time on a thread of Endpoint Security's, in the
//!   handler given to es_new_client(). That thread answers at once what
//!   needs no approval, and hands the rest to the main thread, where
//!   daemon.zig asks the dongle: through `handed`, and a byte in a pipe to
//!   wake it. The list of paths is the main thread's until es_subscribe(),
//!   and the handler thread's from then on.
//!
//! - Every event has a deadline, and a client that misses one is killed. It
//!   goes along with the event (Event.deadline), and daemon.zig denies in
//!   time.
//!
//! Needs root, macOS 13, the entitlement
//! com.apple.developer.endpoint-security.client in the code signature, and
//! Full Disk Access for the executable; see "macOS" in README.md.

const std = @import("std");
const c = @import("sys");
const daemon = @import("daemon.zig");
const paths = @import("paths.zig");
const text = @import("text.zig");

const Event = daemon.Event;
const Profile = daemon.Profile;
const Stat = daemon.Stat;
const errstr = daemon.errstr;
const logmsg = daemon.logmsg;
const esc = text.esc;
const gpa = daemon.gpa;

const Message = c.es_message_t;
const File = c.es_file_t;

pub const needs_root = "an Endpoint Security client has to be";
pub const unit = "path(s)";

/// The paths of a profile are in `watched`.
pub const ProfileState = struct {};

pub const EventState = struct {
    msg: *const Message, // retained until it is answered
    file: *const File, // the file in it that is watched
    /// Bit i: profiles[i] watches the file as well, and is asked once the
    /// event's profile has approved.
    later: u32,
};

// ------------------------------------------- Endpoint Security's functions
//
// Those of ESClient.h that are called here, as that header declares them.
// It is not translated with the rest of Endpoint Security (see build.zig):
// the handler that es_new_client() takes is a block.

const Client = opaque {};

extern "c" fn es_new_client(client: *?*Client, handler: *const Block) c.es_new_client_result_t;
extern "c" fn es_delete_client(client: ?*Client) c.es_return_t;
extern "c" fn es_subscribe(client: *Client, events: [*]const c.es_event_type_t, event_count: u32) c.es_return_t;
extern "c" fn es_unsubscribe_all(client: *Client) c.es_return_t;
extern "c" fn es_respond_auth_result(client: *Client, message: *const Message, result: c.es_auth_result_t, cache: bool) c.es_respond_result_t;
extern "c" fn es_respond_flags_result(client: *Client, message: *const Message, authorized_flags: u32, cache: bool) c.es_respond_result_t;
extern "c" fn es_mute_path(client: *Client, path: [*:0]const u8, type: c.es_mute_path_type_t) c.es_return_t;
extern "c" fn es_unmute_all_target_paths(client: *Client) c.es_return_t;
extern "c" fn es_invert_muting(client: *Client, mute_type: c.es_mute_inversion_type_t) c.es_return_t;

/// A block that captures nothing, as the compilers for macOS lay one out (a
/// "global block" of the blocks ABI): what it is, flags that say so, the
/// function to call, which gets the block itself first, and its size. The
/// handler that es_new_client() takes is one.
const Block = extern struct {
    isa: *const anyopaque,
    flags: c_int = is_global,
    reserved: c_int = 0,
    invoke: *const fn (*const Block, *Client, *const Message) callconv(.c) void,
    descriptor: *const Descriptor = &.{},

    const Descriptor = extern struct {
        reserved: c_ulong = 0,
        size: c_ulong = @sizeOf(Block),
    };
    const is_global = 1 << 28;
};

extern "c" var _NSConcreteGlobalBlock: [32]?*anyopaque;

const handler: Block = .{ .isa = &_NSConcreteGlobalBlock, .invoke = handle };

fn handle(_: *const Block, _: *Client, msg: *const Message) callconv(.c) void {
    onMessage(msg);
}

// ------------------------------------------------------------------ state

var client: ?*Client = null;
var timebase: c.mach_timebase_info_data_t = .{ .numer = 1, .denom = 1 };
var n_paths: usize = 0;
// handler thread to main thread
var wake_rd: c_int = -1;
var wake_wr: c_int = -1;

/// The watched paths. Not safe to use from two threads at once.
var watched: paths.Set = .{ .gpa = gpa };

/// An event that needs approval, on its way to the main thread.
const Handed = struct {
    msg: *const Message, // retained
    file: *const File, // the watched file in it
    profiles: u32, // bit i: profiles[i] watches that file
    is_exec: bool,
};
var handed: std.ArrayList(Handed) = .empty;
var handed_lock: c.pthread_mutex_t = undefined; // made in init()

fn strOf(t: c.es_string_token_t) []const u8 {
    return if (t.length == 0) "" else t.data[0..t.length];
}

/// Any thread. Never cached: every access takes a press of its own.
fn answer(msg: *const Message, allow: bool) void {
    const r = if (msg.event_type == c.ES_EVENT_TYPE_AUTH_OPEN)
        es_respond_flags_result(client.?, msg, if (allow) std.math.maxInt(u32) else 0, false)
    else
        es_respond_auth_result(
            client.?,
            msg,
            @as(c.es_auth_result_t, if (allow) c.ES_AUTH_RESULT_ALLOW else c.ES_AUTH_RESULT_DENY),
            false,
        );
    if (r != c.ES_RESPOND_RESULT_SUCCESS)
        logmsg("warning: failed to send response (Endpoint Security error {d})", .{r});
}

// ----------------------------------------------------- the handler thread

/// Set when Endpoint Security did not take a path: what is there is then not
/// watched, whatever the list says.
var select_failed = false;

/// With target path muting turned around, a "muted" path is a selected one.
fn selectPath(path: [*:0]const u8, prefix: bool) void {
    const kind: c.es_mute_path_type_t = if (prefix) c.ES_MUTE_PATH_TYPE_TARGET_PREFIX else c.ES_MUTE_PATH_TYPE_TARGET_LITERAL;
    if (es_mute_path(client.?, path, kind) != c.ES_RETURN_SUCCESS) select_failed = true;
}

/// What is at `from` is about to be at dir/name (at dir, if name is empty):
/// as well, or with `gone` instead. What is watched at `from` is watched
/// there before it gets there. False if that cannot be done: then it must
/// not get there.
fn follow(from: *const File, dir: []const u8, name: []const u8, gone: bool) bool {
    select_failed = false;
    if (watched.follow(strOf(from.path), daemon.isDir(&from.stat), dir, name, gone, selectPath) and !select_failed)
        return true;
    logmsg("denied: a rename, link or clone of {f}, which cannot be followed there: too " ++
        "many watched files have moved, or the path is too long", .{esc(strOf(from.path))});
    return false;
}

fn onMessage(msg: *const Message) void {
    var file: ?*const File = null;
    var is_exec = false;
    var ok = true;

    switch (msg.event_type) {
        c.ES_EVENT_TYPE_AUTH_OPEN => file = msg.event.open.file,
        c.ES_EVENT_TYPE_AUTH_EXEC => {
            file = msg.event.exec.target.*.executable;
            is_exec = true;
        },
        c.ES_EVENT_TYPE_AUTH_RENAME => {
            const e = &msg.event.rename;
            ok = if (e.destination_type == c.ES_DESTINATION_TYPE_EXISTING_FILE)
                follow(e.source, strOf(e.destination.existing_file.*.path), "", true)
            else
                follow(e.source, strOf(e.destination.new_path.dir.*.path), strOf(e.destination.new_path.filename), true);
        },
        c.ES_EVENT_TYPE_AUTH_LINK => {
            const e = &msg.event.link;
            ok = follow(e.source, strOf(e.target_dir.*.path), strOf(e.target_filename), false);
        },
        c.ES_EVENT_TYPE_AUTH_CLONE => {
            const e = &msg.event.clone;
            ok = follow(e.source, strOf(e.target_dir.*.path), strOf(e.target_name), false);
        },
        c.ES_EVENT_TYPE_AUTH_COPYFILE => {
            const e = &msg.event.copyfile;
            ok = if (e.target_file != null)
                follow(e.source, strOf(e.target_file.*.path), "", false)
            else
                follow(e.source, strOf(e.target_dir.*.path), strOf(e.target_name), false);
        },
        c.ES_EVENT_TYPE_AUTH_EXCHANGEDATA => {
            // The two files swap what is in them.
            const e = &msg.event.exchangedata;
            ok = follow(e.file1, strOf(e.file2.*.path), "", false) and
                follow(e.file2, strOf(e.file1.*.path), "", false);
        },
        else => return, // not subscribed to
    }

    // A folder is not asked about: listing it shows no file's content.
    var watching: u32 = 0;
    if (file) |f| {
        if (!daemon.isDir(&f.stat)) watching = watched.cover(strOf(f.path));
    }
    // A script run by its name: the program is its interpreter.
    if (is_exec and watching == 0 and msg.version >= 2) {
        if (@as(?*const File, msg.event.exec.unnamed_0.unnamed_0.script)) |script| {
            file = script;
            watching = watched.cover(strOf(script.path));
        }
    }
    // This daemon's own opens are let through, as on Linux.
    if (!ok or watching == 0 or c.audit_token_to_pid(msg.process.*.audit_token) == daemon.self_pid)
        return answer(msg, ok);

    c.es_retain_message(msg);
    _ = c.pthread_mutex_lock(&handed_lock);
    const queued = handed.append(gpa, .{ .msg = msg, .file = file.?, .profiles = watching, .is_exec = is_exec });
    _ = c.pthread_mutex_unlock(&handed_lock);
    queued catch {
        answer(msg, false); // fail closed
        c.es_release_message(msg);
        return;
    };
    // A pipe that is full has woken the main thread already.
    _ = c.write(wake_wr, "", 1);
}

// -------------------------------------------------------- start and stop

fn whyNoClient(r: c.es_new_client_result_t) []const u8 {
    return switch (r) {
        c.ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED => "this executable is not signed with the entitlement " ++
            "com.apple.developer.endpoint-security.client",
        c.ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED => "this executable has no Full Disk Access: give it in System Settings, " ++
            "Privacy & Security, Full Disk Access",
        c.ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED => "it takes root",
        c.ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS => "there are too many clients already",
        else => "internal error",
    };
}

pub fn init() bool {
    var ends: [2]c_int = undefined;
    if (c.pipe(&ends) < 0) {
        daemon.say("pipe: {s}\n", .{errstr()});
        return false;
    }
    for (ends) |fd| {
        _ = c.fcntl(fd, c.F_SETFD, @as(c_int, c.FD_CLOEXEC));
        _ = c.fcntl(fd, c.F_SETFL, @as(c_int, c.O_NONBLOCK));
    }
    wake_rd = ends[0];
    wake_wr = ends[1];
    _ = c.mach_timebase_info(&timebase);
    _ = c.pthread_mutex_init(&handed_lock, null);
    watched.recursive = daemon.cfg.recursive;

    const r = es_new_client(&client, &handler);
    if (r != c.ES_NEW_CLIENT_RESULT_SUCCESS) {
        daemon.complain("cannot become an Endpoint Security client: {s} (see \"macOS\" in README.md)", .{whyNoClient(r)});
        return false;
    }
    // Sent from here on: the events about the paths given to es_mute_path(),
    // and no others. A new client has paths muted already, which would be
    // selected once turned around: those are dropped first.
    if (es_unmute_all_target_paths(client.?) != c.ES_RETURN_SUCCESS or
        es_invert_muting(client.?, c.ES_MUTE_INVERSION_TYPE_TARGET_PATH) != c.ES_RETURN_SUCCESS)
    {
        daemon.complain("Endpoint Security does not select events by path here", .{});
        return false;
    }
    return true;
}

/// Which of the profiles p is.
fn indexOf(p: *const Profile) u5 {
    return @intCast((@intFromPtr(p) - @intFromPtr(&daemon.profiles)) / @sizeOf(Profile));
}

pub fn add(p: *const Profile, named: [:0]const u8) bool {
    // The path as the kernel spells it, which is how events name the file:
    // symlinks resolved, upper and lower case as stored. Nothing is
    // subscribed to yet, so this open is not held up.
    var buf: [daemon.path_max]u8 = undefined;
    var st: Stat = undefined;
    const fd = c.open(named, c.O_EVTONLY | c.O_CLOEXEC);
    if (fd < 0 or c.fstat(fd, &st) < 0 or c.fcntl(fd, c.F_GETPATH, @as([*]u8, &buf)) < 0) {
        logmsg("cannot watch {f}: {s}", .{ esc(named), errstr() });
        if (fd >= 0) _ = c.close(fd);
        return false;
    }
    _ = c.close(fd);
    const real = std.mem.span(@as([*:0]const u8, @ptrCast(&buf)));

    select_failed = false;
    if (!watched.add(indexOf(p), real, daemon.isDir(&st), selectPath) or select_failed) {
        logmsg("cannot watch {f}: Endpoint Security does not take the path, or too " ++
            "many are watched", .{esc(real)});
        return false;
    }
    if (!daemon.isDir(&st) and st.st_nlink > 1)
        logmsg("warning: {f} has {d} names (hard links); it is watched under this one, " ++
            "and not under those it had before fanguard started", .{ esc(real), st.st_nlink });
    n_paths += 1;
    return true;
}

pub fn start() ?usize {
    const events = [_]c.es_event_type_t{
        c.ES_EVENT_TYPE_AUTH_OPEN,         c.ES_EVENT_TYPE_AUTH_EXEC,
        // What takes a watched file elsewhere, or its content.
        c.ES_EVENT_TYPE_AUTH_RENAME,       c.ES_EVENT_TYPE_AUTH_LINK,
        c.ES_EVENT_TYPE_AUTH_CLONE,        c.ES_EVENT_TYPE_AUTH_COPYFILE,
        c.ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
    };
    if (es_subscribe(client.?, &events, events.len) != c.ES_RETURN_SUCCESS) {
        daemon.complain("Endpoint Security refuses the subscription", .{});
        return null;
    }
    return n_paths;
}

/// Takes what the handler thread has handed over; the caller frees it.
fn takeHanded() std.ArrayList(Handed) {
    _ = c.pthread_mutex_lock(&handed_lock);
    defer _ = c.pthread_mutex_unlock(&handed_lock);
    const list = handed;
    handed = .empty;
    return list;
}

pub fn stop() void {
    _ = es_unsubscribe_all(client.?);
    var list = takeHanded();
    defer list.deinit(gpa);
    for (list.items) |h| {
        answer(h.msg, false);
        c.es_release_message(h.msg);
    }
    while (daemon.eventPop()) |ev| respond(&ev, false);
    _ = es_delete_client(client);
}

// --------------------------------------------------------- the main thread

/// When Endpoint Security stops waiting, on the clock of daemon.nowMs().
fn deadlineOf(msg: *const Message) i64 {
    const left: u128 = msg.deadline -| c.mach_absolute_time();
    const ms = left * timebase.numer / @max(timebase.denom, 1) / 1_000_000;
    return daemon.nowMs() +| std.math.lossyCast(i64, ms);
}

/// An event for the dongle, unless it can be answered at once.
fn arrive(ev: Event) void {
    const file = ev.sys.file;
    if (daemon.fromApprover(ev.pid))
        respond(&ev, false)
    else if (!ev.is_exec and daemon.execGrantTake(ev.profile.?, ev.pid, file.stat.st_dev, file.stat.st_ino))
        respond(&ev, true)
    else
        daemon.eventPush(ev);
}

pub const max_fds = 1;

pub fn poll(fds: []daemon.Pollfd) usize {
    fds[0] = .{ .fd = wake_rd, .events = c.POLLIN, .revents = 0 };
    return 1;
}

pub fn serve(fds: []const daemon.Pollfd) void {
    if (fds[0].revents & c.POLLIN == 0) return;
    var bytes: [64]u8 = undefined;
    while (c.read(wake_rd, &bytes, bytes.len) > 0) {}
    var list = takeHanded();
    defer list.deinit(gpa);
    for (list.items) |h| arrive(.{
        .profile = &daemon.profiles[@ctz(h.profiles)],
        .pid = c.audit_token_to_pid(h.msg.process.*.audit_token),
        .is_exec = h.is_exec,
        .deadline = deadlineOf(h.msg),
        .sys = .{ .msg = h.msg, .file = h.file, .later = h.profiles & (h.profiles -% 1) },
    });
}

pub fn busy() bool {
    return false;
}

pub fn stat(ev: *const Event, st: *Stat) bool {
    st.* = ev.sys.file.stat;
    return true;
}

/// All of it is in the event, as it was when the kernel held the process.
pub fn describe(ev: *const Event, a: *daemon.Access) bool {
    const msg = ev.sys.msg;
    const file = ev.sys.file;
    a.path = strOf(file.path);
    a.exe = strOf(msg.process.*.executable.*.path);
    const n = c.proc_name(ev.pid, &a.comm_buf, a.comm_buf.len);
    if (n > 0) a.comm = a.comm_buf[0..@min(@as(usize, @intCast(n)), a.comm_buf.len)];
    // Of the two halves of a volume's fsid, the one that tells volumes
    // apart is its device number.
    a.fsid = @as(u32, @bitCast(file.stat.st_dev));
    a.ppid = msg.process.*.ppid;
    a.uid = c.audit_token_to_euid(msg.process.*.audit_token);
    return true;
}

pub fn respond(ev: *const Event, allow: bool) void {
    if (allow and ev.sys.later != 0) {
        // Another profile watches the file, and is asked next.
        var next = ev.*;
        next.profile = &daemon.profiles[@ctz(ev.sys.later)];
        next.sys.later = ev.sys.later & (ev.sys.later -% 1);
        arrive(next);
        return;
    }
    answer(ev.sys.msg, allow);
    c.es_release_message(ev.sys.msg);
}

// --------------------------------------------------------------- libproc

pub fn parentOf(pid: c.pid_t) c.pid_t {
    var info: c.struct_proc_bsdinfo = undefined;
    if (c.proc_pidinfo(pid, c.PROC_PIDTBSDINFO, 0, &info, @sizeOf(c.struct_proc_bsdinfo)) != @sizeOf(c.struct_proc_bsdinfo))
        return -1;
    return @bitCast(info.pbi_ppid);
}

/// The kernel's path for the file it is running: where that file is now.
pub fn selfExe(buf: []u8, running: *Stat) ?[:0]u8 {
    var path: [c.PROC_PIDPATHINFO_MAXSIZE]u8 = undefined;
    const n = c.proc_pidpath(c.getpid(), &path, path.len);
    if (n <= 0) return null;
    const len: usize = @intCast(n);
    if (len >= buf.len) {
        std.c._errno().* = c.ENAMETOOLONG;
        return null;
    }
    @memcpy(buf[0..len], path[0..len]);
    buf[len] = 0;
    const exe = buf[0..len :0];
    return if (c.stat(exe, running) == 0) exe else null;
}

/// The hardware UUID, as in "About This Mac".
pub fn hostId(buf: []u8) ?[]const u8 {
    var id: c.uuid_t = undefined;
    var id_text: c.uuid_string_t = undefined;
    const no_wait: c.struct_timespec = .{ .tv_sec = 0, .tv_nsec = 0 };
    if (c.gethostuuid(&id, &no_wait) < 0) return null;
    c.uuid_unparse_lower(&id, &id_text);
    const shown = std.mem.sliceTo(&id_text, 0);
    if (shown.len == 0 or shown.len > buf.len) return null;
    @memcpy(buf[0..shown.len], shown);
    return buf[0..shown.len];
}
