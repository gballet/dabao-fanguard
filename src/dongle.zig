//! The daemon's side of the dongle protocol (see dongle/fanguard-dongle-core):
//! hashing a request, formatting commands, and reading the dongle's answers,
//! including the signature check. daemon.c owns the serial device and calls
//! the `fg_*` exports declared in fanguard.h.
//!
//! The dongle has a key for each profile and signs `context ++
//! SHA-256(request) ++ path` with the Ed25519 key of the profile that the
//! command names; `path` is the path it was given to show. An answer only
//! counts if it names the digest of the request being decided and its
//! signature verifies, over that digest and the path sent with it, under the
//! public key enrolled for the request's profile.

const std = @import("std");
const c = @import("fanguard_h");

const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const digest_len = Sha256.digest_length;
pub const pubkey_len = Ed25519.PublicKey.encoded_length;
const sig_len = Ed25519.Signature.encoded_length;

/// Prefix of every message the dongle signs; must match the firmware.
pub const context = "fanguard-approval-v1\x00";
/// First word of every line, in both directions; must match the firmware.
const magic = "FG2";
const max_line = c.FG_DONGLE_LINE_MAX;

comptime {
    std.debug.assert(digest_len == c.FG_DIGEST_LEN and pubkey_len == c.FG_PUBKEY_LEN);
    std.debug.assert(std.mem.startsWith(u8, c.FG_DONGLE_CANCEL, magic ++ " "));
}

pub const Event = enum(c_uint) {
    none = c.FG_DONGLE_NONE,
    /// The dongle has the request and is waiting for the button.
    armed = c.FG_DONGLE_ARMED,
    /// The button was held down and the signature verifies.
    approved = c.FG_DONGLE_APPROVED,
    /// The button was pressed briefly: the user denies the request.
    refused = c.FG_DONGLE_REFUSED,
    /// The dongle gave up on the request (timeout, cancelled, replaced).
    denied = c.FG_DONGLE_DENIED,
    /// A signature for the request that does not verify under the enrolled key.
    bad_signature = c.FG_DONGLE_BAD_SIGNATURE,
    /// The dongle reported the public key of the expected profile.
    pubkey = c.FG_DONGLE_PUBKEY,
    /// The dongle did not take a command.
    err = c.FG_DONGLE_ERROR,
};

/// What the daemon is waiting to hear about.
pub const Expect = struct {
    /// The request to sign, and the key its signature must verify under.
    digest: ?*const [digest_len]u8 = null,
    pubkey: ?*const [pubkey_len]u8 = null,
    /// The path that the signature must cover: what SIGN carried, which is
    /// what the dongle showed.
    path: []const u8 = "",
    /// The profile a PUBKEY line must name.
    profile: []const u8 = "",
};

fn parseHex(comptime n: usize, hex: []const u8) ?[n]u8 {
    if (hex.len != 2 * n) return null;
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return null;
    return out;
}

/// The reason that the dongle gives for not taking a command, if that is
/// what the line says. Its answer to a CANCEL while no request waits is left
/// out: the daemon cancels every request it does not allow, also those that
/// the dongle has answered itself.
pub fn errorReason(line: []const u8) ?[]const u8 {
    const prefix = magic ++ " ERR ";
    if (!std.mem.startsWith(u8, line, prefix)) return null;
    const reason = std.mem.trim(u8, line[prefix.len..], " \r");
    if (reason.len == 0 or std.mem.eql(u8, reason, "nothing to cancel")) return null;
    return reason;
}

/// What one line from the dongle means, given what is expected. Lines that
/// are not well-formed, or that are about something else, mean nothing. A
/// reported public key is stored in `pubkey_out`.
pub fn classify(line: []const u8, expect: Expect, pubkey_out: ?*[pubkey_len]u8) Event {
    if (errorReason(line) != null) return .err;
    var words = std.mem.tokenizeAny(u8, line, " \r");
    if (!std.mem.eql(u8, words.next() orelse return .none, magic)) return .none;
    const verb = words.next() orelse return .none;
    const arg = words.next() orelse return .none;

    if (std.mem.eql(u8, verb, "PUBKEY")) {
        if (expect.profile.len == 0 or !std.mem.eql(u8, arg, expect.profile)) return .none;
        const key = parseHex(pubkey_len, words.next() orelse return .none) orelse return .none;
        if (words.next() != null) return .none;
        (pubkey_out orelse return .none).* = key;
        return .pubkey;
    }

    const want = expect.digest orelse return .none;
    const got = parseHex(digest_len, arg) orelse return .none;
    if (!std.mem.eql(u8, &got, want)) return .none;

    if (std.mem.eql(u8, verb, "ARMED")) return if (words.next() == null) .armed else .none;
    if (std.mem.eql(u8, verb, "DENY")) {
        const reason = words.next() orelse return .denied;
        return if (std.mem.eql(u8, reason, "button")) .refused else .denied;
    }
    if (std.mem.eql(u8, verb, "SIG")) {
        const sig = parseHex(sig_len, words.next() orelse return .none) orelse return .none;
        if (words.next() != null) return .none;
        const key = expect.pubkey orelse return .bad_signature;
        return if (verify(want, expect.path, &sig, key)) .approved else .bad_signature;
    }
    return .none;
}

fn verify(
    digest: *const [digest_len]u8,
    path: []const u8,
    sig: *const [sig_len]u8,
    pubkey: *const [pubkey_len]u8,
) bool {
    if (path.len > path_max) return false;
    const key = Ed25519.PublicKey.fromBytes(pubkey.*) catch return false;
    var buf: [context.len + digest_len + path_max]u8 = undefined;
    buf[0..context.len].* = context.*;
    buf[context.len..][0..digest_len].* = digest.*;
    @memcpy(buf[context.len + digest_len ..][0..path.len], path);
    const msg = buf[0 .. context.len + digest_len + path.len];
    Ed25519.Signature.fromBytes(sig.*).verify(msg, key) catch return false;
    return true;
}

/// Splits the dongle's byte stream into lines. Overlong lines are dropped.
pub const Lines = struct {
    buf: [max_line]u8 = undefined,
    len: usize = 0,
    overflow: bool = false,

    /// Consumes bytes from `in` up to the end of the next complete line and
    /// returns it; null once `in` is used up without completing a line.
    pub fn next(self: *Lines, in: *[]const u8) ?[]const u8 {
        while (in.len > 0) {
            const b = in.*[0];
            in.* = in.*[1..];
            if (b == '\n') {
                const complete = !self.overflow;
                const len = self.len;
                self.len = 0;
                self.overflow = false;
                if (complete) return self.buf[0..len];
            } else if (self.len == self.buf.len) {
                self.overflow = true;
            } else {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        return null;
    }
};

/// The public key file: the key as hex, on a line of its own.
pub fn parsePubkey(text: []const u8) ?[pubkey_len]u8 {
    return parseHex(pubkey_len, std.mem.trim(u8, text, " \t\r\n"));
}

// ------------------------------------------------------------ C exports

fn span(ptr: [*c]const u8, len: usize) []const u8 {
    if (len == 0) return &.{};
    return ptr[0..len];
}

fn slice(s: c.struct_fg_str) []const u8 {
    return span(s.ptr, s.len);
}

var lines: Lines = .{};

export fn fg_sha256(data: c.struct_fg_str, out: [*c]u8) void {
    Sha256.hash(slice(data), out[0..digest_len], .{});
}

export fn fg_hex(bytes: c.struct_fg_str, out: [*c]u8, cap: usize) usize {
    const text = std.fmt.bufPrintZ(out[0..cap], "{x}", .{slice(bytes)}) catch return 0;
    return text.len;
}

export fn fg_key_path(dir: c.struct_fg_str, profile: c.struct_fg_str, out: [*c]u8, cap: usize) usize {
    const path = std.fmt.bufPrintZ(out[0..cap], "{s}/{s}.pub", .{ slice(dir), slice(profile) }) catch return 0;
    return path.len;
}

export fn fg_dongle_sign_cmd(
    profile: c.struct_fg_str,
    digest: [*c]const u8,
    path: c.struct_fg_str,
    out: [*c]u8,
    cap: usize,
) usize {
    var buf: [path_max]u8 = undefined;
    const shown = shortenPath(slice(path), &buf);
    const cmd = (if (shown.len == 0)
        std.fmt.bufPrint(out[0..cap], magic ++ " SIGN {s} {x}\n", .{ slice(profile), digest[0..digest_len] })
    else
        std.fmt.bufPrint(out[0..cap], magic ++ " SIGN {s} {x} {x}\n", .{
            slice(profile), digest[0..digest_len], shown,
        })) catch return 0;
    return cmd.len;
}

/// The most of a path that the dongle takes; must match the firmware.
const path_max = c.FG_DONGLE_PATH_MAX;

comptime {
    // "FG2 SIGN <profile> <digest> <path>\n", each byte of digest and path as two hex digits
    std.debug.assert(c.FG_DONGLE_CMD_MAX >= magic.len + " SIGN ".len + c.FG_PROFILE_MAX + 1 +
        2 * digest_len + 1 + 2 * path_max + 1);
}

/// A path as the dongle's screen gets it: whole if it is short enough, or
/// else its end, where the file's name is, after "...".
fn shortenPath(path: []const u8, buf: *[path_max]u8) []const u8 {
    if (path.len <= path_max) return path;
    const mark = "...";
    buf[0..mark.len].* = mark.*;
    @memcpy(buf[mark.len..], path[path.len - (path_max - mark.len) ..]);
    return buf;
}

export fn fg_dongle_pubkey_cmd(profile: c.struct_fg_str, out: [*c]u8, cap: usize) usize {
    const cmd = std.fmt.bufPrint(out[0..cap], magic ++ " PUBKEY {s}\n", .{slice(profile)}) catch return 0;
    return cmd.len;
}

export fn fg_dongle_reset() void {
    lines = .{};
}

export fn fg_dongle_feed(
    bytes: [*c]c.struct_fg_str,
    expect: [*c]const c.struct_fg_dongle_expect,
    pubkey_out: [*c]u8,
    error_out: [*c]u8,
) c.enum_fg_dongle_event {
    var in = slice(bytes.*);
    defer bytes.* = .{ .ptr = in.ptr, .len = in.len };
    var shown: [path_max]u8 = undefined;
    const e: Expect = .{
        .digest = if (expect.*.digest != null) expect.*.digest[0..digest_len] else null,
        .pubkey = if (expect.*.pubkey != null) expect.*.pubkey[0..pubkey_len] else null,
        .path = shortenPath(span(expect.*.path, expect.*.path_len), &shown),
        .profile = span(expect.*.profile, expect.*.profile_len),
    };
    while (lines.next(&in)) |line| {
        const what = classify(line, e, if (pubkey_out != null) pubkey_out[0..pubkey_len] else null);
        if (what == .err) {
            // Part of a line, so shorter than max_line: the NUL fits.
            const reason = errorReason(line).?;
            @memcpy(error_out[0..reason.len], reason);
            error_out[reason.len] = 0;
        }
        if (what != .none) return @intFromEnum(what);
    }
    return c.FG_DONGLE_NONE;
}

export fn fg_parse_pubkey(text: c.struct_fg_str, out: [*c]u8) bool {
    out[0..pubkey_len].* = parsePubkey(slice(text)) orelse return false;
    return true;
}

// Each export must match its declaration in fanguard.h exactly.
comptime {
    for (.{
        .{ fg_sha256, c.fg_sha256 },
        .{ fg_hex, c.fg_hex },
        .{ fg_key_path, c.fg_key_path },
        .{ fg_dongle_sign_cmd, c.fg_dongle_sign_cmd },
        .{ fg_dongle_pubkey_cmd, c.fg_dongle_pubkey_cmd },
        .{ fg_dongle_reset, c.fg_dongle_reset },
        .{ fg_dongle_feed, c.fg_dongle_feed },
        .{ fg_parse_pubkey, c.fg_parse_pubkey },
    }) |pair| {
        if (@TypeOf(pair[0]) != @TypeOf(pair[1]))
            @compileError("export does not match fanguard.h: " ++ @typeName(@TypeOf(pair[0])));
    }
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

// The same vector is checked by the firmware's tests (known_answer in
// dongle/fanguard-dongle-core): personal key seed 32 x 0x07, digest 00 01 .. 1f.
const kat_pubkey_hex = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
const kat_pubkey = parseHex(32, kat_pubkey_hex).?;
const kat_digest_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const kat_digest = parseHex(32, kat_digest_hex).?;
const kat_sig_hex = "843b3715f13635e98a63d138ea64968dd356481b341503fb8dea12fff57cace8" ++
    "0f95021d84650e6df386d760e1fe885ee99134d705a15e4716bd740df9ea230f";
const kat_line = "FG2 SIG " ++ kat_digest_hex ++ " " ++ kat_sig_hex;
const signing: Expect = .{ .digest = &kat_digest, .pubkey = &kat_pubkey };

fn event(line: []const u8, expect: Expect) Event {
    return classify(line, expect, null);
}

test "a signature from the firmware verifies" {
    try testing.expectEqual(Event.approved, event(kat_line, signing));
    try testing.expectEqual(Event.approved, event(kat_line ++ "\r", signing));
}

// The same vector as known_answer in the firmware's tests, for the path
// /home/me/.ssh/id_ed25519.
const kat_path = "/home/me/.ssh/id_ed25519";
const kat_path_line = "FG2 SIG " ++ kat_digest_hex ++
    " a95c1fd405f8db78773a0c902ca4b392cb23979c42ed35dfef9cd16cdf169e6e" ++
    "dd09d96e900dbb9d1bc6240b0a704f108cc0756073db4f599c993511df281b05";

test "the signature covers the path that the dongle was given" {
    const for_path: Expect = .{ .digest = &kat_digest, .pubkey = &kat_pubkey, .path = kat_path };
    try testing.expectEqual(Event.approved, event(kat_path_line, for_path));
    // a signature for no path, or for another, does not allow this one
    try testing.expectEqual(Event.bad_signature, event(kat_line, for_path));
    try testing.expectEqual(Event.bad_signature, event(kat_path_line, signing));
    try testing.expectEqual(Event.bad_signature, event(kat_path_line, .{
        .digest = &kat_digest,
        .pubkey = &kat_pubkey,
        .path = "/home/me/.ssh/id_ed25518",
    }));
}

test "a signature is refused under another key, or when altered" {
    var other_key = kat_pubkey;
    other_key[0] ^= 1;
    try testing.expectEqual(Event.bad_signature, event(kat_line, .{ .digest = &kat_digest, .pubkey = &other_key }));
    try testing.expectEqual(Event.bad_signature, event(kat_line, .{ .digest = &kat_digest }));

    var altered = kat_line.*;
    altered[altered.len - 1] = 'e';
    try testing.expectEqual(Event.bad_signature, event(&altered, signing));
}

test "a signature for another request means nothing" {
    var other_digest = kat_digest;
    other_digest[31] ^= 1;
    try testing.expectEqual(Event.none, event(kat_line, .{ .digest = &other_digest, .pubkey = &kat_pubkey }));
    try testing.expectEqual(Event.none, event(kat_line, .{ .pubkey = &kat_pubkey }));
}

test "armed and deny lines" {
    try testing.expectEqual(Event.armed, event("FG2 ARMED " ++ kat_digest_hex, signing));
    try testing.expectEqual(Event.denied, event("FG2 DENY " ++ kat_digest_hex ++ " timeout", signing));
    try testing.expectEqual(Event.denied, event("FG2 DENY " ++ kat_digest_hex, signing));
    try testing.expectEqual(Event.refused, event("FG2 DENY " ++ kat_digest_hex ++ " button", signing));
    // a denial by the button of another request is not about this one
    try testing.expectEqual(Event.none, event("FG2 DENY " ++ kat_digest_hex ++ " button", .{ .digest = &kat_pubkey }));
}

test "a public key counts only for the profile asked about" {
    var key: [pubkey_len]u8 = undefined;
    const line = "FG2 PUBKEY work " ++ kat_pubkey_hex;
    try testing.expectEqual(Event.pubkey, classify(line, .{ .profile = "work" }, &key));
    try testing.expectEqualSlices(u8, &kat_pubkey, &key);
    try testing.expectEqual(Event.none, classify(line, .{ .profile = "personal" }, &key));
    try testing.expectEqual(Event.none, classify(line, .{}, &key));
    try testing.expectEqual(Event.none, classify(line, .{ .profile = "work" }, null));
}

test "malformed lines mean nothing" {
    for ([_][]const u8{
        "",
        "FG2",
        "FG2 SIG",
        "FG1 ARMED " ++ kat_digest_hex,
        "FG2 ARMED " ++ kat_digest_hex[0..62],
        "FG2 ARMED " ++ kat_digest_hex ++ " extra",
        "FG2 SIG " ++ kat_digest_hex,
        "FG2 SIG " ++ kat_digest_hex ++ " abcd",
        kat_line ++ " extra",
        "FG2 PUBKEY work zz" ++ kat_pubkey_hex[2..],
        "FG2 PUBKEY work " ++ kat_pubkey_hex ++ " extra",
        "FG2 PUBKEY " ++ kat_pubkey_hex,
        "FG2 PROFILE work",
        "FG2 ERR",
        "FG2 ERR nothing to cancel",
        "[INFO] some log line",
    }) |line| {
        try testing.expectEqual(Event.none, event(line, .{ .digest = &kat_digest, .pubkey = &kat_pubkey, .profile = "work" }));
    }
}

test "a command that the dongle did not take" {
    // what a firmware from before SIGN carried a path answers to one that does
    try testing.expectEqual(Event.err, event("FG2 ERR unknown command", signing));
    try testing.expectEqual(Event.err, event("FG2 ERR line too long\r", .{ .profile = "work" }));
    try testing.expectEqualStrings("line too long", errorReason("FG2 ERR line too long\r").?);
    try testing.expectEqual(@as(?[]const u8, null), errorReason("FG2 ARMED " ++ kat_digest_hex));
}

test "lines are reassembled from pieces and overlong ones dropped" {
    var l: Lines = .{};
    var in: []const u8 = "FG2 AR";
    try testing.expectEqual(@as(?[]const u8, null), l.next(&in));
    in = "MED x\nnext\npart";
    try testing.expectEqualStrings("FG2 ARMED x", l.next(&in).?);
    try testing.expectEqualStrings("next", l.next(&in).?);
    try testing.expectEqual(@as(?[]const u8, null), l.next(&in));

    const long = [_]u8{'a'} ** (max_line + 50);
    in = &long;
    try testing.expectEqual(@as(?[]const u8, null), l.next(&in));
    in = "\nok\n";
    try testing.expectEqualStrings("ok", l.next(&in).?);
}

test "fg_dongle_feed stops at the first event and keeps the rest" {
    fg_dongle_reset();
    const stream = "noise\nFG2 ARMED " ++ kat_digest_hex ++ "\n" ++ kat_line ++ "\nFG2 PUBKEY work " ++
        kat_pubkey_hex ++ "\n";
    var bytes: c.struct_fg_str = .{ .ptr = stream.ptr, .len = stream.len };
    const expect: c.struct_fg_dongle_expect = .{
        .digest = &kat_digest,
        .pubkey = &kat_pubkey,
        .path = "",
        .path_len = 0,
        .profile = "work",
        .profile_len = 4,
    };
    var key: [pubkey_len]u8 = undefined;
    var reason: [c.FG_DONGLE_LINE_MAX]u8 = undefined;
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_ARMED), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_APPROVED), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_PUBKEY), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqualSlices(u8, &kat_pubkey, &key);
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_NONE), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqual(@as(usize, 0), bytes.len);

    const refusal = "FG2 ERR nothing to cancel\nFG2 ERR unknown command\n";
    bytes = .{ .ptr = refusal.ptr, .len = refusal.len };
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_ERROR), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqualStrings("unknown command", std.mem.sliceTo(&reason, 0));

    // Of a path too long for the dongle, the signature covers what the dongle
    // was given: "..." and the end, as in "commands and the key file" below.
    const long = "/" ++ "d" ** 250 ++ "/name";
    const signed = "FG2 SIG " ++ kat_digest_hex ++
        " 9a4bad2e6122fcbe2ad12b25ecf0459a4f4b8c4e35cbb5bc8a98ff8fd0a8c569" ++
        "8b829287b0fe42e206124bb3c6fee2b1327197875d8c586b4cea13318fc3df0d\n";
    const for_long: c.struct_fg_dongle_expect = .{
        .digest = &kat_digest,
        .pubkey = &kat_pubkey,
        .path = long,
        .path_len = long.len,
        .profile = "",
        .profile_len = 0,
    };
    bytes = .{ .ptr = signed.ptr, .len = signed.len };
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_APPROVED), fg_dongle_feed(&bytes, &for_long, &key, &reason));
}

test "commands and the key file" {
    var buf: [c.FG_DONGLE_CMD_MAX]u8 = undefined;
    const work: c.struct_fg_str = .{ .ptr = "work", .len = 4 };
    const none: c.struct_fg_str = .{ .ptr = "", .len = 0 };
    var n = fg_dongle_sign_cmd(work, &kat_digest, none, &buf, buf.len);
    try testing.expectEqualStrings("FG2 SIGN work " ++ kat_digest_hex ++ "\n", buf[0..n]);
    try testing.expectEqual(@as(usize, 0), fg_dongle_sign_cmd(work, &kat_digest, none, &buf, 20));

    // the path of the file goes along, as hex: it may hold any byte
    n = fg_dongle_sign_cmd(work, &kat_digest, .{ .ptr = "/a b\n", .len = 5 }, &buf, buf.len);
    try testing.expectEqualStrings("FG2 SIGN work " ++ kat_digest_hex ++ " 2f6120620a\n", buf[0..n]);

    // of a path that is too long, its end: "..." and the last 197 bytes
    const long = "/" ++ "d" ** 250 ++ "/name";
    n = fg_dongle_sign_cmd(work, &kat_digest, .{ .ptr = long, .len = long.len }, &buf, buf.len);
    const start = "FG2 SIGN work " ++ kat_digest_hex ++ " ";
    try testing.expectEqual(start.len + 2 * path_max + 1, n);
    var shown: [path_max]u8 = undefined;
    _ = try std.fmt.hexToBytes(&shown, buf[start.len .. n - 1]);
    try testing.expectEqualStrings("..." ++ "d" ** 192 ++ "/name", &shown);

    n = fg_dongle_pubkey_cmd(work, &buf, buf.len);
    try testing.expectEqualStrings("FG2 PUBKEY work\n", buf[0..n]);
    n = fg_key_path(.{ .ptr = "/etc/fanguard", .len = 13 }, work, &buf, buf.len);
    try testing.expectEqualStrings("/etc/fanguard/work.pub", buf[0..n]);

    try testing.expectEqualSlices(u8, &kat_digest, &parsePubkey(kat_digest_hex ++ "\n").?);
    try testing.expectEqual(@as(?[32]u8, null), parsePubkey(kat_digest_hex ++ "00\n"));
    try testing.expectEqual(@as(?[32]u8, null), parsePubkey(""));
}

test "sha256 of a request" {
    var out: [32]u8 = undefined;
    fg_sha256(.{ .ptr = "abc", .len = 3 }, &out);
    try testing.expectEqualSlices(
        u8,
        &parseHex(32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").?,
        &out,
    );
}
