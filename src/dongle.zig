//! The daemon's side of the dongle protocol (see dongle/fanguard-dongle-core):
//! hashing a request, formatting commands, and reading the dongle's answers,
//! including the signature check. daemon.c owns the serial device and calls
//! the `fg_*` exports declared in fanguard.h.
//!
//! The dongle has a key pair for each profile and signs `context ++
//! SHA-256(request) ++ path` twice, with the Ed25519 key and with the
//! SLH-DSA-SHA2-128f key of the profile that the command names; `path` is
//! the path it was given to show. An answer only counts if it names the
//! digest of the request being decided and both signatures verify, over that
//! digest and the path sent with it, under the public keys enrolled for the
//! request's profile. The SLH-DSA signature comes in PQSIG lines before the
//! SIG line that ends the answer.

const std = @import("std");
const c = @import("fanguard_h");
const slh_dsa = @import("slh_dsa.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const digest_len = Sha256.digest_length;
const ed_pubkey_len = Ed25519.PublicKey.encoded_length;
/// The Ed25519 key, then the SLH-DSA key.
pub const pubkey_len = ed_pubkey_len + slh_dsa.pubkey_len;
const sig_len = Ed25519.Signature.encoded_length;
/// Bytes of the SLH-DSA signature per PQSIG line; must match the firmware.
const pq_chunk = 64;

/// Prefix of every message the dongle signs; must match the firmware.
pub const context = "fanguard-approval-v1\x00";
/// First word of every line, in both directions; must match the firmware.
const magic = "FG2";
const max_line = 256;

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
    /// The button approved, but the SLH-DSA signature did not arrive whole:
    /// parts of it came, and then SIG, with some missing or out of order.
    incomplete = c.FG_DONGLE_INCOMPLETE,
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

/// The SLH-DSA signature of an answer, put together from its PQSIG lines.
pub const PqSig = struct {
    digest: [digest_len]u8 = undefined,
    bytes: [slh_dsa.sig_len]u8 = undefined,
    /// How much of it has come, in order. A line out of order, or for
    /// another request, sets it back to 0: only a signature sent whole from
    /// its start counts.
    len: usize = 0,
    /// The request that a part has come for since the last SIG, whether or
    /// not the part was taken: SIG without the whole signature then means
    /// that it was garbled on the way, not that the firmware sends none.
    heard: ?[digest_len]u8 = null,

    fn add(self: *PqSig, digest: *const [digest_len]u8, offset_text: []const u8, part: []const u8) void {
        self.heard = digest.*;
        const offset = std.fmt.parseInt(usize, offset_text, 10) catch return self.drop();
        if (offset == 0) {
            self.digest = digest.*;
            self.len = 0;
        } else if (offset != self.len or !std.mem.eql(u8, &self.digest, digest)) {
            return self.drop();
        }
        const rest = self.bytes[self.len..];
        const room: usize = @min(pq_chunk, rest.len);
        if (part.len == 0 or part.len > 2 * room) return self.drop();
        const got = std.fmt.hexToBytes(rest, part) catch return self.drop();
        self.len += got.len;
    }

    fn drop(self: *PqSig) void {
        self.len = 0;
    }

    /// Forgets the signature and that any of it came, once SIG has ended the
    /// answer.
    fn forget(self: *PqSig) void {
        self.* = .{};
    }

    /// Has any part come for this request since the last SIG?
    fn partly(self: *const PqSig, digest: *const [digest_len]u8) bool {
        const heard = self.heard orelse return false;
        return std.mem.eql(u8, &heard, digest);
    }

    /// The whole signature, if it has come for this request.
    fn get(self: *const PqSig, digest: *const [digest_len]u8) ?*const [slh_dsa.sig_len]u8 {
        if (self.len != self.bytes.len or !std.mem.eql(u8, &self.digest, digest)) return null;
        return &self.bytes;
    }
};

/// What one line from the dongle means, given what is expected. Lines that
/// are not well-formed, or that are about something else, mean nothing. A
/// reported public key is stored in `pubkey_out`; the parts of an SLH-DSA
/// signature are put together in `pq`.
pub fn classify(line: []const u8, expect: Expect, pubkey_out: ?*[pubkey_len]u8, pq: *PqSig) Event {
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

    if (std.mem.eql(u8, verb, "PQSIG")) {
        const offset = words.next() orelse return .none;
        const part = words.next() orelse return .none;
        if (words.next() != null) return .none;
        pq.add(want, offset, part);
        return .none;
    }
    if (std.mem.eql(u8, verb, "ARMED")) return if (words.next() == null) .armed else .none;
    if (std.mem.eql(u8, verb, "DENY")) {
        const reason = words.next() orelse return .denied;
        return if (std.mem.eql(u8, reason, "button")) .refused else .denied;
    }
    if (std.mem.eql(u8, verb, "SIG")) {
        const sig = parseHex(sig_len, words.next() orelse return .none) orelse return .none;
        if (words.next() != null) return .none;
        // After the checks below, which use what it holds.
        defer pq.forget();
        const key = expect.pubkey orelse return .bad_signature;
        // Firmware from before SLH-DSA sends SIG alone: no part came.
        const pq_sig = pq.get(want) orelse return if (pq.partly(want)) .incomplete else .bad_signature;
        return if (verify(want, expect.path, &sig, pq_sig, key)) .approved else .bad_signature;
    }
    return .none;
}

/// Both signatures must verify: a weakness in either scheme alone does not
/// let a forged approval through.
fn verify(
    digest: *const [digest_len]u8,
    path: []const u8,
    sig: *const [sig_len]u8,
    pq_sig: *const [slh_dsa.sig_len]u8,
    pubkey: *const [pubkey_len]u8,
) bool {
    if (path.len > path_max) return false;
    const key = Ed25519.PublicKey.fromBytes(pubkey[0..ed_pubkey_len].*) catch return false;
    var buf: [context.len + digest_len + path_max]u8 = undefined;
    buf[0..context.len].* = context.*;
    buf[context.len..][0..digest_len].* = digest.*;
    @memcpy(buf[context.len + digest_len ..][0..path.len], path);
    const msg = buf[0 .. context.len + digest_len + path.len];
    Ed25519.Signature.fromBytes(sig.*).verify(msg, key) catch return false;
    return slh_dsa.verify(pq_sig, msg, pubkey[ed_pubkey_len..]);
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

fn slice(s: c.struct_fg_str) []const u8 {
    if (s.len == 0) return &.{};
    return s.ptr[0..s.len];
}

var lines: Lines = .{};
var pq_parts: PqSig = .{};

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
    pq_parts.forget();
}

export fn fg_dongle_feed(
    bytes: [*c]c.struct_fg_str,
    expect: [*c]const c.struct_fg_dongle_expect,
    pubkey_out: [*c]u8,
    error_out: [*c]c.struct_fg_str,
) c.enum_fg_dongle_event {
    var in = slice(bytes.*);
    defer bytes.* = .{ .ptr = in.ptr, .len = in.len };
    var shown: [path_max]u8 = undefined;
    const e: Expect = .{
        .digest = if (expect.*.digest != null) expect.*.digest[0..digest_len] else null,
        .pubkey = if (expect.*.pubkey != null) expect.*.pubkey[0..pubkey_len] else null,
        .path = shortenPath(slice(expect.*.path), &shown),
        .profile = slice(expect.*.profile),
    };
    while (lines.next(&in)) |line| {
        const what = classify(line, e, if (pubkey_out != null) pubkey_out[0..pubkey_len] else null, &pq_parts);
        if (what == .err) {
            // `line` is in `lines`, and stays as it is until the next call.
            const reason = errorReason(line).?;
            error_out.* = .{ .ptr = reason.ptr, .len = reason.len };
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

// The same vectors are checked by the firmware's tests (known_answer in
// dongle/fanguard-dongle-core): personal key seed 32 x 0x07, digest 00 01 ..
// 1f. src/testdata holds the SLH-DSA signatures that its code makes for them.
const kat_pubkey_hex = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c" ++
    "aa794adce89e3f62c46de016f3869f0aa7c35dda51ff6d47c960b81cd4ddf687";
const kat_pubkey = parseHex(pubkey_len, kat_pubkey_hex).?;
const kat_digest_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const kat_digest = parseHex(32, kat_digest_hex).?;
const kat_sig_hex = "843b3715f13635e98a63d138ea64968dd356481b341503fb8dea12fff57cace8" ++
    "0f95021d84650e6df386d760e1fe885ee99134d705a15e4716bd740df9ea230f";
const kat_line = "FG2 SIG " ++ kat_digest_hex ++ " " ++ kat_sig_hex;
const kat_pq: *const [slh_dsa.sig_len]u8 = @embedFile("testdata/kat-nopath.slhsig");
const signing: Expect = .{ .digest = &kat_digest, .pubkey = &kat_pubkey };

// For the path /home/me/.ssh/id_ed25519.
const kat_path = "/home/me/.ssh/id_ed25519";
const kat_path_line = "FG2 SIG " ++ kat_digest_hex ++
    " a95c1fd405f8db78773a0c902ca4b392cb23979c42ed35dfef9cd16cdf169e6e" ++
    "dd09d96e900dbb9d1bc6240b0a704f108cc0756073db4f599c993511df281b05";
const kat_path_pq: *const [slh_dsa.sig_len]u8 = @embedFile("testdata/kat-path.slhsig");

/// What one line means on its own.
fn event(line: []const u8, expect: Expect) Event {
    var pq: PqSig = .{};
    return classify(line, expect, null, &pq);
}

/// An approval as the dongle sends it: the SLH-DSA signature `pq` in PQSIG
/// lines, but for the one at index `omit`, then `sig_line`.
fn approval(pq: *const [slh_dsa.sig_len]u8, omit: ?usize, sig_line: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(testing.allocator);
    var offset: usize = 0;
    var i: usize = 0;
    while (offset < pq.len) : (i += 1) {
        const part = pq[offset..@min(offset + pq_chunk, pq.len)];
        if (i != omit) {
            const line = try std.fmt.allocPrint(testing.allocator, "FG2 PQSIG " ++ kat_digest_hex ++ " {d} {x}\n", .{ offset, part });
            defer testing.allocator.free(line);
            try out.appendSlice(testing.allocator, line);
        }
        offset += part.len;
    }
    try out.appendSlice(testing.allocator, sig_line);
    try out.append(testing.allocator, '\n');
    return out.toOwnedSlice(testing.allocator);
}

/// What a stream of lines comes to: the last event in it.
fn answer(stream: []const u8, expect: Expect) Event {
    var l: Lines = .{};
    var pq: PqSig = .{};
    var in = stream;
    var last: Event = .none;
    while (l.next(&in)) |line| {
        const e = classify(line, expect, null, &pq);
        if (e != .none) last = e;
    }
    return last;
}

/// `answer` for an approval made of `pq` and `sig_line`.
fn approve(pq: *const [slh_dsa.sig_len]u8, sig_line: []const u8, expect: Expect) !Event {
    const stream = try approval(pq, null, sig_line);
    defer testing.allocator.free(stream);
    return answer(stream, expect);
}

test "an approval from the firmware verifies" {
    try testing.expectEqual(Event.approved, try approve(kat_pq, kat_line, signing));
    try testing.expectEqual(Event.approved, try approve(kat_pq, kat_line ++ "\r", signing));
}

test "both signatures are required" {
    // an Ed25519 signature alone, as firmware from before SLH-DSA sends it
    try testing.expectEqual(Event.bad_signature, event(kat_line, signing));

    // One part of the SLH-DSA signature missing, as when USB loses a packet:
    // incomplete, not a signature by another key.
    const gap = try approval(kat_pq, 100, kat_line);
    defer testing.allocator.free(gap);
    try testing.expectEqual(Event.incomplete, answer(gap, signing));
    // the last part missing, too
    const short = try approval(kat_pq, (slh_dsa.sig_len - 1) / pq_chunk, kat_line);
    defer testing.allocator.free(short);
    try testing.expectEqual(Event.incomplete, answer(short, signing));
    // and a garbled line, cut short where another packet was sent twice
    const cut = std.mem.indexOf(u8, gap, " 64 ").? + 20;
    const garbled = try std.mem.concat(testing.allocator, u8, &.{ gap[0..cut], gap[cut - 40 ..] });
    defer testing.allocator.free(garbled);
    try testing.expectEqual(Event.incomplete, answer(garbled, signing));

    // What was heard of one answer does not carry over to the next: SIG
    // alone, after an incomplete answer, is still a bad signature.
    var l: Lines = .{};
    var pq: PqSig = .{};
    var in: []const u8 = gap;
    var last: Event = .none;
    while (l.next(&in)) |line| last = classify(line, signing, null, &pq);
    try testing.expectEqual(Event.incomplete, last);
    try testing.expectEqual(Event.bad_signature, classify(kat_line, signing, null, &pq));
    // nor do parts heard for another request
    var other_digest = kat_digest;
    other_digest[0] ^= 1;
    pq = .{};
    _ = classify("FG2 PQSIG " ++ kat_digest_hex ++ " 0 abcd", signing, null, &pq);
    try testing.expectEqual(Event.none, classify(kat_line, .{ .digest = &other_digest, .pubkey = &kat_pubkey }, null, &pq));
    try testing.expect(!pq.partly(&other_digest));

    // a valid SLH-DSA signature of another message with a valid Ed25519
    // signature of this one, and the other way round
    const for_path: Expect = .{ .digest = &kat_digest, .pubkey = &kat_pubkey, .path = kat_path };
    try testing.expectEqual(Event.bad_signature, try approve(kat_path_pq, kat_line, signing));
    try testing.expectEqual(Event.bad_signature, try approve(kat_pq, kat_path_line, for_path));
}

test "the parts of the SLH-DSA signature must come in order" {
    const stream = try approval(kat_pq, null, kat_line);
    defer testing.allocator.free(stream);
    // swap the first two PQSIG lines
    const first_end = std.mem.indexOfScalar(u8, stream, '\n').? + 1;
    const second_end = first_end + std.mem.indexOfScalar(u8, stream[first_end..], '\n').? + 1;
    const swapped = try std.mem.concat(testing.allocator, u8, &.{
        stream[first_end..second_end], stream[0..first_end], stream[second_end..],
    });
    defer testing.allocator.free(swapped);
    try testing.expectEqual(Event.incomplete, answer(swapped, signing));

    // sent twice over, as a dongle may when the daemon asks again: the second
    // copy starts again at offset 0 and counts
    const twice = try std.mem.concat(testing.allocator, u8, &.{ stream[0 .. stream.len - kat_line.len - 1], stream });
    defer testing.allocator.free(twice);
    try testing.expectEqual(Event.approved, answer(twice, signing));
}

test "the signatures cover the path that the dongle was given" {
    const for_path: Expect = .{ .digest = &kat_digest, .pubkey = &kat_pubkey, .path = kat_path };
    try testing.expectEqual(Event.approved, try approve(kat_path_pq, kat_path_line, for_path));
    // a signature for no path, or for another, does not allow this one
    try testing.expectEqual(Event.bad_signature, try approve(kat_pq, kat_line, for_path));
    try testing.expectEqual(Event.bad_signature, try approve(kat_path_pq, kat_path_line, signing));
    try testing.expectEqual(Event.bad_signature, try approve(kat_path_pq, kat_path_line, .{
        .digest = &kat_digest,
        .pubkey = &kat_pubkey,
        .path = "/home/me/.ssh/id_ed25518",
    }));
}

test "a signature is refused under another key, or when altered" {
    // either half of the key
    for ([_]usize{ 0, ed_pubkey_len, pubkey_len - 1 }) |at| {
        var other_key = kat_pubkey;
        other_key[at] ^= 1;
        try testing.expectEqual(Event.bad_signature, try approve(kat_pq, kat_line, .{ .digest = &kat_digest, .pubkey = &other_key }));
    }
    try testing.expectEqual(Event.bad_signature, try approve(kat_pq, kat_line, .{ .digest = &kat_digest }));

    var altered = kat_line.*;
    altered[altered.len - 1] = 'e';
    try testing.expectEqual(Event.bad_signature, try approve(kat_pq, &altered, signing));

    var altered_pq = kat_pq.*;
    altered_pq[5000] ^= 1;
    try testing.expectEqual(Event.bad_signature, try approve(&altered_pq, kat_line, signing));
}

test "a signature for another request means nothing" {
    var other_digest = kat_digest;
    other_digest[31] ^= 1;
    try testing.expectEqual(Event.none, try approve(kat_pq, kat_line, .{ .digest = &other_digest, .pubkey = &kat_pubkey }));
    try testing.expectEqual(Event.none, try approve(kat_pq, kat_line, .{ .pubkey = &kat_pubkey }));
}

test "armed and deny lines" {
    try testing.expectEqual(Event.armed, event("FG2 ARMED " ++ kat_digest_hex, signing));
    try testing.expectEqual(Event.denied, event("FG2 DENY " ++ kat_digest_hex ++ " timeout", signing));
    try testing.expectEqual(Event.denied, event("FG2 DENY " ++ kat_digest_hex, signing));
    try testing.expectEqual(Event.refused, event("FG2 DENY " ++ kat_digest_hex ++ " button", signing));
    // a denial by the button of another request is not about this one
    try testing.expectEqual(Event.none, event("FG2 DENY " ++ kat_digest_hex ++ " button", .{ .digest = &kat_pubkey[0..32].* }));
}

test "a public key counts only for the profile asked about" {
    var key: [pubkey_len]u8 = undefined;
    const line = "FG2 PUBKEY work " ++ kat_pubkey_hex;
    var pq: PqSig = .{};
    try testing.expectEqual(Event.pubkey, classify(line, .{ .profile = "work" }, &key, &pq));
    try testing.expectEqualSlices(u8, &kat_pubkey, &key);
    try testing.expectEqual(Event.none, classify(line, .{ .profile = "personal" }, &key, &pq));
    try testing.expectEqual(Event.none, classify(line, .{}, &key, &pq));
    try testing.expectEqual(Event.none, classify(line, .{ .profile = "work" }, null, &pq));
    // the Ed25519 key alone, as firmware from before SLH-DSA reports it
    try testing.expectEqual(Event.none, classify("FG2 PUBKEY work " ++ kat_pubkey_hex[0..64], .{ .profile = "work" }, &key, &pq));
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
        "FG2 PQSIG " ++ kat_digest_hex,
        "FG2 PQSIG " ++ kat_digest_hex ++ " 0",
        "FG2 PQSIG " ++ kat_digest_hex ++ " 0 zz",
        "FG2 PQSIG " ++ kat_digest_hex ++ " 0 abcd extra",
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
    const signed_kat = try approval(kat_pq, null, kat_line);
    defer testing.allocator.free(signed_kat);
    const stream = try std.mem.concat(testing.allocator, u8, &.{
        "noise\nFG2 ARMED " ++ kat_digest_hex ++ "\n", signed_kat, "FG2 PUBKEY work " ++ kat_pubkey_hex ++ "\n",
    });
    defer testing.allocator.free(stream);
    var bytes: c.struct_fg_str = .{ .ptr = stream.ptr, .len = stream.len };
    const expect: c.struct_fg_dongle_expect = .{
        .digest = &kat_digest,
        .pubkey = &kat_pubkey,
        .path = .{ .ptr = "", .len = 0 },
        .profile = .{ .ptr = "work", .len = 4 },
    };
    var key: [pubkey_len]u8 = undefined;
    var reason: c.struct_fg_str = undefined;
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_ARMED), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_APPROVED), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_PUBKEY), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqualSlices(u8, &kat_pubkey, &key);
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_NONE), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqual(@as(usize, 0), bytes.len);

    const refusal = "FG2 ERR nothing to cancel\nFG2 ERR unknown command\n";
    bytes = .{ .ptr = refusal.ptr, .len = refusal.len };
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_ERROR), fg_dongle_feed(&bytes, &expect, &key, &reason));
    try testing.expectEqualStrings("unknown command", slice(reason));

    // Of a path too long for the dongle, the signature covers what the dongle
    // was given: "..." and the end, as in "commands and the key file" below.
    const long = "/" ++ "d" ** 250 ++ "/name";
    const signed = try approval(@embedFile("testdata/kat-long-path.slhsig"), null, "FG2 SIG " ++ kat_digest_hex ++
        " 9a4bad2e6122fcbe2ad12b25ecf0459a4f4b8c4e35cbb5bc8a98ff8fd0a8c569" ++
        "8b829287b0fe42e206124bb3c6fee2b1327197875d8c586b4cea13318fc3df0d");
    defer testing.allocator.free(signed);
    const for_long: c.struct_fg_dongle_expect = .{
        .digest = &kat_digest,
        .pubkey = &kat_pubkey,
        .path = .{ .ptr = long, .len = long.len },
        .profile = .{ .ptr = "", .len = 0 },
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

    try testing.expectEqualSlices(u8, &kat_pubkey, &parsePubkey(kat_pubkey_hex ++ "\n").?);
    try testing.expectEqual(@as(?[pubkey_len]u8, null), parsePubkey(kat_pubkey_hex ++ "00\n"));
    // a key enrolled before SLH-DSA: Ed25519 alone
    try testing.expectEqual(@as(?[pubkey_len]u8, null), parsePubkey(kat_pubkey_hex[0..64] ++ "\n"));
    try testing.expectEqual(@as(?[pubkey_len]u8, null), parsePubkey(""));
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
