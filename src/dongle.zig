//! The daemon's side of the dongle protocol (see dongle/fanguard-dongle-core):
//! hashing a request, formatting the SIGN command, and reading the dongle's
//! answers, including the signature check. daemon.c owns the serial device and
//! calls the `fg_*` exports declared in fanguard.h.
//!
//! The dongle signs `context ++ SHA-256(request)` with Ed25519. An answer only
//! counts if it names the digest of the request being decided and its
//! signature verifies under the enrolled public key.

const std = @import("std");
const c = @import("fanguard_h");

const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const digest_len = Sha256.digest_length;
pub const pubkey_len = Ed25519.PublicKey.encoded_length;
const sig_len = Ed25519.Signature.encoded_length;

/// Prefix of every message the dongle signs; must match the firmware.
pub const context = "fanguard-approval-v1\x00";
const max_line = 256;

comptime {
    std.debug.assert(digest_len == c.FG_DIGEST_LEN and pubkey_len == c.FG_PUBKEY_LEN);
}

pub const Event = enum(c_uint) {
    none = c.FG_DONGLE_NONE,
    /// The dongle has the request and is waiting for the button.
    armed = c.FG_DONGLE_ARMED,
    /// The button was pressed and the signature verifies.
    approved = c.FG_DONGLE_APPROVED,
    /// The dongle gave up on the request (timeout, cancelled, replaced).
    denied = c.FG_DONGLE_DENIED,
    /// A signature for the request that does not verify under the enrolled key.
    bad_signature = c.FG_DONGLE_BAD_SIGNATURE,
    /// The dongle reported its public key.
    pubkey = c.FG_DONGLE_PUBKEY,
};

fn parseHex(comptime n: usize, hex: []const u8) ?[n]u8 {
    if (hex.len != 2 * n) return null;
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return null;
    return out;
}

/// What one line from the dongle means for the request with `digest`
/// (null: no request is pending). Lines that are not well-formed, or that are
/// about another request, mean nothing.
pub fn classify(
    line: []const u8,
    digest: ?*const [digest_len]u8,
    pubkey: ?*const [pubkey_len]u8,
    pubkey_out: ?*[pubkey_len]u8,
) Event {
    var words = std.mem.tokenizeAny(u8, line, " \r");
    if (!std.mem.eql(u8, words.next() orelse return .none, "FG1")) return .none;
    const verb = words.next() orelse return .none;
    const arg = words.next() orelse return .none;

    if (std.mem.eql(u8, verb, "PUBKEY")) {
        const key = parseHex(pubkey_len, arg) orelse return .none;
        if (words.next() != null) return .none;
        (pubkey_out orelse return .none).* = key;
        return .pubkey;
    }

    const want = digest orelse return .none;
    const got = parseHex(digest_len, arg) orelse return .none;
    if (!std.mem.eql(u8, &got, want)) return .none;

    if (std.mem.eql(u8, verb, "ARMED")) return if (words.next() == null) .armed else .none;
    if (std.mem.eql(u8, verb, "DENY")) return .denied;
    if (std.mem.eql(u8, verb, "SIG")) {
        const sig = parseHex(sig_len, words.next() orelse return .none) orelse return .none;
        if (words.next() != null) return .none;
        return if (verify(want, &sig, pubkey orelse return .bad_signature)) .approved else .bad_signature;
    }
    return .none;
}

fn verify(digest: *const [digest_len]u8, sig: *const [sig_len]u8, pubkey: *const [pubkey_len]u8) bool {
    const key = Ed25519.PublicKey.fromBytes(pubkey.*) catch return false;
    var msg: [context.len + digest_len]u8 = undefined;
    msg[0..context.len].* = context.*;
    msg[context.len..].* = digest.*;
    Ed25519.Signature.fromBytes(sig.*).verify(&msg, key) catch return false;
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

fn slice(s: c.struct_fg_str) []const u8 {
    if (s.len == 0) return &.{};
    return s.ptr[0..s.len];
}

var lines: Lines = .{};

export fn fg_sha256(data: c.struct_fg_str, out: [*c]u8) void {
    Sha256.hash(slice(data), out[0..digest_len], .{});
}

export fn fg_hex(bytes: c.struct_fg_str, out: [*c]u8, cap: usize) usize {
    const text = std.fmt.bufPrintZ(out[0..cap], "{x}", .{slice(bytes)}) catch return 0;
    return text.len;
}

export fn fg_dongle_sign_cmd(digest: [*c]const u8, out: [*c]u8, cap: usize) usize {
    const cmd = std.fmt.bufPrint(out[0..cap], "FG1 SIGN {x}\n", .{digest[0..digest_len]}) catch return 0;
    return cmd.len;
}

export fn fg_dongle_reset() void {
    lines = .{};
}

export fn fg_dongle_feed(
    bytes: [*c]c.struct_fg_str,
    digest: [*c]const u8,
    pubkey: [*c]const u8,
    pubkey_out: [*c]u8,
) c.enum_fg_dongle_event {
    var in = slice(bytes.*);
    defer bytes.* = .{ .ptr = in.ptr, .len = in.len };
    while (lines.next(&in)) |line| {
        const event = classify(
            line,
            if (digest != null) digest[0..digest_len] else null,
            if (pubkey != null) pubkey[0..pubkey_len] else null,
            if (pubkey_out != null) pubkey_out[0..pubkey_len] else null,
        );
        if (event != .none) return @intFromEnum(event);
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
        .{ fg_dongle_sign_cmd, c.fg_dongle_sign_cmd },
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
// dongle/fanguard-dongle-core): key seed 32 x 0x07, digest 00 01 .. 1f.
const kat_pubkey = parseHex(32, "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c").?;
const kat_digest_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const kat_digest = parseHex(32, kat_digest_hex).?;
const kat_sig_hex = "843b3715f13635e98a63d138ea64968dd356481b341503fb8dea12fff57cace8" ++
    "0f95021d84650e6df386d760e1fe885ee99134d705a15e4716bd740df9ea230f";
const kat_line = "FG1 SIG " ++ kat_digest_hex ++ " " ++ kat_sig_hex;

test "a signature from the firmware verifies" {
    try testing.expectEqual(Event.approved, classify(kat_line, &kat_digest, &kat_pubkey, null));
    try testing.expectEqual(Event.approved, classify(kat_line ++ "\r", &kat_digest, &kat_pubkey, null));
}

test "a signature is refused under another key, or when altered" {
    var other_key = kat_pubkey;
    other_key[0] ^= 1;
    try testing.expectEqual(Event.bad_signature, classify(kat_line, &kat_digest, &other_key, null));

    var altered = kat_line.*;
    altered[altered.len - 1] = 'e';
    try testing.expectEqual(Event.bad_signature, classify(&altered, &kat_digest, &kat_pubkey, null));
}

test "a signature for another request means nothing" {
    var other_digest = kat_digest;
    other_digest[31] ^= 1;
    try testing.expectEqual(Event.none, classify(kat_line, &other_digest, &kat_pubkey, null));
    try testing.expectEqual(Event.none, classify(kat_line, null, &kat_pubkey, null));
}

test "armed, deny and pubkey lines" {
    try testing.expectEqual(Event.armed, classify("FG1 ARMED " ++ kat_digest_hex, &kat_digest, &kat_pubkey, null));
    try testing.expectEqual(Event.denied, classify("FG1 DENY " ++ kat_digest_hex ++ " timeout", &kat_digest, &kat_pubkey, null));
    var key: [32]u8 = undefined;
    try testing.expectEqual(Event.pubkey, classify("FG1 PUBKEY " ++ kat_digest_hex, null, null, &key));
    try testing.expectEqualSlices(u8, &kat_digest, &key);
}

test "malformed lines mean nothing" {
    for ([_][]const u8{
        "",
        "FG1",
        "FG1 SIG",
        "FG2 ARMED " ++ kat_digest_hex,
        "FG1 ARMED " ++ kat_digest_hex[0..62],
        "FG1 ARMED " ++ kat_digest_hex ++ " extra",
        "FG1 SIG " ++ kat_digest_hex,
        "FG1 SIG " ++ kat_digest_hex ++ " abcd",
        kat_line ++ " extra",
        "FG1 PUBKEY zz" ++ kat_digest_hex[2..],
        "FG1 ERR unknown command",
        "[INFO] some log line",
    }) |line| {
        var key: [32]u8 = undefined;
        try testing.expectEqual(Event.none, classify(line, &kat_digest, &kat_pubkey, &key));
    }
}

test "lines are reassembled from pieces and overlong ones dropped" {
    var l: Lines = .{};
    var in: []const u8 = "FG1 AR";
    try testing.expectEqual(@as(?[]const u8, null), l.next(&in));
    in = "MED x\nnext\npart";
    try testing.expectEqualStrings("FG1 ARMED x", l.next(&in).?);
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
    const stream = "noise\nFG1 ARMED " ++ kat_digest_hex ++ "\n" ++ kat_line ++ "\n";
    var bytes: c.struct_fg_str = .{ .ptr = stream.ptr, .len = stream.len };
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_ARMED), fg_dongle_feed(&bytes, &kat_digest, &kat_pubkey, null));
    try testing.expectEqual(kat_line.len + 1, bytes.len);
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_APPROVED), fg_dongle_feed(&bytes, &kat_digest, &kat_pubkey, null));
    try testing.expectEqual(@as(c_uint, c.FG_DONGLE_NONE), fg_dongle_feed(&bytes, &kat_digest, &kat_pubkey, null));
}

test "the sign command and the key file" {
    var buf: [128]u8 = undefined;
    const n = fg_dongle_sign_cmd(&kat_digest, &buf, buf.len);
    try testing.expectEqualStrings("FG1 SIGN " ++ kat_digest_hex ++ "\n", buf[0..n]);
    try testing.expectEqual(@as(usize, 0), fg_dongle_sign_cmd(&kat_digest, &buf, 20));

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
