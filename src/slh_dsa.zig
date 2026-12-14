//! SLH-DSA-SHA2-128f signature verification (FIPS 205), for the post-quantum
//! half of the dongle's approvals. Only verification: the dongle signs.
//!
//! Signatures are "pure" SLH-DSA with an empty context: the message signed
//! is 0x00 0x00 followed by the message itself (FIPS 205, Algorithm 24). The
//! names below are those of FIPS 205.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

// Parameters of SLH-DSA-SHA2-128f (FIPS 205, Table 2).
const n = 16;
const h = 66;
const d = 22;
const hp = 3; // h'
const a = 6;
const k = 33;
const lg_w = 4;
const w = 1 << lg_w;
const m = 34;
const len1 = 8 * n / lg_w;
const len2 = 3;
const len = len1 + len2;

const md_len = (k * a + 7) / 8;
const fors_sig_len = k * (a + 1) * n;
const xmss_sig_len = (len + hp) * n;

/// PK.seed, then PK.root.
pub const pubkey_len = 2 * n;
pub const sig_len = n + fors_sig_len + d * xmss_sig_len;

comptime {
    std.debug.assert(sig_len == 17_088);
    std.debug.assert(m == md_len + (h - h / d + 7) / 8 + (h / d + 7) / 8);
}

/// Does `sig` verify as the signature of `msg` under `pk`?
pub fn verify(sig: *const [sig_len]u8, msg: []const u8, pk: *const [pubkey_len]u8) bool {
    const pk_seed = pk[0..n];
    const pk_root = pk[n..];
    const digest = hMsg(sig[0..n], pk_seed, pk_root, msg);
    const md = digest[0..md_len];
    const idx_tree = std.mem.readInt(u64, digest[md_len..][0..8], .big) & ((1 << (h - h / d)) - 1);
    const idx_leaf: u32 = digest[md_len + 8] & ((1 << hp) - 1);

    const ctx = Ctx.init(pk_seed);
    var adrs: Adrs = .{};
    adrs.setTree(idx_tree);
    adrs.setTypeAndClear(.fors_tree);
    adrs.setKeyPair(idx_leaf);
    const pk_fors = forsPkFromSig(&ctx, sig[n..][0..fors_sig_len], md, &adrs);
    return htVerify(&ctx, pk_fors, sig[n + fors_sig_len ..], idx_tree, idx_leaf, pk_root);
}

/// H_msg: MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m),
/// where M' is the message with the prefix of an empty context.
fn hMsg(r: *const [n]u8, pk_seed: *const [n]u8, pk_root: *const [n]u8, msg: []const u8) [m]u8 {
    var s = Sha256.init(.{});
    s.update(r);
    s.update(pk_seed);
    s.update(pk_root);
    s.update(&.{ 0, 0 });
    s.update(msg);
    const inner = s.finalResult();

    var out: [2 * Sha256.digest_length]u8 = undefined;
    for (0..2) |i| {
        var t = Sha256.init(.{});
        t.update(r);
        t.update(pk_seed);
        t.update(&inner);
        var counter: [4]u8 = undefined;
        std.mem.writeInt(u32, &counter, @intCast(i), .big);
        t.update(&counter);
        t.final(out[i * Sha256.digest_length ..][0..Sha256.digest_length]);
    }
    return out[0..m].*;
}

/// The hash functions F, H and T_l, which differ only in their input:
/// Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M)). The first
/// block is the same for every call, so it is hashed once.
const Ctx = struct {
    seeded: Sha256,

    fn init(pk_seed: *const [n]u8) Ctx {
        var s = Sha256.init(.{});
        s.update(pk_seed);
        s.update(&([_]u8{0} ** (Sha256.block_length - n)));
        return .{ .seeded = s };
    }

    fn hash(self: *const Ctx, adrs: *const Adrs, parts: []const []const u8) [n]u8 {
        var s = self.seeded;
        const c = adrs.compressed();
        s.update(&c);
        for (parts) |p| s.update(p);
        return s.finalResult()[0..n].*;
    }

    /// H of two nodes, in the order that the index's bit says.
    fn parent(self: *const Ctx, adrs: *Adrs, height: u32, node: *const [n]u8, auth: *const [n]u8, right: bool) [n]u8 {
        adrs.setTreeHeight(height);
        const index = adrs.word(28);
        if (right) {
            adrs.setTreeIndex((index - 1) / 2);
            return self.hash(adrs, &.{ auth, node });
        }
        adrs.setTreeIndex(index / 2);
        return self.hash(adrs, &.{ node, auth });
    }
};

/// The address of a hash call (FIPS 205, section 4.2).
const Adrs = struct {
    b: [32]u8 = [_]u8{0} ** 32,

    const Type = enum(u32) { wots_hash = 0, wots_pk = 1, tree = 2, fors_tree = 3, fors_roots = 4 };

    fn setWord(self: *Adrs, at: usize, v: u32) void {
        std.mem.writeInt(u32, self.b[at..][0..4], v, .big);
    }
    fn word(self: *const Adrs, at: usize) u32 {
        return std.mem.readInt(u32, self.b[at..][0..4], .big);
    }
    fn setLayer(self: *Adrs, v: u32) void {
        self.setWord(0, v);
    }
    fn setTree(self: *Adrs, v: u64) void {
        self.setWord(4, 0);
        std.mem.writeInt(u64, self.b[8..16], v, .big);
    }
    fn setTypeAndClear(self: *Adrs, t: Type) void {
        self.setWord(16, @intFromEnum(t));
        @memset(self.b[20..], 0);
    }
    fn setKeyPair(self: *Adrs, v: u32) void {
        self.setWord(20, v);
    }
    fn setChain(self: *Adrs, v: u32) void {
        self.setWord(24, v);
    }
    fn setTreeHeight(self: *Adrs, v: u32) void {
        self.setWord(24, v);
    }
    fn setHash(self: *Adrs, v: u32) void {
        self.setWord(28, v);
    }
    fn setTreeIndex(self: *Adrs, v: u32) void {
        self.setWord(28, v);
    }

    /// ADRSc: the 22-byte form that the SHA2 hash functions take.
    fn compressed(self: *const Adrs) [22]u8 {
        var c: [22]u8 = undefined;
        c[0] = self.b[3];
        c[1..9].* = self.b[8..16].*;
        c[9] = self.b[19];
        c[10..22].* = self.b[20..32].*;
        return c;
    }
};

/// base_2b (Algorithm 4): `x` as `out_len` integers of `b` bits each.
fn base2b(comptime b: u5, comptime out_len: usize, x: []const u8) [out_len]u32 {
    var out: [out_len]u32 = undefined;
    var in: usize = 0;
    var bits: u5 = 0;
    var total: u32 = 0;
    for (&out) |*o| {
        while (bits < b) {
            total = (total << 8) | x[in];
            in += 1;
            bits += 8;
        }
        bits -= b;
        o.* = (total >> bits) & ((1 << b) - 1);
    }
    return out;
}

/// wots_pkFromSig (Algorithm 8).
fn wotsPkFromSig(ctx: *const Ctx, sig: *const [len * n]u8, msg: [n]u8, adrs: *Adrs) [n]u8 {
    var steps: [len]u32 = undefined;
    var csum: u32 = 0;
    for (base2b(lg_w, len1, &msg), 0..) |v, i| {
        steps[i] = v;
        csum += w - 1 - v;
    }
    csum <<= (8 - (len2 * lg_w) % 8) % 8;
    var csum_bytes: [(len2 * lg_w + 7) / 8]u8 = undefined;
    std.mem.writeInt(u16, &csum_bytes, @intCast(csum), .big);
    for (base2b(lg_w, len2, &csum_bytes), len1..) |v, i| steps[i] = v;

    var tops: [len * n]u8 = undefined;
    for (steps, 0..) |start, i| {
        adrs.setChain(@intCast(i));
        var node = sig[i * n ..][0..n].*;
        for (start..w - 1) |j| {
            adrs.setHash(@intCast(j));
            node = ctx.hash(adrs, &.{&node});
        }
        tops[i * n ..][0..n].* = node;
    }
    var pk_adrs = adrs.*;
    pk_adrs.setTypeAndClear(.wots_pk);
    pk_adrs.setKeyPair(adrs.word(20));
    return ctx.hash(&pk_adrs, &.{&tops});
}

/// xmss_pkFromSig (Algorithm 11).
fn xmssPkFromSig(ctx: *const Ctx, idx: u32, sig: *const [xmss_sig_len]u8, msg: [n]u8, adrs: *Adrs) [n]u8 {
    adrs.setTypeAndClear(.wots_hash);
    adrs.setKeyPair(idx);
    var node = wotsPkFromSig(ctx, sig[0 .. len * n], msg, adrs);
    adrs.setTypeAndClear(.tree);
    adrs.setTreeIndex(idx);
    for (0..hp) |j| {
        const auth = sig[(len + j) * n ..][0..n];
        node = ctx.parent(adrs, @intCast(j + 1), &node, auth, (idx >> @intCast(j)) & 1 == 1);
    }
    return node;
}

/// ht_verify (Algorithm 13).
fn htVerify(
    ctx: *const Ctx,
    msg: [n]u8,
    sig: *const [d * xmss_sig_len]u8,
    idx_tree_in: u64,
    idx_leaf_in: u32,
    pk_root: *const [n]u8,
) bool {
    var idx_tree = idx_tree_in;
    var idx_leaf = idx_leaf_in;
    var node = msg;
    var adrs: Adrs = .{};
    for (0..d) |j| {
        if (j > 0) {
            idx_leaf = @intCast(idx_tree & ((1 << hp) - 1));
            idx_tree >>= hp;
        }
        adrs.setLayer(@intCast(j));
        adrs.setTree(idx_tree);
        node = xmssPkFromSig(ctx, idx_leaf, sig[j * xmss_sig_len ..][0..xmss_sig_len], node, &adrs);
    }
    return std.mem.eql(u8, &node, pk_root);
}

/// fors_pkFromSig (Algorithm 17).
fn forsPkFromSig(ctx: *const Ctx, sig: *const [fors_sig_len]u8, md: *const [md_len]u8, adrs: *Adrs) [n]u8 {
    var roots: [k * n]u8 = undefined;
    for (base2b(a, k, md), 0..) |index, i| {
        const part = sig[i * (a + 1) * n ..][0 .. (a + 1) * n];
        adrs.setTreeHeight(0);
        adrs.setTreeIndex(@intCast(i * (1 << a) + index));
        var node = ctx.hash(adrs, &.{part[0..n]});
        for (0..a) |j| {
            const auth = part[(j + 1) * n ..][0..n];
            node = ctx.parent(adrs, @intCast(j + 1), &node, auth, (index >> @intCast(j)) & 1 == 1);
        }
        roots[i * n ..][0..n].* = node;
    }
    var pk_adrs = adrs.*;
    pk_adrs.setTypeAndClear(.fors_roots);
    pk_adrs.setKeyPair(adrs.word(20));
    return ctx.hash(&pk_adrs, &.{&roots});
}

// ----------------------------------------------------------------- tests

const testing = std.testing;

// Made by the dongle's code (dongle/fanguard-dongle-core, with the RustCrypto
// slh-dsa crate) for the personal key of seed 32 x 0x07: see known_answer in
// its tests, and the same vectors in src/dongle.zig.
pub const kat_pubkey = hex(pubkey_len, "aa794adce89e3f62c46de016f3869f0aa7c35dda51ff6d47c960b81cd4ddf687");
pub const kat_sig: *const [sig_len]u8 = @embedFile("testdata/kat-nopath.slhsig");
const kat_msg = ("fanguard-approval-v1\x00" ++ hex(32, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")).*;

fn hex(comptime size: usize, comptime text: []const u8) [size]u8 {
    var out: [size]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

test "a signature made by the dongle's code verifies" {
    try testing.expect(verify(kat_sig, &kat_msg, &kat_pubkey));
}

test "another message, another key or an altered signature does not verify" {
    var msg = kat_msg;
    msg[msg.len - 1] ^= 1;
    try testing.expect(!verify(kat_sig, &msg, &kat_pubkey));
    try testing.expect(!verify(kat_sig, kat_msg[0 .. kat_msg.len - 1], &kat_pubkey));

    for ([_]usize{ 0, n }) |at| {
        var key = kat_pubkey;
        key[at] ^= 1;
        try testing.expect(!verify(kat_sig, &kat_msg, &key));
    }

    // one bit of R, of the FORS signature, of the first and of the last XMSS
    // signature in the hypertree
    for ([_]usize{ 0, n + 5, n + fors_sig_len - 1, n + fors_sig_len + 3, sig_len - 1 }) |at| {
        var sig = kat_sig.*;
        sig[at] ^= 0x10;
        try testing.expect(!verify(&sig, &kat_msg, &kat_pubkey));
    }
}
