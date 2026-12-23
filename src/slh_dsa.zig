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
    return verifyWithContext(sig, msg, "", pk);
}

/// slh_verify (Algorithm 24): `verify` for a signature made with a context
/// string. The dongle's have none; the vectors of the tests do.
fn verifyWithContext(sig: *const [sig_len]u8, msg: []const u8, context: []const u8, pk: *const [pubkey_len]u8) bool {
    if (context.len > 255) return false;
    const pk_seed = pk[0..n];
    const pk_root = pk[n..];
    const digest = hMsg(sig[0..n], pk_seed, pk_root, context, msg);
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
/// where M' is 0x00 (no pre-hash), the length of the context in a byte, the
/// context and the message.
fn hMsg(r: *const [n]u8, pk_seed: *const [n]u8, pk_root: *const [n]u8, context: []const u8, msg: []const u8) [m]u8 {
    var s = Sha256.init(.{});
    s.update(r);
    s.update(pk_seed);
    s.update(pk_root);
    s.update(&[2]u8{ 0, @intCast(context.len) });
    s.update(context);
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

// The vectors below come from two implementations that share no code with
// the dongle's.

// OpenSSL 4.0.4. Each key is made from a seed (SK.seed, SK.prf, PK.seed), so
// that the deterministic signature can be made again, byte for byte; a
// hedged one differs every time, and any of them must verify.
//   openssl genpkey -algorithm SLH-DSA-SHA2-128f -pkeyopt hexseed:SEED -out k.pem
//   printf %s MESSAGE > msg
//   openssl pkeyutl -sign -inkey k.pem -in msg -out openssl-hedged.slhsig
//   openssl pkeyutl -sign -inkey k.pem -in msg -pkeyopt deterministic:1 \
//       -out openssl-deterministic.slhsig
// The public key is the last 32 bytes of
//   openssl pkey -in k.pem -pubout -outform DER
// SEED of the hedged one:
//   b1a5b883f0cf111eb272aaf8ff0daf19c1fc66cde0060a31aa52f5d83478183df13aea0f394e6e9a1a25c08096f26ea1
// and of the deterministic one:
//   788078e3752f200a3c5874c4f691c943931976b988c6df0887f5eba0102686f6c7142a4b1bf0b582944f43c4661ec6cb
const openssl_hedged_pubkey = hex(pubkey_len, "f13aea0f394e6e9a1a25c08096f26ea10997a030e12beabf097495d1bd58ca48");
const openssl_hedged_msg = "SLH-DSA-SHA2-128f, signed by OpenSSL: hedged";
const openssl_hedged_sig: *const [sig_len]u8 = @embedFile("testdata/openssl-hedged.slhsig");
const openssl_deterministic_pubkey = hex(pubkey_len, "c7142a4b1bf0b582944f43c4661ec6cb4b2a79f0e110cf4734e209721ce7bc5a");
const openssl_deterministic_msg = "SLH-DSA-SHA2-128f, signed by OpenSSL: deterministic";
const openssl_deterministic_sig: *const [sig_len]u8 = @embedFile("testdata/openssl-deterministic.slhsig");

test "signatures made by OpenSSL verify, hedged and deterministic" {
    try testing.expect(verify(openssl_hedged_sig, openssl_hedged_msg, &openssl_hedged_pubkey));
    try testing.expect(verify(openssl_deterministic_sig, openssl_deterministic_msg, &openssl_deterministic_pubkey));
}

// NIST's ACVP vectors for the verification of SLH-DSA signatures:
// gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json of
// https://github.com/usnistgov/ACVP-Server, at commit 3adf0837732e (SHA-256
// of the file: fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0).
// The cases are of its test group tgId 1: SLH-DSA-SHA2-128f, external
// interface, pure. Each is the test of that tcId: `testPassed`, `pk` and
// `context` are here, `message` and `signature` are the bytes of
// testdata/acvp-<tcId>.msg and .slhsig, and the comment is its `reason`. The
// other tests of the group give the same reasons again (4, 6, 8, 14) or have
// a signature that is not 17,088 bytes (3, 7, 12, 13), which `verify` cannot
// be given.
const AcvpCase = struct {
    tc_id: u8,
    passes: bool,
    pk: [pubkey_len]u8,
    context: []const u8,
    msg: []const u8,
    sig: *const [sig_len]u8,
};

fn acvp(comptime tc_id: u8, comptime passes: bool, comptime pk: []const u8, comptime context: []const u8) AcvpCase {
    const file = std.fmt.comptimePrint("testdata/acvp-{d}", .{tc_id});
    return .{
        .tc_id = tc_id,
        .passes = passes,
        .pk = hex(pubkey_len, pk),
        .context = &hex(context.len / 2, context),
        .msg = @embedFile(file ++ ".msg"),
        .sig = @embedFile(file ++ ".slhsig"),
    };
}

const acvp_cases = [_]AcvpCase{
    // valid signature and message
    acvp(
        1,
        true,
        "502915fe00d27d5632818e554188ad7666798b6ae64e703ea7fcf505b895ecd8",
        "f2dd7edfdd0656b06b100fd0669f8068b7e15ff29719da6cd5870eff2c738798" ++
            "c228918f63a3dbe7feb06945c91e589daa74a003cd7733846ce282b8ed5560d5" ++
            "56d8efbe3d2bdd57e52c69ca9e474f573ffc548d48dd71b1e7cfbb41fbc01468" ++
            "7b078d19769799ff02e9e13f291b5328247e7901bddbdce3f26556d72be041c6" ++
            "6b93e5f26f73d6b8fd126925c163173ea6e6213c8780fb60f9fc8c4c5097126c" ++
            "0ea2a24059fa0f45ba0081b93cd6e07eb1a76e3d4c50690ed43fec7eb9",
    ),
    acvp(
        11,
        true,
        "820b6f105eb4f55483461fa1bbc5ca8840a8b0d7f7ad39929de0f58a566eb1a1",
        "1e8420e547d99e1731c8c0915e0d0b8a7093e6f8ce771acdd32a003298c7670f" ++
            "b067e3c74471dc8be584ae197de18d9d625a7865afde21024b65562364839bdf" ++
            "e13e73ecaa6ee4e9f995d7ef7a6532294e64b634a6484e23538d35295ad620bc" ++
            "74287eb00bdc02198e1faefd027490808fb1f98540100760ef7ec8ac877208a8" ++
            "93d9640ae6c2db48eaf744ada83ea21c39bc9c637eb496d93264",
    ),
    // modified message
    acvp(
        10,
        false,
        "1a455adb9f40140d48c2ea6c552de4fca37fa9603008bcef8fa4444f84c5f48e",
        "fea773b95d00583c6d90c437910e59e229d2",
    ),
    // modified signature - R
    acvp(
        2,
        false,
        "1d5cd4efb3f38609d62d1ca15a4c0d6a51e974798c43c6e3ec718c7db63f5906",
        "13b7296db10fc447533285efd99bec0466f44b6cbe65060e3562354d976dc3cc" ++
            "c63806c441b534631a95a0adbcd9b10060946898d52f7d197b6b22e673dfddf4" ++
            "df41c98b9b4d98cf8d209c3b7e82795748a92d7561a30e8fc3a112d984c284b7" ++
            "d01f303630faaa8d09ca3ce3bf40bb8d44a7a8f896ae130f78fa8545dba199c9" ++
            "045c7b3910befef1a1c42374",
    ),
    // modified signature - SIGFORS
    acvp(
        5,
        false,
        "26e1ad391729294fb3611600f5f9f9dca47efc53b8712277779bb4b71e6637f6",
        "7196a4ab7b7d7b7c374819e69ca2a51e3fc2e63a5281b9b0e62804375c8bdc89" ++
            "e7cf9756a9295a8f9c46938d75720549512e0468db6a1d08ec4ed4d50d18c2cb" ++
            "d58f59a1ecf74d442ac2a46f8aa5febbfe11501f57b1194071834df76d84",
    ),
    // modified signature - SIGHT
    acvp(
        9,
        false,
        "56633fe65cb6e5dac5ff46f867903a5c477198aecfe6d9a03737269c134f4146",
        "15d6f00cb959d6e61d07610f00d1b2a1174a7b95b34956714c15f9d3918ed708" ++
            "b4bb84c0463ad2b3003c0dcf4df1ea5955e94c0f115007999636468c0cd7222a" ++
            "d7ae00ea2a078b645a8de5bbe2eca793a106aab4b9aeb7b5a6afc7d19e2c40e5" ++
            "f7efbbf4858c5fff9d06bec805ae495d07e4b94cbc1a1a92a386768a06286a18" ++
            "55ea692b49af785a5267ced4415a3b1d39cef9084595d0611b05a4fde6b1676c" ++
            "da002340cb822b01edfee18d7b369847835d3c6e944418782b35ae75b1655934" ++
            "f44a0adaa2be7a753c8e4d5d0efb96ca",
    ),
};

test "the ACVP vectors verify, or do not, as NIST says" {
    for (acvp_cases) |case| {
        errdefer std.debug.print("ACVP tcId {d}\n", .{case.tc_id});
        try testing.expectEqual(case.passes, verifyWithContext(case.sig, case.msg, case.context, &case.pk));
    }
}

test "a signature verifies only with the context it was made for" {
    const case = acvp_cases[0];
    try testing.expect(!verify(case.sig, case.msg, &case.pk));
    try testing.expect(!verifyWithContext(case.sig, case.msg, case.context[1..], &case.pk));
    // The same bytes after the length, but the context ends one byte sooner.
    const cut = case.context.len - 1;
    try testing.expect(!verifyWithContext(case.sig, case.context[cut..] ++ case.msg, case.context[0..cut], &case.pk));
}
