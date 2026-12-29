//! AES-GCM with cached key schedule and GHASH subkey for hot record paths.
const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const modes = crypto.core.modes;
const Ghash = crypto.onetimeauth.Ghash;
const AuthenticationError = crypto.errors.AuthenticationError;
const hw_gcm = @import("crypto/hw_gcm.zig");

pub fn CachedAesGcm(comptime Aes: type) type {
    const dummy_key: [Aes.key_bits / 8]u8 = undefined;
    const AesCtx = @TypeOf(Aes.initEnc(dummy_key));
    const has_stitched_gcm = hw_gcm.enabled and (Aes.key_bits == 128 or Aes.key_bits == 256);

    return struct {
        pub const tag_length = 16;
        pub const nonce_length = 12;
        pub const key_length = Aes.key_bits / 8;

        aes: AesCtx,
        h: [16]u8,
        hw_aes_key: if (has_stitched_gcm) hw_gcm.AesKey else void = undefined,
        hw_htable: if (has_stitched_gcm) [16]hw_gcm.U128 else void = undefined,
        /// GHASH state after the padded 5-byte TLS 1.3 AD block (keyed by record payload length).
        tls13_mac_after_ad: Ghash = undefined,
        /// The header that `tls13_mac_after_ad` is for; no record has the first one.
        tls13_ad: [5]u8 = @splat(0xff),
        tls13_tag_mask_npub: [nonce_length]u8 = @splat(0xff),
        tls13_tag_mask: [16]u8 = undefined,
        tls13_bulk_ivec: [16]u8 = undefined,

        pub fn fromKey(key: [key_length]u8) @This() {
            var ctx: @This() = .{ .aes = Aes.initEnc(key), .h = undefined };
            ctx.aes.encrypt(&ctx.h, &@splat(0));
            if (comptime has_stitched_gcm) {
                ctx.hw_aes_key = hw_gcm.initAesKey(Aes.key_bits, &key);
                hw_gcm.initHtable(&ctx.hw_htable, ctx.h);
            }
            return ctx;
        }

        fn ensureTls13MacAfterAd(ctx: *@This(), ad: *const [5]u8) void {
            const payload_len = mem.readInt(u16, ad[3..5], .big);
            if (payload_len < tag_length) return;
            if (mem.eql(u8, &ctx.tls13_ad, ad)) return;
            var ad_block: [16]u8 = undefined;
            @memcpy(ad_block[0..5], ad);
            @memset(ad_block[5..], 0);
            const ct_len = payload_len - tag_length;
            const ct_blocks = (ct_len + Ghash.block_length - 1) / Ghash.block_length;
            var mac = Ghash.initForBlockCount(&ctx.h, 1 + ct_blocks + 1);
            mac.update(&ad_block);
            mac.pad();
            ctx.tls13_mac_after_ad = mac;
            ctx.tls13_ad = ad.*;
        }

        fn ensureTls13TagMask(ctx: *@This(), npub: [nonce_length]u8) void {
            if (mem.eql(u8, &npub, &ctx.tls13_tag_mask_npub)) return;
            var j: [16]u8 = undefined;
            j[0..nonce_length].* = npub;
            mem.writeInt(u32, j[nonce_length..][0..4], 1, .big);
            ctx.aes.encrypt(&ctx.tls13_tag_mask, &j);
            var ivec: [16]u8 = undefined;
            ivec[0..nonce_length].* = npub;
            mem.writeInt(u32, ivec[nonce_length..][0..4], 2, .big);
            ctx.tls13_bulk_ivec = ivec;
            ctx.tls13_tag_mask_npub = npub;
        }

        fn finishTls13Mac(mac: *Ghash, ct_len: usize, tag: *[tag_length]u8, t: *const [16]u8) void {
            var final_block: [16]u8 = undefined;
            mem.writeInt(u64, final_block[0..8], 40, .big);
            mem.writeInt(u64, final_block[8..16], @as(u64, ct_len) * 8, .big);
            mac.update(&final_block);
            mem.writeInt(u128, tag[0..16], mac.acc, .big);
            for (t, 0..) |x, i| tag[i] ^= x;
        }

        inline fn gcmBlockCount(ad_len: usize, c_len: usize) usize {
            return (ad_len + Ghash.block_length - 1) / Ghash.block_length +
                (c_len + Ghash.block_length - 1) / Ghash.block_length + 1;
        }

        pub fn encrypt(
            ctx: *const @This(),
            c: []u8,
            tag: *[tag_length]u8,
            m: []const u8,
            ad: []const u8,
            npub: [nonce_length]u8,
        ) void {
            var t: [16]u8 = undefined;
            var j: [16]u8 = undefined;
            j[0..nonce_length].* = npub;
            mem.writeInt(u32, j[nonce_length..][0..4], 1, .big);
            ctx.aes.encrypt(&t, &j);

            var mac = Ghash.initForBlockCount(&ctx.h, gcmBlockCount(ad.len, c.len));
            mac.update(ad);
            mac.pad();

            mem.writeInt(u32, j[nonce_length..][0..4], 2, .big);
            modes.ctr(@TypeOf(ctx.aes), ctx.aes, c, m, j, .big);
            mac.update(c[0..m.len]);
            mac.pad();

            var final_block = ctx.h;
            mem.writeInt(u64, final_block[0..8], @as(u64, ad.len) * 8, .big);
            mem.writeInt(u64, final_block[8..16], @as(u64, m.len) * 8, .big);
            mac.update(&final_block);
            mac.final(tag);
            for (t, 0..) |x, i| tag[i] ^= x;
        }

        /// TLS 1.3 record path: AD is always the 5-byte record header.
        pub fn encryptTls13(
            ctx: *@This(),
            c: []u8,
            tag: *[tag_length]u8,
            m: []const u8,
            ad: *const [5]u8,
            npub: [nonce_length]u8,
        ) void {
            ctx.ensureTls13MacAfterAd(ad);
            ctx.ensureTls13TagMask(npub);
            const t = &ctx.tls13_tag_mask;

            if (comptime has_stitched_gcm) {
                if (m.len >= hw_gcm.min_bulk_len) {
                    var xi = hw_gcm.xiFromAcc(ctx.tls13_mac_after_ad.acc);
                    var ivec = ctx.tls13_bulk_ivec;
                    const bulk = hw_gcm.encryptBulk(&ctx.hw_aes_key, &ctx.hw_htable, c[0..m.len], m, &xi, &ivec);

                    var mac = ctx.tls13_mac_after_ad;
                    mac.acc = hw_gcm.accFromXi(&xi);
                    if (bulk < m.len) {
                        modes.ctr(@TypeOf(ctx.aes), ctx.aes, c[bulk..m.len], m[bulk..m.len], ivec, .big);
                        mac.update(c[bulk..m.len]);
                        mac.pad();
                    }
                    finishTls13Mac(&mac, m.len, tag, t);
                    return;
                }
            }

            const j = ctx.tls13_bulk_ivec;
            modes.ctr(@TypeOf(ctx.aes), ctx.aes, c, m, j, .big);

            var mac = ctx.tls13_mac_after_ad;
            mac.update(c[0..m.len]);
            mac.pad();
            finishTls13Mac(&mac, m.len, tag, t);
        }

        pub fn decrypt(
            ctx: *const @This(),
            m: []u8,
            c: []const u8,
            tag: [tag_length]u8,
            ad: []const u8,
            npub: [nonce_length]u8,
        ) AuthenticationError!void {
            var t: [16]u8 = undefined;
            var j: [16]u8 = undefined;
            j[0..nonce_length].* = npub;
            mem.writeInt(u32, j[nonce_length..][0..4], 1, .big);
            ctx.aes.encrypt(&t, &j);

            var mac = Ghash.initForBlockCount(&ctx.h, gcmBlockCount(ad.len, c.len));
            mac.update(ad);
            mac.pad();
            mac.update(c);
            mac.pad();

            var final_block = ctx.h;
            mem.writeInt(u64, final_block[0..8], @as(u64, ad.len) * 8, .big);
            mem.writeInt(u64, final_block[8..16], @as(u64, m.len) * 8, .big);
            mac.update(&final_block);
            var computed_tag: [Ghash.mac_length]u8 = undefined;
            mac.final(&computed_tag);
            for (t, 0..) |x, i| computed_tag[i] ^= x;

            const verify = crypto.timing_safe.eql([tag_length]u8, computed_tag, tag);
            if (!verify) {
                crypto.secureZero(u8, &computed_tag);
                crypto.secureZero(u8, m);
                return error.AuthenticationFailed;
            }

            mem.writeInt(u32, j[nonce_length..][0..4], 2, .big);
            modes.ctr(@TypeOf(ctx.aes), ctx.aes, m, c, j, .big);
        }

        /// TLS 1.3 record path: AD is always the 5-byte record header.
        pub fn decryptTls13(
            ctx: *@This(),
            m: []u8,
            c: []const u8,
            tag: [tag_length]u8,
            ad: *const [5]u8,
            npub: [nonce_length]u8,
        ) AuthenticationError!void {
            ctx.ensureTls13MacAfterAd(ad);
            ctx.ensureTls13TagMask(npub);
            const t = &ctx.tls13_tag_mask;

            if (comptime has_stitched_gcm) {
                if (m.len >= hw_gcm.min_bulk_len) {
                    var xi = hw_gcm.xiFromAcc(ctx.tls13_mac_after_ad.acc);
                    var ivec = ctx.tls13_bulk_ivec;
                    const bulk = hw_gcm.decryptBulk(&ctx.hw_aes_key, &ctx.hw_htable, m[0..m.len], c, &xi, &ivec);
                    var mac = ctx.tls13_mac_after_ad;
                    mac.acc = hw_gcm.accFromXi(&xi);
                    if (bulk < m.len) {
                        mac.update(c[bulk..]);
                        mac.pad();
                        modes.ctr(@TypeOf(ctx.aes), ctx.aes, m[bulk..m.len], c[bulk..m.len], ivec, .big);
                    }
                    var computed_tag: [tag_length]u8 = undefined;
                    finishTls13Mac(&mac, m.len, &computed_tag, t);
                    const verify = crypto.timing_safe.eql([tag_length]u8, computed_tag, tag);
                    if (!verify) {
                        crypto.secureZero(u8, &computed_tag);
                        // Wipe unauthenticated plaintext written by stitched decryptBulk
                        // (note: @memset(m, undefined) is elided in ReleaseFast).
                        crypto.secureZero(u8, m);
                        return error.AuthenticationFailed;
                    }
                    return;
                }
            }

            var mac = ctx.tls13_mac_after_ad;
            mac.update(c);
            mac.pad();

            var computed_tag: [tag_length]u8 = undefined;
            finishTls13Mac(&mac, m.len, &computed_tag, t);

            const verify = crypto.timing_safe.eql([tag_length]u8, computed_tag, tag);
            if (!verify) {
                crypto.secureZero(u8, &computed_tag);
                crypto.secureZero(u8, m);
                return error.AuthenticationFailed;
            }

            const j = ctx.tls13_bulk_ivec;
            modes.ctr(@TypeOf(ctx.aes), ctx.aes, m, c, j, .big);
        }

        /// Securely erase expanded AES round keys, GHASH H-table, and cached tag masks.
        pub fn zeroize(ctx: *@This()) void {
            crypto.secureZero(u8, mem.asBytes(&ctx.aes));
            crypto.secureZero(u8, &ctx.h);
            if (comptime has_stitched_gcm) {
                crypto.secureZero(u8, mem.asBytes(&ctx.hw_aes_key));
                crypto.secureZero(u8, mem.asBytes(&ctx.hw_htable));
            }
            crypto.secureZero(u8, mem.asBytes(&ctx.tls13_mac_after_ad));
            crypto.secureZero(u8, &ctx.tls13_tag_mask);
            crypto.secureZero(u8, &ctx.tls13_bulk_ivec);
            ctx.tls13_ad = @splat(0xff);
        }
    };
}

const testing = std.testing;

test "CachedAesGcm matches std" {
    const Std = crypto.aead.aes_gcm.Aes128Gcm;
    const Cached = CachedAesGcm(crypto.core.aes.Aes128);
    var key: [16]u8 = undefined;
    @memset(&key, 0x69);
    var npub: [12]u8 = undefined;
    @memset(&npub, 0x42);
    const m = "Test with message only";
    const ad = "";
    var c_std: [m.len]u8 = undefined;
    var tag_std: [16]u8 = undefined;
    Std.encrypt(&c_std, &tag_std, m, ad, npub, key);
    var ctx = Cached.fromKey(key);
    var c_cached: [m.len]u8 = undefined;
    var tag_cached: [16]u8 = undefined;
    ctx.encrypt(&c_cached, &tag_cached, m, ad, npub);
    try testing.expectEqualSlices(u8, &c_std, &c_cached);
    try testing.expectEqualSlices(u8, &tag_std, &tag_cached);
}

test "CachedAesGcm encryptTls13 reuses AD mac state" {
    const Cached = CachedAesGcm(crypto.core.aes.Aes128);
    var key: [16]u8 = undefined;
    @memset(&key, 0x33);
    var ctx = Cached.fromKey(key);
    var npub: [12]u8 = undefined;
    @memset(&npub, 0x44);
    var ad: [5]u8 = .{ 0x17, 0x03, 0x03, 0x40, 0x11 };
    const m = "repeatable-payload!!";
    var c1: [m.len]u8 = undefined;
    var c2: [m.len]u8 = undefined;
    var tag1: [16]u8 = undefined;
    var tag2: [16]u8 = undefined;
    ctx.encryptTls13(&c1, &tag1, m, &ad, npub);
    npub[11] +%= 1;
    ctx.encryptTls13(&c2, &tag2, m, &ad, npub);
    try testing.expect(!mem.eql(u8, &tag1, &tag2));
    try testing.expectEqual(@as(u16, 0x4011), mem.readInt(u16, ctx.tls13_ad[3..5], .big));
}

test "CachedAesGcm authenticates the whole header of every record" {
    const Cached = CachedAesGcm(crypto.core.aes.Aes128);
    var ctx = Cached.fromKey(@splat(0x33));
    const npub: [12]u8 = @splat(0x44);
    const m = "sixteen bytes!!!";
    var c: [m.len]u8 = undefined;
    var out: [m.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    const ad: [5]u8 = .{ 0x17, 0x03, 0x03, 0x00, 0x20 };
    const changed: [5]u8 = .{ 0x17, 0x03, 0x01, 0x00, 0x20 };
    ctx.encryptTls13(&c, &tag, m, &ad, npub);
    try ctx.decryptTls13(&out, &c, tag, &ad, npub);
    try testing.expectError(error.AuthenticationFailed, ctx.decryptTls13(&out, &c, tag, &changed, npub));
}

test "CachedAesGcm encryptTls13 matches generic" {
    const Cached = CachedAesGcm(crypto.core.aes.Aes128);
    var key: [16]u8 = undefined;
    @memset(&key, 0x55);
    var ctx = Cached.fromKey(key);
    var npub: [12]u8 = undefined;
    @memset(&npub, 0xaa);
    const m = "sixteen bytes!!!";
    var ad: [5]u8 = .{ 0x17, 0x03, 0x03, 0x00, 0x11 };
    var c_tls: [m.len]u8 = undefined;
    var tag_tls: [16]u8 = undefined;
    var c_gen: [m.len]u8 = undefined;
    var tag_gen: [16]u8 = undefined;
    ctx.encryptTls13(&c_tls, &tag_tls, m, &ad, npub);
    ctx.encrypt(&c_gen, &tag_gen, m, &ad, npub);
    try testing.expectEqualSlices(u8, &c_tls, &c_gen);
    try testing.expectEqualSlices(u8, &tag_tls, &tag_gen);
}

test "CachedAesGcm AES-256 encryptTls13 bulk matches generic" {
    const Cached = CachedAesGcm(crypto.core.aes.Aes256);
    var key: [32]u8 = undefined;
    @memset(&key, 0x88);
    var ctx = Cached.fromKey(key);
    var npub: [12]u8 = undefined;
    @memset(&npub, 0xaa);
    var ad: [5]u8 = .{ 0x17, 0x03, 0x03, 0x40, 0x11 };
    var m: [16385]u8 = undefined;
    @memset(&m, 0xcd);
    var c_tls: [m.len]u8 = undefined;
    var c_gen: [m.len]u8 = undefined;
    var tag_tls: [16]u8 = undefined;
    var tag_gen: [16]u8 = undefined;
    ctx.encryptTls13(&c_tls, &tag_tls, &m, &ad, npub);
    ctx.encrypt(&c_gen, &tag_gen, &m, &ad, npub);
    try testing.expectEqualSlices(u8, &c_tls, &c_gen);
    try testing.expectEqualSlices(u8, &tag_tls, &tag_gen);
}

test "CachedAesGcm encryptTls13 bulk matches generic" {
    const Cached = CachedAesGcm(crypto.core.aes.Aes128);
    var key: [16]u8 = undefined;
    @memset(&key, 0x77);
    var ctx = Cached.fromKey(key);
    var npub: [12]u8 = undefined;
    @memset(&npub, 0x99);
    var ad: [5]u8 = .{ 0x17, 0x03, 0x03, 0x40, 0x11 };
    var m: [16385]u8 = undefined;
    @memset(&m, 0xab);
    var c_tls: [m.len]u8 = undefined;
    var c_gen: [m.len]u8 = undefined;
    var tag_tls: [16]u8 = undefined;
    var tag_gen: [16]u8 = undefined;
    ctx.encryptTls13(&c_tls, &tag_tls, &m, &ad, npub);
    ctx.encrypt(&c_gen, &tag_gen, &m, &ad, npub);
    try testing.expectEqualSlices(u8, &c_tls, &c_gen);
    try testing.expectEqualSlices(u8, &tag_tls, &tag_gen);
    var out: [m.len]u8 = undefined;
    try ctx.decryptTls13(&out, &c_tls, tag_tls, &ad, npub);
    try testing.expectEqualSlices(u8, &m, &out);
}

test "CachedAesGcm AES-256 decryptTls13 roundtrip" {
    const Cached = CachedAesGcm(crypto.core.aes.Aes256);
    var key: [32]u8 = undefined;
    @memset(&key, 0x11);
    var ctx = Cached.fromKey(key);
    var npub: [12]u8 = undefined;
    @memset(&npub, 0x22);
    var ad: [5]u8 = .{ 0x17, 0x03, 0x03, 0x40, 0x11 };
    var m: [16385]u8 = undefined;
    @memset(&m, 0xee);
    var c: [m.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    ctx.encryptTls13(&c, &tag, &m, &ad, npub);
    var out: [m.len]u8 = undefined;
    try ctx.decryptTls13(&out, &c, tag, &ad, npub);
    try testing.expectEqualSlices(u8, &m, &out);
}

test "CachedAesGcm roundtrip" {
    const Cached = CachedAesGcm(crypto.core.aes.Aes128);
    var key: [Cached.key_length]u8 = undefined;
    @memset(&key, 0x11);
    var ctx = Cached.fromKey(key);
    var npub: [12]u8 = undefined;
    @memset(&npub, 0);
    npub[11] = 1;
    const ad = "tls";
    const m = "hello";
    var c: [m.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    ctx.encrypt(&c, &tag, m, ad, npub);
    var out: [m.len]u8 = undefined;
    try ctx.decrypt(&out, &c, tag, ad, npub);
    try testing.expectEqualSlices(u8, m, &out);
}

test "CachedAesGcm wipes output buffer on auth failure and zeroizes schedules" {
    const Cached = CachedAesGcm(crypto.core.aes.Aes256);
    const key: [32]u8 = @splat(0x7a);
    var ctx = Cached.fromKey(key);
    const npub: [12]u8 = @splat(0x3b);
    const m: [512]u8 = @splat(0x5c);
    var ad: [5]u8 = .{ 0x17, 0x03, 0x03, 0x02, 0x10 }; // 512 + 16 = 528 = 0x0210
    var c: [m.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    ctx.encryptTls13(&c, &tag, &m, &ad, npub);

    // Tamper tag: stitched decryptBulk writes plaintext before tag check,
    // so decryptTls13 MUST wipe `out` before returning AuthenticationFailed.
    tag[0] ^= 0x01;
    var out: [m.len]u8 = @splat(0xaa);
    try testing.expectError(error.AuthenticationFailed, ctx.decryptTls13(&out, &c, tag, &ad, npub));
    const expected_zero: [m.len]u8 = @splat(0);
    try testing.expectEqualSlices(u8, &expected_zero, &out);

    ctx.zeroize();
    const zero16: [16]u8 = @splat(0);
    try testing.expectEqualSlices(u8, &zero16, &ctx.h);
    try testing.expectEqualSlices(u8, &zero16, &ctx.tls13_tag_mask);
}
