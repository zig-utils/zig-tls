//! Protection of records in one direction.
const std = @import("std");
const suites = @import("suites.zig");
const kdf = @import("kdf.zig");
const random = @import("../random.zig");
const CachedAesGcm = @import("../aes_gcm_cached.zig").CachedAesGcm;

const aes = std.crypto.core.aes;
const Aes128Gcm = CachedAesGcm(aes.Aes128);
const Aes256Gcm = CachedAesGcm(aes.Aes256);
const ChaCha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Sha1 = std.crypto.hash.Sha1;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const max_plaintext = 16384;
/// What protection can add to a record: explicit IV, MAC and a full pad.
pub const max_expansion = 16 + 32 + 256;
pub const header_len = 5;

const Block = union(enum) {
    aes_128: struct { aes.AesEncryptCtx(aes.Aes128), aes.AesDecryptCtx(aes.Aes128) },
    aes_256: struct { aes.AesEncryptCtx(aes.Aes256), aes.AesDecryptCtx(aes.Aes256) },

    fn init(key: []const u8) Block {
        return if (key.len == 16)
            .{ .aes_128 = .{ aes.Aes128.initEnc(key[0..16].*), aes.Aes128.initDec(key[0..16].*) } }
        else
            .{ .aes_256 = .{ aes.Aes256.initEnc(key[0..32].*), aes.Aes256.initDec(key[0..32].*) } };
    }
};

const Cbc = struct {
    block: Block,
    mac: suites.Mac,
    mac_key: [32]u8,
    /// Only TLS 1.0 chains the IV from record to record.
    chained: ?[16]u8,

    fn macLen(c: *const Cbc) usize {
        return if (c.mac == .sha1) 20 else 32;
    }

    fn encrypt(c: *const Cbc, iv: *[16]u8, data: []u8) void {
        switch (c.block) {
            inline else => |*pair| {
                var i: usize = 0;
                while (i < data.len) : (i += 16) {
                    for (iv, data[i..][0..16]) |*x, y| x.* ^= y;
                    pair[0].encrypt(iv, iv);
                    data[i..][0..16].* = iv.*;
                }
            },
        }
    }

    fn decrypt(c: *const Cbc, iv: [16]u8, data: []u8) void {
        var previous = iv;
        switch (c.block) {
            inline else => |*pair| {
                var i: usize = 0;
                while (i < data.len) : (i += 16) {
                    const saved = data[i..][0..16].*;
                    var plain: [16]u8 = undefined;
                    pair[1].decrypt(&plain, &saved);
                    for (data[i..][0..16], plain, previous) |*o, x, y| o.* = x ^ y;
                    previous = saved;
                }
            },
        }
    }

    fn sign(c: *const Cbc, out: *[32]u8, ad: *const [13]u8, data: []const u8) void {
        switch (c.mac) {
            inline .sha1, .sha256 => |m| {
                const H = if (m == .sha1) Sha1 else Sha256;
                var st = std.crypto.auth.hmac.Hmac(H).init(c.mac_key[0..H.digest_length]);
                st.update(ad);
                st.update(data);
                st.final(out[0..H.digest_length]);
            },
            .none => unreachable,
        }
    }

    /// `sign` of the first `len` bytes of `data`, of which all but the last 255 are sure to count. What is hashed, and
    /// where it is read, does not depend on `len`: else the time would tell how long the padding is (Lucky Thirteen).
    fn signSecretLength(c: *const Cbc, out: *[32]u8, ad: *const [13]u8, data: []const u8, len: usize) void {
        switch (c.mac) {
            inline .sha1, .sha256 => |m| {
                const H = if (m == .sha1) Sha1 else Sha256;
                const n = H.digest_length;
                var pad: [64]u8 = @splat(0x36);
                for (pad[0..n], c.mac_key[0..n]) |*x, k| x.* ^= k;
                var st = H.init(.{});
                st.update(&pad);

                // The header and the data, then 0x80, zeros, and the number of bits in the last block.
                const total = ad.len + data.len;
                const used = ad.len + len;
                const last = (used + 8) / 64;
                var length: [8]u8 = undefined;
                std.mem.writeInt(u64, &length, (64 + used) * 8, .big);
                const sure = (total - @min(total, 255)) / 64;
                var words = st.s;
                @memset(&words, 0);
                for (0..(total + 8) / 64 + 1) |at| {
                    var block: [64]u8 = @splat(0);
                    const from = at * 64;
                    const head = if (at == 0) ad.len else 0;
                    @memcpy(block[0..head], ad[0..head]);
                    if (from < total) {
                        const part = data[from + head - ad.len .. @min(total, from + 64) - ad.len];
                        @memcpy(block[head..][0..part.len], part);
                    }
                    if (at >= sure) {
                        const is_last = same(at, last);
                        for (&block, 0..) |*b, i| {
                            const pos = from + i;
                            b.* = (b.* & @as(u8, @truncate(below(pos, used)))) | (0x80 & @as(u8, @truncate(same(pos, used))));
                            if (i >= 56) b.* |= length[i - 56] & @as(u8, @truncate(is_last));
                        }
                        st.update(&block);
                        for (&words, st.s) |*w, x| w.* |= x & @as(u32, @truncate(is_last));
                    } else st.update(&block);
                }
                var inner: [n]u8 = undefined;
                for (words, 0..) |w, i| std.mem.writeInt(u32, inner[i * 4 ..][0..4], w, .big);

                for (&pad) |*x| x.* ^= 0x36 ^ 0x5c;
                st = H.init(.{});
                st.update(&pad);
                st.update(&inner);
                st.final(out[0..n]);
                std.crypto.secureZero(u8, &pad);
            },
            .none => unreachable,
        }
    }

    /// All ones if `a` is less than `b`, and else zero, without a branch. Of numbers below 2^63.
    fn below(a: usize, b: usize) usize {
        return 0 -% ((a -% b) >> (@bitSizeOf(usize) - 1));
    }

    fn same(a: usize, b: usize) usize {
        const x = a ^ b;
        return ((x | (0 -% x)) >> (@bitSizeOf(usize) - 1)) -% 1;
    }
};

pub const Protection = struct {
    cipher: union(enum) {
        aes_128_gcm: Aes128Gcm,
        aes_256_gcm: Aes256Gcm,
        chacha: [32]u8,
        cbc: Cbc,
    },
    iv: [12]u8 = @splat(0),
    version: u16,
    sequence: u64 = 0,

    pub fn keyLen(cipher: suites.Aead) usize {
        return switch (cipher) {
            .aes_128_gcm, .aes_128_cbc => 16,
            else => 32,
        };
    }

    /// From a traffic secret of TLS 1.3.
    pub fn fromSecret(suite: *const suites.Suite, secret: *const kdf.Secret) Protection {
        var key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        var iv: [12]u8 = undefined;
        const k = key[0..keyLen(suite.cipher)];
        kdf.expandLabel(suite.hash, secret, "key", "", k);
        kdf.expandLabel(suite.hash, secret, "iv", "", &iv);
        return init(suite, suites.tls13, k, &iv, "");
    }

    /// How much of the key block of TLS 1.2 one direction takes.
    pub const Lengths = struct { mac: usize, key: usize, iv: usize };

    pub fn lengths(suite: *const suites.Suite, version: u16) Lengths {
        return .{
            .mac = switch (suite.mac) {
                .none => 0,
                .sha1 => 20,
                .sha256 => 32,
            },
            .key = keyLen(suite.cipher),
            .iv = switch (suite.cipher) {
                .aes_128_gcm, .aes_256_gcm => 4,
                .chacha20_poly1305 => 12,
                else => if (version == suites.tls10) 16 else 0,
            },
        };
    }

    pub fn init(suite: *const suites.Suite, version: u16, key: []const u8, iv: []const u8, mac_key: []const u8) Protection {
        var p: Protection = .{
            .cipher = switch (suite.cipher) {
                .aes_128_gcm => .{ .aes_128_gcm = .fromKey(key[0..16].*) },
                .aes_256_gcm => .{ .aes_256_gcm = .fromKey(key[0..32].*) },
                .chacha20_poly1305 => .{ .chacha = key[0..32].* },
                .aes_128_cbc, .aes_256_cbc => .{ .cbc = .{
                    .block = .init(key),
                    .mac = suite.mac,
                    .mac_key = undefined,
                    .chained = if (version == suites.tls10) iv[0..16].* else null,
                } },
            },
            .version = version,
        };
        switch (p.cipher) {
            .cbc => |*c| @memcpy(c.mac_key[0..mac_key.len], mac_key),
            else => @memcpy(p.iv[0..iv.len], iv),
        }
        return p;
    }

    pub fn deinit(p: *Protection) void {
        std.crypto.secureZero(u8, std.mem.asBytes(p));
    }

    fn nonce(p: *const Protection) [12]u8 {
        var n = p.iv;
        for (n[4..], std.mem.toBytes(std.mem.nativeToBig(u64, p.sequence))) |*b, s| b.* ^= s;
        return n;
    }

    /// GCM of TLS 1.2 sends the counter part of the nonce, which is the sequence number.
    fn explicitNonce(p: *const Protection) bool {
        return p.version != suites.tls13 and (p.cipher == .aes_128_gcm or p.cipher == .aes_256_gcm);
    }

    pub fn sealedLen(p: *const Protection, len: usize) usize {
        if (p.version == suites.tls13) return header_len + len + 1 + 16;
        return header_len + switch (p.cipher) {
            .cbc => |*c| @as(usize, if (c.chained == null) 16 else 0) + ((len + c.macLen()) / 16 + 1) * 16,
            .chacha => len + 16,
            else => 8 + len + 16,
        };
    }

    /// Writes the whole record, of `sealedLen` bytes.
    pub fn seal(p: *Protection, out: []u8, content_type: u8, plain: []const u8) void {
        const len = out.len - header_len;
        const tls13 = p.version == suites.tls13;
        out[0] = if (tls13) 23 else content_type;
        std.mem.writeInt(u16, out[1..3], if (tls13) suites.tls12 else p.version, .big);
        std.mem.writeInt(u16, out[3..5], @intCast(len), .big);
        const body = out[header_len..];
        if (p.cipher == .cbc) return p.sealCbc(out[0..3], body, plain);
        if (tls13) {
            @memcpy(body[0..plain.len], plain);
            body[plain.len] = content_type;
            const text = body[0 .. plain.len + 1];
            const tag = body[text.len..][0..16];
            switch (p.cipher) {
                .cbc => unreachable,
                .chacha => |key| ChaCha.encrypt(text, tag, text, out[0..5], p.nonce(), key),
                inline else => |*gcm| gcm.encryptTls13(text, tag, text, out[0..5], p.nonce()),
            }
        } else {
            const ad = additionalData(p.sequence, out[0..3], plain.len);
            const start: usize = if (p.explicitNonce()) 8 else 0;
            if (start > 0) std.mem.writeInt(u64, body[0..8], p.sequence, .big);
            const text = body[start..][0..plain.len];
            const tag = body[start + plain.len ..][0..16];
            switch (p.cipher) {
                .cbc => unreachable,
                .chacha => |key| ChaCha.encrypt(text, tag, plain, &ad, p.nonce(), key),
                inline else => |*gcm| {
                    var n: [12]u8 = p.iv;
                    n[4..12].* = body[0..8].*;
                    gcm.encrypt(text, tag, plain, &ad, n);
                },
            }
        }
        p.sequence += 1;
    }

    fn sealCbc(p: *Protection, head: *const [3]u8, body: []u8, plain: []const u8) void {
        const c = &p.cipher.cbc;
        const ad = additionalData(p.sequence, head, plain.len);
        var iv: [16]u8 = undefined;
        var data = body;
        if (c.chained) |chained| {
            iv = chained;
        } else {
            random.fill(&iv);
            body[0..16].* = iv;
            data = body[16..];
        }
        @memcpy(data[0..plain.len], plain);
        var mac: [32]u8 = undefined;
        c.sign(&mac, &ad, plain);
        const mac_len = c.macLen();
        @memcpy(data[plain.len..][0..mac_len], mac[0..mac_len]);
        const pad = data[plain.len + mac_len ..];
        @memset(pad, @intCast(pad.len - 1));
        c.encrypt(&iv, data);
        if (c.chained != null) c.chained = iv;
        p.sequence += 1;
    }

    pub const Opened = struct { type: u8, plain: []u8 };

    /// Opens a record in place.
    pub fn open(p: *Protection, record: []u8) error{BadRecord}!Opened {
        const head = record[0..5];
        const body = record[header_len..];
        if (p.version == suites.tls13) {
            if (body.len < 17) return error.BadRecord;
            const text = body[0 .. body.len - 16];
            const tag = body[text.len..][0..16].*;
            switch (p.cipher) {
                .cbc => unreachable,
                .chacha => |key| ChaCha.decrypt(text, text, tag, head, p.nonce(), key) catch return error.BadRecord,
                inline else => |*gcm| gcm.decryptTls13(text, text, tag, head, p.nonce()) catch return error.BadRecord,
            }
            p.sequence += 1;
            const end = std.mem.lastIndexOfNone(u8, text, &.{0}) orelse return error.BadRecord;
            return .{ .type = text[end], .plain = text[0..end] };
        }
        if (p.cipher == .cbc) {
            const plain = try p.openCbc(head[0..3], body);
            p.sequence += 1;
            return .{ .type = head[0], .plain = plain };
        }
        const start: usize = if (p.explicitNonce()) 8 else 0;
        if (body.len < start + 16) return error.BadRecord;
        const text = body[start .. body.len - 16];
        const tag = body[body.len - 16 ..][0..16].*;
        const ad = additionalData(p.sequence, head[0..3], text.len);
        switch (p.cipher) {
            .cbc => unreachable,
            .chacha => |key| ChaCha.decrypt(text, text, tag, &ad, p.nonce(), key) catch return error.BadRecord,
            inline else => |*gcm| {
                var n: [12]u8 = p.iv;
                n[4..12].* = body[0..8].*;
                gcm.decrypt(text, text, tag, &ad, n) catch return error.BadRecord;
            },
        }
        p.sequence += 1;
        return .{ .type = head[0], .plain = text };
    }

    fn openCbc(p: *Protection, head: *const [3]u8, body: []u8) error{BadRecord}![]u8 {
        const c = &p.cipher.cbc;
        const mac_len = c.macLen();
        const start: usize = if (c.chained == null) 16 else 0;
        if (body.len % 16 != 0 or body.len < start + mac_len + 1) return error.BadRecord;
        const data = body[start..];
        const iv = c.chained orelse body[0..16].*;
        if (c.chained != null) c.chained = data[data.len - 16 ..][0..16].*;
        c.decrypt(iv, data);
        // Everything from here takes the same steps whatever the padding is.
        const pad: usize = data[data.len - 1];
        const room = data.len - mac_len - 1;
        var good: u8 = @truncate((room -% pad) >> (@bitSizeOf(usize) - 1));
        good = good -% 1;
        const check = @min(@as(usize, 256), data.len);
        for (0..check) |i| {
            const inside: u8 = @truncate((pad -% i) >> (@bitSizeOf(usize) - 1));
            good &= ~((inside -% 1) & (data[data.len - 1 - i] ^ @as(u8, @truncate(pad))));
        }
        good &= good >> 4;
        good &= good >> 2;
        good &= good >> 1;
        const ok = 0 -% @as(usize, good & 1);
        const len = room - (pad & ok);
        var given: [32]u8 = undefined;
        for (given[0..mac_len], 0..) |*b, i| {
            // The MAC lies somewhere in the last mac_len + 256 bytes: read them all.
            b.* = 0;
            const from = room - @min(room, 255);
            for (from..room + 1) |at| {
                b.* |= data[at + i] & @as(u8, @truncate(Cbc.same(at, len)));
            }
        }
        const ad = additionalData(p.sequence, head, len);
        var mac: [32]u8 = undefined;
        c.signSecretLength(&mac, &ad, data[0..room], len);
        var diff: u8 = 0;
        for (mac[0..mac_len], given[0..mac_len]) |x, y| diff |= x ^ y;
        if (diff != 0 or ok == 0) return error.BadRecord;
        return data[0..len];
    }

    fn additionalData(sequence: u64, head: *const [3]u8, len: usize) [13]u8 {
        var ad: [13]u8 = undefined;
        std.mem.writeInt(u64, ad[0..8], sequence, .big);
        ad[8..11].* = head.*;
        std.mem.writeInt(u16, ad[11..13], @intCast(len), .big);
        return ad;
    }
};

test "the MAC of a secret length is the same MAC" {
    const t = std.testing;
    var data: [600]u8 = undefined;
    random.fill(&data);
    for ([_]suites.Mac{ .sha1, .sha256 }) |mac| {
        var c: Cbc = .{ .block = undefined, .mac = mac, .mac_key = undefined, .chained = null };
        random.fill(&c.mac_key);
        for ([_]usize{ 0, 1, 42, 43, 51, 64, 115, 254, 255, 256, 310, 600 }) |most| {
            for (most - @min(most, 255)..most + 1) |len| {
                const ad = Protection.additionalData(7, &.{ 23, 3, 1 }, len);
                var expected: [32]u8 = undefined;
                var actual: [32]u8 = undefined;
                c.sign(&expected, &ad, data[0..len]);
                c.signSecretLength(&actual, &ad, data[0..most], len);
                try t.expectEqualSlices(u8, expected[0..c.macLen()], actual[0..c.macLen()]);
            }
        }
    }
}

test "every suite opens what it seals" {
    const t = std.testing;
    var key: [32]u8 = undefined;
    random.fill(&key);
    var plain: [max_plaintext]u8 = undefined;
    random.fill(&plain);
    const out = try t.allocator.alloc(u8, max_plaintext + max_expansion + header_len);
    defer t.allocator.free(out);
    for (&suites.all) |*suite| for ([_]u16{ suites.tls10, suites.tls11, suites.tls12, suites.tls13 }) |version| {
        if (version < suite.minVersion() or suite.isTls13() != (version == suites.tls13)) continue;
        const sizes = Protection.lengths(suite, version);
        const iv = key[0..if (version == suites.tls13) 12 else sizes.iv];
        var w: Protection = .init(suite, version, key[0..sizes.key], iv, key[0..sizes.mac]);
        var r: Protection = .init(suite, version, key[0..sizes.key], iv, key[0..sizes.mac]);
        for ([_]usize{ 0, 1, 15, 16, 17, 300, 5000, max_plaintext, 31 }) |n| {
            const record = out[0..w.sealedLen(n)];
            w.seal(record, 22, plain[0..n]);
            const opened = try r.open(record);
            try t.expectEqual(22, opened.type);
            try t.expectEqualSlices(u8, plain[0..n], opened.plain);
        }
        for ([_]usize{ 0, 1, 2 }) |where| {
            const record = out[0..w.sealedLen(100)];
            w.seal(record, 23, plain[0..100]);
            const at = ([_]usize{ header_len, record.len - 1, record.len / 2 })[where];
            record[at] ^= 0x40;
            try t.expectError(error.BadRecord, r.open(record));
            r.sequence = w.sequence;
            if (r.cipher == .cbc) r.cipher.cbc.chained = w.cipher.cbc.chained;
        }
    };
}
