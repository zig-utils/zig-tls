//! RSA as TLS and X.509 use it: PKCS #1 v1.5 and PSS signatures over a digest,
//! and the key transport of the old TLS 1.2 suites.
const std = @import("std");
const der = @import("der.zig");
const mont = @import("mont.zig");
const random = @import("../random.zig");

pub const max_bytes = 1024;
const Public = mont.Modulus(max_bytes / 8);
const Prime = mont.Modulus(max_bytes / 16);

pub const Hash = enum {
    /// TLS 1.0 and 1.1 sign MD5 || SHA-1 without naming an algorithm.
    md5_sha1,
    sha1,
    sha256,
    sha384,
    sha512,

    pub fn len(h: Hash) usize {
        return switch (h) {
            .md5_sha1 => 36,
            .sha1 => 20,
            .sha256 => 32,
            .sha384 => 48,
            .sha512 => 64,
        };
    }

    pub fn digest(h: Hash, parts: []const []const u8, out: *[64]u8) []const u8 {
        switch (h) {
            .md5_sha1 => {
                run(std.crypto.hash.Md5, parts, out[0..16]);
                run(std.crypto.hash.Sha1, parts, out[16..36]);
            },
            .sha1 => run(std.crypto.hash.Sha1, parts, out[0..20]),
            .sha256 => run(std.crypto.hash.sha2.Sha256, parts, out[0..32]),
            .sha384 => run(std.crypto.hash.sha2.Sha384, parts, out[0..48]),
            .sha512 => run(std.crypto.hash.sha2.Sha512, parts, out[0..64]),
        }
        return out[0..h.len()];
    }

    fn run(comptime H: type, parts: []const []const u8, out: *[H.digest_length]u8) void {
        var st = H.init(.{});
        for (parts) |p| st.update(p);
        st.final(out);
    }

    /// DigestInfo up to the digest itself (RFC 8017, 9.2).
    fn prefix(h: Hash) []const u8 {
        return switch (h) {
            .md5_sha1 => "",
            .sha1 => "\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14",
            .sha256 => "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20",
            .sha384 => "\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30",
            .sha512 => "\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40",
        };
    }
};

pub const PublicKey = struct {
    n: Public,
    e: [8]u8,

    pub fn init(modulus: []const u8, exponent: []const u8) error{InvalidKey}!PublicKey {
        const e = std.mem.trimStart(u8, exponent, &.{0});
        // BoringSSL's limits: 512 bits at least, an odd exponent of at most 33 bits.
        if (e.len == 0 or e.len > 5 or e[e.len - 1] & 1 == 0 or (e.len == 1 and e[0] < 3)) return error.InvalidKey;
        const n = Public.init(modulus) catch return error.InvalidKey;
        if (n.bits() < 512) return error.InvalidKey;
        var key: PublicKey = .{ .n = n, .e = @splat(0) };
        @memcpy(key.e[8 - e.len ..], e);
        return key;
    }

    /// From the RSAPublicKey inside a SubjectPublicKeyInfo.
    pub fn parse(bytes: []const u8) error{InvalidKey}!PublicKey {
        var r: der.Reader = .{ .bytes = bytes };
        var seq = r.sequence() catch return error.InvalidKey;
        const n = seq.unsigned() catch return error.InvalidKey;
        const e = seq.unsigned() catch return error.InvalidKey;
        if (!seq.done() or !r.done()) return error.InvalidKey;
        return init(n, e);
    }

    pub fn size(k: *const PublicKey) usize {
        return (k.n.bits() + 7) / 8;
    }

    fn apply(k: *const PublicKey, out: []u8, in: []const u8) error{InvalidSignature}!void {
        const x = k.n.fromBytes(in) catch return error.InvalidSignature;
        var y: Public.Elem = undefined;
        k.n.powPublic(&y, &x, std.mem.trimStart(u8, &k.e, &.{0}));
        mont.store(out, &y);
    }

    pub fn verifyPkcs1(k: *const PublicKey, hash: Hash, digest: []const u8, signature: []const u8) error{InvalidSignature}!void {
        const size_ = k.size();
        if (signature.len != size_) return error.InvalidSignature;
        var em: [max_bytes]u8 = undefined;
        var want: [max_bytes]u8 = undefined;
        try k.apply(em[0..size_], signature);
        pad1(want[0..size_], hash, digest) catch return error.InvalidSignature;
        if (!std.mem.eql(u8, em[0..size_], want[0..size_])) return error.InvalidSignature;
    }

    /// The salt is as long as the digest unless `salt_len` says otherwise.
    pub fn verifyPss(k: *const PublicKey, hash: Hash, digest: []const u8, signature: []const u8, salt_len: ?usize) error{InvalidSignature}!void {
        if (signature.len != k.size()) return error.InvalidSignature;
        const h_len = hash.len();
        const s_len = salt_len orelse h_len;
        const em_bits = k.n.bits() - 1;
        const em_len = (em_bits + 7) / 8;
        if (em_len < h_len + s_len + 2) return error.InvalidSignature;
        var buf: [max_bytes]u8 = undefined;
        try k.apply(buf[0..signature.len], signature);
        if (signature.len != em_len and buf[0] != 0) return error.InvalidSignature;
        const em = buf[signature.len - em_len .. signature.len];
        const db = em[0 .. em_len - h_len - 1];
        const h = em[db.len..][0..h_len];
        const top = @as(u8, 0xff) >> @intCast(8 * em_len - em_bits);
        if (em[em_len - 1] != 0xbc or db[0] & ~top != 0) return error.InvalidSignature;
        mgf1(hash, h, db);
        db[0] &= top;
        const pad = db[0 .. db.len - s_len - 1];
        for (pad) |b| if (b != 0) return error.InvalidSignature;
        if (db[pad.len] != 1) return error.InvalidSignature;
        var out: [64]u8 = undefined;
        const again = hash.digest(&.{ &@as([8]u8, @splat(0)), digest, db[pad.len + 1 ..] }, &out);
        if (!std.mem.eql(u8, h, again)) return error.InvalidSignature;
    }

    pub fn encryptPkcs1(k: *const PublicKey, out: *[max_bytes]u8, message: []const u8) error{MessageTooLong}![]const u8 {
        const size_ = k.size();
        if (message.len + 11 > size_) return error.MessageTooLong;
        var em: [max_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &em);
        const pad = size_ - message.len - 3;
        em[0] = 0;
        em[1] = 2;
        random.fill(em[2..][0..pad]);
        for (em[2..][0..pad]) |*b| while (b.* == 0) random.fill(b[0..1]);
        em[2 + pad] = 0;
        @memcpy(em[3 + pad ..][0..message.len], message);
        k.apply(out[0..size_], em[0..size_]) catch unreachable;
        return out[0..size_];
    }
};

pub const PrivateKey = struct {
    public: PublicKey,
    p: Prime,
    q: Prime,
    dp: [max_bytes / 2]u8,
    dq: [max_bytes / 2]u8,
    qinv: Prime.Elem,

    /// From an RSAPrivateKey (PKCS #1).
    pub fn parse(bytes: []const u8) error{InvalidKey}!PrivateKey {
        return parseInner(bytes) catch error.InvalidKey;
    }

    fn parseInner(bytes: []const u8) !PrivateKey {
        var r: der.Reader = .{ .bytes = bytes };
        var seq = try r.sequence();
        // Version 1 would be a key of more than two primes.
        if ((try seq.unsigned()).len != 0) return error.InvalidKey;
        const n = try seq.unsigned();
        const e = try seq.unsigned();
        _ = try seq.unsigned();
        const p = try seq.unsigned();
        const q = try seq.unsigned();
        const dp = try seq.unsigned();
        const dq = try seq.unsigned();
        const qinv = try seq.unsigned();
        if (!seq.done() or !r.done()) return error.InvalidKey;
        var key: PrivateKey = .{
            .public = try .init(n, e),
            .p = try .init(p),
            .q = try .init(q),
            .dp = @splat(0),
            .dq = @splat(0),
            .qinv = undefined,
        };
        if (dp.len > p.len or dq.len > q.len) return error.InvalidKey;
        @memcpy(key.dp[key.dp.len - dp.len ..], dp);
        @memcpy(key.dq[key.dq.len - dq.len ..], dq);
        key.qinv = try key.p.fromBytes(qinv);
        // A signature that verifies shows that all the numbers belong together.
        var probe: [max_bytes]u8 = undefined;
        const size = key.public.size();
        @memset(probe[0..size], 0);
        probe[size - 1] = 2;
        try key.apply(probe[0..size]);
        return key;
    }

    fn apply(k: *const PrivateKey, buf: []u8) error{InvalidKey}!void {
        var m1: Prime.Elem = undefined;
        var m2: Prime.Elem = undefined;
        var h: Prime.Elem = undefined;
        defer inline for (.{ &m1, &m2, &h }) |x| std.crypto.secureZero(u64, x);
        k.p.reduce(&m1, buf);
        k.p.pow(&m1, &m1, k.dp[k.dp.len - k.p.len * 8 ..]);
        k.q.reduce(&m2, buf);
        k.q.pow(&m2, &m2, k.dq[k.dq.len - k.q.len * 8 ..]);
        // h = (m1 - m2) / q mod p, and the result m2 + h * q.
        var m2_bytes: [max_bytes / 2]u8 = undefined;
        defer std.crypto.secureZero(u8, &m2_bytes);
        mont.store(&m2_bytes, &m2);
        k.p.reduce(&h, &m2_bytes);
        k.p.sub(&h, &m1, &h);
        k.p.toMont(&h, &h);
        k.p.mul(&h, &h, &k.qinv);
        var wide: [max_bytes / 8]u64 = @splat(0);
        defer std.crypto.secureZero(u64, &wide);
        @memcpy(wide[0..m2.len], &m2);
        for (h[0..k.p.len], 0..) |x, i| {
            var carry: u64 = 0;
            for (k.q.n[0..k.q.len], wide[i..][0..k.q.len]) |y, *w| {
                const t = @as(u128, x) * y + w.* + carry;
                w.* = @truncate(t);
                carry = @truncate(t >> 64);
            }
            for (wide[i + k.q.len .. k.p.len + k.q.len]) |*w| {
                const t = @as(u128, w.*) + carry;
                w.* = @truncate(t);
                carry = @truncate(t >> 64);
            }
        }
        var result: [max_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &result);
        mont.store(result[0..buf.len], &wide);
        // A fault in one half would give the key away with the signature.
        var check: [max_bytes]u8 = undefined;
        k.public.apply(check[0..buf.len], result[0..buf.len]) catch return error.InvalidKey;
        if (!std.mem.eql(u8, check[0..buf.len], buf)) return error.InvalidKey;
        @memcpy(buf, result[0..buf.len]);
    }

    pub const SignError = error{ KeyTooSmall, InvalidKey };

    pub fn signPkcs1(k: *const PrivateKey, hash: Hash, digest: []const u8, out: *[max_bytes]u8) SignError![]const u8 {
        const em = out[0..k.public.size()];
        try pad1(em, hash, digest);
        try k.apply(em);
        return em;
    }

    pub fn signPss(k: *const PrivateKey, hash: Hash, digest: []const u8, out: *[max_bytes]u8) SignError![]const u8 {
        const h_len = hash.len();
        const em_bits = k.public.n.bits() - 1;
        const em_len = (em_bits + 7) / 8;
        const size = k.public.size();
        if (em_len < 2 * h_len + 2) return error.KeyTooSmall;
        out[0] = 0;
        const em = out[size - em_len .. size];
        const db = em[0 .. em_len - h_len - 1];
        var salt: [64]u8 = undefined;
        random.fill(salt[0..h_len]);
        var h: [64]u8 = undefined;
        _ = hash.digest(&.{ &@as([8]u8, @splat(0)), digest, salt[0..h_len] }, &h);
        @memset(db, 0);
        db[db.len - h_len - 1] = 1;
        @memcpy(db[db.len - h_len ..], salt[0..h_len]);
        mgf1(hash, h[0..h_len], db);
        db[0] &= @as(u8, 0xff) >> @intCast(8 * em_len - em_bits);
        @memcpy(em[db.len..][0..h_len], h[0..h_len]);
        em[em_len - 1] = 0xbc;
        try k.apply(out[0..size]);
        return out[0..size];
    }

    /// The premaster secret of a ClientKeyExchange. A wrong padding silently
    /// gives `fallback` instead, in the same time: anything the peer could tell
    /// apart would be Bleichenbacher's oracle (RFC 5246, 7.4.7.1).
    pub fn decryptPremaster(k: *const PrivateKey, ciphertext: []const u8, version: u16, fallback: *const [48]u8) error{InvalidKey}![48]u8 {
        const size = k.public.size();
        if (ciphertext.len != size or size < 48 + 11) return error.InvalidKey;
        var em: [max_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &em);
        @memcpy(em[0..size], ciphertext);
        try k.apply(em[0..size]);
        const start = size - 48;
        var bad: u8 = em[0] | (em[1] ^ 2) | em[start - 1];
        for (em[2 .. start - 1]) |b| bad |= @truncate(((@as(u16, b) -% 1) >> 8) & 1);
        bad |= em[start] ^ @as(u8, @truncate(version >> 8));
        bad |= em[start + 1] ^ @as(u8, @truncate(version));
        const mask: u8 = @truncate((@as(u16, bad) -% 1) >> 8);
        var out: [48]u8 = undefined;
        for (&out, em[start..size], fallback) |*o, x, f| o.* = (x & mask) | (f & ~mask);
        return out;
    }

    pub fn deinit(k: *PrivateKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(k));
    }
};

fn pad1(em: []u8, hash: Hash, digest: []const u8) error{KeyTooSmall}!void {
    const prefix = hash.prefix();
    const t_len = prefix.len + digest.len;
    if (em.len < t_len + 11) return error.KeyTooSmall;
    em[0] = 0;
    em[1] = 1;
    @memset(em[2 .. em.len - t_len - 1], 0xff);
    em[em.len - t_len - 1] = 0;
    @memcpy(em[em.len - t_len ..][0..prefix.len], prefix);
    @memcpy(em[em.len - digest.len ..], digest);
}

fn mgf1(hash: Hash, seed: []const u8, out: []u8) void {
    var counter: u32 = 0;
    var i: usize = 0;
    while (i < out.len) : (counter += 1) {
        var c: [4]u8 = undefined;
        std.mem.writeInt(u32, &c, counter, .big);
        var buf: [64]u8 = undefined;
        for (hash.digest(&.{ seed, &c }, &buf)) |b| {
            if (i == out.len) break;
            out[i] ^= b;
            i += 1;
        }
    }
}
