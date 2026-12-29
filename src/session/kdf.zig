//! The key schedules, over a hash that is only known at run time.
const std = @import("std");
const x509 = @import("x509.zig");

pub const Hash = x509.Hash;
pub const max_digest = 48;

/// A secret or a digest, with its length.
pub const Secret = struct {
    buf: [max_digest]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(s: *const Secret) []const u8 {
        return s.buf[0..s.len];
    }

    pub fn from(bytes: []const u8) Secret {
        var s: Secret = .{ .len = @intCast(bytes.len) };
        @memcpy(s.buf[0..bytes.len], bytes);
        return s;
    }

    pub fn zeroes(hash: Hash) Secret {
        return .{ .len = @intCast(hash.len()) };
    }
};

pub const Hasher = union(enum) {
    md5_sha1: struct { std.crypto.hash.Md5, std.crypto.hash.Sha1 },
    sha256: std.crypto.hash.sha2.Sha256,
    sha384: std.crypto.hash.sha2.Sha384,

    pub fn init(hash: Hash) Hasher {
        return switch (hash) {
            .md5_sha1 => .{ .md5_sha1 = .{ .init(.{}), .init(.{}) } },
            .sha256 => .{ .sha256 = .init(.{}) },
            .sha384 => .{ .sha384 = .init(.{}) },
            else => unreachable,
        };
    }

    pub fn update(h: *Hasher, bytes: []const u8) void {
        switch (h.*) {
            .md5_sha1 => |*pair| {
                pair[0].update(bytes);
                pair[1].update(bytes);
            },
            inline else => |*s| s.update(bytes),
        }
    }

    /// The digest so far; more may follow.
    pub fn peek(h: *const Hasher) Secret {
        var out: Secret = .{};
        switch (h.*) {
            .md5_sha1 => |pair_| {
                var pair = pair_;
                pair[0].final(out.buf[0..16]);
                pair[1].final(out.buf[16..36]);
                out.len = 36;
            },
            inline else => |s_| {
                var s = s_;
                const n = @TypeOf(s).digest_length;
                s.final(out.buf[0..n]);
                out.len = n;
            },
        }
        return out;
    }
};

pub fn digest(hash: Hash, bytes: []const u8) Secret {
    var h: Hasher = .init(hash);
    h.update(bytes);
    return h.peek();
}

fn Hmac(comptime H: type) type {
    return std.crypto.auth.hmac.Hmac(H);
}

pub fn hmac(hash: Hash, key: []const u8, parts: []const []const u8) Secret {
    var out: Secret = .{};
    switch (hash) {
        inline .sha256, .sha384 => |h| {
            const H = if (h == .sha256) std.crypto.hash.sha2.Sha256 else std.crypto.hash.sha2.Sha384;
            var st = Hmac(H).init(key);
            for (parts) |p| st.update(p);
            st.final(out.buf[0..H.digest_length]);
            out.len = H.digest_length;
        },
        else => unreachable,
    }
    return out;
}

pub fn extract(hash: Hash, salt: *const Secret, ikm: []const u8) Secret {
    return hmac(hash, salt.slice(), &.{ikm});
}

/// HKDF-Expand-Label (RFC 8446, 7.1).
pub fn expandLabel(hash: Hash, secret: *const Secret, label: []const u8, context: []const u8, out: []u8) void {
    var info: [2 + 1 + 255 + 1 + 255]u8 = undefined;
    var w: std.Io.Writer = .fixed(&info);
    w.writeInt(u16, @intCast(out.len), .big) catch unreachable;
    w.writeByte(@intCast(6 + label.len)) catch unreachable;
    w.writeAll("tls13 ") catch unreachable;
    w.writeAll(label) catch unreachable;
    w.writeByte(@intCast(context.len)) catch unreachable;
    w.writeAll(context) catch unreachable;
    var block: Secret = .{};
    var done: usize = 0;
    var i: u8 = 1;
    while (done < out.len) : (i += 1) {
        block = hmac(hash, secret.slice(), &.{ block.slice(), w.buffered(), &.{i} });
        const n = @min(block.len, out.len - done);
        @memcpy(out[done..][0..n], block.buf[0..n]);
        done += n;
    }
}

pub fn deriveSecret(hash: Hash, secret: *const Secret, label: []const u8, transcript: *const Secret) Secret {
    var out: Secret = .zeroes(hash);
    expandLabel(hash, secret, label, transcript.slice(), out.buf[0..out.len]);
    return out;
}

/// The PRF of TLS 1.2, or with `md5_sha1` that of the versions before.
pub fn prf(hash: Hash, secret: []const u8, label: []const u8, seeds: []const []const u8, out: []u8) void {
    switch (hash) {
        .md5_sha1 => {
            @memset(out, 0);
            // The halves overlap by a byte when the length is odd.
            const half = (secret.len + 1) / 2;
            pHash(std.crypto.hash.Md5, secret[0..half], label, seeds, out);
            pHash(std.crypto.hash.Sha1, secret[secret.len - half ..], label, seeds, out);
        },
        .sha256 => {
            @memset(out, 0);
            pHash(std.crypto.hash.sha2.Sha256, secret, label, seeds, out);
        },
        .sha384 => {
            @memset(out, 0);
            pHash(std.crypto.hash.sha2.Sha384, secret, label, seeds, out);
        },
        else => unreachable,
    }
}

/// Mixes P_hash into `out`.
fn pHash(comptime H: type, secret: []const u8, label: []const u8, seeds: []const []const u8, out: []u8) void {
    const M = Hmac(H);
    const key: M = .init(secret);
    var a: [H.digest_length]u8 = undefined;
    var st = key;
    st.update(label);
    for (seeds) |s| st.update(s);
    st.final(&a);
    var done: usize = 0;
    while (done < out.len) {
        st = key;
        st.update(&a);
        st.update(label);
        for (seeds) |s| st.update(s);
        var block: [H.digest_length]u8 = undefined;
        st.final(&block);
        const n = @min(block.len, out.len - done);
        for (out[done..][0..n], block[0..n]) |*o, b| o.* ^= b;
        done += n;
        st = key;
        st.update(&a);
        st.final(&a);
    }
}

// RFC 8448, section 3: the secrets of a simple 1-RTT handshake.
test "tls 1.3 schedule" {
    const t = std.testing;
    var buf: [32]u8 = undefined;
    const zero: Secret = .zeroes(.sha256);
    const early = extract(.sha256, &zero, zero.slice());
    try t.expectEqualSlices(u8, try std.fmt.hexToBytes(&buf, "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"), early.slice());
    const derived = deriveSecret(.sha256, &early, "derived", &digest(.sha256, ""));
    try t.expectEqualSlices(u8, try std.fmt.hexToBytes(&buf, "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"), derived.slice());
}

// The test vector for P_SHA256 that Linux and mbed TLS use.
test prf {
    var buf: [100]u8 = undefined;
    var secret: [16]u8 = undefined;
    var seed: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&secret, "9bbe436ba940f017b17652849a71db35");
    _ = try std.fmt.hexToBytes(&seed, "a0ba9f936cda311827a6f796ffd5198c");
    prf(.sha256, &secret, "test label", &.{&seed}, &buf);
    var want: [16]u8 = undefined;
    try std.testing.expectEqualSlices(u8, try std.fmt.hexToBytes(&want, "e3f229ba727be17b8d122620557cd453"), buf[0..16]);
}
