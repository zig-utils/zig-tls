//! Ephemeral key agreement.
const std = @import("std");
const p521 = @import("p521.zig");
const random = @import("../random.zig");

const X25519 = std.crypto.dh.X25519;
const recoverPublicKey = @import("../crypto/x25519_base.zig").recoverPublicKey;
const P256 = std.crypto.ecc.P256;
const P384 = std.crypto.ecc.P384;
const MlKem = std.crypto.kem.ml_kem.MLKem768;
const MlKem1024 = std.crypto.kem.ml_kem.MLKem1024;

pub const Group = enum(u16) {
    secp256r1 = 23,
    secp384r1 = 24,
    secp521r1 = 25,
    x25519 = 29,
    mlkem1024 = 0x0202,
    x25519_mlkem768 = 0x11ec,

    pub fn isEc(g: Group) bool {
        return g != .x25519_mlkem768 and g != .mlkem1024;
    }

    pub fn fromId(id: u16) ?Group {
        return switch (id) {
            23, 24, 25, 29, 0x0202, 0x11ec => @fromBackingInt(@intCast(id)),
            else => null,
        };
    }

    /// As in OpenSSL's `groups` lists.
    pub fn fromName(name: []const u8) ?Group {
        const names = [_]struct { []const u8, Group }{
            .{ "P-256", .secp256r1 },     .{ "prime256v1", .secp256r1 },
            .{ "secp256r1", .secp256r1 }, .{ "P-384", .secp384r1 },
            .{ "secp384r1", .secp384r1 }, .{ "P-521", .secp521r1 },
            .{ "secp521r1", .secp521r1 }, .{ "X25519", .x25519 },
            .{ "x25519", .x25519 },       .{ "X25519MLKEM768", .x25519_mlkem768 },
            .{ "MLKEM1024", .mlkem1024 },
        };
        for (names) |n| if (std.mem.eql(u8, n[0], name)) return n[1];
        return null;
    }
};

pub const max_share = @max(MlKem.PublicKey.encoded_length + 32, MlKem1024.PublicKey.encoded_length, MlKem1024.ciphertext_length);
pub const max_secret = p521.scalar_len;

pub const Error = error{BadShare};

pub const KeyShare = struct {
    group: Group,
    secret: union {
        x25519: [32]u8,
        p256: [32]u8,
        p384: [48]u8,
        p521: p521.SecretKey,
        hybrid: struct { x25519: [32]u8, kem: MlKem.KeyPair },
        kem: MlKem1024.KeyPair,
    },

    pub fn generate(group: Group) KeyShare {
        var k: KeyShare = .{ .group = group, .secret = undefined };
        switch (group) {
            .x25519 => {
                k.secret = .{ .x25519 = undefined };
                random.fill(&k.secret.x25519);
            },
            .secp256r1 => k.secret = .{ .p256 = scalar(P256) },
            .secp384r1 => k.secret = .{ .p384 = scalar(P384) },
            .secp521r1 => k.secret = .{ .p521 = .generate() },
            .x25519_mlkem768 => while (true) {
                var seed: [MlKem.seed_length]u8 = undefined;
                random.fill(&seed);
                defer std.crypto.secureZero(u8, &seed);
                k.secret = .{ .hybrid = .{ .x25519 = undefined, .kem = MlKem.KeyPair.generateDeterministic(seed) catch continue } };
                random.fill(&k.secret.hybrid.x25519);
                break;
            },
            .mlkem1024 => while (true) {
                var seed: [MlKem1024.seed_length]u8 = undefined;
                random.fill(&seed);
                defer std.crypto.secureZero(u8, &seed);
                k.secret = .{ .kem = MlKem1024.KeyPair.generateDeterministic(seed) catch continue };
                break;
            },
        }
        return k;
    }

    fn scalar(comptime C: type) [C.scalar.encoded_length]u8 {
        while (true) {
            var s: [C.scalar.encoded_length]u8 = undefined;
            random.fill(&s);
            C.scalar.rejectNonCanonical(s, .big) catch continue;
            if (std.mem.allEqual(u8, &s, 0)) continue;
            return s;
        }
    }

    pub fn deinit(k: *KeyShare) void {
        std.crypto.secureZero(u8, std.mem.asBytes(k));
    }

    /// What a client sends.
    pub fn share(k: *const KeyShare, out: *[max_share]u8) []const u8 {
        switch (k.group) {
            .x25519 => return put(out, 0, &recoverPublicKey(k.secret.x25519)),
            .secp256r1 => return put(out, 0, &ecPublic(P256, k.secret.p256)),
            .secp384r1 => return put(out, 0, &ecPublic(P384, k.secret.p384)),
            .secp521r1 => return put(out, 0, &k.secret.p521.publicKey()),
            .x25519_mlkem768 => {
                const kem = k.secret.hybrid.kem.public_key.toBytes();
                _ = put(out, 0, &kem);
                return put(out, kem.len, &recoverPublicKey(k.secret.hybrid.x25519));
            },
            .mlkem1024 => return put(out, 0, &k.secret.kem.public_key.toBytes()),
        }
    }

    fn put(out: *[max_share]u8, at: usize, bytes: []const u8) []const u8 {
        @memcpy(out[at..][0..bytes.len], bytes);
        return out[0 .. at + bytes.len];
    }

    fn ecPublic(comptime C: type, secret: [C.scalar.encoded_length]u8) [1 + 2 * C.Fe.encoded_length]u8 {
        return (C.basePoint.mul(secret, .big) catch unreachable).toUncompressedSec1();
    }

    /// The secret shared with the owner of a share.
    pub fn agree(k: *const KeyShare, peer: []const u8, out: *[max_secret]u8) Error![]const u8 {
        switch (k.group) {
            .x25519 => {
                out[0..32].* = try x25519(k.secret.x25519, peer);
                return out[0..32];
            },
            .secp256r1 => return ecAgree(P256, k.secret.p256, peer, out),
            .secp384r1 => return ecAgree(P384, k.secret.p384, peer, out),
            .secp521r1 => {
                out.* = k.secret.p521.sharedSecret(peer) catch return error.BadShare;
                return out;
            },
            .x25519_mlkem768 => {
                const ct = MlKem.ciphertext_length;
                if (peer.len != ct + 32) return error.BadShare;
                out[0..32].* = k.secret.hybrid.kem.secret_key.decaps(peer[0..ct]) catch return error.BadShare;
                out[32..64].* = try x25519(k.secret.hybrid.x25519, peer[ct..]);
                return out[0..64];
            },
            .mlkem1024 => {
                const ct = MlKem1024.ciphertext_length;
                if (peer.len != ct) return error.BadShare;
                out[0..32].* = k.secret.kem.secret_key.decaps(peer[0..ct]) catch return error.BadShare;
                return out[0..32];
            },
        }
    }

    fn x25519(secret: [32]u8, peer: []const u8) Error![32]u8 {
        if (peer.len != 32) return error.BadShare;
        return X25519.scalarmult(secret, peer[0..32].*) catch error.BadShare;
    }

    fn ecAgree(comptime C: type, secret: [C.scalar.encoded_length]u8, peer: []const u8, out: *[max_secret]u8) Error![]const u8 {
        const n = C.Fe.encoded_length;
        if (peer.len != 1 + 2 * n or peer[0] != 4) return error.BadShare;
        const point = C.fromSec1(peer) catch return error.BadShare;
        const product = point.mul(secret, .big) catch return error.BadShare;
        out[0..n].* = product.affineCoordinates().x.toBytes(.big);
        return out[0..n];
    }

    /// A server's half: its share and the secret, from what the client sent.
    pub fn respond(group: Group, peer: []const u8, share_out: *[max_share]u8, secret_out: *[max_secret]u8) Error!struct { []const u8, []const u8 } {
        if (group == .x25519_mlkem768) {
            const pk_len = MlKem.PublicKey.encoded_length;
            if (peer.len != pk_len + 32) return error.BadShare;
            const pk = MlKem.PublicKey.fromBytes(peer[0..pk_len]) catch return error.BadShare;
            var seed: [MlKem.encaps_seed_length]u8 = undefined;
            random.fill(&seed);
            defer std.crypto.secureZero(u8, &seed);
            const encapsulated = pk.encapsDeterministic(&seed);
            var own: KeyShare = .generate(.x25519);
            defer own.deinit();
            _ = put(share_out, 0, &encapsulated.ciphertext);
            const share_ = put(share_out, encapsulated.ciphertext.len, &recoverPublicKey(own.secret.x25519));
            secret_out[0..32].* = encapsulated.shared_secret;
            secret_out[32..64].* = try x25519(own.secret.x25519, peer[pk_len..]);
            return .{ share_, secret_out[0..64] };
        }
        if (group == .mlkem1024) {
            const pk_len = MlKem1024.PublicKey.encoded_length;
            if (peer.len != pk_len) return error.BadShare;
            const pk = MlKem1024.PublicKey.fromBytes(peer[0..pk_len]) catch return error.BadShare;
            var seed: [MlKem1024.encaps_seed_length]u8 = undefined;
            random.fill(&seed);
            defer std.crypto.secureZero(u8, &seed);
            const encapsulated = pk.encapsDeterministic(&seed);
            secret_out[0..32].* = encapsulated.shared_secret;
            return .{ put(share_out, 0, &encapsulated.ciphertext), secret_out[0..32] };
        }
        var own: KeyShare = .generate(group);
        defer own.deinit();
        const secret = try own.agree(peer, secret_out);
        return .{ own.share(share_out), secret };
    }
};

test "both sides agree" {
    for (std.enums.values(Group)) |group| {
        var client: KeyShare = .generate(group);
        var a: [max_share]u8 = undefined;
        var b: [max_share]u8 = undefined;
        var x: [max_secret]u8 = undefined;
        var y: [max_secret]u8 = undefined;
        const share_, const secret = try KeyShare.respond(group, client.share(&a), &b, &x);
        try std.testing.expectEqualSlices(u8, secret, try client.agree(share_, &y));
    }
}
