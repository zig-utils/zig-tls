//! RFC 7919 FFDHE parameter sets for TLS 1.3 key_share.
const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;

const Modulus = crypto.ff.Modulus(2048);
const Fe = Modulus.Fe;

/// RFC 7919 Appendix A.1 ffdhe2048 safe prime (g = 2).
pub const ffdhe2048_prime: [256]u8 = .{
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xAD, 0xF8, 0x54, 0x58, 0xA2, 0xBB, 0x4A, 0x9A,
    0xAF, 0xDC, 0x56, 0x20, 0x27, 0x3D, 0x3C, 0xF1, 0xD8, 0xB9, 0xC5, 0x83, 0xCE, 0x2D, 0x36, 0x95,
    0xA9, 0xE1, 0x36, 0x41, 0x14, 0x64, 0x33, 0xFB, 0xCC, 0x93, 0x9D, 0xCE, 0x24, 0x9B, 0x3E, 0xF9,
    0x7D, 0x2F, 0xE3, 0x63, 0x63, 0x0C, 0x75, 0xD8, 0xF6, 0x81, 0xB2, 0x02, 0xAE, 0xC4, 0x61, 0x7A,
    0xD3, 0xDF, 0x1E, 0xD5, 0xD5, 0xFD, 0x65, 0x61, 0x24, 0x33, 0xF5, 0x1F, 0x5F, 0x06, 0x6E, 0xD0,
    0x85, 0x63, 0x65, 0x55, 0x3D, 0xED, 0x1A, 0xF3, 0xB5, 0x57, 0x13, 0x5E, 0x7F, 0x57, 0xC9, 0x35,
    0x98, 0x4F, 0x0C, 0x70, 0xE0, 0xE6, 0x8B, 0x77, 0xE2, 0xA6, 0x89, 0xDA, 0xF3, 0xEF, 0xE8, 0x72,
    0x1D, 0xF1, 0x58, 0xA1, 0x36, 0xAD, 0xE7, 0x35, 0x30, 0xAC, 0xCA, 0x4F, 0x48, 0x3A, 0x79, 0x7A,
    0xBC, 0x0A, 0xB1, 0x82, 0xB3, 0x24, 0xFB, 0x61, 0xD1, 0x08, 0xA4, 0x9B, 0xB2, 0xC8, 0xE3, 0xFB,
    0xB9, 0x6A, 0xDA, 0xB7, 0x60, 0xD7, 0xF4, 0x68, 0x1D, 0x4F, 0x42, 0xA3, 0xDE, 0x39, 0x4D, 0xF4,
    0xAE, 0x56, 0xED, 0xE7, 0x63, 0x72, 0xBB, 0x19, 0x0B, 0x07, 0xA7, 0xC8, 0xEE, 0x0A, 0x6D, 0x70,
    0x9E, 0x02, 0xFC, 0xE1, 0xCD, 0xF7, 0xE2, 0xEC, 0xC0, 0x34, 0x04, 0xCD, 0x28, 0x34, 0x2F, 0x61,
    0x91, 0x72, 0xFE, 0x9C, 0xE9, 0x85, 0x83, 0xFF, 0x8E, 0x4F, 0x12, 0x32, 0xEE, 0xF2, 0x81, 0x83,
    0xC3, 0xFE, 0x3B, 0x1B, 0x4C, 0x6F, 0xAD, 0x73, 0x3B, 0xB5, 0xFC, 0xBC, 0x2E, 0xC2, 0x20, 0x05,
    0xC5, 0x8E, 0xF1, 0x83, 0x7D, 0x16, 0x83, 0xB2, 0xC6, 0xF3, 0x4A, 0x26, 0xC1, 0xB2, 0xEF, 0xFA,
    0x88, 0x6B, 0x42, 0x38, 0x61, 0x28, 0x5C, 0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
};

pub const public_key_len = 256;
pub const shared_secret_len = 256;

pub const KeyPair = struct {
    modulus: Modulus,
    private_key: Fe,
    public_key: [public_key_len]u8,

    fn privateKeyFromSeed(modulus: Modulus, seed: [32]u8) !Fe {
        const two = try Fe.fromPrimitive(u8, modulus, 2);
        const max = modulus.sub(modulus.one(), two);
        var counter: u32 = 0;
        while (true) : (counter += 1) {
            var expanded: [256]u8 = undefined;
            defer crypto.secureZero(u8, &expanded);
            @memset(&expanded, 0);
            var hasher = crypto.hash.sha2.Sha256.init(.{});
            hasher.update(&seed);
            var ctr: [4]u8 = undefined;
            mem.writeInt(u32, &ctr, counter, .little);
            hasher.update(&ctr);
            hasher.final(expanded[224..256]);
            const sk = Fe.fromBytes(modulus, &expanded, .big) catch continue;
            if (sk.compare(two) != .gt) continue;
            if (sk.compare(max) == .gt) continue;
            return sk;
        }
    }

    pub fn generateDeterministic(seed: [32]u8) !KeyPair {
        const modulus = try Modulus.fromBytes(&ffdhe2048_prime, .big);
        const two = try Fe.fromPrimitive(u8, modulus, 2);
        const private_key = try privateKeyFromSeed(modulus, seed);
        const public_fe = try modulus.pow(two, private_key);
        var public_key: [public_key_len]u8 = undefined;
        try public_fe.toBytes(&public_key, .big);
        return .{ .modulus = modulus, .private_key = private_key, .public_key = public_key };
    }

    pub fn sharedSecret(self: KeyPair, peer_public: []const u8) ![shared_secret_len]u8 {
        if (peer_public.len != public_key_len) return error.TlsIllegalParameter;
        const peer = Fe.fromBytes(self.modulus, peer_public, .big) catch return error.TlsIllegalParameter;
        // RFC 7919 §5.1: validate 1 < peer_public < p - 1 to reject small-subgroup points.
        const one = self.modulus.one();
        if (peer.compare(one) != .gt) return error.TlsIllegalParameter;
        const p_minus_1 = self.modulus.sub(self.modulus.zero, one);
        if (peer.compare(p_minus_1) != .lt) return error.TlsIllegalParameter;
        const shared = try self.modulus.pow(peer, self.private_key);
        var out: [shared_secret_len]u8 = undefined;
        try shared.toBytes(&out, .big);
        return out;
    }
};

const testing = std.testing;

test "ffdhe2048 roundtrip and small-subgroup rejection" {
    var seed_a: [32]u8 = undefined;
    var seed_b: [32]u8 = undefined;
    @memset(&seed_a, 0x11);
    @memset(&seed_b, 0x22);
    const a = try KeyPair.generateDeterministic(seed_a);
    const b = try KeyPair.generateDeterministic(seed_b);
    const sa = try a.sharedSecret(&b.public_key);
    const sb = try b.sharedSecret(&a.public_key);
    try testing.expectEqualSlices(u8, &sa, &sb);

    // Reject 0, 1, p - 1, and p.
    var bad: [public_key_len]u8 = @splat(0);
    try testing.expectError(error.TlsIllegalParameter, a.sharedSecret(&bad));
    bad[public_key_len - 1] = 1;
    try testing.expectError(error.TlsIllegalParameter, a.sharedSecret(&bad));
    bad = ffdhe2048_prime;
    try testing.expectError(error.TlsIllegalParameter, a.sharedSecret(&bad));
    bad[public_key_len - 1] -= 1; // p - 1
    try testing.expectError(error.TlsIllegalParameter, a.sharedSecret(&bad));
}
