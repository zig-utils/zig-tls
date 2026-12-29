//! P-521, which the standard library does not have: ECDH and ECDSA.
const std = @import("std");
const mont = @import("mont.zig");
const random = @import("../random.zig");

const Field = mont.Modulus(9);
const Fe = Field.Elem;

pub const scalar_len = 66;
pub const point_len = 1 + 2 * scalar_len;

fn hex(comptime text: []const u8) [scalar_len]u8 {
    @setEvalBranchQuota(10_000);
    var out: [scalar_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

const p_bytes = hex(@as([]const u8, &(@as([4]u8, "01ff".*) ++ @as([128]u8, @splat('f')))));
const n_bytes = hex(@as([]const u8, &(@as([2]u8, "01".*) ++ @as([65]u8, @splat('f')) ++ @as([65]u8, "a51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409".*))));
const b_bytes = hex("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00");
const gx_bytes = hex("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66");
const gy_bytes = hex("011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650");

const Curve = struct { p: Field, n: Field, b: Fe, g: Point };

fn curve() *const Curve {
    const S = struct {
        threadlocal var value: Curve = undefined;
        threadlocal var ready = false;
    };
    if (!S.ready) {
        S.value.p = Field.init(&p_bytes) catch unreachable;
        S.value.n = Field.init(&n_bytes) catch unreachable;
        S.value.b = S.value.p.fromBytes(&b_bytes) catch unreachable;
        S.value.p.toMont(&S.value.b, &S.value.b);
        S.value.g = .{ .x = undefined, .y = undefined, .z = S.value.p.r1 };
        S.value.p.toMont(&S.value.g.x, &(S.value.p.fromBytes(&gx_bytes) catch unreachable));
        S.value.p.toMont(&S.value.g.y, &(S.value.p.fromBytes(&gy_bytes) catch unreachable));
        S.ready = true;
    }
    return &S.value;
}

/// Projective, coordinates in Montgomery form.
const Point = struct {
    x: Fe,
    y: Fe,
    z: Fe,

    /// The complete addition for a = -3 by Renes, Costello and Batina (algorithm 4),
    /// which also doubles.
    fn add(c: *const Curve, p: *const Point, q: *const Point) Point {
        const f = &c.p;
        var t0: Fe = undefined;
        var t1: Fe = undefined;
        var t2: Fe = undefined;
        var t3: Fe = undefined;
        var t4: Fe = undefined;
        var x3: Fe = undefined;
        var y3: Fe = undefined;
        var z3: Fe = undefined;
        f.mul(&t0, &p.x, &q.x);
        f.mul(&t1, &p.y, &q.y);
        f.mul(&t2, &p.z, &q.z);
        f.add(&t3, &p.x, &p.y);
        f.add(&t4, &q.x, &q.y);
        f.mul(&t3, &t3, &t4);
        f.add(&t4, &t0, &t1);
        f.sub(&t3, &t3, &t4);
        f.add(&t4, &p.y, &p.z);
        f.add(&x3, &q.y, &q.z);
        f.mul(&t4, &t4, &x3);
        f.add(&x3, &t1, &t2);
        f.sub(&t4, &t4, &x3);
        f.add(&x3, &p.x, &p.z);
        f.add(&y3, &q.x, &q.z);
        f.mul(&x3, &x3, &y3);
        f.add(&y3, &t0, &t2);
        f.sub(&y3, &x3, &y3);
        f.mul(&z3, &c.b, &t2);
        f.sub(&x3, &y3, &z3);
        f.add(&z3, &x3, &x3);
        f.add(&x3, &x3, &z3);
        f.sub(&z3, &t1, &x3);
        f.add(&x3, &t1, &x3);
        f.mul(&y3, &c.b, &y3);
        f.add(&t1, &t2, &t2);
        f.add(&t2, &t1, &t2);
        f.sub(&y3, &y3, &t2);
        f.sub(&y3, &y3, &t0);
        f.add(&t1, &y3, &y3);
        f.add(&y3, &t1, &y3);
        f.add(&t1, &t0, &t0);
        f.add(&t0, &t1, &t0);
        f.sub(&t0, &t0, &t2);
        f.mul(&t1, &t4, &y3);
        f.mul(&t2, &t0, &y3);
        f.mul(&y3, &x3, &z3);
        f.add(&y3, &y3, &t2);
        f.mul(&x3, &t3, &x3);
        f.sub(&x3, &x3, &t1);
        f.mul(&z3, &t4, &z3);
        f.mul(&t1, &t3, &t0);
        f.add(&z3, &z3, &t1);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    fn mul(c: *const Curve, p: *const Point, scalar: *const [scalar_len]u8) Point {
        const infinity: Point = .{ .x = Field.zero, .y = c.p.r1, .z = Field.zero };
        var table: [16]Point = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&table));
        table[0] = infinity;
        table[1] = p.*;
        for (2..16) |i| table[i] = add(c, &table[i - 1], p);
        var acc = infinity;
        for (scalar) |byte| for ([2]u8{ byte >> 4, byte & 15 }) |window| {
            for (0..4) |_| acc = add(c, &acc, &acc);
            var pick: Point = .{ .x = Field.zero, .y = Field.zero, .z = Field.zero };
            for (&table, 0..) |*row, i| {
                const mask = mont.equalMask(i, window);
                inline for (.{ "x", "y", "z" }) |name| {
                    for (&@field(pick, name), @field(row, name)) |*o, x| o.* |= x & mask;
                }
            }
            acc = add(c, &acc, &pick);
        };
        return acc;
    }

    fn affine(c: *const Curve, p: *const Point) error{Identity}!struct { [scalar_len]u8, [scalar_len]u8 } {
        if (Field.isZero(&p.z)) return error.Identity;
        // z^(p - 2)
        var exponent = p_bytes;
        exponent[scalar_len - 1] -= 2;
        var inv: Fe = undefined;
        c.p.fromMont(&inv, &p.z);
        c.p.pow(&inv, &inv, &exponent);
        var out: struct { [scalar_len]u8, [scalar_len]u8 } = undefined;
        // Out of Montgomery form through the plain inverse.
        inline for (.{ &p.x, &p.y }, 0..) |coordinate, i| {
            var v: Fe = undefined;
            c.p.mul(&v, &inv, coordinate);
            mont.store(&out[i], &v);
        }
        return out;
    }
};

pub const PublicKey = struct {
    point: Point,

    pub fn fromSec1(bytes: []const u8) error{InvalidKey}!PublicKey {
        if (bytes.len != point_len or bytes[0] != 4) return error.InvalidKey;
        const c = curve();
        const f = &c.p;
        var q: Point = .{ .x = undefined, .y = undefined, .z = f.r1 };
        const x = f.fromBytes(bytes[1..][0..scalar_len]) catch return error.InvalidKey;
        const y = f.fromBytes(bytes[1 + scalar_len ..]) catch return error.InvalidKey;
        f.toMont(&q.x, &x);
        f.toMont(&q.y, &y);
        // y^2 = x^3 - 3x + b
        var left: Fe = undefined;
        var right: Fe = undefined;
        f.mul(&left, &q.y, &q.y);
        f.mul(&right, &q.x, &q.x);
        for (0..3) |_| f.sub(&right, &right, &f.r1);
        f.mul(&right, &right, &q.x);
        f.add(&right, &right, &c.b);
        if (!Field.eql(&left, &right)) return error.InvalidKey;
        return .{ .point = q };
    }

    pub fn verify(k: *const PublicKey, digest: []const u8, r_bytes: []const u8, s_bytes: []const u8) error{InvalidSignature}!void {
        const c = curve();
        const f = &c.n;
        const r = f.fromBytes(r_bytes) catch return error.InvalidSignature;
        const s = f.fromBytes(s_bytes) catch return error.InvalidSignature;
        if (Field.isZero(&r) or Field.isZero(&s)) return error.InvalidSignature;
        var w: Fe = undefined;
        invert(f, &w, &s);
        const u1_ = product(f, &w, &hashToScalar(f, digest));
        const u2_ = product(f, &w, &r);
        const sum = Point.add(c, &Point.mul(c, &c.g, &u1_), &Point.mul(c, &k.point, &u2_));
        const x, _ = Point.affine(c, &sum) catch return error.InvalidSignature;
        var v: Fe = undefined;
        f.reduce(&v, &x);
        if (!Field.eql(&v, &r)) return error.InvalidSignature;
    }
};

pub const SecretKey = struct {
    d: [scalar_len]u8,

    pub fn init(d: []const u8) error{InvalidKey}!SecretKey {
        const value = curve().n.fromBytes(d) catch return error.InvalidKey;
        if (Field.isZero(&value)) return error.InvalidKey;
        var out: SecretKey = undefined;
        mont.store(&out.d, &value);
        return out;
    }

    pub fn generate() SecretKey {
        while (true) {
            var d: [scalar_len]u8 = undefined;
            random.fill(&d);
            d[0] &= 1;
            return init(&d) catch continue;
        }
    }

    pub fn publicKey(k: *const SecretKey) [point_len]u8 {
        const c = curve();
        const x, const y = Point.affine(c, &Point.mul(c, &c.g, &k.d)) catch unreachable;
        return .{4} ++ x ++ y;
    }

    pub fn sharedSecret(k: *const SecretKey, peer: []const u8) error{InvalidKey}![scalar_len]u8 {
        const key = try PublicKey.fromSec1(peer);
        const x, _ = Point.affine(curve(), &Point.mul(curve(), &key.point, &k.d)) catch return error.InvalidKey;
        return x;
    }

    /// r and s.
    pub fn sign(k: *const SecretKey, digest: []const u8) [2][scalar_len]u8 {
        const c = curve();
        const f = &c.n;
        while (true) {
            const nonce = generate();
            const x, _ = Point.affine(c, &Point.mul(c, &c.g, &nonce.d)) catch continue;
            var r: Fe = undefined;
            f.reduce(&r, &x);
            if (Field.isZero(&r)) continue;
            // s = (e + r d) / nonce
            var d: Fe = undefined;
            f.toMont(&d, &(f.fromSecret(&k.d) catch unreachable));
            var s: Fe = undefined;
            f.mul(&s, &d, &r);
            f.add(&s, &s, &hashToScalar(f, digest));
            var inv: Fe = undefined;
            invert(f, &inv, &(f.fromSecret(&nonce.d) catch unreachable));
            const s_bytes = product(f, &inv, &s);
            var out: [2][scalar_len]u8 = undefined;
            mont.store(&out[0], &r);
            out[1] = s_bytes;
            if (std.mem.allEqual(u8, &s_bytes, 0)) continue;
            return out;
        }
    }
};

/// 1/a, in Montgomery form.
fn invert(f: *const Field, out: *Fe, a: *const Fe) void {
    var exponent = n_bytes;
    exponent[scalar_len - 1] -= 2;
    f.pow(out, a, &exponent);
    f.toMont(out, out);
}

fn product(f: *const Field, a_mont: *const Fe, b: *const Fe) [scalar_len]u8 {
    var v: Fe = undefined;
    f.mul(&v, a_mont, b);
    var out: [scalar_len]u8 = undefined;
    mont.store(&out, &v);
    return out;
}

/// No digest here is longer than the order.
fn hashToScalar(f: *const Field, digest: []const u8) Fe {
    var out: Fe = undefined;
    f.reduce(&out, digest);
    return out;
}

test "ecdh and ecdsa" {
    const a: SecretKey = .generate();
    const b: SecretKey = .generate();
    try std.testing.expectEqualSlices(u8, &try a.sharedSecret(&b.publicKey()), &try b.sharedSecret(&a.publicKey()));
    var digest: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash("message", &digest, .{});
    const sig = a.sign(&digest);
    const public: PublicKey = try .fromSec1(&a.publicKey());
    try public.verify(&digest, &sig[0], &sig[1]);
    digest[0] ^= 1;
    try std.testing.expectError(error.InvalidSignature, public.verify(&digest, &sig[0], &sig[1]));
}

// RFC 6979, A.2.7: the public key of the example, and its signature of "sample" with SHA-512.
test "known answers" {
    const key: SecretKey = try .init(&hex("00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538"));
    const public = key.publicKey();
    try std.testing.expectEqualSlices(u8, &hex("01894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f5023a4"), public[1..67]);
    var digest: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash("sample", &digest, .{});
    try (try PublicKey.fromSec1(&public)).verify(
        &digest,
        &hex("00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377fa"),
        &hex("00617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b68af282623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a67a"),
    );
}
