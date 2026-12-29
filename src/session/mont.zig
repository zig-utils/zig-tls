//! Montgomery arithmetic over 64-bit limbs, constant time in the values (not
//! in their length). RSA with CRT and P-521 are built on it: `std.crypto.ff`
//! is too slow for a server's private key operations and `std.crypto.ecc` has
//! no P-521.
const std = @import("std");

pub fn Modulus(comptime max_limbs: usize) type {
    return struct {
        const Self = @This();
        /// Little endian limbs, always below the modulus.
        pub const Elem = [max_limbs]u64;
        pub const zero: Elem = @splat(0);

        n: Elem,
        len: usize,
        /// -n^-1 mod 2^64
        n0: u64,
        /// R mod n and R^2 mod n, where R = 2^(64 * len).
        r1: Elem,
        r2: Elem,

        pub fn init(big_endian: []const u8) error{InvalidModulus}!Self {
            const bytes = std.mem.trimStart(u8, big_endian, &.{0});
            if (bytes.len == 0 or bytes.len > max_limbs * 8 or bytes[bytes.len - 1] & 1 == 0) return error.InvalidModulus;
            if (bytes.len == 1 and bytes[0] < 3) return error.InvalidModulus;
            var m: Self = .{ .n = undefined, .len = (bytes.len + 7) / 8, .n0 = undefined, .r1 = zero, .r2 = undefined };
            load(&m.n, bytes) catch return error.InvalidModulus;
            var inv: u64 = 1;
            for (0..6) |_| inv *%= 2 -% m.n[0] *% inv;
            m.n0 = 0 -% inv;

            // The largest power of two below n, doubled up to R.
            const top = m.bits() - 1;
            m.r1[top / 64] = @as(u64, 1) << @intCast(top % 64);
            for (top..64 * m.len) |_| m.double(&m.r1);
            // 2 in Montgomery form, raised to 64 * len.
            var x = m.r1;
            m.double(&x);
            m.r2 = m.r1;
            const e = 64 * m.len;
            var bit: usize = @bitSizeOf(usize) - @clz(e);
            while (bit > 0) {
                bit -= 1;
                m.mul(&m.r2, &m.r2, &m.r2);
                if (e >> @intCast(bit) & 1 == 1) m.mul(&m.r2, &m.r2, &x);
            }
            return m;
        }

        pub fn bits(m: *const Self) usize {
            return 64 * m.len - @clz(m.n[m.len - 1]);
        }

        fn double(m: *const Self, x: *Elem) void {
            m.add(x, x, x);
        }

        pub fn add(m: *const Self, out: *Elem, a: *const Elem, b: *const Elem) void {
            var carry: u64 = 0;
            var sum: Elem = undefined;
            for (sum[0..m.len], a[0..m.len], b[0..m.len]) |*s, x, y| {
                const t = @as(u128, x) + y + carry;
                s.* = @truncate(t);
                carry = @truncate(t >> 64);
            }
            m.reduceOnce(out, &sum, carry);
        }

        pub fn sub(m: *const Self, out: *Elem, a: *const Elem, b: *const Elem) void {
            var borrow: u1 = 0;
            var diff: Elem = undefined;
            for (diff[0..m.len], a[0..m.len], b[0..m.len]) |*d, x, y| d.* = subBorrow(x, y, &borrow);
            const mask = 0 -% @as(u64, borrow);
            var carry: u64 = 0;
            for (out[0..m.len], diff[0..m.len], m.n[0..m.len]) |*o, d, n| {
                const t = @as(u128, d) + (n & mask) + carry;
                o.* = @truncate(t);
                carry = @truncate(t >> 64);
            }
            @memset(out[m.len..], 0);
        }

        /// a - n when a (with its carry) is not below n, else a.
        fn reduceOnce(m: *const Self, out: *Elem, a: *const Elem, carry: u64) void {
            var borrow: u1 = 0;
            var diff: Elem = undefined;
            for (diff[0..m.len], a[0..m.len], m.n[0..m.len]) |*d, x, n| d.* = subBorrow(x, n, &borrow);
            const keep = 0 -% (@as(u64, borrow) & (1 -% carry));
            for (out[0..m.len], diff[0..m.len], a[0..m.len]) |*o, d, x| o.* = (x & keep) | (d & ~keep);
            @memset(out[m.len..], 0);
        }

        /// a * b / R mod n. `a` may be any value below R.
        pub fn mul(m: *const Self, out: *Elem, a: *const Elem, b: *const Elem) void {
            var t: [max_limbs + 2]u64 = undefined;
            @memset(t[0 .. m.len + 2], 0);
            const n = m.len;
            for (a[0..n]) |x| {
                var carry: u64 = 0;
                for (t[0..n], b[0..n]) |*s, y| {
                    const w = @as(u128, x) * y + s.* + carry;
                    s.* = @truncate(w);
                    carry = @truncate(w >> 64);
                }
                var w = @as(u128, t[n]) + carry;
                t[n] = @truncate(w);
                t[n + 1] = @truncate(w >> 64);
                const q = t[0] *% m.n0;
                carry = @truncate((@as(u128, q) * m.n[0] + t[0]) >> 64);
                for (t[0 .. n - 1], t[1..n], m.n[1..n]) |*d, s, y| {
                    const v = @as(u128, q) * y + s + carry;
                    d.* = @truncate(v);
                    carry = @truncate(v >> 64);
                }
                w = @as(u128, t[n]) + carry;
                t[n - 1] = @truncate(w);
                t[n] = t[n + 1] + @as(u64, @truncate(w >> 64));
            }
            m.reduceOnce(out, t[0..max_limbs], t[n]);
        }

        pub fn toMont(m: *const Self, out: *Elem, a: *const Elem) void {
            m.mul(out, a, &m.r2);
        }

        pub fn fromMont(m: *const Self, out: *Elem, a: *const Elem) void {
            var one = zero;
            one[0] = 1;
            m.mul(out, a, &one);
        }

        /// The value of any number of big endian bytes modulo n.
        pub fn reduce(m: *const Self, out: *Elem, big_endian: []const u8) void {
            const step = m.len * 8;
            var acc = zero;
            var rest = big_endian;
            while (rest.len > 0) {
                const n = if (rest.len % step == 0) step else rest.len % step;
                var chunk: Elem = undefined;
                load(&chunk, rest[0..n]) catch unreachable;
                // acc * R + chunk, the chunk made smaller than n on the way.
                m.mul(&acc, &acc, &m.r2);
                m.mul(&chunk, &chunk, &m.r2);
                m.fromMont(&chunk, &chunk);
                m.add(&acc, &acc, &chunk);
                rest = rest[n..];
            }
            out.* = acc;
        }

        /// Fails when the value is not below n.
        pub fn fromBytes(m: *const Self, big_endian: []const u8) error{TooLarge}!Elem {
            return m.fromSecret(std.mem.trimStart(u8, big_endian, &.{0}));
        }

        /// The same in a time that tells nothing about the value, for no more bytes than an `Elem` has.
        pub fn fromSecret(m: *const Self, big_endian: []const u8) error{TooLarge}!Elem {
            var out: Elem = undefined;
            load(&out, big_endian) catch return error.TooLarge;
            var borrow: u1 = 0;
            for (out, m.n) |x, y| _ = subBorrow(x, y, &borrow);
            if (borrow == 0) return error.TooLarge;
            return out;
        }

        pub fn toBytes(m: *const Self, out: []u8, a: *const Elem) void {
            _ = m;
            store(out, a);
        }

        /// base^exponent for an exponent whose value is secret; its length is not.
        pub fn pow(m: *const Self, out: *Elem, base: *const Elem, exponent: []const u8) void {
            var table: [16]Elem = undefined;
            defer std.crypto.secureZero(u64, @ptrCast(&table));
            table[0] = m.r1;
            m.toMont(&table[1], base);
            for (2..16) |i| m.mul(&table[i], &table[i - 1], &table[1]);
            var acc = m.r1;
            for (exponent) |byte| inline for (.{ byte >> 4, byte & 15 }) |window| {
                for (0..4) |_| m.mul(&acc, &acc, &acc);
                var pick: Elem = undefined;
                select(&pick, &table, window, m.len);
                m.mul(&acc, &acc, &pick);
            };
            m.fromMont(out, &acc);
        }

        pub fn powPublic(m: *const Self, out: *Elem, base: *const Elem, exponent: []const u8) void {
            var b: Elem = undefined;
            m.toMont(&b, base);
            var acc = m.r1;
            for (exponent) |byte| for (0..8) |i| {
                m.mul(&acc, &acc, &acc);
                if (byte << @intCast(i) & 0x80 != 0) m.mul(&acc, &acc, &b);
            };
            m.fromMont(out, &acc);
        }

        pub fn select(out: *Elem, table: []const Elem, index: usize, len: usize) void {
            out.* = zero;
            for (table, 0..) |*row, i| {
                const mask = equalMask(i, index);
                for (out[0..len], row[0..len]) |*o, x| o.* |= x & mask;
            }
        }

        pub fn isZero(a: *const Elem) bool {
            var acc: u64 = 0;
            for (a) |x| acc |= x;
            return acc == 0;
        }

        pub fn eql(a: *const Elem, b: *const Elem) bool {
            var acc: u64 = 0;
            for (a, b) |x, y| acc |= x ^ y;
            return acc == 0;
        }
    };
}

pub fn equalMask(a: usize, b: usize) u64 {
    const x: u64 = a ^ b;
    return ((x | (0 -% x)) >> 63) -% 1;
}

inline fn subBorrow(a: u64, b: u64, borrow: *u1) u64 {
    const x = @subWithOverflow(a, b);
    const y = @subWithOverflow(x[0], borrow.*);
    borrow.* = x[1] | y[1];
    return y[0];
}

pub fn load(out: []u64, big_endian: []const u8) error{TooLarge}!void {
    if (big_endian.len > out.len * 8) return error.TooLarge;
    @memset(out, 0);
    for (0..big_endian.len) |i| out[i / 8] |= @as(u64, big_endian[big_endian.len - 1 - i]) << @intCast(i % 8 * 8);
}

pub fn store(out: []u8, limbs: []const u64) void {
    for (0..out.len) |i| {
        const value = if (i / 8 < limbs.len) limbs[i / 8] >> @intCast(i % 8 * 8) else 0;
        out[out.len - 1 - i] = @truncate(value);
    }
}

test "agrees with native arithmetic" {
    const M = Modulus(2);
    var prng: std.Random.DefaultPrng = .init(1);
    const random = prng.random();
    for (0..200) |_| {
        const n = random.int(u128) | 1 | @as(u128, 1) << 127 >> @intCast(random.uintLessThan(u8, 60));
        var nb: [16]u8 = undefined;
        std.mem.writeInt(u128, &nb, n, .big);
        const m = try M.init(&nb);
        const a = random.int(u256);
        var ab: [32]u8 = undefined;
        std.mem.writeInt(u256, &ab, a, .big);
        var x: M.Elem = undefined;
        m.reduce(&x, &ab);
        const want: u128 = @intCast(a % n);
        try std.testing.expectEqual(want, @as(u128, @bitCast(x)));
        const e = random.int(u16);
        var acc: u256 = 1;
        for (0..16) |i| {
            acc = acc * acc % n;
            if (e << @intCast(i) & 0x8000 != 0) acc = acc * want % n;
        }
        var y: M.Elem = undefined;
        m.pow(&y, &x, &.{ @truncate(e >> 8), @truncate(e) });
        try std.testing.expectEqual(@as(u128, @intCast(acc % n)), @as(u128, @bitCast(y)));
        m.powPublic(&y, &x, &.{ @truncate(e >> 8), @truncate(e) });
        try std.testing.expectEqual(@as(u128, @intCast(acc % n)), @as(u128, @bitCast(y)));
        m.sub(&y, &x, &y);
        const back = (@as(u256, want) + n - acc % n) % n;
        try std.testing.expectEqual(@as(u128, @intCast(back)), @as(u128, @bitCast(y)));
    }
}
