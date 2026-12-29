//! DES, Triple DES and RC2, only to open keys that were put away under them:
//! PKCS #12 files of the last century's default and old encrypted PEM.
const std = @import("std");

const Bits = []const u8;

const pc1: Bits = &.{ 57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4 };
const pc2: Bits = &.{ 14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32 };
const ip: Bits = &.{ 58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7 };
const fp: Bits = &.{ 40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25 };
const expansion: Bits = &.{ 32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1 };
const p_box: Bits = &.{ 16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25 };
/// Row after row, one hex digit each.
const s_boxes = [8]*const [64]u8{
    "e4d12fb83a6c59070f74e2d1a6cb953841e8d62bfc973a50fc8249175b3ea06d",
    "f18e6b34972dc05a3d47f28ec01a69b50e7ba4d158c6932fd8a13f42b67c05e9",
    "a09e63f51dc7b428d709346a285ecbf1d6498f30b12c5ae71ad069874fe3b52c",
    "7de3069a1285bc4fd8b56f03472c1ae9a690cb7df13e52843f06a1d8945bc72e",
    "2c417ab6853fd0e9eb2c47d150fa3986421bad78f9c5630eb8c71e2d6f09a453",
    "c1af92680d34e75baf427c9561de0b389ef528c3704a1db6432c95fabe17608d",
    "4b2ef08d3c975a61d0b7491ae35c2f8614bdc37eaf6805926bd814a7950fe23c",
    "d2846fb1a93e50c71fd8a374c56b0e927b419ce206adf35821e74a8dfc90356b",
};

fn permute(value: u64, width: u7, table: Bits) u64 {
    var out: u64 = 0;
    for (table) |bit| out = out << 1 | (value >> @intCast(width - bit) & 1);
    return out;
}

pub const TripleDes = struct {
    pub const block_length = 8;
    pub const key_length = 24;
    subkeys: [3][16]u48,

    /// A key of 8 bytes is plain DES.
    pub fn init(key: []const u8) TripleDes {
        var self: TripleDes = undefined;
        for (&self.subkeys, 0..) |*schedule, i| {
            const part = if (key.len == 24) key[8 * i ..][0..8] else key[0..8];
            var cd = permute(std.mem.readInt(u64, part, .big), 64, pc1);
            for (schedule, 0..) |*k, round| {
                const shift: u5 = switch (round) {
                    0, 1, 8, 15 => 1,
                    else => 2,
                };
                const c = std.math.rotl(u28, @truncate(cd >> 28), shift);
                const d = std.math.rotl(u28, @truncate(cd), shift);
                cd = @as(u64, c) << 28 | d;
                k.* = @truncate(permute(cd, 56, pc2));
            }
        }
        return self;
    }

    fn crypt(subkeys: *const [16]u48, block: u64, decrypting: bool) u64 {
        const start = permute(block, 64, ip);
        var left: u32 = @truncate(start >> 32);
        var right: u32 = @truncate(start);
        for (0..16) |i| {
            const mixed = permute(right, 32, expansion) ^ subkeys[if (decrypting) 15 - i else i];
            var out: u32 = 0;
            for (s_boxes, 0..) |box, n| {
                const six: usize = @intCast(mixed >> @intCast(42 - 6 * n) & 63);
                const index = ((six >> 4 & 2) | (six & 1)) * 16 + (six >> 1 & 15);
                out = out << 4 | (std.fmt.charToDigit(box[index], 16) catch unreachable);
            }
            const next = left ^ @as(u32, @truncate(permute(out, 32, p_box)));
            left = right;
            right = next;
        }
        return permute(@as(u64, right) << 32 | left, 64, fp);
    }

    pub fn decrypt(self: *const TripleDes, out: *[8]u8, in: *const [8]u8) void {
        var x = std.mem.readInt(u64, in, .big);
        x = crypt(&self.subkeys[2], x, true);
        x = crypt(&self.subkeys[1], x, false);
        x = crypt(&self.subkeys[0], x, true);
        std.mem.writeInt(u64, out, x, .big);
    }
};

pub const Rc2 = struct {
    pub const block_length = 8;
    k: [64]u16,

    /// The effective length of the key is its own length.
    pub fn init(key: []const u8) Rc2 {
        var l: [128]u8 = undefined;
        @memcpy(l[0..key.len], key);
        for (key.len..128) |i| l[i] = pi[l[i - 1] +% l[i - key.len]];
        l[128 - key.len] = pi[l[128 - key.len]];
        var i = 128 - key.len;
        while (i > 0) {
            i -= 1;
            l[i] = pi[l[i + 1] ^ l[i + key.len]];
        }
        var self: Rc2 = undefined;
        for (&self.k, 0..) |*w, n| w.* = std.mem.readInt(u16, l[2 * n ..][0..2], .little);
        return self;
    }

    pub fn decrypt(self: *const Rc2, out: *[8]u8, in: *const [8]u8) void {
        var r: [4]u16 = undefined;
        for (&r, 0..) |*w, n| w.* = std.mem.readInt(u16, in[2 * n ..][0..2], .little);
        var j: usize = 64;
        for (0..16) |round| {
            if (round == 5 or round == 11) {
                var n: usize = 4;
                while (n > 0) {
                    n -= 1;
                    r[n] -%= self.k[r[(n + 3) & 3] & 63];
                }
            }
            var n: usize = 4;
            while (n > 0) {
                n -= 1;
                j -= 1;
                r[n] = std.math.rotr(u16, r[n], ([4]u4{ 1, 2, 3, 5 })[n]);
                const a = r[(n + 3) & 3];
                r[n] -%= self.k[j] +% (a & r[(n + 2) & 3]) +% (~a & r[(n + 1) & 3]);
            }
        }
        for (r, 0..) |w, n| std.mem.writeInt(u16, out[2 * n ..][0..2], w, .little);
    }
};

test "known answers" {
    const t = std.testing;
    var out: [8]u8 = undefined;
    const des: TripleDes = .init(&.{ 0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1 });
    des.decrypt(&out, &.{ 0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05 });
    try t.expectEqualSlices(u8, &.{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef }, &out);
    // RFC 2268, section 5: a key of 64 effective bits.
    const rc2: Rc2 = .init(&.{ 0x30, 0, 0, 0, 0, 0, 0, 0 });
    rc2.decrypt(&out, &.{ 0x30, 0x64, 0x9e, 0xdf, 0x9b, 0xe7, 0xd2, 0xc2 });
    try t.expectEqualSlices(u8, &.{ 0x10, 0, 0, 0, 0, 0, 0, 1 }, &out);
}

const pi = [256]u8{
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
};
