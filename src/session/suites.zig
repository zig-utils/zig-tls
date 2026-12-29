//! The cipher suites, and OpenSSL's language for lists of them.
const std = @import("std");
const x509 = @import("x509.zig");

pub const tls10 = 0x0301;
pub const tls11 = 0x0302;
pub const tls12 = 0x0303;
pub const tls13 = 0x0304;

pub const Aead = enum { aes_128_gcm, aes_256_gcm, chacha20_poly1305, aes_128_cbc, aes_256_cbc };
/// Of the record MAC of a CBC suite.
pub const Mac = enum { none, sha1, sha256 };
pub const KeyExchange = enum { any, ecdhe, rsa };
pub const Authentication = enum { any, ecdsa, rsa };

pub const Suite = struct {
    id: u16,
    /// As OpenSSL calls it, and as the RFCs do.
    name: []const u8,
    standard_name: []const u8,
    kx: KeyExchange,
    auth: Authentication,
    cipher: Aead,
    mac: Mac = .none,
    /// Of the key schedule and the transcript.
    hash: x509.Hash,
    /// Aliases such as ALL leave the suite out: only its name selects it.
    by_name_only: bool = false,

    pub fn isTls13(s: *const Suite) bool {
        return s.kx == .any;
    }

    /// GCM and SHA-256 came with TLS 1.2.
    pub fn minVersion(s: *const Suite) u16 {
        if (s.isTls13()) return tls13;
        return if (s.mac == .sha1) tls10 else tls12;
    }

    /// The version that brought the suite, which is what `getCipher()` says.
    pub fn since(s: *const Suite) []const u8 {
        if (s.isTls13()) return "TLSv1.3";
        if (s.mac != .sha1) return "TLSv1.2";
        return if (s.kx == .ecdhe) "TLSv1.0" else "SSLv3";
    }

    fn bits(s: *const Suite) u16 {
        return switch (s.cipher) {
            .aes_128_gcm, .aes_128_cbc => 128,
            else => 256,
        };
    }
};

/// In the order of BoringSSL's preference on a machine with AES instructions.
pub const all = [_]Suite{
    .{ .id = 0x1301, .name = "TLS_AES_128_GCM_SHA256", .standard_name = "TLS_AES_128_GCM_SHA256", .kx = .any, .auth = .any, .cipher = .aes_128_gcm, .hash = .sha256 },
    .{ .id = 0x1302, .name = "TLS_AES_256_GCM_SHA384", .standard_name = "TLS_AES_256_GCM_SHA384", .kx = .any, .auth = .any, .cipher = .aes_256_gcm, .hash = .sha384 },
    .{ .id = 0x1303, .name = "TLS_CHACHA20_POLY1305_SHA256", .standard_name = "TLS_CHACHA20_POLY1305_SHA256", .kx = .any, .auth = .any, .cipher = .chacha20_poly1305, .hash = .sha256 },
    .{ .id = 0xc02b, .name = "ECDHE-ECDSA-AES128-GCM-SHA256", .standard_name = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", .kx = .ecdhe, .auth = .ecdsa, .cipher = .aes_128_gcm, .hash = .sha256 },
    .{ .id = 0xc02f, .name = "ECDHE-RSA-AES128-GCM-SHA256", .standard_name = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", .kx = .ecdhe, .auth = .rsa, .cipher = .aes_128_gcm, .hash = .sha256 },
    .{ .id = 0xc02c, .name = "ECDHE-ECDSA-AES256-GCM-SHA384", .standard_name = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", .kx = .ecdhe, .auth = .ecdsa, .cipher = .aes_256_gcm, .hash = .sha384 },
    .{ .id = 0xc030, .name = "ECDHE-RSA-AES256-GCM-SHA384", .standard_name = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", .kx = .ecdhe, .auth = .rsa, .cipher = .aes_256_gcm, .hash = .sha384 },
    .{ .id = 0xcca9, .name = "ECDHE-ECDSA-CHACHA20-POLY1305", .standard_name = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", .kx = .ecdhe, .auth = .ecdsa, .cipher = .chacha20_poly1305, .hash = .sha256 },
    .{ .id = 0xcca8, .name = "ECDHE-RSA-CHACHA20-POLY1305", .standard_name = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", .kx = .ecdhe, .auth = .rsa, .cipher = .chacha20_poly1305, .hash = .sha256 },
    .{ .id = 0xc009, .name = "ECDHE-ECDSA-AES128-SHA", .standard_name = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", .kx = .ecdhe, .auth = .ecdsa, .cipher = .aes_128_cbc, .mac = .sha1, .hash = .sha256 },
    .{ .id = 0xc013, .name = "ECDHE-RSA-AES128-SHA", .standard_name = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", .kx = .ecdhe, .auth = .rsa, .cipher = .aes_128_cbc, .mac = .sha1, .hash = .sha256 },
    .{ .id = 0xc023, .name = "ECDHE-ECDSA-AES128-SHA256", .standard_name = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", .kx = .ecdhe, .auth = .ecdsa, .cipher = .aes_128_cbc, .mac = .sha256, .hash = .sha256, .by_name_only = true },
    .{ .id = 0xc027, .name = "ECDHE-RSA-AES128-SHA256", .standard_name = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", .kx = .ecdhe, .auth = .rsa, .cipher = .aes_128_cbc, .mac = .sha256, .hash = .sha256, .by_name_only = true },
    .{ .id = 0xc00a, .name = "ECDHE-ECDSA-AES256-SHA", .standard_name = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", .kx = .ecdhe, .auth = .ecdsa, .cipher = .aes_256_cbc, .mac = .sha1, .hash = .sha256 },
    .{ .id = 0xc014, .name = "ECDHE-RSA-AES256-SHA", .standard_name = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", .kx = .ecdhe, .auth = .rsa, .cipher = .aes_256_cbc, .mac = .sha1, .hash = .sha256 },
    .{ .id = 0x009c, .name = "AES128-GCM-SHA256", .standard_name = "TLS_RSA_WITH_AES_128_GCM_SHA256", .kx = .rsa, .auth = .rsa, .cipher = .aes_128_gcm, .hash = .sha256 },
    .{ .id = 0x009d, .name = "AES256-GCM-SHA384", .standard_name = "TLS_RSA_WITH_AES_256_GCM_SHA384", .kx = .rsa, .auth = .rsa, .cipher = .aes_256_gcm, .hash = .sha384 },
    .{ .id = 0x002f, .name = "AES128-SHA", .standard_name = "TLS_RSA_WITH_AES_128_CBC_SHA", .kx = .rsa, .auth = .rsa, .cipher = .aes_128_cbc, .mac = .sha1, .hash = .sha256 },
    .{ .id = 0x0035, .name = "AES256-SHA", .standard_name = "TLS_RSA_WITH_AES_256_CBC_SHA", .kx = .rsa, .auth = .rsa, .cipher = .aes_256_cbc, .mac = .sha1, .hash = .sha256 },
};

pub const tls13_suites = all[0..3];

pub fn byId(id: u16) ?*const Suite {
    for (&all) |*s| if (s.id == id) return s;
    return null;
}

const Tag = enum { ALL, HIGH, FIPS, kRSA, aRSA, RSA, kECDHE, kEECDH, ECDHE, EECDH, aECDSA, ECDSA, AES128, AES256, AES, AESGCM, CHACHA20, SHA1, SHA, SHA256, SHA384, TLSv1, @"TLSv1.2", SSLv3 };

fn has(s: *const Suite, tag: Tag) bool {
    return switch (tag) {
        .ALL, .HIGH => true,
        .FIPS => s.cipher != .chacha20_poly1305,
        .kRSA => s.kx == .rsa,
        .aRSA => s.auth == .rsa,
        .RSA => s.kx == .rsa and s.auth == .rsa,
        .kECDHE, .kEECDH, .ECDHE, .EECDH => s.kx == .ecdhe,
        .aECDSA, .ECDSA => s.auth == .ecdsa,
        .AES128 => s.bits() == 128,
        .AES256 => s.bits() == 256 and s.cipher != .chacha20_poly1305,
        .AES => s.cipher != .chacha20_poly1305,
        .AESGCM => s.cipher == .aes_128_gcm or s.cipher == .aes_256_gcm,
        .CHACHA20 => s.cipher == .chacha20_poly1305,
        .SHA1, .SHA => s.mac == .sha1,
        .SHA256 => s.mac == .sha256,
        .SHA384 => false,
        .TLSv1, .SSLv3 => s.minVersion() == tls10,
        .@"TLSv1.2" => s.minVersion() == tls12,
    };
}

/// Which suites up to TLS 1.2 a list selects, in its order. As in BoringSSL,
/// words that mean nothing are skipped, and a list that selects nothing fails.
pub fn parseList(list: []const u8, out: *[all.len]*const Suite) error{ NO_CIPHER_MATCH, INVALID_COMMAND }![]*const Suite {
    const legacy = all[tls13_suites.len..];
    var order: [legacy.len]struct { suite: *const Suite, active: bool = false, dead: bool = false } = undefined;
    for (legacy, &order) |*s, *o| o.* = .{ .suite = s };
    var shared_key = false;
    // As in BoringSSL, a list may begin with DEFAULT, which stands for ALL. Anywhere else the word means nothing.
    const standard = "DEFAULT";
    const begins = std.mem.startsWith(u8, list, standard);
    if (begins) for (&order) |*o| {
        o.active = !o.suite.by_name_only;
    };
    var it = std.mem.tokenizeAny(u8, if (begins) list[standard.len..] else list, ": ;,");
    while (it.next()) |word| {
        const op = word[0];
        const rule = if (op == '!' or op == '-' or op == '+') word[1..] else word;
        if (op == '@') {
            if (!std.mem.eql(u8, word, "@STRENGTH")) return error.INVALID_COMMAND;
            std.sort.insertion(@TypeOf(order[0]), &order, {}, struct {
                fn before(_: void, a: @TypeOf(order[0]), b: @TypeOf(order[0])) bool {
                    return a.active and b.active and a.suite.bits() > b.suite.bits();
                }
            }.before);
            continue;
        }
        if (selectsSharedKey(rule)) shared_key = switch (op) {
            '!', '-' => false,
            '+' => shared_key,
            else => true,
        };
        const by_name = for (legacy) |*s| {
            if (std.mem.eql(u8, s.name, rule) or std.mem.eql(u8, s.standard_name, rule)) break s;
        } else null;
        // The words that this rule touches move to the end, in their order.
        var moved: @TypeOf(order) = undefined;
        var n: usize = 0;
        var kept: usize = 0;
        for (order) |entry| {
            var e = entry;
            const hit = if (by_name) |s| e.suite == s else matchesRule(e.suite, rule);
            const moves = hit and !e.dead and switch (op) {
                '!', '-' => true,
                '+' => e.active,
                else => !e.active,
            };
            if (!moves) {
                order[kept] = entry;
                kept += 1;
                continue;
            }
            switch (op) {
                '!' => {
                    e.dead = true;
                    e.active = false;
                },
                '-' => e.active = false,
                '+' => {},
                else => e.active = true,
            }
            moved[n] = e;
            n += 1;
        }
        @memcpy(order[kept..], moved[0..n]);
    }
    var count: usize = 0;
    for (order) |e| if (e.active) {
        out[count] = e.suite;
        count += 1;
    };
    if (count == 0 and !shared_key) return error.NO_CIPHER_MATCH;
    return out[0..count];
}

/// The suites with a pre-shared key, which nobody here can have, so they are never offered. But a list that selects only
/// them is not one that selects nothing: BoringSSL takes it, and what is left is TLS 1.3.
fn selectsSharedKey(rule: []const u8) bool {
    for ([_][]const u8{
        "PSK-AES128-CBC-SHA",                          "PSK-AES256-CBC-SHA",                 "ECDHE-PSK-AES128-CBC-SHA",
        "ECDHE-PSK-AES256-CBC-SHA",                    "ECDHE-PSK-CHACHA20-POLY1305",        "TLS_PSK_WITH_AES_128_CBC_SHA",
        "TLS_PSK_WITH_AES_256_CBC_SHA",                "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
    }) |name| if (std.mem.eql(u8, rule, name)) return true;
    var it = std.mem.splitScalar(u8, rule, '+');
    var named = false;
    while (it.next()) |word| {
        const kind = std.meta.stringToEnum(enum { PSK, kPSK, aPSK, ALL, HIGH, FIPS, AES, AES128, AES256, SHA, SHA1, TLSv1, SSLv3 }, word) orelse return false;
        if (kind == .PSK or kind == .kPSK or kind == .aPSK) named = true;
    }
    return named;
}

fn matchesRule(s: *const Suite, rule: []const u8) bool {
    if (s.by_name_only) return false;
    var it = std.mem.splitScalar(u8, rule, '+');
    while (it.next()) |word| {
        const tag = std.meta.stringToEnum(Tag, word) orelse return false;
        if (!has(s, tag)) return false;
    }
    return true;
}

fn expectList(list: []const u8, ids: []const u16) !void {
    var buf: [all.len]*const Suite = undefined;
    const got = try parseList(list, &buf);
    try std.testing.expectEqual(ids.len, got.len);
    for (got, ids) |s, id| try std.testing.expectEqual(id, s.id);
}

test parseList {
    try expectList("HIGH", &.{ 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x9c, 0x9d, 0x2f, 0x35 });
    // Node.js's default list.
    try expectList(
        "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA256:DHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384:HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA",
        &.{ 0xc02f, 0xc02b, 0xc030, 0xc02c, 0xc027, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x9c, 0x9d, 0x2f, 0x35 },
    );
    try expectList("DEFAULT", &.{ 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x9c, 0x9d, 0x2f, 0x35 });
    try expectList("DEFAULT:!ECDHE:!AES256", &.{ 0x9c, 0x2f });
    try expectList("AES128-SHA:DEFAULT", &.{0x2f});
    var buf: [all.len]*const Suite = undefined;
    try std.testing.expectError(error.NO_CIPHER_MATCH, parseList("nope", &buf));
    try expectList("kPSK", &.{});
    try expectList("AES128+PSK:AES128-SHA", &.{0x2f});
    try std.testing.expectError(error.NO_CIPHER_MATCH, parseList("PSK:!PSK", &buf));
    try std.testing.expectError(error.INVALID_COMMAND, parseList("ALL:@x", &buf));
}
