const std = @import("std");
const mem = std.mem;
const CipherSuite = @import("cipher.zig").CipherSuite;
const cipher_suites = @import("cipher.zig").cipher_suites;

/// OpenSSL / IANA cipher suite name for each supported suite.
pub fn opensslName(cs: CipherSuite) ?[]const u8 {
    return switch (cs) {
        .ECDHE_ECDSA_WITH_AES_128_CBC_SHA => "ECDHE-ECDSA-AES128-SHA",
        .ECDHE_RSA_WITH_AES_128_CBC_SHA => "ECDHE-RSA-AES128-SHA",
        .RSA_WITH_AES_128_CBC_SHA => "AES128-SHA",
        .ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 => "ECDHE-ECDSA-AES128-SHA256",
        .ECDHE_RSA_WITH_AES_128_CBC_SHA256 => "ECDHE-RSA-AES128-SHA256",
        .RSA_WITH_AES_128_CBC_SHA256 => "AES128-SHA256",
        .ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 => "ECDHE-ECDSA-AES256-SHA384",
        .ECDHE_RSA_WITH_AES_256_CBC_SHA384 => "ECDHE-RSA-AES256-SHA384",
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => "ECDHE-ECDSA-AES128-GCM-SHA256",
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => "ECDHE-ECDSA-AES256-GCM-SHA384",
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256 => "ECDHE-RSA-AES128-GCM-SHA256",
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384 => "ECDHE-RSA-AES256-GCM-SHA384",
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => "ECDHE-ECDSA-CHACHA20-POLY1305",
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => "ECDHE-RSA-CHACHA20-POLY1305",
        .AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        .AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        .CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        .AEGIS_128L_SHA256 => "TLS_AEGIS_128L_SHA256",
        else => null,
    };
}

fn suiteSecurityLevel(cs: CipherSuite) u8 {
    return switch (cs) {
        // 256-bit AEAD suites (128-bit post-quantum security under Grover's algorithm)
        .AES_256_GCM_SHA384,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        => 5,
        // 128-bit AEAD / ChaCha20-Poly1305 suites
        .AES_128_GCM_SHA256,
        .CHACHA20_POLY1305_SHA256,
        .AEGIS_128L_SHA256,
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        => 3,
        // Legacy CBC suites (weak; rejected at @SECLEVEL >= 2)
        else => 1,
    };
}

fn appendUnique(allocator: mem.Allocator, list: *std.ArrayListUnmanaged(CipherSuite), cs: CipherSuite) !void {
    for (list.items) |existing| {
        if (existing == cs) return;
    }
    try list.append(allocator, cs);
}

/// Parse an OpenSSL-style colon-separated cipher list into preference-ordered suites.
/// Supports `@SECLEVEL=n` filtering (0-5), `!SUITE` exclusions, and aliases
/// (`DEFAULT`, `HIGH`, `TLSv1.3`, `CNSA2`).
pub fn parseCipherList(allocator: mem.Allocator, ciphers: []const u8) ![]CipherSuite {
    var result: std.ArrayListUnmanaged(CipherSuite) = .empty;
    errdefer result.deinit(allocator);
    var excluded: std.ArrayListUnmanaged(CipherSuite) = .empty;
    defer excluded.deinit(allocator);

    var seclevel: u8 = 0;

    var it = mem.splitScalar(u8, ciphers, ':');
    while (it.next()) |token| {
        if (token.len == 0) continue;
        if (mem.startsWith(u8, token, "@SECLEVEL=")) {
            seclevel = std.fmt.parseInt(u8, token["@SECLEVEL=".len..], 10) catch return error.TlsNoSupportedCiphers;
            continue;
        }
        if (token[0] == '!') {
            if (fromOpensslName(token[1..])) |cs| {
                try excluded.append(allocator, cs);
            }
            continue;
        }
        if (mem.eql(u8, token, "DEFAULT") or mem.eql(u8, token, "HIGH")) {
            for (cipher_suites.secure) |cs| try appendUnique(allocator, &result, cs);
            continue;
        }
        if (mem.eql(u8, token, "TLSv1.3")) {
            for (cipher_suites.tls13) |cs| try appendUnique(allocator, &result, cs);
            continue;
        }
        if (mem.eql(u8, token, "CNSA2")) {
            for (cipher_suites.cnsa2) |cs| try appendUnique(allocator, &result, cs);
            continue;
        }
        if (fromOpensslName(token)) |cs| {
            try appendUnique(allocator, &result, cs);
        } else {
            return error.TlsNoSupportedCiphers;
        }
    }

    // Apply @SECLEVEL and !exclusions in place while preserving preference order.
    var write_idx: usize = 0;
    for (result.items) |cs| {
        if (suiteSecurityLevel(cs) < seclevel) continue;
        var is_excluded = false;
        for (excluded.items) |ex| {
            if (ex == cs) {
                is_excluded = true;
                break;
            }
        }
        if (is_excluded) continue;
        result.items[write_idx] = cs;
        write_idx += 1;
    }
    result.items.len = write_idx;

    if (result.items.len == 0) return error.TlsNoSupportedCiphers;
    return try result.toOwnedSlice(allocator);
}

/// Look up a cipher suite by OpenSSL name (case-sensitive).
pub fn fromOpensslName(name: []const u8) ?CipherSuite {
    inline for (cipher_suites.all) |cs| {
        if (opensslName(cs)) |n| {
            if (mem.eql(u8, n, name)) return cs;
        }
    }
    return null;
}

/// Return all valid OpenSSL cipher names for validation (e.g. Bun `validateCiphers`).
pub fn validNames(allocator: mem.Allocator) ![]const []const u8 {
    var names: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer names.deinit(allocator);
    inline for (cipher_suites.all) |cs| {
        if (opensslName(cs)) |n| try names.append(allocator, n);
    }
    return try names.toOwnedSlice(allocator);
}

const testing = std.testing;

test "fromOpensslName" {
    try testing.expectEqual(CipherSuite.AES_256_GCM_SHA384, fromOpensslName("TLS_AES_256_GCM_SHA384"));
    try testing.expectEqual(CipherSuite.ECDHE_RSA_WITH_AES_128_GCM_SHA256, fromOpensslName("ECDHE-RSA-AES128-GCM-SHA256"));
}

test "parseCipherList" {
    const list = try parseCipherList(testing.allocator, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
    defer testing.allocator.free(list);
    try testing.expectEqual(2, list.len);
    try testing.expectEqual(CipherSuite.AES_256_GCM_SHA384, list[0]);
    try testing.expectEqual(CipherSuite.CHACHA20_POLY1305_SHA256, list[1]);

    // @SECLEVEL=2 filters out legacy CBC/SHA1 suites.
    const sec2 = try parseCipherList(testing.allocator, "@SECLEVEL=2:ECDHE-RSA-AES128-SHA:TLS_AES_256_GCM_SHA384");
    defer testing.allocator.free(sec2);
    try testing.expectEqual(1, sec2.len);
    try testing.expectEqual(CipherSuite.AES_256_GCM_SHA384, sec2[0]);

    // @SECLEVEL=5 keeps only 256-bit AEAD suites (128-bit PQ security).
    const sec5 = try parseCipherList(testing.allocator, "@SECLEVEL=5:DEFAULT");
    defer testing.allocator.free(sec5);
    for (sec5) |cs| try testing.expect(suiteSecurityLevel(cs) >= 5);

    // !SUITE exclusion and CNSA2 alias.
    const excl = try parseCipherList(testing.allocator, "TLSv1.3:!TLS_AES_128_GCM_SHA256");
    defer testing.allocator.free(excl);
    for (excl) |cs| try testing.expect(cs != .AES_128_GCM_SHA256);

    const cnsa = try parseCipherList(testing.allocator, "CNSA2");
    defer testing.allocator.free(cnsa);
    try testing.expectEqualSlices(CipherSuite, cipher_suites.cnsa2, cnsa);
}
