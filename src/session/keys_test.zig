//! Against the files in fixtures/keys, most of which are Node.js's. The tests run from the root of the repository.
const std = @import("std");
const keys = @import("keys.zig");
const x509 = @import("x509.zig");
const pem = @import("pem.zig");
const verify = @import("verify.zig");

const gpa = std.testing.allocator;

pub fn read(name: []const u8) ![]u8 {
    const path = try std.fmt.allocPrintSentinel(gpa, "fixtures/keys/{s}", .{name}, 0);
    defer gpa.free(path);
    const f = std.c.fopen(path, "rb") orelse return error.FileNotFound;
    defer _ = std.c.fclose(f);
    const buf = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(buf);
    return gpa.dupe(u8, buf[0..std.c.fread(buf.ptr, 1, buf.len, f)]);
}

fn cert(name: []const u8) !*x509.Certificate {
    const text = try read(name);
    defer gpa.free(text);
    var it: pem.Iterator = .{ .text = text };
    const bytes = try pem.decode(gpa, (try it.next()).?);
    defer gpa.free(bytes);
    return x509.Certificate.create(gpa, bytes);
}

test "keys sign what their certificates verify" {
    const algorithm = x509.SignatureAlgorithm;
    const cases = [_]struct { []const u8, []const u8, algorithm }{
        .{ "agent1-key.pem", "agent1-cert.pem", .{ .rsa_pkcs1 = .sha256 } },
        .{ "agent1-key.pem", "agent1-cert.pem", .{ .rsa_pss = .{ .hash = .sha256 } } },
        .{ "agent1-key.pem", "agent1-cert.pem", .{ .rsa_pss = .{ .hash = .sha512 } } },
        .{ "rsa_private_encrypted.pem", "rsa_cert.crt", .{ .rsa_pkcs1 = .sha384 } },
        .{ "ec-key.pem", "ec-cert.pem", .{ .ecdsa = .sha256 } },
        .{ "ec10-key.pem", "ec10-cert.pem", .{ .ecdsa = .sha384 } },
        .{ "ed25519-key.pem", "ed25519-cert.pem", .ed25519 },
        .{ "p521-key.pem", "p521-cert.pem", .{ .ecdsa = .sha512 } },
    };
    for (cases) |case| {
        const text = try read(case[0]);
        defer gpa.free(text);
        var key = try keys.PrivateKey.fromPem(gpa, text, "password");
        defer key.deinit(gpa);
        const c = try cert(case[1]);
        defer c.unref();
        try key.matches(c.key.?);
        var out: [keys.max_signature]u8 = undefined;
        const sig = try key.sign(case[2], &.{ "hello ", "world" }, &out);
        try c.key.?.verify(case[2], &.{"hello world"}, sig);
        try std.testing.expectError(error.InvalidSignature, c.key.?.verify(case[2], &.{"hello worlc"}, sig));
    }
}

test "every private key fixture" {
    for ([_][]const u8{ "ec_p256_private.pem", "ec_p384_private.pem", "ec_p521_private.pem", "ed25519_private.pem", "rsa_private.pem", "rsa_private_2048.pem", "rsa_private_4096.pem", "rsa_private_pkcs8.pem", "rsa_private_b.pem" }) |name| {
        const text = try read(name);
        defer gpa.free(text);
        var key = try keys.PrivateKey.fromPem(gpa, text, null);
        key.deinit(gpa);
    }
    const locked = try read("rsa_private_encrypted.pem");
    defer gpa.free(locked);
    try std.testing.expectError(error.BAD_DECRYPT, keys.PrivateKey.fromPem(gpa, locked, null));
}

test "pkcs12" {
    for ([_][]const u8{ "agent1.pfx", "agent10.pfx", "agent6.pfx", "ec10.pfx", "rsa_cert.pfx" }) |name| {
        const bytes = try read(name);
        defer gpa.free(bytes);
        var p = try keys.Pkcs12.parse(gpa, bytes, "sample");
        defer p.deinit(gpa);
        try std.testing.expectError(error.Mac, keys.Pkcs12.parse(gpa, bytes, ""));
    }
    const ec = try read("ec.pfx");
    defer gpa.free(ec);
    var p = try keys.Pkcs12.parse(gpa, ec, "");
    p.deinit(gpa);
}

fn check(leaf: []const u8, chain: []const []const u8, roots: []const []const u8, purpose: verify.Purpose) !verify.Code {
    return checkAt(1766620800, leaf, chain, roots, purpose);
}

fn checkAt(now: i64, leaf: []const u8, chain: []const []const u8, roots: []const []const u8, purpose: verify.Purpose) !verify.Code {
    const store = try verify.Store.create(gpa);
    defer store.unref();
    for (roots) |r| try store.add(try cert(r));
    var others: [4]*x509.Certificate = undefined;
    for (chain, 0..) |c, i| others[i] = try cert(c);
    defer for (others[0..chain.len]) |c| c.unref();
    const l = try cert(leaf);
    defer l.unref();
    var result = try verify.verify(gpa, l, .{ .store = store, .untrusted = others[0..chain.len], .purpose = purpose, .now = now });
    result.chain.deinit(gpa);
    return result.code;
}

test "name constraints" {
    const root = "constrained-root.pem";
    // The authority may only speak for allowed.example, also where a certificate has its host in the common name.
    for ([_]struct { []const u8, verify.Purpose, verify.Code }{
        .{ "constrained-allowed.pem", .server, .ok },
        .{ "constrained-person.pem", .server, .ok },
        .{ "constrained-refused.pem", .server, .permitted_violation },
        .{ "constrained-common-name.pem", .server, .name_constraints_without_sans },
        .{ "constrained-common-name.pem", .client, .name_constraints_without_sans },
    }) |case| {
        const code = try checkAt(1_800_000_000, case[0], &.{"constrained-ca.pem"}, &.{root}, case[1]);
        try std.testing.expectEqual(case[2], code);
    }
    // What nobody vouches for is not looked at any further.
    const code = try checkAt(1_800_000_000, "constrained-refused.pem", &.{"constrained-ca.pem"}, &.{}, .server);
    try std.testing.expect(code != .ok and code != .permitted_violation);
}

test "chains" {
    const e = std.testing.expectEqual;
    try e(.ok, try check("agent1-cert.pem", &.{}, &.{"ca1-cert.pem"}, .server));
    try e(.unable_to_verify_leaf_signature, try check("agent1-cert.pem", &.{}, &.{"ca2-cert.pem"}, .server));
    try e(.depth_zero_self_signed_cert, try check("agent2-cert.pem", &.{}, &.{}, .server));
    try e(.ok, try check("agent2-cert.pem", &.{}, &.{"agent2-cert.pem"}, .server));
    try e(.self_signed_cert_in_chain, try check("agent1-cert.pem", &.{"ca1-cert.pem"}, &.{}, .server));
    try e(.ok, try check("agent6-cert.pem", &.{"ca3-cert.pem"}, &.{"ca1-cert.pem"}, .server));
    // An anchor out of its time is none, and is what is wrong.
    try e(.cert_not_yet_valid, try checkAt(0, "agent6-cert.pem", &.{"ca3-cert.pem"}, &.{"ca1-cert.pem"}, .server));
    try e(.cert_has_expired, try checkAt(1 << 40, "agent6-cert.pem", &.{"ca3-cert.pem"}, &.{"ca1-cert.pem"}, .server));
    try e(.cert_not_yet_valid, try checkAt(0, "agent1-cert.pem", &.{}, &.{"ca1-cert.pem"}, .server));
    try e(.cert_has_expired, try checkAt(1 << 40, "agent1-cert.pem", &.{}, &.{"ca1-cert.pem"}, .server));
}
