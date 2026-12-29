//! Clients against servers, in memory. Needs the files of keys_test.zig.
const std = @import("std");
const kx = @import("kx.zig");
const suites = @import("suites.zig");
const verify = @import("verify.zig");
const context = @import("context.zig");
const session = @import("session.zig");
const random = @import("../random.zig");
const read = @import("keys_test.zig").read;

const t = std.testing;
const gpa = t.allocator;
const Session = session.Session;
const Context = context.Context;

const Pair = struct {
    client: *Session,
    server: *Session,
    /// Bytes at a time, as a slow network would have them.
    chunk: usize = std.math.maxInt(usize),

    fn init(client: *Context, client_options: session.Options, server: *Context, server_options: session.Options) !Pair {
        const c = try Session.create(gpa, .client, client, client_options);
        errdefer c.destroy();
        return .{ .client = c, .server = try Session.create(gpa, .server, server, server_options) };
    }

    fn deinit(p: *Pair) void {
        p.client.destroy();
        p.server.destroy();
    }

    fn move(p: *Pair, from: *Session, to: *Session) bool {
        const bytes = from.out.slice();
        if (bytes.len == 0) return false;
        const n = @min(bytes.len, p.chunk);
        to.feed(bytes[0..n]);
        from.out.consume(gpa, n);
        return true;
    }

    fn run(p: *Pair) void {
        p.client.start();
        p.server.start();
        while (p.move(p.client, p.server) or p.move(p.server, p.client)) {}
    }

    fn expectConnected(p: *Pair) !void {
        for ([_]*Session{ p.client, p.server }) |s| {
            if (s.failure) |f| std.debug.print("{t}: {f}\n", .{ s.side, f });
            try t.expect(s.failure == null);
            try t.expect(s.connected());
        }
    }

    fn exchange(p: *Pair) !void {
        const data = try gpa.alloc(u8, 40_000);
        defer gpa.free(data);
        random.fill(data);
        inline for (.{ .{ p.client, p.server }, .{ p.server, p.client } }) |x| {
            try x[0].write(data);
            p.run();
            try t.expectEqualSlices(u8, data, x[1].plain.slice());
            x[1].plain.consume(gpa, data.len);
        }
    }
};

const Files = struct {
    arena: std.heap.ArenaAllocator = .init(gpa),

    fn get(f: *Files, name: []const u8) ![]const u8 {
        const text = try read(name);
        defer gpa.free(text);
        return f.arena.allocator().dupe(u8, text);
    }

    fn make(f: *Files, key: ?[]const u8, cert: ?[]const u8, ca: ?[]const u8, options: context.Options) !*Context {
        var o = options;
        const a = f.arena.allocator();
        if (key) |k| o.key = try a.dupe(context.KeyFile, &.{.{ .pem = try f.get(k) }});
        if (cert) |c| o.cert = try a.dupe([]const u8, &.{try f.get(c)});
        if (ca) |c| o.ca = try a.dupe([]const u8, &.{try f.get(c)});
        const store = try verify.Store.create(gpa);
        defer store.unref();
        return Context.create(gpa, o, store);
    }
};

fn expectFailure(s: *const Session, reason: []const u8) !void {
    try t.expect(s.failure != null);
    try t.expectEqualStrings(reason, s.failure.?.reason);
}

const Kind = struct { key: []const u8, cert: []const u8 };
const rsa_kind: Kind = .{ .key = "agent1-key.pem", .cert = "agent1-cert.pem" };
const ec_kind: Kind = .{ .key = "ec10-key.pem", .cert = "ec10-cert.pem" };
const kinds = [_]Kind{
    rsa_kind,
    ec_kind,
    .{ .key = "ed25519-key.pem", .cert = "ed25519-cert.pem" },
    .{ .key = "p521-key.pem", .cert = "p521-cert.pem" },
};

test "every version, suite and kind of key" {
    var files: Files = .{};
    defer files.arena.deinit();
    for (kinds) |kind| for ([_]u16{ suites.tls10, suites.tls11, suites.tls12, suites.tls13 }) |version| for (&suites.all) |*suite| {
        const rsa = kind.key.ptr == rsa_kind.key.ptr;
        const ed = std.mem.indexOf(u8, kind.key, "ed25519") != null;
        if (suite.isTls13()) {
            if (version != suites.tls13 or suite.id != 0x1301) continue;
        } else if (version == suites.tls13 or suite.minVersion() > version or (suite.auth == .rsa) != rsa or (ed and version < suites.tls12)) continue;
        // A server's default list leaves out the suites that only their name selects.
        const server = try files.make(kind.key, kind.cert, null, .{ .min_version = version, .max_version = version, .ciphers = if (suite.by_name_only) suite.name else null, .sigalgs = "ed25519:ecdsa_secp521r1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha1", .groups = "P-256:X25519:P-384:P-521" });
        defer server.unref();
        const client = try files.make(kind.key, kind.cert, kind.cert, .{ .min_version = version, .ciphers = if (suite.isTls13()) null else suite.name, .sigalgs = "ecdsa_secp521r1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:ed25519" });
        defer client.unref();
        for ([_]bool{ false, true }) |mutual| {
            var p: Pair = try .init(client, .{ .alpn = "\x02h2\x08http/1.1", .server_name = "agent1", .keylog = true }, server, .{ .alpn = "\x08http/1.1", .request_cert = mutual, .require_cert = mutual, .keylog = true });
            defer p.deinit();
            p.chunk = if (mutual) 1 else p.chunk;
            p.run();
            errdefer std.debug.print("{s} {s} {x} {}\n", .{ kind.cert, suite.name, version, mutual });
            try p.expectConnected();
            p.chunk = std.math.maxInt(usize);
            try p.exchange();
            try t.expectEqual(version, p.client.version);
            try t.expectEqualStrings("http/1.1", p.client.alpn);
            try t.expectEqualStrings("http/1.1", p.server.alpn);
            try t.expectEqualStrings("agent1", p.server.server_name);
            try t.expectEqualStrings(p.client.keylog.slice()[0..40], p.server.keylog.slice()[0..40]);
            try t.expectEqual(mutual, p.server.peer_chain.items.len > 0);
            var a: [40]u8 = undefined;
            var b: [40]u8 = undefined;
            try p.client.exportKey(&a, "label", "context");
            try p.server.exportKey(&b, "label", "context");
            try t.expectEqualSlices(u8, &a, &b);
            try t.expectEqualSlices(u8, p.client.finished_sent.slice(), p.server.finished_received.slice());
            // Half-close: the other direction goes on.
            p.client.shutdown();
            p.run();
            try t.expect(p.server.read_closed and !p.server.write_closed);
            try p.server.write("still here");
            p.run();
            try t.expectEqualStrings("still here", p.client.plain.slice());
        }
    };
}

test "retry with another group" {
    var files: Files = .{};
    defer files.arena.deinit();
    const server = try files.make(rsa_kind.key, rsa_kind.cert, null, .{ .groups = "P-384" });
    defer server.unref();
    const client = try files.make(null, null, "ca1-cert.pem", .{});
    defer client.unref();
    var ticket: []u8 = &.{};
    defer gpa.free(ticket);
    for (0..2) |i| {
        var p: Pair = try .init(client, .{ .session = ticket }, server, .{});
        defer p.deinit();
        p.run();
        try p.expectConnected();
        try p.exchange();
        try t.expectEqual(kx.Group.secp384r1, p.client.group.?);
        try t.expectEqual(i == 1, p.client.resumed);
        gpa.free(ticket);
        ticket = try gpa.dupe(u8, p.client.current.?);
    }
}

test "resumption" {
    var files: Files = .{};
    defer files.arena.deinit();
    for ([_]u16{ suites.tls12, suites.tls13 }) |version| {
        const server = try files.make(rsa_kind.key, rsa_kind.cert, "ca1-cert.pem", .{ .max_version = version });
        defer server.unref();
        const other = try files.make(rsa_kind.key, rsa_kind.cert, "ca1-cert.pem", .{ .max_version = version, .session_timeout = 5 });
        defer other.unref();
        const client = try files.make(rsa_kind.key, rsa_kind.cert, "ca1-cert.pem", .{});
        defer client.unref();
        var p: Pair = try .init(client, .{ .server_name = "a" }, server, .{ .request_cert = true, .require_cert = true });
        defer p.deinit();
        p.run();
        try p.expectConnected();
        // A server of TLS 1.3 waits with its tickets until it has something to say.
        try t.expectEqual(@as(u32, if (version == suites.tls13) 0 else 1), p.client.session_count);
        try p.server.write("x");
        p.run();
        try t.expectEqual(@as(u32, if (version == suites.tls13) 2 else 1), p.client.session_count);
        const ticket = p.client.current.?;
        // The same again; under another name; at a listener with other options.
        for ([_]struct { []const u8, *Context, bool }{ .{ "a", server, true }, .{ "b", server, true }, .{ "a", other, false } }) |case| {
            var q: Pair = try .init(client, .{ .server_name = case[0], .session = ticket }, case[1], .{ .request_cert = true, .require_cert = true });
            defer q.deinit();
            q.run();
            try q.expectConnected();
            try t.expectEqual(case[2], q.client.resumed);
            try t.expectEqual(case[2], q.server.resumed);
            try t.expectEqual(verify.Code.ok, q.client.verify_code);
            try t.expectEqual(verify.Code.ok, q.server.verify_code);
            try t.expect(q.server.peer_chain.items.len > 0 and q.client.peer_chain.items.len > 0);
            try q.exchange();
        }
    }
}

test "sessions of servers with one ticket key" {
    var files: Files = .{};
    defer files.arena.deinit();
    const key: [96]u8 = @splat('a');
    for ([_]u16{ suites.tls12, suites.tls13 }) |version| {
        var servers: [3]*Context = undefined;
        // Two that share a key, and one that made up its own.
        for (&servers, [_]?[]const u8{ &key, &key, null }) |*server, ticket_key| {
            server.* = try files.make(rsa_kind.key, rsa_kind.cert, null, .{ .max_version = version, .ticket_key = ticket_key });
        }
        defer for (servers) |server| server.unref();
        const client = try files.make(null, null, "ca1-cert.pem", .{});
        defer client.unref();
        var p: Pair = try .init(client, .{}, servers[0], .{});
        defer p.deinit();
        p.run();
        try p.expectConnected();
        try p.server.write("x");
        p.run();
        for (servers, [_]bool{ true, true, false }) |server, resumed| {
            var q: Pair = try .init(client, .{ .session = p.client.current.? }, server, .{});
            defer q.deinit();
            q.run();
            try q.expectConnected();
            try t.expectEqual(resumed, q.client.resumed);
            try q.exchange();
        }
    }
    for ([_][]const u8{ "", "00", &@as([96]u8, @splat('g')) }) |wrong| {
        try t.expectError(error.InvalidTicketKey, files.make(null, null, null, .{ .ticket_key = wrong }));
    }
}

test "a ticket that is gone after a retry" {
    var files: Files = .{};
    defer files.arena.deinit();
    // The listener has no certificate of its own, but one for each name.
    const listener = try files.make(null, null, null, .{ .groups = "P-384" });
    defer listener.unref();
    const identities = try files.make(rsa_kind.key, rsa_kind.cert, null, .{});
    defer identities.unref();
    const named = try listener.withIdentities(identities);
    defer named.unref();
    // A session of the one is none of the other.
    try t.expect(!std.mem.eql(u8, &listener.id, &named.id));
    const client = try files.make(null, null, "ca1-cert.pem", .{ .groups = "X25519:P-384" });
    defer client.unref();
    var p: Pair = try .init(client, .{ .server_name = "a" }, listener, .{ .ask_sni = true });
    defer p.deinit();
    p.run();
    p.server.resolveSni(named);
    p.run();
    try p.expectConnected();
    try p.server.write("x");
    p.run();
    // Now without a name, and in the second hello without the ticket.
    named.id = listener.id;
    var q: Pair = try .init(client, .{ .session = p.client.current.? }, listener, .{});
    defer q.deinit();
    q.client.start();
    q.server.start();
    _ = q.move(q.client, q.server);
    q.client.h.?.offered = null;
    q.run();
    try expectFailure(q.server, "NO_CERTIFICATE_SET");
}

test "authorities of a copy are its own" {
    var files: Files = .{};
    defer files.arena.deinit();
    const first = try files.make(null, null, "ca1-cert.pem", .{});
    defer first.unref();
    const identities = try files.make(rsa_kind.key, rsa_kind.cert, null, .{});
    defer identities.unref();
    const copy = try first.withIdentities(identities);
    defer copy.unref();
    const before = first.store.certificates.items.len;
    try copy.addAuthority(try files.get("ca2-cert.pem"));
    try t.expectEqual(before, first.store.certificates.items.len);
    try t.expectEqual(before + 1, copy.store.certificates.items.len);
    try first.addAuthority(try files.get("ca3-cert.pem"));
    try t.expectEqual(before + 1, copy.store.certificates.items.len);
}

test "versions that are off end the range" {
    var files: Files = .{};
    defer files.arena.deinit();
    const off10, const off11, const off12, const off13 = .{ 0x04000000, 0x10000000, 0x08000000, 0x20000000 };
    for ([_]struct { u64, u16, u16 }{
        .{ off11, suites.tls10, suites.tls10 },
        .{ off10, suites.tls11, suites.tls13 },
        .{ off10 | off12, suites.tls11, suites.tls11 },
        .{ off13, suites.tls10, suites.tls12 },
        .{ off10 | off11 | off12, suites.tls13, suites.tls13 },
    }) |case| {
        const c = try files.make(null, null, null, .{ .min_version = suites.tls10, .max_version = suites.tls13, .secure_options = case[0] });
        defer c.unref();
        try t.expectEqual(case[1], c.min_version);
        try t.expectEqual(case[2], c.max_version);
    }
}

test "what TLS 1.0 writes starts with a record of one byte" {
    var files: Files = .{};
    defer files.arena.deinit();
    const server = try files.make(rsa_kind.key, rsa_kind.cert, null, .{ .min_version = suites.tls10, .max_version = suites.tls10 });
    defer server.unref();
    const client = try files.make(null, null, "ca1-cert.pem", .{ .min_version = suites.tls10, .max_version = suites.tls10 });
    defer client.unref();
    var p: Pair = try .init(client, .{}, server, .{});
    defer p.deinit();
    p.run();
    try p.expectConnected();
    try p.client.write("secret");
    // Six bytes with their MAC and padding would take one record of 32, and here there are two.
    try t.expectEqual(2 * (5 + 32), p.client.out.slice().len);
    p.run();
    try t.expectEqualStrings("secret", p.server.plain.slice());
}

test "refusals" {
    var files: Files = .{};
    defer files.arena.deinit();
    const server = try files.make(rsa_kind.key, rsa_kind.cert, null, .{});
    defer server.unref();
    const old_server = try files.make(rsa_kind.key, rsa_kind.cert, null, .{ .max_version = suites.tls12 });
    defer old_server.unref();
    const bare = try files.make(null, null, null, .{});
    defer bare.unref();
    const client = try files.make(null, null, "ca1-cert.pem", .{});
    defer client.unref();
    const new_client = try files.make(null, null, "ca1-cert.pem", .{ .min_version = suites.tls13 });
    defer new_client.unref();
    const cbc_client = try files.make(null, null, "ca1-cert.pem", .{ .max_version = suites.tls12, .ciphers = "ECDHE-ECDSA-AES128-SHA" });
    defer cbc_client.unref();
    const Case = struct { *Context, session.Options, *Context, session.Options, []const u8, []const u8 };
    for ([_]Case{
        .{ client, .{ .alpn = "\x01a" }, server, .{ .alpn = "\x01b" }, "TLSV1_ALERT_NO_APPLICATION_PROTOCOL", "NO_APPLICATION_PROTOCOL" },
        .{ client, .{}, old_server, .{ .request_cert = true, .require_cert = true }, "SSLV3_ALERT_HANDSHAKE_FAILURE", "PEER_DID_NOT_RETURN_A_CERTIFICATE" },
        .{ client, .{}, server, .{ .request_cert = true, .require_cert = true }, "TLSV1_ALERT_CERTIFICATE_REQUIRED", "PEER_DID_NOT_RETURN_A_CERTIFICATE" },
        .{ new_client, .{}, old_server, .{}, "TLSV1_ALERT_PROTOCOL_VERSION", "UNSUPPORTED_PROTOCOL" },
        .{ cbc_client, .{}, server, .{}, "SSLV3_ALERT_HANDSHAKE_FAILURE", "NO_SHARED_CIPHER" },
        .{ client, .{}, bare, .{}, "TLSV1_ALERT_INTERNAL_ERROR", "NO_CERTIFICATE_SET" },
    }) |case| {
        var p: Pair = try .init(case[0], case[1], case[2], case[3]);
        defer p.deinit();
        p.run();
        try expectFailure(p.client, case[4]);
        try expectFailure(p.server, case[5]);
    }
    for ([_]struct { []const u8, []const u8, usize }{
        .{ "GET / HTTP/1.1\r\n\r\n", "HTTP_REQUEST", 0 },
        .{ "CONNECT a:1 HTTP/1.1\r\n\r\n", "HTTPS_PROXY_REQUEST", 0 },
        .{ "hello world", "WRONG_VERSION_NUMBER", 7 },
        .{ "\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00", "UNEXPECTED_MESSAGE", 7 },
        .{ "\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00", "DECODE_ERROR", 7 },
    }) |case| {
        const s = try Session.create(gpa, .server, server, .{});
        defer s.destroy();
        s.start();
        s.feed(case[0]);
        try expectFailure(s, case[1]);
        try t.expectEqual(case[2], s.out.slice().len);
    }
}

test "a peer that goes on while the owner makes up its mind" {
    var files: Files = .{};
    defer files.arena.deinit();
    const server = try files.make(rsa_kind.key, rsa_kind.cert, null, .{});
    defer server.unref();
    const client = try files.make(null, null, "ca1-cert.pem", .{});
    defer client.unref();
    var p: Pair = try .init(client, .{ .server_name = "a" }, server, .{ .ask_sni = true });
    defer p.deinit();
    p.run();
    try t.expectEqual(session.Wait.sni, p.server.wait);
    const more = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(more);
    p.server.feed(more);
    try t.expect(p.server.failure == null);
    p.server.feed("x");
    try expectFailure(p.server, "EXCESS_HANDSHAKE_DATA");
}

test "tampering and waiting" {
    var files: Files = .{};
    defer files.arena.deinit();
    const other = try files.make(ec_kind.key, ec_kind.cert, null, .{});
    defer other.unref();
    const client = try files.make(null, null, "ca1-cert.pem", .{});
    defer client.unref();
    for ([_]u16{ suites.tls12, suites.tls13 }) |version| {
        const server = try files.make(rsa_kind.key, rsa_kind.cert, null, .{ .max_version = version });
        defer server.unref();
        {
            var p: Pair = try .init(client, .{}, server, .{});
            defer p.deinit();
            p.run();
            try p.client.write("hello");
            p.client.out.slice()[14] ^= 1;
            p.run();
            try expectFailure(p.server, "DECRYPTION_FAILED_OR_BAD_RECORD_MAC");
            try expectFailure(p.client, "SSLV3_ALERT_BAD_RECORD_MAC");
        }
        // Every byte of the server's first flight counts for the client.
        var at: usize = 0;
        while (true) : (at += 37) {
            var p: Pair = try .init(client, .{}, server, .{});
            defer p.deinit();
            p.client.start();
            p.server.start();
            _ = p.move(p.client, p.server);
            if (at >= p.server.out.slice().len) break;
            p.server.out.slice()[at] ^= 1;
            p.run();
            try t.expect(!p.client.connected() or !p.server.connected());
        }
        {
            var p: Pair = try .init(client, .{ .server_name = "x", .alpn = "\x01a\x01b", .ask_verify = true }, server, .{ .ask_sni = true, .ask_alpn = true });
            defer p.deinit();
            p.run();
            try t.expectEqual(session.Wait.sni, p.server.wait);
            p.server.resolveSni(other);
            try t.expectEqual(session.Wait.alpn, p.server.wait);
            try t.expectEqualStrings("\x01a\x01b", p.server.offeredAlpn());
            p.server.resolveAlpn("b");
            p.run();
            try t.expectEqual(session.Wait.verify, p.client.wait);
            try t.expectEqual(verify.Code.unable_to_get_issuer_cert_locally, p.client.verify_code);
            try t.expectEqualStrings("b", p.client.alpn);
            p.client.resolveVerify(false);
            try t.expect(p.client.rejected);
            try t.expect(!p.server.connected());
        }
    }
}
