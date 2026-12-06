//! C-compatible embedding API for Bun uSockets integration.
const std = @import("std");
const tls = @import("root.zig");

pub const Error = enum(c_int) {
    ok = 0,
    ssl = 1,
    want_read = 2,
    want_write = 3,
    syscall = 5,
    zero_return = 6,
};

pub const Mode = enum(c_int) {
    client = 0,
    server = 1,
};

pub const Context = struct {
    mode: Mode,
    client_opt: tls.config.Client,
    server_opt: tls.config.Server,
    allocator: std.mem.Allocator,
    cipher_list_owned: ?[]tls.config.CipherSuite = null,
};

pub const Connection = struct {
    ctx: *Context,
    client: ?tls.nonblock.Client = null,
    server: ?tls.nonblock.Server = null,
    conn: ?tls.nonblock.Connection = null,
    handshake_done: bool = false,
    alpn_protocol: ?[]const u8 = null,
    alpn_buf: [256:0]u8 = @splat(0),
    has_alpn_z: bool = false,
    last_error: ?anyerror = null,
    send_len: usize = 0,
};

export fn zigt_ctx_create(mode: Mode) ?*Context {
    const alloc = std.heap.c_allocator;
    const ctx = alloc.create(Context) catch return null;
    ctx.* = .{
        .mode = mode,
        .client_opt = .{
            .host = "",
            .root_ca = .empty,
            .insecure_skip_verify = true,
        },
        .server_opt = .{ .auth = null },
        .allocator = alloc,
        .cipher_list_owned = null,
    };
    return ctx;
}

export fn zigt_ctx_destroy(ctx: ?*Context) void {
    if (ctx) |c| {
        if (c.server_opt.session_tickets) |*st| {
            std.crypto.secureZero(u8, std.mem.asBytes(&st.keys));
        }
        if (c.cipher_list_owned) |list| c.allocator.free(list);
        c.allocator.destroy(c);
    }
}

export fn zigt_ctx_set_ciphers(ctx: ?*Context, ciphers: [*:0]const u8) Error {
    const c = ctx orelse return .ssl;
    const parsed = tls.cipher_names.parseCipherList(c.allocator, std.mem.span(ciphers)) catch return .ssl;
    if (c.cipher_list_owned) |old| c.allocator.free(old);
    c.cipher_list_owned = parsed;
    c.client_opt.cipher_suites = parsed;
    c.server_opt.cipher_suites = parsed;
    return .ok;
}

export fn zigt_ctx_set_host(ctx: ?*Context, host: [*:0]const u8) void {
    if (ctx) |c| c.client_opt.host = std.mem.span(host);
}

export fn zigt_ctx_set_post_quantum(ctx: ?*Context, enabled: bool) void {
    if (ctx) |c| {
        c.server_opt.enable_post_quantum = enabled;
        c.client_opt.named_groups = if (enabled)
            tls.config.named_groups.post_quantum
        else
            tls.config.named_groups.classical;
    }
}

export fn zigt_ctx_set_cnsa2(ctx: ?*Context, enabled: bool) void {
    if (ctx) |c| {
        if (enabled) {
            c.server_opt.enable_post_quantum = false;
            c.server_opt.named_groups = tls.config.named_groups.cnsa2;
            c.server_opt.cipher_suites = tls.config.cipher_suites.cnsa2;
            c.server_opt.min_version = .tls_1_3;
            c.client_opt.named_groups = tls.config.named_groups.cnsa2;
            c.client_opt.cipher_suites = tls.config.cipher_suites.cnsa2;
            c.client_opt.min_version = .tls_1_3;
        } else {
            c.server_opt.named_groups = tls.config.named_groups.classical;
            c.server_opt.cipher_suites = tls.config.cipher_suites.secure;
            c.server_opt.min_version = .tls_1_2;
            c.client_opt.named_groups = tls.config.named_groups.classical;
            c.client_opt.cipher_suites = tls.config.cipher_suites.secure;
            c.client_opt.min_version = .tls_1_2;
        }
    }
}

export fn zigt_ctx_set_min_version(ctx: ?*Context, version: u16) Error {
    const c = ctx orelse return .ssl;
    const v: tls.config.Version = switch (version) {
        0x0303 => .tls_1_2,
        0x0304 => .tls_1_3,
        else => return .ssl,
    };
    c.client_opt.min_version = v;
    c.server_opt.min_version = v;
    return .ok;
}

export fn zigt_ctx_set_verify(ctx: ?*Context, verify: bool) void {
    if (ctx) |c| c.client_opt.insecure_skip_verify = !verify;
}

export fn zigt_ctx_set_ticket_keys(ctx: ?*Context, keys: *const [48]u8) void {
    if (ctx) |c| {
        c.server_opt.session_tickets = .{
            .keys = tls.config.session_ticket.TicketKeys.fromBytes(keys),
        };
    }
}

export fn zigt_conn_create(ctx: ?*Context) ?*Connection {
    if (ctx) |c| {
        const conn = c.allocator.create(Connection) catch return null;
        conn.* = .{
            .ctx = c,
        };
        switch (c.mode) {
            .client => conn.client = tls.nonblock.Client.init(c.client_opt),
            .server => conn.server = tls.nonblock.Server.init(c.server_opt),
        }
        return conn;
    }
    return null;
}

export fn zigt_conn_destroy(conn: ?*Connection) void {
    if (conn) |c| {
        if (c.conn) |*nc| nc.deinit();
        if (c.client) |*cli| cli.deinit();
        c.ctx.allocator.destroy(c);
    }
}

export fn zigt_conn_handshake_done(conn: ?*Connection) bool {
    if (conn) |c| return c.handshake_done;
    return false;
}

export fn zigt_conn_get_alpn(conn: ?*Connection) ?[*:0]const u8 {
    if (conn) |c| {
        if (c.has_alpn_z) return &c.alpn_buf;
    }
    return null;
}

fn cacheAlpn(c: *Connection, proto_opt: ?[]const u8) void {
    c.alpn_protocol = proto_opt;
    c.has_alpn_z = false;
    if (proto_opt) |p| {
        if (p.len < c.alpn_buf.len) {
            @memcpy(c.alpn_buf[0..p.len], p);
            c.alpn_buf[p.len] = 0;
            c.has_alpn_z = true;
        }
    }
}

export fn zigt_conn_do_handshake(
    conn: ?*Connection,
    recv_data: [*]const u8,
    recv_len: usize,
    send_buf: [*]u8,
    send_buf_len: usize,
) Error {
    if (conn) |c| {
        const data = recv_data[0..recv_len];
        const out = send_buf[0..send_buf_len];

        if (c.client) |*cli| {
            const result = cli.run(data, out) catch |err| {
                c.last_error = err;
                return mapError(err);
            };
            c.send_len = result.send_pos;
            if (cli.done()) {
                c.handshake_done = true;
                c.conn = tls.nonblock.Connection.init(cli.cipher().?);
                cacheAlpn(c, cli.selectedAlpn());
            }
        } else if (c.server) |*srv| {
            const result = srv.run(data, out) catch |err| {
                c.last_error = err;
                return mapError(err);
            };
            c.send_len = result.send_pos;
            if (srv.done()) {
                c.handshake_done = true;
                c.conn = tls.nonblock.Connection.init(srv.cipher().?);
                cacheAlpn(c, srv.selectedAlpn());
            }
        } else return .ssl;

        return .ok;
    }
    return .ssl;
}

export fn zigt_conn_get_send_len(conn: ?*Connection) usize {
    if (conn) |c| return c.send_len;
    return 0;
}

export fn zigt_conn_encrypt(
    conn: ?*Connection,
    plaintext: [*]const u8,
    plaintext_len: usize,
    out_buf: [*]u8,
    out_buf_len: usize,
    out_written: *usize,
) Error {
    const c = conn orelse return .ssl;
    const nc = &(c.conn orelse return .ssl);
    const res = nc.encrypt(plaintext[0..plaintext_len], out_buf[0..out_buf_len]) catch |err| {
        c.last_error = err;
        return mapError(err);
    };
    out_written.* = res.ciphertext.len;
    return .ok;
}

export fn zigt_conn_decrypt(
    conn: ?*Connection,
    ciphertext: [*]const u8,
    ciphertext_len: usize,
    out_buf: [*]u8,
    out_buf_len: usize,
    out_written: *usize,
    out_consumed: *usize,
) Error {
    const c = conn orelse return .ssl;
    const nc = &(c.conn orelse return .ssl);
    const res = nc.decrypt(ciphertext[0..ciphertext_len], out_buf[0..out_buf_len]) catch |err| {
        c.last_error = err;
        return mapError(err);
    };
    out_written.* = res.cleartext.len;
    out_consumed.* = res.ciphertext_pos;
    if (res.closed) return .zero_return;
    return .ok;
}

export fn zigt_conn_close(
    conn: ?*Connection,
    out_buf: [*]u8,
    out_buf_len: usize,
    out_written: *usize,
) Error {
    const c = conn orelse return .ssl;
    const nc = &(c.conn orelse return .ssl);
    const closed = nc.close(out_buf[0..out_buf_len]) catch |err| {
        c.last_error = err;
        return mapError(err);
    };
    out_written.* = closed.len;
    return .ok;
}

fn mapError(err: anyerror) Error {
    return switch (err) {
        error.EndOfStream, error.InputBufferUndersize => .want_read,
        error.OutputBufferUndersize => .want_write,
        else => .ssl,
    };
}

test "embed C API post-quantum and CNSA 2.0 configuration" {
    const cli_ctx = zigt_ctx_create(.client) orelse return error.OutOfMemory;
    defer zigt_ctx_destroy(cli_ctx);
    const srv_ctx = zigt_ctx_create(.server) orelse return error.OutOfMemory;
    defer zigt_ctx_destroy(srv_ctx);

    zigt_ctx_set_post_quantum(cli_ctx, true);
    zigt_ctx_set_post_quantum(srv_ctx, true);
    try std.testing.expectEqual(Error.ok, zigt_ctx_set_min_version(cli_ctx, 0x0304));
    try std.testing.expectEqual(Error.ok, zigt_ctx_set_min_version(srv_ctx, 0x0304));
    try std.testing.expectEqual(Error.ssl, zigt_ctx_set_min_version(cli_ctx, 0x0301));
    try std.testing.expect(srv_ctx.server_opt.enable_post_quantum);
    try std.testing.expectEqual(tls.config.NamedGroup.x25519_ml_kem768, cli_ctx.client_opt.named_groups[0]);

    zigt_ctx_set_cnsa2(cli_ctx, true);
    zigt_ctx_set_cnsa2(srv_ctx, true);
    try std.testing.expectEqual(tls.config.NamedGroup.secp384r1_ml_kem1024, cli_ctx.client_opt.named_groups[0]);
    try std.testing.expectEqual(tls.config.CipherSuite.AES_256_GCM_SHA384, srv_ctx.server_opt.cipher_suites[0]);

    const cli = zigt_conn_create(cli_ctx) orelse return error.OutOfMemory;
    defer zigt_conn_destroy(cli);
    const srv = zigt_conn_create(srv_ctx) orelse return error.OutOfMemory;
    defer zigt_conn_destroy(srv);

    var cs_buf: [tls.max_ciphertext_record_len]u8 = undefined;
    var sc_buf: [tls.max_ciphertext_record_len]u8 = undefined;
    try std.testing.expectEqual(Error.ok, zigt_conn_do_handshake(cli, &.{}, 0, &cs_buf, cs_buf.len));
    const c_len = zigt_conn_get_send_len(cli);
    try std.testing.expect(c_len > 0);
    try std.testing.expectEqual(Error.ok, zigt_conn_do_handshake(srv, &cs_buf, c_len, &sc_buf, sc_buf.len));
    const s_len = zigt_conn_get_send_len(srv);
    try std.testing.expect(s_len > 0);
    try std.testing.expectEqual(Error.ok, zigt_conn_do_handshake(cli, &sc_buf, s_len, &cs_buf, cs_buf.len));
    const c2_len = zigt_conn_get_send_len(cli);
    try std.testing.expectEqual(Error.ok, zigt_conn_do_handshake(srv, &cs_buf, c2_len, &sc_buf, sc_buf.len));
    try std.testing.expect(zigt_conn_handshake_done(cli));
    try std.testing.expect(zigt_conn_handshake_done(srv));

    // Verify encrypted data exchange and close_notify through the C API.
    const msg = "CNSA 2.0 over C embedding API";
    var enc_len: usize = 0;
    try std.testing.expectEqual(Error.ok, zigt_conn_encrypt(cli, msg.ptr, msg.len, &cs_buf, cs_buf.len, &enc_len));
    try std.testing.expect(enc_len > msg.len);

    var dec_buf: [128]u8 = undefined;
    var dec_len: usize = 0;
    var consumed: usize = 0;
    try std.testing.expectEqual(Error.ok, zigt_conn_decrypt(srv, &cs_buf, enc_len, &dec_buf, dec_buf.len, &dec_len, &consumed));
    try std.testing.expectEqual(enc_len, consumed);
    try std.testing.expectEqualStrings(msg, dec_buf[0..dec_len]);

    var close_len: usize = 0;
    try std.testing.expectEqual(Error.ok, zigt_conn_close(srv, &sc_buf, sc_buf.len, &close_len));
    try std.testing.expectEqual(Error.zero_return, zigt_conn_decrypt(cli, &sc_buf, close_len, &dec_buf, dec_buf.len, &dec_len, &consumed));

    // Verify zigt_ctx_set_ciphers with @SECLEVEL=5.
    try std.testing.expectEqual(Error.ok, zigt_ctx_set_ciphers(cli_ctx, "@SECLEVEL=5:CNSA2"));
    try std.testing.expectEqual(Error.ssl, zigt_ctx_set_ciphers(cli_ctx, "@SECLEVEL=5:ECDHE-RSA-AES128-SHA"));
}
