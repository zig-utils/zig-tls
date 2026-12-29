const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;

comptime {
    if (@import("crypto/bedrock_c_enabled.zig").enabled) {
        _ = @import("crypto/p256_bedrock_exports.zig");
    }
}

pub const max_ciphertext_record_len = @import("cipher.zig").max_ciphertext_record_len;

/// Buffer of this size will fit any tls ciphertext record sent by other side.
/// To decrytp we need full record, smalled buffer will not work in general
/// case. Bigger can be used for performance reason.
pub const input_buffer_len = max_ciphertext_record_len; // 16645 bytes

/// Needed output buffer during handshake is the size of the tls hello message,
/// which is (when client authentication is not used) ~1600 bytes. After
/// handshake it limits how big tls record can be produced. This suggested value
/// can hold max ciphertext record produced with this implementation.
pub const output_buffer_len = @import("cipher.zig").max_encrypted_record_len; // 16469 bytes

pub const Connection = @import("connection.zig").Connection;

/// Connections that do no input or output of their own: ciphertext goes in and
/// comes out of memory, so an event loop can drive any number of them. With
/// contexts (keys, authorities, SNI, tickets) that they share.
pub const session = @import("session.zig");

/// P-256 ECDSA (CertificateVerify hot path, bench micro-benchmarks).
pub const ecdsa_p256 = @import("crypto/ecdsa_p256.zig");

/// Low-level RSA primitives (PKCS#1 v1.5 / PSS sign+verify, public/private key
/// parsing incl. SPKI). Exposed so consumers can do RSA outside the TLS
/// handshake — e.g. DKIM signing/verification.
pub const rsa = @import("rsa/rsa.zig");

const handshake = struct {
    const Client = @import("handshake_client.zig").Handshake;
    const Server = @import("handshake_server.zig").Handshake;
};

/// Upgrades existing stream to the tls connection by the client tls handshake.
pub inline fn clientFromStream(stream: anytype, opt: config.Client) !Connection {
    const input, const output = streamToRaderWriter(stream);
    return try client(input, output, opt);
}

pub fn client(input: *Io.Reader, output: *Io.Writer, opt: config.Client) !Connection {
    assert(input.buffer.len >= input_buffer_len);
    assert(output.buffer.len >= 2048); // client hello requires: 1572 + opt.host.len

    var hc: handshake.Client = .{ .input = input, .output = output };
    const cipher, const session_resumption_secret_idx = try hc.handshake(opt);
    return .{
        .cipher = cipher,
        .input = input,
        .output = output,
        .session_resumption_secret_idx = session_resumption_secret_idx,
        .session_resumption = opt.session_resumption,
    };
}

/// Upgrades existing stream to the tls connection by the server side tls handshake.
pub inline fn serverFromStream(stream: anytype, opt: config.Server) !Connection {
    const input, const output = streamToRaderWriter(stream);
    return try server(input, output, opt);
}

pub fn server(input: *Io.Reader, output: *Io.Writer, opt: config.Server) !Connection {
    var hs: handshake.Server = .{ .input = input, .output = output };
    const cipher = try hs.handshake(opt);
    return .{
        .cipher = cipher,
        .input = input,
        .output = output,
    };
}

/// With default buffer sizes
inline fn streamToRaderWriter(stream: anytype) struct { *Io.Reader, *Io.Writer } {
    var input_buf: [input_buffer_len]u8 = undefined;
    var output_buf: [output_buffer_len]u8 = undefined;
    var reader = stream.reader(&input_buf);
    var writer = stream.writer(&output_buf);
    const input = if (@hasField(@TypeOf(reader), "interface")) &reader.interface else reader.interface();
    const output = &writer.interface;
    return .{ input, output };
}

pub const Cipher = @import("cipher.zig").Cipher;
pub const Record = @import("record.zig").Record;
pub const record_header_len = @import("record.zig").header_len;
pub const config = struct {
    pub const proto = @import("protocol.zig");
    const common = @import("handshake_common.zig");

    pub const CipherSuite = @import("cipher.zig").CipherSuite;
    pub const PrivateKey = @import("PrivateKey.zig");
    pub const NamedGroup = proto.NamedGroup;
    pub const Version = proto.Version;
    pub const ContentType = proto.ContentType;
    pub const Record = @import("record.zig").Record;
    pub const cert = common.cert;
    pub const CertKeyPair = common.CertKeyPair;
    pub const W7Table = @import("crypto/ecdsa_p256.zig").W7Table;

    pub const cipher_suites = @import("cipher.zig").cipher_suites;
    pub const named_groups = common.named_groups;
    pub const key_log = @import("key_log.zig");

    pub const Client = @import("handshake_client.zig").Options;
    pub const Server = @import("handshake_server.zig").Options;
    pub const alpn = @import("alpn.zig");
    pub const cipher_names = @import("cipher_names.zig");
    pub const session_ticket = @import("session_ticket.zig");
};

pub const alpn = @import("alpn.zig");
pub const cipher_names = @import("cipher_names.zig");
pub const session_ticket = @import("session_ticket.zig");
pub const embed = @import("embed.zig");
pub const ktls_linux = @import("ktls_linux.zig");

/// Non-blocking client/server handshake and connection. Handshake produces
/// cipher used in connection to encrypt data for sending and decrypt received
/// data.
pub const nonblock = struct {
    pub const Client = @import("handshake_client.zig").NonBlock;
    pub const Server = @import("handshake_server.zig").NonBlock;
    pub const Connection = @import("connection.zig").NonBlock;
};

pub const Ktls = @import("Ktls.zig");
pub const aes_gcm_cached = @import("aes_gcm_cached.zig");
pub const tls_hkdf = @import("tls_hkdf.zig");
pub const x25519_base = @import("crypto/x25519_base.zig");

/// libFuzzer / audit hooks for untrusted handshake bytes (no panics).
pub const fuzz = struct {
    pub const parseClientHello = @import("handshake_server.zig").Handshake.fuzzReadClientHello;
    pub const parseServerHello = @import("handshake_client.zig").Handshake.fuzzParseServerHello;
};

fn pumpNonblockHandshake(cli: *nonblock.Client, srv: *nonblock.Server) !void {
    var cs_buf: [max_ciphertext_record_len]u8 = undefined;
    var sc_buf: [max_ciphertext_record_len]u8 = undefined;

    var cr = try cli.run(&.{}, &cs_buf);
    var sr = try srv.run(cr.send, &sc_buf);
    while (!cli.done()) {
        cr = try cli.run(sr.send, &cs_buf);
        sr = try srv.run(cr.send, &sc_buf);
    }
}

test "0-RTT early data server decrypt" {
    const testing = @import("std").testing;
    const allocator = testing.allocator;
    const SessionResumption = @import("handshake_client.zig").Options.SessionResumption;

    const groups = &[_]config.NamedGroup{.x25519};
    const ciphers = &[_]config.CipherSuite{.AES_128_GCM_SHA256};
    const keys = session_ticket.TicketKeys.random();

    var master_secret: [48]u8 = @splat(0xCD);
    const state: session_ticket.SessionState = .{
        .tls_version = .tls_1_3,
        .cipher_suite = .AES_128_GCM_SHA256,
        .named_group = .x25519,
        .master_secret = master_secret,
        .session_timeout_secs = 3600,
    };
    var mgr = session_ticket.Manager.init(keys);
    const issued = try mgr.issueTicket(allocator, state);
    defer allocator.free(issued.identity);

    var resumption = SessionResumption.init(allocator);
    defer resumption.deinit();
    const secret_idx = try resumption.appendSecret(.sha256, master_secret[0..32]);
    var ticket_buf: [4096]u8 = undefined;
    const ticket_msg = try session_ticket.makeNewSessionTicket(
        &ticket_buf,
        issued.lifetime,
        issued.age_add,
        issued.nonce,
        issued.identity,
    );
    try resumption.pushTicket(ticket_msg, secret_idx);

    const server_opt = config.Server{
        .auth = null,
        .cipher_suites = ciphers,
        .named_groups = groups,
        .session_tickets = .{ .keys = keys },
        .send_hello_retry_for_preferred_group = false,
        .max_early_data_size = 16384,
        .min_version = .tls_1_3,
        .max_version = .tls_1_3,
    };
    const early_payload = "early-secret-payload";
    const client_opt = config.Client{
        .host = "localhost",
        .root_ca = .empty,
        .insecure_skip_verify = true,
        .cipher_suites = ciphers,
        .named_groups = groups,
        .session_resumption = &resumption,
        .early_data = early_payload,
        .min_version = .tls_1_3,
        .max_version = .tls_1_3,
    };

    var cs_buf: [max_ciphertext_record_len]u8 = undefined;
    var sc_buf: [max_ciphertext_record_len]u8 = undefined;
    var cli = nonblock.Client.init(client_opt);
    var srv = nonblock.Server.init(server_opt);

    const cr = try cli.run(&.{}, &cs_buf);
    const sr = try srv.run(cr.send, &sc_buf);
    try testing.expect(srv.inner.accept_early_data);
    try testing.expect(srv.inner.psk_resumed);
    try testing.expectEqualStrings(early_payload, srv.earlyData());

    var cli_res = cr;
    var srv_res = sr;
    while (!cli.done()) {
        cli_res = try cli.run(srv_res.send, &cs_buf);
        srv_res = try srv.run(cli_res.send, &sc_buf);
    }
    try testing.expect(cli.done());
    try testing.expect(srv.done());
}

test "TLS 1.2 picks a suite the server's key can sign, not the client's first" {
    // A TLS 1.2 client listing ECDHE_RSA ahead of ECDHE_ECDSA (BoringSSL's
    // default order does) used to be handed ECDHE_RSA by a server holding an
    // ECDSA key, and rejected the handshake as WRONG_CERTIFICATE_TYPE.
    const testing = @import("std").testing;
    const allocator = testing.allocator;
    const cert_pem =
        \\-----BEGIN CERTIFICATE-----
        \\MIIBfDCCASOgAwIBAgIUQLqOnCo7H/bJUF1Szr+llCjaUDQwCgYIKoZIzj0EAwIw
        \\FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDYwODE2NDI0NVoXDTM2MDYwNTE2
        \\NDI0NVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
        \\AQcDQgAEn33K13S5Q8LcxDFMdsmKOFszNXyW7wOyxZfvDxbpa0k5uuzT9ex4G20Q
        \\q0dJ3jaRBz8MMglQClooPnY3Z3iNJKNTMFEwHQYDVR0OBBYEFKCBVZdchts7bXZB
        \\ZWuL8eNAdz/YMB8GA1UdIwQYMBaAFKCBVZdchts7bXZBZWuL8eNAdz/YMA8GA1Ud
        \\EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgcbi5sqviAW6/cB5IceGx2aBG
        \\mURelDq3gDVCXdGXhuoCIHgffOqfX89M1r8Hax8HY7MACM+wnevA7UDIurNdCUUU
        \\-----END CERTIFICATE-----
    ;
    const key_pem =
        \\-----BEGIN EC PRIVATE KEY-----
        \\MHcCAQEEIKpmzT0Wdz4OucLI2ZaHsBjBsSLW4rqsmjMoDhmegFKdoAoGCCqGSM49
        \\AwEHoUQDQgAEn33K13S5Q8LcxDFMdsmKOFszNXyW7wOyxZfvDxbpa0k5uuzT9ex4
        \\G20Qq0dJ3jaRBz8MMglQClooPnY3Z3iNJA==
        \\-----END EC PRIVATE KEY-----
    ;
    var cert_key = try config.CertKeyPair.fromPem(allocator, cert_pem, key_pem);
    defer cert_key.deinit(allocator);

    const server_opt = config.Server{
        .auth = &cert_key,
        .min_version = .tls_1_2,
        .max_version = .tls_1_2,
    };
    { // RSA listed first: the server takes the ECDSA suite after it.
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .cipher_suites = &[_]config.CipherSuite{
                .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            },
            .min_version = .tls_1_2,
            .max_version = .tls_1_2,
        });
        var srv = nonblock.Server.init(server_opt);
        try pumpNonblockHandshake(&cli, &srv);
        try testing.expect(srv.done());
        try testing.expectEqual(config.CipherSuite.ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, srv.inner.cipher_suite);
    }
    { // Only RSA suites: refuse in the handshake rather than sign wrongly.
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .cipher_suites = &[_]config.CipherSuite{.ECDHE_RSA_WITH_AES_128_GCM_SHA256},
            .min_version = .tls_1_2,
            .max_version = .tls_1_2,
        });
        var srv = nonblock.Server.init(server_opt);
        try testing.expectError(error.TlsNoSupportedCiphers, pumpNonblockHandshake(&cli, &srv));
    }
}

test "interop: TLS 1.3 cert handshake with OCSP staple" {
    const testing = @import("std").testing;
    const allocator = testing.allocator;
    const ocsp = [_]u8{ 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00 };
    const cert_pem =
        \\-----BEGIN CERTIFICATE-----
        \\MIIBfDCCASOgAwIBAgIUQLqOnCo7H/bJUF1Szr+llCjaUDQwCgYIKoZIzj0EAwIw
        \\FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDYwODE2NDI0NVoXDTM2MDYwNTE2
        \\NDI0NVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
        \\AQcDQgAEn33K13S5Q8LcxDFMdsmKOFszNXyW7wOyxZfvDxbpa0k5uuzT9ex4G20Q
        \\q0dJ3jaRBz8MMglQClooPnY3Z3iNJKNTMFEwHQYDVR0OBBYEFKCBVZdchts7bXZB
        \\ZWuL8eNAdz/YMB8GA1UdIwQYMBaAFKCBVZdchts7bXZBZWuL8eNAdz/YMA8GA1Ud
        \\EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgcbi5sqviAW6/cB5IceGx2aBG
        \\mURelDq3gDVCXdGXhuoCIHgffOqfX89M1r8Hax8HY7MACM+wnevA7UDIurNdCUUU
        \\-----END CERTIFICATE-----
    ;
    const key_pem =
        \\-----BEGIN EC PRIVATE KEY-----
        \\MHcCAQEEIKpmzT0Wdz4OucLI2ZaHsBjBsSLW4rqsmjMoDhmegFKdoAoGCCqGSM49
        \\AwEHoUQDQgAEn33K13S5Q8LcxDFMdsmKOFszNXyW7wOyxZfvDxbpa0k5uuzT9ex4
        \\G20Qq0dJ3jaRBz8MMglQClooPnY3Z3iNJA==
        \\-----END EC PRIVATE KEY-----
    ;
    var cert_key = try config.CertKeyPair.fromPem(allocator, cert_pem, key_pem);
    defer cert_key.deinit(allocator);

    const groups = &[_]config.NamedGroup{.x25519};
    const ciphers = &[_]config.CipherSuite{.AES_128_GCM_SHA256};
    const server_opt = config.Server{
        .auth = &cert_key,
        .cipher_suites = ciphers,
        .named_groups = groups,
        .ocsp_response = &ocsp,
        .send_hello_retry_for_preferred_group = false,
        .min_version = .tls_1_3,
        .max_version = .tls_1_3,
    };
    const client_opt = config.Client{
        .host = "localhost",
        .root_ca = .empty,
        .insecure_skip_verify = true,
        .cipher_suites = ciphers,
        .named_groups = groups,
        .request_ocsp = true,
        .server_ecdsa_p256_w7_table = cert_key.ecdsa_p256_w7_table,
        .table_allocator = allocator,
        .min_version = .tls_1_3,
        .max_version = .tls_1_3,
    };

    var cli = nonblock.Client.init(client_opt);
    var srv = nonblock.Server.init(server_opt);
    try pumpNonblockHandshake(&cli, &srv);
    try testing.expect(cli.done());
    try testing.expect(srv.done());
    try testing.expect(cli.cipher() != null);
}

test "interop: TLS 1.3 post-quantum X25519MLKEM768 handshake and traffic" {
    const testing = @import("std").testing;
    var cs_buf: [max_ciphertext_record_len]u8 = undefined;
    var sc_buf: [max_ciphertext_record_len]u8 = undefined;

    // 1. Server with enable_post_quantum = true prefers X25519MLKEM768 over classical x25519.
    {
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
        });
        var srv = nonblock.Server.init(.{
            .auth = null,
            .enable_post_quantum = true,
            .send_hello_retry_for_preferred_group = false,
        });
        try pumpNonblockHandshake(&cli, &srv);
        try testing.expect(cli.done());
        try testing.expect(srv.done());
        try testing.expectEqual(config.NamedGroup.x25519_ml_kem768, srv.inner.named_group);
        try testing.expectEqual(config.NamedGroup.x25519_ml_kem768, cli.inner.named_group.?);

        var c_conn = nonblock.Connection.init(cli.cipher().?);
        var s_conn = nonblock.Connection.init(srv.cipher().?);
        const msg = "post-quantum TLS 1.3 X25519MLKEM768 payload";
        const enc = try c_conn.encrypt(msg, &cs_buf);
        const dec = try s_conn.decrypt(enc.ciphertext, &sc_buf);
        try testing.expectEqualStrings(msg, dec.cleartext);
    }

    // 2. Solo .x25519_ml_kem768 group (without separate .x25519) still initializes X25519 keys cleanly.
    {
        const pq_only = &[_]config.NamedGroup{.x25519_ml_kem768};
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .named_groups = pq_only,
            .cipher_suites = &[_]config.CipherSuite{.AES_256_GCM_SHA384},
        });
        var srv = nonblock.Server.init(.{
            .auth = null,
            .named_groups = pq_only,
            .cipher_suites = &[_]config.CipherSuite{.AES_256_GCM_SHA384},
            .send_hello_retry_for_preferred_group = false,
        });
        try pumpNonblockHandshake(&cli, &srv);
        try testing.expect(cli.done());
        try testing.expect(srv.done());
        try testing.expectEqual(config.NamedGroup.x25519_ml_kem768, srv.inner.named_group);

        var c_conn = nonblock.Connection.init(cli.cipher().?);
        var s_conn = nonblock.Connection.init(srv.cipher().?);
        const msg = "CNSA-style AES-256-GCM over X25519MLKEM768";
        const enc = try s_conn.encrypt(msg, &sc_buf);
        const dec = try c_conn.decrypt(enc.ciphertext, &cs_buf);
        try testing.expectEqualStrings(msg, dec.cleartext);
    }

    // 3. SecP256r1MLKEM768 hybrid handshake + traffic.
    {
        const p256_pq = &[_]config.NamedGroup{.secp256r1_ml_kem768};
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .named_groups = p256_pq,
            .cipher_suites = config.cipher_suites.tls13,
        });
        var srv = nonblock.Server.init(.{
            .auth = null,
            .enable_post_quantum = true,
            .send_hello_retry_for_preferred_group = false,
        });
        try pumpNonblockHandshake(&cli, &srv);
        try testing.expect(cli.done());
        try testing.expect(srv.done());
        try testing.expectEqual(config.NamedGroup.secp256r1_ml_kem768, srv.inner.named_group);

        var c_conn = nonblock.Connection.init(cli.cipher().?);
        var s_conn = nonblock.Connection.init(srv.cipher().?);
        const msg = "SecP256r1MLKEM768 hybrid TLS 1.3";
        const enc = try c_conn.encrypt(msg, &cs_buf);
        const dec = try s_conn.decrypt(enc.ciphertext, &sc_buf);
        try testing.expectEqualStrings(msg, dec.cleartext);
    }

    // 4. NSA CNSA 2.0 profile: SecP384r1MLKEM1024 + AES_256_GCM_SHA384.
    {
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .named_groups = config.named_groups.cnsa2,
            .cipher_suites = config.cipher_suites.cnsa2,
        });
        var srv = nonblock.Server.init(.{
            .auth = null,
            .named_groups = config.named_groups.cnsa2,
            .cipher_suites = config.cipher_suites.cnsa2,
            .send_hello_retry_for_preferred_group = false,
        });
        try pumpNonblockHandshake(&cli, &srv);
        try testing.expect(cli.done());
        try testing.expect(srv.done());
        try testing.expectEqual(config.NamedGroup.secp384r1_ml_kem1024, srv.inner.named_group);
        try testing.expectEqual(config.CipherSuite.AES_256_GCM_SHA384, srv.inner.cipher_suite);

        var c_conn = nonblock.Connection.init(cli.cipher().?);
        var s_conn = nonblock.Connection.init(srv.cipher().?);
        const msg = "CNSA 2.0 SecP384r1MLKEM1024 + AES-256-GCM-SHA384";
        const enc = try c_conn.encrypt(msg, &cs_buf);
        const dec = try s_conn.decrypt(enc.ciphertext, &sc_buf);
        try testing.expectEqualStrings(msg, dec.cleartext);
    }

    // 5. Full post_quantum preset offering all 3 hybrid groups simultaneously
    // verifies per-group key_share buffers do not alias or overwrite each other.
    {
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .named_groups = config.named_groups.post_quantum,
            .cipher_suites = config.cipher_suites.tls13,
        });
        var srv = nonblock.Server.init(.{
            .auth = null,
            .named_groups = &[_]config.NamedGroup{.secp384r1_ml_kem1024},
            .send_hello_retry_for_preferred_group = false,
        });
        try pumpNonblockHandshake(&cli, &srv);
        try testing.expect(cli.done());
        try testing.expect(srv.done());
        try testing.expectEqual(config.NamedGroup.secp384r1_ml_kem1024, srv.inner.named_group);

        var c_conn = nonblock.Connection.init(cli.cipher().?);
        var s_conn = nonblock.Connection.init(srv.cipher().?);
        const msg = "Multi-hybrid ClientHello selecting SecP384r1MLKEM1024";
        const enc = try s_conn.encrypt(msg, &sc_buf);
        const dec = try c_conn.decrypt(enc.ciphertext, &cs_buf);
        try testing.expectEqualStrings(msg, dec.cleartext);
    }
}

test "min_version/max_version enforcement and RFC 8446 downgrade protection" {
    const testing = @import("std").testing;
    const common = @import("handshake_common.zig");

    var sc_buf: [max_ciphertext_record_len]u8 = undefined;
    var cs_buf: [max_ciphertext_record_len]u8 = undefined;

    // 1. Server with min_version = .tls_1_3 rejects a TLS 1.2-only client.
    {
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .max_version = .tls_1_2,
        });
        var srv = nonblock.Server.init(.{
            .auth = null,
            .min_version = .tls_1_3,
            .max_version = .tls_1_3,
        });
        const cr = try cli.run(&.{}, &cs_buf);
        try testing.expectError(error.TlsProtocolVersion, srv.run(cr.send, &sc_buf));
    }

    // 2. Server with max_version = .tls_1_2 rejects a TLS 1.3-only client.
    {
        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .min_version = .tls_1_3,
            .max_version = .tls_1_3,
        });
        var srv = nonblock.Server.init(.{
            .auth = null,
            .min_version = .tls_1_2,
            .max_version = .tls_1_2,
        });
        const cr = try cli.run(&.{}, &cs_buf);
        try testing.expectError(error.TlsProtocolVersion, srv.run(cr.send, &sc_buf));
    }

    // 3. TLS 1.3-capable server negotiating TLS 1.2 sets RFC 8446 §4.1.3 DOWNGRD\x01
    // sentinel; a TLS 1.3-capable client detects the downgrade and aborts.
    {
        // Step A: Legitimate TLS 1.2-only client triggers server's TLS 1.2 path,
        // and server stamps DOWNGRD\x01 because server supports TLS 1.3.
        var cli12 = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .max_version = .tls_1_2,
        });
        var srv13 = nonblock.Server.init(.{
            .auth = null,
            .min_version = .tls_1_2,
            .max_version = .tls_1_3,
        });
        const cr12 = try cli12.run(&.{}, &cs_buf);
        const sr12 = try srv13.run(cr12.send, &sc_buf);
        try testing.expectEqual(config.Version.tls_1_2, srv13.inner.tls_version);
        try testing.expectEqualSlices(u8, &common.downgrade_tls12_sentinel, srv13.inner.server_random[24..32]);

        // Step B: Feed that downgraded ServerHello to a TLS 1.3-capable client
        // (simulating a MITM that stripped TLS 1.3 from ClientHello).
        var cli13 = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = .empty,
            .insecure_skip_verify = true,
            .min_version = .tls_1_2,
            .max_version = .tls_1_3,
        });
        _ = try cli13.run(&.{}, &cs_buf);
        try testing.expectError(error.TlsIllegalParameter, cli13.run(sr12.send, &cs_buf));
    }
}

test "TLS 1.3 with P-384 and Ed25519 certificates + X25519MLKEM768 + AES-256-GCM" {
    const testing = @import("std").testing;
    const allocator = testing.allocator;

    var sc_buf: [max_ciphertext_record_len]u8 = undefined;
    var cs_buf: [max_ciphertext_record_len]u8 = undefined;

    // 1. P-384 certificate + X25519MLKEM768 + AES_256_GCM_SHA384 (NSA interim P-384 + PQ key exchange)
    {
        const p384_cert_pem =
            \\-----BEGIN CERTIFICATE-----
            \\MIIBzzCCAVagAwIBAgIUZPL5nFeYL9KzUGcotCJIESOowSEwCgYIKoZIzj0EAwMw
            \\FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwNjE2NTUyMloXDTQ2MTIwMTE2
            \\NTUyMlowFDESMBAGA1UEAwwJbG9jYWxob3N0MHYwEAYHKoZIzj0CAQYFK4EEACID
            \\YgAEQYskIn9SZszt0AHENGvXQyal/V/nEG02VsmIc5SvoT9ZQ6ufQcgijXK8Z6FO
            \\CFeGndv/uHPdh7qebp0jRL1AfTC+TmjncwqbD8cusFC9/eBKrlXblEiwDfVA7DHl
            \\+7Ylo2kwZzAdBgNVHQ4EFgQUHx82us0c3hNNLdWSZDmwV/8osKIwHwYDVR0jBBgw
            \\FoAUHx82us0c3hNNLdWSZDmwV/8osKIwDwYDVR0TAQH/BAUwAwEB/zAUBgNVHREE
            \\DTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwMDZwAwZAIwZ0Yh6NHSLTat+hCA1g6V
            \\LqjsE7YL9EFF+PW6F0gzJGNcWXwDPWE7825E9cNQ8Og7AjBWoxkd7WdUuuGRL4qd
            \\1mMriMXO6IL+1z/WSA5Du1HbGVj1AtKjprTlg/nkeZmE1KA=
            \\-----END CERTIFICATE-----
        ;
        const p384_key_pem =
            \\-----BEGIN EC PRIVATE KEY-----
            \\MIGkAgEBBDBWPsZikGxOkqzn6ednV4TZCFMpZIsRWGkI8ZqSwNj+VLbuSe52fayb
            \\H19eVY3FaxygBwYFK4EEACKhZANiAARBiyQif1JmzO3QAcQ0a9dDJqX9X+cQbTZW
            \\yYhzlK+hP1lDq59ByCKNcrxnoU4IV4ad2/+4c92Hup5unSNEvUB9ML5OaOdzCpsP
            \\xy6wUL394EquVduUSLAN9UDsMeX7tiU=
            \\-----END EC PRIVATE KEY-----
        ;
        var auth = try config.CertKeyPair.fromPem(allocator, p384_cert_pem, p384_key_pem);
        defer auth.deinit(allocator);

        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = auth.bundle,
            .named_groups = config.named_groups.post_quantum,
            .cipher_suites = config.cipher_suites.cnsa2,
            .min_version = .tls_1_3,
        });
        var srv = nonblock.Server.init(.{
            .auth = &auth,
            .enable_post_quantum = true,
            .cipher_suites = config.cipher_suites.cnsa2,
            .min_version = .tls_1_3,
            .send_hello_retry_for_preferred_group = false,
        });
        try pumpNonblockHandshake(&cli, &srv);
        try testing.expect(cli.done());
        try testing.expect(srv.done());
        try testing.expectEqual(config.NamedGroup.x25519_ml_kem768, srv.inner.named_group);
        try testing.expectEqual(config.CipherSuite.AES_256_GCM_SHA384, srv.inner.cipher_suite);

        var c_conn = nonblock.Connection.init(cli.cipher().?);
        var s_conn = nonblock.Connection.init(srv.cipher().?);
        const msg = "P-384 + X25519MLKEM768 + AES-256-GCM-SHA384";
        const enc = try c_conn.encrypt(msg, &cs_buf);
        const dec = try s_conn.decrypt(enc.ciphertext, &sc_buf);
        try testing.expectEqualStrings(msg, dec.cleartext);
    }

    // 2. Ed25519 certificate + X25519MLKEM768 + TLS 1.3
    {
        const ed_cert_pem =
            \\-----BEGIN CERTIFICATE-----
            \\MIIBUzCCAQWgAwIBAgIUZr+xRnFWdGc+oSUvydhqEtWsmsUwBQYDK2VwMBQxEjAQ
            \\BgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEyMDYxNjU1MjJaFw00NjEyMDExNjU1MjJa
            \\MBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAqMAUGAytlcAMhAJCOGnAKBCbHSEajesQH
            \\EUu3NwVdNRK9EpAOZmfJHVZLo2kwZzAdBgNVHQ4EFgQUkJyp2OpyavEXu0nMqvqp
            \\dYkpO7kwHwYDVR0jBBgwFoAUkJyp2OpyavEXu0nMqvqpdYkpO7kwDwYDVR0TAQH/
            \\BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhvc3QwBQYDK2VwA0EAtvGZRsSuHOui
            \\Kurt8mgK/UPr9nfsGQXALqy52/ZVBUVGr+4bw/Ltzqz/S3CanC+dDoFpOR8AxqYK
            \\o6UIp2dmCA==
            \\-----END CERTIFICATE-----
        ;
        const ed_key_pem =
            \\-----BEGIN PRIVATE KEY-----
            \\MC4CAQAwBQYDK2VwBCIEID+AkGxebtZrGEAj4UkSnhPaOavvKpsNQmjifYFz4CbY
            \\-----END PRIVATE KEY-----
        ;
        var auth = try config.CertKeyPair.fromPem(allocator, ed_cert_pem, ed_key_pem);
        defer auth.deinit(allocator);

        var cli = nonblock.Client.init(.{
            .host = "localhost",
            .root_ca = auth.bundle,
            .named_groups = config.named_groups.post_quantum,
            .cipher_suites = config.cipher_suites.tls13,
            .min_version = .tls_1_3,
        });
        var srv = nonblock.Server.init(.{
            .auth = &auth,
            .enable_post_quantum = true,
            .min_version = .tls_1_3,
            .send_hello_retry_for_preferred_group = false,
        });
        try pumpNonblockHandshake(&cli, &srv);
        try testing.expect(cli.done());
        try testing.expect(srv.done());
        try testing.expectEqual(config.NamedGroup.x25519_ml_kem768, srv.inner.named_group);

        var c_conn = nonblock.Connection.init(cli.cipher().?);
        var s_conn = nonblock.Connection.init(srv.cipher().?);
        const msg = "Ed25519 + X25519MLKEM768";
        const enc = try s_conn.encrypt(msg, &sc_buf);
        const dec = try c_conn.decrypt(enc.ciphertext, &cs_buf);
        try testing.expectEqualStrings(msg, dec.cleartext);
    }
}

test "NonBlock TLS 1.3 ALPN negotiation follows RFC 7301 and preserves protocol slice" {
    const testing = @import("std").testing;
    const cli_alpn = [_]alpn.Protocol{ "h2", "http/1.1" };
    const srv_alpn = [_]alpn.Protocol{ "http/1.1", "h2" };

    var cli = nonblock.Client.init(.{
        .host = "localhost",
        .root_ca = .empty,
        .insecure_skip_verify = true,
        .alpn_protocols = &cli_alpn,
        .named_groups = config.named_groups.post_quantum,
    });
    var srv = nonblock.Server.init(.{
        .auth = null,
        .alpn_protocols = &srv_alpn,
        .enable_post_quantum = true,
        .send_hello_retry_for_preferred_group = false,
    });
    try pumpNonblockHandshake(&cli, &srv);
    try testing.expect(cli.done());
    try testing.expect(srv.done());
    try testing.expectEqualStrings("h2", cli.selectedAlpn().?);
    try testing.expectEqualStrings("h2", srv.selectedAlpn().?);
}

test "PQ server with send_hello_retry_for_preferred_group does not HRR classical-only client" {
    const testing = @import("std").testing;
    // Classical-only client talking to PQ-enabled server (with default HRR enabled)
    // must fall back cleanly to x25519 without receiving an impossible HRR for X25519MLKEM768.
    var cli = nonblock.Client.init(.{
        .host = "localhost",
        .root_ca = .empty,
        .insecure_skip_verify = true,
        .named_groups = config.named_groups.classical,
        .cipher_suites = config.cipher_suites.tls13,
    });
    var srv = nonblock.Server.init(.{
        .auth = null,
        .enable_post_quantum = true,
        .send_hello_retry_for_preferred_group = true,
    });
    try pumpNonblockHandshake(&cli, &srv);
    try testing.expect(cli.done());
    try testing.expect(srv.done());
    try testing.expectEqual(config.NamedGroup.x25519, srv.inner.named_group);
    try testing.expect(!srv.inner.hello_retry_sent);
}

test "RFC 8446 message_hash transcript replacement matches spec vector" {
    const testing = @import("std").testing;
    const Transcript = @import("transcript.zig").Transcript;
    const Sha256 = std.crypto.hash.sha2.Sha256;

    const ch1 = "synthetic-client-hello-1";
    const hrr = "synthetic-hello-retry-request";

    var t: Transcript = .{};
    t.update(ch1);
    t.replaceWithMessageHash();
    t.update(hrr);

    // Expected: SHA256( 0xfe || 0x00 0x00 0x20 || SHA256(ch1) || hrr )
    var ch1_digest: [32]u8 = undefined;
    Sha256.hash(ch1, &ch1_digest, .{});
    var expected_h = Sha256.init(.{});
    expected_h.update(&[_]u8{ 0xfe, 0x00, 0x00, 0x20 });
    expected_h.update(&ch1_digest);
    expected_h.update(hrr);
    const expected = expected_h.finalResult();

    try testing.expectEqualSlices(u8, &expected, t.peek());
}

test "nonblock handshake and connection" {
    const testing = @import("std").testing;

    // data from server to the client
    var sc_buf: [max_ciphertext_record_len]u8 = undefined;
    // data from client to the server
    var cs_buf: [max_ciphertext_record_len]u8 = undefined;

    // client/server handshake produces ciphers
    const cli_cipher, const srv_cipher = brk: {
        var cli = nonblock.Client.init(.{
            .root_ca = .empty,
            .host = &.{},
            .insecure_skip_verify = true,
        });
        var srv = nonblock.Server.init(.{ .auth = null });

        // client flight1; client hello is in buf1
        var cr = try cli.run(&sc_buf, &cs_buf);
        try testing.expectEqual(0, cr.recv_pos);
        try testing.expect(cr.send.len > 0);
        try testing.expect(!cli.done());

        { // short read, partial buffer received
            for (0..cr.send_pos) |i| {
                const sr = try srv.run(cs_buf[0..i], &sc_buf);
                try testing.expectEqual(0, sr.recv_pos);
                try testing.expectEqual(0, sr.send_pos);
            }
        }

        // server flight 1; server parses client hello from buf2 and writes server hello into buf1
        var sr = try srv.run(&cs_buf, &sc_buf);
        try testing.expectEqual(sr.recv_pos, cr.send_pos);
        try testing.expect(sr.send.len > 0);
        try testing.expect(!srv.done());

        { // short read, partial buffer received
            for (0..sr.send_pos) |i| {
                cr = try cli.run(sc_buf[0..i], &cs_buf);
                try testing.expectEqual(0, cr.recv_pos);
                try testing.expectEqual(0, cr.send_pos);
            }
        }

        // client flight 2; client parses server hello from buf1 and writes finished into buf2
        cr = try cli.run(&sc_buf, &cs_buf);
        try testing.expectEqual(sr.send_pos, cr.recv_pos);
        try testing.expect(cr.send.len > 0);
        try testing.expect(cli.done()); // client is done
        try testing.expect(cli.cipher() != null);

        // server parses client finished
        sr = try srv.run(&cs_buf, &sc_buf);
        try testing.expectEqual(sr.recv_pos, cr.send_pos);
        try testing.expectEqual(0, sr.send.len);
        try testing.expect(srv.done()); // server is done
        try testing.expect(srv.cipher() != null);

        break :brk .{ cli.cipher().?, srv.cipher().? };
    };
    { // use ciphers in connection
        var cli = nonblock.Connection.init(cli_cipher);
        var srv = nonblock.Connection.init(srv_cipher);

        const cleartext = "Lorem ipsum dolor sit amet";
        { // client to server
            const e = try cli.encrypt(cleartext, &cs_buf);
            try testing.expectEqual(cleartext.len, e.cleartext_pos);
            try testing.expect(e.ciphertext.len > cleartext.len);
            try testing.expect(e.unused_cleartext.len == 0);

            const d = try srv.decrypt(e.ciphertext, &sc_buf);
            try testing.expectEqualSlices(u8, cleartext, d.cleartext);
            try testing.expectEqual(e.ciphertext.len, d.ciphertext_pos);
            try testing.expectEqual(0, d.unused_ciphertext.len);
        }
        { // server to client
            const e = try srv.encrypt(cleartext, &sc_buf);
            const d = try cli.decrypt(e.ciphertext, &cs_buf);
            try testing.expectEqualSlices(u8, cleartext, d.cleartext);
        }
        { // server sends close
            const close_buf = try srv.close(&sc_buf);
            const d = try cli.decrypt(close_buf, &cs_buf);
            try testing.expectEqual(close_buf.len, d.ciphertext_pos);
            try testing.expectEqual(0, d.unused_ciphertext.len);
            try testing.expect(d.closed);
        }
    }
}

test {
    _ = @import("handshake_common.zig");
    _ = @import("handshake_server.zig");
    _ = @import("handshake_client.zig");

    _ = @import("connection.zig");
    _ = @import("cipher.zig");
    _ = @import("record.zig");
    _ = @import("transcript.zig");
    _ = @import("PrivateKey.zig");
    _ = @import("alpn.zig");
    _ = @import("cipher_names.zig");
    _ = @import("session_ticket.zig");
    _ = @import("ktls_linux.zig");
    _ = @import("ffdhe.zig");
    _ = @import("aes_gcm_cached.zig");
    _ = @import("tls_hkdf.zig");
    _ = @import("crypto/x25519_base.zig");
    _ = @import("crypto/ecdsa_p256.zig");
    _ = @import("rsa/rsa.zig");
    _ = @import("session.zig");
    _ = @import("rsa/der.zig");
    _ = @import("cbc/main.zig");
    _ = @import("ocsp.zig");
    _ = @import("random.zig");
    _ = @import("embed.zig");
}
