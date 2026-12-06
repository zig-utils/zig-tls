const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const crypto = std.crypto;
const mem = std.mem;
const posix = std.posix;
const Io = std.Io;
const Certificate = crypto.Certificate;

// Helper function for Zig 0.16 compatibility
fn getMilliTimestamp() i64 {
    var ts: std.c.timespec = undefined;
    if (std.c.clock_gettime(.REALTIME, &ts) != 0) return 0;
    return ts.sec * 1000 + @divFloor(ts.nsec, std.time.ns_per_ms);
}

const rng = @import("random.zig");
const Cipher = @import("cipher.zig").Cipher;
const CipherSuite = @import("cipher.zig").CipherSuite;
const cipher_suites = @import("cipher.zig").cipher_suites;
const max_cleartext_len = @import("cipher.zig").max_cleartext_len;
const max_ciphertext_record_len = @import("cipher.zig").max_ciphertext_record_len;
const max_certificate_msg_len = @import("cipher.zig").max_certificate_msg_len;
const max_handshake_flight_len = @import("cipher.zig").max_handshake_flight_len;

const Transcript = @import("transcript.zig").Transcript;
const record = @import("record.zig");
const Record = record.Record;
const rsa = @import("rsa/rsa.zig");
const key_log = @import("key_log.zig");
const PrivateKey = @import("PrivateKey.zig");
const proto = @import("protocol.zig");

const common = @import("handshake_common.zig");
const ecdsa_p256 = @import("crypto/ecdsa_p256.zig");
const CertificateBuilder = common.CertificateBuilder;
const CertificateParser = common.CertificateParser;
const DhKeyPair = common.DhKeyPair;
const CertKeyPair = common.CertKeyPair;
const cert = common.cert;

const alpn = @import("alpn.zig");
const is_debug_mode = std.mem.eql(u8, @tagName(builtin.mode), "Debug") or std.mem.eql(u8, @tagName(builtin.mode), "debug");
const log = if (is_debug_mode) std.log.scoped(.tls) else struct {
    pub fn info(comptime _: []const u8, _: anytype) void {}
    pub fn err(comptime _: []const u8, _: anytype) void {}
    pub fn warn(comptime _: []const u8, _: anytype) void {}
    pub fn debug(comptime _: []const u8, _: anytype) void {}
};

pub const Options = struct {
    host: []const u8,
    /// Set of root certificate authorities that clients use when verifying
    /// server certificates.
    root_ca: cert.Bundle,

    /// Controls whether a client verifies the server's certificate chain and
    /// host name.
    insecure_skip_verify: bool = false,

    /// List of cipher suites to use (default: TLS 1.3 + TLS 1.2 AEAD only).
    /// For legacy TLS 1.2 CBC compatibility use `cipher_suites.tls12` or
    /// `cipher_suites.all` explicitly.
    /// To use just tls 1.3 cipher suites:
    ///   .cipher_suites = tls.CipherSuite.tls13,
    /// To select particular cipher suite:
    ///   .cipher_suites = &[_]tls.CipherSuite{tls.CipherSuite.CHACHA20_POLY1305_SHA256},
    cipher_suites: []const CipherSuite = cipher_suites.secure,

    /// List of named groups to use.
    /// To use specific named group:
    ///   .named_groups = &[_]tls.NamedGroup{.secp384r1},
    named_groups: []const proto.NamedGroup = &[_]proto.NamedGroup{
        .x25519,
        .secp256r1,
        .secp384r1,
        .x25519_ml_kem768,
    },

    /// Client authentication certificates and private key.
    auth: ?*CertKeyPair = null,

    /// If this structure is provided it will be filled with handshake attributes
    /// at the end of the handshake process.
    diagnostic: ?*Diagnostic = null,

    /// For logging current connection tls keys, so we can share them with
    /// Wireshark and analyze decrypted traffic there.
    key_log_callback: ?key_log.Callback = null,

    session_resumption: ?*SessionResumption = null,

    /// ALPN protocols to offer in ClientHello.
    alpn_protocols: []const alpn.Protocol = &.{},

    /// Optional allocator for heap-cached P-256 w7 verify tables on parsed leaf keys.
    table_allocator: ?mem.Allocator = null,

    /// Borrowed server P-256 w7 table (e.g. bench `CertKeyPair.ecdsa_p256_w7_table`).
    server_ecdsa_p256_w7_table: ?*const ecdsa_p256.W7Table = null,

    /// Minimum/maximum TLS protocol version.
    min_version: proto.Version = .tls_1_2,
    max_version: proto.Version = .tls_1_3,

    /// Request OCSP stapling (Node `requestOCSP`).
    request_ocsp: bool = false,

    /// 0-RTT early application data (requires `session_resumption` with PSK).
    early_data: ?[]const u8 = null,

    pub const Diagnostic = struct {
        tls_version: proto.Version = @fromBackingInt(@intCast(0)),
        cipher_suite_tag: CipherSuite = @fromBackingInt(@intCast(0)),
        named_group: proto.NamedGroup = @fromBackingInt(@intCast(0)),
        signature_scheme: proto.SignatureScheme = @fromBackingInt(@intCast(0)),
        client_signature_scheme: proto.SignatureScheme = @fromBackingInt(@intCast(0)),
        is_session_resumption: bool = false,
        alpn_protocol: ?alpn.Protocol = null,
        max_server_record_len: usize = 0,
        max_server_cleartext_len: usize = 0,
        max_client_record_len: usize = 0,
    };

    /// Collects and stores session resumption tickets.
    pub const SessionResumption = struct {
        const Self = @This();

        pub const Ticket = struct {
            // in seconds
            lifetime: u32,
            // in milliseconds
            created_at: i64,
            // value to add to the milliseconds age
            age_add: u32,
            // nonce and identity are pointes to the part of the payload
            nonce: []const u8, // <0..255>
            identity: []const u8, // <1..2^16-1>
            // payload is allocated and should be freed
            payload: []const u8,
            // pointer to the externaly allocated secret
            secret: []const u8,

            pub fn init(payload: []const u8, secret: []const u8) !Ticket {
                var d = record.Decoder.init(.handshake, payload);
                const handshake_type: proto.Handshake = @fromBackingInt(@intCast(try d.decode(u8)));
                if (handshake_type != proto.Handshake.new_session_ticket) return error.InvalidType;
                const length = try d.decode(u24);
                if (d.rest().len != length) return error.InvalidLength;

                return .{
                    .lifetime = try d.decode(u32),
                    .age_add = try d.decode(u32),
                    .nonce = try d.slice(try d.decode(u8)),
                    .identity = try d.slice(try d.decode(u16)),
                    .payload = payload,
                    .secret = secret,
                    .created_at = getMilliTimestamp(),
                };
            }

            /// Obfuscated age for pre shared extension in client hello message when
            /// using this ticket. Clamps clock skew so backward wall-clock jumps
            /// or stale tickets never overflow `@intCast`.
            pub fn obfuscatedAge(t: Ticket) u32 {
                const delta = getMilliTimestamp() - t.created_at;
                const clamped: i64 = @min(@max(delta, 0), std.math.maxInt(u32));
                const age: u32 = @intCast(clamped);
                return t.age_add +% age;
            }
        };

        allocator: std.mem.Allocator,
        hash_tag: CipherSuite.HashTag = .sha256,
        tickets: std.ArrayListUnmanaged(Ticket) = .empty,
        secrets: std.ArrayListUnmanaged([]const u8) = .empty,
        used_tickets: usize = 0,

        pub fn init(allocator: mem.Allocator) Self {
            return .{ .allocator = allocator };
        }

        /// Set resumption master secret (known at then end of the handshake) to
        /// be used by new session ticket's sent on that connection. Returns
        /// index of the appended secret in the secrets list. Connection should
        /// use that index in pushTicket to connect ticket and the secret.
        pub fn appendSecret(self: *Self, tag: CipherSuite.HashTag, secret: []const u8) !usize {
            if (self.secrets.items.len == 0) self.hash_tag = tag;
            if (tag != self.hash_tag) return error.InvalidHash;
            try self.secrets.ensureUnusedCapacity(self.allocator, 1);
            self.secrets.appendAssumeCapacity(try self.allocator.dupe(u8, secret));
            return self.secrets.items.len - 1;
        }

        /// When new session ticket message is recived connection should push ticket.
        pub fn pushTicket(self: *Self, data: []const u8, secret_idx: usize) !void {
            assert(self.secrets.items.len > secret_idx);
            try self.tickets.ensureUnusedCapacity(self.allocator, 1);
            const payload = try self.allocator.dupe(u8, data);
            errdefer self.allocator.free(payload);
            const ticket = try Ticket.init(payload, self.secrets.items[secret_idx]);
            self.tickets.appendAssumeCapacity(ticket);
        }

        pub fn popTicket(self: *Self) ?Ticket {
            if (self.used_tickets >= self.tickets.items.len) return null;
            defer self.used_tickets += 1;
            return self.tickets.items[self.used_tickets];
        }

        pub fn deinit(self: *Self) void {
            for (self.tickets.items) |ticket|
                self.allocator.free(ticket.payload);
            self.tickets.deinit(self.allocator);
            for (self.secrets.items) |secret|
                self.allocator.free(secret);
            self.secrets.deinit(self.allocator);
        }

        pub fn print(self: Self) !void {
            std.debug.print(
                "resumption tag: {}, tickets: {} used_tickets: {}\n",
                .{ self.hash_tag, self.tickets.items.len, self.used_tickets },
            );
            for (self.tickets.items) |ticket| {
                std.debug.print(
                    "  lifetime: {}, ticket age add: {}, nonce: {x}\n  ticket: {x}\n  secret: {x}\n\n",
                    .{ ticket.lifetime, ticket.age_add, ticket.nonce, ticket.identity, ticket.secret },
                );
            }
        }
    };
};

const ResumptionTicket = Options.SessionResumption.Ticket;

const supported_named_groups = &[_]proto.NamedGroup{
    .x25519,
    .secp256r1,
    .secp384r1,
    .x25519_ml_kem768,
};

/// Handshake parses tls server message and creates client messages. Collects
/// tls attributes: server random, cipher suite and so on. Client messages are
/// created using provided buffer. Provided record reader is used to get tls
/// record when needed.
pub const Handshake = struct {
    /// Underlying network connection stream reader/writer pair.
    input: *Io.Reader,
    output: *Io.Writer,

    client_random: [32]u8 = undefined,
    server_random: [32]u8 = undefined,
    master_secret: [48]u8 = undefined,
    key_material: [48 * 4]u8 = undefined, // for sha256 32 * 4 is filled, for sha384 48 * 4

    transcript: Transcript = .{},
    cipher_suite: CipherSuite = @fromBackingInt(@intCast(0)),
    named_group: ?proto.NamedGroup = null,
    dh_kp: DhKeyPair = undefined,
    rsa_secret: RsaSecret = undefined,
    tls_version: proto.Version = .tls_1_2,
    cipher: Cipher = undefined,
    cert: CertificateParser = undefined,
    client_certificate_requested: bool = false,
    // Largest server key share: SecP384r1MLKEM1024 = 97 + 1568 = 1665 bytes.
    server_pub_key_buf: [DhKeyPair.max_share_len]u8 = undefined,
    server_pub_key: []const u8 = undefined,
    pre_shared_selected_identity: ?u16 = null,
    // statistics
    max_server_record_len: usize = 0,
    max_server_cleartext_len: usize = 0,
    max_client_record_len: usize = 0,
    selected_alpn_buf: [256]u8 = undefined,
    selected_alpn: ?alpn.Protocol = null,
    decrypt_buf: [max_ciphertext_record_len]u8 = undefined,
    got_hello_retry: bool = false,
    hello_retry_group: ?proto.NamedGroup = null,
    hello_retry_cookie_buf: [256]u8 = undefined,
    hello_retry_cookie: []const u8 = &.{},

    const Self = @This();

    fn effectiveVersions(opt: Options) !CipherSuite.Versions {
        const min_v = @backingInt(opt.min_version);
        const max_v = @backingInt(opt.max_version);
        if (min_v > max_v) return error.TlsProtocolVersion;
        const suite_versions = try CipherSuite.versions(opt.cipher_suites);
        const allow_12 = min_v <= @backingInt(proto.Version.tls_1_2) and
            max_v >= @backingInt(proto.Version.tls_1_2) and
            (suite_versions == .tls_1_2 or suite_versions == .both);
        const allow_13 = min_v <= @backingInt(proto.Version.tls_1_3) and
            max_v >= @backingInt(proto.Version.tls_1_3) and
            (suite_versions == .tls_1_3 or suite_versions == .both);
        if (allow_12 and allow_13) return .both;
        if (allow_13) return .tls_1_3;
        if (allow_12) return .tls_1_2;
        return error.TlsProtocolVersion;
    }

    fn validateServerHello(h: *const Self, opt: Options) !void {
        const v = @backingInt(h.tls_version);
        if (v < @backingInt(opt.min_version) or v > @backingInt(opt.max_version))
            return error.TlsProtocolVersion;

        // Verify the server selected a cipher suite that the client actually offered
        // and that matches the negotiated protocol version.
        if (!cipher_suites.includes(opt.cipher_suites, h.cipher_suite))
            return error.TlsIllegalParameter;
        const is_tls13_suite = cipher_suites.includes(cipher_suites.tls13, h.cipher_suite);
        if ((h.tls_version == .tls_1_3) != is_tls13_suite)
            return error.TlsIllegalParameter;

        // RFC 8446 §4.1.3 downgrade protection: a TLS 1.3-capable client that
        // negotiates TLS 1.2 MUST abort with illegal_parameter if the server_random
        // ends with the TLS 1.2 or TLS 1.1 downgrade sentinel.
        const offered = try effectiveVersions(opt);
        if (offered != .tls_1_2 and h.tls_version == .tls_1_2) {
            const tail = h.server_random[24..32];
            if (mem.eql(u8, tail, &common.downgrade_tls12_sentinel) or
                mem.eql(u8, tail, &common.downgrade_tls11_sentinel))
            {
                return error.TlsIllegalParameter;
            }
        }
    }

    fn initKeys(h: *Self, opt: Options) !void {
        const tls_versions = try effectiveVersions(opt);
        if (tls_versions == .tls_1_3) {
            if (CipherSuite.uniformHashTag(opt.cipher_suites)) |tag| h.transcript.use(tag);
        }
        if (tls_versions == .tls_1_3 and opt.named_groups.len == 1 and opt.named_groups[0] == .x25519) {
            var rnd: [64]u8 = undefined;
            rng.fill(&rnd);
            h.client_random = rnd[0..32].*;
            h.dh_kp = try DhKeyPair.initX25519(rnd[32..][0..DhKeyPair.x25519_seed_len].*);
        } else {
            rng.fill(&h.client_random);
            if (tls_versions != .tls_1_3) {
                var rsa_buf: [46]u8 = undefined;
                rng.fill(&rsa_buf);
                h.rsa_secret = RsaSecret.init(rsa_buf);
            }
            var seed: [DhKeyPair.seed_len]u8 = undefined;
            rng.fill(&seed);
            h.dh_kp = try DhKeyPair.init(seed, opt.named_groups);
        }

        h.cert = .{
            .host = opt.host,
            .root_ca = opt.root_ca,
            .skip_verify = opt.insecure_skip_verify,
            .request_ocsp = opt.request_ocsp,
            .table_allocator = opt.table_allocator,
            .borrowed_ecdsa_p256_w7_table = opt.server_ecdsa_p256_w7_table,
        };
        h.cert.prewarmTrustedLeaf() catch {};
    }

    /// Handshake exchanges messages with server to get agreement about
    /// cryptographic parameters. That upgrades existing client-server
    /// connection to TLS connection. Returns cipher used in application for
    /// encrypted message exchange.
    ///
    /// Handles TLS 1.2 and TLS 1.3 connections. After initial client hello
    /// server chooses in its server hello which TLS version will be used.
    ///
    /// TLS 1.2 handshake messages exchange:
    ///    Client                                               Server
    /// --------------------------------------------------------------
    ///    ClientHello        client flight 1 --->
    ///                                                    ServerHello
    ///                                                    Certificate
    ///                                              ServerKeyExchange
    ///                                            CertificateRequest*
    ///                     <--- server flight 1      ServerHelloDone
    ///    Certificate*
    ///    ClientKeyExchange
    ///    CertificateVerify*
    ///    ChangeCipherSpec
    ///    Finished            client flight 2 --->
    ///                                               ChangeCipherSpec
    ///                       <--- server flight 2           Finished
    ///
    /// TLS 1.3 handshake messages exchange:
    ///    Client                                               Server
    /// --------------------------------------------------------------
    ///    ClientHello       client flight 1 --->
    ///                                                    ServerHello
    ///                                          {EncryptedExtensions}
    ///                                          {CertificateRequest*}
    ///                                                  {Certificate}
    ///                                            {CertificateVerify}
    ///                     <--- server flight 1           {Finished}
    ///    ChangeCipherSpec
    ///    {Certificate*}
    ///    {CertificateVerify*}
    ///    Finished           client flight 2 --->
    ///
    ///  *  - optional
    ///  {} - encrypted
    ///
    /// References:
    /// https://datatracker.ietf.org/doc/html/rfc5246#section-7.3
    /// https://datatracker.ietf.org/doc/html/rfc8446#section-2
    ///
    pub fn handshake(h: *Self, opt: Options) !struct { Cipher, ?usize } {
        var resumption_ticket: ?ResumptionTicket =
            if (opt.session_resumption) |r|
                r.popTicket()
            else
                null;

        defer h.updateDiagnostic(opt, resumption_ticket != null);
        defer {
            h.dh_kp.zeroize();
            h.transcript.zeroize();
            crypto.secureZero(u8, &h.master_secret);
            crypto.secureZero(u8, &h.key_material);
        }
        try h.initKeys(opt);

        if (resumption_ticket) |ticket| {
            h.transcript.use(opt.session_resumption.?.hash_tag);
            h.transcript.setPreSharedSecret(ticket.secret, ticket.nonce);
        }

        try h.makeClientHello(opt, resumption_ticket); // client flight 1
        h.max_client_record_len = h.output.end;
        if (resumption_ticket != null and opt.early_data != null and opt.early_data.?.len > 0)
            try h.sendEarlyData(opt, resumption_ticket != null);
        try h.output.flush();

        try h.readServerFlight1WithOpt(opt); // server flight 1
        if (h.got_hello_retry) {
            h.got_hello_retry = false;
            const retry_group = h.hello_retry_group orelse return error.TlsIllegalParameter;
            try h.makeClientHelloRetry(opt, retry_group, resumption_ticket);
            h.max_client_record_len = @max(h.max_client_record_len, h.output.end);
            try h.output.flush();
            try h.readServerFlight1WithOpt(opt);
            // RFC 8446 §4.1.4: receiving a second HelloRetryRequest is fatal.
            if (h.got_hello_retry) return error.TlsUnexpectedMessage;
        }

        if (resumption_ticket != null and h.pre_shared_selected_identity == null) {
            // server didn't accept resuption
            resumption_ticket = null;
            h.transcript.clearPreSharedSecret();
        }

        if (resumption_ticket != null and h.cipher_suite.hash() != h.transcript.tag)
            return error.TlsAlertIllegalParameter; // session resumption must use same hash as previous session
        h.transcript.use(h.cipher_suite.hash());

        // tls 1.3 specific handshake part
        if (h.tls_version == .tls_1_3) {
            try h.generateHandshakeCipher(opt.key_log_callback);
            try h.readEncryptedServerFlight1(resumption_ticket != null); // server flight 1
            const app_cipher = try h.generateApplicationCipher(opt.key_log_callback);
            try h.makeClientFlight2Tls13(opt.auth); // client flight 2
            h.max_client_record_len = @max(h.max_client_record_len, h.output.end);
            try h.output.flush();

            const secret_idx: ?usize = if (opt.session_resumption) |r|
                try r.appendSecret(h.transcript.tag, h.transcript.resumptionSecret())
            else
                null;

            return .{ app_cipher, secret_idx };
        }

        // tls 1.2 specific handshake part
        try h.generateCipher(opt.key_log_callback);
        try h.makeClientFlight2Tls12(opt.auth); // client flight 2
        h.max_client_record_len = @max(h.max_client_record_len, h.output.end);
        try h.output.flush();
        try h.readServerFlight2(); // server flight 2
        return .{ h.cipher, null };
    }

    fn clientFlight1(h: *Self, opt: Options) !void {
        const resumption_ticket: ?ResumptionTicket =
            if (opt.session_resumption) |r| r.popTicket() else null;
        if (resumption_ticket) |ticket| {
            h.transcript.use(opt.session_resumption.?.hash_tag);
            h.transcript.setPreSharedSecret(ticket.secret, ticket.nonce);
        }
        try h.makeClientHello(opt, resumption_ticket);
        h.max_client_record_len = h.output.end;
        if (resumption_ticket != null and opt.early_data != null and opt.early_data.?.len > 0)
            try h.sendEarlyData(opt, true);
    }

    fn serverFlight1(h: *Self, opt: Options) !void {
        try h.readServerFlight1WithOpt(opt);
        if (h.pre_shared_selected_identity == null) h.transcript.clearPreSharedSecret();
        h.transcript.use(h.cipher_suite.hash());
        if (h.tls_version == .tls_1_3) {
            try h.generateHandshakeCipher(opt.key_log_callback);
            try h.readEncryptedServerFlight1(h.pre_shared_selected_identity != null);
        }
    }

    fn clientFlight2(h: *Self, opt: Options) !void {
        if (h.tls_version == .tls_1_3) {
            const app_cipher = try h.generateApplicationCipher(opt.key_log_callback);
            try h.makeClientFlight2Tls13(opt.auth);
            h.cipher = app_cipher;
        } else {
            // tls 1.2 specific handshake part
            try h.generateCipher(opt.key_log_callback);
            try h.makeClientFlight2Tls12(opt.auth);
        }
    }

    fn serverFlight2(h: *Self, _: Options) !void {
        if (h.tls_version == .tls_1_3) return;
        try h.readServerFlight2();
    }

    /// Prepare key material and generate cipher for TLS 1.2
    fn generateCipher(h: *Self, key_log_callback: ?key_log.Callback) !void {
        try h.verifyCertificateSignatureTls12();
        try h.generateKeyMaterial(key_log_callback);
        h.cipher = try Cipher.initTls12(h.cipher_suite, &h.key_material, .client);
    }

    /// Generate TLS 1.2 pre master secret, master secret and key material.
    fn generateKeyMaterial(h: *Self, key_log_callback: ?key_log.Callback) !void {
        const pre_master_secret = if (h.named_group) |named_group|
            try h.dh_kp.sharedKey(named_group, h.server_pub_key)
        else
            &h.rsa_secret.secret;

        h.transcript.masterSecret(&h.master_secret, pre_master_secret, h.client_random, h.server_random);
        h.transcript.keyMaterial(&h.key_material, &h.master_secret, h.client_random, h.server_random);

        if (key_log_callback) |cb| {
            cb(key_log.label.client_random, &h.client_random, &h.master_secret);
        }
    }

    /// TLS 1.3 cipher used during handshake
    fn generateHandshakeCipher(h: *Self, key_log_callback: ?key_log.Callback) !void {
        // A compliant TLS 1.3 ServerHello must carry a key_share; reject (don't panic)
        // if a malicious/broken server omitted it.
        const named_group = h.named_group orelse return error.TlsIllegalParameter;
        const shared_key = try h.dh_kp.sharedKey(named_group, h.server_pub_key);
        const handshake_secret = h.transcript.handshakeSecret(shared_key);
        if (key_log_callback) |cb| {
            cb(key_log.label.server_handshake_traffic_secret, &h.client_random, handshake_secret.server);
            cb(key_log.label.client_handshake_traffic_secret, &h.client_random, handshake_secret.client);
        }
        h.cipher = try Cipher.initTls13(h.cipher_suite, handshake_secret, .client);
    }

    /// TLS 1.3 application (client) cipher
    fn generateApplicationCipher(h: *Self, key_log_callback: ?key_log.Callback) !Cipher {
        const application_secret = h.transcript.applicationSecret();
        if (key_log_callback) |cb| {
            cb(key_log.label.server_traffic_secret_0, &h.client_random, application_secret.server);
            cb(key_log.label.client_traffic_secret_0, &h.client_random, application_secret.client);
        }
        return try Cipher.initTls13(h.cipher_suite, application_secret, .client);
    }

    fn makeClientHello(h: *Self, opt: Options, resumption_ticket: ?ResumptionTicket) !void {
        // Prepare data
        const tls_versions = try effectiveVersions(opt);
        var keys_buf: [8][]const u8 = undefined;
        const shared_keys: []const []const u8 = if (tls_versions != .tls_1_2) brk: {
            if (opt.named_groups.len > keys_buf.len) return error.TlsIllegalParameter;
            for (opt.named_groups, 0..) |ng, i| {
                keys_buf[i] = try h.dh_kp.publicKey(ng);
            }
            break :brk keys_buf[0..opt.named_groups.len];
        } else &.{};
        const supported_versions = switch (tls_versions) {
            .both => &[_]proto.Version{ .tls_1_3, .tls_1_2 },
            .tls_1_3 => &[_]proto.Version{.tls_1_3},
            .tls_1_2 => &[_]proto.Version{.tls_1_2},
        };
        const psk_binder_len = if (resumption_ticket == null) 0 else h.transcript.hashLength() + 3;

        var w: record.Writer = .initFromIo(h.output);

        // Placeholder for tls record header (5 bytes) and handshake header (4 bytes).
        // We will write it when we know payload length.
        const header_pos = try w.skip(9);

        try w.enumValue(proto.Version.tls_1_2);
        try w.slice(&h.client_random);
        try w.byte(0); // no session id
        try w.enumList(CipherSuite, opt.cipher_suites);
        try w.slice(&[_]u8{ 0x01, 0x00 }); // no compression
        // Remeber position to write extensions length
        const ext_len_pos = try w.skip(2);
        try w.extension(.supported_versions, supported_versions);
        try w.extension(.signature_algorithms, common.supported_signature_algorithms);
        try w.extension(.supported_groups, opt.named_groups);
        try w.keyShare(opt.named_groups, shared_keys);
        try w.serverName(opt.host);
        if (opt.alpn_protocols.len > 0) try alpn.writeExtension(&w, opt.alpn_protocols);
        if (resumption_ticket != null and opt.early_data != null) {
            try w.enumValue(proto.Extension.early_data);
            try w.int(u16, 0);
        }
        if (h.hello_retry_cookie.len > 0) {
            try w.enumValue(proto.Extension.cookie);
            try w.int(u16, @as(u16, @intCast(h.hello_retry_cookie.len)));
            try w.slice(h.hello_retry_cookie);
        }
        if (opt.request_ocsp) {
            try w.enumValue(proto.Extension.status_request);
            try w.int(u16, 5);
            try w.int(u8, 1); // OCSP
            try w.int(u16, 0); // empty responder_id_list
            try w.int(u16, 0); // empty request_extensions
        }
        // binder key placeholder
        const binder_pos: ?usize = if (resumption_ticket) |ticket| brk: {
            // Add pre shared key extension if this is session resumption. Must be last extension.
            try w.extension(.psk_key_exchange_modes, &[_]proto.KeyExchangeModes{.psk_dhe_ke});
            try w.preSharedKey(ticket.identity, ticket.obfuscatedAge(), psk_binder_len);
            // Retruns placeholder for binder, we can write binder when we have
            // hash up to thise point with valid extnsions length and
            // record header written.
            break :brk try w.skip(psk_binder_len);
        } else null;

        // Write extensions length to the placeholder
        var ew = w.writerAt(ext_len_pos);
        try ew.int(u16, w.pos() - ext_len_pos - 2);
        // Writer header to the placeholder
        var hw = w.writerAt(header_pos);
        try hw.recordHeader(.handshake, w.pos() - 5);
        try hw.handshakeRecordHeader(.client_hello, w.pos() - 9);

        const pre_binder_hash_buf = w.buffered()[record.header_len .. w.pos() - psk_binder_len];
        h.transcript.update(pre_binder_hash_buf);

        if (binder_pos) |pos| {
            // Write binder to the placeholder and update hash with binder extenstion
            const binder = h.transcript.pskBinder();
            var bw = w.writerAt(pos);
            try bw.preSharedKeyBinder(binder);
            h.transcript.update(w.buffered()[w.buffered().len - psk_binder_len ..]);
        }

        h.output.advance(w.buffered().len);
    }

    fn makeClientHelloRetry(h: *Self, opt: Options, group: proto.NamedGroup, resumption_ticket: ?ResumptionTicket) !void {
        // RFC 8446 §4.1.4: server's requested group MUST be one the client offered.
        var offered = false;
        for (opt.named_groups) |g| {
            if (g == group) {
                offered = true;
                break;
            }
        }
        if (!offered) return error.TlsIllegalParameter;
        const groups = &[_]proto.NamedGroup{group};
        const shared_key = try h.dh_kp.publicKey(group);
        const shared_keys = &[_][]const u8{shared_key};
        try h.makeClientHelloWithKeys(opt, resumption_ticket, groups, shared_keys);
    }

    fn makeClientHelloWithKeys(
        h: *Self,
        opt: Options,
        resumption_ticket: ?ResumptionTicket,
        groups: []const proto.NamedGroup,
        shared_keys: []const []const u8,
    ) !void {
        const tls_versions = try effectiveVersions(opt);
        const supported_versions = switch (tls_versions) {
            .both => &[_]proto.Version{ .tls_1_3, .tls_1_2 },
            .tls_1_3 => &[_]proto.Version{.tls_1_3},
            .tls_1_2 => &[_]proto.Version{.tls_1_2},
        };
        const psk_binder_len = if (resumption_ticket == null) 0 else h.transcript.hashLength() + 3;
        var w: record.Writer = .initFromIo(h.output);
        const header_pos = try w.skip(9);
        try w.enumValue(proto.Version.tls_1_2);
        try w.slice(&h.client_random);
        try w.byte(0);
        try w.enumList(CipherSuite, opt.cipher_suites);
        try w.slice(&[_]u8{ 0x01, 0x00 });
        const ext_len_pos = try w.skip(2);
        try w.extension(.supported_versions, supported_versions);
        try w.extension(.signature_algorithms, common.supported_signature_algorithms);
        try w.extension(.supported_groups, opt.named_groups);
        try w.keyShare(groups, shared_keys);
        try w.serverName(opt.host);
        if (opt.alpn_protocols.len > 0) try alpn.writeExtension(&w, opt.alpn_protocols);
        if (resumption_ticket != null and opt.early_data != null) {
            try w.enumValue(proto.Extension.early_data);
            try w.int(u16, 0);
        }
        if (h.hello_retry_cookie.len > 0) {
            try w.enumValue(proto.Extension.cookie);
            try w.int(u16, @as(u16, @intCast(h.hello_retry_cookie.len)));
            try w.slice(h.hello_retry_cookie);
        }
        const binder_pos: ?usize = if (resumption_ticket) |ticket| brk: {
            try w.extension(.psk_key_exchange_modes, &[_]proto.KeyExchangeModes{.psk_dhe_ke});
            try w.preSharedKey(ticket.identity, ticket.obfuscatedAge(), psk_binder_len);
            break :brk try w.skip(psk_binder_len);
        } else null;
        var ew = w.writerAt(ext_len_pos);
        try ew.int(u16, w.pos() - ext_len_pos - 2);
        var hw = w.writerAt(header_pos);
        try hw.recordHeader(.handshake, w.pos() - 5);
        try hw.handshakeRecordHeader(.client_hello, w.pos() - 9);
        const pre_binder_hash_buf = w.buffered()[record.header_len .. w.pos() - psk_binder_len];
        h.transcript.update(pre_binder_hash_buf);
        if (binder_pos) |pos| {
            const binder = h.transcript.pskBinder();
            var bw = w.writerAt(pos);
            try bw.preSharedKeyBinder(binder);
            h.transcript.update(w.buffered()[w.buffered().len - psk_binder_len ..]);
        }
        h.output.advance(w.buffered().len);
    }

    fn sendEarlyData(h: *Self, opt: Options, has_psk: bool) !void {
        if (!has_psk) return;
        const edata = opt.early_data orelse return;
        if (edata.len == 0) return;
        const cs = brk: {
            for (opt.cipher_suites) |cs| {
                if (cipher_suites.includes(cipher_suites.tls13, cs)) break :brk cs;
            }
            return;
        };
        const early = h.transcript.earlyTrafficSecret(.client);
        const secret: Transcript.Secret = .{ .client = early, .server = early };
        var early_cipher = try Cipher.initTls13(cs, secret, .client);
        var w: record.Writer = .initFromIo(h.output);
        const ciphertext = try early_cipher.encrypt(w.unused(), .application_data, edata);
        w.advance(ciphertext.len);
        h.output.advance(w.buffered().len);
    }

    /// Process first flight of the messages from the server.
    /// Read server hello message. If TLS 1.3 is chosen in server hello
    /// return. For TLS 1.2 continue and read certificate, key_exchange
    /// eventual certificate request and hello done messages.
    fn readServerFlight1(h: *Self) !void {
        return h.readServerFlight1WithOpt(null);
    }

    fn readServerFlight1WithOpt(h: *Self, opt: ?Options) !void {
        var handshake_states: []const proto.Handshake = &.{.server_hello};

        while (true) {
            var d = try Record.decoder(h.input);
            try d.expectContentType(.handshake);
            // RFC 8446 §4.4.1: if this ServerHello carries the HelloRetryRequest
            // magic random, replace ClientHello1 in the transcript with message_hash
            // BEFORE hashing the HelloRetryRequest itself.
            if (d.payload.len >= 38 and
                d.payload[0] == @backingInt(proto.Handshake.server_hello) and
                mem.eql(u8, d.payload[6..38], &common.hello_retry_request_random))
            {
                h.transcript.replaceWithMessageHash();
            }
            h.transcript.update(d.payload);
            h.max_server_record_len = @max(h.max_server_record_len, d.payload.len + record.header_len);

            // Multiple handshake messages can be packed in single tls record.
            while (!d.eof()) {
                const handshake_type = try d.decode(proto.Handshake);

                const length = try d.decode(u24);
                if (length > max_cleartext_len)
                    return error.TlsUnsupportedFragmentedHandshakeMessage;

                brk: {
                    for (handshake_states) |state|
                        if (state == handshake_type) break :brk;
                    return error.TlsUnexpectedMessage;
                }
                switch (handshake_type) {
                    .server_hello => { // server hello, ref: https://datatracker.ietf.org/doc/html/rfc5246#section-7.4.1.3
                        try h.parseServerHello(&d, length);
                        if (h.got_hello_retry) return;
                        if (opt) |o| try h.validateServerHello(o);
                        if (h.tls_version == .tls_1_3) {
                            if (!d.eof()) return error.TlsIllegalParameter;
                            return; // end of tls 1.3 server flight 1
                        }
                        handshake_states = if (h.cert.skip_verify)
                            &.{ .certificate, .server_key_exchange, .server_hello_done }
                        else
                            &.{.certificate};
                    },
                    .certificate => {
                        try h.cert.parseCertificate(&d, h.tls_version);
                        handshake_states = if (h.cipher_suite.keyExchange() == .rsa)
                            &.{.server_hello_done}
                        else
                            &.{.server_key_exchange};
                    },
                    .server_key_exchange => {
                        try h.parseServerKeyExchange(&d);
                        handshake_states = &.{ .certificate_request, .server_hello_done };
                    },
                    .certificate_request => {
                        h.client_certificate_requested = true;
                        try d.skip(length);
                        handshake_states = &.{.server_hello_done};
                    },
                    .server_hello_done => {
                        if (length != 0) return error.TlsIllegalParameter;
                        return;
                    },
                    else => return error.TlsUnexpectedMessage,
                }
            }
        }
    }

    /// Parse server hello message.
    fn parseServerHello(h: *Self, d: *record.Decoder, length: u24) !void {
        if (try d.decode(proto.Version) != proto.Version.tls_1_2)
            return error.TlsBadVersion;
        h.server_random = try d.array(32);
        if (mem.eql(u8, &h.server_random, &common.hello_retry_request_random)) {
            h.got_hello_retry = true;
            h.tls_version = .tls_1_3;
        }

        const session_id_len = try d.decode(u8);
        if (session_id_len > 32) return error.TlsIllegalParameter;
        try d.skip(session_id_len);

        h.cipher_suite = try d.decode(CipherSuite);
        try h.cipher_suite.validate();
        try d.skip(1); // skip compression method

        const extensions_present = length > 2 + 32 + 1 + session_id_len + 2 + 1;
        if (extensions_present) {
            const exs_len = try d.decode(u16);
            var l: usize = 0;
            while (l < exs_len) {
                const typ = try d.decode(proto.Extension);
                const len = try d.decode(u16);
                defer l += len + 4;

                switch (typ) {
                    .supported_versions => {
                        switch (try d.decode(proto.Version)) {
                            .tls_1_2, .tls_1_3 => |v| h.tls_version = v,
                            else => return error.TlsIllegalParameter,
                        }
                        if (len != 2) return error.TlsIllegalParameter;
                    },
                    .key_share => {
                        if (h.got_hello_retry) {
                            if (len != 2) return error.TlsIllegalParameter;
                            h.hello_retry_group = try d.decode(proto.NamedGroup);
                        } else {
                            h.named_group = try d.decode(proto.NamedGroup);
                            h.server_pub_key = try common.dupe(&h.server_pub_key_buf, try d.slice(try d.decode(u16)));
                            if (len != h.server_pub_key.len + 4) return error.TlsIllegalParameter;
                        }
                    },
                    .cookie => {
                        h.hello_retry_cookie = try common.dupe(&h.hello_retry_cookie_buf, try d.slice(len));
                    },
                    .pre_shared_key => {
                        h.pre_shared_selected_identity = try d.decode(u16);
                    },
                    else => {
                        try d.skip(len);
                    },
                }
            }
        }
        if (h.got_hello_retry) return;
    }

    fn parseServerKeyExchange(h: *Self, d: *record.Decoder) !void {
        const curve_type = try d.decode(proto.Curve);
        h.named_group = try d.decode(proto.NamedGroup);
        h.server_pub_key = try common.dupe(&h.server_pub_key_buf, try d.slice(try d.decode(u8)));
        h.cert.signature_scheme = try d.decode(proto.SignatureScheme);
        h.cert.signature = try common.dupe(&h.cert.signature_buf, try d.slice(try d.decode(u16)));
        if (curve_type != .named_curve) return error.TlsIllegalParameter;
    }

    /// Read encrypted part (after server hello) of the server first flight
    /// for TLS 1.3: change cipher spec, eventual certificate request,
    /// certificate, certificate verify and handshake finished messages.
    fn readEncryptedServerFlight1(h: *Self, is_session_resumption: bool) !void {
        var handshake_states: []const proto.Handshake = &.{.encrypted_extensions};

        outer: while (true) {
            const rec = try Record.read(h.input);
            if (rec.protocol_version != .tls_1_2) return error.TlsBadVersion;
            h.max_server_record_len = @max(h.max_server_record_len, rec.buffer.len);
            switch (rec.content_type) {
                .change_cipher_spec => {},
                .application_data => {
                    if (rec.buffer.len > h.decrypt_buf.len) return error.TlsCipherNoSpaceLeft;
                    @memcpy(h.decrypt_buf[0..rec.buffer.len], rec.buffer);
                    const inner_type, const cleartext = try h.cipher.decryptRecordInPlaceTyped(h.decrypt_buf[0..rec.buffer.len]);
                    if (inner_type == .alert) {
                        var ad = record.Decoder.init(.alert, cleartext);
                        return ad.raiseAlert();
                    }
                    if (inner_type != .handshake) return error.TlsUnexpectedMessage;
                    h.max_server_cleartext_len = @max(h.max_server_cleartext_len, cleartext.len);

                    var cleartext_off: usize = 0;
                    var d = record.Decoder.init(.handshake, cleartext[cleartext_off..]);
                    while (!d.eof()) {
                        const transcript_start = cleartext_off;
                        const handshake_type = try d.decode(proto.Handshake);
                        const length = try d.decode(u24);

                        if (length > max_cleartext_len)
                            return error.TlsUnsupportedFragmentedHandshakeMessage;
                        if (length > d.rest().len)
                            continue :outer; // handshake fragmented into multiple records
                        // check valid handshake types in this state
                        brk: {
                            for (handshake_states) |state|
                                if (state == handshake_type) break :brk;
                            return error.TlsUnexpectedMessage;
                        }
                        switch (handshake_type) {
                            .encrypted_extensions => {
                                try h.parseEncryptedExtensions(&d, length);
                                handshake_states = if (is_session_resumption)
                                    &.{ .certificate_request, .certificate, .finished }
                                else if (h.cert.skip_verify)
                                    &.{ .certificate_request, .certificate, .finished }
                                else
                                    &.{ .certificate_request, .certificate };
                            },
                            .certificate_request => {
                                h.client_certificate_requested = true;
                                try d.skip(length);
                                handshake_states = if (h.cert.skip_verify)
                                    &.{ .certificate, .finished }
                                else
                                    &.{.certificate};
                            },
                            .certificate => {
                                if (h.cert.skip_verify) {
                                    try h.cert.parseCertificateLeaf(&d, h.tls_version);
                                } else {
                                    try h.cert.parseCertificate(&d, h.tls_version);
                                }
                                handshake_states = &.{.certificate_verify};
                            },
                            .certificate_verify => {
                                try h.cert.parseCertificateVerify(&d);
                                if (h.cert.pub_key.len == 0) return error.TlsDecryptError;
                                try h.cert.verifySignatureTranscript(&h.transcript, .server);
                                handshake_states = &.{.finished};
                            },
                            .finished => {
                                const actual = try d.slice(length);
                                const expected = h.transcript.serverFinishedTls13();
                                if (!common.timingSafeEql(expected, actual))
                                    return error.TlsDecryptError;
                                cleartext_off += d.idx;
                                h.transcript.update(cleartext[transcript_start..cleartext_off]);
                                return;
                            },
                            else => return error.TlsUnexpectedMessage,
                        }
                        cleartext_off += d.idx;
                        h.transcript.update(cleartext[transcript_start..cleartext_off]);
                        d = record.Decoder.init(.handshake, cleartext[cleartext_off..]);
                    }
                },
                .alert => {
                    var ad = record.Decoder.init(.alert, rec.payload);
                    return ad.raiseAlert();
                },
                else => return error.TlsUnexpectedMessage,
            }
        }
    }

    fn verifyCertificateSignatureTls12(h: *Self) !void {
        if (h.cipher_suite.keyExchange() != .ecdhe) return;
        const ng = h.named_group orelse return error.TlsUnexpectedMessage;
        var buffer: [h.server_pub_key_buf.len + 128]u8 = undefined;
        var w = Io.Writer.fixed(&buffer);
        try w.writeAll(&h.client_random);
        try w.writeAll(&h.server_random);
        try w.writeByte(@backingInt(proto.Curve.named_curve));
        try w.writeInt(u16, @backingInt(ng), .big);
        try w.writeByte(@intCast(h.server_pub_key.len));
        try w.writeAll(h.server_pub_key);
        try h.cert.verifySignature(w.buffered());
    }

    /// Create client key exchange, change cipher spec and handshake
    /// finished messages for tls 1.2.
    /// If client certificate is requested also adds client certificate and
    /// certificate verify messages.
    fn makeClientFlight2Tls12(h: *Self, auth: ?*CertKeyPair) !void {
        var w: record.Writer = .initFromIo(h.output);
        var cert_builder: ?CertificateBuilder = null;

        // Client certificate
        if (h.client_certificate_requested) {
            if (auth) |a| {
                const cb = h.certificateBuilder(a);
                cert_builder = cb;
                var hw = try w.writerAdvance(record.header_len);
                try cb.makeCertificate(&hw);
                h.transcript.update(hw.buffered());
                try w.record(.handshake, hw.buffered());
            } else {
                var hw = try w.writerAdvance(record.header_len);
                try hw.handshakeRecord(.certificate, &[_]u8{ 0, 0, 0 });
                h.transcript.update(hw.buffered());
                try w.record(.handshake, hw.buffered());
            }
        }

        { // Client key exchange
            var hw = try w.writerAdvance(record.header_len);
            if (h.named_group) |named_group| {
                const key = try h.dh_kp.publicKey(named_group);
                try hw.handshakeRecordHeader(.client_key_exchange, 1 + key.len);
                try hw.int(u8, key.len);
                try hw.slice(key);
            } else {
                var key_buf: [512]u8 = undefined;
                const key = try h.rsa_secret.encrypted(&key_buf, h.cert.pub_key_algo, h.cert.pub_key);
                try hw.handshakeRecordHeader(.client_key_exchange, 2 + key.len);
                try hw.int(u16, key.len);
                try hw.slice(key);
            }
            h.transcript.update(hw.buffered());
            try w.record(.handshake, hw.buffered());
        }

        // Client certificate verify
        if (cert_builder) |cb| {
            var hw = try w.writerAdvance(record.header_len);
            try cb.makeCertificateVerify(&hw);
            h.transcript.update(hw.buffered());
            try w.record(.handshake, hw.buffered());
        }

        // Client change cipher spec
        try w.record(.change_cipher_spec, &[_]u8{1});

        { // Client handshake finished
            const client_finished = &record.handshakeHeader(.finished, 12) ++
                h.transcript.clientFinishedTls12(&h.master_secret);
            h.transcript.update(client_finished);
            try h.writeEncrypted(&w, client_finished);
        }

        h.output.advance(w.buffered().len);
    }

    /// Create client change cipher spec and handshake finished messages for
    /// tls 1.3.
    /// If the client certificate is requested by the server and client is
    /// configured with certificates and private key then client certificate
    /// and client certificate verify messages are also created. If the
    /// server has requested certificate but the client is not configured
    /// empty certificate message is sent, as is required by rfc.
    fn makeClientFlight2Tls13(h: *Self, auth: ?*CertKeyPair) !void {
        var w: record.Writer = .initFromIo(h.output);

        try w.record(.change_cipher_spec, &[_]u8{1});

        var flight_buf: [max_handshake_flight_len]u8 = undefined;
        var flight_len: usize = 0;
        const appendMsg = struct {
            fn append(buf: []u8, len: *usize, msg: []const u8) !void {
                if (len.* + msg.len > buf.len) return error.TlsCipherNoSpaceLeft;
                @memcpy(buf[len.*..][0..msg.len], msg);
                len.* += msg.len;
            }
        }.append;

        if (h.client_certificate_requested) {
            if (auth) |a| {
                const cb = h.certificateBuilder(a);
                var cert_msg: [max_certificate_msg_len]u8 = undefined;
                var cert_hw = record.Writer.init(&cert_msg);
                try cb.makeCertificate(&cert_hw);
                try appendMsg(&flight_buf, &flight_len, cert_hw.buffered());
                h.transcript.update(flight_buf[0..flight_len]);

                var cv_msg: [528]u8 = undefined;
                var cv_hw = record.Writer.init(&cv_msg);
                try cb.makeCertificateVerify(&cv_hw);
                try appendMsg(&flight_buf, &flight_len, cv_hw.buffered());
                h.transcript.update(cv_hw.buffered());
            } else {
                var cert_msg: [64]u8 = undefined;
                var cert_hw = record.Writer.init(&cert_msg);
                try cert_hw.handshakeRecord(.certificate, &[_]u8{ 0, 0, 0, 0 });
                try appendMsg(&flight_buf, &flight_len, cert_hw.buffered());
                h.transcript.update(flight_buf[0..flight_len]);
            }
        }

        var fin_msg: [64]u8 = undefined;
        var fin_hw = record.Writer.init(&fin_msg);
        try fin_hw.handshakeRecord(.finished, h.transcript.clientFinishedTls13());
        try appendMsg(&flight_buf, &flight_len, fin_hw.buffered());
        h.transcript.update(fin_hw.buffered());

        var hw = try w.writerAdvance(record.header_len);
        try hw.slice(flight_buf[0..flight_len]);
        try h.writeEncrypted(&w, hw.buffered());

        h.output.advance(w.buffered().len);
    }

    fn certificateBuilder(h: *Self, auth: *CertKeyPair) CertificateBuilder {
        return .{
            .cert_key_pair = auth,
            .transcript = &h.transcript,
            .tls_version = h.tls_version,
            .side = .client,
        };
    }

    fn readServerFlight2(h: *Self) !void {
        // Read server change cipher spec message.
        {
            var d = try Record.decoder(h.input);
            try d.expectContentType(.change_cipher_spec);
            h.max_server_record_len = @max(h.max_server_record_len, d.payload.len + record.header_len);
        }
        // Read encrypted server handshake finished message. Verify that
        // content of the server finished message is based on transcript
        // hash and master secret.
        {
            const rec = try Record.read(h.input);
            h.max_server_record_len = @max(h.max_server_record_len, rec.buffer.len);
            @memcpy(h.decrypt_buf[0..rec.buffer.len], rec.buffer);
            const local_rec = Record.init(h.decrypt_buf[0..rec.buffer.len]);
            const content_type, const server_finished = try h.cipher.decrypt(h.decrypt_buf[0..rec.buffer.len], local_rec);
            if (content_type != .handshake)
                return error.TlsUnexpectedMessage;
            const expected = record.handshakeHeader(.finished, 12) ++ h.transcript.serverFinishedTls12(&h.master_secret);
            if (!common.timingSafeEql(server_finished, &expected))
                return error.TlsBadRecordMac;
        }
    }

    /// Write encrypted handshake message into `w`
    fn writeEncrypted(h: *Self, w: *record.Writer, cleartext: []const u8) !void {
        const ciphertext = try h.cipher.encrypt(w.unused(), .handshake, cleartext);
        w.advance(ciphertext.len);
    }

    // Copy handshake parameters to opt.diagnostic
    fn parseEncryptedExtensions(h: *Self, d: *record.Decoder, length: u24) !void {
        const body = try d.slice(length);
        if (body.len < 2) return error.TlsDecodeError;
        const ex_list_len = mem.readInt(u16, body[0..2], .big);
        const ex_end = 2 + ex_list_len;
        if (ex_end != body.len) return error.TlsDecodeError;
        var idx: usize = 2;
        while (idx < ex_end) {
            if (idx + 4 > ex_end) return error.TlsDecodeError;
            const ext_type: proto.Extension = @fromBackingInt(@intCast(mem.readInt(u16, body[idx..][0..2], .big)));
            const ext_len = mem.readInt(u16, body[idx + 2 ..][0..2], .big);
            idx += 4;
            if (idx + ext_len > ex_end) return error.TlsDecodeError;
            if (ext_type == .application_layer_protocol_negotiation) {
                const proto_name = try alpn.parseSelectedProtocol(body[idx .. idx + ext_len]);
                // Copy out of h.decrypt_buf so subsequent decrypted records cannot overwrite it.
                h.selected_alpn = try common.dupe(&h.selected_alpn_buf, proto_name);
            }
            idx += ext_len;
        }
    }

    fn updateDiagnostic(h: *Self, opt: Options, is_session_resumption: bool) void {
        if (opt.diagnostic) |d| {
            d.tls_version = h.tls_version;
            d.cipher_suite_tag = h.cipher_suite;
            d.named_group = h.named_group orelse @as(proto.NamedGroup, @fromBackingInt(@intCast(0x0000)));
            d.signature_scheme = h.cert.signature_scheme;
            d.is_session_resumption = is_session_resumption;
            d.alpn_protocol = h.selected_alpn;
            d.max_server_record_len = h.max_server_record_len;
            d.max_server_cleartext_len = h.max_server_cleartext_len;
            d.max_client_record_len = h.max_client_record_len;
            if (opt.auth) |a|
                d.client_signature_scheme = a.key.signature_scheme;
        }
    }

    /// Fuzz/audit entry: parse untrusted ServerHello bytes without panicking.
    pub fn fuzzParseServerHello(payload: []const u8) void {
        var reader: Io.Reader = .fixed(payload);
        var d = Record.decoder(&reader) catch return;
        _ = d.decode(proto.Handshake) catch return;
        const length = d.decode(u24) catch return;
        var h: Handshake = undefined;
        h.parseServerHello(&d, length) catch {};
    }
};

const RsaSecret = struct {
    secret: [48]u8,

    fn init(rand: [46]u8) RsaSecret {
        return .{ .secret = [_]u8{ 0x03, 0x03 } ++ rand };
    }

    // Pre master secret encrypted with certificate public key.
    fn encrypted(
        self: RsaSecret,
        out: *[512]u8,
        cert_pub_key_algo: Certificate.Parsed.PubKeyAlgo,
        cert_pub_key: []const u8,
    ) ![]const u8 {
        if (cert_pub_key_algo != .rsaEncryption) return error.TlsBadSignatureScheme;
        const pk = try rsa.PublicKey.fromDer(cert_pub_key);
        return try pk.encryptPkcsv1_5(&self.secret, out);
    }
};

const testing = std.testing;
const data12 = @import("testdata/tls12.zig");
const data13 = @import("testdata/tls13.zig");
const testu = @import("testu.zig");

test "parse tls 1.2 server hello" {
    var buffer: [1024]u8 = undefined;
    var writer: Io.Writer = .fixed(&buffer);
    var reader: Io.Reader = .fixed(&data12.server_hello_responses);
    var h: Handshake = .{
        .output = &writer,
        .input = &reader,
        .client_random = data12.client_random,
    };
    // Set to known instead of random
    h.dh_kp.x25519_kp.secret_key = data12.client_secret;

    // Parse server hello, certificate and key exchange messages.
    // Read cipher suite, named group, signature scheme, server random certificate public key
    // Verify host name, signature
    // Calculate key material
    h.cert = .{ .host = "example.ulfheim.net", .skip_verify = true, .root_ca = .empty };
    try h.readServerFlight1();
    try testing.expectEqual(.ECDHE_RSA_WITH_AES_128_CBC_SHA, h.cipher_suite);
    try testing.expectEqual(.x25519, h.named_group.?);
    try testing.expectEqual(.rsa_pkcs1_sha256, h.cert.signature_scheme);
    try testing.expectEqualSlices(u8, &data12.server_random, &h.server_random);
    try testing.expectEqualSlices(u8, &data12.server_pub_key, h.server_pub_key);
    try testing.expectEqualSlices(u8, &data12.signature, h.cert.signature);
    try testing.expectEqualSlices(u8, &data12.cert_pub_key, h.cert.pub_key);

    try h.verifyCertificateSignatureTls12();
    try h.generateKeyMaterial(null);

    try testing.expectEqualSlices(u8, &data12.key_material, h.key_material[0..data12.key_material.len]);
}

test "verify google.com certificate" {
    var buffer: [1024]u8 = undefined;
    var writer: Io.Writer = .fixed(&buffer);
    var reader: Io.Reader = .fixed(@embedFile("testdata/google.com/server_hello"));
    var h: Handshake = .{
        .output = &writer,
        .input = &reader,
        .client_random = @embedFile("testdata/google.com/client_random").*,
    };

    h.cert = .{ .host = "google.com", .skip_verify = true, .root_ca = .empty, .now_sec = 1714846451 };
    try h.readServerFlight1();
    try h.verifyCertificateSignatureTls12();
}

test "parse tls 1.3 server hello" {
    var reader: Io.Reader = .fixed(&data13.server_hello);
    var d = try Record.decoder(&reader);

    const handshake_type = try d.decode(proto.Handshake);
    const length = try d.decode(u24);
    try testing.expectEqual(0x000076, length);
    try testing.expectEqual(.server_hello, handshake_type);

    var h: Handshake = undefined;
    try h.parseServerHello(&d, length);

    try testing.expectEqual(.AES_256_GCM_SHA384, h.cipher_suite);
    try testing.expectEqualSlices(u8, &data13.server_random, &h.server_random);
    try testing.expectEqual(.tls_1_3, h.tls_version);
    try testing.expectEqual(.x25519, h.named_group);
    try testing.expectEqualSlices(u8, &data13.server_pub_key, h.server_pub_key);
}

test "tls 1.3 server hello without key_share is rejected, not a panic" {
    var h: Handshake = undefined;
    h.named_group = null;
    try testing.expectError(error.TlsIllegalParameter, h.generateHandshakeCipher(null));
}

test "smoke fuzz: parseServerHello tolerates arbitrary input" {
    // parseServerHello only writes into `h`, so a default-constructed handshake is
    // safe to drive with hostile bytes. The contract: never panic / never UB on
    // untrusted input — every malformed record must surface as an error.
    var prng = std.Random.DefaultPrng.init(0x9e3779b97f4a7c15);
    const rand = prng.random();
    var out_buf: [64]u8 = undefined;
    var writer: Io.Writer = .fixed(&out_buf);
    var buf: [600]u8 = undefined;

    var iter: usize = 0;
    while (iter < 20_000) : (iter += 1) {
        const n = rand.intRangeAtMost(usize, 0, buf.len);
        rand.bytes(buf[0..n]);
        var reader: Io.Reader = .fixed(buf[0..n]);
        var h: Handshake = .{ .input = &reader, .output = &writer };
        var d = Record.decoder(&reader) catch continue;
        _ = d.decode(proto.Handshake) catch continue;
        const length = d.decode(u24) catch continue;
        h.parseServerHello(&d, length) catch {};
    }
}

test "init tls 1.3 handshake cipher" {
    const cipher_suite_tag: CipherSuite = .AES_256_GCM_SHA384;

    var transcript = Transcript{};
    transcript.use(cipher_suite_tag.hash());
    transcript.update(data13.client_hello[record.header_len..]);
    transcript.update(data13.server_hello[record.header_len..]);

    var dh_kp = DhKeyPair{
        .x25519_kp = .{
            .public_key = data13.client_public_key,
            .secret_key = data13.client_private_key,
        },
    };
    const shared_key = try dh_kp.sharedKey(.x25519, &data13.server_pub_key);
    try testing.expectEqualSlices(u8, &data13.shared_key, shared_key);

    const cipher = try Cipher.initTls13(cipher_suite_tag, transcript.handshakeSecret(shared_key), .client);

    const c = &cipher.AES_256_GCM_SHA384;
    try testing.expectEqualSlices(u8, &data13.server_handshake_key, &c.decrypt_key);
    try testing.expectEqualSlices(u8, &data13.client_handshake_key, &c.encrypt_key);
    try testing.expectEqualSlices(u8, &data13.server_handshake_iv, &c.decrypt_iv);
    try testing.expectEqualSlices(u8, &data13.client_handshake_iv, &c.encrypt_iv);
}

fn initExampleHandshake(h: *Handshake) !void {
    h.cipher_suite = .AES_256_GCM_SHA384;
    h.transcript.use(h.cipher_suite.hash());
    h.transcript.update(data13.client_hello[record.header_len..]);
    h.transcript.update(data13.server_hello[record.header_len..]);
    h.cipher = try Cipher.initTls13(h.cipher_suite, h.transcript.handshakeSecret(&data13.shared_key), .client);
    h.tls_version = .tls_1_3;
    h.cert.now_sec = 1714846451;
    h.server_pub_key = &data13.server_pub_key;
}

test "tls 1.3 decrypt wrapped record" {
    var cipher = brk: {
        var h: Handshake = .{ .input = undefined, .output = undefined };
        try initExampleHandshake(&h);
        break :brk h.cipher;
    };

    var cleartext_buf: [1024]u8 = undefined;
    {
        const rec = record.Record.init(&data13.server_encrypted_extensions_wrapped);

        const content_type, const cleartext = try cipher.decrypt(&cleartext_buf, rec);
        try testing.expectEqual(.handshake, content_type);
        try testing.expectEqualSlices(u8, &data13.server_encrypted_extensions, cleartext);
    }
    {
        const rec = record.Record.init(&data13.server_certificate_wrapped);

        const content_type, const cleartext = try cipher.decrypt(&cleartext_buf, rec);
        try testing.expectEqual(.handshake, content_type);
        try testing.expectEqualSlices(u8, &data13.server_certificate, cleartext);
    }
}

test "tls 1.3 process server flight" {
    var h: Handshake = brk: {
        var buffer: [1024]u8 = undefined;
        var writer: Io.Writer = .fixed(&buffer);
        var reader: Io.Reader = .fixed(&data13.server_flight);
        break :brk .{ .input = &reader, .output = &writer };
    };
    try initExampleHandshake(&h);

    h.cert = .{ .host = "example.ulfheim.net", .skip_verify = true, .root_ca = .empty };
    try h.readEncryptedServerFlight1(false);

    { // application cipher keys calculation
        try testing.expectEqualSlices(u8, &data13.handshake_hash, &h.transcript.sha384.hash.peek());

        var cipher = try Cipher.initTls13(h.cipher_suite, h.transcript.applicationSecret(), .client);
        const c = &cipher.AES_256_GCM_SHA384;
        try testing.expectEqualSlices(u8, &data13.server_application_key, &c.decrypt_key);
        try testing.expectEqualSlices(u8, &data13.client_application_key, &c.encrypt_key);
        try testing.expectEqualSlices(u8, &data13.server_application_iv, &c.decrypt_iv);
        try testing.expectEqualSlices(u8, &data13.client_application_iv, &c.encrypt_iv);

        var buffer: [128]u8 = undefined;
        const encrypted = try cipher.encrypt(&buffer, .application_data, "ping");
        try testing.expectEqualSlices(u8, &data13.client_ping_wrapped, encrypted);
    }
    { // client finished message
        const verify_data = h.transcript.clientFinishedTls13();
        try testing.expectEqualSlices(u8, &data13.client_finished_verify_data, verify_data);

        var buffer: [128]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        h.output = &w;
        try h.makeClientFlight2Tls13(null);
        try testing.expectEqualSlices(u8, &testu.hexToBytes("140303000101"), w.buffered()[0..6]);
        try testing.expectEqualSlices(u8, &data13.client_finished_wrapped, w.buffered()[6..]);
    }
}

test "create client hello" {
    const expected = testu.hexToBytes(
        "16 03 03 00 6d " ++ // record header
            "01 00 00 69 " ++ // handshake header
            "03 03 " ++ // protocol version
            "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f " ++ // client random
            "00 " ++ // no session id
            "00 02 c0 2b " ++ // cipher suites
            "01 00 " ++ // compression methods
            "00 3e " ++ // extensions length
            "00 2b 00 03 02 03 03 " ++ // supported versions extension
            "00 0d 00 14 00 12 04 03 05 03 08 04 08 05 08 06 08 07 02 01 04 01 05 01 " ++ // signature algorithms extension
            "00 0a 00 08 00 06 00 1d 00 17 00 18 " ++ // named groups extension
            "00 00 00 0f 00 0d 00 00 0a 67 6f 6f 67 6c 65 2e 63 6f 6d ", // server name extension
    );

    var h = brk: {
        var buffer: [256 + 10]u8 = undefined; // reserved + host name len
        var stream_writer: Io.Writer = .fixed(&buffer);
        break :brk Handshake{
            .output = &stream_writer,
            .input = undefined,
            .client_random = testu.hexToBytes(
                \\ 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
            ),
        };
    };

    try h.makeClientHello(.{
        .host = "google.com",
        .root_ca = .empty,
        .cipher_suites = &[_]CipherSuite{CipherSuite.ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
        .named_groups = &[_]proto.NamedGroup{ .x25519, .secp256r1, .secp384r1 },
    }, null);

    const actual = h.output.buffered();
    try testing.expectEqualSlices(u8, &expected, actual);
    try testing.expectEqual(152, h.output.unusedCapacityLen());
    try testing.expectEqual(114, expected.len);
}

test "client hello size" {
    const opt: Options = .{
        .host = "some-host-name.net",
        .root_ca = .empty,
        .cipher_suites = cipher_suites.all,
        //.named_groups = supported_named_groups,
    };

    var buffer: [max_cleartext_len]u8 = undefined;
    var stream_writer: Io.Writer = .fixed(&buffer);
    var h = Handshake{
        .output = &stream_writer,
        .input = undefined,
    };
    try h.initKeys(opt);
    try h.makeClientHello(opt, null);
    try testing.expectEqual(1572 + opt.host.len, h.output.end);
    //try testing.expectEqual(2794 + opt.host.len, h.stream_writer.end);
}

test "handshake verify server finished message" {
    var h: Handshake = brk: {
        var buffer: [1024]u8 = undefined;
        var writer: Io.Writer = .fixed(&buffer);
        var reader: Io.Reader = .fixed(&data12.server_handshake_finished_msgs);
        break :brk .{ .input = &reader, .output = &writer };
    };

    h.cipher_suite = .ECDHE_ECDSA_WITH_AES_128_CBC_SHA;
    h.master_secret = data12.master_secret;

    // add handshake messages to the transcript
    for (data12.handshake_messages) |msg| {
        h.transcript.update(msg[record.header_len..]);
    }

    // expect verify data
    const client_finished = h.transcript.clientFinishedTls12(&h.master_secret);
    try testing.expectEqualSlices(u8, &data12.client_finished, &record.handshakeHeader(.finished, 12) ++ client_finished);

    // init client with prepared key_material
    h.cipher = try Cipher.initTls12(.ECDHE_RSA_WITH_AES_128_CBC_SHA, &data12.key_material, .client);

    // check that server verify data matches calculates from hashes of all handshake messages
    h.transcript.update(&data12.client_finished);
    try h.readServerFlight2();
}

pub const NonBlock = struct {
    const Self = @This();

    // inner sync handshake
    inner: Handshake = undefined,
    opt: Options = undefined,
    state: State = .none,

    const State = enum {
        none,
        init,
        client_flight_1,
        server_flight_1,
        client_flight_2,
        server_flight_2,

        fn next(self: *State) void {
            self.* = @fromBackingInt(@intCast(@backingInt(self.*) + 1));
        }
    };

    pub fn init(opt: Options) Self {
        var inner = Handshake{
            .input = undefined,
            .output = undefined,
        };
        inner.initKeys(opt) catch unreachable;
        return .{
            .inner = inner,
            .opt = opt,
            .state = .init,
        };
    }

    /// Release any heap state owned by the handshake (the optional P-256 verify
    /// table allocated from `opt.table_allocator`). No-op when `table_allocator`
    /// is unset. Call once when the client is no longer needed.
    pub fn deinit(self: *Self) void {
        self.inner.cert.deinit();
    }

    /// Start a new handshake reusing `opt` and any cached certificate state.
    pub fn reset(self: *Self) void {
        const cert_cache = self.inner.cert;
        var inner = Handshake{
            .input = undefined,
            .output = undefined,
        };
        inner.initKeys(self.opt) catch unreachable;
        inner.cert.cached_leaf_sha256 = cert_cache.cached_leaf_sha256;
        inner.cert.cached_host_ok = cert_cache.cached_host_ok;
        inner.cert.cached_leaf_ready = cert_cache.cached_leaf_ready;
        inner.cert.cached_not_before = cert_cache.cached_not_before;
        inner.cert.cached_not_after = cert_cache.cached_not_after;
        inner.cert.cached_leaf_der_len = cert_cache.cached_leaf_der_len;
        inner.cert.cached_trusted_bytes_index = cert_cache.cached_trusted_bytes_index;
        // Intentionally leave inner.cert.now_sec = 0 so expiry is checked against
        // fresh wall-clock time on every reset handshake.
        inner.cert.prewarmed_trusted = cert_cache.prewarmed_trusted;
        inner.cert.table_allocator = cert_cache.table_allocator;
        inner.cert.borrowed_ecdsa_p256_w7_table = cert_cache.borrowed_ecdsa_p256_w7_table;
        inner.cert.owned_ecdsa_p256_w7_table = cert_cache.owned_ecdsa_p256_w7_table;
        if (cert_cache.cached_leaf_ready) {
            inner.cert.pub_key_algo = cert_cache.pub_key_algo;
            inner.cert.ecdsa_p256_pk = cert_cache.ecdsa_p256_pk;
            inner.cert.ecdsa_p256_mul_pc = cert_cache.ecdsa_p256_mul_pc;
            inner.cert.ecdsa_p384_pk = cert_cache.ecdsa_p384_pk;
            inner.cert.ed25519_pk = cert_cache.ed25519_pk;
            inner.cert.rsa_pk = cert_cache.rsa_pk;
            for (cert_cache.pub_key, 0..) |byte, i| inner.cert.pub_key_buf[i] = byte;
            inner.cert.pub_key = inner.cert.pub_key_buf[0..cert_cache.pub_key.len];
        }
        self.inner = inner;
        self.state = .init;
    }

    fn send(self: *Self) !void {
        switch (self.state) {
            .init => {
                try self.inner.clientFlight1(self.opt);
                self.state.next();
            },
            .server_flight_1 => {
                try self.inner.clientFlight2(self.opt);
                self.state.next();
                if (self.done()) self.inner.updateDiagnostic(self.opt, false);
            },
            else => return,
        }
    }

    fn recv(self: *Self) !void {
        const prev: Transcript = self.inner.transcript;
        errdefer self.inner.transcript = prev;

        switch (self.state) {
            .client_flight_1 => {
                try self.inner.serverFlight1(self.opt);
                self.state.next();
            },
            .client_flight_2 => {
                try self.inner.serverFlight2(self.opt);
                self.state.next();
                if (self.done()) self.inner.updateDiagnostic(self.opt, false);
            },
            else => return,
        }
    }

    /// True when handshake is successfully finished
    pub fn done(self: Self) bool {
        return self.state == .server_flight_2 or
            (self.inner.tls_version == .tls_1_3 and self.state == .client_flight_2);
    }

    /// Runs next handshake step.
    pub fn run(
        self: *Self,
        /// Data received from the peer
        recv_buf: []const u8,
        /// Scratch buffer where data to be sent to the peer will be prepared
        send_buf: []u8,
    ) !struct {
        /// Number of bytes consumed from recv_buf
        recv_pos: usize,
        /// Number of bytes prepared in send_buf
        send_pos: usize,
        /// Unused part of the recv_buf,
        unused_recv: []const u8,
        /// Part of the send_buf that should be sent to the peer
        send: []const u8,
    } {
        if (self.done()) return .{
            .recv_pos = 0,
            .send_pos = 0,
            .unused_recv = recv_buf,
            .send = &.{},
        };

        var input: Io.Reader = .fixed(recv_buf);
        var output: Io.Writer = .fixed(send_buf);
        self.inner.input = &input;
        self.inner.output = &output;

        const recv_pos: usize = if (recv_buf.len > 0) brk: {
            self.recv() catch |err| switch (err) {
                error.EndOfStream, error.InputBufferUndersize => break :brk 0,
                else => return err,
            };
            break :brk input.seek;
        } else 0;

        try self.send();

        return .{
            .recv_pos = recv_pos,
            .send_pos = output.end,
            .unused_recv = recv_buf[recv_pos..],
            .send = output.buffered(),
        };
    }

    /// Cipher produced in handshake, null until successful handshake.
    pub fn cipher(self: Self) ?Cipher {
        return if (self.done()) self.inner.cipher else null;
    }

    /// Negotiated ALPN protocol, available after handshake completes.
    pub fn selectedAlpn(self: Self) ?alpn.Protocol {
        return if (self.done()) self.inner.selected_alpn else null;
    }
};

test "nonblock handshake" {
    var buffer: [1024]u8 = undefined;
    var h = NonBlock.init(.{
        .host = "example.ulfheim.net",
        .insecure_skip_verify = true,
        .root_ca = .empty,
        .cipher_suites = &[_]CipherSuite{CipherSuite.AES_256_GCM_SHA384},
        .named_groups = &[_]proto.NamedGroup{.x25519},
    });
    { // update secrets to well known from example
        h.inner.client_random = data13.client_random;
        h.inner.dh_kp.x25519_kp = .{
            .public_key = data13.client_public_key,
            .secret_key = data13.client_private_key,
        };
    }

    const expected_client_flight_1 = testu.hexToBytes(
        \\ 16 03 03 00 9c
        \\ 01 00 00 98
        \\ 03 03
        \\ 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
        \\ 00
        \\ 00 02 13 02
        \\ 01 00
        \\ 00 6d
        \\ 00 2b 00 03 02 03 04
        \\ 00 0d 00 14 00 12 04 03 05 03 08 04 08 05 08 06 08 07 02 01 04 01 05 01
        \\ 00 0a 00 04 00 02 00 1d 00 33 00 26 00 24 00 1d 00 20
        \\ 35 80 72 d6 36 58 80 d1 ae ea 32 9a df 91 21 38 38 51 ed 21 a2 8e 3b 75 e9 65 d0 d2 cd 16 62 54
        \\ 00 00 00 18 00 16 00 00 13 65 78 61 6d 70 6c 65 2e 75 6c 66 68 65 69 6d 2e 6e 65 74
    );

    var res = try h.run(&.{}, &buffer);
    try testing.expectEqualSlices(u8, &expected_client_flight_1, res.send);

    { // update transcript to well known from example
        h.inner.transcript = .{};
        h.inner.transcript.update(data13.client_hello[record.header_len..]);
    }

    // Parsing partial server flight consumes nothing
    var i: usize = 1;
    while (i < data13.server_flight_1.len) : (i += 16) {
        //for (1..data13.server_flight_1.len - 1) |i| {
        res = try h.run(data13.server_flight_1[0..i], &.{});
        try testing.expectEqual(0, res.recv_pos);
        try testing.expectEqual(i, res.unused_recv.len);
    }

    res = try h.run(&(data13.server_flight_1 ++ "dummy footer".*), &buffer);
    {
        try testing.expectEqual(data13.server_flight_1.len, res.recv_pos); // footer is not touched
        try testing.expectEqual(.tls_1_3, h.inner.tls_version);
        try testing.expectEqual(.x25519, h.inner.named_group);
        try testing.expectEqualSlices(u8, &data13.server_random, &h.inner.server_random);
        try testing.expectEqual(.AES_256_GCM_SHA384, h.inner.cipher_suite);
        try testing.expectEqualSlices(u8, &data13.server_pub_key, h.inner.server_pub_key);
        try testing.expect(h.done());
        try testing.expectEqualSlices(u8, &data13.client_flight_2, res.send);
    }

    // When done pushing more data is noop
    res = try h.run(&("dummy footer".*), &buffer);
    try testing.expectEqual(0, res.recv_pos);
    try testing.expectEqual(0, res.send_pos);
    try testing.expect(h.done());
}

test "psk resumption verifies client hello binder" {
    const ServerNonBlock = @import("handshake_server.zig").NonBlock;
    const ServerOptions = @import("handshake_server.zig").Options;
    const session_ticket = @import("session_ticket.zig");

    const allocator = testing.allocator;
    const keys = session_ticket.TicketKeys.random();
    var master_secret: [48]u8 = @splat(0xAB);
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

    var resumption = Options.SessionResumption.init(allocator);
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

    const groups = &[_]proto.NamedGroup{.x25519};
    const ciphers = &[_]CipherSuite{.AES_128_GCM_SHA256};
    const client_opt = Options{
        .host = "localhost",
        .root_ca = .empty,
        .insecure_skip_verify = true,
        .cipher_suites = ciphers,
        .named_groups = groups,
        .session_resumption = &resumption,
        .early_data = "early-bytes",
    };
    const server_opt = ServerOptions{
        .auth = null,
        .cipher_suites = ciphers,
        .named_groups = groups,
        .session_tickets = .{ .keys = keys },
        .send_hello_retry_for_preferred_group = false,
    };

    var out_buf: [8192]u8 = undefined;
    var out_writer: Io.Writer = .fixed(&out_buf);
    var client: Handshake = .{ .input = undefined, .output = &out_writer };
    try client.initKeys(client_opt);
    const ticket = resumption.tickets.items[0];
    client.transcript.use(.sha256);
    client.transcript.setPreSharedSecret(ticket.secret, ticket.nonce);
    try client.makeClientHello(client_opt, ticket);

    var sc_buf: [max_ciphertext_record_len]u8 = undefined;
    var server = ServerNonBlock.init(server_opt);
    _ = try server.run(out_writer.buffered(), &sc_buf);
    try testing.expect(server.inner.psk_resumed);
}

test "note about sizes" {
    // values valid only for 64 bit platform, so skip in ci
    if (true) return error.SkipZigTest;

    try testing.expectEqual(18928, @sizeOf(Handshake));
    try testing.expectEqual(19072, @sizeOf(NonBlock));
    try testing.expectEqual(14384, @sizeOf(DhKeyPair));
    try testing.expectEqual(136, @sizeOf(Options));
    try testing.expectEqual(2792, @sizeOf(CertKeyPair));
    try testing.expectEqual(1736, @sizeOf(CertificateParser));
    try testing.expectEqual(48, @sizeOf(cert.Bundle));
    try testing.expectEqual(208, @sizeOf(Cipher));
}
