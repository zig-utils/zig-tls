//! One TLS connection as a state machine in memory: ciphertext goes in with
//! `feed` and is taken from `out`, plain text goes in with `write` and is taken
//! from `plain`. Nothing here blocks, knows sockets, or calls back: where the
//! owner has to decide something the session waits, see `Wait`.
const std = @import("std");
const kx = @import("kx.zig");
const kdf = @import("kdf.zig");
const wire = @import("wire.zig");
const der = @import("der.zig");
const x509 = @import("x509.zig");
const ossl = @import("ossl.zig");
const saved = @import("saved.zig");
const suites = @import("suites.zig");
const verify = @import("verify.zig");
const context = @import("context.zig");
const client = @import("client.zig");
const server = @import("server.zig");
const random = @import("../random.zig");
const Protection = @import("protection.zig").Protection;
const protection = @import("protection.zig");

const Allocator = std.mem.Allocator;
const Certificate = x509.Certificate;
const Context = context.Context;
const Queue = wire.Queue;
const Secret = kdf.Secret;

pub const Side = enum { client, server };

pub const Options = struct {
    /// A client: the name to ask for, which must not be an address.
    server_name: []const u8 = "",
    /// Protocols, each behind the byte of its length.
    alpn: []const u8 = "",
    /// Wait after the ClientHello for `resolveSni` and `resolveAlpn`.
    ask_sni: bool = false,
    ask_alpn: bool = false,
    /// A client: wait for `resolveVerify` once the server's chain is checked, so
    /// that a refused server never gets a certificate nor a Finished.
    ask_verify: bool = false,
    /// A server: want a certificate, and refuse a client without one.
    request_cert: bool = false,
    require_cert: bool = false,
    request_ocsp: bool = false,
    keylog: bool = false,
    /// What `Saved.write` gave for an earlier session with this server.
    session: []const u8 = "",
    max_fragment: u16 = protection.max_plaintext,
};

pub const Wait = enum { none, sni, alpn, verify };

pub const State = enum {
    start,
    // client
    server_hello,
    encrypted_extensions,
    certificate_request,
    server_certificate,
    server_certificate_verify,
    server_finished,
    certificate12,
    key_exchange12,
    hello_done12,
    change_cipher12,
    // server
    client_hello,
    client_hello_again,
    client_certificate,
    client_certificate_verify,
    client_finished,
    client_key_exchange12,
    // both
    finished12,
    connected,
};

/// What only the handshake needs; freed after it.
pub const Handshake = struct {
    hello: []u8 = &.{},
    session_id: [32]u8 = undefined,
    session_id_len: u8 = 0,
    shares: [2]?kx.KeyShare = @splat(null),
    group: ?kx.Group = null,
    retried: bool = false,
    cookie: []u8 = &.{},
    /// Of the peer, in its order.
    sigalgs: []context.Scheme = &.{},
    offered: ?saved.Saved = null,
    /// What came with `ticket`.
    lifetime_hint: u32 = 0,
    /// What `offered` borrows from on a server.
    offered_bytes: []u8 = &.{},
    ticket: []u8 = &.{},
    prefix_len: usize = 0,
    certificate_requested: bool = false,
    ticket_expected: bool = false,
    ocsp_expected: bool = false,
    client_wants_tickets: bool = false,
    client_groups: bool = false,
    /// Secrets of the schedule of TLS 1.3 on the way to the next step.
    secret: Secret = .{},
    client_secret: Secret = .{},
    server_secret: Secret = .{},
    /// Keys of TLS 1.2 until ChangeCipherSpec switches to them.
    next_read: ?Protection = null,
    next_write: ?Protection = null,
    skip_early_data: usize = 0,
    identity: ?*const context.Identity = null,
    scheme: context.Scheme = 0,

    fn deinit(h: *Handshake, gpa: Allocator) void {
        gpa.free(h.hello);
        gpa.free(h.cookie);
        gpa.free(h.sigalgs);
        std.crypto.secureZero(u8, h.offered_bytes);
        gpa.free(h.offered_bytes);
        gpa.free(h.ticket);
        std.crypto.secureZero(u8, std.mem.asBytes(h));
        gpa.destroy(h);
    }
};

pub const Error = anyerror;

pub const Session = struct {
    gpa: Allocator,
    side: Side,
    options: Options,
    /// `context` may change with the name asked for, `listener` holds the ticket keys.
    context: *Context,
    listener: *Context,
    state: State = .start,
    wait: Wait = .none,
    h: ?*Handshake,

    in: Queue = .{},
    messages: Queue = .{},
    out: Queue = .{},
    plain: Queue = .{},
    keylog: Queue = .{},
    /// Handshake messages not yet in a record.
    flight: wire.Writer,

    read: ?Protection = null,
    write_keys: ?Protection = null,
    read_secret: Secret = .{},
    write_secret: Secret = .{},
    /// The master secret, or the exporter secret of TLS 1.3.
    master: Secret = .{},
    exporter: Secret = .{},
    resumption: Secret = .{},
    client_random: [32]u8 = undefined,
    server_random: [32]u8 = undefined,
    extended_master_secret: bool = false,

    /// Every message so far, until no signature can ask for it any more.
    transcript: std.ArrayList(u8) = .empty,
    hasher: ?kdf.Hasher = null,

    version: u16 = 0,
    suite: ?*const suites.Suite = null,
    group: ?kx.Group = null,
    resumed: bool = false,
    alpn: []const u8 = "",
    /// What the client asked for, once a server knows it.
    server_name: []const u8 = "",
    peer_chain: std.ArrayList(*Certificate) = .empty,
    /// The leaf up to an anchor, as far as it was found.
    verified_chain: std.ArrayList(*Certificate) = .empty,
    verify_code: verify.Code = .ok,
    ocsp_response: []const u8 = "",
    /// Of the peer, kept for `getSharedSigalgs`.
    peer_sigalgs: []const context.Scheme = &.{},
    finished_sent: Secret = .{},
    finished_received: Secret = .{},
    /// The session as it can be resumed now, and how many times it changed.
    current: ?[]u8 = null,
    session_count: u32 = 0,
    /// Tickets of TLS 1.3 go out with the first thing that a server says: a client that left by then would answer them
    /// with a reset, over what it was sent and has not read.
    tickets_due: bool = false,

    failure: ?ossl.Failure = null,
    /// `resolveVerify(false)`: the peer hears nothing about it.
    rejected: bool = false,
    read_closed: bool = false,
    write_closed: bool = false,
    warnings: u8 = 0,
    empty_records: u8 = 0,
    key_updates: u8 = 0,
    out_of_memory: bool = false,

    pub fn create(gpa: Allocator, side: Side, ctx: *Context, options: Options) Allocator.Error!*Session {
        const s = try gpa.create(Session);
        errdefer gpa.destroy(s);
        const h = try gpa.create(Handshake);
        h.* = .{};
        s.* = .{
            .gpa = gpa,
            .side = side,
            .options = options,
            .context = ctx.ref(),
            .listener = ctx.ref(),
            .h = h,
            .flight = .{ .gpa = gpa },
        };
        errdefer s.release();
        s.options.server_name = "";
        s.options.alpn = "";
        s.options.session = "";
        s.options.server_name = try gpa.dupe(u8, options.server_name);
        s.options.alpn = try gpa.dupe(u8, options.alpn);
        s.options.session = try gpa.dupe(u8, options.session);
        return s;
    }

    pub fn destroy(s: *Session) void {
        s.release();
        s.gpa.destroy(s);
    }

    fn release(s: *Session) void {
        const gpa = s.gpa;
        s.endHandshake();
        s.context.unref();
        s.listener.unref();
        inline for (.{ &s.in, &s.messages, &s.out, &s.plain, &s.keylog }) |q| q.deinit(gpa);
        s.flight.deinit();
        s.transcript.deinit(gpa);
        inline for (.{ s.options.server_name, s.options.alpn, s.alpn, s.server_name, s.ocsp_response }) |b| gpa.free(b);
        gpa.free(s.peer_sigalgs);
        if (s.current) |c| wipe(gpa, c);
        wipe(gpa, s.options.session);
        s.clearChains();
        s.peer_chain.deinit(gpa);
        s.verified_chain.deinit(gpa);
        inline for (.{ &s.read, &s.write_keys }) |p| if (p.*) |*k| k.deinit();
        inline for (.{ &s.read_secret, &s.write_secret, &s.master, &s.exporter, &s.resumption }) |x| std.crypto.secureZero(u8, &x.buf);
    }

    fn clearChains(s: *Session) void {
        for (s.peer_chain.items) |c| c.unref();
        for (s.verified_chain.items) |c| c.unref();
        s.peer_chain.items.len = 0;
        s.verified_chain.items.len = 0;
    }

    // What the owner calls.

    /// A client speaks first.
    pub fn start(s: *Session) void {
        if (s.state != .start) return;
        if (s.side == .server) {
            s.state = .client_hello;
            return;
        }
        s.guard(client.sendHello(s));
    }

    pub fn feed(s: *Session, bytes: []const u8) void {
        if (s.dead()) return;
        // Nobody reads while the owner makes up its mind, and a peer has little to say before it hears from us.
        if (s.wait != .none and s.in.slice().len + bytes.len > max_waiting) return s.fail(error.EXCESS_HANDSHAKE_DATA);
        s.in.append(s.gpa, bytes) catch |err| return s.fail(err);
        s.guard(s.pump());
    }

    pub fn dead(s: *const Session) bool {
        return s.failure != null or s.rejected or s.read_closed;
    }

    pub fn connected(s: *const Session) bool {
        return s.state == .connected;
    }

    pub const WriteError = error{ NotConnected, Closed, OutOfMemory };

    pub fn write(s: *Session, bytes: []const u8) WriteError!void {
        if (s.write_closed or s.failure != null or s.rejected) return error.Closed;
        if (!s.connected()) return error.NotConnected;
        s.sendTickets() catch return error.OutOfMemory;
        var rest = bytes;
        // TLS 1.0 starts a record with an IV that everybody saw. Behind a record with one byte and its MAC, whoever
        // chooses what is written cannot choose what is encrypted with it (BEAST).
        var is_first = s.version == suites.tls10;
        while (rest.len > 0) {
            const n = if (is_first) 1 else @min(rest.len, s.options.max_fragment);
            is_first = false;
            // Well below what the ciphers stand under one key (RFC 8446, 5.5).
            if (s.version == suites.tls13 and s.write_keys.?.sequence >= 1 << 23) try s.updateKeys(false);
            try s.seal(23, rest[0..n]);
            rest = rest[n..];
        }
    }

    fn sendTickets(s: *Session) Error!void {
        if (!s.tickets_due) return;
        s.tickets_due = false;
        try server.sendTickets13(s);
    }

    /// Says that nothing more will be written. Reading goes on.
    pub fn shutdown(s: *Session) void {
        if (s.write_closed or s.failure != null or s.rejected or !s.connected()) return;
        s.sendTickets() catch {};
        s.write_closed = true;
        s.seal(21, &.{ 1, 0 }) catch {};
    }

    /// The answer to `Wait.sni`: another context, or null to stay with this one.
    pub fn resolveSni(s: *Session, chosen: ?*Context) void {
        if (s.wait != .sni) return;
        if (chosen) |c| {
            _ = c.ref();
            s.context.unref();
            s.context = c;
        }
        s.wait = .none;
        s.resumeWith(server.afterSni(s));
    }

    /// The answer to `Wait.alpn`: one of `offeredAlpn`, or null to refuse.
    pub fn resolveAlpn(s: *Session, protocol: ?[]const u8) void {
        if (s.wait != .alpn) return;
        s.wait = .none;
        const chosen = protocol orelse return s.resumeWith(error.NO_APPLICATION_PROTOCOL);
        s.setAlpn(chosen) catch |err| return s.fail(err);
        s.resumeWith(server.afterAlpn(s));
    }

    /// The answer to `Wait.verify`.
    pub fn resolveVerify(s: *Session, accept: bool) void {
        if (s.wait != .verify) return;
        if (!accept) {
            s.wait = .none;
            s.rejected = true;
            s.flight.list.items.len = 0;
            return;
        }
        s.wait = .none;
        s.resumeWith(client.afterVerify(s));
    }

    fn resumeWith(s: *Session, step: Error!void) void {
        step catch |err| return s.fail(err);
        if (s.wait == .none) s.guard(s.pump());
    }

    /// Ends the handshake for a reason of the owner's own.
    pub fn abort(s: *Session, alert: u8) void {
        if (s.dead()) return;
        s.failWith(alert, .of(error.CONNECTION_REJECTED));
    }

    /// Protocols the client offered, each behind the byte of its length.
    pub fn offeredAlpn(s: *Session) []const u8 {
        return if (s.h) |h| server.offeredAlpn(h.hello) else "";
    }

    pub fn exportKey(s: *const Session, out: []u8, label: []const u8, key_context: ?[]const u8) error{ NotConnected, TooLong }!void {
        if (!s.connected()) return error.NotConnected;
        const hash = s.suite.?.hash;
        if (s.version == suites.tls13) {
            if (label.len > 249 or out.len > 255 * hash.len()) return error.TooLong;
            const secret = kdf.deriveSecret(hash, &s.exporter, label, &kdf.digest(hash, ""));
            return kdf.expandLabel(hash, &secret, "exporter", kdf.digest(hash, key_context orelse "").slice(), out);
        }
        const c = key_context orelse return kdf.prf(s.prfHash(), s.master.slice(), label, &.{ &s.client_random, &s.server_random }, out);
        if (c.len > 0xffff) return error.TooLong;
        const len = [2]u8{ @intCast(c.len >> 8), @truncate(c.len) };
        kdf.prf(s.prfHash(), s.master.slice(), label, &.{ &s.client_random, &s.server_random, &len, c }, out);
    }

    // Records.

    fn guard(s: *Session, result: Error!void) void {
        result catch |err| s.fail(err);
    }

    pub fn fail(s: *Session, err: Error) void {
        if (err == error.OutOfMemory) s.out_of_memory = true;
        s.failWith(alertOf(err, s.version), .of(err));
    }

    fn failWith(s: *Session, alert: ?u8, failure: ossl.Failure) void {
        if (s.failure != null) return;
        s.wait = .none;
        if (alert) |a| if (!s.write_closed) {
            s.flight.list.items.len = 0;
            s.seal(21, &.{ 2, a }) catch {};
        };
        s.failure = failure;
        s.in.consume(s.gpa, s.in.slice().len);
    }

    fn pump(s: *Session) Error!void {
        while (s.wait == .none and !s.dead()) {
            if (s.nextMessage()) |message| {
                const len = message.len;
                try s.onMessage(message);
                if (s.dead()) return;
                s.messages.consume(s.gpa, len);
                continue;
            }
            if (s.messages.slice().len >= 4 and s.messageLen() > max_message) return error.EXCESSIVE_MESSAGE_SIZE;
            if (!try s.nextRecord()) return;
        }
    }

    const max_message = 1 << 17;

    fn messageLen(s: *Session) usize {
        return std.mem.readInt(u24, s.messages.slice()[1..4], .big);
    }

    fn nextMessage(s: *Session) ?[]const u8 {
        const have = s.messages.slice();
        if (have.len < 4) return null;
        const len = 4 + s.messageLen();
        return if (have.len < len) null else have[0..len];
    }

    /// Whether there was a whole record.
    fn nextRecord(s: *Session) Error!bool {
        const have = s.in.slice();
        if (have.len < protection.header_len) return false;
        const content_type = have[0];
        const version = std.mem.readInt(u16, have[1..3], .big);
        const len = std.mem.readInt(u16, have[3..5], .big);
        if (s.version == 0) {
            if (s.side == .server) {
                // The usual mix-ups deserve a name of their own.
                for ([_][]const u8{ "GET ", "POST ", "HEAD ", "PUT " }) |verb| {
                    if (std.mem.startsWith(u8, have, verb)) return error.HTTP_REQUEST;
                }
                if (std.mem.startsWith(u8, have, "CONNE")) return error.HTTPS_PROXY_REQUEST;
            }
            if (version >> 8 != 3) return error.WRONG_VERSION_NUMBER;
        } else if (version != @min(s.version, suites.tls12) and !(s.version == suites.tls13 and version >> 8 == 3)) return error.WRONG_VERSION_NUMBER;
        if (len > protection.max_plaintext + @as(usize, if (s.read == null) 0 else protection.max_expansion)) return error.ENCRYPTED_LENGTH_TOO_LONG;
        if (have.len < protection.header_len + @as(usize, len)) return false;
        const record = have[0 .. protection.header_len + @as(usize, len)];
        try s.onRecord(content_type, record);
        if (!s.dead()) s.in.consume(s.gpa, record.len);
        return true;
    }

    fn onRecord(s: *Session, outer: u8, record: []u8) Error!void {
        var content_type = outer;
        var body = record[protection.header_len..];
        if (s.version == suites.tls13 and outer == 20 and s.h != null) {
            // Only there to please middleboxes (RFC 8446, D.4).
            if (body.len != 1 or body[0] != 1) return error.UNEXPECTED_RECORD;
            return;
        }
        if (s.h) |h| if (outer == 23 and h.skip_early_data > 0 and s.read == null) {
            if (body.len > h.skip_early_data) return error.TOO_MUCH_SKIPPED_EARLY_DATA;
            h.skip_early_data -= body.len;
            return;
        };
        if (s.read) |*keys| {
            if (s.version == suites.tls13 and outer != 23) return error.INVALID_OUTER_RECORD_TYPE;
            const opened = keys.open(record) catch {
                if (s.h) |h| if (h.skip_early_data >= body.len and body.len > 0) {
                    h.skip_early_data -= body.len;
                    return;
                };
                return error.DECRYPTION_FAILED_OR_BAD_RECORD_MAC;
            };
            if (s.h) |h| h.skip_early_data = 0;
            content_type = opened.type;
            body = opened.plain;
            if (body.len > protection.max_plaintext) return error.ENCRYPTED_LENGTH_TOO_LONG;
        }
        if (body.len == 0 and content_type != 23) return error.BAD_PACKET_LENGTH;
        if (body.len == 0) {
            s.empty_records += 1;
            if (s.empty_records > 32) return error.TOO_MANY_EMPTY_FRAGMENTS;
        } else s.empty_records = 0;
        // A message must not be cut by records of another type.
        if (content_type != 22 and s.messages.slice().len > 0) return error.UNEXPECTED_RECORD;
        switch (content_type) {
            20 => try s.onChangeCipherSpec(body),
            21 => try s.onAlert(body),
            22 => {
                if (s.version == suites.tls13 and s.read == null and s.state != .client_hello_again and s.state != .server_hello) return error.UNEXPECTED_RECORD;
                try s.messages.append(s.gpa, body);
            },
            23 => {
                if (!s.connected()) return if (s.version == 0) error.UNEXPECTED_RECORD else error.APP_DATA_IN_HANDSHAKE;
                s.key_updates = 0;
                try s.plain.append(s.gpa, body);
            },
            else => return error.UNEXPECTED_RECORD,
        }
    }

    fn onAlert(s: *Session, body: []const u8) Error!void {
        if (body.len != 2) return error.BAD_ALERT;
        const level, const number = .{ body[0], body[1] };
        if (number == 0 and level == 1) {
            s.read_closed = true;
            return;
        }
        const tls13 = s.version == suites.tls13;
        if (level == 1 and (!tls13 or number == 90)) {
            s.warnings += 1;
            if (s.warnings > 4) return error.TOO_MANY_WARNING_ALERTS;
            return;
        }
        if (level != 1 and level != 2) return error.UNKNOWN_ALERT_TYPE;
        s.failWith(null, .alert(number));
    }

    fn onChangeCipherSpec(s: *Session, body: []const u8) Error!void {
        if (body.len != 1 or body[0] != 1) return error.BAD_CHANGE_CIPHER_SPEC;
        if (s.state != .change_cipher12) {
            // A client may send this before it knows that the version is 1.3.
            if (s.version == 0 and s.side == .client) return error.UNEXPECTED_RECORD;
            if (s.state == .client_hello_again) return;
            return error.UNEXPECTED_RECORD;
        }
        const h = s.h.?;
        if (h.next_read == null) return error.UNEXPECTED_RECORD;
        s.setRead(h.next_read.?);
        h.next_read = null;
        s.state = .finished12;
    }

    /// Protects one record.
    fn seal(s: *Session, content_type: u8, bytes: []const u8) Allocator.Error!void {
        const keys = if (s.write_keys) |*k| k else {
            const record = try s.out.extend(s.gpa, protection.header_len + bytes.len);
            record[0] = content_type;
            // The first ClientHello says 1.0 for the sake of old servers.
            const version: u16 = if (s.version == 0) suites.tls10 else @min(s.version, suites.tls12);
            std.mem.writeInt(u16, record[1..3], version, .big);
            std.mem.writeInt(u16, record[3..5], @intCast(bytes.len), .big);
            @memcpy(record[protection.header_len..], bytes);
            return;
        };
        keys.seal(try s.out.extend(s.gpa, keys.sealedLen(bytes.len)), content_type, bytes);
    }

    pub fn sendChangeCipherSpec(s: *Session) Allocator.Error!void {
        try s.flushFlight();
        // Under TLS 1.3 it is plain even when there are keys.
        const keys = s.write_keys;
        s.write_keys = null;
        try s.seal(20, &.{1});
        s.write_keys = keys;
    }

    pub fn setRead(s: *Session, keys: Protection) void {
        if (s.read) |*old| old.deinit();
        s.read = keys;
    }

    pub fn setWrite(s: *Session, keys: Protection) void {
        if (s.write_keys) |*old| old.deinit();
        s.write_keys = keys;
    }

    /// Nothing of a flight may go over to new keys.
    pub fn noMoreMessages(s: *Session, message: []const u8) Error!void {
        if (s.messages.slice().len != message.len) return error.EXCESS_HANDSHAKE_DATA;
    }

    // Handshake messages.

    fn onMessage(s: *Session, message: []const u8) Error!void {
        if (s.connected()) return s.afterHandshake(message);
        return if (s.side == .client) client.onMessage(s, message) else server.onMessage(s, message);
    }

    /// Starts a message in the flight; `finish` ends it.
    pub fn begin(s: *Session, message_type: u8) Allocator.Error!usize {
        try s.flight.int(u8, message_type);
        return s.flight.open(u24);
    }

    pub fn finish(s: *Session, at: usize) wire.Writer.Error!void {
        try s.flight.close(u24, at);
        try s.note(s.flight.list.items[at - 4 ..]);
    }

    pub fn flushFlight(s: *Session) Allocator.Error!void {
        var rest: []const u8 = s.flight.list.items;
        while (rest.len > 0) {
            const n = @min(rest.len, s.options.max_fragment);
            try s.seal(22, rest[0..n]);
            rest = rest[n..];
        }
        s.flight.list.items.len = 0;
    }

    /// Adds a message to the transcript.
    pub fn note(s: *Session, message: []const u8) Allocator.Error!void {
        if (s.h == null) return;
        try s.transcript.appendSlice(s.gpa, message);
        if (s.hasher) |*x| x.update(message);
    }

    pub fn prfHash(s: *const Session) x509.Hash {
        return if (s.version < suites.tls12) .md5_sha1 else s.suite.?.hash;
    }

    pub fn startHash(s: *Session) void {
        s.hasher = .init(s.prfHash());
        s.hasher.?.update(s.transcript.items);
    }

    pub fn transcriptHash(s: *const Session) Secret {
        return s.hasher.?.peek();
    }

    /// Puts the hash of the first ClientHello in its place (RFC 8446, 4.4.1).
    pub fn foldHello(s: *Session) Allocator.Error!void {
        const digest = kdf.digest(s.suite.?.hash, s.transcript.items);
        s.transcript.items.len = 0;
        try s.transcript.appendSlice(s.gpa, &.{ 254, 0, 0, digest.len });
        try s.transcript.appendSlice(s.gpa, digest.slice());
    }

    pub fn log(s: *Session, label: []const u8, secret: *const Secret) Allocator.Error!void {
        if (!s.options.keylog) return;
        const random_hex = std.fmt.bytesToHex(s.client_random, .lower);
        var line: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&line);
        w.print("{s} {s} {x}\n", .{ label, &random_hex, secret.slice() }) catch unreachable;
        try s.keylog.append(s.gpa, w.buffered());
    }

    /// The peer's leaf and what came with it, checked against the store.
    pub fn checkChain(s: *Session) Error!void {
        if (s.peer_chain.items.len == 0) return;
        const store = s.context.store;
        var result = try verify.verify(s.gpa, s.peer_chain.items[0], .{
            .store = store,
            .untrusted = s.peer_chain.items[1..],
            .purpose = if (s.side == .client) .server else .client,
            .now = context.now(),
        });
        defer result.chain.deinit(s.gpa);
        s.verify_code = result.code;
        for (s.verified_chain.items) |c| c.unref();
        s.verified_chain.items.len = 0;
        try s.verified_chain.ensureTotalCapacity(s.gpa, result.chain.items.len);
        for (result.chain.items) |c| s.verified_chain.appendAssumeCapacity(c.ref());
    }

    /// The certificates of a Certificate message; those of TLS 1.3 have extensions.
    pub fn readChain(s: *Session, r: *wire.Reader) Error!void {
        s.clearChains();
        var list = try r.sub(u24);
        while (!list.done()) {
            const bytes = try list.vec(u24);
            const cert = Certificate.create(s.gpa, bytes) catch |err| return switch (err) {
                error.InvalidDer => if (s.peer_chain.items.len == 0) error.CANNOT_PARSE_LEAF_CERT else error.DECODE_ERROR,
                error.OutOfMemory => error.OutOfMemory,
            };
            s.peer_chain.append(s.gpa, cert) catch |err| {
                cert.unref();
                return err;
            };
            if (s.version != suites.tls13) continue;
            var extensions = try list.sub(u16);
            while (!extensions.done()) {
                const id = try extensions.int(u16);
                var value = try extensions.sub(u16);
                if (id == 5 and s.side == .client and s.options.request_ocsp) {
                    if (s.peer_chain.items.len == 1) try s.setOcsp(&value);
                } else return error.UNEXPECTED_EXTENSION;
            }
        }
    }

    pub fn setOcsp(s: *Session, r: *wire.Reader) Error!void {
        if (try r.int(u8) != 1) return error.DECODE_ERROR;
        const response = try r.vec(u24);
        try r.end();
        const copy = try s.gpa.dupe(u8, response);
        s.gpa.free(s.ocsp_response);
        s.ocsp_response = copy;
    }

    /// The certificates of an identity, as a whole Certificate message.
    pub fn sendCertificate(s: *Session, identity: ?*const context.Identity, request_context: []const u8) Error!void {
        const at = try s.begin(11);
        const tls13 = s.version == suites.tls13;
        if (tls13) try s.flight.vec(u8, request_context);
        const list = try s.flight.open(u24);
        if (identity) |id| for (id.chain) |cert| {
            try s.flight.vec(u24, cert.der);
            if (tls13) try s.flight.int(u16, 0);
        };
        try s.flight.close(u24, list);
        try s.finish(at);
    }

    /// What a CertificateVerify of TLS 1.3 signs.
    pub fn signedContent(buf: *[64 + 34 + kdf.max_digest]u8, side: Side, digest: *const Secret) []const u8 {
        @memset(buf[0..64], ' ');
        const label = if (side == .server) "TLS 1.3, server CertificateVerify\x00" else "TLS 1.3, client CertificateVerify\x00";
        buf[64..][0..34].* = label.*;
        @memcpy(buf[98..][0..digest.len], digest.slice());
        return buf[0 .. 98 + digest.len];
    }

    pub fn sendCertificateVerify13(s: *Session, identity: *const context.Identity, scheme: context.Scheme) Error!void {
        var content: [64 + 34 + kdf.max_digest]u8 = undefined;
        const digest = s.transcriptHash();
        const at = try s.begin(15);
        try s.flight.int(u16, scheme);
        try s.signInto(identity, scheme, &.{signedContent(&content, s.side, &digest)});
        try s.finish(at);
    }

    pub fn signInto(s: *Session, identity: *const context.Identity, scheme: context.Scheme, parts: []const []const u8) Error!void {
        const algorithm, _ = context.algorithmOf(scheme).?;
        try s.signWith(identity, algorithm, parts);
    }

    pub fn signWith(s: *Session, identity: *const context.Identity, algorithm: x509.SignatureAlgorithm, parts: []const []const u8) Error!void {
        var buf: [@import("keys.zig").max_signature]u8 = undefined;
        const signature = identity.key.?.sign(algorithm, parts, &buf) catch return error.PRIVATE_KEY_OPERATION_FAILED;
        try s.flight.vec(u16, signature);
    }

    pub fn checkCertificateVerify13(s: *Session, message: []const u8) Error!void {
        var r: wire.Reader = .{ .bytes = message[4..] };
        const scheme = try r.int(u16);
        const signature = try r.vec(u16);
        try r.end();
        if (std.mem.indexOfScalar(context.Scheme, s.context.sigalgs, scheme) == null) return error.WRONG_SIGNATURE_TYPE;
        const key = s.peer_chain.items[0].key orelse return error.UNSUPPORTED_ALGORITHM;
        if (!context.schemeFits(scheme, key.type, suites.tls13)) return error.WRONG_SIGNATURE_TYPE;
        var content: [64 + 34 + kdf.max_digest]u8 = undefined;
        const digest = s.transcriptHash();
        const algorithm, _ = context.algorithmOf(scheme).?;
        const peer: Side = if (s.side == .client) .server else .client;
        key.verify(algorithm, &.{signedContent(&content, peer, &digest)}, signature) catch return error.BAD_SIGNATURE;
    }

    /// Of an identity and what the peer can verify, the first scheme we would use.
    pub fn chooseScheme(s: *const Session, identity: *const context.Identity, version: u16) ?context.Scheme {
        for (s.context.signing) |scheme| {
            if (!context.schemeFits(scheme, std.meta.activeTag(identity.key.?), version)) continue;
            if (std.mem.indexOfScalar(context.Scheme, s.h.?.sigalgs, scheme) == null) continue;
            // PSS with SHA-512 does not fit under a key of 1024 bits.
            if (scheme == 0x0806 and identity.key.?.rsa.public.size() < 130) continue;
            return scheme;
        }
        return null;
    }

    pub fn readSchemes(s: *Session, r: *wire.Reader) Error!void {
        var list = try r.sub(u16);
        const n = list.bytes.len / 2;
        if (n == 0 or list.bytes.len % 2 != 0) return error.DECODE_ERROR;
        const out = try s.gpa.alloc(context.Scheme, n);
        for (out) |*o| o.* = list.int(u16) catch unreachable;
        s.gpa.free(s.h.?.sigalgs);
        s.h.?.sigalgs = out;
    }

    // The schedule of TLS 1.3.

    pub fn finishedMac(s: *const Session, secret: *const Secret) Secret {
        const hash = s.suite.?.hash;
        var key: Secret = .zeroes(hash);
        kdf.expandLabel(hash, secret, "finished", "", key.buf[0..key.len]);
        return kdf.hmac(hash, key.slice(), &.{s.transcriptHash().slice()});
    }

    pub fn sendFinished13(s: *Session, secret: *const Secret) Error!void {
        s.finished_sent = s.finishedMac(secret);
        const at = try s.begin(20);
        try s.flight.bytes(s.finished_sent.slice());
        try s.finish(at);
    }

    pub fn checkFinished13(s: *Session, message: []const u8, secret: *const Secret) Error!void {
        const want = s.finishedMac(secret);
        try s.compareFinished(message[4..], &want);
    }

    fn compareFinished(s: *Session, got: []const u8, want: *const Secret) Error!void {
        var diff: u8 = @intFromBool(got.len != want.len);
        if (diff == 0) for (got, want.slice()) |x, y| {
            diff |= x ^ y;
        };
        if (diff != 0) return error.DIGEST_CHECK_FAILED;
        s.finished_received = want.*;
    }

    /// Early secret to handshake secret: the keys that hide the rest of the handshake.
    pub fn handshakeSecrets(s: *Session, psk: []const u8, shared: []const u8) Error!void {
        const h = s.h.?;
        const hash = s.suite.?.hash;
        const empty = kdf.digest(hash, "");
        const zero: Secret = .zeroes(hash);
        const early = kdf.extract(hash, &zero, if (psk.len > 0) psk else zero.slice());
        const secret = kdf.extract(hash, &kdf.deriveSecret(hash, &early, "derived", &empty), shared);
        const transcript = s.transcriptHash();
        h.client_secret = kdf.deriveSecret(hash, &secret, "c hs traffic", &transcript);
        h.server_secret = kdf.deriveSecret(hash, &secret, "s hs traffic", &transcript);
        h.secret = kdf.extract(hash, &kdf.deriveSecret(hash, &secret, "derived", &empty), zero.slice());
        try s.log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", &h.client_secret);
        try s.log("SERVER_HANDSHAKE_TRAFFIC_SECRET", &h.server_secret);
    }

    pub const Traffic = struct { client: Secret, server: Secret };

    /// Once the server's Finished is in the transcript.
    pub fn applicationSecrets(s: *Session) Error!Traffic {
        const h = s.h.?;
        const hash = s.suite.?.hash;
        const transcript = s.transcriptHash();
        const traffic: Traffic = .{
            .client = kdf.deriveSecret(hash, &h.secret, "c ap traffic", &transcript),
            .server = kdf.deriveSecret(hash, &h.secret, "s ap traffic", &transcript),
        };
        s.exporter = kdf.deriveSecret(hash, &h.secret, "exp master", &transcript);
        try s.log("CLIENT_TRAFFIC_SECRET_0", &traffic.client);
        try s.log("SERVER_TRAFFIC_SECRET_0", &traffic.server);
        try s.log("EXPORTER_SECRET", &s.exporter);
        return traffic;
    }

    // The schedule of TLS 1.2 and before.

    pub fn deriveMaster(s: *Session, premaster: []const u8) Error!void {
        s.master = .{ .len = 48 };
        if (s.extended_master_secret) {
            const digest = s.transcriptHash();
            kdf.prf(s.prfHash(), premaster, "extended master secret", &.{digest.slice()}, &s.master.buf);
        } else kdf.prf(s.prfHash(), premaster, "master secret", &.{ &s.client_random, &s.server_random }, &s.master.buf);
        try s.log("CLIENT_RANDOM", &s.master);
    }

    pub fn deriveKeys(s: *Session) void {
        const h = s.h.?;
        const suite = s.suite.?;
        const n = Protection.lengths(suite, s.version);
        var block: [2 * (32 + 32 + 16)]u8 = undefined;
        defer std.crypto.secureZero(u8, &block);
        kdf.prf(s.prfHash(), s.master.slice(), "key expansion", &.{ &s.server_random, &s.client_random }, block[0 .. 2 * (n.mac + n.key + n.iv)]);
        var pair: [2]Protection = undefined;
        for (&pair, 0..) |*p, i| p.* = .init(
            suite,
            s.version,
            block[2 * n.mac + i * n.key ..][0..n.key],
            block[2 * (n.mac + n.key) + i * n.iv ..][0..n.iv],
            block[i * n.mac ..][0..n.mac],
        );
        const own: usize = if (s.side == .client) 0 else 1;
        h.next_write = pair[own];
        h.next_read = pair[1 - own];
        std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    }

    fn finished12(s: *const Session, side: Side) Secret {
        var out: Secret = .{ .len = 12 };
        const digest = s.transcriptHash();
        kdf.prf(s.prfHash(), s.master.slice(), if (side == .client) "client finished" else "server finished", &.{digest.slice()}, out.buf[0..12]);
        return out;
    }

    pub fn sendFinished12(s: *Session) Error!void {
        try s.sendChangeCipherSpec();
        const h = s.h.?;
        s.setWrite(h.next_write.?);
        h.next_write = null;
        s.finished_sent = s.finished12(s.side);
        const at = try s.begin(20);
        try s.flight.bytes(s.finished_sent.slice());
        try s.finish(at);
        try s.flushFlight();
    }

    pub fn checkFinished12(s: *Session, message: []const u8) Error!void {
        if (message[0] != 20) return error.UNEXPECTED_MESSAGE;
        try s.noMoreMessages(message);
        const want = s.finished12(if (s.side == .client) .server else .client);
        try s.compareFinished(message[4..], &want);
        try s.note(message);
    }

    // The end of the handshake, and what comes after.

    pub fn finishHandshake(s: *Session) Error!void {
        s.state = .connected;
        s.gpa.free(s.peer_sigalgs);
        s.peer_sigalgs = s.h.?.sigalgs;
        s.h.?.sigalgs = &.{};
        s.endHandshake();
        s.transcript.clearAndFree(s.gpa);
        s.hasher = null;
    }

    fn endHandshake(s: *Session) void {
        if (s.h) |h| h.deinit(s.gpa);
        s.h = null;
    }

    fn afterHandshake(s: *Session, message: []const u8) Error!void {
        if (s.version != suites.tls13) {
            if (s.side == .server) {
                if (message[0] == 1) return error.NO_RENEGOTIATION;
                return error.UNEXPECTED_MESSAGE;
            }
            if (message[0] != 0) return error.UNEXPECTED_MESSAGE;
            if (message.len != 4) return error.BAD_HELLO_REQUEST;
            // Decline: the connection goes on under the keys it has.
            return s.seal(21, &.{ 1, 100 });
        }
        var r: wire.Reader = .{ .bytes = message[4..] };
        switch (message[0]) {
            4 => {
                if (s.side == .server) return error.UNEXPECTED_MESSAGE;
                try client.onTicket13(s, &r);
            },
            24 => {
                const wanted = try r.int(u8);
                try r.end();
                if (wanted > 1) return error.DECODE_ERROR;
                try s.noMoreMessages(message);
                s.key_updates += 1;
                if (s.key_updates > 32) return error.TOO_MANY_KEY_UPDATES;
                s.read_secret = s.nextSecret(&s.read_secret);
                s.setRead(.fromSecret(s.suite.?, &s.read_secret));
                if (wanted == 1 and !s.write_closed) try s.updateKeys(false);
            },
            else => return error.UNEXPECTED_MESSAGE,
        }
    }

    fn nextSecret(s: *const Session, secret: *const Secret) Secret {
        const hash = s.suite.?.hash;
        var out: Secret = .zeroes(hash);
        kdf.expandLabel(hash, secret, "traffic upd", "", out.buf[0..out.len]);
        return out;
    }

    fn updateKeys(s: *Session, ask_peer: bool) Allocator.Error!void {
        try s.seal(22, &.{ 24, 0, 0, 1, @intFromBool(ask_peer) });
        s.write_secret = s.nextSecret(&s.write_secret);
        s.setWrite(.fromSecret(s.suite.?, &s.write_secret));
    }

    /// Makes `session` the one that `getSession()` gives.
    pub fn remember(s: *Session, session: *const saved.Saved, resumable: bool) Allocator.Error!void {
        const bytes = try session.write(s.gpa);
        if (s.current) |old| wipe(s.gpa, old);
        s.current = bytes;
        if (resumable) s.session_count += 1;
    }

    /// What there is to say about this connection for resuming it.
    pub fn describe(s: *Session, secret: Secret, chain: saved.Chain) saved.Saved {
        const timeout: u32 = if (s.context.session_timeout > 0) s.context.session_timeout else if (s.version == suites.tls13) 2 * 86400 else 7200;
        return .{
            .version = s.version,
            .suite = s.suite.?.id,
            .secret = secret,
            .extended_master_secret = s.extended_master_secret,
            .created = context.now(),
            .timeout = timeout,
            .context_id = s.context.id,
            .verify_code = s.verify_code,
            .alpn = s.alpn,
            .server_name = if (s.side == .client) s.options.server_name else s.server_name,
            .is_server = s.side == .server,
            .leaf = chain.bytes[0..chain.leaf_len],
            .chain = chain.bytes[chain.leaf_len..],
        };
    }

    /// Takes over the peer's certificates from a session that is resumed, and
    /// checks them again: the store or the time may have changed since.
    pub fn restoreChain(s: *Session, session: *const saved.Saved) Error!void {
        s.clearChains();
        for ([_][]const u8{ session.leaf, session.chain }) |list| {
            var r: der.Reader = .{ .bytes = list };
            while (!r.done()) {
                const bytes = (r.any() catch return error.DECODE_ERROR).full;
                const cert = Certificate.create(s.gpa, bytes) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.DECODE_ERROR;
                s.peer_chain.append(s.gpa, cert) catch |err| {
                    cert.unref();
                    return err;
                };
            }
        }
        s.verify_code = session.verify_code;
        try s.checkChain();
    }

    /// A certificate for signing must not deny it.
    pub fn checkUsage(s: *const Session, usage: u8) Error!void {
        const leaf = s.peer_chain.items[0];
        if (leaf.lacksUsage(usage)) return error.KEY_USAGE_BIT_INCORRECT;
    }

    pub fn setAlpn(s: *Session, protocol: []const u8) Allocator.Error!void {
        const copy = try s.gpa.dupe(u8, protocol);
        s.gpa.free(s.alpn);
        s.alpn = copy;
    }

    /// Before TLS 1.2 the kind of key says how to sign.
    pub fn oldAlgorithm(key: x509.KeyType) x509.SignatureAlgorithm {
        return if (key == .rsa) .{ .rsa_pkcs1 = .md5_sha1 } else .{ .ecdsa = .sha1 };
    }

    /// The signature after a scheme, if the version has them, over `parts`.
    pub fn checkSignature12(s: *Session, r: *wire.Reader, parts: []const []const u8) Error!void {
        const key = s.peer_chain.items[0].key orelse return error.UNSUPPORTED_ALGORITHM;
        var algorithm = oldAlgorithm(key.type);
        if (s.version == suites.tls12) {
            const scheme = try r.int(u16);
            if (std.mem.indexOfScalar(context.Scheme, s.context.sigalgs, scheme) == null) return error.WRONG_SIGNATURE_TYPE;
            if (!context.schemeFits(scheme, key.type, s.version)) return error.WRONG_SIGNATURE_TYPE;
            algorithm, _ = context.algorithmOf(scheme).?;
        }
        const signature = try r.vec(u16);
        try r.end();
        key.verify(algorithm, parts, signature) catch return error.BAD_SIGNATURE;
    }

    /// The other half of `checkSignature12`.
    pub fn sendSignature12(s: *Session, identity: *const context.Identity, scheme: context.Scheme, parts: []const []const u8) Error!void {
        if (s.version < suites.tls12) return s.signWith(identity, oldAlgorithm(identity.key.?), parts);
        try s.flight.int(u16, scheme);
        try s.signInto(identity, scheme, parts);
    }
};

const max_waiting = 1 << 20;

/// Sessions hold the secret with which they are resumed.
fn wipe(gpa: Allocator, session: []const u8) void {
    std.crypto.secureZero(u8, @constCast(session));
    gpa.free(session);
}

/// The alert that goes with an error of ours; null when the peer cannot read one.
fn alertOf(err: Error, version: u16) ?u8 {
    return switch (err) {
        error.HTTP_REQUEST, error.HTTPS_PROXY_REQUEST => null,
        error.UNEXPECTED_MESSAGE, error.UNEXPECTED_RECORD, error.APP_DATA_IN_HANDSHAKE, error.EXCESS_HANDSHAKE_DATA, error.INVALID_OUTER_RECORD_TYPE, error.TOO_MANY_EMPTY_FRAGMENTS, error.TOO_MANY_WARNING_ALERTS, error.TOO_MANY_KEY_UPDATES, error.TOO_MUCH_SKIPPED_EARLY_DATA => 10,
        error.DECRYPTION_FAILED_OR_BAD_RECORD_MAC => 20,
        error.ENCRYPTED_LENGTH_TOO_LONG => 22,
        error.NO_SHARED_CIPHER, error.NO_SHARED_GROUP, error.NO_COMMON_SIGNATURE_ALGORITHMS, error.CONNECTION_REJECTED, error.RESUMED_EMS_SESSION_WITHOUT_EMS_EXTENSION, error.RENEGOTIATION_MISMATCH => 40,
        error.PEER_DID_NOT_RETURN_A_CERTIFICATE => if (version == suites.tls13) 116 else 40,
        error.CANNOT_PARSE_LEAF_CERT, error.DECODE_ERROR, error.BAD_PACKET_LENGTH, error.BAD_ALERT, error.ERROR_PARSING_EXTENSION, error.BAD_HELLO_REQUEST => 50,
        error.BAD_SIGNATURE, error.DIGEST_CHECK_FAILED => 51,
        error.UNSUPPORTED_PROTOCOL, error.WRONG_VERSION_NUMBER, error.NO_SUPPORTED_VERSIONS_ENABLED => 70,
        error.UNSUPPORTED_ALGORITHM => 43,
        error.OutOfMemory, error.PRIVATE_KEY_OPERATION_FAILED, error.NO_CERTIFICATE_SET, error.MESSAGE_TOO_LONG => 80,
        error.INAPPROPRIATE_FALLBACK => 86,
        error.NO_RENEGOTIATION => 100,
        error.MISSING_KEY_SHARE, error.MISSING_EXTENSION => 109,
        error.UNEXPECTED_EXTENSION => 110,
        error.NO_APPLICATION_PROTOCOL => 120,
        else => 47,
    };
}
