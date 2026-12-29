//! The server's half of the handshake.
const std = @import("std");
const kx = @import("kx.zig");
const kdf = @import("kdf.zig");
const wire = @import("wire.zig");
const hello = @import("hello.zig");
const saved = @import("saved.zig");
const suites = @import("suites.zig");
const context = @import("context.zig");
const client = @import("client.zig");
const x509 = @import("x509.zig");
const random = @import("../random.zig");
const common = @import("../handshake_common.zig");
const session = @import("session.zig");
const Protection = @import("protection.zig").Protection;

const Session = session.Session;
const Error = session.Error;
const Saved = saved.Saved;
const ext = hello.ext;
const tls12 = suites.tls12;
const tls13 = suites.tls13;

const renegotiation_scsv = 0x00ff;
const fallback_scsv = 0x5600;
/// How much early data to throw away, none of which was ever invited.
const max_skipped_early_data = 16384 + 256;

pub fn offeredAlpn(message: []const u8) []const u8 {
    if (message.len == 0) return "";
    const m = hello.Client.read(message) catch return "";
    var value = m.extensions.find(ext.alpn) orelse return "";
    return value.vec(u16) catch "";
}

pub fn onMessage(s: *Session, message: []const u8) Error!void {
    const kind = message[0];
    const h = s.h.?;
    var r: wire.Reader = .{ .bytes = message[4..] };
    switch (s.state) {
        .client_hello => {
            if (kind != 1) return error.UNEXPECTED_MESSAGE;
            const m = try hello.Client.read(message);
            if (std.mem.indexOfScalar(u8, m.compression, 0) == null) return error.INVALID_COMPRESSION_LIST;
            try s.noMoreMessages(message);
            h.hello = try s.gpa.dupe(u8, message);
            try s.note(message);
            s.client_random = m.random;
            @memcpy(h.session_id[0..m.session_id.len], m.session_id);
            h.session_id_len = @intCast(m.session_id.len);
            if (m.extensions.find(ext.server_name)) |value_| {
                var value = value_;
                var names = try value.sub(u16);
                try value.end();
                if (try names.int(u8) != 0) return error.DECODE_ERROR;
                const name = try names.vec(u16);
                try names.end();
                if (name.len == 0 or name.len > 255 or std.mem.indexOfScalar(u8, name, 0) != null) return error.DECODE_ERROR;
                s.server_name = try s.gpa.dupe(u8, name);
            }
            if (s.options.ask_sni and s.server_name.len > 0) {
                s.wait = .sni;
                return;
            }
            try afterSni(s);
        },
        .client_hello_again => {
            if (kind != 1) return error.UNEXPECTED_MESSAGE;
            const m = try hello.Client.read(message);
            if (!std.mem.eql(u8, &m.random, &s.client_random)) return error.DECODE_ERROR;
            try s.noMoreMessages(message);
            const copy = try s.gpa.dupe(u8, message);
            s.gpa.free(h.hello);
            h.hello = copy;
            h.prefix_len = s.transcript.items.len;
            try s.note(message);
            const suite = s.suite.?;
            const group = h.group.?;
            try choose13(s, &m);
            if (s.suite.? != suite) return error.WRONG_CIPHER_RETURNED;
            // The ticket that made up for it may be gone.
            if (h.identity == null and !s.resumed) return error.NO_CERTIFICATE_SET;
            const share = try findShare(&m, group) orelse return error.WRONG_CURVE;
            h.group = group;
            try sendFlight13(s, &m, share);
        },
        .client_certificate => {
            if (kind != 11) return error.UNEXPECTED_MESSAGE;
            const is13 = s.version == tls13;
            if (is13 and (try r.vec(u8)).len != 0) return error.DECODE_ERROR;
            try s.readChain(&r);
            try r.end();
            const none = s.peer_chain.items.len == 0;
            if (none and s.options.require_cert) return error.PEER_DID_NOT_RETURN_A_CERTIFICATE;
            try s.checkChain();
            try s.note(message);
            s.state = if (!is13) .client_key_exchange12 else if (none) .client_finished else .client_certificate_verify;
        },
        .client_certificate_verify => {
            if (kind != 15) return error.UNEXPECTED_MESSAGE;
            try s.checkUsage(x509.KeyUsage.digital_signature);
            if (s.version == tls13) {
                try s.checkCertificateVerify13(message);
                s.state = .client_finished;
            } else {
                try s.checkSignature12(&r, &.{s.transcript.items});
                s.state = .change_cipher12;
            }
            try s.note(message);
        },
        .client_finished => {
            if (kind != 20) return error.UNEXPECTED_MESSAGE;
            try s.noMoreMessages(message);
            try s.checkFinished13(message, &h.client_secret);
            try s.note(message);
            s.resumption = kdf.deriveSecret(s.suite.?.hash, &h.secret, "res master", &s.transcriptHash());
            s.setRead(.fromSecret(s.suite.?, &s.read_secret));
            s.tickets_due = h.client_wants_tickets and s.context.tickets;
            try s.finishHandshake();
            const chain: saved.Chain = try .init(s.gpa, s.peer_chain.items);
            defer chain.deinit(s.gpa);
            try s.remember(&s.describe(.zeroes(s.suite.?.hash), chain), false);
        },
        .client_key_exchange12 => {
            if (kind != 16) return error.UNEXPECTED_MESSAGE;
            try onKeyExchange(s, &r, message);
        },
        .finished12 => {
            try s.checkFinished12(message);
            if (!s.resumed) {
                if (h.ticket_expected) try sendTicket12(s);
                try s.sendFinished12();
            }
            const chain: saved.Chain = try .init(s.gpa, s.peer_chain.items);
            defer chain.deinit(s.gpa);
            try s.remember(&s.describe(s.master, chain), false);
            try s.finishHandshake();
        },
        else => return error.UNEXPECTED_MESSAGE,
    }
}

/// The context is settled: agree on a version, then on a protocol.
pub fn afterSni(s: *Session) Error!void {
    const h = s.h.?;
    const c = s.context;
    const m = hello.Client.read(h.hello) catch unreachable;
    if (c.min_version > c.max_version) return error.NO_SUPPORTED_VERSIONS_ENABLED;
    var v = c.max_version;
    if (m.extensions.find(ext.supported_versions)) |value_| {
        var value = value_;
        const list = try value.vec(u8);
        try value.end();
        if (list.len == 0 or list.len % 2 != 0) return error.DECODE_ERROR;
        while (v >= c.min_version and !hello.hasU16(list, v)) v -= 1;
    } else v = @min(v, @min(m.version, tls12));
    if (v < c.min_version) return error.UNSUPPORTED_PROTOCOL;
    if (m.offers(fallback_scsv) and v < c.max_version) return error.INAPPROPRIATE_FALLBACK;
    s.version = v;

    if (m.extensions.find(ext.signature_algorithms)) |value_| {
        var value = value_;
        try s.readSchemes(&value);
        try value.end();
    } else if (v == tls13) {
        return error.MISSING_EXTENSION;
    } else {
        // What RFC 5246 has a server assume.
        h.sigalgs = try s.gpa.dupe(context.Scheme, &.{ 0x0201, 0x0203 });
    }

    if (m.extensions.find(ext.alpn)) |value_| {
        var value = value_;
        const list = try value.vec(u16);
        try value.end();
        var check: wire.Reader = .{ .bytes = list };
        if (check.done()) return error.DECODE_ERROR;
        while (!check.done()) if ((try check.vec(u8)).len == 0) return error.DECODE_ERROR;
        if (s.options.ask_alpn) {
            s.wait = .alpn;
            return;
        }
        if (s.options.alpn.len > 0) {
            var own: wire.Reader = .{ .bytes = s.options.alpn };
            while (!own.done()) {
                const protocol = own.vec(u8) catch break;
                if (hello.hasProtocol(list, protocol)) break try s.setAlpn(protocol);
            } else return error.NO_APPLICATION_PROTOCOL;
        }
    }
    try afterAlpn(s);
}

pub fn afterAlpn(s: *Session) Error!void {
    const h = s.h.?;
    const m = hello.Client.read(h.hello) catch unreachable;
    if (s.version < tls13) return start12(s, &m);
    try choose13(s, &m);
    if (h.identity == null and !s.resumed) return error.NO_CERTIFICATE_SET;
    if (m.extensions.find(ext.early_data) != null) h.skip_early_data = max_skipped_early_data;
    const groups = try peerGroups(&m) orelse return error.MISSING_EXTENSION;
    h.group = chooseGroup(s, groups, false) orelse return error.NO_SHARED_GROUP;
    if (try findShare(&m, h.group.?)) |share| return sendFlight13(s, &m, share);
    try sendRetry(s);
}

fn peerGroups(m: *const hello.Client) Error!?[]const u8 {
    var value = m.extensions.find(ext.supported_groups) orelse return null;
    const list = try value.vec(u16);
    try value.end();
    if (list.len == 0 or list.len % 2 != 0) return error.DECODE_ERROR;
    return list;
}

/// By the client's order, unless the server's was asked to win.
fn chooseGroup(s: *const Session, theirs: []const u8, only_ec: bool) ?kx.Group {
    const ours = s.context.groups;
    if (s.context.server_preference) {
        for (ours) |g| if (hello.hasU16(theirs, @backingInt(g)) and (g.isEc() or !only_ec)) return g;
        return null;
    }
    var i: usize = 0;
    while (i < theirs.len) : (i += 2) {
        const g = kx.Group.fromId(std.mem.readInt(u16, theirs[i..][0..2], .big)) orelse continue;
        if ((g.isEc() or !only_ec) and std.mem.indexOfScalar(kx.Group, ours, g) != null) return g;
    }
    return null;
}

fn findShare(m: *const hello.Client, group: kx.Group) Error!?[]const u8 {
    var value = m.extensions.find(ext.key_share) orelse return error.MISSING_KEY_SHARE;
    var list = try value.sub(u16);
    try value.end();
    var found: ?[]const u8 = null;
    while (!list.done()) {
        const id = try list.int(u16);
        const share = try list.vec(u16);
        if (id != @backingInt(group)) continue;
        if (found != null) return error.DUPLICATE_KEY_SHARE;
        found = share;
    }
    return found;
}

/// The suite, the identity, and the session to resume if there is one.
fn choose13(s: *Session, m: *const hello.Client) Error!void {
    const h = s.h.?;
    var i: usize = 0;
    s.suite = while (i < m.suites.len) : (i += 2) {
        const suite = suites.byId(std.mem.readInt(u16, m.suites[i..][0..2], .big)) orelse continue;
        if (suite.isTls13()) break suite;
    } else return error.NO_SHARED_CIPHER;
    h.identity = null;
    var any = false;
    for (s.context.identities.items) |*id| if (id.usable()) {
        any = true;
        h.scheme = s.chooseScheme(id, tls13) orelse continue;
        h.identity = id;
        break;
    };
    if (m.extensions.find(ext.psk_key_exchange_modes)) |value_| {
        var value = value_;
        h.client_wants_tickets = std.mem.indexOfScalar(u8, try value.vec(u8), 1) != null;
        try value.end();
    }
    s.resumed = false;
    if (m.extensions.find(ext.pre_shared_key)) |value| try choosePsk(s, m, value);
    if (h.identity == null and any and !s.resumed) return error.NO_COMMON_SIGNATURE_ALGORITHMS;
}

fn choosePsk(s: *Session, m: *const hello.Client, value_: wire.Reader) Error!void {
    const h = s.h.?;
    var value = value_;
    var it = m.extensions;
    var last: u16 = 0;
    while (it.next()) |e| last = e.id;
    if (last != ext.pre_shared_key) return error.PRE_SHARED_KEY_MUST_BE_LAST;
    var identities = try value.sub(u16);
    const binders_at = value.pos;
    var binders = try value.sub(u16);
    try value.end();
    const ticket = try identities.vec(u16);
    _ = try identities.int(u32);
    const given = try binders.vec(u8);
    if (!h.client_wants_tickets) {
        if (m.extensions.find(ext.psk_key_exchange_modes) == null) return error.MISSING_EXTENSION;
        return;
    }
    const old = try openTicket(s, ticket) orelse return;
    if (suites.byId(old.suite).?.hash != s.suite.?.hash) return;
    const truncated = h.hello[0 .. h.hello.len - (value.bytes.len - binders_at)];
    const want = client.binder(s.suite.?.hash, old.secret.slice(), s.transcript.items[0..h.prefix_len], truncated);
    if (given.len != want.len or !std.crypto.timing_safe.eql([kdf.max_digest]u8, kdf.Secret.from(given).buf, want.buf)) return error.DIGEST_CHECK_FAILED;
    h.offered = old;
    s.resumed = true;
}

/// The session behind a ticket, if it may be resumed here.
fn openTicket(s: *Session, ticket: []const u8) Error!?Saved {
    const h = s.h.?;
    if (!s.context.tickets) return null;
    const all = s.listener.ticket_keys.at(context.now());
    const bytes = try saved.unseal(s.gpa, &all.current, ticket) orelse
        try saved.unseal(s.gpa, &(all.previous orelse return null), ticket) orelse return null;
    std.crypto.secureZero(u8, h.offered_bytes);
    s.gpa.free(h.offered_bytes);
    h.offered_bytes = bytes;
    const old = Saved.read(bytes) catch return null;
    if (old.version != s.version or old.expired(context.now()) or suites.byId(old.suite) == null) return null;
    // The id stands for the certificates and the demands on a client, which another name may change.
    if (!std.mem.eql(u8, &old.context_id, &s.context.id)) return null;
    // Without a certificate the client would get around having to have one.
    if (s.options.require_cert and old.leaf.len == 0) return null;
    return old;
}

fn beginHello(s: *Session, server_random: *const [32]u8, session_id: []const u8) Error!usize {
    const at = try s.begin(2);
    const w = &s.flight;
    try w.int(u16, @min(s.version, tls12));
    try w.bytes(server_random);
    try w.vec(u8, session_id);
    try w.int(u16, s.suite.?.id);
    try w.int(u8, 0);
    return at;
}

fn sendVersion13(s: *Session) Error!void {
    try s.flight.int(u16, ext.supported_versions);
    try s.flight.vec(u16, &.{ 3, 4 });
}

fn sendRetry(s: *Session) Error!void {
    const h = s.h.?;
    const w = &s.flight;
    h.retried = true;
    try s.foldHello();
    const at = try beginHello(s, &common.hello_retry_request_random, h.session_id[0..h.session_id_len]);
    const extensions = try w.open(u16);
    try sendVersion13(s);
    try w.int(u16, ext.key_share);
    try w.int(u16, 2);
    try w.int(u16, @backingInt(h.group.?));
    try w.close(u16, extensions);
    try s.finish(at);
    try s.flushFlight();
    if (h.session_id_len > 0) try s.sendChangeCipherSpec();
    s.startHash();
    s.state = .client_hello_again;
}

fn sendFlight13(s: *Session, m: *const hello.Client, share: []const u8) Error!void {
    const h = s.h.?;
    const w = &s.flight;
    const suite = s.suite.?;
    var share_buf: [kx.max_share]u8 = undefined;
    var secret_buf: [kx.max_secret]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret_buf);
    const own, const shared = kx.KeyShare.respond(h.group.?, share, &share_buf, &secret_buf) catch return error.BAD_ECPOINT;
    s.group = h.group;
    if (s.hasher == null) s.startHash();
    random.fill(&s.server_random);
    {
        const at = try beginHello(s, &s.server_random, h.session_id[0..h.session_id_len]);
        const extensions = try w.open(u16);
        if (s.resumed) {
            try w.int(u16, ext.pre_shared_key);
            try w.vec(u16, &.{ 0, 0 });
        }
        try w.int(u16, ext.key_share);
        const value = try w.open(u16);
        try w.int(u16, @backingInt(h.group.?));
        try w.vec(u16, own);
        try w.close(u16, value);
        try sendVersion13(s);
        try w.close(u16, extensions);
        try s.finish(at);
    }
    if (h.session_id_len > 0 and !h.retried) try s.sendChangeCipherSpec() else try s.flushFlight();
    try s.handshakeSecrets(if (s.resumed) h.offered.?.secret.slice() else "", shared);
    s.setRead(.fromSecret(suite, &h.client_secret));
    s.setWrite(.fromSecret(suite, &h.server_secret));
    {
        const at = try s.begin(8);
        const extensions = try w.open(u16);
        if (m.extensions.find(ext.server_name) != null and !s.resumed) {
            try w.int(u16, ext.server_name);
            try w.vec(u16, "");
        }
        try sendAlpn(s);
        try w.close(u16, extensions);
        try s.finish(at);
    }
    const asks = s.options.request_cert and !s.resumed;
    if (s.resumed) try s.restoreChain(&h.offered.?);
    if (asks) {
        const at = try s.begin(13);
        try w.vec(u8, "");
        const extensions = try w.open(u16);
        try w.int(u16, ext.signature_algorithms);
        const value = try w.open(u16);
        try sendSchemes(s);
        try w.close(u16, value);
        if (s.context.ca_names.items.len > 0) {
            try w.int(u16, ext.certificate_authorities);
            const names = try w.open(u16);
            try sendAuthorities(s);
            try w.close(u16, names);
        }
        try w.close(u16, extensions);
        try s.finish(at);
    }
    if (!s.resumed) {
        const identity = h.identity.?;
        try s.sendCertificate(identity, "");
        try s.sendCertificateVerify13(identity, h.scheme);
    }
    try s.sendFinished13(&h.server_secret);
    try s.flushFlight();
    const traffic = try s.applicationSecrets();
    // Its own data may follow at once; the client's comes after its Finished.
    s.read_secret = traffic.client;
    s.write_secret = traffic.server;
    s.setWrite(.fromSecret(suite, &s.write_secret));
    s.state = if (asks) .client_certificate else .client_finished;
}

fn sendAlpn(s: *Session) Error!void {
    if (s.alpn.len == 0) return;
    const w = &s.flight;
    try w.int(u16, ext.alpn);
    const value = try w.open(u16);
    const list = try w.open(u16);
    try w.vec(u8, s.alpn);
    try w.close(u16, list);
    try w.close(u16, value);
}

fn sendSchemes(s: *Session) Error!void {
    const list = try s.flight.open(u16);
    for (s.context.sigalgs) |x| try s.flight.int(u16, x);
    try s.flight.close(u16, list);
}

fn sendAuthorities(s: *Session) Error!void {
    const w = &s.flight;
    const list = try w.open(u16);
    for (s.context.ca_names.items) |name| {
        if (w.list.items.len - list + name.len > 0xf000) break;
        try w.vec(u16, name);
    }
    try w.close(u16, list);
}

pub fn sendTickets13(s: *Session) Error!void {
    const hash = s.suite.?.hash;
    const chain: saved.Chain = try .init(s.gpa, s.peer_chain.items);
    defer chain.deinit(s.gpa);
    for (0..2) |i| {
        const nonce = [1]u8{@intCast(i)};
        var secret: kdf.Secret = .zeroes(hash);
        kdf.expandLabel(hash, &s.resumption, "resumption", &nonce, secret.buf[0..secret.len]);
        var state = s.describe(secret, chain);
        state.timeout = @min(state.timeout, 7 * 86400);
        const ticket = try saved.seal(s.gpa, &s.listener.ticket_keys.at(context.now()).current, &state) orelse return;
        defer s.gpa.free(ticket);
        const w = &s.flight;
        const at = try s.begin(4);
        try w.int(u32, state.timeout);
        var age_add: [4]u8 = undefined;
        random.fill(&age_add);
        try w.bytes(&age_add);
        try w.vec(u8, &nonce);
        try w.vec(u16, ticket);
        try w.vec(u16, "");
        try s.finish(at);
        try s.flushFlight();
    }
}

// TLS 1.2 and before.

fn start12(s: *Session, m: *const hello.Client) Error!void {
    const h = s.h.?;
    s.extended_master_secret = m.extensions.find(ext.extended_master_secret) != null;
    var renegotiation = m.offers(renegotiation_scsv);
    if (m.extensions.find(ext.renegotiation_info)) |value_| {
        var value = value_;
        if ((try value.vec(u8)).len != 0) return error.RENEGOTIATION_MISMATCH;
        renegotiation = true;
    }
    if (m.extensions.find(ext.session_ticket)) |value| {
        h.ticket_expected = s.context.tickets;
        if (value.bytes.len > 0) if (try openTicket(s, value.bytes)) |old| {
            if (old.extended_master_secret and !s.extended_master_secret) return error.RESUMED_EMS_SESSION_WITHOUT_EMS_EXTENSION;
            const suite = suites.byId(old.suite).?;
            const allowed = for (s.context.suiteList()) |x| {
                if (x == suite) break true;
            } else false;
            if (old.extended_master_secret == s.extended_master_secret and allowed and m.offers(old.suite) and suite.minVersion() <= s.version) {
                h.offered = old;
                s.resumed = true;
                s.suite = suite;
            }
        };
    }
    if (!s.resumed) try choose12(s, m);

    random.fill(&s.server_random);
    if (s.version < s.context.max_version and s.context.max_version >= tls12) {
        s.server_random[24..].* = if (s.version == tls12) common.downgrade_tls12_sentinel else common.downgrade_tls11_sentinel;
    }
    s.startHash();
    const w = &s.flight;
    const at = try beginHello(s, &s.server_random, if (s.resumed) h.session_id[0..h.session_id_len] else "");
    const extensions = try w.open(u16);
    if (s.server_name.len > 0 and !s.resumed) {
        try w.int(u16, ext.server_name);
        try w.vec(u16, "");
    }
    if (s.extended_master_secret) {
        try w.int(u16, ext.extended_master_secret);
        try w.vec(u16, "");
    }
    if (renegotiation) {
        try w.int(u16, ext.renegotiation_info);
        try w.vec(u16, &.{0});
    }
    if (s.suite.?.kx == .ecdhe and m.extensions.find(ext.ec_point_formats) != null) {
        try w.int(u16, ext.ec_point_formats);
        try w.vec(u16, &.{ 1, 0 });
    }
    if (s.resumed) h.ticket_expected = false;
    if (h.ticket_expected) {
        try w.int(u16, ext.session_ticket);
        try w.vec(u16, "");
    }
    try sendAlpn(s);
    if (w.list.items.len == extensions) w.list.items.len -= 2 else try w.close(u16, extensions);
    try s.finish(at);

    if (s.resumed) {
        const old = &h.offered.?;
        s.master = old.secret;
        try s.log("CLIENT_RANDOM", &s.master);
        try s.restoreChain(old);
        s.deriveKeys();
        try s.sendFinished12();
        s.state = .change_cipher12;
        return;
    }
    const identity = h.identity.?;
    try s.sendCertificate(identity, "");
    if (s.suite.?.kx == .ecdhe) try sendKeyExchange(s, identity);
    if (s.options.request_cert) {
        const request = try s.begin(13);
        try w.vec(u8, &.{ 1, 64 });
        if (s.version == tls12) try sendSchemes(s);
        try sendAuthorities(s);
        try s.finish(request);
    }
    try s.finish(try s.begin(14));
    try s.flushFlight();
    s.state = if (s.options.request_cert) .client_certificate else .client_key_exchange12;
}

/// A suite that the client offers and one of our keys can serve.
fn choose12(s: *Session, m: *const hello.Client) Error!void {
    const h = s.h.?;
    const c = s.context;
    if (c.defaultIdentity() == null) return error.NO_CERTIFICATE_SET;
    // Without a list a client is taken to know the curve that everybody knows.
    const groups = try peerGroups(m) orelse &[_]u8{ 0, 23 };
    h.group = chooseGroup(s, groups, true);
    var i: usize = 0;
    while (true) : (i += 1) {
        const suite = if (c.server_preference) blk: {
            if (i == c.suite_len) break;
            const x = c.suiteList()[i];
            if (!m.offers(x.id)) continue;
            break :blk x;
        } else blk: {
            if (i * 2 == m.suites.len) break;
            const id = std.mem.readInt(u16, m.suites[i * 2 ..][0..2], .big);
            break :blk for (c.suiteList()) |x| {
                if (x.id == id) break x;
            } else continue;
        };
        if (suite.minVersion() > s.version or (suite.kx == .ecdhe and h.group == null)) continue;
        for (c.identities.items) |*id| {
            if (!id.usable()) continue;
            const key: x509.KeyType = id.key.?;
            if ((suite.auth == .rsa) != (key == .rsa)) continue;
            if (key == .ed25519 and s.version < tls12) continue;
            if (suite.kx == .ecdhe and s.version == tls12) h.scheme = s.chooseScheme(id, tls12) orelse continue;
            h.identity = id;
            s.suite = suite;
            return;
        }
    }
    return error.NO_SHARED_CIPHER;
}

fn sendKeyExchange(s: *Session, identity: *const context.Identity) Error!void {
    const h = s.h.?;
    const w = &s.flight;
    h.shares[0] = .generate(h.group.?);
    s.group = h.group;
    const at = try s.begin(12);
    try w.int(u8, 3);
    try w.int(u16, @backingInt(h.group.?));
    var buf: [kx.max_share]u8 = undefined;
    try w.vec(u8, h.shares[0].?.share(&buf));
    // Writing the signature may move the flight, so sign a copy.
    var params: [4 + 133]u8 = undefined;
    const n = w.list.items.len - at;
    @memcpy(params[0..n], w.list.items[at..]);
    try s.sendSignature12(identity, h.scheme, &.{ &s.client_random, &s.server_random, params[0..n] });
    try s.finish(at);
}

fn onKeyExchange(s: *Session, r: *wire.Reader, message: []const u8) Error!void {
    const h = s.h.?;
    try s.note(message);
    if (s.suite.?.kx == .rsa) {
        const m = hello.Client.read(h.hello) catch unreachable;
        const ciphertext = try r.vec(u16);
        try r.end();
        // A bad one must fail no sooner than the Finished does (Bleichenbacher).
        var fallback: [48]u8 = undefined;
        random.fill(&fallback);
        var premaster = h.identity.?.key.?.rsa.decryptPremaster(ciphertext, m.version, &fallback) catch return error.DECRYPTION_FAILED;
        defer std.crypto.secureZero(u8, &premaster);
        try s.deriveMaster(&premaster);
    } else {
        const share = try r.vec(u8);
        try r.end();
        var buf: [kx.max_secret]u8 = undefined;
        defer std.crypto.secureZero(u8, &buf);
        try s.deriveMaster(h.shares[0].?.agree(share, &buf) catch return error.BAD_ECPOINT);
    }
    s.deriveKeys();
    s.state = if (s.peer_chain.items.len > 0) .client_certificate_verify else .change_cipher12;
}

fn sendTicket12(s: *Session) Error!void {
    const chain: saved.Chain = try .init(s.gpa, s.peer_chain.items);
    defer chain.deinit(s.gpa);
    const state = s.describe(s.master, chain);
    const ticket = try saved.seal(s.gpa, &s.listener.ticket_keys.at(context.now()).current, &state);
    defer if (ticket) |t| s.gpa.free(t);
    const at = try s.begin(4);
    try s.flight.int(u32, if (ticket == null) 0 else state.timeout);
    try s.flight.vec(u16, ticket orelse "");
    try s.finish(at);
}
