//! The client's half of the handshake.
const std = @import("std");
const kx = @import("kx.zig");
const kdf = @import("kdf.zig");
const rsa = @import("rsa.zig");
const wire = @import("wire.zig");
const hello = @import("hello.zig");
const saved = @import("saved.zig");
const suites = @import("suites.zig");
const context = @import("context.zig");
const x509 = @import("x509.zig");
const random = @import("../random.zig");
const common = @import("../handshake_common.zig");
const session = @import("session.zig");
const Protection = @import("protection.zig").Protection;

const Session = session.Session;
const Error = session.Error;
const Saved = saved.Saved;
const ext = hello.ext;
const tls10 = suites.tls10;
const tls12 = suites.tls12;
const tls13 = suites.tls13;

pub fn sendHello(s: *Session) Error!void {
    const h = s.h.?;
    const c = s.context;
    if (c.min_version > c.max_version) return error.NO_SUPPORTED_VERSIONS_ENABLED;
    random.fill(&s.client_random);
    h.offered = resumable(s);
    if (c.max_version == tls13 or h.offered != null) {
        random.fill(&h.session_id);
        h.session_id_len = 32;
    }
    if (c.max_version == tls13) {
        // The hybrid is new enough that many servers only know what is behind it.
        h.shares[0] = .generate(c.groups[0]);
        if (c.groups[0] == .x25519_mlkem768) for (c.groups[1..]) |g| if (g == .x25519) {
            h.shares[1] = .generate(g);
        };
    }
    try writeHello(s);
    s.state = .server_hello;
}

/// The session to offer, if it can still be used here.
fn resumable(s: *Session) ?Saved {
    const c = s.context;
    if (s.options.session.len == 0) return null;
    const old = Saved.read(s.options.session) catch return null;
    if (old.ticket.len == 0 or old.version < c.min_version or old.version > c.max_version) return null;
    // Not for this name: whoever wants another one checks it against the certificate that the session keeps.
    if (old.expired(context.now())) return null;
    if (old.version == tls13) return if (suites.byId(old.suite) != null) old else null;
    for (c.suiteList()) |suite| if (suite.id == old.suite) return old;
    return null;
}

fn writeHello(s: *Session) Error!void {
    const h = s.h.?;
    const c = s.context;
    const w = &s.flight;
    const old_versions = c.min_version < tls13;
    const at = try s.begin(1);
    try w.int(u16, @min(c.max_version, tls12));
    try w.bytes(&s.client_random);
    try w.vec(u8, h.session_id[0..h.session_id_len]);
    const list = try w.open(u16);
    if (c.max_version == tls13) for (suites.tls13_suites) |*suite| try w.int(u16, suite.id);
    if (old_versions) for (c.suiteList()) |suite| {
        if (suite.minVersion() <= c.max_version) try w.int(u16, suite.id);
    };
    if (w.list.items.len == list) return error.NO_CIPHERS_AVAILABLE;
    try w.close(u16, list);
    try w.vec(u8, &.{0});

    const extensions = try w.open(u16);
    if (s.options.server_name.len > 0) {
        try w.int(u16, ext.server_name);
        const value = try w.open(u16);
        const names = try w.open(u16);
        try w.int(u8, 0);
        try w.vec(u16, s.options.server_name);
        try w.close(u16, names);
        try w.close(u16, value);
    }
    if (old_versions) {
        try w.int(u16, ext.extended_master_secret);
        try w.vec(u16, "");
        try w.int(u16, ext.renegotiation_info);
        try w.vec(u16, &.{0});
    }
    try w.int(u16, ext.supported_groups);
    {
        const value = try w.open(u16);
        const groups = try w.open(u16);
        for (c.groups) |g| if (g.isEc() or c.max_version == tls13) try w.int(u16, @backingInt(g));
        try w.close(u16, groups);
        try w.close(u16, value);
    }
    if (old_versions) {
        try w.int(u16, ext.ec_point_formats);
        try w.vec(u16, &.{ 1, 0 });
        if (c.tickets) {
            try w.int(u16, ext.session_ticket);
            try w.vec(u16, if (h.offered) |o| (if (o.version < tls13) o.ticket else "") else "");
        }
    }
    if (s.options.alpn.len > 0) {
        try w.int(u16, ext.alpn);
        const value = try w.open(u16);
        try w.vec(u16, s.options.alpn);
        try w.close(u16, value);
    }
    if (s.options.request_ocsp) {
        try w.int(u16, ext.status_request);
        try w.vec(u16, &.{ 1, 0, 0, 0, 0 });
    }
    if (c.max_version >= tls12) {
        try w.int(u16, ext.signature_algorithms);
        const value = try w.open(u16);
        const schemes = try w.open(u16);
        for (c.sigalgs) |x| try w.int(u16, x);
        try w.close(u16, schemes);
        try w.close(u16, value);
    }
    if (c.max_version == tls13) {
        try w.int(u16, ext.key_share);
        const value = try w.open(u16);
        const shares = try w.open(u16);
        for (&h.shares) |*slot| if (slot.*) |*share| {
            var buf: [kx.max_share]u8 = undefined;
            try w.int(u16, @backingInt(share.group));
            try w.vec(u16, share.share(&buf));
        };
        try w.close(u16, shares);
        try w.close(u16, value);
        try w.int(u16, ext.psk_key_exchange_modes);
        try w.vec(u16, &.{ 1, 1 });
        try w.int(u16, ext.supported_versions);
        const versions = try w.open(u16);
        const numbers = try w.open(u8);
        var v = c.max_version;
        while (v >= c.min_version) : (v -= 1) try w.int(u16, v);
        try w.close(u8, numbers);
        try w.close(u16, versions);
        if (h.cookie.len > 0) {
            try w.int(u16, ext.cookie);
            const cookie = try w.open(u16);
            try w.vec(u16, h.cookie);
            try w.close(u16, cookie);
        }
    }
    if (h.offered) |*o| if (o.version == tls13) {
        const hash = suites.byId(o.suite).?.hash;
        try w.int(u16, ext.pre_shared_key);
        const value = try w.open(u16);
        const identities = try w.open(u16);
        try w.vec(u16, o.ticket);
        const age: u64 = @intCast(@max(0, context.now() - o.created) * 1000);
        try w.int(u32, @as(u32, @truncate(age)) +% o.age_add);
        try w.close(u16, identities);
        const before = w.list.items.len;
        try w.int(u16, @intCast(1 + hash.len()));
        try w.int(u8, @intCast(hash.len()));
        try w.bytes(kdf.Secret.zeroes(hash).slice());
        try w.close(u16, value);
        try w.close(u16, extensions);
        try w.close(u24, at);
        // The binder covers every length, and so comes last.
        const mac = binder(hash, o.secret.slice(), s.transcript.items, w.list.items[at - 4 .. before]);
        @memcpy(w.list.items[before + 3 ..], mac.slice());
        try s.finish(at);
        return s.flushFlight();
    };
    try w.close(u16, extensions);
    try s.finish(at);
    try s.flushFlight();
}

/// Proves that the sender of a ClientHello knows the secret behind its ticket.
pub fn binder(hash: x509.Hash, psk: []const u8, before: []const u8, truncated: []const u8) kdf.Secret {
    const zero: kdf.Secret = .zeroes(hash);
    const early = kdf.extract(hash, &zero, psk);
    const base = kdf.deriveSecret(hash, &early, "res binder", &kdf.digest(hash, ""));
    var key: kdf.Secret = .zeroes(hash);
    kdf.expandLabel(hash, &base, "finished", "", key.buf[0..key.len]);
    var transcript: kdf.Hasher = .init(hash);
    transcript.update(before);
    transcript.update(truncated);
    return kdf.hmac(hash, key.slice(), &.{transcript.peek().slice()});
}

pub fn onMessage(s: *Session, message: []const u8) Error!void {
    const kind = message[0];
    const h = s.h.?;
    var r: wire.Reader = .{ .bytes = message[4..] };
    switch (s.state) {
        .server_hello => {
            if (kind != 2) return error.UNEXPECTED_MESSAGE;
            try onServerHello(s, message);
        },
        .encrypted_extensions => {
            if (kind != 8) return error.UNEXPECTED_MESSAGE;
            var extensions: hello.Extensions = try .init(try r.vec(u16));
            try r.end();
            while (extensions.next()) |e| {
                var value = e.value;
                switch (e.id) {
                    ext.server_name => if (s.options.server_name.len == 0) return error.UNEXPECTED_EXTENSION else try value.end(),
                    ext.supported_groups => {},
                    ext.alpn => try onAlpn(s, &value),
                    else => return error.UNEXPECTED_EXTENSION,
                }
            }
            try s.note(message);
            if (!s.resumed) {
                s.state = .certificate_request;
                return;
            }
            s.state = .server_finished;
            if (s.options.ask_verify) s.wait = .verify;
        },
        .certificate_request, .server_certificate => {
            if (kind == 13 and s.state == .certificate_request) {
                if ((try r.vec(u8)).len != 0) return error.DECODE_ERROR;
                const extensions: hello.Extensions = try .init(try r.vec(u16));
                try r.end();
                var schemes = extensions.find(ext.signature_algorithms) orelse return error.MISSING_EXTENSION;
                try s.readSchemes(&schemes);
                try schemes.end();
                h.certificate_requested = true;
                s.state = .server_certificate;
                return s.note(message);
            }
            if (kind != 11) return error.UNEXPECTED_MESSAGE;
            if ((try r.vec(u8)).len != 0) return error.DECODE_ERROR;
            try s.readChain(&r);
            try r.end();
            if (s.peer_chain.items.len == 0) return error.PEER_DID_NOT_RETURN_A_CERTIFICATE;
            try s.note(message);
            s.state = .server_certificate_verify;
        },
        .server_certificate_verify => {
            if (kind != 15) return error.UNEXPECTED_MESSAGE;
            try s.checkUsage(x509.KeyUsage.digital_signature);
            try s.checkCertificateVerify13(message);
            try s.checkChain();
            try s.note(message);
            s.state = .server_finished;
            if (s.options.ask_verify) s.wait = .verify;
        },
        .server_finished => {
            if (kind != 20) return error.UNEXPECTED_MESSAGE;
            try s.noMoreMessages(message);
            try s.checkFinished13(message, &h.server_secret);
            try s.note(message);
            try finish13(s);
        },
        .certificate12 => {
            if (kind != 11) return error.UNEXPECTED_MESSAGE;
            try s.readChain(&r);
            try r.end();
            if (s.peer_chain.items.len == 0) return error.PEER_DID_NOT_RETURN_A_CERTIFICATE;
            const suite = s.suite.?;
            const key = s.peer_chain.items[0].key orelse return error.UNSUPPORTED_ALGORITHM;
            const fits = if (suite.auth == .rsa) key.type == .rsa else context.isEc(key.type) or key.type == .ed25519;
            if (!fits) return error.WRONG_CERTIFICATE_TYPE;
            try s.checkUsage(if (suite.kx == .rsa) x509.KeyUsage.key_encipherment else x509.KeyUsage.digital_signature);
            try s.checkChain();
            try s.note(message);
            s.state = if (suite.kx == .rsa) .hello_done12 else .key_exchange12;
        },
        .key_exchange12, .hello_done12 => {
            if (kind == 22 and h.ocsp_expected) {
                h.ocsp_expected = false;
                try s.setOcsp(&r);
                return s.note(message);
            }
            h.ocsp_expected = false;
            if (s.state == .key_exchange12) {
                if (kind != 12) return error.UNEXPECTED_MESSAGE;
                try onKeyExchange(s, message);
                s.state = .hello_done12;
                return s.note(message);
            }
            if (kind == 13 and !h.certificate_requested) {
                _ = try r.vec(u8);
                if (s.version == tls12) try s.readSchemes(&r);
                _ = try r.vec(u16);
                try r.end();
                h.certificate_requested = true;
                return s.note(message);
            }
            if (kind != 14) return error.UNEXPECTED_MESSAGE;
            try r.end();
            try s.noMoreMessages(message);
            try s.note(message);
            if (s.options.ask_verify) {
                s.wait = .verify;
            } else try sendFlight12(s);
        },
        .change_cipher12 => {
            if (kind != 4 or !h.ticket_expected) return error.UNEXPECTED_MESSAGE;
            h.ticket_expected = false;
            h.lifetime_hint = try r.int(u32);
            const ticket = try r.vec(u16);
            try r.end();
            s.gpa.free(h.ticket);
            h.ticket = &.{};
            h.ticket = try s.gpa.dupe(u8, ticket);
            try s.note(message);
        },
        .finished12 => {
            try s.checkFinished12(message);
            if (s.resumed) try s.sendFinished12();
            const chain: saved.Chain = try .init(s.gpa, s.peer_chain.items);
            defer chain.deinit(s.gpa);
            var state = s.describe(s.master, chain);
            state.ticket = h.ticket;
            state.lifetime_hint = h.lifetime_hint;
            // A session that was resumed goes on being good without a new ticket.
            if (s.resumed and h.ticket.len == 0) if (h.offered) |o| {
                state.ticket = o.ticket;
                state.created = o.created;
                state.timeout = o.timeout;
            };
            try s.remember(&state, h.ticket.len > 0);
            try s.finishHandshake();
        },
        else => return error.UNEXPECTED_MESSAGE,
    }
}

/// The owner accepted the server's certificate.
pub fn afterVerify(s: *Session) Error!void {
    if (s.state == .hello_done12) try sendFlight12(s);
}

fn onAlpn(s: *Session, value: *wire.Reader) Error!void {
    if (s.options.alpn.len == 0) return error.UNEXPECTED_EXTENSION;
    var list = try value.sub(u16);
    try value.end();
    const protocol = try list.vec(u8);
    try list.end();
    if (protocol.len == 0 or !hello.hasProtocol(s.options.alpn, protocol)) return error.INVALID_ALPN_PROTOCOL;
    try s.setAlpn(protocol);
}

fn onServerHello(s: *Session, message: []const u8) Error!void {
    const h = s.h.?;
    const c = s.context;
    const m = try hello.Server.read(message);
    const retry = std.mem.eql(u8, &m.random, &common.hello_retry_request_random);
    var version = m.version;
    if (m.extensions.find(ext.supported_versions)) |value| {
        var r = value;
        version = try r.int(u16);
        try r.end();
        if (version != tls13 or m.version != tls12) return error.UNSUPPORTED_PROTOCOL;
    } else if (version >= tls13 or retry) return error.UNSUPPORTED_PROTOCOL;
    if (version < c.min_version or version > c.max_version) return error.UNSUPPORTED_PROTOCOL;
    if (h.retried and version != tls13) return error.WRONG_VERSION_NUMBER;
    if (c.max_version == tls13 and version < tls13 and
        (std.mem.eql(u8, m.random[24..], &common.downgrade_tls12_sentinel) or std.mem.eql(u8, m.random[24..], &common.downgrade_tls11_sentinel))) return error.TLS13_DOWNGRADE;
    const suite = suites.byId(m.suite) orelse return error.UNKNOWN_CIPHER_RETURNED;
    if (suite.isTls13() != (version == tls13) or suite.minVersion() > version) return error.WRONG_CIPHER_RETURNED;
    if (version < tls13) {
        for (c.suiteList()) |x| {
            if (x == suite) break;
        } else return error.WRONG_CIPHER_RETURNED;
    }
    if (h.retried and suite != s.suite.?) return error.WRONG_CIPHER_RETURNED;
    s.version = version;
    s.suite = suite;
    if (version < tls13) return onHello12(s, message, &m);
    if (!std.mem.eql(u8, m.session_id, h.session_id[0..h.session_id_len])) return error.SERVER_ECHOED_INVALID_SESSION_ID;
    if (retry) return onRetry(s, message, m.extensions);

    s.server_random = m.random;
    var extensions = m.extensions;
    var share: ?wire.Reader = null;
    var psk: []const u8 = "";
    while (extensions.next()) |e| {
        var value = e.value;
        switch (e.id) {
            ext.supported_versions => {},
            ext.key_share => share = value,
            ext.pre_shared_key => {
                const o = if (h.offered) |*o| o else return error.UNEXPECTED_EXTENSION;
                if (o.version != tls13) return error.UNEXPECTED_EXTENSION;
                if (try value.int(u16) != 0) return error.PSK_IDENTITY_NOT_FOUND;
                try value.end();
                if (suites.byId(o.suite).?.hash != suite.hash) return error.OLD_SESSION_PRF_HASH_MISMATCH;
                psk = o.secret.slice();
                s.resumed = true;
            },
            else => return error.UNEXPECTED_EXTENSION,
        }
    }
    var r = share orelse return error.MISSING_KEY_SHARE;
    const group = try r.int(u16);
    const peer = try r.vec(u16);
    try r.end();
    const own = for (&h.shares) |*slot| {
        if (slot.*) |*x| if (@backingInt(x.group) == group) break x;
    } else return error.WRONG_CURVE;
    var buf: [kx.max_secret]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const shared = own.agree(peer, &buf) catch return error.BAD_ECPOINT;
    s.group = own.group;
    try s.noMoreMessages(message);
    if (s.hasher == null) s.startHash();
    try s.note(message);
    try s.handshakeSecrets(psk, shared);
    s.setRead(.fromSecret(suite, &h.server_secret));
    s.setWrite(.fromSecret(suite, &h.client_secret));
    if (s.resumed) try s.restoreChain(&h.offered.?);
    s.state = .encrypted_extensions;
}

fn onRetry(s: *Session, message: []const u8, all: hello.Extensions) Error!void {
    const h = s.h.?;
    if (h.retried) return error.UNEXPECTED_MESSAGE;
    h.retried = true;
    var extensions = all;
    var changed = false;
    while (extensions.next()) |e| {
        var value = e.value;
        switch (e.id) {
            ext.supported_versions => {},
            ext.cookie => {
                const cookie = try value.vec(u16);
                try value.end();
                if (cookie.len == 0) return error.DECODE_ERROR;
                h.cookie = try s.gpa.dupe(u8, cookie);
                changed = true;
            },
            ext.key_share => {
                const id = try value.int(u16);
                try value.end();
                const group = kx.Group.fromId(id) orelse return error.WRONG_CURVE;
                if (std.mem.indexOfScalar(kx.Group, s.context.groups, group) == null) return error.WRONG_CURVE;
                for (&h.shares) |*slot| if (slot.*) |*share| {
                    if (share.group == group) return error.WRONG_CURVE;
                    share.deinit();
                    slot.* = null;
                };
                h.shares[0] = .generate(group);
                changed = true;
            },
            else => return error.UNEXPECTED_EXTENSION,
        }
    }
    if (!changed) return error.EMPTY_HELLO_RETRY_REQUEST;
    try s.noMoreMessages(message);
    if (h.offered) |o| if (o.version == tls13 and suites.byId(o.suite).?.hash != s.suite.?.hash) {
        h.offered = null;
    };
    try s.foldHello();
    try s.note(message);
    try s.sendChangeCipherSpec();
    s.startHash();
    try writeHello(s);
}

fn onHello12(s: *Session, message: []const u8, m: *const hello.Server) Error!void {
    const h = s.h.?;
    s.server_random = m.random;
    for (&h.shares) |*slot| if (slot.*) |*share| {
        share.deinit();
        slot.* = null;
    };
    var extensions = m.extensions;
    while (extensions.next()) |e| {
        var value = e.value;
        switch (e.id) {
            ext.server_name => if (s.options.server_name.len == 0) return error.UNEXPECTED_EXTENSION else try value.end(),
            ext.extended_master_secret => {
                try value.end();
                s.extended_master_secret = true;
            },
            ext.renegotiation_info => if ((try value.vec(u8)).len != 0) return error.RENEGOTIATION_MISMATCH,
            ext.ec_point_formats => if (std.mem.indexOfScalar(u8, try value.vec(u8), 0) == null) return error.ERROR_PARSING_EXTENSION,
            ext.session_ticket => {
                try value.end();
                if (!s.context.tickets) return error.UNEXPECTED_EXTENSION;
                h.ticket_expected = true;
            },
            ext.alpn => try onAlpn(s, &value),
            ext.status_request => {
                if (!s.options.request_ocsp) return error.UNEXPECTED_EXTENSION;
                h.ocsp_expected = true;
            },
            else => return error.UNEXPECTED_EXTENSION,
        }
    }
    s.startHash();
    try s.note(message);
    if (h.session_id_len == 0 or !std.mem.eql(u8, m.session_id, h.session_id[0..h.session_id_len])) {
        s.state = .certificate12;
        return;
    }
    const old = if (h.offered) |*o| o else return error.SERVER_ECHOED_INVALID_SESSION_ID;
    if (old.version == tls13) return error.SERVER_ECHOED_INVALID_SESSION_ID;
    if (old.version != s.version) return error.OLD_SESSION_VERSION_NOT_RETURNED;
    if (old.suite != s.suite.?.id) return error.OLD_SESSION_CIPHER_NOT_RETURNED;
    if (old.extended_master_secret != s.extended_master_secret) {
        return if (s.extended_master_secret) error.RESUMED_NON_EMS_SESSION_WITH_EMS_EXTENSION else error.RESUMED_EMS_SESSION_WITHOUT_EMS_EXTENSION;
    }
    s.resumed = true;
    s.master = old.secret;
    try s.log("CLIENT_RANDOM", &s.master);
    try s.restoreChain(old);
    s.deriveKeys();
    s.state = .change_cipher12;
    if (s.options.ask_verify) s.wait = .verify;
}

fn onKeyExchange(s: *Session, message: []const u8) Error!void {
    const h = s.h.?;
    var r: wire.Reader = .{ .bytes = message[4..] };
    if (try r.int(u8) != 3) return error.WRONG_CURVE;
    const group = kx.Group.fromId(try r.int(u16)) orelse return error.WRONG_CURVE;
    if (!group.isEc() or std.mem.indexOfScalar(kx.Group, s.context.groups, group) == null) return error.WRONG_CURVE;
    const point = try r.vec(u8);
    const params = r.bytes[0..r.pos];
    try s.checkSignature12(&r, &.{ &s.client_random, &s.server_random, params });
    s.group = group;
    h.shares[0] = .generate(group);
    // Only the secret is needed from here on.
    var buf: [kx.max_secret]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const shared = h.shares[0].?.agree(point, &buf) catch return error.BAD_ECPOINT;
    s.gpa.free(h.offered_bytes);
    h.offered_bytes = &.{};
    h.offered_bytes = try s.gpa.dupe(u8, shared);
}

/// The identity for a server that asks, or null when there is none to show.
fn chooseIdentity(s: *Session) Error!?*const context.Identity {
    const h = s.h.?;
    var any = false;
    for (s.context.identities.items) |*id| if (id.usable()) {
        any = true;
        if (s.version < tls12) return id;
        h.scheme = s.chooseScheme(id, s.version) orelse continue;
        return id;
    };
    return if (any) error.NO_COMMON_SIGNATURE_ALGORITHMS else null;
}

fn sendFlight12(s: *Session) Error!void {
    const h = s.h.?;
    const w = &s.flight;
    var identity: ?*const context.Identity = null;
    if (h.certificate_requested) {
        identity = try chooseIdentity(s);
        try s.sendCertificate(identity, "");
    }
    const at = try s.begin(16);
    if (s.suite.?.kx == .rsa) {
        const public = rsa.PublicKey.parse(s.peer_chain.items[0].key.?.bits) catch return error.BAD_RSA_ENCRYPT;
        var premaster: [48]u8 = undefined;
        defer std.crypto.secureZero(u8, &premaster);
        random.fill(&premaster);
        // The version of the hello, so that nobody can have lowered it.
        std.mem.writeInt(u16, premaster[0..2], @min(s.context.max_version, tls12), .big);
        var out: [rsa.max_bytes]u8 = undefined;
        try w.vec(u16, public.encryptPkcs1(&out, &premaster) catch return error.BAD_RSA_ENCRYPT);
        try s.finish(at);
        try s.deriveMaster(&premaster);
    } else {
        var buf: [kx.max_share]u8 = undefined;
        try w.vec(u8, h.shares[0].?.share(&buf));
        try s.finish(at);
        try s.deriveMaster(h.offered_bytes);
    }
    if (identity) |id| {
        const verify = try s.begin(15);
        try s.sendSignature12(id, h.scheme, &.{s.transcript.items});
        try s.finish(verify);
    }
    s.deriveKeys();
    try s.sendFinished12();
    s.state = .change_cipher12;
}

fn finish13(s: *Session) Error!void {
    const h = s.h.?;
    const suite = s.suite.?;
    const traffic = try s.applicationSecrets();
    // Only for what stands between: with the rest, so that nothing goes out if the server is refused.
    if (!h.retried) try s.sendChangeCipherSpec();
    if (h.certificate_requested) {
        const identity = try chooseIdentity(s);
        try s.sendCertificate(identity, "");
        if (identity) |id| try s.sendCertificateVerify13(id, h.scheme);
    }
    try s.sendFinished13(&h.client_secret);
    try s.flushFlight();
    s.resumption = kdf.deriveSecret(suite.hash, &h.secret, "res master", &s.transcriptHash());
    s.read_secret = traffic.server;
    s.write_secret = traffic.client;
    s.setRead(.fromSecret(suite, &s.read_secret));
    s.setWrite(.fromSecret(suite, &s.write_secret));
    // Until a ticket comes the session is known but cannot be resumed.
    const chain: saved.Chain = try .init(s.gpa, s.peer_chain.items);
    defer chain.deinit(s.gpa);
    try s.remember(&s.describe(s.resumption, chain), false);
    try s.finishHandshake();
}

const max_ticket = 0x8000;

/// A NewSessionTicket of TLS 1.3.
pub fn onTicket13(s: *Session, r: *wire.Reader) Error!void {
    const hash = s.suite.?.hash;
    const lifetime = try r.int(u32);
    const age_add = try r.int(u32);
    const nonce = try r.vec(u8);
    const ticket = try r.vec(u16);
    _ = try hello.Extensions.init(try r.vec(u16));
    try r.end();
    if (ticket.len == 0) return error.DECODE_ERROR;
    // One that is too long to come back in a ClientHello is of no use.
    if (lifetime == 0 or !s.context.tickets or ticket.len > max_ticket) return;
    var secret: kdf.Secret = .zeroes(hash);
    kdf.expandLabel(hash, &s.resumption, "resumption", nonce, secret.buf[0..secret.len]);
    const chain: saved.Chain = try .init(s.gpa, s.peer_chain.items);
    defer chain.deinit(s.gpa);
    var state = s.describe(secret, chain);
    state.age_add = age_add;
    state.ticket = ticket;
    // What the server says is only a cap on what this side keeps it for.
    state.timeout = @min(state.timeout, lifetime, 7 * 86400);
    try s.remember(&state, true);
}
