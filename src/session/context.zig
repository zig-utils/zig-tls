//! What connections share: identities, trust, and what may be negotiated.
//! Immutable once a session can see it, so threads may share it too.
const std = @import("std");
const kx = @import("kx.zig");
const pem = @import("pem.zig");
const keys = @import("keys.zig");
const x509 = @import("x509.zig");
const verify = @import("verify.zig");
const suites = @import("suites.zig");
const random = @import("../random.zig");

const Allocator = std.mem.Allocator;
const Certificate = x509.Certificate;

pub const Identity = struct {
    chain: []*Certificate = &.{},
    key: ?keys.PrivateKey = null,

    fn deinit(id: *Identity, gpa: Allocator) void {
        for (id.chain) |c| c.unref();
        gpa.free(id.chain);
        if (id.key) |*k| k.deinit(gpa);
    }

    pub fn usable(id: *const Identity) bool {
        return id.key != null and id.chain.len > 0;
    }
};

pub const KeyFile = struct { pem: []const u8, passphrase: ?[]const u8 = null };

pub const Options = struct {
    key: []const KeyFile = &.{},
    cert: []const []const u8 = &.{},
    /// Trusted instead of the default roots.
    ca: ?[]const []const u8 = null,
    crl: []const []const u8 = &.{},
    ciphers: ?[]const u8 = null,
    /// Colon separated, in the names of OpenSSL or of the RFCs.
    sigalgs: ?[]const u8 = null,
    groups: ?[]const u8 = null,
    min_version: u16 = 0,
    max_version: u16 = 0,
    /// OpenSSL's SSL_OP_* bits.
    secure_options: u64 = 0,
    session_timeout: u32 = 0,
    allow_partial_trust_chain: bool = false,
    request_cert: bool = false,
    reject_unauthorized: bool = true,
    /// 48 bytes in hex. Servers with the same key resume each other's sessions;
    /// without one, a context makes up its own.
    ticket_key: ?[]const u8 = null,
};

pub const Error = keys.PrivateKey.LoadError || error{
    ASN1_DECODE_ERROR,
    KEY_TYPE_MISMATCH,
    KEY_VALUES_MISMATCH,
    NO_CIPHER_MATCH,
    INVALID_COMMAND,
    INVALID_SIGNATURE_ALGORITHM,
    /// These have a message of their own in Bun, not one of OpenSSL's.
    InvalidCa,
    InvalidCrl,
    InvalidGroups,
    InvalidTicketKey,
};

/// Numbers of the TLS SignatureScheme registry.
pub const Scheme = u16;

const default_sigalgs = [_]Scheme{ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0603, 0x0201 };
/// BoringSSL signs with the first of these that the key and the peer know.
const default_signing = [_]Scheme{ 0x0807, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0603, 0x0806, 0x0601, 0x0203, 0x0201 };
const default_groups = [_]kx.Group{ .x25519_mlkem768, .x25519, .secp256r1, .secp384r1 };

const op_no_ticket = 0x4000;
const op_cipher_server_preference = 0x400000;

/// What the tickets of a server are sealed with. A key that it made up itself is replaced every two days and forgotten
/// two days later, so that whoever finds it out reads no connection from before.
pub const TicketKeys = struct {
    mutex: std.atomic.Mutex = .unlocked,
    current: [48]u8 = undefined,
    previous: [48]u8 = undefined,
    since: i64 = 0,
    is_given: bool = false,

    const period = 2 * 86400;

    /// The key to seal with, and the one that may have sealed what is still around.
    pub fn at(k: *TicketKeys, time: i64) struct { current: [48]u8, previous: ?[48]u8 } {
        while (!k.mutex.tryLock()) std.atomic.spinLoopHint();
        defer k.mutex.unlock();
        if (k.is_given) return .{ .current = k.current, .previous = null };
        const age = time -| k.since;
        if (age >= period) {
            if (age < 2 * period) k.previous = k.current else random.fill(&k.previous);
            random.fill(&k.current);
            k.since = time;
        }
        return .{ .current = k.current, .previous = k.previous };
    }

    fn wipe(k: *TicketKeys) void {
        std.crypto.secureZero(u8, &k.current);
        std.crypto.secureZero(u8, &k.previous);
    }
};

test "keys that a server made up are replaced" {
    const t = std.testing;
    var ticket_keys: TicketKeys = .{ .since = 0, .current = @splat(1), .previous = @splat(0) };
    const day = 86400;
    try t.expectEqual(@as([48]u8, @splat(1)), ticket_keys.at(day).current);
    const second = ticket_keys.at(2 * day);
    try t.expectEqual(@as([48]u8, @splat(1)), second.previous.?);
    try t.expect(!std.mem.eql(u8, &second.current, &second.previous.?));
    try t.expectEqual(second.current, ticket_keys.at(3 * day).current);
    // Nobody came for so long that both are too old.
    const last = ticket_keys.at(9 * day);
    try t.expect(!std.mem.eql(u8, &last.previous.?, &second.current));
    ticket_keys = .{ .current = @splat(2), .is_given = true };
    try t.expectEqual(@as([48]u8, @splat(2)), ticket_keys.at(100 * day).current);
    try t.expectEqual(null, ticket_keys.at(100 * day).previous);
}

pub const Context = struct {
    refs: std.atomic.Value(u32) = .init(1),
    gpa: Allocator,
    /// In the order in which a server tries them.
    identities: std.ArrayList(Identity) = .empty,
    store: *verify.Store,
    /// Subjects of the given CAs, which a server names when it asks for a certificate.
    ca_names: std.ArrayList([]const u8) = .empty,
    own_store: bool = false,
    suite_buf: [suites.all.len]*const suites.Suite = undefined,
    suite_len: usize = 0,
    sigalgs: []const Scheme = &default_sigalgs,
    signing: []const Scheme = &default_signing,
    groups: []const kx.Group = &default_groups,
    min_version: u16,
    max_version: u16,
    server_preference: bool,
    tickets: bool,
    session_timeout: u32,
    request_cert: bool,
    reject_unauthorized: bool,
    /// Sessions resume only under a context made from the same options.
    id: [32]u8,
    ticket_keys: TicketKeys,

    pub fn create(gpa: Allocator, options: Options, default_store: *verify.Store) Error!*Context {
        const c = try gpa.create(Context);
        c.* = .{
            .gpa = gpa,
            .store = default_store.ref(),
            .min_version = if (options.min_version == 0) suites.tls12 else options.min_version,
            .max_version = if (options.max_version == 0) suites.tls13 else options.max_version,
            .server_preference = options.secure_options & op_cipher_server_preference != 0,
            .tickets = options.secure_options & op_no_ticket == 0,
            .session_timeout = options.session_timeout,
            .request_cert = options.request_cert,
            .reject_unauthorized = options.reject_unauthorized,
            .id = digestOf(options),
            .ticket_keys = .{},
        };
        errdefer c.unref();
        if (options.ticket_key) |hex| {
            if (hex.len != 2 * c.ticket_keys.current.len) return error.InvalidTicketKey;
            _ = std.fmt.hexToBytes(&c.ticket_keys.current, hex) catch return error.InvalidTicketKey;
            c.ticket_keys.is_given = true;
        } else {
            random.fill(&c.ticket_keys.current);
            random.fill(&c.ticket_keys.previous);
            c.ticket_keys.since = now();
        }
        c.limitVersions(options.secure_options);

        // The order of the checks is the order in which Bun reports them.
        const several = options.cert.len > 0 and options.key.len > 0 and (options.cert.len > 1 or options.key.len > 1);
        if (!several) {
            var identity: Identity = .{};
            defer identity.deinit(gpa);
            for (options.cert) |text| {
                const chain = try c.parseChain(text);
                for (identity.chain) |old| old.unref();
                gpa.free(identity.chain);
                identity.chain = chain;
            }
            for (options.key) |file| {
                var key = try keys.PrivateKey.fromPem(gpa, file.pem, file.passphrase);
                errdefer key.deinit(gpa);
                if (identity.chain.len > 0) if (identity.chain[0].key) |public| try key.matches(public);
                if (identity.key) |*old| old.deinit(gpa);
                identity.key = key;
            }
            if (identity.key != null or identity.chain.len > 0) {
                try c.identities.append(gpa, identity);
                identity = .{};
            }
        }
        if (options.ca) |list| {
            const store = try c.ownStore(false);
            for (list) |text| try c.addAuthorities(store, text);
        }
        if (several) try c.pairIdentities(options);
        for (c.identities.items) |*id| try c.completeChain(id);

        const wanted = options.ciphers orelse "";
        // It can also be none, if a list selects no more than suites with a pre-shared key.
        c.suite_len = (try suites.parseList(if (wanted.len > 0) wanted else "ALL", &c.suite_buf)).len;

        if (options.crl.len > 0) {
            const store = try c.ownStore(true);
            for (options.crl) |text| try addRevocations(gpa, store, text);
            store.check_revocation = true;
        }
        if (options.allow_partial_trust_chain) (try c.ownStore(true)).partial_chain = true;
        if (options.sigalgs) |list| {
            const parsed = try parseSigalgs(gpa, list);
            c.sigalgs = parsed;
            c.signing = parsed;
        }
        if (options.groups) |list| c.groups = try parseGroups(gpa, list);
        return c;
    }

    pub fn ref(c: *Context) *Context {
        _ = c.refs.fetchAdd(1, .monotonic);
        return c;
    }

    pub fn unref(c: *Context) void {
        if (c.refs.fetchSub(1, .acq_rel) != 1) return;
        const gpa = c.gpa;
        for (c.identities.items) |*id| id.deinit(gpa);
        c.identities.deinit(gpa);
        c.store.unref();
        c.ca_names.deinit(gpa);
        if (c.sigalgs.ptr != &default_sigalgs) gpa.free(c.sigalgs);
        if (c.groups.ptr != &default_groups) gpa.free(c.groups);
        c.ticket_keys.wipe();
        gpa.destroy(c);
    }

    pub fn suiteList(c: *const Context) []const *const suites.Suite {
        return c.suite_buf[0..c.suite_len];
    }

    pub fn defaultIdentity(c: *const Context) ?*const Identity {
        for (c.identities.items) |*id| if (id.usable()) return id;
        return null;
    }

    /// `addCACert` of a context that nobody else shares yet.
    pub fn addAuthority(c: *Context, text: []const u8) Error!void {
        c.id = mixed(&c.id, text);
        try c.addAuthorities(try c.ownStore(true), text);
    }

    /// Another context with the identities of `from`: `setKeyCert`.
    pub fn withIdentities(c: *Context, from: *const Context) Allocator.Error!*Context {
        const gpa = c.gpa;
        const copy = try gpa.create(Context);
        copy.* = c.*;
        copy.refs = .init(1);
        copy.identities = .empty;
        copy.ca_names = .empty;
        _ = copy.store.ref();
        // Whoever adds an authority from here on does so to a store of its own.
        c.own_store = false;
        copy.own_store = false;
        copy.id = mixed(&c.id, &from.id);
        copy.sigalgs = &default_sigalgs;
        copy.groups = &default_groups;
        errdefer copy.unref();
        if (c.sigalgs.ptr != &default_sigalgs) copy.sigalgs = try gpa.dupe(Scheme, c.sigalgs);
        if (c.signing.ptr != &default_signing) copy.signing = copy.sigalgs;
        if (c.groups.ptr != &default_groups) copy.groups = try gpa.dupe(kx.Group, c.groups);
        try copy.ca_names.appendSlice(gpa, c.ca_names.items);
        for (from.identities.items) |*id| {
            var one: Identity = .{};
            errdefer one.deinit(gpa);
            if (id.key) |*k| one.key = try k.clone(gpa);
            one.chain = try gpa.dupe(*Certificate, id.chain);
            for (one.chain) |cert| _ = cert.ref();
            try copy.identities.append(gpa, one);
        }
        return copy;
    }

    fn limitVersions(c: *Context, options: u64) void {
        // SSL_OP_NO_TLSv1, _1, _2 and _3.
        const versions = [_]struct { u64, u16 }{ .{ 0x04000000, suites.tls10 }, .{ 0x10000000, suites.tls11 }, .{ 0x08000000, suites.tls12 }, .{ 0x20000000, suites.tls13 } };
        // A range has no holes: it ends before the first version that is off.
        var found = false;
        for (versions) |v| {
            const bit, const version = v;
            if (version < c.min_version or version > c.max_version) continue;
            if (options & bit == 0) {
                found = true;
            } else if (found) {
                c.max_version = version - 1;
                return;
            } else c.min_version = version + 1;
        }
    }

    fn ownStore(c: *Context, keep: bool) Allocator.Error!*verify.Store {
        if (!c.own_store) {
            const store = if (keep) try c.store.clone() else try verify.Store.create(c.gpa);
            c.store.unref();
            c.store = store;
            c.own_store = true;
        }
        return c.store;
    }

    fn parseChain(c: *Context, text: []const u8) Error![]*Certificate {
        var list: std.ArrayList(*Certificate) = .empty;
        errdefer {
            for (list.items) |cert| cert.unref();
            list.deinit(c.gpa);
        }
        var it: pem.Iterator = .{ .text = text };
        while (try nextCertificate(c.gpa, &it)) |cert| {
            errdefer cert.unref();
            try list.append(c.gpa, cert);
        }
        if (list.items.len == 0) return error.NO_START_LINE;
        return list.toOwnedSlice(c.gpa);
    }

    fn addAuthorities(c: *Context, store: *verify.Store, text: []const u8) Error!void {
        var it: pem.Iterator = .{ .text = text };
        var count: usize = 0;
        while (nextCertificate(c.gpa, &it) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidCa) |cert| {
            count += 1;
            try store.add(cert.ref());
            defer cert.unref();
            // The store holds the certificate, and so the name.
            const kept = for (store.certificates.items) |known| {
                if (known.eql(cert)) break known;
            } else unreachable;
            for (c.ca_names.items) |name| {
                if (std.mem.eql(u8, name, kept.subject)) break;
            } else try c.ca_names.append(c.gpa, kept.subject);
        }
        if (count == 0) return error.InvalidCa;
    }

    /// One identity for each type of key: the last certificate of a type, with
    /// whichever key fits it, ECDSA before Ed25519 before RSA.
    fn pairIdentities(c: *Context, options: Options) Error!void {
        const gpa = c.gpa;
        var leaf: [3]?[]*Certificate = @splat(null);
        defer for (leaf) |l| if (l) |chain| {
            for (chain) |cert| cert.unref();
            gpa.free(chain);
        };
        for (options.cert) |text| {
            const chain = try c.parseChain(text);
            const key = chain[0].key;
            const slot: usize = if (key == null) 2 else switch (key.?.type) {
                .p256, .p384, .p521 => 0,
                .ed25519 => 1,
                .rsa, .rsa_pss => 2,
            };
            if (leaf[slot]) |old| {
                for (old) |cert| cert.unref();
                gpa.free(old);
            }
            leaf[slot] = chain;
        }
        for (&leaf) |*slot| {
            const chain = slot.* orelse continue;
            var found: ?keys.PrivateKey = null;
            errdefer if (found) |*k| k.deinit(gpa);
            var mismatched = false;
            for (options.key) |file| {
                var key = try keys.PrivateKey.fromPem(gpa, file.pem, file.passphrase);
                const public = chain[0].key orelse {
                    key.deinit(gpa);
                    continue;
                };
                key.matches(public) catch |err| {
                    mismatched = mismatched or err == error.KEY_VALUES_MISMATCH;
                    key.deinit(gpa);
                    continue;
                };
                if (found) |*old| old.deinit(gpa);
                found = key;
            }
            if (found == null) {
                if (mismatched) return error.KEY_VALUES_MISMATCH;
                continue;
            }
            try c.identities.append(gpa, .{ .chain = chain, .key = found });
            found = null;
            slot.* = null;
        }
    }

    /// A certificate given alone gets the intermediates that the store knows.
    fn completeChain(c: *Context, id: *Identity) Allocator.Error!void {
        if (id.chain.len != 1) return;
        var result = try verify.verify(c.gpa, id.chain[0], .{ .store = c.store, .purpose = .server, .now = now() });
        defer result.chain.deinit(c.gpa);
        if (result.chain.items.len < 2) return;
        const chain = try c.gpa.dupe(*Certificate, result.chain.items);
        for (chain) |cert| _ = cert.ref();
        id.chain[0].unref();
        c.gpa.free(id.chain);
        id.chain = chain;
    }
};

pub fn now() i64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.REALTIME, &ts);
    return @intCast(ts.sec);
}

pub fn nextCertificate(gpa: Allocator, it: *pem.Iterator) Error!?*Certificate {
    while (it.next() catch return error.BAD_END_LINE) |block| {
        const known = for ([_][]const u8{ "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE" }) |label| {
            if (std.mem.eql(u8, block.label, label)) break true;
        } else false;
        if (!known) continue;
        const bytes = pem.decode(gpa, block) catch |err| return switch (err) {
            error.BadBase64 => error.BAD_BASE64_DECODE,
            error.OutOfMemory => error.OutOfMemory,
        };
        defer gpa.free(bytes);
        return Certificate.create(gpa, bytes) catch |err| switch (err) {
            error.InvalidDer => error.ASN1_DECODE_ERROR,
            error.OutOfMemory => error.OutOfMemory,
        };
    }
    return null;
}

fn addRevocations(gpa: Allocator, store: *verify.Store, text: []const u8) Error!void {
    var it: pem.Iterator = .{ .text = text };
    while (it.next() catch return error.InvalidCrl) |block| {
        if (!std.mem.eql(u8, block.label, "X509 CRL")) continue;
        const bytes = pem.decode(gpa, block) catch return error.InvalidCrl;
        defer gpa.free(bytes);
        const crl = x509.RevocationList.create(gpa, bytes) catch return error.InvalidCrl;
        errdefer crl.unref();
        // Only the first of a text counts, as PEM_read_bio_X509_CRL reads one.
        return store.lists.append(gpa, crl);
    }
    return error.InvalidCrl;
}

const Name = struct { []const u8, Scheme };
const scheme_names = [_]Name{
    .{ "rsa_pkcs1_sha1", 0x0201 },         .{ "RSA+SHA1", 0x0201 },
    .{ "ecdsa_sha1", 0x0203 },             .{ "ECDSA+SHA1", 0x0203 },
    .{ "rsa_pkcs1_sha256", 0x0401 },       .{ "RSA+SHA256", 0x0401 },
    .{ "rsa_pkcs1_sha384", 0x0501 },       .{ "RSA+SHA384", 0x0501 },
    .{ "rsa_pkcs1_sha512", 0x0601 },       .{ "RSA+SHA512", 0x0601 },
    .{ "ecdsa_secp256r1_sha256", 0x0403 }, .{ "ECDSA+SHA256", 0x0403 },
    .{ "ecdsa_secp384r1_sha384", 0x0503 }, .{ "ECDSA+SHA384", 0x0503 },
    .{ "ecdsa_secp521r1_sha512", 0x0603 }, .{ "ECDSA+SHA512", 0x0603 },
    .{ "rsa_pss_rsae_sha256", 0x0804 },    .{ "RSA-PSS+SHA256", 0x0804 },
    .{ "PSS+SHA256", 0x0804 },             .{ "rsa_pss_rsae_sha384", 0x0805 },
    .{ "RSA-PSS+SHA384", 0x0805 },         .{ "PSS+SHA384", 0x0805 },
    .{ "rsa_pss_rsae_sha512", 0x0806 },    .{ "RSA-PSS+SHA512", 0x0806 },
    .{ "PSS+SHA512", 0x0806 },             .{ "ed25519", 0x0807 },
};

fn parseSigalgs(gpa: Allocator, list: []const u8) Error![]const Scheme {
    var out: std.ArrayList(Scheme) = .empty;
    errdefer out.deinit(gpa);
    var it = std.mem.splitScalar(u8, list, ':');
    while (it.next()) |word| {
        const scheme = for (scheme_names) |n| {
            if (std.mem.eql(u8, n[0], word)) break n[1];
        } else return error.INVALID_SIGNATURE_ALGORITHM;
        if (std.mem.indexOfScalar(Scheme, out.items, scheme) != null) return error.INVALID_SIGNATURE_ALGORITHM;
        try out.append(gpa, scheme);
    }
    return out.toOwnedSlice(gpa);
}

fn parseGroups(gpa: Allocator, list: []const u8) Error![]const kx.Group {
    var out: std.ArrayList(kx.Group) = .empty;
    errdefer out.deinit(gpa);
    var it = std.mem.splitScalar(u8, list, ':');
    while (it.next()) |word| {
        const group = kx.Group.fromName(word) orelse return error.InvalidGroups;
        if (std.mem.indexOfScalar(kx.Group, out.items, group) != null) return error.InvalidGroups;
        try out.append(gpa, group);
    }
    return out.toOwnedSlice(gpa);
}

/// What a scheme means, with the type of key that TLS 1.3 ties it to.
pub fn algorithmOf(scheme: Scheme) ?struct { x509.SignatureAlgorithm, ?x509.KeyType } {
    return switch (scheme) {
        0x0201 => .{ .{ .rsa_pkcs1 = .sha1 }, .rsa },
        0x0203 => .{ .{ .ecdsa = .sha1 }, null },
        0x0401 => .{ .{ .rsa_pkcs1 = .sha256 }, .rsa },
        0x0501 => .{ .{ .rsa_pkcs1 = .sha384 }, .rsa },
        0x0601 => .{ .{ .rsa_pkcs1 = .sha512 }, .rsa },
        0x0403 => .{ .{ .ecdsa = .sha256 }, .p256 },
        0x0503 => .{ .{ .ecdsa = .sha384 }, .p384 },
        0x0603 => .{ .{ .ecdsa = .sha512 }, .p521 },
        0x0804 => .{ .{ .rsa_pss = .{ .hash = .sha256 } }, .rsa },
        0x0805 => .{ .{ .rsa_pss = .{ .hash = .sha384 } }, .rsa },
        0x0806 => .{ .{ .rsa_pss = .{ .hash = .sha512 } }, .rsa },
        0x0807 => .{ .ed25519, .ed25519 },
        else => null,
    };
}

pub fn schemeFits(scheme: Scheme, key: x509.KeyType, version: u16) bool {
    const algorithm, const wanted = algorithmOf(scheme) orelse return false;
    if (version == suites.tls13 and (algorithm == .rsa_pkcs1 or scheme == 0x0203)) return false;
    if (algorithm == .ecdsa and version < suites.tls13) return isEc(key);
    return key == wanted;
}

pub fn isEc(key: x509.KeyType) bool {
    return key == .p256 or key == .p384 or key == .p521;
}

fn mixed(id: *const [32]u8, more: []const u8) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(id);
    h.update(more);
    return h.finalResult();
}

fn digestOf(options: Options) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    const add = struct {
        fn add(st: *std.crypto.hash.sha2.Sha256, bytes: ?[]const u8) void {
            const text = bytes orelse return st.update(&.{0});
            st.update(&.{1});
            st.update(std.mem.asBytes(&text.len));
            st.update(text);
        }
    }.add;
    for (options.key) |k| {
        add(&h, k.pem);
        add(&h, k.passphrase);
    }
    add(&h, "cert");
    for (options.cert) |t| add(&h, t);
    add(&h, if (options.ca != null) "ca" else null);
    for (options.ca orelse &.{}) |t| add(&h, t);
    add(&h, "crl");
    for (options.crl) |t| add(&h, t);
    add(&h, options.ciphers);
    add(&h, options.sigalgs);
    add(&h, options.groups);
    inline for (.{ options.min_version, options.max_version, options.secure_options, options.session_timeout, options.allow_partial_trust_chain, options.request_cert, options.reject_unauthorized }) |v| h.update(std.mem.asBytes(&v));
    return h.finalResult();
}
