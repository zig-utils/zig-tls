//! Chain building and verification after BoringSSL's `X509_verify_cert`, with a
//! callback that always continues, as Bun and Node.js install one: the verdict
//! is the last thing found wrong, and so are its codes.
const std = @import("std");
const der = @import("der.zig");
const x509 = @import("x509.zig");

const Allocator = std.mem.Allocator;
const Certificate = x509.Certificate;
const RevocationList = x509.RevocationList;

/// X509_V_ERR_*
pub const Code = enum(u8) {
    ok = 0,
    unspecified = 1,
    unable_to_get_issuer_cert = 2,
    unable_to_get_crl = 3,
    unable_to_decode_issuer_public_key = 6,
    cert_signature_failure = 7,
    crl_signature_failure = 8,
    cert_not_yet_valid = 9,
    cert_has_expired = 10,
    crl_not_yet_valid = 11,
    crl_has_expired = 12,
    depth_zero_self_signed_cert = 18,
    self_signed_cert_in_chain = 19,
    unable_to_get_issuer_cert_locally = 20,
    unable_to_verify_leaf_signature = 21,
    cert_chain_too_long = 22,
    cert_revoked = 23,
    invalid_ca = 24,
    path_length_exceeded = 25,
    invalid_purpose = 26,
    cert_untrusted = 27,
    cert_rejected = 28,
    unable_to_get_crl_issuer = 33,
    unhandled_critical_extension = 34,
    keyusage_no_crl_sign = 35,
    unhandled_critical_crl_extension = 36,
    invalid_extension = 41,
    different_crl_scope = 44,
    permitted_violation = 47,
    excluded_violation = 48,
    subtree_minmax = 49,
    unsupported_constraint_type = 51,
    unsupported_constraint_syntax = 52,
    hostname_mismatch = 62,
    name_constraints_without_sans = 64,

    /// The code Bun reports: the names it does not list are UNSPECIFIED.
    pub fn name(code: Code) []const u8 {
        return switch (code) {
            .ok => "OK",
            .unable_to_get_issuer_cert => "UNABLE_TO_GET_ISSUER_CERT",
            .unable_to_get_crl => "UNABLE_TO_GET_CRL",
            .unable_to_decode_issuer_public_key => "UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY",
            .cert_signature_failure => "CERT_SIGNATURE_FAILURE",
            .crl_signature_failure => "CRL_SIGNATURE_FAILURE",
            .cert_not_yet_valid => "CERT_NOT_YET_VALID",
            .cert_has_expired => "CERT_HAS_EXPIRED",
            .crl_not_yet_valid => "CRL_NOT_YET_VALID",
            .crl_has_expired => "CRL_HAS_EXPIRED",
            .depth_zero_self_signed_cert => "DEPTH_ZERO_SELF_SIGNED_CERT",
            .self_signed_cert_in_chain => "SELF_SIGNED_CERT_IN_CHAIN",
            .unable_to_get_issuer_cert_locally => "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
            .unable_to_verify_leaf_signature => "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
            .cert_chain_too_long => "CERT_CHAIN_TOO_LONG",
            .cert_revoked => "CERT_REVOKED",
            .invalid_ca => "INVALID_CA",
            .path_length_exceeded => "PATH_LENGTH_EXCEEDED",
            .invalid_purpose => "INVALID_PURPOSE",
            .cert_untrusted => "CERT_UNTRUSTED",
            .cert_rejected => "CERT_REJECTED",
            .hostname_mismatch => "ERR_TLS_CERT_ALTNAME_INVALID",
            else => "UNSPECIFIED",
        };
    }

    pub fn message(code: Code) []const u8 {
        return switch (code) {
            .ok => "ok",
            .unspecified => "unspecified certificate verification error",
            .unable_to_get_issuer_cert => "unable to get issuer certificate",
            .unable_to_get_crl => "unable to get certificate CRL",
            .unable_to_decode_issuer_public_key => "unable to decode issuer public key",
            .cert_signature_failure => "certificate signature failure",
            .crl_signature_failure => "CRL signature failure",
            .cert_not_yet_valid => "certificate is not yet valid",
            .cert_has_expired => "certificate has expired",
            .crl_not_yet_valid => "CRL is not yet valid",
            .crl_has_expired => "CRL has expired",
            .depth_zero_self_signed_cert => "self signed certificate",
            .self_signed_cert_in_chain => "self signed certificate in certificate chain",
            .unable_to_get_issuer_cert_locally => "unable to get local issuer certificate",
            .unable_to_verify_leaf_signature => "unable to verify the first certificate",
            .cert_chain_too_long => "certificate chain too long",
            .cert_revoked => "certificate revoked",
            .invalid_ca => "invalid CA certificate",
            .path_length_exceeded => "path length constraint exceeded",
            .invalid_purpose => "unsupported certificate purpose",
            .cert_untrusted => "certificate not trusted",
            .cert_rejected => "certificate rejected",
            .unable_to_get_crl_issuer => "unable to get CRL issuer certificate",
            .unhandled_critical_extension => "unhandled critical extension",
            .keyusage_no_crl_sign => "key usage does not include CRL signing",
            .unhandled_critical_crl_extension => "unhandled critical CRL extension",
            .invalid_extension => "invalid or inconsistent certificate extension",
            .different_crl_scope => "Different CRL scope",
            .permitted_violation => "permitted subtree violation",
            .excluded_violation => "excluded subtree violation",
            .subtree_minmax => "name constraints minimum and maximum not supported",
            .unsupported_constraint_type => "unsupported name constraint type",
            .unsupported_constraint_syntax => "unsupported or invalid name constraint syntax",
            .hostname_mismatch => "Hostname/IP does not match certificate's altnames",
            .name_constraints_without_sans => "Issuer has name constraints but leaf has no SANs",
        };
    }
};

/// Trust anchors and revocation lists. Immutable once a session can see it.
pub const Store = struct {
    refs: std.atomic.Value(u32) = .init(1),
    gpa: Allocator,
    certificates: std.ArrayList(*Certificate) = .empty,
    lists: std.ArrayList(*RevocationList) = .empty,
    /// Accept a chain that ends at any certificate of the store.
    partial_chain: bool = false,
    check_revocation: bool = false,

    pub fn create(gpa: Allocator) Allocator.Error!*Store {
        const s = try gpa.create(Store);
        s.* = .{ .gpa = gpa };
        return s;
    }

    pub fn clone(s: *const Store) Allocator.Error!*Store {
        const copy = try create(s.gpa);
        errdefer copy.unref();
        copy.partial_chain = s.partial_chain;
        copy.check_revocation = s.check_revocation;
        try copy.certificates.ensureTotalCapacity(s.gpa, s.certificates.items.len);
        for (s.certificates.items) |c| copy.certificates.appendAssumeCapacity(c.ref());
        try copy.lists.ensureTotalCapacity(s.gpa, s.lists.items.len);
        for (s.lists.items) |l| copy.lists.appendAssumeCapacity(l.ref());
        return copy;
    }

    pub fn ref(s: *Store) *Store {
        _ = s.refs.fetchAdd(1, .monotonic);
        return s;
    }

    pub fn unref(s: *Store) void {
        if (s.refs.fetchSub(1, .acq_rel) != 1) return;
        for (s.certificates.items) |c| c.unref();
        for (s.lists.items) |l| l.unref();
        s.certificates.deinit(s.gpa);
        s.lists.deinit(s.gpa);
        s.gpa.destroy(s);
    }

    pub fn contains(s: *const Store, cert: *const Certificate) bool {
        for (s.certificates.items) |c| if (c.eql(cert)) return true;
        return false;
    }

    /// Takes the reference.
    pub fn add(s: *Store, cert: *Certificate) Allocator.Error!void {
        if (s.contains(cert)) return cert.unref();
        errdefer cert.unref();
        try s.certificates.append(s.gpa, cert);
    }

    /// The issuer that is valid now. An anchor out of its time counts as absent, so it cannot shadow its renewal.
    pub fn issuerOf(s: *const Store, cert: *const Certificate, now: i64) ?*Certificate {
        for (s.certificates.items) |c| if (cert.issuedBy(c) and outOfDate(c, now) == null) return c;
        return null;
    }

    /// What keeps an issuer of `cert` that is here from being an anchor.
    fn staleIssuer(s: *const Store, cert: *const Certificate, now: i64) ?Code {
        for (s.certificates.items) |c| if (cert.issuedBy(c)) if (outOfDate(c, now)) |code| return code;
        return null;
    }
};

fn outOfDate(c: *const Certificate, now: i64) ?Code {
    if (now < c.not_before) return .cert_not_yet_valid;
    return if (now > c.not_after) .cert_has_expired else null;
}

pub const Purpose = enum { server, client };

pub const Options = struct {
    store: *const Store,
    /// What the peer sent after its leaf, in any order.
    untrusted: []const *Certificate = &.{},
    purpose: Purpose,
    now: i64,
};

pub const Result = struct {
    code: Code,
    chain: Chain,
};

pub const max_depth = 100;
const Chain = std.ArrayList(*Certificate);

/// The chain borrows its certificates from `leaf` and the options.
pub fn verify(gpa: Allocator, leaf: *Certificate, options: Options) Allocator.Error!Result {
    var v: Verifier = .{ .gpa = gpa, .options = options };
    errdefer v.chain.deinit(gpa);
    if (leaf.selfIssued() and !leaf.selfSigned() and v.fitsPurpose(leaf, false) and options.store.contains(leaf)) {
        // A self-issued leaf that may not sign is its own anchor when the store holds it.
        v.partial_chain = true;
    }
    v.partial_chain = v.partial_chain or options.store.partial_chain;
    try v.build(leaf);
    v.checkExtensions();
    if (options.store.check_revocation) v.checkRevocation();
    v.checkSignatures();
    // Of a chain that nobody vouches for it says nothing, and its length is up to a stranger.
    switch (v.code) {
        .ok, .cert_has_expired, .cert_not_yet_valid => v.checkNameConstraints(),
        else => {},
    }
    v.checkBlocked();
    return .{ .code = v.code, .chain = v.chain };
}

const Verifier = struct {
    gpa: Allocator,
    options: Options,
    partial_chain: bool = false,
    code: Code = .ok,
    chain: Chain = .empty,

    fn build(v: *Verifier, leaf: *Certificate) !void {
        const store = v.options.store;
        const now = v.options.now;
        const chain = &v.chain;
        try chain.append(v.gpa, leaf);
        var last = leaf;
        while (!last.selfSigned() and store.issuerOf(last, now) == null) {
            if (chain.items.len > max_depth) break;
            last = v.untrustedIssuer(last) orelse break;
            try chain.append(v.gpa, last);
        }
        var untrusted = chain.items.len;

        var top: ?*Certificate = null;
        var bad = false;
        if (last.selfSigned()) {
            if (chain.items.len == 1) {
                if (store.contains(last)) {
                    untrusted = 0;
                } else {
                    v.code = .depth_zero_self_signed_cert;
                    bad = true;
                }
            } else {
                top = chain.pop();
                untrusted -= 1;
                last = chain.items[untrusted - 1];
            }
        }
        while (!last.selfSigned() and chain.items.len <= max_depth) {
            last = store.issuerOf(last, now) orelse break;
            try chain.append(v.gpa, last);
        }
        if (v.trusted(untrusted) or bad) return;
        if (top) |self_signed| if (last.issuedBy(self_signed)) {
            try chain.append(v.gpa, self_signed);
            v.code = .self_signed_cert_in_chain;
            return;
        };
        v.code = if (untrusted >= chain.items.len) .unable_to_get_issuer_cert_locally else .unable_to_get_issuer_cert;
        // An anchor that is out of date is none, but says more than that there is none.
        var i = chain.items.len;
        while (i > 0) {
            i -= 1;
            if (store.staleIssuer(chain.items[i], now)) |code| {
                v.code = code;
                break;
            }
        }
    }

    fn untrustedIssuer(v: *Verifier, cert: *Certificate) ?*Certificate {
        var best: ?*Certificate = null;
        for (v.options.untrusted) |c| {
            if (!cert.issuedBy(c) or std.mem.indexOfScalar(*Certificate, v.chain.items, c) != null) continue;
            if (c.not_before <= v.options.now and v.options.now <= c.not_after) return c;
            if (best == null) best = c;
        }
        return best;
    }

    fn trusted(v: *Verifier, untrusted: usize) bool {
        for (v.chain.items[untrusted..]) |c| if (c.selfSigned()) return true;
        if (!v.partial_chain) return false;
        return untrusted < v.chain.items.len or v.options.store.contains(v.chain.items[0]);
    }

    fn fitsPurpose(v: *Verifier, c: *const Certificate, ca: bool) bool {
        if (c.extended_key_usage) |usage| {
            if (!(if (v.options.purpose == .server) usage.server else usage.client)) return false;
        }
        if (ca) return c.canSignCertificates();
        const wanted: u8 = x509.KeyUsage.digital_signature | x509.KeyUsage.key_agreement |
            @as(u8, if (v.options.purpose == .server) x509.KeyUsage.key_encipherment else 0);
        return !c.lacksUsage(wanted);
    }

    fn checkExtensions(v: *Verifier) void {
        var path_len: usize = 0;
        for (v.chain.items, 0..) |c, i| {
            if (c.invalid_extension) v.code = .invalid_extension;
            if (c.unknown_critical) v.code = .unhandled_critical_extension;
            if (i > 0 and !c.canSignCertificates()) v.code = .invalid_ca;
            if (!v.fitsPurpose(c, i > 0)) v.code = .invalid_purpose;
            const self_issued = c.selfIssued();
            if (i > 1 and !self_issued) if (c.path_len) |max| {
                if (path_len > @as(usize, max) + 1) v.code = .path_length_exceeded;
            };
            if (!self_issued) path_len += 1;
        }
    }

    fn checkRevocation(v: *Verifier) void {
        for (v.chain.items, 0..) |c, i| {
            const issuer = if (i + 1 < v.chain.items.len) v.chain.items[i + 1] else if (c.selfIssued()) c else null;
            if (v.revocation(c, issuer)) |code| v.code = code;
        }
    }

    fn revocation(v: *Verifier, cert: *const Certificate, issuer_: ?*const Certificate) ?Code {
        const now = v.options.now;
        var found: ?*const RevocationList = null;
        for (v.options.store.lists.items) |list| {
            if (!x509.namesEqual(list.issuer, cert.issuer)) continue;
            if (issuer_) |issuer| if (list.authority_key_id.key_id) |id| if (issuer.subject_key_id) |s| {
                if (!std.mem.eql(u8, id, s)) continue;
            };
            if (found == null or list.this_update > found.?.this_update) found = list;
        }
        const list = found orelse return .unable_to_get_crl;
        const issuer = issuer_ orelse return .unable_to_get_crl_issuer;
        var code: ?Code = null;
        if (issuer.lacksUsage(x509.KeyUsage.crl_sign)) code = .keyusage_no_crl_sign;
        if (now < list.this_update) code = .crl_not_yet_valid;
        if (list.next_update) |next| if (now > next) {
            code = .crl_has_expired;
        };
        const key = issuer.key orelse return .unable_to_decode_issuer_public_key;
        const algorithm = list.signature_algorithm orelse return .crl_signature_failure;
        key.verify(algorithm, &.{list.tbs}, list.signature) catch return .crl_signature_failure;
        if (list.unknown_critical) code = .unhandled_critical_crl_extension;
        switch (list.status(cert.serial) catch return .crl_signature_failure) {
            .good => {},
            .revoked => code = .cert_revoked,
            .unknown_critical => code = .unhandled_critical_crl_extension,
        }
        return code;
    }

    fn checkSignatures(v: *Verifier) void {
        const items = v.chain.items;
        var issuer = items[items.len - 1];
        var n = items.len;
        if (issuer.issuedBy(issuer)) {
            // The signature of an anchor on itself says nothing.
            v.checkTime(issuer);
            n -= 1;
        } else if (v.partial_chain) {
            v.checkTime(issuer);
            n -= 1;
        } else if (n == 1) {
            // Unless `build` knows better what is wrong with the issuer.
            if (v.code != .cert_has_expired and v.code != .cert_not_yet_valid) v.code = .unable_to_verify_leaf_signature;
            return;
        } else n -= 1;
        while (n > 0) {
            n -= 1;
            const subject = items[n];
            if (issuer.key) |key| {
                subject.verifySignature(key) catch {
                    v.code = .cert_signature_failure;
                };
            } else v.code = .unable_to_decode_issuer_public_key;
            v.checkTime(subject);
            issuer = subject;
        }
    }

    fn checkTime(v: *Verifier, c: *const Certificate) void {
        if (outOfDate(c, v.options.now)) |code| v.code = code;
    }

    fn checkNameConstraints(v: *Verifier) void {
        const items = v.chain.items;
        const constrained = for (items[1..]) |ca| {
            if (ca.name_constraints != null) break true;
        } else false;
        if (constrained and namesHostBySubject(items[0], v.options.purpose)) {
            v.code = .name_constraints_without_sans;
            return;
        }
        var budget: usize = max_name_checks;
        var i = items.len;
        while (i > 0) {
            i -= 1;
            // A self-issued certificate is bound only as the leaf (RFC 5280, 6.1.4).
            if (i > 0 and items[i].selfIssued()) continue;
            for (items[i + 1 ..]) |ca| {
                const constraints = ca.name_constraints orelse continue;
                if (checkNames(items[i], constraints, &budget) catch .unsupported_constraint_syntax) |code| v.code = code;
                if (budget == 0) return;
            }
        }
    }

    fn checkBlocked(v: *Verifier) void {
        for (v.chain.items) |c| if (isBlocked(c)) {
            v.code = .cert_revoked;
        };
        // A chain that did not verify may stop short of the blocked key.
        if (v.code != .ok) for (v.options.untrusted) |c| if (isBlocked(c)) {
            v.code = .cert_revoked;
        };
    }
};

/// How many names are held against how many constraints, for a whole chain.
const max_name_checks = 1 << 20;

/// Whether a host can be recognized by the common name, which no constraint covers. It is, when there is no name of a
/// host or address in the subject alternative names.
fn namesHostBySubject(leaf: *const Certificate, purpose: Purpose) bool {
    var names = leaf.altNames();
    while (names.next() catch return true) |name| switch (name.type) {
        .dns, .ip, .uri => return false,
        else => {},
    };
    var parts: x509.NameParts = .init(leaf.subject);
    while (parts.next() catch return true) |part| {
        if (!der.oidEql(part.id, "2.5.4.3")) continue;
        // UTF8String, PrintableString, TeletexString and IA5String. The others have several bytes for a letter.
        if (std.mem.indexOfScalar(u8, &.{ 0x0c, 0x13, 0x14, 0x16 }, part.value.tag) == null) return true;
        const value = part.value.body;
        const fits = for (value) |byte| {
            if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "-._*", byte) == null) break false;
        } else value.len > 0;
        // The name of a client is rarely one of a host.
        if (fits and (purpose == .server or std.mem.indexOfScalar(u8, value, '.') != null)) return true;
    }
    return false;
}

fn checkNames(c: *const Certificate, constraints: []const u8, budget: *usize) der.Error!?Code {
    var directory: x509.GeneralName = .{ .type = .directory, .value = c.subject };
    var parts: x509.NameParts = .init(c.subject);
    const has_subject = (try parts.next()) != null;
    if (has_subject) if (try checkName(directory, constraints, budget)) |code| return code;
    parts = .init(c.subject);
    while (try parts.next()) |part| {
        if (!der.oidEql(part.id, "1.2.840.113549.1.9.1")) continue;
        if (try checkName(.{ .type = .email, .value = part.value.body }, constraints, budget)) |code| return code;
    }
    var names = c.altNames();
    while (try names.next()) |name| {
        directory = name;
        // The Name of a directoryName keeps its header here.
        if (try checkName(directory, constraints, budget)) |code| return code;
    }
    return null;
}

test "the number of name checks is limited" {
    const t = std.testing;
    // Excludes "b" three times.
    const tree = "\x30\x03\x82\x01b";
    const constraints = "\xa1\x0f" ++ tree ++ tree ++ tree;
    const name: x509.GeneralName = .{ .type = .dns, .value = "a" };
    var budget: usize = 6;
    try t.expectEqual(null, try checkName(name, constraints, &budget));
    try t.expectEqual(3, budget);
    try t.expectEqual(Code.unspecified, try checkName(name, constraints, &budget));
    try t.expectEqual(0, budget);
}

fn checkName(name: x509.GeneralName, constraints: []const u8, budget: *usize) der.Error!?Code {
    var r: der.Reader = .{ .bytes = constraints };
    const permitted = try r.optional(0xa0);
    const excluded = try r.optional(0xa1);
    var restricted = false;
    var allowed = false;
    if (permitted) |list| {
        var trees = list.reader();
        while (!trees.done()) {
            budget.* -|= 1;
            if (budget.* == 0) return .unspecified;
            var tree = try trees.sequence();
            const base = try x509.generalName(try tree.any());
            if (base.type != name.type) continue;
            if (!tree.done()) return .subtree_minmax;
            restricted = true;
            if (!allowed) switch (try within(name, base)) {
                .yes => allowed = true,
                .no => {},
                .unsupported => return .unsupported_constraint_type,
            };
        }
    }
    if (restricted and !allowed) return .permitted_violation;
    if (excluded) |list| {
        var trees = list.reader();
        while (!trees.done()) {
            budget.* -|= 1;
            if (budget.* == 0) return .unspecified;
            var tree = try trees.sequence();
            const base = try x509.generalName(try tree.any());
            if (base.type != name.type) continue;
            if (!tree.done()) return .subtree_minmax;
            switch (try within(name, base)) {
                .yes => return .excluded_violation,
                .no => {},
                .unsupported => return .unsupported_constraint_type,
            }
        }
    }
    return null;
}

fn within(name: x509.GeneralName, base: x509.GeneralName) der.Error!enum { yes, no, unsupported } {
    const n = name.value;
    const b = base.value;
    switch (name.type) {
        .dns => {
            if (b.len == 0) return .yes;
            if (n.len < b.len or !std.ascii.endsWithIgnoreCase(n, b)) return .no;
            return if (n.len == b.len or b[0] == '.' or n[n.len - b.len - 1] == '.') .yes else .no;
        },
        .email => {
            const at = std.mem.lastIndexOfScalar(u8, n, '@') orelse return .no;
            if (std.mem.lastIndexOfScalar(u8, b, '@')) |base_at| {
                const same_user = base_at == 0 or std.mem.eql(u8, n[0..at], b[0..base_at]);
                return if (same_user and std.ascii.eqlIgnoreCase(n[at + 1 ..], b[base_at + 1 ..])) .yes else .no;
            }
            if (b.len > 0 and b[0] == '.') return if (std.ascii.endsWithIgnoreCase(n, b)) .yes else .no;
            return if (std.ascii.eqlIgnoreCase(n[at + 1 ..], b)) .yes else .no;
        },
        .uri => {
            const scheme = std.mem.indexOf(u8, n, "://") orelse return .no;
            const rest = n[scheme + 3 ..];
            const host = rest[0 .. std.mem.indexOfAny(u8, rest, ":/") orelse rest.len];
            if (host.len == 0) return .no;
            if (b.len > 0 and b[0] == '.') return if (std.ascii.endsWithIgnoreCase(host, b)) .yes else .no;
            return if (std.ascii.eqlIgnoreCase(host, b)) .yes else .no;
        },
        .directory => {
            // The base must be the start of the name.
            var x: x509.NameParts = .init(n);
            var y: x509.NameParts = .init(b);
            while (try y.next()) |want| {
                const have = (try x.next()) orelse return .no;
                if (!std.mem.eql(u8, have.id.body, want.id.body) or !std.ascii.eqlIgnoreCase(have.value.body, want.value.body)) return .no;
            }
            return .yes;
        },
        .ip => {
            if (b.len != 2 * n.len) return .no;
            for (n, b[0..n.len], b[n.len..]) |x, y, mask| if ((x ^ y) & mask != 0) return .no;
            return .yes;
        },
        else => return .unsupported,
    }
}

/// SHA-256 of the SubjectPublicKeyInfo of keys that Node.js and Bun refuse in
/// any chain: the eMudhra TLS intermediates.
const blocked_keys = [_]*const [64]u8{
    "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
    "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
    "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
    "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
    "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
    "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
    "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
    "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
};

fn isBlocked(c: *const Certificate) bool {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(c.spki, &digest, .{});
    const text = std.fmt.bytesToHex(digest, .lower);
    for (blocked_keys) |k| if (std.mem.eql(u8, &text, k)) return true;
    return false;
}
