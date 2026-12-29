//! Certificates, revocation lists and public keys as a TLS peer needs them.
//! Certificates are immutable and reference counted, so contexts, sessions and
//! threads share them.
const std = @import("std");
const der = @import("der.zig");
const rsa = @import("rsa.zig");
const p521 = @import("p521.zig");

const Allocator = std.mem.Allocator;
const tag = der.tag;
pub const Hash = rsa.Hash;

pub const KeyType = enum { rsa, rsa_pss, p256, p384, p521, ed25519 };

/// A public key inside the bytes of its certificate.
pub const Key = struct {
    type: KeyType,
    bits: []const u8,

    /// `unknown` when the algorithm or the curve is not one that TLS can use.
    fn parse(spki: der.Element) der.Error!?Key {
        var outer = spki.reader();
        var algorithm = try outer.sequence();
        const id = try algorithm.expect(tag.oid);
        const bits = try outer.bits();
        try outer.end();
        const key_type: KeyType = if (der.oidEql(id, "1.2.840.113549.1.1.1"))
            .rsa
        else if (der.oidEql(id, "1.2.840.113549.1.1.10"))
            .rsa_pss
        else if (der.oidEql(id, "1.3.101.112"))
            .ed25519
        else if (der.oidEql(id, "1.2.840.10045.2.1")) blk: {
            break :blk curve((try algorithm.optional(tag.oid)) orelse return null) orelse return null;
        } else return null;
        return .{ .type = key_type, .bits = bits };
    }

    pub fn curve(id: der.Element) ?KeyType {
        if (der.oidEql(id, "1.2.840.10045.3.1.7")) return .p256;
        if (der.oidEql(id, "1.3.132.0.34")) return .p384;
        if (der.oidEql(id, "1.3.132.0.35")) return .p521;
        return null;
    }

    /// `parts` are hashed one after the other.
    pub fn verify(key: Key, algorithm: SignatureAlgorithm, parts: []const []const u8, signature: []const u8) error{InvalidSignature}!void {
        var buf: [64]u8 = undefined;
        switch (algorithm) {
            .rsa_pkcs1 => |hash| {
                if (key.type != .rsa) return error.InvalidSignature;
                const k = rsa.PublicKey.parse(key.bits) catch return error.InvalidSignature;
                return k.verifyPkcs1(hash, hash.digest(parts, &buf), signature);
            },
            .rsa_pss => |pss| {
                if (key.type != .rsa and key.type != .rsa_pss) return error.InvalidSignature;
                const k = rsa.PublicKey.parse(key.bits) catch return error.InvalidSignature;
                return k.verifyPss(pss.hash, pss.hash.digest(parts, &buf), signature, pss.salt_len);
            },
            .ecdsa => |hash| return key.verifyEcdsa(hash.digest(parts, &buf), signature),
            .ed25519 => {
                if (key.type != .ed25519 or key.bits.len != 32 or signature.len != 64) return error.InvalidSignature;
                const Ed25519 = std.crypto.sign.Ed25519;
                const public = Ed25519.PublicKey.fromBytes(key.bits[0..32].*) catch return error.InvalidSignature;
                var st = Ed25519.Signature.fromBytes(signature[0..64].*).verifier(public) catch return error.InvalidSignature;
                for (parts) |p| st.update(p);
                st.verify() catch return error.InvalidSignature;
            },
        }
    }

    fn verifyEcdsa(key: Key, digest: []const u8, signature: []const u8) error{InvalidSignature}!void {
        var r: der.Reader = .{ .bytes = signature };
        var seq = r.sequence() catch return error.InvalidSignature;
        const a = seq.unsigned() catch return error.InvalidSignature;
        const b = seq.unsigned() catch return error.InvalidSignature;
        if (!seq.done() or !r.done()) return error.InvalidSignature;
        switch (key.type) {
            .p256 => return ecdsa(std.crypto.sign.ecdsa.EcdsaP256Sha256, key.bits, digest, a, b),
            .p384 => return ecdsa(std.crypto.sign.ecdsa.EcdsaP384Sha384, key.bits, digest, a, b),
            .p521 => {
                const k = p521.PublicKey.fromSec1(key.bits) catch return error.InvalidSignature;
                return k.verify(digest, a, b);
            },
            else => return error.InvalidSignature,
        }
    }

    fn ecdsa(comptime Scheme: type, bits: []const u8, digest: []const u8, r: []const u8, s: []const u8) error{InvalidSignature}!void {
        const n = Scheme.Curve.scalar.encoded_length;
        if (r.len > n or s.len > n) return error.InvalidSignature;
        var sig: Scheme.Signature = .{ .r = @splat(0), .s = @splat(0) };
        @memcpy(sig.r[n - r.len ..], r);
        @memcpy(sig.s[n - s.len ..], s);
        const public = Scheme.PublicKey.fromSec1(bits) catch return error.InvalidSignature;
        sig.verifyPrehashed(fitDigest(n, digest), public) catch return error.InvalidSignature;
    }
};

/// The leftmost bytes of a digest, as an integer of n bytes (FIPS 186-5, 6.4).
pub fn fitDigest(comptime n: usize, digest: []const u8) [n]u8 {
    var out: [n]u8 = @splat(0);
    const take = @min(n, digest.len);
    @memcpy(out[n - take ..], digest[0..take]);
    return out;
}

pub const SignatureAlgorithm = union(enum) {
    rsa_pkcs1: Hash,
    rsa_pss: struct { hash: Hash, salt_len: ?usize = null },
    ecdsa: Hash,
    ed25519,

    fn parse(element: der.Element) der.Error!?SignatureAlgorithm {
        var r = element.reader();
        const id = try r.expect(tag.oid);
        const table = .{
            .{ "1.2.840.113549.1.1.5", SignatureAlgorithm{ .rsa_pkcs1 = .sha1 } },
            .{ "1.2.840.113549.1.1.11", SignatureAlgorithm{ .rsa_pkcs1 = .sha256 } },
            .{ "1.2.840.113549.1.1.12", SignatureAlgorithm{ .rsa_pkcs1 = .sha384 } },
            .{ "1.2.840.113549.1.1.13", SignatureAlgorithm{ .rsa_pkcs1 = .sha512 } },
            .{ "1.2.840.10045.4.1", SignatureAlgorithm{ .ecdsa = .sha1 } },
            .{ "1.2.840.10045.4.3.2", SignatureAlgorithm{ .ecdsa = .sha256 } },
            .{ "1.2.840.10045.4.3.3", SignatureAlgorithm{ .ecdsa = .sha384 } },
            .{ "1.2.840.10045.4.3.4", SignatureAlgorithm{ .ecdsa = .sha512 } },
            .{ "1.3.101.112", SignatureAlgorithm{ .ed25519 = {} } },
        };
        inline for (table) |row| if (der.oidEql(id, row[0])) return row[1];
        if (der.oidEql(id, "1.2.840.113549.1.1.10")) return pssParameters(r);
        return null;
    }

    /// Only the shapes TLS has: MGF-1 with the digest of the message.
    fn pssParameters(rest: der.Reader) der.Error!?SignatureAlgorithm {
        var r = rest;
        var fields = try r.sequence();
        const hash_field = (try fields.optional(0xa0)) orelse return null;
        const mgf_field = (try fields.optional(0xa1)) orelse return null;
        const salt_field = (try fields.optional(0xa2)) orelse return null;
        var hash_reader = hash_field.reader();
        const hash = (try digestAlgorithm(try hash_reader.expect(tag.sequence))) orelse return null;
        var mgf_reader = mgf_field.reader();
        var mgf = try mgf_reader.sequence();
        if (!der.oidEql(try mgf.expect(tag.oid), "1.2.840.113549.1.1.8")) return null;
        if (try digestAlgorithm(try mgf.expect(tag.sequence)) != hash) return null;
        var salt_reader = salt_field.reader();
        const salt_len = try salt_reader.int(u16);
        if (salt_len != hash.len()) return null;
        return .{ .rsa_pss = .{ .hash = hash, .salt_len = salt_len } };
    }

    pub fn digestAlgorithm(element: der.Element) der.Error!?Hash {
        var r = element.reader();
        const id = try r.expect(tag.oid);
        if (der.oidEql(id, "1.3.14.3.2.26")) return .sha1;
        if (der.oidEql(id, "2.16.840.1.101.3.4.2.1")) return .sha256;
        if (der.oidEql(id, "2.16.840.1.101.3.4.2.2")) return .sha384;
        if (der.oidEql(id, "2.16.840.1.101.3.4.2.3")) return .sha512;
        return null;
    }
};

pub const KeyUsage = struct {
    pub const digital_signature = 0x80;
    pub const key_encipherment = 0x20;
    pub const key_agreement = 0x08;
    pub const cert_sign = 0x04;
    pub const crl_sign = 0x02;
};

pub const AuthorityKeyId = struct {
    key_id: ?[]const u8 = null,
    issuer: ?[]const u8 = null,
    serial: ?[]const u8 = null,
};

pub const Certificate = struct {
    refs: std.atomic.Value(u32),
    gpa: Allocator,
    der: []const u8,
    tbs: []const u8,
    version: u8,
    serial: []const u8,
    /// Names with their headers.
    issuer: []const u8,
    subject: []const u8,
    not_before: i64,
    not_after: i64,
    spki: []const u8,
    key: ?Key,
    signature_algorithm: ?SignatureAlgorithm,
    signature: []const u8,

    ca: ?bool = null,
    path_len: ?u32 = null,
    key_usage: ?u8 = null,
    extended_key_usage: ?struct { server: bool = false, client: bool = false } = null,
    /// Contents of the GeneralNames.
    alt_names: ?[]const u8 = null,
    subject_key_id: ?[]const u8 = null,
    authority_key_id: AuthorityKeyId = .{},
    name_constraints: ?[]const u8 = null,
    unknown_critical: bool = false,
    invalid_extension: bool = false,
    must_staple: bool = false,

    pub fn create(gpa: Allocator, bytes: []const u8) (der.Error || Allocator.Error)!*Certificate {
        const owned = try gpa.dupe(u8, bytes);
        errdefer gpa.free(owned);
        const c = try gpa.create(Certificate);
        errdefer gpa.destroy(c);
        try c.parse(gpa, owned);
        return c;
    }

    fn parse(c: *Certificate, gpa: Allocator, bytes: []const u8) der.Error!void {
        var r: der.Reader = .{ .bytes = bytes };
        var outer = try r.sequence();
        try r.end();
        const tbs_element = try outer.expect(tag.sequence);
        const outer_algorithm = try outer.expect(tag.sequence);
        const signature = try outer.bits();
        try outer.end();

        var tbs = tbs_element.reader();
        const version = if (try tbs.optional(0xa0)) |v| blk: {
            var vr = v.reader();
            break :blk try vr.int(u8);
        } else 0;
        if (version > 2) return error.InvalidDer;
        const serial = try tbs.expect(tag.integer);
        const inner_algorithm = try tbs.expect(tag.sequence);
        // The algorithm that the signature covers must be the one that is used.
        if (!std.mem.eql(u8, inner_algorithm.full, outer_algorithm.full)) return error.InvalidDer;
        const issuer = try tbs.expect(tag.sequence);
        var validity = try tbs.sequence();
        const not_before = try der.time(try validity.any());
        const not_after = try der.time(try validity.any());
        const subject = try tbs.expect(tag.sequence);
        const spki = try tbs.expect(tag.sequence);

        c.* = .{
            .refs = .init(1),
            .gpa = gpa,
            .der = bytes,
            .tbs = tbs_element.full,
            .version = version,
            .serial = serial.body,
            .issuer = issuer.full,
            .subject = subject.full,
            .not_before = not_before,
            .not_after = not_after,
            .spki = spki.full,
            .key = try Key.parse(spki),
            .signature_algorithm = try SignatureAlgorithm.parse(outer_algorithm),
            .signature = signature,
        };
        _ = try tbs.optional(0x81);
        _ = try tbs.optional(0x82);
        if (try tbs.optional(0xa3)) |field| {
            if (version != 2) return error.InvalidDer;
            var fr = field.reader();
            var list = try fr.sequence();
            while (!list.done()) try c.extension(try list.sequence());
        }
        try tbs.end();
    }

    fn extension(c: *Certificate, fields: der.Reader) der.Error!void {
        var r = fields;
        const id = try r.expect(tag.oid);
        const critical = if (try r.optional(tag.boolean)) |b| b.body.len == 1 and b.body[0] != 0 else false;
        const value = (try r.expect(tag.octet_string)).body;
        try r.end();
        c.known(id, value) catch |err| switch (err) {
            error.Unknown => if (critical) {
                c.unknown_critical = true;
            },
            // It counts against the certificate only when a chain uses it.
            error.InvalidDer => c.invalid_extension = true,
        };
    }

    fn known(c: *Certificate, id: der.Element, value: []const u8) (der.Error || error{Unknown})!void {
        var r: der.Reader = .{ .bytes = value };
        if (der.oidEql(id, "2.5.29.19")) {
            var seq = try r.sequence();
            c.ca = if (try seq.optional(tag.boolean)) |b| b.body.len == 1 and b.body[0] != 0 else false;
            if (seq.peek() == tag.integer) {
                if (c.ca != true) return error.InvalidDer;
                c.path_len = try seq.int(u32);
            }
        } else if (der.oidEql(id, "2.5.29.15")) {
            const bits = (try r.expect(tag.bit_string)).body;
            if (bits.len == 0) return error.InvalidDer;
            c.key_usage = if (bits.len > 1) bits[1] else 0;
        } else if (der.oidEql(id, "2.5.29.37")) {
            var seq = try r.sequence();
            c.extended_key_usage = .{};
            while (!seq.done()) {
                const usage = try seq.expect(tag.oid);
                if (der.oidEql(usage, "1.3.6.1.5.5.7.3.1")) c.extended_key_usage.?.server = true;
                if (der.oidEql(usage, "1.3.6.1.5.5.7.3.2")) c.extended_key_usage.?.client = true;
            }
        } else if (der.oidEql(id, "2.5.29.17")) {
            c.alt_names = (try r.expect(tag.sequence)).body;
        } else if (der.oidEql(id, "2.5.29.14")) {
            c.subject_key_id = (try r.expect(tag.octet_string)).body;
        } else if (der.oidEql(id, "2.5.29.35")) {
            c.authority_key_id = try authorityKeyId(&r);
        } else if (der.oidEql(id, "2.5.29.30")) {
            c.name_constraints = (try r.expect(tag.sequence)).body;
        } else if (der.oidEql(id, "1.3.6.1.5.5.7.1.24")) {
            c.must_staple = true;
        } else if (!der.oidEql(id, "2.5.29.32") and !der.oidEql(id, "2.5.29.31") and !der.oidEql(id, "1.3.6.1.5.5.7.1.1") and
            !der.oidEql(id, "2.5.29.36") and !der.oidEql(id, "2.5.29.33") and !der.oidEql(id, "2.5.29.54")) return error.Unknown;
    }

    /// The value of an extension that is not kept in a field.
    pub fn find(c: *const Certificate, comptime id: []const u8) der.Error!?[]const u8 {
        var outer: der.Reader = .{ .bytes = c.tbs };
        var tbs = try outer.sequence();
        while (!tbs.done()) {
            const field = try tbs.any();
            if (field.tag != 0xa3) continue;
            var r = field.reader();
            var list = try r.sequence();
            while (!list.done()) {
                var entry = try list.sequence();
                if (!der.oidEql(try entry.expect(tag.oid), id)) continue;
                _ = try entry.optional(tag.boolean);
                return (try entry.expect(tag.octet_string)).body;
            }
        }
        return null;
    }

    pub fn ref(c: *Certificate) *Certificate {
        _ = c.refs.fetchAdd(1, .monotonic);
        return c;
    }

    pub fn unref(c: *Certificate) void {
        if (c.refs.fetchSub(1, .acq_rel) != 1) return;
        const gpa = c.gpa;
        gpa.free(c.der);
        gpa.destroy(c);
    }

    pub fn eql(a: *const Certificate, b: *const Certificate) bool {
        return a == b or std.mem.eql(u8, a.der, b.der);
    }

    pub fn selfIssued(c: *const Certificate) bool {
        return namesEqual(c.subject, c.issuer);
    }

    /// Self-issued, and allowed to be: this is what makes a trust anchor.
    pub fn selfSigned(c: *const Certificate) bool {
        return c.selfIssued() and c.matchesAuthority(c) and !c.lacksUsage(KeyUsage.cert_sign);
    }

    pub fn lacksUsage(c: *const Certificate, usage: u8) bool {
        return if (c.key_usage) |u| u & usage == 0 else false;
    }

    /// Whether `issuer` fits the authority key identifier of the certificate.
    pub fn matchesAuthority(c: *const Certificate, issuer: *const Certificate) bool {
        const id = c.authority_key_id;
        if (id.key_id) |k| if (issuer.subject_key_id) |s| if (!std.mem.eql(u8, k, s)) return false;
        if (id.serial) |s| if (!std.mem.eql(u8, s, issuer.serial)) return false;
        if (id.issuer) |n| if (!namesEqual(n, issuer.issuer)) return false;
        return true;
    }

    pub fn issuedBy(c: *const Certificate, issuer: *const Certificate) bool {
        return namesEqual(c.issuer, issuer.subject) and c.matchesAuthority(issuer) and !issuer.lacksUsage(KeyUsage.cert_sign);
    }

    pub fn canSignCertificates(c: *const Certificate) bool {
        if (c.lacksUsage(KeyUsage.cert_sign)) return false;
        if (c.version == 0 and c.selfSigned()) return true;
        return c.ca == true;
    }

    pub fn verifySignature(c: *const Certificate, key: Key) error{InvalidSignature}!void {
        const algorithm = c.signature_algorithm orelse return error.InvalidSignature;
        return key.verify(algorithm, &.{c.tbs}, c.signature);
    }

    pub fn altNames(c: *const Certificate) GeneralNames {
        return .{ .reader = .{ .bytes = c.alt_names orelse "" } };
    }

    /// Whether the certificate names the host, as `tls.checkServerIdentity`:
    /// an address only by an iPAddress, the common name only when there is no
    /// other name of any kind that could be meant.
    pub fn matchesHost(c: *const Certificate, host_: []const u8) bool {
        const host = std.mem.trimEnd(u8, host_, ".");
        var address_buf: [16]u8 = undefined;
        if (parseAddress(std.mem.trim(u8, host, "[]"), &address_buf)) |address| {
            var it = c.altNames();
            while (it.next() catch return false) |name| {
                if (name.type == .ip and std.mem.eql(u8, name.value, address)) return true;
            }
            return false;
        }
        var has_name = false;
        var it = c.altNames();
        while (it.next() catch return false) |name| switch (name.type) {
            .dns => {
                has_name = true;
                if (matchesPattern(name.value, host, true)) return true;
            },
            .ip, .uri => has_name = true,
            else => {},
        };
        if (has_name) return false;
        var names: NameParts = .init(c.subject);
        while (names.next() catch return false) |part| {
            if (der.oidEql(part.id, "2.5.4.3") and matchesPattern(part.value.body, host, true)) return true;
        }
        return false;
    }
};

fn authorityKeyId(r: *der.Reader) der.Error!AuthorityKeyId {
    var seq = try r.sequence();
    var out: AuthorityKeyId = .{};
    if (try seq.optional(0x80)) |k| out.key_id = k.body;
    if (try seq.optional(0xa1)) |names| {
        var nr = names.reader();
        while (!nr.done()) {
            const name = try nr.any();
            if (name.tag == 0xa4 and out.issuer == null) {
                var dr = name.reader();
                out.issuer = (try dr.expect(tag.sequence)).full;
            }
        }
    }
    if (try seq.optional(0x82)) |s| out.serial = s.body;
    return out;
}

pub const GeneralName = struct {
    type: enum { other, email, dns, x400, directory, edi, uri, ip, registered_id },
    value: []const u8,
};

pub const GeneralNames = struct {
    reader: der.Reader,

    pub fn next(it: *GeneralNames) der.Error!?GeneralName {
        if (it.reader.done()) return null;
        return try generalName(try it.reader.any());
    }
};

pub fn generalName(e: der.Element) der.Error!GeneralName {
    if (e.tag & 0xc0 != 0x80 or e.tag & 0x1f > 8) return error.InvalidDer;
    return .{ .type = @fromBackingInt(@intCast(e.tag & 0x1f)), .value = e.body };
}

fn matchesPattern(pattern_: []const u8, host: []const u8, wildcards: bool) bool {
    const pattern = std.mem.trimEnd(u8, pattern_, ".");
    if (host.len == 0 or pattern.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(pattern, host)) return true;
    if (!wildcards or std.mem.indexOfScalar(u8, pattern, '*') == null) return false;
    // One star, in the leftmost label, for a part of one label, over at least two more.
    const dot = std.mem.indexOfScalar(u8, pattern, '.') orelse return false;
    const host_dot = std.mem.indexOfScalar(u8, host, '.') orelse return false;
    if (std.mem.indexOfScalar(u8, pattern[dot + 1 ..], '.') == null) return false;
    if (std.mem.indexOfScalar(u8, pattern[dot..], '*') != null) return false;
    if (!std.ascii.eqlIgnoreCase(pattern[dot..], host[host_dot..])) return false;
    const label = pattern[0..dot];
    if (std.ascii.startsWithIgnoreCase(label, "xn--")) return false;
    const star = std.mem.indexOfScalar(u8, label, '*').?;
    const before = label[0..star];
    const after = label[star + 1 ..];
    if (std.mem.indexOfScalar(u8, after, '*') != null) return false;
    const have = host[0..host_dot];
    return have.len >= before.len + after.len and
        std.ascii.startsWithIgnoreCase(have, before) and std.ascii.endsWithIgnoreCase(have, after);
}

pub fn parseAddress(text: []const u8, out: *[16]u8) ?[]const u8 {
    if (parseV4(text)) |v4| {
        out[0..4].* = v4;
        return out[0..4];
    }
    if (std.mem.indexOfScalar(u8, text, ':') == null) return null;
    const address = text[0 .. std.mem.indexOfScalar(u8, text, '%') orelse text.len];
    var head: [8]u16 = undefined;
    var tail: [8]u16 = undefined;
    var counts = [2]usize{ 0, 0 };
    const gap = std.mem.indexOf(u8, address, "::");
    const halves = [2][]const u8{ address[0 .. gap orelse address.len], if (gap) |g| address[g + 2 ..] else "" };
    for (halves, [2]*[8]u16{ &head, &tail }, &counts) |half, groups, *count| {
        if (half.len == 0) continue;
        var it = std.mem.splitScalar(u8, half, ':');
        while (it.next()) |group| {
            if (count.* == 8) return null;
            if (it.peek() == null) if (parseV4(group)) |v4| {
                if (count.* == 7) return null;
                groups[count.*] = std.mem.readInt(u16, v4[0..2], .big);
                groups[count.* + 1] = std.mem.readInt(u16, v4[2..4], .big);
                count.* += 2;
                continue;
            };
            if (group.len == 0 or group.len > 4) return null;
            groups[count.*] = std.fmt.parseInt(u16, group, 16) catch return null;
            count.* += 1;
        }
    }
    const total = counts[0] + counts[1];
    if (if (gap == null) total != 8 else total > 7) return null;
    @memset(out, 0);
    for (head[0..counts[0]], 0..) |g, i| std.mem.writeInt(u16, out[2 * i ..][0..2], g, .big);
    for (tail[0..counts[1]], 0..) |g, i| std.mem.writeInt(u16, out[2 * (8 - counts[1] + i) ..][0..2], g, .big);
    return out;
}

fn parseV4(text: []const u8) ?[4]u8 {
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, text, '.');
    for (&out) |*b| {
        const part = it.next() orelse return null;
        if (part.len == 0 or part.len > 3) return null;
        for (part) |c| if (!std.ascii.isDigit(c)) return null;
        b.* = std.fmt.parseInt(u8, part, 10) catch return null;
    }
    return if (it.next() == null) out else null;
}

pub const NamePart = struct { id: der.Element, value: der.Element };

/// The attributes of a Name, sets flattened.
pub const NameParts = struct {
    sets: der.Reader,
    set: der.Reader = .{ .bytes = "" },

    pub fn init(name: []const u8) NameParts {
        var r: der.Reader = .{ .bytes = name };
        return .{ .sets = r.sequence() catch .{ .bytes = "" } };
    }

    pub fn next(it: *NameParts) der.Error!?NamePart {
        while (it.set.done()) {
            if (it.sets.done()) return null;
            it.set = (try it.sets.expect(tag.set)).reader();
        }
        var pair = try it.set.sequence();
        return .{ .id = try pair.expect(tag.oid), .value = try pair.any() };
    }
};

/// Names compare without regard to case and to how much white space there is
/// (RFC 5280, 7.1).
pub fn namesEqual(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    var x: NameParts = .init(a);
    var y: NameParts = .init(b);
    while (true) {
        const p = x.next() catch return false;
        const q = y.next() catch return false;
        if (p == null or q == null) return p == null and q == null;
        if (x.set.done() != y.set.done()) return false;
        if (!std.mem.eql(u8, p.?.id.body, q.?.id.body)) return false;
        if (!valuesEqual(p.?.value, q.?.value)) return false;
    }
}

fn valuesEqual(a: der.Element, b: der.Element) bool {
    if (!isText(a.tag) or !isText(b.tag)) return a.tag == b.tag and std.mem.eql(u8, a.body, b.body);
    var x: Folded = .{ .text = std.mem.trim(u8, a.body, white) };
    var y: Folded = .{ .text = std.mem.trim(u8, b.body, white) };
    while (true) {
        const c = x.next();
        if (c != y.next()) return false;
        if (c == null) return true;
    }
}

const white = " \t\n\r\x0b\x0c";

fn isText(t: u8) bool {
    return switch (t) {
        tag.utf8, tag.printable, tag.teletex, tag.ia5, tag.visible => true,
        else => false,
    };
}

const Folded = struct {
    text: []const u8,
    i: usize = 0,

    fn next(it: *Folded) ?u8 {
        if (it.i == it.text.len) return null;
        const c = it.text[it.i];
        it.i += 1;
        if (std.mem.indexOfScalar(u8, white, c) == null) return std.ascii.toLower(c);
        while (std.mem.indexOfScalar(u8, white, it.text[it.i]) != null) it.i += 1;
        return ' ';
    }
};

pub const RevocationList = struct {
    refs: std.atomic.Value(u32),
    gpa: Allocator,
    der: []const u8,
    tbs: []const u8,
    issuer: []const u8,
    this_update: i64,
    next_update: ?i64,
    /// Contents of revokedCertificates.
    revoked: []const u8,
    authority_key_id: AuthorityKeyId = .{},
    signature_algorithm: ?SignatureAlgorithm,
    signature: []const u8,
    unknown_critical: bool = false,

    pub fn create(gpa: Allocator, bytes: []const u8) (der.Error || Allocator.Error)!*RevocationList {
        const owned = try gpa.dupe(u8, bytes);
        errdefer gpa.free(owned);
        const crl = try gpa.create(RevocationList);
        errdefer gpa.destroy(crl);
        var r: der.Reader = .{ .bytes = owned };
        var outer = try r.sequence();
        try r.end();
        const tbs_element = try outer.expect(tag.sequence);
        const algorithm = try outer.expect(tag.sequence);
        const signature = try outer.bits();
        var tbs = tbs_element.reader();
        if (tbs.peek() == tag.integer) if (try tbs.int(u8) != 1) return error.InvalidDer;
        if (!std.mem.eql(u8, (try tbs.expect(tag.sequence)).full, algorithm.full)) return error.InvalidDer;
        const issuer = try tbs.expect(tag.sequence);
        const this_update = try der.time(try tbs.any());
        const next_update = switch (tbs.peek() orelse 0) {
            tag.utc_time, tag.generalized_time => try der.time(try tbs.any()),
            else => null,
        };
        const revoked = if (try tbs.optional(tag.sequence)) |e| e.body else "";
        crl.* = .{
            .refs = .init(1),
            .gpa = gpa,
            .der = owned,
            .tbs = tbs_element.full,
            .issuer = issuer.full,
            .this_update = this_update,
            .next_update = next_update,
            .revoked = revoked,
            .signature_algorithm = try SignatureAlgorithm.parse(algorithm),
            .signature = signature,
        };
        if (try tbs.optional(0xa0)) |field| {
            var fr = field.reader();
            var list = try fr.sequence();
            while (!list.done()) {
                var ext = try list.sequence();
                const id = try ext.expect(tag.oid);
                const critical = if (try ext.optional(tag.boolean)) |b| b.body.len == 1 and b.body[0] != 0 else false;
                var value: der.Reader = .{ .bytes = (try ext.expect(tag.octet_string)).body };
                if (der.oidEql(id, "2.5.29.35")) {
                    crl.authority_key_id = try authorityKeyId(&value);
                } else if (critical) crl.unknown_critical = true;
            }
        }
        return crl;
    }

    pub fn ref(c: *RevocationList) *RevocationList {
        _ = c.refs.fetchAdd(1, .monotonic);
        return c;
    }

    pub fn unref(c: *RevocationList) void {
        if (c.refs.fetchSub(1, .acq_rel) != 1) return;
        const gpa = c.gpa;
        gpa.free(c.der);
        gpa.destroy(c);
    }

    pub const Status = enum { good, revoked, unknown_critical };

    pub fn status(c: *const RevocationList, serial: []const u8) der.Error!Status {
        var r: der.Reader = .{ .bytes = c.revoked };
        var worst: Status = .good;
        while (!r.done()) {
            var entry = try r.sequence();
            const number = (try entry.expect(tag.integer)).body;
            _ = try entry.any();
            var removed = false;
            if (try entry.optional(tag.sequence)) |list| {
                var extensions = list.reader();
                while (!extensions.done()) {
                    var ext = try extensions.sequence();
                    const id = try ext.expect(tag.oid);
                    const critical = if (try ext.optional(tag.boolean)) |b| b.body.len == 1 and b.body[0] != 0 else false;
                    var value: der.Reader = .{ .bytes = (try ext.expect(tag.octet_string)).body };
                    if (der.oidEql(id, "2.5.29.21")) {
                        const reason = (try value.expect(tag.enumerated)).body;
                        // removeFromCRL
                        removed = reason.len == 1 and reason[0] == 8;
                    } else if (critical) worst = .unknown_critical;
                }
            }
            if (std.mem.eql(u8, number, serial) and !removed) return .revoked;
        }
        return worst;
    }
};

test matchesPattern {
    const t = std.testing;
    try t.expect(matchesPattern("*.example.com", "a.example.com", true));
    try t.expect(!matchesPattern("*.example.com", "a.b.example.com", true));
    try t.expect(!matchesPattern("*.com", "example.com", true));
    try t.expect(matchesPattern("b*z.example.com", "BUZZ.example.com", true));
    try t.expect(!matchesPattern("*.example.com", "example.com", true));
}

test parseAddress {
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, parseAddress("127.0.0.1", &buf).?);
    try std.testing.expectEqualSlices(u8, &(@as([15]u8, @splat(0)) ++ [1]u8{1}), parseAddress("::1", &buf).?);
    const mapped = parseAddress("::ffff:10.0.0.1", &buf).?;
    try std.testing.expectEqualSlices(u8, &.{ 0xff, 0xff, 10, 0, 0, 1 }, mapped[10..]);
    try std.testing.expect(parseAddress("1:2:3", &buf) == null);
    try std.testing.expect(parseAddress("example.com", &buf) == null);
}
