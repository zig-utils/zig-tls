//! Private keys: what files hold them in, and signing with them.
const std = @import("std");
const der = @import("der.zig");
const pem = @import("pem.zig");
const rsa = @import("rsa.zig");
const p521 = @import("p521.zig");
const x509 = @import("x509.zig");
const random = @import("../random.zig");
const old = @import("old_ciphers.zig");

const Allocator = std.mem.Allocator;
const tag = der.tag;
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = std.crypto.sign.Ed25519;

pub const max_signature = rsa.max_bytes;

pub const PrivateKey = union(x509.KeyType) {
    rsa: *rsa.PrivateKey,
    /// BoringSSL takes no id-RSASSA-PSS keys, and so there are none.
    rsa_pss: noreturn,
    p256: EcdsaP256.KeyPair,
    p384: EcdsaP384.KeyPair,
    p521: struct { secret: p521.SecretKey, public: [p521.point_len]u8 },
    ed25519: Ed25519.KeyPair,

    pub fn deinit(k: *PrivateKey, gpa: Allocator) void {
        switch (k.*) {
            .rsa => |r| {
                r.deinit();
                gpa.destroy(r);
            },
            else => {},
        }
        std.crypto.secureZero(u8, std.mem.asBytes(k));
    }

    pub fn clone(k: *const PrivateKey, gpa: Allocator) Allocator.Error!PrivateKey {
        switch (k.*) {
            .rsa => |r| {
                const copy = try gpa.create(rsa.PrivateKey);
                copy.* = r.*;
                return .{ .rsa = copy };
            },
            else => return k.*,
        }
    }

    pub fn matches(k: *const PrivateKey, public: x509.Key) error{ KEY_TYPE_MISMATCH, KEY_VALUES_MISMATCH }!void {
        if (public.type != std.meta.activeTag(k.*)) {
            // Curves differ in their parameters, not in their type.
            return if (isEc(public.type) and isEc(k.*)) error.KEY_VALUES_MISMATCH else error.KEY_TYPE_MISMATCH;
        }
        const same = switch (k.*) {
            .rsa => |r| blk: {
                const p = rsa.PublicKey.parse(public.bits) catch return error.KEY_VALUES_MISMATCH;
                break :blk std.mem.eql(u64, &p.n.n, &r.public.n.n) and std.mem.eql(u8, &p.e, &r.public.e);
            },
            .p256 => |p| std.mem.eql(u8, &p.public_key.toUncompressedSec1(), public.bits),
            .p384 => |p| std.mem.eql(u8, &p.public_key.toUncompressedSec1(), public.bits),
            .p521 => |p| std.mem.eql(u8, &p.public, public.bits),
            .ed25519 => |p| std.mem.eql(u8, &p.public_key.toBytes(), public.bits),
            .rsa_pss => unreachable,
        };
        if (!same) return error.KEY_VALUES_MISMATCH;
    }

    fn isEc(t: x509.KeyType) bool {
        return t == .p256 or t == .p384 or t == .p521;
    }

    pub const SignError = error{ KeyTooSmall, WrongKey, SigningFailed };

    pub fn sign(k: *const PrivateKey, algorithm: x509.SignatureAlgorithm, parts: []const []const u8, out: *[max_signature]u8) SignError![]const u8 {
        var buf: [64]u8 = undefined;
        switch (algorithm) {
            .rsa_pkcs1, .rsa_pss => {
                if (k.* != .rsa) return error.WrongKey;
                const result = switch (algorithm) {
                    .rsa_pkcs1 => |hash| k.rsa.signPkcs1(hash, hash.digest(parts, &buf), out),
                    .rsa_pss => |pss| k.rsa.signPss(pss.hash, pss.hash.digest(parts, &buf), out),
                    else => unreachable,
                };
                return result catch |err| switch (err) {
                    error.KeyTooSmall => error.KeyTooSmall,
                    error.InvalidKey => error.SigningFailed,
                };
            },
            .ecdsa => |hash| {
                const digest = hash.digest(parts, &buf);
                switch (k.*) {
                    .p256 => |*p| return signEcdsa(EcdsaP256, p, digest, out),
                    .p384 => |*p| return signEcdsa(EcdsaP384, p, digest, out),
                    .p521 => |*p| {
                        const sig = p.secret.sign(digest);
                        return encodeSignature(&sig[0], &sig[1], out);
                    },
                    else => return error.WrongKey,
                }
            },
            .ed25519 => {
                if (k.* != .ed25519) return error.WrongKey;
                // It reads its message twice, so that has to be in one piece.
                var whole: [1024]u8 = undefined;
                var message = parts[0];
                if (parts.len > 1) {
                    var w: std.Io.Writer = .fixed(&whole);
                    for (parts) |p| w.writeAll(p) catch return error.SigningFailed;
                    message = w.buffered();
                }
                const sig = k.ed25519.sign(message, null) catch return error.SigningFailed;
                out[0..64].* = sig.toBytes();
                return out[0..64];
            },
        }
    }

    fn signEcdsa(comptime Scheme: type, pair: *const Scheme.KeyPair, digest: []const u8, out: *[max_signature]u8) SignError![]const u8 {
        var noise: [Scheme.noise_length]u8 = undefined;
        random.fill(&noise);
        const sig = pair.signPrehashed(x509.fitDigest(Scheme.Curve.scalar.encoded_length, digest), noise) catch return error.SigningFailed;
        return encodeSignature(&sig.r, &sig.s, out);
    }

    fn encodeSignature(r: []const u8, s: []const u8, out: *[max_signature]u8) []const u8 {
        var body: [2 * (p521.scalar_len + 3)]u8 = undefined;
        var n: usize = 0;
        for ([2][]const u8{ r, s }) |value| {
            const v = std.mem.trimStart(u8, value, &.{0});
            const pad: usize = @intFromBool(v.len == 0 or v[0] & 0x80 != 0);
            body[n] = tag.integer;
            body[n + 1] = @intCast(v.len + pad);
            if (pad == 1) body[n + 2] = 0;
            @memcpy(body[n + 2 + pad ..][0..v.len], v);
            n += 2 + pad + v.len;
        }
        var head_buf: [6]u8 = undefined;
        const head = der.header(&head_buf, tag.sequence, n);
        @memcpy(out[0..head.len], head);
        @memcpy(out[head.len..][0..n], body[0..n]);
        return out[0 .. head.len + n];
    }

    pub const LoadError = Allocator.Error || error{
        NO_START_LINE,
        BAD_BASE64_DECODE,
        BAD_END_LINE,
        NOT_DEK_INFO,
        UNSUPPORTED_ENCRYPTION,
        EVP_DECODE_ERROR,
        UNSUPPORTED_ALGORITHM,
        BAD_DECRYPT,
    };

    /// The first private key of a PEM text.
    pub fn fromPem(gpa: Allocator, text: []const u8, passphrase: ?[]const u8) LoadError!PrivateKey {
        var it: pem.Iterator = .{ .text = text };
        while (it.next() catch |err| return pemError(err)) |block| {
            const kind = std.meta.stringToEnum(enum {
                @"PRIVATE KEY",
                @"RSA PRIVATE KEY",
                @"EC PRIVATE KEY",
                @"ENCRYPTED PRIVATE KEY",
                @"DSA PRIVATE KEY",
            }, block.label) orelse continue;
            const bytes = pem.decode(gpa, block) catch |err| return pemError(err);
            defer {
                std.crypto.secureZero(u8, bytes);
                gpa.free(bytes);
            }
            const body = if (block.headers.len > 0) try decryptPem(block.headers, bytes, passphrase orelse "") else bytes;
            switch (kind) {
                .@"PRIVATE KEY" => return fromPkcs8(gpa, body),
                .@"RSA PRIVATE KEY" => return fromRsa(gpa, body),
                .@"EC PRIVATE KEY" => return fromSec1(body, null),
                .@"DSA PRIVATE KEY" => return error.UNSUPPORTED_ALGORITHM,
                .@"ENCRYPTED PRIVATE KEY" => {
                    const plain = try decryptPkcs8(body, passphrase orelse "");
                    return fromPkcs8(gpa, plain);
                },
            }
        }
        return error.NO_START_LINE;
    }

    /// A PrivateKeyInfo.
    pub fn fromPkcs8(gpa: Allocator, bytes: []const u8) LoadError!PrivateKey {
        return parsePkcs8(gpa, bytes) catch |err| switch (err) {
            error.InvalidDer => error.EVP_DECODE_ERROR,
            else => |e| e,
        };
    }

    fn parsePkcs8(gpa: Allocator, bytes: []const u8) (LoadError || der.Error)!PrivateKey {
        var r: der.Reader = .{ .bytes = bytes };
        var seq = try r.sequence();
        if (try seq.int(u8) > 1) return error.InvalidDer;
        var algorithm = try seq.sequence();
        const id = try algorithm.expect(tag.oid);
        const key = (try seq.expect(tag.octet_string)).body;
        if (der.oidEql(id, "1.2.840.113549.1.1.1")) return fromRsa(gpa, key);
        if (der.oidEql(id, "1.2.840.10045.2.1")) {
            const curve = x509.Key.curve(try algorithm.expect(tag.oid)) orelse return error.UNSUPPORTED_ALGORITHM;
            return fromSec1(key, curve);
        }
        if (der.oidEql(id, "1.3.101.112")) {
            var kr: der.Reader = .{ .bytes = key };
            const seed = (try kr.expect(tag.octet_string)).body;
            if (seed.len != 32) return error.InvalidDer;
            return .{ .ed25519 = Ed25519.KeyPair.generateDeterministic(seed[0..32].*) catch return error.InvalidDer };
        }
        return error.UNSUPPORTED_ALGORITHM;
    }

    fn fromRsa(gpa: Allocator, bytes: []const u8) LoadError!PrivateKey {
        const key = try gpa.create(rsa.PrivateKey);
        errdefer gpa.destroy(key);
        key.* = rsa.PrivateKey.parse(bytes) catch return error.EVP_DECODE_ERROR;
        return .{ .rsa = key };
    }

    /// An ECPrivateKey, whose curve PKCS #8 names outside of it.
    fn fromSec1(bytes: []const u8, outer: ?x509.KeyType) LoadError!PrivateKey {
        return parseSec1(bytes, outer) catch |err| switch (err) {
            error.InvalidDer, error.InvalidKey => error.EVP_DECODE_ERROR,
            else => |e| e,
        };
    }

    fn parseSec1(bytes: []const u8, outer: ?x509.KeyType) (LoadError || der.Error || error{InvalidKey})!PrivateKey {
        var r: der.Reader = .{ .bytes = bytes };
        var seq = try r.sequence();
        if (try seq.int(u8) != 1) return error.InvalidDer;
        const d = (try seq.expect(tag.octet_string)).body;
        var curve = outer;
        if (try seq.optional(0xa0)) |field| {
            var fr = field.reader();
            const named = x509.Key.curve(try fr.expect(tag.oid)) orelse return error.UNSUPPORTED_ALGORITHM;
            if (outer != null and named != outer.?) return error.InvalidDer;
            curve = named;
        }
        switch (curve orelse return error.InvalidDer) {
            .p256 => return .{ .p256 = try keyPair(EcdsaP256, d) },
            .p384 => return .{ .p384 = try keyPair(EcdsaP384, d) },
            .p521 => {
                const secret: p521.SecretKey = try .init(d);
                return .{ .p521 = .{ .secret = secret, .public = secret.publicKey() } };
            },
            else => unreachable,
        }
    }

    fn keyPair(comptime Scheme: type, d: []const u8) error{InvalidKey}!Scheme.KeyPair {
        const n = Scheme.SecretKey.encoded_length;
        if (d.len > n) return error.InvalidKey;
        var full: [n]u8 = @splat(0);
        @memcpy(full[n - d.len ..], d);
        Scheme.Curve.scalar.rejectNonCanonical(full, .big) catch return error.InvalidKey;
        return Scheme.KeyPair.fromSecretKey(.{ .bytes = full }) catch error.InvalidKey;
    }
};

fn pemError(err: anytype) PrivateKey.LoadError {
    return switch (@as(anyerror, err)) {
        error.BadBase64 => error.BAD_BASE64_DECODE,
        error.BadEndLine => error.BAD_END_LINE,
        else => error.OutOfMemory,
    };
}

/// RFC 1421 encryption with the key derivation of old OpenSSL. In place.
fn decryptPem(headers: []const u8, bytes: []u8, passphrase: []const u8) PrivateKey.LoadError![]u8 {
    const at = std.mem.indexOf(u8, headers, "DEK-Info:") orelse return error.NOT_DEK_INFO;
    const line = std.mem.trim(u8, std.mem.sliceTo(headers[at + 9 ..], '\n'), " \t\r");
    const comma = std.mem.indexOfScalar(u8, line, ',') orelse return error.NOT_DEK_INFO;
    var iv_buf: [16]u8 = undefined;
    const iv = std.fmt.hexToBytes(&iv_buf, std.mem.trim(u8, line[comma + 1 ..], " ")) catch return error.NOT_DEK_INFO;
    const cipher: Cipher, const key_len: usize = for ([_]struct { []const u8, Cipher, usize }{
        .{ "AES-128-CBC", .aes, 16 },
        .{ "AES-256-CBC", .aes, 32 },
        .{ "DES-EDE3-CBC", .des3, 24 },
        .{ "DES-CBC", .des3, 8 },
    }) |row| {
        if (std.ascii.eqlIgnoreCase(row[0], line[0..comma])) break .{ row[1], row[2] };
    } else return error.UNSUPPORTED_ENCRYPTION;
    if (iv.len != cipher.blockLength()) return error.NOT_DEK_INFO;
    var key: [48]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    var digest: [16]u8 = undefined;
    var n: usize = 0;
    while (n < key_len) : (n += 16) {
        var h = std.crypto.hash.Md5.init(.{});
        if (n > 0) h.update(&digest);
        h.update(passphrase);
        h.update(iv[0..8]);
        h.final(&digest);
        key[n..][0..16].* = digest;
    }
    return decryptCbc(cipher, key[0..key_len], iv, bytes);
}

const Cipher = enum {
    aes,
    des3,
    rc2,

    fn blockLength(c: Cipher) usize {
        return if (c == .aes) 16 else 8;
    }
};

fn decryptCbc(cipher: Cipher, key: []const u8, iv: []const u8, bytes: []u8) error{BAD_DECRYPT}![]u8 {
    const size = cipher.blockLength();
    if (bytes.len == 0 or bytes.len % size != 0 or iv.len != size) return error.BAD_DECRYPT;
    switch (cipher) {
        .aes => switch (key.len) {
            16 => cbc(std.crypto.core.aes.Aes128.initDec(key[0..16].*), 16, iv, bytes),
            32 => cbc(std.crypto.core.aes.Aes256.initDec(key[0..32].*), 16, iv, bytes),
            else => return error.BAD_DECRYPT,
        },
        .des3 => cbc(old.TripleDes.init(key), 8, iv, bytes),
        .rc2 => cbc(old.Rc2.init(key), 8, iv, bytes),
    }
    const pad = bytes[bytes.len - 1];
    if (pad == 0 or pad > size) return error.BAD_DECRYPT;
    for (bytes[bytes.len - pad ..]) |b| if (b != pad) return error.BAD_DECRYPT;
    return bytes[0 .. bytes.len - pad];
}

fn cbc(context: anytype, comptime size: usize, iv: []const u8, bytes: []u8) void {
    var previous: [size]u8 = iv[0..size].*;
    var i: usize = 0;
    while (i < bytes.len) : (i += size) {
        const block = bytes[i..][0..size];
        const saved = block.*;
        var plain: [size]u8 = undefined;
        context.decrypt(&plain, &saved);
        for (block, plain, previous) |*o, x, y| o.* = x ^ y;
        previous = saved;
    }
}

/// The PrivateKeyInfo of an EncryptedPrivateKeyInfo, in place.
fn decryptPkcs8(bytes: []u8, passphrase: []const u8) PrivateKey.LoadError![]u8 {
    return openPkcs8(bytes, passphrase) catch |err| switch (err) {
        error.InvalidDer => error.EVP_DECODE_ERROR,
        else => |e| e,
    };
}

fn openPkcs8(bytes: []u8, passphrase: []const u8) (PrivateKey.LoadError || der.Error)![]u8 {
    var r: der.Reader = .{ .bytes = bytes };
    var seq = try r.sequence();
    const algorithm = try seq.expect(tag.sequence);
    const data = (try seq.expect(tag.octet_string)).body;
    return decryptPbe(algorithm, @constCast(data), passphrase);
}

/// Opens what an AlgorithmIdentifier of PKCS #5 or PKCS #12 closed, in place.
fn decryptPbe(algorithm: der.Element, data: []u8, passphrase: []const u8) (PrivateKey.LoadError || der.Error)![]u8 {
    var r = algorithm.reader();
    const id = try r.expect(tag.oid);
    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    if (der.oidEql(id, "1.2.840.113549.1.5.13")) {
        var params = try r.sequence();
        var kdf = try params.sequence();
        if (!der.oidEql(try kdf.expect(tag.oid), "1.2.840.113549.1.5.12")) return error.UNSUPPORTED_ENCRYPTION;
        var kp = try kdf.sequence();
        const salt = (try kp.expect(tag.octet_string)).body;
        const rounds = try kp.int(u32);
        if (rounds == 0) return error.InvalidDer;
        if (kp.peek() == tag.integer) _ = try kp.any();
        var scheme = try params.sequence();
        const cipher_id = try scheme.expect(tag.oid);
        const cipher: Cipher, const key_len: usize = if (der.oidEql(cipher_id, "2.16.840.1.101.3.4.1.2"))
            .{ .aes, 16 }
        else if (der.oidEql(cipher_id, "2.16.840.1.101.3.4.1.42"))
            .{ .aes, 32 }
        else if (der.oidEql(cipher_id, "1.2.840.113549.3.7"))
            .{ .des3, 24 }
        else
            return error.UNSUPPORTED_ENCRYPTION;
        const iv = (try scheme.expect(tag.octet_string)).body;
        const hmac = std.crypto.auth.hmac;
        const derived = if (try kp.optional(tag.sequence)) |prf| blk: {
            var pr = prf.reader();
            const prf_id = try pr.expect(tag.oid);
            inline for (.{
                .{ "1.2.840.113549.2.7", hmac.HmacSha1 },
                .{ "1.2.840.113549.2.9", hmac.sha2.HmacSha256 },
                .{ "1.2.840.113549.2.10", hmac.sha2.HmacSha384 },
                .{ "1.2.840.113549.2.11", hmac.sha2.HmacSha512 },
            }) |row| if (der.oidEql(prf_id, row[0])) break :blk std.crypto.pwhash.pbkdf2(key[0..key_len], passphrase, salt, rounds, row[1]);
            return error.UNSUPPORTED_ENCRYPTION;
        } else std.crypto.pwhash.pbkdf2(key[0..key_len], passphrase, salt, rounds, hmac.HmacSha1);
        derived catch return error.InvalidDer;
        return decryptCbc(cipher, key[0..key_len], iv, data);
    }
    const cipher: Cipher, const key_len: usize = if (der.oidEql(id, "1.2.840.113549.1.12.1.3"))
        .{ .des3, 24 }
    else if (der.oidEql(id, "1.2.840.113549.1.12.1.5"))
        .{ .rc2, 16 }
    else if (der.oidEql(id, "1.2.840.113549.1.12.1.6"))
        .{ .rc2, 5 }
    else
        return error.UNSUPPORTED_ENCRYPTION;
    var params = try r.sequence();
    const salt = (try params.expect(tag.octet_string)).body;
    const rounds = try params.int(u32);
    if (rounds == 0) return error.InvalidDer;
    var iv: [8]u8 = undefined;
    const Sha1 = std.crypto.hash.Sha1;
    try pkcs12Kdf(Sha1, 1, passphrase, salt, rounds, key[0..key_len]);
    try pkcs12Kdf(Sha1, 2, passphrase, salt, rounds, &iv);
    return decryptCbc(cipher, key[0..key_len], &iv, data);
}

/// RFC 7292, appendix B.2, over the passphrase as a BMPString.
fn pkcs12Kdf(comptime H: type, id: u8, passphrase: []const u8, salt: []const u8, rounds: u32, out: []u8) error{InvalidDer}!void {
    const v = H.block_length;
    var input: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &input);
    var password: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &password);
    var units: [254]u16 = undefined;
    const count = std.unicode.utf8ToUtf16Le(&units, passphrase) catch return error.InvalidDer;
    for (units[0..count], 0..) |u, i| std.mem.writeInt(u16, password[2 * i ..][0..2], std.mem.littleToNative(u16, u), .big);
    const p_len = 2 * count + 2;
    @memset(password[2 * count ..][0..2], 0);
    const s_size = std.mem.alignForward(usize, salt.len, v);
    const p_size = std.mem.alignForward(usize, p_len, v);
    if (s_size + p_size > input.len) return error.InvalidDer;
    for (input[0..s_size], 0..) |*b, i| b.* = salt[i % salt.len];
    for (input[s_size..][0..p_size], 0..) |*b, i| b.* = password[i % p_len];
    const blocks = input[0 .. s_size + p_size];
    var done: usize = 0;
    while (true) {
        var a: [H.digest_length]u8 = undefined;
        var h = H.init(.{});
        h.update(&@as([v]u8, @splat(id)));
        h.update(blocks);
        h.final(&a);
        for (1..rounds) |_| H.hash(&a, &a, .{});
        const n = @min(a.len, out.len - done);
        @memcpy(out[done..][0..n], a[0..n]);
        done += n;
        if (done == out.len) return;
        var i: usize = 0;
        while (i < blocks.len) : (i += v) {
            // I_j = I_j + B + 1
            var carry: u16 = 1;
            var j: usize = v;
            while (j > 0) {
                j -= 1;
                carry += @as(u16, blocks[i + j]) + a[j % a.len];
                blocks[i + j] = @truncate(carry);
                carry >>= 8;
            }
        }
    }
}

/// The key, its certificate and the others of a PKCS #12 file, each as PEM.
pub const Pkcs12 = struct {
    key: []u8,
    cert: []u8,
    ca: []u8,

    pub const Error = Allocator.Error || error{ Parse, Mac, Key, Certificate };

    pub fn parse(gpa: Allocator, bytes: []const u8, passphrase: []const u8) Error!Pkcs12 {
        var p: Parser = .{ .gpa = gpa, .passphrase = passphrase };
        defer p.deinit();
        const copy = try gpa.dupe(u8, bytes);
        defer {
            std.crypto.secureZero(u8, copy);
            gpa.free(copy);
        }
        p.file(copy) catch |err| return switch (err) {
            error.InvalidDer, error.UNSUPPORTED_ENCRYPTION, error.BAD_DECRYPT => error.Parse,
            error.OutOfMemory => error.OutOfMemory,
            error.Mac => error.Mac,
            else => error.Parse,
        };
        const key_der = p.key orelse return error.Key;
        var key = PrivateKey.fromPkcs8(gpa, key_der) catch return error.Key;
        defer key.deinit(gpa);
        var out: [3]std.ArrayList(u8) = .{ .empty, .empty, .empty };
        errdefer for (&out) |*o| o.deinit(gpa);
        try pem.encode(gpa, &out[0], "PRIVATE KEY", key_der);
        for (p.certs.items) |bytes_| {
            const cert = x509.Certificate.create(gpa, bytes_) catch continue;
            defer cert.unref();
            const own = out[1].items.len == 0 and cert.key != null and if (key.matches(cert.key.?)) |_| true else |_| false;
            try pem.encode(gpa, &out[if (own) 1 else 2], "CERTIFICATE", bytes_);
        }
        if (out[1].items.len == 0) return error.Certificate;
        return .{
            .key = try out[0].toOwnedSlice(gpa),
            .cert = try out[1].toOwnedSlice(gpa),
            .ca = try out[2].toOwnedSlice(gpa),
        };
    }

    pub fn deinit(p: *Pkcs12, gpa: Allocator) void {
        std.crypto.secureZero(u8, p.key);
        gpa.free(p.key);
        gpa.free(p.cert);
        gpa.free(p.ca);
    }

    const Parser = struct {
        gpa: Allocator,
        passphrase: []const u8,
        key: ?[]const u8 = null,
        certs: std.ArrayList([]const u8) = .empty,

        const Failure = PrivateKey.LoadError || der.Error || error{Mac};

        fn deinit(p: *Parser) void {
            p.certs.deinit(p.gpa);
        }

        fn file(p: *Parser, bytes: []u8) Failure!void {
            var r: der.Reader = .{ .bytes = bytes };
            var pfx = try r.sequence();
            if (try pfx.int(u8) != 3) return error.InvalidDer;
            var safe = try pfx.sequence();
            if (!der.oidEql(try safe.expect(tag.oid), "1.2.840.113549.1.7.1")) return error.InvalidDer;
            const content = try octets(&safe);
            try p.checkMac(content, try pfx.sequence());
            var cr: der.Reader = .{ .bytes = content };
            var infos = try cr.sequence();
            while (!infos.done()) {
                var info = try infos.sequence();
                const id = try info.expect(tag.oid);
                if (der.oidEql(id, "1.2.840.113549.1.7.1")) {
                    try p.bags(try octets(&info), 0);
                } else if (der.oidEql(id, "1.2.840.113549.1.7.6")) {
                    var outer = (try info.expect(0xa0)).reader();
                    var encrypted = try outer.sequence();
                    _ = try encrypted.int(u8);
                    var inner = try encrypted.sequence();
                    _ = try inner.expect(tag.oid);
                    const algorithm = try inner.expect(tag.sequence);
                    const data = (try inner.expect(0x80)).body;
                    try p.bags(try decryptPbe(algorithm, @constCast(data), p.passphrase), 0);
                } else return error.InvalidDer;
            }
        }

        fn octets(r: *der.Reader) der.Error![]const u8 {
            var field = (try r.expect(0xa0)).reader();
            return (try field.expect(tag.octet_string)).body;
        }

        fn checkMac(p: *Parser, content: []const u8, data: der.Reader) Failure!void {
            var r = data;
            var info = try r.sequence();
            const algorithm = try info.expect(tag.sequence);
            const want = (try info.expect(tag.octet_string)).body;
            const salt = (try r.expect(tag.octet_string)).body;
            const rounds = if (r.done()) 1 else try r.int(u32);
            if (salt.len == 0 or rounds == 0) return error.InvalidDer;
            const hash = (try x509.SignatureAlgorithm.digestAlgorithm(algorithm)) orelse return error.UNSUPPORTED_ENCRYPTION;
            const sha2 = std.crypto.hash.sha2;
            switch (hash) {
                .sha1 => try p.mac(std.crypto.hash.Sha1, content, salt, rounds, want),
                .sha256 => try p.mac(sha2.Sha256, content, salt, rounds, want),
                .sha384 => try p.mac(sha2.Sha384, content, salt, rounds, want),
                .sha512 => try p.mac(sha2.Sha512, content, salt, rounds, want),
                .md5_sha1 => unreachable,
            }
        }

        fn mac(p: *Parser, comptime H: type, content: []const u8, salt: []const u8, rounds: u32, want: []const u8) Failure!void {
            var key: [H.digest_length]u8 = undefined;
            defer std.crypto.secureZero(u8, &key);
            try pkcs12Kdf(H, 3, p.passphrase, salt, rounds, &key);
            var got: [H.digest_length]u8 = undefined;
            std.crypto.auth.hmac.Hmac(H).create(&got, content, &key);
            if (want.len != got.len or !std.crypto.timing_safe.eql([H.digest_length]u8, got, want[0..got.len].*)) return error.Mac;
        }

        fn bags(p: *Parser, bytes: []const u8, depth: u8) Failure!void {
            if (depth > 8) return error.InvalidDer;
            var r: der.Reader = .{ .bytes = bytes };
            var list = try r.sequence();
            while (!list.done()) {
                var bag = try list.sequence();
                const id = try bag.expect(tag.oid);
                const value = try bag.expect(0xa0);
                var vr = value.reader();
                if (der.oidEql(id, "1.2.840.113549.1.12.10.1.1")) {
                    p.key = value.body;
                } else if (der.oidEql(id, "1.2.840.113549.1.12.10.1.2")) {
                    p.key = try openPkcs8(@constCast((try vr.expect(tag.sequence)).full), p.passphrase);
                } else if (der.oidEql(id, "1.2.840.113549.1.12.10.1.3")) {
                    var cert = try vr.sequence();
                    if (der.oidEql(try cert.expect(tag.oid), "1.2.840.113549.1.9.22.1")) try p.certs.append(p.gpa, try octets(&cert));
                } else if (der.oidEql(id, "1.2.840.113549.1.12.10.1.6")) {
                    try p.bags(value.body, depth + 1);
                }
            }
        }
    };
};
