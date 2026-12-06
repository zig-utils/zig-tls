const std = @import("std");
const mem = std.mem;
const crypto = std.crypto;
const hkdfExpandLabel = crypto.tls.hkdfExpandLabel;
const tls_hkdf = @import("tls_hkdf.zig");

const Sha1 = crypto.hash.Sha1;
const Sha256 = crypto.hash.sha2.Sha256;
const Sha384 = crypto.hash.sha2.Sha384;

const record = @import("record.zig");
const Record = record.Record;
const Transcript = @import("transcript.zig").Transcript;
const proto = @import("protocol.zig");

const csprng = @import("random.zig").csprng;
const aes_gcm_cached = @import("aes_gcm_cached.zig");

/// RFC 8446 section 5.2: scan backwards past zero padding to the inner
/// content type. The content itself may end in zero bytes and must survive.
fn decodeInnerPlaintext(inner: []u8) !struct { proto.ContentType, []u8 } {
    var end = inner.len;
    while (end > 0 and inner[end - 1] == 0) : (end -= 1) {}
    if (end == 0) return error.TlsUnexpectedMessage;
    const kind: proto.ContentType = @fromBackingInt(@intCast(inner[end - 1]));
    switch (kind) {
        .application_data, .handshake, .alert => {},
        else => return error.TlsUnexpectedMessage,
    }
    if (end - 1 > max_cleartext_len) return error.TlsRecordOverflow;
    return .{ kind, inner[0 .. end - 1] };
}

// tls 1.2 cbc cipher types
const CbcAes128Sha1 = CbcType(crypto.core.aes.Aes128, Sha1);
const CbcAes128Sha256 = CbcType(crypto.core.aes.Aes128, Sha256);
const CbcAes256Sha384 = CbcType(crypto.core.aes.Aes256, Sha384);
// tls 1.2 gcm cipher types
const Aead12Aes128Gcm = Aead12Type(crypto.aead.aes_gcm.Aes128Gcm);
const Aead12Aes256Gcm = Aead12Type(crypto.aead.aes_gcm.Aes256Gcm);
// tls 1.2 chacha cipher type
const Aead12ChaCha = Aead12ChaChaType(crypto.aead.chacha_poly.ChaCha20Poly1305);
// tls 1.3 cipher types
const Aes128GcmSha256 = Aead13Type(crypto.aead.aes_gcm.Aes128Gcm, Sha256);
const Aes256GcmSha384 = Aead13Type(crypto.aead.aes_gcm.Aes256Gcm, Sha384);
const ChaChaSha256 = Aead13Type(crypto.aead.chacha_poly.ChaCha20Poly1305, Sha256);
const Aegis128Sha256 = Aead13Type(crypto.aead.aegis.Aegis128L, Sha256);

pub const encrypt_overhead_tls_12: comptime_int = @max(
    CbcAes128Sha1.encrypt_overhead,
    CbcAes128Sha256.encrypt_overhead,
    CbcAes256Sha384.encrypt_overhead,
    Aead12Aes128Gcm.encrypt_overhead,
    Aead12Aes256Gcm.encrypt_overhead,
    Aead12ChaCha.encrypt_overhead,
);
pub const encrypt_overhead_tls_13: comptime_int = @max(
    Aes128GcmSha256.encrypt_overhead,
    Aes256GcmSha384.encrypt_overhead,
    ChaChaSha256.encrypt_overhead,
    Aegis128Sha256.encrypt_overhead,
);

// ref (length): https://www.rfc-editor.org/rfc/rfc8446#section-5.1
pub const max_cleartext_len = 1 << 14;
// ref (length): https://www.rfc-editor.org/rfc/rfc8446#section-5.2
// The sum of the lengths of the content and the padding, plus one for the inner
// content type, plus any expansion added by the AEAD algorithm.
pub const max_ciphertext_len = max_cleartext_len + 256;
pub const max_ciphertext_record_len = record.header_len + max_ciphertext_len;

/// Room for a Certificate handshake message carrying a real chain.
///
/// A single self-signed leaf fits in a few hundred bytes, which is why a small
/// buffer survives every test that uses one. A chain issued by a public CA does
/// not: a Let's Encrypt leaf plus its intermediate is several KB of DER, and
/// anything with a cross-signed root is larger again. Sizing this for the
/// convenient case makes the handshake fail against exactly the certificates
/// people deploy, with `error.OutputBufferUndersize` and no hint that the
/// certificate is the reason.
///
/// A record's cleartext limit is the natural bound: a message longer than this
/// has to be fragmented across records regardless of buffer size.
pub const max_certificate_msg_len = max_cleartext_len;

/// Room for a whole server flight: EncryptedExtensions, an optional
/// CertificateRequest, Certificate, CertificateVerify and Finished. The
/// certificate dominates it, so this has to scale with the same bound rather
/// than assume a small one.
pub const max_handshake_flight_len = max_cleartext_len;

/// Avoid large stack frames in nested TLS 1.2 CBC decrypt paths.
threadlocal var tls12_decrypt_scratch: [max_ciphertext_len]u8 = undefined;
// max ciphertext produced with this implementation ()
pub const max_encrypted_record_len = max_cleartext_len + @max(encrypt_overhead_tls_13, encrypt_overhead_tls_12);

test {
    try testing.expectEqual(16645, max_ciphertext_record_len);
    try testing.expectEqual(85, encrypt_overhead_tls_12);
    try testing.expectEqual(22, encrypt_overhead_tls_13);
    try testing.expectEqual(16469, max_encrypted_record_len);
}

/// Returns type for cipher suite tag.
fn CipherType(comptime tag: CipherSuite) type {
    return switch (tag) {
        // tls 1.2 cbc
        .ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        .ECDHE_RSA_WITH_AES_128_CBC_SHA,
        .RSA_WITH_AES_128_CBC_SHA,
        => CbcAes128Sha1,
        .ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        .ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        .RSA_WITH_AES_128_CBC_SHA256,
        => CbcAes128Sha256,
        .ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        .ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        => CbcAes256Sha384,

        // tls 1.2 gcm
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        => Aead12Aes128Gcm,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        => Aead12Aes256Gcm,

        // tls 1.2 chacha
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        => Aead12ChaCha,

        // tls 1.3
        .AES_128_GCM_SHA256 => Aes128GcmSha256,
        .AES_256_GCM_SHA384 => Aes256GcmSha384,
        .CHACHA20_POLY1305_SHA256 => ChaChaSha256,
        .AEGIS_128L_SHA256 => Aegis128Sha256,

        else => unreachable,
    };
}

/// Provides initialization and common encrypt/decrypt methods for all supported
/// ciphers. Tls 1.2 has only application cipher, tls 1.3 has separate cipher
/// for handshake and application.
pub const Cipher = union(CipherSuite) {
    // tls 1.2 cbc
    ECDHE_ECDSA_WITH_AES_128_CBC_SHA: CipherType(.ECDHE_ECDSA_WITH_AES_128_CBC_SHA),
    ECDHE_RSA_WITH_AES_128_CBC_SHA: CipherType(.ECDHE_RSA_WITH_AES_128_CBC_SHA),
    RSA_WITH_AES_128_CBC_SHA: CipherType(.RSA_WITH_AES_128_CBC_SHA),

    ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: CipherType(.ECDHE_ECDSA_WITH_AES_128_CBC_SHA256),
    ECDHE_RSA_WITH_AES_128_CBC_SHA256: CipherType(.ECDHE_RSA_WITH_AES_128_CBC_SHA256),
    RSA_WITH_AES_128_CBC_SHA256: CipherType(.RSA_WITH_AES_128_CBC_SHA256),

    ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: CipherType(.ECDHE_ECDSA_WITH_AES_256_CBC_SHA384),
    ECDHE_RSA_WITH_AES_256_CBC_SHA384: CipherType(.ECDHE_RSA_WITH_AES_256_CBC_SHA384),
    // tls 1.2 gcm
    ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: CipherType(.ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
    ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: CipherType(.ECDHE_RSA_WITH_AES_256_GCM_SHA384),
    ECDHE_RSA_WITH_AES_128_GCM_SHA256: CipherType(.ECDHE_RSA_WITH_AES_128_GCM_SHA256),
    ECDHE_RSA_WITH_AES_256_GCM_SHA384: CipherType(.ECDHE_RSA_WITH_AES_256_GCM_SHA384),
    // tls 1.2 chacha
    ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: CipherType(.ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
    ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: CipherType(.ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256),
    // tls 1.3
    AES_128_GCM_SHA256: CipherType(.AES_128_GCM_SHA256),
    AES_256_GCM_SHA384: CipherType(.AES_256_GCM_SHA384),
    CHACHA20_POLY1305_SHA256: CipherType(.CHACHA20_POLY1305_SHA256),
    AEGIS_128L_SHA256: CipherType(.AEGIS_128L_SHA256),

    // tls 1.2 application cipher
    pub fn initTls12(tag: CipherSuite, key_material: []const u8, side: proto.Side) !Cipher {
        switch (tag) {
            inline .ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
            .ECDHE_RSA_WITH_AES_128_CBC_SHA,
            .RSA_WITH_AES_128_CBC_SHA,
            .ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
            .ECDHE_RSA_WITH_AES_128_CBC_SHA256,
            .RSA_WITH_AES_128_CBC_SHA256,
            .ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
            .ECDHE_RSA_WITH_AES_256_CBC_SHA384,
            .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            => |comptime_tag| {
                return @unionInit(Cipher, @tagName(comptime_tag), CipherType(comptime_tag).init(key_material, side));
            },
            else => return error.TlsIllegalParameter,
        }
    }

    // tls 1.3 handshake or application cipher
    pub fn initTls13(tag: CipherSuite, secret: Transcript.Secret, side: proto.Side) !Cipher {
        return switch (tag) {
            inline .AES_128_GCM_SHA256,
            .AES_256_GCM_SHA384,
            .CHACHA20_POLY1305_SHA256,
            .AEGIS_128L_SHA256,
            => |comptime_tag| {
                return @unionInit(Cipher, @tagName(comptime_tag), CipherType(comptime_tag).init(secret, side));
            },
            else => return error.TlsIllegalParameter,
        };
    }

    pub fn encrypt(
        c: *Cipher,
        buf: []u8,
        content_type: proto.ContentType,
        cleartext: []const u8,
    ) ![]const u8 {
        return switch (c.*) {
            inline else => |*f| try f.encrypt(buf, content_type, cleartext),
        };
    }

    pub fn decrypt(
        c: *Cipher,
        buf: []u8,
        rec: Record,
    ) !struct { proto.ContentType, []u8 } {
        return switch (c.*) {
            inline else => |*f| {
                const content_type, const cleartext = try f.decrypt(buf, rec);
                if (cleartext.len > max_cleartext_len) return error.TlsRecordOverflow;
                return .{ content_type, cleartext };
            },
        };
    }

    /// TLS 1.3 application record decrypt with in-place payload (see `Aead13Type.decryptRecordInPlace`).
    pub fn decryptRecordInPlace(c: *Cipher, record_buf: []u8) ![]const u8 {
        _, const content = try c.decryptRecordInPlaceTyped(record_buf);
        return content;
    }

    /// TLS 1.3 record decrypt in-place returning both the inner ContentType and payload.
    pub fn decryptRecordInPlaceTyped(c: *Cipher, record_buf: []u8) !struct { proto.ContentType, []const u8 } {
        return switch (c.*) {
            inline .AES_128_GCM_SHA256,
            .AES_256_GCM_SHA384,
            .CHACHA20_POLY1305_SHA256,
            .AEGIS_128L_SHA256,
            => |*f| try f.decryptRecordInPlaceTyped(record_buf),
            else => return error.TlsUnexpectedMessage,
        };
    }

    /// Encrypt TLS 1.3 application data with cleartext already at `buf[record.header_len..][0..cleartext_len]`.
    pub fn encryptApplication(c: *Cipher, buf: []u8, cleartext_len: usize) !usize {
        return switch (c.*) {
            inline .AES_128_GCM_SHA256,
            .AES_256_GCM_SHA384,
            .CHACHA20_POLY1305_SHA256,
            .AEGIS_128L_SHA256,
            => |*f| try f.encryptApplication(buf, cleartext_len),
            else => return error.TlsUnexpectedMessage,
        };
    }

    /// Encrypt then decrypt one TLS 1.3 application record (hot transfer path).
    pub fn transferApplication(
        sender: *Cipher,
        receiver: *Cipher,
        buf: []u8,
        cleartext_len: usize,
    ) ![]const u8 {
        const enc_len = try sender.encryptApplication(buf, cleartext_len);
        return try receiver.decryptRecordInPlace(buf[0..enc_len]);
    }

    pub fn recordLen(c: Cipher, cleartext_len: usize) usize {
        return switch (c) {
            inline else => |f| f.recordLen(cleartext_len),
        };
    }

    pub fn encryptOverhead(c: Cipher) usize {
        return switch (c) {
            inline else => |f| return @TypeOf(f).encrypt_overhead,
        };
    }

    pub fn encryptSeq(c: Cipher) u64 {
        return switch (c) {
            inline else => |f| f.encrypt_seq,
        };
    }

    pub fn isTls13(c: Cipher) bool {
        return switch (c) {
            .AES_128_GCM_SHA256,
            .AES_256_GCM_SHA384,
            .CHACHA20_POLY1305_SHA256,
            .AEGIS_128L_SHA256,
            => true,
            else => false,
        };
    }

    /// Securely erase all symmetric keys, IVs, and traffic secrets in memory.
    pub fn zeroize(c: *Cipher) void {
        switch (c.*) {
            inline else => |*f| {
                const T = @TypeOf(f.*);
                if (@hasField(T, "encrypt_key")) crypto.secureZero(u8, &f.encrypt_key);
                if (@hasField(T, "decrypt_key")) crypto.secureZero(u8, &f.decrypt_key);
                if (@hasField(T, "encrypt_iv")) crypto.secureZero(u8, &f.encrypt_iv);
                if (@hasField(T, "decrypt_iv")) crypto.secureZero(u8, &f.decrypt_iv);
                if (@hasField(T, "encrypt_secret")) crypto.secureZero(u8, &f.encrypt_secret);
                if (@hasField(T, "decrypt_secret")) crypto.secureZero(u8, &f.decrypt_secret);
                if (@hasField(T, "encrypt_npub")) crypto.secureZero(u8, &f.encrypt_npub);
                if (@hasField(T, "decrypt_npub")) crypto.secureZero(u8, &f.decrypt_npub);
                if (@hasField(T, "gcm_enc") and @FieldType(T, "gcm_enc") != void) f.gcm_enc.zeroize();
                if (@hasField(T, "gcm_dec") and @FieldType(T, "gcm_dec") != void) f.gcm_dec.zeroize();
            },
        }
    }

    pub fn keyUpdateEncrypt(c: *Cipher) !void {
        return switch (c.*) {
            inline .AES_128_GCM_SHA256,
            .AES_256_GCM_SHA384,
            .CHACHA20_POLY1305_SHA256,
            .AEGIS_128L_SHA256,
            => |*f| f.keyUpdateEncrypt(),
            // can't happen on tls 1.2
            else => return error.TlsUnexpectedMessage,
        };
    }
    pub fn keyUpdateDecrypt(c: *Cipher) !void {
        return switch (c.*) {
            inline .AES_128_GCM_SHA256,
            .AES_256_GCM_SHA384,
            .CHACHA20_POLY1305_SHA256,
            .AEGIS_128L_SHA256,
            => |*f| f.keyUpdateDecrypt(),
            // can't happen on tls 1.2
            else => return error.TlsUnexpectedMessage,
        };
    }
};

fn Aead12Type(comptime AeadType: type) type {
    const GcmCtx = blk: {
        if (AeadType == crypto.aead.aes_gcm.Aes128Gcm) break :blk aes_gcm_cached.CachedAesGcm(crypto.core.aes.Aes128);
        if (AeadType == crypto.aead.aes_gcm.Aes256Gcm) break :blk aes_gcm_cached.CachedAesGcm(crypto.core.aes.Aes256);
        break :blk void;
    };
    const has_cached_gcm = GcmCtx != void;

    return struct {
        const explicit_iv_len = 8;
        const key_len = AeadType.key_length;
        const auth_tag_len = AeadType.tag_length;
        const nonce_len = AeadType.nonce_length;
        const iv_len = AeadType.nonce_length - explicit_iv_len;
        const encrypt_overhead = record.header_len + explicit_iv_len + auth_tag_len;

        encrypt_key: [key_len]u8,
        decrypt_key: [key_len]u8,
        encrypt_iv: [iv_len]u8,
        decrypt_iv: [iv_len]u8,
        encrypt_seq: u64 = 0,
        decrypt_seq: u64 = 0,
        rnd: std.Random = csprng,
        gcm_enc: if (has_cached_gcm) GcmCtx else void = undefined,
        gcm_dec: if (has_cached_gcm) GcmCtx else void = undefined,

        const Self = @This();

        fn init(key_material: []const u8, side: proto.Side) Self {
            const client_key = key_material[0..key_len].*;
            const server_key = key_material[key_len..][0..key_len].*;
            const client_iv = key_material[2 * key_len ..][0..iv_len].*;
            const server_iv = key_material[2 * key_len + iv_len ..][0..iv_len].*;
            var self = Self{
                .encrypt_key = if (side == .client) client_key else server_key,
                .decrypt_key = if (side == .client) server_key else client_key,
                .encrypt_iv = if (side == .client) client_iv else server_iv,
                .decrypt_iv = if (side == .client) server_iv else client_iv,
            };
            self.refreshGcm();
            return self;
        }

        fn refreshGcm(self: *Self) void {
            if (comptime has_cached_gcm) {
                self.gcm_enc = GcmCtx.fromKey(self.encrypt_key);
                self.gcm_dec = GcmCtx.fromKey(self.decrypt_key);
            }
        }

        /// Returns encrypted tls record in format:
        ///   ----------------- buf ----------------------
        ///   header | explicit_iv | ciphertext | auth_tag
        ///
        /// tls record header: 5 bytes
        /// explicit_iv: 8 bytes
        /// ciphertext: same length as cleartext
        /// auth_tag: 16 bytes
        pub fn encrypt(
            self: *Self,
            buf: []u8,
            content_type: proto.ContentType,
            cleartext: []const u8,
        ) ![]const u8 {
            if (self.encrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            const record_len = record.header_len + explicit_iv_len + cleartext.len + auth_tag_len;
            if (buf.len < record_len) return error.TlsCipherNoSpaceLeft;

            const header = buf[0..record.header_len];
            const explicit_iv = buf[record.header_len..][0..explicit_iv_len];
            const ciphertext = buf[record.header_len + explicit_iv_len ..][0..cleartext.len];
            const auth_tag = buf[record.header_len + explicit_iv_len + cleartext.len ..][0..auth_tag_len];

            header.* = record.header(content_type, explicit_iv_len + cleartext.len + auth_tag_len);
            self.rnd.bytes(explicit_iv);
            const iv = self.encrypt_iv ++ explicit_iv.*;
            const ad = additionalData(self.encrypt_seq, content_type, cleartext.len);
            if (comptime has_cached_gcm) {
                self.gcm_enc.encrypt(ciphertext, auth_tag, cleartext, &ad, iv);
            } else {
                AeadType.encrypt(ciphertext, auth_tag, cleartext, &ad, iv, self.encrypt_key);
            }
            self.encrypt_seq += 1;

            return buf[0..record_len];
        }

        pub fn recordLen(_: Self, cleartext_len: usize) usize {
            return record.header_len + explicit_iv_len + cleartext_len + auth_tag_len;
        }

        /// Decrypts payload into cleartext. Returns tls record content type and
        /// cleartext.
        /// Accepts tls record header and payload:
        ///   header | ----------- payload ---------------
        ///   header | explicit_iv | ciphertext | auth_tag
        pub fn decrypt(
            self: *Self,
            buf: []u8,
            rec: Record,
        ) !struct { proto.ContentType, []u8 } {
            if (self.decrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            const overhead = explicit_iv_len + auth_tag_len;
            if (rec.payload.len < overhead) return error.TlsDecryptError;
            const cleartext_len = rec.payload.len - overhead;
            if (buf.len < cleartext_len) return error.TlsCipherNoSpaceLeft;

            const explicit_iv = rec.payload[0..explicit_iv_len];
            const ciphertext = rec.payload[explicit_iv_len..][0..cleartext_len];
            const auth_tag = rec.payload[explicit_iv_len + cleartext_len ..][0..auth_tag_len];

            const iv = self.decrypt_iv ++ explicit_iv.*;
            const ad = additionalData(self.decrypt_seq, rec.content_type, cleartext_len);
            const cleartext = buf[0..cleartext_len];
            if (comptime has_cached_gcm) {
                self.gcm_dec.decrypt(cleartext, ciphertext, auth_tag.*, &ad, iv) catch return error.TlsDecryptError;
            } else {
                AeadType.decrypt(cleartext, ciphertext, auth_tag.*, &ad, iv, self.decrypt_key) catch return error.TlsDecryptError;
            }
            self.decrypt_seq += 1;
            return .{ rec.content_type, cleartext };
        }
    };
}

fn Aead12ChaChaType(comptime AeadType: type) type {
    return struct {
        const key_len = AeadType.key_length;
        const auth_tag_len = AeadType.tag_length;
        const nonce_len = AeadType.nonce_length;
        const encrypt_overhead = record.header_len + auth_tag_len;

        encrypt_key: [key_len]u8,
        decrypt_key: [key_len]u8,
        encrypt_iv: [nonce_len]u8,
        decrypt_iv: [nonce_len]u8,
        encrypt_seq: u64 = 0,
        decrypt_seq: u64 = 0,

        const Self = @This();

        fn init(key_material: []const u8, side: proto.Side) Self {
            const client_key = key_material[0..key_len].*;
            const server_key = key_material[key_len..][0..key_len].*;
            const client_iv = key_material[2 * key_len ..][0..nonce_len].*;
            const server_iv = key_material[2 * key_len + nonce_len ..][0..nonce_len].*;
            return .{
                .encrypt_key = if (side == .client) client_key else server_key,
                .decrypt_key = if (side == .client) server_key else client_key,
                .encrypt_iv = if (side == .client) client_iv else server_iv,
                .decrypt_iv = if (side == .client) server_iv else client_iv,
            };
        }

        /// Returns encrypted tls record in format:
        ///   ------------ buf -------------
        ///   header | ciphertext | auth_tag
        ///
        /// tls record header: 5 bytes
        /// ciphertext: same length as cleartext
        /// auth_tag: 16 bytes
        pub fn encrypt(
            self: *Self,
            buf: []u8,
            content_type: proto.ContentType,
            cleartext: []const u8,
        ) ![]const u8 {
            if (self.encrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            const record_len = record.header_len + cleartext.len + auth_tag_len;
            if (buf.len < record_len) return error.TlsCipherNoSpaceLeft;

            const ciphertext = buf[record.header_len..][0..cleartext.len];
            const auth_tag = buf[record.header_len + ciphertext.len ..][0..auth_tag_len];

            const ad = additionalData(self.encrypt_seq, content_type, cleartext.len);
            const iv = ivWithSeq(nonce_len, self.encrypt_iv, self.encrypt_seq);
            AeadType.encrypt(ciphertext, auth_tag, cleartext, &ad, iv, self.encrypt_key);
            self.encrypt_seq += 1;

            buf[0..record.header_len].* = record.header(content_type, ciphertext.len + auth_tag.len);
            return buf[0..record_len];
        }

        pub fn recordLen(_: Self, cleartext_len: usize) usize {
            return record.header_len + cleartext_len + auth_tag_len;
        }

        /// Decrypts payload into cleartext. Returns tls record content type and
        /// cleartext.
        /// Accepts tls record header and payload:
        ///   header | ----- payload -------
        ///   header | ciphertext | auth_tag
        pub fn decrypt(
            self: *Self,
            buf: []u8,
            rec: Record,
        ) !struct { proto.ContentType, []u8 } {
            if (self.decrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            const overhead = auth_tag_len;
            if (rec.payload.len < overhead) return error.TlsDecryptError;
            const cleartext_len = rec.payload.len - overhead;
            if (buf.len < cleartext_len) return error.TlsCipherNoSpaceLeft;

            const ciphertext = rec.payload[0..cleartext_len];
            const auth_tag = rec.payload[cleartext_len..][0..auth_tag_len];
            const cleartext = buf[0..cleartext_len];

            const ad = additionalData(self.decrypt_seq, rec.content_type, cleartext_len);
            const iv = ivWithSeq(nonce_len, self.decrypt_iv, self.decrypt_seq);
            AeadType.decrypt(cleartext, ciphertext, auth_tag.*, &ad, iv, self.decrypt_key) catch return error.TlsDecryptError;
            self.decrypt_seq += 1;
            return .{ rec.content_type, cleartext };
        }
    };
}

fn Aead13Type(comptime AeadType: type, comptime Hash: type) type {
    const GcmCtx = blk: {
        if (AeadType == crypto.aead.aes_gcm.Aes128Gcm) break :blk aes_gcm_cached.CachedAesGcm(crypto.core.aes.Aes128);
        if (AeadType == crypto.aead.aes_gcm.Aes256Gcm) break :blk aes_gcm_cached.CachedAesGcm(crypto.core.aes.Aes256);
        break :blk void;
    };
    const has_cached_gcm = GcmCtx != void;

    return struct {
        const Hmac = crypto.auth.hmac.Hmac(Hash);
        const Hkdf = crypto.kdf.hkdf.Hkdf(Hmac);

        const key_len = AeadType.key_length;
        const auth_tag_len = AeadType.tag_length;
        const nonce_len = AeadType.nonce_length;
        const digest_len = Hash.digest_length;
        const encrypt_overhead = record.header_len + 1 + auth_tag_len;

        encrypt_secret: [digest_len]u8,
        decrypt_secret: [digest_len]u8,
        encrypt_key: [key_len]u8,
        decrypt_key: [key_len]u8,
        encrypt_iv: [nonce_len]u8,
        decrypt_iv: [nonce_len]u8,
        encrypt_npub: [nonce_len]u8 = undefined,
        decrypt_npub: [nonce_len]u8 = undefined,
        cached_app_payload_len: u16 = 0xffff,
        encrypt_seq: u64 = 0,
        decrypt_seq: u64 = 0,
        gcm_enc: if (has_cached_gcm) GcmCtx else void = undefined,
        gcm_dec: if (has_cached_gcm) GcmCtx else void = undefined,

        const Self = @This();

        pub fn init(secret: Transcript.Secret, side: proto.Side) Self {
            var self = Self{
                .encrypt_secret = if (side == .client) secret.client[0..digest_len].* else secret.server[0..digest_len].*,
                .decrypt_secret = if (side == .server) secret.client[0..digest_len].* else secret.server[0..digest_len].*,
                .encrypt_key = undefined,
                .decrypt_key = undefined,
                .encrypt_iv = undefined,
                .decrypt_iv = undefined,
            };
            self.keyGenerate();
            return self;
        }

        fn resetNpubs(self: *Self) void {
            self.encrypt_npub = self.encrypt_iv;
            self.decrypt_npub = self.decrypt_iv;
        }

        fn npubSeqDelta(seq: u64) u64 {
            var s_buf: [8]u8 = undefined;
            var s1_buf: [8]u8 = undefined;
            mem.writeInt(u64, &s_buf, seq, .big);
            mem.writeInt(u64, &s1_buf, seq +% 1, .big);
            return mem.readInt(u64, &s_buf, .big) ^ mem.readInt(u64, &s1_buf, .big);
        }

        fn bumpEncryptNpub(self: *Self) void {
            const delta = npubSeqDelta(self.encrypt_seq);
            const x = mem.readInt(u64, self.encrypt_npub[nonce_len - 8 ..][0..8], .big);
            mem.writeInt(u64, self.encrypt_npub[nonce_len - 8 ..][0..8], x ^ delta, .big);
        }

        fn bumpDecryptNpub(self: *Self) void {
            const delta = npubSeqDelta(self.decrypt_seq);
            const x = mem.readInt(u64, self.decrypt_npub[nonce_len - 8 ..][0..8], .big);
            mem.writeInt(u64, self.decrypt_npub[nonce_len - 8 ..][0..8], x ^ delta, .big);
        }

        fn keyGenerate(self: *Self) void {
            self.encrypt_key = tls_hkdf.expandLabelEmpty(Hkdf, self.encrypt_secret, "key", key_len);
            self.decrypt_key = tls_hkdf.expandLabelEmpty(Hkdf, self.decrypt_secret, "key", key_len);
            self.encrypt_iv = tls_hkdf.expandLabelEmpty(Hkdf, self.encrypt_secret, "iv", nonce_len);
            self.decrypt_iv = tls_hkdf.expandLabelEmpty(Hkdf, self.decrypt_secret, "iv", nonce_len);
            self.refreshGcm();
        }

        pub fn refreshGcm(self: *Self) void {
            if (comptime has_cached_gcm) {
                self.gcm_enc = GcmCtx.fromKey(self.encrypt_key);
                self.gcm_dec = GcmCtx.fromKey(self.decrypt_key);
            }
            self.resetNpubs();
        }

        pub fn keyUpdateEncrypt(self: *Self) void {
            self.encrypt_secret = hkdfExpandLabel(Hkdf, self.encrypt_secret, "traffic upd", "", digest_len);
            self.encrypt_seq = 0;
            self.cached_app_payload_len = 0xffff;
            self.keyGenerate();
        }

        pub fn keyUpdateDecrypt(self: *Self) void {
            self.decrypt_secret = hkdfExpandLabel(Hkdf, self.decrypt_secret, "traffic upd", "", digest_len);
            self.decrypt_seq = 0;
            self.cached_app_payload_len = 0xffff;
            self.keyGenerate();
        }

        /// Returns encrypted tls record in format:
        ///   ------------ buf -------------
        ///   header | ciphertext | auth_tag
        ///
        /// tls record header: 5 bytes
        /// ciphertext: cleartext len + 1 byte content type
        /// auth_tag: 16 bytes
        pub fn encrypt(
            self: *Self,
            buf: []u8,
            content_type: proto.ContentType,
            cleartext: []const u8,
        ) ![]const u8 {
            if (self.encrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            const payload_len = cleartext.len + 1 + auth_tag_len;
            const record_len = record.header_len + payload_len;
            if (buf.len < record_len) return error.TlsCipherNoSpaceLeft;

            const header = buf[0..record.header_len];
            header.* = record.header(.application_data, payload_len);

            // Skip @memcpy if cleartext is already part of the buf at right position
            if (cleartext.len > 0 and cleartext.ptr != buf[record.header_len..].ptr) {
                @memcpy(buf[record.header_len..][0..cleartext.len], cleartext);
            }
            buf[record.header_len + cleartext.len] = @backingInt(content_type);
            const ciphertext = buf[record.header_len..][0 .. cleartext.len + 1];
            const auth_tag = buf[record.header_len + ciphertext.len ..][0..auth_tag_len];

            const iv = if (comptime has_cached_gcm) self.encrypt_npub else ivWithSeq(nonce_len, self.encrypt_iv, self.encrypt_seq);
            if (comptime has_cached_gcm) {
                const ad: *const [record.header_len]u8 = buf[0..record.header_len];
                self.gcm_enc.encryptTls13(ciphertext, auth_tag, ciphertext, ad, iv);
                self.bumpEncryptNpub();
            } else {
                AeadType.encrypt(ciphertext, auth_tag, ciphertext, header, iv, self.encrypt_key);
            }
            self.encrypt_seq += 1;
            return buf[0..record_len];
        }

        pub fn recordLen(_: Self, cleartext_len: usize) usize {
            const payload_len = cleartext_len + 1 + auth_tag_len;
            return record.header_len + payload_len;
        }

        /// Encrypt TLS 1.3 application data with cleartext already at `buf[record.header_len..][0..cleartext_len]`.
        pub fn encryptApplication(self: *Self, buf: []u8, cleartext_len: usize) !usize {
            if (self.encrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            const payload_len = cleartext_len + 1 + auth_tag_len;
            const record_len = record.header_len + payload_len;
            if (buf.len < record_len) return error.TlsCipherNoSpaceLeft;

            const payload_len_u16: u16 = @intCast(payload_len);
            if (self.cached_app_payload_len != payload_len_u16) {
                buf[0] = @backingInt(proto.ContentType.application_data);
                buf[1] = 0x03;
                buf[2] = 0x03;
                mem.writeInt(u16, buf[3..5], payload_len_u16, .big);
                self.cached_app_payload_len = payload_len_u16;
            }
            buf[record.header_len + cleartext_len] = @backingInt(proto.ContentType.application_data);

            const ciphertext = buf[record.header_len..][0 .. cleartext_len + 1];
            const auth_tag = buf[record.header_len + ciphertext.len ..][0..auth_tag_len];
            const ad: *const [record.header_len]u8 = buf[0..record.header_len];
            const iv = if (comptime has_cached_gcm) self.encrypt_npub else ivWithSeq(nonce_len, self.encrypt_iv, self.encrypt_seq);
            if (comptime has_cached_gcm) {
                self.gcm_enc.encryptTls13(ciphertext, auth_tag, ciphertext, ad, iv);
                self.bumpEncryptNpub();
            } else {
                AeadType.encrypt(ciphertext, auth_tag, ciphertext, ad, iv, self.encrypt_key);
            }
            self.encrypt_seq += 1;
            return record_len;
        }

        /// Decrypts payload into cleartext. Returns tls record content type and
        /// cleartext.
        /// Accepts tls record header and payload:
        ///   header | ------- payload ---------
        ///   header | ciphertext     | auth_tag
        ///   header | cleartext + ct | auth_tag
        /// Ciphertext after decryption contains cleartext and content type (1 byte).
        pub fn decrypt(
            self: *Self,
            buf: []u8,
            rec: Record,
        ) !struct { proto.ContentType, []u8 } {
            if (self.decrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            const overhead = auth_tag_len + 1;
            if (rec.payload.len < overhead) return error.TlsDecryptError;
            const ciphertext_len = rec.payload.len - auth_tag_len;
            if (rec.payload.len > max_ciphertext_len) return error.TlsRecordOverflow;
            if (buf.len < ciphertext_len) return error.TlsCipherNoSpaceLeft;

            const ciphertext = rec.payload[0..ciphertext_len];
            const auth_tag = rec.payload[ciphertext_len..][0..auth_tag_len];

            const iv = if (comptime has_cached_gcm) self.decrypt_npub else ivWithSeq(nonce_len, self.decrypt_iv, self.decrypt_seq);
            if (comptime has_cached_gcm) {
                const ad: *const [record.header_len]u8 = rec.header[0..record.header_len];
                self.gcm_dec.decryptTls13(buf[0..ciphertext_len], ciphertext, auth_tag.*, ad, iv) catch return error.TlsBadRecordMac;
                self.bumpDecryptNpub();
            } else {
                AeadType.decrypt(buf[0..ciphertext_len], ciphertext, auth_tag.*, rec.header, iv, self.decrypt_key) catch return error.TlsBadRecordMac;
            }

            self.decrypt_seq += 1;
            return decodeInnerPlaintext(buf[0..ciphertext_len]);
        }

        /// Decrypt a full TLS 1.3 record buffer in place (header + payload).
        pub fn decryptRecordInPlace(self: *Self, record_buf: []u8) ![]const u8 {
            _, const content = try self.decryptRecordInPlaceTyped(record_buf);
            return content;
        }

        /// Decrypt a full TLS 1.3 record buffer in place, returning both inner ContentType and content.
        pub fn decryptRecordInPlaceTyped(self: *Self, record_buf: []u8) !struct { proto.ContentType, []const u8 } {
            if (self.decrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            const overhead = auth_tag_len + 1;
            if (record_buf.len < record.header_len) return error.TlsDecodeError;
            const payload_len = mem.readInt(u16, record_buf[3..5], .big);
            if (payload_len > max_ciphertext_len) return error.TlsRecordOverflow;
            if (record_buf.len != record.header_len + payload_len) return error.TlsDecodeError;
            const payload = record_buf[record.header_len..][0..payload_len];
            if (payload.len < overhead) return error.TlsDecryptError;
            const ciphertext_len = payload.len - auth_tag_len;
            const ciphertext = payload[0..ciphertext_len];
            const auth_tag = payload[ciphertext_len..][0..auth_tag_len];
            const ad: *const [record.header_len]u8 = record_buf[0..record.header_len];
            const iv = if (comptime has_cached_gcm) self.decrypt_npub else ivWithSeq(nonce_len, self.decrypt_iv, self.decrypt_seq);
            if (comptime has_cached_gcm) {
                self.gcm_dec.decryptTls13(ciphertext, ciphertext, auth_tag.*, ad, iv) catch return error.TlsBadRecordMac;
                self.bumpDecryptNpub();
            } else {
                AeadType.decrypt(ciphertext, ciphertext, auth_tag.*, ad, iv, self.decrypt_key) catch return error.TlsBadRecordMac;
            }
            self.decrypt_seq += 1;
            return try decodeInnerPlaintext(ciphertext);
        }
    };
}

fn CbcType(comptime BlockCipher: type, comptime HashType: type) type {
    const CBC = @import("cbc/main.zig").CBC(BlockCipher);
    return struct {
        const mac_len = HashType.digest_length; // 20, 32, 48 bytes for sha1, sha256, sha384
        const key_len = BlockCipher.key_bits / 8; // 16, 32 for Aes128, Aes256
        const iv_len = 16;
        const encrypt_overhead = record.header_len + iv_len + mac_len + max_padding;

        const Hmac = crypto.auth.hmac.Hmac(HashType);
        const paddedLength = CBC.paddedLength;
        const max_padding = 16;

        encrypt_secret: [mac_len]u8,
        decrypt_secret: [mac_len]u8,
        encrypt_key: [key_len]u8,
        decrypt_key: [key_len]u8,
        encrypt_seq: u64 = 0,
        decrypt_seq: u64 = 0,
        rnd: std.Random = csprng,

        const Self = @This();

        fn init(key_material: []const u8, side: proto.Side) Self {
            const client_secret = key_material[0..mac_len].*;
            const server_secret = key_material[mac_len..][0..mac_len].*;
            const client_key = key_material[2 * mac_len ..][0..key_len].*;
            const server_key = key_material[2 * mac_len + key_len ..][0..key_len].*;
            return .{
                .encrypt_secret = if (side == .client) client_secret else server_secret,
                .decrypt_secret = if (side == .client) server_secret else client_secret,
                .encrypt_key = if (side == .client) client_key else server_key,
                .decrypt_key = if (side == .client) server_key else client_key,
            };
        }

        /// Returns encrypted tls record in format:
        ///   ----------------- buf -----------------
        ///   header | iv | ------ ciphertext -------
        ///   header | iv | cleartext | mac | padding
        ///
        /// tls record header: 5 bytes
        /// iv: 16 bytes
        /// ciphertext: cleartext length + mac + padding
        /// mac: 20, 32 or 48 (sha1, sha256, sha384)
        /// padding: 1-16 bytes
        ///
        /// Max encrypt buf overhead = iv + mac + padding (1-16)
        /// aes_128_cbc_sha    => 16 + 20 + 16 = 52
        /// aes_128_cbc_sha256 => 16 + 32 + 16 = 64
        /// aes_256_cbc_sha384 => 16 + 48 + 16 = 80
        pub fn encrypt(
            self: *Self,
            buf: []u8,
            content_type: proto.ContentType,
            cleartext: []const u8,
        ) ![]const u8 {
            if (self.encrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            if (buf.len < self.recordLen(cleartext.len)) return error.TlsCipherNoSpaceLeft;
            const cleartext_idx = record.header_len + iv_len; // position of cleartext in buf
            @memcpy(buf[cleartext_idx..][0..cleartext.len], cleartext);

            { // calculate mac from (ad + cleartext)
                // ...     | ad | cleartext | mac | ...
                //         | -- mac msg --  | mac |
                const ad = additionalData(self.encrypt_seq, content_type, cleartext.len);
                const mac_msg = buf[cleartext_idx - ad.len ..][0 .. ad.len + cleartext.len];
                @memcpy(mac_msg[0..ad.len], &ad);
                const mac = buf[cleartext_idx + cleartext.len ..][0..mac_len];
                Hmac.create(mac, mac_msg, &self.encrypt_secret);
                self.encrypt_seq += 1;
            }

            // ...         | cleartext | mac |  ...
            // ...         | -- plaintext ---   ...
            // ...         | cleartext | mac | padding
            // ...         | ------ ciphertext -------
            const unpadded_len = cleartext.len + mac_len;
            const padded_len = paddedLength(unpadded_len);
            const plaintext = buf[cleartext_idx..][0..unpadded_len];
            const ciphertext = buf[cleartext_idx..][0..padded_len];

            // Add header and iv at the buf start
            // header | iv | ...
            buf[0..record.header_len].* = record.header(content_type, iv_len + ciphertext.len);
            const iv = buf[record.header_len..][0..iv_len];
            self.rnd.bytes(iv);

            // encrypt plaintext into ciphertext
            CBC.init(self.encrypt_key).encrypt(ciphertext, plaintext, iv[0..iv_len].*);

            // header | iv | ------ ciphertext -------
            return buf[0 .. record.header_len + iv_len + ciphertext.len];
        }

        pub fn recordLen(_: Self, cleartext_len: usize) usize {
            const unpadded_len = cleartext_len + mac_len;
            const padded_len = paddedLength(unpadded_len);
            return record.header_len + iv_len + padded_len;
        }

        /// Decrypts payload into cleartext. Returns tls record content type and
        /// cleartext.
        pub fn decrypt(
            self: *Self,
            buf: []u8,
            rec: Record,
        ) !struct { proto.ContentType, []u8 } {
            if (self.decrypt_seq == std.math.maxInt(u64)) return error.TlsSequenceOverflow;
            if (rec.payload.len < iv_len + mac_len + 1) return error.TlsBadRecordMac;

            // --------- payload ------------
            // iv | ------ ciphertext -------
            // iv | cleartext | mac | padding
            const iv = rec.payload[0..iv_len];
            const ciphertext = rec.payload[iv_len..];
            if (ciphertext.len == 0 or ciphertext.len % 16 != 0) return error.TlsBadRecordMac;

            if (buf.len < ciphertext.len + additional_data_len) return error.TlsCipherNoSpaceLeft;
            // ---------- buf ---------------
            // ad | ------ plaintext --------
            // ad | cleartext | mac | padding
            const plaintext = buf[additional_data_len..][0..ciphertext.len];
            // decrypt via scratch when plaintext overlaps ciphertext in rec.buffer
            const decrypt_dst = if (plaintext.ptr == ciphertext.ptr or
                (@intFromPtr(plaintext.ptr) < @intFromPtr(ciphertext.ptr) + ciphertext.len and
                    @intFromPtr(ciphertext.ptr) < @intFromPtr(plaintext.ptr) + plaintext.len))
                tls12_decrypt_scratch[0..ciphertext.len]
            else
                plaintext;
            CBC.init(self.decrypt_key).decrypt(decrypt_dst, ciphertext, iv[0..iv_len].*) catch return error.TlsBadRecordMac;
            if (decrypt_dst.ptr != plaintext.ptr) @memcpy(plaintext, decrypt_dst);

            // RFC 5246 §6.2.3.2: widen pad byte before +1 (avoids u8 overflow on 0xFF)
            // and validate EVERY padding byte in constant time (prevents POODLE oracle).
            const pad_byte = plaintext[plaintext.len - 1];
            const padding_len: usize = @as(usize, pad_byte) + 1;
            const pad_in_range = plaintext.len >= mac_len + padding_len;
            const effective_padding_len: usize = if (pad_in_range) padding_len else 0;

            var pad_bad: u8 = if (pad_in_range) 0 else 1;
            const check_start = plaintext.len - @min(plaintext.len, 256);
            for (plaintext[check_start..], check_start..) |b, idx| {
                const in_pad: u8 = @intFromBool(idx >= plaintext.len - effective_padding_len);
                pad_bad |= (b ^ pad_byte) & (0 -% in_pad);
            }

            // split plaintext into cleartext and mac (safe even when pad_in_range is false)
            const cleartext_len = if (pad_in_range) plaintext.len - mac_len - padding_len else 0;
            const cleartext = plaintext[0..cleartext_len];
            const mac = plaintext[cleartext_len..][0..mac_len];

            // write ad to the buf
            var ad = additionalData(self.decrypt_seq, rec.content_type, cleartext_len);
            @memcpy(buf[0..ad.len], &ad);
            const mac_msg = buf[0 .. ad.len + cleartext_len];

            // calculate expected mac and compare in constant time
            var expected_mac: [mac_len]u8 = undefined;
            Hmac.create(&expected_mac, mac_msg, &self.decrypt_secret);
            const mac_ok = crypto.timing_safe.eql([mac_len]u8, expected_mac, mac.*);
            if (pad_bad != 0 or !mac_ok)
                return error.TlsBadRecordMac;

            self.decrypt_seq += 1;
            return .{ rec.content_type, cleartext };
        }
    };
}

// xor lower 8 iv bytes with seq
fn ivWithSeq(comptime nonce_len: usize, iv: [nonce_len]u8, seq: u64) [nonce_len]u8 {
    var res = iv;
    const buf = res[nonce_len - 8 ..];
    const operand = std.mem.readInt(u64, buf, .big);
    std.mem.writeInt(u64, buf, operand ^ seq, .big);
    return res;
}

pub const additional_data_len = record.header_len + @sizeOf(u64);

fn additionalData(seq: u64, content_type: proto.ContentType, payload_len: usize) [additional_data_len]u8 {
    const header = record.header(content_type, payload_len);
    var seq_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &seq_buf, seq, .big);
    return seq_buf ++ header;
}

// Cipher suites lists. In the order of preference.
// For the preference using grades priority and rules from Go project.
// https://ciphersuite.info/page/faq/
// https://github.com/golang/go/blob/73186ba00251b3ed8baaab36e4f5278c7681155b/src/crypto/tls/cipher_suites.go#L226
pub const cipher_suites = struct {
    pub const tls12_secure = if (crypto.core.aes.has_hardware_support) [_]CipherSuite{
        // recommended
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        // secure
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    } else [_]CipherSuite{
        // recommended
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,

        // secure
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    };
    pub const tls12_weak = [_]CipherSuite{
        // weak
        .ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        .ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        .ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        .ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        .ECDHE_RSA_WITH_AES_128_CBC_SHA,

        .RSA_WITH_AES_128_CBC_SHA256,
        .RSA_WITH_AES_128_CBC_SHA,
    };
    pub const tls13_ = if (crypto.core.aes.has_hardware_support) [_]CipherSuite{
        .AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .CHACHA20_POLY1305_SHA256,
        // Excluded because didn't find server which supports it to test
        // .AEGIS_128L_SHA256
    } else [_]CipherSuite{
        .CHACHA20_POLY1305_SHA256,
        .AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
    };

    pub const tls13 = &tls13_;
    pub const tls12 = &(tls12_secure ++ tls12_weak);
    pub const secure = &(tls13_ ++ tls12_secure);
    pub const all = &(tls13_ ++ tls12_secure ++ tls12_weak);
    /// NSA CNSA 2.0 / 256-bit post-quantum symmetric profile (128-bit security under Grover's algorithm).
    pub const cnsa2 = &[_]CipherSuite{.AES_256_GCM_SHA384};

    pub fn includes(list: []const CipherSuite, cs: CipherSuite) bool {
        for (list) |s| {
            if (cs == s) return true;
        }
        return false;
    }
};

// Weak, secure, recommended grades are from https://ciphersuite.info/page/faq/
pub const CipherSuite = enum(u16) {
    // tls 1.2 cbc sha1
    ECDHE_ECDSA_WITH_AES_128_CBC_SHA = 0xc009, // weak
    ECDHE_RSA_WITH_AES_128_CBC_SHA = 0xc013, // weak
    RSA_WITH_AES_128_CBC_SHA = 0x002F, // weak
    // tls 1.2 cbc sha256
    ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 = 0xc023, // weak
    ECDHE_RSA_WITH_AES_128_CBC_SHA256 = 0xc027, // weak
    RSA_WITH_AES_128_CBC_SHA256 = 0x003c, // weak
    // tls 1.2 cbc sha384
    ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 = 0xc024, // weak
    ECDHE_RSA_WITH_AES_256_CBC_SHA384 = 0xc028, // weak
    // tls 1.2 gcm
    ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xc02b, // recommended
    ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xc02c, // recommended
    ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xc02f, // secure
    ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xc030, // secure
    // tls 1.2 chacha
    ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xcca9, // recommended
    ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xcca8, // secure
    // tls 1.3 (all are recommended)
    AES_128_GCM_SHA256 = 0x1301,
    AES_256_GCM_SHA384 = 0x1302,
    CHACHA20_POLY1305_SHA256 = 0x1303,
    AEGIS_128L_SHA256 = 0x1307,
    // AEGIS_256_SHA512 = 0x1306,
    _,

    pub fn validate(cs: CipherSuite) !void {
        if (cipher_suites.includes(cipher_suites.tls12, cs)) return;
        if (cipher_suites.includes(cipher_suites.tls13, cs)) return;
        return error.TlsIllegalParameter;
    }

    pub const Versions = enum {
        both,
        tls_1_3,
        tls_1_2,
    };

    // get tls versions from list of cipher suites
    pub fn versions(list: []const CipherSuite) !Versions {
        var has_12 = false;
        var has_13 = false;
        for (list) |cs| {
            if (cipher_suites.includes(cipher_suites.tls12, cs)) {
                has_12 = true;
            } else {
                if (cipher_suites.includes(cipher_suites.tls13, cs)) has_13 = true;
            }
        }
        if (has_12 and has_13) return .both;
        if (has_12) return .tls_1_2;
        if (has_13) return .tls_1_3;
        return error.TlsIllegalParameter;
    }

    pub const KeyExchangeAlgorithm = enum {
        ecdhe,
        rsa,
    };

    /// The kind of certificate key a TLS 1.2 suite signs or decrypts with.
    pub const Authentication = enum {
        rsa,
        ecdsa,

        /// The authentication a server key can provide, from its signature
        /// scheme. Null for keys no TLS 1.2 suite here can use.
        pub fn ofScheme(scheme: proto.SignatureScheme) ?Authentication {
            return switch (scheme) {
                .ecdsa_secp256r1_sha256,
                .ecdsa_secp384r1_sha384,
                .ecdsa_secp521r1_sha512,
                .ecdsa_sha1,
                => .ecdsa,
                .rsa_pkcs1_sha256,
                .rsa_pkcs1_sha384,
                .rsa_pkcs1_sha512,
                .rsa_pss_rsae_sha256,
                .rsa_pss_rsae_sha384,
                .rsa_pss_rsae_sha512,
                .rsa_pss_pss_sha256,
                .rsa_pss_pss_sha384,
                .rsa_pss_pss_sha512,
                .rsa_pkcs1_sha1,
                => .rsa,
                else => null,
            };
        }
    };

    /// The certificate key a TLS 1.2 suite requires. Null for TLS 1.3
    /// suites, which leave the key type to the signature algorithm.
    pub fn authentication(s: CipherSuite) ?Authentication {
        return switch (s) {
            .ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
            .ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
            .ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
            .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            => .ecdsa,
            .ECDHE_RSA_WITH_AES_128_CBC_SHA,
            .ECDHE_RSA_WITH_AES_128_CBC_SHA256,
            .ECDHE_RSA_WITH_AES_256_CBC_SHA384,
            .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            .RSA_WITH_AES_128_CBC_SHA,
            .RSA_WITH_AES_128_CBC_SHA256,
            => .rsa,
            else => null,
        };
    }

    pub fn keyExchange(s: CipherSuite) KeyExchangeAlgorithm {
        return switch (s) {
            // Random premaster secret, encrypted with publich key from certificate.
            // No server key exchange message.
            .RSA_WITH_AES_128_CBC_SHA,
            .RSA_WITH_AES_128_CBC_SHA256,
            => .rsa,
            else => .ecdhe,
        };
    }

    pub const HashTag = enum {
        sha256,
        sha384,
        sha512,
    };

    pub fn hash(cs: CipherSuite) HashTag {
        return switch (cs) {
            .ECDHE_RSA_WITH_AES_256_CBC_SHA384,
            .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            .ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
            .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            .AES_256_GCM_SHA384,
            => .sha384,
            else => .sha256,
        };
    }

    /// When every offered suite uses the same handshake hash, return it.
    pub fn uniformHashTag(list: []const CipherSuite) ?HashTag {
        if (list.len == 0) return null;
        const first = list[0].hash();
        for (list[1..]) |cs| {
            if (cs.hash() != first) return null;
        }
        return first;
    }
};

const testing = std.testing;
const testu = @import("testu.zig");

test "CipherSuite validate" {
    {
        const cs: CipherSuite = .AES_256_GCM_SHA384;
        try cs.validate();
        try testing.expectEqual(cs.hash(), .sha384);
        try testing.expectEqual(cs.keyExchange(), .ecdhe);
    }
    {
        const cs: CipherSuite = .AES_128_GCM_SHA256;
        try cs.validate();
        try testing.expectEqual(.sha256, cs.hash());
        try testing.expectEqual(.ecdhe, cs.keyExchange());
    }
    for (cipher_suites.tls12) |cs| {
        try cs.validate();
        _ = cs.hash();
        _ = cs.keyExchange();
    }
}

test "CipherSuite versions" {
    try testing.expectEqual(.tls_1_3, CipherSuite.versions(&[_]CipherSuite{.AES_128_GCM_SHA256}));
    try testing.expectEqual(.both, CipherSuite.versions(&[_]CipherSuite{ .AES_128_GCM_SHA256, .ECDHE_ECDSA_WITH_AES_128_CBC_SHA }));
    try testing.expectEqual(.tls_1_2, CipherSuite.versions(&[_]CipherSuite{.RSA_WITH_AES_128_CBC_SHA}));
}

test "gcm 1.2 encrypt overhead" {
    inline for ([_]type{
        Aead12Aes128Gcm,
        Aead12Aes256Gcm,
    }) |T| {
        {
            const expected_key_len = switch (T) {
                Aead12Aes128Gcm => 16,
                Aead12Aes256Gcm => 32,
                else => unreachable,
            };
            try testing.expectEqual(expected_key_len, T.key_len);
            try testing.expectEqual(16, T.auth_tag_len);
            try testing.expectEqual(12, T.nonce_len);
            try testing.expectEqual(4, T.iv_len);
            try testing.expectEqual(29, T.encrypt_overhead);
        }
    }
}

test "cbc 1.2 encrypt overhead" {
    try testing.expectEqual(85, encrypt_overhead_tls_12);

    inline for ([_]type{
        CbcAes128Sha1,
        CbcAes128Sha256,
        CbcAes256Sha384,
    }) |T| {
        switch (T) {
            CbcAes128Sha1 => {
                try testing.expectEqual(20, T.mac_len);
                try testing.expectEqual(16, T.key_len);
                try testing.expectEqual(57, T.encrypt_overhead);
            },
            CbcAes128Sha256 => {
                try testing.expectEqual(32, T.mac_len);
                try testing.expectEqual(16, T.key_len);
                try testing.expectEqual(69, T.encrypt_overhead);
            },
            CbcAes256Sha384 => {
                try testing.expectEqual(48, T.mac_len);
                try testing.expectEqual(32, T.key_len);
                try testing.expectEqual(85, T.encrypt_overhead);
            },
            else => unreachable,
        }
        try testing.expectEqual(16, T.paddedLength(1)); // cbc block padding
        try testing.expectEqual(16, T.iv_len);
    }
}

test "overhead tls 1.3" {
    try testing.expectEqual(22, encrypt_overhead_tls_13);
    try expectOverhead(Aes128GcmSha256, 16, 16, 12, 22);
    try expectOverhead(Aes256GcmSha384, 32, 16, 12, 22);
    try expectOverhead(ChaChaSha256, 32, 16, 12, 22);
    try expectOverhead(Aegis128Sha256, 16, 16, 16, 22);
    // and tls 1.2 chacha
    try expectOverhead(Aead12ChaCha, 32, 16, 12, 21);
}

fn expectOverhead(T: type, key_len: usize, auth_tag_len: usize, nonce_len: usize, overhead: usize) !void {
    try testing.expectEqual(key_len, T.key_len);
    try testing.expectEqual(auth_tag_len, T.auth_tag_len);
    try testing.expectEqual(nonce_len, T.nonce_len);
    try testing.expectEqual(overhead, T.encrypt_overhead);
}

test "client/server encryption tls 1.3" {
    inline for (cipher_suites.tls13) |cs| {
        var buf: [256]u8 = undefined;
        testu.fill(&buf);
        const secret = Transcript.Secret{
            .client = buf[0..128],
            .server = buf[128..],
        };
        var client_cipher = try Cipher.initTls13(cs, secret, .client);
        var server_cipher = try Cipher.initTls13(cs, secret, .server);
        try encryptDecrypt(&client_cipher, &server_cipher);

        try client_cipher.keyUpdateEncrypt();
        try server_cipher.keyUpdateDecrypt();
        try encryptDecrypt(&client_cipher, &server_cipher);

        try client_cipher.keyUpdateDecrypt();
        try server_cipher.keyUpdateEncrypt();
        try encryptDecrypt(&client_cipher, &server_cipher);
    }
}

test "client/server encryption tls 1.2" {
    inline for (cipher_suites.tls12) |cs| {
        var key_material: [256]u8 = undefined;
        testu.fill(&key_material);
        var client_cipher = try Cipher.initTls12(cs, &key_material, .client);
        var server_cipher = try Cipher.initTls12(cs, &key_material, .server);
        try encryptDecrypt(&client_cipher, &server_cipher);
    }
}

fn encryptDecrypt(client_cipher: *Cipher, server_cipher: *Cipher) !void {
    const cleartext =
        \\ Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do
        \\ eiusmod tempor incididunt ut labore et dolore magna aliqua.
    ;
    var buf: [256]u8 = undefined;

    { // client to server
        // encrypt
        const encrypted = try client_cipher.encrypt(&buf, .application_data, cleartext);
        const expected_encrypted_len = switch (client_cipher.*) {
            inline else => |f| brk: {
                const T = @TypeOf(f);
                break :brk switch (T) {
                    CbcAes128Sha1,
                    CbcAes128Sha256,
                    CbcAes256Sha384,
                    => record.header_len + T.paddedLength(T.iv_len + cleartext.len + T.mac_len),
                    Aead12Aes128Gcm,
                    Aead12Aes256Gcm,
                    Aead12ChaCha,
                    Aes128GcmSha256,
                    Aes256GcmSha384,
                    ChaChaSha256,
                    Aegis128Sha256,
                    => cleartext.len + T.encrypt_overhead,
                    else => unreachable,
                };
            },
        };
        try testing.expectEqual(client_cipher.recordLen(cleartext.len), encrypted.len);
        try testing.expectEqual(expected_encrypted_len, encrypted.len);
        // decrypt
        const content_type, const decrypted = try server_cipher.decrypt(&buf, Record.init(encrypted));
        try testing.expectEqualSlices(u8, cleartext, decrypted);
        try testing.expectEqual(.application_data, content_type);
    }
    // server to client
    {
        const encrypted = try server_cipher.encrypt(&buf, .application_data, cleartext);
        const content_type, const decrypted = try client_cipher.decrypt(&buf, Record.init(encrypted));
        try testing.expectEqualSlices(u8, cleartext, decrypted);
        try testing.expectEqual(.application_data, content_type);
    }
}

const data13 = @import("testdata/tls13.zig");

/// Pair of ciphers based on keys from well-known key/iv pairs
pub fn testCiphers() struct { Cipher, Cipher } {
    var client_cipher: Cipher = .{ .AES_256_GCM_SHA384 = .{
        .encrypt_secret = undefined,
        .decrypt_secret = undefined,
        .encrypt_key = data13.client_application_key,
        .decrypt_key = data13.server_application_key,
        .encrypt_iv = data13.client_application_iv,
        .decrypt_iv = data13.server_application_iv,
    } };
    var server_cipher: Cipher = .{ .AES_256_GCM_SHA384 = .{
        .encrypt_secret = undefined,
        .decrypt_secret = undefined,
        .encrypt_key = data13.server_application_key,
        .decrypt_key = data13.client_application_key,
        .encrypt_iv = data13.server_application_iv,
        .decrypt_iv = data13.client_application_iv,
    } };
    client_cipher.AES_256_GCM_SHA384.refreshGcm();
    server_cipher.AES_256_GCM_SHA384.refreshGcm();
    return .{ client_cipher, server_cipher };
}

test testCiphers {
    var client_cipher, var server_cipher = testCiphers();
    var buffer: [1024]u8 = undefined;
    {
        const payload = "ping";
        const ciphertext = try client_cipher.encrypt(&buffer, .application_data, payload);
        try testing.expectEqualSlices(u8, &data13.client_ping_wrapped, ciphertext);

        const content_type, const cleartext = try server_cipher.decrypt(&buffer, record.Record.init(ciphertext));
        try testing.expectEqualStrings(payload, cleartext);
        try testing.expectEqual(.application_data, content_type);
    }
    {
        const payload = "pong";
        @memcpy(buffer[record.header_len..][0..payload.len], payload);
        const enc_len = try client_cipher.AES_256_GCM_SHA384.encryptApplication(&buffer, payload.len);
        const cleartext = try server_cipher.AES_256_GCM_SHA384.decryptRecordInPlace(buffer[0..enc_len]);
        try testing.expectEqualStrings(payload, cleartext);
    }
    {
        const payload = "transfer-roundtrip";
        @memcpy(buffer[record.header_len..][0..payload.len], payload);
        const cleartext = try Cipher.transferApplication(&client_cipher, &server_cipher, &buffer, payload.len);
        try testing.expectEqualStrings(payload, cleartext);
    }
    {
        const close_notify = &proto.Alert.closeNotify();
        const ciphertext = try client_cipher.encrypt(&buffer, .alert, close_notify);

        const content_type, const cleartext = try server_cipher.decrypt(&buffer, record.Record.init(ciphertext));
        try testing.expectEqualStrings(close_notify, cleartext);
        try testing.expectEqual(.alert, content_type);
    }
}

// Build a peer record independently of this library's unpadded record writer.
// TLSInnerPlaintext is content || type || zero padding (RFC 8446 section 5.2).
fn paddedTestRecord(comptime suite: CipherSuite, comptime Aead: type, buffer: []u8, content: []const u8, content_type: proto.ContentType, padding: usize) ![]u8 {
    const secret: Transcript.Secret = .{ .client = &@as([64]u8, @splat(0x31)), .server = &@as([64]u8, @splat(0x72)) };
    const client = try Cipher.initTls13(suite, secret, .client);
    const state = @field(client, @tagName(suite));
    const inner_len = content.len + 1 + padding;
    const payload_len = inner_len + Aead.tag_length;
    buffer[0..record.header_len].* = record.header(.application_data, payload_len);
    const inner = buffer[record.header_len..][0..inner_len];
    @memcpy(inner[0..content.len], content);
    inner[content.len] = @backingInt(content_type);
    @memset(inner[content.len + 1 ..], 0);
    const tag = buffer[record.header_len + inner_len ..][0..Aead.tag_length];
    Aead.encrypt(inner, tag, inner, buffer[0..record.header_len], state.encrypt_iv, state.encrypt_key);
    return buffer[0 .. record.header_len + payload_len];
}

test "TLS 1.3 padded peer records retain content and type for every AEAD" {
    const secret: Transcript.Secret = .{ .client = &@as([64]u8, @splat(0x31)), .server = &@as([64]u8, @splat(0x72)) };
    inline for (.{
        .{ CipherSuite.AES_128_GCM_SHA256, crypto.aead.aes_gcm.Aes128Gcm },
        .{ CipherSuite.AES_256_GCM_SHA384, crypto.aead.aes_gcm.Aes256Gcm },
        .{ CipherSuite.CHACHA20_POLY1305_SHA256, crypto.aead.chacha_poly.ChaCha20Poly1305 },
        .{ CipherSuite.AEGIS_128L_SHA256, crypto.aead.aegis.Aegis128L },
    }) |pair| {
        for ([_]usize{ 0, 1, 16, 255 }) |padding| {
            for ([_]proto.ContentType{ .application_data, .handshake, .alert }) |kind| {
                const content = "EHLO smtp-out.amazonses.com\r\n\x00\x00";
                var encrypted: [1024]u8 = undefined;
                const rec = try paddedTestRecord(pair[0], pair[1], &encrypted, content, kind, padding);
                var server = try Cipher.initTls13(pair[0], secret, .server);
                var clear: [1024]u8 = undefined;
                const actual_type, const actual_content = try server.decrypt(&clear, Record.init(rec));
                try testing.expectEqual(kind, actual_type);
                try testing.expectEqualSlices(u8, content, actual_content);

                server = try Cipher.initTls13(pair[0], secret, .server);
                const in_place = try server.decryptRecordInPlace(rec);
                try testing.expectEqualSlices(u8, content, in_place);
            }
        }
    }
}

test "TLS 1.3 inner plaintext rejects missing or invalid types and oversized content" {
    var zeros: [256]u8 = @splat(0);
    try testing.expectError(error.TlsUnexpectedMessage, decodeInnerPlaintext(&zeros));
    try testing.expectError(error.TlsUnexpectedMessage, decodeInnerPlaintext(zeros[0..0]));
    var invalid = [_]u8{ 1, 0, 0 };
    try testing.expectError(error.TlsUnexpectedMessage, decodeInnerPlaintext(&invalid));
    var empty_app = [_]u8{ @backingInt(proto.ContentType.application_data), 0, 0 };
    const kind, const content = try decodeInnerPlaintext(&empty_app);
    try testing.expectEqual(.application_data, kind);
    try testing.expectEqual(0, content.len);

    const secret: Transcript.Secret = .{ .client = &@as([64]u8, @splat(0x31)), .server = &@as([64]u8, @splat(0x72)) };
    var large: [max_cleartext_len + 1]u8 = @splat(0x41);
    var encrypted: [max_ciphertext_record_len + 1]u8 = undefined;
    var clear: [max_ciphertext_record_len]u8 = undefined;
    // Maximum legal record expansion: the content limit applies AFTER padding.
    const rec = try paddedTestRecord(.AES_128_GCM_SHA256, crypto.aead.aes_gcm.Aes128Gcm, &encrypted, large[0..max_cleartext_len], .application_data, 239);
    var server = try Cipher.initTls13(.AES_128_GCM_SHA256, secret, .server);
    const actual_type, const actual = try server.decrypt(&clear, Record.init(rec));
    try testing.expectEqual(.application_data, actual_type);
    try testing.expectEqualSlices(u8, large[0..max_cleartext_len], actual);
    server = try Cipher.initTls13(.AES_128_GCM_SHA256, secret, .server);
    try testing.expectEqualSlices(u8, large[0..max_cleartext_len], try server.decryptRecordInPlace(rec));

    const oversized = try paddedTestRecord(.AES_128_GCM_SHA256, crypto.aead.aes_gcm.Aes128Gcm, &encrypted, &large, .application_data, 0);
    server = try Cipher.initTls13(.AES_128_GCM_SHA256, secret, .server);
    try testing.expectError(error.TlsRecordOverflow, server.decrypt(&clear, Record.init(oversized)));
    server = try Cipher.initTls13(.AES_128_GCM_SHA256, secret, .server);
    try testing.expectError(error.TlsRecordOverflow, server.decryptRecordInPlace(oversized));
}

test "sequence number overflow is rejected before nonce reuse" {
    const secret: Transcript.Secret = .{ .client = &@as([64]u8, @splat(0x21)), .server = &@as([64]u8, @splat(0x42)) };
    var c = try Cipher.initTls13(.AES_256_GCM_SHA384, secret, .client);
    c.AES_256_GCM_SHA384.encrypt_seq = std.math.maxInt(u64);
    var out: [128]u8 = undefined;
    try testing.expectError(error.TlsSequenceOverflow, c.encrypt(&out, .application_data, "hi"));

    // Empty TLS 1.3 record encrypt does not panic on empty slice pointer.
    var c2 = try Cipher.initTls13(.AES_256_GCM_SHA384, secret, .client);
    var s2 = try Cipher.initTls13(.AES_256_GCM_SHA384, secret, .server);
    const enc = try c2.encrypt(&out, .application_data, "");
    var dec_buf: [128]u8 = undefined;
    const ct, const clear = try s2.decrypt(&dec_buf, Record.init(enc));
    try testing.expectEqual(.application_data, ct);
    try testing.expectEqual(@as(usize, 0), clear.len);
}

test "CBC decrypt rejects invalid padding bytes and 0xFF trailing byte without panicking" {
    var key_material: [192]u8 = @splat(0x55);
    var enc_c = try Cipher.initTls12(.ECDHE_RSA_WITH_AES_128_CBC_SHA256, &key_material, .client);
    var dec_c = try Cipher.initTls12(.ECDHE_RSA_WITH_AES_128_CBC_SHA256, &key_material, .server);

    // 1. Tamper with an interior padding byte (POODLE check): must return TlsBadRecordMac.
    var rec_buf: [256]u8 = undefined;
    const wire = try enc_c.encrypt(&rec_buf, .application_data, "abc");
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..wire.len], wire);
    // Flip a bit in the previous CBC block so decryption corrupts an earlier padding byte.
    tampered[wire.len - 18] ^= 0x01;
    var clear_buf: [256]u8 = undefined;
    try testing.expectError(error.TlsBadRecordMac, dec_c.decrypt(&clear_buf, Record.init(tampered[0..wire.len])));

    // 2. Crafted block whose decrypted last byte is 0xFF must not overflow u8.
    const fake_plain: [64]u8 = @splat(0xFF);
    var fake_wire: [record.header_len + 16 + 64]u8 = undefined;
    fake_wire[0..record.header_len].* = record.header(.application_data, 16 + 64);
    @memset(fake_wire[record.header_len..][0..16], 0x11);
    // Encrypt raw 64 bytes directly with CBC (last byte decrypts to 0xFF).
    const enc_ctx = crypto.core.aes.Aes128.initEnc(dec_c.ECDHE_RSA_WITH_AES_128_CBC_SHA256.decrypt_key);
    var prev: [16]u8 = @splat(0x11);
    for (0..4) |blk| {
        var x: [16]u8 = undefined;
        for (0..16) |j| x[j] = fake_plain[blk * 16 + j] ^ prev[j];
        var out_blk: [16]u8 = undefined;
        enc_ctx.encrypt(&out_blk, &x);
        @memcpy(fake_wire[record.header_len + 16 + blk * 16 ..][0..16], &out_blk);
        prev = out_blk;
    }
    try testing.expectError(error.TlsBadRecordMac, dec_c.decrypt(&clear_buf, Record.init(&fake_wire)));

    // Sequence number must NOT have advanced on failed MAC/padding checks,
    // so the untampered original record still decrypts cleanly.
    const ct, const clear = try dec_c.decrypt(&clear_buf, Record.init(wire));
    try testing.expectEqual(.application_data, ct);
    try testing.expectEqualStrings("abc", clear);
}
