//! Minimal OCSP staple checks for TLS status_request responses (RFC 6960).
const std = @import("std");
const crypto = std.crypto;
const Certificate = crypto.Certificate;
const ecdsa_p256 = @import("crypto/ecdsa_p256.zig");
const rsa = @import("rsa/rsa.zig");

/// Staple was present but could not be parsed or was not successful.
pub const StapleError = error{
    OcspMalformed,
    OcspUnsuccessful,
    OcspCertMismatch,
    OcspExpired,
    OcspBadSignature,
};

const sha1_rsa_oid = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05 };
const sha256_rsa_oid = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b };
const sha384_rsa_oid = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c };
const sha512_rsa_oid = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d };
const ecdsa_sha256_oid = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
const ecdsa_sha384_oid = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03 };
const ed25519_oid = [_]u8{ 0x2b, 0x65, 0x70 };
const sha1_hash_oid = [_]u8{ 0x2b, 0x0e, 0x03, 0x02, 0x1a };
const sha256_hash_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
const ext_key_usage_oid = [_]u8{ 0x55, 0x1d, 0x25 };
const ocsp_signing_oid = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09 };

pub const ValidateContext = struct {
    now_sec: i64 = 0,
    /// DER of the certificate that issued the leaf (from the TLS chain), if sent.
    leaf_issuer_der: ?[]const u8 = null,
    root_ca: Certificate.Bundle = .empty,
};

/// Parse `status_request` extension bytes on a TLS 1.3 Certificate entry.
pub fn parseTls13StatusRequestExtension(ext_list: []const u8) ?[]const u8 {
    var idx: usize = 0;
    while (idx + 4 <= ext_list.len) {
        const ext_type = std.mem.readInt(u16, ext_list[idx..][0..2], .big);
        const ext_len = std.mem.readInt(u16, ext_list[idx + 2 ..][0..2], .big);
        idx += 4;
        if (idx + ext_len > ext_list.len) return null;
        const body = ext_list[idx .. idx + ext_len];
        idx += ext_len;
        if (@as(u16, @backingInt(@import("protocol.zig").Extension.status_request)) == ext_type) {
            // TLS 1.3: body is opaque OCSPResponse (no status_type wrapper).
            return body;
        }
    }
    return null;
}

/// Validate a stapled OCSP response for the leaf certificate.
pub fn validateStaple(staple: []const u8, leaf_der: []const u8, ctx: ValidateContext) StapleError!void {
    if (staple.len < 3 or staple[0] != 0x30) return error.OcspMalformed;
    const status = parseResponseStatus(staple) orelse return error.OcspMalformed;
    if (status != 0) return error.OcspUnsuccessful;
    const basic = locateBasicOcspResponse(staple) orelse return;
    try validateBasicResponse(basic, leaf_der, ctx);
}

fn parseResponseStatus(staple: []const u8) ?u8 {
    var d = DerDecoder.init(staple);
    const seq = d.sequence() orelse return null;
    if (seq.len < 3) return null;
    if (d.byte() != 0x0a) return null; // ENUMERATED
    const len = d.byte() orelse return null;
    if (len != 1) return null;
    return d.byte();
}

fn locateBasicOcspResponse(staple: []const u8) ?[]const u8 {
    var d = DerDecoder.init(staple);
    const seq = d.sequence() orelse return null;
    _ = seq;
    _ = d.byte() orelse return null; // status enum tag
    _ = d.byte() orelse return null;
    _ = d.byte() orelse return null; // status value
    if (d.remaining() == 0) return null;
    if (d.byte() != 0xa0) return null; // [0] IMPLICIT
    const outer_len = d.decodeLength() orelse return null;
    if (outer_len > d.remaining()) return null;
    const bytes_start = d.pos;
    if (d.byte() != 0x30) return null;
    const inner_len = d.decodeLength() orelse return null;
    if (d.byte() != 0x06) return null; // OID tag
    const oid_len = d.byte() orelse return null;
    if (oid_len != 9 or d.pos + oid_len > d.buf.len) return null;
    const oid = d.buf[d.pos .. d.pos + oid_len];
    d.pos += oid_len;
    if (!std.mem.eql(u8, &[_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 }, oid))
        return null;
    const total = d.pos - bytes_start + inner_len - (1 + 1 + oid_len);
    return d.buf[bytes_start .. bytes_start + total];
}

fn validateBasicResponse(basic: []const u8, leaf_der: []const u8, ctx: ValidateContext) StapleError!void {
    const now_sec = ctx.now_sec;
    var d = DerDecoder.init(basic);
    _ = d.sequence() orelse return error.OcspMalformed;
    const tbs_start = d.pos;
    _ = d.sequence() orelse return error.OcspMalformed;
    const tbs_end = d.pos;
    const tbs_bytes = basic[tbs_start..tbs_end];

    var tbs_dec = DerDecoder.init(tbs_bytes);
    _ = tbs_dec.sequence() orelse return error.OcspMalformed;
    _ = tbs_dec.integer() orelse return error.OcspMalformed; // version
    _ = tbs_dec.skipObject() orelse return error.OcspMalformed; // responderID
    _ = tbs_dec.generalizedTime() orelse return error.OcspMalformed; // producedAt
    const responses = tbs_dec.sequence() orelse return error.OcspMalformed;
    if (responses.len == 0) return error.OcspMalformed;
    const single = tbs_dec.sequence() orelse return error.OcspMalformed;
    _ = single;
    try validateCertId(&tbs_dec, leaf_der);
    const cert_status = tbs_dec.enumerated() orelse return error.OcspMalformed;
    if (cert_status != 0) return error.OcspUnsuccessful;
    const this_update = tbs_dec.generalizedTime() orelse return error.OcspMalformed;
    if (now_sec > 0 and now_sec < this_update) return error.OcspExpired;
    if (tbs_dec.remaining() > 0 and tbs_dec.peekTag() == 0x18) {
        const next_update = tbs_dec.generalizedTime() orelse return error.OcspMalformed;
        if (now_sec > 0 and now_sec > next_update) return error.OcspExpired;
    }

    const sig_oid = parseAlgorithmIdentifier(&d) orelse return error.OcspMalformed;
    const sig_bytes = parseBitString(&d) orelse return error.OcspMalformed;
    const responder_der = parseFirstResponderCert(&d) orelse return error.OcspBadSignature;
    try verifyOcspSignature(tbs_bytes, sig_oid, sig_bytes, responder_der);
    try validateResponderCert(responder_der, leaf_der, ctx);
}

fn validateResponderCert(responder_der: []const u8, leaf_der: []const u8, ctx: ValidateContext) StapleError!void {
    const responder: Certificate = .{ .buffer = responder_der, .index = 0 };
    const responder_parsed = responder.parse() catch return error.OcspMalformed;
    if (ctx.now_sec > 0) {
        if (ctx.now_sec < responder_parsed.validity.not_before or ctx.now_sec > responder_parsed.validity.not_after)
            return error.OcspExpired;
    }
    const leaf: Certificate = .{ .buffer = leaf_der, .index = 0 };
    const leaf_parsed = leaf.parse() catch return error.OcspMalformed;
    if (!std.mem.eql(u8, responder_parsed.issuer(), leaf_parsed.issuer()))
        return error.OcspBadSignature;
    if (!certHasOcspSigningEku(responder_der) and
        !std.mem.eql(u8, responder_parsed.subject(), leaf_parsed.issuer()))
        return error.OcspBadSignature;

    if (ctx.leaf_issuer_der) |issuer_der| {
        const issuer: Certificate = .{ .buffer = issuer_der, .index = 0 };
        const issuer_parsed = issuer.parse() catch return error.OcspMalformed;
        responder_parsed.verify(issuer_parsed, ctx.now_sec) catch return error.OcspBadSignature;
        return;
    }
    const bytes_index = ctx.root_ca.find(leaf_parsed.issuer()) orelse return error.OcspBadSignature;
    const issuer_entry: Certificate = .{ .buffer = ctx.root_ca.bytes.items, .index = bytes_index };
    const issuer_parsed = issuer_entry.parse() catch return error.OcspBadSignature;
    responder_parsed.verify(issuer_parsed, ctx.now_sec) catch return error.OcspBadSignature;
}

fn certHasOcspSigningEku(cert_der: []const u8) bool {
    var d = DerDecoder.init(cert_der);
    _ = d.sequence() orelse return false;
    const tbs_start = d.pos;
    _ = d.sequence() orelse return false;
    const tbs_end = d.pos;
    var tbs = DerDecoder.init(cert_der[tbs_start..tbs_end]);
    _ = tbs.sequence() orelse return false;
    if (tbs.remaining() > 0 and tbs.peekTag() == 0xa0) _ = tbs.skipObject() orelse return false;
    _ = tbs.integer() orelse return false;
    _ = tbs.sequence() orelse return false;
    _ = tbs.sequence() orelse return false;
    _ = tbs.sequence() orelse return false;
    _ = tbs.sequence() orelse return false;
    _ = tbs.sequence() orelse return false;
    if (tbs.remaining() == 0 or tbs.peekTag() != 0xa3) return false;
    _ = tbs.byte() orelse return false;
    const ext_len = tbs.decodeLength() orelse return false;
    const ext_bytes = tbs.slice(ext_len) orelse return false;
    return extensionsContainOcspSigning(ext_bytes);
}

fn extensionsContainOcspSigning(ext_bytes: []const u8) bool {
    var d = DerDecoder.init(ext_bytes);
    _ = d.sequence() orelse return false;
    while (d.remaining() > 0) {
        _ = d.sequence() orelse return false;
        if (d.byte() != 0x06) return false;
        const oid_len = d.byte() orelse return false;
        const oid = d.slice(oid_len) orelse return false;
        if (!std.mem.eql(u8, oid, &ext_key_usage_oid)) {
            if (d.peekTag() == 0x01) _ = d.skipObject() orelse return false;
            _ = d.skipObject() orelse return false;
            continue;
        }
        if (d.peekTag() == 0x01) _ = d.skipObject() orelse return false;
        if (d.byte() != 0x04) return false;
        const val_len = d.byte() orelse return false;
        const val = d.slice(val_len) orelse return false;
        if (extValueHasOid(val, &ocsp_signing_oid)) return true;
    }
    return false;
}

fn extValueHasOid(ext_value: []const u8, oid: []const u8) bool {
    var d = DerDecoder.init(ext_value);
    _ = d.sequence() orelse return false;
    while (d.remaining() > 0) {
        if (d.byte() != 0x06) return false;
        const oid_len = d.byte() orelse return false;
        const got = d.slice(oid_len) orelse return false;
        if (std.mem.eql(u8, got, oid)) return true;
    }
    return false;
}

fn parseAlgorithmIdentifier(d: *DerDecoder) ?[]const u8 {
    const seq = d.sequence() orelse return null;
    const seq_end = d.pos + seq.len;
    if (d.byte() != 0x06) return null;
    const oid_len = d.byte() orelse return null;
    const oid = d.slice(oid_len) orelse return null;
    if (d.pos > seq_end) return null;
    // Skip any trailing AlgorithmIdentifier parameters (e.g., DER NULL on RSA OIDs).
    d.pos = seq_end;
    return oid;
}

fn parseBitString(d: *DerDecoder) ?[]const u8 {
    if (d.byte() != 0x03) return null;
    const len = d.decodeLength() orelse return null;
    if (len < 1) return null;
    _ = d.byte() orelse return null;
    return d.slice(len - 1);
}

fn parseFirstResponderCert(d: *DerDecoder) ?[]const u8 {
    if (d.remaining() == 0 or d.peekTag() != 0xa0) return null;
    _ = d.byte() orelse return null;
    const wrap_len = d.decodeLength() orelse return null;
    const wrap_end = d.pos + wrap_len;
    if (wrap_end > d.buf.len or d.buf[d.pos] != 0x30) return null;
    const cert_start = d.pos;
    _ = d.sequence() orelse return null;
    const cert_end = d.pos;
    d.pos = wrap_end;
    return d.buf[cert_start..cert_end];
}

fn verifyOcspSignature(tbs: []const u8, sig_oid: []const u8, sig: []const u8, responder_der: []const u8) StapleError!void {
    const entry: Certificate = .{ .buffer = responder_der, .index = 0 };
    const parsed = entry.parse() catch return error.OcspBadSignature;
    const pub_key = parsed.pubKey();

    if (std.mem.eql(u8, sig_oid, &sha1_rsa_oid)) {
        if (parsed.pub_key_algo != .rsaEncryption) return error.OcspBadSignature;
        const pk = rsa.PublicKey.fromDer(pub_key) catch return error.OcspBadSignature;
        const signature = rsa.PKCS1v1_5(crypto.hash.Sha1).Signature{ .bytes = sig };
        signature.verify(tbs, pk) catch return error.OcspBadSignature;
        return;
    }
    if (std.mem.eql(u8, sig_oid, &sha256_rsa_oid)) {
        if (parsed.pub_key_algo != .rsaEncryption) return error.OcspBadSignature;
        const pk = rsa.PublicKey.fromDer(pub_key) catch return error.OcspBadSignature;
        const signature = rsa.PKCS1v1_5(crypto.hash.sha2.Sha256).Signature{ .bytes = sig };
        signature.verify(tbs, pk) catch return error.OcspBadSignature;
        return;
    }
    if (std.mem.eql(u8, sig_oid, &sha384_rsa_oid)) {
        if (parsed.pub_key_algo != .rsaEncryption) return error.OcspBadSignature;
        const pk = rsa.PublicKey.fromDer(pub_key) catch return error.OcspBadSignature;
        const signature = rsa.PKCS1v1_5(crypto.hash.sha2.Sha384).Signature{ .bytes = sig };
        signature.verify(tbs, pk) catch return error.OcspBadSignature;
        return;
    }
    if (std.mem.eql(u8, sig_oid, &sha512_rsa_oid)) {
        if (parsed.pub_key_algo != .rsaEncryption) return error.OcspBadSignature;
        const pk = rsa.PublicKey.fromDer(pub_key) catch return error.OcspBadSignature;
        const signature = rsa.PKCS1v1_5(crypto.hash.sha2.Sha512).Signature{ .bytes = sig };
        signature.verify(tbs, pk) catch return error.OcspBadSignature;
        return;
    }

    if (std.mem.eql(u8, sig_oid, &ecdsa_sha256_oid)) {
        if (parsed.pub_key_algo != .X9_62_id_ecPublicKey) return error.OcspBadSignature;
        if (parsed.pub_key_algo.X9_62_id_ecPublicKey != .X9_62_prime256v1) return error.OcspBadSignature;
        const key = ecdsa_p256.EcdsaP256Sha256.PublicKey.fromSec1(pub_key) catch return error.OcspBadSignature;
        const signature = ecdsa_p256.signatureFromDerTls(sig) catch return error.OcspBadSignature;
        var digest: [crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
        crypto.hash.sha2.Sha256.hash(tbs, &digest, .{});
        ecdsa_p256.verifyPrehashed(signature, digest, key, null, null) catch return error.OcspBadSignature;
        return;
    }

    if (std.mem.eql(u8, sig_oid, &ecdsa_sha384_oid)) {
        if (parsed.pub_key_algo != .X9_62_id_ecPublicKey) return error.OcspBadSignature;
        if (parsed.pub_key_algo.X9_62_id_ecPublicKey != .secp384r1) return error.OcspBadSignature;
        const EcdsaP384 = crypto.sign.ecdsa.EcdsaP384Sha384;
        const key = EcdsaP384.PublicKey.fromSec1(pub_key) catch return error.OcspBadSignature;
        const signature = EcdsaP384.Signature.fromDer(sig) catch return error.OcspBadSignature;
        var digest: [crypto.hash.sha2.Sha384.digest_length]u8 = undefined;
        crypto.hash.sha2.Sha384.hash(tbs, &digest, .{});
        signature.verifyPrehashed(digest, key) catch return error.OcspBadSignature;
        return;
    }

    if (std.mem.eql(u8, sig_oid, &ed25519_oid)) {
        if (parsed.pub_key_algo != .curveEd25519) return error.OcspBadSignature;
        const Eddsa = crypto.sign.Ed25519;
        if (pub_key.len != Eddsa.PublicKey.encoded_length) return error.OcspBadSignature;
        if (sig.len != Eddsa.Signature.encoded_length) return error.OcspBadSignature;
        const key = Eddsa.PublicKey.fromBytes(pub_key[0..Eddsa.PublicKey.encoded_length].*) catch return error.OcspBadSignature;
        const signature = Eddsa.Signature.fromBytes(sig[0..Eddsa.Signature.encoded_length].*);
        signature.verify(tbs, key) catch return error.OcspBadSignature;
        return;
    }

    return error.OcspBadSignature;
}

fn validateCertId(d: *DerDecoder, leaf_der: []const u8) StapleError!void {
    // RFC 6960 §4.1.1:
    // CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }
    const seq = d.sequence() orelse return error.OcspMalformed;
    const seq_end = d.pos + seq.len;
    const hash_oid = parseAlgorithmIdentifier(d) orelse return error.OcspMalformed;
    const issuer_name_hash = d.octetString() orelse return error.OcspMalformed;
    _ = d.octetString() orelse return error.OcspMalformed; // issuerKeyHash
    const serial = d.integer() orelse return error.OcspMalformed;
    if (d.pos != seq_end) return error.OcspMalformed;

    const leaf: Certificate = .{ .buffer = leaf_der, .index = 0 };
    const leaf_parsed = leaf.parse() catch return error.OcspMalformed;
    const issuer_der = leaf_parsed.issuer();

    if (std.mem.eql(u8, hash_oid, &sha1_hash_oid)) {
        if (issuer_name_hash.len != 20) return error.OcspMalformed;
        var expected: [20]u8 = undefined;
        crypto.hash.Sha1.hash(issuer_der, &expected, .{});
        if (!std.mem.eql(u8, &expected, issuer_name_hash)) return error.OcspCertMismatch;
    } else if (std.mem.eql(u8, hash_oid, &sha256_hash_oid)) {
        if (issuer_name_hash.len != 32) return error.OcspMalformed;
        var expected: [32]u8 = undefined;
        crypto.hash.sha2.Sha256.hash(issuer_der, &expected, .{});
        if (!std.mem.eql(u8, &expected, issuer_name_hash)) return error.OcspCertMismatch;
    } else {
        return error.OcspMalformed;
    }

    const leaf_serial = leafSerialNumber(leaf_der) orelse return error.OcspMalformed;
    const norm_leaf = if (leaf_serial.len > 1 and leaf_serial[0] == 0) leaf_serial[1..] else leaf_serial;
    const norm_ocsp = if (serial.len > 1 and serial[0] == 0) serial[1..] else serial;
    if (!std.mem.eql(u8, norm_leaf, norm_ocsp)) return error.OcspCertMismatch;
}

fn leafSerialNumber(leaf_der: []const u8) ?[]const u8 {
    var d = DerDecoder.init(leaf_der);
    _ = d.sequence() orelse return null; // Certificate
    _ = d.sequence() orelse return null; // TBSCertificate
    if (d.remaining() > 0 and d.peekTag() == 0xa0) {
        _ = d.skipObject() orelse return null; // [0] EXPLICIT Version
    }
    return d.integer(); // serialNumber
}

const DerDecoder = struct {
    buf: []const u8,
    pos: usize = 0,

    fn init(buf: []const u8) DerDecoder {
        return .{ .buf = buf };
    }

    fn remaining(self: DerDecoder) usize {
        return self.buf.len - self.pos;
    }

    fn peekTag(self: DerDecoder) u8 {
        return self.buf[self.pos];
    }

    fn byte(self: *DerDecoder) ?u8 {
        if (self.pos >= self.buf.len) return null;
        const b = self.buf[self.pos];
        self.pos += 1;
        return b;
    }

    fn slice(self: *DerDecoder, len: usize) ?[]const u8 {
        if (self.pos + len > self.buf.len) return null;
        const s = self.buf[self.pos .. self.pos + len];
        self.pos += len;
        return s;
    }

    fn decodeLength(self: *DerDecoder) ?usize {
        const b = self.byte() orelse return null;
        if (b < 0x80) return b;
        const nbytes = b & 0x7f;
        if (nbytes == 0 or nbytes > 4) return null;
        var len: usize = 0;
        var i: usize = 0;
        while (i < nbytes) : (i += 1) {
            const x = self.byte() orelse return null;
            len = (len << 8) | x;
        }
        return len;
    }

    fn sequence(self: *DerDecoder) ?struct { len: usize } {
        if (self.byte() != 0x30) return null;
        const len = self.decodeLength() orelse return null;
        if (self.pos + len > self.buf.len) return null;
        return .{ .len = len };
    }

    fn integer(self: *DerDecoder) ?[]const u8 {
        if (self.byte() != 0x02) return null;
        const len = self.decodeLength() orelse return null;
        return self.slice(len);
    }

    fn octetString(self: *DerDecoder) ?[]const u8 {
        if (self.byte() != 0x04) return null;
        const len = self.decodeLength() orelse return null;
        return self.slice(len);
    }

    fn enumerated(self: *DerDecoder) ?u8 {
        if (self.byte() != 0x0a) return null;
        const len = self.byte() orelse return null;
        if (len != 1) return null;
        return self.byte();
    }

    fn generalizedTime(self: *DerDecoder) ?i64 {
        if (self.byte() != 0x18) return null;
        const len = self.byte() orelse return null;
        const s = self.slice(len) orelse return null;
        return parseGeneralizedTime(s);
    }

    fn skipObject(self: *DerDecoder) ?void {
        _ = self.byte() orelse return null;
        const len = self.decodeLength() orelse return null;
        _ = self.slice(len) orelse return null;
        return {};
    }

    fn skipTo(self: *DerDecoder, end: usize) ?void {
        if (end > self.buf.len) return null;
        self.pos = end;
        return {};
    }
};

fn parseGeneralizedTime(s: []const u8) ?i64 {
    if (s.len < 14) return null;
    const digits = if (s[s.len - 1] == 'Z') s[0 .. s.len - 1] else s;
    if (digits.len < 14) return null;
    const year = std.fmt.parseInt(u16, digits[0..4], 10) catch return null;
    const month = std.fmt.parseInt(u8, digits[4..6], 10) catch return null;
    const day = std.fmt.parseInt(u8, digits[6..8], 10) catch return null;
    const hour = std.fmt.parseInt(u8, digits[8..10], 10) catch return null;
    const min = std.fmt.parseInt(u8, digits[10..12], 10) catch return null;
    const sec = std.fmt.parseInt(u8, digits[12..14], 10) catch return null;
    if (year < 1970 or month < 1 or month > 12 or day < 1 or day > 31) return null;
    if (hour > 23 or min > 59 or sec > 60) return null;
    const day_sec = @as(i64, hour) * 3600 + @as(i64, min) * 60 + sec;
    return generalizedTimeToEpochSec(year, month, day) + day_sec;
}

fn generalizedTimeToEpochSec(year: u16, month: u8, day: u8) i64 {
    const s = 82;
    const K = 719468 + 146097 * s;
    const L = 400 * s;
    const Y_G: u32 = year;
    const M_G: u32 = month;
    const D_G: u32 = day;
    const J: u32 = if (M_G <= 2) 1 else 0;
    const Y: u32 = Y_G + L - J;
    const M: u32 = if (J != 0) M_G + 12 else M_G;
    const D: u32 = D_G - 1;
    const C: u32 = Y / 100;
    const y_star: u32 = 1461 * Y / 4 - C + C / 4;
    const m_star: u32 = (979 * M - 2919) / 32;
    const N: u32 = y_star + m_star + D;
    const days: i32 = @intCast(N - K);
    return @as(i64, days) * std.time.epoch.secs_per_day;
}

test "validateStaple rejects unsuccessful response status" {
    const staple = [_]u8{ 0x30, 0x03, 0x0a, 0x01, 0x01 };
    const leaf = [_]u8{ 0x30, 0x00 };
    try std.testing.expectError(error.OcspUnsuccessful, validateStaple(&staple, &leaf, .{}));
}

test "verifyOcspSignature accepts ECDSA-P256 SHA256 over TBS" {
    const common = @import("handshake_common.zig");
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
    var pair = try common.CertKeyPair.fromPem(std.testing.allocator, cert_pem, key_pem);
    defer pair.deinit(std.testing.allocator);
    const kp = pair.ecdsa_key_pair.?.ecdsa_secp256r1_sha256;
    const tbs = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x00 };
    var digest: [crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    crypto.hash.sha2.Sha256.hash(&tbs, &digest, .{});
    const sig = try ecdsa_p256.signPrehashed(kp, digest, null, null);
    var sig_buf: [ecdsa_p256.EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
    const sig_der = ecdsa_p256.signatureToDerTls(sig, &sig_buf);
    try verifyOcspSignature(&tbs, &ecdsa_sha256_oid, sig_der, pair.bundle.bytes.items);
}

test "parseTls13StatusRequestExtension extracts staple" {
    var ext: [16]u8 = undefined;
    @memset(&ext, 0);
    std.mem.writeInt(u16, ext[0..2], 5, .big); // status_request
    std.mem.writeInt(u16, ext[2..4], 8, .big); // body len
    ext[4] = 0x30;
    ext[5] = 0x06;
    const got = parseTls13StatusRequestExtension(ext[0..12]).?;
    try std.testing.expectEqual(@as(usize, 8), got.len);
    try std.testing.expectEqual(@as(u8, 0x30), got[0]);
}

test "verifyOcspSignature accepts ECDSA-P384 SHA384 and Ed25519 over TBS" {
    const common = @import("handshake_common.zig");
    const tbs = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x00 };

    // P-384 OCSP responder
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
    var p384_pair = try common.CertKeyPair.fromPem(std.testing.allocator, p384_cert_pem, p384_key_pem);
    defer p384_pair.deinit(std.testing.allocator);
    const p384_kp = p384_pair.ecdsa_key_pair.?.ecdsa_secp384r1_sha384;
    var p384_digest: [crypto.hash.sha2.Sha384.digest_length]u8 = undefined;
    crypto.hash.sha2.Sha384.hash(&tbs, &p384_digest, .{});
    const p384_sig = try p384_kp.signPrehashed(p384_digest, null);
    var p384_sig_buf: [crypto.sign.ecdsa.EcdsaP384Sha384.Signature.der_encoded_length_max]u8 = undefined;
    const p384_sig_der = p384_sig.toDer(&p384_sig_buf);
    try verifyOcspSignature(&tbs, &ecdsa_sha384_oid, p384_sig_der, p384_pair.bundle.bytes.items);

    // Ed25519 OCSP responder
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
    var ed_pair = try common.CertKeyPair.fromPem(std.testing.allocator, ed_cert_pem, ed_key_pem);
    defer ed_pair.deinit(std.testing.allocator);
    const ed_kp = ed_pair.ed25519_key_pair.?;
    const ed_sig = try ed_kp.sign(&tbs, null);
    const ed_sig_bytes = ed_sig.toBytes();
    try verifyOcspSignature(&tbs, &ed25519_oid, &ed_sig_bytes, ed_pair.bundle.bytes.items);
}

test "validateCertId matches RFC 6960 issuerNameHash and leaf serial and rejects bad times" {
    const common = @import("handshake_common.zig");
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
    var pair = try common.CertKeyPair.fromPem(std.testing.allocator, p384_cert_pem, p384_key_pem);
    defer pair.deinit(std.testing.allocator);
    const leaf_der = pair.bundle.bytes.items;
    const leaf: Certificate = .{ .buffer = leaf_der, .index = 0 };
    const parsed = try leaf.parse();
    const serial = leafSerialNumber(leaf_der).?;

    // Build an RFC 6960 CertID with SHA-256(leaf.issuer()) and matching serial.
    var issuer_hash: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash(parsed.issuer(), &issuer_hash, .{});
    const fake_key_hash: [32]u8 = @splat(0xAA);

    var body: [256]u8 = undefined;
    var pos: usize = 0;
    // AlgorithmIdentifier SEQUENCE { OID sha256, NULL }
    const alg_der = [_]u8{ 0x30, 0x0d, 0x06, 0x09 } ++ sha256_hash_oid ++ [_]u8{ 0x05, 0x00 };
    @memcpy(body[pos..][0..alg_der.len], &alg_der);
    pos += alg_der.len;
    body[pos] = 0x04;
    body[pos + 1] = 32;
    @memcpy(body[pos + 2 ..][0..32], &issuer_hash);
    pos += 34;
    body[pos] = 0x04;
    body[pos + 1] = 32;
    @memcpy(body[pos + 2 ..][0..32], &fake_key_hash);
    pos += 34;
    body[pos] = 0x02;
    body[pos + 1] = @intCast(serial.len);
    @memcpy(body[pos + 2 ..][0..serial.len], serial);
    pos += 2 + serial.len;

    var cert_id: [260]u8 = undefined;
    cert_id[0] = 0x30;
    cert_id[1] = @intCast(pos);
    @memcpy(cert_id[2..][0..pos], body[0..pos]);

    var d = DerDecoder.init(cert_id[0 .. 2 + pos]);
    try validateCertId(&d, leaf_der);

    // Tampered serial must return OcspCertMismatch.
    cert_id[2 + pos - 1] ^= 0x01;
    var d_bad = DerDecoder.init(cert_id[0 .. 2 + pos]);
    try std.testing.expectError(error.OcspCertMismatch, validateCertId(&d_bad, leaf_der));

    // Malformed GeneralizedTime with month=00 must return null (not underflow panic).
    try std.testing.expect(parseGeneralizedTime("20260001000000Z") == null);
    try std.testing.expect(parseGeneralizedTime("19600101000000Z") == null);
    try std.testing.expect(parseGeneralizedTime("20261206090000Z") != null);
}
