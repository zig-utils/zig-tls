//! Failures with the numbers and the names BoringSSL gives them, which is what
//! JavaScript code matches on.
const std = @import("std");

const Row = struct { []const u8, u8, u16 };

/// Error, library and reason number. The reason's name is the error's own.
const rows = [_]Row{
    .{ "NO_START_LINE", 9, 110 },
    .{ "BAD_BASE64_DECODE", 9, 100 },
    .{ "BAD_END_LINE", 9, 102 },
    .{ "UNSUPPORTED_ENCRYPTION", 9, 114 },
    .{ "NOT_DEK_INFO", 9, 107 },
    .{ "ASN1_DECODE_ERROR", 12, 109 },
    .{ "EVP_DECODE_ERROR", 6, 102 },
    .{ "UNSUPPORTED_ALGORITHM", 6, 128 },
    .{ "BAD_DECRYPT", 30, 101 },
    .{ "KEY_TYPE_MISMATCH", 11, 115 },
    .{ "KEY_VALUES_MISMATCH", 11, 116 },
    .{ "PKCS8_UNKNOWN_ALGORITHM", 19, 119 },
    .{ "NO_CIPHER_MATCH", 16, 177 },
    .{ "INVALID_COMMAND", 16, 158 },
    .{ "INVALID_SIGNATURE_ALGORITHM", 16, 295 },
    .{ "APP_DATA_IN_HANDSHAKE", 16, 100 },
    .{ "BAD_ALERT", 16, 102 },
    .{ "BAD_CHANGE_CIPHER_SPEC", 16, 103 },
    .{ "BAD_ECPOINT", 16, 108 },
    .{ "BAD_HELLO_REQUEST", 16, 110 },
    .{ "BAD_PACKET_LENGTH", 16, 112 },
    .{ "BAD_SIGNATURE", 16, 114 },
    .{ "CERTIFICATE_VERIFY_FAILED", 16, 125 },
    .{ "CLIENTHELLO_TLSEXT", 16, 132 },
    .{ "CONNECTION_REJECTED", 16, 133 },
    .{ "DECODE_ERROR", 16, 137 },
    .{ "DECRYPTION_FAILED_OR_BAD_RECORD_MAC", 16, 139 },
    .{ "DIGEST_CHECK_FAILED", 16, 142 },
    .{ "ENCRYPTED_LENGTH_TOO_LONG", 16, 146 },
    .{ "ERROR_PARSING_EXTENSION", 16, 149 },
    .{ "EXCESSIVE_MESSAGE_SIZE", 16, 150 },
    .{ "HTTPS_PROXY_REQUEST", 16, 155 },
    .{ "HTTP_REQUEST", 16, 156 },
    .{ "INAPPROPRIATE_FALLBACK", 16, 157 },
    .{ "INVALID_MESSAGE", 16, 159 },
    .{ "NO_CERTIFICATE_SET", 16, 174 },
    .{ "NO_RENEGOTIATION", 16, 182 },
    .{ "NO_SHARED_CIPHER", 16, 184 },
    .{ "OLD_SESSION_CIPHER_NOT_RETURNED", 16, 187 },
    .{ "OLD_SESSION_VERSION_NOT_RETURNED", 16, 188 },
    .{ "PARSE_TLSEXT", 16, 190 },
    .{ "PEER_DID_NOT_RETURN_A_CERTIFICATE", 16, 192 },
    .{ "RENEGOTIATION_MISMATCH", 16, 202 },
    .{ "RESUMED_EMS_SESSION_WITHOUT_EMS_EXTENSION", 16, 204 },
    .{ "TOO_MANY_EMPTY_FRAGMENTS", 16, 219 },
    .{ "TOO_MANY_WARNING_ALERTS", 16, 220 },
    .{ "UNEXPECTED_EXTENSION", 16, 222 },
    .{ "UNEXPECTED_MESSAGE", 16, 223 },
    .{ "UNEXPECTED_RECORD", 16, 225 },
    .{ "UNKNOWN_ALERT_TYPE", 16, 227 },
    .{ "UNKNOWN_CIPHER_RETURNED", 16, 229 },
    .{ "UNKNOWN_CERTIFICATE_TYPE", 16, 228 },
    .{ "UNSUPPORTED_COMPRESSION_ALGORITHM", 16, 238 },
    .{ "UNSUPPORTED_ELLIPTIC_CURVE", 16, 239 },
    .{ "UNSUPPORTED_PROTOCOL", 16, 240 },
    .{ "WRONG_CERTIFICATE_TYPE", 16, 241 },
    .{ "WRONG_CIPHER_RETURNED", 16, 242 },
    .{ "WRONG_CURVE", 16, 243 },
    .{ "WRONG_SIGNATURE_TYPE", 16, 245 },
    .{ "WRONG_VERSION_NUMBER", 16, 247 },
    .{ "INVALID_OUTER_RECORD_TYPE", 16, 251 },
    .{ "NO_COMMON_SIGNATURE_ALGORITHMS", 16, 253 },
    .{ "EXCESS_HANDSHAKE_DATA", 16, 255 },
    .{ "INVALID_COMPRESSION_LIST", 16, 256 },
    .{ "DUPLICATE_EXTENSION", 16, 257 },
    .{ "MISSING_KEY_SHARE", 16, 258 },
    .{ "INVALID_ALPN_PROTOCOL", 16, 259 },
    .{ "TOO_MANY_KEY_UPDATES", 16, 260 },
    .{ "DUPLICATE_KEY_SHARE", 16, 264 },
    .{ "NO_SHARED_GROUP", 16, 266 },
    .{ "PRE_SHARED_KEY_MUST_BE_LAST", 16, 267 },
    .{ "TOO_MUCH_SKIPPED_EARLY_DATA", 16, 270 },
    .{ "PSK_IDENTITY_BINDER_COUNT_MISMATCH", 16, 271 },
    .{ "CANNOT_PARSE_LEAF_CERT", 16, 272 },
    .{ "NO_SUPPORTED_VERSIONS_ENABLED", 16, 280 },
    .{ "EMPTY_HELLO_RETRY_REQUEST", 16, 282 },
    .{ "SERVER_ECHOED_INVALID_SESSION_ID", 16, 286 },
    .{ "PRIVATE_KEY_OPERATION_FAILED", 16, 287 },
    .{ "SECOND_SERVERHELLO_VERSION_MISMATCH", 16, 288 },
    .{ "TLS13_DOWNGRADE", 16, 297 },
    .{ "KEY_USAGE_BIT_INCORRECT", 16, 302 },
    .{ "INCONSISTENT_CLIENT_HELLO", 16, 303 },
    .{ "NO_APPLICATION_PROTOCOL", 16, 307 },
    .{ "NO_SUPPORTED_PSK_MODE", 16, 332 },
    .{ "BAD_RSA_ENCRYPT", 16, 113 },
    .{ "DECRYPTION_FAILED", 16, 138 },
    .{ "MISSING_EXTENSION", 16, 164 },
    .{ "NO_CIPHERS_AVAILABLE", 16, 175 },
    .{ "OLD_SESSION_PRF_HASH_MISMATCH", 16, 268 },
    .{ "PSK_IDENTITY_NOT_FOUND", 16, 195 },
    .{ "RESUMED_NON_EMS_SESSION_WITH_EMS_EXTENSION", 16, 205 },
};

/// Alerts of the peer, by number.
const alerts = [_]struct { u8, []const u8 }{
    .{ 0, "SSLV3_ALERT_CLOSE_NOTIFY" },
    .{ 10, "SSLV3_ALERT_UNEXPECTED_MESSAGE" },
    .{ 20, "SSLV3_ALERT_BAD_RECORD_MAC" },
    .{ 21, "TLSV1_ALERT_DECRYPTION_FAILED" },
    .{ 22, "TLSV1_ALERT_RECORD_OVERFLOW" },
    .{ 30, "SSLV3_ALERT_DECOMPRESSION_FAILURE" },
    .{ 40, "SSLV3_ALERT_HANDSHAKE_FAILURE" },
    .{ 41, "SSLV3_ALERT_NO_CERTIFICATE" },
    .{ 42, "SSLV3_ALERT_BAD_CERTIFICATE" },
    .{ 43, "SSLV3_ALERT_UNSUPPORTED_CERTIFICATE" },
    .{ 44, "SSLV3_ALERT_CERTIFICATE_REVOKED" },
    .{ 45, "SSLV3_ALERT_CERTIFICATE_EXPIRED" },
    .{ 46, "SSLV3_ALERT_CERTIFICATE_UNKNOWN" },
    .{ 47, "SSLV3_ALERT_ILLEGAL_PARAMETER" },
    .{ 48, "TLSV1_ALERT_UNKNOWN_CA" },
    .{ 49, "TLSV1_ALERT_ACCESS_DENIED" },
    .{ 50, "TLSV1_ALERT_DECODE_ERROR" },
    .{ 51, "TLSV1_ALERT_DECRYPT_ERROR" },
    .{ 60, "TLSV1_ALERT_EXPORT_RESTRICTION" },
    .{ 70, "TLSV1_ALERT_PROTOCOL_VERSION" },
    .{ 71, "TLSV1_ALERT_INSUFFICIENT_SECURITY" },
    .{ 80, "TLSV1_ALERT_INTERNAL_ERROR" },
    .{ 86, "TLSV1_ALERT_INAPPROPRIATE_FALLBACK" },
    .{ 90, "TLSV1_ALERT_USER_CANCELLED" },
    .{ 100, "TLSV1_ALERT_NO_RENEGOTIATION" },
    .{ 110, "TLSV1_ALERT_UNSUPPORTED_EXTENSION" },
    .{ 111, "TLSV1_ALERT_CERTIFICATE_UNOBTAINABLE" },
    .{ 112, "TLSV1_ALERT_UNRECOGNIZED_NAME" },
    .{ 113, "TLSV1_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE" },
    .{ 114, "TLSV1_ALERT_BAD_CERTIFICATE_HASH_VALUE" },
    .{ 115, "TLSV1_ALERT_UNKNOWN_PSK_IDENTITY" },
    .{ 116, "TLSV1_ALERT_CERTIFICATE_REQUIRED" },
    .{ 120, "TLSV1_ALERT_NO_APPLICATION_PROTOCOL" },
    .{ 121, "TLSV1_ALERT_ECH_REQUIRED" },
};

pub const Failure = struct {
    /// As `ERR_get_error` packs it.
    code: u32,
    reason: []const u8,

    pub fn of(err: anyerror) Failure {
        const name = @errorName(err);
        for (rows) |row| if (std.mem.eql(u8, row[0], name)) {
            const reason = if (std.mem.startsWith(u8, name, "ASN1_") or std.mem.startsWith(u8, name, "EVP_"))
                name[std.mem.indexOfScalar(u8, name, '_').? + 1 ..]
            else if (std.mem.startsWith(u8, name, "PKCS8_")) name[6..] else name;
            return .{ .code = @as(u32, row[1]) << 24 | row[2], .reason = reason };
        };
        // ERR_R_INTERNAL_ERROR
        return .{ .code = 16 << 24 | 68, .reason = "INTERNAL_ERROR" };
    }

    pub fn alert(number: u8) Failure {
        const reason = for (alerts) |a| {
            if (a[0] == number) break a[1];
        } else "UNKNOWN_ALERT_TYPE";
        return .{ .code = 16 << 24 | (1000 + @as(u32, number)), .reason = reason };
    }

    fn library(f: Failure) []const u8 {
        return switch (f.code >> 24) {
            6 => "public key routines",
            9 => "PEM routines",
            11 => "X.509 certificate routines",
            12 => "ASN.1 encoding routines",
            19 => "PKCS8 routines",
            30 => "Cipher functions",
            else => "SSL routines",
        };
    }

    /// `error:100000f7:SSL routines:OPENSSL_internal:WRONG_VERSION_NUMBER`
    pub fn format(f: Failure, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("error:{x:0>8}:{s}:OPENSSL_internal:{s}", .{ f.code, f.library(), f.reason });
    }
};

test Failure {
    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings(
        "error:100000f7:SSL routines:OPENSSL_internal:WRONG_VERSION_NUMBER",
        try std.fmt.bufPrint(&buf, "{f}", .{Failure.of(error.WRONG_VERSION_NUMBER)}),
    );
    try std.testing.expectEqualStrings(
        "error:0c00006d:ASN.1 encoding routines:OPENSSL_internal:DECODE_ERROR",
        try std.fmt.bufPrint(&buf, "{f}", .{Failure.of(error.ASN1_DECODE_ERROR)}),
    );
    try std.testing.expectEqualStrings(
        "error:10000418:SSL routines:OPENSSL_internal:TLSV1_ALERT_UNKNOWN_CA",
        try std.fmt.bufPrint(&buf, "{f}", .{Failure.alert(48)}),
    );
}
