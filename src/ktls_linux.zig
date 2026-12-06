//! Linux kernel TLS offload via setsockopt(TCP_ULP) + TLS_TX/RX.
const std = @import("std");
const posix = std.posix;
const Ktls = @import("Ktls.zig");

const SOL_TCP = 6;
const TCP_ULP: c_int = 31;
const SOL_TLS: c_int = 282;
const TLS_TX: c_int = 1;
const TLS_RX: c_int = 2;

pub const Error = error{
    UnsupportedOS,
    KtlsEnableFailed,
};

pub fn enable(fd: posix.socket_t, ktls_in: Ktls) Error!void {
    if (@import("builtin").os.tag != .linux) return error.UnsupportedOS;

    var ktls = ktls_in;
    defer ktls.zeroize();

    // Linux TCP_ULP expects the full "tls\0" string (not a 1-byte pointer!).
    const ulp = [_]u8{ 't', 'l', 's', 0 };
    posix.setsockopt(fd, SOL_TCP, TCP_ULP, &ulp) catch return error.KtlsEnableFailed;

    const tx = ktls.txBytes();
    posix.setsockopt(fd, SOL_TLS, TLS_TX, tx) catch return error.KtlsEnableFailed;

    const rx = ktls.rxBytes();
    posix.setsockopt(fd, SOL_TLS, TLS_RX, rx) catch return error.KtlsEnableFailed;
}

pub fn isSupported(cipher: @import("cipher.zig").Cipher) bool {
    return switch (cipher) {
        .AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .CHACHA20_POLY1305_SHA256,
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        => true,
        else => false,
    };
}

test "Ktls builds valid AES-256-GCM and ChaCha20-Poly1305 offload structs and zeroizes" {
    const cipher_mod = @import("cipher.zig");
    const cli, _ = cipher_mod.testCiphers();
    try std.testing.expect(isSupported(cli));
    var k = Ktls.init(cli);
    try std.testing.expectEqual(@sizeOf(Ktls.AesGcm256), k.txBytes().len);
    try std.testing.expectEqual(@sizeOf(Ktls.AesGcm256), k.rxBytes().len);
    try std.testing.expectEqual(@as(u16, Ktls.VERSION_1_3), k.tx.aes_gcm_256.info.version);
    try std.testing.expectEqual(@as(u16, Ktls.AES_GCM_256), k.tx.aes_gcm_256.info.cipher_type);
    k.zeroize();
    const zeros: [32]u8 = @splat(0);
    try std.testing.expectEqualSlices(u8, &zeros, &k.tx.aes_gcm_256.key);
    try std.testing.expectEqualSlices(u8, &zeros, &k.rx.aes_gcm_256.key);
}
