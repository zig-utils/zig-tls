//! Connections without sockets: a client and a server for TLS 1.0 to 1.3 that
//! an event loop can drive, with contexts, verification of certificates and
//! failures as OpenSSL's API has them.
pub const Session = @import("session/session.zig").Session;
pub const Options = @import("session/session.zig").Options;
pub const Context = @import("session/context.zig").Context;
pub const context = @import("session/context.zig");
pub const Saved = @import("session/saved.zig").Saved;
pub const Failure = @import("session/ossl.zig").Failure;
pub const suites = @import("session/suites.zig");
pub const verify = @import("session/verify.zig");
pub const x509 = @import("session/x509.zig");
/// What a certificate says, for showing it.
pub const describe = @import("session/describe.zig").describe;
pub const keys = @import("session/keys.zig");
pub const pem = @import("session/pem.zig");
pub const der = @import("session/der.zig");
pub const kx = @import("session/kx.zig");

test {
    _ = @import("session/der.zig");
    _ = @import("session/mont.zig");
    _ = @import("session/p521.zig");
    _ = @import("session/rsa.zig");
    _ = @import("session/ossl.zig");
    _ = @import("session/x509.zig");
    _ = @import("session/verify.zig");
    _ = @import("session/describe.zig");
    _ = @import("session/keys.zig");
    _ = @import("session/keys_test.zig");
    _ = @import("session/suites.zig");
    _ = @import("session/kdf.zig");
    _ = @import("session/protection.zig");
    _ = @import("session/kx.zig");
    _ = @import("session/saved.zig");
    _ = @import("session/session_test.zig");
}
