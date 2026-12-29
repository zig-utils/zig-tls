# zig-tls

Pure Zig TLS 1.2/1.3 implementation for SMTP and other protocols.

## Features

- TLS 1.3 and TLS 1.2 client and server support (with RFC 8446 §4.1.3 downgrade protection)
- Hybrid post-quantum key exchange: `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` (CNSA 2.0 presets)
- Zig implementation with optional platform AES-GCM assembly (AArch64/x86_64)
- Non-blocking I/O
- STARTTLS support for protocol upgrades
- Certificate and private key management (ECDSA P-256/P-384, Ed25519, RSA PKCS#8 & PKCS#1)
- AES-256-GCM session tickets with key-ring rotation, PSK resumption, and opt-in 0-RTT early data
- Sessions without sockets, TLS 1.0 to 1.3, for event loops (`tls.session`)
- OCSP stapling (RSA SHA-256/384/512, ECDSA P-256/P-384, Ed25519)

## Installation

Add to your `build.zig.zon`:

```zig
.dependencies = .{
    .tls = .{
        .path = "../zig-tls",
    },
},
```

Add to your `build.zig`:

```zig
const tls = b.dependency("tls", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("tls", tls.module("tls"));
```

## Usage

### Server Example

```zig
const tls = @import("tls");

// Load certificate and key
var cert_key = try tls.config.CertKeyPair.fromFilePathAbsolute(
    allocator,
    io,
    "/path/to/cert.pem",
    "/path/to/key.pem",
);
defer cert_key.deinit(allocator);

// Create TLS connection from stream
const tls_conn = try tls.serverFromStream(stream, .{
    .auth = &cert_key,
});

// Read/write through TLS
const n = try tls_conn.read(buffer);
try tls_conn.write(data);
```

### Sessions without sockets

`tls.session` is for an event loop that owns its sockets. A session takes what came in and
keeps what is to go out, so nothing in it blocks. It also checks certificates against a store,
resumes sessions, and says what went wrong in the words of OpenSSL.

```zig
const Session = tls.session.Session;

const session = try Session.create(allocator, .server, context, .{});
defer session.destroy();
session.start();

session.feed(bytes_from_the_socket);
if (session.connected()) try session.write("hello");

const out = session.out.slice(); // send these, then:
session.out.consume(allocator, sent);
const in = session.plain.slice(); // what the peer wrote; `consume` it as well
if (session.failure) |failure| std.log.warn("{f}", .{failure});
```

### Client Example

```zig
const tls = @import("tls");

// Load the system trust store (or use tls.config.cert.fromFilePathAbsolute
// to pin a specific root CA bundle).
var roots = try tls.config.cert.fromSystem(allocator);
defer roots.deinit(allocator);

// `stream` is any connected stream (e.g. std.net.Stream) over TCP.
var conn = try tls.clientFromStream(stream, .{
    .host = "example.com", // verified against the server certificate (SNI + hostname)
    .root_ca = roots,
});

try conn.write("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
var buffer: [4096]u8 = undefined;
const n = try conn.read(&buffer);
_ = n;
```

> Certificate chain and hostname verification are on by default. Setting
> `insecure_skip_verify = true` disables them and must only be used for testing.

### Non-blocking handshake (servers, SMTP STARTTLS, etc.)

```zig
var client = tls.nonblock.Client.init(.{
    .host = "mail.example.com",
    .root_ca = roots,
});
defer client.deinit(); // frees optional P-256 verify table from table_allocator

var send_buf: [tls.output_buffer_len]u8 = undefined;
var recv_buf: [tls.input_buffer_len]u8 = undefined;
var recv_len: usize = 0;

while (!client.done()) {
    const step = try client.run(recv_buf[0..recv_len], &send_buf);
    recv_len -= step.recv_pos;
    // write step.send to the socket; read more ciphertext into recv_buf
    recv_len += try stream.read(recv_buf[recv_len..]);
}
const app_cipher = client.cipher().?;
var conn = tls.nonblock.Connection.init(app_cipher);
```

Reuse `client.reset()` between connections to the same host to keep cached
certificate state (trusted leaf skip-parse, hostname, P-256 verify tables).

### Production defaults

| Setting | Default | Notes |
|---------|---------|-------|
| Cipher suites | `cipher_suites.secure` | TLS 1.3 + TLS 1.2 AEAD (GCM/ChaCha); no CBC |
| Hostname verify | on | Set `insecure_skip_verify = true` only in tests |
| 0-RTT early data | off | `Server.max_early_data_size = 0` |
| TLS versions | 1.2–1.3 | Enforced via `min_version` / `max_version` with RFC 8446 downgrade protection |
| Post-quantum KEX | opt-in (`enable_post_quantum = true` / `named_groups.post_quantum`) | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` + `named_groups.cnsa2` / `cipher_suites.cnsa2` |
| OCSP stapling | server + client | `Server.ocsp_response` (DER); client `request_ocsp = true` validates staple (incl. P-384 & Ed25519) |

For legacy TLS 1.2 CBC clients, pass `cipher_suites = tls.config.cipher_suites.tls12`
(or `.all`) explicitly on both client and server.

See [docs/POST_QUANTUM_MIGRATION.md](docs/POST_QUANTUM_MIGRATION.md) for migrating
from RSA/classical TLS to P-384 + hybrid ML-KEM / CNSA 2.0, and read
[SECURITY.md](SECURITY.md) and [docs/AUDIT_PREP.md](docs/AUDIT_PREP.md) before
deploying to production.

## Benchmarks

```bash
zig build bench -Doptimize=ReleaseFast -Dcpu=native
./bench/compare.sh
```

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Community

For help, discussion about best practices, or any other conversation that would benefit from being searchable:

[Discussions on GitHub](https://github.com/zig-utils/zig-tls/discussions)

For casual chit-chat with others using this package:

[Join the zig-utils Discord Server](https://discord.gg/f7wBym6JF2)

## License

MIT - Based on <https://github.com/ianic/tls.zig>

Record-layer AES-GCM and P-256 field arithmetic assembly is derived from [BoringSSL](https://github.com/google/boringssl) (Apache 2.0); see `src/crypto/*/NOTICE`.
