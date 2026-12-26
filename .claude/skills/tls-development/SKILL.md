---
name: tls-development
description: Develop pure-Zig TLS 1.3 and 1.2 in zig-tls — client/server handshakes, non-blocking I/O, STARTTLS, record layer, AEAD/P-256/RSA/PQ crypto, Linux kTLS, X.509/OCSP verification, ALPN, session tickets, and embed C API. Use when editing src/*.zig, src/crypto/, src/rsa/, or reviewing docs/AUDIT_PREP.md and docs/POST_QUANTUM_MIGRATION.md.
---

# zig-tls protocol and cryptography development

`zig-tls` is a pure-Zig TLS 1.3 and TLS 1.2 implementation (Zig `0.17.0` /
`0.17.0-dev` via Pantry `deps.yaml`, zero required C dependencies) with client,
server, non-blocking I/O, STARTTLS, Linux kTLS, OCSP, and an embeddable C API.

> Note: Ignore generic frontend/stx/pickier boilerplate in legacy root config —
> this repository is a security-critical Zig protocol library.

## 1. Architecture map

- Handshake & state machines: [`src/handshake_client.zig`](../../../src/handshake_client.zig), [`src/handshake_server.zig`](../../../src/handshake_server.zig), [`src/handshake_common.zig`](../../../src/handshake_common.zig), [`src/connection.zig`](../../../src/connection.zig), [`src/transcript.zig`](../../../src/transcript.zig), [`src/tls_hkdf.zig`](../../../src/tls_hkdf.zig)
- Record & transport layers: [`src/record.zig`](../../../src/record.zig), [`src/protocol.zig`](../../../src/protocol.zig), [`src/Ktls.zig`](../../../src/Ktls.zig), [`src/ktls_linux.zig`](../../../src/ktls_linux.zig), [`src/alpn.zig`](../../../src/alpn.zig), [`src/session_ticket.zig`](../../../src/session_ticket.zig), [`src/key_log.zig`](../../../src/key_log.zig)
- Cryptography & certs: [`src/crypto/`](../../../src/crypto/) (`aarch64_gcm.zig`, `aarch64_p256.zig`, `hw_gcm.zig`, `hw_p256.zig`, `ecdsa_p256.zig`, `bedrock_c_enabled.zig`), [`src/aes_gcm_cached.zig`](../../../src/aes_gcm_cached.zig), [`src/rsa/`](../../../src/rsa/) (`der.zig`, `oid.zig`, `rsa.zig`), [`src/PrivateKey.zig`](../../../src/PrivateKey.zig), [`src/ffdhe.zig`](../../../src/ffdhe.zig), [`src/ocsp.zig`](../../../src/ocsp.zig), [`src/cipher.zig`](../../../src/cipher.zig), [`src/cipher_names.zig`](../../../src/cipher_names.zig)
- Embedding & docs: [`src/embed.zig`](../../../src/embed.zig), [`docs/AUDIT_PREP.md`](../../../docs/AUDIT_PREP.md), [`docs/POST_QUANTUM_MIGRATION.md`](../../../docs/POST_QUANTUM_MIGRATION.md), [`docs/TICKET_KEY_ROTATION.md`](../../../docs/TICKET_KEY_ROTATION.md), [`docs/BUN_ADAPTER.md`](../../../docs/BUN_ADAPTER.md)

## 2. Security invariants (distilled from hardening history)

1. **Zeroize secrets and wipe failed plaintext:** Always zeroize cached key
   schedules, session/traffic secrets, and key-update state on close/rotation,
   and wipe unauthenticated plaintext buffers immediately when AEAD decryption
   fails (`src/aes_gcm_cached.zig`, `src/connection.zig`).
2. **RFC 8446 HRR & transcript integrity:** HelloRetryRequest must hash the
   initial ClientHello into `message_hash`, enforce the single-HRR cap, and
   validate selected groups (`src/transcript.zig`).
3. **Certificate & OCSP strictness:** Never allow cached-leaf verification to
   bypass chain/expiry/OCSP checks; validate DER length boundaries and RFC 6960
   `CertID`/time fields (`src/ocsp.zig`, `src/rsa/der.zig`).
4. **Wire-format & buffer safety:** Enforce strict `Writer` capacity checks in
   `src/record.zig`, RFC 7301 ALPN wire format in `src/alpn.zig`, `@SECLEVEL`
   filtering in `src/cipher_names.zig`, and non-dangling buffers across TLS 1.2
   encrypted handshake alerts and ticket age calculations.
5. **Optional C acceleration:** `-Dbedrock-c-mul-base=true` is opt-in; default
   builds must remain 100% pure Zig.
