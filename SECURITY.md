# Security Policy

## Reporting a Vulnerability

Report security issues privately to the maintainers via GitHub Security Advisories
or email. Do not open public issues for undisclosed vulnerabilities.

We aim to acknowledge reports within 48 hours and provide a fix or mitigation
timeline within 7 days for critical issues.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Security Properties

zig-tls is a Zig TLS 1.2/1.3 implementation with:

- No C code in the TLS protocol core; optional vendored BoringSSL-derived assembly on AArch64/x86_64 for AES-GCM and P-256 field math (Apache 2.0, see `src/crypto/*/NOTICE`)
- 0-RTT early data disabled by default (`Server.max_early_data_size = 0`); enable explicitly when needed
- Default cipher list is `cipher_suites.secure` (TLS 1.3 + TLS 1.2 AEAD only; no CBC/SHA1); `cipher_suites.cnsa2` provides strict `AES_256_GCM_SHA384`
- Hybrid post-quantum key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) with client and server ML-KEM encapsulation/decapsulation; see [docs/POST_QUANTUM_MIGRATION.md](docs/POST_QUANTUM_MIGRATION.md)
- Enforced `min_version`/`max_version` bounds and RFC 8446 §4.1.3 downgrade protection sentinels
- RFC 8446 §4.2.3 rejection of SHA-1 and PKCS#1 v1.5 in TLS 1.3 `CertificateVerify`
- Sequence-number overflow guards (`error.TlsSequenceOverflow`), constant-time MAC/Finished/binder/cookie checks, and constant-time CBC padding validation
- Session tickets encrypted with AES-256-GCM and 96-bit CSPRNG nonces (with key-ring rotation and zeroization of temporary buffers)
- Bounded record buffers (max 16 KiB cleartext per RFC 8446)
- Constant-time RSA decryption and unconditional exponent/key validation in all build modes (see `src/rsa/rsa.zig`)
- No TLS renegotiation (aligned with BoringSSL policy)
- Fuzz targets for record and handshake parsers (`zig build -Dfuzz=true fuzz`);
  `tls.fuzz.parseClientHello` / `parseServerHello` drive full handshake parsers
- OCSP stapling with client staple validation (signature incl. P-384/Ed25519/SHA-384/512, issuer chain, EKU)
- In-process interop tests (P-384/Ed25519/PQ handshakes, OCSP staple, 0-RTT, nonblock I/O, RSA regressions) in `zig build test`

## Audit Preparation

Before production deployment (e.g. Bun `node:tls` default-on):

1. Third-party cryptographic audit (Trail of Bits / NCC recommended)
2. Continuous fuzzing via OSS-Fuzz
3. testssl.sh interop grade A+ on default server configuration
4. Full `node:tls` compatibility test suite with `BUN_ZIGTLS=1`

See [docs/AUDIT_PREP.md](docs/AUDIT_PREP.md) for the audit checklist.

## Disclosure

Security advisories are published on GitHub with CVE assignment when applicable.
Patches are released as semver patch versions with conventional commit messages.
