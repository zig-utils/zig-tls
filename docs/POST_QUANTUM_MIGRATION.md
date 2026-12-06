# Post-Quantum Cryptography (PQC) Migration Guide for `zig-tls`

Cryptographically relevant quantum computers (CRQCs) threaten all classical
public-key cryptography currently deployed in TLS:

| Primitive | Quantum Threat | Impact | `zig-tls` Mitigation |
|-----------|---------------|--------|----------------------|
| **RSA** (2048/3072/4096) | Shor's algorithm | Total break (key recovery & forgery) | Replace RSA key exchange and RSA certs; migrate to P-384 interim certs + ML-KEM hybrid KEX |
| **ECDHE** (`X25519`, `P-256`, `P-384`) | Shor's algorithm | Total break of **recorded traffic** (Harvest Now, Decrypt Later) | Enable **hybrid ML-KEM** (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) immediately |
| **ECDSA / Ed25519** certificates | Shor's algorithm | Forgery once CRQC exists (does **not** retroactively decrypt past traffic) | Upgrade from RSA-2048/P-256 to **ECDSA P-384** now; plan for **ML-DSA / Merkle Tree Certificates** (2027) |
| **AES-128 / SHA-256** | Grover's algorithm | Halves brute-force search exponent (AES-128 → ~64-bit) | Prefer **`AES_256_GCM_SHA384`** (`cipher_suites.cnsa2`); session tickets already use AES-256-GCM |

> **Why act now — Harvest Now, Decrypt Later (HNDL):**
> An adversary can record TLS handshakes and ciphertext today and decrypt them
> years later once a fault-tolerant quantum computer is available. **Key
> exchange** must be upgraded to post-quantum **today**, even before native
> post-quantum certificates arrive in browsers.

---

## Standards & Industry Timeline

- **NIST FIPS 203 (ML-KEM):** Standardized lattice-based Key Encapsulation Mechanism (`ML-KEM-768`, `ML-KEM-1024`).
- **NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA):** Standardized post-quantum digital signatures.
- **IETF `draft-ietf-tls-ecdhe-mlkem`:** Hybrid TLS 1.3 named groups supported natively by `zig-tls`:
  - `X25519MLKEM768` (`0x11EC`) — Open-web default (Chrome, Firefox, Safari, Cloudflare, Vercel).
  - `SecP256r1MLKEM768` (`0x11EB`) — NIST FIPS-compliant Level 3 hybrid.
  - `SecP384r1MLKEM1024` (`0x11EE`) — NSA CNSA 2.0 / NIST Level 5 hybrid.
- **NSA CNSA 2.0 Roadmap:**
  - **2025–2027:** Hybrid ML-KEM key exchange + P-384 interim certificates + AES-256 / SHA-384.
  - **2027:** Native post-quantum WebPKI certificates (e.g., **Merkle Tree Certificates**, `draft-ietf-plants-merkle-tree-certs`) targeted by browsers and CAs.
  - **2030–2035:** Full phase-out of RSA and classical-only ECC across national security and regulated systems.

---

## The Strongest Open-Web TLS Setup You Can Ship Today (96/100)

On benchmarks like `ismywebsitepostquantum.com`, the strongest open-web TLS
configuration shipping today scores **96/100** (with the final 4 points reserved
for 2027 native post-quantum / Merkle Tree Certificates):

1. **TLS 1.3 only** (`min_version = .tls_1_3`, `max_version = .tls_1_3`) — eliminates RSA key transport, CBC padding oracles, and SHA-1.
2. **Hybrid PQ key exchange:** **`X25519MLKEM768`** preferred, with `SecP384r1MLKEM1024` and `SecP256r1MLKEM768` also offered and classical fallback for older clients.
3. **Certificate key:** **ECDSA P-384 (`secp384r1`)** instead of RSA-2048 or P-256 (aligned with NSA interim guidance; `zig-tls` verifies P-384 leaf/chain certificates and P-384 OCSP staples).
4. **Symmetric cipher & hash:** **`AES_256_GCM_SHA384`** (128-bit security margin under Grover's algorithm).

---

## Step-by-Step Migration in `zig-tls`

### Phase 1: Enable Hybrid Post-Quantum Key Exchange Immediately

#### Server (Open-Web Compatible, PQ-First)

Setting `.enable_post_quantum = true` advertises `config.named_groups.post_quantum`
in priority order (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`,
then `X25519`, `secp384r1`, `secp256r1`). Modern browsers negotiate
`X25519MLKEM768` in 1-RTT while legacy TLS 1.3 clients fall back cleanly.

```zig
const tls = @import("tls");

var cert_key = try tls.config.CertKeyPair.fromFilePathAbsolute(
    allocator,
    io,
    "/etc/ssl/p384-fullchain.pem",
    "/etc/ssl/p384-privkey.pem",
);
defer cert_key.deinit(allocator);

var conn = try tls.serverFromStream(stream, .{
    .auth = &cert_key,
    .enable_post_quantum = true,
    .cipher_suites = tls.config.cipher_suites.tls13,
    .min_version = .tls_1_3,
    .max_version = .tls_1_3,
});
```

#### Client (PQ-First)

```zig
const tls = @import("tls");

var roots = try tls.config.cert.fromSystem(allocator);
defer roots.deinit(allocator);

var diag: tls.config.Client.Diagnostic = .{};
var conn = try tls.clientFromStream(stream, .{
    .host = "example.com",
    .root_ca = roots,
    .named_groups = tls.config.named_groups.post_quantum,
    .cipher_suites = tls.config.cipher_suites.tls13,
    .min_version = .tls_1_3,
    .diagnostic = &diag,
});
// Verify negotiated group: diag.named_group.isPostQuantum()
```

> **Buffer sizing note:** `X25519MLKEM768` key shares are 1,216 bytes (client) /
> 1,120 bytes (server); `SecP384r1MLKEM1024` shares are 1,665 bytes. Always use
> `tls.input_buffer_len` (16,645 bytes) and `tls.output_buffer_len` (16,469 bytes)
> when supplying custom `Io.Reader`/`Io.Writer` buffers.

---

### Phase 2: Migrate Certificates from RSA to ECDSA P-384

Stop issuing new RSA-2048 certificates. Migrate leaf certificates (and internal
CAs) to **ECDSA P-384 (`secp384r1`)**:

#### Generate a P-384 Private Key & CSR (OpenSSL)

```bash
# Generate an ECDSA P-384 private key
openssl ecparam -name secp384r1 -genkey -noout -out p384-privkey.pem

# Create a CSR for your CA
openssl req -new -key p384-privkey.pem -sha384 \
  -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com,DNS:www.example.com" \
  -out p384.csr

# Or generate a self-signed P-384 certificate for testing / internal PKI
openssl req -x509 -key p384-privkey.pem -sha384 -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" \
  -out p384-cert.pem
```

#### Request a P-384 Certificate via ACME (Certbot)

```bash
certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d example.com
```

`zig-tls` supports P-384 certificates across:
- Server & client authentication (`Certificate` + `CertificateVerify` with `ecdsa_secp384r1_sha384`)
- Full X.509 certificate chain verification
- OCSP stapling verification (`ecdsa-with-SHA384` responder signatures in `src/ocsp.zig`)

*(Ed25519 certificates in PKCS#8 PEM format are also supported for TLS 1.3 and OCSP.)*

---

### Phase 3: High-Assurance CNSA 2.0 / NIST Level 5 Profile

For regulated environments or service-to-service traffic where both endpoints
control their TLS configuration, use the built-in CNSA 2.0 presets:
- **Named groups:** `tls.config.named_groups.cnsa2` (`SecP384r1MLKEM1024`, fallback `secp384r1`)
- **Cipher suites:** `tls.config.cipher_suites.cnsa2` (`AES_256_GCM_SHA384` only)
- **Protocol version:** `.min_version = .tls_1_3`, `.max_version = .tls_1_3`

```zig
// Server
var conn = try tls.serverFromStream(stream, .{
    .auth = &p384_cert_key,
    .named_groups = tls.config.named_groups.cnsa2,
    .cipher_suites = tls.config.cipher_suites.cnsa2,
    .min_version = .tls_1_3,
    .max_version = .tls_1_3,
});

// Client
var conn = try tls.clientFromStream(stream, .{
    .host = "internal.service.local",
    .root_ca = internal_p384_roots,
    .named_groups = tls.config.named_groups.cnsa2,
    .cipher_suites = tls.config.cipher_suites.cnsa2,
    .min_version = .tls_1_3,
    .max_version = .tls_1_3,
});
```

#### C Embedding API (`src/embed.zig`)

```c
// Open-web hybrid PQ (X25519MLKEM768 preferred):
zigt_ctx_set_post_quantum(ctx, true);
zigt_ctx_set_min_version(ctx, 0x0304); // TLS 1.3

// Or strict CNSA 2.0 (SecP384r1MLKEM1024 + AES-256-GCM-SHA384 + TLS 1.3):
zigt_ctx_set_cnsa2(ctx, true);
```

---

### Phase 4: Verify Your Deployment

1. **Test hybrid PQ negotiation with OpenSSL 3.5+:**
   ```bash
   openssl s_client -connect localhost:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
   # Confirm output includes:
   #   Protocol  : TLSv1.3
   #   Cipher    : TLS_AES_256_GCM_SHA384
   #   Server Temp Key: X25519MLKEM768
   ```
2. **Test CNSA 2.0 Level 5 group:**
   ```bash
   openssl s_client -connect localhost:8443 -tls1_3 -groups SecP384r1MLKEM1024 </dev/null
   ```
3. **Confirm TLS 1.2 downgrade rejection:**
   ```bash
   openssl s_client -connect localhost:8443 -tls1_2 </dev/null
   # Should fail with protocol version alert when min_version = .tls_1_3
   ```
4. **Run the `zig-tls` PQC test suite:**
   ```bash
   zig build test
   ```

---

### Phase 5: Preparing for Native Post-Quantum Certificates (2027)

Once browsers and public CAs roll out native post-quantum authentication —
specifically **ML-DSA** (`FIPS 204`) and **Merkle Tree Certificates (MTC)** to
keep handshake sizes small:

- Keep your certificate provisioning automated (ACME with short lifetimes) so
  switching certificate key types from P-384 to ML-DSA / MTC is a single config
  rollout.
- Zig's standard library (`std.crypto.sign.mldsa`) already provides `MLDSA44`,
  `MLDSA65`, and `MLDSA87`, enabling `zig-tls` to wire in native post-quantum
  certificate verification and `CertificateVerify` signing as soon as IETF
  TLS 1.3 signature scheme codepoints and WebPKI MTC profiles stabilize.

---

## Rollout Checklist

- [ ] Upgrade `zig-tls` and verify `zig build test` passes.
- [ ] Enable `enable_post_quantum = true` on all servers (and `named_groups.post_quantum` on clients).
- [ ] Enforce `min_version = .tls_1_3` where legacy TLS 1.2 clients are no longer required.
- [ ] Rotate RSA-2048 / P-256 certificates to **ECDSA P-384** (`secp384r1`).
- [ ] Prefer `AES_256_GCM_SHA384` (`cipher_suites.cnsa2`) for long-lived or sensitive data.
- [ ] Rotate session ticket keys periodically via `session_ticket.TicketKeyRing` (AES-256-GCM + 96-bit CSPRNG nonces).
- [ ] Monitor handshake telemetry (`Diagnostic.named_group`, `Diagnostic.cipher_suite_tag`) to confirm PQ adoption across your client fleet.
