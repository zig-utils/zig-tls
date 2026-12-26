---
name: tls-testing-and-fuzzing
description: Run zig-tls unit tests, TLS 1.3/1.2 interop checks, echo server, benchmarks against BoringSSL, and handshake/record fuzz targets. Use when validating crypto/handshake fixes, running zig build test, zig build fuzz, zig build bench, zig build tls-server, or scripts/testssl.sh.
---

# Testing, fuzzing, interop, and benchmarking in zig-tls

## 1. Core verification commands

```bash
zig build test                          # unit tests (TLS 1.2/1.3, X.509, OCSP, kTLS, embed)
zig build test -Doptimize=ReleaseSafe   # catch safety/overflow bugs in crypto & parsers
zig build fuzz                          # build fuzz/handshake_fuzz.zig & fuzz/record_fuzz.zig
zig build bench -Doptimize=ReleaseFast  # TLS & crypto microbenchmarks
```

## 2. Live server, interop, and comparison scripts

```bash
zig build tls-server                    # TLS 1.3 echo server on :8443 (-Dtls-server-arg=... to customize)
./scripts/testssl.sh                    # external TLS/cipher/protocol suite check
./bench/compare.sh                      # benchmark comparison (with bench/boringssl_bench.cc)
```

Check `.github/workflows/interop.yml` and `docs/AUDIT_PREP.md` whenever changing
handshake state transitions, cipher negotiation, ALPN, or certificate parsing.

## 3. Commit conventions

- Push small conventional commits directly to `origin/main` as the human author,
  with no `Co-Authored-By` trailers.
