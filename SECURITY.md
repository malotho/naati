# Security Policy

## Supported Versions

Security fixes are applied directly to the `main` branch of [github.com/malotho/naati](https://github.com/malotho/naati).

## Reporting a Vulnerability

If you discover a security vulnerability in **naati** — such as HTTP request smuggling, memory disclosure, worker crashes on untrusted network input, TLS/auth bypass, or resource exhaustion — **please report it privately**.

**Do not open a public GitHub issue or post exploit details in Discord.**

Instead, report it privately via **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab: https://github.com/malotho/naati/security/advisories/new).

Please include:
- A concise description of the issue and affected component (HTTP/1, HTTP/2, QUIC/HTTP/3, TLS, upstream, cache, stream, mail, config parser, or platform bindings).
- Minimal reproduction steps or `nginx.conf` configuration.
- Expected NGINX behavior vs. observed **naati** behavior.
- Build target (`make naati`, `make release`, `make debug`), compiler version, and Linux kernel version.

---

## Security Overview

- **Memory-safe core:** Protocol parsers, routing, upstreams, caching, TLS 1.3 handling, QUIC/HTTP/3, stream, mail, and configuration handling are written in [Goose](https://aardappel.github.io/goose/), eliminating common C memory-corruption classes across the bulk of the server.
- **Process isolation & privilege drop:** Master and workers run in separate processes. Workers drop privileges and disable core dumps; daemon mode applies a restrictive file-creation umask, and write-side log and temporary opens avoid following symlinks. Unexpected worker exits log `[alert]` and trigger shared-memory recovery and clean respawn.
- **Hardened builds:** Source and container builds (`Makefile`) compile with stack protector, stack-clash protection, automatic variable zero-initialization, ARM64 PAC/BTI or x86-64 CET, `_FORTIFY_SOURCE=3`, PIE, Full RELRO, and non-executable stack. Pre-built Linux packages (`.deb`/`.rpm`/tarball) compile with stack protector, `_FORTIFY_SOURCE=2`, and PIE. Native bindings reject embedded NUL path bytes and enforce PCRE2 ReDoS compile and match limits.
- **Cryptography & isolation:** Per-worker CSPRNG-seeded keyed hashing protects against hash-flooding DoS; secret comparisons are constant-time; `$request_id` uses CSPRNG bytes; sensitive key/secret memory is zeroized after use; SNI/Host `421` and mTLS isolation are enforced across HTTP/1.1, HTTP/2, HTTP/3, and stream `pass`; TLS 1.2 client-initiated renegotiation is disabled; TLS 1.3 enforces RFC 8446 record and `KeyUpdate` limits; and client OCSP verification fails closed.
- **Protocol & DoS defenses:** Strict HTTP/1.1 and HTTP/2 request framing and header validation, bounded client chunked framing overhead (extensions, trailers, and tiny-chunk floods), bounded default lingering-close byte drain with immediate request-buffer release, per-tick TLS handshake and body-read fairness budgets, rate-limited `io_uring` provided-buffer backpressure, HTTP/2 flood caps (rapid reset, `CONTINUATION`, `PING`/`SETTINGS`, HPACK dynamic table updates), QUIC 3× anti-amplification and bounded reassembly/AEAD integrity limits, and bounded DNS, WebDAV, mail, stream, and cache parsing.
- **CI security workflows:** Automated **Trivy** vulnerability, misconfiguration, and secret gates (repository + container images, blocking CI and releases with SARIF uploads), **CodeQL** (`c-cpp`), **OSSF Scorecard**, and **SLSA build provenance** run in GitHub Actions.

### Known Security-Relevant Limitation

- `disable_symlinks off;` is accepted; enabling `disable_symlinks` (`on`, `if_not_owner`, etc.) **fails closed** at configuration test and startup. See [Behavioral Notes](https://malotho.github.io/naati/docs/compatibility/behavioral-notes/) for operational details.
