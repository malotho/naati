# Security Policy

## Supported Versions

Security fixes are applied directly to the `main` branch of [github.com/malotho/naati](https://github.com/malotho/naati).

## Reporting a Vulnerability

If you discover a security vulnerability in **naati** — such as HTTP request smuggling, memory disclosure, worker crashes on untrusted network input, TLS/auth bypass, or resource exhaustion — **please report it privately**.

**Do not open a public GitHub issue or post exploit details in Discord.**

Instead, report it privately via **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab: https://github.com/malotho/naati/security/advisories/new).

Please include:
- A concise description of the issue and affected component (HTTP/1, HTTP/2, QUIC/HTTP/3, TLS, upstream, cache, stream, mail, config parser, `native/*.h`).
- Minimal reproduction steps or `nginx.conf` configuration.
- Expected NGINX behavior vs. observed **naati** behavior.
- Build target (`make naati`, `make release`, `make debug`), compiler version, and Linux kernel version.

---

## Security Overview

- **Memory-safe core:** Protocol parsers, routing, upstreams, caching, TLS 1.3 record framing, QUIC/HTTP/3, stream, mail, and configuration handling are written in [Goose](https://aardappel.github.io/goose/), eliminating common C memory-corruption classes across the bulk of the server.
- **Process isolation & privilege drop:** Master and workers run in separate processes. Workers drop privileges (`setgid` → `initgroups` → `setuid`), disable core dumps (`PR_SET_DUMPABLE=0`), set `umask(0022)`, and use `O_CLOEXEC` and `O_NOFOLLOW` on write paths. Unexpected worker exits are logged at `[alert]` and trigger shared-memory recovery and clean respawn.
- **Hardened native builds:** All default, release, and PGO binaries compile with `-fstack-protector-strong`, `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero`, ARM64 PAC/BTI (`-mbranch-protection=standard`) or x86-64 CET (`-fcf-protection=full`), `-D_FORTIFY_SOURCE=3`, `-fPIE -pie`, Full RELRO (`-Wl,-z,relro,-z,now`), and non-executable stack (`-Wl,-z,noexecstack`). C bindings reject embedded NUL path bytes and enforce PCRE2 ReDoS compile/match caps.
- **Cryptography & isolation:** Per-worker CSPRNG-seeded SipHash-1-3 hashing, constant-time secret comparisons, CSPRNG `$request_id`, `OPENSSL_cleanse` wiping of keys/secrets/passphrases, strict SNI/Host `421` and mTLS enforcement across HTTP/1.1, HTTP/2, HTTP/3, and stream `pass`, disabled TLS 1.2 client renegotiation (`SSL_OP_NO_RENEGOTIATION`), RFC 8446 TLS 1.3 record/KeyUpdate limits, and fail-closed OCSP verification.
- **Protocol & DoS defenses:** Strict HTTP/1.1 and HTTP/2 request framing and header validation, HTTP/2 flood caps (rapid reset, `CONTINUATION`, `PING`/`SETTINGS`, HPACK dynamic table updates), QUIC 3× anti-amplification and replay/out-of-order/AEAD limits, and bounded DNS, WebDAV, mail, stream, and cache parsing.
- **CI security workflows:** Automated CodeQL (`c-cpp`), OSSF Scorecard, and SLSA build provenance run in GitHub Actions.

### Known Security-Relevant Deviation

- `disable_symlinks off;` is accepted, while enabling `disable_symlinks` (`on`, `if_not_owner`, etc.) **fails closed** at `-t`/startup until per-component `openat`/`O_NOFOLLOW` traversal is implemented. Write-side temporary and log opens unconditionally use `O_NOFOLLOW`. See [`DEVIATIONS.md`](DEVIATIONS.md) for the full list.
