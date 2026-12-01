---
title: Security Model
weight: 2
---

Reverse proxies sit directly on the public internet parsing untrusted bytes from every protocol layer. **naati** is designed for defense in depth:

## Memory-Safe Core
- **HTTP/1.1**, **HTTP/2 & HPACK**, **QUIC v1 & HTTP/3 / QPACK**, **TLS 1.3 record framing**, **PROXY protocol (v1 & v2)**, **DNS resolver responses**, **TLS `ssl_preread` ClientHello**, **FastCGI / uwsgi / SCGI / memcached**, **mail (SMTP/IMAP/POP3)**, **cache files**, and the **configuration parser** are all written in **[Goose](https://aardappel.github.io/goose/)**, reducing common C memory-corruption exposure across the bulk of the server.
- Internal hash tables use post-fork **CSPRNG-keyed SipHash-1-3** against hash-flood DoS; secret comparisons are constant-time; `$request_id` uses CSPRNG bytes; `OPENSSL_cleanse` wipes TLS/QUIC secrets, ticket keys, session buffers, and passphrases.
- Strict **SNI/Host `421` and mTLS isolation** is enforced across HTTP/1.1, HTTP/2, HTTP/3, and stream `pass`. TLS 1.2 client renegotiation is disabled (`SSL_OP_NO_RENEGOTIATION`); TLS 1.3 enforces RFC 8446 AES-GCM record and `KeyUpdate` limits; QUIC enforces 3× anti-amplification, out-of-order span caps (`64` CRYPTO / `256` stream), and a `65,536` AEAD failure limit.
- All client writes pass strictly through the connection I/O abstraction (`src/tls/tio.goose` for TLS); protocol handlers never write directly to raw client file descriptors.

## Hardened Native Boundary
- C is restricted to thin wrappers in `native/*.h` compiled with `-fstack-protector-strong`, `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero`, CFI/BTI (`-fcf-protection=full` / `-mbranch-protection=standard`), `-D_FORTIFY_SOURCE=3`, `-fPIE -pie`, `-Wl,-z,relro,-z,now`, and `-Wl,-z,noexecstack`.
- Native bindings reject embedded NUL path bytes, use `O_NOFOLLOW` on write-side log/temp files, enforce PCRE2 ReDoS compile/match/depth/heap limits, and guard shared-memory bounds checks against overflow.
- `disable_symlinks off;` is accepted while non-`off` values (`on`, `if_not_owner`) **fail closed** at `-t`/startup until per-component `openat`/`O_NOFOLLOW` traversal is implemented.
- Continuous static analysis via **CodeQL** (`c-cpp`) and supply-chain verification via **OSSF Scorecard** + **SLSA build provenance** run in GitHub Actions.

## Process Isolation & Crash-Safe Reloads
- Workers drop privileges (`setgid` → `initgroups` → `setuid`), set `PR_SET_DUMPABLE=0`, and set `umask(0022)` after binding listening sockets.
- Configuration reloads validate cleanly before switching workers; invalid configs never poison running workers.
- If a worker exits unexpectedly, the master logs `[alert]`, repairs any interrupted shared-memory seqlocks across all zones, and immediately respawns a clean worker.

## Reporting Security Issues

Please report vulnerabilities privately via [GitHub Security Advisories](https://github.com/malotho/naati/security/advisories/new) — see [`SECURITY.md`](https://github.com/malotho/naati/blob/main/SECURITY.md).
