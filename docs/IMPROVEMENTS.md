# Improvements Over NGINX & Roadmap

This document summarizes what **naati** improves over stock NGINX 1.30.8 and planned areas of future work.

*(Published performance results come exclusively from the independent [HttpArena](https://github.com/MDA2AV/HttpArena) submission; see [`PERF.md`](../PERF.md).)*

---

## Improvements Over NGINX 1.30.8

| Area | NGINX 1.30.8 | naati |
|---|---|---|
| **Memory safety & codebase size** | ~231k lines of C with manual memory management | ~59.7k lines of [Goose](https://aardappel.github.io/goose/) plus ~3.2k lines of thin C bindings, eliminating common C memory-corruption classes across protocol parsing, routing, caching, and config handling |
| **Linux `io_uring` networking** | `epoll`-only network event loop | Native Linux `io_uring` worker backend with automatic `epoll` fallback under restricted kernels or container seccomp profiles |
| **TLS 1.3 data plane** | Steady-state TLS records handled entirely through `libssl` | Native TLS 1.3 record framing over `libcrypto` AEAD after OpenSSL handshakes, with RFC 8446 record-limit and `KeyUpdate` enforcement alongside opt-in kTLS `SSL_sendfile` |
| **HTTP/3 (QUIC) UDP GSO** | `quic_gso` defaults to `off` | Automatic Linux `UDP_SEGMENT` (UDP GSO) batching with `sendmmsg`/`recvmmsg` fallback |
| **Built-in `brotli_static`** | Requires an external third-party C module (`ngx_brotli`) | Built-in `brotli_static on\|off\|always;` across HTTP/1.1, HTTP/2, and HTTP/3 with RFC 9110 `Accept-Encoding` negotiation and `Vary: Accept-Encoding` |
| **Lock-free shared memory** | Shared-memory zones protected by cross-process mutexes | Optimistic lock-free seqlock zones with automatic master-side dead-worker recovery |
| **HTTP/2 upstream keepalive** | Late `RST_STREAM` for a previously finished stream on a reused upstream connection returns `502` | Peeks idle cached HTTP/2 upstream connections before reuse and safely skips late `RST_STREAM` frames for completed streams |
| **Security defaults** | Standard distro defaults; unkeyed internal hashes; no PCRE2 ReDoS caps | Default Full RELRO, PIE, ARM64 PAC/BTI or x86-64 CET, `-D_FORTIFY_SOURCE=3`, `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero`, `PR_SET_DUMPABLE=0`, per-worker CSPRNG SipHash-1-3, PCRE2 ReDoS limits, CSPRNG `$request_id`, and `OPENSSL_cleanse` secret wiping |

---

## Roadmap

1. **HttpArena `Infrastructure` Submission:** Publish standardized multi-core Linux benchmark results via [HttpArena](https://github.com/MDA2AV/HttpArena).
2. **IPv6 Upstreams, Resolver & QUIC:** Full IPv6 support for `proxy_pass` / `fastcgi_pass` / stream / mail upstreams, AAAA resolver connections, `ip6.arpa` mail PTR lookups, and IPv6 `listen ... quic`.
3. **Zero-Downtime Live Binary Upgrade (`SIGUSR2` / `SIGWINCH`):** `.oldbin` pidfile management and inherited listening sockets for in-place binary upgrades, including bidirectional upgrades with NGINX.
4. **Listen Port Ranges & `disable_symlinks`:** `listen addr:port1-port2` port-range syntax and per-component `openat`/`O_NOFOLLOW` traversal checks for `disable_symlinks on|if_not_owner` (currently fail-closed at `-t`).
5. **HTTP/3 Multi-Worker Scaling & OpenSSL 3.5 Features:** eBPF `quic_bpf` socket steering, non-v1 QUIC Version Negotiation, `stub_status` QUIC counters, and TLS 1.3 0-RTT early data on OpenSSL 3.5+.
6. **Long-Tail Compatibility Polish:** `syslog:server=unix:` targets, `proxy_force_ranges` on streamed responses, length-changing UTF-8 charset recoding on proxied bodies, and HTTP/2 upstream response-head parsing while request bodies are still in flight (tracked in [`DEVIATIONS.md`](../DEVIATIONS.md)).
