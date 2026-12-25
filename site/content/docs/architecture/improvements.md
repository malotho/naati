---
title: Improvements Over NGINX & Roadmap
description: "Feature-by-feature comparison of naati against NGINX 1.30.8 and planned roadmap milestones."
weight: 3
---

This page summarizes what **naati** improves over stock NGINX 1.30.8 and planned areas of future work.

*(See [Own Infrastructure Benchmarks]({{< relref "/docs/perf/own-infrastructure" >}}) for bare-metal A/B results against NGINX 1.30.8 and [Third-Party Benchmarks]({{< relref "/docs/perf/third-party" >}}) for independent [HttpArena](https://github.com/http-arena/HttpArena) and Web Frameworks Benchmark submissions.)*

## Improvements Over NGINX 1.30.8

| Area | NGINX 1.30.8 | naati |
|---|---|---|
| **Memory-safe, compact codebase** | 226,994 lines of C with manual memory management | 69,226 lines (70% fewer lines) in a memory-safe [Goose](https://aardappel.github.io/goose/) core, eliminating common C memory-corruption classes across protocol parsing, routing, caching, and config handling |
| **Linux `io_uring` networking** | `epoll`-only network event loop | Native Linux `io_uring` worker backend with automatic `epoll` fallback under restricted kernels or container seccomp profiles |
| **TLS 1.3 & kTLS** | Standard `libssl` TLS 1.2/1.3 path | TLS 1.2/1.3 backed by OpenSSL 3 with RFC 8446 record-limit and `KeyUpdate` enforcement alongside opt-in Linux kernel TLS (kTLS) sendfile offload |
| **HTTP/3 (QUIC) UDP GSO** | `quic_gso` defaults to `off` | Automatic Linux UDP GSO batching with batched UDP fallback |
| **Built-in `brotli_static`** | Ships only `gzip_static`; requires compiling and maintaining the third-party `ngx_brotli` C module | Built-in `brotli_static on\|off\|always;` across HTTP/1.1, HTTP/2, and HTTP/3 with RFC 9110 `Accept-Encoding` negotiation and `Vary: Accept-Encoding`; serves precompressed `.br` files (typically 15–25% smaller than gzip) straight from disk with zero per-request compression CPU |
| **Lock-free shared memory** | Shared-memory zones protected by cross-process mutexes | Lock-free shared-memory zones with automatic crash recovery across workers |
| **HTTP/2 upstream keepalive** | Late `RST_STREAM` for a previously finished stream on a reused upstream connection returns `502` | Resilient HTTP/2 upstream connection reuse avoids spurious `502` responses when a late `RST_STREAM` arrives for a completed stream |
| **Security defaults** | Unkeyed internal hashes; no PCRE2 ReDoS caps | Keyed hash-flood protection, PCRE2 ReDoS compile/match limits, CSPRNG `$request_id`, memory zeroization for sensitive secrets, disabled worker core dumps, and hardened compiler/linker builds (see [Security Model]({{< relref "/docs/architecture/security-model" >}})) |

## Roadmap

*(Full dual-stack IPv6 support across upstreams, DNS `resolver`, upstream `zone` resolution, HTTP/3 QUIC, `stream` TCP/UDP, `mail`, OCSP failover, UDP `syslog`, and `listen` port ranges is now shipped and covered by the standalone `tests/ipv6/` suite.)*

1. **Continuous Third-Party Benchmark Tracking:** <!-- HTTPARENA:IMPROVEMENTS_ITEM:START -->Keep [HttpArena Infrastructure](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) updated with newer releases (currently `#2 Overall`, 11 medals, `35/35` Resilience, auto-synced daily) and track [Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks/pull/10507) leaderboard publication.<!-- HTTPARENA:IMPROVEMENTS_ITEM:END -->
2. **Zero-Downtime Live Binary Upgrade (`SIGUSR2` / `SIGWINCH`):** `.oldbin` pidfile management and inherited listening sockets for in-place binary upgrades, including bidirectional upgrades with NGINX.
3. **`disable_symlinks` Support:** Full `disable_symlinks on|if_not_owner` support (currently fail-closed at `-t`).
4. **HTTP/3 Multi-Worker Scaling & OpenSSL 3.5 Features:** eBPF `quic_bpf` socket steering, non-v1 QUIC Version Negotiation, `stub_status` QUIC counters, and TLS 1.3 0-RTT early data on OpenSSL 3.5+.
5. **Long-Tail Compatibility Polish:** `syslog:server=unix:` targets, `proxy_force_ranges` on streamed responses, length-changing UTF-8 charset recoding on proxied bodies, and HTTP/2 upstream response-head parsing while request bodies are still in flight.
