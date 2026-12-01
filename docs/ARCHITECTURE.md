# Architecture

**naati** is a drop-in replacement for NGINX 1.30.8 written in [Goose](https://aardappel.github.io/goose/), preserving NGINX's configuration syntax, CLI, signals, logs, and wire behavior with a compact Goose core and a minimal C system-binding boundary.

---

## High-Level Overview

```mermaid
flowchart LR
    Client["Clients (HTTP/1.1, HTTP/2, HTTP/3 QUIC, TLS, gRPC, Stream, Mail)"] --> IO["Thin C Bindings (native/*.h)\nio_uring · epoll · UDP GSO · OpenSSL 3 · PCRE2 · zlib"]
    IO --> Core["Goose Engine (src/)\nEvent Loop · Protocol Codecs · Config & Reload · Cache · Supervision"]
    Core --> SHM["Shared Memory Zones\nCache Keys · TLS Sessions · Limits · Upstream Zones"]
    Core --> Up["Upstreams\nHTTP/1.x · HTTP/2 · gRPC · FastCGI · uwsgi · SCGI · Memcached"]
```

### Repository Layout

Goose owns the event loop, protocol codecs, configuration compiler, shared-zone algorithms, and master/worker supervision. C is restricted to thin OS and library wrappers in `native/*.h`. Run `make cloc` for exact line counts.

| Layer | Directory | Size (LOC) | Responsibility |
|---|---|---:|---|
| **Entry point** | `src/main.goose` | ~140 | CLI dispatch and startup orchestration |
| **Core & I/O** | `src/core/` | ~2.4k | CLI, master/worker supervision, signals, `io_uring`/`epoll` worker loop, keyed hashing, syslog, error log |
| **Configuration** | `src/conf/` | ~10.2k | Lexer/parser, directive schema, inheritance, compilation, and crash-safe reload bank |
| **HTTP** | `src/http/` | ~27.1k | HTTP/1.1, HTTP/2 + HPACK, HTTP/3 + QPACK, filters, static/DAV/MP4/FLV/SSI, `brotli_static`, subrequests, access logging |
| **Upstreams & Cache** | `src/upstream/` | ~7.9k | Unified upstream engine, load balancers, DNS resolver, sticky sessions, HTTP cache (`proxy`/`fastcgi`/`uwsgi`/`scgi`), shared zones |
| **QUIC Transport** | `src/quic/` | ~3.7k | QUIC v1 transport (RFC 9000/9001/9002), packet protection, loss recovery, and UDP GSO batching |
| **TLS** | `src/tls/` | ~3.2k | SNI/ALPN/session/ticket orchestration, OCSP stapling & client verification, TLS 1.3 record layer, kTLS |
| **Stream** | `src/stream/` | ~2.6k | TCP/UDP stream proxy, `ssl_preread`, `realip`, `pass` |
| **Mail** | `src/mail/` | ~2.4k | IMAP/POP3/SMTP proxy, `auth_http`, STARTTLS, `XCLIENT` |
| **Thin C Bindings** | `native/*.h` | ~3.2k | Syscalls (`native.h`, `io.h`, `proc.h`, `uring.h`, `shm.h`, `stream.h`, `http.h`, `mods.h`, `upstream.h`, `cache.h`), OpenSSL (`tls.h`), PCRE2 (`re.h`, `rewrite.h`), zlib (`gz.h`) |
| **Total** | | **~62.9k** | **~59.7k Goose + ~3.2k C** *(vs ~231k lines of C in NGINX 1.30.8)* |

---

## Core Subsystems

- **Master/Worker Supervision:** A single master parses and validates `nginx.conf`, opens listeners and shared-memory zones, and forks isolated workers (plus optional cache manager and cache loader processes). `SIGHUP` validates the new configuration before committing and gracefully drains old workers (`SIGQUIT`). Workers drop privileges (`setgid`/`initgroups`/`setuid`, `PR_SET_DUMPABLE=0`), and unexpected worker exits trigger `[alert]` logging, shared-memory recovery, and immediate respawn.
- **Linux I/O Backends:** Workers automatically use Linux `io_uring` (with automatic `epoll` fallback when `io_uring` is unavailable or restricted by container seccomp profiles) and `recvmmsg`/`sendmmsg` + Linux `UDP_SEGMENT` (UDP GSO) for QUIC/HTTP/3.
- **Protocols & Upstreams:** Native HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3 (QUIC v1), TLS 1.2/1.3 (including kTLS `SSL_sendfile`), TCP/UDP `stream`, and `mail`, backed by a unified upstream engine supporting HTTP/1.x, HTTP/2, gRPC, FastCGI, uwsgi, SCGI, and memcached.
- **Lock-Free Shared Memory:** Cross-worker zones (`limit_req_zone`, `limit_conn_zone`, `upstream zone`, `sticky learn`, `ssl_session_cache shared:`, `ssl_ocsp_cache`, `keys_zone`, and `stub_status` counters) use shared-memory seqlocks with master-side dead-worker recovery.
