# Architecture

**naati** is a drop-in replacement for NGINX 1.30.8 written in [Goose](https://aardappel.github.io/goose/) (**62,899 lines** vs **226,994 lines** in NGINX 1.30.8), preserving NGINX's configuration syntax, CLI, signals, logs, and wire behavior with a memory-safe core and minimal platform bindings.

---

## High-Level Overview

```mermaid
flowchart LR
    Client["Clients (HTTP/1.1, HTTP/2, HTTP/3 QUIC, TLS, gRPC, Stream, Mail)"] --> IO["Platform & Crypto Bindings\nio_uring · epoll · UDP GSO · OpenSSL 3 · PCRE2 · zlib"]
    IO --> Core["Core Engine (Goose)\nEvent Loop · Protocol Codecs · Config & Reload · Cache · Supervision"]
    Core --> SHM["Shared Memory Zones\nCache Keys · TLS Sessions · Limits · Upstream Zones"]
    Core --> Up["Upstreams\nHTTP/1.x · HTTP/2 · gRPC · FastCGI · uwsgi · SCGI · Memcached"]
```

## Core Subsystems

- **Master/Worker Supervision:** A single master parses and validates `nginx.conf`, opens listeners and shared-memory zones, and forks isolated workers (plus optional cache manager and cache loader processes). `SIGHUP` validates new configurations before switching workers and drains old workers gracefully (`SIGQUIT`). Workers drop privileges and disable core dumps; unexpected worker exits log `[alert]`, repair shared-memory state, and respawn cleanly.
- **Linux I/O Backends:** Workers automatically use native Linux `io_uring` (falling back transparently to `epoll` when `io_uring` is unavailable or restricted by container seccomp profiles) alongside `recvmmsg`/`sendmmsg` and automatic Linux `UDP_SEGMENT` (UDP GSO) for QUIC/HTTP/3.
- **Protocols & Upstreams:** Native HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3 (QUIC v1), TLS 1.2/1.3 (including opt-in kTLS `SSL_sendfile`), built-in `brotli_static`, TCP/UDP `stream`, and `mail`, backed by a unified upstream engine supporting HTTP/1.x, HTTP/2, gRPC, FastCGI, uwsgi, SCGI, and memcached.
- **Lock-Free Shared Memory:** Cross-worker zones (`limit_req_zone`, `limit_conn_zone`, `upstream zone`, `sticky learn`, `ssl_session_cache shared:`, `ssl_ocsp_cache`, `keys_zone`, and `stub_status` counters) use lock-free shared-memory zones with automatic recovery if a worker exits unexpectedly.
