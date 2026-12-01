---
title: Behavioral Notes
weight: 4
---

**naati** targets drop-in behavioral parity with NGINX 1.30.8 on the wire, in CLI output, and in logs. Keep these practical operational details in mind when migrating (see [`DEVIATIONS.md`](https://github.com/malotho/naati/blob/main/DEVIATIONS.md) for the exhaustive list):

## On-Disk HTTP Cache Format
- **naati** uses its own crash-safe binary format for `proxy_cache_path`, `fastcgi_cache_path`, `uwsgi_cache_path`, and `scgi_cache_path` files.
- Always start **naati** with a clean cache directory rather than reusing cached files written by NGINX.
- Temporary cache writes are created inside the cache directory so renames remain atomic on the same filesystem.
- `max_size` accounts file sizes rounded to 4 KB filesystem blocks.

## Shared-Memory Zone Eviction
- Shared-memory zones (TLS session cache, OCSP cache, sticky `learn`, `limit_req`/`limit_conn`, and HTTP cache keys zones) use lock-free seqlock records with bounded-window oldest eviction rather than NGINX's slab LRU allocator.
- In practice, capacity sizing (`zone=name:10m`) behaves comparably for production workloads without cross-worker mutex contention around protocol logic.

## Dynamic DNS Resolution & IPv6
- `resolve` upstream servers retain up to **1,024** resolved addresses per hostname.
- IPv6 client listeners (`[::]:port`, always `ipv6only=on`) and `unix:` sockets work out of the box; IPv6 upstream peers, IPv6 mail clients, IPv6 `listen ... quic`, and `listen` port-range syntax (`addr:port1-port2`) are on the roadmap.

## HTTP/2, Pipelining & Built-In `brotli_static`
- HTTP/1.1 pipelined responses are batched per event-loop tick to minimize syscalls. If a client aborts mid-pipeline, already-generated responses held in the flush buffer may be logged with their full body byte count.
- Idle HTTP/2 upstream keepalive connections are peeked before reuse and discarded cleanly if unexpected data arrived while idle; late `RST_STREAM` frames for previously finished streams are skipped instead of returning `502`.
- **naati** includes built-in `brotli_static on|off|always;` support across HTTP/1.1, HTTP/2, and HTTP/3 without requiring an external C module.

## Security & Signals
- `disable_symlinks off;` is accepted; enabling `disable_symlinks` (`on`, `if_not_owner`) fails closed at `-t`/startup until per-component `openat`/`O_NOFOLLOW` traversal is implemented. Write-side log and temporary opens unconditionally use `O_NOFOLLOW`.
- `SIGHUP` (reload), `SIGUSR1` (log reopen), `SIGQUIT` (graceful drain), and `SIGTERM`/`SIGINT` are implemented; `SIGUSR2`/`SIGWINCH` live binary upgrade is on the roadmap.

## Platform Support
- **Linux only (`io_uring` with automatic `epoll` fallback)** on `amd64` and `arm64`. macOS / BSD `kqueue` and Windows builds are not supported (run inside a Linux container or VM on macOS).
