---
title: Behavioral Notes
description: "Operational differences to know before migrating from NGINX 1.30.8 to naati, including cache format, zones, IPv6, and signals."
weight: 4
---

**naati** targets drop-in behavioral parity with NGINX 1.30.8 on the wire, in CLI output, and in logs. Keep these practical operational differences in mind when migrating:

## On-Disk HTTP Cache Format
- **naati** uses its own crash-safe binary format for `proxy_cache_path`, `fastcgi_cache_path`, `uwsgi_cache_path`, and `scgi_cache_path` files.
- Always start **naati** with a clean cache directory rather than reusing cached files written by NGINX.
- Temporary cache writes are created inside the cache directory so renames remain atomic on the same filesystem.
- `max_size` accounts file sizes rounded to 4 KB filesystem blocks.
- Shared cache metadata tracks the updating worker PID while an entry is refreshing (`UPDATING`), allowing sibling workers and the cache manager to immediately reclaim stale updating locks and leaked refcounts if a worker crashes (`SIGKILL`) instead of waiting for `proxy_cache_lock_age` expiry or restart.

## Media Streaming (`mp4` & `flv`)
- `mp4;` caps scanned `trak` atoms at **256** and kept tracks at **64**, returning `500` for files exceeding those bounds to prevent unbounded memory growth on malformed inputs.
- `flv;` requests with a `?start=` byte offset enforce single-range responses (matching `mp4` and `slice`); multi-range requests fall back cleanly to a streamed `200 OK` rather than buffering multiple ranges in RAM.

## Shared-Memory Zones & Buffering
- Shared-memory zones (TLS session cache, OCSP cache, sticky `learn`, `limit_req`/`limit_conn`, and HTTP cache keys zones) use a lock-free fixed-capacity layout rather than NGINX's global LRU slab allocator. Size `zone=name:size` with normal operational headroom.
- Buffered upstream responses stay in memory up to configured buffer limits rather than spilling to `*_temp_path` files on disk.

## Dynamic DNS Resolution, IPv6 & Syslog
- `resolve` upstream peer capacity scales with the configured upstream `zone` size (up to **1,024** resolved addresses per hostname).
- Full dual-stack IPv4/IPv6 support works across HTTP/1.1, HTTP/2, HTTP/3 (QUIC), `stream` (TCP and UDP), `mail` (including `ip6.arpa` PTR and `PROXY TCP6`), DNS `resolver`, upstreams (including `resolve` zones, `proxy_bind`, and keepalive), OCSP responders with multi-address failover, UDP `syslog`, `ipv6only=on|off`, and `listen` port ranges (`addr:port1-port2`).
- `syslog:` logging supports UDP targets (`syslog:server=host:port`); Unix domain socket syslog (`server=unix:`) is not yet supported.

## HTTP/2, HTTP/3, Pipelining & Built-In `brotli_static`
- HTTP/1.1 pipelined responses are coalesced when buffered. If a client aborts mid-pipeline, already-generated responses may be logged with their full body byte count.
- Reused HTTP/2 upstream keepalive connections handle late `RST_STREAM` frames for completed streams cleanly instead of returning spurious `502` responses.
- QUIC v1 / HTTP/3 server transport parameters advertise `max_udp_payload_size = 16200` (RFC 9000 §18.2, matching the 4×16,200 B UDP GSO train ceiling) rather than NGINX's `65527`, and incoming UDP datagrams above 16,384 bytes are discarded.
- Over HTTP/3 (QUIC), `$http_host` is populated from the `:authority` pseudo-header (consistent with HTTP/2), whereas NGINX 1.30 populates only `$host` and leaves `$http_host` empty when no literal `Host` header field is sent.
- **naati** includes built-in `brotli_static on|off|always;` support across HTTP/1.1, HTTP/2, and HTTP/3 without requiring an external C module.
- `open_file_cache` caches file metadata and lookup errors in a 512-slot 2-way per-worker table revalidated after `open_file_cache_valid`, without holding open file descriptors; replaced files are therefore served with current content immediately rather than continuing to serve the old inode until revalidation.

## Security, Directives & Signals
- `worker_processes auto;` and `worker_cpu_affinity auto;` read the process CPU affinity mask (`sched_getaffinity`) so containerized and cpuset-pinned deployments spawn and pin workers strictly to the allowed CPUs rather than all host cores.
- `disable_symlinks off;` is accepted; enabling `disable_symlinks` (`on`, `if_not_owner`) fails closed at `-t` and startup. Write-side log and temporary opens avoid following symlinks.
- `load_module`, `ssl_ech_file`, and OpenSSL `engine:` private keys are not supported in default builds and fail closed at `-t`, startup, and reload. Third-party Goose modules can be compiled in at build time with `make ADD_MODULES=<dir1>,<dir2>` (analogous to NGINX's `./configure --add-module=<dir>`): in binaries built with `ADD_MODULES`, `load_module` accepts only the `.so` basenames declared by the modules compiled into that binary (enforcing NGINX's top-level placement check before any block and rejecting duplicate loads) and continues to fail closed for every other module. Non-default values of `aio` (`off`), `directio` (`off`), `keepalive_min_timeout` (`0`), `add_header_inherit` (`on`), and `add_trailer_inherit` (`on`) are rejected at `-t`; `ssl_early_data` and `ssl_certificate_compression` are accepted with a startup warning.
- `SIGHUP` (reload), `SIGUSR1` (log reopen), `SIGQUIT` (graceful drain), and `SIGTERM`/`SIGINT` are implemented; `SIGUSR2`/`SIGWINCH` live binary upgrade is on the roadmap.
- Error log lines format process/thread IDs as `<pid>#0:` (matching NGINX built without `--with-threads`).
- When no `user` directive is configured and running as root, workers drop privileges to the compiled-in default user (`--user`), falling back to `nobody` if that user does not exist on the host.
- Buffered `access_log` (`buffer=` and `flush=`) holds lines in a per-file buffer (capped at 16 MiB per log file) and flushes when full, on the `flush=` timer, on `SIGUSR1`, or on worker exit. Multiple `access_log` directives referencing the same path with different buffering options open independent file descriptors/buffers rather than failing at `-t`.
- Under default `lingering_close on;`, once the closing response finishes transmitting and `SHUT_WR` is queued, **naati** caps post-shutdown drained bytes per connection (128 KB normally, 32 KB above 1,024 active worker connections) and writes the access log upon entering lingering close, preventing multi-megabyte upload floods from pinning sockets and memory for `lingering_time`. Configure `lingering_close always;` for uncapped draining up to `lingering_time`.
- Client HTTP/1.1 chunked request bodies enforce a per-request framing-overhead budget (`sum(64 - chunk_size) <= 65536` for non-final chunks smaller than 64 bytes, plus chunk extensions, leading zeros, and trailers), returning `400 Bad Request` on pathological tiny-chunk floods. Upstream chunked responses are unaffected.

## Platform Support
- **Linux only (`io_uring` with automatic `epoll` fallback)** on `amd64` and `arm64`. macOS / BSD `kqueue` and Windows builds are not supported (run inside a Linux container or VM on macOS).
