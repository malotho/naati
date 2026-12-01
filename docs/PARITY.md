# Parity Scoreboard

Measured against the pinned upstream [`nginx-tests`](https://github.com/nginx/nginx-tests) suite (`cf2b5bf`, recorded in [`third_party/NGINX_TESTS_VERSION`](../third_party/NGINX_TESTS_VERSION)) and like-for-like NGINX 1.30.8 (`ref-min`, compiled from [`tools/modules.conf`](../tools/modules.conf)) on Linux 6.8 ARM64 under live `io_uring`.

> Note: Running `tests/nginx-tests/compare.sh <label> ref-min ref-min` (or passing `ref-1.30.8` as the third argument once built) regenerates a minimal scoreboard into this file locally and exits non-zero if any in-scope file differs from `ref-min`.

## Suite Summary

| Suite | Result | Scope |
|---|---|---|
| **Pinned `nginx-tests` (`cf2b5bf`)** | **429 pass**, 76 skip, 7 fail *(of 512 total)* | Full HTTP/1.1, HTTP/2, HTTP/3 (QUIC), TLS, upstreams, cache, stream, mail |
| **CLI differential (`tests/cli/cli.sh`)** | **15 / 15 PASS** | `-v`, `-V`, `-h`, `-?`, `-vV`, bad options, `-s`, `-p`, `-e`, `-c`, `-g` vs NGINX 1.30.8 |
| **Config syntax (`tests/conf/syntax.sh`)** | **59 `-t` + `-T` PASS** | Directive validation, `-t`, and `-T` dump output vs NGINX 1.30.8 |
| **Process lifecycle (`tests/proc/lifecycle.sh`)** | **PASS** | Daemon startup, `SIGHUP` reload, `SIGUSR1` log reopen, and `SIGQUIT` graceful shutdown |
| **Goose unit tests (`make unit`, `-DGS_DEBUG=1`)** | **PASS** | Runtime-checked parser/time/core unit checks |
| **Shared-memory tests (`make test-shm`, `-DGS_DEBUG=1`)** | **4 / 4 PASS** | Atomics, seqlock, PID lock, and dead-PID force-unlock recovery |

## Remaining `nginx-tests` Differences vs `ref-min` (`449` Pass)

Every remaining difference against `ref-min` maps directly to a documented item in [`DEVIATIONS.md`](../DEVIATIONS.md):

- **IPv6 upstream / AAAA resolver (`6` failures):** `http_resolver_aaaa.t`, `http_resolver_ipv4.t`, `upstream_resolve.t`, `upstream_service.t`, `stream_upstream_resolve.t`, `stream_upstream_service.t` — upstream connections are currently IPv4/Unix only.
- **IPv6 `proxy_pass` upstream target skips (`12` skips):** `access.t`, `geo_ipv6.t`, `proxy_protocol_ipv6.t`, `proxy_ssl_name.t`, `stream_access.t`, `stream_geo_ipv6.t`, `stream_proxy_protocol_ipv6.t`, `stream_realip.t`, `stream_ssl_realip.t`, `stream_variables.t`, `upstream_ip_hash_ipv6.t`, `userid.t` — while IPv6 client listeners are supported, these tests configure `proxy_pass` to `[::1]` and skip via `try_run('no inet6 support')` because IPv6 upstream targets are currently rejected at config validation.
- **Listen port-range syntax (`1` failure):** `http_listen.t` — `listen addr:port1-port2` range syntax is not yet implemented.
- **`disable_symlinks` (`1` skip):** `http_disable_symlinks.t` — `disable_symlinks off;` is accepted while `on`/`if_not_owner` fail closed at `-t`, causing the test to skip via `try_run('no disable_symlinks')`.
