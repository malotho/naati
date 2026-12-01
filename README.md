<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/naati-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/naati-logo-light.svg" />
    <img src="assets/naati-banner.png" alt="naati" width="420" />
  </picture>
</p>

<p align="center">
  <strong>A faster, more secure drop-in replacement for NGINX written in <a href="https://aardappel.github.io/goose/">Goose</a>.</strong>
</p>

<p align="center">
  <a href="https://malotho.github.io/naati/">Website</a> ·
  <a href="https://discord.gg/NRCjycufmC">Discord</a> ·
  <a href="https://x.com/naatiproxy">X (@naatiproxy)</a> ·
  <a href="LICENSE">Apache-2.0</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

**naati** runs your existing NGINX 1.x configurations (`nginx.conf`), CLI flags, reload signals, and container layouts directly — delivering high Linux performance and memory-safe request handling while matching NGINX wire and log behavior.

Because NGINX 1.x directives are backwards-compatible across releases, **naati** drops into existing NGINX 1.x deployments (including 1.20–1.28 setups as well as 1.30.x) and is continuously verified against the upstream `nginx-tests` suite.

## Drop-In Quickstart

### Docker (1-line swap from official `nginx` images)

The **naati** image mirrors the official `nginx` container layout (`/etc/nginx/nginx.conf`, `/etc/nginx/conf.d/`, `/etc/nginx/templates/*.template` via `envsubst`, cgroup worker auto-tuning, `/usr/share/nginx/html`, `/dev/stdout` + `/dev/stderr` logs, `SIGQUIT` stop signal, and `/usr/sbin/nginx -> /usr/sbin/naati`):

```dockerfile
# Before:
# FROM nginx:1.26

# After:
FROM ghcr.io/malotho/naati:latest
COPY nginx.conf /etc/nginx/nginx.conf
```

Run directly with your existing config:

```sh
docker run --rm -p 8080:80 \
  -v "$PWD/nginx.conf:/etc/nginx/nginx.conf:ro" \
  ghcr.io/malotho/naati:latest
```

Existing `docker exec <container> nginx -t` and `docker exec <container> nginx -s reload` commands continue to work unchanged. For Kubernetes / OpenShift non-root workloads, use the `-unprivileged` tag (listens on port `8080`).

### Bare Metal / Linux VMs

Install the native `.deb` / `.rpm` release package (`naati`) for `/usr/sbin/naati` + `naati.service`, or add the optional `naati-nginx-compat` metapackage to provide `/usr/sbin/nginx -> /usr/sbin/naati` and `nginx.service` pointing at `/etc/nginx/nginx.conf`.

## Supported Features

- **Core & lifecycle:** master/worker model, native Linux **`io_uring`** (with automatic `epoll` fallback), zero-downtime `SIGHUP` reload, `SIGUSR1` log reopen, `SIGQUIT` graceful worker drain, `reuseport`, `worker_cpu_affinity`.
- **Protocols:** HTTP/1.1, HTTP/2 (client & upstream `proxy_http_version 2`), **HTTP/3 & QUIC v1** (with automatic Linux UDP GSO), TLS 1.2/1.3 (SNI, session cache/tickets, ALPN, mTLS, OCSP stapling/client OCSP, opt-in kTLS), TCP/UDP `stream` (with `ssl_preread` and `pass`), `mail` (SMTP/IMAP/POP3).
- **Upstreams & caching:** `proxy`, `fastcgi`, `grpc`, `memcached`, `uwsgi`, `scgi`; keepalive, dynamic DNS `resolve`/SRV, zones, sticky, consistent hash, trailers, and full HTTP caching (`proxy_cache`, `fastcgi_cache`, `uwsgi_cache`, `scgi_cache`).
- **HTTP modules:** static files, built-in **`brotli_static`**, `gzip`/`gunzip`/`gzip_static`, `rewrite`, `map`/`geo`, `access`, `limit_req`/`limit_conn`, `realip`, `sub_filter`, `addition`, `ssi`, `subrequests`, `auth_request`, `mirror`, `slice`, `dav`, `mp4`, `flv`.

*(Not currently in scope: OpenResty/Lua modules and dynamic `load_module`. See [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) for improvements over NGINX 1.30.8 and the roadmap, and [`DEVIATIONS.md`](DEVIATIONS.md) for exact behavioral differences.)*

## Performance & Benchmarking

Published performance results for **naati** are based exclusively on the independent **[HttpArena](https://github.com/MDA2AV/HttpArena)** (`Infrastructure` category) benchmark submission rather than self-reported VM or local loopback numbers.

See [`PERF.md`](PERF.md) for the HttpArena benchmarking policy and local comparison scripts against NGINX 1.30.8.

## Build from Source (Linux)

```sh
make goose                     # pinned Goose compiler (third_party/GOOSE_VERSION)
make naati                     # -> build/sbin/naati (hardened GCC -O2)
make release                   # -> build/sbin/nginx-release (Clang/GCC -O3 -march=native -flto)
make pgo                       # -> build/sbin/nginx-pgo (two-stage PGO)
```

To build with standard Linux FHS drop-in paths:

```sh
make naati \
  PREFIX=/etc/nginx \
  CONF_PATH=/etc/nginx/nginx.conf \
  ERROR_LOG_PATH=/var/log/nginx/error.log \
  PID_PATH=/run/nginx.pid
sudo make install NGINX_COMPAT=1
```

## Verification

```sh
tools/build-nginx.sh           # reference NGINX -> build/ref
tools/build-nginx-min.sh       # reference with matching module set -> build/ref-min
make nginx                     # -> build/sbin/nginx
make debug                     # -> build/sbin/nginx-debug
make unit && make test-shm     # unit & shared-memory tests
tests/cli/cli.sh               # CLI vs reference
tests/conf/syntax.sh           # nginx -t / -T vs reference
tests/proc/lifecycle.sh        # master/worker lifecycle vs reference
tests/nginx-tests/run.sh build/ref-min/sbin/nginx ref-min 4
tests/nginx-tests/run.sh build/sbin/nginx cand 4
tests/nginx-tests/compare.sh cand ref-min ref-min
```

No Python is used anywhere. C lives only in `native/` as thin OS/library bindings.

## Documentation

Full hosted documentation is live at **[malotho.github.io/naati](https://malotho.github.io/naati/)**. Repository documents:

| Document | Description |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | High-level system overview and repository layout |
| [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) | Improvements over NGINX 1.30.8 and roadmap |
| [`PERF.md`](PERF.md) | HttpArena benchmarking policy and local profiling harness |
| [`SECURITY.md`](SECURITY.md) | Security policy, defense-in-depth overview, and vulnerability reporting |
| [`docs/PARITY.md`](docs/PARITY.md) | `nginx-tests` compatibility scoreboard and suite status |
| [`DEVIATIONS.md`](DEVIATIONS.md) | Known behavioral differences from NGINX 1.30.8 |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution guidelines, Apache-2.0 terms, and verification bar |

## License

**naati** is open source under the [Apache License 2.0](LICENSE).

For contributions, see [`CONTRIBUTING.md`](CONTRIBUTING.md); for security reports, see [`SECURITY.md`](SECURITY.md).

## Community

- **Website:** https://malotho.github.io/naati/
- **GitHub:** https://github.com/malotho/naati
- **Discord:** https://discord.gg/NRCjycufmC
- **X:** https://x.com/naatiproxy
