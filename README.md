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
  <a href="https://github.com/malotho/naati/releases">Releases</a> ·
  <a href="https://http-arena.com/#rescale=1&type=infrastructure&tuned=0">HttpArena</a> ·
  <a href="https://discord.gg/NRCjycufmC">Discord</a> ·
  <a href="https://x.com/naatiproxy">X (@naatiproxy)</a> ·
  <a href="LICENSE">Apache-2.0</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

**naati** runs your existing NGINX 1.x configurations (`nginx.conf`), CLI flags, reload signals, and container layouts directly — delivering high Linux performance and memory-safe request handling in **66,321 lines** (vs **226,994 lines** in NGINX 1.30.8, 71% fewer lines) while matching NGINX wire and log behavior.

Because NGINX 1.x directives are backwards-compatible across releases, **naati** drops into existing NGINX 1.x deployments (1.20–1.30.x) and is continuously verified against the upstream `nginx-tests` suite.

## Drop-In Quickstart

### Docker (1-line swap from official `nginx` images)

Mirrors the official `nginx` container layout (`/etc/nginx/nginx.conf`, `/etc/nginx/conf.d/`, `/etc/nginx/templates/*.template` via `envsubst`, cgroup worker auto-tuning, `/dev/stdout` + `/dev/stderr` logs, `SIGQUIT`, and `/usr/sbin/nginx -> /usr/sbin/naati`):

```dockerfile
# Before: FROM nginx:1.26
FROM ghcr.io/malotho/naati:latest
COPY nginx.conf /etc/nginx/nginx.conf
```

```sh
docker run --rm -p 8080:80 \
  -v "$PWD/nginx.conf:/etc/nginx/nginx.conf:ro" \
  ghcr.io/malotho/naati:latest
```

Existing `nginx -t` and `nginx -s reload` commands work unchanged. Pin versioned tags (e.g. `:0.1.6`, `:0.1.6-unprivileged`) in production; use `ghcr.io/malotho/naati:unprivileged` (UID `101`, port `8080`) for non-root pods.

### Bare Metal / Linux VMs

Download `.deb`, `.rpm`, or pre-built tarballs (with `SHA256SUMS`) from [GitHub Releases](https://github.com/malotho/naati/releases). Install `naati` standalone (`/usr/sbin/naati` + `naati.service`), or add `naati-nginx-compat` for `/usr/sbin/nginx -> /usr/sbin/naati` and `nginx.service`.

## Supported Features

- **Core & lifecycle:** master/worker model, native Linux **`io_uring`** (with automatic `epoll` fallback), zero-downtime `SIGHUP` reload, `SIGUSR1` log reopen, `SIGQUIT` graceful drain, `reuseport`, `worker_cpu_affinity`.
- **Protocols:** HTTP/1.1, HTTP/2 (client & upstream `proxy_http_version 2`), **HTTP/3 & QUIC v1** (automatic Linux UDP GSO), TLS 1.2/1.3 (SNI, session cache/tickets, ALPN, mTLS, OCSP stapling/client OCSP, opt-in kTLS), TCP/UDP `stream` (`ssl_preread`, `pass`), `mail` (SMTP/IMAP/POP3).
- **Upstreams & caching:** `proxy`, `fastcgi`, `grpc`, `memcached`, `uwsgi`, `scgi`; keepalive, dynamic DNS `resolve`/SRV, zones, sticky, consistent hash, trailers, and full HTTP caching (`proxy_cache`, `fastcgi_cache`, `uwsgi_cache`, `scgi_cache`).
- **HTTP modules:** static files, built-in **`brotli_static`**, `gzip`/`gunzip`/`gzip_static`, `rewrite`, `map`/`geo`, `access`, `limit_req`/`limit_conn`, `realip`, `sub_filter`, `addition`, `ssi`, `subrequests`, `auth_request`, `mirror`, `slice`, `dav`, `mp4`, `flv`.

*(Not in scope: OpenResty/Lua modules and dynamic `load_module`. See [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) for the comparison & roadmap, and [Behavioral Notes](https://malotho.github.io/naati/docs/compatibility/behavioral-notes/) for operational details.)*

## Performance Highlights

**naati** separates independent **Third-Party Benchmarks** ([docs/perf/third-party](https://malotho.github.io/naati/docs/perf/third-party/)) from dedicated bare-metal **Own Infrastructure** runs ([docs/perf/own-infrastructure](https://malotho.github.io/naati/docs/perf/own-infrastructure/)).

### Third-Party Benchmarks: HttpArena (`Infrastructure`, 64-Core)

Official independent results on **[http-arena.com](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0)** (AMD Threadripper PRO 3995WX, 64c/128t, Linux `6.17`). **Snapshot `2026-12-03` (`naati v0.1.4`)** — live standings update continuously as new submissions run ([live leaderboard](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) · [`naati` page](https://http-arena.com/frameworks/naati/)):

| Rank | Server | Lang | Overall | HTTP/1.1 | HTTP/2 | HTTP/3 | Pipelined |
|---:|---|---|---:|---:|---:|---:|---:|
| **#1** | `okena` | Assembly | **8,630** | **4,630** | **2,000** | **2,000** | 27.12M |
| **#2** | `agensio` | C++ | **7,280** | 3,808 | 1,757 | 1,715 | 4.96M |
| **#3** | **`naati`** | **Goose** | **7,239** | **4,625 (#2)** | 1,143 | **1,472 (#3)** | **43.03M (#1)** |
| **#4** | `nginx` | C | 4,724 | 3,143 | 674 | 907 | 4.04M |
| **#5** | `fit` | Go | 4,400 | 2,493 | 678 | 1,228 | 8.88M |

**Highlights (`8` Infrastructure medals):** 🥈 **#2 HTTP/1.1** (`4,625` vs `4,630` Assembly `#1`; **+47%** over NGINX), 🥇 **#1 Pipelined** (`43.03M req/s`, **10.7×** NGINX), 🥉 **#3 Overall** (**+53%** over NGINX, beating NGINX on 8/9 scored profiles; NGINX led `Static H/2` at `799k` vs `611k`), 🥉 **#3 HTTP/3** (**2.03×** NGINX `Static H/3`), and the only Infrastructure server holding **1M concurrent connections** (`CON-1M` & `CON-1M-TLS`). See **[Third-Party Benchmarks](https://malotho.github.io/naati/docs/perf/third-party/)** for all 10 Infrastructure entries, latency/RAM, and gRPC numbers.

- **[Web Frameworks Benchmark (`goose/naati`)](https://github.com/the-benchmarker/web-frameworks/pull/10507):** Merged; awaiting next automated leaderboard run.

### Own Infrastructure: Matched Bare-Metal A/B (`naati v0.1.1` vs NGINX `1.30.8`)

Dedicated Vultr Bare Metal (`vbm-4c-32gb`, Xeon E3-1270 v6, Linux `6.8.0`, OpenSSL `3.0.13`), matched Clang `18.1.3` `-O3 -march=native -flto=thin`, identical `nginx.conf`, isolated physical cores (medians of 5 rounds):

| Workload | NGINX `1.30.8` | `naati v0.1.1` | Speedup | Notes |
|---|---:|---:|---:|---|
| Static 1 KB (realistic, `access_log` on) | 42,230 req/s | **131,533 req/s** | **3.11×** | Default realistic config |
| HTTP/1.1 Pipelined (depth 16) | 19,041 req/s | **560,495 req/s** | **29.44×** | 16-deep HTTP/1.1 pipelining |
| HTTP/2 Static (h2c, `h2load`) | 34,247 req/s | **353,915 req/s** | **10.33×** | Multiplexed HTTP/2 |
| TLS 1.3 HTTP/2 (`h2load`) | 36,244 req/s | **283,592 req/s** | **7.82×** | TLS 1.3 over HTTP/2 |
| HTTP Cache HIT (1 KB, `proxy_cache`) | 39,541 req/s | **87,118 req/s** | **2.20×** | Lock-free shared-zone cache |
| gRPC Unary Proxy (h2c / TLS) | 13,299 / 12,079 req/s | **19,673 / 17,342 req/s** | **1.48× / 1.44×** | 30k unary calls × 5 rounds |
| Max-tuned 2w Static 1 KB (`wrk`) | 162,056 req/s (`657 µs` p99) | **257,354 req/s (`405 µs` p99)** | **1.59×** | **38% lower p99** at 2 workers |
| HTTP/2 Reverse Proxy (`h2proxy`) | **42,854 req/s** | 36,439 req/s | **0.85×** | NGINX leads (+18% on H2→H1 proxy) |

See [`PERF.md`](PERF.md) and **[Own Infrastructure Benchmarks](https://malotho.github.io/naati/docs/perf/own-infrastructure/)** for all 3 tracks (including matched GCC `-O2`, all 17 workloads, 64 KB p99 latency, RSS, and ties), plus reproduction commands.

## Build & Verify from Source (Linux)

```sh
make goose                     # build pinned Goose compiler (third_party/GOOSE_VERSION)
make naati                     # -> build/sbin/naati (hardened -O2)
make release                   # -> build/sbin/nginx-release (-O3 -march=native -flto)
make pgo                       # -> build/sbin/nginx-pgo (two-stage PGO)
make unit && make test-shm     # unit & shared-memory tests
```

No Python is used anywhere. C lives only in `native/` as thin OS/library bindings. See [Building from Source](https://malotho.github.io/naati/docs/reference/building-from-source/) for FHS installation flags and [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full `nginx-tests` verification gate.

## Documentation & Community

Full hosted documentation is live at **[malotho.github.io/naati](https://malotho.github.io/naati/)**:

| Document | Description |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | High-level system overview |
| [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) | Improvements over NGINX 1.30.8 and roadmap |
| [`PERF.md`](PERF.md) | Official HttpArena snapshot, bare-metal A/B suites, and local harness |
| [`SECURITY.md`](SECURITY.md) | Security policy, defense-in-depth overview, and vulnerability reporting |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution guidelines, Apache-2.0 terms, and verification bar |

## License

**naati** is open source under the [Apache License 2.0](LICENSE). Join us on [Discord](https://discord.gg/NRCjycufmC) or [X (@naatiproxy)](https://x.com/naatiproxy).
