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
  <a href="https://discord.gg/NRCjycufmC">Discord</a> ·
  <a href="https://x.com/naatiproxy">X (@naatiproxy)</a> ·
  <a href="LICENSE">Apache-2.0</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

**naati** runs your existing NGINX 1.x configurations (`nginx.conf`), CLI flags, reload signals, and container layouts directly — delivering high Linux performance and memory-safe request handling in **66,097 lines** (vs **226,994 lines** in NGINX 1.30.8, 71% fewer lines) while matching NGINX wire and log behavior.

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

Existing `nginx -t` and `nginx -s reload` commands work unchanged. Pin versioned tags (e.g. `:0.1.5`, `:0.1.5-unprivileged`) in production; use `ghcr.io/malotho/naati:unprivileged` (UID `101`, port `8080`) for non-root pods.

### Bare Metal / Linux VMs

Download `.deb`, `.rpm`, or pre-built tarballs (with `SHA256SUMS`) from [GitHub Releases](https://github.com/malotho/naati/releases). Install `naati` standalone (`/usr/sbin/naati` + `naati.service`), or add `naati-nginx-compat` for `/usr/sbin/nginx -> /usr/sbin/naati` and `nginx.service`.

## Supported Features

- **Core & lifecycle:** master/worker model, native Linux **`io_uring`** (with automatic `epoll` fallback), zero-downtime `SIGHUP` reload, `SIGUSR1` log reopen, `SIGQUIT` graceful drain, `reuseport`, `worker_cpu_affinity`.
- **Protocols:** HTTP/1.1, HTTP/2 (client & upstream `proxy_http_version 2`), **HTTP/3 & QUIC v1** (automatic Linux UDP GSO), TLS 1.2/1.3 (SNI, session cache/tickets, ALPN, mTLS, OCSP stapling/client OCSP, opt-in kTLS), TCP/UDP `stream` (`ssl_preread`, `pass`), `mail` (SMTP/IMAP/POP3).
- **Upstreams & caching:** `proxy`, `fastcgi`, `grpc`, `memcached`, `uwsgi`, `scgi`; keepalive, dynamic DNS `resolve`/SRV, zones, sticky, consistent hash, trailers, and full HTTP caching (`proxy_cache`, `fastcgi_cache`, `uwsgi_cache`, `scgi_cache`).
- **HTTP modules:** static files, built-in **`brotli_static`**, `gzip`/`gunzip`/`gzip_static`, `rewrite`, `map`/`geo`, `access`, `limit_req`/`limit_conn`, `realip`, `sub_filter`, `addition`, `ssi`, `subrequests`, `auth_request`, `mirror`, `slice`, `dav`, `mp4`, `flv`.

*(Not in scope: OpenResty/Lua modules and dynamic `load_module`. See [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) for the comparison & roadmap, and [Behavioral Notes](https://malotho.github.io/naati/docs/compatibility/behavioral-notes/) for operational details.)*

## Performance Highlights

**naati** separates dedicated bare-metal **Own Infrastructure** results ([docs/perf/own-infrastructure](https://malotho.github.io/naati/docs/perf/own-infrastructure/)) from independent **Third-Party Benchmarks** ([docs/perf/third-party](https://malotho.github.io/naati/docs/perf/third-party/)).

### Self-Hosted HttpArena Harness (6-Core Bare Metal, 9 Scored Profiles)

Measured on Vultr Bare Metal `vbm-6c-32gb` (Xeon E-2286G, Ubuntu 24.04, Linux `6.17.0-22-generic`, `3c/6t` vs `3c/6t`) using [HttpArena](https://github.com/http-arena/HttpArena)'s `scripts/benchmark.sh`:

| Rank | Server | Lang | Raw `/9,000` | `baseline` | `pipelined` | `baseline-h2` | `baseline-h3` |
|---:|---|---|---:|---:|---:|---:|---:|
| **#1** | **okena** | x86-64 Asm | **8,337** | 515.5k | 3.67M | **2.89M** | **974.8k** |
| **#2** | **naati-tuned** | **Goose** | **7,033** | **603.8k** | 6.965M | 2.04M | 791.9k |
| **#3** | **agensio** | C++ | **6,869** | 418.7k | 684.6k | 2.44M | 921.7k |
| **#4** | **naati** *(PR `#1906`)* | **Goose** | **6,857** | 518.4k | **6.975M** | 2.04M | 803.9k |
| **#5** | **nginx** *(1.31.4 `-O3`)* | C | **4,489** | 399.3k | 483.4k | 350.0k | 680.2k |

`naati-tuned` (`v0.1.1`, Clang PGO) placed **#2 overall** — beating C++ `agensio`, beating tuned NGINX `1.31.4` on 8/9 profiles (**+56.7% composite**; NGINX led `static-h3`), and beating x86-64 Assembly `okena` on all 3 HTTP/1.1 profiles.

### Matched Bare-Metal Drop-In A/B (`naati v0.1.1` vs NGINX `1.30.8`)

Dedicated Vultr Bare Metal (`vbm-4c-32gb`, Xeon E3-1270 v6, Linux `6.8.0`, OpenSSL `3.0.13`), matched Clang `18.1.3` `-O3 -march=native -flto=thin`, identical `nginx.conf`, isolated physical cores (medians of 5 interleaved rounds):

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

### Third-Party Benchmarks

- **[HttpArena (`Infrastructure`)](https://github.com/http-arena/HttpArena/pull/1906):** CI validated 100% green, queued for official 64-core AMD Threadripper PRO 3995WX run.
- **[Web Frameworks Benchmark (`goose/naati`)](https://github.com/the-benchmarker/web-frameworks/pull/10507):** Merged; awaiting next automated leaderboard run.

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
| [`PERF.md`](PERF.md) | Full bare-metal benchmarks, third-party submissions, and local harness |
| [`SECURITY.md`](SECURITY.md) | Security policy, defense-in-depth overview, and vulnerability reporting |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution guidelines, Apache-2.0 terms, and verification bar |

## License

**naati** is open source under the [Apache License 2.0](LICENSE). Join us on [Discord](https://discord.gg/NRCjycufmC) or [X (@naatiproxy)](https://x.com/naatiproxy).
