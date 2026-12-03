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
  <a href="https://github.com/malotho/naati/releases"><img src="https://img.shields.io/github/v/release/malotho/naati?style=flat-square" alt="Latest Release" /></a>
  <a href="https://github.com/malotho/naati/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/malotho/naati/ci.yml?branch=main&amp;style=flat-square&amp;label=CI" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue?style=flat-square" alt="Apache-2.0 License" /></a>
  <a href="https://malotho.github.io/naati/"><img src="https://img.shields.io/badge/Docs-malotho.github.io%2Fnaati-0ea5e9?style=flat-square" alt="Documentation" /></a>
  <br />
  <a href="https://http-arena.com/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h1.json&amp;style=flat-square" alt="HTTP Arena H/1.1" /></a>
  <a href="https://http-arena.com/board/http2/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h2.json&amp;style=flat-square" alt="HTTP Arena H/2" /></a>
  <a href="https://http-arena.com/board/http3/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h3.json&amp;style=flat-square" alt="HTTP Arena H/3" /></a>
</p>

<p align="center">
  <a href="https://malotho.github.io/naati/">Docs</a> ·
  <a href="https://github.com/malotho/naati/releases">Releases</a> ·
  <a href="https://http-arena.com/frameworks/naati/">HttpArena</a> ·
  <a href="https://discord.gg/NRCjycufmC">Discord</a> ·
  <a href="https://x.com/naatiproxy">X (@naatiproxy)</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

**naati** runs your existing NGINX 1.x configurations (`nginx.conf`), CLI flags, reload signals, and container layouts directly — delivering high Linux performance and memory-safe request handling in **66,321 lines** (vs **226,994 lines** in NGINX 1.30.8, 71% fewer lines), continuously verified against upstream `nginx-tests`.

## Drop-In Quickstart

### Docker (1-Line Swap)

Mirrors the official `nginx` layout (`/etc/nginx/nginx.conf`, `/etc/nginx/conf.d/`, `/etc/nginx/templates/*.template` via `envsubst`, cgroup worker auto-tuning, stdout/stderr logs, `SIGQUIT`, and `/usr/sbin/nginx -> /usr/sbin/naati`):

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

Existing `nginx -t` and `nginx -s reload` commands work unchanged. Pin versioned tags (e.g. `:0.1.6`, `:0.1.6-unprivileged`) in production; use `ghcr.io/malotho/naati:unprivileged` (UID `101`, port `8080`) for non-root Kubernetes / OpenShift pods.

### Linux Packages (`.deb`, `.rpm`, Tarballs)

Download verified packages and `SHA256SUMS` from [GitHub Releases](https://github.com/malotho/naati/releases). Install `naati` standalone (`/usr/sbin/naati` + `naati.service`), or add `naati-nginx-compat` for `/usr/sbin/nginx -> /usr/sbin/naati` and `nginx.service`.

## Performance (HttpArena)

Independent 64-core benchmarks by **[HttpArena](https://http-arena.com/frameworks/naati/)** (`Infrastructure` category — live rank badges above auto-update from `http-arena.com`; highlights below reflect the `2026-12-03` snapshot of `naati v0.1.4` on the [live Infrastructure board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0)):

- **8 Official Achievements (`🥇 1 Gold · 🥈 3 Silver · 🥉 4 Bronze`):** [🥇 Pipelined (`#1/10`)](https://http-arena.com/board/pipelined/#type=infrastructure&tuned=0) · [🥈 HTTP/1.1 (`#2/10`)](https://http-arena.com/#type=infrastructure&tuned=0) · [🥈 Baseline (`#2/10`)](https://http-arena.com/board/baseline/#type=infrastructure&tuned=0) · [🥈 JSON TLS (`#2/8`)](https://http-arena.com/board/json-tls/#type=infrastructure&tuned=0) · [🥉 HTTP/3 (`#3/7`)](https://http-arena.com/board/http3/#type=infrastructure&tuned=0) · [🥉 Short-lived (`#3/10`)](https://http-arena.com/board/short-lived/#type=infrastructure&tuned=0) · [🥉 Baseline H/3 (`#3/7`)](https://http-arena.com/board/baseline-h3/#type=infrastructure&tuned=0) · [🥉 Static TLS (`#3/8`)](https://http-arena.com/board/static-tls/#type=infrastructure&tuned=0).
- **Scale & Protocols:** [**🥉 #3 Overall Infrastructure**](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0), only Infrastructure server holding **1,000,000 concurrent connections** (`CON-1M` & `CON-1M-TLS`, sub-ms p99), **Unary gRPC** (`~6.5M req/s`, [gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)), and **96.9% HTTP/1.1 compliance** ([`naati` report](https://http-arena.com/frameworks/naati/)).

| Head-to-Head vs. NGINX | Highlight (`naati` vs. `nginx`) | Live on HttpArena |
|---|---|---|
| **Overall Composite** | **+53%** (wins 8 of 9 scored profiles) | [Overall Board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/1.1 & TLS** | **+47%** composite · **>50% less RAM** · **1.29–1.37×** TLS | [HTTP/1.1 Board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |
| **Pipelined** | **10.7×** throughput (**🥇 #1 Infrastructure**, `43M req/s`) | [Pipelined Board](https://http-arena.com/board/pipelined/#type=infrastructure&tuned=0) |
| **HTTP/2** | **+70%** composite (**3.8×** Baseline; NGINX leads Static at `0.76×`) | [HTTP/2 Board](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/3** | **+62%** composite (**2.0×** Static · **1.36×** Baseline) | [HTTP/3 Board](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) |

See live scores, latency distributions, and side-by-side charts on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) and [**Compare (`#naati`)**](https://http-arena.com/compare/all/#naati), or view [Third-Party Benchmarks](https://malotho.github.io/naati/docs/perf/third-party/) *(also merged in [Web Frameworks Benchmark #10507](https://github.com/the-benchmarker/web-frameworks/pull/10507), awaiting next automated run)*.

## Supported Features

- **Core & lifecycle:** master/worker model, native Linux **`io_uring`** (automatic `epoll` fallback), zero-downtime `SIGHUP` reload, `SIGUSR1` log reopen, `SIGQUIT` graceful drain, `reuseport`, `worker_cpu_affinity`.
- **Protocols:** HTTP/1.1, HTTP/2 (client & upstream `proxy_http_version 2`), **HTTP/3 & QUIC v1** (automatic Linux UDP GSO), TLS 1.2/1.3 (SNI, session cache/tickets, ALPN, mTLS, OCSP stapling/client OCSP, opt-in kTLS), TCP/UDP `stream` (`ssl_preread`, `pass`), `mail` (SMTP/IMAP/POP3).
- **Upstreams & caching:** `proxy`, `fastcgi`, `grpc`, `memcached`, `uwsgi`, `scgi`; keepalive, dynamic DNS `resolve`/SRV, zones, sticky, consistent hash, trailers, and full HTTP caching (`proxy_cache`, `fastcgi_cache`, `uwsgi_cache`, `scgi_cache`).
- **HTTP modules:** static files, built-in **`brotli_static`**, `gzip`/`gunzip`/`gzip_static`, `open_file_cache`, `rewrite`, `map`/`geo`, `access`, `limit_req`/`limit_conn`, `realip`, `sub_filter`, `addition`, `ssi`, `subrequests`, `auth_request`, `mirror`, `slice`, `dav`, `mp4`, `flv`.

*(Out of scope: OpenResty/Lua modules and dynamic `load_module`. See [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) for the roadmap and [Behavioral Notes](https://malotho.github.io/naati/docs/compatibility/behavioral-notes/) for operational details.)*

## Build from Source (Linux)

```sh
make goose                     # build pinned Goose compiler (third_party/GOOSE_VERSION)
make naati                     # -> build/sbin/naati (hardened -O2)
make release                   # -> build/sbin/nginx-release (-O3 -march=native -flto)
make pgo                       # -> build/sbin/nginx-pgo (two-stage PGO)
make unit && make test-shm     # unit & shared-memory tests
```

No Python is used anywhere. C lives only in `native/` as thin OS/library bindings. See [Building from Source](https://malotho.github.io/naati/docs/reference/building-from-source/) for FHS installation flags and [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full `nginx-tests` gate.

## Documentation

Full documentation is live at **[malotho.github.io/naati](https://malotho.github.io/naati/)**:

| Document | Description |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | High-level system overview |
| [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) | Improvements over NGINX 1.30.8 and roadmap |
| [`PERF.md`](PERF.md) | Bare-metal A/B results, HttpArena links, and local harness |
| [`SECURITY.md`](SECURITY.md) | Security policy, defense-in-depth overview, and vulnerability reporting |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution guidelines, Apache-2.0 terms, and verification bar |

## License

**naati** is open source under the [Apache License 2.0](LICENSE). Join the community on [Discord](https://discord.gg/NRCjycufmC) or [X (@naatiproxy)](https://x.com/naatiproxy).
