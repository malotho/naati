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

**naati** runs your existing NGINX 1.x configurations (`nginx.conf`), CLI flags, reload signals, and container layouts directly — delivering high Linux performance and memory-safe request handling in **62,899 lines** (vs **226,994 lines** in NGINX 1.30.8, 72% fewer lines) while matching NGINX wire and log behavior.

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

Existing `docker exec <container> nginx -t` and `docker exec <container> nginx -s reload` commands continue to work unchanged. For Kubernetes / OpenShift non-root workloads, use the `:unprivileged` (or `<version>-unprivileged`) tag (listens on port `8080`).

### Bare Metal / Linux VMs

Install the native `.deb` / `.rpm` release package (`naati`) for `/usr/sbin/naati` + `naati.service`, or add the optional `naati-nginx-compat` metapackage to provide `/usr/sbin/nginx -> /usr/sbin/naati` and `nginx.service` pointing at `/etc/nginx/nginx.conf`.

## Supported Features

- **Core & lifecycle:** master/worker model, native Linux **`io_uring`** (with automatic `epoll` fallback), zero-downtime `SIGHUP` reload, `SIGUSR1` log reopen, `SIGQUIT` graceful worker drain, `reuseport`, `worker_cpu_affinity`.
- **Protocols:** HTTP/1.1, HTTP/2 (client & upstream `proxy_http_version 2`), **HTTP/3 & QUIC v1** (with automatic Linux UDP GSO), TLS 1.2/1.3 (SNI, session cache/tickets, ALPN, mTLS, OCSP stapling/client OCSP, opt-in kTLS), TCP/UDP `stream` (with `ssl_preread` and `pass`), `mail` (SMTP/IMAP/POP3).
- **Upstreams & caching:** `proxy`, `fastcgi`, `grpc`, `memcached`, `uwsgi`, `scgi`; keepalive, dynamic DNS `resolve`/SRV, zones, sticky, consistent hash, trailers, and full HTTP caching (`proxy_cache`, `fastcgi_cache`, `uwsgi_cache`, `scgi_cache`).
- **HTTP modules:** static files, built-in **`brotli_static`**, `gzip`/`gunzip`/`gzip_static`, `rewrite`, `map`/`geo`, `access`, `limit_req`/`limit_conn`, `realip`, `sub_filter`, `addition`, `ssi`, `subrequests`, `auth_request`, `mirror`, `slice`, `dav`, `mp4`, `flv`.

*(Not currently in scope: OpenResty/Lua modules and dynamic `load_module`. See [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) for improvements over NGINX 1.30.8 and the roadmap, and [Behavioral Notes](https://malotho.github.io/naati/docs/compatibility/behavioral-notes/) for operational differences.)*

## Performance & Benchmarking

**naati** separates **Own Infrastructure** bare-metal measurements ([docs/perf/own-infrastructure](https://malotho.github.io/naati/docs/perf/own-infrastructure/)) from independent **Third-Party Benchmarks** ([docs/perf/third-party](https://malotho.github.io/naati/docs/perf/third-party/)).

### Self-Hosted HttpArena Infrastructure Harness (Top-3 Podium Head-to-Head)

Measured using **[HttpArena](https://github.com/http-arena/HttpArena)**'s exact `scripts/benchmark.sh` (`gcannon`, `wrk`, `h2load`, `h2load-h3`, all 9 scored Infrastructure profiles, `RUNS=3 × 5 s`) on dedicated Vultr Bare Metal **`vbm-6c-32gb`** (**Intel Xeon E-2286G** @ 4.00 GHz, 6c/12t, 32 GiB RAM, Ubuntu 24.04.5 LTS, **Linux `6.17.0-22-generic`**, `3c/6t` server vs `3c/6t` loadgen):

| Rank | Server | Lang | Raw `/9,000` | `baseline` | `pipelined` | `limited-conn` | `json-tls` | `static-tls` | `baseline-h2` | `static-h2` | `baseline-h3` | `static-h3` |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **#1** | **okena** | x86-64 Asm | **8,337** | 515.5k | 3.67M | 418.7k | **170.3k** | **121.2k** | **2.89M** | **314.9k** | **974.8k** | **144.2k** |
| **#2** | **naati-tuned** | **Goose** | **7,033** | **603.8k** | 6.97M | **437.4k** | 149.7k | 111.9k | 2.04M | 133.6k | 791.9k | 41.8k |
| **#3** | **agensio** | C++ | **6,869** | 418.7k | 684.6k | 373.1k | 147.7k | 108.2k | 2.44M | 265.0k | 921.7k | 120.1k |
| **#4** | **naati** *(PR `#1906`)* | **Goose** | **6,857** | 518.4k | **6.97M** | 427.4k | 149.0k | 109.3k | 2.04M | 134.5k | 803.9k | 41.6k |
| **#5** | **nginx** *(1.31.4 `-O3`)* | C | **4,489** | 399.3k | 483.4k | 346.2k | 123.4k | 88.4k | 350.0k | 107.3k | 680.2k | 50.8k |

`naati-tuned` (`v0.1.1`, Clang two-stage PGO) placed **#2 overall** — beating C++ `agensio`, beating tuned NGINX `1.31.4` on 8/9 profiles (**+56.7% composite**; NGINX led `static-h3`), and beating x86-64 Assembly `okena` on all 3 HTTP/1.1 connection profiles (`baseline` +17%, `pipelined` 1.90×, `limited-conn` +4.5%).

### Bare-Metal Drop-In A/B: `naati v0.1.1` vs NGINX `1.30.8`

Measured on a dedicated Vultr Bare Metal host (`vbm-4c-32gb`, Intel Xeon E3-1270 v6 @ 3.80 GHz, 4c/8t, 32 GiB RAM, Ubuntu 24.04 LTS, Linux `6.8.0-151-generic`, OpenSSL `3.0.13`) with **matched Clang `18.1.3` `-O3 -march=native -flto=thin`** builds, identical `nginx.conf`, separate physical cores (`CPU 0` server vs `CPU 1` load generator), 5 interleaved rounds × 6 s (medians):

| Workload | NGINX `1.30.8` | `naati v0.1.1` | Speedup | Notes |
|---|---:|---:|---:|---|
| Static 1 KB (realistic, `access_log` on) | 42,230 req/s | **131,533 req/s** | **3.11×** | Default realistic config |
| Static 1 KB (tuned, `access_log off`) | 54,173 req/s | **131,140 req/s** | **2.42×** | `open_file_cache` on |
| Many-URI static (1,000 files) | 43,384 req/s | **83,641 req/s** | **1.93×** | Multi-URI routing & file cache |
| HTTP/1.1 Pipelined (depth 16) | 19,041 req/s | **560,495 req/s** | **29.44×** | Batched `io_uring` pipeline writes |
| HTTP/2 Static (h2c, `h2load`) | 34,247 req/s | **353,915 req/s** | **10.33×** | Multiplexed HTTP/2 fast path |
| TLS 1.3 HTTP/2 (`h2load`) | 36,244 req/s | **283,592 req/s** | **7.82×** | Pure-Goose TLS 1.3 framing + `libcrypto` AEAD |
| TLS 1.3 HTTP/1.1 Keepalive | 33,222 req/s | **87,664 req/s** | **2.64×** | Shared system OpenSSL `3.0.13` |
| HTTP Cache HIT (1 KB, `proxy_cache`) | 39,541 req/s | **87,118 req/s** | **2.20×** | Lock-free shared-zone cache |
| gRPC Unary Proxy (h2c / TLS) | 13,299 / 12,079 req/s | **19,673 / 17,342 req/s** | **1.48× / 1.44×** | 30k unary calls × 5 rounds |
| Max-tuned 2w Static 1 KB (`wrk --latency`) | 162,056 req/s (`657 µs` p99) | **257,354 req/s (`405 µs` p99)** | **1.59×** | **38% lower p99** at 2 workers |
| Max-tuned 2w Static 64 KB (`wrk --latency`) | 76,868 req/s (`37.58 ms` p99) | 75,873 req/s (**`1.32 ms` p99**) | 0.99× | Bandwidth-bound tie; **28.5× lower p99** |
| Reverse Proxy (`proxy_pass` + keepalive) | 45,567 req/s | 45,797 req/s | 1.01× | Tie (loopback + upstream ceiling) |
| HTTP/2 Reverse Proxy (`h2proxy`) | **42,854 req/s** | 36,439 req/s | **0.85×** | NGINX leads (+18% on H2→H1 proxy) |

See **[Own Infrastructure Benchmarks](https://malotho.github.io/naati/docs/perf/own-infrastructure/)** and [`PERF.md`](PERF.md) for all three tracks (including matched GCC `-O2`, full latency/RSS tables, and ties such as TLS handshakes and `Connection: close`), plus reproduction commands.

### Third-Party Submissions

- **[HttpArena (`Infrastructure`)](https://github.com/http-arena/HttpArena/pull/1906):** CI validated 100% green, queued for official 64-core AMD Threadripper PRO 3995WX run.
- **[Web Frameworks Benchmark (`goose/naati`)](https://github.com/the-benchmarker/web-frameworks/pull/10507):** 5/5 CI checks green, awaiting merge and next automated run.

See **[Third-Party Benchmarks](https://malotho.github.io/naati/docs/perf/third-party/)** for status and links once official results are published.

## Build from Source (Linux)

```sh
make goose                     # pinned Goose compiler (third_party/GOOSE_VERSION)
make naati                     # -> build/sbin/naati (hardened -O2)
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
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | High-level system overview |
| [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) | Improvements over NGINX 1.30.8 and roadmap |
| [`PERF.md`](PERF.md) | Bare-metal benchmarks, third-party submissions, and local harness |
| [`SECURITY.md`](SECURITY.md) | Security policy, defense-in-depth overview, and vulnerability reporting |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution guidelines, Apache-2.0 terms, and verification bar |

## License

**naati** is open source under the [Apache License 2.0](LICENSE).

For contributions, see [`CONTRIBUTING.md`](CONTRIBUTING.md); for security reports, see [`SECURITY.md`](SECURITY.md).

## Community

- **Website:** https://malotho.github.io/naati/
- **GitHub:** https://github.com/malotho/naati
- **Discord:** https://discord.gg/NRCjycufmC
- **X:** https://x.com/naatiproxy
