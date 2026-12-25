<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/naati-logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/naati-logo-light.svg" />
  <img src="assets/naati-banner.png" alt="naati" width="380" />
</picture>

<h3>A faster, more secure drop-in replacement for NGINX.</h3>

<p>
  <a href="https://github.com/malotho/naati/releases"><img src="https://img.shields.io/github/v/release/malotho/naati?style=flat-square&amp;color=00d084" alt="Latest Release" /></a>
  <a href="https://github.com/malotho/naati/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/malotho/naati/ci.yml?branch=main&amp;style=flat-square&amp;label=CI" alt="CI" /></a> <a href="https://github.com/malotho/naati/actions/workflows/security.yml"><img src="https://img.shields.io/github/actions/workflow/status/malotho/naati/security.yml?branch=main&amp;style=flat-square&amp;label=Security" alt="Security" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-3b82f6?style=flat-square" alt="Apache-2.0 License" /></a>
  <a href="https://malotho.github.io/naati/"><img src="https://img.shields.io/badge/Docs-malotho.github.io%2Fnaati-0ea5e9?style=flat-square" alt="Documentation" /></a>
  <br />
  <a href="https://http-arena.com/board/overall/#rescale=1&amp;type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://malotho.github.io/naati/badge/httparena-overall.json&amp;style=flat-square" alt="HTTP Arena Overall" /></a>
  <a href="https://http-arena.com/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h1.json&amp;style=flat-square" alt="HTTP Arena H/1.1" /></a>
  <a href="https://http-arena.com/board/http2/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h2.json&amp;style=flat-square" alt="HTTP Arena H/2" /></a>
  <a href="https://http-arena.com/board/http3/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h3.json&amp;style=flat-square" alt="HTTP Arena H/3" /></a>
  <a href="https://http-arena.com/docs/test-profiles/resilience/"><img src="https://img.shields.io/endpoint?url=https://malotho.github.io/naati/badge/httparena-resilience.json&amp;style=flat-square" alt="HTTP Arena Resilience" /></a>
</p>

<p>
  <a href="https://malotho.github.io/naati/"><strong>Documentation</strong></a> &nbsp;·&nbsp;
  <a href="https://github.com/malotho/naati-examples"><strong>Examples</strong></a> &nbsp;·&nbsp;
  <a href="https://http-arena.com/frameworks/naati/"><strong>HttpArena</strong></a> &nbsp;·&nbsp;
  <a href="https://github.com/malotho/naati/releases"><strong>Releases</strong></a> &nbsp;·&nbsp;
  <a href="https://discord.gg/NRCjycufmC"><strong>Discord</strong></a> &nbsp;·&nbsp;
  <a href="https://x.com/naatiproxy"><strong>X (@naatiproxy)</strong></a> &nbsp;·&nbsp;
  <a href="SECURITY.md"><strong>Security</strong></a>
</p>

</div>

> [!WARNING]
> **Experimental software:** `naati` is experimental (`v0.1.x`) and is **not ready for production use yet**. Use it for testing, staging, benchmarks, and shadow-traffic evaluation, and please report any issues you hit on GitHub.

**naati** runs your existing NGINX 1.x `nginx.conf`, CLI flags, reload signals, and container layouts unchanged, in **69,226 lines** (vs **226,994 lines** in NGINX 1.30.8, 70% fewer lines), continuously verified against the upstream NGINX test suite.

## Why naati

<table>
  <tr>
    <td valign="top" width="33%">
      <h4>🔁 1-Line Drop-In Swap</h4>
      Same <code>nginx.conf</code>, CLI, and signals: change one <code>FROM</code> line. Uses 6x-18x less RAM than NGINX under load, ships a non-root K8s/OpenShift image, and includes built-in <code>brotli_static</code> (15-25% smaller assets than gzip, zero compression CPU, no third-party module).<br /><br />
      <a href="https://malotho.github.io/naati/docs/getting-started/migrating-from-nginx/">Migration guide ↗</a>
    </td>
    <td valign="top" width="33%">
      <h4>🛡️ Memory-Safe, No Rewrite</h4>
      HTTP/2, HTTP/3, TLS, parsing, caching, and config run in a memory-safe core, covering the parsers where NGINX's recent HTTP/2 and HTTP/3 memory-corruption CVEs were found. Keep your <code>nginx.conf</code>; no rebuild on a framework like Pingora.<br /><br />
      <a href="https://malotho.github.io/naati/docs/architecture/security-model/">Security model ↗</a>
    </td>
    <td valign="top" width="33%">
<!-- HTTPARENA:README_CARD:START -->
      <h4>⚡ High-Concurrency Edge</h4>
      The only Infrastructure server on HttpArena completing <strong>1,000,000 concurrent connections</strong> (77.0 us p99, 4.74 GiB RAM), <strong>#2 Overall Infrastructure</strong> (<strong>+64.5%</strong> vs NGINX, winning all 15 shared tests), <strong>100% Resilience</strong> (35/35 DoS checks), <strong>100%</strong> HTTP/1.1 &amp; HTTP/3 compliance (99.3% H/2), resilient HTTP/2 upstream keepalive, and native gRPC.<br /><br />
      <a href="https://http-arena.com/frameworks/naati/">Live results ↗</a>
<!-- HTTPARENA:README_CARD:END -->
    </td>
  </tr>
</table>

<!-- HTTPARENA:README_SECTION:START -->
## Performance: HttpArena (64-Core Infrastructure)

Independent benchmarks run by **[HttpArena](https://http-arena.com/frameworks/naati/)** on a 64-core AMD Ryzen Threadripper PRO 3995WX. The HttpArena badges above update automatically; highlights below reflect the `2026-12-22` snapshot of `naati v0.1.14` (board `2026-12-23`, Alpha Round; [live Infrastructure board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [side-by-side vs. NGINX](https://http-arena.com/compare/all/#naati-vs-nginx)).

### Head-to-Head vs. NGINX

| Benchmark | naati vs. NGINX | Live on HttpArena |
|---|---|---|
| **Overall Composite** | **#2 Overall** (`7,506` vs `4,564`, **+64.5%**) · wins **all 15 of 15** shared tests (**2.16×** with memory efficiency) | [Overall Board ↗](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/1.1 & TLS** | **+26.2%** composite (`3,848` vs `3,049`) · **7×-18× less RAM** (`205-490 MiB` vs `3.5-3.6 GiB`) · **1.70×** Static TLS · **1.29×** JSON TLS | [HTTP/1.1 Board ↗](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/2** | **+176.4%** composite (`1,863` vs `674`, **🥈 #2 of 9**) · **4.41×** Baseline (**14.4×** lower p99) · **2.08×** Static (**6.7×** lower p99) · **#1** with memory efficiency | [HTTP/2 Board ↗](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/3 (QUIC)** | **+113.6%** composite (`1,795` vs `841`, **🥈 #2 of 7**) · **3.47×** Static (**🥇 #1 of all 52 H/3 entries**) · **1.44×** Baseline · **#1** with memory efficiency | [HTTP/3 Board ↗](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) |
| **Resilience (DoS)** | **100% (`35/35`)**: HTTP/1.1 `23/23`, HTTP/2 `8/8`, WebSocket `4/4` (only Infrastructure entry tested; `nginx` not tested) | [Resilience Profile ↗](https://http-arena.com/docs/test-profiles/resilience/) |

### 11 Official HttpArena Achievements: 🥇 1 Gold · 🥈 7 Silver · 🥉 3 Bronze

<table align="center">
  <tr>
    <td align="center" width="220"><a href="https://http-arena.com/board/static-h3/#type=infrastructure&amp;tuned=0"><strong>🥇 HTTP/3 Static</strong></a><br /><sub>#1 of 7 · #1 of 52 overall</sub></td>
    <td align="center" width="220"><a href="https://http-arena.com/#type=infrastructure&amp;tuned=0"><strong>🥈 HTTP/1.1</strong></a><br /><sub>#2 of 10 · Composite</sub></td>
    <td align="center" width="220"><a href="https://http-arena.com/board/http2/#type=infrastructure&amp;tuned=0"><strong>🥈 HTTP/2</strong></a><br /><sub>#2 of 9 · Composite</sub></td>
    <td align="center" width="220"><a href="https://http-arena.com/board/http3/#type=infrastructure&amp;tuned=0"><strong>🥈 HTTP/3</strong></a><br /><sub>#2 of 7 · Composite</sub></td>
  </tr>
  <tr>
    <td align="center" width="220"><a href="https://http-arena.com/board/baseline/#type=infrastructure&amp;tuned=0"><strong>🥈 Baseline</strong></a><br /><sub>#2 of 10 · Connection</sub></td>
    <td align="center" width="220"><a href="https://http-arena.com/board/short-lived/#type=infrastructure&amp;tuned=0"><strong>🥈 Short-lived</strong></a><br /><sub>#2 of 10 · Connection</sub></td>
    <td align="center" width="220"><a href="https://http-arena.com/board/static-h2/#type=infrastructure&amp;tuned=0"><strong>🥈 Static H/2</strong></a><br /><sub>#2 of 9 · HTTP/2</sub></td>
    <td align="center" width="220"><a href="https://http-arena.com/board/static-tls/#type=infrastructure&amp;tuned=0"><strong>🥈 Static TLS</strong></a><br /><sub>#2 of 8 · Workload</sub></td>
  </tr>
  <tr>
    <td align="center" width="220"><a href="https://http-arena.com/board/baseline-h2/#type=infrastructure&amp;tuned=0"><strong>🥉 Baseline H/2</strong></a><br /><sub>#3 of 9 · HTTP/2</sub></td>
    <td align="center" width="220"><a href="https://http-arena.com/board/baseline-h3/#type=infrastructure&amp;tuned=0"><strong>🥉 Baseline H/3</strong></a><br /><sub>#3 of 7 · HTTP/3</sub></td>
    <td align="center" width="220"><a href="https://http-arena.com/board/json-tls/#type=infrastructure&amp;tuned=0"><strong>🥉 JSON TLS</strong></a><br /><sub>#3 of 8 · Workload</sub></td>
    <td></td>
  </tr>
</table>

> **Also on HttpArena:** **Protocol compliance:** HTTP/1.1 `170/170` (100%), HTTP/2 `145/146` (99.3%; `146/146` h2c), and HTTP/3 `85/85` (100%); **CON-1M** plaintext `1,000,000` concurrent connections (`77.0 us` p99, `4.74 GiB` RAM, only Infrastructure server completing it); Unary gRPC at **6.97M req/s** (`6.90M` TLS; [gRPC board ↗](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)); and WebSocket Echo Pipelined at **69.2M req/s**. Explore live numbers on [**naati on HttpArena ↗**](https://http-arena.com/frameworks/naati/) · [**Compare vs. NGINX ↗**](https://http-arena.com/compare/all/#naati-vs-nginx) · [Third-Party Benchmarks](https://malotho.github.io/naati/docs/perf/third-party/) *(also merged in [Web Frameworks Benchmark #10507](https://github.com/the-benchmarker/web-frameworks/pull/10507), awaiting next automated run)*.
<!-- HTTPARENA:README_SECTION:END -->

## Drop-In Quickstart

Swap a single line in your `Dockerfile`: mirrors the official `nginx` layout (`/etc/nginx/nginx.conf`, `/etc/nginx/mime.types`, `fastcgi_params` / `fastcgi.conf` / `uwsgi_params` / `scgi_params`, `/etc/nginx/conf.d/`, `/etc/nginx/templates/*.template`, cgroup worker auto-tuning, `SIGQUIT`, and `/usr/sbin/nginx -> /usr/sbin/naati`):

```diff
- FROM nginx:1.26
+ FROM ghcr.io/malotho/naati:latest
  COPY nginx.conf /etc/nginx/nginx.conf
```

```sh
docker run --rm -p 8080:80 \
  -v "$PWD/nginx.conf:/etc/nginx/nginx.conf:ro" \
  ghcr.io/malotho/naati:latest
```

See [**malotho/naati-examples**](https://github.com/malotho/naati-examples) for runnable real-world 1-line migrations (WordPress + PHP-FPM + MariaDB, Node.js + Redis load balancer, and React SPA) with unmodified upstream `nginx.conf` files.

> [!TIP]
> **Production & Linux Packages:** Pin versioned tags (e.g. `:0.1.14`, `:0.1.14-unprivileged`) or use `ghcr.io/malotho/naati:unprivileged` (UID `101`, port `8080`) for non-root Kubernetes / OpenShift pods. Native `.deb`, `.rpm`, and tarballs with `SHA256SUMS` (plus optional `naati-nginx-compat` shim) are on [GitHub Releases](https://github.com/malotho/naati/releases).

## Supported Features

| Layer | Built-In Capabilities |
|---|---|
| **Core & Lifecycle** | Master/worker model · zero-downtime `SIGHUP` reload · `SIGUSR1` log reopen · `SIGQUIT` graceful drain · `reuseport` · `worker_cpu_affinity` |
| **Protocols** | HTTP/1.1 · HTTP/2 (client & upstream `proxy_http_version 2`) · **HTTP/3 & QUIC v1** · TLS 1.2/1.3 (SNI, session tickets, ALPN, mTLS, OCSP, opt-in kTLS) · TCP/UDP `stream` (`ssl_preread`, `pass`) · `mail` (SMTP/IMAP/POP3) |
| **Upstreams & Cache** | `proxy` · `fastcgi` · `grpc` · `memcached` · `uwsgi` · `scgi` · keepalive · dynamic DNS `resolve`/SRV · zones · sticky · consistent hash · trailers · `proxy_cache` / `fastcgi_cache` / `uwsgi_cache` / `scgi_cache` |
| **HTTP Modules** | Static files · built-in **`brotli_static`** · `gzip` / `gunzip` / `gzip_static` · `open_file_cache` · `rewrite` · `map` / `geo` · `access` · `limit_req` / `limit_conn` · `realip` · `sub_filter` · `addition` · `ssi` · `subrequests` · `auth_request` · `mirror` · `slice` · `dav` · `mp4` · `flv` |

*(Compile-time Goose modules are supported via `ADD_MODULES=...` starting in `v0.1.14`, such as [`naati-mod-vts`](https://github.com/malotho/naati-mod-vts). Runtime `load_module` (`dlopen`) and third-party C/Lua modules such as OpenResty/Lua, `headers-more`, ModSecurity, and njs remain out of scope. See [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) for the roadmap and [Behavioral Notes](https://malotho.github.io/naati/docs/compatibility/behavioral-notes/) for operational details.)*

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

Full documentation is live at **[malotho.github.io/naati](https://malotho.github.io/naati/)**, plus in-repo [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (system overview), [`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) (improvements & roadmap), [`PERF.md`](PERF.md) (benchmarks & local harness), [`SECURITY.md`](SECURITY.md) (security policy & reporting), and [`CONTRIBUTING.md`](CONTRIBUTING.md) (contribution guidelines).

## Contributing

Contributions, bug reports, and real-world `nginx.conf` compatibility reports are welcome. Good areas to jump in right now include remaining NGINX parity gaps (`disable_symlinks`, `syslog:server=unix:`, `SIGUSR2` live binary upgrade, `fastcgi_merge_params`), protocol edge cases, benchmarks, and packaging.

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for build setup and the test gate.
- Browse or open [GitHub Issues](https://github.com/malotho/naati/issues), or chat in the [naati Discord](https://discord.gg/NRCjycufmC).

## License

**naati** is open source under the [**Apache License 2.0**](LICENSE), free for commercial and enterprise use, with an explicit patent grant and no separate CLA required. See [`NOTICE`](NOTICE) for attribution notices, [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md) for bundled/linked components and trademark guidelines, and [`CITATION.cff`](CITATION.cff) for citations.

<p align="center">
  <strong>Copyright &copy; 2026 The naati Authors</strong><br />
  <a href="https://malotho.github.io/naati/"><strong>Documentation</strong></a> &nbsp;·&nbsp; <a href="https://discord.gg/NRCjycufmC"><strong>Discord</strong></a> &nbsp;·&nbsp; <a href="https://x.com/naatiproxy"><strong>X (@naatiproxy)</strong></a> &nbsp;·&nbsp; <a href="LICENSE"><strong>Apache-2.0</strong></a> &nbsp;·&nbsp; <a href="NOTICE"><strong>NOTICE</strong></a><br />
  <sub>NGINX&reg; is a registered trademark of F5, Inc. naati is an independent project and is not affiliated with or endorsed by F5, Inc.</sub>
</p>
