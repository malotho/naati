---
title: Third-Party Benchmarks
description: "Independent third-party benchmark highlights for naati with live auto-updating HttpArena badges, all 12 official achievements, 100% HTTP/1.1/2/3 compliance, and direct links."
weight: 2
---

This page tracks independent benchmark suites run and published by external maintainers on their own hardware. Self-hosted bare-metal numbers are kept separate under [Own Infrastructure]({{< relref "/docs/perf/own-infrastructure" >}}).

{{< callout type="info" >}}
**Living Snapshot (`2026-12-10` · `naati v0.1.8` · HttpArena Alpha Round):** The official HttpArena badges below pull live rankings directly from `http-arena.com` and update automatically whenever new submissions are benchmarked. For full competitor tables, latency distributions, memory charts, and spec reports, go directly to [**`naati` on HttpArena**](https://http-arena.com/frameworks/naati/) or the [live Overall Infrastructure leaderboard](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0).
{{< /callout >}}

## Suite Status

| Benchmark Suite | Track | Pull Request | Status | Live Link |
|---|---|---|---|---|
| **[HttpArena](https://http-arena.com/frameworks/naati/)** | `Infrastructure` (proxies & web servers) | [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906) | Merged & published | [**`naati` Page**](https://http-arena.com/frameworks/naati/) · [Overall Board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |
| **[Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks)** | `goose / naati` (HTTP routing via `zrk`) | [PR `#10507`](https://github.com/the-benchmarker/web-frameworks/pull/10507) | Merged (CI green) | Awaiting next automated run |

---

## HttpArena (`Infrastructure`): Live Badges & Highlights

Benchmarked by [HttpArena](https://http-arena.com/frameworks/naati/) on a 64-core AMD Ryzen Threadripper PRO 3995WX (Linux `6.17`). Live auto-updating official HttpArena rank badges (refreshed directly from `http-arena.com/badge/naati/*.json`):

<div style="display:flex;flex-wrap:wrap;gap:0.5rem;margin:0.75rem 0 1.25rem;">
  <a href="https://http-arena.com/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h1.json&amp;style=flat-square" alt="HTTP Arena H/1.1" /></a>
  <a href="https://http-arena.com/board/http2/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h2.json&amp;style=flat-square" alt="HTTP Arena H/2" /></a>
  <a href="https://http-arena.com/board/http3/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h3.json&amp;style=flat-square" alt="HTTP Arena H/3" /></a>
</div>

- **🥈 #2 Overall Infrastructure:** `7,820` combined HTTP/1.1 + HTTP/2 + HTTP/3 composite (ahead of `agensio` at `7,231`, `nginx` at `4,723`, `h2o` at `3,874`, `varnish` at `795`, and `caddy` at `671`; [Overall board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0)). With memory efficiency enabled, `naati` scores `10,994` (**#2 Overall**, **#1 HTTP/2**, and **#1 HTTP/3**; [Overall +Memory](https://http-arena.com/board/overall/#mem=1&rescale=1&type=infrastructure&tuned=0)).
- **🥇 #1 HTTP/3 Static (Cross-League Leader):** `1,210,577 req/s` (`18.41 GB/s`, `12.28 ms` p99, `262 MiB` RAM), ranking **#1 of 7 Infrastructure** and **#1 of all 43 HTTP/3 entries** across all leagues ([HTTP/3 Static board](https://http-arena.com/board/static-h3/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0)).
- **100% Protocol Compliance:** Passes every test in all three HTTP conformance suites on the benchmark host: **HTTP/1.1** (`http11probe`: `159/159`, 100%), **HTTP/2** (`h2spec 2.6.0`: `146/146`, 100%), and **HTTP/3** (`h3spec v0.1.15`: `85/85`, 100%) ([`naati` report](https://http-arena.com/frameworks/naati/)).
- **1,000,000 Concurrent Connections:** Only Infrastructure entry completing both plaintext (`CON-1M`, `76.0 us` p99, `4.59 GiB`) and TLS (`CON-1M-TLS`, `131.0 us` p99, `23.6 GiB`) ([`naati` page](https://http-arena.com/frameworks/naati/)).
- **Unary gRPC & WebSocket:** **6.99M req/s** plaintext and **6.78M req/s** TLS Unary gRPC ([gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)), plus **4.51M req/s** WebSocket Echo and **70.6M req/s** WebSocket Echo Pipelined.

### 12 Official Achievements (`🥇 1 Gold · 🥈 5 Silver · 🥉 6 Bronze`)

All 12 official Infrastructure medals awarded to **`naati`** on [`http-arena.com/frameworks/naati/#achievements`](https://http-arena.com/frameworks/naati/#achievements) (snapshot `2026-12-10`, `naati v0.1.8`), each linked directly to its live leaderboard view:

| Medal | Award | Field | Live Board |
|---|---|---|---|
| **🥇 Gold** | Test profile | HTTP/3 · Static (`#1 of 43` across all leagues) | [1 of 7](https://http-arena.com/board/static-h3/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Family composite | Composite · HTTP/1.1 | [2 of 10](https://http-arena.com/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Family composite | Composite · HTTP/3 | [2 of 7](https://http-arena.com/board/http3/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | Connection · Baseline | [2 of 10](https://http-arena.com/board/baseline/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | Connection · Pipelined | [2 of 10](https://http-arena.com/board/pipelined/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | Connection · Short-lived | [2 of 10](https://http-arena.com/board/short-lived/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Family composite | Composite · HTTP/2 | [3 of 9](https://http-arena.com/board/http2/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | HTTP/2 · Baseline | [3 of 9](https://http-arena.com/board/baseline-h2/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | HTTP/2 · Static | [3 of 9](https://http-arena.com/board/static-h2/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | HTTP/3 · Baseline | [3 of 7](https://http-arena.com/board/baseline-h3/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | Workload · JSON TLS | [3 of 8](https://http-arena.com/board/json-tls/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | Workload · Static TLS | [3 of 8](https://http-arena.com/board/static-tls/#type=infrastructure&tuned=0) |

### Head-to-Head vs. NGINX (`1.31.4`)

Highlights from the `2026-12-10` snapshot comparing **`naati`** against **`nginx`** on the same 64-core HttpArena runner. Inspect live figures and side-by-side charts on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) and [Compare (`#naati`)](https://http-arena.com/compare/all/#naati):

| Area | Highlight (`naati` vs. `nginx`) | Live on HttpArena |
|---|---|---|
| **Overall Composite** | **+65.6%** overall score (`7,820` vs `4,723`), winning **all 11 of 11** shared profiles (**2.25×** with memory efficiency: `10,994` vs `4,891`) | [Overall Board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/1.1 & TLS** | **+35.7%** composite (`4,340` vs `3,198`) · **6×–18× less RAM** (`197–586 MiB` vs `3.5–3.8 GiB`) · **1.21×** Baseline · **1.26×** Static TLS | [HTTP/1.1 Board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |
| **Pipelined** | **6.25×** throughput (`25.23M` vs `4.04M` req/s) with **10.4×** lower p99 (`3.44 ms` vs `35.90 ms`) | [Pipelined Board](https://http-arena.com/board/pipelined/#type=infrastructure&tuned=0) |
| **HTTP/2** | **+156.8%** composite (`1,731` vs `674`): **4.35×** Baseline H/2 (`16×` lower p99: `9.38 ms` vs `151.79 ms`) · **1.79×** Static H/2 (`8×` lower p99: `34.3 ms` vs `279.5 ms`) | [HTTP/2 Board](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/3** | **+105.6%** composite (`1,750` vs `851`): **3.35×** Static H/3 (`1.21M` vs `361k` req/s, **🥇 #1 of 43**) · **1.36×** Baseline H/3 (`6.58M` vs `4.85M` req/s) | [HTTP/3 Board](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) |

### Direct Links to `naati` on `http-arena.com`

- **Framework Profile:** [**`naati` Live Results, Achievements & Spec Reports**](https://http-arena.com/frameworks/naati/)
- **Infrastructure Leaderboards:** [HTTP/1.1](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) · [Overall](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [Overall (+Memory)](https://http-arena.com/board/overall/#mem=1&rescale=1&type=infrastructure&tuned=0) · [HTTP/2](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) · [HTTP/3](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) · [gRPC](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)
- **Side-by-Side Comparisons:** [All-Language Compare (`#naati`)](https://http-arena.com/compare/all/#naati) · [Goose Compare](https://http-arena.com/compare/goose/) · [Goose Entries](https://http-arena.com/frameworks/lang/goose/)
- **Cross-League (All Categories):** [Overall](https://http-arena.com/board/overall/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0) · [HTTP/3 Static](https://http-arena.com/board/static-h3/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0)

---

## Web Frameworks Benchmark (`the-benchmarker/web-frameworks`)

- **Repository:** [the-benchmarker/web-frameworks](https://github.com/the-benchmarker/web-frameworks)
- **Submission:** [the-benchmarker/web-frameworks#10507](https://github.com/the-benchmarker/web-frameworks/pull/10507) (**Merged**, CI green)
- **Entry:** Adds the `goose` language definition and `goose/naati` entry (portable Clang `-O3 -flto=thin` build) serving the Web Frameworks Benchmark routes.

Official leaderboard links will be added here once included in the next automated benchmark run.
