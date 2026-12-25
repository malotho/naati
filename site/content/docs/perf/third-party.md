---
title: Third-Party Benchmarks
description: "Independent third-party benchmark highlights for naati with live auto-updating HttpArena badges, official achievements, resilience and spec compliance results, and direct links."
weight: 2
---

This page tracks independent benchmark suites run and published by external maintainers on their own hardware. Self-hosted bare-metal numbers are kept separate under [Own Infrastructure]({{< relref "/docs/perf/own-infrastructure" >}}).

<!-- HTTPARENA:DOCS_THIRD_PARTY_CALLOUT:START -->
{{< callout type="info" >}}
**Living Snapshot (`2026-12-22`, board `2026-12-23` · `naati v0.1.14` · HttpArena Alpha Round):** The official HTTP/1.1, HTTP/2, and HTTP/3 badges below pull live rankings directly from `http-arena.com`, and the Overall badge, Resilience badge, and snapshot tables on this page sync automatically from `http-arena.com/data.json`. For full competitor tables, latency distributions, memory charts, and spec reports, go directly to [**`naati` on HttpArena**](https://http-arena.com/frameworks/naati/) or the [live Overall Infrastructure leaderboard](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0).
{{< /callout >}}
<!-- HTTPARENA:DOCS_THIRD_PARTY_CALLOUT:END -->

## Suite Status

| Benchmark Suite | Track | Pull Request | Status | Live Link |
|---|---|---|---|---|
| **[HttpArena](https://http-arena.com/frameworks/naati/)** | `Infrastructure` (proxies & web servers) | [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906) | Merged & published | [**`naati` Page**](https://http-arena.com/frameworks/naati/) · [Overall Board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |
| **[Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks)** | `goose / naati` (HTTP routing via `zrk`) | [PR `#10507`](https://github.com/the-benchmarker/web-frameworks/pull/10507) | Merged (CI green) | Awaiting next automated run |

---

## HttpArena (`Infrastructure`): Live Badges & Highlights

<!-- HTTPARENA:DOCS_THIRD_PARTY_BODY:START -->
Benchmarked by [HttpArena](https://http-arena.com/frameworks/naati/) on a 64-core AMD Ryzen Threadripper PRO 3995WX (Linux `6.17`). Live auto-updating badges (HTTP/1.1, HTTP/2, and HTTP/3 directly from `http-arena.com/badge/naati/*.json`; Overall and Resilience auto-synced daily from `http-arena.com/data.json`):

<div style="display:flex;flex-wrap:wrap;gap:0.5rem;margin:0.75rem 0 1.25rem;">
  <a href="https://http-arena.com/board/overall/#rescale=1&amp;type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://malotho.github.io/naati/badge/httparena-overall.json&amp;style=flat-square" alt="HTTP Arena Overall" /></a>
  <a href="https://http-arena.com/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h1.json&amp;style=flat-square" alt="HTTP Arena H/1.1" /></a>
  <a href="https://http-arena.com/board/http2/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h2.json&amp;style=flat-square" alt="HTTP Arena H/2" /></a>
  <a href="https://http-arena.com/board/http3/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h3.json&amp;style=flat-square" alt="HTTP Arena H/3" /></a>
  <a href="https://http-arena.com/docs/test-profiles/resilience/"><img src="https://img.shields.io/endpoint?url=https://malotho.github.io/naati/badge/httparena-resilience.json&amp;style=flat-square" alt="HTTP Arena Resilience" /></a>
</div>

- **🥈 #2 Overall Infrastructure:** `7,506` combined HTTP/1.1 + HTTP/2 + HTTP/3 composite (ahead of `agensio` at `7,028`, `nginx` at `4,564`, `fit` at `4,046`, `h2o` at `3,692`, `varnish` at `711`, and `veil` at `651`; [Overall board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0)). With memory efficiency enabled, `naati` scores `10,212` (**#2 Overall**, including **#1 HTTP/2** and **#1 HTTP/3**; [Overall +Memory](https://http-arena.com/board/overall/#mem=1&rescale=1&type=infrastructure&tuned=0)).
- **🥇 #1 HTTP/3 Static (Cross-League Leader):** `1,253,300 req/s` (`19.05 GB/s`, `11.93 ms` p99, `279 MiB` RAM), ranking **#1 of 7 Infrastructure** and **#1 of all 52 HTTP/3 entries** across all leagues ([HTTP/3 Static board](https://http-arena.com/board/static-h3/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=1)).
- **100% Resilience (`35/35` DoS Checks):** Passes HTTP/1.1 `23/23`, HTTP/2 `8/8`, WebSocket `4/4` on HttpArena's DoS and protocol-abuse suite (only Infrastructure entry tested; `nginx` not tested; [Resilience Profile](https://http-arena.com/docs/test-profiles/resilience/)).
- **Protocol Compliance:** **HTTP/1.1** (`http11probe d91311d`: `170/170`, 100%), **HTTP/2** (`h2spec 2.6.0`: `145/146`, 99.3%; `146/146` h2c), and **HTTP/3** (`h3spec v0.1.15`: `85/85`, 100%) ([`naati` report](https://http-arena.com/frameworks/naati/)).
- **1,000,000 Concurrent Connections:** Only Infrastructure server completing plaintext `CON-1M` (`1,000,000` held connections, `77.0 us` p99, `4.74 GiB` RAM; [`naati` page](https://http-arena.com/frameworks/naati/)).
- **Unary gRPC & WebSocket:** **6.97M req/s** plaintext and **6.90M req/s** TLS Unary gRPC ([gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)), plus **4.47M req/s** WebSocket Echo and **69.2M req/s** WebSocket Echo Pipelined.

### 11 Official Achievements (`🥇 1 Gold · 🥈 7 Silver · 🥉 3 Bronze`)

All 11 official Infrastructure medals awarded to **`naati`** on [`http-arena.com/frameworks/naati/#achievements`](https://http-arena.com/frameworks/naati/#achievements) (snapshot `2026-12-22`, board `2026-12-23`, `naati v0.1.14`), each linked directly to its live leaderboard view:

| Medal | Award | Field | Live Board |
|---|---|---|---|
| **🥇 Gold** | Test profile | HTTP/3 · Static (`#1 of 52` across all leagues) | [1 of 7](https://http-arena.com/board/static-h3/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Family composite | Composite · HTTP/1.1 | [2 of 10](https://http-arena.com/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Family composite | Composite · HTTP/2 | [2 of 9](https://http-arena.com/board/http2/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Family composite | Composite · HTTP/3 | [2 of 7](https://http-arena.com/board/http3/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | Connection · Baseline | [2 of 10](https://http-arena.com/board/baseline/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | Connection · Short-lived | [2 of 10](https://http-arena.com/board/short-lived/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | HTTP/2 · Static | [2 of 9](https://http-arena.com/board/static-h2/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | Workload · Static TLS | [2 of 8](https://http-arena.com/board/static-tls/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | HTTP/2 · Baseline | [3 of 9](https://http-arena.com/board/baseline-h2/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | HTTP/3 · Baseline | [3 of 7](https://http-arena.com/board/baseline-h3/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | Workload · JSON TLS | [3 of 8](https://http-arena.com/board/json-tls/#type=infrastructure&tuned=0) |

### Head-to-Head vs. NGINX

Highlights from the `2026-12-22` snapshot (board `2026-12-23`, `naati v0.1.14`) comparing **`naati`** against **`nginx`** on the same 64-core HttpArena runner. Inspect live figures and side-by-side charts on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) and [Compare vs. NGINX (`#naati-vs-nginx`)](https://http-arena.com/compare/all/#naati-vs-nginx):

| Area | Highlight (`naati` vs. `nginx`) | Live on HttpArena |
|---|---|---|
| **Overall Composite** | **+64.5%** overall score (`7,506` vs `4,564`), winning **all 15 of 15** shared tests (**2.16×** with memory efficiency: `10,212` vs `4,721`) | [Overall Board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/1.1 & TLS** | **+26.2%** composite (`3,848` vs `3,049`) · **7×-18× less RAM** (`205-490 MiB` vs `3.5-3.6 GiB`) · **1.20×** Baseline · **1.70×** Static TLS · **1.29×** JSON TLS | [HTTP/1.1 Board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/2** | **+176.4%** composite (`1,863` vs `674`, **🥈 #2 of 9**): **4.41×** Baseline H/2 (14.4× lower p99: `10.56 ms` vs `151.79 ms`) · **2.08×** Static H/2 (6.7× lower p99: `41.86 ms` vs `279.54 ms`) | [HTTP/2 Board](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/3** | **+113.6%** composite (`1,795` vs `841`, **🥈 #2 of 7**): **3.47×** Static H/3 (`1.25M` vs `361k` req/s, **🥇 #1 of all 52 H/3 entries**) · **1.44×** Baseline H/3 (`6.98M` vs `4.85M` req/s) | [HTTP/3 Board](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) |
| **Resilience (DoS)** | **100% (`35/35`)**: HTTP/1.1 `23/23`, HTTP/2 `8/8`, WebSocket `4/4` (only Infrastructure entry tested; `nginx` not tested) | [Resilience Profile](https://http-arena.com/docs/test-profiles/resilience/) |
<!-- HTTPARENA:DOCS_THIRD_PARTY_BODY:END -->

### Direct Links to `naati` on `http-arena.com`

- **Framework Profile:** [**`naati` Live Results, Achievements & Spec Reports**](https://http-arena.com/frameworks/naati/)
- **Infrastructure Leaderboards:** [HTTP/1.1](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) · [Overall](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [Overall (+Memory)](https://http-arena.com/board/overall/#mem=1&rescale=1&type=infrastructure&tuned=0) · [HTTP/2](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) · [HTTP/3](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) · [gRPC](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0) · [Resilience Profile](https://http-arena.com/docs/test-profiles/resilience/)
- **Side-by-Side Comparisons:** [naati vs. NGINX (`#naati-vs-nginx`)](https://http-arena.com/compare/all/#naati-vs-nginx) · [Goose Compare](https://http-arena.com/compare/goose/) · [Goose Entries](https://http-arena.com/frameworks/lang/goose/)
- **Cross-League (All Categories):** [Overall](https://http-arena.com/board/overall/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0) · [HTTP/3 Static](https://http-arena.com/board/static-h3/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=1)

---

## Web Frameworks Benchmark (`the-benchmarker/web-frameworks`)

- **Repository:** [the-benchmarker/web-frameworks](https://github.com/the-benchmarker/web-frameworks)
- **Submission:** [the-benchmarker/web-frameworks#10507](https://github.com/the-benchmarker/web-frameworks/pull/10507) (**Merged**, CI green)
- **Entry:** Adds the `goose` language definition and `goose/naati` entry (portable Clang `-O3 -flto=thin` build) serving the Web Frameworks Benchmark routes.

Official leaderboard links will be added here once included in the next automated benchmark run.
