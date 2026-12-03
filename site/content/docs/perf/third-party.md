---
title: Third-Party Benchmarks
description: "Independent third-party benchmark highlights for naati with live auto-updating HttpArena badges, all 8 official achievements, and direct links."
weight: 2
---

This page tracks independent benchmark suites run and published by external maintainers on their own hardware. Self-hosted bare-metal numbers are kept separate under [Own Infrastructure]({{< relref "/docs/perf/own-infrastructure" >}}).

{{< callout type="info" >}}
**Living Snapshot (`2026-12-03` · `naati v0.1.4` · HttpArena Alpha Round):** The official HttpArena badges below pull live rankings directly from `http-arena.com` and update automatically whenever new submissions are benchmarked. For full competitor tables, latency distributions, memory charts, and spec reports, go directly to [**`naati` on HttpArena**](https://http-arena.com/frameworks/naati/) or the [live Infrastructure leaderboard](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0).
{{< /callout >}}

## Suite Status

| Benchmark Suite | Track | Pull Request | Status | Live Link |
|---|---|---|---|---|
| **[HttpArena](https://http-arena.com/frameworks/naati/)** | `Infrastructure` (proxies & web servers) | [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906) | Merged & published | [**`naati` Page**](https://http-arena.com/frameworks/naati/) · [Infrastructure Board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |
| **[Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks)** | `goose / naati` (HTTP routing via `zrk`) | [PR `#10507`](https://github.com/the-benchmarker/web-frameworks/pull/10507) | Merged (CI green) | Awaiting next automated run |

---

## HttpArena (`Infrastructure`) — Live Badges & Highlights

Benchmarked by [HttpArena](https://http-arena.com/frameworks/naati/) on a 64-core AMD Ryzen Threadripper PRO 3995WX (Linux `6.17`). Live auto-updating official HttpArena rank badges (refreshed directly from `http-arena.com/badge/naati/*.json`):

<div style="display:flex;flex-wrap:wrap;gap:0.5rem;margin:0.75rem 0 1.25rem;">
  <a href="https://http-arena.com/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h1.json&amp;style=flat-square" alt="HTTP Arena H/1.1" /></a>
  <a href="https://http-arena.com/board/http2/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h2.json&amp;style=flat-square" alt="HTTP Arena H/2" /></a>
  <a href="https://http-arena.com/board/http3/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h3.json&amp;style=flat-square" alt="HTTP Arena H/3" /></a>
</div>

- **🥉 #3 Overall Infrastructure** — combined HTTP/1.1 + HTTP/2 + HTTP/3 composite, trailing `#2` by `41` points ([Overall board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0)).
- **🥈 #2 HTTP/1.1 Infrastructure** — within `5.7` points of `#1` across the Infrastructure field and `#2` with memory efficiency enabled ([HTTP/1.1 board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0)).
- **🥇 #1 Pipelined Infrastructure** — category leader at `43M req/s` with `2.19 ms` p99 latency ([Pipelined board](https://http-arena.com/board/pipelined/#type=infrastructure&tuned=0)).
- **1,000,000 Concurrent Connections** — only Infrastructure entry completing both plaintext (`CON-1M`) and TLS (`CON-1M-TLS`) at sub-millisecond p99 ([`naati` page](https://http-arena.com/frameworks/naati/)).
- **Unary gRPC & Protocol Compliance** — `~6.5M req/s` on plaintext and TLS Unary gRPC ([gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)), with `96.9%` HTTP/1.1 compliance and `91.8%` overall spec compliance ([`naati` report](https://http-arena.com/frameworks/naati/)).

### 8 Official Achievements (`🥇 1 Gold · 🥈 3 Silver · 🥉 4 Bronze`)

All 8 official Infrastructure medals awarded to **`naati`** on [`http-arena.com/frameworks/naati/#achievements`](https://http-arena.com/frameworks/naati/#achievements) (snapshot `2026-12-03`, `naati v0.1.4`), each linked directly to its live leaderboard view:

| Medal | Award | Field | Live Board |
|---|---|---|---|
| **🥇 Gold** | Test profile | Connection · Pipelined | [1 of 10](https://http-arena.com/board/pipelined/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Family composite | Composite · HTTP/1.1 | [2 of 10](https://http-arena.com/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | Connection · Baseline | [2 of 10](https://http-arena.com/board/baseline/#type=infrastructure&tuned=0) |
| **🥈 Silver** | Test profile | Workload · JSON TLS | [2 of 8](https://http-arena.com/board/json-tls/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Family composite | Composite · HTTP/3 | [3 of 7](https://http-arena.com/board/http3/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | Connection · Short-lived | [3 of 10](https://http-arena.com/board/short-lived/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | HTTP/3 · Baseline | [3 of 7](https://http-arena.com/board/baseline-h3/#type=infrastructure&tuned=0) |
| **🥉 Bronze** | Test profile | Workload · Static TLS | [3 of 8](https://http-arena.com/board/static-tls/#type=infrastructure&tuned=0) |

### Head-to-Head vs. NGINX

Highlights from the `2026-12-03` snapshot comparing **`naati`** against **`nginx`** on the same 64-core HttpArena runner — inspect live figures and side-by-side charts on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) and [Compare (`#naati`)](https://http-arena.com/compare/all/#naati):

| Area | Highlight (`naati` vs. `nginx`) | Live on HttpArena |
|---|---|---|
| **Overall Composite** | **+53%** overall score, winning **8 of 9** scored profiles | [Overall Board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/1.1 & TLS** | **+47%** composite · **>50% less RAM** · **1.29–1.37×** TLS (`JSON` & `Static`) | [HTTP/1.1 Board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |
| **Pipelined** | **10.7×** throughput with much lower p99 latency (**🥇 #1 Infrastructure**) | [Pipelined Board](https://http-arena.com/board/pipelined/#type=infrastructure&tuned=0) |
| **HTTP/2** | **+70%** composite (**3.8×** Baseline H/2, >50% less RAM; NGINX leads `Static H/2` at `0.76×`) | [HTTP/2 Board](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/3** | **+62%** composite (**2.0×** Static H/3 · **1.36×** Baseline H/3) | [HTTP/3 Board](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) |

### Direct Links to `naati` on `http-arena.com`

- **Framework Profile:** [**`naati` Live Results, Achievements & Spec Reports**](https://http-arena.com/frameworks/naati/)
- **Infrastructure Leaderboards:** [HTTP/1.1](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) · [Overall](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [Overall (+Memory)](https://http-arena.com/board/overall/#mem=1&rescale=1&type=infrastructure&tuned=0) · [HTTP/2](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) · [HTTP/3](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) · [gRPC](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)
- **Side-by-Side Comparisons:** [All-Language Compare (`#naati`)](https://http-arena.com/compare/all/#naati) · [Goose Compare](https://http-arena.com/compare/goose/) · [Goose Entries](https://http-arena.com/frameworks/lang/goose/)
- **Cross-League (All Categories):** [Overall](https://http-arena.com/board/overall/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0) · [HTTP/3](https://http-arena.com/board/http3/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0)

---

## Web Frameworks Benchmark (`the-benchmarker/web-frameworks`)

- **Repository:** [the-benchmarker/web-frameworks](https://github.com/the-benchmarker/web-frameworks)
- **Submission:** [the-benchmarker/web-frameworks#10507](https://github.com/the-benchmarker/web-frameworks/pull/10507) (**Merged**, CI green)
- **Entry:** Adds the `goose` language definition and `goose/naati` entry (portable Clang `-O3 -flto=thin` build) serving the Web Frameworks Benchmark routes.

Official leaderboard links will be added here once included in the next automated benchmark run.
