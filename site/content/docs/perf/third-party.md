---
title: Third-Party Benchmarks
description: "Independent third-party benchmark highlights for naati with direct links to live HttpArena results and Web Frameworks Benchmark status."
weight: 2
---

This page tracks independent benchmark suites run and published by external maintainers on their own hardware. Self-hosted bare-metal numbers are kept separate under [Own Infrastructure]({{< relref "/docs/perf/own-infrastructure" >}}).

{{< callout type="info" >}}
**Living Snapshot (`2026-12-03` · `naati v0.1.4` · HttpArena Alpha Round):** Official results update continuously as new submissions are merged and re-run. For live scores, full competitor rankings, latency charts, memory profiles, and protocol compliance reports, go directly to [**`naati` on HttpArena**](https://http-arena.com/frameworks/naati/) or the [live Infrastructure leaderboard](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0).
{{< /callout >}}

## Suite Status

| Benchmark Suite | Track | Pull Request | Status | Live Link |
|---|---|---|---|---|
| **[HttpArena](https://http-arena.com/frameworks/naati/)** | `Infrastructure` (proxies & web servers) | [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906) | Merged & published | [**`naati` Page**](https://http-arena.com/frameworks/naati/) · [Infrastructure Board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |
| **[Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks)** | `goose / naati` (HTTP routing via `zrk`) | [PR `#10507`](https://github.com/the-benchmarker/web-frameworks/pull/10507) | Merged (CI green) | Awaiting next automated run |

---

## HttpArena Highlights (`Infrastructure`)

Benchmarked by [HttpArena](https://http-arena.com/frameworks/naati/) on a 64-core AMD Ryzen Threadripper PRO 3995WX (Linux `6.17`, `naati v0.1.4` snapshot `2026-12-03`). Rather than mirroring external leaderboard tables here, the highlights below link straight to **`naati`**'s live results on `http-arena.com`:

- **🥈 #2 HTTP/1.1 Infrastructure** — finishes within `5.7` points of `#1` across the Infrastructure field and holds **#2** with memory efficiency enabled ([HTTP/1.1 board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0)).
- **🥉 #3 Overall Infrastructure** — combined HTTP/1.1 + HTTP/2 + HTTP/3 composite, trailing `#2` by `41` points ([Overall board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0)).
- **🥇 #1 Pipelined Infrastructure** — category leader at `43M req/s` with `2.19 ms` p99 latency ([`naati` page](https://http-arena.com/frameworks/naati/)).
- **🥉 #3 HTTP/3 Infrastructure** — podium finish across QUIC/HTTP/3 workloads ([HTTP/3 board](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0)).
- **8 Official Infrastructure Medals** — `🥇 1 Gold · 🥈 3 Silver · 🥉 4 Bronze` across HTTP/1.1, TLS, and HTTP/3 ([`naati` page](https://http-arena.com/frameworks/naati/)).
- **1,000,000 Concurrent Connections** — only Infrastructure entry completing both plaintext (`CON-1M`) and TLS (`CON-1M-TLS`) at sub-millisecond p99 ([`naati` page](https://http-arena.com/frameworks/naati/)).
- **Unary gRPC & Protocol Compliance** — `~6.5M req/s` on plaintext and TLS Unary gRPC ([gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)) with `96.9%` HTTP/1.1 compliance and `91.8%` overall spec compliance across HTTP/1.1, HTTP/2, and HTTP/3 ([`naati` report](https://http-arena.com/frameworks/naati/)).

### Head-to-Head vs. NGINX

Highlights from the `2026-12-03` snapshot comparing **`naati`** against **`nginx`** on the same 64-core HttpArena runner — inspect live figures and side-by-side charts on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) and [Compare (`#naati`)](https://http-arena.com/compare/all/#naati):

| Area | Highlight (`naati` vs. `nginx`) | Live on HttpArena |
|---|---|---|
| **Overall Composite** | **+53%** overall score, winning **8 of 9** scored profiles | [Overall Board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/1.1 & TLS** | **+47%** composite · **>50% less RAM** · **1.29–1.37×** TLS (`JSON` & `Static`) | [HTTP/1.1 Board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |
| **Pipelined** | **10.7×** throughput with much lower p99 latency (**🥇 #1 Infrastructure**) | [`naati` Page](https://http-arena.com/frameworks/naati/) |
| **HTTP/2** | **+70%** composite (**3.8×** Baseline H/2, >50% less RAM; NGINX leads `Static H/2` at `0.76×`) | [HTTP/2 Board](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) |
| **HTTP/3** | **+62%** composite (**2.0×** Static H/3 · **1.36×** Baseline H/3) | [HTTP/3 Board](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) |

### Direct Links to `naati` on `http-arena.com`

- **Framework Profile:** [**`naati` Live Results, Charts & Spec Reports**](https://http-arena.com/frameworks/naati/)
- **Infrastructure Leaderboards:** [HTTP/1.1](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) · [Overall](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [Overall (+Memory)](https://http-arena.com/board/overall/#mem=1&rescale=1&type=infrastructure&tuned=0) · [HTTP/2](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) · [HTTP/3](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) · [gRPC](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)
- **Side-by-Side Comparisons:** [All-Language Compare (`#naati`)](https://http-arena.com/compare/all/#naati) · [Goose Compare](https://http-arena.com/compare/goose/) · [Goose Entries](https://http-arena.com/frameworks/lang/goose/)
- **Cross-League (All Categories):** [Overall](https://http-arena.com/board/overall/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0) · [HTTP/3](https://http-arena.com/board/http3/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0)

---

## Web Frameworks Benchmark (`the-benchmarker/web-frameworks`)

- **Repository:** [the-benchmarker/web-frameworks](https://github.com/the-benchmarker/web-frameworks)
- **Submission:** [the-benchmarker/web-frameworks#10507](https://github.com/the-benchmarker/web-frameworks/pull/10507) (**Merged**, CI green)
- **Entry:** Adds the `goose` language definition and `goose/naati` entry (portable Clang `-O3 -flto=thin` build) serving the Web Frameworks Benchmark routes.

Official leaderboard links will be added here once included in the next automated benchmark run.
