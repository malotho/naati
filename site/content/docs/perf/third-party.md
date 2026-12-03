---
title: Third-Party Benchmarks
description: "Official 64-core HttpArena Infrastructure results for naati (dated snapshot with live leaderboard links) and Web Frameworks Benchmark status."
weight: 2
---

This page tracks independent, external benchmark suites run and published by third-party maintainers on their own hardware. Self-hosted bare-metal numbers are kept separate under [Own Infrastructure]({{< relref "/docs/perf/own-infrastructure" >}}).

{{< callout type="info" >}}
**Living Snapshot (`2026-12-03` · `naati v0.1.4` · HttpArena Alpha Round):** Official third-party numbers update continuously as new submissions are merged and re-run. Always check the [live HttpArena Infrastructure leaderboard](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) and [**naati**'s live framework page](https://http-arena.com/frameworks/naati/) for the most recent standings.
{{< /callout >}}

## Suite Status

| Benchmark Suite | Category / Track | Pull Request | Status | Live Results |
|---|---|---|---|---|
| **[HttpArena](https://http-arena.com/)** | `Infrastructure` (proxies & web servers) | [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906) | Merged & published (`2026-12-03`) | [Infrastructure Leaderboard](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) · [`naati` Page](https://http-arena.com/frameworks/naati/) |
| **[Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks)** | `goose / naati` (HTTP routing via `zrk`) | [PR `#10507`](https://github.com/the-benchmarker/web-frameworks/pull/10507) | Merged (CI green) | Awaiting next automated leaderboard run |

---

## HttpArena (`Infrastructure`) — Official 64-Core Snapshot (`2026-12-03`)

- **Test Machine:** AMD Ryzen Threadripper PRO 3995WX (64 cores / 128 threads, 251 GiB RAM, Linux `6.17.0-22-generic`), Docker `--network host` with dedicated core pinning; best of 3 runs per profile and concurrency level.
- **Entry Tested:** **`naati v0.1.4`** (Clang PGO + ThinLTO) · **Round:** `Alpha Round (ongoing)` · **Updated:** `2026-12-03`
- **Official Infrastructure Medals (`8` total):** 🥇 **1 Gold** (`Pipelined`, `#1` of 10) · 🥈 **3 Silver** (`HTTP/1.1 Composite` `#2` of 10, `Baseline` `#2` of 10, `JSON TLS` `#2` of 8) · 🥉 **4 Bronze** (`HTTP/3 Composite` `#3` of 7, `Short-lived` `#3` of 10, `Baseline H/3` `#3` of 7, `Static TLS` `#3` of 8)
- **Protocol Compliance (`91.8%` overall):** HTTP/1.1 `96.9%` (`154/159`), HTTP/2 `88.4%` (`129/146`), HTTP/3 `88.2%` (`75/85`).

### Overall Infrastructure Composite (`H/1.1 + H/2 + H/3`, All 10 Servers)

Live view: [Overall Infrastructure (`mem=0`)](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [With Memory Efficiency (`mem=1`)](https://http-arena.com/board/overall/#mem=1&rescale=1&type=infrastructure&tuned=0)

| Rank | Server | Lang | Overall (`mem=0`) | Overall (`+Mem`) | HTTP/1.1 | HTTP/2 | HTTP/3 |
|---:|---|---|---:|---:|---:|---:|---:|
| **#1** | `okena` | Assembly | **8,630** | **11,636** (`#1`) | 4,630 (`#1`) | 2,000 (`#1`) | 2,000 (`#1`) |
| **#2** | `agensio` | C++ | **7,280** | **10,020** (`#2`) | 3,808 (`#3`) | 1,757 (`#2`) | 1,715 (`#2`) |
| **#3** | **`naati`** | **Goose** | **7,239** | **7,625** (`#3`) | **4,625 (`#2`)** | **1,143 (`#4`)** | **1,472 (`#3`)** |
| **#4** | `nginx` | C | 4,724 | 4,895 (`#6`) | 3,143 (`#4`) | 674 (`#6`) | 907 (`#5`) |
| **#5** | `fit` | Go | 4,400 | 6,717 (`#4`) | 2,493 (`#6`) | 678 (`#5`) | 1,228 (`#4`) |
| **#6** | `h2o` | C | 3,807 | 6,639 (`#5`) | 2,637 (`#5`) | 1,170 (`#3`) | — |
| **#7** | `varnish` | C | 764 | 909 (`#9`) | 664 (`#7`) | 100 (`#7`) | — |
| **#8** | `veil` | Rust | 667 | 1,131 (`#8`) | 552 (`#8`) | 42 (`#9`) | 74 (`#6`) |
| **#9** | `caddy` | Go | 664 | 1,402 (`#7`) | 510 (`#9`) | 91 (`#8`) | 63 (`#7`) |
| **#10** | `Vinyl Cache` | C | 399 | 688 (`#10`) | 399 (`#10`) | — | — |

Key takeaways from the `2026-12-03` snapshot:
- **🥈 #2 HTTP/1.1 Infrastructure (`4,625` vs `4,630`):** Within `5.7` points of `#1` hand-written x86-64 Assembly `okena`, **+47% ahead of `#4` NGINX (`3,143`)**, and **#2** with memory efficiency enabled (`4,836` vs NGINX `3,220` at `#6`).
- **🥉 #3 Overall Infrastructure (`7,239`):** Within `41` points of `#2` C++ `agensio` (`7,280`) and **+53% ahead of `#4` NGINX (`4,724`)**, using **less than half of NGINX's RAM** on HTTP/1.1 (`1.6 GiB` vs `3.5 GiB`) and HTTP/2 (`1.35 GiB` vs `3.55 GiB`).
- **🥇 #1 Infrastructure in Pipelined (`43.03M req/s`, `5.69 GB/s`, `2.19 ms` p99):** **10.7×** NGINX (`4.04M`) and **1.59×** `okena` (`27.12M`).
- **Beats NGINX across 8 of 9 scored profiles:** `Pipelined` (**10.7×**), `Baseline H/2` (**3.8×**), `Static H/3` (**2.03×**), `JSON TLS` (**1.37×**), `Baseline H/3` (**1.36×**), `Static TLS` (**1.29×**), `Baseline` (**1.18×**), and `Short-lived` (**1.01×**, `2.25 ms` vs `7.65 ms` p99). NGINX led `Static H/2` (`799k` vs `611k`).

### HTTP/1.1 Infrastructure Composite (All 10 Servers)

Live view: [HTTP/1.1 Infrastructure](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0)

| Rank | Server | Lang | Score | `+Mem` | Baseline (`4096c`) | Pipelined (`4096c`) | Short-lived (`4096c`) | JSON TLS (`4096c`) | Static TLS (`1024c`) |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|
| **#1** | `okena` | Assembly | **4,630** | **6,434** | **3.98M** | 27.12M | **2.77M** | **1.90M** | **1.24M** |
| **#2** | **`naati`** | **Goose** | **4,625** | **4,836** | 3.88M | **43.03M** | 2.64M | 1.79M | 930k |
| **#3** | `agensio` | C++ | 3,808 | 4,743 | 3.56M | 4.96M | 2.58M | 1.72M | 1.19M |
| **#4** | `nginx` | C | 3,143 | 3,220 | 3.28M | 4.04M | 2.63M | 1.31M | 721k |
| **#5** | `h2o` | C | 2,637 | 4,469 | 3.64M | 4.94M | 2.65M | 1.23M | — |
| **#6** | `fit` | Go | 2,493 | 3,693 | 2.37M | 8.88M | 1.57M | 799k | 870k |
| **#7** | `varnish` | C | 664 | 787 | 772k | 2.27M | 456k | — | 312k |
| **#8** | `veil` | Rust | 552 | 879 | 318k | 597k | 315k | 505k | 97k |
| **#9** | `caddy` | Go | 510 | 1,052 | 432k | 761k | 238k | 322k | 159k |
| **#10** | `Vinyl Cache` | C | 399 | 688 | 772k | 2.28M | 419k | — | — |

### Detailed Profile Breakdown (`naati v0.1.4` vs `nginx` & Infra Leaders)

Every scored (`×1`) and unscored reference (`×0`) profile run for **naati** on HttpArena (`0` errors across every profile):

| Profile | Conns | `naati v0.1.4` RPS | `naati` p99 / Mem | `nginx` RPS | `naati` vs `nginx` | Infra Leader |
|---|---:|---:|---|---:|---:|---|
| **Baseline** (`×1`) | 4,096 | **3,875,163** | `1.63 ms` / `1.6 GiB` | 3,284,513 | **1.18×** | `okena` (`3.98M`) |
| **Pipelined** (`×1`) | 4,096 | **43,032,899** | `2.19 ms` / `1.6 GiB` | 4,037,345 | **10.66×** | **`naati` (#1)** |
| **Short-lived** (`×1`) | 4,096 | **2,639,972** | `2.25 ms` / `1.7 GiB` | 2,626,297 | **1.01×** | `okena` (`2.77M`) |
| **JSON TLS** (`×1`) | 4,096 | **1,793,949** | `78.86 ms` / `1.8 GiB` | 1,313,755 | **1.37×** | `okena` (`1.90M`) |
| **Static TLS** (`×1`) | 1,024 | **930,231** | `17.15 ms` / `2.1 GiB` | 720,869 | **1.29×** | `okena` (`1.24M`) |
| **Baseline H/2** (`×1`) | 256 / 1,024 | **12.79M / 13.05M** | `3.11 / 10.69 ms` / `1.3–1.4 GiB` | 3.41M / 3.32M | **3.84×** | `okena` (`16.49M`) |
| **Static H/2** (`×1`) | 256 / 1,024 | 671,495 / 549,718 | `43.4 / 144.5 ms` / `2.2–2.9 GiB` | **802k / 797k** | 0.76× | `okena` (`1.70M`) |
| **Baseline H/3** (`×1`) | 64 | **6,606,660** | `1.09 ms` / `3.1 GiB` | 4,849,624 | **1.36×** | `okena` (`8.78M`) |
| **Static H/3** (`×1`) | 64 | **732,587** | `29.91 ms` / `2.4 GiB` | 361,025 | **2.03×** | `okena` (`1.02M`) |
| **Baseline h2c** (`×0`) | 256 / 1k / 4k | **13.33M / 13.83M / 13.36M** | `2.8 / 7.8 / 25.5 ms` / `1.3–1.6 GiB` | 2.46M / 2.49M / 2.52M | **5.43×** | `okena` (`16.89M`) |
| **JSON h2c** (`×0`) | 1,024 / 4,096 | **3.86M / 4.07M** | `19.9 / 52.8 ms` / `1.5–1.9 GiB` | 1.73M / 1.69M | **2.32×** | `okena` (`6.08M`) |
| **Unary gRPC** (`×0`) | 256 / 1,024 | **6.57M / 6.59M** | `3.69 / 12.78 ms` / `1.3 GiB` | — | — | `okena` (`7.18M`) |
| **Unary gRPC TLS** (`×0`) | 256 / 1,024 | **6.46M / 6.46M** | `3.45 / 14.56 ms` / `1.3–1.5 GiB` | — | — | `okena` (`7.05M`) |
| **CON-1M** (`×0`) | 1,000,000 | **249,998** (`83.1` score) | `131 µs` p99 / `7.0 GiB` | — | — | **`naati` (only Infra)** |
| **CON-1M-TLS** (`×0`) | 1,000,000 | **249,956** (`74.1` score) | `112 µs` p99 / `34.8 GiB` | — | — | **`naati` (only Infra)** |
| **Async Delay** (`×0`) | 32,000 | **1,955,078** | `20.30 ms` / `2.6 GiB` | — | — | `okena` (`2.96M`) |
| **Latency-10K / 1M** (`×0`) | 1,024 | **9,982 / 997,686** | `110 / 187 µs` p99 / `1.2 GiB` | — | — | `okena` (`103 / 166 µs`) |
| **JSON Comp** (`×0`) | 4,096 / 16,384 | **618,195 / 616,861** | `15.9 / 42.5 ms` / `1.7–2.2 GiB` | — | — | `okena` (`998k`) |
| **8Gbit** (`×0`) | 512 | **49,363** (`89.6` score) | `112 µs` p99 / `1.3 GiB` | — | — | `okena` (`98.0` score) |

### Where `naati` Appears Across `http-arena.com`

- **Infrastructure Leaderboards:** [HTTP/1.1 (`#2` of 10)](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) · [Overall (`#3` of 10)](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [HTTP/2 (`#4` of 9)](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) · [HTTP/3 (`#3` of 7)](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) · [gRPC (`2` entries)](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)
- **Framework Profile:** [Dedicated `naati` Results Page](https://http-arena.com/frameworks/naati/) (full charts, medals, and protocol spec reports)
- **Cross-League (All Categories Combined):** [Overall (`#34` of 192 standard / `#39` of 223 tuned)](https://http-arena.com/board/overall/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0) · [HTTP/3 (`#10` of 43 standard)](https://http-arena.com/board/http3/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=0)
- **Comparisons:** [Goose Entries](https://http-arena.com/frameworks/lang/goose/) · [Goose Head-to-Head (`naati` vs `plod`)](https://http-arena.com/compare/goose/) · [All-Language Head-to-Head (`#naati`)](https://http-arena.com/compare/all/#naati)

---

## Web Frameworks Benchmark (`the-benchmarker/web-frameworks`)

- **Repository:** [the-benchmarker/web-frameworks](https://github.com/the-benchmarker/web-frameworks)
- **Submission:** [the-benchmarker/web-frameworks#10507](https://github.com/the-benchmarker/web-frameworks/pull/10507) (**Merged**, CI green)
- **Build:** Adds the `goose` language definition and `goose/naati` entry (portable Clang `-O3 -flto=thin` build) serving the Web Frameworks Benchmark routes.

Official leaderboard results will be linked here once included in the next automated benchmark run.
