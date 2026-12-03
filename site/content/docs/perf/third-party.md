---
title: Third-Party Benchmarks
description: "Status and links for independent third-party benchmark submissions in HttpArena and Web Frameworks Benchmark."
weight: 2
---

This page tracks independent, external benchmark suites run and published by third-party maintainers on their own hardware. Self-hosted bare-metal numbers are kept strictly separate under [Own Infrastructure]({{< relref "/docs/perf/own-infrastructure" >}}).

---

## Submission Status

| Benchmark Suite | Category / Track | Pull Request | Validation Status | Official Results |
|---|---|---|---|---|
| **[HttpArena](https://github.com/http-arena/HttpArena)** | `Infrastructure` (reverse proxies & static-file servers) | [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906) | CI validated (100% green) | Queued for official 64-core AMD Threadripper PRO 3995WX run |
| **[Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks)** | `goose / naati` (HTTP routing via `zrk`) | [PR `#10507`](https://github.com/the-benchmarker/web-frameworks/pull/10507) | Merged (CI green) | Awaiting next automated leaderboard run |

---

## HttpArena (`Infrastructure`)

- **Repository:** [http-arena/HttpArena](https://github.com/http-arena/HttpArena) · **Leaderboard:** [http-arena.com](https://http-arena.com/)
- **Submission:** [http-arena/HttpArena#1906](https://github.com/http-arena/HttpArena/pull/1906)
- **Official Host:** AMD Ryzen Threadripper PRO 3995WX (64 cores / 128 threads, 251 GiB RAM, Ubuntu 24.04 LTS, 64 logical CPUs for server vs 64 for load generators)
- **Scored Infrastructure Profiles (9 total, max 9,000 raw / 13,500 with memory bonus):**
  - **HTTP/1.1:** `baseline`, `pipelined`, `limited-conn`, `json-tls`, `static-tls`
  - **HTTP/2:** `baseline-h2`, `static-h2`
  - **HTTP/3 (QUIC):** `baseline-h3`, `static-h3`
- **Additional Reference Profiles Subscribed:** `json-comp`, `8gbit`, `baseline-h2c`, `json-h2c`
- **Build:** Built from a tagged release with HttpArena's benchmark routes served via **naati**'s native HTTP, `gzip`, and `brotli_static` support.

Official `http-arena.com` numbers and composite rank will be linked and embedded here as soon as HttpArena publishes the batch containing PR `#1906`.

---

## Web Frameworks Benchmark (`the-benchmarker/web-frameworks`)

- **Repository:** [the-benchmarker/web-frameworks](https://github.com/the-benchmarker/web-frameworks)
- **Submission:** [the-benchmarker/web-frameworks#10507](https://github.com/the-benchmarker/web-frameworks/pull/10507)
- **Build:** Adds the `goose` language definition and `goose/naati` entry (`naati v0.1.1`, portable Clang `-O3 -flto=thin` build) serving the Web Frameworks Benchmark routes.

Official leaderboard results will be linked here once included in the next automated benchmark run.
