---
title: Third-Party Benchmarks
weight: 2
---

This page tracks independent, external benchmark suites run and published by third-party maintainers on their own hardware. Self-hosted bare-metal numbers are kept strictly separate under [Own Infrastructure]({{< relref "/docs/perf/own-infrastructure" >}}).

---

## Submission Status

| Benchmark Suite | Category / Track | Pull Request | Validation Status | Official Results |
|---|---|---|---|---|
| **[HttpArena](https://github.com/http-arena/HttpArena)** | `Infrastructure` (reverse proxies & static-file servers) | [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906) | CI validated (100% green) | Queued for official 64-core AMD Threadripper PRO 3995WX run |
| **[Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks)** | `goose / naati` (HTTP routing via `zrk`) | [PR `#10507`](https://github.com/the-benchmarker/web-frameworks/pull/10507) | 5/5 CI checks green | Awaiting merge and next automated leaderboard run |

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
- **Implementation:** Built from tagged release with a compiled-in Goose HttpArena handler module (`harena.goose`) using Goose's stdlib JSON module (`stdlib/json.goose`), plus **naati**'s native `return`, `gzip`, and `brotli_static` fast paths.

Official `http-arena.com` numbers and composite rank will be linked and embedded here as soon as HttpArena publishes the batch containing PR `#1906`.

---

## Web Frameworks Benchmark (`the-benchmarker/web-frameworks`)

- **Repository:** [the-benchmarker/web-frameworks](https://github.com/the-benchmarker/web-frameworks)
- **Submission:** [the-benchmarker/web-frameworks#10507](https://github.com/the-benchmarker/web-frameworks/pull/10507)
- **Implementation:** Adds the `goose` language definition and `goose/naati` entry (`naati v0.1.1`, portable Clang `-O3 -flto=thin` build, zero-regex compiled handler for `POST /user` and `GET /user/:id` with native fast-path `GET /`).

Official leaderboard results will be linked here once PR `#10507` is merged and included in the next automated benchmark run.
