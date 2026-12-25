---
title: Performance & Benchmarks
description: "Dedicated bare-metal benchmarks against NGINX 1.30.8, self-hosted HttpArena runs, and independent third-party leaderboards."
weight: 5
aliases:
  - /docs/architecture/benchmarks/
---

**naati** separates self-hosted bare-metal benchmarks from independent third-party benchmark suites so readers can always tell who ran each measurement, on what hardware, and with which compiler and configuration flags.

{{< cards >}}
  {{< card link="own-infrastructure" title="Own Infrastructure" subtitle="Dedicated bare-metal Linux benchmarks: matched NGINX 1.30.8 vs naati A/B suites and self-hosted harness runs." icon="server" >}}
<!-- HTTPARENA:PERF_INDEX_CARD:START -->
  {{< card link="third-party" title="Third-Party Benchmarks" subtitle="Official 64-core HttpArena Infrastructure results (#2 Overall, #2 HTTP/1.1, #2 HTTP/2, #2 HTTP/3, #1 HTTP/3 Static, 11 medals, 100% Resilience 35/35) and Web Frameworks Benchmark status." icon="globe-alt" >}}
<!-- HTTPARENA:PERF_INDEX_CARD:END -->
{{< /cards >}}

## Fair Comparison Principles

Every benchmark published under [Own Infrastructure]({{< relref "/docs/perf/own-infrastructure" >}}) follows strict apples-to-apples rules:

1. **Matched toolchains and flags:** Reference NGINX 1.30.8 (`tools/modules.conf`) and **naati** are built with the exact same compiler and optimization flags (both `-O2`, or both Clang `-O3 -march=native -flto=thin` with binary hardening).
2. **Matched `nginx.conf`:** Identical worker count, `reuseport`, `open_file_cache`, `access_log`, and keepalive settings on every A/B run.
3. **Physical-core isolation & interleaved rounds:** Server and load generator are pinned to separate physical cores (`taskset`), running interleaved rounds (`A/B/A/B`) on bare-metal Linux to eliminate virtualization noise and thermal drift.
4. **Full reporting:** Ties, client-capped runs, and workloads where NGINX leads (such as `2w-static64k` raw loopback throughput) are reported alongside wins, together with full hardware metadata and reproduction scripts.
