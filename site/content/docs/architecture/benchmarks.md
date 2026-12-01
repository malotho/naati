---
title: Benchmarks & Methodology
weight: 3
---

## Official Benchmarking Policy (HttpArena)

Published performance numbers for **naati** are based **exclusively on the independent [HttpArena](https://github.com/MDA2AV/HttpArena) (`Infrastructure` category) benchmark submission**.

{{< callout type="info" >}}
Self-reported VM or local loopback throughput tables are intentionally omitted. Official multi-core Linux results comparing **naati** against NGINX and other infrastructure proxies will be linked here directly from the published **HttpArena** submission.
{{< /callout >}}

## Local Profiling & Fair Comparison Rules

**naati** ships its local benchmark harness in `bench/` so contributors can profile changes side-by-side against like-for-like NGINX 1.30.8 (`build/ref-min/sbin/nginx`) on their own Linux hardware:

1. Compile both binaries with the **exact same optimization level** (e.g., `-O2` on both, or `make release` Clang/GCC `-O3 -march=native -flto` vs matching NGINX flags) with security hardening enabled.
2. Run **identical `nginx.conf`** settings (`worker_processes`, `worker_cpu_affinity auto;`, `reuseport`, `keepalive`).
3. Pin the server and load generator to **separate CPU cores** (`taskset`) and interleave rounds (`A/B/A/B`) to eliminate thermal and scheduling drift.
4. Measure **realistic multi-URI, TLS 1.3, HTTP/2, HTTP/3, proxy keepalive, gRPC, and cache workloads** — not just a single static URL.

## Running the Included Harness (Linux)

```sh
# Build reference NGINX (matching module set), naati, and wrk
tools/build-nginx.sh
tools/build-nginx-min.sh
tools/build-wrk.sh
make nginx
make release      # Clang/GCC -O3 -march=native -flto

# Initialize benchmark fixtures under build/bench/ (run once)
bench/perf/setup.sh

# Run interleaved A/B rounds (static, many-URI, pipelining, proxy, HTTP/2, cache)
bench/perf/abn.sh 3 4 refmin build/sbin/nginx build/sbin/nginx-release

# TLS & HTTP/2 workloads (requires h2load from nghttp2-client)
bench/tls.sh 3 5 refmin build/sbin/nginx-release

# gRPC unary workloads (h2c and TLS)
bench/grpc.sh 3 30000 refmin build/sbin/nginx-release

# Syscall profiling (strace -c) and deterministic instruction counts (callgrind)
STRACE=1 bench/perf/one.sh build/sbin/nginx-release tuned /1k.html 2
BIN=build/sbin/nginx bench/perf/cg.sh tuned /1k.html 3
```
