---
title: Own Infrastructure
weight: 1
---

All results on this page were executed on **dedicated bare-metal Linux servers** (no hypervisor, no shared vCPUs) with full hardware specs, compiler flags, and reproduction commands documented alongside every table.

{{< callout type="info" >}}
These measurements are self-hosted bare-metal benchmarks. For independent external leaderboards run by third-party maintainers, see [Third-Party Benchmarks]({{< relref "/docs/perf/third-party" >}}).
{{< /callout >}}

---

## Bare-Metal Drop-In A/B: `naati v0.1.1` vs NGINX `1.30.8`

### Test Environment

| Component | Specification |
|---|---|
| **Provider / Plan** | Vultr Bare Metal `vbm-4c-32gb` (dedicated physical host) |
| **CPU** | Intel Xeon E3-1270 v6 @ 3.80 GHz (4 physical cores / 8 threads, turbo up to 4.20 GHz) |
| **RAM** | 32 GiB |
| **OS / Kernel** | Ubuntu 24.04 LTS, Linux `6.8.0-151-generic` (x86-64) |
| **TLS Library** | OpenSSL `3.0.13` (shared system library for both servers) |
| **Compilers** | GCC `13.3.0` (Track 1) · Clang `18.1.3` + `lld` (Tracks 2 & 3) |
| **Binaries** | `naati v0.1.1` (`41bbdf7`) vs NGINX `1.30.8` built from `tools/modules.conf` (identical module set) |
| **Methodology** | 5 interleaved rounds (`A/B/A/B`) × 6 s per workload (gRPC: 5 × 30,000 unary calls); medians reported; server and load generator pinned to separate physical cores (`CPU 0` vs `CPU 1` for 1-worker tracks; `CPUs 0–1` vs `2–3` for 2-worker track) |

---

### Track 2: Matched Clang `-O3 -march=native -flto=thin` (Single Core)

Both NGINX `1.30.8` (`--with-cc=clang --with-cc-opt='-O3 -march=native -flto=thin -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE' --with-ld-opt='-flto=thin -fuse-ld=lld -pie'`) and `naati v0.1.1` (`make release`) compiled with Clang `18.1.3` + ThinLTO + `-O3 -march=native` and binary hardening. Server pinned to physical core `0`, load generator (`wrk` / `h2load` / `ghz`) pinned to physical core `1`.

| Workload | NGINX `1.30.8` (req/s) | `naati v0.1.1` (req/s) | Speedup | Server CPU/req (NGINX → naati) | Notes |
|---|---:|---:|---:|---:|---|
| **Static 1 KB (realistic, `access_log` on)** | 42,230 | **131,533** | **3.11×** | 23.7 µs → **7.6 µs** | Default realistic config |
| **Static 1 KB (tuned, `access_log off`)** | 54,173 | **131,140** | **2.42×** | 18.2 µs → **7.6 µs** | `open_file_cache` enabled |
| **Many-URI static (1,000 files)** | 43,384 | **83,641** | **1.93×** | 23.1 µs → **12.0 µs** | Multi-URI routing & file cache |
| **HTTP/1.1 Pipelined (depth 16)** | 19,041 | **560,495** | **29.44×** | 24.8 µs → **1.8 µs** | Batched `io_uring` pipeline writes |
| **HTTP/2 Static (h2c, `h2load`)** | 34,247 | **353,915** | **10.33×** | 29.2 µs → **2.8 µs** | Multiplexed HTTP/2 fast path |
| **TLS 1.3 HTTP/2 (`h2load`)** | 36,244 | **283,592** | **7.82×** | 27.5 µs → **3.5 µs** | Pure-Goose TLS 1.3 framing over `libcrypto` AEAD |
| **TLS 1.3 HTTP/1.1 Keepalive** | 33,222 | **87,664** | **2.64×** | 30.1 µs → **11.4 µs** | Same OpenSSL `3.0.13` system library |
| **HTTP Cache HIT (1 KB, `proxy_cache`)** | 39,541 | **87,118** | **2.20×** | 25.2 µs → **11.5 µs** | Lock-free shared-zone cache path |
| **HTTP Cache HIT (100 KB, `proxy_cache`)** | 28,401 | **29,072** | **1.02×** | 30.7 µs → **27.2 µs** | Loopback bandwidth-bound (~2.9 GB/s) |
| **gRPC Unary Proxy (h2c)** | 13,299 | **19,673** | **1.48×** | 75.0 µs → **46.0 µs** | 30,000 unary calls × 5 rounds |
| **gRPC Unary Proxy (TLS 1.3)** | 12,079 | **17,342** | **1.44×** | 81.7 µs → **51.3 µs** | 30,000 unary calls × 5 rounds |
| **Reverse Proxy (`proxy_pass`, no keepalive)** | 18,951 | **19,683** | **1.04×** | 52.6 µs → **50.8 µs** | Upstream TCP connect-bound |
| **Reverse Proxy (`proxy_pass` + keepalive)** | 45,567 | 45,797 | 1.01× | 21.9 µs → 21.8 µs | Tie (loopback + upstream ceiling) |
| **Static `Connection: close`** | 22,331 | 22,299 | 1.00× | 36.5 µs → **24.9 µs** | Tie on RPS (TCP teardown ceiling); **32% less server CPU** |
| **TLS 1.3 Handshake (resumed)** | 2,801 | 2,829 | 1.01× | 356.0 µs → 352.3 µs | Tie (OpenSSL 3.0.13 handshake crypto) |
| **TLS 1.3 Handshake (full)** | 1,619 | 1,610 | 0.99× | 391.1 µs → 405.9 µs | Tie (OpenSSL 3.0.13 ECDSA/ECDHE crypto) |
| **HTTP/2 Reverse Proxy (`h2proxy`)** | **42,854** | 36,439 | **0.85×** | **23.4 µs** → 26.0 µs | **NGINX leads** (+18% faster on H2→H1 proxy) |

---

### Track 3: Max-Tuned NGINX Config + Tail Latency & Memory (1 & 2 Workers)

Both Clang `-O3 -march=native -flto=thin` binaries running the **exact same max-tuned `nginx.conf`**: `access_log off`, `open_file_cache max=1000 inactive=60s`, `open_file_cache_valid 300s`, `sendfile on`, `tcp_nopush on`, `tcp_nodelay on`, `reuseport`, `multi_accept on`, `timer_resolution 1s`, `keepalive_requests 100000`. Measured with `wrk --latency` (5 interleaved rounds × 6 s, physical cores `0` vs `1` for 1w; `0–1` vs `2–3` for 2w) and worker RSS summed via `/proc/<pid>/status`.

| Workload | NGINX `1.30.8` RPS | `naati v0.1.1` RPS | Speedup | p50 (NGINX → naati) | p99 (NGINX → naati) | RSS (NGINX → naati) |
|---|---:|---:|---:|---:|---:|---:|
| **1 worker · Static 1 KB** | 80,597 | **128,441** | **1.59×** | 1.23 ms → **771 µs** | 1.29 ms → **812 µs** (−37%) | 30.8 MiB → 36.1 MiB |
| **2 workers · Static 1 KB** | 162,056 | **257,354** | **1.59×** | 629 µs → **365 µs** | 657 µs → **405 µs** (−38%) | 61.3 MiB → 72.0 MiB |
| **2 workers · Static 64 KB** | 76,868 | 75,873 | 0.99× | 591 µs → 656 µs | 37.58 ms → **1.32 ms** (**28.5× lower**) | 61.3 MiB → 71.9 MiB |
| **2 workers · `return 200 "hello"`** | 263,038 | 263,069 | 1.00× | 178 µs → 180 µs | 376 µs → 375 µs | 61.4 MiB → **50.4 MiB** (−18%) |
| **2 workers · Pipelined 16×** | 38,408 | **1,088,371** | **28.34×** | 22.77 ms → **1.12 ms** | 42.80 ms → —\* | 61.9 MiB → 69.8 MiB |

*\*`wrk --latency` reports `0.00us` at p99 for Lua 16× pipelined scripts above 1M req/s due to `wrk`'s pipeline timestamping behavior; median latency (`p50`) was `1.12 ms` vs `22.77 ms`.*

Key observations from Track 3:
- **`2w-hello` is client-saturated** on a 4-core host (`wrk` on cores `2–3` caps at ~263k req/s against both servers), while `naati` uses **18% less RSS** (`50.4 MiB` vs `61.4 MiB`).
- **`2w-static64k` is bandwidth-saturated** (~4.9 GB/s loopback), yet `naati`'s `io_uring` path eliminates the `sendfile` tail spikes seen in NGINX (`1.32 ms` vs `37.58 ms` p99).
- **1-worker → 2-worker scaling** is linear for both servers (`1.59×` advantage holds identically at 1w and 2w).

---

### Track 1: Matched GCC `13.3.0` `-O2` (Default Hardened Builds)

Reference NGINX `1.30.8` (`tools/build-nginx-min.sh`, GCC `13.3.0 -O2`) vs default `make nginx` (`naati v0.1.1`, GCC `13.3.0 -O2`), 5 interleaved rounds × 6 s, physical core `0` vs `1`.

| Workload | NGINX `1.30.8` (req/s) | `naati v0.1.1` (req/s) | Speedup |
|---|---:|---:|---:|
| Static 1 KB (realistic, `access_log` on) | 40,933 | **120,600** | **2.95×** |
| Static 1 KB (tuned, `access_log off`) | 52,516 | **116,970** | **2.23×** |
| Many-URI static (1,000 files) | 41,563 | **77,614** | **1.87×** |
| HTTP/1.1 Pipelined (depth 16) | 19,048 | **496,977** | **26.09×** |
| HTTP/2 Static (h2c) | 34,246 | **328,170** | **9.58×** |
| TLS 1.3 HTTP/2 (`h2load`) | 35,943 | **292,262** | **8.13×** |
| TLS 1.3 HTTP/1.1 Keepalive | 32,914 | **92,727** | **2.82×** |
| HTTP Cache HIT (1 KB) | 37,814 | **76,014** | **2.01×** |
| HTTP Cache HIT (100 KB) | 27,491 | **28,972** | **1.05×** |
| gRPC Unary Proxy (h2c) | 13,138 | **17,555** | **1.34×** |
| gRPC Unary Proxy (TLS 1.3) | 12,106 | **17,341** | **1.43×** |
| Reverse Proxy (`proxy_pass`, no keepalive) | 18,857 | **19,276** | **1.02×** |
| Reverse Proxy (`proxy_pass` + keepalive) | 46,442 | 45,074 | 0.97× |
| Static `Connection: close` | 22,281 | 22,332 | 1.00× |
| TLS 1.3 Handshake (resumed / full) | 2,801 / 1,619 | 2,817 / 1,610 | 1.01× / 0.99× |
| HTTP/2 Reverse Proxy (`h2proxy`) | **42,988** | 34,405 | **0.80×** |

---

### Reproducing the Bare-Metal A/B Suite

Every script used in Tracks 1 and 2 ships in the repository under `bench/`:

```sh
# 1. Build reference NGINX 1.30.8 (matching module set), naati, and wrk
tools/build-nginx.sh
tools/build-nginx-min.sh
tools/build-wrk.sh
make nginx          # GCC -O2 (Track 1)
make release        # Clang/GCC -O3 -march=native -flto (Track 2)

# 2. Initialize fixtures under build/bench/ (run once)
bench/perf/setup.sh

# 3. Run interleaved A/B rounds (5 rounds x 6s; pin server/client with SRV_CPU/CLI_CPU)
bench/perf/abn.sh 5 6 refmin build/sbin/nginx
bench/tls.sh 5 6 refmin build/sbin/nginx
bench/grpc.sh 5 30000 refmin build/sbin/nginx
```

---

## Self-Hosted HttpArena Infrastructure Harness Run

In addition to the drop-in NGINX A/B suite above, we are preparing a full self-hosted multi-core bare-metal run of **[HttpArena](https://github.com/http-arena/HttpArena)**'s open-source `scripts/benchmark.sh` harness across all **9 scored Infrastructure profiles** (`baseline`, `pipelined`, `limited-conn`, `json-tls`, `static-tls`, `baseline-h2`, `static-h2`, `baseline-h3`, `static-h3`) against the full Infrastructure field (`okena`, `agensio`, `nginx`, `fit`, `h2o`, `varnish`, `caddy`, `veil`, `vinyl-cache`) using HttpArena's exact load generators (`gcannon`, `wrk`, `h2load`, `h2load-h3`) and composite scoring formula.

Complete results, composite scores, and raw run artifacts from that bare-metal run will be published in this section as soon as the run completes.
