# Performance & Benchmarking

**naati** separates self-hosted bare-metal benchmarks ([Own Infrastructure](https://malotho.github.io/naati/docs/perf/own-infrastructure/)) from external maintainer-run leaderboards ([Third-Party Benchmarks](https://malotho.github.io/naati/docs/perf/third-party/)).

---

## Own Infrastructure: Bare-Metal Drop-In A/B (`naati v0.1.1` vs NGINX `1.30.8`)

> **Baseline note:** The self-hosted bare-metal A/B tables below are an archived `naati v0.1.1` baseline (prior to `open_file_cache`, HTTP/2, HTTP/3 UDP GSO, and dual-stack IPv6 updates) pending a fresh `v0.1.11` bare-metal rerun. See **Third-Party Benchmarks** below for the latest `2026-12-10` 64-core HttpArena results.

### Hardware & Toolchain

- **Host:** Vultr Bare Metal `vbm-4c-32gb` (dedicated physical server, no hypervisor)
- **CPU / RAM:** Intel Xeon E3-1270 v6 @ 3.80 GHz (4c/8t, turbo 4.20 GHz), 32 GiB RAM
- **OS / Kernel:** Ubuntu 24.04 LTS, Linux `6.8.0-151-generic`, OpenSSL `3.0.13`
- **Binaries:** `naati v0.1.1` (`41bbdf7`) vs NGINX `1.30.8` built from `tools/modules.conf` (matching module set)
- **Compilers:** GCC `13.3.0` (Track 1) · Clang `18.1.3` + `lld` (Tracks 2 & 3)
- **Protocol:** 5 interleaved rounds (`A/B/A/B`) × 6 s per workload (gRPC: 5 × 30,000 unary calls), medians reported; server and load generator pinned to separate physical cores (`CPU 0` vs `CPU 1` for 1w; `CPUs 0–1` vs `2–3` for 2w)

### Track 2: Matched Clang `18.1.3` `-O3 -march=native -flto=thin` (Single Core)

| Workload | NGINX `1.30.8` (req/s) | `naati v0.1.1` (req/s) | Speedup | Server CPU/req (NGINX → naati) | Notes |
|---|---:|---:|---:|---:|---|
| Static 1 KB (realistic, `access_log` on) | 42,230 | **131,533** | **3.11×** | 23.7 µs → **7.6 µs** | Default realistic config |
| Static 1 KB (tuned, buffered `access_log`) | 54,173 | **131,140** | **2.42×** | 18.2 µs → **7.6 µs** | Buffered `access_log` + `open_file_cache` (no-op in v0.1.1) |
| Many-URI static (4,096 files) | 43,384 | **83,641** | **1.93×** | 23.1 µs → **12.0 µs** | Multi-URI routing across 4,096 files |
| HTTP/1.1 Pipelined (depth 16) | 19,041 | **560,495** | **29.44×** | 24.8 µs → **1.8 µs** | 16-deep HTTP/1.1 pipelining |
| HTTP/2 Static (h2c, `h2load`) | 34,247 | **353,915** | **10.33×** | 29.2 µs → **2.8 µs** | Multiplexed HTTP/2 |
| TLS 1.3 HTTP/2 (`h2load`) | 36,244 | **283,592** | **7.82×** | 27.5 µs → **3.5 µs** | TLS 1.3 over HTTP/2 |
| TLS 1.3 HTTP/1.1 Keepalive | 33,222 | **87,664** | **2.64×** | 30.1 µs → **11.4 µs** | Shared OpenSSL `3.0.13` |
| HTTP Cache HIT (1 KB, `proxy_cache`) | 39,541 | **87,118** | **2.20×** | 25.2 µs → **11.5 µs** | Lock-free shared-zone cache |
| HTTP Cache HIT (100 KB, `proxy_cache`) | 28,401 | **29,072** | **1.02×** | 30.7 µs → **27.2 µs** | Loopback bandwidth-bound |
| gRPC Unary Proxy (h2c) | 13,299 | **19,673** | **1.48×** | 75.0 µs → **46.0 µs** | 30,000 calls × 5 rounds |
| gRPC Unary Proxy (TLS 1.3) | 12,079 | **17,342** | **1.44×** | 81.7 µs → **51.3 µs** | 30,000 calls × 5 rounds |
| Reverse Proxy (`proxy_pass`, no keepalive) | 18,951 | **19,683** | **1.04×** | 52.6 µs → **50.8 µs** | Upstream TCP connect-bound |
| Reverse Proxy (`proxy_pass` + keepalive) | 45,567 | 45,797 | 1.01× | 21.9 µs → 21.8 µs | Tie |
| Static `Connection: close` | 22,331 | 22,299 | 1.00× | 36.5 µs → **24.9 µs** | Tie on RPS; **32% less server CPU** |
| TLS 1.3 Handshake (resumed / full) | 2,801 / 1,619 | 2,829 / 1,610 | 1.01× / 0.99× | 356/391 → 352/406 µs | Tie (OpenSSL handshake crypto) |
| HTTP/2 Reverse Proxy (`h2proxy`) | **42,854** | 36,439 | **0.85×** | **23.4 µs** → 26.0 µs | **NGINX leads** (+18% on H2→H1 proxy) |

### Track 3: Max-Tuned `nginx.conf` + Tail Latency & Memory (Clang `-O3 -march=native -flto=thin`)

Identical tuned config on both servers (`access_log off`, `open_file_cache max=1000 inactive=60s`, `open_file_cache_valid 300s`, `sendfile on`, `tcp_nopush on`, `tcp_nodelay on`, `reuseport`, `multi_accept on`, `timer_resolution 1s`, `keepalive_requests 100000`), `wrk --latency`, 5 interleaved rounds × 6 s:

| Workload | NGINX `1.30.8` RPS | `naati v0.1.1` RPS | Speedup | p50 (NGINX → naati) | p99 (NGINX → naati) | RSS (NGINX → naati) |
|---|---:|---:|---:|---:|---:|---:|
| 1w · Static 1 KB | 80,597 | **128,441** | **1.59×** | 1.23 ms → **771 µs** | 1.29 ms → **812 µs** (−37%) | 30.8 → 36.1 MiB |
| 2w · Static 1 KB | 162,056 | **257,354** | **1.59×** | 629 µs → **365 µs** | 657 µs → **405 µs** (−38%) | 61.3 → 72.0 MiB |
| 2w · Static 64 KB | 76,868 | 75,873 | 0.99× | 591 µs → 656 µs | 37.58 ms → **1.32 ms** (**28.5× lower**) | 61.3 → 71.9 MiB |
| 2w · `return 200 "hello"` | 263,038 | 263,069 | 1.00× | 178 µs → 180 µs | 376 µs → 375 µs | 61.4 → **50.4 MiB** (−18%) |
| 2w · Pipelined 16× | 38,408 | **1,088,371** | **28.34×** | 22.77 ms → **1.12 ms** | 42.80 ms → —\* | 61.9 → 69.8 MiB |

*\*`wrk --latency` reports `0.00us` at p99 for 16× Lua pipelining above 1M req/s; `p50` was `1.12 ms` vs `22.77 ms`. `2w-hello` is client-saturated (`wrk` ceiling on 2 cores); `2w-static64k` is loopback bandwidth-saturated (~4.9 GB/s).*

### Track 1: Matched GCC `13.3.0` `-O2` (Single Core)

| Workload | NGINX `1.30.8` (req/s) | `naati v0.1.1` (req/s) | Speedup |
|---|---:|---:|---:|
| Static 1 KB (realistic / tuned) | 40,933 / 52,516 | **120,600 / 116,970** | **2.95× / 2.23×** |
| Many-URI static (4,096 files) | 41,563 | **77,614** | **1.87×** |
| HTTP/1.1 Pipelined (depth 16) | 19,048 | **496,977** | **26.09×** |
| HTTP/2 Static (h2c) / TLS 1.3 HTTP/2 | 34,246 / 35,943 | **328,170 / 292,262** | **9.58× / 8.13×** |
| TLS 1.3 HTTP/1.1 Keepalive | 32,914 | **92,727** | **2.82×** |
| HTTP Cache HIT (1 KB / 100 KB) | 37,814 / 27,491 | **76,014 / 28,972** | **2.01× / 1.05×** |
| gRPC Unary Proxy (h2c / TLS) | 13,138 / 12,106 | **17,555 / 17,341** | **1.34× / 1.43×** |
| Reverse Proxy (`proxy_pass` / +keepalive) | 18,857 / 46,442 | 19,276 / 45,074 | 1.02× / 0.97× |
| Static `Connection: close` | 22,281 | 22,332 | 1.00× |
| TLS 1.3 Handshake (resumed / full) | 2,801 / 1,619 | 2,817 / 1,610 | 1.01× / 0.99× |
| HTTP/2 Reverse Proxy (`h2proxy`) | **42,988** | 34,405 | **0.80×** |

---

## Own Infrastructure: Self-Hosted HttpArena Infrastructure Harness

Executed using **[HttpArena](https://github.com/http-arena/HttpArena)**'s open-source `scripts/benchmark.sh` (`gcannon`, `wrk`, `h2load`, `h2load-h3`; `RUNS=3 × 5 s`; `lo mtu 1500`; 50/50 physical-core + SMT split) on dedicated Vultr Bare Metal **`vbm-6c-32gb`** (**Intel Xeon E-2286G** @ 4.00 GHz, 6c/12t, 32 GiB RAM, Ubuntu 24.04.5 LTS, **Linux `6.17.0-22-generic`** — exact HttpArena kernel, `3c/6t` server vs `3c/6t` loadgen) head-to-head against HttpArena's Top-3 Infrastructure entries (`okena` #1, `agensio` #2, `nginx` `1.31.4 -O3` #3):

| Rank | Server | Lang | Raw `/9,000` | `+Mem /13,500` | `baseline` | `pipelined` | `limited-conn` | `json-tls` | `static-tls` | `baseline-h2` | `static-h2` | `baseline-h3` | `static-h3` |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **#1** | **okena** | x86-64 Asm | **8,337** | **11,763** | 515,514 | 3,670,832 | 418,650 | **170,265** | **121,248** | **2,886,935** | **314,894** | **974,831** | **144,179** |
| **#2** | **naati-tuned** | **Goose** | **7,033** | **8,388** | **603,834** | 6,965,075 | **437,421** | 149,704 | 111,937 | 2,036,366 | 133,649 | 791,933 | 41,834 |
| **#3** | **agensio** | C++ | **6,869** | **10,227** | 418,692 | 684,589 | 373,082 | 147,748 | 108,248 | 2,437,507 | 265,006 | 921,740 | 120,059 |
| **#4** | **naati** *(PR `#1906`)* | **Goose** | **6,857** | **8,200** | 518,392 | **6,974,876** | 427,403 | 148,961 | 109,272 | 2,035,255 | 134,462 | 803,926 | 41,554 |
| **#5** | **nginx** *(1.31.4 `-O3`)* | C | **4,489** | **5,188** | 399,331 | 483,364 | 346,156 | 123,443 | 88,435 | 350,002 | 107,255 | 680,243 | 50,822 |

- `naati-tuned` (`v0.1.1`, `make pgo` Clang two-stage PGO + ThinLTO, tuned `/baseline11` profile, `gzip_static on`, `backlog=65535`) finished **#2 overall**, beating C++ `agensio` (`6,869`) and tuned NGINX `1.31.4` (`4,489`, winning 8/9 profiles; NGINX led `static-h3` at `50.8k` vs `41.8k`), and beating x86-64 Assembly `okena` on all 3 HTTP/1.1 connection profiles (`baseline` +17%, `pipelined` 1.90×, `limited-conn` +4.5%).
- `1,286` of the `1,304`-point gap to `okena` sits in `static-h2` (`-576 pts`) and `static-h3` (`-710 pts`); across the other 7 profiles combined, `naati-tuned` scores `6,319` vs `okena` `6,337`.
- Archived self-hosted 6-core bare-metal run from before official publication; see **Third-Party Benchmarks** below for official 64-core Threadripper results and [docs/perf/own-infrastructure](https://malotho.github.io/naati/docs/perf/own-infrastructure/) for full per-profile points and latency details.

---

## Third-Party Benchmarks

Independent maintainer-run suites published on external hardware (see [Third-Party Benchmarks](https://malotho.github.io/naati/docs/perf/third-party/) for all live links):

### HttpArena (`Infrastructure`, 64-Core AMD Threadripper PRO 3995WX)

**Snapshot `2026-12-10` (`naati v0.1.8`, Alpha Round):** live numbers and full tables update continuously on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) ([live Overall Infrastructure leaderboard](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906)):

- **12 Official Achievements (`🥇 1 Gold · 🥈 5 Silver · 🥉 6 Bronze`):** [🥇 HTTP/3 Static (`#1/7`, `#1/43` across all HTTP/3 entries)](https://http-arena.com/board/static-h3/#type=infrastructure&tuned=0) · [🥈 HTTP/1.1 (`#2/10`)](https://http-arena.com/#type=infrastructure&tuned=0) · [🥈 HTTP/3 (`#2/7`)](https://http-arena.com/board/http3/#type=infrastructure&tuned=0) · [🥈 Baseline (`#2/10`)](https://http-arena.com/board/baseline/#type=infrastructure&tuned=0) · [🥈 Pipelined (`#2/10`)](https://http-arena.com/board/pipelined/#type=infrastructure&tuned=0) · [🥈 Short-lived (`#2/10`)](https://http-arena.com/board/short-lived/#type=infrastructure&tuned=0) · [🥉 HTTP/2 (`#3/9`)](https://http-arena.com/board/http2/#type=infrastructure&tuned=0) · [🥉 Baseline H/2 (`#3/9`)](https://http-arena.com/board/baseline-h2/#type=infrastructure&tuned=0) · [🥉 Static H/2 (`#3/9`)](https://http-arena.com/board/static-h2/#type=infrastructure&tuned=0) · [🥉 Baseline H/3 (`#3/7`)](https://http-arena.com/board/baseline-h3/#type=infrastructure&tuned=0) · [🥉 JSON TLS (`#3/8`)](https://http-arena.com/board/json-tls/#type=infrastructure&tuned=0) · [🥉 Static TLS (`#3/8`)](https://http-arena.com/board/static-tls/#type=infrastructure&tuned=0), plus [**🥈 #2 Overall Infrastructure**](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) (`7,820` raw; `10,994` with memory efficiency, including **#1 HTTP/2** and **#1 HTTP/3**).
- **Head-to-Head vs. NGINX (`1.31.4`):** **+65.6% Overall** (`7,820` vs `4,723`; **2.25×** with memory efficiency), **+35.7% HTTP/1.1**, **+156.8% HTTP/2**, and **+105.6% HTTP/3**, winning **all 11 of 11** shared profiles (**6.25×** Pipelined, **4.35×** Baseline H/2 with **16×** lower p99, **1.79×** Static H/2 with **8×** lower p99, **3.35×** Static H/3, **1.36×** Baseline H/3, **1.26×** Static TLS, and **6×–18× less RAM**: `197–586 MiB` vs `3.5–3.8 GiB`).
- **Scale, Protocols & Compliance:** **100% protocol compliance** across HTTP/1.1 (`159/159`), HTTP/2 (`146/146`), and HTTP/3 (`85/85`); only Infrastructure server holding **1,000,000 concurrent connections** (`CON-1M` at `76 us` p99 and `CON-1M-TLS` at `131 us` p99); **6.99M req/s** Unary gRPC (`6.78M` TLS; [gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)); and **70.6M req/s** WebSocket Echo Pipelined ([Compare `#naati`](https://http-arena.com/compare/all/#naati)).

### Web Frameworks Benchmark (`goose/naati`)

- **[the-benchmarker/web-frameworks#10507](https://github.com/the-benchmarker/web-frameworks/pull/10507):** Merged (CI green); awaiting next automated `zrk` leaderboard run.

---

## Local Benchmark Harness

To reproduce Tracks 1 and 2 locally against NGINX `1.30.8` (`build/ref-min/sbin/nginx`, matching `tools/modules.conf`):

```sh
# 1. Build pinned Goose compiler, reference NGINX 1.30.8 (same module set), naati, and wrk
make goose
tools/build-nginx.sh
tools/build-nginx-min.sh
tools/build-wrk.sh
make nginx        # -O2 (like-for-like vs refmin)
make release      # Clang/GCC -O3 -march=native -flto (match flags on refmin)

# 2. Initialize benchmark prefixes under build/bench/ (run once)
bench/perf/setup.sh

# 3. Interleaved HTTP/1.1, many-URI, proxy, and HTTP/2 comparisons (CPU 0 vs CPU 1)
bench/perf/abn.sh 5 6 refmin build/sbin/nginx

# 3b. Pipelining and HTTP cache HIT workloads
WLS="pipe cache1k cache100k" bench/perf/abn.sh 5 6 refmin build/sbin/nginx

# 4. Single-core TLS 1.3 harness (bench/conf/tls-realistic.conf)
bench/tls.sh 5 6 refmin build/sbin/nginx

# 5. gRPC unary proxy harness (h2c and TLS)
bench/grpc.sh 5 30000 refmin build/sbin/nginx
```
