# Performance & Benchmarking

**naati** separates self-hosted bare-metal benchmarks ([Own Infrastructure](https://malotho.github.io/naati/docs/perf/own-infrastructure/)) from external maintainer-run leaderboards ([Third-Party Benchmarks](https://malotho.github.io/naati/docs/perf/third-party/)).

---

## Own Infrastructure: Bare-Metal Drop-In A/B (`naati v0.1.11` vs NGINX `1.30.8`)

### Hardware & Toolchain (`2026-12-10`)

- **Host:** Vultr Bare Metal `vbm-4c-32gb` (dedicated physical server, New Jersey, no hypervisor)
- **CPU / RAM:** Intel Xeon E3-1270 v5 @ 3.60 GHz (4c/8t, turbo 4.00 GHz), 62 GiB RAM
- **OS / Kernel:** Ubuntu 24.04.5 LTS, Linux `6.8.0-151-generic`, OpenSSL `3.0.13`
- **Binaries:** `naati v0.1.11` (`2ca8ac8`) vs NGINX `1.30.8` built from `tools/modules.conf` (matching module set)
- **Compilers:** GCC `13.3.0` (Track 1) · Clang `18.1.3` + `lld` (Tracks 2 & 3)
- **Protocol:** 5 interleaved rounds (`A/B/A/B`) × 6 s per workload (gRPC: 5 × 30,000 unary calls), medians reported; server and load generator pinned to separate physical cores (`CPU 0` vs `CPU 1` for 1w; `CPUs 0–1` vs `2–3` for 2w)

### Track 2: Matched Clang `18.1.3` `-O3 -march=native -flto=thin` (Single Core)

| Workload | NGINX `1.30.8` (req/s) | `naati v0.1.11` (req/s) | Speedup | Server CPU/req (NGINX → naati) | Notes |
|---|---:|---:|---:|---:|---|
| Static 1 KB (realistic, `access_log` on) | 36,638 | **110,749** | **3.02×** | 27.3 µs → **9.0 µs** | Default realistic config |
| Static 1 KB (tuned, buffered `access_log`) | 51,518 | **110,652** | **2.15×** | 19.4 µs → **9.0 µs** | Buffered `access_log` + `open_file_cache` |
| Many-URI static (4,096 files) | 37,148 | **72,825** | **1.96×** | 26.9 µs → **13.7 µs** | Multi-URI routing across 4,096 files |
| HTTP/1.1 Pipelined (depth 16) | 19,036 | **526,009** | **27.63×** | 23.2 µs → **1.9 µs** | 16-deep HTTP/1.1 pipelining |
| HTTP/2 Static (h2c, `h2load`) | 29,857 | **345,417** | **11.57×** | 33.5 µs → **2.9 µs** | Multiplexed HTTP/2 |
| TLS 1.3 HTTP/2 (`h2load`) | 32,746 | **302,378** | **9.23×** | 30.6 µs → **3.3 µs** | TLS 1.3 over HTTP/2 |
| TLS 1.3 HTTP/1.1 Keepalive | 29,594 | **76,644** | **2.59×** | 33.7 µs → **13.2 µs** | Shared OpenSSL `3.0.13` |
| HTTP Cache HIT (1 KB, `proxy_cache`) | 35,397 | **83,199** | **2.35×** | 28.2 µs → **12.0 µs** | Lock-free shared-zone cache |
| HTTP Cache HIT (100 KB, `proxy_cache`) | 23,350 | **23,573** | **1.01×** | 35.8 µs → **30.7 µs** | Loopback bandwidth-bound; **14% less server CPU** |
| gRPC Unary Proxy (h2c) | 11,901 | **19,269** | **1.62×** | 83.3 µs → **48.0 µs** | 30,000 calls × 5 rounds (0 errors for naati; 1 for NGINX) |
| gRPC Unary Proxy (TLS 1.3) | 11,127 | **16,727** | **1.50×** | 89.0 µs → **54.3 µs** | 30,000 calls × 5 rounds |
| Reverse Proxy (`proxy_pass` + keepalive) | 38,683 | **40,552** | **1.05×** | 25.8 µs → **24.6 µs** | Upstream keepalive reuse |
| HTTP/2 Reverse Proxy (`h2proxy`) | 37,681 | **38,472** | **1.02×** | 26.5 µs → **24.6 µs** | H2→H1 proxy (up from `0.85×` in `v0.1.1`) |
| Reverse Proxy (`proxy_pass`, no keepalive) | 14,198 | 14,197 | 1.00× | 70.2 µs → 70.0 µs | Tie (upstream TCP connect-bound) |
| `return 200 "hello"` | 113,318 | **113,968** | 1.01× | 8.8 µs → **8.4 µs** | Client-bound (`wrk` on 1 core) |
| Static `Connection: close` | 19,381 | 19,323 | 1.00× | 42.7 µs → **28.2 µs** | Tie on RPS; **34% less server CPU** |
| TLS 1.3 Handshake (resumed / full) | 2,630 / 1,544 | 2,645 / 1,548 | 1.01× / 1.00× | 381/420 → 379/432 µs | Tie (OpenSSL handshake crypto) |

### Track 3: Max-Tuned `nginx.conf` + Tail Latency & Memory (Clang `-O3 -march=native -flto=thin`)

Identical tuned config on both servers (`access_log off`, `open_file_cache max=1000 inactive=60s`, `open_file_cache_valid 300s`, `sendfile on`, `tcp_nopush on`, `tcp_nodelay on`, `reuseport`, `multi_accept on`, `timer_resolution 1s`, `keepalive_requests 100000`), `wrk -c100 --latency`, 5 interleaved rounds × 6 s:

| Workload | NGINX `1.30.8` RPS | `naati v0.1.11` RPS | Speedup | p50 (NGINX → naati) | p99 (NGINX → naati) | RSS (NGINX → naati) |
|---|---:|---:|---:|---:|---:|---:|
| 1w · Static 1 KB | 70,798 | **111,155** | **1.57×** | 1.40 ms → **436 µs** | 1.48 ms → **0.91 ms** (−39%) | 7.1 → **6.4 MiB** (−10%) |
| 2w · Static 1 KB | 138,152 | **210,590** | **1.52×** | 710 µs → **228 µs** | 817 µs → **472 µs** (−42%) | 14.2 → **12.6 MiB** (−11%) |
| 2w · Static 64 KB | **56,563** | 52,537 | 0.93× | **805 µs** → 960 µs | 38.33 ms → **1.93 ms** (**19.9× lower**) | 14.1 → **12.7 MiB** (−10%) |
| 2w · `return 200 "hello"` | 215,289 | **215,918** | 1.00× | 224 µs → 226 µs | 463 µs → 463 µs | 14.2 → **12.0 MiB** (−15%) |
| 2w · Pipelined 16× | 38,329 | **1,083,005** | **28.26×** | 22.71 ms → **1.05 ms** | 42.85 ms → n/a\* | 14.5 → **12.4 MiB** (−14%) |

*\*`wrk --latency` reports `0.00us` at p99 for 16× Lua pipelining above 1M req/s; `p50` was `1.05 ms` vs `22.71 ms`. `2w-hello` is client-saturated (`wrk` ceiling on 2 cores); on `2w-static64k`, NGINX leads raw loopback throughput by 7.7% while `naati` cuts p99 latency 19.9× (`1.93 ms` vs `38.33 ms`) and uses 10% less RSS.*

### Track 1: Matched GCC `13.3.0` `-O2` (Single Core)

| Workload | NGINX `1.30.8` (req/s) | `naati v0.1.11` (req/s) | Speedup |
|---|---:|---:|---:|
| Static 1 KB (realistic / tuned) | 35,603 / 48,835 | **111,232 / 111,438** | **3.12× / 2.28×** |
| Many-URI static (4,096 files) | 35,603 | **71,247** | **2.00×** |
| HTTP/1.1 Pipelined (depth 16) | 19,034 | **478,682** | **25.15×** |
| HTTP/2 Static (h2c) / TLS 1.3 HTTP/2 | 29,307 / 32,100 | **305,737 / 272,970** | **10.43× / 8.50×** |
| TLS 1.3 HTTP/1.1 Keepalive | 28,540 | **75,900** | **2.66×** |
| HTTP Cache HIT (1 KB / 100 KB) | 34,392 / 23,402 | **73,453 / 23,629** | **2.14× / 1.01×** |
| gRPC Unary Proxy (h2c / TLS) | 11,906 / 11,059 | **18,912 / 16,501** | **1.59× / 1.49×** |
| Reverse Proxy (`proxy_pass` / +keepalive) | 14,184 / 38,389 | **14,200 / 40,425** | **1.00× / 1.05×** |
| HTTP/2 Reverse Proxy (`h2proxy`) | 36,716 | **39,614** | **1.08×** |
| `return 200 "hello"` | 112,607 | **113,911** | 1.01× |
| Static `Connection: close` | 19,445 | 19,340 | 0.99× |
| TLS 1.3 Handshake (resumed / full) | 2,602 / 1,546 | 2,624 / 1,539 | 1.01× / 1.00× |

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

<!-- HTTPARENA:PERF_SECTION:START -->
### HttpArena (`Infrastructure`, 64-core AMD Ryzen Threadripper PRO 3995WX)

**Snapshot `2026-12-22` (board `2026-12-23`, `naati v0.1.14`, Alpha Round):** live numbers and full tables update continuously on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) ([live Overall Infrastructure leaderboard](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906)):

- **11 Official Achievements (`🥇 1 Gold · 🥈 7 Silver · 🥉 3 Bronze`):** [🥇 HTTP/3 Static (`#1/7`, `#1/52` across all HTTP/3 entries)](https://http-arena.com/board/static-h3/#type=infrastructure&tuned=0) · [🥈 HTTP/1.1 (`#2/10`)](https://http-arena.com/#type=infrastructure&tuned=0) · [🥈 HTTP/2 (`#2/9`)](https://http-arena.com/board/http2/#type=infrastructure&tuned=0) · [🥈 HTTP/3 (`#2/7`)](https://http-arena.com/board/http3/#type=infrastructure&tuned=0) · [🥈 Baseline (`#2/10`)](https://http-arena.com/board/baseline/#type=infrastructure&tuned=0) · [🥈 Short-lived (`#2/10`)](https://http-arena.com/board/short-lived/#type=infrastructure&tuned=0) · [🥈 Static H/2 (`#2/9`)](https://http-arena.com/board/static-h2/#type=infrastructure&tuned=0) · [🥈 Static TLS (`#2/8`)](https://http-arena.com/board/static-tls/#type=infrastructure&tuned=0) · [🥉 Baseline H/2 (`#3/9`)](https://http-arena.com/board/baseline-h2/#type=infrastructure&tuned=0) · [🥉 Baseline H/3 (`#3/7`)](https://http-arena.com/board/baseline-h3/#type=infrastructure&tuned=0) · [🥉 JSON TLS (`#3/8`)](https://http-arena.com/board/json-tls/#type=infrastructure&tuned=0), plus [**🥈 #2 Overall Infrastructure**](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) (`7,506` raw; `10,212` with memory efficiency, including **#1 HTTP/2** and **#1 HTTP/3**).
- **Head-to-Head vs. NGINX:** **+64.5% Overall** (`7,506` vs `4,564`; **2.16×** with memory efficiency), **+26.2% HTTP/1.1**, **+176.4% HTTP/2**, and **+113.6% HTTP/3**, winning **all 15 of 15** shared tests (**4.41×** Baseline H/2 with **14.4×** lower p99, **2.08×** Static H/2 with **6.7×** lower p99, **3.47×** Static H/3, **1.44×** Baseline H/3, **1.70×** Static TLS, **1.29×** JSON TLS, and **7×-18× less RAM** (`205-490 MiB` vs `3.5-3.6 GiB`)).
- **Resilience, Scale & Compliance:** **Protocol compliance:** HTTP/1.1 `170/170` (100%), HTTP/2 `145/146` (99.3%; `146/146` h2c), and HTTP/3 `85/85` (100%); **100% Resilience (`35/35`):** HTTP/1.1 `23/23`, HTTP/2 `8/8`, WebSocket `4/4` (only Infrastructure entry tested; `nginx` not tested; [Resilience Profile](https://http-arena.com/docs/test-profiles/resilience/)); **CON-1M** plaintext `1,000,000` concurrent connections (`77.0 us` p99, `4.74 GiB` RAM, only Infrastructure server completing it); **6.97M req/s** Unary gRPC (`6.90M` TLS; [gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0)); and **69.2M req/s** WebSocket Echo Pipelined ([Compare vs. NGINX](https://http-arena.com/compare/all/#naati-vs-nginx)).
<!-- HTTPARENA:PERF_SECTION:END -->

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
