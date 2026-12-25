---
title: Own Infrastructure
description: "Dedicated bare-metal Linux A/B benchmarks of naati vs NGINX 1.30.8 and self-hosted 6-core HttpArena Infrastructure results."
weight: 1
---

All results on this page were executed on **dedicated bare-metal Linux servers** (no hypervisor, no shared vCPUs) with full hardware specs, compiler flags, and reproduction commands documented alongside every table.

<!-- HTTPARENA:OWN_INFRA_NOTE:START -->
{{< callout type="info" >}}
These measurements are self-hosted bare-metal benchmarks (`naati v0.1.11`, executed `2026-12-10`). For independent external 64-core leaderboards run by third-party maintainers (`#2 Overall Infrastructure`, 11 medals, `35/35` Resilience), see [Third-Party Benchmarks]({{< relref "/docs/perf/third-party" >}}).
{{< /callout >}}
<!-- HTTPARENA:OWN_INFRA_NOTE:END -->

---

## Bare-Metal Drop-In A/B: `naati v0.1.11` vs NGINX `1.30.8`

### Test Environment

| Component | Specification |
|---|---|
| **Provider / Plan** | Vultr Bare Metal `vbm-4c-32gb` (dedicated physical host, New Jersey) |
| **CPU** | Intel Xeon E3-1270 v5 @ 3.60 GHz (4 physical cores / 8 threads, turbo up to 4.00 GHz) |
| **RAM** | 62 GiB |
| **OS / Kernel** | Ubuntu 24.04.5 LTS, Linux `6.8.0-151-generic` (x86-64) |
| **TLS Library** | OpenSSL `3.0.13` (shared system library for both servers) |
| **Compilers** | GCC `13.3.0` (Track 1) · Clang `18.1.3` + `lld` (Tracks 2 & 3) |
| **Binaries** | `naati v0.1.11` (`2ca8ac8`) vs NGINX `1.30.8` built from `tools/modules.conf` (identical module set) |
| **Methodology** | 5 interleaved rounds (`A/B/A/B`) × 6 s per workload (gRPC: 5 × 30,000 unary calls); medians reported; server and load generator pinned to separate physical cores (`CPU 0` vs `CPU 1` for 1-worker tracks; `CPUs 0–1` vs `2–3` for 2-worker track) |

---

### Track 2: Matched Clang `-O3 -march=native -flto=thin` (Single Core)

Both NGINX `1.30.8` (`--with-cc=clang --with-cc-opt='-O3 -march=native -flto=thin -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE' --with-ld-opt='-flto=thin -fuse-ld=lld -pie'`) and `naati v0.1.11` (`make release`) compiled with Clang `18.1.3` + ThinLTO + `-O3 -march=native` and binary hardening. Server pinned to physical core `0`, load generator (`wrk` / `h2load`) pinned to physical core `1`.

| Workload | NGINX `1.30.8` (req/s) | `naati v0.1.11` (req/s) | Speedup | Server CPU/req (NGINX → naati) | Notes |
|---|---:|---:|---:|---:|---|
| **Static 1 KB (realistic, `access_log` on)** | 36,638 | **110,749** | **3.02×** | 27.3 µs → **9.0 µs** | Default realistic config |
| **Static 1 KB (tuned, buffered `access_log`)** | 51,518 | **110,652** | **2.15×** | 19.4 µs → **9.0 µs** | Buffered `access_log` + `open_file_cache` |
| **Many-URI static (4,096 files)** | 37,148 | **72,825** | **1.96×** | 26.9 µs → **13.7 µs** | Multi-URI routing across 4,096 files |
| **HTTP/1.1 Pipelined (depth 16)** | 19,036 | **526,009** | **27.63×** | 23.2 µs → **1.9 µs** | 16-deep HTTP/1.1 pipelining |
| **HTTP/2 Static (h2c, `h2load`)** | 29,857 | **345,417** | **11.57×** | 33.5 µs → **2.9 µs** | Multiplexed HTTP/2 |
| **TLS 1.3 HTTP/2 (`h2load`)** | 32,746 | **302,378** | **9.23×** | 30.6 µs → **3.3 µs** | TLS 1.3 over HTTP/2 |
| **TLS 1.3 HTTP/1.1 Keepalive** | 29,594 | **76,644** | **2.59×** | 33.7 µs → **13.2 µs** | Same OpenSSL `3.0.13` system library |
| **HTTP Cache HIT (1 KB, `proxy_cache`)** | 35,397 | **83,199** | **2.35×** | 28.2 µs → **12.0 µs** | Lock-free shared-zone cache path |
| **HTTP Cache HIT (100 KB, `proxy_cache`)** | 23,350 | **23,573** | **1.01×** | 35.8 µs → **30.7 µs** | Loopback bandwidth-bound; **14% less server CPU** |
| **gRPC Unary Proxy (h2c)** | 11,901 | **19,269** | **1.62×** | 83.3 µs → **48.0 µs** | 30,000 unary calls × 5 rounds (0 errors for naati; 1 error for NGINX in round 5) |
| **gRPC Unary Proxy (TLS 1.3)** | 11,127 | **16,727** | **1.50×** | 89.0 µs → **54.3 µs** | 30,000 unary calls × 5 rounds |
| **Reverse Proxy (`proxy_pass` + keepalive)** | 38,683 | **40,552** | **1.05×** | 25.8 µs → **24.6 µs** | Upstream keepalive reuse |
| **HTTP/2 Reverse Proxy (`h2proxy`)** | 37,681 | **38,472** | **1.02×** | 26.5 µs → **24.6 µs** | H2→H1 reverse proxy (up from `0.85×` in `v0.1.1`) |
| **Reverse Proxy (`proxy_pass`, no keepalive)** | 14,198 | 14,197 | 1.00× | 70.2 µs → 70.0 µs | Tie (upstream TCP connect-bound) |
| **`return 200 "hello"`** | 113,318 | **113,968** | 1.01× | 8.8 µs → **8.4 µs** | Client-bound (`wrk` on 1 core) |
| **Static `Connection: close`** | 19,381 | 19,323 | 1.00× | 42.7 µs → **28.2 µs** | Tie on RPS (TCP teardown ceiling); **34% less server CPU** |
| **TLS 1.3 Handshake (resumed)** | 2,630 | 2,645 | 1.01× | 380.9 µs → 379.0 µs | Tie (OpenSSL 3.0.13 handshake crypto) |
| **TLS 1.3 Handshake (full)** | 1,544 | 1,548 | 1.00× | 419.9 µs → 432.4 µs | Tie (OpenSSL 3.0.13 ECDSA/ECDHE crypto) |

---

### Track 3: Max-Tuned NGINX Config + Tail Latency & Memory (1 & 2 Workers)

Both Clang `-O3 -march=native -flto=thin` binaries running the **exact same max-tuned `nginx.conf`**: `access_log off`, `open_file_cache max=1000 inactive=60s`, `open_file_cache_valid 300s`, `sendfile on`, `tcp_nopush on`, `tcp_nodelay on`, `reuseport`, `multi_accept on`, `timer_resolution 1s`, `keepalive_requests 100000`. Measured with `wrk -c100 --latency` (5 interleaved rounds × 6 s, physical cores `0` vs `1` for 1w; `0–1` vs `2–3` for 2w) and worker RSS summed via `/proc/<pid>/status`.

| Workload | NGINX `1.30.8` RPS | `naati v0.1.11` RPS | Speedup | p50 (NGINX → naati) | p99 (NGINX → naati) | RSS (NGINX → naati) |
|---|---:|---:|---:|---:|---:|---:|
| **1 worker · Static 1 KB** | 70,798 | **111,155** | **1.57×** | 1.40 ms → **436 µs** | 1.48 ms → **0.91 ms** (−39%) | 7.1 MiB → **6.4 MiB** (−10%) |
| **2 workers · Static 1 KB** | 138,152 | **210,590** | **1.52×** | 710 µs → **228 µs** | 817 µs → **472 µs** (−42%) | 14.2 MiB → **12.6 MiB** (−11%) |
| **2 workers · Static 64 KB** | **56,563** | 52,537 | 0.93× | **805 µs** → 960 µs | 38.33 ms → **1.93 ms** (**19.9× lower**) | 14.1 MiB → **12.7 MiB** (−10%) |
| **2 workers · `return 200 "hello"`** | 215,289 | **215,918** | 1.00× | 224 µs → 226 µs | 463 µs → 463 µs | 14.2 MiB → **12.0 MiB** (−15%) |
| **2 workers · Pipelined 16×** | 38,329 | **1,083,005** | **28.26×** | 22.71 ms → **1.05 ms** | 42.85 ms → n/a\* | 14.5 MiB → **12.4 MiB** (−14%) |

*\*`wrk --latency` reports `0.00us` at p99 for Lua 16× pipelined scripts above 1M req/s due to `wrk`'s pipeline timestamping behavior; median latency (`p50`) was `1.05 ms` vs `22.71 ms`.*

Key observations from Track 3:
- **Lower RSS across all 5 workloads:** `naati v0.1.11` uses **10% to 15% less worker RSS** than NGINX `1.30.8` across every 1-worker and 2-worker run (`6.4 MiB` vs `7.1 MiB` for 1w; `12.0–12.7 MiB` vs `14.1–14.5 MiB` for 2w).
- **`2w-static64k` tail latency vs raw loopback throughput:** NGINX leads raw loopback throughput by 7.7% (`56.6k` vs `52.5k` req/s, ~3.7 GB/s vs ~3.4 GB/s), while `naati`'s `io_uring` path eliminates NGINX's `sendfile` tail spikes (`1.93 ms` vs `38.33 ms` p99, **19.9× lower**).
- **`2w-hello` is client-saturated** on a 4-core host (`wrk` on cores `2–3` caps at ~215k req/s against both servers), while `naati` uses **15% less RSS** (`12.0 MiB` vs `14.2 MiB`).
- **1-worker → 2-worker scaling** stays nearly linear (`1.57×` at 1w and `1.52×` at 2w on Static 1 KB, cutting p99 latency by 39% to 42%).

---

### Track 1: Matched GCC `13.3.0` `-O2` (Default Hardened Builds)

Reference NGINX `1.30.8` (`tools/build-nginx-min.sh`, GCC `13.3.0 -O2`) vs default `make nginx` (`naati v0.1.11`, GCC `13.3.0 -O2`), 5 interleaved rounds × 6 s, physical core `0` vs `1`.

| Workload | NGINX `1.30.8` (req/s) | `naati v0.1.11` (req/s) | Speedup |
|---|---:|---:|---:|
| Static 1 KB (realistic, `access_log` on) | 35,603 | **111,232** | **3.12×** |
| Static 1 KB (tuned, buffered `access_log`) | 48,835 | **111,438** | **2.28×** |
| Many-URI static (4,096 files) | 35,603 | **71,247** | **2.00×** |
| HTTP/1.1 Pipelined (depth 16) | 19,034 | **478,682** | **25.15×** |
| HTTP/2 Static (h2c) | 29,307 | **305,737** | **10.43×** |
| TLS 1.3 HTTP/2 (`h2load`) | 32,100 | **272,970** | **8.50×** |
| TLS 1.3 HTTP/1.1 Keepalive | 28,540 | **75,900** | **2.66×** |
| HTTP Cache HIT (1 KB) | 34,392 | **73,453** | **2.14×** |
| HTTP Cache HIT (100 KB) | 23,402 | **23,629** | **1.01×** |
| gRPC Unary Proxy (h2c) | 11,906 | **18,912** | **1.59×** |
| gRPC Unary Proxy (TLS 1.3) | 11,059 | **16,501** | **1.49×** |
| Reverse Proxy (`proxy_pass` + keepalive) | 38,389 | **40,425** | **1.05×** |
| HTTP/2 Reverse Proxy (`h2proxy`) | 36,716 | **39,614** | **1.08×** |
| Reverse Proxy (`proxy_pass`, no keepalive) | 14,184 | 14,200 | 1.00× |
| `return 200 "hello"` | 112,607 | **113,911** | 1.01× |
| Static `Connection: close` | 19,445 | 19,340 | 0.99× |
| TLS 1.3 Handshake (resumed / full) | 2,602 / 1,546 | 2,624 / 1,539 | 1.01× / 1.00× |

---

### Reproducing the Bare-Metal A/B Suite

Every script used in Tracks 1 and 2 ships in the repository under `bench/`:

```sh
# 1. Build pinned Goose compiler, reference NGINX 1.30.8 (matching module set), naati, and wrk
make goose
tools/build-nginx.sh
tools/build-nginx-min.sh
tools/build-wrk.sh
make nginx          # GCC -O2 (Track 1)
make release        # Clang/GCC -O3 -march=native -flto (Track 2)

# 2. Initialize fixtures under build/bench/ (run once)
bench/perf/setup.sh

# 3. Run interleaved A/B rounds (5 rounds x 6s, pinned to CPU 0 vs CPU 1)
bench/perf/abn.sh 5 6 refmin build/sbin/nginx
WLS="pipe cache1k cache100k" bench/perf/abn.sh 5 6 refmin build/sbin/nginx
bench/tls.sh 5 6 refmin build/sbin/nginx
bench/grpc.sh 5 30000 refmin build/sbin/nginx
```

---

## Self-Hosted HttpArena Infrastructure Harness Run

We ran **[HttpArena](https://github.com/http-arena/HttpArena)**'s exact open-source benchmark driver (`scripts/benchmark.sh`) and load generators (`gcannon`, `wrk`, `h2load`, `h2load-h3`) head-to-head against the **Top 3 entries on HttpArena's official Infrastructure leaderboard** — **`okena`** (#1, x86-64 Assembly), **`agensio`** (#2, C++), and **`nginx`** (#3, C, NGINX `1.31.4` `-O3 -march=native`) — alongside both **`naati`** (exact PR `#1906` build) and **`naati-tuned`** (`v0.1.1` Clang two-stage PGO) on the same dedicated bare-metal server.

### Test Environment

| Component | Specification |
|---|---|
| **Provider / Plan** | Vultr Bare Metal `vbm-6c-32gb` (dedicated physical host, Atlanta) |
| **CPU** | Intel Xeon E-2286G @ 4.00 GHz (6 physical cores / 12 threads, turbo 4.90 GHz) |
| **RAM** | 32 GiB |
| **OS / Kernel** | Ubuntu 24.04.5 LTS, **Linux `6.17.0-22-generic`** (same kernel version as HttpArena's official host) |
| **Core Isolation** | 50/50 physical-core + SMT split: `3c/6t` (`0,1,2,6,7,8`) server vs `3c/6t` (`3,4,5,9,10,11`) load generator (`THREADS=6`) |
| **Harness & Profiles** | Exact HttpArena `scripts/benchmark.sh` (`RUNS=3 × 5 s`, best run kept, `lo mtu 1500`, `somaxconn=65535`, `rmem_max/wmem_max=7.5 MB`, kernel cache drop) across all **9 scored Infrastructure profiles** |
| **Entries Tested** | `okena` (`6855d0b`), `agensio` (`v0.1.0-alpha.23`), `nginx` (`1.31.4` `-O3 -march=native` + `ngx_brotli`), `naati` (PR `#1906`: `v0.1.0`, `make release` Clang `-O3 -march=native -flto=thin`), `naati-tuned` (`v0.1.1`, `make pgo` Clang two-stage PGO + ThinLTO, tuned `/baseline11` profile, `gzip_static on`, `backlog=65535`) |

*Methodology note: Vultr's default `/etc/hosts` mapped `::1 localhost` ahead of IPv4, causing `h2load-h3` to send QUIC packets only to `[::1]:8443` against IPv4-only listeners (`nginx` and `naati`). Commenting out `::1 localhost` in `/etc/hosts` matched HttpArena's IPv4 loopback resolution so all 5 servers ran all 9 profiles cleanly.*

### HttpArena Infrastructure Composite Leaderboard (9 Scored Profiles)

Scored using HttpArena's exact [composite formula](https://http-arena.com/docs/scoring/composite-score/): each profile averages RPS across its scored connection counts (`256c` + `1024c` for H2), normalizes `0–1,000` against the field leader (weight `1` each, max **`9,000`** raw), with an optional `+500`/profile memory efficiency bonus (`sqrt(rps) / memoryMB`, max **`13,500`**).

| Rank | Server | Lang | Raw `/9,000` | `+Mem /13,500` | `baseline` | `pipelined` | `limited-conn` | `json-tls` | `static-tls` | `baseline-h2` (avg) | `static-h2` (avg) | `baseline-h3` | `static-h3` |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **#1** | **okena** | x86-64 Asm | **8,337** | **11,763** | 515,514 | 3,670,832 | 418,650 | **170,265** | **121,248** | **2,886,935** | **314,894** | **974,831** | **144,179** |
| **#2** | **naati-tuned** | **Goose** | **7,033** | **8,388** | **603,834** | 6,965,075 | **437,421** | 149,704 | 111,937 | 2,036,366 | 133,649 | 791,933 | 41,834 |
| **#3** | **agensio** | C++ | **6,869** | **10,227** | 418,692 | 684,589 | 373,082 | 147,748 | 108,248 | 2,437,507 | 265,006 | 921,740 | 120,059 |
| **#4** | **naati** *(PR `#1906`)* | **Goose** | **6,857** | **8,200** | 518,392 | **6,974,876** | 427,403 | 148,961 | 109,272 | 2,035,255 | 134,462 | 803,926 | 41,554 |
| **#5** | **nginx** *(1.31.4 `-O3`)* | C | **4,489** | **5,188** | 399,331 | 483,364 | 346,156 | 123,443 | 88,435 | 350,002 | 107,255 | 680,243 | 50,822 |

### Per-Profile Normalized Points (`0–1,000` each) & Tail Latency Highlights

| Server | Raw `/9,000` | `baseline` | `pipelined` | `limited-conn` | `json-tls` | `static-tls` | `baseline-h2` | `static-h2` | `baseline-h3` | `static-h3` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **okena** | **8,337** | 854 | 526 | 957 | **1,000** | **1,000** | **1,000** | **1,000** | **1,000** | **1,000** |
| **naati-tuned** | **7,033** | **1,000** | 999 | **1,000** | 879 | 923 | 705 | 424 | 812 | 290 |
| **agensio** | **6,869** | 693 | 98 | 853 | 868 | 893 | 844 | 842 | 946 | 833 |
| **naati** *(PR `#1906`)* | **6,857** | 859 | **1,000** | 977 | 875 | 901 | 705 | 427 | 825 | 288 |
| **nginx** *(1.31.4 `-O3`)* | **4,489** | 661 | 69 | 791 | 725 | 729 | 121 | 341 | 698 | 352 |

Key findings from the 9-profile run:
- **`naati-tuned` finished #2 overall (`7,033 / 9,000`)**, ahead of C++ **`agensio`** (`6,869`) and **+56.7% ahead of tuned NGINX `1.31.4`** (`4,489`).
- **Beat tuned NGINX `1.31.4` on 8 of 9 profiles** — `pipelined` **14.4×** (`6.97M` vs `483k`, p99 `10.2 ms` vs `223.9 ms`), `baseline-h2` **5.82×** (`2.04M` vs `350k`), `baseline` **+51%** (`603.8k` vs `399.3k`, p99 `7.42 ms` vs `17.30 ms`), `static-tls` **+27%**, `limited-conn` **+26%** (`13.7 ms` vs `35.9 ms` p99), `static-h2` **+25%**, `json-tls` **+21%**, `baseline-h3` **+18%** — while NGINX led on `static-h3` (`50.8k` vs `41.8k`).
- **Beat `okena` (hand-written x86-64 assembly) on all 3 HTTP/1.1 connection profiles** (`baseline` **+17%**, `pipelined` **1.90×**, `limited-conn` **+4.5%** with **46% lower p99 latency**: `13.7 ms` vs `25.6 ms`).
- **Where the remaining gap to #1 lives:** `1,286` of the `1,304`-point gap behind `okena` sits in two profiles — `static-h2` (`-576 pts`) and `static-h3` (`-710 pts`), where larger static-asset delivery over HTTP/2 and HTTP/3 lags `okena`/`agensio`. Across the other 7 profiles combined, `naati-tuned` scores `6,319` vs `okena`'s `6,337` (`0.28%` apart).

*Note: This is an archived self-hosted 6-core bare-metal run from before official publication. See [Third-Party Benchmarks]({{< relref "/docs/perf/third-party" >}}) and the [live HttpArena Infrastructure leaderboard](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) for official 64-core Threadripper results.*
