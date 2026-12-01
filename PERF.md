# Performance & Benchmarking

## Benchmarking Policy (HttpArena)

Published performance results for **naati** are based exclusively on the independent **[HttpArena](https://github.com/MDA2AV/HttpArena)** (`Infrastructure` category) benchmark submission.

Self-reported VM or local loopback throughput numbers are intentionally omitted from public documentation. All official throughput, latency, protocol, and multi-core scaling results will be linked directly from HttpArena once published.

### HttpArena Target Profile

- **Category:** `Infrastructure` (HTTP server / reverse proxy)
- **Recommended build:** `make release` (Clang/GCC `-O3 -march=native -flto` with full binary hardening flags) or `make pgo` (two-stage Profile-Guided Optimization via `tools/pgo-train.sh`)
- **Workloads covered natively:**
  - HTTP/1.1 (keepalive, pipelined, short-lived / `Connection: close`)
  - HTTPS (TLS 1.3)
  - HTTP/2 (`h2c` and TLS 1.3 ALPN)
  - HTTP/3 (QUIC v1 over UDP with automatic Linux UDP GSO)
  - Static file serving and precompressed Brotli (`brotli_static on|off|always;`) across HTTP/1.1, HTTP/2, and HTTP/3
  - Reverse proxy, HTTP caching (`proxy_cache`), and gRPC

---

## Local Benchmark Harness

To run fair, like-for-like local A/B comparisons against NGINX 1.30.8 (`build/ref-min/sbin/nginx`, compiled at `-O2` from `tools/modules.conf`), compare binaries compiled at the same optimization level (`-O2` `build/sbin/nginx` vs `-O2` `refmin`, or recompile `ref-min` with matching `-O3 -march=native -flto` flags when comparing against `build/sbin/nginx-release`):

```sh
# 1. Build reference NGINX 1.30.8 (same module set), naati, and wrk
tools/build-nginx.sh
tools/build-nginx-min.sh
tools/build-wrk.sh
make nginx        # -O2 (like-for-like vs refmin)

# 2. Initialize benchmark prefixes under build/bench/ (run once)
bench/perf/setup.sh

# 3. Interleaved HTTP/1.1, many-URI, proxy, HTTP/2, and cache comparisons
bench/perf/abn.sh 3 4 refmin build/sbin/nginx

# Limit to specific workloads with WLS="..."
WLS="static tuned many pipe h2static cache1k cache100k" \
  bench/perf/abn.sh 3 4 refmin build/sbin/nginx

# 4. Single-core TLS 1.3 harness (bench/conf/tls-realistic.conf)
bench/tls.sh 3 5 refmin build/sbin/nginx

# 5. gRPC unary proxy harness (h2c and TLS)
bench/grpc.sh 3 30000 refmin build/sbin/nginx
```
