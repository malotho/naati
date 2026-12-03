---
title: Performance Tuning
description: "Multi-core Linux tuning for naati: reuseport, CPU affinity, brotli_static, upstream keepalive, cgroup auto-tuning, and sysctls."
weight: 2
---

## Recommended Multi-Core Baseline

```nginx
worker_processes     auto;
worker_cpu_affinity  auto;
worker_rlimit_nofile 65535;

events {
    worker_connections 16384;
}

http {
    keepalive_timeout 65;
    keepalive_requests 10000;
    open_file_cache max=10000 inactive=60s;
    open_file_cache_valid 60s;
    brotli_static on;
    gzip_static on;

    server {
        listen 80 reuseport;
        listen 443 ssl reuseport;
        listen 443 quic reuseport;
        http2 on;
        http3 on;
        # server_name, ssl_certificate, and locations
    }
}
```

## Key Tuning Levers

- **`reuseport` + `worker_cpu_affinity auto;`:** Eliminates accept-queue contention across cores on multi-core Linux hosts by giving each worker its own kernel listen queue pinned to a CPU core.
- **Native `io_uring`, UDP GSO & zero-copy defaults:** **naati** automatically enables Linux `io_uring` (falling back to `epoll` where restricted), Linux UDP GSO batching for HTTP/3, `sendfile` for large static files, and `TCP_NODELAY` in HTTP without extra config directives.
- **Precompressed static assets:** Pair `brotli_static on;` and `gzip_static on;` with pre-compressed `.br` / `.gz` assets to avoid per-request compression CPU overhead.
- **Upstream `keepalive`:** Always pair `keepalive 64;` with `proxy_http_version 1.1; proxy_set_header Connection "";` to eliminate per-request TCP handshake overhead to backends.
- **Container CPU limits:** In Docker or Kubernetes with CPU quotas, set `NAATI_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE=1` (requires writable `/etc/nginx/nginx.conf`) or set `worker_processes` explicitly to match the cgroup quota rather than host physical cores.
- **Linux kernel sysctls** for high connection counts:

```sh
sudo sysctl -w \
  net.core.somaxconn=65535 \
  net.ipv4.tcp_max_syn_backlog=65535 \
  net.ipv4.ip_local_port_range="1024 65535" \
  net.core.netdev_max_backlog=16384
```
