---
title: Troubleshooting
description: "Diagnose common naati configuration errors, rootless port permissions, file descriptor limits, and upstream 502/504 errors."
weight: 4
---

## Configuration Fails `naati -t`

Dump the full expanded configuration across all `include`d files to spot misplaced blocks or conflicting `server_name`s:

```sh
naati -T -c /etc/nginx/nginx.conf
```

- **`unknown directive "..."` or `"load_module" is not supported on this platform`:** Check the [Directives Index]({{< relref "/docs/compatibility/directives-index" >}}) and [Modules Matrix]({{< relref "/docs/compatibility/modules" >}}): this typically indicates a third-party/Lua module or a dynamic `load_module` directive (all supported **naati** modules are compiled in statically).

## Permission Denied on Port 80 / 443 or PID File

- In rootless Docker or Kubernetes pods (`runAsNonRoot: true`), use `ghcr.io/malotho/naati:unprivileged` (listens on port `8080`, PID at `/tmp/nginx.pid`).
- On systemd hosts, verify `/run` and `/var/log/naati` (or `/var/log/nginx`) are writable by the configured `user`.

## Too Many Open Files (`EMFILE` / `ENFILE`)

Ensure both `worker_rlimit_nofile` in `nginx.conf` and systemd's `LimitNOFILE=` exceed `2 × worker_connections` (proxying consumes one client fd + one upstream fd per active request).

## Upstream `502 Bad Gateway` / `504 Gateway Timeout`

1. Enable `error_log ... info;` temporarily on the failing `server` or `location` to inspect the exact connect/read/TLS error.
2. Verify `proxy_ssl_server_name on;` is set when proxying to HTTPS upstreams behind SNI.
3. Dual-stack IPv4/IPv6 upstreams, `AAAA` DNS resolution, upstream `zone` resolution, `stream`, `mail`, and OCSP responders are supported out of the box. If your host or container has no IPv6 routing (causing `ENETUNREACH` or `EADDRNOTAVAIL` on `AAAA` peers), either enable IPv6 networking or add `ipv6=off` on `resolver` to restrict resolution to IPv4.
