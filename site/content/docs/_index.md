---
title: Documentation
description: "Documentation hub for naati: drop-in NGINX migration, quickstart, guides, compatibility reference, benchmarks, and operations."
weight: 1
---

**naati** is a faster, more secure drop-in replacement for NGINX, open source under **Apache-2.0**.

It runs your existing NGINX 1.x configurations (`nginx.conf`), CLI flags (`-t`, `-T`, `-s reload`), master/worker signals (`SIGHUP`, `SIGUSR1`, `SIGQUIT`), and official Docker image layouts directly.

## Why naati

- **1-line drop-in swap:** Same `nginx.conf`, CLI, and signals: change one `FROM` line (`ghcr.io/malotho/naati:0.1.14-unprivileged`). Built-in `brotli_static`, 6x-18x less RAM than NGINX under load, and a non-root image for strict Kubernetes and OpenShift. See [Migrating from NGINX]({{< relref "/docs/getting-started/migrating-from-nginx" >}}).
- **Memory-safe, no rewrite:** HTTP/2, HTTP/3, TLS, request parsing, caching, and config handling run in a memory-safe core. Keep your `nginx.conf` instead of rebuilding on a new proxy framework like Pingora. See the [Security Model]({{< relref "/docs/architecture/security-model" >}}).
- **High-concurrency edge:** <!-- HTTPARENA:DOCS_INDEX_EDGE:START -->Only Infrastructure server on HttpArena completing 1,000,000 concurrent connections (77.0 us p99, 4.74 GiB RAM), #2 Overall (+64.5% vs NGINX, winning all 10 shared profiles), 100% Resilience (35/35 DoS checks), 100% HTTP/1.1 & HTTP/3 compliance (99.3% H/2), resilient HTTP/2 upstream keepalive, and native gRPC. See [Third-Party Benchmarks]({{< relref "/docs/perf/third-party" >}}).<!-- HTTPARENA:DOCS_INDEX_EDGE:END -->

## Start Here

{{< cards >}}
  {{< card link="getting-started/migrating-from-nginx" title="Migrating from NGINX" subtitle="Zero-downtime 5-step playbook to validate and swap an existing NGINX deployment." icon="switch-horizontal" >}}
  {{< card link="getting-started/quickstart" title="Drop-In Quickstart" subtitle="Run naati in 60 seconds with Docker, Docker Compose, Kubernetes, or Linux packages." icon="lightning-bolt" >}}
  {{< card link="compatibility/directives-index" title="Directives Index" subtitle="Instant searchable reference of every directive built into naati." icon="search" >}}
  {{< card link="guides" title="Production Guides" subtitle="Recipes for reverse proxying, TLS/kTLS, gRPC, caching, load balancing, stream, and mail." icon="book-open" >}}
  {{< card link="operations" title="Operations & Tuning" subtitle="Systemd, zero-downtime reloads, log rotation, tuning, and troubleshooting." icon="cog" >}}
  {{< card link="perf" title="Performance & Benchmarks" subtitle="Bare-metal own-infrastructure benchmarks against NGINX 1.30.8 and third-party submissions." icon="chart-bar" >}}
  {{< card link="architecture" title="Architecture, Improvements & Security" subtitle="System overview, security model, and improvements over NGINX 1.30.8." icon="shield-check" >}}
  {{< card link="reference" title="CLI, Signals & Build Reference" subtitle="Command-line flags, master/worker signals, container environment variables, and source builds." icon="terminal" >}}
{{< /cards >}}
