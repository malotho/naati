---
title: Documentation
weight: 1
---

**naati** is a faster, more secure drop-in replacement for NGINX written in [Goose](https://aardappel.github.io/goose/), open source under **Apache-2.0**.

It runs your existing NGINX 1.x configurations (`nginx.conf`), CLI flags (`-t`, `-T`, `-s reload`), master/worker signals (`SIGHUP`, `SIGUSR1`, `SIGQUIT`), and official Docker image layouts directly.

## Start Here

{{< cards >}}
  {{< card link="getting-started/migrating-from-nginx" title="Migrating from NGINX" subtitle="Zero-downtime 5-step playbook to validate and swap an existing NGINX deployment." icon="switch-horizontal" >}}
  {{< card link="getting-started/quickstart" title="Drop-In Quickstart" subtitle="Run naati in 60 seconds with Docker, Docker Compose, Kubernetes, or Linux packages." icon="lightning-bolt" >}}
  {{< card link="compatibility/directives-index" title="Directives Index (719)" subtitle="Instant searchable reference of every directive built into naati." icon="search" >}}
  {{< card link="guides" title="Production Guides" subtitle="Recipes for reverse proxying, TLS/kTLS, gRPC, caching, load balancing, stream, and mail." icon="book-open" >}}
  {{< card link="operations/systemd-and-signals" title="Operations & Tuning" subtitle="Systemd, zero-downtime reloads, log rotation, tuning, and troubleshooting." icon="cog" >}}
  {{< card link="architecture" title="Architecture, Improvements & Security" subtitle="System overview, security model, improvements over NGINX, and HttpArena benchmarking policy." icon="shield-check" >}}
{{< /cards >}}
