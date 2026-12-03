---
title: naati — A faster, more secure drop-in replacement for NGINX
description: "A faster, more secure drop-in replacement for NGINX 1.x with HTTP/2, HTTP/3, TLS 1.3, and gRPC."
layout: hextra-home
---

{{< hextra/hero-badge link="https://github.com/malotho/naati" >}}
  <div class="hx:w-2 hx:h-2 hx:rounded-full hx:bg-primary-400"></div>
  <span>Apache-2.0 · HTTP/1.1 · HTTP/2 · HTTP/3 · TLS 1.3</span>
  {{< icon name="arrow-circle-right" attributes="height=14" >}}
{{< /hextra/hero-badge >}}

<div class="hx:mt-6 hx:mb-6">
{{< hextra/hero-headline >}}
  A faster, more secure&nbsp;<br class="hx:sm:block hx:hidden" />drop-in replacement for NGINX
{{< /hextra/hero-headline >}}
</div>

<div class="hx:mb-10">
{{< hextra/hero-subtitle >}}
  Runs your existing NGINX 1.x configs, Docker layouts,&nbsp;<br class="hx:sm:block hx:hidden" />CLI flags, and reload signals directly.
{{< /hextra/hero-subtitle >}}
</div>

<div class="hx:mb-10 hx:flex hx:flex-wrap hx:gap-3 hx:items-center">
{{< hextra/hero-button text="Migrating from NGINX" link="docs/getting-started/migrating-from-nginx" >}}
{{< hextra/hero-button text="Quickstart" link="docs/getting-started/quickstart" >}}
</div>

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="True NGINX 1.x Drop-In"
    subtitle="Keep your existing nginx.conf, /etc/nginx/conf.d/ layouts, CLI flags, SIGHUP reloads, and SIGQUIT graceful drains."
    link="docs/getting-started/migrating-from-nginx"
    style="background: radial-gradient(ellipse at 50% 80%, rgba(0, 208, 132, 0.16), hsla(0, 0%, 100%, 0));"
  >}}
  {{< hextra/feature-card
    title="Built for Speed"
    subtitle="Official HttpArena Infrastructure #2 HTTP/1.1, #1 Pipelined (43M req/s), and #3 Overall — +53% overall vs NGINX with over 50% less memory."
    link="docs/perf"
    style="background: radial-gradient(ellipse at 50% 80%, rgba(16, 185, 129, 0.14), hsla(0, 0%, 100%, 0));"
  >}}
  {{< hextra/feature-card
    title="Memory-Safe Core"
    subtitle="66,321 lines vs 226,994 in NGINX 1.30.8 (71% smaller). Protocol parsers, HTTP/3, TLS, hash-flood defenses, and config handling run in a memory-safe core."
    link="docs/architecture/security-model"
    style="background: radial-gradient(ellipse at 50% 80%, rgba(34, 211, 238, 0.13), hsla(0, 0%, 100%, 0));"
  >}}
  {{< hextra/feature-card
    title="Broad NGINX 1.x Compatibility"
    icon="book-open"
    subtitle="Searchable compatibility index covering HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, gRPC, caching, stream, and mail."
    link="docs/compatibility/directives-index"
  >}}
  {{< hextra/feature-card
    title="1-Line Docker & K8s Swap"
    icon="cube"
    subtitle="Multi-arch amd64/arm64 images with /etc/nginx/templates envsubst, cgroup worker auto-tuning, and an unprivileged UID 101 variant."
    link="docs/guides/docker-and-kubernetes"
  >}}
  {{< hextra/feature-card
    title="Production Ready Ops"
    icon="server"
    subtitle="Native Debian, Ubuntu, and RHEL/Rocky packages, systemd units, naati-nginx-compat shim, and zero-downtime SIGHUP reloads."
    link="docs/operations/systemd-and-signals"
  >}}
{{< /hextra/feature-grid >}}
