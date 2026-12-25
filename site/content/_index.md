---
title: "naati: A faster, more secure drop-in replacement for NGINX"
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
    title="1-Line Drop-In Swap"
    subtitle="Same nginx.conf, CLI, and signals: change one FROM line. Built-in brotli_static, 6x-18x less RAM than NGINX under load, and a non-root image ready for strict Kubernetes and OpenShift."
    link="docs/getting-started/migrating-from-nginx"
    style="background: radial-gradient(ellipse at 50% 80%, rgba(0, 208, 132, 0.16), hsla(0, 0%, 100%, 0));"
  >}}
  {{< hextra/feature-card
    title="Memory-Safe, No Rewrite"
    subtitle="HTTP/2, HTTP/3, TLS, request parsing, caching, and config handling run in a memory-safe core. Keep your nginx.conf instead of rebuilding on a new proxy framework like Pingora."
    link="docs/architecture/security-model"
    style="background: radial-gradient(ellipse at 50% 80%, rgba(34, 211, 238, 0.13), hsla(0, 0%, 100%, 0));"
  >}}
<!-- HTTPARENA:HOME_CARDS:START -->
  {{< hextra/feature-card
    title="High-Concurrency Edge"
    subtitle="Only Infrastructure server on HttpArena completing 1,000,000 concurrent connections (77.0 us p99, 4.74 GiB RAM), #2 Overall (+64.5% vs NGINX, winning all 10 shared profiles), 100% Resilience (35/35), 100% HTTP/1.1 & HTTP/3 compliance (99.3% H/2), and native gRPC."
    link="docs/perf/third-party"
    style="background: radial-gradient(ellipse at 50% 80%, rgba(16, 185, 129, 0.14), hsla(0, 0%, 100%, 0));"
  >}}
  {{< hextra/feature-card
    title="Built for Speed"
    icon="lightning-bolt"
    subtitle="Official HttpArena Infrastructure #2 Overall, #2 HTTP/1.1, #2 HTTP/2, #2 HTTP/3, #1 HTTP/3 Static across all 52 entries (11 medals), in 69,226 lines vs 226,994 in NGINX 1.30.8 (70% smaller)."
    link="docs/perf"
  >}}
<!-- HTTPARENA:HOME_CARDS:END -->
  {{< hextra/feature-card
    title="Broad NGINX 1.x Compatibility"
    icon="book-open"
    subtitle="Searchable compatibility index covering HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, gRPC, caching, stream, and mail."
    link="docs/compatibility/directives-index"
  >}}
  {{< hextra/feature-card
    title="Production Ready Ops"
    icon="server"
    subtitle="Native Debian, Ubuntu, and RHEL/Rocky packages, systemd units, naati-nginx-compat shim, and zero-downtime SIGHUP reloads."
    link="docs/operations/systemd-and-signals"
  >}}
{{< /hextra/feature-grid >}}
