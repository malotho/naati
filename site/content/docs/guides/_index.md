---
title: Guides
description: "Production configuration recipes for naati using standard nginx.conf syntax across proxy, TLS, HTTP/3, gRPC, caching, and containers."
weight: 3
---

Task-oriented production recipes using standard `nginx.conf` syntax.

{{< cards >}}
  {{< card link="reverse-proxy" title="Reverse Proxy" subtitle="HTTP/1.1 keepalive, HTTP/2 upstreams, WebSockets, and headers." icon="switch-horizontal" >}}
  {{< card link="tls-and-ktls" title="TLS, HTTP/3 & kTLS" subtitle="TLS 1.3, HTTP/3 (QUIC), SNI, ALPN h2, mTLS, OCSP stapling, and opt-in kTLS." icon="lock-closed" >}}
  {{< card link="grpc" title="gRPC Proxying" subtitle="h2c & TLS gRPC upstreams, load balancing, and trailers." icon="lightning-bolt" >}}
  {{< card link="caching" title="HTTP Caching" subtitle="proxy_cache, fastcgi_cache, cache lock, stale serving, and Vary." icon="database" >}}
  {{< card link="load-balancing" title="Load Balancing & DNS" subtitle="Consistent hashing, least_conn, DNS resolve/SRV, zones, and sticky." icon="server" >}}
  {{< card link="stream-and-mail" title="Stream (L4) & Mail" subtitle="TCP/UDP proxying, ssl_preread, PROXY protocol, and SMTP/IMAP/POP3." icon="globe-alt" >}}
  {{< card link="security-hardening" title="Security Hardening" subtitle="Rate limiting, connection limits, auth_request, and header hygiene." icon="shield-check" >}}
  {{< card link="docker-and-kubernetes" title="Docker & Kubernetes" subtitle="envsubst templates, cgroup worker tuning, unprivileged pods, and probes." icon="cube" >}}
{{< /cards >}}
