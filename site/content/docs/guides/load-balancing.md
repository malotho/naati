---
title: Load Balancing & DNS
description: "Configure weighted round-robin, least_conn, consistent hashing, dynamic DNS resolve and SRV discovery, and sticky sessions."
weight: 5
---

**naati** supports every standard NGINX load-balancing algorithm, shared-memory `zone` state across workers, dynamic DNS resolution (including SRV records), and sticky sessions.

## Load-Balancing Algorithms

```nginx
# Weighted round-robin (default)
upstream api_rr {
    zone api_rr 64k;
    server 10.0.1.10:8080 weight=3 max_fails=3 fail_timeout=30s;
    server 10.0.1.11:8080 weight=1;
    server 10.0.1.12:8080 backup;
    keepalive 64;
}

# Least active connections
upstream api_lc {
    zone api_lc 64k;
    least_conn;
    server 10.0.1.10:8080;
    server 10.0.1.11:8080;
}

# Consistent hashing (e.g. cache sharding)
upstream cache_ring {
    zone cache_ring 64k;
    hash $request_uri consistent;
    server 10.0.2.10:8080;
    server 10.0.2.11:8080;
}
```

## Dynamic DNS `resolve` & SRV Discovery

Use `resolver` + `zone` + `resolve` to pick up service IP changes automatically without reloading:

```nginx
http {
    resolver 10.0.0.2 valid=30s ipv6=off;

    upstream service_mesh {
        zone service_mesh 128k;
        server api.service.internal service=_http._tcp resolve;
        keepalive 32;
    }
}
```

## Sticky Sessions

```nginx
upstream stateful_app {
    zone stateful_app 64k;
    server 10.0.3.10:8080;
    server 10.0.3.11:8080;
    sticky cookie srv_id expires=1h domain=.example.com path=/;
}
```
