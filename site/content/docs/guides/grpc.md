---
title: gRPC Proxying
description: "Proxy unary and streaming gRPC traffic over h2c and TLS with HTTP/2 keepalive pools and trailer forwarding."
weight: 3
---

**naati** natively proxies unary and streaming gRPC over HTTP/2 (`grpc://` for h2c, `grpcs://` for TLS) with full trailer forwarding (`grpc-status`, `grpc-message`, and `$upstream_trailer_*`).

## TLS Termination to h2c gRPC Backend

```nginx
upstream grpc_services {
    server 10.0.2.10:50051;
    server 10.0.2.11:50051;
    keepalive 32;
}

server {
    listen 443 ssl;
    http2 on;
    server_name grpc.example.com;

    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;

    location /my.package.Service/ {
        grpc_pass grpc://grpc_services;
        grpc_read_timeout 60s;
        grpc_send_timeout 60s;
        grpc_set_header X-Request-ID $request_id;
    }
}
```

## End-to-End TLS gRPC (`grpcs://`)

```nginx
location / {
    grpc_pass grpcs://grpc_tls_backend;
    grpc_ssl_trusted_certificate /etc/nginx/certs/upstream-ca.pem;
    grpc_ssl_verify on;
    grpc_ssl_server_name on;
}
```

## Logging gRPC Status Trailers

```nginx
log_format grpc '$remote_addr "$request" $status grpc=$upstream_trailer_grpc_status rt=$request_time';
access_log /var/log/nginx/grpc.log grpc;
```
