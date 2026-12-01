---
title: TLS & kTLS
weight: 2
---

**naati** links against **OpenSSL 3** and supports SNI, HTTP/2 ALPN, shared TLS session caches, session tickets, mutual TLS (mTLS), OCSP stapling, upstream TLS verification, and opt-in kernel TLS (kTLS).

## Modern HTTPS + HTTP/2 Configuration

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name example.com;

    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    ssl_stapling on;
    ssl_stapling_verify on;
    ssl_trusted_certificate /etc/nginx/certs/chain.pem;
    resolver 1.1.1.1 9.9.9.9 valid=300s;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
```

## Mutual TLS (mTLS) Client Verification

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name internal.example.com;

    ssl_certificate        /etc/nginx/certs/server.crt;
    ssl_certificate_key    /etc/nginx/certs/server.key;
    ssl_client_certificate /etc/nginx/certs/ca.crt;
    ssl_verify_client      on;
    ssl_ocsp               leaf;

    location / {
        proxy_set_header X-Client-DN $ssl_client_s_dn;
        proxy_set_header X-Client-Verify $ssl_client_verify;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

## Opt-In Kernel TLS (kTLS)

When serving large static files over TLS on a Linux kernel with the `tls` ULP module loaded (`sudo modprobe tls`), you can opt into `SSL_sendfile` via OpenSSL `ssl_conf_command`:

```nginx
server {
    listen 443 ssl;
    http2 on;
    sendfile on;
    ssl_conf_command Options KTLS;

    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;
}
```
