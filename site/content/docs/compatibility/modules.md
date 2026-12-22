---
title: Modules Matrix
description: "Complete matrix of compiled-in HTTP, TLS, HTTP/2, HTTP/3, stream, and mail modules in naati and out-of-scope features."
weight: 1
---

**naati** compiles all supported modules directly into a single binary (no runtime `load_module` overhead).

## Compiled-In Modules

### Core & HTTP Core
- `core`, `events` (`io_uring` / `epoll`), `http_core`, `http_log`, `http_upstream` (all balancers, `keepalive`, `zone`, `resolve`, SRV `service=`, `sticky`, `hash ... consistent`)
- `http_index`, `http_autoindex`, `http_random_index_module`, `http_try_files`, `http_static`
- `http_access`, `http_auth_basic`, `http_auth_request_module`, `http_secure_link_module`
- `http_limit_conn`, `http_limit_req`, `http_map`, `http_geo`, `http_split_clients`, `http_browser`, `http_referer`
- `http_rewrite` (PCRE2), `http_headers`, `http_charset`, `http_userid`, `http_empty_gif`
- `http_gzip`, `http_gzip_static_module`, `http_gunzip_module`
- `http_sub_module`, `http_addition_module`, `http_ssi`, `http_slice_module`, `http_mirror`
- `http_realip_module`, `http_stub_status_module`
- `http_dav_module`, `http_flv_module`, `http_mp4_module`

### HTTP Protocols & Upstreams
- `http_ssl_module` (OpenSSL 3, TLS 1.2/1.3, SNI, ALPN, mTLS, OCSP stapling, client OCSP, opt-in kTLS)
- `http_v2_module` (client & upstream `proxy_http_version 2`)
- `http_v3_module` (QUIC v1, QPACK, and HTTP/3 with automatic Linux UDP GSO batching)
- `http_proxy` (`proxy_cache`, `proxy_store`), `http_fastcgi` (`fastcgi_cache`, `fastcgi_store`)
- `http_grpc` (unary & streaming over h2c/TLS with trailers)
- `http_memcached`, `http_uwsgi` (`uwsgi_cache`, `uwsgi_store`), `http_scgi` (`scgi_cache`, `scgi_store`)
- `brotli_static` (precompressed `.br` static serving across HTTP/1.1, HTTP/2, and HTTP/3)

### Stream (Layer 4) & Mail
- `stream` (TCP & UDP), `stream_ssl_module`, `stream_realip_module`, `stream_ssl_preread_module`, `stream_pass`
- `mail`, `mail_ssl_module` (SMTP, IMAP, POP3)

---

## Not Currently Built / Out of Scope

| Feature / Module | Status | Notes |
|---|---|---|
| Dynamic `load_module` | Compile-time `ADD_MODULES` | Default builds reject all `load_module` directives; binaries built with `make ADD_MODULES=<dir>` accept `load_module` only for `.so` basenames of compiled-in modules and reject all others |
| OpenResty / `ngx_http_lua_module` | Out of scope | Use standard `nginx.conf` directives, `map`, `auth_request`, or upstreams |
| `quic_bpf_module` | Not built | Standard UDP `reuseport` + GSO batching used for QUIC/HTTP/3 |
| `http_xslt_filter`, `http_image_filter`, `http_perl`, `geoip` | Not built | Optional legacy modules excluded |
| `thread_pool` / `aio threads` | Not built | Native Linux `io_uring` and non-blocking `epoll` + `sendfile` / kTLS used |
