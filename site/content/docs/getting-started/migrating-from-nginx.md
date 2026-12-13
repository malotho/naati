---
title: Migrating from NGINX
description: "Zero-downtime 5-step checklist to validate nginx.conf, clear cache directories, canary-test, and migrate from NGINX to naati."
weight: 3
---

**naati** is designed to replace an existing NGINX 1.x deployment without rewriting `nginx.conf`. Follow this zero-downtime checklist to validate your production config before cutting over traffic.

{{% steps %}}

### Pre-Flight Config Validation

Test your existing production configuration directly without stopping NGINX:

```sh
docker run --rm \
  -v /etc/nginx:/etc/nginx:ro \
  ghcr.io/malotho/naati:latest \
  naati -t -c /etc/nginx/nginx.conf
```

If `naati -t` prints `syntax is ok` and `test is successful`, your configuration parses and validates cleanly. Review [Behavioral Notes]({{< relref "/docs/compatibility/behavioral-notes" >}}) for runtime differences to keep in mind.

### Check Out-of-Scope Features

Confirm your config does not rely on features currently outside **naati**'s scope:

- Dynamic `load_module` plugins (all supported **naati** modules are compiled in)
- OpenResty / Lua (`lua_*` directives, including `kubernetes/ingress-nginx` Lua extensions)
- `syslog:server=unix:` or `disable_symlinks on|if_not_owner` *(see [Behavioral Notes]({{< relref "/docs/compatibility/behavioral-notes" >}}))*

Full dual-stack IPv4/IPv6 works out of the box across HTTP/1.1, HTTP/2, HTTP/3 (QUIC), upstreams, DNS `resolver`, upstream `zone` resolution, `stream` (TCP and UDP), `mail` (including `ip6.arpa` PTR and `PROXY TCP6`), OCSP responders with multi-address failover, UDP `syslog`, and `listen` port ranges (`addr:port1-port2`). Check the [Modules Matrix]({{< relref "/docs/compatibility/modules" >}}) or search any directive in the [Directives Index]({{< relref "/docs/compatibility/directives-index" >}}).

### Clear On-Disk HTTP Cache Directories

{{< callout type="warning" >}}
**naati** uses its own crash-safe on-disk format for `proxy_cache_path`, `fastcgi_cache_path`, `uwsgi_cache_path`, and `scgi_cache_path`. Do **not** point **naati** at a populated NGINX cache directory during a live cutover: start with an empty cache directory (or let naati warm a fresh directory).
{{< /callout >}}

### Canary / Staging Swap

Swap a single staging container or canary node first:

- **Docker / K8s:** Change `FROM nginx:...` → `FROM ghcr.io/malotho/naati:latest` (or `unprivileged`).
- **Bare metal / VM:** Install `naati` + `naati-nginx-compat` and restart `nginx.service`. `naati-nginx-compat` preserves existing `/etc/nginx/` configurations across `.deb` and `.rpm` installs (seeding default templates only when absent in `postinstall` or RPM `%posttrans`), while `naati` marks `/etc/naati/*` with `noreplace`.

Verify:
- Status codes, response headers, and `Server:` / `Strict-Transport-Security` headers match expectations.
- TLS handshakes (`openssl s_client -connect host:443 -alpn h2`) negotiate HTTP/2 and SNI certificates cleanly.
- Access and error log formats parse cleanly in your existing log pipeline.
- `nginx -s reload` reloads config cleanly with zero dropped connections.

### Roll Out & Keep Instant Rollback Ready

Roll out across remaining replicas or nodes. Because neither your `nginx.conf` nor your container mounts changed, rolling back at any point is a single image tag revert (`nginx:...`) or package swap.

{{% /steps %}}

## Real-World Migration Examples

Explore complete runnable 1-line migrations adapted from upstream open-source deployments (with zero changes to `nginx.conf`) in [**malotho/naati-examples**](https://github.com/malotho/naati-examples):

- **WordPress + PHP-FPM + MariaDB** (`fastcgi_pass`, `include fastcgi_params`, `try_files`, static caching, `.htaccess` deny)
- **Reverse Proxy + Node.js + Redis** (`upstream` round-robin load balancing from `docker/awesome-compose`)
- **Multi-Stage React SPA** (production static bundle, SPA fallback routing, CSS/JS/SVG MIME types from `docker/awesome-compose`)
