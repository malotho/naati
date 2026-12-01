---
title: Migrating from NGINX
weight: 3
---

**naati** is designed to replace an existing NGINX 1.x deployment without rewriting `nginx.conf`. Follow this zero-downtime checklist to validate your production config before cutting over traffic.

{{< steps >}}

### Pre-Flight Config Validation

Test your existing production configuration directly without stopping NGINX:

```sh
docker run --rm \
  -v /etc/nginx:/etc/nginx:ro \
  ghcr.io/malotho/naati:latest \
  naati -t -c /etc/nginx/nginx.conf
```

If `naati -t` prints `syntax is ok` and `test is successful`, every directive, context, upstream, and variable in your config is supported.

### Check Out-of-Scope Modules

Confirm your config does not rely on modules currently outside **naati**'s scope:

- Dynamic `load_module` plugins (all 24 naati modules are compiled in)
- OpenResty / Lua (`lua_*` directives, including `kubernetes/ingress-nginx` Lua extensions)
- IPv6 upstream peers or IPv6 mail clients *(IPv6 client listeners are supported; IPv6 upstreams are in progress)*

Check the [Modules Matrix]({{< relref "/docs/compatibility/modules" >}}) or search any directive in the [Directives Index]({{< relref "/docs/compatibility/directives-index" >}}).

### Clear On-Disk HTTP Cache Directories

{{< callout type="warning" >}}
**naati** uses its own crash-safe on-disk format for `proxy_cache_path` and `fastcgi_cache_path`. Do **not** point **naati** at a populated NGINX cache directory during a live cutover — start with an empty cache directory (or let naati warm a fresh directory).
{{< /callout >}}

### Canary / Staging Swap

Swap a single staging container or canary node first:

- **Docker / K8s:** Change `FROM nginx:...` → `FROM ghcr.io/malotho/naati:latest` (or `unprivileged`).
- **Bare metal / VM:** Install `naati` + `naati-nginx-compat` (which preserves your existing `/etc/nginx/nginx.conf` via `noreplace`) and restart `nginx.service`.

Verify:
- Status codes, response headers, and `Server:` / `Strict-Transport-Security` headers match expectations.
- TLS handshakes (`openssl s_client -connect host:443 -alpn h2`) negotiate HTTP/2 and SNI certificates cleanly.
- Access and error log formats parse cleanly in your existing log pipeline.
- `nginx -s reload` reloads config cleanly with zero dropped connections.

### Roll Out & Keep Instant Rollback Ready

Roll out across remaining replicas or nodes. Because neither your `nginx.conf` nor your container mounts changed, rolling back at any point is a single image tag revert (`nginx:...`) or package swap.

{{< /steps >}}
