---
title: Docker & Kubernetes
description: "Deploy naati in Docker and Kubernetes with official nginx container layout parity, envsubst templates, and cgroup worker auto-tuning."
weight: 8
---

Official **naati** images are published on `ghcr.io/malotho/naati` for **`linux/amd64`** and **`linux/arm64`**, mirroring the official `nginx` container layout.

## Container Layout

| Path / Behavior | Value |
|---|---|
| Binary & compat symlink | `/usr/sbin/naati` and `/usr/sbin/nginx -> /usr/sbin/naati` |
| Config paths | `/etc/nginx/nginx.conf`, `/etc/nginx/conf.d/*.conf` |
| Standard NGINX includes | `/etc/nginx/mime.types`, `fastcgi_params`, `fastcgi.conf`, `uwsgi_params`, `scgi_params` |
| Startup templates | `/etc/nginx/templates/*.template` (`envsubst`) |
| Entrypoint hooks | `/docker-entrypoint.d/*.sh` and `*.envsh` |
| Logs | `/var/log/nginx/access.log -> /dev/stdout`, `error.log -> /dev/stderr` |
| Graceful stop | `STOPSIGNAL SIGQUIT` |

## Dynamic Config Templates

Mount `*.template` files into `/etc/nginx/templates/` and **naati** renders them into `/etc/nginx/conf.d/` before starting:

```nginx
# templates/default.conf.template
server {
    listen 80;
    location / {
        proxy_pass http://${UPSTREAM_HOST}:${UPSTREAM_PORT};
    }
}
```

## Kubernetes Deployment (Unprivileged Pod)

Pin a versioned tag such as `ghcr.io/malotho/naati:0.1.14-unprivileged` in production (or `:unprivileged` to track the latest stable release):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: naati-edge
spec:
  replicas: 3
  selector:
    matchLabels:
      app: naati-edge
  template:
    metadata:
      labels:
        app: naati-edge
    spec:
      containers:
        - name: naati
          image: ghcr.io/malotho/naati:unprivileged
          ports:
            - containerPort: 8080
          resources:
            limits:
              cpu: "2"
              memory: 256Mi
          securityContext:
            runAsNonRoot: true
            runAsUser: 101
            allowPrivilegeEscalation: false
          readinessProbe:
            httpGet:
              path: /healthz  # adjust to match a health endpoint in your config
              port: 8080
            periodSeconds: 5
          lifecycle:
            preStop:
              exec:
                command: ["/bin/sh", "-c", "sleep 5 && /usr/sbin/nginx -s quit"]
```

*(Set `worker_processes` explicitly in your ConfigMap for unprivileged pods with CPU limits; `NAATI_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE=1` edits `/etc/nginx/nginx.conf` in place and requires write access to that file.)*

{{< callout type="info" >}}
See [Environment Variables]({{< relref "/docs/reference/environment-variables" >}}) for all `NAATI_*` and `NGINX_*` entrypoint variables, and [**malotho/naati-examples**](https://github.com/malotho/naati-examples) for complete Docker Compose drop-in migrations.
{{< /callout >}}
