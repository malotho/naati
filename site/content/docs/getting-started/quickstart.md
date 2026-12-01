---
title: Drop-In Quickstart
weight: 1
---

Because NGINX 1.x directives are backwards-compatible across releases, **naati** drops directly into existing NGINX 1.x deployments (1.20–1.30.x).

{{< tabs items="Docker,Docker Compose,Kubernetes (Unprivileged),Linux Packages" >}}

{{< tab >}}
Swap the base image in your existing `Dockerfile`:

```dockerfile
# Before:
# FROM nginx:1.26

# After:
FROM ghcr.io/malotho/naati:latest
COPY nginx.conf /etc/nginx/nginx.conf
```

Or run directly against a local config:

```sh
docker run --rm -p 8080:80 \
  -v "$PWD/nginx.conf:/etc/nginx/nginx.conf:ro" \
  ghcr.io/malotho/naati:latest
```
{{< /tab >}}

{{< tab >}}
Replace `image: nginx:...` with `ghcr.io/malotho/naati:latest` — volume mounts, templates, and reload commands remain identical:

```yaml
services:
  proxy:
    image: ghcr.io/malotho/naati:latest
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - ./conf.d:/etc/nginx/conf.d:ro
    environment:
      - NAATI_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE=1
```
{{< /tab >}}

{{< tab >}}
Use the `unprivileged` tag for non-root pods (UID `101`, port `8080`, PID `/tmp/nginx.pid`):

```yaml
containers:
  - name: naati
    image: ghcr.io/malotho/naati:unprivileged
    ports:
      - containerPort: 8080
    securityContext:
      runAsNonRoot: true
      runAsUser: 101
      allowPrivilegeEscalation: false
```
{{< /tab >}}

{{< tab >}}
Download `.deb` or `.rpm` packages from [GitHub Releases](https://github.com/malotho/naati/releases):

```sh
# Debian / Ubuntu (standalone)
sudo apt install ./naati_*_amd64.deb
sudo systemctl enable --now naati

# Optional NGINX drop-in shim (/usr/sbin/nginx -> /usr/sbin/naati)
sudo apt install ./naati-nginx-compat_*_all.deb
sudo systemctl enable --now nginx
```
{{< /tab >}}

{{< /tabs >}}

## Verify & Reload

Both `naati` and the symlinked `nginx` binary accept the exact same flags:

```sh
naati -t          # validate configuration syntax
naati -T          # validate and dump full resolved configuration
naati -s reload   # zero-downtime reload (SIGHUP)
naati -s quit     # graceful drain and shutdown (SIGQUIT)
```
