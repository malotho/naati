---
title: Installation
weight: 2
---

**naati** runs on Linux (`io_uring` with automatic `epoll` fallback) on **`amd64`** and **`arm64`**.

## 1. Container Images (GHCR)

Multi-arch images (`linux/amd64`, `linux/arm64`) with OCI SBOM and SLSA build provenance:

```sh
docker pull ghcr.io/malotho/naati:latest
docker pull ghcr.io/malotho/naati:unprivileged
```

See the [Docker & Kubernetes Guide]({{< relref "/docs/guides/docker-and-kubernetes" >}}) for template rendering, cgroup worker auto-tuning, and Kubernetes probes.

## 2. Debian & Ubuntu (`.deb`)

Packages are compiled against glibc 2.36 (Debian 12+) and verified on Debian 12 and Ubuntu 24.04:

```sh
# Standalone (installs /usr/sbin/naati, /etc/naati/naati.conf, naati.service)
sudo apt-get install ./naati_<ver>_amd64.deb

# Optional drop-in NGINX shim (symlinks /usr/sbin/nginx -> /usr/sbin/naati, nginx.service)
sudo apt-get install ./naati-nginx-compat_<ver>_all.deb
```

## 3. RHEL, Rocky, Alma & Fedora (`.rpm`)

Packages are compiled against glibc 2.34 (RHEL/Rocky 9+):

```sh
sudo dnf install ./naati-<ver>.x86_64.rpm
# Optional drop-in shim:
sudo dnf install ./naati-nginx-compat-<ver>.noarch.rpm
```

## 4. Pre-Built Tarball

```sh
tar -xzf naati-<ver>-linux-amd64.tar.gz
sudo install -m 755 naati /usr/sbin/naati
```

Runtime shared libraries required: `libssl3` / `openssl-libs`, `libpcre2-8`, `zlib`, and `libcrypt` / `libxcrypt`.

## 5. Build from Source

See [Building from Source]({{< relref "/docs/reference/building-from-source" >}}) for compiling with the pinned Goose toolchain and custom FHS paths.
