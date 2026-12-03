---
title: Installation
description: "Install naati on Linux via GHCR multi-arch containers, Debian/Ubuntu .deb, RHEL/Rocky .rpm, verified tarballs, or source builds."
weight: 2
---

**naati** runs on Linux (`io_uring` with automatic `epoll` fallback) on **`amd64`** and **`arm64`**.

## 1. Container Images (GHCR)

Multi-arch images (`linux/amd64`, `linux/arm64`) with OCI SBOM and SLSA build provenance (pin versioned tags such as `:0.1.6` or `:0.1.6-unprivileged` in production):

```sh
docker pull ghcr.io/malotho/naati:latest
docker pull ghcr.io/malotho/naati:unprivileged
```

See the [Docker & Kubernetes Guide]({{< relref "/docs/guides/docker-and-kubernetes" >}}) for template rendering, cgroup worker auto-tuning, and Kubernetes probes.

## 2. Debian & Ubuntu (`.deb`)

Packages are compiled against glibc 2.36 (Debian 12+) and verified on Debian 12 and Ubuntu 24.04 (replace `amd64` with `arm64` for `naati_<ver>_arm64.deb`):

```sh
# Standalone (installs /usr/sbin/naati, /etc/naati/naati.conf, naati.service)
sudo apt-get install ./naati_<ver>_amd64.deb

# Optional drop-in NGINX shim (symlinks /usr/sbin/nginx -> /usr/sbin/naati, nginx.service)
sudo apt-get install ./naati-nginx-compat_<ver>_all.deb
```

## 3. RHEL, Rocky, Alma & Fedora (`.rpm`)

Packages are compiled against glibc 2.34 (RHEL/Rocky 9+; replace `x86_64` with `aarch64` for `naati-<ver>-1.aarch64.rpm`):

```sh
sudo dnf install ./naati-<ver>-1.x86_64.rpm
# Optional drop-in shim:
sudo dnf install ./naati-nginx-compat-<ver>-1.noarch.rpm
```

## 4. Pre-Built Tarball & Checksum Verification

Download the release archive (`amd64` or `naati-<ver>-linux-arm64.tar.gz`) and `SHA256SUMS` from [GitHub Releases](https://github.com/malotho/naati/releases):

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf naati-<ver>-linux-amd64.tar.gz
sudo install -m 755 naati /usr/sbin/naati
```

Runtime shared libraries required: `libssl3` / `openssl-libs`, `libpcre2-8`, `zlib`, and `libcrypt` / `libxcrypt`. Pre-built tarballs are built against **glibc 2.36** (Debian 12+ / Ubuntu 24.04+); on RHEL/Rocky 9 (glibc 2.34), install the `.rpm` package instead.

## 5. Build from Source

See [Building from Source]({{< relref "/docs/reference/building-from-source" >}}) for compiling with the pinned Goose toolchain and custom FHS paths.
