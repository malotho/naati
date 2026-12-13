---
title: Building from Source
description: "Compile naati from source on Linux with the pinned Goose toolchain, FHS path overrides, and full verification suites."
weight: 4
---

**naati** targets Linux (`io_uring` with automatic `epoll` fallback) on `amd64` and `arm64`. No Python is used anywhere in the build or test toolchain.

## Prerequisites

Install a C compiler, CMake &ge; 3.27, Ninja, Git, and the four runtime development libraries (`libssl`, `libpcre2`, `zlib`, `libcrypt`):

{{< tabs items="Debian 13 / Ubuntu 24.04+,RHEL / Rocky 9+" >}}
{{< tab >}}
```sh
sudo apt-get update && sudo apt-get install -y \
  build-essential cmake ninja-build git \
  libssl-dev libpcre2-dev zlib1g-dev libcrypt-dev
```
{{< /tab >}}
{{< tab >}}
```sh
sudo dnf install -y \
  gcc gcc-c++ cmake ninja-build git make \
  openssl-devel pcre2-devel zlib-devel libxcrypt-devel
```
{{< /tab >}}
{{< /tabs >}}

## Build Targets & Makefile Options

```sh
git clone https://github.com/malotho/naati.git
cd naati

# Build the pinned Goose compiler (third_party/GOOSE_VERSION)
make goose

# Build naati with Linux FHS drop-in paths
make naati \
  PREFIX=/etc/nginx \
  CONF_PATH=/etc/nginx/nginx.conf \
  ERROR_LOG_PATH=/var/log/nginx/error.log \
  HTTP_LOG_PATH=/var/log/nginx/access.log \
  PID_PATH=/run/nginx.pid \
  CLIENT_BODY_TEMP_PATH=/var/cache/nginx/client_temp \
  PROXY_TEMP_PATH=/var/cache/nginx/proxy_temp \
  FASTCGI_TEMP_PATH=/var/cache/nginx/fastcgi_temp \
  UWSGI_TEMP_PATH=/var/cache/nginx/uwsgi_temp \
  SCGI_TEMP_PATH=/var/cache/nginx/scgi_temp \
  NGX_USER=nginx \
  NGX_GROUP=nginx

# Install /usr/sbin/naati (NGINX_COMPAT=1 also symlinks /usr/sbin/nginx)
sudo make install NGINX_COMPAT=1
```

| Variable | Default | Purpose |
|---|---|---|
| `PREFIX` | `/usr/local/nginx` | Default runtime prefix directory |
| `CONF_PATH` | `conf/nginx.conf` | Default config file path (relative to `PREFIX` or absolute) |
| `ERROR_LOG_PATH` | `logs/error.log` | Default error log path |
| `HTTP_LOG_PATH` | `logs/access.log` | Default HTTP access log path |
| `PID_PATH` | `logs/nginx.pid` | Default master PID file path |
| `CLIENT_BODY_TEMP_PATH` | `client_body_temp` | Default client request body temporary directory |
| `PROXY_TEMP_PATH` | `proxy_temp` | Default proxy temporary directory |
| `FASTCGI_TEMP_PATH` | `fastcgi_temp` | Default FastCGI temporary directory |
| `UWSGI_TEMP_PATH` | `uwsgi_temp` | Default uwsgi temporary directory |
| `SCGI_TEMP_PATH` | `scgi_temp` | Default SCGI temporary directory |
| `NGX_USER` | `nobody` | Default worker user when `user` is omitted from config |
| `NGX_GROUP` | *(empty)* | Default worker group when `user` is omitted from config |
| `SBINDIR` | `/usr/sbin` | Install destination for `make install` |
| `LICENSEDIR` | `/usr/share/licenses/naati` | Install destination for `LICENSE`, `NOTICE`, and `THIRD_PARTY_LICENSES.md` |
| `DESTDIR` | *(empty)* | Staging prefix for distro packaging |
| `NGINX_COMPAT` | `0` | Set to `1` during `make install` to create `/usr/sbin/nginx -> naati` |

## Running the Verification Suites

```sh
sudo apt-get install -y perl libio-socket-ssl-perl libnet-ssleay-perl libcryptx-perl curl

tools/build-nginx.sh
tools/build-nginx-min.sh
make nginx
make debug
make release

make unit
make test-shm
make test-ipv6
tests/cli/cli.sh
tests/conf/syntax.sh
tests/proc/lifecycle.sh

# run.sh automatically clones the pinned nginx-tests revision (third_party/NGINX_TESTS_VERSION)
tests/nginx-tests/run.sh build/ref-min/sbin/nginx ref-min 4
tests/nginx-tests/run.sh build/sbin/nginx cand 4
tests/nginx-tests/compare.sh cand ref-min ref-min
```

*(See `.github/workflows/ci.yml` for the full CI gate, which runs the standalone `tests/ipv6/` suite (`make test-ipv6`) alongside all in-scope `nginx-tests` including IPv6 and QUIC/HTTP/3, excluding only currently unsupported suites such as `fastcgi_merge_params` and `http_disable_symlinks`.)*
