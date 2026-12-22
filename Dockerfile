# syntax=docker/dockerfile:1
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Multi-stage drop-in NGINX replacement image for naati.
# Compatible with standard NGINX 1.x container layouts (/etc/nginx, /usr/share/nginx/html,
# /docker-entrypoint.d/, /usr/sbin/nginx -> /usr/sbin/naati, SIGQUIT graceful stop).

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      cmake \
      git \
      libcrypt-dev \
      libpcre2-dev \
      libssl-dev \
      ninja-build \
      zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY third_party/GOOSE_VERSION third_party/GOOSE_VERSION
COPY tools/build-goose.sh tools/build-goose.sh
RUN tools/build-goose.sh

COPY Makefile ./
COPY tools/modules.conf tools/modules.conf
COPY tools/gen-ext.pl tools/gen-ext.pl
COPY native/ native/
COPY src/ src/

# Force regeneration of build_conf.goose with FHS drop-in defaults
RUN rm -f src/core/build_conf.goose && \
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

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime

LABEL org.opencontainers.image.title="naati" \
      org.opencontainers.image.description="A faster, more secure drop-in replacement for NGINX written in Goose" \
      org.opencontainers.image.url="https://malotho.github.io/naati/" \
      org.opencontainers.image.documentation="https://malotho.github.io/naati/docs/" \
      org.opencontainers.image.source="https://github.com/malotho/naati" \
      org.opencontainers.image.vendor="The naati Authors" \
      org.opencontainers.image.authors="The naati Authors <https://github.com/malotho/naati>" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gettext-base \
      libcrypt1 \
      libpcre2-8-0 \
      libssl3t64 \
      zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 101 nginx \
    && useradd --system --gid nginx --no-create-home --home /nonexistent --shell /bin/false --uid 101 nginx \
    && mkdir -p \
      /etc/nginx/conf.d \
      /etc/nginx/templates \
      /usr/share/nginx/html \
      /var/cache/nginx/client_temp \
      /var/cache/nginx/proxy_temp \
      /var/cache/nginx/fastcgi_temp \
      /var/cache/nginx/uwsgi_temp \
      /var/cache/nginx/scgi_temp \
      /var/log/nginx \
      /docker-entrypoint.d \
    && ln -sf /dev/stdout /var/log/nginx/access.log \
    && ln -sf /dev/stderr /var/log/nginx/error.log \
    && chown -R nginx:nginx /var/cache/nginx

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
COPY --from=builder /src/build/sbin/naati /usr/sbin/naati
RUN ln -sf /usr/sbin/naati /usr/sbin/nginx

COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/licenses/naati/

COPY --chmod=0644 docker/nginx.conf /etc/nginx/nginx.conf
COPY --chmod=0644 docker/mime.types /etc/nginx/mime.types
COPY --chmod=0644 docker/fastcgi_params /etc/nginx/fastcgi_params
COPY --chmod=0644 docker/fastcgi.conf /etc/nginx/fastcgi.conf
COPY --chmod=0644 docker/uwsgi_params /etc/nginx/uwsgi_params
COPY --chmod=0644 docker/scgi_params /etc/nginx/scgi_params
COPY --chmod=0644 docker/default.conf /etc/nginx/conf.d/default.conf
COPY docker/index.html /usr/share/nginx/html/index.html
COPY docker/docker-entrypoint.sh /docker-entrypoint.sh
COPY docker/20-envsubst-on-templates.sh /docker-entrypoint.d/20-envsubst-on-templates.sh
COPY docker/30-tune-worker-processes.sh /docker-entrypoint.d/30-tune-worker-processes.sh
RUN chmod +x /docker-entrypoint.sh /docker-entrypoint.d/20-envsubst-on-templates.sh /docker-entrypoint.d/30-tune-worker-processes.sh

EXPOSE 80
STOPSIGNAL SIGQUIT

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["sh", "-c", "if [ -s /run/nginx.pid ]; then read -r pid < /run/nginx.pid && kill -0 \"$pid\"; else grep -qaE '(naati|nginx)' /proc/1/cmdline; fi"]

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["naati", "-g", "daemon off;"]
