#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
set -eu

if ! getent group nginx >/dev/null 2>&1; then
    groupadd --system nginx 2>/dev/null || addgroup -S nginx 2>/dev/null || true
fi
if ! getent passwd nginx >/dev/null 2>&1; then
    useradd --system --gid nginx --no-create-home --home /nonexistent --shell /sbin/nologin nginx 2>/dev/null \
      || adduser -S -D -H -G nginx nginx 2>/dev/null || true
fi

mkdir -p /var/log/nginx /var/cache/nginx /etc/nginx/conf.d
chown -R nginx:nginx /var/log/nginx /var/cache/nginx 2>/dev/null || true
