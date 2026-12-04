#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
set -eu

if ! getent group naati >/dev/null 2>&1; then
    groupadd --system naati 2>/dev/null || addgroup -S naati 2>/dev/null || true
fi
if ! getent passwd naati >/dev/null 2>&1; then
    useradd --system --gid naati --no-create-home --home /nonexistent --shell /sbin/nologin naati 2>/dev/null \
      || adduser -S -D -H -G naati naati 2>/dev/null || true
fi

mkdir -p /var/log/naati /var/cache/naati /etc/naati/conf.d
chown -R naati:naati /var/log/naati /var/cache/naati 2>/dev/null || true
