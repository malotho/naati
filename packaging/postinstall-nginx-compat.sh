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

# Preserve ownership of pre-existing distro directories (e.g. root:adm on Debian/Ubuntu)
for d in /var/log/nginx /var/cache/nginx; do
    if [ ! -d "$d" ]; then
        mkdir -p "$d"
        chown nginx:nginx "$d" 2>/dev/null || true
    fi
done

TPL=/usr/share/naati/nginx-compat/etc
mkdir -p /etc/nginx/conf.d

for f in mime.types fastcgi_params fastcgi.conf uwsgi_params scgi_params; do
    if [ ! -e "/etc/nginx/$f" ]; then
        if [ -e "/etc/nginx/$f.rpmsave" ]; then
            cp -p "/etc/nginx/$f.rpmsave" "/etc/nginx/$f"
        elif [ -e "$TPL/$f" ]; then
            cp -p "$TPL/$f" "/etc/nginx/$f"
        fi
    fi
done

if [ ! -e /etc/nginx/nginx.conf ]; then
    if [ -e /etc/nginx/nginx.conf.rpmsave ]; then
        cp -p /etc/nginx/nginx.conf.rpmsave /etc/nginx/nginx.conf
    elif [ -e "$TPL/nginx.conf" ]; then
        cp -p "$TPL/nginx.conf" /etc/nginx/nginx.conf
        # Seed default.conf only on a clean install with no pre-existing virtual hosts
        has_vhosts=0
        for v in /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*; do
            if [ -e "$v" ] || [ -L "$v" ]; then
                has_vhosts=1
                break
            fi
        done
        if [ "$has_vhosts" -eq 0 ] && [ ! -e /etc/nginx/conf.d/default.conf ] && [ -e "$TPL/conf.d/default.conf" ]; then
            cp -p "$TPL/conf.d/default.conf" /etc/nginx/conf.d/default.conf
        fi
    fi
fi

if [ -d /etc/logrotate.d ]; then
    if [ ! -e /etc/logrotate.d/nginx ]; then
        if [ -e /etc/logrotate.d/nginx.rpmsave ]; then
            cp -p /etc/logrotate.d/nginx.rpmsave /etc/logrotate.d/nginx
        elif [ -e /usr/share/naati/nginx-compat/nginx.logrotate ]; then
            cp -p /usr/share/naati/nginx-compat/nginx.logrotate /etc/logrotate.d/nginx
        fi
    elif [ ! -x /etc/init.d/nginx ] && grep -q 'invoke-rc\.d nginx rotate' /etc/logrotate.d/nginx 2>/dev/null; then
        # Debian/Ubuntu nginx-common removal leaves /etc/logrotate.d/nginx calling a now-disabled
        # /etc/init.d/nginx script; switch postrotate to send USR1 directly to naati.
        sed -i 's#invoke-rc\.d nginx rotate.*#[ -s /run/nginx.pid ] \&\& kill -USR1 "$(cat /run/nginx.pid)" 2>/dev/null || /usr/sbin/nginx -s reopen 2>/dev/null || true#' /etc/logrotate.d/nginx
    fi
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
fi
