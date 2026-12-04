#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Builds the reference NGINX 1.30.8 into build/ref/nginx (module set close to the nginx.org Linux package).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=${NGINX_SRC:-$ROOT/build/ref/src}
[ -d "$SRC/.git" ] || git clone --depth 1 --branch release-1.30.8 https://github.com/nginx/nginx "$SRC"
cd "$SRC"
./auto/configure --prefix="$ROOT/build/ref/nginx" \
  --with-threads --with-file-aio --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
  --with-http_realip_module --with-http_addition_module --with-http_sub_module --with-http_dav_module \
  --with-http_flv_module --with-http_mp4_module --with-http_gunzip_module --with-http_gzip_static_module \
  --with-http_random_index_module --with-http_secure_link_module --with-http_stub_status_module \
  --with-http_auth_request_module --with-http_slice_module --with-mail --with-mail_ssl_module \
  --with-stream --with-stream_ssl_module --with-stream_realip_module --with-stream_ssl_preread_module \
  --with-cc-opt='-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE' --with-ld-opt='-pie' >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
"$ROOT/build/ref/nginx/sbin/nginx" -V
