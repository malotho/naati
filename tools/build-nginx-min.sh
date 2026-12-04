#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Builds a reference NGINX 1.30.8 with exactly the module set advertised in tools/modules.conf (build/ref-min).
# Used as the like-for-like target for `-t` messages and the nginx-tests pass/skip set at each stage.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=${NGINX_SRC:-$ROOT/build/ref/src}
WORK="$ROOT/build/ref-min-src"
rm -rf "$WORK"; cp -r "$SRC" "$WORK"; cd "$WORK"
ARGS=$(awk '$1=="without"{printf " --without-%s", $2} $1=="with"{printf " --with-%s", $2}' "$ROOT/tools/modules.conf")
./auto/configure --prefix="$ROOT/build/ref-min" $ARGS \
  --with-cc-opt='-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE' --with-ld-opt='-pie' >/dev/null
make -j"$(nproc)" >/dev/null && make install >/dev/null
"$ROOT/build/ref-min/sbin/nginx" -V 2>&1 | tail -1
