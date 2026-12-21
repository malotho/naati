#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Builds pinned zlib-ng in zlib-compat mode (static libz.a) into build/deps/zlib-ng.
# Reuses ZLIB_NG_SRC if given; installs into ZLIB_NG_DIR (default build/deps/zlib-ng).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VER=${ZLIB_NG_VERSION:-2.3.3}
SRC=${ZLIB_NG_SRC:-$ROOT/build/deps/zlib-ng-src}
OUT=${ZLIB_NG_DIR:-$ROOT/build/deps/zlib-ng}
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)

if [ ! -d "$SRC/.git" ]; then
  mkdir -p "$(dirname "$SRC")"
  git clone --depth 1 --branch "$VER" https://github.com/zlib-ng/zlib-ng.git "$SRC"
else
  (cd "$SRC" && { git fetch --depth 1 origin tag "$VER" 2>/dev/null || true; } && git checkout -q "$VER")
fi

rm -rf "$SRC/build"
set -- \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DCMAKE_INSTALL_PREFIX="$OUT" \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DBUILD_SHARED_LIBS=OFF \
  -DZLIB_COMPAT=ON \
  -DZLIB_ENABLE_TESTS=OFF \
  -DWITH_GTEST=OFF
if command -v ninja >/dev/null 2>&1; then
  cmake -S "$SRC" -B "$SRC/build" -G Ninja "$@"
else
  cmake -S "$SRC" -B "$SRC/build" "$@"
fi
cmake --build "$SRC/build" -j"$JOBS"
cmake --install "$SRC/build"
echo "zlib-ng $VER -> $OUT"
