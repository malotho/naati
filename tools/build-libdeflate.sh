#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Builds pinned libdeflate (static libdeflate.a) into build/deps/libdeflate.
# Reuses LIBDEFLATE_SRC if given; installs into LIBDEFLATE_DIR (default build/deps/libdeflate).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VER=${LIBDEFLATE_VERSION:-v1.27}
SRC=${LIBDEFLATE_SRC:-$ROOT/build/deps/libdeflate-src}
OUT=${LIBDEFLATE_DIR:-$ROOT/build/deps/libdeflate}
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)

if [ ! -d "$SRC/.git" ]; then
  mkdir -p "$(dirname "$SRC")"
  git clone --depth 1 --branch "$VER" https://github.com/ebiggers/libdeflate.git "$SRC"
else
  (cd "$SRC" && git fetch --depth 1 origin tag "$VER" 2>/dev/null || true; git checkout -q "$VER")
fi

rm -rf "$SRC/build"
cmake -S "$SRC" -B "$SRC/build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DCMAKE_INSTALL_PREFIX="$OUT" \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DLIBDEFLATE_BUILD_SHARED_LIB=OFF \
  -DLIBDEFLATE_BUILD_GZIP=OFF \
  -DLIBDEFLATE_BUILD_TESTS=OFF
cmake --build "$SRC/build" -j"$JOBS"
cmake --install "$SRC/build"
echo "libdeflate $VER -> $OUT"
