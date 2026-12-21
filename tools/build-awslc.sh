#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Builds pinned AWS-LC (static libssl.a and libcrypto.a) into build/deps/awslc.
# Reuses AWSLC_SRC if given; installs into AWSLC_DIR (default build/deps/awslc).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VER=${AWSLC_VERSION:-v5.18.0}
SRC=${AWSLC_SRC:-$ROOT/build/deps/awslc-src}
OUT=${AWSLC_DIR:-$ROOT/build/deps/awslc}
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)

if [ ! -d "$SRC/.git" ]; then
  mkdir -p "$(dirname "$SRC")"
  git clone --depth 1 --branch "$VER" https://github.com/aws/aws-lc.git "$SRC"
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
  -DBUILD_TESTING=OFF \
  -DBUILD_TOOL=OFF \
  -DDISABLE_GO=ON
if command -v ninja >/dev/null 2>&1; then
  cmake -S "$SRC" -B "$SRC/build" -G Ninja "$@"
else
  cmake -S "$SRC" -B "$SRC/build" "$@"
fi
cmake --build "$SRC/build" -j"$JOBS"
cmake --install "$SRC/build"
echo "aws-lc $VER -> $OUT"
