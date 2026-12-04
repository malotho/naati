#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Builds the pinned Goose compiler into build/toolchain. Reuses GOOSE_SRC if given.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PIN=$(cat "$ROOT/third_party/GOOSE_VERSION")
SRC=${GOOSE_SRC:-$ROOT/build/toolchain/src}
if [ ! -d "$SRC/.git" ]; then
  git clone https://github.com/aardappel/goose "$SRC"
fi
(cd "$SRC" && git fetch -q origin "$PIN" 2>/dev/null || true; git checkout -q "$PIN")
cmake -S "$SRC" -B "$SRC/build" -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$SRC/build" -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)"
ln -sf "$SRC/build/goose" "$ROOT/build/toolchain/goose"
echo "goose $PIN -> $ROOT/build/toolchain/goose"
