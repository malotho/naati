#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$ROOT/build/tools"
[ -d "$ROOT/build/tools/wrk-src" ] || git clone --depth 1 https://github.com/wg/wrk "$ROOT/build/tools/wrk-src"
cd "$ROOT/build/tools/wrk-src" && make -j"$(nproc)" WITH_OPENSSL=/usr >/dev/null && cp wrk "$ROOT/build/tools/wrk"
