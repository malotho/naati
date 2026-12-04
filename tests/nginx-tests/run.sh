#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# usage: tests/nginx-tests/run.sh <nginx-binary> <label> [jobs]
# TESTS="a.t b.t" limits the run to those files.
# Runs the pinned nginx-tests suite against a binary and writes build/tests/<label>.tsv (file<TAB>result<TAB>detail).
set -u
# As root, NGINX drops workers to "nobody", which cannot write the per-test temp dirs; keep workers as the caller.
[ "$(id -u)" = 0 ] && export TEST_NGINX_GLOBALS="${TEST_NGINX_GLOBALS:-user root;}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=$(readlink -f "$1"); LABEL=$2; JOBS=${3:-2}
SUITE=${NGINX_TESTS_DIR:-$ROOT/build/nginx-tests}
PIN=$(cat "$ROOT/third_party/NGINX_TESTS_VERSION")
if [ ! -d "$SUITE/.git" ]; then git clone -q https://github.com/nginx/nginx-tests "$SUITE"; fi
(cd "$SUITE" && git checkout -q "$PIN")
mkdir -p "$ROOT/build/tests/$LABEL"
OUT="$ROOT/build/tests/$LABEL.tsv"; : > "$OUT"
cd "$SUITE"
ls ${TESTS:-*.t} | xargs -P "$JOBS" -I{} sh -c '
  f={}; log="'"$ROOT"'/build/tests/'"$LABEL"'/$f.log"
  TEST_NGINX_GLOBALS="${TEST_NGINX_GLOBALS:-}" TEST_NGINX_BINARY="'"$BIN"'" timeout 300 prove -v "$f" > "$log" 2>&1; rc=$?
  if grep -q "^1\.\.0 # SKIP" "$log" || grep -q "skipped:" "$log"; then r=skip; d=$(grep -m1 -oE "(SKIP|skipped:).*" "$log" | head -c 120)
  elif [ $rc -eq 0 ]; then r=pass; d=$(grep -m1 -E "^Result" "$log")
  else r=fail; d=$(grep -m1 -E "^not ok" "$log" | head -c 120); fi
  printf "%s\t%s\t%s\n" "$f" "$r" "$d" >> "'"$OUT"'"'
sort -o "$OUT" "$OUT"
awk -F'\t' '{c[$2]++} END{for(k in c) printf "%s=%d ", k, c[k]; print ""}' "$OUT"
