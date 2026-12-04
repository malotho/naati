#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# usage: bench/run.sh <label> <url> <conns> <secs> -- <server command...>
# Server pinned to CPU0, wrk to CPU1. Prints: label rps p50 p99 p999 user_us_per_req sys_us_per_req
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
LABEL=$1 URL=$2 C=$3 S=$4; shift 5
taskset -c 0 "$@" >/dev/null 2>&1 &
SPID=$!
sleep 0.5
# find the worker (the busiest child) or the process itself
WPID=$(pgrep -P $SPID | head -1 || true); [ -n "$WPID" ] || WPID=$SPID
"$ROOT/build/tools/wrk" -t1 -c"$C" -d1s "$URL" >/dev/null 2>&1   # warm-up
T0=$(awk '{print $14, $15}' /proc/$WPID/stat)
OUT=$(taskset -c 1 "$ROOT/build/tools/wrk" -t1 -c"$C" -d"$S"s --latency "$URL")
T1=$(awk '{print $14, $15}' /proc/$WPID/stat)
kill $SPID 2>/dev/null; wait $SPID 2>/dev/null || true
for _ in $(seq 1 50); do pgrep -f "nginx: (worker|master)" >/dev/null || break; sleep 0.1; done; sleep 0.2
REQS=$(echo "$OUT" | awk '/requests in/ {print $1}')
RPS=$(echo "$OUT" | awk '/Requests\/sec/ {print $2}')
P50=$(echo "$OUT" | awk '$1=="50%" {print $2}'); P99=$(echo "$OUT" | awk '$1=="99%" {print $2}')
ERR=$(echo "$OUT" | awk '/Socket errors|Non-2xx/ {printf "%s ", $0}')
HZ=$(getconf CLK_TCK)
echo "$T0 $T1 $REQS $HZ" | awk -v l="$LABEL" -v r="$RPS" -v p50="$P50" -v p99="$P99" -v e="$ERR" \
  '{u=($3-$1)/$6*1e6/$5; s=($4-$2)/$6*1e6/$5; printf "%-22s rps=%s p50=%s p99=%s user_us/req=%.2f sys_us/req=%.2f %s\n", l, r, p50, p99, u, s, e}'
