#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# usage: [BIN=binary] [H2=1] cg.sh <wl> <path> <secs> [client args]  -> callgrind of one process (master_process off)
# 1 s warm-up uninstrumented, then instrumentation on for a <secs> run of wrk -t1 -c10 (or, with H2=1, h2load
# -t1 -c10 -m10 over h2c); prints requests=N, then cgtop.sh <wl> N gives instructions/request. Fails fast on a
# missing listener, a check request (CHECK_PATH, default <path>) that is not 2xx within 20 s, a hung client,
# failed requests or non-2xx responses.
SD=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$SD/../.." && pwd); B=$ROOT/build/bench
. $SD/lib.sh
WL=$1 P=$2 T=$3; shift 3
BIN=${BIN:-$ROOT/build/sbin/nginx}
D=$B/cg-$WL
PORT=$(pf_pick_port); pf_conf $D $PORT $UPORT
rm -f $D/callgrind.out*; : > $D/logs/access.log
cd $D
taskset -c 0 valgrind --tool=callgrind --callgrind-out-file=$D/callgrind.out --dump-instr=no --instr-atstart=no $BIN -p $D/ -c nginx.conf >/dev/null 2>$D/vg.err &
SPID=$!
fail() { echo "FAIL cg $WL: $*"; kill $SPID 2>/dev/null; wait $SPID 2>/dev/null; exit 1; }
for _ in 1 2 3 4 5 6; do pf_listener_ok $PORT $SPID && break; done
pf_listener_ok $PORT $SPID || fail "no listener on $PORT"
URL=http://127.0.0.1:$PORT$P
code=$(curl -s -m 20 -o /dev/null -w '%{http_code}' -H 'Connection: close' http://127.0.0.1:$PORT${CHECK_PATH:-$P})
case $code in 2*) ;; *) fail "check request ${CHECK_PATH:-$P} -> $code";; esac
client() {
  local s=$1; shift
  if [ "${H2:-}" = 1 ]; then timeout $((s + 30)) taskset -c 1 h2load -t1 -c10 -m10 -D $s "$@" $URL
  else timeout $((s + 30)) taskset -c 1 $ROOT/build/tools/wrk -t1 -c10 -d${s}s "$@" $URL; fi
}
client 1 "$@" >/dev/null || fail "warm-up client failed or hung"
callgrind_control -i on $SPID >/dev/null
OUT=$(client $T "$@") || fail "client failed or hung"
callgrind_control -i off $SPID >/dev/null
if [ "${H2:-}" = 1 ]; then
  ERR=$(echo "$OUT" | awk '/^requests:/ {if ($10 + $12 + $14 > 0) print "failed/errored"} /^status codes:/ {if ($5 + $7 + $9 > 0) print "non-2xx"}')
  REQS=$(echo "$OUT" | awk '/^requests:/ {print $8}')
else
  ERR=$(echo "$OUT" | awk '/Socket errors|Non-2xx/ {printf "%s ", $0}')
  REQS=$(echo "$OUT" | awk '/requests in/ {print $1}')
fi
[ -n "$ERR" ] && fail "$ERR"
kill $SPID 2>/dev/null
for _ in $(seq 1 100); do kill -0 $SPID 2>/dev/null || break; sleep 0.1; done
kill -0 $SPID 2>/dev/null && kill -9 $SPID 2>/dev/null   # a server that does not stop within 10 s
wait $SPID 2>/dev/null
echo "requests=$REQS"
