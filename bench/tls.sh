#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# TLS benchmark, NGINX (ref-min) against naati on bench/conf/tls-realistic.conf plus "http2 on":
#   ka     1 KB static over HTTP/1.1 keepalive (wrk, 50 connections)
#   hs     a new connection per request (wrk, Connection: close: wrk resumes its session with a ticket)
#   full   a full handshake per request (as hs, with ssl_session_tickets off and ssl_session_cache off)
#   h2     1 KB static over HTTP/2 (h2load, 50 connections, 10 streams each)
# usage: bench/tls.sh [rounds] [secs] [srv...]   (srv: refmin | ours | path to a binary; default refmin ours)
# Server on CPU0 (one worker), client on CPU1. Prints rps and the worker's user/sys µs per request.
SD=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$SD/.." && pwd); B=$ROOT/build/bench
. $SD/perf/lib.sh
R=${1:-3} T=${2:-6}; shift 2 2>/dev/null
SRVS=${*:-"refmin ours"}
WRK=${WRK:-$ROOT/build/tools/wrk}
for s in ref ours; do
  d=$B/$s-tls; rm -rf "${d:?}"; mkdir -p $d/logs; cp -r $ROOT/bench/www $ROOT/bench/certs $d/
  sed 's/18443/18080/g; s/^http {/http {\n    http2 on;/' $ROOT/bench/conf/tls-realistic.conf > $d/nginx.conf.in
  f=$B/$s-tlsfull; rm -rf "${f:?}"; mkdir -p $f/logs; cp -r $ROOT/bench/www $ROOT/bench/certs $f/
  sed 's/^http {/http {\n    ssl_session_tickets off;\n    ssl_session_cache off;/' $d/nginx.conf.in > $f/nginx.conf.in
done
run() {   # run <srv> <workload>
  local S=$1 W=$2 BIN PFX
  case $S in refmin) BIN=$ROOT/build/ref-min/sbin/nginx; PFX=$B/ref-tls;; ours) BIN=$ROOT/build/sbin/nginx; PFX=$B/ours-tls;;
    *) BIN=$S; PFX=$B/ours-tls;; esac
  [ $W = full ] && PFX=${PFX}full
  local PORT=$(pf_pick_port); pf_conf $PFX $PORT
  : > $PFX/logs/access.log
  taskset -c 0 $BIN -p $PFX/ -c nginx.conf >/dev/null 2>&1 &
  local SPID=$!
  if ! pf_listener_ok $PORT $SPID; then echo "FAIL $S-$W: no listener"; kill $SPID; wait $SPID 2>/dev/null; return; fi
  local WPID=$(pgrep -P $SPID | head -1); [ -n "$WPID" ] || WPID=$SPID
  local URL=https://127.0.0.1:$PORT/1k.html
  local code=$(curl -sk -m 10 -o /dev/null -w '%{http_code}' $URL)
  [ "$code" = 200 ] || { echo "FAIL $S-$W: check -> $code"; kill $SPID; wait $SPID 2>/dev/null; return; }
  local cmd
  case $W in
    ka) cmd=($WRK -t1 -c50 -d${T}s $URL);;
    hs|full) cmd=($WRK -t1 -c50 -d${T}s -H "Connection: close" $URL);;
    h2) cmd=(h2load -c50 -m10 -D$T $URL);;
  esac
  case $W in h2) h2load -c50 -m10 -D1 $URL >/dev/null 2>&1;; *) $WRK -t1 -c50 -d1s $URL >/dev/null 2>&1;; esac
  local T0=$(awk '{print $14, $15}' /proc/$WPID/stat)
  local OUT=$(timeout $((T + 30)) taskset -c 1 "${cmd[@]}" 2>&1)
  local T1=$(awk '{print $14, $15}' /proc/$WPID/stat)
  kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
  for _ in $(seq 1 30); do kill -0 $WPID 2>/dev/null || break; sleep 0.1; done
  local REQS ERR
  case $W in
    h2) REQS=$(echo "$OUT" | awk '/^requests:/ {print $8}'); ERR=$(echo "$OUT" | awk '/^requests:/ && ($10 > 0 || $12 > 0) {print "failed/errored:", $10, $12}');;
    *) REQS=$(echo "$OUT" | awk '/requests in/ {print $1}'); ERR=$(echo "$OUT" | awk '/Socket errors|Non-2xx/ {printf "%s ", $0}');;
  esac
  echo "$T0 $T1 ${REQS:-0} $(getconf CLK_TCK)" | awk -v l="$S-$W" -v t=$T -v e="$ERR" \
    '{ if ($5 == 0) { print l, "FAIL no requests"; exit } u=($3-$1)/$6*1e6/$5; s=($4-$2)/$6*1e6/$5;
       printf "%-14s rps=%-9.0f user=%.2f sys=%.2f %s\n", l, $5/t, u, s, e }'
}
for i in $(seq 1 $R); do for W in ${WLS:-ka hs full h2}; do for S in $SRVS; do run $S $W; done; done; done
