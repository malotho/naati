#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# gRPC benchmark: unary calls with a 1 KB request and response through grpc_pass, NGINX (ref-min) against naati,
# over h2c and over TLS (client to front; the front reaches the backend over h2c).
# The backend is the full reference NGINX answering every call with 1 KB (HTTP/2, return 200).
# usage: bench/grpc.sh [rounds] [calls per run] [srv...]   (srv: refmin | ours | path to a binary; default refmin ours)
# Front on CPU0 (one worker); backend and h2load on CPU1. Prints rps and the front worker's user/sys µs per call.
SD=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$SD/.." && pwd); B=$ROOT/build/bench
. $SD/perf/lib.sh
R=${1:-3} N=${2:-30000}; shift 2 2>/dev/null
SRVS=${*:-"refmin ours"}
mkdir -p $B/grpc-be/logs $B/grpc-fe/logs
cp -r $ROOT/bench/certs $B/grpc-fe/
head -c 1024 /dev/zero | tr '\0' 'x' > $B/grpc-1k.bin
BODY=$(cat $B/grpc-1k.bin)
BPORT=$(pf_pick_port)
cat > $B/grpc-be/nginx.conf <<EOF
worker_processes 1; daemon off; error_log logs/error.log; pid logs/nginx.pid;
events { worker_connections 4096; }
http { access_log off; server { listen 127.0.0.1:$BPORT; http2 on; location / { return 200 "$BODY"; } } }
EOF
taskset -c 1 $ROOT/build/ref/nginx/sbin/nginx -p $B/grpc-be/ -c nginx.conf >/dev/null 2>&1 & BE=$!
pf_listener_ok $BPORT $BE || { echo "FAIL backend"; exit 1; }
run() {   # run <srv> <h2c|tls>
  local S=$1 W=$2 BIN
  case $S in refmin) BIN=$ROOT/build/ref-min/sbin/nginx;; ours) BIN=$ROOT/build/sbin/nginx;; *) BIN=$S;; esac
  local PORT=$(pf_pick_port) L=""
  if [ $W = tls ]; then L="ssl"; fi
  cat > $B/grpc-fe/nginx.conf <<EOF
worker_processes 1; daemon off; error_log logs/error.log; pid logs/nginx.pid;
events { worker_connections 4096; }
http {
    access_log logs/access.log;
    upstream be { server 127.0.0.1:$BPORT; keepalive 8; }
    server {
        listen 127.0.0.1:$PORT $L;
        http2 on;
        ssl_certificate certs/a.test.crt;
        ssl_certificate_key certs/a.test.key;
        location / { grpc_pass grpc://be; }
    }
}
EOF
  : > $B/grpc-fe/logs/access.log
  taskset -c 0 $BIN -p $B/grpc-fe/ -c nginx.conf >/dev/null 2>&1 &
  local SPID=$!
  if ! pf_listener_ok $PORT $SPID; then echo "FAIL $S-$W: no listener"; kill $SPID; wait $SPID 2>/dev/null; return; fi
  local WPID=$(pgrep -P $SPID | head -1); [ -n "$WPID" ] || WPID=$SPID
  local SCH=http; [ $W = tls ] && SCH=https
  local URL=$SCH://127.0.0.1:$PORT/bench.Svc/Unary
  local args=(-c50 -m10 -d $B/grpc-1k.bin -H "content-type: application/grpc" -H "te: trailers")
  taskset -c 1 h2load "${args[@]}" -n 5000 $URL >/dev/null 2>&1
  local T0=$(awk '{print $14, $15}' /proc/$WPID/stat)
  local OUT=$(timeout 120 taskset -c 1 h2load "${args[@]}" -n $N $URL 2>&1)
  local T1=$(awk '{print $14, $15}' /proc/$WPID/stat)
  kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
  for _ in $(seq 1 30); do kill -0 $WPID 2>/dev/null || break; sleep 0.1; done
  local REQS=$(echo "$OUT" | awk '/^requests:/ {print $8}')
  local ERR=$(echo "$OUT" | awk '/^requests:/ && ($10 > 0 || $12 > 0) {print "failed/errored:", $10, $12}')
  local NON2=$(echo "$OUT" | awk '/^status codes:/ {print $5 + $7 + $9}')
  [ "${NON2:-0}" != 0 ] && ERR="$ERR non-2xx: $NON2"
  local RPS=$(echo "$OUT" | awk '/^finished in/ {print $4}')
  echo "$T0 $T1 ${REQS:-0} $(getconf CLK_TCK)" | awk -v l="$S-$W" -v rps="$RPS" -v e="$ERR" \
    '{ if ($5 == 0) { print l, "FAIL no requests"; exit } u=($3-$1)/$6*1e6/$5; s=($4-$2)/$6*1e6/$5;
       printf "%-14s rps=%-9s user=%.2f sys=%.2f %s\n", l, rps, u, s, e }'
}
for i in $(seq 1 $R); do for W in h2c tls; do for S in $SRVS; do run $S $W; done; done; done
kill $BE; wait $BE 2>/dev/null
