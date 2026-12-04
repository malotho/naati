#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# usage: abn.sh <rounds> <secs> <srv...>   (srv: ref | refmin | path to a binary)
# Every workload for every server, interleaved per round. The proxy upstream (reference NGINX, upstream.conf)
# runs on CPU1 on a free port for the whole run. WLS="static ..." limits the workloads.
SD=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$SD/../.." && pwd); B=$ROOT/build/bench
. $SD/lib.sh
R=$1 T=$2; shift 2
export UPORT=$(pf_pick_port); pf_conf $B/ref-up 0 $UPORT
taskset -c 1 $ROOT/build/ref/nginx/sbin/nginx -p $B/ref-up/ -c nginx.conf >/dev/null 2>&1 & UP=$!
pf_listener_ok $UPORT $UP || { echo "FAIL upstream did not start"; kill $UP; exit 1; }
WLS=${WLS:-"static static-close tuned many hello proxy proxy-ka h2static h2proxy"}
for i in $(seq 1 $R); do
  for s in "$@"; do
    for w in $WLS; do
      case $w in
        static) $SD/one.sh $s static /1k.html $T;;
        static-close) TAG=-close $SD/one.sh $s static /1k.html $T -H "Connection: close";;
        tuned) $SD/one.sh $s tuned /1k.html $T;;
        many) CHECK_PATH=/docs/f0.html $SD/one.sh $s many / $T -s $SD/many.lua;;
        hello) $SD/one.sh $s hello / $T;;
        proxy) $SD/one.sh $s proxy / $T;;
        proxy-ka) TAG=-ka $SD/one.sh $s proxy /ka/ $T;;
        pipe) TAG=-pipe $SD/one.sh $s static /1k.html $T -s $SD/pipe.lua;;
        h2static) H2=1 $SD/one.sh $s h2static /1k.html $T;;
        h2proxy) H2=1 $SD/one.sh $s h2proxy /ka/ $T;;
        cache1k) TAG=-1k $SD/one.sh $s cache /1k.html $T;;
        cache100k) TAG=-100k $SD/one.sh $s cache /100k.html $T;;
      esac
    done
  done
done
kill $UP; wait $UP 2>/dev/null
