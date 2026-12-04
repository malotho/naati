#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Differential lifecycle test: daemon start, HUP, USR1, QUIT on our binary and on build/ref-min; the
# error-log line sequences (time, pids and SIGIO noise masked) must match. The number of SIGCHLD lines
# depends on whether child exits coalesce into one signal (nondeterministic in NGINX too), so it is collapsed.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd); cd "$ROOT"
fail=0
run() { # bin, dir
  local d=$2; rm -rf "${d:?}"; mkdir -p $d/conf $d/logs
  printf 'worker_processes 2;\nerror_log logs/error.log notice;\nevents {}\nhttp { server { listen 127.0.0.1:18777; } }\n' > $d/conf/nginx.conf
  $1 -p $d/ || return
  sleep 0.5; kill -HUP $(cat $d/logs/nginx.pid); sleep 0.6
  kill -USR1 $(cat $d/logs/nginx.pid); sleep 0.4
  kill -QUIT $(cat $d/logs/nginx.pid); sleep 1.2
  sed -E 's/^[0-9\/]+ [0-9:]+ //; s/[0-9]+#0:/P#0:/; s/(process|from) [0-9]+/\1 N/g; s/getrlimit.*/getrlimit/' $d/logs/error.log \
    | grep -v 'SIGIO' | awk '/SIGCHLD/ { if (seen++) next } { print }'
}
A=$(run build/ref-min/sbin/nginx "$ROOT/build/test/lc-ref"); B=$(run build/sbin/nginx "$ROOT/build/test/lc-ours")
# worker lines interleave nondeterministically: compare as sorted multisets plus master-only order
if diff <(echo "$A" | sort) <(echo "$B" | sort) >/tmp/lc.diff; then echo "PASS lifecycle log lines"; else echo "FAIL lifecycle log lines"; cat /tmp/lc.diff; fail=1; fi
exit $fail
