#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# usage: one.sh <srv: ref|refmin|ours|path-to-binary> <wl> <path> <secs> [client extra args...]
# prints: label rps user_us/req sys_us/req [syscalls/req]; exits 1 (FAIL line) when the server did not get the
# port, a check request is not 2xx, or the client saw non-2xx responses, failures or socket errors.
# Client: wrk -t1 -c50 (HTTP/1.1), or with H2=1 h2load -t1 -c10 -m10 (h2c, prior knowledge).
# Env: STRACE=1 adds a strace -c pass; TAG names the strace file; UPORT = upstream port for the proxy configs.
SD=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$SD/../.." && pwd); B=$ROOT/build/bench
. $SD/lib.sh
S=$1 WL=$2 P=$3 T=$4; shift 4
case $S in ref) BIN=$ROOT/build/ref/nginx/sbin/nginx; PFX=$B/ref-$WL;; refmin) BIN=$ROOT/build/ref-min/sbin/nginx; PFX=$B/ref-$WL;; ours) BIN=$ROOT/build/sbin/nginx; PFX=$B/ours-$WL;; *) BIN=$S; PFX=$B/ours-$WL;; esac
L=$(basename $S)-$WL$TAG
PORT=$(pf_pick_port); pf_conf $PFX $PORT $UPORT
: > $PFX/logs/access.log 2>/dev/null
taskset -c 0 $BIN -p $PFX/ -c nginx.conf >/dev/null 2>&1 &
SPID=$!
fail() { echo "FAIL $L: $*"; kill $SPID 2>/dev/null; wait $SPID 2>/dev/null; exit 1; }
pf_listener_ok $PORT $SPID || fail "no listener of ours on port $PORT"
WPID=$(pgrep -P $SPID | head -1); [ -n "$WPID" ] || WPID=$SPID
URL=http://127.0.0.1:$PORT$P
CHK=${CHECK_PATH:-$P}
code=$(curl -s -m 20 -o /dev/null -w '%{http_code}' -H 'Connection: close' http://127.0.0.1:$PORT$CHK)
case $code in 2*) ;; *) fail "check request $CHK -> $code";; esac

# client <secs> [args]: prints "requests=N rps=R err=<problems, empty when none>"
client() {
  local s=$1; shift
  if [ "${H2:-}" = 1 ]; then
    timeout $((s + 30)) taskset -c 1 h2load -t1 -c10 -m10 -D $s "$@" "$URL" 2>&1 | awk '
      /^requests:/ {n = $8; bad = $10 + $12 + $14}
      /^status codes:/ {nx = $5 + $7 + $9}
      /^finished in/ {r = $4}
      END {e = ""; if (n == 0) e = " no-requests"; if (bad > 0) e = e " failed/errored=" bad; if (nx > 0) e = e " non-2xx=" nx
           printf "requests=%d rps=%s err=%s\n", n, r, e}'
  else
    timeout $((s + 30)) taskset -c 1 $ROOT/build/tools/wrk -t1 -c50 -d${s}s "$@" "$URL" 2>&1 | awk '
      /requests in/ {n = $1}
      /Requests\/sec/ {r = $2}
      /Socket errors|Non-2xx/ {e = e " " $0}
      END {if (n == 0) e = e " no-requests"; printf "requests=%d rps=%s err=%s\n", n, r, e}'
  fi
}
field() { echo "$1" | sed -n "s/.*$2=\([^ ]*\).*/\1/p"; }

W=$(client 1 "$@"); case $W in *err=) ;; *) fail "warm-up: $W";; esac
T0=$(awk '{print $14, $15}' /proc/$WPID/stat)
OUT=$(client $T "$@")
T1=$(awk '{print $14, $15}' /proc/$WPID/stat)
case $OUT in *err=) ;; *) fail "$OUT";; esac
if [ -n "${STRACE:-}" ]; then
  timeout 4 strace -c -f -p $WPID -o $B/strace-$L.txt & STP=$!; sleep 0.5
  SO=$(client 2 "$@"); sleep 0.2; kill -INT $STP 2>/dev/null; wait $STP 2>/dev/null
  SR=$(field "$SO" requests)
  SC=$(awk '/total/ {print $4}' $B/strace-$L.txt)
fi
kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
for _ in $(seq 1 30); do kill -0 $WPID 2>/dev/null || break; sleep 0.1; done
REQS=$(field "$OUT" requests); RPS=$(field "$OUT" rps)
HZ=$(getconf CLK_TCK)
echo "$T0 $T1 $REQS $HZ" | awk -v l="$L" -v r="$RPS" -v sc="${SC:-}" -v sr="${SR:-}" \
  '{u=($3-$1)/$6*1e6/$5; s=($4-$2)/$6*1e6/$5; x=""; if (sr>0) x=sprintf(" sysc/req=%.2f", sc/sr); printf "%-22s rps=%-9s user=%.2f sys=%.2f%s\n", l, r, u, s, x}'
