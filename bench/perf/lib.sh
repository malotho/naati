# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Shared helpers for the bench/perf scripts (sourced).
# pf_pick_port: a TCP port with no socket on it in /proc/net/tcp
pf_pick_port() {
  while :; do
    p=$((20000 + RANDOM % 40000)); h=$(printf '%04X' $p)
    awk -v h=":$h" '$2 ~ h"$" || $3 ~ h"$" {f=1} END {exit !f}' /proc/net/tcp || { echo $p; return; }
  done
}
# pf_conf <prefix> <port> [upstream port]: nginx.conf from nginx.conf.in with the ports put in
pf_conf() { sed "s/18080/$2/g; s/18081/${3:-18081}/g" "$1/nginx.conf.in" > "$1/nginx.conf"; }
# pf_listener_ok <port> <pid>: the port is listening and its socket belongs to pid or one of its children
pf_listener_ok() {
  h=$(printf '%04X' $1)
  for _ in $(seq 1 30); do
    ino=$(awk -v h=":$h" '$2 ~ h"$" && $4 == "0A" {print $10; exit}' /proc/net/tcp)
    if [ -n "$ino" ]; then
      for q in $2 $(pgrep -P $2); do ls -l /proc/$q/fd 2>/dev/null | grep -q "socket:\[$ino\]" && return 0; done
      return 1
    fi
    sleep 0.1
  done
  return 1
}
