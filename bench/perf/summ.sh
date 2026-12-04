#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# summ.sh <file>: per label: user min/median/max, sys min/median/max (us per request)
for l in $(awk '{print $1}' "$1" | sort -u); do
  u=$(awk -v l=$l '$1==l {for(i=2;i<=NF;i++) if ($i ~ /^user=/) {sub("user=","",$i); print $i}}' "$1" | sort -g | tr '\n' ' ')
  s=$(awk -v l=$l '$1==l {for(i=2;i<=NF;i++) if ($i ~ /^sys=/) {sub("sys=","",$i); print $i}}' "$1" | sort -g | tr '\n' ' ')
  echo "$l|$u|$s" | awk -F'|' '{n=split($2,b," "); m=split($3,c," "); printf "%-26s user %s / %s / %s   sys %s / %s / %s\n", $1, b[1], b[int((n+1)/2)], b[n], c[1], c[int((m+1)/2)], c[m]}'
done
