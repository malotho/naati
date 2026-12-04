#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# cgtop.sh <wl> <reqs> [n] [inclusive]
SD=$(cd "$(dirname "$0")" && pwd); B=$SD/../../build/bench
callgrind_annotate ${4:+--inclusive=yes} $B/cg-$1/callgrind.out 2>/dev/null | awk -v r=$2 '/PROGRAM TOTALS/ {gsub(",","",$1); printf "TOTAL %d/req\n", $1/r} /^ *[0-9,]+ \(/ && !/TOTALS/ {gsub(",","",$1); f=$NF; sub(/ \[.*/,"",f); printf "%6.0f %s\n", $1/r, $4}' | head -${3:-40}
