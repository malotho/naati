#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Differential CLI test: stdout, stderr and exit code of our binary vs the reference NGINX 1.30.8.
# The configure-arguments line and the default prefix differ by build and are normalised.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd); cd "$ROOT"
REF=build/ref/nginx/sbin/nginx; OURS=build/sbin/nginx
fail=0
norm() { sed -E 's/^configure arguments: .*/configure arguments: X/; s#\(default: /[^)]*/\)#(default: PREFIX/)#'; }
run() { local o e; o=$(mktemp); e=$(mktemp); "$@" >$o 2>$e; echo "rc=$?"; echo "--out"; norm <$o; echo "--err"; norm <$e; rm -f $o $e; }
check() { # args: label, then option list
  local label=$1; shift
  if diff <(run $REF "$@") <(run $OURS "$@") >/tmp/cli.diff; then echo "PASS cli $label"; else echo "FAIL cli $label"; head -10 /tmp/cli.diff; fail=1; fi
}
check "-v" -v
check "-V" -V
check "-h" -h
check "-?" -?
check "-vV combined" -vV
check "bad option" -x
check "bad option in group" -vx
check "not an option" foo
check "-s missing" -s
check "-s bad" -s bogus
check "-sbogus attached" -sbogus
check "-p missing" -p
check "-e missing" -e
check "-c missing" -c
check "-g missing" -g
exit $fail
