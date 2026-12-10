#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Standalone IPv6 test suite runner (zero nginx-tests/Test::Nginx dependency, zero Python).
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
cd "$ROOT"

BIN="build/sbin/nginx"
if [ "$#" -gt 0 ]; then
    BIN="$1"
    shift
fi

case "$BIN" in
    /*) ;;
    *) BIN="$ROOT/$BIN" ;;
esac

if [ ! -x "$BIN" ]; then
    printf 'tests/ipv6/run.sh: binary not found or not executable: %s\n' "$BIN" >&2
    exit 1
fi

# Verify ::1 loopback is enabled and reachable before running tests.
if ! perl -MIO::Socket::IP -e '
    my $s = IO::Socket::IP->new(
        LocalAddr => "::1",
        LocalPort => 0,
        Proto     => "tcp",
        Listen    => 1,
        ReuseAddr => 1,
    );
    exit($s ? 0 : 1);
'; then
    printf 'tests/ipv6/run.sh: IPv6 loopback (::1) is unavailable; enable IPv6 to run this suite\n' >&2
    exit 1
fi

export TEST_NAATI_BIN="$BIN"
if [ "$#" -gt 0 ]; then
    exec prove -v "$@"
fi
exec prove -v "$SCRIPT_DIR"/[0-9][0-9]_*.pl
