#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
set -eu

if [ "$1" = "naati" ] || [ "$1" = "nginx" ]; then
    if [ -d /docker-entrypoint.d ]; then
        for f in /docker-entrypoint.d/*; do
            [ -e "$f" ] || continue
            case "$f" in
                *.envsh)
                    if [ -x "$f" ]; then
                        echo "$0: Sourcing $f"
                        . "$f"
                    fi
                    ;;
                *.sh)
                    if [ -x "$f" ]; then
                        echo "$0: Launching $f"
                        "$f"
                    fi
                    ;;
            esac
        done
    fi
fi

exec "$@"
