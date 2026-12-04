#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Verifies repository-wide Apache-2.0 license compliance, NOTICE/CITATION files,
# ELF binary ident string, and per-file Copyright + SPDX headers. Zero Python.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$ROOT"

FAIL=0
CHECKED=0

err() {
    printf 'license-check: FAIL: %s\n' "$1" >&2
    FAIL=1
}

# 1. Required root legal & attribution files
if [ ! -f LICENSE ]; then
    err "missing LICENSE"
elif ! grep -q "Apache License" LICENSE || ! grep -q "Version 2.0, January 2004" LICENSE; then
    err "LICENSE does not contain canonical Apache License 2.0 header"
fi

if [ ! -f NOTICE ]; then
    err "missing NOTICE (Apache-2.0 Section 4(d) attribution)"
elif ! grep -q "naati" NOTICE || ! grep -q "Copyright" NOTICE; then
    err "NOTICE missing naati copyright attribution"
fi

if [ ! -f THIRD_PARTY_LICENSES.md ]; then
    err "missing THIRD_PARTY_LICENSES.md"
fi

if [ ! -f CITATION.cff ]; then
    err "missing CITATION.cff"
elif ! grep -q '^license: Apache-2\.0$' CITATION.cff; then
    err "CITATION.cff missing 'license: Apache-2.0'"
fi

# 2. Embedded ELF binary identification string in native/native.h
if [ -f native/native.h ]; then
    if ! grep -q 'naati (https://github.com/malotho/naati)' native/native.h || \
       ! grep -q 'SPDX-License-Identifier: Apache-2.0' native/native.h; then
        err "native/native.h missing embedded naati ELF ident string"
    fi
fi

# 3. Per-file Copyright + SPDX header verification
check_file() {
    f="$1"
    [ -f "$f" ] && [ ! -L "$f" ] || return 0
    CHECKED=$((CHECKED + 1))
    head10=$(sed -n '1,10p' "$f")
    case "$head10" in
        *Copyright*) ;;
        *) err "$f: missing Copyright notice in first 10 lines" ;;
    esac
    case "$head10" in
        *"SPDX-License-Identifier: Apache-2.0"*)
            ;;
        *"SPDX-License-Identifier: BSD-2-Clause"*)
            case "$f" in
                docker/mime.types|docker/fastcgi_params|docker/fastcgi.conf|docker/uwsgi_params|docker/scgi_params) ;;
                *) err "$f: unexpected BSD-2-Clause outside documented NGINX compatibility configs" ;;
            esac
            ;;
        *)
            err "$f: missing or unapproved SPDX-License-Identifier in first 10 lines"
            ;;
    esac
}

# Enumerate all target directories/files without descending into build/, .git/, symlinks, or fixtures
TMP_LIST=$(mktemp)
trap 'rm -f "$TMP_LIST"' EXIT INT TERM

for d in src native tools tests bench spikes docker packaging .github assets; do
    [ -d "$d" ] || continue
    find "$d" -type f \
        ! -path 'bench/certs/*' \
        ! -path 'bench/www/*' \
        \( \
            -name '*.goose' -o -name '*.h' -o -name '*.c' -o \
            -name '*.sh' -o -name '*.pl' -o -name '*.lua' -o \
            -name '*.conf' -o -name '*.service' -o -name '*.logrotate' -o \
            -name '*.yml' -o -name '*.yaml' -o -name '*.svg' -o \
            -name 'Dockerfile*' -o -name 'index.html' -o \
            -name 'mime.types' -o -name 'fastcgi_params' -o \
            -name 'uwsgi_params' -o -name 'scgi_params' \
        \) >> "$TMP_LIST"
done

for f in Makefile Dockerfile trivy.yaml .trivyignore.yaml site/hugo.yaml site/i18n/en.yaml site/assets/css/custom.css; do
    [ -f "$f" ] && printf '%s\n' "$f" >> "$TMP_LIST"
done

while IFS= read -r f; do
    [ -n "$f" ] || continue
    check_file "$f"
done < "$TMP_LIST"

if [ "$FAIL" -ne 0 ]; then
    printf 'license-check: FAILED (%d files checked)\n' "$CHECKED" >&2
    exit 1
fi

printf 'license-check: PASS (%d files verified, LICENSE/NOTICE/THIRD_PARTY_LICENSES.md/CITATION.cff OK)\n' "$CHECKED"
