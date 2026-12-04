#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Pinned, SHA-256-verified Aqua Security Trivy security gate for naati.
# POSIX sh only. Runs identically locally and in GitHub Actions.
#
# Usage:
#   tools/trivy-gate.sh [--fs <dir>] [--image <name>=<ref>]... [--sarif-dir <dir>]
#
# Gate policy (fail-closed, exit 1 on any violation):
#   - CRITICAL / HIGH fixable CVEs (--ignore-unfixed)
#   - CRITICAL / HIGH misconfigurations (filesystem & container image config)
#   - Any secret finding (all severities)
# SARIF reports (when --sarif-dir is set) capture ALL severities and unfixed CVEs.
set -eu

TRIVY_VERSION="0.77.0"
SHA_LINUX_AMD64="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
SHA_LINUX_ARM64="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"
SHA_DARWIN_ARM64="83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5"
SHA_DARWIN_AMD64="80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7"

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)

TRIVY_BIN="${TRIVY_BIN:-$REPO_ROOT/build/toolchain/trivy}"
TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-$REPO_ROOT/build/trivy-cache}"
TRIVY_CONFIG="${TRIVY_CONFIG:-$REPO_ROOT/trivy.yaml}"
TRIVY_IGNORE="${TRIVY_IGNORE:-$REPO_ROOT/.trivyignore.yaml}"

FS_TARGET=""
IMAGES=""
SARIF_DIR=""

usage() {
    rc="${1:-2}"
    cat >&2 <<'EOF'
Usage: tools/trivy-gate.sh [--fs <dir>] [--image <name>=<ref>]... [--sarif-dir <dir>]
EOF
    exit "$rc"
}

validate_image_spec() {
    spec="$1"
    case "$spec" in
        *=*)
            _name="${spec%%=*}"
            _ref="${spec#*=}"
            ;;
        *)
            echo "trivy-gate: --image expects <name>=<ref>, got '$spec'" >&2
            exit 2
            ;;
    esac
    if [ -z "$_name" ] || [ -z "$_ref" ]; then
        echo "trivy-gate: --image expects non-empty <name>=<ref>, got '$spec'" >&2
        exit 2
    fi
    case "$_name" in
        */*|*..*|*[[:space:]]*)
            echo "trivy-gate: invalid image label '$_name' (must be a safe single token)" >&2
            exit 2
            ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --fs)
            [ "$#" -ge 2 ] || usage 2
            FS_TARGET="$2"
            shift 2
            ;;
        --image)
            [ "$#" -ge 2 ] || usage 2
            validate_image_spec "$2"
            IMAGES="${IMAGES}${IMAGES:+
}$2"
            shift 2
            ;;
        --sarif-dir)
            [ "$#" -ge 2 ] || usage 2
            SARIF_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage 0
            ;;
        *)
            echo "trivy-gate: unknown argument: $1" >&2
            usage 2
            ;;
    esac
done

if [ -z "$FS_TARGET" ] && [ -z "$IMAGES" ]; then
    FS_TARGET="$REPO_ROOT"
fi

verify_sha256() {
    file="$1"
    expected="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$file" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$file" | awk '{print $1}')
    else
        echo "trivy-gate: neither sha256sum nor shasum found" >&2
        exit 1
    fi
    if [ "$actual" != "$expected" ]; then
        echo "trivy-gate: SHA-256 mismatch for $file" >&2
        echo "  expected: $expected" >&2
        echo "  actual:   $actual" >&2
        exit 1
    fi
}

ensure_trivy() {
    if [ -x "$TRIVY_BIN" ]; then
        ver=$("$TRIVY_BIN" --version 2>/dev/null | sed -n 's/^Version:[[:space:]]*//p' | head -n 1)
        if [ "$ver" = "$TRIVY_VERSION" ]; then
            return 0
        fi
    fi

    os=$(uname -s)
    arch=$(uname -m)
    case "${os}:${arch}" in
        Linux:x86_64|Linux:amd64)
            asset="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
            sha="$SHA_LINUX_AMD64"
            ;;
        Linux:aarch64|Linux:arm64)
            asset="trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz"
            sha="$SHA_LINUX_ARM64"
            ;;
        Darwin:arm64|Darwin:aarch64)
            asset="trivy_${TRIVY_VERSION}_macOS-ARM64.tar.gz"
            sha="$SHA_DARWIN_ARM64"
            ;;
        Darwin:x86_64|Darwin:amd64)
            asset="trivy_${TRIVY_VERSION}_macOS-64bit.tar.gz"
            sha="$SHA_DARWIN_AMD64"
            ;;
        *)
            echo "trivy-gate: unsupported platform ${os}/${arch}" >&2
            exit 1
            ;;
    esac

    url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${asset}"
    bin_dir=$(dirname "$TRIVY_BIN")
    mkdir -p "$bin_dir"
    tmp_dir=$(mktemp -d "${bin_dir}/.trivy-install.XXXXXX")
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM
    archive="${tmp_dir}/${asset}"

    echo "trivy-gate: downloading Trivy v${TRIVY_VERSION} (${asset})"
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 -o "$archive" "$url"
    verify_sha256 "$archive" "$sha"

    tar -xzf "$archive" -C "$tmp_dir" trivy
    chmod +x "$tmp_dir/trivy"
    mv -f "$tmp_dir/trivy" "$TRIVY_BIN"
    rm -rf "$tmp_dir"
    trap - EXIT INT TERM
}

ensure_trivy
mkdir -p "$TRIVY_CACHE_DIR"
[ -n "$SARIF_DIR" ] && mkdir -p "$SARIF_DIR"

DB_WARMED="${TRIVY_SKIP_DB_UPDATE:-0}"
CHECK_WARMED="${TRIVY_SKIP_CHECK_UPDATE:-0}"

if [ "$DB_WARMED" != "1" ]; then
    echo "trivy-gate: refreshing vulnerability DB into $TRIVY_CACHE_DIR"
    "$TRIVY_BIN" image --cache-dir "$TRIVY_CACHE_DIR" --disable-telemetry --skip-version-check --download-db-only
    DB_WARMED=1
fi

run_trivy() {
    _mode="$1"
    shift
    # Prepend fixed flags cleanly using positional parameters (no word splitting).
    if [ -f "$TRIVY_IGNORE" ]; then
        set -- --ignorefile "$TRIVY_IGNORE" "$@"
    else
        set -- --ignorefile "" "$@"
    fi
    if [ -f "$TRIVY_CONFIG" ]; then
        set -- --config "$TRIVY_CONFIG" "$@"
    else
        set -- --config "" "$@"
    fi
    if [ "$CHECK_WARMED" = "1" ]; then
        set -- --skip-check-update "$@"
    fi
    "$TRIVY_BIN" "$_mode" \
        --cache-dir "$TRIVY_CACHE_DIR" \
        --disable-telemetry \
        --skip-version-check \
        --skip-db-update \
        "$@"
}

mark_checks_warmed() {
    if [ -f "$TRIVY_CACHE_DIR/policy/metadata.json" ]; then
        CHECK_WARMED=1
    fi
}

FAIL=0

scan_target() {
    mode="$1"
    name="$2"
    target="$3"

    img_cfg_all=""
    img_cfg_mis=""
    img_cfg_sec=""
    if [ "$mode" = "image" ]; then
        img_cfg_all="--image-config-scanners misconfig,secret"
        img_cfg_mis="--image-config-scanners misconfig"
        img_cfg_sec="--image-config-scanners secret"
    fi

    echo "=== trivy-gate: [$mode:$name] $target ==="

    if [ -n "$SARIF_DIR" ]; then
        sarif_out="${SARIF_DIR}/trivy-${name}.sarif"
        sarif_tmp="${sarif_out}.tmp"
        rm -f "$sarif_tmp" "$sarif_out"
        # shellcheck disable=SC2086
        if run_trivy "$mode" \
            --scanners vuln,misconfig,secret \
            $img_cfg_all \
            --format sarif \
            --output "$sarif_tmp" \
            --exit-code 0 \
            "$target"; then
            mv -f "$sarif_tmp" "$sarif_out"
            mark_checks_warmed
        else
            rm -f "$sarif_tmp" "$sarif_out"
            echo "trivy-gate: FAIL generating SARIF for $mode:$name" >&2
            FAIL=1
        fi
    fi

    echo "--- [$mode:$name] Gate 1/3: fixable CRITICAL/HIGH CVEs ---"
    if ! run_trivy "$mode" \
        --scanners vuln \
        --ignore-unfixed \
        --severity CRITICAL,HIGH \
        --format table \
        --exit-code 1 \
        "$target"; then
        echo "trivy-gate: FAIL [$mode:$name] fixable CRITICAL/HIGH vulnerabilities found" >&2
        FAIL=1
    fi

    echo "--- [$mode:$name] Gate 2/3: CRITICAL/HIGH misconfigurations ---"
    # shellcheck disable=SC2086
    if ! run_trivy "$mode" \
        --scanners misconfig \
        $img_cfg_mis \
        --severity CRITICAL,HIGH \
        --format table \
        --exit-code 1 \
        "$target"; then
        echo "trivy-gate: FAIL [$mode:$name] CRITICAL/HIGH misconfigurations found" >&2
        FAIL=1
    fi
    mark_checks_warmed

    echo "--- [$mode:$name] Gate 3/3: secrets (all severities) ---"
    # shellcheck disable=SC2086
    if ! run_trivy "$mode" \
        --scanners secret \
        $img_cfg_sec \
        --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
        --format table \
        --exit-code 1 \
        "$target"; then
        echo "trivy-gate: FAIL [$mode:$name] secrets detected" >&2
        FAIL=1
    fi
}

if [ -n "$FS_TARGET" ]; then
    scan_target fs fs "$FS_TARGET"
fi

if [ -n "$IMAGES" ]; then
    OLD_IFS="$IFS"
    IFS='
'
    set -f
    for spec in $IMAGES; do
        set +f
        IFS="$OLD_IFS"
        [ -n "$spec" ] || continue
        name="${spec%%=*}"
        ref="${spec#*=}"
        scan_target image "$name" "$ref"
    done
    set +f
    IFS="$OLD_IFS"
fi

if [ "$FAIL" -ne 0 ]; then
    echo "trivy-gate: FAILED (one or more security gates did not pass)" >&2
    exit 1
fi

echo "trivy-gate: PASS"
