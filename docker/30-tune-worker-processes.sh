#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Auto-tune worker_processes to container cgroup CPU quota (v1 & v2).
# Opt-in via NAATI_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE=1 (or NGINX_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE=1),
# matching official nginx/docker-nginx conventions.
set -eu

AUTOTUNE="${NAATI_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE:-${NGINX_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE:-}}"
[ -n "$AUTOTUNE" ] || exit 0

CONF="/etc/nginx/nginx.conf"
[ -w "$CONF" ] || exit 0

host_cpus=$(nproc 2>/dev/null || echo 1)
quota_cpus="$host_cpus"

if [ -r /sys/fs/cgroup/cpu.max ]; then
    # cgroup v2: "<quota> <period>" or "max <period>"
    read -r quota period < /sys/fs/cgroup/cpu.max
    if [ "$quota" != "max" ] && [ "$period" -gt 0 ] 2>/dev/null; then
        quota_cpus=$(( (quota + period - 1) / period ))
    fi
elif [ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us ] && [ -r /sys/fs/cgroup/cpu/cpu.cfs_period_us ]; then
    # cgroup v1
    quota=$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us)
    period=$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us)
    if [ "$quota" -gt 0 ] 2>/dev/null && [ "$period" -gt 0 ] 2>/dev/null; then
        quota_cpus=$(( (quota + period - 1) / period ))
    fi
fi

if [ "$quota_cpus" -lt 1 ]; then quota_cpus=1; fi
if [ "$quota_cpus" -gt "$host_cpus" ]; then quota_cpus="$host_cpus"; fi

echo "$0: Setting worker_processes to $quota_cpus (host=$host_cpus)"
sed -i.bak -E "s/^worker_processes[[:space:]]+auto;/worker_processes  ${quota_cpus};/" "$CONF"
rm -f "${CONF}.bak"
