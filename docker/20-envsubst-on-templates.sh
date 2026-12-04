#!/bin/sh
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
set -eu

TEMPLATE_DIR="${NAATI_ENVSUBST_TEMPLATE_DIR:-${NGINX_ENVSUBST_TEMPLATE_DIR:-/etc/nginx/templates}}"
SUFFIX="${NAATI_ENVSUBST_TEMPLATE_SUFFIX:-${NGINX_ENVSUBST_TEMPLATE_SUFFIX:-.template}}"
OUTPUT_DIR="${NAATI_ENVSUBST_OUTPUT_DIR:-${NGINX_ENVSUBST_OUTPUT_DIR:-/etc/nginx/conf.d}}"

[ -d "$TEMPLATE_DIR" ] || exit 0
[ -w "$OUTPUT_DIR" ] || { echo "$0: $OUTPUT_DIR is not writable, skipping envsubst"; exit 0; }

defined_envs=$(printf '${%s} ' $(awk 'BEGIN{for(v in ENVIRON) print v}'))

find "$TEMPLATE_DIR" -follow -type f -name "*$SUFFIX" -print | while read -r template; do
    relative_path="${template#"$TEMPLATE_DIR/"}"
    output_path="$OUTPUT_DIR/${relative_path%"$SUFFIX"}"
    mkdir -p "$(dirname "$output_path")"
    echo "$0: Running envsubst on $template to $output_path"
    envsubst "$defined_envs" < "$template" > "$output_path"
done
