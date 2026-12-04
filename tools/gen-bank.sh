#!/bin/bash
# Regenerates src/conf/bank.goose (the configuration bank saved and restored around a reload) from the
# top-level vars of the configuration modules. Run from the repository root after adding configuration globals.
grep -n "^var " src/conf/*.goose src/core/coreconf.goose src/core/syslog.goose | grep -v "^src/conf/bank.goose" | grep -v "hc_err:\|hc_warns:\|conf_err:\|hc_errlog_default\|up_crc_table\|up_crc_ready\|hc_queue" | sed -E 's/^([^:]+):[0-9]+:var ([a-z_0-9]+)(: ([^=]+))?( = (.*))?$/\1|\2|\4|\6/' > /tmp/vars.txt
{
echo "// Copyright 2026 The naati Authors"
echo "// SPDX-License-Identifier: Apache-2.0"
echo "// The configuration bank: every global that a configuration load (conf_read, core_compile, http_init) writes."
echo "// A reload saves the running bank first and puts it back when any step fails, so the master keeps serving"
echo "// (and respawning workers with) the old configuration, as NGINX keeps the old cycle when ngx_init_cycle fails."
echo "// A module that adds configuration globals adds them here (the list is every top-level var of conf/*.goose,"
echo "// core/coreconf.goose and core/syslog.goose except compile scratch and error text)."
echo "import std;"
echo "import core.sys;"
cut -d'|' -f1 /tmp/vars.txt | sort -u | sed -E 's|src/||; s|\.goose||; s|/|.|; s|^|import |; s|$|;|'
echo
awk -F'|' '{t=$3; sub(/ +$/,"",t); if (t=="") { t=$4; sub(/ *\{\};?/,"",t) } d=(t ~ /\[>\.\.<\]|\[>\.\.\]|\[\.\./ ? "[]" : (t=="i64"||t=="i32" ? "0" : (t=="bool" ? "false" : t " {}"))); printf "var bk_%s: %s = %s;\n", $2, t, d }' /tmp/vars.txt
echo
echo "fn bank_save() {"
awk -F'|' '{t=$3; sub(/ +$/,"",t); if (t=="i64"||t=="i32"||t=="bool") printf "    bk_%s = %s;\n", $2, $2; else printf "    bk_%s = copy(%s);\n", $2, $2}' /tmp/vars.txt
echo "}"
echo
echo "fn bank_restore() {"
echo "    // zones created by the failed load (the running ones are in bk_lz_live)"
echo "    for &l in lz_live {"
echo "        var old = false;"
echo "        for &o in bk_lz_live { if o.shm == l.shm { old = true; } }"
echo "        if !old { shm_destroy(l.shm); }"
echo "    }"
awk -F'|' '{t=$3; sub(/ +$/,"",t); if (t=="i64"||t=="i32"||t=="bool") printf "    %s = bk_%s;\n", $2, $2; else printf "    %s = copy(bk_%s);\n", $2, $2}' /tmp/vars.txt
echo "    bank_drop();"
echo "}"
echo
echo "fn bank_drop() {"
awk -F'|' '{t=$3; if (t ~ /\[>\.\.<\]|\[>\.\.\]/) printf "    bk_%s.clear();\n", $2}' /tmp/vars.txt
echo "}"
} > src/conf/bank.goose
