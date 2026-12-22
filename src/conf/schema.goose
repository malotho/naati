// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Directive schema: the generated table plus which modules this binary is built with.
import conf.schema_table;
import ext.ext_meta;

// Optional NGINX modules (default NO in auto/options) that this build does not include, and the default
// modules listed as "without" in tools/modules.conf. Keep in step with tools/modules.conf.
let NOT_BUILT = [
    // optional, not built
    "quic_bpf_module", "http_xslt_filter_module",
    "http_image_filter_module",
    "http_geoip_module", "http_perl_module", "http_degradation_module",
    "google_perftools_module", "thread_pool_module",
    // default, listed as without
];

fn module_built(m: const u8[:]) -> bool {
    if ext_module_built(m) { return true; }
    // --with-stream without geoip
    if m == "stream_geoip_module" { return false; }
    for n in NOT_BUILT { if n == m { return false; } }
    return true;
}
