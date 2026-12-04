// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration side of ngx_http_v3_module: http3*, quic_* directives (runtime: quic/*.goose, http/h3*.goose).
import std;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;

let H3_DIRECTIVES = ["http3", "http3_hq", "http3_max_concurrent_streams", "http3_stream_buffer_size",
                     "quic_retry", "quic_gso", "quic_host_key", "quic_active_connection_id_limit"];

fn h3_is_directive(name: const u8[:]) -> bool {
    for d in H3_DIRECTIVES { if d == name { return true; } }
    return false;
}

fn h3_conf_apply(n: i64, li: i64, si: i64) -> bool {
    let name = node_name(n);
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    var S .= hc_srvs[si];
    let v = node_arg(n, 1);
    if name == "http3" || name == "http3_hq" || name == "quic_retry" || name == "quic_gso" {
        if !lower_eq(v, "on") && !lower_eq(v, "off") {
            return hc_fail(n, str("invalid value \"", v, "\" in \"", name, "\" directive, it must be \"on\" or \"off\""));
        }
        let on = hc_on(n);
        if name == "http3" { S.h3_on = on; }
        else if name == "http3_hq" { S.h3_hq = on; }
        else if name == "quic_retry" { S.q_retry = on; }
        else { S.q_gso = on; }
        return true;
    }
    if name == "http3_max_concurrent_streams" {
        let k = ngx_atoi(v);
        if k < 0 { return hc_dir_fail(n, "invalid number"); }
        S.h3_streams = k;
        return true;
    }
    if name == "quic_active_connection_id_limit" {
        let k = ngx_atoi(v);
        if k < 0 { return hc_dir_fail(n, "invalid number"); }
        if k < 2 { return hc_fail(n, str("minimum value for \"", name, "\" is 2")); }
        S.q_cid_limit = k;
        return true;
    }
    if name == "http3_stream_buffer_size" {
        let sz = ngx_parse_size(v);
        if sz < 0 { return hc_dir_fail(n, "invalid value"); }
        S.h3_buf = sz;
        return true;
    }
    // quic_host_key
    S.q_host_key = hc_full_name(v);
    return true;
}
