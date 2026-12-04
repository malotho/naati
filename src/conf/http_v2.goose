// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration side of ngx_http_v2_module: the http2_* directives (request side: http/h2.goose).
import std;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;

// http2_recv_buffer_size (http level only): the worker's receive buffer.
var hc_h2_recv: i64 = 262144;

let H2_DIRECTIVES = ["http2", "http2_recv_buffer_size", "http2_pool_size", "http2_max_concurrent_streams",
                     "http2_max_concurrent_pushes", "http2_max_requests", "http2_max_field_size", "http2_max_header_size",
                     "http2_body_preread_size", "http2_streams_index_size", "http2_recv_timeout", "http2_idle_timeout",
                     "http2_chunk_size", "http2_push_preload", "http2_push"];

fn h2_is_directive(name: const u8[:]) -> bool {
    for d in H2_DIRECTIVES { if d == name { return true; } }
    return false;
}

fn h2_conf_reset() { hc_h2_recv = 262144; }

// ngx_http_v2_obsolete: a warning, the directive is ignored.
fn h2_obsolete(n: i64, name: const u8[:]) -> bool {
    var other: const u8[:] = "";
    if name == "http2_recv_timeout" { other = "client_header_timeout"; }
    else if name == "http2_idle_timeout" { other = "keepalive_timeout"; }
    else if name == "http2_max_requests" { other = "keepalive_requests"; }
    else if name == "http2_max_field_size" || name == "http2_max_header_size" { other = "large_client_header_buffers"; }
    if other.len > 0 { hc_warn(n, str("the \"", name, "\" directive is obsolete, use the \"", other, "\" directive instead")); }
    else { hc_warn(n, str("the \"", name, "\" directive is obsolete, ignored")); }
    return true;
}

fn h2_conf_apply(n: i64, li: i64, si: i64) -> bool {
    let name = node_name(n);
    if name == "http2_max_concurrent_pushes" || name == "http2_max_requests" || name == "http2_max_field_size"
        || name == "http2_max_header_size" || name == "http2_recv_timeout" || name == "http2_idle_timeout"
        || name == "http2_push_preload" || name == "http2_push" {
        return h2_obsolete(n, name);
    }
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    var S .= hc_srvs[si];
    var L .= hc_locs[li];
    let v = node_arg(n, 1);
    if name == "http2" {
        if !lower_eq(v, "on") && !lower_eq(v, "off") {
            return hc_fail(n, str("invalid value \"", v, "\" in \"", name, "\" directive, it must be \"on\" or \"off\""));
        }
        S.h2_on = hc_on(n);
        return true;
    }
    if name == "http2_max_concurrent_streams" {
        let k = ngx_atoi(v);
        if k < 0 { return hc_dir_fail(n, "invalid number"); }
        S.h2_streams = k;
        return true;
    }
    if name == "http2_streams_index_size" {
        let k = ngx_atoi(v);
        if k < 0 { return hc_dir_fail(n, "invalid number"); }
        if k == 0 || (k & (k - 1)) != 0 { return hc_fail(n, str("\"", name, "\" directive must be a power of two")); }
        S.h2_index_mask = k - 1;
        return true;
    }
    let sz = ngx_parse_size(v);
    if sz < 0 { return hc_dir_fail(n, "invalid value"); }
    if name == "http2_recv_buffer_size" {
        if sz <= 16 { return hc_fail(n, str("\"", name, "\" directive value is too small")); }
        hc_h2_recv = sz;
        return true;
    }
    if name == "http2_pool_size" {
        if sz < 80 { return hc_fail(n, "the pool size must be no less than 80"); }
        if sz % 16 != 0 { return hc_fail(n, "the pool size must be a multiple of 16"); }
        S.h2_pool = sz;
        return true;
    }
    if name == "http2_body_preread_size" {
        if sz > 2147483647 { return hc_fail(n, "the maximum body preread buffer size is 2147483647"); }
        S.h2_preread = sz;
        return true;
    }
    // http2_chunk_size
    if sz == 0 { return hc_fail(n, "the http2 chunk size cannot be zero"); }
    L.h2_chunk = if sz > 16777215 { 16777215 } else { sz };
    return true;
}
