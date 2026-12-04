// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration of the subrequest modules: the core's log_subrequest and subrequest_output_buffer_size,
// ngx_http_auth_request_module, ngx_http_mirror_module and ngx_http_addition_filter_module. The request side is
// http/hsub.goose (machinery) and http/hsubmods.goose (the modules).
import std;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_mods;
import conf.http_rewrite;
import conf.http_filter;

// auth_request_set: the variable (an index in hc_uvars, or -1 with key V_ARGS / V_LIMIT_RATE) and its value
struct SrAVar { uvar: i64 = -1, key: i64 = 0, cv: CVal = CVal {} }
var sr_avars: SrAVar[>..<] = [];
var sr_strs: HStr[>..<] = [];          // mirror URIs
var sr_blk_avars: i64 = -1;
var sr_blk_mirror: i64 = -1;
var sr_blk_add_types: i64 = -1;
var sr_blk_ssi_types: i64 = -1;
var sr_ar_set: i64[>..<] = [];         // blocks with an auth_request directive (its "is duplicate" test)
var sr_mir_off: i64[>..<] = [];        // blocks with "mirror off"

let HM_SUBREQ = ["log_subrequest", "subrequest_output_buffer_size", "auth_request", "auth_request_set", "mirror",
                 "mirror_request_body", "add_before_body", "add_after_body", "addition_types",
                 "ssi", "ssi_silent_errors", "ssi_ignore_recycled_buffers", "ssi_min_file_chunk", "ssi_value_length",
                 "ssi_types", "ssi_last_modified", "postpone_output", "slice"];

fn sr_conf_reset() {
    sr_avars.clear();
    sr_strs.clear();
    sr_blk_avars = -1;
    sr_blk_mirror = -1;
    sr_blk_add_types = -1;
    sr_blk_ssi_types = -1;
    sr_ar_set.clear();
    sr_mir_off.clear();
}

fn sr_is_directive(name: const u8[:]) -> bool { return hm_in(HM_SUBREQ, name); }

fn sr_seen(list: i64[>..<]&, blk: i64) -> bool {
    for b in list { if b == blk { return true; } }
    return false;
}

fn sr_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    let blk = nodes[n].parent;
    if name == "auth_request" {
        // ngx_http_auth_request: a second directive (or "off") in the same block is a duplicate
        if sr_seen(sr_ar_set, blk) { return hc_dir_fail(n, "is duplicate"); }
        sr_ar_set.push(blk);
        let v = node_arg(n, 1);
        L.ar_uri = if v == "off" { HStr {} } else { hs_add(v) };
        return true;
    }
    if name == "auth_request_set" {
        let v1 = node_arg(n, 1);
        if v1.len == 0 || v1[0] != '$' { return hc_fail(n, str("invalid variable name \"", v1, "\"")); }
        let nm = v1[1..];
        var low: u8[>..] = [];
        for ch in nm { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
        let key = hr_key(low);
        var av = SrAVar {};
        if key == V_ARGS || key == V_LIMIT_RATE {
            av.key = key;
        } else if key != 0 {
            return hc_fail(n, str("the duplicate \"", nm, "\" variable"));
        } else {
            let op = hc_var_op(low);
            av.uvar = op.a;
            if !hc_uvars[op.a].declared && hc_uvars[op.a].mod == 0 { hc_uvars[op.a].mod = UM_AUTH_REQUEST; }
            hc_uvars[op.a].declared = true;
        }
        var m: u8[>..] = [];
        if !hc_compile_cv(node_arg(n, 2), av.cv, m) { return hc_fail(n, m); }
        if sr_blk_avars != blk {
            sr_blk_avars = blk;
            L.ar_start = sr_avars.len;
            L.ar_n = 0;
        }
        sr_avars.push(av);
        L.ar_n++;
        return true;
    }
    if name == "mirror" {
        let v = node_arg(n, 1);
        if v == "off" {
            if sr_blk_mirror == blk || sr_seen(sr_mir_off, blk) { return hc_dir_fail(n, "is duplicate"); }
            sr_mir_off.push(blk);
            L.mir_n = 0;
            return true;
        }
        if sr_seen(sr_mir_off, blk) { return hc_dir_fail(n, "is duplicate"); }
        if sr_blk_mirror != blk {
            sr_blk_mirror = blk;
            L.mir_start = sr_strs.len;
            L.mir_n = 0;
        }
        sr_strs.push(hs_add(v));
        L.mir_n++;
        return true;
    }
    if name == "ssi_types" {
        L.ssi_types_set = true;
        return bf_types_list(n, sr_blk_ssi_types, L.ssi_types_start, L.ssi_types_n);
    }
    if name == "addition_types" {
        L.add_types_set = true;
        return bf_types_list(n, sr_blk_add_types, L.add_types_start, L.add_types_n);
    }
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    if name == "log_subrequest" { L.log_sub = hc_on(n); return true; }
    if name == "mirror_request_body" { L.mir_body = hc_on(n); return true; }
    if name == "subrequest_output_buffer_size" {
        let v = ngx_parse_size(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid value"); }
        L.sr_obuf = v;
        return true;
    }
    if name == "slice" {
        let v = ngx_parse_size(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid value"); }
        L.slice = v;
        return true;
    }
    if name == "ssi" { L.ssi_on = hc_on(n); return true; }
    if name == "ssi_silent_errors" { L.ssi_silent = hc_on(n); return true; }
    if name == "ssi_last_modified" { L.ssi_lm = hc_on(n); return true; }
    if name == "ssi_ignore_recycled_buffers" { return true; }
    if name == "ssi_min_file_chunk" || name == "ssi_value_length" || name == "postpone_output" {
        let v = ngx_parse_size(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid value"); }
        if name == "ssi_value_length" { L.ssi_value_len = v; }
        if name == "postpone_output" { L.postpone_output = v; }
        return true;
    }
    if name == "add_before_body" { L.add_before = hs_add(node_arg(n, 1)); return true; }
    if name == "add_after_body" { L.add_after = hs_add(node_arg(n, 1)); return true; }
    return hc_unsupported(n);
}
