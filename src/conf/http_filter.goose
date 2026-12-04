// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration of the body filters (ngx_http_sub_filter_module, ngx_http_gzip_filter_module): the per-location
// settings the body pipeline (http/hfilter.goose) reads. List directives (sub_filter, *_types) of a block replace
// the inherited list, as their merge functions do.
import std;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_mods;

// sub_filter pairs: the search string (lower-cased, as ngx_http_sub_filter does before compiling) and the
// replacement
struct SbPair { pat: CVal = CVal {}, value: CVal = CVal {} }
var sb_pairs: SbPair[>..<] = [];
var bf_types: HStr[>..<] = [];       // sub_filter_types / gzip_types lists
var bf_blk_sub: i64 = -1;
var bf_blk_sub_types: i64 = -1;
var bf_blk_gz_types: i64 = -1;
var bf_blk_gz_dis: i64 = -1;

let HM_FILTER = ["sub_filter", "sub_filter_types", "sub_filter_once", "sub_filter_last_modified",
                 "gzip", "gzip_buffers", "gzip_types", "gzip_comp_level", "gzip_window", "gzip_hash", "postpone_gzipping",
                 "gzip_no_buffer", "gzip_min_length", "gzip_vary", "gzip_http_version", "gzip_proxied", "gzip_disable",
                 "gunzip", "gunzip_buffers", "gzip_static", "brotli_static"];

// gzip_proxied (NGX_HTTP_GZIP_PROXIED_*)
let GZP_OFF: i64 = 0x0002;
let GZP_EXPIRED: i64 = 0x0004;
let GZP_NO_CACHE: i64 = 0x0008;
let GZP_NO_STORE: i64 = 0x0010;
let GZP_PRIVATE: i64 = 0x0020;
let GZP_NO_LM: i64 = 0x0040;
let GZP_NO_ETAG: i64 = 0x0080;
let GZP_AUTH: i64 = 0x0100;
let GZP_ANY: i64 = 0x0200;
var gz_disable: u64[>..<] = [];    // gzip_disable regexes

fn bf_reset() {
    sb_pairs.clear();
    bf_types.clear();
    bf_blk_sub = -1;
    bf_blk_sub_types = -1;
    bf_blk_gz_types = -1;
    bf_blk_gz_dis = -1;
    gz_disable.clear();
}

fn bf_is_directive(name: const u8[:]) -> bool { return hm_in(HM_FILTER, name); }

// ngx_http_types_slot: a list replacing the inherited one; "*" alone matches any type
fn bf_types_list(n: i64, blk: i64&, start: i64&, cnt: i64&) -> bool {
    if blk != nodes[n].parent {
        blk = nodes[n].parent;
        start = bf_types.len;
        cnt = 0;
    }
    for i in 1..node_nargs(n) + 1 {
        let a = node_arg(n, i);
        var low: u8[>..] = [];
        for c in a { low.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
        for k in cnt {
            if hs(bf_types[start + k]) == low[..] { hc_warn(n, str("duplicate MIME type \"", a, "\"")); }
        }
        bf_types.push(hs_add(low));
        cnt++;
    }
    return true;
}

fn bf_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    if name == "sub_filter" {
        let a = node_arg(n, 1);
        if a.len == 0 { return hc_fail(n, "empty search pattern"); }
        if bf_blk_sub != nodes[n].parent {
            bf_blk_sub = nodes[n].parent;
            L.sub_start = sb_pairs.len;
            L.sub_n = 0;
        }
        if L.sub_n == 255 { return hc_fail(n, "number of search patterns exceeds 255"); }
        var low: u8[>..] = [];
        for c in a { low.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
        var p = SbPair {};
        var m: u8[>..] = [];
        if !hc_compile_cv(low, p.pat, m) { return hc_fail(n, m); }
        if !hc_compile_cv(node_arg(n, 2), p.value, m) { return hc_fail(n, m); }
        sb_pairs.push(p);
        L.sub_n++;
        return true;
    }
    if name == "gzip_disable" {
        if bf_blk_gz_dis != nodes[n].parent {
            bf_blk_gz_dis = nodes[n].parent;
            L.gz_dis_start = gz_disable.len;
            L.gz_dis_n = 0;
            L.gz_msie6 = false;
        }
        for i in 1..node_nargs(n) + 1 {
            let a = node_arg(n, i);
            if a == "msie6" { L.gz_msie6 = true; continue; }
            if a == "degradation" { continue; }
            var h: u64 = 0;
            var nc: i64 = 0;
            if !hc_regex(n, a, 1, h, nc) { return false; }
            if L.gz_dis_start + L.gz_dis_n != gz_disable.len {
                let s = gz_disable.len;
                for k in L.gz_dis_n { gz_disable.push(gz_disable[L.gz_dis_start + k]); }
                L.gz_dis_start = s;
            }
            gz_disable.push(h);
            L.gz_dis_n++;
        }
        return true;
    }
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    if name == "gzip" { L.gz_on = hc_on(n); return true; }
    if name == "gunzip" { L.gunzip = hc_on(n); return true; }
    if name == "gunzip_buffers" {
        if ngx_atoi(node_arg(n, 1)) <= 0 || ngx_parse_size(node_arg(n, 2)) <= 0 { return hc_dir_fail(n, "invalid value"); }
        return true;
    }
    if name == "gzip_static" {
        let v = node_arg(n, 1);
        if v == "off" { L.gzs = 0; } else if v == "on" { L.gzs = 1; } else if v == "always" { L.gzs = 2; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    if name == "brotli_static" {
        let v = node_arg(n, 1);
        if v == "off" { L.brs = 0; } else if v == "on" { L.brs = 1; } else if v == "always" { L.brs = 2; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    if name == "gzip_vary" { L.gz_vary = hc_on(n); return true; }
    if name == "gzip_no_buffer" { return true; }
    if name == "gzip_buffers" {
        if ngx_atoi(node_arg(n, 1)) <= 0 || ngx_parse_size(node_arg(n, 2)) <= 0 { return hc_dir_fail(n, "invalid value"); }
        return true;
    }
    if name == "gzip_types" {
        L.gz_types_set = true;
        return bf_types_list(n, bf_blk_gz_types, L.gz_types_start, L.gz_types_n);
    }
    if name == "gzip_comp_level" {
        let v = ngx_atoi(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid number"); }
        if v < 1 || v > 9 { return hc_fail(n, "value must be between 1 and 9"); }
        L.gz_level = v;
        return true;
    }
    if name == "gzip_window" || name == "gzip_hash" {
        let v = ngx_parse_size(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid value"); }
        var bits = if name == "gzip_window" { 15 } else { 9 };
        var sz = if name == "gzip_window" { 32 * 1024 } else { 128 * 1024 };
        while sz > 256 && sz != v { sz = sz / 2; bits--; }
        if sz <= 256 {
            return hc_fail(n, if name == "gzip_window" { "must be 512, 1k, 2k, 4k, 8k, 16k, or 32k" } else { "must be 512, 1k, 2k, 4k, 8k, 16k, 32k, 64k, or 128k" });
        }
        if name == "gzip_window" { L.gz_wbits = bits; } else { L.gz_memlevel = bits; }
        return true;
    }
    if name == "postpone_gzipping" || name == "gzip_min_length" {
        let v = ngx_parse_size(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid value"); }
        if name == "gzip_min_length" { L.gz_min = v; }
        return true;
    }
    if name == "gzip_http_version" {
        let v = node_arg(n, 1);
        if v == "1.0" { L.gz_http_version = 1000; } else if v == "1.1" { L.gz_http_version = 1001; }
        else { return hc_fail(n, str("invalid value \"", v, "\" in \"gzip_http_version\" directive, it must be \"1.0\" or \"1.1\"")); }
        return true;
    }
    if name == "gzip_proxied" {
        var m: i64 = 0;
        for i in 1..node_nargs(n) + 1 {
            let a = node_arg(n, i);
            let b = if a == "off" { GZP_OFF } else if a == "expired" { GZP_EXPIRED } else if a == "no-cache" { GZP_NO_CACHE }
                else if a == "no-store" { GZP_NO_STORE } else if a == "private" { GZP_PRIVATE } else if a == "no_last_modified" { GZP_NO_LM }
                else if a == "no_etag" { GZP_NO_ETAG } else if a == "auth" { GZP_AUTH } else if a == "any" { GZP_ANY } else { 0 };
            if b == 0 { return hc_fail(n, str("invalid value \"", a, "\"")); }
            m |= b;
        }
        L.gz_proxied = m;
        return true;
    }
    if name == "sub_filter_once" { L.sub_once = hc_on(n); return true; }
    if name == "sub_filter_last_modified" { L.sub_lm = hc_on(n); return true; }
    if name == "sub_filter_types" {
        L.sub_types_set = true;
        return bf_types_list(n, bf_blk_sub_types, L.sub_types_start, L.sub_types_n);
    }
    return hc_unsupported(n);
}
