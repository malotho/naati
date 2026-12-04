// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration of the HTTP cache: <module>_cache_path (ngx_http_file_cache_set_slot) with its keys zone, and the
// per-location settings of ngx_http_upstream_conf_t (<module>_cache, _cache_key, _cache_valid, ...) as a CcLoc
// inside the module's UpLoc, so proxy, fastcgi and the codecs that follow share one implementation. The request
// side is upstream/ucache.goose.
import std;
import core.sys;
import http.hsys;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_limit;
import conf.http_upstream;

let LZ_CACHE_PROXY = 13;     // keys zones (lz_zones kinds): a zone belongs to the module whose *_cache_path made it
let LZ_CACHE_FCGI = 14;
let LZ_CACHE_UWSGI = 15;
let LZ_CACHE_SCGI = 16;

let CC_MAX_OFF: i64 = 9223372036854775807;

// A cache (ngx_http_file_cache_t with its ngx_path_t).
struct CcPath {
    path: HStr = HStr {},               // full name, no trailing slash
    l0: i64 = 0, l1: i64 = 0, l2: i64 = 0, nlev: i64 = 0,   // levels
    zone: i64 = -1, kind: i64 = 0,      // the keys zone (lz_zones), its kind
    inactive: i64 = 600, max_size: i64 = CC_MAX_OFF, min_free: i64 = 0, use_temp: bool = true,
    loader_files: i64 = 100, loader_sleep: i64 = 50, loader_threshold: i64 = 200,
    manager_files: i64 = 100, manager_sleep: i64 = 50, manager_threshold: i64 = 200,
    node: i64 = -1,
}
var cc_paths: CcPath[>..<] = [];

// <module>_cache_valid entries: status 0 is "any".
struct CcValid { status: i64 = 0, valid: i64 = 0 }
var cc_valids: CcValid[>..<] = [];

// "seen in this block" for the directives that are duplicates or start a new list per level
var cc_seen_node: i64 = -1;
// one bit per module kind (a proxy_cache_key and a fastcgi_cache_key in one block are not duplicates)
var cc_seen_cache: i64 = 0;
var cc_seen_key: i64 = 0;
var cc_seen_valid: i64 = 0;
var cc_seen_bypass: i64 = 0;
var cc_seen_nocache: i64 = 0;

fn cc_reset() {
    cc_paths.clear();
    cc_valids.clear();
    cc_seen_node = -1;
}

fn cc_seen_for(n: i64) {
    let p = nodes[n].parent;
    if p != cc_seen_node {
        cc_seen_node = p;
        cc_seen_cache = 0; cc_seen_key = 0; cc_seen_valid = 0; cc_seen_bypass = 0; cc_seen_nocache = 0;
    }
}

fn cc_parse_levels(v: const u8[:], P: CcPath&) -> bool {
    var lv: i64[>..<] = [];
    var p = 0;
    var total: i64 = 0;
    while lv.len < 3 && p < v.len {
        if v[p] > '0' && v[p] < '3' {
            let d: i64 = v[p] - '0';
            lv.push(d);
            total += d + 1;
            p++;
            if p == v.len { break; }
            if v[p] == ':' && lv.len < 3 && p + 1 < v.len { p++; continue; }
            return false;
        }
        return false;
    }
    if p != v.len || lv.len == 0 || total >= 13 { return false; }
    P.nlev = lv.len;
    P.l0 = lv[0];
    P.l1 = if lv.len > 1 { lv[1] } else { 0 };
    P.l2 = if lv.len > 2 { lv[2] } else { 0 };
    return true;
}

// <module>_cache_path path [levels=] [use_temp_path=] keys_zone=name:size [inactive=] [max_size=] [min_free=]
// [manager_*=] [loader_*=]
fn cc_path(n: i64, kind: i64) -> bool {
    var P = CcPath {};
    P.kind = kind;
    P.node = n;
    var pth = node_arg(n, 1);
    if pth.len > 0 && pth[pth.len - 1] == '/' { pth = pth[..pth.len - 1]; }
    P.path = hc_full_name(pth);
    if hs(P.path).len > 450 { return hc_fail(n, str("cache path \"", hs(P.path), "\" is too long")); }
    var zname: u8[>..<] = [];
    var size: i64 = 0;
    for i in 2..node_nargs(n) + 1 {
        let a = node_arg(n, i);
        if hc_has_prefix(a, "levels=") {
            if !cc_parse_levels(a[7..], P) { return hc_fail(n, str("invalid \"levels\" \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "use_temp_path=") {
            let v = a[14..];
            if v == "on" { P.use_temp = true; } else if v == "off" { P.use_temp = false; }
            else { return hc_fail(n, str("invalid use_temp_path value \"", a, "\", it must be \"on\" or \"off\"")); }
            continue;
        }
        if hc_has_prefix(a, "keys_zone=") {
            var c = -1;
            for ch, k in a[10..] { if ch == ':' { c = k; break; } }
            if c < 0 { return hc_fail(n, str("invalid keys zone size \"", a, "\"")); }
            zname.clear();
            zname.append(a[10..10 + c]);
            size = ngx_parse_size(a[11 + c..]);
            if size == -1 { return hc_fail(n, str("invalid keys zone size \"", a, "\"")); }
            if size < 8192 { return hc_fail(n, str("keys zone \"", a, "\" is too small")); }
            continue;
        }
        if hc_has_prefix(a, "inactive=") {
            P.inactive = ngx_parse_time(a[9..], true);
            if P.inactive == -1 { return hc_fail(n, str("invalid inactive value \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "max_size=") {
            P.max_size = ngx_parse_offset(a[9..]);
            if P.max_size < 0 { return hc_fail(n, str("invalid max_size value \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "min_free=") {
            P.min_free = ngx_parse_offset(a[9..]);
            if P.min_free < 0 { return hc_fail(n, str("invalid min_free value \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "loader_files=") {
            P.loader_files = ngx_atoi(a[13..]);
            if P.loader_files == -1 { return hc_fail(n, str("invalid loader_files value \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "loader_sleep=") {
            P.loader_sleep = ngx_parse_time(a[13..], false);
            if P.loader_sleep == -1 { return hc_fail(n, str("invalid loader_sleep value \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "loader_threshold=") {
            P.loader_threshold = ngx_parse_time(a[17..], false);
            if P.loader_threshold == -1 { return hc_fail(n, str("invalid loader_threshold value \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "manager_files=") {
            P.manager_files = ngx_atoi(a[14..]);
            if P.manager_files == -1 { return hc_fail(n, str("invalid manager_files value \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "manager_sleep=") {
            P.manager_sleep = ngx_parse_time(a[14..], false);
            if P.manager_sleep == -1 { return hc_fail(n, str("invalid manager_sleep value \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "manager_threshold=") {
            P.manager_threshold = ngx_parse_time(a[18..], false);
            if P.manager_threshold == -1 { return hc_fail(n, str("invalid manager_threshold value \"", a, "\"")); }
            continue;
        }
        return hc_fail(n, str("invalid parameter \"", a, "\""));
    }
    if zname.len == 0 || size == 0 { return hc_fail(n, str("\"", node_name(n), "\" must have \"keys_zone\" parameter")); }
    // ngx_add_path: one path name, one cache
    for &o in cc_paths {
        if hs(o.path) == hs(P.path) {
            let f = nodes[o.node];
            return hc_fail(n, str("the same path name \"", hs(P.path), "\" used in ", conf_files[f.file][..], ":", f.line, " and"));
        }
    }
    let zi = lz_add(n, zname, size, kind);
    if zi < 0 { return false; }
    for &o in cc_paths { if o.zone == zi { return hc_fail(n, str("duplicate zone \"", zname, "\"")); } }
    P.zone = zi;
    cc_paths.push(P);
    return true;
}

fn cc_kind_of(prefix: const u8[:]) -> i64 {
    if prefix == "fastcgi" { return LZ_CACHE_FCGI; }
    if prefix == "uwsgi" { return LZ_CACHE_UWSGI; }
    if prefix == "scgi" { return LZ_CACHE_SCGI; }
    return LZ_CACHE_PROXY;
}

// One of the cache directives of an upstream module for its UpLoc; suffix without the module prefix. false when the
// directive is not a cache directive (ok unchanged), true with ok false when it failed.
fn cc_apply(n: i64, prefix: const u8[:], suffix: const u8[:], U: UpLoc&, ok: bool&) -> bool {
    ok = true;
    if !(hc_has_prefix(suffix, "cache") || suffix == "no_cache") { return false; }
    cc_seen_for(n);
    var C .= U.cc;
    let kind = cc_kind_of(prefix);
    let kb: i64 = (1 as i64) << (kind - LZ_CACHE_PROXY);
    let v = node_arg(n, 1);
    if suffix == "cache_path" { ok = cc_path(n, kind); return true; }
    if suffix == "cache" {
        if (cc_seen_cache & kb) != 0 { ok = hc_dir_fail(n, "is duplicate"); return true; }
        cc_seen_cache |= kb;
        if v == "off" { C.on = 0; return true; }
        var cv = CVal {};
        var m: u8[>..] = [];
        if !hc_compile_cv(v, cv, m) { ok = hc_fail(n, m); return true; }
        var vars = false;
        for ch in v { if ch == '$' { vars = true; } }
        if vars { C.on = 2; C.cv = cv; C.zone = -1; U.store = 0; return true; }
        let zi = lz_add(n, v, 0, kind);
        if zi < 0 { ok = false; return true; }
        C.on = 1;
        C.zone = zi;
        C.node = n;
        U.store = 0;
        return true;
    }
    if suffix == "cache_key" {
        if (cc_seen_key & kb) != 0 { ok = hc_dir_fail(n, "is duplicate"); return true; }
        cc_seen_key |= kb;
        var m: u8[>..] = [];
        if !hc_compile_cv(v, C.key, m) { ok = hc_fail(n, m); return true; }
        C.has_key = true;
        return true;
    }
    if suffix == "cache_valid" {
        let last = node_nargs(n);
        let valid = ngx_parse_time(node_arg(n, last), true);
        if valid == -1 { ok = hc_fail(n, str("invalid time value \"", node_arg(n, last), "\"")); return true; }
        if (cc_seen_valid & kb) == 0 {
            cc_seen_valid |= kb;
            C.valid_start = cc_valids.len;
            C.valid_n = 0;
        } else if C.valid_start + C.valid_n != cc_valids.len {
            let s = cc_valids.len;
            for i in C.valid_n { cc_valids.push(cc_valids[C.valid_start + i]); }
            C.valid_start = s;
        }
        if last == 1 {
            cc_valids.push(CcValid { status: 200, valid: valid });
            cc_valids.push(CcValid { status: 301, valid: valid });
            cc_valids.push(CcValid { status: 302, valid: valid });
            C.valid_n += 3;
            return true;
        }
        for i in 1..last {
            let a = node_arg(n, i);
            var st: i64 = 0;
            if !(a == "any") {
                st = ngx_atoi(a);
                if st < 100 || st > 599 { ok = hc_fail(n, str("invalid status \"", a, "\"")); return true; }
            }
            cc_valids.push(CcValid { status: st, valid: valid });
            C.valid_n++;
        }
        return true;
    }
    if suffix == "cache_bypass" || suffix == "no_cache" {
        let byp = suffix == "cache_bypass";
        let seen = ((if byp { cc_seen_bypass } else { cc_seen_nocache }) & kb) != 0;
        var start = if byp { C.bypass_start } else { C.nocache_start };
        var cnt = if byp { C.bypass_n } else { C.nocache_n };
        if !seen { start = hc_items.len; cnt = 0; }
        else if start + cnt != hc_items.len {
            let s = hc_items.len;
            for i in cnt { hc_items.push(hc_items[start + i]); }
            start = s;
        }
        for i in 1..node_nargs(n) + 1 {
            var cv = CVal {};
            var m: u8[>..] = [];
            if !hc_compile_cv(node_arg(n, i), cv, m) { ok = hc_fail(n, m); return true; }
            hc_items.push(CvItem { cv: cv, flag: false });
            cnt++;
        }
        if byp { cc_seen_bypass |= kb; C.bypass_start = start; C.bypass_n = cnt; }
        else { cc_seen_nocache |= kb; C.nocache_start = start; C.nocache_n = cnt; }
        return true;
    }
    if suffix == "cache_min_uses" {
        let k = ngx_atoi(v);
        if k == -1 { ok = hc_fail(n, "invalid number"); return true; }
        C.min_uses = k;
        return true;
    }
    if suffix == "cache_max_range_offset" {
        let k = ngx_parse_offset(v);
        if k == -1 { ok = hc_fail(n, "invalid value"); return true; }
        C.max_range = k;
        return true;
    }
    if suffix == "cache_use_stale" {
        var m: i64 = 0;
        for i in 1..node_nargs(n) + 1 {
            let a = node_arg(n, i);
            var bit: i64 = 0;
            if a == "error" { bit = FT_ERROR; } else if a == "timeout" { bit = FT_TIMEOUT; }
            else if a == "invalid_header" { bit = FT_INVALID_HEADER; } else if a == "updating" { bit = FT_UPDATING; }
            else if a == "http_500" { bit = FT_HTTP_500; } else if a == "http_502" { bit = FT_HTTP_502; }
            else if a == "http_503" { bit = FT_HTTP_503; } else if a == "http_504" { bit = FT_HTTP_504; }
            else if a == "http_403" { bit = FT_HTTP_403; } else if a == "http_404" { bit = FT_HTTP_404; }
            else if a == "http_429" { bit = FT_HTTP_429; } else if a == "off" { bit = FT_OFF; }
            else { ok = hc_fail(n, str("invalid value \"", a, "\"")); return true; }
            if (m & bit) != 0 { ok = hc_fail(n, str("duplicate value \"", a, "\"")); return true; }
            m |= bit;
        }
        if (m & FT_OFF) != 0 { m = 0; }
        C.use_stale = m;
        return true;
    }
    if suffix == "cache_methods" {
        var m: i64 = 0;
        for i in 1..node_nargs(n) + 1 {
            let a = node_arg(n, i);
            var bit: i64 = 0;
            if a == "GET" { bit = 2; } else if a == "HEAD" { bit = 4; } else if a == "POST" { bit = 8; }
            else { ok = hc_fail(n, str("invalid value \"", a, "\"")); return true; }
            if (m & bit) != 0 { ok = hc_fail(n, str("duplicate value \"", a, "\"")); return true; }
            m |= bit;
        }
        C.methods = m | 6;
        return true;
    }
    if suffix == "cache_lock" { C.lock = hc_on(n); return true; }
    if suffix == "cache_revalidate" { C.revalidate = hc_on(n); return true; }
    if suffix == "cache_convert_head" { C.convert_head = hc_on(n); return true; }
    if suffix == "cache_background_update" { C.bg_update = hc_on(n); return true; }
    if suffix == "cache_lock_timeout" || suffix == "cache_lock_age" {
        let t = ngx_parse_time(v, false);
        if t == -1 { ok = hc_fail(n, "invalid value"); return true; }
        if suffix == "cache_lock_age" { C.lock_age = t; } else { C.lock_timeout = t; }
        return true;
    }
    ok = hc_unsupported(n);
    return true;
}

// After the http block (the merge step of the modules): a named cache must be a declared keys zone of the module.
fn cc_finish_loc(U: UpLoc&, prefix: const u8[:]) -> bool {
    var C .= U.cc;
    if C.on != 1 { C.path = -1; return true; }
    let z .= lz_zones[C.zone];
    for &p, pi in cc_paths { if p.zone == C.zone { C.path = pi; return true; } }
    hc_err.clear();
    let f = nodes[hc_http_node];
    format(hc_err, "\"", prefix, "_cache\" zone \"", hs(z.name), "\" is unknown in ", conf_files[f.file][..], ":", f.end_line);
    return false;
}

fn cc_finish() -> bool {
    for &L in hc_locs {
        if !cc_finish_loc(L.px.u, "proxy") { return false; }
        if !cc_finish_loc(L.fc.u, "fastcgi") { return false; }
        if !cc_finish_loc(L.uw.u, "uwsgi") { return false; }
        if !cc_finish_loc(L.sc.u, "scgi") { return false; }
    }
    return true;
}

// The cache of a module named by a run-time value (proxy_cache $var), or -1.
fn cc_find(kind: i64, name: const u8[:]) -> i64 {
    for &p, pi in cc_paths {
        if p.kind == kind && hs(lz_zones[p.zone].name) == name { return pi; }
    }
    return -1;
}
