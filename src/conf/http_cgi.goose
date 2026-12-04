// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// uwsgi_* and scgi_* (ngx_http_uwsgi_module, ngx_http_scgi_module) location configuration: one CgLoc template for
// both CGI-style codecs (http/huwsgi.goose, http/hscgi.goose). The shared upstream directives go through the
// UP_DIRS table (up_apply_common); the pass target, the params (a level with <prefix>_param replaces the
// inherited list), uwsgi_modifier1/2, uwsgi_string and uwsgi_ssl_* are here.
import std;
import core.sys;
import http.hsys;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_upstream;
import conf.http_cache;
import tls.tconf;

// ngx_http_uwsgi_loc_conf_t / ngx_http_scgi_loc_conf_t. ub/cv/vars/set/ssl: the pass target (not inherited by
// nested locations); host_cv: the default HTTP_HOST param ($host$is_request_port$request_port).
struct CgLoc {
    u: UpLoc = UpLoc {},
    ub: i64 = -1, unix: bool = false, vars: bool = false, cv: CVal = CVal {}, set: bool = false, ssl: bool = false,
    params_start: i64 = 0, params_n: i64 = 0, host_cv: CVal = CVal {},
    modifier1: i64 = 0, modifier2: i64 = 0, ustring: HStr = HStr {},
    tu: i64 = -1,                                     // uwsgi_ssl_* (tls/tconf.goose tu_confs), -1 all defaults
}

// <prefix>_param key value [if_not_empty]; hdr_only: an HTTP_* key with an empty value only hides the header
struct CgParam { key: HStr = HStr {}, val: CVal = CVal {}, skip_empty: bool = false, hdr_only: bool = false }
var cg_params: CgParam[>..<] = [];

struct CgSeen { node: i64 = -1, pass: bool = false, param: bool = false, tu: bool = false }
var cg_seen_uw = CgSeen {};
var cg_seen_sc = CgSeen {};

fn cg_reset() { cg_params.clear(); cg_seen_uw = CgSeen {}; cg_seen_sc = CgSeen {}; }
fn cg_seen(uw: bool) -> CgSeen& { if uw { return cg_seen_uw; } return cg_seen_sc; }
fn cg_loc(L: HLoc&, uw: bool) -> CgLoc& { if uw { return L.uw; } return L.sc; }

// One uwsgi_* (uw true) or scgi_* directive of location li.
fn cg_apply(n: i64, level: i64, li: i64, uw: bool) -> bool {
    let name = node_name(n);
    let suffix = name[if uw { 6 } else { 5 }..];
    var S .= cg_seen(uw);
    if S.node != nodes[n].parent { S = CgSeen {}; S.node = nodes[n].parent; }
    var L .= hc_locs[li];
    var G .= cg_loc(L, uw);
    if suffix == "pass" {
        if S.pass { return hc_dir_fail(n, "is duplicate"); }
        S.pass = true;
        let url = node_arg(n, 1);
        L.handler = if uw { HH_UWSGI } else { HH_SCGI };
        G.set = true;
        var m: u8[>..] = [];
        if !hc_compile_cv("$host$is_request_port$request_port", G.host_cv, m) { return hc_fail(n, m); }
        var hasvar = false;
        for ch in url { if ch == '$' { hasvar = true; } }
        if hasvar {
            if !hc_compile_cv(url, G.cv, m) { return hc_fail(n, m); }
            G.vars = true;
            G.ub = -1;
            G.ssl = uw;      // (uwcf->ssl: the context exists for a suwsgi:// value)
            return true;
        }
        G.vars = false;
        G.ssl = false;
        var add = 0;
        if uw {
            if url.len >= 8 && up_ieq(url[..8], "uwsgi://") { add = 8; }
            else if url.len >= 9 && up_ieq(url[..9], "suwsgi://") { add = 9; G.ssl = true; }
        }
        var u = UpUrl {};
        if !up_parse_url(url[add..], false, u) { return hc_fail(n, str(u.err, " in upstream \"", url[add..], "\"")); }
        let ub = up_add(n, u, false);
        if ub < 0 { return false; }
        G.ub = ub;
        G.unix = u.unix;
        let lname = hs(L.name);
        if lname.len > 0 && lname[lname.len - 1] == '/' { L.px.auto_redirect = true; }
        return true;
    }
    if suffix == "param" {
        if !S.param { S.param = true; G.params_start = cg_params.len; G.params_n = 0; }
        return cg_param_add(n, G.params_start, G.params_n);
    }
    if uw && (suffix == "modifier1" || suffix == "modifier2") {
        let v = ngx_atoi(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid number"); }
        if v > 255 { return hc_fail(n, "value must be between 0 and 255"); }
        if suffix == "modifier1" { G.modifier1 = v; } else { G.modifier2 = v; }
        return true;
    }
    if uw && suffix == "string" { G.ustring = hs_add(node_arg(n, 1)); return true; }
    if uw && tu_is_directive(suffix) {
        if !S.tu { S.tu = true; G.tu = tu_own(G.tu); }
        return tu_apply(n, G.tu, suffix);
    }
    var ok = true;
    if cc_apply(n, if uw { "uwsgi" } else { "scgi" }, suffix, G.u, ok) { return ok; }
    if up_apply_common(n, suffix, G.u, ok) { return ok; }
    return hc_unsupported(n);
}

// The client SSL contexts of the locations that uwsgi_pass to suwsgi:// or to a URL with variables
// (ngx_http_uwsgi_set_ssl). false with hc_err set.
fn cg_ssl_finish() -> bool {
    var dflt: i64 = -1;
    for li in hc_locs.len {
        let L = hc_locs[li];
        if !L.uw.set || !L.uw.ssl { continue; }
        var ti = L.uw.tu;
        if ti < 0 {
            if dflt < 0 { dflt = tu_own(-1); }
            ti = dflt;
            hc_locs[li].uw.tu = ti;
        }
        if !tu_build(ti, "uwsgi") { return false; }
    }
    return true;
}

// One <prefix>_param line (fastcgi, uwsgi, scgi: ngx_http_upstream_param_set_slot) appended to the level's list
// [start, start + cnt), copied to the end first when it is not there (inherited, or interleaved with another list).
fn cg_param_add(n: i64, start: i64&, cnt: i64&) -> bool {
    if start + cnt != cg_params.len {
        let s = cg_params.len;
        for i in cnt { cg_params.push(cg_params[start + i]); }
        start = s;
    }
    let key = node_arg(n, 1);
    var p = CgParam { key: hs_add(key) };
    var m: u8[>..] = [];
    if !hc_compile_cv(node_arg(n, 2), p.val, m) { return hc_fail(n, m); }
    if node_nargs(n) == 3 {
        if !(node_arg(n, 3) == "if_not_empty") { return hc_fail(n, str("invalid parameter \"", node_arg(n, 3), "\"")); }
        p.skip_empty = true;
    }
    p.hdr_only = key.len > 5 && key[..5] == "HTTP_" && node_arg(n, 2).len == 0;
    cg_params.push(p);
    cnt++;
    return true;
}
