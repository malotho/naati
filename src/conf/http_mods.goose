// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The standard HTTP modules beyond core and rewrite: which directive belongs to which module's compiler
// (hc_apply calls hm_apply for them), plus helpers the module compilers share.
import std;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_access;
import conf.http_rewrite;
import conf.http_map;
import conf.http_misc;
import conf.hkeys;
import conf.http_limit;
import conf.http_extra;
import conf.http_charset;
import conf.http_filter;
import conf.http_sub;
import conf.schema;
import conf.http_v2;
import conf.http_v3;
import core.ext_api;
import ext.ext_conf;

let HM_ACCESS = ["allow", "deny", "satisfy", "auth_delay", "auth_basic", "auth_basic_user_file"];

fn hm_in(list: const u8[:][:], name: const u8[:]) -> bool {
    for x in list { if x == name { return true; } }
    return false;
}

let HM_MAP = ["map", "geo", "split_clients", "map_hash_max_size", "map_hash_bucket_size"];
let HM_MISC = ["valid_referers", "referer_hash_max_size", "referer_hash_bucket_size", "empty_gif", "autoindex",
               "autoindex_localtime", "autoindex_exact_size", "autoindex_format"];
let HM_LIMIT = ["limit_conn_zone", "limit_req_zone", "limit_conn", "limit_req", "limit_conn_log_level", "limit_req_log_level",
                "limit_conn_status", "limit_req_status", "limit_conn_dry_run", "limit_req_dry_run"];
let HM_EXTRA = ["stub_status", "flv", "mp4", "mp4_buffer_size", "mp4_max_buffer_size", "mp4_start_key_frame",
                "random_index", "secure_link", "secure_link_md5", "secure_link_secret"];
let HM_USERID = ["userid", "userid_service", "userid_name", "userid_domain", "userid_path", "userid_expires", "userid_p3p",
                 "userid_mark", "userid_flags"];
let HM_CHARSET = ["charset", "source_charset", "override_charset", "charset_types", "charset_map"];
let HM_DAV = ["dav_methods", "create_full_put_path", "min_delete_depth", "dav_access"];
let HM_REALIP = ["set_real_ip_from", "real_ip_header", "real_ip_recursive"];
let HM_BROWSER = ["modern_browser", "ancient_browser", "modern_browser_value", "ancient_browser_value"];

fn hm_is_directive(name: const u8[:]) -> bool {
    return hm_in(HM_ACCESS, name) || hm_in(HM_MAP, name) || hm_in(HM_MISC, name) || hm_in(HM_BROWSER, name) || hm_in(HM_LIMIT, name) || hm_in(HM_EXTRA, name) || hm_in(HM_REALIP, name) || hm_in(HM_USERID, name) || hm_in(HM_CHARSET, name) || hm_in(HM_DAV, name) || bf_is_directive(name) || sr_is_directive(name) || h2_is_directive(name) || h3_is_directive(name);
}

// level: 0 http, 1 server, 2 location, 3 the nameless location of an "if".
fn hm_apply(n: i64, level: i64, li: i64, si: i64) -> bool {
    let name = node_name(n);
    if hm_in(HM_ACCESS, name) { return ac_apply(n, li); }
    if name == "map" { return mp_block(n); }
    if name == "geo" { return geo_block(n); }
    if name == "split_clients" { return sc_block(n); }
    if hm_in(HM_MAP, name) { return true; }
    if hm_in(HM_MISC, name) { return misc_apply(n, li, si); }
    if hm_in(HM_BROWSER, name) { return br_apply(n, li); }
    if hm_in(HM_LIMIT, name) { return lz_apply(n, li); }
    if hm_in(HM_EXTRA, name) { return ex_apply(n, li); }
    if hm_in(HM_REALIP, name) { return rip_apply(n, li); }
    if hm_in(HM_USERID, name) { return uid_apply(n, li); }
    if hm_in(HM_CHARSET, name) { return cs_apply(n, li); }
    if hm_in(HM_DAV, name) { return dav_apply(n, li); }
    if bf_is_directive(name) { return bf_apply(n, li); }
    if sr_is_directive(name) { return sr_apply(n, li); }
    if h2_is_directive(name) { return h2_conf_apply(n, li, si); }
    if h3_is_directive(name) { return h3_conf_apply(n, li, si); }
    var handled = false;
    let eok = ext_http_apply(n, level, li, si, handled);
    if handled { return eok; }
    return hc_unsupported(n);
}

fn hm_reset() {
    hm_seen.clear();
    hk_reset();
    ac_reset();
    mp_reset();
    rf_reset();
    br_reset();
    lz_reset();
    ex_reset();
    cs_reset();
    bf_reset();
    sr_conf_reset();
    h2_conf_reset();
    ext_stub_status_requested = false;
    ext_conf_reset();
    uid_reset_var = -1;
    if module_built("http_userid_filter_module") {
        hm_builtin_var("uid_got", UM_UID_GOT);
        hm_builtin_var("uid_set", UM_UID_SET);
        hm_builtin_var("uid_reset", UM_UID_RESET);
        uid_reset_var = hc_var_op("uid_reset").a;
    }
    if module_built("http_stub_status_module") {
        hm_builtin_var("connections_active", UM_CONN_ACTIVE);
        hm_builtin_var("connections_reading", UM_CONN_READING);
        hm_builtin_var("connections_writing", UM_CONN_WRITING);
        hm_builtin_var("connections_waiting", UM_CONN_WAITING);
    }
    if module_built("http_gzip_filter_module") { hm_builtin_var("gzip_ratio", UM_GZIP_RATIO); }
    if module_built("http_slice_filter_module") { hm_builtin_var("slice_range", UM_SLICE_RANGE); }
    if module_built("http_ssi_filter_module") {
        hm_builtin_var("date_local", UM_SSI_DATE_LOCAL);
        hm_builtin_var("date_gmt", UM_SSI_DATE_GMT);
    }
    if module_built("http_realip_module") {
        hm_builtin_var("realip_remote_addr", UM_REALIP_ADDR);
        hm_builtin_var("realip_remote_port", UM_REALIP_PORT);
    }
    if module_built("http_secure_link_module") {
        hm_builtin_var("secure_link", UM_SECURE_LINK);
        hm_builtin_var("secure_link_expires", UM_SECURE_LINK_EXPIRES);
    }
    // variables the modules define in every configuration (their preconfiguration hooks)
    hm_builtin_var("invalid_referer", UM_INVALID_REFERER);
    hm_builtin_var("msie", UM_MSIE);
    hm_builtin_var("modern_browser", UM_MODERN_BROWSER);
    hm_builtin_var("ancient_browser", UM_ANCIENT_BROWSER);
    if module_built("http_limit_conn_module") { hm_builtin_var("limit_conn_status", UM_LIMIT_CONN_STATUS); }
    if module_built("http_limit_req_module") { hm_builtin_var("limit_req_status", UM_LIMIT_REQ_STATUS); }
}

// Once every block is compiled.
fn hm_finish() -> bool {
    br_finish();
    // zones without a size fail when shared memory is created (ngx_init_cycle): lz_finish in http_init and -t
    if !cs_finish() { return false; }
    if !ext_conf_finish() { return false; }
    return rf_finish();
}

fn hm_builtin_var(name: const u8[:], mod: i64) {
    let op = hc_var_op(name);
    hc_uvars[op.a].declared = true;
    hc_uvars[op.a].mod = mod;
    if mod >= UM_CONN_ACTIVE && mod <= UM_CONN_WAITING { hc_uvars[op.a].nocache = true; }
    if mod == UM_LIMIT_CONN_STATUS || mod == UM_LIMIT_REQ_STATUS || mod == UM_SECURE_LINK_EXPIRES { hc_uvars[op.a].nocache = true; }
    if mod == UM_GZIP_RATIO { hc_uvars[op.a].nocache = true; }
    if mod == UM_SSI_DATE_LOCAL || mod == UM_SSI_DATE_GMT { hc_uvars[op.a].nocache = true; }
    if mod == UM_SLICE_RANGE { hc_uvars[op.a].nocache = true; }
}

// ngx_http_add_variable(name, NGX_HTTP_VAR_CHANGEABLE) for a block that defines "$name" (name0 includes the "$"):
// the variable is computed by module mod, entry midx. ui gets its index in hc_uvars.
fn hm_add_var(n: i64, name0: const u8[:], mod: i64, midx: i64, ui: i64&) -> bool {
    if name0.len == 0 || name0[0] != '$' { return hc_fail(n, str("invalid variable name \"", name0, "\"")); }
    let name = name0[1..];
    if name.len == 0 { return hc_fail(n, "invalid variable name \"$\""); }
    var low: u8[>..] = [];
    for ch in name { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
    let key = hr_key(low);
    if key != 0 && key != V_ARGS && key != V_LIMIT_RATE { return hc_fail(n, str("the duplicate \"", name, "\" variable")); }
    if key != 0 { return hc_unsupported(n); }
    let op = hc_var_op(low);
    ui = op.a;
    hc_uvars[ui].declared = true;
    hc_uvars[ui].mod = mod;
    hc_uvars[ui].midx = midx;
    return true;
}

// "is duplicate" test of the slot handlers: true when the directive was already seen in its block.
struct HmSeen { parent: i64, dir: i32 }
var hm_seen: HmSeen[>..<] = [];
fn hm_dup(n: i64) -> bool {
    let p = nodes[n].parent;
    let d = nodes[n].dir;
    for &x in hm_seen { if x.parent == p && x.dir == d { return true; } }
    hm_seen.push(HmSeen { parent: p, dir: d });
    return false;
}

// A complex value naming a file, relative to the configuration prefix (ccv.conf_prefix): a literal is made
// absolute here; with variables the request side prepends the prefix (ngx_http_script_full_name_code).
fn hm_conf_path(n: i64, v: const u8[:], cv: CVal&, has: bool&) -> bool {
    var m: u8[>..] = [];
    var t = CVal {};
    if !hc_compile_cv(v, t, m) { return hc_fail(n, m); }
    if !cv_has_vars(t) && !(v.len > 0 && v[0] == '/') {
        var full: u8[>..] = [];
        full.append(conf_prefix);
        full.append(v);
        hc_compile_cv(full, t, m);
    }
    cv = t;
    has = true;
    return true;
}
