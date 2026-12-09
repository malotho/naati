// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration side of the small optional modules: flv, random_index, secure_link (request side:
// http/hextra.goose).
import std;
import core.sys;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_mods;
import conf.inet;
import conf.http_map;
import http.hsys;

var sl_blk_secret: i64 = -1;
var sl_blk_var: i64 = -1;

fn ex_reset() {
    rip_blk = -1;
    sl_blk_secret = -1;
    sl_blk_var = -1;
}

fn ex_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    if name == "flv" { L.handler = HH_FLV; return true; }
    if name == "stub_status" { L.handler = HH_STUB_STATUS; return true; }
    if name == "mp4" { L.handler = HH_MP4; return true; }
    if name == "mp4_buffer_size" || name == "mp4_max_buffer_size" || name == "mp4_start_key_frame" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        if name == "mp4_start_key_frame" { L.mp4_skf = hc_on(n); return true; }
        let v = ngx_parse_size(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid value"); }
        if name == "mp4_buffer_size" { L.mp4_buf = v; } else { L.mp4_max = v; }
        return true;
    }
    if name == "random_index" { L.ri_on = hc_on(n); return true; }
    let mixed = "\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\"";
    if name == "secure_link_secret" {
        if sl_blk_var == nodes[n].parent { return hc_fail_end(nodes[n].parent, mixed); }
        sl_blk_secret = nodes[n].parent;
        // a block with a secret does not inherit secure_link / secure_link_md5
        L.sl_secret = hs_add(node_arg(n, 1));
        L.sl_has = false;
        L.sl_md5_has = false;
        return true;
    }
    // secure_link expression; secure_link_md5 expression;
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    if sl_blk_secret == nodes[n].parent { return hc_fail_end(nodes[n].parent, mixed); }
    sl_blk_var = nodes[n].parent;
    L.sl_secret = HStr {};      // a secret is inherited only by blocks without secure_link / secure_link_md5
    var m: u8[>..] = [];
    if name == "secure_link" {
        if !hc_compile_cv(node_arg(n, 1), L.sl_var, m) { return hc_fail(n, m); }
        L.sl_has = true;
    } else {
        if !hc_compile_cv(node_arg(n, 1), L.sl_md5, m) { return hc_fail(n, m); }
        L.sl_md5_has = true;
    }
    return true;
}

// ---------------------------------------------------------------- realip
var rip_blk: i64 = -1;

fn rip_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    let v = node_arg(n, 1);
    if name == "real_ip_recursive" { L.rip_rec = hc_on(n); return true; }
    if name == "real_ip_header" {
        if v == "X-Real-IP" { L.rip_type = 1; }
        else if v == "X-Forwarded-For" { L.rip_type = 2; }
        else if v == "proxy_protocol" { L.rip_type = 3; }
        else {
            var low: u8[>..] = [];
            for ch in v {
                var c = if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch };
                if c == '-' { c = '_'; }
                low.push(c);
            }
            L.rip_type = 4;
            L.rip_hdr = hs_add(low);
        }
        return true;
    }
    // set_real_ip_from address | CIDR | unix:
    if rip_blk != nodes[n].parent { rip_blk = nodes[n].parent; L.rip_start = geo_px.len; L.rip_n = 0; }
    var c = Cidr {};
    if v == "unix:" { c.fam = 1; }
    else {
        let rc = in_ptocidr(v, c);
        if rc == 1 { hc_warn(n, str("low address bits of ", v, " are meaningless")); }
        if rc == -1 {
            var raw: u8[>..] = [];
            let cnt = uio_resolve_all(v, raw) as i64;
            if cnt <= 0 || raw.len < cnt * 24 { return hc_fail(n, str("host not found in set_real_ip_from \"", v, "\"")); }
            for k in cnt {
                var ga = GAddr {};
                if !in_addr_unpack(raw[k * 24..(k + 1) * 24], ga) { continue; }
                if ga.fam == 4 {
                    geo_px.push(Cidr { fam: 4, addr: ga.v4, mask: 0xffffffff });
                    L.rip_n++;
                } else if ga.fam == 6 {
                    var c6 = Cidr { fam: 6, a6: ga.v6 };
                    for b in 16 { c6.m6[b] = 0xff; }
                    geo_px.push(c6);
                    L.rip_n++;
                }
            }
            return true;
        }
    }
    geo_px.push(c);
    L.rip_n++;
    return true;
}

// ---------------------------------------------------------------- userid
let UID_MAX_EXPIRES: i64 = 2145916555;
var uid_reset_var: i64 = -1;      // $uid_reset in hc_uvars
var uid_flags_blk: i64 = -1;

fn uid_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    let v = node_arg(n, 1);
    if name == "userid" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        if lower_eq(v, "on") { L.uid_enable = 3; } else if lower_eq(v, "v1") { L.uid_enable = 2; }
        else if lower_eq(v, "log") { L.uid_enable = 1; } else if lower_eq(v, "off") { L.uid_enable = 0; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    if name == "userid_service" { L.uid_service = ngx_atoi(v); return true; }
    if name == "userid_name" { L.uid_name = hs_add(v); return true; }
    if name == "userid_domain" { L.uid_domain = if v == "none" { HStr {} } else { hs_add(str("; domain=", v)) }; return true; }
    if name == "userid_path" { L.uid_path = hs_add(str("; path=", v)); return true; }
    if name == "userid_p3p" { L.uid_p3p = if v == "none" { HStr {} } else { hs_add(v) }; return true; }
    if name == "userid_expires" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        if v == "max" { L.uid_expires = UID_MAX_EXPIRES; return true; }
        if v == "off" { L.uid_expires = 0; return true; }
        L.uid_expires = ngx_parse_time(v, true);
        if L.uid_expires == -1 { return hc_dir_fail(n, "invalid value"); }
        return true;
    }
    if name == "userid_mark" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        if v == "off" { L.uid_mark = 0; return true; }
        let ok = v.len == 1 && ((v[0] >= '0' && v[0] <= '9') || (v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z') || v[0] == '=');
        if !ok { return hc_dir_fail(n, "value must be \"off\" or a single letter, digit or \"=\""); }
        L.uid_mark = v[0];
        return true;
    }
    // userid_flags off | flag ...: 1 off, 2 secure, 4 httponly, 8 samesite=strict, 16 samesite=lax, 32 samesite=none
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    L.uid_flags = 0;
    for i in 1..node_nargs(n) + 1 {
        let f = node_arg(n, i);
        var bit = 0;
        if lower_eq(f, "off") { bit = 1; } else if lower_eq(f, "secure") { bit = 2; } else if lower_eq(f, "httponly") { bit = 4; }
        else if lower_eq(f, "samesite=strict") { bit = 8; } else if lower_eq(f, "samesite=lax") { bit = 16; }
        else if lower_eq(f, "samesite=none") { bit = 32; }
        else { hc_warn(n, str("invalid value \"", f, "\"")); continue; }
        if (L.uid_flags & bit) != 0 { hc_warn(n, str("duplicate value \"", f, "\"")); }
        L.uid_flags |= bit;
    }
    return true;
}

// ---------------------------------------------------------------- dav
fn dav_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    if name == "create_full_put_path" { L.dav_full_path = hc_on(n); return true; }
    if name == "min_delete_depth" { L.dav_min_depth = ngx_atoi(node_arg(n, 1)); return true; }
    if name == "dav_methods" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        L.dav_methods = 0;
        for i in 1..node_nargs(n) + 1 {
            let v = node_arg(n, i);
            var bit = 0;
            if lower_eq(v, "off") { bit = 0; }
            else if lower_eq(v, "put") { bit = 0x0010; } else if lower_eq(v, "delete") { bit = 0x0020; }
            else if lower_eq(v, "mkcol") { bit = 0x0040; } else if lower_eq(v, "copy") { bit = 0x0080; }
            else if lower_eq(v, "move") { bit = 0x0100; }
            else { hc_warn(n, str("invalid value \"", v, "\"")); continue; }
            if bit != 0 && (L.dav_methods & bit) != 0 { hc_warn(n, str("duplicate value \"", v, "\"")); }
            L.dav_methods |= bit;
        }
        return true;
    }
    // dav_access user:rw group:r all:r (ngx_conf_set_access_slot)
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    let a = hc_conf_access(n);
    if a < 0 { return false; }
    L.dav_access = a;
    return true;
}
