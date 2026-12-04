// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration side of ngx_http_charset_filter_module: charset, source_charset, override_charset,
// charset_types, charset_map. Request side: http/hcharset.goose.
import std;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_mods;

// A recoding table: 256 entries of 5 bytes (length, then up to 4 bytes) in cs_bytes at tab.
struct CsMap { src: i64, dst: i64, tab: i64, expand: bool }
var cs_names: HStr[>..<] = [];
var cs_maps: CsMap[>..<] = [];
var cs_bytes: u8[>..<] = [];
var cs_types: HStr[>..<] = [];
var cs_types_blk: i64 = -1;

fn cs_reset() {
    cs_names_raw.clear(); cs_names.clear(); cs_maps.clear(); cs_bytes.clear(); cs_types.clear();
    cs_types_blk = -1;
}

// ngx_http_add_charset: names are case-insensitive.
fn cs_name(name: const u8[:]) -> i64 {
    for &s, i in cs_names { if s.len == name.len && lower_eq(name, hs(s)) { return i; } }
    var low: u8[>..] = [];
    for c in name { low.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
    // kept as written; compared lowercased
    cs_names.push(hs_add(low));
    cs_names_raw.push(hs_add(name));
    return cs_names.len - 1;
}
var cs_names_raw: HStr[>..<] = [];

fn cs_find_map(src: i64, dst: i64) -> i64 {
    for &m, i in cs_maps { if m.src == src && m.dst == dst { return i; } }
    return -1;
}

fn cs_hex(s: const u8[:]) -> i64 {
    if s.len == 0 || s.len > 8 { return -1; }
    var v: i64 = 0;
    for ch in s {
        if ch >= '0' && ch <= '9' { v = v * 16 + (ch - '0'); continue; }
        let c = ch | 0x20;
        if c >= 'a' && c <= 'f' { v = v * 16 + (c - 'a') + 10; continue; }
        return -1;
    }
    return v;
}

fn cs_new_table() -> i64 {
    let tab = cs_bytes.len;
    for i in 256 {
        cs_bytes.push(1);
        cs_bytes.push(if i < 128 { i as u8 } else { '?' });
        cs_bytes.push(0); cs_bytes.push(0); cs_bytes.push(0);
    }
    return tab;
}

// charset_map source destination { hex hex; ... }
fn cs_map_block(n: i64) -> bool {
    let a = node_arg(n, 1);
    let b = node_arg(n, 2);
    let src = cs_name(a);
    let dst = cs_name(b);
    if src == dst { return hc_fail(n, str("\"charset_map\" between the same charsets \"", a, "\" and \"", b, "\"")); }
    if lower_eq(a, "utf-8") { return hc_fail(n, "\"charset_map\" with \"utf-8\" charset should be given in the second column"); }
    if cs_find_map(src, dst) >= 0 || cs_find_map(dst, src) >= 0 {
        return hc_fail(n, str("duplicate \"charset_map\" between \"", a, "\" and \"", b, "\""));
    }
    let utf8 = lower_eq(b, "utf-8");
    let fwd = cs_new_table();
    let back = if utf8 { -1 } else { cs_new_table() };
    var i = n + 1;
    while i < nodes.len && nodes[i].parent >= n {
        let st = i;
        i++;
        if nodes[st].parent != n { continue; }
        if nodes[st].args_count != 2 { return hc_fail(st, "invalid parameters number"); }
        let w0 = node_name(st);
        let w1 = node_arg(st, 1);
        let s = cs_hex(w0);
        if s < 0 || s > 255 { return hc_fail(st, str("invalid value \"", w0, "\"")); }
        if utf8 {
            if w1.len == 0 || w1.len % 2 != 0 || w1.len > 6 { return hc_fail(st, str("invalid value \"", w1, "\"")); }
            let e = fwd + s * 5;
            cs_bytes[e] = (w1.len / 2) as u8;
            for k in w1.len / 2 {
                let d = cs_hex(w1[2 * k..2 * k + 2]);
                if d < 0 { return hc_fail(st, str("invalid value \"", w1, "\"")); }
                cs_bytes[e + 1 + k] = d as u8;
            }
        } else {
            let d = cs_hex(w1);
            if d < 0 || d > 255 { return hc_fail(st, str("invalid value \"", w1, "\"")); }
            cs_bytes[fwd + s * 5 + 1] = d as u8;
            cs_bytes[back + d * 5 + 1] = s as u8;
        }
    }
    cs_maps.push(CsMap { src: src, dst: dst, tab: fwd, expand: utf8 });
    if !utf8 { cs_maps.push(CsMap { src: dst, dst: src, tab: back, expand: false }); }
    return true;
}

fn cs_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    if name == "charset_map" { return cs_map_block(n); }
    if name == "override_charset" { L.cs_override = hc_on(n); return true; }
    if name == "charset_types" {
        if cs_types_blk != nodes[n].parent { cs_types_blk = nodes[n].parent; L.cs_types_start = cs_types.len; L.cs_types_n = 0; }
        for i in 1..node_nargs(n) + 1 { cs_types.push(hs_add(node_arg(n, i))); L.cs_types_n++; }
        return true;
    }
    // charset / source_charset
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    let v = node_arg(n, 1);
    if v.len > 0 && v[0] == '$' {
        if name != "charset" { return hc_unsupported(n); }
        var m: u8[>..] = [];
        if !hc_compile_cv(v, L.cs_var, m) { return hc_fail(n, m); }
        L.cs_has_var = true;
        L.cs_charset = -1;
        return true;
    }
    var idx = -1;
    if name == "charset" && v == "off" { idx = -1; } else { idx = cs_name(v); }
    if name == "charset" { L.cs_charset = idx; L.cs_has_var = false; } else { L.cs_source = idx; }
    return true;
}

// ngx_http_charset_postconfiguration: every (source_charset, charset) pair in use needs a map.
fn cs_finish() -> bool {
    for &L in hc_locs {
        if L.cs_charset < 0 || L.cs_source < 0 || L.cs_charset == L.cs_source { continue; }
        if cs_find_map(L.cs_source, L.cs_charset) < 0 {
            hc_err.clear();
            format(hc_err, "no \"charset_map\" between the charsets \"", hs(cs_names_raw[L.cs_source]), "\" and \"",
                   hs(cs_names_raw[L.cs_charset]), "\"");
            return false;
        }
    }
    return true;
}

// ngx_http_get_charset: the index of a charset named in a variable or a response header, -1 unknown.
fn cs_lookup(name: const u8[:]) -> i64 {
    for &s, i in cs_names { if s.len == name.len && lower_eq(name, hs(s)) { return i; } }
    return -1;
}
