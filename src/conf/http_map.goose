// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration side of the variable-defining block modules: ngx_http_map_module (map),
// ngx_http_geo_module (geo) and ngx_http_split_clients_module (split_clients). Each block declares a variable
// (UVar.mod / midx) whose value the request side computes (http/hmapvar.goose).
import std;
import conf.parse;
import conf.values;
import conf.inet;
import conf.hkeys;
import conf.http_conf;
import conf.http_compile;
import conf.http_rewrite;
import conf.http_mods;

// ---------------------------------------------------------------- map
struct MpMap { src: CVal = CVal {}, hostnames: bool = false, def: i64 = -1, keys: HkSet = HkSet {}, re_start: i64 = 0, re_n: i64 = 0 }
struct MpRe { re: u64, val: i64 }
var mp_maps: MpMap[>..<] = [];
var mp_vals: CVal[>..<] = [];       // values: complex values (most are one literal)
var mp_res: MpRe[>..<] = [];
var mp_last_val: u8[>..<] = [];     // text of the newest value (a run of equal values shares one entry)
var mp_last_ok: bool = false;

fn mp_value(n: i64, v: const u8[:], vi: i64&) -> bool {
    if mp_last_ok && mp_last_val.len == v.len && mp_last_val[..] == v { vi = mp_vals.len - 1; return true; }
    var cv = CVal {};
    var m: u8[>..] = [];
    if !hc_compile_cv(v, cv, m) { return hc_fail(n, m); }
    mp_vals.push(cv);
    mp_last_val.clear();
    mp_last_val.append(v);
    mp_last_ok = true;
    vi = mp_vals.len - 1;
    return true;
}

// map source $variable { ... }
fn mp_block(n: i64) -> bool {
    let op0 = hc_ops.len;
    var M = MpMap {};
    var m: u8[>..] = [];
    if !hc_compile_cv(node_arg(n, 1), M.src, m) { return hc_fail(n, m); }
    var ui: i64 = 0;
    if !hm_add_var(n, node_arg(n, 2), UM_MAP, mp_maps.len, ui) { return false; }
    M.re_start = mp_res.len;
    mp_last_ok = false;
    var i = n + 1;
    while i < nodes.len && nodes[i].parent >= n {
        let st = i;
        i++;
        if nodes[st].parent != n { continue; }
        let na = nodes[st].args_count;
        let w0 = node_name(st);
        if na == 1 && w0 == "hostnames" { M.hostnames = true; continue; }
        if na == 1 && w0 == "volatile" { hc_uvars[ui].nocache = true; continue; }
        if na != 2 { return hc_fail(st, "invalid number of the map parameters"); }
        var vi: i64 = 0;
        if !mp_value(st, node_arg(st, 1), vi) { return false; }
        if w0 == "default" {
            if M.def >= 0 { return hc_fail(st, "duplicate default map parameter"); }
            M.def = vi;
            continue;
        }
        if w0.len > 0 && w0[0] == '~' {
            var pat = w0[1..];
            var caseless = 0;
            if pat.len > 0 && pat[0] == '*' { pat = pat[1..]; caseless = 1; }
            var h: u64 = 0;
            var ncap: i64 = 0;
            if !hc_regex(st, pat, caseless, h, ncap) { return false; }
            mp_res.push(MpRe { re: h, val: vi });
            continue;
        }
        let key = if w0.len > 0 && w0[0] == 92 { w0[1..] } else { w0 };
        let rc = hk_add(M.keys, key, vi, M.hostnames);
        if rc == 1 { return hc_fail(st, str("invalid hostname or wildcard \"", key, "\"")); }
        if rc == 2 {
            // ngx_hash_add_key lowercased the key in place before it found the conflict
            var low: u8[>..] = [];
            for c in key { low.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
            return hc_fail(st, str("conflicting parameter \"", low, "\""));
        }
    }
    M.re_n = mp_res.len - M.re_start;
    hk_build(M.keys);
    mp_maps.push(M);
    hc_uvars[ui].op_start = op0;
    hc_uvars[ui].op_end = hc_ops.len;
    return true;
}

// ---------------------------------------------------------------- geo
struct GeoRange { start: u32, end: u32, val: i64 }
struct GeoNode { l: i32 = 0, r: i32 = 0, val: i32 = -1 }
struct Geo {
    src: CVal = CVal {}, has_src: bool = false, ranges: bool = false, px_rec: bool = false,
    def: i64 = -1,                        // ranges: the default value (-1: the empty value)
    root4: i32 = 0, root6: i32 = 0,       // CIDR: tries in geo_nodes
    rg_start: i64 = 0, rg_n: i64 = 0,     // ranges: sorted, disjoint, in geo_ranges
    px_start: i64 = 0, px_n: i64 = 0,     // trusted proxies in geo_px
}
var geo_list: Geo[>..<] = [];
var geo_vals: HStr[>..<] = [];
var geo_ranges: GeoRange[>..<] = [];
var geo_nodes: GeoNode[>..<] = [];
var geo_px: Cidr[>..<] = [];
var geo_tmp: GeoRange[>..<] = [];     // the ranges of the block being read
var geo_last_val: u8[>..<] = [];
var geo_last_ok: bool = false;

fn geo_value(v: const u8[:]) -> i64 {
    if geo_last_ok && geo_last_val.len == v.len && geo_last_val[..] == v { return geo_vals.len - 1; }
    geo_vals.push(hs_add(v));
    geo_last_val.clear();
    geo_last_val.append(v);
    geo_last_ok = true;
    return geo_vals.len - 1;
}

fn geo_new_node() -> i32 {
    if geo_nodes.len == 0 { geo_nodes.push(GeoNode {}); }     // index 0 is "no node"
    geo_nodes.push(GeoNode {});
    return (geo_nodes.len - 1) as i32;
}

fn geo_bit(key: u8[16], bit: i64) -> i64 { return (key[bit >> 3] >> (7 - (bit & 7))) & 1; }

fn geo_key4(a: u32) -> u8[16] {
    var k: u8[16] = [0; 16];
    k[0] = (a >> 24) as u8; k[1] = ((a >> 16) & 255) as u8; k[2] = ((a >> 8) & 255) as u8; k[3] = (a & 255) as u8;
    return k;
}

fn geo_prefix_len(c: Cidr) -> i64 {
    var n = 0;
    if c.fam == 4 {
        var m = c.mask;
        while (m & 0x80000000) != 0 { n++; m = m << 1; }
        return n;
    }
    for k in 16 {
        var b = c.m6[k];
        while (b & 0x80) != 0 { n++; b = (b << 1) & 0xff; }
    }
    return n;
}

// ngx_radix32tree_insert / ngx_radix128tree_insert: false when the network is already there (NGX_BUSY).
fn geo_insert(root: i32, key: u8[16], nbits: i64, val: i64) -> bool {
    var node = root;
    var bit = 0;
    while bit < nbits {
        let next = if geo_bit(key, bit) != 0 { geo_nodes[node].r } else { geo_nodes[node].l };
        if next == 0 { break; }
        node = next;
        bit++;
    }
    if bit == nbits {
        if geo_nodes[node].val != -1 { return false; }
        geo_nodes[node].val = val as i32;
        return true;
    }
    while bit < nbits {
        let nn = geo_new_node();
        if geo_bit(key, bit) != 0 { geo_nodes[node].r = nn; } else { geo_nodes[node].l = nn; }
        node = nn;
        bit++;
    }
    geo_nodes[node].val = val as i32;
    return true;
}

// ngx_radix32tree_delete: false when there is no such network.
fn geo_delete(root: i32, key: u8[16], nbits: i64) -> bool {
    var path: i32[130] = [0; 130];
    var node = root;
    var bit = 0;
    path[0] = root;
    while bit < nbits {
        node = if geo_bit(key, bit) != 0 { geo_nodes[node].r } else { geo_nodes[node].l };
        if node == 0 { return false; }
        bit++;
        path[bit] = node;
    }
    if geo_nodes[node].l != 0 || geo_nodes[node].r != 0 || bit == 0 {
        if geo_nodes[node].val != -1 { geo_nodes[node].val = -1; return true; }
        return false;
    }
    loop {
        let parent = path[bit - 1];
        if geo_nodes[parent].r == node { geo_nodes[parent].r = 0; } else { geo_nodes[parent].l = 0; }
        node = parent;
        bit--;
        if geo_nodes[node].l != 0 || geo_nodes[node].r != 0 { break; }
        if geo_nodes[node].val != -1 { break; }
        if bit == 0 { break; }
    }
    return true;
}

// ngx_radix32tree_find: the value of the longest network containing key, -1 none.
fn geo_find(root: i32, key: u8[16], maxbits: i64) -> i64 {
    var node = root;
    var val: i64 = -1;
    var bit = 0;
    while node != 0 {
        if geo_nodes[node].val != -1 { val = geo_nodes[node].val; }
        if bit == maxbits { break; }
        node = if geo_bit(key, bit) != 0 { geo_nodes[node].r } else { geo_nodes[node].l };
        bit++;
    }
    return val;
}

// ngx_http_geo_cidr_value
fn geo_cidr_value(n: i64, net: const u8[:], c: Cidr&) -> bool {
    if net == "255.255.255.255" { c.fam = 4; c.addr = 0xffffffff; c.mask = 0xffffffff; return true; }
    let rc = in_ptocidr(net, c);
    if rc == -1 { return hc_fail(n, str("invalid network \"", net, "\"")); }
    if rc == 1 { hc_warn(n, str("low address bits of ", net, " are meaningless")); }
    return true;
}

// ngx_http_geo_cidr_add
fn geo_cidr_add(n: i64, G: Geo&, c: Cidr, value: const u8[:], net: const u8[:]) {
    let val = geo_value(value);
    let root = if c.fam == 6 { G.root6 } else { G.root4 };
    let key = if c.fam == 6 { c.a6 } else { geo_key4(c.addr) };
    let nbits = geo_prefix_len(c);
    if geo_insert(root, key, nbits, val) { return; }
    let old = geo_find(root, key, if c.fam == 6 { 128 } else { 32 });
    hc_warn(n, str("duplicate network \"", net, "\", value: \"", value, "\", old value: \"", hs(geo_vals[old]), "\""));
    geo_delete(root, key, nbits);
    geo_insert(root, key, nbits, val);
}

fn geo_tmp_insert(at: i64, g: GeoRange) {
    geo_tmp.push(g);
    var k = geo_tmp.len - 1;
    while k > at { geo_tmp[k] = geo_tmp[k - 1]; k--; }
    geo_tmp[at] = g;
}

// The entries of geo_tmp inside the /16 network h: [lo, hi).
fn geo_chunk(h: u32, lo: i64&, hi: i64&) {
    let first = h << 16;
    var a = 0;
    var b = geo_tmp.len;
    while a < b {
        let mid = (a + b) / 2;
        if geo_tmp[mid].start < first { a = mid + 1; } else { b = mid; }
    }
    lo = a;
    b = geo_tmp.len;
    while a < b {
        let mid = (a + b) / 2;
        if (geo_tmp[mid].start >> 16) <= h { a = mid + 1; } else { b = mid; }
    }
    hi = a;
}

// ngx_http_geo_add_range
fn geo_add_range(n: i64, net: const u8[:], value: const u8[:], start: u32, end: u32) -> bool {
    let val = geo_value(value);
    var h: u32 = start >> 16;
    loop {
        let base = h << 16;
        let s: u32 = if h == (start >> 16) { start & 0xffff } else { 0 };
        let e: u32 = if (base | 0xffff) > end { end & 0xffff } else { 0xffff };
        var lo: i64 = 0;
        var hi: i64 = 0;
        geo_chunk(h, lo, hi);
        var i = hi;
        var placed = false;
        while i > lo {
            i--;
            let rs = geo_tmp[i].start & 0xffff;
            let re = geo_tmp[i].end & 0xffff;
            if e < rs { continue; }
            placed = true;
            if s > re { geo_tmp_insert(i + 1, GeoRange { start: base | s, end: base | e, val: val }); break; }
            if s == rs && e == re {
                hc_warn(n, str("duplicate range \"", net, "\", value: \"", value, "\", old value: \"", hs(geo_vals[geo_tmp[i].val]), "\""));
                geo_tmp[i].val = val;
                break;
            }
            if s > rs && e < re {
                let old = geo_tmp[i].val;
                geo_tmp[i].end = base | (s - 1);
                geo_tmp_insert(i + 1, GeoRange { start: base | s, end: base | e, val: val });
                geo_tmp_insert(i + 2, GeoRange { start: base | (e + 1), end: base | re, val: old });
                break;
            }
            if s == rs && e < re {
                geo_tmp[i].start = base | (e + 1);
                geo_tmp_insert(i, GeoRange { start: base | s, end: base | e, val: val });
                break;
            }
            if s > rs && e == re {
                geo_tmp[i].end = base | (s - 1);
                geo_tmp_insert(i + 1, GeoRange { start: base | s, end: base | e, val: val });
                break;
            }
            return hc_fail(n, str("range \"", net, "\" overlaps \"", h >> 8, ".", h & 0xff, ".", rs >> 8, ".", rs & 0xff, "-",
                                  h >> 8, ".", h & 0xff, ".", re >> 8, ".", re & 0xff, "\""));
        }
        if !placed { geo_tmp_insert(lo, GeoRange { start: base | s, end: base | e, val: val }); }
        if h == 0xffff || h == (end >> 16) { break; }
        h++;
    }
    return true;
}

// ngx_http_geo_delete_range: true when some part was not there (the caller warns).
fn geo_delete_range(start: u32, end: u32) -> bool {
    var warn = false;
    var h: u32 = start >> 16;
    loop {
        let base = h << 16;
        let s: u32 = if h == (start >> 16) { start & 0xffff } else { 0 };
        let e: u32 = if (base | 0xffff) > end { end & 0xffff } else { 0xffff };
        var lo: i64 = 0;
        var hi: i64 = 0;
        geo_chunk(h, lo, hi);
        if lo == hi { warn = true; }
        var found = false;
        for i in lo..hi {
            if geo_tmp[i].start == (base | s) && geo_tmp[i].end == (base | e) {
                var k = i;
                while k + 1 < geo_tmp.len { geo_tmp[k] = geo_tmp[k + 1]; k++; }
                geo_tmp.pop();
                found = true;
                break;
            }
        }
        if !found && lo != hi { warn = true; }
        if h == 0xffff || h == (end >> 16) { break; }
        h++;
    }
    return warn;
}

// ngx_http_geo_range: one statement of a "ranges" block.
fn geo_range(n: i64, G: Geo&, w0: const u8[:], w1: const u8[:]) -> bool {
    if w0 == "default" {
        if G.def >= 0 {
            hc_warn(n, str("duplicate default geo range value: \"", w1, "\", old value: \"", hs(geo_vals[G.def]), "\""));
        }
        G.def = geo_value(w1);
        return true;
    }
    let del = w0 == "delete";
    let net = if del { w1 } else { w0 };
    let dash = position(net, '-');
    if dash < 0 { return hc_fail(n, str("invalid range \"", net, "\"")); }
    let start = in_addr(net[..dash]);
    let end = in_addr(net[dash + 1..]);
    if start == IN_NONE || end == IN_NONE || start > end { return hc_fail(n, str("invalid range \"", net, "\"")); }
    if del {
        if geo_delete_range(start, end) { hc_warn(n, str("no address range \"", net, "\" to delete")); }
        return true;
    }
    return geo_add_range(n, net, w1, start, end);
}

// ngx_http_geo_cidr: one statement of a CIDR block.
fn geo_cidr(n: i64, G: Geo&, w0: const u8[:], w1: const u8[:]) -> bool {
    if w0 == "default" {
        geo_cidr_add(n, G, Cidr { fam: 4 }, w1, w0);
        geo_cidr_add(n, G, Cidr { fam: 6 }, w1, w0);
        return true;
    }
    let del = w0 == "delete";
    let net = if del { w1 } else { w0 };
    var c = Cidr {};
    if !geo_cidr_value(n, net, c) { return false; }
    if del {
        let ok = if c.fam == 6 { geo_delete(G.root6, c.a6, geo_prefix_len(c)) } else { geo_delete(G.root4, geo_key4(c.addr), geo_prefix_len(c)) };
        if !ok { hc_warn(n, str("no network \"", net, "\" to delete")); }
        return true;
    }
    geo_cidr_add(n, G, c, w1, net);
    return true;
}

// geo [$address] $variable { ... }
fn geo_block(n: i64) -> bool {
    var G = Geo {};
    let first = node_arg(n, 1);
    if first.len == 0 || first[0] != '$' { return hc_fail(n, str("invalid variable name \"", first, "\"")); }
    if node_nargs(n) == 2 {
        G.has_src = true;
        G.src = CVal { start: hc_ops.len, n: 1 };
        hc_ops.push(hc_var_op(first[1..]));
    }
    var ui: i64 = 0;
    if !hm_add_var(n, node_arg(n, node_nargs(n)), UM_GEO, geo_list.len, ui) { return false; }
    G.root4 = geo_new_node();
    G.root6 = geo_new_node();
    G.px_start = geo_px.len;
    geo_tmp.clear();
    geo_last_ok = false;
    var cidr_seen = false;
    var i = n + 1;
    while i < nodes.len && nodes[i].parent >= n {
        let st = i;
        i++;
        if nodes[st].parent != n { continue; }
        let na = nodes[st].args_count;
        let w0 = node_name(st);
        if na == 1 {
            if w0 == "ranges" {
                if cidr_seen {
                    return hc_fail(st, "the \"ranges\" directive must be the first directive inside \"geo\" block");
                }
                G.ranges = true;
                continue;
            }
            if w0 == "proxy_recursive" { G.px_rec = true; continue; }
            if w0 == "volatile" { hc_uvars[ui].nocache = true; continue; }
        }
        if na != 2 { return hc_fail(st, "invalid number of the geo parameters"); }
        let w1 = node_arg(st, 1);
        if w0 == "proxy" {
            var c = Cidr {};
            if !geo_cidr_value(st, w1, c) { return false; }
            geo_px.push(c);
            continue;
        }
        if G.ranges {
            if !geo_range(st, G, w0, w1) { return false; }
        } else {
            cidr_seen = true;
            if !geo_cidr(st, G, w0, w1) { return false; }
        }
    }
    G.px_n = geo_px.len - G.px_start;
    if G.ranges {
        G.rg_start = geo_ranges.len;
        G.rg_n = geo_tmp.len;
        geo_ranges.append(geo_tmp);
        geo_tmp.clear();
    } else {
        // the empty value for 0.0.0.0/0 and ::/0 unless "default" set them
        geo_last_ok = false;
        geo_vals.push(HStr {});
        let nul = geo_vals.len - 1;
        var zero: u8[16] = [0; 16];
        geo_insert(G.root4, zero, 0, nul);
        geo_insert(G.root6, zero, 0, nul);
    }
    geo_list.push(G);
    return true;
}

// ---------------------------------------------------------------- split_clients
struct ScPart { percent: u32, val: HStr }
struct ScCtx { src: CVal = CVal {}, start: i64 = 0, n: i64 = 0 }
var sc_list: ScCtx[>..<] = [];
var sc_parts: ScPart[>..<] = [];

// ngx_atofp
fn sc_atofp(s: const u8[:], point0: i64) -> i64 {
    if s.len == 0 { return -1; }
    var point = point0;
    var dot = 0;
    var v: i64 = 0;
    let cutoff = MAX_I64 / 10;
    let cutlim = MAX_I64 % 10;
    for c in s {
        if point == 0 { return -1; }
        if c == '.' {
            if dot != 0 { return -1; }
            dot = 1;
            continue;
        }
        if c < '0' || c > '9' { return -1; }
        let d: i64 = c - '0';
        if v >= cutoff && (v > cutoff || d > cutlim) { return -1; }
        v = v * 10 + d;
        point -= dot;
    }
    while point > 0 {
        if v > cutoff { return -1; }
        v *= 10;
        point--;
    }
    return v;
}

// split_clients source $variable { ... }
fn sc_block(n: i64) -> bool {
    var S = ScCtx {};
    var m: u8[>..] = [];
    if !hc_compile_cv(node_arg(n, 1), S.src, m) { return hc_fail(n, m); }
    var ui: i64 = 0;
    if !hm_add_var(n, node_arg(n, 2), UM_SPLIT, sc_list.len, ui) { return false; }
    S.start = sc_parts.len;
    var i = n + 1;
    while i < nodes.len && nodes[i].parent >= n {
        let st = i;
        i++;
        if nodes[st].parent != n { continue; }
        let w0 = node_name(st);
        var percent: u32 = 0;
        if !(w0 == "*") {
            var bad = w0.len == 0 || w0[w0.len - 1] != '%';
            var v: i64 = 0;
            if !bad { v = sc_atofp(w0[..w0.len - 1], 2); bad = v == -1 || v == 0; }
            if bad { return hc_fail(st, str("invalid percent value \"", w0, "\"")); }
            percent = (v & 0xffffffff) as u32;
        }
        let val = if nodes[st].args_count > 1 { hs_add(node_arg(st, 1)) } else { HStr {} };
        sc_parts.push(ScPart { percent: percent, val: val });
    }
    S.n = sc_parts.len - S.start;
    var sum: u64 = 0;
    var last: u32 = 0;
    for k in S.n {
        let p .= sc_parts[S.start + k];
        sum = if p.percent != 0 { (sum + p.percent) & 0xffffffff } else { 10000 };
        if sum > 10000 { return hc_fail_end(n, "percent total is greater than 100%"); }
        if p.percent != 0 {
            last = ((last as u64 + (p.percent as u64) * 0xffffffff / 10000) & 0xffffffff) as u32;
            p.percent = last;
        }
    }
    sc_list.push(S);
    return true;
}

fn mp_reset() {
    mp_maps.clear(); mp_vals.clear(); mp_res.clear(); mp_last_val.clear();
    geo_list.clear(); geo_vals.clear(); geo_ranges.clear(); geo_nodes.clear(); geo_px.clear(); geo_tmp.clear();
    geo_last_val.clear();
    sc_list.clear(); sc_parts.clear();
}
