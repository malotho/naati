// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration side of ngx_http_limit_conn_module and ngx_http_limit_req_module: shared zones
// (limit_conn_zone, limit_req_zone) and the per-location limits. Request side: http/hlimit.goose.
import std;
import core.sys;
import core.hash;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_mods;

let LZ_CONN = 1;
let LZ_REQ = 2;
let LZ_SLOT = 64;          // bytes per table slot in a zone (http/hlimit.goose); about NGINX's node size for short keys

// A shared zone as ngx_shared_memory_add keeps it: declared by a *_zone directive (has_key) or only referenced so far.
struct LzZone {
    name: HStr = HStr {}, kind: i64 = 0, size: i64 = 0, key: CVal = CVal {}, key_text: HStr = HStr {}, has_key: bool = false,
    rate: i64 = 0, shm: i32 = -1, slots: i64 = 0, k0: u64 = 0, k1: u64 = 0,
}
struct LzLimit { zone: i64, conn: i64 = 0, burst: i64 = 0, delay: i64 = 0 }
var lz_zones: LzZone[>..<] = [];
var lz_limits: LzLimit[>..<] = [];
var lz_blk_conn: i64 = -1;
var lz_blk_req: i64 = -1;

// Zones that exist in this process family: a reload keeps a zone whose name, use and size are unchanged.
struct LzLive { name: u8[..128], kind: i64, size: i64, shm: i32, k0: u64 = 0, k1: u64 = 0 }
var lz_live: LzLive[>..<] = [];

fn lz_reset() {
    lz_zones.clear(); lz_limits.clear();
    lz_blk_conn = -1; lz_blk_req = -1;
}

// ngx_shared_memory_add: the zone's index, -1 with the error set.
fn lz_add(n: i64, name: const u8[:], size: i64, kind: i64) -> i64 {
    for &z, i in lz_zones {
        if !(hs(z.name) == name) { continue; }
        if z.kind != kind {
            hc_fail(n, str("the shared memory zone \"", name, "\" is already declared for a different use"));
            return -1;
        }
        if z.size == 0 { z.size = size; }
        if size != 0 && size != z.size {
            hc_fail(n, str("the size ", size, " of shared memory zone \"", name, "\" conflicts with already declared size ", z.size));
            return -1;
        }
        return i;
    }
    lz_zones.push(LzZone { name: hs_add(name), kind: kind, size: size });
    return lz_zones.len - 1;
}

// limit_conn_zone key zone=name:size;  limit_req_zone key zone=name:size rate=rate;
fn lz_zone(n: i64, kind: i64) -> bool {
    var key = CVal {};
    var m: u8[>..] = [];
    if !hc_compile_cv(node_arg(n, 1), key, m) { return hc_fail(n, m); }
    var size: i64 = 0;
    var rate: i64 = 1;
    var scale: i64 = 1;
    var zname = HStr {};
    for i in 2..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        if hc_has_prefix(v, "zone=") {
            let colon = position(v[5..], ':');
            if colon < 0 { return hc_fail(n, str("invalid zone size \"", v, "\"")); }
            zname = hs_add(v[5..5 + colon]);
            size = ngx_parse_size(v[5 + colon + 1..]);
            if size == -1 { return hc_fail(n, str("invalid zone size \"", v, "\"")); }
            if size < 8 * 4096 { return hc_fail(n, str("zone \"", v, "\" is too small")); }
            continue;
        }
        if kind == LZ_REQ && hc_has_prefix(v, "rate=") {
            var len = v.len;
            if len >= 3 && v[len - 3..] == "r/s" { scale = 1; len -= 3; }
            else if len >= 3 && v[len - 3..] == "r/m" { scale = 60; len -= 3; }
            rate = if len > 5 { ngx_atoi(v[5..len]) } else { -1 };
            if rate <= 0 { return hc_fail(n, str("invalid rate \"", v, "\"")); }
            continue;
        }
        return hc_fail(n, str("invalid parameter \"", v, "\""));
    }
    if zname.len == 0 { return hc_fail(n, str("\"", node_name(n), "\" must have \"zone\" parameter")); }
    var nm: u8[>..] = [];
    nm.append(hs(zname));
    let zi = lz_add(n, nm, size, kind);
    if zi < 0 { return false; }
    if lz_zones[zi].has_key {
        return hc_fail(n, str(node_name(n), " \"", nm, "\" is already bound to key \"", hs(lz_zones[zi].key_text), "\""));
    }
    lz_zones[zi].has_key = true;
    lz_zones[zi].key = key;
    lz_zones[zi].key_text = hs_add(node_arg(n, 1));
    lz_zones[zi].rate = rate * 1000 / scale;
    return true;
}

// limit_conn zone number;
fn lz_limit_conn(n: i64, li: i64) -> bool {
    var L .= hc_locs[li];
    var zn: u8[>..] = [];
    zn.append(node_arg(n, 1));
    let zi = lz_add(n, zn, 0, LZ_CONN);
    if zi < 0 { return false; }
    if lz_blk_conn != nodes[n].parent { lz_blk_conn = nodes[n].parent; L.lc_start = lz_limits.len; L.lc_n = 0; }
    for k in L.lc_n { if lz_limits[L.lc_start + k].zone == zi { return hc_dir_fail(n, "is duplicate"); } }
    let v = node_arg(n, 2);
    let num = ngx_atoi(v);
    if num <= 0 { return hc_fail(n, str("invalid number of connections \"", v, "\"")); }
    if num > 65535 { return hc_fail(n, "connection limit must be less 65536"); }
    lz_limits.push(LzLimit { zone: zi, conn: num });
    L.lc_n++;
    return true;
}

// limit_req zone=name [burst=number] [nodelay | delay=number];
fn lz_limit_req(n: i64, li: i64) -> bool {
    var L .= hc_locs[li];
    var zi = -1;
    var burst: i64 = 0;
    var delay: i64 = 0;
    for i in 1..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        if hc_has_prefix(v, "zone=") {
            var zn: u8[>..] = [];
            zn.append(v[5..]);
            zi = lz_add(n, zn, 0, LZ_REQ);
            if zi < 0 { return false; }
            continue;
        }
        if hc_has_prefix(v, "burst=") {
            burst = ngx_atoi(v[6..]);
            if burst <= 0 { return hc_fail(n, str("invalid burst value \"", v, "\"")); }
            continue;
        }
        if hc_has_prefix(v, "delay=") {
            delay = ngx_atoi(v[6..]);
            if delay <= 0 { return hc_fail(n, str("invalid delay value \"", v, "\"")); }
            continue;
        }
        if v == "nodelay" { delay = MAX_I64 / 1000; continue; }
        return hc_fail(n, str("invalid parameter \"", v, "\""));
    }
    if zi < 0 { return hc_fail(n, str("\"", node_name(n), "\" must have \"zone\" parameter")); }
    if lz_blk_req != nodes[n].parent { lz_blk_req = nodes[n].parent; L.lr_start = lz_limits.len; L.lr_n = 0; }
    for k in L.lr_n { if lz_limits[L.lr_start + k].zone == zi { return hc_dir_fail(n, "is duplicate"); } }
    // the multiplications wrap for "nodelay" exactly as NGINX's do
    lz_limits.push(LzLimit { zone: zi, burst: burst * 1000, delay: if delay == MAX_I64 / 1000 { MAX_I64 / 1000 * 1000 } else { delay * 1000 } });
    L.lr_n++;
    return true;
}

fn lz_level(n: i64, out: i64&) -> bool {
    if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
    let v = node_arg(n, 1);
    if lower_eq(v, "info") { out = 7; }
    else if lower_eq(v, "notice") { out = 6; }
    else if lower_eq(v, "warn") { out = 5; }
    else if lower_eq(v, "error") { out = 4; }
    else { return hc_fail(n, str("invalid value \"", v, "\"")); }
    return true;
}

fn lz_status(n: i64, out: i64&) -> bool {
    let v = ngx_atoi(node_arg(n, 1));
    if v < 400 || v > 599 { return hc_fail(n, "value must be between 400 and 599"); }
    out = v;
    return true;
}

fn lz_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    if name == "limit_conn_zone" { return lz_zone(n, LZ_CONN); }
    if name == "limit_req_zone" { return lz_zone(n, LZ_REQ); }
    if name == "limit_conn" { return lz_limit_conn(n, li); }
    if name == "limit_req" { return lz_limit_req(n, li); }
    if name == "limit_conn_log_level" { return lz_level(n, L.lc_level); }
    if name == "limit_req_log_level" { return lz_level(n, L.lr_level); }
    if name == "limit_conn_status" { return lz_status(n, L.lc_status); }
    if name == "limit_req_status" { return lz_status(n, L.lr_status); }
    if name == "limit_conn_dry_run" { L.lc_dry = hc_on(n); return true; }
    if name == "limit_req_dry_run" { L.lr_dry = hc_on(n); return true; }
    return hc_unsupported(n);
}

// Once the http block is compiled: every referenced zone must have been declared (ngx_init_cycle).
fn lz_finish() -> bool {
    for &z in lz_zones {
        if z.size == 0 {
            hc_err.clear();
            format(hc_err, "zero size shared memory zone \"", hs(z.name), "\"");
            return false;
        }
    }
    return true;
}

// Maps the zones (before fork). A zone of the same name, use and size is kept across reloads with its state.
fn lz_create() -> bool {
    for &z in lz_zones {
        if z.kind == 10 || z.kind == 12 { continue; }   // upstream zones: created by uz_create, never reused
        var found = false;
        for &l in lz_live {
            if l.name[..] == hs(z.name) && l.kind == z.kind && l.size == z.size {
                z.shm = l.shm; z.k0 = l.k0; z.k1 = l.k1; found = true;
            }
        }
        if !found {
            let id = shm_create(z.size);
            if id < 0 {
                hc_err.clear();
                format(hc_err, "mmap(MAP_ANON|MAP_SHARED, ", z.size, ") failed");
                return false;
            }
            z.shm = id;
            hash_gen_key(z.k0, z.k1);
            var l = LzLive { name: [], kind: z.kind, size: z.size, shm: id, k0: z.k0, k1: z.k1 };
            l.name.append(hs(z.name)[..if z.name.len > 128 { 128 } else { z.name.len }]);
            lz_live.push(l);
        }
        z.slots = z.size / LZ_SLOT - 1;
    }
    return true;
}
