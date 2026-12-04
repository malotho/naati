// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_limit_req_module and ngx_http_limit_conn_module, request side.
// A zone is a table of fixed 64-byte slots in shared memory (native/shm.h): a seqlock version word and a
// 56-byte record (about the size of NGINX's node for an address key, so a zone holds about as many keys). No lock is held around Goose code. Every change is read (shm_read), computed
// here, and written back only if the record is unchanged (shm_write_if); a lost race is retried.
// A key is looked up in a window of LZ_WINDOW slots from its hash position; a free slot (never used, or a
// tombstone) takes a new key; with none free the oldest idle record of the window is replaced, as NGINX frees
// its oldest node when a zone is full.
import std;
import core.sys;
import core.hash;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import conf.values;
import conf.http_conf;
import conf.http_limit;

let LZ_WINDOW = 32;
let LZ_KEY = 26;

// h: 0 never used, 1 tombstone, else the key hash. val: limit_req excess (0.001 requests) / limit_conn connections.
// count: requests between lookup and account (limit_req with several limits).
struct LzRec { h: u64 = 0, last: i64 = 0, val: i64 = 0, count: i64 = 0, klen: i64 = 0, key: u8[26] = [0; 26] }

fn lz_hash(Z: LzZone&, s: const u8[:], tweak: u64) -> u64 {
    let h = siphash13(Z.k0 ^ tweak, Z.k1 ^ (tweak * 0x9e3779b97f4a7c15), s);
    return if h < 2 { h + 2 } else { h };
}

// The stored form of a key: itself up to 26 bytes, else its first 18 bytes and a second 64-bit hash of the whole.
// Two different long keys are taken for one only if that prefix and both hashes agree.
fn lz_key(Z: LzZone&, key: const u8[:], rec: LzRec&) {
    rec.h = lz_hash(Z, key, 0);
    rec.klen = key.len;
    for k in LZ_KEY { rec.key[k] = 0; }
    if key.len <= LZ_KEY {
        for c, i in key { rec.key[i] = c; }
        return;
    }
    for i in 18 { rec.key[i] = key[i]; }
    let h2 = lz_hash(Z, key, 0x5851f42d4c957f2d);
    for i in 8 { rec.key[18 + i] = ((h2 >> (8 * i)) & 255) as u8; }
}

fn lz_get(b: u8[56], at: i64) -> i64 {
    var v: u64 = 0;
    for k in 8 { v |= (b[at + k] as u64) << (8 * k); }
    return v as! i64;
}
fn lz_put(b: u8[56]&, at: i64, v: i64) {
    let u = v as! u64;
    for k in 8 { b[at + k] = ((u >> (8 * k)) & 255) as u8; }
}

// Reads slot i: its version, -1 when it could not be read consistently.
fn lz_load(z: i32, i: i64, rec: LzRec&) -> i64 {
    var b: u8[56] = [0; 56];
    let ver = shm_read(z, (i + 1) * LZ_SLOT, b);
    if ver < 0 { return -1; }
    rec.h = lz_get(b, 0) as! u64;
    rec.last = lz_get(b, 8);
    rec.val = lz_get(b, 16);
    rec.count = (b[24] as i64) | ((b[25] as i64) << 8) | ((b[26] as i64) << 16) | ((b[27] as i64) << 24);
    rec.klen = (b[28] as i64) | ((b[29] as i64) << 8);
    for k in LZ_KEY { rec.key[k] = b[30 + k]; }
    return ver;
}

// Writes slot i if it still has version ver.
fn lz_store(z: i32, i: i64, ver: i64, rec: LzRec) -> bool {
    var b: u8[56] = [0; 56];
    lz_put(b, 0, rec.h as! i64);
    lz_put(b, 8, rec.last);
    lz_put(b, 16, rec.val);
    for k in 4 { b[24 + k] = ((rec.count >> (8 * k)) & 255) as u8; }
    b[28] = (rec.klen & 255) as u8;
    b[29] = ((rec.klen >> 8) & 255) as u8;
    for k in LZ_KEY { b[30 + k] = rec.key[k]; }
    return shm_write_if(z, (i + 1) * LZ_SLOT, ver, b) >= 0;
}

// Finds the record of want (h, klen, key) in its window: true with slot, ver and rec. Otherwise free is the
// first free slot of the window (-1 none) with its version.
fn lz_scan(Z: LzZone&, want: LzRec, slot: i64&, ver: i64&, rec: LzRec&, free: i64&, fver: i64&) -> bool {
    free = -1;
    let w = if Z.slots < LZ_WINDOW { Z.slots } else { LZ_WINDOW };
    let start = (want.h % (Z.slots as u64)) as i64;
    for k in w {
        let i = (start + k) % Z.slots;
        let v = lz_load(Z.shm, i, rec);
        if v < 0 { continue; }
        if rec.h < 2 {
            if free < 0 { free = i; fver = v; }
            if rec.h == 0 { break; }
            continue;
        }
        if rec.h == want.h && rec.klen == want.klen && rec.key == want.key { slot = i; ver = v; return true; }
    }
    return false;
}

// With no free slot: the idle record of the window that was used longest ago (-1 none), to be replaced.
// For limit_req, prefers records whose bucket has already leaked to zero excess so an attacker spraying fresh
// keys cannot evict actively rate-limited entries while idle slots exist in the window.
fn lz_victim(Z: LzZone&, want: LzRec, conn: bool, fver: i64&) -> i64 {
    var best_idle = -1;
    var oldest_idle = MAX_I64;
    var ver_idle: i64 = 0;
    var best = -1;
    var oldest = MAX_I64;
    var ver_any: i64 = 0;
    var rec = LzRec {};
    let now = ht_ms;
    let w = if Z.slots < LZ_WINDOW { Z.slots } else { LZ_WINDOW };
    let start = (want.h % (Z.slots as u64)) as i64;
    for k in w {
        let i = (start + k) % Z.slots;
        let v = lz_load(Z.shm, i, rec);
        if v < 0 || rec.count != 0 || (conn && rec.val > 0) { continue; }
        if !conn {
            var ms: i64 = 0;
            let ex = lr_excess(Z, rec, now, ms);
            if ex <= 1000 && rec.last < oldest_idle {
                oldest_idle = rec.last; best_idle = i; ver_idle = v;
            }
        }
        if rec.last < oldest { oldest = rec.last; best = i; ver_any = v; }
    }
    if best_idle >= 0 { fver = ver_idle; return best_idle; }
    fver = ver_any;
    return best;
}

// A new record went into slot mine; if a concurrent insert put the same key earlier in the window, give ours up.
fn lz_lost_race(Z: LzZone&, want: LzRec, mine: i64, is_conn: bool) -> bool {
    var rec = LzRec {};
    var slot: i64 = 0;
    var ver: i64 = 0;
    var free: i64 = 0;
    var fver: i64 = 0;
    if !lz_scan(Z, want, slot, ver, rec, free, fver) || slot == mine { return false; }
    for _ in 64 {
        let v = lz_load(Z.shm, mine, rec);
        if v < 0 { continue; }
        if !(rec.h == want.h && rec.klen == want.klen && rec.key == want.key) { break; }
        if is_conn {
            if rec.val > 1 { rec.val--; }
            else { rec.val = 0; rec.h = 1; }
        } else {
            if rec.count > 0 { break; }
            rec.h = 1;
        }
        if lz_store(Z.shm, mine, v, rec) { break; }
    }
    return true;
}

// ---------------------------------------------------------------- limit_req
let LR_OK = 0;
let LR_BUSY = 1;
let LR_AGAIN = 2;
let LR_ERROR = 3;
let LR_NONE = 4;      // NGX_DECLINED: no limit applied

// The leak of the bucket since the record was last accounted: excess after this request (ngx_http_limit_req_lookup).
fn lr_excess(Z: LzZone&, rec: LzRec, now: i64, ms_out: i64&) -> i64 {
    var ms = now - rec.last;
    if ms < -60000 { ms = 1; } else if ms < 0 { ms = 0; }
    ms_out = ms;
    if Z.rate > 0 && ms > MAX_I64 / Z.rate { return 0; }
    let excess = rec.val - Z.rate * ms / 1000 + 1000;
    return if excess < 0 { 0 } else { excess };
}

// ngx_http_limit_req_lookup
fn lr_lookup(Z: LzZone&, lim: LzLimit, key: const u8[:], account: bool, ep: i64&, node: i64&, key_h: u64&) -> i64 {
    var want = LzRec {};
    lz_key(Z, key, want);
    key_h = want.h;
    for _ in 64 {
        var rec = LzRec {};
        var slot: i64 = 0;
        var ver: i64 = 0;
        var free: i64 = -1;
        var fver: i64 = 0;
        let now = ht_ms;
        if lz_scan(Z, want, slot, ver, rec, free, fver) {
            var ms: i64 = 0;
            let excess = lr_excess(Z, rec, now, ms);
            ep = excess;
            if excess > lim.burst { return LR_BUSY; }
            if account {
                rec.val = excess;
                if ms != 0 { rec.last = now; }
                if lz_store(Z.shm, slot, ver, rec) { return LR_OK; }
                continue;
            }
            rec.count++;
            if lz_store(Z.shm, slot, ver, rec) { node = slot; return LR_AGAIN; }
            continue;
        }
        ep = 0;
        if free < 0 {
            free = lz_victim(Z, want, false, fver);
            if free < 0 { break; }
        }
        want.last = now;
        want.val = 0;
        want.count = 0;
        if !lz_store(Z.shm, free, fver, want) { continue; }
        if lz_lost_race(Z, want, free, false) { continue; }
        // Brand-new key is already accounted for (val=0, last=now): do not double-count in lr_settle (NGX_OK semantics).
        node = -1;
        return if account { LR_OK } else { LR_AGAIN };
    }
    // what ngx_slab_alloc and the module log when a zone has no room
    hn_zone_log(3, str("ngx_slab_alloc() failed: no memory in limit_req zone \"", hs(Z.name), "\""));
    hn_zone_log(2, str("could not allocate node in limit_req zone \"", hs(Z.name), "\""));
    return LR_ERROR;
}

fn hn_zone_log(level: i64, msg: const u8[:]) {
    // the cycle log (ngx_cycle->log): the http-level error log chain
    if hc_locs.len == 0 { return; }
    let head = hc_locs[0].errlog;
    if !hl_chain_wants(head, level) { return; }
    hl_prefix(level, 0);
    hl_line.append(msg);
    hl_line.push(10);
    hl_write_chain(head, level, hl_line);
}

// The requests counted in a record between lookup and account: one less (ngx_http_limit_req_unlock), or the
// accounting itself (ngx_http_limit_req_account) which returns the excess.
fn lr_settle(Z: LzZone&, slot: i64, key_h: u64, account: bool) -> i64 {
    for _ in 256 {
        var rec = LzRec {};
        let ver = lz_load(Z.shm, slot, rec);
        if ver < 0 { continue; }
        if rec.h != key_h { return 0; }
        var excess: i64 = 0;
        if account {
            var ms: i64 = 0;
            excess = lr_excess(Z, rec, ht_ms, ms);
            if ms != 0 { rec.last = ht_ms; }
            rec.val = excess;
        }
        if rec.count > 0 { rec.count--; }
        if lz_store(Z.shm, slot, ver, rec) { return excess; }
    }
    return 0;
}

var lr_nodes: i64[>..<] = [];
var lr_hashes: u64[>..<] = [];

// ngx_http_limit_req_handler
fn lr_handler(r: Req&) -> i64 {
    if r.lr_status != 0 { return RC_DECLINED; }
    let L .= hc_locs[r.loc];
    if L.lr_n == 0 { return RC_DECLINED; }
    lr_nodes.clear();
    lr_hashes.clear();
    var key: u8[>..<] = [];
    var excess: i64 = 0;
    var rc = LR_NONE;
    var n = 0;
    while n < L.lr_n {
        let lim = lz_limits[L.lr_start + n];
        let Z .= lz_zones[lim.zone];
        key.clear();
        http_eval_cv(r, Z.key, key);
        lr_nodes.push(-1);
        lr_hashes.push(0);
        if key.len == 0 { n++; continue; }
        if key.len > 65535 {
            hl_req_error(r, 4, -1, str("the value of the \"", hs(Z.key_text), "\" key is more than 65535 bytes: \"", key, "\""));
            n++;
            continue;
        }
        var node: i64 = -1;
        var kh: u64 = 0;
        rc = lr_lookup(Z, lim, key, n == L.lr_n - 1, excess, node, kh);
        if rc != LR_AGAIN { break; }
        lr_nodes[n] = node;
        lr_hashes[n] = kh;
        n++;
    }
    if rc == LR_NONE { return RC_DECLINED; }
    // the limit the result belongs to
    var li = if n < L.lr_n { n } else { L.lr_n - 1 };
    if rc == LR_BUSY || rc == LR_ERROR {
        if rc == LR_BUSY {
            var m: u8[>..] = [];
            format(m, "limiting requests", if L.lr_dry { ", dry run" } else { "" }, ", excess: ", excess / 1000, ".");
            format_int(m, excess % 1000, 10, 3, '0');
            format(m, " by zone \"", hs(lz_zones[lz_limits[L.lr_start + li].zone].name), "\"");
            hl_req_error(r, L.lr_level, -1, m);
        }
        for k in n { if lr_nodes[k] >= 0 { lr_settle(lz_zones[lz_limits[L.lr_start + k].zone], lr_nodes[k], lr_hashes[k], false); } }
        if L.lr_dry { r.lr_status = 5; return RC_DECLINED; }
        r.lr_status = 3;
        return L.lr_status;
    }
    if rc == LR_AGAIN { excess = 0; }
    // ngx_http_limit_req_account
    var delay: i64 = 0;
    let last = lz_limits[L.lr_start + li];
    if excess > last.delay { delay = (excess - last.delay) * 1000 / lz_zones[last.zone].rate; }
    var k = n;
    while k > 0 {
        k--;
        if lr_nodes[k] < 0 { continue; }
        let lim = lz_limits[L.lr_start + k];
        let e = lr_settle(lz_zones[lim.zone], lr_nodes[k], lr_hashes[k], true);
        if e <= lim.delay { continue; }
        let d = (e - lim.delay) * 1000 / lz_zones[lim.zone].rate;
        if d > delay { delay = d; excess = e; li = k; }
    }
    if delay == 0 { r.lr_status = 1; return RC_DECLINED; }
    var m: u8[>..] = [];
    format(m, "delaying request", if L.lr_dry { ", dry run" } else { "" }, ", excess: ", excess / 1000, ".");
    format_int(m, excess % 1000, 10, 3, '0');
    format(m, ", by zone \"", hs(lz_zones[lz_limits[L.lr_start + li].zone].name), "\"");
    hl_req_error(r, if L.lr_level == 7 { 7 } else { L.lr_level + 1 }, -1, m);
    if L.lr_dry { r.lr_status = 4; return RC_DECLINED; }
    r.lr_status = 2;
    r.wake_ms = delay;
    r.wake_kind = 2;
    return RC_AGAIN;
}

// ---------------------------------------------------------------- limit_conn
// One more connection for key: 0 taken (slot), 1 the limit is reached, 2 no room in the zone.
fn lc_take(Z: LzZone&, limit: i64, key: const u8[:], node: i64&, key_h: u64&) -> i64 {
    var want = LzRec {};
    lz_key(Z, key, want);
    key_h = want.h;
    for _ in 64 {
        var rec = LzRec {};
        var slot: i64 = 0;
        var ver: i64 = 0;
        var free: i64 = -1;
        var fver: i64 = 0;
        if lz_scan(Z, want, slot, ver, rec, free, fver) {
            if rec.val >= limit { return 1; }
            rec.val++;
            if lz_store(Z.shm, slot, ver, rec) { node = slot; return 0; }
            continue;
        }
        if free < 0 { return 2; }
        want.last = ht_ms;
        want.val = 1;
        want.count = 0;
        if !lz_store(Z.shm, free, fver, want) { continue; }
        if lz_lost_race(Z, want, free, true) { continue; }
        node = free;
        return 0;
    }
    return 2;
}

// ngx_http_limit_conn_cleanup: one connection less; the record goes when none is left.
fn lc_release(Z: LzZone&, slot: i64, key_h: u64) {
    for _ in 256 {
        var rec = LzRec {};
        let ver = lz_load(Z.shm, slot, rec);
        if ver < 0 { continue; }
        if rec.h < 2 || rec.h != key_h { return; }
        if rec.val > 0 { rec.val--; }
        if rec.val <= 0 { rec.val = 0; rec.h = 1; }
        if lz_store(Z.shm, slot, ver, rec) { return; }
    }
}

// The limit_conn records this request holds: a chain in the request arena from r.lc_head (zone, slot, next, key_h).
fn lc_release_all(r: Req&) {
    var off = r.lc_head;
    r.lc_head = -1;
    while off >= 0 {
        var rec: u8[32] = [0; 32];
        let s = rq_s(r, RStr { off: off, len: 32 });
        for k in 32 { rec[k] = s[k]; }
        var zone: i64 = 0;
        var slot: i64 = 0;
        var next: i64 = 0;
        var kh: u64 = 0;
        for k in 8 {
            zone |= (rec[k] as i64) << (8 * k);
            slot |= (rec[8 + k] as i64) << (8 * k);
            next |= (rec[16 + k] as i64) << (8 * k);
            kh |= (rec[24 + k] as u64) << ((8 * k) as u64);
        }
        lc_release(lz_zones[zone], slot, kh);
        off = if next == 0xffffffffffff { -1 } else { next };
    }
}

// ngx_http_limit_conn_handler
fn lc_handler(r: Req&) -> i64 {
    if r.lc_status != 0 { return RC_DECLINED; }
    let L .= hc_locs[r.loc];
    var key: u8[>..<] = [];
    for i in L.lc_n {
        let lim = lz_limits[L.lc_start + i];
        let Z .= lz_zones[lim.zone];
        key.clear();
        http_eval_cv(r, Z.key, key);
        if key.len == 0 { continue; }
        if key.len > 255 {
            hl_req_error(r, 4, -1, str("the value of the \"", hs(Z.key_text), "\" key is more than 255 bytes: \"", key, "\""));
            continue;
        }
        r.lc_status = 1;
        var node: i64 = -1;
        var kh: u64 = 0;
        let rc = lc_take(Z, lim.conn, key, node, kh);
        if rc != 0 {
            if rc == 1 {
                hl_req_error(r, L.lc_level, -1, str("limiting connections", if L.lc_dry { ", dry run," } else { "" }, " by zone \"", hs(Z.name), "\""));
            }
            if rc == 2 { hn_zone_log(3, str("ngx_slab_alloc() failed: no memory in limit_conn_zone \"", hs(Z.name), "\"")); }
            lc_release_all(r);
            if L.lc_dry { r.lc_status = 3; return RC_DECLINED; }
            r.lc_status = 2;
            return L.lc_status;
        }
        var rec: u8[32] = [0; 32];
        let next = if r.lc_head < 0 { 0xffffffffffff } else { r.lc_head };
        for k in 8 {
            rec[k] = ((lim.zone >> (8 * k)) & 255) as u8;
            rec[8 + k] = ((node >> (8 * k)) & 255) as u8;
            rec[16 + k] = ((next >> (8 * k)) & 255) as u8;
            rec[24 + k] = ((kh >> ((8 * k) as u64)) & 255) as u8;
        }
        let s = rq_add(r, rec);
        r.lc_head = s.off;
    }
    return RC_DECLINED;
}

// $limit_req_status / $limit_conn_status: false (not found) before the handler ran.
fn lz_status_var(r: Req&, req: bool, out: u8[>..<]&) -> bool {
    if req {
        if r.lr_status == 0 { return false; }
        out.append(match r.lr_status { 1 => "PASSED", 2 => "DELAYED", 3 => "REJECTED", 4 => "DELAYED_DRY_RUN", _ => "REJECTED_DRY_RUN" });
        return true;
    }
    if r.lc_status == 0 { return false; }
    out.append(match r.lc_status { 1 => "PASSED", 2 => "REJECTED", _ => "REJECTED_DRY_RUN" });
    return true;
}
