// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_upstream_sticky_module: a request names its server by an ID (route variables, the sticky cookie, or a
// session learned from a variable); the balancer prefers the peer with that ID (UpSel.hint, see upeer.goose).
// "cookie" sets the cookie to the chosen peer's ID; "learn" keeps sessions (MD5 of the session ID -> server ID)
// in a shared memory zone of 80-byte seqlock slots, found by a window of 32 slots from the key's hash; a session
// unused for "timeout" is free (expired lazily rather than by a timer).
import std;
import core.sys;
import core.hash;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import conf.http_conf;
import conf.http_limit;
import conf.http_upstream;
import upstream.upeer;
import http.hextra;

let ST_SLOT = 80;
let ST_WINDOW = 32;
var st_val: u8[>..<] = [];

// ngx_http_upstream_sticky_get_id: the first non-empty variable of the list
fn ust_get_id(r: Req&, start: i64, n: i64, out: u8[>..<]&) -> bool {
    for i in n {
        out.clear();
        http_eval_cv(r, up_stvars[start + i], out);
        if out.len > 0 { return true; }
    }
    out.clear();
    return false;
}

// ngx_http_upstream_sticky_init_peer: the ID of the request
fn ust_init(r: Req&, ub: i64) -> RStr {
    let b .= up_blocks[ub];
    if b.st_kind == 0 { return RStr {}; }
    if !ust_get_id(r, b.st_lookup_start, b.st_lookup_n, st_val) { return RStr {}; }
    return rq_add(r, st_val);
}

// pc->hint for the next peer.get: the session's server ID, or the request's ID
fn ust_hint(r: Req&, s: UpSel&, id: RStr) {
    s.has_hint = false;
    s.hint.clear();
    if s.ub < 0 || id.len == 0 { return; }
    let b .= up_blocks[s.ub];
    if b.st_kind == 0 { return; }
    if b.st_zone >= 0 {
        var sid: u8[..32] = [];
        if ust_lookup(b, rq_s(r, id), sid) { s.hint.append(sid[..]); s.has_hint = true; }
        return;
    }
    let v = rq_s(r, id);
    if v.len > 64 { s.hint.append("\x01"); s.has_hint = true; return; }   // matches no server ID
    s.hint.append(v);
    s.has_hint = true;
}

// ngx_http_upstream_sticky_cookie_insert: Set-Cookie with the chosen peer's ID (one header per request)
fn ust_cookie(r: Req&, s: UpSel&, idx: i64&) {
    let b .= up_blocks[s.ub];
    if b.st_kind != 1 { return; }
    var v: u8[>..<] = [];
    format(v, hs(b.st_cookie), "=", s.psid[..]);
    if b.st_expires != -1 {
        if b.st_expires == ST_EXPIRES_MAX { v.append("; expires=Thu, 31-Dec-37 23:55:55 GMT; max-age=315360000"); }
        else {
            v.append("; expires=");
            ht_cookie_time(v, ht_sec + b.st_expires);
            format(v, "; max-age=", b.st_expires);
        }
    }
    if b.st_has_domain {
        var d: u8[>..<] = [];
        http_eval_cv(r, b.st_domain, d);
        if d.len > 0 { format(v, "; domain=", d); }
    }
    if b.st_httponly { v.append("; httponly"); }
    if b.st_secure { v.append("; secure"); }
    if b.st_has_samesite {
        var ss: u8[>..<] = [];
        http_eval_cv(r, b.st_samesite, ss);
        if !b.st_samesite_lit && ss.len > 0 && !up_samesite_ok(ss) { ss.clear(); ss.append("strict"); }
        if ss.len > 0 { format(v, "; samesite=", ss); }
    }
    v.append(hs(b.st_path));
    if idx >= 0 && idx < r.oh_n {
        oh_set_val(r, idx, v);
        return;
    }
    idx = oh_push(r, "Set-Cookie", v);
}

// ngx_http_upstream_sticky_learn_peer
fn ust_learn(r: Req&, s: UpSel&, id: RStr) {
    if s.ub < 0 { return; }
    let b .= up_blocks[s.ub];
    if b.st_zone < 0 || s.psid.len == 0 { return; }
    var sess: u8[>..<] = [];
    var create = false;
    if ust_get_id(r, b.st_create_start, b.st_create_n, sess) { create = true; }
    else if id.len > 0 { sess.append(rq_s(r, id)); }
    else { return; }
    var key: u8[16] = [0; 16];
    hio_digest(0, sess, key);
    let z = lz_zones[b.st_zone].shm;
    let slots = lz_zones[b.st_zone].size / ST_SLOT;
    if z < 0 || slots <= 0 { return; }
    let now = ht_ms;
    for attempt in 16 {
        var slot = -1;
        var ver: i64 = -1;
        var rec: u8[72] = [0; 72];
        var free = -1;
        var fver: i64 = -1;
        var oldest = -1;
        var over: i64 = -1;
        var olast: i64 = 0;
        let start = (siphash13(lz_zones[b.st_zone].k0, lz_zones[b.st_zone].k1, key[..]) % (slots as u64)) as i64;
        let w = if slots < ST_WINDOW { slots } else { ST_WINDOW };
        for k in w {
            let i = (start + k) % slots;
            var x: u8[72] = [0; 72];
            let v = shm_read(z, i * ST_SLOT, x);
            if v < 0 { continue; }
            let last = ust_get(x, 16);
            let live = last != 0 && now - last <= b.st_timeout;
            if live && x[..16] == key[..] { slot = i; ver = v; rec = x; break; }
            if !live && free < 0 { free = i; fver = v; }
            if live && (oldest < 0 || last < olast) { oldest = i; over = v; olast = last; }
        }
        if slot >= 0 {
            // reused for another server, or touched
            ust_put(rec, 16, now);
            ust_put(rec, 24, s.psid.len);
            for k in 32 { rec[32 + k] = if k < s.psid.len { s.psid[k] } else { 0 }; }
            if shm_write_if(z, slot * ST_SLOT, ver, rec) >= 0 { return; }
            continue;
        }
        if !create { return; }
        if free < 0 { free = oldest; fver = over; }
        if free < 0 { return; }
        var n: u8[72] = [0; 72];
        for k in 16 { n[k] = key[k]; }
        ust_put(n, 16, now);
        ust_put(n, 24, s.psid.len);
        for k in s.psid.len { n[32 + k] = s.psid[k]; }
        if shm_write_if(z, free * ST_SLOT, fver, n) >= 0 { return; }
    }
}

// ngx_http_upstream_sticky_sess_lookup: the server ID of a live session
fn ust_lookup(b: UpBlock&, sess: const u8[:], sid: u8[..32]&) -> bool {
    var key: u8[16] = [0; 16];
    hio_digest(0, sess, key);
    let z = lz_zones[b.st_zone].shm;
    let slots = lz_zones[b.st_zone].size / ST_SLOT;
    if z < 0 || slots <= 0 { return false; }
    let now = ht_ms;
    let start = (siphash13(lz_zones[b.st_zone].k0, lz_zones[b.st_zone].k1, key[..]) % (slots as u64)) as i64;
    let w = if slots < ST_WINDOW { slots } else { ST_WINDOW };
    for k in w {
        let i = (start + k) % slots;
        var x: u8[72] = [0; 72];
        if shm_read(z, i * ST_SLOT, x) < 0 { continue; }
        let last = ust_get(x, 16);
        if last == 0 || now - last > b.st_timeout || x[..16] != key[..] { continue; }
        var l = ust_get(x, 24);
        if l < 0 { l = 0; }
        if l > 32 { l = 32; }
        sid.clear();
        for j in l { sid.push(x[32 + j]); }
        return true;
    }
    return false;
}

fn ust_h(key: u8[16]&) -> u64 {
    var v: u64 = 0;
    for k in 8 { v |= (key[k] as u64) << (8 * k); }
    return v;
}
fn ust_get(b: u8[72]&, at: i64) -> i64 {
    var v: u64 = 0;
    for k in 8 { v |= (b[at + k] as u64) << (8 * k); }
    return v as! i64;
}
fn ust_put(b: u8[72]&, at: i64, v: i64) {
    let u = v as! u64;
    for k in 8 { b[at + k] = ((u >> (8 * k)) & 255) as u8; }
}
