// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The HTTP cache (ngx_http_file_cache.c and the cache parts of ngx_http_upstream.c), shared by every upstream module.
//
// Keys zone (one shared zone per cache, made by the master before fork, kept across reloads): a 64-byte header
// ([0] bytes on disk, [8] entries, [16] warm: the loader has run, 0 while cold) and 128-byte seqlock records, one per
// entry: [version][k0 k1 flags uses count error valid_msec uniq expire valid_sec body_start fs_size lock_time hver].
// An entry lives in a window of CZ_WIN records from its key's hash; every change is an optimistic read-modify-write
// of one record (shm_read / shm_write_if), so no Goose code runs under a lock and a crashed worker leaves no lock.
//
// Cache file: a fixed CF_HDR-byte header (magic, validity times, offsets, ETag, Vary and the variant hash), then
// "\nKEY: <key>\n", then the response head as HTTP/1.x text, then the body. It is written to a temporary file next to
// its final name and renamed into place when complete; a reader validates the header and the key before use.
import std;
import core.sys;
import core.errlog;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hfile;
import http.haccess;
import http.hdav;
import http.hautoindex;
import http.hproxy;
import http.hsub;
import http.hcharset;
import http.hfilter;
import conf.http_conf;
import conf.http_limit;
import conf.http_upstream;
import conf.http_cache;
import upstream.uengine;

extern fn cio_fs_avail(path: const u8[:]) -> i64;
extern fn cio_open_rw(path: const u8[:]) -> i32;
extern fn cio_dup(fd: i32) -> i32;

let CZ_HDR = 64;
let CZ_SLOT = 128;
let CZ_PAY = 112;
let CZ_WIN = 16;
let NF_USED: i64 = 1;
let NF_EXISTS: i64 = 2;
let NF_UPDATING: i64 = 4;
let NF_DELETING: i64 = 8;
let NF_MASK: i64 = 15;

// Bits 32..63 of CzNode.flags hold the updating worker's pid while NF_UPDATING is set,
// allowing immediate recovery (and leaked refcount reclamation) if the updating worker is SIGKILLed.
fn uc_updater_dead(flags: i64) -> bool {
    let pid = ((flags as! u64) >> 32) as i32;
    return pid > 0 && proc_kill(pid, 0) == -3;
}
fn uc_updating_flags(flags: i64) -> i64 {
    return (flags & NF_MASK) | NF_UPDATING | ((proc_getpid() as! u64) << 32) as! i64;
}

// $upstream_cache_status values (NGX_HTTP_CACHE_*)
let CS_MISS = 1;
let CS_BYPASS = 2;
let CS_EXPIRED = 3;
let CS_STALE = 4;
let CS_UPDATING = 5;
let CS_REVALIDATED = 6;
let CS_HIT = 7;
let CS_SCARCE = 8;

// results of uc_cache / uc_open (a positive value is a cached error status)
let UCR_DECLINED = 0;
let UCR_OK = -1;
let UCR_BUSY = -2;
let UCR_ERROR = -3;
let UCR_SCARCE = -4;
let UCR_STALE = -5;
let UCR_UPDATING = -6;
let UCR_AGAIN = -7;

let CF_HDR = 400;
let CF_MAGIC: i64 = 0x0000000143584E47;   // "GNXC", version 1

struct CzNode {
    k0: i64 = 0, k1: i64 = 0, flags: i64 = 0, uses: i64 = 0, count: i64 = 0, error: i64 = 0, valid_msec: i64 = 0,
    uniq: i64 = 0, expire: i64 = 0, valid_sec: i64 = 0, body_start: i64 = 0, fs_size: i64 = 0, lock_time: i64 = 0, hver: i64 = 0,
}

// The request's cache state (ngx_http_cache_t plus u->cache_status, u->cacheable, r->cached).
struct UpCache {
    path: i64 = -1,                  // cc_paths index; -1: no cache for this request (r->cache == NULL)
    made: bool = false,              // the cache state was set up (r->cache != NULL)
    status: i64 = 0,                 // u->cache_status
    cacheable: bool = false,         // u->cacheable
    cached: bool = false,            // r->cached: the response comes from the cache file
    get: bool = false,               // HEAD sent as GET (cache_convert_head)
    key: u8[16] = [0; 16], main: u8[16] = [0; 16], variant: u8[16] = [0; 16],
    keytext: RStr = RStr {},
    slot: i64 = -1, held: bool = false,   // c->node and whether this request counts in it
    min_uses: i64 = 1, exists: bool = false, error: i64 = 0, uniq: i64 = 0, temp_file: bool = false,
    updating: bool = false, updated: bool = false, lock_time: i64 = 0,
    lock: bool = false, lock_timeout: i64 = 0, lock_age: i64 = 0, wait_time: i64 = 0, waiting: bool = false,
    fd: i32 = -1, length: i64 = 0, fs_size: i64 = 0,
    valid_sec: i64 = 0, updating_sec: i64 = 0, error_sec: i64 = 0, last_modified: i64 = -1, date: i64 = 0, valid_msec: i64 = 0,
    header_start: i64 = 0, body_start: i64 = 0, buffer_size: i64 = 0,
    etag: RStr = RStr {}, vary: RStr = RStr {}, secondary: bool = false, update_variant: bool = false,
    background: bool = false, bg_pending: bool = false, stale_updating: bool = false, stale_error: bool = false,
    no_cache: bool = false, expired: bool = false, xa_seen: bool = false,   // headers_in.no_cache / expired / x_accel_expires
    tfd: i32 = -1, tlen: i64 = 0, tmp: u8[..512] = [], file: u8[..512] = [],
    hver: i64 = 0,                   // the entry's file version (uc_fdc)
    fdc: i64 = -1,                   // the descriptor cache entry the file came from (c.fd is made from it when needed)
}

var cz_b: u8[>..<] = [];
var uc_tmp: u8[>..<] = [];
var uc_rbuf: u8[>..<] = [];
var uc_seq: i64 = 0;

// ---- the keys zone ----
fn cz_shm(pi: i64) -> i32 { return lz_zones[cc_paths[pi].zone].shm; }
fn cz_nslots(pi: i64) -> i64 { return (lz_zones[cc_paths[pi].zone].size - CZ_HDR) / CZ_SLOT; }
fn cz_cold(pi: i64) -> bool { return shm_load(cz_shm(pi), 16) == 0; }

fn cz_g(at: i64) -> i64 {
    var v: u64 = 0;
    for k in 8 { v |= (cz_b[at + k] as u64) << (8 * k); }
    return v as! i64;
}
fn cz_p(at: i64, v: i64) {
    let u = v as! u64;
    for k in 8 { cz_b[at + k] = ((u >> (8 * k)) & 255) as u8; }
}

// Reads record slot into n: its version, or -1.
fn cz_get(pi: i64, slot: i64, n: CzNode&) -> i64 {
    if cz_b.len != CZ_PAY { cz_b.resize(CZ_PAY, 0); }
    let v = shm_read(cz_shm(pi), CZ_HDR + slot * CZ_SLOT, cz_b[..]);
    if v < 0 { return -1; }
    n.k0 = cz_g(0); n.k1 = cz_g(8); n.flags = cz_g(16); n.uses = cz_g(24); n.count = cz_g(32); n.error = cz_g(40);
    n.valid_msec = cz_g(48); n.uniq = cz_g(56); n.expire = cz_g(64); n.valid_sec = cz_g(72); n.body_start = cz_g(80);
    n.fs_size = cz_g(88); n.lock_time = cz_g(96); n.hver = cz_g(104);
    return v;
}
// Writes n to record slot if its version is still ver.
fn cz_put(pi: i64, slot: i64, ver: i64, n: CzNode&) -> bool {
    if cz_b.len != CZ_PAY { cz_b.resize(CZ_PAY, 0); }
    cz_p(0, n.k0); cz_p(8, n.k1); cz_p(16, n.flags); cz_p(24, n.uses); cz_p(32, n.count); cz_p(40, n.error);
    cz_p(48, n.valid_msec); cz_p(56, n.uniq); cz_p(64, n.expire); cz_p(72, n.valid_sec); cz_p(80, n.body_start);
    cz_p(88, n.fs_size); cz_p(96, n.lock_time); cz_p(104, n.hver);
    return shm_write_if(cz_shm(pi), CZ_HDR + slot * CZ_SLOT, ver, cz_b[..]) >= 0;
}

fn uc_k(key: const u8[16], at: i64) -> i64 {
    var v: u64 = 0;
    for k in 8 { v |= (key[at + k] as u64) << (8 * k); }
    return v as! i64;
}

fn cz_home(pi: i64, k0: i64) -> i64 { return ((k0 as! u64) % (cz_nslots(pi) as u64)) as i64; }

// The record holding key (k0, k1), or -1.
fn cz_find(pi: i64, k0: i64, k1: i64) -> i64 {
    let ns = cz_nslots(pi);
    let h = cz_home(pi, k0);
    var n = CzNode {};
    for w in CZ_WIN {
        let s = (h + w) % ns;
        if cz_get(pi, s, n) < 0 { continue; }
        if (n.flags & NF_USED) != 0 && n.k0 == k0 && n.k1 == k1 { return s; }
    }
    return -1;
}

// The cache file name of a key: path/levels/hex (ngx_create_hashed_filename: the levels are the last hex digits).
fn uc_name_of(pi: i64, k0: i64, k1: i64, out: u8[..512]&) {
    let P .= cc_paths[pi];
    var hex: u8[..32] = [];
    for half in 2 {
        let v = (if half == 0 { k0 } else { k1 }) as! u64;
        for b in 8 { format_int(hex, ((v >> (8 * b)) & 255) as i64, 16, 2, '0'); }
    }
    out.clear();
    out.append(hs(P.path));
    var pos = 32;
    for li in P.nlev {
        let l = if li == 0 { P.l0 } else if li == 1 { P.l1 } else { P.l2 };
        pos -= l;
        out.push('/');
        out.append(hex[pos..pos + l]);
    }
    out.push('/');
    out.append(hex[..]);
}

// Removes the file of an entry being dropped (ngx_http_file_cache_delete).
fn cz_drop_file(pi: i64, n: CzNode&) {
    if (n.flags & NF_EXISTS) == 0 { return; }
    var p: u8[..512] = [];
    uc_name_of(pi, n.k0, n.k1, p);
    shm_add(cz_shm(pi), 0, -n.fs_size);
    let rc = uio_unlink(p);
    if rc < 0 && -rc != 2 {
        var m: u8[>..] = [];
        format(m, "unlink() \"", p, "\" failed");
        hl_core(3, -rc, m);
    }
}

// A cycle-level error line (no request): level as NGINX numbers them (2 alert, 3 crit, 4 error).
fn hl_core(level: i64, err: i64, msg: const u8[:]) {
    var m: u8[>..] = [];
    m.append(msg);
    if err > 0 { format(m, " (", err, ": "); io_strerror(err as i32, m); m.push(')'); }
    elog(if level <= 2 { L_ALERT } else if level == 3 { 5 } else { L_ERR }, m);
}

// A new record for (k0, k1) with one use and one user, or -1 when the window has no free or idle entry.
fn cz_insert(pi: i64, k0: i64, k1: i64) -> i64 {
    let ns = cz_nslots(pi);
    let h = cz_home(pi, k0);
    var n = CzNode {};
    for tries in 8 {
        var free = -1;
        var fver: i64 = -1;
        var victim = -1;
        var vver: i64 = -1;
        var vexp: i64 = 0;
        var vn = CzNode {};
        for w in CZ_WIN {
            let s = (h + w) % ns;
            let v = cz_get(pi, s, n);
            if v < 0 { continue; }
            if (n.flags & NF_USED) == 0 { if free < 0 { free = s; fver = v; } continue; }
            if n.count == 0 && (n.flags & NF_DELETING) == 0 && (victim < 0 || n.expire < vexp) {
                victim = s; vver = v; vexp = n.expire; vn = n;
            }
        }
        var s = free;
        var ver = fver;
        if s < 0 && victim >= 0 { s = victim; ver = vver; }
        if s < 0 { return -1; }
        var nn = CzNode { k0: k0, k1: k1, flags: NF_USED, uses: 1, count: 1, expire: uc_sat(ht_sec, cc_paths[pi].inactive) };
        if s == victim && free < 0 {
            // forced expire of the least recently used idle entry of the window
            if !cz_put(pi, s, ver, nn) { continue; }
            cz_drop_file(pi, vn);
            return if cz_dedupe(pi, s, k0, k1) { -2 } else { s };
        }
        if !cz_put(pi, s, ver, nn) { continue; }
        shm_add(cz_shm(pi), 8, 1);
        return if cz_dedupe(pi, s, k0, k1) { -2 } else { s };
    }
    return -1;
}

// Clears an entry nobody uses (not the file).
fn cz_clear(pi: i64, slot: i64, ver: i64) -> bool {
    var n = CzNode {};
    if !cz_put(pi, slot, ver, n) { return false; }
    shm_add(cz_shm(pi), 8, -1);
    return true;
}

// ---- the request side ----
fn uc_pred(r: Req&, start: i64, n: i64) -> bool {
    for i in n {
        uc_tmp.clear();
        http_eval_cv(r, hc_items[start + i].cv, uc_tmp);
        if uc_tmp.len > 0 && !(uc_tmp.len == 1 && uc_tmp[0] == '0') { return true; }
    }
    return false;
}

fn uc_valid(C: CcLoc&, status: i64) -> i64 {
    for i in C.valid_n {
        let v = cc_valids[C.valid_start + i];
        if v.status == 0 || v.status == status { return v.valid; }
    }
    return 0;
}

// The default proxy key: the scheme and proxy_host, then the URI as sent upstream (ngx_http_proxy_create_key).
fn uc_proxy_key(r: Req&, u: UpCtx&, out: u8[>..<]&) {
    out.append(if u.ssl_on { "https://" } else { "http://" });
    px_host_header(r, u, out);
    let upart = px_uri_part(r, u);
    if u.px.v_vars && upart.len > 0 { out.append(upart); return; }
    if upart.len == 0 && r.valid_unparsed_uri && r.unparsed_len > 0 {
        out.append(rq_in(r)[r.unparsed_start..r.unparsed_start + r.unparsed_len]);
        return;
    }
    let uri = rq_s(r, r.uri);
    var loc_len: i64 = 0;
    if r.valid_location && upart.len > 0 {
        let ln = hs(hc_locs[u.loc].px.pass_loc).len;
        loc_len = if ln < uri.len { ln } else { uri.len };
    }
    if r.valid_location { out.append(upart); }
    if r.quoted_uri || r.internal { hx_escape_uri(out, uri[loc_len..]); } else { out.append(uri[loc_len..]); }
    if r.args.len > 0 { out.push('?'); out.append(rq_s(r, r.args)); }
}

fn uc_md5(data: const u8[:], out: u8[16]&) {
    var d: u8[>..<] = [];
    d.resize(16, 0);
    hio_digest(0, data, d[..]);
    for i in 16 { out[i] = d[i]; }
}

fn uc_mod_kind(m: i64) -> i64 {
    return match m { UM_FASTCGI => LZ_CACHE_FCGI, UM_UWSGI => LZ_CACHE_UWSGI, UM_SCGI => LZ_CACHE_SCGI, _ => LZ_CACHE_PROXY };
}
fn uc_mod_prefix(m: i64) -> u8[:] {
    return match m { UM_FASTCGI => "fastcgi", UM_UWSGI => "uwsgi", UM_SCGI => "scgi", _ => "proxy" };
}

// ngx_http_upstream_cache: see the UCR_* results.
fn uc_cache(r: Req&, u: UpCtx&) -> i64 {
    let C .= um_conf(u).cc;
    if !u.cc.made {
        if C.on == 0 || (r.method & C.methods) == 0 { return UCR_DECLINED; }
        var pi = C.path;
        if C.on == 2 {
            uc_tmp.clear();
            http_eval_cv(r, C.cv, uc_tmp);
            if uc_tmp.len == 0 || uc_tmp[..] == "off" { return UCR_DECLINED; }
            pi = cc_find(uc_mod_kind(u.module), uc_tmp);
            if pi < 0 {
                hl_req_error(r, 4, -1, str("cache \"", uc_tmp, "\" not found"));
                return UCR_ERROR;
            }
        }
        u.cc = UpCache {};
        var c .= u.cc;
        c.get = r.method == M_HEAD && u.module == UM_PROXY && C.convert_head;
        var k: u8[>..<] = [];
        if C.has_key { http_eval_cv(r, C.key, k); }
        else if u.module == UM_PROXY { uc_proxy_key(r, u, k); }
        c.keytext = rq_add(r, k);
        uc_md5(k, c.key);
        c.main = c.key;
        c.header_start = CF_HDR + 6 + k.len + 1;
        let bsz = um_conf(u).buffer_size;
        if c.header_start + 256 > bsz {
            hl_req_error(r, 4, -1, str(uc_mod_prefix(u.module), "_buffer_size ", bsz,
                " is not enough for cache key, it should be increased to at least ", (c.header_start + 256 + 1023) / 1024 * 1024));
            return UCR_DECLINED;
        }
        c.made = true;
        c.path = pi;
        c.cacheable = true;
        c.body_start = bsz;
        c.min_uses = C.min_uses;
        if uc_pred(r, C.bypass_start, C.bypass_n) {
            c.status = CS_BYPASS;
            return UCR_DECLINED;
        }
        c.lock = C.lock;
        c.lock_timeout = C.lock_timeout;
        c.lock_age = C.lock_age;
        c.status = CS_MISS;
    }
    var c .= u.cc;
    var rc = uc_open(r, u);
    if rc == UCR_STALE {
        if ((C.use_stale & FT_UPDATING) != 0 || c.stale_updating) && !uc_bg(r) && C.bg_update {
            // a subrequest makes it once its own response is under way: the posted background subrequest must not
            // run between this request and its deferred output (the response being built is global state)
            if r.sr >= 0 { c.bg_pending = true; c.background = true; c.status = CS_STALE; rc = UCR_OK; }
            else if uc_background(r, u) { c.background = true; c.status = CS_STALE; rc = UCR_OK; } else { rc = UCR_ERROR; }
        }
    } else if rc == UCR_UPDATING {
        if ((C.use_stale & FT_UPDATING) != 0 || c.stale_updating) && !uc_bg(r) { c.status = CS_UPDATING; rc = UCR_OK; }
        else { rc = UCR_STALE; }
    } else if rc == UCR_OK {
        c.status = CS_HIT;
    }
    if rc == UCR_OK { return UCR_OK; }
    if rc == UCR_STALE {
        c.valid_sec = 0; c.updating_sec = 0; c.error_sec = 0;
        c.status = CS_EXPIRED;
    } else if rc == UCR_SCARCE {
        c.cacheable = false;
    } else if rc == UCR_AGAIN {
        return UCR_BUSY;
    } else if rc == UCR_ERROR {
        return UCR_ERROR;
    } else if rc > 0 {
        c.status = CS_HIT;   // a cached error status
        return rc;
    }
    // the file is not served: it is not kept open
    if !c.cached && c.fd >= 0 { io_close(c.fd); c.fd = -1; }
    if uc_check_range(r, u) == false { c.cacheable = false; }
    c.cached = false;
    return UCR_DECLINED;
}

// ngx_http_upstream_cache_check_range: false when a range request starts beyond cache_max_range_offset.
fn uc_check_range(r: Req&, u: UpCtx&) -> bool {
    let max = um_conf(u).cc.max_range;
    if r.h_range.off < 0 || !u.cc.cacheable || max == CC_MAX_OFF { return true; }
    if max == 0 { return false; }
    let v = rq_hv(r, r.h_range);
    if v.len < 7 || !hp_ieq(v[..6], "bytes=") { return true; }
    var p = 6;
    while p < v.len && v[p] == ' ' { p++; }
    if p < v.len && v[p] == '-' { return false; }
    var off: i64 = 0;
    while p < v.len && v[p] >= '0' && v[p] <= '9' {
        // ngx_atoof gives NGX_ERROR (-1) on overflow: below any offset limit
        if off > 922337203685477579 { off = -1; break; }
        off = off * 10 + (v[p] - '0');
        p++;
    }
    return off < max;
}

// ngx_http_file_cache_exists: 1 usable entry, 0 a new (or renewed) entry, -1 not used enough yet, -2 error.
fn uc_exists(r: Req&, u: UpCtx&) -> i64 {
    var c .= u.cc;
    let pi = c.path;
    let k0 = uc_k(c.key, 0);
    let k1 = uc_k(c.key, 8);
    var n = CzNode {};
    loop {
        var s = c.slot;
        if s < 0 { s = cz_find(pi, k0, k1); }
        if s < 0 {
            s = cz_insert(pi, k0, k1);
            if s == -2 { continue; }   // another worker made the record first: use it
            if s < 0 {
                hl_core(2, -1, str("could not allocate node in cache keys zone \"", hs(lz_zones[cc_paths[pi].zone].name), "\""));
                return -2;
            }
            c.slot = s; c.held = true; c.uniq = 0; c.error = 0;
            return 0;
        }
        let ver = cz_get(pi, s, n);
        if ver < 0 || (n.flags & NF_USED) == 0 || n.k0 != k0 || n.k1 != k1 { c.slot = -1; c.held = false; continue; }
        var rc: i64 = 0;
        if !c.held { n.uses++; n.count++; }
        var renew = false;
        if n.error != 0 {
            if n.valid_sec < ht_sec { renew = true; } else { rc = 1; }
        } else if (n.flags & NF_EXISTS) != 0 || n.uses >= c.min_uses {
            rc = 1;
        } else {
            rc = -1;
        }
        if renew {
            n.valid_msec = 0; n.error = 0; n.flags &= ~NF_EXISTS; n.valid_sec = 0; n.uniq = 0; n.body_start = 0; n.fs_size = 0;
            rc = 0;
        }
        n.expire = uc_sat(ht_sec, cc_paths[pi].inactive);
        if !cz_put(pi, s, ver, n) { continue; }
        c.slot = s;
        c.held = true;
        if rc == 1 {
            c.exists = (n.flags & NF_EXISTS) != 0;
            if n.body_start != 0 && !c.update_variant { c.body_start = n.body_start; }
        }
        c.uniq = n.uniq;
        c.hver = n.hver;
        c.error = n.error;
        return rc;
    }
}

fn uc_ensure_file(c: UpCache&) {
    if c.file.len == 0 { uc_name_of(c.path, uc_k(c.key, 0), uc_k(c.key, 8), c.file); }
}

// ngx_http_file_cache_open
recursive fn uc_open(r: Req&, u: UpCtx&) -> i64 {
    var c .= u.cc;
    c.buffer_size = c.body_start;
    let rc = uc_exists(r, u);
    if rc == -2 { return UCR_ERROR; }
    if rc == -1 { return UCR_SCARCE; }
    var test = false;
    var rv = UCR_DECLINED;
    if rc == 1 {
        if c.error != 0 { return c.error; }
        c.temp_file = true;
        test = c.exists;
    } else {
        test = cz_cold(c.path);
        if c.min_uses > 1 {
            if !test { return UCR_SCARCE; }
            rv = UCR_SCARCE;
        } else {
            c.temp_file = true;
        }
    }
    if test {
        let hit = uc_fdc_get(c);
        if hit >= 0 { return uc_read(r, u); }
        uc_ensure_file(c);
        let fd = hio_open_read(c.file);
        if fd < 0 {
            if -fd != 2 && -fd != 20 {
                hl_req_error(r, 3, -fd, str("open() \"", c.file, "\" failed"));
                return UCR_ERROR;
            }
        } else {
            var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
            hio_fstat(fd, st);
            if c.fd >= 0 { io_close(c.fd); }
            c.fd = fd;
            c.uniq = st.ino as! i64;
            c.length = st.size;
            c.fs_size = (st.size + 4095) / 4096 * 4096;
            let rrc = uc_read(r, u);
            if (rrc == UCR_OK || rrc == UCR_STALE || rrc == UCR_UPDATING) && !r.sl_on && !r.sl_sub && r.sl_range.len == 0 { uc_fdc_put(c); }
            return rrc;
        }
    }
    if rv == UCR_DECLINED { return uc_lock(r, u); }
    return rv;
}

fn uc_g(b: const u8[:], at: i64) -> i64 {
    var v: u64 = 0;
    for k in 8 { v |= (b[at + k] as u64) << (8 * k); }
    return v as! i64;
}
fn uc_p(b: u8[>..<]&, at: i64, v: i64) {
    let x = v as! u64;
    for k in 8 { b[at + k] = ((x >> (8 * k)) & 255) as u8; }
}

// ngx_http_file_cache_read: the file header into uc_rbuf, validated.
recursive fn uc_read(r: Req&, u: UpCtx&) -> i64 {
    var c .= u.cc;
    var want = c.body_start;
    if want < 0 || c.length < 0 {
        uc_ensure_file(c);
        hl_req_error(r, 3, -1, str("cache file \"", c.file, "\" is too small"));
        return UCR_DECLINED;
    }
    if want > c.length { want = c.length; }
    if c.length <= FDC_HMAX && c.length > want { want = c.length; }   // a small file is read whole (the descriptor cache keeps it)
    var n: i64 = 0;
    if uc_pre >= 0 {
        n = if uc_pre < want { uc_pre } else { want };   // the head the descriptor cache kept
        uc_pre = -1;
    } else {
        uc_rbuf.resize(want, 0);
    }
    while n < want && uc_rbuf.len == want {
        let k = hio_pread(uc_fd(c), uc_rbuf[n..want], n);
        if k < 0 { uc_ensure_file(c); hl_req_error(r, 3, -k, str("pread() \"", c.file, "\" failed")); return UCR_ERROR; }
        if k == 0 { break; }
        n += k;
    }
    if n < c.header_start {
        uc_ensure_file(c);
        hl_req_error(r, 3, -1, str("cache file \"", c.file, "\" is too small"));
        return UCR_DECLINED;
    }

    if uc_g(uc_rbuf, 0) != CF_MAGIC {
        uc_ensure_file(c);
        hl_req_error(r, 7, -1, str("cache file \"", c.file, "\" version mismatch"));
        return UCR_DECLINED;
    }
    let key = rq_s(r, c.keytext);
    if uc_g(uc_rbuf, 56) != c.header_start || !(uc_rbuf[CF_HDR + 6..CF_HDR + 6 + key.len] == key) {
        uc_ensure_file(c);
        hl_req_error(r, 3, -1, str("cache file \"", c.file, "\" has md5 collision"));
        return UCR_DECLINED;
    }
    let bs = uc_g(uc_rbuf, 64);
    if bs > c.body_start || bs > n || bs < c.header_start {
        uc_ensure_file(c);
        hl_req_error(r, 3, -1, str("cache file \"", c.file, "\" has too long header"));
        return UCR_DECLINED;
    }
    let vlen = uc_rbuf[209] as i64;
    if vlen > 128 {
        uc_ensure_file(c);
        hl_req_error(r, 3, -1, str("cache file \"", c.file, "\" has incorrect vary length"));
        return UCR_DECLINED;
    }
    if vlen > 0 {
        uc_vary_hash(r, u, uc_rbuf[210..210 + vlen], c.variant);
        var same = true;
        for i in 16 { if c.variant[i] != uc_rbuf[338 + i] { same = false; } }
        if !same { return uc_reopen(r, u); }
    }
    c.valid_sec = uc_g(uc_rbuf, 8); c.updating_sec = uc_g(uc_rbuf, 16); c.error_sec = uc_g(uc_rbuf, 24);
    c.last_modified = uc_g(uc_rbuf, 32); c.date = uc_g(uc_rbuf, 40); c.valid_msec = uc_g(uc_rbuf, 48);
    c.body_start = bs;
    let elen = uc_rbuf[80] as i64;
    if elen > 128 {
        uc_ensure_file(c);
        hl_req_error(r, 3, -1, str("cache file \"", c.file, "\" has incorrect etag length"));
        return UCR_DECLINED;
    }
    c.etag = rq_add(r, uc_rbuf[81..81 + elen]);
    c.cached = true;
    let pi = c.path;
    if cz_cold(pi) {
        var nd = CzNode {};
        loop {
            let ver = cz_get(pi, c.slot, nd);
            if ver < 0 || (nd.flags & NF_EXISTS) != 0 { break; }
            nd.uses = 1; nd.body_start = c.body_start; nd.flags |= NF_EXISTS; nd.uniq = c.uniq; nd.fs_size = c.fs_size;
            nd.hver = uc_new_hver();
            if cz_put(pi, c.slot, ver, nd) { shm_add(cz_shm(pi), 0, c.fs_size); c.hver = nd.hver; break; }
        }
    }
    if c.valid_sec < ht_sec {
        c.stale_updating = uc_sat(c.valid_sec, c.updating_sec) >= ht_sec;
        c.stale_error = uc_sat(c.valid_sec, c.error_sec) >= ht_sec;
        var nd = CzNode {};
        loop {
            let ver = cz_get(pi, c.slot, nd);
            if ver < 0 { return UCR_STALE; }
            if (nd.flags & NF_UPDATING) != 0 {
                if !uc_updater_dead(nd.flags) { return UCR_UPDATING; }
                if nd.count > 1 { nd.count--; }
            }
            nd.flags = uc_updating_flags(nd.flags);
            if cz_put(pi, c.slot, ver, nd) {
                c.updating = true;
                c.lock_time = nd.lock_time;
                return UCR_STALE;
            }
        }
    }
    return UCR_OK;
}

// The variant of a Vary value: md5 over the main key and each named request header (ngx_http_file_cache_vary).
var uc_vb: u8[>..<] = [];
var uc_vname: u8[>..<] = [];
var uc_vmult: bool = false;
var uc_vnorm: bool = false;
fn uc_vary_hash(r: Req&, u: UpCtx&, vary: const u8[:], out: u8[16]&) {
    uc_vb.clear();
    for i in 16 { uc_vb.push(u.cc.main[i]); }
    var low: u8[>..<] = [];
    for ch in vary { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
    var p = 0;
    while p < low.len {
        while p < low.len && (low[p] == ' ' || low[p] == ',') { p++; }
        let s = p;
        while p < low.len && low[p] != ',' && low[p] != ' ' { p++; }
        if p == s { break; }
        uc_vname.clear();
        uc_vname.append(low[s..p]);
        uc_vb.append(low[s..p]);
        uc_vb.push(':');
        uc_vmult = false;
        uc_vnorm = up_ieq(uc_vname, "accept-charset") || up_ieq(uc_vname, "accept-encoding") || up_ieq(uc_vname, "accept-language");
        hv_headers(r) { hn, hval =>
            if hn.len == uc_vname.len && up_ieq(hn, uc_vname) {
                if !uc_vnorm {
                    if uc_vmult { uc_vb.push(','); }
                    uc_vb.append(hval);
                    uc_vmult = true;
                } else {
                    var q = 0;
                    while q < hval.len {
                        while q < hval.len && (hval[q] == ' ' || hval[q] == ',') { q++; }
                        let st = q;
                        while q < hval.len && hval[q] != ',' && hval[q] != ' ' { q++; }
                        if q == st { break; }
                        if uc_vmult { uc_vb.push(','); }
                        uc_vb.append(hval[st..q]);
                        uc_vmult = true;
                    }
                }
            }
        };
        uc_vb.append("\r\n");
    }
    uc_md5(uc_vb, out);
}

// ngx_http_file_cache_reopen: the file is for another variant; look again under the variant key.
recursive fn uc_reopen(r: Req&, u: UpCtx&) -> i64 {
    var c .= u.cc;
    if c.secondary {
        uc_ensure_file(c);
        hl_req_error(r, 3, -1, str("cache file \"", c.file, "\" has incorrect vary hash"));
        return UCR_DECLINED;
    }
    uc_node_release(c, false);
    c.secondary = true;
    c.body_start = c.buffer_size;
    c.key = c.variant;
    c.file.clear();
    if c.fd >= 0 { io_close(c.fd); c.fd = -1; }
    return uc_open(r, u);
}

// count-- on the held entry (and updating cleared when asked).
fn uc_node_release(c: UpCache&, clear_updating: bool) {
    if c.slot < 0 || !c.held { c.slot = -1; c.held = false; return; }
    var n = CzNode {};
    loop {
        let ver = cz_get(c.path, c.slot, n);
        if ver < 0 || n.k0 != uc_k(c.key, 0) || n.k1 != uc_k(c.key, 8) { break; }   // (not this key's record any more)
        n.count--;
        if clear_updating && c.updating && n.lock_time == c.lock_time && (((n.flags as! u64) >> 32) as i32 == proc_getpid()) {
            n.flags &= NF_MASK & ~NF_UPDATING;
        }
        if cz_put(c.path, c.slot, ver, n) { break; }
    }
    if clear_updating { c.updating = false; }
    c.slot = -1;
    c.held = false;
}

// ngx_http_file_cache_lock
fn uc_lock(r: Req&, u: UpCtx&) -> i64 {
    var c .= u.cc;
    if !c.lock { return UCR_DECLINED; }
    let now = ht_mono;
    var n = CzNode {};
    loop {
        let ver = cz_get(c.path, c.slot, n);
        if ver < 0 || n.k0 != uc_k(c.key, 0) || n.k1 != uc_k(c.key, 8) { break; }   // (not this key's record any more)
        if (n.flags & NF_UPDATING) != 0 && n.lock_time - now > 0 && !uc_updater_dead(n.flags) { break; }
        if (n.flags & NF_UPDATING) != 0 && uc_updater_dead(n.flags) && n.count > 1 { n.count--; }
        n.flags = uc_updating_flags(n.flags);
        n.lock_time = uc_sat(now, c.lock_age);
        if cz_put(c.path, c.slot, ver, n) { c.updating = true; c.lock_time = n.lock_time; break; }
    }
    if c.updating { return UCR_DECLINED; }
    if c.lock_timeout == 0 { return UCR_SCARCE; }
    c.waiting = true;
    if c.wait_time == 0 { c.wait_time = uc_sat(now, c.lock_timeout); }
    return UCR_AGAIN;
}

// The delay before the next look at a cache lock (at most 500 ms).
fn uc_lock_delay(u: UpCtx&) -> i64 {
    var c .= u.cc;
    var t = c.wait_time - ht_mono;
    var n = CzNode {};
    if cz_get(c.path, c.slot, n) >= 0 && (n.flags & NF_UPDATING) != 0 {
        let lt = n.lock_time - ht_mono;
        if lt < t { t = lt; }
    }
    if t > 500 { t = 500; }
    if t < 1 { t = 1; }
    return t;
}

// ngx_http_file_cache_lock_wait: true when the wait is over.
fn uc_lock_wait(r: Req&, u: UpCtx&) -> bool {
    var c .= u.cc;
    let now = ht_mono;
    if c.wait_time - now <= 0 {
        hl_req_error(r, 7, -1, "cache lock timeout");
        c.lock_timeout = 0;
        return true;
    }
    var n = CzNode {};
    if cz_get(c.path, c.slot, n) >= 0 && (n.flags & NF_UPDATING) != 0 && n.lock_time - now > 0 && !uc_updater_dead(n.flags) { return false; }
    return true;
}

// ngx_http_upstream_cache_background_update: a header-only clone subrequest refreshes the entry.
fn uc_background(r: Req&, u: UpCtx&) -> bool {
    var uri: u8[>..<] = [];
    uri.append(rq_s(r, r.uri));
    var args: u8[>..<] = [];
    args.append(rq_s(r, r.args));
    let rng = if r.sl_range.len > 0 { r.sl_range } else if r.sl_sub { sr_main_req(r.conn).sl_range } else { RStr {} };
    let s = sr_create(r, uri, args, SRF_CLONE | SRF_BACKGROUND, SP_NONE, -1);
    if s < 0 { return false; }
    sr_pool.items[s].req.header_only = true;
    if rng.len > 0 { sr_pool.items[s].req.sl_range = rng; }
    return true;
}

// ---- upstream header lines (the cache parts of the headers_in handlers) ----
fn uc_delta(v: const u8[:], at: i64) -> i64 {
    var n: i64 = 0;
    var p = at;
    while p < v.len {
        let ch = v[p];
        if ch == ',' || ch == ';' || ch == ' ' { break; }
        if ch < '0' || ch > '9' { return -1; }
        if n >= 922337203685477580 { return 9223372036854775807; }
        n = n * 10 + (ch - '0');
        p++;
    }
    return n;
}

// kind: the header kind of hproxy.goose (PH_*); called for each header line the handlers keep.
fn uc_header(r: Req&, u: UpCtx&, kind: i64, v: const u8[:]) {
    var c .= u.cc;
    if !c.made { return; }
    let ign = um_conf(u).ignore_headers;
    if kind == PH_SET_COOKIE {
        if (ign & IGN_SET_COOKIE) == 0 { c.cacheable = false; }
        return;
    }
    if kind == PH_CC {
        if (ign & IGN_CACHE_CONTROL) != 0 { return; }
        if !(c.valid_sec != 0 && c.xa_seen) {
            if hp_ifind(v, "no-cache") >= 0 || hp_ifind(v, "no-store") >= 0 || hp_ifind(v, "private") >= 0 {
                c.no_cache = true;
                return;
            }
            var at = hp_ifind(v, "s-maxage=");
            var off = 9;
            if at < 0 { at = hp_ifind(v, "max-age="); off = 8; }
            if at >= 0 {
                let n = uc_delta(v, at + off);
                if n == -1 { c.cacheable = false; return; }
                if n == 0 { c.no_cache = true; return; }
                c.valid_sec = uc_sat(ht_sec, n);
                c.expired = false;
            }
        }
        let a = hp_ifind(v, "stale-while-revalidate=");
        if a >= 0 {
            let n = uc_delta(v, a + 23);
            if n == -1 { c.cacheable = false; return; }
            c.updating_sec = n;
            c.error_sec = n;
        }
        let b = hp_ifind(v, "stale-if-error=");
        if b >= 0 {
            let n = uc_delta(v, b + 15);
            if n == -1 { c.cacheable = false; return; }
            c.error_sec = n;
        }
        return;
    }
    if kind == PH_EXPIRES {
        if (ign & IGN_EXPIRES) != 0 || c.valid_sec != 0 { return; }
        let e = ht_parse_http_time(v);
        if e == -1 || e < ht_sec { c.expired = true; return; }
        c.valid_sec = e;
        return;
    }
    if kind == PH_XA_EXPIRES {
        if (ign & IGN_XA_EXPIRES) != 0 { return; }
        if v.len == 0 { return; }   // an empty value is ngx_atoi's NGX_ERROR: ignored
        if hp_ieq(v, "off") { c.xa_seen = true; c.cacheable = false; return; }
        if v[0] != '@' {
            let n = ngx_atoi(v);
            if n == 0 { c.xa_seen = true; c.cacheable = false; return; }
            if n == -1 { return; }
            c.xa_seen = true;
            c.valid_sec = uc_sat(ht_sec, n);
            c.no_cache = false;
            c.expired = false;
            return;
        }
        let n = ngx_atoi(v[1..]);
        if n != -1 {
            c.xa_seen = true;
            c.valid_sec = n; c.no_cache = false; c.expired = false;
        }
        return;
    }
    if kind == PH_VARY {
        if (ign & IGN_VARY) != 0 || !c.cacheable { return; }
        // RFC 9110 §12.5.5: any "*" member in a comma-separated Vary list disables caching
        var vi = 0;
        while vi < v.len {
            while vi < v.len && (v[vi] == ' ' || v[vi] == 9 || v[vi] == ',') { vi++; }
            let vs = vi;
            while vi < v.len && v[vi] != ',' { vi++; }
            var ve = vi;
            while ve > vs && (v[ve - 1] == ' ' || v[ve - 1] == 9) { ve--; }
            if ve - vs == 1 && v[vs] == '*' { c.cacheable = false; return; }
        }
        if c.vary.len > 0 {
            var t: u8[>..<] = [];
            t.append(rq_s(r, c.vary));
            t.append(", ");
            t.append(v);
            c.vary = rq_add(r, t);
        } else {
            c.vary = rq_add_copy(r, v);
        }
        if c.vary.len > 128 { c.cacheable = false; }
        return;
    }
}

// ---- serving from the cache (ngx_http_upstream_cache_send + ngx_http_cache_send) ----
// 0: the response is under way; 1: the file has an invalid header (the request goes to the upstream); a status.
fn uc_send(idx: i64, ui: i64) -> i64 {
    let rc = uc_send_head(idx, ui);
    if rc != 0 { return rc; }
    return uc_send_body(idx, ui);
}

// The first half of uc_send: the stored head parsed as the upstream head (0, 1 invalid header, or a status).
fn uc_send_head(idx: i64, ui: i64) -> i64 {
    var c0 .= hn_conns.items[idx];
    var r .= cq(c0);
    var u .= up_pool.items[ui];
    var c .= u.cc;
    c.cached = true;
    let hlen = c.body_start - c.header_start;
    u.p2.on = false;
    var ok = false;
    let fi = if c.fdc >= 0 { c.fdc } else if fdc.len > 0 && c.hver != 0 && c.uniq != 0 && c.slot >= 0 { uc_fdc_index(c) } else { -1 };
    if fi >= 0 && fdc[fi].parsed && uc_fdc_same(c, fi) && fdc[fi].hdr_end <= hlen {
        let e .= fdc[fi];
        u.hdr_end = e.hdr_end;
        u.status_n = e.status_n;
        if u.cur >= 0 && u.st[u.cur].status == 0 { u.st[u.cur].status = e.status_n; }
        u.conn_close = e.conn_close;
        u.http09 = false;
        u.status_off = e.status_off;
        u.status_len = e.status_len;
        u.head = rq_add(r, uc_rbuf[c.header_start..c.header_start + e.hdr_end]);
        pf_hl.clear();
        let base = fi * FDC_HL_MAX;
        for k in e.hl_n { pf_hl.push(fdc_hl[base + k]); }
        pf_hl_gen = u.ugen; pf_hl_off = u.head.off; pf_hl_end = u.hdr_end;
        ok = px_parse_headers(r, u) == 0;
    } else {
        hn_grow(u.b_off, u.b_cap, if um_conf(u).buffer_size > hlen { um_conf(u).buffer_size } else { hlen });
        hn_mem.items[u.b_off..u.b_off + hlen].move_from(uc_rbuf[c.header_start..c.body_start]);
        u.b_last = hlen;
        let prc = px_parse_head(r, u);
        ok = prc == UC_OK && !u.http09;
        if ok && px_parse_headers(r, u) != 0 { ok = false; }
        if ok && fi >= 0 && uc_fdc_same(c, fi) && pf_hl.len <= FDC_HL_MAX {
            var e .= fdc[fi];
            e.parsed = true;
            e.status_n = u.status_n;
            e.status_off = u.status_off;
            e.status_len = u.status_len;
            e.hdr_end = u.hdr_end;
            e.conn_close = u.conn_close;
            e.hl_n = pf_hl.len;
            let base = fi * FDC_HL_MAX;
            for k in pf_hl.len { fdc_hl[base + k] = pf_hl[k]; }
        }
        u.b_last = 0;
    }
    if !ok {
        uc_ensure_file(c);
        hl_req_error(r, 3, -1, str("cache file \"", c.file, "\" contains invalid header"));
        return 1;
    }
    ho_reset();
    let hrc = um_process_headers(r, u);
    if hrc != 0 { return 500; }
    return 0;
}

// The second half: the head out, then the body from the file. The request may be over when this returns.
fn uc_send_body(idx: i64, ui: i64) -> i64 {
    var c0 .= hn_conns.items[idx];
    var r .= cq(c0);
    var u .= up_pool.items[ui];
    var c .= u.cc;
    let rc = ho_send_header(r);
    if rc == RC_412 {
        oh_clean(r);
        r.filter_finalize = true;
        u.phase = UP_DONE;
        up_client_run(idx, hx_special(r, 412));
        return 0;
    }
    if rc > 0 { return rc; }
    if rc < 0 { return 500; }
    let blen = c.length - c.body_start;
    if blen == 0 || r.header_only || r.method == M_HEAD {
        // nothing to send
    } else if uc_rbuf.len >= c.length && ho_rng.len == 0 && r.cs_tab < 0 && (r.bf_mask & BF_RANGE) == 0 && blen <= 16384 {
        // a small file read whole: the body goes out with the head in one write
        ho_buf.append(uc_rbuf[c.body_start..c.length]);
    } else {
        var f = HFile {};
        f.is_file = true;
        f.fd = uc_fd(c);
        f.size = blen;
        f.base = c.body_start;
        c.fd = -1;
        if f.fd < 0 { return 500; }
        // a range the slice module cuts from the body (BF_RANGE) is not also applied to the file here
        let st = r.o_status;
        if (r.bf_mask & BF_RANGE) != 0 { r.o_status = 200; }
        if r.cs_tab >= 0 { cs_file_body(r, f); } else { ho_file_body(r, f); }
        r.o_status = st;
    }
    u.phase = UP_DONE;
    up_client_run(idx, RC_OK);
    return 0;
}

// ---- storing the response ----
// The cache part of ngx_http_upstream_send_response once the head went out: decides whether the response is kept
// and, if so, opens the temporary file with the cache header and the head.
fn uc_response(idx: i64, ui: i64) {
    var c0 .= hn_conns.items[idx];
    var r .= cq(c0);
    var u .= up_pool.items[ui];
    var c .= u.cc;
    if !c.made { return; }
    let C .= um_conf(u).cc;
    if c.fd >= 0 { io_close(c.fd); c.fd = -1; }
    if uc_pred(r, C.nocache_start, C.nocache_n) {
        c.cacheable = false;
    } else if c.status == CS_BYPASS && c.cacheable {
        // create the cache entry of a bypassed request (ngx_http_file_cache_create)
        if uc_exists(r, u) == -2 { c.cacheable = false; }
        uc_name_of(c.path, uc_k(c.key, 0), uc_k(c.key, 8), c.file);
    }
    if c.cacheable {
        if c.valid_sec == 0 {
            let v = uc_valid(C, u.status_n);
            if v != 0 { c.valid_sec = uc_sat(ht_sec, v); }
        }
        if c.valid_sec != 0 {
            c.date = ht_sec;
            if u.status_n == 200 || u.status_n == 206 {
                c.last_modified = r.o_lmt;
                c.etag = RStr {};
                if r.o_etag >= 0 { c.etag = ohs(r)[r.o_etag].val; }
            } else {
                c.last_modified = -1;
                c.etag = RStr {};
            }
            if !uc_begin(r, u) { c.cacheable = false; }
        } else {
            c.cacheable = false;
        }
    }
    if !c.cacheable { uc_free(u); }
}

// The upstream head as HTTP/1.x text for the file.
fn uc_head_text(r: Req&, u: UpCtx&, out: u8[>..<]&) {
    let h = rq_s(r, u.head);
    if u.module == UM_PROXY && !u.p2.on {
        out.append(h);
        return;
    }
    if u.module == UM_UWSGI || u.module == UM_SCGI {
        var s = UStatus {};
        var pos: i64 = 0;
        if uc_status_line(h, s, pos) == UC_OK {
            out.append(h);
            if out.len < 4 || !(out[out.len - 4..] == "\r\n\r\n") {
                if out.len >= 2 && out[out.len - 2..] == "\r\n" { out.append("\r\n"); } else { out.append("\r\n\r\n"); }
            }
            return;
        }
    }
    format(out, "HTTP/1.1 ");
    if u.status_len >= 4 && u.status_off >= 0 && u.status_off + u.status_len <= h.len
        && (h[u.status_off + 3] == ' ' || h[u.status_off + 3] == '.') {
        out.append(h[u.status_off..u.status_off + u.status_len]);
    } else {
        let sl = ho_status_line(u.status_n);
        if sl.len > 0 { out.append(sl); } else { format(out, u.status_n, " "); }
    }
    out.append("\r\n");
    out.append(h);
    if out.len < 4 || !(out[out.len - 4..] == "\r\n\r\n") {
        if out.len >= 2 && out[out.len - 2..] == "\r\n" { out.append("\r\n"); } else { out.append("\r\n\r\n"); }
    }
}

// ngx_http_file_cache_set_header + the temporary file.
fn uc_begin(r: Req&, u: UpCtx&) -> bool {
    var c .= u.cc;
    // a secondary key that no longer matches the variant: back to the main key (ngx_http_file_cache_update_variant)
    var hb: u8[>..<] = [];
    hb.resize(CF_HDR, 0);
    if c.vary.len > 0 { uc_vary_hash(r, u, rq_s(r, c.vary), c.variant); }
    if c.secondary {
        var same = c.vary.len > 0;
        for i in 16 { if c.variant[i] != c.key[i] { same = false; } }
        if !same {
            uc_node_release(c, true);
            c.update_variant = true;
            c.key = c.main;
            if uc_exists(r, u) == -2 { return false; }
            uc_name_of(c.path, uc_k(c.key, 0), uc_k(c.key, 8), c.file);
        }
    }
    let key = rq_s(r, c.keytext);
    var head: u8[>..<] = [];
    uc_head_text(r, u, head);
    c.body_start = c.header_start + head.len;
    uc_fill_header(r, c, hb);
    hb.append("\nKEY: ");
    hb.append(key);
    hb.push(10);
    hb.append(head);
    // the temporary file next to the final name (one file system: the rename is atomic)
    uc_ensure_file(c);
    var dirs_made = false;
    loop {
        uc_seq++;
        c.tmp.clear();
        c.tmp.append(c.file);
        c.tmp.push('.');
        format_int(c.tmp, (proc_getpid() * 1000000 + uc_seq) % 10000000000, 10, 10, '0');
        let fd = uio_open_temp(c.tmp, 384);
        if fd >= 0 { c.tfd = fd; break; }
        if -fd == 17 { continue; }
        if -fd == 2 && !dirs_made { dirs_made = true; uc_mkdirs(c.path, c.file); continue; }
        hl_req_error(r, 3, -fd, str("open() \"", c.tmp, "\" failed"));
        return false;
    }
    c.tlen = 0;
    var off: i64 = 0;
    while off < hb.len {
        let n = uio_pwrite(c.tfd, hb[off..], off);
        if n <= 0 {
            hl_req_error(r, 3, if n < 0 { -n } else { -1 }, str("pwrite() \"", c.tmp, "\" failed"));
            io_close(c.tfd); c.tfd = -1; uio_unlink(c.tmp);
            return false;
        }
        off += n;
    }
    c.tlen = hb.len;
    return true;
}

fn uc_fill_header(r: Req&, c: UpCache&, hb: u8[>..<]&) {
    uc_p(hb, 0, CF_MAGIC);
    uc_p(hb, 8, c.valid_sec); uc_p(hb, 16, c.updating_sec); uc_p(hb, 24, c.error_sec);
    uc_p(hb, 32, c.last_modified); uc_p(hb, 40, c.date); uc_p(hb, 48, c.valid_msec);
    uc_p(hb, 56, c.header_start); uc_p(hb, 64, c.body_start); uc_p(hb, 72, c.keytext.len);
    for i in 80..CF_HDR { hb[i] = 0; }
    let et = rq_s(r, c.etag);
    if et.len <= 128 {
        hb[80] = et.len as u8;
        for ch, i in et { hb[81 + i] = ch; }
    }
    let vy = rq_s(r, c.vary);
    if vy.len > 0 {
        let vl = if vy.len > 128 { 128 } else { vy.len };
        hb[209] = vl as u8;
        for i in vl { hb[210 + i] = vy[i]; }
        for i in 16 { hb[338 + i] = c.variant[i]; }
    }
}

fn uc_mkdirs(pi: i64, file: const u8[:]) {
    let P .= cc_paths[pi];
    var at = hs(P.path).len;
    uio_mkdir(hs(P.path), 448);
    for li in P.nlev {
        let l = if li == 0 { P.l0 } else if li == 1 { P.l1 } else { P.l2 };
        at += 1 + l;
        uio_mkdir(file[..at], 448);
    }
}

// The body bytes the input filter added since from.
fn uc_write(r: Req&, u: UpCtx&, from: i64) {
    var c .= u.cc;
    var off = from;
    while off < u.b_dend {
        let n = uio_pwrite(c.tfd, hn_mem.items[u.b_off + off..u.b_off + u.b_dend], c.tlen);
        if n <= 0 {
            hl_req_error(r, 3, if n < 0 { -n } else { -1 }, str("pwrite() \"", c.tmp, "\" failed"));
            io_close(c.tfd); c.tfd = -1; uio_unlink(c.tmp);
            c.cacheable = false;
            return;
        }
        off += n;
        c.tlen += n;
    }
}

// The upstream part of the request is over (ngx_http_upstream_finalize_request / process_request): a complete
// cacheable response becomes the cache file; otherwise the entry is released (an error status may be kept).
fn uc_finalize(r: Req&, u: UpCtx&, rc: i64) {
    var c .= u.cc;
    if !c.made { return; }
    // complete: the body ended as framed (upstream_done), or at the connection close with the announced length
    if c.cacheable && c.tfd >= 0 && rc == 0 && u.body_done && (!u.eof || u.clen == -1 || u.clen == c.tlen - c.body_start) {
        uc_update(r, u);
        return;
    }
    // a response that was being stored is dropped as such (process_request frees the entry before finalization)
    if c.cacheable && c.tfd < 0 && (rc == 502 || rc == 504) {
        let v = uc_valid(um_conf(u).cc, rc);
        if v != 0 { c.valid_sec = uc_sat(ht_sec, v); c.error = rc; }
    }
    uc_free(u);
}

// ngx_http_file_cache_update
fn uc_update(r: Req&, u: UpCtx&) {
    var c .= u.cc;
    if c.updated { return; }
    c.updated = true;
    c.updating = false;
    var rc = hio_rename(c.tmp, c.file);
    if rc == -2 { uc_mkdirs(c.path, c.file); rc = hio_rename(c.tmp, c.file); }
    var uniq: i64 = 0;
    var fs: i64 = 0;
    if rc < 0 {
        hl_req_error(r, 3, -rc, str("rename() \"", c.tmp, "\" to \"", c.file, "\" failed"));
        uio_unlink(c.tmp);
    } else {
        var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
        hio_fstat(c.tfd, st);
        uniq = st.ino as! i64;
        fs = (st.size + 4095) / 4096 * 4096;
    }
    io_close(c.tfd);
    c.tfd = -1;
    if c.slot < 0 { return; }
    var n = CzNode {};
    loop {
        let ver = cz_get(c.path, c.slot, n);
        if ver < 0 || n.k0 != uc_k(c.key, 0) || n.k1 != uc_k(c.key, 8) { break; }   // (not this key's record any more)
        let old = n.fs_size;
        if c.held { n.count--; }
        n.error = 0;
        n.flags &= NF_MASK & ~NF_UPDATING;
        // a failed rename leaves the previous file (if any) as it was: so does the record and the size count
        if rc == 0 {
            n.uniq = uniq;
            n.body_start = c.body_start;
            n.fs_size = fs;
            n.flags |= NF_EXISTS;
            n.hver = uc_new_hver();
        }
        if cz_put(c.path, c.slot, ver, n) { if rc == 0 { shm_add(cz_shm(c.path), 0, fs - old); } break; }
    }
    c.held = false;
}

// ngx_http_file_cache_free (and the temporary file of an incomplete response)
fn uc_free(u: UpCtx&) {
    var c .= u.cc;
    if c.tfd >= 0 { io_close(c.tfd); c.tfd = -1; uio_unlink(c.tmp); }
    if c.updated || c.slot < 0 { return; }
    var n = CzNode {};
    loop {
        let ver = cz_get(c.path, c.slot, n);
        if ver < 0 || n.k0 != uc_k(c.key, 0) || n.k1 != uc_k(c.key, 8) { break; }   // (not this key's record any more)
        if c.held { n.count--; }
        if c.updating && n.lock_time == c.lock_time && (((n.flags as! u64) >> 32) as i32 == proc_getpid()) {
            n.flags &= NF_MASK & ~NF_UPDATING;
        }
        var drop = false;
        if c.error != 0 {
            n.error = c.error;
            if c.valid_sec != 0 { n.valid_sec = c.valid_sec; n.valid_msec = c.valid_msec; }
        } else if (n.flags & NF_EXISTS) == 0 && n.count == 0 && c.min_uses == 1 {
            drop = true;
        }
        if drop { if cz_clear(c.path, c.slot, ver) { break; } continue; }
        if cz_put(c.path, c.slot, ver, n) { break; }
    }
    c.held = false;
    c.updated = true;
    c.updating = false;
}

// The request is logged: whatever the cache state still holds.
fn uc_release(u: UpCtx&) {
    if !u.cc.made { return; }
    if u.cc.fd >= 0 { io_close(u.cc.fd); u.cc.fd = -1; }
    uc_free(u);
}

// ngx_http_file_cache_update_header: a revalidated entry gets its new validity in place.
fn uc_update_header(r: Req&, u: UpCtx&) {
    var c .= u.cc;
    uc_ensure_file(c);
    let fd = cio_open_rw(c.file);
    if fd < 0 {
        if -fd != 2 { hl_req_error(r, 3, -fd, str("open() \"", c.file, "\" failed")); }
        return;
    }
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    if hio_fstat(fd, st) == 0 && (st.ino as! i64) == c.uniq && st.size == c.length {
        var hb: u8[>..<] = [];
        hb.resize(CF_HDR, 0);
        let n = hio_pread(fd, hb[..], 0);
        if n == CF_HDR && uc_g(hb, 0) == CF_MAGIC && uc_g(hb, 32) == c.last_modified && uc_g(hb, 56) == c.header_start
            && uc_g(hb, 64) == c.body_start {
            uc_fill_header(r, c, hb);
            uio_pwrite(fd, hb[..], 0);
            var nd = CzNode {};
            loop {
                let ver = cz_get(c.path, c.slot, nd);
                if ver < 0 { break; }
                nd.hver = uc_new_hver();
                if cz_put(c.path, c.slot, ver, nd) { break; }
            }
        }
    }
    io_close(fd);
}

// ---- the cache manager and loader processes (ngx_http_file_cache_manager / _loader) ----
// One pass of the manager over every cache: entries inactive for "inactive" are removed, then the least recently
// used idle entries while the cache is over max_size or the file system under min_free. Returns the delay (ms).
fn cm_pass() -> i64 {
    var next: i64 = 10000;
    for &P, pi in cc_paths {
        if lz_zones[P.zone].shm < 0 { continue; }
        let ns = cz_nslots(pi);
        var n = CzNode {};
        // one scan: entries idle past "inactive" go; the oldest idle others are kept as eviction candidates
        cm_cand.clear();
        let want = if P.manager_files > 0 { P.manager_files } else { 1 };
        for s in ns {
            let ver = cz_get(pi, s, n);
            if ver < 0 || (n.flags & NF_USED) == 0 { continue; }
            if (n.flags & NF_UPDATING) != 0 && uc_updater_dead(n.flags) {
                n.flags &= NF_MASK & ~NF_UPDATING;
                if n.count > 0 { n.count--; }
                cz_put(pi, s, ver, n);
                continue;
            }
            if n.count != 0 || (n.flags & NF_DELETING) != 0 { continue; }
            let wait = n.expire - ht_sec;
            if wait <= 0 {
                var nn = n;
                if cz_clear(pi, s, ver) { cz_drop_file(pi, nn); }
                continue;
            }
            if wait < next / 1000 + 1 && wait * 1000 < next { next = wait * 1000; }
            cm_offer(s, n.expire, want);
        }
        // max_size / min_free: the candidates, oldest first, while the cache is over its limits
        var k = 0;
        loop {
            var over = shm_load(cz_shm(pi), 0) >= P.max_size;
            if !over && P.min_free > 0 {
                let free = cio_fs_avail(hs(P.path));
                over = free >= 0 && free <= P.min_free;
            }
            if !over { break; }
            if k >= cm_cand.len { next = P.manager_sleep; break; }   // still over: the next pass comes soon
            let s = cm_cand[k].slot;
            k++;
            let ver = cz_get(pi, s, n);
            if ver < 0 || (n.flags & NF_USED) == 0 || n.count != 0 || (n.flags & NF_DELETING) != 0 { continue; }
            var nn = n;
            if cz_clear(pi, s, ver) { cz_drop_file(pi, nn); }
        }
    }
    if next < 50 { next = 50; }
    return next;
}

// The eviction candidates of a pass: at most "want" records with the smallest expiry (least recently used), sorted.
struct CmCand { slot: i64 = 0, expire: i64 = 0 }
var cm_cand: CmCand[>..<] = [];
fn cm_offer(slot: i64, expire: i64, want: i64) {
    if cm_cand.len >= want && expire >= cm_cand[cm_cand.len - 1].expire { return; }
    if cm_cand.len < want { cm_cand.push(CmCand { slot: slot, expire: expire }); }
    else { cm_cand[cm_cand.len - 1] = CmCand { slot: slot, expire: expire }; }
    var i = cm_cand.len - 1;
    while i > 0 && cm_cand[i - 1].expire > cm_cand[i].expire {
        let t = cm_cand[i - 1];
        cm_cand[i - 1] = cm_cand[i];
        cm_cand[i] = t;
        i--;
    }
}

// The loader: every 32-hex file under each cache path becomes an entry; then the caches are warm.
fn cl_load() {
    for &P, pi in cc_paths {
        if lz_zones[P.zone].shm < 0 { continue; }
        if !cz_cold(pi) { continue; }
        cl_walk(pi, hs(P.path), 0);
        shm_cas(cz_shm(pi), 16, 0, 1);
        let mb = shm_load(cz_shm(pi), 0) * 1000 / (1024 * 1024);
        var m: u8[>..] = [];
        format(m, "http file cache: ", hs(P.path), " ", mb / 1000, ".");
        format_int(m, mb % 1000, 10, 3, '0');
        m.append("M, bsize: 4096");
        elog(L_NOTICE, m);
    }
}

fn cl_hexval(ch: u8) -> i64 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    if ch >= 'a' && ch <= 'f' { return ch - 'a' + 10; }
    if ch >= 'A' && ch <= 'F' { return ch - 'A' + 10; }
    return -1;
}

// The directories of a cache, breadth first (levels deep), then each file whose name is a key.
var cl_q: u8[>..<] = [];      // directory paths, each ended by a NUL
var cl_qd: i64[>..<] = [];    // their depths
fn cl_walk(pi: i64, root: const u8[:], depth0: i64) {
    let P .= cc_paths[pi];
    cl_q.clear();
    cl_qd.clear();
    cl_q.append(root);
    cl_q.push(0);
    cl_qd.push(depth0);
    var qpos = 0;
    var qi = 0;
    while qi < cl_qd.len {
        var e = qpos;
        while cl_q[e] != 0 { e++; }
        var dir: u8[>..<] = [];
        dir.append(cl_q[qpos..e]);
        qpos = e + 1;
        let depth = cl_qd[qi];
        qi++;
        var list: u8[>..] = [];
        if hio_readdir(dir, list) < 0 { continue; }
        var s = 0;
        for ch, i in list {
            if ch != 0 { continue; }
            let nm = list[s..i];
            s = i + 1;
            if nm.len == 0 || nm[0] == '.' { continue; }
            if depth < P.nlev {
                cl_q.append(dir);
                cl_q.push('/');
                cl_q.append(nm);
                cl_q.push(0);
                cl_qd.push(depth + 1);
                continue;
            }
            // ngx_http_file_cache_manage_file: a temporary file (".<10 digits>") is left alone, a file that is not an
            // entry is removed
            if nm.len >= 43 && nm[nm.len - 11] == '.' { continue; }
            var p: u8[>..<] = [];
            p.append(dir);
            p.push('/');
            p.append(nm);
            if nm.len < 32 || !cl_add(pi, p, nm[nm.len - 32..]) {
                let rc = uio_unlink(p);
                if rc < 0 { hl_core(3, -rc, str("unlink() \"", p, "\" failed")); }
            }
        }
    }
}

// ngx_http_file_cache_add_file: false when the file is not a cache entry (it is then removed).
fn cl_add(pi: i64, p: const u8[:], nm: const u8[:]) -> bool {
    var key: u8[16] = [0; 16];
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    if io_stat(p, st) != 0 || (st.mode & 0xF000) != 0x8000 { return true; }
    if st.size < CF_HDR {
        hl_core(3, -1, str("cache file \"", p, "\" is too small"));
        return false;
    }
    for b in 16 {
        let hi = cl_hexval(nm[2 * b]);
        let lo = cl_hexval(nm[2 * b + 1]);
        if hi < 0 || lo < 0 { return false; }
        key[b] = (hi * 16 + lo) as u8;
    }
    let k0 = uc_k(key, 0);
    let k1 = uc_k(key, 8);
    if cz_find(pi, k0, k1) >= 0 { return true; }
    let sl = cz_insert(pi, k0, k1);
    if sl < 0 { return true; }
    var n = CzNode {};
    loop {
        let ver = cz_get(pi, sl, n);
        if ver < 0 || n.k0 != k0 || n.k1 != k1 { break; }
        let had = (n.flags & NF_EXISTS) != 0;
        if n.count > 0 { n.count--; }
        if !had {
            n.flags |= NF_EXISTS;
            n.uniq = st.ino as! i64;
            n.fs_size = (st.size + 4095) / 4096 * 4096;
        }
        if cz_put(pi, sl, ver, n) { if !had { shm_add(cz_shm(pi), 0, n.fs_size); } break; }
    }
    return true;
}

// The cache directories exist before the workers start (ngx_create_paths).
fn cc_create_paths() {
    for &P in cc_paths { uio_mkdir(hs(P.path), 448); }
}

fn cc_has_caches() -> bool { return cc_paths.len > 0; }

// r->background: a background subrequest (cache background update, mirror)
fn uc_bg(r: Req&) -> bool { return r.sr >= 0 && sr_pool.items[r.sr].background; }

// The conditional headers of a revalidation ($upstream_cache_last_modified, $upstream_cache_etag in
// ngx_http_proxy_cache_headers), unless proxy_set_header names them.
fn uc_reval_headers(r: Req&, u: UpCtx&, out: u8[>..<]&) {
    let P .= hc_locs[u.loc].px;
    var ims = true;
    var inm = true;
    for i in P.sh_n {
        let nm = hs(px_hdrs[P.sh_start + i].name);
        if up_ieq(nm, "If-Modified-Since") { ims = false; }
        if up_ieq(nm, "If-None-Match") { inm = false; }
    }
    if ims && u.cc.last_modified != -1 { out.append("If-Modified-Since: "); ht_http_date_raw(out, u.cc.last_modified); out.append("\r\n"); }
    if inm && u.cc.etag.len > 0 { format(out, "If-None-Match: ", rq_s(r, u.cc.etag), "\r\n"); }
}

// The head of the open cache file into uc_rbuf again (the scratch buffer is shared by all requests).
fn uc_reload(u: UpCtx&) -> bool {
    var c .= u.cc;
    if uc_fd(c) < 0 { return false; }
    uc_rbuf.resize(c.body_start, 0);
    var n: i64 = 0;
    while n < c.body_start {
        let k = hio_pread(c.fd, uc_rbuf[n..c.body_start], n);
        if k <= 0 { return false; }
        n += k;
    }
    return true;
}

// An intercepted error status is kept as the entry's error while it is valid (ngx_http_upstream_intercept_errors).
fn uc_intercepted(u: UpCtx&, status: i64) {
    var c .= u.cc;
    if !c.made { return; }
    if c.no_cache || c.expired { c.cacheable = false; }
    if c.cacheable {
        var valid = c.valid_sec;
        if valid == 0 {
            let v = uc_valid(um_conf(u).cc, status);
            if v != 0 { valid = uc_sat(ht_sec, v); c.valid_sec = valid; }
        }
        if valid != 0 { c.error = status; }
    }
    uc_free(u);
}

// $upstream_cache_status, $upstream_cache_last_modified, $upstream_cache_etag
let UC_STATUS_NAMES = ["MISS", "BYPASS", "EXPIRED", "STALE", "UPDATING", "REVALIDATED", "HIT"];
fn uc_var(r: Req&, u: UpCtx&, id: i64, out: u8[>..<]&) -> bool {
    let c .= u.cc;
    if id == V_UP_CACHE_STATUS {
        if c.status < 1 || c.status > 7 { return false; }
        out.append(UC_STATUS_NAMES[c.status - 1]);
        return true;
    }
    if !um_conf(u).cc.revalidate || c.status != CS_EXPIRED { return false; }
    if id == V_UP_CACHE_LM {
        if c.last_modified == -1 { return false; }
        ht_http_date_raw(out, c.last_modified);
        return true;
    }
    if c.etag.len == 0 { return false; }
    out.append(rq_s(r, c.etag));
    return true;
}

// ---- the descriptor cache (open_file_cache for cache files) ----
// A worker keeps the descriptor and the head of recently served cache files, keyed by zone record. An entry is used
// only while the record still names the same file version: (key, inode, hver), where hver is a process-unique value
// set whenever the file is (re)written, so neither inode reuse nor an in-place header update can be mistaken for it.
// A hit then costs one dup() instead of open(), fstat() and pread().
let FDC_N = 512;
let FDC_HMAX = 4096;
let FDC_HL_MAX = 64;
struct FdcEnt { live: bool = false, path: i64 = -1, slot: i64 = -1, k0: i64 = 0, k1: i64 = 0, uniq: i64 = 0, hver: i64 = 0,
                fd: i32 = -1, length: i64 = 0, fs_size: i64 = 0, hlen: i64 = 0,
                parsed: bool = false, status_n: i64 = 0, status_off: i64 = 0, status_len: i64 = 0, hdr_end: i64 = 0,
                conn_close: bool = false, hl_n: i64 = 0 }
var fdc: FdcEnt[>..<] = [];
var fdc_data: u8[>..<] = [];
var fdc_hl: PfHl[>..<] = [];
var uc_pre: i64 = -1;
var uc_hver_seq: i64 = 0;

fn uc_new_hver() -> i64 {
    uc_hver_seq++;
    return ((proc_getpid() & 0xfffff) << 40) ^ ((ht_ms & 0xffffffff) << 8) ^ uc_hver_seq ^ (uc_hver_seq << 52);
}

fn uc_fdc_index(c: UpCache&) -> i64 { return (c.slot * 31 + c.path) % FDC_N; }

// The entry kept for the file of c (its head, and a small file whole, into uc_rbuf; c.fdc set): the index, or -1.
// No descriptor is made here: uc_fd dups the kept one only when the file itself is read or sent.
fn uc_fdc_get(c: UpCache&) -> i64 {
    if fdc.len == 0 || c.hver == 0 || c.uniq == 0 || c.slot < 0 { return -1; }
    let i = uc_fdc_index(c);
    if !uc_fdc_same(c, i) { return -1; }
    let e .= fdc[i];
    if c.fd >= 0 { io_close(c.fd); c.fd = -1; }
    c.fdc = i;
    c.length = e.length;
    c.fs_size = e.fs_size;
    uc_rbuf.resize(e.hlen, 0);
    uc_rbuf[..].move_from(fdc_data[i * FDC_HMAX..i * FDC_HMAX + e.hlen]);
    uc_pre = e.hlen;
    return i;
}

fn uc_fdc_same(c: UpCache&, i: i64) -> bool {
    let e .= fdc[i];
    return e.live && e.path == c.path && e.slot == c.slot && e.k0 == uc_k(c.key, 0) && e.k1 == uc_k(c.key, 8)
        && e.uniq == c.uniq && e.hver == c.hver;
}

// The open descriptor of c's file: a dup of the kept one, or the file opened again (and checked) when the entry was
// replaced meanwhile; -1 when it cannot be had.
fn uc_fd(c: UpCache&) -> i32 {
    if c.fd >= 0 || c.fdc < 0 { return c.fd; }
    let i = c.fdc;
    c.fdc = -1;
    if uc_fdc_same(c, i) {
        let fd = cio_dup(fdc[i].fd);
        if fd >= 0 { c.fd = fd; return fd; }
    }
    uc_ensure_file(c);
    let fd = hio_open_read(c.file);
    if fd < 0 { return -1; }
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    if hio_fstat(fd, st) != 0 || (st.ino as! i64) != c.uniq || st.size != c.length { io_close(fd); return -1; }
    c.fd = fd;
    return fd;
}

// Keeps the file just read: a dup of its descriptor and what uc_rbuf holds of it (at least its head).
fn uc_fdc_put(c: UpCache&) {
    if c.fd < 0 || c.hver == 0 || c.uniq == 0 || c.slot < 0 || c.body_start > FDC_HMAX || uc_rbuf.len < c.body_start { return; }
    if fdc.len == 0 {
        for k in FDC_N { fdc.push(FdcEnt {}); }
        fdc_data.resize(FDC_N * FDC_HMAX, 0);
        for k in FDC_N * FDC_HL_MAX { fdc_hl.push(PfHl { ns: 0, ne: 0, vs: 0, ve: 0 }); }
    }
    let i = uc_fdc_index(c);
    let fd = cio_dup(c.fd);
    if fd < 0 { return; }
    var e .= fdc[i];
    if e.live && e.fd >= 0 { io_close(e.fd); }
    var keep = if c.length <= FDC_HMAX { uc_rbuf.len } else { c.body_start };
    if keep > FDC_HMAX { keep = FDC_HMAX; }
    if keep > uc_rbuf.len { keep = uc_rbuf.len; }
    e = FdcEnt { live: true, path: c.path, slot: c.slot, k0: uc_k(c.key, 0), k1: uc_k(c.key, 8), uniq: c.uniq, hver: c.hver,
                 fd: fd, length: c.length, fs_size: c.fs_size, hlen: keep };
    fdc_data[i * FDC_HMAX..i * FDC_HMAX + keep].move_from(uc_rbuf[..keep]);
}

// a + b, saturated (validity and expiry times come from headers and files: no overflow abort on huge values)
fn uc_sat(a: i64, b: i64) -> i64 {
    if b > 0 && a > 9223372036854775807 - b { return 9223372036854775807; }
    if b < 0 && a < -9223372036854775807 - b { return -9223372036854775807; }
    return a + b;
}

// Two processes that missed the same new key at once may each claim a record (the claims do not see each other):
// after its claim a process looks again, and the claim later in the window gives way while nobody else uses it.
// True when record s was given back (the caller looks the key up again).
fn cz_dedupe(pi: i64, s: i64, k0: i64, k1: i64) -> bool {
    let ns = cz_nslots(pi);
    let h = cz_home(pi, k0);
    var n = CzNode {};
    for w in CZ_WIN {
        let t = (h + w) % ns;
        if t == s { return false; }   // ours comes first
        if cz_get(pi, t, n) < 0 || (n.flags & NF_USED) == 0 || n.k0 != k0 || n.k1 != k1 { continue; }
        loop {
            let ver = cz_get(pi, s, n);
            if ver < 0 || n.k0 != k0 || n.k1 != k1 || n.count != 1 || (n.flags & NF_EXISTS) != 0 { return false; }
            if cz_clear(pi, s, ver) { return true; }
        }
    }
    return false;
}
