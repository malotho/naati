// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The DNS resolver (ngx_resolver.c) for upstream names known only at run time (proxy_pass with variables), per
// worker and per resolver directive: A and AAAA queries over UDP (over TCP to the same server once a response comes
// truncated), resends with name server rotation, a cache honouring the TTL or valid=, CNAME following, and the
// list of requests waiting on one name. Results are queued (rs_next_done) for the upstream engine, which owns the
// requests; the engine cancels a wait with rs_name_done (ngx_resolve_name_done).
import std;
import slot_pool;
import core.sys;
import core.hash;
import core.syslog;
import tls.tio;
import http.hsys;
import http.htime;
import http.hlog;
import conf.inet;
import conf.http_conf;
import conf.http_upstream;

extern fn uio_socket(unix_: i32) -> i32;
extern fn uio_connect4(fd: i32, addr: u32, port: i32) -> i32;

let RS_OK: i64 = 0;
let RS_ERROR: i64 = -1;
let RS_AGAIN: i64 = -2;
let RS_FORMERR: i64 = 1;
let RS_NXDOMAIN: i64 = 3;
let RS_REFUSED: i64 = 5;
let RS_TIMEDOUT: i64 = 110;      // NGX_ETIMEDOUT
let RS_MAX_RECURSION = 50;
let RS_RESEND = 5;               // r->resend_timeout, seconds
let RS_TCP_TIMEOUT = 5000;       // r->tcp_timeout, ms
let RS_EXPIRE = 30;              // r->expire, seconds
let RS_NAME = 512;
let TOK_RS: u64 = 0x1000000000000000;

struct RsAddr { a4: u32 = 0, is6: bool = false, hi: u64 = 0, lo: u64 = 0 }

fn rs_addr_v6(a: RsAddr, out: u8[16]&) {
    for b in 8 {
        out[b] = ((a.hi >> (56 - 8 * b)) & 0xff) as u8;
        out[8 + b] = ((a.lo >> (56 - 8 * b)) & 0xff) as u8;
    }
}

// ngx_resolver_connection_t: one per name server
struct RsConn {
    conf: i64 = -1, udp: i32 = -1, ugen: u32 = 0, tcp: i32 = -1, tgen: u32 = 0, wready: bool = false,
    w_off: i64 = 0, w_cap: i64 = 0, w_len: i64 = 0, r_off: i64 = 0, r_cap: i64 = 0, r_len: i64 = 0,
    tcp_deadline: i64 = 0,
}
// the run-time part of ngx_resolver_t: server rotation, resend and expire queues, the resend timer
struct RsRt { last_conn: i64 = 0, rq_head: i64 = -1, rq_tail: i64 = -1, eq_head: i64 = -1, eq_tail: i64 = -1, resend_at: i64 = 0 }

// ngx_resolver_node_t (a name): naddrs/naddrs6 -1 while that query is pending
struct RsNode {
    used: bool = false, conf: i64 = -1, name: u8[..512] = [], hnext: i64 = -1,
    q: i64 = 0, qprev: i64 = -1, qnext: i64 = -1,         // q: 1 resend queue, 2 expire queue
    query: u8[..544] = [], q4: bool = false, q6: bool = false, ident: i64 = 0, ident6: i64 = 0,
    naddrs: i64 = 0, naddrs6: i64 = 0, tcp: bool = false, tcp6: bool = false, code: i64 = 0,
    cname: u8[..512] = [],
    a_off: i64 = 0, a_n: i64 = 0, a6_off: i64 = 0, a6_n: i64 = 0,
    valid: i64 = 0, expire: i64 = 0, ttl: i64 = 0, waiting: i64 = -1, last_conn: i64 = 0,
    srv: bool = false, sv_off: i64 = 0, sv_n: i64 = 0,   // an SRV name (ngx_resolver_t srv_rbtree): its records in rs_sv
    ptr: bool = false,                                   // an address (ngx_resolver_t addr_rbtree): name is its in-addr.arpa name, cname the answer
    ufd4: i64 = -1, ufd6: i64 = -1,                      // per-query ephemeral UDP socket slots in rs_udps
}

struct RsUdp { used: bool = false, fd: i32 = -1, cf: i64 = -1, si: i64 = -1, rn: i64 = -1, six: bool = false, gen: u32 = 0 }

// ngx_resolver_ctx_t: one request's wait for a name
struct RsCtx {
    used: bool = false, gen: u32 = 0, conf: i64 = -1, name: u8[..512] = [], bad: bool = false,
    state: i64 = RS_AGAIN, node: i64 = -1, next: i64 = -1,
    timeout: i64 = 0, deadline: i64 = 0, timer_set: bool = false, recursion: i64 = 0,
    owner: i64 = -1, owner_gen: u32 = 0,
    res_off: i64 = 0, res_n: i64 = 0,
    valid: i64 = 0,                     // ctx->valid
    sv_off: i64 = 0, sv_n: i64 = 0,     // SRV records of an SRV wait (rs_sv)
}

// ngx_resolver_srv_t
struct RsSrvRec { prio: i64 = 0, weight: i64 = 0, port: i64 = 0, name: u8[..256] = [] }

struct RsDone { ci: i64, gen: u32 }
struct RsTimer { when: i64, kind: i64, id: i64, gen: u32 }   // kind 0 ctx timeout, 1 resend, 2 TCP

var rs_ctxs = slot_pool<RsCtx> {};
var rs_nodes = slot_pool<RsNode> {};
var rs_udps = slot_pool<RsUdp> {};
var rs_live_nodes: i64 = 0;
let RS_MAX_NODES: i64 = 4096;
var rs_conns: RsConn[>..<] = [];
var rs_rt: RsRt[>..<] = [];
var rs_hash: i64[1024] = [-1; 1024];
var rs_mem = slice_pool<u8> {};       // TCP buffers
var rs_a = slice_pool<u32> {};
var rs_a6 = slice_pool<u8> {};
var rs_res = slice_pool<RsAddr> {};
var rs_sv = slice_pool<RsSrvRec> {};
var rs_done: RsDone[>..<] = [];
var rs_done_pos = 0;
var rs_th: RsTimer[>..<] = [];
var rs_ep: i32 = -1;
var rs_gen: u32 = 1;
var rs_rand: u64 = 0;

fn rs_now() -> i64 { return ht_ms / 1000; }

fn rs_random() -> u64 {
    var b: u8[8] = [0; 8];
    if tls_rand(b[..]) != 0 {
        return (b[0] as u64) | ((b[1] as u64) << 8) | ((b[2] as u64) << 16) | ((b[3] as u64) << 24)
            | ((b[4] as u64) << 32) | ((b[5] as u64) << 40) | ((b[6] as u64) << 48) | ((b[7] as u64) << 56);
    }
    if rs_rand == 0 { rs_rand = hash_u64((ht_ms as u64) ^ 0x9e3779b97f4a7c15); }
    rs_rand = hash_u64(rs_rand);
    return rs_rand;
}

fn rs_next_gen() -> u32 {
    rs_gen = (rs_gen + 1) & 0x0fffffff;
    if rs_gen == 0 { rs_gen = 1; }
    return rs_gen;
}

fn rs_strerror(e: i64) -> u8[:] {
    return match e {
        1 => "Format error", 2 => "Server failure", 3 => "Host not found", 4 => "Unimplemented",
        5 => "Operation refused", 110 => "Operation timed out", _ => "Unknown error",
    };
}

fn rs_setup() {
    while rs_rt.len < rs_confs.len { rs_rt.push(RsRt {}); }
    while rs_conns.len < rs_srvs.len {
        let i = rs_conns.len;
        rs_conns.push(RsConn { conf: rs_srvs[i].conf });
    }
}

// ---- logging (r->log: the http error log, ngx_resolver_log_error for connections) ----
fn rs_log(level: i64, msg: const u8[:]) {
    let head = hc_locs[0].errlog;
    if !hl_chain_wants(head, level) { return; }
    hl_prefix(level, 0);
    hl_line.append(msg);
    hl_cap(2047);
    hl_line.push(10);
    hl_write_chain(head, level, hl_line);
}

fn rs_log_conn(level: i64, err: i64, msg: const u8[:], si: i64) {
    let head = hc_locs[0].errlog;
    if !hl_chain_wants(head, level) { return; }
    hl_prefix(level, 0);
    hl_line.append(msg);
    hl_errno(err);
    let s = rs_srvs[si];
    hl_line.append(" while resolving, resolver: ");
    in_ntop_port(hl_line, s.fam, s.addr, s.a6, s.port);
    hl_cap(2047);
    hl_line.push(10);
    hl_write_chain(head, level, hl_line);
}

fn rs_hex4(out: u8[>..]&, v: i64) {
    let d = "0123456789ABCDEF";
    var k = 12;
    while k >= 0 { out.push(d[((v >> k) & 15) as i64]); k -= 4; }
}

// ---- names: hash index, queues ----
fn rs_hashv(cf: i64, name: const u8[:]) -> i64 {
    return (hash_keyed_u64(cf as! u64, name) & 1023) as i64;
}

fn rs_lookup(cf: i64, name: const u8[:]) -> i64 {
    var k = rs_hash[rs_hashv(cf, name)];
    while k >= 0 {
        let N .= rs_nodes.items[k];
        if N.conf == cf && !N.srv && !N.ptr && N.name[..] == name { return k; }
        k = N.hnext;
    }
    return -1;
}

fn rs_udp_slot_close(ui: i64&) {
    if ui < 0 { return; }
    let idx = ui;
    ui = -1;
    if idx >= rs_udps.items.len || !rs_udps.items[idx].used { return; }
    let fd = rs_udps.items[idx].fd;
    if fd >= 0 {
        io_epoll_ctl(rs_ep, 2, fd, 0, 0);
        io_close(fd);
    }
    rs_udps.items[idx].fd = -1;
    rs_udps.items[idx].used = false;
    rs_udps.free(idx);
}

fn rs_node_close_udp(k: i64) {
    rs_udp_slot_close(rs_nodes.items[k].ufd4);
    rs_udp_slot_close(rs_nodes.items[k].ufd6);
}

fn rs_node_new(cf: i64, name: const u8[:]) -> i64 {
    // Cap total resolver cache entries (4096) by evicting LRU expired/cached nodes first.
    while rs_live_nodes >= RS_MAX_NODES {
        var vic = rs_rt[cf].eq_tail;
        if vic < 0 {
            for r in rs_rt { if r.eq_tail >= 0 { vic = r.eq_tail; break; } }
        }
        if vic < 0 { break; }
        rs_node_delete(vic);
    }
    let h = rs_hashv(cf, name);
    let k = rs_nodes.alloc_index(RsNode {});
    var N .= rs_nodes.items[k];
    N = RsNode {};
    N.used = true;
    N.conf = cf;
    N.name.append(name);
    N.hnext = rs_hash[h];
    rs_hash[h] = k;
    rs_live_nodes++;
    return k;
}

fn rs_free_addrs(k: i64) {
    var N .= rs_nodes.items[k];
    if N.sv_n > 0 { rs_sv.free_slice(rs_sv.items[N.sv_off..N.sv_off + N.sv_n]); N.sv_n = 0; }
    if N.a_n > 0 { rs_a.free_slice(rs_a.items[N.a_off..N.a_off + N.a_n]); N.a_n = 0; }
    if N.a6_n > 0 { rs_a6.free_slice(rs_a6.items[N.a6_off..N.a6_off + N.a6_n * 16]); N.a6_n = 0; }
}

fn rs_q_remove(k: i64) {
    let q = rs_nodes.items[k].q;
    if q == 0 { return; }
    let cf = rs_nodes.items[k].conf;
    let p = rs_nodes.items[k].qprev;
    let nx = rs_nodes.items[k].qnext;
    if p >= 0 { rs_nodes.items[p].qnext = nx; } else if q == 1 { rs_rt[cf].rq_head = nx; } else { rs_rt[cf].eq_head = nx; }
    if nx >= 0 { rs_nodes.items[nx].qprev = p; } else if q == 1 { rs_rt[cf].rq_tail = p; } else { rs_rt[cf].eq_tail = p; }
    rs_nodes.items[k].q = 0;
    rs_nodes.items[k].qprev = -1;
    rs_nodes.items[k].qnext = -1;
}

fn rs_q_head(k: i64, q: i64) {
    let cf = rs_nodes.items[k].conf;
    let h = if q == 1 { rs_rt[cf].rq_head } else { rs_rt[cf].eq_head };
    rs_nodes.items[k].q = q;
    rs_nodes.items[k].qprev = -1;
    rs_nodes.items[k].qnext = h;
    if h >= 0 { rs_nodes.items[h].qprev = k; } else if q == 1 { rs_rt[cf].rq_tail = k; } else { rs_rt[cf].eq_tail = k; }
    if q == 1 { rs_rt[cf].rq_head = k; } else { rs_rt[cf].eq_head = k; }
}

fn rs_node_delete(k: i64) {
    rs_node_close_udp(k);
    rs_q_remove(k);
    let cf = rs_nodes.items[k].conf;
    let nx = rs_nodes.items[k].hnext;
    var nm: u8[..512] = [];
    nm.append(rs_nodes.items[k].name[..]);
    let h = rs_hashv(cf, nm[..]);
    if rs_hash[h] == k { rs_hash[h] = nx; }
    else {
        var p = rs_hash[h];
        while p >= 0 {
            if rs_nodes.items[p].hnext == k { rs_nodes.items[p].hnext = nx; break; }
            p = rs_nodes.items[p].hnext;
        }
    }
    rs_free_addrs(k);
    rs_nodes.items[k].used = false;
    rs_live_nodes--;
    rs_nodes.free(k);
}

// ngx_resolver_expire: at most two expired names leave the cache per call
fn rs_expire(cf: i64) {
    let now = rs_now();
    for i in 2 {
        let k = rs_rt[cf].eq_tail;
        if k < 0 { return; }
        if now <= rs_nodes.items[k].expire { return; }
        rs_node_delete(k);
    }
}

// ---- timers ----
fn rs_timer_push(when: i64, kind: i64, id: i64, gen: u32) {
    heap_push(rs_th, RsTimer { when: when, kind: kind, id: id, gen: gen }) { a, b => a.when < b.when };
}

fn rs_timer_wait(t0: i32) -> i32 {
    var t = t0 as i64;
    if rs_th.len > 0 {
        let d = rs_th[0].when - ht_mono;
        if t < 0 || d < t { t = if d < 0 { 0 } else { d }; }
    }
    return t as i32;
}

fn rs_resend_arm(cf: i64, secs: i64) {
    let when = ht_mono + secs * 1000;
    rs_rt[cf].resend_at = when;
    rs_timer_push(when, 1, cf, 0);
}

fn rs_tcp_timer(si: i64) {
    let when = ht_mono + RS_TCP_TIMEOUT;
    rs_conns[si].tcp_deadline = when;
    rs_timer_push(when, 2, si, rs_conns[si].tgen);
}

fn rs_set_timeout(ci: i64) {
    var C .= rs_ctxs.items[ci];
    if C.timer_set || C.timeout == 0 { return; }
    C.timer_set = true;
    C.deadline = ht_mono + C.timeout;
    rs_timer_push(C.deadline, 0, ci, C.gen);
}

fn rs_run_timers() {
    while rs_th.len > 0 && rs_th[0].when <= ht_mono {
        let t = heap_pop(rs_th) { a, b => a.when < b.when };
        if t.kind == 0 {
            if t.id >= rs_ctxs.items.len { continue; }
            let C .= rs_ctxs.items[t.id];
            if !C.used || C.gen != t.gen || !C.timer_set || C.deadline != t.when { continue; }
            // ngx_resolver_timeout_handler: the request gets NGX_RESOLVE_TIMEDOUT and stops waiting
            rs_unlink(t.id);
            rs_finish(t.id, RS_TIMEDOUT);
        } else if t.kind == 1 {
            if t.id >= rs_rt.len || rs_rt[t.id].resend_at != t.when { continue; }
            rs_rt[t.id].resend_at = 0;
            let next = rs_resend(t.id);
            if next > 0 { rs_resend_arm(t.id, next); }
        } else {
            if t.id >= rs_conns.len { continue; }
            let R .= rs_conns[t.id];
            if R.tcp < 0 || R.tgen != t.gen || R.tcp_deadline != t.when { continue; }
            rs_tcp_close(t.id);
        }
    }
}

// ---- requests' waits ----
fn rs_ctx_new(cf: i64, name: const u8[:], timeout: i64, owner: i64, owner_gen: u32) -> i64 {
    rs_setup();
    let ci = rs_ctxs.alloc_index(RsCtx {});
    let g = rs_next_gen();
    var C .= rs_ctxs.items[ci];
    C = RsCtx {};
    C.used = true;
    C.gen = g;
    C.conf = cf;
    C.timeout = timeout;
    C.owner = owner;
    C.owner_gen = owner_gen;
    var nl = name.len;
    if nl > 0 && name[nl - 1] == '.' { nl--; }
    if nl > RS_NAME { nl = RS_NAME; C.bad = true; }
    for i in nl {
        let c = name[i];
        C.name.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c });
    }
    return ci;
}

fn rs_owner(ci: i64) -> i64 { return rs_ctxs.items[ci].owner; }
fn rs_owner_gen(ci: i64) -> u32 { return rs_ctxs.items[ci].owner_gen; }
fn rs_state(ci: i64) -> i64 { return rs_ctxs.items[ci].state; }
fn rs_name(ci: i64) -> u8[:] { return rs_ctxs.items[ci].name[..]; }
fn rs_res_get(off: i64) -> RsAddr { return rs_res.items[off]; }

// The addresses go to the caller, who frees them with rs_free_results.
fn rs_take_results(ci: i64, off: i64&, n: i64&) {
    var C .= rs_ctxs.items[ci];
    off = C.res_off;
    n = C.res_n;
    C.res_off = 0;
    C.res_n = 0;
}

fn rs_free_results(off: i64, n: i64) {
    if n > 0 { rs_res.free_slice(rs_res.items[off..off + n]); }
}

// The next finished wait (a result or an error for its request), -1 when none.
fn rs_next_done() -> i64 {
    while rs_done_pos < rs_done.len {
        let d = rs_done[rs_done_pos];
        rs_done_pos++;
        if d.ci < rs_ctxs.items.len && rs_ctxs.items[d.ci].used && rs_ctxs.items[d.ci].gen == d.gen { return d.ci; }
    }
    rs_done.clear();
    rs_done_pos = 0;
    return -1;
}

fn rs_is_done(ci: i64) -> bool {
    let s = rs_ctxs.items[ci].state;
    return s != RS_AGAIN;
}

// ctx->handler: the result is queued for the engine
fn rs_finish(ci: i64, state: i64) {
    var C .= rs_ctxs.items[ci];
    C.state = state;
    C.next = -1;
    C.node = -1;
    C.timer_set = false;
    C.deadline = 0;
    rs_done.push(RsDone { ci: ci, gen: C.gen });
}

fn rs_deliver(chain: i64, state: i64) {
    var c = chain;
    let cf = if chain >= 0 { rs_ctxs.items[chain].conf } else { 0 };
    while c >= 0 {
        let nx = rs_ctxs.items[c].next;
        rs_ctxs.items[c].valid = rs_now() + (if rs_confs[cf].valid > 0 { rs_confs[cf].valid } else { 10 });
        rs_finish(c, state);
        c = nx;
    }
}

// ngx_resolver_export: A addresses then AAAA, from a random place when rotating (answers from the cache)
fn rs_deliver_addrs(chain: i64, k: i64, rotate: bool) {
    let n4 = if rs_nodes.items[k].naddrs > 0 { rs_nodes.items[k].naddrs } else { 0 };
    let n6 = if rs_nodes.items[k].naddrs6 > 0 { rs_nodes.items[k].naddrs6 } else { 0 };
    let n = n4 + n6;
    var out: RsAddr[>..] = [];
    for i in n { out.push(RsAddr {}); }
    let single = n == 1 && n4 == 1;
    var d = if rotate && !single { (rs_random() % (n as u64)) as i64 } else { 0 };
    if n4 > 0 {
        let off = rs_nodes.items[k].a_off;
        var j = if rotate && !single { (rs_random() % (n4 as u64)) as i64 } else { 0 };
        for i in n4 {
            out[d] = RsAddr { a4: rs_a.items[off + j] };
            d++; if d == n { d = 0; }
            j++; if j == n4 { j = 0; }
        }
    }
    if n6 > 0 {
        let off = rs_nodes.items[k].a6_off;
        var j = if rotate { (rs_random() % (n6 as u64)) as i64 } else { 0 };
        for i in n6 {
            var hi: u64 = 0;
            var lo: u64 = 0;
            for b in 8 { hi = (hi << 8) | (rs_a6.items[off + j * 16 + b] as u64); }
            for b in 8 { lo = (lo << 8) | (rs_a6.items[off + j * 16 + 8 + b] as u64); }
            out[d] = RsAddr { is6: true, hi: hi, lo: lo };
            d++; if d == n { d = 0; }
            j++; if j == n6 { j = 0; }
        }
    }
    var c = chain;
    while c >= 0 {
        let nx = rs_ctxs.items[c].next;
        if n > 0 {
            let s = rs_res.alloc_slice(n);
            let off = rs_res.items.range_index(s);
            for i in n { rs_res.items[off + i] = out[i]; }
            rs_ctxs.items[c].res_off = off;
            rs_ctxs.items[c].res_n = n;
        }
        rs_ctxs.items[c].valid = rs_nodes.items[k].valid;
        rs_finish(c, RS_OK);
        c = nx;
    }
}

// The wait leaves its name's list (ngx_resolve_name_done's cancel part).
fn rs_unlink(ci: i64) {
    let rn = rs_ctxs.items[ci].node;
    if rn < 0 { return; }
    var p = -1;
    var w = rs_nodes.items[rn].waiting;
    while w >= 0 {
        let nx = rs_ctxs.items[w].next;
        if w == ci {
            if p < 0 { rs_nodes.items[rn].waiting = nx; } else { rs_ctxs.items[p].next = nx; }
            break;
        }
        p = w;
        w = nx;
    }
    rs_ctxs.items[ci].node = -1;
    rs_ctxs.items[ci].next = -1;
}

// ngx_resolve_name_done: the request no longer needs the wait (finished, or finalized while waiting).
fn rs_name_done(ci: i64) {
    if ci < 0 || ci >= rs_ctxs.items.len || !rs_ctxs.items[ci].used { return; }
    let st = rs_ctxs.items[ci].state;
    if st == RS_AGAIN || st == RS_TIMEDOUT { rs_unlink(ci); }
    let cf = rs_ctxs.items[ci].conf;
    rs_free_results(rs_ctxs.items[ci].res_off, rs_ctxs.items[ci].res_n);
    if rs_ctxs.items[ci].sv_n > 0 { rs_sv.free_slice(rs_sv.items[rs_ctxs.items[ci].sv_off..rs_ctxs.items[ci].sv_off + rs_ctxs.items[ci].sv_n]); }
    rs_ctxs.items[ci].used = false;
    rs_ctxs.items[ci].gen = 0;
    rs_ctxs.free(ci);
    rs_expire(cf);
    if rs_rt[cf].resend_at != 0 && rs_rt[cf].rq_head < 0 { rs_rt[cf].resend_at = 0; }
}

// ngx_resolve_name: false only when the wait cannot be set up.
fn rs_resolve(ci: i64) -> bool {
    let cf = rs_ctxs.items[ci].conf;
    if rs_ctxs.items[ci].bad { rs_finish(ci, RS_NXDOMAIN); return true; }
    var nm: u8[..512] = [];
    nm.append(rs_ctxs.items[ci].name[..]);
    return rs_name_locked(cf, ci, nm[..]) != RS_ERROR;
}

// ngx_resolve_name_locked: ctx may head a list of waits (after a CNAME).
recursive fn rs_name_locked(cf: i64, ctx: i64, name: const u8[:]) -> i64 {
    let now = rs_now();
    var rn = rs_lookup(cf, name);
    if rn >= 0 {
        var last = ctx;
        while rs_ctxs.items[last].next >= 0 { last = rs_ctxs.items[last].next; }
        if rs_nodes.items[rn].valid >= now {
            rs_q_remove(rn);
            rs_nodes.items[rn].expire = now + RS_EXPIRE;
            rs_q_head(rn, 2);
            let a4 = rs_nodes.items[rn].naddrs;
            let a6 = rs_nodes.items[rn].naddrs6;
            let na = (if a4 > 0 { a4 } else { 0 }) + (if a6 > 0 { a6 } else { 0 });
            if na > 0 {
                rs_ctxs.items[last].next = rs_nodes.items[rn].waiting;
                rs_nodes.items[rn].waiting = -1;
                rs_deliver_addrs(ctx, rn, true);
                return RS_OK;
            }
            // NGX_RESOLVE_CNAME
            let rec = rs_ctxs.items[ctx].recursion;
            rs_ctxs.items[ctx].recursion = rec + 1;
            if rec < RS_MAX_RECURSION {
                var cn: u8[..512] = [];
                cn.append(rs_nodes.items[rn].cname[..]);
                return rs_name_locked(cf, ctx, cn[..]);
            }
            rs_ctxs.items[last].next = rs_nodes.items[rn].waiting;
            rs_nodes.items[rn].waiting = -1;
            rs_deliver(ctx, RS_NXDOMAIN);
            return RS_OK;
        }
        if rs_nodes.items[rn].waiting >= 0 {
            rs_set_timeout(ctx);
            rs_ctxs.items[last].next = rs_nodes.items[rn].waiting;
            rs_nodes.items[rn].waiting = ctx;
            var c = ctx;
            while c >= 0 {
                rs_ctxs.items[c].state = RS_AGAIN;
                rs_ctxs.items[c].node = rn;
                c = rs_ctxs.items[c].next;
            }
            return RS_AGAIN;
        }
        rs_q_remove(rn);
        rs_free_addrs(rn);
        rs_nodes.items[rn].cname.clear();
        rs_nodes.items[rn].q4 = false;
        rs_nodes.items[rn].q6 = false;
    } else {
        rn = rs_node_new(cf, name);
    }
    if !rs_create_query(rn) {
        rs_node_delete(rn);
        rs_deliver(ctx, RS_NXDOMAIN);
        return RS_OK;
    }
    let nconn = rs_confs[cf].srv_n;
    rs_nodes.items[rn].last_conn = rs_rt[cf].last_conn;
    rs_rt[cf].last_conn++;
    if rs_rt[cf].last_conn == nconn { rs_rt[cf].last_conn = 0; }
    rs_nodes.items[rn].naddrs = if rs_confs[cf].ipv4 { -1 } else { 0 };
    rs_nodes.items[rn].tcp = false;
    rs_nodes.items[rn].naddrs6 = if rs_confs[cf].ipv6 { -1 } else { 0 };
    rs_nodes.items[rn].tcp6 = false;
    if !rs_send_query(rn) {
        // immediately retry once on failure
        rs_nodes.items[rn].last_conn++;
        if rs_nodes.items[rn].last_conn == nconn { rs_nodes.items[rn].last_conn = 0; }
        rs_send_query(rn);
    }
    rs_set_timeout(ctx);
    if rs_rt[cf].rq_head < 0 { rs_resend_arm(cf, RS_RESEND); }
    rs_nodes.items[rn].expire = now + RS_RESEND;
    rs_q_head(rn, 1);
    rs_nodes.items[rn].code = 0;
    rs_nodes.items[rn].cname.clear();
    rs_nodes.items[rn].valid = 0;
    rs_nodes.items[rn].ttl = 0xffffffff;
    rs_nodes.items[rn].waiting = ctx;
    var c = ctx;
    while c >= 0 {
        rs_ctxs.items[c].state = RS_AGAIN;
        rs_ctxs.items[c].node = rn;
        c = rs_ctxs.items[c].next;
    }
    return RS_AGAIN;
}

// ngx_resolver_create_name_query: false (NGX_DECLINED) for a name that cannot be asked
fn rs_create_query(rn: i64) -> bool {
    let cf = rs_nodes.items[rn].conf;
    var nm: u8[..512] = [];
    nm.append(rs_nodes.items[rn].name[..]);
    rs_nodes.items[rn].q4 = false;
    rs_nodes.items[rn].q6 = false;
    if nm.len == 0 { return false; }
    var q: u8[..544] = [];
    // ident (set when sent), recursion desired, one question
    q.append([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    var start = 0;
    for i in nm.len + 1 {
        if i == nm.len || nm[i] == '.' {
            let l = i - start;
            if l == 0 || l > 255 { return false; }
            q.push(l as u8);
            q.append(nm[start..i]);
            start = i + 1;
        }
    }
    q.append([0, 0, 1, 0, 1]);
    rs_nodes.items[rn].query.clear();
    rs_nodes.items[rn].query.append(q[..]);
    if rs_confs[cf].ipv4 { rs_nodes.items[rn].q4 = true; rs_nodes.items[rn].ident = (rs_random() & 0xffff) as i64; }
    if rs_confs[cf].ipv6 { rs_nodes.items[rn].q6 = true; rs_nodes.items[rn].ident6 = (rs_random() & 0xffff) as i64; }
    return true;
}

fn rs_query(rn: i64, six: bool, out: u8[..544]&) {
    out.clear();
    out.append(rs_nodes.items[rn].query[..]);
    let id = if six { rs_nodes.items[rn].ident6 } else { rs_nodes.items[rn].ident };
    out[0] = ((id >> 8) & 255) as u8;
    out[1] = (id & 255) as u8;
    if six { out[out.len - 3] = 28; }
}

// ngx_resolver_send_query: the pending queries of a name to its current server
fn rs_send_query(rn: i64) -> bool {
    let cf = rs_nodes.items[rn].conf;
    let si = rs_confs[cf].srv_start + rs_nodes.items[rn].last_conn;
    var q: u8[..544] = [];
    if rs_nodes.items[rn].q4 && rs_nodes.items[rn].naddrs == -1 {
        rs_query(rn, false, q);
        let ok = if rs_nodes.items[rn].tcp { rs_send_tcp(si, q[..]) } else { rs_send_udp_node(rn, false, si, q[..]) };
        if !ok { return false; }
    }
    if rs_nodes.items[rn].q6 && rs_nodes.items[rn].naddrs6 == -1 {
        rs_query(rn, true, q);
        let ok = if rs_nodes.items[rn].tcp6 { rs_send_tcp(si, q[..]) } else { rs_send_udp_node(rn, true, si, q[..]) };
        if !ok { return false; }
    }
    return true;
}

// ---- Ephemeral per-query UDP (RFC 5452 source-port randomization) ----
fn rs_send_udp_node(rn: i64, six: bool, si: i64, q: const u8[:]) -> bool {
    if six { rs_udp_slot_close(rs_nodes.items[rn].ufd6); } else { rs_udp_slot_close(rs_nodes.items[rn].ufd4); }
    let s = rs_srvs[si];
    let fd = if s.fam == 6 { uio_udp_connect6(s.a6, s.port as i32) } else { hio_udp_connect(s.addr, s.port as i32) };
    if fd < 0 { rs_log_conn(3, -fd, "connect() failed", si); return false; }
    let n = io_write(fd, q);
    if n != q.len {
        if n < 0 && -n != E_AGAIN { rs_log_conn(4, -n, "send() failed", si); }
        else { rs_log_conn(3, -1, "send() incomplete", si); }
        io_close(fd);
        return false;
    }
    let g = rs_next_gen();
    let ui = rs_udps.alloc_index(RsUdp { used: true, fd: fd, cf: rs_nodes.items[rn].conf, si: si, rn: rn, six: six, gen: g });
    if six { rs_nodes.items[rn].ufd6 = ui; } else { rs_nodes.items[rn].ufd4 = ui; }
    io_epoll_ctl(rs_ep, 1, fd, TOK_RS | ((g as u64) << 32) | ((ui as u64) << 1), EPOLLIN | EPOLLET);
    return true;
}

fn rs_udp_read_slot(ui: i64, g: u32) {
    var buf: u8[4096] = [0; 4096];
    loop {
        if ui >= rs_udps.items.len || !rs_udps.items[ui].used || rs_udps.items[ui].gen != g { return; }
        let fd = rs_udps.items[ui].fd;
        let cf = rs_udps.items[ui].cf;
        let si = rs_udps.items[ui].si;
        let exp_rn = rs_udps.items[ui].rn;
        let exp_six = rs_udps.items[ui].six;
        let n = io_read(fd, buf[..]);
        if n < 0 && -n == E_AGAIN { return; }
        if n < 0 {
            rs_log_conn(4, -n, "recv() failed", si);
            if exp_rn >= 0 && exp_rn < rs_nodes.items.len && rs_nodes.items[exp_rn].used {
                if exp_six && rs_nodes.items[exp_rn].ufd6 == ui { rs_udp_slot_close(rs_nodes.items[exp_rn].ufd6); }
                else if !exp_six && rs_nodes.items[exp_rn].ufd4 == ui { rs_udp_slot_close(rs_nodes.items[exp_rn].ufd4); }
            }
            return;
        }
        rs_process_response(cf, buf[..n], false, exp_rn, exp_six);
    }
}

// ---- TCP ----
fn rs_tcp_close(si: i64) {
    let fd = rs_conns[si].tcp;
    if fd < 0 { return; }
    io_epoll_ctl(rs_ep, 2, fd, 0, 0);
    io_close(fd);
    rs_conns[si].tcp = -1;
    rs_conns[si].wready = false;
    rs_conns[si].tcp_deadline = 0;
}

fn rs_send_tcp(si: i64, q: const u8[:]) -> bool {
    var connected = true;
    if rs_conns[si].tcp < 0 {
        if rs_conns[si].r_cap == 0 {
            let s = rs_mem.alloc_slice(2 + 65535);
            rs_conns[si].r_off = rs_mem.items.range_index(s);
            rs_conns[si].r_cap = 2 + 65535;
        }
        if rs_conns[si].w_cap == 0 {
            let s = rs_mem.alloc_slice(8192);
            rs_conns[si].w_off = rs_mem.items.range_index(s);
            rs_conns[si].w_cap = 8192;
        }
        rs_conns[si].r_len = 0;
        rs_conns[si].w_len = 0;
        let s = rs_srvs[si];
        let fd = if s.fam == 6 { uio_socket6() } else { uio_socket(0) };
        if fd < 0 { rs_log_conn(2, -fd, "socket() failed", si); return false; }
        let rc = if s.fam == 6 { uio_connect6(fd, s.a6, s.port as i32) } else { uio_connect4(fd, s.addr, s.port as i32) };
        if rc != 0 && rc != -115 {
            rs_log_conn(4, -rc, "connect() failed", si);
            io_close(fd);
            return false;
        }
        let g = rs_next_gen();
        rs_conns[si].tcp = fd;
        rs_conns[si].tgen = g;
        rs_conns[si].wready = rc == 0;
        io_epoll_ctl(rs_ep, 1, fd, TOK_RS | ((g as u64) << 32) | ((si as u64) << 1) | 1,
                     EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
        rs_tcp_timer(si);
        connected = rc == 0;
    }
    let R = rs_conns[si];
    if R.w_cap - R.w_len < 2 + q.len { rs_log_conn(3, -1, "buffer overflow", si); return false; }
    let at = R.w_off + R.w_len;
    rs_mem.items[at] = ((q.len >> 8) & 255) as u8;
    rs_mem.items[at + 1] = (q.len & 255) as u8;
    rs_mem.items[at + 2..at + 2 + q.len].move_from(q);
    rs_conns[si].w_len = R.w_len + 2 + q.len;
    if connected { rs_tcp_write(si); }
    return true;
}

fn rs_tcp_write(si: i64) {
    let fd = rs_conns[si].tcp;
    let off = rs_conns[si].w_off;
    var pos = 0;
    var sent = false;
    while rs_conns[si].wready && pos < rs_conns[si].w_len {
        let n = io_write(fd, rs_mem.items[off + pos..off + rs_conns[si].w_len]);
        if n < 0 && -n == E_AGAIN { rs_conns[si].wready = false; break; }
        if n <= 0 { rs_tcp_close(si); return; }
        pos += n;
        sent = true;
    }
    if pos > 0 {
        let left = rs_conns[si].w_len - pos;
        var t: u8[>..] = [];
        t.append(rs_mem.items[off + pos..off + pos + left]);
        rs_mem.items[off..off + left].move_from(t[..]);
        rs_conns[si].w_len = left;
    }
    if sent { rs_tcp_timer(si); }
}

fn rs_tcp_read(si: i64) {
    let fd = rs_conns[si].tcp;
    let cf = rs_conns[si].conf;
    let off = rs_conns[si].r_off;
    loop {
        let len = rs_conns[si].r_len;
        let n = io_read(fd, rs_mem.items[off + len..off + rs_conns[si].r_cap]);
        if n < 0 && -n == E_AGAIN { return; }
        if n <= 0 { rs_tcp_close(si); return; }
        rs_conns[si].r_len = len + n;
        var pos = 0;
        loop {
            let size = rs_conns[si].r_len - pos;
            if size < 2 { break; }
            let ql = ((rs_mem.items[off + pos] as i64) << 8) + (rs_mem.items[off + pos + 1] as i64);
            if size < 2 + ql { break; }
            var pkt: u8[>..] = [];
            pkt.append(rs_mem.items[off + pos + 2..off + pos + 2 + ql]);
            rs_process_response(cf, pkt[..], true, -1, false);
            if rs_conns[si].tcp != fd { return; }
            pos += 2 + ql;
        }
        if pos > 0 {
            let left = rs_conns[si].r_len - pos;
            var t: u8[>..] = [];
            t.append(rs_mem.items[off + pos..off + pos + left]);
            rs_mem.items[off..off + left].move_from(t[..]);
            rs_conns[si].r_len = left;
        }
    }
}

// An event on a name server socket (TOK_RS | gen << 32 | id << 1 | tcp).
fn rs_event(token: u64, events: u32) {
    let id = ((token & 0xffffffff) >> 1) as i64;
    let tcp = (token & 1) != 0;
    let g = ((token >> 32) & 0x0fffffff) as u32;
    if tcp {
        if id >= rs_conns.len || rs_conns[id].tcp < 0 || rs_conns[id].tgen != g { return; }
        if (events & EPOLLOUT) != 0 {
            rs_conns[id].wready = true;
            rs_tcp_write(id);
        }
        if rs_conns[id].tcp >= 0 && rs_conns[id].tgen == g && (events & (EPOLLIN | EPOLLRDHUP | 0x18)) != 0 { rs_tcp_read(id); }
        return;
    }
    if id >= rs_udps.items.len || !rs_udps.items[id].used || rs_udps.items[id].gen != g { return; }
    rs_udp_read_slot(id, g);
}

// ---- ngx_resolver_resend ----
fn rs_resend(cf: i64) -> i64 {
    let now = rs_now();
    let nconn = rs_confs[cf].srv_n;
    loop {
        let k = rs_rt[cf].rq_tail;
        if k < 0 { return 0; }
        if now < rs_nodes.items[k].expire { return rs_nodes.items[k].expire - now; }
        rs_q_remove(k);
        if rs_nodes.items[k].waiting >= 0 {
            rs_nodes.items[k].last_conn++;
            if rs_nodes.items[k].last_conn == nconn { rs_nodes.items[k].last_conn = 0; }
            if rs_nodes.items[k].q4 && rs_nodes.items[k].naddrs == -1 { rs_nodes.items[k].ident = (rs_random() & 0xffff) as i64; }
            if rs_nodes.items[k].q6 && rs_nodes.items[k].naddrs6 == -1 { rs_nodes.items[k].ident6 = (rs_random() & 0xffff) as i64; }
            rs_send_query(k);
            rs_nodes.items[k].expire = now + RS_RESEND;
            rs_q_head(k, 1);
            continue;
        }
        rs_node_delete(k);
    }
}

// ---- responses ----
fn rs_be16(b: const u8[:], i: i64) -> i64 { return ((b[i] as i64) << 8) + (b[i + 1] as i64); }

fn rs_short() { rs_log(4, "short DNS response"); }

// ngx_resolver_copy: the (compressed) name at src, lower-cased, without the trailing dot.
// Enforces strictly backward compression pointers (12 <= target < limit) to prevent pointer loops and header reads.
fn rs_copy(buf: const u8[:], src: i64, out: u8[>..]&) -> bool {
    let last = buf.len;
    var p = src;
    var limit = last;
    var jumped = false;
    var len = 0;
    var ok = false;
    for it in 128 {
        if p >= last { rs_log(4, "name is out of DNS response"); return false; }
        let c = buf[p] as i64;
        p++;
        if c == 0 { ok = true; break; }
        if (c & 0xc0) != 0 {
            if (c & 0xc0) != 0xc0 { rs_log(4, "invalid label type in DNS response"); return false; }
            let ptr_pos = p - 1;
            if !jumped { limit = ptr_pos; jumped = true; }
            if p >= last { rs_log(4, "name is out of DNS response"); return false; }
            let target = ((c & 0x3f) << 8) + (buf[p] as i64);
            if target < 12 || target >= limit { rs_log(4, "compression pointers loop in DNS response"); return false; }
            limit = target;
            p = target;
        } else {
            len += 1 + c;
            p += c;
        }
        if p >= last { rs_log(4, "name is out of DNS response"); return false; }
    }
    if !ok { rs_log(4, "compression pointers loop in DNS response"); return false; }
    out.clear();
    if len == 0 { return true; }
    if len - 1 > RS_NAME { rs_log(4, "name is out of DNS response"); return false; }
    var s = src;
    loop {
        let c = buf[s] as i64;
        s++;
        if c == 0 { break; }
        if (c & 0xc0) != 0 {
            s = ((c & 0x3f) << 8) + (buf[s] as i64);
        } else {
            for k in c {
                let x = buf[s + k];
                out.push(if x >= 'A' && x <= 'Z' { x + 32 } else { x });
            }
            s += c;
            out.push('.');
        }
    }
    out.resize(len - 1);
    return true;
}

// Tracks the validated owner-name chain (question name plus CNAME targets chained from it) in an Answer section.
struct RsChain { n: i64 = 0, names: u8[..512][8] = [[]; 8] }

fn rs_chain_has(ch: RsChain&, nm: const u8[:]) -> bool {
    for k in ch.n {
        if ch.names[k][..] == nm { return true; }
    }
    return false;
}

fn rs_chain_add(ch: RsChain&, nm: const u8[:]) -> bool {
    if nm.len == 0 || nm.len > 512 || ch.n >= 8 || rs_chain_has(ch, nm) { return false; }
    ch.names[ch.n].clear();
    ch.names[ch.n].append(nm);
    ch.n++;
    return true;
}

fn rs_chain_collect(buf: const u8[:], ans: i64, nan: i64, qname: const u8[:], ch: RsChain&) {
    let n = buf.len;
    ch = RsChain {};
    rs_chain_add(ch, qname);
    var own: u8[>..] = [];
    var tgt: u8[>..] = [];
    for _ in 8 {
        var added = false;
        var i = ans;
        for a in nan {
            let start = i;
            var ok = false;
            while i < n {
                if (buf[i] & 0xc0) != 0 { i += 2; ok = true; break; }
                if buf[i] == 0 { i++; ok = true; break; }
                i += 1 + (buf[i] as i64);
            }
            if !ok || i + 10 > n { break; }
            let typ = rs_be16(buf, i);
            let class = rs_be16(buf, i + 2);
            let len = rs_be16(buf, i + 8);
            i += 10;
            if i + len > n { break; }
            if typ == 5 && class == 1 {
                if rs_copy(buf, start, own) && rs_chain_has(ch, own[..]) {
                    if rs_copy(buf, i, tgt) && rs_chain_add(ch, tgt[..]) { added = true; }
                }
            }
            i += len;
        }
        if !added { break; }
    }
}

// ngx_resolver_process_response
fn rs_process_response(cf: i64, buf: const u8[:], tcp: bool, exp_rn: i64, exp_six: bool) {
    let n = buf.len;
    if n < 12 { rs_short(); return; }
    let ident = rs_be16(buf, 0);
    let flags = rs_be16(buf, 2);
    let nqs = rs_be16(buf, 4);
    let nan = rs_be16(buf, 6);
    let trunc = (flags & 0x0200) != 0;
    var m: u8[>..] = [];
    // response to a standard query
    if (flags & 0xf870) != 0x8000 || (trunc && tcp) {
        format(m, "invalid ", if tcp { "TCP" } else { "UDP" }, " DNS response ", ident, " fl:");
        rs_hex4(m, flags);
        rs_log(4, m);
        return;
    }
    let code = flags & 0xf;
    if code == RS_FORMERR {
        var times = 0;
        var k = rs_rt[cf].rq_head;
        while k >= 0 && times < 100 {
            times++;
            let N .= rs_nodes.items[k];
            if (N.q4 && N.ident == ident) || (N.q6 && N.ident6 == ident) {
                format(m, "DNS error (", code, ": ", rs_strerror(code), "), query id:", ident, ", name:\"", N.name[..], "\"");
                rs_log(4, m);
                return;
            }
            k = N.qnext;
        }
        format(m, "DNS error (", code, ": ", rs_strerror(code), "), query id:", ident);
        rs_log(4, m);
        return;
    }
    if code > RS_REFUSED {
        format(m, "DNS error (", code, ": ", rs_strerror(code), "), query id:", ident);
        rs_log(4, m);
        return;
    }
    if nqs != 1 { rs_log(4, "invalid number of questions in DNS response"); return; }
    var i = 12;
    var found = false;
    while i < n {
        if (buf[i] & 0xc0) != 0 { rs_log(4, "unexpected compression pointer in DNS response"); return; }
        if buf[i] == 0 { found = true; break; }
        i += 1 + (buf[i] as i64);
    }
    if !found { rs_short(); return; }
    if i == 12 { rs_log(4, "zero-length domain name in DNS response"); return; }
    i++;
    if i + 4 + nan * 12 > n { rs_short(); return; }
    let qtype = rs_be16(buf, i);
    let qclass = rs_be16(buf, i + 2);
    if qclass != 1 {
        format(m, "unknown query class ", qclass, " in DNS response");
        rs_log(4, m);
        return;
    }
    if qtype == 1 || qtype == 28 {
        rs_process_a(cf, buf, ident, code, qtype, nan, trunc, i + 4, exp_rn, exp_six);
        return;
    }
    if qtype == 33 {
        rs_process_srv(cf, buf, ident, code, nan, trunc, i + 4, exp_rn);
        return;
    }
    if qtype == 12 {
        rs_process_ptr(cf, buf, ident, code, nan, i + 4, exp_rn);
        return;
    }
    format(m, "unknown query type ", qtype, " in DNS response");
    rs_log(4, m);
}

// ngx_resolver_process_a
fn rs_process_a(cf: i64, buf: const u8[:], ident: i64, code0: i64, qtype: i64, nan: i64, trunc: bool, ans: i64,
                exp_rn: i64, exp_six: bool) {
    let n = buf.len;
    let now = rs_now();
    var m: u8[>..] = [];
    var name: u8[>..] = [];
    if !rs_copy(buf, 12, name) { return; }
    let rn = rs_lookup(cf, name[..]);
    if rn < 0 || (exp_rn >= 0 && rn != exp_rn) {
        format(m, "unexpected DNS response for ", name);
        rs_log(4, m);
        return;
    }
    let six = qtype == 28;
    if exp_rn >= 0 && six != exp_six {
        format(m, "unexpected DNS response for ", name);
        rs_log(4, m);
        return;
    }
    var qident = 0;
    if six {
        if !rs_nodes.items[rn].q6 || rs_nodes.items[rn].naddrs6 != -1 {
            format(m, "unexpected DNS response for ", name);
            rs_log(4, m);
            return;
        }
        if trunc && rs_nodes.items[rn].tcp6 { return; }
        qident = rs_nodes.items[rn].ident6;
    } else {
        if !rs_nodes.items[rn].q4 || rs_nodes.items[rn].naddrs != -1 {
            format(m, "unexpected DNS response for ", name);
            rs_log(4, m);
            return;
        }
        if trunc && rs_nodes.items[rn].tcp { return; }
        qident = rs_nodes.items[rn].ident;
    }
    if ident != qident {
        format(m, "wrong ident ", ident, " in DNS response for ", name, ", expect ", qident);
        rs_log(4, m);
        return;
    }
    // Validated query-id + source-port response: close this query's ephemeral UDP socket.
    if six { rs_udp_slot_close(rs_nodes.items[rn].ufd6); } else { rs_udp_slot_close(rs_nodes.items[rn].ufd4); }
    if trunc {
        rs_q_remove(rn);
        if rs_nodes.items[rn].waiting < 0 { rs_node_delete(rn); return; }
        let si = rs_confs[cf].srv_start + rs_nodes.items[rn].last_conn;
        var q: u8[..544] = [];
        if six { rs_nodes.items[rn].tcp6 = true; } else { rs_nodes.items[rn].tcp = true; }
        rs_query(rn, six, q);
        rs_send_tcp(si, q[..]);
        rs_nodes.items[rn].expire = now + RS_RESEND;
        rs_q_head(rn, 1);
        return;
    }
    var code = code0;
    if code == 0 && rs_nodes.items[rn].code != 0 { code = rs_nodes.items[rn].code; }
    var do_export = false;
    if code == 0 && nan == 0 {
        if six {
            rs_nodes.items[rn].naddrs6 = 0;
            if rs_nodes.items[rn].naddrs == -1 { return; }
            if rs_nodes.items[rn].naddrs > 0 { do_export = true; }
        } else {
            rs_nodes.items[rn].naddrs = 0;
            if rs_nodes.items[rn].naddrs6 == -1 { return; }
            if rs_nodes.items[rn].naddrs6 > 0 { do_export = true; }
        }
        if !do_export { code = RS_NXDOMAIN; }
    }
    if !do_export && code != 0 {
        if six {
            rs_nodes.items[rn].naddrs6 = 0;
            if rs_nodes.items[rn].naddrs == -1 { rs_nodes.items[rn].code = code; return; }
        } else {
            rs_nodes.items[rn].naddrs = 0;
            if rs_nodes.items[rn].naddrs6 == -1 { rs_nodes.items[rn].code = code; return; }
        }
        let chain = rs_nodes.items[rn].waiting;
        rs_nodes.items[rn].waiting = -1;
        rs_node_delete(rn);
        rs_deliver(chain, code);
        return;
    }
    var cname = -1;
    if !do_export {
        var chain = RsChain {};
        rs_chain_collect(buf, ans, nan, name[..], chain);
        var own: u8[>..] = [];
        var i = ans;
        var naddrs = 0;
        for a in nan {
            let start = i;
            var ok = false;
            var test_len = false;
            while i < n {
                if (buf[i] & 0xc0) != 0 { i += 2; ok = true; break; }
                if buf[i] == 0 { i++; ok = true; test_len = true; break; }
                i += 1 + (buf[i] as i64);
            }
            if !ok { rs_short(); return; }
            if test_len && i - start < 2 { rs_log(4, "invalid name in DNS response"); return; }
            if i + 10 > n { rs_short(); return; }
            let typ = rs_be16(buf, i);
            let class = rs_be16(buf, i + 2);
            let len = rs_be16(buf, i + 8);
            var ttl = (rs_be16(buf, i + 4) << 16) + rs_be16(buf, i + 6);
            if class != 1 {
                format(m, "unexpected RR class ", class, " in DNS response");
                rs_log(4, m);
                return;
            }
            if ttl >= 0x80000000 { ttl = 0; }
            i += 10;
            if i + len > n { rs_short(); return; }
            if typ == 1 || typ == 28 || typ == 5 {
                if !rs_copy(buf, start, own) { return; }
                if !rs_chain_has(chain, own[..]) {
                    i += len;
                    continue;
                }
            }
            if ttl < rs_nodes.items[rn].ttl { rs_nodes.items[rn].ttl = ttl; }
            if typ == 1 {
                if qtype != 1 { rs_log(4, "unexpected A record in DNS response"); return; }
                if len != 4 { rs_log(4, "invalid A record in DNS response"); return; }
                if i + 4 > n { rs_short(); return; }
                naddrs++;
            } else if typ == 28 {
                if qtype != 28 { rs_log(4, "unexpected AAAA record in DNS response"); return; }
                if len != 16 { rs_log(4, "invalid AAAA record in DNS response"); return; }
                if i + 16 > n { rs_short(); return; }
                naddrs++;
            } else if typ == 5 {
                cname = i;
            } else if typ != 39 {
                m.clear();
                format(m, "unexpected RR type ", typ, " in DNS response");
                rs_log(4, m);
            }
            i += len;
        }
        if naddrs > 0 {
            var off = 0;
            if six {
                let s = rs_a6.alloc_slice(naddrs * 16);
                off = rs_a6.items.range_index(s);
                rs_nodes.items[rn].a6_off = off;
                rs_nodes.items[rn].a6_n = naddrs;
                rs_nodes.items[rn].naddrs6 = naddrs;
            } else {
                let s = rs_a.alloc_slice(naddrs);
                off = rs_a.items.range_index(s);
                rs_nodes.items[rn].a_off = off;
                rs_nodes.items[rn].a_n = naddrs;
                rs_nodes.items[rn].naddrs = naddrs;
            }
            var j = 0;
            i = ans;
            for a in nan {
                let start = i;
                loop {
                    if (buf[i] & 0xc0) != 0 { i += 2; break; }
                    if buf[i] == 0 { i++; break; }
                    i += 1 + (buf[i] as i64);
                }
                let typ = rs_be16(buf, i);
                let len = rs_be16(buf, i + 8);
                i += 10;
                if (typ == 1 && !six) || (typ == 28 && six) {
                    if !rs_copy(buf, start, own) || !rs_chain_has(chain, own[..]) {
                        i += len;
                        continue;
                    }
                    if typ == 1 && !six {
                        rs_a.items[off + j] = ((buf[i] as u32) << 24) | ((buf[i + 1] as u32) << 16) | ((buf[i + 2] as u32) << 8) | (buf[i + 3] as u32);
                        j++;
                        if j == naddrs {
                            if rs_nodes.items[rn].naddrs6 == -1 { return; }
                            break;
                        }
                    } else if typ == 28 && six {
                        for b in 16 { rs_a6.items[off + j * 16 + b] = buf[i + b]; }
                        j++;
                        if j == naddrs {
                            if rs_nodes.items[rn].naddrs == -1 { return; }
                            break;
                        }
                    }
                }
                i += len;
            }
        }
        if six { if rs_nodes.items[rn].naddrs6 == -1 { rs_nodes.items[rn].naddrs6 = 0; } }
        else { if rs_nodes.items[rn].naddrs == -1 { rs_nodes.items[rn].naddrs = 0; } }
        let a4 = rs_nodes.items[rn].naddrs;
        let a6 = rs_nodes.items[rn].naddrs6;
        if a4 != -1 && a6 != -1 && a4 + a6 > 0 { do_export = true; }
    }
    let valid = rs_confs[cf].valid;
    if do_export {
        rs_q_remove(rn);
        rs_nodes.items[rn].valid = now + (if valid > 0 { valid } else { rs_nodes.items[rn].ttl });
        rs_nodes.items[rn].expire = now + RS_EXPIRE;
        rs_q_head(rn, 2);
        let chain = rs_nodes.items[rn].waiting;
        rs_nodes.items[rn].waiting = -1;
        rs_deliver_addrs(chain, rn, false);
        rs_nodes.items[rn].q4 = false;
        rs_nodes.items[rn].q6 = false;
        return;
    }
    if cname >= 0 {
        // CNAME only
        if rs_nodes.items[rn].naddrs == -1 || rs_nodes.items[rn].naddrs6 == -1 { return; }
        var cn: u8[>..] = [];
        if !rs_copy(buf, cname, cn) { return; }
        rs_q_remove(rn);
        rs_nodes.items[rn].cname.clear();
        rs_nodes.items[rn].cname.append(cn[..]);
        rs_nodes.items[rn].valid = now + (if valid > 0 { valid } else { rs_nodes.items[rn].ttl });
        rs_nodes.items[rn].expire = now + RS_EXPIRE;
        rs_q_head(rn, 2);
        rs_nodes.items[rn].q4 = false;
        rs_nodes.items[rn].q6 = false;
        let chain = rs_nodes.items[rn].waiting;
        rs_nodes.items[rn].waiting = -1;
        if chain >= 0 {
            let rec = rs_ctxs.items[chain].recursion;
            rs_ctxs.items[chain].recursion = rec + 1;
            if rec >= RS_MAX_RECURSION { rs_deliver(chain, RS_NXDOMAIN); return; }
            var c = chain;
            while c >= 0 { rs_ctxs.items[c].node = -1; c = rs_ctxs.items[c].next; }
            var cnf: u8[..512] = [];
            cnf.append(cn[..]);
            if rs_name_locked(cf, chain, cnf[..]) == RS_ERROR { rs_deliver(chain, RS_ERROR); }
        }
        return;
    }
    rs_log(4, "no A or CNAME types in DNS response");
}

// ---- SRV (ngx_resolve_srv for the upstream zone: the records only; the zone resolves their names itself) ----
fn rs_lookup_srv(cf: i64, name: const u8[:]) -> i64 {
    var k = rs_hash[rs_hashv(cf, name)];
    while k >= 0 {
        let N .= rs_nodes.items[k];
        if N.conf == cf && N.srv && N.name[..] == name { return k; }
        k = N.hnext;
    }
    return -1;
}

// The waits of chain get the records of rn
fn rs_deliver_srv(chain: i64, rn: i64) {
    var c = chain;
    while c >= 0 {
        let nx = rs_ctxs.items[c].next;
        let n = rs_nodes.items[rn].sv_n;
        if n > 0 {
            let s = rs_sv.alloc_slice(n);
            let off = rs_sv.items.range_index(s);
            for i in n { rs_sv.items[off + i] = rs_sv.items[rs_nodes.items[rn].sv_off + i]; }
            rs_ctxs.items[c].sv_off = off;
            rs_ctxs.items[c].sv_n = n;
        }
        rs_ctxs.items[c].valid = rs_nodes.items[rn].valid;
        rs_finish(c, RS_OK);
        c = nx;
    }
}

fn rs_srv_count(ci: i64) -> i64 { return rs_ctxs.items[ci].sv_n; }
fn rs_srv_get(ci: i64, i: i64) -> RsSrvRec { return rs_sv.items[rs_ctxs.items[ci].sv_off + i]; }
fn rs_valid(ci: i64) -> i64 { return rs_ctxs.items[ci].valid; }

// ngx_resolve_srv_locked for the wait ci (its name is the SRV name, "_service._tcp.host")
fn rs_resolve_srv(ci: i64) -> bool {
    let cf = rs_ctxs.items[ci].conf;
    var nm: u8[..512] = [];
    nm.append(rs_ctxs.items[ci].name[..]);
    rs_srv_locked(cf, ci, nm[..]);
    return true;
}

// ngx_resolve_name_locked for an SRV name: ci may head a list of waits (after a CNAME)
recursive fn rs_srv_locked(cf: i64, ci: i64, name: const u8[:]) {
    var nm: u8[..512] = [];
    nm.append(name);
    let now = rs_now();
    var rn = rs_lookup_srv(cf, nm[..]);
    var last = ci;
    while rs_ctxs.items[last].next >= 0 { last = rs_ctxs.items[last].next; }
    if rn >= 0 {
        if rs_nodes.items[rn].valid >= now {
            rs_q_remove(rn);
            rs_nodes.items[rn].expire = now + RS_EXPIRE;
            rs_q_head(rn, 2);
            if rs_nodes.items[rn].sv_n > 0 { rs_deliver_srv(ci, rn); return; }
            // a CNAME
            let rec = rs_ctxs.items[ci].recursion;
            rs_ctxs.items[ci].recursion = rec + 1;
            if rec >= RS_MAX_RECURSION { rs_deliver(ci, RS_NXDOMAIN); return; }
            var cn: u8[..512] = [];
            cn.append(rs_nodes.items[rn].cname[..]);
            rs_srv_locked(cf, ci, cn[..]);
            return;
        }
        if rs_nodes.items[rn].waiting >= 0 {
            rs_set_timeout(ci);
            rs_ctxs.items[last].next = rs_nodes.items[rn].waiting;
            rs_nodes.items[rn].waiting = ci;
            var c = ci;
            while c >= 0 { rs_ctxs.items[c].state = RS_AGAIN; rs_ctxs.items[c].node = rn; c = rs_ctxs.items[c].next; }
            return;
        }
        rs_nodes.items[rn].cname.clear();
        rs_q_remove(rn);
        rs_free_addrs(rn);
    } else {
        rn = rs_node_new(cf, nm[..]);
        rs_nodes.items[rn].srv = true;
    }
    if !rs_create_query(rn) {
        rs_node_delete(rn);
        rs_deliver(ci, RS_NXDOMAIN);
        return;
    }
    // one SRV question (ngx_resolver_create_srv_query)
    let ql = rs_nodes.items[rn].query.len;
    rs_nodes.items[rn].query[ql - 3] = 33;
    rs_nodes.items[rn].q4 = true;
    rs_nodes.items[rn].q6 = false;
    rs_nodes.items[rn].ident = (rs_random() & 0xffff) as i64;
    let nconn = rs_confs[cf].srv_n;
    rs_nodes.items[rn].last_conn = rs_rt[cf].last_conn;
    rs_rt[cf].last_conn++;
    if rs_rt[cf].last_conn == nconn { rs_rt[cf].last_conn = 0; }
    rs_nodes.items[rn].naddrs = -1;
    rs_nodes.items[rn].naddrs6 = 0;
    rs_nodes.items[rn].tcp = false;
    rs_nodes.items[rn].tcp6 = false;
    if !rs_send_query(rn) {
        rs_nodes.items[rn].last_conn++;
        if rs_nodes.items[rn].last_conn == nconn { rs_nodes.items[rn].last_conn = 0; }
        rs_send_query(rn);
    }
    rs_set_timeout(ci);
    if rs_rt[cf].rq_head < 0 { rs_resend_arm(cf, RS_RESEND); }
    rs_nodes.items[rn].expire = now + RS_RESEND;
    rs_q_head(rn, 1);
    rs_nodes.items[rn].code = 0;
    rs_nodes.items[rn].valid = 0;
    rs_nodes.items[rn].ttl = 0xffffffff;
    rs_nodes.items[rn].waiting = ci;
    var c = ci;
    while c >= 0 { rs_ctxs.items[c].state = RS_AGAIN; rs_ctxs.items[c].node = rn; c = rs_ctxs.items[c].next; }
}

// ngx_resolver_process_srv
fn rs_process_srv(cf: i64, buf: const u8[:], ident: i64, code0: i64, nan: i64, trunc: bool, ans: i64, exp_rn: i64) {
    let n = buf.len;
    let now = rs_now();
    var m: u8[>..] = [];
    var name: u8[>..] = [];
    if !rs_copy(buf, 12, name) { return; }
    let rn = rs_lookup_srv(cf, name[..]);
    if rn < 0 || (exp_rn >= 0 && rn != exp_rn) || !rs_nodes.items[rn].q4 || rs_nodes.items[rn].naddrs != -1 {
        format(m, "unexpected DNS response for ", name);
        rs_log(4, m);
        return;
    }
    if trunc && rs_nodes.items[rn].tcp { return; }
    let qident = rs_nodes.items[rn].ident;
    if ident != qident {
        format(m, "wrong ident ", ident, " in DNS response for ", name, ", expect ", qident);
        rs_log(4, m);
        return;
    }
    rs_udp_slot_close(rs_nodes.items[rn].ufd4);
    if trunc {
        rs_q_remove(rn);
        if rs_nodes.items[rn].waiting < 0 { rs_node_delete(rn); return; }
        let si = rs_confs[cf].srv_start + rs_nodes.items[rn].last_conn;
        var q: u8[..544] = [];
        rs_nodes.items[rn].tcp = true;
        rs_query(rn, false, q);
        rs_send_tcp(si, q[..]);
        rs_nodes.items[rn].expire = now + RS_RESEND;
        rs_q_head(rn, 1);
        return;
    }
    var code = code0;
    if code == 0 && rs_nodes.items[rn].code != 0 { code = rs_nodes.items[rn].code; }
    if code == 0 && nan == 0 { code = RS_NXDOMAIN; }
    if code != 0 {
        let chain = rs_nodes.items[rn].waiting;
        rs_nodes.items[rn].waiting = -1;
        rs_node_delete(rn);
        rs_deliver(chain, code);
        return;
    }
    var recs: RsSrvRec[>..] = [];
    var cname = -1;
    var chain = RsChain {};
    rs_chain_collect(buf, ans, nan, name[..], chain);
    var own: u8[>..] = [];
    var i = ans;
    for a in nan {
        let start = i;
        var ok = false;
        var test_len = false;
        while i < n {
            if (buf[i] & 0xc0) != 0 { i += 2; ok = true; break; }
            if buf[i] == 0 { i++; ok = true; test_len = true; break; }
            i += 1 + (buf[i] as i64);
        }
        if !ok { rs_short(); return; }
        if test_len && i - start < 2 { rs_log(4, "invalid name in DNS response"); return; }
        if i + 10 > n { rs_short(); return; }
        let typ = rs_be16(buf, i);
        let class = rs_be16(buf, i + 2);
        let len = rs_be16(buf, i + 8);
        var ttl = (rs_be16(buf, i + 4) << 16) + rs_be16(buf, i + 6);
        if class != 1 {
            format(m, "unexpected RR class ", class, " in DNS response");
            rs_log(4, m);
            return;
        }
        if ttl >= 0x80000000 { ttl = 0; }
        i += 10;
        if i + len > n { rs_short(); return; }
        if typ == 33 || typ == 5 {
            if !rs_copy(buf, start, own) { return; }
            if !rs_chain_has(chain, own[..]) {
                i += len;
                continue;
            }
        }
        if ttl < rs_nodes.items[rn].ttl { rs_nodes.items[rn].ttl = ttl; }
        if typ == 33 {
            if len < 7 { rs_log(4, "invalid SRV record in DNS response"); return; }
            var r = RsSrvRec { prio: rs_be16(buf, i), weight: rs_be16(buf, i + 2), port: rs_be16(buf, i + 4) };
            var tn: u8[>..] = [];
            if !rs_copy(buf, i + 6, tn) { return; }
            if tn.len > 255 { tn.resize(255); }
            r.name.append(tn[..]);
            recs.push(r);
        } else if typ == 5 {
            cname = i;
        } else if typ != 39 {
            m.clear();
            format(m, "unexpected RR type ", typ, " in DNS response");
            rs_log(4, m);
        }
        i += len;
    }
    if recs.len == 0 && cname >= 0 {
        // CNAME only: the alias is asked for its SRV records
        var cn: u8[>..] = [];
        if !rs_copy(buf, cname, cn) { return; }
        rs_q_remove(rn);
        rs_nodes.items[rn].cname.clear();
        rs_nodes.items[rn].cname.append(cn[..]);
        let cvalid = rs_confs[cf].valid;
        rs_nodes.items[rn].valid = now + (if cvalid > 0 { cvalid } else { rs_nodes.items[rn].ttl });
        rs_nodes.items[rn].expire = now + RS_EXPIRE;
        rs_q_head(rn, 2);
        rs_nodes.items[rn].q4 = false;
        rs_nodes.items[rn].naddrs = 0;
        let chain = rs_nodes.items[rn].waiting;
        rs_nodes.items[rn].waiting = -1;
        if chain >= 0 {
            let rec = rs_ctxs.items[chain].recursion;
            rs_ctxs.items[chain].recursion = rec + 1;
            if rec >= RS_MAX_RECURSION { rs_deliver(chain, RS_NXDOMAIN); return; }
            var c = chain;
            while c >= 0 { rs_ctxs.items[c].node = -1; c = rs_ctxs.items[c].next; }
            var cnf: u8[..512] = [];
            cnf.append(cn[..]);
            rs_srv_locked(cf, chain, cnf[..]);
        }
        return;
    }
    if recs.len == 0 {
        let chain = rs_nodes.items[rn].waiting;
        rs_nodes.items[rn].waiting = -1;
        rs_log(4, "no SRV type in DNS response");
        rs_node_delete(rn);
        rs_deliver(chain, RS_NXDOMAIN);
        return;
    }
    // ngx_resolver_cmp_srvs: by priority (ngx_sort is stable)
    stable_sort(recs[..]) { x, y => x.prio < y.prio };
    let s = rs_sv.alloc_slice(recs.len);
    let off = rs_sv.items.range_index(s);
    for k in recs.len { rs_sv.items[off + k] = recs[k]; }
    rs_nodes.items[rn].sv_off = off;
    rs_nodes.items[rn].sv_n = recs.len;
    rs_nodes.items[rn].naddrs = 0;
    rs_q_remove(rn);
    let valid = rs_confs[cf].valid;
    rs_nodes.items[rn].valid = now + (if valid > 0 { valid } else { rs_nodes.items[rn].ttl });
    rs_nodes.items[rn].expire = now + RS_EXPIRE;
    rs_q_head(rn, 2);
    rs_nodes.items[rn].q4 = false;
    let chain = rs_nodes.items[rn].waiting;
    rs_nodes.items[rn].waiting = -1;
    rs_deliver_srv(chain, rn);
}

// ---- addresses (ngx_resolve_addr, IPv4/IPv6): the wait's name is the address's in-addr.arpa or ip6.arpa
// name; a result replaces it with the PTR answer ----
fn rs_ctx_new_addr(cf: i64, a4: u32, timeout: i64, owner: i64, owner_gen: u32) -> i64 {
    var nm: u8[>..] = [];
    format(nm, a4 & 255, ".", (a4 >> 8) & 255, ".", (a4 >> 16) & 255, ".", (a4 >> 24) & 255, ".in-addr.arpa");
    return rs_ctx_new(cf, nm, timeout, owner, owner_gen);
}

fn rs_ctx_new_addr6(cf: i64, a6: u8[16], timeout: i64, owner: i64, owner_gen: u32) -> i64 {
    let hex = "0123456789abcdef";
    var nm: u8[>..] = [];
    var k = 15;
    while k >= 0 {
        let b = a6[k];
        nm.push(hex[(b & 15) as i64]);
        nm.push('.');
        nm.push(hex[(b >> 4) as i64]);
        nm.push('.');
        k--;
    }
    nm.append("ip6.arpa");
    return rs_ctx_new(cf, nm, timeout, owner, owner_gen);
}

fn rs_lookup_ptr(cf: i64, name: const u8[:]) -> i64 {
    var k = rs_hash[rs_hashv(cf, name)];
    while k >= 0 {
        let N .= rs_nodes.items[k];
        if N.conf == cf && N.ptr && N.name[..] == name { return k; }
        k = N.hnext;
    }
    return -1;
}

fn rs_set_name(ci: i64, name: const u8[:]) {
    rs_ctxs.items[ci].name.clear();
    rs_ctxs.items[ci].name.append(name);
}

// false only when the wait cannot be set up
fn rs_resolve_addr(ci: i64) -> bool {
    let cf = rs_ctxs.items[ci].conf;
    let now = rs_now();
    var nm: u8[..512] = [];
    nm.append(rs_ctxs.items[ci].name[..]);
    var rn = rs_lookup_ptr(cf, nm[..]);
    if rn >= 0 {
        if rs_nodes.items[rn].valid >= now {
            rs_q_remove(rn);
            rs_nodes.items[rn].expire = now + RS_EXPIRE;
            rs_q_head(rn, 2);
            var ans: u8[..512] = [];
            ans.append(rs_nodes.items[rn].cname[..]);
            rs_set_name(ci, ans[..]);
            rs_ctxs.items[ci].valid = rs_nodes.items[rn].valid;
            rs_finish(ci, RS_OK);
            return true;
        }
        if rs_nodes.items[rn].waiting >= 0 {
            rs_set_timeout(ci);
            rs_ctxs.items[ci].next = rs_nodes.items[rn].waiting;
            rs_nodes.items[rn].waiting = ci;
            rs_ctxs.items[ci].state = RS_AGAIN;
            rs_ctxs.items[ci].node = rn;
            return true;
        }
        rs_q_remove(rn);
    } else {
        rn = rs_node_new(cf, nm[..]);
        rs_nodes.items[rn].ptr = true;
    }
    // ngx_resolver_create_addr_query
    var q: u8[..544] = [];
    q.append([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    var start = 0;
    for i in nm.len + 1 {
        if i == nm.len || nm[i] == '.' {
            q.push((i - start) as u8);
            q.append(nm[start..i]);
            start = i + 1;
        }
    }
    q.append([0, 0, 12, 0, 1]);
    rs_nodes.items[rn].query.clear();
    rs_nodes.items[rn].query.append(q[..]);
    rs_nodes.items[rn].q4 = true;
    rs_nodes.items[rn].q6 = false;
    rs_nodes.items[rn].ident = (rs_random() & 0xffff) as i64;
    let nconn = rs_confs[cf].srv_n;
    rs_nodes.items[rn].last_conn = rs_rt[cf].last_conn;
    rs_rt[cf].last_conn++;
    if rs_rt[cf].last_conn == nconn { rs_rt[cf].last_conn = 0; }
    rs_nodes.items[rn].naddrs = -1;
    rs_nodes.items[rn].naddrs6 = 0;
    rs_nodes.items[rn].tcp = false;
    if !rs_send_query(rn) {
        rs_nodes.items[rn].last_conn++;
        if rs_nodes.items[rn].last_conn == nconn { rs_nodes.items[rn].last_conn = 0; }
        rs_send_query(rn);
    }
    rs_set_timeout(ci);
    if rs_rt[cf].rq_head < 0 { rs_resend_arm(cf, RS_RESEND); }
    rs_nodes.items[rn].expire = now + RS_RESEND;
    rs_q_head(rn, 1);
    rs_nodes.items[rn].code = 0;
    rs_nodes.items[rn].cname.clear();
    rs_nodes.items[rn].valid = 0;
    rs_nodes.items[rn].ttl = 0xffffffff;
    rs_nodes.items[rn].waiting = ci;
    rs_ctxs.items[ci].state = RS_AGAIN;
    rs_ctxs.items[ci].node = rn;
    return true;
}

// ngx_resolver_process_ptr (IPv4 and IPv6)
fn rs_process_ptr(cf: i64, buf: const u8[:], ident: i64, code0: i64, nan: i64, qend: i64, exp_rn: i64) {
    let n = buf.len;
    let now = rs_now();
    var m: u8[>..] = [];
    var name: u8[>..] = [];
    if !rs_copy(buf, 12, name) { return; }
    // four decimal labels + .in-addr.arpa, or 32 hex nibble labels + .ip6.arpa
    var i = 12;
    var okname = false;
    if name.len > 13 && name[name.len - 13..] == ".in-addr.arpa" {
        okname = true;
        for k in 4 {
            if i >= n { okname = false; break; }
            let l = buf[i] as i64;
            if l < 1 || l > 3 || i + 1 + l > n { okname = false; break; }
            var v = 0;
            for j in l { let ch = buf[i + 1 + j]; if ch < '0' || ch > '9' { okname = false; } v = v * 10 + (ch - '0'); }
            if v > 255 { okname = false; }
            i += 1 + l;
        }
        if okname && (i + 14 > n || buf[i] != 7) { okname = false; }
    } else if name.len == 72 && name[63..] == ".ip6.arpa" {
        okname = true;
        for k in 32 {
            if i + 2 > n || buf[i] != 1 { okname = false; break; }
            let ch = buf[i + 1];
            let hex_ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
            if !hex_ok { okname = false; break; }
            i += 2;
        }
        if okname && (i + 10 > n || buf[i] != 3) { okname = false; }
    }
    if !okname { rs_log(4, "invalid in-addr.arpa or ip6.arpa name in DNS response"); return; }
    let rn = rs_lookup_ptr(cf, name[..]);
    if rn < 0 || (exp_rn >= 0 && rn != exp_rn) || rs_nodes.items[rn].naddrs != -1 {
        format(m, "unexpected DNS response for ", name);
        rs_log(4, m);
        return;
    }
    let qident = rs_nodes.items[rn].ident;
    if ident != qident {
        format(m, "wrong ident ", ident, " in DNS response for ", name, ", expect ", qident);
        rs_log(4, m);
        return;
    }
    rs_udp_slot_close(rs_nodes.items[rn].ufd4);
    var code = code0;
    if code == 0 && nan == 0 { code = RS_NXDOMAIN; }
    if code != 0 {
        let chain = rs_nodes.items[rn].waiting;
        rs_nodes.items[rn].waiting = -1;
        rs_node_delete(rn);
        rs_deliver(chain, code);
        return;
    }
    var chain = RsChain {};
    rs_chain_collect(buf, qend, nan, name[..], chain);
    var own: u8[>..] = [];
    i = qend;
    var a = 0;
    while a < nan {
        let start = i;
        var found = false;
        var term = false;
        while i < n {
            if (buf[i] & 0xc0) != 0 { i += 2; found = true; break; }
            if buf[i] == 0 { i++; term = true; break; }
            i += 1 + (buf[i] as i64);
        }
        if !found && !term { rs_short(); return; }
        if term && i - start < 2 { rs_log(4, "invalid name in DNS response"); return; }
        if i + 10 > n { rs_short(); return; }
        let typ = rs_be16(buf, i);
        let class = rs_be16(buf, i + 2);
        var ttl = (rs_be16(buf, i + 4) << 16) + rs_be16(buf, i + 6);
        let len = rs_be16(buf, i + 8);
        if class != 1 {
            format(m, "unexpected RR class ", class, " in DNS response");
            rs_log(4, m);
            return;
        }
        if ttl >= 0x80000000 { ttl = 0; }
        i += 10;
        if i + len > n { rs_short(); return; }
        if typ == 12 {
            if !rs_copy(buf, start, own) { return; }
            if !rs_chain_has(chain, own[..]) {
                i += len;
                a++;
                continue;
            }
            var ans: u8[>..] = [];
            if !rs_copy(buf, i, ans) { return; }
            rs_nodes.items[rn].cname.clear();
            rs_nodes.items[rn].cname.append(ans[..if ans.len > 512 { 512 } else { ans.len }]);
            rs_q_remove(rn);
            let v = rs_confs[cf].valid;
            rs_nodes.items[rn].valid = now + (if v > 0 { v } else { ttl });
            rs_nodes.items[rn].expire = now + RS_EXPIRE;
            rs_nodes.items[rn].naddrs = 0;
            rs_q_head(rn, 2);
            var c = rs_nodes.items[rn].waiting;
            rs_nodes.items[rn].waiting = -1;
            while c >= 0 {
                let nx = rs_ctxs.items[c].next;
                rs_set_name(c, ans[..]);
                rs_ctxs.items[c].valid = rs_nodes.items[rn].valid;
                rs_finish(c, RS_OK);
                c = nx;
            }
            return;
        }
        if typ != 5 {
            format(m, "unexpected RR type ", typ, " in DNS response");
            rs_log(4, m);
        }
        i += len;
        a++;
    }
    rs_log(4, "no PTR type in DNS response");
}
