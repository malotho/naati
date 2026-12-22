// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Subrequests (child exchanges of the connection's main request): ngx_http_subrequest, the postpone
// filter (ngx_http_postpone_filter_module.c), posted requests and the finalization of subrequests
// (ngx_http_request.c). A connection that never makes a subrequest pays nothing here: Conn.sx stays -1, and the
// output paths test one field of the request (Req.sr) or of its filter mask.
//
// The main request stays in Conn.req. Each subrequest has a record in sr_pool holding its own Req; the main request
// gets a record too (is_main) once it has a subrequest, which keeps the connection-wide state (c->data, the count of
// live subrequests) and the main request's postponed list. While a subrequest runs (its phases, its upstream
// events, its timers) it is swapped into the connection (sr_enter / sr_leave): cq(c), c.up, c.st and the response
// header run are the subrequest's, so the phase engine, the handlers and the upstream engine work on it unchanged,
// and the main request's own state waits in the subrequest's record meanwhile. Nothing runs nested: a new
// subrequest is posted (sr_post) and runs from sr_drain, called by the worker loop after each event.
//
// Output: a subrequest's response head is never sent; its body goes through its own body filters into the postpone
// filter (sr_postpone), which keeps the order of the main request's output: data of a request that is not the
// active one (c->data) waits in its postponed list. What becomes ready goes through the main request's gzip filter
// into sr_ebuf (sr_emit); in the main request's own body filter pass the caller takes it (and frames it), otherwise
// sr_kick frames it into the connection's pending output and drives the connection.
import std;
import slot_pool;
import core.sys;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hproc;
import http.hfilter;
import http.hlimit;
import upstream.uengine;
import conf.http_conf;
import ext.ext_meta;
import ext.ext_rt;

let SR_MAX_SUBREQUESTS = 51;      // NGX_HTTP_MAX_SUBREQUESTS + 1: r->subrequests of a main request
let SRF_IN_MEMORY = 2;
let SRF_WAITED = 4;
let SRF_CLONE = 8;
let SRF_BACKGROUND = 16;

let RC_SUBWAIT = -31;             // a phase handler waits for a subrequest (NGX_AGAIN of auth_request)

// post_subrequest handlers
let SP_NONE = 0;
let SP_AUTH = 1;                  // ngx_http_auth_request_done
let SP_SSI = 2;                   // SSI include "set" (2) and "stub" (3) (http/hssi.goose)

// write_event_handler of a request when it is posted
let SW_HANDLER = 0;               // ngx_http_handler: a new subrequest runs its phases
let SW_PHASES = 1;                // ngx_http_core_run_phases: the request waits in a phase and goes on
let SW_WRITER = 2;                // ngx_http_writer: the body filters run again without new data
let SW_FINALIZER = 3;             // ngx_http_request_finalizer
let SW_EMPTY = 4;
let SW_RC = 5;                     // (deferred) the phase engine's result frc goes on (sr_rc)
let SW_FIN = 6;                    // (deferred) ngx_http_finalize_request(r, frc)
let SW_STAGE = 7;                  // a file body to stream (sr_stage) when the subrequest is active and the client takes it

let SR_HOLD = 65536;              // output a request may have waiting (pending + released, or postponed) before it stops producing
let SR_PIECE = 32768;             // a file body is read this much at a time

let CS_SUBWAIT = 11;              // main: a phase handler waits for a subrequest
let CS_SUBDONE = 12;              // main: the response is out; the connection goes on once the subrequests are done
let CS_SUB = 13;                  // a subrequest's own state while it runs no upstream

struct SrReq {
    used: bool = false, gen: u32 = 0,
    conn: i64 = -1, cgen: u32 = 0,
    is_main: bool = false,
    parent: i64 = -1,
    cnext: i64 = -1,                          // the next record of the connection (chain from the main record)
    // swapped with the connection while the subrequest runs
    up: i64 = -1, cst: i64 = CS_SUB, oh_off: i64 = 0, oh_cap: i64 = 0,
    in_memory: bool = false, waited: bool = false, background: bool = false, fake_body: bool = false,
    clone: bool = false,                      // NGX_HTTP_SUBREQUEST_CLONE: the parent's location, method and content handler
    done: bool = false, logged: bool = false, ext_done: bool = false,
    out_any: bool = false,                    // r->request_output: the subrequest output body bytes
    f_fd: i32 = -1, f_pos: i64 = 0, f_end: i64 = 0,   // the file body still to stream (sr_stage)
    blocked: bool = false,                    // a proxied subrequest stopped taking its upstream's data (back-pressure)
    pp_bytes: i64 = 0,                        // data bytes in its postponed list
    wh: i64 = SW_HANDLER,
    frc: i64 = 0,                             // the result a deferred SW_RC / SW_FIN step takes
    ps: i64 = SP_NONE, ps_data: i64 = -1, ps_status: i64 = 0, ps_done: bool = false, ps_rc: i64 = 0,
    pp_head: i64 = -1, pp_tail: i64 = -1,     // postponed list (sr_nodes)
    mo_off: i64 = 0, mo_cap: i64 = 0, mo_len: i64 = 0, mo_lim: i64 = -1,   // r->out of an in-memory subrequest
    subrequests: i64 = SR_MAX_SUBREQUESTS,
    // main record only
    active: i64 = -1,                         // c->data: the record whose output may go out now
    count: i64 = 0,                           // live subrequests (r->main->count - 1)
    last_out: bool = false,                   // the main request's last buffer went out of the postpone filter
    req: Req = Req {},
}
var sr_pool = slot_pool<SrReq> {};
var sr_gen: u32 = 1;
var sr_cur: i64 = -1;                         // the subrequest swapped into its connection, -1 none

// A postponed list entry: a subrequest (sub >= 0) or output data (a run of hn_mem).
struct SrNode { next: i64 = -1, sub: i64 = -1, d_off: i64 = 0, d_cap: i64 = 0, d_len: i64 = 0, last: bool = false }
var sr_nodes = slot_pool<SrNode> {};

struct SrPost { s: i64, gen: u32 }
var sr_posted: SrPost[>..<] = [];
var sr_ph: i64 = 0;                           // the first entry not yet run

var sr_ebuf: u8[>..<] = [];                   // output released for the main request (after its gzip filter)
var sr_last_pending: bool = false;            // the main request's last buffer is in sr_ebuf

// ---- records ----
fn sr_main_rec(c: Conn&) -> i64 { return c.sx; }

// The main request's record, made on the first subrequest.
fn sr_main(idx: i64) -> i64 {
    var c .= hn_conns.items[idx];
    if c.sx >= 0 { return c.sx; }
    let mi = sr_pool.alloc_index(SrReq {});
    var M .= sr_pool.items[mi];
    let g = M.gen;
    M = SrReq {};
    sr_gen = (sr_gen + 1) & 0x3fffffff;
    if sr_gen == 0 { sr_gen = 1; }
    M.gen = sr_gen;
    M.used = true;
    M.is_main = true;
    M.conn = idx;
    M.cgen = hn_conns.items[idx].gen;
    M.active = mi;
    hn_conns.items[idx].sx = mi;
    return mi;
}

fn sr_valid(s: i64, gen: u32) -> bool {
    if s < 0 || s >= sr_pool.items.len { return false; }
    let S .= sr_pool.items[s];
    if !S.used || S.gen != gen { return false; }
    let c .= hn_conns.items[S.conn];
    return c.st != CS_FREE && c.gen == S.cgen && c.sx >= 0;
}

// The Req of record s, wherever it is now.
fn sr_r(s: i64) -> Req& {
    let S .= sr_pool.items[s];
    if S.is_main {
        if sr_cur >= 0 && sr_pool.items[sr_cur].conn == S.conn { return sr_pool.items[sr_cur].req; }
        return cq(hn_conns.items[S.conn]);
    }
    if s == sr_cur { return cq(hn_conns.items[S.conn]); }
    return sr_pool.items[s].req;
}

// The main request of connection idx and its upstream context, wherever they are now.
fn sr_main_req(idx: i64) -> Req& {
    if sr_cur >= 0 && sr_pool.items[sr_cur].conn == idx { return sr_pool.items[sr_cur].req; }
    return cq(hn_conns.items[idx]);
}
fn sr_main_up(idx: i64) -> i64 {
    if sr_cur >= 0 && sr_pool.items[sr_cur].conn == idx { return sr_pool.items[sr_cur].up; }
    return hn_conns.items[idx].up;
}

fn sr_swap(idx: i64, s: i64) {
    var c .= hn_conns.items[idx];
    var S .= sr_pool.items[s];
    var cr .= cq(c);
    let t = cr; cr = S.req; S.req = t;
    let u = c.up; c.up = S.up; S.up = u;
    let st = c.st; c.st = S.cst; S.cst = st;
    let o1 = c.oh_off; c.oh_off = S.oh_off; S.oh_off = o1;
    let o2 = c.oh_cap; c.oh_cap = S.oh_cap; S.oh_cap = o2;
}

// The subrequest s runs: it takes the connection's request state.
fn sr_enter(idx: i64, s: i64) {
    sr_swap(idx, s);
    sr_cur = s;
}

// ... and gives it back. Safe to call when the connection was closed meanwhile (the swap was undone then).
fn sr_leave(idx: i64, s: i64) {
    if sr_cur != s { return; }
    sr_swap(idx, s);
    sr_cur = -1;
}

// The connection is being closed or its request ends while a subrequest is swapped in: the main request first.
fn sr_restore(idx: i64) {
    if sr_cur >= 0 && sr_pool.items[sr_cur].conn == idx { sr_leave(idx, sr_cur); }
}

// The record of the request r (making the main request's record when needed).
fn sr_of(r: Req&) -> i64 {
    if r.sr >= 0 { return r.sr; }
    return sr_main(r.conn);
}

// ---- ngx_http_subrequest ----
// Makes a subrequest of r for uri?args and posts it; returns its record, or -1 (logged) on failure.
fn sr_create(r: Req&, uri: const u8[:], args: const u8[:], flags: i64, ps: i64, ps_data: i64) -> i64 {
    // r is copied first: the pool can move when the records are allocated (a caller passing a Req& into sr_pool
    // must not use it afterwards; every caller passes the connection's cq(c))
    let tmpl = r;
    let idx = r.conn;
    let pi = sr_of(r);
    let mi = hn_conns.items[idx].sx;
    if sr_pool.items[pi].subrequests == 0 {
        hl_req_error(r, 4, -1, str("subrequests cycle while processing \"", uri, "\""));
        return -1;
    }
    if sr_pool.items[mi].count >= 65535 - 1000 - 1 {
        hl_req_error(r, 3, -1, str("request reference counter overflow while processing \"", uri, "\""));
        return -1;
    }
    if sr_pool.items[pi].in_memory {
        hl_req_error(r, 4, -1, str("nested in-memory subrequest \"", uri, "\""));
        return -1;
    }
    let uri_s = rq_add_copy(r, uri);
    let args_s = rq_add_copy(r, args);
    let s = sr_pool.alloc_index(SrReq {});
    var S .= sr_pool.items[s];
    S = SrReq {};
    sr_gen = (sr_gen + 1) & 0x3fffffff;
    if sr_gen == 0 { sr_gen = 1; }
    S.gen = sr_gen;
    S.used = true;
    S.conn = idx;
    S.cgen = hn_conns.items[idx].gen;
    S.parent = pi;
    S.in_memory = (flags & SRF_IN_MEMORY) != 0;
    S.waited = (flags & SRF_WAITED) != 0;
    S.background = (flags & SRF_BACKGROUND) != 0;
    S.clone = (flags & SRF_CLONE) != 0;
    S.ps = ps;
    S.ps_data = ps_data;
    S.subrequests = sr_pool.items[pi].subrequests - 1;
    S.wh = SW_HANDLER;
    S.cst = CS_SUB;
    S.req = tmpl;
    sr_init_req(S.req, s, uri_s, args_s);
    if S.clone {
        S.req.loc = tmpl.loc;
        S.req.method = tmpl.method;
        S.req.method_name_get = tmpl.method_name_get;
        S.req.method_get_forced = tmpl.method_get_forced;
        S.req.valid_unparsed_uri = tmpl.valid_unparsed_uri;
        S.req.ncaps = tmpl.ncaps;
    }
    // the connection's chain of records
    S.cnext = sr_pool.items[mi].cnext;
    sr_pool.items[mi].cnext = s;
    if !S.background {
        var M .= sr_pool.items[mi];
        if M.active == pi && sr_pool.items[pi].pp_head < 0 { M.active = s; }
        sr_pp_push(pi, s, hn_mem.items[0..0], false);
    }
    sr_pool.items[mi].count++;
    sr_post(s);
    return s;
}

// The request fields of a new subrequest made from a copy of its parent (ngx_http_subrequest): headers_in, the
// variables and the connection's data are shared; the response, the location and the modules' contexts are its own.
fn sr_init_req(q: Req&, s: i64, uri: RStr, args: RStr) {
    q.sr = s;
    q.method = M_GET;
    q.method_get_forced = false;
    q.method_name_get = true;      // sr->method_name = ngx_http_core_get_method
    q.uri = uri;
    q.args = args;
    q.has_args = args.len > 0;
    q.exten = RStr {};
    hx_set_exten(q);
    q.internal = true;
    q.valid_unparsed_uri = false;
    q.valid_location = true;
    q.uri_changed = false;
    q.uri_changes = 11;
    q.loc = hc_srvs[q.srv].loc;
    q.ncaps = 0;
    q.expect_tested = true;
    q.err_status = 0;
    q.error_page = false;
    q.header_only = false;
    q.header_sent = false;
    q.request_complete = false;
    q.filter_finalize = false;
    q.root_tested = false;
    q.add_uri_to_alias = false;
    q.logged = false;
    q.status = 0;
    q.out_head = RStr {};
    q.head_bytes = 0;
    q.body_bytes = 0;
    q.sent = 0;
    q.total = 0;
    q.header_size = 0;
    q.oh_n = 0;
    oh_clean(q);
    q.o_server = -1; q.o_date = -1;
    q.bf_mask = 0;
    q.sb_ctx = -1;
    q.gzip_tested = false; q.gzip_ok = false; q.gzip_vary = false;
    q.gz_z = -1; q.gz_crc = 0; q.gz_in = 0; q.gz_out = 0; q.gz_done = false;
    q.disable_nm = false;
    q.chunked_out = false;
    q.limit_rate_val = 0; q.limit_rate_set = false; q.lra_val = 0; q.lra_set = false;
    q.single_range = false;
    q.post_action = false;
    q.expect_trailers = false; q.trl_at = -1; q.up_trl = RStr { off: 0, len: 0 };
    q.access_code = 0;
    q.acc_h = 0;
    q.wake_ms = 0; q.wake_kind = 0;
    q.cs_tab = -1;
    q.uid_done = true;
    q.lc_head = -1;
    q.ar_state = 0; q.ar_sr = -1;
    q.mir_state = 0;
    q.add_state = 0;
    q.sr_out = false;
    q.ssi_ctx = -1;
    q.gu_z = -1; q.gu_end = false; q.gu_done = false;
    q.sl_on = false; q.sl_sub = false; q.sl_sr = -1; q.sl_last = false; q.sl_active = false; q.sl_has_etag = false; q.sl_range = RStr {};
    q.rb_pos = 0; q.rb_start = 0; q.rb_end = 0; q.rb_done = false;
    q.ssi_m = -1;
    q.action = 0;
    q.start_sec_ms = ht_ms;
    q.start_mono = ht_mono;
}

// ---- posted requests ----
// A step of subrequest s that the output paths of the engine leave to sr_drain (no call back into the phases or
// the upstream engine from there): ngx_http_finalize_request(r, rc) or the phase engine's result rc.
fn sr_defer(s: i64, wh: i64, rc: i64) {
    sr_pool.items[s].wh = wh;
    sr_pool.items[s].frc = rc;
    sr_post(s);
}

fn sr_post(s: i64) {
    sr_posted.push(SrPost { s: s, gen: sr_pool.items[s].gen });
}

fn sr_pending() -> bool { return sr_ph < sr_posted.len; }

// ngx_http_run_posted_requests for every connection: called by the worker loop after each event.
fn sr_drain() {
    while sr_ph < sr_posted.len {
        let e = sr_posted[sr_ph];
        sr_ph++;
        if !sr_valid(e.s, e.gen) { continue; }
        let idx = sr_pool.items[e.s].conn;
        sr_run(idx, e.s);
        sr_kick(idx);
    }
    sr_posted.clear();
    sr_ph = 0;
}

// The write_event_handler of a posted request.
fn sr_run(idx: i64, s: i64) {
    let wh = sr_pool.items[s].wh;
    if sr_pool.items[s].is_main {
        var c .= hn_conns.items[idx];
        if c.st == CS_SUBWAIT {
            // ngx_http_core_run_phases: the phase handler that waited runs again
            c.st = CS_READ;
            hn_run(idx, PH_ACCESS);
            return;
        }
        // ngx_http_writer: the postponed output (and a waiting SSI) goes on
        sr_writer(idx, s);
        return;
    }
    if sr_pool.items[s].logged { return; }
    sr_enter(idx, s);
    if wh == SW_HANDLER { sr_handler(idx, s); }
    else if wh == SW_PHASES {
        var c .= hn_conns.items[idx];
        c.st = CS_SUB;
        ho_reset();
        sr_rc(idx, s, hx_phases(cq(c), PH_ACCESS));
    }
    else if wh == SW_STAGE { sr_writer(idx, s); if sr_cur == s { sr_stage(idx, s); } }
    else if wh == SW_WRITER {
        sr_writer(idx, s);
        if sr_cur == s && hn_conns.items[idx].st == CS_UP { sr_pool.items[s].blocked = false; up_drive(idx); }
        if sr_cur == s && sr_pool.items[s].pp_head < 0 && sr_pool.items[s].wh == SW_WRITER && !sr_out_open(s) {
            sr_finalize(idx, s, 0);
        }
    }
    else if wh == SW_FINALIZER { sr_finalize(idx, s, 0); }
    else if wh == SW_FIN { sr_finalize(idx, s, sr_pool.items[s].frc); }
    else if wh == SW_RC { hn_conns.items[idx].st = CS_SUB; sr_rc(idx, s, sr_pool.items[s].frc); }
    sr_leave(idx, s);
}

// A request whose own output has not ended yet (an SSI that waits for a subrequest or an upstream still sending).
fn sr_out_open(s: i64) -> bool {
    let r .= sr_r(s);
    return ssi_waiting(r) || hn_conns.items[r.conn].st == CS_UP;
}

// The body filters of record s run without new data: the postpone filter releases what it can.
fn sr_writer(idx: i64, s: i64) {
    var r .= sr_r(s);
    if r.sr < 0 && (r.bf_mask & BF_SLICE) != 0 {
        var t: u8[>..<] = [];
        let was = sr_pool.items[s].last_out;
        sl_body(r, hn_mem.items[0..0], false, t);
        sr_ebuf.append(t);
        // (sr_take cleared the flag: the last chunk is still owed by sr_kick)
        if !was && sr_pool.items[s].last_out { sr_last_pending = true; }
        return;
    }
    sr_bf_rest(r, hn_mem.items[0..0], false);
}

// A new subrequest runs its phases (ngx_http_handler for an internal request).
fn sr_handler(idx: i64, s: i64) {
    var c .= hn_conns.items[idx];
    c.st = CS_SUB;
    ho_reset();
    sr_rc(idx, s, hx_phases(cq(c), if sr_pool.items[s].clone { PH_CONTENT } else { PH_SERVER_REWRITE }));
}

// What the phase engine returned for subrequest s (swapped in).
recursive fn sr_rc(idx: i64, s: i64, rc0: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var rc = rc0;
    loop {
        if rc == RC_REDIRECT { r.valid_location = true; rc = hx_phases(r, PH_SERVER_REWRITE); continue; }
        if rc == RC_NAMED { rc = hx_phases(r, PH_REWRITE); continue; }
        break;
    }
    if rc == RC_UPSTREAM {
        // a posted wake-up from now on is the upstream's write handler, not the content handler again
        c.st = CS_UP;
        sr_pool.items[s].wh = SW_WRITER;
        up_drive(idx);
        return;
    }
    if rc == RC_AGAIN {
        // a delay (limit_req, auth_delay): the subrequest sleeps on its own timer
        c.st = CS_DELAY;
        sr_timer(s, r.wake_ms);
        return;
    }
    if rc == RC_SUBWAIT { c.st = CS_SUBWAIT; sr_pool.items[s].wh = SW_PHASES; return; }
    if rc == RC_OK && ho_made {
        sr_send_out(idx);
        return;
    }
    sr_finalize(idx, s, rc);
}

// The response of subrequest s made by a handler (head not sent, body in ho_buf and maybe a file or cached
// bytes): its body goes through its filters into the postpone filter, then the request is finalized.
fn sr_send_out(idx: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    let s = r.sr;
    var body: u8[>..<] = [];
    let hend = if r.header_size <= ho_buf.len { r.header_size } else { ho_buf.len };
    body.append(ho_buf[hend..]);
    if ho_kind == 1 { body.append(fc_data.items[fc_ents[ho_ent].off + ho_off..fc_ents[ho_ent].off + ho_off + ho_len]); }
    if ho_kind == 2 && ho_fd >= 0 && !r.header_only && !sr_pool.items[s].background {
        // the file is read piece by piece as the client takes the output (sr_stage)
        sr_pool.items[s].f_fd = ho_fd;
        sr_pool.items[s].f_pos = ho_off;
        sr_pool.items[s].f_end = ho_off + ho_len;
        ho_fd = -1;
    }
    if ho_fd >= 0 { io_close(ho_fd); ho_fd = -1; }
    ho_reset();
    let file = sr_pool.items[s].f_fd >= 0;
    if !r.header_only && !sr_pool.items[s].background && (body.len > 0 || !file) { sr_bf_body(r, body, !file, sr_ebuf); }
    if file {
        sr_pool.items[s].wh = SW_STAGE;
        sr_stage(idx, s);
        return;
    }
    sr_defer(s, SW_FIN, if r.filter_finalize { RC_ERROR } else { 0 });
}

// ngx_http_finalize_request for a subrequest (swapped in).
recursive fn sr_finalize(idx: i64, s: i64, rc0: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var rc = rc0;
    if sr_pool.items[s].ps != SP_NONE { rc = sr_ps(idx, s, rc); }
    if rc == RC_ERROR || rc == 408 || rc == 499 || c.err {
        sr_terminate(idx, rc);
        return;
    }
    if rc >= 300 || rc == 201 || rc == 204 {
        if rc == 444 { if c.held > 0 { c.held_after = 2; } else { c.timedout = c.h2s < 0 && c.h3s < 0; } sr_terminate(idx, rc); return; }
        ho_reset();
        sr_rc(idx, s, hx_special(r, rc));
        return;
    }
    if rc < 0 && rc != RC_OK { sr_terminate(idx, 0); return; }
    let mi = c.sx;
    // its own postponed output goes first (ngx_http_writer of the active request)
    if s == sr_pool.items[mi].active && sr_pool.items[s].pp_head >= 0 { sr_pp_flush(idx, s); }
    if sr_pool.items[s].pp_head >= 0 || ssi_waiting(r) { sr_pool.items[s].wh = SW_WRITER; return; }
    let pi = sr_pool.items[s].parent;
    if s == sr_pool.items[mi].active || sr_pool.items[s].background {
        if !sr_pool.items[s].logged {
            if hc_locs[r.loc].log_sub { hl_access(r); }
            sr_pool.items[s].logged = true;
        } else {
            hl_req_error(r, 2, -1, str("subrequest: \"", rq_s(r, r.uri), "?", rq_s(r, r.args), "\" logged again"));
        }
        sr_pool.items[s].done = true;
        sr_pool.items[s].wh = SW_EMPTY;
        lc_release_all(r);
        if !sr_pool.items[s].in_memory && !sr_pool.items[s].waited && sr_pool.items[s].ps == SP_NONE {
            if c.up >= 0 { up_release(idx); }
            bf_done(r);
        }
        if EXT_ACTIVE && !sr_pool.items[s].ext_done {
            sr_pool.items[s].ext_done = true;
            ext_request_done(r);
        }
        sr_pool.items[mi].count--;
        if sr_pool.items[s].background { return; }
        let ph = sr_pool.items[pi].pp_head;
        if ph >= 0 && sr_nodes.items[ph].sub == s { sr_pp_pop(pi); }
        sr_pool.items[mi].active = pi;
    } else {
        sr_pool.items[s].wh = SW_FINALIZER;
        if sr_pool.items[s].waited { sr_pool.items[s].done = true; }
    }
    sr_post(pi);
}

// post_subrequest handlers: the parent's module learns how the subrequest ended.
fn sr_ps(idx: i64, s: i64, rc: i64) -> i64 {
    let r .= cq(hn_conns.items[idx]);
    let ps = sr_pool.items[s].ps;
    if ps == SP_AUTH {
        sr_pool.items[s].ps_done = true;
        sr_pool.items[s].ps_status = r.o_status;
        return rc;
    }
    if ps == 2 || ps == 3 { return ssi_ps(idx, s, rc); }
    return rc;
}

// ngx_http_terminate_request from a subrequest: the main request ends and the connection closes.
fn sr_terminate(idx: i64, rc: i64) {
    sr_restore(idx);
    hn_close_request(idx, if rc > 0 { rc } else { 0 });
}

// ---- the postpone filter ----
fn sr_pp_push(s: i64, sub: i64, data: const u8[:], last: bool) {
    // data joins the last data entry when there is one
    let t = sr_pool.items[s].pp_tail;
    if sub < 0 && t >= 0 && sr_nodes.items[t].sub < 0 && !sr_nodes.items[t].last {
        var N .= sr_nodes.items[t];
        hn_grow(N.d_off, N.d_cap, N.d_len + data.len);
        hn_mem.items[N.d_off + N.d_len..N.d_off + N.d_len + data.len].move_from(data);
        N.d_len += data.len;
        N.last = last;
        sr_pool.items[s].pp_bytes += data.len;
        return;
    }
    let ni = sr_nodes.alloc_index(SrNode {});
    var N .= sr_nodes.items[ni];
    N = SrNode {};
    N.sub = sub;
    N.last = last;
    if data.len > 0 {
        hn_grow(N.d_off, N.d_cap, data.len);
        hn_mem.items[N.d_off..N.d_off + data.len].move_from(data);
        N.d_len = data.len;
    }
    sr_pool.items[s].pp_bytes += data.len;
    var S .= sr_pool.items[s];
    if S.pp_tail >= 0 { sr_nodes.items[S.pp_tail].next = ni; } else { S.pp_head = ni; }
    S.pp_tail = ni;
}

fn sr_pp_pop(s: i64) {
    var S .= sr_pool.items[s];
    let ni = S.pp_head;
    if ni < 0 { return; }
    var N .= sr_nodes.items[ni];
    S.pp_head = N.next;
    if S.pp_head < 0 { S.pp_tail = -1; }
    S.pp_bytes -= N.d_len;
    hn_free_run(N.d_off, N.d_cap);
    N.d_len = 0;
    sr_nodes.free(ni);
}

// ngx_http_postpone_filter: output of record s (after its own body filters). last: the main request's last buffer.
fn sr_postpone(idx: i64, s: i64, data: const u8[:], last: bool) {
    let c .= hn_conns.items[idx];
    if c.sx < 0 { if data.len > 0 || last { sr_emit(idx, data, last); } return; }
    let mi = c.sx;
    if data.len > 0 { sr_pool.items[s].out_any = true; }
    let is_main = sr_pool.items[s].is_main;
    let lst = last && is_main;
    if sr_pool.items[s].in_memory { sr_in_memory(idx, s, data); return; }
    if sr_pool.items[s].background { return; }
    if s != sr_pool.items[mi].active {
        if data.len > 0 || lst { sr_pp_push(s, -1, data, lst); }
        return;
    }
    if sr_pool.items[s].pp_head < 0 {
        if data.len > 0 || lst { sr_emit(idx, data, lst); }
        return;
    }
    if data.len > 0 || lst { sr_pp_push(s, -1, data, lst); }
    sr_pp_flush(idx, s);
}

// The postponed list of the active record s goes out up to its first pending subrequest, which becomes active.
fn sr_pp_flush(idx: i64, s: i64) {
    let mi = hn_conns.items[idx].sx;
    loop {
        let ni = sr_pool.items[s].pp_head;
        if ni < 0 { return; }
        let sub = sr_nodes.items[ni].sub;
        if sub >= 0 {
            sr_pp_pop(s);
            sr_pool.items[mi].active = sub;
            sr_post(sub);
            return;
        }
        let N = sr_nodes.items[ni];
        sr_emit(idx, hn_mem.items[N.d_off..N.d_off + N.d_len], N.last);
        sr_pp_pop(s);
    }
}

// ngx_http_postpone_filter_in_memory: r->out of an in-memory subrequest, at most subrequest_output_buffer_size.
fn sr_in_memory(idx: i64, s: i64, data: const u8[:]) {
    var S .= sr_pool.items[s];
    var r .= sr_r(s);
    if S.mo_lim < 0 {
        let L .= hc_locs[r.loc];
        S.mo_lim = L.sr_obuf;
        if r.o_clen != -1 {
            if r.o_clen > L.sr_obuf {
                hl_req_error(r, 4, -1, str("too big subrequest response: ", r.o_clen));
                hn_conns.items[idx].err = true;
                return;
            }
            S.mo_lim = r.o_clen;
        }
    }
    if data.len == 0 { return; }
    if S.mo_len + data.len > S.mo_lim {
        hl_req_error(r, 4, -1, "too big subrequest response");
        hn_conns.items[idx].err = true;
        return;
    }
    hn_grow(S.mo_off, S.mo_cap, S.mo_len + data.len);
    hn_mem.items[S.mo_off + S.mo_len..S.mo_off + S.mo_len + data.len].move_from(data);
    S.mo_len += data.len;
}

// The body of an in-memory subrequest.
fn sr_mem(s: i64) -> u8[:] {
    let S .= sr_pool.items[s];
    return hn_mem.items[S.mo_off..S.mo_off + S.mo_len];
}

// Output released by the postpone filter: the main request's next body filter (gzip) into sr_ebuf.
fn sr_emit(idx: i64, data: const u8[:], last: bool) {
    let mi0 = hn_conns.items[idx].sx;
    if mi0 >= 0 && sr_pool.items[mi0].last_out { return; }
    var mr .= sr_main_req(idx);
    if (mr.bf_mask & BF_GZIP) != 0 { gz_body(mr, data, last, sr_ebuf); } else { sr_ebuf.append(data); }
    if last {
        let mi = hn_conns.items[idx].sx;
        if mi >= 0 { sr_pool.items[mi].last_out = true; }
        sr_last_pending = true;
    }
}

// The main request's output has not ended: its last buffer is still to leave the postpone filter.
fn sr_main_open(c: Conn&) -> bool {
    return c.sx >= 0 && cq(c).sr_out && !sr_pool.items[c.sx].last_out;
}

// The connection's request still has live subrequests (r->main->count > 1).
fn sr_busy(c: Conn&) -> bool {
    return c.sx >= 0 && sr_pool.items[c.sx].count > 0;
}

// After a subrequest step: the output released for the main request goes to the connection's pending output
// (framed for chunked transfer), and the connection is driven.
fn sr_kick(idx: i64) {
    var c .= hn_conns.items[idx];
    if c.st == CS_FREE { sr_ebuf.clear(); sr_last_pending = false; return; }
    if sr_ebuf.len > 0 || sr_last_pending {
        var r .= cq(c);
        var t: u8[>..<] = [];
        if r.chunked_out {
            if sr_ebuf.len > 0 { format_int(t, sr_ebuf.len, 16); t.append("\r\n"); t.append(sr_ebuf); t.append("\r\n"); }
            if sr_last_pending { ho_last_chunk(r, t); }
        } else {
            t.append(sr_ebuf);
        }
        sr_ebuf.clear();
        sr_last_pending = false;
        if !r.header_only && t.len > 0 { up_ob_append(c, t); }
    }
    if c.st == CS_SUBDONE && !sr_busy(c) {
        c.st = CS_WRITE;
        hn_finalize_connection(idx);
    }
    hn_drive(idx);
}

// The output the main request's body filter pass released: the caller frames and sends it.
fn sr_take(out: u8[>..<]&) {
    out.append(sr_ebuf);
    sr_ebuf.clear();
    sr_last_pending = false;
}

// ---- body filters before the postpone filter (slow path of bf_body) ----
// For a subrequest or a main request whose filters make subrequests (addition, SSI): addition, sub_filter and SSI,
// then the postpone filter. A main request gets what was released in out.
fn sr_bf_body(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    if r.sr < 0 { r.sr_out = true; }
    if r.sr < 0 && (r.bf_mask & BF_SLICE) != 0 { sl_body(r, data, last, out); return; }
    sr_bf_body2(r, data, last, out);
}

// The range body filter (a streamed body), then gunzip and the rest.
fn sr_bf_body2(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    if (r.bf_mask & BF_RANGE) != 0 {
        var t: u8[>..<] = [];
        var lst = last;
        if rb_cut(r, data, t) && r.sr < 0 { lst = true; }
        sr_bf_body3(r, t, lst, out);
        return;
    }
    sr_bf_body3(r, data, last, out);
}

fn sr_bf_body3(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    if (r.bf_mask & BF_GUNZIP) != 0 {
        var t: u8[>..<] = [];
        gu_body(r, data, last, t);
        sr_bf_body_rest(r, t, last, out);
        return;
    }
    sr_bf_body_rest(r, data, last, out);
}

fn sr_bf_body_rest(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    var lst = last;
    let add = (r.bf_mask & BF_ADD) != 0 && !r.header_only;
    if add {
        ad_before(r);
        if hc_locs[r.loc].add_after.len > 0 { lst = false; }
    }
    sr_bf_rest(r, data, lst);
    if add && last && hc_locs[r.loc].add_after.len > 0 {
        ad_after(r);
        sr_bf_rest(r, hn_mem.items[0..0], true);
    }
    if r.sr < 0 { sr_take(out); }
}

fn sr_bf_rest(r: Req&, data: const u8[:], last: bool) {
    var cur: u8[>..<] = [];
    cur.append(data);
    if (r.bf_mask & BF_SUB) != 0 {
        var t: u8[>..<] = [];
        sb_body(r, cur, last, t);
        cur.clear();
        cur.append(t);
    }
    if (r.bf_mask & BF_SSI) != 0 { ssi_body(r, cur, last); return; }
    sr_postpone(r.conn, sr_rec_or_main(r), cur, last);
}

// The record of r for the postpone filter: -2 stands for a main request without a record (no subrequests yet).
fn sr_rec_or_main(r: Req&) -> i64 {
    if r.sr >= 0 { return r.sr; }
    let c .= hn_conns.items[r.conn];
    return c.sx;
}

// ---- upstream hooks (upstream/uengine.goose): a subrequest's response body ----
fn sr_up_flush(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let s = r.sr;
    if r.header_only || sr_pool.items[s].background {
        // the output goes nowhere
        u.b_sent = u.b_dend;
    } else if !sr_pool.items[s].in_memory && u.b_dend > u.b_sent && (!sr_room(c) || sr_pool.items[s].pp_bytes >= SR_HOLD) {
        // the client (or the order of output) does not take more now: the upstream's buffers fill up, then it waits
        sr_pool.items[s].blocked = true;
        return 0;
    }
    if !u.header_only_out && u.b_dend > u.b_sent {
        var d: u8[>..<] = [];
        d.append(hn_mem.items[u.b_off + u.b_sent..u.b_off + u.b_dend]);
        u.b_sent = u.b_dend;
        if !r.header_only { sr_bf_body(r, d, false, sr_ebuf); }
    }
    var u2 .= up_pool.items[ui];
    if u2.b_sent == u2.b_dend && u2.b_raw == u2.b_last {
        u2.b_sent = 0; u2.b_dend = 0; u2.b_raw = 0; u2.b_last = 0;
    }
    return 1;
}

fn sr_up_finish(idx: i64, ui: i64, ok: bool) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    let s = r.sr;
    var u .= up_pool.items[ui];
    var d: u8[>..<] = [];
    if u.b_dend > u.b_sent { d.append(hn_mem.items[u.b_off + u.b_sent..u.b_off + u.b_dend]); }
    u.b_sent = u.b_dend;
    if !r.header_only { sr_bf_body(r, d, true, sr_ebuf); }
    c.st = CS_SUB;
    sr_defer(s, SW_FIN, if ok { 0 } else { RC_ERROR });
}

// The request body of a subrequest's upstream: none (auth_request's fake body), or the main request's body when it
// was read (r->request_body is shared).
fn sr_up_body(idx: i64, ui: i64) -> i64 {
    var u .= up_pool.items[ui];
    let r .= cq(hn_conns.items[idx]);
    u.cb_done = true;
    u.has_body = false;
    let s = r.sr;
    if sr_pool.items[s].fake_body { return 0; }
    let mu = sr_main_up(idx);
    if mu < 0 || mu == ui { return 0; }
    let M = up_pool.items[mu];
    if !M.cb_done || !M.has_body { return 0; }
    var u2 .= up_pool.items[ui];
    u2.has_body = true;
    if M.cb_spill && M.cb_fd >= 0 {
        // the body is in the main request's temporary file: sent from there, a piece at a time
        u2.cb_spill = true;
        u2.cb_shared = true;
        u2.cb_keep = true;
        u2.cb_fd = M.cb_fd;
        u2.cb_flen = M.cb_flen;
        u2.cb_total = M.cb_total;
        hn_grow(u2.cb_off, u2.cb_cap, if M.cb_cap > 0 && M.cb_cap <= UP_BODY_INIT_CAP { M.cb_cap } else { UP_BODY_INIT_CAP });
        return 0;
    }
    if M.cb_len > 0 {
        hn_grow(u2.cb_off, u2.cb_cap, M.cb_len);
        let src = up_pool.items[mu].cb_off;
        hn_mem.items[u2.cb_off..u2.cb_off + M.cb_len].move_from(hn_mem.items[src..src + M.cb_len]);
        u2.cb_len = M.cb_len;
    }
    u2.cb_total = M.cb_total;
    return 0;
}

// An upstream event of a subrequest (up_event, up_run_timers, the resolver).
fn sr_up_event(idx: i64, ui: i64, kind: i64, ci: i64) {
    let s = up_pool.items[ui].sr;
    if s < 0 || !sr_valid(s, sr_pool.items[s].gen) || sr_pool.items[s].up != ui { return; }
    sr_enter(idx, s);
    if kind == 0 { up_run(idx, ui); }
    else if kind == 1 { up_timeout(ui); }
    else { up_rs_handler(ci); }
    if sr_cur == s { up_drive(idx); }
    sr_leave(idx, s);
    sr_kick(idx);
}

// ---- timers of subrequests (a delay in a phase) ----
struct SrTimer { when: i64, s: i64, gen: u32 }
var sr_th: SrTimer[>..<] = [];

fn sr_timer(s: i64, ms: i64) {
    heap_push(sr_th, SrTimer { when: ht_mono + ms, s: s, gen: sr_pool.items[s].gen }) { a, b => a.when < b.when };
}

fn sr_timer_wait(t0: i32) -> i32 {
    var t = t0 as i64;
    if sr_th.len > 0 {
        let d = sr_th[0].when - ht_mono;
        if d < t { t = if d < 0 { 0 } else { d }; }
    }
    return t as i32;
}

fn sr_run_timers() {
    while sr_th.len > 0 && sr_th[0].when <= ht_mono {
        let t = heap_pop(sr_th) { a, b => a.when < b.when };
        if !sr_valid(t.s, t.gen) { continue; }
        if sr_pool.items[t.s].cst != CS_DELAY { continue; }
        let idx = sr_pool.items[t.s].conn;
        sr_enter(idx, t.s);
        var c .= hn_conns.items[idx];
        c.st = CS_SUB;
        ho_reset();
        if cq(c).wake_kind == 1 { sr_finalize(idx, t.s, 401); }
        else { sr_rc(idx, t.s, hx_phases(cq(c), PH_PREACCESS)); }
        sr_leave(idx, t.s);
        sr_kick(idx);
    }
}

// ---- end of the connection's request ----
// Every record of the connection goes (the request is over or the connection closes).
fn sr_free_conn(idx: i64) {
    var c .= hn_conns.items[idx];
    if c.sx < 0 { return; }
    sr_restore(idx);
    var s = c.sx;
    c.sx = -1;
    while s >= 0 {
        var S .= sr_pool.items[s];
        let next = S.cnext;
        while S.pp_head >= 0 { sr_pp_pop(s); }
        hn_free_run(S.mo_off, S.mo_cap);
        if S.f_fd >= 0 { io_close(S.f_fd); S.f_fd = -1; }
        if !S.is_main {
            lc_release_all(S.req);
            if S.up >= 0 { up_release_ui(S.up); S.up = -1; }
            if S.oh_cap > 0 { hn_oh.free_slice(hn_oh.items[S.oh_off..S.oh_off + S.oh_cap]); }
            bf_done(S.req);
            if EXT_ACTIVE && !S.ext_done {
                S.ext_done = true;
                ext_request_done(S.req);
            }
        }
        S.used = false;
        S.gen = 0;
        sr_pool.free(s);
        s = next;
    }
}

// ngx_http_send_header for a subrequest: the header filters that act on subrequests (sub_filter, ssi); the head
// itself is never sent (ngx_http_header_filter returns at once for r != r->main).
fn sr_send_header(r: Req&) -> i64 {
    if r.sl_sub && sl_header(r) != 0 { hn_conns.items[r.conn].err = true; return RC_ERROR; }
    gu_header(r);
    sb_header(r);
    ssi_header(r);
    if r.sl_sub { sl_range_sub(r); }
    r.header_sent = true;
    ho_made = true;
    return 0;
}

// An internal redirect or a named location starts the modules' request contexts afresh (ngx_memzero(r->ctx)).
fn sr_clear_ctx(r: Req&) {
    r.ar_state = 0;
    r.ar_sr = -1;
    r.mir_state = 0;
    r.add_state = 0;
    r.acc_h = 0;
}

// ---- streaming with back-pressure ----
// The connection's output queue (pending bytes and released output) has room for more.
fn sr_room(c: Conn&) -> bool { return (c.ob_len - c.ob_pos) + sr_ebuf.len < SR_HOLD; }

// The main request holds enough output behind a pending subrequest (postponed or unparsed SSI input): its own
// writer stops feeding the body filters until the postponed list moves.
fn sr_hold(c: Conn&) -> bool {
    if c.sx < 0 { return false; }
    return sr_pool.items[c.sx].pp_bytes + ssi_pending(cq(c)) >= SR_HOLD;
}

// The file body of subrequest s (swapped in) goes on: a piece at a time while s is the active request and the
// connection's output has room (an in-memory subrequest reads on; its buffer bounds it). The writer of the
// main request posts s again when its output drained (sr_drained); activation posts it too.
fn sr_stage(idx: i64, s: i64) {
    loop {
        var c .= hn_conns.items[idx];
        let S = sr_pool.items[s];
        if S.f_fd < 0 || sr_cur != s { return; }
        if !S.in_memory {
            if s != sr_pool.items[c.sx].active || !sr_room(c) || S.pp_bytes + ssi_pending(cq(c)) >= SR_HOLD { return; }
        }
        var want = S.f_end - S.f_pos;
        if want > SR_PIECE { want = SR_PIECE; }
        var piece: u8[>..<] = [];
        piece.resize(want, 0);
        var n: i64 = 0;
        if want > 0 { n = hio_pread(S.f_fd, piece[..], S.f_pos); }
        if n < 0 { n = 0; }
        piece.resize(n, 0);
        sr_pool.items[s].f_pos += n;
        let last = sr_pool.items[s].f_pos >= S.f_end || n == 0;
        if last {
            io_close(S.f_fd);
            sr_pool.items[s].f_fd = -1;
        }
        sr_bf_body(cq(c), piece, last, sr_ebuf);
        if last || hn_conns.items[idx].err {
            if sr_pool.items[s].f_fd >= 0 { io_close(sr_pool.items[s].f_fd); sr_pool.items[s].f_fd = -1; }
            sr_defer(s, SW_FIN, 0);
            return;
        }
    }
}

// The main request's writer drained the connection's output: the active subrequest produces again.
fn sr_drained(idx: i64) {
    let c .= hn_conns.items[idx];
    if c.sx < 0 { return; }
    let a = sr_pool.items[c.sx].active;
    if a == c.sx || a < 0 { return; }
    let A = sr_pool.items[a];
    if !(A.f_fd >= 0 && A.wh == SW_STAGE) && !A.blocked { return; }
    // only when it can go on: room in the output and its postponed data under the bound
    let ar .= sr_r(a);
    if !sr_room(c) || A.pp_bytes + ssi_pending(ar) >= SR_HOLD { return; }
    sr_post(a);
}

// postpone_output (ngx_http_write_filter) for a main request whose output waits for subrequests: nothing is
// written until postpone_output bytes are ready or the output ends (a subrequest that fails first then ends
// the connection with nothing sent, as NGINX does).
fn sr_postpone_out(c: Conn&, pending: i64) -> bool {
    if c.sent != 0 || c.close_when_sent || !sr_main_open(c) { return false; }
    return pending < hc_locs[cq(c).loc].postpone_output;
}
