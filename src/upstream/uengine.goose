// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The upstream engine (ngx_http_upstream.c): one state machine for every upstream module, driven by the
// worker's event loop. pick peer -> connect -> send request -> read response head -> pipe the body -> finalize
// (keepalive return or close); next_upstream retries, timeouts, $upstream_* state. The protocol parts are the
// sans-I/O codec (upstream/ucodec.goose) and the module hooks (http/hproxy.goose: create request, process
// headers). One UpCtx per client request that uses an upstream; it lives until the request is logged.
import std;
import slot_pool;
import core.sys;
import core.build_conf;
import tls.tio;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import conf.inet;
import conf.http_conf;
import http.hcharset;
import http.hdav;
import http.hmemcached;
import http.hfastcgi;
import http.huwsgi;
import http.hscgi;
import conf.http_upstream;
import upstream.ucodec;
import upstream.upeer;
import http.hfilter;
import upstream.uresolver;   // also declares uio_socket, uio_connect4
import upstream.uzone;
import upstream.usticky;
import upstream.ucache;
import upstream.utls;
import tls.tocsp;
import ext.ext_meta;
import ext.ext_rt;

extern fn uio_connect_unix(fd: i32, path: const u8[:]) -> i32;
extern fn uio_bind4(fd: i32, addr: u32, port: i32) -> i32;
extern fn uio_transparent(fd: i32) -> i32;
extern fn uio_so_keepalive(fd: i32) -> i32;
extern fn uio_so_error(fd: i32) -> i32;
extern fn uio_peek(fd: i32) -> i64;
extern fn uio_open_temp(path: const u8[:], mode: i32) -> i32;
extern fn uio_unlink(path: const u8[:]) -> i32;
extern fn uio_pwrite(fd: i32, a: const u8[:], off: i64) -> i64;
extern fn uio_writev4(fd: i32, a: const u8[:], b: const u8[:], c: const u8[:], d: const u8[:]) -> i64;

let CS_UP = 10;              // the client connection's request is served through an upstream

let TOK_UP: u64 = 0x4000000000000000;
let TOK_KA: u64 = 0x2000000000000000;

let UP_IDLE = 0;             // handler ran; the engine starts on the next drive
let UP_BODY = 1;             // reading the client request body
let UP_CONNECT = 2;
let UP_SEND = 3;
let UP_HEAD = 4;
let UP_PIPE = 5;             // forwarding the response body
let UP_TUNNEL = 6;           // upgraded connection
let UP_DONE = 7;             // finished; the client side is finishing the response
let UP_NEXT = 8;             // the next peer is to be tried (ngx_http_upstream_next): the driver connects again
let UP_POST = 9;             // post_action: the driver redirects the finished request to the post action
let UP_RESOLVE = 10;          // waiting for the resolver (ngx_http_upstream_resolve_handler)
let UP_SSL = 11;              // TLS handshake with the upstream (ngx_http_upstream_ssl_init_connection)
let UP_CACHE_WAIT = 12;       // waiting for a cache lock (ngx_http_file_cache_lock_wait)

struct UpState {
    peer: RStr = RStr {}, has_peer: bool = false,   // peer: the address text, in the request arena (UpCtx stays small to reset)
    status: i64 = 0, connect_time: i64 = -1, header_time: i64 = -1, response_time: i64 = -1,
    response_length: i64 = 0, bytes_received: i64 = 0, bytes_sent: i64 = 0,
}


var up_ptxt: u8[..128] = [];

struct UpCtx {
    conn: i64 = -1, cgen: u32 = 0, ugen: u32 = 0,
    phase: i64 = UP_IDLE,
    module: i64 = UM_PROXY,          // the upstream module (codec) serving the request
    loc: i64 = -1, pass: i64 = -1,
    // the target
    ub: i64 = -1, sel: UpSel = UpSel {},
    direct: bool = false, dfam: u8 = 0, daddr: u32 = 0, da6: u8[16] = [0; 16], dport: i64 = 0, dunix: bool = false, dpath: u8[..112] = [],
    dname: u8[..128] = [],
    rs_ctx: i64 = -1, ra_off: i64 = 0, ra_n: i64 = 0, dtry: i64 = 0,   // resolver wait; resolved addresses (rs_res), next to try
    has_peer: bool = false,          // u->peer.sockaddr != NULL
    tries: i64 = 0, start_ms: i64 = 0, t_start: i64 = 0,
    // the target the module evaluated (u->resolved): a host from variables (res_vars) or a configured upstream
    res_vars: bool = false, res_ub: i64 = -1, res_unix: bool = false,
    res_host: RStr = RStr {}, res_no_port: bool = true, res_port: i64 = 0,
    // the module's own request context (ngx_http_get_module_ctx), one per module kind
    px: PxCtx = PxCtx {},
    mc_key: RStr = RStr {}, mc_rest: i64 = 0,   // memcached: the escaped key (request arena), trailer bytes left
    st_id: RStr = RStr {}, st_cookie: i64 = -1,   // sticky: the request's server or session ID, its Set-Cookie line
    // FastCGI: STDIN framing (sfc, the record trailer in trl), the response record state, Content-Length left
    sfc: bool = false, trl: u8[..32] = [], fc_st: i64 = 0, fc_type: i64 = 0, fc_len: i64 = 0, fc_pad: i64 = 0,
    fc_out: i64 = 0, fc_rest: i64 = -1, fc_pre: i64 = 0,
    // proxy_http_version 2 (http/hproxy2.goose): the stream state; sh2: the body goes out as DATA frames
    p2: Px2 = Px2 {}, sh2: bool = false,
    // $upstream_* states (r->upstream_states)
    st: UpState[..16] = [], cur: i64 = -1, ext_reported: i64 = 0,
    // the upstream connection
    fd: i32 = -1, cached: bool = false, c_requests: i64 = 0, c_start: i64 = 0, c_sent: i64 = 0,
    rready: bool = false, wready: bool = false, eof: bool = false, err: bool = false, timedout: bool = false,
    pending_eof: bool = false,      // EPOLLRDHUP seen: read on until recv() returns 0
    deadline: i64 = 0, tq: i64 = 0,
    // the request to the upstream: head (and proxy_set_body text) in hn_mem, then the client body
    rq_off: i64 = 0, rq_cap: i64 = 0, rq_len: i64 = 0, rq_pos: i64 = 0, body_pos: i64 = 0,
    request_sent: bool = false, request_body_sent: bool = false, response_received: bool = false,
    eh_len: i64 = 0, eh_out: bool = false,   // early hints: header bytes so far (early_hints_length), 103 output pending
    header_sent: bool = false, send_body: bool = false,
    // the client request body
    cb_off: i64 = 0, cb_cap: i64 = 0, cb_len: i64 = 0, cb_done: bool = false, cb_started: bool = false,
    body_rc: i64 = 0,                // the status of a body start the HTTP/2 stream ran early (h2_body_early)
    cb_left: i64 = 0, cb_ck: Ck = Ck {}, cb_file: u8[..256] = [], cb_in_file: bool = false, cb_keep: bool = false,
    cb_total: i64 = 0, cb_fd: i32 = -1, cb_flen: i64 = 0, cb_spill: bool = false,   // body bytes so far; the body file: fd, length, it holds the body
    sb_from: i64 = 0, sb_to: i64 = 0,   // the file range staged in the buffer for sending
    bw_mark: i64 = -1,                  // unbuffered body: input position when the driver last read
    has_body: bool = false,
    // the response
    b_off: i64 = 0, b_cap: i64 = 0, b_sent: i64 = 0, b_dend: i64 = 0, b_raw: i64 = 0, b_last: i64 = 0,
    buf_max: i64 = 0, buffering: bool = true,
    status_n: i64 = 0, clen: i64 = -1, chunked: bool = false, conn_close: bool = false, keepalive: bool = false,
    head_req: bool = false, upgrade: bool = false, length: i64 = -1, ck: Ck = Ck {}, body_done: bool = false,
    head: RStr = RStr {}, hdr_end: i64 = 0,
    status_off: i64 = 0, status_len: i64 = 0, xa_redirect: i64 = -1, xa_uri: RStr = RStr {}, nlines: i64 = 0,
    http09: bool = false,
    // the client side
    crlf_owed: bool = false, last_sent: bool = false, limit_rate: i64 = 0,
    framed: bool = false, frame_end: i64 = 0, header_only_out: bool = false,
    rdelayed: bool = false, p_start: i64 = 0,   // proxy_limit_rate: reads delayed, pipe start (seconds)
    nobuf: bool = false,             // r->request_body_no_buffering
    sch: bool = false, sfr: u8[..32] = [], sfr_pos: i64 = 0, fr_end: i64 = 0, s_last: bool = false, s_prev: bool = false, st_pos: i64 = 0, st_len: i64 = 0,
    client_closed: bool = false,
    sr: i64 = -1,                    // the subrequest this context serves (http/hsub.goose), -1 the main request
    cb_shared: bool = false,         // cb_fd is the main request's body file (a subrequest sends it; it neither closes nor unlinks it)
    sto_fd: i32 = -1, sto_len: i64 = 0, sto_tmp: u8[..256] = [],   // proxy_store: the temporary file of the response body
    sto_mtime: i64 = -1,             // the store file's mtime: the upstream's Last-Modified (u->headers_in.last_modified)
    ob_head: i64 = -1,               // where this response's head starts in c.ob (-1 once written)
    pp_blk: bool = false,            // a write of this response stopped short: postpone_output no longer holds (ngx_http_writer sends r->out)
    c_wblk: bool = false,            // last client write hit E_AGAIN or stopped short: arm EPOLLOUT on LT TLS sockets
    ferr: bool = false,              // the body's input filter failed (framing): the pipe aborts, nothing more goes out
    // the upstream trailers: an HTTP/1.1 chunked response's trailer bytes so far (hn_mem run, proxy_pass_trailers), and the
    // trailer lines of the response ("name: value\r\n"..., u->headers_in.trailers) for $upstream_trailer_*
    tr_off: i64 = 0, tr_cap: i64 = 0, tr_len: i64 = 0, trl_all: RStr = RStr {},
    // TLS to the upstream (proxy_pass https://): wanted, the connection, the name it was checked against
    ssl_on: bool = false, ssl: u64 = 0, ssl_name: u8[..256] = [], ssl_name_h: u64 = 0, ssl_cert_h: u64 = 0,
    cc: UpCache = UpCache {},        // the cache (upstream/ucache.goose)
}

var up_pool = slot_pool<UpCtx> {};
var up_gen_counter: u32 = 1;
var up_scratch: u8[>..<] = [];
var up_tmp = Req {};
var up_ep: i32 = -1;

fn up_of(c: Conn&) -> UpCtx& { return up_pool.items[c.up]; }

// ---- timers (a lazy min-heap like the connections') ----
struct UpTimer { when: i64, ui: i64, gen: u32, ka: bool }
var up_th: UpTimer[>..<] = [];

fn up_timer(u: UpCtx&, ui: i64, ms: i64) {
    let when = ht_mono + ms;
    u.deadline = when;
    if u.tq == 0 || when < u.tq {
        heap_push(up_th, UpTimer { when: when, ui: ui, gen: u.ugen, ka: false }) { a, b => a.when < b.when };
        u.tq = when;
    }
}
fn up_untimer(u: UpCtx&) { u.deadline = 0; }

fn up_timer_wait(t0: i32) -> i32 {
    var t = rs_timer_wait(uz_timer_wait(t0)) as i64;
    if up_th.len > 0 {
        let d = up_th[0].when - ht_mono;
        if d < t { t = if d < 0 { 0 } else { d }; }
    }
    return t as i32;
}

fn up_run_timers() {
    rs_run_timers();
    up_rs_drain();
    uz_run_timers();
    up_rs_drain();
    while up_th.len > 0 && up_th[0].when <= ht_mono {
        let t = heap_pop(up_th) { a, b => a.when < b.when };
        if t.ka { up_ka_timer(t.ui, t.gen, t.when); continue; }
        if t.ui >= up_pool.items.len { continue; }
        var u .= up_pool.items[t.ui];
        if u.conn < 0 || u.ugen != t.gen || u.tq != t.when { continue; }
        u.tq = 0;
        if u.deadline == 0 { continue; }
        if u.deadline > ht_mono {
            heap_push(up_th, UpTimer { when: u.deadline, ui: t.ui, gen: u.ugen, ka: false }) { a, b => a.when < b.when };
            u.tq = u.deadline;
            continue;
        }
        u.deadline = 0;
        let ci = u.conn;
        if u.sr >= 0 { sr_up_event(ci, t.ui, 1, -1); continue; }
        up_timeout(t.ui);
        hn_drive(ci);
    }
}

// ---- context life cycle ----
fn up_get(idx: i64) -> i64 {
    var c .= hn_conns.items[idx];
    if c.up >= 0 { return c.up; }
    // the slot gets the (5 KB) default value with one copy (alloc_index would copy it into its parameter first)
    var ui: i64 = 0;
    if up_pool.free_slots.len != 0 { ui = up_pool.free_slots.pop(); up_pool.items[ui] = pf_up0; }
    else { ui = up_pool.items.len; up_pool.items.push(pf_up0); }
    var u .= up_pool.items[ui];
    u.conn = idx;
    u.cgen = c.gen;
    up_gen_counter = (up_gen_counter + 1) & 0x1fffffff;
    if up_gen_counter == 0 { up_gen_counter = 1; }
    u.ugen = up_gen_counter;
    u.sr = sr_cur;
    c.up = ui;
    return ui;
}

// The request is over (logged): release everything the context holds.
fn up_release(idx: i64) {
    var c .= hn_conns.items[idx];
    if c.up < 0 { return; }
    let ui = c.up;
    c.up = -1;
    up_release_ui(ui);
}

fn up_release_ui(ui: i64) {
    var u .= up_pool.items[ui];
    up_close_peer(u, ui, false);
    if u.rs_ctx >= 0 { rs_name_done(u.rs_ctx); u.rs_ctx = -1; }
    rs_free_results(u.ra_off, u.ra_n);
    u.ra_n = 0;
    if u.sto_fd >= 0 { io_close(u.sto_fd); u.sto_fd = -1; uio_unlink(u.sto_tmp); }
    uc_release(u);
    if u.cb_fd >= 0 && !u.cb_shared { io_close(u.cb_fd); }
    u.cb_fd = -1;
    if u.cb_in_file && !u.cb_keep && !u.cb_shared && u.cb_file.len > 0 { uio_unlink(u.cb_file); }
    px2_free(u);
    hn_free_run(u.rq_off, u.rq_cap);
    hn_free_run(u.cb_off, u.cb_cap);
    hn_free_run(u.tr_off, u.tr_cap);
    hn_free_run(u.b_off, u.b_cap);
    u.conn = -1;
    u.deadline = 0;
    up_pool.free(ui);
}

fn up_close_peer(u: UpCtx&, ui: i64, keep: bool) {
    if u.has_peer && u.ub >= 0 {
        if us_free_learn(u) { }
    }
    u.has_peer = false;
    if u.fd >= 0 {
        up_fd_close(u);
    }
}

// ---- logging ----
fn up_log(r: Req&, level: i64, err: i64, msg: const u8[:], action: const u8[:]) {
    let head = hc_locs[r.loc].errlog;
    if !hl_chain_wants(head, level) { return; }
    var c .= rc_of(r);
    hl_prefix(level, c.number);
    hl_append_safe(hl_line, msg);
    hl_errno(err);
    if action.len > 0 { format(hl_line, " while ", action); }
    hl_line.append(", client: ");
    hv_addr_text(hl_line, hv_client(r));
    format(hl_line, ", server: ", hs(hc_srvs[r.srv].name));
    let b = rq_in(r);
    if r.has_line {
        hl_line.append(", request: \"");
        hl_append_safe(hl_line, b[r.request_start..r.line_end]);
        hl_line.push('"');
    }
    if c.up >= 0 {
        let u .= up_pool.items[c.up];
        if u.cur >= 0 && u.st[u.cur].has_peer {
            format(hl_line, ", upstream: \"", um_schema(u), rq_s(r, u.st[u.cur].peer));
            if u.res_unix || (u.st[u.cur].peer.len > 5 && rq_s(r, u.st[u.cur].peer)[..5] == "unix:") { hl_line.push(':'); }
            hl_append_safe(hl_line, um_log_uri(r, u));
            hl_line.push('"');
        }
    }
    if r.h_host.off >= 0 { hl_line.append(", host: \""); hl_append_safe(hl_line, rq_hv(r, r.h_host)); hl_line.push('"'); }
    if r.h_referer.off >= 0 { hl_line.append(", referrer: \""); hl_append_safe(hl_line, rq_hv(r, r.h_referer)); hl_line.push('"'); }
    hl_cap(2047);
    hl_line.push(10);
    hl_write_chain(head, level, hl_line);
}

fn up_action(u: UpCtx&) -> u8[:] {
    return match u.phase {
        UP_BODY => "reading client request body",
        UP_CONNECT => "connecting to upstream",
        UP_SEND => "sending request to upstream",
        UP_HEAD => "reading response header from upstream",
        UP_PIPE => "reading upstream",
        UP_TUNNEL => "proxying upgraded connection",
        _ => "sending to client",
    };
}

// ---- module hooks (one engine, codecs dispatched by match; fastcgi, uwsgi, scgi, grpc are
// further UM_* kinds with their own hooks) ----
let UM_PROXY = 0;
let UM_MEMCACHED = 3;  // ngx_http_memcached_module (http/hmemcached.goose)
let UM_DAV = 1;        // WebDAV PUT (http/hdav.goose): only the request body is read, then the module answers locally
let UM_MIRROR = 2;     // mirror_request_body (http/hsubmods.goose): the body is read, then the phases go on
let UM_FASTCGI = 4;    // ngx_http_fastcgi_module (http/hfastcgi.goose)
let UM_GRPC = 5;       // ngx_http_grpc_module: the proxy codec over HTTP/2 with the grpc settings (hc_locs.gr)
let UM_UWSGI = 6;      // ngx_http_uwsgi_module (http/huwsgi.goose)
let UM_SCGI = 7;       // ngx_http_scgi_module (http/hscgi.goose)
// A default-valued context (after the constants its defaults use): copying it is a block copy, where the literal
// is built field by field.
var pf_up0 = UpCtx {};

// The module's ngx_http_upstream_conf_t (timeouts, buffers, next_upstream ...); DAV has none of its own: a
// location without proxy_pass holds the defaults (request buffering on)
fn um_conf(u: UpCtx&) -> UpLoc& {
    if u.module == UM_UWSGI { return hc_locs[u.loc].uw.u; }
    if u.module == UM_SCGI { return hc_locs[u.loc].sc.u; }
    return match u.module {
        UM_PROXY => hc_locs[u.loc].px.u, UM_GRPC => hc_locs[u.loc].gr.u, UM_DAV => hc_locs[u.loc].px.u, UM_MIRROR => hc_locs[u.loc].px.u,
        UM_MEMCACHED => hc_locs[u.loc].mc.u, UM_FASTCGI => hc_locs[u.loc].fc.u, _ => um_bad(u, "conf") };
}
// Every hook names the kinds it serves: a new kind fails loudly instead of inheriting proxy behaviour.
fn um_bad(u: UpCtx&, hook: const u8[:]) -> UpLoc& { abort(str("upstream module kind ", u.module, " has no ", hook, " hook")); }
// The module can send this request body unbuffered (r->request_body_no_buffering)
fn um_unbuffered(r: Req&, u: UpCtx&) -> bool {
    if um_cgi(u) { return !r.chunked; }
    return match u.module { UM_PROXY => px_unbuffered(r, u), UM_GRPC => true, UM_DAV => false, UM_MIRROR => false, UM_MEMCACHED => false, UM_FASTCGI => true, _ => { um_bad(u, "unbuffered"); false } };
}
// The module answers by itself once the request body is read (no upstream connection): true when it took the request
fn um_local(idx: i64, ui: i64) -> bool {
    let k = up_pool.items[ui].module;
    if k == UM_UWSGI || k == UM_SCGI { return false; }
    if k == UM_DAV { dav_put_finish(idx, ui); return true; }
    if k == UM_MIRROR { mir_body_done(idx, ui); return true; }
    if k == UM_PROXY || k == UM_GRPC || k == UM_MEMCACHED || k == UM_FASTCGI { return false; }
    um_bad(up_pool.items[ui], "local");
    return false;
}
// The scheme shown in "upstream: ..." log text (u->schema)
fn um_schema(u: UpCtx&) -> u8[:] {
    if um_cgi(u) { return cg_schema(u); }
    return match u.module { UM_PROXY => "http://", UM_GRPC => if u.ssl_on { "grpcs://" } else { "grpc://" }, UM_MEMCACHED => "memcached://", UM_FASTCGI => "fastcgi://", _ => { um_bad(u, "schema"); "" } };
}
fn um_eval(r: Req&, u: UpCtx&) -> i64 {
    if um_cgi(u) { return cg_eval(r, u); }
    return match u.module { UM_PROXY => px_eval(r, u), UM_GRPC => px_eval(r, u), UM_MEMCACHED => mc_eval(r, u), UM_FASTCGI => fc_eval(r, u), _ => { um_bad(u, "eval"); 0 } };
}
fn um_create_request(r: Req&, u: UpCtx&) -> bool {
    if u.module == UM_UWSGI { return uw_create_request(r, u); }
    if u.module == UM_SCGI { return sc_create_request(r, u); }
    return match u.module { UM_PROXY => px_create_request(r, u), UM_GRPC => px2_create_request(r, u), UM_MEMCACHED => mc_create_request(r, u), UM_FASTCGI => fc_create_request(r, u), _ => { um_bad(u, "create_request"); false } };
}
// The response head (status line or its equivalent): UC_OK with u.hdr_end set, UC_AGAIN, or -3 invalid header
fn um_parse_head(r: Req&, u: UpCtx&) -> i64 {
    if um_cgi(u) { return cg_parse_head(r, u); }
    return match u.module { UM_PROXY => px_parse_head(r, u), UM_GRPC => px_parse_head(r, u), UM_MEMCACHED => mc_parse_head(r, u), UM_FASTCGI => fc_parse_head(r, u), _ => { um_bad(u, "parse_head"); 0 } };
}
// The header lines (headers_in handlers); memcached has none
fn um_parse_headers(r: Req&, u: UpCtx&) -> i64 {
    if um_cgi(u) { return cg_parse_headers(r, u); }
    return match u.module { UM_PROXY => if u.p2.on { px2_parse_headers(r, u) } else { px_parse_headers(r, u) }, UM_GRPC => px2_parse_headers(r, u), UM_MEMCACHED => 0, UM_FASTCGI => fc_parse_headers(r, u), _ => { um_bad(u, "parse_headers"); 0 } };
}
fn um_process_headers(r: Req&, u: UpCtx&) -> i64 {
    if um_cgi(u) { return px_process_headers(r, u); }
    return match u.module { UM_PROXY => px_process_headers(r, u), UM_GRPC => px_process_headers(r, u), UM_MEMCACHED => mc_process_headers(r, u), UM_FASTCGI => px_process_headers(r, u), _ => { um_bad(u, "process_headers"); 0 } };
}
fn um_copy_www_authenticate(r: Req&, u: UpCtx&) {
    if um_cgi(u) { px_copy_www_authenticate(r, u); return; }
    match u.module { UM_PROXY => { px_copy_www_authenticate(r, u); }, UM_GRPC => { px_copy_www_authenticate(r, u); }, UM_MEMCACHED => { }, UM_FASTCGI => { px_copy_www_authenticate(r, u); }, _ => { um_bad(u, "copy_www_authenticate"); } }
}
// u->uri in "upstream: ..." log text
fn um_log_uri(r: Req&, u: UpCtx&) -> u8[:] {
    if um_cgi(u) { return ""; }
    return match u.module { UM_PROXY => px_log_uri(r, u), UM_GRPC => "", UM_MEMCACHED => "", UM_FASTCGI => "", _ => { um_bad(u, "log_uri"); "" } };
}
// u->input_filter_init: u.length (and the module's filter state) for the body that follows the head
fn um_input_init(u: UpCtx&) {
    if um_cgi(u) { cg_input_init(u); return; }
    match u.module { UM_PROXY => { if u.p2.on { px2_input_init(u); } else { up_http_input_init(u); } }, UM_GRPC => { px2_input_init(u); }, UM_MEMCACHED => { mc_input_init(u); }, UM_FASTCGI => { fc_input_init(u); }, _ => { um_bad(u, "input_init"); } }
}
// u->input_filter over the raw bytes [b_raw, b_last): data ends at b_dend; false: invalid body (502)
fn up_filter(r: Req&, u: UpCtx&) -> bool {
    if u.body_done { u.b_raw = u.b_last; return true; }
    if um_cgi(u) { return up_http_filter(r, u); }
    return match u.module { UM_PROXY => if u.p2.on { px2_filter(r, u) } else { up_http_filter(r, u) }, UM_GRPC => px2_filter(r, u), UM_MEMCACHED => mc_filter(r, u), UM_FASTCGI => fc_filter(r, u), _ => { um_bad(u, "filter"); false } };
}

// ---- the content handler entry (from the content phase) ----
// Returns RC_UPSTREAM: the connection's driver starts the engine; or a status.
let RC_UPSTREAM = -30;

fn up_handler(r: Req&) -> i64 {
    let ui = up_get(r.conn);
    var u .= up_pool.items[ui];
    let L .= hc_locs[r.loc];
    let prev_cc_made = u.cc.made;
    let prev_cc_status = u.cc.status;
    if prev_cc_made { uc_release(u); u.cc = UpCache {}; }
    u.loc = r.loc;
    u.phase = UP_IDLE;
    let hh = if r.ch != 0 { r.ch } else { hc_locs[r.loc].handler };
    u.module = if hh == HH_MEMCACHED { UM_MEMCACHED } else if hh == HH_FASTCGI { UM_FASTCGI } else if hh == HH_GRPC { UM_GRPC } else { UM_PROXY };
    if hh == HH_UWSGI { u.module = UM_UWSGI; } else if hh == HH_SCGI { u.module = UM_SCGI; }
    if prev_cc_made && um_conf(u).cc.on == 0 { u.cc.status = prev_cc_status; }
    if u.module == UM_PROXY && L.px.u.pass < 0 {
        hl_req_error(r, 2, -1, "no upstream configuration");
        return 500;
    }
    let rc = um_eval(r, u);
    if rc != 0 { return rc; }
    return RC_UPSTREAM;
}

// The driver of a CS_UP connection: called by hn_drive on client events and after upstream events.
fn up_drive(idx: i64) {
    up_drive_body(idx);
    hn_tls_ep_sync(idx);
}
fn up_drive_body(idx: i64) {
    var body_reads: i64 = 0;
    loop {
        let c .= hn_conns.items[idx];
        if c.up < 0 || c.st != CS_UP { return; }
        let ui = c.up;
        let ph = up_pool.items[ui].phase;
        if (ph == UP_HEAD || ph == UP_PIPE) && up_pool.items[ui].p2.more {
            up_more(idx, ui);
            if hn_conns.items[idx].up != ui { return; }
        }
        var yielded = false;
        if ph == UP_NEXT { up_connect(idx, ui); }
        else if ph == UP_POST { up_post_run(idx, ui); }
        else if ph == UP_IDLE { up_begin(idx, ui); }
        else if ph == UP_BODY { up_body_continue(idx, ui); }
        else if ph == UP_SEND && up_pool.items[ui].nobuf && (!up_pool.items[ui].cb_done || c.h2s >= 0 || c.h3s >= 0) {
            // (an HTTP/2 stream: DATA frames may have completed the body since the last drive)
            // progress mark: buffered input is retried only while it moves
            up_pool.items[ui].bw_mark = hn_conns.items[idx].in_pos * 1000003 + hn_conns.items[idx].ib_len * 31 + up_pool.items[ui].cb_total;
            let rc = up_body_read_n(idx, ui, body_reads);
            if rc == -1 { yielded = true; }
            if rc > 1 { up_finalize(idx, ui, rc); }
            else { up_send(idx, ui); }
        }
        else if ph == UP_TUNNEL { up_tunnel(idx, ui); }
        else if ph == UP_PIPE { up_pipe(idx, ui); }
        else { up_check_broken(idx, ui); }
        // go on when the step left work for the driver (a retry, or a new upstream after error_page)
        let c2 .= hn_conns.items[idx];
        if c2.up < 0 || c2.st != CS_UP { return; }
        let p2 = up_pool.items[c2.up].phase;
        let u2 .= up_pool.items[c2.up];
        let body_waiting = !yielded && p2 == UP_SEND && u2.nobuf && !u2.cb_done && !up_body_full(u2)
            && (c2.rready || (cq(c2).chunked && c2.in_pos < c2.ib_len && u2.cb_len == 0
                && u2.bw_mark != c2.in_pos * 1000003 + c2.ib_len * 31 + u2.cb_total));
        if p2 != UP_NEXT && p2 != UP_IDLE && p2 != UP_POST && !body_waiting { return; }
        if p2 == UP_IDLE && ph == UP_IDLE && c2.up == ui { return; }
    }
}

fn up_begin(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    // the client request body (ngx_http_read_client_request_body); r->request_body_no_buffering is set by the
    // module before the body is read, so preread bytes already obey it
    if !u.cb_started {
        u.cb_started = true;
        u.nobuf = (!um_conf(u).request_buffering || u.module == UM_GRPC) && um_conf(u).pass_request_body && um_unbuffered(r, u);
        let rc = up_body_start(idx, ui);
        if rc != 0 { up_client_finalize(idx, rc); return; }
    }
    if up_pool.items[ui].body_rc != 0 { let rc = up_pool.items[ui].body_rc; up_pool.items[ui].body_rc = 0; up_client_finalize(idx, rc); return; }
    u.nobuf = (!um_conf(u).request_buffering || u.module == UM_GRPC) && um_conf(u).pass_request_body && um_unbuffered(r, u)
        && !(u.cb_done && u.cb_len == 0 && !u.cb_spill);   // no body: request_body_no_buffering is cleared
    if !u.cb_done && !u.nobuf {
        u.phase = UP_BODY;
        up_body_continue(idx, ui);
        return;
    }
    up_init_request(idx, ui);
}

// ngx_http_upstream_init_request
fn up_init_request(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    if um_local(idx, ui) { return; }
    // the cache (ngx_http_upstream_cache): a hit is served from the file, a lock is waited for
    if um_conf(u).cc.on != 0 || u.cc.made {
        let crc = uc_cache(r, u);
        if crc == UCR_BUSY { u.phase = UP_CACHE_WAIT; up_timer(u, ui, uc_lock_delay(u)); return; }
        if crc == UCR_ERROR { up_client_finalize(idx, 500); return; }
        if crc == UCR_OK {
            if u.has_body && !u.cb_done && c.h2s < 0 && c.h3s < 0 { r.keepalive = false; r.lingering_close = true; r.body_aborted = true; }
            let bg = u.cc.bg_pending;
            let src = uc_send(idx, ui);
            if src == 0 {
                // a subrequest's output is deferred, so r and u are still this request's here
                if bg { var c3 .= hn_conns.items[idx]; uc_background(cq(c3), up_pool.items[ui]); }
                return;
            }
            if src != 1 { up_client_finalize(idx, src); return; }
            u.cc.cached = false;
            u.cc.status = CS_MISS;
        } else if crc > 0 {
            up_client_finalize(idx, crc);
            return;
        }
    }
    // a new upstream for a request that used one before: a separator state (ngx_http_upstream_init_request)
    if u.cur >= 0 { up_push_state(u); }
    if !um_create_request(r, u) { up_client_finalize(idx, 500); return; }
    u.direct = false;
    if u.ra_n > 0 { rs_free_results(u.ra_off, u.ra_n); u.ra_n = 0; }
    if u.res_vars {
        // the upstream named by the evaluated host, or a direct address
        let host = rq_s(r, u.res_host);
        var found = -1;
        for &b, bi in up_blocks {
            if !up_ieq(hs(b.name), host) { continue; }
            if (b.port == 0 && u.res_no_port) || b.port == u.res_port { found = bi; break; }
        }
        if found < 0 {
            if u.res_unix {
                if host.len > 112 {
                    up_log(r, 3, -1, str("too long unix socket path \"", host, "\""), "");
                    up_finalize(idx, ui, 500);
                    return;
                }
                u.direct = true; u.dfam = 1; u.dunix = true;
                u.dpath.clear(); u.dpath.append(host);
                u.dname.clear(); format(u.dname, "unix:", host);
            } else {
                var ga = GAddr {};
                var lit = false;
                if host.len > 2 && host[0] == '[' && host[host.len - 1] == ']' {
                    if in6_addr(host[1..host.len - 1], ga.v6) { ga.fam = 6; lit = true; }
                } else {
                    let a = in_addr(host);
                    if a != IN_NONE { ga.fam = 4; ga.v4 = a; lit = true; }
                }
                if !lit {
                    if u.res_port == 0 {
                        up_log(r, 4, -1, str("no port in upstream \"", host, "\""), "");
                        up_finalize(idx, ui, 500);
                        return;
                    }
                    let rsi = hc_locs[u.loc].rs;
                    if rsi < 0 {
                        up_log(r, 4, -1, str("no resolver defined to resolve ", host), "");
                        up_finalize(idx, ui, 502);
                        return;
                    }
                    // ngx_resolve_name: the handler may run at once (a cached name)
                    rs_ep = up_ep;
                    rs_free_results(u.ra_off, u.ra_n);
                    u.ra_n = 0;
                    let ci = rs_ctx_new(rsi, host, hc_locs[u.loc].rs_timeout, ui, u.ugen);
                    u.rs_ctx = ci;
                    u.ub = -1;
                    u.phase = UP_RESOLVE;
                    if !rs_resolve(ci) { up_finalize(idx, ui, 500); return; }
                    if rs_is_done(ci) { up_rs_handler(ci); }
                    return;
                }
                if u.res_port == 0 {
                    up_log(r, 4, -1, str("no port in upstream \"", host, "\""), "");
                    up_finalize(idx, ui, 500);
                    return;
                }
                u.direct = true; u.dunix = false; u.dfam = ga.fam as u8; u.daddr = ga.v4; u.da6 = ga.v6; u.dport = u.res_port;
                u.dname.clear();
                in_ntop_port(u.dname, ga.fam, ga.v4, ga.v6, u.res_port);
            }
            u.ub = -1;
            u.tries = 1;
        } else {
            u.ub = found;
        }
    } else {
        u.ub = u.res_ub;
    }
    if u.ub >= 0 {
        us_init(u.sel, u.ub, hv_client(r).v4);
        u.st_id = ust_init(r, u.ub);
        u.st_cookie = -1;
        let b .= up_blocks[u.ub];
        if b.kind == UB_HASH {
            up_scratch.clear();
            http_eval_cv(r, b.key, up_scratch);
            us_set_key(u.sel, up_scratch);
        }
        u.tries = u.sel.tries;
    }
    u.start_ms = ht_mono;
    let L .= hc_locs[u.loc];
    if um_conf(u).next_tries > 0 && u.tries > um_conf(u).next_tries { u.tries = um_conf(u).next_tries; }
    u.sel.tries = u.tries;
    up_connect(idx, ui);
}

// ngx_http_upstream_resolve_handler: the wait of ci ended. Returns the client connection to drive, or -1.
fn up_rs_handler(ci: i64) -> i64 {
    if uz_owner(ci) { uz_rs_done(ci); return -1; }
    let ui = rs_owner(ci);
    if ui < 0 || ui >= up_pool.items.len { rs_name_done(ci); return -1; }
    var u .= up_pool.items[ui];
    if u.conn < 0 || u.ugen != rs_owner_gen(ci) || u.rs_ctx != ci { rs_name_done(ci); return -1; }
    let idx = u.conn;
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    let st = rs_state(ci);
    if st != 0 {
        up_log(r, 4, -1, str(rs_name(ci), " could not be resolved (", st, ": ", rs_strerror(st), ")"), "");
        up_finalize(idx, ui, 502);
        return idx;
    }
    // ngx_http_upstream_create_round_robin_peer: the addresses in order, one try each
    rs_take_results(ci, u.ra_off, u.ra_n);
    rs_name_done(ci);
    u.rs_ctx = -1;
    u.direct = true;
    u.dunix = false;
    u.dtry = 0;
    u.tries = u.ra_n;
    u.start_ms = ht_mono;
    let L .= hc_locs[u.loc];
    if um_conf(u).next_tries > 0 && u.tries > um_conf(u).next_tries { u.tries = um_conf(u).next_tries; }
    up_connect(idx, ui);
    return idx;
}

// Resolver results finished outside a request's own call: each request goes on from its driver.
// Waits owned by other modules (owner >= RS_OWNER_EXT: stream sessions) are handed over in up_rs_ext.
let RS_OWNER_EXT: i64 = 0x10000000000;
var up_rs_ext: i64[>..<] = [];
// owners >= RS_OWNER_MAIL: mail sessions (the SMTP client address and name), handed over in up_rs_mail
let RS_OWNER_MAIL: i64 = 0x20000000000;
var up_rs_mail: i64[>..<] = [];
// owners >= RS_OWNER_OCSP: OCSP checks of client certificates (responders named by host name), in up_rs_ocsp
let RS_OWNER_OCSP: i64 = 0x30000000000;
var up_rs_ocsp: i64[>..<] = [];

fn up_rs_drain() {
    loop {
        let ci = rs_next_done();
        if ci < 0 { return; }
        if rs_owner(ci) >= RS_OWNER_OCSP { up_rs_ocsp.push(ci); continue; }
        if rs_owner(ci) >= RS_OWNER_MAIL { up_rs_mail.push(ci); continue; }
        if rs_owner(ci) >= RS_OWNER_EXT { up_rs_ext.push(ci); continue; }
        let oi = rs_owner(ci);
        if oi >= 0 && oi < up_pool.items.len && up_pool.items[oi].conn >= 0 && up_pool.items[oi].sr >= 0 {
            sr_up_event(up_pool.items[oi].conn, oi, 2, ci);
            continue;
        }
        let idx = up_rs_handler(ci);
        if idx >= 0 { hn_drive(idx); }
    }
}

fn up_rs_event(token: u64, events: u32) {
    if (token & TO_TOKEN_BIT) != 0 { to_event(token, events); return; }
    rs_ep = up_ep;
    rs_event(token, events);
    up_rs_drain();
}

fn up_push_state(u: UpCtx&) {
    if u.st.len == u.st.cap { return; }
    u.st.push(UpState {});
    u.cur = u.st.len - 1;
}

// ngx_http_upstream_connect
fn up_connect(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    if u.cur >= 0 && u.st[u.cur].response_time == -1 { u.st[u.cur].response_time = ht_mono - u.t_start; }
    up_push_state(u);
    u.t_start = ht_mono;
    u.phase = UP_CONNECT;
    // pick the peer
    var fam: i64 = 4;
    var addr: u32 = 0;
    var a6: u8[16] = [0; 16];
    var port: i64 = 0;
    var unix = false;
    var path: u8[..112] = [];
    if u.ub >= 0 {
        ust_hint(r, u.sel, u.st_id);
        let rc = us_get_addr(u.sel, hv_client(r));
        u.sel.has_hint = false;
        if rc == 0 { ust_cookie(r, u.sel, u.st_cookie); }
        if rc != 0 {
            u.st[u.cur].peer = rq_add(r, hs(up_blocks[u.ub].name)); u.st[u.cur].has_peer = true;
            up_log(r, 4, -1, "no live upstreams", "connecting to upstream");
            up_next(idx, ui, FT_NOLIVE);
            return;
        }
        let p .= up_peers[u.sel.peer];
        if p.name.len > 0 { u.st[u.cur].peer = rq_add(r, hs(p.name)); }
        else { up_ptxt.clear(); in_ntop_port(up_ptxt, p.fam, p.addr, p.a6, p.port); u.st[u.cur].peer = rq_add(r, up_ptxt); }
        u.st[u.cur].has_peer = true;
        if p.unix.len > 0 { fam = 1; unix = true; path.append(hs(p.unix)); }
        else { fam = p.fam; addr = p.addr; a6 = p.a6; port = p.port; }
    } else {
        if u.ra_n > 0 {
            // a resolved address: the round robin of a resolved peer set tries them in order
            let a = rs_res_get(u.ra_off + u.dtry);
            u.dtry++;
            if u.dtry == u.ra_n { u.dtry = 0; }
            u.dname.clear();
            u.dport = u.res_port;
            if a.is6 {
                u.dfam = 6;
                u.daddr = 0;
                rs_addr_v6(a, u.da6);
                in_ntop_port(u.dname, 6, 0, u.da6, u.res_port);
            } else {
                u.dfam = 4;
                u.daddr = a.a4;
                u.da6 = [0; 16];
                in_ntop_port(u.dname, 4, a.a4, u.da6, u.res_port);
            }
        }
        u.st[u.cur].peer = rq_add(r, u.dname); u.st[u.cur].has_peer = true;
        if u.dunix { fam = 1; unix = true; path.append(u.dpath); }
        else { fam = u.dfam as i64; addr = u.daddr; a6 = u.da6; port = u.dport; }
    }
    u.b_sent = 0; u.b_dend = 0; u.b_raw = 0; u.b_last = 0;
    u.status_n = 0; u.clen = -1; u.chunked = false; u.conn_close = false; u.keepalive = false; u.upgrade = false;
    u.length = -1; u.ck = Ck {}; u.body_done = false; u.http09 = false; u.head = RStr {}; u.hdr_end = 0;
    u.framed = false; u.crlf_owed = false;
    u.fc_st = 0; u.fc_out = 0; u.fc_len = 0; u.fc_pad = 0; u.trl.clear();
    u.tr_len = 0; u.trl_all = RStr {};
    u.sfr.clear(); u.sfr_pos = 0; u.fr_end = 0; u.s_last = false; u.s_prev = false; u.st_pos = 0; u.st_len = 0;
    px2_reset(u);
    u.has_peer = true;
    u.request_sent = false;
    u.request_body_sent = false;
    u.response_received = false;
    u.eh_len = 0;
    u.rq_pos = 0;
    u.body_pos = 0;
    u.eof = false; u.err = false; u.timedout = false; u.ferr = false; u.pp_blk = false; u.c_wblk = false; u.ob_head = -1;
    // a cached keepalive connection to that peer
    if u.ub >= 0 && up_blocks[u.ub].ka > 0 {
        let fd = up_ka_take(r, u.ub, fam, addr, a6, port, path, u);
        if fd >= 0 {
            u.fd = fd;
            u.cached = true;
            u.c_requests++;
            px2_patch(u);
            up_register_op(u, ui, 3);
            u.phase = UP_SEND;
            u.wready = true;
            up_send(idx, ui);
            return;
        }
    }
    u.cached = false;
    let fd = if unix { uio_socket(1) } else if fam == 6 { uio_socket6() } else { uio_socket(0) };
    if fd < 0 {
        up_log(r, 2, -fd, "socket() failed", "connecting to upstream");
        up_finalize(idx, ui, 500);
        return;
    }
    if !unix { hio_nodelay(fd); }
    if um_conf(u).socket_keepalive { uio_so_keepalive(fd); }
    if !unix && um_conf(u).bind_set && !um_conf(u).bind_off && um_conf(u).bind.n > 0 {
        up_scratch.clear();
        http_eval_cv(r, um_conf(u).bind, up_scratch);
        if up_scratch.len > 0 {
            var ba = GAddr {};
            if !in_parse_addr_port(up_scratch[..], ba) {
                up_log(r, 3, -1, str("invalid local address \"", up_scratch, "\""), "connecting to upstream");
                io_close(fd);
                up_finalize(idx, ui, 500);
                return;
            }
            if ba.fam != fam {
                up_log(r, 3, 97, str("bind(", up_scratch, ") failed"), "connecting to upstream");
                io_close(fd);
                up_finalize(idx, ui, 500);
                return;
            }
            if um_conf(u).transparent {
                if fam == 6 { uio_transparent6(fd); } else { uio_transparent(fd); }
            }
            let br = if fam == 6 { uio_bind6(fd, ba.v6, ba.port as i32) } else { uio_bind4(fd, ba.v4, ba.port as i32) };
            if br < 0 {
                up_log(r, 3, -br, str("bind(", up_scratch, ") failed"), "connecting to upstream");
                io_close(fd);
                up_finalize(idx, ui, 500);
                return;
            }
        }
    }
    let crc = if unix { uio_connect_unix(fd, path) } else if fam == 6 { uio_connect6(fd, a6, port as i32) } else { uio_connect4(fd, addr, port as i32) };
    u.fd = fd;
    px2_patch(u);
    u.c_requests = 1;
    u.c_start = ht_mono;
    u.c_sent = 0;
    if crc < 0 && -crc != 115 && -crc != 11 {
        // immediate failure (ngx_event_connect_peer: "connect() failed", NGX_DECLINED)
        let level = if -crc == 111 || -crc == 104 || -crc == 113 || -crc == 101 || -crc == 110 || -crc == 2 { 4 } else { 3 };
        up_log(r, level, -crc, if unix { "connect() to unix socket failed" } else { "connect() failed" }, "connecting to upstream");
        up_next(idx, ui, FT_ERROR);
        return;
    }
    up_register(u, ui);
    if crc == 0 {
        u.wready = true;
        up_connected(idx, ui);
        return;
    }
    up_timer(u, ui, um_conf(u).connect_timeout);
}

fn up_register(u: UpCtx&, ui: i64) { up_register_op(u, ui, 1); }

// Upstream sockets are registered once, under a token naming the descriptor (TOK_UP|TOK_KA, a registration
// generation, the fd); pf_own[fd] says who owns it now: a request context or an idle keepalive cache entry.
// Taking a cached connection or returning it changes only pf_own, no epoll_ctl. op 1 registers a new socket,
// op 3 hands a registered cached one to the context.
struct PfOwn { g: u32 = 0, ka: bool = false, idx: i64 = -1, gen: u32 = 0 }
var pf_own: PfOwn[>..<] = [];
fn pf_owner(fd: i32) -> PfOwn& {
    while pf_own.len <= fd as i64 { pf_own.push(PfOwn {}); }
    return pf_own[fd as i64];
}

fn up_register_op(u: UpCtx&, ui: i64, op: i32) {
    var o .= pf_owner(u.fd);
    o.ka = false; o.idx = ui; o.gen = u.ugen;
    if op == 1 {
        o.g = (o.g + 1) & 0x1fffffff;
        let token = TOK_UP | TOK_KA | ((o.g as u64) << 32) | (u.fd as u64);
        io_epoll_ctl(up_ep, 1, u.fd, token, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
    }
    u.rready = false;
    u.pending_eof = false;
    u.wready = false;
}

fn up_connected(idx: i64, ui: i64) {
    var u .= up_pool.items[ui];
    if u.ssl_on && u.ssl == 0 { up_ssl_start(idx, ui); return; }
    u.phase = UP_SEND;
    up_send(idx, ui);
}

// ---- events ----
fn up_event(token: u64, events: u32) {
    // a descriptor token (pf_own): stale registration generations are dropped; an idle cached connection's
    // readable, hang-up or error event closes it (up_ka_event)
    let fd = (token & 0xFFFFFFFF) as i64;
    let g = ((token >> 32) & 0x1fffffff) as u32;
    if (token & TOK_KA) == 0 || fd >= pf_own.len || pf_own[fd].g != g { return; }
    let o = pf_own[fd];
    if o.ka {
        if (events & (EPOLLIN | EPOLLRDHUP | 8 | 16)) != 0 { up_ka_event(TOK_KA | ((o.gen as u64) << 32) | (o.idx as u64)); }
        return;
    }
    let ui = o.idx;
    let gen = o.gen;
    if ui >= up_pool.items.len { return; }
    var u .= up_pool.items[ui];
    if u.conn < 0 || u.ugen != gen { return; }
    if (events & (EPOLLIN | EPOLLRDHUP | 8 | 16)) != 0 { u.rready = true; }
    if (events & (EPOLLRDHUP | 8 | 16)) != 0 { u.pending_eof = true; }
    if (events & (EPOLLOUT | 8 | 16)) != 0 { u.wready = true; }
    if u.ssl != 0 && tl_nw > 0 && tl_xwait(u.ssl) != 0 { u.rready = true; u.wready = true; }
    let idx = u.conn;
    if idx >= hn_conns.items.len || hn_conns.items[idx].gen != u.cgen || hn_conns.items[idx].st == CS_FREE { return; }   // the client connection is gone
    if u.sr >= 0 { sr_up_event(idx, ui, 0, -1); return; }
    up_run(idx, ui);
    hn_drive(idx);
}

fn up_run(idx: i64, ui: i64) {
    var u .= up_pool.items[ui];
    if u.phase == UP_CONNECT {
        if !u.wready && !u.rready { return; }
        let e = uio_so_error(u.fd);
        if e != 0 {
            var c .= hn_conns.items[idx];
            let err = if e < 0 { -e } else { e };
            let level = if err == 111 || err == 104 || err == 113 || err == 101 || err == 110 { 4 } else { 3 };
            up_log(cq(c), level, err, if u.dunix { "connect() to unix socket failed" } else { "connect() failed" }, "connecting to upstream");
            up_next(idx, ui, FT_ERROR);
            return;
        }
        up_untimer(u);
        up_connected(idx, ui);
        return;
    }
    if u.phase == UP_SSL { up_ssl_handshake(idx, ui); return; }
    if u.phase == UP_SEND { up_send(idx, ui); return; }
    if u.phase == UP_HEAD { up_read_head(idx, ui); up_more_if(idx, ui); return; }
    if u.phase == UP_PIPE { up_pipe(idx, ui); up_more_if(idx, ui); return; }
    if u.phase == UP_TUNNEL { up_tunnel(idx, ui); return; }
    // idle phases: an event on the upstream connection (EOF of a finished one)
}

fn up_timeout(ui: i64) {
    var u .= up_pool.items[ui];
    let idx = u.conn;
    var c .= hn_conns.items[idx];
    if u.phase == UP_CACHE_WAIT {
        if !uc_lock_wait(cq(c), u) { up_timer(u, ui, uc_lock_delay(u)); return; }
        u.cc.waiting = false;
        up_init_request(idx, ui);
        return;
    }
    u.timedout = true;
    if u.phase == UP_BODY {
        hl_req_error(cq(c), 7, 110, "client timed out");
        c.timedout = true;
        up_client_finalize(idx, 408);
        return;
    }
    if u.phase == UP_CONNECT || u.phase == UP_SSL || u.phase == UP_SEND || u.phase == UP_HEAD {
        up_next(idx, ui, FT_TIMEOUT);
        return;
    }
    if u.phase == UP_PIPE && u.rdelayed {
        u.rdelayed = false;
        u.timedout = false;
        u.rready = true;
        up_pipe(idx, ui);
        return;
    }
    if u.phase == UP_PIPE || u.phase == UP_TUNNEL {
        up_log(cq(c), 4, 110, "upstream timed out", up_action(u));
        up_finalize(idx, ui, 504);
        return;
    }
}

// Checks if the upstream already sent an early response (e.g. Go net/http or auth 401/413 closing while a large
// request body is still being sent). Returns true if response bytes were read and handled via UP_HEAD.
fn up_try_early_head(idx: i64, ui: i64) -> bool {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    if up_more_mode || u.p2.on || u.rq_pos != u.rq_len || !u.request_sent { return false; }
    let C .= um_conf(u);
    if u.b_cap == 0 { hn_grow(u.b_off, u.b_cap, C.buffer_size); }
    let hcap = if C.buffer_size < u.b_cap { C.buffer_size } else { u.b_cap };
    if u.b_last >= hcap { return false; }
    let room = hcap - u.b_last;
    let got = up_read(u, hn_mem.items[u.b_off + u.b_last..u.b_off + hcap]);
    if got <= 0 { return false; }
    u.st[u.cur].bytes_received += got;
    u.b_last += got;
    u.response_received = true;
    // Keep u.request_body_sent false: the upstream answered before receiving the full body, so the socket must not be reused in keepalive.
    u.keepalive = false;
    if u.has_body && !u.cb_done && c.h2s < 0 && c.h3s < 0 {
        r.keepalive = false;
        r.lingering_close = true;
        r.body_aborted = true;
    }
    u.phase = UP_HEAD;
    u.rready = got == room || u.pending_eof;
    up_timer(u, ui, C.read_timeout);
    let rc = um_parse_head(r, u);
    if rc == -3 { up_next(idx, ui, FT_INVALID_HEADER); return true; }
    if rc == UC_AGAIN {
        if u.rready { up_read_head(idx, ui); }
        return true;
    }
    up_untimer(u);
    if up_head_done(idx, ui) { up_read_head(idx, ui); }
    return true;
}

// ---- sending the request ----
fn up_send(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    if u.cur >= 0 && u.st[u.cur].connect_time == -1 { u.st[u.cur].connect_time = ht_mono - u.t_start; }
    // HTTP/2: the upstream's control frames (SETTINGS, PING, WINDOW_UPDATE) are answered while the request is sent
    if !up_more_mode && u.p2.on && u.rready && u.rq_pos == u.rq_len && px2_pump(r, u) {
        u.phase = UP_HEAD;
        up_timer(u, ui, um_conf(u).read_timeout);
        up_read_head(idx, ui);
        return;
    }
    if u.rready && !u.wready && up_try_early_head(idx, ui) { return; }
    if !u.wready { return; }
    loop {
        if u.p2.on && u.p2.out_len > 0 && !px2_mid_frame(u) {
            px2_flush(u);
            if u.p2.out_len > 0 {
                u.wready = false;
                if !up_more_mode { up_timer(u, ui, um_conf(u).send_timeout); }
                return;
            }
        }
        // chunked request body (unbuffered, ngx_http_proxy_body_output_filter): "size CRLF data CRLF" per piece
        if u.send_body && u.sch && u.sfr_pos == u.sfr.len && u.body_pos == u.fr_end && u.st_pos == u.st_len && !u.s_last {
            u.sfr.clear();
            u.sfr_pos = 0;
            if u.body_pos < u.cb_len {
                format_int(u.sfr, u.cb_len - u.body_pos, 16);
                u.sfr.append("\r\n");
                u.fr_end = u.cb_len;
                u.st_pos = 0;
                u.st_len = 2;
                if u.cb_done { u.st_len = 7; u.s_last = true; }   // the last chunk goes out with the data
            } else if u.cb_done {
                u.sfr.append("0\r\n\r\n");
                u.s_last = true;
            }
        }
        // FastCGI request body (ngx_http_fastcgi_create_request, _body_output_filter): STDIN records of at most
        // 32 KB padded to 8 bytes, then an empty STDIN record
        if u.send_body && u.sfc && u.sfr_pos == u.sfr.len && u.body_pos == u.fr_end && u.st_pos == u.st_len && !u.s_last {
            u.sfr.clear();
            u.sfr_pos = 0;
            u.trl.clear();
            u.st_pos = 0;
            u.st_len = 0;
            let total = if u.cb_spill { u.cb_flen } else { u.cb_len };
            if u.body_pos < total {
                var piece = total - u.body_pos;
                if piece > 32768 { piece = 32768; }
                let padn = (8 - piece % 8) % 8;
                u.sfr.append([1, 5, 0, 1, ((piece >> 8) & 255) as u8, (piece & 255) as u8, padn as u8, 0]);
                u.fr_end = u.body_pos + piece;
                for k in padn { u.trl.push(0); }
                if u.cb_done && u.fr_end == total { u.trl.append([1, 5, 0, 1, 0, 0, 0, 0]); u.s_last = true; }
                u.st_len = u.trl.len;
            } else if u.cb_done {
                u.sfr.append([1, 5, 0, 1, 0, 0, 0, 0]);
                u.s_last = true;
            }
        }
        // HTTP/2 request body (ngx_http_proxy_v2_body_output_filter): DATA frames of at most 16384 bytes within the
        // flow control windows, END_STREAM on the last
        if u.send_body && u.sh2 && u.sfr_pos == u.sfr.len && u.body_pos == u.fr_end && !u.s_last {
            u.sfr_pos = 0;
            u.sfr.clear();
            let total = if u.cb_spill { u.cb_flen } else { u.cb_len };
            if (u.body_pos < total || u.cb_done) && !px2_body_frame(u, total) {
                // the windows are closed: WINDOW_UPDATE comes with the upstream's next frames
                if u.rready && !up_more_mode {
                    if px2_pump(r, u) {
                        // the upstream reset the stream: the response (or the error) is read now
                        u.phase = UP_HEAD;
                        up_timer(u, ui, um_conf(u).read_timeout);
                        up_read_head(idx, ui);
                        return;
                    }
                    if px2_body_frame(u, total) { continue; }
                }
                if !up_more_mode { up_timer(u, ui, um_conf(u).send_timeout); }
                return;
            }
        }
        let head = hn_mem.items[u.rq_off + u.rq_pos..u.rq_off + u.rq_len];
        let fr = if u.sch || u.sfc || u.sh2 { u.sfr[u.sfr_pos..] } else { hn_mem.items[0..0] };
        let bend = if u.sch || u.sfc || u.sh2 { u.fr_end } else if u.cb_spill { u.cb_flen } else { u.cb_len };
        var boff = u.cb_off;
        if u.send_body && u.cb_spill && u.body_pos < bend && (u.body_pos < u.sb_from || u.body_pos >= u.sb_to) {
            // the body is in the file: the next piece is read into the buffer
            var want = bend - u.body_pos;
            if want > u.cb_cap { want = u.cb_cap; }
            let got = hio_pread(u.cb_fd, hn_mem.items[u.cb_off..u.cb_off + want], u.body_pos);
            if got <= 0 {
                up_log(r, 2, if got < 0 { -got } else { -1 }, str("pread() \"", u.cb_file, "\" failed"), "sending request to upstream");
                up_finalize(idx, ui, 500);
                return;
            }
            u.sb_from = u.body_pos;
            u.sb_to = u.body_pos + got;
        }
        if u.cb_spill { boff = u.cb_off - u.sb_from; }
        let bto = if u.cb_spill { if bend < u.sb_to { bend } else { u.sb_to } } else { bend };
        let body = if u.send_body && u.body_pos < bto { hn_mem.items[boff + u.body_pos..boff + bto] } else { hn_mem.items[0..0] };
        let tr = if bto < bend { hn_mem.items[0..0] } else if u.sfc { u.trl[u.st_pos..u.st_len] } else { "\r\n0\r\n\r\n"[u.st_pos..u.st_len] };
        if head.len + fr.len + body.len + tr.len == 0 { break; }
        let n = up_writev4(u, head, fr, body, tr);
        if n < 0 {
            if -n == E_AGAIN {
                if u.rready && up_try_early_head(idx, ui) { return; }
                u.wready = false;
                if !up_more_mode { up_timer(u, ui, um_conf(u).send_timeout); }
                return;
            }
            if (-n == 32 || -n == 104) && up_try_early_head(idx, ui) { return; }
            let level = if -n == 32 || -n == 104 { 4 } else { 3 };
            up_log(r, level, -n, "writev() failed", "sending request to upstream");
            u.request_sent = true;
            up_next(idx, ui, FT_ERROR);
            return;
        }
        if n > 0 { u.request_sent = true; }
        u.c_sent += n;
        u.st[u.cur].bytes_sent += n;
        var k = n;
        let hl = head.len;
        if k >= hl { u.rq_pos = u.rq_len; k -= hl; } else { u.rq_pos += k; k = 0; }
        let fl = fr.len;
        if k >= fl { u.sfr_pos += fl; k -= fl; } else { u.sfr_pos += k; k = 0; }
        let bl = body.len;
        if k >= bl { u.body_pos += bl; k -= bl; } else { u.body_pos += k; k = 0; }
        u.st_pos += k;
        // an unbuffered body: what the upstream took leaves the buffer once it reaches client_body_buffer_size
        // (keeping smaller bodies intact in memory for $request_body, matching NGINX *_request_buffering.t)
        if u.nobuf && !u.cb_spill && up_body_full(u) && u.body_pos == u.cb_len && u.body_pos == u.fr_end && u.st_pos == u.st_len && u.sfr_pos == u.sfr.len {
            u.cb_len = 0; u.body_pos = 0; u.fr_end = 0;
        } else if u.nobuf && !u.sch && !u.sfc && !u.sh2 && !u.cb_spill && up_body_full(u) && u.body_pos == u.cb_len {
            u.cb_len = 0; u.body_pos = 0;
        }
    }
    u.request_sent = true;
    if !up_more_mode { up_untimer(u); }
    if u.send_body && u.nobuf && (!u.cb_done || ((u.sch || u.sfc || u.sh2) && !u.s_last)) {
        if u.rready && up_try_early_head(idx, ui) { return; }
        // the rest of the body is still to come from the client
        if !u.cb_done {
            hn_timer(c, idx, L.client_body_timeout);
            if c.h2s >= 0 && (u.cb_len == 0 || u.body_pos >= u.cb_len) {
                let brc = h2_body_read(idx, ui);
                if brc > 1 { up_finalize(idx, ui, brc); return; }
            }
            if c.h3s >= 0 && u.cb_len < up_body_bufsize(u) && h3_has_buffered_body(c.h3s) { h3_wake(c.h3s); }
        }
        return;
    }
    u.request_body_sent = true;
    if up_more_mode { u.p2.more = false; return; }
    u.phase = UP_HEAD;
    up_timer(u, ui, um_conf(u).read_timeout);
    // the response may have arrived already: then an EPOLLIN edge set rready (NGINX tests c->read->ready too)
    up_read_head(idx, ui);
}

// ---- the response head ----
fn up_buf_init(u: UpCtx&, L: HLoc&) {
    if u.b_cap == 0 { hn_grow(u.b_off, u.b_cap, um_conf(u).buffer_size); }
    u.b_sent = 0; u.b_dend = 0; u.b_raw = 0; u.b_last = 0;
}

fn up_read_head(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let C .= um_conf(u);   // resolved once: u.module and u.loc do not change here
    let L .= hc_locs[u.loc];
    if u.b_cap == 0 { hn_grow(u.b_off, u.b_cap, C.buffer_size); }
    // HTTP/2: frames read while the request body waited for a window are parsed first
    if u.p2.on && u.b_last > 0 && !u.response_received {
        u.response_received = true;
        let rc0 = um_parse_head(r, u);
        if rc0 == -3 { up_next(idx, ui, FT_INVALID_HEADER); return; }
        if rc0 != UC_AGAIN { up_untimer(u); if !up_head_done(idx, ui) { return; } }
    }
    if u.err {
        up_log(r, 4, -1, "recv() failed", "reading response header from upstream");
        up_next(idx, ui, FT_ERROR);
        return;
    }
    if u.eof {
        up_log(r, 4, -1, "upstream prematurely closed connection", "reading response header from upstream");
        up_next(idx, ui, FT_ERROR);
        return;
    }
    loop {
        if !u.rready { return; }
        let hcap = if C.buffer_size < u.b_cap { C.buffer_size } else { u.b_cap };
        if u.b_last >= hcap {
            up_log(r, 4, -1, "upstream sent too big header", "reading response header from upstream");
            up_next(idx, ui, FT_INVALID_HEADER);
            return;
        }
        let n = up_read(u, hn_mem.items[u.b_off + u.b_last..u.b_off + hcap]);
        if n < 0 && -n == E_AGAIN { u.rready = false; return; }
        if n == 0 {
            up_log(r, 4, -1, "upstream prematurely closed connection", "reading response header from upstream");
            up_next(idx, ui, FT_ERROR);
            return;
        }
        if n < 0 {
            up_log(r, 4, -n, "recv() failed", "reading response header from upstream");
            up_next(idx, ui, FT_ERROR);
            return;
        }
        if n < hcap - u.b_last && !u.pending_eof { u.rready = false; }
        u.st[u.cur].bytes_received += n;
        u.b_last += n;
        u.response_received = true;
        let rc = um_parse_head(r, u);
        if rc == UC_AGAIN { continue; }
        if rc == -3 { up_next(idx, ui, FT_INVALID_HEADER); return; }
        up_untimer(u);
        if up_head_done(idx, ui) { continue; }
        return;
    }
}


// The head is complete (ngx_http_upstream_process_header after process_header returned OK).
// Returns true when 103 Early Hints consumed the head and up_read_head should keep reading.
fn up_head_done(idx: i64, ui: i64) -> bool {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    // 103 Early Hints (ngx_http_upstream_process_early_hints): forwarded, then the next head is parsed
    while !u.http09 && u.status_n == 103 {
        up_early_hints(idx, ui);
        let rest = u.b_last - u.hdr_end;
        hn_mem.items[u.b_off..u.b_off + rest].move_from(hn_mem.items[u.b_off + u.hdr_end..u.b_off + u.b_last]);
        u.b_last = rest;
        u.st[u.cur].status = 0;
        let rc = um_parse_head(r, u);
        if rc == UC_AGAIN { up_timer(u, ui, um_conf(u).read_timeout); return true; }
        if rc == -3 { up_next(idx, ui, FT_INVALID_HEADER); return false; }
    }
    u.st[u.cur].header_time = ht_mono - u.t_start;
    let prc = um_parse_headers(r, u);
    if prc != 0 {
        if prc == -3 { up_next(idx, ui, FT_INVALID_HEADER); return false; }
        up_finalize(idx, ui, 500);
        return false;
    }
    if u.status_n >= 300 {
        if up_test_next(idx, ui) { return false; }
        if up_intercept_errors(idx, ui) { return false; }
    }
    if u.ub >= 0 && up_blocks[u.ub].st_header { ust_learn(r, u.sel, u.st_id); }
    let hrc = um_process_headers(r, u);
    if hrc == 1 { up_xa_redirect(idx, ui); return false; }
    if hrc != 0 { up_finalize(idx, ui, 500); return false; }
    up_send_response(idx, ui);
    return false;
}

// ngx_http_upstream_process_early_hints + ngx_http_send_early_hints + the early hints filters: the 103 head's
// headers (without the hidden ones) to the client, when early_hints allows it.
var up_eh: u8[>..<] = [];
fn up_early_hints(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    if u.module != UM_PROXY && u.module != UM_GRPC { return; }   // pass_early_hints: proxy and grpc only
    u.eh_len += if u.p2.on { u.p2.hraw } else { u.hdr_end };
    if u.eh_len > um_conf(u).buffer_size {
        up_log(r, 7, -1, "upstream sent too big early hints", "reading response header from upstream");
        return;
    }
    if r.post_action || r.sr >= 0 { return; }
    let L .= hc_locs[r.loc];
    var on = false;
    for i in L.eh_n {
        up_scratch.clear();
        http_eval_cv(r, hc_items[L.eh_start + i].cv, up_scratch);
        if up_scratch.len > 0 && !(up_scratch.len == 1 && up_scratch[0] == '0') { on = true; break; }
    }
    if !on { return; }
    up_eh.clear();
    px_early_lines(r, u, up_eh);
    if up_eh.len == 0 { return; }
    if c.h2s >= 0 { h2_early_hints(c, up_eh); return; }
    if c.h3s >= 0 { h3_early_hints(c, up_eh); return; }
    if r.http_version < 1001 { return; }
    up_scratch.clear();
    up_scratch.append("HTTP/1.1 103 Early Hints\r\n");
    up_scratch.append(up_eh);
    up_scratch.append("\r\n");
    var k: i64 = 0;
    if c.ob_pos == c.ob_len {
        let n = hn_wr(c, up_scratch[..]);
        if n > 0 { k = n; }
    }
    if k < up_scratch.len {
        up_ob_append(c, up_scratch[k..]);
        u.eh_out = true;
    }
}

fn up_test_next(idx: i64, ui: i64) -> bool {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    let s = u.status_n;
    let ft = match s { 500 => FT_HTTP_500, 502 => FT_HTTP_502, 503 => FT_HTTP_503, 504 => FT_HTTP_504, 403 => FT_HTTP_403,
                       404 => FT_HTTP_404, 429 => FT_HTTP_429, _ => 0 };
    if ft != 0 {
        var mask = ft;
        if u.request_sent && (r.method & (M_POST | M_LOCK | M_PATCH)) != 0 { mask |= FT_NON_IDEMPOTENT; }
        let timeout = um_conf(u).next_timeout;
        if u.tries > 1 && (um_conf(u).next_upstream & mask) == mask
            && !(u.request_sent && u.nobuf)
            && !(timeout > 0 && ht_mono - u.start_ms >= timeout) {
            up_next(idx, ui, ft);
            return true;
        }
        if u.cc.status == CS_EXPIRED && (um_conf(u).cc.use_stale & ft) != 0 { up_cache_stale(idx, ui); return true; }
    }
    if s == 304 && u.cc.status == CS_EXPIRED && um_conf(u).cc.revalidate { up_cache_revalidated(idx, ui); return true; }
    return false;
}

fn up_intercept_errors(idx: i64, ui: i64) -> bool {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    if u.status_n == 404 && um_conf(u).intercept_404 { up_finalize(idx, ui, 404); return true; }
    if !um_conf(u).intercept_errors { return false; }
    let s = u.status_n;
    for i in L.ep_n {
        if hc_errpages[L.ep_start + i].status == s {
            if s == 401 { um_copy_www_authenticate(r, u); }
            uc_intercepted(u, s);
            up_finalize(idx, ui, s);
            return true;
        }
    }
    return false;
}

// ngx_http_upstream_next
fn up_next(idx: i64, ui: i64, ft0: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    var ft = ft0;
    if u.has_peer {
        if u.cur >= 0 { u.st[u.cur].bytes_sent = u.c_sent; }
        let failed = !(ft == FT_HTTP_403 || ft == FT_HTTP_404);
        if u.ub >= 0 {
            if us_free(u.sel, failed) { up_log(r, 5, -1, "upstream server temporarily disabled", up_action(u)); }
            u.tries = u.sel.tries;
        } else if u.tries > 0 {
            u.tries--;
            // a resolved peer set (more than one address): max_fails=1 marks the address
            if failed && u.ra_n > 1 { up_log(r, 5, -1, "upstream server temporarily disabled", up_action(u)); }
        }
        u.has_peer = false;
    }
    if ft == FT_TIMEOUT { up_log(r, 4, 110, "upstream timed out", up_action(u)); }
    if u.cached && ft == FT_ERROR {
        u.tries++;
        if u.ub >= 0 { u.sel.tries++; }
    }
    let status = match ft {
        FT_TIMEOUT => 504, FT_HTTP_504 => 504, FT_HTTP_500 => 500, FT_HTTP_503 => 503, FT_HTTP_403 => 403,
        FT_HTTP_404 => 404, FT_HTTP_429 => 429, _ => 502,
    };
    if c.err || u.client_closed { up_finalize(idx, ui, 499); return; }
    if u.cur >= 0 { u.st[u.cur].status = status; }
    if u.request_sent && (r.method & (M_POST | M_LOCK | M_PATCH)) != 0 { ft |= FT_NON_IDEMPOTENT; }
    let timeout = um_conf(u).next_timeout;
    if u.tries == 0 || (um_conf(u).next_upstream & ft) != ft || (u.request_sent && u.nobuf) || (timeout > 0 && ht_mono - u.start_ms >= timeout) {
        if u.cc.status == CS_EXPIRED && ((um_conf(u).cc.use_stale & ft) != 0 || u.cc.stale_error) { up_cache_stale(idx, ui); return; }
        up_finalize(idx, ui, status);
        return;
    }
    if u.fd >= 0 {
        up_fd_close(u);
    }
    up_untimer(u);
    u.phase = UP_NEXT;
}

// ngx_http_upstream_finalize_request: rc 0 success, a status, or -1 (RC_ERROR).
fn up_ext_report(r: Req&, u: UpCtx&, kpeer: i64, rc: i64) {
    if !EXT_ACTIVE { return; }
    for k in u.ext_reported..u.st.len {
        let st .= u.st[k];
        if st.has_peer {
            let pidx = if k == u.cur { kpeer } else { -1 };
            let ust = if st.status > 0 { st.status } else if k == u.cur && rc > 0 { rc } else { 0 };
            ext_upstream_done(r, u.ub, pidx, rq_s(r, st.peer), ust, st.bytes_received, st.bytes_sent, st.response_time);
        }
    }
    u.ext_reported = u.st.len;
}

fn up_finalize(idx: i64, ui: i64, rc: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    if u.sto_fd >= 0 { up_store_finish(r, u, rc == 0 && u.body_done); }
    uc_finalize(r, u, rc);
    if u.rs_ctx >= 0 { rs_name_done(u.rs_ctx); u.rs_ctx = -1; }
    up_untimer(u);
    if u.cur >= 0 && u.st[u.cur].response_time == -1 {
        u.st[u.cur].response_time = ht_mono - u.t_start;
        u.st[u.cur].bytes_sent = u.c_sent;
    }
    let keep = rc == 0 && u.keepalive && u.request_body_sent;
    let kpeer = u.sel.peer;
    if u.has_peer && u.ub >= 0 {
        us_free_learn(u);
    }
    u.has_peer = false;
    if u.fd >= 0 {
        if keep && kpeer >= 0 && up_ka_put(u, kpeer) { u.fd = -1; }
        else {
            up_fd_close(u);
        }
    }
    let prev = u.phase;
    u.phase = UP_DONE;
    if prev != UP_DONE { up_ext_report(r, u, kpeer, rc); }
    if u.has_body && !u.cb_done && c.h2s < 0 && c.h3s < 0 { r.keepalive = false; r.lingering_close = true; r.body_aborted = true; }
    if !u.header_sent || rc == 408 || rc == 499 {
        up_client_finalize(idx, if rc == -1 { 500 } else { rc });
        return;
    }
    // the response head went out: finish the body (rc 0) or cut the connection after what was produced
    if rc != 0 { r.keepalive = false; c.close_when_sent = true; }
    up_out_finish(idx, ui, rc == 0);
}

// ngx_http_finalize_request for a status after the upstream released the request (no response sent yet).
fn up_client_finalize(idx: i64, status: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    if c.up >= 0 {
        if up_pool.items[c.up].has_body && !up_pool.items[c.up].cb_done && c.h2s < 0 && c.h3s < 0 {
            r.keepalive = false;
            r.lingering_close = true;
            r.body_aborted = true;
        }
        up_pool.items[c.up].phase = UP_DONE;
    }
    if r.sr >= 0 { c.st = CS_SUB; sr_defer(r.sr, SW_FIN, status); return; }
    if status == 0 { c.st = CS_WRITE; hn_continue_write(idx); return; }
    if status == 444 { if c.held > 0 { c.held_after = 2; } else { c.timedout = c.h2s < 0 && c.h3s < 0; } hn_close_request(idx, 444); return; }
    if status == 408 || status == 499 { hn_close_request(idx, status); return; }
    hn_untimer(c);
    ho_reset();
    up_client_run(idx, hx_special(r, status));
}

// Runs the request on from a phase-engine result (an internal redirect, a special response ...).
fn up_client_run(idx: i64, rc0: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    if r.sr >= 0 { c.st = CS_SUB; sr_defer(r.sr, SW_RC, rc0); return; }
    var rc = rc0;
    loop {
        if rc == RC_REDIRECT { r.valid_location = true; rc = hx_phases(r, PH_SERVER_REWRITE); continue; }
        if rc == RC_NAMED { rc = hx_phases(r, PH_REWRITE); continue; }
        if rc == RC_UPSTREAM { c.st = CS_UP; hn_tls_ep_sync(idx); return; }
        if rc >= 300 || rc == 201 || rc == 204 {
            if rc == 444 { if c.held > 0 { c.held_after = 2; } else { c.timedout = c.h2s < 0 && c.h3s < 0; } hn_close_request(idx, 444); return; }
            if rc == 408 || rc == 499 { hn_close_request(idx, rc); return; }
            rc = hx_special(r, rc);
            continue;
        }
        break;
    }
    // the phases of a redirected request wait (auth_request subrequest, auth_delay, limit_req), as in hn_run_rc
    if rc == RC_SUBWAIT { c.st = CS_SUBWAIT; hn_tls_ep_sync(idx); return; }
    if rc == RC_H2BODY { c.st = CS_H2BODY; h2_body_wait_park(idx, hc_locs[r.loc].client_body_timeout); return; }
    if rc == RC_AGAIN { c.st = CS_DELAY; hn_timer(c, idx, r.wake_ms); hn_tls_ep_sync(idx); return; }
    if rc == RC_OK && r.filter_finalize { c.close_when_sent = true; }
    if !ho_made { hn_close_request(idx, 0); return; }
    r.request_complete = true;
    hn_send(idx);
}

// ---- sending the response ----
fn up_send_response(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let C .= um_conf(u);   // resolved once: u.module and u.loc do not change here
    let L .= hc_locs[u.loc];
    if u.has_body && !u.cb_done && !u.p2.more && c.h2s < 0 && c.h3s < 0 { r.keepalive = false; r.lingering_close = true; r.body_aborted = true; }
    if u.p2.on && !u.p2.end_stream && um_conf(u).pass_trailers {
        r.expect_trailers = true;
    }
    ho_reset();
    let rc = ho_send_header(r);
    if rc != 0 || r.post_action {
        // a 416 or 412 from the filters: the response is that status
        if rc == RC_412 { up_finalize(idx, ui, 412); return; }
        if rc > 0 { up_finalize(idx, ui, rc); return; }
        if rc < 0 {
            // a header filter failed (NGX_ERROR): the request is terminated, nothing is sent
            up_cache_drop_peer(u);
            up_ext_report(r, u, u.sel.peer, 0);
            uc_free(u);
            u.phase = UP_DONE;
            if r.sr >= 0 { up_client_finalize(idx, RC_ERROR); return; }   // the whole request is terminated
            c.err = true;
            hn_close_request(idx, 0);
            return;
        }
    }
    u.header_sent = true;
    r.action = ACT_SENDING;
    // the head goes into the connection's pending output; the body follows from the upstream buffer
    // (early hints not yet written, and responses of earlier pipelined requests, stay in front of it)
    if r.sr < 0 && c.held == 0 && (!u.eh_out || c.ob_pos == c.ob_len) { c.ob_pos = 0; c.ob_len = 0; }
    let ob0 = c.ob_len;   // where the head starts in the pending output
    u.ob_head = ob0;
    if ho_buf.len > 0 && r.sr < 0 && c.ob_len > 0 {
        up_ob_append(c, ho_buf[..]);
    } else if ho_buf.len > 0 && r.sr < 0 {
        hn_grow(c.ob_off, c.ob_cap, ho_buf.len + 64);
        hn_mem.items[c.ob_off..c.ob_off + ho_buf.len].move_from(ho_buf[..]);
        c.ob_len = ho_buf.len;
    }
    if u.upgrade { uc_free(u); up_tunnel_start(idx, ui); return; }
    // the body: what follows the head in the buffer
    u.b_raw = u.hdr_end;
    u.b_sent = u.hdr_end;
    u.b_dend = u.hdr_end;
    u.buffering = C.buffering && u.buffering;
    // an unbuffered response ends with its own last write (ngx_http_upstream_finalize_request after the data): on HTTP/2
    // END_STREAM is then an empty DATA frame of its own, not a flag on the last data frame
    if !u.buffering && r.sr < 0 && c.h2s >= 0 { h2_streams.items[c.h2s].fin_sep = true; }
    u.buf_max = if u.buffering { C.bufs_num * C.bufs_size + C.buffer_size } else { C.buffer_size };
    if u.buffering && C.max_temp > 0 { u.buf_max += C.max_temp; }
    if u.buf_max > 16777216 { u.buf_max = 16777216; }
    if u.buf_max < u.b_cap { u.buf_max = u.b_cap; }
    um_input_init(u);
    if !u.buffering { r.limit_rate_val = 0; r.limit_rate_set = true; u.cc.cacheable = false; }
    if r.header_only && (!u.buffering || (!u.cc.cacheable && um_conf(u).store == 0)) {
        uc_free(u);
        up_finalize(idx, ui, 0);
        return;
    }
    uc_response(idx, ui);
    if r.header_only {
        if !u.cc.cacheable { up_finalize(idx, ui, 0); return; }
        u.header_only_out = true;   // the client has its head; the body still goes to the cache (downstream_error)
    }
    // a single range of a streamed (cacheable or force_ranges) body: the range body filter cuts it
    if r.o_status == 206 && u.status_n == 200 && ho_rng.len == 1 && r.sr < 0 && hc_locs[r.loc].slice == 0 && !r.header_only {
        r.rb_start = ho_rng[0].start;
        r.rb_end = ho_rng[0].end;
        r.rb_pos = 0;
        r.bf_mask |= BF_RANGE;
    }
    u.limit_rate = hn_cv_size(r, C.limit_rate);
    u.p_start = ht_sec;
    u.rdelayed = false;
    u.phase = UP_PIPE;
    up_timer(u, ui, C.read_timeout);
    up_store_open(r, u);
    let sd0 = u.b_dend;
    let raw = u.cc.tfd >= 0;
    up_head_filter = true;
    let fok = up_filter(r, u);
    up_head_filter = false;
    // body bytes that came with the head: a framing error there ends the response before anything of it was
    // written (NGINX: the header waits in r->out for the first body buffer, and the connection closes with it)
    if !fok {
        if r.sr < 0 && c.h2s < 0 && c.h3s < 0 && ob0 <= c.ob_len { c.ob_len = ob0; if c.ob_pos > c.ob_len { c.ob_pos = c.ob_len; } }
        u.b_sent = u.b_dend;
        up_finalize(idx, ui, 502);
        return;
    }
    if u.sto_fd >= 0 { up_store_write(r, u, sd0); }
    if u.cc.tfd >= 0 { uc_write(r, u, sd0); }
    if raw && r.cs_tab >= 0 { cs_inplace(r.cs_tab, hn_mem.items[u.b_off + sd0..u.b_off + u.b_dend]); }
    // rready as the head read left it: a short read drained the socket, the next EPOLLIN edge says when more came
    up_pipe(idx, ui);
}

// The proxy input filters (ngx_http_proxy_copy_filter / chunked_filter) over raw bytes [b_raw, b_last): data ends
// at b_dend. Returns false when the upstream sent an invalid chunked body.
fn up_http_filter(r: Req&, u: UpCtx&) -> bool {
    if !u.chunked {
        var avail = u.b_last - u.b_raw;
        if u.length >= 0 && avail > u.length {
            up_log(r, 5, -1, "upstream sent more data than specified in \"Content-Length\" header", "reading upstream");
            avail = u.length;
            u.b_last = u.b_raw + avail;
        }
        // keep data contiguous: [b_sent, b_dend) is the pending data
        if u.b_raw != u.b_dend && avail > 0 {
            hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + avail].move_from(hn_mem.items[u.b_off + u.b_raw..u.b_off + u.b_raw + avail]);
        }
        if r.cs_tab >= 0 && u.cc.tfd < 0 { cs_inplace(r.cs_tab, hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + avail]); }
        u.b_dend += avail;
        u.b_raw += avail;
        u.st[u.cur].response_length += avail;
        if u.length >= 0 {
            u.length -= avail;
            if u.length == 0 { u.body_done = true; u.keepalive = !u.conn_close; }
        }
        u.b_last = u.b_raw;
        return true;
    }
    loop {
        if u.ck.st == 101 || u.ck.st == 102 { return up_trailers(r, u); }
        var pos = u.b_raw;
        var ds: i64 = 0;
        var dl: i64 = 0;
        let rc = ck_step(u.ck, hn_mem.items[u.b_off..u.b_off + u.b_last], pos, ds, dl);
        u.st[u.cur].response_length += pos - u.b_raw;
        u.b_raw = pos;
        if rc == CK_DATA {
            if ds != u.b_dend {
                hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + dl].move_from(hn_mem.items[u.b_off + ds..u.b_off + ds + dl]);
            }
            if r.cs_tab >= 0 && u.cc.tfd < 0 { cs_inplace(r.cs_tab, hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + dl]); }
            u.b_dend += dl;
            continue;
        }
        if rc == CK_DONE {
            u.body_done = true;
            u.length = 0;
            u.keepalive = !u.conn_close;
            if u.b_raw < u.b_last {
                up_log(r, 5, -1, "upstream sent data after final chunk", "reading upstream");
                u.keepalive = false;
            }
            u.b_raw = u.b_last;
            return true;
        }
        if rc == CK_TRAILERS { continue; }
        if rc == CK_INVALID {
            up_log(r, 4, -1, "upstream sent invalid chunked response", "reading upstream");
            return false;
        }
        break;
    }
    // drop consumed raw bytes that are not data: shift the unparsed tail down to b_dend
    if u.b_raw > u.b_dend {
        let rest = u.b_last - u.b_raw;
        if rest > 0 {
            hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + rest].move_from(hn_mem.items[u.b_off + u.b_raw..u.b_off + u.b_last]);
        }
        u.b_raw = u.b_dend;
        u.b_last = u.b_dend + rest;
    }
    return true;
}

// The trailer lines of a chunked response after its last chunk, with proxy_pass_trailers
// (ngx_http_proxy_process_trailer): the raw bytes [b_raw, b_last) are taken into the trailer buffer of at most
// proxy_buffer_size bytes and parsed as header lines. false: invalid or too big trailers (logged).
var up_trl_lines: u8[>..<] = [];
fn up_trailers(r: Req&, u: UpCtx&) -> bool {
    let cap = um_conf(u).buffer_size;
    if u.tr_cap < cap { hn_grow(u.tr_off, u.tr_cap, cap); }
    let avail = u.b_last - u.b_raw;
    var len = cap - u.tr_len;
    if len > avail { len = avail; }
    let start = u.tr_len;
    if len > 0 {
        hn_mem.items[u.tr_off + start..u.tr_off + start + len].move_from(hn_mem.items[u.b_off + u.b_raw..u.b_off + u.b_raw + len]);
    }
    u.tr_len += len;
    let b = hn_mem.items[u.tr_off..u.tr_off + u.tr_len];
    var t .= up_tmp;
    t.pos = 0;
    t.state = 0;
    t.invalid_header = false;
    up_trl_lines.clear();
    loop {
        let hr = hp_header_line(t, b, true);
        if hr == P_OK { format(up_trl_lines, b[t.hname_start..t.hname_end], ": ", b[t.hval_start..t.hval_end], "\r\n"); continue; }
        if hr == P_DONE { break; }
        if hr == P_AGAIN {
            u.st[u.cur].response_length += len;
            u.b_raw = u.b_dend;
            u.b_last = u.b_dend;
            if u.tr_len == cap { up_log(r, 4, -1, "upstream sent too big trailers", "reading upstream"); return false; }
            u.ck.st = 102;   // later bytes: ctx->trailers exists
            return true;
        }
        let he = if t.hval_end < b.len { t.hval_end } else { b.len - 1 };
        let hs0 = if t.hname_start <= he { t.hname_start } else { he };
        var x: u8[>..] = [];
        format_int(x, b[he], 16, 2, '0');
        up_log(r, 4, -1, str("upstream sent invalid trailer: \"", b[hs0..he], "\\x", x, "...\""), "reading upstream");
        return false;
    }
    let used = t.pos - start;
    u.st[u.cur].response_length += used;
    up_trl_lines.append("\r\n");
    u.trl_all = rq_add_copy(r, up_trl_lines);
    u.body_done = true;
    u.length = 0;
    u.keepalive = !u.conn_close;
    if used < avail {
        // trailers complete in the read that ended the last chunk: NGINX reports it as data after the final chunk
        up_log(r, 5, -1, if u.ck.st == 102 { "upstream sent data after trailers" } else { "upstream sent data after final chunk" }, "reading upstream");
        u.keepalive = false;
    }
    u.b_raw = u.b_dend;
    u.b_last = u.b_dend;
    px_keep_trailers(r, u, up_trl_lines);
    return true;
}

// Moves pending bytes to the start of the buffer when the free tail is exhausted.
fn up_compact(u: UpCtx&) {
    if u.b_sent == 0 { return; }
    let n = u.b_last - u.b_sent;
    if n > 0 { hn_mem.items[u.b_off..u.b_off + n].move_from(hn_mem.items[u.b_off + u.b_sent..u.b_off + u.b_last]); }
    u.b_dend -= u.b_sent;
    u.b_raw -= u.b_sent;
    u.b_last -= u.b_sent;
    if u.framed { u.frame_end -= u.b_sent; }
    u.b_sent = 0;
}

// The response body pump: read the upstream while there is room, write to the client while it accepts.
fn up_pipe(idx: i64, ui: i64) {
    loop {
        var c .= hn_conns.items[idx];
        var r .= cq(c);
        var u .= up_pool.items[ui];
        if u.phase != UP_PIPE { return; }
        if (c.rready || c.err || c.eof) && !u.body_done {
            up_check_broken(idx, ui);
            if hn_conns.items[idx].up != ui || up_pool.items[ui].phase != UP_PIPE { return; }
        }
        let L .= hc_locs[u.loc];
        // write what is pending
        let wr = up_flush(idx, ui);
        if wr < 0 { return; }
        var u2 .= up_pool.items[ui];
        // all pending output written and the body complete: done
        if u2.body_done && u2.b_sent == u2.b_dend && c.ob_pos == c.ob_len {
            up_finalize(idx, ui, 0);
            return;
        }
        if u2.body_done {
            // the upstream is complete: release it, the rest is handed to the client writer
            up_finalize(idx, ui, 0);
            return;
        }
        if u2.eof {
            if u2.length == -1 && !u2.chunked && !u2.err { u2.body_done = true; continue; }
            if !u2.err { up_log(r, 4, -1, "upstream prematurely closed connection", "reading upstream"); }
            up_finalize(idx, ui, 502);
            return;
        }
        if u2.rdelayed { return; }
        if !u2.rready { return; }
        if u2.b_last == u2.b_cap { up_compact(u2); }
        if u2.b_last == u2.b_cap {
            if u2.b_cap < u2.buf_max && (u2.buffering || wr == 1) {
                var nc = u2.b_cap * 2;
                if nc > u2.buf_max { nc = u2.buf_max; }
                hn_grow(u2.b_off, u2.b_cap, nc);
            } else {
                return;   // full: wait for the client
            }
        }
        // proxy_limit_rate (ngx_event_pipe_read_upstream): pace the reads of a buffered response
        var rend = u2.b_cap;
        if u2.limit_rate > 0 && u2.buffering {
            let dt = ht_sec - u2.p_start + 1;
            let allowed = if dt <= 0 { 0 } else if dt > HN_UNLIMITED / u2.limit_rate { HN_UNLIMITED } else { u2.limit_rate * dt };
            let lim = if allowed == HN_UNLIMITED { HN_UNLIMITED } else { allowed - u2.st[u2.cur].response_length };
            if lim <= 0 {
                u2.rdelayed = true;
                let neg = -lim;
                var d: i64 = 1;
                if neg == 0 {
                    d = 1000 / u2.limit_rate;
                    if d < 1 { d = 1; }
                } else if neg > HN_UNLIMITED / 1000 {
                    d = 60000;
                } else {
                    d = neg * 1000 / u2.limit_rate + 1;
                }
                if d > 60000 { d = 60000; }
                up_timer(u2, ui, d);
                return;
            }
            if rend - u2.b_last > lim { rend = u2.b_last + lim; }
        }
        let n = up_read(u2, hn_mem.items[u2.b_off + u2.b_last..u2.b_off + rend]);
        if n < 0 && -n == E_AGAIN {
            u2.rready = false;
            up_timer(u2, ui, um_conf(u).read_timeout);
            return;
        }
        if n == 0 { u2.eof = true; u2.rready = false; continue; }
        if n < 0 {
            up_log(r, 4, -n, "recv() failed", "reading upstream");
            u2.err = true;
            up_finalize(idx, ui, 502);
            return;
        }
        if n < rend - u2.b_last && rend == u2.b_cap && !u2.pending_eof { u2.rready = false; }
        u2.st[u2.cur].bytes_received += n;
        u2.b_last += n;
        let sd0 = u2.b_dend;
        let raw = u2.cc.tfd >= 0;
        if !up_filter(r, u2) {
            u2.ferr = true;
            // unbuffered (ngx_http_upstream_process_non_buffered_request): the failing read's data is not sent
            if !u2.buffering { u2.b_dend = sd0; }
            up_finalize(idx, ui, 502);
            return;
        }
        if u2.sto_fd >= 0 { up_store_write(r, u2, sd0); }
        if u2.cc.tfd >= 0 { uc_write(r, u2, sd0); }
        if raw && r.cs_tab >= 0 { cs_inplace(r.cs_tab, hn_mem.items[u2.b_off + sd0..u2.b_off + u2.b_dend]); }
        up_timer(u2, ui, um_conf(u).read_timeout);
    }
}

// Writes pending output: the connection's small pending bytes (head, chunk framing) then the data span of
// the upstream buffer. 1 everything written, 0 would block (client timer armed), -1 the request ended.
fn up_flush(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    if r.sr >= 0 { return sr_up_flush(idx, ui); }
    var u .= up_pool.items[ui];
    u.c_wblk = false;
    let L .= hc_locs[r.loc];
    if u.header_only_out { u.b_sent = u.b_dend; }   // the body only goes to the cache
    if c.delayed { return 0; }
    var budget = hn_rate_limit(c, r);
    let sent0 = c.sent;
    loop {
        if r.bf_mask != 0 && !u.header_only_out && (c.ob_pos == c.ob_len || (u.buffering && !u.pp_blk && c.ob_len - c.ob_pos - c.held < L.postpone_output)) && u.b_dend > u.b_sent && !sr_hold(c) {
            // the body filters take new data once the pending output is out (the buffer stays full meanwhile)
            var d: u8[>..] = [];
            d.append(hn_mem.items[u.b_off + u.b_sent..u.b_off + u.b_dend]);
            u.b_sent = u.b_dend;
            bf_tmp.clear();
            bf_flushing = !u.buffering;
            bf_body(r, d, false, bf_tmp);
            bf_flushing = false;
            if r.bf_error { c.err = true; up_client_error(idx, ui); return -1; }
            up_bf_out(c, r);
        }
        if r.chunked_out && u.framed && u.b_sent == u.frame_end {
            u.framed = false;
            if u.crlf_owed { up_ob_append(c, "\r\n"); u.crlf_owed = false; }
        }
        // postpone_output (ngx_http_write_filter), per response: buffered output under the limit waits for more, a flush or
        // the end; not after a write of this response stopped short (ngx_http_writer then sends r->out), and not for a chunked
        // or HTTP/2 upstream body (their buffers reach the write filter as recycled/flushing ones, as ref-min shows: the first
        // chunk or DATA frame goes at once). Checked before framing chunked output so a held response leaves c.ob with the head only.
        // (a slice's main request holds its first part even when its upstream is done, while nothing went out)
        let pdend = if r.bf_mask != 0 { u.b_sent } else if r.chunked_out && u.framed { u.frame_end } else { u.b_dend };
        if (c.ob_len - c.ob_pos) + (if u.header_only_out { 0 } else { pdend - u.b_sent }) == 0 { break; }
        if u.buffering && !u.pp_blk && u.b_last - u.b_sent < u.buf_max && ((!u.chunked && !u.p2.on && !u.body_done && !u.eof) || ((r.bf_mask & BF_SLICE) != 0 && c.sent == 0)) && (c.ob_len - c.ob_pos - c.held) + (if u.header_only_out { 0 } else { pdend - u.b_sent }) < L.postpone_output { return 1; }
        // frame new data for chunked output
        if r.chunked_out && r.bf_mask == 0 && u.b_dend > u.b_sent && !u.framed && !u.header_only_out {
            var fr: u8[..32] = [];
            if u.crlf_owed { fr.append("\r\n"); }
            format_int(fr, u.b_dend - u.b_sent, 16);
            fr.append("\r\n");
            up_ob_append(c, fr);
            u.crlf_owed = true;
            u.framed = true;
            u.frame_end = u.b_dend;
        }
        let dend = if r.bf_mask != 0 { u.b_sent } else if r.chunked_out { if u.framed { u.frame_end } else { u.b_sent } } else { u.b_dend };
        var aend = c.ob_len;
        var dlim = dend;
        if budget != HN_UNLIMITED {
            if budget <= 0 {
                if c.sent > sent0 { hn_rate_after(c, idx, sent0); } else { hn_rate_wait(c, idx, budget); }
                return 0;
            }
            if aend - c.ob_pos > budget { aend = c.ob_pos + budget; dlim = u.b_sent; }
            else if dlim - u.b_sent > budget - (aend - c.ob_pos) { dlim = u.b_sent + budget - (aend - c.ob_pos); }
        }
        let a = hn_mem.items[c.ob_off + c.ob_pos..c.ob_off + aend];
        let d = if u.header_only_out { hn_mem.items[0..0] } else { hn_mem.items[u.b_off + u.b_sent..u.b_off + dlim] };
        if a.len + d.len == 0 { break; }
        let send_crlf = r.chunked_out && r.bf_mask == 0 && c.h2s < 0 && c.h3s < 0 && u.framed && u.crlf_owed
            && dlim == u.frame_end && (budget == HN_UNLIMITED || a.len + d.len + 2 <= budget);
        let want = a.len + d.len + (if send_crlf { 2 } else { 0 });
        if budget != HN_UNLIMITED { budget -= want; }
        let n = if send_crlf { hn_wr3(c, a, d, "\r\n") } else { hn_wr2(c, a, d) };
        if n < 0 {
            if -n == E_AGAIN {
                u.pp_blk = true;
                u.c_wblk = true;
                hn_timer(c, idx, L.send_timeout);
                return 0;
            }
            c.err = true;
            hl_req_error(r, 7, -n, "writev() failed");
            up_client_error(idx, ui);
            return -1;
        }
        pf_sent(c, n);
        var k = n;
        if k >= a.len { c.ob_pos += a.len; k -= a.len; } else { c.ob_pos += k; k = 0; }
        if k >= d.len { u.b_sent += d.len; k -= d.len; } else { u.b_sent += k; k = 0; }
        if send_crlf && u.b_sent == u.frame_end {
            u.framed = false;
            u.crlf_owed = false;
            if k == 1 { up_ob_append(c, "\n"); }
            else if k == 0 { up_ob_append(c, "\r\n"); }
        }
        if u.ob_head >= 0 && c.ob_pos > u.ob_head { u.ob_head = -1; }
        if n < want { u.pp_blk = true; u.c_wblk = true; }
        if n < want && budget != HN_UNLIMITED { budget = 0; }
    }
    u.c_wblk = false;
    c.ob_pos = 0;
    c.ob_len = 0;
    u.ob_head = -1;
    if r.chunked_out && u.framed && u.b_sent == u.frame_end { u.framed = false; }
    if u.b_sent == u.b_dend && u.b_raw == u.b_last {
        u.b_sent = 0; u.b_dend = 0; u.b_raw = 0; u.b_last = 0;
    }
    hn_untimer(c);
    if c.sx >= 0 { sr_drained(idx); }
    return 1;
}

// Filtered output (bf_tmp) to the pending bytes, as one chunk for chunked output.
fn up_bf_out(c: Conn&, r: Req&) {
    if bf_tmp.len == 0 { return; }
    if r.chunked_out {
        var fr: u8[..32] = [];
        format_int(fr, bf_tmp.len, 16);
        fr.append("\r\n");
        up_ob_append(c, fr);
    }
    up_ob_append(c, bf_tmp);
    if r.chunked_out { up_ob_append(c, "\r\n"); }
}

fn up_ob_append(c: Conn&, t: const u8[:]) {
    if c.ob_pos == c.ob_len { c.ob_pos = 0; c.ob_len = 0; }
    hn_grow(c.ob_off, c.ob_cap, c.ob_len + t.len);
    hn_mem.items[c.ob_off + c.ob_len..c.ob_off + c.ob_len + t.len].move_from(t);
    c.ob_len += t.len;
}

// The client connection failed while sending: end the upstream and the request.
fn up_client_error(idx: i64, ui: i64) {
    var u .= up_pool.items[ui];
    up_untimer(u);
    if u.cur >= 0 && u.st[u.cur].response_time == -1 { u.st[u.cur].response_time = ht_mono - u.t_start; u.st[u.cur].bytes_sent = u.c_sent; }
    if u.has_peer && u.ub >= 0 { us_free_learn(u); }
    u.has_peer = false;
    if u.fd >= 0 { up_fd_close(u); }
    up_ext_report(cq(hn_conns.items[idx]), u, u.sel.peer, 0);
    u.phase = UP_DONE;
    hn_close_request(idx, 0);
}

// The upstream part is over (finalized with success or after the head): hand the remaining body bytes and the
// last chunk to the client writer.
fn up_out_finish(idx: i64, ui: i64, ok: bool) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    if r.sr >= 0 { sr_up_finish(idx, ui, ok); return; }
    var u .= up_pool.items[ui];
    // a buffered response that failed:
    // - on a framing error (u.ferr), ngx_event_pipe aborts and finalizes without a flush, so unsent body and any
    //   still-waiting header in c.ob are lost (an HTTP/2 stream already sent HEADERS, then RST_STREAM follows);
    // - on an upstream read timeout (u.timedout), ngx_http_upstream_process_upstream skips ngx_event_pipe and
    //   finalizes with NGX_HTTP_FLUSH: unsent body held in the pipe is lost, while the waiting header in c.ob flushes;
    // - on a read error or premature close, the pipe passes its chains to the output first, so what was read goes out.
    if !ok && u.buffering && (u.ferr || u.timedout) {
        if u.ferr && r.sr < 0 && c.h2s < 0 && c.h3s < 0 && u.ob_head >= 0 && c.ob_pos <= u.ob_head && u.ob_head <= c.ob_len {
            c.ob_len = u.ob_head;
            u.b_sent = u.b_dend;
            u.framed = false;
            u.crlf_owed = false;
        } else if r.chunked_out && u.framed {
            // a chunk header is already committed in c.ob or on the wire: drop only unframed bytes after it
            u.b_dend = u.frame_end;
        } else {
            u.b_sent = u.b_dend;
            u.framed = false;
        }
    }
    // pending data that the client has not taken yet
    if c.ob_pos == c.ob_len { c.ob_pos = 0; c.ob_len = 0; }
    if !r.header_only && r.bf_mask != 0 && (ok || u.b_dend > u.b_sent || (r.chunked_out && u.framed)) {
        if r.chunked_out && u.framed {
            up_ob_append(c, hn_mem.items[u.b_off + u.b_sent..u.b_off + u.frame_end]);
            u.b_sent = u.frame_end;
            u.framed = false;
        }
        var d: u8[>..] = [];
        d.append(hn_mem.items[u.b_off + u.b_sent..u.b_off + u.b_dend]);
        u.b_sent = u.b_dend;
        bf_tmp.clear();
        bf_body(r, d, ok, bf_tmp);
        if r.bf_error { c.err = true; hn_close_request(idx, 0); return; }
        up_bf_out(c, r);
    }
    if !r.header_only {
        if r.chunked_out && u.framed {
            up_ob_append(c, hn_mem.items[u.b_off + u.b_sent..u.b_off + u.frame_end]);
            u.b_sent = u.frame_end;
            u.framed = false;
        }
        if u.b_dend > u.b_sent {
            if r.chunked_out {
                var fr: u8[..32] = [];
                if u.crlf_owed { fr.append("\r\n"); }
                format_int(fr, u.b_dend - u.b_sent, 16);
                fr.append("\r\n");
                up_ob_append(c, fr);
                u.crlf_owed = true;
            }
            up_ob_append(c, hn_mem.items[u.b_off + u.b_sent..u.b_off + u.b_dend]);
            u.b_sent = u.b_dend;
        }
        if ok && r.chunked_out && !sr_main_open(c) {
            up_scratch.clear();
            if u.crlf_owed { up_scratch.append("\r\n"); }
            ho_last_chunk(r, up_scratch);
            up_ob_append(c, up_scratch[..]);
            u.crlf_owed = false;
        } else if !ok && r.chunked_out && u.crlf_owed {
            // the chunked filter sends a chunk with its CRLF: the last one before the error is complete
            up_ob_append(c, "\r\n");
            u.crlf_owed = false;
        }
    }
    if ok { r.request_complete = true; }
    c.st = CS_WRITE;
    hn_continue_write(idx);
}

// ---- client events while the upstream works ----
// ngx_http_upstream_check_broken_connection
fn up_check_broken(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    if cq(c).sr >= 0 || um_conf(u).ignore_client_abort || (!c.rready && !c.err && !c.eof) { return; }
    let n = hn_peek(c);
    if n > 0 { return; }   // data (a pipelined request): the socket stays readable for later
    if n < 0 && -n == E_AGAIN { if !cn_has_pending(c) { c.rready = false; } return; }
    c.rready = false;
    c.eof = true;
    u.client_closed = true;
    let err = if n < 0 { -n } else { 0 };
    let level = if err == 0 { 6 } else { 6 };
    up_log(cq(c), 6, if err == 0 { -1 } else { err }, "client prematurely closed connection", "");
    if u.phase == UP_PIPE || u.phase == UP_TUNNEL { c.err = true; }
    c.err = true;
    up_finalize(idx, ui, 499);
}

// ---- the request body (ngx_http_read_client_request_body, kept in memory) ----
fn up_body_start(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    if r.sr >= 0 { return sr_up_body(idx, ui); }
    let L .= hc_locs[u.loc];
    if r.discard_body || r.body_aborted {
        u.cb_done = true;
        u.has_body = false;
        return 0;
    }
    if !r.expect_tested && r.h_expect.off >= 0 && r.http_version >= 1001 {
        r.expect_tested = true;
        let e = rq_hv(r, r.h_expect);
        if e.len == 12 && hp_ieq(e, "100-continue") {
            let n = cn_write(c, "HTTP/1.1 100 Continue\r\n\r\n");
            if n != 25 { c.err = true; return 500; }
        }
    }
    // an HTTP/2 or HTTP/3 body declared empty still ends with END_STREAM / FIN
    if c.h2s >= 0 && r.content_length_n == 0 && (!h2_streams.items[c.h2s].in_closed || h2_streams.items[c.h2s].has_preread) { return h2_body_start(idx, ui); }
    if c.h3s >= 0 && r.content_length_n == 0 && (!h3_streams.items[c.h3s].in_closed || h3_streams.items[c.h3s].has_preread) { return h3_body_start(idx, ui); }
    if r.content_length_n <= 0 && !r.chunked {
        u.cb_done = true;
        u.has_body = r.content_length_n == 0;
        return 0;
    }
    // ngx_http_core_find_config_handler checks a declared length; a chunked body is checked as it comes
    if !r.chunked && L.client_max_body_size > 0 && r.content_length_n > L.client_max_body_size {
        if hl_chain_wants(L.errlog, 4) {
            hl_req_error(r, 4, -1, str("client intended to send too large body: ", r.content_length_n, " bytes"));
        }
        r.lingering_close = true;
        return 413;
    }
    if c.h2s >= 0 { return h2_body_start(idx, ui); }
    if c.h3s >= 0 { return h3_body_start(idx, ui); }
    u.has_body = true;
    u.cb_len = 0;
    u.cb_total = 0;
    u.cb_flen = 0;
    u.cb_spill = false;
    // the body buffer (client_body_buffer_size, no larger than the declared length): what does not fit goes to
    // the temporary file, so memory does not grow with the body. Pre-allocation is capped at UP_BODY_INIT_CAP
    // and chunked bodies allocate lazily on demand so a large client_body_buffer_size does not reserve
    // megabytes before body bytes actually arrive.
    let bsz = up_body_bufsize(u);
    if !r.chunked {
        u.cb_left = r.content_length_n;
        c.cl_left = u.cb_left;
        let init = up_body_init_cap(r.content_length_n, bsz);
        if init > 0 { hn_grow(u.cb_off, u.cb_cap, init); }
        // preread bytes in the input buffer
        let have = c.ib_len - c.in_pos;
        let take = if have < u.cb_left { have } else { u.cb_left };
        if take > 0 {
            let st = up_body_store(r, u, c.ib_off + c.in_pos, take);
            c.in_pos += take;
            u.cb_left -= take;
            c.cl_left = u.cb_left;
            if st != 0 { return st; }
        }
        if u.cb_left == 0 { return up_body_complete(idx, ui); }
        return 0;
    }
    u.cb_ck = Ck { limit_tiny: true };
    return up_body_chunked(idx, ui);
}

let UP_BODY_INIT_CAP: i64 = 16384;

fn up_body_init_cap(clen: i64, bsz: i64) -> i64 {
    var n = if clen < bsz { clen } else { bsz };
    if n > UP_BODY_INIT_CAP { n = UP_BODY_INIT_CAP; }
    return n;
}

// An unbuffered body waits for the upstream to take the buffer before more is read.
fn up_body_full(u: UpCtx&) -> bool { return u.cb_len >= up_body_bufsize(u); }

fn up_body_bufsize(u: UpCtx&) -> i64 {
    let L .= hc_locs[u.loc];
    let B = if L.px_body >= 0 { up_bodylocs[L.px_body] } else { BodyLoc {} };
    return if B.buffer_size > 0 { B.buffer_size } else { 16384 };
}

// Appends body bytes at hn_mem[src..src+len] to the buffer; a full buffer goes to the temporary file first
// (unbuffered bodies never spill). 0, or 500 when the file cannot be written.
fn up_body_store(r: Req&, u: UpCtx&, src: i64, len: i64) -> i64 {
    if u.nobuf {
        if len > 0 {
            hn_grow(u.cb_off, u.cb_cap, u.cb_len + len);
            hn_mem.items[u.cb_off + u.cb_len..u.cb_off + u.cb_len + len].move_from(hn_mem.items[src..src + len]);
            u.cb_len += len;
            u.cb_total += len;
        }
        return 0;
    }
    let bsz = up_body_bufsize(u);
    var s = src;
    var left = len;
    while left > 0 {
        if u.cb_len >= bsz {
            if !up_body_spill(r, u) { return 500; }
        }
        var k = bsz - u.cb_len;
        if k > left { k = left; }
        if u.cb_len + k > u.cb_cap { hn_grow(u.cb_off, u.cb_cap, u.cb_len + k); }
        hn_mem.items[u.cb_off + u.cb_len..u.cb_off + u.cb_len + k].move_from(hn_mem.items[s..s + k]);
        u.cb_len += k;
        u.cb_total += k;
        s += k;
        left -= k;
    }
    return 0;
}

// Decodes buffered chunked body bytes from the input buffer; 0 ok (maybe more needed), or a status.
fn up_body_chunked(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[u.loc];
    let bsz = up_body_bufsize(u);
    loop {
        // an unbuffered body waits for the upstream to take what is buffered; the decoded input leaves the
        // input buffer so that the next read has room
        if u.nobuf && u.cb_len >= bsz { up_ib_compact(c, r); return 0; }
        var pos = c.in_pos;
        var ds: i64 = 0;
        var dl: i64 = 0;
        let rc = ck_step(u.cb_ck, hn_mem.items[c.ib_off..c.ib_off + c.ib_len], pos, ds, dl);
        c.in_pos = pos;
        if rc == CK_DATA {
            if L.client_max_body_size > 0 && u.cb_total + dl > L.client_max_body_size {
                if hl_chain_wants(L.errlog, 4) {
                    hl_req_error(r, 4, -1, str("client intended to send too large chunked body: ", u.cb_total + dl, "+ bytes"));
                }
                r.lingering_close = true;
                return 413;
            }
            if !u.nobuf && u.cb_len + dl <= u.cb_cap && u.cb_len + dl <= bsz {
                hn_mem.items[u.cb_off + u.cb_len..u.cb_off + u.cb_len + dl].move_from(hn_mem.items[c.ib_off + ds..c.ib_off + ds + dl]);
                u.cb_len += dl;
                u.cb_total += dl;
                continue;
            }
            let st = up_body_store(r, u, c.ib_off + ds, dl);
            if st != 0 { return st; }
            continue;
        }
        if rc == CK_DONE {
            r.ck_state = 100;
            return up_body_complete(idx, ui);
        }
        if rc == CK_INVALID {
            hl_req_error(r, 4, -1, "client sent invalid chunked body");
            return 400;
        }
        // all buffered bytes consumed: make room in the input buffer for more
        up_ib_compact(c, r);
        return 0;
    }
    return 0;
}

// Drops decoded body bytes from the input buffer, keeping the request head and what is not decoded yet.
fn up_ib_compact(c: Conn&, r: Req&) {
    let hend = r.pos;
    let keep = c.ib_len - c.in_pos;
    if c.in_pos > hend && keep >= 0 {
        if keep > 0 { hn_mem.items[c.ib_off + hend..c.ib_off + hend + keep].move_from(hn_mem.items[c.ib_off + c.in_pos..c.ib_off + c.ib_len]); }
        c.ib_len = hend + keep;
        c.in_pos = hend;
    }
}

// 0, or 500 when the body file cannot be written.
fn up_body_complete(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    u.cb_done = true;
    c.cl_left = 0;
    r.lingering_close = false;
    if r.chunked {
        // ngx_http_request_body_chunked_filter: the body length is known now
        r.content_length_n = u.cb_total;
    }
    let L .= hc_locs[u.loc];
    let B = if L.px_body >= 0 { up_bodylocs[L.px_body] } else { BodyLoc {} };
    u.cb_keep = B.in_file_only == 1;
    if u.cb_spill {
        // the rest of the buffer joins the file: the body is the file
        if u.cb_len > 0 && !up_body_spill(r, u) { return 500; }
        u.cb_in_file = true;
        return 0;
    }
    // unbuffered (request_body_no_buffering): ngx_http_request_body_save_filter does not write the file
    u.cb_in_file = B.in_file_only > 0 && !u.nobuf;
    if u.cb_in_file && !up_body_file(r, u) { return 500; }
    return 0;
}

fn up_resolve_temp(out: u8[>..]&, p: const u8[:]) {
    if p.len > 0 && p[0] == '/' { out.append(p); } else { format(out, hc_prefix, p); }
}

// Opens the temporary body file (client_body_temp_path): its descriptor stays open for sending.
var up_temp_seq: i64 = 0;
fn up_body_open(r: Req&, u: UpCtx&) -> bool {
    if u.cb_fd >= 0 { return true; }
    let L .= hc_locs[u.loc];
    let B = if L.px_body >= 0 { up_bodylocs[L.px_body] } else { BodyLoc {} };
    var dir: u8[>..] = [];
    if B.temp_path.len > 0 { dir.append(hs(B.temp_path)); } else { up_resolve_temp(dir, NGX_CLIENT_BODY_TEMP_PATH); }
    if dir.len + 12 > 256 {
        hl_req_error(r, 3, -1, str("client_body_temp_path too long: \"", dir, "\""));
        return false;
    }
    uio_mkdir(dir, 448);
    loop {
        up_temp_seq++;
        var p: u8[..256] = [];
        p.append(dir);
        p.push('/');
        format_int(p, (proc_getpid() * 1000000 + up_temp_seq) % 10000000000, 10, 10, '0');
        let fd = uio_open_temp(p, 384);
        if fd < 0 {
            if -fd == 17 { continue; }
            hl_req_error(r, 3, -fd, str("open() \"", p, "\" failed"));
            return false;
        }
        u.cb_fd = fd;
        u.cb_file = p;
        return true;
    }
    return false;
}

// The buffer goes to the end of the body file (ngx_http_write_request_body); a failed or short write is 500.
fn up_body_spill(r: Req&, u: UpCtx&) -> bool {
    if !up_body_open(r, u) { return false; }
    var off: i64 = 0;
    while off < u.cb_len {
        let n = uio_pwrite(u.cb_fd, hn_mem.items[u.cb_off + off..u.cb_off + u.cb_len], u.cb_flen + off);
        if n <= 0 {
            if n < 0 { hl_req_error(r, 3, -n, str("pwrite() \"", u.cb_file, "\" failed")); }
            else { hl_req_error(r, 3, -1, str("pwrite() \"", u.cb_file, "\" has written only ", off, " of ", u.cb_len)); }
            return false;
        }
        off += n;
    }
    u.cb_flen += u.cb_len;
    u.cb_len = 0;
    u.cb_spill = true;
    return true;
}

// client_body_in_file_only for a body that is in memory: a copy goes to the file, the buffer stays for sending.
fn up_body_file(r: Req&, u: UpCtx&) -> bool {
    if u.cb_fd >= 0 { return true; }
    if !up_body_open(r, u) { return false; }
    var off: i64 = 0;
    while off < u.cb_len {
        let n = uio_pwrite(u.cb_fd, hn_mem.items[u.cb_off + off..u.cb_off + u.cb_len], off);
        if n <= 0 {
            if n < 0 { hl_req_error(r, 3, -n, str("pwrite() \"", u.cb_file, "\" failed")); }
            else { hl_req_error(r, 3, -1, str("pwrite() \"", u.cb_file, "\" has written only ", off, " of ", u.cb_len)); }
            return false;
        }
        off += n;
    }
    return true;
}

// Reads what the client has sent of the body: 1 complete, 0 wait (client timer armed), -1 yielded, or a status.
// Caps cumulative reads per tick (16) so a fast streaming uploader cannot monopolize the worker event loop.
fn up_body_read(idx: i64, ui: i64) -> i64 {
    var reads: i64 = 0;
    return up_body_read_n(idx, ui, reads);
}
fn up_body_read_n(idx: i64, ui: i64, reads: i64&) -> i64 {
    {
        var c0 .= hn_conns.items[idx];
        if c0.h2s < 0 && c0.h3s < 0 && c0.ep_lt && !c0.rready && cn_has_pending(c0) { c0.rready = true; }
    }
    loop {
        var c .= hn_conns.items[idx];
        if c.h2s >= 0 { return h2_body_read(idx, ui); }
        if c.h3s >= 0 { return h3_body_read(idx, ui); }
        var r .= cq(c);
        var u .= up_pool.items[ui];
        let L .= hc_locs[u.loc];
        if u.cb_done { hn_untimer(c); return 1; }
        if r.chunked && c.in_pos < c.ib_len && !(u.nobuf && up_body_full(u)) {
            // body bytes already in the input buffer (read while the buffer was full) come first
            let p0 = c.in_pos;
            let l0 = u.cb_total;
            let st = up_body_chunked(idx, ui);
            if st != 0 { return st; }
            var c3 .= hn_conns.items[idx];
            if c3.in_pos != p0 || u.cb_total != l0 || u.cb_done { continue; }
        }
        if !c.rready {
            hn_timer(c, idx, L.client_body_timeout);
            return 0;
        }
        if reads >= 16 {
            if !c.ep_lt || cn_has_pending(c) || (r.chunked && c.in_pos < c.ib_len) { hn_yield_push(idx, c.gen); }
            hn_timer(c, idx, L.client_body_timeout);
            return -1;
        }
        reads++;
        if !r.chunked {
            let bsz = up_body_bufsize(u);
            if u.cb_len >= bsz {
                // unbuffered: the upstream takes the buffer first; buffered: it goes to the file
                if u.nobuf { return 0; }
                if !up_body_spill(r, u) { return 500; }
            }
            if u.cb_len == u.cb_cap {
                var add = if u.cb_cap == 0 { 4096 } else { u.cb_cap };
                if add > u.cb_left { add = u.cb_left; }
                if add > bsz - u.cb_len { add = bsz - u.cb_len; }
                if add < 1 { add = 1; }
                hn_grow(u.cb_off, u.cb_cap, u.cb_len + add);
            }
            var room = bsz - u.cb_len;
            if room > u.cb_cap - u.cb_len { room = u.cb_cap - u.cb_len; }
            if room > u.cb_left { room = u.cb_left; }
            let n = cn_read(c, hn_mem.items[u.cb_off + u.cb_len..u.cb_off + u.cb_len + room]);
            if n < 0 && -n == E_AGAIN { c.rready = false; continue; }
            if n == 0 {
                c.eof = true;
                hl_req_error(r, 6, -1, "client prematurely closed connection");
                return 400;
            }
            if n < 0 {
                c.err = true;
                hl_req_error(r, 6, -n, "recv() failed");
                return 400;
            }
            if n < room && !cn_has_pending(c) { c.rready = false; }
            u.cb_len += n;
            u.cb_total += n;
            u.cb_left -= n;
            c.cl_left = u.cb_left;
            if u.cb_left == 0 { let rc = up_body_complete(idx, ui); if rc != 0 { return rc; } }
            continue;
        }
        if u.nobuf && u.cb_len >= up_body_bufsize(u) { return 0; }
        let rd = hn_read_more(idx);
        var c2 .= hn_conns.items[idx];
        if rd == 0 {
            if c2.rready {
                // no room in the input buffer (the socket still has data): decoded bytes leave it first
                var r2 .= cq(c2);
                let l0 = c2.ib_len;
                up_ib_compact(c2, r2);
                if c2.ib_len != l0 { continue; }
                c2.rready = false;
            }
            continue;
        }
        if rd < 0 {
            hl_req_error(cq(c2), 6, if rd == -2 { hn_last_err } else { -1 }, if rd == -1 { "client prematurely closed connection" } else { "recv() failed" });
            return 400;
        }
        let st = up_body_chunked(idx, ui);
        if st != 0 { return st; }
    }
    return 0;
}

fn up_body_continue(idx: i64, ui: i64) {
    let rc = up_body_read(idx, ui);
    if rc == 1 { up_init_request(idx, ui); return; }
    if rc > 1 { up_client_finalize(idx, rc); }
}

// ---- keepalive connections (ngx_http_upstream_keepalive_module), per worker ----
struct KaConn { ub: i64 = -1, fam: i64 = 4, addr: u32 = 0, a6: u8[16] = [0; 16], port: i64 = 0, path: u8[..112] = [],
                fd: i32 = -1, gen: u32 = 0, ssl: u64 = 0,
                ssl_on: bool = false, ssl_tu: i64 = -1, ssl_name_h: u64 = 0, ssl_cert_h: u64 = 0,
                requests: i64 = 0, start: i64 = 0, used: i64 = 0, deadline: i64 = 0,
                // an HTTP/2 connection (proxy_http_version 2): the last stream id and the connection windows
                h2: bool = false, h2_id: i64 = 0, h2_send: i64 = 0, h2_init: i64 = 0, h2_recv: i64 = 0,
                prev: i64 = -1, next: i64 = -1 }
var up_ka: KaConn[>..<] = [];
var up_ka_clock: i64 = 0;
var up_ka_gen: u32 = 1;
// Cached connections per upstream block in most-recently-used order (ngx_http_upstream_keepalive's cache queue),
// and the free entries: put, take and the LRU choice do not scan the whole cache.
var pf_kah: i64[>..<] = [];   // per upstream block: first (most recent) entry, -1 none
var pf_kat: i64[>..<] = [];   // last (least recent)
var pf_kan: i64[>..<] = [];   // entries
var pf_kaf: i64[>..<] = [];   // free entries of up_ka
fn pf_ka_room(ub: i64) { while pf_kah.len <= ub { pf_kah.push(-1); pf_kat.push(-1); pf_kan.push(0); } }
fn pf_ka_link(i: i64) {
    var k .= up_ka[i];
    let ub = k.ub;
    pf_ka_room(ub);
    k.prev = -1;
    k.next = pf_kah[ub];
    if k.next >= 0 { up_ka[k.next].prev = i; } else { pf_kat[ub] = i; }
    pf_kah[ub] = i;
    pf_kan[ub]++;
}
fn pf_ka_unlink(i: i64) {
    var k .= up_ka[i];
    let ub = k.ub;
    if k.prev >= 0 { up_ka[k.prev].next = k.next; } else { pf_kah[ub] = k.next; }
    if k.next >= 0 { up_ka[k.next].prev = k.prev; } else { pf_kat[ub] = k.prev; }
    k.prev = -1; k.next = -1;
    pf_kan[ub]--;
    pf_kaf.push(i);
}

fn up_ka_take(r: Req&, ub: i64, fam: i64, addr: u32, a6: u8[16], port: i64, path: const u8[:], u: UpCtx&) -> i32 {
    var best = -1;
    let want_h2 = (u.module == UM_PROXY && hc_locs[u.loc].px.http_version == 2000) || u.module == UM_GRPC;
    var want_tu: i64 = -1;
    var want_nh: u64 = 0;
    var want_ch: u64 = 0;
    up_tls_key(r, u, want_tu, want_nh, want_ch);
    loop {
        best = -1;
        if ub >= pf_kah.len { return -1; }
        var i = pf_kah[ub];   // most recent first: the first match is the one with the highest use mark
        while i >= 0 {
            let k .= up_ka[i];
            let addr_ok = if fam == 6 { k.a6 == a6 } else if fam == 4 { k.addr == addr } else { k.path[..] == path };
            if k.fd >= 0 && k.fam == fam && addr_ok && k.port == port && k.h2 == want_h2
                && k.ssl_on == u.ssl_on
                && (!u.ssl_on || (k.ssl_tu == want_tu && k.ssl_name_h == want_nh && k.ssl_cert_h == want_ch)) {
                best = i; break;
            }
            i = k.next;
        }
        if best < 0 { return -1; }
        // an HTTP/2 connection with frames the last stream left (RST_STREAM after the response) is not reused:
        // NGINX's cached-connection read handler closes it
        if up_ka[best].h2 && hio_peek(up_ka[best].fd) != -E_AGAIN { up_ka_drop(best); continue; }
        break;
    }
    var k .= up_ka[best];
    let fd = k.fd;   // stays registered: up_connect re-points its token (EPOLL_CTL_MOD)
    u.ssl = k.ssl;
    u.ssl_name_h = k.ssl_name_h;
    u.ssl_cert_h = k.ssl_cert_h;
    k.ssl = 0;
    u.c_requests = k.requests;
    u.c_start = k.start;
    u.c_sent = 0;
    if k.h2 {
        u.p2 = Px2 {};
        u.p2.on = true;
        u.p2.id = k.h2_id + 2;
        u.p2.conn_send = k.h2_send;
        u.p2.init_window = k.h2_init;
        u.p2.send_window = k.h2_init;
        u.p2.conn_recv = k.h2_recv;
    }
    k.fd = -1;
    pf_ka_unlink(best);
    return fd;
}

fn up_ka_put(u: UpCtx&, pi: i64) -> bool {
    if u.ub < 0 || u.direct { return false; }
    let b .= up_blocks[u.ub];
    if b.ka == 0 || hn_exiting { return false; }
    if u.err || u.eof || u.timedout { return false; }
    if u.c_requests >= b.ka_requests { return false; }
    if ht_mono - u.c_start > b.ka_time { return false; }
    // the cache of this upstream holds at most b.ka connections: the least recently used one goes
    pf_ka_room(u.ub);
    if pf_kan[u.ub] >= b.ka && pf_kat[u.ub] >= 0 { up_ka_drop(pf_kat[u.ub]); }
    var free: i64 = -1;
    if pf_kaf.len > 0 { free = pf_kaf.pop(); } else { up_ka.push(KaConn {}); free = up_ka.len - 1; }
    var k .= up_ka[free];
    k = KaConn {};
    k.ub = u.ub;
    let p .= up_peers[pi];
    k.fam = u.sel.pfam;
    k.addr = u.sel.paddr;
    k.a6 = u.sel.pa6;
    k.port = u.sel.pport;
    if pi < up_peers.len { k.path.append(hs(p.unix)); }
    k.fd = u.fd;
    k.ssl = u.ssl;
    k.ssl_on = u.ssl_on;
    k.ssl_tu = if u.ssl_on { up_tu(u) } else { -1 };
    k.ssl_name_h = if u.ssl_on { u.ssl_name_h } else { 0 };
    k.ssl_cert_h = if u.ssl_on { u.ssl_cert_h } else { 0 };
    u.ssl = 0;
    k.requests = u.c_requests;
    k.start = u.c_start;
    if u.p2.on { k.h2 = true; k.h2_id = u.p2.id; k.h2_send = u.p2.conn_send; k.h2_init = u.p2.init_window; k.h2_recv = u.p2.conn_recv; }
    up_ka_clock++;
    k.used = up_ka_clock;
    up_ka_gen = (up_ka_gen + 1) & 0x1fffffff;
    k.gen = up_ka_gen;
    var o .= pf_owner(k.fd);   // registered since up_connect: only the owner changes
    o.ka = true; o.idx = free; o.gen = k.gen;
    pf_ka_link(free);
    k.deadline = ht_mono + b.ka_timeout;
    heap_push(up_th, UpTimer { when: k.deadline, ui: free, gen: k.gen, ka: true }) { a, b2 => a.when < b2.when };
    return true;
}

// An event on an idle cached connection: the upstream closed it or sent something; it goes.
fn up_ka_event(token: u64) {
    let i = (token & 0xFFFFFFFF) as i64;
    let gen = ((token >> 32) & 0x1fffffff) as u32;
    if i >= up_ka.len { return; }
    var k .= up_ka[i];
    if k.fd < 0 || k.gen != gen { return; }
    up_ka_drop(i);
}

fn up_ka_timer(i: i64, gen: u32, when: i64) {
    if i >= up_ka.len { return; }
    var k .= up_ka[i];
    if k.fd < 0 || k.gen != gen || k.deadline != when { return; }
    up_ka_drop(i);
}

fn up_ka_drop(i: i64) {
    var k .= up_ka[i];
    if k.fd < 0 { return; }
    if k.ssl != 0 { tls_shutdown(k.ssl, 0); tl_free(k.ssl); k.ssl = 0; }
    io_close(k.fd);
    k.fd = -1;
    pf_ka_unlink(i);
}

fn up_ka_close_all() {
    for &k in up_ka { if k.fd >= 0 { if k.ssl != 0 { tl_free(k.ssl); k.ssl = 0; } io_close(k.fd); k.fd = -1; } }
    up_ka.clear(); pf_kah.clear(); pf_kat.clear(); pf_kan.clear(); pf_kaf.clear();
}

// ---- upgraded connections (101 Switching Protocols) ----
fn up_tunnel_start(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var u .= up_pool.items[ui];
    u.phase = UP_TUNNEL;
    // ngx_http_upstream_upgrade: the client connection ends with the tunnel
    cq(c).keepalive = false;
    c.close_when_sent = true;
    // what followed the head in the upstream buffer goes to the client
    u.b_sent = u.hdr_end;
    u.b_dend = u.b_last;
    u.b_raw = u.b_last;
    u.rready = true;
    c.rready = true;
    up_tunnel(idx, ui);
}

fn up_tunnel(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    u.c_wblk = false;
    let L .= hc_locs[u.loc];
    loop {
        var progress = false;
        // upstream -> client
        let a = hn_mem.items[c.ob_off + c.ob_pos..c.ob_off + c.ob_len];
        let d = hn_mem.items[u.b_off + u.b_sent..u.b_off + u.b_dend];
        if a.len + d.len > 0 {
            let n = cn_writev3(c, a, d, hn_mem.items[0..0]);
            if n < 0 && -n != E_AGAIN { c.err = true; up_finalize(idx, ui, -1); return; }
            if n > 0 {
                pf_sent(c, n);
                var k = n;
                if k >= a.len { c.ob_pos = c.ob_len; k -= a.len; u.b_sent += k; } else { c.ob_pos += k; }
                progress = true;
            }
        }
        if u.b_sent == u.b_dend { u.b_sent = 0; u.b_dend = 0; u.b_raw = 0; u.b_last = 0; }
        if c.ob_pos == c.ob_len { c.ob_pos = 0; c.ob_len = 0; }
        if u.rready && u.b_dend < u.b_cap && c.ob_len == 0 {
            let n = up_read(u, hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_cap]);
            if n == 0 { up_finalize(idx, ui, 0); return; }
            if n < 0 && -n != E_AGAIN { up_finalize(idx, ui, 0); return; }
            if n < 0 { u.rready = false; } else { u.b_dend += n; u.b_last = u.b_dend; u.st[u.cur].bytes_received += n; progress = true; }
        }
        // client -> upstream: the input buffer carries what the client sent after the request
        let pend = c.ib_len - c.in_pos;
        if pend > 0 {
            let n = up_write(u, hn_mem.items[c.ib_off + c.in_pos..c.ib_off + c.ib_len]);
            if n < 0 && -n != E_AGAIN { up_finalize(idx, ui, 0); return; }
            if n > 0 { c.in_pos += n; u.c_sent += n; progress = true; }
        }
        // the request head stays at the start of the input buffer (logging reads it): client data goes after it
        let hend = r.pos;
        if c.in_pos == c.ib_len { c.in_pos = hend; c.ib_len = hend; }
        if c.rready && c.ib_len == hend {
            if c.ib_cap < hend + 4096 { hn_grow(c.ib_off, c.ib_cap, hend + 4096); }
            let room = c.ib_cap - hend;
            let n = cn_read(c, hn_mem.items[c.ib_off + hend..c.ib_off + c.ib_cap]);
            if n == 0 { up_finalize(idx, ui, 0); return; }
            if n < 0 && -n != E_AGAIN { up_finalize(idx, ui, 0); return; }
            if n < 0 { c.rready = false; } else {
                if n < room && !cn_has_pending(c) { c.rready = false; }
                c.ib_len = hend + n; c.in_pos = hend; progress = true;
            }
        }
        if !progress { break; }
    }
    u.c_wblk = c.ob_pos < c.ob_len || u.b_sent < u.b_dend;
    up_timer(u, ui, um_conf(u).read_timeout);
}

// The client connection's timer fired while the upstream works.
fn up_client_timeout(idx: i64) {
    var c .= hn_conns.items[idx];
    if c.delayed { c.delayed = false; c.timedout = false; up_drive(idx); return; }
    if c.up < 0 { hn_close_request(idx, 408); return; }
    let ui = c.up;
    var u .= up_pool.items[ui];
    c.timedout = true;
    if u.phase == UP_BODY || u.phase == UP_IDLE {
        hl_req_error(cq(c), 7, 110, "client timed out");
        up_client_finalize(idx, 408);
        return;
    }
    cq(c).action = ACT_SENDING;
    hl_req_error(cq(c), 7, 110, "client timed out");
    up_untimer(u);
    if u.cur >= 0 && u.st[u.cur].response_time == -1 { u.st[u.cur].response_time = ht_mono - u.t_start; }
    if u.has_peer && u.ub >= 0 { us_free_learn(u); }
    u.has_peer = false;
    if u.fd >= 0 { up_fd_close(u); }
    up_ext_report(cq(c), u, u.sel.peer, 408);
    u.phase = UP_DONE;
    hn_close_request(idx, 408);
}

// X-Accel-Redirect: the upstream is released (NGX_DECLINED: kept alive when its response had no body) and
// the request goes to the named URI or location.
fn up_xa_redirect(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    up_untimer(u);
    if u.cur >= 0 && u.st[u.cur].response_time == -1 { u.st[u.cur].response_time = ht_mono - u.t_start; u.st[u.cur].bytes_sent = u.c_sent; }
    let keep = u.keepalive && u.request_body_sent;
    let kpeer = u.sel.peer;
    if u.has_peer && u.ub >= 0 { us_free_learn(u); }
    u.has_peer = false;
    if u.fd >= 0 {
        if keep && kpeer >= 0 && up_ka_put(u, kpeer) { u.fd = -1; }
        else { up_fd_close(u); }
    }
    uc_release(u);
    u.cc = UpCache {};
    up_ext_report(r, u, kpeer, 0);
    u.phase = UP_DONE;
    if u.has_body && !u.cb_done && c.h2s < 0 && c.h3s < 0 { r.keepalive = false; r.lingering_close = true; r.body_aborted = true; }
    var uri: u8[>..<] = [];
    uri.append(rq_s(r, u.xa_uri));
    ho_reset();
    var rc: i64 = 0;
    if uri.len > 0 && uri[0] == '@' {
        rc = hx_named_location(r, uri);
    } else {
        var nu: u8[>..<] = [];
        var na: u8[>..<] = [];
        if !hx_parse_unsafe_uri(r, uri, nu, na) { up_client_finalize(idx, 404); return; }
        if r.method != M_HEAD { r.method = M_GET; r.method_name_get = true; }
        rc = hx_internal_redirect(r, nu, na);
    }
    hn_untimer(c);
    up_client_run(idx, rc);
}

// post_action (ngx_http_post_action): once the response is out, the request runs again at the post action
// URI with no output of its own. Returns true when the driver takes over.
fn up_post_action(idx: i64) -> bool {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    if r.post_action || c.err || c.eof { return false; }
    let pa = hc_locs[r.loc].post_action;
    if pa.len == 0 { return false; }
    let ui = up_get(idx);
    var u .= up_pool.items[ui];
    u.phase = UP_POST;
    c.st = CS_UP;
    return true;
}

fn up_post_run(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    u.phase = UP_DONE;
    var pa: u8[>..<] = [];
    pa.append(hs(hc_locs[r.loc].post_action));
    r.post_action = true;
    r.http_version = 9;
    r.header_only = true;
    r.header_sent = false;
    if r.method != M_HEAD { r.method = M_GET; r.method_name_get = true; }
    ho_reset();
    let rc = if pa[0] == '@' { hx_named_location(r, pa) } else { hx_internal_redirect(r, pa, "") };
    up_client_run(idx, rc);
}

// The first input filter call runs while the head is processed (its log action is still the header one).
var up_head_filter: bool = false;

// ngx_http_proxy_input_filter_init
fn up_http_input_init(u: UpCtx&) {
    if u.http09 {
        u.length = -1;
    } else if u.status_n == 204 || u.status_n == 304 || u.head_req {
        u.length = 0;
        u.keepalive = !u.conn_close;
    } else if u.chunked {
        u.length = 1;
        u.ck = Ck {};
        u.ck.keep = um_conf(u).pass_trailers;
    } else if u.clen == 0 {
        u.length = 0;
        u.keepalive = !u.conn_close;
    } else {
        u.length = u.clen;
    }
}

// peer.free with state 0 (the request is done with the peer): a sticky "learn" upstream learns the session first
fn us_free_learn(u: UpCtx&) -> bool {
    if u.sel.peer >= 0 && u.ub >= 0 && up_blocks[u.ub].st_zone >= 0 && !up_blocks[u.ub].st_header && u.conn >= 0 {
        var c .= hn_conns.items[u.conn];
        ust_learn(cq(c), u.sel, u.st_id);
    }
    return us_free(u.sel, false);
}

// ---- proxy_store (ngx_http_upstream_store): a complete 200 response body is also kept as a file ----
var up_store_seq: i64 = 0;
// The default <prefix>_temp_path the store file is created in (the module's ngx_path_init_t)
fn um_temp_dir(u: UpCtx&) -> u8[:] {
    return match u.module { UM_FASTCGI => NGX_FASTCGI_TEMP_PATH, UM_UWSGI => NGX_UWSGI_TEMP_PATH, UM_SCGI => NGX_SCGI_TEMP_PATH, _ => NGX_PROXY_TEMP_PATH };
}

fn up_store_open(r: Req&, u: UpCtx&) {
    if um_conf(u).store == 0 || u.status_n != 200 || r.header_only || !u.buffering { return; }
    var dir: u8[>..] = [];
    up_resolve_temp(dir, um_temp_dir(u));
    if dir.len + 12 > 256 {
        hl_req_error(r, 3, -1, str("proxy_temp_path too long: \"", dir, "\""));
        return;
    }
    uio_mkdir(dir, 448);
    loop {
        up_store_seq++;
        var p: u8[..256] = [];
        p.append(dir);
        p.push('/');
        format_int(p, (proc_getpid() * 1000000 + up_store_seq) % 10000000000, 10, 10, '0');
        let fd = uio_open_temp(p, 384);
        if fd < 0 {
            if -fd == 17 { continue; }
            hl_req_error(r, 3, -fd, str("open() \"", p, "\" failed"));
            return;
        }
        u.sto_fd = fd;
        u.sto_tmp = p;
        u.sto_len = 0;
        u.sto_mtime = up_store_mtime(r, u);
        return;
    }
}

// ngx_http_upstream_store: ext.time from the first Last-Modified the upstream sent (hidden or ignored or not), -1 none
// or unparsable. Read while the head's header lines (px_lines) are this request's.
fn up_store_mtime(r: Req&, u: UpCtx&) -> i64 {
    for &l in px_lines {
        if l.drop || l.kind != PH_LM { continue; }
        return ht_parse_http_time(px_line_val(r, u, l));
    }
    return -1;
}

// The body bytes the input filter added since from (u.b_dend before it ran).
fn up_store_write(r: Req&, u: UpCtx&, from: i64) {
    var off = from;
    while off < u.b_dend {
        let n = uio_pwrite(u.sto_fd, hn_mem.items[u.b_off + off..u.b_off + u.b_dend], u.sto_len);
        if n <= 0 {
            hl_req_error(r, 3, if n < 0 { -n } else { -1 }, str("pwrite() \"", u.sto_tmp, "\" failed"));
            io_close(u.sto_fd); u.sto_fd = -1; uio_unlink(u.sto_tmp);
            return;
        }
        off += n;
        u.sto_len += n;
    }
}

fn up_store_finish(r: Req&, u: UpCtx&, ok: bool) {
    pf_stat_flush();
    io_close(u.sto_fd);
    u.sto_fd = -1;
    if !ok || (u.clen != -1 && u.clen != u.sto_len) { uio_unlink(u.sto_tmp); return; }
    var path: u8[>..<] = [];
    let C .= um_conf(u);
    if C.store == 2 { http_eval_cv(r, C.store_cv, path); }
    else {
        var root: i64 = 0;
        if !hv_map_uri(r, path, root) { uio_unlink(u.sto_tmp); return; }
    }
    var tmp: u8[>..<] = [];
    tmp.append(u.sto_tmp);
    dav_ext_rename(r, tmp, path, C.store_access, C.store_access, u.sto_mtime, true, true);
}

// grpc preserve_output: the rest of the request body goes out while the response is read (HEAD and PIPE phases).
var up_more_mode = false;
fn up_more(idx: i64, ui: i64) {
    if !up_pool.items[ui].p2.more { return; }
    var c .= hn_conns.items[idx];
    if up_pool.items[ui].nobuf && !up_pool.items[ui].cb_done {
        let rc = up_body_read(idx, ui);
        if rc > 1 { up_finalize(idx, ui, rc); return; }
        if hn_conns.items[idx].up != ui { return; }
    }
    up_more_mode = true;
    up_send(idx, ui);
    up_more_mode = false;
}
fn up_more_if(idx: i64, ui: i64) {
    if hn_conns.items[idx].up != ui || !up_pool.items[ui].p2.more { return; }
    let ph = up_pool.items[ui].phase;
    if ph == UP_HEAD || ph == UP_PIPE { up_more(idx, ui); }
}

// ---- the cache on upstream errors and 304 (the cache parts of ngx_http_upstream_next / _test_next) ----
// The upstream is let go as by u->reinit_request and the finalization that follows a cache send.
fn up_cache_drop_peer(u: UpCtx&) {
    up_untimer(u);
    if u.cur >= 0 && u.st[u.cur].response_time == -1 {
        u.st[u.cur].response_time = ht_mono - u.t_start;
        u.st[u.cur].bytes_sent = u.c_sent;
    }
    if u.has_peer && u.ub >= 0 { us_free_learn(u); }
    u.has_peer = false;
    if u.fd >= 0 { up_fd_close(u); }
}

// use_stale: the expired cached response instead of the upstream's error.
fn up_cache_stale(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    if u.has_body && !u.cb_done && c.h2s < 0 && c.h3s < 0 { r.keepalive = false; r.lingering_close = true; r.body_aborted = true; }
    up_cache_drop_peer(u);
    up_ext_report(r, u, u.sel.peer, 0);
    u.cc.status = CS_STALE;
    var rc: i64 = 500;
    if uc_reload(u) { rc = uc_send_head(idx, ui); }
    if rc == 1 { rc = 500; }
    if rc != 0 { uc_free(u); up_client_finalize(idx, rc); return; }
    uc_free(u);
    uc_send_body(idx, ui);
}

// A 304 to a revalidation: the cached response with its validity renewed.
fn up_cache_revalidated(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    if u.has_body && !u.cb_done && c.h2s < 0 && c.h3s < 0 { r.keepalive = false; r.lingering_close = true; r.body_aborted = true; }
    let reval_nocache = !u.cc.cacheable || u.cc.no_cache || u.cc.expired;
    var valid = if reval_nocache { 0 } else { u.cc.valid_sec };
    var upd = u.cc.updating_sec;
    var err = u.cc.error_sec;
    up_cache_drop_peer(u);
    up_ext_report(r, u, u.sel.peer, 0);
    u.cc.status = CS_REVALIDATED;
    // Reset header-derived state accumulated during the 304 so uc_send_head re-parses cached Vary/flags cleanly once
    u.cc.vary = RStr {};
    u.cc.no_cache = false;
    u.cc.expired = false;
    u.cc.xa_seen = false;
    u.cc.valid_sec = 0; u.cc.updating_sec = 0; u.cc.error_sec = 0;
    u.cc.cacheable = true;
    var rc: i64 = 500;
    if uc_reload(u) { rc = uc_send_head(idx, ui); }
    if rc == 1 { rc = 500; }
    if !reval_nocache {
        if valid == 0 {
            valid = u.cc.valid_sec;
            if upd == 0 { upd = u.cc.updating_sec; }
            if err == 0 { err = u.cc.error_sec; }
        }
        if valid == 0 {
            let v = uc_valid(um_conf(u).cc, u.status_n);
            if v != 0 { valid = uc_sat(ht_sec, v); }
        }
        if valid != 0 {
            u.cc.valid_sec = valid; u.cc.updating_sec = upd; u.cc.error_sec = err;
            u.cc.date = ht_sec;
            uc_update_header(r, u);
        }
    }
    uc_free(u);
    if rc != 0 { up_client_finalize(idx, rc); return; }
    uc_send_body(idx, ui);
}
