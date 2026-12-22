// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The worker event loop and connection life cycle (ngx_http_request.c): edge-triggered epoll, request
// line and header reading with NGINX's header buffer limits, response writing (one writev for head and a
// small body, sendfile for large files), request body discarding, keepalive, lingering close, timers and
// the worker's signals (graceful QUIT with worker_shutdown_timeout, TERM/INT, USR1).
import std;
import os;
import core.sys;
import core.uring;
import tls.tio;
import core.coreconf;
import core.errlog;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hfile;
import http.hfast;
import http.hout;
import http.hproc;
import http.hinit;
import upstream.uengine;
import http.hproxy;
import http.hrate;
import conf.http_conf;
import http.hpp;
import http.hmods;
import http.hextra;
import http.hfilter;
import http.hsub;
import http.hsubmods;
import http.hssi;
import mail.mail;
import mail.mtls;
import stream.stream;
import stream.stls;
import http.htls;
import tls.tls;
import tls.tocsp;
import http.h2;
import http.hproxy2;
import quic.quic;
import http.h3;
import ext.ext_meta;
import ext.ext_rt;

let TOK_LISTEN: u64 = 0xFFFFFFFF00000000;
let TOK_SIGNAL: u64 = 0xFFFFFFFE00000000;
let TOK_QDRAIN: u64 = 0xFFFFFFFD00000000;
let EPOLLEXCLUSIVE: u32 = 0x10000000;
let EPOLLERR_: u32 = 8;
let EPOLLHUP_: u32 = 16;

struct HTimer { when: i64, idx: i64, gen: u32 }

var hn_ep: i32 = -1;
var hn_th: HTimer[>..<] = [];
var hn_counter: i64 = 0;
var hn_live: i64 = 0;
var hn_listening: bool = false;
var hn_accept_off_until: i64 = 0;
var hn_shutdown_at: i64 = 0;
var hn_scratch: u8[>..<] = [];
var hn_uri: u8[>..<] = [];

// ---- timers (intrusive binary min-heap: at most one entry per live Conn, O(1) lazy keepalive extend, zero zombies) ----
fn hn_th_swap(i: i64, j: i64) {
    let a = hn_th[i];
    let b = hn_th[j];
    hn_th[i] = b;
    hn_th[j] = a;
    hn_conns.items[b.idx].th_pos = i as! i32;
    hn_conns.items[a.idx].th_pos = j as! i32;
}
fn hn_th_up(p0: i64) {
    var p = p0;
    while p > 0 {
        let par = (p - 1) >> 1;
        if hn_th[p].when < hn_th[par].when { hn_th_swap(p, par); p = par; }
        else { break; }
    }
}
fn hn_th_down(p0: i64) {
    var p = p0;
    let n = hn_th.len;
    loop {
        let l = (p << 1) + 1;
        if l >= n { break; }
        var best = l;
        if l + 1 < n && hn_th[l + 1].when < hn_th[l].when { best = l + 1; }
        if hn_th[best].when < hn_th[p].when { hn_th_swap(p, best); p = best; }
        else { break; }
    }
}
fn hn_th_remove(c: Conn&) {
    let p: i64 = c.th_pos;
    c.th_pos = -1;
    c.tq = 0;
    c.deadline = 0;
    if p < 0 || p >= hn_th.len { return; }
    let last = hn_th.len - 1;
    if p == last {
        hn_th.pop();
        return;
    }
    let moved = hn_th.pop();
    hn_th[p] = moved;
    hn_conns.items[moved.idx].th_pos = p as! i32;
    if p > 0 && hn_th[p].when < hn_th[(p - 1) >> 1].when { hn_th_up(p); }
    else { hn_th_down(p); }
}
fn hn_timer(c: Conn&, idx: i64, ms: i64) {
    let when = ht_mono + ms;
    c.deadline = when;
    if c.th_pos >= 0 {
        if when < c.tq {
            let p: i64 = c.th_pos;
            hn_th[p].when = when;
            c.tq = when;
            hn_th_up(p);
        }
        return;
    }
    let p = hn_th.len;
    hn_th.push(HTimer { when: when, idx: idx, gen: c.gen });
    c.th_pos = p as! i32;
    c.tq = when;
    hn_th_up(p);
}
fn hn_untimer(c: Conn&) { c.deadline = 0; }

fn hn_timer_wait() -> i32 {
    var t: i64 = 1000;
    if hn_th.len > 0 {
        let d = hn_th[0].when - ht_mono;
        if d < t { t = if d < 0 { 0 } else { d }; }
    }
    if hn_accept_off_until > 0 && t > 100 { t = 100; }
    if hn_shutdown_at > 0 {
        let d = hn_shutdown_at - ht_mono;
        if d < t { t = if d < 0 { 0 } else { d }; }
    }
    return t as i32;
}

fn hn_run_timers() {
    while hn_th.len > 0 && hn_th[0].when <= ht_mono {
        let t = hn_th[0];
        if t.idx < hn_conns.items.len && hn_conns.items[t.idx].gen == t.gen {
            hn_conns.items[t.idx].th_pos = -1;
            hn_conns.items[t.idx].tq = 0;
        }
        if hn_th.len == 1 {
            hn_th.pop();
        } else {
            let moved = hn_th.pop();
            hn_th[0] = moved;
            hn_conns.items[moved.idx].th_pos = 0;
            hn_th_down(0);
        }
        if t.idx >= hn_conns.items.len { continue; }
        var c .= hn_conns.items[t.idx];
        if c.st == CS_FREE || c.gen != t.gen { continue; }
        if c.deadline == 0 { continue; }
        if c.deadline > ht_mono {
            let p = hn_th.len;
            hn_th.push(HTimer { when: c.deadline, idx: t.idx, gen: c.gen });
            c.th_pos = p as! i32;
            c.tq = c.deadline;
            hn_th_up(p);
            continue;
        }
        c.deadline = 0;
        hn_timeout(t.idx);
    }
}

// ---- connections ----
// Contract: hn_close (and hn_close_request, which calls it) may return with the connection still open. An HTTP/1
// connection whose pipelined responses are held and not yet written (c.held > 0, no error, no timeout) moves to
// CS_HFLUSH: its upstream and subrequests are released at once, the slot keeps its generation and stays out of
// the free list, and it closes for real once the held bytes are out (or at send_timeout). Callers return after
// the call, or test st == CS_FREE / the generation before touching the slot again; none reuses the index
// on the assumption that it is free (callers audited: hconn, htls, h2, uengine, hsub).
fn hn_close(idx: i64) {
    var c .= hn_conns.items[idx];
    if c.st == CS_FREE { return; }
    if c.held > 0 && pf_close_held(idx) { return; }   // responses of earlier pipelined requests go out first
    if c.h2 >= 0 { h2_free_conn(idx); }
    let stream = c.h2s >= 0 || c.h3s >= 0;
    if c.h2s >= 0 { h2_stream_closed(idx); }
    if c.h3s >= 0 { h3_stream_closed(idx); }
    st_class(c, 0);
    if !stream { st_add(24, -1); }
    if c.sx >= 0 { sr_free_conn(idx); }
    if c.up >= 0 { up_release(idx); }
    if c.tls_on || c.ssl != 0 {
        if c.fd >= 0 {          // (HTTP/2 stream records share the connection's)
            cn_tls_shutdown(c, if c.timedout || c.err || c.ssl_quiet || c.ob_pos < c.ob_len { 1 } else { 0 });
            if c.ssl != 0 {
                tl_conn_done(c.ssl);
                tl_free(c.ssl);
            }
        }
        c.ssl = 0;
        c.tls_on = false;
    }
    if c.fd >= 0 {
        if c.ur_id >= 0 {
            ur_conn_close(c.ur_id, c.timedout, pf_defer && (hl_batch.len > 0 || ur_log_busy));
            c.ur_id = -1;
        } else if pf_defer && (hl_batch.len > 0 || ur_log_busy) { pf_closeq.push(c.fd); }
        else { io_close(c.fd); }
    }
    if c.ffd >= 0 { io_close(c.ffd); c.ffd = -1; }
    hn_free_run(c.ib_off, c.ib_cap);
    hn_mp_free(c);
    if c.bf_fd >= 0 { io_close(c.bf_fd); c.bf_fd = -1; }
    c.bf_on = false;
    hn_free_run(c.ab_off, c.ab_cap);
    hn_free_run(c.ob_off, c.ob_cap);
    if !stream { hn_free_run(c.pb_off, c.pb_cap); }
    if EXT_ACTIVE && c.has_req && !cq(c).logged { ext_request_done(cq(c)); }
    oh_free(c);
    c.h2s = -1;
    c.h3s = -1;
    hn_th_remove(c);
    c.st = CS_FREE;
    c.gen = (c.gen + 1) & 0x0fffffff;   // token bits 61-63 mark upstream, keepalive, listen/signal events
    if c.gen == 0 { c.gen = 1; }
    c.has_req = false;
    hn_req_free(c);
    if !stream { hn_live--; ur_set_rx_tight(hn_live >= 2048); }
    hn_conn_free(idx);
}

// ngx_http_free_request + ngx_http_close_connection
fn hn_close_request(idx: i64, status: i64) {
    sr_restore(idx);
    var c .= hn_conns.items[idx];
    if c.has_req {
        var r .= cq(c);
        if status > 0 && (r.o_status == 0 || c.sent == 0) { r.o_status = status; }
        if !r.logged {
            r.logged = true;
            if c.h2s >= 0 { h2_log_sizes(c); }
            if c.h3s >= 0 { h3_log_sizes(c); }
            hm_request_done(r);
            if EXT_ACTIVE && c.up >= 0 {
                let u .= up_pool.items[c.up];
                if u.cc.made && u.cc.path >= 0 && u.cc.status != 0 { ext_cache_done(r, u.cc.path, u.cc.status, c.sent); }
            }
            hl_access(r);
            bf_done(r);
            if EXT_ACTIVE { ext_request_done(r); }
        }
    }
    // the line is on disk before the peer sees the close (NGINX logs before closing): the socket closes after the
    // tick's batched log write (pf_close_queued), so lines of many closing requests share one write
    pf_defer = true;
    hn_close(idx);
    pf_defer = false;
    if pf_closeq.len >= 64 || ur_closeq.len >= 64 { pf_close_queued(); }
}

var pf_defer: bool = false;
var pf_closeq: i32[>..<] = [];
fn pf_close_queued() {
    if pf_closeq.len == 0 && ur_closeq.len == 0 { return; }
    hl_flush();
    for fd in pf_closeq { io_close(fd); }
    pf_closeq.clear();
    ur_flush_closeq();
}

var ur_eager_peer: bool = true;

fn hn_accept_fd(si: i64, fd: i32, pa: const u8[:], use_ur: bool, has_peer: bool) {
    let s .= hc_socks[si];
    if hn_live + ml_live + 2 * ss_live + q_live + hc_socks.len + 1 >= ccf.worker_connections { hn_drain(); }
    if hn_live + ml_live + 2 * ss_live + q_live + hc_socks.len + 1 >= ccf.worker_connections {
        hn_core_error(2, -1, str(ccf.worker_connections, " worker_connections are not enough"));
        if use_ur { ur_close_fd_now(fd, false); } else { io_close(fd); }
        return;
    }
    hn_counter++;
    // FIFO free-slot queue avoids immediate slot reuse; one template copy per slot
    let idx = hn_conn_alloc();
    var c .= hn_conns.items[idx];
    c.gen = pf_next_gen(idx);
    c.fd = fd;
    c.st = CS_WAIT;
    c.pfam = pa[0];
    c.has_peer = has_peer;
    if has_peer {
        c.peer_port = ((pa[2] as i64) << 8) | pa[3];
        if c.pfam == 4 { c.peer = ((pa[4] as u32) << 24) | ((pa[5] as u32) << 16) | ((pa[6] as u32) << 8) | pa[7]; }
        else if c.pfam == 6 { for k in 16 { c.peer6[k] = pa[4 + k]; } }
    }
    c.sock = si;
    c.number = hn_counter;
    c.start_ms = ht_mono;
    st_add(0, 1); st_add(8, 1); st_add(24, 1);
    st_class(c, 3);
    // the address configuration: getsockname() when several addresses share this socket
    c.addr = s.first_addr;
    if s.n_addrs > 1 {
        if hc_is_v6(s.addr) {
            var la: u8[24] = [0; 24];
            if hio_sockname_any(fd, la) == 0 && la[0] == 6 {
                c.lfam = 6;
                for k in 16 { c.laddr6[k] = la[4 + k]; }
                c.lport = ((la[2] as i64) << 8) | la[3];
                c.has_local = true;
                var wild = -1;
                var exact = -1;
                for &a, ai in hc_addrs {
                    if a.sock != si { continue; }
                    let xi = hc_xa(a.addr);
                    if xi < 0 || hc_xaddrs[xi].fam != 6 { continue; }
                    if hc_xaddrs[xi].a6 == c.laddr6 { exact = ai; }
                    if hc_is_v6_wild(a.addr) { wild = ai; }
                }
                c.addr = if exact >= 0 { exact } else if wild >= 0 { wild } else { s.first_addr };
            }
        } else {
            var lp = HPeer { addr: 0, port: 0 };
            if hio_sockname4(fd, lp) == 0 {
                c.laddr = lp.addr; c.lport = lp.port; c.has_local = true;
                var wild = -1;
                var exact = -1;
                for &a, ai in hc_addrs {
                    if a.sock != si { continue; }
                    if a.addr == lp.addr { exact = ai; }
                    if a.addr == 0 { wild = ai; }
                }
                c.addr = if exact >= 0 { exact } else if wild >= 0 { wild } else { s.first_addr };
            }
        }
    } else {
        let a .= hc_addrs[c.addr];
        if a.addr != 0 && a.addr < HC_XADDR { c.laddr = a.addr; c.lport = a.port; c.has_local = true; }
        else if hc_is_v6(a.addr) && !hc_is_v6_wild(a.addr) {
            let xi = hc_xa(a.addr);
            c.lfam = 6; c.laddr6 = hc_xaddrs[xi].a6; c.lport = a.port; c.has_local = true;
        }
    }
    hn_live++;
    ur_set_rx_tight(hn_live >= 2048);
    if use_ur && !hc_addrs[c.addr].ssl {
        ur_conn_attach(idx, c.gen, fd);
        c.ur_id = idx as i32;
    } else {
        let token = ((c.gen as u64) << 32) | (idx as u64);
        if hc_addrs[c.addr].ssl {
            c.ep_lt = true;
            c.ep_added = true;
            c.ep_mask = EPOLLIN | EPOLLRDHUP;
            io_epoll_ctl(hn_ep, 1, fd, token, c.ep_mask);
        } else {
            io_epoll_ctl(hn_ep, 1, fd, token, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
        }
    }
    let def = hc_addrs[c.addr].def_srv;
    hn_timer(c, idx, hc_srvs[def].client_header_timeout);
}

fn hn_accept(si: i64) {
    let s .= hc_socks[si];
    for k in 64 {
        var pa: u8[24] = [0; 24];
        let fd = hio_accept_any(s.fd as i32, pa);
        if fd < 0 {
            let e = -fd;
            if e == E_AGAIN { return; }
            let level = if e == 103 { 4 } else if e == 24 || e == 23 { 3 } else { 2 };
            hn_core_error(level, e, "accept4() failed");
            if e == 24 || e == 23 { hn_accept_off_until = ht_mono + 500; hn_listen_ctl(false); return; }
            if e == 103 { continue; }
            return;
        }
        hn_accept_fd(si, fd, pa, false, true);
    }
}

fn hn_core_error(level: i64, err: i64, msg: const u8[:]) {
    var m: u8[>..] = [];
    m.append(msg);
    if err > 0 { format(m, " (", err, ": "); io_strerror(err as i32, m); m.push(')'); }
    // levels: ngx 1 emerg .. 8 debug -> core LEVELS 7 emerg .. 0 debug
    elog(8 - level, m);
}

fn hn_listen_ctl(on: bool) {
    while ur_listen_armed.len < hc_socks.len { ur_listen_armed.push(false); }
    var ur_canceled = false;
    for &s, i in hc_socks {
        if s.fd < 0 { continue; }
        if !on && s.quic && q_sock_needed(i) { continue; }
        if ur_active && s.stream < 0 && s.mail < 0 && !s.quic && !s.udp {
            if on {
                if !ur_listen_armed[i] {
                    if ur_prep_accept_multi(s.fd as! i32, ur_ud(UR_TAG_ACCEPT, 0, i)) == 0 { ur_listen_armed[i] = true; }
                    else { ur_listen_retry = true; }
                }
            } else if ur_listen_armed[i] {
                let _ = ur_prep_cancel_fd(s.fd as! i32);
                ur_listen_armed[i] = false;
                ur_canceled = true;
            }
            continue;
        }
        if on { io_epoll_ctl(hn_ep, 1, s.fd as i32, TOK_LISTEN | (i as u64), EPOLLIN | EPOLLEXCLUSIVE); }
        else { io_epoll_ctl(hn_ep, 2, s.fd as i32, 0, 0); }
    }
    if ur_canceled { ur_submit_now(); }
    hn_listening = on;
}

// A new request on connection idx (ngx_http_create_request).
fn hn_new_request(idx: i64, pipelined: bool) {
    var c .= hn_conns.items[idx];
    if c.up >= 0 { up_release(idx); }
    c.requests++;
    st_add(16, 1);
    st_class(c, 1);
    c.has_req = true;
    c.sent = 0;
    c.in_pos = 0;
    c.ab_len = 0;
    c.close_when_sent = false;
    c.rdhup_seen = false;
    let def = if c.ssl_srv >= 0 { c.ssl_srv } else { hc_addrs[c.addr].def_srv };
    hn_req_alloc(c);
    var r .= cq(c);
    r.conn = idx;
    r.srv = def;
    r.loc = hc_srvs[def].loc;
    r.vb_start = 0;
    r.vb_cap = hc_srvs[def].chb_size;
    r.http_version = 1000;
    r.start_sec_ms = ht_ms;
    r.start_mono = ht_mono;
    r.pipeline = pipelined;
    r.action = if pipelined { ACT_PIPELINED } else { ACT_LINE };
    r.uri = RStr {};
    c.st = CS_READ;
}

fn hn_read_more(idx: i64) -> i64 {
    // 1 got bytes, 0 would block, -1 eof, -2 error (errno in hn_last_err)
    var c .= hn_conns.items[idx];
    if !c.rready { return 0; }
    let lim = hn_in_limit(c);
    if c.ib_len >= c.ib_cap {
        if c.ib_cap >= lim { return 0; }
        var nc = c.ib_cap * 2;
        if nc < 1024 { nc = 1024; }
        if c.has_req && c.st == CS_READ {
            let vbw = cq(c).vb_start + cq(c).vb_cap;
            if vbw > nc { nc = vbw; }
        }
        if nc > lim { nc = lim; }
        hn_grow(c.ib_off, c.ib_cap, nc);
    }
    let n = cn_read(c, hn_mem.items[c.ib_off + c.ib_len..c.ib_off + c.ib_cap]);
    if n > 0 {
        let asked = c.ib_cap - c.ib_len;
        c.ib_len += n;
        if n < asked && !cn_has_pending(c) { c.rready = false; }
        return 1;
    }
    if n == 0 { c.eof = true; c.rready = false; return -1; }
    if -n == E_AGAIN { c.rready = false; return 0; }
    hn_last_err = -n;
    c.rready = false;
    return -2;
}
var hn_last_err: i64 = 0;

var hn_inlimit: i64 = 0;
fn hn_in_limit(c: Conn&) -> i64 {
    if hn_inlimit == 0 {
        for &s in hc_srvs { let v = s.chb_size + s.large_n * s.large_size + 64; if v > hn_inlimit { hn_inlimit = v; } }
    }
    return hn_inlimit;
}

// ngx_http_alloc_large_header_buffer emulation: 1 ok, 0 declined.
fn hn_large_buffer(c: Conn&, r: Req&, request_line: bool) -> i64 {
    if request_line && r.state == 0 {
        // the client filled the buffer with CRLFs: drop them
        let keep = c.ib_len - r.pos;
        if keep > 0 { hn_mem.items[c.ib_off..c.ib_off + keep].move_from(hn_mem.items[c.ib_off + r.pos..c.ib_off + c.ib_len]); }
        c.ib_len = keep;
        r.pos = 0;
        r.request_start = 0;
        r.vb_start = 0;
        return 1;
    }
    let old = if request_line { r.request_start } else { r.hname_start };
    let S .= hc_srvs[r.srv];
    if r.state != 0 && r.pos - old >= S.large_size { return 0; }
    if r.nbusy >= S.large_n { return 0; }
    r.nbusy++;
    r.vb_start = if r.state == 0 { r.pos } else { old };
    r.vb_cap = S.large_size;
    return 1;
}

// Parses what is buffered. Returns 0 to wait for bytes, 1 when the request was handed on (state changed).
fn hn_parse(idx: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    loop {
        let vend = if r.vb_start + r.vb_cap < c.ib_len { r.vb_start + r.vb_cap } else { c.ib_len };
        let b = hn_mem.items[c.ib_off..c.ib_off + vend];
        if !r.has_line {
            let rc = hp_request_line(r, b);
            if rc == P_OK {
                r.has_line = true;
                r.line_end = r.request_end;
                r.headers_start = r.pos;
                let st = hn_request_uri(idx);
                if st != 0 { hn_finalize(idx, st); return 1; }
                if r.host_end >= 0 {
                    let bb = rq_in(r);
                    var hl: i64 = 0;
                    var port: i64 = 0;
                    if !hp_validate_host(bb[r.host_start..r.host_end], hl, port) {
                        hl_req_error(r, 7, -1, "client sent invalid host in request line");
                        hn_finalize(idx, 400);
                        return 1;
                    }
                    let vs = hx_set_host(r, bb[r.host_start..r.host_start + hl], port);
                    if vs != 0 { hn_finalize(idx, vs); return 1; }
                }
                if r.http_version < 1000 {
                    if !r.has_host && c.ssl_srv < 0 { hx_set_virtual_server(r); }
                    hn_process(idx);
                    return 1;
                }
                r.action = ACT_HEADERS;
                r.state = 0;
                pf_rh.clear();
                pf_rh_ok = false;
                pf_rh_conn = idx; pf_rh_gen = c.gen; pf_rh_req = c.requests; pf_rh_start = r.headers_start;
                continue;
            }
            if rc == P_AGAIN {
                if r.pos == r.vb_start + r.vb_cap {
                    if hn_large_buffer(c, r, true) == 0 {
                        r.line_end = r.vb_start + r.vb_cap;
                        r.has_line = true;
                        if r.state == SW_START || r.state == SW_METHOD {
                            hl_req_error(r, 7, -1, "client sent too long method");
                            hn_finalize(idx, 400);
                        } else {
                            hl_req_error(r, 7, -1, "client sent too long URI");
                            hn_finalize(idx, 414);
                        }
                        return 1;
                    }
                    continue;
                }
                return 0;
            }
            let msg = match rc {
                P_INVALID_METHOD => "client sent invalid method", P_INVALID_VERSION => "client sent invalid version",
                P_INVALID_09_METHOD => "client sent invalid method in HTTP/0.9 request", _ => "client sent invalid request",
            };
            hl_req_error(r, 7, -1, msg);
            hn_finalize(idx, if rc == P_INVALID_VERSION { 505 } else { 400 });
            return 1;
        }
        // header lines
        let S .= hc_srvs[r.srv];
        let rc = hp_header_line(r, b, S.underscores);
        if rc == P_OK {
            if r.invalid_header && S.ignore_invalid_headers {
                if hl_chain_wants(hc_locs[r.loc].errlog, 7) {
                    hl_req_error(r, 7, -1, str("client sent invalid header line: \"", b[r.hname_start..r.hval_end], "\""));
                }
                continue;
            }
            let cnt = r.header_count;
            r.header_count++;
            if cnt >= S.max_headers {
                r.lingering_close = true;
                hl_req_error(r, 7, -1, "client sent too many header lines");
                hn_finalize(idx, 494);
                return 1;
            }
            if pf_rh_conn == idx { pf_rh.push(PfRh { ns: r.hname_start, ne: r.hname_end, vs: r.hval_start, ve: r.hval_end }); }
            let st = hx_header(r, r.hname_start, r.hname_end, r.hval_start, r.hval_end);
            if st != 0 { hn_finalize(idx, st); return 1; }
            continue;
        }
        if rc == P_DONE {
            r.head_len = r.pos - r.request_start;
            pf_rh_ok = pf_rh_conn == idx && pf_rh_gen == c.gen && pf_rh_req == c.requests;
            let st = hx_request_header(r);
            if st != 0 { hn_finalize(idx, st); return 1; }
            hn_process(idx);
            return 1;
        }
        if rc == P_AGAIN {
            if r.pos == r.vb_start + r.vb_cap {
                if hn_large_buffer(c, r, false) == 0 {
                    r.lingering_close = true;
                    if r.hname_start < 0 {
                        hl_req_error(r, 7, -1, "client sent too large request");
                    } else if hl_chain_wants(hc_locs[r.loc].errlog, 7) {
                        var e = r.vb_start + r.vb_cap;
                        if e - r.hname_start > 1748 { e = r.hname_start + 1748; }
                        hl_req_error(r, 7, -1, str("client sent too long header line: \"", b[r.hname_start..e], "...\""));
                    }
                    hn_finalize(idx, 494);
                    return 1;
                }
                continue;
            }
            return 0;
        }
        // invalid header
        if hl_chain_wants(hc_locs[r.loc].errlog, 7) {
            var bad: u8[>..] = [];
            format_int(bad, b[r.hval_end], 16, 2, '0');
            hl_req_error(r, 7, -1, str("client sent invalid header line: \"", b[r.hname_start..r.hval_end], "\\x", bad, "...\""));
        }
        hn_finalize(idx, 400);
        return 1;
    }
    return 0;
}

// ngx_http_process_request_uri: 0 or 400.
fn hn_request_uri(idx: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    let b = hn_in(c);
    if r.complex_uri || r.quoted_uri || r.empty_path_in_uri {
        hn_uri.clear();
        var ext: i64 = -1;
        var aend: i64 = 0;
        let S .= hc_srvs[r.srv];
        if !hp_complex_uri(r, b, S.merge_slashes, hn_uri, ext, aend) {
            r.uri = RStr {};
            hl_req_error(r, 7, -1, "client sent invalid request");
            return 400;
        }
        r.uri = rq_add(r, hn_uri);
        if ext >= 0 { r.exten = RStr { off: r.uri.off + ext, len: hn_uri.len - ext }; }
        if r.args_start >= 0 && aend > r.args_start { r.args = rq_add_copy(r, b[r.args_start..aend]); }
    } else {
        let ue = if r.args_start >= 0 { r.args_start - 1 } else { r.uri_end };
        let ulen = ue - r.uri_start;
        let alen = if r.args_start >= 0 && r.uri_end > r.args_start { r.uri_end - r.args_start } else { 0 };
        let at = c.ab_len;
        hn_grow(c.ab_off, c.ab_cap, at + ulen + alen);
        if ulen > 0 {
            hn_mem.items[c.ab_off + at..c.ab_off + at + ulen].move_from(hn_mem.items[c.ib_off + r.uri_start..c.ib_off + ue]);
        }
        r.uri = RStr { off: at, len: ulen };
        if r.uri_ext >= 0 { r.exten = RStr { off: at + (r.uri_ext - r.uri_start), len: ue - r.uri_ext }; }
        if alen > 0 {
            hn_mem.items[c.ab_off + at + ulen..c.ab_off + at + ulen + alen].move_from(hn_mem.items[c.ib_off + r.args_start..c.ib_off + r.uri_end]);
            r.args = RStr { off: at + ulen, len: alen };
        }
        c.ab_len = at + ulen + alen;
    }
    if r.empty_path_in_uri { r.valid_unparsed_uri = false; }
    r.has_args = r.args_start >= 0;   // NGINX: r->args.data != NULL ("GET /x?" has empty, present arguments)
    r.unparsed_start = r.uri_start;
    r.unparsed_len = r.uri_end - r.uri_start;
    return 0;
}

// ngx_http_process_request + ngx_http_handler
fn hn_process(idx: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    c.in_pos = r.pos;
    if c.h2s < 0 && c.h3s < 0 { r.head_len = r.pos - r.request_start; }   // (HTTP/2 & HTTP/3 streams count their frames)
    hn_untimer(c);
    st_class(c, 2);
    r.action = ACT_NONE;
    if r.connection_type == 0 { r.keepalive = r.http_version > 1000; }
    else if r.connection_type == 1 { r.keepalive = false; }
    else { r.keepalive = true; }
    r.lingering_close = r.content_length_n > 0 || r.chunked;
    c.cl_left = if r.content_length_n > 0 { r.content_length_n } else { 0 };
    r.valid_location = true;
    if hc_addrs[c.addr].ssl || hc_addrs[c.addr].quic {
        let sst = ht_request_checks(r);
        if sst != 0 { ho_reset(); hn_run_rc(idx, sst); return; }
    }
    if hc_locs[r.loc].rip_n > 0 { rip_handler(r); }      // the post-read phase (realip)
    if EXT_ACTIVE {
        let prc = ext_post_read(r);
        if prc != RC_DECLINED { ho_reset(); hn_run_rc(idx, prc); return; }
    }
    hn_run(idx, PH_SERVER_REWRITE);
}

fn hn_run(idx: i64, from: i64) {
    ho_reset();
    hn_run_rc(idx, hx_phases(cq(hn_conns.items[idx]), from));
}

// Resumes a location's content handler directly (used by CS_H2BODY when inline DATA(END_STREAM) arrives).
fn hn_continue_content(idx: i64) {
    ho_reset();
    var r .= cq(hn_conns.items[idx]);
    hn_run_rc(idx, hm_content(r, r.ch));
}

// Ends the request as ngx_http_finalize_request(r, rc0) does, or parks it when a phase handler asked for a delay.
fn hn_run_rc(idx: i64, rc0: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var rc = rc0;
    loop {
        if rc == RC_UPSTREAM { c.st = CS_UP; pf_nodelay(c); if c.held > 0 { pf_flush_held(c); } return; }
        if rc == RC_REDIRECT { r.valid_location = true; rc = hx_phases(r, PH_SERVER_REWRITE); continue; }
        if rc == RC_NAMED { rc = hx_phases(r, PH_REWRITE); continue; }
        if rc >= 300 || rc == 201 || rc == 204 {
            if rc == 444 { if c.held > 0 { c.held_after = 2; } else { c.timedout = c.h2s < 0 && c.h3s < 0; } hn_close_request(idx, 444); return; }
            if rc == 408 || rc == 499 { hn_close_request(idx, rc); return; }   // ngx_http_terminate_request
            hn_untimer(c);
            rc = hx_special(r, rc);
            continue;
        }
        break;
    }
    if rc == RC_SUBWAIT { c.st = CS_SUBWAIT; if c.held > 0 { pf_flush_held(c); } return; }
    if rc == RC_H2BODY {
        if c.held > 0 { pf_flush_held(c); }
        c.st = CS_H2BODY;
        h2_body_wait_park(idx, hc_locs[r.loc].client_body_timeout);
        return;
    }
    if rc == RC_AGAIN {
        if c.held > 0 { pf_flush_held(c); }
        // auth_delay, limit_req: the request waits on a timer (CS_DELAY); hn_timeout continues it
        c.st = CS_DELAY;
        hn_timer(c, idx, r.wake_ms);
        return;
    }
    if rc == RC_OK && r.filter_finalize { c.close_when_sent = true; }
    if rc == RC_ERROR || rc < 0 && rc != RC_OK {
        if ho_made { c.close_when_sent = true; }
        else { hn_close_request(idx, 0); return; }
    }
    r.request_complete = true;
    hn_send(idx);
}

// ngx_http_finalize_request for errors found while reading the request.
fn hn_finalize(idx: i64, status: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    c.in_pos = r.pos;
    hn_untimer(c);
    ho_reset();
    var rc = hx_special(r, status);
    loop {
        if rc == RC_UPSTREAM { c.st = CS_UP; pf_nodelay(c); if c.held > 0 { pf_flush_held(c); } return; }
        if rc == RC_REDIRECT { r.valid_location = true; rc = hx_phases(r, PH_SERVER_REWRITE); continue; }
        if rc == RC_NAMED { rc = hx_phases(r, PH_REWRITE); continue; }
        if rc == 444 { if c.held > 0 { c.held_after = 2; } else { c.timedout = c.h2s < 0 && c.h3s < 0; } hn_close_request(idx, 444); return; }
        if rc >= 300 || rc == 201 || rc == 204 { rc = hx_special(r, rc); continue; }
        break;
    }
    if rc == RC_H2BODY {
        if c.held > 0 { pf_flush_held(c); }
        c.st = CS_H2BODY;
        h2_body_wait_park(idx, hc_locs[r.loc].client_body_timeout);
        return;
    }
    if !ho_made { hn_close_request(idx, status); return; }
    r.request_complete = true;
    hn_send(idx);
}

// The whole response is in this write and the connection closes right after it (no keepalive, nothing more to
// read or send, no post_action): it goes with MSG_MORE so that the close sends the data and the FIN in one
// segment, as NGINX's corked socket does (tcp_nopush). The close (or a lingering shutdown) pushes it out.
fn pf_closing_after(c: Conn&, r: Req&) -> bool {
    return !r.keepalive && !r.lingering_close && !r.discard_body && r.sr < 0 && c.in_pos >= c.ib_len && !c.rready
        && ho_kind != 2 && ho_kind != 3 && !c.bf_on && !c.mp_on && hc_locs[r.loc].post_action.len == 0 && r.http_version >= 1000;
}

// Writes the produced response; leaves the rest pending in the connection.
fn hn_send(idx: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    if r.sr >= 0 { sr_send_out(idx); return; }
    c.st = CS_WRITE;
    if c.held == 0 { c.ob_pos = 0; c.ob_len = 0; }
    if r.http_version < 1000 { r.header_size = 0; }
    if r.bf_mask != 0 && !r.header_only {
        hn_bf_start(c, r);
        if r.bf_error { c.err = true; hn_close_request(idx, 0); return; }
    }
    if r.chunked_out && !c.bf_on {
        if ho_kind == 3 && !r.header_only {
            // multipart/byteranges from a file streams through hn_mp_stage with chunk framing
        } else if ho_kind == 2 && !r.header_only && ho_len > 65536 {
            let hend = r.header_size;
            if hend < ho_buf.len {
                var pre: u8[>..<] = [];
                pre.append(ho_buf[hend..]);
                ho_buf.resize(hend, 0);
                format_int(ho_buf, pre.len, 16);
                ho_buf.append("\r\n");
                ho_buf.append(pre);
                ho_buf.append("\r\n");
            }
            c.bf_on = true;
            c.bf_fd = ho_fd;
            c.bf_pos = ho_off;
            c.bf_end = ho_off + ho_len;
            ho_kind = 0;
            ho_fd = -1;
        } else {
            ho_chunk_body(r);
        }
    }
    let paced = hn_rate_limit(c, r) != HN_UNLIMITED;
    var n: i64 = 0;
    var body: u8[:] = hn_scratch[0..0];
    if ho_kind == 1 { body = fc_data.items[fc_ents[ho_ent].off + ho_off..fc_ents[ho_ent].off + ho_off + ho_len]; }
    let total = ho_buf.len + body.len;
    if total > 0 {
        // pipelined requests already buffered: this response joins the pending output and goes out with the
        // responses after it in one write (pf_can_hold)
        if pf_can_hold(c, r, total, paced) {
            pf_ob_append(c, ho_buf, body);
            c.held += total;
            c.sent += total;
            hn_untimer(c);
            hn_done(idx);
            return;
        }
        // limit_rate: everything goes through the paced writer
        if paced || sr_postpone_out(c, total) { n = 0; }
        else if c.held > 0 { n = 0; }   // after held bytes: append, the writer sends all in one write
        else if body.len > 0 { n = hn_wr2(c, ho_buf, body); }
        else if c.h2s < 0 && c.h3s < 0 && !c.tls_on && pf_closing_after(c, r) {
            n = if c.ur_id >= 0 { ur_conn_write(c.ur_id, ho_buf, false) } else { hio_send_more(c.fd, ho_buf) };
        }
        else { n = hn_wr(c, ho_buf); }
        if n < 0 && -n != E_AGAIN {
            hn_write_error(idx, -n);
            if ho_kind == 2 || ho_kind == 3 { io_close(ho_fd); ho_fd = -1; }
            return;
        }
        if n < 0 { n = 0; }
        c.sent += n;
        if n < total {
            // keep the rest: the cache entry may change before the socket drains
            if n < ho_buf.len { pf_ob_append(c, ho_buf[n..], body); }
            else { pf_ob_append(c, ho_buf[0..0], body[n - ho_buf.len..]); }
        }
    }
    if ho_kind == 2 {
        c.ffd = ho_fd;
        c.fpos = ho_off;
        c.fend = ho_off + ho_len;
        ho_fd = -1;
    }
    if ho_kind == 3 {
        // multipart/byteranges from a file: the writer stages one part at a time (hn_mp_stage)
        hn_mp_free(c);
        c.mp_bhdr = rq_add(r, ho_bhdr);
        c.mp_tail = rq_add(r, ho_btail);
        let s = hn_mp.alloc_slice(ho_rng.len);
        c.mp_off = hn_mp.items.range_index(s);
        c.mp_n = ho_rng.len;
        for &g, i in ho_rng { hn_mp.items[c.mp_off + i] = MpRange { start: g.start, end: g.end }; }
        c.mp_next = 0;
        c.mp_total = ho_len;
        c.mp_base = ho_base;
        c.mp_on = true;
        c.ffd = ho_fd;
        c.fpos = 0;
        c.fend = 0;
        ho_fd = -1;
    }
    hn_continue_write(idx);
}

// Output to the client: the socket, or for an HTTP/2 or HTTP/3 stream its DATA frames.
fn hn_wr(c: Conn&, a: const u8[:]) -> i64 {
    if c.h2s >= 0 { return h2_write(c, a, hn_scratch[0..0]); }
    if c.h3s >= 0 { return h3_write(c, a, hn_scratch[0..0]); }
    return cn_write(c, a);
}
fn hn_wr2(c: Conn&, a: const u8[:], b: const u8[:]) -> i64 {
    if c.h2s >= 0 { return h2_write(c, a, b); }
    if c.h3s >= 0 { return h3_write(c, a, b); }
    return cn_writev3(c, a, b, hn_scratch[0..0]);
}
fn hn_wr3(c: Conn&, a: const u8[:], b: const u8[:], d: const u8[:]) -> i64 {
    return cn_writev3(c, a, b, d);
}
fn hn_wrfile(c: Conn&, fd: i32, off: i64, cnt: i64) -> i64 {
    if c.h2s >= 0 { return h2_sendfile(c, fd, off, cnt); }
    if c.h3s >= 0 { return h3_sendfile(c, fd, off, cnt); }
    return cn_sendfile(c, fd, off, cnt);
}
fn hn_peek(c: Conn&) -> i64 {
    if c.h2s >= 0 { return h2_peek(c); }
    if c.h3s >= 0 { return h3_peek(c); }
    if c.ur_id >= 0 {
        return ur_conn_peek(c.ur_id);
    }
    return hio_peek(c.fd) as i64;
}

fn hn_write_error(idx: i64, e: i64) {
    var c .= hn_conns.items[idx];
    c.err = true;
    let what = if c.ffd >= 0 && c.ob_len == c.ob_pos { "sendfile() failed" } else { "writev() failed" };
    if c.has_req { hl_req_error(cq(c), 7, e, what); }
    hn_close_request(idx, 0);
}

// The next piece of a multipart/byteranges body: a part head (into the pending bytes) and its file range, or
// the closing boundary.
fn hn_mp_stage(c: Conn&) {
    var r .= cq(c);
    var t: u8[>..<] = [];
    if c.mp_next < c.mp_n {
        let idx = c.mp_next;
        let g = hn_mp.items[c.mp_off + idx];
        c.mp_next++;
        var hdr: u8[>..] = [];
        hdr.append(rq_s(r, c.mp_bhdr));
        format(hdr, g.start, "-", g.end - 1, "/", c.mp_total, "\r\n\r\n");
        let glen = g.end - g.start;
        if r.chunked_out {
            if idx > 0 { t.append("\r\n"); }
            format_int(t, hdr.len + glen, 16);
            t.append("\r\n");
        }
        t.append(hdr[..]);
        c.fpos = c.mp_base + g.start;
        c.fend = c.mp_base + g.end;
    } else {
        let tail = rq_s(r, c.mp_tail);
        if r.chunked_out {
            if c.mp_n > 0 { t.append("\r\n"); }
            if tail.len > 0 {
                format_int(t, tail.len, 16);
                t.append("\r\n");
                t.append(tail);
                t.append("\r\n");
            }
            if !sr_main_open(c) { ho_last_chunk(r, t); }
        } else {
            t.append(tail);
        }
        hn_mp_free(c);
    }
    hn_grow(c.ob_off, c.ob_cap, t.len);
    hn_mem.items[c.ob_off..c.ob_off + t.len].move_from(t[..]);
    c.ob_pos = 0;
    c.ob_len = t.len;
}

// The body filters are active (r.bf_mask): the one-piece body goes through them now; a file body is read and
// filtered piece by piece by the writer (hn_bf_stage) as the client drains it.
fn hn_bf_start(c: Conn&, r: Req&) {
    let hend = r.header_size;
    if hend > ho_buf.len { return; }
    var body: u8[>..] = [];
    body.append(ho_buf[hend..]);
    ho_buf.resize(hend, 0);
    bf_tmp.clear();
    if ho_kind == 0 {
        bf_body(r, body, true, bf_tmp);
        ho_buf.append(bf_tmp);
        return;
    }
    if ho_kind == 1 {
        if body.len > 0 { bf_body(r, body, false, bf_tmp); }
        bf_body(r, fc_data.items[fc_ents[ho_ent].off + ho_off..fc_ents[ho_ent].off + ho_off + ho_len], true, bf_tmp);
        ho_buf.append(bf_tmp);
        ho_kind = 0;
        return;
    }
    if ho_kind != 2 { return; }
    if body.len > 0 { bf_body(r, body, false, bf_tmp); }
    if bf_tmp.len > 0 {
        if r.chunked_out { format_int(ho_buf, bf_tmp.len, 16); ho_buf.append("\r\n"); }
        ho_buf.append(bf_tmp);
        if r.chunked_out { ho_buf.append("\r\n"); }
    }
    c.bf_on = true;
    c.bf_fd = ho_fd;
    c.bf_pos = ho_off;
    c.bf_end = ho_off + ho_len;
    ho_kind = 0;
    ho_fd = -1;
}

// The next piece of a filtered file body (at most 32 KB read), framed for chunked output.
fn hn_bf_stage(c: Conn&) {
    var r .= cq(c);
    var want = c.bf_end - c.bf_pos;
    if want > 32768 { want = 32768; }
    var pr: u8[>..] = [];
    pr.resize(want, 0);
    var n: i64 = 0;
    if want > 0 { n = hio_pread(c.bf_fd, pr[..], c.bf_pos); }
    if n < 0 { n = 0; }
    c.bf_pos += n;
    let last = c.bf_pos >= c.bf_end || n == 0;
    var t: u8[>..<] = [];
    if r.bf_mask != 0 {
        bf_tmp.clear();
        bf_body(r, pr[..n], last, bf_tmp);
        if r.chunked_out {
            if bf_tmp.len > 0 { format_int(t, bf_tmp.len, 16); t.append("\r\n"); t.append(bf_tmp); t.append("\r\n"); }
            if last && !sr_main_open(c) { ho_last_chunk(r, t); }
        } else {
            t.append(bf_tmp);
        }
    } else if r.chunked_out {
        if n > 0 { format_int(t, n, 16); t.append("\r\n"); t.append(pr[..n]); t.append("\r\n"); }
        if last && !sr_main_open(c) { ho_last_chunk(r, t); }
    } else {
        t.append(pr[..n]);
    }
    if last {
        io_close(c.bf_fd);
        c.bf_fd = -1;
        c.bf_on = false;
    }
    hn_grow(c.ob_off, c.ob_cap, t.len);
    hn_mem.items[c.ob_off..c.ob_off + t.len].move_from(t[..]);
    c.ob_pos = 0;
    c.ob_len = t.len;
}

// Flushes pending output; finishes the request when all is sent.
fn hn_continue_write(idx: i64) {
    hn_continue_write_body(idx);
    hn_tls_ep_sync(idx);
}
fn hn_continue_write_body(idx: i64) {
    var c .= hn_conns.items[idx];
    if cq(c).sr >= 0 { sr_defer(cq(c).sr, SW_FIN, 0); return; }
    if c.delayed { return; }
    // limit_rate (ngx_http_write_filter): a byte budget for this pass, then a delay
    var budget = hn_rate_limit(c, cq(c));
    if budget <= 0 { hn_rate_wait(c, idx, budget); return; }
    if sr_postpone_out(c, c.ob_len - c.ob_pos) && !c.bf_on && c.ffd < 0 { hn_untimer(c); return; }
    let sent0 = c.sent;
    loop {
        while c.ob_pos < c.ob_len && budget > 0 {
            var wend = c.ob_len;
            if wend - c.ob_pos > budget { wend = c.ob_pos + budget; }
            let n = hn_wr(c, hn_mem.items[c.ob_off + c.ob_pos..c.ob_off + wend]);
            if n < 0 {
                if -n == E_AGAIN { hn_timer(c, idx, hc_locs[cq(c).loc].send_timeout); return; }
                hn_write_error(idx, -n);
                return;
            }
            c.ob_pos += n;
            pf_sent(c, n);
            budget -= n;
        }
        while c.ffd >= 0 && c.fpos < c.fend && budget > 0 {
            var chunk = c.fend - c.fpos;
            if chunk > 2147479552 { chunk = 2147479552; }
            if chunk > budget { chunk = budget; }
            let n = hn_wrfile(c, c.ffd, c.fpos, chunk);
            if n < 0 {
                if -n == E_AGAIN { hn_timer(c, idx, hc_locs[cq(c).loc].send_timeout); return; }
                hn_write_error(idx, -n);
                return;
            }
            if n == 0 {
                hl_req_error(cq(c), 3, -1, str("sendfile() reported that file was truncated"));
                hn_close_request(idx, 0);
                return;
            }
            c.fpos += n;
            c.sent += n;
            budget -= n;
        }
        if c.ob_pos < c.ob_len || (c.ffd >= 0 && c.fpos < c.fend) { break; }
        if c.mp_on { hn_mp_stage(c); } else if c.bf_on && !sr_hold(c) {
            hn_bf_stage(c);
            if cq(c).bf_error { c.err = true; hn_close_request(idx, 0); return; }
        } else { break; }
    }
    if c.ob_pos < c.ob_len || (c.ffd >= 0 && c.fpos < c.fend) {
        hn_rate_after(c, idx, sent0);
        return;
    }
    if c.sx >= 0 && sr_main_open(c) && !c.close_when_sent { hn_untimer(c); sr_drained(idx); return; }
    if c.ffd >= 0 { io_close(c.ffd); c.ffd = -1; }
    hn_untimer(c);
    hn_done(idx);
}

// The response is out (ngx_http_finalize_request after the writer).
fn hn_done(idx: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    if c.h2s >= 0 && !c.close_when_sent { h2_finish(c); }
    if c.h3s >= 0 && !c.close_when_sent { h3_finish(c); }
    if up_post_action(idx) { return; }
    if c.close_when_sent { hn_close_request(idx, 0); return; }
    // Only hold a connection in CS_DISCARD when keepalive will reuse it; closing responses (e.g. 413) go
    // straight to hn_finalize_connection -> hn_set_lingering so SHUT_WR FIN reaches the peer immediately.
    if r.discard_body && r.keepalive && !hn_exiting {
        c.st = CS_DISCARD;
        let L .= hc_locs[r.loc];
        hn_timer(c, idx, L.lingering_timeout);
        if r.lingering_time == 0 { r.lingering_time = ht_sec + L.lingering_time / 1000; }
        if c.rready || ((c.ur_id >= 0 || c.ep_lt) && cn_has_pending(c)) { c.rready = true; hn_yield_push(idx, c.gen); }
        return;
    }
    hn_finalize_connection(idx);
}

// ngx_http_finalize_connection
fn hn_finalize_connection(idx: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    if sr_busy(c) { c.st = CS_SUBDONE; return; }
    if c.h2s >= 0 || c.h3s >= 0 { hn_close_request(idx, 0); return; }
    let L .= hc_locs[r.loc];
    if c.eof { hn_close_request(idx, 0); return; }
    if !hn_exiting && r.keepalive && L.ka_timeout > 0 { hn_set_keepalive(idx); return; }
    if L.lingering_close == 2 || (L.lingering_close == 1 && (r.lingering_close || c.in_pos < c.ib_len || c.rready || r.pipeline)) {
        hn_set_lingering(idx);
        return;
    }
    hn_close_request(idx, 0);
}

// ngx_tcp_nodelay as NGINX calls it: when the connection goes keepalive or hands off to an upstream, not at accept.
fn pf_nodelay(c: Conn&) {
    if c.nodelay || c.pfam == 1 || c.fd < 0 { return; }   // fd -1: an HTTP/2 stream
    c.nodelay = true;
    hio_nodelay(c.fd);
}

// Promote only long-lived keepalive connections (>= 16 requests) to io_uring fixed-file slots so
// short-lived connections avoid per-connection IORING_REGISTER_FILES_UPDATE register/unregister syscalls.
inline fn pf_maybe_fixed(c: Conn&) {
    if !c.tls_on && c.ur_id >= 0 && c.requests >= 16 { ur_conn_promote_fixed(c.ur_id); }
}

fn hn_set_keepalive(idx: i64) {
    var c .= hn_conns.items[idx];
    pf_nodelay(c);
    pf_maybe_fixed(c);
    var r .= cq(c);
    let L .= hc_locs[r.loc];
    r.keepalive = false;
    r.action = ACT_CLOSING;
    if !r.logged {
        r.logged = true;
        hm_request_done(r);
        if EXT_ACTIVE && c.up >= 0 {
            let u .= up_pool.items[c.up];
            if u.cc.made && u.cc.path >= 0 && u.cc.status != 0 { ext_cache_done(r, u.cc.path, u.cc.status, c.sent); }
        }
        hl_access(r);
        bf_done(r);
        if EXT_ACTIVE { ext_request_done(r); }
    }
    if c.up >= 0 { up_release(idx); }
    if c.sx >= 0 { sr_free_conn(idx); }
    var ka_to: i64 = L.ka_timeout;
    let left0 = c.ib_len - c.in_pos;
    if left0 > 0 {
        if pf_fr_count > 0 && !hn_exiting && !c.tls_on && c.ur_id >= 0 && c.held == 0 && c.ob_pos == c.ob_len {
            var fpos: i64 = 0;
            var fserved: i64 = 0;
            var fka: i64 = L.ka_timeout;
            var fblk = false;
            var ferr = false;
            var fclose = false;
            hn_fast_h1_plain_run(idx, hn_mem.items[c.ib_off + c.in_pos..c.ib_off + c.ib_len], 0, false,
                                 fpos, fserved, fka, fblk, ferr, fclose);
            if fserved > 0 {
                c.requests += fserved;
                if st_on { st_add(16, fserved); }
                c.in_pos += fpos;
                ka_to = fka;
            }
            if ferr {
                c.err = true;
                hn_close_request(idx, 0);
                return;
            }
        }
        let left = c.ib_len - c.in_pos;
        if left > 0 {
            hn_mem.items[c.ib_off..c.ib_off + left].move_from(hn_mem.items[c.ib_off + c.in_pos..c.ib_off + c.ib_len]);
            c.ib_len = left;
            hn_new_request(idx, true);
            return;
        }
    }
    c.ib_len = 0;
    c.in_pos = 0;
    let tight = hn_live >= 1024;
    if c.ib_cap > 2048 || (tight && c.ib_cap > 0) { hn_free_run(c.ib_off, c.ib_cap); }
    if c.ab_cap > 2048 || (tight && c.ab_cap > 0) { hn_free_run(c.ab_off, c.ab_cap); c.ab_len = 0; }
    if (c.ob_cap > 16384 || (tight && c.ob_cap > 0)) && c.held == 0 && c.ob_pos == c.ob_len { hn_free_run(c.ob_off, c.ob_cap); c.ob_pos = 0; c.ob_len = 0; }
    if c.oh_cap > 32 || (tight && c.oh_cap > 0) { oh_free(c); }
    c.has_req = false;
    hn_req_free(c);
    c.rdhup_seen = false;
    c.st = CS_KEEPALIVE;
    st_class(c, 3);
    hn_timer(c, idx, ka_to);
    if hn_live >= 512 && c.ssl != 0 && !c.rready && !cn_has_pending(c) && c.held == 0 && c.ob_pos == c.ob_len {
        tl_shed_buffers(c.ssl);
    }
    if c.ur_id >= 0 && cn_has_pending(c) { c.rready = true; ur_wake_push(idx, c.gen); }
    else if c.ep_lt && (c.rready || cn_has_pending(c)) { c.rready = true; hn_yield_push(idx, c.gen); }
    hn_tls_ep_sync(idx);
}

fn hn_set_lingering(idx: i64) {
    var c .= hn_conns.items[idx];
    if c.held > 0 {
        let frc = pf_flush_held(c);
        if frc == 0 { c.held_after = 1; pf_enter_hflush(idx); return; }
        if frc < 0 { c.err = true; c.held = 0; hn_close_request(idx, 0); return; }
    }
    var until: i64 = ht_sec + 30;
    var lto: i64 = 5000;
    var lmode: i64 = 1;
    if c.has_req {
        var r .= cq(c);
        let L .= hc_locs[r.loc];
        lmode = L.lingering_close;
        lto = L.lingering_timeout;
        until = if r.lingering_time > 0 { r.lingering_time } else { ht_sec + L.lingering_time / 1000 };
        if !r.logged {
            r.logged = true;
            hm_request_done(r);
            if EXT_ACTIVE && c.up >= 0 {
                let u .= up_pool.items[c.up];
                if u.cc.made && u.cc.path >= 0 && u.cc.status != 0 { ext_cache_done(r, u.cc.path, u.cc.status, c.sent); }
            }
            hl_access(r);
            bf_done(r);
            if EXT_ACTIVE { ext_request_done(r); }
        }
        if c.up >= 0 { up_release(idx); }
        if c.sx >= 0 { sr_free_conn(idx); }
        c.has_req = false;
        hn_req_free(c);
    }
    // Release request/output buffers immediately so lingering connections hold only the Conn slot.
    hn_free_run(c.ib_off, c.ib_cap); c.ib_len = 0; c.in_pos = 0;
    hn_free_run(c.ab_off, c.ab_cap); c.ab_len = 0;
    if c.held == 0 && c.ob_pos == c.ob_len { hn_free_run(c.ob_off, c.ob_cap); c.ob_pos = 0; c.ob_len = 0; }
    oh_free(c);
    if c.ur_id >= 0 {
        if ur_conn_rx_closed(c.ur_id) {
            hn_close_request(idx, 0);
            return;
        }
        let _ = ur_conn_rx_discard(c.ur_id);
        ur_conn_arm_recv(c.ur_id);
        c.rready = false;
    }
    // Ensure access logs hit disk before SHUT_WR / TLS close_notify unless deferred behind an unsubmitted TX slot.
    if (hl_batch.len > 0 || ur_log_busy) && (c.ur_id < 0 || !ur_conn_tx_unsubmitted(c.ur_id)) { hl_flush(); }
    c.linger_until = until;
    c.linger_to = lto;
    // lingering_close always (2) drains until lingering_time; default on (1) bounds post-SHUT_WR flood bytes
    // (32 KB under high connection pressure, 128 KB otherwise, counted once TX finishes) so legitimate clients
    // read 4xx cleanly without RST while multi-megabyte flooders cannot pin sockets and CPU for 30s.
    c.linger_budget = if lmode == 2 { -1 } else if hn_live >= 1024 { 32768 } else { 131072 };
    if c.tls_on { cn_tls_shutdown(c, 0); c.ssl_quiet = true; }
    if c.ur_id >= 0 { ur_conn_shutdown_wr(c.ur_id); } else { io_shutdown_wr(c.fd); }
    c.st = CS_LINGER;
    st_class(c, 0);
    hn_timer(c, idx, lto);
    if c.ur_id < 0 && (c.rready || (c.ep_lt && cn_has_pending(c))) { c.rready = true; hn_yield_push(idx, c.gen); }
    hn_tls_ep_sync(idx);
}

// ngx_http_discard_request_body: 0, or the status of a failure (400 bad chunked body, 500). Reads what is already buffered and what the socket has.
fn hn_discard_body(r: Req&) -> i64 {
    var c .= rc_of(r);
    if r.discard_body || r.body_aborted { return 0; }
    if r.sr >= 0 { return 0; }
    if c.h2s >= 0 { h2_discard(c); return 0; }
    if c.h3s >= 0 { h3_discard(c); return 0; }
    if !r.expect_tested && r.h_expect.off >= 0 && r.http_version >= 1001 {
        r.expect_tested = true;
        let e = rq_hv(r, r.h_expect);
        if e.len == 12 && hp_ieq(e, "100-continue") {
            let n = cn_write(c, "HTTP/1.1 100 Continue\r\n\r\n");
            if n != 25 { c.err = true; return 500; }
        }
    }
    if r.content_length_n <= 0 && !r.chunked { return 0; }
    let st = hn_discard_run(r.conn);
    if st == 1 || st == -1 { r.lingering_close = false; return 0; }
    if st == -2 { return 400; }
    r.discard_body = true;
    return 0;
}

// Shared scratch drain buffer keeps 4 KB stack arrays out of hn_discard_run and hn_drive under -ftrivial-auto-var-init=zero.
var hn_drain_buf: u8[4096] = [0; 4096];

// Discards body bytes: 1 done, 0 more needed, -1 eof/error (done for the caller: the connection closes), -2 bad body.
// Caps reads per tick (64 KB) and enforces lingering_time so a streaming sender cannot starve the worker loop.
fn hn_discard_run(idx: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var reads = 0;
    if !r.chunked {
        let have = c.ib_len - c.in_pos;
        let take = if have < c.cl_left { have } else { c.cl_left };
        c.in_pos += take;
        c.cl_left -= take;
        while c.cl_left > 0 {
            if r.lingering_time > 0 && r.lingering_time <= ht_sec { c.err = true; return -1; }
            if !c.rready || reads >= 16 { return 0; }
            reads++;
            let want = if c.cl_left < 4096 { c.cl_left } else { 4096 };
            let n = cn_read(c, hn_drain_buf[..want]);
            if n == 0 { c.eof = true; c.rready = false; return -1; }
            if n < 0 {
                if -n == E_AGAIN { c.rready = false; return 0; }
                c.err = true; c.rready = false;
                return -1;
            }
            if n < want && !cn_has_pending(c) { c.rready = false; }
            c.cl_left -= n;
        }
        return 1;
    }
    // chunked: parse what is buffered first, then stream further reads through a scratch buffer
    // so headers at c.ib[0..head_len] stay intact and large discarded chunked bodies never stall.
    if r.ck_state == 100 { return 1; }
    if c.in_pos < c.ib_len {
        let rc = hn_chunked(c, r);
        if rc == 1 { return 1; }
        if rc < 0 {
            hl_req_error(r, 4, -1, "client sent invalid chunked body");
            return -2;
        }
    }
    loop {
        if r.lingering_time > 0 && r.lingering_time <= ht_sec { c.err = true; return -1; }
        if !c.rready || reads >= 16 { return 0; }
        reads++;
        let n = cn_read(c, hn_drain_buf[..4096]);
        if n == 0 { c.eof = true; c.rready = false; return -1; }
        if n < 0 {
            if -n == E_AGAIN { c.rready = false; return 0; }
            c.err = true; c.rready = false;
            return -1;
        }
        if n < 4096 && !cn_has_pending(c) { c.rready = false; }
        var pos: i64 = 0;
        let rc = hn_chunked_buf(hn_drain_buf[..n], pos, r);
        if rc == 1 {
            if pos < n {
                // keep any pipelined next-request bytes in c.ib after the consumed prefix
                let rem = n - pos;
                let at = c.ib_len;
                hn_grow(c.ib_off, c.ib_cap, at + rem);
                hn_mem.items[c.ib_off + at..c.ib_off + at + rem].move_from(hn_drain_buf[pos..n]);
                c.in_pos = at;
                c.ib_len = at + rem;
            }
            return 1;
        }
        if rc < 0 {
            hl_req_error(r, 4, -1, "client sent invalid chunked body");
            return -2;
        }
    }
    return 0;
}

fn hn_hex(ch: u8) -> i64 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    let l = ch | 0x20;
    if l >= 'a' && l <= 'f' { return l - 'a' + 10; }
    return -1;
}

// ngx_http_parse_chunked (without trailers kept) over c.in_pos..ib_len: 1 done, 0 more, -1 invalid.
fn hn_chunked(c: Conn&, r: Req&) -> i64 {
    var p = c.in_pos;
    let rc = hn_chunked_buf(hn_in(c), p, r);
    c.in_pos = p;
    return rc;
}

inline fn hn_ck_tchar(ch: u8) -> bool {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
        || ch == '!' || ch == '#' || ch == '$' || ch == '%' || ch == '&' || ch == 39 || ch == '*'
        || ch == '+' || ch == '-' || ch == '.' || ch == '^' || ch == '_' || ch == 96 || ch == '|' || ch == '~';
}
inline fn hn_ck_qdtext(ch: u8) -> bool {
    return ch == 9 || ch == ' ' || ch == 0x21 || (ch >= 0x23 && ch <= 0x5b) || (ch >= 0x5d && ch <= 0x7e) || ch >= 0x80;
}
inline fn hn_ck_qpair(ch: u8) -> bool {
    return ch == 9 || ch == ' ' || (ch >= 0x21 && ch <= 0x7e) || ch >= 0x80;
}

checkfree fn hn_chunked_buf(b: const u8[:], p: i64&, r: Req&) -> i64 {
    if r.ck_state == 100 { return 1; }
    let p0 = p;
    if p0 < 0 || p0 > b.len { return -1; }
    var st = r.ck_state;
    if st == 4 && r.ck_size == 0 { st = 5; }
    var rem = b[p0..];
    while rem.len > 0 {
        let ch = rem[0];
        let lc = ch | 0x20;
        if st == 0 {
            if ch >= '0' && ch <= '9' { r.ck_size = ch - '0'; st = 1; }
            else if lc >= 'a' && lc <= 'f' { r.ck_size = lc - 'a' + 10; st = 1; }
            else { return -1; }
        } else if st == 1 {
            if r.ck_size > 576460752303423487 { return -1; }
            if ch >= '0' && ch <= '9' {
                if ch == '0' && r.ck_size == 0 {
                    r.ck_meta++;
                    if r.ck_meta > 65536 { return -1; }
                }
                r.ck_size = r.ck_size * 16 + (ch - '0');
            }
            else if lc >= 'a' && lc <= 'f' { r.ck_size = r.ck_size * 16 + (lc - 'a' + 10); }
            else if ch == 13 { st = if r.ck_size == 0 { 8 } else { 3 }; }
            else if ch == ';' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 20; }
            else if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 13; }
            else { return -1; }
        } else if st == 13 {
            // BWS after chunk-size: RFC 9112 §7.1.1 allows BWS only before ';' (chunk-ext), never before CRLF
            if ch == ';' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 20; }
            else if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
            else { return -1; }
        } else if st == 20 {
            // After ';': optional BWS followed by required chunk-ext-name token
            if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
            else if hn_ck_tchar(ch) { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 21; }
            else { return -1; }
        } else if st == 21 {
            if hn_ck_tchar(ch) { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
            else if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 22; }
            else if ch == '=' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 23; }
            else if ch == ';' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 20; }
            else if ch == 13 { st = if r.ck_size == 0 { 8 } else { 3 }; }
            else { return -1; }
        } else if st == 22 {
            if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
            else if ch == '=' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 23; }
            else if ch == ';' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 20; }
            else { return -1; }
        } else if st == 23 {
            if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
            else if hn_ck_tchar(ch) { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 24; }
            else if ch == 34 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 25; }
            else { return -1; }
        } else if st == 24 {
            if hn_ck_tchar(ch) { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
            else if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 27; }
            else if ch == ';' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 20; }
            else if ch == 13 { st = if r.ck_size == 0 { 8 } else { 3 }; }
            else { return -1; }
        } else if st == 25 {
            if ch == 34 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 28; }
            else if ch == 92 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 26; }
            else if hn_ck_qdtext(ch) { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
            else { return -1; }
        } else if st == 26 {
            if hn_ck_qpair(ch) { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 25; }
            else { return -1; }
        } else if st == 28 {
            if ch == 13 { st = if r.ck_size == 0 { 8 } else { 3 }; }
            else if ch == ';' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 20; }
            else if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 27; }
            else { return -1; }
        } else if st == 27 {
            if ch == ' ' || ch == 9 { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
            else if ch == ';' { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 20; }
            else { return -1; }
        } else if st == 3 {
            if ch != 10 { return -1; }
            if r.ck_size > 0 && r.ck_size < 64 {
                r.ck_meta += 64 - r.ck_size;
                if r.ck_meta > 65536 { return -1; }
            }
            st = 4;
        } else if st == 4 {
            let sz = r.ck_size;
            if sz < 0 { return -1; }
            let take = if rem.len < sz { rem.len } else { sz };
            if take < 0 || take > rem.len { return -1; }
            p += take;
            r.ck_size = sz - take;
            rem = rem[take..];
            if r.ck_size == 0 { st = 5; }
            continue;
        } else if st == 5 {
            if ch != 13 { return -1; }
            st = 6;
        } else if st == 6 {
            if ch != 10 { return -1; }
            st = 0;
        } else if st == 8 {
            if ch != 10 { return -1; }
            st = 9;
        } else if st == 9 {
            if ch == 13 { st = 10; }
            else if ch == 10 || ch == 0 { return -1; }
            else { r.ck_meta++; if r.ck_meta > 65536 { return -1; } st = 11; }
        } else if st == 10 {
            if ch != 10 { return -1; }
            p++;
            r.ck_state = 100;
            return 1;
        } else if st == 11 {
            if ch == 13 { st = 12; }
            else if ch == 10 || ch == 0 { return -1; }
            else { r.ck_meta++; if r.ck_meta > 65536 { return -1; } }
        } else if st == 12 {
            if ch != 10 { return -1; }
            st = 9;
        } else {
            return -1;
        }
        p++;
        rem = rem[1..];
    }
    r.ck_state = st;
    return 0;
}

// ---- events ----
fn hn_timeout(idx: i64) {
    var c .= hn_conns.items[idx];
    c.timedout = true;
    let st = c.st;
    if st == CS_WAIT {
        hl_conn_error(c, 7, 110, "client timed out", if c.ssl_hs { ACT_SSL } else { ACT_WAIT });
        hn_close(idx);
        return;
    }
    if st == CS_READ {
        hl_req_error(cq(c), 7, 110, "client timed out");
        hn_close_request(idx, 408);
        return;
    }
    if st == CS_H2 { h2_timeout(idx); return; }
    if st == CS_H2HDR || st == CS_H3HDR || st == CS_H2BODY {
        hl_req_error(cq(c), 7, 110, "client timed out");
        hn_close_request(idx, 408);
        return;
    }
    if c.delayed && (st == CS_WRITE || st == CS_UP) {
        c.delayed = false;
        c.timedout = false;
        hn_drive(idx);
        return;
    }
    if st == CS_WRITE {
        cq(c).action = ACT_SENDING;
        hl_req_error(cq(c), 7, 110, "client timed out");
        hn_close_request(idx, 408);
        return;
    }
    if st == CS_DISCARD {
        c.err = true;
        hn_close_request(idx, 0);
        return;
    }
    if st == CS_UP { up_client_timeout(idx); return; }
    if st == CS_LINGER { hn_close_request(idx, 0); return; }
    if st == CS_DELAY {
        c.timedout = false;
        c.st = CS_READ;
        if cq(c).wake_kind == 1 { ho_reset(); hn_run_rc(idx, 401); } else { hn_run(idx, PH_PREACCESS); }
        hn_drive(idx);
        return;
    }
    hn_close(idx);
}

// Shared zero-alloc plain HTTP/1.1 keepalive, pipelined, and Connection: close engine over any contiguous rx slice.
// Parses every request individually and coalesces consecutive responses into a single ur_tx_arena commit.
fn hn_fast_h1_plain_run(idx: i64, rx: const u8[:], pos0: i64, allow_close: bool,
                        pos_out: i64&, served_out: i64&, last_ka_out: i64&,
                        tx_blocked_out: bool&, tx_err_out: bool&, close_out: bool&) {
    var c .= hn_conns.items[idx];
    let ulen = rx.len;
    var pos = pos0;
    var served: i64 = 0;
    var last_ka_to: i64 = 75000;
    var tx_slot: i32 = -1;
    var tx_bo: i64 = 0;
    var tx_avail: i64 = 0;
    var tx_written: i64 = 0;
    var tx_blocked = false;
    var tx_err = false;
    var did_close = false;
    let elapsed = ht_mono - c.start_ms;
    while pos < ulen {
        var uri_s: i64 = 0; var uri_e: i64 = 0;
        var host_s: i64 = 0; var host_e: i64 = 0;
        var ua_s: i64 = -1; var ua_e: i64 = -1;
        var ref_s: i64 = -1; var ref_e: i64 = -1;
        var hdr_cnt: i64 = 0;
        var ae_br = false;
        var ae_gz = false;
        var want_close = false;
        var next_pos: i64 = 0;
        var slot: i64 = -1;
        if pf_fr_count > 0 && rx[pos] == 'G'
            && pf_scan_h1_get(rx, pos, uri_s, uri_e, host_s, host_e, ua_s, ua_e, ref_s, ref_e, hdr_cnt, ae_br, ae_gz, want_close, next_pos) != 0 {
            slot = pf_fr_lookup_enc(c.addr, c.ssl_srv, ae_br, ae_gz, rx[host_s..host_e], rx[uri_s..uri_e]);
        }
        if slot < 0 { break; }
        let s = slot & PF_FR_MASK;
        let m .= pf_fr_meta[s];
        let rlen = next_pos - pos;
        if rlen > m.chb_size || hdr_cnt > m.max_headers { break; }
        // pf_scan_h1_get only matches GET: msie6 (bit 2) never disables keepalive on GET; safari (bit 4) bails to slow path for exact UA check.
        if ua_s >= 0 && (m.ka_disable & 4) != 0 && pf_ua_bad_ka(rx[ua_s..ua_e], 4) { break; }
        let ka_rem = m.ka_requests - 1 - (c.requests + served);
        let do_close = want_close || m.ka_timeout == 0 || ka_rem <= 0 || elapsed > m.ka_time;
        if do_close && (!allow_close || next_pos != ulen || m.lingering_close == 2) { break; }
        if !pf_fr_validate_h1_ent(s) { break; }
        let h1 .= pf_fr_h1[s];
        let hw = h1.wire.len;
        if do_close {
            // Zero-alloc Connection: close fast path (no trailing unread bytes, not lingering_close always).
            let co: i64 = m.h1_conn_off;
            if co <= 0 || co + 24 > hw { break; }
            let wlen = (if m.h1_has_body { hw } else { hw + m.body_len }) - 5;
            if wlen <= 0 || wlen > UR_TX_SZ_G { break; }
            let room = if tx_slot >= 0 { tx_avail - tx_written } else { 0 };
            if room < wlen {
                if tx_written > 0 {
                    ur_conn_tx_commit(c.ur_id, tx_slot, tx_written);
                    tx_written = 0;
                }
                tx_slot = -1;
                var toff: i32 = 0;
                let rc = ur_conn_tx_begin(c.ur_id, wlen, tx_slot, toff, tx_avail);
                if rc == -UR_EAGAIN { ur_conn_want_tx_wake(c.ur_id); tx_blocked = true; break; }
                if rc < 0 { tx_err = true; break; }
                if tx_avail < wlen { ur_conn_want_tx_wake(c.ur_id); tx_blocked = true; break; }
                tx_bo = ur_tx_base_off(tx_slot, toff);
            }
            let base_wp = tx_bo + tx_written;
            if base_wp < 0 || base_wp + wlen > ur_tx_arena.len { tx_err = true; break; }
            let out = ur_tx_arena[base_wp..base_wp + wlen];
            if m.h1_has_body || m.body_len == 0 {
                pf_write_h1_close(out, h1.wire[..], co, rx[0..0]);
            } else if m.kind == 1 {
                pf_write_h1_close(out, h1.wire[..], co, hc_text[m.body_off..m.body_off + m.body_len]);
            } else {
                let fe .= fc_ents[m.fc_ent];
                pf_write_h1_close(out, h1.wire[..], co, fc_data.items[fe.off..fe.off + m.body_len]);
            }
            tx_written += wlen;
            if m.alog_file >= 0 {
                let rs = if ref_s >= 0 { rx[ref_s..ref_e] } else { rx[0..0] };
                let us = if ua_s >= 0 { rx[ua_s..ua_e] } else { rx[0..0] };
                hl_access_fast(c, m.alog_file, rx[uri_s..uri_e], m.body_len, rs, us, " HTTP/1.1\" 200 ");
            }
            pos = next_pos;
            served++;
            did_close = true;
            break;
        }
        let wlen = if m.h1_has_body { hw } else { hw + m.body_len };
        if wlen > UR_TX_SZ_G { break; }
        let room = if tx_slot >= 0 { tx_avail - tx_written } else { 0 };
        if room < wlen {
            if tx_written > 0 {
                ur_conn_tx_commit(c.ur_id, tx_slot, tx_written);
                tx_written = 0;
            }
            tx_slot = -1;
            var toff: i32 = 0;
            let rc = ur_conn_tx_begin(c.ur_id, wlen, tx_slot, toff, tx_avail);
            if rc == -UR_EAGAIN { ur_conn_want_tx_wake(c.ur_id); tx_blocked = true; break; }
            if rc < 0 { tx_err = true; break; }
            if tx_avail < wlen { ur_conn_want_tx_wake(c.ur_id); tx_blocked = true; break; }
            tx_bo = ur_tx_base_off(tx_slot, toff);
        }
        let base_wp = tx_bo + tx_written;
        if base_wp < 0 || base_wp + wlen > ur_tx_arena.len { tx_err = true; break; }
        let out = ur_tx_arena[base_wp..base_wp + wlen];
        pf_copy(out[..hw], h1.wire[..]);
        if !m.h1_has_body && m.body_len > 0 {
            if m.kind == 1 {
                pf_copy(out[hw..wlen], hc_text[m.body_off..m.body_off + m.body_len]);
            } else {
                let fe .= fc_ents[m.fc_ent];
                pf_copy(out[hw..wlen], fc_data.items[fe.off..fe.off + m.body_len]);
            }
        }
        tx_written += wlen;
        if m.alog_file >= 0 {
            let rs = if ref_s >= 0 { rx[ref_s..ref_e] } else { rx[0..0] };
            let us = if ua_s >= 0 { rx[ua_s..ua_e] } else { rx[0..0] };
            hl_access_fast(c, m.alog_file, rx[uri_s..uri_e], m.body_len, rs, us, " HTTP/1.1\" 200 ");
        }
        pos = next_pos;
        served++;
        last_ka_to = m.ka_timeout;
    }
    if tx_written > 0 { ur_conn_tx_commit(c.ur_id, tx_slot, tx_written); }
    pos_out = pos;
    served_out = served;
    last_ka_out = last_ka_to;
    tx_blocked_out = tx_blocked;
    tx_err_out = tx_err;
    close_out = did_close;
}

// Zero-alloc, zero-copy plain HTTP/1.1 keepalive, pipelined, & Connection: close fast path over io_uring
// (directly on Goose's ur_rx_arena or coalesced ur_rx_mem -> ur_tx_arena with ZERO c.ib / Req / ho_buf copies).
// Return codes: 0 miss (no side effects), 1 served & drained (or TX-blocked), 2 served with remaining input, 3 closed.
fn hn_fast_h1_plain(idx: i64) -> i64 {
    var c .= hn_conns.items[idx];
    let use_cur = ur_conn_cur_rx_ok(c.ur_id);
    var pos: i64 = 0;
    var ulen: i64 = 0;
    var served: i64 = 0;
    var last_ka_to: i64 = 75000;
    var tx_blocked = false;
    var tx_err = false;
    var did_close = false;
    if use_cur {
        let base = ur_rx_base_off(ur_cur_bid, 0);
        ulen = ur_cur_len;
        hn_fast_h1_plain_run(idx, ur_rx_arena[base..base + ulen], ur_cur_pos, true,
                             pos, served, last_ka_to, tx_blocked, tx_err, did_close);
    } else {
        let uid: i64 = c.ur_id;
        if uid < 0 || uid >= ur_conns.len { return 0; }
        let u .= ur_conns[uid];
        if u.rx_len <= u.rx_pos { return 0; }
        ulen = u.rx_len;
        hn_fast_h1_plain_run(idx, ur_rx_mem.items[u.rx_off..u.rx_off + u.rx_len], u.rx_pos, true,
                             pos, served, last_ka_to, tx_blocked, tx_err, did_close);
    }
    if served == 0 {
        if tx_err { c.err = true; hn_close(idx); return 3; }
        return 0;
    }
    c.requests += served;
    if st_on { st_add(16, served); }
    if tx_err {
        if use_cur { ur_cur_pos = pos as! i32; } else { ur_conns[c.ur_id].rx_pos = pos; }
        c.err = true;
        hn_close(idx);
        return 3;
    }
    if did_close {
        if use_cur { ur_cur_pos = pos as! i32; } else { ur_rx_free(ur_conns[c.ur_id]); }
        pf_defer = true;
        hn_close(idx);
        pf_defer = false;
        if ur_closeq.len >= 64 { pf_close_queued(); }
        return 3;
    }
    if !c.nodelay { pf_nodelay(c); }
    pf_maybe_fixed(c);
    if pos == ulen {
        if use_cur {
            ur_cur_pos = pos as! i32;
        } else {
            var u .= ur_conns[c.ur_id];
            ur_rx_free(u);
            if (u.flags & (URF_RX_ARMED | URF_EOF)) == 0 && u.err == 0 {
                ur_conn_arm_recv(c.ur_id);
            }
        }
        c.st = CS_KEEPALIVE;
        if st_on && c.sclass != 3 { st_class(c, 3); }
        let when = ht_mono + last_ka_to;
        c.deadline = when;
        if c.tq == 0 || when < c.tq { hn_timer(c, idx, last_ka_to); }
        if ur_conn_has_rx(c.ur_id) { c.rready = true; return 2; }
        c.rready = false;
        return 1;
    }
    if tx_blocked {
        if use_cur {
            ur_cur_pos = pos as! i32;
        } else {
            var u .= ur_conns[c.ur_id];
            u.rx_pos = pos;
            if (u.flags & (URF_RX_ARMED | URF_EOF)) == 0 && u.err == 0 && (u.rx_len - u.rx_pos) < ur_rx_low_cur {
                ur_conn_arm_recv(c.ur_id);
            }
        }
        c.st = CS_KEEPALIVE;
        if st_on && c.sclass != 3 { st_class(c, 3); }
        let when = ht_mono + last_ka_to;
        c.deadline = when;
        if c.tq == 0 || when < c.tq { hn_timer(c, idx, last_ka_to); }
        return 1;
    }
    // Hand remaining pipelined bytes directly to standard CS_READ (preserves r.pipeline = true, avoids rescan).
    let left = ulen - pos;
    let lim = hn_in_limit(c);
    let def_chb = hc_srvs[hc_addrs[c.addr].def_srv].chb_size;
    var want_cap = if left > def_chb { left } else { def_chb };
    if want_cap > lim { want_cap = lim; }
    if c.ib_cap < want_cap { hn_grow(c.ib_off, c.ib_cap, want_cap); }
    let take = if left < c.ib_cap { left } else { c.ib_cap };
    if use_cur {
        let base = ur_rx_base_off(ur_cur_bid, 0);
        hn_mem.items[c.ib_off..c.ib_off + take].move_from(ur_rx_arena[base + pos..base + pos + take]);
        ur_cur_pos = (pos + take) as! i32;
    } else {
        var u .= ur_conns[c.ur_id];
        hn_mem.items[c.ib_off..c.ib_off + take].move_from(ur_rx_mem.items[u.rx_off + pos..u.rx_off + pos + take]);
        u.rx_pos = pos + take;
        if u.rx_pos >= u.rx_len { ur_rx_free(u); }
        if (u.flags & (URF_RX_ARMED | URF_EOF)) == 0 && u.err == 0 && (u.rx_len - u.rx_pos) < ur_rx_low_cur {
            ur_conn_arm_recv(c.ur_id);
        }
    }
    c.ib_len = take;
    c.in_pos = 0;
    c.deadline = 0;
    if !ur_conn_has_rx(c.ur_id) { c.rready = false; }
    hn_new_request(idx, true);
    return 2;
}

// Spills the unsent tail [sent..hdr.len + body.len] of a TLS fast-path response into c.ob for CS_HFLUSH draining.
fn hn_tls_spill_tail(c: Conn&, hdr: const u8[:], body: const u8[:], sent: i64) {
    let total = hdr.len + body.len;
    let rem = total - sent;
    if rem <= 0 { return; }
    hn_grow(c.ob_off, c.ob_cap, rem);
    var dst: i64 = 0;
    if sent < hdr.len {
        let take = hdr.len - sent;
        pf_copy(hn_mem.items[c.ob_off..c.ob_off + take], hdr[sent..]);
        dst = take;
    }
    if dst < rem {
        let bo = if sent > hdr.len { sent - hdr.len } else { 0 };
        pf_copy(hn_mem.items[c.ob_off + dst..c.ob_off + rem], body[bo..]);
    }
    c.ob_pos = 0;
    c.ob_len = rem;
    c.held = rem;
}

// Zero-alloc HTTP/1.1 keepalive & pipelined static/return fast path over standard OpenSSL 3 + Linux kTLS.
// Reads into L1-hot per-worker hn_drain_buf when c.ib is not allocated yet, parses every request individually,
// and writes each response through tl_write3 (OpenSSL/kTLS). Partial writes under backpressure spill cleanly
// into c.ob and drain via CS_HFLUSH without dropping bytes or breaking tl_retry.
// Return codes: 1 served & drained, 2 served with remaining input, 3 closed, 4 TLS read into c.ib but missed.
fn hn_fast_h1_tls(idx: i64, was_ka: bool) -> i64 {
    var c .= hn_conns.items[idx];
    if tl_has_pending_write(c.ssl) { return 0; }
    let chb = hc_srvs[hc_addrs[c.addr].def_srv].chb_size;
    let use_scratch = c.ib_cap == 0 && chb > 0 && chb <= 4096;
    if !use_scratch && c.ib_cap == 0 { hn_grow(c.ib_off, c.ib_cap, chb); }
    let rcap = if use_scratch { chb } else { c.ib_cap };
    let n = if use_scratch {
        if c.ep_lt { tl_read_once(c.ssl, hn_drain_buf[..rcap]) } else { tl_read(c.ssl, hn_drain_buf[..rcap]) }
    } else {
        if c.ep_lt { tl_read_once(c.ssl, hn_mem.items[c.ib_off..c.ib_off + rcap]) } else { tl_read(c.ssl, hn_mem.items[c.ib_off..c.ib_off + rcap]) }
    };
    if n < 0 && -n == E_AGAIN { c.rready = false; return 1; }
    if n == 0 {
        if !was_ka { hl_conn_error(c, 7, -1, "client closed connection", ACT_WAIT); }
        hn_close(idx);
        return 3;
    }
    if n < 0 {
        if !(was_ka && -n == 104) { hl_conn_error(c, 7, -n, "recv() failed", if !was_ka { ACT_WAIT } else { ACT_KEEPALIVE }); }
        hn_close(idx);
        return 3;
    }
    if n < rcap && !cn_has_pending(c) { c.rready = false; }
    let ib_base = c.ib_off;
    if !use_scratch { c.ib_len = n; }
    var pos: i64 = 0;
    var served: i64 = 0;
    var last_ka_to: i64 = 75000;
    var last_loc: i32 = -1;
    var tx_err = false;
    var tx_partial = false;
    let elapsed = ht_mono - c.start_ms;
    while pos < n {
        var uri_s: i64 = 0; var uri_e: i64 = 0;
        var host_s: i64 = 0; var host_e: i64 = 0;
        var ua_s: i64 = -1; var ua_e: i64 = -1;
        var ref_s: i64 = -1; var ref_e: i64 = -1;
        var hdr_cnt: i64 = 0;
        var ae_br = false;
        var ae_gz = false;
        var want_close = false;
        var next_pos: i64 = 0;
        let ib = if use_scratch { hn_drain_buf[..n] } else { hn_mem.items[ib_base..ib_base + n] };
        var slot: i64 = -1;
        if pf_fr_count > 0 && ib[pos] == 'G'
            && pf_scan_h1_get(ib, pos, uri_s, uri_e, host_s, host_e, ua_s, ua_e, ref_s, ref_e, hdr_cnt, ae_br, ae_gz, want_close, next_pos) != 0
            && !want_close {
            slot = pf_fr_lookup_enc(c.addr, c.ssl_srv, ae_br, ae_gz, ib[host_s..host_e], ib[uri_s..uri_e]);
        }
        if slot < 0 { break; }
        let s = slot & PF_FR_MASK;
        let m .= pf_fr_meta[s];
        let rlen = next_pos - pos;
        if rlen > m.chb_size || hdr_cnt > m.max_headers || m.ka_timeout == 0 { break; }
        if ua_s >= 0 && (m.ka_disable & 4) != 0 && pf_ua_bad_ka(ib[ua_s..ua_e], 4) { break; }
        let ka_rem = m.ka_requests - 1 - (c.requests + served);
        if ka_rem <= 0 || elapsed > m.ka_time { break; }
        if !pf_fr_validate_h1_ent(s) { break; }
        let h1 .= pf_fr_h1[s];
        let hw = h1.wire.len;
        let wlen = if m.h1_has_body { hw } else { hw + m.body_len };
        if wlen > 1052672 { break; }
        let body = if m.h1_has_body || m.body_len == 0 {
            h1.wire[..0]
        } else if m.kind == 1 {
            hc_text[m.body_off..m.body_off + m.body_len]
        } else {
            let fe .= fc_ents[m.fc_ent];
            fc_data.items[fe.off..fe.off + m.body_len]
        };
        let w = tl_write3(c.ssl, h1.wire[..], body, h1.wire[..0]);
        if w < 0 {
            if -w == E_AGAIN {
                if tl_has_pending_write(c.ssl) {
                    if m.alog_file >= 0 {
                        let rs = if ref_s >= 0 { ib[ref_s..ref_e] } else { ib[0..0] };
                        let us = if ua_s >= 0 { ib[ua_s..ua_e] } else { ib[0..0] };
                        hl_access_fast(c, m.alog_file, ib[uri_s..uri_e], m.body_len, rs, us, " HTTP/1.1\" 200 ");
                    }
                    hn_tls_spill_tail(c, h1.wire[..], body, 0);
                    pos = next_pos;
                    served++;
                    last_ka_to = m.ka_timeout;
                    last_loc = m.loc;
                    tx_partial = true;
                }
                break;
            }
            tx_err = true;
            break;
        }
        if m.alog_file >= 0 {
            let rs = if ref_s >= 0 { ib[ref_s..ref_e] } else { ib[0..0] };
            let us = if ua_s >= 0 { ib[ua_s..ua_e] } else { ib[0..0] };
            hl_access_fast(c, m.alog_file, ib[uri_s..uri_e], m.body_len, rs, us, " HTTP/1.1\" 200 ");
        }
        pos = next_pos;
        served++;
        last_ka_to = m.ka_timeout;
        last_loc = m.loc;
        if w < wlen {
            if !tl_has_pending_write(c.ssl) {
                tx_err = true;
                break;
            }
            hn_tls_spill_tail(c, h1.wire[..], body, w);
            tx_partial = true;
            break;
        }
    }
    if served == 0 {
        if tx_err { c.err = true; hn_close(idx); return 3; }
        if use_scratch {
            hn_grow(c.ib_off, c.ib_cap, chb);
            pf_copy(hn_mem.items[c.ib_off..c.ib_off + n], hn_drain_buf[..n]);
            c.ib_len = n;
        }
        return 4;
    }
    c.requests += served;
    if st_on { st_add(16, served); }
    if !c.nodelay { pf_nodelay(c); }
    if tx_err {
        c.err = true;
        hn_close(idx);
        return 3;
    }
    if tx_partial {
        let left = n - pos;
        if left > 0 {
            if use_scratch {
                hn_grow(c.ib_off, c.ib_cap, chb);
                pf_copy(hn_mem.items[c.ib_off..c.ib_off + left], hn_drain_buf[pos..n]);
            } else {
                hn_mem.items[ib_base..ib_base + left].move_from(hn_mem.items[ib_base + pos..ib_base + n]);
            }
        }
        c.ib_len = left;
        c.in_pos = 0;
        c.held_loc = last_loc;
        c.held_after = 3;
        pf_enter_hflush(idx);
        return 1;
    }
    if pos == n {
        c.ib_len = 0;
        c.in_pos = 0;
        c.rdhup_seen = false;
        c.st = CS_KEEPALIVE;
        if st_on && c.sclass != 3 { st_class(c, 3); }
        let when = ht_mono + last_ka_to;
        c.deadline = when;
        if c.tq == 0 || when < c.tq { hn_timer(c, idx, last_ka_to); }
        if c.rready || cn_has_pending(c) { c.rready = true; return 2; }
        if hn_live >= 512 && c.ssl != 0 { tl_shed_buffers(c.ssl); }
        return 1;
    }
    let left = n - pos;
    if use_scratch {
        hn_grow(c.ib_off, c.ib_cap, chb);
        pf_copy(hn_mem.items[c.ib_off..c.ib_off + left], hn_drain_buf[pos..n]);
    } else {
        hn_mem.items[ib_base..ib_base + left].move_from(hn_mem.items[ib_base + pos..ib_base + n]);
    }
    c.ib_len = left;
    c.in_pos = 0;
    c.deadline = 0;
    hn_new_request(idx, true);
    return 2;
}

// Synchronizes level-triggered epoll interest for HTTP TLS sockets: arms EPOLLIN only when the state
// will consume input and EPOLLOUT only when output is backpressured (zero epoll_ctl on steady-state keepalive).
fn hn_tls_ep_sync(idx: i64) {
    if idx < 0 || idx >= hn_conns.items.len { return; }
    var c .= hn_conns.items[idx];
    if !c.ep_lt || c.st == CS_FREE || c.fd < 0 || (c.ri >= 0 && cq(c).sr >= 0) { return; }
    let st = c.st;
    let rdhup: u32 = if !c.rdhup_seen { EPOLLRDHUP } else { 0 };
    var want: u32 = 0;
    let xdir = if c.ssl != 0 { tl_xdir(c.ssl) } else { 0 };
    if st == CS_WAIT {
        if c.ssl_ocspw {
            // Waiting for async OCSP validation; stay detached from epoll until resumed.
        } else if c.ssl_hs {
            want = rdhup | (if c.ssl_hs_ww { EPOLLOUT } else { EPOLLIN });
        } else {
            want = rdhup | EPOLLIN;
        }
    } else if st == CS_KEEPALIVE {
        want = rdhup | EPOLLIN;
        if c.held > 0 || tl_has_pending_write(c.ssl) { want = want | EPOLLOUT; }
    } else if st == CS_READ {
        want = rdhup | EPOLLIN;
        if c.held > 0 || tl_has_pending_write(c.ssl) { want = want | EPOLLOUT; }
    } else if st == CS_WRITE {
        if c.ri >= 0 && !cq(c).discard_body { want = want | rdhup; }
        let postp = c.ri >= 0 && sr_postpone_out(c, c.ob_len - c.ob_pos) && !c.bf_on && c.ffd < 0;
        if !c.delayed && !postp && (c.ob_pos < c.ob_len || (c.ffd >= 0 && c.fpos < c.fend) || c.held > 0 || tl_has_pending_write(c.ssl)) {
            want = want | EPOLLOUT;
        }
    } else if st == CS_HFLUSH {
        want = EPOLLOUT;
    } else if st == CS_DISCARD || st == CS_LINGER {
        want = rdhup | EPOLLIN;
    } else if st == CS_DELAY || st == CS_SUBWAIT {
        want = rdhup;
        if c.held > 0 || tl_has_pending_write(c.ssl) { want = want | EPOLLOUT; }
    } else if st == CS_H2 {
        want = rdhup | EPOLLIN;
        if c.h2 >= 0 && h2_conns.items[c.h2].live {
            let hx .= h2_conns.items[c.h2];
            if hx.mode != M_LINGER && !c.err && (hx.wblocked || hx.out >= 0) { want = want | EPOLLOUT; }
        }
    } else if st == CS_UP {
        if c.held > 0 { want = want | EPOLLOUT; }
        if c.up >= 0 {
            let u .= up_pool.items[c.up];
            if u.phase == UP_BODY
                || (u.phase == UP_SEND && u.nobuf && !u.cb_done && !up_body_full(u))
                || (u.phase == UP_TUNNEL && c.ri >= 0 && c.ib_len == cq(c).pos) {
                want = want | EPOLLIN | rdhup;
            } else if c.ri >= 0 && cq(c).sr < 0 && !um_conf(u).ignore_client_abort && u.phase != UP_TUNNEL {
                want = want | rdhup;
            }
            if (u.phase == UP_PIPE && !c.delayed && (u.c_wblk || tl_has_pending_write(c.ssl)))
                || (u.phase == UP_TUNNEL && (u.c_wblk || tl_has_pending_write(c.ssl))) {
                want = want | EPOLLOUT;
            }
        }
    }
    if xdir == 1 && (want & EPOLLIN) != 0 { want = (want & (~EPOLLIN)) | EPOLLOUT; }
    else if xdir == 2 && (want & EPOLLOUT) != 0 { want = (want & (~EPOLLOUT)) | EPOLLIN; }
    if want == 0 {
        if c.ep_added {
            io_epoll_ctl(hn_ep, 2, c.fd, 0, 0);
            c.ep_added = false;
            c.ep_mask = 0;
        }
    } else if !c.ep_added {
        let token = ((c.gen as u64) << 32) | (idx as u64);
        io_epoll_ctl(hn_ep, 1, c.fd, token, want);
        c.ep_added = true;
        c.ep_mask = want;
    } else if want != c.ep_mask {
        let token = ((c.gen as u64) << 32) | (idx as u64);
        io_epoll_ctl(hn_ep, 3, c.fd, token, want);
        c.ep_mask = want;
    }
}

fn hn_drive(idx: i64) {
    hn_drive_body(idx);
    hn_tls_ep_sync(idx);
}

fn hn_drive_body(idx: i64) {
    loop {
        var c .= hn_conns.items[idx];
        let st = c.st;
        if st == CS_FREE { return; }
        if c.held > 0 && (st == CS_UP || st == CS_SUBWAIT || st == CS_DELAY) { pf_flush_held(c); }
        if st == CS_HFLUSH { if pf_hflush_event(idx) { continue; } return; }
        if st == CS_UP { up_drive(idx); return; }
        if st == CS_H2 { h2_event(idx); return; }
        if st == CS_H2HDR || st == CS_H3HDR || st == CS_H2BODY { return; }
        if st == CS_WRITE {
            // ngx_http_test_reading while a response is pending: the client went away
            if c.rready && !cq(c).discard_body {
                let pk = hn_peek(c);
                if pk == 0 || (pk < 0 && -pk != E_AGAIN) {
                    c.err = true;
                    hl_req_error(cq(c), 7, if pk < 0 { -pk } else { -1 }, "client prematurely closed connection");
                    hn_close_request(idx, 499);
                    return;
                }
                if pk < 0 && !cn_has_pending(c) { c.rready = false; }
            }
            hn_continue_write(idx);
            if hn_conns.items[idx].st == CS_WRITE || hn_conns.items[idx].st == CS_FREE { return; }
            if hn_conns.items[idx].gen != c.gen { return; }
            continue;
        }
        if st == CS_DELAY || st == CS_SUBWAIT {
            // ngx_http_test_reading while the request waits: a client that went away ends the request with 499
            if !c.rready && !c.err && !c.eof { return; }
            let n = hn_peek(c);
            if n > 0 { return; }                                   // pipelined data: left for the next request
            if n < 0 && -n == E_AGAIN { if !cn_has_pending(c) { c.rready = false; } return; }
            c.err = true;
            hl_req_error(cq(c), 7, if n < 0 { -n } else { -1 }, "client prematurely closed connection");
            hn_close_request(idx, 499);
            return;
        }
        if st == CS_WAIT || st == CS_KEEPALIVE {
            if c.close_when_sent || (st == CS_KEEPALIVE && hn_exiting) {
                hn_close(idx);
                return;
            }
            if st == CS_WAIT && !c.tls_on && !c.ssl_plain && hc_addrs[c.addr].ssl {
                if !c.rready { return; }
                let hc = ht_check(idx);
                // ngx_http_ssl_handshake sets TCP_NODELAY once the first byte says TLS: the handshake flights
                // must not wait for delayed ACKs (Nagle)
                if hn_conns.items[idx].tls_on { pf_nodelay(hn_conns.items[idx]); }
                if hc <= 0 { return; }
                continue;
            }
            if c.ssl_hs {
                if ht_handshake(idx) <= 0 { return; }
                continue;
            }
            if !c.rready { return; }
            if pf_fr_count > 0 && !hn_exiting && c.held == 0 && c.ob_pos == c.ob_len
                && !(st == CS_WAIT && (c.ib_len > 0 || hc_addrs[c.addr].pp)) {
                if !c.tls_on && c.ur_id >= 0 && (ur_conn_cur_rx_ok(c.ur_id) || ur_conns[c.ur_id].rx_len > ur_conns[c.ur_id].rx_pos) {
                    let frc = hn_fast_h1_plain(idx);
                    if frc == 1 || frc == 3 { return; }
                    if frc == 2 { continue; }
                } else if c.tls_on && c.ssl_re == 0 && c.ssl != 0 {
                    let frc = hn_fast_h1_tls(idx, st == CS_KEEPALIVE);
                    if frc == 1 || frc == 3 { return; }
                    if frc == 2 { continue; }
                    if frc == 4 {
                        if st == CS_KEEPALIVE { hn_untimer(c); }
                        hn_new_request(idx, false);
                        continue;
                    }
                }
            }
            if c.ib_cap == 0 {
                let S0 .= hc_srvs[hc_addrs[c.addr].def_srv];
                var want_ib = S0.chb_size;
                if c.ur_id >= 0 {
                    let avail = ur_conn_rx_avail(c.ur_id);
                    if avail > want_ib {
                        let cap_hint = if S0.large_size > want_ib { S0.large_size } else { want_ib };
                        want_ib = if avail < cap_hint { avail } else { cap_hint };
                    }
                }
                hn_grow(c.ib_off, c.ib_cap, want_ib);
            }
            // a partial HTTP/2 preface stays in the buffer: the rest is read after it
            let kept = if st == CS_WAIT { c.ib_len } else { 0 };
            if kept >= c.ib_cap { hn_grow(c.ib_off, c.ib_cap, c.ib_cap * 2); }
            let n = cn_read(c, hn_mem.items[c.ib_off + kept..c.ib_off + c.ib_cap]);
            if n < 0 && -n == E_AGAIN { c.rready = false; return; }
            if n == 0 {
                if st == CS_WAIT { hl_conn_error(c, 7, -1, "client closed connection", ACT_WAIT); }
                hn_close(idx);
                return;
            }
            if n < 0 {
                if !(st == CS_KEEPALIVE && -n == 104) { hl_conn_error(c, 7, -n, "recv() failed", if st == CS_WAIT { ACT_WAIT } else { ACT_KEEPALIVE }); }
                hn_close(idx);
                return;
            }
            if n < c.ib_cap - kept && !cn_has_pending(c) { c.rready = false; }
            c.ib_len = kept + n;
            if st == CS_WAIT && !c.pp_done && hc_addrs[c.addr].pp {
                // ngx_http_wait_request_handler: the PROXY protocol header comes first, whole
                c.pp_done = true;
                let used = pp_read(c);
                if used < 0 { hn_close(idx); return; }
                let rest = n - used;
                if rest > 0 { hn_mem.items[c.ib_off..c.ib_off + rest].move_from(hn_mem.items[c.ib_off + used..c.ib_off + n]); }
                c.ib_len = rest;
                if rest == 0 { continue; }
            }
            if st == CS_WAIT && !hc_addrs[c.addr].ssl && (hc_srvs[hc_addrs[c.addr].def_srv].h2_on || hc_addrs[c.addr].h2) {
                // ngx_http_wait_request_handler: the HTTP/2 connection preface (prior knowledge)
                let size = if c.ib_len < 24 { c.ib_len } else { 24 };
                if hn_mem.items[c.ib_off..c.ib_off + size] == H2_PREFACE[..size] {
                    if size == 24 { h2_init(idx); return; }
                    continue;
                }
            }
            // a new connection keeps its client_header_timeout from accept; a keepalive one starts afresh
            if st == CS_KEEPALIVE { hn_untimer(c); }
            hn_new_request(idx, false);
            continue;
        }
        if st == CS_READ {
            if hn_parse(idx) == 1 { continue; }
            if hn_conns.items[idx].st != CS_READ { continue; }
            let rd = hn_read_more(idx);
            if rd == 1 { continue; }
            var c2 .= hn_conns.items[idx];
            if rd == 0 {
                if c2.held > 0 { pf_flush_held(c2); }
                if c2.deadline == 0 { hn_timer(c2, idx, hc_srvs[cq(c2).srv].client_header_timeout); }
                return;
            }
            if rd == -1 {
                hl_req_error(cq(c2), 7, -1, "client prematurely closed connection");
            } else {
                hl_req_error(cq(c2), 7, hn_last_err, "recv() failed");
            }
            c2.err = true;
            hn_close_request(idx, 400);
            return;
        }
        if st == CS_DISCARD {
            var r .= cq(c);
            let L .= hc_locs[r.loc];
            if r.lingering_time > 0 && r.lingering_time <= ht_sec { c.err = true; hn_close_request(idx, 0); return; }
            let rc = hn_discard_run(idx);
            if rc == 0 {
                if c.rready && (!c.ep_lt || cn_has_pending(c)) { hn_yield_push(idx, c.gen); }
                var t = (r.lingering_time - ht_sec) * 1000;
                if t > L.lingering_timeout || r.lingering_time == 0 { t = L.lingering_timeout; }
                hn_timer(c, idx, t);
                return;
            }
            if rc != 1 { c.err = true; hn_close_request(idx, 0); return; }
            r.discard_body = false;
            r.lingering_close = false;
            r.lingering_time = 0;
            hn_untimer(c);
            hn_finalize_connection(idx);
            continue;
        }
        if st == CS_LINGER {
            hn_drive_linger(idx);
            return;
        }
        return;
    }
}

fn hn_drive_linger(idx: i64) {
    var c .= hn_conns.items[idx];
    if c.linger_until <= ht_sec || (c.linger_budget == 0) { hn_close_request(idx, 0); return; }
    var reads = 0;
    loop {
        if !c.rready { break; }
        if reads >= 16 { if !c.ep_lt { hn_yield_push(idx, c.gen); } break; }
        reads++;
        let n = if c.ur_id >= 0 { ur_conn_read(c.ur_id, hn_drain_buf) } else { io_read(c.fd, hn_drain_buf) };
        if n == 0 || (n < 0 && -n != E_AGAIN) { hn_close_request(idx, 0); return; }
        if n < 0 { c.rready = false; break; }
        if c.linger_budget > 0 && !(c.ur_id >= 0 && ur_conn_tx_busy(c.ur_id)) {
            if n >= c.linger_budget { c.linger_budget = 0; hn_close_request(idx, 0); return; }
            c.linger_budget -= n;
        }
        if n < 4096 && !(c.ur_id >= 0 && ur_conn_has_rx(c.ur_id)) { c.rready = false; }
    }
    var t = (c.linger_until - ht_sec) * 1000;
    let lto: i64 = c.linger_to;
    if t > lto { t = lto; }
    hn_timer(c, idx, t);
}

// ---- worker ----
fn hn_close_idle() {
    for i in hn_conns.items.len {
        let st = hn_conns.items[i].st;
        if st == CS_KEEPALIVE { hn_close(i); }
        else if st == CS_H2 { h2_shutdown(i); }
    }
}

fn hn_close_all() {
    for i in hn_conns.items.len {
        let st = hn_conns.items[i].st;
        if st == CS_FREE { continue; }
        hn_conns.items[i].err = true;
        hn_conns.items[i].timedout = true;
        if st == CS_H2 { let h = hn_conns.items[i].h2; if h >= 0 { h2_close(h); } else { hn_close(i); } }
        else if st == CS_WAIT || st == CS_KEEPALIVE || st == CS_READ { hn_close(i); } else { hn_close_request(i, 0); }
    }
}

fn hn_exit() {
    if EXT_ACTIVE { ext_worker_exit(); }
    if !ccf.master { http_unlink_unix(); }
    up_ka_close_all();
    hl_flush();
    hl_buf_flush_all();
    if ur_active { ur_submit_now(); ur_deinit(); }
    elog(L_NOTICE, "exit");
    exit(0);
}

fn hn_signals(sfd: i32) {
    loop {
        let si = proc_read_siginfo(sfd);
        if si.signo == 0 { break; }
        if si.signo == 3 {
            if !hn_exiting {
                elog(L_NOTICE, "gracefully shutting down");
                proc_set_title("nginx: worker process is shutting down");
                hn_exiting = true;
                if ccf.shutdown_timeout_ms > 0 { hn_shutdown_at = ht_mono + ccf.shutdown_timeout_ms; }
                // Drain any queued QUIC ACKs/packets from shared listeners before migrating to drain_fd and closing them.
                for &s, si in hc_socks { if s.fd >= 0 && s.quic { q_udp_recv(si); } }
                q_shutdown(hn_ep, TOK_QDRAIN);
                hn_listen_ctl(false);
                ss_shutdown();
                for &s, si in hc_socks { if s.fd >= 0 && !(s.quic && q_sock_needed(si)) { io_close(s.fd as i32); s.fd = -1; } }
                hn_close_idle();
                up_ka_close_all();
            }
        } else if si.signo == 15 || si.signo == 2 {
            hl_flush();
            hl_buf_flush_all();
            elog(L_NOTICE, "exiting");
            hn_exit();
        } else if si.signo == 10 {
            elog(L_NOTICE, "reopening logs");
            hl_flush();
            hl_buf_flush_all();
            errlog_reopen();
            http_reopen_logs();
        }
    }
}

// Max synchronous TLS handshakes per event-loop tick so a TLS handshake flood cannot starve plaintext or established traffic.
let HN_TLS_HS_BUDGET: i64 = 16;

var ur_tmp_q: u64[>..<] = [];

fn hn_yield_drain() {
    if hn_yield_q.len == 0 { return; }
    hn_yield_tmp.clear();
    for v in hn_yield_q { hn_yield_tmp.push(v); }
    hn_yield_q.clear();
    for v in hn_yield_tmp {
        let idx = (v & 0xFFFFFFFF) as i64;
        let gen = (v >> 32) as u32;
        if idx >= 0 && idx < hn_conns.items.len {
            let cw .= hn_conns.items[idx];
            if cw.st != CS_FREE && cw.gen == gen { hn_drive(idx); }
        }
    }
}

fn hn_dispatch_epoll(sfd: i32, evs: IoEvent[:], n: i32, tls_hs_left: i64&) {
    for i in (if n > 0 { n } else { 0 }) {
        if sr_pending() { sr_drain(); }
        let ev = evs[i];
        if ev.token == TOK_SIGNAL { hn_signals(sfd); continue; }
        if (ev.token & 0xFFFFFFFF00000000) == TOK_QDRAIN {
            q_drain_recv((ev.token & 0xFFFFFFFF) as i64);
            continue;
        }
        if (ev.token & 0xFFFFFFFF00000000) == TOK_LISTEN {
            let si = (ev.token & 0xFFFFFFFF) as i64;
            if hc_socks[si].quic { q_udp_recv(si); continue; }
            if hn_listening {
                if hc_socks[si].stream >= 0 {
                    if hc_socks[si].udp { hn_counter = ss_udp_recv(si, hn_counter, hn_live + ml_live + q_live); }
                    else { hn_counter = ss_accept(si, hn_counter, hn_live + ml_live + q_live); }
                }
                else if hc_socks[si].mail >= 0 { hn_counter = ml_accept(si, hn_counter, hn_live + 2 * ss_live + q_live); }
                else { hn_accept(si); }
            }
            continue;
        }
        if ss_token(ev.token) { ss_event(ev.token, ev.events); continue; }
        if (ev.token & TOK_MAIL) != 0 { ml_event(ev.token, ev.events); continue; }
        if (ev.token & TOK_UP) != 0 { up_event(ev.token, ev.events); continue; }
        if (ev.token & TOK_KA) != 0 { up_ka_event(ev.token); continue; }
        if (ev.token & TOK_RS) != 0 { up_rs_event(ev.token, ev.events); continue; }
        let idx = (ev.token & 0xFFFFFFFF) as i64;
        let gen = (ev.token >> 32) as u32;
        if idx >= hn_conns.items.len { continue; }
        var c .= hn_conns.items[idx];
        if c.st == CS_FREE || c.gen != gen || c.ur_id >= 0 { continue; }
        if c.ep_lt && c.st == CS_WAIT && (c.ssl_hs || (!c.tls_on && !c.ssl_plain && hc_addrs[c.addr].ssl)) {
            if tls_hs_left <= 0 { continue; }
            tls_hs_left--;
        }
        if c.ep_lt && (ev.events & EPOLLRDHUP) != 0 { c.rdhup_seen = true; }
        if (ev.events & (EPOLLIN | EPOLLRDHUP | EPOLLERR_ | EPOLLHUP_)) != 0 { c.rready = true; }
        if c.ssl != 0 && tl_nw > 0 && tl_xwait(c.ssl) != 0 { c.rready = true; }   // a TLS read that waited for writable
        hn_drive(idx);
    }
}

fn hn_dispatch_cqes(sfd: i32, evs: IoEvent[:], cqes: UrCqe[:], nc: i32) -> bool {
    var did_work = false;
    var tls_hs_left: i64 = HN_TLS_HS_BUDGET;
    ur_set_rx_tight(hn_live >= 2048);
    let n = if nc > 0 { nc } else { 0 };
    // Pre-drain any completed UR_TAG_LOG CQE before dispatching requests so mid-batch hl_flush() -> ur_log_drain()
    // can never deadlock waiting for a LOG completion already reaped into cqes[].
    if ur_log_busy {
        for i in n {
            if ur_ud_tag(cqes[i].ud) == UR_TAG_LOG {
                ur_log_complete(cqes[i].res);
                cqes[i].ud = UR_TAG_IGNORE;
                if hl_batch.len > 0 { did_work = true; }
            }
        }
    }
    for i in n {
        if sr_pending() { sr_drain(); }
        let cqe = cqes[i];
        let tag = ur_ud_tag(cqe.ud);
        if tag == UR_TAG_IGNORE { continue; }
        if tag == UR_TAG_EP {
            did_work = true;
            ur_ep_armed = false;
            var ep_rounds = 0;
            while ep_rounds < 8 {
                ep_rounds++;
                let ne = io_epoll_wait(hn_ep, evs, 0);
                if ne <= 0 { break; }
                hn_dispatch_epoll(sfd, evs, ne, tls_hs_left);
                if ne < 512 || tls_hs_left <= 0 { break; }
            }
            continue;
        }
        let idx = ur_ud_idx(cqe.ud);
        let gen = ur_ud_gen(cqe.ud);
        if tag == UR_TAG_ACCEPT {
            did_work = true;
            let more = (cqe.flags & UR_CQE_MORE) != 0;
            if !more && idx >= 0 && idx < ur_listen_armed.len { ur_listen_armed[idx] = false; }
            if !hn_listening || idx < 0 || idx >= hc_socks.len || hc_socks[idx].fd < 0 {
                if cqe.res >= 0 { ur_close_fd_now(cqe.res, false); }
                continue;
            }
            if cqe.res < 0 {
                let e = -(cqe.res as i64);
                if e == 125 { continue; }   // ECANCELED
                if e != E_AGAIN {
                    let level = if e == 103 { 4 } else if e == 24 || e == 23 { 3 } else { 2 };
                    hn_core_error(level, e, "accept4() failed");
                    if e == 24 || e == 23 { hn_accept_off_until = ht_mono + 500; hn_listen_ctl(false); continue; }
                }
            } else {
                var pa: u8[24] = [0; 24];
                var got_peer = false;
                if ur_eager_peer { got_peer = ur_peer_any(cqe.res, pa) == 0; }
                if !got_peer {
                    let xa = hc_xa(hc_addrs[hc_socks[idx].first_addr].addr);
                    pa[0] = if xa >= 0 { hc_xaddrs[xa].fam as! u8 } else { 4 };
                }
                hn_accept_fd(idx, cqe.res, pa, true, got_peer || ur_eager_peer || pa[0] == 1);
            }
            if !more && hn_listening && hc_socks[idx].fd >= 0 && !ur_listen_armed[idx] {
                if ur_prep_accept_multi(hc_socks[idx].fd as! i32, ur_ud(UR_TAG_ACCEPT, 0, idx)) == 0 {
                    ur_listen_armed[idx] = true;
                } else {
                    ur_listen_retry = true;
                }
            }
            continue;
        }
        if tag == UR_TAG_RECV {
            did_work = true;
            let has_buf = (cqe.flags & UR_CQE_BUFFER) != 0;
            let bid = (cqe.flags >> 16) as! i32;
            let more = (cqe.flags & UR_CQE_MORE) != 0;
            if idx < 0 || idx >= hn_conns.items.len {
                if has_buf { ur_pbuf_recycle(bid); }
                continue;
            }
            var c .= hn_conns.items[idx];
            if c.st == CS_FREE || c.gen != gen || c.ur_id != (idx as! i32) {
                if has_buf { ur_pbuf_recycle(bid); }
                continue;
            }
            var u .= ur_conns[idx];
            if !more { u.flags = u.flags & (~(URF_RX_ARMED | URF_RX_CANCELING)); }
            if cqe.res == -105 {
                // -ENOBUFS: provided buffer ring temporarily empty; re-arm with priority for newly accepted sockets
                if has_buf { ur_pbuf_recycle(bid); }
                if c.requests == 0 { ur_rearm_push_prio(idx, gen); } else { ur_rearm_push(idx, gen); }
                continue;
            }
            if cqe.res == -125 {
                if has_buf { ur_pbuf_recycle(bid); }
                if (u.flags & (URF_RX_ARMED | URF_EOF)) == 0 && u.err == 0 && (u.rx_len - u.rx_pos) < ur_rx_low_cur {
                    ur_conn_arm_recv(idx);
                }
                continue;
            }
            if cqe.res < 0 {
                if has_buf { ur_pbuf_recycle(bid); }
                u.err = cqe.res;
                c.rready = true;
                hn_drive(idx);
                continue;
            }
            if cqe.res == 0 {
                if has_buf { ur_pbuf_recycle(bid); }
                u.flags = u.flags | URF_EOF;
                c.rready = true;
                hn_drive(idx);
                continue;
            }
            if !has_buf { continue; }
            // Zero-copy discard for lingering sockets: never spill discarded flood bytes into ur_rx_mem.
            if c.st == CS_LINGER {
                ur_pbuf_recycle(bid);
                if c.linger_until <= ht_sec {
                    hn_close_request(idx, 0);
                    continue;
                }
                if c.linger_budget >= 0 && !ur_conn_tx_busy(idx) {
                    if cqe.res >= c.linger_budget {
                        c.linger_budget = 0;
                        hn_close_request(idx, 0);
                        continue;
                    }
                    c.linger_budget -= cqe.res;
                }
                if (u.flags & (URF_RX_ARMED | URF_EOF)) == 0 && u.err == 0 {
                    ur_conn_arm_recv(idx);
                }
                let lto = c.linger_to;
                var t = (c.linger_until - ht_sec) * 1000;
                if t > lto { t = lto; }
                let when = ht_mono + t;
                c.deadline = when;
                if c.tq == 0 || when < c.tq { hn_timer(c, idx, t); }
                continue;
            }
            // Coalesce contiguous RECV CQEs for the same connection into one hn_drive() pass.
            // Uses adaptive per-connection watermarks (ur_rx_high_cur / ur_rx_low_cur) to bound aggregate RSS.
            let next_same = (i + 1 < nc) && (cqes[i + 1].ud == cqe.ud) && (cqes[i + 1].res > 0)
                && ((cqes[i + 1].flags & UR_CQE_BUFFER) != 0)
                && ((u.rx_len - u.rx_pos) + cqe.res < ur_rx_high_cur);
            if next_same {
                let hint = (u.rx_len - u.rx_pos) + cqe.res + cqes[i + 1].res;
                ur_spill_pbuf_cap(idx, bid, 0, cqe.res, if hint > ur_rx_high_cur { ur_rx_high_cur } else { hint });
                ur_pbuf_recycle(bid);
                continue;
            }
            if u.rx_len > u.rx_pos {
                ur_spill_pbuf(idx, bid, 0, cqe.res);
                ur_pbuf_recycle(bid);
                c.rready = true;
                hn_drive(idx);
            } else {
                ur_cur_idx = idx;
                ur_cur_gen = gen;
                ur_cur_bid = bid;
                ur_cur_pos = 0;
                ur_cur_len = cqe.res;
                c.rready = true;
                hn_drive(idx);
                if ur_cur_pos < ur_cur_len {
                    var c2 .= hn_conns.items[idx];
                    if c2.st != CS_FREE && c2.gen == gen && c2.ur_id == (idx as! i32) {
                        if c2.st == CS_LINGER {
                            let rem = ur_cur_len - ur_cur_pos;
                            if c2.linger_budget >= 0 && !ur_conn_tx_busy(idx) {
                                if rem >= c2.linger_budget { c2.linger_budget = 0; hn_close_request(idx, 0); }
                                else { c2.linger_budget -= rem; }
                            }
                        } else {
                            ur_spill_pbuf(idx, bid, ur_cur_pos, ur_cur_len - ur_cur_pos);
                        }
                    }
                }
                ur_cur_idx = -1;
                ur_cur_bid = -1;
                ur_cur_pos = 0;
                ur_cur_len = 0;
                ur_pbuf_recycle(bid);
            }
            let c3 .= hn_conns.items[idx];
            if c3.st != CS_FREE && c3.gen == gen && c3.ur_id == (idx as! i32) {
                var u2 .= ur_conns[idx];
                let pend = u2.rx_len - u2.rx_pos;
                if pend >= ur_rx_high_cur && (u2.flags & (URF_RX_ARMED | URF_RX_CANCELING)) == URF_RX_ARMED {
                    if ur_prep_cancel_ud(ur_ud(UR_TAG_RECV, gen, idx)) == 0 {
                        u2.flags = u2.flags | URF_RX_CANCELING;
                    }
                } else if pend < ur_rx_low_cur && (u2.flags & (URF_RX_ARMED | URF_EOF)) == 0 && u2.err == 0 {
                    ur_conn_arm_recv(idx);
                }
            }
            continue;
        }
        if tag == UR_TAG_SEND {
            let widx = ur_tx_complete(idx, gen, cqe.res);
            if widx >= 0 && widx < hn_conns.items.len {
                var cw .= hn_conns.items[widx];
                if cw.st != CS_FREE && cw.ur_id == (widx as! i32) {
                    did_work = true;
                    hn_drive(widx);
                }
            }
            continue;
        }
        if tag == UR_TAG_POLLOUT {
            did_work = true;
            if idx >= 0 && idx < hn_conns.items.len {
                var cp .= hn_conns.items[idx];
                if cp.st != CS_FREE && cp.gen == gen && cp.ur_id == (idx as! i32) {
                    ur_conns[idx].flags = ur_conns[idx].flags & (~URF_PO_ARMED);
                    if cqe.res != -125 {
                        hn_drive(idx);
                    }
                }
            }
            continue;
        }
        if tag == UR_TAG_LOG {
            ur_log_complete(cqe.res);
            if hl_batch.len > 0 { did_work = true; }
            continue;
        }
    }
    if ur_rearm_pending() {
        did_work = true;
        var budget = UR_REARM_BUDGET;
        var prio_budget = if ur_rearm_head < ur_rearm_q.len { UR_REARM_PRIO_BUDGET } else { budget };
        while ur_rearm_prio_head < ur_rearm_prio_q.len && prio_budget > 0 && budget > 0 {
            let v = ur_rearm_prio_q[ur_rearm_prio_head];
            ur_rearm_prio_head++;
            let idx = ur_ud_idx(v);
            let gen = ur_ud_gen(v);
            if idx >= 0 && idx < ur_conns.len && ur_conns[idx].gen == gen {
                ur_conns[idx].flags = ur_conns[idx].flags & (~URF_REARM_Q);
            }
            if idx >= 0 && idx < hn_conns.items.len {
                let cr .= hn_conns.items[idx];
                if cr.st != CS_FREE && cr.gen == gen && cr.ur_id == (idx as! i32) {
                    ur_conn_arm_recv(idx);
                    prio_budget--;
                    budget--;
                }
            }
        }
        if ur_rearm_prio_head == ur_rearm_prio_q.len {
            ur_rearm_prio_q.clear();
            ur_rearm_prio_head = 0;
        } else if ur_rearm_prio_head >= 1024 && ur_rearm_prio_head * 2 >= ur_rearm_prio_q.len {
            let rem = ur_rearm_prio_q.len - ur_rearm_prio_head;
            ur_rearm_prio_q[..rem].move_from(ur_rearm_prio_q[ur_rearm_prio_head..]);
            ur_rearm_prio_q.resize(rem);
            ur_rearm_prio_head = 0;
        }
        while ur_rearm_head < ur_rearm_q.len && budget > 0 {
            let v = ur_rearm_q[ur_rearm_head];
            ur_rearm_head++;
            let idx = ur_ud_idx(v);
            let gen = ur_ud_gen(v);
            if idx >= 0 && idx < ur_conns.len && ur_conns[idx].gen == gen {
                ur_conns[idx].flags = ur_conns[idx].flags & (~URF_REARM_Q);
            }
            if idx >= 0 && idx < hn_conns.items.len {
                let cr .= hn_conns.items[idx];
                if cr.st != CS_FREE && cr.gen == gen && cr.ur_id == (idx as! i32) {
                    ur_conn_arm_recv(idx);
                    budget--;
                }
            }
        }
        if ur_rearm_head == ur_rearm_q.len {
            ur_rearm_q.clear();
            ur_rearm_head = 0;
        } else if ur_rearm_head >= 1024 && ur_rearm_head * 2 >= ur_rearm_q.len {
            let rem = ur_rearm_q.len - ur_rearm_head;
            ur_rearm_q[..rem].move_from(ur_rearm_q[ur_rearm_head..]);
            ur_rearm_q.resize(rem);
            ur_rearm_head = 0;
        }
    }
    if ur_tx_waiters.len > 0 && ur_tx_free.len > 0 {
        did_work = true;
        ur_tmp_q.clear();
        for v in ur_tx_waiters { ur_tmp_q.push(v); }
        ur_tx_waiters.clear();
        var k: i64 = 0;
        while k < ur_tmp_q.len {
            let v = ur_tmp_q[k];
            k++;
            if ur_tx_free.len == 0 { ur_tx_waiters.push(v); continue; }
            let idx = ur_ud_idx(v);
            let gen = ur_ud_gen(v);
            if idx >= 0 && idx < hn_conns.items.len {
                var cw .= hn_conns.items[idx];
                if cw.st != CS_FREE && cw.gen == gen && cw.ur_id == (idx as! i32) {
                    ur_conns[idx].flags = ur_conns[idx].flags & (~URF_TX_WAKE);
                    hn_drive(idx);
                }
            }
        }
    }
    if ur_wake_q.len > 0 {
        did_work = true;
        ur_tmp_q.clear();
        for v in ur_wake_q { ur_tmp_q.push(v); }
        ur_wake_q.clear();
        for v in ur_tmp_q {
            let idx = ur_ud_idx(v);
            let gen = ur_ud_gen(v);
            if idx >= 0 && idx < hn_conns.items.len {
                let cw .= hn_conns.items[idx];
                if cw.st != CS_FREE && cw.gen == gen && cw.ur_id == (idx as! i32) {
                    hn_drive(idx);
                }
            }
        }
    }
    return did_work || ur_tx_dirty.len > 0 || ur_tx_has_closing;
}

// The worker's event loop (replaces ngx_worker_process_cycle's ngx_process_events_and_timers).
fn http_worker_loop(sfd: i32) {
    ht_tick();
    // logs opened by the master before a USR1 rotation would otherwise be inherited by respawned workers
    http_reopen_logs();
    hl_buf_reset();
    // "listen ... reuseport": keep only this worker's own socket and close the other N-1 inherited fds
    // so reducing worker_processes on SIGHUP never leaves dead SO_REUSEPORT sockets open in draining workers.
    for &s in hc_socks {
        if s.rp_n > 0 {
            let mine = hc_worker_index % s.rp_n;
            s.fd = hc_rpfds[s.rp_start + mine];
            for k in s.rp_n {
                if k != mine { io_close(hc_rpfds[s.rp_start + k] as i32); }
            }
        }
    }
    hn_ep = io_epoll_create();
    up_ep = hn_ep;
    uz_init_worker();
    ml_ep = hn_ep;
    ss_ep = hn_ep;
    pf_fr_clear();
    // Eagerly capture peer addr on io_uring accept only when access_log or info/debug error_log is active
    // (preserves client IP on immediate peer RST); otherwise load lazily on demand via cn_ensure_peer().
    ur_eager_peer = ccf.errlog_level <= 1;
    for &x in core_xlogs { if x.level <= 1 { ur_eager_peer = true; } }
    for &t in core_sl { if t.level <= 1 { ur_eager_peer = true; } }
    for &e in hc_errlogs { if e.level >= 7 { ur_eager_peer = true; } }
    for &L in hc_locs { if !L.alog_off { ur_eager_peer = true; } }
    ur_init();
    hn_listen_ctl(true);
    let _ = trim_memory();
    io_epoll_ctl(hn_ep, 1, sfd, TOK_SIGNAL, EPOLLIN);
    var evs: IoEvent[512] = [IoEvent { token: 0, events: 0, rsv: 0 }; 512];
    var cqes: UrCqe[512] = [UrCqe { ud: 0, res: 0, flags: 0 }; 512];
    var hn_trim_at: i64 = ht_mono;
    var ur_send_streak: i64 = 0;
    var hn_force_exit = false;
    loop {
        if ur_active && ur_listen_retry && hn_listening && !hn_exiting {
            ur_listen_retry = false;
            hn_listen_ctl(true);
        }
        let ur_more = ur_active && (ur_deferred_cqes.len > 0 || ur_wake_q.len > 0 || ur_rearm_pending() || ur_listen_retry
            || ur_tx_dirty.len > 0 || ur_tx_has_closing
            || (ur_tx_waiters.len > 0 && ur_tx_free.len > 0)
            || (hn_exiting && (ur_closeq.len > 0 || ur_log_busy)));
        let wait_ms = if h3_pending() || ur_more || hn_yield_q.len > 0 { 0 } else { ext_timer_wait(hl_timer_wait(q_timer_wait(to_timer_wait(ss_timer_wait(sr_timer_wait(ml_timer_wait(up_timer_wait(hn_timer_wait())))))))) };
        if ur_active {
            if ur_deferred_cqes.len > 0 {
                var ntake: i64 = ur_deferred_cqes.len;
                if ntake > 512 { ntake = 512; }
                for k in ntake { cqes[k] = ur_deferred_cqes[k]; }
                if ntake < ur_deferred_cqes.len {
                    let rem = ur_deferred_cqes.len - ntake;
                    ur_deferred_cqes[..rem].move_from(ur_deferred_cqes[ntake..]);
                    ur_deferred_cqes.resize(rem);
                } else {
                    ur_deferred_cqes.clear();
                }
                ht_tick();
                let _ = hn_dispatch_cqes(sfd, evs, cqes, ntake as! i32);
                ur_send_streak = 0;
            } else {
                if !ur_ep_armed {
                    if ur_prep_poll_one(hn_ep, EPOLLIN, ur_ud(UR_TAG_EP, 0, 0)) == 0 { ur_ep_armed = true; }
                }
                let nc = ur_submit_wait(cqes, wait_ms);
                ht_tick();
                let did_work = hn_dispatch_cqes(sfd, evs, cqes, nc);
                if !did_work && nc > 0 && wait_ms > 0 && !hn_exiting && hl_batch.len == 0 && ur_tx_dirty.len == 0 && !ur_tx_has_closing && ur_send_streak < 8 && !sr_pending() && !h2_pending() && !h3_pending() {
                    ur_send_streak++;
                    continue;
                }
                ur_send_streak = 0;
            }
        } else {
            let n = io_epoll_wait(hn_ep, evs, wait_ms);
            ht_tick();
            var ep_tls_hs: i64 = HN_TLS_HS_BUDGET;
            hn_dispatch_epoll(sfd, evs, n, ep_tls_hs);
        }
        if hn_yield_q.len > 0 { hn_yield_drain(); }
        if sr_pending() { sr_drain(); }
        if h2_pending() { h2_run_posted(); }
        if h3_pending() { h3_run_posted(); }
        hn_run_timers();
        up_run_timers();
        ml_run_timers();
        ss_run_timers();
        sr_run_timers();
        to_run_timers();
        q_run_timers();
        hl_run_timers();
        if to_ready.len > 0 { to_drain(); }
        if up_rs_mail.len > 0 { ml_rs_drain(); }
        if up_rs_ocsp.len > 0 { to_rs_drain(); }
        if sr_pending() { sr_drain(); }
        if h2_pending() { h2_run_posted(); }
        if h3_pending() { h3_run_posted(); }
        if EXT_ACTIVE { ext_timer_tick(ht_mono); }
        if hn_accept_off_until > 0 && ht_mono >= hn_accept_off_until && !hn_exiting {
            hn_accept_off_until = 0;
            hn_listen_ctl(true);
        }
        if ur_active {
            let has_close = pf_closeq.len > 0 || ur_closeq.len > 0 || ur_tx_has_closing || hn_exiting;
            if has_close {
                if hl_batch.len > 0 { ur_tx_flush_live(); }
                hl_flush();
                pf_close_queued();
                ur_tx_flush_dirty();
            } else {
                hl_flush_async();
                ur_tx_flush_dirty();
            }
        } else {
            hl_flush();
            pf_close_queued();
        }
        let all_idle = hn_live == 0 && ml_live == 0 && ss_live == 0 && q_live == 0;
        if ht_mono - hn_trim_at >= 5000
            || (all_idle && (hn_mem_freed >= 262144 || tl_pmem_freed >= 262144 || ur_rx_freed >= 262144)) {
            hn_trim_at = ht_mono;
            hn_mem_trim(all_idle);
            tl_mem_trim(all_idle);
            ur_mem_trim(all_idle);
            if all_idle { trim_memory(); io_malloc_trim(); }
        }
        if hn_exiting {
            if hn_shutdown_at > 0 && ht_mono >= hn_shutdown_at {
                hn_shutdown_at = 0;
                hn_close_all();
                ml_close_all();
                ss_close_all();
                q_close_all();
                hl_flush();
                hl_buf_flush_all();
                pf_close_queued();
                if ur_active { ur_abort_all(); }
                hn_force_exit = true;
            }
            if q_live == 0 {
                for &s in hc_socks { if s.quic && s.fd >= 0 { io_epoll_ctl(hn_ep, 2, s.fd as i32, 0, 0); io_close(s.fd as i32); s.fd = -1; } }
            }
            if hn_live == 0 && ml_live == 0 && ss_live == 0 && q_live == 0
                && (hn_force_exit || !ur_active || ur_all_tx_idle()) {
                elog(L_NOTICE, "exiting");
                hn_exit();
            }
        }
    }
}

// ngx_drain_connections: when worker_connections are exhausted, close up to 32 reusable connections
// (waiting for a request, keepalive, lingering close).
var hn_drain_logged: i64 = 0;
fn hn_drain() {
    var n = 0;
    for i in hn_conns.items.len {
        if n >= 32 { break; }
        let st = hn_conns.items[i].st;
        if st == CS_WAIT || st == CS_KEEPALIVE { hn_close(i); n++; }
        else if st == CS_LINGER { hn_close_request(i, 0); n++; }
    }
    if n > 0 && hn_drain_logged != ht_sec {
        hn_drain_logged = ht_sec;
        hn_core_error(5, -1, str(ccf.worker_connections, " worker_connections are not enough, reusing connections"));
    }
}

// A connection handed over by the stream pass module (ngx_stream_pass_handler -> ngx_http_init_connection): fd
// (with its TLS connection, 0 none) arrives on socket si as if accepted there; local is the pass address (24-byte raw).
fn hn_adopt_raw(si: i64, fd: i32, pa: u8[24], number: i64, ssl: u64, lraw: u8[24]) {
    let idx = hn_conn_alloc();
    var c .= hn_conns.items[idx];
    c.gen = pf_next_gen(idx);
    c.fd = fd;
    c.st = CS_WAIT;
    c.pfam = pa[0];
    c.peer_port = ((pa[2] as i64) << 8) | pa[3];
    if c.pfam == 4 { c.peer = ((pa[4] as u32) << 24) | ((pa[5] as u32) << 16) | ((pa[6] as u32) << 8) | pa[7]; }
    else if c.pfam == 6 { for k in 16 { c.peer6[k] = pa[4 + k]; } }
    c.sock = si;
    c.number = number;
    c.start_ms = ht_mono;
    c.ssl = ssl;
    c.tls_on = ssl != 0;
    st_add(0, 1); st_add(8, 1); st_add(24, 1);
    st_class(c, 3);
    let s .= hc_socks[si];
    c.addr = s.first_addr;
    c.lfam = lraw[0];
    c.lport = ((lraw[2] as i64) << 8) | lraw[3];
    if c.lfam == 4 {
        c.laddr = ((lraw[4] as u32) << 24) | ((lraw[5] as u32) << 16) | ((lraw[6] as u32) << 8) | lraw[7];
    } else if c.lfam == 6 {
        for k in 16 { c.laddr6[k] = lraw[4 + k]; }
    }
    c.has_local = true;
    if s.n_addrs > 1 {
        var wild = -1;
        var exact = -1;
        if c.lfam == 6 {
            for &a, ai in hc_addrs {
                if a.sock != si { continue; }
                let xi = hc_xa(a.addr);
                if xi < 0 || hc_xaddrs[xi].fam != 6 { continue; }
                if hc_xaddrs[xi].a6 == c.laddr6 { exact = ai; }
                if hc_is_v6_wild(a.addr) { wild = ai; }
            }
        } else {
            for &a, ai in hc_addrs {
                if a.sock != si { continue; }
                if a.addr == c.laddr { exact = ai; }
                if a.addr == 0 { wild = ai; }
            }
        }
        c.addr = if exact >= 0 { exact } else if wild >= 0 { wild } else { s.first_addr };
    }
    hn_live++;
    ur_set_rx_tight(hn_live >= 2048);
    let token = ((c.gen as u64) << 32) | (idx as u64);
    if c.tls_on || hc_addrs[c.addr].ssl {
        c.ep_lt = true;
        c.ep_added = true;
        c.ep_mask = EPOLLIN | EPOLLRDHUP;
        io_epoll_ctl(hn_ep, 3, fd, token, c.ep_mask);
    } else {
        io_epoll_ctl(hn_ep, 3, fd, token, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
    }
    c.rready = true;
    let def = hc_addrs[c.addr].def_srv;
    hn_timer(c, idx, hc_srvs[def].client_header_timeout);
    hn_drive(idx);
}
fn hn_adopt(si: i64, fd: i32, pa: u8[24], number: i64, ssl: u64, laddr: u32, lport: i64) {
    var lraw: u8[24] = [0; 24];
    lraw[0] = 4;
    lraw[2] = ((lport >> 8) & 255) as u8;
    lraw[3] = (lport & 255) as u8;
    lraw[4] = ((laddr >> 24) & 255) as u8;
    lraw[5] = ((laddr >> 16) & 255) as u8;
    lraw[6] = ((laddr >> 8) & 255) as u8;
    lraw[7] = (laddr & 255) as u8;
    hn_adopt_raw(si, fd, pa, number, ssl, lraw);
}

// Connections whose client certificate check (ssl_ocsp) ended while they waited.
fn to_drain() {
    var k = 0;
    while k < to_ready.len {
        let rd = to_ready[k];
        k++;
        if rd.kind == 1 { ht_ocsp_resume(rd.idx, rd.gen); }
        else if rd.kind == 2 { st_ocsp_resume(rd.idx, rd.gen); }
        else if rd.kind == 3 { q_ocsp_resume(rd.idx, rd.gen); }
        else if rd.kind == 4 { mt_ocsp_resume(rd.idx, rd.gen); }
    }
    to_ready.clear();
}

// ---- pipelined HTTP/1.1: responses of requests already in the input buffer leave together ----
// A response is held (appended to the pending output, counted as sent) when the connection stays open, the
// response is entirely in memory, and the next request's head is already buffered complete, so the request
// after it is answered in the same pass. The first response that cannot be held is appended after the held
// ones and the writer sends all of them in one write. Held bytes stay at the front of the pending output until
// they are out: every writer (hn_continue_write, the upstream engine) appends behind them and counts them as
// already sent (pf_sent); a request that has to wait (upstream, subrequest, delay) sends what the socket takes
// and the rest as the client drains it; a close or lingering close waits for them in CS_HFLUSH (NGINX had sent
// those responses before it read the next request). Nothing is held in front of a request with an Expect
// header: its 100 Continue is written directly.
let PF_HOLD_MAX = 16384;
fn pf_can_hold(c: Conn&, r: Req&, add: i64, paced: bool) -> bool {
    if paced || c.h2s >= 0 || c.h3s >= 0 || !r.keepalive || hn_exiting || r.discard_body || r.lingering_close || r.sr >= 0 || c.sx >= 0 { return false; }
    if (ho_kind != 0 && ho_kind != 1) || c.bf_on || c.mp_on || c.ffd >= 0 || c.close_when_sent { return false; }
    if c.ob_len - c.ob_pos + add > PF_HOLD_MAX || c.in_pos >= c.ib_len { return false; }
    if hc_locs[r.loc].post_action.len > 0 || hc_locs[r.loc].ka_timeout <= 0 { return false; }
    // the next request's head is complete in the buffer
    let b = hn_mem.items[c.ib_off + c.in_pos..c.ib_off + c.ib_len];
    var i = 0;
    while i + 1 < b.len {
        if b[i] == 10 {
            let x = b[i + 1];
            if x == 10 || (x == 13 && i + 2 < b.len && b[i + 2] == 10) { return true; }
            if x == 'E' || x == 'e' { return false; }   // Expect: its 100 Continue cannot wait behind held bytes
        }
        i++;
    }
    return false;
}

fn pf_ob_append(c: Conn&, a: const u8[:], b: const u8[:]) {
    if c.ob_pos == c.ob_len { c.ob_pos = 0; c.ob_len = 0; }
    let at = c.ob_len;
    hn_grow(c.ob_off, c.ob_cap, at + a.len + b.len);
    hn_mem.items[c.ob_off + at..c.ob_off + at + a.len].move_from(a);
    hn_mem.items[c.ob_off + at + a.len..c.ob_off + at + a.len + b.len].move_from(b);
    c.ob_len = at + a.len + b.len;
}

// Sends the held bytes: 1 all out, 0 the socket is full (the rest stays in front of the pending output), -1 error.
fn pf_flush_held(c: Conn&) -> i64 {
    while c.held > 0 {
        var end = c.ob_pos + c.held;
        if end > c.ob_len { end = c.ob_len; }
        if end <= c.ob_pos { c.held = 0; break; }
        let n = hn_wr(c, hn_mem.items[c.ob_off + c.ob_pos..c.ob_off + end]);
        if n < 0 { if -n == E_AGAIN { return 0; } return -1; }
        if n == 0 { return 0; }
        c.ob_pos += n;
        c.held -= n;
    }
    if c.ob_pos == c.ob_len { c.ob_pos = 0; c.ob_len = 0; }
    return 1;
}

// n bytes of the pending output went out: the held ones were counted by their own requests.
fn pf_sent(c: Conn&, n: i64) {
    let h = if n < c.held { n } else { c.held };
    c.held -= h;
    c.sent += n - h;
}

// A close with held bytes: they go out first (NGINX sent those responses before it read the next request).
// true: the connection waits in CS_HFLUSH and closes once they are out.
fn pf_close_held(idx: i64) -> bool {
    var c .= hn_conns.items[idx];
    if c.err || c.timedout || c.st == CS_HFLUSH || c.h2s >= 0 || c.h3s >= 0 || c.h2 >= 0 || c.fd < 0 { c.held = 0; return false; }
    let rc = pf_flush_held(c);
    if rc != 0 {
        c.held = 0;
        if c.held_after == 2 { c.timedout = true; }
        return false;
    }
    pf_enter_hflush(idx);
    return true;
}

fn pf_enter_hflush(idx: i64) {
    var c .= hn_conns.items[idx];
    if c.up >= 0 { up_release(idx); }
    if c.sx >= 0 { sr_free_conn(idx); }
    c.ob_len = c.ob_pos + c.held;   // what the closing request still had pending goes nowhere, as with the close
    c.st = CS_HFLUSH;
    let hloc = if c.ri >= 0 { cq(c).loc }
        else if c.held_loc >= 0 { c.held_loc as i64 }
        else { hc_srvs[hc_addrs[c.addr].def_srv].loc };
    hn_timer(c, idx, hc_locs[hloc].send_timeout);
    hn_tls_ep_sync(idx);
}

fn pf_hflush_event(idx: i64) -> bool {
    var c .= hn_conns.items[idx];
    let rc = pf_flush_held(c);
    if rc == 0 { return false; }
    hn_untimer(c);
    if rc < 0 { c.err = true; c.held = 0; c.held_loc = -1; hn_close(idx); return false; }
    if c.held_after == 3 {
        let hloc = if c.held_loc >= 0 { c.held_loc as i64 }
            else { hc_srvs[if c.ssl_srv >= 0 { c.ssl_srv } else { hc_addrs[c.addr].def_srv }].loc };
        c.held_after = 0;
        c.held_loc = -1;
        let tight = hn_live >= 1024;
        if (c.ob_cap > 16384 || (tight && c.ob_cap > 0)) && c.held == 0 && c.ob_pos == c.ob_len {
            hn_free_run(c.ob_off, c.ob_cap); c.ob_pos = 0; c.ob_len = 0;
        }
        if c.ib_len > 0 { hn_new_request(idx, true); return true; }
        if c.ib_cap > 2048 || (tight && c.ib_cap > 0) { hn_free_run(c.ib_off, c.ib_cap); }
        let kto = hc_locs[hloc].ka_timeout;
        if hn_exiting || kto == 0 { hn_close(idx); return false; }
        c.rdhup_seen = false;
        c.st = CS_KEEPALIVE;
        if st_on { st_class(c, 3); }
        hn_timer(c, idx, kto);
        if c.rready || cn_has_pending(c) { c.rready = true; return true; }
        if hn_live >= 512 && c.ssl != 0 { tl_shed_buffers(c.ssl); }
        return false;
    }
    c.held_loc = -1;
    if c.held_after == 1 { c.held_after = 0; hn_set_lingering(idx); return false; }
    if c.held_after == 2 { c.timedout = true; }
    hn_close(idx);
    return false;
}
