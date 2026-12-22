// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Connection records and their byte storage. Each connection owns three runs of hn_mem, addressed by offset
// (runs move when they grow): the input buffer (request head, pipelined bytes), the request arena (decoded
// URI, arguments, response header values: every RStr of the current request) and pending output.
import std;
import slot_pool;
import slice_pool;
import core.sys;
import core.hash;
import core.uring;
import tls.tio;
import http.hreq;
import http.hsys;

let CS_FREE = 0;
let CS_WAIT = 1;        // new connection, waiting for the first request byte
let CS_READ = 2;        // reading the request line and headers
let CS_WRITE = 3;       // sending a response
let CS_DISCARD = 4;     // response sent, discarding the request body
let CS_KEEPALIVE = 5;   // idle between requests
let CS_LINGER = 6;      // lingering close
let CS_DELAY = 7;       // request parked by a phase handler (auth_delay, limit_req) until its timer fires
let CS_HFLUSH = 8;      // closing: responses of earlier pipelined requests (held bytes) go out first
let CS_H2 = 20;        // an HTTP/2 connection (http/h2.goose): frames in and out, its streams are connections of their own
let CS_H2HDR = 21;     // an HTTP/2 stream whose header block is still being received
let CS_H3HDR = 22;     // an HTTP/3 stream whose header block is still being received / QPACK-blocked
let CS_H2BODY = 23;    // an HTTP/2 stream parked waiting for inline request body DATA(END_STREAM)

struct Conn {
    fd: i32 = -1, gen: u32 = 0, st: i64 = 0,
    peer: u32 = 0, peer_port: i64 = 0,
    pfam: i64 = 4, peer6: u8[16] = [0; 16], has_peer: bool = true,   // client family: 4, 6 (peer6) or 1 (unix socket)
    lfam: i64 = 4, laddr6: u8[16] = [0; 16],                 // local address family (IPv6 in laddr6)
    laddr: u32 = 0, lport: i64 = 0, has_local: bool = false,
    sock: i64 = 0, addr: i64 = 0, number: i64 = 0, start_ms: i64 = 0, requests: i64 = 0,
    ib_off: i64 = 0, ib_cap: i64 = 0, ib_len: i64 = 0,       // input
    ab_off: i64 = 0, ab_cap: i64 = 0, ab_len: i64 = 0,       // request arena
    ob_off: i64 = 0, ob_cap: i64 = 0, ob_pos: i64 = 0, ob_len: i64 = 0,   // pending output bytes
    ffd: i32 = -1, fpos: i64 = 0, fend: i64 = 0,             // sendfile tail after the pending bytes
    // multipart/byteranges from a file: ranges hn_mp[mp_off..mp_off + mp_n], next part, file size, part head and
    // tail (request arena)
    bf_on: bool = false, bf_fd: i32 = -1, bf_pos: i64 = 0, bf_end: i64 = 0,   // a file body read through the body filters
    mp_on: bool = false, mp_off: i64 = 0, mp_n: i64 = 0, mp_next: i64 = 0, mp_total: i64 = 0, mp_base: i64 = 0, mp_bhdr: RStr = RStr {}, mp_tail: RStr = RStr {},
    sent: i64 = 0,                                           // bytes sent for the current request
    in_pos: i64 = 0,                                         // input consumed by the current request (head and body)
    cl_left: i64 = 0,                                        // request body bytes still to discard
    deadline: i64 = 0, tq: i64 = 0, timer_kind: i64 = 0,
    rready: bool = false, eof: bool = false, err: bool = false, timedout: bool = false,
    has_req: bool = false, close_when_sent: bool = false,
    up: i64 = -1,                                            // upstream context (up_pool), -1 none
    oh_off: i64 = 0, oh_cap: i64 = 0,                        // run of hn_oh: response header lines of the request
    delayed: bool = false,                                   // c->write->delayed: the timer paces limit_rate
    nodelay: bool = false,                                   // TCP_NODELAY set (at the first keepalive or upstream hand-off)
    ktls: bool = true,                                       // TLS: file ranges may go by SSL_sendfile (until tl_sendfile says no)
    held: i64 = 0,                                           // pipelined: bytes at the front of the pending output that earlier requests produced (counted already)
    held_after: i64 = 0,                                     // what follows once the held bytes are out (CS_HFLUSH): 0 close, 1 lingering close, 2 close as timed out (444), 3 resume keepalive
    held_loc: i32 = -1,                                      // matched location index for held_after == 3 (send_timeout / keepalive_timeout)
    // PROXY protocol (http/hpp.goose): the header was read (pp_done); when it carried addresses (pp_have) the run
    // pb holds the source address text, the destination address text and the TLVs
    sclass: i64 = 0,            // stub_status: the counter this connection is in (1 reading, 2 writing, 3 waiting)
    pp_done: bool = false, pp_have: bool = false, pb_off: i64 = 0, pb_cap: i64 = 0,
    pp_sl: i64 = 0, pp_dl: i64 = 0, pp_tl: i64 = 0, pp_sport: i64 = 0, pp_dport: i64 = 0,
    sx: i64 = -1,                                            // the main request's subrequest record (http/hsub.goose), -1 none
    // TLS (http/htls.goose): the connection, the server configuration it started with (session cache, tickets), the
    // server chosen by SNI (-1 none) and the regex name that chose it
    ssl: u64 = 0, ssl_t0: i64 = -1, ssl_tc: i64 = -1, ssl_srv: i64 = -1, ssl_re: u64 = 0,   // ssl_tc: the configuration of the context in use
    tls_on: bool = false,                                    // true whenever this connection (or H2/H3 stream) runs over TLS
    ssl_hs: bool = false, ssl_hs_ww: bool = false, ssl_plain: bool = false, ssl_rejected: bool = false, ssl_quiet: bool = false,
    ssl_ocspw: bool = false,                                 // the handshake is done, the client certificate check (ssl_ocsp) runs
    ep_lt: bool = false, ep_added: bool = false, rdhup_seen: bool = false, ep_mask: u32 = 0, // level-triggered EPOLLIN + on-demand EPOLLOUT for HTTP TLS sockets
    h2: i64 = -1,                                            // HTTP/2 connection record (h2_conns), -1 none
    h2s: i64 = -1,                                           // this connection is the stream h2_streams[h2s] of an HTTP/2 connection
    h3s: i64 = -1,                                           // this connection is the stream h3_streams[h3s] of an HTTP/3 connection
    ri: i64 = -1,                                            // active request slot in hn_reqs (-1 when idle)
    ur_id: i32 = -1,                                         // io_uring per-connection socket slot (core/uring.goose), -1 epoll
    th_pos: i32 = -1,                                        // intrusive index in hn_th min-heap (-1 when not queued)
    linger_until: i64 = 0,                                   // CS_LINGER deadline in ht_sec (owned by Conn so Req can be freed)
    linger_to: i64 = 5000,                                   // CS_LINGER per-read timeout (ms)
    linger_budget: i64 = -1,                                 // remaining drainable bytes in CS_LINGER (-1 unlimited for lingering_close always)
}

var hn_conns = slot_pool<Conn> {};
var hn_reqs = slot_pool<Req> {};
// Connection generations live beside the pool: alloc_index overwrites the slot (gen included), so the next
// connection in a slot (a client connection or an HTTP/2 stream) takes its generation from here, and a late event
// or timer of the previous one, whose token carries the old generation, is dropped.
// Default-valued templates: copying one is a block copy, where a literal is built field by field.
var pf_conn0 = Conn {};
var pf_req0 = Req {};

inline fn cq(c: Conn&) -> Req& { return hn_reqs.items[c.ri]; }

// Lazy peer resolution for io_uring multishot accept when access_log is off and error_log < info.
fn cn_load_peer(c: Conn&) {
    c.has_peer = true;
    if c.fd < 0 || c.pfam == 1 { return; }
    var pa: u8[24] = [0; 24];
    if ur_peer_any(c.fd, pa) == 0 {
        c.pfam = pa[0];
        c.peer_port = ((pa[2] as i64) << 8) | pa[3];
        if c.pfam == 4 { c.peer = ((pa[4] as u32) << 24) | ((pa[5] as u32) << 16) | ((pa[6] as u32) << 8) | pa[7]; }
        else if c.pfam == 6 { for k in 16 { c.peer6[k] = pa[4 + k]; } }
    }
}
inline fn cn_ensure_peer(c: Conn&) {
    if !c.has_peer { cn_load_peer(c); }
}
fn hn_req_alloc(c: Conn&) -> i64 {
    if c.ri >= 0 { hn_reqs.items[c.ri] = pf_req0; return c.ri; }
    var ri: i64 = 0;
    if hn_reqs.free_slots.len != 0 { ri = hn_reqs.free_slots.pop(); hn_reqs.items[ri] = pf_req0; }
    else { ri = hn_reqs.items.len; hn_reqs.items.push(pf_req0); }
    c.ri = ri;
    return ri;
}
fn hn_req_free(c: Conn&) {
    if c.ri >= 0 { hn_reqs.free(c.ri); c.ri = -1; }
}
var pf_cgen: u32[>..<] = [];
fn pf_next_gen(idx: i64) -> u32 {
    while pf_cgen.len <= idx { pf_cgen.push(0); }
    var g = (pf_cgen[idx] + 1) & 0x0fffffff;
    if g == 0 { g = 1; }
    pf_cgen[idx] = g;
    return g;
}

// FIFO free-slot queue for hn_conns so freed slots are not immediately LIFO-reused.
var hn_free_q: i64[>..<] = [];
var hn_free_head: i64 = 0;
var hn_yield_q: u64[>..<] = [];
var hn_yield_tmp: u64[>..<] = [];

fn hn_yield_push(idx: i64, gen: u32) {
    let tok = ((gen as u64) << 32) | (idx as u64);
    if hn_yield_q.len > 0 && hn_yield_q[hn_yield_q.len - 1] == tok { return; }
    hn_yield_q.push(tok);
}

inline fn hn_conn_alloc() -> i64 {
    var idx: i64 = 0;
    if hn_free_head < hn_free_q.len {
        idx = hn_free_q[hn_free_head];
        hn_free_head++;
        if hn_free_head == hn_free_q.len {
            hn_free_q.clear();
            hn_free_head = 0;
        } else if hn_free_head >= 1024 && hn_free_head * 2 >= hn_free_q.len {
            let rem = hn_free_q.len - hn_free_head;
            hn_free_q[..rem].move_from(hn_free_q[hn_free_head..]);
            hn_free_q.resize(rem);
            hn_free_head = 0;
        }
        hn_conns.items[idx] = pf_conn0;
    } else {
        idx = hn_conns.items.len;
        hn_conns.items.push(pf_conn0);
    }
    return idx;
}

inline fn hn_conn_free(idx: i64) {
    hn_free_q.push(idx);
}
var hn_mem = slice_pool<u8> {};
struct MpRange { start: i64, end: i64 }
var hn_mp = slice_pool<MpRange> {};

fn hn_mp_free(c: Conn&) {
    if c.mp_n > 0 { hn_mp.free_slice(hn_mp.items[c.mp_off..c.mp_off + c.mp_n]); }
    c.mp_n = 0;
    c.mp_on = false;
}

fn hn_in(c: Conn&) -> u8[:] { return hn_mem.items[c.ib_off..c.ib_off + c.ib_len]; }
fn hn_inbuf(c: Conn&) -> u8[:] { return hn_mem.items[c.ib_off..c.ib_off + c.ib_cap]; }

// The connection of a request.
fn rc_of(r: Req&) -> Conn& { return hn_conns.items[r.conn]; }

// Request bytes (the request head as received).
fn rq_in(r: Req&) -> u8[:] {
    let c .= hn_conns.items[r.conn];
    return hn_mem.items[c.ib_off..c.ib_off + c.ib_len];
}
fn rq_hv(r: Req&, h: Hv) -> u8[:] {
    let c .= hn_conns.items[r.conn];
    if h.off < 0 { return hn_mem.items[0..0]; }
    return hn_mem.items[c.ib_off + h.off..c.ib_off + h.off + h.len];
}
fn rq_s(r: Req&, s: RStr) -> u8[:] {
    let c .= hn_conns.items[r.conn];
    return hn_mem.items[c.ab_off + s.off..c.ab_off + s.off + s.len];
}

fn hn_grow(off: i64&, cap: i64&, need: i64) {
    if need <= cap { return; }
    var n = if cap < 512 { 512 } else { cap };
    while n < need { n *= 2; }
    if cap == 0 {
        let k = pf_run_class(n);
        if k >= 0 && pf_run_n[k] > 0 {
            pf_run_n[k]--;
            off = pf_run_off[k * PF_RUN_KEEP + pf_run_n[k]];
            cap = n;
            return;
        }
        let s = hn_mem.alloc_slice(n);
        off = hn_mem.items.range_index(s);
    } else {
        let s = hn_mem.realloc_slice(hn_mem.items[off..off + cap], n);
        off = hn_mem.items.range_index(s);
    }
    cap = n;
}

// Released runs of the sizes hn_grow makes (512 << k, up to 64 KB; at most ~1.4 MB in all), kept per size for the next allocation of
// that size: slice_pool zero-fills a new run, and every user of a run writes before it reads.
let PF_RUN_KEEP = 64;   // per class: up to 64 runs of 512 B .. 4 KB, 32 of 8 .. 16 KB, 8 of 32 .. 64 KB (pf_run_max)
var pf_run_off: i64[512] = [0; 512];
fn pf_run_max(k: i64) -> i64 { return if k <= 3 { 64 } else if k <= 5 { 32 } else { 8 }; }
var pf_run_n: i64[8] = [0; 8];
fn pf_run_class(n: i64) -> i64 {
    var k = 0;
    var s: i64 = 512;
    while k < 8 { if s == n { return k; } s *= 2; k++; }
    return -1;
}

var hn_mem_freed: i64 = 0;

fn hn_free_run(off: i64&, cap: i64&) {
    let k = if cap > 0 { pf_run_class(cap) } else { -1 };
    if k >= 0 && pf_run_n[k] < pf_run_max(k) { pf_run_off[k * PF_RUN_KEEP + pf_run_n[k]] = off; pf_run_n[k]++; }
    else if cap > 0 { hn_mem.free_slice(hn_mem.items[off..off + cap]); hn_mem_freed += cap; }
    off = 0;
    cap = 0;
}

// Returns free-span pages in hn_mem to the OS (MADV_DONTNEED) after connection or upload spikes.
fn hn_mem_trim(idle: bool) {
    if idle {
        gz_trim();
        var s: i64 = 512;
        for k in 8 {
            while pf_run_n[k] > 0 {
                pf_run_n[k]--;
                let off = pf_run_off[k * PF_RUN_KEEP + pf_run_n[k]];
                hn_mem.free_slice(hn_mem.items[off..off + s]);
                hn_mem_freed += s;
            }
            s *= 2;
        }
    }
    if hn_mem_freed >= (if idle { 65536 } else { 1048576 }) {
        hn_mem.trim();
        hn_mem_freed = 0;
    }
}

// Appends bytes to the request arena and returns their RStr.
fn rq_add(r: Req&, t: const u8[:]) -> RStr {
    var c .= hn_conns.items[r.conn];
    let at = c.ab_len;
    hn_grow(c.ab_off, c.ab_cap, at + t.len);
    hn_mem.items[c.ab_off + at..c.ab_off + at + t.len].move_from(t);
    c.ab_len = at + t.len;
    return RStr { off: at, len: t.len };
}

// The same, for bytes that may already live in hn_mem (copied through a scratch buffer first).
var rq_scratch: u8[>..<] = [];
fn rq_add_copy(r: Req&, t: const u8[:]) -> RStr {
    rq_scratch.clear();
    rq_scratch.append(t);
    return rq_add(r, rq_scratch);
}

// ---- response headers (headers_out.headers) ----
// The lines live in a run of hn_oh per connection (no fixed limit, as ngx_list_t).
var hn_oh = slice_pool<OHdr> {};

fn ohs(r: Req&) -> OHdr[:] {
    let c .= hn_conns.items[r.conn];
    return hn_oh.items[c.oh_off..c.oh_off + r.oh_n];
}

fn oh_add(r: Req&, h: OHdr) -> i64 {
    var c .= hn_conns.items[r.conn];
    if r.oh_n == c.oh_cap {
        let n = if c.oh_cap < 16 { 16 } else { c.oh_cap * 2 };
        if c.oh_cap == 0 {
            let s = hn_oh.alloc_slice(n);
            c.oh_off = hn_oh.items.range_index(s);
        } else {
            let s = hn_oh.realloc_slice(hn_oh.items[c.oh_off..c.oh_off + c.oh_cap], n);
            c.oh_off = hn_oh.items.range_index(s);
        }
        c.oh_cap = n;
    }
    hn_oh.items[c.oh_off + r.oh_n] = h;
    r.oh_n++;
    return r.oh_n - 1;
}

fn oh_free(c: Conn&) {
    if c.oh_cap > 0 { hn_oh.free_slice(hn_oh.items[c.oh_off..c.oh_off + c.oh_cap]); }
    c.oh_off = 0;
    c.oh_cap = 0;
}
var oh_clean_buf: u8[>..<] = [];

fn oh_sanitize_val(r: Req&, val: const u8[:]) -> RStr {
    let allow_fold = r.http_version < 2000;
    if no_crlf_nul(val) || (allow_fold && no_header_split(val)) {
        return rq_add_copy(r, val);
    }
    oh_clean_buf.clear();
    var i: i64 = 0;
    while i < val.len {
        let ch = val[i];
        if ch == 0 || ch == 13 { i++; continue; }
        if ch == 10 {
            if allow_fold && i + 1 < val.len && val[i + 1] == 9 {
                oh_clean_buf.push(10);
                oh_clean_buf.push(9);
                i += 2;
                continue;
            }
            i++;
            continue;
        }
        oh_clean_buf.push(ch);
        i++;
    }
    return rq_add(r, oh_clean_buf);
}

fn oh_push(r: Req&, key: const u8[:], val: const u8[:]) -> i64 {
    let ok = no_crlf_nul(key);
    let k = rq_add_copy(r, key);
    let v = oh_sanitize_val(r, val);
    return oh_add(r, OHdr { key: k, val: v, on: ok });
}
fn oh_set_val(r: Req&, i: i64, val: const u8[:]) {
    if i < 0 { return; }
    ohs(r)[i].val = oh_sanitize_val(r, val);
    ohs(r)[i].on = true;
}
fn oh_off(r: Req&, i: i64) { if i >= 0 { ohs(r)[i].on = false; } }
fn oh_val(r: Req&, i: i64) -> u8[:] { return rq_s(r, ohs(r)[i].val); }

// ngx_http_clean_header
fn oh_clean(r: Req&) {
    r.oh_n = 0;
    r.o_status = 0; r.o_clen = -1; r.o_lmt = -1; r.o_ctype = RStr {}; r.o_offset = 0;
    r.o_etag = -1; r.o_lm = -1; r.o_loc = -1; r.o_cc = -1; r.o_exp = -1; r.o_ar = -1; r.o_cr = -1; r.o_link = -1;
    r.o_wwwa = -1;
    r.o_status_line = RStr {};
    r.o_charset = RStr {};
    r.allow_ranges = false;
}

// ---- client I/O: plain or TLS records ----
var cn_fbuf: u8[>..] = [];
fn cn_read(c: Conn&, buf: u8[:]) -> i64 {
    if c.ssl != 0 { return if c.ep_lt { tl_read_once(c.ssl, buf) } else { tl_read(c.ssl, buf) }; }
    if c.ur_id >= 0 { return ur_conn_read(c.ur_id, buf); }
    return io_read(c.fd, buf);
}
fn cn_write(c: Conn&, a: const u8[:]) -> i64 {
    if c.ssl != 0 { return tl_write(c.ssl, a); }
    if c.ur_id >= 0 { return ur_conn_write(c.ur_id, a, false); }
    return io_write(c.fd, a);
}
fn cn_writev3(c: Conn&, a: const u8[:], b: const u8[:], d: const u8[:]) -> i64 {
    if c.ssl != 0 { return tl_write3(c.ssl, a, b, d); }
    if c.ur_id >= 0 { return ur_conn_write3(c.ur_id, a, b, d); }
    return hio_writev3(c.fd, a, b, d);
}
fn cn_tls_shutdown(c: Conn&, quiet: i32) {
    if c.ssl != 0 { tls_shutdown(c.ssl, quiet); }
}
fn cn_has_pending(c: Conn&) -> bool {
    if c.ssl != 0 && tls_has_pending(c.ssl) != 0 { return true; }
    return c.ur_id >= 0 && ur_conn_has_rx(c.ur_id);
}
// sendfile, or for TLS a file piece read into a buffer and written as records (ngx_ssl_send_chain without kTLS)
fn cn_sendfile(c: Conn&, ffd: i32, pos: i64, count: i64) -> i64 {
    if !c.tls_on {
        if c.ur_id >= 0 {
            if ur_conn_tx_busy(c.ur_id) { ur_conn_want_tx_wake(c.ur_id); return -E_AGAIN; }
            let n = hio_sendfile(c.fd, ffd, pos, count);
            if n == -E_AGAIN { ur_conn_arm_pollout(c.ur_id); }
            return n;
        }
        return hio_sendfile(c.fd, ffd, pos, count);
    }
    if c.ktls {
        let k = tl_sendfile(c.ssl, ffd, pos, count);
        if k != 0 { return k; }
        c.ktls = false;   // not through the kernel: records from here on
    }
    zero_grow(cn_fbuf, 16384);
    let want = if count < 16384 { count } else { 16384 };
    let n = hio_pread(ffd, cn_fbuf[..want], pos);
    if n <= 0 { return n; }
    return tl_write3(c.ssl, cn_fbuf[..n], cn_fbuf[0..0], cn_fbuf[0..0]);
}
