// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// HTTP/2 (ngx_http_v2.c, ngx_http_v2_filter_module.c): the connection, its frame state machine (a byte-exact port
// of NGINX's incremental parser: frames are never buffered whole), HPACK decoding into the request, flow control,
// the priority tree, the output queue, and the response filter that frames headers and body.
//
// Every stream is a connection record of its own in hn_conns (NGINX's fake connection): its Req runs the shared
// request pipeline unchanged. The stream's request head is kept in its input buffer as "\r\n" + header lines + "\r\n"
// + the constructed request line, so header handlers, $http_* and logging read it as they read an HTTP/1.x head.
// Body output reaches the stream through the write shims of http/hconn.goose (hn_wr*): DATA frames are made at once
// within the flow control windows and queued; the queue goes to the socket at the end of the event (h2_run_posted),
// so the frame that ends the response gets END_STREAM as in NGINX. Request bodies are pushed into the upstream
// engine's bounded body buffer as DATA frames arrive (h2_body_*), with NGINX's window updates.
// TLS ALPN "h2" hooks in at h2_init once TLS lands; cleartext is prior knowledge only (NGINX has no h2c upgrade).
import std;
import slot_pool;
import slice_pool;
import core.sys;
import core.hash;
import core.uring;
import tls.tio;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hfile;
import http.hfast;
import http.hout;
import http.hmods;
import http.h2hpack;
import conf.http_conf;
import conf.http_v2;

let H2_NO_ERROR = 0;
let H2_PROTOCOL_ERROR = 1;
let H2_INTERNAL_ERROR = 2;
let H2_FLOW_CTRL_ERROR = 3;
let H2_STREAM_CLOSED = 5;
let H2_SIZE_ERROR = 6;
let H2_REFUSED_STREAM = 7;
let H2_CANCEL = 8;
let H2_COMP_ERROR = 9;
let H2_ENHANCE_YOUR_CALM = 0xb;

let H2_MAX_WINDOW: i64 = 2147483647;
let H2_DEFAULT_WINDOW: i64 = 65535;
let H2_DEFAULT_FRAME_SIZE: i64 = 16384;
let H2_MAX_FRAME_SIZE: i64 = 16777215;
let H2_LOCAL_MAX_FRAME_SIZE: i64 = 131072;
let H2_INT_OCTETS = 4;

// Header/CONTINUATION frame size cap: 16 KiB (RFC 9113 default) under default large_client_header_buffers (<=16k),
// rising to H2_LOCAL_MAX_FRAME_SIZE (128 KiB) when the server explicitly raises large_client_header_buffers > 16k.
inline fn h2_max_hdr_frame_size(S: HSrv&) -> i64 {
    return if S.large_size > 16384 { H2_LOCAL_MAX_FRAME_SIZE } else { 16384 };
}
let H2_STATE_BUFFER_SIZE = 16;

let F_DATA = 0;
let F_HEADERS = 1;
let F_PRIORITY = 2;
let F_RST_STREAM = 3;
let F_SETTINGS = 4;
let F_PUSH_PROMISE = 5;
let F_PING = 6;
let F_GOAWAY = 7;
let F_WINDOW_UPDATE = 8;
let F_CONTINUATION = 9;

let FL_END_STREAM = 0x01;
let FL_ACK = 0x01;
let FL_END_HEADERS = 0x04;
let FL_PADDED = 0x08;
let FL_PRIORITY = 0x20;

let H2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// parser states (ngx_http_v2_state_*)
let S_PREFACE = 0;
let S_PREFACE_END = 1;
let S_HEAD = 2;
let S_DATA = 3;
let S_READ_DATA = 4;
let S_HEADERS = 5;
let S_HEADER_BLOCK = 6;
let S_FIELD_LEN = 7;
let S_FIELD_HUFF = 8;
let S_FIELD_RAW = 9;
let S_FIELD_SKIP = 10;
let S_HEADER_COMPLETE = 11;
let S_PRIORITY = 12;
let S_RST_STREAM = 13;
let S_SETTINGS = 14;
let S_SETTINGS_PARAMS = 15;
let S_PUSH_PROMISE = 16;
let S_PING = 17;
let S_GOAWAY = 18;
let S_WINDOW_UPDATE = 19;
let S_CONTINUATION = 20;
let S_SKIP_PADDED = 21;
let S_SKIP = 22;

// connection modes
let M_ACTIVE = 0;
let M_IDLE = 1;          // ngx_http_v2_idle_handler: nothing in progress, keepalive timer
let M_LINGER = 2;        // lingering close after GOAWAY

let T_READ = 1;
let T_WRITE = 2;

let ROOT: i64 = -2;      // NGX_HTTP_V2_ROOT parent

struct H2Node {
    id: i64 = 0, h2: i64 = -1,
    ix_next: i64 = -1,                      // streams_index chain
    parent: i64 = -1,                       // -1 none yet, ROOT, or a node
    q_prev: i64 = -1, q_next: i64 = -1,     // in the parent's children (or the connection's dependencies)
    ch_head: i64 = -1, ch_tail: i64 = -1,   // children
    r_prev: i64 = -1, r_next: i64 = -1, in_reuse: bool = false,   // the closed queue
    rank: i64 = 0, weight: i64 = 16, rel_weight: f64 = 0.0,
    stream: i64 = -1,
    srv_rst: bool = false,                  // server sent RST_STREAM (ignore late in-flight DATA)
}
var h2_nodes = slot_pool<H2Node> {};

struct H2Frame {
    next: i64 = -1,                         // toward older frames (the queue is kept newest first, as NGINX)
    off: i64 = 0, cap: i64 = 0, len: i64 = 0, pos: i64 = 0,    // bytes: run of hn_mem
    stream: i64 = -1, sgen: u32 = 0,        // -1: a control frame
    kind: i64 = 0,                          // 0 control, 1 headers, 2 data
    dlen: i64 = 0,                          // DATA payload length (window accounting)
    last_hdr_off: i32 = 0,                  // byte offset within fr.off of the final packed DATA frame header
    blocked: bool = false, fin: bool = false,
    rank: i64 = 0, relw: f64 = 0.0,
    seq: i64 = 0,
}
var h2_frames = slot_pool<H2Frame> {};
var h2_fseq: i64 = 0;

struct H2Stream {
    h2: i64 = -1, gen: u32 = 0, live: bool = false,
    fc: i64 = -1, fcgen: u32 = 0,           // the stream's connection record in hn_conns
    node: i64 = -1, id: i64 = 0,
    queued: i64 = 0,
    send_window: i64 = 0, recv_window: i64 = 0,
    pr_off: i64 = 0, pr_cap: i64 = 0, pr_len: i64 = 0, has_preread: bool = false,
    w_prev: i64 = -1, w_next: i64 = -1,
    ck_off: i64 = 0, ck_cap: i64 = 0, ck_len: i64 = 0, ck_n: i64 = 0,   // cookie values joined with "; "
    initialized: bool = false, waiting: bool = false, blocked: bool = false, exhausted: bool = false,
    in_closed: bool = false, out_closed: bool = false, rst_sent: bool = false, no_flow_control: bool = false,
    skip_data: bool = false, seen_regular: bool = false, pending_run: bool = false, proto_err: bool = false,
    body_wait: bool = false, body_wait_tried: bool = false, bw_unarmed: bool = false,
    fin_q: bool = false,                    // the frame with END_STREAM is queued
    fin_sep: bool = false,                  // END_STREAM goes in a frame of its own (an unbuffered upstream response)
    // pseudo-headers: arena strings of the request
    method: RStr = RStr {}, has_method: bool = false, scheme: RStr = RStr {}, has_scheme: bool = false,
    path: RStr = RStr {}, has_path: bool = false, auth: RStr = RStr {}, has_auth: bool = false,
    req_len: i64 = 0,
    // request body (ngx_http_v2_read_request_body)
    rb_on: bool = false, rb_size: i64 = 0, rb_received: i64 = 0, rb_rest: bool = true, rb_err: i64 = 0,
    last_df: i64 = -1, last_seq: i64 = 0,  // the newest DATA frame (END_STREAM can still be set on it)
    hsize: i64 = 0,                         // header frames and DATA frame headers (r->header_size)
    wwait: bool = false,                    // a write was refused: wake the request when output can go on
    qwaiting: bool = false,                 // deduplicates entries in h2_qwait
}
var h2_streams = slot_pool<H2Stream> {};

struct H2Conn {
    conn: i64 = -1, gen: u32 = 0, live: bool = false,
    srv: i64 = 0,                           // the default server of the address (h2c->http_connection->conf_ctx)
    mode: i64 = 0, tkind: i64 = 0,
    // ngx_http_v2_state_t
    st: i64 = 0, sid: i64 = 0, length: i64 = 0, padding: i64 = 0, window_delta: i64 = 0, flags: i64 = 0,
    incomplete: bool = false, keep_pool: bool = false,
    parse_name: bool = false, parse_value: bool = false, index: bool = false,
    header_limit: i64 = 0, field_state: u8 = 0, field_rest: i64 = 0, skip_len: i64 = 0,
    hdr_seen: bool = false,                 // RFC 7541 §4.2: disallow mid-block dynamic table size updates
    in_trailers: bool = false,              // current HEADERS block is a client request trailer section
    fb_off: i64 = 0, fb_cap: i64 = 0,       // header field bytes: name at [0, nlen), value from vstart
    nlen: i64 = 0, vstart: i64 = 0, vlen: i64 = 0, fstart: i64 = 0, fend: i64 = 0,
    stream: i64 = -1,
    sbuf: u8[16] = [0; 16], sbuf_used: i64 = 0,
    hp: H2Hpack = H2Hpack {},
    total_bytes: i64 = 0, payload_bytes: i64 = 0,
    processing: i64 = 0, frames: i64 = 0, idle: i64 = 0, new_streams: i64 = 0, refused_streams: i64 = 0,
    rst_streams: i64 = 0, rst_mono: i64 = 0, // Rapid Reset (CVE-2023-44487) per-minute monotonic window counter
    priority_limit: i64 = 0,
    send_window: i64 = 0, send_queued: i64 = 0, recv_window: i64 = 0, init_window: i64 = 0, frame_size: i64 = 0,
    w_head: i64 = -1, w_tail: i64 = -1,     // waiting streams
    out: i64 = -1,                          // last_out: the newest frame
    out_blk_prev: i64 = -1,                 // last unblocked stream frame before first blocked/control frame (-1 if none)
    qbytes: i64 = 0,                        // bytes in the queue
    ix_off: i64 = 0, ix_n: i64 = 0,         // streams_index: run of h2_ix
    dep_head: i64 = -1, dep_tail: i64 = -1,
    cl_head: i64 = -1, cl_tail: i64 = -1, closed_nodes: i64 = 0,
    last_sid: i64 = 0, lingering_time: i64 = 0,
    settings_ack: bool = false, blocked: bool = false, goaway: bool = false,
    wblocked: bool = false,                 // the socket refused output: frames wait for EPOLLOUT
    posted: bool = false, need_hc: bool = false,
    bw_unarmed: i64 = 0,                    // CS_H2BODY streams waiting for DATA within current h2_read_handler pass
    pending_peer_hsize: i64 = -1,           // deferred SETTINGS_HEADER_TABLE_SIZE applied once SETTINGS_ACK queues
}
var h2_conns = slot_pool<H2Conn> {};
var h2_ix = slice_pool<i64> {};
var h2_rbuf: u8[>..<] = [];
var h2_posted: i64[>..<] = [];          // connections whose output or state is to be handled after the event
struct H2Wake { s: i64, gen: u32 }
var h2_wakes: H2Wake[>..<] = [];        // streams whose request is to be driven after the event
var h2_scratch: u8[>..<] = [];
var h2_tmpn: u8[>..<] = [];
var h2_tmpv: u8[>..<] = [];
var h2_hb: u8[>..<] = [];               // a header block being encoded
var h2_order: i64[>..<] = [];

fn h2c_of(h: i64) -> H2Conn& { return h2_conns.items[h]; }
fn h2s_of(s: i64) -> H2Stream& { return h2_streams.items[s]; }
fn h2_tcp(h: i64) -> Conn& { return hn_conns.items[h2_conns.items[h].conn]; }
fn h2_srv(h: i64) -> HSrv& { return hc_srvs[h2_conns.items[h].srv]; }
fn h2_loc(h: i64) -> HLoc& { return hc_locs[hc_srvs[h2_conns.items[h].srv].loc]; }

checkfree inline fn h2_u32(b: const u8[:], p: i64) -> i64 {
    let e = p + 4;
    if p < 0 || e < p || e > b.len { return 0; }
    let s = b[p..e];
    if s.len < 4 { return 0; }
    return ((s[0] as i64) << 24) | ((s[1] as i64) << 16) | ((s[2] as i64) << 8) | (s[3] as i64);
}
checkfree inline fn h2_u16(b: const u8[:], p: i64) -> i64 {
    let e = p + 2;
    if p < 0 || e < p || e > b.len { return 0; }
    let s = b[p..e];
    if s.len < 2 { return 0; }
    return ((s[0] as i64) << 8) | (s[1] as i64);
}

fn h2_put_head(out: u8[>..<]&, len: i64, typ: i64, flags: i64, sid: i64) {
    out.push(((len >> 16) & 255) as! u8); out.push(((len >> 8) & 255) as! u8); out.push((len & 255) as! u8);
    out.push(typ as! u8); out.push(flags as! u8);
    out.push(((sid >> 24) & 127) as! u8); out.push(((sid >> 16) & 255) as! u8);
    out.push(((sid >> 8) & 255) as! u8); out.push((sid & 255) as! u8);
}
fn h2_put_u32(out: u8[>..<]&, v: i64) {
    out.push(((v >> 24) & 255) as! u8); out.push(((v >> 16) & 255) as! u8);
    out.push(((v >> 8) & 255) as! u8); out.push((v & 255) as! u8);
}

fn h2_log(h: i64, msg: const u8[:]) { hl_conn_error(h2_tcp(h), 7, -1, msg, ACT_H2); }

fn h2_post(h: i64) {
    var x .= h2_conns.items[h];
    if x.posted { return; }
    x.posted = true;
    h2_posted.push(h);
}
fn h2_wake(s: i64) {
    let st .= h2_streams.items[s];
    h2_wakes.push(H2Wake { s: s, gen: st.gen });
}
fn h2_pending() -> bool { return h2_posted.len > 0 || h2_wakes.len > 0; }

// ---------------------------------------------------------------- queues of nodes (ngx_queue_t)
fn h2_q_insert_tail(head: i64&, tail: i64&, n: i64) {
    var x .= h2_nodes.items[n];
    x.q_prev = tail; x.q_next = -1;
    if tail >= 0 { h2_nodes.items[tail].q_next = n; } else { head = n; }
    tail = n;
}
fn h2_q_remove(head: i64&, tail: i64&, n: i64) {
    let x = h2_nodes.items[n];
    if x.q_prev >= 0 { h2_nodes.items[x.q_prev].q_next = x.q_next; } else { head = x.q_next; }
    if x.q_next >= 0 { h2_nodes.items[x.q_next].q_prev = x.q_prev; } else { tail = x.q_prev; }
    h2_nodes.items[n].q_prev = -1; h2_nodes.items[n].q_next = -1;
}
// ngx_queue_remove for a node in its parent's children (or the connection's dependencies)
fn h2_q_unlink(h: i64, n: i64) {
    let p = h2_nodes.items[n].parent;
    if p == ROOT { var c .= h2_conns.items[h]; h2_q_remove(c.dep_head, c.dep_tail, n); }
    else if p >= 0 { var pn .= h2_nodes.items[p]; h2_q_remove(pn.ch_head, pn.ch_tail, n); }
}
fn h2_q_link_tail(h: i64, parent: i64, n: i64) {
    if parent == ROOT { var c .= h2_conns.items[h]; h2_q_insert_tail(c.dep_head, c.dep_tail, n); }
    else { var pn .= h2_nodes.items[parent]; h2_q_insert_tail(pn.ch_head, pn.ch_tail, n); }
}
fn h2_r_insert_tail(h: i64, n: i64) {
    var c .= h2_conns.items[h];
    var x .= h2_nodes.items[n];
    x.r_prev = c.cl_tail; x.r_next = -1; x.in_reuse = true;
    if c.cl_tail >= 0 { h2_nodes.items[c.cl_tail].r_next = n; } else { c.cl_head = n; }
    c.cl_tail = n;
}
fn h2_r_remove(h: i64, n: i64) {
    var c .= h2_conns.items[h];
    let x = h2_nodes.items[n];
    if !x.in_reuse { return; }
    if x.r_prev >= 0 { h2_nodes.items[x.r_prev].r_next = x.r_next; } else { c.cl_head = x.r_next; }
    if x.r_next >= 0 { h2_nodes.items[x.r_next].r_prev = x.r_prev; } else { c.cl_tail = x.r_prev; }
    h2_nodes.items[n].in_reuse = false;
    h2_nodes.items[n].r_prev = -1; h2_nodes.items[n].r_next = -1;
}

// ---------------------------------------------------------------- the priority tree
recursive fn h2_children_update(n: i64, depth: i64) {
    if depth >= 64 { return; }
    var q = h2_nodes.items[n].ch_head;
    while q >= 0 {
        h2_nodes.items[q].rank = h2_nodes.items[n].rank + 1;
        h2_nodes.items[q].rel_weight = (h2_nodes.items[n].rel_weight / 256.0) * (h2_nodes.items[q].weight as f64);
        h2_children_update(q, depth + 1);
        q = h2_nodes.items[q].q_next;
    }
}

fn h2_node_find(h: i64, sid: i64) -> i64 {
    let c .= h2_conns.items[h];
    var n = h2_ix.items[c.ix_off + ((sid >> 1) & (c.ix_n - 1))];
    while n >= 0 {
        if h2_nodes.items[n].id == sid { return n; }
        n = h2_nodes.items[n].ix_next;
    }
    return -1;
}

// ngx_http_v2_get_node_by_id
fn h2_get_node(h: i64, sid: i64, alloc: bool) -> i64 {
    let found = h2_node_find(h, sid);
    if found >= 0 || !alloc { return found; }
    var n: i64 = -1;
    if h2_conns.items[h].closed_nodes < 32 {
        n = h2_nodes.alloc_index(H2Node {});
    } else {
        n = h2_get_closed_node(h);
    }
    let slot = h2_conns.items[h].ix_off + ((sid >> 1) & (h2_conns.items[h].ix_n - 1));
    h2_nodes.items[n] = H2Node { id: sid, h2: h, ix_next: h2_ix.items[slot] };
    h2_ix.items[slot] = n;
    return n;
}

// ngx_http_v2_get_closed_node: the oldest closed node is reused; its children move to its parent.
fn h2_get_closed_node(h: i64) -> i64 {
    var c .= h2_conns.items[h];
    c.closed_nodes--;
    let n = c.cl_head;
    h2_r_remove(h, n);
    // out of the index
    let slot = c.ix_off + ((h2_nodes.items[n].id >> 1) & (c.ix_n - 1));
    if h2_ix.items[slot] == n { h2_ix.items[slot] = h2_nodes.items[n].ix_next; }
    else {
        var p = h2_ix.items[slot];
        while p >= 0 && h2_nodes.items[p].ix_next != n { p = h2_nodes.items[p].ix_next; }
        if p >= 0 { h2_nodes.items[p].ix_next = h2_nodes.items[n].ix_next; }
    }
    h2_q_unlink(h, n);
    var weight: i64 = 0;
    var q = h2_nodes.items[n].ch_head;
    while q >= 0 { weight += h2_nodes.items[q].weight; q = h2_nodes.items[q].q_next; }
    let parent = h2_nodes.items[n].parent;
    q = h2_nodes.items[n].ch_head;
    while q >= 0 {
        h2_nodes.items[q].parent = parent;
        var w = h2_nodes.items[n].weight * h2_nodes.items[q].weight / weight;
        if w == 0 { w = 1; }
        h2_nodes.items[q].weight = w;
        q = h2_nodes.items[q].q_next;
    }
    if parent == ROOT {
        h2_nodes.items[n].rank = 0;
        h2_nodes.items[n].rel_weight = 1.0;
    } else if parent >= 0 {
        h2_nodes.items[n].rank = h2_nodes.items[parent].rank;
        h2_nodes.items[n].rel_weight = h2_nodes.items[parent].rel_weight;
    }
    h2_children_update(n, 0);
    // ngx_queue_add(children, &node->children): the children join the parent's list
    q = h2_nodes.items[n].ch_head;
    while q >= 0 {
        let nx = h2_nodes.items[q].q_next;
        h2_nodes.items[q].q_prev = -1; h2_nodes.items[q].q_next = -1;
        if parent == ROOT || parent >= 0 { h2_q_link_tail(h, if parent == ROOT { ROOT } else { parent }, q); }
        q = nx;
    }
    h2_nodes.items[n].ch_head = -1; h2_nodes.items[n].ch_tail = -1;
    return n;
}

// insert m after n in n's sibling list
fn h2_q_insert_after(h: i64, n: i64, m: i64) {
    let p = h2_nodes.items[n].parent;
    let nx = h2_nodes.items[n].q_next;
    h2_nodes.items[m].q_prev = n;
    h2_nodes.items[m].q_next = nx;
    h2_nodes.items[n].q_next = m;
    if nx >= 0 { h2_nodes.items[nx].q_prev = m; }
    else if p == ROOT { h2_conns.items[h].dep_tail = m; }
    else if p >= 0 { h2_nodes.items[p].ch_tail = m; }
}

// ngx_http_v2_set_dependency
fn h2_set_dependency(h: i64, node: i64, depend: i64, exclusive0: bool) {
    var exclusive = exclusive0;
    var parent = if depend != 0 { h2_get_node(h, depend, false) } else { -1 };
    if parent < 0 {
        parent = ROOT;
        if depend != 0 { exclusive = false; }
        h2_nodes.items[node].rank = 1;
        h2_nodes.items[node].rel_weight = (1.0 / 256.0) * (h2_nodes.items[node].weight as f64);
    } else {
        if h2_nodes.items[node].parent != -1 {
            var next = h2_nodes.items[parent].parent;
            while next != ROOT && next >= 0 && h2_nodes.items[next].rank >= h2_nodes.items[node].rank {
                if next != node { next = h2_nodes.items[next].parent; continue; }
                h2_q_unlink(h, parent);
                h2_nodes.items[parent].parent = h2_nodes.items[node].parent;
                h2_q_insert_after(h, node, parent);
                let np = h2_nodes.items[node].parent;
                if np == ROOT {
                    h2_nodes.items[parent].rank = 1;
                    h2_nodes.items[parent].rel_weight = (1.0 / 256.0) * (h2_nodes.items[parent].weight as f64);
                } else {
                    h2_nodes.items[parent].rank = h2_nodes.items[np].rank + 1;
                    h2_nodes.items[parent].rel_weight = (h2_nodes.items[np].rel_weight / 256.0) * (h2_nodes.items[parent].weight as f64);
                }
                if !exclusive { h2_children_update(parent, 0); }
                break;
            }
        }
        h2_nodes.items[node].rank = h2_nodes.items[parent].rank + 1;
        h2_nodes.items[node].rel_weight = (h2_nodes.items[parent].rel_weight / 256.0) * (h2_nodes.items[node].weight as f64);
        if h2_nodes.items[parent].stream < 0 {
            h2_r_remove(h, parent);
            h2_r_insert_tail(h, parent);
        }
    }
    if exclusive {
        // every child of the new parent becomes a child of node
        var q = if parent == ROOT { h2_conns.items[h].dep_head } else { h2_nodes.items[parent].ch_head };
        while q >= 0 {
            let nx = h2_nodes.items[q].q_next;
            if q != node {
                h2_q_unlink(h, q);
                h2_nodes.items[q].parent = node;
                var nn .= h2_nodes.items[node];
                h2_q_insert_tail(nn.ch_head, nn.ch_tail, q);
            }
            q = nx;
        }
    }
    if h2_nodes.items[node].parent != -1 { h2_q_unlink(h, node); }
    h2_q_link_tail(h, parent, node);
    h2_nodes.items[node].parent = parent;
    h2_children_update(node, 0);
}

// ---------------------------------------------------------------- output frames and the queue
checkfree inline fn h2_write_fhead(dst: u8[:], len: i64, typ: u8, flags: u8, sid: i64) {
    if dst.len < 9 { return; }
    dst[0] = ((len >> 16) & 255) as! u8;
    dst[1] = ((len >> 8) & 255) as! u8;
    dst[2] = (len & 255) as! u8;
    dst[3] = typ;
    dst[4] = flags;
    dst[5] = ((sid >> 24) & 127) as! u8;
    dst[6] = ((sid >> 16) & 255) as! u8;
    dst[7] = ((sid >> 8) & 255) as! u8;
    dst[8] = (sid & 255) as! u8;
}

inline fn h2_put_head_mem(off: i64, len: i64, typ: i64, flags: i64, sid: i64) {
    h2_write_fhead(hn_mem.items[off..off + 9], len, (typ & 255) as! u8, (flags & 255) as! u8, sid);
}

fn h2_frame_alloc(h: i64, total: i64, kind: i64, s: i64) -> i64 {
    h2_fseq++;
    let f = h2_frames.alloc_index(H2Frame {});
    var fr .= h2_frames.items[f];
    fr.kind = kind;
    fr.seq = h2_fseq;
    hn_grow(fr.off, fr.cap, total);
    fr.len = total;
    if s >= 0 {
        let st .= h2_streams.items[s];
        fr.stream = s; fr.sgen = st.gen;
        if st.node >= 0 { fr.rank = h2_nodes.items[st.node].rank; fr.relw = h2_nodes.items[st.node].rel_weight; }
    }
    h2_conns.items[h].qbytes += total;
    h2_conns.items[h].frames++;
    return f;
}

fn h2_frame_new(h: i64, bytes: const u8[:], kind: i64, s: i64) -> i64 {
    let f = h2_frame_alloc(h, bytes.len, kind, s);
    let off = h2_frames.items[f].off;
    if bytes.len > 0 { hn_mem.items[off..off + bytes.len].move_from(bytes); }
    return f;
}

fn h2_frame_free(h: i64, f: i64) {
    var fr .= h2_frames.items[f];
    h2_conns.items[h].qbytes -= fr.len;
    if h2_conns.items[h].frames > 0 { h2_conns.items[h].frames--; }
    hn_free_run(fr.off, fr.cap);
    fr.len = 0;
    h2_frames.free(f);
}

// Fast-path H2 burst output buffer (grow-only u8[>..] + cursor so it never shrinks and never triggers §5.2 aliasing).
var h2f_out: u8[>..] = [];
var h2f_out_len: i64 = 0;
var h2f_out_h: i64 = -1;
var h2f_uri: u8[..256] = [];
var h2f_host: u8[..128] = [];
var h2f_ua: u8[..256] = [];
var h2f_ref: u8[..256] = [];
var h2f_huff: u8[512] = [0; 512];
var h2f_dname: u8[256] = [0; 256];
var h2f_dval: u8[256] = [0; 256];
var h2f_hp: u8[>..<] = [];
var h2f_fhdr: u8[320] = [0; 320];
var h2_drain_buf: u8[4096] = [0; 4096];
// Transactional staging buffer for client HPACK incremental indexing (0x40..0x7f) in h2_fast_headers.
// Committed to c.hp ONLY after all fast-path checks succeed (zero side effects on -1 fallback).
var h2f_idx_sidx: i64[8] = [0; 8];
var h2f_idx_off: i64[8] = [0; 8];
var h2f_idx_len: i64[8] = [0; 8];
var h2f_idx_buf: u8[1024] = [0; 1024];
// Per-burst deterministic HPACK repeat memo (valid strictly within one h2_read_handler pass).
var h2f_prev_h: i64 = -1;
var h2f_prev_slot: i64 = -1;
var h2f_prev_frgen: u64 = 0;
var h2f_prev_raw: u8[..64] = [];
var h2f_prev_dyn: bool = false;
var h2f_prev_dsrv: i32 = -1;
var h2f_prev_dloc: i32 = -1;
var h2f_prev_qpos: i32 = -1;
var h2f_prev_uri: u8[..256] = [];
var h2f_prev_ua: u8[..256] = [];
var h2f_prev_ref: u8[..256] = [];

inline fn h2f_out_ensure(need: i64) {
    zero_grow(h2f_out, need);
}

// Flushes buffered fast-path H2 frames directly to the socket/TLS record layer (spilling any unsent tail into c.out).
fn h2f_out_flush(h: i64) {
    if h2f_out_len == 0 || h2f_out_h != h { return; }
    let flen = h2f_out_len;
    h2f_out_len = 0;
    h2f_out_h = -1;
    if h2_conns.items[h].out >= 0 {
        if h2_send_output_queue(h) < 0 { return; }
    }
    var cc .= h2_tcp(h);
    if cc.err { return; }
    var off: i64 = 0;
    if h2_conns.items[h].out < 0 {
        let n = cn_write(cc, h2f_out[..flen]);
        if n == flen { return; }
        if n < 0 && -n != E_AGAIN {
            hl_conn_error(cc, 7, -n, "writev() failed", ACT_H2);
            cc.err = true;
            return;
        }
        if n > 0 { off = n; }
    }
    let rem = flen - off;
    // Avoid double-counting spilled bytes when h2_frame_done() later accounts for the queued frame.
    h2_conns.items[h].total_bytes -= rem;
    let f = h2_frame_alloc(h, rem, 0, -1);
    let foff = h2_frames.items[f].off;
    hn_mem.items[foff..foff + rem].move_from(h2f_out[off..flen]);
    h2_frames.items[f].blocked = true;
    h2_frames.items[f].next = h2_conns.items[h].out;
    h2_conns.items[h].out = f;
    h2_conns.items[h].out_blk_prev = -1;
    h2_conns.items[h].wblocked = true;
    if cc.ur_id >= 0 {
        if cc.t13 >= 0 { ur_conn_arm_pollout(cc.ur_id); } else { ur_conn_want_tx_wake(cc.ur_id); }
    }
}

// ngx_http_v2_queue_frame: ahead of newer frames of lower priority, never ahead of blocked or control frames.
fn h2_queue_frame(h: i64, f: i64) {
    var c .= h2_conns.items[h];
    var prev: i64 = -1;
    var o = c.out;
    let fr = h2_frames.items[f];
    while o >= 0 {
        let x .= h2_frames.items[o];
        if x.blocked || x.stream < 0 { break; }
        if x.rank < fr.rank || (x.rank == fr.rank && x.relw >= fr.relw) { break; }
        prev = o;
        o = x.next;
    }
    h2_frames.items[f].next = o;
    if prev < 0 { c.out = f; } else { h2_frames.items[prev].next = f; }
    if fr.blocked || fr.stream < 0 {
        c.out_blk_prev = prev;
    } else if prev == c.out_blk_prev {
        c.out_blk_prev = f;
    }
}

fn h2_queue_blocked_frame(h: i64, f: i64) {
    var c .= h2_conns.items[h];
    let prev = c.out_blk_prev;
    if prev < 0 {
        h2_frames.items[f].next = c.out;
        c.out = f;
    } else {
        h2_frames.items[f].next = h2_frames.items[prev].next;
        h2_frames.items[prev].next = f;
    }
    let fr .= h2_frames.items[f];
    if !fr.blocked && fr.stream >= 0 { c.out_blk_prev = f; }
}

fn h2_queue_ordered_frame(h: i64, f: i64) {
    var c .= h2_conns.items[h];
    let old_out = c.out;
    h2_frames.items[f].next = old_out;
    c.out = f;
    let fr .= h2_frames.items[f];
    if fr.blocked || fr.stream < 0 {
        c.out_blk_prev = -1;
    } else if c.out_blk_prev < 0 && (old_out < 0 || h2_frames.items[old_out].blocked || h2_frames.items[old_out].stream < 0) {
        c.out_blk_prev = f;
    }
}

fn h2_control(h: i64, typ: i64, flags: i64, sid: i64, payload: const u8[:]) -> i64 {
    let f = h2_frame_alloc(h, 9 + payload.len, 0, -1);
    let off = h2_frames.items[f].off;
    h2_put_head_mem(off, payload.len, typ, flags, sid);
    if payload.len > 0 { hn_mem.items[off + 9..off + 9 + payload.len].move_from(payload); }
    return f;
}

fn h2_send_settings(h: i64) {
    let S .= h2_srv(h);
    var p: u8[>..<] = [];
    p.push(0); p.push(3); h2_put_u32(p, S.h2_streams);
    p.push(0); p.push(4); h2_put_u32(p, S.h2_preread);
    p.push(0); p.push(5); h2_put_u32(p, H2_LOCAL_MAX_FRAME_SIZE);
    h2_queue_blocked_frame(h, h2_control(h, F_SETTINGS, 0, 0, p));
}

fn h2_send_window_update(h: i64, sid: i64, window: i64) {
    var p: u8[..4] = [];
    p.push(((window >> 24) & 255) as! u8); p.push(((window >> 16) & 255) as! u8);
    p.push(((window >> 8) & 255) as! u8); p.push((window & 255) as! u8);
    h2_queue_blocked_frame(h, h2_control(h, F_WINDOW_UPDATE, 0, sid, p));
}

fn h2_rst_frame(h: i64, sid: i64, status: i64) -> i64 {
    var p: u8[..4] = [];
    p.push(((status >> 24) & 255) as! u8); p.push(((status >> 16) & 255) as! u8);
    p.push(((status >> 8) & 255) as! u8); p.push((status & 255) as! u8);
    return h2_control(h, F_RST_STREAM, 0, sid, p);
}
fn h2_send_rst_stream(h: i64, sid: i64, status: i64) { h2_queue_blocked_frame(h, h2_rst_frame(h, sid, status)); }

fn h2_send_goaway(h: i64, status: i64) {
    var p: u8[..8] = [];
    let ls = h2_conns.items[h].last_sid;
    p.push(((ls >> 24) & 127) as! u8); p.push(((ls >> 16) & 255) as! u8); p.push(((ls >> 8) & 255) as! u8); p.push((ls & 255) as! u8);
    p.push(((status >> 24) & 255) as! u8); p.push(((status >> 16) & 255) as! u8);
    p.push(((status >> 8) & 255) as! u8); p.push((status & 255) as! u8);
    h2_queue_blocked_frame(h, h2_control(h, F_GOAWAY, 0, 0, p));
}

// A frame is out: the stream's accounting (ngx_http_v2_*_frame_handler, handle_frame, handle_stream).
fn h2_frame_done(h: i64, f: i64) {
    let fr = h2_frames.items[f];
    var c .= h2_conns.items[h];
    c.total_bytes += fr.len;
    if fr.kind != 0 {
        c.payload_bytes += if fr.kind == 2 { fr.dlen } else { fr.len - 9 };
        if fr.kind == 2 { c.send_queued -= fr.dlen; }
        let s = fr.stream;
        if s >= 0 && h2_streams.items[s].live && h2_streams.items[s].gen == fr.sgen {
            var st .= h2_streams.items[s];
            if fr.fin { st.out_closed = true; }
            st.queued--;
            if st.last_df == f { st.last_df = -1; }
            h2_handle_stream(h, s);
        }
    }
    h2_frame_free(h, f);
}

// ngx_http_v2_handle_stream: the request may write again.
fn h2_handle_stream(h: i64, s: i64) {
    let st .= h2_streams.items[s];
    if st.waiting || st.blocked { return; }
    let fc .= hn_conns.items[st.fc];
    if !fc.err && st.exhausted { return; }
    if !st.wwait && !fc.err { return; }
    h2_wake(s);
}

// ngx_http_v2_send_output_queue: 0 all out, 1 would block, -1 error.
fn h2_send_output_queue(h: i64) -> i64 {
    var cc .= h2_tcp(h);
    if cc.err { return -1; }
    // oldest first
    h2_order.clear();
    var o = h2_conns.items[h].out;
    while o >= 0 { h2_order.push(o); o = h2_frames.items[o].next; }
    var i = h2_order.len - 1;
    var failed = false;
    var again = false;
    while i >= 0 {
        var n: i64 = 0;
        var want: i64 = 0;
        if i == 0 {
            let fr .= h2_frames.items[h2_order[0]];
            want = fr.len - fr.pos;
            n = cn_write(cc, hn_mem.items[fr.off + fr.pos..fr.off + fr.len]);
        } else if i == 1 {
            let f0 .= h2_frames.items[h2_order[1]];
            let f1 .= h2_frames.items[h2_order[0]];
            want = (f0.len - f0.pos) + (f1.len - f1.pos);
            n = cn_writev3(cc, hn_mem.items[f0.off + f0.pos..f0.off + f0.len],
                               hn_mem.items[f1.off + f1.pos..f1.off + f1.len], hn_mem.items[0..0]);
        } else if i == 2 {
            let f0 .= h2_frames.items[h2_order[2]];
            let f1 .= h2_frames.items[h2_order[1]];
            let f2 .= h2_frames.items[h2_order[0]];
            want = (f0.len - f0.pos) + (f1.len - f1.pos) + (f2.len - f2.pos);
            n = cn_writev3(cc, hn_mem.items[f0.off + f0.pos..f0.off + f0.len],
                               hn_mem.items[f1.off + f1.pos..f1.off + f1.len],
                               hn_mem.items[f2.off + f2.pos..f2.off + f2.len]);
        } else if cc.ur_id >= 0 && !cc.tls_on {
            // Direct zero-copy gather from hn_mem frames straight into Goose's ur_tx_arena (skips h2_scratch copy).
            let f0 .= h2_frames.items[h2_order[i]];
            var slot: i32 = -1;
            var off: i32 = 0;
            var avail: i64 = 0;
            let rc = ur_conn_tx_begin(cc.ur_id, f0.len - f0.pos, slot, off, avail);
            if rc < 0 {
                n = rc;
            } else {
                let bo = ur_tx_base_off(slot, off);
                var written: i64 = 0;
                var k = i;
                while k >= 0 && written < avail {
                    let fr .= h2_frames.items[h2_order[k]];
                    let rem = fr.len - fr.pos;
                    if written > 0 && rem > avail - written { break; }
                    var cp = rem;
                    if cp > avail - written { cp = avail - written; }
                    ur_tx_arena[bo + written..bo + written + cp].move_from(hn_mem.items[fr.off + fr.pos..fr.off + fr.pos + cp]);
                    written += cp;
                    k--;
                }
                ur_conn_tx_commit(cc.ur_id, slot, written);
                want = written;
                n = written;
            }
        } else if cc.tls_on && (h2_frames.items[h2_order[i]].len - h2_frames.items[h2_order[i]].pos) >= 16384 {
            // Large queued TLS frame (>= 1 full 16 KiB TLS record): seal directly without h2_scratch copy.
            let fr .= h2_frames.items[h2_order[i]];
            want = fr.len - fr.pos;
            n = cn_write(cc, hn_mem.items[fr.off + fr.pos..fr.off + fr.len]);
        } else {
            // gather up to 256 KB of frames into one write
            h2_scratch.clear();
            var k = i;
            while k >= 0 && h2_scratch.len < 262144 {
                let fr .= h2_frames.items[h2_order[k]];
                h2_scratch.append(hn_mem.items[fr.off + fr.pos..fr.off + fr.len]);
                k--;
            }
            want = h2_scratch.len;
            n = cn_write(cc, h2_scratch);
        }
        if n < 0 {
            if -n == E_AGAIN {
                // (a one-byte TLS record piece may be held with nothing reported: the first frame stays first)
                if cc.tls_on && h2_order[i] >= 0 { h2_frames.items[h2_order[i]].blocked = true; }
                again = true;
                break;
            }
            hl_conn_error(cc, 7, -n, "writev() failed", ACT_H2);
            failed = true;
            break;
        }
        let short = n < want;
        while i >= 0 && n > 0 {
            let f = h2_order[i];
            var fr .= h2_frames.items[f];
            let rest = fr.len - fr.pos;
            if n >= rest { n -= rest; fr.pos = fr.len; h2_order[i] = -1; h2_frame_done(h, f); i--; }
            else { fr.pos += n; fr.blocked = true; n = 0; again = true; }
        }
        // a short write that ends on a frame boundary: the next frame starts the retry (a TLS write may hold its
        // first byte), so it is blocked too and nothing is linked in front of it
        if short && cc.tls_on && i >= 0 && h2_order[i] >= 0 { h2_frames.items[h2_order[i]].blocked = true; again = true; }
        if again { break; }
    }
    // relink what is left, newest first (h2_order[0] is the newest)
    var head: i64 = -1;
    var tail: i64 = -1;
    var blk_prev: i64 = -1;
    var seen_blk = false;
    for f in h2_order {
        if f < 0 { continue; }
        h2_frames.items[f].next = -1;
        if tail < 0 { head = f; } else { h2_frames.items[tail].next = f; }
        if !seen_blk {
            let fr .= h2_frames.items[f];
            if fr.blocked || fr.stream < 0 { seen_blk = true; }
            else { blk_prev = f; }
        }
        tail = f;
    }
    h2_conns.items[h].out = head;
    h2_conns.items[h].out_blk_prev = blk_prev;
    if failed { h2_tcp(h).err = true; return -1; }
    var c2 .= h2_conns.items[h];
    if head >= 0 {
        c2.wblocked = true;
        if cc.ur_id >= 0 {
            if cc.t13 >= 0 { ur_conn_arm_pollout(cc.ur_id); } else { ur_conn_want_tx_wake(cc.ur_id); }
        }
        let L .= h2_loc(h);
        c2.tkind = T_WRITE;
        hn_timer(h2_tcp(h), c2.conn, L.send_timeout);
        return 1;
    }
    c2.wblocked = false;
    if c2.tkind == T_WRITE { c2.tkind = 0; hn_untimer(h2_tcp(h)); }
    return 0;
}

// ---------------------------------------------------------------- stream output (the write shims' side)
let H2_QMAX: i64 = 1048576;             // queued bytes of a connection beyond which streams wait for the socket
var h2_qwait: H2Wake[>..<] = [];        // streams refused for the queue size: woken when it drains
var h2_fbuf: u8[>..<] = [];

// ngx_http_v2_waiting_queue: ordered by rank, then weight.
fn h2_waiting_queue(h: i64, s: i64) {
    var st .= h2_streams.items[s];
    if st.waiting { return; }
    st.waiting = true;
    let rank = if st.node >= 0 { h2_nodes.items[st.node].rank } else { 0 };
    let rw = if st.node >= 0 { h2_nodes.items[st.node].rel_weight } else { 0.0 };
    var c .= h2_conns.items[h];
    var q = c.w_tail;
    while q >= 0 {
        let x .= h2_streams.items[q];
        let xr = if x.node >= 0 { h2_nodes.items[x.node].rank } else { 0 };
        let xw = if x.node >= 0 { h2_nodes.items[x.node].rel_weight } else { 0.0 };
        if xr < rank || (xr == rank && xw >= rw) { break; }
        q = x.w_prev;
    }
    // insert after q (-1: at the head)
    let nx = if q >= 0 { h2_streams.items[q].w_next } else { c.w_head };
    st.w_prev = q;
    st.w_next = nx;
    if q >= 0 { h2_streams.items[q].w_next = s; } else { c.w_head = s; }
    if nx >= 0 { h2_streams.items[nx].w_prev = s; } else { c.w_tail = s; }
}

fn h2_waiting_remove(h: i64, s: i64) {
    var st .= h2_streams.items[s];
    if !st.waiting { return; }
    var c .= h2_conns.items[h];
    if st.w_prev >= 0 { h2_streams.items[st.w_prev].w_next = st.w_next; } else { c.w_head = st.w_next; }
    if st.w_next >= 0 { h2_streams.items[st.w_next].w_prev = st.w_prev; } else { c.w_tail = st.w_prev; }
    st.waiting = false; st.w_prev = -1; st.w_next = -1;
}

// How much stream s may write now; a negative errno when nothing.
fn h2_room(c: Conn&) -> i64 {
    let s = c.h2s;
    var st .= h2_streams.items[s];
    let h = st.h2;
    if c.err || st.fin_q || st.rst_sent || st.out_closed { return -32; }
    var hc .= h2_conns.items[h];
    if st.send_window <= 0 { st.exhausted = true; st.wwait = true; return -E_AGAIN; }
    if hc.send_window == 0 { h2_waiting_queue(h, s); st.wwait = true; return -E_AGAIN; }
    if (hc.wblocked && st.queued > 0) || hc.qbytes >= H2_QMAX {
        st.wwait = true;
        if !st.qwaiting {
            st.qwaiting = true;
            h2_qwait.push(H2Wake { s: s, gen: st.gen });
        }
        return -E_AGAIN;
    }
    var room = hc.send_window;
    if st.send_window < room { room = st.send_window; }
    if H2_QMAX - hc.qbytes < room { room = H2_QMAX - hc.qbytes; }
    return room;
}

// DATA frames for take bytes of a then b (ngx_http_v2_send_chain).
// Packs up to 16 chunks (<= 65536 payload bytes) into one contiguous H2Frame to avoid per-chunk allocations and h2_scratch copies.
fn h2_data(c: Conn&, a: const u8[:], b: const u8[:], take: i64) {
    let s = c.h2s;
    let h = h2_streams.items[s].h2;
    var fs = hc_locs[cq(c).loc].h2_chunk;
    if h2_conns.items[h].frame_size < fs { fs = h2_conns.items[h].frame_size; }
    let sid = h2_streams.items[s].id;
    let batch_max = if fs * 16 < 65536 { fs * 16 } else { 65536 };
    var done: i64 = 0;
    while done < take {
        var btake = take - done;
        if btake > batch_max { btake = batch_max; }
        let n_chunks = (btake + fs - 1) / fs;
        let wire_len = btake + n_chunks * 9;
        let f = h2_frame_alloc(h, wire_len, 2, s);
        let base_off = h2_frames.items[f].off;
        var wp = base_off;
        var last_hoff: i64 = 0;
        var bdone: i64 = 0;
        while bdone < btake {
            var len = btake - bdone;
            if len > fs { len = fs; }
            last_hoff = wp - base_off;
            h2_put_head_mem(wp, len, F_DATA, 0, sid);
            wp += 9;
            // bytes [done + bdone, done + bdone + len) of a ++ b directly into the packed frame slice
            var from = done + bdone;
            let to = from + len;
            if from < a.len {
                let e = if to < a.len { to } else { a.len };
                let n1 = e - from;
                hn_mem.items[wp..wp + n1].move_from(a[from..e]);
                wp += n1;
                from = e;
            }
            if from < to {
                let n2 = to - from;
                hn_mem.items[wp..wp + n2].move_from(b[from - a.len..to - a.len]);
                wp += n2;
            }
            bdone += len;
        }
        h2_frames.items[f].dlen = btake;
        h2_frames.items[f].last_hdr_off = last_hoff as! i32;
        h2_queue_frame(h, f);
        var hc .= h2_conns.items[h];
        hc.send_window -= btake;
        hc.send_queued += btake;
        var st .= h2_streams.items[s];
        st.send_window -= btake;
        st.queued++;
        st.last_df = f;
        st.last_seq = h2_frames.items[f].seq;
        st.hsize += n_chunks * 9;
        c.sent += n_chunks * 9;
        done += btake;
    }
    h2_post(h);
}

// The shims of http/hconn.goose: bytes taken, or a negative errno (E_AGAIN: wait for the stream's wake-up).
fn h2_write(c: Conn&, a: const u8[:], b: const u8[:]) -> i64 {
    let total = a.len + b.len;
    if total == 0 { return 0; }
    let room = h2_room(c);
    if room < 0 { return room; }
    let take = if total < room { total } else { room };
    h2_data(c, a, b, take);
    h2_streams.items[c.h2s].wwait = false;
    return take;
}

fn h2_sendfile(c: Conn&, fd: i32, off: i64, cnt: i64) -> i64 {
    if cnt == 0 { return 0; }
    let room = h2_room(c);
    if room < 0 { return room; }
    var take = if cnt < room { cnt } else { room };
    h2_fbuf.resize(take, 0);
    var got: i64 = 0;
    while got < take {
        let n = hio_pread(fd, h2_fbuf[got..take], off + got);
        if n < 0 { return n; }
        if n == 0 { break; }
        got += n;
    }
    if got == 0 { return 0; }
    h2_data(c, h2_fbuf[..got], h2_fbuf[0..0], got);
    h2_streams.items[c.h2s].wwait = false;
    return got;
}

// ngx_http_test_reading for a stream: 0 (the client went away) or -E_AGAIN.
fn h2_peek(c: Conn&) -> i64 { if c.err || c.eof { return 0; } return -E_AGAIN; }

// One header frame (HEADERS + CONTINUATION as needed) for a header block in h2_hb[from..].
fn h2_headers_frame(h: i64, s: i64, from: i64, fin: bool) -> i64 {
    let sid = h2_streams.items[s].id;
    let fs = h2_conns.items[h].frame_size;
    var rest = h2_hb.len - from;
    let nfr = if rest == 0 { 1 } else { (rest + fs - 1) / fs };
    let f = h2_frame_alloc(h, rest + nfr * 9, 1, s);
    var dst = h2_frames.items[f].off;
    var pos = from;
    var typ = F_HEADERS;
    var flags = if fin { FL_END_STREAM } else { 0 };
    loop {
        var len = fs;
        if rest <= fs { len = rest; flags |= FL_END_HEADERS; }
        h2_put_head_mem(dst, len, typ, flags, sid);
        dst += 9;
        if len > 0 {
            hn_mem.items[dst..dst + len].move_from(h2_hb[pos..pos + len]);
            dst += len;
        }
        pos += len;
        rest -= len;
        if rest == 0 { break; }
        typ = F_CONTINUATION;
        flags = 0;
    }
    h2_frames.items[f].blocked = true;
    h2_frames.items[f].fin = fin;
    return f;
}

// Reusable trailer memo & inline DATA(END_STREAM) view.
var h2_trl_k: u8[..32] = [];
var h2_trl_v: u8[..32] = [];
var h2_trl_hp: u8[..80] = [];
// Zero-copy view of a complete DATA(END_STREAM) frame immediately following HEADERS in h2_rbuf.
// Valid only synchronously during h2_run_request(s); any unconsumed bytes spill to st.pr_off on return.
var h2_inline_s: i64 = -1;
var h2_inline_from_pr: bool = false;
var h2_inline_pos: i64 = 0;
var h2_inline_len: i64 = 0;

// Encodes compact per-connection HPACK response headers for a pf_fr slot using H2Enc.
fn h2_enc_emit_fr(h: i64, slot: i64, out: u8[>..<]&) {
    out.clear();
    h2_enc_begin(h, out);
    var e .= h2_encs[h];
    let m .= pf_fr_meta[slot];
    let h2e .= pf_fr_h2[slot];
    out.push(136);   // :status 200
    let st_s = if h2e.srv_tok == 0 { "nginx" } else { "nginx/1.30.8" };
    h2_enc_hdr(e, out, H2E_SRV, h2e.srv_tok as u64, 54, 6, st_s, true);
    h2_enc_hdr(e, out, H2E_DATE, ht_sec as! u64, 33, 4, ht_http, true);
    h2_enc_hdr(e, out, H2E_CT, h2e.ct_h, 31, 12, h2e.ct[..], true);
    h2_enc_cl(e, out, m.body_len, h2e.cl[..]);
    if h2e.lm.len > 0 {
        h2_enc_hdr(e, out, H2E_LM, h2e.lm_sec as! u64, 44, 13, h2e.lm[..], true);
    }
    if h2e.emit_vary {
        h2_enc_hdr(e, out, H2E_VARY, 1, 59, 4, "Accept-Encoding", true);
    }
    if h2e.has_etag {
        h2_write_lit_no_idx(out, 34, h2e.et[..]);
    }
    if h2e.ce_enc == 1 {
        h2_enc_hdr(e, out, H2E_CE, 1, 26, 16, "br", true);
    } else if h2e.ce_enc == 2 {
        h2_enc_hdr(e, out, H2E_CE, 2, 26, 16, "gzip", true);
    }
    if h2e.has_ar {
        h2_enc_hdr(e, out, H2E_AR, 1, 18, 13, "bytes", true);
    }
}

const H2E_DIGITS = "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
var h2e_ct_last: u8[..64] = [];
var h2e_ct_last_h: u64 = 0;

inline fn h2_ct_hash_cached(ct: const u8[:]) -> u64 {
    if ct.len > 0 && ct.len <= 64 && pf_eq(ct, h2e_ct_last[..]) {
        return h2e_ct_last_h;
    }
    let cth = hash_fast(ct);
    if ct.len > 0 && ct.len <= 64 {
        h2e_ct_last.clear();
        h2e_ct_last.append(ct);
        h2e_ct_last_h = cth;
    }
    return cth;
}

// Encodes compact per-connection HPACK response headers for a fast_dyn 200 response using H2Enc.
// Uses a 1-slot per-connection encoded cache when dynamic table state, ht_sec, ct, and blen match.
fn h2_enc_emit_dyn(h: i64, srv_tok: i64, ct: const u8[:], blen: i64, out: u8[>..<]&) {
    var e .= h2_encs[h];
    let st_b: u8 = if srv_tok == 0 { 0 } else { 1 };
    let cth = h2_ct_hash_cached(ct);
    if !e.pending_upd && e.dc_len > 0 && e.dc_added == e.added && e.dc_del == e.deleted
        && e.dc_sec == ht_sec && e.dc_blen == blen && e.dc_st == st_b && e.dc_cth == cth
        && (e.dc_ct_len as i64) == ct.len && pf_eq(ct, e.dc_ct[..e.dc_ct_len]) {
        out.clear();
        out.append(e.dc_buf[..e.dc_len]);
        return;
    }
    let had_upd = e.pending_upd;
    let added0 = e.added;
    out.clear();
    h2_enc_begin(h, out);
    out.push(136);   // :status 200
    let st_k: u64 = st_b;
    let st_s = if srv_tok == 0 { "nginx" } else { "nginx/1.30.8" };
    h2_enc_hdr(e, out, H2E_SRV, st_k, 54, 6, st_s, true);
    h2_enc_hdr(e, out, H2E_DATE, ht_sec as! u64, 33, 4, ht_http, true);
    h2_enc_hdr(e, out, H2E_CT, cth, 31, 12, ct, ct.len <= 64);
    if blen >= 0 && blen < 10 {
        let p = blen * 2 + 1;
        h2_enc_cl(e, out, blen, H2E_DIGITS[p..p + 1]);
    } else if blen >= 10 && blen < 100 {
        let p = blen * 2;
        h2_enc_cl(e, out, blen, H2E_DIGITS[p..p + 2]);
    } else {
        h2_tmpv.clear();
        format(h2_tmpv, blen);
        h2_enc_cl(e, out, blen, h2_tmpv[..]);
    }
    // Only cache pure non-mutating header blocks (zero dynamic-table insertions & no 0x20 size update prefix).
    if !had_upd && e.added == added0 && !e.pending_upd && out.len > 0 && out.len <= 32 && ct.len > 0 && ct.len <= 32 {
        e.dc_added = e.added;
        e.dc_del = e.deleted;
        e.dc_sec = ht_sec;
        e.dc_blen = blen;
        e.dc_cth = cth;
        e.dc_st = st_b;
        e.dc_len = out.len as! u8;
        pf_copy(e.dc_buf[..out.len], out[..]);
        e.dc_ct_len = ct.len as! u8;
        pf_copy(e.dc_ct[..ct.len], ct);
    }
}

fn h2_emit_hb_head(r: Req&, c: Conn&, s: i64, h: i64) {
    let fin = r.header_only || (r.o_clen == 0 && !r.expect_trailers);
    let f = h2_headers_frame(h, s, 0, fin);
    h2_queue_blocked_frame(h, f);
    var stm .= h2_streams.items[s];
    stm.queued++;
    stm.initialized = true;
    let total = h2_frames.items[f].len;
    stm.hsize += total;
    c.sent += total;
    if fin { stm.fin_q = true; }
    r.header_size = 0;
    h2_post(h);
}

fn h2_fast_ret_head(r: Req&, L: HLoc&) {
    var c .= rc_of(r);
    let s = c.h2s;
    let h = h2_streams.items[s].h2;
    h2_enc_emit_dyn(h, L.server_tokens, hs(L.default_type), L.fast_ret_body.len, h2_hb);
    h2_emit_hb_head(r, c, s, h);
}

fn h2_fast_static_head(r: Req&, L: HLoc&, ent: i64) {
    let e .= fc_ents[ent];
    var c .= rc_of(r);
    let s = c.h2s;
    let h = h2_streams.items[s].h2;
    h2_hb.clear();
    h2_enc_begin(h, h2_hb);
    var enc .= h2_encs[h];
    h2_hb.push(136);   // :status 200
    let st_k: u64 = if L.server_tokens == 0 { 0 } else { 1 };
    let st_s = if L.server_tokens == 0 { "nginx" } else { "nginx/1.30.8" };
    h2_enc_hdr(enc, h2_hb, H2E_SRV, st_k, 54, 6, st_s, true);
    h2_enc_hdr(enc, h2_hb, H2E_DATE, ht_sec as! u64, 33, 4, ht_http, true);
    h2_enc_hdr(enc, h2_hb, H2E_CT, hash_fast(e.ct_str[..]), 31, 12, e.ct_str[..], e.ct_str.len <= 64);
    h2_tmpv.clear();
    format(h2_tmpv, e.st.size);
    h2_enc_cl(enc, h2_hb, e.st.size, h2_tmpv[..]);
    h2_enc_hdr(enc, h2_hb, H2E_LM, e.lm_sec as! u64, 44, 13, e.lm[..], true);
    if L.etag { h2_write_lit_no_idx(h2_hb, 34, e.et[..]); }
    if L.max_ranges != 0 { h2_enc_hdr(enc, h2_hb, H2E_AR, 1, 18, 13, "bytes", true); }
    h2_emit_hb_head(r, c, s, h);
}

// ngx_http_v2_header_filter (the main request of a stream).
fn h2_header_filter(r: Req&) {
    var c .= rc_of(r);
    let s = c.h2s;
    let h = h2_streams.items[s].h2;
    let L .= hc_locs[r.loc];
    if r.method == M_HEAD { r.header_only = true; }
    var status: i64 = 0;
    let st = r.o_status;
    if st == 200 { status = 8; }
    else if st == 204 {
        r.header_only = true; r.o_ctype = RStr {}; r.o_clen = -1; r.o_lmt = -1;
        status = 9;
    } else if st == 206 { status = 10; }
    else if st == 304 { r.header_only = true; status = 11; }
    else {
        r.o_lmt = -1;
        if st == 400 { status = 12; } else if st == 404 { status = 13; } else if st == 500 { status = 14; }
    }
    h2_hb.clear();
    h2_enc_begin(h, h2_hb);
    var enc .= h2_encs[h];
    if status != 0 { h2_hb.push((128 + status) as! u8); }
    else {
        h2_hb.push(0x08);   // Literal Without Indexing, name index 8 (:status)
        h2_hb.push(3);
        format_int(h2_hb, st, 10, 3, '0');
    }
    if r.o_server == -1 {
        let st_k: u64 = if L.server_tokens == 0 { 0 } else { 1 };
        let st_s = if L.server_tokens == 0 { "nginx" } else { "nginx/1.30.8" };
        h2_enc_hdr(enc, h2_hb, H2E_SRV, st_k, 54, 6, st_s, true);
    }
    if r.o_date == -1 { h2_enc_hdr(enc, h2_hb, H2E_DATE, ht_sec as! u64, 33, 4, ht_http, true); }
    if r.o_ctype.len > 0 {
        let ct = rq_s(r, r.o_ctype);
        if no_crlf_nul(ct) {
            if r.o_charset.len > 0 {
                let cs = rq_s(r, r.o_charset);
                if no_crlf_nul(cs) {
                    h2_tmpv.clear();
                    format(h2_tmpv, ct, "; charset=", cs);
                    h2_write_lit_no_idx(h2_hb, 31, h2_tmpv);
                } else {
                    h2_enc_hdr(enc, h2_hb, H2E_CT, hash_fast(ct), 31, 12, ct, ct.len <= 64);
                }
            } else {
                h2_enc_hdr(enc, h2_hb, H2E_CT, hash_fast(ct), 31, 12, ct, ct.len <= 64);
            }
        }
    }
    if r.o_clen >= 0 {
        h2_tmpv.clear();
        format(h2_tmpv, r.o_clen);
        h2_enc_cl(enc, h2_hb, r.o_clen, h2_tmpv[..]);
    }
    if r.o_lm < 0 && r.o_lmt != -1 {
        if pf_lm_ent >= 0 && pf_lm_ent < fc_ents.len && fc_ents[pf_lm_ent].lm_sec == r.o_lmt {
            h2_enc_hdr(enc, h2_hb, H2E_LM, r.o_lmt as! u64, 44, 13, fc_ents[pf_lm_ent].lm[..], true);
        } else {
            h2_tmpv.clear();
            ht_http_date(h2_tmpv, r.o_lmt);
            h2_enc_hdr(enc, h2_hb, H2E_LM, r.o_lmt as! u64, 44, 13, h2_tmpv[..], true);
        }
    }
    var loc_emitted = -1;
    if r.o_loc >= 0 && ohs(r)[r.o_loc].on && ohs(r)[r.o_loc].val.len > 0 {
        if oh_val(r, r.o_loc)[0] == '/' && L.absolute_redirect {
            var loc: u8[>..<] = [];
            let is_ssl = rc_of(r).tls_on;
            loc.append(if is_ssl { "https://" } else { "http://" });
            if L.server_name_in_redirect { loc.append(hs(hc_srvs[r.srv].name)); }
            else if r.host.len > 0 { loc.append(rq_s(r, r.host)); }
            else {
                ho_local(r);
                if rc_of(r).lfam == 6 { loc.push('['); in_ntop6(loc, rc_of(r).laddr6); loc.push(']'); }
                else { hv_addr(loc, rc_of(r).laddr); }
            }
            ho_local(r);
            var port = rc_of(r).lport;
            let def_port = if is_ssl { 443 } else { 80 };
            if !L.port_in_redirect || port == def_port { port = 0; }
            if port != 0 { format(loc, ":", port); }
            loc.append(oh_val(r, r.o_loc));
            ohs(r)[r.o_loc].val = rq_add(r, loc);
            ohs(r)[r.o_loc].key = rq_add(r, "Location");
        }
        loc_emitted = r.o_loc;
        h2_write_lit_no_idx(h2_hb, 46, oh_val(r, r.o_loc));
    }
    if r.gzip_vary && (L.gz_vary || L.brs == 1) {
        h2_enc_hdr(enc, h2_hb, H2E_VARY, 1, 59, 4, "Accept-Encoding", true);
    }
    for &hd, i in ohs(r) {
        if !hd.on || i == loc_emitted { continue; }
        if r.trl_at >= 0 && i >= r.trl_at { continue; }
        h2_hb.push(0);
        h2_string_encode(h2_hb, rq_s(r, hd.key), true);
        h2_string_encode(h2_hb, rq_s(r, hd.val), false);
    }
    let fin = r.header_only || (r.o_clen == 0 && !r.expect_trailers);
    let f = h2_headers_frame(h, s, 0, fin);
    h2_queue_blocked_frame(h, f);
    var stm .= h2_streams.items[s];
    stm.queued++;
    stm.initialized = true;
    let total = h2_frames.items[f].len;
    stm.hsize += total;
    c.sent += total;
    if fin { stm.fin_q = true; }
    r.header_size = 0;
    h2_post(h);
}

// ngx_http_v2_early_hints_filter: a HEADERS frame with ":status: 103" and the hints (lines "name: value\r\n").
fn h2_early_hints(c: Conn&, lines: const u8[:]) {
    let s = c.h2s;
    let h = h2_streams.items[s].h2;
    if c.err { return; }
    h2_hb.clear();
    h2_enc_begin(h, h2_hb);
    h2_hb.push(0x08);
    h2_hb.push(3);
    h2_hb.append("103");
    var k: i64 = 0;
    while k < lines.len {
        var e = k;
        while e < lines.len && lines[e] != '\n' { e++; }
        var le = e;
        if le > k && lines[le - 1] == '\r' { le--; }
        let line = lines[k..le];
        k = e + 1;
        var colon: i64 = 0;
        while colon < line.len && line[colon] != ':' { colon++; }
        if colon == 0 || colon >= line.len { continue; }
        var vs = colon + 1;
        while vs < line.len && line[vs] == ' ' { vs++; }
        h2_hb.push(0);
        h2_string_encode(h2_hb, line[..colon], true);
        h2_string_encode(h2_hb, line[vs..], false);
    }
    let f = h2_headers_frame(h, s, 0, false);
    h2_queue_blocked_frame(h, f);
    var stm .= h2_streams.items[s];
    stm.queued++;
    let total = h2_frames.items[f].len;
    stm.hsize += total;
    c.sent += total;
    h2_post(h);
}

// The response is complete (ngx_http_v2_send_chain with the last buffer): END_STREAM on its last DATA frame, an
// empty DATA frame, or the trailers.
fn h2_finish(c: Conn&) {
    let s = c.h2s;
    var st .= h2_streams.items[s];
    if st.fin_q || st.rst_sent || c.err { return; }
    let h = st.h2;
    var r .= cq(c);
    if r.expect_trailers || r.up_trl.len > 0 {
        let L .= hc_locs[r.loc];
        let safe = ho_safe_status(r.o_status);
        r.trl_at = r.oh_n;
        h2_hb.clear();
        let trl_has_upd = h2_encs[h].pending_upd;
        let trl_min_cap = h2_encs[h].min_cap;
        if trl_has_upd { h2_enc_begin(h, h2_hb); }
        let trl_start = h2_hb.len;
        var k: i64 = 0;
        while ho_up_trailer(r, k) {
            oh_push(r, ho_tn, ho_tv);
            h2_hb.push(0);
            h2_string_encode(h2_hb, ho_tn, true);
            h2_string_encode(h2_hb, ho_tv, false);
        }
        for i in L.trl_n {
            let t = hc_addhdrs[L.trl_start + i];
            if !safe && !t.always { continue; }
            h2_tmpv.clear();
            http_eval_cv(r, t.value, h2_tmpv);
            if h2_tmpv.len == 0 { continue; }
            let tn = hs(t.name);
            if !L.alog_off || L.post_action.len > 0 || i + 1 < L.trl_n { oh_push(r, tn, h2_tmpv); }
            if tn.len <= 32 && h2_tmpv.len <= 32 && h2_trl_k.len == tn.len && h2_trl_v.len == h2_tmpv.len
                && h2_trl_k[..] == tn && h2_trl_v[..] == h2_tmpv[..] {
                h2_hb.append(h2_trl_hp[..]);
            } else if tn.len <= 32 && h2_tmpv.len <= 32 {
                h2_tmpn.clear();
                h2_tmpn.push(0);
                h2_string_encode(h2_tmpn, tn, true);
                h2_string_encode(h2_tmpn, h2_tmpv, false);
                h2_trl_k.clear(); h2_trl_k.append(tn);
                h2_trl_v.clear(); h2_trl_v.append(h2_tmpv);
                h2_trl_hp.clear(); h2_trl_hp.append(h2_tmpn);
                h2_hb.append(h2_trl_hp[..]);
            } else {
                h2_hb.push(0);
                h2_string_encode(h2_hb, tn, true);
                h2_string_encode(h2_hb, h2_tmpv, false);
            }
        }
        if h2_hb.len == trl_start {
            if trl_has_upd { h2_encs[h].pending_upd = true; h2_encs[h].min_cap = trl_min_cap; }
            h2_hb.clear();
        }
        if h2_hb.len > 0 {
            var st2 .= h2_streams.items[s];
            let lf = st2.last_df;
            let twire = 9 + h2_hb.len;
            if lf >= 0 && !trl_has_upd && !st2.fin_sep && h2_hb.len <= h2_conns.items[h].frame_size
                && h2_frames.items[lf].seq == st2.last_seq && h2_frames.items[lf].pos == 0
                && !h2_frames.items[lf].blocked && h2_frames.items[lf].stream == s
                && h2_frames.items[lf].len + twire <= h2_frames.items[lf].cap {
                var fr .= h2_frames.items[lf];
                let dst = fr.off + fr.len;
                h2_put_head_mem(dst, h2_hb.len, F_HEADERS, FL_END_STREAM | FL_END_HEADERS, st2.id);
                hn_mem.items[dst + 9..dst + twire].move_from(h2_hb[..]);
                fr.len += twire;
                fr.fin = true;
                h2_conns.items[h].qbytes += twire;
                h2_conns.items[h].payload_bytes += h2_hb.len;
                st2.fin_q = true;
                st2.hsize += twire;
                c.sent += twire;
                h2_post(h);
                return;
            }
            let f = h2_headers_frame(h, s, 0, true);
            h2_queue_frame(h, f);
            var st_t .= h2_streams.items[s];
            st_t.queued++;
            st_t.fin_q = true;
            st_t.hsize += h2_frames.items[f].len;
            c.sent += h2_frames.items[f].len;
            h2_post(h);
            return;
        }
    }
    var st3 .= h2_streams.items[s];
    let lf = st3.last_df;
    if lf >= 0 && !st3.fin_sep && h2_frames.items[lf].seq == st3.last_seq && h2_frames.items[lf].pos == 0 && !h2_frames.items[lf].blocked && h2_frames.items[lf].stream == s {
        var fr .= h2_frames.items[lf];
        let fh_off = fr.off + fr.last_hdr_off + 4;
        hn_mem.items[fh_off] = hn_mem.items[fh_off] | FL_END_STREAM;
        fr.fin = true;
        st3.fin_q = true;
        h2_post(h);
        return;
    }
    h2_hb.clear();
    h2_put_head(h2_hb, 0, F_DATA, FL_END_STREAM, st3.id);
    let f = h2_frame_new(h, h2_hb, 2, s);
    h2_frames.items[f].fin = true;
    h2_queue_frame(h, f);
    var st4 .= h2_streams.items[s];
    st4.queued++;
    st4.fin_q = true;
    st4.hsize += 9;
    c.sent += 9;
    h2_post(h);
}

// r->header_size for the access log.
fn h2_log_sizes(c: Conn&) {
    if c.h2s < 0 || !c.has_req { return; }
    cq(c).header_size = h2_streams.items[c.h2s].hsize;
}

// ---------------------------------------------------------------- the frame state machine (input)
fn h2_conn_error(h: i64, err: i64) -> i64 { h2_finalize(h, err); return -1; }

fn h2_save(h: i64, pos: i64, end: i64, handler: i64) -> i64 {
    let size = end - pos;
    if size > H2_STATE_BUFFER_SIZE {
        hl_conn_error(h2_tcp(h), 2, -1, str("state buffer overflow: ", size, " bytes required"), ACT_H2);
        return h2_conn_error(h, H2_INTERNAL_ERROR);
    }
    var c .= h2_conns.items[h];
    for k in size { c.sbuf[k] = h2_rbuf[pos + k]; }
    c.sbuf_used = size;
    c.st = handler;
    c.incomplete = true;
    return end;
}

fn h2_headers_save(h: i64, pos: i64, end: i64, handler: i64) -> i64 {
    let s = h2_conns.items[h].stream;
    if s >= 0 {
        let fci = h2_streams.items[s].fc;
        var fc .= hn_conns.items[fci];
        if fc.deadline == 0 { hn_timer(fc, fci, hc_srvs[cq(fc).srv].client_header_timeout); }
    }
    return h2_save(h, pos, end, handler);
}

// ngx_http_v2_parse_int: the value, or -2 (again), -3 (too long), -1 (error).
fn h2_parse_int(h: i64, pos: i64&, end0: i64, prefix: i64) -> i64 {
    var c .= h2_conns.items[h];
    let start = pos;
    var p = start;
    var end = end0;
    var value = (h2_rbuf[p] as i64) & prefix;
    p++;
    if value != prefix {
        if c.length == 0 { return -1; }
        c.length--;
        pos = p;
        return value;
    }
    if end - start > H2_INT_OCTETS { end = start + H2_INT_OCTETS; }
    var shift: i64 = 0;
    while p != end {
        let octet = h2_rbuf[p] as i64;
        p++;
        value += (octet & 0x7f) << shift;
        if octet < 128 {
            if p - start > c.length { return -1; }
            c.length -= p - start;
            pos = p;
            return value;
        }
        shift += 7;
    }
    if end - start >= c.length { return -1; }
    if end == start + H2_INT_OCTETS { return -3; }
    return -2;
}

fn h2_run_state(h: i64, st: i64, pos: i64, end: i64) -> i64 {
    return match st {
        S_PREFACE => h2_s_preface(h, pos, end), S_PREFACE_END => h2_s_preface_end(h, pos, end),
        S_HEAD => h2_s_head(h, pos, end), S_DATA => h2_s_data(h, pos, end), S_READ_DATA => h2_s_read_data(h, pos, end),
        S_HEADERS => h2_s_headers(h, pos, end), S_HEADER_BLOCK => h2_s_header_block(h, pos, end),
        S_FIELD_LEN => h2_s_field_len(h, pos, end), S_FIELD_HUFF => h2_s_field_huff(h, pos, end),
        S_FIELD_RAW => h2_s_field_raw(h, pos, end), S_FIELD_SKIP => h2_s_field_skip(h, pos, end),
        S_HEADER_COMPLETE => h2_s_header_complete(h, pos, end), S_PRIORITY => h2_s_priority(h, pos, end),
        S_RST_STREAM => h2_s_rst_stream(h, pos, end), S_SETTINGS => h2_s_settings(h, pos, end),
        S_SETTINGS_PARAMS => h2_s_settings_params(h, pos, end), S_PUSH_PROMISE => h2_s_push_promise(h, pos, end),
        S_PING => h2_s_ping(h, pos, end), S_GOAWAY => h2_s_goaway(h, pos, end),
        S_WINDOW_UPDATE => h2_s_window_update(h, pos, end), S_CONTINUATION => h2_s_continuation(h, pos, end),
        S_SKIP_PADDED => h2_s_skip_padded(h, pos, end), _ => h2_s_skip(h, pos, end),
    };
}

fn h2_s_preface(h: i64, pos: i64, end: i64) -> i64 {
    if end - pos < 16 { return h2_save(h, pos, end, S_PREFACE); }
    if h2_rbuf[pos..pos + 16] != H2_PREFACE[..16] {
        h2_log(h, "invalid http2 connection preface \"PRI * HTTP/2.0\r\n\"");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    return h2_s_preface_end(h, pos + 16, end);
}

fn h2_s_preface_end(h: i64, pos: i64, end: i64) -> i64 {
    if end - pos < 8 { return h2_save(h, pos, end, S_PREFACE_END); }
    if h2_rbuf[pos..pos + 8] != H2_PREFACE[16..] {
        h2_log(h, "invalid http2 connection preface \"\r\nSM\r\n\r\n\"");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    return h2_s_head(h, pos + 8, end);
}

fn h2_s_head(h: i64, pos: i64, end: i64) -> i64 {
    if end - pos < 9 {
        if h2f_out_len > 0 && h2f_out_h == h {
            h2f_out_flush(h);
            if h2_tcp(h).err { h2f_prev_h = -1; h2_finalize(h, 0); return -1; }
        }
        return h2_save(h, pos, end, S_HEAD);
    }
    let head = h2_u32(h2_rbuf, pos);
    var c .= h2_conns.items[h];
    c.length = head >> 8;
    c.flags = h2_rbuf[pos + 4] as i64;
    c.sid = h2_u32(h2_rbuf, pos + 5) & 0x7fffffff;
    let typ = head & 0xff;
    let p = pos + 9;
    if c.length > H2_LOCAL_MAX_FRAME_SIZE || ((typ == 1 || typ == 9) && c.length > h2_max_hdr_frame_size(h2_srv(h))) {
        h2_log(h, str("client sent frame with length ", c.length, " exceeding max frame size"));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if typ != 1 && typ != 8 && typ != 2 && h2f_out_len > 0 && h2f_out_h == h {
        h2f_out_flush(h);
        if h2_tcp(h).err { h2f_prev_h = -1; h2_finalize(h, 0); return -1; }
    }
    if typ >= 10 {
        h2_log(h, str("client sent frame with unknown type ", typ));
        return h2_s_skip(h, p, end);
    }
    return match typ {
        0 => h2_s_data(h, p, end), 1 => h2_s_headers(h, p, end), 2 => h2_s_priority(h, p, end),
        3 => h2_s_rst_stream(h, p, end), 4 => h2_s_settings(h, p, end), 5 => h2_s_push_promise(h, p, end),
        6 => h2_s_ping(h, p, end), 7 => h2_s_goaway(h, p, end), 8 => h2_s_window_update(h, p, end),
        _ => h2_s_continuation(h, p, end),
    };
}

fn h2_s_data(h: i64, pos0: i64, end: i64) -> i64 {
    var pos = pos0;
    var c .= h2_conns.items[h];
    let size = c.length;
    if (c.flags & FL_PADDED) != 0 {
        if c.length == 0 {
            h2_log(h, "client sent padded DATA frame with incorrect length: 0");
            return h2_conn_error(h, H2_SIZE_ERROR);
        }
        if end - pos == 0 { return h2_save(h, pos, end, S_DATA); }
        c.padding = h2_rbuf[pos] as i64;
        pos++;
        if c.padding >= size {
            h2_log(h, str("client sent padded DATA frame with incorrect length: ", size, ", padding: ", c.padding));
            return h2_conn_error(h, H2_PROTOCOL_ERROR);
        }
        c.length -= 1 + c.padding;
    }
    if c.sid == 0 {
        h2_log(h, "client sent DATA frame with incorrect identifier");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    if size > c.recv_window {
        h2_log(h, str("client violated connection flow control: received DATA frame length ", size, ", available window ", c.recv_window));
        return h2_conn_error(h, H2_FLOW_CTRL_ERROR);
    }
    c.recv_window -= size;
    if c.recv_window < H2_MAX_WINDOW / 4 {
        h2_send_window_update(h, 0, H2_MAX_WINDOW - h2_conns.items[h].recv_window);
        h2_conns.items[h].recv_window = H2_MAX_WINDOW;
    }
    let sid = h2_conns.items[h].sid;
    if (sid % 2) == 0 || sid > h2_conns.items[h].last_sid {
        h2_log(h, str("client sent DATA frame for idle stream ", sid));
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    let node = h2_get_node(h, sid, false);
    if node < 0 || h2_nodes.items[node].stream < 0 {
        if node >= 0 && h2_nodes.items[node].srv_rst { return h2_s_skip_padded(h, pos, end); }
        h2_log(h, str("client sent DATA frame for closed stream ", sid));
        return h2_conn_error(h, H2_STREAM_CLOSED);
    }
    var s = h2_nodes.items[node].stream;
    if h2_streams.items[s].pending_run {
        h2_streams.items[s].pending_run = false;
        h2_run_request(s);
        if !h2_conns.items[h].live { return -1; }
        let n2 = h2_get_node(h, sid, false);
        if n2 < 0 || h2_nodes.items[n2].stream != s || !h2_streams.items[s].live { return h2_s_skip_padded(h, pos, end); }
    }
    if size > h2_streams.items[s].recv_window && h2_streams.items[s].body_wait {
        let fci = h2_streams.items[s].fc;
        h2_streams.items[s].body_wait = false;
        h2_body_wait_clear(s);
        hn_conns.items[fci].st = CS_READ;
        hn_continue_content(fci);
        if !h2_conns.items[h].live { return -1; }
        let n2 = h2_get_node(h, sid, false);
        if n2 < 0 || h2_nodes.items[n2].stream != s || !h2_streams.items[s].live { return h2_s_skip_padded(h, pos, end); }
    }
    if size > h2_streams.items[s].recv_window && !h2_streams.items[s].rb_on && h2_body_will_buffer(s) {
        // NGINX reads the body as the request starts (the window of a buffered body opens at once): the request
        // that waits for this event to start its upstream starts reading the body now, into the bounded body store
        // a body start that fails (the preread already over client_max_body_size: 413) answers the request, as
        // NGINX did when the request started; this frame is then skipped, not a flow-control violation
        if h2_body_early(s) { h2_wake(s); return h2_s_skip_padded(h, pos, end); }
        let n2 = h2_get_node(h, h2_conns.items[h].sid, false);
        if n2 < 0 || h2_nodes.items[n2].stream != s || !h2_streams.items[s].live { return h2_s_skip_padded(h, pos, end); }
    }
    var st .= h2_streams.items[s];
    if size > st.recv_window {
        h2_log(h, str("client violated flow control for stream ", h2_nodes.items[node].id, ": received DATA frame length ", size,
                      ", available window ", st.recv_window));
        h2_terminate_stream(h, s, H2_FLOW_CTRL_ERROR);
        return h2_s_skip_padded(h, pos, end);
    }
    st.recv_window -= size;
    if st.no_flow_control && st.recv_window < H2_MAX_WINDOW / 4 {
        h2_send_window_update(h, st.id, H2_MAX_WINDOW - st.recv_window);
        h2_streams.items[s].recv_window = H2_MAX_WINDOW;
    }
    if h2_streams.items[s].in_closed {
        h2_log(h, str("client sent DATA frame for half-closed stream ", h2_streams.items[s].id));
        h2_terminate_stream(h, s, H2_STREAM_CLOSED);
        return h2_s_skip_padded(h, pos, end);
    }
    h2_conns.items[h].stream = s;
    return h2_s_read_data(h, pos, end);
}

fn h2_s_read_data(h: i64, pos0: i64, end: i64) -> i64 {
    var pos = pos0;
    let s = h2_conns.items[h].stream;
    if s < 0 { return h2_s_skip_padded(h, pos, end); }
    if h2_streams.items[s].skip_data { return h2_s_skip_padded(h, pos, end); }
    let fci = h2_streams.items[s].fc;
    let r .= cq(hn_conns.items[fci]);
    if r.content_length_n < 0 && !r.chunked { return h2_s_skip_padded(h, pos, end); }
    var size = end - pos;
    var c .= h2_conns.items[h];
    if size >= c.length {
        size = c.length;
        h2_streams.items[s].in_closed = (c.flags & FL_END_STREAM) != 0;
    }
    c.payload_bytes += size;
    if h2_streams.items[s].rb_on {
        h2_body_data(s, pos, size, h2_streams.items[s].in_closed);
    } else if h2_streams.items[s].body_wait {
        if !h2_body_wait_deliver(h, s, pos, size, h2_streams.items[s].in_closed) || !h2_conns.items[h].live { return -1; }
    } else if size > 0 {
        var st .= h2_streams.items[s];
        let lim = hc_srvs[r.srv].h2_preread;
        if size > lim - st.pr_len {
            hl_conn_error(h2_tcp(h), 2, -1, "http2 preread buffer is full", ACT_H2);
            return h2_conn_error(h, H2_INTERNAL_ERROR);
        }
        let need = st.pr_len + size;
        if !st.has_preread {
            st.has_preread = true;
            st.pr_len = 0;
            hn_grow(st.pr_off, st.pr_cap, need);
        } else if need > st.pr_cap {
            var cap = st.pr_cap * 2;
            if cap < need { cap = need; }
            if cap > lim { cap = lim; }
            hn_grow(st.pr_off, st.pr_cap, cap);
        }
        hn_mem.items[st.pr_off + st.pr_len..st.pr_off + st.pr_len + size].move_from(h2_rbuf[pos..pos + size]);
        st.pr_len += size;
    }
    pos += size;
    var c2 .= h2_conns.items[h];
    c2.length -= size;
    if c2.length > 0 { return h2_save(h, pos, end, S_READ_DATA); }
    if c2.padding > 0 { return h2_s_skip_padded(h, pos, end); }
    return h2_s_complete(h, pos, end);
}

fn h2f_make_nonprint_bs() -> ByteSet {
    var m: bool[256] = [false; 256];
    for i in 256 { m[i] = i < 0x20 || i >= 0x7f; }
    return byte_set(m);
}
// Contiguous complement of [0x20..0x7e] -> ByteSet kind=4 (2 SIMD ops/16B on NEON & SSE2).
let h2f_nonprint_bs = h2f_make_nonprint_bs();

inline fn h2f_clean_val(v: const u8[:]) -> bool {
    if v.len >= 16 {
        var pos: i64 = 0;
        loop {
            let k = find_any(v[pos..], h2f_nonprint_bs);
            if k < 0 { return true; }
            if v[pos + k] != 9 { return false; }
            pos += k + 1;
            if pos >= v.len { return true; }
        }
    }
    for ch in v { if (ch < 0x20 && ch != 9) || ch >= 0x7f { return false; } }
    return true;
}

checkfree inline fn h2f_clean_host(host: const u8[:]) -> bool {
    if host.len == 0 || host.len > 128 { return false; }
    var hl: i64 = 0;
    var port: i64 = 0;
    return hp_validate_host(host, hl, port) && hl > 0;
}

// Cold dynamic-table HPACK lookup helper using reusable module buffers (zero stack zeroing in h2_fast_headers).
// Accounts for n_idx uncommitted transactional 0x40..0x7f insertions (staged_bytes total size) without mutating c.hp.
fn h2f_dyn_hdr(h: i64, idx: i64, n_idx: i64, staged_bytes: i64, is_tls: bool, large_size: i64,
               hsum: i64&, reg_hdrs: i64&,
               got_method: bool&, got_scheme: bool&, got_path: bool&, got_host: bool&,
               got_ua: bool&, got_ref: bool&, seen_reg: bool&, got_ae: bool&, ae_br: bool&, ae_gz: bool&) -> bool {
    let d = idx - H2_STATIC_N - 1;
    if d < n_idx { return false; }   // back-reference into same-block staged entry: defer to slow path
    let old_d = d - n_idx;
    let hp .= h2_conns.items[h].hp;
    if n_idx > 0 {
        if !hp.on || staged_bytes > hp.size { return false; }
        var ev: i64 = 0;
        if staged_bytes > hp.free {
            let need = staged_bytes - hp.free;
            var freed: i64 = 0;
            while freed < need && hp.deleted + ev < hp.added {
                let e = h2_ents.items[hp.e_off + ((hp.deleted + ev) & 127)];
                freed += 32 + e.nlen + e.vlen;
                ev++;
            }
            if freed < need { return false; }
        }
        if old_d >= (hp.added - hp.deleted) - ev { return false; }
    }
    var nlen: i64 = 0;
    var vlen: i64 = 0;
    if !h2_hp_get_fixed(h2_conns.items[h].hp, old_d, h2f_dname[..], nlen, h2f_dval[..], vlen) { return false; }
    let nm = h2f_dname[..nlen];
    let vl = h2f_dval[..vlen];
    if nm.len == 0 || nm.len > large_size || vl.len > large_size || !h2f_clean_val(vl) { return false; }
    hsum += nm.len + vl.len;
    if nm[0] == ':' {
        if seen_reg { return false; }
        if nm == ":authority" {
            if got_host || vl.len == 0 || vl.len > 128 { return false; }
            got_host = true; h2f_host.append(vl);
        } else if nm == ":path" {
            if got_path || vl.len == 0 || vl.len > 256 { return false; }
            got_path = true; h2f_uri.append(vl);
        } else if nm == ":method" {
            if got_method || vl != "GET" { return false; }
            got_method = true;
        } else if nm == ":scheme" {
            if got_scheme || vl != (if is_tls { "https" } else { "http" }) { return false; }
            got_scheme = true;
        } else { return false; }
    } else {
        seen_reg = true;
        reg_hdrs++;
        if nm == "host" {
            if got_host || vl.len == 0 || vl.len > 128 { return false; }
            got_host = true; h2f_host.append(vl);
        } else if nm == "user-agent" {
            if got_ua || vl.len == 0 || vl.len > 256 { return false; }
            got_ua = true; h2f_ua.append(vl);
        } else if nm == "referer" {
            if got_ref || vl.len == 0 || vl.len > 256 { return false; }
            got_ref = true; h2f_ref.append(vl);
        } else if nm == "accept-encoding" {
            if got_ae { return false; }
            got_ae = true;
            pf_ae_scan(vl, ae_br, ae_gz);
        } else if nm == "accept" || nm == "accept-language" {
            // Harmless
        } else { return false; }
    }
    return true;
}

// Zero-alloc HTTP/2 fast path for complete END_STREAM | END_HEADERS GET frames matching pf_fr or L.fast_dyn.
// Supports client HPACK incremental indexing (0x40..0x7f) transactionally (zero side effects on -1 fallback),
// per-connection HPACK dynamic response compression (H2Enc), and direct zero-copy TLS 1.3 static streaming.
fn h2_fast_headers(h: i64, pos0: i64, end: i64) -> i64 {
    if h2_conns.items[h].goaway || (h2f_out_len > 0 && h2f_out_h != h) { return -1; }
    if (h2_conns.items[h].flags & (FL_END_STREAM | FL_END_HEADERS | FL_PADDED | FL_PRIORITY)) != (FL_END_STREAM | FL_END_HEADERS) { return -1; }
    let flen = h2_conns.items[h].length;
    if flen <= 0 || end - pos0 < flen { return -1; }
    let sid = h2_conns.items[h].sid;
    if sid <= 0 || (sid & 1) == 0 || sid <= h2_conns.items[h].last_sid { return -1; }
    if h2_conns.items[h].out >= 0 {
        if h2_conns.items[h].processing > 0 {
            if h2f_out_len > 0 || h2_send_output_queue(h) != 0 || !h2_conns.items[h].live || h2_conns.items[h].out >= 0 {
                return -1;
            }
        } else if h2_conns.items[h].qbytes >= H2_QMAX {
            if h2f_out_len > 0 { h2f_out_flush(h); }
            let _ = h2_send_output_queue(h);
            if !h2_conns.items[h].live || h2_tcp(h).err || h2_conns.items[h].qbytes >= H2_QMAX { return -1; }
        }
    }
    let c0 .= h2_conns.items[h];
    let S .= h2_srv(h);
    if c0.processing >= S.h2_streams || c0.new_streams >= 2 * S.h2_streams { return -1; }
    let L0 .= h2_loc(h);
    let tcp0 .= h2_tcp(h);
    if L0.ka_timeout == 0 || tcp0.requests + 1 >= L0.ka_requests || ht_mono - tcp0.start_ms > L0.ka_time { return -1; }
    let is_tls = tcp0.tls_on;
    let fend = pos0 + flen;
    if pos0 < 0 || fend < pos0 || fend > h2_rbuf.len { return -1; }
    let hb = h2_rbuf[pos0..fend];
    var slot: i64 = -1;
    var is_dyn = false;
    var dyn_srv: i64 = -1;
    var dyn_loc: i64 = -1;
    var n_idx: i64 = 0;
    var idx_bpos: i64 = 0;
    var staged_bytes: i64 = 0;
    // Ultra-fast burst-repeat check: identical non-mutating HPACK payload within the same h2_read_handler pass.
    // For fast_dyn hits, skips redundant HPACK/route parsing ONLY and still invokes hm_fast_dyn live per request.
    if h2f_prev_h == h && h2f_prev_frgen == pf_fr_gen && flen <= 64 && flen == h2f_prev_raw.len && pf_eq(hb, h2f_prev_raw[..]) {
        if !h2f_prev_dyn && h2f_prev_slot >= 0 && pf_fr_meta[h2f_prev_slot & 255].valid {
            slot = h2f_prev_slot;
        } else if h2f_prev_dyn && h2f_prev_dloc >= 0 {
            dyn_srv = h2f_prev_dsrv;
            dyn_loc = h2f_prev_dloc;
            let Ld .= hc_locs[dyn_loc];
            if Ld.ka_timeout == 0 || tcp0.requests + 1 >= Ld.ka_requests || ht_mono - tcp0.start_ms > Ld.ka_time { return -1; }
            let uall = h2f_prev_uri[..];
            let qp: i64 = h2f_prev_qpos;
            let upath = if qp >= 0 { uall[..qp] } else { uall };
            let uargs = if qp >= 0 { uall[qp + 1..] } else { uall[0..0] };
            var dyn_st: i64 = 0;
            if !hm_fast_dyn(dyn_srv, dyn_loc, M_GET, upath, uargs, upath[0..0], dyn_st, hm_fd_ct, hm_fd_body)
                || dyn_st != 200 || hm_fd_ct.len == 0 {
                return -1;
            }
            is_dyn = true;
        } else {
            h2f_prev_h = -1;
        }
    }
    if slot < 0 && !is_dyn {
        h2f_prev_h = -1;
        h2f_prev_dyn = false;
        let hlimit = S.large_size * S.large_n;
        let lsize = S.large_size;
        let max_hdrs = S.max_headers;
        var hsum: i64 = 0;
        var reg_hdrs: i64 = 0;
        var got_method = false;
        var got_scheme = false;
        var got_path = false;
        var got_host = false;
        var got_ua = false;
        var got_ref = false;
        var seen_reg = false;
        var got_ae = false;
        var ae_br = false;
        var ae_gz = false;
        h2f_uri.clear();
        h2f_host.clear();
        h2f_ua.clear();
        h2f_ref.clear();
        var p: i64 = 0;
        while p < hb.len {
            let b0 = hb[p];
            if (b0 & 128) != 0 {
                var idx: i64 = (b0 & 127);
                p++;
                if idx == 127 {
                    var shift: i64 = 0;
                    loop {
                        if p >= hb.len || shift > 21 { return -1; }
                        let oct: i64 = hb[p];
                        p++;
                        idx += (oct & 127) << shift;
                        if oct < 128 { break; }
                        shift += 7;
                    }
                }
                if idx == 0 { return -1; }
                if idx == 2 {
                    if got_method || seen_reg { return -1; }
                    got_method = true;
                    hsum += 10;
                } else if idx == 4 {
                    if got_path || seen_reg { return -1; }
                    got_path = true;
                    h2f_uri.push('/');
                    hsum += 6;
                } else if idx == 5 {
                    if got_path || seen_reg { return -1; }
                    got_path = true;
                    h2f_uri.append("/index.html");
                    hsum += 16;
                } else if idx == 6 {
                    if got_scheme || seen_reg || is_tls { return -1; }
                    got_scheme = true;
                    hsum += 11;
                } else if idx == 7 {
                    if got_scheme || seen_reg || !is_tls { return -1; }
                    got_scheme = true;
                    hsum += 12;
                } else if idx == 16 {
                    if got_ae { return -1; }
                    got_ae = true;
                    ae_gz = true;
                    seen_reg = true;
                    reg_hdrs++;
                    hsum += 28;
                } else if idx > H2_STATIC_N {
                    if !h2f_dyn_hdr(h, idx, n_idx, staged_bytes, is_tls, lsize, hsum, reg_hdrs,
                                    got_method, got_scheme, got_path, got_host, got_ua, got_ref, seen_reg, got_ae, ae_br, ae_gz) {
                        return -1;
                    }
                } else {
                    return -1;
                }
            } else if (b0 & 0xe0) == 0 || (b0 & 0xc0) == 0x40 {
                // Literal Header Field: without/never indexing (0x00..0x1f) OR incremental indexing (0x40..0x7f, staged).
                let do_index = (b0 & 0xc0) == 0x40;
                let pfx: i64 = if do_index { 63 } else { 15 };
                var nidx: i64 = (b0 as i64) & pfx;
                p++;
                if nidx == 0 { return -1; }
                if nidx == pfx {
                    var shift: i64 = 0;
                    loop {
                        if p >= hb.len || shift > 21 { return -1; }
                        let oct: i64 = hb[p];
                        p++;
                        nidx += (oct & 127) << shift;
                        if oct < 128 { break; }
                        shift += 7;
                    }
                }
                if nidx != 1 && nidx != 4 && nidx != 16 && nidx != 17 && nidx != 19 && nidx != 38 && nidx != 51 && nidx != 58 {
                    return -1;
                }
                if p >= hb.len { return -1; }
                let is_huff = (hb[p] & 128) != 0;
                var slen: i64 = (hb[p] & 127);
                p++;
                if slen == 127 {
                    var shift: i64 = 0;
                    loop {
                        if p >= hb.len || shift > 21 { return -1; }
                        let oct: i64 = hb[p];
                        p++;
                        slen += (oct & 127) << shift;
                        if oct < 128 { break; }
                        shift += 7;
                    }
                }
                if slen < 0 || slen > 256 || slen > lsize || p + slen > hb.len { return -1; }
                var vlen: i64 = slen;
                if is_huff {
                    var hst: u8 = 0;
                    var dpos: i64 = 0;
                    if !h2_huff_decode(hst, hb[p..p + slen], h2f_huff[..], dpos, true) { return -1; }
                    if dpos > 256 || dpos > lsize { return -1; }
                    vlen = dpos;
                } else {
                    pf_copy(h2f_huff[..slen], hb[p..p + slen]);
                }
                p += slen;
                let vl = h2f_huff[..vlen];
                if !h2f_clean_val(vl) { return -1; }
                var nlen: i64 = 0;
                if nidx == 1 {
                    if got_host || seen_reg || vlen == 0 || vlen > 128 { return -1; }
                    got_host = true; h2f_host.append(vl); nlen = 10; hsum += 10 + vlen;
                } else if nidx == 4 {
                    if got_path || seen_reg || vlen == 0 || vlen > 256 { return -1; }
                    got_path = true; h2f_uri.append(vl); nlen = 5; hsum += 5 + vlen;
                } else if nidx == 38 {
                    if got_host || vlen == 0 || vlen > 128 { return -1; }
                    seen_reg = true; reg_hdrs++; got_host = true; h2f_host.append(vl); nlen = 4; hsum += 4 + vlen;
                } else if nidx == 58 {
                    if got_ua || vlen == 0 || vlen > 256 { return -1; }
                    seen_reg = true; reg_hdrs++; got_ua = true; h2f_ua.append(vl); nlen = 10; hsum += 10 + vlen;
                } else if nidx == 51 {
                    if got_ref || vlen == 0 || vlen > 256 { return -1; }
                    seen_reg = true; reg_hdrs++; got_ref = true; h2f_ref.append(vl); nlen = 7; hsum += 7 + vlen;
                } else if nidx == 16 {
                    if got_ae { return -1; }
                    got_ae = true;
                    seen_reg = true; reg_hdrs++; nlen = 15; hsum += 15 + vlen;
                    pf_ae_scan(vl, ae_br, ae_gz);
                } else {
                    // nidx == 17 (accept-language, len 15) or 19 (accept, len 6)
                    seen_reg = true; reg_hdrs++;
                    nlen = if nidx == 19 { 6 } else { 15 };
                    hsum += nlen + vlen;
                }
                if do_index {
                    let esz = 32 + nlen + vlen;
                    let hp_sz = c0.hp.size;
                    if n_idx >= 8 || idx_bpos + vlen > 1024 || esz > hp_sz || staged_bytes + esz > hp_sz { return -1; }
                    h2f_idx_sidx[n_idx] = nidx;
                    h2f_idx_off[n_idx] = idx_bpos;
                    h2f_idx_len[n_idx] = vlen;
                    if vlen > 0 { pf_copy(h2f_idx_buf[idx_bpos..idx_bpos + vlen], vl); }
                    idx_bpos += vlen;
                    n_idx++;
                    staged_bytes += esz;
                }
            } else {
                // Dynamic table size update (0x20..0x3f): let standard path update c.hp.
                return -1;
            }
            if hsum > hlimit || reg_hdrs > max_hdrs { return -1; }
        }
        if !got_method || !got_scheme || !got_path || !got_host { return -1; }
        if pf_fr_count > 0 {
            slot = pf_fr_lookup_enc(tcp0.addr, tcp0.ssl_srv, ae_br, ae_gz, h2f_host[..], h2f_uri[..]);
        }
        if slot >= 0 {
            let s0 = slot & 255;
            let m0 .= pf_fr_meta[s0];
            if !m0.h2_allowed || !m0.h2_ok || reg_hdrs > m0.max_headers { return -1; }
            if !pf_fr_validate_h2_ent(s0) { return -1; }
            if n_idx == 0 && flen <= 64 {
                h2f_prev_h = h;
                h2f_prev_dyn = false;
                h2f_prev_slot = s0;
                h2f_prev_frgen = pf_fr_gen;
                h2f_prev_raw.clear();
                h2f_prev_raw.append(hb);
            }
        } else if hc_has_fast_dyn {
            if !pf_clean_host(h2f_host[..]) { return -1; }
            let uall = h2f_uri[..];
            var qpos: i64 = -1;
            for ch, k in uall { if ch == '?' { qpos = k; break; } }
            let upath = if qpos >= 0 { uall[..qpos] } else { uall };
            let uargs = if qpos >= 0 { uall[qpos + 1..] } else { uall[0..0] };
            if !pf_clean_dyn_path(upath) { return -1; }
            for ch in uargs { if ch <= 0x20 || ch >= 0x7f || ch == '#' { return -1; } }
            if !pf_dyn_match(tcp0.addr, tcp0.ssl_srv, h2f_host[..], upath, dyn_srv, dyn_loc) { return -1; }
            let Sd .= hc_srvs[dyn_srv];
            let Ld .= hc_locs[dyn_loc];
            if !(Sd.h2_on || hc_addrs[tcp0.addr].h2) || reg_hdrs > Sd.max_headers { return -1; }
            if Ld.ka_timeout == 0 || tcp0.requests + 1 >= Ld.ka_requests || ht_mono - tcp0.start_ms > Ld.ka_time { return -1; }
            var dyn_st: i64 = 0;
            if !hm_fast_dyn(dyn_srv, dyn_loc, M_GET, upath, uargs, upath[0..0], dyn_st, hm_fd_ct, hm_fd_body)
                || dyn_st != 200 || hm_fd_ct.len == 0 {
                return -1;
            }
            if n_idx == 0 && flen <= 64 {
                h2f_prev_h = h;
                h2f_prev_dyn = true;
                h2f_prev_slot = -1;
                h2f_prev_dsrv = dyn_srv as! i32;
                h2f_prev_dloc = dyn_loc as! i32;
                h2f_prev_qpos = qpos as! i32;
                h2f_prev_frgen = pf_fr_gen;
                h2f_prev_raw.clear();
                h2f_prev_raw.append(hb);
                h2f_prev_uri.clear();
                h2f_prev_uri.append(uall);
                h2f_prev_ua.clear();
                h2f_prev_ua.append(h2f_ua[..]);
                h2f_prev_ref.clear();
                h2f_prev_ref.append(h2f_ref[..]);
            }
            is_dyn = true;
        } else {
            return -1;
        }
    }
    var blen: i64 = 0;
    var h2_chunk: i64 = 0;
    var alog_file: i32 = -1;
    var fr_slot: i64 = -1;
    if is_dyn {
        let Ld .= hc_locs[dyn_loc];
        blen = hm_fd_body.len;
        h2_chunk = Ld.h2_chunk;
        alog_file = if Ld.alog_off { -1 } else { hc_alogs[Ld.alog_start].file as! i32 };
    } else {
        fr_slot = slot & 255;
        let m .= pf_fr_meta[fr_slot];
        if !m.h2_allowed || !m.h2_ok { return -1; }
        if m.ka_timeout == 0 || tcp0.requests + 1 >= m.ka_requests || ht_mono - tcp0.start_ms > m.ka_time { return -1; }
        blen = m.body_len;
        h2_chunk = m.h2_chunk;
        alog_file = m.alog_file;
    }
    if c0.send_window < blen || c0.init_window < blen { return -1; }
    let fsz = h2_conns.items[h].frame_size;
    let dfs: i64 = if h2_chunk < fsz { h2_chunk } else { fsz };
    if dfs <= 0 { return -1; }
    // Coalesce <=16 KiB responses into 64 KiB h2f_out (4 full 16 KiB TLS records per send syscall via tl_fast_write3);
    // stream >16 KiB static files zero-copy directly from fc_data via tl_fast_h2_stream.
    let flim: i64 = 65536;
    let use_tls_stream = is_tls && blen > 16384 && tcp0.t13 >= 0 && h2_conns.items[h].out < 0;
    if use_tls_stream {
        if h2f_out_len > 0 {
            h2f_out_flush(h);
            if h2_tcp(h).err || h2_conns.items[h].out >= 0 { return -1; }
        }
    } else if h2f_out_len > 0 {
        let est_n = if blen == 0 { 0 } else if blen <= dfs { 1 } else { (blen + dfs - 1) / dfs };
        let est_wire = 9 + 256 + est_n * 9 + blen;
        if h2f_out_len + est_wire > flim {
            h2f_out_flush(h);
            if h2_tcp(h).err || (h2_conns.items[h].out >= 0 && (h2_conns.items[h].processing > 0 || h2_conns.items[h].qbytes >= H2_QMAX)) {
                return -1;
            }
        }
    }
    // ---- Point of no return: commit client HPACK additions and encode compact response headers via H2Enc ----
    if n_idx > 0 {
        var hp .= h2_conns.items[h].hp;
        for k in n_idx {
            let off = h2f_idx_off[k];
            let ln = h2f_idx_len[k];
            h2_hp_add(hp, H2_STATIC_NAMES[h2f_idx_sidx[k] - 1], h2f_idx_buf[off..off + ln]);
        }
    }
    if is_dyn {
        h2_enc_emit_dyn(h, hc_locs[dyn_loc].server_tokens, hm_fd_ct[..], blen, h2f_hp);
    } else {
        h2_enc_emit_fr(h, fr_slot, h2f_hp);
    }
    let hp_len = h2f_hp.len;
    let hflags: u8 = if blen == 0 { FL_END_HEADERS | FL_END_STREAM } else { FL_END_HEADERS };
    var total_wire: i64 = 0;
    var wrote = false;
    // Fast path 1: direct zero-copy TLS 1.3 static/dynamic streaming from body -> t13_wbuf -> send(MSG_DONTWAIT).
    if use_tls_stream && 9 + hp_len <= 300 && tl_fast_tx_ready(tcp0.t13, 9 + hp_len + blen + 256) {
        h2_write_fhead(h2f_fhdr[..9], hp_len, F_HEADERS, hflags, sid);
        pf_copy(h2f_fhdr[9..9 + hp_len], h2f_hp[..]);
        var w: i64 = -E_AGAIN;
        if is_dyn {
            w = tl_fast_h2_stream(tcp0.t13, h2f_fhdr[..9 + hp_len], sid, dfs, hm_fd_body[..]);
        } else {
            let m .= pf_fr_meta[fr_slot];
            if m.kind == 1 {
                w = tl_fast_h2_stream(tcp0.t13, h2f_fhdr[..9 + hp_len], sid, dfs, hc_text[m.body_off..m.body_off + blen]);
            } else {
                let fe .= fc_ents[m.fc_ent];
                w = tl_fast_h2_stream(tcp0.t13, h2f_fhdr[..9 + hp_len], sid, dfs, fc_data.items[fe.off..fe.off + blen]);
            }
        }
        if w > 0 {
            total_wire = w;
            wrote = true;
        } else if w < 0 && w != -E_AGAIN {
            h2_tcp(h).err = true;
            h2_finalize(h, 0);
            return -1;
        }
    }
    // Fast path 2: direct zero-copy ur_tx_arena write for plain H2 (h2c) over io_uring.
    if !wrote {
        let n_data = if blen == 0 { 0 } else if blen <= dfs { 1 } else { (blen + dfs - 1) / dfs };
        total_wire = 9 + hp_len + n_data * 9 + blen;
        if !is_tls && tcp0.ur_id >= 0 && h2f_out_len == 0 && h2_conns.items[h].out < 0 {
            var tx_slot: i32 = -1;
            var tx_off: i32 = 0;
            var tx_avail: i64 = 0;
            let rc = ur_conn_tx_begin(tcp0.ur_id, total_wire, tx_slot, tx_off, tx_avail);
            if rc > 0 && tx_avail >= total_wire {
                var wp = ur_tx_base_off(tx_slot, tx_off);
                h2_write_fhead(ur_tx_arena[wp..wp + 9], hp_len, F_HEADERS, hflags, sid);
                wp += 9;
                pf_copy(ur_tx_arena[wp..wp + hp_len], h2f_hp[..]);
                wp += hp_len;
                if blen > 0 {
                    var sent_b: i64 = 0;
                    while sent_b < blen {
                        var chunk = blen - sent_b;
                        if chunk > dfs { chunk = dfs; }
                        let dflags: u8 = if sent_b + chunk == blen { FL_END_STREAM } else { 0 };
                        h2_write_fhead(ur_tx_arena[wp..wp + 9], chunk, F_DATA, dflags, sid);
                        wp += 9;
                        if is_dyn {
                            pf_copy(ur_tx_arena[wp..wp + chunk], hm_fd_body[sent_b..sent_b + chunk]);
                        } else {
                            let m .= pf_fr_meta[fr_slot];
                            if m.kind == 1 {
                                pf_copy(ur_tx_arena[wp..wp + chunk], hc_text[m.body_off + sent_b..m.body_off + sent_b + chunk]);
                            } else {
                                let fe .= fc_ents[m.fc_ent];
                                pf_copy(ur_tx_arena[wp..wp + chunk], fc_data.items[fe.off + sent_b..fe.off + sent_b + chunk]);
                            }
                        }
                        wp += chunk;
                        sent_b += chunk;
                    }
                }
                ur_conn_tx_commit(tcp0.ur_id, tx_slot, total_wire);
                wrote = true;
            }
        }
    }
    // Fast path 3: coalesce into h2f_out (up to 64 KiB across 16 KiB TLS records or plain writes).
    if !wrote {
        if h2f_out.len < h2f_out_len + total_wire { h2f_out_ensure(h2f_out_len + total_wire); }
        h2f_out_h = h;
        var wp = h2f_out_len;
        h2_write_fhead(h2f_out[wp..wp + 9], hp_len, F_HEADERS, hflags, sid);
        wp += 9;
        pf_copy(h2f_out[wp..wp + hp_len], h2f_hp[..]);
        wp += hp_len;
        if blen > 0 {
            var sent_b: i64 = 0;
            while sent_b < blen {
                var chunk = blen - sent_b;
                if chunk > dfs { chunk = dfs; }
                let dflags: u8 = if sent_b + chunk == blen { FL_END_STREAM } else { 0 };
                h2_write_fhead(h2f_out[wp..wp + 9], chunk, F_DATA, dflags, sid);
                wp += 9;
                if is_dyn {
                    pf_copy(h2f_out[wp..wp + chunk], hm_fd_body[sent_b..sent_b + chunk]);
                } else {
                    let m .= pf_fr_meta[fr_slot];
                    if m.kind == 1 {
                        pf_copy(h2f_out[wp..wp + chunk], hc_text[m.body_off + sent_b..m.body_off + sent_b + chunk]);
                    } else {
                        let fe .= fc_ents[m.fc_ent];
                        pf_copy(h2f_out[wp..wp + chunk], fc_data.items[fe.off + sent_b..fe.off + sent_b + chunk]);
                    }
                }
                wp += chunk;
                sent_b += chunk;
            }
        }
        h2f_out_len = wp;
    }
    var c .= h2_conns.items[h];
    c.last_sid = sid;
    c.new_streams++;
    c.priority_limit += S.h2_streams;
    c.send_window -= blen;
    c.total_bytes += total_wire;
    c.payload_bytes += flen + hp_len + blen;
    c.stream = -1;
    c.length = 0;
    c.padding = 0;
    c.st = S_HEAD;
    var tcp .= h2_tcp(h);
    if c.tkind == T_READ { c.tkind = 0; tcp.deadline = 0; }
    tcp.requests++;
    if st_on { st_add(16, 1); }
    if alog_file >= 0 {
        if is_dyn && h2f_prev_h == h && h2f_prev_dyn {
            hl_access_fast(tcp, alog_file, h2f_prev_uri[..], blen, h2f_prev_ref[..], h2f_prev_ua[..], " HTTP/2.0\" 200 ");
        } else {
            hl_access_fast(tcp, alog_file, h2f_uri[..], blen, h2f_ref[..], h2f_ua[..], " HTTP/2.0\" 200 ");
        }
    }
    return fend;
}

// Tight burst loop for consecutive identical fast_dyn GET HEADERS frames already sitting in h2_rbuf.
// Keeps h2_fast_headers compact while bypassing per-frame dispatch/HPACK/header-encode overhead on multiplexed bursts.
// Still invokes hm_fast_dyn live for every stream and enforces all RFC 9113 flow-control/keepalive/stream limits.
fn h2_fast_dyn_burst(h: i64, pos0: i64, end: i64) -> i64 {
    var p = pos0;
    let rlen = h2f_prev_raw.len;
    let step = 9 + rlen;
    if rlen <= 0 || rlen > 64 || end - p < step { return p; }
    let dsrv: i64 = h2f_prev_dsrv;
    let dloc: i64 = h2f_prev_dloc;
    if dloc < 0 || h2f_out_h != h { return p; }
    let e .= h2_encs[h];
    let Ld .= hc_locs[dloc];
    let st_b: u8 = if Ld.server_tokens == 0 { 0 } else { 1 };
    if e.pending_upd || e.dc_len == 0 || e.dc_ct_len == 0 || e.dc_added != e.added || e.dc_del != e.deleted
        || e.dc_sec != ht_sec || e.dc_st != st_b || !Ld.alog_off {
        return p;
    }
    let S .= h2_srv(h);
    let max_new = 2 * S.h2_streams;
    let c0 .= h2_conns.items[h];
    if c0.goaway || c0.out >= 0 || c0.processing >= S.h2_streams { return p; }
    let fsz = c0.frame_size;
    let dfs = if Ld.h2_chunk < fsz { Ld.h2_chunk } else { fsz };
    let hp_len: i64 = e.dc_len;
    let dc_blen = e.dc_blen;
    let dc_ct_len: i64 = e.dc_ct_len;
    if dfs <= 0 || dc_blen <= 0 || dc_blen > dfs || dc_blen > c0.init_window { return p; }
    let tcp0 .= h2_tcp(h);
    if !tcp0.tls_on && tcp0.ur_id >= 0 && h2f_out_len == 0 { return p; }
    let L0 .= h2_loc(h);
    if L0.ka_timeout == 0 || Ld.ka_timeout == 0 || ht_mono - tcp0.start_ms > L0.ka_time || ht_mono - tcp0.start_ms > Ld.ka_time { return p; }
    let ka_max = if L0.ka_requests < Ld.ka_requests { L0.ka_requests } else { Ld.ka_requests };
    let uall = h2f_prev_uri[..];
    let qp: i64 = h2f_prev_qpos;
    let upath = if qp >= 0 { uall[..qp] } else { uall };
    let uargs = if qp >= 0 { uall[qp + 1..] } else { uall[0..0] };
    let wire_one = 18 + hp_len + dc_blen;
    var last_sid = c0.last_sid;
    var new_st = c0.new_streams;
    var swin = c0.send_window;
    var reqs = tcp0.requests;
    var added_wire: i64 = 0;
    var added_pl: i64 = 0;
    var added_n: i64 = 0;
    while p + step <= end {
        let head = h2_u32(h2_rbuf, p);
        if (head & 0xff) != 1 || (head >> 8) != rlen || h2_rbuf[p + 4] != (FL_END_STREAM | FL_END_HEADERS) { break; }
        let sid = h2_u32(h2_rbuf, p + 5) & 0x7fffffff;
        if sid <= last_sid || (sid & 1) == 0 { break; }
        if !pf_eq(h2_rbuf[p + 9..p + step], h2f_prev_raw[..]) { break; }
        if new_st >= max_new || reqs + 1 >= ka_max || swin < dc_blen { break; }
        var dyn_st: i64 = 0;
        if !hm_fast_dyn(dsrv, dloc, M_GET, upath, uargs, upath[0..0], dyn_st, hm_fd_ct, hm_fd_body)
            || dyn_st != 200 || hm_fd_body.len != dc_blen
            || hm_fd_ct.len != dc_ct_len || !pf_eq(hm_fd_ct[..], e.dc_ct[..dc_ct_len]) {
            break;
        }
        if h2f_out_len + wire_one > 65536 {
            // Commit accumulated counters before flushing so connection state stays exact on write error/block.
            var cf .= h2_conns.items[h];
            cf.last_sid = last_sid;
            cf.new_streams = new_st;
            cf.priority_limit += added_n * S.h2_streams;
            cf.send_window = swin;
            cf.total_bytes += added_wire;
            cf.payload_bytes += added_pl;
            h2_tcp(h).requests = reqs;
            if st_on && added_n > 0 { st_add(16, added_n); }
            added_wire = 0; added_pl = 0; added_n = 0;
            h2f_out_flush(h);
            if !h2_conns.items[h].live || h2_tcp(h).err || h2_conns.items[h].out >= 0 { return p; }
        }
        if h2f_out.len < h2f_out_len + wire_one { h2f_out_ensure(h2f_out_len + wire_one); }
        h2f_out_h = h;
        var wp = h2f_out_len;
        h2_write_fhead(h2f_out[wp..wp + 9], hp_len, F_HEADERS, FL_END_HEADERS, sid);
        wp += 9;
        pf_copy(h2f_out[wp..wp + hp_len], e.dc_buf[..hp_len]);
        wp += hp_len;
        h2_write_fhead(h2f_out[wp..wp + 9], dc_blen, F_DATA, FL_END_STREAM, sid);
        wp += 9;
        pf_copy(h2f_out[wp..wp + dc_blen], hm_fd_body[..dc_blen]);
        h2f_out_len = wp + dc_blen;
        last_sid = sid;
        new_st++;
        swin -= dc_blen;
        reqs++;
        added_wire += wire_one;
        added_pl += rlen + hp_len + dc_blen;
        added_n++;
        p += step;
    }
    if added_n > 0 {
        var c .= h2_conns.items[h];
        c.last_sid = last_sid;
        c.new_streams = new_st;
        c.priority_limit += added_n * S.h2_streams;
        c.send_window = swin;
        c.total_bytes += added_wire;
        c.payload_bytes += added_pl;
        h2_tcp(h).requests = reqs;
        if st_on { st_add(16, added_n); }
    }
    return p;
}

fn h2_s_headers(h: i64, pos0: i64, end: i64) -> i64 {
    if (pf_fr_count > 0 || hc_has_fast_dyn) && !hn_exiting {
        let fp = h2_fast_headers(h, pos0, end);
        if fp >= 0 { return fp; }
        if !h2_conns.items[h].live { h2f_prev_h = -1; return -1; }
        if h2_tcp(h).err { h2f_prev_h = -1; h2_finalize(h, 0); return -1; }
    }
    return h2_s_headers_slow(h, pos0, end);
}

fn h2_s_headers_slow(h: i64, pos0: i64, end: i64) -> i64 {
    h2f_prev_h = -1;
    if h2f_out_len > 0 && h2f_out_h == h {
        h2f_out_flush(h);
        if h2_tcp(h).err { h2_finalize(h, 0); return -1; }
    }
    var pos = pos0;
    var c .= h2_conns.items[h];
    let padded = (c.flags & FL_PADDED) != 0;
    let priority = (c.flags & FL_PRIORITY) != 0;
    var size: i64 = 0;
    if padded { size++; }
    if priority { size += 5; }
    if c.length < size {
        h2_log(h, str("client sent HEADERS frame with incorrect length ", c.length));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if c.length == size {
        h2_log(h, "client sent HEADERS frame with empty header block");
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if c.goaway { return h2_s_skip(h, pos, end); }
    if end - pos < size { return h2_save(h, pos, end, S_HEADERS); }
    c.length -= size;
    if padded {
        c.padding = h2_rbuf[pos] as i64;
        pos++;
        if c.padding > c.length {
            h2_log(h, str("client sent padded HEADERS frame with incorrect length: ", c.length, ", padding: ", c.padding));
            return h2_conn_error(h, H2_PROTOCOL_ERROR);
        }
        c.length -= c.padding;
    }
    var depend: i64 = 0;
    var excl = false;
    var weight: i64 = 16;
    if priority {
        let dep = h2_u32(h2_rbuf, pos);
        depend = dep & 0x7fffffff;
        excl = (dep >> 31) != 0;
        weight = (h2_rbuf[pos + 4] as i64) + 1;
        pos += 5;
    }
    if c.sid % 2 == 0 {
        h2_log(h, str("client sent HEADERS frame with incorrect identifier ", c.sid, ", the last was ", c.last_sid));
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    if depend == c.sid {
        h2_log(h, str("client sent HEADERS frame for stream ", c.sid, " with incorrect dependency"));
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    if c.sid <= c.last_sid {
        // RFC 9113 §8.1: a trailing HEADERS frame with END_STREAM on an open stream carries request trailers.
        let tnode = h2_get_node(h, c.sid, false);
        if tnode >= 0 && h2_nodes.items[tnode].stream >= 0 {
            let ts = h2_nodes.items[tnode].stream;
            if h2_streams.items[ts].in_closed {
                h2_log(h, str("client sent HEADERS frame for half-closed stream ", c.sid));
                return h2_conn_error(h, H2_STREAM_CLOSED);
            }
            if (c.flags & FL_END_STREAM) != 0 {
                let S .= h2_srv(h);
                h2_streams.items[ts].in_closed = true;
                c.stream = ts;
                c.in_trailers = true;
                c.header_limit = S.large_size * S.large_n;
                c.hdr_seen = false;
                c.skip_len = 0;
                return h2_s_header_block(h, pos, end);
            }
        } else if tnode >= 0 && h2_nodes.items[tnode].srv_rst && (c.flags & FL_END_STREAM) != 0 {
            // RFC 9113 §5.1: ignore late in-flight trailer HEADERS after server sent RST_STREAM (keep HPACK synced).
            let S .= h2_srv(h);
            c.stream = -1;
            c.in_trailers = true;
            c.header_limit = S.large_size * S.large_n;
            c.hdr_seen = false;
            c.skip_len = 0;
            return h2_s_header_block(h, pos, end);
        }
        h2_log(h, str("client sent HEADERS frame with incorrect identifier ", c.sid, ", the last was ", c.last_sid));
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    c.in_trailers = false;
    c.last_sid = c.sid;
    let S .= h2_srv(h);
    c.header_limit = S.large_size * S.large_n;
    c.hdr_seen = false;
    c.skip_len = 0;
    var status: i64 = -1;
    if c.processing >= S.h2_streams {
        h2_log(h, str("concurrent streams exceeded ", c.processing));
        status = H2_REFUSED_STREAM;
    } else {
        let ns = c.new_streams;
        c.new_streams++;
        if ns >= 2 * S.h2_streams {
            h2_log(h, "client sent too many streams at once");
            status = H2_REFUSED_STREAM;
        } else if !c.settings_ack && (c.flags & FL_END_STREAM) == 0 && S.h2_preread < H2_DEFAULT_WINDOW {
            h2_log(h, "client sent stream with data before settings were acknowledged");
            status = H2_REFUSED_STREAM;
        }
    }
    if status >= 0 {
        let rs = c.refused_streams;
        c.refused_streams++;
        let lim = if S.h2_streams > 100 { S.h2_streams } else { 100 };
        if rs > lim {
            h2_log(h, "client sent too many refused streams");
            return h2_conn_error(h, H2_NO_ERROR);
        }
        h2_send_rst_stream(h, c.sid, status);
        // Record srv_rst so late in-flight DATA/trailers for this refused stream are ignored (RFC 9113 §5.1).
        let rnode = h2_get_node(h, h2_conns.items[h].sid, true);
        h2_nodes.items[rnode].srv_rst = true;
        if h2_nodes.items[rnode].parent == -1 {
            h2_nodes.items[rnode].weight = weight;
            h2_set_dependency(h, rnode, depend, excl);
            h2_r_insert_tail(h, rnode);
            h2_conns.items[h].closed_nodes++;
        }
        return h2_s_header_block(h, pos, end);
    }
    let node = h2_get_node(h, h2_conns.items[h].sid, true);
    let had_parent = h2_nodes.items[node].parent != -1;
    if had_parent {
        h2_r_remove(h, node);
        h2_conns.items[h].closed_nodes--;
    }
    let s = h2_create_stream(h);
    var c2 .= h2_conns.items[h];
    c2.stream = s;
    var st .= h2_streams.items[s];
    st.req_len = c2.length;
    st.in_closed = (c2.flags & FL_END_STREAM) != 0;
    st.node = node;
    st.id = c2.sid;
    h2_nodes.items[node].stream = s;
    h2_nodes.items[node].srv_rst = false;
    if priority || !had_parent {
        h2_nodes.items[node].weight = weight;
        h2_set_dependency(h, node, depend, excl);
    }
    let L .= h2_loc(h);
    let tcp .= h2_tcp(h);
    if L.ka_timeout == 0 || tcp.requests >= L.ka_requests || ht_mono - tcp.start_ms > L.ka_time {
        h2_conns.items[h].goaway = true;
        h2_send_goaway(h, H2_NO_ERROR);
    }
    return h2_s_header_block(h, pos, end);
}

fn h2_s_header_block(h: i64, pos0: i64, end: i64) -> i64 {
    var pos = pos0;
    if end - pos < 1 { return h2_headers_save(h, pos, end, S_HEADER_BLOCK); }
    var c .= h2_conns.items[h];
    if (c.flags & FL_END_HEADERS) == 0 && c.length < H2_INT_OCTETS {
        return h2_handle_continuation(h, pos, end, S_HEADER_BLOCK);
    }
    var size_update = false;
    var indexed = false;
    let ch = h2_rbuf[pos] as i64;
    var prefix: i64 = 15;
    if ch >= 128 { indexed = true; prefix = 127; }
    else if ch >= 64 { c.index = true; prefix = 63; }
    else if ch >= 32 { size_update = true; prefix = 31; }
    let value = h2_parse_int(h, pos, end, prefix);
    if value < 0 {
        if value == -2 { return h2_headers_save(h, pos, end, S_HEADER_BLOCK); }
        if value == -3 {
            h2_log(h, str("client sent header block with too long ", if size_update { "size update" } else { "header index" }, " value"));
            return h2_conn_error(h, H2_COMP_ERROR);
        }
        h2_log(h, "client sent header block with incorrect length");
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if indexed {
        h2_conns.items[h].hdr_seen = true;
        if !h2_get_indexed_header(h, value, false) { return h2_conn_error(h, H2_COMP_ERROR); }
        return h2_s_process_header(h, pos, end);
    }
    if size_update {
        if h2_conns.items[h].hdr_seen {
            h2_log(h, "client sent dynamic table size update after header field");
            return h2_conn_error(h, H2_COMP_ERROR);
        }
        if h2_conns.items[h].header_limit < 32 {
            h2_log(h, "client sent too many table size updates");
            return h2_conn_error(h, H2_ENHANCE_YOUR_CALM);
        }
        h2_conns.items[h].header_limit -= 32;
        if !h2_hp_size(h2_conns.items[h].hp, value) {
            h2_log(h, str("client sent invalid table size update: ", value));
            return h2_conn_error(h, H2_COMP_ERROR);
        }
        return h2_s_header_complete(h, pos, end);
    }
    h2_conns.items[h].hdr_seen = true;
    if value == 0 { h2_conns.items[h].parse_name = true; }
    else if !h2_get_indexed_header(h, value, true) { return h2_conn_error(h, H2_COMP_ERROR); }
    h2_conns.items[h].parse_value = true;
    return h2_s_field_len(h, pos, end);
}

// ngx_http_v2_get_indexed_header: the name (and value) into the field buffer.
fn h2_get_indexed_header(h: i64, index0: i64, name_only: bool) -> bool {
    if index0 == 0 {
        h2_log(h, "client sent invalid hpack table index 0");
        return false;
    }
    var index = index0 - 1;
    h2_tmpn.clear();
    h2_tmpv.clear();
    if index < H2_STATIC_N {
        h2_tmpn.append(H2_STATIC_NAMES[index]);
        h2_tmpv.append(H2_STATIC_VALUES[index]);
    } else {
        index -= H2_STATIC_N;
        if !h2_hp_get(h2_conns.items[h].hp, index, h2_tmpn, h2_tmpv, name_only) {
            h2_log(h, str("client sent out of bound hpack table index: ", index));
            return false;
        }
    }
    var c .= h2_conns.items[h];
    hn_grow(c.fb_off, c.fb_cap, h2_tmpn.len + h2_tmpv.len + 1);
    hn_mem.items[c.fb_off..c.fb_off + h2_tmpn.len].move_from(h2_tmpn[..]);
    c.nlen = h2_tmpn.len;
    c.vstart = c.nlen;
    if name_only { c.vlen = 0; return true; }
    hn_mem.items[c.fb_off + c.vstart..c.fb_off + c.vstart + h2_tmpv.len].move_from(h2_tmpv[..]);
    c.vlen = h2_tmpv.len;
    return true;
}

fn h2_s_field_len(h: i64, pos0: i64, end: i64) -> i64 {
    var pos = pos0;
    var c .= h2_conns.items[h];
    if (c.flags & FL_END_HEADERS) == 0 && c.length < H2_INT_OCTETS {
        return h2_handle_continuation(h, pos, end, S_FIELD_LEN);
    }
    if c.length < 1 {
        h2_log(h, "client sent header block with incorrect length");
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if end - pos < 1 { return h2_headers_save(h, pos, end, S_FIELD_LEN); }
    let huff = (h2_rbuf[pos] >> 7) != 0;
    let len = h2_parse_int(h, pos, end, 127);
    if len < 0 {
        if len == -2 { return h2_headers_save(h, pos, end, S_FIELD_LEN); }
        if len == -3 {
            h2_log(h, "client sent header field with too long length value");
            return h2_conn_error(h, H2_COMP_ERROR);
        }
        h2_log(h, "client sent header block with incorrect length");
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    let S .= h2_srv(h);
    if len > S.large_size {
        h2_log(h, "client sent too large header field");
        return h2_conn_error(h, H2_ENHANCE_YOUR_CALM);
    }
    var c2 .= h2_conns.items[h];
    c2.field_rest = len;
    if c2.stream < 0 && !c2.index {
        c2.skip_len = len;
        c2.fstart = 0;
        c2.fend = 0;
        return h2_s_field_skip(h, pos, end);
    }
    c2.skip_len = 0;
    let alloc = (if huff { len * 8 / 5 } else { len }) + 1;
    c2.fstart = if c2.parse_name { 0 } else { c2.nlen };
    hn_grow(c2.fb_off, c2.fb_cap, c2.fstart + alloc);
    c2.fend = c2.fstart;
    if huff { return h2_s_field_huff(h, pos, end); }
    return h2_s_field_raw(h, pos, end);
}

fn h2_s_field_huff(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    var size = end - pos;
    if size > c.field_rest { size = c.field_rest; }
    if size > c.length { size = c.length; }
    c.length -= size;
    c.field_rest -= size;
    var dpos = c.fend;
    if !h2_huff_decode(c.field_state, h2_rbuf[pos..pos + size], hn_mem.items[c.fb_off..c.fb_off + c.fb_cap], dpos, c.field_rest == 0) {
        h2_log(h, "client sent invalid encoded header field");
        return h2_conn_error(h, H2_COMP_ERROR);
    }
    var c2 .= h2_conns.items[h];
    c2.fend = dpos;
    let p = pos + size;
    if c2.field_rest == 0 { return h2_s_process_header(h, p, end); }
    if c2.length > 0 { return h2_headers_save(h, p, end, S_FIELD_HUFF); }
    if (c2.flags & FL_END_HEADERS) != 0 {
        h2_log(h, "client sent header field with incorrect length");
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    return h2_handle_continuation(h, p, end, S_FIELD_HUFF);
}

fn h2_s_field_raw(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    var size = end - pos;
    if size > c.field_rest { size = c.field_rest; }
    if size > c.length { size = c.length; }
    c.length -= size;
    c.field_rest -= size;
    hn_mem.items[c.fb_off + c.fend..c.fb_off + c.fend + size].move_from(h2_rbuf[pos..pos + size]);
    c.fend += size;
    let p = pos + size;
    if c.field_rest == 0 { return h2_s_process_header(h, p, end); }
    if c.length > 0 { return h2_headers_save(h, p, end, S_FIELD_RAW); }
    if (c.flags & FL_END_HEADERS) != 0 {
        h2_log(h, "client sent header field with incorrect length");
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    return h2_handle_continuation(h, p, end, S_FIELD_RAW);
}

fn h2_s_field_skip(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    var size = end - pos;
    if size > c.field_rest { size = c.field_rest; }
    if size > c.length { size = c.length; }
    c.length -= size;
    c.field_rest -= size;
    let p = pos + size;
    if c.field_rest == 0 { return h2_s_process_header(h, p, end); }
    if c.length > 0 { return h2_save(h, p, end, S_FIELD_SKIP); }
    if (c.flags & FL_END_HEADERS) != 0 {
        h2_log(h, "client sent header field with incorrect length");
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    return h2_handle_continuation(h, p, end, S_FIELD_SKIP);
}

recursive fn h2_s_process_header(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    if c.parse_name {
        c.parse_name = false;
        c.nlen = if c.skip_len > 0 { c.skip_len } else { c.fend - c.fstart };
        c.skip_len = 0;
        if c.nlen == 0 {
            h2_log(h, "client sent zero header name length");
            return h2_conn_error(h, H2_PROTOCOL_ERROR);
        }
        return h2_s_field_len(h, pos, end);
    }
    if c.parse_value {
        c.parse_value = false;
        c.vstart = c.fstart;
        c.vlen = if c.skip_len > 0 { c.skip_len } else { c.fend - c.fstart };
        c.skip_len = 0;
    }
    let len = c.nlen + c.vlen;
    if len > c.header_limit {
        h2_log(h, "client sent too large header");
        return h2_conn_error(h, H2_ENHANCE_YOUR_CALM);
    }
    c.header_limit -= len;
    if c.stream < 0 && !c.index { return h2_s_header_complete(h, pos, end); }
    let name = hn_mem.items[c.fb_off..c.fb_off + c.nlen];
    let value = hn_mem.items[c.fb_off + c.vstart..c.fb_off + c.vstart + c.vlen];
    if c.index {
        h2_hp_add(c.hp, name, value);
        c.index = false;
    }
    if c.stream < 0 { return h2_s_header_complete(h, pos, end); }
    if c.in_trailers {
        if name[0] == ':' {
            h2_log(h, "client sent pseudo-header in trailers");
            return h2_conn_error(h, H2_PROTOCOL_ERROR);
        }
        for ch in name {
            if ch <= 0x20 || ch == 0x7f || ch == ':' || (ch >= 'A' && ch <= 'Z') {
                h2_log(h, "client sent invalid trailer header name");
                return h2_conn_error(h, H2_PROTOCOL_ERROR);
            }
        }
        for ch in value {
            if ch == 0 || ch == 10 || ch == 13 {
                h2_log(h, "client sent invalid trailer header value");
                return h2_conn_error(h, H2_PROTOCOL_ERROR);
            }
        }
        if name == "connection" || name == "keep-alive" || name == "proxy-connection"
            || name == "transfer-encoding" || name == "upgrade" || name == "te" {
            h2_log(h, "client sent connection-specific header in trailers");
            return h2_conn_error(h, H2_PROTOCOL_ERROR);
        }
        return h2_s_header_complete(h, pos, end);
    }
    let rc = h2_stream_header(h2_conns.items[h].stream, name, value);
    if rc != 0 { h2_conns.items[h].stream = -1; }
    return h2_s_header_complete(h, pos, end);
}

fn h2_s_header_complete(h: i64, pos0: i64, end: i64) -> i64 {
    var pos = pos0;
    var c .= h2_conns.items[h];
    if c.length > 0 {
        if end - pos > 0 { c.st = S_HEADER_BLOCK; return pos; }
        return h2_headers_save(h, pos, end, S_HEADER_BLOCK);
    }
    if (c.flags & FL_END_HEADERS) == 0 { return h2_handle_continuation(h, pos, end, S_HEADER_COMPLETE); }
    let s = c.stream;
    if c.in_trailers {
        c.in_trailers = false;
        c.stream = -1;
        if s >= 0 && h2_streams.items[s].live && !h2_streams.items[s].pending_run {
            if h2_streams.items[s].rb_on { h2_body_data(s, 0, 0, true); }
            else if h2_streams.items[s].body_wait {
                if !h2_body_wait_deliver(h, s, 0, 0, true) { return -1; }
            }
            else if h2_streams.items[s].initialized { h2_wake(s); }
        }
        if !h2_conns.items[h].live { return -1; }
        if h2_conns.items[h].padding > 0 { return h2_s_skip_padded(h, pos, end); }
        return h2_s_complete(h, pos, end);
    }
    if s >= 0 {
        let np = pos + c.padding;
        var inline_data = false;
        var dpos: i64 = 0;
        var dlen: i64 = 0;
        if !h2_streams.items[s].in_closed && c.padding == 0 && end - pos >= 9 {
            let dhead = h2_u32(h2_rbuf, pos);
            if (dhead & 0xff) == F_DATA {
                let dflags = h2_rbuf[pos + 4] as i64;
                let dsid = h2_u32(h2_rbuf, pos + 5) & 0x7fffffff;
                let dl = dhead >> 8;
                let st_id = h2_streams.items[s].id;
                let pr_lim = hc_srvs[cq(hn_conns.items[h2_streams.items[s].fc]).srv].h2_preread;
                if dsid == st_id && (dflags & (FL_END_STREAM | FL_PADDED)) == FL_END_STREAM
                    && dl <= H2_LOCAL_MAX_FRAME_SIZE && dl <= pr_lim && end - (pos + 9) >= dl
                    && dl <= h2_conns.items[h].recv_window && dl <= h2_streams.items[s].recv_window {
                    var hc .= h2_conns.items[h];
                    hc.recv_window -= dl;
                    if hc.recv_window < H2_MAX_WINDOW / 4 {
                        h2_send_window_update(h, 0, H2_MAX_WINDOW - hc.recv_window);
                        h2_conns.items[h].recv_window = H2_MAX_WINDOW;
                    }
                    h2_conns.items[h].payload_bytes += dl;
                    h2_streams.items[s].recv_window -= dl;
                    h2_streams.items[s].in_closed = true;
                    dpos = pos + 9;
                    dlen = dl;
                    pos += 9 + dl;
                    inline_data = true;
                }
            }
        }
        if inline_data {
            h2_inline_s = s;
            h2_inline_from_pr = false;
            h2_inline_pos = dpos;
            h2_inline_len = dlen;
            h2_run_request(s);
            let leftover = h2_inline_s == s;
            h2_inline_s = -1;
            if leftover && h2_conns.items[h].live && h2_streams.items[s].live && !h2_streams.items[s].skip_data && dlen > 0 {
                let rr .= cq(hn_conns.items[h2_streams.items[s].fc]);
                if rr.content_length_n >= 0 || rr.chunked {
                    var st2 .= h2_streams.items[s];
                    st2.has_preread = true;
                    st2.pr_len = 0;
                    hn_grow(st2.pr_off, st2.pr_cap, dlen);
                    hn_mem.items[st2.pr_off..st2.pr_off + dlen].move_from(h2_rbuf[dpos..dpos + dlen]);
                    st2.pr_len = dlen;
                }
            }
        } else if !h2_streams.items[s].in_closed && end - np >= 9 && h2_rbuf[np + 3] == F_WINDOW_UPDATE {
            let wsid = h2_u32(h2_rbuf, np + 5) & 0x7fffffff;
            if wsid == 0 || wsid == h2_streams.items[s].id {
                h2_streams.items[s].pending_run = true;
                h2_wake(s);
            } else {
                h2_run_request(s);
            }
        } else {
            h2_run_request(s);
        }
    }
    if !h2_conns.items[h].live { return -1; }
    if h2_conns.items[h].padding > 0 { return h2_s_skip_padded(h, pos, end); }
    return h2_s_complete(h, pos, end);
}

fn h2_handle_continuation(h: i64, pos0: i64, end: i64, handler: i64) -> i64 {
    var pos = pos0;
    var c .= h2_conns.items[h];
    var len = c.length;
    if c.padding > 0 && end - pos > len {
        var skip = c.padding;
        if (end - pos) - len < skip { skip = (end - pos) - len; }
        c.padding -= skip;
        let p = pos;
        pos += skip;
        // memmove(pos, p, len)
        var k = len - 1;
        while k >= 0 { h2_rbuf[pos + k] = h2_rbuf[p + k]; k--; }
    }
    if end - pos < len + 9 { return h2_headers_save(h, pos, end, handler); }
    let p = pos + len;
    let head = h2_u32(h2_rbuf, p);
    if (head & 0xff) != F_CONTINUATION {
        h2_log(h, "client sent inappropriate frame while CONTINUATION was expected");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    c.flags |= (h2_rbuf[p + 4] as i64) & FL_END_HEADERS;
    if c.sid != (h2_u32(h2_rbuf, p + 5) & 0x7fffffff) {
        h2_log(h, "client sent CONTINUATION frame with incorrect identifier");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    c.header_limit -= 32;
    if c.header_limit < 0 {
        h2_log(h, "client sent too many CONTINUATION frames");
        return h2_conn_error(h, H2_ENHANCE_YOUR_CALM);
    }
    let src = pos;
    pos += 9;
    let clen = head >> 8;
    if clen > h2_max_hdr_frame_size(h2_srv(h)) {
        h2_log(h, str("client sent CONTINUATION frame with length ", clen, " exceeding max frame size"));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    // memcpy(pos, src, len): the unparsed rest moves up over the frame header
    var k = len - 1;
    while k >= 0 { h2_rbuf[pos + k] = h2_rbuf[src + k]; k--; }
    len = clen;
    c.length += len;
    if c.stream >= 0 { h2_streams.items[c.stream].req_len += len; }
    c.st = handler;
    return pos;
}

fn h2_s_priority(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    if c.length != 5 {
        h2_log(h, str("client sent PRIORITY frame with incorrect length ", c.length));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    c.priority_limit--;
    if c.priority_limit == 0 {
        h2_log(h, "client sent too many PRIORITY frames");
        return h2_conn_error(h, H2_ENHANCE_YOUR_CALM);
    }
    if end - pos < 5 { return h2_save(h, pos, end, S_PRIORITY); }
    let dep = h2_u32(h2_rbuf, pos);
    let depend = dep & 0x7fffffff;
    let excl = (dep >> 31) != 0;
    let weight = (h2_rbuf[pos + 4] as i64) + 1;
    if c.sid == 0 {
        h2_log(h, "client sent PRIORITY frame with incorrect identifier");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    if depend == c.sid {
        h2_log(h, str("client sent PRIORITY frame for stream ", c.sid, " with incorrect dependency"));
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    let node = h2_get_node(h, c.sid, true);
    h2_nodes.items[node].weight = weight;
    if h2_nodes.items[node].stream < 0 {
        if h2_nodes.items[node].parent == -1 { h2_conns.items[h].closed_nodes++; }
        else { h2_r_remove(h, node); }
        h2_r_insert_tail(h, node);
    }
    h2_set_dependency(h, node, depend, excl);
    return h2_s_complete(h, pos + 5, end);
}

fn h2_s_rst_stream(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    if c.length != 4 {
        h2_log(h, str("client sent RST_STREAM frame with incorrect length ", c.length));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if end - pos < 4 { return h2_save(h, pos, end, S_RST_STREAM); }
    let status = h2_u32(h2_rbuf, pos);
    let p = pos + 4;
    if c.sid == 0 || (c.sid % 2) == 0 || c.sid > c.last_sid {
        h2_log(h, "client sent RST_STREAM frame with incorrect identifier");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    let S .= h2_srv(h);
    if c.rst_mono == 0 || ht_mono - c.rst_mono >= 60000 {
        c.rst_mono = ht_mono;
        c.rst_streams = 0;
    }
    c.rst_streams++;
    let rlim = if S.h2_streams * 2 > 1000 { S.h2_streams * 2 } else { 1000 };
    if c.rst_streams > rlim {
        h2_log(h, "client sent too many RST_STREAM frames");
        return h2_conn_error(h, H2_ENHANCE_YOUR_CALM);
    }
    let node = h2_get_node(h, c.sid, false);
    if node >= 0 { h2_nodes.items[node].srv_rst = false; }
    if node < 0 || h2_nodes.items[node].stream < 0 { return h2_s_complete(h, p, end); }
    let s = h2_nodes.items[node].stream;
    var st .= h2_streams.items[s];
    st.in_closed = true;
    st.out_closed = true;
    st.rst_sent = true;
    let fci = st.fc;
    var fc .= hn_conns.items[fci];
    fc.err = true;
    let sid = c.sid;
    if status == H2_CANCEL { h2_req_log(fci, str("client canceled stream ", sid)); }
    else if status == H2_INTERNAL_ERROR { h2_req_log(fci, str("client terminated stream ", sid, " due to internal error")); }
    else { h2_req_log(fci, str("client terminated stream ", sid, " with status ", status)); }
    h2_stream_event(s);
    if !h2_conns.items[h].live { return -1; }
    return h2_s_complete(h, p, end);
}

fn h2_s_settings(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    if c.sid != 0 {
        h2_log(h, "client sent SETTINGS frame with incorrect identifier");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    if c.flags == FL_ACK {
        if c.length != 0 {
            h2_log(h, "client sent SETTINGS frame with the ACK flag and nonzero length");
            return h2_conn_error(h, H2_SIZE_ERROR);
        }
        c.settings_ack = true;
        return h2_s_complete(h, pos, end);
    }
    if c.length % 6 != 0 {
        h2_log(h, str("client sent SETTINGS frame with incorrect length ", c.length));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    c.window_delta = 0;
    c.pending_peer_hsize = -1;
    return h2_s_settings_params(h, pos, end);
}

fn h2_s_settings_params(h: i64, pos0: i64, end: i64) -> i64 {
    var pos = pos0;
    while h2_conns.items[h].length > 0 {
        if end - pos < 6 { return h2_save(h, pos, end, S_SETTINGS_PARAMS); }
        var c .= h2_conns.items[h];
        c.length -= 6;
        let id = h2_u16(h2_rbuf, pos);
        let value = h2_u32(h2_rbuf, pos + 2);
        if id == 4 {
            if value > H2_MAX_WINDOW {
                h2_log(h, str("client sent SETTINGS frame with incorrect INITIAL_WINDOW_SIZE value ", value));
                return h2_conn_error(h, H2_FLOW_CTRL_ERROR);
            }
            c.window_delta = value - c.init_window;
        } else if id == 5 {
            if value > H2_MAX_FRAME_SIZE || value < H2_DEFAULT_FRAME_SIZE {
                h2_log(h, str("client sent SETTINGS frame with incorrect MAX_FRAME_SIZE value ", value));
                return h2_conn_error(h, H2_PROTOCOL_ERROR);
            }
            c.frame_size = value;
        } else if id == 2 {
            if value > 1 {
                h2_log(h, str("client sent SETTINGS frame with incorrect ENABLE_PUSH value ", value));
                return h2_conn_error(h, H2_PROTOCOL_ERROR);
            }
        } else if id == 1 {
            c.pending_peer_hsize = value;
        }
        pos += 6;
    }
    if h2_conns.items[h].frames >= 1000 {
        h2_log(h, "http2 flood detected");
        return h2_conn_error(h, H2_ENHANCE_YOUR_CALM);
    }
    h2_queue_ordered_frame(h, h2_control(h, F_SETTINGS, FL_ACK, 0, ""));
    var c2 .= h2_conns.items[h];
    if c2.pending_peer_hsize >= 0 {
        let ph = c2.pending_peer_hsize;
        c2.pending_peer_hsize = -1;
        h2_enc_peer_size(h, ph);
    }
    if c2.window_delta != 0 {
        c2.init_window += c2.window_delta;
        let d = c2.window_delta;
        c2.window_delta = 0;
        h2_adjust_windows(h, d);
        if !h2_conns.items[h].live { return -1; }
    }
    return h2_s_complete(h, pos, end);
}

fn h2_s_push_promise(h: i64, pos: i64, end: i64) -> i64 {
    h2_log(h, "client sent PUSH_PROMISE frame");
    return h2_conn_error(h, H2_PROTOCOL_ERROR);
}

fn h2_s_ping(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    if c.length != 8 {
        h2_log(h, str("client sent PING frame with incorrect length ", c.length));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if end - pos < 8 { return h2_save(h, pos, end, S_PING); }
    if c.sid != 0 {
        h2_log(h, "client sent PING frame with incorrect identifier");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    if (c.flags & FL_ACK) != 0 { return h2_s_skip(h, pos, end); }
    if c.frames >= 1000 {
        h2_log(h, "http2 flood detected");
        return h2_conn_error(h, H2_ENHANCE_YOUR_CALM);
    }
    var pl: u8[..8] = [];
    pl.append(h2_rbuf[pos..pos + 8]);
    h2_queue_blocked_frame(h, h2_control(h, F_PING, FL_ACK, 0, pl));
    return h2_s_complete(h, pos + 8, end);
}

fn h2_s_goaway(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    if c.length < 8 {
        h2_log(h, str("client sent GOAWAY frame with incorrect length ", c.length));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if end - pos < 8 { return h2_save(h, pos, end, S_GOAWAY); }
    if c.sid != 0 {
        h2_log(h, "client sent GOAWAY frame with incorrect identifier");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    return h2_s_skip(h, pos, end);
}

fn h2_s_window_update(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    if c.length != 4 {
        h2_log(h, str("client sent WINDOW_UPDATE frame with incorrect length ", c.length));
        return h2_conn_error(h, H2_SIZE_ERROR);
    }
    if end - pos < 4 { return h2_save(h, pos, end, S_WINDOW_UPDATE); }
    let window = h2_u32(h2_rbuf, pos) & 0x7fffffff;
    let p = pos + 4;
    if window == 0 {
        h2_log(h, "client sent WINDOW_UPDATE frame with incorrect window increment 0");
        return h2_conn_error(h, H2_PROTOCOL_ERROR);
    }
    if c.sid != 0 {
        if (c.sid % 2) == 0 || c.sid > c.last_sid {
            h2_log(h, str("client sent WINDOW_UPDATE frame for idle stream ", c.sid));
            return h2_conn_error(h, H2_PROTOCOL_ERROR);
        }
        let node = h2_get_node(h, c.sid, false);
        if node < 0 || h2_nodes.items[node].stream < 0 { return h2_s_complete(h, p, end); }
        let s = h2_nodes.items[node].stream;
        var st .= h2_streams.items[s];
        if window > H2_MAX_WINDOW - st.send_window {
            h2_log(h, str("client violated flow control for stream ", c.sid, ": received WINDOW_UPDATE frame with window increment ",
                          window, " not allowed for window ", st.send_window));
            h2_terminate_stream(h, s, H2_FLOW_CTRL_ERROR);
            return h2_s_complete(h, p, end);
        }
        st.send_window += window;
        if st.exhausted {
            st.exhausted = false;
            h2_wake(s);
        }
        return h2_s_complete(h, p, end);
    }
    if window > H2_MAX_WINDOW - c.send_window - c.send_queued {
        h2_log(h, str("client violated connection flow control: received WINDOW_UPDATE frame with window increment ", window,
                      " not allowed for window ", c.send_window + c.send_queued));
        return h2_conn_error(h, H2_FLOW_CTRL_ERROR);
    }
    c.send_window += window;
    while h2_conns.items[h].w_head >= 0 {
        let s = h2_conns.items[h].w_head;
        h2_waiting_remove(h, s);
        h2_wake(s);
    }
    return h2_s_complete(h, p, end);
}

fn h2_s_continuation(h: i64, pos: i64, end: i64) -> i64 {
    h2_log(h, "client sent unexpected CONTINUATION frame");
    return h2_conn_error(h, H2_PROTOCOL_ERROR);
}

fn h2_s_complete(h: i64, pos: i64, end: i64) -> i64 {
    if pos > end {
        hl_conn_error(h2_tcp(h), 2, -1, "receive buffer overrun", ACT_H2);
        return h2_conn_error(h, H2_INTERNAL_ERROR);
    }
    var c .= h2_conns.items[h];
    c.stream = -1;
    c.st = S_HEAD;
    return pos;
}

fn h2_s_skip_padded(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    c.length += c.padding;
    c.padding = 0;
    return h2_s_skip(h, pos, end);
}

fn h2_s_skip(h: i64, pos: i64, end: i64) -> i64 {
    var c .= h2_conns.items[h];
    let size = end - pos;
    if size < c.length {
        c.length -= size;
        return h2_save(h, end, end, S_SKIP);
    }
    return h2_s_complete(h, pos + c.length, end);
}

// ---------------------------------------------------------------- streams and their requests
fn h2_req_log(fci: i64, msg: const u8[:]) { hl_req_error(cq(hn_conns.items[fci]), 7, -1, msg); }

// ngx_http_v2_create_stream: the stream's connection record and request.
fn h2_create_stream(h: i64) -> i64 {
    let tci = h2_conns.items[h].conn;
    cn_ensure_peer(hn_conns.items[tci]);
    hn_conns.items[tci].requests++;
    // FIFO free-slot queue avoids immediate slot reuse
    let fci = hn_conn_alloc();
    var fc .= hn_conns.items[fci];
    let gen = pf_next_gen(fci);   // alloc_index reset the slot: the generation comes from beside the pool
    fc.gen = gen;
    let t .= hn_conns.items[tci];
    fc.fd = -1;
    fc.st = CS_H2HDR;
    fc.peer = t.peer; fc.peer_port = t.peer_port; fc.pfam = t.pfam; fc.peer6 = t.peer6;
    fc.lfam = t.lfam; fc.laddr6 = t.laddr6; fc.laddr = t.laddr; fc.lport = t.lport; fc.has_local = t.has_local;
    fc.sock = t.sock; fc.addr = t.addr; fc.number = t.number; fc.start_ms = t.start_ms; fc.requests = t.requests;
    fc.pp_done = t.pp_done; fc.pp_have = t.pp_have; fc.pb_off = t.pb_off; fc.pb_cap = t.pb_cap;
    fc.pp_sl = t.pp_sl; fc.pp_dl = t.pp_dl; fc.pp_tl = t.pp_tl; fc.pp_sport = t.pp_sport; fc.pp_dport = t.pp_dport;
    fc.ssl = t.ssl; fc.tls_on = t.tls_on; fc.ssl_t0 = t.ssl_t0; fc.ssl_tc = t.ssl_tc; fc.ssl_srv = t.ssl_srv; fc.ssl_re = t.ssl_re;
    var s: i64 = 0;   // the default value, one copy; the generation comes from beside the pool
    if h2_streams.free_slots.len != 0 { s = h2_streams.free_slots.pop(); h2_streams.items[s] = pf_h2s0; }
    else { s = h2_streams.items.len; h2_streams.items.push(pf_h2s0); }
    var st .= h2_streams.items[s];
    st.gen = pf_slot_gen(pf_h2sgen, s);
    st.live = true;
    st.h2 = h;
    st.fc = fci;
    st.fcgen = gen;
    fc.h2s = s;
    fc.has_req = true;
    st_add(16, 1);
    st_class(fc, 1);
    let def = h2_conns.items[h].srv;
    hn_req_alloc(fc);
    var r .= cq(fc);
    r.conn = fci;
    r.srv = def;
    r.loc = hc_srvs[def].loc;
    r.http_version = 2000;
    r.http_major = 2;
    r.start_sec_ms = ht_ms;
    r.start_mono = ht_mono;
    r.action = ACT_HEADERS;
    r.valid_location = true;
    r.expect_tested = true;      // no 100-continue on HTTP/2 (ngx_http_test_expect)
    r.connection_type = 1;       // NGX_HTTP_CONNECTION_CLOSE
    r.uri = rq_add(r, "");
    // the head: a CRLF (an empty "request line" until the real one is made), then header lines
    hn_grow(fc.ib_off, fc.ib_cap, hc_srvs[def].chb_size);
    hn_mem.items[fc.ib_off] = 13;
    hn_mem.items[fc.ib_off + 1] = 10;
    fc.ib_len = 2;
    r.request_start = 0;
    r.headers_start = 2;
    r.pos = 2;
    let S .= hc_srvs[def];
    var stm .= h2_streams.items[s];
    stm.send_window = h2_conns.items[h].init_window;
    stm.recv_window = S.h2_preread;
    var hc .= h2_conns.items[h];
    hc.processing++;
    hc.priority_limit += S.h2_streams;
    if hc.tkind == T_READ || hc.mode == M_IDLE { hc.tkind = 0; hn_untimer(hn_conns.items[tci]); }
    return s;
}

// Appends a header line "name: value\r\n" to the stream's head; the offsets of name and value.
fn h2_head_line(fc: Conn&, name: const u8[:], value: const u8[:], ns: i64&, vs: i64&) {
    let need = fc.ib_len + name.len + value.len + 4;
    hn_grow(fc.ib_off, fc.ib_cap, need);
    var at = fc.ib_len;
    ns = at;
    hn_mem.items[fc.ib_off + at..fc.ib_off + at + name.len].move_from(name);
    at += name.len;
    hn_mem.items[fc.ib_off + at] = ':'; hn_mem.items[fc.ib_off + at + 1] = ' ';
    at += 2;
    vs = at;
    hn_mem.items[fc.ib_off + at..fc.ib_off + at + value.len].move_from(value);
    at += value.len;
    hn_mem.items[fc.ib_off + at] = 13; hn_mem.items[fc.ib_off + at + 1] = 10;
    pf_rh_h2_line(fc, cq(fc), name, value, ns, vs);
    fc.ib_len = at + 2;
}

fn h2_head_text(fc: Conn&, t: const u8[:]) {
    hn_grow(fc.ib_off, fc.ib_cap, fc.ib_len + t.len);
    hn_mem.items[fc.ib_off + fc.ib_len..fc.ib_off + fc.ib_len + t.len].move_from(t);
    fc.ib_len += t.len;
}

// The request fails with a status before it runs (ngx_http_finalize_request from header processing).
fn h2_stream_fail(fci: i64, status: i64) {
    let s = hn_conns.items[fci].h2s;
    if s >= 0 && status == 400 { h2_streams.items[s].proto_err = true; }
    // $request_length: the header block so far (stream->request->request_length = h2c->state.length)
    if s >= 0 && cq(hn_conns.items[fci]).head_len == 0 { cq(hn_conns.items[fci]).head_len = h2_streams.items[s].req_len; }
    hn_conns.items[fci].st = CS_READ;
    hn_finalize(fci, status);
    h2_kick(fci, s);
}

// A request that went on to an upstream starts it on the next drive (as hn_drive does for HTTP/1.x).
fn h2_kick(fci: i64, s: i64) {
    if s < 0 || !h2_streams.items[s].live || h2_streams.items[s].fc != fci { return; }
    if hn_conns.items[fci].st == CS_UP { h2_wake(s); }
}

// One decoded header of the stream's block (ngx_http_v2_state_process_header, request part): 0 go on, 1 the
// stream takes no more headers.
fn h2_stream_header(s: i64, name0: const u8[:], value0: const u8[:]) -> i64 {
    // the field buffer may move while the head grows: work on copies
    h2_tmpn.clear(); h2_tmpn.append(name0);
    h2_tmpv.clear(); h2_tmpv.append(value0);
    let fci = h2_streams.items[s].fc;
    var fc .= hn_conns.items[fci];
    var r .= cq(fc);
    let S .= hc_srvs[r.srv];
    // ngx_http_v2_validate_header
    r.invalid_header = false;
    let pseudo = h2_tmpn[0] == ':';
    for ch, i in h2_tmpn {
        if i == 0 && pseudo { continue; }
        if (ch >= 'a' && ch <= 'z') || ch == '-' || (ch >= '0' && ch <= '9') || (ch == '_' && S.underscores) { continue; }
        if ch <= 0x20 || ch == 0x7f || ch == ':' || (ch >= 'A' && ch <= 'Z') {
            h2_req_log(fci, str("client sent invalid header name: \"", h2_tmpn, "\""));
            h2_stream_fail(fci, 400);
            return 1;
        }
        r.invalid_header = true;
    }
    for ch in h2_tmpv {
        if ch == 0 || ch == 10 || ch == 13 {
            h2_req_log(fci, str("client sent header \"", h2_tmpn, "\" with invalid value: \"", h2_tmpv, "\""));
            h2_stream_fail(fci, 400);
            return 1;
        }
    }
    if pseudo {
        if h2_streams.items[s].seen_regular {
            h2_req_log(fci, str("client sent pseudo-header after regular header: \"", h2_tmpn, "\""));
            h2_stream_fail(fci, 400);
            return 1;
        }
        let rc = h2_pseudo_header(s, fci);
        if rc == 0 { return 0; }
        if rc == 1 { h2_stream_fail(fci, 400); }
        return 1;
    }
    h2_streams.items[s].seen_regular = true;
    // RFC 9113 §8.2.2: reject connection-specific / hop-by-hop headers (and TE != "trailers")
    if h2_tmpn[..] == "connection" || h2_tmpn[..] == "keep-alive" || h2_tmpn[..] == "proxy-connection"
        || h2_tmpn[..] == "transfer-encoding" || h2_tmpn[..] == "upgrade"
        || (h2_tmpn[..] == "te" && h2_tmpv[..] != "trailers") {
        h2_req_log(fci, str("client sent invalid header: \"", h2_tmpn, "\""));
        h2_stream_fail(fci, 400);
        return 1;
    }
    if r.invalid_header && S.ignore_invalid_headers {
        h2_req_log(fci, str("client sent invalid header: \"", h2_tmpn, "\""));
        return 0;
    }
    if h2_tmpn[..] == "cookie" {
        var st .= h2_streams.items[s];
        let add = h2_tmpv.len + (if st.ck_n > 0 { 2 } else { 0 });
        hn_grow(st.ck_off, st.ck_cap, st.ck_len + add);
        if st.ck_n > 0 { hn_mem.items[st.ck_off + st.ck_len] = ';'; hn_mem.items[st.ck_off + st.ck_len + 1] = ' '; st.ck_len += 2; }
        hn_mem.items[st.ck_off + st.ck_len..st.ck_off + st.ck_len + h2_tmpv.len].move_from(h2_tmpv[..]);
        st.ck_len += h2_tmpv.len;
        st.ck_n++;
        return 0;
    }
    let cnt = r.header_count;
    r.header_count++;
    if cnt >= S.max_headers {
        h2_req_log(fci, "client sent too many header lines");
        h2_stream_fail(fci, 494);
        return 1;
    }
    var ns: i64 = 0;
    var vs: i64 = 0;
    h2_head_line(fc, h2_tmpn, h2_tmpv, ns, vs);
    let rc = hx_header(r, ns, ns + h2_tmpn.len, vs, vs + h2_tmpv.len);
    if rc != 0 { h2_stream_fail(fci, rc); return 1; }
    return 0;
}

// ngx_http_parse_uri over b[r.uri_start .. r.uri_end): false when invalid.
fn h2_parse_uri(r: Req&, b: const u8[:]) -> bool {
    var state = 0;
    var p = r.uri_start;
    while p != r.uri_end {
        let ch = b[p];
        if state == 0 {
            if ch != '/' { return false; }
            state = 1;
        } else if state == 1 {
            if hp_usual(ch) { state = 2; }
            else if ch == '.' { r.complex_uri = true; state = 3; }
            else if ch == '%' { r.quoted_uri = true; state = 3; }
            else if ch == '/' { r.complex_uri = true; state = 3; }
            else if ch == '?' { r.args_start = p + 1; state = 3; }
            else if ch == '#' { r.complex_uri = true; state = 3; }
            else if ch == '+' { r.plus_in_uri = true; }
            else {
                if ch <= 0x20 || ch == 0x7f { return false; }
                state = 2;
            }
        } else if state == 2 {
            if hp_usual(ch) { p++; continue; }
            if ch == '/' { r.uri_ext = -1; state = 1; }
            else if ch == '.' { r.uri_ext = p + 1; }
            else if ch == '%' { r.quoted_uri = true; state = 3; }
            else if ch == '?' { r.args_start = p + 1; state = 3; }
            else if ch == '#' { r.complex_uri = true; state = 3; }
            else if ch == '+' { r.plus_in_uri = true; }
            else if ch <= 0x20 || ch == 0x7f { return false; }
        } else {
            if hp_usual(ch) { p++; continue; }
            if ch == '#' { r.complex_uri = true; }
            else if ch <= 0x20 || ch == 0x7f { return false; }
        }
        p++;
    }
    return true;
}

// ngx_http_process_request_uri over the :path bytes b (b holds one byte past the path).
fn h2_request_uri(r: Req&, b: const u8[:]) -> i64 {
    if r.complex_uri || r.quoted_uri || r.empty_path_in_uri {
        var out: u8[>..<] = [];
        var ext: i64 = -1;
        var aend: i64 = 0;
        let S .= hc_srvs[r.srv];
        if !hp_complex_uri(r, b, S.merge_slashes, out, ext, aend) {
            r.uri = RStr {};
            hl_req_error(r, 7, -1, "client sent invalid request");
            return 400;
        }
        r.uri = rq_add(r, out);
        if ext >= 0 { r.exten = RStr { off: r.uri.off + ext, len: out.len - ext }; }
        if r.args_start >= 0 && aend > r.args_start { r.args = rq_add_copy(r, b[r.args_start..aend]); }
    } else {
        let ue = if r.args_start >= 0 { r.args_start - 1 } else { r.uri_end };
        r.uri = rq_add_copy(r, b[r.uri_start..ue]);
        if r.uri_ext >= 0 { r.exten = RStr { off: r.uri.off + (r.uri_ext - r.uri_start), len: ue - r.uri_ext }; }
        if r.args_start >= 0 && r.uri_end > r.args_start { r.args = rq_add_copy(r, b[r.args_start..r.uri_end]); }
    }
    if r.empty_path_in_uri { r.valid_unparsed_uri = false; }
    r.has_args = r.args_start >= 0;
    return 0;
}

let H2_METHODS = ["GET", "POST", "HEAD", "OPTIONS", "PROPFIND", "PUT", "MKCOL", "DELETE", "COPY", "MOVE", "PROPPATCH",
                  "LOCK", "UNLOCK", "PATCH", "TRACE", "CONNECT"];

var h2_pbuf: u8[>..<] = [];

// ngx_http_v2_pseudo_header on h2_tmpn / h2_tmpv: 0 ok, 1 bad request (DECLINED), 2 the request is finalized.
fn h2_pseudo_header(s: i64, fci: i64) -> i64 {
    var r .= cq(hn_conns.items[fci]);
    let name = h2_tmpn[1..];
    let value = h2_tmpv[..];
    if name == "path" {
        if h2_streams.items[s].has_path { h2_req_log(fci, "client sent duplicate :path header"); return 1; }
        if value.len == 0 { h2_req_log(fci, "client sent empty :path header"); return 1; }
        h2_pbuf.clear();
        h2_pbuf.append(value);
        h2_pbuf.push(' ');
        r.uri_start = 0;
        r.uri_end = value.len;
        r.args_start = -1;
        r.uri_ext = -1;
        if !h2_parse_uri(r, h2_pbuf) { h2_req_log(fci, str("client sent invalid :path header: \"", value, "\"")); return 1; }
        var st .= h2_streams.items[s];
        st.has_path = true;
        st.path = rq_add(r, value);
        if h2_request_uri(r, h2_pbuf) != 0 { h2_stream_fail(fci, 400); return 2; }
        return 0;
    }
    if name == "method" {
        if h2_streams.items[s].has_method { h2_req_log(fci, "client sent duplicate :method header"); return 1; }
        if value.len == 0 { h2_req_log(fci, "client sent empty :method header"); return 1; }
        var st .= h2_streams.items[s];
        st.has_method = true;
        st.method = rq_add(r, value);
        if value == "GET" { r.method = M_GET; return 0; }
        if value == "POST" { r.method = M_POST; return 0; }
        if value == "HEAD" { r.method = M_HEAD; return 0; }
        for m in H2_METHODS { if m == value { r.method = hp_method(value); return 0; } }
        for ch in value {
            if (ch < 'A' || ch > 'Z') && ch != '_' && ch != '-' {
                h2_req_log(fci, str("client sent invalid method: \"", value, "\""));
                return 1;
            }
        }
        return 0;
    }
    if name == "scheme" {
        if h2_streams.items[s].has_scheme { h2_req_log(fci, "client sent duplicate :scheme header"); return 1; }
        if value.len == 0 { h2_req_log(fci, "client sent empty :scheme header"); return 1; }
        if value != "https" && value != "http" {
            for ch, i in value {
                let lc = ch | 0x20;
                if lc >= 'a' && lc <= 'z' { continue; }
                if ((ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.') && i > 0 { continue; }
                h2_req_log(fci, str("client sent invalid :scheme header: \"", value, "\""));
                return 1;
            }
        }
        var st .= h2_streams.items[s];
        st.has_scheme = true;
        st.scheme = rq_add(r, value);
        return 0;
    }
    if name == "authority" {
        if h2_streams.items[s].has_auth { h2_req_log(fci, "client sent duplicate \":authority\" header"); return 1; }
        var st .= h2_streams.items[s];
        st.has_auth = true;
        st.auth = rq_add(r, value);
        if hn_conns.items[fci].ssl_re == 0 && pf_host_hit(r, value) { return 0; }
        var hl: i64 = 0;
        var port: i64 = 0;
        if !hp_validate_host(value, hl, port) { h2_req_log(fci, "client sent invalid \":authority\" header"); return 1; }
        pf_caps_set = false;
        let srv0 = r.srv;
        let vs = hx_set_host(r, value[..hl], port);
        if vs != 0 { h2_stream_fail(fci, vs); return 2; }
        pf_host_try_put(r, value, srv0);
        return 0;
    }
    h2_req_log(fci, str("client sent unknown pseudo-header \":", name, "\""));
    return 1;
}

// ngx_http_v2_run_request: the header block is complete.
fn h2_run_request(s: i64) {
    let fci = h2_streams.items[s].fc;
    var fc .= hn_conns.items[fci];
    var r .= cq(fc);
    hn_untimer(fc);
    let S .= hc_srvs[r.srv];
    let h = h2_streams.items[s].h2;
    if !S.h2_on && !hc_addrs[fc.addr].h2 {
        h2_req_log(fci, "client attempted to request the server name for which the negotiated protocol is disabled");
        h2_stream_fail(fci, 421);
        return;
    }
    let st = h2_streams.items[s];
    if !st.has_method || !st.has_scheme || !st.has_path {
        if !st.has_method { h2_req_log(fci, "client sent no :method header"); }
        else if !st.has_scheme { h2_req_log(fci, "client sent no :scheme header"); }
        else { h2_req_log(fci, "client sent no :path header"); }
        h2_stream_fail(fci, 400);
        return;
    }
    // cookie and host lines, the end of the head, then the request line "METHOD path HTTP/2.0"
    var ck_ns: i64 = -1;
    var ck_vs: i64 = 0;
    var ck_len: i64 = 0;
    if st.ck_n > 0 {
        h2_tmpv.clear();
        h2_tmpv.append(hn_mem.items[st.ck_off..st.ck_off + st.ck_len]);
        h2_head_line(fc, "cookie", h2_tmpv, ck_ns, ck_vs);
        ck_len = h2_tmpv.len;
    }
    var host_ns: i64 = -1;
    var host_vs: i64 = 0;
    if st.has_auth && r.h_host.off < 0 {
        h2_tmpv.clear();
        h2_tmpv.append(rq_s(r, st.auth));
        h2_head_line(fc, "host", h2_tmpv, host_ns, host_vs);
    }
    h2_head_text(fc, "\r\n");
    pf_rh_h2_done(fc, r);   // the header lines are complete: hv_headers may walk the record
    let ls = fc.ib_len;
    h2_tmpv.clear();
    h2_tmpv.append(rq_s(r, st.method));
    let ml = h2_tmpv.len;
    h2_tmpv.push(' ');
    h2_tmpv.append(rq_s(r, st.path));
    h2_tmpv.append(" HTTP/2.0");
    h2_head_text(fc, h2_tmpv);
    r.request_start = ls;
    r.method_end = ls + ml - 1;
    r.unparsed_start = ls + ml + 1;
    r.unparsed_len = st.path.len;
    r.proto_start = ls + ml + 1 + st.path.len + 1;
    r.request_end = r.proto_start + 8;
    r.line_end = r.proto_start + 8;
    r.has_line = true;
    h2_head_text(fc, "\r\n");
    r.pos = fc.ib_len;
    r.head_len = st.req_len;
    if ck_ns >= 0 {
        let rc = hx_header(r, ck_ns, ck_ns + 6, ck_vs, ck_vs + ck_len);
        if rc != 0 { h2_stream_fail(fci, rc); return; }
    }
    if !r.has_host {
        h2_req_log(fci, "client sent neither \":authority\" nor \"Host\" header");
        h2_stream_fail(fci, 400);
        return;
    }
    if st.has_auth {
        if host_ns >= 0 {
            // the line made from :authority: h2_pseudo_header validated this value and set the virtual server, so
            // the host handler (ngx_http_process_host, which validates it again) has nothing left to do but record it
            r.h_host = Hv { off: host_vs, len: st.auth.len };
        } else if !(rq_hv(r, r.h_host) == rq_s(r, st.auth)) {
            h2_req_log(fci, "client sent \":authority\" and \"Host\" headers with different values");
            h2_stream_fail(fci, 400);
            return;
        }
    }
    if r.h_clen.off >= 0 {
        r.content_length_n = hx_atoof(rq_hv(r, r.h_clen));
        if r.content_length_n == -1 {
            h2_req_log(fci, "client sent invalid \"Content-Length\" header");
            h2_stream_fail(fci, 400);
            return;
        }
        if r.content_length_n > 0 && st.in_closed && h2_inline_s != s {
            h2_req_log(fci, "client prematurely closed stream");
            h2_streams.items[s].skip_data = true;
            h2_stream_fail(fci, 400);
            return;
        }
    } else if !st.in_closed || h2_inline_s == s {
        r.chunked = true;
    }
    if r.method == M_CONNECT { h2_req_log(fci, "client sent CONNECT method"); h2_stream_fail(fci, 405); return; }
    if r.method == M_TRACE { h2_req_log(fci, "client sent TRACE method"); h2_stream_fail(fci, 405); return; }
    h2_conns.items[h].payload_bytes += st.req_len;
    fc.st = CS_READ;
    hn_process(fci);
    h2_kick(fci, s);
}

// ---------------------------------------------------------------- request bodies (ngx_http_v2_read_request_body)
fn h2_discard(c: Conn&) { h2_streams.items[c.h2s].skip_data = true; }

// Synchronously consumes an inline HTTP/2 request body when DATA(END_STREAM) is already available in h2_rbuf
// or buffered in st.pr_off. Returns false without consuming on any length mismatch or size violation.
fn h2_take_inline_body(r: Req&, out: u8[>..<]&) -> bool {
    let c .= hn_conns.items[r.conn];
    if c.h2s < 0 || h2_inline_s != c.h2s || r.sr >= 0 { return false; }
    let blen = h2_inline_len;
    if r.content_length_n >= 0 && blen != r.content_length_n { return false; }
    let L .= hc_locs[r.loc];
    if L.client_max_body_size > 0 && blen > L.client_max_body_size { return false; }
    out.clear();
    if blen > 0 {
        if h2_inline_from_pr {
            let st .= h2_streams.items[c.h2s];
            out.append(hn_mem.items[st.pr_off..st.pr_off + blen]);
        } else {
            out.append(h2_rbuf[h2_inline_pos..h2_inline_pos + blen]);
        }
    }
    if h2_inline_from_pr { h2_preread_free(c.h2s); }
    r.head_len += blen;
    h2_streams.items[c.h2s].skip_data = true;
    h2_inline_s = -1;
    h2_inline_from_pr = false;
    return true;
}

// Parks an HTTP/2 stream waiting for its request body without allocating UpCtx/preread.
// Returns RC_H2BODY if parked, or 0 if caller should fall back to standard async body reader.
fn h2_wait_inline_body(r: Req&) -> i64 {
    let c .= hn_conns.items[r.conn];
    if c.h2s < 0 || r.sr >= 0 { return 0; }
    var st .= h2_streams.items[c.h2s];
    if st.body_wait_tried || st.in_closed || st.rb_on || st.skip_data || st.has_preread { return 0; }
    let lim = hc_srvs[r.srv].h2_preread;
    if r.content_length_n >= 0 && r.content_length_n > lim { return 0; }
    let L .= hc_locs[r.loc];
    if L.client_max_body_size > 0 && r.content_length_n > L.client_max_body_size { return 0; }
    st.body_wait_tried = true;
    st.body_wait = true;
    return RC_H2BODY;
}

// Defers arming client_body_timeout while inside h2_read_handler so streams whose DATA arrives in the same read
// avoid timer-heap insert/remove churn; any still-parked streams are armed when h2_read_handler finishes.
fn h2_body_wait_park(fci: i64, timeout: i64) {
    let s = hn_conns.items[fci].h2s;
    if s < 0 { hn_timer(hn_conns.items[fci], fci, timeout); return; }
    let h = h2_streams.items[s].h2;
    if h2_conns.items[h].blocked {
        if !h2_streams.items[s].bw_unarmed {
            h2_streams.items[s].bw_unarmed = true;
            h2_conns.items[h].bw_unarmed++;
        }
        return;
    }
    hn_timer(hn_conns.items[fci], fci, timeout);
}

fn h2_body_wait_clear(s: i64) {
    var st .= h2_streams.items[s];
    if st.bw_unarmed {
        st.bw_unarmed = false;
        h2_conns.items[st.h2].bw_unarmed--;
    } else {
        hn_untimer(hn_conns.items[st.fc]);
    }
}

fn h2_arm_body_timers(h: i64) {
    var list: i64[>..<] = [];
    h2_conn_streams(h, list);
    for s in list {
        var st .= h2_streams.items[s];
        if !st.live || !st.bw_unarmed { continue; }
        st.bw_unarmed = false;
        h2_conns.items[h].bw_unarmed--;
        let fci = st.fc;
        var fc .= hn_conns.items[fci];
        if fc.st == CS_H2BODY && fc.deadline == 0 {
            hn_timer(fc, fci, hc_locs[cq(fc).loc].client_body_timeout);
        }
    }
    if h2_conns.items[h].bw_unarmed < 0 { h2_conns.items[h].bw_unarmed = 0; }
}

// Delivers DATA bytes to a stream parked in CS_H2BODY (h2_wait_inline_body).
// On single-frame END_STREAM, resumes content handler zero-copy from h2_rbuf and closes the stream inline.
// Returns false if a connection-level HTTP/2 error closed the connection.
fn h2_body_wait_deliver(h: i64, s: i64, pos: i64, size: i64, last: bool) -> bool {
    let fci = h2_streams.items[s].fc;
    var fc .= hn_conns.items[fci];
    var r .= cq(fc);
    let lim = hc_srvs[r.srv].h2_preread;
    if last && !h2_streams.items[s].has_preread {
        h2_streams.items[s].body_wait = false;
        h2_body_wait_clear(s);
        fc.st = CS_READ;
        h2_inline_s = s;
        h2_inline_from_pr = false;
        h2_inline_pos = pos;
        h2_inline_len = size;
        hn_continue_content(fci);
        let leftover = h2_inline_s == s;
        h2_inline_s = -1;
        if leftover && h2_conns.items[h].live && h2_streams.items[s].live && !h2_streams.items[s].skip_data {
            if size > 0 {
                let rr .= cq(hn_conns.items[fci]);
                if rr.content_length_n >= 0 || rr.chunked {
                    var st2 .= h2_streams.items[s];
                    st2.has_preread = true;
                    st2.pr_len = 0;
                    hn_grow(st2.pr_off, st2.pr_cap, size);
                    hn_mem.items[st2.pr_off..st2.pr_off + size].move_from(h2_rbuf[pos..pos + size]);
                    st2.pr_len = size;
                }
            }
            h2_kick(fci, s);
        }
        return true;
    }
    if size > 0 {
        var st .= h2_streams.items[s];
        if size > lim - st.pr_len {
            st.body_wait = false;
            h2_body_wait_clear(s);
            fc.st = CS_READ;
            hn_continue_content(fci);
            if h2_conns.items[h].live && h2_streams.items[s].live && !h2_streams.items[s].skip_data {
                if h2_body_will_buffer(s) {
                    // Temporarily hide in_closed so h2_body_start drains preread without finalizing before h2_body_data.
                    let was_closed = h2_streams.items[s].in_closed;
                    if was_closed { h2_streams.items[s].in_closed = false; }
                    let early_err = h2_body_early(s);
                    if h2_streams.items[s].live { h2_streams.items[s].in_closed = was_closed; }
                    if early_err { h2_wake(s); return true; }
                }
                if h2_streams.items[s].live && h2_streams.items[s].rb_on {
                    h2_body_data(s, pos, size, last);
                    return true;
                }
                if h2_streams.items[s].live && !h2_streams.items[s].skip_data {
                    hl_conn_error(h2_tcp(h), 2, -1, "http2 preread buffer is full", ACT_H2);
                    let _ = h2_conn_error(h, H2_INTERNAL_ERROR);
                    return false;
                }
            }
            return true;
        }
        let need = st.pr_len + size;
        if !st.has_preread {
            st.has_preread = true;
            st.pr_len = 0;
            hn_grow(st.pr_off, st.pr_cap, need);
        } else if need > st.pr_cap {
            var cap = st.pr_cap * 2;
            if cap < need { cap = need; }
            if cap > lim { cap = lim; }
            hn_grow(st.pr_off, st.pr_cap, cap);
        }
        hn_mem.items[st.pr_off + st.pr_len..st.pr_off + st.pr_len + size].move_from(h2_rbuf[pos..pos + size]);
        st.pr_len += size;
    }
    if last {
        h2_streams.items[s].body_wait = false;
        h2_body_wait_clear(s);
        fc.st = CS_READ;
        h2_inline_s = s;
        h2_inline_from_pr = true;
        h2_inline_pos = 0;
        h2_inline_len = h2_streams.items[s].pr_len;
        hn_continue_content(fci);
        let leftover = h2_inline_s == s;
        h2_inline_s = -1;
        h2_inline_from_pr = false;
        if leftover && h2_conns.items[h].live && h2_streams.items[s].live {
            h2_kick(fci, s);
        }
        return true;
    }
    // Still waiting for more DATA: unpark immediately if receive window/preread is exhausted or declared/max size exceeded
    // so the standard async body reader sends WINDOW_UPDATE (avoiding flow-control deadlock) or fails fast with 400/413.
    let st_now .= h2_streams.items[s];
    let L .= hc_locs[r.loc];
    let over_cl = r.content_length_n >= 0 && st_now.pr_len > r.content_length_n;
    let over_max = L.client_max_body_size > 0 && st_now.pr_len > L.client_max_body_size;
    if st_now.recv_window <= 0 || st_now.pr_len >= lim || over_cl || over_max {
        h2_streams.items[s].body_wait = false;
        h2_body_wait_clear(s);
        hn_conns.items[fci].st = CS_READ;
        hn_continue_content(fci);
        if h2_conns.items[h].live && h2_streams.items[s].live && !h2_streams.items[s].skip_data {
            if h2_body_will_buffer(s) {
                let _ = h2_body_early(s);
            }
            h2_kick(fci, s);
        }
        return true;
    }
    if size > 0 && !h2_streams.items[s].bw_unarmed {
        hn_timer(hn_conns.items[fci], fci, L.client_body_timeout);
    }
    return true;
}

fn h2_body_store(r: Req&, u: UpCtx&, data: const u8[:]) -> i64 {
    if u.nobuf {
        if data.len > 0 {
            hn_grow(u.cb_off, u.cb_cap, u.cb_len + data.len);
            hn_mem.items[u.cb_off + u.cb_len..u.cb_off + u.cb_len + data.len].move_from(data);
            u.cb_len += data.len;
            u.cb_total += data.len;
        }
        return 0;
    }
    let bsz = up_body_bufsize(u);
    var s: i64 = 0;
    while s < data.len {
        if u.cb_len >= bsz {
            if !up_body_spill(r, u) { return 500; }
        }
        var k = bsz - u.cb_len;
        if k > data.len - s { k = data.len - s; }
        if u.cb_len + k > u.cb_cap { hn_grow(u.cb_off, u.cb_cap, u.cb_len + k); }
        hn_mem.items[u.cb_off + u.cb_len..u.cb_off + u.cb_len + k].move_from(data[s..s + k]);
        u.cb_len += k;
        u.cb_total += k;
        s += k;
    }
    return 0;
}

// Body bytes and the end of the body (ngx_http_v2_process_request_body + filter_request_body): 0 or a status.
fn h2_body_feed(s: i64, data: const u8[:], last: bool) -> i64 {
    let fci = h2_streams.items[s].fc;
    var c .= hn_conns.items[fci];
    var r .= cq(c);
    if c.up < 0 { return 0; }
    let ui = c.up;
    var u .= up_pool.items[ui];
    var st .= h2_streams.items[s];
    if data.len > 0 {
        st.rb_received += data.len;
        r.head_len += data.len;
        if r.content_length_n != -1 {
            if st.rb_received > r.content_length_n {
                st.proto_err = true;
                h2_req_log(fci, "client intended to send body data larger than declared");
                return 400;
            }
        } else {
            let L .= hc_locs[u.loc];
            if L.client_max_body_size > 0 && st.rb_received > L.client_max_body_size {
                hl_req_error(r, 4, -1, str("client intended to send too large chunked body: ", st.rb_received, " bytes"));
                return 413;
            }
        }
        let rc = h2_body_store(r, u, data);
        if rc != 0 { return rc; }
    }
    if last {
        var st2 .= h2_streams.items[s];
        st2.rb_rest = false;
        if r.content_length_n != -1 && r.content_length_n != st2.rb_received {
            st2.proto_err = true;
            h2_req_log(fci, str("client prematurely closed stream: only ", st2.rb_received, " out of ", r.content_length_n,
                                " bytes of request body received"));
            return 400;
        }
        u.cb_left = 0;
        let rc = up_body_complete(fci, ui);
        if rc != 0 { return rc; }
        hn_untimer(hn_conns.items[fci]);
    }
    return 0;
}

// From up_body_start: 0 or a status.
fn h2_body_start(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let s = c.h2s;
    if h2_streams.items[s].skip_data { u.cb_done = true; u.has_body = false; return 0; }
    u.has_body = true;
    u.cb_len = 0; u.cb_total = 0; u.cb_flen = 0; u.cb_spill = false;
    let bsz = up_body_bufsize(u);
    if !r.chunked && r.content_length_n > 0 {
        let init = up_body_init_cap(r.content_length_n, bsz);
        if init > 0 { hn_grow(u.cb_off, u.cb_cap, init); }
    }
    u.cb_left = if r.chunked { 0 } else { r.content_length_n };
    let S .= hc_srvs[r.srv];
    var len = r.content_length_n;
    if len < 0 || len > bsz { len = bsz; } else { len++; }
    if u.nobuf {
        if len < S.h2_preread { len = S.h2_preread; }
        if len > H2_MAX_WINDOW { len = H2_MAX_WINDOW; }
    }
    var st .= h2_streams.items[s];
    st.rb_size = len;
    st.rb_on = true;
    st.rb_received = 0;
    st.rb_rest = true;
    st.rb_err = 0;
    let had = st.has_preread;
    var rc: i64 = 0;
    if st.in_closed {
        if had { h2_tmpv.clear(); h2_tmpv.append(hn_mem.items[st.pr_off..st.pr_off + st.pr_len]); }
        else { h2_tmpv.clear(); }
        h2_preread_free(s);
        rc = h2_body_feed(s, h2_tmpv, true);
        if rc != 0 { h2_streams.items[s].skip_data = true; h2_streams.items[s].rb_err = -1; }
        return rc;
    }
    if had {
        h2_tmpv.clear();
        h2_tmpv.append(hn_mem.items[st.pr_off..st.pr_off + st.pr_len]);
        h2_preread_free(s);
        rc = h2_body_feed(s, h2_tmpv, false);
        if rc != 0 { h2_streams.items[s].skip_data = true; h2_streams.items[s].rb_err = -1; return rc; }
    }
    var st2 .= h2_streams.items[s];
    var size: i64 = 0;
    if u.nobuf { size = len - S.h2_preread; }
    else { st2.no_flow_control = true; size = H2_MAX_WINDOW - st2.recv_window; }
    if size > 0 {
        h2_send_window_update(st2.h2, st2.id, size);
        h2_streams.items[s].recv_window += size;
        h2_post(st2.h2);
    }
    if !had { hn_timer(c, idx, hc_locs[u.loc].client_body_timeout); }
    return 0;
}

fn h2_preread_free(s: i64) {
    var st .= h2_streams.items[s];
    if st.has_preread { hn_free_run(st.pr_off, st.pr_cap); st.has_preread = false; st.pr_len = 0; }
}

// DATA for a stream whose body is being read.
fn h2_body_data(s: i64, pos: i64, size: i64, last: bool) {
    if h2_streams.items[s].rb_err != 0 { return; }
    let rc = h2_body_feed(s, h2_rbuf[pos..pos + size], last);
    let fci = h2_streams.items[s].fc;
    if rc != 0 {
        h2_streams.items[s].rb_err = rc;
        h2_streams.items[s].skip_data = true;
        h2_wake(s);
        return;
    }
    let c .= hn_conns.items[fci];
    if c.up < 0 { return; }
    let u .= up_pool.items[c.up];
    if u.cb_done || u.nobuf { h2_wake(s); return; }
    hn_timer(hn_conns.items[fci], fci, hc_locs[u.loc].client_body_timeout);
}

// From up_body_read: 1 complete, 0 wait, or a status.
fn h2_body_read(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    let s = c.h2s;
    var u .= up_pool.items[ui];
    let st = h2_streams.items[s];
    if st.rb_err > 0 { h2_streams.items[s].rb_err = -1; return st.rb_err; }
    if c.err && st.rb_err == 0 && !u.cb_done {
        h2_req_log(idx, "client prematurely closed stream");
        h2_streams.items[s].skip_data = true;
        h2_streams.items[s].rb_err = -1;
        return if u.nobuf { 400 } else { 499 };
    }
    if st.rb_err < 0 || st.skip_data {
        // the body failed and the request went on (error_page): r->request_body is there, with nothing in it
        u.cb_done = true; u.cb_len = 0; u.cb_spill = false;
        hn_untimer(c);
        return 1;
    }
    if u.cb_done { hn_untimer(c); return 1; }
    if c.err {
        h2_req_log(idx, "client prematurely closed stream");
        h2_streams.items[s].skip_data = true;
        return if u.nobuf { 400 } else { 499 };
    }
    if u.nobuf && st.rb_rest && (u.cb_len == 0 || u.body_pos >= u.cb_len) {
        let h = st.h2;
        var window = st.rb_size;
        if h2_conns.items[h].stream == s { window -= h2_conns.items[h].length; }
        if window > st.recv_window {
            h2_send_window_update(h, st.id, window - st.recv_window);
            h2_streams.items[s].recv_window = window;
            h2_post(h);
        }
    }
    if c.deadline == 0 { hn_timer(c, idx, hc_locs[u.loc].client_body_timeout); }
    return 0;
}

// ---------------------------------------------------------------- stream events and closing
// The request of stream s runs on now (a write event: window, queue drained).
fn h2_drive_stream(s: i64) {
    let st = h2_streams.items[s];
    if !st.live { return; }
    let fc .= hn_conns.items[st.fc];
    if fc.st == CS_FREE || fc.gen != st.fcgen || fc.h2s != s { return; }
    h2_streams.items[s].wwait = false;
    if fc.err && fc.st == CS_H2HDR { hn_close_request(st.fc, 0); return; }
    if fc.err && fc.st == CS_H2BODY { h2_req_log(st.fc, "client prematurely closed stream"); hn_close_request(st.fc, 499); return; }
    // an upstream request that went back to the phases (error_page) starts again on the next drive
    for k in 4 {
        hn_drive(st.fc);
        let f2 .= hn_conns.items[st.fc];
        if f2.st != CS_UP || f2.gen != st.fcgen || f2.up < 0 || up_pool.items[f2.up].phase != UP_IDLE { break; }
    }
}

// fc->read->handler after an error on the stream (RST_STREAM, a violation, the connection's end).
// The request runs on after the event (h2_run_posted); the stream takes no more frames meanwhile.
fn h2_stream_event(s: i64) {
    let st = h2_streams.items[s];
    if !st.live { return; }
    let fci = st.fc;
    var fc .= hn_conns.items[fci];
    if fc.st == CS_FREE || fc.gen != st.fcgen { return; }
    fc.err = true;
    fc.eof = true;
    fc.rready = true;
    let h = st.h2;
    if st.body_wait || st.bw_unarmed {
        h2_streams.items[s].body_wait = false;
        h2_body_wait_clear(s);
    }
    if h2_conns.items[h].stream == s { h2_conns.items[h].stream = -1; }
    if st.node >= 0 && h2_nodes.items[st.node].stream == s {
        h2_nodes.items[st.node].stream = -1;
        h2_r_insert_tail(h, st.node);
        h2_conns.items[h].closed_nodes++;
    }
    h2_wake(s);
}

// ngx_http_v2_terminate_stream
fn h2_terminate_stream(h: i64, s: i64, status: i64) {
    var st .= h2_streams.items[s];
    if st.rst_sent { return; }
    h2_send_rst_stream(h, st.id, status);
    st.rst_sent = true;
    if st.node >= 0 { h2_nodes.items[st.node].srv_rst = true; }
    st.skip_data = true;
    hn_conns.items[st.fc].err = true;
    h2_stream_event(s);
}

// The connection's live streams, from its streams index (NGINX walks h2c->streams_index): no scan of the
// worker's whole stream pool. Collected first, as the callers may close streams and their nodes.
fn h2_conn_streams(h: i64, out: i64[>..<]&) {
    out.clear();
    let off = h2_conns.items[h].ix_off;
    for k in h2_conns.items[h].ix_n {
        var n = h2_ix.items[off + k];
        while n >= 0 {
            let s = h2_nodes.items[n].stream;
            if s >= 0 && h2_streams.items[s].live && h2_streams.items[s].h2 == h { out.push(s); }
            n = h2_nodes.items[n].ix_next;
        }
    }
}

// ngx_http_v2_adjust_windows: a new SETTINGS_INITIAL_WINDOW_SIZE.
fn h2_adjust_windows(h: i64, delta: i64) {
    var list: i64[>..<] = [];
    h2_conn_streams(h, list);
    for i in list {
        let st = h2_streams.items[i];
        if !st.live || st.h2 != h { continue; }
        if delta > 0 && st.send_window > H2_MAX_WINDOW - delta {
            h2_terminate_stream(h, i, H2_FLOW_CTRL_ERROR);
            continue;
        }
        h2_streams.items[i].send_window += delta;
        if h2_streams.items[i].send_window > 0 && h2_streams.items[i].exhausted {
            h2_streams.items[i].exhausted = false;
            h2_wake(i);
        }
        if !h2_conns.items[h].live { return; }
    }
}

// ngx_http_v2_filter_cleanup: unsent DATA of a failed stream leaves the queue, the windows get it back.
fn h2_filter_cleanup(h: i64, s: i64) {
    var st .= h2_streams.items[s];
    if st.waiting { h2_waiting_remove(h, s); }
    if st.queued == 0 { return; }
    var window: i64 = 0;
    var prev: i64 = -1;
    var blk_prev: i64 = -1;
    var seen_blk = false;
    var f = h2_conns.items[h].out;
    while f >= 0 {
        let nx = h2_frames.items[f].next;
        let fr = h2_frames.items[f];
        if fr.stream == s && fr.sgen == h2_streams.items[s].gen && !fr.blocked {
            if prev < 0 { h2_conns.items[h].out = nx; } else { h2_frames.items[prev].next = nx; }
            window += fr.dlen;
            h2_streams.items[s].queued--;
            h2_frame_free(h, f);
            f = nx;
            continue;
        }
        if !seen_blk {
            if fr.blocked || fr.stream < 0 { seen_blk = true; }
            else { blk_prev = f; }
        }
        prev = f;
        f = nx;
    }
    h2_conns.items[h].out_blk_prev = blk_prev;
    var c .= h2_conns.items[h];
    if c.send_window == 0 && window > 0 {
        while c.w_head >= 0 {
            let w = c.w_head;
            h2_waiting_remove(h, w);
            h2_wake(w);
        }
    }
    c.send_window += window;
    c.send_queued -= window;
}

// ngx_http_v2_close_stream: the stream's connection record is being freed (http/hconn.goose hn_close).
fn h2_stream_closed(idx: i64) {
    let c .= hn_conns.items[idx];
    let s = c.h2s;
    if s < 0 || !h2_streams.items[s].live { return; }
    let h = h2_streams.items[s].h2;
    if c.err { h2_filter_cleanup(h, s); }
    if h2_streams.items[s].waiting { h2_waiting_remove(h, s); }
    let st = h2_streams.items[s];
    if !st.rst_sent && !h2_tcp(h).err {
        var status: i64 = -1;
        if !st.fin_q { status = if c.timedout || st.proto_err { H2_PROTOCOL_ERROR } else { H2_INTERNAL_ERROR }; }
        else if !st.in_closed { status = H2_NO_ERROR; }
        if status >= 0 {
            if st.node >= 0 { h2_nodes.items[st.node].srv_rst = true; }
            let f = h2_rst_frame(h, st.id, status);
            if st.queued > 0 { h2_frames.items[f].blocked = true; h2_queue_ordered_frame(h, f); }
            else { h2_queue_blocked_frame(h, f); }
        }
    }
    var hc .= h2_conns.items[h];
    if st.bw_unarmed { h2_streams.items[s].bw_unarmed = false; hc.bw_unarmed--; }
    if hc.stream == s { hc.stream = -1; }
    if st.node >= 0 && h2_nodes.items[st.node].stream == s {
        h2_nodes.items[st.node].stream = -1;
        h2_r_insert_tail(h, st.node);
        hc.closed_nodes++;
    }
    h2_preread_free(s);
    var stm .= h2_streams.items[s];
    hn_free_run(stm.ck_off, stm.ck_cap);
    stm.live = false;
    stm.gen++;
    h2_streams.free(s);
    hc.processing--;
    if hc.processing == 0 && !hc.blocked { hc.need_hc = true; }
    h2_post(h);
}

// ---------------------------------------------------------------- the connection
// ngx_http_v2_init: the preface is in the connection's input buffer.
fn h2_init(idx: i64) {
    var c .= hn_conns.items[idx];
    let h = h2_conns.alloc_index(H2Conn {});
    var x .= h2_conns.items[h];
    x.gen = pf_slot_gen(pf_h2cgen, h);   // alloc_index reset the slot (gen included)
    x.live = true;
    x.conn = idx;
    x.srv = if c.ssl_srv >= 0 { c.ssl_srv } else { hc_addrs[c.addr].def_srv };     // the server chosen by SNI
    x.send_window = H2_DEFAULT_WINDOW;
    x.recv_window = H2_MAX_WINDOW;
    x.init_window = H2_DEFAULT_WINDOW;
    x.frame_size = H2_DEFAULT_FRAME_SIZE;
    let S .= hc_srvs[x.srv];
    x.priority_limit = if S.h2_streams > 100 { S.h2_streams } else { 100 };
    x.ix_n = S.h2_index_mask + 1;
    let ixs = h2_ix.alloc_slice(x.ix_n);
    x.ix_off = h2_ix.items.range_index(ixs);
    for k in x.ix_n { h2_ix.items[x.ix_off + k] = -1; }
    x.st = S_PREFACE;
    h2_enc_reset(h);
    c.h2 = h;
    c.st = CS_H2;
    if !c.nodelay && c.pfam != 1 && c.fd >= 0 { c.nodelay = true; hio_nodelay(c.fd); }
    if !c.tls_on && c.ur_id >= 0 { ur_conn_promote_fixed(c.ur_id); }
    st_class(c, 0);
    if h2_rbuf.len != hc_h2_recv { h2_rbuf.resize(hc_h2_recv, 0); }
    h2_send_settings(h);
    h2_send_window_update(h, 0, H2_MAX_WINDOW - H2_DEFAULT_WINDOW);
    if hn_exiting { h2_finalize(h, H2_NO_ERROR); return; }
    x.tkind = T_READ;
    if c.deadline == 0 { hn_timer(c, idx, S.client_header_timeout); }
    // what was read with the preface
    let n = c.ib_len;
    for k in n { h2_rbuf[k] = hn_mem.items[c.ib_off + k]; }
    hn_free_run(c.ib_off, c.ib_cap);
    c.ib_len = 0;
    var p: i64 = 0;
    while p != n {
        p = h2_run_state(h, h2_conns.items[h].st, p, n);
        if p < 0 { return; }
    }
    if h2f_out_len > 0 && h2f_out_h == h {
        h2f_out_flush(h);
        if h2_tcp(h).err { h2f_prev_h = -1; h2_finalize(h, 0); return; }
    }
    h2_conns.items[h].total_bytes += n;
    h2_read_handler(h);
}

// ngx_http_v2_read_handler
fn h2_read_handler(h: i64) {
    h2f_prev_h = -1;
    let idx = h2_conns.items[h].conn;
    h2_conns.items[h].blocked = true;
    h2_conns.items[h].new_streams = 0;
    let avail = h2_rbuf.len - H2_STATE_BUFFER_SIZE;
    loop {
        var c .= hn_conns.items[idx];
        if !c.rready { break; }
        var x .= h2_conns.items[h];
        let used = x.sbuf_used;
        for k in used { h2_rbuf[k] = x.sbuf[k]; }
        let n = cn_read(c, h2_rbuf[used..used + avail]);
        if n < 0 && -n == E_AGAIN { c.rready = false; break; }
        if n == 0 && (x.incomplete || x.processing > 0) {
            hl_conn_error(c, 7, -1, "client prematurely closed connection", ACT_H2);
        }
        if n <= 0 {
            if n < 0 { c.rready = false; }
            if n == 0 && h2f_out_len > 0 && h2f_out_h == h { h2f_out_flush(h); }
            h2f_prev_h = -1;
            c.err = true;
            c.eof = n == 0;
            h2_finalize(h, 0);
            return;
        }
        if n < avail && !cn_has_pending(c) { c.rready = false; }
        let end = used + n;
        x.sbuf_used = 0;
        x.incomplete = false;
        var p: i64 = 0;
        loop {
            if h2_conns.items[h].st == S_HEAD && end - p >= 9 {
                let head = h2_u32(h2_rbuf, p);
                let typ = head & 0xff;
                let flen = head >> 8;
                if typ == 1 && flen <= h2_max_hdr_frame_size(h2_srv(h)) && (pf_fr_count > 0 || hc_has_fast_dyn) && !hn_exiting {
                    var c1 .= h2_conns.items[h];
                    c1.length = flen;
                    c1.flags = h2_rbuf[p + 4] as i64;
                    c1.sid = h2_u32(h2_rbuf, p + 5) & 0x7fffffff;
                    let fp = h2_fast_headers(h, p + 9, end);
                    if fp >= 0 {
                        p = fp;
                        if p < end && h2f_prev_h == h && h2f_prev_dyn && h2f_out_h == h {
                            p = h2_fast_dyn_burst(h, p, end);
                            if !h2_conns.items[h].live { h2f_prev_h = -1; return; }
                            if h2_tcp(h).err { h2f_prev_h = -1; h2_finalize(h, 0); return; }
                        }
                        if p == end { break; }
                        continue;
                    }
                    if !h2_conns.items[h].live { h2f_prev_h = -1; return; }
                    if h2_tcp(h).err { h2f_prev_h = -1; h2_finalize(h, 0); return; }
                    p = h2_s_headers_slow(h, p + 9, end);
                    if p < 0 { h2f_prev_h = -1; return; }
                    if p == end { break; }
                    continue;
                }
                if typ == 8 && flen == 4 && end - p >= 13 {
                    let wsid = h2_u32(h2_rbuf, p + 5) & 0x7fffffff;
                    let win = h2_u32(h2_rbuf, p + 9) & 0x7fffffff;
                    var c1 .= h2_conns.items[h];
                    if wsid == 0 && win > 0 && c1.w_head < 0 && win <= H2_MAX_WINDOW - c1.send_window - c1.send_queued {
                        c1.send_window += win;
                        p += 13;
                        if p == end { break; }
                        continue;
                    }
                }
            }
            p = h2_run_state(h, h2_conns.items[h].st, p, end);
            if p < 0 { h2f_prev_h = -1; return; }
            if p == end { break; }
        }
        var x2 .= h2_conns.items[h];
        x2.total_bytes += n;
        if (x2.total_bytes >> 3) > x2.payload_bytes + 1048576 {
            h2_log(h, "http2 flood detected");
            h2f_prev_h = -1;
            h2_finalize(h, H2_NO_ERROR);
            return;
        }
    }
    h2f_prev_h = -1;
    if !h2_conns.items[h].live { return; }
    if h2f_out_len > 0 && h2f_out_h == h {
        h2f_out_flush(h);
        if h2_tcp(h).err { h2_finalize(h, 0); return; }
    }
    if h2_conns.items[h].out >= 0 && h2_send_output_queue(h) < 0 { h2_finalize(h, 0); return; }
    if h2_conns.items[h].bw_unarmed > 0 { h2_arm_body_timers(h); }
    h2_conns.items[h].blocked = false;
    h2_handle_connection(h);
}

// ngx_http_v2_handle_connection: nothing in progress: keepalive, or the lingering close after GOAWAY.
fn h2_handle_connection(h: i64) {
    var x .= h2_conns.items[h];
    if !x.live || x.out >= 0 || x.processing > 0 { return; }
    let idx = x.conn;
    var c .= hn_conns.items[idx];
    if c.err { h2_close(h); return; }
    if x.goaway || hn_exiting {
        if !x.goaway { x.goaway = true; h2_send_goaway(h, H2_NO_ERROR); if h2_send_output_queue(h) != 0 { return; } }
        h2_lingering_close(h);
        return;
    }
    if c.deadline == 0 || x.tkind != T_READ {
        x.tkind = T_READ;
        hn_timer(c, idx, h2_loc(h).ka_timeout);
    }
    if x.incomplete { return; }
    x.mode = M_IDLE;
    st_class(c, 3);
}

// ngx_http_v2_idle_handler
fn h2_idle_handler(h: i64) {
    var x .= h2_conns.items[h];
    let c .= h2_tcp(h);
    let lim = 10 * h2_loc(h).ka_requests;
    let i = x.idle;
    x.idle++;
    if i > lim {
        h2_log(h, "http2 flood detected");
        h2_finalize(h, H2_NO_ERROR);
        return;
    }
    x.mode = M_ACTIVE;
    st_class(h2_tcp(h), 0);
    h2_read_handler(h);
}

fn h2_lingering_close(h: i64) {
    var x .= h2_conns.items[h];
    let idx = x.conn;
    var c .= hn_conns.items[idx];
    let L .= h2_loc(h);
    if L.lingering_close == 0 { h2_close(h); return; }
    if x.lingering_time == 0 { x.lingering_time = ht_sec + L.lingering_time / 1000; }
    if c.tls_on { cn_tls_shutdown(c, 0); c.ssl_quiet = true; }
    if c.ur_id >= 0 { ur_conn_shutdown_wr(c.ur_id); } else { io_shutdown_wr(c.fd); }
    x.mode = M_LINGER;
    x.tkind = T_READ;
    hn_timer(c, idx, L.lingering_timeout);
    if c.ur_id >= 0 && cn_has_pending(c) { c.rready = true; }
    if c.rready { h2_linger_handler(h); }
}

fn h2_linger_handler(h: i64) {
    let x .= h2_conns.items[h];
    let idx = x.conn;
    var c .= hn_conns.items[idx];
    if x.lingering_time <= ht_sec { h2_close(h); return; }
    loop {
        if !c.rready { break; }
        let n = cn_read(c, h2_drain_buf[..]);
        if n == 0 || (n < 0 && -n != E_AGAIN) { h2_close(h); return; }
        if n < 0 { c.rready = false; break; }
        if n < 4096 && !cn_has_pending(c) { c.rready = false; }
    }
    var t = (x.lingering_time - ht_sec) * 1000;
    let L .= h2_loc(h);
    if t > L.lingering_timeout { t = L.lingering_timeout; }
    hn_timer(c, idx, t);
}

// ngx_http_v2_finalize_connection
fn h2_finalize(h: i64, status: i64) {
    if h2f_out_len > 0 && h2f_out_h == h { h2f_out_flush(h); }
    var x .= h2_conns.items[h];
    if !x.live { return; }
    let idx = x.conn;
    x.blocked = true;
    if !hn_conns.items[idx].err && !x.goaway {
        x.goaway = true;
        h2_send_goaway(h, status);
        h2_send_output_queue(h);
    }
    if h2_conns.items[h].processing > 0 {
        // drop what is queued; every stream's request ends
        h2_drop_queue(h);
        var list: i64[>..<] = [];
        h2_conn_streams(h, list);
        for i in list {
            let st = h2_streams.items[i];
            if !st.live || st.h2 != h { continue; }
            h2_streams.items[i].waiting = false;
            h2_streams.items[i].queued = 0;
            h2_stream_event(i);
        }
        if !h2_conns.items[h].live { return; }
        h2_conns.items[h].blocked = false;
        if h2_conns.items[h].processing > 0 { hn_conns.items[idx].err = true; return; }
    }
    if hn_conns.items[idx].err { h2_close(h); return; }
    h2_lingering_close(h);
}

fn h2_drop_queue(h: i64) {
    if h2f_prev_h == h { h2f_prev_h = -1; }
    if h2f_out_h == h { h2f_out_len = 0; h2f_out_h = -1; }
    var f = h2_conns.items[h].out;
    while f >= 0 {
        let nx = h2_frames.items[f].next;
        h2_frame_free(h, f);
        f = nx;
    }
    h2_conns.items[h].out = -1;
    h2_conns.items[h].out_blk_prev = -1;
    h2_conns.items[h].frames = 0;
}

// Closes the TCP connection; requests of streams still open end first.
fn h2_close(h: i64) {
    let idx = h2_conns.items[h].conn;
    h2_conns.items[h].blocked = true;
    var list: i64[>..<] = [];
    h2_conn_streams(h, list);
    for i in list {
        let st = h2_streams.items[i];
        if !st.live || st.h2 != h { continue; }
        hn_conns.items[st.fc].err = true;
        hn_close_request(st.fc, 0);
    }
    hn_close(idx);
}

// The TCP connection record is freed (hn_close): streams still open end, the connection's memory goes.
fn h2_free_conn(idx: i64) {
    let h = hn_conns.items[idx].h2;
    if h < 0 || !h2_conns.items[h].live { return; }
    var list: i64[>..<] = [];
    h2_conn_streams(h, list);
    for i in list {
        let st = h2_streams.items[i];
        if !st.live || st.h2 != h { continue; }
        h2_streams.items[i].live = false;     // (h2_close ends them first)
        hn_conns.items[st.fc].h2s = -1;
        hn_conns.items[st.fc].ssl = 0;
        hn_conns.items[st.fc].tls_on = false;
    }
    h2_drop_queue(h);
    var x .= h2_conns.items[h];
    // nodes of this connection
    for k in x.ix_n {
        var n = h2_ix.items[x.ix_off + k];
        while n >= 0 { let nx = h2_nodes.items[n].ix_next; h2_nodes.free(n); n = nx; }
    }
    h2_ix.free_slice(h2_ix.items[x.ix_off..x.ix_off + x.ix_n]);
    h2_hp_free(x.hp);
    hn_free_run(x.fb_off, x.fb_cap);
    x.live = false;
    h2_conns.free(h);
    hn_conns.items[idx].h2 = -1;
}

// An event on the TCP connection (hn_drive).
fn h2_event(idx: i64) {
    let h = hn_conns.items[idx].h2;
    if h < 0 { return; }
    let x = h2_conns.items[h];
    if x.mode == M_LINGER { h2_linger_handler(h); return; }
    if hn_conns.items[idx].t13 >= 0 && tl_fast_xflush(hn_conns.items[idx].t13) {
        hn_conns.items[idx].err = true;
        h2_finalize(h, 0);
        return;
    }
    if x.out >= 0 {
        // ngx_http_v2_write_handler
        h2_conns.items[h].blocked = true;
        let rc = h2_send_output_queue(h);
        if rc < 0 { h2_finalize(h, 0); return; }
        h2_conns.items[h].blocked = false;
        if rc == 0 { h2_qwait_wake(h); }
    }
    if !h2_conns.items[h].live { return; }
    if hn_conns.items[idx].rready {
        if h2_conns.items[h].mode == M_IDLE { h2_idle_handler(h); } else { h2_read_handler(h); }
        return;
    }
    h2_handle_connection(h);
}

fn h2_timeout(idx: i64) {
    let h = hn_conns.items[idx].h2;
    if h < 0 { hn_close(idx); return; }
    var x .= h2_conns.items[h];
    var c .= hn_conns.items[idx];
    if x.mode == M_LINGER { h2_close(h); return; }
    if x.tkind == T_WRITE { c.err = true; c.timedout = true; h2_finalize(h, 0); return; }
    if x.mode == M_IDLE { h2_finalize(h, H2_NO_ERROR); return; }
    hl_conn_error(c, 7, 110, "client timed out", ACT_H2);
    h2_finalize(h, H2_PROTOCOL_ERROR);
}

// Graceful shutdown (ngx_close_idle_connections): an idle connection says GOAWAY and closes.
fn h2_shutdown(idx: i64) {
    let h = hn_conns.items[idx].h2;
    if h < 0 { return; }
    // c->close with c->idle: the read handler sees it
    if h2_conns.items[h].mode == M_LINGER { return; }
    if h2_conns.items[h].processing == 0 { h2_finalize(h, H2_NO_ERROR); return; }
    if !h2_conns.items[h].goaway {
        h2_conns.items[h].goaway = true;
        h2_send_goaway(h, H2_NO_ERROR);
        if h2_send_output_queue(h) < 0 { h2_finalize(h, 0); }
    }
}

fn h2_qwait_wake(h: i64) {
    if h2_qwait.len == 0 { return; }
    var k: i64 = 0;
    while k < h2_qwait.len {
        let w = h2_qwait[k];
        if !h2_streams.items[w.s].live || h2_streams.items[w.s].gen != w.gen {
            h2_qwait[k] = h2_qwait[h2_qwait.len - 1];
            h2_qwait.pop();
            continue;
        }
        if h2_streams.items[w.s].h2 == h {
            h2_streams.items[w.s].qwaiting = false;
            h2_wakes.push(w);
            h2_qwait[k] = h2_qwait[h2_qwait.len - 1];
            h2_qwait.pop();
            continue;
        }
        k++;
    }
}

// After each event: drive woken streams, then put queued frames on the wire.
fn h2_run_posted() {
    var rounds = 0;
    while (h2_wakes.len > 0 || h2_posted.len > 0) && rounds < 64 {
        rounds++;
        var k: i64 = 0;
        while k < h2_wakes.len {
            let w = h2_wakes[k];
            k++;
            if h2_streams.items[w.s].live && h2_streams.items[w.s].gen == w.gen {
                if h2_streams.items[w.s].pending_run {
                    h2_streams.items[w.s].pending_run = false;
                    if !hn_conns.items[h2_streams.items[w.s].fc].err { h2_run_request(w.s); }
                    else { h2_drive_stream(w.s); }
                } else {
                    h2_drive_stream(w.s);
                }
            }
        }
        h2_wakes.clear();
        while h2_posted.len > 0 {
            let h = h2_posted.pop();
            if !h2_conns.items[h].live { continue; }
            h2_conns.items[h].posted = false;
            if h2_conns.items[h].blocked { continue; }
            if h2_conns.items[h].out >= 0 {
                let rc = h2_send_output_queue(h);
                if rc < 0 { h2_finalize(h, 0); continue; }
                if rc == 0 { h2_qwait_wake(h); }
            }
            if !h2_conns.items[h].live { continue; }
            if h2_conns.items[h].need_hc {
                h2_conns.items[h].need_hc = false;
                if hn_conns.items[h2_conns.items[h].conn].err { h2_finalize(h, 0); continue; }
                if hn_conns.items[h2_conns.items[h].conn].rready { h2_read_handler(h); continue; }
            }
            h2_handle_connection(h);
        }
    }
}

// Stream and connection generations kept beside their pools (alloc_index overwrites a slot, generation included),
// and a default stream record to copy (a block copy instead of a field-by-field literal).
var pf_h2sgen: u32[>..<] = [];
var pf_h2cgen: u32[>..<] = [];
var pf_h2s0 = H2Stream {};
fn pf_slot_gen(g: u32[>..<]&, i: i64) -> u32 {
    while g.len <= i { g.push(0); }
    g[i] = g[i] + 1;
    return g[i];
}

// The stream's request went to an upstream module that has not started reading a body it buffers.
fn h2_body_will_buffer(s: i64) -> bool {
    let fci = h2_streams.items[s].fc;
    let fc .= hn_conns.items[fci];
    if fc.st != CS_UP || fc.up < 0 { return false; }
    let u .= up_pool.items[fc.up];
    if u.cb_started { return false; }
    return um_conf(u).pass_request_body && !((!um_conf(u).request_buffering || u.module == UM_GRPC) && um_unbuffered(cq(fc), u));
}
fn h2_body_early(s: i64) -> bool {
    let fci = h2_streams.items[s].fc;
    let ui = hn_conns.items[fci].up;
    up_pool.items[ui].cb_started = true;
    up_pool.items[ui].nobuf = false;
    let rc = up_body_start(fci, ui);
    if rc == 0 { return false; }
    up_pool.items[ui].body_rc = rc;
    return true;
}
