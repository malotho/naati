// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Phase and content hooks of the standard modules, called by the phase engine (http/hproc.goose):
// hm_preaccess (limit_req, limit_conn), hm_content (a location's content handler: empty_gif).
import std;
import core.sys;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hproc;
import conf.http_conf;
import http.hlimit;
import http.hextra;
import http.hmp4;

// The pre-access phase: RC_DECLINED to go on, RC_AGAIN (r.wake_ms set) to delay, or a status.
fn hm_preaccess(r: Req&) -> i64 {
    rip_handler(r);
    // NGINX runs the handlers of a phase in the reverse of module order: limit_req, then limit_conn
    let rc = lr_handler(r);
    if rc != RC_DECLINED { return rc; }
    return lc_handler(r);
}

// The request is over (its pool cleanups in NGINX): limit_conn gives its connections back.
fn hm_request_done(r: Req&) {
    if r.lc_head >= 0 { lc_release_all(r); }
}

// ngx_http_send_header for a handler that then appends its body to ho_buf: 0 go on with the body, else the
// value the handler returns (RC_OK for a header-only response).
fn hm_send_header(r: Req&, done: bool&) -> i64 {
    done = true;
    let rc = ho_send_header(r);
    if rc == RC_412 {
        oh_clean(r);
        r.filter_finalize = true;
        return hx_special(r, 412);
    }
    if rc != 0 { return rc; }
    if r.header_only { return RC_OK; }
    done = false;
    return 0;
}

// The body of a response whose header is out (chunk framing, when the length is unknown, is applied on sending:
// ho_chunk_body).
fn hm_send_body(r: Req&, body: const u8[:]) {
    ho_buf.append(body);
}

// ngx_http_empty_gif_module: the 43-byte transparent GIF
const EG_GIF: u8[43] = [
    'G', 'I', 'F', '8', '9', 'a', 0x01, 0x00, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04,
    0x01, 0x00, 0x00, 0x01, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x4c, 0x01, 0x00, 0x3b,
];

fn eg_handler(r: Req&) -> i64 {
    if (r.method & (M_GET | M_HEAD)) == 0 { return 405; }
    r.o_lmt = 23349600;
    let drc = hn_discard_body(r);
    if drc != 0 { return drc; }
    r.o_status = 200;
    r.o_clen = 43;
    r.o_ctype = rq_add(r, "image/gif");
    var done = false;
    let rc = hm_send_header(r, done);
    if done { return rc; }
    ho_buf.append(EG_GIF);
    return RC_OK;
}

fn hm_content(r: Req&, handler: i64) -> i64 {
    if handler == HH_EMPTY_GIF { return eg_handler(r); }
    if handler == HH_FLV { return flv_handler(r); }
    if handler == HH_MP4 { return mp4_handler(r); }
    if handler == HH_STUB_STATUS { return st_handler(r); }
    if handler == HH_PROXY || handler == HH_MEMCACHED || handler == HH_FASTCGI || handler == HH_GRPC { return up_handler(r); }
    if handler == HH_UWSGI || handler == HH_SCGI { return up_handler(r); }
    return 500;
}

// Reusable scratch buffers & zero-alloc fast-sync content hook for L.fast_dyn locations (called from H1/H2/H3 fast paths).
var hm_fd_body: u8[>..<] = [];
var hm_fd_ct: u8[..64] = [];

fn hm_fast_dyn(srv: i64, loc: i64, method: i64, uri: const u8[:], args: const u8[:], req_body: const u8[:],
               out_status: i64&, out_ct: u8[..64]&, out_body: u8[>..<]&) -> bool {
    let handler = hc_locs[loc].handler;
    if handler == 0 { return false; }
    return false;
}

// ---------------------------------------------------------------- stub_status
// The counters of ngx_http_stub_status_module live in one shared region (atomic words): accepted, handled,
// requests, active, then reading, writing, waiting (the class a connection is in: Conn.sclass 1..3).
// Each worker counts in its own 64-byte slot (no cache line is shared between workers); readers sum the slots.
// Nothing is counted unless the configuration uses stub_status or a $connections_* variable.
var st_shm: i32 = -1;
var st_on: bool = false;
var st_slot: i64 = -1;
let ST_SLOTS = 511;

fn st_init() {
    st_on = false;
    for &l in hc_locs { if l.handler == HH_STUB_STATUS { st_on = true; } }
    for &o in hc_ops {
        if o.kind == V_USER && hc_uvars[o.a].mod >= UM_CONN_ACTIVE && hc_uvars[o.a].mod <= UM_CONN_WAITING { st_on = true; }
    }
    if st_on && st_shm < 0 { st_shm = shm_create(64 * (ST_SLOTS + 1)); }
}
fn st_add(off: i64, d: i64) {
    if !st_on || st_shm < 0 { return; }
    if st_slot < 0 { st_slot = (shm_add(st_shm, 0, 1) - 1) % ST_SLOTS; }      // this process takes the next slot
    shm_add(st_shm, 64 * (1 + st_slot) + off, d);
}

// Moves connection c to counter class cls (0 none, 1 reading, 2 writing, 3 waiting).
fn st_class(c: Conn&, cls: i64) {
    if !st_on || c.sclass == cls { return; }
    if c.sclass != 0 { st_add(24 + 8 * c.sclass, -1); }
    if cls != 0 { st_add(24 + 8 * cls, 1); }
    c.sclass = cls;
}

fn st_value(off: i64) -> i64 {
    if !st_on || st_shm < 0 { return 0; }
    var sum: i64 = 0;
    for s in ST_SLOTS { sum += shm_load(st_shm, 64 * (1 + s) + off); }
    return sum;
}

// ngx_http_stub_status_handler
fn st_handler(r: Req&) -> i64 {
    if (r.method & (M_GET | M_HEAD)) == 0 { return 405; }
    let drc = hn_discard_body(r);
    if drc != 0 { return drc; }
    var b: u8[>..<] = [];
    format(b, "Active connections: ", st_value(24), " \nserver accepts handled requests\n ", st_value(0), " ", st_value(8), " ",
           st_value(16), " \nReading: ", st_value(32), " Writing: ", st_value(40), " Waiting: ", st_value(48), " \n");
    r.o_status = 200;
    r.o_clen = b.len;
    r.o_ctype = rq_add(r, "text/plain");
    var done = false;
    let rc = hm_send_header(r, done);
    if done { return rc; }
    ho_buf.append(b);
    return RC_OK;
}
