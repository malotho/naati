// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// proxy_http_version 2 (ngx_http_proxy_v2_module.c) on the upstream engine: the proxy module's request as an
// HTTP/2 stream (preface, SETTINGS, WINDOW_UPDATE, HEADERS + CONTINUATION, the body as DATA frames framed by
// up_send), and the response frames decoded in place from the upstream buffer: control frames are answered,
// the header block is collected and decoded (static table only: NGINX advertises a 0-byte dynamic table) into
// header lines for the proxy module's header handlers, DATA payload is moved together as body bytes.
// Keepalive connections keep their stream identifier and windows (KaConn.h2_*).
import std;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hcharset;
import http.hproxy;
import http.h2hpack;
import conf.http_conf;
import conf.http_upstream;
import upstream.ucodec;
import upstream.uengine;
import upstream.ucache;
import upstream.utls;

let P2_FRAME_MAX: i64 = 16384;
let P2_MAX_WINDOW: i64 = 2147483647;

// The connection preface NGINX sends: SETTINGS (header table 0, no push, window 2^31-1), WINDOW_UPDATE.
let P2_START: u8[64] = [
    'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2', '.', '0', 13, 10, 13, 10, 'S', 'M', 13, 10, 13, 10,
    0, 0, 0x12, 4, 0, 0, 0, 0, 0,
    0, 1, 0, 0, 0, 0,
    0, 2, 0, 0, 0, 0,
    0, 4, 0x7f, 0xff, 0xff, 0xff,
    0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0, 0,
];

// Per request state (UpCtx.p2).
struct Px2 {
    on: bool = false, id: i64 = 1,
    fst: i64 = 0, fh: u8[9] = [0; 9],          // frame header bytes got (9: in the payload)
    typ: i64 = 0, flags: i64 = 0, sid: i64 = 0, rest: i64 = 0, padn: i64 = 0, pad_read: bool = false,
    hstate: i64 = 0,                            // HEADERS prefix: 0 start, 1 fragment
    parsing_headers: bool = false, end_stream: bool = false, done: bool = false, rst: bool = false,
    goaway: bool = false, status: bool = false, trailers: bool = false,
    hb_off: i64 = 0, hb_cap: i64 = 0, hb_len: i64 = 0,      // the header block (hn_mem run)
    cf_off: i64 = 0, cf_cap: i64 = 0, cf_len: i64 = 0,      // a control frame's payload
    send_window: i64 = 65535, conn_send: i64 = 65535, init_window: i64 = 65535,
    recv_window: i64 = 2147483647, conn_recv: i64 = 2147483647,
    out_off: i64 = 0, out_cap: i64 = 0, out_len: i64 = 0,   // control frames not written yet
    clen: i64 = -1,                             // body bytes still expected (Content-Length), -1 unknown
    hraw: i64 = 0,                              // bytes of the header block frames (they must fit the buffer)
    more: bool = false,                         // grpc preserve_output: the request body goes on while the response is read
    stale: bool = false,                        // the frame is a previous stream's RST_STREAM on a reused connection
}

var p2_buf: u8[>..<] = [];
var p2_val: u8[>..<] = [];
var p2_n: u8[>..<] = [];
var p2_v: u8[>..<] = [];

fn px2_on(u: UpCtx&) -> bool { return u.p2.on; }

fn px2_free(u: UpCtx&) {
    hn_free_run(u.p2.hb_off, u.p2.hb_cap);
    hn_free_run(u.p2.cf_off, u.p2.cf_cap);
    hn_free_run(u.p2.out_off, u.p2.out_cap);
    u.p2.hb_len = 0; u.p2.cf_len = 0; u.p2.out_len = 0;
}

fn px2_frame_head(out: u8[>..<]&, len: i64, typ: i64, flags: i64, sid: i64) {
    out.push(((len >> 16) & 255) as! u8); out.push(((len >> 8) & 255) as! u8); out.push((len & 255) as! u8);
    out.push(typ as! u8); out.push(flags as! u8);
    out.push(((sid >> 24) & 127) as! u8); out.push(((sid >> 16) & 255) as! u8);
    out.push(((sid >> 8) & 255) as! u8); out.push((sid & 255) as! u8);
}

fn px2_header(out: u8[>..<]&, name: const u8[:], value: const u8[:]) {
    out.push(0);
    h2_string_encode(out, name, true);
    h2_string_encode(out, value, false);
}

// ngx_http_proxy_v2_create_request
fn px2_create_request(r: Req&, u: UpCtx&) -> bool {
    let L .= hc_locs[u.loc];
    let P .= px_conf(u);
    let g = u.module == UM_GRPC;      // ngx_http_grpc_create_request
    if !u.p2.on { u.p2 = Px2 {}; u.p2.on = true; }
    var hb: u8[>..<] = [];
    // :method
    p2_val.clear();
    if u.cc.get { p2_val.append("GET"); }
    else if P.has_method { http_eval_cv(r, P.method, p2_val); }
    else if r.method_get_forced || r.method_name_get { p2_val.append("GET"); }
    else { let b = rq_in(r); p2_val.append(b[r.request_start..r.method_end + 1]); }
    u.head_req = p2_val.len == 4 && up_ieq(p2_val[..4], "HEAD");
    if p2_val[..] == "GET" { hb.push(128 + 2); }
    else if p2_val[..] == "POST" { hb.push(128 + 3); }
    else { hb.push(64 + 2); h2_string_encode(hb, p2_val, false); }
    // :scheme
    hb.push(if u.ssl_on { 128 + 7 } else { 128 + 6 });
    // :path
    p2_val.clear();
    let upart = if g { rq_in(r)[0..0] } else { px_uri_part(r, u) };
    var root = false;
    if g {
        // the request's own URI (grpc_pass has no URI part)
        if r.valid_unparsed_uri && r.unparsed_len > 0 {
            let b = rq_in(r);
            p2_val.append(b[r.unparsed_start..r.unparsed_start + r.unparsed_len]);
            root = p2_val.len == 1 && p2_val[0] == '/';
        } else {
            hx_escape_uri(p2_val, rq_s(r, r.uri));
            if r.args.len > 0 { p2_val.push('?'); p2_val.append(rq_s(r, r.args)); }
        }
    } else if u.px.v_vars && upart.len > 0 {
        p2_val.append(upart);
    } else if upart.len == 0 && r.valid_unparsed_uri && r.unparsed_len > 0 {
        let b = rq_in(r);
        p2_val.append(b[r.unparsed_start..r.unparsed_start + r.unparsed_len]);
        root = p2_val.len == 1 && p2_val[0] == '/';
    } else {
        let uri = rq_s(r, r.uri);
        var loc_len: i64 = 0;
        if r.valid_location && upart.len > 0 {
            let ln = hs(P.pass_loc).len;
            loc_len = if ln < uri.len { ln } else { uri.len };
        }
        if r.valid_location { p2_val.append(upart); }
        if r.quoted_uri || r.internal { hx_escape_uri(p2_val, uri[loc_len..]); }
        else { p2_val.append(uri[loc_len..]); }
        if r.args.len > 0 { p2_val.push('?'); p2_val.append(rq_s(r, r.args)); }
    }
    if p2_val.len == 0 {
        hl_req_error(r, 4, -1, "zero length URI to proxy");
        return false;
    }
    u.px.req_uri = rq_add_copy(r, p2_val);
    if root { hb.push(128 + 4); } else { hb.push(64 + 4); h2_string_encode(hb, p2_val, false); }
    // :authority unless "proxy_set_header Host" is configured (for grpc_pass, grpc_set_header Host sets :authority)
    var host_set = false;
    var host_idx: i64 = -1;
    for i in P.sh_n { if up_ieq(hs(px_hdrs[P.sh_start + i].name), "Host") { host_set = true; host_idx = i; } }
    if !host_set {
        p2_val.clear();
        px_host_header(r, u, p2_val);
        hb.push(64 + 1);
        h2_string_encode(hb, p2_val, false);
    } else if g && host_idx >= 0 {
        p2_val.clear();
        http_eval_cv(r, px_hdrs[P.sh_start + host_idx].value, p2_val);
        if p2_val.len > 0 {
            hb.push(64 + 1);
            h2_string_encode(hb, p2_val, false);
        }
    }
    // the body length and proxy_set_body
    px_tmp.clear();
    var body_len: i64 = -1;
    let chunked_body = u.nobuf && r.chunked && !u.cb_done;
    if P.has_body { http_eval_cv(r, P.body, px_tmp); body_len = px_tmp.len; }
    else if r.content_length_n >= 0 && !chunked_body { body_len = r.content_length_n; }
    // configured headers, then the defaults they do not override (ngx_http_proxy_headers)
    for i in P.sh_n {
        let h = px_hdrs[P.sh_start + i];
        if g && up_ieq(hs(h.name), "Host") { continue; }
        p2_val.clear();
        http_eval_cv(r, h.value, p2_val);
        if p2_val.len == 0 { continue; }
        px2_header(hb, hs(h.name), p2_val);
    }
    if g {
        // Content-Length: $content_length, TE: $grpc_internal_trailers (the others of ngx_http_grpc_headers are empty)
        var cl_set = false;
        var te_set = false;
        for i in P.sh_n {
            let nm = hs(px_hdrs[P.sh_start + i].name);
            if up_ieq(nm, "Content-Length") { cl_set = true; }
            if up_ieq(nm, "TE") { te_set = true; }
        }
        if !cl_set && r.content_length_n >= 0 { p2_val.clear(); format(p2_val, r.content_length_n); px2_header(hb, "content-length", p2_val); }
        if !te_set {
            var trailers = false;
            hv_headers(r) { hn, hval => if up_ieq(hn, "TE") && hp_ifind(hval, "trailers") >= 0 { trailers = true; } };
            if trailers { px2_header(hb, "te", "trailers"); }
        }
    }
    for d in PX_DEFAULT_HDRS {
        if g { break; }
        var over = false;
        for i in P.sh_n { if up_ieq(hs(px_hdrs[P.sh_start + i].name), d) { over = true; break; } }
        if over { continue; }
        if d == "Host" { p2_val.clear(); px_host_header(r, u, p2_val); px2_header(hb, "Host", p2_val); }
        else if d == "Content-Length" && body_len >= 0 { p2_val.clear(); format(p2_val, body_len); px2_header(hb, "Content-Length", p2_val); }
    }
    if u.cc.cacheable && u.cc.status == CS_EXPIRED && um_conf(u).cc.revalidate {
        var rv: u8[>..<] = [];
        uc_reval_headers(r, u, rv);
        hp2_lines(hb, rv);
    }
    if P.u.pass_request_headers {
        hv_headers(r) { hn, hval =>
            if !(if g { gr_hdr_listed(L, hn) } else { px_hdr_listed(L, hn, u.cc.cacheable) }) { px2_header(hb, hn, hval); }
        };
    }
    u.send_body = !P.has_body && P.u.pass_request_body && u.has_body;
    let end_stream = !u.send_body && !(P.has_body && px_tmp.len > 0);
    // the preface (a new connection), then HEADERS and CONTINUATION frames of at most 16384 bytes
    p2_buf.clear();
    if u.p2.id == 1 { p2_buf.append(P2_START[..]); }
    var pos: i64 = 0;
    var first = true;
    loop {
        var len = hb.len - pos;
        var last = true;
        if len > P2_FRAME_MAX { len = P2_FRAME_MAX; last = false; }
        var flags = if last { 4 } else { 0 };
        if first && end_stream { flags |= 1; }
        px2_frame_head(p2_buf, len, if first { 1 } else { 9 }, flags, u.p2.id);
        p2_buf.append(hb[pos..pos + len]);
        pos += len;
        first = false;
        if last { break; }
    }
    if P.has_body && px_tmp.len > 0 {
        // proxy_set_body: one DATA frame sequence with END_STREAM
        var bp: i64 = 0;
        while bp < px_tmp.len {
            var len = px_tmp.len - bp;
            if len > P2_FRAME_MAX { len = P2_FRAME_MAX; }
            px2_frame_head(p2_buf, len, 0, if bp + len == px_tmp.len { 1 } else { 0 }, u.p2.id);
            p2_buf.append(px_tmp[bp..bp + len]);
            bp += len;
            u.p2.send_window -= len;
            u.p2.conn_send -= len;
        }
    }
    u.sch = false;
    u.sh2 = u.send_body;
    u.rq_len = 0;
    hn_grow(u.rq_off, u.rq_cap, p2_buf.len);
    hn_mem.items[u.rq_off..u.rq_off + p2_buf.len].move_from(p2_buf[..]);
    u.rq_len = p2_buf.len;
    u.rq_pos = 0;
    return true;
}

// The next DATA frame header for up_send (into u.sfr): false when the windows are closed.
fn px2_body_frame(u: UpCtx&, total: i64) -> bool {
    var piece = total - u.body_pos;
    if piece > P2_FRAME_MAX { piece = P2_FRAME_MAX; }
    var limit = u.p2.send_window;
    if u.p2.conn_send < limit { limit = u.p2.conn_send; }
    if limit < 0 { limit = 0; }
    if piece > limit { piece = limit; }
    let last = u.cb_done && u.body_pos + piece == total;
    if piece == 0 && !last { return false; }
    var h: u8[>..<] = [];
    px2_frame_head(h, piece, 0, if last { 1 } else { 0 }, u.p2.id);
    u.sfr.clear();
    u.sfr.append(h);
    u.fr_end = u.body_pos + piece;
    u.p2.send_window -= piece;
    u.p2.conn_send -= piece;
    if last { u.s_last = true; }
    return true;
}

// True while an outgoing HEADERS or DATA frame is partially written on the wire (cannot interleave control frames).
fn px2_mid_frame(u: UpCtx&) -> bool {
    if u.rq_pos > 0 && u.rq_pos < u.rq_len { return true; }
    if u.sfr_pos > 0 && u.sfr_pos < u.sfr.len { return true; }
    if u.sh2 && u.sfr_pos == u.sfr.len && u.body_pos < u.fr_end { return true; }
    return false;
}

// Control frames to the upstream: written now only at frame boundaries, else queued for the next boundary.
fn px2_out(u: UpCtx&, t: const u8[:]) {
    if !px2_mid_frame(u) && u.p2.out_len == 0 && u.fd >= 0 {
        let n = up_write(u, t);
        if n == t.len { return; }
        let k = if n > 0 { n } else { 0 };
        hn_grow(u.p2.out_off, u.p2.out_cap, t.len - k);
        hn_mem.items[u.p2.out_off..u.p2.out_off + t.len - k].move_from(t[k..]);
        u.p2.out_len = t.len - k;
        return;
    }
    hn_grow(u.p2.out_off, u.p2.out_cap, u.p2.out_len + t.len);
    hn_mem.items[u.p2.out_off + u.p2.out_len..u.p2.out_off + u.p2.out_len + t.len].move_from(t);
    u.p2.out_len += t.len;
    if !px2_mid_frame(u) { px2_flush(u); }
}

fn px2_flush(u: UpCtx&) {
    if u.p2.out_len == 0 || u.fd < 0 || px2_mid_frame(u) { return; }
    let n = up_write(u, hn_mem.items[u.p2.out_off..u.p2.out_off + u.p2.out_len]);
    if n <= 0 { return; }
    let rest = u.p2.out_len - n;
    if rest > 0 { hn_mem.items[u.p2.out_off..u.p2.out_off + rest].move_from(hn_mem.items[u.p2.out_off + n..u.p2.out_off + u.p2.out_len]); }
    u.p2.out_len = rest;
}

let P2_AGAIN = 0;
let P2_HEAD = 1;       // a response header block is decoded (head phase)
let P2_DATA = 2;       // DATA payload bytes are available (body phase): [p, p + n)
let P2_DONE = 3;
let P2_ERR = 4;

fn p2_u32(b: const u8[:], p: i64) -> i64 {
    return ((b[p] as i64) << 24) | ((b[p + 1] as i64) << 16) | ((b[p + 2] as i64) << 8) | (b[p + 3] as i64);
}

// Collects a control frame's payload; true when it is complete.
fn px2_collect(u: UpCtx&, p: i64&, e: i64) -> bool {
    var k = e - p;
    if k > u.p2.rest { k = u.p2.rest; }
    if k > 0 {
        hn_grow(u.p2.cf_off, u.p2.cf_cap, u.p2.cf_len + k);
        hn_mem.items[u.p2.cf_off + u.p2.cf_len..u.p2.cf_off + u.p2.cf_len + k].move_from(hn_mem.items[u.b_off + p..u.b_off + p + k]);
        u.p2.cf_len += k;
        p += k;
        u.p2.rest -= k;
    }
    return u.p2.rest == 0;
}

// A complete control frame (ngx_http_proxy_v2_process_control_frame and the parse_* it calls): 0 handled, 1 not
// a control frame, -1 error.
fn px2_control(r: Req&, u: UpCtx&, act: const u8[:]) -> i64 {
    let t = u.p2.typ;
    let cf = hn_mem.items[u.p2.cf_off..u.p2.cf_off + u.p2.cf_len];
    if t == 7 {
        if cf.len < 8 { up_log(r, 4, -1, str("upstream sent too short http2 frame"), act); return -1; }
        let last = p2_u32(cf, 0) & 0x7fffffff;
        let err = p2_u32(cf, 4);
        if last < u.p2.id { up_log(r, 4, -1, str("upstream sent goaway with error ", err), act); return -1; }
        u.p2.goaway = true;
        return 0;
    }
    if t == 8 {
        if cf.len != 4 { up_log(r, 4, -1, str("upstream sent http2 window update frame with invalid length: ", cf.len), act); return -1; }
        let w = p2_u32(cf, 0) & 0x7fffffff;
        if u.p2.sid != 0 {
            if w > P2_MAX_WINDOW - u.p2.send_window { up_log(r, 4, -1, "upstream sent too large http2 window update", act); return -1; }
            u.p2.send_window += w;
        } else {
            if w > P2_MAX_WINDOW - u.p2.conn_send { up_log(r, 4, -1, "upstream sent too large http2 window update", act); return -1; }
            u.p2.conn_send += w;
        }
        return 0;
    }
    if t == 4 {
        if u.p2.sid != 0 { up_log(r, 4, -1, "upstream sent http2 settings frame with non-zero stream id", act); return -1; }
        if (u.p2.flags & 1) != 0 {
            if cf.len != 0 { up_log(r, 4, -1, "upstream sent settings ack with non-zero length", act); return -1; }
            return 0;
        }
        if cf.len % 6 != 0 { up_log(r, 4, -1, str("upstream sent settings frame with invalid length: ", cf.len), act); return -1; }
        var k: i64 = 0;
        while k < cf.len {
            let id = ((cf[k] as i64) << 8) | (cf[k + 1] as i64);
            let v = p2_u32(cf, k + 2);
            if id == 4 {
                if v > P2_MAX_WINDOW { up_log(r, 4, -1, str("upstream sent settings frame with too large initial window size: ", v), act); return -1; }
                u.p2.send_window += v - u.p2.init_window;
                u.p2.init_window = v;
            } else if id == 5 {
                if v < 16384 || v > 16777215 { up_log(r, 4, -1, str("upstream sent settings frame with invalid max frame size: ", v), act); return -1; }
            }
            k += 6;
        }
        var ack: u8[>..<] = [];
        px2_frame_head(ack, 0, 4, 1, 0);
        px2_out(u, ack);
        return 0;
    }
    if t == 6 {
        if cf.len != 8 { up_log(r, 4, -1, str("upstream sent ping frame with invalid length: ", cf.len), act); return -1; }
        if (u.p2.flags & 1) != 0 { return 0; }
        var pong: u8[>..<] = [];
        px2_frame_head(pong, 8, 6, 1, 0);
        pong.append(cf);
        px2_out(u, pong);
        return 0;
    }
    if t == 5 { up_log(r, 4, -1, "upstream sent unexpected push promise frame", act); return -1; }
    return 1;
}

fn p2_is_control(t: i64) -> bool { return t == 7 || t == 8 || t == 4 || t == 6 || t == 5 || t == 3; }

// Decodes the collected header block (static table only) into p2_buf as header lines; status / trailer rules.
// 0 ok, -1 error (logged).
fn px2_decode(r: Req&, u: UpCtx&, trailers: bool, act: const u8[:]) -> i64 {
    let b = hn_mem.items[u.p2.hb_off..u.p2.hb_off + u.p2.hb_len];
    var p: i64 = 0;
    p2_buf.clear();
    while p < b.len {
        let ch = b[p] as i64;
        var index: i64 = 0;
        var literal = false;
        var prefix: i64 = 15;
        if ch >= 128 { prefix = 127; }
        else if ch >= 64 { prefix = 63; literal = true; }
        else if ch >= 32 {
            // dynamic table size update: only 0 (the size NGINX advertises)
            var sz = ch & 31;
            p++;
            if sz == 31 { up_log(r, 4, -1, "upstream sent invalid http2 dynamic table size update", act); return -1; }
            if sz > 0 { up_log(r, 4, -1, str("upstream sent invalid http2 dynamic table size update: ", sz), act); return -1; }
            continue;
        } else { literal = true; }
        index = ch & prefix;
        p++;
        if index == prefix {
            // one more octet at most (static indexes stay below 128)
            if p >= b.len { up_log(r, 4, -1, "upstream sent truncated http2 header", act); return -1; }
            let o = b[p] as i64;
            p++;
            if o >= 128 { up_log(r, 4, -1, "upstream sent http2 table index with continuation flag", act); return -1; }
            index += o;
        }
        p2_n.clear();
        p2_v.clear();
        if !literal {
            if index == 0 || index > 61 { up_log(r, 4, -1, str("upstream sent invalid http2 table index: ", index), act); return -1; }
            p2_n.append(H2_STATIC_NAMES[index - 1]);
            p2_v.append(H2_STATIC_VALUES[index - 1]);
        } else {
            if index > 61 { up_log(r, 4, -1, str("upstream sent invalid http2 table index: ", index), act); return -1; }
            if index == 0 {
                if !px2_field(r, b, p, p2_n, true, act) { return -1; }
            } else {
                p2_n.append(H2_STATIC_NAMES[index - 1]);
            }
            if !px2_field(r, b, p, p2_v, false, act) { return -1; }
        }
        // ngx_http_proxy_v2_validate_header_name / value
        for c in p2_n {
            if c >= 'A' && c <= 'Z' || c <= 0x20 || c == 0x7f || (c == ':' && p2_n[0] != ':') {
                up_log(r, 4, -1, str("upstream sent invalid header \"", p2_n, ": ", p2_v, "\""), act); return -1;
            }
        }
        for c in p2_v {
            if c == 0 || c == 10 || c == 13 { up_log(r, 4, -1, str("upstream sent invalid header \"", p2_n, ": ", p2_v, "\""), act); return -1; }
        }
        if p2_n.len > 0 && p2_n[0] == ':' {
            if trailers { up_log(r, 4, -1, str("upstream sent invalid trailer \"", p2_n, ": ", p2_v, "\""), act); return -1; }
            if !(p2_n[..] == ":status") { up_log(r, 4, -1, str("upstream sent invalid header \"", p2_n, ": ", p2_v, "\""), act); return -1; }
            if u.p2.status { up_log(r, 4, -1, "upstream sent duplicate :status header", act); return -1; }
            let st = if p2_v.len == 3 { ngx_atoi(p2_v) } else { -1 };
            if st == -1 { up_log(r, 4, -1, str("upstream sent invalid :status \"", p2_v, "\""), act); return -1; }
            if st < 200 && st != 103 { up_log(r, 4, -1, str("upstream sent unexpected :status \"", p2_v, "\""), act); return -1; }
            u.status_n = st;
            if u.st[u.cur].status == 0 { u.st[u.cur].status = st; }
            u.p2.status = true;
            continue;
        }
        if !trailers && !u.p2.status { up_log(r, 4, -1, "upstream sent no :status header", act); return -1; }
        format(p2_buf, p2_n, ": ", p2_v, "\r\n");
    }
    p2_buf.append("\r\n");
    return 0;
}

// One string literal of a header block (length with at most 3 continuation octets, Huffman or raw).
fn px2_field(r: Req&, b: const u8[:], p: i64&, out: u8[>..<]&, is_name: bool, act: const u8[:]) -> bool {
    if p >= b.len { up_log(r, 4, -1, "upstream sent truncated http2 header", act); return false; }
    let huff = (b[p] & 0x80) != 0;
    var len = (b[p] & 0x7f) as i64;
    p++;
    if len == 0x7f {
        var shift: i64 = 0;
        var k = 0;
        loop {
            if p >= b.len { up_log(r, 4, -1, "upstream sent truncated http2 header", act); return false; }
            let o = b[p] as i64;
            p++;
            len += (o & 0x7f) << shift;
            shift += 7;
            k++;
            if o < 128 { break; }
            if k == 3 { up_log(r, 4, -1, "upstream sent too large http2 field length", act); return false; }
        }
    }
    if len == 0 && is_name { up_log(r, 4, -1, "upstream sent zero http2 header name length", act); return false; }
    if p + len > b.len { up_log(r, 4, -1, "upstream sent truncated http2 header", act); return false; }
    if !huff { out.append(b[p..p + len]); p += len; return true; }
    var tmp: u8[>..<] = [];
    tmp.resize(len * 8 / 5 + 1, 0);
    var st: u8 = 0;
    var dpos: i64 = 0;
    if !h2_huff_decode(st, b[p..p + len], tmp, dpos, true) { up_log(r, 4, -1, "upstream sent invalid encoded header", act); return false; }
    out.append(tmp[..dpos]);
    p += len;
    return true;
}

// A new connection (or a cached one) for the request: frame state from the start.
fn px2_reset(u: UpCtx&) {
    if !u.p2.on { return; }
    px2_free(u);
    u.p2 = Px2 {};
    u.p2.on = true;
    u.p2.id = 1;
}

// A cached connection (ngx_http_proxy_v2_body_output_filter, ctx->id != 1): no preface, the next stream id.
fn px2_patch(u: UpCtx&) {
    if !u.p2.on { return; }
    u.rq_pos = if u.p2.id == 1 { 0 } else { 64 };
    var p = 64;
    let id = u.p2.id;
    while p + 9 <= u.rq_len {
        let at = u.rq_off + p;
        hn_mem.items[at + 5] = ((id >> 24) & 127) as! u8;
        hn_mem.items[at + 6] = ((id >> 16) & 255) as! u8;
        hn_mem.items[at + 7] = ((id >> 8) & 255) as! u8;
        hn_mem.items[at + 8] = (id & 255) as! u8;
        let len = ((hn_mem.items[at] as i64) << 16) | ((hn_mem.items[at + 1] as i64) << 8) | (hn_mem.items[at + 2] as i64);
        p += 9 + len;
    }
}

// One step over the raw frames in the upstream buffer [p, e) (ngx_http_proxy_v2_process_header in the head phase,
// _process_frames in the body phase). P2_DATA gives payload bytes [ds, ds + dl).
fn px2_step(r: Req&, u: UpCtx&, p: i64&, e: i64, head: bool, ds: i64&, dl: i64&, act: const u8[:]) -> i64 {
    loop {
        if u.p2.fst < 9 {
            if p >= e {
                if !head && u.p2.done && u.p2.fst == 0 {
                    if u.p2.clen > 0 { up_log(r, 4, -1, "upstream prematurely closed stream", act); return P2_ERR; }
                    return P2_DONE;
                }
                return P2_AGAIN;
            }
            u.p2.fh[u.p2.fst] = hn_mem.items[u.b_off + p];
            u.p2.fst++;
            p++;
            if u.p2.fst < 9 { continue; }
            let f = u.p2.fh;
            u.p2.rest = ((f[0] as i64) << 16) | ((f[1] as i64) << 8) | (f[2] as i64);
            u.p2.typ = f[3] as i64;
            u.p2.flags = f[4] as i64;
            u.p2.sid = (((f[5] as i64) & 127) << 24) | ((f[6] as i64) << 16) | ((f[7] as i64) << 8) | (f[8] as i64);
            if u.p2.rest > P2_FRAME_MAX { up_log(r, 4, -1, str("upstream sent too large http2 frame: ", u.p2.rest), act); return P2_ERR; }
            let t = u.p2.typ;
            if (head && t == 0) || (t == 9 && !u.p2.parsing_headers) || (t != 9 && u.p2.parsing_headers) {
                up_log(r, 4, -1, str("upstream sent unexpected http2 frame: ", t), act);
                return P2_ERR;
            }
            if !head && t == 0 {
                if u.p2.sid != u.p2.id { up_log(r, 4, -1, str("upstream sent data frame for unknown stream ", u.p2.sid), act); return P2_ERR; }
                if u.p2.rest > u.p2.recv_window {
                    up_log(r, 4, -1, str("upstream violated stream flow control, received ", u.p2.rest, " data frame with window ", u.p2.recv_window), act);
                    return P2_ERR;
                }
                if u.p2.rest > u.p2.conn_recv {
                    up_log(r, 4, -1, str("upstream violated connection flow control, received ", u.p2.rest, " data frame with window ", u.p2.conn_recv), act);
                    return P2_ERR;
                }
                u.p2.recv_window -= u.p2.rest;
                u.p2.conn_recv -= u.p2.rest;
                if u.p2.conn_recv < P2_MAX_WINDOW / 4 || u.p2.recv_window < P2_MAX_WINDOW / 4 {
                    // ngx_http_proxy_v2_send_window_update
                    var w: u8[>..<] = [];
                    px2_frame_head(w, 4, 8, 0, 0);
                    p2_put32(w, P2_MAX_WINDOW - u.p2.conn_recv);
                    px2_frame_head(w, 4, 8, 0, u.p2.id);
                    p2_put32(w, P2_MAX_WINDOW - u.p2.recv_window);
                    u.p2.conn_recv = P2_MAX_WINDOW;
                    u.p2.recv_window = P2_MAX_WINDOW;
                    px2_out(u, w);
                }
            }
            // a reused connection: the RST_STREAM a previous stream got after its response (the upstream had sent
            // its response before our END_STREAM reached it) is dropped
            u.p2.stale = t == 3 && u.cached && u.p2.sid != 0 && u.p2.sid < u.p2.id;
            if u.p2.sid != 0 && u.p2.sid != u.p2.id && !u.p2.stale {
                up_log(r, 4, -1, str("upstream sent frame for unknown stream ", u.p2.sid), act);
                return P2_ERR;
            }
            if !head && u.p2.sid != 0 && u.p2.done && t != 3 && t != 8 {
                up_log(r, 4, -1, str("upstream sent frame for closed stream ", u.p2.sid), act);
                return P2_ERR;
            }
            u.p2.padn = 0;
            u.p2.pad_read = false;
            u.p2.cf_len = 0;
            u.p2.hstate = 0;
            continue;
        }
        let t = u.p2.typ;
        if t == 3 {
            if !px2_collect(u, p, e) { return P2_AGAIN; }
            let cf = hn_mem.items[u.p2.cf_off..u.p2.cf_off + u.p2.cf_len];
            if cf.len != 4 { up_log(r, 4, -1, str("upstream sent rst stream frame with invalid length: ", cf.len), act); return P2_ERR; }
            let err = p2_u32(cf, 0);
            u.p2.fst = 0;
            if u.p2.stale { u.p2.stale = false; continue; }
            if head || err != 0 || !u.p2.done { up_log(r, 4, -1, str("upstream rejected request with error ", err), act); return P2_ERR; }
            if u.p2.rst { up_log(r, 4, -1, str("upstream sent frame for closed stream ", u.p2.sid), act); return P2_ERR; }
            u.p2.rst = true;
            continue;
        }
        if p2_is_control(t) {
            if !px2_collect(u, p, e) { return P2_AGAIN; }
            u.p2.fst = 0;
            if px2_control(r, u, act) < 0 { return P2_ERR; }
            continue;
        }
        if t == 1 || t == 9 {
            let p_in = p;
            if u.p2.hstate == 0 { u.p2.hraw = if t == 1 { 9 } else { u.p2.hraw + 9 }; }
            if t == 1 && u.p2.hstate == 0 {
                u.p2.parsing_headers = true;
                let min = (if (u.p2.flags & 8) != 0 { 1 } else { 0 }) + (if (u.p2.flags & 0x20) != 0 { 5 } else { 0 });
                if u.p2.rest < min { up_log(r, 4, -1, str("upstream sent headers frame with invalid length: ", u.p2.rest), act); return P2_ERR; }
                if (u.p2.flags & 1) != 0 { u.p2.end_stream = true; }
                u.p2.hstate = if (u.p2.flags & 8) != 0 { 1 } else if (u.p2.flags & 0x20) != 0 { 2 } else { 7 };
            } else if u.p2.hstate == 0 {
                u.p2.hstate = 7;
            }
            // pad length, then 5 priority bytes
            while u.p2.hstate < 7 && p < e {
                let ch = hn_mem.items[u.b_off + p] as i64;
                p++;
                u.p2.rest--;
                if u.p2.hstate == 1 {
                    u.p2.padn = ch;
                    u.p2.hstate = if (u.p2.flags & 0x20) != 0 { 2 } else { 7 };
                } else {
                    u.p2.hstate++;
                }
                if u.p2.hstate == 7 && u.p2.padn > u.p2.rest {
                    up_log(r, 4, -1, str("upstream sent http2 frame with too long padding: ", u.p2.padn, " in frame ", u.p2.rest), act);
                    return P2_ERR;
                }
            }
            if u.p2.hstate < 7 { u.p2.hraw += p - p_in; return P2_AGAIN; }
            // the fragment
            var k = e - p;
            if k > u.p2.rest - u.p2.padn { k = u.p2.rest - u.p2.padn; }
            if k > 0 {
                if u.p2.hb_len + k > 1048576 { up_log(r, 4, -1, "upstream sent too big header", act); return P2_ERR; }
                hn_grow(u.p2.hb_off, u.p2.hb_cap, u.p2.hb_len + k);
                hn_mem.items[u.p2.hb_off + u.p2.hb_len..u.p2.hb_off + u.p2.hb_len + k].move_from(hn_mem.items[u.b_off + p..u.b_off + p + k]);
                u.p2.hb_len += k;
                p += k;
                u.p2.rest -= k;
            }
            if u.p2.rest > u.p2.padn { u.p2.hraw += p - p_in; if head && !px2_hfit(r, u, act) { return P2_ERR; } return P2_AGAIN; }
            // the padding
            var s = e - p;
            if s > u.p2.rest { s = u.p2.rest; }
            p += s;
            u.p2.rest -= s;
            u.p2.hraw += p - p_in;
            if head && !px2_hfit(r, u, act) { return P2_ERR; }
            if u.p2.rest > 0 { return P2_AGAIN; }
            u.p2.fst = 0;
            if (u.p2.flags & 4) == 0 { continue; }
            u.p2.parsing_headers = false;
            let trailers = !head;
            let rc = px2_decode(r, u, trailers, act);
            u.p2.hb_len = 0;
            if rc != 0 { return P2_ERR; }
            if head && u.status_n == 103 && u.p2.end_stream { up_log(r, 4, -1, "upstream prematurely closed stream", act); return P2_ERR; }
            if head { return P2_HEAD; }
            if !u.p2.end_stream { up_log(r, 4, -1, "upstream sent trailer without end stream flag", act); return P2_ERR; }
            u.p2.trailers = true;
            u.p2.done = true;
            u.trl_all = rq_add_copy(r, p2_buf);
            if um_conf(u).pass_trailers { px2_keep_trailers(r, u); }
            continue;
        }
        if t == 0 {
            if (u.p2.flags & 8) != 0 && !u.p2.pad_read {
                if u.p2.rest == 0 { up_log(r, 4, -1, "upstream sent too short http2 frame", act); return P2_ERR; }
                if p >= e { return P2_AGAIN; }
                u.p2.padn = hn_mem.items[u.b_off + p] as i64;
                p++;
                u.p2.rest--;
                u.p2.pad_read = true;
                if u.p2.padn > u.p2.rest {
                    up_log(r, 4, -1, str("upstream sent http2 frame with too long padding: ", u.p2.padn, " in frame ", u.p2.rest), act);
                    return P2_ERR;
                }
                continue;
            }
            if u.p2.rest == u.p2.padn {
                var s = e - p;
                if s > u.p2.rest { s = u.p2.rest; }
                p += s;
                u.p2.rest -= s;
                if u.p2.rest > 0 { return P2_AGAIN; }
                u.p2.fst = 0;
                if (u.p2.flags & 1) != 0 { u.p2.done = true; }
                continue;
            }
            if p >= e { return P2_AGAIN; }
            var k = e - p;
            if k > u.p2.rest - u.p2.padn { k = u.p2.rest - u.p2.padn; }
            ds = p;
            dl = k;
            p += k;
            u.p2.rest -= k;
            return P2_DATA;
        }
        // PRIORITY, unknown frames
        var s = e - p;
        if s > u.p2.rest { s = u.p2.rest; }
        p += s;
        u.p2.rest -= s;
        if u.p2.rest > 0 { return P2_AGAIN; }
        u.p2.fst = 0;
    }
    return P2_ERR;
}

fn p2_put32(out: u8[>..<]&, v: i64) {
    out.push(((v >> 24) & 255) as! u8); out.push(((v >> 16) & 255) as! u8);
    out.push(((v >> 8) & 255) as! u8); out.push((v & 255) as! u8);
}

// um_parse_head: UC_OK with the header lines in u.head, UC_AGAIN, or -3.
fn px2_parse_head(r: Req&, u: UpCtx&) -> i64 {
    let act = "reading response header from upstream";
    px2_flush(u);
    if u.p2.status && u.status_n == 103 { u.p2.status = false; }
    var p: i64 = 0;
    let e = u.b_last;
    var ds: i64 = 0;
    var dl: i64 = 0;
    let rc = px2_step(r, u, p, e, true, ds, dl, act);
    let rest = e - p;
    if rest > 0 && p > 0 { hn_mem.items[u.b_off..u.b_off + rest].move_from(hn_mem.items[u.b_off + p..u.b_off + e]); }
    u.b_last = rest;
    if rc == P2_ERR { return -3; }
    if rc != P2_HEAD { return UC_AGAIN; }
    u.head = rq_add_copy(r, p2_buf);
    u.hdr_end = 0;
    u.http09 = false;
    u.status_off = 0;
    u.status_len = 0;
    return UC_OK;
}

fn px2_parse_headers(r: Req&, u: UpCtx&) -> i64 {
    let rc = px_parse_headers(r, u);
    if rc != 0 { return rc; }
    if u.module == UM_GRPC && u.p2.end_stream { u.clen = 0; }   // ngx_http_grpc_process_header: a trailers-only response
    u.chunked = false;
    u.keepalive = false;
    u.conn_close = false;
    return 0;
}

// ngx_http_proxy_v2_filter_init
fn px2_input_init(u: UpCtx&) {
    u.p2.clen = if u.status_n == 204 || u.status_n == 304 || u.head_req { 0 } else { u.clen };
    u.b_raw = 0; u.b_sent = 0; u.b_dend = 0;
    if u.p2.end_stream {
        u.p2.done = true;
        u.length = 0;
        if u.p2.clen > 0 { u.p2.clen = -2; u.length = 1; u.p2.done = false; }   // reported by the filter
        else { u.body_done = true; px2_keepalive_ok(u); }
    } else {
        u.length = 1;
    }
}

fn px2_keepalive_ok(u: UpCtx&) {
    // frames that may follow END_STREAM without ending the connection (ngx_http_grpc_filter): WINDOW_UPDATE, and
    // one RST_STREAM NO_ERROR of the stream
    var p = u.b_raw;
    var rst = false;
    while u.p2.fst == 0 && u.b_last - p >= 9 {
        let b = hn_mem.items[u.b_off + p..u.b_off + u.b_last];
        let len = ((b[0] as i64) << 16) | ((b[1] as i64) << 8) | (b[2] as i64);
        if b.len < 9 + len { break; }
        let typ = b[3] as i64;
        if typ == 8 { p += 9 + len; continue; }
        if typ == 3 && !rst && len == 4 && p2_u32(b, 5) & 0x7fffffff == u.p2.id && p2_u32(b, 9) == 0 { rst = true; p += 13; continue; }
        break;
    }
    u.keepalive = u.request_body_sent && u.p2.out_len == 0 && !u.p2.goaway && u.p2.fst == 0 && u.b_last == p;
}

// um_filter: DATA payload to the data span, the rest of the frames handled.
fn px2_filter(r: Req&, u: UpCtx&) -> bool {
    let act = if up_head_filter && !u.buffering { "reading response header from upstream" } else { "reading upstream" };
    px2_flush(u);
    if u.p2.clen == -2 { up_log(r, 4, -1, "upstream prematurely closed stream", act); return false; }
    var p = u.b_raw;
    let e = u.b_last;
    u.st[u.cur].response_length += e - p;
    var done = false;
    loop {
        var ds: i64 = 0;
        var dl: i64 = 0;
        let rc = px2_step(r, u, p, e, false, ds, dl, act);
        if rc == P2_DATA {
            if u.p2.clen >= 0 {
                if dl > u.p2.clen { up_log(r, 4, -1, "upstream sent response body larger than indicated content length", act); return false; }
                u.p2.clen -= dl;
            }
            if ds != u.b_dend { hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + dl].move_from(hn_mem.items[u.b_off + ds..u.b_off + ds + dl]); }
            if r.cs_tab >= 0 && u.cc.tfd < 0 { cs_inplace(r.cs_tab, hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + dl]); }
            u.b_dend += dl;
            continue;
        }
        if rc == P2_ERR { return false; }
        if rc == P2_DONE { done = true; }
        break;
    }
    let rest = e - p;
    if rest > 0 && p != u.b_dend { hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + rest].move_from(hn_mem.items[u.b_off + p..u.b_off + e]); }
    u.b_raw = u.b_dend;
    u.b_last = u.b_dend + rest;
    if done {
        u.body_done = true;
        u.length = 0;
        px2_keepalive_ok(u);
    }
    return true;
}

// The request body waits for a window: control frames that arrived are processed (WINDOW_UPDATE, SETTINGS).
fn px2_pump(r: Req&, u: UpCtx&) -> bool {
    if u.b_cap == 0 { hn_grow(u.b_off, u.b_cap, um_conf(u).buffer_size); }
    loop {
        if !u.rready || u.b_last >= u.b_cap { break; }
        let n = up_read(u, hn_mem.items[u.b_off + u.b_last..u.b_off + u.b_cap]);
        if n == 0 { u.eof = true; u.rready = false; return true; }
        if n < 0 {
            if -n == E_AGAIN { u.rready = false; break; }
            u.err = true; u.rready = false;
            return true;
        }
        u.b_last += n;
        u.st[u.cur].bytes_received += n;
    }
    // whole control frames are processed where they are (the response head may come first: NGINX parses it
    // while the body is still being sent); the other frames stay in the buffer for the head phase
    var p: i64 = 0;
    while u.p2.fst == 0 && u.b_last - p >= 9 {
        let typ = hn_mem.items[u.b_off + p + 3] as i64;
        let len = ((hn_mem.items[u.b_off + p] as i64) << 16) | ((hn_mem.items[u.b_off + p + 1] as i64) << 8) | (hn_mem.items[u.b_off + p + 2] as i64);
        if u.b_last - p < 9 + len { break; }
        let e = p + 9 + len;
        // the stream is reset (a response that does not wait for the body): the head phase takes over
        if typ == 3 && p2_u32(hn_mem.items[u.b_off + p + 5..u.b_off + p + 9], 0) & 0x7fffffff == u.p2.id { return true; }
        // grpc (preserve_output): the response head may come before the request body is complete
        if typ == 1 && u.module == UM_GRPC && p2_u32(hn_mem.items[u.b_off + p + 5..u.b_off + p + 9], 0) & 0x7fffffff == u.p2.id { u.p2.more = !u.request_body_sent; return true; }
        if typ != 8 && typ != 4 && typ != 6 { p = e; continue; }
        var ds: i64 = 0;
        var dl: i64 = 0;
        var q = p;
        let rc = px2_step(r, u, q, e, true, ds, dl, "sending request to upstream");
        if rc == P2_ERR || q != e { break; }
        let rest = u.b_last - e;
        if rest > 0 { hn_mem.items[u.b_off + p..u.b_off + p + rest].move_from(hn_mem.items[u.b_off + e..u.b_off + u.b_last]); }
        u.b_last = p + rest;
    }
    return false;
}

// The header frames stay in the upstream buffer while NGINX parses them: more than proxy_buffer_size is too big.
fn px2_hfit(r: Req&, u: UpCtx&, act: const u8[:]) -> bool {
    if u.p2.hraw <= um_conf(u).buffer_size { return true; }
    up_log(r, 4, -1, "upstream sent too big header", act);
    return false;
}

// proxy_pass_trailers: the trailer lines in p2_buf, without the hidden ones, for the output filters
// (ngx_http_upstream_process_trailers).
var p2_trl: u8[>..<] = [];
fn px2_keep_trailers(r: Req&, u: UpCtx&) { px_keep_trailers(r, u, p2_buf); }
// The same for trailer lines b (HTTP/2 or a chunked HTTP/1.1 response).
fn px_keep_trailers(r: Req&, u: UpCtx&, b: const u8[:]) {
    p2_trl.clear();
    var k: i64 = 0;
    while k < b.len {
        var e = k;
        while e < b.len && b[e] != '\n' { e++; }
        let line = b[k..e + (if e < b.len { 1 } else { 0 })];
        k = e + 1;
        var colon: i64 = 0;
        while colon < line.len && line[colon] != ':' { colon++; }
        if colon == 0 || colon >= line.len { continue; }
        if px_hidden(u, line[..colon]) { continue; }
        p2_trl.append(line);
    }
    r.up_trl = rq_add_copy(r, p2_trl);
}

// "Name: value\r\n" lines as HTTP/2 header fields.
fn hp2_lines(hb: u8[>..<]&, t: const u8[:]) {
    var s = 0;
    for ch, i in t {
        if ch != 10 { continue; }
        let line = t[s..i - 1];
        s = i + 1;
        let c = position(line, ':');
        if c < 0 { continue; }
        px2_header(hb, line[..c], line[c + 2..]);
    }
}
