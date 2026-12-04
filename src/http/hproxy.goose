// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_proxy_module, request side: the proxy_pass evaluation, the request to the upstream
// (ngx_http_proxy_create_request), the response header handling of ngx_http_upstream.c (headers_in handlers,
// hide/pass, copy handlers, X-Accel-*), proxy_redirect / proxy_cookie_* rewriting, and the $proxy_*,
// $upstream_* and $request_body* variables.
import std;
import core.sys;
import core.hash;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import conf.http_conf;
import conf.http_upstream;
import upstream.ucodec;
import upstream.upeer;
import upstream.uengine;
import upstream.ucache;
import http.huwsgi;

var px_buf: u8[>..<] = [];
var px_val: u8[>..<] = [];
var px_tmp: u8[>..<] = [];
var px_ub: u8[>..<] = [];

// The proxy module's request context (ngx_http_proxy_ctx_t vars): request arena strings.
struct PxCtx { v_host: RStr = RStr {}, v_port: RStr = RStr {}, v_uri: RStr = RStr {}, v_vars: bool = false, req_uri: RStr = RStr {} }

// ---- proxy_pass evaluation (ngx_http_proxy_eval) ----
// ngx_http_proxy_handler: no request buffering unless proxy_set_body, and chunked bodies only over HTTP/1.1
fn px_unbuffered(r: Req&, u: UpCtx&) -> bool {
    let L .= hc_locs[u.loc];
    return !L.px.has_body && (!r.chunked || L.px.http_version == 1001 || L.px.http_version == 2000);
}

// The proxy settings serving u: the location's proxy_* or grpc_* ones.
fn px_conf(u: UpCtx&) -> PxLoc& { return match u.module { UM_GRPC => hc_locs[u.loc].gr, _ => hc_locs[u.loc].px }; }

fn px_eval(r: Req&, u: UpCtx&) -> i64 {
    let grpc = u.module == UM_GRPC;
    u.pass = px_conf(u).u.pass;
    let p = px_passes[u.pass];
    u.px = PxCtx {};
    u.px.v_vars = p.vars;
    u.res_vars = p.vars;
    u.res_ub = p.ub;
    u.res_unix = p.unix;
    u.ssl_on = p.ssl;
    if !p.vars { return 0; }
    px_val.clear();
    http_eval_cv(r, p.cv, px_val);
    var ev: u8[>..] = [];
    ev.append(px_val);
    let s = ev[..];
    var add = 0;
    if grpc {
        // ngx_http_grpc_eval: grpc://, grpcs:// or no prefix
        u.ssl_on = false;
        if s.len > 7 && up_ieq(s[..7], "grpc://") { add = 7; }
        else if s.len > 8 && up_ieq(s[..8], "grpcs://") { add = 8; u.ssl_on = true; }
    }
    else if s.len > 7 && up_ieq(s[..7], "http://") { add = 7; }
    else if s.len > 8 && up_ieq(s[..8], "https://") { add = 8; u.ssl_on = true; }
    else {
        hl_req_error(r, 4, -1, str("invalid URL prefix in \"", s, "\""));
        return 500;
    }
    let rest = s[add..];
    let dport = if u.ssl_on { 443 } else { 80 };
    // ngx_parse_url with uri_part, no_resolve
    var host = rest;
    var uri = rest[0..0];
    var unix = false;
    if rest.len >= 5 && up_ieq(rest[..5], "unix:") {
        unix = true;
        host = rest[5..];
        let c = position(host, ':');
        if c >= 0 { uri = host[c + 1..]; host = host[..c]; }
        if host.len == 0 {
            hl_req_error(r, 4, -1, str("no path in the unix domain socket in upstream \"", rest, "\""));
            return 500;
        }
    } else {
        var last = rest.len;
        let slash = position(rest, '/');
        let q = position(rest, '?');
        if slash >= 0 && (q < 0 || slash < q) { last = slash; } else if q >= 0 { last = q; }
        host = rest[..last];
        uri = rest[last..];
    }
    var port: i64 = 0;
    var no_port = true;
    var hname = host;
    var port_text = host[0..0];
    if !unix {
        let c = position(host, ':');
        if c >= 0 {
            port_text = host[c + 1..];
            let pn = ngx_atoi(port_text);
            if pn < 1 || pn > 65535 {
                hl_req_error(r, 4, -1, str("invalid port in upstream \"", rest, "\""));
                return 500;
            }
            port = pn;
            no_port = false;
            hname = host[..c];
        }
        if hname.len == 0 {
            hl_req_error(r, 4, -1, str("no host in upstream \"", rest, "\""));
            return 500;
        }
    }
    var xh: u8[..256] = [];
    var xp: u8[..16] = [];
    var xhost: u8[..280] = [];
    if hname.len > 255 || port_text.len > 15 || host.len > 279 {
        hl_req_error(r, 4, -1, str("invalid host in upstream \"", rest, "\""));
        return 500;
    }
    xh.append(hname);
    xp.append(port_text);
    xhost.append(host);
    px_ub.clear();
    if uri.len > 0 && uri[0] == '?' { px_ub.push('/'); }
    px_ub.append(uri);
    u.res_unix = unix;
    u.res_host = rq_add(r, xh);
    u.res_no_port = no_port;
    u.res_port = if no_port { dport } else { port };
    if unix {
        u.px.v_host = rq_add(r, "localhost");
        u.px.v_port = RStr {};
    } else if no_port || (port == dport && !grpc) {
        u.px.v_host = u.res_host;
        u.px.v_port = rq_add(r, if u.ssl_on { "443" } else { "80" });
    } else {
        u.px.v_host = rq_add(r, xhost);
        u.px.v_port = rq_add(r, xp);
    }
    u.px.v_uri = rq_add(r, px_ub);
    return 0;
}

fn px_host_header(r: Req&, u: UpCtx&, out: u8[>..<]&) {
    if u.px.v_vars { out.append(rq_s(r, u.px.v_host)); return; }
    out.append(hs(px_passes[u.pass].host_header));
}
fn px_port_text(r: Req&, u: UpCtx&, out: u8[>..<]&) {
    if u.px.v_vars { out.append(rq_s(r, u.px.v_port)); return; }
    out.append(hs(px_passes[u.pass].port_text));
}
fn px_uri_part(r: Req&, u: UpCtx&) -> u8[:] {
    if u.px.v_vars { return rq_s(r, u.px.v_uri); }
    return hs(px_passes[u.pass].uri);
}

// The URI part of $upstream (error log "upstream:" field).
fn px_log_uri(r: Req&, u: UpCtx&) -> u8[:] { return rq_s(r, u.px.req_uri); }

// ---- the request (ngx_http_proxy_create_request) ----
let PX_DEFAULT_HDRS = ["Host", "Connection", "Content-Length", "Transfer-Encoding", "TE", "Keep-Alive", "Expect", "Upgrade"];

// ngx_http_grpc_headers: the request headers grpc sets itself (the empty ones drop the client's)
let GR_DEFAULT_HDRS = ["Content-Length", "TE", "Host", "Connection", "Transfer-Encoding", "Keep-Alive", "Expect", "Upgrade"];
fn gr_hdr_listed(L: HLoc&, name: const u8[:]) -> bool {
    for i in L.gr.sh_n { if up_ieq(hs(px_hdrs[L.gr.sh_start + i].name), name) { return true; } }
    for d in GR_DEFAULT_HDRS { if up_ieq(d, name) { return true; } }
    return false;
}

// The request headers a cacheable request does not pass (ngx_http_proxy_cache_headers).
let PX_CACHE_HDRS = ["If-Modified-Since", "If-Unmodified-Since", "If-None-Match", "If-Match", "Range", "If-Range"];

fn px_hdr_listed(L: HLoc&, name: const u8[:], cacheable: bool) -> bool {
    if cacheable { for d in PX_CACHE_HDRS { if up_ieq(d, name) { return true; } } }
    for i in L.px.sh_n { if up_ieq(hs(px_hdrs[L.px.sh_start + i].name), name) { return true; } }
    for d in PX_DEFAULT_HDRS { if up_ieq(d, name) { return true; } }
    return false;
}

// The defaults of PX_DEFAULT_HDRS that a proxy_set_header list overrides, as a bit mask (computed once per list).
fn px_overrides(sh_start: i64, sh_n: i64) -> i64 {
    if sh_n == 0 { return 0; }
    while px_over.len <= sh_start { px_over.push(-1); }
    if px_over[sh_start] >= 0 { return px_over[sh_start]; }
    var m: i64 = 0;
    for d, k in PX_DEFAULT_HDRS {
        for i in sh_n { if up_ieq(hs(px_hdrs[sh_start + i].name), d) { m |= (1 as i64) << k; break; } }
    }
    px_over[sh_start] = m;
    return m;
}

fn px_create_request(r: Req&, u: UpCtx&) -> bool {
    let L .= hc_locs[u.loc];
    let P .= L.px;
    if P.http_version == 2000 { return px2_create_request(r, u); }
    u.p2.on = false;
    px_buf.clear();
    // method
    if u.cc.get { px_buf.append("GET"); }
    else if P.has_method { http_eval_cv(r, P.method, px_buf); }
    else if r.method_get_forced || r.method_name_get { px_buf.append("GET"); }
    else {
        let b = rq_in(r);
        px_buf.append(b[r.request_start..r.method_end + 1]);
    }
    u.head_req = px_buf.len == 4 && up_ieq(px_buf[..4], "HEAD");
    px_buf.push(' ');
    let uri_at = px_buf.len;
    let upart = px_uri_part(r, u);
    if u.px.v_vars && upart.len > 0 {
        px_buf.append(upart);
    } else if upart.len == 0 && r.valid_unparsed_uri && r.unparsed_len > 0 {
        let b = rq_in(r);
        px_buf.append(b[r.unparsed_start..r.unparsed_start + r.unparsed_len]);
    } else {
        let uri = rq_s(r, r.uri);
        var loc_len: i64 = 0;
        if r.valid_location && upart.len > 0 {
            let ln = hs(P.pass_loc).len;
            loc_len = if ln < uri.len { ln } else { uri.len };
        }
        if r.valid_location { px_buf.append(upart); }
        if r.quoted_uri || r.internal { hx_escape_uri(px_buf, uri[loc_len..]); }
        else { px_buf.append(uri[loc_len..]); }
        if r.args.len > 0 { px_buf.push('?'); px_buf.append(rq_s(r, r.args)); }
    }
    if px_buf.len == uri_at {
        hl_req_error(r, 4, -1, "zero length URI to proxy");
        return false;
    }
    if !no_crlf_nul(px_buf[uri_at..]) {
        hl_req_error(r, 4, -1, "invalid URI to proxy");
        return false;
    }
    u.px.req_uri = rq_add_copy(r, px_buf[uri_at..]);
    px_buf.append(if P.http_version == 1001 { " HTTP/1.1\r\n" } else { " HTTP/1.0\r\n" });
    // the body text of proxy_set_body
    px_tmp.clear();
    var body_len: i64 = -1;
    let chunked_body = u.nobuf && r.chunked && !u.cb_done;
    u.sch = chunked_body;
    if P.has_body {
        http_eval_cv(r, P.body, px_tmp);
        body_len = px_tmp.len;
    } else if r.content_length_n >= 0 && !chunked_body {
        body_len = r.content_length_n;
    }
    // configured headers, then the defaults they do not override
    for i in P.sh_n {
        let h = px_hdrs[P.sh_start + i];
        px_val.clear();
        http_eval_cv(r, h.value, px_val);
        if px_val.len == 0 { continue; }
        let hn = hs(h.name);
        if !no_crlf_nul(hn) || !no_crlf_nul(px_val) {
            hl_req_error(r, 4, -1, "invalid header to proxy");
            return false;
        }
        format(px_buf, hn, ": ", px_val, "\r\n");
    }
    let over = px_overrides(P.sh_start, P.sh_n);
    for d, k in PX_DEFAULT_HDRS {
        if (over & ((1 as i64) << k)) != 0 { continue; }
        if d == "Host" {
            let hs_at = px_buf.len;
            px_buf.append("Host: ");
            px_host_header(r, u, px_buf);
            if !no_crlf_nul(px_buf[hs_at..]) {
                hl_req_error(r, 4, -1, "invalid Host header to proxy");
                return false;
            }
            px_buf.append("\r\n");
        }
        else if d == "Content-Length" { if body_len >= 0 { format(px_buf, "Content-Length: ", body_len, "\r\n"); } }
        else if d == "Transfer-Encoding" { if chunked_body { px_buf.append("Transfer-Encoding: chunked\r\n"); } }
    }
    if u.cc.cacheable && u.cc.status == CS_EXPIRED && um_conf(u).cc.revalidate { uc_reval_headers(r, u, px_buf); }
    if P.u.pass_request_headers {
        hv_headers(r) { hn, hval =>
            if !px_hdr_listed(L, hn, u.cc.cacheable) && no_crlf_nul(hn) && no_crlf_nul(hval) {
                format(px_buf, hn, ": ", hval, "\r\n");
            }
        };
    }
    px_buf.append("\r\n");
    if P.has_body { px_buf.append(px_tmp); }
    u.send_body = !P.has_body && P.u.pass_request_body && u.has_body;
    u.rq_len = 0;
    hn_grow(u.rq_off, u.rq_cap, px_buf.len);
    hn_mem.items[u.rq_off..u.rq_off + px_buf.len].move_from(px_buf[..]);
    u.rq_len = px_buf.len;
    u.rq_pos = 0;
    return true;
}

// ---- response headers ----
// One header line of the upstream head (offsets in the request arena copy); drop: a duplicate the
// headers_in handler ignored (hash 0).
struct PxLine { ns: i64, ne: i64, vs: i64, ve: i64, drop: bool, kind: i64 }
var px_lines: PxLine[>..<] = [];
// The header lines px_parse_head found while looking for the end of the head (offsets from the head start),
// valid for the context generation and arena copy recorded, so px_parse_headers does not parse them again.
struct PfHl { ns: i64, ne: i64, vs: i64, ve: i64 }
var pf_hl: PfHl[>..<] = [];
var pf_hl_gen: u32 = 0;
var pf_hl_off: i64 = -1;
var pf_hl_end: i64 = -1;

let PH_OTHER = 0;
let PH_STATUS = 1;
let PH_CTYPE = 2;
let PH_CLEN = 3;
let PH_DATE = 4;
let PH_LM = 5;
let PH_ETAG = 6;
let PH_SERVER = 7;
let PH_WWW_AUTH = 8;
let PH_LOCATION = 9;
let PH_REFRESH = 10;
let PH_SET_COOKIE = 11;
let PH_CDISP = 12;
let PH_CC = 13;
let PH_EXPIRES = 14;
let PH_AR = 15;
let PH_CR = 16;
let PH_CONNECTION = 17;
let PH_KEEP_ALIVE = 18;
let PH_VARY = 19;
let PH_LINK = 20;
let PH_XA_EXPIRES = 21;
let PH_XA_REDIRECT = 22;
let PH_XA_LIMIT_RATE = 23;
let PH_XA_BUFFERING = 24;
let PH_XA_CHARSET = 25;
let PH_TE = 26;
let PH_CENC = 27;

fn px_kind(n: const u8[:]) -> i64 {
    let l = n.len;
    if l == 6 && up_ieq(n, "status") { return PH_STATUS; }
    if l == 12 && up_ieq(n, "content-type") { return PH_CTYPE; }
    if l == 14 && up_ieq(n, "content-length") { return PH_CLEN; }
    if l == 4 && up_ieq(n, "date") { return PH_DATE; }
    if l == 13 && up_ieq(n, "last-modified") { return PH_LM; }
    if l == 4 && up_ieq(n, "etag") { return PH_ETAG; }
    if l == 6 && up_ieq(n, "server") { return PH_SERVER; }
    if l == 16 && up_ieq(n, "www-authenticate") { return PH_WWW_AUTH; }
    if l == 8 && up_ieq(n, "location") { return PH_LOCATION; }
    if l == 7 && up_ieq(n, "refresh") { return PH_REFRESH; }
    if l == 10 && up_ieq(n, "set-cookie") { return PH_SET_COOKIE; }
    if l == 19 && up_ieq(n, "content-disposition") { return PH_CDISP; }
    if l == 13 && up_ieq(n, "cache-control") { return PH_CC; }
    if l == 7 && up_ieq(n, "expires") { return PH_EXPIRES; }
    if l == 13 && up_ieq(n, "accept-ranges") { return PH_AR; }
    if l == 13 && up_ieq(n, "content-range") { return PH_CR; }
    if l == 10 && up_ieq(n, "connection") { return PH_CONNECTION; }
    if l == 10 && up_ieq(n, "keep-alive") { return PH_KEEP_ALIVE; }
    if l == 4 && up_ieq(n, "vary") { return PH_VARY; }
    if l == 4 && up_ieq(n, "link") { return PH_LINK; }
    if l == 15 && up_ieq(n, "x-accel-expires") { return PH_XA_EXPIRES; }
    if l == 16 && up_ieq(n, "x-accel-redirect") { return PH_XA_REDIRECT; }
    if l == 18 && up_ieq(n, "x-accel-limit-rate") { return PH_XA_LIMIT_RATE; }
    if l == 17 && up_ieq(n, "x-accel-buffering") { return PH_XA_BUFFERING; }
    if l == 15 && up_ieq(n, "x-accel-charset") { return PH_XA_CHARSET; }
    if l == 17 && up_ieq(n, "transfer-encoding") { return PH_TE; }
    if l == 16 && up_ieq(n, "content-encoding") { return PH_CENC; }
    return PH_OTHER;
}

fn px_line_name(r: Req&, u: UpCtx&, l: PxLine) -> u8[:] { return rq_s(r, u.head)[l.ns..l.ne]; }
fn px_line_val(r: Req&, u: UpCtx&, l: PxLine) -> u8[:] { return rq_s(r, u.head)[l.vs..l.ve]; }

// Parses the whole head from the buffer start: UC_OK (u.hdr_end set, head copied to the request arena),
// UC_AGAIN, or -3 (invalid header: next upstream).
fn px_parse_head(r: Req&, u: UpCtx&) -> i64 {
    if u.p2.on { return px2_parse_head(r, u); }
    let b = hn_mem.items[u.b_off..u.b_off + u.b_last];
    var s = UStatus {};
    var pos: i64 = 0;
    let rc = uc_status_line(b, s, pos);
    if rc == UC_AGAIN { return UC_AGAIN; }
    if rc == UC_ERROR {
        // "upstream sent no valid HTTP/1.0 header": an HTTP/0.9 response, the whole buffer is the body
        up_log(r, 4, -1, "upstream sent no valid HTTP/1.0 header", "reading response header from upstream");
        u.http09 = true;
        u.status_n = 200;
        u.conn_close = true;
        u.hdr_end = 0;
        u.head = RStr {};
        if u.cur >= 0 { u.st[u.cur].status = 200; }
        return UC_OK;
    }
    pf_hl.clear();
    pf_hl_gen = 0;
    var t .= up_tmp;
    t.pos = pos;
    t.state = 0;
    t.invalid_header = false;
    loop {
        let hr = hp_header_line(t, b, true);
        if hr == P_OK { pf_hl.push(PfHl { ns: t.hname_start, ne: t.hname_end, vs: t.hval_start, ve: t.hval_end }); continue; }
        if hr == P_DONE { break; }
        if hr == P_AGAIN { return UC_AGAIN; }
        var bad: u8[>..] = [];
        format_int(bad, b[t.hval_end], 16, 2, '0');
        up_log(r, 4, -1, str("upstream sent invalid header: \"", b[t.hname_start..t.hval_end], "\\x", bad, "...\""),
               "reading response header from upstream");
        return -3;
    }
    if s.code == 103 && s.version < 1001 {
        up_log(r, 4, -1, "upstream sent HTTP/1.0 response with early hints", "reading response header from upstream");
        return -3;
    }
    u.hdr_end = t.pos;
    u.status_n = s.code;
    if u.cur >= 0 && u.st[u.cur].status == 0 { u.st[u.cur].status = s.code; }
    u.conn_close = s.version < 1001;
    u.http09 = false;
    // the head directly from u.b_off into the request arena (disjoint hn_mem runs: single copy)
    var cc .= rc_of(r);
    let at = cc.ab_len;
    hn_grow(cc.ab_off, cc.ab_cap, at + u.hdr_end);
    hn_mem.items[cc.ab_off + at..cc.ab_off + at + u.hdr_end].move_from(hn_mem.items[u.b_off..u.b_off + u.hdr_end]);
    cc.ab_len = at + u.hdr_end;
    u.head = RStr { off: at, len: u.hdr_end };
    pf_hl_gen = u.ugen; pf_hl_off = u.head.off; pf_hl_end = u.hdr_end;
    u.status_off = s.start;
    u.status_len = s.end - s.start;
    return UC_OK;
}

// The headers_in handlers while parsing (ngx_http_proxy_process_header): 0, -3 invalid header.
fn px_parse_headers(r: Req&, u: UpCtx&) -> i64 {
    px_lines.clear();
    u.clen = -1;
    u.chunked = false;
    u.upgrade = false;
    u.keepalive = false;
    u.xa_redirect = -1;
    u.buffering = true;
    if u.http09 { return 0; }
    let h = rq_s(r, u.head);
    var t .= up_tmp;
    var s = UStatus {};
    var pos: i64 = 0;
    // the lines px_parse_head (or pre-parsed uc_fdc cache) recorded for this very head, or a parse of the arena copy
    let fast = (u.module == UM_PROXY || u.cc.cached) && pf_hl_gen == u.ugen && pf_hl_off == u.head.off && pf_hl_end == u.hdr_end;
    if !fast && ((u.module != UM_FASTCGI && !u.p2.on) || u.cc.cached) { uc_status_line(h, s, pos); }   // a FastCGI head is header lines only (a cached one has a status line)
    t.pos = pos;
    t.state = 0;
    var seen: i64 = 0;   // bit per single-valued kind already seen
    var te_seen = false;
    var li = 0;
    var cl_line = -1;
    loop {
        var ns: i64 = 0; var ne: i64 = 0; var vs: i64 = 0; var ve: i64 = 0;
        if fast {
            if li >= pf_hl.len { break; }
            let x = pf_hl[li];
            li++;
            ns = x.ns; ne = x.ne; vs = x.vs; ve = x.ve;
        } else {
            let rc = hp_header_line(t, h, true);
            if rc != P_OK { break; }
            ns = t.hname_start; ne = t.hname_end; vs = t.hval_start; ve = t.hval_end;
        }
        let name = h[ns..ne];
        let val = h[vs..ve];
        let k = px_kind(name);
        var l = PxLine { ns: ns, ne: ne, vs: vs, ve: ve, drop: false, kind: k };
        if k == PH_STATUS || k == PH_CTYPE || k == PH_DATE || k == PH_ETAG || k == PH_SERVER || k == PH_LOCATION
            || k == PH_REFRESH || k == PH_XA_REDIRECT || k == PH_LM || k == PH_XA_LIMIT_RATE || k == PH_EXPIRES
            || k == PH_XA_EXPIRES {
            let bit = (1 as i64) << k;
            if (seen & bit) != 0 {
                var prev = PxLine { ns: 0, ne: 0, vs: 0, ve: 0, drop: false, kind: 0 };
                for &o in px_lines { if o.kind == k && !o.drop { prev = o; break; } }
                up_log(r, 5, -1, str("upstream sent duplicate header line: \"", name, ": ", val, "\", previous value: \"",
                                     h[prev.ns..prev.ne], ": ", h[prev.vs..prev.ve], "\", ignored"),
                       "reading response header from upstream");
                l.drop = true;
            }
            seen |= bit;
            if k == PH_XA_REDIRECT && !l.drop { u.xa_redirect = px_lines.len; }
        } else if k == PH_CLEN {
            if cl_line >= 0 {
                let prev = px_lines[cl_line];
                up_log(r, 4, -1, str("upstream sent duplicate header line: \"", name, ": ", val, "\", previous value: \"",
                                     h[prev.ns..prev.ne], ": ", h[prev.vs..prev.ve], "\""),
                       "reading response header from upstream");
                return -3;
            }
            if te_seen {
                up_log(r, 4, -1, "upstream sent \"Content-Length\" and \"Transfer-Encoding\" headers at the same time",
                       "reading response header from upstream");
                return -3;
            }
            cl_line = px_lines.len;
            u.clen = hx_atoof(val);
            if u.clen == -1 {
                up_log(r, 4, -1, str("upstream sent invalid \"Content-Length\" header: \"", name, ": ", val, "\""),
                       "reading response header from upstream");
                return -3;
            }
        } else if k == PH_TE {
            if te_seen {
                up_log(r, 4, -1, str("upstream sent duplicate header line: \"", name, ": ", val, "\""),
                       "reading response header from upstream");
                return -3;
            }
            if cl_line >= 0 {
                up_log(r, 4, -1, "upstream sent \"Content-Length\" and \"Transfer-Encoding\" headers at the same time",
                       "reading response header from upstream");
                return -3;
            }
            te_seen = true;
            if val.len == 7 && up_ieq(val, "chunked") { u.chunked = true; }
            else {
                up_log(r, 4, -1, str("upstream sent unknown \"Transfer-Encoding\": \"", val, "\""),
                       "reading response header from upstream");
                return -3;
            }
        } else if k == PH_CONNECTION {
            if hp_ifind(val, "close") >= 0 { u.conn_close = true; }
        }
        if u.cc.made && !l.drop && (k == PH_CC || k == PH_EXPIRES || k == PH_XA_EXPIRES || k == PH_SET_COOKIE || k == PH_VARY) {
            uc_header(r, u, k, val);
        }
        px_lines.push(l);
    }
    if u.chunked { u.clen = -1; }
    if u.status_n == 204 || u.status_n == 304 || u.head_req || (!u.chunked && u.clen == 0) {
        u.keepalive = !u.conn_close;
    }
    if u.status_n == 101 {
        u.keepalive = false;
        if r.h_upgrade.off >= 0 { u.upgrade = true; }
    }
    u.nlines = px_lines.len;
    return 0;
}

let PX_HIDE_DEFAULT = ["Date", "Server", "X-Pad", "X-Accel-Expires", "X-Accel-Redirect", "X-Accel-Limit-Rate",
                       "X-Accel-Buffering", "X-Accel-Charset"];
let GR_HIDE_DEFAULT = ["Date", "Server", "X-Accel-Expires", "X-Accel-Redirect", "X-Accel-Limit-Rate", "X-Accel-Buffering",
                       "X-Accel-Charset"];

fn px_hidden(u: UpCtx&, name: const u8[:]) -> bool {
    let C .= um_conf(u);
    var hide = false;
    if u.module == UM_FASTCGI { for x in FC_HIDE_DEFAULT { if up_ieq(x, name) { hide = true; break; } } }
    else if u.module == UM_GRPC { for x in GR_HIDE_DEFAULT { if up_ieq(x, name) { hide = true; break; } } }
    else { for x in PX_HIDE_DEFAULT { if up_ieq(x, name) { hide = true; break; } } }
    if um_cgi(u) { hide = cg_hide_default(u, name); }
    if !hide {
        for i in C.hide_n { if up_ieq(hs(up_names[C.hide_start + i]), name) { hide = true; break; } }
    }
    if !hide { return false; }
    for i in C.phdr_n { if up_ieq(hs(up_names[C.phdr_start + i]), name) { return false; } }
    return true;
}

// px_hidden for a proxy line whose kind px_kind has found: the default hidden names are kinds of their own.
fn px_hidden_k(u: UpCtx&, name: const u8[:], k: i64) -> bool {
    if u.module != UM_PROXY || um_cgi(u) { return px_hidden(u, name); }
    var hide = k == PH_DATE || k == PH_SERVER || k == PH_XA_EXPIRES || k == PH_XA_REDIRECT || k == PH_XA_LIMIT_RATE
        || k == PH_XA_BUFFERING || k == PH_XA_CHARSET || (k == PH_OTHER && name.len == 5 && up_ieq(name, "X-Pad"));
    let C .= um_conf(u);
    if !hide {
        for i in C.hide_n { if up_ieq(hs(up_names[C.hide_start + i]), name) { hide = true; break; } }
    }
    if !hide { return false; }
    for i in C.phdr_n { if up_ieq(hs(up_names[C.phdr_start + i]), name) { return false; } }
    return true;
}

// Copies a header line to the response headers; returns the index in r.oh (or -1).
fn px_copy(r: Req&, u: UpCtx&, l: PxLine) -> i64 {
    return oh_add(r, OHdr { key: RStr { off: u.head.off + l.ns, len: l.ne - l.ns }, val: RStr { off: u.head.off + l.vs, len: l.ve - l.vs }, on: true });
}

// ngx_http_upstream_process_headers: 0 (send the response), 1 (X-Accel-Redirect: the request goes on), -1 error.
fn px_process_headers(r: Req&, u: UpCtx&) -> i64 {
    let L .= hc_locs[u.loc];
    let ign = um_conf(u).ignore_headers;
    if u.cc.no_cache || u.cc.expired { u.cc.cacheable = false; }
    // header handlers with effects outside the copy (ngx_http_upstream_process_limit_rate, _buffering)
    for &l in px_lines {
        if l.drop { continue; }
        if l.kind == PH_XA_CHARSET && (ign & IGN_XA_CHARSET) == 0 { r.o_xcharset = RStr { off: u.head.off + l.vs, len: l.ve - l.vs }; }
        if l.kind == PH_XA_LIMIT_RATE && (ign & IGN_XA_LIMIT_RATE) == 0 {
            let n = ngx_atoi(px_line_val(r, u, l));
            if n != -1 { r.limit_rate_val = n; r.limit_rate_set = true; }
        }
        if l.kind == PH_XA_BUFFERING && (ign & IGN_XA_BUFFERING) == 0 && um_conf(u).change_buffering {
            let v = px_line_val(r, u, l);
            if v.len == 2 && up_ieq(v, "no") { u.buffering = false; }
            else if v.len == 3 && up_ieq(v, "yes") { u.buffering = true; }
        }
    }
    if u.xa_redirect >= 0 && (ign & IGN_XA_REDIRECT) == 0 {
        return px_accel_redirect(r, u);
    }
    for &l in px_lines {
        if l.drop { continue; }
        let name = px_line_name(r, u, l);
        if px_hidden_k(u, name, l.kind) { continue; }
        px_copy_line(r, u, l, L);
    }
    // ngx_http_proxy_process_header adds empty "Server" and "Date" lines when the upstream sent none: passed
    // (proxy_pass_header), they keep the header filter from adding its own
    if u.module == UM_PROXY && !u.http09 {
        if r.o_server < 0 && !px_hidden(u, "Server") { r.o_server = oh_push(r, "Server", ""); ohs(r)[r.o_server].on = false; }
        if r.o_date < 0 && !px_hidden(u, "Date") { r.o_date = oh_push(r, "Date", ""); ohs(r)[r.o_date].on = false; }
    }
    r.o_status = u.status_n;
    r.o_status_line = RStr { off: u.head.off + u.status_off, len: u.status_len };
    if u.http09 { r.o_status_line = RStr {}; r.http_version = 9; }
    r.o_clen = u.clen;
    r.disable_nm = !u.cc.cacheable;
    if um_conf(u).force_ranges { r.allow_ranges = true; r.single_range = !u.cc.cached; }
    return 0;
}

fn px_copy_line(r: Req&, u: UpCtx&, l: PxLine, L: HLoc&) {
    let k = l.kind;
    match k {
        PH_CTYPE => {
            r.o_ctype = RStr { off: u.head.off + l.vs, len: l.ve - l.vs };
        },
        PH_CLEN, PH_CONNECTION, PH_KEEP_ALIVE, PH_TE => { },
        PH_DATE => { r.o_date = px_copy(r, u, l); },
        PH_SERVER => { r.o_server = px_copy(r, u, l); },
        PH_LM => {
            let i = px_copy(r, u, l);
            r.o_lm = i;
            r.o_lmt = ht_parse_http_time(px_line_val(r, u, l));
        },
        PH_ETAG => { r.o_etag = px_copy(r, u, l); },
        PH_CC => { let i = px_copy(r, u, l); if r.o_cc < 0 { r.o_cc = i; } },
        PH_EXPIRES => { r.o_exp = px_copy(r, u, l); },
        PH_LINK => { let i = px_copy(r, u, l); if r.o_link < 0 { r.o_link = i; } },
        PH_CR => { r.o_cr = px_copy(r, u, l); },
        PH_AR => {
            if !um_conf(u).force_ranges {
                // ngx_http_upstream_copy_allow_ranges: a cached or cacheable response does its own ranges
                if u.cc.cached { r.allow_ranges = true; }
                else if u.cc.cacheable { r.allow_ranges = true; r.single_range = true; }
                else { r.o_ar = px_copy(r, u, l); }
            }
        },
        PH_LOCATION => {
            let i = px_copy(r, u, l);
            if i < 0 { return; }
            if u.module != UM_PROXY {
                // ngx_http_upstream_rewrite_location without rewrite_redirect
                let v = oh_val(r, i);
                if v.len > 0 && v[0] != '/' { r.o_loc = i; }
                return;
            }
            let rc = px_rewrite_redirect(r, u, i, 0);
            if rc == 0 { r.o_loc = i; }
            else if rc < 0 { let v = oh_val(r, i); if v.len > 0 && v[0] != '/' { r.o_loc = i; } }
        },
        PH_REFRESH => {
            let i = px_copy(r, u, l);
            if i < 0 { return; }
            let v = oh_val(r, i);
            let p = hp_ifind(v, "url=");
            if p >= 0 && u.module == UM_PROXY && L.px.redirect && L.px.rd_n > 0 { px_rewrite_redirect(r, u, i, p + 4); }
        },
        PH_SET_COOKIE => {
            let i = px_copy(r, u, l);
            if i < 0 { return; }
            if u.module == UM_PROXY { px_rewrite_cookie(r, u, i); }
        },
        _ => { px_copy(r, u, l); },
    }
}

// Headers kept across X-Accel-Redirect (hh->redirect) and the redirect itself.
fn px_accel_redirect(r: Req&, u: UpCtx&) -> i64 {
    let L .= hc_locs[u.loc];
    for &l in px_lines {
        if l.drop { continue; }
        let k = l.kind;
        if k == PH_CTYPE || k == PH_SET_COOKIE || k == PH_CDISP || k == PH_CC || k == PH_EXPIRES || k == PH_AR {
            px_copy_line(r, u, l, L);
        }
    }
    let uri = px_line_val(r, u, px_lines[u.xa_redirect]);
    u.xa_uri = rq_add_copy(r, uri);
    return 1;
}

fn px_copy_www_authenticate(r: Req&, u: UpCtx&) {
    for &l in px_lines {
        if l.drop || l.kind != PH_WWW_AUTH { continue; }
        px_copy(r, u, l);
    }
}

// ---- proxy_redirect (ngx_http_proxy_rewrite_redirect): 0 rewritten, -1 declined ----
fn px_rewrite_redirect(r: Req&, u: UpCtx&, hi: i64, prefix: i64) -> i64 {
    let L .= hc_locs[u.loc];
    if !L.px.redirect || L.px.rd_n == 0 { return -1; }
    for i in L.px.rd_n {
        let rc = px_rewrite_one(r, hi, prefix, px_rewrites[L.px.rd_start + i]);
        if rc != -1 { return rc; }
    }
    return -1;
}

// One rule over ohs(r)[hi].val[prefix..]: 0 rewritten, -1 declined.
fn px_rewrite_one(r: Req&, hi: i64, prefix: i64, pr: PxRewrite) -> i64 {
    let v = oh_val(r, hi);
    let len = v.len - prefix;
    var cut: i64 = 0;
    var at = prefix;
    if pr.re != 0 {
        var ov: i32[20] = [0; 20];
        let sub = RStr { off: ohs(r)[hi].val.off + prefix, len: len };
        let m = re_match(pr.re, rq_s(r, sub), ov);
        if m < 0 { return -1; }
        hx_set_caps(r, pr.re, m, ov, sub);
        cut = len;
    } else {
        px_val.clear();
        http_eval_cv(r, pr.pattern, px_val);
        if pr.domain {
            var l2 = len;
            if l2 > 0 && v[at] == '.' { at++; l2--; }
            if px_val.len != l2 || !up_ieq(px_val, v[at..at + l2]) { return -1; }
            cut = l2;
        } else {
            if px_val.len > len || !(v[at..at + px_val.len] == px_val[..]) { return -1; }
            cut = px_val.len;
        }
    }
    px_tmp.clear();
    http_eval_cv(r, pr.repl, px_tmp);
    let v2 = oh_val(r, hi);
    px_val.clear();
    px_val.append(v2[..at]);
    px_val.append(px_tmp);
    px_val.append(v2[at + cut..]);
    ohs(r)[hi].val = rq_add_copy(r, px_val);
    return 0;
}

// ---- proxy_cookie_domain / proxy_cookie_path / proxy_cookie_flags ----
struct PxAttr { ks: i64, kl: i64, vs: i64, vl: i64, has_val: bool, drop: bool, lit: i64 }
var px_attrs: PxAttr[>..<] = [];
var px_cookie: u8[>..<] = [];

fn px_rewrite_cookie(r: Req&, u: UpCtx&, hi: i64) {
    let L .= hc_locs[u.loc];
    let P .= L.px;
    let has_dom = !P.cd_off && P.cd_n > 0;
    let has_path = !P.cp_off && P.cp_n > 0;
    let has_flags = !P.cf_off && P.cf_n > 0;
    if !has_dom && !has_path && !has_flags { return; }
    // ngx_http_proxy_parse_cookie over a private copy: rewritten values are appended after it
    px_cookie.clear();
    px_cookie.append(oh_val(r, hi));
    px_attrs.clear();
    var start = 0;
    let end = px_cookie.len;
    loop {
        var last = start;
        while last < end && px_cookie[last] != ';' { last++; }
        while start < last && px_cookie[start] == ' ' { start++; }
        var p = start;
        while p < last && px_cookie[p] != '=' { p++; }
        var nl = p - start;
        while nl > 0 && px_cookie[start + nl - 1] == ' ' { nl--; }
        var a = PxAttr { ks: start, kl: nl, vs: 0, vl: 0, has_val: false, drop: false, lit: 0 };
        if p < last {
            p++;
            while p < last && px_cookie[p] == ' ' { p++; }
            var vl = last - p;
            while vl > 0 && px_cookie[p + vl - 1] == ' ' { vl--; }
            a.vs = p; a.vl = vl; a.has_val = true;
        }
        px_attrs.push(a);
        if last >= end { break; }
        start = last + 1;
    }
    if !px_attrs[0].has_val { return; }
    var rv = -1;
    for ai in 1..px_attrs.len {
        let a = px_attrs[ai];
        if !a.has_val { continue; }
        let key = px_cookie[a.ks..a.ks + a.kl];
        if has_dom && a.kl == 6 && up_ieq(key, "domain") {
            if px_cookie_value(r, ai, P.cd_start, P.cd_n) == 0 { rv = 0; }
        }
        if has_path && a.kl == 4 && up_ieq(key, "path") {
            if px_cookie_value(r, ai, P.cp_start, P.cp_n) == 0 { rv = 0; }
        }
    }
    if has_flags {
        if px_cookie_flags(r, P) == 0 { rv = 0; }
    }
    if rv != 0 { return; }
    px_val.clear();
    var first = true;
    for &a, i in px_attrs {
        if a.drop { continue; }
        if i > 0 { px_val.append("; "); }
        if a.lit == 0 { px_val.append(px_cookie[a.ks..a.ks + a.kl]); }
        else { px_val.append(PX_LIT[a.lit]); }
        if a.has_val {
            px_val.push('=');
            if a.lit >= 4 { px_val.append(PX_LIT[a.lit + 3]); }
            else { px_val.append(px_cookie[a.vs..a.vs + a.vl]); }
        }
        first = false;
    }
    ohs(r)[hi].val = rq_add_copy(r, px_val);
}

// literal attribute names/values added by proxy_cookie_flags: 1 Secure, 2 HttpOnly, 3 SameSite(name only),
// 4..6 SameSite with value Strict/Lax/None at 7..9
let PX_LIT = ["", "Secure", "HttpOnly", "SameSite", "SameSite", "SameSite", "SameSite", "Strict", "Lax", "None"];

// Rewrites attribute ai's value with the first matching rule: 0 rewritten, -1 declined.
fn px_cookie_value(r: Req&, ai: i64, start: i64, n: i64) -> i64 {
    for k in n {
        let pr = px_rewrites[start + k];
        let a = px_attrs[ai];
        let v = px_cookie[a.vs..a.vs + a.vl];
        var at = 0;
        var cut: i64 = 0;
        if pr.re != 0 {
            var ov: i32[20] = [0; 20];
            let sub = rq_add_copy(r, v);
            let m = re_match(pr.re, rq_s(r, sub), ov);
            if m < 0 { continue; }
            hx_set_caps(r, pr.re, m, ov, sub);
            cut = v.len;
        } else {
            px_val.clear();
            http_eval_cv(r, pr.pattern, px_val);
            if pr.domain {
                var l2 = v.len;
                if l2 > 0 && v[0] == '.' { at = 1; l2--; }
                if px_val.len != l2 || !up_ieq(px_val, v[at..at + l2]) { continue; }
                cut = l2;
            } else {
                if px_val.len > v.len || !(v[..px_val.len] == px_val[..]) { continue; }
                cut = px_val.len;
            }
        }
        px_tmp.clear();
        http_eval_cv(r, pr.repl, px_tmp);
        // the new value goes at the end of px_cookie
        let a2 = px_attrs[ai];
        let ns = px_cookie.len;
        px_val.clear();
        px_val.append(px_cookie[a2.vs..a2.vs + at]);
        px_val.append(px_tmp);
        px_val.append(px_cookie[a2.vs + at + cut..a2.vs + a2.vl]);
        px_cookie.append(px_val);
        px_attrs[ai].vs = ns;
        px_attrs[ai].vl = px_val.len;
        return 0;
    }
    return -1;
}

fn px_cookie_flags(r: Req&, P: PxLoc&) -> i64 {
    let name = px_cookie[px_attrs[0].ks..px_attrs[0].ks + px_attrs[0].kl];
    var found = -1;
    for i in P.cf_n {
        let f = px_cflags[P.cf_start + i];
        if f.re != 0 {
            var ov: i32[20] = [0; 20];
            let sub = rq_add_copy(r, name);
            let m = re_match(f.re, rq_s(r, sub), ov);
            if m >= 0 { hx_set_caps(r, f.re, m, ov, sub); found = i; break; }
            continue;
        }
        px_val.clear();
        http_eval_cv(r, f.name, px_val);
        if px_val.len == name.len && up_ieq(px_val, name) { found = i; break; }
    }
    if found < 0 { return -1; }
    let f = px_cflags[P.cf_start + found];
    var fl: i64 = 0;
    for k in f.vals_n {
        px_val.clear();
        http_eval_cv(r, hc_cvals[f.vals_start + k], px_val);
        if px_val.len == 0 { continue; }
        let v = px_val[..];
        if up_ieq(v, "secure") { fl |= CF_SECURE_ON; } else if up_ieq(v, "nosecure") { fl |= CF_SECURE_OFF; }
        else if up_ieq(v, "httponly") { fl |= CF_HTTPONLY_ON; } else if up_ieq(v, "nohttponly") { fl |= CF_HTTPONLY_OFF; }
        else if up_ieq(v, "samesite=strict") { fl |= CF_SAMESITE_STRICT; } else if up_ieq(v, "samesite=lax") { fl |= CF_SAMESITE_LAX; }
        else if up_ieq(v, "samesite=none") { fl |= CF_SAMESITE_NONE; } else if up_ieq(v, "nosamesite") { fl |= CF_SAMESITE_OFF; }
        else { hl_req_error(r, 4, -1, str("invalid proxy_cookie_flags flag \"", v, "\"")); }
    }
    if fl == 0 { return -1; }
    // ngx_http_proxy_edit_cookie_flags
    for ai in 1..px_attrs.len {
        let a = px_attrs[ai];
        let key = px_cookie[a.ks..a.ks + a.kl];
        if a.kl == 6 && up_ieq(key, "secure") {
            if (fl & CF_SECURE_ON) != 0 { fl &= ~CF_SECURE_ON; } else if (fl & CF_SECURE_OFF) != 0 { px_attrs[ai].drop = true; }
            continue;
        }
        if a.kl == 8 && up_ieq(key, "httponly") {
            if (fl & CF_HTTPONLY_ON) != 0 { fl &= ~CF_HTTPONLY_ON; } else if (fl & CF_HTTPONLY_OFF) != 0 { px_attrs[ai].drop = true; }
            continue;
        }
        if a.kl == 8 && up_ieq(key, "samesite") {
            let v = px_cookie[a.vs..a.vs + a.vl];
            if (fl & CF_SAMESITE_STRICT) != 0 {
                fl &= ~CF_SAMESITE_STRICT;
                if !(v.len == 6 && up_ieq(v, "strict")) { px_attrs[ai].lit = 4; px_attrs[ai].has_val = true; }
            } else if (fl & CF_SAMESITE_LAX) != 0 {
                fl &= ~CF_SAMESITE_LAX;
                if !(v.len == 3 && up_ieq(v, "lax")) { px_attrs[ai].lit = 5; px_attrs[ai].has_val = true; }
            } else if (fl & CF_SAMESITE_NONE) != 0 {
                fl &= ~CF_SAMESITE_NONE;
                if !(v.len == 4 && up_ieq(v, "none")) { px_attrs[ai].lit = 6; px_attrs[ai].has_val = true; }
            } else if (fl & CF_SAMESITE_OFF) != 0 { px_attrs[ai].drop = true; }
            continue;
        }
    }
    if (fl & CF_SECURE_ON) != 0 { px_attrs.push(PxAttr { ks: 0, kl: 0, vs: 0, vl: 0, has_val: false, drop: false, lit: 1 }); }
    if (fl & CF_HTTPONLY_ON) != 0 { px_attrs.push(PxAttr { ks: 0, kl: 0, vs: 0, vl: 0, has_val: false, drop: false, lit: 2 }); }
    if (fl & (CF_SAMESITE_STRICT | CF_SAMESITE_LAX | CF_SAMESITE_NONE)) != 0 {
        let lit = if (fl & CF_SAMESITE_STRICT) != 0 { 4 } else if (fl & CF_SAMESITE_LAX) != 0 { 5 } else { 6 };
        px_attrs.push(PxAttr { ks: 0, kl: 0, vs: 0, vl: 0, has_val: true, drop: false, lit: lit });
    }
    return 0;
}

// ---- variables ----
fn px_ms(out: u8[>..<]&, ms: i64) {
    format(out, ms / 1000, ".");
    format_int(out, ms % 1000, 10, 3, '0');
}

fn up_var(r: Req&, id: i64, name: const u8[:], out: u8[>..<]&) -> bool {
    if id == V_FASTCGI_SCRIPT_NAME || id == V_FASTCGI_PATH_INFO { return fc_var(r, id, out); }
    let c .= rc_of(r);
    if id == V_REQUEST_BODY || id == V_REQUEST_BODY_FILE {
        if c.up < 0 { return false; }
        var u .= up_pool.items[c.up];
        if !u.has_body || !u.cb_done { return false; }
        if id == V_REQUEST_BODY {
            if u.cb_in_file { return false; }
            out.append(hn_mem.items[u.cb_off..u.cb_off + u.cb_len]);
            return true;
        }
        if !u.cb_in_file { return false; }
        if !up_body_file(r, u) { return false; }
        out.append(u.cb_file);
        return true;
    }
    if c.up < 0 { return false; }
    let u .= up_pool.items[c.up];
    if id == V_PROXY_HOST { if u.pass < 0 { return false; } px_host_header(r, u, out); return true; }
    if id == V_PROXY_PORT { if u.pass < 0 { return false; } px_port_text(r, u, out); return true; }
    if id == V_UP_CACHE_STATUS || id == V_UP_CACHE_LM || id == V_UP_CACHE_ETAG { return uc_var(r, u, id, out); }
    if id == V_UPSTREAM_ANY {
        if hc_has_prefix(name, "upstream_trailer_") { return px_trl_var(r, u, name[17..], out); }
        if u.head.len == 0 || (u.cur < 0 && !u.cc.cached) { return false; }
        if hc_has_prefix(name, "upstream_http_") { return px_hdr_var(r, u, name[14..], out); }
        if hc_has_prefix(name, "upstream_cookie_") { return px_cookie_var(r, u, name[16..], out); }
        return false;
    }
    if u.st.len == 0 { return false; }
    var i = 0;
    loop {
        let s .= u.st[i];
        match id {
            V_UP_ADDR => { if s.has_peer { out.append(rq_s(r, s.peer)); } },
            V_UP_STATUS => { if s.status != 0 { format(out, s.status); } else { out.push('-'); } },
            V_UP_CONNECT_TIME => { if s.connect_time >= 0 { px_ms(out, s.connect_time); } else { out.push('-'); } },
            V_UP_HEADER_TIME => { if s.header_time >= 0 { px_ms(out, s.header_time); } else { out.push('-'); } },
            V_UP_RESPONSE_TIME => { if s.response_time >= 0 { px_ms(out, s.response_time); } else { out.push('-'); } },
            V_UP_RESPONSE_LENGTH => { format(out, s.response_length); },
            V_UP_BYTES_RECEIVED => { format(out, s.bytes_received); },
            _ => { format(out, s.bytes_sent); },
        }
        i++;
        if i >= u.st.len { break; }
        if u.st[i].has_peer { out.append(", "); }
        else {
            out.append(" : ");
            i++;
            if i >= u.st.len { break; }
        }
    }
    return true;
}

// $upstream_http_<name>: lines of the current upstream response head joined with ", ".
fn px_hdr_var(r: Req&, u: UpCtx&, name: const u8[:], out: u8[>..<]&) -> bool {
    let h = rq_s(r, u.head);
    var t .= up_tmp;
    var s = UStatus {};
    var pos: i64 = 0;
    uc_status_line(h, s, pos);
    t.pos = pos;
    t.state = 0;
    var found = false;
    let cookie = name == "cookie";
    loop {
        let rc = hp_header_line(t, h, true);
        if rc != P_OK { break; }
        let hn = h[t.hname_start..t.hname_end];
        if hn.len != name.len { continue; }
        var eq = true;
        for ch, i in hn {
            var cc = hv_lower(ch);
            if cc == '-' { cc = '_'; }
            if cc != name[i] { eq = false; break; }
        }
        if !eq { continue; }
        if found { out.append(if cookie { "; " } else { ", " }); }
        out.append(h[t.hval_start..t.hval_end]);
        found = true;
    }
    return found;
}

// $upstream_cookie_<name>: the first Set-Cookie with that name (ngx_http_parse_set_cookie_lines).
fn px_cookie_var(r: Req&, u: UpCtx&, name: const u8[:], out: u8[>..<]&) -> bool {
    let h = rq_s(r, u.head);
    var t .= up_tmp;
    var s = UStatus {};
    var pos: i64 = 0;
    uc_status_line(h, s, pos);
    t.pos = pos;
    t.state = 0;
    loop {
        let rc = hp_header_line(t, h, true);
        if rc != P_OK { break; }
        if !up_ieq(h[t.hname_start..t.hname_end], "set-cookie") { continue; }
        let v = h[t.hval_start..t.hval_end];
        if name.len >= v.len || !up_ieq(v[..name.len], name) { continue; }
        var s0 = name.len;
        while s0 < v.len && v[s0] == ' ' { s0++; }
        if s0 == v.len || v[s0] != '=' { continue; }
        s0++;
        while s0 < v.len && v[s0] == ' ' { s0++; }
        var e = s0;
        while e < v.len && v[e] != ';' { e++; }
        out.append(v[s0..e]);
        return true;
    }
    return false;
}

// $proxy_add_x_forwarded_for
fn px_xff(r: Req&, out: u8[>..<]&) -> bool {
    let c .= rc_of(r);
    var any = false;
    hv_headers(r) { hn, hval =>
        if hn.len == 15 && up_ieq(hn, "x-forwarded-for") {
            if any { out.append(", "); }
            out.append(hval);
            any = true;
        }
    };
    if any { out.append(", "); }
    hv_addr_text(out, hv_client(r));
    return true;
}

// ngx_http_parse_unsafe_uri (with NGX_HTTP_LOG_UNSAFE): splits off the arguments and unescapes; false when the
// URI is unsafe.
fn px_path_dotdot(p: const u8[:], i: i64) -> bool {
    // p[i..] starts right after a "/": "../" or ".." at the end
    let len = p.len - i;
    if len < 2 || p[i] != '.' || p[i + 1] != '.' { return false; }
    return len == 2 || p[i + 2] == '/';
}


// The header lines of a 103 head (u.head) that are not hidden, as "name: value\r\n" (early hints).
fn px_early_lines(r: Req&, u: UpCtx&, out: u8[>..<]&) {
    let h = rq_s(r, u.head);
    var t .= up_tmp;
    var s = UStatus {};
    var pos: i64 = 0;
    if !u.p2.on { uc_status_line(h, s, pos); }
    t.pos = pos;
    t.state = 0;
    loop {
        let rc = hp_header_line(t, h, true);
        if rc != P_OK { break; }
        let name = h[t.hname_start..t.hname_end];
        if px_hidden(u, name) { continue; }
        format(out, name, ": ", h[t.hval_start..t.hval_end], "\r\n");
    }
}

// $upstream_trailer_<name> (ngx_http_upstream_trailer_variable): the upstream's trailer lines, a name's lines joined.
fn px_trl_var(r: Req&, u: UpCtx&, name: const u8[:], out: u8[>..<]&) -> bool {
    if u.trl_all.len == 0 { return false; }
    let h = rq_s(r, u.trl_all);
    var t .= up_tmp;
    t.pos = 0;
    t.state = 0;
    var found = false;
    let cookie = name == "cookie";
    loop {
        let rc = hp_header_line(t, h, true);
        if rc != P_OK { break; }
        let hn = h[t.hname_start..t.hname_end];
        if hn.len != name.len { continue; }
        var eq = true;
        for ch, i in hn {
            var cc = hv_lower(ch);
            if cc == '-' { cc = '_'; }
            if cc != name[i] { eq = false; break; }
        }
        if !eq { continue; }
        if found { out.append(if cookie { "; " } else { ", " }); }
        out.append(h[t.hval_start..t.hval_end]);
        found = true;
    }
    return found;
}
