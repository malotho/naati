// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Response output: the header filter chain in NGINX's order (not_modified, headers, range, header),
// special responses and error_page (ngx_http_special_response.c), and the response bytes of the current
// request, assembled in ho_buf (head plus any in-memory body) with an optional file body after it.
import std;
import core.sys;
import core.hash;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hfile;
import conf.http_conf;
import ext.ext_meta;
import ext.ext_rt;
import http.hextra;
import http.hcharset;

let RC_OK = 0;
let RC_ERROR = -1;
let RC_AGAIN = -2;
let RC_DONE = -4;
let RC_DECLINED = -5;
let RC_REDIRECT = -10;     // internal redirect: run the phases again from server rewrite
let RC_NAMED = -11;        // named location: run the phases again from the location rewrite phase
let RC_412 = -12;          // not_modified filter wants 412 (ngx_http_filter_finalize_request)
let RC_H2BODY = -13;       // HTTP/2 content handler parked waiting for inline DATA(END_STREAM)

// ---- the response being produced ----
var ho_buf: u8[>..<] = [];
var ho_kind: i64 = 0;       // body after ho_buf: 0 none, 1 cached bytes, 2 file descriptor
var ho_ent: i64 = -1;
var ho_fd: i32 = -1;
var ho_off: i64 = 0;
var ho_len: i64 = 0;
var ho_base: i64 = 0;       // ho_kind 3: file offset of the body (a cache file: its header comes first)
var ho_made: bool = false;  // a response was produced for the request
var ho_boundary: i64 = 1;
var hn_exiting: bool = false;

struct HRange { start: i64, end: i64 }
var ho_rng: HRange[>..<] = [];
var ho_bhdr: u8[>..<] = [];     // multipart boundary header
var ho_btail: u8[>..<] = [];

fn ho_reset() {
    ho_buf.clear();
    ho_kind = 0; ho_ent = -1; ho_fd = -1; ho_off = 0; ho_len = 0; ho_made = false; ho_base = 0;
    ho_rng.clear();
}

let HO_STATUS_2XX = ["200 OK", "201 Created", "202 Accepted", "", "204 No Content", "", "206 Partial Content"];
let HO_STATUS_3XX = ["301 Moved Permanently", "302 Moved Temporarily", "303 See Other", "304 Not Modified", "", "",
                     "307 Temporary Redirect", "308 Permanent Redirect"];
let HO_STATUS_4XX = ["400 Bad Request", "401 Unauthorized", "402 Payment Required", "403 Forbidden", "404 Not Found",
                     "405 Not Allowed", "406 Not Acceptable", "407 Proxy Authentication Required", "408 Request Time-out",
                     "409 Conflict", "410 Gone", "411 Length Required", "412 Precondition Failed",
                     "413 Request Entity Too Large", "414 Request-URI Too Large", "415 Unsupported Media Type",
                     "416 Requested Range Not Satisfiable", "", "", "", "", "421 Misdirected Request", "", "", "", "", "",
                     "", "", "429 Too Many Requests"];
let HO_STATUS_5XX = ["500 Internal Server Error", "501 Not Implemented", "502 Bad Gateway",
                     "503 Service Temporarily Unavailable", "504 Gateway Time-out", "505 HTTP Version Not Supported", "",
                     "507 Insufficient Storage"];

fn ho_status_line(s: i64) -> u8[:] {
    if s >= 200 && s < 207 { return HO_STATUS_2XX[s - 200]; }
    if s >= 301 && s < 309 { return HO_STATUS_3XX[s - 301]; }
    if s >= 400 && s < 430 { return HO_STATUS_4XX[s - 400]; }
    if s >= 500 && s < 508 { return HO_STATUS_5XX[s - 500]; }
    return "";
}

// The titles of ngx_http_error_pages[] ("" = no page).
fn ho_page_title(s: i64) -> u8[:] {
    if s >= 301 && s <= 308 {
        return match s { 301 => "301 Moved Permanently", 302 => "302 Found", 303 => "303 See Other",
                         307 => "307 Temporary Redirect", 308 => "308 Permanent Redirect", _ => "" };
    }
    if s >= 400 && s < 430 {
        if s == 401 { return "401 Authorization Required"; }
        if s == 417 || s == 418 || s == 419 || s == 420 || (s > 421 && s < 429) { return ""; }
        return ho_status_line(s);
    }
    if s == 498 { return "404 Not Found"; }
    if s >= 500 && s < 508 { return ho_status_line(s); }
    return "";
}

fn ho_page(out: u8[>..<]&, s: i64) {
    let sub = match s { 494 => "Request Header Or Cookie Too Large", 495 => "The SSL certificate error",
                        496 => "No required SSL certificate was sent",
                        497 => "The plain HTTP request was sent to HTTPS port", _ => "" };
    if sub.len > 0 {
        format(out, "<html>\r\n<head><title>400 ", sub, "</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>",
               sub, "</center>\r\n");
        return;
    }
    let t = ho_page_title(s);
    format(out, "<html>\r\n<head><title>", t, "</title></head>\r\n<body>\r\n<center><h1>", t, "</h1></center>\r\n");
}

fn ho_has_page(s: i64) -> bool {
    if s >= 494 && s <= 497 { return true; }
    return ho_page_title(s).len > 0;
}

fn ho_tail(out: u8[>..<]&, tokens: i64) {
    if tokens == 0 { out.append("<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"); }
    else { out.append("<hr><center>nginx/1.30.8</center>\r\n</body>\r\n</html>\r\n"); }
}

let HO_PADDING = "<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n";

// ---- filters ----
fn ho_test_if_match(r: Req&, list: const u8[:], weak: bool) -> bool {
    if list.len == 1 && list[0] == '*' { return true; }
    if r.o_etag < 0 || !ohs(r)[r.o_etag].on { return false; }
    var etag = oh_val(r, r.o_etag);
    if weak && etag.len > 2 && etag[0] == 'W' && etag[1] == '/' { etag = etag[2..]; }
    var start = 0;
    let end = list.len;
    while start < end {
        if weak && end - start > 2 && list[start] == 'W' && list[start + 1] == '/' { start += 2; }
        if etag.len > end - start { return false; }
        if list[start..start + etag.len] == etag {
            start += etag.len;
            while start < end && (list[start] == ' ' || list[start] == 9) { start++; }
            if start == end || list[start] == ',' { return true; }
        }
        while start < end && list[start] != ',' { start++; }
        while start < end && (list[start] == ' ' || list[start] == 9 || list[start] == ',') { start++; }
    }
    return false;
}

// ngx_http_not_modified_header_filter: 0 continue, RC_412.
fn ho_not_modified(r: Req&) -> i64 {
    if r.o_status != 200 { return 0; }
    if r.h_if_unmod.off >= 0 {
        var ok = false;
        if r.o_lmt != -1 {
            let iums = ht_parse_http_time(rq_hv(r, r.h_if_unmod));
            ok = iums >= r.o_lmt;
        }
        if !ok { return RC_412; }
    }
    if r.h_if_match.off >= 0 && !ho_test_if_match(r, rq_hv(r, r.h_if_match), false) { return RC_412; }
    if r.h_ims.off >= 0 || r.h_inm.off >= 0 {
        if r.h_ims.off >= 0 {
            // ngx_http_test_if_modified
            var modified = true;
            let L .= hc_locs[r.loc];
            if r.o_lmt != -1 && L.ims != 0 {
                let ims = ht_parse_http_time(rq_hv(r, r.h_ims));
                if ims == r.o_lmt { modified = false; }
                else if L.ims == 1 || ims < r.o_lmt { modified = true; }
                else { modified = false; }
            }
            if modified { return 0; }
        }
        if r.h_inm.off >= 0 && !ho_test_if_match(r, rq_hv(r, r.h_inm), true) { return 0; }
        r.o_status = 304;
        r.o_status_line = RStr {};
        r.o_ctype = RStr {};
        r.o_clen = -1;
        oh_off(r, r.o_ar);
        r.o_ar = -1;
    }
    return 0;
}

fn ho_next_time(when: i64) -> i64 {
    let now = ht_sec;
    let local = now + ht_gmtoff;
    let midnight = now - (local % 86400);
    var next = midnight + when;
    if next <= now { next += 86400; }
    return next;
}

fn ho_set_expires(r: Req&, L: HLoc&, exp: i64, et0: i64) {
    let e_idx = if r.o_exp >= 0 { r.o_exp } else { oh_push(r, "Expires", "") };
    r.o_exp = e_idx;
    var cc = r.o_cc;
    if cc < 0 {
        cc = oh_push(r, "Cache-Control", "");
        r.o_cc = cc;
    } else {
        // later Cache-Control lines are dropped (cc->next chain)
        let ckey = ohs(r)[cc].key;
        for k in cc + 1..r.oh_n {
            if ohs(r)[k].on && hp_ieq(rq_s(r, ohs(r)[k].key), "cache-control") { ohs(r)[k].on = false; }
        }
    }
    if exp == EXP_EPOCH { oh_set_val(r, e_idx, "Thu, 01 Jan 1970 00:00:01 GMT"); oh_set_val(r, cc, "no-cache"); return; }
    if exp == EXP_MAX { oh_set_val(r, e_idx, "Thu, 31 Dec 2037 23:55:55 GMT"); oh_set_val(r, cc, "max-age=315360000"); return; }
    var et = et0;
    if et == 0 && exp != EXP_DAILY { oh_set_val(r, e_idx, ht_http); oh_set_val(r, cc, "max-age=0"); return; }
    let now = ht_sec;
    var max_age: i64 = 0;
    if exp == EXP_DAILY { et = ho_next_time(et); max_age = et - now; }
    else if exp == EXP_ACCESS || r.o_lmt == -1 { max_age = et; et += now; }
    else { et += r.o_lmt; max_age = et - now; }
    var d: u8[>..] = [];
    ht_http_date(d, et);
    oh_set_val(r, e_idx, d);
    if et0 < 0 || max_age < 0 { oh_set_val(r, cc, "no-cache"); return; }
    oh_set_val(r, cc, str("max-age=", max_age));
}

fn ho_safe_status(s: i64) -> bool {
    return s == 200 || s == 201 || s == 204 || s == 206 || s == 301 || s == 302 || s == 303 || s == 304 || s == 307 || s == 308;
}

var ho_val: u8[>..<] = [];

// ngx_http_headers_filter
fn ho_headers(r: Req&) {
    let L .= hc_locs[r.loc];
    let safe = ho_safe_status(r.o_status);
    if L.expires > EXP_OFF && safe {
        if L.expires_cv.n == 0 { ho_set_expires(r, L, L.expires, L.expires_time); }
        else {
            ho_val.clear();
            http_eval_cv(r, L.expires_cv, ho_val);
            var e = L.expires;
            var t: i64 = 0;
            if ho_parse_expires(ho_val, e, t) && e != EXP_OFF { ho_set_expires(r, L, e, t); }
        }
    }
    for i in L.trl_n {
        if !safe && !hc_addhdrs[L.trl_start + i].always { continue; }
        r.expect_trailers = true;
        break;
    }
    for i in L.hdr_n {
        let h = hc_addhdrs[L.hdr_start + i];
        if !safe && !h.always { continue; }
        ho_val.clear();
        http_eval_cv(r, h.value, ho_val);
        let key = hs(h.name);
        if hp_ieq(key, "cache-control") || hp_ieq(key, "link") {
            if ho_val.len == 0 { continue; }
            let k = oh_push(r, key, ho_val);
            if hp_ieq(key, "cache-control") { if r.o_cc < 0 { r.o_cc = k; } } else { if r.o_link < 0 { r.o_link = k; } }
        } else if hp_ieq(key, "last-modified") {
            ho_set_response_header(r, key, ho_val, true);
            r.o_lmt = if ho_val.len > 0 { ht_parse_http_time(ho_val) } else { -1 };
        } else if hp_ieq(key, "etag") {
            ho_set_response_header(r, key, ho_val, false);
        } else {
            if ho_val.len > 0 { oh_push(r, key, ho_val); }
        }
    }
}

// ngx_http_set_response_header for Last-Modified (lm) or ETag.
fn ho_set_response_header(r: Req&, key: const u8[:], val: const u8[:], lm: bool) {
    var old = if lm { r.o_lm } else { r.o_etag };
    if val.len == 0 {
        if old >= 0 { ohs(r)[old].on = false; }
        if lm { r.o_lm = -1; } else { r.o_etag = -1; }
        return;
    }
    if old >= 0 {
        ohs(r)[old].key = rq_add_copy(r, key);
        oh_set_val(r, old, val);
    } else {
        old = oh_push(r, key, val);
        if lm { r.o_lm = old; } else { r.o_etag = old; }
    }
}

// ngx_http_range_parse: 0 ok, 1 not satisfiable, 2 declined.
fn ho_range_parse(r: Req&, v: const u8[:], max: i64) -> i64 {
    var p = 6;
    var size: i64 = 0;
    let clen = r.o_clen;
    var ranges = max;
    let cutoff: i64 = 922337203685477580;
    let cutlim: i64 = 7;
    ho_rng.clear();
    loop {
        var start: i64 = 0;
        var end: i64 = 0;
        var suffix = false;
        while p < v.len && v[p] == ' ' { p++; }
        let ch0 = if p < v.len { v[p] } else { 0 };
        var have_end = false;
        if ch0 != '-' {
            if ch0 < '0' || ch0 > '9' { return 1; }
            while p < v.len && v[p] >= '0' && v[p] <= '9' {
                let d: i64 = v[p] - '0';
                if start >= cutoff && (start > cutoff || d > cutlim) { return 1; }
                start = start * 10 + d;
                p++;
            }
            while p < v.len && v[p] == ' ' { p++; }
            if p >= v.len || v[p] != '-' { return 1; }
            p++;
            while p < v.len && v[p] == ' ' { p++; }
            if p >= v.len || v[p] == ',' { end = clen; have_end = true; }
        } else {
            suffix = true;
            p++;
        }
        if !have_end {
            let ch = if p < v.len { v[p] } else { 0 };
            if ch < '0' || ch > '9' { return 1; }
            while p < v.len && v[p] >= '0' && v[p] <= '9' {
                let d: i64 = v[p] - '0';
                if end >= cutoff && (end > cutoff || d > cutlim) { return 1; }
                end = end * 10 + d;
                p++;
            }
            while p < v.len && v[p] == ' ' { p++; }
            if p < v.len && v[p] != ',' { return 1; }
            if suffix {
                start = if end < clen { clen - end } else { 0 };
                end = clen - 1;
            }
            if end >= clen { end = clen; } else { end++; }
        }
        if start < end {
            ho_rng.push(HRange { start: start, end: end });
            if size > 9223372036854775807 - (end - start) { return 1; }
            size += end - start;
            if ranges == 0 { return 2; }
            ranges--;
        } else if start == 0 {
            return 2;
        }
        if p >= v.len || v[p] != ',' { break; }
        p++;
    }
    if ho_rng.len == 0 { return 1; }
    if ho_rng.len == 1 { return 0; }
    if size > clen { return 2; }
    if max == 2147483647 {
        size += ho_rng.len * 256;
        if size > clen + 4096 { return 2; }
    }
    return 0;
}

// ngx_http_range_header_filter: 0 continue, 416.
// If-Range matches the response (its ETag, or its Last-Modified time), or there is none.
fn ho_if_range_ok(r: Req&) -> bool {
    if r.h_if_range.off < 0 { return true; }
    let ir = rq_hv(r, r.h_if_range);
    if ir.len >= 2 && ir[ir.len - 1] == '"' {
        return r.o_etag >= 0 && ohs(r)[r.o_etag].on && ir == oh_val(r, r.o_etag);
    }
    return r.o_lmt != -1 && ht_parse_http_time(ir) == r.o_lmt;
}

fn ho_range_header(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if r.http_version < 1000 || r.o_status != 200 || r.o_clen == -1 || !r.allow_ranges { return 0; }
    if L.max_ranges == 0 { return 0; }
    var parse = r.h_range.off >= 0;
    var rv: u8[:] = hc_text[0..0];
    if parse {
        rv = rq_hv(r, r.h_range);
        parse = rv.len >= 7 && hp_ieq(rv[..6], "bytes=");
    }
    if parse && !ho_if_range_ok(r) { parse = false; }
    if parse {
        let rc = ho_range_parse(r, rv, if r.single_range { 1 } else { L.max_ranges });
        if rc == 0 {
            r.o_status = 206;
            r.o_status_line = RStr {};
            let total = r.o_clen;
            if ho_rng.len == 1 {
                let g = ho_rng[0];
                if r.o_cr >= 0 { ohs(r)[r.o_cr].on = false; }
                r.o_cr = oh_push(r, "Content-Range", str("bytes ", g.start, "-", g.end - 1, "/", total));
                r.o_clen = g.end - g.start;
                r.o_offset = g.start;
                return 0;
            }
            // multipart
            var bnd: u8[>..] = [];
            format_int(bnd, ho_boundary, 10, 20, '0');
            ho_boundary++;
            ho_bhdr.clear();
            format(ho_bhdr, "\r\n--", bnd, "\r\n");
            if r.o_ctype.len > 0 {
                format(ho_bhdr, "Content-Type: ", rq_s(r, r.o_ctype));
                if r.o_charset.len > 0 { format(ho_bhdr, "; charset=", rq_s(r, r.o_charset)); }
                ho_bhdr.append("\r\n");
            }
            r.o_charset = RStr {};   // ngx_http_range_multipart_header: the charset goes with each part
            ho_bhdr.append("Content-Range: bytes ");
            r.o_ctype = rq_add(r, str("multipart/byteranges; boundary=", bnd));
            ho_btail.clear();
            format(ho_btail, "\r\n--", bnd, "--\r\n");
            var len = ho_btail.len;
            for &g in ho_rng {
                let cr = str(g.start, "-", g.end - 1, "/", total, "\r\n\r\n");
                len += ho_bhdr.len + cr.len + (g.end - g.start);
            }
            r.o_clen = len;
            if r.o_cr >= 0 { ohs(r)[r.o_cr].on = false; r.o_cr = -1; }
            return 0;
        }
        if rc == 1 {
            r.o_status = 416;
            if r.o_cr >= 0 { ohs(r)[r.o_cr].on = false; }
            r.o_cr = oh_push(r, "Content-Range", str("bytes */", r.o_clen));
            r.o_clen = -1;
            return 416;
        }
    }
    r.o_ar = oh_push(r, "Accept-Ranges", "bytes");
    return 0;
}

fn ho_local(r: Req&) {
    hv_local(r);
}

// ngx_http_header_filter: serializes the head into ho_buf.
fn ho_header_filter(r: Req&) {
    if r.header_sent { return; }
    r.header_sent = true;
    if r.http_version < 1000 { return; }
    if r.http_version == 2000 { h2_header_filter(r); return; }
    if r.http_version == 3000 { h3_header_filter(r); return; }
    if r.method == M_HEAD { r.header_only = true; }
    if r.o_lmt != -1 && r.o_status != 200 && r.o_status != 206 && r.o_status != 304 { r.o_lmt = -1; r.o_lm = -1; }
    if r.keepalive && hn_exiting { r.keepalive = false; }
    let L .= hc_locs[r.loc];
    let start = ho_buf.len;
    ho_buf.append("HTTP/1.1 ");
    let sl_custom = if r.o_status_line.len > 0 { rq_s(r, r.o_status_line) } else { ho_buf[0..0] };
    if sl_custom.len > 0 && no_crlf_nul(sl_custom) {
        ho_buf.append(sl_custom);
    } else {
        let s = r.o_status;
        if s == 204 { r.header_only = true; r.o_ctype = RStr {}; r.o_lmt = -1; r.o_lm = -1; r.o_clen = -1; }
        if s == 304 { r.header_only = true; }
        let sl = ho_status_line(s);
        if sl.len > 0 { ho_buf.append(sl); } else { format_int(ho_buf, s, 10, 3, '0'); ho_buf.push(' '); }
    }
    ho_buf.append("\r\n");
    if r.o_server == -1 { ho_buf.append(if L.server_tokens == 0 { "Server: nginx\r\n" } else { "Server: nginx/1.30.8\r\n" }); }
    if r.o_date == -1 { format(ho_buf, "Date: ", ht_http, "\r\n"); }
    if r.o_ctype.len > 0 {
        let ct = rq_s(r, r.o_ctype);
        if no_crlf_nul(ct) {
            format(ho_buf, "Content-Type: ", ct);
            if r.o_charset.len > 0 {
                let cs = rq_s(r, r.o_charset);
                if no_crlf_nul(cs) { format(ho_buf, "; charset=", cs); }
            }
            ho_buf.append("\r\n");
        }
    }
    if r.o_clen >= 0 { format(ho_buf, "Content-Length: ", r.o_clen, "\r\n"); }
    if r.o_lm < 0 && r.o_lmt != -1 {
        ho_buf.append("Last-Modified: ");
        if pf_lm_ent >= 0 && pf_lm_ent < fc_ents.len && fc_ents[pf_lm_ent].lm_sec == r.o_lmt { ho_buf.append(fc_ents[pf_lm_ent].lm[..]); }
        else { ht_http_date(ho_buf, r.o_lmt); }
        ho_buf.append("\r\n");
    }
    if r.o_loc >= 0 && ohs(r)[r.o_loc].on && ohs(r)[r.o_loc].val.len > 0 && oh_val(r, r.o_loc)[0] == '/' && L.absolute_redirect {
        ohs(r)[r.o_loc].on = false;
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
        if no_crlf_nul(loc) {
            format(ho_buf, "Location: ", loc, "\r\n");
            // the value as sent, for $sent_http_location
            ohs(r)[r.o_loc].val = rq_add(r, loc);
        }
    }
    if r.chunked_out { ho_buf.append("Transfer-Encoding: chunked\r\n"); }
    if r.o_status == 101 {
        ho_buf.append("Connection: upgrade\r\n");
    } else     if r.keepalive {
        ho_buf.append("Connection: keep-alive\r\n");
        if L.ka_header > 0 { format(ho_buf, "Keep-Alive: timeout=", L.ka_header, "\r\n"); }
    } else {
        ho_buf.append("Connection: close\r\n");
    }
    if r.gzip_vary && (L.gz_vary || L.brs == 1) { ho_buf.append("Vary: Accept-Encoding\r\n"); }
    for &h in ohs(r) {
        if !h.on { continue; }
        let hk = rq_s(r, h.key);
        let hv = rq_s(r, h.val);
        if !no_crlf_nul(hk) || !no_header_split(hv) { continue; }
        format(ho_buf, hk, ": ", hv, "\r\n");
    }
    ho_buf.append("\r\n");
    r.header_size = ho_buf.len - start;
}

// ngx_http_send_header: 0, 416, or RC_412.
fn ho_send_header(r: Req&) -> i64 {
    if r.header_sent { return 0; }
    if r.err_status != 0 { r.o_status = r.err_status; r.o_status_line = RStr {}; }
    if r.sr >= 0 { return sr_send_header(r); }
    if r.sl_on && sl_header(r) != 0 { return RC_ERROR; }
    if !r.disable_nm && r.o_status == 200
        && (r.h_if_unmod.off >= 0 || r.h_if_match.off >= 0 || r.h_ims.off >= 0 || r.h_inm.off >= 0)
        && ho_not_modified(r) == RC_412 {
        r.bf_mask &= ~(BF_SLICE | BF_RANGE);
        r.sl_on = false;
        r.sl_active = false;
        return RC_412;
    }
    let L .= hc_locs[r.loc];
    if !L.fast_hdr || r.o_xcharset.len > 0 {
        ho_headers(r);
        if EXT_ACTIVE {
            let erc = ext_header_filter(r);
            if erc != 0 { return erc; }
        }
        uid_filter(r);
        bf_header_early(r);
        cs_filter(r);
        bf_header_late(r);
    } else {
        r.cs_tab = -1;
    }
    if r.allow_ranges && r.o_status == 200 && r.o_clen != -1 && r.http_version >= 1000 && L.max_ranges != 0 {
        let rc = ho_range_header(r);
        if rc != 0 {
            r.bf_mask &= ~(BF_SLICE | BF_RANGE);
            r.sl_on = false;
            r.sl_active = false;
            return rc;
        }
    }
    if (r.bf_mask & BF_SLICE) != 0 { sl_header_post(r); }
    if r.http_version < 2000 && (r.o_clen == -1 || r.expect_trailers) { ho_chunked_filter(r); }
    ho_header_filter(r);
    ho_made = true;
    return 0;
}

// The body of a static file (with the range body filter applied).
fn ho_file_body(r: Req&, f: HFile&) {
    if r.header_only || r.method == M_HEAD { if f.fd >= 0 { io_close(f.fd); f.fd = -1; } return; }
    if ho_rng.len > 1 && r.o_status == 206 && f.ent < 0 {
        // multipart from a file: the connection's writer sends part head, file range (sendfile), ... and the tail,
        // one part at a time (ngx_http_range_multipart_body links file buffers), so memory does not grow with the size
        ho_kind = 3; ho_fd = f.fd; ho_off = 0; ho_len = f.size; ho_base = f.base;
        f.fd = -1;
        return;
    }
    if ho_rng.len > 1 && r.o_status == 206 {
        // a cached file (at most FC_MAX_FILE bytes; the ranges together are never larger than the file)
        let total = f.size;
        for &g in ho_rng {
            ho_buf.append(ho_bhdr);
            format(ho_buf, g.start, "-", g.end - 1, "/", total, "\r\n\r\n");
            if f.ent >= 0 {
                ho_buf.append(hf_data(f)[g.start..g.end]);
            } else {
                let at = ho_buf.len;
                ho_buf.resize(at + (g.end - g.start), 0);
                var got: i64 = 0;
                while got < g.end - g.start {
                    let n = hio_pread(f.fd, ho_buf[at + got..at + g.end - g.start], f.base + g.start + got);
                    if n <= 0 { break; }
                    got += n;
                }
            }
        }
        ho_buf.append(ho_btail);
        if f.fd >= 0 { io_close(f.fd); f.fd = -1; }
        return;
    }
    var off: i64 = 0;
    var len = f.size;
    if r.o_status == 206 && ho_rng.len == 1 { off = ho_rng[0].start; len = ho_rng[0].end - ho_rng[0].start; }
    if len == 0 { if f.fd >= 0 { io_close(f.fd); f.fd = -1; } return; }
    if f.ent >= 0 {
        if len <= 16384 && ho_buf.len + len <= 32768 { ho_buf.append(hf_data(f)[off..off + len]); return; }
        ho_kind = 1; ho_ent = f.ent; ho_off = off; ho_len = len;
        return;
    }
    ho_kind = 2; ho_fd = f.fd; ho_off = f.base + off; ho_len = len;
    f.fd = -1;
}

// ---- special responses ----

// ngx_http_send_special_response
fn ho_send_special(r: Req&, err: i64) -> i64 {
    let L .= hc_locs[r.loc];
    let s = err;
    var padding = false;
    if ho_has_page(s) {
        var page: u8[>..<] = [];
        ho_page(page, s);
        ho_tail(page, L.server_tokens);
        r.o_clen = page.len;
        if L.msie_padding && (r.msie || r.chrome) && r.http_version >= 1000 && s >= 400 {
            r.o_clen += HO_PADDING.len * 6;
            padding = true;
        }
        r.o_ctype = rq_add(r, "text/html");
    } else {
        r.o_clen = 0;
    }
    oh_off(r, r.o_ar); r.o_ar = -1;
    oh_off(r, r.o_lm); r.o_lm = -1; r.o_lmt = -1;
    oh_off(r, r.o_etag); r.o_etag = -1;
    let rc = ho_send_header(r);
    if rc != 0 && rc != RC_412 { return RC_ERROR; }
    if r.header_only || !ho_has_page(s) { return RC_OK; }
    ho_page(ho_buf, s);
    ho_tail(ho_buf, L.server_tokens);
    if padding { for k in 6 { ho_buf.append(HO_PADDING); } }
    return RC_OK;
}

// ngx_http_internal_redirect: RC_REDIRECT, or RC_ERROR when the request must end with 500.
fn hx_internal_redirect(r: Req&, uri: const u8[:], args: const u8[:]) -> i64 {
    r.uri_changes--;
    if r.uri_changes == 0 {
        hl_req_error(r, 4, -1, str("rewrite or internal redirection cycle while internally redirecting to \"", uri, "\""));
        return 500;
    }
    r.uri = rq_add_copy(r, uri);
    r.args = rq_add_copy(r, args);
    r.has_args = args.len > 0;   // approximates NGINX's args.data != NULL (ngx_http_split_args)
    hx_set_exten(r);
    r.loc = hc_srvs[r.srv].loc;
    hx_update_location(r);
    sr_clear_ctx(r);
    r.valid_unparsed_uri = false;
    r.internal = true;
    r.add_uri_to_alias = false;
    return RC_REDIRECT;
}

// ngx_http_named_location
fn hx_named_location(r: Req&, name: const u8[:]) -> i64 {
    r.uri_changes--;
    if r.uri_changes == 0 {
        hl_req_error(r, 4, -1, str("rewrite or internal redirection cycle while redirect to named location \"", name, "\""));
        return 500;
    }
    if r.uri.len == 0 {
        hl_req_error(r, 4, -1, str("empty URI in redirect to named location \"", name, "\""));
        return 500;
    }
    let S .= hc_srvs[r.srv];
    let sl .= hc_locs[S.loc];
    for k in sl.kid_n {
        let li = sl.kid_start + k;
        let L .= hc_locs[li];
        if L.named && hs(L.name) == name {
            r.internal = true;
            sr_clear_ctx(r);
            r.uri_changed = false;
            r.loc = li;
            hx_update_location(r);
            return RC_NAMED;
        }
    }
    hl_req_error(r, 4, -1, str("could not find named location \"", name, "\""));
    return 500;
}

// ngx_http_set_exten
fn hx_set_exten(r: Req&) {
    r.exten = RStr {};
    let u = rq_s(r, r.uri);
    var i = u.len - 1;
    while i > 1 {
        if u[i] == '.' && u[i - 1] != '/' {
            r.exten = RStr { off: r.uri.off + i + 1, len: u.len - i - 1 };
            return;
        } else if u[i] == '/' { return; }
        i--;
    }
}

// keepalive decisions of ngx_http_update_location_config
fn hx_update_location(r: Req&) {
    // limit_except: methods outside the list use the block's configuration
    if hc_locs[r.loc].lmt_loc >= 0 && (r.method & hc_locs[r.loc].lmt_mask) != 0 { r.loc = hc_locs[r.loc].lmt_loc; }
    if hc_locs[r.loc].handler != 0 { r.ch = hc_locs[r.loc].handler; }
    let L .= hc_locs[r.loc];
    let c .= rc_of(r);
    if r.keepalive {
        if L.ka_timeout == 0 { r.keepalive = false; }
        else if c.requests >= L.ka_requests { r.keepalive = false; }
        else if ht_mono - c.start_ms > L.ka_time { r.keepalive = false; }
        else if r.msie6 && r.method == M_POST && (L.ka_disable & 2) != 0 { r.keepalive = false; }
        else if r.safari && (L.ka_disable & 4) != 0 { r.keepalive = false; }
    }
}

fn ho_split_args(r: Req&, uri: const u8[:], u_end: i64&, a_start: i64&) {
    let q = position(uri, '?');
    if q >= 0 { u_end = q; a_start = q + 1; } else { u_end = uri.len; a_start = uri.len; }
}

// ngx_http_send_error_page
fn ho_send_error_page(r: Req&, ep: ErrPage) -> i64 {
    let overwrite = ep.overwrite;
    if overwrite != 0 && overwrite != 200 { r.expect_tested = true; }
    if overwrite >= 0 { r.err_status = overwrite; }
    var uri: u8[>..<] = [];
    http_eval_cv(r, ep.uri, uri);
    if uri.len > 0 && uri[0] == '/' {
        if r.method != M_HEAD { r.method = M_GET; r.method_get_forced = true; }
        if cv_has_vars(ep.uri) {
            var ue: i64 = 0;
            var ast: i64 = 0;
            ho_split_args(r, uri, ue, ast);
            return hx_internal_redirect(r, uri[..ue], uri[ast..]);
        }
        return hx_internal_redirect(r, uri, hs(ep.args));
    }
    if uri.len > 0 && uri[0] == '@' { return hx_named_location(r, uri); }
    r.expect_tested = true;
    if hn_discard_body(r) != 0 { r.keepalive = false; }
    if overwrite != 301 && overwrite != 302 && overwrite != 303 && overwrite != 307 && overwrite != 308 { r.err_status = 302; }
    if r.o_loc >= 0 { ohs(r)[r.o_loc].on = false; }
    r.o_loc = oh_push(r, "Location", uri);
    if hc_locs[r.loc].msie_refresh && r.msie { return ho_send_refresh(r); }
    return ho_send_special(r, r.err_status);
}

// ngx_http_special_response_handler: RC_OK (response made), RC_REDIRECT, RC_NAMED, RC_ERROR, or a status for
// a new special response (500 from a redirect cycle).
fn hx_special(r: Req&, error: i64) -> i64 {
    let L .= hc_locs[r.loc];
    r.err_status = error;
    if r.keepalive {
        if error == 400 || error == 413 || error == 414 || error == 497 || error == 495 || error == 496 || error == 500 || error == 501 {
            r.keepalive = false;
        }
    }
    if r.lingering_close {
        if error == 400 || error == 497 || error == 495 || error == 496 { r.lingering_close = false; }
    }
    r.o_ctype = RStr {};
    r.bf_mask &= ~(BF_SLICE | BF_RANGE);
    r.sl_on = false;
    r.sl_active = false;
    if !r.error_page && L.ep_n > 0 && r.uri_changes != 0 {
        if !L.recursive_error_pages { r.error_page = true; }
        for i in L.ep_n {
            let ep = hc_errpages[L.ep_start + i];
            if ep.status == error { return ho_send_error_page(r, ep); }
        }
    }
    r.expect_tested = true;
    if hn_discard_body(r) != 0 { r.keepalive = false; }
    if L.msie_refresh && r.msie && (error == 301 || error == 302) && r.o_loc >= 0 { return ho_send_refresh(r); }
    var s = error;
    if error == 201 || error == 204 { s = error; }
    if error == 497 || error == 495 || error == 496 || error == 494 { r.err_status = 400; }
    if error >= 494 && error <= 499 || (error >= 300 && error < 600) || error == 201 || error == 204 {
        return ho_send_special(r, s);
    }
    return ho_send_special(r, s);
}

// ngx_http_chunked_header_filter: a body of unknown length goes out chunked to HTTP/1.1 clients; others lose
// keepalive (the end of the body is the end of the connection).
fn ho_chunked_filter(r: Req&) {
    let s = r.o_status;
    if s == 304 || s == 204 || s < 200 || r.method == M_HEAD { return; }
    if r.o_clen != -1 && !r.expect_trailers { return; }
    if r.http_version >= 1001 && hc_locs[r.loc].chunked_te {
        if r.expect_trailers { r.o_clen = -1; }
        r.chunked_out = true;
    } else if r.o_clen == -1 {
        r.keepalive = false;
    }
}

// proxy_pass_trailers (ngx_http_upstream_process_trailers): the next upstream trailer from r.up_trl, from k on.
var ho_tn: u8[>..<] = [];
var ho_tv: u8[>..<] = [];
fn ho_up_trailer(r: Req&, k: i64&) -> bool {
    if r.up_trl.len == 0 { return false; }
    let t = rq_s(r, r.up_trl);
    if k >= t.len { return false; }
    var e = k;
    while e < t.len && t[e] != '\n' { e++; }
    var le = e;
    if le > k && t[le - 1] == '\r' { le--; }
    let line = t[k..le];
    k = e + 1;
    if line.len == 0 { return false; }
    var colon: i64 = 0;
    while colon < line.len && line[colon] != ':' { colon++; }
    ho_tn.clear();
    ho_tv.clear();
    ho_tn.append(line[..colon]);
    var vs = colon + 1;
    while vs < line.len && line[vs] == ' ' { vs++; }
    if vs < line.len { ho_tv.append(line[vs..]); }
    return true;
}

// The last chunk and the trailers (ngx_http_trailers_filter + ngx_http_chunked_body_filter).
fn ho_last_chunk(r: Req&, out: u8[>..<]&) {
    out.append("0\r\n");
    if r.expect_trailers || r.up_trl.len > 0 { r.trl_at = r.oh_n; }
    var k: i64 = 0;
    while ho_up_trailer(r, k) {
        if !no_crlf_nul(ho_tn) || !no_crlf_nul(ho_tv) { continue; }
        oh_push(r, ho_tn, ho_tv);
        format(out, ho_tn, ": ", ho_tv, "\r\n");
    }
    if r.expect_trailers {
        let L .= hc_locs[r.loc];
        let safe = ho_safe_status(r.o_status);
        for i in L.trl_n {
            let h = hc_addhdrs[L.trl_start + i];
            if !safe && !h.always { continue; }
            ho_val.clear();
            http_eval_cv(r, h.value, ho_val);
            if ho_val.len == 0 { continue; }
            let tn = hs(h.name);
            if !no_crlf_nul(tn) || !no_crlf_nul(ho_val) { continue; }
            oh_push(r, tn, ho_val);
            format(out, tn, ": ", ho_val, "\r\n");
        }
    }
    out.append("\r\n");
}

// A response made in one piece (static file, special response, return) that goes out chunked: the body in
// ho_buf after the head, or the file or cached bytes after it, becomes one chunk and the last chunk.
fn ho_chunk_body(r: Req&) {
    if r.header_only { return; }
    var body: u8[>..<] = [];
    let hend = r.header_size;
    if hend > ho_buf.len { return; }
    body.append(ho_buf[hend..]);
    if ho_kind == 1 { body.append(fc_data.items[fc_ents[ho_ent].off + ho_off..fc_ents[ho_ent].off + ho_off + ho_len]); }
    if ho_kind == 2 {
        let at = body.len;
        body.resize(at + ho_len, 0);
        var got: i64 = 0;
        while got < ho_len {
            let n = hio_pread(ho_fd, body[at + got..at + ho_len], ho_off + got);
            if n <= 0 { break; }
            got += n;
        }
        io_close(ho_fd);
        ho_fd = -1;
    }
    if ho_kind == 3 && ho_fd >= 0 { io_close(ho_fd); ho_fd = -1; }
    ho_kind = 0;
    ho_buf.resize(hend, 0);
    if body.len > 0 {
        format_int(ho_buf, body.len, 16);
        ho_buf.append("\r\n");
        ho_buf.append(body);
        ho_buf.append("\r\n");
    }
    if !sr_main_open(rc_of(r)) { ho_last_chunk(r, ho_buf); }
}

// ngx_http_parse_expires for "expires" with variables: false on a bad value.
fn ho_parse_expires(v0: const u8[:], exp: i64&, et: i64&) -> bool {
    var v = v0;
    if exp != EXP_MODIFIED {
        if v == "epoch" { exp = EXP_EPOCH; return true; }
        if v == "max" { exp = EXP_MAX; return true; }
        if v == "off" { exp = EXP_OFF; return true; }
    }
    var minus = false;
    if v.len > 0 && v[0] == '@' {
        v = v[1..];
        if exp == EXP_MODIFIED { return false; }
        exp = EXP_DAILY;
    } else if v.len > 0 && v[0] == '+' { v = v[1..]; }
    else if v.len > 0 && v[0] == '-' { v = v[1..]; minus = true; }
    let t = ngx_parse_time(v, true);
    if t == -1 { return false; }
    if exp == EXP_DAILY && t > 24 * 60 * 60 { return false; }
    et = if minus { -t } else { t };
    return true;
}

let HO_ESC_REFRESH: u32[8] = [0xffffffff, 0x50000085, 0x50000000, 0xd8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];

// ngx_http_send_refresh: msie_refresh answers a redirect to MSIE with a page that refreshes to the location.
fn ho_send_refresh(r: Req&) -> i64 {
    var loc: u8[>..<] = [];
    loc.append(oh_val(r, r.o_loc));
    var page: u8[>..<] = [];
    page.append("<html><head><meta http-equiv=\"Refresh\" content=\"0; URL=");
    let hex = "0123456789ABCDEF";
    for ch in loc {
        if (HO_ESC_REFRESH[ch >> 5] & ((1 as u32) << (ch & 31))) != 0 { page.push('%'); page.push(hex[ch >> 4]); page.push(hex[ch & 15]); }
        else { page.push(ch); }
    }
    page.append("\"></head><body></body></html>\r\n");
    r.err_status = 200;
    r.o_ctype = rq_add(r, "text/html");
    oh_off(r, r.o_loc); r.o_loc = -1;
    r.o_clen = page.len;
    oh_off(r, r.o_ar); r.o_ar = -1;
    r.o_lmt = -1; oh_off(r, r.o_lm); r.o_lm = -1;
    oh_off(r, r.o_etag); r.o_etag = -1;
    let rc = ho_send_header(r);
    if rc != 0 && rc != RC_412 { return RC_ERROR; }
    if r.header_only { return RC_OK; }
    ho_buf.append(page);
    return RC_OK;
}
