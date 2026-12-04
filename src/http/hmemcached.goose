// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_memcached_module on the upstream engine (UpCtx.module UM_MEMCACHED): the handler checks
// (GET/HEAD, body discarded, content type), "get <key>\r\n" with the key from $memcached_key escaped as
// NGX_ESCAPE_MEMCACHED, the "VALUE <key> <flags> <length>" / "END" response line, and the input filter that
// strips the "\r\nEND\r\n" trailer.
import std;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hproc;
import http.hconn;
import http.hcharset;
import conf.http_conf;
import conf.http_upstream;
import upstream.ucodec;
import upstream.uengine;

let MC_END = "\r\nEND\r\n";
var mc_buf: u8[>..<] = [];

// ngx_http_memcached_handler up to ngx_http_upstream_init: 0, or the status that ends the request.
fn mc_eval(r: Req&, u: UpCtx&) -> i64 {
    if (r.method & (M_GET | M_HEAD)) == 0 { return 405; }
    let rc = hn_discard_body(r);
    if rc != 0 { return rc; }
    hx_content_type(r);
    let M .= hc_locs[u.loc].mc;
    u.res_vars = false;
    u.res_ub = M.ub;
    u.res_unix = M.unix;
    // the body was discarded: the engine reads none
    u.cb_started = true;
    u.cb_done = true;
    u.has_body = false;
    return 0;
}

// ngx_escape_uri(NGX_ESCAPE_MEMCACHED): control characters, space and "%"
fn mc_escape(out: u8[>..<]&, s: const u8[:]) {
    let hex = "0123456789ABCDEF";
    for ch in s {
        if ch <= 0x20 || ch == '%' {
            out.push('%');
            out.push(hex[(ch >> 4) as i64]);
            out.push(hex[(ch & 15) as i64]);
        } else { out.push(ch); }
    }
}

// ngx_http_memcached_create_request
fn mc_create_request(r: Req&, u: UpCtx&) -> bool {
    let M .= hc_locs[u.loc].mc;
    var v: u8[>..<] = [];
    http_eval_cv(r, M.key, v);
    if v.len == 0 {
        hl_req_error(r, 4, -1, "the \"$memcached_key\" variable is not set");
        return false;
    }
    mc_buf.clear();
    mc_buf.append("get ");
    mc_escape(mc_buf, v);
    u.mc_key = rq_add(r, mc_buf[4..]);
    mc_buf.append("\r\n");
    u.head_req = false;
    u.send_body = false;
    u.rq_len = 0;
    hn_grow(u.rq_off, u.rq_cap, mc_buf.len);
    hn_mem.items[u.rq_off..u.rq_off + mc_buf.len].move_from(mc_buf[..]);
    u.rq_len = mc_buf.len;
    u.rq_pos = 0;
    return true;
}

fn mc_hdr_log(r: Req&, level: i64, msg: const u8[:]) {
    up_log(r, level, -1, msg, "reading response header from upstream");
}

// ngx_http_memcached_process_header: UC_OK (u.hdr_end after the line), UC_AGAIN, or -3 (invalid header).
fn mc_parse_head(r: Req&, u: UpCtx&) -> i64 {
    let b = hn_mem.items[u.b_off..u.b_off + u.b_last];
    let p = position(b, '\n');
    if p < 0 { return UC_AGAIN; }
    u.http09 = false;
    u.conn_close = false;
    u.chunked = false;
    u.head = RStr {};
    var line: u8[>..] = [];
    if p == 0 || b[p - 1] != '\r' {
        line.append(b[..p]);
        mc_hdr_log(r, 4, str("memcached sent invalid response: \"", line, "\""));
        return -3;
    }
    line.append(b[..p - 1]);
    var key: u8[>..] = [];
    key.append(rq_s(r, u.mc_key));
    if line.len >= 6 && line[..6] == "VALUE " {
        var q = 6;
        if !(line.len - q >= key.len && line[q..q + key.len] == key[..]) {
            mc_hdr_log(r, 4, str("memcached sent invalid key in response \"", line, "\" for key \"", key, "\""));
            return -3;
        }
        q += key.len;
        if q >= line.len || line[q] != ' ' {
            mc_hdr_log(r, 4, str("memcached sent invalid response: \"", line, "\""));
            return -3;
        }
        q++;
        // flags: up to the next space
        let start = q;
        while q < line.len && line[q] != ' ' { q++; }
        if q >= line.len {
            mc_hdr_log(r, 4, str("memcached sent invalid response: \"", line, "\""));
            return -3;
        }
        q++;
        let M .= hc_locs[u.loc].mc;
        if M.gzip_flag != 0 {
            let flags = ngx_atoi(line[start..q - 1]);
            if flags == -1 {
                mc_hdr_log(r, 4, str("memcached sent invalid flags in response \"", line, "\" for key \"", key, "\""));
                return -3;
            }
            if (flags & M.gzip_flag) != 0 { oh_push(r, "Content-Encoding", "gzip"); }
        }
        let n = ngx_atoi(line[q..]);
        if n == -1 || n > 9223372036854775800 {
            mc_hdr_log(r, 4, str("memcached sent invalid length in response \"", line, "\" for key \"", key, "\""));
            return -3;
        }
        u.clen = n;
        u.status_n = 200;
        u.st[u.cur].status = 200;
        u.hdr_end = p + 1;
        return UC_OK;
    }
    if line[..] == "END" {
        mc_hdr_log(r, 7, str("key: \"", key, "\" was not found by memcached"));
        u.clen = 0;
        u.status_n = 404;
        u.st[u.cur].status = 404;
        u.hdr_end = p + 1;
        u.keepalive = true;
        return UC_OK;
    }
    mc_hdr_log(r, 4, str("memcached sent invalid response: \"", line, "\""));
    return -3;
}

// ngx_http_upstream_process_headers for a response without header lines
fn mc_process_headers(r: Req&, u: UpCtx&) -> i64 {
    r.o_status = u.status_n;
    r.o_status_line = RStr {};
    r.o_clen = u.clen;
    r.disable_nm = true;
    r.allow_ranges = true;
    r.single_range = true;
    return 0;
}

// ngx_http_memcached_filter_init
fn mc_input_init(u: UpCtx&) {
    if u.status_n != 404 {
        u.length = u.clen + 7;
        u.mc_rest = 7;
    } else {
        u.length = 0;
    }
}

// ngx_http_memcached_filter over the raw bytes [b_raw, b_last): data is moved to b_dend, the trailer is checked
// and dropped.
fn mc_filter(r: Req&, u: UpCtx&) -> bool {
    let bytes = u.b_last - u.b_raw;
    u.st[u.cur].response_length += bytes;
    var data: i64 = 0;
    if u.length == u.mc_rest {
        // only the trailer is left
        if bytes > 0 {
            let want = MC_END[7 - u.mc_rest..];
            let got = hn_mem.items[u.b_off + u.b_raw..u.b_off + u.b_last];
            if bytes > u.length || got != want[..bytes] {
                up_log(r, 4, -1, "memcached sent invalid trailer", if up_head_filter { "reading response header from upstream" } else { "reading upstream" });
                u.length = 0;
                u.mc_rest = 0;
            } else {
                u.length -= bytes;
                u.mc_rest -= bytes;
                if u.length == 0 { u.keepalive = true; }
            }
        }
    } else if bytes <= u.length - 7 {
        data = bytes;
        u.length -= bytes;
    } else {
        data = u.length - 7;
        let tl = bytes - data;
        let got = hn_mem.items[u.b_off + u.b_raw + data..u.b_off + u.b_last];
        if bytes > u.length || got != MC_END[..tl] {
            up_log(r, 4, -1, "memcached sent invalid trailer", if up_head_filter { "reading response header from upstream" } else { "reading upstream" });
            u.length = 0;
            u.mc_rest = 0;
        } else {
            u.mc_rest -= tl;
            u.length = u.mc_rest;
            if u.length == 0 { u.keepalive = true; }
        }
    }
    if data > 0 {
        if u.b_raw != u.b_dend {
            hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + data].move_from(hn_mem.items[u.b_off + u.b_raw..u.b_off + u.b_raw + data]);
        }
        if r.cs_tab >= 0 && u.cc.tfd < 0 { cs_inplace(r.cs_tab, hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + data]); }
        u.b_dend += data;
    }
    u.b_raw = u.b_dend;
    u.b_last = u.b_dend;
    if u.length == 0 { u.body_done = true; }
    return true;
}
