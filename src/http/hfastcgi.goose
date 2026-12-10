// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_fastcgi_module on the upstream engine (UpCtx.module UM_FASTCGI): the request is a BEGIN_REQUEST
// record, the PARAMS records (fastcgi_param, then the request headers as HTTP_*), and the body as STDIN records
// (framed by up_send, u.sfc). The response records are decoded in place: STDOUT bytes are moved together at the
// start of the buffer (the header lines, then the body), STDERR is logged, END_REQUEST ends the body.
import std;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hcharset;
import http.hproxy;
import conf.inet;
import conf.http_conf;
import conf.http_upstream;
import upstream.ucodec;
import upstream.uengine;
import http.huwsgi;
import conf.http_cgi;

let FC_STDIN = 5;
let FC_STDOUT = 6;
let FC_STDERR = 7;
let FC_END = 3;
let FC_PARAMS = 4;

var fc_buf: u8[>..<] = [];
var fc_p: u8[>..<] = [];
var fc_val: u8[>..<] = [];

// ngx_http_fastcgi_eval for "fastcgi_pass" with variables: 0, or 500
fn fc_eval(r: Req&, u: UpCtx&) -> i64 {
    let F .= hc_locs[u.loc].fc;
    u.res_vars = F.vars;
    u.res_ub = F.ub;
    u.res_unix = F.unix;
    if !F.vars { return 0; }
    fc_val.clear();
    http_eval_cv(r, F.cv, fc_val);
    var url: u8[>..] = [];
    url.append(fc_val);
    var iu = InUrl {};
    if !in_parse_url(url[..], false, iu) {
        hl_req_error(r, 4, -1, str(iu.err, " in upstream \"", url, "\""));
        return 500;
    }
    u.res_unix = iu.fam == 1;
    u.res_host = rq_add(r, url[iu.h_start..iu.h_end]);
    u.res_no_port = iu.no_port;
    u.res_port = if iu.no_port { 0 } else { iu.port };
    return 0;
}

fn fc_len(out: u8[>..<]&, n: i64) {
    if n > 127 {
        out.push((((n >> 24) & 0x7f) | 0x80) as u8);
        out.push(((n >> 16) & 255) as u8);
        out.push(((n >> 8) & 255) as u8);
        out.push((n & 255) as u8);
    } else { out.push(n as u8); }
}

fn fc_header(out: u8[>..<]&, typ: i64, len: i64, padn: i64) {
    out.append([1, typ as u8, 0, 1, ((len >> 8) & 255) as u8, (len & 255) as u8, padn as u8, 0]);
}

// ngx_http_fastcgi_create_request
fn fc_create_request(r: Req&, u: UpCtx&) -> bool {
    let F .= hc_locs[u.loc].fc;
    // the params (with the default HTTP_HOST), then the request headers no HTTP_* param names (http/huwsgi.goose)
    cg_collect(r, u, F.params_start, F.params_n, F.host_cv, F.u.pass_request_headers);
    fc_p.clear();
    for &v in cg_vars {
        // a param's name length is one byte ((u_char) key_len in NGINX), a header's may take four
        if v.param { fc_p.push((v.kl & 255) as u8); } else { fc_len(fc_p, v.kl); }
        fc_len(fc_p, v.vl);
        fc_p.append(cg_kv[v.ks..v.ks + v.kl]);
        fc_p.append(cg_kv[v.vs..v.vs + v.vl]);
    }
    if fc_p.len > 65535 {
        hl_req_error(r, 2, -1, str("fastcgi request record is too big: ", fc_p.len));
        return false;
    }
    let padn = (8 - fc_p.len % 8) % 8;
    fc_buf.clear();
    // BEGIN_REQUEST: role responder, FCGI_KEEP_CONN with fastcgi_keep_conn
    fc_header(fc_buf, 1, 8, 0);
    fc_buf.append([0, 1, if F.keep_conn { 1 } else { 0 }, 0, 0, 0, 0, 0]);
    fc_header(fc_buf, FC_PARAMS, fc_p.len, padn);
    fc_buf.append(fc_p);
    for k in padn { fc_buf.push(0); }
    fc_header(fc_buf, FC_PARAMS, 0, 0);
    u.head_req = r.method == M_HEAD;
    u.sch = false;
    u.send_body = F.u.pass_request_body && u.has_body;
    u.sfc = u.send_body;
    if !u.send_body { fc_header(fc_buf, FC_STDIN, 0, 0); }
    u.rq_len = 0;
    hn_grow(u.rq_off, u.rq_cap, fc_buf.len);
    hn_mem.items[u.rq_off..u.rq_off + fc_buf.len].move_from(fc_buf[..]);
    u.rq_len = fc_buf.len;
    u.rq_pos = 0;
    return true;
}

// The STDERR text as NGINX logs it (trailing CR, LF, "." and spaces dropped); true when fastcgi_catch_stderr matches.
fn fc_stderr(r: Req&, u: UpCtx&, msg: const u8[:], action: const u8[:]) -> bool {
    var e = msg.len;
    while e > 1 && (msg[e - 1] == 10 || msg[e - 1] == 13 || msg[e - 1] == '.' || msg[e - 1] == ' ') { e--; }
    let m = msg[..e];
    up_log(r, 4, -1, str("FastCGI sent in stderr: \"", m, "\""), action);
    let F .= hc_locs[u.loc].fc;
    for i in F.catch_n {
        let pat = hs(up_names[F.catch_start + i]);
        if pat.len > 0 && hp_find(m, pat) >= 0 { return true; }
    }
    return false;
}

fn hp_find(s: const u8[:], p: const u8[:]) -> i64 {
    var i = 0;
    while i + p.len <= s.len {
        if s[i..i + p.len] == p { return i; }
        i++;
    }
    return -1;
}

// A record header at hn_mem[at..at+8]: 0 ok, or -1 after logging (ngx_http_fastcgi_process_record)
fn fc_record(r: Req&, u: UpCtx&, at: i64, action: const u8[:]) -> i64 {
    let h = hn_mem.items[at..at + 8];
    if h[0] != 1 { up_log(r, 4, -1, str("upstream sent unsupported FastCGI protocol version: ", h[0] as i64), action); return -1; }
    let t = h[1] as i64;
    if t != FC_STDOUT && t != FC_STDERR && t != FC_END {
        up_log(r, 4, -1, str("upstream sent invalid FastCGI record type: ", t), action);
        return -1;
    }
    if h[2] != 0 { up_log(r, 4, -1, str("upstream sent unexpected FastCGI request id high byte: ", h[2] as i64), action); return -1; }
    if h[3] != 1 { up_log(r, 4, -1, str("upstream sent unexpected FastCGI request id low byte: ", h[3] as i64), action); return -1; }
    u.fc_type = t;
    u.fc_len = ((h[4] as i64) << 8) | (h[5] as i64);
    u.fc_pad = h[6] as i64;
    return 0;
}

// ngx_http_fastcgi_process_header: the records read so far are decoded (STDOUT to [0, fc_out)), then the header
// lines are parsed from there. UC_OK (u.hdr_end), UC_AGAIN, or -3 (invalid header).
fn fc_parse_head(r: Req&, u: UpCtx&) -> i64 {
    let act = "reading response header from upstream";
    var p = u.fc_out;
    let e = u.b_last;
    var bad = false;
    var stop = 0;       // a record that may only follow a complete head: left undecoded for the body filter
    while p < e && !bad {
        if u.fc_st == 0 {
            if e - p < 8 { break; }
            if fc_record(r, u, u.b_off + p, act) != 0 { return -3; }
            if u.fc_type == FC_END { stop = 1; break; }
            if u.fc_type == FC_STDOUT && u.fc_len == 0 { stop = 2; break; }
            p += 8;
            u.fc_st = if u.fc_len > 0 { 1 } else { 2 };
            continue;
        }
        if u.fc_st == 1 {
            var k = e - p;
            if k > u.fc_len { k = u.fc_len; }
            if u.fc_type == FC_STDERR {
                var msg: u8[>..] = [];
                msg.append(hn_mem.items[u.b_off + p..u.b_off + p + k]);
                if fc_stderr(r, u, msg, act) { bad = true; }
            } else {
                if p != u.fc_out { hn_mem.items[u.b_off + u.fc_out..u.b_off + u.fc_out + k].move_from(hn_mem.items[u.b_off + p..u.b_off + p + k]); }
                u.fc_out += k;
            }
            p += k;
            u.fc_len -= k;
            if u.fc_len == 0 { u.fc_st = 2; }
            continue;
        }
        var k = e - p;
        if k > u.fc_pad { k = u.fc_pad; }
        p += k;
        u.fc_pad -= k;
        if u.fc_pad == 0 { u.fc_st = 0; }
    }
    // what is not decoded yet follows the decoded bytes
    let rest = e - p;
    if rest > 0 && p != u.fc_out { hn_mem.items[u.b_off + u.fc_out..u.b_off + u.fc_out + rest].move_from(hn_mem.items[u.b_off + p..u.b_off + e]); }
    u.b_last = u.fc_out + rest;
    if bad { return -3; }
    let b = hn_mem.items[u.b_off..u.b_off + u.fc_out];
    var t .= up_tmp;
    t.pos = 0;
    t.state = 0;
    t.invalid_header = false;
    loop {
        let hr = hp_header_line(t, b, true);
        if hr == P_OK { continue; }
        if hr == P_DONE { break; }
        if hr == P_AGAIN {
            if stop == 1 { up_log(r, 4, -1, "upstream sent unexpected FastCGI record: 3", act); return -3; }
            if stop == 2 { up_log(r, 4, -1, "upstream prematurely closed FastCGI stdout", act); return -3; }
            return UC_AGAIN;
        }
        // hval_end is where the parser stopped, inside b; clamped in case a state left it from another buffer
        let he = if t.hval_end < b.len { t.hval_end } else { b.len - 1 };
        let hs0 = if t.hname_start <= he { t.hname_start } else { he };
        var x: u8[>..] = [];
        format_int(x, b[he], 16, 2, '0');
        up_log(r, 4, -1, str("upstream sent invalid header: \"", b[hs0..he], "\\x", x, "...\""), act);
        return -3;
    }
    u.hdr_end = t.pos;
    u.http09 = false;
    u.conn_close = false;
    u.head = rq_add_copy(r, b[..u.hdr_end]);
    u.status_off = 0;
    u.status_len = 0;
    return UC_OK;
}

// The header handlers, then the status of a FastCGI response (Status, or 302 with Location, or 200)
fn fc_parse_headers(r: Req&, u: UpCtx&) -> i64 {
    let rc = px_parse_headers(r, u);
    if rc != 0 { return rc; }
    var st = -1;
    var loc = false;
    for &l in px_lines {
        if l.drop { continue; }
        if l.kind == PH_STATUS && st == -1 {
            let v = px_line_val(r, u, l);
            let n = if v.len >= 3 { ngx_atoi(v[..3]) } else { -1 };
            if n == -1 {
                up_log(r, 4, -1, str("upstream sent invalid status \"", v, "\""), "reading response header from upstream");
                return -3;
            }
            st = n;
            if v.len > 3 { u.status_off = l.vs; u.status_len = l.ve - l.vs; }
        }
        if l.kind == PH_LOCATION { loc = true; }
    }
    u.status_n = if st >= 0 { st } else if loc { 302 } else { 200 };
    if u.st[u.cur].status == 0 { u.st[u.cur].status = u.status_n; }
    u.chunked = false;
    u.keepalive = false;
    u.conn_close = false;
    return 0;
}

// ngx_http_fastcgi_input_filter_init: the decoded body bytes after the head are data
fn fc_input_init(u: UpCtx&) {
    // the body bytes decoded with the head go through the filter first (Content-Length is checked there)
    u.fc_pre = u.fc_out - u.b_dend;
    u.b_raw = u.fc_out;
    u.length = if hc_locs[u.loc].fc.keep_conn { 8 } else { -1 };
    u.fc_rest = if u.status_n == 204 || u.status_n == 304 { 0 } else if u.head_req { -2 } else { u.clen };
}

// ngx_http_fastcgi_input_filter / non_buffered_filter over the raw bytes [b_raw, b_last)
fn fc_filter(r: Req&, u: UpCtx&) -> bool {
    let act = if up_head_filter && !u.buffering { "reading response header from upstream" } else { "reading upstream" };
    var p = u.b_raw;
    let e = u.b_last;
    var done = false;
    if u.fc_pre > 0 {
        var d = u.fc_pre;
        u.fc_pre = 0;
        if u.fc_rest == -2 { u.fc_rest = u.clen; }
        if u.fc_rest == 0 || (u.fc_rest > 0 && d > u.fc_rest) {
            up_log(r, 5, -1, "upstream sent more data than specified in \"Content-Length\" header", act);
            d = if u.fc_rest > 0 { u.fc_rest } else { 0 };
            done = true;
        }
        if r.cs_tab >= 0 && u.cc.tfd < 0 { cs_inplace(r.cs_tab, hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + d]); }
        u.b_dend += d;
        if u.fc_rest > 0 { u.fc_rest -= d; }
    }
    u.st[u.cur].response_length += e - p;
    while !done {
        if u.fc_st == 0 {
            if e - p < 8 { break; }
            if fc_record(r, u, u.b_off + p, act) != 0 { return false; }
            p += 8;
            u.fc_st = if u.fc_len > 0 { 1 } else { 2 };
            continue;
        }
        if u.fc_st == 1 {
            var k = e - p;
            if k > u.fc_len { k = u.fc_len; }
            if k == 0 { break; }
            if u.fc_type == FC_STDERR {
                var msg: u8[>..] = [];
                msg.append(hn_mem.items[u.b_off + p..u.b_off + p + k]);
                fc_stderr(r, u, msg, act);
            } else if u.fc_type == FC_STDOUT {
                var d = k;
                if u.fc_rest == -2 { u.fc_rest = u.clen; }
                if u.fc_rest == 0 || (u.fc_rest > 0 && d > u.fc_rest) {
                    up_log(r, 5, -1, "upstream sent more data than specified in \"Content-Length\" header", act);
                    d = if u.fc_rest > 0 { u.fc_rest } else { 0 };
                    done = true;
                }
                if d > 0 {
                    if p != u.b_dend { hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + d].move_from(hn_mem.items[u.b_off + p..u.b_off + p + d]); }
                    if r.cs_tab >= 0 && u.cc.tfd < 0 { cs_inplace(r.cs_tab, hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + d]); }
                    u.b_dend += d;
                    if u.fc_rest > 0 { u.fc_rest -= d; }
                }
                if done { break; }
            }
            p += k;
            u.fc_len -= k;
            if u.fc_len == 0 { u.fc_st = 2; }
            continue;
        }
        if u.fc_type == FC_END {
            if u.fc_rest > 0 {
                up_log(r, 4, -1, "upstream prematurely closed FastCGI request", act);
                u.err = true;
                u.eof = true;
                u.length = u.fc_rest;
                u.b_raw = u.b_dend;
                u.b_last = u.b_dend;
                return true;
            }
            if p + u.fc_pad <= e {
                // excess data after the request end: the connection is not kept
                u.keepalive = p + u.fc_pad == e;
                done = true;
                break;
            }
            u.fc_pad -= e - p;
            p = e;
            break;
        }
        if e - p == 0 && u.fc_pad > 0 { break; }
        var k = e - p;
        if k > u.fc_pad { k = u.fc_pad; }
        p += k;
        u.fc_pad -= k;
        if u.fc_pad == 0 { u.fc_st = 0; }
        if p == e && u.fc_st == 0 { break; }
    }
    if done {
        u.body_done = true;
        u.length = 0;
        u.b_raw = u.b_dend;
        u.b_last = u.b_dend;
        return true;
    }
    let rest = e - p;
    if rest > 0 && p != u.b_dend { hn_mem.items[u.b_off + u.b_dend..u.b_off + u.b_dend + rest].move_from(hn_mem.items[u.b_off + p..u.b_off + e]); }
    u.b_raw = u.b_dend;
    u.b_last = u.b_dend + rest;
    return true;
}

// $fastcgi_script_name, $fastcgi_path_info (ngx_http_fastcgi_split)
fn fc_var(r: Req&, id: i64, out: u8[>..<]&) -> bool {
    let F .= hc_locs[r.loc].fc;
    let uri = rq_s(r, r.uri);
    var ss = 0;
    var se = uri.len;
    var ps = 0;
    var pe = 0;
    if F.has_split {
        var ov: i32[9] = [0; 9];
        if re_match(F.split, uri, ov) >= 0 {
            if ov[2] >= 0 { ss = ov[2] as i64; se = ov[3] as i64; } else { ss = 0; se = 0; }
            if ov[4] >= 0 { ps = ov[4] as i64; pe = ov[5] as i64; }
        }
    }
    if id == V_FASTCGI_PATH_INFO { out.append(uri[ps..pe]); return true; }
    out.append(uri[ss..se]);
    if se > ss && uri[se - 1] == '/' && F.has_index { out.append(hs(F.index)); }
    return true;
}
