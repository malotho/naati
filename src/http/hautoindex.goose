// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_autoindex_module: directory listings in the html, xml, json and jsonp formats, byte for byte.
import std;
import core.sys;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hmods;
import conf.http_conf;
import conf.http_misc;

extern fn hio_readdir(path: const u8[:], out: u8[>..]&) -> i32;
extern fn hio_lstat(path: const u8[:], out: FileStat&) -> i32;

struct AiEnt { off: i64, len: i64, dir: bool, file: bool, mtime: i64, size: i64 }
var ai_names: u8[>..<] = [];
var ai_ents: AiEnt[>..<] = [];
var ai_body: u8[>..<] = [];

let AI_NAME_LEN = 50;
let AI_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn ai_name(e: AiEnt) -> u8[:] { return ai_names[e.off..e.off + e.len]; }

// ngx_http_autoindex_cmp_entries: directories first, then by name (bytes)
fn ai_less(a: AiEnt, b: AiEnt) -> bool {
    if a.dir != b.dir { return a.dir; }
    let x = ai_name(a);
    let y = ai_name(b);
    let n = if x.len < y.len { x.len } else { y.len };
    for i in n { if x[i] != y[i] { return x[i] < y[i]; } }
    return x.len < y.len;
}

fn ai_escape_html(out: u8[>..<]&, s: const u8[:]) -> i64 {
    var n = 0;
    for ch in s {
        if ch == '<' { out.append("&lt;"); n++; }
        else if ch == '>' { out.append("&gt;"); n++; }
        else if ch == '&' { out.append("&amp;"); n++; }
        else if ch == '"' { out.append("&quot;"); n++; }
        else { out.push(ch); }
    }
    return n;
}

fn ai_needs_html(s: const u8[:]) -> bool {
    for ch in s { if ch == '<' || ch == '>' || ch == '&' || ch == '"' { return true; } }
    return false;
}

// ngx_escape_uri(NGX_ESCAPE_URI_COMPONENT)
let AI_ESC_COMPONENT: u32[8] = [0xffffffff, 0xfc009fff, 0x78000001, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
fn ai_escape_component(out: u8[>..<]&, s: const u8[:]) {
    let hex = "0123456789ABCDEF";
    for ch in s {
        if (AI_ESC_COMPONENT[ch >> 5] & ((1 as u32) << (ch & 31))) != 0 {
            out.push('%'); out.push(hex[ch >> 4]); out.push(hex[ch & 15]);
        } else { out.push(ch); }
    }
}

// ngx_escape_json
fn ai_escape_json(out: u8[>..<]&, s: const u8[:]) {
    for ch in s {
        if ch == 92 || ch == '"' { out.push(92); out.push(ch); continue; }
        if ch > 0x1f { out.push(ch); continue; }
        out.push(92);
        if ch == 10 { out.push('n'); }
        else if ch == 13 { out.push('r'); }
        else if ch == 9 { out.push('t'); }
        else if ch == 8 { out.push('b'); }
        else if ch == 12 { out.push('f'); }
        else {
            out.append("u00");
            out.push('0' + (ch >> 4));
            let lo = ch & 0xf;
            out.push(if lo < 10 { '0' + lo } else { 'A' + lo - 10 });
        }
    }
}

fn ai_pad_int(out: u8[>..<]&, v: i64, width: i64) {
    var t: u8[..24] = [];
    format(t, v);
    for _ in width - t.len { out.push(' '); }
    out.append(t);
}

fn ai_html(r: Req&) {
    let L .= hc_locs[r.loc];
    var uri: u8[>..<] = [];
    uri.append(rq_s(r, r.uri));
    let b .= ai_body;
    let utf8 = hp_ieq(rq_s(r, r.o_charset), "utf-8");
    b.append("<html>\r\n<head><title>Index of ");
    ai_escape_html(b, uri);
    b.append("</title></head>\r\n<body>\r\n<h1>Index of ");
    ai_escape_html(b, uri);
    b.append("</h1><hr><pre><a href=\"../\">../</a>\r\n");
    for &e in ai_ents {
        let name = ai_name(e);
        b.append("<a href=\"");
        ai_escape_component(b, name);
        if e.dir { b.push('/'); }
        b.append("\">");
        // the name is cut to 50 characters (47 and "..>"): UTF-8 characters when the response charset is utf-8
        var len = if utf8 { ai_utf8_length(name) } else { name.len };
        if len > AI_NAME_LEN {
            let nb = if len != name.len { ai_utf8_prefix(name, AI_NAME_LEN - 3) } else { AI_NAME_LEN - 3 };
            ai_escape_html(b, name[..nb]);
            b.append("..&gt;</a>");
        } else {
            ai_escape_html(b, name);
            if e.dir && AI_NAME_LEN - len > 0 { b.push('/'); len++; }
            b.append("</a>");
            for _ in AI_NAME_LEN - len { b.push(' '); }
        }
        b.push(' ');
        let shift = if L.ai_localtime { (ht_gmtoff / 60) * 60 } else { 0 };
        let t = e.mtime + shift;
        let days = div_euclid(t, 86400);
        let secs = t - days * 86400;
        let y, mo, d = ht_civil(days);
        ht_two(b, d);
        b.push('-');
        b.append(AI_MONTHS[mo - 1]);
        b.push('-');
        format(b, y, " ");
        ht_two(b, secs / 3600);
        b.push(':');
        ht_two(b, (secs % 3600) / 60);
        b.push(' ');
        if L.ai_exact {
            if e.dir { b.append("                  -"); } else { ai_pad_int(b, e.size, 19); }
        } else if e.dir {
            b.append("      -");
        } else {
            let length = e.size;
            var size = length;
            var scale: u8 = 0;
            if length > 1024 * 1024 * 1024 - 1 {
                size = length / (1024 * 1024 * 1024);
                if length % (1024 * 1024 * 1024) > 1024 * 1024 * 1024 / 2 - 1 { size++; }
                scale = 'G';
            } else if length > 1024 * 1024 - 1 {
                size = length / (1024 * 1024);
                if length % (1024 * 1024) > 1024 * 1024 / 2 - 1 { size++; }
                scale = 'M';
            } else if length > 9999 {
                size = length / 1024;
                if length % 1024 > 511 { size++; }
                scale = 'K';
            }
            if scale != 0 { ai_pad_int(b, size, 6); b.push(scale); } else { b.push(' '); ai_pad_int(b, size, 6); }
        }
        b.append("\r\n");
    }
    b.append("</pre><hr></body>\r\n</html>\r\n");
}

fn ai_json(cb: const u8[:], jsonp: bool) {
    let b .= ai_body;
    if jsonp {
        b.append("/* callback */\r\n");
        b.append(cb);
        b.push('(');
    }
    b.push('[');
    for &e in ai_ents {
        b.append("\r\n{ \"name\":\"");
        ai_escape_json(b, ai_name(e));
        b.append("\", \"type\":\"");
        b.append(if e.dir { "directory" } else if e.file { "file" } else { "other" });
        b.append("\", \"mtime\":\"");
        ht_http_date(b, e.mtime);
        if e.file { format(b, "\", \"size\":", e.size); } else { b.push('"'); }
        b.append(" },");
    }
    if ai_ents.len > 0 { b.pop(); }
    b.append("\r\n]");
    if jsonp { b.append(");"); }
}

fn ai_xml() {
    let b .= ai_body;
    b.append("<?xml version=\"1.0\"?>\r\n<list>\r\n");
    for &e in ai_ents {
        let ty = if e.dir { "directory" } else if e.file { "file" } else { "other" };
        b.push('<');
        b.append(ty);
        b.append(" mtime=\"");
        let days = div_euclid(e.mtime, 86400);
        let secs = e.mtime - days * 86400;
        let y, mo, d = ht_civil(days);
        format_int(b, y, 10, 4, ' ');
        b.push('-'); ht_two(b, mo);
        b.push('-'); ht_two(b, d);
        b.push('T'); ht_two(b, secs / 3600);
        b.push(':'); ht_two(b, (secs % 3600) / 60);
        b.push(':'); ht_two(b, secs % 60);
        b.push('Z');
        if e.file { format(b, "\" size=\"", e.size); }
        b.append("\">");
        ai_escape_html(b, ai_name(e));
        b.append("</");
        b.append(ty);
        b.append(">\r\n");
    }
    b.append("</list>\r\n");
}

// ngx_http_autoindex_handler
fn ai_handler(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if !L.ai_on { return RC_DECLINED; }
    if r.uri.len == 0 || rq_s(r, r.uri)[r.uri.len - 1] != '/' { return RC_DECLINED; }
    if (r.method & (M_GET | M_HEAD)) == 0 { return RC_DECLINED; }
    let drc = hn_discard_body(r);
    if drc != 0 { return drc; }
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    if path.len > 1 { path.pop(); }
    var format = L.ai_format;
    var cb: u8[>..<] = [];
    if format == AI_JSONP {
        var vs: i64 = 0;
        var ve: i64 = 0;
        if hv_arg(rq_s(r, r.args), "callback", vs, ve) { cb.append(rq_s(r, r.args)[vs..ve]); }
        if cb.len > 128 {
            hl_req_error(r, 7, -1, str("client sent too long callback name: \"", cb, "\""));
            return 400;
        }
        for ch in cb {
            let c = ch | 0x20;
            if (c >= 'a' && c <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' { continue; }
            hl_req_error(r, 7, -1, str("client sent invalid callback name: \"", cb, "\""));
            return 400;
        }
        if cb.len == 0 { format = AI_JSON; }
    }
    var list: u8[>..] = [];
    let orc = hio_readdir(path, list);
    if orc != 0 {
        let e = -(orc as i64);
        var rc = 500;
        if e == E_NOENT || e == E_NOTDIR || e == E_NAMETOOLONG { rc = 404; } else if e == E_ACCES { rc = 403; }
        hl_req_error(r, if rc == 500 { 3 } else { 4 }, e, str("opendir() \"", path, "\" failed"));
        return rc;
    }
    r.o_status = 200;
    r.o_ctype = rq_add(r, if format == AI_JSON { "application/json" } else if format == AI_JSONP { "application/javascript" }
                          else if format == AI_XML { "text/xml" } else { "text/html" });
    if format == AI_XML { r.o_charset = rq_add(r, "utf-8"); }
    var done = false;
    let hrc = hm_send_header(r, done);
    if done { return hrc; }
    // the entries: hidden names are skipped; a link that cannot be followed is listed as itself
    ai_names.clear();
    ai_ents.clear();
    ai_names.append(list);
    var s = 0;
    var file: u8[>..<] = [];
    while s < ai_names.len {
        var e = s;
        while ai_names[e] != 0 { e++; }
        let off = s;
        let len = e - s;
        s = e + 1;
        if len == 0 || ai_names[off] == '.' { continue; }
        file.clear();
        file.append(path);
        if path.len != 1 || path[0] != '/' { file.push('/'); }
        file.append(ai_names[off..off + len]);
        var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
        let src = io_stat(file, st);
        if src != 0 {
            let err = -(src as i64);
            if err != E_NOENT && err != E_LOOP {
                hl_req_error(r, 3, err, str("stat() \"", file, "\" failed"));
                if err == E_ACCES { continue; }
                return RC_ERROR;
            }
            let lrc = hio_lstat(file, st);
            if lrc != 0 {
                hl_req_error(r, 3, -(lrc as i64), str("lstat() \"", file, "\" failed"));
                return RC_ERROR;
            }
        }
        let ty = st.mode & 0xF000;
        ai_ents.push(AiEnt { off: off, len: len, dir: ty == 0x4000, file: ty == 0x8000, mtime: div_euclid(st.mtime_ns, 1000000000),
                             size: st.size });
    }
    if ai_ents.len > 1 { sort(ai_ents[..]) { a, b => ai_less(a, b) }; }
    ai_body.clear();
    if format == AI_JSON { ai_json(cb, false); }
    else if format == AI_JSONP { ai_json(cb, true); }
    else if format == AI_XML { ai_xml(); }
    else { ai_html(r); }
    hm_send_body(r, ai_body);
    return RC_OK;
}

// ngx_utf8_decode at s[p..]: the number of bytes of a valid sequence, 0 when invalid or cut short.
fn ai_utf8_seq(s: const u8[:], p: i64) -> i64 {
    let u = s[p];
    var len = 0;
    if u >= 0xf8 { return 0; }
    else if u >= 0xf0 { len = 3; }
    else if u >= 0xe0 { len = 2; }
    else if u >= 0xc2 { len = 1; }
    else { return 0; }
    if s.len - p - 1 < len { return 0; }
    for k in len { if s[p + 1 + k] < 0x80 { return 0; } }
    return len + 1;
}

// ngx_utf8_length: characters, or the byte length when the text is not valid UTF-8.
fn ai_utf8_length(s: const u8[:]) -> i64 {
    var n = 0;
    var p = 0;
    while p < s.len {
        if s[p] < 0x80 { p++; n++; continue; }
        let k = ai_utf8_seq(s, p);
        if k == 0 { return s.len; }
        p += k;
        n++;
    }
    return n;
}

// The bytes of the first chars characters (ngx_utf8_cpystrn).
fn ai_utf8_prefix(s: const u8[:], chars: i64) -> i64 {
    var p = 0;
    var n = 0;
    while p < s.len && n < chars {
        if s[p] < 0x80 { p++; n++; continue; }
        let k = ai_utf8_seq(s, p);
        if k == 0 { break; }
        p += k;
        n++;
    }
    return p;
}
