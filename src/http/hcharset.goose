// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_charset_filter_module, request side: the response charset ("; charset=" of Content-Type) and
// recoding of static files through a charset_map table.
import std;
import core.sys;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hlog;
import http.hfile;
import http.hout;
import http.hmods;
import conf.http_conf;
import conf.http_charset;
import http.hvar;

let CS_DEFAULT_TYPES = ["text/html", "text/xml", "text/plain", "text/vnd.wap.wml", "application/javascript", "application/rss+xml"];

// ngx_http_test_content_type against charset_types
fn cs_type_ok(ct: const u8[:], L: HLoc&) -> bool {
    if L.cs_types_n == 0 {
        for t in CS_DEFAULT_TYPES { if hp_ieq(ct, t) { return true; } }
        return false;
    }
    for k in L.cs_types_n {
        let t = hs(cs_types[L.cs_types_start + k]);
        if t == "*" { return true; }
        if ct.len == t.len {
            var eq = true;
            for c, i in ct { if hp_lower(c) != hp_lower(t[i]) { eq = false; break; } }
            if eq { return true; }
        }
    }
    return false;
}

// ngx_http_charset_header_filter. A content type that came with parameters (an upstream's "text/html; charset=x")
// is split as ngx_http_upstream_copy_content_type does: its charset is the source charset.
fn cs_filter(r: Req&) {
    r.cs_tab = -1;
    if r.o_ctype.len == 0 { return; }
    let L .= hc_locs[r.loc];
    let xover = r.o_xcharset.len > 0;   // X-Accel-Charset (headers_out.override_charset): the destination charset
    if !xover && L.cs_charset < 0 && !L.cs_has_var { return; }
    var ct: u8[>..<] = [];
    ct.append(rq_s(r, r.o_ctype));
    var type_len = ct.len;
    var ucs_s = 0;
    var ucs_e = 0;
    var p = 0;
    while p < ct.len {
        if ct[p] != ';' { p++; continue; }
        if type_len == ct.len { type_len = p; }
        p++;
        while p < ct.len && ct[p] == ' ' { p++; }
        if p >= ct.len { break; }
        if ct.len - p >= 8 && hp_ieq(ct[p..p + 8], "charset=") { ucs_s = p + 8; ucs_e = ct.len; break; }
    }
    var has_resp_cs = r.o_charset.len > 0 || ucs_e > ucs_s;
    var name: u8[>..<] = [];
    var dest = L.cs_charset;
    if xover {
        name.append(rq_s(r, r.o_xcharset));
        dest = cs_lookup(name);
        if dest < 0 { hl_req_error(r, 4, -1, str("unknown charset \"", name, "\" to override")); return; }
    } else if L.cs_has_var {
        http_eval_cv(r, L.cs_var, name);
        if name.len == 0 { return; }
        dest = cs_lookup(name);
    } else {
        name.append(hs(cs_names_raw[dest]));
    }
    if xover { }
    else if has_resp_cs {
        if !L.cs_override { return; }
    } else if !cs_type_ok(ct[..type_len], L) {
        return;
    }
    var src = L.cs_source;
    if ucs_e > ucs_s { src = cs_lookup(ct[ucs_s..ucs_e]); if src < 0 { return; } }
    else if r.o_charset.len > 0 { src = -1; }
    if dest >= 0 && src >= 0 && src != dest {
        // a coded body is not recoded, and its charset is left alone (source_charset != charset)
        for &h in ohs(r) { if h.on && h.val.len > 0 && hp_ieq(rq_s(r, h.key), "content-encoding") { return; } }
        let mi = cs_find_map(src, dest);
        if mi < 0 { return; }
        let streamed = rc_of(r).up >= 0;
        if cs_maps[mi].expand && streamed { return; }      // proxied bodies are recoded in place: same length only
        r.cs_tab = mi;
        if cs_maps[mi].expand { r.o_clen = -1; }      // the length changes: no Content-Length, no ranges
    }
    if type_len != ct.len { r.o_ctype = rq_add(r, ct[..type_len]); }
    r.o_charset = rq_add(r, name);
}

// Same-length recoding in place (a proxied body as it is decoded).
fn cs_inplace(mi: i64, d: u8[:]) {
    let tab = cs_maps[mi].tab;
    for i in d.len { d[i] = cs_bytes[tab + (d[i] as i64) * 5 + 1]; }
}

fn cs_recode(mi: i64, src: const u8[:], out: u8[>..<]&) {
    let tab = cs_maps[mi].tab;
    for c in src {
        let e = tab + (c as i64) * 5;
        let n = cs_bytes[e];
        for k in n { out.push(cs_bytes[e + 1 + k]); }
    }
}

var cs_tmp: u8[>..<] = [];

fn cs_read(f: HFile&, a: i64, b: i64) {
    cs_tmp.clear();
    if f.ent >= 0 { cs_tmp.append(hf_data(f)[a..b]); return; }
    cs_tmp.resize(b - a, 0);
    var got: i64 = 0;
    while got < b - a {
        let n = hio_pread(f.fd, cs_tmp[got..], f.base + a + got);
        if n <= 0 { break; }
        got += n;
    }
}

// The body of a static file recoded through r.cs_tab (in place of ho_file_body): ranges of a same-length
// recoding, or the whole file.
fn cs_file_body(r: Req&, f: HFile&) {
    if r.header_only || r.method == M_HEAD { if f.fd >= 0 { io_close(f.fd); f.fd = -1; } return; }
    let mi = r.cs_tab;
    if r.o_status == 206 && ho_rng.len > 0 {
        let multi = ho_rng.len > 1;
        for &g in ho_rng {
            if multi {
                ho_buf.append(ho_bhdr);
                format(ho_buf, g.start, "-", g.end - 1, "/", f.size, "\r\n\r\n");
            }
            cs_read(f, g.start, g.end);
            cs_recode(mi, cs_tmp, ho_buf);
        }
        if multi { ho_buf.append(ho_btail); }
    } else {
        cs_read(f, 0, f.size);
        cs_recode(mi, cs_tmp, ho_buf);
    }
    if f.fd >= 0 { io_close(f.fd); f.fd = -1; }
}
