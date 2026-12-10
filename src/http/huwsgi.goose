// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_uwsgi_module on the upstream engine (UpCtx.module UM_UWSGI), and what it shares with
// ngx_http_scgi_module (UM_SCGI, http/hscgi.goose): the pass evaluation, the request variables (the params, the
// default HTTP_HOST param, then the request headers as HTTP_* with repeated names joined), and the response, which
// for both is an optional HTTP status line followed by CGI header lines (Status, Location) and the raw body.
// The uwsgi request is one packet: modifier1, the 16-bit little-endian packet length, modifier2, then each
// variable as a 16-bit length and key, a 16-bit length and value, then uwsgi_string; the body follows as is.
import std;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hproxy;
import http.hfastcgi;
import http.hproxy2;
import conf.inet;
import conf.http_conf;
import conf.http_upstream;
import conf.http_cgi;
import upstream.ucodec;
import upstream.uengine;
import upstream.ucache;

fn um_cgi(u: UpCtx&) -> bool { return u.module == UM_UWSGI || u.module == UM_SCGI; }

fn cg_g(u: UpCtx&) -> CgLoc& {
    if u.module == UM_UWSGI { return hc_locs[u.loc].uw; }
    return hc_locs[u.loc].sc;
}

// u->schema in "upstream: ..." log text
fn cg_schema(u: UpCtx&) -> u8[:] {
    if u.module == UM_SCGI { return "scgi://"; }
    return if u.ssl_on { "suwsgi://" } else { "uwsgi://" };
}

var cg_val: u8[>..<] = [];

// ngx_http_uwsgi_eval / ngx_http_scgi_eval for a pass with variables: 0, or 500
fn cg_eval(r: Req&, u: UpCtx&) -> i64 {
    let G .= cg_g(u);
    u.res_vars = G.vars;
    u.res_ub = G.ub;
    u.res_unix = G.unix;
    u.ssl_on = G.ssl && !G.vars;
    if !G.vars { return 0; }
    cg_val.clear();
    http_eval_cv(r, G.cv, cg_val);
    var url: u8[>..] = [];
    url.append(cg_val);
    var add = 0;
    if u.module == UM_UWSGI {
        if url.len > 8 && up_ieq(url[..8], "uwsgi://") { add = 8; }
        else if url.len > 9 && up_ieq(url[..9], "suwsgi://") { add = 9; u.ssl_on = true; }
    }
    let rest = url[add..];
    var iu = InUrl {};
    if !in_parse_url(rest, false, iu) {
        hl_req_error(r, 4, -1, str(iu.err, " in upstream \"", rest, "\""));
        return 500;
    }
    u.res_unix = iu.fam == 1;
    u.res_host = rq_add(r, rest[iu.h_start..iu.h_end]);
    u.res_no_port = iu.no_port;
    u.res_port = if iu.no_port { 0 } else { iu.port };
    return 0;
}

// ---- the request variables (ngx_http_<module>_create_request, both passes) ----
// cg_vars: key [ks, ks + kl) and value [vs, vs + vl) in cg_kv; param: from <prefix>_param (else a request header)
struct CgKv { ks: i64, kl: i64, vs: i64, vl: i64, param: bool }
var cg_kv: u8[>..<] = [];
var cg_vars: CgKv[>..<] = [];
struct CgHdr { ns: i64, nl: i64, vs: i64, vl: i64, skip: bool }
var cg_hb: u8[>..<] = [];
var cg_hl: CgHdr[>..<] = [];

fn cg_push(key: const u8[:], val: const u8[:], param: bool) {
    let ks = cg_kv.len;
    cg_kv.append(key);
    let vs = cg_kv.len;
    cg_kv.append(val);
    cg_vars.push(CgKv { ks: ks, kl: key.len, vs: vs, vl: val.len, param: param });
}

// The params (configured, then the default HTTP_HOST unless configured, plus cache revalidation headers when
// caching is enabled), then the request headers that no HTTP_* param (or cache header) names, each name's lines
// joined (ngx_http_link_multi_headers).
fn cg_collect(r: Req&, u: UpCtx&, ps: i64, pn: i64, host_cv: CVal, headers: bool) {
    cg_kv.clear();
    cg_vars.clear();
    var host_set = false;
    var ims_set = false;
    var inm_set = false;
    for i in pn {
        let p = cg_params[ps + i];
        let k = hs(p.key);
        if k.len == 9 && up_ieq(k, "HTTP_HOST") { host_set = true; }
        else if k.len == 22 && up_ieq(k, "HTTP_IF_MODIFIED_SINCE") { ims_set = true; }
        else if k.len == 18 && up_ieq(k, "HTTP_IF_NONE_MATCH") { inm_set = true; }
        if p.hdr_only { continue; }
        cg_val.clear();
        http_eval_cv(r, p.val, cg_val);
        if p.skip_empty && cg_val.len == 0 { continue; }
        cg_push(k, cg_val, true);
    }
    if !host_set {
        cg_val.clear();
        http_eval_cv(r, host_cv, cg_val);
        if cg_val.len > 0 { cg_push("HTTP_HOST", cg_val, true); }
    }
    let cached = u.cc.cacheable;
    if cached && u.cc.status == CS_EXPIRED && um_conf(u).cc.revalidate {
        if !ims_set && u.cc.last_modified != -1 {
            cg_val.clear();
            ht_http_date_raw(cg_val, u.cc.last_modified);
            cg_push("HTTP_IF_MODIFIED_SINCE", cg_val, true);
        }
        if !inm_set && u.cc.etag.len > 0 {
            cg_push("HTTP_IF_NONE_MATCH", rq_s(r, u.cc.etag), true);
        }
    }
    if !headers { return; }
    cg_hb.clear();
    cg_hl.clear();
    hv_headers(r) { hn, hval =>
        let ns = cg_hb.len;
        cg_hb.append(hn);
        let vs = cg_hb.len;
        cg_hb.append(hval);
        cg_hl.push(CgHdr { ns: ns, nl: hn.len, vs: vs, vl: hval.len, skip: false });
    };
    var key: u8[>..<] = [];
    for i in cg_hl.len {
        if cg_hl[i].skip { continue; }
        let name = cg_hb[cg_hl[i].ns..cg_hl[i].ns + cg_hl[i].nl];
        if cg_param_names(ps, pn, name, cached) { cg_hl[i].skip = true; continue; }
        cg_val.clear();
        cg_val.append(cg_hb[cg_hl[i].vs..cg_hl[i].vs + cg_hl[i].vl]);
        let sep: u8 = if up_ieq(name, "cookie") { ';' } else { ',' };
        for j in i + 1..cg_hl.len {
            if cg_hl[j].skip || !up_ieq(cg_hb[cg_hl[j].ns..cg_hl[j].ns + cg_hl[j].nl], name) { continue; }
            cg_hl[j].skip = true;
            cg_val.push(sep);
            cg_val.push(' ');
            cg_val.append(cg_hb[cg_hl[j].vs..cg_hl[j].vs + cg_hl[j].vl]);
        }
        key.clear();
        key.append("HTTP_");
        for ch in name { key.push(if ch >= 'a' && ch <= 'z' { ch - 32 } else if ch == '-' { '_' } else { ch }); }
        cg_push(key, cg_val, false);
    }
}

// A header named by an HTTP_* param (lowercase, "_" for "-"), the default HTTP_HOST and cache headers included
fn cg_param_names(ps: i64, pn: i64, name: const u8[:], cached: bool) -> bool {
    if up_ieq(name, "host") { return true; }
    if cached && (up_ieq(name, "if-modified-since") || up_ieq(name, "if-unmodified-since")
        || up_ieq(name, "if-none-match") || up_ieq(name, "if-match")
        || up_ieq(name, "range") || up_ieq(name, "if-range")) { return true; }
    for i in pn {
        let k = hs(cg_params[ps + i].key);
        if k.len != 5 + name.len || !(k[..5] == "HTTP_") { continue; }
        var same = true;
        for j in name.len {
            var a = name[j];
            if a >= 'A' && a <= 'Z' { a += 32; } else if a == '-' { a = '_'; }
            var c = k[5 + j];
            if c >= 'A' && c <= 'Z' { c += 32; }
            if a != c { same = false; break; }
        }
        if same { return true; }
    }
    return false;
}

var cg_out: u8[>..<] = [];

// The request head in cg_out to the context's request buffer; the body follows it unframed.
fn cg_finish_request(r: Req&, u: UpCtx&, G: CgLoc&) {
    if u.p2.on { px2_free(u); u.p2.on = false; }   // (a proxy_http_version 2 attempt before error_page)
    u.head_req = r.method == M_HEAD;
    u.sch = false;
    u.sfc = false;
    u.sh2 = false;
    u.send_body = G.u.pass_request_body && u.has_body;
    u.rq_len = 0;
    hn_grow(u.rq_off, u.rq_cap, cg_out.len);
    hn_mem.items[u.rq_off..u.rq_off + cg_out.len].move_from(cg_out[..]);
    u.rq_len = cg_out.len;
    u.rq_pos = 0;
}

fn cg_le16(out: u8[>..<]&, n: i64) {
    out.push((n & 255) as u8);
    out.push(((n >> 8) & 255) as u8);
}

// ngx_http_uwsgi_create_request
fn uw_create_request(r: Req&, u: UpCtx&) -> bool {
    let G .= hc_locs[u.loc].uw;
    cg_collect(r, u, G.params_start, G.params_n, G.host_cv, G.u.pass_request_headers);
    let us = hs(G.ustring);
    var len = us.len;
    for &v in cg_vars { len += 2 + v.kl + 2 + v.vl; }
    if len > 65535 {
        hl_req_error(r, 2, -1, str("uwsgi request is too big: ", len));
        return false;
    }
    cg_out.clear();
    cg_out.push((G.modifier1 & 255) as u8);
    cg_le16(cg_out, len);
    cg_out.push((G.modifier2 & 255) as u8);
    for &v in cg_vars {
        // a param's key length is written from its low byte only, as NGINX does ((u_char) lcode())
        if v.param { cg_out.push((v.kl & 255) as u8); cg_out.push(0); } else { cg_le16(cg_out, v.kl); }
        cg_out.append(cg_kv[v.ks..v.ks + v.kl]);
        cg_le16(cg_out, v.vl);
        cg_out.append(cg_kv[v.vs..v.vs + v.vl]);
    }
    cg_out.append(us);
    cg_finish_request(r, u, G);
    return true;
}

// ---- the response (ngx_http_uwsgi_process_status_line / _process_header, the same in scgi) ----
// An HTTP status line if there is one (u.status_n from it), then the header lines: UC_OK with u.hdr_end set,
// UC_AGAIN, or -3 (invalid header).
fn cg_parse_head(r: Req&, u: UpCtx&) -> i64 {
    let act = "reading response header from upstream";
    let b = hn_mem.items[u.b_off..u.b_off + u.b_last];
    var s = UStatus {};
    var pos: i64 = 0;
    let rc = uc_status_line(b, s, pos);
    if rc == UC_AGAIN { return UC_AGAIN; }
    let has_line = rc == UC_OK;
    if !has_line { pos = 0; }
    var t .= up_tmp;
    t.pos = pos;
    t.state = 0;
    t.invalid_header = false;
    loop {
        let hr = hp_header_line(t, b, true);
        if hr == P_OK { continue; }
        if hr == P_DONE { break; }
        if hr == P_AGAIN { return UC_AGAIN; }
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
    if has_line {
        u.status_n = s.code;
        if u.st[u.cur].status == 0 { u.st[u.cur].status = s.code; }
        u.status_off = s.start;
        u.status_len = s.end - s.start;
    } else {
        u.status_n = 0;
        u.status_off = 0;
        u.status_len = 0;
    }
    return UC_OK;
}

// The header handlers; without a status line the status is Status, or 302 with Location, or 200. Neither module
// keeps the connection or decodes a chunked body.
fn cg_parse_headers(r: Req&, u: UpCtx&) -> i64 {
    let had = u.status_n != 0;
    let rc = if had { px_parse_headers(r, u) } else { fc_parse_headers(r, u) };
    if rc != 0 { return rc; }
    if !had && u.status_n == 101 && r.h_upgrade.off >= 0 { u.upgrade = true; }
    u.chunked = false;
    u.keepalive = false;
    u.conn_close = true;
    return 0;
}

// ngx_http_uwsgi_input_filter_init / ngx_http_scgi_input_filter_init (the body is copied, up to Content-Length)
fn cg_input_init(u: UpCtx&) {
    u.length = if u.status_n == 204 || u.status_n == 304 { 0 } else if u.head_req { -1 } else { u.clen };
}

let UW_HIDE_DEFAULT = ["X-Accel-Expires", "X-Accel-Redirect", "X-Accel-Limit-Rate", "X-Accel-Buffering", "X-Accel-Charset"];

// ngx_http_uwsgi_hide_headers / ngx_http_scgi_hide_headers (scgi also hides Status)
fn cg_hide_default(u: UpCtx&, name: const u8[:]) -> bool {
    if u.module == UM_SCGI { for x in FC_HIDE_DEFAULT { if up_ieq(x, name) { return true; } } return false; }
    for x in UW_HIDE_DEFAULT { if up_ieq(x, name) { return true; } }
    return false;
}
