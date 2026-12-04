// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// HTTP variables (ngx_http_variables.c) and complex values: http_var gives one variable's value,
// http_eval_cv evaluates a compiled CVal (literals, variables, regex captures).
import std;
import core.sys;
import core.hash;
import core.build_conf;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import conf.http_conf;
import http.hrewrite;
import http.hpp;
import conf.inet;
import tls.tls;

var hv_rng: u64 = 0;
var hv_tmp = Req {};

fn hv_lower(c: u8) -> u8 { if c >= 'A' && c <= 'Z' { c + 32 } else { c } }

// The request header lines of the request parsed last (offsets in its input buffer), recorded by hn_parse as
// it hands each line to hx_header: valid for that connection, connection generation and request number, so
// variable lookups and the proxy's header copy do not run the header parser again.
struct PfRh { ns: i64, ne: i64, vs: i64, ve: i64 }
var pf_rh: PfRh[>..<] = [];
var pf_rh_ok: bool = false;
var pf_rh_conn: i64 = -1;
var pf_rh_gen: u32 = 0;
var pf_rh_req: i64 = -1;
var pf_rh_start: i64 = -1;

// HTTP/2: h2_head_line records each line it writes into the stream's synthesised head (regular lines, then
// cookie and host) and commits them to the stream request's arena (streams interleave, so the global record would
// not survive until the request uses it); used only when the header parser would read the same lines back. A block
// split across reads (CONTINUATION) can have other requests parsed between its lines, which re-key the record:
// only a record whose lines run unbroken from the head's start to its end is committed (else hv_headers parses).
var pf_rh_exact: bool = true;
var pf_rh_next: i64 = 0;   // where the stream's next line must start for the record to be complete
fn pf_rh_h2_key(fc: Conn&, r: Req&) {
    if pf_rh_conn == r.conn && pf_rh_gen == fc.gen && pf_rh_req == fc.requests && pf_rh_start == r.headers_start { return; }
    pf_rh.clear();
    pf_rh_ok = false;
    pf_rh_exact = true;
    pf_rh_conn = r.conn; pf_rh_gen = fc.gen; pf_rh_req = fc.requests; pf_rh_start = r.headers_start;
    pf_rh_next = r.headers_start;
}
fn pf_rh_h2_line(fc: Conn&, r: Req&, name: const u8[:], value: const u8[:], ns: i64, vs: i64) {
    pf_rh_h2_key(fc, r);
    pf_rh.push(PfRh { ns: ns, ne: ns + name.len, vs: vs, ve: vs + value.len });
    if ns != pf_rh_next { pf_rh_exact = false; }   // lines before this one went to a record re-keyed since
    pf_rh_next = vs + value.len + 2;
    // h2_stream_header has refused names with spaces, colons or upper case and values with NUL, CR or LF
    if name.len == 0 || (value.len > 0 && (value[0] == 32 || value[value.len - 1] == 32)) { pf_rh_exact = false; }
}
fn pf_rh_h2_done(fc: Conn&, r: Req&) {
    pf_rh_h2_key(fc, r);
    if pf_rh_exact && pf_rh_next + 2 == fc.ib_len { pf_rh_commit(r); }   // (the head ends with CRLF)
}

// The recorded lines into the request's arena (r.rh): they stay valid for this request whatever is parsed later.
var pf_rhb: u8[>..<] = [];
fn pf_rh_put32(v: i64) {
    pf_rhb.push((v & 255) as u8); pf_rhb.push(((v >> 8) & 255) as u8); pf_rhb.push(((v >> 16) & 255) as u8); pf_rhb.push(((v >> 24) & 255) as u8);
}
checkfree inline fn pf_rh_get32(b: const u8[:], at: i64) -> i64 {
    let e = at + 4;
    if at < 0 || e < at || e > b.len { return 0; }
    let s = b[at..e];
    if s.len < 4 { return 0; }
    return (s[0] as i64) | ((s[1] as i64) << 8) | ((s[2] as i64) << 16) | ((s[3] as i64) << 24);
}
fn pf_rh_commit(r: Req&) {
    pf_rhb.clear();
    for &x in pf_rh {
        if x.ve > 0x7fffffff { return; }
        pf_rh_put32(x.ns); pf_rh_put32(x.ne); pf_rh_put32(x.vs); pf_rh_put32(x.ve);
    }
    r.rh = rq_add(r, pf_rhb);
    r.rh_ok = true;
}

fn pf_rh_valid(r: Req&) -> bool {
    if !pf_rh_ok || pf_rh_conn != r.conn || pf_rh_start != r.headers_start { return false; }
    let c .= rc_of(r);
    return c.gen == pf_rh_gen && c.requests == pf_rh_req;
}

// Calls F(name, value) for every request header line, as the parser accepted them.
fn hv_headers<F>(r: Req&) {
    let b = rq_in(r);
    if r.http_version >= 1000 && !r.rh_ok && pf_rh_valid(r) {
        for &x in pf_rh { F(b[x.ns..x.ne], b[x.vs..x.ve]); }
        return;
    }
    if r.http_version >= 1000 && r.rh_ok {
        let n = r.rh.len / 16;
        for i in n {
            let rb = rq_s(r, r.rh);
            let at = i * 16;
            F(b[pf_rh_get32(rb, at)..pf_rh_get32(rb, at + 4)], b[pf_rh_get32(rb, at + 8)..pf_rh_get32(rb, at + 12)]);
        }
        return;
    }
    var t .= hv_tmp;
    t.pos = r.headers_start;
    t.state = 0;
    t.invalid_header = false;
    let S .= hc_srvs[r.srv];
    if r.http_version < 1000 { return; }
    loop {
        let rc = hp_header_line(t, b, S.underscores);
        if rc != P_OK { break; }
        if t.invalid_header && S.ignore_invalid_headers { continue; }
        F(b[t.hname_start..t.hname_end], b[t.hval_start..t.hval_end]);
    }
}

// $http_<name>: name in variable form (lowercase, '_' for '-'). Several lines join with ", " ("; " for cookie).
fn hv_http(r: Req&, name: const u8[:], out: u8[>..<]&) -> bool {
    // the common headers have their first line recorded by the parser
    var known = Hv {};
    var fast = false;
    if name == "user_agent" && (r.hdup & 1) == 0 { known = r.h_ua; fast = true; }
    else if name == "referer" && (r.hdup & 2) == 0 { known = r.h_referer; fast = true; }
    else if name == "cookie" && (r.hdup & 4) == 0 { known = r.h_cookie; fast = true; }
    else if name == "host" { known = r.h_host; fast = true; }
    if fast {
        if known.off < 0 { return false; }
        out.append(rq_hv(r, known));
        return true;
    }
    var found = false;
    let sep = if name == "cookie" { "; " } else { ", " };
    hv_headers(r) { hn, hval =>
        if hn.len == name.len {
            var eq = true;
            for ch, i in hn {
                var c = hv_lower(ch);
                if c == '-' { c = '_'; }
                if c != name[i] { eq = false; break; }
            }
            if eq {
                if found { out.append(sep); }
                out.append(hval);
                found = true;
            }
        }
    };
    return found;
}

// ngx_http_arg
fn hv_arg(args: const u8[:], name: const u8[:], vs: i64&, ve: i64&) -> bool {
    if name.len == 0 { return false; }
    var p = 0;
    let last = args.len;
    while p + name.len < last {
        var eq = true;
        for k in name.len { if hv_lower(args[p + k]) != hv_lower(name[k]) { eq = false; break; } }
        if eq && (p == 0 || args[p - 1] == '&') && args[p + name.len] == '=' {
            vs = p + name.len + 1;
            var q = vs;
            while q < last && args[q] != '&' { q++; }
            ve = q;
            return true;
        }
        p++;
    }
    return false;
}

// ngx_http_parse_cookie_lines over one header value; returns the value range.
fn hv_cookie_in(h: const u8[:], name: const u8[:], vs: i64&, ve: i64&) -> bool {
    if name.len > h.len { return false; }
    var start = 0;
    let end = h.len;
    while start < end {
        var ok = start + name.len <= end;
        if ok { for k in name.len { if hv_lower(h[start + k]) != hv_lower(name[k]) { ok = false; break; } } }
        if ok {
            start += name.len;
            while start < end && h[start] == ' ' { start++; }
            if start < end && h[start] == '=' {
                start++;
                while start < end && h[start] == ' ' { start++; }
                var last = start;
                while last < end && h[last] != ';' { last++; }
                vs = start;
                ve = last;
                return true;
            }
        }
        while start < end {
            let ch = h[start];
            start++;
            if ch == ';' { break; }
        }
        while start < end && h[start] == ' ' { start++; }
    }
    return false;
}

fn hv_addr(out: u8[>..<]&, a: u32) {
    format(out, (a >> 24) & 255, ".", (a >> 16) & 255, ".", (a >> 8) & 255, ".", a & 255);
}

fn hv_msec_text(out: u8[>..<]&, ms: i64) {
    let m = if ms < 0 { 0 } else { ms };
    format(out, m / 1000, ".");
    format_int(out, m % 1000, 10, 3, '0');
}

fn hv_local(r: Req&) {
    var c .= rc_of(r);
    if c.has_local { return; }
    var p = HPeer { addr: 0, port: 0 };
    let xi = hc_xa(hc_addrs[c.addr].addr);
    if xi >= 0 {
        // an IPv6 or unix listening socket
        c.has_local = true;
        c.lfam = hc_xaddrs[xi].fam;
        if c.lfam == 6 {
            var la: u8[24] = [0; 24];
            if hio_sockname_any(c.fd, la) == 0 {
                for k in 16 { c.laddr6[k] = la[4 + k]; }
                c.lport = ((la[2] as i64) << 8) | la[3];
            }
        }
        return;
    }
    if hio_sockname4(c.fd, p) == 0 { c.laddr = p.addr; c.lport = p.port; c.has_local = true; }
}

// $document_root into out.
fn hv_document_root(r: Req&, out: u8[>..<]&) {
    let L .= hc_locs[r.loc];
    if !L.root_vars { out.append(cv_lit(L.root)); return; }
    var t: u8[>..<] = [];
    hv_eval_basic(r, L.root, t);
    if t.len == 0 || t[0] != '/' { out.append(hc_prefix); }
    out.append(t);
}

fn hv_b64(c: u8) -> i64 {
    if c >= 'A' && c <= 'Z' { return c - 'A'; }
    if c >= 'a' && c <= 'z' { return c - 'a' + 26; }
    if c >= '0' && c <= '9' { return c - '0' + 52; }
    if c == '+' { return 62; }
    if c == '/' { return 63; }
    return -1;
}

// ngx_http_auth_basic_user: the user part of "Authorization: Basic ..."
fn hv_remote_user(r: Req&, out: u8[>..<]&) -> bool {
    if r.h_auth.off < 0 { return false; }
    let a = rq_hv(r, r.h_auth);
    if a.len < 7 || !hp_ieq(a[..6], "basic ") { return false; }
    var p = 6;
    while p < a.len && a[p] == ' ' { p++; }
    let enc = a[p..];
    if enc.len == 0 { return false; }
    var dec: u8[>..<] = [];
    var acc: i64 = 0;
    var bits = 0;
    var n = enc.len;
    while n > 0 && enc[n - 1] == '=' { n--; }
    for i in n {
        let v = hv_b64(enc[i]);
        if v < 0 { return false; }
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 { bits -= 8; dec.push(((acc >> bits) & 255) as u8); }
    }
    let colon = position(dec[..], ':');
    if colon < 0 { return false; }
    out.append(dec[..colon]);
    return true;
}

fn hv_sent(r: Req&, name: const u8[:], out: u8[>..<]&) -> bool {
    if name == "content_type" {
        if r.o_ctype.len == 0 { return false; }
        out.append(rq_s(r, r.o_ctype));
        return true;
    }
    if name == "content_length" {
        if r.o_clen < 0 { return false; }
        format(out, r.o_clen);
        return true;
    }
    if name == "location" && r.o_loc >= 0 && (ohs(r)[r.o_loc].on || r.header_sent) { out.append(oh_val(r, r.o_loc)); return true; }
    if name == "last_modified" {
        if r.o_lm >= 0 && ohs(r)[r.o_lm].on { out.append(oh_val(r, r.o_lm)); return true; }
        if r.o_lmt >= 0 { ht_http_date(out, r.o_lmt); return true; }
        return false;
    }
    if name == "connection" {
        out.append(if r.o_status == 101 { "upgrade" } else if r.keepalive { "keep-alive" } else { "close" });
        return true;
    }
    if name == "keep_alive" {
        let L .= hc_locs[r.loc];
        if r.keepalive && L.ka_header > 0 { format(out, "timeout=", L.ka_header); return true; }
        return false;
    }
    if name == "transfer_encoding" { return false; }
    var found = false;
    let multi = true;
    for &h, hi in ohs(r) {
        if !h.on { continue; }
        if r.trl_at >= 0 && hi >= r.trl_at { break; }
        let k = rq_s(r, h.key);
        if k.len != name.len { continue; }
        var eq = true;
        for ch, i in k {
            var c = hv_lower(ch);
            if c == '-' { c = '_'; }
            if c != name[i] { eq = false; break; }
        }
        if !eq { continue; }
        if found {
            if !multi { break; }
            out.append(if name == "cookie" { "; " } else { ", " });
        }
        out.append(rq_s(r, h.val));
        found = true;
        if !multi { break; }
    }
    return found;
}

fn hv_status(r: Req&) -> i64 {
    if r.err_status != 0 { return r.err_status; }
    if r.o_status != 0 { return r.o_status; }
    if r.http_version == 9 { return 9; }
    return 0;
}

// One variable. Returns false when it is not found (logs show "-"; complex values give "").
fn http_var(r: Req&, id: i64, name: const u8[:], out: u8[>..<]&) -> bool {
    if id == V_REQUEST_FILENAME {
        var p: u8[>..<] = [];
        var root: i64 = 0;
        if !hv_map_uri(r, p, root) { return false; }
        out.append(p);
        return true;
    }
    if id == V_DOCUMENT_ROOT { hv_document_root(r, out); return true; }
    if id == V_REALPATH_ROOT {
        var p: u8[>..<] = [];
        hv_document_root(r, p);
        var rp: u8[>..] = [];
        if hio_realpath(p, rp) != 0 { return false; }
        out.append(rp);
        return true;
    }
    return hv_var_basic(r, id, name, out);
}

// Every variable but those that depend on the root (which may itself contain variables).
fn hv_var_basic(r: Req&, id: i64, name: const u8[:], out: u8[>..<]&) -> bool {
    if id >= V_SSL_FIRST && id < V_SSL_LAST { return tl_var(rc_of(r).ssl, id, out); }
    if id >= V_PROXY_HOST || id == V_UPSTREAM_ANY || id == V_REQUEST_BODY || id == V_REQUEST_BODY_FILE {
        if id == V_PROXY_XFF { return px_xff(r, out); }
        return up_var(r, id, name, out);
    }
    var c .= rc_of(r);
    let b = rq_in(r);
    match id {
        V_CAPTURE => {
            let n = name.len;   // unused: captures use COp.a, see http_eval_cv
            return false;
        },
        V_ARG => {
            var vs: i64 = 0;
            var ve: i64 = 0;
            if !hv_arg(rq_s(r, r.args), name, vs, ve) { return false; }
            out.append(rq_s(r, r.args)[vs..ve]);
            return true;
        },
        V_HTTP => { return hv_http(r, name, out); },
        V_SENT_HTTP => { return hv_sent(r, name, out); },
        V_SENT_TRAILER => {
            if r.trl_at < 0 { return false; }
            var found = false;
            for k in r.trl_at..r.oh_n {
                let h = ohs(r)[k];
                if !h.on { continue; }
                let kn = rq_s(r, h.key);
                if kn.len != name.len { continue; }
                var eq = true;
                for ch, i in kn { var cc = hv_lower(ch); if cc == '-' { cc = '_'; } if cc != name[i] { eq = false; break; } }
                if eq { if found { out.append(", "); } out.append(rq_s(r, h.val)); found = true; }
            }
            return found;
        },
        V_COOKIE => {
            var found = false;
            hv_headers(r) { hn, hval =>
                if !found && hp_ieq(hn, "cookie") {
                    var vs: i64 = 0;
                    var ve: i64 = 0;
                    if hv_cookie_in(hval, name, vs, ve) { out.append(hval[vs..ve]); found = true; }
                }
            };
            return found;
        },
        V_ARGS, V_QUERY_STRING => {
            if r.args.len == 0 && !r.has_args { return false; }
            out.append(rq_s(r, r.args));
            return true;
        },
        V_IS_ARGS => { if r.args.len > 0 { out.push('?'); } return true; },
        V_URI, V_DOCUMENT_URI => { out.append(rq_s(r, r.uri)); return true; },
        V_REQUEST_URI => {
            if !r.has_line || r.unparsed_len == 0 { return false; }
            out.append(b[r.unparsed_start..r.unparsed_start + r.unparsed_len]);
            return true;
        },
        V_REQUEST => {
            var e = r.line_end;
            if !r.has_line {
                e = r.request_start;
                while e < b.len && b[e] != 13 && b[e] != 10 { e++; }
            }
            out.append(b[r.request_start..e]);
            return true;
        },
        V_REQUEST_METHOD => {
            if r.method_name_get { out.append("GET"); return true; }
            if r.method_end < 0 { return false; }
            out.append(b[r.request_start..r.method_end + 1]);
            return true;
        },
        V_REQUEST_LENGTH => { format(out, r.head_len); return true; },
        V_REQUEST_TIME => { hv_msec_text(out, ht_ms - r.start_sec_ms); return true; },
        V_REQUEST_COMPLETION => { if r.request_complete { out.append("OK"); } return true; },
        V_HOST => {
            if r.host.len > 0 { out.append(rq_s(r, r.host)); }
            else { out.append(hs(hc_srvs[r.srv].name)); }
            return true;
        },
        V_HOSTNAME => { out.append(hc_hostname); return true; },
        V_REMOTE_ADDR => { hv_addr_text(out, hv_client(r)); return true; },
        V_REMOTE_PORT => {
            let p = hv_client(r).port;
            if p > 0 && p < 65536 { format(out, p); }
            return true;
        },
        V_BINARY_REMOTE_ADDR => {
            let ca = hv_client(r);
            if ca.fam == 6 { for k in 16 { out.push(ca.v6[k]); } return true; }
            if ca.fam == 1 { out.append("unix:"); return true; }
            if ca.fam == 4 && r.rip_set {
                out.push(((ca.v4 >> 24) & 255) as u8); out.push(((ca.v4 >> 16) & 255) as u8);
                out.push(((ca.v4 >> 8) & 255) as u8); out.push((ca.v4 & 255) as u8);
                return true;
            }
            out.push(((c.peer >> 24) & 255) as u8); out.push(((c.peer >> 16) & 255) as u8);
            out.push(((c.peer >> 8) & 255) as u8); out.push((c.peer & 255) as u8);
            return true;
        },
        V_REMOTE_USER => { return hv_remote_user(r, out); },
        V_SERVER_ADDR => {
            hv_local(r);
            let lc .= rc_of(r);
            if lc.lfam == 6 { in_ntop6(out, lc.laddr6); }
            else if lc.lfam == 1 { format(out, "unix:", hs(hc_xaddrs[hc_xa(hc_addrs[lc.addr].addr)].path)); }
            else { hv_addr(out, lc.laddr); }
            return true;
        },
        V_SERVER_PORT => {
            hv_local(r);
            if rc_of(r).lfam != 1 { format(out, rc_of(r).lport); }
            return true;
        },
        V_SERVER_NAME => { out.append(hs(hc_srvs[r.srv].name)); return true; },
        V_SERVER_PROTOCOL => {
            if r.proto_start < 0 || !r.has_line { return false; }
            out.append(b[r.proto_start..r.request_end]);   // request_end: exclusive (NGINX r->request_end)
            return true;
        },
        V_SCHEME => { out.append(if c.tls_on { "https" } else { "http" }); return true; },
        V_HTTPS => { if c.tls_on { out.append("on"); } return true; },
        V_STATUS => { format_int(out, hv_status(r), 10, 3, '0'); return true; },
        V_BODY_BYTES_SENT => {
            let s = c.sent - r.header_size;
            format(out, if s < 0 { 0 } else { s });
            return true;
        },
        V_BYTES_SENT => { format(out, c.sent); return true; },
        V_CONNECTION => { format(out, c.number); return true; },
        V_CONNECTION_REQUESTS => { format(out, c.requests); return true; },
        V_CONNECTION_TIME => { hv_msec_text(out, ht_mono - c.start_ms); return true; },
        V_CONTENT_LENGTH => {
            // ngx_http_variable_content_length: a chunked body's length once it has been read
            if r.h_clen.off < 0 {
                if r.chunked && r.content_length_n >= 0 { format(out, r.content_length_n); return true; }
                return false;
            }
            out.append(rq_hv(r, r.h_clen));
            return true;
        },
        V_CONTENT_TYPE => {
            if r.h_ctype.off < 0 { return false; }
            return hv_http(r, "content_type", out);
        },
        V_MSEC => { hv_msec_text(out, ht_ms); return true; },
        V_TIME_LOCAL => { out.append(ht_logt); return true; },
        V_TIME_ISO8601 => { out.append(ht_iso); return true; },
        V_PID => { format(out, proc_getpid()); return true; },
        V_NGINX_VERSION => { out.append("1.30.8"); return true; },
        V_PIPE => { out.push(if r.pipeline { 'p' } else { '.' }); return true; },
        V_LIMIT_RATE => { format(out, r.limit_rate_val); return true; },
        V_REQUEST_ID => {
            if r.sr >= 0 { hv_request_id(sr_main_req(r.conn), out); } else { hv_request_id(r, out); }
            return true;
        },
        V_REQUEST_PORT => { if r.port > 0 && r.port < 65536 { format(out, r.port); } return true; },
        V_IS_REQUEST_PORT => { if r.port != 0 { out.push(':'); } return true; },
        V_PP_ADDR, V_PP_PORT, V_PP_SADDR, V_PP_SPORT, V_PP_TLV => { return pp_var(c, id, name, out); },
        V_HTTP2 => { if c.h2s >= 0 { out.append(if c.tls_on { "h2" } else { "h2c" }); } return true; },
        V_HTTP3 => {
            if c.h3s >= 0 {
                let h = h3_streams.items[c.h3s].h3;
                out.append(if h >= 0 && h3_conns.items[h].hq { "hq" } else { "h3" });
            }
            return true;
        },
        _ => { return false; },
    }
    return false;
}

// Evaluates a complex value, appending to out.
fn http_eval_cv(r: Req&, cv: CVal, out: u8[>..<]&) {
    for i in cv.n {
        let o = hc_ops[cv.start + i];
        if o.kind == 0 { out.append(hc_text[o.a..o.a + o.b]); continue; }
        if o.kind == V_CAPTURE { hv_capture(r, o.a, out); continue; }
        if o.kind == V_USER { hr_uvar_get(r, o.a, out); continue; }
        http_var(r, o.kind, hc_text[o.a..o.a + o.b], out);
    }
}

fn hv_capture(r: Req&, n: i64, out: u8[>..<]&) -> bool {
    if n >= r.ncaps { return false; }
    let s = r.caps[2 * n];
    let e = r.caps[2 * n + 1];
    if s < 0 || e < s { return false; }
    out.append(rq_s(r, r.cap_text)[s..e]);
    return true;
}

// ngx_http_map_uri_to_path: the file name for the URI (no terminating NUL). root gets the root length.
fn hv_map_uri(r: Req&, path: u8[>..<]&, root: i64&) -> bool {
    let L .= hc_locs[r.loc];
    var alias = L.alias;
    let uri = rq_s(r, r.uri);
    if alias != 0 && (!r.valid_location || r.uri_changed) {
        hl_req_error(r, 2, -1, str("\"alias\" cannot be used in location \"", hs(L.name), "\" where URI was rewritten"));
        return false;
    }
    if alias > 0 && alias > uri.len {
        hl_req_error(r, 2, -1, "URI shorter than aliased URI part");
        return false;
    }
    let base = path.len;
    if !L.root_vars {
        path.append(cv_lit(L.root));
    } else {
        var t: u8[>..<] = [];
        hv_eval_basic(r, L.root, t);
        if t.len == 0 || t[0] != '/' { path.append(hc_prefix); }
        path.append(t);
    }
    root = path.len - base;
    if alias < 0 {
        if !r.add_uri_to_alias { return true; }
        alias = 0;
    }
    path.append(uri[alias..]);
    return true;
}

fn hv_eval_basic(r: Req&, cv: CVal, out: u8[>..<]&) {
    for i in cv.n {
        let o = hc_ops[cv.start + i];
        if o.kind == 0 { out.append(hc_text[o.a..o.a + o.b]); continue; }
        if o.kind == V_CAPTURE { hv_capture(r, o.a, out); continue; }
        if o.kind == V_USER { hr_uvar_get(r, o.a, out); continue; }
        hv_var_basic(r, o.kind, hc_text[o.a..o.a + o.b], out);
    }
}

// ---- evaluation inside module variables (http/hmapvar.goose) ----
// The variable cycle (a map of a map ...) must not reach itself through the root-dependent variables, so
// these copies evaluate a root with variables without computing module variables (hr_uvar_plain).
fn hv_eval_plain(r: Req&, cv: CVal, out: u8[>..<]&) {
    for i in cv.n {
        let o = hc_ops[cv.start + i];
        if o.kind == 0 { out.append(hc_text[o.a..o.a + o.b]); continue; }
        if o.kind == V_CAPTURE { hv_capture(r, o.a, out); continue; }
        if o.kind == V_USER { hr_uvar_plain(r, o.a, out); continue; }
        hv_var_basic(r, o.kind, hc_text[o.a..o.a + o.b], out);
    }
}

fn hv_document_root_plain(r: Req&, out: u8[>..<]&) {
    let L .= hc_locs[r.loc];
    if !L.root_vars { out.append(cv_lit(L.root)); return; }
    var t: u8[>..<] = [];
    hv_eval_plain(r, L.root, t);
    if t.len == 0 || t[0] != '/' { out.append(hc_prefix); }
    out.append(t);
}

fn http_var_plain(r: Req&, id: i64, name: const u8[:], out: u8[>..<]&) -> bool {
    if id == V_DOCUMENT_ROOT { hv_document_root_plain(r, out); return true; }
    if id == V_REALPATH_ROOT {
        var p: u8[>..<] = [];
        hv_document_root_plain(r, p);
        var rp: u8[>..] = [];
        if hio_realpath(p, rp) != 0 { return false; }
        out.append(rp);
        return true;
    }
    if id == V_REQUEST_FILENAME {
        let L .= hc_locs[r.loc];
        var alias = L.alias;
        if alias != 0 && !r.valid_location { return false; }
        if alias > 0 && alias > r.uri.len { return false; }
        hv_document_root_plain(r, out);
        if alias < 0 {
            if !r.add_uri_to_alias { return true; }
            alias = 0;
        }
        out.append(rq_s(r, r.uri)[alias..]);
        return true;
    }
    return hv_var_basic(r, id, name, out);
}

// ---- the client address (the connection's, or the one realip put in its place for this request) ----
fn hv_client(r: Req&) -> GAddr {
    if r.rip_set { return r.rip; }
    return hv_conn_addr(rc_of(r));
}

fn hv_conn_addr(c: Conn&) -> GAddr {
    cn_ensure_peer(c);
    return GAddr { fam: c.pfam, v4: c.peer, v6: c.peer6, port: c.peer_port };
}

fn hv_addr_text(out: u8[>..<]&, a: GAddr) {
    if a.fam == 6 { in_ntop6(out, a.v6); }
    else if a.fam == 1 { out.append("unix:"); }
    else { hv_addr(out, a.v4); }
}

// $request_id: 16 random bytes in hex, made once per request (an indexed, cached variable in NGINX).
fn hv_request_id(r: Req&, out: u8[>..<]&) {
    if !r.rid_set {
        var rb: u8[16] = [0; 16];
        if tls_rand(rb[..]) != 0 {
            r.rid_a = hash_rd64(rb[..], 0);
            r.rid_b = hash_rd64(rb[..], 8);
            tls_cleanse(rb[..]);
        } else {
            if hv_rng == 0 { hv_rng = ((ht_ms as u64) << 16) ^ (proc_getpid() as u64) ^ hash_k0; }
            hv_rng += 0x9e3779b97f4a7c15;
            r.rid_a = hash_u64(hv_rng);
            hv_rng += 0x9e3779b97f4a7c15;
            r.rid_b = hash_u64(hv_rng);
        }
        r.rid_set = true;
    }
    format_uint(out, r.rid_a, 16, 16, '0');
    format_uint(out, r.rid_b, 16, 16, '0');
}

// $status text, as format_int(out, s, 10, 3, '0') gives it, without the generic digit loop for 100..999.
fn pf_status3(out: u8[>..<]&, s: i64) {
    if s < 100 || s > 999 { format_int(out, s, 10, 3, '0'); return; }
    out.push((48 + s / 100) as u8);
    out.push((48 + s / 10 % 10) as u8);
    out.push((48 + s % 10) as u8);
}

// $remote_addr text; an IPv4 address's text is kept for the next request from the same address.
var pf_addr_k: u32 = 0;
var pf_addr_t: u8[..16] = [];
fn pf_addr_text(out: u8[>..<]&, r: Req&) {
    let a = hv_client(r);
    if a.fam != 4 { hv_addr_text(out, a); return; }
    if a.v4 != pf_addr_k || pf_addr_t.len == 0 {
        pf_addr_t.clear();
        format(pf_addr_t, (a.v4 >> 24) & 255, ".", (a.v4 >> 16) & 255, ".", (a.v4 >> 8) & 255, ".", a.v4 & 255);
        pf_addr_k = a.v4;
    }
    out.append(pf_addr_t[..]);
}
fn pf_conn_addr_text(out: u8[>..<]&, c: Conn&) {
    cn_ensure_peer(c);
    if c.pfam == 4 {
        if c.peer != pf_addr_k || pf_addr_t.len == 0 {
            pf_addr_t.clear();
            format(pf_addr_t, (c.peer >> 24) & 255, ".", (c.peer >> 16) & 255, ".", (c.peer >> 8) & 255, ".", c.peer & 255);
            pf_addr_k = c.peer;
        }
        out.append(pf_addr_t[..]);
        return;
    }
    hv_addr_text(out, hv_conn_addr(c));
}
