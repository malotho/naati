// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Request processing: request header handlers (ngx_http_headers_in), virtual server and location lookup,
// the phase engine (server rewrite, find config, rewrite, post rewrite, try_files, content) and the content
// handlers of the core module set: index and static.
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
import http.hfast;
import http.hout;
import http.hrewrite;
import http.haccess;
import http.hmods;
import http.hautoindex;
import http.hextra;
import http.hcharset;
import http.hdav;
import conf.http_conf;
import http.htls;
import ext.ext_meta;
import ext.ext_rt;


let PH_SERVER_REWRITE = 0;
let PH_FIND_CONFIG = 1;
let PH_REWRITE = 2;
let PH_POST_REWRITE = 3;
let PH_PREACCESS = 4;
let PH_ACCESS = 5;
let PH_POST_ACCESS = 6;
let PH_TRY_FILES = 7;
let PH_CONTENT = 8;
let PH_MIRROR = 9;      // the precontent phase's mirror handler (after try_files)

let E_NOENT_: i64 = 2;

// ---- request headers ----

// One header line; returns 0, or a status to finalize the request with.
fn hx_header(r: Req&, ns: i64, ne: i64, vs: i64, ve: i64) -> i64 {
    let b = rq_in(r);
    let name = b[ns..ne];
    let hv = Hv { off: vs, len: ve - vs };
    let n = name.len;
    if n == 4 && hp_ieq(name, "host") {
        if r.h_host.off >= 0 {
            hl_req_error(r, 7, -1, str("client sent duplicate host header: \"", name, ": ", b[vs..ve], "\", previous value: \"",
                                       "Host: ", rq_hv(r, r.h_host), "\""));
            return 400;
        }
        r.h_host = hv;
        if !r.has_host && rc_of(r).ssl_re == 0 && pf_host_hit(r, b[vs..ve]) { return 0; }
        var hl: i64 = 0;
        var port: i64 = 0;
        if !hp_validate_host(b[vs..ve], hl, port) {
            hl_req_error(r, 7, -1, "client sent invalid host header");
            return 400;
        }
        if r.has_host { return 0; }
        pf_caps_set = false;
        let srv0 = r.srv;
        let st = hx_set_host(r, b[vs..vs + hl], port);
        if st != 0 { return st; }
        pf_host_try_put(r, b[vs..ve], srv0);
        return 0;
    }
    if n == 10 && hp_ieq(name, "connection") {
        if r.h_connection.off < 0 { r.h_connection = hv; }
        let v = b[vs..ve];
        if hp_ifind(v, "close") >= 0 { r.connection_type = 1; }
        else if hp_ifind(v, "keep-alive") >= 0 { r.connection_type = 2; }
        return 0;
    }
    if n == 10 && hp_ieq(name, "user-agent") {
        if r.h_ua.off < 0 { r.h_ua = hv; } else { r.hdup |= 1; }
        hx_user_agent(r, b[vs..ve]);
        return 0;
    }
    if n == 7 && hp_ieq(name, "referer") { if r.h_referer.off < 0 { r.h_referer = hv; } else { r.hdup |= 2; } return 0; }
    if n == 12 && hp_ieq(name, "content-type") { if r.h_ctype.off < 0 { r.h_ctype = hv; } return 0; }
    if n == 5 && hp_ieq(name, "range") { if r.h_range.off < 0 { r.h_range = hv; } return 0; }
    if n == 2 && hp_ieq(name, "te") { if r.h_te.off < 0 { r.h_te = hv; } return 0; }
    if n == 7 && hp_ieq(name, "upgrade") { if r.h_upgrade.off < 0 { r.h_upgrade = hv; } return 0; }
    if n == 15 && hp_ieq(name, "accept-encoding") { if r.h_ae.off < 0 { r.h_ae = hv; } return 0; }
    if n == 3 && hp_ieq(name, "via") { if r.h_via.off < 0 { r.h_via = hv; } return 0; }
    if n == 10 && hp_ieq(name, "keep-alive") { if r.h_keep_alive.off < 0 { r.h_keep_alive = hv; } return 0; }
    if n == 6 && hp_ieq(name, "cookie") { if r.h_cookie.off < 0 { r.h_cookie = hv; } else { r.hdup |= 4; } return 0; }
    // unique headers: a second line is an error
    var slot = -1;
    if n == 17 && hp_ieq(name, "if-modified-since") { slot = 0; }
    else if n == 19 && hp_ieq(name, "if-unmodified-since") { slot = 1; }
    else if n == 8 && hp_ieq(name, "if-match") { slot = 2; }
    else if n == 13 && hp_ieq(name, "if-none-match") { slot = 3; }
    else if n == 14 && hp_ieq(name, "content-length") { slot = 4; }
    else if n == 13 && hp_ieq(name, "content-range") { slot = 5; }
    else if n == 8 && hp_ieq(name, "if-range") { slot = 6; }
    else if n == 17 && hp_ieq(name, "transfer-encoding") { slot = 7; }
    else if n == 6 && hp_ieq(name, "expect") { slot = 8; }
    else if n == 13 && hp_ieq(name, "authorization") { slot = 9; }
    else if n == 19 && hp_ieq(name, "proxy-authorization") { slot = 10; }
    if slot < 0 { return 0; }
    let old = match slot {
        0 => r.h_ims, 1 => r.h_if_unmod, 2 => r.h_if_match, 3 => r.h_inm, 4 => r.h_clen, 5 => r.h_crange,
        6 => r.h_if_range, 7 => r.h_te, 8 => r.h_expect, 9 => r.h_auth, _ => r.h_pauth,
    };
    if slot == 7 {
        // Transfer-Encoding keeps its own field (TE is h_te)
        if r.chunked_hv.off >= 0 {
            hx_dup_header(r, name, b[vs..ve], r.chunked_hv);
            return 400;
        }
        r.chunked_hv = hv;
        return 0;
    }
    if old.off >= 0 {
        hx_dup_header(r, name, b[vs..ve], old);
        return 400;
    }
    match slot {
        0 => { r.h_ims = hv; }, 1 => { r.h_if_unmod = hv; }, 2 => { r.h_if_match = hv; }, 3 => { r.h_inm = hv; },
        4 => { r.h_clen = hv; }, 5 => { r.h_crange = hv; }, 6 => { r.h_if_range = hv; }, 8 => { r.h_expect = hv; },
        9 => { r.h_auth = hv; }, _ => { r.h_pauth = hv; },
    }
    return 0;
}

fn hx_dup_header(r: Req&, name: const u8[:], val: const u8[:], old: Hv) {
    let b = rq_in(r);
    // the previous line's name: scan back from its value to the line start
    var s = old.off;
    while s > 0 && b[s - 1] != 10 { s--; }
    var e = s;
    while e < b.len && b[e] != ':' && b[e] != 13 && b[e] != 10 { e++; }
    hl_req_error(r, 7, -1, str("client sent duplicate header line: \"", name, ": ", val, "\", previous value: \"",
                               b[s..e], ": ", rq_hv(r, old), "\""));
}

fn hx_find(s: const u8[:], lit: const u8[:]) -> i64 {
    if lit.len == 0 || s.len < lit.len { return -1; }
    let c0 = lit[0];
    for i in s.len - lit.len + 1 { if s[i] == c0 && s[i..i + lit.len] == lit { return i; } }   // first byte before the slice compare
    return -1;
}

// The browser flags a User-Agent value gives a request that has none yet, kept per value (64 entries): the
// substring searches below cost thousands of instructions for a browser's User-Agent.
struct PfUa { ua: u8[..256] = [], f: u8 = 0, live: bool = false }
var pf_uas: PfUa[>..<] = [];
fn hx_user_agent(r: Req&, ua: const u8[:]) {
    let fresh = !r.msie && !r.msie6 && !r.opera && !r.gecko && !r.chrome && !r.safari && !r.konqueror;
    if !fresh || ua.len > 256 { pf_ua_scan(r, ua); return; }
    if pf_uas.len == 0 { for i in 64 { pf_uas.push(PfUa {}); } }
    let slot = (hash_fast(ua) & 63) as i64;
    var m .= pf_uas[slot];
    if !(m.live && m.ua[..] == ua) {
        pf_ua_scan(r, ua);
        m.ua.clear(); m.ua.append(ua); m.live = true;
        m.f = (if r.msie { 1 } else { 0 }) | (if r.msie6 { 2 } else { 0 }) | (if r.opera { 4 } else { 0 }) | (if r.gecko { 8 } else { 0 })
            | (if r.chrome { 16 } else { 0 }) | (if r.safari { 32 } else { 0 }) | (if r.konqueror { 64 } else { 0 });
        return;
    }
    let f = m.f;
    r.msie = (f & 1) != 0; r.msie6 = (f & 2) != 0; r.opera = (f & 4) != 0; r.gecko = (f & 8) != 0;
    r.chrome = (f & 16) != 0; r.safari = (f & 32) != 0; r.konqueror = (f & 64) != 0;
}

fn pf_ua_scan(r: Req&, ua: const u8[:]) {
    let m = hx_find(ua, "MSIE ");
    if m >= 0 && m + 7 < ua.len {
        r.msie = true;
        if ua[m + 6] == '.' {
            let d = ua[m + 5];
            if d == '4' || d == '5' { r.msie6 = true; }
            else if d == '6' && hx_find(ua[m + 8..], "SV1") < 0 { r.msie6 = true; }
        }
    }
    if hx_find(ua, "Opera") >= 0 { r.opera = true; r.msie = false; r.msie6 = false; }
    if !r.msie && !r.opera {
        if hx_find(ua, "Gecko/") >= 0 { r.gecko = true; }
        else if hx_find(ua, "Chrome/") >= 0 { r.chrome = true; }
        else if hx_find(ua, "Safari/") >= 0 && hx_find(ua, "Mac OS X") >= 0 { r.safari = true; }
        else if hx_find(ua, "Konqueror") >= 0 { r.konqueror = true; }
    }
}

// headers_in.server = host (lowercased), the virtual server it selects, and the port.
// A valid Host header value, as received, and what it led to on the listening address: the lowercase host,
// the port and the virtual server, for the request's server before the search (the connection's default, which
// an HTTP/2 connection carries itself). Not kept when a regex server name set captures.
struct PfHost { addr: i64 = -1, srv0: i64 = -1, ssl_srv: i64 = -1, raw: u8[..96] = [], low: u8[..96] = [], port: i64 = 0, srv: i64 = 0 }
var pf_hosts: PfHost[>..<] = [];
fn pf_host_slot(addr: i64, ssl_srv: i64, raw: const u8[:]) -> i64 {
    if pf_hosts.len == 0 { for i in 64 { pf_hosts.push(PfHost {}); } }
    return (hash_fast_u64(((addr as! u64) << 16) ^ ((ssl_srv + 2) as! u64), raw) & 63) as i64;
}
fn pf_host_hit(r: Req&, raw: const u8[:]) -> bool {
    let c .= rc_of(r);
    let addr = c.addr;
    let ss = if !c.tls_on { -2 } else { c.ssl_srv };
    let slot = pf_host_slot(addr, ss, raw);
    let m .= pf_hosts[slot];
    if m.addr != addr || m.srv0 != r.srv || m.ssl_srv != ss || m.raw[..] != raw { return false; }
    r.host = rq_add(r, m.low[..]);
    r.has_host = true;
    r.port = m.port;
    r.srv = m.srv;
    r.loc = hc_srvs[m.srv].loc;
    return true;
}
fn pf_host_put(r: Req&, raw: const u8[:], srv0: i64) {
    let host = rq_s(r, r.host);
    if raw.len > 96 || host.len > 96 { return; }
    let c .= rc_of(r);
    let addr = c.addr;
    let ss = if !c.tls_on { -2 } else { c.ssl_srv };
    let slot = pf_host_slot(addr, ss, raw);
    var m .= pf_hosts[slot];
    m.addr = addr; m.ssl_srv = ss; m.raw.clear(); m.raw.append(raw); m.low.clear(); m.low.append(host); m.port = r.port;
    m.srv0 = srv0; m.srv = r.srv;
}
fn pf_host_try_put(r: Req&, raw: const u8[:], srv0: i64) {
    let c .= rc_of(r);
    if !pf_caps_set && c.ssl_re == 0 && (!c.tls_on || ht_no_verify(r.srv)) { pf_host_put(r, raw, srv0); }
}

// 0, or a status (421).
fn hx_set_host(r: Req&, host: const u8[:], port: i64) -> i64 {
    var low: u8[>..<] = [];
    for ch in host { low.push(hp_lower(ch)); }
    r.host = rq_add(r, low);
    r.has_host = true;
    r.port = port;
    return hx_set_virtual_server(r);
}

// ngx_http_find_virtual_server over the names of address ai: the server, or -1; re: the regex that matched (0 none).
fn hx_find_server(ai: i64, host: const u8[:], re: u64&) -> i64 {
    let a .= hc_addrs[ai];
    re = 0;
    for k in a.an_n {
        let nm .= hc_anames[a.an_start + k];
        if nm.kind == 0 && hs(nm.name) == host { return nm.srv; }
    }
    // wildcard head "*.example.com" (stored ".example.com"): the longest suffix
    var best = -1;
    var blen = -1;
    for k in a.an_n {
        let nm .= hc_anames[a.an_start + k];
        if nm.kind != 1 { continue; }
        let suf = hs(nm.name);
        if host.len > suf.len && host[host.len - suf.len..] == suf && suf.len > blen { blen = suf.len; best = nm.srv; }
    }
    if best >= 0 { return best; }
    blen = -1;
    for k in a.an_n {
        let nm .= hc_anames[a.an_start + k];
        if nm.kind != 2 { continue; }
        let pre = hs(nm.name);
        if host.len > pre.len && host[..pre.len] == pre && pre.len > blen { blen = pre.len; best = nm.srv; }
    }
    if best >= 0 { return best; }
    if host.len > 0 && a.has_regex {
        for k in a.an_n {
            let nm .= hc_anames[a.an_start + k];
            if nm.kind != 3 { continue; }
            var ov: i32[20] = [0; 20];
            if re_match(nm.regex, host, ov) >= 0 { re = nm.regex; return nm.srv; }
        }
    }
    return -1;
}

// ngx_http_set_virtual_server: keeps the current server when none matches. 0, or a status (421).
fn hx_set_virtual_server(r: Req&) -> i64 {
    let c .= rc_of(r);
    let host = rq_s(r, r.host);
    var re: u64 = 0;
    var best = hx_find_server(c.addr, host, re);
    if c.ssl != 0 {
        let st = ht_virtual_server(r, host, best);
        if st != 0 { return st; }
        if best == -2 {
            // the negotiated name: its server stays, a regex name sets its captures again
            if c.ssl_re != 0 { hx_regex_caps(r, c.ssl_re); }
            return 0;
        }
    }
    if best < 0 { return 0; }
    if re != 0 { hx_regex_caps(r, re); }
    r.srv = best;
    r.loc = hc_srvs[best].loc;
    return 0;
}

fn hx_regex_caps(r: Req&, re: u64) {
    var ov: i32[20] = [0; 20];
    let rc = re_match(re, rq_s(r, r.host), ov);
    if rc >= 0 { hx_set_caps(r, re, rc, ov, r.host); }
}
fn hx_set_caps(r: Req&, re: u64, rc: i32, ov: i32[:], subj: RStr) {
    pf_caps_set = true;
    let n = if rc <= 0 { 10 } else { rc as i64 };
    r.ncaps = if n > 10 { 10 } else { n };
    for i in 2 * r.ncaps { r.caps[i] = ov[i]; }
    r.cap_text = subj;
    var s: u8[>..<] = [];
    s.append(rq_s(r, subj));
    hr_named_vars(r, re, s, ov);
}

// ngx_http_process_request_header: 0 or a status.
fn hx_request_header(r: Req&) -> i64 {
    if r.h_host.off < 0 && r.http_version > 1000 {
        hl_req_error(r, 7, -1, "client sent HTTP/1.1 request without \"Host\" header");
        return 400;
    }
    if !r.has_host && rc_of(r).ssl_srv < 0 { hx_set_virtual_server(r); }
    if r.h_clen.off >= 0 {
        let v = rq_hv(r, r.h_clen);
        r.content_length_n = hx_atoof(v);
        if r.content_length_n == -1 {
            hl_req_error(r, 7, -1, "client sent invalid \"Content-Length\" header");
            return 400;
        }
    }
    if r.chunked_hv.off >= 0 {
        if r.http_version < 1001 {
            hl_req_error(r, 7, -1, "client sent HTTP/1.0 request with \"Transfer-Encoding\" header");
            return 400;
        }
        if r.h_clen.off >= 0 {
            hl_req_error(r, 7, -1, "client sent \"Content-Length\" and \"Transfer-Encoding\" headers at the same time");
            return 400;
        }
        let te = rq_hv(r, r.chunked_hv);
        if te.len == 0 {
            hl_req_error(r, 7, -1, "client sent empty \"Transfer-Encoding\" header");
            return 400;
        }
        if te.len == 7 && hp_ieq(te, "chunked") {
            r.chunked = true;
        } else {
            hl_req_error(r, 7, -1, str("client sent unknown \"Transfer-Encoding\": \"", te, "\""));
            return 501;
        }
    }
    if r.method == M_CONNECT {
        hl_req_error(r, 7, -1, "client sent CONNECT method");
        return 405;
    }
    if r.method == M_TRACE {
        hl_req_error(r, 7, -1, "client sent TRACE method");
        return 405;
    }
    return 0;
}

fn hx_atoof(s: const u8[:]) -> i64 {
    if s.len == 0 { return -1; }
    var v: i64 = 0;
    for ch in s {
        if ch < '0' || ch > '9' { return -1; }
        let d: i64 = ch - '0';
        if v >= 922337203685477580 && (v > 922337203685477580 || d > 7) { return -1; }
        v = v * 10 + d;
    }
    return v;
}

// ---- locations ----

// The static (non-regex) location tree of one level: 1 exact match, 2 prefix match, 0 none.
fn hx_static_loc(r: Req&, pl: i64, found: i64&) -> i64 {
    let P .= hc_locs[pl];
    let uri = rq_s(r, r.uri);
    var best = -1;
    var blen = -1;
    for k in P.kid_n {
        let li = P.kid_start + k;
        let L .= hc_locs[li];
        if L.regex != 0 || L.named { continue; }
        let nm = hs(L.name);
        if L.exact {
            if nm == uri { found = li; return 1; }
            continue;
        }
        if nm.len <= uri.len && uri[..nm.len] == nm && nm.len > blen { blen = nm.len; best = li; }
    }
    // "/dir" when a location "/dir/" redirects automatically (proxy_pass in it) and nothing has the URI's length
    if blen != uri.len {
        for k in P.kid_n {
            let li = P.kid_start + k;
            let L .= hc_locs[li];
            if L.regex != 0 || L.named || (!L.px.auto_redirect && !L.gr.auto_redirect) || (L.px.u.pass < 0 && L.gr.u.pass < 0 && L.mc.ub < 0 && !L.fc.set && !L.uw.set && !L.sc.set) { continue; }
            let nm = hs(L.name);
            if nm.len == uri.len + 1 && nm[..uri.len] == uri { found = li; return 3; }
        }
    }
    if best < 0 { return 0; }
    found = best;
    return 2;
}

// ngx_http_core_find_location: 1 exact/regex match, 2 prefix match, 0 none.
recursive fn hx_find_loc(r: Req&, pl: i64) -> i64 {
    var found: i64 = -1;
    var rc = hx_static_loc(r, pl, found);
    var noregex = false;
    if rc == 2 {
        r.loc = found;
        noregex = hc_locs[found].noregex;
        let nested = hx_find_loc(r, found);
        if nested == 1 || nested == 3 { return nested; }
    }
    if rc == 1 { r.loc = found; return 1; }
    if rc == 3 { r.loc = found; return 3; }
    let P .= hc_locs[pl];
    if !noregex && P.has_regex_kids {
        for k in P.kid_n {
            let li = P.kid_start + k;
            if hc_locs[li].regex == 0 { continue; }
            var ov: i32[20] = [0; 20];
            let m = re_match(hc_locs[li].regex, rq_s(r, r.uri), ov);
            if m >= 0 {
                if hc_locs[li].ncap > 0 { hx_set_caps(r, hc_locs[li].regex, m, ov, r.uri); }
                r.loc = li;
                hx_find_loc(r, li);
                return 1;
            }
        }
    }
    return rc;
}

// The location search is a function of the server and the URI alone, unless a regex location sets captures:
// its result is kept per (server, URI) in a 512-entry direct-mapped table, so a repeated URI skips the prefix scan and
// the regex tests.
struct PfLoc { base: i64 = -1, loc: i64 = 0, rc: i64 = 0, uri: u8[..128] = [] }
var pf_locs: PfLoc[>..<] = [];
var pf_caps_set: bool = false;
fn pf_find_loc(r: Req&, base: i64) -> i64 {
    let uri = rq_s(r, r.uri);
    if uri.len > 128 { return hx_find_loc(r, base); }
    if pf_locs.len == 0 { for i in 512 { pf_locs.push(PfLoc {}); } }
    let slot = (hash_fast_u64(base as! u64, uri) & 511) as i64;
    var m .= pf_locs[slot];
    if m.base == base && m.uri[..] == uri { r.loc = m.loc; return m.rc; }
    pf_caps_set = false;
    let rc = hx_find_loc(r, base);
    if !pf_caps_set { m.base = base; m.loc = r.loc; m.rc = rc; m.uri.clear(); m.uri.append(uri); }
    return rc;
}

// ---- phases ----

fn hx_phases(r: Req&, from: i64) -> i64 {
    var ph = from;
    loop {
        if ph == PH_SERVER_REWRITE {
            let sloc = hc_srvs[r.srv].loc;
            if hc_locs[sloc].rw_start >= 0 {
                let rc = http_rewrite_phase(r, true);
                if ho_made { return RC_OK; }
                if rc > 0 || rc == RC_REDIRECT || rc == RC_NAMED || rc == RC_ERROR { return rc; }
            }
            if EXT_ACTIVE {
                let erc = ext_server_rewrite(r);
                if ho_made { return RC_OK; }
                if erc != RC_DECLINED { return erc; }
            }
            ph = PH_FIND_CONFIG;
            continue;
        }
        if ph == PH_FIND_CONFIG {
            r.uri_changed = false;
            r.loc = hc_srvs[r.srv].loc;
            let frc = pf_find_loc(r, r.loc);
            let L .= hc_locs[r.loc];
            if !r.internal && L.internal { return 404; }
            r.ch = 0;
            hx_update_location(r);
            if r.content_length_n != -1 && !r.discard_body && L.client_max_body_size > 0
                && L.client_max_body_size < r.content_length_n {
                if hl_chain_wants(L.errlog, 4) {
                    hl_req_error(r, 4, -1, str("client intended to send too large body: ", r.content_length_n, " bytes"));
                }
                r.expect_tested = true;
                if r.sr < 0 {
                    let c .= rc_of(r);
                    if c.h2s >= 0 || c.h3s >= 0 {
                        let _ = hn_discard_body(r);
                    } else {
                        r.discard_body = true;
                        r.lingering_close = true;
                    }
                }
                return 413;
            }
            if frc == 3 {
                // ngx_http_core_find_config_phase, NGX_DONE: "/dir" for a location "/dir/" with auto_redirect
                var loc: u8[>..<] = [];
                hx_escape_uri(loc, hs(L.name));
                if r.args.len > 0 { loc.push('?'); loc.append(rq_s(r, r.args)); }
                if r.o_loc >= 0 { ohs(r)[r.o_loc].on = false; }
                r.o_loc = oh_push(r, "Location", loc);
                return 301;
            }
            ph = PH_REWRITE;
            continue;
        }
        if ph == PH_REWRITE {
            let L .= hc_locs[r.loc];
            if L.rw_start >= 0 && r.loc != hc_srvs[r.srv].loc {
                if L.fast_ret && !hc_has_sent_http && r.sr < 0 && !r.sl_on && r.err_status == 0 && !r.header_sent
                    && r.oh_n == 0 && r.o_ctype.len == 0 && r.o_server == -1 && r.o_date == -1
                    && r.o_lmt == -1 && r.o_status_line.len == 0 && !r.allow_ranges
                    && r.o_charset.len == 0 && r.o_xcharset.len == 0 && !r.expect_trailers && !r.gzip_vary
                    && !hn_exiting && r.method == M_GET && !r.header_only && r.exten.len == 0
                    && r.h_if_unmod.off < 0 && r.h_if_match.off < 0 && r.h_ims.off < 0 && r.h_inm.off < 0
                    && (r.http_version == 1001 || r.http_version == 2000 || r.http_version == 3000) {
                    let drc = hn_discard_body(r);
                    if drc != 0 { return drc; }
                    let body = hs(L.fast_ret_body);
                    r.o_status = 200;
                    r.o_clen = body.len;
                    r.header_sent = true;
                    ho_made = true;
                    if r.http_version == 1001 {
                        let start = ho_buf.len;
                        ho_buf.append(if L.server_tokens == 0 { "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: " } else { "HTTP/1.1 200 OK\r\nServer: nginx/1.30.8\r\nDate: " });
                        ho_buf.append(ht_http);
                        ho_buf.append(hs(L.fast_ret_h1));
                        ho_buf.append(if r.keepalive { "Connection: keep-alive\r\n\r\n" } else { "Connection: close\r\n\r\n" });
                        r.header_size = ho_buf.len - start;
                    } else if r.http_version == 2000 {
                        h2_fast_ret_head(r, L);
                    } else {
                        r.o_ctype = rq_add(r, hs(L.default_type));
                        h3_header_filter(r);
                    }
                    if body.len > 0 { ho_buf.append(body); }
                    if L.fast_cacheable && !r.internal && !r.uri_changed && !r.error_page && r.args.len == 0
                        && r.host_end < 0 && !r.complex_uri && !r.quoted_uri && !r.empty_path_in_uri && r.h_host.off >= 0
                        && r.http_version >= 1001 {
                        let c .= rc_of(r);
                        pf_fr_put_ret(c.addr, c.ssl_srv, r.srv, r.loc, rq_hv(r, r.h_host), rq_s(r, r.uri));
                    }
                    return RC_OK;
                }
                let rc = http_rewrite_phase(r, false);
                if ho_made { return RC_OK; }
                if rc > 0 || rc == RC_REDIRECT || rc == RC_NAMED { return rc; }
                // a changed URI is in r.uri_changed (set by the rewrite module itself, as NGINX); -1 is RC_ERROR
                if rc == RC_ERROR { return rc; }
            }
            if EXT_ACTIVE {
                let erc = ext_rewrite(r);
                if ho_made { return RC_OK; }
                if erc != RC_DECLINED { return erc; }
            }
            ph = PH_POST_REWRITE;
            continue;
        }
        if ph == PH_POST_REWRITE {
            if !r.uri_changed { ph = PH_PREACCESS; continue; }
            r.uri_changes--;
            if r.uri_changes == 0 {
                hl_req_error(r, 4, -1, str("rewrite or internal redirection cycle while processing \"", rq_s(r, r.uri), "\""));
                return 500;
            }
            ph = PH_FIND_CONFIG;
            continue;
        }
        if ph == PH_PREACCESS {
            let L .= hc_locs[r.loc];
            if L.rip_n > 0 || L.lr_n > 0 || L.lc_n > 0 {
                let rc = hm_preaccess(r);
                if rc != RC_DECLINED { return rc; }
            }
            if EXT_ACTIVE {
                let erc = ext_preaccess(r);
                if erc != RC_DECLINED { return erc; }
            }
            ph = PH_ACCESS;
            continue;
        }
        if ph == PH_ACCESS {
            // ngx_http_core_access_phase over the handlers in NGINX's order: access, auth_basic, auth_request;
            // subrequests skip the phase. A handler that waited for a subrequest is where the phase goes on.
            let L .= hc_locs[r.loc];
            if r.sr >= 0 || (!EXT_ACTIVE && L.ac_n == 0 && !(L.ab_has_realm && L.ab_has_file) && L.ar_uri.len == 0) {
                ph = if r.access_code != 0 { PH_POST_ACCESS } else { PH_TRY_FILES };
                continue;
            }
            let any = L.satisfy_any;
            var granted = false;
            let h0 = r.acc_h;
            r.acc_h = 0;
            let hmax = if EXT_ACTIVE { 4 } else { 3 };
            for h in h0..hmax {
                let rc = if EXT_ACTIVE {
                    if h == 0 { ext_access(r) } else if h == 1 { ac_handler(r) } else if h == 2 { ab_handler(r) } else { ar_handler(r) }
                } else {
                    if h == 0 { ac_handler(r) } else if h == 1 { ab_handler(r) } else { ar_handler(r) }
                };
                if rc == RC_SUBWAIT { r.acc_h = h; return RC_SUBWAIT; }
                if rc == RC_DECLINED { continue; }
                if rc == RC_OK {
                    if !any { continue; }
                    r.access_code = 0;
                    oh_off(r, r.o_wwwa);
                    granted = true;
                    break;
                }
                if any && (rc == 403 || rc == 401) {
                    if r.access_code != 401 { r.access_code = rc; }
                    continue;
                }
                if rc == 401 { return hx_auth_delay(r); }
                return rc;
            }
            ph = if granted { PH_TRY_FILES } else { PH_POST_ACCESS };
            continue;
        }
        if ph == PH_POST_ACCESS {
            let code = r.access_code;
            if code != 0 {
                r.access_code = 0;
                if code == 403 { hl_req_error(r, 4, -1, "access forbidden by rule"); }
                if code == 401 { return hx_auth_delay(r); }
                return code;
            }
            ph = PH_TRY_FILES;
            continue;
        }
        if ph == PH_TRY_FILES {
            if hc_locs[r.loc].try_n > 0 {
                let rc = hx_try_files(r);
                if rc != RC_DECLINED { return rc; }
            }
            ph = PH_MIRROR;
            continue;
        }
        if ph == PH_MIRROR {
            if r.sr < 0 && hc_locs[r.loc].mir_n > 0 {
                let rc = mir_handler(r);
                if rc != RC_DECLINED { return rc; }
            }
            ph = PH_CONTENT;
            continue;
        }
        // content: the location's handler, else index, autoindex, static
        var rc = RC_DECLINED;
        if r.ch != 0 {
            // NGX_DECLINED from the location's handler falls back to the phase handlers
            rc = hm_content(r, r.ch);
            if rc != RC_DECLINED { return rc; }
        }
        let Lc .= hc_locs[r.loc];
        let uri = rq_s(r, r.uri);
        let is_dir = uri.len > 0 && uri[uri.len - 1] == '/';
        if is_dir {
            if Lc.ri_on {
                rc = ri_handler(r);
                if rc != RC_DECLINED { return rc; }
            }
            rc = hx_index(r);
            if rc != RC_DECLINED { return rc; }
            if Lc.ai_on {
                rc = ai_handler(r);
                if rc != RC_DECLINED { return rc; }
            }
        }
        if (r.method & Lc.dav_methods) != 0 {
            rc = dav_handler(r);
            if rc != RC_DECLINED { return rc; }
        }
        if !is_dir && Lc.brs != 0 {
            rc = bs_handler(r);
            if rc != RC_DECLINED { return rc; }
        }
        if !is_dir && Lc.gzs != 0 {
            rc = gs_handler(r);
            if rc != RC_DECLINED { return rc; }
        }
        if (r.method & (M_GET | M_HEAD | M_POST)) == 0 { return 405; }
        if !is_dir {
            rc = hx_static(r);
            if rc != RC_DECLINED { return rc; }
        }
        if is_dir {
            var p: u8[>..<] = [];
            var root: i64 = 0;
            if hv_map_uri(r, p, root) { hl_req_error(r, 4, -1, str("directory index of \"", p, "\" is forbidden")); }
            return 403;
        }
        hl_req_error(r, 4, -1, "no handler found");
        return 404;
    }
    return RC_ERROR;
}

// ngx_http_core_auth_delay: 401 now, or after auth_delay.
fn hx_auth_delay(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if L.auth_delay == 0 { return 401; }
    hl_req_error(r, 7, -1, "delaying unauthorized request");
    r.wake_ms = L.auth_delay;
    r.wake_kind = 1;
    return RC_AGAIN;
}

fn hx_err_status(e: i64) -> i64 {
    if e == E_NOENT || e == E_NOTDIR || e == E_NAMETOOLONG { return 404; }
    if e == E_ACCES || e == E_MLINK || e == E_LOOP { return 403; }
    return 500;
}

const HX_ESC_URI: u32[8] = [0xffffffff, 0xd000002d, 0x50000000, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
fn hx_make_esc_uri_bs() -> ByteSet {
    var m: bool[256] = [false; 256];
    for i in 256 { m[i] = (HX_ESC_URI[i >> 5] & ((1 as u32) << (i & 31))) != 0; }
    return byte_set(m);
}
let hx_esc_uri_bs = hx_make_esc_uri_bs();

fn hx_escape_uri(out: u8[>..<]&, s: const u8[:]) -> i64 {
    if s.len == 0 { return 0; }
    let k0 = find_any(s, hx_esc_uri_bs);
    if k0 < 0 { out.append(s); return 0; }
    let hex = "0123456789ABCDEF";
    var n = 0;
    var pos: i64 = 0;
    var k = k0;
    loop {
        if k > 0 { out.append(s[pos..pos + k]); }
        let ch = s[pos + k];
        out.push('%'); out.push(hex[ch >> 4]); out.push(hex[ch & 15]);
        n++;
        pos += k + 1;
        if pos >= s.len { return n; }
        k = find_any(s[pos..], hx_esc_uri_bs);
        if k < 0 { out.append(s[pos..]); return n; }
    }
}

// Resolves the Content-Type slice for extension ext in location L without allocating in the request arena.
fn hx_find_ctype(L: HLoc&, ext: const u8[:]) -> u8[:] {
    if ext.len > 0 {
        var low: u8[>..<] = [];
        for ch in ext { low.push(hp_lower(ch)); }
        for k in L.types_n {
            let t .= hc_types[L.types_start + k];
            if hs(t.ext) == low[..] { return hs(t.mime); }
        }
    }
    return hs(L.default_type);
}

// ngx_http_set_content_type
fn hx_content_type(r: Req&) {
    if r.o_ctype.len > 0 { return; }
    r.o_ctype = rq_add(r, hx_find_ctype(hc_locs[r.loc], rq_s(r, r.exten)));
}

fn hx_static(r: Req&) -> i64 {
    if (r.method & (M_GET | M_HEAD | M_POST)) == 0 { return 405; }
    let uri = rq_s(r, r.uri);
    if uri.len > 0 && uri[uri.len - 1] == '/' { return RC_DECLINED; }
    let L .= hc_locs[r.loc];
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    var f = HFile {};
    hf_open_ofc(path, if L.ofc_max > 0 { L.ofc_valid } else { 0 }, L.ofc_max > 0 && L.ofc_errors, f);
    if f.err != 0 {
        let rc = hx_err_status(f.err);
        let level = if rc == 500 { 3 } else { 4 };
        if rc != 404 || L.log_not_found { hl_req_error(r, level, f.err, str("open() \"", path, "\" failed")); }
        return rc;
    }
    r.root_tested = !r.error_page;
    if f.is_dir {
        if f.fd >= 0 { io_close(f.fd); }
        var loc: u8[>..<] = [];
        let args = rq_s(r, r.args);
        let esc = hx_escape_uri(loc, uri);
        loc.push('/');
        if (L.alias != 0 || args.len > 0 || esc != 0) && args.len > 0 { loc.push('?'); loc.append(args); }
        if r.o_loc >= 0 { ohs(r)[r.o_loc].on = false; }
        r.o_loc = oh_push(r, "Location", loc);
        return 301;
    }
    if !f.is_file {
        if f.fd >= 0 { io_close(f.fd); }
        hl_req_error(r, 3, -1, str("\"", path, "\" is not a regular file"));
        return 404;
    }
    if r.method == M_POST { if f.fd >= 0 { io_close(f.fd); } return 405; }
    let drc = hn_discard_body(r);
    if drc != 0 { if f.fd >= 0 { io_close(f.fd); } return drc; }
    r.action = ACT_SENDING;
    r.o_status = 200;
    r.o_clen = f.size;
    r.o_lmt = f.mtime;
    pf_lm_ent = f.ent;   // ho_header_filter takes the Last-Modified text from the cache entry
    if f.ent >= 0 && f.mtime != -1 && L.fast_hdr && !hc_has_sent_http && r.method == M_GET && !r.header_only && !r.header_sent
        && r.sr < 0 && !r.sl_on && r.err_status == 0 && r.oh_n == 0 && r.o_ctype.len == 0
        && r.o_server == -1 && r.o_date == -1 && r.o_charset.len == 0 && r.o_xcharset.len == 0
        && !r.expect_trailers && !r.gzip_vary && !hn_exiting && L.ka_header == 0
        && r.h_if_unmod.off < 0 && r.h_if_match.off < 0 && r.h_ims.off < 0 && r.h_inm.off < 0 && r.h_range.off < 0
        && (r.http_version == 1001 || r.http_version == 2000 || r.http_version == 3000) {
        var e .= fc_ents[f.ent];
        let ext = rq_s(r, r.exten);
        if ext.len <= 16 {
            if e.ct_loc != r.loc || e.ct_ext[..] != ext {
                let ct = hx_find_ctype(L, ext);
                if ct.len > 0 && ct.len <= 48 {
                    e.ct_loc = r.loc;
                    e.ct_ext.clear(); e.ct_ext.append(ext);
                    e.ct_str.clear(); e.ct_str.append(ct);
                    e.ct_h2_ok = false;
                } else {
                    e.ct_loc = -1;
                }
            }
            if e.ct_loc == r.loc {
                r.allow_ranges = true;
                r.header_sent = true;
                ho_made = true;
                if r.http_version == 1001 {
                    let start = ho_buf.len;
                    ho_buf.append(if L.server_tokens == 0 { "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: " } else { "HTTP/1.1 200 OK\r\nServer: nginx/1.30.8\r\nDate: " });
                    ho_buf.append(ht_http);
                    ho_buf.append("\r\nContent-Type: ");
                    ho_buf.append(e.ct_str[..]);
                    ho_buf.append(e.h1_mid[..]);
                    ho_buf.append(if r.keepalive { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
                    if L.etag { ho_buf.append(e.h1_et[..]); }
                    if L.max_ranges != 0 { ho_buf.append("Accept-Ranges: bytes\r\n"); }
                    ho_buf.append("\r\n");
                    r.header_size = ho_buf.len - start;
                } else if r.http_version == 2000 {
                    h2_fast_static_head(r, L, f.ent);
                } else {
                    if L.etag { r.o_etag = oh_push(r, "ETag", e.et[..]); }
                    if L.max_ranges != 0 { let _ = oh_push(r, "Accept-Ranges", "bytes"); }
                    r.o_ctype = rq_add(r, e.ct_str[..]);
                    h3_header_filter(r);
                }
                ho_file_body(r, f);
                if L.fast_cacheable && L.rw_start < 0 && !L.root_vars && r.ch == 0 && f.size <= PF_FR_STATIC_MAX
                    && !r.internal && !r.uri_changed && !r.error_page && r.args.len == 0
                    && r.host_end < 0 && !r.complex_uri && !r.quoted_uri && !r.empty_path_in_uri && r.h_host.off >= 0
                    && r.http_version >= 1001 {
                    var chk_precomp: u8 = 0;
                    var deny_ae: u8 = 0;
                    if L.brs != 0 { chk_precomp = chk_precomp | 1; }
                    if L.gzs == 2 || (L.gzs == 1 && (r.gzip_ok || L.gz_vary)) {
                        chk_precomp = chk_precomp | 2;
                    } else if L.gzs == 1 {
                        if pf_fr_check_absent(path, ".gz", if L.ofc_max > 0 { L.ofc_valid } else { 0 }, L.ofc_max > 0 && L.ofc_errors) {
                            chk_precomp = chk_precomp | 2;
                        } else { deny_ae = deny_ae | 2; }
                    }
                    let c .= rc_of(r);
                    pf_fr_put_static(c.addr, c.ssl_srv, r.srv, r.loc, f.ent, rq_hv(r, r.h_host), rq_s(r, r.uri),
                                     chk_precomp, deny_ae);
                }
                return RC_OK;
            }
        }
    }
    if L.etag && f.ent >= 0 { r.o_etag = oh_push(r, "ETag", fc_ents[f.ent].et[..]); }
    else if L.etag {
        var et: u8[>..] = [];
        et.push('"');
        pf_hex(et, f.mtime);
        et.push('-');
        pf_hex(et, f.size);
        et.push('"');
        r.o_etag = oh_push(r, "ETag", et);
    }
    hx_content_type(r);
    r.allow_ranges = true;
    let rc = ho_send_header(r);
    if rc == RC_412 {
        if f.fd >= 0 { io_close(f.fd); }
        oh_clean(r);
        r.filter_finalize = true;
        return hx_special(r, 412);
    }
    if rc != 0 { if f.fd >= 0 { io_close(f.fd); } return rc; }
    if r.cs_tab >= 0 { cs_file_body(r, f); } else { ho_file_body(r, f); }
    return RC_OK;
}

// ngx_http_index_handler
fn hx_index(r: Req&) -> i64 {
    let uri = rq_s(r, r.uri);
    if uri.len == 0 || uri[uri.len - 1] != '/' { return RC_DECLINED; }
    if (r.method & (M_GET | M_HEAD | M_POST)) == 0 { return RC_DECLINED; }
    let L .= hc_locs[r.loc];
    var dir_tested = false;
    for i in L.idx_n {
        let it = hc_items[L.idx_start + i];
        var name: u8[>..<] = [];
        http_eval_cv(r, it.cv, name);
        if name.len > 0 && name[0] == '/' {
            return hx_internal_redirect(r, name, rq_s(r, r.args));
        }
        var path: u8[>..<] = [];
        var root: i64 = 0;
        if !hv_map_uri(r, path, root) { return 500; }
        let dir_end = path.len;
        path.append(name);
        var is_dir = false;
        let e = hf_test(path, is_dir);
        if e != 0 {
            if e == E_MLINK || e == E_LOOP { return 403; }
            if e == E_NOTDIR || e == E_NAMETOOLONG || e == E_ACCES { return hx_index_error(r, L, path, e); }
            if !dir_tested {
                // ngx_http_index_test_dir: the directory without the index name
                var dl = dir_end;
                if dl > 0 && path[dl - 1] != '/' { }
                let dpath = path[..dl];
                var isd = false;
                let de = hf_test(dpath, isd);
                if de != 0 {
                    if de == E_MLINK || de == E_LOOP { return 403; }
                    if de == E_NOENT { return hx_index_error(r, L, path, E_NOENT); }
                    if de != E_ACCES {
                        hl_req_error(r, 3, de, str("stat() \"", dpath, "\" failed"));
                        return 500;
                    }
                } else if !isd {
                    hl_req_error(r, 2, -1, str("\"", dpath, "\" is not a directory"));
                    return 500;
                }
                dir_tested = true;
            }
            if e == E_NOENT { continue; }
            hl_req_error(r, 3, e, str("stat() \"", path, "\" failed"));
            return 500;
        }
        var nu: u8[>..<] = [];
        nu.append(uri);
        nu.append(name);
        return hx_internal_redirect(r, nu, rq_s(r, r.args));
    }
    return RC_DECLINED;
}

fn hx_index_error(r: Req&, L: HLoc&, file: const u8[:], e: i64) -> i64 {
    if e == E_ACCES {
        hl_req_error(r, 4, e, str("\"", file, "\" is forbidden"));
        return 403;
    }
    if L.log_not_found { hl_req_error(r, 4, e, str("\"", file, "\" is not found")); }
    return 404;
}

// ngx_http_try_files_handler
fn hx_try_files(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if L.try_n == 0 { return RC_DECLINED; }
    let alias = L.alias;
    for i in L.try_n {
        let it = hc_items[L.try_start + i];
        let last = i == L.try_n - 1;
        var path: u8[>..<] = [];
        var root: i64 = 0;
        if !hv_map_uri(r, path, root) { return 500; }
        path.resize(root, 0);
        var name: u8[>..<] = [];
        http_eval_cv(r, it.cv, name);
        let uri = rq_s(r, r.uri);
        var nm = name[..];
        if alias > 0 && name.len >= alias && name[..alias] == uri[..alias] { nm = name[alias..]; }
        if last {
            if L.try_code > 0 { return L.try_code; }
            if name.len > 0 && name[0] == '@' { return hx_named_location(r, name); }
            var ue: i64 = 0;
            var ast: i64 = 0;
            ho_split_args(r, name, ue, ast);
            return hx_internal_redirect(r, name[..ue], name[ast..]);
        }
        path.append(nm);
        var is_dir = false;
        let e = hf_test(path, is_dir);
        if e != 0 {
            if e != E_NOENT && e != E_NOTDIR && e != E_NAMETOOLONG {
                hl_req_error(r, 3, e, str("stat() \"", path, "\" failed"));
            }
            continue;
        }
        if is_dir != it.flag { continue; }
        let tail = path[root..];
        if alias == 0 {
            r.uri = rq_add(r, tail);
        } else if alias < 0 {
            if !it.flag { r.uri = rq_add(r, tail); r.add_uri_to_alias = true; }
        } else {
            var nu: u8[>..<] = [];
            nu.append(uri[..alias]);
            nu.append(tail);
            r.uri = rq_add(r, nu);
        }
        hx_set_exten(r);
        return RC_DECLINED;
    }
    return RC_DECLINED;
}

// ngx_http_parse_unsafe_uri (X-Accel-Redirect, SSI include): false for an unsafe URI; splits off the args.
fn hx_parse_unsafe_uri(r: Req&, uri0: const u8[:], uri: u8[>..<]&, args: u8[>..<]&) -> bool {
    uri.clear();
    args.clear();
    var src = uri0;
    if src.len == 0 || src[0] == '?' || px_path_dotdot(src, 0) {
        hl_req_error(r, 4, -1, str("unsafe URI \"", uri0, "\" was detected"));
        return false;
    }
    var quoted = false;
    var end = src.len;
    for ch, i in src {
        if ch == '%' { quoted = true; continue; }
        if ch == '?' { args.append(src[i + 1..]); end = i; break; }
        if ch == 0 { hl_req_error(r, 4, -1, str("unsafe URI \"", uri0, "\" was detected")); return false; }
        if ch == '/' && src.len - i > 3 - 1 && px_path_dotdot(src, i + 1) {
            hl_req_error(r, 4, -1, str("unsafe URI \"", uri0, "\" was detected"));
            return false;
        }
    }
    if !quoted { uri.append(src[..end]); return true; }
    // ngx_unescape_uri(type 0)
    var st = 0;
    var dec: u8 = 0;
    for ch in src[..end] {
        if st == 0 {
            if ch == '%' { st = 1; } else { uri.push(ch); }
        } else if st == 1 {
            let h = ascii::hex_value(ch);
            if h >= 0 { dec = h as u8; st = 2; } else { st = 0; uri.push(ch); }
        } else {
            let h = ascii::hex_value(ch);
            st = 0;
            if h >= 0 { uri.push((dec << 4) + (h as u8)); } else { uri.push(ch); }
        }
    }
    let u2 = uri[..];
    if px_path_dotdot(u2, 0) { hl_req_error(r, 4, -1, str("unsafe URI \"", uri0, "\" was detected")); return false; }
    for ch, i in u2 {
        if ch == 0 || (ch == '/' && px_path_dotdot(u2, i + 1)) {
            hl_req_error(r, 4, -1, str("unsafe URI \"", uri, "\" was detected"));
            return false;
        }
    }
    return true;
}
