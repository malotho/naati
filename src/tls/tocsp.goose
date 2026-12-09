// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// OCSP stapling (ngx_event_openssl_stapling.c): staples of the context certificates, from ssl_stapling_file or
// fetched from the OCSP responder over HTTP/1.0 (GET with the base64 request), checked, and handed to the context
// (tls_ctx_staple) for its status callback. A fetch starts when a handshake uses the context and the staple is due.
import std;
import core.sys;
import core.errlog;
import conf.http_conf;
import conf.http_compile;
import conf.inet;
import tls.tconf;
import http.htime;
import upstream.uresolver;
import upstream.uengine;
import http.hsys;
import tls.tls;
import conf.http_limit;

// configuration: one per certificate of a context with ssl_stapling on
struct TlStaple {
    ctx: u64 = 0, leaf: u64 = 0, issuer: u64 = 0, cert: HStr = HStr {}, verify: bool = false,
    addr: u32 = 0, port: i64 = 80, host: HStr = HStr {}, uri: HStr = HStr {}, peer: HStr = HStr {},
    addr_start: i64 = 0, addr_n: i64 = 0,
}
var tl_staples: TlStaple[>..<] = [];
var tl_x509s: u64[>..<] = [];        // issuers this configuration holds

// worker state of each staple (by tl_staples index)
struct ToState { valid: i64 = 0, refresh: i64 = 0, loading: bool = false, has: bool = false, cur_addr: i64 = 0 }
var to_st: ToState[>..<] = [];

fn to_reset() {
    tl_staples.clear();
    tl_x509s.clear();
}

let TO_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn to_b64(out: u8[>..]&, b: const u8[:]) {
    var i = 0;
    while i + 2 < b.len {
        let v = ((b[i] as i64) << 16) | ((b[i + 1] as i64) << 8) | b[i + 2];
        out.push(TO_B64[(v >> 18) & 63]); out.push(TO_B64[(v >> 12) & 63]); out.push(TO_B64[(v >> 6) & 63]); out.push(TO_B64[v & 63]);
        i += 3;
    }
    if b.len - i == 1 {
        let v = (b[i] as i64) << 16;
        out.push(TO_B64[(v >> 18) & 63]); out.push(TO_B64[(v >> 12) & 63]); out.push('='); out.push('=');
    } else if b.len - i == 2 {
        let v = ((b[i] as i64) << 16) | ((b[i + 1] as i64) << 8);
        out.push(TO_B64[(v >> 18) & 63]); out.push(TO_B64[(v >> 12) & 63]); out.push(TO_B64[(v >> 6) & 63]); out.push('=');
    }
}

// Rejects control bytes, whitespace, CR/LF/NUL in OCSP responder URLs to block HTTP/1.0 request splitting.
checkfree inline fn to_url_safe(s: const u8[:]) -> bool {
    for ch in s {
        if ch <= 0x20 || ch >= 0x7f { return false; }
    }
    return true;
}

// "http://host[:port]/uri": parses and resolves all IPv4/IPv6 addresses into tl_oc_addrs.
// Returns false with the error text in e.
fn to_parse_url(url: const u8[:], host: HStr&, port: i64&, uri: HStr&, addr: u32&, addr_start: i64&, addr_n: i64&, e: u8[>..]&) -> bool {
    addr = 0;
    addr_start = tl_oc_addrs.len;
    addr_n = 0;
    if !to_url_safe(url) { e.append("invalid URL"); return false; }
    if url.len < 7 || !tl_ieq(url[..7], "http://") { e.append("invalid URL prefix"); return false; }
    let rest = url[7..];
    var u = InUrl {};
    if !in_parse_url(rest, true, u) { e.append(u.err); return false; }
    if u.fam == 1 || (u.u_start < u.u_end && rest[u.u_start] != '/') { e.append("invalid host"); return false; }
    let hp = rest[u.h_start..u.h_end];
    if hp.len == 0 { e.append("no host"); return false; }
    let ulen = u.u_end - u.u_start;
    if hp.len > 255 || ulen > 1000 { e.append("invalid host"); return false; }
    port = if u.no_port { 80 } else { u.port };
    if u.fam == 4 {
        addr = u.v4;
        tl_oc_addrs.push(GAddr { fam: 4, v4: u.v4, port: port });
        addr_n = 1;
    } else if u.fam == 6 {
        tl_oc_addrs.push(GAddr { fam: 6, v6: u.v6, port: port });
        addr_n = 1;
    } else {
        var raw: u8[>..] = [];
        let cnt = uio_resolve_all(hp, raw) as i64;
        if cnt <= 0 || raw.len < cnt * 24 { e.append("host not found"); return false; }
        for k in cnt {
            var ga = GAddr {};
            if !in_addr_unpack(raw[k * 24..(k + 1) * 24], ga) { continue; }
            if ga.fam != 4 && ga.fam != 6 { continue; }
            ga.port = port;
            if ga.fam == 4 && addr == 0 { addr = ga.v4; }
            tl_oc_addrs.push(ga);
            addr_n++;
        }
        if addr_n == 0 { e.append("host not found"); return false; }
    }
    host = hs_add(hp);
    uri = hs_add(if ulen > 0 { rest[u.u_start..u.u_end] } else { "/" });
    return true;
}

// ngx_ssl_stapling for context T (certificates loaded): false with hc_err set.
fn tl_stapling(T: TlsConf&) -> bool {
    if tl_set(T.stapling_file) && T.stapling_file.len > 0 {
        var p: u8[>..] = [];
        let v = hs(T.stapling_file);
        if !(v.len > 0 && v[0] == '/') { p.append(conf_prefix); }
        p.append(v);
        var der: u8[>..] = [];
        var stage: i32 = 0;
        if io_slurp(p, der, stage) < 0 { return tl_err(str("BIO_new_file(\"", p, "\") failed")); }
        if tls_ocsp_parses(der) == 0 { return tl_err(str("d2i_OCSP_RESPONSE_bio(\"", p, "\") failed")); }
        for k in T.chains_n { tls_ctx_staple(T.ctx, tl_leaves[T.chains_start + k], der); }
        return true;
    }
    for k in T.chains_n {
        let leaf = tl_leaves[T.chains_start + k];
        var name: u8[>..] = [];
        tl_path(name, hs(tl_strs[T.certs_start + k]));
        let issuer = tls_ocsp_issuer(T.ctx, leaf);
        if issuer == 0 {
            hc_warns.append(str("\"ssl_stapling\" ignored, issuer certificate not found for certificate \"", name, "\"\n"));
            continue;
        }
        tl_x509s.push(issuer);
        var url: u8[>..] = [];
        if tl_set(T.stapling_responder) && T.stapling_responder.len > 0 { url.append(hs(T.stapling_responder)); }
        else if tls_ocsp_url(leaf, url) == 0 {
            hc_warns.append(str("\"ssl_stapling\" ignored, no OCSP responder URL in the certificate \"", name, "\"\n"));
            continue;
        }
        var s = TlStaple { ctx: T.ctx, leaf: leaf, issuer: issuer, verify: T.stapling_verify == 1 };
        s.cert = hs_add(name);
        var e: u8[>..] = [];
        if !to_parse_url(url, s.host, s.port, s.uri, s.addr, s.addr_start, s.addr_n, e) {
            hc_warns.append(str("\"ssl_stapling\" ignored, ", e, " in OCSP responder \"", url, "\" in the certificate \"", name, "\"\n"));
            continue;
        }
        var pt: u8[>..] = [];
        let a0 = tl_oc_addrs[s.addr_start];
        in_ntop_port(pt, a0.fam, a0.v4, a0.v6, s.port);
        s.peer = hs_add(pt);
        tls_ctx_staple(T.ctx, leaf, "");
        tl_staples.push(s);
    }
    return true;
}

// ---- client certificate checks (ssl_ocsp: ngx_ssl_ocsp_validate) ----
// One job per connection whose handshake finished with a verified client certificate: the certificates of the
// verified chain are checked in turn (the leaf only with "ssl_ocsp leaf"), each from the OCSP cache zone or by a
// request to its responder; the connection waits (to_pending) and is driven again through to_ready.
struct ToJob { live: bool = false, sync: bool = false, ssl: u64 = 0, kind: i64 = 0, idx: i64 = 0, gen: u32 = 0,
               ti: i64 = -1, chain: u64 = 0, n: i64 = 0, ncert: i64 = 0, fi: i64 = -1,
               cert: u64 = 0, issuer: u64 = 0, addr: u32 = 0, port: i64 = 80,
               addrs: GAddr[..16] = [], naddrs: i64 = 0, cur_addr: i64 = 0,
               rsc: i64 = -1, jgen: u32 = 0,      // the resolver wait for a responder named by a host name
               host: u8[..256] = [], uri: u8[..1024] = [], peer: u8[..64] = [], key: u8[..64] = [] }
var to_jobs: ToJob[>..<] = [];
// connections whose check ended while they waited: kind 1 http (hn_conns), 2 stream (ss_pool)
struct ToReady { kind: i64, idx: i64, gen: u32 }
var to_ready: ToReady[>..<] = [];

// 1: nothing to wait for (the result, if any, is in tl_ocsp_status), 0: the connection waits, -1: an OpenSSL
// call failed (X509_verify_cert(), in tls_errors).
fn to_validate(ssl: u64, ti: i64, kind: i64, idx: i64, gen: u32) -> i64 {
    if ti < 0 || tl_confs[ti].ocsp <= 0 { return 1; }
    var err: i32 = 0;
    let chain = tls_ocsp_chain(ssl, err);
    if chain == 0 { return if err != 0 { -1 } else { 1 }; }
    var ji = -1;
    for &j, k in to_jobs { if !j.live { ji = k; } }
    if ji < 0 { to_jobs.push(ToJob {}); ji = to_jobs.len - 1; }
    var j .= to_jobs[ji];
    j = ToJob {};
    j.live = true;
    j.sync = true;
    j.ssl = ssl; j.kind = kind; j.idx = idx; j.gen = gen; j.ti = ti;
    j.chain = chain;
    j.n = tls_chain_count(chain) as i64;
    to_next(ji);
    if !to_jobs[ji].live { return 1; }
    to_jobs[ji].sync = false;
    return 0;
}
fn to_pending(ssl: u64) -> bool {
    for &j in to_jobs { if j.live && j.ssl == ssl { return true; } }
    return false;
}
// The connection goes away while its check runs.
fn to_cancel(ssl: u64) {
    for &j in to_jobs {
        if !j.live || j.ssl != ssl { continue; }
        if j.fi >= 0 { to_close(j.fi); j.fi = -1; }
        if j.rsc >= 0 { rs_name_done(j.rsc); j.rsc = -1; }
        tls_chain_free(j.chain);
        j.chain = 0;
        j.live = false;
    }
}

// result: 0 good, 1 the request failed, 2 revoked, 3 unknown (ngx_ssl_ocsp_get_status texts)
fn to_finish(ji: i64, result: i64) {
    var j .= to_jobs[ji];
    if j.rsc >= 0 { rs_name_done(j.rsc); j.rsc = -1; }
    if result == 0 { tl_ocsp_set(j.ssl, 0, ""); }
    else if result == 1 { tl_ocsp_set(j.ssl, 1, "certificate status request failed"); }
    else if result == 2 { tl_ocsp_set(j.ssl, 1, "certificate revoked"); }
    else { tl_ocsp_set(j.ssl, 1, "certificate status unknown"); }
    tls_chain_free(j.chain);
    j.chain = 0;
    j.live = false;
    j.fi = -1;
    if !j.sync { to_ready.push(ToReady { kind: j.kind, idx: j.idx, gen: j.gen }); }
}

// ngx_ssl_ocsp_validate_next
fn to_next(ji: i64) {
    loop {
        var j .= to_jobs[ji];
        let T .= tl_confs[j.ti];
        if j.ncert >= j.n - 1 || (T.ocsp == 2 && j.ncert == 1) { to_finish(ji, 0); return; }
        j.cert = tls_chain_at(j.chain, j.ncert as i32);
        j.issuer = tls_chain_at(j.chain, (j.ncert + 1) as i32);
        j.host.clear(); j.uri.clear(); j.peer.clear();
        j.addr = 0;
        j.addrs.clear(); j.naddrs = 0; j.cur_addr = 0;
        if tl_set(T.oc_host) && T.oc_host.len > 0 {
            j.host.append(hs(T.oc_host));
            j.uri.append(hs(T.oc_uri));
            j.addr = T.oc_addr;
            j.port = T.oc_port;
            var k: i64 = 0;
            while k < T.addr_n && j.addrs.len < 16 {
                j.addrs.push(tl_oc_addrs[T.addr_start + k]);
                k++;
            }
            j.naddrs = j.addrs.len;
        } else if !to_responder(ji) {
            to_finish(ji, 1);
            return;
        }
        if j.uri.len == 0 { j.uri.push('/'); }
        j.ncert++;
        if T.ocsp_cache >= 0 {
            var key: u8[>..] = [];
            if tls_ocsp_key(j.cert, j.issuer, key) == 0 { to_finish(ji, 1); return; }
            j.key.clear();
            j.key.append(key);
            var status: i64 = 0;
            if to_cache_get(T.ocsp_cache, key, status) {
                if status != 0 { to_finish(ji, if status == 1 { 2 } else { 3 }); return; }
                continue;
            }
        }
        break;
    }
    to_job_fetch(ji);
}

// ngx_ssl_ocsp_responder: the responder of the certificate's AIA extension (not resolved: literal IPv4/IPv6 only)
fn to_responder(ji: i64) -> bool {
    var j .= to_jobs[ji];
    var url: u8[>..] = [];
    if tls_ocsp_url(j.cert, url) == 0 { elog(4, "no OCSP responder URL in certificate"); return false; }
    if !to_url_safe(url) {
        elog(4, "invalid OCSP responder URL in certificate");
        return false;
    }
    if url.len <= 7 || !tl_ieq(url[..7], "http://") {
        elog(4, str("invalid URL prefix in OCSP responder \"", url, "\" in certificate"));
        return false;
    }
    let rest = url[7..];
    var u = InUrl {};
    if !in_parse_url(rest, true, u) {
        elog(4, str(u.err, " in OCSP responder \"", rest, "\" in certificate"));
        return false;
    }
    if u.fam == 1 || (u.u_start < u.u_end && rest[u.u_start] != '/') {
        elog(4, str("invalid host in OCSP responder \"", rest, "\" in certificate"));
        return false;
    }
    let hp = rest[u.h_start..u.h_end];
    if hp.len == 0 { elog(4, "empty host in OCSP responder in certificate"); return false; }
    let ulen = u.u_end - u.u_start;
    if hp.len > 255 || ulen > 1000 {
        elog(4, str("invalid host in OCSP responder \"", rest, "\" in certificate"));
        return false;
    }
    let port = if u.no_port { 80 } else { u.port };
    j.host.append(hp);
    if ulen > 0 { j.uri.append(rest[u.u_start..u.u_end]); }
    j.port = port;
    j.addrs.clear();
    j.naddrs = 0;
    j.cur_addr = 0;
    if u.fam == 4 {
        j.addr = u.v4;
        j.addrs.push(GAddr { fam: 4, v4: u.v4, port: port });
        j.naddrs = 1;
    } else if u.fam == 6 {
        j.addr = 0;
        j.addrs.push(GAddr { fam: 6, v6: u.v6, port: port });
        j.naddrs = 1;
    } else {
        j.addr = 0;
    }
    return true;
}

fn to_job_fetch(ji: i64) {
    if to_jobs[ji].naddrs > 0 { to_job_connect(ji); return; }
    var host: u8[>..] = [];
    host.append(to_jobs[ji].host);
    let ti = to_jobs[ji].ti;
    if tl_confs[ti].rs < 0 {
        to_log(-1, ji, 4, -1, str("no resolver defined to resolve ", host));
        to_finish(ji, 1);
        return;
    }
    // ngx_ssl_ocsp_request: the responder's name through the resolver
    rs_ep = up_ep;
    to_jgen = (to_jgen + 1) & 0x0fffffff;
    to_jobs[ji].jgen = to_jgen;
    let ci = rs_ctx_new(tl_confs[ti].rs, host, tl_confs[ti].rs_timeout, RS_OWNER_OCSP + ji, to_jgen);
    to_jobs[ji].rsc = ci;
    if !rs_resolve(ci) { to_jobs[ji].rsc = -1; rs_name_done(ci); to_finish(ji, 1); return; }
    if rs_is_done(ci) { to_rs_done(ji, ci); }
}
var to_jgen: u32 = 1;

fn to_rs_done(ji: i64, ci: i64) {
    to_jobs[ji].rsc = -1;
    let st = rs_state(ci);
    let port = to_jobs[ji].port;
    to_jobs[ji].addrs.clear();
    to_jobs[ji].naddrs = 0;
    to_jobs[ji].cur_addr = 0;
    to_jobs[ji].addr = 0;
    if st == RS_OK {
        var off: i64 = 0;
        var n: i64 = 0;
        rs_take_results(ci, off, n);
        for k in n {
            if to_jobs[ji].addrs.len >= 16 { break; }
            let x = rs_res_get(off + k);
            if x.is6 {
                var ga = GAddr { fam: 6, port: port };
                for b in 8 {
                    ga.v6[b] = ((x.hi >> ((7 - b) * 8)) & 255) as u8;
                    ga.v6[8 + b] = ((x.lo >> ((7 - b) * 8)) & 255) as u8;
                }
                to_jobs[ji].addrs.push(ga);
            } else {
                if to_jobs[ji].addr == 0 { to_jobs[ji].addr = x.a4; }
                to_jobs[ji].addrs.push(GAddr { fam: 4, v4: x.a4, port: port });
            }
        }
        to_jobs[ji].naddrs = to_jobs[ji].addrs.len;
        rs_free_results(off, n);
    }
    rs_name_done(ci);
    if to_jobs[ji].naddrs == 0 {
        var host: u8[>..] = [];
        host.append(to_jobs[ji].host);
        let e = if st == RS_OK { RS_NXDOMAIN } else { st };
        to_log(-1, ji, 4, -1, str(host, " could not be resolved (", e, ": ", rs_strerror(e), ")"));
        to_finish(ji, 1);
        return;
    }
    to_job_connect(ji);
}

fn to_job_connect(ji: i64) {
    var der: u8[>..] = [];
    var host: u8[>..] = [];
    var uri: u8[>..] = [];
    var port: i64 = 80;
    var cert: u64 = 0;
    var issuer: u64 = 0;
    {
        let j .= to_jobs[ji];
        host.append(j.host); uri.append(j.uri);
        port = j.port; cert = j.cert; issuer = j.issuer;
    }
    if tls_ocsp_request(cert, issuer, der) == 0 { to_finish(ji, 1); return; }
    var req: u8[>..] = [];
    if !to_build_req(der, host, uri, req) { to_finish(ji, 1); return; }
    while to_jobs[ji].cur_addr < to_jobs[ji].naddrs {
        let a = to_jobs[ji].addrs[to_jobs[ji].cur_addr];
        var pt: u8[>..] = [];
        in_ntop_port(pt, a.fam, a.v4, a.v6, port);
        to_jobs[ji].peer.clear();
        to_jobs[ji].peer.append(pt);
        if to_fetch(-1, ji, req, a, port) { return; }
        to_jobs[ji].cur_addr++;
    }
    to_finish(ji, 1);
}

// Resolver waits of OCSP checks that finished outside their own calls.
fn to_rs_drain() {
    var k = 0;
    while k < up_rs_ocsp.len {
        let ci = up_rs_ocsp[k];
        k++;
        let ji = rs_owner(ci) - RS_OWNER_OCSP;
        if ji < 0 || ji >= to_jobs.len || !to_jobs[ji].live || to_jobs[ji].rsc != ci || to_jobs[ji].jgen != rs_owner_gen(ci) { rs_name_done(ci); continue; }
        to_rs_done(ji, ci);
    }
    up_rs_ocsp.clear();
}

// ---- the OCSP cache zone (ssl_ocsp_cache): slots of TO_CSLOT bytes, seqlock records of the 60-byte key
// (ngx_ssl_ocsp_create_key), the status (1 byte at 60: 0 good, 1 revoked, 2 unknown) and the expiry (8 at 64).
let TO_CSLOT = 128;
let TO_CWIN = 8;
var to_cslot: u8[72] = [0; 72];
fn to_cache_slots(zi: i64) -> i64 { return lz_zones[zi].size / TO_CSLOT; }
fn to_cache_get(zi: i64, key: const u8[:], status: i64&) -> bool {
    let z = lz_zones[zi].shm;
    let ns = to_cache_slots(zi);
    if z < 0 || ns <= 0 { return false; }
    let h = tl_hash(zi, key);
    let now = ht_ms / 1000;
    for w in TO_CWIN {
        let off = (((h + (w as u64)) % (ns as u64)) as i64) * TO_CSLOT;
        if shm_read(z, off, to_cslot) < 0 { continue; }
        if !(to_cslot[..60] == key) { continue; }
        if tl_get64(to_cslot, 64) <= now { return false; }
        status = to_cslot[60] as i64;
        return true;
    }
    return false;
}
fn to_cache_put(zi: i64, key: const u8[:], status: i64, valid0: i64) {
    let z = lz_zones[zi].shm;
    let ns = to_cache_slots(zi);
    if z < 0 || ns <= 0 || key.len != 60 { return; }
    let now = ht_ms / 1000;
    var valid = valid0;
    if valid >= 0 && valid < now { return; }
    if valid < 0 { valid = now + 3600; }
    let h = tl_hash(zi, key);
    for attempt in 3 {
        var best = -1;
        var best_v: i64 = 0;
        var best_exp: i64 = 0;
        for w in TO_CWIN {
            let off = (((h + (w as u64)) % (ns as u64)) as i64) * TO_CSLOT;
            let v = shm_read(z, off, to_cslot);
            if v < 0 { continue; }
            let exp = tl_get64(to_cslot, 64);
            if to_cslot[..60] == key { best = off; best_v = v; break; }
            if exp <= now { if best < 0 || best_exp > 0 { best = off; best_v = v; best_exp = 0; } continue; }
            if best < 0 || (best_exp > 0 && exp < best_exp) { best = off; best_v = v; best_exp = exp; }
        }
        if best < 0 { return; }
        for k in 60 { to_cslot[k] = key[k]; }
        for k in 60..64 { to_cslot[k] = 0; }
        to_cslot[60] = status as u8;
        tl_put64(to_cslot, 64, valid);
        if shm_write_if(z, best, best_v, to_cslot) >= 0 { return; }
    }
}

// ---- fetches (staples: si, client checks: ji) ----
struct ToFetch { st: i64 = 0, fd: i32 = -1, gen: u32 = 0, si: i64 = -1, ji: i64 = -1, deadline: i64 = 0,
                 req: u8[..4096] = [], rpos: i64 = 0, resp: u8[..16384] = [], over: bool = false }
var to_f: ToFetch[>..<] = [];
var to_gen: u32 = 1;
let TO_TOKEN_BIT: u64 = 0x80000000;

fn to_state(i: i64) -> ToState& {
    while to_st.len <= i { to_st.push(ToState {}); }
    return to_st[i];
}

// A handshake is using context ctx: staples that expired leave it, due ones are fetched.
fn to_kick(ctx: u64) {
    if tl_staples.len == 0 { return; }
    let now = ht_ms / 1000;
    for &s, i in tl_staples {
        if s.ctx != ctx { continue; }
        var st .= to_state(i);
        if st.has && st.valid < now { tls_ctx_staple(ctx, s.leaf, ""); st.has = false; }
        if st.loading || st.refresh >= now { continue; }
        st.loading = true;
        st.cur_addr = 0;
        to_start(i);
    }
}

// ngx_ssl_ocsp_log_error
fn to_log(si: i64, ji: i64, level: i64, err: i64, msg: const u8[:]) {
    var m: u8[>..] = [];
    m.append(msg);
    if err > 0 { format(m, " (", err, ": "); io_strerror(err as i32, m); m.push(')'); }
    if si >= 0 {
        let s .= tl_staples[si];
        var pt: u8[>..] = [];
        if si < to_st.len && s.addr_n > 0 && to_st[si].cur_addr >= 0 && to_st[si].cur_addr < s.addr_n {
            let a = tl_oc_addrs[s.addr_start + to_st[si].cur_addr];
            in_ntop_port(pt, a.fam, a.v4, a.v6, s.port);
        } else {
            pt.append(hs(s.peer));
        }
        format(m, " while requesting certificate status, responder: ", hs(s.host), ", peer: ", pt, ", certificate: \"", hs(s.cert), "\"");
    } else {
        let j .= to_jobs[ji];
        format(m, " while requesting certificate status, responder: ", j.host);
        if j.peer.len > 0 { format(m, ", peer: ", j.peer); }
    }
    elog(8 - level, m);
}

fn to_fail(si: i64, ji: i64) {
    if si >= 0 {
        {
            var st .= to_state(si);
            st.cur_addr++;
        }
        if to_st[si].cur_addr < tl_staples[si].addr_n {
            to_start(si);
            return;
        }
        to_done(si, false, -1);
        return;
    }
    if ji >= 0 && ji < to_jobs.len && to_jobs[ji].live {
        to_jobs[ji].cur_addr++;
        if to_jobs[ji].cur_addr < to_jobs[ji].naddrs {
            to_job_connect(ji);
            return;
        }
    }
    to_finish(ji, 1);
}

fn to_start(i: i64) {
    var der: u8[>..] = [];
    var host: u8[>..] = [];
    var uri: u8[>..] = [];
    var port: i64 = 80;
    var astart: i64 = 0;
    var an: i64 = 0;
    {
        let s .= tl_staples[i];
        if tls_ocsp_request(s.leaf, s.issuer, der) == 0 { to_done(i, false, -1); return; }
        host.append(hs(s.host)); uri.append(hs(s.uri));
        port = s.port; astart = s.addr_start; an = s.addr_n;
    }
    var req: u8[>..] = [];
    if !to_build_req(der, host, uri, req) { to_done(i, false, -1); return; }
    {
        var st .= to_state(i);
        if st.cur_addr < 0 { st.cur_addr = 0; }
    }
    while to_st[i].cur_addr < an {
        let a = tl_oc_addrs[astart + to_st[i].cur_addr];
        if to_fetch(i, -1, req, a, port) { return; }
        to_st[i].cur_addr++;
    }
    to_done(i, false, -1);
}

// ngx_ssl_ocsp_create_request: HTTP/1.0 GET with percent-encoded base64 OCSP request.
fn to_build_req(der: const u8[:], host: const u8[:], uri: const u8[:], req: u8[>..]&) -> bool {
    var b64: u8[>..] = [];
    to_b64(b64, der);
    format(req, "GET ", uri);
    if uri.len == 0 || uri[uri.len - 1] != '/' { req.push('/'); }
    let hex = "0123456789ABCDEF";
    for ch in b64 {
        if ch == '+' || ch == '/' || ch == '=' { req.push('%'); req.push(hex[ch >> 4]); req.push(hex[ch & 15]); }
        else { req.push(ch); }
    }
    format(req, " HTTP/1.0\r\nHost: ", host, "\r\n\r\n");
    return req.len <= 4096;
}

// Opens a non-blocking TCP socket to addr:port (IPv4 or IPv6), starts connect(), and arms epoll.
fn to_fetch(si: i64, ji: i64, req: const u8[:], addr: GAddr, port: i64) -> bool {
    if addr.fam != 4 && addr.fam != 6 { return false; }
    let fd = if addr.fam == 6 { uio_socket6() } else { uio_socket(0) };
    if fd < 0 { to_log(si, ji, 2, -fd, "socket() failed"); return false; }
    let rc = if addr.fam == 6 { uio_connect6(fd, addr.v6, port as i32) } else { uio_connect4(fd, addr.v4, port as i32) };
    if rc < 0 && -rc != 115 && -rc != 11 {
        to_log(si, ji, 4, -rc, "connect() failed");
        io_close(fd);
        return false;
    }
    var fi = -1;
    for &f, k in to_f { if f.st == 0 { fi = k; } }
    if fi < 0 { to_f.push(ToFetch {}); fi = to_f.len - 1; }
    var f .= to_f[fi];
    f = ToFetch {};
    f.si = si;
    f.ji = ji;
    f.req.append(req);
    to_gen = (to_gen + 1) & 0x0fffffff;
    f.gen = to_gen;
    f.fd = fd;
    f.st = 1;
    f.deadline = ht_mono + 60000;
    if ji >= 0 { to_jobs[ji].fi = fi; }
    let token = TOK_RS | ((f.gen as u64) << 32) | TO_TOKEN_BIT | (fi as u64);
    io_epoll_ctl(up_ep, 1, fd, token, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
    return true;
}

fn to_close(fi: i64) {
    var f .= to_f[fi];
    if f.fd >= 0 { io_close(f.fd); f.fd = -1; }
    if f.ji >= 0 && f.ji < to_jobs.len && to_jobs[f.ji].fi == fi { to_jobs[f.ji].fi = -1; }
    f.st = 0;
}

fn to_event(token: u64, events: u32) {
    let fi = (token & 0x7fffffff) as i64;
    let gen = ((token >> 32) & 0x0fffffff) as u32;
    if fi >= to_f.len { return; }
    var f .= to_f[fi];
    if f.st == 0 || f.gen != gen { return; }
    let si = f.si;
    let ji = f.ji;
    if f.st == 1 {
        let e = uio_so_error(f.fd);
        if e != 0 {
            to_log(si, ji, 4, if e < 0 { -(e as i64) } else { e as i64 }, "connect() failed");
            to_close(fi);
            to_fail(si, ji);
            return;
        }
        f.st = 2;
    }
    if f.st == 2 {
        while f.rpos < f.req.len {
            let n = io_write(f.fd, f.req[f.rpos..]);
            if n < 0 {
                if -n == E_AGAIN { return; }
                to_log(si, ji, 4, -n, "send() failed");
                to_close(fi);
                to_fail(si, ji);
                return;
            }
            f.rpos += n;
        }
        f.st = 3;
    }
    if f.st == 3 {
        loop {
            var buf: u8[4096] = [0; 4096];
            let n = io_read(f.fd, buf);
            if n < 0 {
                if -n == E_AGAIN { return; }
                to_log(si, ji, 4, -n, "recv() failed");
                to_close(fi);
                to_fail(si, ji);
                return;
            }
            if n == 0 { break; }
            if f.resp.len + n > 16384 { f.over = true; break; } else { f.resp.append(buf[..n]); }
        }
        var resp: u8[>..] = [];
        resp.append(f.resp);
        let over = f.over;
        to_close(fi);
        to_response(si, ji, resp, over);
    }
}

// The responder's answer (ngx_ssl_ocsp_process_*, then ngx_ssl_stapling_ocsp_handler or ngx_ssl_ocsp_handler).
fn to_response(si: i64, ji: i64, r: const u8[:], over: bool) {
    if over { to_log(si, ji, 4, -1, "OCSP responder sent too long response"); to_fail(si, ji); return; }
    if r.len < 12 || !(r[..5] == "HTTP/") { to_log(si, ji, 4, -1, "OCSP responder sent invalid response"); to_fail(si, ji); return; }
    let sp = position(r, ' ');
    var code: i64 = 0;
    if sp > 0 && sp + 4 <= r.len { for k in 3 { let ch = r[sp + 1 + k]; if ch >= '0' && ch <= '9' { code = code * 10 + (ch - '0'); } } }
    var body = -1;
    for k in r.len - 1 {
        if r[k] != 10 { continue; }
        if r[k + 1] == 10 { body = k + 2; break; }
        if k + 2 < r.len && r[k + 1] == 13 && r[k + 2] == 10 { body = k + 3; break; }
    }
    if body < 0 { to_log(si, ji, 4, -1, "OCSP responder prematurely closed connection"); to_fail(si, ji); return; }
    if code != 200 {
        to_log(si, ji, 4, -1, str("OCSP responder sent invalid response status \"", code, "\""));
        to_fail(si, ji);
        return;
    }
    var st: i32 = 0;
    var valid: i64 = -1;
    var rc: i32 = 0;
    var ctx: u64 = 0;
    var leaf: u64 = 0;
    if si >= 0 {
        let s .= tl_staples[si];
        ctx = s.ctx; leaf = s.leaf;
        let chain = tls_ctx_chain_of(s.ctx, s.leaf);
        rc = tls_ocsp_verify(r[body..], s.leaf, s.issuer, s.ctx, chain, if s.verify { 2 } else { 1 }, st, valid);
    } else {
        let j .= to_jobs[ji];
        rc = tls_ocsp_verify(r[body..], j.cert, j.issuer, tl_confs[j.ti].ctx, j.chain, 0, st, valid);
    }
    if rc < 0 {
        var m: u8[>..] = [];
        if rc == -1 { m.append("d2i_OCSP_RESPONSE() failed"); }
        else if rc == -2 { format(m, "OCSP response not successful (", st, ": ", to_status_str(st), ")"); }
        else if rc == -3 { m.append("OCSP_response_get1_basic() failed"); }
        else if rc == -4 { m.append("OCSP_basic_verify() failed"); }
        else if rc == -5 { m.append("certificate status not found in the OCSP response"); }
        else if rc == -6 { m.append("OCSP_check_validity() failed"); }
        else { m.append("OCSP_cert_to_id() failed"); }
        if rc != -2 && rc != -5 { tls_errors(m); }
        to_log(si, ji, if rc == -7 { 3 } else { 4 }, -1, m);
        to_fail(si, ji);
        return;
    }
    if si < 0 {
        // ngx_ssl_ocsp_handler: the status goes to the cache, a good one moves on to the next certificate
        let zi = tl_confs[to_jobs[ji].ti].ocsp_cache;
        if zi >= 0 {
            var key: u8[>..] = [];
            key.append(to_jobs[ji].key);
            to_cache_put(zi, key, rc as i64, valid);
        }
        if rc != 0 { to_finish(ji, if rc == 1 { 2 } else { 3 }); return; }
        to_next(ji);
        return;
    }
    if rc != 0 {
        to_log(si, ji, 4, -1, str("certificate status \"", if rc == 1 { "revoked" } else { "unknown" }, "\" in the OCSP response"));
        to_done(si, false, -1);
        return;
    }
    tls_ctx_staple(ctx, leaf, r[body..]);
    to_done(si, true, if valid < 0 { 0x7fffffffffff } else { valid });
}
fn to_status_str(st: i32) -> u8[:] {
    return if st == 1 { "malformedrequest" } else if st == 2 { "internalerror" } else if st == 3 { "trylater" }
           else if st == 5 { "sigrequired" } else if st == 6 { "unauthorized" } else { "(UNKNOWN)" };
}

fn to_done(i: i64, ok: bool, valid: i64) {
    var st .= to_state(i);
    let now = ht_ms / 1000;
    st.loading = false;
    st.cur_addr = 0;
    if !ok { st.refresh = now + 300; return; }
    st.has = true;
    st.valid = valid;
    var r = valid - 300;
    if r > now + 3600 { r = now + 3600; }
    if r < now + 300 { r = now + 300; }
    st.refresh = r;
}

// fetch timeouts (60 s)
fn to_run_timers() {
    let n = to_f.len;
    for fi in n {
        if to_f[fi].st == 0 || to_f[fi].deadline > ht_mono { continue; }
        let si = to_f[fi].si;
        let ji = to_f[fi].ji;
        to_log(si, ji, 4, 110, "OCSP responder timed out");
        to_close(fi);
        to_fail(si, ji);
    }
}
fn to_timer_wait(t0: i32) -> i32 {
    if to_ready.len > 0 { return 0; }
    var t = t0;
    for &f in to_f {
        if f.st == 0 { continue; }
        let d = f.deadline - ht_mono;
        let w = if d < 0 { 0 } else { d as i32 };
        if t < 0 || w < t { t = w; }
    }
    return t;
}
