// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// HTTPS connections (ngx_http_ssl_handshake, ngx_http_ssl_servername, the SSL checks of ngx_http_process_request):
// the first byte decides between a TLS handshake and a plain request on an ssl port; the handshake pauses at the
// ClientHello so the server is chosen here by SNI, and at the certificate callback when ssl_certificate has
// variables. Record I/O goes through the cn_* wrappers of http/hstate.goose.
import std;
import core.sys;
import core.uring;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hproc;
import conf.http_conf;
import http.hpp;
import http.hconn;
import tls.tconf;
import tls.tio;
import tls.tls;
import tls.tocsp;
import http.h2;

extern fn io_peek(fd: i32, buf: u8[:]) -> i64;

let ACT_SSL = 12;

fn hs_srv_tls(srv: i64) -> i64 { return hc_srvs[srv].tls; }

// Peeks the first bytes of a connection on an ssl address (ngx_http_ssl_handshake): 1 go on (handshake started or
// plain request), 0 wait for more, -1 the connection was closed.
fn ht_check(idx: i64) -> i64 {
    var c .= hn_conns.items[idx];
    let a .= hc_addrs[c.addr];
    let want_pp = a.pp && !c.pp_done;
    var buf: u8[4097] = [0; 4097];
    let n = io_peek(c.fd, buf[..if want_pp { 4097 } else { 1 }]);
    if n < 0 {
        if -n == E_AGAIN { c.rready = false; return 0; }
        hl_conn_error(c, 7, -n, "recv() failed", 0);
        hn_close(idx);
        return -1;
    }
    if n == 0 {
        hl_conn_error(c, 7, -1, "client closed connection", 0);
        hn_close(idx);
        return -1;
    }
    var first = buf[0];
    if want_pp {
        c.pp_done = true;
        if c.ib_cap < n { hn_grow(c.ib_off, c.ib_cap, n); }
        hn_mem.items[c.ib_off..c.ib_off + n].move_from(buf[..n]);
        c.ib_len = n;
        let used = pp_read(c);
        c.ib_len = 0;
        if used < 0 { hn_close(idx); return -1; }
        var sink: u8[4097] = [0; 4097];
        if io_read(c.fd, sink[..used]) != used { hn_close(idx); return -1; }
        if n == used { return 1; }      // more is to come: peek again
        first = buf[used];
    }
    if (first & 0x80) != 0 || first == 0x16 {
        let def = a.def_srv;
        let ti = hs_srv_tls(def);
        let ssl = tls_conn_new(tl_confs[ti].ctx, c.fd);
        if ssl == 0 { hn_close(idx); return -1; }
        tls_13_track(ssl);
        c.ssl = ssl;
        c.tls_on = true;
        c.ssl_t0 = ti;
        c.ssl_tc = ti;
        c.ssl_hs = true;
        return 1;
    }
    c.ssl_plain = true;
    return 1;
}

// The ClientHello pause: the virtual server of the SNI name (ngx_http_ssl_servername), the session staged from
// the shared cache, then the handshake resumes.
fn ht_hello(idx: i64) {
    var c .= hn_conns.items[idx];
    var host: u8[>..] = [];
    let k = tl_sni(c.ssl, host);
    if k > 1 { tls_hello_done(c.ssl, k as i32); return; }
    var srv = hc_addrs[c.addr].def_srv;
    if k == 1 && host.len > 0 {
        var hl: i64 = 0;
        var port: i64 = 0;
        if hp_validate_host(host, hl, port) {
            var low: u8[>..] = [];
            for ch in host[..hl] { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
            var re: u64 = 0;
            let s = hx_find_server(c.addr, low, re);
            if s >= 0 {
                srv = s;
                c.ssl_srv = s;
                c.ssl_re = re;
                let ti = hs_srv_tls(s);
                if tl_confs[ti].ctx != 0 { tls_set_ctx(c.ssl, tl_confs[ti].ctx); c.ssl_tc = ti; }
            }
        }
    }
    // ngx_http_ssl_alpn_select: "h2" first when HTTP/2 is on for the server or the address
    tls_conn_alpn(c.ssl, if hc_srvs[srv].h2_on || hc_addrs[c.addr].h2 { "\x02h2\x08http/1.1\x08http/1.0\x08http/0.9" } else { "\x08http/1.1\x08http/1.0\x08http/0.9" }, 1);
    tl_hello(c.ssl, c.ssl_t0);
    to_kick(tl_confs[c.ssl_tc].ctx);
    if tl_confs[hs_srv_tls(srv)].reject == 1 {
        c.ssl_rejected = true;
        tls_hello_done(c.ssl, 112);
        return;
    }
    tls_hello_done(c.ssl, 0);
}

// The certificate pause (ngx_http_ssl_certificate): evaluate ssl_certificate / ssl_certificate_key of the chosen
// server with a request that only serves variables, and load them.
fn ht_cert(idx: i64) {
    var c .= hn_conns.items[idx];
    let srv = if c.ssl_srv >= 0 { c.ssl_srv } else { hc_addrs[c.addr].def_srv };
    let ti = c.ssl_tc;
    let T = tl_confs[ti];
    var tr = pf_req_tls;
    tr.conn = idx;
    tr.srv = srv;
    tr.loc = hc_srvs[srv].loc;
    tr.logged = true;
    var ok = true;
    for k in T.certs_n {
        var cp: u8[>..<] = [];
        http_eval_cv(tr, tl_cvs[T.cv_start + 2 * k], cp);
        var kp: u8[>..<] = [];
        http_eval_cv(tr, tl_cvs[T.cv_start + 2 * k + 1], kp);
        var cpath: u8[>..] = [];
        tl_path(cpath, cp);
        var kpath: u8[>..] = [];
        tl_path(kpath, kp);
        var e: u8[>..] = [];
        if !tl_conn_cert(c.ssl, ti, cpath, kpath, e) {
            tls_errors(e);
            hl_conn_error(c, 4, -1, e, ACT_SSL);
            ok = false;
            break;
        }
    }
    c.ab_len = 0;
    tls_cert_done(c.ssl, if ok { 1 } else { 0 });
}
var pf_req_tls = Req {};

// Drives the handshake: 1 done (the connection reads requests over TLS), 0 waiting, -1 closed.
fn ht_handshake(idx: i64) -> i64 {
    loop {
        var c .= hn_conns.items[idx];
        if c.ssl_ocspw {
            if to_pending(c.ssl) { return 0; }
            c.ssl_ocspw = false;
            return ht_handshaked(idx);
        }
        let r = tls_handshake(c.ssl);
        if r == 1 {
            tl_sync_sessions(c.ssl, c.ssl_t0);
            let v = to_validate(c.ssl, c.ssl_tc, 1, idx, c.gen);
            if v == 0 { c.ssl_ocspw = true; return 0; }
            if v < 0 {
                var m: u8[>..] = [];
                m.append("X509_verify_cert() failed");
                tls_errors(m);
                hl_conn_error(c, 4, -1, m, ACT_SSL);
                c.ssl_quiet = true;
                hn_close(idx);
                return -1;
            }
            return ht_handshaked(idx);
        }
        if r == -3 { ht_hello(idx); continue; }
        if r == -6 { ht_cert(idx); continue; }
        if r == -1 || r == -2 {
            if r == -1 { c.rready = false; }
            if c.deadline == 0 { hn_timer(c, idx, hc_srvs[hc_addrs[c.addr].def_srv].client_header_timeout); }
            return 0;
        }
        // errors (ngx_ssl_handshake)
        let err = if r == -7 { tls_errno() as i64 } else { -1 };
        if r == -4 || (r == -7 && tls_has_error() == 0) {
            hl_conn_error(c, 7, err, "peer closed connection in SSL handshake", ACT_SSL);
        } else if c.ssl_rejected {
            tls_clear_errors();
            hl_conn_error(c, 7, err, "handshake rejected", ACT_SSL);
        } else {
            let level = tl_error_level(r, err);
            var m: u8[>..] = [];
            m.append("SSL_do_handshake() failed");
            tls_errors(m);
            hl_conn_error(c, level, err, m, ACT_SSL);
        }
        c.ssl_quiet = true;
        tl_sync_sessions(c.ssl, c.ssl_t0);
        hn_close(idx);
        return -1;
    }
    return -1;
}

// The SSL checks of ngx_http_process_request: 0, or the status to finalize with (497, 495, 496).
fn ht_request_checks(r: Req&) -> i64 {
    var c .= rc_of(r);
    if !hc_addrs[c.addr].ssl && !hc_addrs[c.addr].quic { return 0; }
    if !c.tls_on {
        hl_req_error(r, 7, -1, "client sent plain HTTP request to HTTPS port");
        return 497;
    }
    if c.ssl == 0 { return 0; }
    let T .= tl_confs[hs_srv_tls(r.srv)];
    if T.verify <= 0 { return 0; }
    var e: u8[>..] = [];
    let rc = tls_verify_result(c.ssl, e);
    if rc != 0 && (T.verify != 3 || !(rc == 18 || rc == 19 || rc == 20 || rc == 27 || rc == 21)) {
        hl_req_error(r, 7, -1, str("client SSL certificate verify error: (", rc, ":", e, ")"));
        ht_remove_session(c);
        return 495;
    }
    if T.verify == 1 && tls_peer_has_cert(c.ssl) == 0 {
        hl_req_error(r, 7, -1, "client sent no required SSL certificate");
        ht_remove_session(c);
        return 496;
    }
    var oe: u8[>..] = [];
    if !tl_ocsp_status_req(c.ssl, T.ocsp > 0, oe) {
        hl_req_error(r, 7, -1, str("client SSL certificate verify error: ", oe));
        ht_remove_session(c);
        return 495;
    }
    return 0;
}
fn ht_remove_session(c: Conn&) {
    if c.ssl_t0 < 0 { return; }
    let T .= tl_confs[c.ssl_t0];
    if T.zone < 0 { return; }
    var id: u8[>..] = [];
    tls_session_id(c.ssl, id);
    tl_cache_remove(T.zone, id);
}

fn ht_no_verify(srv: i64) -> bool { return tl_confs[hs_srv_tls(srv)].verify <= 0; }

// ngx_http_set_virtual_server with TLS/SNI: 0, or 421 when the Host names a different server than the
// negotiated one (including no-SNI / unknown-SNI / stream-passed TLS) and the target verifies client certs.
fn ht_virtual_server(r: Req&, host: const u8[:], best: i64&) -> i64 {
    var c .= rc_of(r);
    if c.ssl == 0 { return 0; }
    var sn: u8[>..] = [];
    tls_server_name(c.ssl, sn);
    var hl: i64 = 0;
    var port: i64 = 0;
    if sn.len > 0 && hp_validate_host(sn, hl, port) {
        var same = hl == host.len;
        if same { for k in hl { let ch = sn[k]; if (if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }) != host[k] { same = false; } } }
        if same && c.ssl_tc >= 0 {
            if c.ssl_srv >= 0 { best = -2; }
            return 0;
        }
    }
    let target = if best >= 0 { best } else { hc_addrs[c.addr].def_srv };
    // Server whose TLS context performed the handshake (-1 if TLS was terminated by stream pass).
    let hs_srv = if c.ssl_srv >= 0 { c.ssl_srv } else if c.ssl_tc >= 0 { hc_addrs[c.addr].def_srv } else { -1 };
    if tl_confs[hs_srv_tls(target)].verify > 0 && (sn.len > 0 || target != hs_srv) {
        hl_req_error(r, 7, -1, "client attempted to request the server name different from the one that was negotiated");
        return 421;
    }
    return 0;
}

// The handshake (and the client certificate check) is over: HTTP/2 when ALPN chose "h2" (ngx_http_ssl_handshake_handler),
// else requests. 1: go on reading requests, 0: the connection is HTTP/2 now (or closed on OOM).
fn ht_handshaked(idx: i64) -> i64 {
    var c .= hn_conns.items[idx];
    c.ssl_hs = false;
    c.rready = true;
    let srv = if c.ssl_srv >= 0 { c.ssl_srv } else { hc_addrs[c.addr].def_srv };
    var is_h2 = false;
    if hc_srvs[srv].h2_on || hc_addrs[c.addr].h2 {
        var p: u8[>..] = [];
        tls_alpn(c.ssl, p);
        if p == "h2" { is_h2 = true; }
    }
    let old_ssl = c.ssl;
    let drop_ssl = old_ssl != 0 && c.ssl_re == 0 && hc_addrs[c.addr].ssl_can_drop;
    let ti = tl_fast_attach(old_ssl, c.fd, tl_confs[c.ssl_tc].buffer_size, drop_ssl);
    if ti == -2 {
        tl_conn_done(old_ssl);
        c.ssl = 0;
        hn_close(idx);
        return 0;
    }
    c.t13 = ti;
    if c.t13 >= 0 {
        c.ktls = false;
        if drop_ssl {
            tl_conn_done(old_ssl);
            c.ssl = 0;
            ht_ssl_dropped++;
            if ht_ssl_dropped >= 16 {
                ht_ssl_dropped = 0;
                let _ = trim_memory();
                io_malloc_trim();
            }
        }
        if ur_active && c.fd >= 0 {
            io_epoll_ctl(hn_ep, 2, c.fd, 0, 0);
            ur_conn_attach(idx, c.gen, c.fd);
            c.ur_id = idx as i32;
            tl_fast_set_ur(c.t13, c.ur_id);
        }
    }
    else { tls_13_untrack(c.ssl); }
    if is_h2 { h2_init(idx); return 0; }
    return 1;
}

// A connection that waited for its client certificate check goes on.
fn ht_ocsp_resume(idx: i64, gen: u32) {
    if idx >= hn_conns.items.len { return; }
    var c .= hn_conns.items[idx];
    if c.st == CS_FREE || c.gen != gen || !c.ssl_ocspw { return; }
    hn_drive(idx);
}
