// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// TLS to http upstreams (ngx_http_upstream_ssl_init_connection, ngx_http_upstream_ssl_handshake, the peer
// session cache of proxy_ssl_session_reuse) and the upstream record I/O that goes through it.
import std;
import core.sys;
import core.hash;
import tls.tio;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import conf.inet;
import conf.http_conf;
import conf.http_upstream;
import upstream.uengine;
import tls.tconf;
import tls.tls;


fn up_fd_close(u: UpCtx&) {
    if u.ssl != 0 {
        tls_shutdown(u.ssl, if u.err || u.timedout { 1 } else { 0 });
        tl_free(u.ssl);
        u.ssl = 0;
    }
    io_close(u.fd);
    u.fd = -1;
}

fn up_read(u: UpCtx&, buf: u8[:]) -> i64 {
    if u.ssl == 0 { return io_read(u.fd, buf); }
    let n = tl_read(u.ssl, buf);
    up_ssl_save(u);
    return n;
}
fn up_writev4(u: UpCtx&, a: const u8[:], b: const u8[:], d: const u8[:], e: const u8[:]) -> i64 {
    if u.ssl == 0 { return uio_writev4(u.fd, a, b, d, e); }
    return tl_write4(u.ssl, a, b, d, e);
}
fn up_write(u: UpCtx&, a: const u8[:]) -> i64 {
    if u.ssl == 0 { return io_write(u.fd, a); }
    return tl_write(u.ssl, a);
}

// ---- sessions per (tu_conf, peer, ssl_name, client_cert) with LRU cap (proxy_ssl_session_reuse) ----
let UP_SESS_MAX = 256;
struct UpSess {
    tu: i64 = -1, key: i64 = -1, name_h: u64 = 0, cert_h: u64 = 0,
    lru: i64 = 0, len: i64 = 0, der: u8[8192] = [0; 8192],
}
var up_sess: UpSess[>..<] = [];
var up_sess_clk: i64 = 0;

fn up_sess_key(u: UpCtx&) -> i64 {
    if u.ub >= 0 && u.sel.peer >= 0 { return (u.ub << 24) | u.sel.peer; }
    return -1;
}
fn up_ssl_save(u: UpCtx&) {
    let ti = up_tu(u);
    let key = up_sess_key(u);
    let nh = hash_keyed(u.ssl_name[..]);
    let ch = u.ssl_cert_h;
    loop {
        var id: u8[>..] = [];
        var der: u8[>..] = [];
        if tls_take_session(u.ssl, id, der) == 0 { return; }
        if key < 0 || der.len <= 0 || der.len > 8192 { tls_cleanse(der[..]); continue; }
        var at = -1;
        var lru_at = 0;
        var lru_min = MAX_I64;
        for &s, i in up_sess {
            if s.tu == ti && s.key == key && s.name_h == nh && s.cert_h == ch { at = i; break; }
            if s.lru < lru_min { lru_min = s.lru; lru_at = i; }
        }
        if at < 0 {
            if up_sess.len < UP_SESS_MAX { up_sess.push(UpSess {}); at = up_sess.len - 1; }
            else { at = lru_at; tls_cleanse(up_sess[at].der[..]); }
        } else {
            tls_cleanse(up_sess[at].der[..]);
        }
        up_sess_clk++;
        var s .= up_sess[at];
        s.tu = ti; s.key = key; s.name_h = nh; s.cert_h = ch; s.lru = up_sess_clk;
        s.len = der.len;
        for k in der.len { s.der[k] = der[k]; }
        tls_cleanse(der[..]);
    }
}

fn up_tu(u: UpCtx&) -> i64 {
    if u.module == UM_UWSGI { return hc_locs[u.loc].uw.tu; }
    if u.module == UM_GRPC { return hc_locs[u.loc].gr.tu; }
    return hc_locs[u.loc].px.tu;
}

// Length of an SSL server name with optional :port stripped, preserving "[::1]" and bare IPv6 "::1".
fn up_ssl_name_len(name: const u8[:]) -> i64 {
    var e = name.len;
    if e > 0 && name[0] == '[' {
        let rb = position(name, ']');
        if rb >= 0 {
            let colon = position(name[rb..], ':');
            if colon >= 0 { e = rb + colon; }
        }
        return e;
    }
    var a6: u8[16] = [0; 16];
    if in6_addr(name, a6) { return e; }
    let colon = position(name, ':');
    if colon >= 0 { e = colon; }
    return e;
}

// Evaluates the TLS keepalive-isolation identity (tu_conf index, SNI hash, dynamic client-cert hash) for u.
fn up_tls_key(r: Req&, u: UpCtx&, tu_out: i64&, name_h: u64&, cert_h: u64&) {
    if !u.ssl_on { tu_out = -1; name_h = 0; cert_h = 0; return; }
    let ti = up_tu(u);
    tu_out = ti;
    name_h = 0;
    cert_h = 0;
    if ti < 0 || ti >= tu_confs.len { return; }
    let U .= tu_confs[ti];
    if tu_server_name(U) || tu_verify(U) {
        var name: u8[>..<] = [];
        if U.has_name { http_eval_cv(r, U.name, name); }
        else if u.res_vars { name.append(rq_s(r, u.res_host)); }
        else if u.ub >= 0 { name.append(hs(up_blocks[u.ub].name)); }
        let e = up_ssl_name_len(name[..]);
        let nm = name[..if e > 255 { 255 } else { e }];
        name_h = if nm.len > 0 { hash_keyed(nm) } else { 0 };
    }
    if U.cert_vars {
        var cp: u8[>..<] = [];
        http_eval_cv(r, U.cert_cv, cp);
        var kp: u8[>..<] = [];
        http_eval_cv(r, U.key_cv, kp);
        cert_h = hash_keyed2(ti as! u64, 1, cp[..], kp[..]);
    }
}

// ngx_http_upstream_ssl_init_connection, after the TCP connection is established.
fn up_ssl_start(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let ti = up_tu(u);
    let U .= tu_confs[ti];
    u.ssl = tls_conn_client(U.ctx, u.fd);
    if u.ssl == 0 { up_finalize(idx, ui, 500); return; }
    if ((u.module == UM_PROXY && hc_locs[u.loc].px.http_version == 2000) || u.module == UM_GRPC) && tls_set_alpn(u.ssl, "\x02h2") == 0 {
        var m: u8[>..] = [];
        m.append("SSL_set_alpn_protos() failed");
        tls_errors(m);
        hl_req_error(r, 4, -1, m);
        up_finalize(idx, ui, 500);
        return;
    }
    u.ssl_name.clear();
    if tu_server_name(U) || tu_verify(U) {
        var name: u8[>..<] = [];
        if U.has_name { http_eval_cv(r, U.name, name); }
        else if u.res_vars { name.append(rq_s(r, u.res_host)); }
        else if u.ub >= 0 { name.append(hs(up_blocks[u.ub].name)); }
        // a port in the name ($proxy_host, $http_host) is stripped without truncating bare IPv6
        let e = up_ssl_name_len(name[..]);
        let nm = name[..e];
        var ip6: u8[16] = [0; 16];
        let is_ip = nm.len > 0 && (nm[0] == '[' || up_ipv4_literal(nm) || in6_addr(nm, ip6));
        if tu_server_name(U) && nm.len > 0 && !is_ip {
            if tls_set_host_name(u.ssl, nm) == 0 {
                var m: u8[>..] = [];
                format(m, "SSL_set_tlsext_host_name(\"", nm, "\") failed");
                tls_errors(m);
                up_log(r, 4, -1, m, "SSL handshaking to upstream");
                up_finalize(idx, ui, 500);
                return;
            }
        }
        u.ssl_name.append(nm[..if nm.len > 255 { 255 } else { nm.len }]);
    }
    u.ssl_name_h = if u.ssl_name.len > 0 { hash_keyed(u.ssl_name[..]) } else { 0 };
    u.ssl_cert_h = 0;
    if U.cert_vars {
        var cp: u8[>..<] = [];
        http_eval_cv(r, U.cert_cv, cp);
        var kp: u8[>..<] = [];
        http_eval_cv(r, U.key_cv, kp);
        var e: u8[>..] = [];
        if cp.len > 0 && !tu_conn_cert(u.ssl, ti, cp, kp, e) {
            tls_errors(e);
            up_log(r, 4, -1, e, "SSL handshaking to upstream");
            up_finalize(idx, ui, 500);
            return;
        }
        u.ssl_cert_h = hash_keyed2(ti as! u64, 1, cp[..], kp[..]);
    }
    if tu_reuse(U) {
        let key = up_sess_key(u);
        let nh = hash_keyed(u.ssl_name[..]);
        let ch = u.ssl_cert_h;
        for &s in up_sess {
            if key >= 0 && s.tu == ti && s.key == key && s.name_h == nh && s.cert_h == ch {
                up_sess_clk++;
                s.lru = up_sess_clk;
                tls_set_session(u.ssl, s.der[..s.len]);
                break;
            }
        }
    }
    u.phase = UP_SSL;
    up_ssl_handshake(idx, ui);
}

fn up_ipv4_literal(s: const u8[:]) -> bool {
    var dots = 0;
    var digits = 0;
    for ch in s {
        if ch == '.' { if digits == 0 { return false; } dots++; digits = 0; continue; }
        if ch < '0' || ch > '9' { return false; }
        digits++;
        if digits > 3 { return false; }
    }
    return dots == 3 && digits > 0;
}

// ngx_http_upstream_ssl_handshake
fn up_ssl_handshake(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let rc = tls_handshake(u.ssl);
    if rc == 1 {
        up_untimer(u);
        let U .= tu_confs[up_tu(u)];
        if tu_verify(U) {
            var e: u8[>..] = [];
            let v = tls_verify_result(u.ssl, e);
            if v != 0 {
                up_log(r, 4, -1, str("upstream SSL certificate verify error: (", v, ":", e, ")"), "SSL handshaking to upstream");
                up_next(idx, ui, FT_ERROR);
                return;
            }
            if tls_check_host(u.ssl, u.ssl_name) == 0 {
                up_log(r, 4, -1, str("upstream SSL certificate does not match \"", u.ssl_name, "\""), "SSL handshaking to upstream");
                up_next(idx, ui, FT_ERROR);
                return;
            }
        }
        up_ssl_save(u);
        u.phase = UP_SEND;
        u.wready = true;
        up_send(idx, ui);
        return;
    }
    if rc == -1 || rc == -2 {
        if u.deadline == 0 { up_timer(u, ui, um_conf(u).connect_timeout); }
        return;
    }
    let err = if rc == -7 { tls_errno() as i64 } else { -1 };
    if rc == -4 || (rc == -7 && tls_has_error() == 0) {
        up_log(r, 4, err, "peer closed connection in SSL handshake", "SSL handshaking to upstream");
    } else {
        // upstream connections log handshake failures at error level, other SSL errors at crit
        let level = if tl_error_level(rc, err) == 7 { 4 } else { 3 };
        var m: u8[>..] = [];
        m.append("SSL_do_handshake() failed");
        tls_errors(m);
        up_log(r, level, err, m, "SSL handshaking to upstream");
    }
    u.err = true;
    up_next(idx, ui, FT_ERROR);
}
