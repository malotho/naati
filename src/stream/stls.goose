// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Stream TLS (ngx_stream_ssl_module): the SSL phase of a session on a "listen ... ssl" address, SNI server
// selection (ngx_stream_ssl_servername, also used by ssl_preread), the client certificate checks, and the record
// I/O wrappers of the client and upstream sides.
import std;
import core.sys;
import core.hash;
import tls.tio;
import http.hsys;
import http.htime;
import http.hstate;
import http.hlog;
import http.hreq;
import conf.http_conf;
import conf.http_rewrite;
import conf.stream_conf;
import stream.stream;
import tls.tconf;
import tls.tls;
import tls.tocsp;
import conf.http_upstream;
import upstream.utls;
import http.hconn;
import conf.inet;
import conf.values;
import conf.http_compile;

let SA_SSL = 11;

fn st_ssl_listen(s: SSess&) -> bool {
    if s.udp { return false; }
    let l0 = sm_listens[s.ls];
    for &l in sm_listens { if l.addr == l0.addr && l.port == l0.port && !l.udp && l.ssl { return true; } }
    return false;
}

// ngx_stream_find_virtual_server over the names of the session's socket: the server or -1; captures of a regex
// name are kept for the session.
fn st_find_server(s: SSess&, host: const u8[:]) -> i64 {
    var e = -1;
    for &x, i in sm_socknames { if x.sock == s.sock { e = i; } }
    if e < 0 { return -1; }
    let E = sm_socknames[e];
    for k in E.n {
        let nm .= sm_snames[E.start + k];
        if nm.kind == 0 && hs(nm.name) == host { return nm.srv; }
    }
    var best = -1;
    var blen = -1;
    for k in E.n {
        let nm .= sm_snames[E.start + k];
        if nm.kind != 1 { continue; }
        let suf = hs(nm.name);
        if host.len > suf.len && host[host.len - suf.len..] == suf && suf.len > blen { blen = suf.len; best = nm.srv; }
    }
    if best >= 0 { return best; }
    blen = -1;
    for k in E.n {
        let nm .= sm_snames[E.start + k];
        if nm.kind != 2 { continue; }
        let pre = hs(nm.name);
        if host.len > pre.len && host[..pre.len] == pre && pre.len > blen { blen = pre.len; best = nm.srv; }
    }
    if best >= 0 { return best; }
    if host.len == 0 || !E.has_regex { return -1; }
    for k in E.n {
        let nm .= sm_snames[E.start + k];
        if nm.kind != 3 { continue; }
        var ov: i32[20] = [-1; 20];
        let rc = re_match(nm.regex, host, ov);
        if rc < 0 { continue; }
        ss_cap_subj.clear();
        ss_cap_subj.append(host);
        ss_cap_ov = ov;
        ss_cap_n = if rc == 0 { 10 } else { rc as i64 };
        ss_cap_idx = s.idx;
        ss_cap_gen = s.gen;
        let ri = hr_re_vars(nm.regex);
        if ri >= 0 {
            let rv = hr_revars[ri];
            for q in rv.n {
                let cv = hr_capvars[rv.start + q];
                let g = cv.group * 2;
                if g + 1 < 20 && ov[g] >= 0 && ov[g + 1] >= ov[g] {
                    let b0 = ov[g] as i64;
                    let b1 = ov[g + 1] as i64;
                    ss_vs_put(s, cv.uvar, true, host[b0..b1]);
                } else { ss_vs_put(s, cv.uvar, true, ""); }
            }
        }
        return nm.srv;
    }
    return -1;
}

// ngx_stream_validate_host then ngx_stream_find_virtual_server: the session moves to the server of name host.
// low: lowercase the name first (the TLS servername callback does, ssl_preread does not).
fn st_set_server(s: SSess&, host: const u8[:], low: bool) -> i64 {
    var hl: i64 = 0;
    var port: i64 = 0;
    if host.len == 0 || !hp_validate_host(host, hl, port) { return -1; }
    var h: u8[>..] = [];
    for ch in host[..hl] { h.push(if low && ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
    let srv = st_find_server(s, h);
    if srv >= 0 { s.srv = srv; }
    return srv;
}

fn st_hello(s: SSess&) {
    var host: u8[>..] = [];
    let k = tl_sni(s.ssl, host);
    if k > 1 { tls_hello_done(s.ssl, k as i32); return; }
    if k == 1 {
        let srv = st_set_server(s, host, true);
        if srv >= 0 {
            let ti = sm_srvs[srv].tls;
            if tl_confs[ti].ctx != 0 { tls_set_ctx(s.ssl, tl_confs[ti].ctx); s.ssl_tc = ti; }
        }
    }
    tls_conn_alpn(s.ssl, hs(tl_confs[s.ssl_tc].alpn_w), if tl_confs[s.ssl_tc].alpn_ok { 1 } else { 0 });
    tl_hello(s.ssl, s.ssl_t0);
    to_kick(tl_confs[s.ssl_tc].ctx);
    if tl_confs[sm_srvs[s.srv].tls].reject == 1 {
        s.ssl_rejected = true;
        tls_hello_done(s.ssl, 112);
        return;
    }
    tls_hello_done(s.ssl, 0);
}

fn st_cert(s: SSess&) {
    let T = tl_confs[s.ssl_tc];
    var ok = true;
    for k in T.certs_n {
        var cp: u8[>..<] = [];
        ss_eval(s, tl_cvs[T.cv_start + 2 * k], cp);
        var kp: u8[>..<] = [];
        ss_eval(s, tl_cvs[T.cv_start + 2 * k + 1], kp);
        var cpath: u8[>..] = [];
        tl_path(cpath, cp);
        var kpath: u8[>..] = [];
        tl_path(kpath, kp);
        var e: u8[>..] = [];
        if !tl_conn_cert(s.ssl, s.ssl_tc, cpath, kpath, e) {
            tls_errors(e);
            ss_log(s, 4, -1, e, true);
            ok = false;
            break;
        }
    }
    tls_cert_done(s.ssl, if ok { 1 } else { 0 });
}

// The SSL phase (ngx_stream_ssl_handler): SS_OK, SS_AGAIN, or the status to finalize with.
fn st_ssl_phase(s: SSess&, timedout: bool) -> i64 {
    if s.ssl == 0 {
        if !st_ssl_listen(s) { return SS_OK; }
        let S .= sm_srvs[s.srv];
        if S.tcp_nodelay == 1 && s.pfam != 1 { hio_nodelay(s.fd); }
        let ti = S.tls;
        s.ssl = tls_conn_new(tl_confs[ti].ctx, s.fd);
        if s.ssl == 0 { return 500; }
        s.ssl_t0 = ti;
        s.ssl_tc = ti;
        s.ssl_hs = true;
    }
    if s.ssl_hs {
        s.action = SA_SSL;
        if timedout { s.ssl_quiet = true; return 500; }
        loop {
            if s.ssl_ocspw {
                if to_pending(s.ssl) { return SS_AGAIN; }
                s.ssl_ocspw = false;
                break;
            }
            let r = tls_handshake(s.ssl);
            if r == 1 {
                tl_sync_sessions(s.ssl, s.ssl_t0);
                let v = to_validate(s.ssl, s.ssl_tc, 2, s.idx, s.gen);
                if v == 0 {
                    s.ssl_ocspw = true;
                    s.rh = SRH_PHASES;
                    s.wh = SWH_PHASES;
                    return SS_AGAIN;
                }
                if v < 0 {
                    var m: u8[>..] = [];
                    m.append("X509_verify_cert() failed");
                    tls_errors(m);
                    ss_log(s, 4, -1, m, true);
                    s.ssl_quiet = true;
                    return 500;
                }
                break;
            }
            if r == -3 { st_hello(s); continue; }
            if r == -6 { st_cert(s); continue; }
            if r == -1 || r == -2 {
                if r == -1 { s.rready = false; } else { s.wready = false; }
                if s.tm[0] == 0 { ss_timer(s, 0, tl_confs[sm_srvs[s.srv].tls].hs_timeout); }
                s.rh = SRH_PHASES;
                s.wh = SWH_PHASES;
                return SS_AGAIN;
            }
            let err = if r == -7 { tls_errno() as i64 } else { -1 };
            if r == -4 || (r == -7 && tls_has_error() == 0) {
                ss_log(s, 7, err, "peer closed connection in SSL handshake", true);
            } else if s.ssl_rejected {
                tls_clear_errors();
                ss_log(s, 7, err, "handshake rejected", true);
            } else {
                var m: u8[>..] = [];
                m.append("SSL_do_handshake() failed");
                tls_errors(m);
                ss_log(s, tl_error_level(r, err), err, m, true);
            }
            s.ssl_quiet = true;
            tl_sync_sessions(s.ssl, s.ssl_t0);
            return 500;
        }
        s.ssl_hs = false;
        tl_sync_sessions(s.ssl, s.ssl_t0);
        ss_untimer(s, 0);
        s.wh = SWH_NONE;
        s.rready = true;
    }
    let T .= tl_confs[sm_srvs[s.srv].tls];
    if T.verify > 0 {
        var e: u8[>..] = [];
        let rc = tls_verify_result(s.ssl, e);
        if rc != 0 && (T.verify != 3 || !(rc == 18 || rc == 19 || rc == 20 || rc == 27 || rc == 21)) {
            ss_log(s, 7, -1, str("client SSL certificate verify error: (", rc, ":", e, ")"), true);
            st_remove_session(s);
            return 500;
        }
        if T.verify == 1 && tls_peer_has_cert(s.ssl) == 0 {
            ss_log(s, 7, -1, "client sent no required SSL certificate", true);
            st_remove_session(s);
            return 500;
        }
        var oe: u8[>..] = [];
        if !tl_ocsp_status_req(s.ssl, T.ocsp > 0, oe) {
            ss_log(s, 7, -1, str("client SSL certificate verify error: ", oe), true);
            st_remove_session(s);
            return 500;
        }
    }
    return SS_OK;
}
fn st_remove_session(s: SSess&) {
    let T .= tl_confs[s.ssl_t0];
    if T.zone < 0 { return; }
    var id: u8[>..] = [];
    tls_session_id(s.ssl, id);
    tl_cache_remove(T.zone, id);
}

fn st_close(s: SSess&) {
    if s.ssl != 0 {
        tls_shutdown(s.ssl, if s.ssl_quiet || s.u_err { 1 } else { 0 });
        tl_conn_done(s.ssl);
        tl_free(s.ssl);
        s.ssl = 0;
    }
}

// ---- record I/O ----
fn st_read(s: SSess&, from_up: bool, buf: u8[:]) -> i64 {
    if from_up { return if s.ussl != 0 { st_uread(s, buf) } else { io_read(s.ufd, buf) }; }
    if s.ssl != 0 { return tl_read(s.ssl, buf); }
    return io_read(s.fd, buf);
}
fn st_cwrite(s: SSess&, a: const u8[:]) -> i64 {
    if s.ssl != 0 { return tl_write(s.ssl, a); }
    return io_write(s.fd, a);
}
fn st_uwrite(s: SSess&, a: const u8[:]) -> i64 {
    if s.ussl != 0 { return tl_write(s.ussl, a); }
    return io_write(s.ufd, a);
}
fn st_uread(s: SSess&, buf: u8[:]) -> i64 {
    let n = tl_read(s.ussl, buf);
    st_up_save(s);
    return n;
}
fn st_up_save(s: SSess&) { st_up_save_sess(s); }

// ---- TLS to the upstream (ngx_stream_proxy_ssl_init_connection) ----
let SUH_SSL = 3;
let ST_SESS_MAX = 256;
struct StSess {
    tu: i64 = -1, key: i64 = -1, name_h: u64 = 0, cert_h: u64 = 0,
    lru: i64 = 0, len: i64 = 0, der: u8[8192] = [0; 8192],
}
var st_sess: StSess[>..<] = [];
var st_sess_clk: i64 = 0;

fn st_sess_key(s: SSess&) -> i64 {
    if s.ub >= 0 && s.sel.peer >= 0 { return (1 << 40) | (s.ub << 24) | s.sel.peer; }
    if s.direct && !s.d_unix {
        if s.ra_n > 0 {
            let h = hash_keyed(ss_get(s, s.pn_off, s.pn_len));
            return (3 << 56) | ((h & 0x00ffffffffffffff) as i64);
        }
        if s.d_fam == 6 {
            let h = hash_keyed_u64(s.d_port as! u64, s.d_addr6[..]);
            return (3 << 56) | ((h & 0x00ffffffffffffff) as i64);
        }
        return (2 << 40) | ((s.d_addr as i64) << 16) | s.d_port;
    }
    return -1;
}
fn st_up_save_sess(s: SSess&) {
    let ti = sm_srvs[s.srv].tu;
    let key = st_sess_key(s);
    let nh = hash_keyed(s.ussl_name[..]);
    let ch = s.ussl_cert_h;
    loop {
        var id: u8[>..] = [];
        var der: u8[>..] = [];
        if tls_take_session(s.ussl, id, der) == 0 { return; }
        if key < 0 || der.len <= 0 || der.len > 8192 { tls_cleanse(der[..]); continue; }
        var at = -1;
        var lru_at = 0;
        var lru_min = MAX_I64;
        for &x, i in st_sess {
            if x.tu == ti && x.key == key && x.name_h == nh && x.cert_h == ch { at = i; break; }
            if x.lru < lru_min { lru_min = x.lru; lru_at = i; }
        }
        if at < 0 {
            if st_sess.len < ST_SESS_MAX { st_sess.push(StSess {}); at = st_sess.len - 1; }
            else { at = lru_at; tls_cleanse(st_sess[at].der[..]); }
        } else {
            tls_cleanse(st_sess[at].der[..]);
        }
        st_sess_clk++;
        var x .= st_sess[at];
        x.tu = ti; x.key = key; x.name_h = nh; x.cert_h = ch; x.lru = st_sess_clk;
        x.len = der.len;
        for k in der.len { x.der[k] = der[k]; }
        tls_cleanse(der[..]);
    }
}

// Called from ss_init_upstream: true when the upstream TLS handshake took over (the session continues in
// st_up_handshake).
fn st_up_ssl(s: SSess&) -> bool {
    let S .= sm_srvs[s.srv];
    if s.udp || S.px_ssl != 1 || s.ussl != 0 { return false; }
    if s.send_pp {
        ss_pp_write(s);
        s.send_pp = false;
        let n = io_write(s.ufd, s.pph[..]);
        if n != s.pph.len { ss_log(s, 4, if n < 0 { -n } else { -1 }, "send() failed", true); ss_px_finalize(s, 502); return true; }
        s.u_sent += n;
        s.pph.clear();
        s.pph_pos = 0;
    }
    let U .= tu_confs[S.tu];
    s.ussl = tls_conn_client(U.ctx, s.ufd);
    if s.ussl == 0 { ss_px_finalize(s, 500); return true; }
    s.ussl_name.clear();
    if tu_server_name(U) || tu_verify(U) {
        var name: u8[>..<] = [];
        if U.has_name { ss_eval(s, U.name, name); }
        else if s.ub >= 0 { name.append(hs(up_blocks[s.ub].name)); }
        var ga = GAddr {};
        var nm = name[..];
        if !in_parse_addr(name[..], ga) {
            var e = name.len;
            var p = 0;
            if e > 0 && name[0] == '[' { let rb = position(name[..], ']'); if rb >= 0 { p = rb; } }
            let colon = position(name[p..], ':');
            if colon >= 0 { e = p + colon; }
            nm = name[..e];
        }
        if tu_server_name(U) && nm.len > 0 && nm[0] != '[' && !in_parse_addr(nm, ga) {
            if tls_set_host_name(s.ussl, nm) == 0 { ss_px_finalize(s, 500); return true; }
        }
        s.ussl_name.append(nm[..if nm.len > 255 { 255 } else { nm.len }]);
    }
    s.ussl_cert_h = 0;
    if U.cert_vars {
        var cp: u8[>..<] = [];
        ss_eval(s, U.cert_cv, cp);
        var kp: u8[>..<] = [];
        ss_eval(s, U.key_cv, kp);
        var e: u8[>..] = [];
        if cp.len > 0 && !tu_conn_cert(s.ussl, S.tu, cp, kp, e) {
            tls_errors(e);
            ss_log(s, 4, -1, e, true);
            ss_px_finalize(s, 500);
            return true;
        }
        s.ussl_cert_h = hash_keyed2(S.tu as! u64, 2, cp[..], kp[..]);
    }
    if tu_reuse(U) {
        let key = st_sess_key(s);
        let nh = hash_keyed(s.ussl_name[..]);
        let ch = s.ussl_cert_h;
        for &x in st_sess {
            if key >= 0 && x.tu == S.tu && x.key == key && x.name_h == nh && x.cert_h == ch {
                st_sess_clk++;
                x.lru = st_sess_clk;
                tls_set_session(s.ussl, x.der[..x.len]);
                break;
            }
        }
    }
    s.uh = SUH_SSL;
    s.urready = true;
    ss_post(s, 2);      // the handshake starts from the posted queue (ss_up_read)
    return true;
}

fn st_up_handshake(s: SSess&, timedout: bool) {
    let S .= sm_srvs[s.srv];
    if timedout {
        ss_log(s, 4, 110, "upstream timed out", true);
        ss_next_upstream(s);
        return;
    }
    let rc = tls_handshake(s.ussl);
    if rc == 1 {
        ss_untimer(s, 3);
        let U .= tu_confs[S.tu];
        if tu_verify(U) {
            var e: u8[>..] = [];
            let v = tls_verify_result(s.ussl, e);
            if v != 0 {
                ss_log(s, 4, -1, str("upstream SSL certificate verify error: (", v, ":", e, ")"), true);
                ss_next_upstream(s);
                return;
            }
            if tls_check_host(s.ussl, s.ussl_name) == 0 {
                ss_log(s, 4, -1, str("upstream SSL certificate does not match \"", s.ussl_name, "\""), true);
                ss_next_upstream(s);
                return;
            }
        }
        st_up_save_sess(s);
        s.uwready = true;
        ss_init_upstream(s);
        return;
    }
    if rc == -1 || rc == -2 {
        if rc == -1 { s.urready = false; } else { s.uwready = false; }
        if s.tm[3] == 0 { ss_timer(s, 3, S.connect_timeout); }
        return;
    }
    let err = if rc == -7 { tls_errno() as i64 } else { -1 };
    if rc == -4 || (rc == -7 && tls_has_error() == 0) {
        ss_log(s, 4, err, "peer closed connection in SSL handshake", true);
    } else {
        let level = if tl_error_level(rc, err) == 7 { 4 } else { 3 };
        var m: u8[>..] = [];
        m.append("SSL_do_handshake() failed");
        tls_errors(m);
        ss_log(s, level, err, m, true);
    }
    s.u_err = true;
    ss_next_upstream(s);
}

// ---- pass (ngx_stream_pass_handler) ----
fn st_pass(s: SSess&) {
    let S .= sm_srvs[s.srv];
    if s.udp { ss_log(s, 4, -1, "cannot pass udp connection", true); ss_finalize(s, 500); return; }
    if s.pre_n > 0 { ss_log(s, 4, -1, "cannot pass connection with preread data", true); ss_finalize(s, 500); return; }
    var fam = S.pass_fam;
    var addr = S.pass_addr;
    var a6 = S.pass_a6;
    var port = S.pass_port;
    if S.pass_var {
        var v: u8[>..<] = [];
        ss_eval(s, S.pass_cv, v);
        var u = InUrl {};
        if !in_parse_url(v[..], false, u) {
            if u.err[..] == "invalid port" { ss_log(s, 4, -1, str("invalid port in pass \"", v, "\""), true); }
            else { ss_log(s, 4, -1, str("no addresses in pass \"", v, "\""), true); }
            ss_finalize(s, 500);
            return;
        }
        if u.fam != 4 && u.fam != 6 {
            ss_log(s, 4, -1, str("no addresses in pass \"", v, "\""), true);
            ss_finalize(s, 500);
            return;
        }
        if u.no_port {
            ss_log(s, 4, -1, str("no port in pass \"", v, "\""), true);
            ss_finalize(s, 500);
            return;
        }
        fam = u.fam;
        addr = u.v4;
        a6 = u.v6;
        port = u.port;
    }
    var si = -1;
    if fam == 6 {
        for &k, i in hc_socks {
            if k.udp || k.port != port || k.fd < 0 { continue; }
            let xi = hc_xa(k.addr);
            if xi < 0 || hc_xaddrs[xi].fam != 6 { continue; }
            if hc_xaddrs[xi].a6 == a6 { si = i; break; }
            if hc_is_v6_wild(k.addr) && si < 0 { si = i; }
        }
    } else {
        for &k, i in hc_socks {
            if k.udp || k.port != port || k.fd < 0 { continue; }
            if k.addr == addr { si = i; break; }
            if k.addr == 0 && si < 0 { si = i; }
        }
    }
    if si < 0 || hc_socks[si].mail >= 0 {
        var t: u8[>..] = [];
        in_ntop_port(t, fam, addr, a6, port);
        ss_log(s, 4, -1, str("port not found for \"", t, "\""), true);
        ss_finalize(s, 200);
        return;
    }
    var lraw: u8[24] = [0; 24];
    lraw[0] = fam as u8;
    lraw[2] = ((port >> 8) & 255) as u8;
    lraw[3] = (port & 255) as u8;
    var is_wild = false;
    if fam == 6 {
        is_wild = true;
        for j in 16 {
            lraw[4 + j] = a6[j];
            if a6[j] != 0 { is_wild = false; }
        }
    } else {
        is_wild = addr == 0;
        lraw[4] = ((addr >> 24) & 255) as u8;
        lraw[5] = ((addr >> 16) & 255) as u8;
        lraw[6] = ((addr >> 8) & 255) as u8;
        lraw[7] = (addr & 255) as u8;
    }
    let fd = s.fd;
    let ssl = s.ssl;
    let pa = s.praw;
    let number = s.number;
    s.fd = -1;
    s.ssl = 0;
    ss_close(s);
    if hc_socks[si].stream >= 0 { ss_adopt(si, fd, pa, number, ssl, lraw, !is_wild); return; }
    hn_adopt_raw(si, fd, pa, number, ssl, lraw);
}
fn ss_adopt(si: i64, fd: i32, pa: u8[24], number: i64, ssl: u64, lraw: u8[24], set_local: bool) {
    let idx = ss_new(si, number);
    var s .= ss_pool.items[idx];
    s.fd = fd;
    ss_set_peer(s, pa);
    if set_local { s.lraw = lraw; s.has_local = true; }
    s.ssl = ssl;
    let token = TOK_STREAM | ((s.gen as u64) << 32) | (idx as u64);
    io_epoll_ctl(ss_ep, 3, fd, token, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
    s.rready = true;
    ss_post(s, 4);      // ss_init from the posted queue
}

// A session that waited for its client certificate check goes on with its phases.
fn st_ocsp_resume(idx: i64, gen: u32) {
    if idx >= ss_pool.items.len { return; }
    var s .= ss_pool.items[idx];
    if !s.live || s.gen != gen || !s.ssl_ocspw { return; }
    ss_post(s, 0);
    ss_run_posted();
}
