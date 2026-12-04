// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Mail TLS (ngx_mail_ssl_module and the NGX_MAIL_SSL parts of the mail handlers): "listen ... ssl", STARTTLS /
// STLS, client certificate checks, the Auth-SSL-* headers of the auth_http request, and the client record I/O.
import std;
import core.sys;
import tls.tio;
import http.hstate;
import conf.http_conf;
import conf.mail_conf;
import mail.mail;

import tls.tconf;
import tls.tls;
import tls.tocsp;

let RH_SSL = 7;
let RH_STARTTLS = 8;
let WH_SSL = 3;
let A_SSL = 23;
let A_STARTTLS = 24;
let A_RESOLVE_ADDR = 25;
let A_RESOLVE_NAME = 26;

fn mt_listen_ssl(s: MSess&) -> bool { return ml_listens[s.ls].ssl; }

// ngx_mail_ssl_init_connection
fn mt_start(s: MSess&) {
    let ti = ml_srvs[s.srv].tls;
    s.ssl = tls_conn_new(tl_confs[ti].ctx, s.fd);
    if s.ssl == 0 { ml_close(s); return; }
    s.ssl_t0 = ti;
    s.rh = RH_SSL;
    s.wh = WH_SSL;
    mt_handshake(s, false);
}

// ngx_mail_starttls_handler: the read event after the STARTTLS reply
fn mt_starttls(s: MSess&, timedout: bool) {
    if timedout { ml_timed_out(s); return; }
    s.starttls = true;
    s.action = A_STARTTLS;
    mt_start(s);
}

fn mt_handshake(s: MSess&, timedout: bool) {
    if timedout { s.ssl_quiet = true; ml_close(s); return; }
    if !s.starttls { s.action = A_SSL; }
    loop {
        if s.ssl_ocspw {
            if to_pending(s.ssl) { return; }
            s.ssl_ocspw = false;
            break;
        }
        let r = tls_handshake(s.ssl);
        if r == 1 {
            tl_sync_sessions(s.ssl, s.ssl_t0);
            let v = to_validate(s.ssl, s.ssl_t0, 4, s.idx, s.gen);
            if v == 0 { s.ssl_ocspw = true; return; }
            if v < 0 {
                var m: u8[>..] = [];
                m.append("X509_verify_cert() failed");
                tls_errors(m);
                ml_log(s, 4, -1, m);
                s.ssl_quiet = true;
                ml_close(s);
                return;
            }
            break;
        }
        if r == -3 {
            let T .= tl_confs[s.ssl_t0];
            tls_conn_alpn(s.ssl, hs(T.alpn_w), if T.alpn_ok { 1 } else { 0 });
            tl_hello(s.ssl, s.ssl_t0);
            tls_hello_done(s.ssl, 0);
            continue;
        }
        if r == -6 { tls_cert_done(s.ssl, 1); continue; }
        if r == -1 || r == -2 {
            if s.tm[0] == 0 { ml_timer(s, 0, ml_srvs[s.srv].timeout); }
            if r == -1 { s.rready = false; }
            return;
        }
        let err = if r == -7 { tls_errno() as i64 } else { -1 };
        if r == -4 || (r == -7 && tls_has_error() == 0) {
            ml_log(s, 7, err, "peer closed connection in SSL handshake");
        } else {
            var m: u8[>..] = [];
            m.append("SSL_do_handshake() failed");
            tls_errors(m);
            ml_log(s, tl_error_level(r, err), err, m);
        }
        s.ssl_quiet = true;
        tl_sync_sessions(s.ssl, s.ssl_t0);
        ml_close(s);
        return;
    }
    ml_untimer(s, 0);
    tl_sync_sessions(s.ssl, s.ssl_t0);
    s.wh = WH_SEND;
    if !mt_verify(s) { return; }
    if s.starttls {
        s.rready = true;
        ml_init_protocol(s, false);
        return;
    }
    s.rready = false;
    ml_init_session(s);
}

// ngx_mail_verify_cert
fn mt_verify(s: MSess&) -> bool {
    let T .= tl_confs[ml_srvs[s.srv].tls];
    if T.verify <= 0 { return true; }
    var e: u8[>..] = [];
    let rc = tls_verify_result(s.ssl, e);
    var bad = false;
    var nocert = false;
    if rc != 0 && (T.verify != 3 || !(rc == 18 || rc == 19 || rc == 20 || rc == 27 || rc == 21)) {
        ml_log(s, 7, -1, str("client SSL certificate verify error: (", rc, ":", e, ")"));
        bad = true;
    } else if T.verify == 1 && tls_peer_has_cert(s.ssl) == 0 {
        ml_log(s, 7, -1, "client sent no required SSL certificate");
        bad = true;
        nocert = true;
    } else if !tl_ocsp_status_req(s.ssl, T.ocsp > 0, e) {
        ml_log(s, 7, -1, str("client SSL certificate verify error: ", e));
        bad = true;
    }
    if !bad { return true; }
    if T.zone >= 0 {
        var id: u8[>..] = [];
        tls_session_id(s.ssl, id);
        tl_cache_remove(T.zone, id);
    }
    if s.proto == MP_IMAP { ml_out(s, if nocert { "* BYE No required SSL certificate\r\n" } else { "* BYE SSL certificate error\r\n" }); }
    else if s.proto == MP_POP3 { ml_out(s, if nocert { "-ERR No required SSL certificate\r\n" } else { "-ERR SSL certificate error\r\n" }); }
    else { ml_out(s, if nocert { "421 4.7.1 No required SSL certificate\r\n" } else { "421 4.7.1 SSL certificate error\r\n" }); }
    s.quit = true;
    ml_send(s, false);
    return false;
}

// ngx_mail_starttls_only
fn mt_only(s: MSess&) -> bool { return s.ssl == 0 && ml_srvs[s.srv].starttls == 2; }

// STARTTLS / STLS accepted: the reply goes out and the next read event starts the handshake. false: invalid.
fn mt_starttls_cmd(s: MSess&) -> bool {
    if s.ssl != 0 || ml_srvs[s.srv].starttls == 0 { return false; }
    s.cb_pos = 0;
    s.cb_last = 0;
    s.rh = RH_STARTTLS;
    if s.rready { ml_post(s, 0); }
    return true;
}

fn mt_close(s: MSess&) {
    if s.ssl == 0 { return; }
    tls_shutdown(s.ssl, if s.ssl_quiet { 1 } else { 0 });
    tl_conn_done(s.ssl);
    tl_free(s.ssl);
    s.ssl = 0;
}

fn mt_ocsp_resume(idx: i64, gen: u32) {
    if idx < 0 || idx >= ml_pool.items.len { return; }
    var s .= ml_pool.items[idx];
    if !s.live || s.gen != gen || !s.ssl_ocspw { return; }
    mt_handshake(s, false);
}

// The Auth-SSL-* lines of the auth_http request
fn mt_ah_headers(s: MSess&, t: u8[>..<]&) {
    if s.ssl == 0 { return; }
    t.append("Auth-SSL: on\r\n");
    var p: u8[>..] = [];
    tls_protocol(s.ssl, p);
    if p.len > 0 { format(t, "Auth-SSL-Protocol: ", p, "\r\n"); }
    p.clear();
    tls_cipher(s.ssl, p);
    if p.len > 0 { format(t, "Auth-SSL-Cipher: ", p, "\r\n"); }
    var v: u8[>..<] = [];
    let S .= ml_srvs[s.srv];
    if tl_confs[S.tls].verify <= 0 { return; }
    let names = ["Auth-SSL-Verify: ", "Auth-SSL-Subject: ", "Auth-SSL-Issuer: ", "Auth-SSL-Serial: ", "Auth-SSL-Fingerprint: "];
    let ids = [V_SSL_CLIENT_VERIFY, V_SSL_CLIENT_S_DN, V_SSL_CLIENT_I_DN, V_SSL_CLIENT_SERIAL, V_SSL_CLIENT_FINGERPRINT];
    for k in 5 {
        v.clear();
        tl_var(s.ssl, ids[k], v);
        if v.len > 0 { t.append(names[k]); ml_append_hdr_val(t, v); t.append("\r\n"); }
    }
    if S.ah_pass_cert {
        v.clear();
        tl_var(s.ssl, V_SSL_CLIENT_RAW_CERT, v);
        if v.len > 0 {
            var esc: u8[>..<] = [];
            ml_escape(esc, v, false);
            format(t, "Auth-SSL-Cert: ", esc, "\r\n");
        }
    }
}

// ---- client I/O: bytes, 0 at EOF, ML_AGAIN or ML_ERROR ----
fn ml_rd(s: MSess&, fd: i32, dst: u8[:]) -> i64 {
    if fd == s.fd && s.ssl != 0 {
        let n = tl_read(s.ssl, dst);
        if n >= 0 { return n; }
        return if -n == E_AGAIN { ML_AGAIN } else { ML_ERROR };
    }
    return ml_recv(fd, dst);
}
fn ml_wr(s: MSess&, fd: i32, src: const u8[:]) -> i64 {
    if fd == s.fd && s.ssl != 0 {
        let n = tl_write(s.ssl, src);
        if n >= 0 { return n; }
        return if -n == E_AGAIN { ML_AGAIN } else { ML_ERROR };
    }
    return ml_write(fd, src);
}
