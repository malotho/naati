// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The access phase handlers: ngx_http_access_module (allow/deny) and ngx_http_auth_basic_module.
// Each returns what NGINX's handler returns to ngx_http_core_access_phase (http/hproc.goose): RC_DECLINED,
// RC_OK, a status (403, 401, 500) or RC_ERROR.
import std;
import core.sys;
import core.hash;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import conf.parse;
import conf.inet;
import conf.http_conf;
import conf.http_access;

extern fn hio_crypt(key: const u8[:], salt: const u8[:], out: u8[>..]&) -> i32;
extern fn hio_digest(kind: i32, data: const u8[:], out: u8[:]) -> i32;

// ---- ngx_http_access_module ----
fn ac_handler(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if L.ac_n == 0 { return RC_DECLINED; }
    // the rules of the client address family; an IPv4-mapped IPv6 address is matched by the IPv4 rules
    let a = hv_client(r);
    var fam = a.fam;
    var peer = a.v4;
    if fam == 6 {
        var mapped = a.v6[10] == 0xff && a.v6[11] == 0xff;
        for k in 10 { if a.v6[k] != 0 { mapped = false; } }
        if mapped { fam = 4; peer = ((a.v6[12] as u32) << 24) | ((a.v6[13] as u32) << 16) | ((a.v6[14] as u32) << 8) | a.v6[15]; }
    }
    for k in L.ac_n {
        let rule .= hc_acrules[L.ac_start + k];
        if rule.c.fam != fam { continue; }
        var hit = fam == 1;
        if fam == 4 { hit = (peer & rule.c.mask) == rule.c.addr; }
        if fam == 6 {
            hit = true;
            for n in 16 { if (a.v6[n] & rule.c.m6[n]) != rule.c.a6[n] { hit = false; } }
        }
        if hit {
            if !rule.deny { return RC_OK; }
            if !L.satisfy_any { hl_req_error(r, 4, -1, "access forbidden by rule"); }
            return 403;
        }
    }
    return RC_DECLINED;
}

// ---- base64 (ngx_decode_base64 / ngx_encode_base64) ----
let AB_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn ab_b64v(c: u8) -> i64 {
    if c >= 'A' && c <= 'Z' { return c - 'A'; }
    if c >= 'a' && c <= 'z' { return c - 'a' + 26; }
    if c >= '0' && c <= '9' { return c - '0' + 52; }
    if c == '+' { return 62; }
    if c == '/' { return 63; }
    return -1;
}

fn ab_b64_decode(src: const u8[:], out: u8[>..<]&) -> bool {
    var len = 0;
    while len < src.len {
        if src[len] == '=' { break; }
        if ab_b64v(src[len]) < 0 { return false; }
        len++;
    }
    if len % 4 == 1 { return false; }
    var s = 0;
    while len > 3 {
        let a = ab_b64v(src[s]); let b = ab_b64v(src[s + 1]); let c = ab_b64v(src[s + 2]); let d = ab_b64v(src[s + 3]);
        out.push(((a << 2) | (b >> 4)) as u8);
        out.push((((b << 4) | (c >> 2)) & 255) as u8);
        out.push((((c << 6) | d) & 255) as u8);
        s += 4;
        len -= 4;
    }
    if len > 1 { out.push(((ab_b64v(src[s]) << 2) | (ab_b64v(src[s + 1]) >> 4)) as u8); }
    if len > 2 { out.push((((ab_b64v(src[s + 1]) << 4) | (ab_b64v(src[s + 2]) >> 2)) & 255) as u8); }
    return true;
}

fn ab_b64_encode(src: const u8[:], out: u8[>..<]&) {
    var s = 0;
    var len = src.len;
    while len > 2 {
        out.push(AB_B64[(src[s] >> 2) & 0x3f]);
        out.push(AB_B64[((src[s] & 3) << 4) | (src[s + 1] >> 4)]);
        out.push(AB_B64[((src[s + 1] & 0x0f) << 2) | (src[s + 2] >> 6)]);
        out.push(AB_B64[src[s + 2] & 0x3f]);
        s += 3;
        len -= 3;
    }
    if len > 0 {
        out.push(AB_B64[(src[s] >> 2) & 0x3f]);
        if len == 1 {
            out.push(AB_B64[(src[s] & 3) << 4]);
            out.push('=');
        } else {
            out.push(AB_B64[((src[s] & 3) << 4) | (src[s + 1] >> 4)]);
            out.push(AB_B64[(src[s + 1] & 0x0f) << 2]);
        }
        out.push('=');
    }
}

// ngx_http_auth_basic_user: the decoded "user:password" into dec; returns the user length, or -1 (NGX_DECLINED).
fn ab_user(r: Req&, dec: u8[>..<]&) -> i64 {
    if r.h_auth.off < 0 { return -1; }
    let a = rq_hv(r, r.h_auth);
    if a.len < 6 || !hp_ieq(a[..6], "basic ") { return -1; }
    var p = 6;
    while p < a.len && a[p] == ' ' { p++; }
    if p == a.len { return -1; }
    if !ab_b64_decode(a[p..], dec) { return -1; }
    var len = 0;
    while len < dec.len && dec[len] != ':' { len++; }
    if len == 0 || len == dec.len { return -1; }
    return len;
}

// ---- ngx_crypt ----
let AB_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn ab_to64(out: u8[>..<]&, v0: i64, n: i64) {
    var v = v0;
    for _ in n { out.push(AB_ITOA64[v & 0x3f]); v >>= 6; }
}

fn ab_has_prefix(s: const u8[:], p: const u8[:]) -> bool {
    if s.len < p.len { return false; }
    return s[..p.len] == p;
}

// ngx_crypt_apr1
fn ab_apr1(key: const u8[:], salt0: const u8[:], out: u8[>..<]&) {
    let s = salt0[6..];
    var sl = 0;
    while sl < s.len && sl < 8 && s[sl] != '$' { sl++; }
    let salt = s[..sl];
    var fin: u8[16] = [0; 16];
    var buf: u8[>..<] = [];
    buf.append(key); buf.append(salt); buf.append(key);
    hio_digest(0, buf, fin);
    buf.clear();
    buf.append(key); buf.append("$apr1$"); buf.append(salt);
    var n = key.len;
    while n > 0 { buf.append(fin[..if n > 16 { 16 } else { n }]); n -= 16; }
    var i = key.len;
    while i != 0 {
        if (i & 1) != 0 { buf.push(0); } else { buf.push(key[0]); }
        i >>= 1;
    }
    hio_digest(0, buf, fin);
    for k in 1000 {
        buf.clear();
        if (k & 1) != 0 { buf.append(key); } else { buf.append(fin); }
        if k % 3 != 0 { buf.append(salt); }
        if k % 7 != 0 { buf.append(key); }
        if (k & 1) != 0 { buf.append(fin); } else { buf.append(key); }
        hio_digest(0, buf, fin);
    }
    out.append("$apr1$");
    out.append(salt);
    out.push('$');
    let f = fin;
    ab_to64(out, ((f[0] as i64) << 16) | ((f[6] as i64) << 8) | f[12], 4);
    ab_to64(out, ((f[1] as i64) << 16) | ((f[7] as i64) << 8) | f[13], 4);
    ab_to64(out, ((f[2] as i64) << 16) | ((f[8] as i64) << 8) | f[14], 4);
    ab_to64(out, ((f[3] as i64) << 16) | ((f[9] as i64) << 8) | f[15], 4);
    ab_to64(out, ((f[4] as i64) << 16) | ((f[10] as i64) << 8) | f[5], 4);
    ab_to64(out, f[11], 2);
}

// ngx_crypt: the encrypted form of key under the scheme of salt (a password-file entry). 0, or -errno of crypt().
fn ab_crypt(key: const u8[:], salt: const u8[:], out: u8[>..<]&) -> i64 {
    if ab_has_prefix(salt, "$apr1$") { ab_apr1(key, salt, out); return 0; }
    if ab_has_prefix(salt, "{PLAIN}") { out.append("{PLAIN}"); out.append(key); return 0; }
    if ab_has_prefix(salt, "{SSHA}") {
        // "{SSHA}" base64(SHA1(key salt) salt)
        var dec: u8[>..<] = [];
        if !ab_b64_decode(salt[6..], dec) || dec.len < 20 { dec.resize(20, 0); }
        var buf: u8[>..<] = [];
        buf.append(key);
        buf.append(dec[20..]);
        var d: u8[20] = [0; 20];
        hio_digest(1, buf, d);
        for k in 20 { dec[k] = d[k]; }
        out.append("{SSHA}");
        ab_b64_encode(dec, out);
        return 0;
    }
    if ab_has_prefix(salt, "{SHA}") {
        var d: u8[20] = [0; 20];
        hio_digest(1, key, d);
        out.append("{SHA}");
        ab_b64_encode(d, out);
        return 0;
    }
    var v: u8[>..] = [];
    let rc = hio_crypt(key, salt, v);
    if rc != 0 { return rc; }
    out.append(v);
    return 0;
}

fn ab_set_realm(r: Req&, realm: const u8[:]) -> i64 {
    if no_crlf_nul(realm) {
        r.o_wwwa = oh_push(r, "WWW-Authenticate", str("Basic realm=\"", realm, "\""));
    } else {
        var clean: u8[>..<] = [];
        clean.append("Basic realm=\"");
        for ch in realm { if ch != 13 && ch != 10 && ch != 0 { clean.push(ch); } }
        clean.push('"');
        r.o_wwwa = oh_push(r, "WWW-Authenticate", clean);
    }
    return 401;
}

// ngx_http_auth_basic_crypt_handler
fn ab_check(r: Req&, user: const u8[:], key0: const u8[:], pwd: const u8[:], realm: const u8[:]) -> i64 {
    var kl = 0;
    while kl < key0.len && key0[kl] != 0 { kl++; }     // the password is a C string for ngx_crypt
    var enc: u8[>..<] = [];
    let rc = ab_crypt(key0[..kl], pwd, enc);
    if rc != 0 {
        tls_cleanse(enc[..]);
        hl_req_error(r, 3, -rc, "crypt_r() failed");
        return 500;
    }
    let ok = ct_eq(enc[..], pwd);
    tls_cleanse(enc[..]);
    if ok { return RC_OK; }
    hl_req_error(r, 4, -1, str("user \"", user, "\": password mismatch"));
    return ab_set_realm(r, realm);
}

// ngx_http_auth_basic_handler
fn ab_handler(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if !L.ab_has_realm || !L.ab_has_file { return RC_DECLINED; }
    var realm: u8[>..<] = [];
    http_eval_cv(r, L.ab_realm, realm);
    if realm[..] == "off" { return RC_DECLINED; }
    var dec: u8[>..<] = [];
    let ulen = ab_user(r, dec);
    if ulen < 0 {
        hl_req_error(r, 7, -1, "no user/password was provided for basic authentication");
        return ab_set_realm(r, realm);
    }
    let user = dec[..ulen];
    var file: u8[>..<] = [];
    http_eval_cv(r, L.ab_file, file);
    if cv_has_vars(L.ab_file) && (file.len == 0 || file[0] != '/') {
        // ngx_get_full_name with the configuration prefix
        var t: u8[>..<] = [];
        t.append(conf_prefix);
        t.append(file);
        file.clear();
        file.append(t);
    }
    let fd = hio_open_read(file);
    if fd < 0 {
        let e = -(fd as i64);
        hl_req_error(r, if e == E_NOENT { 4 } else { 3 }, e, str("open() \"", file, "\" failed"));
        return if e == E_NOENT { 403 } else { 500 };
    }
    // the file is scanned for "user:" at a line start; the password ends at LF, CR, ":" or the end of the file
    var state = 0;      // 0 login, 1 password, 2 skip
    var login = 0;
    var pwd: u8[>..<] = [];
    var buf: u8[2048] = [0; 2048];
    var offset: i64 = 0;
    var rc: i64 = -100;
    loop {
        let n = hio_pread(fd, buf, offset);
        if n < 0 {
            hl_req_error(r, 3, -n, str("pread() \"", file, "\" failed"));
            rc = 500;
            break;
        }
        if n == 0 { break; }
        for i in n {
            let ch = buf[i];
            if state == 0 {
                if login == 0 {
                    if ch == '#' || ch == 13 { state = 2; continue; }
                    if ch == 10 { continue; }
                }
                let want = if login < ulen { user[login] } else { ':' };
                if ch != want { state = 2; continue; }
                if login == ulen { state = 1; }
                login++;
            } else if state == 1 {
                if ch == 10 || ch == 13 || ch == ':' {
                    rc = ab_check(r, user, dec[ulen + 1..], pwd, realm);
                    break;
                }
                pwd.push(ch);
            } else if ch == 10 {
                state = 0;
                login = 0;
            }
        }
        if rc != -100 { break; }
        offset += n;
    }
    io_close(fd);
    if rc != -100 { tls_cleanse(dec[..]); return rc; }
    if state == 1 {
        let res = ab_check(r, user, dec[ulen + 1..], pwd, realm);
        tls_cleanse(dec[..]);
        return res;
    }
    // Equalize response time on unknown users via a dummy hash computation to remove username timing oracle.
    var dummy_enc: u8[>..<] = [];
    let _ = ab_crypt(dec[ulen + 1..], "$apr1$00000000$0000000000000000000000", dummy_enc);
    tls_cleanse(dummy_enc[..]);
    hl_req_error(r, 4, -1, str("user \"", user, "\" was not found in \"", file, "\""));
    tls_cleanse(dec[..]);
    return ab_set_realm(r, realm);
}
