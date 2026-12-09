// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Small optional modules, request side: ngx_http_flv_module, ngx_http_random_index_module,
// ngx_http_secure_link_module.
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
import http.hout;
import http.hproc;
import http.hmods;
import http.haccess;
import http.hautoindex;
import http.hmapvar;
import conf.inet;
import conf.http_extra;
import http.hrewrite;
import conf.http_conf;


// ---------------------------------------------------------------- flv
let FLV_HEADER: u8[13] = ['F', 'L', 'V', 1, 5, 0, 0, 0, 9, 0, 0, 0, 0];

// ngx_http_flv_handler: the file, or from "?start=N" the FLV header followed by the file from byte N.
fn flv_handler(r: Req&) -> i64 {
    if (r.method & (M_GET | M_HEAD)) == 0 { return 405; }
    let uri = rq_s(r, r.uri);
    if uri.len > 0 && uri[uri.len - 1] == '/' { return RC_DECLINED; }
    let drc = hn_discard_body(r);
    if drc != 0 { return drc; }
    let L .= hc_locs[r.loc];
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    var f = HFile {};
    hf_open(path, f);
    if f.err != 0 {
        let rc = hx_err_status(f.err);
        if rc != 404 || L.log_not_found { hl_req_error(r, if rc == 500 { 3 } else { 4 }, f.err, str("open() \"", path, "\" failed")); }
        return rc;
    }
    if !f.is_file {
        if f.fd >= 0 { io_close(f.fd); }
        return RC_DECLINED;
    }
    r.root_tested = !r.error_page;
    var start: i64 = 0;
    var len = f.size;
    if r.args.len > 0 {
        var vs: i64 = 0;
        var ve: i64 = 0;
        if hv_arg(rq_s(r, r.args), "start", vs, ve) {
            start = hx_atoof(rq_s(r, r.args)[vs..ve]);
            if start == -1 || start >= len { start = 0; }
            if start != 0 { len = 13 + len - start; }
        }
    }
    r.o_status = 200;
    r.o_clen = len;
    r.o_lmt = f.mtime;
    if L.etag {
        // ngx_http_set_etag: mtime and the response length
        var et: u8[>..] = [];
        et.push('"');
        pf_hex(et, f.mtime);
        et.push('-');
        pf_hex(et, len);
        et.push('"');
        r.o_etag = oh_push(r, "ETag", et);
    }
    hx_content_type(r);
    r.allow_ranges = true;
    // Shifted FLV responses (?start=) have a synthetic 13-byte header + file tail: restrict to single ranges
    // (like mp4/slice) so multi-range requests fall back cleanly to streamed 200 OK instead of materializing in RAM.
    if start != 0 { r.single_range = true; }
    var done = false;
    let rc = hm_send_header(r, done);
    if done {
        if f.fd >= 0 { io_close(f.fd); }
        return rc;
    }
    if start == 0 { ho_file_body(r, f); return RC_OK; }
    // the body is the 13-byte header and the file from start; ranges address that whole
    let multi = ho_rng.len > 1 && r.o_status == 206;
    var first = true;
    var n = if r.o_status == 206 { ho_rng.len } else { 1 };
    for k in n {
        var a: i64 = 0;
        var b = len;
        if r.o_status == 206 { a = ho_rng[k].start; b = ho_rng[k].end; }
        if multi {
            ho_buf.append(ho_bhdr);
            format(ho_buf, a, "-", b - 1, "/", len, "\r\n\r\n");
        }
        if a < 13 { ho_buf.append(FLV_HEADER[a..if b < 13 { b } else { 13 }]); }
        if b <= 13 { continue; }
        let fa = start + (if a > 13 { a - 13 } else { 0 });
        let fb = start + b - 13;
        if f.ent >= 0 { ho_buf.append(hf_data(f)[fa..fb]); continue; }
        if !multi {
            ho_kind = 2; ho_fd = f.fd; ho_off = fa; ho_len = fb - fa;
            f.fd = -1;
            continue;
        }
        let span = fb - fa;
        if span < 0 || span > 16777216 - ho_buf.len {
            io_close(f.fd); f.fd = -1;
            rc_of(r).err = true;
            return RC_ERROR;
        }
        let at = ho_buf.len;
        ho_buf.resize(at + span, 0);
        var got: i64 = 0;
        while got < span {
            let rd = hio_pread(f.fd, ho_buf[at + got..at + span], fa + got);
            if rd <= 0 {
                io_close(f.fd); f.fd = -1;
                rc_of(r).err = true;
                return RC_ERROR;
            }
            got += rd;
        }
    }
    if multi { ho_buf.append(ho_btail); }
    if f.fd >= 0 { io_close(f.fd); f.fd = -1; }
    return RC_OK;
}

// ---------------------------------------------------------------- random_index
var ri_seed: u64 = 0;

// ngx_http_random_index_handler: a "/" request is redirected to a random regular file of the directory.
fn ri_handler(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if !L.ri_on { return RC_DECLINED; }
    if r.uri.len == 0 || rq_s(r, r.uri)[r.uri.len - 1] != '/' { return RC_DECLINED; }
    if (r.method & (M_GET | M_HEAD | M_POST)) == 0 { return RC_DECLINED; }
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    var list: u8[>..] = [];
    let orc = hio_readdir(path, list);
    if orc != 0 {
        let e = -(orc as i64);
        var rc = 500;
        if e == E_NOENT || e == E_NOTDIR || e == E_NAMETOOLONG { rc = 404; } else if e == E_ACCES { rc = 403; }
        hl_req_error(r, if rc == 500 { 3 } else { 4 }, e, str("opendir() \"", path, "\" failed"));
        return rc;
    }
    var starts: i64[>..<] = [];
    var s = 0;
    var file: u8[>..<] = [];
    while s < list.len {
        var e = s;
        while list[e] != 0 { e++; }
        let off = s;
        s = e + 1;
        if e == off || list[off] == '.' { continue; }
        file.clear();
        file.append(path);
        file.append(list[off..e]);
        var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
        let src = io_stat(file, st);
        if src != 0 {
            let err = -(src as i64);
            if err != E_NOENT && err != E_LOOP {
                hl_req_error(r, 3, err, str("stat() \"", file, "\" failed"));
                return 500;
            }
            continue;
        }
        if (st.mode & 0xF000) != 0x8000 { continue; }
        starts.push(off);
    }
    if starts.len == 0 { return RC_DECLINED; }
    if ri_seed == 0 { ri_seed = (ht_ms as u64) * 0x9e3779b97f4a7c15 + (proc_getpid() as u64); }
    ri_seed = ri_seed * 6364136223846793005 + 1442695040888963407;
    let pick = starts[((ri_seed >> 33) % (starts.len as u64)) as i64];
    var e = pick;
    while list[e] != 0 { e++; }
    var nu: u8[>..<] = [];
    nu.append(rq_s(r, r.uri));
    nu.append(list[pick..e]);
    var args: u8[>..<] = [];
    args.append(rq_s(r, r.args));
    return hx_internal_redirect(r, nu, args);
}

// ---------------------------------------------------------------- secure_link
fn sl_b64url(c: u8) -> i64 {
    if c >= 'A' && c <= 'Z' { return c - 'A'; }
    if c >= 'a' && c <= 'z' { return c - 'a' + 26; }
    if c >= '0' && c <= '9' { return c - '0' + 52; }
    if c == '-' { return 62; }
    if c == '_' { return 63; }
    return -1;
}

// ngx_decode_base64url into out (at most 18 bytes are of interest): the length, -1 when invalid.
fn sl_decode(src: const u8[:], out: u8[18]&) -> i64 {
    var len = 0;
    while len < src.len {
        if src[len] == '=' { break; }
        if sl_b64url(src[len]) < 0 { return -1; }
        len++;
    }
    if len % 4 == 1 { return -1; }
    var n = 0;
    var s = 0;
    while len > 3 {
        let a = sl_b64url(src[s]); let b = sl_b64url(src[s + 1]); let c = sl_b64url(src[s + 2]); let d = sl_b64url(src[s + 3]);
        if n + 3 > 18 { return -1; }
        out[n] = ((a << 2) | (b >> 4)) as u8;
        out[n + 1] = (((b << 4) | (c >> 2)) & 255) as u8;
        out[n + 2] = (((c << 6) | d) & 255) as u8;
        n += 3;
        s += 4;
        len -= 4;
    }
    if len > 1 { if n + 1 > 18 { return -1; } out[n] = ((sl_b64url(src[s]) << 2) | (sl_b64url(src[s + 1]) >> 4)) as u8; n++; }
    if len > 2 { if n + 1 > 18 { return -1; } out[n] = (((sl_b64url(src[s + 1]) << 4) | (sl_b64url(src[s + 2]) >> 2)) & 255) as u8; n++; }
    return n;
}

fn sl_hex(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    let l = c | 0x20;
    if l >= 'a' && l <= 'f' { return (l - 'a') as i64 + 10; }
    return -1;
}

// $secure_link: false when not found. link is the evaluated "secure_link" value, text the "secure_link_md5" one.
fn sl_var(r: Req&, link: const u8[:], text: const u8[:], out: u8[>..<]&) -> bool {
    let L .= hc_locs[r.loc];
    if L.sl_secret.len > 0 {
        // ngx_http_secure_link_old_variable: /prefix/<md5 hex>/<link>
        var u: u8[>..<] = [];
        let b = rq_in(r);
        u.append(b[r.unparsed_start..r.unparsed_start + r.unparsed_len]);
        var p = 1;
        while p < u.len && u[p] != '/' { p++; }
        if p >= u.len { return false; }
        let start = p + 1;
        p = start;
        while p < u.len && u[p] != '/' { p++; }
        if p >= u.len { return false; }
        let end = p;
        let rest = u[p + 1..];
        if end - start != 32 || rest.len == 0 { return false; }
        var buf: u8[>..<] = [];
        buf.append(rest);
        buf.append(hs(L.sl_secret));
        var md: u8[16] = [0; 16];
        hio_digest(0, buf, md);
        var got: u8[16] = [0; 16];
        var bad = false;
        for i in 16 {
            let hi = sl_hex(u[start + 2 * i]);
            let lo = sl_hex(u[start + 2 * i + 1]);
            if hi < 0 || lo < 0 { bad = true; } else { got[i] = (hi * 16 + lo) as u8; }
        }
        if bad || !ct_eq(got[..], md[..]) { return false; }
        out.append(rest);
        return true;
    }
    if !L.sl_has || !L.sl_md5_has { return false; }
    var val = link;
    var expires: i64 = 0;
    let comma = position(link, ',');
    if comma >= 0 {
        val = link[..comma];
        let e = link[comma + 1..];
        expires = if e.len == 0 || e.len > 18 { -1 } else { hx_atoof(e) };
        if expires <= 0 { return false; }
        r.sl_exp = rq_add(r, e);
        r.sl_exp_set = true;
    }
    if val.len > 24 { return false; }
    var hash: u8[18] = [0; 18];
    if sl_decode(val, hash) != 16 { return false; }
    var md: u8[16] = [0; 16];
    hio_digest(0, text, md);
    if !ct_eq(hash[..16], md[..]) { return false; }
    out.push(if expires != 0 && expires < ht_sec { '0' } else { '1' });
    return true;
}

// ---------------------------------------------------------------- realip
// ngx_http_realip_handler (post-read and pre-access phases): replaces the request's client address with the
// one a trusted peer reports. Runs until it has set an address once.
fn rip_handler(r: Req&) {
    if r.rip_set { return; }
    let L .= hc_locs[r.loc];
    if L.rip_n == 0 { return; }
    var c .= rc_of(r);
    var a = hv_conn_addr(c);
    var rc: i64 = 1;
    let ty = if L.rip_type == 0 { 1 } else { L.rip_type };
    if ty == 2 {
        rc = xf_headers(r, L.rip_start, L.rip_n, L.rip_rec, a);
    } else {
        var val: u8[>..<] = [];
        if ty == 3 {
            if !c.pp_have { return; }
            val.append(hn_mem.items[c.pb_off..c.pb_off + c.pp_sl]);
        } else if ty == 1 {
            if !hv_http(r, "x_real_ip", val) { return; }
        } else {
            var nm: u8[>..<] = [];
            nm.append(hs(L.rip_hdr));
            if !hv_http(r, nm, val) { return; }
        }
        rc = geo_forwarded(L.rip_start, L.rip_n, L.rip_rec, a, val);
        if rc != 1 && ty == 3 { a.port = c.pp_sport; }
    }
    if rc == 1 { return; }
    r.rip = a;
    r.rip_set = true;
}

// ---------------------------------------------------------------- userid
var uid_start: u32 = 0;
var uid_seq_v1: u32 = 1;
var uid_seq_v2: u32 = 0x03030302;

fn uid_nonzero3(u: u8[16]) -> bool { return u[12] != 0 || u[13] != 0 || u[14] != 0 || u[15] != 0; }

fn uid_put(u: u8[16]&, i: i64, v: u32, net: bool) {
    for k in 4 {
        let sh = if net { 24 - 8 * k } else { 8 * k };
        u[4 * i + k] = ((v >> sh) & 255) as u8;
    }
}

// ngx_http_userid_get_uid: the uid the client sent in its cookie.
fn uid_get(r: Req&) {
    if r.uid_done { return; }
    r.uid_done = true;
    let L .= hc_locs[r.loc];
    var name: u8[>..<] = [];
    name.append(if L.uid_name.len > 0 { hs(L.uid_name) } else { "uid" });
    var cookie: u8[>..<] = [];
    var whole: u8[>..<] = [];
    var found = false;
    hv_headers(r) { hn, hval =>
        if !found && hp_ieq(hn, "cookie") {
            var vs: i64 = 0;
            var ve: i64 = 0;
            if hv_cookie_in(hval, name, vs, ve) { cookie.append(hval[vs..ve]); whole.append(hval); found = true; }
        }
    };
    if !found { return; }
    r.uid_cookie = rq_add(r, cookie);
    if cookie.len < 22 {
        hl_req_error(r, 4, -1, str("client sent too short userid cookie \"", whole, "\""));
        return;
    }
    var dec: u8[>..<] = [];
    if !ab_b64_decode(cookie[..22], dec) || dec.len < 16 {
        hl_req_error(r, 4, -1, str("client sent invalid userid cookie \"", whole, "\""));
        return;
    }
    for k in 16 { r.uid_got[k] = dec[k]; }
}

// ngx_http_userid_create_uid
fn uid_create(r: Req&) {
    if uid_nonzero3(r.uid_set) { return; }
    let L .= hc_locs[r.loc];
    if uid_nonzero3(r.uid_got) {
        var rv: u8[>..<] = [];
        // $uid_reset: what "set" stored for this request (its own handler gives the empty value)
        if uid_reset_var >= 0 { hr_uvar_rec(r, uid_reset_var, rv); }
        if rv.len == 0 || (rv.len == 1 && rv[0] == '0') {
            let ck = rq_s(r, r.uid_cookie);
            if L.uid_mark == 0 || (ck.len > 23 && ck[22] == L.uid_mark && ck[23] == '=') { return; }
            r.uid_set = r.uid_got;
            return;
        }
        r.uid_reset = true;
        if rv[..] == "log" {
            var m: u8[>..] = [];
            format(m, "userid cookie \"", if L.uid_name.len > 0 { hs(L.uid_name) } else { "uid" }, "=");
            uid_hex(m, r.uid_got);
            m.append("\" was reset");
            hl_req_error(r, 6, -1, m);
        }
    }
    if uid_start == 0 { uid_start = ((((io_time_ns() / 1000) % 1000000) / 20) << 16) as! u32 | ((proc_getpid() & 0xffff) as u32); }
    let now = (ht_sec & 0xffffffff) as u32;
    if L.uid_enable == 2 {
        uid_put(r.uid_set, 0, if L.uid_service < 0 { 0 } else { (L.uid_service & 0xffffffff) as u32 }, false);
        uid_put(r.uid_set, 1, now, false);
        uid_put(r.uid_set, 2, uid_start, false);
        uid_put(r.uid_set, 3, uid_seq_v1, false);
        uid_seq_v1 += 0x100;
        return;
    }
    if L.uid_service < 0 {
        hv_local(r);
        let lc .= rc_of(r);
        if lc.lfam == 6 {
            for k in 4 { r.uid_set[k] = lc.laddr6[12 + k]; }
        } else {
            uid_put(r.uid_set, 0, lc.laddr, true);
        }
    }
    else { uid_put(r.uid_set, 0, (L.uid_service & 0xffffffff) as u32, true); }
    uid_put(r.uid_set, 1, now, true);
    uid_put(r.uid_set, 2, uid_start, true);
    uid_put(r.uid_set, 3, uid_seq_v2, true);
    uid_seq_v2 += 0x100;
    if uid_seq_v2 < 0x03030302 { uid_seq_v2 = 0x03030302; }
}

// "%08XD" of the four words as the host reads them (little-endian)
fn uid_hex<T>(out: T&, u: u8[16]) {
    let hex = "0123456789ABCDEF";
    for i in 4 {
        var k = 3;
        while k >= 0 {
            let b = u[4 * i + k];
            out.push(hex[b >> 4]);
            out.push(hex[b & 15]);
            k--;
        }
    }
}

// $uid_got (got true) / $uid_set
fn uid_var(r: Req&, got: bool, out: u8[>..<]&) -> bool {
    let L .= hc_locs[r.loc];
    if got {
        if L.uid_enable == 0 { return false; }
        uid_get(r);
        if !uid_nonzero3(r.uid_got) { return false; }
    } else {
        if L.uid_enable < 2 { return false; }
        uid_get(r);
        uid_create(r);
        if !uid_nonzero3(r.uid_set) { return false; }
    }
    out.append(if L.uid_name.len > 0 { hs(L.uid_name) } else { "uid" });
    out.push('=');
    uid_hex(out, if got { r.uid_got } else { r.uid_set });
    return true;
}

// ngx_http_userid_filter (header filter): Set-Cookie for a new or re-marked uid.
fn uid_filter(r: Req&) {
    let L .= hc_locs[r.loc];
    if L.uid_enable < 2 { return; }
    uid_get(r);
    uid_create(r);
    if !uid_nonzero3(r.uid_set) { return; }
    var ck: u8[>..<] = [];
    ck.append(if L.uid_name.len > 0 { hs(L.uid_name) } else { "uid" });
    ck.push('=');
    if !uid_nonzero3(r.uid_got) || r.uid_reset {
        ab_b64_encode(r.uid_set, ck);
        if L.uid_mark != 0 { ck[ck.len - 2] = L.uid_mark; }
    } else {
        ck.append(rq_s(r, r.uid_cookie)[..22]);
        ck.push(L.uid_mark);
        ck.push('=');
    }
    if L.uid_expires == UID_MAX_EXPIRES { ck.append("; expires=Thu, 31-Dec-37 23:55:55 GMT"); }
    else if L.uid_expires != 0 {
        ck.append("; expires=");
        ht_cookie_time(ck, ht_sec + L.uid_expires);
    }
    ck.append(hs(L.uid_domain));
    ck.append(if L.uid_path.len > 0 { hs(L.uid_path) } else { "; path=/" });
    if (L.uid_flags & 2) != 0 { ck.append("; secure"); }
    if (L.uid_flags & 4) != 0 { ck.append("; httponly"); }
    if (L.uid_flags & 8) != 0 { ck.append("; samesite=strict"); }
    if (L.uid_flags & 16) != 0 { ck.append("; samesite=lax"); }
    if (L.uid_flags & 32) != 0 { ck.append("; samesite=none"); }
    oh_push(r, "Set-Cookie", ck);
    if L.uid_p3p.len > 0 { oh_push(r, "P3P", hs(L.uid_p3p)); }
}

// ngx_http_cookie_time: "Thu, 31-Dec-37 23:55:55 GMT" (four-digit years after 2037)
fn ht_cookie_time(out: u8[>..<]&, t: i64) {
    let days = div_euclid(t, 86400);
    let secs = t - days * 86400;
    let y, mo, d = ht_civil(days);
    out.append(HT_DAYS[((days % 7) + 7) % 7]);
    out.append(", ");
    ht_two(out, d);
    out.push('-');
    out.append(HT_MONTHS[mo - 1]);
    out.push('-');
    if y > 2037 { format(out, y); } else { ht_two(out, y % 100); }
    out.push(' ');
    ht_two(out, secs / 3600); out.push(':'); ht_two(out, (secs % 3600) / 60); out.push(':'); ht_two(out, secs % 60);
    out.append(" GMT");
}
