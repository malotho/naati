// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_rewrite_module, request side: runs a server's or location's RwOp list (conf/http_rewrite.goose) in the
// server-rewrite and rewrite phases, as ngx_http_rewrite_handler and the ngx_http_script_*_code functions do.
//
// http_rewrite_phase(r, server_level) is called by hx_phases (http/hproc.goose) with r.loc the server's location
// (server_level) or the matched location. It returns what NGINX's handler returns to the phase engine:
//   0 (RC_OK)   continue (NGX_DECLINED); a changed URI is left in r.uri_changed for PH_POST_REWRITE (location
//               search again, 10-cycle check), exactly NGINX's flag;
//   RC_OK with ho_made: "return" produced the response (ngx_http_send_response);
//   >0          finalize with that status (special response / error_page); for redirects the Location header is
//               set first (r.o_loc);
// A true "if" switches r.loc to its nameless location (HLoc.is_if) and applies it (ngx_http_update_location_config).
// Variables declared by "set" or regex named captures (COp kind V_USER) are read through hr_uvar_get; their
// per-request values are records in the request arena chained from r.uvar_head.
import std;
import core.sys;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hproc;
import conf.http_conf;
import conf.http_rewrite;
import http.hmapvar;

let HR_LOG_ALERT = 2;
let HR_LOG_CRIT = 3;
let HR_LOG_ERR = 4;
let HR_LOG_WARN = 5;
let HR_LOG_NOTICE = 6;
let HR_LOG_DEBUG = 8;

// ---- string helpers (ngx_string.c) ----

// ngx_escape_uri(NGX_ESCAPE_ARGS): " ", "#", "%", "&", "+", ";", "?", controls and non-ASCII
let HR_ESC_ARGS: u32[8] = [
    0xffffffff, 0xd800086d, 0x50000000, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
];
let HR_HEX = "0123456789ABCDEF";

fn hr_escape_args(out: u8[>..<]&, s: const u8[:]) {
    for ch in s {
        if (HR_ESC_ARGS[ch >> 5] & ((1 as u32) << (ch & 0x1f))) != 0 {
            out.push('%');
            out.push(HR_HEX[ch >> 4]);
            out.push(HR_HEX[ch & 0xf]);
        } else {
            out.push(ch);
        }
    }
}

fn hr_hexval(ch: u8) -> i64 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    let c = ch | 0x20;
    if c >= 'a' && c <= 'f' { return (c - 'a') as i64 + 10; }
    return -1;
}

// ngx_unescape_uri(NGX_UNESCAPE_REDIRECT) of the whole of src, as ngx_http_script_regex_end_code applies it:
// decoding stops after the first "?" (literal or %3F); the rest is copied unchanged.
fn hr_unescape_redirect(out: u8[>..<]&, src: const u8[:]) {
    var state = 0;
    var decoded: i64 = 0;
    var i = 0;
    while i < src.len {
        let ch = src[i];
        i++;
        if state == 0 {
            if ch == '?' { out.push(ch); out.append(src[i..]); return; }
            if ch == '%' { state = 1; continue; }
            out.push(ch);
        } else if state == 1 {
            let h = hr_hexval(ch);
            if h >= 0 { decoded = h; state = 2; continue; }
            state = 0;       // the invalid quoted character: kept, the "%" is dropped
            out.push(ch);
        } else {
            state = 0;
            let h = hr_hexval(ch);
            if h < 0 { continue; }   // dropped with the "%" and the first digit
            let v = (decoded << 4) + h;
            let isdigit = ch >= '0' && ch <= '9';
            if !isdigit && v == '?' { out.push('?'); out.append(src[i..]); return; }
            if v > '%' && v < 0x7f { out.push(v as u8); }
            else { out.push('%'); out.push(src[i - 2]); out.push(src[i - 1]); }
        }
    }
}

fn hr_put_i64(b: u8[>..<]&, v: i64) {
    for k in 8 { b.push(((v >> (8 * k)) & 255) as u8); }
}
fn hr_get_i64(b: const u8[:], at: i64) -> i64 {
    var v: i64 = 0;
    for k in 8 { v |= (b[at + k] as i64) << (8 * k); }
    return v;
}

fn hr_log(r: Req&, level: i64, msg: const u8[:]) { hl_req_error(r, level, -1, msg); }

// ---- user variables ("set", named captures) ----
// Per request, a chain of records in the arena from r.uvar_head (newest first): index, next, length, value.
// v must not be a slice of the arena (rq_add may move it).

fn hr_uvar_put(r: Req&, idx: i64, v: const u8[:]) {
    var rec: u8[>..<] = [];
    hr_put_i64(rec, idx);
    hr_put_i64(rec, r.uvar_head);
    hr_put_i64(rec, v.len);
    rec.append(v);
    let s = rq_add(r, rec);
    r.uvar_head = s.off;
}

// A cached "not found" result of a module variable (length -1).
fn hr_uvar_put_nf(r: Req&, idx: i64) {
    var rec: u8[>..<] = [];
    hr_put_i64(rec, idx);
    hr_put_i64(rec, r.uvar_head);
    hr_put_i64(rec, -1);
    let s = rq_add(r, rec);
    r.uvar_head = s.off;
}

// The request's record of variable idx: 1 found (appended to out), 0 recorded as not found, -1 no record.
fn hr_uvar_rec(r: Req&, idx: i64, out: u8[>..<]&) -> i64 {
    var off = r.uvar_head;
    while off >= 0 {
        let h = rq_s(r, RStr { off: off, len: 24 });
        let ri = hr_get_i64(h, 0);
        let next = hr_get_i64(h, 8);
        if ri == idx {
            let vlen = hr_get_i64(h, 16);
            if vlen < 0 { return 0; }
            out.append(rq_s(r, RStr { off: off + 24, len: vlen }));
            return 1;
        }
        off = next;
    }
    return -1;
}

// The value of user variable idx (COp kind V_USER, index COp.a): false when not found. Variables computed by
// modules (map, geo ...) go through http/hmapvar.goose.
fn hr_uvar_get(r: Req&, idx: i64, out: u8[>..<]&) -> bool {
    if hc_uvars[idx].mod != 0 { return hm_uvar_get(r, idx, out); }
    return hr_uvar_plain(r, idx, out);
}

// The same without evaluating module variables (their recorded value only): for "set" variables, and for
// evaluations that are themselves part of a module variable (the root of $request_filename ...).
fn hr_uvar_plain(r: Req&, idx: i64, out: u8[>..<]&) -> bool {
    let rec = hr_uvar_rec(r, idx, out);
    if rec >= 0 { return rec == 1; }
    let u = hc_uvars[idx];
    if u.mod != 0 { return false; }
    // the prefix variables (http_*, arg_*, cookie_* ...) do not depend on the root: no cycle with hv_map_uri
    if u.fb_kind != 0 { return hv_var_basic(r, u.fb_kind, hc_text[u.fb_a..u.fb_a + u.fb_b], out); }
    if u.named { return false; }      // ngx_http_variable_not_found
    // ngx_http_rewrite_var: warns once, then the variable holds the empty value for this request
    if hc_locs[r.loc].rw_uvw {
        hr_log(r, HR_LOG_WARN, str("using uninitialized \"", hs(u.name), "\" variable"));
    }
    hr_uvar_put(r, idx, "");
    return true;
}

// The value of a complex value. esc: captures are ngx_escape_uri(NGX_ESCAPE_ARGS)-escaped when the request URI
// was quoted or had a "+" (the engine's e->is_args || e->quote in ngx_http_script_copy_capture_code).
fn hr_eval(r: Req&, cv: CVal, out: u8[>..<]&, esc: bool) {
    for i in cv.n {
        let o = hc_ops[cv.start + i];
        if o.kind == 0 { out.append(hc_text[o.a..o.a + o.b]); continue; }
        if o.kind == V_CAPTURE {
            if esc && (r.quoted_uri || r.plus_in_uri) {
                var t: u8[>..<] = [];
                hv_capture(r, o.a, t);
                hr_escape_args(out, t);
            } else {
                hv_capture(r, o.a, out);
            }
            continue;
        }
        if o.kind == V_USER { hr_uvar_get(r, o.a, out); continue; }
        http_var(r, o.kind, hc_text[o.a..o.a + o.b], out);
    }
}

// ---- engine ----

// A stack value: a string in the arena, the constants "1" (off -1) and "" (len 0), or configuration text
// hc_text[-2 - off ..] (a literal value is not copied into the arena on every request).
let HR_TRUE = RStr { off: -1, len: 1 };
let HR_FALSE = RStr { off: 0, len: 0 };

// The bytes of a stack value, copied (arena slices go stale when the arena grows).
fn hr_bytes(r: Req&, v: RStr, out: u8[>..<]&) {
    if v.off == -1 { out.push('1'); return; }
    if v.off <= -2 { out.append(hc_text[-2 - v.off..-2 - v.off + v.len]); return; }
    out.append(rq_s(r, v));
}

// The stack value as an arena string (for r.args and capture subjects, which must live in the arena).
fn hr_in_arena(r: Req&, v: RStr) -> RStr {
    if v.off >= 0 { return v; }
    var t: u8[>..<] = [];
    hr_bytes(r, v, t);
    return rq_add(r, t);
}

// rewrite_log on, or a debug-level error log for the current location (r->connection->log->log_level &
// NGX_LOG_DEBUG_HTTP: NGINX keeps the most verbose log at the head of the chain).
fn hr_log_on(e_log: bool, loc: i64) -> bool {
    if e_log { return true; }
    var k = hc_locs[loc].errlog;
    while k >= 0 && k < hc_errlogs.len {
        if hc_errlogs[k].level == HR_LOG_DEBUG { return true; }
        k = hc_errlogs[k].next;
    }
    return false;
}

// ngx_http_regex_exec's variables step: the named groups of regex h take the matched substrings of subj
// (a copy, not an arena slice). Used for rewrite-module regexes and by hx_set_caps (server_name, location).
fn hr_named_vars(r: Req&, h: u64, subj: const u8[:], ov: const i32[:]) {
    let e = hr_re_vars(h);
    if e < 0 { return; }
    let rv = hr_revars[e];
    for k in rv.n {
        let cvar = hr_capvars[rv.start + k];
        let g = cvar.group * 2;
        if g + 1 < ov.len && ov[g] >= 0 && ov[g + 1] >= ov[g] {
            let b0 = ov[g] as i64;
            let b1 = ov[g + 1] as i64;
            hr_uvar_put(r, cvar.uvar, subj[b0..b1]);
        } else {
            hr_uvar_put(r, cvar.uvar, "");
        }
    }
}

// ngx_http_regex_exec on the arena string s. 1 match, 0 no match, -1 error (logged).
fn hr_match(r: Req&, o: RwOp&, s: RStr) -> i64 {
    var ov: i32[40] = [-1; 40];
    var subj: u8[>..<] = [];
    hr_bytes(r, s, subj);
    var rc = re_match(o.re, subj, ov[..32]) as i64;
    if rc == -1 { return 0; }      // PCRE2_ERROR_NOMATCH
    if rc < 0 {
        hr_log(r, HR_LOG_ALERT, str("pcre2_match() failed: ", rc, " on \"", subj, "\" using \"", hs(o.name), "\""));
        return -1;
    }
    if rc == 0 { rc = 16; }        // ovector full
    if o.nv_n > 0 { hr_named_vars(r, o.re, subj, ov[..32]); }
    // r.ncaps counts pairs (http/hproc.goose hx_set_caps); NGINX's r->ncaptures is twice that
    r.ncaps = if rc > 10 { 10 } else { rc };
    if o.ncap > 0 { for k in 20 { r.caps[k] = ov[k]; } }
    r.cap_text = hr_in_arena(r, s);
    return 1;
}

// ngx_http_script_file_code (no open_file_cache: the test_only stat).
fn hr_file_test(r: Req&, path: const u8[:], kind: i64, neg: bool) -> bool {
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    let rc = io_stat(path, st);
    if rc != 0 {
        let err = -rc;
        if err != E_NOENT && err != E_NOTDIR && err != E_NAMETOOLONG {
            hl_req_error(r, HR_LOG_CRIT, err, str("stat() \"", path, "\" failed"));
        }
        return neg;
    }
    let fmt = st.mode & 0xF000;
    let is_dir = fmt == 0x4000;
    let is_file = fmt == 0x8000;
    let is_link = fmt == 0xA000;
    let is_exec = (st.mode & 0x40) != 0;
    var t = false;
    if kind == 'f' { t = is_file; }
    else if kind == 'd' { t = is_dir; }
    else if kind == 'e' { t = is_file || is_dir || is_link; }
    else { t = is_exec; }
    return if neg { !t } else { t };
}

// ngx_http_clear_location + a new Location header
fn hr_set_location(r: Req&, v: const u8[:]) {
    if r.o_loc >= 0 { oh_off(r, r.o_loc); }
    r.o_loc = oh_push(r, "Location", v);
}

// ngx_http_send_response(r, status, NULL, cv); returns what the rewrite handler hands to the phase engine.
fn hr_send_response(r: Req&, status: i64, cv: CVal) -> i64 {
    let drc = hn_discard_body(r);
    if drc != 0 { return drc; }      // ngx_http_discard_request_body failed
    r.o_status = status;
    var val: u8[>..<] = [];
    hr_eval(r, cv, val, false);
    if status == 301 || status == 302 || status == 303 || status == 307 || status == 308 {
        hr_set_location(r, val);
        return status;
    }
    r.o_clen = val.len;
    hx_content_type(r);
    let rc = ho_send_header(r);
    if rc == RC_412 {
        oh_clean(r);
        r.filter_finalize = true;
        return hx_special(r, 412);
    }
    if rc != 0 { return rc; }
    if !r.header_only { ho_buf.append(val); }
    return RC_OK;
}

// Runs the list from start; returns the engine status (0: NGX_DECLINED).
fn hr_run(r: Req&, start: i64, e_log: bool) -> i64 {
    var stack: RStr[10] = [HR_FALSE; 10];
    var sp = 0;
    var quote = true;
    var ip = start;
    var loc = r.loc;
    loop {
        let o = hr_codes[ip];
        let op = o.op;
        if op == HR_END { return 0; }
        if op == HR_RETURN {
            // ngx_http_script_return_code
            if o.a < 400 || o.cv.n > 0 { return hr_send_response(r, o.a, o.cv); }
            return o.a;
        }
        if op == HR_BREAK {
            if r.uri_changed { r.valid_location = false; r.uri_changed = false; }
            return 0;
        }
        if op == HR_REWRITE {
            let rc = hr_match(r, hr_codes[ip], r.uri);
            if rc < 0 { return 500; }
            let logon = hr_log_on(e_log, loc);
            var uri: u8[>..<] = [];
            if logon { uri.append(rq_s(r, r.uri)); }
            if rc == 0 {
                if logon { hr_log(r, HR_LOG_NOTICE, str("\"", hs(o.name), "\" does not match \"", uri, "\"")); }
                r.ncaps = 0;
                ip = o.c;
                continue;
            }
            if logon { hr_log(r, HR_LOG_NOTICE, str("\"", hs(o.name), "\" matches \"", uri, "\"")); }
            let redirect = (o.a & HRF_REDIRECT) != 0;
            let add_args = (o.a & HRF_ADD_ARGS) != 0;
            r.internal = true;
            r.valid_unparsed_uri = false;
            if (o.a & HRF_BREAK) != 0 { r.valid_location = false; r.uri_changed = false; }
            else { r.uri_changed = true; }
            var buf: u8[>..<] = [];
            hr_eval(r, o.cv, buf, redirect);
            quote = false;
            if redirect {
                var dst: u8[>..<] = [];
                hr_unescape_redirect(dst, buf);
                if add_args && r.args.len > 0 {
                    dst.push(if (o.a & HRF_ARGS) != 0 { '&' } else { '?' });
                    dst.append(rq_s(r, r.args));
                }
                if logon { hr_log(r, HR_LOG_NOTICE, str("rewritten redirect: \"", dst, "\"")); }
                hr_set_location(r, dst);
                return o.b;
            }
            if (o.a & HRF_MARK) != 0 {
                var ab: u8[>..<] = [];
                hr_eval(r, o.cv2, ab, true);
                if add_args && r.args.len > 0 {
                    ab.push('&');
                    ab.append(rq_s(r, r.args));
                }
                r.args = rq_add(r, ab);
                r.has_args = true;
            } else if !add_args {
                r.args = RStr { off: r.args.off, len: 0 };
            }
            if logon {
                var a: u8[>..<] = [];
                a.append(rq_s(r, r.args));
                hr_log(r, HR_LOG_NOTICE, str("rewritten data: \"", buf, "\", args: \"", a, "\""));
            }
            r.uri = rq_add(r, buf);
            if buf.len == 0 {
                hr_log(r, HR_LOG_ERR, "the rewritten URI has a zero length");
                return 500;
            }
            hx_set_exten(r);
            if (o.a & HRF_LAST) != 0 { return 0; }
            ip++;
            continue;
        }
        if op == HR_TEST {
            sp--;
            let subj = stack[sp];
            let rc = hr_match(r, hr_codes[ip], subj);
            if rc < 0 { return 500; }
            let neg = (o.a & HRF_NEG) != 0;
            if hr_log_on(e_log, loc) {
                var t: u8[>..<] = [];
                hr_bytes(r, subj, t);
                if rc == 0 { hr_log(r, HR_LOG_NOTICE, str("\"", hs(o.name), "\" does not match \"", t, "\"")); }
                else { hr_log(r, HR_LOG_NOTICE, str("\"", hs(o.name), "\" matches \"", t, "\"")); }
            }
            if rc == 0 { r.ncaps = 0; }
            stack[sp] = if (rc == 1) != neg { HR_TRUE } else { HR_FALSE };
            sp++;
            ip++;
            continue;
        }
        if op == HR_VALUE {
            if o.cv.n == 1 && hc_ops[o.cv.start].kind == 0 {
                let lit = hc_ops[o.cv.start];
                stack[sp] = RStr { off: -2 - lit.a, len: lit.b };
            } else {
                var t: u8[>..<] = [];
                hr_eval(r, o.cv, t, quote);
                stack[sp] = if t.len == 0 { HR_FALSE } else { rq_add(r, t) };
            }
            sp++;
            ip++;
            continue;
        }
        if op == HR_EQUAL || op == HR_NOT_EQUAL {
            sp--;
            var a: u8[>..<] = [];
            var b: u8[>..<] = [];
            hr_bytes(r, stack[sp], a);
            hr_bytes(r, stack[sp - 1], b);
            let same = a[..] == b[..];
            stack[sp - 1] = if same == (op == HR_EQUAL) { HR_TRUE } else { HR_FALSE };
            ip++;
            continue;
        }
        if op == HR_FILE {
            var p: u8[>..<] = [];
            hr_bytes(r, stack[sp - 1], p);
            let t = hr_file_test(r, p, o.a, o.b != 0);
            stack[sp - 1] = if t { HR_TRUE } else { HR_FALSE };
            ip++;
            continue;
        }
        if op == HR_IF {
            sp--;
            var v: u8[>..<] = [];
            hr_bytes(r, stack[sp], v);
            if v.len > 0 && !(v.len == 1 && v[0] == '0') {
                if o.a >= 0 {
                    r.loc = o.a;
                    loc = o.a;
                    hx_update_location(r);
                }
                ip++;
            } else {
                ip = o.c;
            }
            continue;
        }
        if op == HR_SET {
            sp--;
            var v: u8[>..<] = [];
            hr_bytes(r, stack[sp], v);
            hr_uvar_put(r, o.a, v);
            ip++;
            continue;
        }
        if op == HR_SET_LIMIT_RATE {
            sp--;
            let v = stack[sp];
            var t: u8[>..<] = [];
            hr_bytes(r, v, t);
            let s = ngx_parse_size(t);
            if s == -1 { hl_req_error(r, 4, -1, str("invalid size \"", t, "\"")); }
            else { r.limit_rate_val = s; r.limit_rate_set = true; }
            ip++;
            continue;
        }
        if op == HR_SET_ARGS {
            sp--;
            let v = stack[sp];
            r.args = hr_in_arena(r, v);
            r.has_args = true;
            r.valid_unparsed_uri = false;
            ip++;
            continue;
        }
        return 500;
    }
    return 0;
}

// The server-rewrite (server_level) or rewrite phase handler (ngx_http_rewrite_handler).
fn http_rewrite_phase(r: Req&, server_level: bool) -> i64 {
    let sloc = hc_srvs[r.srv].loc;
    var li = r.loc;
    if server_level {
        li = sloc;
    } else if r.loc == sloc {
        return 0;     // skipping location rewrite phase for server null location
    }
    let start = hc_locs[li].rw_start;
    if start < 0 { return 0; }
    return hr_run(r, start, hc_locs[li].rw_log);
}
