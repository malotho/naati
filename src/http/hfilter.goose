// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The body filter pipeline (design §4.4): one fixed-order chain for every body — static files, generated text
// and proxied responses — with the active filters of a request in r.bf_mask, set by their header filters and
// dispatched in NGINX's body filter order (… sub → charset → ssi → gzip → chunked → write). bf_body takes the
// next piece of the body (last: no more follows) and appends what the active filters produce; framing (chunked)
// and writing stay with the caller, which feeds the pipeline only as fast as the client drains it.
import std;
import slot_pool;
import slice_pool;
import core.sys;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import conf.http_conf;
import conf.http_filter;
import http.hlog;
import http.hfast;

let BF_SUB: i64 = 1;
let BF_ADD: i64 = 4;         // addition (http/hsubmods.goose)
let BF_SSI: i64 = 8;         // ssi (http/hssi.goose)
let BF_SLICE: i64 = 16;      // slice
let BF_RANGE: i64 = 64;      // the range body filter of a streamed body (slice responses)
// Filters that make subrequests: their request's body takes the subrequest path (sr_bf_body, the postpone filter).
let BF_SR: i64 = 4 | 8 | 16;

// ---- content types (ngx_http_test_content_type) ----
fn bf_type_ok(r: Req&, set: bool, start: i64, n: i64, dflt: const u8[:]) -> bool {
    if set { for k in n { if hs(bf_types[start + k]) == "*" { return true; } } }
    if r.o_ctype.len == 0 { return false; }
    let ct0 = rq_s(r, r.o_ctype);
    var e = 0;
    while e < ct0.len && ct0[e] != ';' && ct0[e] != ' ' { e++; }
    let ct = ct0[..e];
    if hp_ieq(ct, dflt) { return true; }
    if !set { return false; }
    for k in n {
        let t = hs(bf_types[start + k]);
        if t == "*" { return true; }
        if hp_ieq(ct, t) { return true; }
    }
    return false;
}

// ngx_http_weak_etag
fn bf_weak_etag(r: Req&) {
    if r.o_etag < 0 { return; }
    let v = oh_val(r, r.o_etag);
    if v.len >= 2 && v[0] == 'W' && v[1] == '/' { return; }
    if v.len == 0 || v[0] != '"' { oh_off(r, r.o_etag); r.o_etag = -1; return; }
    ohs(r)[r.o_etag].val = rq_add_copy(r, str("W/", v));
}

// ---- sub_filter (ngx_http_sub_filter_module) ----
struct SbCtx {
    used: bool = false, n: i64 = 0, min: i64 = 0,
    pat: RStr[..255] = [], val: RStr[..255] = [], vset: bool[..255] = [], pair: i64[..255] = [],
    applied: i64 = 0, done: bool = false,      // done: sub_filter_once and every string replaced
    h_off: i64 = 0, h_cap: i64 = 0, h_len: i64 = 0,   // bytes held back (a possible match across pieces)
}
var sb_ctxs = slot_pool<SbCtx> {};
var sb_buf: u8[>..<] = [];
var sb_val: u8[>..<] = [];

// ngx_http_sub_header_filter
fn sb_header(r: Req&) {
    let L .= hc_locs[r.loc];
    if L.sub_n == 0 || r.o_clen == 0 || !bf_type_ok(r, L.sub_types_set, L.sub_types_start, L.sub_types_n, "text/html") { return; }
    let xi = sb_ctxs.alloc_index(SbCtx {});
    var X .= sb_ctxs.items[xi];
    X = SbCtx {};
    X.used = true;
    for k in L.sub_n {
        let p .= sb_pairs[L.sub_start + k];
        sb_val.clear();
        http_eval_cv(r, p.pat, sb_val);
        if sb_val.len == 0 { continue; }
        for i in sb_val.len { sb_val[i] = hp_lower(sb_val[i]); }
        X.pat.push(rq_add(r, sb_val));
        X.val.push(RStr {});
        X.vset.push(false);
        X.pair.push(L.sub_start + k);
    }
    X.n = X.pat.len;
    if X.n == 0 { X.used = false; sb_ctxs.free(xi); return; }
    var min = rq_s(r, X.pat[0]).len;
    for k in X.n { let l = rq_s(r, X.pat[k]).len; if l < min { min = l; } }
    X.min = min;
    // ngx_http_sub_init_tables: a stable sort by the byte at min_match_len - 1
    for i in 1..X.n {
        var j = i;
        while j > 0 && rq_s(r, X.pat[j - 1])[min - 1] > rq_s(r, X.pat[j])[min - 1] {
            let tp = X.pat[j]; X.pat[j] = X.pat[j - 1]; X.pat[j - 1] = tp;
            let ti = X.pair[j]; X.pair[j] = X.pair[j - 1]; X.pair[j - 1] = ti;
            j--;
        }
    }
    r.sb_ctx = xi;
    r.bf_mask |= BF_SUB;
    r.o_clen = -1;
    if !L.sub_lm {
        r.o_lmt = -1; oh_off(r, r.o_lm); r.o_lm = -1;
        oh_off(r, r.o_etag); r.o_etag = -1;
    } else {
        bf_weak_etag(r);
    }
}

// A string (any, as the flush loop tries them all) whose start matches sb_buf from s to its end.
fn partial_at(r: Req&, X: SbCtx&, s: i64) -> bool {
    let n = sb_buf.len;
    for k in X.n {
        let pat = rq_s(r, X.pat[k]);
        var j = 0;
        while j < pat.len && s + j < n && hp_lower(sb_buf[s + j]) == pat[j] { j++; }
        if j < pat.len && s + j == n { return true; }
    }
    return false;
}

fn sb_body(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    var X .= sb_ctxs.items[r.sb_ctx];
    let L .= hc_locs[r.loc];
    sb_buf.clear();
    if X.h_len > 0 { sb_buf.append(hn_mem.items[X.h_off..X.h_off + X.h_len]); }
    sb_buf.append(data);
    X.h_len = 0;
    let n = sb_buf.len;
    var s = 0;
    var from = 0;
    var hold = n;
    while s < n && !X.done {
        if s + X.min - 1 >= n { hold = s; break; }
        let c = hp_lower(sb_buf[s + X.min - 1]);
        var matched = false;
        var partial = false;
        for k in X.n {
            let pat = rq_s(r, X.pat[k]);
            if pat[X.min - 1] != c { continue; }
            if L.sub_once && X.vset[k] { continue; }
            var j = 0;
            while j < pat.len && s + j < n && hp_lower(sb_buf[s + j]) == pat[j] { j++; }
            if j == pat.len {
                out.append(sb_buf[from..s]);
                if !X.vset[k] {
                    sb_val.clear();
                    http_eval_cv(r, sb_pairs[X.pair[k]].value, sb_val);
                    X.val[k] = rq_add(r, sb_val);
                    X.vset[k] = true;
                }
                out.append(rq_s(r, X.val[k]));
                s += pat.len;
                from = s;
                X.applied++;
                if L.sub_once && X.applied == X.n { X.done = true; }
                matched = true;
                break;
            }
            if s + j == n { partial = true; break; }
        }
        if partial { hold = s; break; }
        if !matched { s++; }
    }
    if X.done { hold = n; }
    if hold < n && !partial_at(r, X, hold) {
        // the pieces of a proxied body are flush or recycled buffers: past the point where the scan stopped only
        // a partial match is held (the flush loop of ngx_http_sub_parse)
        var s2 = hold;
        while s2 < n && !partial_at(r, X, s2) { s2++; }
        hold = s2;
    }
    out.append(sb_buf[from..hold]);
    if hold == n { return; }
    // at the end the held bytes go out as they are (ngx_http_sub_body_filter at last_buf)
    if last { out.append(sb_buf[hold..]); return; }
    let k = n - hold;
    hn_grow(X.h_off, X.h_cap, k);
    hn_mem.items[X.h_off..X.h_off + k].move_from(sb_buf[hold..]);
    X.h_len = k;
}

// ---- the pipeline ----
var bf_tmp: u8[>..<] = [];
var bf_tmp2: u8[>..<] = [];

// The header filters of the body filters, in NGINX's order (sub before charset; gzip after ssi).
fn bf_header_early(r: Req&) { gu_header(r); ad_header(r); sb_header(r); }
fn bf_header_late(r: Req&) { ssi_header(r); if r.sr < 0 { gz_header(r); } }

fn bf_body(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    if r.sr >= 0 || (r.bf_mask & (BF_SR | BF_RANGE)) != 0 { sr_bf_body(r, data, last, out); return; }
    if (r.bf_mask & BF_GUNZIP) != 0 {
        var t: u8[>..<] = [];
        gu_body(r, data, last, t);
        bf_body_rest(r, t, last, out);
        return;
    }
    bf_body_rest(r, data, last, out);
}

fn bf_body_rest(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    if (r.bf_mask & BF_GZIP) == 0 {
        if (r.bf_mask & BF_SUB) != 0 { sb_body(r, data, last, out); return; }
        out.append(data);
        return;
    }
    if (r.bf_mask & BF_SUB) != 0 {
        bf_tmp2.clear();
        sb_body(r, data, last, bf_tmp2);
        gz_body(r, bf_tmp2, last, out);
        return;
    }
    gz_body(r, data, last, out);
}

// The request is over: the filters' state goes.
fn bf_done(r: Req&) {
    if r.sb_ctx >= 0 {
        var X .= sb_ctxs.items[r.sb_ctx];
        hn_free_run(X.h_off, X.h_cap);
        X.used = false;
        sb_ctxs.free(r.sb_ctx);
        r.sb_ctx = -1;
    }
    if r.ssi_ctx >= 0 { ssi_done(r); }
    if r.gz_z >= 0 { gz_close(r.gz_z); r.gz_z = -1; }
    if r.gu_z >= 0 { gu_close(r.gu_z); r.gu_z = -1; }
    r.bf_mask = 0;
}

// ---- gzip (ngx_http_gzip_filter_module, ngx_http_gzip_ok of the core module) ----
extern fn gz_open(level: i32, wbits: i32, memlevel: i32) -> i32;
extern fn gz_deflate(s: i32, input: const u8[:], out: u8[:], flush: i32, consumed: i64&) -> i64;
extern fn gz_close(s: i32) -> i32;
extern fn gz_crc32(crc: u32, input: const u8[:]) -> u32;
extern fn gz_compress_bound(n: i64) -> i64;
extern fn gz_compress_once(level: i32, input: const u8[:], out: u8[:]) -> i64;

let BF_GZIP: i64 = 2;
var bf_flushing = false;      // the piece is a flush buffer (unbuffered proxying): Z_SYNC_FLUSH
var gz_out: u8[>..<] = [];

// ngx_http_gzip_quantity, including its decimal arithmetic
fn gz_quantity(v: const u8[:], p0: i64) -> i64 {
    var p = p0;
    let last = v.len;
    let c = v[p]; p++;
    if c != '0' && c != '1' { return 0; }
    var q: i64 = (c - '0') as i64 * 100;
    if p == last { return q; }
    let c2 = v[p]; p++;
    if c2 == ',' || c2 == ' ' { return q; }
    if c2 != '.' { return 0; }
    var n = 0;
    while p < last {
        let d = v[p]; p++;
        if d == ',' || d == ' ' { break; }
        if d >= '0' && d <= '9' { q += (d - '0') as i64; n++; continue; }
        return 0;
    }
    if q > 100 || n > 3 { return 0; }
    return q;
}

// ngx_http_gzip_accept_encoding
fn gz_accept(v: const u8[:]) -> bool {
    var start = 0;
    var p = -1;
    loop {
        var f = -1;
        var i = start;
        while i + 4 <= v.len {
            if hp_ieq(v[i..i + 4], "gzip") { f = i; break; }
            i++;
        }
        if f < 0 { return false; }
        if f == start || v[f - 1] == ',' || v[f - 1] == ' ' { p = f; break; }
        start = f + 4;
    }
    p += 4;
    let last = v.len;
    while p < last {
        let c = v[p]; p++;
        if c == ',' { return true; }
        if c == ';' {
            while p < last {
                let d = v[p]; p++;
                if d == 'q' || d == 'Q' {
                    if p + 2 > last || v[p] != '=' { return false; }
                    p++;
                    return gz_quantity(v, p) != 0;
                }
                if d == ' ' { continue; }
                return false;
            }
            return true;
        }
        if c == ' ' { continue; }
        return false;
    }
    return true;
}

// ngx_http_parse_multi_header_lines(..., NULL) over the Cache-Control lines: the token starts an item (after a
// comma and spaces) and is followed by spaces up to the end or the next comma
fn gz_cc_has(r: Req&, tok: const u8[:]) -> bool {
    for &h in ohs(r) {
        if !h.on || !hp_ieq(rq_s(r, h.key), "cache-control") { continue; }
        let v = rq_s(r, h.val);
        if tok.len > v.len { continue; }
        var i = 0;
        while i < v.len {
            if i + tok.len <= v.len && hp_ieq(v[i..i + tok.len], tok) {
                var j = i + tok.len;
                while j < v.len && v[j] == ' ' { j++; }
                if j == v.len || v[j] == ',' { return true; }
                i = j;
            }
            while i < v.len { let ch = v[i]; i++; if ch == ',' { break; } }
            while i < v.len && v[i] == ' ' { i++; }
        }
    }
    return false;
}

// ngx_http_gzip_ok
fn gz_ok(r: Req&) -> bool {
    r.gzip_tested = true;
    if r.sr >= 0 { return false; }
    let L .= hc_locs[r.loc];
    if r.h_ae.off < 0 { return false; }
    if r.http_version < L.gz_http_version { return false; }
    let ae = rq_hv(r, r.h_ae);
    if ae.len < 4 { return false; }
    if !(ae.len >= 5 && ae[..5] == "gzip,") && !gz_accept(ae) { return false; }
    if r.msie6 && L.gz_msie6 { return false; }
    var ok = r.h_via.off < 0;
    if !ok {
        let p = L.gz_proxied;
        if (p & GZP_OFF) != 0 { return false; }
        if (p & GZP_ANY) != 0 { ok = true; }
        else if r.h_auth.off >= 0 && (p & GZP_AUTH) != 0 { ok = true; }
        else if r.o_exp >= 0 && ohs(r)[r.o_exp].on {
            if (p & GZP_EXPIRED) == 0 { return false; }
            let e = ht_parse_http_time(oh_val(r, r.o_exp));
            if e < 0 { return false; }
            var date = ht_sec;
            if r.o_date >= 0 && ohs(r)[r.o_date].on {
                date = ht_parse_http_time(oh_val(r, r.o_date));
                if date < 0 { return false; }
            }
            if e >= date { return false; }
            ok = true;
        } else if r.o_cc >= 0 {
            if (p & GZP_NO_CACHE) != 0 && gz_cc_has(r, "no-cache") { ok = true; }
            else if (p & GZP_NO_STORE) != 0 && gz_cc_has(r, "no-store") { ok = true; }
            else if (p & GZP_PRIVATE) != 0 && gz_cc_has(r, "private") { ok = true; }
            else { return false; }
        } else {
            // declined only for a header that the flag names; otherwise accepted
            if (p & GZP_NO_LM) != 0 && r.o_lm >= 0 { return false; }
            if (p & GZP_NO_ETAG) != 0 && r.o_etag >= 0 { return false; }
            ok = true;
        }
    }
    if L.gz_dis_n > 0 && r.h_ua.off >= 0 {
        let ua = rq_hv(r, r.h_ua);
        var ov: i32[3] = [0; 3];
        for k in L.gz_dis_n { if re_match(gz_disable[L.gz_dis_start + k], ua, ov) >= 0 { return false; } }
    }
    r.gzip_ok = true;
    return true;
}

// ngx_http_gzip_header_filter
fn gz_header(r: Req&) {
    let L .= hc_locs[r.loc];
    let s = r.o_status;
    if !L.gz_on || (s != 200 && s != 403 && s != 404) { return; }
    for &h in ohs(r) { if h.on && h.val.len > 0 && hp_ieq(rq_s(r, h.key), "content-encoding") { return; } }
    if r.o_clen != -1 && r.o_clen < L.gz_min { return; }
    if !bf_type_ok(r, L.gz_types_set, L.gz_types_start, L.gz_types_n, "text/html") || r.header_only { return; }
    r.gzip_vary = true;
    if !r.gzip_tested { if !gz_ok(r) { return; } } else if !r.gzip_ok { return; }
    // ngx_http_gzip_filter_memory: the window and hash fit a body of known length
    var wbits = L.gz_wbits;
    var memlevel = L.gz_memlevel;
    if r.o_clen > 0 {
        while r.o_clen < (1 << (wbits - 1)) - 262 { wbits--; memlevel--; }
        if memlevel < 1 { memlevel = 1; }
    }
    r.gz_wbits = wbits;
    r.gz_memlevel = memlevel;
    r.gz_z = -1;
    oh_push(r, "Content-Encoding", "gzip");
    r.o_clen = -1;
    oh_off(r, r.o_ar); r.o_ar = -1;
    r.allow_ranges = false;
    bf_weak_etag(r);
    r.bf_mask |= BF_GZIP;
}

fn gz_run(r: Req&, data: const u8[:], flush: i32, out: u8[>..<]&) {
    var pos = 0;
    loop {
        let at = gz_out.len;
        gz_out.resize(at + 16384, 0);
        var used: i64 = 0;
        let n = gz_deflate(r.gz_z, data[pos..], gz_out[at..], flush, used);
        if n < 0 { gz_out.resize(at, 0); hl_req_error(r, 2, -1, "deflate() failed"); r.bf_error = true; return; }
        gz_out.resize(at + n, 0);
        pos += used;
        if pos >= data.len && n < 16384 { break; }
    }
    out.append(gz_out);
    gz_out.clear();
}

fn gz_body(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    if r.gz_z < 0 {
        if r.gz_done { return; }
        if !last && data.len == 0 && !bf_flushing { return; }
        // libdeflate emits a larger uncompressed stored block for tiny (<64 B) bodies; use streaming zlib there.
        if last && data.len >= 64 {
            let bound = gz_compress_bound(data.len);
            if bound > 0 {
                let at = out.len;
                out.resize(at + bound, 0);
                let n = gz_compress_once(hc_locs[r.loc].gz_level as i32, data, out[at..at + bound]);
                if n > 0 {
                    out.resize(at + n, 0);
                    r.gz_in += data.len;
                    r.gz_out = n;
                    r.gz_done = true;
                    return;
                }
                out.resize(at, 0);
            }
        }
        r.gz_z = gz_open(hc_locs[r.loc].gz_level as i32, r.gz_wbits as i32, r.gz_memlevel as i32);
        if r.gz_z < 0 { hl_req_error(r, 2, -1, "deflateInit2() failed"); r.bf_error = true; return; }
        r.gz_crc = 0;
        out.append([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]);
        r.gz_out = 10;
    }
    r.gz_crc = gz_crc32(r.gz_crc, data);
    r.gz_in += data.len;
    let before = out.len;
    let flush: i32 = if last { 4 } else if bf_flushing { 2 } else { 0 };
    if data.len > 0 || flush != 0 { gz_run(r, data, flush, out); }
    if last {
        let c = r.gz_crc;
        let z = r.gz_in;
        out.append([(c & 255) as u8, ((c >> 8) & 255) as u8, ((c >> 16) & 255) as u8, ((c >> 24) & 255) as u8,
                    (z & 255) as u8, ((z >> 8) & 255) as u8, ((z >> 16) & 255) as u8, ((z >> 24) & 255) as u8]);
        gz_close(r.gz_z);
        r.gz_z = -1;
        r.gz_done = true;
    }
    r.gz_out += out.len - before;
}

// $gzip_ratio: "%ui.%02ui" of in/out, rounded at the third digit
fn gz_ratio(r: Req&, out: u8[>..<]&) -> bool {
    if !r.gz_done || r.gz_out == 0 { return false; }
    var zint = r.gz_in / r.gz_out;
    var zfrac = (r.gz_in * 100 / r.gz_out) % 100;
    if (r.gz_in * 1000 / r.gz_out) % 10 > 4 {
        zfrac++;
        if zfrac > 99 { zint++; zfrac = 0; }
    }
    format(out, zint, ".");
    if zfrac < 10 { out.push('0'); }
    format(out, zfrac);
    return true;
}

// One gzip member of data at level (access_log ... gzip: ngx_http_log_gzip compresses each buffer flush).
fn gz_member(level: i64, data: const u8[:], out: u8[>..<]&) -> bool {
    if data.len > 0 {
        let bound = gz_compress_bound(data.len);
        if bound > 0 {
            let at = out.len;
            out.resize(at + bound, 0);
            let n = gz_compress_once(level as i32, data, out[at..at + bound]);
            if n > 0 { out.resize(at + n, 0); return true; }
            out.resize(at, 0);
        }
    }
    let z = gz_open(level as i32, 15, 8);
    if z < 0 { return false; }
    out.append([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]);
    var pos = 0;
    loop {
        let at = out.len;
        out.resize(at + 65536, 0);
        var used: i64 = 0;
        let n = gz_deflate(z, data[pos..], out[at..], 4, used);
        if n < 0 { gz_close(z); return false; }
        out.resize(at + n, 0);
        pos += used;
        if n < 65536 { break; }
    }
    gz_close(z);
    let c = gz_crc32(0, data);
    let l = data.len;
    out.append([(c & 255) as u8, ((c >> 8) & 255) as u8, ((c >> 16) & 255) as u8, ((c >> 24) & 255) as u8,
                (l & 255) as u8, ((l >> 8) & 255) as u8, ((l >> 16) & 255) as u8, ((l >> 24) & 255) as u8]);
    return true;
}

// ---- gunzip (ngx_http_gunzip_filter_module) ----
extern fn gu_open() -> i32;
extern fn gu_inflate(s: i32, input: const u8[:], out: u8[:], flush: i32, consumed: i64&, zrc: i32&) -> i64;
extern fn gu_reset(s: i32) -> i32;
extern fn gu_close(s: i32) -> i32;

let BF_GUNZIP: i64 = 32;

// ngx_http_gunzip_header_filter: a gzip response to a client that does not take gzip is inflated.
fn gu_header(r: Req&) {
    let L .= hc_locs[r.loc];
    if !L.gunzip { return; }
    var ce = -1;
    for &h, i in ohs(r) { if h.on && hp_ieq(rq_s(r, h.key), "content-encoding") { ce = i; } }
    if ce < 0 { return; }
    let v = oh_val(r, ce);
    if v.len != 4 || !hp_ieq(v, "gzip") { return; }
    r.gzip_vary = true;
    if !r.gzip_tested { if gz_ok(r) { return; } } else if r.gzip_ok { return; }
    oh_off(r, ce);
    r.o_clen = -1;
    oh_off(r, r.o_ar); r.o_ar = -1;
    r.allow_ranges = false;
    bf_weak_etag(r);
    r.gu_z = -1;
    r.gu_end = false;
    r.bf_mask |= BF_GUNZIP;
}

var gu_out: u8[>..<] = [];

// The inflated bytes of data (several gzip members follow each other); an error ends the request.
fn gu_body(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    if r.gu_done { out.append(data); return; }
    if r.gu_z < 0 {
        r.gu_z = gu_open();
        if r.gu_z < 0 { hl_req_error(r, 2, -1, "inflateInit2() failed"); r.bf_error = true; return; }
        r.gu_in_bytes = 0;
        r.gu_out_bytes = 0;
    }
    r.gu_in_bytes += data.len;
    var pos = 0;
    var zrc: i32 = 0;
    let flush: i32 = if last { 4 } else { 0 };
    loop {
        if pos < data.len && r.gu_end {
            // another member
            if gu_reset(r.gu_z) != 0 { hl_req_error(r, 2, -1, "inflateReset() failed"); r.bf_error = true; return; }
            r.gu_end = false;
        }
        if pos >= data.len && !last { break; }
        if pos >= data.len && r.gu_end { break; }
        let at = gu_out.len;
        gu_out.resize(at + 16384, 0);
        var used: i64 = 0;
        let n = gu_inflate(r.gu_z, data[pos..], gu_out[at..], flush, used, zrc);
        if n < 0 {
            gu_out.resize(at, 0);
            hl_req_error(r, 4, -1, str("inflate() failed: ", flush, ", ", zrc));
            r.bf_error = true;
            return;
        }
        gu_out.resize(at + n, 0);
        pos += used;
        r.gu_out_bytes += n;
        // Stop gzip-bomb expansion (>16 MiB and >100:1 expansion ratio).
        if r.gu_out_bytes > 16777216 && r.gu_out_bytes > r.gu_in_bytes * 100 {
            gu_out.clear();
            hl_req_error(r, 4, -1, "gunzip expansion limit exceeded");
            r.bf_error = true;
            return;
        }
        if zrc == 1 { r.gu_end = true; }
        if n == 16384 { continue; }
        if pos < data.len && r.gu_end { continue; }
        if pos >= data.len || n == 0 { break; }
    }
    out.append(gu_out);
    gu_out.clear();
    if last {
        if !r.gu_end {
            hl_req_error(r, 4, -1, str("inflate() returned ", zrc, " on response end"));
            r.bf_error = true;
            return;
        }
        gu_close(r.gu_z);
        r.gu_z = -1;
        r.gu_done = true;
    }
}

// ngx_http_gzip_static_handler (content phase, before static): file.gz with Content-Encoding: gzip.
fn gs_handler(r: Req&) -> i64 {
    if (r.method & (M_GET | M_HEAD)) == 0 { return RC_DECLINED; }
    let uri = rq_s(r, r.uri);
    if uri.len == 0 || uri[uri.len - 1] == '/' { return RC_DECLINED; }
    let L .= hc_locs[r.loc];
    if L.gzs == 0 { return RC_DECLINED; }
    let ok = if L.gzs == 1 { gz_ok(r) } else { true };
    if !L.gz_vary && !ok { return RC_DECLINED; }
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    path.append(".gz");
    var f = HFile {};
    hf_open_ofc(path, if L.ofc_max > 0 { L.ofc_valid } else { 0 }, L.ofc_max > 0 && L.ofc_errors, f);
    if f.err != 0 {
        let e = f.err;
        if e == E_NOENT || e == E_NOTDIR || e == E_NAMETOOLONG { return RC_DECLINED; }
        let level = if e == E_ACCES || e == E_MLINK || e == E_LOOP { 4 } else { 3 };
        hl_req_error(r, level, e, str("open() \"", path, "\" failed"));
        return RC_DECLINED;
    }
    let had_vary = r.gzip_vary;
    if L.gzs == 1 {
        r.gzip_vary = true;
        if !ok { if f.fd >= 0 { io_close(f.fd); } return RC_DECLINED; }
    }
    if f.is_dir { if f.fd >= 0 { io_close(f.fd); } return RC_DECLINED; }
    if !f.is_file {
        if f.fd >= 0 { io_close(f.fd); }
        hl_req_error(r, 3, -1, str("\"", path, "\" is not a regular file"));
        return 404;
    }
    r.root_tested = !r.error_page;
    let drc = hn_discard_body(r);
    if drc != 0 { if f.fd >= 0 { io_close(f.fd); } return drc; }
    r.action = ACT_SENDING;
    r.o_status = 200;
    r.o_clen = f.size;
    r.o_lmt = f.mtime;
    let cache_ok = f.ent >= 0 && f.mtime != -1 && L.fast_cacheable && L.rw_start < 0 && !L.root_vars
        && r.ch == 0 && f.size <= PF_FR_STATIC_MAX && r.method == M_GET && !r.header_only && !r.header_sent
        && r.sr < 0 && !r.sl_on && r.err_status == 0 && r.oh_n == 0 && r.o_ctype.len == 0
        && r.o_server == -1 && r.o_date == -1 && r.o_charset.len == 0 && r.o_xcharset.len == 0
        && !r.expect_trailers && !hn_exiting && !r.internal && !r.uri_changed && !r.error_page
        && r.args.len == 0 && r.host_end < 0 && !r.complex_uri && !r.quoted_uri && !r.empty_path_in_uri
        && r.h_host.off >= 0 && r.h_if_unmod.off < 0 && r.h_if_match.off < 0 && r.h_ims.off < 0
        && r.h_inm.off < 0 && r.h_range.off < 0 && r.http_version >= 1001;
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
    oh_push(r, "Content-Encoding", "gzip");
    r.allow_ranges = true;
    let rc = ho_send_header(r);
    if rc == RC_412 {
        if f.fd >= 0 { io_close(f.fd); }
        oh_clean(r);
        r.filter_finalize = true;
        return hx_special(r, 412);
    }
    if rc != 0 { if f.fd >= 0 { io_close(f.fd); } return rc; }
    ho_file_body(r, f);
    if cache_ok && r.o_ctype.len > 0 && r.o_ctype.len <= 48 && !(L.brs == 1 && had_vary && L.gzs == 2) {
        let c .= rc_of(r);
        let enc: u8 = if L.gzs == 1 { 2 } else { 0 };
        let emit_vary = r.gzip_vary && (L.gz_vary || L.brs == 1);
        let chk_precomp: u8 = if L.brs != 0 && !had_vary { 1 } else { 0 };
        let deny_ae: u8 = if L.brs == 1 && had_vary { 1 } else { 0 };
        let chk_flags: u8 = if chk_precomp != 0 { 1 } else { 0 };
        pf_fr_put_static_enc(c.addr, c.ssl_srv, enc, r.srv, r.loc, f.ent, rq_hv(r, r.h_host),
                             rq_s(r, r.uri), rq_s(r, r.o_ctype), emit_vary,
                             "gzip", 43, chk_precomp, deny_ae, chk_flags);
    }
    return RC_OK;
}

// Client accepts Brotli (Accept-Encoding contains "br" with non-zero q-value).
fn br_ok(r: Req&) -> bool {
    if r.sr >= 0 { return false; }
    let L .= hc_locs[r.loc];
    if r.h_ae.off < 0 { return false; }
    if r.http_version < L.gz_http_version { return false; }
    return pf_ae_has_br(rq_hv(r, r.h_ae));
}

// Precompressed Brotli static handler (content phase, before gzip_static & static): serves <path>.br
// with Content-Encoding: br (+ Vary: Accept-Encoding when brotli_static on) and warms pf_fr for H1/H2/H3.
fn bs_handler(r: Req&) -> i64 {
    if (r.method & (M_GET | M_HEAD)) == 0 { return RC_DECLINED; }
    let uri = rq_s(r, r.uri);
    if uri.len == 0 || uri[uri.len - 1] == '/' { return RC_DECLINED; }
    let L .= hc_locs[r.loc];
    if L.brs == 0 { return RC_DECLINED; }
    let ok = if L.brs == 1 { br_ok(r) } else { true };
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    path.append(".br");
    var f = HFile {};
    hf_open_ofc(path, if L.ofc_max > 0 { L.ofc_valid } else { 0 }, L.ofc_max > 0 && L.ofc_errors, f);
    if f.err != 0 {
        let e = f.err;
        if e == E_NOENT || e == E_NOTDIR || e == E_NAMETOOLONG { return RC_DECLINED; }
        let level = if e == E_ACCES || e == E_MLINK || e == E_LOOP { 4 } else { 3 };
        hl_req_error(r, level, e, str("open() \"", path, "\" failed"));
        return RC_DECLINED;
    }
    if L.brs == 1 {
        r.gzip_vary = true;
        if !ok { if f.fd >= 0 { io_close(f.fd); } return RC_DECLINED; }
    }
    if f.is_dir { if f.fd >= 0 { io_close(f.fd); } return RC_DECLINED; }
    if !f.is_file {
        if f.fd >= 0 { io_close(f.fd); }
        hl_req_error(r, 3, -1, str("\"", path, "\" is not a regular file"));
        return 404;
    }
    r.root_tested = !r.error_page;
    let drc = hn_discard_body(r);
    if drc != 0 { if f.fd >= 0 { io_close(f.fd); } return drc; }
    r.action = ACT_SENDING;
    r.o_status = 200;
    r.o_clen = f.size;
    r.o_lmt = f.mtime;
    let cache_ok = f.ent >= 0 && f.mtime != -1 && L.fast_cacheable && L.rw_start < 0 && !L.root_vars
        && r.ch == 0 && f.size <= PF_FR_STATIC_MAX && r.method == M_GET && !r.header_only && !r.header_sent
        && r.sr < 0 && !r.sl_on && r.err_status == 0 && r.oh_n == 0 && r.o_ctype.len == 0
        && r.o_server == -1 && r.o_date == -1 && r.o_charset.len == 0 && r.o_xcharset.len == 0
        && !r.expect_trailers && !hn_exiting && !r.internal && !r.uri_changed && !r.error_page
        && r.args.len == 0 && r.host_end < 0 && !r.complex_uri && !r.quoted_uri && !r.empty_path_in_uri
        && r.h_host.off >= 0 && r.h_if_unmod.off < 0 && r.h_if_match.off < 0 && r.h_ims.off < 0
        && r.h_inm.off < 0 && r.h_range.off < 0 && r.http_version >= 1001;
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
    oh_push(r, "Content-Encoding", "br");
    r.allow_ranges = true;
    let rc = ho_send_header(r);
    if rc == RC_412 {
        if f.fd >= 0 { io_close(f.fd); }
        oh_clean(r);
        r.filter_finalize = true;
        return hx_special(r, 412);
    }
    if rc != 0 { if f.fd >= 0 { io_close(f.fd); } return rc; }
    ho_file_body(r, f);
    if cache_ok && r.o_ctype.len > 0 && r.o_ctype.len <= 48 {
        let c .= rc_of(r);
        let enc: u8 = if L.brs == 1 { 1 } else { 0 };
        pf_fr_put_static_enc(c.addr, c.ssl_srv, enc, r.srv, r.loc, f.ent, rq_hv(r, r.h_host),
                             rq_s(r, r.uri), rq_s(r, r.o_ctype), L.brs == 1,
                             "br", 42, 0, 0, 0);
    }
    return RC_OK;
}
