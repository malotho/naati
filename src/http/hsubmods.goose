// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The modules built on subrequests (http/hsub.goose): ngx_http_auth_request_module (access phase),
// ngx_http_mirror_module (precontent phase) and ngx_http_addition_filter_module (header and body filter).
import std;
import slot_pool;
import core.sys;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hproc;
import http.hfilter;
import http.hrewrite;
import http.hsub;
import upstream.uengine;
import conf.http_conf;
import conf.http_sub;

// ---------------------------------------------------------------- auth_request
// ngx_http_auth_request_handler: the subrequest's status decides; RC_SUBWAIT while it runs.
fn ar_handler(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if L.ar_uri.len == 0 { return RC_DECLINED; }
    if r.ar_state == 1 {
        if !sr_pool.items[r.ar_sr].ps_done { return RC_SUBWAIT; }
        r.ar_state = 2;
    }
    if r.ar_state == 2 {
        // as soon as we are done, the variables are set so they live on after internal redirects
        ar_set_vars(r);
        let s = r.ar_sr;
        let st = sr_pool.items[s].ps_status;
        if st == 403 { return 403; }
        if st == 401 {
            // WWW-Authenticate lines of the subrequest's response (its own or its upstream's)
            let S .= sr_pool.items[s];
            let n = S.req.oh_n;
            let off = S.oh_off;
            var first = -1;
            for k in n {
                let h = hn_oh.items[off + k];
                if !h.on { continue; }
                if !hp_ieq(rq_s(r, h.key), "www-authenticate") { continue; }
                var key: u8[>..<] = [];
                key.append(rq_s(r, h.key));
                var val: u8[>..<] = [];
                val.append(rq_s(r, h.val));
                let i = oh_push(r, key, val);
                if first < 0 { first = i; }
            }
            if first >= 0 { r.o_wwwa = first; }
            return 401;
        }
        if st >= 200 && st < 300 { return RC_OK; }
        hl_req_error(r, 4, -1, str("auth request unexpected status: ", st));
        return 500;
    }
    let s = sr_create(r, hs(L.ar_uri), "", SRF_WAITED, SP_AUTH, -1);
    if s < 0 { return RC_ERROR; }
    // a fake request body: the subrequest never reads the client's
    sr_pool.items[s].fake_body = true;
    sr_pool.items[s].req.header_only = true;
    r.ar_state = 1;
    r.ar_sr = s;
    return RC_SUBWAIT;
}

// ngx_http_auth_request_set_variables: each value is evaluated in the subrequest, then set in r.
fn ar_set_vars(r: Req&) {
    let L .= hc_locs[r.loc];
    if L.ar_n == 0 { return; }
    let idx = r.conn;
    let s = r.ar_sr;
    var vals: u8[>..<] = [];
    var lens: i64[>..<] = [];
    // r is the connection's request: it holds the subrequest while it is swapped in, so it is not used meanwhile
    sr_enter(idx, s);
    for k in L.ar_n {
        let av = sr_avars[L.ar_start + k];
        let at = vals.len;
        http_eval_cv(cq(hn_conns.items[idx]), av.cv, vals);
        lens.push(vals.len - at);
    }
    sr_leave(idx, s);
    var at = 0;
    for k in L.ar_n {
        let av = sr_avars[L.ar_start + k];
        let v = vals[at..at + lens[k]];
        at += lens[k];
        if av.key == V_ARGS {
            r.args = rq_add_copy(r, v);
            r.has_args = true;
            r.valid_unparsed_uri = false;
        } else if av.key == V_LIMIT_RATE {
            let sz = ngx_parse_size(v);
            if sz == -1 { hl_req_error(r, 4, -1, str("invalid \"$limit_rate\" value \"", v, "\"")); }
            else { r.limit_rate_val = sz; r.limit_rate_set = true; }
        } else {
            hr_uvar_put(r, av.uvar, v);
        }
    }
}

// ---------------------------------------------------------------- mirror
// ngx_http_mirror_handler (precontent phase, main request only): background subrequests for every mirror URI,
// after the request body is read when mirror_request_body is on.
fn mir_handler(r: Req&) -> i64 {
    if r.sr >= 0 { return RC_DECLINED; }
    let L .= hc_locs[r.loc];
    if L.mir_n == 0 { return RC_DECLINED; }
    if L.mir_body {
        if r.mir_state != 0 { return RC_DECLINED; }
        if (r.content_length_n > 0 || r.chunked) && !r.discard_body {
            // ngx_http_read_client_request_body through the upstream engine's body reader
            let ui = up_get(r.conn);
            var u .= up_pool.items[ui];
            u.loc = r.loc;
            u.phase = UP_IDLE;
            u.module = UM_MIRROR;
            r.mir_state = 1;
            return RC_UPSTREAM;
        }
        r.mir_state = 2;
    }
    return mir_create(r);
}

fn mir_create(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    for k in L.mir_n {
        var args: u8[>..<] = [];
        args.append(rq_s(r, r.args));
        let s = sr_create(r, hs(sr_strs[L.mir_start + k]), args, SRF_BACKGROUND, SP_NONE, -1);
        if s < 0 { return 500; }
        var q .= sr_pool.items[s].req;
        q.header_only = true;
        q.method = r.method;
        q.method_name_get = r.method_name_get;
        q.method_get_forced = r.method_get_forced;
        q.has_args = r.has_args;
        if !L.mir_body {
            sr_pool.items[s].fake_body = true;
            q.content_length_n = -1;
            q.h_clen = Hv {};
            q.chunked = false;
        }
    }
    return RC_DECLINED;
}

// ngx_http_mirror_body_handler: the body is read; the mirrors go, and the phases go on.
fn mir_body_done(idx: i64, ui: i64) {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    up_pool.items[ui].phase = UP_DONE;
    r.mir_state = 2;
    let rc = mir_create(r);
    if rc != RC_DECLINED { up_client_finalize(idx, rc); return; }
    ho_reset();
    up_client_run(idx, hx_phases(r, PH_CONTENT));
}

// ---------------------------------------------------------------- addition
// ngx_http_addition_header_filter
fn ad_header(r: Req&) {
    if r.o_status != 200 || r.sr >= 0 { return; }
    let L .= hc_locs[r.loc];
    if L.add_before.len == 0 && L.add_after.len == 0 { return; }
    if !bf_type_ok(r, L.add_types_set, L.add_types_start, L.add_types_n, "text/html") { return; }
    r.add_state = 1;
    r.bf_mask |= BF_ADD;
    r.o_clen = -1;
    oh_off(r, r.o_ar); r.o_ar = -1;
    r.allow_ranges = false;
    bf_weak_etag(r);
}

// The first body buffer: the before_body subrequest goes first.
fn ad_before(r: Req&) {
    if r.add_state != 1 { return; }
    r.add_state = 2;
    let L .= hc_locs[r.loc];
    if L.add_before.len > 0 { sr_create(r, hs(L.add_before), "", 0, SP_NONE, -1); }
}

// The last body buffer passed: the after_body subrequest.
fn ad_after(r: Req&) {
    let L .= hc_locs[r.loc];
    if L.add_after.len > 0 { sr_create(r, hs(L.add_after), "", 0, SP_NONE, -1); }
    if (r.bf_mask & BF_ADD) != 0 { r.bf_mask -= BF_ADD; }
    r.add_state = 0;
}

// ---------------------------------------------------------------- slice
// $slice_range (ngx_http_slice_range_variable): the main request makes the context on first use.
fn sl_var(r: Req&, out: u8[>..<]&) -> bool {
    if r.sl_sub {
        if r.sl_range.len > 0 {
            out.append(rq_s(r, r.sl_range));
            return true;
        }
        let m .= sr_main_req(r.conn);
        out.append(rq_s(r, m.sl_range));
        return true;
    }
    if r.sr >= 0 && sr_pool.items[r.sr].background && r.sl_range.len > 0 {
        out.append(rq_s(r, r.sl_range));
        return true;
    }
    if !r.sl_on {
        if r.sr >= 0 || r.o_status != 0 { return false; }
        let size = hc_locs[r.loc].slice;
        if size == 0 { return false; }
        var start = size * (sl_get_start(r) / size);
        if start > 9223372036854775807 - size { start = 0; }
        r.sl_on = true;
        r.sl_start = start;
        r.sl_sr = -1;
        r.sl_range = rq_add(r, str("bytes=", start, "-", start + size - 1));
    }
    out.append(rq_s(r, r.sl_range));
    return true;
}

// ngx_http_slice_get_start: the first byte the client asks for (a single range "bytes=N-").
fn sl_get_start(r: Req&) -> i64 {
    if r.h_if_range.off >= 0 || r.h_range.off < 0 { return 0; }
    let v = rq_hv(r, r.h_range);
    if v.len < 7 || !hp_ieq(v[..6], "bytes=") { return 0; }
    for ch in v { if ch == ',' { return 0; } }
    var p = 6;
    while p < v.len && v[p] == ' ' { p++; }
    if p < v.len && v[p] == '-' { return 0; }
    var start: i64 = 0;
    while p < v.len && v[p] >= '0' && v[p] <= '9' {
        let d: i64 = v[p] - '0';
        if start >= 922337203685477580 && (start > 922337203685477580 || d > 7) { return 0; }
        start = start * 10 + d;
        p++;
    }
    return start;
}

// ngx_http_slice_parse_content_range: start, end (exclusive), complete length (-1 "*"); false when invalid.
fn sl_parse_cr(v: const u8[:], start: i64&, end: i64&, total: i64&) -> bool {
    if v.len < 7 || !(v[..6] == "bytes ") { return false; }
    var p = 6;
    let cut: i64 = 922337203685477580;
    while p < v.len && v[p] == ' ' { p++; }
    if p >= v.len || v[p] < '0' || v[p] > '9' { return false; }
    start = 0;
    while p < v.len && v[p] >= '0' && v[p] <= '9' {
        let d: i64 = v[p] - '0';
        if start >= cut && (start > cut || d > 7) { return false; }
        start = start * 10 + d; p++;
    }
    while p < v.len && v[p] == ' ' { p++; }
    if p >= v.len || v[p] != '-' { return false; }
    p++;
    while p < v.len && v[p] == ' ' { p++; }
    if p >= v.len || v[p] < '0' || v[p] > '9' { return false; }
    end = 0;
    while p < v.len && v[p] >= '0' && v[p] <= '9' {
        let d: i64 = v[p] - '0';
        if end >= cut && (end > cut || d > 7) { return false; }
        end = end * 10 + d; p++;
    }
    if end == 9223372036854775807 { return false; }
    end++;
    while p < v.len && v[p] == ' ' { p++; }
    if p >= v.len || v[p] != '/' { return false; }
    p++;
    while p < v.len && v[p] == ' ' { p++; }
    if p < v.len && v[p] != '*' {
        if v[p] < '0' || v[p] > '9' { return false; }
        total = 0;
        while p < v.len && v[p] >= '0' && v[p] <= '9' {
            let d: i64 = v[p] - '0';
            if total >= cut && (total > cut || d > 7) { return false; }
            total = total * 10 + d; p++;
        }
    } else {
        if p >= v.len { return false; }
        total = -1;
        p++;
    }
    while p < v.len && v[p] == ' ' { p++; }
    if p != v.len || start >= end || (total != -1 && end > total) { return false; }
    return true;
}

// ngx_http_slice_header_filter: a 206 slice response becomes a part of a 200 of the whole length. 0, or RC_ERROR.
fn sl_header(r: Req&) -> i64 {
    if r.o_status != 206 {
        if r.sr < 0 {
            r.sl_on = false;
            r.sl_active = false;
            r.bf_mask &= ~(BF_SLICE | BF_RANGE);
            return 0;
        }
        hl_req_error(r, 4, -1, str("unexpected status code ", r.o_status, " in slice response"));
        return RC_ERROR;
    }
    var etag: u8[>..<] = [];
    let has = r.o_etag >= 0 && ohs(r)[r.o_etag].on;
    if has { etag.append(oh_val(r, r.o_etag)); }
    var cr: u8[>..<] = [];
    if r.o_cr >= 0 && ohs(r)[r.o_cr].on { cr.append(oh_val(r, r.o_cr)); }
    var start: i64 = 0;
    var end: i64 = 0;
    var total: i64 = 0;
    let size = hc_locs[r.loc].slice;
    // the context: the main request's (r itself, or the main request while this subrequest runs)
    var mstart: i64 = 0;
    if r.sr < 0 {
        if r.sl_has_etag && (!has || !(etag[..] == rq_s(r, r.sl_etag))) { hl_req_error(r, 4, -1, "etag mismatch in slice response"); return RC_ERROR; }
        mstart = r.sl_start;
    } else {
        let m .= sr_main_req(r.conn);
        if m.sl_has_etag && (!has || !(etag[..] == rq_s(r, m.sl_etag))) { hl_req_error(r, 4, -1, "etag mismatch in slice response"); return RC_ERROR; }
        mstart = m.sl_start;
    }
    if !sl_parse_cr(cr, start, end, total) { hl_req_error(r, 4, -1, "invalid range in slice response"); return RC_ERROR; }
    if total == -1 { hl_req_error(r, 4, -1, "no complete length in slice response"); return RC_ERROR; }
    if start != mstart || total <= start {
        hl_req_error(r, 4, -1, str("unexpected range in slice response: ", start, "-", end));
        return RC_ERROR;
    }
    let want_end = if size >= total - start { total } else { start + size };
    if end != want_end {
        hl_req_error(r, 4, -1, str("unexpected range in slice response: ", start, "-", end, ", expected: ", mstart, "-", want_end));
        return RC_ERROR;
    }
    let et = if has { rq_add_copy(r, etag) } else { RStr {} };
    if r.sr < 0 {
        if has { r.sl_etag = et; r.sl_has_etag = true; }
        r.sl_start = want_end;
        r.sl_active = true;
        r.sl_complete = total;
        r.sl_coff = start;
        r.bf_mask |= BF_SLICE;
    } else {
        var m .= sr_main_req(r.conn);
        if has { m.sl_etag = et; m.sl_has_etag = true; }
        m.sl_start = want_end;
        m.sl_active = true;
    }
    r.o_status = 200;
    r.o_status_line = RStr {};
    r.o_clen = total;
    r.o_offset = start;
    r.rb_pos = start;
    oh_off(r, r.o_cr); r.o_cr = -1;
    oh_off(r, r.o_ar); r.o_ar = -1;
    r.allow_ranges = true;
    r.single_range = true;
    return 0;
}

// The main request after the range header filter: where the slices end; a single range cuts the streamed body.
fn sl_header_post(r: Req&) {
    let size = hc_locs[r.loc].slice;
    if r.o_status == 206 {
        if r.sl_start + size <= r.o_offset { r.sl_start = size * (r.o_offset / size); }
        r.sl_end = r.o_offset + r.o_clen;
        if ho_rng.len == 1 {
            r.rb_start = ho_rng[0].start;
            r.rb_end = ho_rng[0].end;
            r.rb_pos = r.sl_coff;
            r.bf_mask |= BF_RANGE;
        }
    } else {
        r.sl_end = r.sl_complete;
    }
}

// The range header filter of a slice subrequest (subrequest_ranges): only the body is cut, the head is the main's.
fn sl_range_sub(r: Req&) {
    if !r.allow_ranges || r.h_range.off < 0 || r.o_clen < 0 || r.o_status != 200 { return; }
    let v = rq_hv(r, r.h_range);
    if v.len < 7 || !hp_ieq(v[..6], "bytes=") { return; }
    var t: u8[>..<] = [];
    t.append(v);
    if !ho_if_range_ok(r) || ho_range_parse(r, t, 1) != 0 || ho_rng.len != 1 { return; }
    r.rb_start = ho_rng[0].start;
    r.rb_end = ho_rng[0].end;
    r.bf_mask |= BF_RANGE;
}

// ngx_http_range_singlepart_body over a streamed body: true once the range's end is reached.
fn rb_cut(r: Req&, data: const u8[:], out: u8[>..<]&) -> bool {
    let s = r.rb_pos;
    let e = s + data.len;
    r.rb_pos = e;
    if r.rb_done { return true; }
    let a = if s > r.rb_start { s } else { r.rb_start };
    let b = if e < r.rb_end { e } else { r.rb_end };
    if a < b { out.append(data[a - s..b - s]); }
    if r.rb_end <= e { r.rb_done = true; return true; }
    return false;
}

// ngx_http_slice_body_filter (main request): the end of a slice makes the next slice's subrequest.
fn sl_body(r: Req&, data: const u8[:], last: bool, out: u8[>..<]&) {
    if last { r.sl_last = true; }
    sr_bf_body2(r, data, false, out);
    if !r.sl_last { return; }
    if r.sl_sr >= 0 && !sr_pool.items[r.sl_sr].done { return; }
    if !r.sl_active {
        hl_req_error(r, 4, -1, "missing slice response");
        r.bf_error = true;
        return;
    }
    if r.sl_start >= r.sl_end {
        if (r.bf_mask & BF_SLICE) != 0 { r.bf_mask -= BF_SLICE; }
        r.sl_on = false;
        sr_bf_body2(r, hn_mem.items[0..0], true, out);
        return;
    }
    let size = hc_locs[r.loc].slice;
    var uri: u8[>..<] = [];
    uri.append(rq_s(r, r.uri));
    var args: u8[>..<] = [];
    args.append(rq_s(r, r.args));
    r.sl_range = rq_add(r, str("bytes=", r.sl_start, "-", r.sl_start + size - 1));
    r.sl_active = false;
    let s = sr_create(r, uri, args, SRF_CLONE, SP_NONE, -1);
    if s < 0 { r.bf_error = true; return; }
    sr_pool.items[s].req.sl_sub = true;
    sr_pool.items[s].req.sl_range = r.sl_range;
    r.sl_sr = s;
}
