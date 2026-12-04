// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// limit_rate / limit_rate_after / X-Accel-Limit-Rate: the pacing of ngx_http_write_filter. A request's rate is
// fixed on its first write (r->limit_rate_set) from the location's complex value unless "set $limit_rate" or an
// upstream header chose it before. Unlimited requests pay one flag test.
import std;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import conf.http_conf;
import conf.values;

let HN_UNLIMITED: i64 = 0x7fffffffffffffff;
var hn_rate_tmp: u8[>..<] = [];

// ngx_http_complex_value_size
fn hn_cv_size(r: Req&, cv: CVal) -> i64 {
    if cv.n == 0 { return 0; }
    hn_rate_tmp.clear();
    http_eval_cv(r, cv, hn_rate_tmp);
    if hn_rate_tmp.len == 0 { return 0; }
    let s = ngx_parse_size(hn_rate_tmp);
    if s == -1 {
        hl_req_error(r, 4, -1, str("invalid size \"", hn_rate_tmp, "\""));
        return 0;
    }
    return s;
}

// Bytes this write may send now: HN_UNLIMITED, or the remaining budget (<= 0: wait first).
fn hn_rate_limit(c: Conn&, r: Req&) -> i64 {
    if !c.has_req { return HN_UNLIMITED; }
    let L .= hc_locs[r.loc];
    if !r.limit_rate_set {
        r.limit_rate_val = hn_cv_size(r, L.lr);
        r.limit_rate_set = true;
    }
    if r.limit_rate_val <= 0 { return HN_UNLIMITED; }
    if !r.lra_set {
        r.lra_val = hn_cv_size(r, L.lra);
        r.lra_set = true;
    }
    let dt = ht_sec - r.start_sec_ms / 1000 + 1;
    if dt > 0 && dt > HN_UNLIMITED / r.limit_rate_val { return HN_UNLIMITED; }
    let allowed = if dt <= 0 { 0 } else { r.limit_rate_val * dt };
    let over = c.sent - r.lra_val;
    if over < 0 && allowed > HN_UNLIMITED + over { return HN_UNLIMITED; }
    return allowed - over;
}

fn hn_rate_wait(c: Conn&, idx: i64, limit: i64) {
    let r .= cq(c);
    let neg = if limit < 0 { -limit } else { 0 };
    var d: i64 = 1;
    if neg == 0 {
        d = 1000 / r.limit_rate_val;
        if d < 1 { d = 1; }
    } else if neg > HN_UNLIMITED / 1000 {
        d = 60000;
    } else {
        d = neg * 1000 / r.limit_rate_val + 1;
    }
    if d > 60000 { d = 60000; }
    c.delayed = true;
    hn_timer(c, idx, d);
}

// After a paced write that left bytes: the delay its bytes cost.
fn hn_rate_after(c: Conn&, idx: i64, sent0: i64) {
    let r .= cq(c);
    if r.limit_rate_val <= 0 { return; }
    var s = sent0 - r.lra_val;
    if s < 0 { s = 0; }
    var ns = c.sent - r.lra_val;
    if ns < 0 { ns = 0; }
    let delta = ns - s;
    var d = if delta <= 0 { 1 } else if delta > HN_UNLIMITED / 1000 { 60000 } else { delta * 1000 / r.limit_rate_val };
    if d <= 0 { d = 1; }
    if d > 60000 { d = 60000; }
    c.delayed = true;
    hn_timer(c, idx, d);
}
