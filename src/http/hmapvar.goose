// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Variables computed by modules: map, geo, split_clients, $invalid_referer (and the browser variables).
// hm_uvar_get is the entry (http/hrewrite.goose hr_uvar_get). A map's source or value may use other module
// variables, so evaluation is recursive; values under construction live on one shared stack (hm_stk) owned
// outside the cycle, and the functions of the cycle keep no growable locals (Goose §7.8).
import std;
import core.sys;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hproc;
import http.hrewrite;
import conf.inet;
import conf.hkeys;
import conf.http_conf;
import core.ext_api;
import ext.ext_meta;
import ext.ext_rt;
import conf.http_map;
import conf.http_misc;
import http.hlimit;
import http.hextra;
import http.hmods;
import http.hfilter;

var hm_stk: u8[>..<] = [];

// The value of module variable idx appended to out; false when not found.
fn hm_uvar_get(r: Req&, idx: i64, out: u8[>..<]&) -> bool {
    let base = hm_stk.len;
    let found = hm_var_stk(r, idx);
    out.append(hm_stk[base..]);
    hm_stk.resize(base);
    return found;
}

// Appends the value of user variable idx to hm_stk. Cacheable module variables are computed once per request
// (the indexed-variable cache of NGINX); "volatile" ones on every use.
recursive fn hm_var_stk(r: Req&, idx: i64) -> bool {
    let u = hc_uvars[idx];
    if u.mod == 0 { return hr_uvar_plain(r, idx, hm_stk); }
    if !u.nocache {
        let rec = hr_uvar_rec(r, idx, hm_stk);
        if rec >= 0 { return rec == 1; }
    }
    let base = hm_stk.len;
    var found = true;
    if u.mod == UM_MAP { mp_var(r, u.midx); }
    else if u.mod == UM_GEO { geo_var(r, u.midx); }
    else if u.mod == UM_SPLIT { sc_var(r, u.midx); }
    else if u.mod == UM_INVALID_REFERER { if rf_invalid(r) { hm_stk.push('1'); } }
    else if u.mod == UM_LIMIT_CONN_STATUS { return lz_status_var(r, false, hm_stk); }
    else if u.mod == UM_LIMIT_REQ_STATUS { return lz_status_var(r, true, hm_stk); }
    else if u.mod == UM_SECURE_LINK { found = sl_stk(r); }
    else if u.mod == UM_UID_GOT { found = uid_var(r, true, hm_stk); }
    else if u.mod == UM_UID_SET { found = uid_var(r, false, hm_stk); }
    else if u.mod >= UM_CONN_ACTIVE && u.mod <= UM_CONN_WAITING { format(hm_stk, st_value(24 + 8 * (u.mod - UM_CONN_ACTIVE))); }
    else if u.mod == UM_REALIP_ADDR { hv_addr_text(hm_stk, hv_conn_addr(rc_of(r))); }
    else if u.mod == UM_REALIP_PORT { cn_ensure_peer(rc_of(r)); if rc_of(r).pfam != 1 { format(hm_stk, rc_of(r).peer_port); } }
    else if u.mod == UM_SECURE_LINK_EXPIRES {
        if !r.sl_exp_set { return false; }
        hm_stk.append(rq_s(r, r.sl_exp));
    }
    else if u.mod == UM_GZIP_RATIO { found = gz_ratio(r, hm_stk); }
    else if u.mod == UM_MSIE { if r.msie { hm_stk.push('1'); } }
    else if u.mod == UM_MODERN_BROWSER { br_var(r, true); }
    else if u.mod == UM_ANCIENT_BROWSER { br_var(r, false); }
    else if u.mod == UM_AUTH_REQUEST { found = false; }
    else if u.mod == UM_SSI_DATE_LOCAL || u.mod == UM_SSI_DATE_GMT { ssi_date_var(r, u.mod == UM_SSI_DATE_GMT, hm_stk); }
    else if u.mod == UM_SLICE_RANGE { found = sl_var(r, hm_stk); }
    else if EXT_ACTIVE && u.mod >= UM_EXT_BASE { found = ext_var_eval(r, u.mod, u.midx, hm_stk); }
    if !u.nocache {
        if found { hr_uvar_put(r, idx, hm_stk[base..]); } else { hr_uvar_put_nf(r, idx); }
    }
    return found;
}

// $secure_link: both expressions are evaluated on the stack, then checked (http/hextra.goose).
fn sl_stk(r: Req&) -> bool {
    let base = hm_stk.len;
    hm_eval_stk(r, hc_locs[r.loc].sl_var);
    let mid = hm_stk.len;
    hm_eval_stk(r, hc_locs[r.loc].sl_md5);
    return sl_finish(r, base, mid);
}

fn sl_finish(r: Req&, base: i64, mid: i64) -> bool {
    var link: u8[>..<] = [];
    var text: u8[>..<] = [];
    link.append(hm_stk[base..mid]);
    text.append(hm_stk[mid..]);
    hm_stk.resize(base);
    return sl_var(r, link, text, hm_stk);
}

fn hm_op_stk(r: Req&, o: COp) -> bool {
    if o.kind == V_CAPTURE { return hv_capture(r, o.a, hm_stk); }
    if o.kind == V_USER { return hm_var_stk(r, o.a); }
    return http_var_plain(r, o.kind, hc_text[o.a..o.a + o.b], hm_stk);
}

fn hm_eval_stk(r: Req&, cv: CVal) {
    for i in cv.n {
        let o = hc_ops[cv.start + i];
        if o.kind == 0 { hm_stk.append(hc_text[o.a..o.a + o.b]); continue; }
        hm_op_stk(r, o);
    }
}

// ---------------------------------------------------------------- map
// ngx_http_map_find for the key hm_stk[base..]: the value index, or the default (-1: the empty value).
fn mp_lookup(r: Req&, mi: i64, base: i64) -> i64 {
    let M .= mp_maps[mi];
    var end = hm_stk.len;
    if M.hostnames && end > base && hm_stk[end - 1] == '.' { end--; }
    var low: u8[>..<] = [];
    for c in hm_stk[base..end] { low.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
    let v = hk_find(M.keys, low);
    if v >= 0 { return v; }
    if end > base && M.re_n > 0 {
        var subj: u8[>..<] = [];
        subj.append(hm_stk[base..end]);
        for k in M.re_n {
            let e = mp_res[M.re_start + k];
            var ov: i32[20] = [0; 20];
            let rc = re_match(e.re, subj, ov);
            if rc >= 0 {
                // ngx_http_regex_exec: the captures refer to the key
                let s = rq_add(r, subj);
                hx_set_caps(r, e.re, rc, ov, s);
                return e.val;
            }
        }
    }
    return M.def;
}

// ngx_http_map_variable
fn mp_var(r: Req&, mi: i64) {
    let base = hm_stk.len;
    hm_eval_stk(r, mp_maps[mi].src);
    let vi = mp_lookup(r, mi, base);
    hm_stk.resize(base);
    if vi < 0 { return; }
    hm_eval_stk(r, mp_vals[vi]);
}

// ---------------------------------------------------------------- geo

// ngx_parse_addr
fn geo_parse_addr(t: const u8[:], a: GAddr&) -> bool {
    let v = in_addr(t);
    if v != IN_NONE { a.fam = 4; a.v4 = v; return true; }
    if in6_addr(t, a.v6) { a.fam = 6; return true; }
    return false;
}

// ngx_parse_addr_port (the port is not kept)
fn geo_parse_addr_port(t0: const u8[:], a: GAddr&) -> bool {
    if geo_parse_addr(t0, a) { return true; }
    var t = t0;
    var p = -1;
    if t.len > 0 && t[0] == '[' {
        p = position(t, ']');
        if p == t.len - 1 { return geo_parse_addr(t[1..t.len - 1], a); }
        if p < 0 || t[p + 1] != ':' { return false; }
        let port = ngx_atoi_(t[p + 2..]);
        if port < 1 || port > 65535 { return false; }
        if !geo_parse_addr(t[1..p], a) { return false; }
        a.port = port;
        return true;
    }
    p = position(t, ':');
    if p < 0 { return false; }
    let port = ngx_atoi_(t[p + 1..]);
    if port < 1 || port > 65535 { return false; }
    if !geo_parse_addr(t[..p], a) { return false; }
    a.port = port;
    return true;
}

fn ngx_atoi_(s: const u8[:]) -> i64 {
    if s.len == 0 || s.len > 9 { return -1; }
    var v: i64 = 0;
    for c in s {
        if c < '0' || c > '9' { return -1; }
        v = v * 10 + (c - '0');
    }
    return v;
}

fn geo_v4mapped(a: GAddr&) -> bool {
    for k in 10 { if a.v6[k] != 0 { return false; } }
    return a.v6[10] == 0xff && a.v6[11] == 0xff;
}
fn geo_mapped4(a: GAddr&) -> u32 {
    return ((a.v6[12] as u32) << 24) | ((a.v6[13] as u32) << 16) | ((a.v6[14] as u32) << 8) | a.v6[15];
}

// ngx_cidr_match against the geo block's proxies
fn geo_is_proxy(ps: i64, pn: i64, a: GAddr&) -> bool {
    var fam = a.fam;
    var v4 = a.v4;
    if fam == 6 && geo_v4mapped(a) { fam = 4; v4 = geo_mapped4(a); }
    for k in pn {
        let c .= geo_px[ps + k];
        if c.fam != fam { continue; }
        if fam == 4 {
            if (v4 & c.mask) == c.addr { return true; }
        } else if fam == 6 {
            var eq = true;
            for n in 16 { if (a.v6[n] & c.m6[n]) != c.a6[n] { eq = false; break; } }
            if eq { return true; }
        } else {
            return true;
        }
    }
    return false;
}

// ngx_http_get_forwarded_addr_internal: 0 NGX_OK, 1 NGX_DECLINED, 2 NGX_DONE.
fn geo_forwarded(ps: i64, pn: i64, rec: bool, a: GAddr&, x: const u8[:]) -> i64 {
    var n = x.len;
    var found = false;
    loop {
        if !geo_is_proxy(ps, pn, a) { return if found { 2 } else { 1 }; }
        if n <= 0 { return if found { 2 } else { 1 }; }
        var p = n - 1;
        while p > 0 {
            if x[p] != ' ' && x[p] != ',' { break; }
            p--;
            n--;
        }
        while p > 0 {
            if x[p] == ' ' || x[p] == ',' { p++; break; }
            p--;
        }
        var pa = GAddr {};
        if !geo_parse_addr_port(x[p..n], pa) { return if found { 2 } else { 1 }; }
        a = pa;
        found = true;
        n = p - 1;
        if !(rec && p > 0) { break; }
    }
    return 0;
}

var geo_xff: u8[>..<] = [];       // X-Forwarded-For lines of the request, NUL-separated

// ngx_http_get_forwarded_addr over the request's X-Forwarded-For lines (last line first): 0 NGX_OK,
// 1 NGX_DECLINED (a unchanged; also when there is no such header), 2 NGX_DONE.
fn xf_headers(r: Req&, ps: i64, pn: i64, rec: bool, a: GAddr&) -> i64 {
    geo_xff.clear();
    var lines = 0;
    hv_headers(r) { hn, hval =>
        if hn.len == 15 && hp_ieq(hn, "x-forwarded-for") { geo_xff.append(hval); geo_xff.push(0); lines++; }
    };
    var end = geo_xff.len;
    var found = false;
    var rc: i64 = 1;
    while lines > 0 {
        var s = end - 1;
        while s > 0 && geo_xff[s - 1] != 0 { s--; }
        rc = geo_forwarded(ps, pn, rec, a, geo_xff[s..end - 1]);
        if !rec { break; }
        if rc == 1 && found { rc = 2; break; }
        if rc != 0 { break; }
        found = true;
        end = s;
        lines--;
    }
    return rc;
}

// The value for address a (ok false: the address is unknown) appended to hm_stk: the X-Forwarded-For walk of
// ngx_http_geo_addr, then ngx_http_geo_cidr_variable / ngx_http_geo_range_variable.
fn geo_result(r: Req&, gi: i64, a0: GAddr, ok: bool) {
    var a = a0;
    if ok && geo_list[gi].px_n > 0 { xf_headers(r, geo_list[gi].px_start, geo_list[gi].px_n, geo_list[gi].px_rec, a); }
    geo_lookup(gi, a, ok);
}

// ngx_http_geo_cidr_variable / ngx_http_geo_range_variable for address a (shared with the stream module).
fn geo_lookup(gi: i64, a: GAddr, ok: bool) {
    let G .= geo_list[gi];
    var v4: u32 = 0xffffffff;
    var is6 = false;
    if ok {
        if a.fam == 4 { v4 = a.v4; }
        else if a.fam == 6 { if geo_v4mapped(a) { v4 = geo_mapped4(a); } else { is6 = true; } }
    }
    if G.ranges {
        var val = G.def;
        var lo = 0;
        var hi = G.rg_n;
        while lo < hi {
            let mid = (lo + hi) / 2;
            if geo_ranges[G.rg_start + mid].start <= v4 { lo = mid + 1; } else { hi = mid; }
        }
        if lo > 0 && geo_ranges[G.rg_start + lo - 1].end >= v4 { val = geo_ranges[G.rg_start + lo - 1].val; }
        if val >= 0 { hm_stk.append(hs(geo_vals[val])); }
        return;
    }
    let val = if is6 { geo_find(G.root6, a.v6, 128) } else { geo_find(G.root4, geo_key4(v4), 32) };
    if val >= 0 { hm_stk.append(hs(geo_vals[val])); }
}

fn geo_var(r: Req&, gi: i64) {
    var a = GAddr {};
    var ok = true;
    if geo_list[gi].has_src {
        let base = hm_stk.len;
        ok = hm_op_stk(r, hc_ops[geo_list[gi].src.start]);
        if ok { ok = geo_parse_addr(hm_stk[base..], a); }
        hm_stk.resize(base);
    } else {
        a = hv_client(r);
    }
    geo_result(r, gi, a, ok);
}

// ---------------------------------------------------------------- split_clients
// ngx_murmur_hash2
fn sc_murmur2(d: const u8[:]) -> u32 {
    var h: u32 = (d.len & 0xffffffff) as u32;
    var i = 0;
    while d.len - i >= 4 {
        var k: u32 = (d[i] as u32) | ((d[i + 1] as u32) << 8) | ((d[i + 2] as u32) << 16) | ((d[i + 3] as u32) << 24);
        k *= 0x5bd1e995;
        k ^= k >> 24;
        k *= 0x5bd1e995;
        h *= 0x5bd1e995;
        h ^= k;
        i += 4;
    }
    let left = d.len - i;
    if left == 3 { h ^= (d[i + 2] as u32) << 16; }
    if left >= 2 { h ^= (d[i + 1] as u32) << 8; }
    if left >= 1 { h ^= d[i] as u32; h *= 0x5bd1e995; }
    h ^= h >> 13;
    h *= 0x5bd1e995;
    h ^= h >> 15;
    return h;
}

// The part for the key hm_stk[base..]: its index in sc_parts, -1 none.
fn sc_pick(si: i64, base: i64) -> i64 {
    let S .= sc_list[si];
    let hash = sc_murmur2(hm_stk[base..]);
    for k in S.n {
        let p .= sc_parts[S.start + k];
        if hash < p.percent || p.percent == 0 { return S.start + k; }
    }
    return -1;
}

fn sc_var(r: Req&, si: i64) {
    let base = hm_stk.len;
    hm_eval_stk(r, sc_list[si].src);
    let vi = sc_pick(si, base);
    hm_stk.resize(base);
    if vi >= 0 { hm_stk.append(hs(sc_parts[vi].val)); }
}

// ---------------------------------------------------------------- referer
// ngx_http_referer_variable: true when $invalid_referer is "1".
fn rf_invalid(r: Req&) -> bool {
    let ci = hc_locs[r.loc].rf_conf;
    if ci < 0 { return false; }
    let C .= rf_confs[ci];
    if C.keys.n == 0 && C.re_n == 0 && C.sre_n == 0 { return false; }
    if r.h_referer.off < 0 { return !C.none; }
    let whole = rq_hv(r, r.h_referer);
    var ref = whole;
    var scheme = false;
    if whole.len >= 11 {
        if hp_ieq(whole[..7], "http://") { ref = whole[7..]; scheme = true; }
        else if hp_ieq(whole[..8], "https://") { ref = whole[8..]; scheme = true; }
    }
    if !scheme { return !C.blocked; }
    var host: u8[>..<] = [];
    var p = 0;
    while p < ref.len {
        let ch = ref[p];
        if ch == '/' || ch == ':' { break; }
        if host.len == 256 { return true; }
        host.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch });
        p++;
    }
    let ui = hk_find(C.keys, host);
    if ui >= 0 {
        while p < ref.len && ref[p] != '/' { p++; }
        let uri = hs(rf_uris[ui]);
        if uri.len == 0 { return false; }
        let rest = ref[p..];
        return rest.len < uri.len || !(rest[..uri.len] == uri);
    }
    var ov: i32[20] = [0; 20];
    for k in C.sre_n { if re_match(rf_res[C.sre_start + k], host, ov) >= 0 { return false; } }
    for k in C.re_n { if re_match(rf_res[C.re_start + k], ref, ov) >= 0 { return false; } }
    return true;
}

// ---------------------------------------------------------------- browser
fn br_find(s: const u8[:], lit: const u8[:]) -> i64 {
    if lit.len == 0 { return 0; }
    if s.len < lit.len { return -1; }
    for i in s.len - lit.len + 1 { if s[i..i + lit.len] == lit { return i; } }
    return -1;
}

// ngx_http_browser: true for a modern browser, false for an ancient one.
fn br_modern_p(r: Req&, C: BrConf) -> bool {
    if r.h_ua.off < 0 { return C.unlisted; }
    var ua: u8[>..<] = [];
    ua.append(rq_hv(r, r.h_ua));
    if C.mb_own {
        for k in C.mb_n {
            let m = br_modern[C.mb_start + k];
            let mask .= BR_MASKS[m.slot];
            if mask.skip >= ua.len { continue; }
            let at = br_find(ua[mask.skip..], mask.name[..]);
            if at < 0 { continue; }
            var p = mask.skip + at + mask.add;
            if p >= ua.len { continue; }
            var version: u64 = 0;
            var ver: u64 = 0;
            var scale: u64 = 1000000;
            while p < ua.len {
                let c = ua[p];
                p++;
                if c >= '0' && c <= '9' { ver = ver * 10 + (c - '0'); continue; }
                if c == '.' {
                    version += ver * scale;
                    if version > m.version { return true; }
                    ver = 0;
                    scale /= 100;
                    continue;
                }
                break;
            }
            version += ver * scale;
            return version >= m.version;
        }
        if !C.unlisted { return false; }
    }
    if C.netscape4 && ua.len > 13 && ua[..8] == "Mozilla/" && ua[8] > '0' && ua[8] < '5' { return false; }
    for k in C.ab_n {
        let a = hs(br_ancient[C.ab_start + k]);
        if ua.len >= a.len && br_find(ua, a) >= 0 { return false; }
    }
    return C.unlisted;
}

// $modern_browser / $ancient_browser appended to hm_stk.
fn br_var(r: Req&, modern: bool) {
    let ci = hc_locs[r.loc].br_conf;
    var C = BrConf {};
    if ci >= 0 { C = br_confs[ci]; }
    if br_modern_p(r, C) != modern { return; }
    if modern {
        if C.mval_set { hm_stk.append(hs(C.mval)); } else { hm_stk.push('1'); }
    } else {
        if C.aval_set { hm_stk.append(hs(C.aval)); } else { hm_stk.push('1'); }
    }
}
