// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration side of ngx_http_referer_module (valid_referers), ngx_http_empty_gif_module (empty_gif) and
// ngx_http_autoindex_module (autoindex*). Request side: http/hmapvar.goose ($invalid_referer),
// http/hautoindex.goose.
import std;
import conf.parse;
import conf.values;
import conf.hkeys;
import conf.http_conf;
import conf.http_compile;
import conf.http_mods;

// ---------------------------------------------------------------- referer
struct RfRaw { key: HStr, uri: i64 }
struct RfConf {
    keys: HkSet = HkSet {}, none: bool = false, blocked: bool = false, server_names: bool = false,
    raw_start: i64 = 0, raw_n: i64 = 0,
    re_start: i64 = 0, re_n: i64 = 0, sre_start: i64 = 0, sre_n: i64 = 0,
    parent: i64 = -1, srv: i64 = 0, node: i64 = 0,
}
var rf_confs: RfConf[>..<] = [];
var rf_raw: RfRaw[>..<] = [];
var rf_uris: HStr[>..<] = [];        // the URI part a referer must start with; an empty one is "any"
var rf_res: u64[>..<] = [];          // regexes (caseless) matched against the referer after its scheme
var rf_blk: i64 = -1;
var rf_var_declared: bool = false;

fn rf_reset() {
    rf_confs.clear(); rf_raw.clear(); rf_uris.clear(); rf_res.clear();
    rf_blk = -1;
    rf_var_declared = false;
}

fn rf_key_error(n: i64, rc: i64, key: const u8[:]) -> bool {
    if rc == 1 { return hc_fail(n, str("invalid hostname or wildcard \"", key, "\"")); }
    var low: u8[>..] = [];
    for c in key { low.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
    return hc_fail(n, str("conflicting parameter \"", low, "\""));
}

// valid_referers none | blocked | server_names | string ...
fn rf_valid_referers(n: i64, li: i64, si: i64) -> bool {
    var L .= hc_locs[li];
    if rf_blk != nodes[n].parent {
        rf_blk = nodes[n].parent;
        var c = RfConf {};
        c.parent = L.rf_conf;
        c.srv = si;
        c.node = n;
        c.raw_start = rf_raw.len;
        c.re_start = rf_res.len;
        rf_confs.push(c);
        L.rf_conf = rf_confs.len - 1;
    }
    var C .= rf_confs[L.rf_conf];
    for i in 1..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        if v.len == 0 { return hc_fail(n, str("invalid referer \"", v, "\"")); }
        if v == "none" { C.none = true; continue; }
        if v == "blocked" { C.blocked = true; continue; }
        if v == "server_names" { C.server_names = true; continue; }
        if v[0] == '~' {
            if v.len == 1 { return hc_fail(n, str("empty regex in \"", v, "\"")); }
            var e: u8[>..] = [];
            var off: i64 = 0;
            var nc: i32 = 0;
            let pat = v[1..];
            let h = hre_compile(pat, 1, e, off, nc);
            if h == 0 {
                if off >= pat.len { return hc_fail(n, str("pcre2_compile() failed: ", e, " in \"", pat, "\"")); }
                return hc_fail(n, str("pcre2_compile() failed: ", e, " in \"", pat, "\" at \"", pat[off..], "\""));
            }
            rf_res.push(h);
            C.re_n++;
            continue;
        }
        let slash = position(v, '/');
        let host = if slash >= 0 { v[..slash] } else { v };
        rf_uris.push(if slash >= 0 { hs_add(v[slash..]) } else { HStr {} });
        let ui = rf_uris.len - 1;
        let rc = hk_add(C.keys, host, ui, true);
        if rc != 0 { return rf_key_error(n, rc, host); }
        rf_raw.push(RfRaw { key: hs_add(host), uri: ui });
        C.raw_n++;
    }
    return true;
}

// ngx_http_referer_merge_conf for every block that has its own valid_referers (parents first).
fn rf_finish() -> bool {
    for ci in rf_confs.len {
        var C = rf_confs[ci];
        if C.server_names {
            // the keys again, then the server's names (a set must be filled in one go)
            C.keys = HkSet {};
            for k in C.raw_n {
                let rw = rf_raw[C.raw_start + k];
                var key: u8[>..] = [];
                key.append(hs(rw.key));
                hk_add(C.keys, key, rw.uri, true);
            }
            rf_uris.push(HStr {});
            let any = rf_uris.len - 1;
            C.sre_start = rf_res.len;
            for &nm in hc_names {
                if nm.srv != C.srv { continue; }
                if nm.kind == 3 { rf_res.push(nm.regex); C.sre_n++; continue; }
                var key: u8[>..] = [];
                if nm.kind == 1 { key.push('*'); }
                key.append(hs(nm.name));
                if nm.kind == 2 { key.push('*'); }
                let rc = hk_add(C.keys, key, any, true);
                if rc != 0 {
                    rf_key_error(C.node, rc, key);
                    // found while the http block is merged: reported at its end
                    let cut = find(hc_err[..], " in ");
                    var msg: u8[>..] = [];
                    msg.append(hc_err[..if cut >= 0 { cut } else { hc_err.len }]);
                    return hc_fail_end(hc_http_node, msg);
                }
            }
        }
        if (C.none || C.blocked) && C.keys.n == 0 {
            hc_err.clear();
            format(hc_err, "the \"none\" or \"blocked\" referers are specified in the \"valid_referers\" directive without any valid referer");
            return false;
        }
        hk_build(C.keys);
        if C.parent >= 0 {
            let P = rf_confs[C.parent];
            if C.re_n == 0 { C.re_start = P.re_start; C.re_n = P.re_n; }
            if C.sre_n == 0 { C.sre_start = P.sre_start; C.sre_n = P.sre_n; }
        }
        rf_confs[ci] = C;
    }
    return true;
}

// ---------------------------------------------------------------- autoindex, empty_gif
let AI_HTML = 0;
let AI_XML = 1;
let AI_JSON = 2;
let AI_JSONP = 3;

fn misc_apply(n: i64, li: i64, si: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    if name == "valid_referers" { return rf_valid_referers(n, li, si); }
    if name == "referer_hash_max_size" || name == "referer_hash_bucket_size" { return true; }
    if name == "empty_gif" { L.handler = HH_EMPTY_GIF; return true; }
    if name == "autoindex" { L.ai_on = hc_on(n); return true; }
    if name == "autoindex_localtime" { L.ai_localtime = hc_on(n); return true; }
    if name == "autoindex_exact_size" { L.ai_exact = hc_on(n); return true; }
    if name == "autoindex_format" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        let v = node_arg(n, 1);
        if lower_eq(v, "html") { L.ai_format = AI_HTML; }
        else if lower_eq(v, "xml") { L.ai_format = AI_XML; }
        else if lower_eq(v, "json") { L.ai_format = AI_JSON; }
        else if lower_eq(v, "jsonp") { L.ai_format = AI_JSONP; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    return hc_unsupported(n);
}

// ---------------------------------------------------------------- browser
struct BrMask { browser: u8[..12], skip: i64, add: i64, name: u8[..12] }
let BR_MASKS = [
    BrMask { browser: "opera", skip: 0, add: 6, name: "Opera" },
    BrMask { browser: "msie", skip: 25, add: 5, name: "MSIE " },
    BrMask { browser: "gecko", skip: 13, add: 3, name: "rv:" },
    BrMask { browser: "safari", skip: 13, add: 7, name: "Safari/" },
    BrMask { browser: "konqueror", skip: 25, add: 10, name: "Konqueror/" },
];
struct BrModern { slot: i64, version: u64 }
struct BrConf {
    mb_start: i64 = 0, mb_n: i64 = 0, mb_own: bool = false, unlisted: bool = false,
    ab_start: i64 = 0, ab_n: i64 = 0, ab_own: bool = false, netscape4: bool = false,
    mval: HStr = HStr {}, mval_set: bool = false, aval: HStr = HStr {}, aval_set: bool = false,
    parent: i64 = -1,
}
var br_confs: BrConf[>..<] = [];
var br_modern: BrModern[>..<] = [];
var br_ancient: HStr[>..<] = [];
var br_blk: i64 = -1;

fn br_reset() {
    br_confs.clear(); br_modern.clear(); br_ancient.clear();
    br_blk = -1;
}

fn br_apply(n: i64, li: i64) -> bool {
    var L .= hc_locs[li];
    if br_blk != nodes[n].parent {
        br_blk = nodes[n].parent;
        var c = BrConf {};
        c.parent = L.br_conf;
        c.mb_start = br_modern.len;
        c.ab_start = br_ancient.len;
        br_confs.push(c);
        L.br_conf = br_confs.len - 1;
    }
    var C .= br_confs[L.br_conf];
    let name = node_name(n);
    if name == "modern_browser_value" { C.mval = hs_add(node_arg(n, 1)); C.mval_set = true; return true; }
    if name == "ancient_browser_value" { C.aval = hs_add(node_arg(n, 1)); C.aval_set = true; return true; }
    if name == "ancient_browser" {
        for i in 1..node_nargs(n) + 1 {
            let v = node_arg(n, i);
            if v == "netscape4" { C.netscape4 = true; continue; }
            br_ancient.push(hs_add(v));
            C.ab_n++;
            C.ab_own = true;
        }
        return true;
    }
    // modern_browser browser version | unlisted
    if node_nargs(n) == 1 {
        if node_arg(n, 1) == "unlisted" { C.unlisted = true; return true; }
        hc_err.clear();     // NGINX fails here without a message
        return false;
    }
    C.mb_own = true;
    let b = node_arg(n, 1);
    var slot = -1;
    for &m, k in BR_MASKS { if lower_eq(b, m.browser[..]) { slot = k; } }
    if slot < 0 { return hc_fail(n, str("unknown browser name \"", b, "\"")); }
    var version: u64 = 0;
    var ver: u64 = 0;
    var scale: u64 = 1000000;
    for c in node_arg(n, 2) {
        if c >= '0' && c <= '9' { ver = ver * 10 + (c - '0'); continue; }
        if c == '.' { version += ver * scale; ver = 0; scale /= 100; continue; }
        return hc_fail(n, str("invalid browser version \"", node_arg(n, 2), "\""));
    }
    version += ver * scale;
    br_modern.push(BrModern { slot: slot, version: version });
    C.mb_n++;
    return true;
}

// ngx_http_browser_merge_conf, parents first.
fn br_finish() {
    for ci in br_confs.len {
        var C = br_confs[ci];
        var P = BrConf {};
        if C.parent >= 0 { P = br_confs[C.parent]; }
        if !C.mb_own && !C.unlisted {
            C.mb_start = P.mb_start; C.mb_n = P.mb_n; C.mb_own = P.mb_own; C.unlisted = P.unlisted;
        } else if C.mb_own {
            // the list sorted by browser slot, with Opera (which may carry "MSIE") always present
            let start = br_modern.len;
            var opera = false;
            for k in C.mb_n { if br_modern[C.mb_start + k].slot == 0 { opera = true; } }
            for slot in BR_MASKS.len {
                for k in C.mb_n {
                    let m = br_modern[C.mb_start + k];
                    if m.slot == slot { br_modern.push(m); }
                }
                if slot == 0 && !opera { br_modern.push(BrModern { slot: 0, version: 4001000000 }); }
            }
            C.mb_start = start;
            C.mb_n = br_modern.len - start;
        }
        if !C.ab_own && !C.netscape4 {
            C.ab_start = P.ab_start; C.ab_n = P.ab_n; C.ab_own = P.ab_own; C.netscape4 = P.netscape4;
        }
        if !C.mval_set && P.mval_set { C.mval = P.mval; C.mval_set = true; }
        if !C.aval_set && P.aval_set { C.aval = P.aval; C.aval_set = true; }
        br_confs[ci] = C;
    }
}
