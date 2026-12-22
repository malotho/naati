// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_rewrite_module, configuration side: rewrite, return, break, if, set, rewrite_log,
// uninitialized_variable_warn compile to RwOp codes (one list per server/location, as NGINX's lcf->codes; design
// §4.5 "one bytecode": every value inside is a CVal over hc_ops). The executor is http/hrewrite.goose.
//
// Layout follows ngx_http_rewrite_module.c: an "if" emits its condition, an HR_IF op, then the body's rewrite
// directives inline in the enclosing list; HR_IF.c is the index after the body. The body's other directives
// (root, add_header ...) configure a nameless location (HLoc.is_if) that inherits from the enclosing location like
// a nested one; it is created once the enclosing block's directives are applied (http_compile hc_block) and its
// directives are applied when the queue reaches it (level 3).
import std;
import core.sys;
import http.hsys;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import ext.ext_conf;

extern fn hr_re_names(h: u64, out: u8[>..]&) -> i32;

let HR_END = 0;        // end of the list (also NGINX's null code after "rewrite ... last")
let HR_RETURN = 1;     // a: status; cv: text
let HR_BREAK = 2;
let HR_REWRITE = 3;    // re, name, a: HRF_*, b: status, c: index after the op when the regex does not match;
                       // cv: replacement (up to the first literal "?"), cv2: the arguments part (HRF_MARK)
let HR_TEST = 4;       // regex test: pops the subject, pushes "1" or ""; a: HRF_NEG
let HR_VALUE = 5;      // pushes cv
let HR_EQUAL = 6;      // pops two, pushes "1" or ""
let HR_NOT_EQUAL = 7;
let HR_FILE = 8;       // replaces the top (a path) with "1" or ""; a: 'f' 'd' 'e' 'x'; b: 1 for the "!" forms
let HR_IF = 9;         // pops; when false jumps to c; a: the if location to switch to (-1 at server level)
let HR_SET = 10;       // pops into user variable a (hc_uvars)
let HR_SET_ARGS = 11;  // pops into r.args ("set $args", ngx_http_variable_set_args)
let HR_SET_LIMIT_RATE = 12;   // pops into r.limit_rate ("set $limit_rate", ngx_http_variable_request_set_size)

let HRF_REDIRECT = 1;
let HRF_BREAK = 2;
let HRF_LAST = 4;      // stop after a successful rewrite
let HRF_ADD_ARGS = 8;  // the replacement does not end in "?": the request's arguments are appended
let HRF_ARGS = 16;     // a literal "?" occurs in the replacement (sc.args)
let HRF_MARK = 32;     // internal rewrite whose replacement has an arguments part
let HRF_NEG = 64;

// Variables defined by named groups of a regex: hr_capvars[nv_start .. nv_start + nv_n].
struct HrCapVar { group: i64, uvar: i64 }
var hr_capvars: HrCapVar[>..<] = [];

struct RwOp {
    op: i64 = 0, a: i64 = 0, b: i64 = 0, c: i64 = 0,
    re: u64 = 0, ncap: i64 = 0, name: HStr = HStr {},
    nv_start: i64 = 0, nv_n: i64 = 0,
    cv: CVal = CVal {}, cv2: CVal = CVal {},
}
var hr_codes: RwOp[>..<] = [];

// "if" blocks inside locations whose nameless location is still to be created by hr_block_done.
struct HrPendingIf { node: i64, op: i64, loc: i64 }
var hr_pending: HrPendingIf[>..<] = [];

fn hr_reset() {
    hr_codes.clear();
    hr_capvars.clear();
    hr_revars.clear();
    hr_pending.clear();
}

fn hr_is_directive(name: const u8[:]) -> bool {
    return name == "rewrite" || name == "return" || name == "break" || name == "if" || name == "set"
        || name == "rewrite_log" || name == "uninitialized_variable_warn";
}

fn hr_has_prefix(s: const u8[:], p: const u8[:]) -> bool {
    if s.len < p.len { return false; }
    return s[..p.len] == p;
}

fn hr_emit(o: RwOp) -> i64 {
    hr_codes.push(o);
    return hr_codes.len - 1;
}

// The code list of location li starts with its first rewrite directive.
fn hr_begin(li: i64) {
    if hc_locs[li].rw_start < 0 { hc_locs[li].rw_start = hr_codes.len; }
}

// Core variables NGINX keys by full name although a prefix variable covers them (ngx_http_core_variables): they
// are not changeable, so "set" or a named group of that name is "the duplicate ... variable".
let HR_FIXED_KEYS = [
    "http_host", "http_user_agent", "http_referer", "http_via", "http_x_forwarded_for", "http_cookie",
    "sent_http_content_type", "sent_http_content_length", "sent_http_location", "sent_http_last_modified",
    "sent_http_connection", "sent_http_keep_alive", "sent_http_transfer_encoding", "sent_http_cache_control",
    "sent_http_link",
];

// The keyed built-in variable of a lowercased name: 0 none, -1 one of HR_FIXED_KEYS, else its id.
fn hr_key(low: const u8[:]) -> i64 {
    if hc_var_ns != 0 { return hc_var_key(low); }
    for k in HR_FIXED_KEYS { if k == low { return -1; } }
    return hc_var_key(low);
}

// Variables of the named groups of every compiled regex (rewrite, if, server_name, location), by handle.
struct HrReVars { re: u64, start: i64, n: i64 }
var hr_revars: HrReVars[>..<] = [];

fn hr_re_vars(h: u64) -> i64 {
    for &e, i in hr_revars { if e.re == h { return i; } }
    return -1;
}

// ngx_http_regex_compile's part after ngx_regex_compile: each named group is a changeable variable
// (ngx_http_add_variable(name, NGX_HTTP_VAR_CHANGEABLE)). Called by hc_regex for every regex.
fn hr_regex_names(n: i64, h: u64) -> bool {
    var tab: u8[>..] = [];
    let cnt = hr_re_names(h, tab);
    if cnt <= 0 { return true; }
    let start = hr_capvars.len;
    var p = 0;
    for _ in cnt {
        let group = ((tab[p] as i64) << 8) + tab[p + 1];
        var e = p + 2;
        while tab[e] != 0 { e++; }
        let nm = tab[p + 2..e];
        p = e + 1;
        var low: u8[>..] = [];
        for ch in nm { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
        let key = hr_key(low);
        if key != 0 && key != V_ARGS && key != V_LIMIT_RATE {
            return hc_fail(n, str("the duplicate \"", nm, "\" variable"));
        }
        if key != 0 { return hc_unsupported(n); }
        let op = hc_var_op(low);
        hc_uvars[op.a].declared = true;
        hc_uvars[op.a].named = true;
        hr_capvars.push(HrCapVar { group: group, uvar: op.a });
    }
    hr_revars.push(HrReVars { re: h, start: start, n: hr_capvars.len - start });
    return true;
}

// ngx_http_regex_compile for a rewrite-module regex.
fn hr_regex(n: i64, pat: const u8[:], caseless: i64, o: RwOp&) -> bool {
    var h: u64 = 0;
    var ncap: i64 = 0;
    if !hc_regex(n, pat, caseless, h, ncap) { return false; }
    o.re = h;
    o.ncap = ncap;
    o.name = hs_add(pat);
    o.nv_start = 0;
    o.nv_n = 0;
    let e = hr_re_vars(h);
    if e >= 0 { o.nv_start = hr_revars[e].start; o.nv_n = hr_revars[e].n; }
    return true;
}

// ngx_http_rewrite_value: pushes the value of s.
fn hr_value(n: i64, s: const u8[:]) -> bool {
    var o = RwOp { op: HR_VALUE };
    var m: u8[>..] = [];
    if !hc_compile_cv(s, o.cv, m) { return hc_fail(n, m); }
    hr_emit(o);
    return true;
}

// ngx_http_rewrite_variable: pushes the variable whose name (without "$") is name, taken as written.
fn hr_variable(name: const u8[:]) {
    var o = RwOp { op: HR_VALUE };
    o.cv.start = hc_ops.len;
    hc_ops.push(hc_var_op(name));
    o.cv.n = 1;
    hr_emit(o);
}

// The position of the first "?" of src outside variable names: where ngx_http_script_compile starts the
// arguments of an internal rewrite (sc->compile_args).
fn hr_args_pos(src: const u8[:]) -> i64 {
    var i = 0;
    while i < src.len {
        let ch = src[i];
        if ch == '$' {
            i++;
            if i < src.len && src[i] >= '1' && src[i] <= '9' { i++; continue; }
            var bracket = false;
            if i < src.len && src[i] == '{' { bracket = true; i++; }
            while i < src.len {
                let c = src[i];
                if c == '}' && bracket { i++; break; }
                if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' { i++; continue; }
                break;
            }
            continue;
        }
        if ch == '?' { return i; }
        i++;
    }
    return -1;
}

// rewrite regex replacement [flag]
fn hr_rewrite(n: i64, li: i64) -> bool {
    hr_begin(li);
    var o = RwOp { op: HR_REWRITE };
    let repl0 = node_arg(n, 2);
    if repl0.len == 0 { return hc_fail(n, "empty replacement"); }
    if !hr_regex(n, node_arg(n, 1), 0, o) { return false; }
    let drop = repl0[repl0.len - 1] == '?';   // the last "?" drops the original arguments
    let repl = if drop { repl0[..repl0.len - 1] } else { repl0 };
    if !drop { o.a |= HRF_ADD_ARGS; }
    var last = false;
    if hr_has_prefix(repl, "http://") || hr_has_prefix(repl, "https://") || hr_has_prefix(repl, "$scheme") {
        o.b = 302;
        o.a |= HRF_REDIRECT;
        last = true;
    }
    if node_nargs(n) == 3 {
        let f = node_arg(n, 3);
        if f == "last" { last = true; }
        else if f == "break" { o.a |= HRF_BREAK; last = true; }
        else if f == "redirect" { o.b = 302; o.a |= HRF_REDIRECT; last = true; }
        else if f == "permanent" { o.b = 301; o.a |= HRF_REDIRECT; last = true; }
        else { return hc_fail(n, str("invalid parameter \"", f, "\"")); }
    }
    if last { o.a |= HRF_LAST; }
    let q = hr_args_pos(repl);
    if q >= 0 { o.a |= HRF_ARGS; }
    var m: u8[>..] = [];
    if q >= 0 && (o.a & HRF_REDIRECT) == 0 {
        o.a |= HRF_MARK;
        if !hc_compile_cv(repl[..q], o.cv, m) { return hc_fail(n, m); }
        if !hc_compile_cv(repl[q + 1..], o.cv2, m) { return hc_fail(n, m); }
    } else {
        if !hc_compile_cv(repl, o.cv, m) { return hc_fail(n, m); }
    }
    let k = hr_emit(o);
    hr_codes[k].c = hr_codes.len;
    return true;
}

// return code [text] | return code URL | return URL
fn hr_return(n: i64, li: i64) -> bool {
    hr_begin(li);
    var o = RwOp { op: HR_RETURN };
    let p = node_arg(n, 1);
    let st = ngx_atoi(p);
    let url = st == -1 && node_nargs(n) == 1
        && (hr_has_prefix(p, "http://") || hr_has_prefix(p, "https://") || hr_has_prefix(p, "$scheme"));
    if (st == -1 && !url) || st > 999 { return hc_fail(n, str("invalid return code \"", p, "\"")); }
    o.a = if url { 302 } else { st };
    let text = if url { p } else if node_nargs(n) == 2 { node_arg(n, 2) } else { p[0..0] };
    var m: u8[>..] = [];
    if !hc_compile_cv(text, o.cv, m) { return hc_fail(n, m); }
    hr_emit(o);
    return true;
}

// set $variable value
fn hr_set(n: i64, li: i64) -> bool {
    hr_begin(li);
    let v1 = node_arg(n, 1);
    if v1.len == 0 || v1[0] != '$' { return hc_fail(n, str("invalid variable name \"", v1, "\"")); }
    let name = v1[1..];
    if name.len == 0 { return hc_fail(n, "invalid variable name \"$\""); }
    var low: u8[>..] = [];
    for ch in name { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
    let key = hr_key(low);
    var o = RwOp { op: HR_SET };
    if key == V_ARGS {
        o.op = HR_SET_ARGS;
    } else if key == V_LIMIT_RATE {
        o.op = HR_SET_LIMIT_RATE;
    } else if key != 0 {
        return hc_fail(n, str("the duplicate \"", name, "\" variable"));
    } else {
        let op = hc_var_op(low);
        hc_uvars[op.a].declared = true;
        o.a = op.a;
    }
    if !hr_value(n, node_arg(n, 2)) { return false; }
    hr_emit(o);
    return true;
}

// ngx_http_rewrite_if_condition. The words of the condition are edited in place as NGINX does (the "(" and ")"
// are cut from the first and last words), so lo/hi hold each word's current bounds within its argument.
fn hr_condition(n: i64) -> bool {
    let nargs = node_nargs(n);
    var lo: i64[>..<] = [];
    var hi: i64[>..<] = [];
    lo.push(0); hi.push(0);
    for i in 1..nargs + 1 { lo.push(0); hi.push(node_arg(n, i).len); }
    var last = nargs;
    let v1 = node_arg(n, 1);
    if v1.len < 1 || v1[0] != '(' { return hc_fail(n, str("invalid condition \"", v1, "\"")); }
    var cur = 1;
    if v1.len == 1 { cur = 2; } else { lo[1] = 1; }
    let vl = node_arg(n, last)[lo[last]..hi[last]];
    if vl.len < 1 || vl[vl.len - 1] != ')' { return hc_fail(n, str("invalid condition \"", vl, "\"")); }
    if vl.len == 1 { last--; } else { hi[last] = hi[last] - 1; }
    // value[cur] may lie beyond the trimmed last word ("if ( )"): NGINX reads it all the same
    let p = node_arg(n, cur)[lo[cur]..hi[cur]];
    if p.len > 1 && p[0] == '$' {
        if cur != last && cur + 2 != last { return hc_fail(n, str("invalid condition \"", p, "\"")); }
        hr_variable(p[1..]);
        if cur == last { return true; }
        let opw = node_arg(n, cur + 1)[lo[cur + 1]..hi[cur + 1]];
        let val = node_arg(n, last)[lo[last]..hi[last]];
        if opw == "=" || opw == "!=" {
            if !hr_value(n, val) { return false; }
            hr_emit(RwOp { op: if opw == "=" { HR_EQUAL } else { HR_NOT_EQUAL } });
            return true;
        }
        if opw == "~" || opw == "~*" || opw == "!~" || opw == "!~*" {
            var o = RwOp { op: HR_TEST };
            if !hr_regex(n, val, if opw[opw.len - 1] == '*' { 1 } else { 0 }, o) { return false; }
            if opw[0] == '!' { o.a = HRF_NEG; }
            hr_emit(o);
            return true;
        }
        return hc_fail(n, str("unexpected \"", opw, "\" in condition"));
    }
    if (p.len == 2 && p[0] == '-') || (p.len == 3 && p[0] == '!' && p[1] == '-') {
        if cur + 1 != last { return hc_fail(n, str("invalid condition \"", p, "\"")); }
        if !hr_value(n, node_arg(n, last)[lo[last]..hi[last]]) { return false; }
        var o = RwOp { op: HR_FILE };
        let f = if p[0] == '!' { p[2] } else { p[1] };
        if f != 'f' && f != 'd' && f != 'e' && f != 'x' { return hc_fail(n, str("invalid condition \"", p, "\"")); }
        o.a = f;
        o.b = if p[0] == '!' { 1 } else { 0 };
        hr_emit(o);
        return true;
    }
    return hc_fail(n, str("invalid condition \"", p, "\""));
}

// if (condition) { ... }: level 1 (server, NGX_HTTP_SIF_CONF body) or 2 (location, NGX_HTTP_LIF_CONF body).
fn hr_if(n: i64, level: i64, li: i64) -> bool {
    hr_begin(li);
    if !hr_condition(n) { return false; }
    let k = hr_emit(RwOp { op: HR_IF, a: -1 });
    if level == 2 { hr_pending.push(HrPendingIf { node: n, op: k, loc: li }); }
    // the body's rewrite directives go to the same list, in document order
    var i = n + 1;
    while i < nodes.len && nodes[i].parent >= n {
        if nodes[i].parent == n && nodes[i].dir >= 0 {
            let nm = node_name(i);
            if nm == "rewrite" { if !hr_rewrite(i, li) { return false; } }
            else if nm == "return" { if !hr_return(i, li) { return false; } }
            else if nm == "break" { hr_emit(RwOp { op: HR_BREAK }); }
            else if nm == "set" { if !hr_set(i, li) { return false; } }
        }
        i++;
    }
    hr_codes[k].c = hr_codes.len;
    return true;
}

// A rewrite-module directive of a block (hc_apply). level: 0 http, 1 server, 2 location, 3 the nameless location
// of an "if" (its rewrite directives were compiled with the enclosing list; only the flags apply here).
fn hr_apply(n: i64, level: i64, li: i64) -> bool {
    let name = node_name(n);
    if name == "rewrite_log" { hc_locs[li].rw_log = hc_on(n); return true; }
    if name == "uninitialized_variable_warn" { hc_locs[li].rw_uvw = hc_on(n); return true; }
    if level == 3 { return true; }
    if name == "rewrite" { return hr_rewrite(n, li); }
    if name == "return" { return hr_return(n, li); }
    if name == "break" { hr_begin(li); hr_emit(RwOp { op: HR_BREAK }); return true; }
    if name == "set" { return hr_set(n, li); }
    if name == "if" { return hr_if(n, level, li); }
    return hc_unsupported(n);
}

// After the simple directives of block b: ends its code list and creates the nameless locations of its "if"
// blocks (outside the parent's kid range, so location search never sees them), queued as level-3 blocks.
fn hr_block_done(b: Blk) -> bool {
    if b.level != 1 && b.level != 2 { return true; }
    if hc_locs[b.loc].rw_start >= 0 { hr_emit(RwOp { op: HR_END }); }
    if b.level != 2 { return true; }
    for &pi in hr_pending {
        if pi.loc != b.loc { continue; }
        var c = hc_locs[b.loc];
        c.kid_start = 0; c.kid_n = 0; c.has_regex_kids = false;
        c.try_n = 0; c.try_code = 0; c.internal = false;
        c.rw_start = -1; c.is_if = true; c.parent = b.loc; c.node = pi.node;
        hc_locs.push(c);
        let idx = hc_locs.len - 1;
        ext_loc_merge(b.loc, idx);
        hr_codes[pi.op].a = idx;
        hc_queue.push(Blk { node: pi.node, loc: idx, srv: b.srv, level: 3 });
    }
    return true;
}

// Once the http block is compiled (ngx_http_variables_init_vars): references to names nobody declared fall back
// to their prefix variable, or fail with the first such name in reference order.
fn hr_finish() -> bool {
    for &u in hc_uvars {
        if !u.declared && u.fb_kind == 0 {
            hc_err.clear();
            format(hc_err, "unknown \"", hs(u.name), "\" variable");
            return false;
        }
    }
    for &o in hc_ops {
        if o.kind != V_USER { continue; }
        let u = hc_uvars[o.a];
        if u.declared { continue; }
        o.kind = u.fb_kind; o.a = u.fb_a; o.b = u.fb_b;
    }
    return true;
}
