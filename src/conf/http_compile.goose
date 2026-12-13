// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// HTTP configuration compiler: walks the parsed tree (conf.parse) and fills the model in conf.http_conf.
// Inheritance follows NGINX's merge rules: a block starts from a copy of its parent's merged values, its own
// directives are applied, then nested blocks are compiled from the result. Lists (error_page, add_header,
// access_log, index, types, error_log) are inherited only when the block defines none of its own.
import std;
import core.sys;
import core.build_conf;
import http.hsys;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_rewrite;
import conf.http_mods;
import conf.http_cache;
import conf.inet;
import core.syslog;
import tls.tconf;
import tls.tls;

extern fn hio_peek(fd: i32) -> i32;

var hc_errlog_default: u8[..4096] = [];   // -e, or the built-in path
var hc_http_node: i64 = -1;
var hc_main_log: i64 = -1;     // head of the main error_log chain (the default of mail{} servers)

fn hc_fail(n: i64, msg: const u8[:]) -> bool {
    hc_err.clear();
    format(hc_err, msg, " in ", conf_files[nodes[n].file][..], ":", nodes[n].line);
    return false;
}
// An error NGINX finds when block n is complete: reported at its closing brace.
fn hc_fail_end(n: i64, msg: const u8[:]) -> bool {
    hc_err.clear();
    format(hc_err, msg, " in ", conf_files[nodes[n].file][..], ":", nodes[n].end_line);
    return false;
}
fn hc_dir_fail(n: i64, what: const u8[:]) -> bool {
    return hc_fail(n, str("\"", node_name(n), "\" directive ", what));
}
fn hc_warn(n: i64, msg: const u8[:]) {
    format(hc_warns, msg, " in ", conf_files[nodes[n].file][..], ":", nodes[n].line, "\n");
}
fn hc_unsupported(n: i64) -> bool {
    return hc_fail(n, str("\"", node_name(n), "\" directive is not supported by this build yet"));
}

fn hc_on(n: i64) -> bool { return lower_eq(node_arg(n, 1), "on"); }

// Directives accepted without effect: they tune NGINX internals that this design does not have or that cannot
// change observable behaviour of the implemented feature set.
let HC_NOOP = [
    "sendfile", "tcp_nopush", "tcp_nodelay", "sendfile_max_chunk", "aio_write", "directio_alignment",
    "open_file_cache_events", "output_buffers", "read_ahead", "send_lowat",
    "client_body_buffer_size", "client_body_temp_path", "client_body_in_file_only", "client_body_in_single_buffer",
    "variables_hash_bucket_size", "variables_hash_max_size", "types_hash_bucket_size", "types_hash_max_size",
    "server_names_hash_bucket_size", "server_names_hash_max_size",
    "chunked_transfer_encoding", "connection_pool_size",
    "request_pool_size",
];

fn hc_is_noop(name: const u8[:]) -> bool {
    for x in HC_NOOP { if x == name { return true; } }
    return false;
}

// Flags for "was this list directive seen in the current block".
struct BlkSeen {
    index: bool = false, error_page: bool = false, add_header: bool = false, access_log: bool = false,
    error_log: bool = false, types: bool = false, root: bool = false, keepalive: bool = false,
    try_files: bool = false, expires: bool = false, internal: bool = false, listen: bool = false,
}

struct CvItem { cv: CVal, flag: bool }
var hc_items: CvItem[>..<] = [];

fn hc_level_of(s: const u8[:]) -> i64 {
    // NGX_LOG_*: emerg 1 ... debug 8
    if s == "emerg" { return 1; }
    if s == "alert" { return 2; }
    if s == "crit" { return 3; }
    if s == "error" { return 4; }
    if s == "warn" { return 5; }
    if s == "notice" { return 6; }
    if s == "info" { return 7; }
    if s == "debug" { return 8; }
    return 0;
}

// error_log file [level]: appends to the chain that starts at *head (creating it when first is true).
fn hc_error_log(n: i64, head: i64&, first: bool) -> bool {
    let file = node_arg(n, 1);
    var level = 4;
    if node_nargs(n) >= 2 {
        level = hc_level_of(node_arg(n, 2));
        if level == 0 { return hc_fail(n, str("invalid log level \"", node_arg(n, 2), "\"")); }
    }
    if hc_has_prefix(file, "memory:") { return hc_unsupported(n); }
    var path = HStr {};
    var sidx: i64 = -1;
    if hc_has_prefix(file, "syslog:") {
        var se: u8[>..] = [];
        sidx = sl_add(file[7..], se);
        if sidx < 0 { return hc_fail(n, se); }
    } else if !(file == "stderr") { path = hc_full_name(file); }
    hc_errlogs.push(HErrLog { path: path, level: level, fd: -1, next: -1, syslog: sidx });
    let me = (hc_errlogs.len - 1);
    if first { head = me; }
    else {
        var k = head;
        while hc_errlogs[k].next >= 0 { k = hc_errlogs[k].next; }
        hc_errlogs[k].next = me;
    }
    return true;
}

fn hc_logfile_ex(path: HStr, gz: i64, buf_size: i64, flush_ms: i64) -> i64 {
    for &f, i in hc_logfiles {
        if hs(f.path) == hs(path) && f.gz == gz && f.buf_size == buf_size && f.flush_ms == flush_ms { return i; }
    }
    hc_logfiles.push(HLogFile { path: path, fd: -1, gz: gz, buf_size: buf_size, flush_ms: flush_ms });
    return (hc_logfiles.len - 1);
}

fn hc_logfile(path: HStr) -> i64 {
    return hc_logfile_ex(path, 0, 0, 0);
}

fn hc_find_fmt(name: const u8[:]) -> i64 {
    for &f, i in hc_fmts { if hs(f.name) == name { return i; } }
    return -1;
}

fn hc_log_format(n: i64) -> bool {
    let name = node_arg(n, 1);
    if hc_find_fmt(name) >= 0 { return hc_fail(n, str("duplicate \"log_format\" name \"", name, "\"")); }
    var s = 2;
    var escape = 0;
    if s <= node_nargs(n) && hc_has_prefix(node_arg(n, s), "escape=") {
        let e = node_arg(n, s)[7..];
        if e == "json" { escape = 1; }
        else if e == "none" { escape = 2; }
        else if !(e == "default") { return hc_fail(n, str("unknown log format escaping \"", e, "\"")); }
        s++;
    }
    var all = CVal { start: hc_ops.len, n: 0 };
    while s <= node_nargs(n) {
        var cv = CVal {};
        var m: u8[>..] = [];
        if !hc_compile_cv(node_arg(n, s), cv, m) { return hc_fail(n, m); }
        s++;
    }
    all.n = hc_ops.len - all.start;
    hc_fmts.push(HFmt { name: hs_add(name), cv: all, escape: escape });
    return true;
}

// open_file_cache max=N [inactive=time] | off (ngx_http_core_open_file_cache)
fn hc_open_file_cache(n: i64, L: HLoc&) -> bool {
    if node_nargs(n) == 1 && node_arg(n, 1) == "off" { L.ofc_max = 0; return true; }
    var max: i64 = 0;
    var inactive: i64 = 60000;
    for i in 1..node_nargs(n) + 1 {
        let p = node_arg(n, i);
        if hc_has_prefix(p, "max=") {
            max = ngx_atoi(p[4..]);
            if max <= 0 { return hc_fail(n, str("invalid \"open_file_cache\" parameter \"", p, "\"")); }
        } else if hc_has_prefix(p, "inactive=") {
            inactive = ngx_parse_time(p[9..], false);
            if inactive < 0 { return hc_fail(n, str("invalid \"open_file_cache\" parameter \"", p, "\"")); }
        } else if p == "off" {
            return hc_fail(n, "invalid \"open_file_cache\" parameter \"off\"");
        } else {
            return hc_fail(n, str("invalid \"open_file_cache\" parameter \"", p, "\""));
        }
    }
    if max == 0 { return hc_fail(n, "\"open_file_cache\" must have \"max\" parameter"); }
    L.ofc_max = max;
    L.ofc_inactive = inactive;
    return true;
}

// open_log_file_cache max=N [inactive=time] [min_uses=N] [valid=time] | off (ngx_http_log_open_file_cache)
fn hc_open_log_file_cache(n: i64, L: HLoc&) -> bool {
    if node_nargs(n) == 1 && node_arg(n, 1) == "off" { L.olc = -1; L.olc_max = 0; return true; }
    var max: i64 = 0;
    var inactive: i64 = 10;
    var min_uses: i64 = 1;
    var valid: i64 = 60;
    for i in 1..node_nargs(n) + 1 {
        let p = node_arg(n, i);
        if hc_has_prefix(p, "max=") { max = ngx_atoi(p[4..]); if max <= 0 { return hc_fail(n, str("invalid \"open_log_file_cache\" parameter \"", p, "\"")); } }
        else if hc_has_prefix(p, "inactive=") { inactive = ngx_parse_time(p[9..], true); if inactive < 0 { return hc_fail(n, str("invalid \"open_log_file_cache\" parameter \"", p, "\"")); } }
        else if hc_has_prefix(p, "min_uses=") { min_uses = ngx_atoi(p[9..]); if min_uses < 0 { return hc_fail(n, str("invalid \"open_log_file_cache\" parameter \"", p, "\"")); } }
        else if hc_has_prefix(p, "valid=") { valid = ngx_parse_time(p[6..], true); if valid < 0 { return hc_fail(n, str("invalid \"open_log_file_cache\" parameter \"", p, "\"")); } }
        else if p == "off" { return hc_fail(n, "invalid \"open_log_file_cache\" parameter \"off\""); }
        else { return hc_fail(n, str("invalid \"open_log_file_cache\" parameter \"", p, "\"")); }
    }
    if max == 0 { return hc_fail(n, "\"open_log_file_cache\" must have \"max\" parameter"); }
    L.olc = n; L.olc_max = max; L.olc_inactive = inactive; L.olc_min_uses = min_uses; L.olc_valid = valid;
    return true;
}

fn hc_access_log(n: i64, L: HLoc&, seen: BlkSeen&) -> bool {
    if !seen.access_log { seen.access_log = true; L.alog_start = hc_alogs.len; L.alog_n = 0; L.alog_off = false; }
    L.alog_set = true;
    let v = node_arg(n, 1);
    if v == "off" {
        L.alog_off = true;
        if node_nargs(n) == 1 { return true; }
        return hc_fail(n, str("invalid parameter \"", node_arg(n, 2), "\""));
    }
    var sidx: i64 = -1;
    if hc_has_prefix(v, "syslog:") {
        var se: u8[>..] = [];
        sidx = sl_add(v[7..], se);
        if sidx < 0 { return hc_fail(n, se); }
    }
    var vpath = false;
    for ch in v { if ch == '$' { vpath = true; } }
    var fmt = 0;   // combined
    if node_nargs(n) >= 2 {
        fmt = hc_find_fmt(node_arg(n, 2));
        if fmt < 0 { return hc_fail(n, str("unknown log format \"", node_arg(n, 2), "\"")); }
    }
    var a = ALog { file: -1, fmt: fmt, cond: CVal {}, has_cond: false, syslog: sidx };
    if sidx < 0 && vpath {
        // a file name with variables: opened for each write (through open_log_file_cache)
        var m: u8[>..] = [];
        let full = if v.len > 0 && v[0] == '/' { str(v) } else { str(hc_prefix, v) };
        if !hc_compile_cv(full, a.pcv, m) { return hc_fail(n, m); }
        a.vpath = true;
    }
    var gz: i64 = 0;
    var buf_size: i64 = 0;
    var flush_ms: i64 = 0;
    var i = 3;
    while i <= node_nargs(n) {
        let p = node_arg(n, i);
        if hc_has_prefix(p, "buffer=") {
            if a.vpath { return hc_fail(n, "buffered logs cannot have variables in name"); }
            if sidx >= 0 { return hc_fail(n, "logs to syslog cannot be buffered"); }
            let sz = ngx_parse_size(p[7..]);
            if sz <= 0 { return hc_fail(n, str("invalid buffer size \"", p[7..], "\"")); }
            buf_size = sz;
        } else if hc_has_prefix(p, "flush=") {
            if a.vpath { return hc_fail(n, "buffered logs cannot have variables in name"); }
            if sidx >= 0 { return hc_fail(n, "logs to syslog cannot be buffered"); }
            let fm = ngx_parse_time(p[6..], false);
            if fm <= 0 { return hc_fail(n, str("invalid flush time \"", p[6..], "\"")); }
            flush_ms = fm;
        } else if hc_has_prefix(p, "if=") {
            var m: u8[>..] = [];
            if !hc_compile_cv(p[3..], a.cond, m) { return hc_fail(n, m); }
            a.has_cond = true;
        } else if p == "gzip" || hc_has_prefix(p, "gzip=") {
            var lv: i64 = 1;
            if p.len > 4 {
                lv = ngx_atoi(p[5..]);
                if lv < 1 || lv > 9 { return hc_fail(n, str("invalid compression level \"", p[5..], "\"")); }
            }
            if a.vpath { return hc_fail(n, "buffered logs cannot have variables in name"); }
            if sidx >= 0 { return hc_fail(n, "logs to syslog cannot be buffered"); }
            gz = lv;
        } else {
            return hc_fail(n, str("invalid parameter \"", p, "\""));
        }
        i++;
    }
    if (flush_ms > 0 || gz > 0) && buf_size == 0 { buf_size = 65536; }
    if sidx < 0 && !a.vpath { a.file = hc_logfile_ex(hc_full_name(v), gz, buf_size, flush_ms); }
    hc_alogs.push(a);
    L.alog_n++;
    return true;
}

fn hc_root(n: i64, L: HLoc&, seen: BlkSeen&, is_alias: bool) -> bool {
    if seen.root {
        if (L.alias != 0) == is_alias { return hc_dir_fail(n, "is duplicate"); }
        return hc_fail(n, str("\"", node_name(n), "\" directive is duplicate, \"", if L.alias != 0 { "alias" } else { "root" },
                              "\" directive was specified earlier"));
    }
    if L.named && is_alias { return hc_fail(n, "the \"alias\" directive cannot be used inside the named location"); }
    let v = node_arg(n, 1);
    if find(v, "$document_root") >= 0 || find(v, "${document_root}") >= 0 {
        return hc_fail(n, str("the $document_root variable cannot be used in the \"", node_name(n), "\" directive"));
    }
    if find(v, "$realpath_root") >= 0 || find(v, "${realpath_root}") >= 0 {
        return hc_fail(n, str("the $realpath_root variable cannot be used in the \"", node_name(n), "\" directive"));
    }
    seen.root = true;
    L.alias = if is_alias { L.name.len } else { 0 };
    var val = v;
    if !is_alias && val.len > 0 && val[val.len - 1] == '/' { val = val[..val.len - 1]; }
    var full: u8[>..] = [];
    if val.len > 0 && val[0] != '$' && val[0] != '/' { full.append(hc_prefix); }
    full.append(val);
    var m: u8[>..] = [];
    if !hc_compile_cv(full, L.root, m) { return hc_fail(n, m); }
    L.root_vars = cv_has_vars(L.root);
    if is_alias && L.regex != 0 { L.alias = -1; }
    return true;
}

fn hc_error_page(n: i64, L: HLoc&, seen: BlkSeen&) -> bool {
    if !seen.error_page { seen.error_page = true; L.ep_start = hc_errpages.len; L.ep_n = 0; }
    let na = node_nargs(n);
    var i = na - 1;
    var overwrite = -1;
    var skip = 1;
    let ov = node_arg(n, i);
    if ov[0] == '=' {
        if i == 1 { return hc_fail(n, str("invalid value \"", ov, "\"")); }
        if ov.len > 1 {
            let o = ngx_atoi(ov[1..]);
            if o == -1 { return hc_fail(n, str("invalid value \"", ov, "\"")); }
            overwrite = o;
        } else { overwrite = 0; }
        skip = 2;
    }
    let uri = node_arg(n, na);
    var cv = CVal {};
    var m: u8[>..] = [];
    if !hc_compile_cv(uri, cv, m) { return hc_fail(n, m); }
    var args = HStr {};
    if !cv_has_vars(cv) && uri.len > 0 && uri[0] == '/' {
        let q = position(uri, '?');
        if q >= 0 {
            var cv2 = CVal {};
            hc_compile_cv(uri[..q], cv2, m);
            cv = cv2;
            args = hs_add(uri[q + 1..]);
        }
    }
    i = 1;
    while i <= na - skip {
        let sv = node_arg(n, i);
        let st = ngx_atoi(sv);
        if st == -1 || st == 499 { return hc_fail(n, str("invalid value \"", sv, "\"")); }
        if st < 300 || st > 599 { return hc_fail(n, str("value \"", sv, "\" must be between 300 and 599")); }
        var o = overwrite;
        if o == -1 && (st == 494 || st == 495 || st == 496 || st == 497) { o = 400; }
        hc_errpages.push(ErrPage { status: st, overwrite: o, uri: cv, args: args });
        L.ep_n++;
        i++;
    }
    return true;
}

fn hc_index(n: i64, L: HLoc&, seen: BlkSeen&) -> bool {
    seen.index = true;
    L.idx_start = hc_items.len;
    L.idx_n = 0;
    for i in 1..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        if v.len == 0 { return hc_fail(n, str("index \"", v, "\" in \"index\" directive is invalid")); }
        var cv = CVal {};
        var m: u8[>..] = [];
        if !hc_compile_cv(v, cv, m) { return hc_fail(n, m); }
        hc_items.push(CvItem { cv: cv, flag: v[0] == '/' && !cv_has_vars(cv) });
        L.idx_n++;
    }
    return true;
}

fn hc_try_files(n: i64, L: HLoc&, seen: BlkSeen&) -> bool {
    if seen.try_files { return hc_dir_fail(n, "is duplicate"); }
    seen.try_files = true;
    L.try_start = hc_items.len;
    L.try_n = 0;
    L.try_code = 0;
    let na = node_nargs(n);
    for i in 1..na + 1 {
        var v = node_arg(n, i);
        var test_dir = false;
        if i < na && v.len > 0 && v[v.len - 1] == '/' { test_dir = true; v = v[..v.len - 1]; }
        var cv = CVal {};
        var m: u8[>..] = [];
        if !hc_compile_cv(v, cv, m) { return hc_fail(n, m); }
        hc_items.push(CvItem { cv: cv, flag: test_dir });
        L.try_n++;
    }
    let lastv = node_arg(n, na);
    if lastv.len > 0 && lastv[0] == '=' {
        let code = ngx_atoi(lastv[1..]);
        if code == -1 || code > 999 { return hc_fail(n, str("invalid code \"", lastv, "\"")); }
        L.try_code = code;
    }
    return true;
}

fn hc_add_header(n: i64, L: HLoc&, seen: BlkSeen&) -> bool {
    if !seen.add_header { seen.add_header = true; L.hdr_start = hc_addhdrs.len; L.hdr_n = 0; }
    var always = false;
    if node_nargs(n) == 3 {
        if !(node_arg(n, 3) == "always") { return hc_fail(n, str("invalid parameter \"", node_arg(n, 3), "\"")); }
        always = true;
    }
    var cv = CVal {};
    var m: u8[>..] = [];
    if !hc_compile_cv(node_arg(n, 2), cv, m) { return hc_fail(n, m); }
    hc_addhdrs.push(AddHdr { name: hs_add(node_arg(n, 1)), value: cv, always: always });
    L.hdr_n++;
    return true;
}

fn hc_expires(n: i64, L: HLoc&, seen: BlkSeen&) -> bool {
    if seen.expires { return hc_dir_fail(n, "is duplicate"); }
    seen.expires = true;
    var i = 1;
    if node_nargs(n) == 1 {
        let v = node_arg(n, 1);
        L.expires_cv = CVal {};
        if v == "epoch" { L.expires = EXP_EPOCH; return true; }
        if v == "max" { L.expires = EXP_MAX; return true; }
        if v == "off" { L.expires = EXP_OFF; return true; }
        L.expires = EXP_ACCESS;
    } else {
        if !(node_arg(n, 1) == "modified") { return hc_dir_fail(n, "invalid value"); }
        L.expires = EXP_MODIFIED;
        i = 2;
    }
    let v0 = node_arg(n, i);
    L.expires_cv = CVal {};
    for ch in v0 {
        if ch == '$' {
            var m: u8[>..] = [];
            if !hc_compile_cv(v0, L.expires_cv, m) { return hc_fail(n, m); }
            return true;
        }
    }
    var minus = false;
    var sk = 0;
    if v0.len > 0 && v0[0] == '@' {
        sk = 1;
        if L.expires == EXP_MODIFIED { return hc_fail(n, "daily time cannot be used with \"modified\" parameter"); }
        L.expires = EXP_DAILY;
    } else if v0.len > 0 && v0[0] == '+' { sk = 1; }
    else if v0.len > 0 && v0[0] == '-' { sk = 1; minus = true; }
    let v = v0[sk..];
    let t = ngx_parse_time(v, true);
    if t == -1 { return hc_dir_fail(n, "invalid value"); }
    if L.expires == EXP_DAILY && t > 24 * 60 * 60 { return hc_fail(n, "daily time value must be less than 24 hours"); }
    L.expires_time = if minus { -t } else { t };
    return true;
}

fn hc_types_block(n: i64, L: HLoc&, seen: BlkSeen&) -> bool {
    if !seen.types {
        L.types_start = hc_types.len;
        L.types_n = 0;
        seen.types = true;
    } else if L.types_start + L.types_n != hc_types.len {
        let old_start = L.types_start;
        let old_n = L.types_n;
        L.types_start = hc_types.len;
        for j in old_n { hc_types.push(hc_types[old_start + j]); }
    }
    var i = n + 1;
    while i < nodes.len && nodes[i].parent >= n {
        if nodes[i].parent == n {
            if node_name(i) == "include" { return hc_unsupported(i); }
            let mime = hs_add(node_name(i));
            for k in 1..node_nargs(i) + 1 {
                var low: u8[>..] = [];
                for ch in node_arg(i, k) { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
                var found = -1;
                for j in L.types_n { if hs(hc_types[L.types_start + j].ext) == low[..] { found = j; break; } }
                if found >= 0 {
                    let prev = hs(hc_types[L.types_start + found].mime);
                    let cur = hs(mime);
                    if prev != cur {
                        format(hc_warns, "duplicate extension \"", low, "\", content type: \"", cur, "\", previous content type: \"", prev, "\" in ", conf_files[nodes[i].file][..], ":", nodes[i].line, "\n");
                    }
                    hc_types[L.types_start + found].mime = mime;
                    continue;
                }
                hc_types.push(HType { ext: hs_add(low), mime: mime });
                L.types_n++;
            }
        }
        i++;
    }
    return true;
}

// ngx_inet_addr: dotted-quad to host-order u32; ok false when not an address.
fn hc_inet_addr(s: const u8[:]) -> u32, bool {
    var addr: u32 = 0;
    var octet: u32 = 0;
    var n = 0;
    for c in s {
        if c >= '0' && c <= '9' {
            octet = octet * 10 + (c - '0');
            if octet > 255 { return 0, false; }
            continue;
        }
        if c == '.' { addr = (addr << 8) + octet; octet = 0; n++; continue; }
        return 0, false;
    }
    if n == 3 { return (addr << 8) + octet, true; }
    return 0, false;
}

fn hc_addr_text(out: u8[>..]&, addr: u32, port: i64) {
    let xi = hc_xa(addr);
    if xi >= 0 {
        if hc_xaddrs[xi].fam == 1 { format(out, "unix:", hs(hc_xaddrs[xi].path)); return; }
        out.push('[');
        in_ntop6(out, hc_xaddrs[xi].a6);
        format(out, "]:", port);
        return;
    }
    format(out, (addr >> 24) & 255, ".", (addr >> 16) & 255, ".", (addr >> 8) & 255, ".", addr & 255, ":", port);
}

fn hc_parse_port_range(s: const u8[:], p1: i64&, p2: i64&) -> bool {
    let dash = position(s, '-');
    if dash < 0 {
        let p = ngx_atoi(s);
        if p < 1 || p > 65535 { return false; }
        p1 = p; p2 = p;
        return true;
    }
    let a = ngx_atoi(s[..dash]);
    let b = ngx_atoi(s[dash + 1..]);
    if a < 1 || a > 65535 || b < 1 || b > 65535 || a > b { return false; }
    p1 = a; p2 = b;
    return true;
}

fn hc_listen(n: i64, srv: i64) -> bool {
    let v = node_arg(n, 1);
    var addrs: u32[>..<] = [];
    var port = 80;
    var last_port = 80;
    var uerr: u8[..40] = [];
    var special = false;
    if hc_has_prefix(v, "unix:") {
        if v.len == 5 { uerr.append("no host"); }
        else {
            // a path relative to the prefix, as ngx_parse_unix_domain_url leaves it to bind()
            addrs.push(hc_xaddr_unix(v[5..]));
            port = 0;
            last_port = 0;
        }
        special = true;
    } else if v.len > 0 && v[0] == '[' {
        special = true;
        let rb = position(v, ']');
        var a6: u8[16] = [0; 16];
        if rb < 0 || !in6_addr(v[1..if rb < 0 { 1 } else { rb }], a6) { uerr.append("invalid IPv6 address"); }
        else {
            if rb + 1 < v.len {
                if v[rb + 1] != ':' || !hc_parse_port_range(v[rb + 2..], port, last_port) { uerr.append("invalid port"); }
            }
            addrs.push(hc_xaddr6(a6));
        }
    }
    let colon = if special { -1 } else { position(v, ':') };
    var host = v;
    var port_only = special;
    if colon >= 0 {
        if !hc_parse_port_range(v[colon + 1..], port, last_port) { uerr.append("invalid port"); }
        host = v[..colon];
    } else if !special {
        let dash = position(v, '-');
        if dash >= 0 {
            let a = ngx_atoi(v[..dash]);
            let b = ngx_atoi(v[dash + 1..]);
            if a != -1 && b != -1 {
                if a < 1 || a > 65535 || b < 1 || b > 65535 || a > b { uerr.append("invalid port"); }
                port = a; last_port = b; addrs.push(0); port_only = true;
            }
        } else {
            let p = ngx_atoi(v);
            if p != -1 {
                if p < 1 || p > 65535 { uerr.append("invalid port"); }
                port = p; last_port = p; addrs.push(0); port_only = true;
            }
        }
    }
    if uerr.len == 0 && !port_only {
        if host.len == 0 { uerr.append("no host"); }
        else if host == "*" { addrs.push(0); }
        else {
            let a, ok = hc_inet_addr(host);
            if ok { addrs.push(a); }
            else {
                var raw: u8[>..] = [];
                let cnt = uio_resolve_all(host, raw) as i64;
                if cnt <= 0 || raw.len < cnt * 24 {
                    uerr.append("host not found");
                } else {
                    for k in cnt {
                        var ga = GAddr {};
                        if !in_addr_unpack(raw[k * 24..(k + 1) * 24], ga) { continue; }
                        var ra: u32 = 0;
                        if ga.fam == 4 { ra = ga.v4; }
                        else if ga.fam == 6 { ra = hc_xaddr6(ga.v6); }
                        else { continue; }
                        if !contains(addrs, ra) { addrs.push(ra); }
                    }
                    if addrs.len == 0 { uerr.append("host not found"); }
                }
            }
        }
    }
    if uerr.len > 0 { return hc_fail(n, str(uerr, " in \"", v, "\" of the \"listen\" directive")); }
    var def = false;
    var pp = false;
    var ssl = false;
    var h2 = false;
    var quic = false;
    var backlog = 511;
    var reuseport = false;
    var sndbuf = -1;
    var rcvbuf = -1;
    var bind_opt = false;
    var v6only = true;
    var v6only_set = false;
    for i in 2..node_nargs(n) + 1 {
        let p = node_arg(n, i);
        if p == "default_server" || p == "default" { def = true; }
        else if p == "reuseport" { reuseport = true; }
        else if p == "bind" { bind_opt = true; }
        else if hc_has_prefix(p, "ipv6only=") {
            let iv = p[9..];
            if iv == "on" { v6only = true; v6only_set = true; }
            else if iv == "off" { v6only = false; v6only_set = true; }
            else { return hc_fail(n, str("invalid ipv6only flags \"", iv, "\"")); }
        }
        else if hc_has_prefix(p, "sndbuf=") {
            sndbuf = ngx_parse_size(p[7..]);
            if sndbuf == -1 { return hc_fail(n, str("invalid sndbuf \"", p, "\"")); }
        }
        else if hc_has_prefix(p, "rcvbuf=") {
            rcvbuf = ngx_parse_size(p[7..]);
            if rcvbuf == -1 { return hc_fail(n, str("invalid rcvbuf \"", p, "\"")); }
        }
        else if p == "deferred"
            || hc_has_prefix(p, "so_keepalive=") || hc_has_prefix(p, "fastopen=")
            || hc_has_prefix(p, "setfib=") || hc_has_prefix(p, "accept_filter=") { }
        else if hc_has_prefix(p, "backlog=") {
            let b = ngx_atoi(p[8..]);
            if b == -1 || b == 0 { return hc_fail(n, str("invalid backlog \"", p, "\"")); }
            backlog = b;
        }
        else if p == "ssl" { ssl = true; }
        else if p == "http2" {
            hc_warn(n, "the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead");
            h2 = true;
        }
        else if p == "quic" { quic = true; }
        else if p == "proxy_protocol" { pp = true; }
        else if p == "multipath" { return hc_unsupported(n); }
        else { return hc_fail(n, str("invalid parameter \"", p, "\"")); }
    }
    if quic {
        if ssl { return hc_fail(n, "\"ssl\" parameter is incompatible with \"quic\""); }
        if h2 { return hc_fail(n, "\"http2\" parameter is incompatible with \"quic\""); }
        if pp { return hc_fail(n, "\"proxy_protocol\" parameter is incompatible with \"quic\""); }
        if addrs.len > 0 && hc_is_unix(addrs[0]) { return hc_fail(n, "\"quic\" is not supported on unix domain sockets"); }
    }
    for cur_addr in addrs {
        let cur_wild = hc_is_wild(cur_addr);
        for pt in port..last_port + 1 {
            for &l in hc_listens {
                if l.addr == cur_addr && l.port == pt && l.quic == quic {
                    var t: u8[>..] = [];
                    hc_addr_text(t, cur_addr, pt);
                    if l.srv == srv { return hc_fail(n, str("a duplicate listen ", t)); }
                    if def && l.def { return hc_fail(n, str("a duplicate default server for ", t)); }
                }
            }
            hc_listens.push(HListen { addr: cur_addr, port: pt, srv: srv, def: def, backlog: backlog, node: n, wildcard: cur_wild, pp: pp, ssl: ssl, h2: h2, quic: quic,
                                     reuseport: reuseport, sndbuf: sndbuf, rcvbuf: rcvbuf, bind: bind_opt, v6only: v6only, v6only_set: v6only_set });
        }
    }
    return true;
}

fn hc_server_name(n: i64, srv: i64) -> bool {
    for i in 1..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        let ch = if v.len > 0 { v[0] } else { 0 };
        if (ch == '*' && (v.len < 3 || v[1] != '.')) || (ch == '.' && v.len < 2) {
            return hc_fail(n, str("server name \"", v, "\" is invalid"));
        }
        var name: u8[>..] = [];
        if lower_eq(v, "$hostname") { name.append(hc_hostname); } else { name.append(v); }
        if ch != '~' {
            for k in name.len { if name[k] >= 'A' && name[k] <= 'Z' { name[k] += 32; } }
            if !hc_srvs[srv].has_name { hc_srvs[srv].has_name = true; hc_srvs[srv].name = hs_add(if name.len > 0 && name[0] == '.' { name[1..] } else { name[..] }); }   // $server_name: ngx_http_core_merge_srv_conf
            if name.len > 0 && name[0] == '.' {
                hc_names.push(HName { srv: srv, name: hs_add(name[1..]), kind: 0, regex: 0, ncap: 0 });
                hc_names.push(HName { srv: srv, name: hs_add(name), kind: 1, regex: 0, ncap: 0 });
            } else if name.len > 1 && name[0] == '*' {
                hc_names.push(HName { srv: srv, name: hs_add(name[1..]), kind: 1, regex: 0, ncap: 0 });
            } else if name.len > 1 && name[name.len - 1] == '*' && name[name.len - 2] == '.' {
                hc_names.push(HName { srv: srv, name: hs_add(name[..name.len - 1]), kind: 2, regex: 0, ncap: 0 });
            } else {
                hc_names.push(HName { srv: srv, name: hs_add(name), kind: 0, regex: 0, ncap: 0 });
            }
            continue;
        }
        if v.len == 1 { return hc_fail(n, str("empty regex in server name \"", v, "\"")); }
        let pat = v[1..];
        var caseless = 0;
        for c in pat { if c >= 'A' && c <= 'Z' { caseless = 1; } }
        var ncap: i64 = 0;
        var h: u64 = 0;
        if !hc_regex(n, pat, caseless, h, ncap) { return false; }
        if !hc_srvs[srv].has_name { hc_srvs[srv].has_name = true; hc_srvs[srv].name = hs_add(v); }   // with the "~"
        hc_names.push(HName { srv: srv, name: hs_add(pat), kind: 3, regex: h, ncap: ncap });
    }
    return true;
}

fn hc_regex(n: i64, pat: const u8[:], caseless: i64, h: u64&, ncap: i64&) -> bool {
    var e: u8[>..] = [];
    var off: i64 = 0;
    var nc: i32 = 0;
    h = hre_compile(pat, caseless as i32, e, off, nc);
    ncap = nc;
    if h != 0 { return hr_regex_names(n, h); }   // named groups define variables (conf/http_rewrite.goose)
    if off >= pat.len { return hc_fail(n, str("pcre2_compile() failed: ", e, " in \"", pat, "\"")); }
    return hc_fail(n, str("pcre2_compile() failed: ", e, " in \"", pat, "\" at \"", pat[off..], "\""));
}

// One directive of an http, server or location block. level: 0 http, 1 server, 2 location, 3 the nameless
// location of an "if" block (conf/http_rewrite.goose).
fn hc_apply(n: i64, level: i64, li: i64, si: i64, seen: BlkSeen&) -> bool {
    let name = node_name(n);
    if hr_is_directive(name) { return hr_apply(n, level, li); }
    if up_is_directive(name) { up_cur_loc = li; return up_apply(n, level, li); }
    if hm_is_directive(name) { return hm_apply(n, level, li, si); }
    if tl_is_directive(name) { return tl_apply(n, hc_srvs[si].tls, TM_HTTP); }
    var L .= hc_locs[li];
    var S .= hc_srvs[si];
    if nodes[n].is_block {
        if name == "server" || name == "location" { return true; }
        if name == "upstream" { return up_block(n); }
        if name == "types" { return hc_types_block(n, L, seen); }
        return hc_unsupported(n);
    }
    if hc_is_noop(name) { return true; }
    // ---- server-level ----
    if name == "listen" { seen.listen = true; S.has_listen = true; return hc_listen(n, si); }
    if name == "server_name" { return hc_server_name(n, si); }
    if name == "client_header_timeout" { S.client_header_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "client_header_buffer_size" { S.chb_size = ngx_parse_size(node_arg(n, 1)); return true; }
    if name == "large_client_header_buffers" {
        S.large_n = ngx_atoi(node_arg(n, 1));
        S.large_size = ngx_parse_size(node_arg(n, 2));
        return true;
    }
    if name == "max_headers" { S.max_headers = ngx_atoi(node_arg(n, 1)); return true; }
    if name == "merge_slashes" { S.merge_slashes = hc_on(n); return true; }
    if name == "ignore_invalid_headers" { S.ignore_invalid_headers = hc_on(n); return true; }
    if name == "underscores_in_headers" { S.underscores = hc_on(n); return true; }
    // ---- http-level ----
    if name == "log_format" { return hc_log_format(n); }
    // ---- location-level ----
    if name == "root" { return hc_root(n, L, seen, false); }
    if name == "alias" { return hc_root(n, L, seen, true); }
    if name == "index" { return hc_index(n, L, seen); }
    if name == "try_files" { return hc_try_files(n, L, seen); }
    if name == "error_page" { return hc_error_page(n, L, seen); }
    if name == "default_type" { L.default_type = hs_add(node_arg(n, 1)); return true; }
    if name == "keepalive_timeout" {
        if seen.keepalive { return hc_dir_fail(n, "is duplicate"); }
        seen.keepalive = true;
        L.ka_timeout = ngx_parse_time(node_arg(n, 1), false);
        if L.ka_timeout == -1 { return hc_dir_fail(n, "invalid value"); }
        if node_nargs(n) == 2 {
            L.ka_header = ngx_parse_time(node_arg(n, 2), true);
            if L.ka_header == -1 { return hc_dir_fail(n, "invalid value"); }
        }
        return true;
    }
    if name == "keepalive_requests" { L.ka_requests = ngx_atoi(node_arg(n, 1)); return true; }
    if name == "keepalive_time" { L.ka_time = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "keepalive_disable" {
        L.ka_disable = 0;
        for i in 1..node_nargs(n) + 1 {
            let v = node_arg(n, i);
            var bit = 0;
            if v == "none" { bit = 1; } else if v == "msie6" { bit = 2; } else if v == "safari" { bit = 4; }
            else { return hc_fail(n, str("invalid value \"", v, "\"")); }
            if (L.ka_disable & bit) != 0 { return hc_fail(n, str("duplicate value \"", v, "\"")); }
            L.ka_disable |= bit;
        }
        return true;
    }
    if name == "early_hints" {
        // ngx_http_set_predicate_slot
        L.eh_start = hc_items.len;
        L.eh_n = 0;
        for i in 1..node_nargs(n) + 1 {
            var cv = CVal {};
            var m: u8[>..] = [];
            if !hc_compile_cv(node_arg(n, i), cv, m) { return hc_fail(n, m); }
            hc_items.push(CvItem { cv: cv, flag: false });
            L.eh_n++;
        }
        return true;
    }
    if name == "etag" { L.etag = hc_on(n); return true; }
    if name == "if_modified_since" {
        let v = node_arg(n, 1);
        if v == "off" { L.ims = 0; } else if v == "exact" { L.ims = 1; } else if v == "before" { L.ims = 2; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    if name == "add_header" { return hc_add_header(n, L, seen); }
    if name == "expires" { return hc_expires(n, L, seen); }
    if name == "server_tokens" {
        let v = node_arg(n, 1);
        if v == "off" { L.server_tokens = 0; } else if v == "on" { L.server_tokens = 1; } else if v == "build" { L.server_tokens = 2; }
        else { return hc_unsupported(n); }
        return true;
    }
    if name == "absolute_redirect" { L.absolute_redirect = hc_on(n); return true; }
    if name == "port_in_redirect" { L.port_in_redirect = hc_on(n); return true; }
    if name == "server_name_in_redirect" { L.server_name_in_redirect = hc_on(n); return true; }
    if name == "log_not_found" { L.log_not_found = hc_on(n); return true; }
    if name == "internal" {
        if seen.internal { return hc_dir_fail(n, "is duplicate"); }
        seen.internal = true;
        L.internal = true;
        return true;
    }
    if name == "error_log" {
        let ok = hc_error_log(n, L.errlog, !seen.error_log);
        seen.error_log = true;
        return ok;
    }
    if name == "access_log" { return hc_access_log(n, L, seen); }
    if name == "open_log_file_cache" { return hc_open_log_file_cache(n, L); }
    if name == "open_file_cache" { return hc_open_file_cache(n, L); }
    if name == "open_file_cache_valid" {
        let t = ngx_parse_time(node_arg(n, 1), false);
        if t < 0 { return hc_fail(n, str("invalid value \"", node_arg(n, 1), "\"")); }
        L.ofc_valid = t;
        return true;
    }
    if name == "open_file_cache_min_uses" {
        let v = ngx_atoi(node_arg(n, 1));
        if v <= 0 { return hc_fail(n, str("invalid value \"", node_arg(n, 1), "\"")); }
        L.ofc_min_uses = v;
        return true;
    }
    if name == "open_file_cache_errors" { L.ofc_errors = hc_on(n); return true; }
    if name == "client_max_body_size" { L.client_max_body_size = ngx_parse_offset(node_arg(n, 1)); return true; }
    if name == "lingering_close" {
        let v = node_arg(n, 1);
        if v == "off" { L.lingering_close = 0; } else if v == "on" { L.lingering_close = 1; } else if v == "always" { L.lingering_close = 2; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    if name == "lingering_time" { L.lingering_time = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "lingering_timeout" { L.lingering_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "send_timeout" { L.send_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "client_body_timeout" { L.client_body_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "max_ranges" { L.max_ranges = ngx_atoi(node_arg(n, 1)); return true; }
    if name == "msie_padding" { L.msie_padding = hc_on(n); return true; }
    if name == "recursive_error_pages" { L.recursive_error_pages = hc_on(n); return true; }
    if name == "reset_timedout_connection" { L.reset_timedout = hc_on(n); return true; }
    // directives that are only accepted in their default (inactive) form
    if name == "msie_refresh" { L.msie_refresh = hc_on(n); return true; }
    if name == "aio" || name == "directio" || name == "disable_symlinks" {
        if node_arg(n, 1) == "off" { return true; }
        return hc_unsupported(n);
    }
    if name == "keepalive_min_timeout" {
        if node_arg(n, 1) == "0" { return true; }
        return hc_unsupported(n);
    }
    if name == "add_header_inherit" || name == "add_trailer_inherit" {
        if node_arg(n, 1) == "on" { return true; }
        return hc_unsupported(n);
    }
    return hc_unsupported(n);
}

// location [ = | ~ | ~* | ^~ ] uri: fills the name fields of L (a fresh copy of its parent's configuration).
fn hc_location_name(n: i64, L: HLoc&, parent: HLoc&, nested: bool) -> bool {
    var regex_pat: u8[>..] = [];
    var is_regex = false;
    var caseless = 0;
    if node_nargs(n) == 2 {
        let m = node_arg(n, 1);
        let nm = node_arg(n, 2);
        if m == "=" { L.name = hs_add(nm); L.exact = true; }
        else if m == "^~" { L.name = hs_add(nm); L.noregex = true; }
        else if m == "~" { is_regex = true; regex_pat.append(nm); }
        else if m == "~*" { is_regex = true; caseless = 1; regex_pat.append(nm); }
        else { return hc_fail(n, str("invalid location modifier \"", m, "\"")); }
    } else {
        let nm = node_arg(n, 1);
        if nm.len > 0 && nm[0] == '=' { L.name = hs_add(nm[1..]); L.exact = true; }
        else if nm.len > 1 && nm[0] == '^' && nm[1] == '~' { L.name = hs_add(nm[2..]); L.noregex = true; }
        else if nm.len > 0 && nm[0] == '~' {
            is_regex = true;
            if nm.len > 1 && nm[1] == '*' { caseless = 1; regex_pat.append(nm[2..]); } else { regex_pat.append(nm[1..]); }
        } else {
            L.name = hs_add(nm);
            if nm.len > 0 && nm[0] == '@' { L.named = true; }
        }
    }
    if is_regex {
        if !hc_regex(n, regex_pat, caseless, L.regex, L.ncap) { return false; }
        L.name = hs_add(regex_pat);
    }
    if nested {
        let ln = hs(L.name);
        let pn = hs(parent.name);
        if parent.exact { return hc_fail(n, str("location \"", ln, "\" cannot be inside the exact location \"", pn, "\"")); }
        if parent.named { return hc_fail(n, str("location \"", ln, "\" cannot be inside the named location \"", pn, "\"")); }
        if L.named { return hc_fail(n, str("named location \"", ln, "\" can be on the server level only")); }
        if L.regex == 0 && parent.regex == 0 && !hc_has_prefix(ln, pn) {
            return hc_fail(n, str("location \"", ln, "\" is outside location \"", pn, "\""));
        }
        if L.regex == 0 && parent.regex != 0 {
            // NGINX compares the first parent-name-length bytes of both names
            if ln.len < pn.len || !(ln[..pn.len] == pn) {
                return hc_fail(n, str("location \"", ln, "\" is outside location \"", pn, "\""));
            }
        }
    }
    return true;
}

struct Blk { node: i64, loc: i64, srv: i64, level: i64 }
var hc_queue: Blk[>..<] = [];

// Applies the simple directives of block b, then creates its nested locations (queued for later).
fn hc_block(b: Blk) -> bool {
    var seen = BlkSeen {};
    var i = b.node + 1;
    while i < nodes.len && nodes[i].parent >= b.node {
        if nodes[i].parent == b.node && nodes[i].dir >= 0 {
            if !hc_apply(i, b.level, b.loc, b.srv, seen) { return false; }
        }
        i++;
    }
    if !up_block_done(b.loc, b.level) { return false; }
    if !hr_block_done(b) { return false; }
    if b.level == 0 { return true; }
    // nested locations
    let first = hc_locs.len;
    i = b.node + 1;
    while i < nodes.len && nodes[i].parent >= b.node {
        if nodes[i].parent == b.node && nodes[i].is_block && node_name(i) == "location" {
            var c = hc_locs[b.loc];
            c.name = HStr {}; c.exact = false; c.noregex = false; c.named = false; c.regex = 0; c.ncap = 0;
            c.is_loc = true; c.parent = b.loc; c.srv = b.srv; c.kid_start = 0; c.kid_n = 0; c.has_regex_kids = false;
            c.node = i; c.try_n = 0; c.try_code = 0; c.internal = false; c.rw_start = -1; c.handler = 0;
            c.px.u.pass = -1; c.gr.u.pass = -1; c.mc.ub = -1; c.fc.ub = -1; c.fc.vars = false; c.fc.set = false; c.px.auto_redirect = false; c.gr.auto_redirect = false; c.lmt_loc = -1; c.lmt_mask = 0;
            c.uw.ub = -1; c.uw.vars = false; c.uw.set = false; c.uw.ssl = false; c.sc.ub = -1; c.sc.vars = false; c.sc.set = false;
            let li = hc_locs.len;
            hc_locs.push(c);
            if !hc_location_name(i, hc_locs[li], hc_locs[b.loc], b.level == 2) { return false; }
            // duplicate check among the siblings created so far
            for k in first..li {
                let o .= hc_locs[k];
                let me .= hc_locs[li];
                if o.regex == 0 && me.regex == 0 && o.exact == me.exact && o.named == me.named && hs(o.name) == hs(me.name) {
                    return hc_fail(i, str("duplicate location \"", hs(me.name), "\""));
                }
            }
            if hc_locs[li].regex != 0 { hc_locs[b.loc].has_regex_kids = true; }
            hc_queue.push(Blk { node: i, loc: li, srv: b.srv, level: 2 });
        }
        i++;
    }
    hc_locs[b.loc].kid_start = first;
    hc_locs[b.loc].kid_n = hc_locs.len - first;
    return true;
}

fn hc_default_types(L: HLoc&) {
    L.types_start = hc_types.len;
    hc_types.push(HType { ext: hs_add("html"), mime: hs_add("text/html") });
    hc_types.push(HType { ext: hs_add("gif"), mime: hs_add("image/gif") });
    hc_types.push(HType { ext: hs_add("jpg"), mime: hs_add("image/jpeg") });
    L.types_n = 3;
}

// Builds hc_addrs / hc_anames / hc_socks from the listen directives.
fn hc_build_addrs() {
    for &l in hc_listens {
        var found = -1;
        for &a, i in hc_addrs { if a.addr == l.addr && a.port == l.port && a.quic == l.quic { found = i; } }
        if found < 0 {
            hc_addrs.push(HAddr { addr: l.addr, port: l.port, def_srv: l.srv, sock: -1, an_start: 0, an_n: 0, has_regex: false,
                                  backlog: l.backlog, quic: l.quic });
            found = hc_addrs.len - 1;
        }
        if l.def { hc_addrs[found].def_srv = l.srv; }
        if l.backlog != 511 { hc_addrs[found].backlog = l.backlog; }
        if l.pp { hc_addrs[found].pp = true; }
        if l.ssl { hc_addrs[found].ssl = true; }
        if l.h2 { hc_addrs[found].h2 = true; }
        if l.reuseport { hc_addrs[found].reuseport = true; }
        if l.sndbuf != -1 { hc_addrs[found].sndbuf = l.sndbuf; }
        if l.rcvbuf != -1 { hc_addrs[found].rcvbuf = l.rcvbuf; }
        if l.bind { hc_addrs[found].bind = true; }
        if l.v6only_set { hc_addrs[found].v6only = l.v6only; hc_addrs[found].v6only_set = true; }
    }
    for &a in hc_addrs {
        a.an_start = hc_anames.len;
        for &l in hc_listens {
            if l.addr != a.addr || l.port != a.port || l.quic != a.quic { continue; }
            for &nm in hc_names {
                if nm.srv != l.srv { continue; }
                // the first server to claim a name on an address keeps it
                var dup = false;
                for k in a.an_start..hc_anames.len {
                    let o .= hc_anames[k];
                    if o.kind == nm.kind && nm.kind != 3 && hs(o.name) == hs(nm.name) { dup = true; }
                }
                if dup { continue; }
                hc_anames.push(nm);
                if nm.kind == 3 { a.has_regex = true; }
            }
        }
        a.an_n = hc_anames.len - a.an_start;
    }
    // sockets: a wildcard address on a port takes every specific address of that port (per family and protocol: TCP vs QUIC/UDP)
    for &a, i in hc_addrs {
        var wild = -1;
        if !a.bind && !a.reuseport {
            if a.addr < HC_XADDR && a.addr != 0 {
                for &b, j in hc_addrs {
                    if b.port == a.port && b.addr == 0 && b.quic == a.quic { wild = j; }
                }
            } else if hc_is_v6(a.addr) && !hc_is_v6_wild(a.addr) {
                for &b, j in hc_addrs {
                    if b.port == a.port && hc_is_v6_wild(b.addr) && b.quic == a.quic { wild = j; }
                }
            }
        }
        let owner = if wild >= 0 { wild } else { i };
        var sock = -1;
        for &s, k in hc_socks { if s.port == a.port && s.addr == hc_addrs[owner].addr && s.udp == a.quic { sock = k; } }
        if sock < 0 {
            hc_socks.push(HSock { addr: hc_addrs[owner].addr, port: a.port, fd: -1, backlog: hc_addrs[owner].backlog, n_addrs: 0,
                                  first_addr: owner, udp: a.quic, quic: a.quic, reuseport: hc_addrs[owner].reuseport,
                                  sndbuf: hc_addrs[owner].sndbuf, rcvbuf: hc_addrs[owner].rcvbuf,
                                  v6only: hc_addrs[owner].v6only, wildcard: hc_is_wild(hc_addrs[owner].addr) });
            sock = hc_socks.len - 1;
        }
        a.sock = sock;
        hc_socks[sock].n_addrs++;
    }
}

// Compiles the http{} block of the parsed configuration. Returns false with hc_err set.
fn http_compile(prefix: const u8[:]) -> bool {
    hc_reset();
    tl_reset();
    hr_reset();
    hm_reset();
    up_reset();
    cc_reset();
    hc_items.clear();
    hc_queue.clear();
    hc_prefix.clear();
    hc_prefix.append(prefix);
    hc_hostname.clear();
    var hn: u8[>..] = [];
    hio_hostname(hn);
    for ch in hn { if hc_hostname.len < 255 { hc_hostname.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); } }
    // main-level error_log and pid
    var main_log: i64 = -1;
    hc_pid_path.clear();
    hc_http_node = -1;
    for i in nodes.len {
        if nodes[i].parent != -1 { continue; }
        let nm = node_name(i);
        if nm == "error_log" {
            if !hc_error_log(i, main_log, main_log < 0) { return false; }
        } else if nm == "pid" {
            let p = hc_full_name(node_arg(i, 1));
            hc_pid_path.append(hs(p));
        } else if nm == "http" { hc_http_node = i; }
    }
    if hc_pid_path.len == 0 {
        let pp = hc_full_name(NGX_PID_PATH);
        hc_pid_path.append(hs(pp));
    }
    if main_log < 0 {
        let p = if hc_errlog_default.len > 0 { hc_errlog_default[..] } else { NGX_ERROR_LOG_PATH };
        hc_errlogs.push(HErrLog { path: hc_full_name(p), level: 4, fd: -1, next: -1 });
        main_log = 0;
    }
    hc_main_log = main_log;
    if hc_http_node < 0 { return true; }
    // predefined "combined" format
    var m: u8[>..] = [];
    var comb = CVal {};
    hc_compile_cv("$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"",
                  comb, m);
    hc_fmts.push(HFmt { name: hs_add("combined"), cv: comb, escape: 0 });
    // http level
    var l0 = HLoc {};
    l0.errlog = main_log;
    l0.default_type = hs_add("text/plain");
    var rootcv = CVal {};
    hc_compile_cv(str(hc_prefix, "html"), rootcv, m);
    l0.root = rootcv;
    var idx = CVal {};
    hc_compile_cv("index.html", idx, m);
    l0.idx_start = hc_items.len;
    hc_items.push(CvItem { cv: idx, flag: false });
    l0.idx_n = 1;
    hc_default_types(l0);
    hc_locs.push(l0);
    hc_srvs.push(HSrv { tls: tl_new() });
    if !hc_block(Blk { node: hc_http_node, loc: 0, srv: 0, level: 0 }) { return false; }
    // servers
    var i = hc_http_node + 1;
    while i < nodes.len && nodes[i].parent >= hc_http_node {
        if nodes[i].parent == hc_http_node && nodes[i].is_block && node_name(i) == "server" {
            var s = hc_srvs[0];
            s.node = i;
            s.tls = tl_new();
            var l = hc_locs[0];
            l.node = i;
            hc_locs.push(l);
            s.loc = (hc_locs.len - 1);
            hc_srvs.push(s);
            let si = (hc_srvs.len - 1);
            hc_locs[s.loc].srv = si;
            if !hc_block(Blk { node: i, loc: s.loc, srv: si, level: 1 }) { return false; }
            if !hc_srvs[si].has_listen {
                let port = if hio_geteuid() == 0 { 80 } else { 8000 };
                hc_listens.push(HListen { addr: 0, port: port, srv: si, def: false, backlog: 511, node: i, wildcard: true });
            }
            if !hc_srvs[si].has_name {
                hc_srvs[si].name = HStr {};
                hc_names.push(HName { srv: si, name: HStr {}, kind: 0, regex: 0, ncap: 0 });
            }
        }
        i++;
    }
    // locations, breadth first
    var q = 0;
    while q < hc_queue.len {
        let b = hc_queue[q];
        if !hc_block(b) { return false; }
        q++;
    }
    // access_log default: logs/access.log combined when no access_log is configured at all
    var any_alog = false;
    for &l in hc_locs { if l.alog_set { any_alog = true; } }
    let def_log = hc_alogs.len;
    var need_def = false;
    for &l in hc_locs { if !l.alog_set { need_def = true; } }
    if need_def {
        hc_alogs.push(ALog { file: hc_logfile(hc_full_name(NGX_HTTP_LOG_PATH)), fmt: 0, cond: CVal {}, has_cond: false });
        for &l in hc_locs { if !l.alog_set { l.alog_start = def_log; l.alog_n = 1; } }
    }
    if !hm_finish() { return false; }
    if !hr_finish() { return false; }
    if !up_finish() { return false; }
    if !px_ssl_finish() { return false; }
    if !cg_ssl_finish() { return false; }
    if !cc_finish() { return false; }
    if hc_unknown_var.len > 0 {
        hc_err.clear();
        format(hc_err, "unknown \"", hc_unknown_var, "\" variable");
        return false;
    }
    for si in 1..hc_srvs.len {
        tl_merge(hc_srvs[si].tls, hc_srvs[0].tls);
        tl_confs[hc_srvs[si].tls].node = hc_srvs[si].node;
        tl_confs[hc_srvs[si].tls].rs = hc_locs[hc_srvs[si].loc].rs;
        tl_confs[hc_srvs[si].tls].rs_timeout = hc_locs[hc_srvs[si].loc].rs_timeout;
        if !tl_build(hc_srvs[si].tls, TM_HTTP, "HTTP", "\x08http/1.1\x08http/1.0\x08http/0.9", true) { return false; }
    }
    hc_build_addrs();
    hc_finalize_fast();
    return hc_ssl_init();
}

// Compute per-location compile-time fast-path flags once all blocks and rewrites are merged.
fn hc_finalize_fast() {
    hc_has_sent_http = false;
    hc_has_fast_dyn = false;
    hc_has_ssl_vars = false;
    for &o in hc_ops { if o.kind == V_SENT_HTTP { hc_has_sent_http = true; break; } }
    if !hc_has_sent_http {
        for &u in hc_uvars { if u.fb_kind == V_SENT_HTTP { hc_has_sent_http = true; break; } }
    }
    // Determine whether any request-time expression reads $ssl_* (ignoring handshake-only ssl_certificate CVals
    // and map blocks referenced exclusively by handshake-only ssl_certificate CVals).
    var op_hs: bool[>..<] = [];
    for _ in hc_ops.len { op_hs.push(false); }
    for &cv in tl_cvs {
        for k in cv.n {
            let oi = cv.start + k;
            if oi >= 0 && oi < op_hs.len { op_hs[oi] = true; }
        }
    }
    var op_in_map: bool[>..<] = [];
    for _ in hc_ops.len { op_in_map.push(false); }
    for &u in hc_uvars {
        if u.mod == UM_MAP && u.op_end > u.op_start {
            for k in u.op_start..u.op_end {
                if k >= 0 && k < op_in_map.len { op_in_map[k] = true; }
            }
        }
    }
    var uvar_req: bool[>..<] = [];
    for _ in hc_uvars.len { uvar_req.push(false); }
    for &o, k in hc_ops {
        if !op_hs[k] && !op_in_map[k] && o.kind == V_USER && o.a >= 0 && o.a < uvar_req.len {
            uvar_req[o.a] = true;
        }
    }
    for _ in hc_uvars.len {
        var changed = false;
        for &u, ui in hc_uvars {
            if !uvar_req[ui] || u.mod != UM_MAP || u.op_end <= u.op_start { continue; }
            for k in u.op_start..u.op_end {
                if k >= 0 && k < hc_ops.len && hc_ops[k].kind == V_USER {
                    let ua = hc_ops[k].a;
                    if ua >= 0 && ua < uvar_req.len && !uvar_req[ua] {
                        uvar_req[ua] = true;
                        changed = true;
                    }
                }
            }
        }
        if !changed { break; }
    }
    for &u, ui in hc_uvars {
        if u.mod == UM_MAP && !uvar_req[ui] && u.op_end > u.op_start {
            for k in u.op_start..u.op_end {
                if k >= 0 && k < op_hs.len { op_hs[k] = true; }
            }
        }
    }
    for &o, k in hc_ops {
        if !op_hs[k] && o.kind >= V_SSL_FIRST && o.kind < V_SSL_LAST {
            hc_has_ssl_vars = true;
            break;
        }
    }
    if !hc_has_ssl_vars {
        for &u, ui in hc_uvars {
            if uvar_req[ui] && u.fb_kind >= V_SSL_FIRST && u.fb_kind < V_SSL_LAST {
                hc_has_ssl_vars = true;
                break;
            }
        }
    }
    for &L in hc_locs {
        if L.ssi_on { hc_has_ssl_vars = true; }
        L.fast_hdr = (L.expires <= EXP_OFF) && (L.trl_n == 0) && (L.hdr_n == 0)
            && (L.uid_enable < 2) && !L.gunzip
            && (L.add_before.len == 0 && L.add_after.len == 0)
            && (L.sub_n == 0) && (L.cs_charset < 0 && !L.cs_has_var)
            && !L.ssi_on && !L.gz_on;
        L.fast_ret = false;
        if L.fast_hdr && L.rw_start >= 0 && L.ka_header == 0 && L.slice == 0 && L.default_type.len > 0 && L.default_type.len <= 48 {
            let o = hr_codes[L.rw_start];
            if o.op == HR_RETURN && o.a == 200 && o.cv.n <= 1 {
                if o.cv.n == 0 {
                    L.fast_ret = true;
                    L.fast_ret_body = HStr {};
                } else if hc_ops[o.cv.start].kind == 0 {
                    let op = hc_ops[o.cv.start];
                    L.fast_ret = true;
                    L.fast_ret_body = HStr { off: op.a, len: op.b };
                }
                if L.fast_ret {
                    L.fast_ret_h1 = hs_add(str("\r\nContent-Type: ", hs(L.default_type), "\r\nContent-Length: ", L.fast_ret_body.len, "\r\n"));
                }
            }
        }
        let sloc = if L.srv >= 0 { hc_srvs[L.srv].loc } else { -1 };
        let srv_rw = sloc >= 0 && hc_locs[sloc].rw_start >= 0;
        let srv_verify = L.srv >= 0 && hc_srvs[L.srv].tls >= 0 && tl_confs[hc_srvs[L.srv].tls].verify > 0;
        let simple_log = L.alog_off || (L.alog_n == 1 && !hc_alogs[L.alog_start].has_cond
            && hc_alogs[L.alog_start].fmt == 0 && hc_alogs[L.alog_start].syslog < 0
            && !hc_alogs[L.alog_start].vpath && hc_logfiles[hc_alogs[L.alog_start].file].gz == 0
            && hc_logfiles[hc_alogs[L.alog_start].file].buf_size == 0);
        L.fast_cacheable = L.fast_hdr && !hc_has_sent_http && !srv_rw && !srv_verify
            && L.uid_enable == 0 && L.ka_timeout > 0 && L.ka_header == 0 && L.ka_requests > 1
            && L.lr.n == 0 && L.lra.n == 0 && L.post_action.len == 0
            && L.rip_n == 0 && L.lr_n == 0 && L.lc_n == 0
            && L.ac_n == 0 && !(L.ab_has_realm && L.ab_has_file) && L.ar_uri.len == 0
            && L.mir_n == 0 && L.try_n == 0 && L.lmt_loc < 0
            && L.eh_n == 0 && L.slice == 0 && !L.internal
            && (L.gzs != 1 || (L.gz_dis_n == 0 && !L.gz_msie6 && L.gz_http_version <= 1001))
            && (L.brs != 1 || L.gz_http_version <= 1001)
            && !L.sl_has && !L.sl_md5_has && L.sl_secret.len == 0
            && simple_log;
        let dyn_handler = false;
        L.fast_dyn = L.fast_cacheable && L.alog_off && L.rw_start < 0 && L.gzs == 0 && L.brs == 0 && dyn_handler;
        if L.fast_dyn { hc_has_fast_dyn = true; }
    }
    for &a in hc_addrs {
        a.ssl_can_drop = false;
        if !a.ssl || a.quic || hc_has_ssl_vars || a.has_regex { continue; }
        let dt = hs_srv_tls(a.def_srv);
        if dt < 0 || tl_confs[dt].verify > 0 { continue; }
        var ok = true;
        for k in a.an_n {
            if hc_anames[a.an_start + k].srv != a.def_srv { ok = false; break; }
        }
        if ok {
            for &l in hc_listens {
                if l.addr == a.addr && l.port == a.port && !l.quic && l.srv != a.def_srv { ok = false; break; }
            }
        }
        a.ssl_can_drop = ok;
    }
}

// ngx_http_ssl_init: every ssl or quic address needs a certificate in its default server, or ssl_reject_handshake
// there and a certificate or ssl_reject_handshake in each of its servers.
fn hc_ssl_init() -> bool {
    for &a in hc_addrs {
        if !a.ssl && !a.quic { continue; }
        let T .= tl_confs[hc_srvs[a.def_srv].tls];
        if T.certs_n > 0 { continue; }
        if T.reject != 1 { return hc_ssl_nocert(a.def_srv, a.quic); }
        for &l in hc_listens {
            if l.addr != a.addr || l.port != a.port || l.quic != a.quic { continue; }
            let S .= tl_confs[hc_srvs[l.srv].tls];
            if S.certs_n > 0 || S.reject == 1 { continue; }
            return hc_ssl_nocert(l.srv, a.quic);
        }
    }
    return true;
}
fn hc_ssl_nocert(srv: i64, quic: bool) -> bool {
    let n = hc_srvs[srv].node;
    hc_err.clear();
    format(hc_err, "no \"ssl_certificate\" is defined for the \"listen ... ", if quic { "quic" } else { "ssl" }, "\" directive in ", conf_files[nodes[n].file][..], ":", nodes[n].line);
    return false;
}

// user:rw group:rw all:r (ngx_conf_set_access_slot: dav_access, <prefix>_store_access): the mode, or -1 after hc_fail
fn hc_conf_access(n: i64) -> i64 {
    var access = 0;
    var user = 384;
    for i in 1..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        var shift = 0;
        var po = -1;
        if hc_has_prefix(v, "user:") { shift = 6; po = 5; user = 0; }
        else if hc_has_prefix(v, "group:") { shift = 3; po = 6; }
        else if hc_has_prefix(v, "all:") { shift = 0; po = 4; }
        var right = 0;
        if po >= 0 && v[po..] == "rw" { right = 6; } else if po >= 0 && v[po..] == "r" { right = 4; }
        else { hc_fail(n, str("invalid value \"", v, "\"")); return -1; }
        access |= right << shift;
    }
    return access | user;
}
