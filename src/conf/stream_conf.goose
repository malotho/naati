// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The stream{} configuration (ngx_stream.c, ngx_stream_core_module.c and the proxy, return, set, pass, log, access,
// limit_conn, realip, ssl_preread, map, geo, split_clients and upstream modules): compiled after http{} and mail{}.
// Its listening sockets join hc_socks (HSock.stream is the SListen index). The protocol-neutral pieces are the
// http ones: complex values (hc_ops, in the stream variable namespace hc_var_ns = 1), map/geo/split_clients blocks,
// upstream blocks and peers (up_blocks from sm_ub0), limit zones, access rules, error and access logs. A stream
// server's inherited settings of those shared pieces live in an HLoc of its own (SSrv.loc).
import std;
import core.sys;
import core.syslog;
import http.hsys;
import conf.parse;
import conf.values;
import conf.inet;
import conf.http_conf;
import conf.http_compile;
import conf.http_upstream;
import conf.http_map;
import conf.http_mods;
import conf.http_limit;
import conf.http_access;
import tls.tconf;

let SH_NONE = 0;
let SH_RETURN = 1;
let SH_PROXY = 2;
let SH_PASS = 3;
let LZ_SCONN = 3;          // a stream limit_conn zone (LZ_CONN, LZ_REQ: http)
let SM_MAX_I32 = 2147483647;

struct SSrv {
    node: i64 = -1, loc: i64 = 0, has_listen: bool = false,
    // which inherited lists this block set itself
    seen_errlog: bool = false, seen_alog: bool = false, seen_ac: bool = false, seen_lc: bool = false, seen_rs: bool = false,
    seen_rst: bool = false, seen_lcl: bool = false, seen_lcd: bool = false, seen_rip: bool = false,
    // core
    tcp_nodelay: i64 = -1, preread_buf: i64 = -1, preread_timeout: i64 = -1, pp_timeout: i64 = -1,
    name: HStr = HStr {},
    // content handler
    handler: i64 = SH_NONE, ret: CVal = CVal {},
    // proxy
    px_set: bool = false, px_ub: i64 = -1, px_cv: CVal = CVal {}, px_var: bool = false,
    connect_timeout: i64 = -1, timeout: i64 = -1, buffer_size: i64 = -1, next_timeout: i64 = -1,
    up_rate: CVal = CVal {}, has_up_rate: i64 = -1, down_rate: CVal = CVal {}, has_down_rate: i64 = -1,
    requests: i64 = -1, responses: i64 = -1, next_tries: i64 = -1, next_upstream: i64 = -1,
    px_pp: i64 = -1, half_close: i64 = -1, so_keepalive: i64 = -1,
    bind: i64 = -1, bind_cv: CVal = CVal {}, bind_transparent: bool = false,      // bind: -1 unset, 0 off, 1 an address
    ssl_preread: i64 = -1,
    rip_start: i64 = 0, rip_n: i64 = 0,           // set_real_ip_from (sm_cidrs)
    set_start: i64 = 0, set_n: i64 = 0,           // set (sm_sets; server level only)
    tls: i64 = -1, has_name: bool = false,        // ngx_stream_ssl_module settings (tl_confs); a server_name was given
    px_ssl: i64 = -1, tu: i64 = -1,               // proxy_ssl, proxy_ssl_* (tu_confs)
    pass_set: bool = false, pass_fam: i64 = 4, pass_addr: u32 = 0, pass_a6: u8[16] = [0; 16], pass_port: i64 = 0, pass_cv: CVal = CVal {}, pass_var: bool = false,   // pass
}
struct SListen { srv: i64, addr: u32, port: i64, udp: bool, pp: bool, def: bool, text: HStr, node: i64, backlog: i64 = 511,
                 reuseport: bool = false, so_keepalive: bool = false, ssl: bool = false,
                 bind: bool = false, v6only: bool = true, v6only_set: bool = false }
struct SSet { uvar: i64, val: CVal }

var sm_srvs: SSrv[>..<] = [];
var sm_listens: SListen[>..<] = [];
var sm_sets: SSet[>..<] = [];
var sm_cidrs: Cidr[>..<] = [];
var sm_names: HName[>..<] = [];   // server names (srv: the stream server)
// the servers of each stream socket, for name-based selection: socket, then the range of their names in sm_snames
struct SSockNames { sock: i64, start: i64, n: i64, has_regex: bool }
var sm_socknames: SSockNames[>..<] = [];
var sm_snames: HName[>..<] = [];
var sm_node: i64 = -1;
var sm_ub0: i64 = 0;        // the first stream upstream block (up_blocks)
var sm_uv0: i64 = 0;        // the first stream variable (hc_uvars)
var sm_op0: i64 = 0;        // the first stream complex-value op (hc_ops)
var sm_nvars: i64 = 0;      // hc_uvars.len - sm_uv0

fn sm_flag(n: i64) -> i64 { return if lower_eq(node_arg(n, 1), "on") { 1 } else { 0 }; }

fn sm_cv(n: i64, v: const u8[:], cv: CVal&) -> bool {
    var m: u8[>..] = [];
    if !hc_compile_cv(v, cv, m) { return hc_fail(n, m); }
    return true;
}

// The stream log formats share hc_fmts with http: their names carry a 0x01 prefix.
fn sm_fmt_name(out: u8[>..]&, name: const u8[:]) { out.push(1); out.append(name); }

fn sm_log_format(n: i64) -> bool {
    var nm: u8[>..] = [];
    sm_fmt_name(nm, node_arg(n, 1));
    if hc_find_fmt(nm) >= 0 { return hc_fail(n, str("duplicate \"log_format\" name \"", node_arg(n, 1), "\"")); }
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
        if !sm_cv(n, node_arg(n, s), cv) { return false; }
        s++;
    }
    all.n = hc_ops.len - all.start;
    hc_fmts.push(HFmt { name: hs_add(nm), cv: all, escape: escape });
    return true;
}

// access_log path format [buffer=size] [gzip[=level]] [flush=time] [if=condition] | off (ngx_stream_log_set_log)
fn sm_access_log(n: i64, S: SSrv&) -> bool {
    var L .= hc_locs[S.loc];
    if !S.seen_alog { S.seen_alog = true; L.alog_start = hc_alogs.len; L.alog_n = 0; L.alog_off = false; }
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
    if node_nargs(n) < 2 { return hc_fail(n, "log format is not specified"); }
    var fnm: u8[>..] = [];
    sm_fmt_name(fnm, node_arg(n, 2));
    let fmt = hc_find_fmt(fnm);
    if fmt < 0 { return hc_fail(n, str("unknown log format \"", node_arg(n, 2), "\"")); }
    var a = ALog { file: -1, fmt: fmt, cond: CVal {}, has_cond: false, syslog: sidx };
    if sidx < 0 && vpath {
        let full = if v.len > 0 && v[0] == '/' { str(v) } else { str(hc_prefix, v) };
        if !sm_cv(n, full, a.pcv) { return false; }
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
            if !sm_cv(n, p[3..], a.cond) { return false; }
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

// limit_conn zone number;
fn sm_limit_conn(n: i64, S: SSrv&) -> bool {
    var L .= hc_locs[S.loc];
    var zn: u8[>..] = [];
    zn.append(node_arg(n, 1));
    let zi = lz_add(n, zn, 0, LZ_SCONN);
    if zi < 0 { return false; }
    if !S.seen_lc { S.seen_lc = true; L.lc_start = lz_limits.len; L.lc_n = 0; }
    for k in L.lc_n { if lz_limits[L.lc_start + k].zone == zi { return hc_dir_fail(n, "is duplicate"); } }
    let v = node_arg(n, 2);
    let num = ngx_atoi(v);
    if num <= 0 { return hc_fail(n, str("invalid number of connections \"", v, "\"")); }
    if num > 65535 { return hc_fail(n, "connection limit must be less 65536"); }
    lz_limits.push(LzLimit { zone: zi, conn: num });
    L.lc_n++;
    return true;
}

fn sm_realip(n: i64, S: SSrv&) -> bool {
    if !S.seen_rip { S.seen_rip = true; S.rip_start = sm_cidrs.len; S.rip_n = 0; }
    var v: u8[>..] = [];
    v.append(node_arg(n, 1));
    var c = Cidr {};
    if v[..] == "unix:" { c.fam = 1; }
    else {
        let rc = in_ptocidr(v, c);
        if rc == -1 {
            var raw: u8[>..] = [];
            let cnt = uio_resolve_all(v, raw) as i64;
            if cnt <= 0 || raw.len < cnt * 24 { return hc_fail(n, str("host not found in set_real_ip_from \"", v, "\"")); }
            for k in cnt {
                var ga = GAddr {};
                if !in_addr_unpack(raw[k * 24..(k + 1) * 24], ga) { continue; }
                if ga.fam == 4 {
                    sm_cidrs.push(Cidr { fam: 4, addr: ga.v4, mask: 0xffffffff });
                    S.rip_n++;
                } else if ga.fam == 6 {
                    var c6 = Cidr { fam: 6, a6: ga.v6 };
                    for b in 16 { c6.m6[b] = 0xff; }
                    sm_cidrs.push(c6);
                    S.rip_n++;
                }
            }
            return true;
        } else if rc == 1 { hc_warn(n, str("low address bits of ", v, " are meaningless")); }
    }
    sm_cidrs.push(c);
    S.rip_n++;
    return true;
}

// listen address:port [udp] [proxy_protocol] [backlog=n] [reuseport] ... (ngx_stream_core_listen)
fn sm_listen(n: i64, si: i64) -> bool {
    var v: u8[>..] = [];
    v.append(node_arg(n, 1));
    var addrs: u32[>..<] = [];
    var port: i64 = 0;
    var last_port: i64 = 0;
    var bad: u8[..40] = [];
    if hc_has_prefix(v, "unix:") {
        if v.len == 5 { bad.append("no host"); } else { addrs.push(hc_xaddr_unix(v[5..])); }
    } else if v.len > 0 && v[0] == '[' {
        let rb = position(v, ']');
        var a6: u8[16] = [0; 16];
        if rb < 0 || !in6_addr(v[1..if rb < 0 { 1 } else { rb }], a6) { bad.append("invalid IPv6 address"); }
        else {
            if rb + 1 >= v.len { bad.clear(); bad.append("no port"); }
            else if v[rb + 1] != ':' || !hc_parse_port_range(v[rb + 2..], port, last_port) { bad.clear(); bad.append("invalid port"); }
            addrs.push(hc_xaddr6(a6));
        }
    } else {
        let colon = position(v, ':');
        if colon >= 0 {
            if !hc_parse_port_range(v[colon + 1..], port, last_port) { bad.append("invalid port"); }
            let host = v[..colon];
            if host.len == 0 { bad.clear(); bad.append("no host"); }
            else if host == "*" { addrs.push(0); }
            else {
                let a4 = in_addr(host);
                if a4 != 0xffffffff {
                    addrs.push(a4);
                } else {
                    var raw: u8[>..] = [];
                    let cnt = uio_resolve_all(host, raw) as i64;
                    if cnt <= 0 || raw.len < cnt * 24 {
                        bad.clear(); bad.append("host not found");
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
                        if addrs.len == 0 { bad.clear(); bad.append("host not found"); }
                    }
                }
            }
        } else {
            let dash = position(v, '-');
            if dash >= 0 {
                let a = ngx_atoi(v[..dash]);
                let b = ngx_atoi(v[dash + 1..]);
                if a != -1 && b != -1 {
                    if a < 1 || a > 65535 || b < 1 || b > 65535 || a > b { bad.append("invalid port"); }
                    else { port = a; last_port = b; addrs.push(0); }
                } else {
                    bad.append("no port");
                }
            } else {
                port = ngx_atoi(v);
                last_port = port;
                if port < 1 || port > 65535 { bad.append(if port == -1 { "no port" } else { "invalid port" }); }
                else { addrs.push(0); }
            }
        }
    }
    if bad.len > 0 { return hc_fail(n, str(bad, " in \"", v, "\" of the \"listen\" directive")); }
    sm_srvs[si].has_listen = true;
    var l = SListen { srv: si, addr: 0, port: port, udp: false, pp: false, def: false, text: HStr {}, node: n };
    var has_backlog = false;
    for i in 2..node_nargs(n) + 1 {
        var a: u8[>..] = [];
        a.append(node_arg(n, i));
        if a[..] == "default_server" { l.def = true; continue; }
        if a[..] == "udp" { l.udp = true; continue; }
        if a[..] == "bind" { l.bind = true; continue; }
        if a[..] == "deferred" || a[..] == "multipath" { continue; }
        if hc_has_prefix(a, "setfib=") || hc_has_prefix(a, "fastopen=") || hc_has_prefix(a, "accept_filter=") { continue; }
        if hc_has_prefix(a, "backlog=") {
            l.backlog = ngx_atoi(a[8..]);
            if l.backlog == -1 || l.backlog == 0 { return hc_fail(n, str("invalid backlog \"", a, "\"")); }
            has_backlog = true;
            continue;
        }
        if hc_has_prefix(a, "rcvbuf=") {
            if ngx_parse_size(a[7..]) == -1 { return hc_fail(n, str("invalid rcvbuf \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "sndbuf=") {
            if ngx_parse_size(a[7..]) == -1 { return hc_fail(n, str("invalid sndbuf \"", a, "\"")); }
            continue;
        }
        if hc_has_prefix(a, "ipv6only=") {
            let iv = a[9..];
            if iv == "on" { l.v6only = true; l.v6only_set = true; continue; }
            if iv == "off" { l.v6only = false; l.v6only_set = true; continue; }
            return hc_fail(n, str("invalid ipv6only flags \"", iv, "\""));
        }
        if a[..] == "reuseport" { l.reuseport = true; continue; }
        if a[..] == "ssl" { l.ssl = true; continue; }
        if hc_has_prefix(a, "so_keepalive=") { l.so_keepalive = !(a[13..] == "off"); continue; }
        if a[..] == "proxy_protocol" { l.pp = true; continue; }
        return hc_fail(n, str("invalid parameter \"", a, "\""));
    }
    if l.udp {
        if has_backlog { return hc_fail(n, "\"backlog\" parameter is incompatible with \"udp\""); }
        if l.ssl { return hc_fail(n, "\"ssl\" parameter is incompatible with \"udp\""); }
        if l.so_keepalive { return hc_fail(n, "\"so_keepalive\" parameter is incompatible with \"udp\""); }
        if l.pp { return hc_fail(n, "\"proxy_protocol\" parameter is incompatible with \"udp\""); }
        if addrs.len > 0 && hc_is_unix(addrs[0]) { return hc_fail(n, "udp listen on unix domain socket is not supported"); }
    }
    for cur_addr in addrs {
        for pt in port..last_port + 1 {
            var cur = l;
            cur.addr = cur_addr;
            cur.port = pt;
            var text: u8[>..] = [];
            hc_addr_text(text, cur_addr, pt);
            cur.text = hs_add(text);
            for &o in sm_listens {
                if o.addr != cur_addr || o.port != pt || o.udp != cur.udp { continue; }
                if o.srv == si { return hc_fail(n, str("a duplicate listen ", text)); }
                if o.def && cur.def { return hc_fail(n, str("a duplicate default server for ", text)); }
            }
            sm_listens.push(cur);
        }
    }
    return true;
}

// upstream name { ... }: the http block compiler, then the stream rule that every server names a port.
fn sm_upstream(n: i64) -> bool {
    let before = up_srvs.len;
    if !up_block(n) { return false; }
    for k in before..up_srvs.len {
        let s = up_srvs[k];
        var u = UpUrl {};
        var url: u8[>..] = [];
        url.append(hs(s.url));
        if !up_parse_url(url, false, u) { return hc_fail(s.node, str(u.err, " in upstream \"", url, "\"")); }
        if !u.unix && u.no_port && s.service.len == 0 { return hc_fail(s.node, str("no port in upstream \"", url, "\"")); }
    }
    if up_srvs.len == before { return hc_fail_end(n, "no servers are inside upstream"); }
    return true;
}

// proxy_pass address | $variable
fn sm_proxy_pass(n: i64, S: SSrv&) -> bool {
    if S.px_set { return hc_dir_fail(n, "is duplicate"); }
    S.px_set = true;
    S.handler = SH_PROXY;
    var v: u8[>..] = [];
    v.append(node_arg(n, 1));
    var cv = CVal {};
    if !sm_cv(n, v, cv) { return false; }
    if cv_has_vars(cv) { S.px_cv = cv; S.px_var = true; return true; }
    var u = UpUrl {};
    if !up_parse_url(v, false, u) { return hc_fail(n, str(u.err, " in upstream \"", v, "\"")); }
    let ub = up_add(n, u, false);
    if ub < 0 { return false; }
    S.px_ub = ub;
    return true;
}

// proxy_bind address [transparent] | off
fn sm_proxy_bind(n: i64, S: SSrv&) -> bool {
    if S.bind != -1 { return hc_dir_fail(n, "is duplicate"); }
    var v: u8[>..] = [];
    v.append(node_arg(n, 1));
    if node_nargs(n) == 1 && v[..] == "off" { S.bind = 0; return true; }
    var cv = CVal {};
    if !sm_cv(n, v, cv) { return false; }
    if !cv_has_vars(cv) {
        var ga = GAddr {};
        if !in_parse_addr_port(v, ga) { return hc_fail(n, str("invalid address \"", v, "\"")); }
    }
    S.bind = 1;
    S.bind_cv = cv;
    if node_nargs(n) > 1 {
        if node_arg(n, 2) == "transparent" { S.bind_transparent = true; }
        else { return hc_fail(n, str("invalid parameter \"", node_arg(n, 2), "\"")); }
    }
    return true;
}

fn sm_rate(n: i64, cv: CVal&, has: i64&) -> bool {
    if has != -1 { return hc_dir_fail(n, "is duplicate"); }
    var v: u8[>..] = [];
    v.append(node_arg(n, 1));
    if !sm_cv(n, v, cv) { return false; }
    if !cv_has_vars(cv) && ngx_parse_size(v) == -1 { return hc_fail(n, str("invalid value \"", v, "\"")); }
    has = 1;
    return true;
}

// ngx_conf_set_*_slot: "is duplicate" when the block already set the value.
fn sm_msec(n: i64, out: i64&) -> bool {
    if out != -1 { return hc_dir_fail(n, "is duplicate"); }
    out = ngx_parse_time(node_arg(n, 1), false);
    if out < 0 { out = -1; return hc_fail(n, str("\"", node_name(n), "\" directive invalid value")); }
    return true;
}
fn sm_size(n: i64, out: i64&) -> bool {
    if out != -1 { return hc_dir_fail(n, "is duplicate"); }
    out = ngx_parse_size(node_arg(n, 1));
    if out < 0 { out = -1; return hc_fail(n, str("\"", node_name(n), "\" directive invalid value")); }
    return true;
}
fn sm_num(n: i64, out: i64&) -> bool {
    if out != -1 { return hc_dir_fail(n, "is duplicate"); }
    out = ngx_atoi(node_arg(n, 1));
    if out < 0 { out = -1; return hc_fail(n, "invalid number"); }
    return true;
}
fn sm_onoff(n: i64, out: i64&) -> bool {
    if out != -1 { return hc_dir_fail(n, "is duplicate"); }
    let v = node_arg(n, 1);
    if lower_eq(v, "on") { out = 1; }
    else if lower_eq(v, "off") { out = 0; }
    else { return hc_fail(n, str("invalid value \"", v, "\" in \"", node_name(n), "\" directive, it must be \"on\" or \"off\"")); }
    return true;
}

// set $variable value;
fn sm_set(n: i64, S: SSrv&) -> bool {
    let v1 = node_arg(n, 1);
    if v1.len == 0 || v1[0] != '$' { return hc_fail(n, str("invalid variable name \"", v1, "\"")); }
    var low: u8[>..] = [];
    for ch in v1[1..] { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
    if low.len == 0 { return hc_fail(n, "invalid variable name \"$\""); }
    if hc_var_key(low) != 0 { return hc_fail(n, str("the duplicate \"", v1[1..], "\" variable")); }
    let op = hc_var_op(low);
    hc_uvars[op.a].declared = true;
    var cv = CVal {};
    if !sm_cv(n, node_arg(n, 2), cv) { return false; }
    if S.set_n == 0 { S.set_start = sm_sets.len; }
    sm_sets.push(SSet { uvar: op.a, val: cv });
    S.set_n++;
    return true;
}

// One directive of stream{} (si 0) or of a server{} block.
fn sm_directive(n: i64, si: i64) -> bool {
    var S .= sm_srvs[si];
    var nm: u8[..48] = [];
    nm.append(node_name(n));
    let name = nm[..];
    if name == "listen" { return sm_listen(n, si); }
    if name == "server_name" { return sm_server_name(n, si); }
    if tl_is_directive(name) { return tl_apply(n, S.tls, TM_STREAM); }
    if name == "variables_hash_max_size" || name == "variables_hash_bucket_size" || name == "server_names_hash_max_size"
        || name == "server_names_hash_bucket_size" || name == "map_hash_max_size" || name == "map_hash_bucket_size" { return true; }
    if name == "error_log" {
        var head = hc_locs[S.loc].errlog;
        let ok = hc_error_log(n, head, !S.seen_errlog);
        hc_locs[S.loc].errlog = head;
        S.seen_errlog = true;
        return ok;
    }
    if name == "resolver" {
        if S.seen_rs { return hc_dir_fail(n, "is duplicate"); }
        S.seen_rs = true;
        var rs: i64 = -1;
        if !up_resolver(n, rs) { return false; }
        hc_locs[S.loc].rs = rs;
        return true;
    }
    if name == "resolver_timeout" {
        if S.seen_rst { return hc_dir_fail(n, "is duplicate"); }
        S.seen_rst = true;
        hc_locs[S.loc].rs_timeout = ngx_parse_time(node_arg(n, 1), false);
        return true;
    }
    if name == "proxy_protocol_timeout" { return sm_msec(n, S.pp_timeout); }
    if name == "tcp_nodelay" { return sm_onoff(n, S.tcp_nodelay); }
    if name == "preread_buffer_size" { return sm_size(n, S.preread_buf); }
    if name == "preread_timeout" { return sm_msec(n, S.preread_timeout); }
    if name == "map" { return mp_block(n); }
    if name == "geo" { return geo_block(n); }
    if name == "split_clients" { return sc_block(n); }
    if name == "limit_conn_zone" { return lz_zone(n, LZ_SCONN); }
    if name == "limit_conn" { return sm_limit_conn(n, S); }
    if name == "limit_conn_log_level" {
        if S.seen_lcl { return hc_dir_fail(n, "is duplicate"); }
        S.seen_lcl = true;
        let v = node_arg(n, 1);
        var lv = 4;
        if lower_eq(v, "info") { lv = 7; } else if lower_eq(v, "notice") { lv = 6; } else if lower_eq(v, "warn") { lv = 5; }
        else if !lower_eq(v, "error") { return hc_fail(n, str("invalid value \"", v, "\"")); }
        hc_locs[S.loc].lc_level = lv;
        return true;
    }
    if name == "limit_conn_dry_run" {
        if S.seen_lcd { return hc_dir_fail(n, "is duplicate"); }
        S.seen_lcd = true;
        hc_locs[S.loc].lc_dry = sm_flag(n) == 1;
        return true;
    }
    if name == "log_format" { return sm_log_format(n); }
    if name == "access_log" { return sm_access_log(n, S); }
    if name == "open_log_file_cache" { return hc_open_log_file_cache(n, hc_locs[S.loc]); }
    if name == "allow" || name == "deny" { S.seen_ac = true; return ac_rule(n, S.loc); }
    if name == "set_real_ip_from" { return sm_realip(n, S); }
    if name == "upstream" { return sm_upstream(n); }
    if name == "return" {
        if !sm_cv(n, node_arg(n, 1), S.ret) { return false; }
        S.handler = SH_RETURN;
        return true;
    }
    if name == "set" { return sm_set(n, S); }
    if name == "ssl_preread" { return sm_onoff(n, S.ssl_preread); }
    if name == "proxy_ssl" { return sm_onoff(n, S.px_ssl); }
    if hc_has_prefix(name, "proxy_") && tu_is_directive(name[6..]) {
        if S.tu < 0 { S.tu = tu_own(-1); }
        return tu_apply(n, S.tu, name[6..]);
    }
    if name == "proxy_pass" { return sm_proxy_pass(n, S); }
    if name == "pass" { return sm_pass(n, S); }
    if name == "proxy_bind" { return sm_proxy_bind(n, S); }
    if name == "proxy_socket_keepalive" { return sm_onoff(n, S.so_keepalive); }
    if name == "proxy_connect_timeout" { return sm_msec(n, S.connect_timeout); }
    if name == "proxy_timeout" { return sm_msec(n, S.timeout); }
    if name == "proxy_buffer_size" { return sm_size(n, S.buffer_size); }
    if name == "proxy_downstream_buffer" || name == "proxy_upstream_buffer" {
        hc_warn(n, str("\"", name, "\" directive is obsolete, use the \"proxy_buffer_size\" directive instead"));
        if S.buffer_size != -1 { return hc_dir_fail(n, "is duplicate"); }
        S.buffer_size = ngx_parse_size(node_arg(n, 1));
        return true;
    }
    if name == "proxy_upload_rate" { return sm_rate(n, S.up_rate, S.has_up_rate); }
    if name == "proxy_download_rate" { return sm_rate(n, S.down_rate, S.has_down_rate); }
    if name == "proxy_requests" { return sm_num(n, S.requests); }
    if name == "proxy_responses" { return sm_num(n, S.responses); }
    if name == "proxy_next_upstream" { return sm_onoff(n, S.next_upstream); }
    if name == "proxy_next_upstream_tries" { return sm_num(n, S.next_tries); }
    if name == "proxy_next_upstream_timeout" { return sm_msec(n, S.next_timeout); }
    if name == "proxy_protocol" { return sm_onoff(n, S.px_pp); }
    if name == "proxy_half_close" { return sm_onoff(n, S.half_close); }
    return hc_unsupported(n);
}

fn sm_inherit(v: i64&, parent: i64, def: i64) { if v == -1 { v = if parent != -1 { parent } else { def }; } }

// The merge_srv_conf steps of server si from stream{} (sm_srvs[0], already merged with the defaults).
fn sm_merge(si: i64) {
    let M = sm_srvs[0];
    var S .= sm_srvs[si];
    sm_inherit(S.tcp_nodelay, M.tcp_nodelay, 1);
    sm_inherit(S.preread_buf, M.preread_buf, 16384);
    sm_inherit(S.preread_timeout, M.preread_timeout, 30000);
    sm_inherit(S.pp_timeout, M.pp_timeout, 30000);
    sm_inherit(S.connect_timeout, M.connect_timeout, 60000);
    sm_inherit(S.timeout, M.timeout, 600000);
    sm_inherit(S.buffer_size, M.buffer_size, 16384);
    sm_inherit(S.next_timeout, M.next_timeout, 0);
    sm_inherit(S.requests, M.requests, 0);
    sm_inherit(S.responses, M.responses, SM_MAX_I32);
    sm_inherit(S.next_tries, M.next_tries, 0);
    sm_inherit(S.next_upstream, M.next_upstream, 1);
    sm_inherit(S.px_pp, M.px_pp, 0);
    sm_inherit(S.half_close, M.half_close, 0);
    sm_inherit(S.so_keepalive, M.so_keepalive, 0);
    sm_inherit(S.ssl_preread, M.ssl_preread, 0);
    sm_inherit(S.px_ssl, M.px_ssl, 0);
    if si > 0 && M.tu >= 0 { if S.tu < 0 { S.tu = M.tu; } else { tu_merge(S.tu, M.tu); } }
    if S.has_up_rate == -1 { S.has_up_rate = if M.has_up_rate == 1 { 1 } else { 0 }; S.up_rate = M.up_rate; }
    if S.has_down_rate == -1 { S.has_down_rate = if M.has_down_rate == 1 { 1 } else { 0 }; S.down_rate = M.down_rate; }
    if S.bind == -1 { S.bind = if M.bind == -1 { 0 } else { M.bind }; S.bind_cv = M.bind_cv; S.bind_transparent = M.bind_transparent; }
    if si == 0 { return; }
    if !S.seen_rip { S.rip_start = M.rip_start; S.rip_n = M.rip_n; }
    let P = hc_locs[M.loc];
    var L .= hc_locs[S.loc];
    if !S.seen_errlog { L.errlog = P.errlog; }
    if !S.seen_alog { L.alog_start = P.alog_start; L.alog_n = P.alog_n; L.alog_off = P.alog_off; L.alog_set = P.alog_set; }
    if !S.seen_ac { L.ac_start = P.ac_start; L.ac_n = P.ac_n; }
    if !S.seen_lc { L.lc_start = P.lc_start; L.lc_n = P.lc_n; }
    if !S.seen_lcl { L.lc_level = P.lc_level; }
    if !S.seen_lcd { L.lc_dry = P.lc_dry; }
    if !S.seen_rs { L.rs = P.rs; }
    if !S.seen_rst { L.rs_timeout = P.rs_timeout; }
    if L.olc == -1 && L.olc_max == 0 { L.olc = P.olc; L.olc_max = P.olc_max; L.olc_inactive = P.olc_inactive; L.olc_min_uses = P.olc_min_uses; L.olc_valid = P.olc_valid; }
}

fn sm_new_loc(node: i64, errlog: i64) -> i64 {
    var l = HLoc {};
    l.node = node;
    l.errlog = errlog;
    l.alog_off = false;
    hc_locs.push(l);
    return hc_locs.len - 1;
}

// The listening sockets: one per address, port and transport; the default server of an address is the first
// "default_server" listen, else the first listen.
fn sm_sockets() {
    for &l, i in sm_listens {
        var first = true;
        for k in i { let o .= sm_listens[k]; if o.addr == l.addr && o.port == l.port && o.udp == l.udp { first = false; } }
        if !first { continue; }
        var owner = i;
        var backlog = l.backlog;
        var reuseport = l.reuseport;
        var v6only = l.v6only;
        for k in i..sm_listens.len {
            let o .= sm_listens[k];
            if o.addr != l.addr || o.port != l.port || o.udp != l.udp { continue; }
            if o.def && !sm_listens[owner].def { owner = k; }
            if o.backlog != 511 { backlog = o.backlog; }
            if o.reuseport { reuseport = true; }
            if o.v6only_set { v6only = o.v6only; }
            if o.pp { sm_listens[owner].pp = true; }
        }
        if l.pp { sm_listens[owner].pp = true; }
        hc_socks.push(HSock { addr: l.addr, port: l.port, fd: -1, backlog: backlog, n_addrs: 0, first_addr: 0, stream: owner, udp: l.udp,
                              reuseport: reuseport, v6only: v6only, wildcard: hc_is_wild(l.addr) });
    }
}

// Compiles stream{}. main_log: the head of the main error_log chain. false with hc_err set.
fn stream_compile(main_log: i64) -> bool {
    sm_srvs.clear(); sm_listens.clear(); sm_sets.clear(); sm_cidrs.clear(); sm_names.clear(); sm_socknames.clear(); sm_snames.clear();
    sm_node = -1;
    sm_nvars = 0;
    for i in nodes.len { if nodes[i].parent == -1 && node_name(i) == "stream" { sm_node = i; } }
    if sm_node < 0 { return true; }
    hc_var_ns = 1;
    hc_uv_base = hc_uvars.len;
    sm_uv0 = hc_uvars.len;
    sm_op0 = hc_ops.len;
    up_scope = up_blocks.len;
    sm_ub0 = up_blocks.len;
    let ok = sm_compile_body(main_log);
    sm_nvars = hc_uvars.len - sm_uv0;
    hc_var_ns = 0;
    hc_uv_base = 0;
    up_scope = 0;
    return ok;
}

fn sm_compile_body(main_log: i64) -> bool {
    sm_srvs.push(SSrv { node: sm_node, loc: sm_new_loc(sm_node, main_log), tls: tl_new() });
    var i = sm_node + 1;
    while i < nodes.len && nodes[i].parent >= sm_node {
        if nodes[i].parent != sm_node { i++; continue; }
        if nodes[i].is_block && node_name(i) == "server" {
            sm_srvs.push(SSrv { node: i, loc: sm_new_loc(i, main_log), tls: tl_new() });
            let si = sm_srvs.len - 1;
            var k = i + 1;
            while k < nodes.len && nodes[k].parent >= i {
                if nodes[k].parent == i { if !sm_directive(k, si) { return false; } }
                k++;
            }
            if !sm_srvs[si].has_listen {
                hc_err.clear();
                format(hc_err, "no \"listen\" is defined for server in ", conf_files[nodes[i].file][..], ":", nodes[i].line);
                return false;
            }
            i = k;
            continue;
        }
        if !sm_directive(i, 0) { return false; }
        i++;
    }
    sm_merge(0);
    for si in 1..sm_srvs.len { sm_merge(si); }
    if !lz_finish() { return false; }
    up_main_loc = sm_srvs[0].loc;
    let upok = up_finish_from(sm_ub0, true);
    up_main_loc = 0;
    if !upok { return false; }
    // ngx_stream_variables_init_vars
    for k in sm_uv0..hc_uvars.len {
        let u = hc_uvars[k];
        if !u.declared && u.fb_kind == 0 {
            hc_err.clear();
            format(hc_err, "unknown \"", hs(u.name), "\" variable");
            return false;
        }
    }
    for k in sm_op0..hc_ops.len {
        var o .= hc_ops[k];
        if o.kind != V_USER { continue; }
        let u = hc_uvars[o.a];
        if u.declared { continue; }
        o.kind = u.fb_kind; o.a = u.fb_a; o.b = u.fb_b;
    }
    sm_sockets();
    sm_build_names();
    return sm_ssl_finish();
}

// server_name (ngx_stream_core_server_name): names of server si, as the http ones; $server_name is the first.
fn sm_server_name(n: i64, si: i64) -> bool {
    var S .= sm_srvs[si];
    for i in 1..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        let ch = if v.len > 0 { v[0] } else { 0 };
        if (ch == '*' && (v.len < 3 || v[1] != '.')) || (ch == '.' && v.len < 2) {
            return hc_fail(n, str("server name \"", v, "\" is invalid"));
        }
        if position(v, '/') >= 0 { hc_warn(n, str("server name \"", v, "\" has suspicious symbols")); }
        var name: u8[>..] = [];
        if lower_eq(v, "$hostname") { name.append(hc_hostname); } else { name.append(v); }
        if ch != '~' {
            for k in name.len { if name[k] >= 'A' && name[k] <= 'Z' { name[k] += 32; } }
            if !S.has_name { S.has_name = true; S.name = hs_add(if name.len > 0 && name[0] == '.' { name[1..] } else { name[..] }); }
            if name.len > 0 && name[0] == '.' {
                sm_names.push(HName { srv: si, name: hs_add(name[1..]), kind: 0, regex: 0, ncap: 0 });
                sm_names.push(HName { srv: si, name: hs_add(name), kind: 1, regex: 0, ncap: 0 });
            } else if name.len > 1 && name[0] == '*' {
                sm_names.push(HName { srv: si, name: hs_add(name[1..]), kind: 1, regex: 0, ncap: 0 });
            } else if name.len > 1 && name[name.len - 1] == '*' && name[name.len - 2] == '.' {
                sm_names.push(HName { srv: si, name: hs_add(name[..name.len - 1]), kind: 2, regex: 0, ncap: 0 });
            } else {
                sm_names.push(HName { srv: si, name: hs_add(name), kind: 0, regex: 0, ncap: 0 });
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
        if !S.has_name { S.has_name = true; S.name = hs_add(v); }
        sm_names.push(HName { srv: si, name: hs_add(pat), kind: 3, regex: h, ncap: ncap });
    }
    return true;
}

// The names of the servers of each stream socket (ngx_stream_add_addresses / ngx_stream_server_names): the first
// server to claim a name on an address keeps it; a server without server_name answers to "".
fn sm_build_names() {
    sm_socknames.clear();
    sm_snames.clear();
    for &sk, k in hc_socks {
        if sk.stream < 0 { continue; }
        let l0 = sm_listens[sk.stream];
        var e = SSockNames { sock: k, start: sm_snames.len, n: 0, has_regex: false };
        for &l in sm_listens {
            if l.addr != l0.addr || l.port != l0.port || l.udp != l0.udp { continue; }
            var any = false;
            for &nm in sm_names {
                if nm.srv != l.srv { continue; }
                any = true;
                var dup = false;
                for q in e.start..sm_snames.len {
                    let o .= sm_snames[q];
                    if o.kind == nm.kind && nm.kind != 3 && hs(o.name) == hs(nm.name) { dup = true; }
                }
                if dup { continue; }
                sm_snames.push(nm);
                if nm.kind == 3 { e.has_regex = true; }
            }
            if !any {
                var dup = false;
                for q in e.start..sm_snames.len { let o .= sm_snames[q]; if o.kind == 0 && o.name.len == 0 { dup = true; } }
                if !dup { sm_snames.push(HName { srv: l.srv, name: HStr {}, kind: 0, regex: 0, ncap: 0 }); }
            }
        }
        e.n = sm_snames.len - e.start;
        sm_socknames.push(e);
    }
}

// ngx_stream_ssl_merge_srv_conf for every server, then ngx_stream_ssl_init's check of "listen ... ssl".
fn sm_ssl_finish() -> bool {
    var dflt: i64 = -1;
    for si in 1..sm_srvs.len {
        if sm_srvs[si].px_ssl != 1 { continue; }
        if sm_srvs[si].tu < 0 { if dflt < 0 { dflt = tu_own(-1); } sm_srvs[si].tu = dflt; }
        if !tu_build(sm_srvs[si].tu, "proxy") { return false; }
    }
    for si in 1..sm_srvs.len {
        let ti = sm_srvs[si].tls;
        tl_merge(ti, sm_srvs[0].tls);
        tl_confs[ti].node = sm_srvs[si].node;
        tl_confs[ti].rs = hc_locs[sm_srvs[si].loc].rs;
        tl_confs[ti].rs_timeout = hc_locs[sm_srvs[si].loc].rs_timeout;
        let T = tl_confs[ti];
        var alpn: u8[>..] = [];
        for k in (if T.alpn_n > 0 { T.alpn_n } else { 0 }) {
            let p = hs(tl_strs[T.alpn_start + k]);
            alpn.push(p.len as u8);
            alpn.append(p);
        }
        if !tl_build(ti, TM_STREAM, "STREAM", alpn, T.alpn_n > 0) { return false; }
    }
    for &sk in hc_socks {
        if sk.stream < 0 || sk.udp { continue; }
        let l0 = sm_listens[sk.stream];
        var ssl = false;
        for &l in sm_listens { if l.addr == l0.addr && l.port == l0.port && !l.udp && l.ssl { ssl = true; } }
        if !ssl { continue; }
        let T .= tl_confs[sm_srvs[l0.srv].tls];
        if T.certs_n > 0 { continue; }
        if T.reject != 1 { return sm_ssl_nocert(l0.srv); }
        for &l in sm_listens {
            if l.addr != l0.addr || l.port != l0.port || l.udp { continue; }
            let S .= tl_confs[sm_srvs[l.srv].tls];
            if S.certs_n > 0 || S.reject == 1 { continue; }
            return sm_ssl_nocert(l.srv);
        }
    }
    return true;
}
fn sm_ssl_nocert(si: i64) -> bool {
    let n = sm_srvs[si].node;
    hc_err.clear();
    format(hc_err, "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in ", conf_files[nodes[n].file][..], ":", nodes[n].line);
    return false;
}

// pass address:port | $variable (ngx_stream_pass)
fn sm_pass(n: i64, S: SSrv&) -> bool {
    if S.pass_set { return hc_dir_fail(n, "is duplicate"); }
    S.pass_set = true;
    S.handler = SH_PASS;
    var v: u8[>..] = [];
    v.append(node_arg(n, 1));
    var cv = CVal {};
    if !sm_cv(n, v, cv) { return false; }
    if cv_has_vars(cv) { S.pass_cv = cv; S.pass_var = true; return true; }
    var u = InUrl {};
    if !in_parse_url(v, false, u) {
        if u.err[..] == "invalid port" { return hc_fail(n, str("invalid port in \"", v, "\" of the \"pass\" directive")); }
        return hc_dir_fail(n, "has no addresses");
    }
    if u.no_port { return hc_dir_fail(n, "has no port"); }
    if u.fam == 4 {
        S.pass_fam = 4;
        S.pass_addr = u.v4;
        S.pass_port = u.port;
        return true;
    }
    if u.fam == 6 {
        S.pass_fam = 6;
        S.pass_a6 = u.v6;
        S.pass_port = u.port;
        return true;
    }
    if u.fam == 0 {
        var raw: u8[>..] = [];
        let cnt = uio_resolve_all(v[u.h_start..u.h_end], raw) as i64;
        var ga = GAddr {};
        if cnt > 0 && raw.len >= 24 && in_addr_unpack(raw[..24], ga) && (ga.fam == 4 || ga.fam == 6) {
            S.pass_fam = ga.fam;
            S.pass_addr = ga.v4;
            S.pass_a6 = ga.v6;
            S.pass_port = u.port;
            return true;
        }
    }
    return hc_dir_fail(n, "has no addresses");
}
