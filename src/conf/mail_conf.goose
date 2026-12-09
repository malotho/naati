// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The mail{} configuration (ngx_mail.c, ngx_mail_core_module.c and the protocol, auth_http, proxy and realip
// modules): compiled after http{}; its listening sockets join hc_socks (HSock.mail is the MListen index).
import std;
import core.sys;
import http.hsys;
import conf.parse;
import conf.values;
import conf.inet;
import conf.http_conf;
import conf.http_compile;
import tls.tconf;
import conf.http_upstream;

let MP_POP3 = 1;
let MP_IMAP = 2;
let MP_SMTP = 3;

let MA_PLAIN_EN = 0x02;
let MA_LOGIN_EN = 0x04;
let MA_APOP_EN = 0x08;
let MA_CRAM_EN = 0x10;
let MA_EXT_EN = 0x20;
let MA_NONE_EN = 0x40;

struct MSrv {
    node: i64 = -1, proto: i64 = 0, has_listen: bool = false,
    timeout: i64 = -1, max_errors: i64 = -1, name: HStr = HStr {}, errlog: i64 = -1,
    ah_set: bool = false, ah_fam: i64 = 4, ah_addr: u32 = 0, ah_addr6: u8[16] = [0; 16], ah_port: i64 = 80,
    ah_host: HStr = HStr {}, ah_uri: HStr = HStr {},
    ah_name: HStr = HStr {}, ah_timeout: i64 = -1, ah_hdr: HStr = HStr {},
    px_buffer: i64 = -1, px_timeout: i64 = -1, pass_err: i64 = -1, xclient: i64 = -1, px_smtp_auth: i64 = -1, px_pp: i64 = -1,
    imap_buf: i64 = -1, imap_auth: i64 = 0, imap_caps: HStr = HStr {},
    pop3_auth: i64 = 0, pop3_caps: HStr = HStr {},
    smtp_buf: i64 = -1, smtp_delay: i64 = -1, smtp_auth: i64 = 0, smtp_caps: HStr = HStr {},
    rip_start: i64 = 0, rip_n: i64 = 0,
    rs: i64 = -2, rs_timeout: i64 = -1,           // resolver (rs_confs, -1 off), resolver_timeout
    // built by the merge
    imap_cap: HStr = HStr {}, pop3_cap: HStr = HStr {}, pop3_auth_cap: HStr = HStr {},
    smtp_greeting: HStr = HStr {}, smtp_srvname: HStr = HStr {}, smtp_cap: HStr = HStr {},
    // ngx_mail_ssl_module: settings (tl_confs), starttls (0 off, 1 on, 2 only), the "listen ... ssl" of this server
    // (node, -1 none); the capabilities offered with STARTTLS and with "starttls only"
    tls: i64 = -1, starttls: i64 = 0, ssl_listen: i64 = -1, starttls_node: i64 = -1, ah_pass_cert: bool = false,
    imap_cap_tls: HStr = HStr {}, imap_cap_only: HStr = HStr {}, pop3_cap_tls: HStr = HStr {}, pop3_cap_only: HStr = HStr {},
    smtp_cap_tls: HStr = HStr {}, smtp_cap_only: HStr = HStr {},
}
struct MListen { srv: i64, pp: bool, text: HStr, addr: u32, port: i64, ssl: bool = false, v6only: bool = true }
struct MSeen { imap_auth: bool = false, pop3_auth: bool = false, smtp_auth: bool = false, imap_caps: bool = false,
               pop3_caps: bool = false, smtp_caps: bool = false, hdr: bool = false, errlog: bool = false, rip: bool = false,
               starttls: bool = false }

var ml_srvs: MSrv[>..<] = [];
var ml_listens: MListen[>..<] = [];
var ml_cidrs: Cidr[>..<] = [];

fn mc_flag(n: i64) -> i64 { return if lower_eq(node_arg(n, 1), "on") { 1 } else { 0 }; }

// ngx_conf_set_bitmask_slot over (name, bit) pairs.
fn mc_bitmask(n: i64, names: const u8[:][:], bits: const i64[:], mask: i64&) -> bool {
    for i in 1..node_nargs(n) + 1 {
        var v: u8[..64] = [];
        let a = node_arg(n, i);
        v.append(a[..if a.len > 64 { 64 } else { a.len }]);
        var found = false;
        for nm, k in names {
            if a.len == nm.len && lower_eq(a, nm) {
                if (mask & bits[k]) != 0 { hc_warn(n, str("duplicate value \"", v, "\"")); }
                else { mask |= bits[k]; }
                found = true;
                break;
            }
        }
        if !found { return hc_fail(n, str("invalid value \"", v, "\"")); }
    }
    return true;
}

// ngx_mail_capabilities: the words joined by '\n' after the ones already there.
fn mc_caps(n: i64, cur: HStr, fresh: bool) -> HStr {
    var t: u8[>..] = [];
    if !fresh && cur.len > 0 { t.append(hs(cur)); }
    for i in 1..node_nargs(n) + 1 {
        if t.len > 0 { t.push(10); }
        t.append(node_arg(n, i));
    }
    return hs_add(t);
}

fn mc_auth_http(n: i64, S: MSrv&) -> bool {
    var url: u8[>..] = [];
    url.append(node_arg(n, 1));
    var u = url[..];
    if u.len >= 7 && lower_eq(u[..7], "http://") { u = u[7..]; }
    var uu: u8[>..] = [];
    uu.append(u);
    if uu.len >= 5 && lower_eq(uu[..5], "unix:") { return hc_fail(n, str("unix-domain auth_http \"", uu, "\" is not supported by this build yet")); }
    var iu = InUrl {};
    if !in_parse_url(uu, true, iu) { return hc_fail(n, str(iu.err, " in auth_http \"", uu, "\"")); }
    let host = uu[iu.h_start..iu.h_end];
    if host.len == 0 { return hc_fail(n, str("no host in auth_http \"", uu, "\"")); }
    let port = if iu.no_port { 80 } else { iu.port };
    var fam: i64 = 4;
    var addr: u32 = 0;
    var a6: u8[16] = [0; 16];
    if iu.fam == 4 {
        fam = 4;
        addr = iu.v4;
    } else if iu.fam == 6 {
        fam = 6;
        a6 = iu.v6;
    } else {
        var raw: u8[>..] = [];
        let cnt = uio_resolve_all(host, raw) as i64;
        if cnt <= 0 || raw.len < 24 { return hc_fail(n, str("host not found in auth_http \"", uu, "\"")); }
        var ga = GAddr {};
        if !in_addr_unpack(raw[..24], ga) || (ga.fam != 4 && ga.fam != 6) { return hc_fail(n, str("host not found in auth_http \"", uu, "\"")); }
        fam = ga.fam;
        addr = ga.v4;
        a6 = ga.v6;
    }
    S.ah_set = true;
    S.ah_fam = fam;
    S.ah_addr = addr;
    S.ah_addr6 = a6;
    S.ah_port = port;
    S.ah_host = hs_add(host);
    S.ah_uri = if iu.u_start < iu.u_end { hs_add(uu[iu.u_start..iu.u_end]) } else { hs_add("/") };
    var nm: u8[>..] = [];
    in_ntop_port(nm, fam, addr, a6, port);
    S.ah_name = hs_add(nm);
    return true;
}

fn mc_proto_of_port(port: i64) -> i64 {
    if port == 110 || port == 995 { return MP_POP3; }
    if port == 143 || port == 993 { return MP_IMAP; }
    if port == 25 || port == 465 || port == 587 { return MP_SMTP; }
    return 0;
}

fn mc_listen(n: i64, si: i64) -> bool {
    var v: u8[>..] = [];
    v.append(node_arg(n, 1));
    var addrs: u32[..64] = [];
    var port: i64 = 0;
    var bad: u8[..40] = [];
    if hc_has_prefix(v, "unix:") {
        if v.len == 5 { bad.append("no host"); } else { addrs.push(hc_xaddr_unix(v[5..])); }
    } else if v.len > 0 && v[0] == '[' {
        let rb = position(v, ']');
        var a6: u8[16] = [0; 16];
        if rb < 0 || !in6_addr(v[1..if rb < 0 { 1 } else { rb }], a6) { bad.append("invalid IPv6 address"); }
        else {
            port = if rb + 1 < v.len && v[rb + 1] == ':' { ngx_atoi(v[rb + 2..]) } else { -1 };
            if port < 1 || port > 65535 { bad.clear(); bad.append("invalid port"); }
            else { addrs.push(hc_xaddr6(a6)); }
        }
    } else {
        let colon = position(v, ':');
        if colon >= 0 {
            port = ngx_atoi(v[colon + 1..]);
            if port < 1 || port > 65535 { bad.append("invalid port"); }
            let host = v[..colon];
            if host.len == 0 { bad.clear(); bad.append("no host"); }
            else if host == "*" { addrs.push(0); }
            else {
                let a = in_addr(host);
                if a != 0xffffffff {
                    addrs.push(a);
                } else {
                    var raw: u8[>..] = [];
                    let cnt = uio_resolve_all(host, raw) as i64;
                    if cnt > 0 && raw.len >= cnt * 24 {
                        for k in cnt {
                            var ga = GAddr {};
                            if !in_addr_unpack(raw[k * 24..(k + 1) * 24], ga) { continue; }
                            var ra: u32 = 0;
                            if ga.fam == 4 { ra = ga.v4; }
                            else if ga.fam == 6 { ra = hc_xaddr6(ga.v6); }
                            else { continue; }
                            var seen_a = false;
                            for ea in addrs { if ea == ra { seen_a = true; break; } }
                            if !seen_a && addrs.len < 64 { addrs.push(ra); }
                        }
                    }
                    if addrs.len == 0 { bad.clear(); bad.append("host not found"); }
                }
            }
        } else {
            port = ngx_atoi(v);
            if port < 1 || port > 65535 { bad.append(if port == -1 { "no port" } else { "invalid port" }); }
            else { addrs.push(0); }
        }
    }
    if bad.len > 0 { return hc_fail(n, str(bad, " in \"", v, "\" of the \"listen\" directive")); }
    var S .= ml_srvs[si];
    S.has_listen = true;
    if S.proto == 0 { S.proto = mc_proto_of_port(port); }
    var backlog: i64 = 511;
    var pp = false;
    var ssl = false;
    var v6only = true;
    for i in 2..node_nargs(n) + 1 {
        var a: u8[>..] = [];
        a.append(node_arg(n, i));
        if a[..] == "bind" { continue; }
        if hc_has_prefix(a, "backlog=") {
            backlog = ngx_atoi(a[8..]);
            if backlog == -1 || backlog == 0 { return hc_fail(n, str("invalid backlog \"", a, "\"")); }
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
            if iv == "on" { v6only = true; continue; }
            if iv == "off" { v6only = false; continue; }
            return hc_fail(n, str("invalid ipv6only flags \"", iv, "\""));
        }
        if a[..] == "ssl" { ssl = true; continue; }
        if hc_has_prefix(a, "so_keepalive=") { continue; }
        if a[..] == "proxy_protocol" { pp = true; continue; }
        return hc_fail(n, str("invalid parameter \"", a, "\""));
    }
    var text: u8[>..] = [];
    for addr in addrs {
        text.clear();
        hc_addr_text(text, addr, port);
        for &l in ml_listens {
            if l.addr == addr && l.port == port { return hc_fail(n, str("duplicate \"", text, "\" address and port pair")); }
        }
        ml_listens.push(MListen { srv: si, pp: pp, text: hs_add(text), addr: addr, port: port, ssl: ssl, v6only: v6only });
        hc_socks.push(HSock { addr: addr, port: port, fd: -1, backlog: backlog, n_addrs: 0, first_addr: 0, mail: ml_listens.len - 1, v6only: v6only });
    }
    if ssl { ml_srvs[si].ssl_listen = n; }
    return true;
}

fn mc_realip(n: i64, S: MSrv&, fresh: bool) -> bool {
    // a block's own list is contiguous at the end of ml_cidrs
    if fresh { S.rip_start = ml_cidrs.len; S.rip_n = 0; }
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
            var added = 0;
            for k in cnt {
                var ga = GAddr {};
                if !in_addr_unpack(raw[k * 24..(k + 1) * 24], ga) { continue; }
                if ga.fam == 4 {
                    ml_cidrs.push(Cidr { fam: 4, addr: ga.v4, mask: 0xffffffff });
                    S.rip_n++;
                    added++;
                } else if ga.fam == 6 {
                    var c6 = Cidr { fam: 6, a6: ga.v6 };
                    for b in 16 { c6.m6[b] = 0xff; }
                    ml_cidrs.push(c6);
                    S.rip_n++;
                    added++;
                }
            }
            if added == 0 { return hc_fail(n, str("host not found in set_real_ip_from \"", v, "\"")); }
            return true;
        } else if rc == 1 { hc_warn(n, str("low address bits of ", v, " are meaningless")); }
    }
    ml_cidrs.push(c);
    S.rip_n++;
    return true;
}

// One directive of mail{} (main) or of a server{} block.
fn mc_directive(n: i64, si: i64, seen: MSeen&, in_server: bool) -> bool {
    var S .= ml_srvs[si];
    var nm: u8[..40] = [];
    nm.append(node_name(n));
    let name = nm[..];
    if name == "listen" { return mc_listen(n, si); }
    if name == "starttls" {
        if seen.starttls { return hc_dir_fail(n, "is duplicate"); }
        seen.starttls = true;
        let v = node_arg(n, 1);
        if v == "off" { S.starttls = 0; } else if v == "on" { S.starttls = 1; } else if v == "only" { S.starttls = 2; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        S.starttls_node = n;
        return true;
    }
    if tl_is_directive(name) { return tl_apply(n, S.tls, TM_MAIL); }
    if name == "protocol" {
        let v = node_arg(n, 1);
        if v == "imap" { S.proto = MP_IMAP; } else if v == "pop3" { S.proto = MP_POP3; } else if v == "smtp" { S.proto = MP_SMTP; }
        else { return hc_fail(n, str("unknown protocol \"", v, "\"")); }
        return true;
    }
    if name == "timeout" { S.timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "server_name" { S.name = hs_add(node_arg(n, 1)); return true; }
    if name == "max_errors" { S.max_errors = ngx_atoi(node_arg(n, 1)); return true; }
    if name == "error_log" {
        var head = S.errlog;
        let ok = hc_error_log(n, head, !seen.errlog);
        ml_srvs[si].errlog = head;
        seen.errlog = true;
        return ok;
    }
    if name == "resolver" {
        if node_arg(n, 1) == "off" { S.rs = -1; return true; }
        var rs: i64 = -1;
        if !up_resolver(n, rs) { return false; }
        S.rs = rs;
        return true;
    }
    if name == "resolver_timeout" { S.rs_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "auth_http" { return mc_auth_http(n, S); }
    if name == "auth_http_timeout" { S.ah_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "auth_http_header" {
        var t: u8[>..] = [];
        if seen.hdr { t.append(hs(S.ah_hdr)); }
        format(t, node_arg(n, 1), ": ", node_arg(n, 2), "\r\n");
        S.ah_hdr = hs_add(t);
        seen.hdr = true;
        return true;
    }
    if name == "auth_http_pass_client_cert" { S.ah_pass_cert = mc_flag(n) == 1; return true; }
    if name == "proxy" { return true; }
    if name == "proxy_buffer" { S.px_buffer = ngx_parse_size(node_arg(n, 1)); return true; }
    if name == "proxy_timeout" { S.px_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "proxy_pass_error_message" { S.pass_err = mc_flag(n); return true; }
    if name == "xclient" { S.xclient = mc_flag(n); return true; }
    if name == "proxy_smtp_auth" { S.px_smtp_auth = mc_flag(n); return true; }
    if name == "proxy_protocol" { S.px_pp = mc_flag(n); return true; }
    if name == "set_real_ip_from" {
        let ok = mc_realip(n, S, !seen.rip);
        seen.rip = true;
        return ok;
    }
    if name == "imap_client_buffer" { S.imap_buf = ngx_parse_size(node_arg(n, 1)); return true; }
    if name == "smtp_client_buffer" { S.smtp_buf = ngx_parse_size(node_arg(n, 1)); return true; }
    if name == "smtp_greeting_delay" { S.smtp_delay = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "imap_capabilities" { S.imap_caps = mc_caps(n, S.imap_caps, !seen.imap_caps); seen.imap_caps = true; return true; }
    if name == "pop3_capabilities" { S.pop3_caps = mc_caps(n, S.pop3_caps, !seen.pop3_caps); seen.pop3_caps = true; return true; }
    if name == "smtp_capabilities" { S.smtp_caps = mc_caps(n, S.smtp_caps, !seen.smtp_caps); seen.smtp_caps = true; return true; }
    if name == "imap_auth" {
        if !seen.imap_auth { S.imap_auth = 0; }
        seen.imap_auth = true;
        var m = S.imap_auth;
        let ok = mc_bitmask(n, ["plain", "login", "cram-md5", "external"], [MA_PLAIN_EN, MA_LOGIN_EN, MA_CRAM_EN, MA_EXT_EN], m);
        ml_srvs[si].imap_auth = m;
        return ok;
    }
    if name == "pop3_auth" {
        if !seen.pop3_auth { S.pop3_auth = 0; }
        seen.pop3_auth = true;
        var m = S.pop3_auth;
        let ok = mc_bitmask(n, ["plain", "apop", "cram-md5", "external"], [MA_PLAIN_EN, MA_APOP_EN, MA_CRAM_EN, MA_EXT_EN], m);
        ml_srvs[si].pop3_auth = m;
        return ok;
    }
    if name == "smtp_auth" {
        if !seen.smtp_auth { S.smtp_auth = 0; }
        seen.smtp_auth = true;
        var m = S.smtp_auth;
        let ok = mc_bitmask(n, ["plain", "login", "cram-md5", "external", "none"],
                            [MA_PLAIN_EN, MA_LOGIN_EN, MA_CRAM_EN, MA_EXT_EN, MA_NONE_EN], m);
        ml_srvs[si].smtp_auth = m;
        return ok;
    }
    return hc_unsupported(n);
}

fn mc_auth_names(out: u8[>..]&, mask: i64, names: const u8[:][:], before: const u8[:], after: const u8[:]) {
    var m = MA_PLAIN_EN;
    for nm in names {
        if nm.len > 0 && (mask & m) != 0 { out.append(before); out.append(nm); out.append(after); }
        m <<= 1;
    }
}

// Appends before + word + after for every '\n'-separated word of caps; the offset where the last one starts.
fn mc_words(out: u8[>..]&, caps: const u8[:], before: const u8[:], after: const u8[:]) -> i64 {
    var last = out.len;
    var s = 0;
    for i in caps.len + 1 {
        if i < caps.len && caps[i] != 10 { continue; }
        last = out.len;
        out.append(before); out.append(caps[s..i]); out.append(after);
        s = i + 1;
    }
    return last;
}

// The merge_srv_conf steps: defaults and the prepared protocol replies. false with hc_err set.
fn mc_merge(si: i64) -> bool {
    var S .= ml_srvs[si];
    let file = conf_files[nodes[S.node].file][..];
    if S.timeout < 0 { S.timeout = 60000; }
    if S.max_errors < 0 { S.max_errors = 5; }
    if S.name.len == 0 { S.name = hs_add(hc_hostname); }
    if S.proto == 0 {
        hc_err.clear();
        format(hc_err, "unknown mail protocol for server in ", file, ":", nodes[S.node].line);
        return false;
    }
    if !S.ah_set {
        hc_err.clear();
        format(hc_err, "no \"auth_http\" is defined for server in ", file, ":", nodes[S.node].line);
        return false;
    }
    if S.ah_timeout < 0 { S.ah_timeout = 60000; }
    if S.px_buffer < 0 { S.px_buffer = 4096; }
    if S.px_timeout < 0 { S.px_timeout = 24 * 60 * 60000; }
    if S.pass_err < 0 { S.pass_err = 0; }
    if S.xclient < 0 { S.xclient = 1; }
    if S.px_smtp_auth < 0 { S.px_smtp_auth = 0; }
    if S.px_pp < 0 { S.px_pp = 0; }
    if S.imap_buf < 0 { S.imap_buf = 4096; }
    if S.smtp_buf < 0 { S.smtp_buf = 4096; }
    if S.smtp_delay < 0 { S.smtp_delay = 0; }
    if S.rs == -2 { S.rs = -1; }
    if S.rs_timeout < 0 { S.rs_timeout = 30000; }
    if S.imap_auth == 0 { S.imap_auth = MA_PLAIN_EN; }
    if S.pop3_auth == 0 { S.pop3_auth = MA_PLAIN_EN; }
    if (S.pop3_auth & MA_PLAIN_EN) != 0 { S.pop3_auth |= MA_LOGIN_EN; }
    if S.smtp_auth == 0 { S.smtp_auth = MA_PLAIN_EN | MA_LOGIN_EN; }
    var name: u8[>..] = [];
    name.append(hs(S.name));
    var caps: u8[>..] = [];
    var t: u8[>..] = [];
    // imap
    caps.append(if S.imap_caps.len > 0 { hs(S.imap_caps) } else { "IMAP4\nIMAP4rev1\nUIDPLUS" });
    t.append("* CAPABILITY");
    mc_words(t, caps, " ", "");
    let iauth = t.len;
    mc_auth_names(t, S.imap_auth, ["AUTH=PLAIN", "AUTH=LOGIN", "", "AUTH=CRAM-MD5", "AUTH=EXTERNAL"], " ", "");
    t.append("\r\n");
    ml_srvs[si].imap_cap = hs_add(t);
    var x: u8[>..] = [];
    x.append(t[..t.len - 2]); x.append(" STARTTLS\r\n");
    ml_srvs[si].imap_cap_tls = hs_add(x);
    x.clear();
    x.append(t[..iauth]); x.append(" STARTTLS LOGINDISABLED\r\n");
    ml_srvs[si].imap_cap_only = hs_add(x);
    // pop3
    caps.clear();
    caps.append(if S.pop3_caps.len > 0 { hs(S.pop3_caps) } else { "TOP\nUSER\nUIDL" });
    t.clear();
    t.append("+OK Capability list follows\r\n");
    mc_words(t, caps, "", "\r\n");
    t.append("SASL");
    mc_auth_names(t, S.pop3_auth, ["PLAIN", "LOGIN", "", "CRAM-MD5", "EXTERNAL"], " ", "");
    t.append("\r\n.\r\n");
    ml_srvs[si].pop3_cap = hs_add(t);
    x.clear();
    x.append(t[..t.len - 3]); x.append("STLS\r\n.\r\n");
    ml_srvs[si].pop3_cap_tls = hs_add(x);
    x.clear();
    x.append("+OK Capability list follows\r\n");
    var ws = 0;
    for wi in caps.len + 1 {
        if wi < caps.len && caps[wi] != 10 { continue; }
        if !lower_eq(caps[ws..wi], "user") { x.append(caps[ws..wi]); x.append("\r\n"); }
        ws = wi + 1;
    }
    x.append("STLS\r\n.\r\n");
    ml_srvs[si].pop3_cap_only = hs_add(x);
    t.clear();
    t.append("+OK methods supported:\r\n");
    mc_auth_names(t, S.pop3_auth, ["PLAIN", "LOGIN", "", "CRAM-MD5", "EXTERNAL"], "", "\r\n");
    t.append(".\r\n");
    ml_srvs[si].pop3_auth_cap = hs_add(t);
    // smtp
    t.clear();
    format(t, "220 ", name, " ESMTP ready\r\n");
    ml_srvs[si].smtp_greeting = hs_add(t);
    t.clear();
    format(t, "250 ", name, "\r\n");
    ml_srvs[si].smtp_srvname = hs_add(t);
    t.clear();
    var last = 0;
    format(t, "250-", name, "\r\n");
    if S.smtp_caps.len > 0 {
        caps.clear();
        caps.append(hs(S.smtp_caps));
        last = mc_words(t, caps, "250-", "\r\n");
    }
    let sauth = t.len;
    var lastline = last;
    if (S.smtp_auth & (MA_PLAIN_EN | MA_LOGIN_EN | MA_CRAM_EN | MA_EXT_EN)) != 0 {
        lastline = sauth;
        t.append("250 AUTH");
        mc_auth_names(t, S.smtp_auth, ["PLAIN", "LOGIN", "", "CRAM-MD5", "EXTERNAL"], " ", "");
        t.append("\r\n");
    } else { t[last + 3] = ' '; }
    ml_srvs[si].smtp_cap = hs_add(t);
    x.clear();
    x.append(t); x.append("250 STARTTLS\r\n");
    x[lastline + 3] = '-';
    ml_srvs[si].smtp_cap_tls = hs_add(x);
    x.clear();
    x.append(t[..sauth]); x.append("250 STARTTLS\r\n");
    if lastline < sauth { x[lastline + 3] = '-'; }
    ml_srvs[si].smtp_cap_only = hs_add(x);
    return true;
}

// Compiles mail{}. main_log: the head of the main error_log chain. false with hc_err set.
fn mail_compile(main_log: i64) -> bool {
    ml_srvs.clear();
    ml_listens.clear();
    ml_cidrs.clear();
    var mnode: i64 = -1;
    for i in nodes.len { if nodes[i].parent == -1 && node_name(i) == "mail" { mnode = i; } }
    if mnode < 0 { return true; }
    ml_srvs.push(MSrv { node: mnode, errlog: main_log, tls: tl_new() });
    var seen = MSeen {};
    var i = mnode + 1;
    while i < nodes.len && nodes[i].parent >= mnode {
        if nodes[i].parent == mnode && !nodes[i].is_block {
            if !mc_directive(i, 0, seen, false) { return false; }
        }
        i++;
    }
    i = mnode + 1;
    while i < nodes.len && nodes[i].parent >= mnode {
        if nodes[i].parent == mnode && nodes[i].is_block {
            var s = ml_srvs[0];
            s.node = i;
            s.tls = tl_new();
            s.ssl_listen = -1;
            ml_srvs.push(s);
            let si = ml_srvs.len - 1;
            var ss = MSeen {};
            var k = i + 1;
            while k < nodes.len && nodes[k].parent >= i {
                if nodes[k].parent == i { if !mc_directive(k, si, ss, true) { return false; } }
                k++;
            }
            if !ml_srvs[si].has_listen {
                return hc_fail_end(i, str("no \"listen\" is defined for server in ", conf_files[nodes[i].file][..], ":", nodes[i].line));
            }
        }
        i++;
    }
    for si in 1..ml_srvs.len { if !mc_merge(si) { return false; } }
    for si in 1..ml_srvs.len { if !mc_ssl_merge(si) { return false; } }
    return true;
}

// ngx_mail_ssl_merge_conf: a context only for a server with "listen ... ssl" or starttls, which needs certificates.
fn mc_ssl_merge(si: i64) -> bool {
    let S = ml_srvs[si];
    tl_merge(S.tls, ml_srvs[0].tls);
    tl_confs[S.tls].node = S.node;
    var listen = false;
    var at = -1;
    if S.ssl_listen >= 0 { listen = true; at = S.ssl_listen; }
    else if S.starttls != 0 { at = S.starttls_node; }
    else { return true; }
    var mode: u8[..16] = [];
    mode.append(if listen { "listen ... ssl" } else { "starttls" });
    let T = tl_confs[S.tls];
    var where_: u8[>..] = [];
    if at >= 0 { format(where_, conf_files[nodes[at].file][..], ":", nodes[at].line); }
    if T.certs_n <= 0 {
        hc_err.clear();
        format(hc_err, "no \"ssl_certificate\" is defined for the \"", mode, "\" directive in ", where_);
        return false;
    }
    if T.keys_n <= 0 {
        hc_err.clear();
        format(hc_err, "no \"ssl_certificate_key\" is defined for the \"", mode, "\" directive in ", where_);
        return false;
    }
    if T.keys_n < T.certs_n {
        hc_err.clear();
        format(hc_err, "no \"ssl_certificate_key\" is defined for certificate \"", hs(tl_strs[T.certs_start + T.certs_n - 1]),
               "\" and the \"", mode, "\" directive in ", where_);
        return false;
    }
    let alpn = if S.proto == MP_IMAP { "\x04imap" } else if S.proto == MP_POP3 { "\x04pop3" } else { "\x04smtp" };
    return tl_build(S.tls, TM_MAIL, "MAIL", alpn, true);
}
