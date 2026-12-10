// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Logging to syslog (ngx_syslog.c): "syslog:server=address[,facility=][,severity=][,tag=][,nohostname]" for
// error_log and access_log. Messages are UDP datagrams "<PRI>Mon DD HH:MM:SS [host] tag: text".
import std;
import core.sys;
import http.hsys;
import http.htime;
import conf.inet;
import conf.values;

extern fn hio_udp_connect(addr: u32, port: i32) -> i32;

let SL_FACILITIES = ["kern", "user", "mail", "daemon", "auth", "intern", "lpr", "news", "uucp", "clock", "authpriv", "ftp",
                     "ntp", "audit", "alert", "cron", "local0", "local1", "local2", "local3", "local4", "local5", "local6",
                     "local7"];
let SL_SEVERITIES = ["emerg", "alert", "crit", "error", "warn", "notice", "info", "debug"];
let SL_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

struct SlPeer { fam: i64 = 4, addr: u32 = 0, a6: u8[16] = [0; 16], port: i64 = 514, facility: i64 = -1, severity: i64 = -1,
                tag: u8[..32] = [], nohostname: bool = false, fd: i32 = -1, has_server: bool = false }
var sl_peers: SlPeer[>..<] = [];
var sl_host: u8[..256] = [];

fn sl_reset() {
    for &p in sl_peers { if p.fd >= 0 { io_close(p.fd); } }
    sl_peers.clear();
}

// ngx_syslog_process_conf for the text after "syslog:": the peer's index, or -1 with err set.
fn sl_add(spec: const u8[:], err: u8[>..]&) -> i64 {
    var p = SlPeer {};
    var s = 0;
    while s <= spec.len {
        var e = s;
        while e < spec.len && spec[e] != ',' { e++; }
        let a = spec[s..e];
        if a.len >= 7 && a[..7] == "server=" {
            if p.has_server { format(err, "duplicate syslog \"server\""); return -1; }
            let v = a[7..];
            if v.len >= 5 && lower_eq(v[..5], "unix:") { format(err, "syslog over a unix socket is not supported by this build yet"); return -1; }
            var u = InUrl {};
            if !in_parse_url(v, false, u) { format(err, u.err, " in syslog server \"", v, "\""); return -1; }
            if !u.no_port { p.port = u.port; }
            if u.fam == 6 {
                p.fam = 6;
                p.a6 = u.v6;
            } else if u.fam == 4 {
                p.fam = 4;
                p.addr = u.v4;
            } else {
                var raw: u8[>..] = [];
                let cnt = uio_resolve_all(v[u.h_start..u.h_end], raw);
                if cnt <= 0 || raw.len < 24 { format(err, "host not found in syslog server \"", v, "\""); return -1; }
                var ga = GAddr {};
                if !in_addr_unpack(raw[..24], ga) { format(err, "host not found in syslog server \"", v, "\""); return -1; }
                p.fam = ga.fam;
                p.addr = ga.v4;
                p.a6 = ga.v6;
            }
            p.has_server = true;
        } else if a.len >= 9 && a[..9] == "facility=" {
            if p.facility >= 0 { format(err, "duplicate syslog \"facility\""); return -1; }
            for f, i in SL_FACILITIES { if f == a[9..] { p.facility = i; } }
            if p.facility < 0 { format(err, "unknown syslog facility \"", spec[s + 9..], "\""); return -1; }
        } else if a.len >= 9 && a[..9] == "severity=" {
            if p.severity >= 0 { format(err, "duplicate syslog \"severity\""); return -1; }
            for f, i in SL_SEVERITIES { if f == a[9..] { p.severity = i; } }
            if p.severity < 0 { format(err, "unknown syslog severity \"", spec[s + 9..], "\""); return -1; }
        } else if a.len >= 4 && a[..4] == "tag=" {
            if p.tag.len > 0 { format(err, "duplicate syslog \"tag\""); return -1; }
            let t = a[4..];
            if t.len > 32 { format(err, "syslog tag length exceeds 32"); return -1; }
            for c in t {
                let ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
                if !ok { format(err, "syslog \"tag\" only allows alphanumeric characters and underscore"); return -1; }
            }
            p.tag.append(t);
        } else if a == "nohostname" {
            p.nohostname = true;
        } else {
            format(err, "unknown syslog parameter \"", spec[s..], "\"");
            return -1;
        }
        s = e + 1;
    }
    if !p.has_server { format(err, "no syslog server specified"); return -1; }
    if p.facility < 0 { p.facility = 23; }
    if p.severity < 0 { p.severity = 6; }
    if p.tag.len == 0 { p.tag.append("nginx"); }
    if sl_host.len == 0 {
        var hn: u8[>..] = [];
        hio_hostname(hn);
        for ch in hn { if sl_host.len < 255 { sl_host.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); } }
    }
    sl_peers.push(p);
    return sl_peers.len - 1;
}

// Sends text (no newline) to peer i; severity -1 uses the peer's own (access logs), else the message's level.
fn sl_send(i: i64, severity: i64, text: const u8[:]) {
    var p .= sl_peers[i];
    var m: u8[>..] = [];
    let secs = io_time_ns() / 1000000000;
    let t = secs + hio_gmtoff(secs);
    let days = div_euclid(t, 86400);
    let rem = t - days * 86400;
    let y, mo, d = ht_civil(days);
    let sev = if severity >= 0 { severity } else { p.severity };
    format(m, "<", p.facility * 8 + sev, ">", SL_MONTHS[mo - 1], " ");
    if d < 10 { m.push(' '); }
    format(m, d, " ");
    ht_two(m, rem / 3600);
    m.push(':');
    ht_two(m, (rem % 3600) / 60);
    m.push(':');
    ht_two(m, rem % 60);
    m.push(' ');
    if !p.nohostname { m.append(sl_host); m.push(' '); }
    format(m, p.tag, ": ");
    let ntext = if text.len > 2048 { 2048 } else { text.len };
    let body = text[..ntext];
    var has_ctl = false;
    for ch in body { if ch < 0x20 || ch == 0x7f { has_ctl = true; break; } }
    if !has_ctl {
        m.append(body);
    } else {
        let hex = "0123456789ABCDEF";
        for ch in body {
            if ch < 0x20 || ch == 0x7f {
                m.push(92); m.push('x'); m.push(hex[ch >> 4]); m.push(hex[ch & 15]);
            } else {
                m.push(ch);
            }
        }
    }
    if p.fd < 0 {
        let fd = if p.fam == 6 { uio_udp_connect6(p.a6, p.port as i32) } else { hio_udp_connect(p.addr, p.port as i32) };
        if fd < 0 { return; }
        p.fd = fd;
    }
    let n = io_write(p.fd, m);
    if n < 0 && -n != 11 {
        // the send failed (nobody listens): a fresh socket next time
        io_close(p.fd);
        p.fd = -1;
    }
}
