// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Address text parsing, ported from src/core/ngx_inet.c: ngx_inet_addr, ngx_inet6_addr, ngx_ptocidr,
// ngx_inet6_ntop. IPv4 addresses and masks are host-order u32 (as Conn.peer).
import std;
import conf.values;

let IN_NONE: u32 = 0xffffffff;

// family: 4, 6, or 1 (unix:)
struct Cidr { fam: i64 = 0, addr: u32 = 0, mask: u32 = 0, a6: u8[16] = [0; 16], m6: u8[16] = [0; 16] }

// ngx_inet_addr: IN_NONE when not a dotted quad (255.255.255.255 is therefore "not an address", as in NGINX).
fn in_addr(s: const u8[:]) -> u32 {
    var addr: u32 = 0;
    var octet: u32 = 0;
    var n = 0;
    for c in s {
        if c >= '0' && c <= '9' {
            octet = octet * 10 + (c - '0');
            if octet > 255 { return IN_NONE; }
            continue;
        }
        if c == '.' { addr = (addr << 8) + octet; octet = 0; n++; continue; }
        return IN_NONE;
    }
    if n == 3 { return (addr << 8) + octet; }
    return IN_NONE;
}

// ngx_inet6_addr
fn in6_addr(p0: const u8[:], out: u8[16]&) -> bool {
    var p = p0;
    if p.len == 0 { return false; }
    var zero = -1;
    var digit = -1;
    var nibbles = 0;
    var word: u32 = 0;
    var n = 8;
    var at = 0;
    for k in 16 { out[k] = 0; }
    if p[0] == ':' {
        if p.len < 2 || p[1] != ':' { return false; }
        p = p[1..];
    }
    var i = 0;
    while i < p.len {
        var c = p[i];
        i++;
        if c == ':' {
            if nibbles != 0 {
                digit = i;
                if at > 14 { return false; }
                out[at] = (word >> 8) as u8; out[at + 1] = (word & 0xff) as u8; at += 2;
                n--;
                if n != 0 { nibbles = 0; word = 0; continue; }
            } else if zero < 0 {
                digit = i;
                zero = at;
                continue;
            }
            return false;
        }
        if c == '.' && nibbles != 0 {
            if n < 2 || digit < 0 { return false; }
            let w = in_addr(p[digit..]);
            if w == IN_NONE { return false; }
            out[at] = ((w >> 24) & 0xff) as u8; out[at + 1] = ((w >> 16) & 0xff) as u8; at += 2;
            word = w & 0xffff;
            n--;
            break;
        }
        nibbles++;
        if nibbles > 4 { return false; }
        if c >= '0' && c <= '9' { word = word * 16 + (c - '0'); continue; }
        c |= 0x20;
        if c >= 'a' && c <= 'f' { word = word * 16 + (c - 'a') + 10; continue; }
        return false;
    }
    if nibbles == 0 {
        if zero != at { return false; }
        return n > 0;
    }
    if at > 14 { return false; }
    out[at] = ((word >> 8) & 0xff) as u8; out[at + 1] = (word & 0xff) as u8; at += 2;
    n--;
    if n != 0 {
        if zero >= 0 {
            let shift = n * 2;
            var s = at - 1;
            while s >= zero { out[s + shift] = out[s]; s--; }
            for k in shift { out[zero + k] = 0; }
            return true;
        }
    } else if zero < 0 {
        return true;
    }
    return false;
}

// ngx_ptocidr: 0 ok, 1 NGX_DONE (low address bits were set and are cleared), -1 error.
fn in_ptocidr(text: const u8[:], c: Cidr&) -> i64 {
    let slash = position(text, '/');
    let a = if slash >= 0 { text[..slash] } else { text };
    c.addr = in_addr(a);
    if c.addr != IN_NONE {
        c.fam = 4;
        if slash < 0 { c.mask = 0xffffffff; return 0; }
    } else if in6_addr(a, c.a6) {
        c.fam = 6;
        if slash < 0 { for k in 16 { c.m6[k] = 0xff; } return 0; }
    } else {
        return -1;
    }
    var shift = ngx_atoi(text[slash + 1..]);
    if shift == -1 { return -1; }
    if c.fam == 6 {
        if shift > 128 { return -1; }
        var rc = 0;
        for i in 16 {
            let s = if shift > 8 { 8 } else { shift };
            shift -= s;
            c.m6[i] = ((0xff << (8 - s)) & 0xff) as u8;
            if c.a6[i] != (c.a6[i] & c.m6[i]) { rc = 1; c.a6[i] &= c.m6[i]; }
        }
        return rc;
    }
    if shift > 32 { return -1; }
    c.mask = if shift != 0 { (((0xffffffff as u64) << (32 - shift)) & 0xffffffff) as u32 } else { 0 };
    if c.addr == (c.addr & c.mask) { return 0; }
    c.addr &= c.mask;
    return 1;
}

fn in_ntop4<T>(out: T&, a: u32) {
    format(out, (a >> 24) & 255, ".", (a >> 16) & 255, ".", (a >> 8) & 255, ".", a & 255);
}

// ngx_inet6_ntop
fn in_ntop6<T>(out: T&, p: u8[16]) {
    var zero = -1;
    var last = -1;
    var max = 1;
    var n = 0;
    var i = 0;
    while i < 16 {
        if p[i] != 0 || p[i + 1] != 0 {
            if max < n { zero = last; max = n; }
            n = 0;
            i += 2;
            continue;
        }
        if n == 0 { last = i; }
        n++;
        i += 2;
    }
    if max < n { zero = last; max = n; }
    n = 16;
    if zero == 0 {
        if (max == 5 && p[10] == 0xff && p[11] == 0xff) || max == 6 || (max == 7 && p[14] != 0 && p[15] != 1) { n = 12; }
        out.push(':');
    }
    i = 0;
    while i < n {
        if i == zero {
            out.push(':');
            i += (max - 1) * 2;
            i += 2;
            continue;
        }
        format_int(out, (p[i] as i64) * 256 + p[i + 1], 16);
        if i < 14 { out.push(':'); }
        i += 2;
    }
    if n == 12 { format(out, p[12], ".", p[13], ".", p[14], ".", p[15]); }
}

// A client address: family 4 (v4, host order), 6 (v6) or 1 (unix socket); port 0 when unknown.
struct GAddr { fam: i64 = 0, v4: u32 = 0, v6: u8[16] = [0; 16], port: i64 = 0 }

fn in_ntop_port<T>(out: T&, fam: i64, v4: u32, v6: u8[16], port: i64) {
    if fam == 6 {
        out.push('[');
        in_ntop6(out, v6);
        format(out, "]:", port);
    } else {
        in_ntop4(out, v4);
        format(out, ":", port);
    }
}

// Unpack a 24-byte address record from native/*.h (fam, 0, port_be[2], addr[4|16]).
fn in_addr_unpack(raw: const u8[:], a: GAddr&) -> bool {
    a = GAddr {};
    if raw.len < 24 { return false; }
    let f = raw[0] as i64;
    let port = ((raw[2] as i64) << 8) | (raw[3] as i64);
    if f == 4 {
        a.fam = 4;
        a.port = port;
        a.v4 = ((raw[4] as u32) << 24) | ((raw[5] as u32) << 16) | ((raw[6] as u32) << 8) | (raw[7] as u32);
        return true;
    }
    if f == 6 {
        a.fam = 6;
        a.port = port;
        for k in 16 { a.v6[k] = raw[4 + k]; }
        return true;
    }
    if f == 1 {
        a.fam = 1;
        return true;
    }
    return false;
}

// ngx_parse_addr: literal IPv4 or IPv6 address (no brackets, no port).
fn in_parse_addr(t: const u8[:], a: GAddr&) -> bool {
    a = GAddr {};
    let v = in_addr(t);
    if v != IN_NONE { a.fam = 4; a.v4 = v; return true; }
    if in6_addr(t, a.v6) { a.fam = 6; return true; }
    return false;
}

// ngx_parse_addr_port: bare IPv4/IPv6, IPv4:port, [IPv6], or [IPv6]:port (port 0 when omitted).
fn in_parse_addr_port(t: const u8[:], a: GAddr&) -> bool {
    if in_parse_addr(t, a) { return true; }
    a = GAddr {};
    if t.len > 0 && t[0] == '[' {
        let rb = position(t, ']');
        if rb < 0 { return false; }
        var port: i64 = 0;
        if rb + 1 < t.len {
            if t[rb + 1] != ':' { return false; }
            port = ngx_atoi(t[rb + 2..]);
            if port < 1 || port > 65535 { return false; }
        }
        if !in6_addr(t[1..rb], a.v6) { return false; }
        a.fam = 6;
        a.port = port;
        return true;
    }
    let c = position(t, ':');
    if c < 0 { return false; }
    let port = ngx_atoi(t[c + 1..]);
    if port < 1 || port > 65535 { return false; }
    let v = in_addr(t[..c]);
    if v == IN_NONE { return false; }
    a = GAddr { fam: 4, v4: v, port: port };
    return true;
}

// Parsed host[:port][uri] or unix:path[:uri] (ngx_parse_url).
// fam: 0 hostname, 4 IPv4, 6 IPv6 (h_start..h_end includes '[' and ']'), 1 unix (h_start..h_end is path).
struct InUrl {
    h_start: i64 = 0, h_end: i64 = 0,
    p_start: i64 = 0, p_end: i64 = 0,
    u_start: i64 = 0, u_end: i64 = 0,
    fam: i64 = 0,
    v4: u32 = 0, v6: u8[16] = [0; 16],
    port: i64 = 0, no_port: bool = true,
    err: u8[..48] = [],
}

fn in_parse_url(s: const u8[:], uri_part: bool, u: InUrl&) -> bool {
    u = InUrl {};
    if s.len >= 5 && lower_eq(s[..5], "unix:") {
        u.fam = 1;
        var pe = s.len;
        if uri_part {
            let c = position(s[5..], ':');
            if c >= 0 {
                pe = 5 + c;
                u.u_start = pe + 1;
                u.u_end = s.len;
            }
        }
        if pe == 5 { u.err.append("no path in the unix domain socket"); return false; }
        u.h_start = 5;
        u.h_end = pe;
        return true;
    }
    var last = s.len;
    for ch, i in s {
        if ch == '/' || ch == '?' { last = i; break; }
    }
    if last < s.len {
        if !uri_part { u.err.append("invalid host"); return false; }
        u.u_start = last;
        u.u_end = s.len;
    }
    let hp = s[..last];
    if hp.len == 0 { u.err.append("no host"); return false; }
    if hp[0] == '[' {
        let rb = position(hp, ']');
        if rb < 0 { u.err.append("invalid host"); return false; }
        if !in6_addr(hp[1..rb], u.v6) { u.err.append("invalid host"); return false; }
        u.fam = 6;
        u.h_start = 0;
        u.h_end = rb + 1;
        if rb + 1 < hp.len {
            if hp[rb + 1] != ':' { u.err.append("invalid host"); return false; }
            let p = ngx_atoi(hp[rb + 2..]);
            if p < 1 || p > 65535 { u.err.append("invalid port"); return false; }
            u.port = p;
            u.no_port = false;
            u.p_start = rb + 2;
            u.p_end = hp.len;
        }
        return true;
    }
    let colon = position(hp, ':');
    var hend = hp.len;
    if colon >= 0 {
        if colon == 0 { u.err.append("no host"); return false; }
        let p = ngx_atoi(hp[colon + 1..]);
        if p < 1 || p > 65535 { u.err.append("invalid port"); return false; }
        u.port = p;
        u.no_port = false;
        u.p_start = colon + 1;
        u.p_end = hp.len;
        hend = colon;
    }
    u.h_start = 0;
    u.h_end = hend;
    let v = in_addr(hp[..hend]);
    if v != IN_NONE { u.fam = 4; u.v4 = v; }
    return true;
}
