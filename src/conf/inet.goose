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
    if p[0] == ':' { p = p[1..]; }
    var i = 0;
    var broke = false;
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
            broke = true;
            break;
        }
        nibbles++;
        if nibbles > 4 { return false; }
        if c >= '0' && c <= '9' { word = word * 16 + (c - '0'); continue; }
        c |= 0x20;
        if c >= 'a' && c <= 'f' { word = word * 16 + (c - 'a') + 10; continue; }
        return false;
    }
    if nibbles == 0 && zero < 0 { return false; }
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
