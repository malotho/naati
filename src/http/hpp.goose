// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// PROXY protocol on accepted connections ("listen ... proxy_protocol"): ngx_proxy_protocol_read (v1 and v2),
// ngx_proxy_protocol_get_tlv and the $proxy_protocol_* variables. The parsers (pp_parse, pp_tlv_find) are pure
// functions over bytes shared with the stream module; the Conn wrappers log and store.
import std;
import core.sys;
import http.hreq;
import http.hstate;
import http.hlog;
import conf.inet;
import conf.values;
import conf.http_conf;

let PP_ACT = 9;      // "reading PROXY protocol"

// A parsed header: have when it carried addresses (src/dst text, ports, the TLV bytes b[tlv_s..tlv_e]); err is
// the message to log at error level when the header is rejected (empty: rejected silently).
struct PpRes { have: bool = false, src: u8[..64] = [], dst: u8[..64] = [], sport: i64 = 0, dport: i64 = 0,
               tlv_s: i64 = 0, tlv_e: i64 = 0, err: u8[..2100] = [] }

fn pp_u16(b: const u8[:], at: i64) -> i64 { return ((b[at] as i64) << 8) + b[at + 1]; }

fn pp_broken(res: PpRes&, b: const u8[:]) -> i64 {
    var e = 0;
    while e < b.len && b[e] != 13 && b[e] != 10 { e++; }
    if e > 2000 { e = 2000; }
    format(res.err, "broken header: \"", b[..e], "\"");
    return -1;
}

fn pp_store(c: Conn&, src: const u8[:], dst: const u8[:], tlv: const u8[:]) {
    let n = src.len + dst.len + tlv.len;
    hn_grow(c.pb_off, c.pb_cap, if n > 0 { n } else { 1 });
    var at = c.pb_off;
    hn_mem.items[at..at + src.len].move_from(src);
    at += src.len;
    hn_mem.items[at..at + dst.len].move_from(dst);
    at += dst.len;
    hn_mem.items[at..at + tlv.len].move_from(tlv);
    c.pp_sl = src.len; c.pp_dl = dst.len; c.pp_tl = tlv.len;
    c.pp_have = true;
}

// One address word of a v1 header, ended by a space: its end, or -1.
fn pp_v1_addr(b: const u8[:], p: i64) -> i64 {
    var i = p;
    loop {
        if i == b.len { return -1; }
        let ch = b[i];
        i++;
        if ch == ' ' { return i - 1; }
        if ch != ':' && ch != '.' && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') && (ch < '0' || ch > '9') { return -1; }
    }
    return -1;
}

fn pp_v1_port(b: const u8[:], p: i64, sep: u8, port: i64&) -> i64 {
    var i = p;
    loop {
        if i == b.len { return -1; }
        if b[i] == sep { break; }
        i++;
    }
    let n = ngx_atoi(b[p..i]);
    if n < 0 || n > 65535 { return -1; }
    port = n;
    return i + 1;
}

// ngx_proxy_protocol_read over the bytes b (b is not a slice of hn_mem): the bytes the header takes, or -1 with
// res.err set.
fn pp_parse(b: const u8[:], res: PpRes&) -> i64 {
    let sig: u8[12] = [13, 10, 13, 10, 0, 13, 10, 'Q', 'U', 'I', 'T', 10];
    if b.len >= 16 && b[..12] == sig[..] {
        // version 2
        let version = b[12] >> 4;
        if version != 2 {
            format(res.err, "unknown PROXY protocol version: ", version);
            return -1;
        }
        let len = pp_u16(b, 14);
        if b.len - 16 < len {
            res.err.append("header is too large");
            return -1;
        }
        let end = 16 + len;
        if (b[12] & 0x0f) != 1 || (b[13] & 0x0f) != 1 { return end; }     // only PROXY over STREAM
        let family = b[13] >> 4;
        var at = 16;
        if family == 1 {
            if len < 12 { return -1; }
            format(res.src, b[16], ".", b[17], ".", b[18], ".", b[19]);
            format(res.dst, b[20], ".", b[21], ".", b[22], ".", b[23]);
            res.sport = pp_u16(b, 24);
            res.dport = pp_u16(b, 26);
            at = 28;
        } else if family == 2 {
            if len < 36 { return -1; }
            var a6: u8[16] = [0; 16];
            for k in 16 { a6[k] = b[16 + k]; }
            in_ntop6(res.src, a6);
            for k in 16 { a6[k] = b[32 + k]; }
            in_ntop6(res.dst, a6);
            res.sport = pp_u16(b, 48);
            res.dport = pp_u16(b, 50);
            at = 52;
        } else {
            return end;
        }
        res.have = true;
        res.tlv_s = at;
        res.tlv_e = end;
        return end;
    }
    if b.len < 8 || !(b[..6] == "PROXY ") { return pp_broken(res, b); }
    var p = 6;
    if b.len - p >= 7 && b[p..p + 7] == "UNKNOWN" {
        p += 7;
        while p < b.len - 1 {
            if b[p] == 13 && b[p + 1] == 10 { return p + 2; }
            p++;
        }
        return pp_broken(res, b);
    }
    if b.len - p < 5 || !(b[p..p + 3] == "TCP") || (b[p + 3] != '4' && b[p + 3] != '6') || b[p + 4] != ' ' { return pp_broken(res, b); }
    p += 5;
    let s_end = pp_v1_addr(b, p);
    if s_end < 0 { return pp_broken(res, b); }
    let d_start = s_end + 1;
    let d_end = pp_v1_addr(b, d_start);
    if d_end < 0 { return pp_broken(res, b); }
    var sport: i64 = 0;
    var dport: i64 = 0;
    var q = pp_v1_port(b, d_end + 1, ' ', sport);
    if q < 0 { return pp_broken(res, b); }
    q = pp_v1_port(b, q, 13, dport);
    if q < 0 || q == b.len || b[q] != 10 { return pp_broken(res, b); }
    if s_end - p > 64 || d_end - d_start > 64 { return pp_broken(res, b); }
    res.sport = sport;
    res.dport = dport;
    res.src.append(b[p..s_end]);
    res.dst.append(b[d_start..d_end]);
    res.have = true;
    return q + 1;
}

// Module scratch avoids hoisting PpRes (~2.2 KB) into hn_drive's stack frame under -ftrivial-auto-var-init=zero.
var pp_res = PpRes {};

// Reads the PROXY protocol header at the start of the connection's input: the bytes it takes, or -1 (logged;
// the connection is closed).
fn pp_read(c: Conn&) -> i64 {
    var b: u8[>..<] = [];
    b.append(hn_in(c));
    pp_res.have = false;
    pp_res.src.clear();
    pp_res.dst.clear();
    pp_res.sport = 0;
    pp_res.dport = 0;
    pp_res.tlv_s = 0;
    pp_res.tlv_e = 0;
    pp_res.err.clear();
    let n = pp_parse(b, pp_res);
    if n < 0 {
        if pp_res.err.len > 0 { hl_conn_error(c, 4, -1, pp_res.err, PP_ACT); }
        return -1;
    }
    if pp_res.have {
        c.pp_sport = pp_res.sport;
        c.pp_dport = pp_res.dport;
        pp_store(c, pp_res.src, pp_res.dst, b[pp_res.tlv_s..pp_res.tlv_e]);
    }
    return n;
}

// ngx_proxy_protocol_lookup_tlv over t: 0 found (vs, ve), 1 absent, -1 broken.
fn pp_lookup(t: const u8[:], ty: i64, vs: i64&, ve: i64&) -> i64 {
    var p = 0;
    while p < t.len {
        if t.len - p < 3 { return -1; }
        let len = pp_u16(t, p + 1);
        let kind = t[p];
        p += 3;
        if t.len - p < len { return -1; }
        if kind == ty { vs = p; ve = p + len; return 0; }
        p += len;
    }
    return 1;
}

// ngx_hextoi
fn pp_hextoi(s: const u8[:]) -> i64 {
    if s.len == 0 || s.len > 15 { return -1; }
    var v: i64 = 0;
    for ch in s {
        if ch >= '0' && ch <= '9' { v = v * 16 + (ch - '0'); continue; }
        let c = ch | 0x20;
        if c >= 'a' && c <= 'f' { v = v * 16 + (c - 'a') + 10; continue; }
        return -1;
    }
    return v;
}

// ngx_proxy_protocol_get_tlv over the TLV bytes all (not a slice of hn_mem): the TLV called name0 appended to
// out; false when absent or broken, with err set to the message to log at error level, if any.
fn pp_tlv_find(all: const u8[:], name0: const u8[:], out: u8[>..<]&, err: u8[..200]&) -> bool {
    var lo = 0;
    var hi = all.len;
    var full: u8[..128] = [];
    full.append(name0[..if name0.len > 128 { 128 } else { name0.len }]);
    var skip = 0;
    var ssl = false;
    if full.len >= 4 && full[..4] == "ssl_" {
        var vs: i64 = 0;
        var ve: i64 = 0;
        let rc = pp_lookup(all, 0x20, vs, ve);
        if rc != 0 {
            if rc < 0 { err.append("broken PROXY protocol TLV"); }
            return false;
        }
        if ve - vs < 5 { return false; }
        skip = 4;
        if full[4..] == "verify" {
            let v = ((all[vs + 1] as i64) << 24) + ((all[vs + 2] as i64) << 16) + ((all[vs + 3] as i64) << 8) + all[vs + 4];
            format(out, v);
            return true;
        }
        lo = vs + 5;
        hi = ve;
        ssl = true;
    }
    var ty: i64 = 0;
    let name = full[skip..];
    let hex = name.len >= 2 && name[0] == '0' && name[1] == 'x';
    if hex {
        ty = pp_hextoi(name[2..]);
        if ty < 0 {
            format(err, "invalid PROXY protocol TLV \"", full, "\"");
            return false;
        }
    } else if ssl {
        if name == "version" { ty = 0x21; } else if name == "cn" { ty = 0x22; } else if name == "cipher" { ty = 0x23; }
        else if name == "sig_alg" { ty = 0x24; } else if name == "key_alg" { ty = 0x25; }
    } else {
        if name == "alpn" { ty = 0x01; } else if name == "authority" { ty = 0x02; } else if name == "unique_id" { ty = 0x05; }
        else if name == "ssl" { ty = 0x20; } else if name == "netns" { ty = 0x30; }
    }
    if ty == 0 && !hex {
        format(err, "unknown PROXY protocol TLV \"", full, "\"");
        return false;
    }
    var vs: i64 = 0;
    var ve: i64 = 0;
    let rc = pp_lookup(all[lo..hi], ty, vs, ve);
    if rc != 0 {
        if rc < 0 { err.append("broken PROXY protocol TLV"); }
        return false;
    }
    out.append(all[lo + vs..lo + ve]);
    return true;
}

fn pp_tlv(c: Conn&, name0: const u8[:], out: u8[>..<]&) -> bool {
    if !c.pp_have { return false; }
    var all: u8[>..<] = [];
    let base = c.pb_off + c.pp_sl + c.pp_dl;
    all.append(hn_mem.items[base..base + c.pp_tl]);
    // a private copy of the name: the log call below may reuse the buffer the caller's slice lives in
    var nm: u8[..128] = [];
    nm.append(name0[..if name0.len > 128 { 128 } else { name0.len }]);
    var err: u8[..200] = [];
    let found = pp_tlv_find(all, nm, out, err);
    if err.len > 0 { hl_conn_error(c, 4, -1, err, 0); }
    return found;
}

// $proxy_protocol_addr, _port, _server_addr, _server_port, _tlv_<name>
fn pp_var(c: Conn&, id: i64, name: const u8[:], out: u8[>..<]&) -> bool {
    if !c.pp_have { return false; }
    if id == V_PP_ADDR { out.append(hn_mem.items[c.pb_off..c.pb_off + c.pp_sl]); return true; }
    if id == V_PP_SADDR { out.append(hn_mem.items[c.pb_off + c.pp_sl..c.pb_off + c.pp_sl + c.pp_dl]); return true; }
    if id == V_PP_PORT { format(out, c.pp_sport); return true; }
    if id == V_PP_SPORT { format(out, c.pp_dport); return true; }
    return pp_tlv(c, name, out);
}
