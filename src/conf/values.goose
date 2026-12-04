// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Directive value parsers, ported from src/core/ngx_parse.c and ngx_string.c (64-bit limits).
// Each returns -1 (NGX_ERROR) on failure.

let MAX_I64: i64 = 9223372036854775807;

// ngx_atoi / ngx_atosz / ngx_atoof: decimal digits only, overflow-checked.
fn ngx_atoi(s: const u8[:]) -> i64 {
    if s.len == 0 { return -1; }
    let cutoff = MAX_I64 / 10;
    let cutlim = MAX_I64 % 10;
    var v: i64 = 0;
    for c in s {
        if c < '0' || c > '9' { return -1; }
        let d: i64 = c - '0';
        if v >= cutoff && (v > cutoff || d > cutlim) { return -1; }
        v = v * 10 + d;
    }
    return v;
}

fn parse_scaled(s: const u8[:], allow_g: bool) -> i64 {
    if s.len == 0 { return -1; }
    let u = s[s.len - 1];
    var len = s.len;
    var scale: i64 = 1;
    if u == 'K' || u == 'k' { len--; scale = 1024; }
    else if u == 'M' || u == 'm' { len--; scale = 1024 * 1024; }
    else if allow_g && (u == 'G' || u == 'g') { len--; scale = 1024 * 1024 * 1024; }
    let v = ngx_atoi(s[..len]);
    if v == -1 || v > MAX_I64 / scale { return -1; }
    return v * scale;
}

fn ngx_parse_size(s: const u8[:]) -> i64 { return parse_scaled(s, false); }
fn ngx_parse_offset(s: const u8[:]) -> i64 { return parse_scaled(s, true); }

// ngx_parse_time: milliseconds when !is_sec, seconds when is_sec.
fn ngx_parse_time(s: const u8[:], is_sec: bool) -> i64 {
    // steps: 0 start, 1 year, 2 month, 3 week, 4 day, 5 hour, 6 min, 7 sec, 8 msec, 9 last
    var valid = false;
    var value: i64 = 0;
    var total: i64 = 0;
    let cutoff = MAX_I64 / 10;
    let cutlim = MAX_I64 % 10;
    var step = if is_sec { 0 } else { 2 };
    var p = 0;
    while p < s.len {
        let c = s[p];
        if c >= '0' && c <= '9' {
            let d: i64 = c - '0';
            if value >= cutoff && (value > cutoff || d > cutlim) { return -1; }
            value = value * 10 + d;
            p++;
            valid = true;
            continue;
        }
        p++;
        var max: i64 = MAX_I64;
        var scale: i64 = 1;
        if c == 'y' { if step > 0 { return -1; } step = 1; scale = 60 * 60 * 24 * 365; }
        else if c == 'M' { if step >= 2 { return -1; } step = 2; scale = 60 * 60 * 24 * 30; }
        else if c == 'w' { if step >= 3 { return -1; } step = 3; scale = 60 * 60 * 24 * 7; }
        else if c == 'd' { if step >= 4 { return -1; } step = 4; scale = 60 * 60 * 24; }
        else if c == 'h' { if step >= 5 { return -1; } step = 5; scale = 60 * 60; }
        else if c == 'm' {
            if p < s.len && s[p] == 's' {
                if is_sec || step >= 8 { return -1; }
                p++;
                step = 8;
                scale = 1;
            } else {
                if step >= 6 { return -1; }
                step = 6;
                scale = 60;
            }
        }
        else if c == 's' { if step >= 7 { return -1; } step = 7; scale = 1; }
        else if c == ' ' { if step >= 7 { return -1; } step = 9; scale = 1; }
        else { return -1; }
        max = MAX_I64 / scale;
        if step != 8 && !is_sec { scale *= 1000; max /= 1000; }
        if value > max { return -1; }
        value *= scale;
        if total > MAX_I64 - value { return -1; }
        total += value;
        value = 0;
        while p < s.len && s[p] == ' ' { p++; }
    }
    if !valid { return -1; }
    if !is_sec {
        if value > MAX_I64 / 1000 { return -1; }
        value *= 1000;
    }
    if total > MAX_I64 - value { return -1; }
    return total + value;
}

fn lower_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for c, i in a {
        let x = if c >= 'A' && c <= 'Z' { c + 32 } else { c };
        if x != b[i] { return false; }
    }
    return true;
}
