// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Cached time, refreshed once per event-loop iteration like ngx_time_update, and HTTP date parsing
// (ngx_parse_http_time).
import std;
import http.hsys;

var ht_ms: i64 = 0;          // wall clock, milliseconds
var ht_mono: i64 = 0;        // monotonic milliseconds (ngx_current_msec)
var ht_sec: i64 = -1;
var ht_ticks: i64 = 0;        // event-loop iterations
var ht_gmtoff: i64 = 0;
var ht_http: u8[..40] = [];  // "Sat, 28 Nov 2026 13:36:19 GMT"
var ht_logt: u8[..40] = [];  // "28/Nov/2026:13:36:19 +0000"
var ht_iso: u8[..40] = [];   // "2026-11-28T13:36:19+00:00"
var ht_err: u8[..40] = [];   // "2026/11/28 13:36:19"

let HT_DAYS = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];   // 1970-01-01 was a Thursday
let HT_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

// Days since 1970-01-01 -> (year, month 1..12, day 1..31); H. Hinnant's civil_from_days.
fn ht_civil(days: i64) -> i64, i64, i64 {
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (if m <= 2 { 1 } else { 0 });
    return y, m, d;
}

fn ht_two<T>(out: T&, v: i64) { if v < 10 { out.push('0'); } format(out, v); }

// "Sat, 28 Nov 2026 13:36:19 GMT" (ngx_http_time), memoised by second in a direct-mapped table
// (Last-Modified of the files being served repeats on every response).
struct PfDate { sec: i64 = -1, txt: u8[..48] = [] }
var pf_dates: PfDate[1024] = [PfDate {}; 1024];
fn ht_http_date<T>(out: T&, secs: i64) {
    var m .= pf_dates[secs & 1023];
    if m.sec != secs || m.txt.len == 0 { m.txt.clear(); ht_http_date_raw(m.txt, secs); m.sec = secs; }
    out.append(m.txt[..]);
}

// Lowercase hex digits of v (as format_int(out, v, 16) gives them), without a division per digit.
fn pf_hex<B>(out: B&, v: i64) {
    if v < 0 { format_int(out, v, 16); return; }
    var d: u8[16] = [0; 16];
    var n = 0;
    var x = v as u64;
    loop {
        let k = (x & 15) as i64;
        d[15 - n] = if k < 10 { (48 + k) as u8 } else { (87 + k) as u8 };
        n++;
        x = x >> 4;
        if x == 0 { break; }
    }
    out.append(d[16 - n..]);
}

fn ht_http_date_raw<T>(out: T&, secs: i64) {
    let days = div_euclid(secs, 86400);
    let rem = secs - days * 86400;
    let y, m, d = ht_civil(days);
    format(out, HT_DAYS[((days % 7) + 7) % 7], ", ");
    ht_two(out, d);
    format(out, " ", HT_MONTHS[m - 1], " ", y, " ");
    ht_two(out, rem / 3600); out.push(':'); ht_two(out, rem / 60 % 60); out.push(':'); ht_two(out, rem % 60);
    format(out, " GMT");
}

fn ht_tz<T>(out: T&, colon: bool) {
    let off = ht_gmtoff / 60;
    let a = if off < 0 { -off } else { off };
    out.push(if off < 0 { '-' } else { '+' });
    ht_two(out, a / 60);
    if colon { out.push(':'); }
    ht_two(out, a % 60);
}

fn ht_refresh_strings() {
    let s = ht_sec;
    ht_http.clear();
    ht_http_date_raw(ht_http, s);
    ht_gmtoff = hio_gmtoff(s);
    let l = s + ht_gmtoff;
    let days = div_euclid(l, 86400);
    let rem = l - days * 86400;
    let y, m, d = ht_civil(days);
    ht_logt.clear();
    ht_two(ht_logt, d);
    format(ht_logt, "/", HT_MONTHS[m - 1], "/", y, ":");
    ht_two(ht_logt, rem / 3600); ht_logt.push(':'); ht_two(ht_logt, rem / 60 % 60); ht_logt.push(':'); ht_two(ht_logt, rem % 60);
    ht_logt.push(' ');
    ht_tz(ht_logt, false);
    ht_iso.clear();
    format(ht_iso, y, "-"); ht_two(ht_iso, m); ht_iso.push('-'); ht_two(ht_iso, d); ht_iso.push('T');
    ht_two(ht_iso, rem / 3600); ht_iso.push(':'); ht_two(ht_iso, rem / 60 % 60); ht_iso.push(':'); ht_two(ht_iso, rem % 60);
    ht_tz(ht_iso, true);
    ht_err.clear();
    format(ht_err, y, "/"); ht_two(ht_err, m); ht_err.push('/'); ht_two(ht_err, d); ht_err.push(' ');
    ht_two(ht_err, rem / 3600); ht_err.push(':'); ht_two(ht_err, rem / 60 % 60); ht_err.push(':'); ht_two(ht_err, rem % 60);
}

fn ht_tick() {
    ht_ticks++;
    ht_ms = hio_real_ms();
    ht_mono = hio_mono_ms();
    let s = ht_ms / 1000;
    if s != ht_sec { ht_sec = s; ht_refresh_strings(); }
}

// ngx_parse_http_time: RFC 822, RFC 850 and ISO C asctime() dates. Returns seconds since the epoch or -1.
fn ht_parse_http_time(v: const u8[:]) -> i64 {
    let mday = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    var fmt = 0;   // 0 no, 1 rfc822, 2 rfc850, 3 isoc
    let end = v.len;
    var p = 0;
    var day: i64 = 32;
    var year: i64 = 2038;
    while p < end {
        if v[p] == ',' { break; }
        if v[p] == ' ' { fmt = 3; break; }
        p++;
    }
    p++;
    while p < end { if v[p] != ' ' { break; } p++; }
    if end - p < 18 { return -1; }
    if fmt != 3 {
        if v[p] < '0' || v[p] > '9' || v[p + 1] < '0' || v[p + 1] > '9' { return -1; }
        day = (v[p] - '0') as i64 * 10 + (v[p + 1] - '0');
        p += 2;
        if v[p] == ' ' {
            if end - p < 18 { return -1; }
            fmt = 1;
        } else if v[p] == '-' {
            fmt = 2;
        } else { return -1; }
        p++;
    }
    var month: i64 = 0;
    let a = v[p]; let b = v[p + 1]; let c = v[p + 2];
    if a == 'J' { month = if b == 'a' { 0 } else { if c == 'n' { 5 } else { 6 } }; }
    else if a == 'F' { month = 1; }
    else if a == 'M' { month = if c == 'r' { 2 } else { 4 }; }
    else if a == 'A' { month = if b == 'p' { 3 } else { 7 }; }
    else if a == 'S' { month = 8; }
    else if a == 'O' { month = 9; }
    else if a == 'N' { month = 10; }
    else if a == 'D' { month = 11; }
    else { return -1; }
    p += 3;
    if (fmt == 1 && v[p] != ' ') || (fmt == 2 && v[p] != '-') { return -1; }
    p++;
    if fmt == 1 {
        if !ht_digits(v, p, 4) { return -1; }
        year = ht_num(v, p, 4);
        p += 4;
    } else if fmt == 2 {
        if !ht_digits(v, p, 2) { return -1; }
        year = ht_num(v, p, 2);
        year += if year < 70 { 2000 } else { 1900 };
        p += 2;
    }
    if fmt == 3 {
        if v[p] == ' ' { p++; }
        if v[p] < '0' || v[p] > '9' { return -1; }
        day = v[p] - '0';
        p++;
        if v[p] != ' ' {
            if v[p] < '0' || v[p] > '9' { return -1; }
            day = day * 10 + (v[p] - '0');
            p++;
        }
        if end - p < 14 { return -1; }
    }
    if v[p] != ' ' { return -1; }
    p++;
    if !ht_digits(v, p, 2) { return -1; }
    let hour = ht_num(v, p, 2);
    p += 2;
    if v[p] != ':' { return -1; }
    p++;
    if !ht_digits(v, p, 2) { return -1; }
    let mn = ht_num(v, p, 2);
    p += 2;
    if v[p] != ':' { return -1; }
    p++;
    if !ht_digits(v, p, 2) { return -1; }
    let sec = ht_num(v, p, 2);
    p += 2;
    if fmt == 3 {
        if v[p] != ' ' { return -1; }
        p++;
        if !ht_digits(v, p, 4) { return -1; }
        year = ht_num(v, p, 4);
    }
    if hour > 23 || mn > 59 || sec > 59 { return -1; }
    if day == 29 && month == 1 {
        if (year & 3) != 0 || ((year % 100 == 0) && (year % 400) != 0) { return -1; }
    } else if day > mday[month] { return -1; }
    // shift new year to March 1 and start months from 1 (Gauss' formula)
    month -= 1;
    if month <= 0 { month += 12; year -= 1; }
    let days = 365 * year + year / 4 - year / 100 + year / 400 + 367 * month / 12 - 30 + day - 1 - 719527 + 31 + 28;
    return days * 86400 + hour * 3600 + mn * 60 + sec;
}

fn ht_digits(v: const u8[:], p: i64, n: i64) -> bool {
    if p + n > v.len { return false; }
    for i in n { if v[p + i] < '0' || v[p + i] > '9' { return false; } }
    return true;
}
fn ht_num(v: const u8[:], p: i64, n: i64) -> i64 {
    var x: i64 = 0;
    for i in n { x = x * 10 + (v[p + i] - '0'); }
    return x;
}
