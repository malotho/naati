// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Sans-I/O HTTP/1.x client codec for the upstream engine: the response status line
// (ngx_http_parse_status_line), header lines (the request parser's hp_header_line with underscores allowed),
// and the chunked body decoder (ngx_http_parse_chunked). Pure functions over byte slices.
import std;
import http.hreq;

let UC_AGAIN = -2;
let UC_ERROR = -1;
let UC_OK = 0;

struct UStatus { code: i64 = 0, version: i64 = 0, start: i64 = -1, end: i64 = -1, count: i64 = 0 }

// The status line at b[0..]: UC_OK with the line consumed up to *pos (after the LF), UC_AGAIN, or UC_ERROR.
fn uc_status_line(b: const u8[:], s: UStatus&, pos: i64&) -> i64 {
    var st = 0;
    var major: i64 = 0;
    var minor: i64 = 0;
    s.code = 0; s.count = 0; s.start = -1; s.end = -1;
    var p = 0;
    while p < b.len {
        let ch = b[p];
        match st {
            0 => { if ch == 'H' { st = 1; } else { return UC_ERROR; } },
            1 => { if ch == 'T' { st = 2; } else { return UC_ERROR; } },
            2 => { if ch == 'T' { st = 3; } else { return UC_ERROR; } },
            3 => { if ch == 'P' { st = 4; } else { return UC_ERROR; } },
            4 => { if ch == '/' { st = 5; } else { return UC_ERROR; } },
            5 => {
                if ch < '1' || ch > '9' { return UC_ERROR; }
                major = ch - '0';
                st = 6;
            },
            6 => {
                if ch == '.' { st = 7; }
                else {
                    if ch < '0' || ch > '9' { return UC_ERROR; }
                    major = major * 10 + (ch - '0');
                    if major > 1 { return UC_ERROR; }
                }
            },
            7 => {
                if ch < '0' || ch > '9' { return UC_ERROR; }
                minor = ch - '0';
                st = 8;
            },
            8 => {
                if ch == ' ' { st = 9; }
                else {
                    if ch < '0' || ch > '9' { return UC_ERROR; }
                    if minor > 99 { return UC_ERROR; }
                    minor = minor * 10 + (ch - '0');
                }
            },
            9 => {
                if ch == ' ' { }
                else {
                    if ch < '0' || ch > '9' { return UC_ERROR; }
                    s.code = s.code * 10 + (ch - '0');
                    s.count++;
                    if s.count == 3 { st = 10; s.start = p - 2; }
                }
            },
            10 => {
                if ch == ' ' || ch == '.' { st = 11; }
                else if ch == 13 { st = 12; }
                else if ch == 10 { break; }
                else { return UC_ERROR; }
            },
            11 => {
                if ch == 13 { st = 12; }
                else if ch == 10 { break; }
            },
            _ => {
                s.end = p - 1;
                if ch == 10 { break; }
                return UC_ERROR;
            },
        }
        p++;
    }
    if p >= b.len { return UC_AGAIN; }
    if s.end < 0 { s.end = p; }
    s.version = major * 1000 + minor;
    pos = p + 1;
    return UC_OK;
}

// ngx_http_parse_chunked (strict CRLF + RFC 9112 §7.1.1 chunk extensions), decoding in place: walks raw bytes and
// reports data runs. Trailer lines are skipped. States are NGINX's sw_* (0..12) plus post-size BWS (13) and chunk-ext (20..28).
// limit_tiny bounds pathological tiny-chunk framing overhead on untrusted client request bodies (never upstream responses).
struct Ck { st: i64 = 0, size: i64 = 0, total: i64 = 0, meta: i64 = 0, keep: bool = false, limit_tiny: bool = false }   // keep: stop before the trailers (CK_TRAILERS)

let CK_DATA = 1;     // a data run [ds, ds + dl) of b
let CK_DONE = 2;     // last chunk and trailers parsed; pos after them
let CK_AGAIN = 0;
let CK_INVALID = -1;
let CK_TRAILERS = 3;  // last chunk parsed with keep: the trailer lines start at pos (ngx_http_parse_chunked keep_trailers)
let CK_META_LIMIT: i64 = 65536;

inline fn ck_is_tchar(ch: u8) -> bool {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
        || ch == '!' || ch == '#' || ch == '$' || ch == '%' || ch == '&' || ch == 39 || ch == '*'
        || ch == '+' || ch == '-' || ch == '.' || ch == '^' || ch == '_' || ch == 96 || ch == '|' || ch == '~';
}
inline fn ck_is_qdtext(ch: u8) -> bool {
    return ch == 9 || ch == ' ' || ch == 0x21 || (ch >= 0x23 && ch <= 0x5b) || (ch >= 0x5d && ch <= 0x7e) || ch >= 0x80;
}
inline fn ck_is_qpair(ch: u8) -> bool {
    return ch == 9 || ch == ' ' || (ch >= 0x21 && ch <= 0x7e) || ch >= 0x80;
}

checkfree fn ck_step(ck: Ck&, b: const u8[:], pos: i64&, ds: i64&, dl: i64&) -> i64 {
    let base = pos;
    if base < 0 || base > b.len { return CK_INVALID; }
    if ck.st == 4 && ck.size == 0 { ck.st = 5; }
    let rem = b[base..];
    for ch, i in rem {
        let p = base + i;
        let lc = ch | 0x20;
        let st = ck.st;
        if st == 4 {
            let avail = rem.len - i;
            let take = if avail < ck.size { avail } else { ck.size };
            ds = p;
            dl = take;
            ck.size -= take;
            ck.total += take;
            if ck.size == 0 { ck.st = 5; }
            pos = p + take;
            return CK_DATA;
        }
        if st == 0 {
            if ch >= '0' && ch <= '9' { ck.size = ch - '0'; ck.st = 1; }
            else if lc >= 'a' && lc <= 'f' { ck.size = lc - 'a' + 10; ck.st = 1; }
            else { return CK_INVALID; }
        } else if st == 1 {
            if ck.size > 576460752303423487 { return CK_INVALID; }
            if ch >= '0' && ch <= '9' {
                if ck.limit_tiny && ch == '0' && ck.size == 0 {
                    ck.meta++;
                    if ck.meta > CK_META_LIMIT { return CK_INVALID; }
                }
                ck.size = ck.size * 16 + (ch - '0');
            }
            else if lc >= 'a' && lc <= 'f' { ck.size = ck.size * 16 + (lc - 'a' + 10); }
            else if ch == 13 { ck.st = if ck.size == 0 { 8 } else { 3 }; }
            else if ch == ';' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 20; }
            else if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 13; }
            else { return CK_INVALID; }
        } else if st == 13 {
            // BWS after chunk-size: RFC 9112 §7.1.1 allows BWS only before ';' (chunk-ext), never before CRLF
            if ch == ';' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 20; }
            else if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
            else { return CK_INVALID; }
        } else if st == 20 {
            if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
            else if ck_is_tchar(ch) { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 21; }
            else { return CK_INVALID; }
        } else if st == 21 {
            if ck_is_tchar(ch) { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
            else if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 22; }
            else if ch == '=' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 23; }
            else if ch == ';' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 20; }
            else if ch == 13 { ck.st = if ck.size == 0 { 8 } else { 3 }; }
            else { return CK_INVALID; }
        } else if st == 22 {
            if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
            else if ch == '=' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 23; }
            else if ch == ';' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 20; }
            else { return CK_INVALID; }
        } else if st == 23 {
            if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
            else if ck_is_tchar(ch) { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 24; }
            else if ch == 34 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 25; }
            else { return CK_INVALID; }
        } else if st == 24 {
            if ck_is_tchar(ch) { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
            else if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 27; }
            else if ch == ';' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 20; }
            else if ch == 13 { ck.st = if ck.size == 0 { 8 } else { 3 }; }
            else { return CK_INVALID; }
        } else if st == 25 {
            if ch == 34 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 28; }
            else if ch == 92 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 26; }
            else if ck_is_qdtext(ch) { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
            else { return CK_INVALID; }
        } else if st == 26 {
            if ck_is_qpair(ch) { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 25; }
            else { return CK_INVALID; }
        } else if st == 28 {
            if ch == 13 { ck.st = if ck.size == 0 { 8 } else { 3 }; }
            else if ch == ';' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 20; }
            else if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 27; }
            else { return CK_INVALID; }
        } else if st == 27 {
            if ch == ' ' || ch == 9 { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
            else if ch == ';' { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 20; }
            else { return CK_INVALID; }
        } else if st == 3 {
            if ch != 10 { return CK_INVALID; }
            if ck.limit_tiny && ck.size > 0 && ck.size < 64 {
                ck.meta += 64 - ck.size;
                if ck.meta > CK_META_LIMIT { return CK_INVALID; }
            }
            ck.st = 4;
        } else if st == 5 {
            if ch != 13 { return CK_INVALID; }
            ck.st = 6;
        } else if st == 6 {
            if ch != 10 { return CK_INVALID; }
            ck.st = 0;
        } else if st == 8 {
            if ch != 10 { return CK_INVALID; }
            if ck.keep { pos = p + 1; ck.st = 101; return CK_TRAILERS; }
            ck.st = 9;
        } else if st == 9 {
            if ch == 13 { ck.st = 10; }
            else if ch == 10 || ch == 0 { return CK_INVALID; }
            else { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } ck.st = 11; }
        } else if st == 10 {
            if ch != 10 { return CK_INVALID; }
            pos = p + 1;
            ck.st = 100;
            return CK_DONE;
        } else if st == 11 {
            if ch == 13 { ck.st = 12; }
            else if ch == 10 || ch == 0 { return CK_INVALID; }
            else { ck.meta++; if ck.meta > CK_META_LIMIT { return CK_INVALID; } }
        } else if st == 12 {
            if ch != 10 { return CK_INVALID; }
            ck.st = 9;
        } else {
            pos = p;
            return CK_DONE;
        }
    }
    pos = b.len;
    if ck.st == 100 { return CK_DONE; }
    return CK_AGAIN;
}
