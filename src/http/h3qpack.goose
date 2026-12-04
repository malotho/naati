// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// QPACK (RFC 9204): 99-entry static table, dynamic table with encoder/decoder stream processing,
// field section decoding (with Required Insert Count and post-base indexing), and fast response encoding.
// Reuses RFC 7541 Huffman coding and integer/string encoding from http/h2hpack.goose.
import std;
import slice_pool;
import http.hstate;
import http.h2hpack;

let QPACK_STATIC_N = 99;
let QPACK_MAX_CAP = 4096;          // NGINX default NGX_HTTP_V3_MAX_TABLE_CAPACITY
let QPACK_MAX_ENTS = 128;          // 4096 / 32

const QPACK_STATIC_NAMES = [
    ":authority", ":path", "age", "content-disposition", "content-length", "cookie", "date", "etag",
    "if-modified-since", "if-none-match", "last-modified", "link", "location", "referer", "set-cookie",
    ":method", ":method", ":method", ":method", ":method", ":method", ":method",
    ":scheme", ":scheme",
    ":status", ":status", ":status", ":status", ":status",
    "accept", "accept", "accept-encoding", "accept-ranges",
    "access-control-allow-headers", "access-control-allow-headers", "access-control-allow-origin",
    "cache-control", "cache-control", "cache-control", "cache-control", "cache-control", "cache-control",
    "content-encoding", "content-encoding",
    "content-type", "content-type", "content-type", "content-type", "content-type", "content-type",
    "content-type", "content-type", "content-type", "content-type", "content-type",
    "range",
    "strict-transport-security", "strict-transport-security", "strict-transport-security",
    "vary", "vary", "x-content-type-options", "x-xss-protection",
    ":status", ":status", ":status", ":status", ":status", ":status", ":status", ":status", ":status",
    "accept-language",
    "access-control-allow-credentials", "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods", "access-control-allow-methods", "access-control-allow-methods",
    "access-control-expose-headers", "access-control-request-headers",
    "access-control-request-method", "access-control-request-method",
    "alt-svc", "authorization", "content-security-policy", "early-data", "expect-ct", "forwarded",
    "if-range", "origin", "purpose", "server", "timing-allow-origin", "upgrade-insecure-requests",
    "user-agent", "x-forwarded-for", "x-frame-options", "x-frame-options",
];

const QPACK_STATIC_VALUES = [
    "", "/", "0", "", "0", "", "", "",
    "", "", "", "", "", "", "",
    "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT",
    "http", "https",
    "103", "200", "304", "404", "503",
    "*/*", "application/dns-message", "gzip, deflate, br", "bytes",
    "cache-control", "content-type", "*",
    "max-age=0", "max-age=2592000", "max-age=604800", "no-cache", "no-store", "public, max-age=31536000",
    "br", "gzip",
    "application/dns-message", "application/javascript", "application/json", "application/x-www-form-urlencoded",
    "image/gif", "image/jpeg", "image/png", "text/css", "text/html;charset=utf-8", "text/plain", "text/plain;charset=utf-8",
    "bytes=0-",
    "max-age=31536000", "max-age=31536000;includesubdomains", "max-age=31536000;includesubdomains;preload",
    "accept-encoding", "origin", "nosniff", "1;mode=block",
    "100", "204", "206", "302", "400", "403", "421", "425", "500",
    "",
    "FALSE", "TRUE",
    "*",
    "get", "get, post, options", "options",
    "content-length", "content-type",
    "get", "post",
    "clear", "", "script-src 'none';object-src 'none';base-uri 'none'", "1", "", "",
    "", "", "prefetch", "", "*", "1",
    "", "", "deny", "sameorigin",
];

// Dynamic table per HTTP/3 connection: entries in h2_ents ring (QPACK_MAX_ENTS), bytes in hn_mem ring (QPACK_MAX_CAP).
struct QPackTab {
    on: bool = false,
    insert_count: i64 = 0,
    dropped: i64 = 0,
    capacity: i64 = 0,             // current dynamic capacity set by peer encoder (<= QPACK_MAX_CAP)
    used: i64 = 0,                 // sum of (nlen + vlen + 32) of live entries
    pos: i64 = 0,                  // write offset in storage ring
    st_off: i64 = 0, st_cap: i64 = 0,
    e_off: i64 = 0,
}

fn qp_free(t: QPackTab&) {
    if !t.on { return; }
    hn_free_run(t.st_off, t.st_cap);
    h2_ents.free_slice(h2_ents.items[t.e_off..t.e_off + QPACK_MAX_ENTS]);
    t = QPackTab {};
}

fn qp_ensure(t: QPackTab&) {
    if t.on { return; }
    let es = h2_ents.alloc_slice(QPACK_MAX_ENTS);
    t.e_off = h2_ents.items.range_index(es);
    hn_grow(t.st_off, t.st_cap, QPACK_MAX_CAP);
    t.on = true;
}

inline fn qp_ent(t: QPackTab&, abs_idx: i64) -> H2Ent& {
    return h2_ents.items[t.e_off + (abs_idx & 127)];
}

fn qp_copy_ring_fixed(t: QPackTab&, off: i64, len: i64, dst: u8[:]) -> bool {
    if len < 0 || len > dst.len || len > QPACK_MAX_CAP || off < 0 || off >= QPACK_MAX_CAP { return false; }
    let rest = QPACK_MAX_CAP - off;
    if len > rest {
        let tail = len - rest;
        dst[..rest].move_from(hn_mem.items[t.st_off + off..t.st_off + QPACK_MAX_CAP]);
        dst[rest..len].move_from(hn_mem.items[t.st_off..t.st_off + tail]);
    } else if len > 0 {
        dst[..len].move_from(hn_mem.items[t.st_off + off..t.st_off + off + len]);
    }
    return true;
}

fn qp_get_dyn_fixed(t: QPackTab&, abs_idx: i64, name: u8[:], nlen: i64&, val: u8[:], vlen: i64&, want_val: bool) -> bool {
    if !t.on || abs_idx < t.dropped || abs_idx >= t.insert_count { return false; }
    let e = qp_ent(t, abs_idx);
    if e.nlen > name.len || (want_val && e.vlen > val.len) { return false; }
    if !qp_copy_ring_fixed(t, e.noff, e.nlen, name) { return false; }
    nlen = e.nlen;
    if want_val {
        if !qp_copy_ring_fixed(t, e.voff, e.vlen, val) { return false; }
        vlen = e.vlen;
    } else {
        vlen = 0;
    }
    return true;
}

fn qp_copy_ring(t: QPackTab&, off: i64, len: i64, out: u8[>..<]&) {
    let rest = QPACK_MAX_CAP - off;
    if len > rest {
        out.append(hn_mem.items[t.st_off + off..t.st_off + QPACK_MAX_CAP]);
        out.append(hn_mem.items[t.st_off..t.st_off + len - rest]);
    } else {
        out.append(hn_mem.items[t.st_off + off..t.st_off + off + len]);
    }
}

fn qp_put_ring(t: QPackTab&, src: const u8[:]) -> i64 {
    let start = t.pos;
    let rest = QPACK_MAX_CAP - start;
    if src.len > rest {
        hn_mem.items[t.st_off + start..t.st_off + QPACK_MAX_CAP].move_from(src[..rest]);
        hn_mem.items[t.st_off..t.st_off + src.len - rest].move_from(src[rest..]);
        t.pos = src.len - rest;
    } else {
        hn_mem.items[t.st_off + start..t.st_off + start + src.len].move_from(src);
        t.pos = start + src.len;
        if t.pos == QPACK_MAX_CAP { t.pos = 0; }
    }
    return start;
}

fn qp_evict(t: QPackTab&, target: i64) {
    while t.used > target && t.dropped < t.insert_count {
        let e = qp_ent(t, t.dropped);
        t.used -= e.nlen + e.vlen + 32;
        t.dropped++;
    }
}

fn qp_set_capacity(t: QPackTab&, cap: i64) -> bool {
    if cap < 0 || cap > QPACK_MAX_CAP { return false; }
    if cap > 0 { qp_ensure(t); }
    t.capacity = cap;
    qp_evict(t, cap);
    return true;
}

fn qp_insert(t: QPackTab&, name: const u8[:], val: const u8[:]) -> bool {
    let sz = name.len + val.len + 32;
    if sz > t.capacity { return false; }
    qp_ensure(t);
    qp_evict(t, t.capacity - sz);
    if t.insert_count - t.dropped >= QPACK_MAX_ENTS { return false; }
    let noff = qp_put_ring(t, name);
    let voff = qp_put_ring(t, val);
    h2_ents.items[t.e_off + (t.insert_count & 127)] = H2Ent { noff: noff, nlen: name.len, voff: voff, vlen: val.len };
    t.used += sz;
    t.insert_count++;
    return true;
}

fn qp_get_dyn(t: QPackTab&, abs_idx: i64, name: u8[>..<]&, val: u8[>..<]&, want_val: bool) -> bool {
    if !t.on || abs_idx < t.dropped || abs_idx >= t.insert_count { return false; }
    let e = qp_ent(t, abs_idx);
    qp_copy_ring(t, e.noff, e.nlen, name);
    if want_val { qp_copy_ring(t, e.voff, e.vlen, val); }
    return true;
}

// 1 ok, -2 evicted dynamic entry, -1 invalid/non-existent entry.
fn qp_get_dyn_rc(t: QPackTab&, abs_idx: i64, name: u8[>..<]&, val: u8[>..<]&, want_val: bool) -> i64 {
    if t.on && abs_idx >= 0 && abs_idx < t.dropped && t.dropped > 0 { return -2; }
    return if qp_get_dyn(t, abs_idx, name, val, want_val) { 1 } else { -1 };
}

// ---- Prefix integer & string decoding (RFC 7541 §5.1 / RFC 9204 §4.1) ----
// Returns 1 ok, 0 incomplete (need more bytes), -1 error.
fn qp_dec_int(b: const u8[:], pos: i64&, prefix_bits: i64, val: i64&) -> i64 {
    if pos >= b.len { return 0; }
    let mask = (1 << prefix_bits) - 1;
    var v: i64 = b[pos] & mask;
    pos++;
    if v < mask { val = v; return 1; }
    var shift = 0;
    loop {
        if pos >= b.len { return 0; }
        let ch: i64 = b[pos];
        pos++;
        if shift >= 56 { return -1; }
        v += (ch & 127) << shift;
        if v < 0 { return -1; }
        if (ch & 128) == 0 { val = v; return 1; }
        shift += 7;
    }
    return -1;
}

var qp_hbuf: u8[>..<] = [];

// Decodes a QPACK string with Huffman bit at `h_mask` and integer prefix `prefix_bits`.
// Returns 1 ok, 0 incomplete, -1 error.
fn qp_dec_str(b: const u8[:], pos: i64&, h_mask: u8, prefix_bits: i64, out: u8[>..<]&, max_len: i64) -> i64 {
    if pos >= b.len { return 0; }
    let huff = (b[pos] & h_mask) != 0;
    var slen: i64 = 0;
    let rc = qp_dec_int(b, pos, prefix_bits, slen);
    if rc <= 0 { return rc; }
    if (!huff && slen > max_len) || (huff && slen > max_len * 4) { return -1; }
    if pos + slen > b.len { return 0; }
    let raw = b[pos..pos + slen];
    pos += slen;
    if !huff {
        out.append(raw);
        return 1;
    }
    if slen == 0 { return 1; }
    var dmax = max_len + 8;
    if dmax < slen * 2 { dmax = slen * 2; }
    if dmax > 262144 { dmax = 262144; }
    if qp_hbuf.len < dmax { qp_hbuf.resize(dmax, 0); }
    var st: u8 = 0;
    var dp: i64 = 0;
    if !h2_huff_decode(st, raw, qp_hbuf[..dmax], dp, true) { return -1; }
    if dp > max_len { return -1; }
    out.append(qp_hbuf[..dp]);
    return 1;
}

// Processes QPACK encoder stream bytes in `b[0..b.len]`. Advances `consumed` past complete instructions.
// `inserted` receives count of newly inserted entries (for emitting Insert Count Increment on decoder stream).
// Returns true on success, false on QPACK_ENCODER_STREAM_ERROR (0x201).
var qp_en: u8[>..<] = [];
var qp_ev: u8[>..<] = [];
fn qp_process_encoder(t: QPackTab&, b: const u8[:], max_field: i64, consumed: i64&, inserted: i64&) -> bool {
    var pos: i64 = 0;
    inserted = 0;
    while pos < b.len {
        let start = pos;
        let first = b[pos];
        if (first & 0x80) != 0 {
            // 1Txxxxxx: Insert With Name Reference
            let is_stat = (first & 0x40) != 0;
            var idx: i64 = 0;
            let rc1 = qp_dec_int(b, pos, 6, idx);
            if rc1 == 0 { pos = start; break; }
            if rc1 < 0 { return false; }
            qp_ev.clear();
            let rc2 = qp_dec_str(b, pos, 0x80, 7, qp_ev, max_field);
            if rc2 == 0 { pos = start; break; }
            if rc2 < 0 { return false; }
            qp_en.clear();
            if is_stat {
                if idx < 0 || idx >= QPACK_STATIC_N { return false; }
                qp_en.append(QPACK_STATIC_NAMES[idx]);
            } else {
                let abs_idx = t.insert_count - 1 - idx;
                if !qp_get_dyn(t, abs_idx, qp_en, qp_ev, false) { return false; }
            }
            if qp_en.len > max_field || !qp_insert(t, qp_en, qp_ev) { return false; }
            inserted++;
        } else if (first & 0x40) != 0 {
            // 01Hxxxxx: Insert With Literal Name
            qp_en.clear();
            let rc1 = qp_dec_str(b, pos, 0x20, 5, qp_en, max_field);
            if rc1 == 0 { pos = start; break; }
            if rc1 < 0 { return false; }
            qp_ev.clear();
            let rc2 = qp_dec_str(b, pos, 0x80, 7, qp_ev, max_field);
            if rc2 == 0 { pos = start; break; }
            if rc2 < 0 { return false; }
            if !qp_insert(t, qp_en, qp_ev) { return false; }
            inserted++;
        } else if (first & 0x20) != 0 {
            // 001xxxxx: Set Dynamic Table Capacity
            var cap: i64 = 0;
            let rc = qp_dec_int(b, pos, 5, cap);
            if rc == 0 { pos = start; break; }
            if rc < 0 || !qp_set_capacity(t, cap) { return false; }
        } else {
            // 000xxxxx: Duplicate
            var idx: i64 = 0;
            let rc = qp_dec_int(b, pos, 5, idx);
            if rc == 0 { pos = start; break; }
            if rc < 0 { return false; }
            let abs_idx = t.insert_count - 1 - idx;
            qp_en.clear();
            qp_ev.clear();
            if !qp_get_dyn(t, abs_idx, qp_en, qp_ev, true) { return false; }
            if !qp_insert(t, qp_en, qp_ev) { return false; }
            inserted++;
        }
    }
    consumed = pos;
    return true;
}

// Decodes QPACK Field Section Prefix (RIC + Delta Base, RFC 9204 §4.5.1).
// Returns: 1 ready (insert_count >= ric), 0 blocked (insert_count < ric), -1 error.
fn qp_dec_prefix(t: QPackTab&, b: const u8[:], pos: i64&, ric_out: i64&, base_out: i64&) -> i64 {
    var eric: i64 = 0;
    if qp_dec_int(b, pos, 8, eric) != 1 { return -1; }
    var ric: i64 = 0;
    if eric != 0 {
        let max_ents = QPACK_MAX_CAP / 32;
        let full_range = 2 * max_ents;
        if eric > full_range { return -1; }
        let max_val = t.insert_count + max_ents;
        let max_wrapped = (max_val / full_range) * full_range;
        ric = max_wrapped + eric - 1;
        if ric > max_val {
            if ric <= full_range { return -1; }
            ric -= full_range;
        }
        if ric == 0 { return -1; }
    }
    if pos >= b.len { return -1; }
    let sign = (b[pos] & 0x80) != 0;
    var dbase: i64 = 0;
    if qp_dec_int(b, pos, 7, dbase) != 1 { return -1; }
    var base: i64 = 0;
    if !sign {
        base = ric + dbase;
    } else {
        if dbase >= ric { return -1; }
        base = ric - dbase - 1;
    }
    ric_out = ric;
    base_out = base;
    if ric > t.insert_count { return 0; }
    return 1;
}

// Decodes ONE QPACK Field Line from b[pos..b.len] into name/val.
// Returns 1 ok, -1 decompression error.
fn qp_dec_field(t: QPackTab&, ric: i64, base: i64, b: const u8[:], pos: i64&,
                name: u8[>..<]&, val: u8[>..<]&, max_len: i64) -> i64 {
    if pos >= b.len { return -1; }
    name.clear();
    val.clear();
    let first = b[pos];
    if (first & 0x80) != 0 {
        // 1Txxxxxx: Indexed Field Line
        let is_stat = (first & 0x40) != 0;
        var idx: i64 = 0;
        if qp_dec_int(b, pos, 6, idx) != 1 { return -1; }
        if is_stat {
            if idx < 0 || idx >= QPACK_STATIC_N { return -1; }
            name.append(QPACK_STATIC_NAMES[idx]);
            val.append(QPACK_STATIC_VALUES[idx]);
            return 1;
        }
        let abs_idx = base - 1 - idx;
        if abs_idx < 0 || abs_idx >= ric { return -1; }
        return qp_get_dyn_rc(t, abs_idx, name, val, true);
    }
    if (first & 0x40) != 0 {
        // 01NTxxxx: Literal Field Line With Name Reference
        let is_stat = (first & 0x10) != 0;
        var idx: i64 = 0;
        if qp_dec_int(b, pos, 4, idx) != 1 { return -1; }
        if is_stat {
            if idx < 0 || idx >= QPACK_STATIC_N { return -1; }
            name.append(QPACK_STATIC_NAMES[idx]);
        } else {
            let abs_idx = base - 1 - idx;
            if abs_idx < 0 || abs_idx >= ric { return -1; }
            let drc = qp_get_dyn_rc(t, abs_idx, name, val, false);
            if drc < 0 { return drc; }
        }
        if qp_dec_str(b, pos, 0x80, 7, val, max_len) != 1 { return -1; }
        return 1;
    }
    if (first & 0x20) != 0 {
        // 001NHxxx: Literal Field Line With Literal Name
        if qp_dec_str(b, pos, 0x08, 3, name, max_len) != 1 { return -1; }
        if qp_dec_str(b, pos, 0x80, 7, val, max_len) != 1 { return -1; }
        return 1;
    }
    if (first & 0x10) != 0 {
        // 0001xxxx: Indexed Field Line With Post-Base Index
        var idx: i64 = 0;
        if qp_dec_int(b, pos, 4, idx) != 1 { return -1; }
        let abs_idx = base + idx;
        if abs_idx < 0 || abs_idx >= ric { return -1; }
        return qp_get_dyn_rc(t, abs_idx, name, val, true);
    }
    // 0000Nxxx: Literal Field Line With Post-Base Name Reference
    var idx: i64 = 0;
    if qp_dec_int(b, pos, 3, idx) != 1 { return -1; }
    let abs_idx = base + idx;
    if abs_idx < 0 || abs_idx >= ric { return -1; }
    let drc = qp_get_dyn_rc(t, abs_idx, name, val, false);
    if drc < 0 { return drc; }
    if qp_dec_str(b, pos, 0x80, 7, val, max_len) != 1 { return -1; }
    return 1;
}

// ---- QPACK Decoder Stream Instruction Encoders (RFC 9204 §4.4) ----
fn qp_enc_ici(out: u8[>..<]&, inc: i64) { h2_write_int(out, 0x00, 63, inc); }
fn qp_enc_sec_ack(out: u8[>..<]&, sid: u64) { h2_write_int(out, 0x80, 127, sid as i64); }
fn qp_enc_cancel(out: u8[>..<]&, sid: u64) { h2_write_int(out, 0x40, 63, sid as i64); }

// ---- QPACK Static & Zero-Blocking Dynamic Response Encoder (RFC 9204) ----
// With cap <= 4096 and RFC 9204 min entry size 32 B, live entries never exceed 4096/32 = 128,
// so our (used, deleted, insert_count) stay 100% bit-exact with the peer's decoder table forever.
let QPE_N: i64 = 128;
let QPE_MAX_CAP: i64 = 4096;
let QPE_MAX_INFLIGHT: i64 = 256;
let QPE_SRV: u8 = 1;
let QPE_DATE: u8 = 2;
let QPE_CT: u8 = 3;
let QPE_CL: u8 = 4;
let QPE_LM: u8 = 5;
let QPE_ET: u8 = 6;

struct QpEnc {
    peer_cap: u64 = 0,          // peer SETTINGS_QPACK_MAX_TABLE_CAPACITY (for ERIC MaxEntries)
    cap: i64 = 0,               // active dynamic table capacity sent via Set Dynamic Table Capacity (<= 4096)
    used: i64 = 0,
    insert_count: i64 = 0,
    deleted: i64 = 0,
    known_ric: i64 = 0,         // highest insert_count confirmed by client decoder stream (ICI)
    in_flight_refs: i64 = 0,    // count of active entries in in_flight_sids (unacked streams with ric > 0)
    draining: bool = false,     // true while pausing dynamic refs for 1 RTT so in_flight_refs drains to 0 before eviction
    tag: u8[128] = [0; 128],
    sz: u16[128] = [0; 128],
    key: u64[128] = [0; 128],   // per-worker CSPRNG-keyed hash_fast (~2^-64 collision probability) or scalar token/timestamp
    in_flight_sids: u64[256] = [0; 256],
}

inline fn qp_enc_track_ref(e: QpEnc&, sid: u64) {
    if e.in_flight_refs < QPE_MAX_INFLIGHT {
        e.in_flight_sids[e.in_flight_refs] = sid;
        e.in_flight_refs++;
    }
}

// Handles RFC 9204 §4.4.1 Section Acknowledgement: matches sid in in_flight_sids and removes it.
// Returns false if sid had no unacknowledged dynamic section (QPACK_DECODER_STREAM_ERROR).
fn qp_enc_ack_stream(e: QpEnc&, sid: u64) -> bool {
    for k in e.in_flight_refs {
        if e.in_flight_sids[k] == sid {
            e.in_flight_refs--;
            e.in_flight_sids[k] = e.in_flight_sids[e.in_flight_refs];
            return true;
        }
    }
    return false;
}

// Handles RFC 9204 §4.4.2 Stream Cancellation: removes sid if tracked (no-op if stream had no dynamic refs).
fn qp_enc_cancel_stream(e: QpEnc&, sid: u64) {
    for k in e.in_flight_refs {
        if e.in_flight_sids[k] == sid {
            e.in_flight_refs--;
            e.in_flight_sids[k] = e.in_flight_sids[e.in_flight_refs];
            return;
        }
    }
}

fn qp_enc_prefix_zero(out: u8[>..<]&) { out.push(0); out.push(0); }

fn qp_enc_prefix_ric(out: u8[>..<]&, peer_cap: u64, ric: i64) {
    if ric <= 0 { out.push(0); out.push(0); return; }
    let max_ents = (peer_cap >> 5) as i64;
    if max_ents <= 0 { out.push(0); out.push(0); return; }
    let eric = (ric % (2 * max_ents)) + 1;
    h2_write_int(out, 0x00, 255, eric);
    out.push(0);   // S=0, DeltaBase=0 -> Base = Required Insert Count
}

inline fn qp_enc_dyn_ref(out: u8[>..<]&, rel_idx: i64) {
    h2_write_int(out, 0x80, 63, rel_idx);  // 10xxxxxx (dynamic indexed, T=0)
}

fn qp_enc_set_cap(qenc_out: u8[>..<]&, cap: i64) {
    h2_write_int(qenc_out, 0x20, 31, cap); // 001xxxxx (Set Dynamic Table Capacity)
}

// Looks up (tag, key) in QpEnc; returns abs_idx >= 0 iff already acknowledged (abs_idx < known_ric, zero-blocking!).
// If absent and safe to insert (allow_insert && fits without evicting while in_flight_refs > 0), emits an
// Insert With Name Reference (Static) instruction into qenc_out and returns -1 (caller uses static literal this time).
fn qp_enc_lookup_or_insert(e: QpEnc&, qenc_out: u8[>..<]&, allow_insert: bool,
                           tag: u8, key: u64, sidx: i64, name_len: i64, val: const u8[:]) -> i64 {
    if e.cap <= 0 { return -1; }
    if e.draining {
        if e.in_flight_refs > 0 { return -1; }
        e.draining = false;
    }
    var i = e.insert_count - 1;
    while i >= e.deleted {
        let sl = i & 127;
        if e.tag[sl] == tag && e.key[sl] == key {
            return if i < e.known_ric && e.in_flight_refs < QPE_MAX_INFLIGHT { i } else { -1 };
        }
        i--;
    }
    if !allow_insert { return -1; }
    let esz = 32 + name_len + val.len;
    if esz > e.cap { return -1; }
    // RFC 9204 §2.1.1: NEVER evict while any dynamic-ref stream is unacked; simulate eviction before mutating state.
    var sim_used = e.used;
    var sim_del = e.deleted;
    if sim_used + esz > e.cap {
        if e.in_flight_refs > 0 {
            e.draining = true;
            return -1;
        }
        while sim_used + esz > e.cap && sim_del < e.known_ric {
            sim_used -= e.sz[sim_del & 127];
            sim_del++;
        }
        if sim_used + esz > e.cap { return -1; }
    }
    if e.insert_count - sim_del >= QPE_N { return -1; }
    e.used = sim_used;
    e.deleted = sim_del;
    let sl = e.insert_count & 127;
    e.tag[sl] = tag;
    e.key[sl] = key;
    e.sz[sl] = esz as! u16;
    e.used += esz;
    e.insert_count++;
    // 11xxxxxx: Insert With Static Name Reference (T=1, 6-bit prefix)
    h2_write_int(qenc_out, 0xc0, 63, sidx);
    h2_string_encode(qenc_out, val, false);
    return -1;
}

// Matches common exact Content-Type values to RFC 9204 static table indices (1-byte indexed encoding).
fn qp_static_ct_idx(ct: const u8[:]) -> i64 {
    if ct.len == 10 && ct == "text/plain" { return 53; }
    if ct.len == 22 && ct == "application/javascript" { return 45; }
    if ct.len == 16 && ct == "application/json" { return 46; }
    if ct.len == 8 && ct == "text/css" { return 51; }
    if ct.len == 9 && ct == "image/png" { return 50; }
    if ct.len == 10 && ct == "image/jpeg" { return 49; }
    if ct.len == 9 && ct == "image/gif" { return 48; }
    if ct.len == 23 && ct == "text/html;charset=utf-8" { return 52; }
    if ct.len == 24 && ct == "text/plain;charset=utf-8" { return 54; }
    return -1;
}

fn qp_enc_indexed(out: u8[>..<]&, sidx: i64) {
    h2_write_int(out, 0xc0, 63, sidx);     // 11xxxxxx (static indexed)
}

fn qp_enc_name_ref(out: u8[>..<]&, sidx: i64, val: const u8[:]) {
    h2_write_int(out, 0x50, 15, sidx);     // 0101xxxx (static name ref, N=0, T=1)
    h2_string_encode(out, val, false);
}

fn qp_enc_literal(out: u8[>..<]&, name: const u8[:], val: const u8[:]) {
    let hl = h2_huff_len(name, true);
    if hl < name.len {
        h2_write_int(out, 0x28, 7, hl);    // 00101xxx (N=0, H=1, 3-bit prefix)
        h2_huff_encode(out, name, true);
    } else {
        h2_write_int(out, 0x20, 7, name.len);
        for ch in name { out.push(h2_lc(ch)); }
    }
    h2_string_encode(out, val, false);
}

fn qp_enc_status(out: u8[>..<]&, status: i64) {
    if status == 200 { qp_enc_indexed(out, 25); return; }
    if status == 304 { qp_enc_indexed(out, 26); return; }
    if status == 404 { qp_enc_indexed(out, 27); return; }
    if status == 503 { qp_enc_indexed(out, 28); return; }
    if status == 103 { qp_enc_indexed(out, 24); return; }
    if status == 100 { qp_enc_indexed(out, 63); return; }
    if status == 204 { qp_enc_indexed(out, 64); return; }
    if status == 206 { qp_enc_indexed(out, 65); return; }
    if status == 302 { qp_enc_indexed(out, 66); return; }
    if status == 400 { qp_enc_indexed(out, 67); return; }
    if status == 403 { qp_enc_indexed(out, 68); return; }
    if status == 421 { qp_enc_indexed(out, 69); return; }
    if status == 425 { qp_enc_indexed(out, 70); return; }
    if status == 500 { qp_enc_indexed(out, 71); return; }
    var sb: u8[..8] = [];
    format(sb, status);
    qp_enc_name_ref(out, 25, sb);
}
