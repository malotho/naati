// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Zero-alloc, zero-copy fast-response memo table and HTTP/1.1 in-place GET scanner.
// Shared between the HTTP/1.1 keepalive/pipelined fast path (hconn.goose) and the HTTP/2 fast path (h2.goose).
// Cache keys always include (addr, ssl_srv, host, uri) so SNI-selected virtual hosts never alias.
// Storage is split into four fixed-size power-of-2-stride tables (PfFastMeta 256B, PfFastKey 512B,
// PfFastH2 512B, PfFastH1 2048B) so hot lookup/validation stays in 2-3 cache lines with shift indexing
// and zero runtime bounds checks.
import std;
import core.sys;
import core.hash;
import conf.http_conf;
import http.hreq;
import http.htime;
import http.hfile;
import http.h2hpack;
import http.h3qpack;

let PF_FR_N: i64 = 256;
let PF_FR_MASK: u64 = 255;
let PF_FR_INLINE_MAX: i64 = 1536;
let PF_FR_STATIC_MAX: i64 = 262144;

// Exact 256-byte (1 << 8) hot metadata slot: all fields naturally aligned under Goose's packed struct layout.
struct PfFastMeta {
    h: u64 = 0,
    addr: i64 = -1,
    ssl_srv: i64 = -1,
    body_len: i64 = 0,
    body_off: i64 = 0,
    h1_date_sec: i64 = -1,
    h2_date_sec: i64 = -1,
    h3_date_sec: i64 = -1,
    checked_tick: i64 = -1,
    checked_gen: i64 = -1,
    fc_h: u64 = 0,
    fc_plen: i64 = 0,
    ka_requests: i64 = 1000,
    ka_timeout: i64 = 75000,
    ka_time: i64 = 3600000,
    fc_st: FileStat = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 },
    loc: i32 = -1,
    srv: i32 = -1,
    fc_ent: i32 = -1,
    alog_file: i32 = -1,
    ka_disable: i32 = 2,
    chb_size: i32 = 1024,
    max_headers: i32 = 100,
    h2_chunk: i32 = 8192,
    h1_hdr_len: i32 = 0,
    h1_date_off: i32 = 0,
    kind: u8 = 0,
    h1_has_body: bool = false,
    valid: bool = false,
    h2_ok: bool = false,
    h2_allowed: bool = false,
    h3_ok: bool = false,
    h3_allowed: bool = false,
    enc: u8 = 0,               // 0 identity / *_static always, 1 brotli_static on (br), 2 gzip_static on (gzip)
    h1_conn_off: i32 = 0,      // byte offset of "Connection: keep-alive\r\n" (24 B) in pf_fr_h1[slot].wire
    lingering_close: u8 = 1,   // L.lingering_close (0 off, 1 on, 2 always)
    chk_precomp: u8 = 0,       // bit 0: verify <base>.br absent; bit 1: verify <base>.gz absent
    deny_ae: u8 = 0,           // bit 0: skip slot if client accepts br; bit 1: skip slot if client accepts gzip
    chk_flags: u8 = 0,         // bit 0: cached path ends with ".gz" (strip 3 bytes before checking ".br")
    checked_ms: i64 = -1,      // monotonic ms of last stat validation (for open_file_cache_valid)
    ofc_valid_ms: i64 = 0,     // 0 when open_file_cache off, else L.ofc_valid
    ofc_errors: u8 = 0,        // 1 when open_file_cache + open_file_cache_errors on
    rsv_tail1: u8[7] = [0; 7],
    rsv_tail2: u64 = 0,
}

// Exact 512-byte (1 << 9) key verification slot (129 + 258 + 125 = 512).
struct PfFastKey {
    host: u8[..128] = [],
    uri: u8[..256] = [],
    rsv_k: u8[125] = [0; 125],
}

// Exact 2048-byte (1 << 11) prebuilt HTTP/1.1 wire response slot (2 + 2046 = 2048).
struct PfFastH1 {
    wire: u8[..2046] = [],
}

// Exact 256-byte (1 << 8) compact HTTP/2 response metadata slot for per-connection HPACK dynamic encoding (H2Enc).
struct PfFastH2 {
    ct_h: u64 = 0,
    lm_sec: i64 = -1,
    ct: u8[..48] = [],
    cl: u8[..24] = [],
    lm: u8[..48] = [],
    et: u8[..48] = [],
    srv_tok: u8 = 0,      // 0 "nginx", 1 "nginx/1.30.8"
    ce_enc: u8 = 0,       // 0 none, 1 "br", 2 "gzip"
    emit_vary: bool = false,
    has_etag: bool = false,
    has_ar: bool = false,
    rsv_h2: u8[63] = [0; 63],
}

var pf_fr_meta: PfFastMeta[256] = [PfFastMeta {}; 256];
var pf_fr_key: PfFastKey[256] = [PfFastKey {}; 256];
var pf_fr_h1: PfFastH1[256] = [PfFastH1 {}; 256];
var pf_fr_h2: PfFastH2[256] = [PfFastH2 {}; 256];
var pf_fr_count: i64 = 0;
var pf_fr_br_count: i64 = 0;
var pf_fr_gz_count: i64 = 0;
var pf_fr_gen: u64 = 1;

struct PfDynEnt {
    gen: u64 = 0,
    addr: i64 = -1,
    ssl_srv: i64 = -1,
    srv: i32 = -1,
    loc: i32 = -1,
    uri: u8[..64] = [],
}
var pf_dyn_cache: PfDynEnt[16] = [PfDynEnt {}; 16];
var pf_dyn_gen: u64 = 1;

var pf_chk_path: u8[>..<] = [];

fn pf_fr_clear() {
    pf_dyn_gen++;
    if pf_fr_count == 0 && pf_fr_br_count == 0 && pf_fr_gz_count == 0 { return; }
    for i in PF_FR_N { pf_fr_meta[i].valid = false; }
    pf_fr_count = 0;
    pf_fr_br_count = 0;
    pf_fr_gz_count = 0;
    pf_fr_gen++;
}

checkfree inline fn pf_fr_base_hash(addr: i64, ssl_srv: i64, host: const u8[:], uri: const u8[:]) -> u64 {
    return hash_fast2(addr as! u64, (ssl_srv + 2) as! u64, host, uri);
}

checkfree inline fn pf_fr_hash(addr: i64, ssl_srv: i64, enc: u8, host: const u8[:], uri: const u8[:]) -> u64 {
    let base = pf_fr_base_hash(addr, ssl_srv, host, uri);
    return if enc == 0 { base } else { hash_fast_mix(base, enc as u64) };
}

// Clean key guard shared by H1 and H2 cache population (also guarantees uri needs zero access_log escaping).
checkfree fn pf_fr_clean_key(host: const u8[:], uri: const u8[:]) -> bool {
    if host.len == 0 || host.len > 128 || uri.len == 0 || uri.len > 256 { return false; }
    if uri[0] != '/' { return false; }
    var prev: u8 = 0;
    for b in uri {
        if b <= 0x20 || b >= 0x7f || b == '?' || b == '%' || b == '#' || b == 92 || b == '"' { return false; }
        if prev == '/' && (b == '/' || b == '.') { return false; }
        prev = b;
    }
    var hprev: u8 = 0;
    for b in host {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
            || b == '.' || b == '-' || b == ':' || b == '[' || b == ']';
        if !ok { return false; }
        if hprev == '.' && b == '.' { return false; }
        hprev = b;
    }
    return true;
}

fn pf_fr_fill_common(slot: i64, h: u64, addr: i64, ssl_srv: i64, enc: u8, srv: i64, loc: i64, host: const u8[:], uri: const u8[:]) {
    pf_fr_gen++;
    let s = slot & 255;
    let L .= hc_locs[loc];
    let S .= hc_srvs[srv];
    var m .= pf_fr_meta[s];
    m.h = h;
    m.addr = addr;
    m.ssl_srv = ssl_srv;
    m.enc = enc;
    m.srv = srv as! i32;
    m.loc = loc as! i32;
    m.alog_file = if L.alog_off { -1 } else { hc_alogs[L.alog_start].file as! i32 };
    m.ka_requests = L.ka_requests;
    m.ka_timeout = L.ka_timeout;
    m.ka_time = L.ka_time;
    m.ka_disable = L.ka_disable as! i32;
    m.lingering_close = L.lingering_close as! u8;
    m.chk_precomp = 0;
    m.deny_ae = 0;
    m.chk_flags = 0;
    m.checked_ms = -1;
    m.ofc_valid_ms = if L.ofc_max > 0 { L.ofc_valid } else { 0 };
    m.ofc_errors = if L.ofc_max > 0 && L.ofc_errors { 1 } else { 0 };
    m.h1_conn_off = 0;
    m.chb_size = if S.chb_size > 2147483647 { 2147483647 } else { S.chb_size as! i32 };
    m.max_headers = if S.max_headers > 2147483647 { 2147483647 } else { S.max_headers as! i32 };
    m.h2_chunk = if L.h2_chunk > 2147483647 { 2147483647 } else { L.h2_chunk as! i32 };
    m.h2_allowed = S.h2_on || hc_addrs[addr].h2;
    m.h3_allowed = S.h3_on;
    m.h2_date_sec = -1;
    m.h3_date_sec = -1;
    var k .= pf_fr_key[s];
    k.host.clear(); k.host.append(host);
    k.uri.clear(); k.uri.append(uri);
    // Compact H2/H3 shared metadata for per-connection H2Enc / QpEnc
    var h2e .= pf_fr_h2[s];
    h2e.srv_tok = if L.server_tokens == 0 { 0 } else { 1 };
    h2e.ce_enc = 0;
    h2e.emit_vary = false;
    h2e.has_etag = false;
    h2e.has_ar = false;
    h2e.lm_sec = -1;
    h2e.ct.clear();
    h2e.cl.clear();
    h2e.lm.clear();
    h2e.et.clear();
}

fn pf_fr_put_ret(addr: i64, ssl_srv: i64, srv: i64, loc: i64, host: const u8[:], uri: const u8[:]) {
    if !pf_fr_clean_key(host, uri) { return; }
    let L .= hc_locs[loc];
    let body = hs(L.fast_ret_body);
    let h = pf_fr_hash(addr, ssl_srv, 0, host, uri);
    let slot = (h & PF_FR_MASK) as! i64;
    var m .= pf_fr_meta[slot];
    let was_valid = m.valid;
    let was_enc = if m.valid { m.enc } else { 0 };
    pf_fr_fill_common(slot, h, addr, ssl_srv, 0, srv, loc, host, uri);
    if was_enc == 1 && pf_fr_br_count > 0 { pf_fr_br_count--; }
    else if was_enc == 2 && pf_fr_gz_count > 0 { pf_fr_gz_count--; }
    m.kind = 1;
    m.fc_ent = -1;
    m.body_off = L.fast_ret_body.off;
    m.body_len = body.len;
    var h1 .= pf_fr_h1[slot];
    h1.wire.clear();
    h1.wire.append(if L.server_tokens == 0 { "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: " } else { "HTTP/1.1 200 OK\r\nServer: nginx/1.30.8\r\nDate: " });
    m.h1_date_off = h1.wire.len as! i32;
    h1.wire.append(ht_http);
    m.h1_date_sec = ht_sec;
    h1.wire.append(hs(L.fast_ret_h1));
    m.h1_conn_off = h1.wire.len as! i32;
    h1.wire.append("Connection: keep-alive\r\n\r\n");
    m.h1_hdr_len = h1.wire.len as! i32;
    if body.len <= PF_FR_INLINE_MAX && h1.wire.len + body.len <= 2046 {
        if body.len > 0 { h1.wire.append(body); }
        m.h1_has_body = true;
    } else {
        m.h1_has_body = false;
    }
    // H2/H3 metadata: Content-Type + Content-Length
    var cl: u8[>..] = [];
    format(cl, body.len);
    let dt = hs(L.default_type);
    var h2e .= pf_fr_h2[slot];
    if dt.len <= 48 && cl.len <= 24 {
        h2e.ct.clear(); h2e.ct.append(dt);
        h2e.ct_h = hash_fast(dt);
        h2e.cl.clear(); h2e.cl.append(cl);
        m.h2_ok = true;
        m.h3_ok = true;
    } else {
        m.h2_ok = false;
        m.h3_ok = false;
    }
    m.valid = true;
    if !was_valid { pf_fr_count++; }
}

fn pf_fr_put_static(addr: i64, ssl_srv: i64, srv: i64, loc: i64, ent: i64, host: const u8[:], uri: const u8[:],
                    chk_precomp: u8, deny_ae: u8) {
    if !pf_fr_clean_key(host, uri) || ent < 0 || ent >= fc_ents.len { return; }
    let fe .= fc_ents[ent];
    if !fe.live || fe.st.size > PF_FR_STATIC_MAX || fe.ct_loc != loc { return; }
    let L .= hc_locs[loc];
    let h = pf_fr_hash(addr, ssl_srv, 0, host, uri);
    let slot = (h & PF_FR_MASK) as! i64;
    var m .= pf_fr_meta[slot];
    let was_valid = m.valid;
    let was_enc = if m.valid { m.enc } else { 0 };
    pf_fr_fill_common(slot, h, addr, ssl_srv, 0, srv, loc, host, uri);
    if was_enc == 1 && pf_fr_br_count > 0 { pf_fr_br_count--; }
    else if was_enc == 2 && pf_fr_gz_count > 0 { pf_fr_gz_count--; }
    m.chk_precomp = chk_precomp;
    m.deny_ae = deny_ae;
    m.kind = 2;
    m.fc_ent = ent as! i32;
    m.fc_h = fe.h;
    m.fc_plen = fe.plen;
    m.fc_st = fe.st;
    m.checked_tick = ht_ticks;
    m.checked_ms = ht_mono;
    m.checked_gen = pf_stat_gen;
    m.body_off = fe.off;
    m.body_len = fe.st.size;
    var h1 .= pf_fr_h1[slot];
    h1.wire.clear();
    h1.wire.append(if L.server_tokens == 0 { "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: " } else { "HTTP/1.1 200 OK\r\nServer: nginx/1.30.8\r\nDate: " });
    m.h1_date_off = h1.wire.len as! i32;
    h1.wire.append(ht_http);
    m.h1_date_sec = ht_sec;
    h1.wire.append("\r\nContent-Type: ");
    h1.wire.append(fe.ct_str[..]);
    h1.wire.append(fe.h1_mid[..]);
    m.h1_conn_off = h1.wire.len as! i32;
    h1.wire.append("Connection: keep-alive\r\n");
    if L.etag { h1.wire.append(fe.h1_et[..]); }
    if L.max_ranges != 0 { h1.wire.append("Accept-Ranges: bytes\r\n"); }
    h1.wire.append("\r\n");
    m.h1_hdr_len = h1.wire.len as! i32;
    if fe.st.size <= PF_FR_INLINE_MAX && h1.wire.len + fe.st.size <= 2046 {
        if fe.st.size > 0 { h1.wire.append(fc_data.items[fe.off..fe.off + fe.st.size]); }
        m.h1_has_body = true;
    } else {
        m.h1_has_body = false;
    }
    // H2/H3 metadata: Content-Type + Content-Length + Last-Modified + [ETag] + [Accept-Ranges]
    var cl: u8[>..] = [];
    format(cl, fe.st.size);
    var h2e .= pf_fr_h2[slot];
    if fe.ct_str.len <= 48 && cl.len <= 24 && fe.lm.len <= 48 && fe.et.len <= 48 {
        h2e.ct.clear(); h2e.ct.append(fe.ct_str[..]);
        h2e.ct_h = hash_fast(fe.ct_str[..]);
        h2e.cl.clear(); h2e.cl.append(cl);
        h2e.lm_sec = fe.lm_sec;
        h2e.lm.clear(); h2e.lm.append(fe.lm[..]);
        h2e.has_etag = L.etag;
        if L.etag { h2e.et.clear(); h2e.et.append(fe.et[..]); }
        h2e.has_ar = L.max_ranges != 0;
        m.h2_ok = true;
        m.h3_ok = true;
    } else {
        m.h2_ok = false;
        m.h3_ok = false;
    }
    m.valid = true;
    if !was_valid { pf_fr_count++; }
}

// Populates a precompressed .br or .gz fast-response slot for H1, H2, and H3
// (enc=1 for brotli_static on, enc=2 for gzip_static on, enc=0 for *_static always).
fn pf_fr_put_static_enc(addr: i64, ssl_srv: i64, enc: u8, srv: i64, loc: i64, ent: i64,
                        host: const u8[:], uri: const u8[:], ct: const u8[:], emit_vary: bool,
                        ce_tok: const u8[:], ce_qidx: i64,
                        chk_precomp: u8, deny_ae: u8, chk_flags: u8) {
    if !pf_fr_clean_key(host, uri) || ent < 0 || ent >= fc_ents.len || ct.len == 0 || ct.len > 48 || !no_crlf_nul(ct) { return; }
    let fe .= fc_ents[ent];
    if !fe.live || fe.st.size > PF_FR_STATIC_MAX { return; }
    let L .= hc_locs[loc];
    let h = pf_fr_hash(addr, ssl_srv, enc, host, uri);
    let slot = (h & PF_FR_MASK) as! i64;
    var m .= pf_fr_meta[slot];
    let was_valid = m.valid;
    let was_enc = if m.valid { m.enc } else { 0 };
    pf_fr_fill_common(slot, h, addr, ssl_srv, enc, srv, loc, host, uri);
    if was_enc == 1 && enc != 1 && pf_fr_br_count > 0 { pf_fr_br_count--; }
    else if was_enc != 1 && enc == 1 { pf_fr_br_count++; }
    if was_enc == 2 && enc != 2 && pf_fr_gz_count > 0 { pf_fr_gz_count--; }
    else if was_enc != 2 && enc == 2 { pf_fr_gz_count++; }
    m.chk_precomp = chk_precomp;
    m.deny_ae = deny_ae;
    m.chk_flags = chk_flags;
    m.kind = 2;
    m.fc_ent = ent as! i32;
    m.fc_h = fe.h;
    m.fc_plen = fe.plen;
    m.fc_st = fe.st;
    m.checked_tick = ht_ticks;
    m.checked_ms = ht_mono;
    m.checked_gen = pf_stat_gen;
    m.body_off = fe.off;
    m.body_len = fe.st.size;
    var h1 .= pf_fr_h1[slot];
    h1.wire.clear();
    h1.wire.append(if L.server_tokens == 0 { "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: " } else { "HTTP/1.1 200 OK\r\nServer: nginx/1.30.8\r\nDate: " });
    m.h1_date_off = h1.wire.len as! i32;
    h1.wire.append(ht_http);
    m.h1_date_sec = ht_sec;
    h1.wire.append("\r\nContent-Type: ");
    h1.wire.append(ct);
    h1.wire.append(fe.h1_mid[..]);
    m.h1_conn_off = h1.wire.len as! i32;
    h1.wire.append("Connection: keep-alive\r\n");
    if emit_vary { h1.wire.append("Vary: Accept-Encoding\r\n"); }
    if L.etag { h1.wire.append(fe.h1_et[..]); }
    h1.wire.append("Content-Encoding: ");
    h1.wire.append(ce_tok);
    h1.wire.append("\r\n");
    if L.max_ranges != 0 { h1.wire.append("Accept-Ranges: bytes\r\n"); }
    h1.wire.append("\r\n");
    m.h1_hdr_len = h1.wire.len as! i32;
    if fe.st.size <= PF_FR_INLINE_MAX && h1.wire.len + fe.st.size <= 2046 {
        if fe.st.size > 0 { h1.wire.append(fc_data.items[fe.off..fe.off + fe.st.size]); }
        m.h1_has_body = true;
    } else {
        m.h1_has_body = false;
    }
    var cl: u8[>..] = [];
    format(cl, fe.st.size);
    // H2/H3 metadata: Content-Type + Content-Length + Last-Modified + [Vary] + [ETag] + Content-Encoding + [Accept-Ranges]
    var h2e .= pf_fr_h2[slot];
    if ct.len <= 48 && cl.len <= 24 && fe.lm.len <= 48 && fe.et.len <= 48 {
        h2e.ct.clear(); h2e.ct.append(ct);
        h2e.ct_h = hash_fast(ct);
        h2e.cl.clear(); h2e.cl.append(cl);
        h2e.lm_sec = fe.lm_sec;
        h2e.lm.clear(); h2e.lm.append(fe.lm[..]);
        h2e.emit_vary = emit_vary;
        h2e.has_etag = L.etag;
        if L.etag { h2e.et.clear(); h2e.et.append(fe.et[..]); }
        h2e.ce_enc = if ce_qidx == 42 { 1 } else { 2 };
        h2e.has_ar = L.max_ranges != 0;
        m.h2_ok = true;
        m.h3_ok = true;
    } else {
        m.h2_ok = false;
        m.h3_ok = false;
    }
    m.valid = true;
    if !was_valid { pf_fr_count++; }
}

checkfree inline fn pf_fr_meta_match(h: u64, addr: i64, ssl_srv: i64, enc: u8) -> i64 {
    let slot = (h & PF_FR_MASK) as! i64;
    if slot < 0 || slot >= PF_FR_N { return -1; }
    let m .= pf_fr_meta[slot];
    if !m.valid || m.h != h || m.addr != addr || m.ssl_srv != ssl_srv || m.enc != enc { return -1; }
    return slot;
}

// Single-hash lookup for enc=1 (.br), enc=2 (.gz), then enc=0 (identity/always) — out-of-line to avoid I-cache bloat.
fn pf_fr_lookup_enc(addr: i64, ssl_srv: i64, ae_br: bool, ae_gz: bool, host: const u8[:], uri: const u8[:]) -> i64 {
    if pf_fr_count == 0 { return -1; }
    let base = pf_fr_base_hash(addr, ssl_srv, host, uri);
    if ae_br && pf_fr_br_count > 0 {
        let h1 = hash_fast_mix(base, 1);
        let s1 = pf_fr_meta_match(h1, addr, ssl_srv, 1);
        if s1 >= 0 {
            let k1 .= pf_fr_key[s1 & 255];
            if k1.uri[..] == uri && k1.host[..] == host { return s1; }
        }
    }
    if ae_gz && pf_fr_gz_count > 0 {
        let h2 = hash_fast_mix(base, 2);
        let s2 = pf_fr_meta_match(h2, addr, ssl_srv, 2);
        if s2 >= 0 {
            let m2 .= pf_fr_meta[s2 & 255];
            if !((m2.deny_ae & 1) != 0 && ae_br) {
                let k2 .= pf_fr_key[s2 & 255];
                if k2.uri[..] == uri && k2.host[..] == host { return s2; }
            }
        }
    }
    let s0 = pf_fr_meta_match(base, addr, ssl_srv, 0);
    if s0 < 0 { return -1; }
    let m0 .= pf_fr_meta[s0 & 255];
    if ((m0.deny_ae & 1) != 0 && ae_br) || ((m0.deny_ae & 2) != 0 && ae_gz) { return -1; }
    let k0 .= pf_fr_key[s0 & 255];
    if k0.uri[..] != uri || k0.host[..] != host { return -1; }
    return s0;
}

// Returns true iff <base><suf> does not exist on disk (uses pf_stat_get_ofc positive+negative cache).
fn pf_fr_check_absent(base: const u8[:], suf: const u8[:], valid_ms: i64, cache_err: bool) -> bool {
    pf_chk_path.clear();
    pf_chk_path.append(base);
    pf_chk_path.append(suf);
    var st = hf_stat0();
    var serr: i32 = 0;
    if pf_stat_get_ofc(pf_chk_path[..], valid_ms, cache_err, st, serr) {
        return serr != 0;
    }
    let r = io_stat(pf_chk_path[..], st);
    if r == 0 {
        pf_stat_put(pf_chk_path[..], st);
        return false;
    }
    pf_stat_put_err(pf_chk_path[..], (-r) as! i32);
    return true;
}

// Invalidates a cached slot while keeping pf_fr_count / pf_fr_br_count / pf_fr_gz_count exact.
fn pf_fr_invalidate(s: i64) {
    var m .= pf_fr_meta[s];
    if !m.valid { return; }
    m.valid = false;
    if pf_fr_count > 0 { pf_fr_count--; }
    if m.enc == 1 && pf_fr_br_count > 0 { pf_fr_br_count--; }
    else if m.enc == 2 && pf_fr_gz_count > 0 { pf_fr_gz_count--; }
}

// Shared per-tick / open_file_cache static-file stat & precompressed-twin absence check for pf_fr_validate_{h1,h2,h3}_slow.
fn pf_fr_validate_static_slow(s: i64) -> bool {
    var m .= pf_fr_meta[s];
    if m.fc_ent < 0 || m.fc_ent >= fc_ents.len { pf_fr_invalidate(s); return false; }
    let fe .= fc_ents[m.fc_ent];
    if !fe.live || fe.h != m.fc_h || fe.plen != m.fc_plen || !hf_same(fe.st, m.fc_st) {
        pf_fr_invalidate(s);
        return false;
    }
    let fresh = m.checked_gen == pf_stat_gen
        && (m.checked_tick == ht_ticks || (m.ofc_valid_ms > 0 && m.checked_ms >= 0 && ht_mono - m.checked_ms < m.ofc_valid_ms));
    if !fresh {
        let path = fc_data.items[fe.off + fe.cap - fe.plen..fe.off + fe.cap];
        var st = hf_stat0();
        var serr: i32 = 0;
        let vms = m.ofc_valid_ms;
        let cerr = m.ofc_errors != 0;
        if pf_stat_get_ofc(path, vms, cerr, st, serr) {
            if serr != 0 { pf_fr_invalidate(s); return false; }
        } else {
            let r = io_stat(path, st);
            if r != 0 {
                pf_stat_put_err(path, (-r) as! i32);
                pf_fr_invalidate(s);
                return false;
            }
            pf_stat_put(path, st);
        }
        if !hf_same(fe.st, st) { pf_fr_invalidate(s); return false; }
        if m.chk_precomp != 0 {
            let base = if (m.chk_flags & 1) != 0 && path.len > 3 { path[..path.len - 3] } else { path };
            if (m.chk_precomp & 1) != 0 && !pf_fr_check_absent(base, ".br", vms, cerr) { pf_fr_invalidate(s); return false; }
            if (m.chk_precomp & 2) != 0 && !pf_fr_check_absent(base, ".gz", vms, cerr) { pf_fr_invalidate(s); return false; }
        }
        m.checked_tick = ht_ticks;
        m.checked_ms = ht_mono;
        m.checked_gen = pf_stat_gen;
    }
    return true;
}

// Slow path for pf_fr_validate_h1: static stat check (at most 1/tick or 1/ofc_valid) and 1s H1 Date refresh.
fn pf_fr_validate_h1_slow(slot: i64) -> bool {
    let s = slot & 255;
    var m .= pf_fr_meta[s];
    if m.kind == 2 && !pf_fr_validate_static_slow(s) { return false; }
    if m.h1_date_sec != ht_sec {
        let doff: i64 = m.h1_date_off;
        pf_fr_h1[s].wire[doff..doff + 29].move_from(ht_http[..]);
        m.h1_date_sec = ht_sec;
    }
    return true;
}

inline fn pf_fr_validate_h1_ent(slot: i64) -> bool {
    let s = slot & 255;
    let m .= pf_fr_meta[s];
    if m.kind == 1 && m.h1_date_sec == ht_sec { return true; }
    var ok = false;
    if m.kind == 2 && m.h1_date_sec == ht_sec && m.checked_gen == pf_stat_gen
        && (m.checked_tick == ht_ticks || (m.ofc_valid_ms > 0 && ht_mono - m.checked_ms < m.ofc_valid_ms)) {
        let ei: i64 = m.fc_ent;
        if ei >= 0 && ei < fc_ents.len {
            let fe .= fc_ents[ei];
            ok = fe.live && fe.h == m.fc_h && fe.plen == m.fc_plen && hf_same(fe.st, m.fc_st);
        }
    }
    guard ok else { return pf_fr_validate_h1_slow(s); }
    return true;
}

// Slow path for pf_fr_validate_h2: static stat check (Date is encoded per-connection via H2Enc).
fn pf_fr_validate_h2_slow(slot: i64) -> bool {
    let s = slot & 255;
    let m .= pf_fr_meta[s];
    if !m.h2_ok { return false; }
    if m.kind == 2 && !pf_fr_validate_static_slow(s) { return false; }
    return true;
}

inline fn pf_fr_validate_h2_ent(slot: i64) -> bool {
    let s = slot & 255;
    let m .= pf_fr_meta[s];
    if !m.h2_ok { return false; }
    if m.kind == 1 { return true; }
    var ok = false;
    if m.kind == 2 && m.checked_gen == pf_stat_gen
        && (m.checked_tick == ht_ticks || (m.ofc_valid_ms > 0 && ht_mono - m.checked_ms < m.ofc_valid_ms)) {
        let ei: i64 = m.fc_ent;
        if ei >= 0 && ei < fc_ents.len {
            let fe .= fc_ents[ei];
            ok = fe.live && fe.h == m.fc_h && fe.plen == m.fc_plen && hf_same(fe.st, m.fc_st);
        }
    }
    guard ok else { return pf_fr_validate_h2_slow(s); }
    return true;
}

// Clean dynamic URI path validator (before '?'): rejects traversal, percent-encoding, control bytes, fragments.
checkfree fn pf_clean_dyn_path(uri: const u8[:]) -> bool {
    if uri.len == 0 || uri.len > 256 || uri[0] != '/' { return false; }
    var prev: u8 = 0;
    for b in uri {
        if b <= 0x20 || b >= 0x7f || b == '%' || b == '#' || b == 92 || b == '"' { return false; }
        if prev == '/' && (b == '/' || b == '.') { return false; }
        prev = b;
    }
    return true;
}

// Fast zero-alloc server + location resolver for single-vhost addresses without regex locations.
// Returns true iff the matched location has L.fast_dyn == true (safe to dispatch via hm_fast_dyn).
fn pf_dyn_match(addr: i64, ssl_srv: i64, host: const u8[:], uri: const u8[:], out_srv: i64&, out_loc: i64&) -> bool {
    if !hc_has_fast_dyn || addr < 0 || addr >= hc_addrs.len { return false; }
    var dslot: i64 = -1;
    if uri.len <= 64 {
        dslot = (hash_fast2(addr as! u64, (ssl_srv + 2) as! u64, uri, uri[0..0]) & 15) as! i64;
        let de .= pf_dyn_cache[dslot];
        if de.gen == pf_dyn_gen && de.addr == addr && de.ssl_srv == ssl_srv && de.uri[..] == uri {
            out_srv = de.srv;
            out_loc = de.loc;
            return true;
        }
    }
    let A .= hc_addrs[addr];
    if A.has_regex { return false; }
    let srv = if ssl_srv >= 0 { ssl_srv } else { A.def_srv };
    if srv != A.def_srv { return false; }
    for k in A.an_n {
        if hc_anames[A.an_start + k].srv != srv { return false; }
    }
    if srv < 0 || srv >= hc_srvs.len { return false; }
    let pl = hc_srvs[srv].loc;
    let P .= hc_locs[pl];
    if P.has_regex_kids { return false; }
    var best: i64 = -1;
    var blen: i64 = -1;
    for k in P.kid_n {
        let li = P.kid_start + k;
        let L .= hc_locs[li];
        if L.regex != 0 || L.named { continue; }
        let nm = hs(L.name);
        if L.exact {
            if nm == uri {
                if L.kid_n > 0 || !L.fast_dyn { return false; }
                out_srv = srv;
                out_loc = li;
                if dslot >= 0 {
                    var de .= pf_dyn_cache[dslot];
                    de.gen = pf_dyn_gen; de.addr = addr; de.ssl_srv = ssl_srv;
                    de.srv = srv as! i32; de.loc = li as! i32;
                    de.uri.clear(); de.uri.append(uri);
                }
                return true;
            }
            continue;
        }
        if nm.len <= uri.len && uri[..nm.len] == nm && nm.len > blen {
            blen = nm.len;
            best = li;
        }
    }
    if best < 0 { best = pl; }
    let BL .= hc_locs[best];
    if BL.kid_n > 0 || !BL.fast_dyn { return false; }
    out_srv = srv;
    out_loc = best;
    if dslot >= 0 {
        var de .= pf_dyn_cache[dslot];
        de.gen = pf_dyn_gen; de.addr = addr; de.ssl_srv = ssl_srv;
        de.srv = srv as! i32; de.loc = best as! i32;
        de.uri.clear(); de.uri.append(uri);
    }
    return true;
}

// Static validation for H3 (Date and QPACK fields are encoded per-connection via QpEnc from pf_fr_h2).
inline fn pf_fr_validate_h3_ent(slot: i64) -> bool {
    let s = slot & 255;
    if !pf_fr_meta[s].h3_ok { return false; }
    return pf_fr_validate_h2_ent(s);
}

checkfree inline fn pf_ascii_eq_ci(a: const u8[:], lit: const u8[:]) -> bool {
    if a.len != lit.len { return false; }
    for ch, k in a {
        let lo = if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch };
        if lo != lit[k] { return false; }
    }
    return true;
}

// Rejects MSIE/Safari UAs when keepalive_disable would disable keepalive.
checkfree fn pf_ua_bad_ka(ua: const u8[:], ka_disable: i32) -> bool {
    if ka_disable == 0 || ua.len < 5 { return false; }
    let chk_msie = (ka_disable & 2) != 0;
    let chk_saf = (ka_disable & 4) != 0;
    var i: i64 = 0;
    while i < ua.len {
        let b = ua[i];
        if chk_msie && b == 'M' && i + 5 <= ua.len
            && ua[i + 1] == 'S' && ua[i + 2] == 'I' && ua[i + 3] == 'E' && ua[i + 4] == ' ' {
            return true;
        }
        if chk_saf && b == 'S' && i + 6 <= ua.len
            && ua[i + 1] == 'a' && ua[i + 2] == 'f' && ua[i + 3] == 'a' && ua[i + 4] == 'r' && ua[i + 5] == 'i' {
            return true;
        }
        i++;
    }
    return false;
}

// Checkfree inline assembly of an HTTP/1.1 Connection: close wire response from a cached keep-alive template.
// Replaces wire[co..co+24] ("Connection: keep-alive\r\n") with "Connection: close\r\n" (19 B) and appends optional body.
checkfree inline fn pf_write_h1_close(out: u8[:], wire: const u8[:], co: i64, body: const u8[:]) {
    if co < 0 || co > wire.len || co > out.len { return; }
    pf_copy(out[..co], wire[..co]);
    var dst = out[co..];
    let w_rest = wire[co..];
    let cc = "Connection: close\r\n";
    if w_rest.len < 24 || dst.len < cc.len { return; }
    pf_copy(dst[..cc.len], cc);
    dst = dst[cc.len..];
    let tail = w_rest[24..];
    if tail.len > dst.len { return; }
    if tail.len > 0 {
        pf_copy(dst[..tail.len], tail);
        dst = dst[tail.len..];
    }
    if body.len > dst.len { return; }
    if body.len > 0 {
        pf_copy(dst[..body.len], body);
    }
}

// Strict RFC 9110 Accept-Encoding token scan for "br" and "gzip" (case-insensitive, rejects q=0 and malformed weights).
checkfree inline fn pf_ae_scan(v: const u8[:], has_br: bool&, has_gz: bool&) {
    var i: i64 = 0;
    while i < v.len {
        while i < v.len && (v[i] == ' ' || v[i] == 9 || v[i] == ',') { i++; }
        var tlen: i64 = 0;
        var c0: u8 = 0;
        var c1: u8 = 0;
        var c2: u8 = 0;
        var c3: u8 = 0;
        while i < v.len {
            let ch = v[i];
            if ch == ',' || ch == ';' || ch == ' ' || ch == 9 { break; }
            if tlen == 0 { c0 = ch; }
            else if tlen == 1 { c1 = ch; }
            else if tlen == 2 { c2 = ch; }
            else if tlen == 3 { c3 = ch; }
            tlen++;
            i++;
        }
        let is_br = tlen == 2 && (c0 | 32) == 'b' && (c1 | 32) == 'r';
        let is_gz = tlen == 4 && (c0 | 32) == 'g' && (c1 | 32) == 'z' && (c2 | 32) == 'i' && (c3 | 32) == 'p';
        var ok = is_br || is_gz;
        if ok {
            while i < v.len && (v[i] == ' ' || v[i] == 9) { i++; }
            if i >= v.len || v[i] == ',' {
                if is_br { has_br = true; } else { has_gz = true; }
                if has_br && has_gz { return; }
                continue;
            }
            if v[i] != ';' {
                ok = false;
            } else {
                i++;
                while i < v.len && (v[i] == ' ' || v[i] == 9) { i++; }
                if i < v.len && (v[i] | 32) == 'q' {
                    i++;
                    while i < v.len && (v[i] == ' ' || v[i] == 9) { i++; }
                    if i < v.len && v[i] == '=' {
                        i++;
                        while i < v.len && (v[i] == ' ' || v[i] == 9) { i++; }
                        if i >= v.len {
                            ok = false;
                        } else {
                            let d0 = v[i];
                            if d0 == '1' {
                                i++;
                                if i < v.len && v[i] == '.' {
                                    i++;
                                    var fcnt: i64 = 0;
                                    while i < v.len && v[i] >= '0' && v[i] <= '9' {
                                        if v[i] != '0' { ok = false; }
                                        fcnt++;
                                        i++;
                                    }
                                    if fcnt > 3 { ok = false; }
                                }
                            } else if d0 == '0' {
                                i++;
                                var nz = false;
                                if i < v.len && v[i] == '.' {
                                    i++;
                                    var fcnt: i64 = 0;
                                    while i < v.len && v[i] >= '0' && v[i] <= '9' {
                                        if v[i] != '0' { nz = true; }
                                        fcnt++;
                                        i++;
                                    }
                                    if fcnt > 3 { ok = false; }
                                }
                                if !nz { ok = false; }
                            } else {
                                ok = false;
                            }
                            while i < v.len && (v[i] == ' ' || v[i] == 9) { i++; }
                            if i < v.len && v[i] != ',' { ok = false; }
                        }
                    } else {
                        ok = false;
                    }
                } else {
                    ok = false;
                }
            }
            if ok {
                if is_br { has_br = true; } else { has_gz = true; }
                if has_br && has_gz { return; }
            }
        }
        while i < v.len && v[i] != ',' { i++; }
    }
}

checkfree inline fn pf_ae_has_br(v: const u8[:]) -> bool {
    var has_br = false;
    var has_gz = false;
    pf_ae_scan(v, has_br, has_gz);
    return has_br;
}

// Zero-copy, checkfree inline HTTP/1.1 clean-GET scanner with strict header whitelist.
// Returns 1 on complete clean GET HTTP/1.1 request (with unique Host and only harmless headers), 0 otherwise.
checkfree inline fn pf_scan_h1_get(buf: const u8[:], pos: i64,
                            uri_s: i64&, uri_e: i64&,
                            host_s: i64&, host_e: i64&,
                            ua_s: i64&, ua_e: i64&,
                            ref_s: i64&, ref_e: i64&,
                            hdr_cnt: i64&,
                            ae_br: bool&,
                            ae_gz: bool&,
                            want_close: bool&,
                            next_pos: i64&) -> i64 {
    if pos < 0 || pos >= buf.len { return 0; }
    let b = buf[pos..];
    if b.len < 18 { return 0; }
    if b[0] != 'G' || b[1] != 'E' || b[2] != 'T' || b[3] != ' ' || b[4] != '/' { return 0; }
    var p: i64 = 4;
    var prev: u8 = 0;
    while p < b.len {
        let ch = b[p];
        if ch == ' ' { break; }
        if ch <= 0x20 || ch >= 0x7f || ch == '?' || ch == '%' || ch == '#' || ch == 92 || ch == '"' { return 0; }
        if prev == '/' && (ch == '/' || ch == '.') { return 0; }
        prev = ch;
        p++;
        if p > 260 { return 0; }
    }
    if p >= b.len { return 0; }
    let ver = b[p..];
    if ver.len < 11 { return 0; }
    if ver[0] != ' ' || ver[1] != 'H' || ver[2] != 'T' || ver[3] != 'T' || ver[4] != 'P'
        || ver[5] != '/' || ver[6] != '1' || ver[7] != '.' || ver[8] != '1'
        || ver[9] != 13 || ver[10] != 10 {
        return 0;
    }
    let ue = p;
    p += 11;
    var hs_pos: i64 = -1;
    var he_pos: i64 = -1;
    var uas: i64 = -1;
    var uae: i64 = -1;
    var rs: i64 = -1;
    var re: i64 = -1;
    var hdrs: i64 = 0;
    var got_ae = false;
    var has_br = false;
    var has_gz = false;
    var got_conn = false;
    var req_close = false;
    loop {
        if p >= b.len { return 0; }
        let rem = b[p..];
        if rem.len < 2 { return 0; }
        if rem[0] == 13 && rem[1] == 10 {
            if hs_pos < 0 { return 0; }
            uri_s = pos + 4; uri_e = pos + ue;
            host_s = pos + hs_pos; host_e = pos + he_pos;
            ua_s = if uas >= 0 { pos + uas } else { -1 };
            ua_e = if uae >= 0 { pos + uae } else { -1 };
            ref_s = if rs >= 0 { pos + rs } else { -1 };
            ref_e = if re >= 0 { pos + re } else { -1 };
            hdr_cnt = hdrs;
            ae_br = has_br;
            ae_gz = has_gz;
            want_close = req_close;
            next_pos = pos + p + 2;
            return 1;
        }
        hdrs++;
        if hdrs > 16 { return 0; }
        let ns = p;
        while p < b.len {
            let ch = b[p];
            if ch == ':' { break; }
            if ch <= 0x20 || ch >= 0x7f { return 0; }
            p++;
            if p - ns > 24 { return 0; }
        }
        if p >= b.len || b[p] != ':' { return 0; }
        let nlen = p - ns;
        let name = b[ns..p];
        p++;
        while p < b.len {
            let ch = b[p];
            if ch != ' ' { break; }
            p++;
        }
        let vs = p;
        var ve = vs;
        while p < b.len {
            let ch = b[p];
            if ch == 13 { break; }
            if ch < 0x20 || ch >= 0x7f { return 0; }
            p++;
            if ch != ' ' { ve = p; }
        }
        if p >= b.len { return 0; }
        let eol = b[p..];
        if eol.len < 2 || eol[0] != 13 || eol[1] != 10 { return 0; }
        p += 2;
        if nlen == 4 && pf_ascii_eq_ci(name, "host") {
            if hs_pos >= 0 || ve <= vs || ve - vs > 128 { return 0; }
            hs_pos = vs; he_pos = ve;
        } else if nlen == 10 && pf_ascii_eq_ci(name, "connection") {
            if got_conn || ve <= vs || ve > b.len { return 0; }
            got_conn = true;
            let cv = b[vs..ve];
            if pf_ascii_eq_ci(cv, "close") { req_close = true; }
            else if !pf_ascii_eq_ci(cv, "keep-alive") { return 0; }
        } else if nlen == 10 && pf_ascii_eq_ci(name, "user-agent") {
            if uas >= 0 || ve <= vs { return 0; }
            uas = vs; uae = ve;
        } else if nlen == 6 && pf_ascii_eq_ci(name, "accept") {
            // Harmless for fast_ret / fast_static
        } else if nlen == 7 && pf_ascii_eq_ci(name, "referer") {
            if rs >= 0 || ve <= vs { return 0; }
            rs = vs; re = ve;
        } else if nlen == 15 && pf_ascii_eq_ci(name, "accept-encoding") {
            if got_ae { return 0; }
            got_ae = true;
            if ve > vs && ve <= b.len { pf_ae_scan(b[vs..ve], has_br, has_gz); }
        } else if nlen == 15 && pf_ascii_eq_ci(name, "accept-language") {
            // Harmless when !gz_on && !gunzip && cs_charset < 0
        } else {
            return 0;
        }
    }
    return 0;
}

var pf_last_host: u8[..128] = [];

inline fn pf_clean_host(host: const u8[:]) -> bool {
    if host.len == 0 || host.len > 128 { return false; }
    if host == pf_last_host[..] { return true; }
    var hl: i64 = 0;
    var port: i64 = 0;
    if !hp_validate_host(host, hl, port) || hl <= 0 { return false; }
    pf_last_host.clear();
    pf_last_host.append(host);
    return true;
}

checkfree inline fn pf_hex_digit(ch: u8) -> i64 {
    if ch >= '0' && ch <= '9' { return (ch - '0') as i64; }
    if ch >= 'a' && ch <= 'f' { return (ch - 'a' + 10) as i64; }
    if ch >= 'A' && ch <= 'F' { return (ch - 'A' + 10) as i64; }
    return -1;
}

var pf_dyn_body: u8[..256] = [];

// Zero-copy HTTP/1.1 dynamic GET & inline small POST (CL <= 256 or chunked <= 256) scanner with strict header whitelist.
// Returns 1 on complete clean request (body either in buf[body_s..body_e] when !is_chunked, or in pf_dyn_body when is_chunked), 0 otherwise.
fn pf_scan_h1_dyn(buf: const u8[:], pos: i64,
                  method: i64&,
                  path_s: i64&, path_e: i64&,
                  arg_s: i64&, arg_e: i64&,
                  host_s: i64&, host_e: i64&,
                  ua_s: i64&, ua_e: i64&,
                  body_s: i64&, body_e: i64&,
                  is_chunked: bool&,
                  hdr_cnt: i64&,
                  hdr_len: i64&,
                  want_close: bool&,
                  next_pos: i64&) -> i64 {
    if pos < 0 || pos >= buf.len { return 0; }
    let b = buf[pos..];
    if b.len < 18 { return 0; }
    var m: i64 = 0;
    var p: i64 = 0;
    if b[0] == 'G' && b[1] == 'E' && b[2] == 'T' && b[3] == ' ' && b[4] == '/' {
        m = M_GET;
        p = 4;
    } else if b[0] == 'P' && b[1] == 'O' && b[2] == 'S' && b[3] == 'T' && b[4] == ' ' && b[5] == '/' {
        m = M_POST;
        p = 5;
    } else {
        return 0;
    }
    let us = p;
    var pe: i64 = -1;
    var as0: i64 = -1;
    var prev: u8 = 0;
    while p < b.len {
        let ch = b[p];
        if ch == ' ' { break; }
        if ch <= 0x20 || ch >= 0x7f || ch == '#' { return 0; }
        if pe < 0 {
            if ch == '?' {
                pe = p;
                as0 = p + 1;
            } else {
                if ch == '%' || ch == 92 || ch == '"' { return 0; }
                if prev == '/' && (ch == '/' || ch == '.') { return 0; }
                prev = ch;
            }
        }
        p++;
        if p - us > 256 { return 0; }
    }
    if p >= b.len { return 0; }
    if pe < 0 { pe = p; }
    let ae = if as0 >= 0 { p } else { pe };
    if as0 < 0 { as0 = pe; }
    let ver = b[p..];
    if ver.len < 11 { return 0; }
    if ver[0] != ' ' || ver[1] != 'H' || ver[2] != 'T' || ver[3] != 'T' || ver[4] != 'P'
        || ver[5] != '/' || ver[6] != '1' || ver[7] != '.' || ver[8] != '1'
        || ver[9] != 13 || ver[10] != 10 {
        return 0;
    }
    p += 11;
    var hs_pos: i64 = -1;
    var he_pos: i64 = -1;
    var uas: i64 = -1;
    var uae: i64 = -1;
    var hdrs: i64 = 0;
    var got_conn = false;
    var req_close = false;
    var got_cl = false;
    var cl_val: i64 = 0;
    var got_te = false;
    loop {
        if p >= b.len { return 0; }
        let rem = b[p..];
        if rem.len < 2 { return 0; }
        if rem[0] == 13 && rem[1] == 10 {
            if hs_pos < 0 || !pf_clean_host(b[hs_pos..he_pos]) { return 0; }
            let h_end = p + 2;
            p = h_end;
            if m == M_GET {
                if got_cl || got_te { return 0; }
                method = m;
                path_s = pos + us; path_e = pos + pe;
                arg_s = pos + as0; arg_e = pos + ae;
                host_s = pos + hs_pos; host_e = pos + he_pos;
                ua_s = if uas >= 0 { pos + uas } else { -1 };
                ua_e = if uae >= 0 { pos + uae } else { -1 };
                body_s = pos + p; body_e = pos + p;
                is_chunked = false;
                hdr_cnt = hdrs;
                hdr_len = h_end;
                want_close = req_close;
                next_pos = pos + p;
                return 1;
            }
            if (got_cl && got_te) || (!got_cl && !got_te) { return 0; }
            if got_cl {
                if p + cl_val > b.len { return 0; }
                method = m;
                path_s = pos + us; path_e = pos + pe;
                arg_s = pos + as0; arg_e = pos + ae;
                host_s = pos + hs_pos; host_e = pos + he_pos;
                ua_s = if uas >= 0 { pos + uas } else { -1 };
                ua_e = if uae >= 0 { pos + uae } else { -1 };
                body_s = pos + p; body_e = pos + p + cl_val;
                is_chunked = false;
                hdr_cnt = hdrs;
                hdr_len = h_end;
                want_close = req_close;
                next_pos = pos + p + cl_val;
                return 1;
            }
            // Inline simple chunked body (no extensions, no trailers, <= 256 B)
            pf_dyn_body.clear();
            loop {
                if p >= b.len { return 0; }
                var sz: i64 = 0;
                var digits = 0;
                while p < b.len {
                    let d = pf_hex_digit(b[p]);
                    if d < 0 { break; }
                    sz = sz * 16 + d;
                    digits++;
                    p++;
                    if sz > 256 || digits > 8 { return 0; }
                }
                if digits == 0 || p + 1 >= b.len || b[p] != 13 || b[p + 1] != 10 { return 0; }
                p += 2;
                if sz == 0 {
                    if p + 1 >= b.len || b[p] != 13 || b[p + 1] != 10 { return 0; }
                    p += 2;
                    method = m;
                    path_s = pos + us; path_e = pos + pe;
                    arg_s = pos + as0; arg_e = pos + ae;
                    host_s = pos + hs_pos; host_e = pos + he_pos;
                    ua_s = if uas >= 0 { pos + uas } else { -1 };
                    ua_e = if uae >= 0 { pos + uae } else { -1 };
                    body_s = 0; body_e = pf_dyn_body.len;
                    is_chunked = true;
                    hdr_cnt = hdrs;
                    hdr_len = h_end;
                    want_close = req_close;
                    next_pos = pos + p;
                    return 1;
                }
                if p + sz + 2 > b.len || pf_dyn_body.len + sz > 256 { return 0; }
                pf_dyn_body.append(b[p..p + sz]);
                p += sz;
                if b[p] != 13 || b[p + 1] != 10 { return 0; }
                p += 2;
            }
            return 0;
        }
        hdrs++;
        if hdrs > 16 { return 0; }
        let ns = p;
        while p < b.len {
            let ch = b[p];
            if ch == ':' { break; }
            if ch <= 0x20 || ch >= 0x7f { return 0; }
            p++;
            if p - ns > 24 { return 0; }
        }
        if p >= b.len || b[p] != ':' { return 0; }
        let nlen = p - ns;
        let name = b[ns..p];
        p++;
        while p < b.len && b[p] == ' ' { p++; }
        let vs = p;
        var ve = vs;
        while p < b.len {
            let ch = b[p];
            if ch == 13 { break; }
            if ch < 0x20 || ch >= 0x7f { return 0; }
            p++;
            if ch != ' ' { ve = p; }
        }
        if p >= b.len { return 0; }
        let eol = b[p..];
        if eol.len < 2 || eol[0] != 13 || eol[1] != 10 { return 0; }
        p += 2;
        if nlen == 4 && pf_ascii_eq_ci(name, "host") {
            if hs_pos >= 0 || ve <= vs || ve - vs > 128 { return 0; }
            hs_pos = vs; he_pos = ve;
        } else if nlen == 10 && pf_ascii_eq_ci(name, "connection") {
            if got_conn || ve <= vs || ve > b.len { return 0; }
            got_conn = true;
            let cv = b[vs..ve];
            if pf_ascii_eq_ci(cv, "close") { req_close = true; }
            else if !pf_ascii_eq_ci(cv, "keep-alive") { return 0; }
        } else if nlen == 10 && pf_ascii_eq_ci(name, "user-agent") {
            if uas >= 0 || ve <= vs { return 0; }
            uas = vs; uae = ve;
        } else if nlen == 14 && m == M_POST && pf_ascii_eq_ci(name, "content-length") {
            if got_cl || got_te || ve <= vs || ve - vs > 3 { return 0; }
            var cl: i64 = 0;
            for k in vs..ve {
                let d = b[k];
                if d < '0' || d > '9' { return 0; }
                cl = cl * 10 + (d - '0') as i64;
            }
            if cl > 256 { return 0; }
            got_cl = true;
            cl_val = cl;
        } else if nlen == 17 && m == M_POST && pf_ascii_eq_ci(name, "transfer-encoding") {
            if got_te || got_cl || ve <= vs || !pf_ascii_eq_ci(b[vs..ve], "chunked") { return 0; }
            got_te = true;
        } else if nlen == 12 && m == M_POST && pf_ascii_eq_ci(name, "content-type") {
            // Harmless for fast_dyn POST
        } else if (nlen == 6 && pf_ascii_eq_ci(name, "accept"))
            || (nlen == 7 && pf_ascii_eq_ci(name, "referer"))
            || (nlen == 15 && pf_ascii_eq_ci(name, "accept-encoding"))
            || (nlen == 15 && pf_ascii_eq_ci(name, "accept-language")) {
            // Harmless for fast_dyn (!gz_on && !gunzip && !brs && !gzs && cs_charset < 0)
        } else {
            return 0;
        }
    }
    return 0;
}

const PF_DPAIRS = "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
var pf_dyn_pre_sec: i64 = -1;
var pf_dyn_pre0: u8[..96] = [];
var pf_dyn_pre1: u8[..96] = [];

fn pf_dyn_refresh_pre() {
    pf_dyn_pre0.clear();
    pf_dyn_pre0.append("HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: ");
    pf_dyn_pre0.append(ht_http);
    pf_dyn_pre0.append("\r\nContent-Type: ");
    pf_dyn_pre1.clear();
    pf_dyn_pre1.append("HTTP/1.1 200 OK\r\nServer: nginx/1.30.8\r\nDate: ");
    pf_dyn_pre1.append(ht_http);
    pf_dyn_pre1.append("\r\nContent-Type: ");
    pf_dyn_pre_sec = ht_sec;
}

// Formats a byte-identical NGINX HTTP/1.1 200 OK header block for L.fast_dyn responses into a reusable buffer.
inline fn pf_write_h1_dyn_hdr(out: u8[..256]&, srv_tok: i64, ct: const u8[:], blen: i64, do_close: bool) {
    if pf_dyn_pre_sec != ht_sec { pf_dyn_refresh_pre(); }
    out.clear();
    if srv_tok == 0 { out.append(pf_dyn_pre0[..]); } else { out.append(pf_dyn_pre1[..]); }
    out.append(ct);
    out.append("\r\nContent-Length: ");
    if blen >= 0 && blen < 10 {
        out.push('0' + (blen as! u8));
    } else if blen >= 10 && blen < 100 {
        let k = blen * 2;
        out.append(PF_DPAIRS[k..k + 2]);
    } else if blen >= 100 && blen < 10000 {
        let hi = blen / 100;
        let lo = (blen - hi * 100) * 2;
        if hi < 10 { out.push('0' + (hi as! u8)); } else { out.append(PF_DPAIRS[hi * 2..hi * 2 + 2]); }
        out.append(PF_DPAIRS[lo..lo + 2]);
    } else {
        format(out, blen);
    }
    out.append(if do_close { "\r\nConnection: close\r\n\r\n" } else { "\r\nConnection: keep-alive\r\n\r\n" });
}
