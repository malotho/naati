// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// TLS runtime shared by http, stream and mail: the shared session cache and rotating ticket keys in a zone, the
// per-worker certificate cache for certificates named with variables, SNI parsing, $ssl_* variable values and
// the log levels of handshake errors (ngx_ssl_connection_error). Connection drivers live with each protocol.
import std;
import core.sys;
import core.hash;
import conf.http_conf;
import conf.http_limit;
import tls.tconf;
import http.htime;
import tls.tocsp;

// ---- variables (ids shared by the http and stream variable tables) ----
let V_SSL_PROTOCOL = 300;
let V_SSL_CIPHER = 301;
let V_SSL_CIPHERS = 302;
let V_SSL_CURVE = 303;
let V_SSL_CURVES = 304;
let V_SSL_SESSION_ID = 305;
let V_SSL_SESSION_REUSED = 306;
let V_SSL_EARLY_DATA = 307;
let V_SSL_SERVER_NAME = 308;
let V_SSL_ALPN = 309;
let V_SSL_CLIENT_CERT = 310;
let V_SSL_CLIENT_RAW_CERT = 311;
let V_SSL_CLIENT_ESCAPED_CERT = 312;
let V_SSL_CLIENT_S_DN = 313;
let V_SSL_CLIENT_I_DN = 314;
let V_SSL_CLIENT_S_DN_LEGACY = 315;
let V_SSL_CLIENT_I_DN_LEGACY = 316;
let V_SSL_CLIENT_SERIAL = 317;
let V_SSL_CLIENT_FINGERPRINT = 318;
let V_SSL_CLIENT_VERIFY = 319;
let V_SSL_CLIENT_V_START = 320;
let V_SSL_CLIENT_V_END = 321;
let V_SSL_CLIENT_V_REMAIN = 322;
let V_SSL_SIGALG = 323;
let V_SSL_CLIENT_SIGALG = 324;
let V_SSL_ECH_STATUS = 325;
let V_SSL_ECH_OUTER = 326;
let V_SSL_FIRST = 300;
let V_SSL_LAST = 330;

let TL_HEX = "0123456789abcdef";
fn tl_hex(out: u8[>..<]&, b: const u8[:]) { for ch in b { out.push(TL_HEX[ch >> 4]); out.push(TL_HEX[ch & 15]); } }

let TL_ESC_COMPONENT: u32[8] = [0xffffffff, 0xfc009fff, 0x78000001, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];

// The OCSP status of the connection's client certificate (tls/tocsp.goose sets it): 0 none/ok, else its text.
var tl_ocsp_fail: u8[>..<] = [];

// $ssl_* of connection ssl (0: not a TLS connection, every value is empty). false: not found (empty value).
fn tl_var(ssl: u64, id: i64, out: u8[>..<]&) -> bool {
    if ssl == 0 { return false; }
    var t: u8[>..] = [];
    if id == V_SSL_PROTOCOL { tls_protocol(ssl, t); }
    else if id == V_SSL_CIPHER { tls_cipher(ssl, t); }
    else if id == V_SSL_CIPHERS { tls_ciphers(ssl, t); }
    else if id == V_SSL_CURVE { tls_curve(ssl, t); }
    else if id == V_SSL_CURVES { tls_curves(ssl, t); }
    else if id == V_SSL_SIGALG { tls_sigalg(ssl, t); }
    else if id == V_SSL_CLIENT_SIGALG { tls_client_sigalg(ssl, t); }
    else if id == V_SSL_SESSION_ID { var b: u8[>..] = []; tls_session_id(ssl, b); for ch in b { t.push(TL_HEX[ch >> 4]); t.push(TL_HEX[ch & 15]); } }
    else if id == V_SSL_SESSION_REUSED { t.append(if tls_session_reused(ssl) != 0 { "r" } else { "." }); }
    else if id == V_SSL_EARLY_DATA { if tls_in_init(ssl) != 0 { t.append("1"); } }
    else if id == V_SSL_SERVER_NAME { tls_server_name(ssl, t); }
    else if id == V_SSL_ALPN { tls_alpn(ssl, t); }
    else if id == V_SSL_CLIENT_RAW_CERT { tls_peer_cert(ssl, 0, t); }
    else if id == V_SSL_CLIENT_CERT {
        var p: u8[>..] = [];
        tls_peer_cert(ssl, 0, p);
        if p.len > 0 {
            for i in p.len - 1 { t.push(p[i]); if p[i] == 10 { t.push(9); } }
        }
    }
    else if id == V_SSL_CLIENT_ESCAPED_CERT {
        var p: u8[>..] = [];
        tls_peer_cert(ssl, 0, p);
        let hex = "0123456789ABCDEF";
        for ch in p {
            if (TL_ESC_COMPONENT[ch >> 5] & ((1 as u32) << (ch & 31))) != 0 { t.push('%'); t.push(hex[ch >> 4]); t.push(hex[ch & 15]); }
            else { t.push(ch); }
        }
    }
    else if id == V_SSL_CLIENT_S_DN { tls_peer_cert(ssl, 1, t); }
    else if id == V_SSL_CLIENT_I_DN { tls_peer_cert(ssl, 2, t); }
    else if id == V_SSL_CLIENT_S_DN_LEGACY { tls_peer_cert(ssl, 3, t); }
    else if id == V_SSL_CLIENT_I_DN_LEGACY { tls_peer_cert(ssl, 4, t); }
    else if id == V_SSL_CLIENT_SERIAL { tls_peer_cert(ssl, 5, t); }
    else if id == V_SSL_CLIENT_FINGERPRINT { var b: u8[>..] = []; tls_peer_cert(ssl, 6, b); for ch in b { t.push(TL_HEX[ch >> 4]); t.push(TL_HEX[ch & 15]); } }
    else if id == V_SSL_CLIENT_VERIFY {
        if tls_peer_has_cert(ssl) == 0 { t.append("NONE"); }
        else {
            var e: u8[>..] = [];
            let rc = tls_verify_result(ssl, e);
            if rc == 0 && tl_ocsp_status(ssl, e) { t.append("SUCCESS"); }
            else { t.append("FAILED:"); t.append(e); }
        }
    }
    else if id == V_SSL_CLIENT_V_START { tls_peer_cert(ssl, 7, t); }
    else if id == V_SSL_CLIENT_V_END { tls_peer_cert(ssl, 8, t); }
    else if id == V_SSL_CLIENT_V_REMAIN {
        var e: u8[>..] = [];
        if tls_peer_cert(ssl, 8, e) != 0 {
            var d: u8[>..] = [];
            d.append("Tue ");
            d.append(e);
            let end = ht_parse_http_time(d);
            if end != -1 {
                let now = ht_ms / 1000;
                if end < now + 86400 { t.append("0"); } else { format(t, (end - now) / 86400); }
            }
        }
    }
    else { return false; }
    out.append(t);
    return true;
}

// ngx_ssl_ocsp_get_status: true when the OCSP check of the client certificate passed (or none was done);
// otherwise its error text is appended to e.
fn tl_ocsp_status(ssl: u64, e: u8[>..]&) -> bool {
    let i = tl_ocsp_find(ssl);
    if i < 0 { return true; }
    let o .= tl_ocsps[i];
    if o.status == 0 { return true; }
    e.append(o.text[..]);
    return false;
}

// Fail-closed OCSP check when ssl_ocsp is enabled: requires an explicit good status whenever the peer
// presented an X509-verified client certificate.
fn tl_ocsp_status_req(ssl: u64, ocsp_on: bool, e: u8[>..]&) -> bool {
    let i = tl_ocsp_find(ssl);
    if i < 0 {
        if ocsp_on && tls_peer_has_cert(ssl) != 0 {
            var tmp: u8[>..] = [];
            if tls_verify_result(ssl, tmp) == 0 {
                e.append("certificate status request failed");
                return false;
            }
        }
        return true;
    }
    let o .= tl_ocsps[i];
    if o.status == 0 { return true; }
    e.append(o.text[..]);
    return false;
}

// Per-connection OCSP results (client certificates, ssl_ocsp): status 0 good, 1 failed (inline bounded text so
// removing an entry always reclaims its memory without an append-only global arena leak).
struct TlOcsp { ssl: u64 = 0, status: i64 = 0, text: u8[..128] = [] }
var tl_ocsps: TlOcsp[>..<] = [];
fn tl_ocsp_find(ssl: u64) -> i64 {
    for &o, i in tl_ocsps { if o.ssl == ssl { return i; } }
    return -1;
}
fn tl_ocsp_set(ssl: u64, status: i64, text: const u8[:]) {
    var i = tl_ocsp_find(ssl);
    if i < 0 { tl_ocsps.push(TlOcsp { ssl: ssl }); i = tl_ocsps.len - 1; }
    tl_ocsps[i].status = status;
    tl_ocsps[i].text.clear();
    let n = if text.len > 128 { 128 } else { text.len };
    tl_ocsps[i].text.append(text[..n]);
}
// A connection is freed: forget its per-connection state.
fn tl_conn_done(ssl: u64) {
    to_cancel(ssl);
    let i = tl_ocsp_find(ssl);
    if i >= 0 { remove_at(tl_ocsps, i); }
}

// ---- SNI ----
// The host name of the server_name extension of the paused ClientHello into out, as ngx_ssl_client_hello_callback
// validates it: 1 a name, 0 none, else the TLS alert to fail with (50 decode_error, 112 unrecognized_name).
fn tl_sni(ssl: u64, out: u8[>..]&) -> i64 {
    var p: u8[>..] = [];
    if tls_hello_ext(ssl, 0, p) == 0 { return 0; }
    let n = p.len;
    if n < 5 { return 50; }
    let list = ((p[0] as i64) << 8) | p[1];
    let len = ((p[3] as i64) << 8) | p[4];
    if list + 2 != n || p[2] != 0 || len + 5 != n { return 50; }
    if len > 255 { return 112; }
    for k in 5..n { if p[k] == 0 { return 112; } }
    out.append(p[5..n]);
    return 1;
}

// ---- errors ----
// Reasons ngx_ssl_connection_error logs at info (client-side handshake failures); others are crit.
let TL_INFO_REASONS = [103, 101, 102, 108, 110, 111, 112, 115, 118, 122, 129, 133, 137, 145, 146, 149, 150, 151, 152, 154,
                       155, 156, 159, 160, 182, 183, 186, 187, 193, 198, 205, 213, 220, 226, 227, 234, 235, 244, 245, 246,
                       252, 253, 256, 258, 266, 267, 270, 271, 281, 291, 292, 293, 298, 300, 306, 313, 335, 336, 337, 338,
                       345, 373, 376, 377, 396, 409, 443];
// The NGINX log level (3 crit, 7 info) for an SSL error of a client connection: kind -5 SSL, -7 syscall.
fn tl_error_level(kind: i64, err: i64) -> i64 {
    if kind == -7 {
        if err == 104 || err == 103 || err == 32 || err == 107 || err == 110 || err == 111 || err == 100 || err == 101
            || err == 112 || err == 113 { return 7; }
        return 3;
    }
    let r = tls_last_error() & 0xffffffff;
    if r >= 1000 && r <= 1255 { return 7; }
    for x in TL_INFO_REASONS { if x == r { return 7; } }
    return 3;
}

// ---- shared session cache ----
// Zone layout: a header record at 0 (rotating ticket keys), then small slots of TL_SSLOT bytes (sessions up to
// 448 bytes of DER), then large slots of TL_LSLOT bytes in an eighth of the zone (up to 8192 bytes,
// NGX_SSL_MAX_SESSION_SIZE: sessions with client certificates). Each slot is a seqlock record: id length (1),
// id (32), expire (8, at 40), DER length (2, at 48), DER (at 56).
let TL_HDR = 512;
let TL_SSLOT = 512;
let TL_LSLOT = 8256;
let TL_WIN = 8;
let TL_DER_MAX = 8192;
var tl_slot: u8[8248] = [0; 8248];

fn tl_hash(zi: i64, id: const u8[:]) -> u64 {
    return siphash13(lz_zones[zi].k0, lz_zones[zi].k1, id);
}
fn tl_get64(b: const u8[:], at: i64) -> i64 {
    var v: i64 = 0;
    for k in 8 { v |= (b[at + k] as i64) << (8 * k); }
    return v;
}
fn tl_put64(b: u8[:], at: i64, v: i64) { for k in 8 { b[at + k] = ((v >> (8 * k)) & 0xff) as u8; } }
// the slots of one class: first offset, slot size, count
fn tl_cls(zi: i64, large: bool, base: i64&, size: i64&, n: i64&) {
    let total = lz_zones[zi].size - TL_HDR;
    let nl = (total / 8) / TL_LSLOT;
    let ns = (total - nl * TL_LSLOT) / TL_SSLOT;
    if large { base = TL_HDR + ns * TL_SSLOT; size = TL_LSLOT; n = nl; }
    else { base = TL_HDR; size = TL_SSLOT; n = ns; }
}

// Looks up session id in the cache zone zi and stages it on the connection (ngx_ssl_get_cached_session).
fn tl_cache_get(ssl: u64, zi: i64, id: const u8[:]) {
    if id.len == 0 || id.len > 32 || zi < 0 { return; }
    if !tl_cache_find(ssl, zi, false, id) { tl_cache_find(ssl, zi, true, id); }
}
fn tl_cache_find(ssl: u64, zi: i64, large: bool, id: const u8[:]) -> bool {
    let z = lz_zones[zi].shm;
    if z < 0 { return true; }
    var base: i64 = 0;
    var size: i64 = 0;
    var n: i64 = 0;
    tl_cls(zi, large, base, size, n);
    if n <= 0 { return false; }
    let cap = size - 8;
    let h = tl_hash(zi, id);
    let now = ht_ms / 1000;
    for w in TL_WIN {
        let off = base + (((h + (w as u64)) % (n as u64)) as i64) * size;
        let v = shm_read(z, off, tl_slot[..cap]);
        if v < 0 { continue; }
        let l = tl_slot[0] as i64;
        if l != id.len || !(tl_slot[1..1 + l] == id) { continue; }
        if tl_get64(tl_slot, 40) <= now { return true; }
        let dl = ((tl_slot[48] as i64) << 8) | tl_slot[49];
        if dl <= 0 || dl > cap - 56 { return true; }
        tls_stage_session(ssl, id, tl_slot[56..56 + dl]);
        return true;
    }
    return false;
}
fn tl_cache_put(zi: i64, id: const u8[:], der: const u8[:], timeout: i64) {
    if id.len == 0 || id.len > 32 || der.len > TL_DER_MAX || zi < 0 { return; }
    let z = lz_zones[zi].shm;
    if z < 0 { return; }
    var base: i64 = 0;
    var size: i64 = 0;
    var n: i64 = 0;
    tl_cls(zi, 56 + der.len > TL_SSLOT - 8, base, size, n);
    if n <= 0 { return; }
    let h = tl_hash(zi, id);
    let now = ht_ms / 1000;
    for attempt in 3 {
        var best = -1;
        var best_v: i64 = 0;
        var best_exp: i64 = 0;
        for w in TL_WIN {
            let off = base + (((h + (w as u64)) % (n as u64)) as i64) * size;
            let v = shm_read(z, off, tl_slot[..56]);
            if v < 0 { continue; }
            let l = tl_slot[0] as i64;
            let exp = tl_get64(tl_slot, 40);
            if l == id.len && tl_slot[1..1 + l] == id { best = off; best_v = v; break; }
            if l == 0 || exp <= now { if best < 0 || best_exp > 0 { best = off; best_v = v; best_exp = 0; } continue; }
            if best < 0 || (best_exp > 0 && exp < best_exp) { best = off; best_v = v; best_exp = exp; }
        }
        if best < 0 { return; }
        for k in 56 { tl_slot[k] = 0; }
        tl_slot[0] = id.len as u8;
        for k in id.len { tl_slot[1 + k] = id[k]; }
        tl_put64(tl_slot, 40, now + timeout);
        tl_slot[48] = ((der.len >> 8) & 0xff) as u8;
        tl_slot[49] = (der.len & 0xff) as u8;
        tl_slot[56..56 + der.len].move_from(der);
        if shm_write_if(z, best, best_v, tl_slot[..56 + der.len]) >= 0 { return; }
    }
}
fn tl_cache_remove(zi: i64, id: const u8[:]) {
    if id.len == 0 || id.len > 32 || zi < 0 { return; }
    let z = lz_zones[zi].shm;
    if z < 0 { return; }
    let h = tl_hash(zi, id);
    for c in 2 {
        var base: i64 = 0;
        var size: i64 = 0;
        var n: i64 = 0;
        tl_cls(zi, c == 1, base, size, n);
        if n <= 0 { continue; }
        for w in TL_WIN {
            let off = base + (((h + (w as u64)) % (n as u64)) as i64) * size;
            let v = shm_read(z, off, tl_slot[..33]);
            if v < 0 { continue; }
            let l = tl_slot[0] as i64;
            if l != id.len || !(tl_slot[1..1 + l] == id) { continue; }
            var zero: u8[8] = [0; 8];
            shm_write_if(z, off, v, zero[..1]);
            return;
        }
    }
}

// New sessions of connection ssl go to the cache of the configuration it started with (ngx_ssl_new_session);
// sessions OpenSSL dropped leave it (ngx_ssl_remove_session).
fn tl_sync_sessions(ssl: u64, ti0: i64) {
    if ti0 < 0 { return; }
    let T .= tl_confs[ti0];
    loop {
        var id: u8[>..] = [];
        var der: u8[>..] = [];
        if tls_take_session(ssl, id, der) == 0 { break; }
        // ngx_ssl_new_session: TLSv1.3 sessions are not cached while tickets carry them
        if tls_version(ssl) == 0x304 && tls_no_ticket(ssl) == 0 { continue; }
        if T.zone >= 0 { tl_cache_put(T.zone, id, der, T.timeout); }
    }
    var rm: u8[>..] = [];
    if tls_take_removed(rm) == 0 { return; }
    var i = 0;
    while i < rm.len {
        let l = rm[i] as i64;
        if i + 1 + l > rm.len { break; }
        if T.zone >= 0 { tl_cache_remove(T.zone, rm[i + 1..i + 1 + l]); }
        i += 1 + l;
    }
}

// The session id a ClientHello offers: the TLSv1.3 PSK identity when it can be a cached session's id (stateful
// tickets), else the legacy session id.
fn tl_hello_session(ssl: u64, out: u8[>..]&) {
    var p: u8[>..] = [];
    if tls_hello_ext(ssl, 41, p) != 0 && p.len >= 4 {
        let il = ((p[2] as i64) << 8) | p[3];
        if il > 0 && il <= 32 && 4 + il <= p.len { out.append(p[4..4 + il]); return; }
    }
    tls_hello_session_id(ssl, out);
}

// At the client-hello pause, for the configuration the connection started with: stage the offered session from the
// shared cache and bring the rotating ticket keys up to date.
fn tl_hello(ssl: u64, ti0: i64) {
    if ti0 < 0 { return; }
    let T .= tl_confs[ti0];
    if T.zone < 0 { return; }
    if T.scache == TS_OFF || T.scache == TS_NONE { return; }
    if T.shared_keys { tl_rotate_keys(ti0); }
    var id: u8[>..] = [];
    tl_hello_session(ssl, id);
    if id.len > 0 { tl_cache_get(ssl, T.zone, id); }
}

// ---- rotating ticket keys (ngx_ssl_rotate_ticket_keys) ----
// Header payload: 3 keys of 90 bytes: key (82, tls_ctx_ticket_keys layout) and expire (8).
struct TlKeys { ti: i64 = -1, k0exp: i64 = 0, k1exp: i64 = 0 }
var tl_keys_local: TlKeys[>..<] = [];
var tl_hdr: u8[270] = [0; 270];

fn tl_rotate_keys(ti: i64) {
    let T .= tl_confs[ti];
    let z = lz_zones[T.zone].shm;
    if z < 0 { return; }
    let now = ht_ms / 1000;
    let expire = now + T.timeout;
    var li = -1;
    for &l, i in tl_keys_local { if l.ti == ti { li = i; } }
    if li >= 0 && tl_keys_local[li].k0exp >= expire && tl_keys_local[li].k1exp >= now { return; }
    for attempt in 8 {
        let v = shm_read(z, 0, tl_hdr);
        if v < 0 { return; }
        var changed = false;
        if tl_get64(tl_hdr, 82) == 0 {
            if !tl_new_key(0, expire) { tls_cleanse(tl_hdr[..]); return; }
            for k in 90 { tl_hdr[180 + k] = tl_hdr[k]; }
            changed = true;
        }
        if tl_get64(tl_hdr, 172) < now {
            for k in 90 { tl_hdr[90 + k] = tl_hdr[k]; }
            for k in 90 { tl_hdr[k] = tl_hdr[180 + k]; }
            if !tl_new_key(2, 0) { tls_cleanse(tl_hdr[..]); return; }
            changed = true;
        }
        if expire > tl_get64(tl_hdr, 82) { tl_put64(tl_hdr, 82, expire); changed = true; }
        if changed && shm_write_if(z, 0, v, tl_hdr) < 0 { continue; }
        // install: current, previous, next
        // the installed layout (tls_ctx_ticket_keys, 83 bytes a key): renew under TLSv1.2 for a non-default key with
        // an expiry, and always under TLSv1.3 (ngx_ssl_ticket_key_callback)
        var blob: u8[249] = [0; 249];
        for k in 82 { blob[k] = tl_hdr[k]; blob[83 + k] = tl_hdr[90 + k]; blob[166 + k] = tl_hdr[180 + k]; }
        blob[81] = 0; blob[83 + 81] = if tl_get64(tl_hdr, 172) != 0 { 1 } else { 0 }; blob[166 + 81] = 0;
        blob[82] = 1; blob[83 + 82] = 1; blob[166 + 82] = 1;
        tls_ctx_ticket_keys(T.ctx, blob);
        tls_cleanse(blob[..]);
        if li < 0 { tl_keys_local.push(TlKeys { ti: ti }); li = tl_keys_local.len - 1; }
        tl_keys_local[li].k0exp = tl_get64(tl_hdr, 82);
        tl_keys_local[li].k1exp = tl_get64(tl_hdr, 172);
        tls_cleanse(tl_hdr[..]);
        return;
    }
    tls_cleanse(tl_hdr[..]);
}
fn tl_new_key(slot: i64, expire: i64) -> bool {
    var r: u8[80] = [0; 80];
    if tls_rand(r) == 0 { tls_cleanse(r[..]); return false; }
    let at = slot * 90;
    for k in 80 { tl_hdr[at + k] = r[k]; }
    tls_cleanse(r[..]);
    tl_hdr[at + 80] = 2;
    tl_hdr[at + 81] = 1;
    tl_put64(tl_hdr, at + 82, expire);
    return true;
}

// ---- certificates named with variables (ngx_ssl_connection_certificate, ngx_ssl_cache_connection_fetch) ----
// A cache (tl_ccaches, shared by the servers that inherit it) holds certificates and keys as separate items,
// least recently used first out; an item older than valid is checked against its file (inode, mtime).
struct TlItem { cache: i64 = 0, kind: i64 = 0, path: u8[..2048] = [], h: u64 = 0, created: i64 = 0, accessed: i64 = 0,
                lru: i64 = 0, dev: u64 = 0, ino: u64 = 0, mtime: i64 = 0 }
var tl_items: TlItem[>..<] = [];
var tl_lru: i64 = 0;

fn tl_item_free(i: i64) {
    let x .= tl_items[i];
    if x.kind == 0 { tls_chain_free(x.h); } else { tls_pkey_free(x.h); }
    remove_at(tl_items, i);
}
fn tl_load(kind: i64, path: const u8[:], T: TlsConf&, enc: i32&, e: u8[>..]&) -> u64 {
    enc = 0;
    if kind == 0 { return tls_chain_load(path, 0, e); }
    return tl_pkey_load(path, tl_passwords(T), !T.pw_none, enc, e);
}
fn tl_stat(path: const u8[:], dev: u64&, ino: u64&, mtime: i64&) {
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    if io_stat(path, st) == 0 { dev = st.dev; ino = st.ino; mtime = st.mtime_ns; }
    else { dev = 0; ino = 0; mtime = 0; }
}
// ngx_ssl_cache_expire: n 0 drops the least recently used item, then (n 1 from the start) up to two more that are
// inactive.
fn tl_expire(cache: i64, n0: i64, now: i64) {
    let C = tl_ccaches[cache];
    var n = n0;
    while n < 3 {
        var last = -1;
        for &x, i in tl_items { if x.cache == cache && (last < 0 || x.lru < tl_items[last].lru) { last = i; } }
        if last < 0 { return; }
        let first = n == 0;
        n++;
        if !first && now - tl_items[last].accessed <= C.inactive { return; }
        tl_item_free(last);
    }
}
// The certificate chain (kind 0) or key (kind 1) of path through cache (-1 none). owned: the caller frees it.
fn tl_fetch(cache: i64, kind: i64, path: const u8[:], T: TlsConf&, owned: bool&, e: u8[>..]&, invalidate: bool) -> u64 {
    owned = true;
    let data = path.len >= 5 && path[..5] == "data:";
    var enc: i32 = 0;
    if cache < 0 || path.len > 2048 { return tl_load(kind, path, T, enc, e); }
    let C = tl_ccaches[cache];
    let now = ht_ms / 1000;
    tl_lru++;
    for &x, i in tl_items {
        if x.cache != cache || x.kind != kind || !(x.path[..] == path) { continue; }
        if !data && (invalidate || now - x.created > C.valid) {
            var dev: u64 = 0;
            var ino: u64 = 0;
            var mt: i64 = 0;
            tl_stat(path, dev, ino, mt);
            if invalidate || !(ino != 0 && dev == x.dev && ino == x.ino && tl_mtime_same(x.mtime, mt)) {
                let h = tl_load(kind, path, T, enc, e);
                if h == 0 { tl_item_free(i); return 0; }
                if enc != 0 { tl_item_free(i); return h; }
                if x.kind == 0 { tls_chain_free(x.h); } else { tls_pkey_free(x.h); }
                tl_items[i].h = h;
                tl_items[i].dev = dev;
                tl_items[i].ino = ino;
                tl_items[i].mtime = mt;
            }
            tl_items[i].created = now;
        }
        tl_items[i].accessed = now;
        tl_items[i].lru = tl_lru;
        owned = false;
        return tl_items[i].h;
    }
    let h = tl_load(kind, path, T, enc, e);
    if h == 0 { return 0; }
    // a key that needed a password is not cached (NGX_SSL_CACHE_DISABLED)
    if enc != 0 { return h; }
    var x = TlItem { cache: cache, kind: kind, h: h, created: now, accessed: now, lru: tl_lru };
    x.path.append(path);
    if !data { tl_stat(path, x.dev, x.ino, x.mtime); }
    tl_expire(cache, 1, now);
    var cur = 0;
    for &y in tl_items { if y.cache == cache { cur++; } }
    if cur >= C.max { tl_expire(cache, 0, now); }
    tl_items.push(x);
    owned = false;
    return h;
}

// Loads the certificate and key for connection ssl with the cache of configuration ti. false with the error text
// in e (logged at error level by the caller).
fn tl_conn_cert(ssl: u64, ti: i64, cp: const u8[:], kp: const u8[:], e: u8[>..]&) -> bool {
    let T .= tl_confs[ti];
    return tl_conn_pair(ssl, T.ccache, T, cp, kp, e);
}

// ngx_ssl_connection_certificate: certificate then key through cache (-1 none); a key that does not match a cached
// certificate (uneven cache update) reloads both once.
fn tl_conn_pair(ssl: u64, cache: i64, T: TlsConf&, cp: const u8[:], kp: const u8[:], e: u8[>..]&) -> bool {
    var inval = false;
    loop {
        var co = true;
        var ce: u8[>..] = [];
        let chain = tl_fetch(cache, 0, cp, T, co, ce, inval);
        if chain == 0 { format(e, "cannot load certificate \"", cp, "\": ", ce); return false; }
        var ko = true;
        var ke: u8[>..] = [];
        let pk = tl_fetch(cache, 1, kp, T, ko, ke, inval);
        if pk == 0 {
            if co { tls_chain_free(chain); }
            format(e, "cannot load certificate key \"", kp, "\": ", ke);
            return false;
        }
        let r = tls_use_cert(0, ssl, chain, pk);
        if co { tls_chain_free(chain); }
        if ko { tls_pkey_free(pk); }
        if r == 1 { return true; }
        if r == -3 && !inval { tls_clear_errors(); inval = true; continue; }
        if r == 0 { format(e, "SSL_use_certificate(\"", cp, "\") failed"); }
        else if r == -1 { format(e, "SSL_set0_chain(\"", cp, "\") failed"); }
        else { format(e, "SSL_use_PrivateKey(\"", kp, "\") failed"); }
        return false;
    }
    return false;
}

// proxy_ssl_certificate with variables (ngx_*_upstream_ssl_certificate): evaluated names cp/kp through the
// configuration's certificate cache. false with the error text in e.
fn tu_conn_cert(ssl: u64, ui: i64, cp0: const u8[:], kp0: const u8[:], e: u8[>..]&) -> bool {
    let U .= tu_confs[ui];
    var T = TlsConf {};
    T.pw = U.pw; T.pw_none = U.pw_none;
    let ci = if U.ccache >= 0 { U.ccache } else { -1 };
    var cp: u8[>..] = [];
    tl_path(cp, cp0);
    var kp: u8[>..] = [];
    tl_path(kp, kp0);
    return tl_conn_pair(ssl, ci, T, cp, kp, e);
}
