// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// QUIC v1 packet protection (RFC 9001) and OpenSSL 3.0 synthetic TLS record bridge.
// Uses the thin libcrypto bindings in native/tls.h (tls_hkdf_extract, tls_hkdf_expand, tls_aead_*, tls_hp_*).
import std;
import core.sys;
import tls.tio;
import quic.qwire;

// RFC 9001 §5.2 QUIC v1 Initial Salt
const Q_V1_SALT: u8[20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

struct QKey {
    cid: i32 = 0,               // 1 AES-128-GCM, 2 AES-256-GCM, 3 ChaCha20-Poly1305
    aead: u64 = 0,
    hp: u64 = 0,
    iv: u8[12] = [0; 12],
    sec: u8[48] = [0; 48],
    ready: bool = false,
}

fn q_key_free(k: QKey&) {
    tls_aead_free(k.aead);
    tls_hp_free(k.hp);
    tl_zero(k.iv[..]);
    tl_zero(k.sec[..]);
    k = QKey {};
}

fn q_key_init(k: QKey&, cid: i32, enc: i32, sec: const u8[:]) -> bool {
    q_key_free(k);
    let sha384 = cid == 2;
    let hlen = if sha384 { 48 } else { 32 };
    let klen = if cid == 1 { 16 } else { 32 };
    if sec.len < hlen { return false; }
    var key: u8[32] = [0; 32];
    var iv: u8[12] = [0; 12];
    var hp: u8[32] = [0; 32];
    if !tl_hkdf_label(sha384, sec[..hlen], "quic key", key[..klen])
        || !tl_hkdf_label(sha384, sec[..hlen], "quic iv", iv[..])
        || !tl_hkdf_label(sha384, sec[..hlen], "quic hp", hp[..klen]) {
        tl_zero(key[..]); tl_zero(iv[..]); tl_zero(hp[..]);
        return false;
    }
    let aead = tls_aead_new(cid, enc, key[..klen]);
    let hpc = tls_hp_new(cid, hp[..klen]);
    tl_zero(key[..]); tl_zero(hp[..]);
    if aead == 0 || hpc == 0 {
        tl_zero(iv[..]);
        tls_aead_free(aead);
        tls_hp_free(hpc);
        return false;
    }
    k.cid = cid;
    k.aead = aead;
    k.hp = hpc;
    k.iv[..].move_from(iv[..]);
    tl_zero(iv[..]);
    k.sec[..hlen].move_from(sec[..hlen]);
    k.ready = true;
    return true;
}

// RFC 9001 §6.1: derive next 1-RTT key phase ("quic ku"); HP key stays unchanged.
fn q_key_update(old: QKey&, enc: i32, nxt: QKey&) -> bool {
    q_key_free(nxt);
    if !old.ready { return false; }
    let sha384 = old.cid == 2;
    let hlen = if sha384 { 48 } else { 32 };
    let klen = if old.cid == 1 { 16 } else { 32 };
    var next_sec: u8[48] = [0; 48];
    var key: u8[32] = [0; 32];
    var iv: u8[12] = [0; 12];
    if !tl_hkdf_label(sha384, old.sec[..hlen], "quic ku", next_sec[..hlen])
        || !tl_hkdf_label(sha384, next_sec[..hlen], "quic key", key[..klen])
        || !tl_hkdf_label(sha384, next_sec[..hlen], "quic iv", iv[..]) {
        tl_zero(next_sec[..]); tl_zero(key[..]); tl_zero(iv[..]);
        return false;
    }
    let aead = tls_aead_new(old.cid, enc, key[..klen]);
    tl_zero(key[..]);
    if aead == 0 { tl_zero(next_sec[..]); tl_zero(iv[..]); return false; }
    nxt.cid = old.cid;
    nxt.aead = aead;
    nxt.hp = 0;            // borrows HP key from primary QKey
    nxt.iv[..].move_from(iv[..]);
    nxt.sec[..hlen].move_from(next_sec[..hlen]);
    nxt.ready = true;
    tl_zero(iv[..]);
    tl_zero(next_sec[..]);
    return true;
}

// In-place TX 1-RTT key rotation ("quic ku"); keeps HP key intact.
fn q_key_rotate_tx(k: QKey&) -> bool {
    if !k.ready { return false; }
    let sha384 = k.cid == 2;
    let hlen = if sha384 { 48 } else { 32 };
    let klen = if k.cid == 1 { 16 } else { 32 };
    var next_sec: u8[48] = [0; 48];
    var key: u8[32] = [0; 32];
    var iv: u8[12] = [0; 12];
    if !tl_hkdf_label(sha384, k.sec[..hlen], "quic ku", next_sec[..hlen])
        || !tl_hkdf_label(sha384, next_sec[..hlen], "quic key", key[..klen])
        || !tl_hkdf_label(sha384, next_sec[..hlen], "quic iv", iv[..]) {
        tl_zero(next_sec[..]); tl_zero(key[..]); tl_zero(iv[..]);
        return false;
    }
    let ok = tls_aead_rekey(k.aead, 1, key[..klen]) != 0;
    tl_zero(key[..]);
    if !ok { tl_zero(next_sec[..]); tl_zero(iv[..]); return false; }
    k.iv[..].move_from(iv[..]);
    k.sec[..hlen].move_from(next_sec[..hlen]);
    tl_zero(iv[..]);
    tl_zero(next_sec[..]);
    return true;
}

// RFC 9001 §5.2 Initial keys for server (rx = client in, tx = server in).
fn q_initial_keys(dcid: const u8[:], rx: QKey&, tx: QKey&) -> bool {
    var init_sec: u8[32] = [0; 32];
    if tls_hkdf_extract(0, Q_V1_SALT[..], dcid, init_sec[..]) == 0 { return false; }
    var cli_sec: u8[32] = [0; 32];
    var srv_sec: u8[32] = [0; 32];
    let ok = tl_hkdf_label(false, init_sec[..], "client in", cli_sec[..])
        && tl_hkdf_label(false, init_sec[..], "server in", srv_sec[..])
        && q_key_init(rx, 1, 0, cli_sec[..])
        && q_key_init(tx, 1, 1, srv_sec[..]);
    tl_zero(init_sec[..]); tl_zero(cli_sec[..]); tl_zero(srv_sec[..]);
    if !ok { q_key_free(rx); q_key_free(tx); }
    return ok;
}

var q_unprot_hdr: u8[512] = [0; 512];

// Unprotects one QUIC packet using a precomputed 5-byte header-protection mask (avoids duplicate tls_hp_mask on 1-RTT RX).
// Returns decrypted payload length >= 0, -1 to discard packet, or -2 for non-zero reserved bits (PROTOCOL_VIOLATION).
fn q_unprotect_masked(pkt: const u8[:], pn_off: i64, is_long: bool, largest_pn: i64,
                      mask: const u8[:], aead_key: QKey&, first_out: u8&, pn_out: u64&, pt_out: u8[:]) -> i64 {
    if !aead_key.ready || mask.len < 5 { return -1; }
    if pn_off + 20 > pkt.len || (pkt[0] & 0x40) == 0 { return -1; }
    let first = pkt[0] ^ (mask[0] & (if is_long { 0x0f } else { 0x1f }));
    let pnl = ((first & 3) as i64) + 1;
    let hdr_len = pn_off + pnl;
    if hdr_len + 16 > pkt.len || hdr_len > 512 { return -1; }
    let pt_len = pkt.len - hdr_len - 16;
    if pt_len > pt_out.len { return -1; }
    var trunc: u64 = 0;
    var ok: i32 = 0;
    var nonce: u8[12] = [0; 12];
    if hdr_len <= 32 {
        var shdr: u8[32] = [0; 32];
        shdr[..pn_off].move_from(pkt[..pn_off]);
        shdr[0] = first;
        for j in pnl {
            let b = pkt[pn_off + j] ^ mask[1 + j];
            shdr[pn_off + j] = b;
            trunc = (trunc << 8) | b;
        }
        let pn = q_pn_decode(largest_pn, trunc, pnl * 8);
        tl_nonce(aead_key.iv, pn, nonce);
        ok = tls_aead_open(aead_key.aead, nonce[..], shdr[..hdr_len], pkt[hdr_len..], pt_out[..pt_len]);
        if ok == 0 { return -1; }
        let rsv_mask: u8 = if is_long { 0x0c } else { 0x18 };
        if (first & rsv_mask) != 0 { return -2; }
        first_out = first;
        pn_out = pn;
        return pt_len;
    }
    q_unprot_hdr[..pn_off].move_from(pkt[..pn_off]);
    q_unprot_hdr[0] = first;
    for j in pnl {
        let b = pkt[pn_off + j] ^ mask[1 + j];
        q_unprot_hdr[pn_off + j] = b;
        trunc = (trunc << 8) | b;
    }
    let pn = q_pn_decode(largest_pn, trunc, pnl * 8);
    tl_nonce(aead_key.iv, pn, nonce);
    if tls_aead_open(aead_key.aead, nonce[..], q_unprot_hdr[..hdr_len], pkt[hdr_len..], pt_out[..pt_len]) == 0 {
        return -1;
    }
    // RFC 9000 §17.2/§17.3.1: non-zero reserved bits after AEAD verification MUST trigger PROTOCOL_VIOLATION
    let rsv_mask: u8 = if is_long { 0x0c } else { 0x18 };
    if (first & rsv_mask) != 0 { return -2; }
    first_out = first;
    pn_out = pn;
    return pt_len;
}

// Unprotects one QUIC packet (RFC 9001 §5.4 + §5.3).
// Returns decrypted payload length >= 0, -1 to discard packet, or -2 for non-zero reserved bits (PROTOCOL_VIOLATION).
// Leaves pkt unmodified; writes unmasked first byte, decoded full pn, and decrypted payload into pt_out.
fn q_unprotect(pkt: const u8[:], pn_off: i64, is_long: bool, largest_pn: i64,
               hp_key: QKey&, aead_key: QKey&, first_out: u8&, pn_out: u64&, pt_out: u8[:]) -> i64 {
    if !hp_key.ready || !aead_key.ready { return -1; }
    if pn_off + 20 > pkt.len || (pkt[0] & 0x40) == 0 { return -1; }
    var mask: u8[5] = [0; 5];
    if tls_hp_mask(hp_key.hp, hp_key.cid, pkt[pn_off + 4..pn_off + 20], mask[..]) == 0 { return -1; }
    return q_unprotect_masked(pkt, pn_off, is_long, largest_pn, mask[..], aead_key, first_out, pn_out, pt_out);
}

// Protects one QUIC packet in-place: out[0..hdr_len] has unmasked header (with pn at pn_off..pn_off+pnl),
// pt[0..pt_len] is the plaintext payload. Writes ciphertext+tag at out[hdr_len..hdr_len+pt_len+16] and applies
// header protection to out[0] and out[pn_off..pn_off+pnl]. Returns total packet length or -1.
fn q_protect(out: u8[:], pn_off: i64, pnl: i64, is_long: bool, pn: u64,
             pt: const u8[:], k: QKey&) -> i64 {
    if !k.ready { return -1; }
    let hdr_len = pn_off + pnl;
    let total = hdr_len + pt.len + 16;
    if total > out.len || pn_off + 20 > total { return -1; }
    var nonce: u8[12] = [0; 12];
    tl_nonce(k.iv, pn, nonce);
    if tls_aead_seal(k.aead, nonce[..], out[..hdr_len], pt, -1, out[hdr_len..total]) == 0 {
        return -1;
    }
    var mask: u8[5] = [0; 5];
    if tls_hp_mask(k.hp, k.cid, out[pn_off + 4..pn_off + 20], mask[..]) == 0 { return -1; }
    out[0] = out[0] ^ (mask[0] & (if is_long { 0x0f } else { 0x1f }));
    for j in pnl { out[pn_off + j] = out[pn_off + j] ^ mask[1 + j]; }
    return total;
}

// ---- OpenSSL 3.0 compat synthetic TLS 1.3 record wrapper for incoming QUIC CRYPTO frames ----
struct QCompat {
    aead: u64 = 0,
    iv: u8[12] = [0; 12],
    seq: u64 = 0,
    ready: bool = false,
}

fn q_compat_free(cm: QCompat&) {
    tls_aead_free(cm.aead);
    tl_zero(cm.iv[..]);
    cm = QCompat {};
}

fn q_compat_set_secret(cm: QCompat&, cid: i32, sec: const u8[:]) -> bool {
    q_compat_free(cm);
    if tls_quic_native() != 0 { cm.ready = true; return true; }
    let sha384 = cid == 2;
    let hlen = if sha384 { 48 } else { 32 };
    let klen = if cid == 1 { 16 } else { 32 };
    if sec.len < hlen { return false; }
    var key: u8[32] = [0; 32];
    var iv: u8[12] = [0; 12];
    if !tl_hkdf_label(sha384, sec[..hlen], "key", key[..klen])
        || !tl_hkdf_label(sha384, sec[..hlen], "iv", iv[..]) {
        tl_zero(key[..]); tl_zero(iv[..]);
        return false;
    }
    let aead = tls_aead_new(cid, 1, key[..klen]);
    tl_zero(key[..]);
    if aead == 0 { tl_zero(iv[..]); return false; }
    cm.aead = aead;
    cm.iv[..].move_from(iv[..]);
    tl_zero(iv[..]);
    cm.seq = 0;
    cm.ready = true;
    return true;
}

var q_compat_buf: u8[1056] = [0; 1056];

// Wraps plaintext TLS handshake bytes from a QUIC CRYPTO frame into synthetic TLS 1.3 record(s)
// and feeds them into OpenSSL's rbio.
fn q_compat_feed(ssl: u64, lvl: i64, cm: QCompat&, data: const u8[:]) -> bool {
    if tls_quic_native() != 0 {
        let elvl: i32 = if lvl == QL_INIT { 0 } else if lvl == QL_HS { 2 } else { 3 };
        return tls_quic_provide(ssl, elvl, data) != 0;
    }
    var off: i64 = 0;
    if lvl == QL_INIT {
        while off < data.len {
            var n = data.len - off;
            if n > 1024 { n = 1024; }
            q_compat_buf[0] = 0x16; q_compat_buf[1] = 0x03; q_compat_buf[2] = 0x03;
            q_compat_buf[3] = ((n >> 8) & 0xff) as u8;
            q_compat_buf[4] = (n & 0xff) as u8;
            q_compat_buf[5..5 + n].move_from(data[off..off + n]);
            if tls_quic_feed(ssl, q_compat_buf[..5 + n]) == 0 { return false; }
            off += n;
        }
        return true;
    }
    if !cm.ready { return false; }
    var nonce: u8[12] = [0; 12];
    while off < data.len {
        var n = data.len - off;
        if n > 1024 { n = 1024; }
        let clen = n + 1 + 16;
        q_compat_buf[0] = 0x17; q_compat_buf[1] = 0x03; q_compat_buf[2] = 0x03;
        q_compat_buf[3] = ((clen >> 8) & 0xff) as u8;
        q_compat_buf[4] = (clen & 0xff) as u8;
        tl_nonce(cm.iv, cm.seq, nonce);
        if tls_aead_seal(cm.aead, nonce[..], q_compat_buf[..5], data[off..off + n], 0x16, q_compat_buf[5..5 + clen]) == 0 {
            return false;
        }
        cm.seq++;
        if tls_quic_feed(ssl, q_compat_buf[..5 + clen]) == 0 { return false; }
        off += n;
    }
    return true;
}

// ---- RFC 9001 §5.8 Retry Integrity Tag & Encrypted Address Validation Tokens ----
let Q_RETRY_KEY: u8[16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
let Q_RETRY_NONCE: u8[12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
var q_retry_aead: u64 = 0;
var q_tok_enc: u64 = 0;
var q_tok_dec: u64 = 0;
var q_tok_prev_dec: u64 = 0;
var q_tok_rot_sec: i64 = 0;
var q_retry_aad: u8[512] = [0; 512];
var q_empty_pt: u8[1] = [0; 1];

fn q_retry_tag(odcid: const u8[:], pkt_wo_tag: const u8[:], tag16: u8[:]) -> bool {
    if q_retry_aead == 0 {
        q_retry_aead = tls_aead_new(1, 1, Q_RETRY_KEY[..]);
        if q_retry_aead == 0 { return false; }
    }
    let alen = 1 + odcid.len + pkt_wo_tag.len;
    if alen > q_retry_aad.len || tag16.len < 16 { return false; }
    q_retry_aad[0] = odcid.len as u8;
    if odcid.len > 0 { q_retry_aad[1..1 + odcid.len].move_from(odcid); }
    q_retry_aad[1 + odcid.len..alen].move_from(pkt_wo_tag);
    return tls_aead_seal(q_retry_aead, Q_RETRY_NONCE[..], q_retry_aad[..alen], q_empty_pt[..0], -1, tag16[..16]) != 0;
}

fn q_tok_ensure(now_sec: i64) -> bool {
    if q_tok_enc != 0 && q_tok_dec != 0 && now_sec - q_tok_rot_sec < 300 { return true; }
    var key: u8[16] = [0; 16];
    if tls_rand(key[..]) == 0 { tl_zero(key[..]); return q_tok_enc != 0 && q_tok_dec != 0; }
    let enc = tls_aead_new(1, 1, key[..]);
    let dec = tls_aead_new(1, 0, key[..]);
    tl_zero(key[..]);
    if enc == 0 || dec == 0 {
        tls_aead_free(enc);
        tls_aead_free(dec);
        return q_tok_enc != 0 && q_tok_dec != 0;
    }
    tls_aead_free(q_tok_enc);
    tls_aead_free(q_tok_prev_dec);
    q_tok_prev_dec = q_tok_dec;
    q_tok_enc = enc;
    q_tok_dec = dec;
    q_tok_rot_sec = now_sec;
    return true;
}

fn q_tok_seal(now_sec: i64, pt: const u8[:], out: u8[>..<]&) -> bool {
    if !q_tok_ensure(now_sec) || pt.len > 128 { return false; }
    var nonce: u8[12] = [0; 12];
    if tls_rand(nonce[..]) == 0 { return false; }
    var ct: u8[160] = [0; 160];
    if tls_aead_seal(q_tok_enc, nonce[..], q_empty_pt[..0], pt, -1, ct[..pt.len + 16]) == 0 { return false; }
    out.append(nonce[..]);
    out.append(ct[..pt.len + 16]);
    return true;
}

fn q_tok_open(now_sec: i64, tok: const u8[:], pt_out: u8[:]) -> i64 {
    if !q_tok_ensure(now_sec) || tok.len < 29 || tok.len - 28 > pt_out.len { return -1; }
    let plen = tok.len - 28;
    if tls_aead_open(q_tok_dec, tok[..12], q_empty_pt[..0], tok[12..], pt_out[..plen]) != 0 { return plen; }
    if q_tok_prev_dec != 0 && tls_aead_open(q_tok_prev_dec, tok[..12], q_empty_pt[..0], tok[12..], pt_out[..plen]) != 0 { return plen; }
    return -1;
}
