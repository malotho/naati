// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// QUIC v1 wire encoding (RFC 9000): variable-length integers, packet number reconstruction,
// packet headers, transport parameters, and frame type constants.
import std;

let Q_VER_1: u32 = 0x00000001;
let Q_MAX_DGRAM: i64 = 1200;

// Encryption levels / packet number spaces
let QL_INIT = 0;
let QL_HS = 1;
let QL_APP = 2;

// Long header packet types (bits 4..5 of first byte)
let QPKT_INIT = 0;
let QPKT_0RTT = 1;
let QPKT_HS = 2;
let QPKT_RETRY = 3;

// QUIC frame types (RFC 9000 §12.4)
let QF_PADDING: u64 = 0x00;
let QF_PING: u64 = 0x01;
let QF_ACK: u64 = 0x02;
let QF_ACK_ECN: u64 = 0x03;
let QF_RESET_STREAM: u64 = 0x04;
let QF_STOP_SENDING: u64 = 0x05;
let QF_CRYPTO: u64 = 0x06;
let QF_NEW_TOKEN: u64 = 0x07;
let QF_STREAM: u64 = 0x08;           // 0x08..0x0f (FIN=1, LEN=2, OFF=4)
let QF_MAX_DATA: u64 = 0x10;
let QF_MAX_STREAM_DATA: u64 = 0x11;
let QF_MAX_STREAMS_BIDI: u64 = 0x12;
let QF_MAX_STREAMS_UNI: u64 = 0x13;
let QF_DATA_BLOCKED: u64 = 0x14;
let QF_STREAM_DATA_BLOCKED: u64 = 0x15;
let QF_STREAMS_BLOCKED_BIDI: u64 = 0x16;
let QF_STREAMS_BLOCKED_UNI: u64 = 0x17;
let QF_NEW_CID: u64 = 0x18;
let QF_RETIRE_CID: u64 = 0x19;
let QF_PATH_CHALLENGE: u64 = 0x1a;
let QF_PATH_RESPONSE: u64 = 0x1b;
let QF_CONN_CLOSE: u64 = 0x1c;
let QF_CONN_CLOSE_APP: u64 = 0x1d;
let QF_HANDSHAKE_DONE: u64 = 0x1e;

// QUIC transport error codes (RFC 9000 §20.1)
let QE_NO_ERROR: u64 = 0x00;
let QE_INTERNAL: u64 = 0x01;
let QE_FLOW_CONTROL: u64 = 0x03;
let QE_STREAM_LIMIT: u64 = 0x04;
let QE_STREAM_STATE: u64 = 0x05;
let QE_FINAL_SIZE: u64 = 0x06;
let QE_FRAME_ENC: u64 = 0x07;
let QE_TP_ERROR: u64 = 0x08;
let QE_PROTOCOL: u64 = 0x0a;
let QE_INVALID_TOKEN: u64 = 0x0b;
let QE_CRYPTO_BUF_EXCEEDED: u64 = 0x0d;
let QE_KEY_UPDATE: u64 = 0x0e;
let QE_AEAD_LIMIT: u64 = 0x0f;
let QE_CRYPTO_BASE: u64 = 0x100;

// ---- Variable-length integers (RFC 9000 §16) ----
inline fn q_vi_len(v: u64) -> i64 {
    if v < 64 { return 1; }
    if v < 16384 { return 2; }
    if v < 1073741824 { return 4; }
    return 8;
}

fn q_vi_enc(out: u8[>..<]&, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.push((0x40 | ((v >> 8) & 0x3f)) as u8);
        out.push((v & 0xff) as u8);
    } else if v < 1073741824 {
        out.push((0x80 | ((v >> 24) & 0x3f)) as u8);
        out.push(((v >> 16) & 0xff) as u8);
        out.push(((v >> 8) & 0xff) as u8);
        out.push((v & 0xff) as u8);
    } else {
        out.push((0xc0 | ((v >> 56) & 0x3f)) as u8);
        out.push(((v >> 48) & 0xff) as u8);
        out.push(((v >> 40) & 0xff) as u8);
        out.push(((v >> 32) & 0xff) as u8);
        out.push(((v >> 24) & 0xff) as u8);
        out.push(((v >> 16) & 0xff) as u8);
        out.push(((v >> 8) & 0xff) as u8);
        out.push((v & 0xff) as u8);
    }
}

fn q_vi_put(dst: u8[:], pos: i64, v: u64) -> i64 {
    if v < 64 {
        dst[pos] = v as u8;
        return pos + 1;
    }
    if v < 16384 {
        dst[pos] = (0x40 | ((v >> 8) & 0x3f)) as u8;
        dst[pos + 1] = (v & 0xff) as u8;
        return pos + 2;
    }
    if v < 1073741824 {
        dst[pos] = (0x80 | ((v >> 24) & 0x3f)) as u8;
        dst[pos + 1] = ((v >> 16) & 0xff) as u8;
        dst[pos + 2] = ((v >> 8) & 0xff) as u8;
        dst[pos + 3] = (v & 0xff) as u8;
        return pos + 4;
    }
    dst[pos] = (0xc0 | ((v >> 56) & 0x3f)) as u8;
    dst[pos + 1] = ((v >> 48) & 0xff) as u8;
    dst[pos + 2] = ((v >> 40) & 0xff) as u8;
    dst[pos + 3] = ((v >> 32) & 0xff) as u8;
    dst[pos + 4] = ((v >> 24) & 0xff) as u8;
    dst[pos + 5] = ((v >> 16) & 0xff) as u8;
    dst[pos + 6] = ((v >> 8) & 0xff) as u8;
    dst[pos + 7] = (v & 0xff) as u8;
    return pos + 8;
}

checkfree fn q_vi_dec(b: const u8[:], pos: i64&, val: u64&) -> bool {
    let p = pos;
    if p < 0 || p >= b.len { return false; }
    let first = b[p];
    let tag = first >> 6;
    if tag == 0 {
        val = first & 0x3f;
        pos = p + 1;
        return true;
    }
    if tag == 1 {
        let e = p + 2;
        if e < p || e > b.len { return false; }
        let s = b[p..e];
        if s.len < 2 { return false; }
        val = (((s[0] & 0x3f) as u64) << 8) | s[1];
        pos = e;
        return true;
    }
    if tag == 2 {
        let e = p + 4;
        if e < p || e > b.len { return false; }
        let s = b[p..e];
        if s.len < 4 { return false; }
        val = (((s[0] & 0x3f) as u64) << 24) | ((s[1] as u64) << 16) | ((s[2] as u64) << 8) | s[3];
        pos = e;
        return true;
    }
    let e = p + 8;
    if e < p || e > b.len { return false; }
    let s = b[p..e];
    if s.len < 8 { return false; }
    val = (((s[0] & 0x3f) as u64) << 56) | ((s[1] as u64) << 48) | ((s[2] as u64) << 40) | ((s[3] as u64) << 32)
        | ((s[4] as u64) << 24) | ((s[5] as u64) << 16) | ((s[6] as u64) << 8) | s[7];
    pos = e;
    return true;
}

// ---- Packet numbers (RFC 9000 Appendix A.3) ----
fn q_pn_decode(largest: i64, trunc: u64, nbits: i64) -> u64 {
    let expected: u64 = if largest < 0 { 0 } else { (largest as u64) + 1 };
    let win: u64 = (1 as u64) << (nbits as u64);
    let hwin: u64 = win >> 1;
    let mask: u64 = win - 1;
    var cand: u64 = (expected & ~mask) | trunc;
    if cand + hwin <= expected && cand < ((1 as u64) << 62) - win { cand += win; }
    else if cand > expected + hwin && cand >= win { cand -= win; }
    return cand;
}

inline fn q_pn_len(pn: u64, largest_acked: i64) -> i64 {
    let unacked: u64 = if largest_acked < 0 { pn + 1 } else if pn > (largest_acked as u64) { pn - (largest_acked as u64) } else { 1 };
    if unacked < 128 { return 1; }
    if unacked < 32768 { return 2; }
    if unacked < 8388608 { return 3; }
    return 4;
}

// ---- Transport Parameters (RFC 9000 §18.2) ----
struct QTP {
    orig_dcid: u8[20] = [0; 20], orig_dcid_len: i32 = 0, has_orig_dcid: bool = false,
    init_scid: u8[20] = [0; 20], init_scid_len: i32 = 0, has_init_scid: bool = false,
    retry_scid: u8[20] = [0; 20], retry_scid_len: i32 = 0, has_retry_scid: bool = false,
    max_idle_timeout: u64 = 60000,
    max_udp_payload: u64 = 65527,
    init_max_data: u64 = 1048576,
    init_max_stream_bidi_local: u64 = 65536,
    init_max_stream_bidi_remote: u64 = 65536,
    init_max_stream_uni: u64 = 65536,
    init_max_streams_bidi: u64 = 128,
    init_max_streams_uni: u64 = 16,
    ack_delay_exp: u64 = 3,
    max_ack_delay: u64 = 25,
    active_cid_limit: u64 = 2,
}

fn q_tp_put_vi(out: u8[>..<]&, id: u64, v: u64) {
    q_vi_enc(out, id);
    q_vi_enc(out, q_vi_len(v) as u64);
    q_vi_enc(out, v);
}

fn q_tp_put_bytes(out: u8[>..<]&, id: u64, b: const u8[:]) {
    q_vi_enc(out, id);
    q_vi_enc(out, b.len as u64);
    out.append(b);
}

fn q_tp_encode(tp: QTP&, out: u8[>..<]&) {
    if tp.has_orig_dcid { q_tp_put_bytes(out, 0x00, tp.orig_dcid[..tp.orig_dcid_len]); }
    if tp.max_idle_timeout > 0 { q_tp_put_vi(out, 0x01, tp.max_idle_timeout); }
    q_tp_put_vi(out, 0x03, tp.max_udp_payload);
    q_tp_put_vi(out, 0x04, tp.init_max_data);
    q_tp_put_vi(out, 0x05, tp.init_max_stream_bidi_local);
    q_tp_put_vi(out, 0x06, tp.init_max_stream_bidi_remote);
    q_tp_put_vi(out, 0x07, tp.init_max_stream_uni);
    q_tp_put_vi(out, 0x08, tp.init_max_streams_bidi);
    q_tp_put_vi(out, 0x09, tp.init_max_streams_uni);
    q_tp_put_vi(out, 0x0a, tp.ack_delay_exp);
    q_tp_put_vi(out, 0x0b, tp.max_ack_delay);
    q_tp_put_vi(out, 0x0e, tp.active_cid_limit);
    if tp.has_init_scid { q_tp_put_bytes(out, 0x0f, tp.init_scid[..tp.init_scid_len]); }
    if tp.has_retry_scid { q_tp_put_bytes(out, 0x10, tp.retry_scid[..tp.retry_scid_len]); }
}

fn q_tp_decode(buf: const u8[:], tp: QTP&) -> bool {
    tp = QTP {
        max_idle_timeout: 0, max_udp_payload: 65527,
        init_max_data: 0, init_max_stream_bidi_local: 0, init_max_stream_bidi_remote: 0,
        init_max_stream_uni: 0, init_max_streams_bidi: 0, init_max_streams_uni: 0,
        ack_delay_exp: 3, max_ack_delay: 25, active_cid_limit: 2,
    };
    var seen: u32 = 0;
    var pos: i64 = 0;
    let max_streams_lim: u64 = (1 as u64) << 60;
    while pos < buf.len {
        var id: u64 = 0;
        var plen: u64 = 0;
        if !q_vi_dec(buf, pos, id) || !q_vi_dec(buf, pos, plen) { return false; }
        if plen > ((buf.len - pos) as u64) { return false; }
        // Reject server-only parameters sent by client (RFC 9000 §18.2)
        if id == 0x00 || id == 0x02 || id == 0x0d || id == 0x10 { return false; }
        if id < 32 {
            let bit: u32 = (1 as u32) << (id as u32);
            if (seen & bit) != 0 { return false; }
            seen |= bit;
        }
        let end = pos + (plen as i64);
        var vp = pos;
        var v: u64 = 0;
        if id == 0x01 { if !q_vi_dec(buf[..end], vp, v) || vp != end { return false; } tp.max_idle_timeout = v; }
        else if id == 0x03 { if !q_vi_dec(buf[..end], vp, v) || vp != end || v < 1200 { return false; } tp.max_udp_payload = v; }
        else if id == 0x04 { if !q_vi_dec(buf[..end], vp, v) || vp != end { return false; } tp.init_max_data = v; }
        else if id == 0x05 { if !q_vi_dec(buf[..end], vp, v) || vp != end { return false; } tp.init_max_stream_bidi_local = v; }
        else if id == 0x06 { if !q_vi_dec(buf[..end], vp, v) || vp != end { return false; } tp.init_max_stream_bidi_remote = v; }
        else if id == 0x07 { if !q_vi_dec(buf[..end], vp, v) || vp != end { return false; } tp.init_max_stream_uni = v; }
        else if id == 0x08 { if !q_vi_dec(buf[..end], vp, v) || vp != end || v > max_streams_lim { return false; } tp.init_max_streams_bidi = v; }
        else if id == 0x09 { if !q_vi_dec(buf[..end], vp, v) || vp != end || v > max_streams_lim { return false; } tp.init_max_streams_uni = v; }
        else if id == 0x0a { if !q_vi_dec(buf[..end], vp, v) || vp != end || v > 20 { return false; } tp.ack_delay_exp = v; }
        else if id == 0x0b { if !q_vi_dec(buf[..end], vp, v) || vp != end || v >= 16384 { return false; } tp.max_ack_delay = v; }
        else if id == 0x0e { if !q_vi_dec(buf[..end], vp, v) || vp != end || v < 2 { return false; } tp.active_cid_limit = v; }
        else if id == 0x0f {
            if plen > 20 { return false; }
            tp.has_init_scid = true; tp.init_scid_len = plen as i32;
            if plen > 0 { tp.init_scid[..plen as i64].move_from(buf[pos..end]); }
        }
        pos = end;
    }
    return true;
}

// Fast 8-byte CID key helper
inline fn q_cid_u64(b: const u8[:]) -> u64 {
    if b.len < 8 { return 0; }
    return ((b[0] as u64) << 56) | ((b[1] as u64) << 48) | ((b[2] as u64) << 40) | ((b[3] as u64) << 32)
         | ((b[4] as u64) << 24) | ((b[5] as u64) << 16) | ((b[6] as u64) << 8) | b[7];
}
