// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// HTTP/3 (RFC 9114): control/QPACK unidirectional streams, bidirectional request streams,
// QPACK blocked-stream queuing, virtual Conn integration with the shared HTTP engine,
// buffered & unbuffered request bodies, response & trailer QPACK encoding, and graceful GOAWAY.
import std;
import slot_pool;
import core.sys;
import core.hash;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hfile;
import http.hfast;
import http.hout;
import http.hproc;
import http.hmods;
import http.h2hpack;
import http.h2;
import http.h3qpack;
import conf.http_conf;
import quic.qwire;
import quic.quic;

// HTTP/3 frame types (RFC 9114 §7.2)
let H3_F_DATA: u64 = 0x00;
let H3_F_HEADERS: u64 = 0x01;
let H3_F_CANCEL_PUSH: u64 = 0x03;
let H3_F_SETTINGS: u64 = 0x04;
let H3_F_PUSH_PROMISE: u64 = 0x05;
let H3_F_GOAWAY: u64 = 0x07;
let H3_F_MAX_PUSH_ID: u64 = 0x0d;

// HTTP/3 unidirectional stream types (RFC 9114 §6.2 / RFC 9204 §4.2)
let H3_UNI_CTRL: u64 = 0x00;
let H3_UNI_PUSH: u64 = 0x01;
let H3_UNI_QENC: u64 = 0x02;
let H3_UNI_QDEC: u64 = 0x03;

// HTTP/3 SETTINGS identifiers
let H3_SET_QPACK_CAP: u64 = 0x01;
let H3_SET_MAX_FIELD: u64 = 0x06;
let H3_SET_QPACK_BLK: u64 = 0x07;

// HTTP/3 & QPACK error codes (RFC 9114 §8.1 / RFC 9204 §8.3)
let H3_NO_ERROR: u64 = 0x100;
let H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
let H3_INTERNAL_ERROR: u64 = 0x102;
let H3_STREAM_CREATION_ERROR: u64 = 0x103;
let H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
let H3_FRAME_UNEXPECTED: u64 = 0x105;
let H3_FRAME_ERROR: u64 = 0x106;
let H3_EXCESSIVE_LOAD: u64 = 0x107;
let H3_ID_ERROR: u64 = 0x108;
let H3_SETTINGS_ERROR: u64 = 0x109;
let H3_MISSING_SETTINGS: u64 = 0x10a;
let H3_REQUEST_REJECTED: u64 = 0x10b;
let H3_REQUEST_CANCELLED: u64 = 0x10c;
let H3_REQUEST_INCOMPLETE: u64 = 0x10d;
let H3_MESSAGE_ERROR: u64 = 0x10e;
let H3_QPACK_DECOMP_FAILED: u64 = 0x200;
let H3_QPACK_ENCODER_ERROR: u64 = 0x201;
let H3_QPACK_DECODER_ERROR: u64 = 0x202;

let H3_MAX_BLOCKED: i64 = 16;

// Request stream parser states
let H3P_HEAD: i32 = 0;         // expecting HEADERS frame
let H3P_HDR_BODY: i32 = 1;     // accumulating HEADERS payload or waiting on QPACK insert count
let H3P_BODY: i32 = 2;         // expecting DATA frame (or unknown/trailers)
let H3P_DATA: i32 = 3;         // reading DATA frame payload (data_rem bytes)
let H3P_SKIP: i32 = 4;         // skipping unknown frame payload (skip_rem bytes)
let H3P_DONE: i32 = 5;
let H3P_TRAILER_DONE: i32 = 6; // trailing HEADERS received; no further DATA/HEADERS allowed

struct H3Stream {
    live: bool = false,
    gen: u32 = 0,
    h3: i64 = -1,
    qc: i64 = -1,
    qsi: i64 = -1,
    sid: u64 = 0,
    next: i64 = -1,
    fc: i64 = -1,
    fcgen: u32 = 0,
    // Parser state
    pst: i32 = 0,
    pst_after_skip: i32 = 0,
    hdr_len: i64 = 0,
    hdr_off: i64 = 0, hdr_cap: i64 = 0, hdr_have: i64 = 0,
    data_rem: i64 = 0,
    skip_rem: i64 = 0,
    ric: i64 = 0,
    qpack_base: i64 = 0,
    qpack_pos: i64 = 0,
    qpack_prefixed: bool = false,
    qpack_blocked: bool = false,
    headers_done: bool = false,
    headers_failed: bool = false,
    proto_err: bool = false,
    seen_regular: bool = false,
    in_closed: bool = false,
    fin_sent: bool = false,
    cancel_sent: bool = false,
    skip_data: bool = false,
    // Pseudo-headers & cookies
    method: RStr = RStr {}, has_method: bool = false,
    scheme: RStr = RStr {}, has_scheme: bool = false,
    path: RStr = RStr {}, has_path: bool = false,
    auth: RStr = RStr {}, has_auth: bool = false,
    ck_off: i64 = 0, ck_cap: i64 = 0, ck_len: i64 = 0, ck_n: i64 = 0,
    req_len: i64 = 0,
    hdr_bytes: i64 = 0,
    hsize: i64 = 0,
    // Preread request body (DATA arrived before up_body_start)
    pr_off: i64 = 0, pr_cap: i64 = 0, pr_len: i64 = 0, has_preread: bool = false,
    body_paused: bool = false,
    // Request body state (mirrors H2Stream)
    rb_on: bool = false, rb_received: i64 = 0, rb_rest: bool = true, rb_err: i64 = 0,
    wwait: bool = false,
}
var h3_streams = slot_pool<H3Stream> {};
var h3_sgen: u32[>..<] = [];
var pf_h3s0 = H3Stream {};

struct H3Conn {
    live: bool = false,
    qc: i64 = -1,
    srv: i64 = 0,
    hq: bool = false,
    srv_ctrl: i64 = -1,
    srv_qenc: i64 = -1,
    srv_qdec: i64 = -1,
    has_cli_ctrl: bool = false,
    has_cli_qenc: bool = false,
    has_cli_qdec: bool = false,
    cli_settings_done: bool = false,
    has_cli_goaway: bool = false,
    cli_goaway_id: u64 = 0,
    has_cli_max_push: bool = false,
    cli_max_push_id: u64 = 0,
    ctrl_skip_rem: u64 = 0,
    qpack: QPackTab = QPackTab {},
    qenc: QpEnc = QpEnc {},
    blocked_n: i64 = 0,
    goaway_sent: bool = false,
    goaway_id: i64 = -1,
    last_bidi_id: i64 = -4,
    processing: i64 = 0,
    st_head: i64 = -1,
    // 1-slot encoded QPACK dyn-response header cache (avoids 4x table lookups + format per base_h3 request)
    dc_ins: i64 = -1,
    dc_del: i64 = -1,
    dc_pcap: u64 = 0,
    dc_sec: i64 = -1,
    dc_blen: i64 = -1,
    dc_cth: u64 = 0,
    dc_ric: i64 = 0,
    dc_st: u8 = 255,
    dc_len: u8 = 0,
    dc_buf: u8[64] = [0; 64],
    dc_ct_len: u8 = 0,
    dc_ct: u8[32] = [0; 32],
}
var h3_conns = slot_pool<H3Conn> {};

struct H3Wake { s: i64, gen: u32 }
var h3_wakes: H3Wake[>..<] = [];
var h3_hb: u8[>..<] = [];
var h3_fr: u8[>..<] = [];
var h3_tn: u8[>..<] = [];
var h3_tv: u8[>..<] = [];
var h3_qenc_tmp: u8[>..<] = [];
var h3_sfbuf: u8[>..] = [];
// Zero-alloc HTTP/3 fast-path fixed scratch buffers & burst-repeat memo
var h3f_uri: u8[..256] = [];
var h3f_host: u8[..128] = [];
var h3f_ua: u8[..256] = [];
var h3f_ref: u8[..256] = [];
var h3f_huff: u8[512] = [0; 512];
var h3f_name: u8[64] = [0; 64];
var h3f_dname: u8[256] = [0; 256];
var h3f_dval: u8[256] = [0; 256];
var h3f_tx: u8[2048] = [0; 2048];
var h3f_prev_raw: u8[..64] = [];
var h3f_prev_h: i64 = -1;
var h3f_prev_qgen: u32 = 0;
var h3f_prev_ic: i64 = -1;
var h3f_prev_dropped: i64 = -1;
var h3f_prev_ric: i64 = 0;
var h3f_prev_slot: i64 = -1;
var h3f_prev_frgen: u64 = 0;
var h3f_prev_dyn: bool = false;
var h3f_prev_dsrv: i32 = -1;
var h3f_prev_dloc: i32 = -1;
var h3f_prev_qpos: i32 = -1;
var h3f_prev_uri: u8[..256] = [];
var h3f_prev_ua: u8[..256] = [];
var h3f_prev_ref: u8[..256] = [];
var h3e_ct_last: u8[..64] = [];
var h3e_ct_last_h: u64 = 0;

fn h3_wake(s: i64) {
    if s < 0 || !h3_streams.items[s].live { return; }
    h3_wakes.push(H3Wake { s: s, gen: h3_streams.items[s].gen });
}

fn h3_pending() -> bool { return h3_wakes.len > 0 || q_pending(); }

fn h3_is_h2_reserved(ftype: u64) -> bool {
    return ftype == 0x02 || ftype == 0x06 || ftype == 0x08 || ftype == 0x09;
}

// ---- Server Unidirectional Stream Helpers ----
fn h3_send_settings(h: i64) {
    let hc .= h3_conns.items[h];
    if hc.srv_ctrl < 0 { return; }
    let S .= hc_srvs[hc.srv];
    var pl: u8[>..<] = [];
    // SETTINGS_QPACK_MAX_TABLE_CAPACITY = 4096
    q_vi_enc(pl, H3_SET_QPACK_CAP);
    q_vi_enc(pl, QPACK_MAX_CAP);
    // SETTINGS_MAX_FIELD_SECTION_SIZE = large_n * large_size
    q_vi_enc(pl, H3_SET_MAX_FIELD);
    q_vi_enc(pl, (S.large_n * S.large_size) as u64);
    // SETTINGS_QPACK_BLOCKED_STREAMS = 16
    q_vi_enc(pl, H3_SET_QPACK_BLK);
    q_vi_enc(pl, H3_MAX_BLOCKED as u64);

    h3_fr.clear();
    q_vi_enc(h3_fr, H3_UNI_CTRL);
    q_vi_enc(h3_fr, H3_F_SETTINGS);
    q_vi_enc(h3_fr, pl.len as u64);
    h3_fr.append(pl[..]);
    let _ = q_stream_write(hc.qc, hc.srv_ctrl, h3_fr[..], false);
}

fn h3_send_goaway(h: i64) {
    var hc .= h3_conns.items[h];
    if hc.goaway_sent || hc.srv_ctrl < 0 { return; }
    hc.goaway_sent = true;
    hc.goaway_id = hc.last_bidi_id + 4;
    let last_id = hc.goaway_id as u64;
    var pl: u8[>..<] = [];
    q_vi_enc(pl, last_id);
    h3_fr.clear();
    q_vi_enc(h3_fr, H3_F_GOAWAY);
    q_vi_enc(h3_fr, pl.len as u64);
    h3_fr.append(pl[..]);
    let _ = q_stream_write(hc.qc, hc.srv_ctrl, h3_fr[..], false);
}

fn h3_qdec_write(h: i64, data: const u8[:]) {
    let hc .= h3_conns.items[h];
    if hc.srv_qdec < 0 || !q_streams.items[hc.srv_qdec].live { return; }
    let qst .= q_streams.items[hc.srv_qdec];
    if (qst.tx_end - qst.tx_base) + (data.len as u64) > 65536 {
        q_close_conn_msg(hc.qc, true, H3_QPACK_DECODER_ERROR, "stream error");
        return;
    }
    let _ = q_stream_write(hc.qc, hc.srv_qdec, data, false);
}

fn h3_send_dec_ici(h: i64, inc: i64) {
    let hc .= h3_conns.items[h];
    if inc <= 0 || hc.srv_qdec < 0 { return; }
    h3_fr.clear();
    qp_enc_ici(h3_fr, inc);
    h3_qdec_write(h, h3_fr[..]);
}

fn h3_send_dec_sa(h: i64, sid: u64) {
    let hc .= h3_conns.items[h];
    if hc.srv_qdec < 0 { return; }
    h3_fr.clear();
    qp_enc_sec_ack(h3_fr, sid);
    h3_qdec_write(h, h3_fr[..]);
}

fn h3_send_dec_cancel(h: i64, sid: u64) {
    let hc .= h3_conns.items[h];
    if hc.srv_qdec < 0 { return; }
    h3_fr.clear();
    qp_enc_cancel(h3_fr, sid);
    h3_qdec_write(h, h3_fr[..]);
}

// ---- QUIC -> HTTP/3 Lifecycle Callbacks ----
fn h3_on_open(qi: i64) {
    var qc .= q_conns.items[qi];
    let h = h3_conns.alloc_index(H3Conn {});
    var hc .= h3_conns.items[h];
    hc.live = true;
    hc.qc = qi;
    hc.srv = qc.srv;
    hc.hq = qc.alpn_hq;
    qc.h3 = h;
    if !hc.hq {
        // Open server unidirectional streams: Control (3), QPACK Encoder (7), QPACK Decoder (11)
        hc.srv_ctrl = q_stream_open(qi, 3);
        hc.srv_qenc = q_stream_open(qi, 7);
        hc.srv_qdec = q_stream_open(qi, 11);
        h3_send_settings(h);
        var b1: u8[1] = [H3_UNI_QENC as u8];
        let _ = q_stream_write(qi, hc.srv_qenc, b1[..], false);
        var b2: u8[1] = [H3_UNI_QDEC as u8];
        let _ = q_stream_write(qi, hc.srv_qdec, b2[..], false);
    }
    if hn_exiting { h3_on_shutdown(qi); }
}

fn h3_on_close(qi: i64) {
    let h = q_conns.items[qi].h3;
    if h < 0 || !h3_conns.items[h].live { return; }
    if h3f_prev_h == h { h3f_prev_h = -1; }
    q_conns.items[qi].h3 = -1;
    // Collect active H3Streams first since closing them modifies the list
    var list: i64[>..<] = [];
    var cur = h3_conns.items[h].st_head;
    while cur >= 0 {
        list.push(cur);
        cur = h3_streams.items[cur].next;
    }
    for hs in list {
        if !h3_streams.items[hs].live { continue; }
        let fci = h3_streams.items[hs].fc;
        let gen = h3_streams.items[hs].fcgen;
        if fci >= 0 && fci < hn_conns.items.len && hn_conns.items[fci].st != CS_FREE && hn_conns.items[fci].gen == gen {
            hn_conns.items[fci].err = true;
            hn_close_request(fci, 0);
        } else {
            h3_free_stream_slot(hs);
        }
    }
    var hc .= h3_conns.items[h];
    qp_free(hc.qpack);
    hc.live = false;
    hc.st_head = -1;
    h3_conns.free(h);
}

fn h3_on_shutdown(qi: i64) {
    let h = q_conns.items[qi].h3;
    if h < 0 || !h3_conns.items[h].live { q_close_conn(qi, false, QE_NO_ERROR); return; }
    h3_send_goaway(h);
    q_flush(qi);
    if h3_conns.items[h].processing == 0 {
        // Let the GOAWAY packet leave immediately, then close cleanly after a brief grace window
        var qc .= q_conns.items[qi];
        if !qc.closing {
            qc.closing = true;
            qc.close_sent = true;
            qc.close_at = ht_mono + 50;
            q_update_timer(qi);
        }
    }
}

// ---- Client Unidirectional Streams ----
fn h3_proc_cli_ctrl(qi: i64, h: i64, qsi: i64, fin: bool) {
    if fin { q_close_conn_msg(qi, true, H3_CLOSED_CRITICAL_STREAM, "stream error"); return; }
    let buf = q_stream_peek(qsi);
    var pos: i64 = 0;
    var init_qcap: i64 = 0;
    while pos < buf.len {
        if h3_conns.items[h].ctrl_skip_rem > 0 {
            let avail = (buf.len - pos) as u64;
            let take = if avail < h3_conns.items[h].ctrl_skip_rem { avail } else { h3_conns.items[h].ctrl_skip_rem };
            pos += take as i64;
            h3_conns.items[h].ctrl_skip_rem -= take;
            continue;
        }
        let start = pos;
        var ftype: u64 = 0; var flen: u64 = 0;
        if !q_vi_dec(buf, pos, ftype) || !q_vi_dec(buf, pos, flen) { pos = start; break; }
        // Validate frame type and maximum frame length BEFORE waiting for the full payload (RFC 9114 §7.1).
        if ftype == H3_F_SETTINGS {
            if h3_conns.items[h].cli_settings_done {
                q_close_conn(qi, true, H3_FRAME_UNEXPECTED); return;
            }
            let slim = if q_conns.items[qi].stream_buf_size < 16384 { q_conns.items[qi].stream_buf_size } else { 16384 as u64 };
            if flen > slim {
                q_close_conn(qi, true, H3_EXCESSIVE_LOAD); return;
            }
        } else if !h3_conns.items[h].cli_settings_done {
            q_close_conn(qi, true, H3_MISSING_SETTINGS); return;
        } else if ftype == H3_F_DATA || ftype == H3_F_HEADERS || ftype == H3_F_PUSH_PROMISE || h3_is_h2_reserved(ftype) {
            q_close_conn(qi, true, H3_FRAME_UNEXPECTED); return;
        } else if ftype == H3_F_GOAWAY || ftype == H3_F_CANCEL_PUSH || ftype == H3_F_MAX_PUSH_ID {
            let slim = if q_conns.items[qi].stream_buf_size < 16384 { q_conns.items[qi].stream_buf_size } else { 16384 as u64 };
            if flen > slim {
                q_close_conn(qi, true, H3_EXCESSIVE_LOAD); return;
            }
            if flen > 8 {
                q_close_conn(qi, true, H3_FRAME_ERROR); return;
            }
        } else {
            // Unknown / GREASE frame on control stream: stream-skip without buffering.
            let avail = (buf.len - pos) as u64;
            if flen > avail {
                h3_conns.items[h].ctrl_skip_rem = flen - avail;
                pos = buf.len;
                break;
            }
            pos += flen as i64;
            continue;
        }
        if flen > ((buf.len - pos) as u64) { pos = start; break; }
        let fend = pos + (flen as i64);
        if ftype == H3_F_SETTINGS {
            var seen_ids: u64[..64] = [];
            var cli_qcap: u64 = 0;
            var sp = pos;
            while sp < fend {
                var id: u64 = 0; var val: u64 = 0;
                if !q_vi_dec(buf[..fend], sp, id) || !q_vi_dec(buf[..fend], sp, val) {
                    q_close_conn(qi, true, H3_FRAME_ERROR); return;
                }
                if id == 0x02 || id == 0x03 || id == 0x04 || id == 0x05 {
                    q_close_conn(qi, true, H3_SETTINGS_ERROR); return;
                }
                for prev_id in seen_ids {
                    if prev_id == id { q_close_conn(qi, true, H3_SETTINGS_ERROR); return; }
                }
                if seen_ids.len < 64 { seen_ids.push(id); }
                if id == H3_SET_QPACK_CAP { cli_qcap = val; }
            }
            var hc .= h3_conns.items[h];
            hc.cli_settings_done = true;
            if cli_qcap >= 256 && cli_qcap <= ((1 as u64) << 30) && hc.srv_qenc >= 0 && hc.qenc.cap == 0 {
                hc.qenc.peer_cap = cli_qcap;
                let act_cap = if cli_qcap > (QPE_MAX_CAP as u64) { QPE_MAX_CAP } else { cli_qcap as i64 };
                hc.qenc.cap = act_cap;
                init_qcap = act_cap;
            }
        } else if ftype == H3_F_GOAWAY || ftype == H3_F_CANCEL_PUSH || ftype == H3_F_MAX_PUSH_ID {
            var v: u64 = 0;
            var sp = pos;
            if !q_vi_dec(buf[..fend], sp, v) || sp != fend {
                q_close_conn(qi, true, H3_FRAME_ERROR); return;
            }
            var hc .= h3_conns.items[h];
            if ftype == H3_F_CANCEL_PUSH {
                if !hc.has_cli_max_push || v > hc.cli_max_push_id {
                    q_close_conn(qi, true, H3_ID_ERROR); return;
                }
            } else if ftype == H3_F_MAX_PUSH_ID {
                if hc.has_cli_max_push && v < hc.cli_max_push_id {
                    q_close_conn(qi, true, H3_ID_ERROR); return;
                }
                hc.has_cli_max_push = true;
                hc.cli_max_push_id = v;
            } else {
                // H3_F_GOAWAY: client GOAWAY ID must not increase (RFC 9114 §5.2).
                if hc.has_cli_goaway && v > hc.cli_goaway_id {
                    q_close_conn(qi, true, H3_ID_ERROR); return;
                }
                hc.has_cli_goaway = true;
                hc.cli_goaway_id = v;
            }
        }
        pos = fend;
    }
    if pos > 0 { q_stream_consume(qi, qsi, pos); }
    // Emit Set Dynamic Table Capacity AFTER consuming buf so hn_grow in q_stream_write cannot invalidate buf.
    if init_qcap > 0 && h3_conns.items[h].live && h3_conns.items[h].srv_qenc >= 0 {
        h3_qenc_tmp.clear();
        qp_enc_set_cap(h3_qenc_tmp, init_qcap);
        let _ = q_stream_write(qi, h3_conns.items[h].srv_qenc, h3_qenc_tmp[..], false);
    }
}

fn h3_proc_cli_qenc(qi: i64, h: i64, qsi: i64, fin: bool) {
    if fin { q_close_conn_msg(qi, true, H3_CLOSED_CRITICAL_STREAM, "stream error"); return; }
    let peek = q_stream_peek(qsi);
    if peek.len == 0 { return; }
    // Copy out of hn_mem before qp_process_encoder, which can call hn_grow on QPACK table storage
    var buf: u8[>..<] = [];
    buf.append(peek);
    let max_field = hc_srvs[h3_conns.items[h].srv].large_size;
    var consumed: i64 = 0;
    var inserted: i64 = 0;
    if !qp_process_encoder(h3_conns.items[h].qpack, buf[..], max_field, consumed, inserted) {
        q_close_conn_msg(qi, true, H3_QPACK_ENCODER_ERROR, "stream error");
        return;
    }
    if consumed > 0 {
        if h3f_prev_h == h { h3f_prev_h = -1; }
        q_stream_consume(qi, qsi, consumed);
    }
    if inserted > 0 {
        h3_send_dec_ici(h, inserted);
        h3_unblock_streams(h);
    }
}

fn h3_proc_cli_qdec(qi: i64, h: i64, qsi: i64, fin: bool) {
    if fin { q_close_conn_msg(qi, true, H3_CLOSED_CRITICAL_STREAM, "stream error"); return; }
    let buf = q_stream_peek(qsi);
    if buf.len == 0 { return; }
    var pos: i64 = 0;
    while pos < buf.len {
        let start = pos;
        let first = buf[pos];
        if (first & 0x80) != 0 {
            // Section Acknowledgement (RFC 9204 §4.4.1): 7-bit prefix stream ID
            var sid: i64 = 0;
            let rc = qp_dec_int(buf, pos, 7, sid);
            if rc == 0 { pos = start; break; }
            if rc < 0 { q_close_conn_msg(qi, true, H3_QPACK_DECODER_ERROR, "stream error"); return; }
            if !qp_enc_ack_stream(h3_conns.items[h].qenc, sid as u64) {
                q_close_conn_msg(qi, true, H3_QPACK_DECODER_ERROR, "stream error");
                return;
            }
        } else if (first & 0x40) != 0 {
            // Stream Cancellation (RFC 9204 §4.4.2): 6-bit prefix stream ID
            var sid: i64 = 0;
            let rc = qp_dec_int(buf, pos, 6, sid);
            if rc == 0 { pos = start; break; }
            if rc < 0 { q_close_conn_msg(qi, true, H3_QPACK_DECODER_ERROR, "stream error"); return; }
            qp_enc_cancel_stream(h3_conns.items[h].qenc, sid as u64);
        } else {
            // Insert Count Increment (RFC 9204 §4.4.3): 6-bit prefix, increment MUST NOT be 0 or exceed insert_count - known_ric
            var inc: i64 = 0;
            let rc = qp_dec_int(buf, pos, 6, inc);
            if rc == 0 { pos = start; break; }
            var qe .= h3_conns.items[h].qenc;
            if rc < 0 || inc <= 0 || inc > qe.insert_count - qe.known_ric {
                q_close_conn_msg(qi, true, H3_QPACK_DECODER_ERROR, "stream error");
                return;
            }
            qe.known_ric += inc;
        }
    }
    if pos > 0 { q_stream_consume(qi, qsi, pos); }
}

fn h3_proc_uni(qi: i64, h: i64, qsi: i64, fin: bool) {
    var qst .= q_streams.items[qsi];
    if !qst.uni_got_type {
        let buf = q_stream_peek(qsi);
        var pos: i64 = 0;
        var utype: u64 = 0;
        if !q_vi_dec(buf, pos, utype) {
            if fin { q_stream_close(qi, qsi); }
            return;
        }
        q_stream_consume(qi, qsi, pos);
        qst.uni_got_type = true;
        qst.uni_type = utype as i64;
        var hc .= h3_conns.items[h];
        if utype == H3_UNI_CTRL {
            if hc.has_cli_ctrl { q_close_conn(qi, true, H3_STREAM_CREATION_ERROR); return; }
            hc.has_cli_ctrl = true;
        } else if utype == H3_UNI_QENC {
            if hc.has_cli_qenc { q_close_conn(qi, true, H3_STREAM_CREATION_ERROR); return; }
            hc.has_cli_qenc = true;
        } else if utype == H3_UNI_QDEC {
            if hc.has_cli_qdec { q_close_conn(qi, true, H3_STREAM_CREATION_ERROR); return; }
            hc.has_cli_qdec = true;
        } else if utype == H3_UNI_PUSH {
            q_close_conn(qi, true, H3_STREAM_CREATION_ERROR); return;
        } else {
            // Unknown / GREASE uni stream: stop sending and ignore (RFC 9114 §6.2)
            q_stream_stop(qi, qsi, H3_STREAM_CREATION_ERROR);
            q_stream_close(qi, qsi);
            return;
        }
    }
    let ut = q_streams.items[qsi].uni_type;
    if ut == (H3_UNI_CTRL as i64) { h3_proc_cli_ctrl(qi, h, qsi, fin); }
    else if ut == (H3_UNI_QENC as i64) { h3_proc_cli_qenc(qi, h, qsi, fin); }
    else if ut == (H3_UNI_QDEC as i64) { h3_proc_cli_qdec(qi, h, qsi, fin); }
}

// ---- Virtual Request Stream Creation & Teardown ----
fn h3_req_log(fci: i64, msg: const u8[:]) { hl_req_error(cq(hn_conns.items[fci]), 7, -1, msg); }

fn h3_create_stream(qi: i64, h: i64, qsi: i64, sid: u64) -> i64 {
    var qc .= q_conns.items[qi];
    qc.requests++;
    if (sid as! i64) > h3_conns.items[h].last_bidi_id { h3_conns.items[h].last_bidi_id = sid as! i64; }

    let fci = hn_conn_alloc();
    var fc .= hn_conns.items[fci];
    let gen = pf_next_gen(fci);
    fc.gen = gen;
    fc.fd = -1;
    fc.st = CS_H3HDR;
    fc.peer = qc.peer; fc.peer_port = qc.peer_port; fc.pfam = qc.pfam; fc.peer6 = qc.peer6;
    fc.lfam = qc.lfam; fc.laddr = qc.laddr; fc.lport = qc.lport; fc.has_local = true;
    fc.sock = qc.sock; fc.addr = qc.addr; fc.number = qc.number;
    fc.start_ms = qc.start_ms; fc.requests = qc.requests;
    fc.ssl = qc.ssl; fc.tls_on = qc.ssl != 0; fc.ssl_t0 = qc.ssl_t0; fc.ssl_tc = qc.ssl_tc; fc.ssl_srv = qc.ssl_srv; fc.ssl_re = qc.ssl_re;

    var hs: i64 = 0;
    if h3_streams.free_slots.len != 0 { hs = h3_streams.free_slots.pop(); h3_streams.items[hs] = pf_h3s0; }
    else { hs = h3_streams.items.len; h3_streams.items.push(pf_h3s0); }
    var st .= h3_streams.items[hs];
    st.gen = pf_slot_gen(h3_sgen, hs);
    st.live = true;
    st.h3 = h;
    st.qc = qi;
    st.qsi = qsi;
    st.sid = sid;
    st.fc = fci;
    st.fcgen = gen;
    st.next = h3_conns.items[h].st_head;
    h3_conns.items[h].st_head = hs;
    q_streams.items[qsi].h3s = hs;
    fc.h3s = hs;
    fc.has_req = true;
    st_add(16, 1);
    st_class(fc, 1);

    let def = h3_conns.items[h].srv;
    hn_req_alloc(fc);
    var r .= cq(fc);
    r.conn = fci;
    r.srv = def;
    r.loc = hc_srvs[def].loc;
    r.http_version = 3000;
    r.http_major = 3;
    r.start_sec_ms = ht_ms;
    r.start_mono = ht_mono;
    r.action = ACT_HEADERS;
    r.valid_location = true;
    r.expect_tested = true;
    r.connection_type = 1;
    r.uri = rq_add(r, "");
    hn_grow(fc.ib_off, fc.ib_cap, hc_srvs[def].chb_size);
    hn_mem.items[fc.ib_off] = 13;
    hn_mem.items[fc.ib_off + 1] = 10;
    fc.ib_len = 2;
    r.request_start = 0;
    r.headers_start = 2;
    r.pos = 2;

    h3_conns.items[h].processing++;
    qc.active_reqs++;
    // Check server-level keepalive limits on stream creation so concurrent streams beyond the limit get rejected
    let L0 .= hc_locs[hc_srvs[def].loc];
    if !h3_conns.items[h].goaway_sent
        && (L0.ka_timeout == 0 || qc.requests >= L0.ka_requests || (L0.ka_time > 0 && ht_mono - qc.start_ms >= L0.ka_time)) {
        h3_send_goaway(h);
    }
    return hs;
}

fn h3_free_stream_slot(hs: i64) {
    if hs < 0 || !h3_streams.items[hs].live { return; }
    var st .= h3_streams.items[hs];
    let h = st.h3;
    if h >= 0 && h3_conns.items[h].live {
        var prev: i64 = -1;
        var cur = h3_conns.items[h].st_head;
        while cur >= 0 {
            if cur == hs {
                if prev < 0 { h3_conns.items[h].st_head = st.next; } else { h3_streams.items[prev].next = st.next; }
                break;
            }
            prev = cur;
            cur = h3_streams.items[cur].next;
        }
        if st.qpack_blocked && h3_conns.items[h].blocked_n > 0 { h3_conns.items[h].blocked_n--; }
        if h3_conns.items[h].processing > 0 { h3_conns.items[h].processing--; }
    }
    if st.qc >= 0 && q_conns.items[st.qc].live {
        if q_conns.items[st.qc].active_reqs > 0 { q_conns.items[st.qc].active_reqs--; }
    }
    hn_free_run(st.hdr_off, st.hdr_cap);
    hn_free_run(st.ck_off, st.ck_cap);
    if st.has_preread { hn_free_run(st.pr_off, st.pr_cap); st.has_preread = false; st.pr_len = 0; }
    st.live = false;
    st.gen++;
    h3_streams.free(hs);
}

// Called from hn_close when a virtual H3 stream Conn is freed.
fn h3_stream_closed(idx: i64) {
    let c .= hn_conns.items[idx];
    let hs = c.h3s;
    if hs < 0 || !h3_streams.items[hs].live { return; }
    let st = h3_streams.items[hs];
    let h = st.h3;
    let qi = st.qc;
    let qsi = st.qsi;
    if qi >= 0 && q_conns.items[qi].live {
        if !q_conns.items[qi].closing {
            if !st.in_closed && !st.cancel_sent && h >= 0 && h3_conns.items[h].live && !h3_conns.items[h].hq {
                h3_send_dec_cancel(h, st.sid);
            }
            if c.timedout {
                q_stream_reset(qi, qsi, H3_GENERAL_PROTOCOL_ERROR);
            } else if !st.fin_sent {
                q_stream_reset(qi, qsi, if st.proto_err { H3_MESSAGE_ERROR } else if c.err { H3_REQUEST_CANCELLED } else { H3_INTERNAL_ERROR });
            }
            if !st.in_closed && qsi >= 0 && q_streams.items[qsi].live && !q_streams.items[qsi].stop_sent {
                q_stream_stop(qi, qsi, if !st.fin_sent && st.proto_err { H3_MESSAGE_ERROR } else { H3_NO_ERROR });
            }
            // Check keepalive_requests / keepalive_time / keepalive_timeout -> GOAWAY (h3_keepalive.t)
            if h >= 0 && h3_conns.items[h].live && !h3_conns.items[h].goaway_sent && c.has_req {
                let L .= hc_locs[cq(c).loc];
                let qc .= q_conns.items[qi];
                if L.ka_timeout == 0 || qc.requests >= L.ka_requests || (L.ka_time > 0 && ht_mono - qc.start_ms >= L.ka_time) {
                    h3_send_goaway(h);
                }
            }
            q_stream_close(qi, qsi);
            q_post(qi);
        } else {
            q_stream_close(qi, qsi);
        }
    }
    h3_free_stream_slot(hs);
    if qi >= 0 && q_conns.items[qi].live && h >= 0 && h3_conns.items[h].live && h3_conns.items[h].processing == 0 {
        if hn_exiting {
            h3_on_shutdown(qi);
        } else if h3_conns.items[h].goaway_sent && !q_conns.items[qi].closing {
            // Shrink idle timeout after GOAWAY drain so the connection closes cleanly once response+GOAWAY flush
            if q_conns.items[qi].idle_ms > 500 { q_conns.items[qi].idle_ms = 500; }
            q_update_timer(qi);
        }
    }
}

// ---- Request Header Validation & Dispatch (mirrors h2.goose) ----
fn h3_stream_fail(fci: i64, status: i64) {
    let hs = hn_conns.items[fci].h3s;
    if hs >= 0 {
        h3_streams.items[hs].headers_failed = true;
        if status == 400 { h3_streams.items[hs].proto_err = true; }
        h3_streams.items[hs].skip_data = true;
        if cq(hn_conns.items[fci]).head_len == 0 {
            cq(hn_conns.items[fci]).head_len = h3_streams.items[hs].req_len;
        }
    }
    hn_conns.items[fci].st = CS_READ;
    hn_finalize(fci, status);
    h3_kick(fci, hs);
}

fn h3_kick(fci: i64, hs: i64) {
    if hs < 0 || !h3_streams.items[hs].live || h3_streams.items[hs].fc != fci { return; }
    if hn_conns.items[fci].st == CS_UP { h3_wake(hs); }
}

fn h3_pseudo_header(hs: i64, fci: i64) -> i64 {
    var r .= cq(hn_conns.items[fci]);
    let name = h3_tn[1..];
    let value = h3_tv[..];
    if name == "path" {
        if h3_streams.items[hs].has_path { h3_req_log(fci, "client sent duplicate :path header"); return 1; }
        if value.len == 0 { h3_req_log(fci, "client sent empty :path header"); return 1; }
        h2_pbuf.clear();
        h2_pbuf.append(value);
        h2_pbuf.push(' ');
        r.uri_start = 0;
        r.uri_end = value.len;
        r.args_start = -1;
        r.uri_ext = -1;
        if !h2_parse_uri(r, h2_pbuf) { h3_req_log(fci, str("client sent invalid :path header: \"", value, "\"")); return 1; }
        var st .= h3_streams.items[hs];
        st.has_path = true;
        st.path = rq_add(r, value);
        if h2_request_uri(r, h2_pbuf) != 0 { h3_stream_fail(fci, 400); return 2; }
        return 0;
    }
    if name == "method" {
        if h3_streams.items[hs].has_method { h3_req_log(fci, "client sent duplicate :method header"); return 1; }
        if value.len == 0 { h3_req_log(fci, "client sent empty :method header"); return 1; }
        var st .= h3_streams.items[hs];
        st.has_method = true;
        st.method = rq_add(r, value);
        if value == "GET" { r.method = M_GET; return 0; }
        if value == "POST" { r.method = M_POST; return 0; }
        if value == "HEAD" { r.method = M_HEAD; return 0; }
        for m in H2_METHODS { if m == value { r.method = hp_method(value); return 0; } }
        for ch in value {
            if (ch < 'A' || ch > 'Z') && ch != '_' && ch != '-' {
                h3_req_log(fci, str("client sent invalid method: \"", value, "\""));
                return 1;
            }
        }
        return 0;
    }
    if name == "scheme" {
        if h3_streams.items[hs].has_scheme { h3_req_log(fci, "client sent duplicate :scheme header"); return 1; }
        if value.len == 0 { h3_req_log(fci, "client sent empty :scheme header"); return 1; }
        if value != "https" && value != "http" {
            for ch, i in value {
                let lc = ch | 0x20;
                if lc >= 'a' && lc <= 'z' { continue; }
                if ((ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.') && i > 0 { continue; }
                h3_req_log(fci, str("client sent invalid :scheme header: \"", value, "\""));
                return 1;
            }
        }
        var st .= h3_streams.items[hs];
        st.has_scheme = true;
        st.scheme = rq_add(r, value);
        return 0;
    }
    if name == "authority" {
        if h3_streams.items[hs].has_auth { h3_req_log(fci, "client sent duplicate \":authority\" header"); return 1; }
        if value.len == 0 { h3_req_log(fci, "client sent empty \":authority\" header"); return 1; }
        var st .= h3_streams.items[hs];
        st.has_auth = true;
        st.auth = rq_add(r, value);
        var hl: i64 = 0;
        var port: i64 = 0;
        if !hp_validate_host(value, hl, port) { h3_req_log(fci, "client sent invalid \":authority\" header"); return 1; }
        pf_caps_set = false;
        let vs = hx_set_host(r, value[..hl], port);
        if vs != 0 { h3_stream_fail(fci, vs); return 2; }
        return 0;
    }
    h3_req_log(fci, str("client sent unknown pseudo-header \":", name, "\""));
    return 1;
}

fn h3_stream_header(hs: i64, name0: const u8[:], val0: const u8[:]) -> i64 {
    let fci = h3_streams.items[hs].fc;
    var fc .= hn_conns.items[fci];
    var r .= cq(fc);
    let S .= hc_srvs[r.srv];
    // Total decompressed header list size check (large_client_header_buffers N * SIZE, h3_headers.t)
    h3_streams.items[hs].hdr_bytes += name0.len + val0.len;
    if h3_streams.items[hs].hdr_bytes > S.large_n * S.large_size {
        h3_req_log(fci, "client sent too large header");
        h3_stream_fail(fci, 400);
        return 1;
    }
    h3_tn.clear(); h3_tn.append(name0);
    h3_tv.clear(); h3_tv.append(val0);
    if h3_tn.len == 0 { h3_stream_fail(fci, 400); return 1; }
    r.invalid_header = false;
    let pseudo = h3_tn[0] == ':';
    for ch, i in h3_tn {
        if i == 0 && pseudo { continue; }
        if (ch >= 'a' && ch <= 'z') || ch == '-' || (ch >= '0' && ch <= '9') || (ch == '_' && S.underscores) { continue; }
        if ch <= 0x20 || ch == 0x7f || ch == ':' || (ch >= 'A' && ch <= 'Z') {
            h3_req_log(fci, str("client sent invalid header name: \"", h3_tn, "\""));
            h3_stream_fail(fci, 400);
            return 1;
        }
        r.invalid_header = true;
    }
    for ch in h3_tv {
        if ch == 0 || ch == 10 || ch == 13 {
            h3_req_log(fci, str("client sent header \"", h3_tn, "\" with invalid value: \"", h3_tv, "\""));
            h3_stream_fail(fci, 400);
            return 1;
        }
    }
    if pseudo {
        if h3_streams.items[hs].seen_regular {
            h3_req_log(fci, "client sent pseudo-header after regular header");
            h3_stream_fail(fci, 400);
            return 1;
        }
        let rc = h3_pseudo_header(hs, fci);
        if rc == 0 { return 0; }
        if rc == 1 { h3_stream_fail(fci, 400); }
        return 1;
    }
    h3_streams.items[hs].seen_regular = true;
    // RFC 9114 §4.2: reject connection-specific / hop-by-hop headers (and TE != "trailers")
    if h3_tn[..] == "connection" || h3_tn[..] == "keep-alive" || h3_tn[..] == "proxy-connection"
        || h3_tn[..] == "transfer-encoding" || h3_tn[..] == "upgrade"
        || (h3_tn[..] == "te" && h3_tv[..] != "trailers") {
        h3_req_log(fci, str("client sent invalid header: \"", h3_tn, "\""));
        h3_stream_fail(fci, 400);
        return 1;
    }
    if r.invalid_header && S.ignore_invalid_headers {
        h3_req_log(fci, str("client sent invalid header: \"", h3_tn, "\""));
        return 0;
    }
    if h3_tn[..] == "cookie" {
        var st .= h3_streams.items[hs];
        let add = h3_tv.len + (if st.ck_n > 0 { 2 } else { 0 });
        hn_grow(st.ck_off, st.ck_cap, st.ck_len + add);
        if st.ck_n > 0 { hn_mem.items[st.ck_off + st.ck_len] = ';'; hn_mem.items[st.ck_off + st.ck_len + 1] = ' '; st.ck_len += 2; }
        hn_mem.items[st.ck_off + st.ck_len..st.ck_off + st.ck_len + h3_tv.len].move_from(h3_tv[..]);
        st.ck_len += h3_tv.len;
        st.ck_n++;
        return 0;
    }
    let cnt = r.header_count;
    r.header_count++;
    if cnt >= S.max_headers {
        h3_req_log(fci, "client sent too many header lines");
        h3_stream_fail(fci, 494);
        return 1;
    }
    var ns: i64 = 0; var vs: i64 = 0;
    h2_head_line(fc, h3_tn, h3_tv, ns, vs);
    let rc = hx_header(r, ns, ns + h3_tn.len, vs, vs + h3_tv.len);
    if rc != 0 { h3_stream_fail(fci, rc); return 1; }
    return 0;
}

fn h3_run_request(hs: i64, has_more_body: bool) {
    let fci = h3_streams.items[hs].fc;
    var fc .= hn_conns.items[fci];
    var r .= cq(fc);
    hn_untimer(fc);
    let S .= hc_srvs[r.srv];
    let is_hq = h3_conns.items[h3_streams.items[hs].h3].hq;
    if (is_hq && !S.h3_hq) || (!is_hq && !S.h3_on) {
        h3_req_log(fci, "client attempted to request the server name for which the negotiated protocol is disabled");
        h3_stream_fail(fci, 421);
        return;
    }
    let st = h3_streams.items[hs];
    if !st.has_method || !st.has_scheme || !st.has_path {
        if !st.has_method { h3_req_log(fci, "client sent no :method header"); }
        else if !st.has_scheme { h3_req_log(fci, "client sent no :scheme header"); }
        else { h3_req_log(fci, "client sent no :path header"); }
        h3_stream_fail(fci, 400);
        return;
    }
    var ck_ns: i64 = -1; var ck_vs: i64 = 0; var ck_len: i64 = 0;
    if st.ck_n > 0 {
        h3_tv.clear();
        h3_tv.append(hn_mem.items[st.ck_off..st.ck_off + st.ck_len]);
        h2_head_line(fc, "cookie", h3_tv, ck_ns, ck_vs);
        ck_len = h3_tv.len;
    }
    var host_ns: i64 = -1; var host_vs: i64 = 0;
    if st.has_auth && r.h_host.off < 0 {
        h3_tv.clear();
        h3_tv.append(rq_s(r, st.auth));
        h2_head_line(fc, "host", h3_tv, host_ns, host_vs);
    }
    h2_head_text(fc, "\r\n");
    pf_rh_h2_done(fc, r);
    let ls = fc.ib_len;
    h3_tv.clear();
    h3_tv.append(rq_s(r, st.method));
    let ml = h3_tv.len;
    h3_tv.push(' ');
    h3_tv.append(rq_s(r, st.path));
    h3_tv.append(" HTTP/3.0");
    h2_head_text(fc, h3_tv);
    r.request_start = ls;
    r.method_end = ls + ml - 1;
    r.unparsed_start = ls + ml + 1;
    r.unparsed_len = st.path.len;
    r.proto_start = ls + ml + 1 + st.path.len + 1;
    r.request_end = r.proto_start + 8;
    r.line_end = r.proto_start + 8;
    r.has_line = true;
    h2_head_text(fc, "\r\n");
    r.pos = fc.ib_len;
    r.head_len = st.req_len;
    if ck_ns >= 0 {
        let rc = hx_header(r, ck_ns, ck_ns + 6, ck_vs, ck_vs + ck_len);
        if rc != 0 { h3_stream_fail(fci, rc); return; }
    }
    if !r.has_host {
        h3_req_log(fci, "client sent neither \":authority\" nor \"Host\" header");
        h3_stream_fail(fci, 400);
        return;
    }
    if st.has_auth {
        if host_ns >= 0 {
            r.h_host = Hv { off: host_vs, len: st.auth.len };
        } else if !(rq_hv(r, r.h_host) == rq_s(r, st.auth)) {
            h3_req_log(fci, "client sent \":authority\" and \"Host\" headers with different values");
            h3_stream_fail(fci, 400);
            return;
        }
    }
    if r.h_clen.off >= 0 {
        r.content_length_n = hx_atoof(rq_hv(r, r.h_clen));
        if r.content_length_n == -1 {
            h3_req_log(fci, "client sent invalid \"Content-Length\" header");
            h3_stream_fail(fci, 400);
            return;
        }
        if r.content_length_n > 0 && !has_more_body {
            h3_req_log(fci, "client prematurely closed stream");
            h3_streams.items[hs].skip_data = true;
            h3_stream_fail(fci, 400);
            return;
        }
    } else if has_more_body {
        r.chunked = true;
    }
    if r.method == M_CONNECT { h3_req_log(fci, "client sent CONNECT method"); h3_stream_fail(fci, 405); return; }
    if r.method == M_TRACE { h3_req_log(fci, "client sent TRACE method"); h3_stream_fail(fci, 405); return; }
    fc.st = CS_READ;
    hn_process(fci);
    h3_kick(fci, hs);
}

// Decodes a complete buffered HEADERS payload in st.hdr_off..hdr_have; handles QPACK blocking.
fn h3_decode_headers(hs: i64) {
    if hs < 0 || !h3_streams.items[hs].live { return; }
    let h = h3_streams.items[hs].h3;
    let qi = h3_streams.items[hs].qc;
    let qsi = h3_streams.items[hs].qsi;
    let fci = h3_streams.items[hs].fc;
    let hlen = h3_streams.items[hs].hdr_have;
    let hoff = h3_streams.items[hs].hdr_off;
    var pos: i64 = 0;
    var ric: i64 = 0;
    var base: i64 = 0;
    if h3_streams.items[hs].qpack_prefixed {
        pos = h3_streams.items[hs].qpack_pos;
        ric = h3_streams.items[hs].ric;
        base = h3_streams.items[hs].qpack_base;
        if ric > h3_conns.items[h].qpack.insert_count { return; }
    } else {
        let prc = qp_dec_prefix(h3_conns.items[h].qpack, hn_mem.items[hoff..hoff + hlen], pos, ric, base);
        if prc < 0 {
            h3_send_dec_cancel(h, h3_streams.items[hs].sid);
            h3_streams.items[hs].cancel_sent = true;
            q_close_conn(qi, true, H3_QPACK_DECOMP_FAILED);
            return;
        }
        h3_streams.items[hs].qpack_prefixed = true;
        h3_streams.items[hs].ric = ric;
        h3_streams.items[hs].qpack_base = base;
        h3_streams.items[hs].qpack_pos = pos;
        if prc == 0 {
            // Blocked waiting for QPACK encoder stream to reach `ric`
            if !h3_streams.items[hs].qpack_blocked {
                if h3_conns.items[h].blocked_n >= H3_MAX_BLOCKED {
                    q_close_conn(qi, true, H3_QPACK_DECOMP_FAILED);
                    return;
                }
                h3_streams.items[hs].qpack_blocked = true;
                h3_conns.items[h].blocked_n++;
                var fc .= hn_conns.items[fci];
                if fc.deadline == 0 { hn_timer(fc, fci, hc_srvs[cq(fc).srv].client_header_timeout); }
            }
            return;
        }
    }
    if h3_streams.items[hs].qpack_blocked {
        h3_streams.items[hs].qpack_blocked = false;
        if h3_conns.items[h].blocked_n > 0 { h3_conns.items[h].blocked_n--; }
    }
    // Copy header payload locally so hn_mem growth inside h3_stream_header cannot invalidate slice
    var hb: u8[>..<] = [];
    hb.append(hn_mem.items[hoff..hoff + hlen]);
    hn_free_run(h3_streams.items[hs].hdr_off, h3_streams.items[hs].hdr_cap);
    h3_streams.items[hs].hdr_have = 0;

    let S .= hc_srvs[h3_conns.items[h].srv];
    let max_field = S.large_n * S.large_size;
    var nm: u8[>..<] = [];
    var vl: u8[>..<] = [];
    var failed = false;
    while pos < hb.len {
        let rc = qp_dec_field(h3_conns.items[h].qpack, ric, base, hb[..], pos, nm, vl, max_field);
        if rc < 0 {
            if rc == -2 {
                // Evicted dynamic table entry (h3_headers.t line 444 -> DECODER_C)
                h3_send_dec_cancel(h, h3_streams.items[hs].sid);
                h3_streams.items[hs].cancel_sent = true;
                q_stream_reset(qi, qsi, H3_QPACK_DECOMP_FAILED);
                hn_conns.items[fci].err = true;
                hn_close_request(fci, 0);
                return;
            }
            // RFC 9204 §2.2.3 / §3.1 / §4.1.2: decompression failure is a connection error
            if ric > 0 {
                h3_send_dec_cancel(h, h3_streams.items[hs].sid);
                h3_streams.items[hs].cancel_sent = true;
            }
            q_close_conn(qi, true, H3_QPACK_DECOMP_FAILED);
            return;
        }
        if h3_stream_header(hs, nm[..], vl[..]) != 0 {
            failed = true;
            break;
        }
        if !h3_streams.items[hs].live { return; }
    }
    if !failed && ric > 0 && h3_conns.items[h].live {
        h3_send_dec_sa(h, h3_streams.items[hs].sid);
    } else if failed && ric > 0 && h3_conns.items[h].live && !h3_streams.items[hs].cancel_sent {
        h3_send_dec_cancel(h, h3_streams.items[hs].sid);
        h3_streams.items[hs].cancel_sent = true;
    }
    if !h3_streams.items[hs].live { return; }
    h3_streams.items[hs].headers_done = true;
    h3_streams.items[hs].pst = H3P_BODY;
    if failed { return; }

    let qst .= q_streams.items[qsi];
    let has_more = !qst.rx_fin || qst.rb_len > qst.rb_pos;
    if !has_more { h3_streams.items[hs].in_closed = true; }
    h3_run_request(hs, has_more);
    // Process any DATA bytes already buffered after HEADERS in the same QUIC packet
    if h3_streams.items[hs].live && q_conns.items[qi].live {
        h3_proc_bidi_body(qi, h, qsi, hs, q_streams.items[qsi].rx_fin);
    }
}

fn h3_unblock_streams(h: i64) {
    if h < 0 || !h3_conns.items[h].live || h3_conns.items[h].blocked_n == 0 { return; }
    let ic = h3_conns.items[h].qpack.insert_count;
    var ready: i64[>..<] = [];
    var cur = h3_conns.items[h].st_head;
    while cur >= 0 {
        let st .= h3_streams.items[cur];
        if st.qpack_blocked && st.ric <= ic { ready.push(cur); }
        cur = st.next;
    }
    for hs in ready {
        if !h3_conns.items[h].live || q_conns.items[h3_conns.items[h].qc].closing { break; }
        if h3_streams.items[hs].live && h3_streams.items[hs].qpack_blocked {
            h3_decode_headers(hs);
        }
    }
}

// ---- Request Body Framing & Delivery ----
fn h3_body_feed(hs: i64, data: const u8[:], last: bool) -> i64 {
    let fci = h3_streams.items[hs].fc;
    var c .= hn_conns.items[fci];
    var r .= cq(c);
    if c.up < 0 { return 0; }
    let ui = c.up;
    var u .= up_pool.items[ui];
    var st .= h3_streams.items[hs];
    if data.len > 0 {
        st.rb_received += data.len;
        r.head_len += data.len;
        if r.content_length_n != -1 {
            if st.rb_received > r.content_length_n {
                st.proto_err = true;
                h3_req_log(fci, "client intended to send body data larger than declared");
                return 400;
            }
        } else {
            let L .= hc_locs[u.loc];
            if L.client_max_body_size > 0 && st.rb_received > L.client_max_body_size {
                hl_req_error(r, 4, -1, str("client intended to send too large chunked body: ", st.rb_received, " bytes"));
                return 413;
            }
        }
        let rc = h2_body_store(r, u, data);
        if rc != 0 { return rc; }
    }
    if last {
        var st2 .= h3_streams.items[hs];
        st2.rb_rest = false;
        if r.content_length_n != -1 && r.content_length_n != st2.rb_received {
            st2.proto_err = true;
            h3_req_log(fci, str("client prematurely closed stream: only ", st2.rb_received, " out of ", r.content_length_n,
                                " bytes of request body received"));
            return 400;
        }
        u.cb_left = 0;
        let rc = up_body_complete(fci, ui);
        if rc != 0 { return rc; }
        hn_untimer(hn_conns.items[fci]);
    }
    return 0;
}

fn h3_push_body_bytes(hs: i64, data: const u8[:], last: bool) {
    var st .= h3_streams.items[hs];
    if st.skip_data || st.rb_err != 0 { return; }
    if !st.rb_on {
        // Preread buffer (body arrived before up_body_start, e.g. with headers or during limit_req delay)
        if data.len > 0 {
            hn_grow(st.pr_off, st.pr_cap, st.pr_len + data.len);
            hn_mem.items[st.pr_off + st.pr_len..st.pr_off + st.pr_len + data.len].move_from(data);
            st.pr_len += data.len;
            st.has_preread = true;
        }
        if last { st.in_closed = true; }
        return;
    }
    let rc = h3_body_feed(hs, data, last);
    let fci = h3_streams.items[hs].fc;
    if rc != 0 {
        h3_streams.items[hs].rb_err = rc;
        h3_streams.items[hs].skip_data = true;
        h3_wake(hs);
        return;
    }
    let c .= hn_conns.items[fci];
    if c.up < 0 { return; }
    let u .= up_pool.items[c.up];
    if u.cb_done || u.nobuf { h3_wake(hs); return; }
    hn_timer(hn_conns.items[fci], fci, hc_locs[u.loc].client_body_timeout);
}

fn h3_proc_bidi_body(qi: i64, h: i64, qsi: i64, hs: i64, fin: bool) {
    h3_streams.items[hs].body_paused = false;
    var paused = false;
    loop {
        if !h3_streams.items[hs].live || !q_conns.items[qi].live { return; }
        let buf = q_stream_peek(qsi);
        let pst = h3_streams.items[hs].pst;
        if pst == H3P_DATA {
            let rem = h3_streams.items[hs].data_rem;
            if rem == 0 {
                h3_streams.items[hs].pst = H3P_BODY;
                continue;
            }
            if buf.len == 0 { break; }
            var take = buf.len;
            if take > rem { take = rem; }
            // Apply QUIC flow-control backpressure when preread buffer or unbuffered upstream buffer is full
            if !h3_streams.items[hs].skip_data && h3_streams.items[hs].rb_err == 0 {
                if !h3_streams.items[hs].rb_on {
                    let pr_lim0 = hc_srvs[h3_conns.items[h].srv].h3_buf;
                    let pr_lim = if pr_lim0 > 0 { pr_lim0 } else { 65536 };
                    let pr_rem = pr_lim - h3_streams.items[hs].pr_len;
                    if pr_rem <= 0 { paused = true; h3_streams.items[hs].body_paused = true; break; }
                    if take > pr_rem { take = pr_rem; }
                } else {
                    let fci = h3_streams.items[hs].fc;
                    let ui = hn_conns.items[fci].up;
                    if ui >= 0 && up_pool.items[ui].nobuf {
                        let bsz = up_body_bufsize(up_pool.items[ui]);
                        let room = bsz - up_pool.items[ui].cb_len;
                        if room <= 0 { paused = true; h3_streams.items[hs].body_paused = true; break; }
                        if take > room { take = room; }
                    }
                }
            }
            var tmp: u8[>..<] = [];
            tmp.append(buf[..take]);
            q_stream_consume(qi, qsi, take);
            h3_streams.items[hs].data_rem -= take;
            h3_streams.items[hs].req_len += take;
            let is_end = h3_streams.items[hs].data_rem == 0 && fin && q_streams.items[qsi].rb_len == q_streams.items[qsi].rb_pos;
            if h3_streams.items[hs].data_rem == 0 { h3_streams.items[hs].pst = H3P_BODY; }
            if is_end { h3_streams.items[hs].in_closed = true; }
            h3_push_body_bytes(hs, tmp[..], is_end);
            continue;
        }
        if pst == H3P_SKIP {
            let rem = h3_streams.items[hs].skip_rem;
            if rem == 0 { h3_streams.items[hs].pst = h3_streams.items[hs].pst_after_skip; continue; }
            if buf.len == 0 { break; }
            var take = buf.len;
            if take > rem { take = rem; }
            q_stream_consume(qi, qsi, take);
            h3_streams.items[hs].skip_rem -= take;
            if h3_streams.items[hs].skip_rem == 0 { h3_streams.items[hs].pst = h3_streams.items[hs].pst_after_skip; }
            continue;
        }
        if pst == H3P_BODY || pst == H3P_TRAILER_DONE {
            if buf.len == 0 { break; }
            var pos: i64 = 0;
            var ftype: u64 = 0; var flen: u64 = 0;
            if !q_vi_dec(buf, pos, ftype) || !q_vi_dec(buf, pos, flen) { break; }
            q_stream_consume(qi, qsi, pos);
            if ftype == H3_F_DATA {
                if pst == H3P_TRAILER_DONE {
                    q_close_conn(qi, true, H3_FRAME_UNEXPECTED);
                    return;
                }
                h3_streams.items[hs].data_rem = flen as i64;
                h3_streams.items[hs].pst = H3P_DATA;
                if flen == 0 {
                    h3_streams.items[hs].pst = H3P_BODY;
                    let is_end = fin && q_streams.items[qsi].rb_len == q_streams.items[qsi].rb_pos;
                    if is_end { h3_streams.items[hs].in_closed = true; }
                    h3_push_body_bytes(hs, h3_tv[0..0], is_end);
                }
                continue;
            }
            if ftype == H3_F_HEADERS {
                if pst == H3P_TRAILER_DONE {
                    q_close_conn(qi, true, H3_FRAME_UNEXPECTED);
                    return;
                }
                h3_streams.items[hs].skip_rem = flen as i64;
                h3_streams.items[hs].pst_after_skip = H3P_TRAILER_DONE;
                h3_streams.items[hs].pst = H3P_SKIP;
                continue;
            }
            if ftype == H3_F_SETTINGS || ftype == H3_F_GOAWAY || ftype == H3_F_PUSH_PROMISE
                || ftype == H3_F_MAX_PUSH_ID || ftype == H3_F_CANCEL_PUSH || h3_is_h2_reserved(ftype) {
                q_close_conn(qi, true, H3_FRAME_UNEXPECTED);
                return;
            }
            // Unknown / GREASE frame: skip payload
            h3_streams.items[hs].skip_rem = flen as i64;
            h3_streams.items[hs].pst_after_skip = pst;
            h3_streams.items[hs].pst = H3P_SKIP;
            continue;
        }
        break;
    }
    if !paused && fin && h3_streams.items[hs].live && !h3_streams.items[hs].in_closed {
        let pst = h3_streams.items[hs].pst;
        if q_streams.items[qsi].rb_len == q_streams.items[qsi].rb_pos && (pst == H3P_BODY || pst == H3P_TRAILER_DONE) {
            h3_streams.items[hs].in_closed = true;
            h3_push_body_bytes(hs, h3_tv[0..0], true);
        } else {
            // Truncated frame header, truncated DATA frame, or truncated skipped frame at FIN
            h3_streams.items[hs].in_closed = true;
            h3_streams.items[hs].rb_err = 400;
            h3_streams.items[hs].skip_data = true;
            h3_wake(hs);
        }
    }
}

// Encodes cached pf_fr_h2[slot] response headers into QPACK field section `out` using per-connection zero-blocking QpEnc.
fn h3_qenc_emit_fr(h: i64, slot: i64, sid: u64, out: u8[>..<]&) {
    let s = slot & 255;
    let m .= pf_fr_meta[s];
    let h2e .= pf_fr_h2[s];
    var hc .= h3_conns.items[h];
    let allow_ins = hc.qenc.cap > 0 && hc.srv_qenc >= 0 && q_streams.items[hc.srv_qenc].live
        && !q_streams.items[hc.srv_qenc].tx_reset && !q_conns.items[hc.qc].closing
        && q_stream_room(hc.qc, hc.srv_qenc) >= 512;
    h3_qenc_tmp.clear();
    let st_k: u64 = if h2e.srv_tok == 0 { 0 } else { 1 };
    let st_s = if h2e.srv_tok == 0 { "nginx" } else { "nginx/1.30.8" };
    var idx_srv = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_SRV, st_k, 92, 6, st_s);
    var idx_date = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_DATE, ht_sec as! u64, 6, 4, ht_http);
    let ct_sidx = if h2e.ct.len > 0 { qp_static_ct_idx(h2e.ct[..]) } else { -1 };
    var idx_ct: i64 = -1;
    if ct_sidx < 0 && h2e.ct.len > 0 {
        idx_ct = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_CT, h2e.ct_h, 44, 12, h2e.ct[..]);
    }
    var idx_cl: i64 = -1;
    if m.body_len > 0 {
        idx_cl = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_CL, m.body_len as! u64, 4, 14, h2e.cl[..]);
    }
    var idx_lm: i64 = -1;
    if h2e.lm.len > 0 {
        idx_lm = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_LM, h2e.lm_sec as! u64, 10, 13, h2e.lm[..]);
    }
    var idx_et: i64 = -1;
    if h2e.has_etag && h2e.et.len > 0 {
        idx_et = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_ET, hash_fast(h2e.et[..]), 7, 4, h2e.et[..]);
    }
    if h3_qenc_tmp.len > 0 {
        let _ = q_stream_write(hc.qc, hc.srv_qenc, h3_qenc_tmp[..], false);
    }
    let del = hc.qenc.deleted;
    if idx_srv >= 0 && idx_srv < del { idx_srv = -1; }
    if idx_date >= 0 && idx_date < del { idx_date = -1; }
    if idx_ct >= 0 && idx_ct < del { idx_ct = -1; }
    if idx_cl >= 0 && idx_cl < del { idx_cl = -1; }
    if idx_lm >= 0 && idx_lm < del { idx_lm = -1; }
    if idx_et >= 0 && idx_et < del { idx_et = -1; }
    var max_idx: i64 = -1;
    if idx_srv > max_idx { max_idx = idx_srv; }
    if idx_date > max_idx { max_idx = idx_date; }
    if idx_ct > max_idx { max_idx = idx_ct; }
    if idx_cl > max_idx { max_idx = idx_cl; }
    if idx_lm > max_idx { max_idx = idx_lm; }
    if idx_et > max_idx { max_idx = idx_et; }
    let ric = if max_idx >= 0 { max_idx + 1 } else { 0 };
    out.clear();
    qp_enc_prefix_ric(out, hc.qenc.peer_cap, ric);
    if ric > 0 { qp_enc_track_ref(hc.qenc, sid); }
    qp_enc_indexed(out, 25);   // :status 200
    if idx_srv >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_srv); } else { qp_enc_name_ref(out, 92, st_s); }
    if idx_date >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_date); } else { qp_enc_name_ref(out, 6, ht_http); }
    if ct_sidx >= 0 { qp_enc_indexed(out, ct_sidx); }
    else if idx_ct >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_ct); }
    else if h2e.ct.len > 0 { qp_enc_name_ref(out, 44, h2e.ct[..]); }
    if m.body_len == 0 { qp_enc_indexed(out, 4); }
    else if idx_cl >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_cl); }
    else { qp_enc_name_ref(out, 4, h2e.cl[..]); }
    if h2e.lm.len > 0 {
        if idx_lm >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_lm); } else { qp_enc_name_ref(out, 10, h2e.lm[..]); }
    }
    if h2e.has_etag && h2e.et.len > 0 {
        if idx_et >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_et); } else { qp_enc_name_ref(out, 7, h2e.et[..]); }
    }
    if h2e.ce_enc == 1 { qp_enc_indexed(out, 42); }
    else if h2e.ce_enc == 2 { qp_enc_indexed(out, 43); }
    if h2e.emit_vary { qp_enc_indexed(out, 59); }
    if h2e.has_ar { qp_enc_indexed(out, 32); }
}

// Encodes fast_dyn 200 response headers into QPACK field section `out` using per-connection zero-blocking QpEnc.
// Uses a 1-slot per-connection encoded cache when QpEnc dynamic table state, ht_sec, ct, and blen are unchanged.
fn h3_qenc_emit_dyn(h: i64, srv_tok: i64, ct: const u8[:], blen: i64, sid: u64, out: u8[>..<]&) {
    var hc .= h3_conns.items[h];
    let st_b: u8 = if srv_tok == 0 { 0 } else { 1 };
    var cth: u64 = 0;
    if ct.len > 0 && ct.len <= 64 && pf_eq(ct, h3e_ct_last[..]) {
        cth = h3e_ct_last_h;
    } else if ct.len > 0 {
        cth = hash_fast(ct);
        if ct.len <= 64 {
            h3e_ct_last.clear();
            h3e_ct_last.append(ct);
            h3e_ct_last_h = cth;
        }
    }
    if !hc.qenc.draining && hc.dc_len > 0 && hc.dc_ins == hc.qenc.insert_count && hc.dc_del == hc.qenc.deleted
        && hc.dc_pcap == hc.qenc.peer_cap && hc.dc_sec == ht_sec && hc.dc_blen == blen
        && hc.dc_st == st_b && hc.dc_cth == cth
        && (hc.dc_ct_len as i64) == ct.len && (ct.len == 0 || pf_eq(ct, hc.dc_ct[..hc.dc_ct_len]))
        && (hc.dc_ric == 0 || hc.qenc.in_flight_refs < QPE_MAX_INFLIGHT) {
        if hc.dc_ric > 0 { qp_enc_track_ref(hc.qenc, sid); }
        out.clear();
        out.append(hc.dc_buf[..hc.dc_len]);
        return;
    }
    let allow_ins = hc.qenc.cap > 0 && hc.srv_qenc >= 0 && q_streams.items[hc.srv_qenc].live
        && !q_streams.items[hc.srv_qenc].tx_reset && !q_conns.items[hc.qc].closing
        && q_stream_room(hc.qc, hc.srv_qenc) >= 512;
    h3_qenc_tmp.clear();
    let st_k: u64 = st_b;
    let st_s = if srv_tok == 0 { "nginx" } else { "nginx/1.30.8" };
    var idx_srv = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_SRV, st_k, 92, 6, st_s);
    var idx_date = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_DATE, ht_sec as! u64, 6, 4, ht_http);
    let ct_sidx = if ct.len > 0 { qp_static_ct_idx(ct) } else { -1 };
    var idx_ct: i64 = -1;
    if ct_sidx < 0 && ct.len > 0 && ct.len <= 64 {
        idx_ct = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_CT, cth, 44, 12, ct);
    }
    var cl_buf: u8[..24] = [];
    var idx_cl: i64 = -1;
    if blen > 0 {
        format(cl_buf, blen);
        idx_cl = qp_enc_lookup_or_insert(hc.qenc, h3_qenc_tmp, allow_ins, QPE_CL, blen as! u64, 4, 14, cl_buf[..]);
    }
    if h3_qenc_tmp.len > 0 {
        let _ = q_stream_write(hc.qc, hc.srv_qenc, h3_qenc_tmp[..], false);
    }
    let del = hc.qenc.deleted;
    if idx_srv >= 0 && idx_srv < del { idx_srv = -1; }
    if idx_date >= 0 && idx_date < del { idx_date = -1; }
    if idx_ct >= 0 && idx_ct < del { idx_ct = -1; }
    if idx_cl >= 0 && idx_cl < del { idx_cl = -1; }
    var max_idx: i64 = -1;
    if idx_srv > max_idx { max_idx = idx_srv; }
    if idx_date > max_idx { max_idx = idx_date; }
    if idx_ct > max_idx { max_idx = idx_ct; }
    if idx_cl > max_idx { max_idx = idx_cl; }
    let ric = if max_idx >= 0 { max_idx + 1 } else { 0 };
    out.clear();
    qp_enc_prefix_ric(out, hc.qenc.peer_cap, ric);
    if ric > 0 { qp_enc_track_ref(hc.qenc, sid); }
    qp_enc_indexed(out, 25);   // :status 200
    if idx_srv >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_srv); } else { qp_enc_name_ref(out, 92, st_s); }
    if idx_date >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_date); } else { qp_enc_name_ref(out, 6, ht_http); }
    if ct_sidx >= 0 { qp_enc_indexed(out, ct_sidx); }
    else if idx_ct >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_ct); }
    else if ct.len > 0 { qp_enc_name_ref(out, 44, ct); }
    if blen == 0 { qp_enc_indexed(out, 4); }
    else if idx_cl >= 0 { qp_enc_dyn_ref(out, ric - 1 - idx_cl); }
    else { qp_enc_name_ref(out, 4, cl_buf[..]); }
    // Only cache once QPACK encoder table has stabilized (no new encoder instructions and dynamic/static refs active when cap > 0).
    if !hc.qenc.draining && h3_qenc_tmp.len == 0 && out.len > 0 && out.len <= 64 && ct.len <= 32
        && (hc.qenc.cap == 0 || (idx_srv >= 0 && idx_date >= 0 && (blen == 0 || idx_cl >= 0) && (ct.len == 0 || ct_sidx >= 0 || idx_ct >= 0))) {
        hc.dc_ins = hc.qenc.insert_count;
        hc.dc_del = hc.qenc.deleted;
        hc.dc_pcap = hc.qenc.peer_cap;
        hc.dc_sec = ht_sec;
        hc.dc_blen = blen;
        hc.dc_cth = cth;
        hc.dc_ric = ric;
        hc.dc_st = st_b;
        hc.dc_len = out.len as! u8;
        pf_copy(hc.dc_buf[..out.len], out[..]);
        hc.dc_ct_len = ct.len as! u8;
        if ct.len > 0 { pf_copy(hc.dc_ct[..ct.len], ct); }
    }
}

// Helper for zero-alloc QPACK string decoding into fixed scratch dst (no u8[>..<] allocation).
fn h3f_dec_str(b: const u8[:], pos: i64&, h_mask: u8, prefix_bits: i64, dst: u8[:], out_len: i64&, max_len: i64) -> bool {
    if pos >= b.len { return false; }
    let huff = (b[pos] & h_mask) != 0;
    var slen: i64 = 0;
    if qp_dec_int(b, pos, prefix_bits, slen) != 1 { return false; }
    if slen < 0 || slen > dst.len || pos + slen > b.len { return false; }
    let raw = b[pos..pos + slen];
    pos += slen;
    if !huff {
        if slen > max_len { return false; }
        pf_copy(dst[..slen], raw);
        out_len = slen;
        return true;
    }
    if slen == 0 { out_len = 0; return true; }
    var hst: u8 = 0;
    var dp: i64 = 0;
    if !h2_huff_decode(hst, raw, dst, dp, true) { return false; }
    if dp > max_len { return false; }
    out_len = dp;
    return true;
}

// Applies a decoded (name, val) pair from QPACK dynamic or literal field lines against the strict fast-path whitelist.
fn h3f_apply_hdr(nm: const u8[:], vl: const u8[:], allow_pseudo: bool, lsize: i64,
                 hsum: i64&, reg_hdrs: i64&, got_method: bool&, got_scheme: bool&, got_path: bool&,
                 got_host: bool&, got_ua: bool&, got_ref: bool&, seen_reg: bool&,
                 got_ae: bool&, ae_br: bool&, ae_gz: bool&) -> bool {
    if nm.len == 0 || nm.len > lsize || vl.len > lsize || !h2f_clean_val(vl) { return false; }
    if nm[0] == ':' {
        if !allow_pseudo || seen_reg { return false; }
        hsum += nm.len + vl.len;
        if nm == ":method" {
            if got_method || vl != "GET" { return false; }
            got_method = true; return true;
        }
        if nm == ":scheme" {
            if got_scheme || vl != "https" { return false; }
            got_scheme = true; return true;
        }
        if nm == ":path" {
            if got_path || vl.len == 0 || vl.len > 256 { return false; }
            got_path = true; h3f_uri.append(vl); return true;
        }
        if nm == ":authority" {
            if got_host || vl.len == 0 || vl.len > 128 { return false; }
            got_host = true; h3f_host.append(vl); return true;
        }
        return false;
    }
    seen_reg = true;
    reg_hdrs++;
    hsum += nm.len + vl.len;
    if nm == "host" {
        if got_host || vl.len == 0 || vl.len > 128 { return false; }
        got_host = true; h3f_host.append(vl); return true;
    }
    if nm == "user-agent" {
        if got_ua || vl.len == 0 || vl.len > 256 { return false; }
        got_ua = true; h3f_ua.append(vl); return true;
    }
    if nm == "referer" {
        if got_ref || vl.len == 0 || vl.len > 256 { return false; }
        got_ref = true; h3f_ref.append(vl); return true;
    }
    if nm == "accept-encoding" {
        if got_ae { return false; }
        got_ae = true; pf_ae_scan(vl, ae_br, ae_gz); return true;
    }
    if nm == "accept" || nm == "accept-language" { return true; }
    return false;
}

// Zero-alloc HTTP/3 fast path for complete FIN-terminated GET HEADERS frames matching pf_fr or L.fast_dyn.
// Supports static + non-blocked dynamic QPACK decoding, zero-blocking QpEnc response encoding, pinned zero-copy FcEnt TX,
// and direct inline execution on 1-RTT packet payload (is_inline == true skips q_ooo_feed / hn_mem RX copy).
// Returns true if fully handled, false (zero side effects) otherwise.
fn h3_fast_bidi_buf(qi: i64, h: i64, qsi: i64, sid: u64, buf: const u8[:], is_inline: bool) -> bool {
    if (pf_fr_count == 0 && !hc_has_fast_dyn) || hn_exiting { return false; }
    let hc0 .= h3_conns.items[h];
    if hc0.goaway_sent || hc0.hq { return false; }
    let qc0 .= q_conns.items[qi];
    if qc0.ssl_re != 0 { return false; }
    let S .= hc_srvs[hc0.srv];
    let L0 .= hc_locs[S.loc];
    if L0.ka_timeout == 0 || qc0.requests + 1 >= L0.ka_requests || (L0.ka_time > 0 && ht_mono - qc0.start_ms >= L0.ka_time) {
        return false;
    }
    let consumed = buf.len;
    if consumed < 4 { return false; }
    var fpos: i64 = 0;
    var ftype: u64 = 0; var flen_u: u64 = 0;
    if !q_vi_dec(buf, fpos, ftype) || !q_vi_dec(buf, fpos, flen_u) { return false; }
    if ftype != H3_F_HEADERS || flen_u <= 2 || flen_u > 512 { return false; }
    let flen = flen_u as i64;
    if fpos + flen != buf.len { return false; }
    let hb = buf[fpos..buf.len];
    if hb.len < 2 { return false; }

    var slot: i64 = -1;
    var is_dyn = false;
    var dyn_srv: i64 = -1;
    var dyn_loc: i64 = -1;
    var ric: i64 = 0;
    var reg_hdrs: i64 = 0;
    let cur_ic = h3_conns.items[h].qpack.insert_count;
    let cur_dr = h3_conns.items[h].qpack.dropped;
    if h3f_prev_h == h && h3f_prev_qgen == qc0.gen && h3f_prev_ic == cur_ic && h3f_prev_dropped == cur_dr
        && h3f_prev_frgen == pf_fr_gen && flen <= 64
        && flen == h3f_prev_raw.len && pf_eq(hb, h3f_prev_raw[..]) {
        if !h3f_prev_dyn && h3f_prev_slot >= 0 && pf_fr_meta[h3f_prev_slot & 255].valid {
            slot = h3f_prev_slot;
            ric = h3f_prev_ric;
        } else if h3f_prev_dyn && h3f_prev_dloc >= 0 {
            dyn_srv = h3f_prev_dsrv;
            dyn_loc = h3f_prev_dloc;
            ric = h3f_prev_ric;
            let Ld .= hc_locs[dyn_loc];
            if Ld.ka_timeout == 0 || qc0.requests + 1 >= Ld.ka_requests || (Ld.ka_time > 0 && ht_mono - qc0.start_ms >= Ld.ka_time) {
                return false;
            }
            let uall = h3f_prev_uri[..];
            let qp: i64 = h3f_prev_qpos;
            let upath = if qp >= 0 { uall[..qp] } else { uall };
            let uargs = if qp >= 0 { uall[qp + 1..] } else { uall[0..0] };
            var dyn_st: i64 = 0;
            if !hm_fast_dyn(dyn_srv, dyn_loc, M_GET, upath, uargs, upath[0..0], dyn_st, hm_fd_ct, hm_fd_body)
                || dyn_st != 200 || hm_fd_ct.len == 0 {
                return false;
            }
            is_dyn = true;
        } else {
            h3f_prev_h = -1;
        }
    }
    if slot < 0 && !is_dyn {
        h3f_prev_h = -1;
        h3f_prev_dyn = false;
        var base: i64 = 0;
        var p: i64 = 2;
        if hb[0] != 0 || hb[1] != 0 {
            p = 0;
            let prc = qp_dec_prefix(h3_conns.items[h].qpack, hb, p, ric, base);
            if prc != 1 { return false; }
        }
        let hlimit = S.large_size * S.large_n;
        let lsize = S.large_size;
        let max_hdrs = S.max_headers;
        let vmax = if lsize < 256 { lsize } else { 256 };
        var hsum: i64 = 0;
        var got_method = false;
        var got_scheme = false;
        var got_path = false;
        var got_host = false;
        var got_ua = false;
        var got_ref = false;
        var seen_reg = false;
        var got_ae = false;
        var ae_br = false;
        var ae_gz = false;
        h3f_uri.clear();
        h3f_host.clear();
        h3f_ua.clear();
        h3f_ref.clear();
        while p < hb.len {
            let b0 = hb[p];
            if (b0 & 0xc0) == 0xc0 {
                // Static Indexed Field Line (11xxxxxx)
                var idx: i64 = 0;
                if qp_dec_int(hb, p, 6, idx) != 1 { return false; }
                if idx == 17 {
                    if got_method || seen_reg { return false; }
                    got_method = true; hsum += 10;
                } else if idx == 1 {
                    if got_path || seen_reg { return false; }
                    got_path = true; h3f_uri.push('/'); hsum += 6;
                } else if idx == 23 {
                    if got_scheme || seen_reg { return false; }
                    got_scheme = true; hsum += 12;
                } else if idx == 29 {
                    seen_reg = true; reg_hdrs++; hsum += 28;
                } else if idx == 31 {
                    if got_ae { return false; }
                    got_ae = true;
                    seen_reg = true; reg_hdrs++; hsum += 28; ae_br = true; ae_gz = true;
                } else {
                    return false;
                }
            } else if (b0 & 0xc0) == 0x80 {
                // Dynamic Indexed Field Line (10xxxxxx)
                var idx: i64 = 0;
                if qp_dec_int(hb, p, 6, idx) != 1 { return false; }
                let abs_idx = base - 1 - idx;
                if abs_idx < 0 || abs_idx >= ric { return false; }
                var dnlen: i64 = 0; var dvlen: i64 = 0;
                if !qp_get_dyn_fixed(h3_conns.items[h].qpack, abs_idx, h3f_dname[..], dnlen, h3f_dval[..], dvlen, true) {
                    return false;
                }
                if !h3f_apply_hdr(h3f_dname[..dnlen], h3f_dval[..dvlen], true, lsize, hsum, reg_hdrs,
                                  got_method, got_scheme, got_path, got_host, got_ua, got_ref, seen_reg, got_ae, ae_br, ae_gz) {
                    return false;
                }
            } else if (b0 & 0xd0) == 0x50 {
                // Literal Field Line With Static Name Reference (01N1xxxx)
                var nidx: i64 = 0;
                if qp_dec_int(hb, p, 4, nidx) != 1 { return false; }
                var vlen: i64 = 0;
                if !h3f_dec_str(hb, p, 0x80, 7, h3f_huff[..], vlen, vmax) { return false; }
                let vl = h3f_huff[..vlen];
                if !h2f_clean_val(vl) { return false; }
                if nidx == 0 {
                    if got_host || seen_reg || vlen == 0 || vlen > 128 { return false; }
                    got_host = true; h3f_host.append(vl); hsum += 10 + vlen;
                } else if nidx == 1 {
                    if got_path || seen_reg || vlen == 0 || vlen > 256 { return false; }
                    got_path = true; h3f_uri.append(vl); hsum += 5 + vlen;
                } else if nidx == 95 {
                    if got_ua || vlen == 0 || vlen > 256 { return false; }
                    seen_reg = true; reg_hdrs++; got_ua = true; h3f_ua.append(vl); hsum += 10 + vlen;
                } else if nidx == 13 {
                    if got_ref || vlen == 0 || vlen > 256 { return false; }
                    seen_reg = true; reg_hdrs++; got_ref = true; h3f_ref.append(vl); hsum += 7 + vlen;
                } else if nidx == 31 {
                    if got_ae { return false; }
                    got_ae = true;
                    seen_reg = true; reg_hdrs++; hsum += 15 + vlen;
                    pf_ae_scan(vl, ae_br, ae_gz);
                } else if nidx == 29 || nidx == 72 {
                    seen_reg = true; reg_hdrs++; hsum += 15 + vlen;
                } else {
                    return false;
                }
            } else if (b0 & 0xd0) == 0x40 {
                // Literal Field Line With Dynamic Name Reference (01N0xxxx)
                var idx: i64 = 0;
                if qp_dec_int(hb, p, 4, idx) != 1 { return false; }
                let abs_idx = base - 1 - idx;
                if abs_idx < 0 || abs_idx >= ric { return false; }
                var dnlen: i64 = 0; var dvlen: i64 = 0;
                if !qp_get_dyn_fixed(h3_conns.items[h].qpack, abs_idx, h3f_dname[..], dnlen, h3f_dval[..], dvlen, false) {
                    return false;
                }
                var vlen: i64 = 0;
                if !h3f_dec_str(hb, p, 0x80, 7, h3f_huff[..], vlen, vmax) { return false; }
                if !h3f_apply_hdr(h3f_dname[..dnlen], h3f_huff[..vlen], true, lsize, hsum, reg_hdrs,
                                  got_method, got_scheme, got_path, got_host, got_ua, got_ref, seen_reg, got_ae, ae_br, ae_gz) {
                    return false;
                }
            } else if (b0 & 0xe0) == 0x20 {
                // Literal Field Line With Literal Name (001NHxxx)
                var nlen: i64 = 0;
                var vlen: i64 = 0;
                if !h3f_dec_str(hb, p, 0x08, 3, h3f_name[..], nlen, 64) { return false; }
                if !h3f_dec_str(hb, p, 0x80, 7, h3f_huff[..], vlen, vmax) { return false; }
                if !h3f_apply_hdr(h3f_name[..nlen], h3f_huff[..vlen], false, lsize, hsum, reg_hdrs,
                                  got_method, got_scheme, got_path, got_host, got_ua, got_ref, seen_reg, got_ae, ae_br, ae_gz) {
                    return false;
                }
            } else if (b0 & 0xf0) == 0x10 {
                // Indexed Field Line With Post-Base Index (0001xxxx)
                var idx: i64 = 0;
                if qp_dec_int(hb, p, 4, idx) != 1 { return false; }
                let abs_idx = base + idx;
                if abs_idx < 0 || abs_idx >= ric { return false; }
                var dnlen: i64 = 0; var dvlen: i64 = 0;
                if !qp_get_dyn_fixed(h3_conns.items[h].qpack, abs_idx, h3f_dname[..], dnlen, h3f_dval[..], dvlen, true) {
                    return false;
                }
                if !h3f_apply_hdr(h3f_dname[..dnlen], h3f_dval[..dvlen], true, lsize, hsum, reg_hdrs,
                                  got_method, got_scheme, got_path, got_host, got_ua, got_ref, seen_reg, got_ae, ae_br, ae_gz) {
                    return false;
                }
            } else {
                // Literal Field Line With Post-Base Name Reference (0000Nxxx)
                var idx: i64 = 0;
                if qp_dec_int(hb, p, 3, idx) != 1 { return false; }
                let abs_idx = base + idx;
                if abs_idx < 0 || abs_idx >= ric { return false; }
                var dnlen: i64 = 0; var dvlen: i64 = 0;
                if !qp_get_dyn_fixed(h3_conns.items[h].qpack, abs_idx, h3f_dname[..], dnlen, h3f_dval[..], dvlen, false) {
                    return false;
                }
                var vlen: i64 = 0;
                if !h3f_dec_str(hb, p, 0x80, 7, h3f_huff[..], vlen, vmax) { return false; }
                if !h3f_apply_hdr(h3f_dname[..dnlen], h3f_huff[..vlen], true, lsize, hsum, reg_hdrs,
                                  got_method, got_scheme, got_path, got_host, got_ua, got_ref, seen_reg, got_ae, ae_br, ae_gz) {
                    return false;
                }
            }
            if hsum > hlimit || reg_hdrs > max_hdrs { return false; }
        }
        if !got_method || !got_scheme || !got_path || !got_host { return false; }
        if pf_fr_count > 0 {
            slot = pf_fr_lookup_enc(qc0.addr, qc0.ssl_srv, ae_br, ae_gz, h3f_host[..], h3f_uri[..]);
        }
        if slot >= 0 {
            let s0 = slot & 255;
            if reg_hdrs > pf_fr_meta[s0].max_headers { return false; }
            if flen <= 64 {
                h3f_prev_h = h;
                h3f_prev_dyn = false;
                h3f_prev_qgen = qc0.gen;
                h3f_prev_ic = cur_ic;
                h3f_prev_dropped = cur_dr;
                h3f_prev_ric = ric;
                h3f_prev_slot = s0;
                h3f_prev_frgen = pf_fr_gen;
                h3f_prev_raw.clear();
                h3f_prev_raw.append(hb);
            }
        } else if hc_has_fast_dyn {
            if !pf_clean_host(h3f_host[..]) { return false; }
            let uall = h3f_uri[..];
            var qpos: i64 = -1;
            for ch, k in uall { if ch == '?' { qpos = k; break; } }
            let upath = if qpos >= 0 { uall[..qpos] } else { uall };
            let uargs = if qpos >= 0 { uall[qpos + 1..] } else { uall[0..0] };
            if !pf_clean_dyn_path(upath) { return false; }
            for ch in uargs { if ch <= 0x20 || ch >= 0x7f || ch == '#' { return false; } }
            if !pf_dyn_match(qc0.addr, qc0.ssl_srv, h3f_host[..], upath, dyn_srv, dyn_loc) { return false; }
            let Sd .= hc_srvs[dyn_srv];
            let Ld .= hc_locs[dyn_loc];
            if !Sd.h3_on || reg_hdrs > Sd.max_headers { return false; }
            if Ld.ka_timeout == 0 || qc0.requests + 1 >= Ld.ka_requests || (Ld.ka_time > 0 && ht_mono - qc0.start_ms >= Ld.ka_time) {
                return false;
            }
            var dyn_st: i64 = 0;
            if !hm_fast_dyn(dyn_srv, dyn_loc, M_GET, upath, uargs, upath[0..0], dyn_st, hm_fd_ct, hm_fd_body)
                || dyn_st != 200 || hm_fd_ct.len == 0 {
                return false;
            }
            if flen <= 64 {
                h3f_prev_h = h;
                h3f_prev_dyn = true;
                h3f_prev_qgen = qc0.gen;
                h3f_prev_ic = cur_ic;
                h3f_prev_dropped = cur_dr;
                h3f_prev_ric = ric;
                h3f_prev_slot = -1;
                h3f_prev_dsrv = dyn_srv as! i32;
                h3f_prev_dloc = dyn_loc as! i32;
                h3f_prev_qpos = qpos as! i32;
                h3f_prev_frgen = pf_fr_gen;
                h3f_prev_raw.clear();
                h3f_prev_raw.append(hb);
                h3f_prev_uri.clear();
                h3f_prev_uri.append(uall);
                h3f_prev_ua.clear();
                h3f_prev_ua.append(h3f_ua[..]);
                h3f_prev_ref.clear();
                h3f_prev_ref.append(h3f_ref[..]);
            }
            is_dyn = true;
        } else {
            return false;
        }
    }

    var blen: i64 = 0;
    var alog_file: i32 = -1;
    var fr_slot: i64 = -1;
    var want_fc = false;
    if is_dyn {
        let Ld .= hc_locs[dyn_loc];
        blen = hm_fd_body.len;
        alog_file = if Ld.alog_off { -1 } else { hc_alogs[Ld.alog_start].file as! i32 };
        if q_stream_room(qi, qsi) < 512 + blen { return false; }
    } else {
        fr_slot = slot & 255;
        let m .= pf_fr_meta[fr_slot];
        if !m.h3_allowed || !m.h3_ok { return false; }
        if m.ka_timeout == 0 || qc0.requests + 1 >= m.ka_requests || (m.ka_time > 0 && ht_mono - qc0.start_ms >= m.ka_time) {
            return false;
        }
        if !pf_fr_validate_h3_ent(fr_slot) { return false; }
        blen = m.body_len;
        alog_file = m.alog_file;
        let qst0 .= q_streams.items[qsi];
        want_fc = m.kind == 2 && blen > 1536 && m.fc_ent >= 0 && m.fc_ent < fc_ents.len && fc_ents[m.fc_ent].live
            && qst0.tx_end == 0 && qst0.tx_base == 0 && qst0.fc_ent == -1 && !qst0.tx_reset && !qc0.closing;
        if !want_fc && q_stream_room(qi, qsi) < 512 + blen { return false; }
    }

    // ---- Point of no return: encode QPACK response headers via QpEnc and write H3 HEADERS + DATA with FIN ----
    if is_dyn {
        h3_qenc_emit_dyn(h, hc_locs[dyn_loc].server_tokens, hm_fd_ct[..], blen, sid, h3_hb);
    } else {
        h3_qenc_emit_fr(h, fr_slot, sid, h3_hb);
    }
    let qplen = h3_hb.len;
    var wp: i64 = 0;
    wp = q_vi_put(h3f_tx[..], wp, H3_F_HEADERS);
    wp = q_vi_put(h3f_tx[..], wp, qplen as u64);
    pf_copy(h3f_tx[wp..wp + qplen], h3_hb[..]);
    wp += qplen;
    if blen == 0 {
        let _ = q_stream_write(qi, qsi, h3f_tx[..wp], true);
    } else {
        wp = q_vi_put(h3f_tx[..], wp, H3_F_DATA);
        wp = q_vi_put(h3f_tx[..], wp, blen as u64);
        if want_fc && wp <= 320 {
            let _ = q_stream_write_fc(qi, qsi, h3f_tx[..wp], pf_fr_meta[fr_slot].fc_ent, true);
        } else if wp + blen <= 2048 {
            if is_dyn {
                pf_copy(h3f_tx[wp..wp + blen], hm_fd_body[..blen]);
            } else {
                let m .= pf_fr_meta[fr_slot];
                if m.kind == 1 {
                    pf_copy(h3f_tx[wp..wp + blen], hc_text[m.body_off..m.body_off + blen]);
                } else {
                    let fe .= fc_ents[m.fc_ent];
                    pf_copy(h3f_tx[wp..wp + blen], fc_data.items[fe.off..fe.off + blen]);
                }
            }
            let _ = q_stream_write(qi, qsi, h3f_tx[..wp + blen], true);
        } else {
            if is_dyn {
                let _ = q_stream_write2(qi, qsi, h3f_tx[..wp], hm_fd_body[..blen], true);
            } else {
                let m .= pf_fr_meta[fr_slot];
                if m.kind == 1 {
                    let _ = q_stream_write2(qi, qsi, h3f_tx[..wp], hc_text[m.body_off..m.body_off + blen], true);
                } else {
                    let fe .= fc_ents[m.fc_ent];
                    let _ = q_stream_write2(qi, qsi, h3f_tx[..wp], fc_data.items[fe.off..fe.off + blen], true);
                }
            }
        }
    }
    if ric > 0 { h3_send_dec_sa(h, sid); }
    if !is_inline { q_stream_consume(qi, qsi, consumed); }
    var qc .= q_conns.items[qi];
    qc.requests++;
    if (sid as! i64) > h3_conns.items[h].last_bidi_id { h3_conns.items[h].last_bidi_id = sid as! i64; }
    if st_on { st_add(16, 1); }
    if alog_file >= 0 {
        if is_dyn && h3f_prev_h == h && h3f_prev_dyn {
            hl_access_fast_peer(qc.pfam, qc.peer, qc.peer6, alog_file, h3f_prev_uri[..], blen, h3f_prev_ref[..], h3f_prev_ua[..], " HTTP/3.0\" 200 ");
        } else {
            hl_access_fast_peer(qc.pfam, qc.peer, qc.peer6, alog_file, h3f_uri[..], blen, h3f_ref[..], h3f_ua[..], " HTTP/3.0\" 200 ");
        }
    }
    if !is_inline {
        q_stream_close(qi, qsi);
        q_post(qi);
    }
    return true;
}

fn h3_fast_bidi(qi: i64, h: i64, qsi: i64, sid: u64, fin: bool) -> bool {
    if !fin { return false; }
    return h3_fast_bidi_buf(qi, h, qsi, sid, q_stream_peek(qsi), false);
}

// Inline single-packet 1-RTT STREAM RX fast path called directly from quic.goose before q_ooo_feed.
fn h3_fast_bidi_inline(qi: i64, qsi: i64, sid: u64, data: const u8[:]) -> bool {
    let h = q_conns.items[qi].h3;
    if h < 0 || !h3_conns.items[h].live { return false; }
    return h3_fast_bidi_buf(qi, h, qsi, sid, data, true);
}

fn h3_proc_bidi(qi: i64, h: i64, qsi: i64, sid: u64, fin: bool) {
    var hs = q_streams.items[qsi].h3s;
    if hs < 0 {
        if h3_conns.items[h].goaway_sent && (sid as i64) >= h3_conns.items[h].goaway_id {
            q_stream_reset(qi, qsi, H3_REQUEST_REJECTED);
            q_stream_stop(qi, qsi, H3_REQUEST_REJECTED);
            q_stream_close(qi, qsi);
            return;
        }
        if h3_fast_bidi(qi, h, qsi, sid, fin) { return; }
        hs = h3_create_stream(qi, h, qsi, sid);
    }
    if !h3_streams.items[hs].live { return; }
    if h3_streams.items[hs].headers_failed || h3_streams.items[hs].skip_data {
        let b = q_stream_peek(qsi);
        if b.len > 0 { q_stream_consume(qi, qsi, b.len); }
        if fin { h3_streams.items[hs].in_closed = true; }
        return;
    }
    if h3_streams.items[hs].headers_done {
        h3_proc_bidi_body(qi, h, qsi, hs, fin);
        return;
    }
    loop {
        if !h3_streams.items[hs].live || !q_conns.items[qi].live { return; }
        let pst = h3_streams.items[hs].pst;
        let buf = q_stream_peek(qsi);
        if pst == H3P_SKIP {
            let rem = h3_streams.items[hs].skip_rem;
            if rem == 0 { h3_streams.items[hs].pst = h3_streams.items[hs].pst_after_skip; continue; }
            if buf.len == 0 { break; }
            var take = buf.len;
            if take > rem { take = rem; }
            q_stream_consume(qi, qsi, take);
            h3_streams.items[hs].skip_rem -= take;
            if h3_streams.items[hs].skip_rem == 0 { h3_streams.items[hs].pst = h3_streams.items[hs].pst_after_skip; }
            continue;
        }
        if pst == H3P_HEAD {
            if buf.len == 0 { break; }
            var pos: i64 = 0;
            var ftype: u64 = 0; var flen: u64 = 0;
            if !q_vi_dec(buf, pos, ftype) || !q_vi_dec(buf, pos, flen) { break; }
            q_stream_consume(qi, qsi, pos);
            if ftype == H3_F_HEADERS {
                let S .= hc_srvs[h3_conns.items[h].srv];
                var hlim: u64 = (S.large_n * S.large_size * 2) as u64;
                if hlim < 16384 { hlim = 16384; }
                if flen > hlim {
                    h3_stream_fail(h3_streams.items[hs].fc, 400);
                    return;
                }
                h3_streams.items[hs].hdr_len = flen as i64;
                h3_streams.items[hs].hdr_have = 0;
                h3_streams.items[hs].req_len = flen as i64;
                h3_streams.items[hs].pst = H3P_HDR_BODY;
                if flen == 0 {
                    h3_decode_headers(hs);
                    return;
                }
                continue;
            }
            if ftype == H3_F_DATA || ftype == H3_F_SETTINGS || ftype == H3_F_GOAWAY || ftype == H3_F_PUSH_PROMISE
                || ftype == H3_F_CANCEL_PUSH || ftype == H3_F_MAX_PUSH_ID || h3_is_h2_reserved(ftype) {
                q_close_conn(qi, true, H3_FRAME_UNEXPECTED);
                return;
            }
            // Unknown / GREASE frame before HEADERS
            h3_streams.items[hs].skip_rem = flen as i64;
            h3_streams.items[hs].pst_after_skip = H3P_HEAD;
            h3_streams.items[hs].pst = H3P_SKIP;
            continue;
        }
        if pst == H3P_HDR_BODY {
            if h3_streams.items[hs].qpack_blocked { break; }
            let need = h3_streams.items[hs].hdr_len - h3_streams.items[hs].hdr_have;
            if need > 0 && buf.len > 0 {
                var take = buf.len;
                if take > need { take = need; }
                // Grow hdr_off BEFORE re-peeking q_stream_peek(qsi) because hn_grow may reallocate hn_mem.items
                var st .= h3_streams.items[hs];
                if st.hdr_have + take > st.hdr_cap { hn_grow(st.hdr_off, st.hdr_cap, st.hdr_have + take); }
                let src = q_stream_peek(qsi);
                hn_mem.items[st.hdr_off + st.hdr_have..st.hdr_off + st.hdr_have + take].move_from(src[..take]);
                st.hdr_have += take;
                q_stream_consume(qi, qsi, take);
            }
            if h3_streams.items[hs].hdr_have >= h3_streams.items[hs].hdr_len {
                h3_decode_headers(hs);
                return;
            }
            break;
        }
        break;
    }
    // Incomplete headers with FIN
    if fin && h3_streams.items[hs].live && !h3_streams.items[hs].headers_done && !h3_streams.items[hs].qpack_blocked {
        h3_streams.items[hs].in_closed = true;
        h3_stream_fail(h3_streams.items[hs].fc, 400);
        return;
    }
    // Arm client_header_timeout only if HEADERS are still incomplete after processing this chunk
    if !fin && h3_streams.items[hs].live && !h3_streams.items[hs].headers_done && !h3_streams.items[hs].headers_failed {
        let fci2 = h3_streams.items[hs].fc;
        var fc2 .= hn_conns.items[fci2];
        if fc2.st == CS_H3HDR && fc2.deadline == 0 {
            hn_timer(fc2, fci2, hc_srvs[cq(fc2).srv].client_header_timeout);
        }
    }
}

// ---- QUIC Data / Reset / Stop / Writable Callbacks ----
fn h3_on_stream_data(qi: i64, qsi: i64, sid: u64, fin: bool) {
    let h = q_conns.items[qi].h3;
    if h < 0 || !h3_conns.items[h].live { return; }
    if (sid & 2) != 0 {
        h3_proc_uni(qi, h, qsi, fin);
    } else if (sid & 1) == 0 {
        h3_proc_bidi(qi, h, qsi, sid, fin);
    }
}

fn h3_on_stream_reset(qi: i64, qsi: i64, sid: u64, err_code: u64) {
    let h = q_conns.items[qi].h3;
    if h < 0 || !h3_conns.items[h].live { return; }
    if (sid & 2) != 0 {
        let ut = q_streams.items[qsi].uni_type;
        if ut == (H3_UNI_CTRL as i64) || ut == (H3_UNI_QENC as i64) || ut == (H3_UNI_QDEC as i64) {
            q_close_conn_msg(qi, true, H3_CLOSED_CRITICAL_STREAM, "stream error");
        }
        return;
    }
    let hs = q_streams.items[qsi].h3s;
    if hs < 0 || !h3_streams.items[hs].live { return; }
    let fci = h3_streams.items[hs].fc;
    if h3_streams.items[hs].qpack_blocked {
        // Blocked stream reset by client before headers decoded -> 400 Bad Request (h3_headers.t line 973)
        h3_streams.items[hs].qpack_blocked = false;
        if h3_conns.items[h].blocked_n > 0 { h3_conns.items[h].blocked_n--; }
        h3_streams.items[hs].in_closed = true;
        h3_stream_fail(fci, 400);
        return;
    }
    // Reset on active request stream (e.g. delayed in limit_req or waiting for body, h3_limit_req.t line 140)
    if fci >= 0 && hn_conns.items[fci].st != CS_FREE && hn_conns.items[fci].gen == h3_streams.items[hs].fcgen {
        hn_conns.items[fci].err = true;
        hn_conns.items[fci].eof = true;
        hn_conns.items[fci].rready = true;
        h3_wake(hs);
    }
}

fn h3_on_stop_sending(qi: i64, qsi: i64, sid: u64, err_code: u64) {
    let h = q_conns.items[qi].h3;
    if h < 0 || !h3_conns.items[h].live { return; }
    if (sid & 2) != 0 {
        q_close_conn_msg(qi, true, H3_CLOSED_CRITICAL_STREAM, "stream error");
        return;
    }
    let hs = q_streams.items[qsi].h3s;
    if hs < 0 || !h3_streams.items[hs].live { return; }
    let fci = h3_streams.items[hs].fc;
    // Mark stream failed and wake upstream/request so it logs 499 and aborts backend (h3_proxy.t)
    if fci >= 0 && hn_conns.items[fci].st != CS_FREE && hn_conns.items[fci].gen == h3_streams.items[hs].fcgen {
        hn_conns.items[fci].err = true;
        hn_conns.items[fci].eof = true;
        hn_conns.items[fci].rready = true;
        h3_wake(hs);
    }
}

fn h3_on_writable(qi: i64, qsi: i64, sid: u64) {
    let hs = q_streams.items[qsi].h3s;
    if hs < 0 || !h3_streams.items[hs].live { return; }
    if h3_streams.items[hs].wwait {
        h3_streams.items[hs].wwait = false;
        h3_wake(hs);
    }
}

// ---- HTTP Engine -> HTTP/3 Request Body Hooks ----
fn h3_discard(c: Conn&) {
    let hs = c.h3s;
    if hs < 0 || !h3_streams.items[hs].live { return; }
    var st .= h3_streams.items[hs];
    st.skip_data = true;
    if !st.in_closed && st.qc >= 0 && q_conns.items[st.qc].live {
        q_stream_stop(st.qc, st.qsi, H3_NO_ERROR);
    }
}

fn h3_body_start(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let hs = c.h3s;
    if h3_streams.items[hs].rb_err > 0 {
        let e = h3_streams.items[hs].rb_err;
        h3_streams.items[hs].rb_err = -1;
        h3_streams.items[hs].skip_data = true;
        return e;
    }
    if h3_streams.items[hs].skip_data { u.cb_done = true; u.has_body = false; return 0; }
    u.has_body = true;
    u.cb_len = 0; u.cb_total = 0; u.cb_flen = 0; u.cb_spill = false;
    let bsz = up_body_bufsize(u);
    if !r.chunked && r.content_length_n > 0 {
        let init = up_body_init_cap(r.content_length_n, bsz);
        if init > 0 { hn_grow(u.cb_off, u.cb_cap, init); }
    }
    u.cb_left = if r.chunked { 0 } else { r.content_length_n };
    var st .= h3_streams.items[hs];
    st.rb_on = true;
    st.rb_received = 0;
    st.rb_rest = true;
    st.rb_err = 0;
    let had = st.has_preread;
    var tmp: u8[>..<] = [];
    if had {
        tmp.append(hn_mem.items[st.pr_off..st.pr_off + st.pr_len]);
        hn_free_run(st.pr_off, st.pr_cap);
        st.has_preread = false; st.pr_len = 0;
    }
    if st.in_closed {
        let rc = h3_body_feed(hs, tmp[..], true);
        if rc != 0 { h3_streams.items[hs].skip_data = true; h3_streams.items[hs].rb_err = -1; }
        return rc;
    }
    if had {
        let rc = h3_body_feed(hs, tmp[..], false);
        if rc != 0 { h3_streams.items[hs].skip_data = true; h3_streams.items[hs].rb_err = -1; return rc; }
    }
    // Resume consuming any body data paused by preread backpressure
    let qi = h3_streams.items[hs].qc;
    let qsi = h3_streams.items[hs].qsi;
    if qi >= 0 && q_conns.items[qi].live && qsi >= 0 && q_streams.items[qsi].live
        && (q_streams.items[qsi].rb_len > q_streams.items[qsi].rb_pos || q_streams.items[qsi].rx_fin) {
        h3_proc_bidi_body(qi, h3_streams.items[hs].h3, qsi, hs, q_streams.items[qsi].rx_fin);
        if h3_streams.items[hs].rb_err > 0 {
            let e = h3_streams.items[hs].rb_err;
            h3_streams.items[hs].rb_err = -1;
            return e;
        }
        if up_pool.items[ui].cb_done { return 0; }
    }
    hn_timer(hn_conns.items[idx], idx, hc_locs[u.loc].client_body_timeout);
    return 0;
}

fn h3_has_buffered_body(hs: i64) -> bool {
    if hs < 0 || !h3_streams.items[hs].live { return false; }
    let st .= h3_streams.items[hs];
    return st.body_paused && !st.in_closed && !st.skip_data;
}

fn h3_body_read(idx: i64, ui: i64) -> i64 {
    var c .= hn_conns.items[idx];
    let hs = c.h3s;
    var u .= up_pool.items[ui];
    let st = h3_streams.items[hs];
    if st.rb_err > 0 { h3_streams.items[hs].rb_err = -1; return st.rb_err; }
    if c.err && st.rb_err == 0 && !u.cb_done {
        h3_req_log(idx, "client prematurely closed stream");
        h3_streams.items[hs].skip_data = true;
        h3_streams.items[hs].rb_err = -1;
        return if u.nobuf { 400 } else { 499 };
    }
    if st.rb_err < 0 || st.skip_data {
        u.cb_done = true; u.cb_len = 0; u.cb_spill = false;
        hn_untimer(c);
        return 1;
    }
    if u.cb_done { hn_untimer(c); return 1; }
    // Resume consuming body bytes paused by unbuffered upstream backpressure
    if st.body_paused && u.nobuf && st.rb_rest && u.cb_len < up_body_bufsize(u) {
        let qi = st.qc;
        let qsi = st.qsi;
        if qi >= 0 && q_conns.items[qi].live && qsi >= 0 && q_streams.items[qsi].live {
            h3_proc_bidi_body(qi, st.h3, qsi, hs, q_streams.items[qsi].rx_fin);
            if h3_streams.items[hs].rb_err > 0 {
                let e = h3_streams.items[hs].rb_err;
                h3_streams.items[hs].rb_err = -1;
                return e;
            }
            if up_pool.items[ui].cb_done { hn_untimer(hn_conns.items[idx]); return 1; }
        }
    }
    if c.deadline == 0 { hn_timer(c, idx, hc_locs[u.loc].client_body_timeout); }
    return 0;
}

// ---- HTTP Engine -> HTTP/3 Response Hooks ----
fn h3_emit_headers_frame(c: Conn&, fin: bool) {
    let hs = c.h3s;
    if hs < 0 || !h3_streams.items[hs].live { return; }
    var st .= h3_streams.items[hs];
    if st.fin_sent || c.err { return; }
    h3_fr.clear();
    q_vi_enc(h3_fr, H3_F_HEADERS);
    q_vi_enc(h3_fr, h3_hb.len as u64);
    h3_fr.append(h3_hb[..]);
    let _ = q_stream_write(st.qc, st.qsi, h3_fr[..], fin);
    st.hsize += h3_fr.len;
    c.sent += h3_fr.len;
    if fin { st.fin_sent = true; }
}

fn h3_header_filter(r: Req&) {
    var c .= rc_of(r);
    let hsi = c.h3s;
    if hsi < 0 || !h3_streams.items[hsi].live { return; }
    let L .= hc_locs[r.loc];
    if r.method == M_HEAD { r.header_only = true; }
    let status = r.o_status;
    if status == 204 {
        r.header_only = true; r.o_ctype = RStr {}; r.o_clen = -1; r.o_lmt = -1;
    } else if status == 304 {
        r.header_only = true;
    } else if status != 200 && status != 206 {
        r.o_lmt = -1;
    }
    h3_hb.clear();
    qp_enc_prefix_zero(h3_hb);
    qp_enc_status(h3_hb, status);
    if r.o_server == -1 {
        qp_enc_name_ref(h3_hb, 92, if L.server_tokens == 0 { "nginx" } else { "nginx/1.30.8" });
    }
    if r.o_date == -1 {
        qp_enc_name_ref(h3_hb, 6, ht_http);
    }
    if r.o_ctype.len > 0 {
        let ct = rq_s(r, r.o_ctype);
        if no_crlf_nul(ct) {
            if r.o_charset.len > 0 {
                let cs = rq_s(r, r.o_charset);
                if no_crlf_nul(cs) {
                    h3_tv.clear();
                    format(h3_tv, ct, "; charset=", cs);
                    qp_enc_name_ref(h3_hb, 44, h3_tv[..]);
                } else {
                    let cts = qp_static_ct_idx(ct);
                    if cts >= 0 { qp_enc_indexed(h3_hb, cts); } else { qp_enc_name_ref(h3_hb, 44, ct); }
                }
            } else {
                let cts = qp_static_ct_idx(ct);
                if cts >= 0 { qp_enc_indexed(h3_hb, cts); } else { qp_enc_name_ref(h3_hb, 44, ct); }
            }
        }
    }
    if r.o_clen >= 0 {
        if r.o_clen == 0 {
            qp_enc_indexed(h3_hb, 4);
        } else {
            h3_tv.clear();
            format(h3_tv, r.o_clen);
            qp_enc_name_ref(h3_hb, 4, h3_tv[..]);
        }
    }
    if r.o_lm < 0 && r.o_lmt != -1 {
        h3_tv.clear();
        ht_http_date(h3_tv, r.o_lmt);
        qp_enc_name_ref(h3_hb, 10, h3_tv[..]);
    }
    var loc_emitted = -1;
    if r.o_loc >= 0 && ohs(r)[r.o_loc].on && ohs(r)[r.o_loc].val.len > 0 {
        if oh_val(r, r.o_loc)[0] == '/' && L.absolute_redirect {
            var loc: u8[>..<] = [];
            loc.append("https://");
            if L.server_name_in_redirect { loc.append(hs(hc_srvs[r.srv].name)); }
            else if r.host.len > 0 { loc.append(rq_s(r, r.host)); }
            else {
                ho_local(r);
                if rc_of(r).lfam == 6 { loc.push('['); in_ntop6(loc, rc_of(r).laddr6); loc.push(']'); }
                else { hv_addr(loc, rc_of(r).laddr); }
            }
            ho_local(r);
            var port = rc_of(r).lport;
            if !L.port_in_redirect || port == 443 { port = 0; }
            if port != 0 { format(loc, ":", port); }
            loc.append(oh_val(r, r.o_loc));
            ohs(r)[r.o_loc].val = rq_add(r, loc);
            ohs(r)[r.o_loc].key = rq_add(r, "Location");
        }
        loc_emitted = r.o_loc;
        qp_enc_name_ref(h3_hb, 12, oh_val(r, r.o_loc));
    }
    if r.gzip_vary && (L.gz_vary || L.brs == 1) { qp_enc_indexed(h3_hb, 59); }
    for &hd, i in ohs(r) {
        if !hd.on || i == loc_emitted { continue; }
        if r.trl_at >= 0 && i >= r.trl_at { continue; }
        let hk = rq_s(r, hd.key);
        let hv = rq_s(r, hd.val);
        if hk.len == 4 && pf_ascii_eq_ci(hk, "etag") {
            qp_enc_name_ref(h3_hb, 7, hv);
        } else if hk.len == 13 && pf_ascii_eq_ci(hk, "accept-ranges") && hv == "bytes" {
            qp_enc_indexed(h3_hb, 32);
        } else if hk.len == 16 && pf_ascii_eq_ci(hk, "content-encoding") && hv == "br" {
            qp_enc_indexed(h3_hb, 42);
        } else if hk.len == 16 && pf_ascii_eq_ci(hk, "content-encoding") && hv == "gzip" {
            qp_enc_indexed(h3_hb, 43);
        } else {
            qp_enc_literal(h3_hb, hk, hv);
        }
    }
    let fin = r.header_only || (r.o_clen == 0 && !r.expect_trailers);
    h3_emit_headers_frame(c, fin);
    r.header_size = 0;
}

fn h3_early_hints(c: Conn&, lines: const u8[:]) {
    let hs = c.h3s;
    if hs < 0 || !h3_streams.items[hs].live || c.err { return; }
    h3_hb.clear();
    qp_enc_prefix_zero(h3_hb);
    qp_enc_status(h3_hb, 103);
    var k: i64 = 0;
    while k < lines.len {
        var e = k;
        while e < lines.len && lines[e] != '\n' { e++; }
        var le = e;
        if le > k && lines[le - 1] == '\r' { le--; }
        let line = lines[k..le];
        k = e + 1;
        var colon: i64 = 0;
        while colon < line.len && line[colon] != ':' { colon++; }
        if colon == 0 || colon >= line.len { continue; }
        var vs = colon + 1;
        while vs < line.len && line[vs] == ' ' { vs++; }
        qp_enc_literal(h3_hb, line[..colon], line[vs..]);
    }
    h3_emit_headers_frame(c, false);
}

fn h3_write(c: Conn&, a: const u8[:], b: const u8[:]) -> i64 {
    let total = a.len + b.len;
    if total == 0 { return 0; }
    let hs = c.h3s;
    if hs < 0 || !h3_streams.items[hs].live { return -32; }
    var st .= h3_streams.items[hs];
    if c.err || st.fin_sent { return -32; }
    let room = q_stream_room(st.qc, st.qsi);
    if room < 0 {
        if room == -E_AGAIN { st.wwait = true; }
        return room;
    }
    let overhead = 1 + q_vi_len(total as u64);
    var avail = room - overhead;
    if avail <= 0 || (avail < 4096 && total > avail) {
        st.wwait = true;
        q_streams.items[st.qsi].tx_wait_write = true;
        return -E_AGAIN;
    }
    var take = total;
    if take > avail { take = avail; }
    if take > 65536 { take = 65536; }
    var fh: u8[16] = [0; 16];
    var fh_len: i64 = 0;
    fh_len = q_vi_put(fh[..], fh_len, H3_F_DATA);
    fh_len = q_vi_put(fh[..], fh_len, take as u64);
    let _ = q_stream_write(st.qc, st.qsi, fh[..fh_len], false);
    let n1 = if take < a.len { take } else { a.len };
    if n1 > 0 { let _ = q_stream_write(st.qc, st.qsi, a[..n1], false); }
    let n2 = take - n1;
    if n2 > 0 { let _ = q_stream_write(st.qc, st.qsi, b[..n2], false); }
    st.hsize += fh_len;
    c.sent += fh_len;
    st.wwait = false;
    return take;
}

fn h3_sendfile(c: Conn&, fd: i32, off: i64, cnt: i64) -> i64 {
    if cnt == 0 { return 0; }
    let hs = c.h3s;
    if hs < 0 || !h3_streams.items[hs].live { return -32; }
    let room = q_stream_room(h3_streams.items[hs].qc, h3_streams.items[hs].qsi);
    if room < 0 {
        if room == -E_AGAIN { h3_streams.items[hs].wwait = true; }
        return room;
    }
    var take = cnt;
    if take > room - 16 { take = room - 16; }
    if take > 16384 { take = 16384; }
    if take <= 0 {
        h3_streams.items[hs].wwait = true;
        q_streams.items[h3_streams.items[hs].qsi].tx_wait_write = true;
        return -E_AGAIN;
    }
    zero_grow(h3_sfbuf, 16384);
    var got: i64 = 0;
    while got < take {
        let n = hio_pread(fd, h3_sfbuf[got..take], off + got);
        if n < 0 { return n; }
        if n == 0 { break; }
        got += n;
    }
    if got == 0 { return 0; }
    return h3_write(c, h3_sfbuf[..got], h3_sfbuf[0..0]);
}

fn h3_finish(c: Conn&) {
    let hsi = c.h3s;
    if hsi < 0 || !h3_streams.items[hsi].live { return; }
    var st .= h3_streams.items[hsi];
    if st.fin_sent || c.err { return; }
    var r .= cq(c);
    if r.expect_trailers || r.up_trl.len > 0 {
        let L .= hc_locs[r.loc];
        let safe = ho_safe_status(r.o_status);
        r.trl_at = r.oh_n;
        h3_hb.clear();
        qp_enc_prefix_zero(h3_hb);
        let base_len = h3_hb.len;
        var k: i64 = 0;
        while ho_up_trailer(r, k) {
            oh_push(r, ho_tn, ho_tv);
            qp_enc_literal(h3_hb, ho_tn, ho_tv);
        }
        for i in L.trl_n {
            let t = hc_addhdrs[L.trl_start + i];
            if !safe && !t.always { continue; }
            h3_tv.clear();
            http_eval_cv(r, t.value, h3_tv);
            if h3_tv.len == 0 { continue; }
            oh_push(r, hs(t.name), h3_tv);
            qp_enc_literal(h3_hb, hs(t.name), h3_tv[..]);
        }
        if h3_hb.len > base_len {
            h3_emit_headers_frame(c, true);
            return;
        }
    }
    // End stream with QUIC FIN (no empty DATA frame needed)
    let _ = q_stream_write(st.qc, st.qsi, h3_tv[0..0], true);
    st.fin_sent = true;
}

fn h3_peek(c: Conn&) -> i64 { if c.err || c.eof { return 0; } return -E_AGAIN; }

fn h3_log_sizes(c: Conn&) {
    if c.h3s < 0 || !c.has_req { return; }
    cq(c).header_size = h3_streams.items[c.h3s].hsize;
}

// ---- Posted Stream Wake-ups & QUIC Flush ----
fn h3_drive_stream(hs: i64) {
    let st = h3_streams.items[hs];
    if !st.live { return; }
    let fc .= hn_conns.items[st.fc];
    if fc.st == CS_FREE || fc.gen != st.fcgen || fc.h3s != hs { return; }
    h3_streams.items[hs].wwait = false;
    if fc.err && fc.st == CS_H3HDR { hn_close_request(st.fc, 0); return; }
    for k in 4 {
        hn_drive(st.fc);
        let f2 .= hn_conns.items[st.fc];
        if f2.st != CS_UP || f2.gen != st.fcgen || f2.up < 0 || up_pool.items[f2.up].phase != UP_IDLE { break; }
    }
}

fn h3_run_posted() {
    q_promote_next();
    var rounds = 0;
    while (h3_wakes.len > 0 || q_has_immediate()) && rounds < 64 {
        rounds++;
        if h3_wakes.len > 0 {
            var batch: H3Wake[>..<] = [];
            for w in h3_wakes { batch.push(w); }
            h3_wakes.clear();
            for w in batch {
                if h3_streams.items[w.s].live && h3_streams.items[w.s].gen == w.gen { h3_drive_stream(w.s); }
            }
        }
        q_run_posted();
    }
}
