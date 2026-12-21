// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Pure-Goose QUIC v1 transport engine (RFC 9000 / 9001 / 9002).
// Owns UDP datagram dispatch, CID routing, packet protection, TLS 1.3 handshake via OpenSSL compat,
// stream/CRYPTO reassembly, flow control, NewReno congestion control, loss recovery, key update,
// Retry/NEW_TOKEN address validation, and connection migration.
import std;
import slot_pool;
import slice_pool;
import core.sys;
import core.hash;
import core.coreconf;
import core.errlog;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hfile;
import http.hproc;
import http.htls;
import conf.http_conf;
import tls.tconf;
import tls.tio;
import tls.tls;
import tls.tocsp;
import quic.qwire;
import quic.qcrypto;

let Q_CID_HT_SIZE = 4096;
let Q_TX_MAX: i32 = 54;                 // 54 * 1200 = 64800 B (exact max single IPv4/IPv6 UDP_SEGMENT GSO train)
let Q_INIT_CWND: i64 = 12000;          // 10 * 1200 (RFC 9002 §7.2)
let Q_MAX_ACK_RANGES = 16;
let Q_MAX_CRYPTO_OOO_SPANS: i32 = 64;
let Q_MAX_STREAM_OOO_SPANS: i32 = 256;
let Q_MAX_CRYPTO_OFF: u64 = 65536;
let Q_MAX_ITEMS = 64;
let Q_MAX_MTU: i64 = 16200;             // 4 * 16200 = 64800 B (exact 4-pkt UDP GSO train; < 16384 so varint len <= 2 B)

// Sent frame item recorded inside an in-flight QPkt for ACK compaction and loss retransmission.
let QI_CRYPTO = 1;
let QI_STREAM = 2;
let QI_HS_DONE = 3;
let QI_RESET = 4;
let QI_STOP = 5;
let QI_MAX_DATA = 6;
let QI_MAX_SDATA = 7;
let QI_MAX_BIDI = 8;
let QI_NCID = 9;
let QI_NEW_TOKEN = 10;
let QI_PATH_CHAL = 11;

struct QSentItem {
    kind: i32 = 0,
    lvl: i32 = 0,          // crypto level or unused
    st: i64 = -1,          // QStream pool index
    sgen: u32 = 0,
    off: u64 = 0,
    len: i64 = 0,
    fin: bool = false,
}

struct QPkt {
    pn: u64 = 0,
    bytes: i64 = 0,
    sent_ms: i64 = 0,
    ack_eliciting: bool = false,
    in_flight: bool = false,
    n_items: i32 = 0,
    item0: QSentItem = QSentItem {},   // inline fast slot (0 pool allocs for single-item static-h3 packets)
    it_off: i64 = 0,                   // slice_pool offset for items[1..n_items] when n_items > 1
    it_cap: i64 = 0,
    next: i64 = -1,
}
var q_pkts = slot_pool<QPkt> {};
var q_pkt_items = slice_pool<QSentItem> {};
var q_tmp_items: QSentItem[64] = [QSentItem {}; 64];

inline fn q_pkt_item(pk: QPkt&, j: i32) -> QSentItem {
    return if j == 0 { pk.item0 } else { q_pkt_items.items[pk.it_off + j - 1] };
}

fn q_pkt_free(p: i64) {
    var pk .= q_pkts.items[p];
    if pk.it_cap > 0 {
        q_pkt_items.free_slice(q_pkt_items.items[pk.it_off..pk.it_off + pk.it_cap]);
        pk.it_off = 0;
        pk.it_cap = 0;
    }
    pk.n_items = 0;
    q_pkts.free(p);
}

struct QSpan {
    off: u64 = 0,
    len: i64 = 0,
    fin: bool = false,
    buf_off: i64 = 0,
    buf_cap: i64 = 0,
    next: i64 = -1,
}
var q_spans = slot_pool<QSpan> {};

struct QAckRange {
    lo: u64 = 0,
    hi: u64 = 0,
}

struct QSpace {
    next_pn: u64 = 0,
    largest_acked: i64 = -1,
    largest_rx: i64 = -1,
    largest_rx_ms: i64 = 0,
    need_ack: bool = false,
    rx_nr: i32 = 0,
    rx_ranges: QAckRange[16] = [QAckRange {}; 16],
    sent_head: i64 = -1,
    sent_tail: i64 = -1,
    loss_time: i64 = 0,
    last_ae_ms: i64 = 0,
    // CRYPTO receive & transmit state for this encryption level
    crx_off: u64 = 0,
    crx_rb_off: i64 = 0, crx_rb_cap: i64 = 0, crx_rb_pos: i64 = 0, crx_rb_len: i64 = 0,
    crx_ooo: i64 = -1, crx_ooo_n: i32 = 0,
    ctx_off: i64 = 0, ctx_cap: i64 = 0, ctx_len: i64 = 0, ctx_sent: i64 = 0,
    ctx_lost: i64 = -1,
}

struct QStream {
    live: bool = false,
    gen: u32 = 0,
    qc: i64 = -1,
    id: u64 = 0,
    prev: i64 = -1,
    next: i64 = -1,
    ht_next: i64 = -1,
    txq_prev: i64 = -1,
    txq_next: i64 = -1,
    in_txq: bool = false,
    closed_app: bool = false,          // H3 closed; kept for final-size tracking until conn close
    // Receive side
    rx_off: u64 = 0,
    rx_max_end: u64 = 0,
    rx_max: u64 = 65536,
    rx_consumed: u64 = 0,
    rx_win_size: u64 = 65536,
    rx_has_final: bool = false,
    rx_final: u64 = 0,
    rx_fin: bool = false,
    rx_fin_delivered: bool = false,
    rx_reset: bool = false,
    rx_reset_code: u64 = 0,
    rb_off: i64 = 0, rb_cap: i64 = 0, rb_pos: i64 = 0, rb_len: i64 = 0,
    ooo_head: i64 = -1, ooo_n: i32 = 0,
    need_max_data: bool = false,
    need_stop: bool = false, stop_sent: bool = false, stop_code: u64 = 0,
    // Transmit side
    tx_off: i64 = 0, tx_cap: i64 = 0,
    tx_base: u64 = 0,
    tx_sent: u64 = 0,
    tx_end: u64 = 0,
    tx_max: u64 = 0,
    tx_fin: bool = false,
    tx_fin_sent: bool = false,
    tx_reset: bool = false,
    need_reset: bool = false,
    tx_reset_code: u64 = 0,
    tx_lost: i64 = -1,
    tx_wait_write: bool = false,
    tx_inflight: i32 = 0,              // in-flight QSentItems in sp[QL_APP] referencing this stream
    tx_data_inflight: i32 = 0,         // in-flight QI_STREAM items in sp[QL_APP] referencing this stream
    ack_mark: u32 = 0,                 // O(1) dedup generation stamp in q_on_ack
    // Zero-copy TX: fc_ent >= 0 pins fc_ents[fc_ent] (tx_hdr[0..fc_hlen] + fc_data[fc_off..fc_off+fc_len]);
    // fc_ent == -2 holds a complete small FIN-terminated response inline in tx_hdr[0..fc_hlen] (0 hn_mem alloc).
    fc_ent: i32 = -1,
    fc_hlen: i32 = 0,
    fc_off: i64 = 0,
    fc_len: i64 = 0,
    tx_hdr: u8[320] = [0; 320],
    // H3 association
    h3s: i64 = -1,
    uni_type: i64 = -1,                // -1 unknown, 0 control, 1 push, 2 encoder, 3 decoder
    uni_got_type: bool = false,
}
var q_streams = slot_pool<QStream> {};
var q_st_free: i64[>..<] = [];
var q_sgen: u32[>..<] = [];
var q_st_ht: i64[4096] = [-1; 4096];

struct QCidNode {
    key: u64 = 0,
    qc: i64 = -1,
    next: i64 = -1,
}
var q_cid_nodes = slot_pool<QCidNode> {};
var q_cid_ht: i64[4096] = [-1; 4096];

struct QClosedStream {
    sid: u64 = 0,
    fin: u64 = 0,
    rmax: u64 = 0,
    rx_max: u64 = 0,
    has_fin: bool = false,
    used: bool = false,
}

struct QPost {
    qi: i64 = -1,
    gen: u32 = 0,
}

struct QConn {
    live: bool = false,
    gen: u32 = 0,
    sock: i64 = 0,
    addr: i64 = 0,
    srv: i64 = 0,
    number: i64 = 0,
    start_ms: i64 = 0,
    requests: i64 = 0,
    // Active peer address
    peer_raw: u8[24] = [0; 24],
    pfam: u8 = 0,
    peer: u32 = 0,
    peer6: u8[16] = [0; 16],
    peer_port: i64 = 0,
    // Local address
    lfam: u8 = 4,
    laddr: u32 = 0,
    laddr6: u8[16] = [0; 16],
    lport: i64 = 0,
    lraw: u8[24] = [0; 24],      // non-zero lraw[0] only on wildcard sockets (IP_PKTINFO / IPV6_PKTINFO TX)
    // Connection migration / path validation
    mig_active: bool = false,
    mig_peer: u8[24] = [0; 24],
    path_chal: u8[8] = [0; 8],
    need_path_chal: bool = false,
    need_path_resp: bool = false,
    mig_rx_bytes: i64 = 0,
    mig_tx_bytes: i64 = 0,
    path_resp: u8[8] = [0; 8],
    path_resp_peer: u8[24] = [0; 24],
    path_resp_rx: i64 = 0,
    // CIDs
    scid: u8[8] = [0; 8],
    alt_scid: u8[8] = [0; 8],
    has_alt_scid: bool = false,
    ncid_token: u8[16] = [0; 16],
    orig_dcid: u8[20] = [0; 20],
    orig_dcid_len: i32 = 0,
    odcid_indexed: bool = false,
    retry_scid: u8[20] = [0; 20],
    retry_scid_len: i32 = 0,
    has_retry_scid: bool = false,
    dcid: u8[20] = [0; 20],
    dcid_len: i32 = 0,
    alt_dcid: u8[20] = [0; 20],
    alt_dcid_len: i32 = 0,
    has_alt_dcid: bool = false,
    // TLS handshake
    ssl: u64 = 0,
    ssl_t0: i64 = -1,
    ssl_tc: i64 = -1,
    ssl_srv: i64 = -1,
    ssl_re: u64 = 0,
    ssl_rejected: bool = false,
    ssl_ocspw: bool = false,
    hs_done: bool = false,
    hs_confirmed: bool = false,
    h3_opened: bool = false,
    alpn_hq: bool = false,
    closing: bool = false,
    close_sent: bool = false,
    close_app: bool = false,
    close_err: u64 = 0,
    close_lvl: i32 = 0,
    close_at: i64 = 0,
    close_reason: u8[32] = [0; 32],
    close_reason_len: i32 = 0,
    // Crypto keys (0 Initial, 1 Handshake, 2 1-RTT)
    rx_keys: QKey[3] = [QKey {}; 3],
    tx_keys: QKey[3] = [QKey {}; 3],
    rx_app_prev: QKey = QKey {},
    rx_app_next: QKey = QKey {},
    rx_phase: u8 = 0,
    tx_phase: u8 = 0,
    ku_count: i32 = 0,
    ku_rx_bytes: i64 = 0,
    ku_min_ack_pn: i64 = -1,
    aead_fail: i32 = 0,
    tx_app_pkts: i64 = 0,
    rx_prev_exp_ms: i64 = 0,
    compat_hs: QCompat = QCompat {},
    compat_app: QCompat = QCompat {},
    hs_keys_ready: bool = false,
    app_keys_ready: bool = false,
    // Packet number spaces
    sp: QSpace[3] = [QSpace {}; 3],
    // Flow control & transport params
    peer_tp: QTP = QTP {},
    peer_tp_ok: bool = false,
    stream_buf_size: u64 = 65536,
    loc_max_data: u64 = 1048576,
    rx_data_total: u64 = 0,
    rx_data_consumed: u64 = 0,
    need_max_data: bool = false,
    loc_max_bidi: u64 = 128,
    bidi_closed: u64 = 0,
    bidi_max_seen: u64 = 0,
    need_max_bidi: bool = false,
    loc_max_uni: u64 = 16,
    uni_max_seen: u64 = 0,
    srv_bidi_max_seen: u64 = 0,
    srv_uni_max_seen: u64 = 0,
    tx_max_data: u64 = 0,
    tx_data_sent: u64 = 0,
    // Streams
    st_head: i64 = -1,
    txq_head: i64 = -1,
    txq_tail: i64 = -1,
    txq_n: i64 = 0,
    st_rr_burst: u8 = 0,
    open_streams: i64 = 0,
    active_reqs: i64 = 0,
    closed_st: QClosedStream[32] = [QClosedStream {}; 32],
    closed_pos: i32 = 0,
    // RFC 9002 Congestion control, loss recovery & RFC 8899 DPLPMTUD
    cwnd: i64 = 12000,
    ssthresh: i64 = 1073741824,
    in_flight: i64 = 0,
    cong_rec_start: i64 = 0,
    mtu: i64 = 1200,
    mtu_probe: i64 = 0,
    mtu_probe_pn: i64 = -1,
    mtu_step: i32 = 0,
    mtu_done: bool = false,
    srtt_ms: i64 = 333,
    rttvar_ms: i64 = 166,
    min_rtt_ms: i64 = 0,
    has_rtt: bool = false,
    pto_count: i32 = 0,
    rx_bytes: i64 = 0,
    tx_bytes: i64 = 0,
    addr_validated: bool = false,
    idle_ms: i64 = 60000,
    last_rx_ms: i64 = 0,
    last_tx_ms: i64 = 0,
    idle_tx_armed: bool = false,
    draining: bool = false,
    drain_fd: i32 = -1,
    timer_ms: i64 = 0,
    // Control frame flags
    need_hs_done: bool = false,
    need_ncid: bool = false,
    need_new_token: bool = false,
    posted: bool = false,
    posted_next: bool = false,
    h3: i64 = -1,
}
var q_conns = slot_pool<QConn> {};
var q_cgen: u32[>..<] = [];
var q_live: i64 = 0;
var q_total_streams: i64 = 0;
var q_posted: QPost[>..<] = [];
var q_next_posted: QPost[>..<] = [];
var q_next_tick: i64 = -1;
var q_ack_st: i64[>..<] = [];
var q_ack_gen: u32 = 0;
var q_rx_ack_ranges: QAckRange[..32] = [];
var q_min_timer_ms: i64 = 0;
var q_ep: i32 = -1;

inline fn q_conn_fd(qc: QConn&) -> i32 {
    return if qc.drain_fd >= 0 { qc.drain_fd } else { hc_socks[qc.sock].fd as i32 };
}

// Scratch buffers (single-threaded worker loop; lazily allocated on first QUIC activity)
var q_rx_batch: u8[>..<] = [];                  // 16 x 16384 recvmmsg batch (lazily allocated only when QUIC active)
var q_rx_peers: u8[384] = [0; 384];             // 16 x 24 peer addresses
var q_rx_locals: u8[384] = [0; 384];            // 16 x 24 local PKTINFO addresses (wildcard sockets)
var q_rx_lens: i32[16] = [0; 16];
var q_tx_batch: u8[>..] = [];                   // packed contiguous UDP GSO / sendmmsg batch (<= 64800 B)
var q_tx_offs: i32[54] = [0; 54];               // byte offset of each packet in q_tx_batch
var q_tx_peers: u8[1296] = [0; 1296];           // 54 x 24 peer addresses
var q_tx_locals: u8[1296] = [0; 1296];          // 54 x 24 local PKTINFO addresses (wildcard sockets)
var q_tx_lens: i32[54] = [0; 54];
var q_tx_bytes: i32 = 0;
var q_tx_fd: i32 = -1;
var q_tx_n: i32 = 0;
var q_tx_has_pkt: bool = false;
var q_tx_batching: bool = false;
var q_gso_ok: bool = true;
var q_ptbuf: u8[>..] = [];
var q_txpkt: u8[>..] = [];
var q_txpl: u8[>..] = [];
var q_dgram: u8[>..] = [];
var q_req_tls = Req {};

fn q_ensure_bufs() {
    zero_grow(q_tx_batch, 64800);
    zero_grow(q_ptbuf, 65536);
    zero_grow(q_txpkt, 16384);
    zero_grow(q_txpl, 16384);
    zero_grow(q_dgram, 16384);
}

fn q_tx_flush_batch() {
    var n: i32 = q_tx_n;
    if n > Q_TX_MAX { n = Q_TX_MAX; }
    if n <= 0 || q_tx_fd < 0 { q_tx_n = 0; q_tx_bytes = 0; q_tx_fd = -1; q_tx_has_pkt = false; return; }
    let use_pkt = q_tx_has_pkt;
    if n == 1 {
        let off: i64 = q_tx_offs[0];
        let len: i64 = q_tx_lens[0];
        if use_pkt {
            let _ = sio_sendto_pkt(q_tx_fd, q_tx_batch[off..off + len], q_tx_peers[..24], q_tx_locals[..24]);
        } else {
            let _ = sio_sendto(q_tx_fd, q_tx_batch[off..off + len], q_tx_peers[..24]);
        }
    } else {
        var sent: i32 = 0;
        while sent < n {
            // Fast path: Linux UDP_SEGMENT (UDP GSO) for contiguous same-peer uniform-size runs (k >= 2, <= 64800 B).
            // Because q_tx_batch packs packets contiguously with zero padding, ANY seg_sz sends zero-copy!
            if q_gso_ok && sent + 1 < n {
                let seg_sz = q_tx_lens[sent];
                let p0: i64 = (sent as i64) * 24;
                let same_l1 = !use_pkt || pf_eq(q_tx_locals[p0..p0 + 24], q_tx_locals[p0 + 24..p0 + 48]);
                if seg_sz > 0 && seg_sz <= (Q_MAX_MTU as i32) && q_tx_lens[sent + 1] > 0 && q_tx_lens[sent + 1] <= seg_sz
                    && pf_eq(q_tx_peers[p0..p0 + 24], q_tx_peers[p0 + 24..p0 + 48]) && same_l1 {
                    var k: i32 = 1;
                    var total: i64 = seg_sz;
                    while sent + k < n && k < Q_TX_MAX {
                        let dl = q_tx_lens[sent + k];
                        let pj: i64 = ((sent + k) as i64) * 24;
                        if dl <= 0 || dl > seg_sz || total + dl > 64800 || !pf_eq(q_tx_peers[p0..p0 + 24], q_tx_peers[pj..pj + 24]) { break; }
                        if use_pkt && !pf_eq(q_tx_locals[p0..p0 + 24], q_tx_locals[pj..pj + 24]) { break; }
                        total += dl;
                        k++;
                        if dl < seg_sz { break; }  // short trailing segment terminates a GSO train
                    }
                    if k >= 2 {
                        let boff: i64 = q_tx_offs[sent];
                        let gr = if use_pkt { sio_send_gso_pkt(q_tx_fd, q_tx_batch[boff..boff + total], seg_sz, q_tx_peers[p0..p0 + 24], q_tx_locals[p0..p0 + 24]) }
                                 else { sio_send_gso(q_tx_fd, q_tx_batch[boff..boff + total], seg_sz, q_tx_peers[p0..p0 + 24]) };
                        if gr >= 0 {
                            sent += k;
                            continue;
                        }
                        if gr == -E_AGAIN { break; }
                        if gr == -5 || gr == -22 || gr == -38 || gr == -92 || gr == -95 {
                            // EIO / EINVAL / ENOSYS / ENOPROTOOPT / EOPNOTSUPP: permanently disable GSO and fall back.
                            q_gso_ok = false;
                        }
                    }
                }
            }
            let rem = n - sent;
            let m = if rem > 32 { 32 } else { rem };
            let poff: i64 = (sent as i64) * 24;
            let r = if use_pkt { sio_sendmmsg_pkt(q_tx_fd, q_tx_batch[..], q_tx_offs[sent..], q_tx_peers[poff..], q_tx_locals[poff..], q_tx_lens[sent..], m) }
                    else { sio_sendmmsg(q_tx_fd, q_tx_batch[..], q_tx_offs[sent..], q_tx_peers[poff..], q_tx_lens[sent..], m) };
            if r == -E_AGAIN { break; }
            if r <= 0 {
                // Skip one failing destination (e.g., EPERM/ENETUNREACH) without dropping other peers' packets.
                sent++;
            } else {
                sent += r;
                if r < m { sent++; }
            }
        }
    }
    q_tx_n = 0;
    q_tx_bytes = 0;
    q_tx_fd = -1;
    q_tx_has_pkt = false;
}

fn q_tx_enqueue(fd: i32, data: const u8[:], peer: const u8[:], local: const u8[:]) {
    if fd < 0 || data.len <= 0 { return; }
    let has_l = local.len >= 24 && local[0] != 0;
    if data.len > 64800 {
        q_tx_flush_batch();
        if has_l { let _ = sio_sendto_pkt(fd, data, peer, local); }
        else { let _ = sio_sendto(fd, data, peer); }
        return;
    }
    if q_tx_n > 0 && (q_tx_fd != fd || q_tx_has_pkt != has_l || q_tx_n >= Q_TX_MAX || (q_tx_bytes as i64) + data.len > 64800) {
        q_tx_flush_batch();
    }
    q_tx_fd = fd;
    q_tx_has_pkt = has_l;
    let i = q_tx_n as i64;
    let off = q_tx_bytes as i64;
    q_tx_batch[off..off + data.len].move_from(data);
    q_tx_offs[i] = q_tx_bytes;
    q_tx_peers[i * 24..i * 24 + 24].move_from(peer[..24]);
    if has_l { q_tx_locals[i * 24..i * 24 + 24].move_from(local[..24]); }
    q_tx_lens[i] = data.len as i32;
    q_tx_bytes += data.len as i32;
    q_tx_n++;
    if q_tx_n >= Q_TX_MAX || q_tx_bytes >= 64800 { q_tx_flush_batch(); }
}

fn q_next_gen(g: u32[>..<]&, idx: i64) -> u32 {
    while g.len <= idx { g.push(0); }
    g[idx] = g[idx] + 1;
    return g[idx];
}

fn q_peer_eq(a: const u8[24], b: const u8[24]) -> bool {
    for k in 24 { if a[k] != b[k] { return false; } }
    return true;
}

fn q_peer_ip_eq(a: const u8[24], b: const u8[24]) -> bool {
    if a[0] != b[0] { return false; }
    let n = if a[0] == 6 { 16 } else { 4 };
    for k in n { if a[4 + k] != b[4 + k] { return false; } }
    return true;
}

fn q_unpack_peer(qc: QConn&, pa: const u8[24]) {
    for k in 24 { qc.peer_raw[k] = pa[k]; }
    qc.pfam = pa[0];
    qc.peer_port = ((pa[2] as i64) << 8) | pa[3];
    if qc.pfam == 4 {
        qc.peer = ((pa[4] as u32) << 24) | ((pa[5] as u32) << 16) | ((pa[6] as u32) << 8) | pa[7];
        for k in 16 { qc.peer6[k] = 0; }
    } else if qc.pfam == 6 {
        qc.peer = 0;
        for k in 16 { qc.peer6[k] = pa[4 + k]; }
    }
}

fn q_post(qi: i64) {
    if qi < 0 || qi >= q_conns.items.len || !q_conns.items[qi].live { return; }
    if q_conns.items[qi].posted { return; }
    q_conns.items[qi].posted = true;
    q_posted.push(QPost { qi: qi, gen: q_conns.items[qi].gen });
}

fn q_post_next(qi: i64) {
    if qi < 0 || qi >= q_conns.items.len || !q_conns.items[qi].live { return; }
    if q_conns.items[qi].posted_next { return; }
    q_conns.items[qi].posted_next = true;
    q_next_posted.push(QPost { qi: qi, gen: q_conns.items[qi].gen });
}

fn q_has_immediate() -> bool { return q_posted.len > 0; }
fn q_pending() -> bool { return q_posted.len > 0 || q_next_posted.len > 0; }

fn q_promote_next() {
    if q_next_posted.len == 0 || q_next_tick == ht_ticks { return; }
    q_next_tick = ht_ticks;
    for p in q_next_posted {
        if p.qi >= 0 && p.qi < q_conns.items.len && q_conns.items[p.qi].live && q_conns.items[p.qi].gen == p.gen {
            q_conns.items[p.qi].posted_next = false;
            q_post(p.qi);
        }
    }
    q_next_posted.clear();
}

// ---- CID Hash Table ----
inline fn q_cid_bucket(key: u64) -> i64 {
    return (hash_u64(key) % Q_CID_HT_SIZE) as i64;
}

fn q_cid_add(cid: const u8[:], qi: i64) {
    if cid.len < 8 { return; }
    let key = q_cid_u64(cid);
    if key == 0 { return; }
    let b = q_cid_bucket(key);
    let n = q_cid_nodes.alloc_index(QCidNode { key: key, qc: qi, next: q_cid_ht[b] });
    q_cid_ht[b] = n;
}

fn q_cid_del(cid: const u8[:], qi: i64) {
    if cid.len < 8 { return; }
    let key = q_cid_u64(cid);
    if key == 0 { return; }
    let b = q_cid_bucket(key);
    var prev: i64 = -1;
    var cur = q_cid_ht[b];
    while cur >= 0 {
        let nx = q_cid_nodes.items[cur].next;
        if q_cid_nodes.items[cur].key == key && q_cid_nodes.items[cur].qc == qi {
            if prev < 0 { q_cid_ht[b] = nx; } else { q_cid_nodes.items[prev].next = nx; }
            q_cid_nodes.free(cur);
            return;
        }
        prev = cur;
        cur = nx;
    }
}

fn q_cid_find(cid: const u8[:]) -> i64 {
    if cid.len != 8 { return -1; }
    let key = q_cid_u64(cid);
    if key == 0 { return -1; }
    let b = q_cid_bucket(key);
    var cur = q_cid_ht[b];
    while cur >= 0 {
        let cn = q_cid_nodes.items[cur];
        if cn.key == key && cn.qc >= 0 && q_conns.items[cn.qc].live { return cn.qc; }
        cur = cn.next;
    }
    return -1;
}

// Hash-indexed lookup for retransmitted Client Initials carrying original DCID (not our generated SCID).
var q_odcid_ht: i64[256] = [-1; 256];
var q_odcid_nodes = slot_pool<QCidNode> {};

inline fn q_odcid_bucket(key: u64) -> i64 { return (hash_u64(key) & 255) as i64; }

fn q_odcid_add(dcid: const u8[:], qi: i64) {
    if dcid.len < 8 { return; }
    let key = q_cid_u64(dcid[..8]);
    let b = q_odcid_bucket(key);
    let n = q_odcid_nodes.alloc_index(QCidNode { key: key, qc: qi, next: q_odcid_ht[b] });
    q_odcid_ht[b] = n;
}

fn q_odcid_del(dcid: const u8[:], qi: i64) {
    if dcid.len < 8 { return; }
    let key = q_cid_u64(dcid[..8]);
    let b = q_odcid_bucket(key);
    var prev: i64 = -1;
    var cur = q_odcid_ht[b];
    while cur >= 0 {
        let nx = q_odcid_nodes.items[cur].next;
        if q_odcid_nodes.items[cur].key == key && q_odcid_nodes.items[cur].qc == qi {
            if prev < 0 { q_odcid_ht[b] = nx; } else { q_odcid_nodes.items[prev].next = nx; }
            q_odcid_nodes.free(cur);
            return;
        }
        prev = cur;
        cur = nx;
    }
}

fn q_find_by_odcid(pa: const u8[24], dcid: const u8[:]) -> i64 {
    if dcid.len < 8 { return -1; }
    let key = q_cid_u64(dcid[..8]);
    let b = q_odcid_bucket(key);
    var cur = q_odcid_ht[b];
    while cur >= 0 {
        let cn = q_odcid_nodes.items[cur];
        if cn.key == key && cn.qc >= 0 {
            let qc .= q_conns.items[cn.qc];
            if qc.live && !qc.hs_done && q_peer_eq(qc.peer_raw, pa) {
                if qc.orig_dcid_len == dcid.len && qc.orig_dcid[..dcid.len] == dcid { return cn.qc; }
                if qc.has_retry_scid && qc.retry_scid_len == dcid.len && qc.retry_scid[..dcid.len] == dcid { return cn.qc; }
            }
        }
        cur = cn.next;
    }
    return -1;
}

// ---- Span helpers (OOO reassembly + lost TX ranges) ----
fn q_free_spans(head: i64&) {
    var cur = head;
    while cur >= 0 {
        let nx = q_spans.items[cur].next;
        if q_spans.items[cur].buf_cap > 0 { hn_free_run(q_spans.items[cur].buf_off, q_spans.items[cur].buf_cap); }
        q_spans.free(cur);
        cur = nx;
    }
    head = -1;
}

fn q_rb_append(rb_off: i64&, rb_cap: i64&, rb_pos: i64&, rb_len: i64&, src: const u8[:]) {
    if src.len == 0 { return; }
    if rb_pos > 0 && rb_len + src.len > rb_cap {
        let rem = rb_len - rb_pos;
        if rem > 0 { hn_mem.items[rb_off..rb_off + rem].move_from(hn_mem.items[rb_off + rb_pos..rb_off + rb_len]); }
        rb_pos = 0; rb_len = rem;
    }
    if rb_len + src.len > rb_cap { hn_grow(rb_off, rb_cap, rb_len + src.len); }
    hn_mem.items[rb_off + rb_len..rb_off + rb_len + src.len].move_from(src);
    rb_len += src.len;
}

fn q_ooo_feed(rx_off: u64&, rb_off: i64&, rb_cap: i64&, rb_pos: i64&, rb_len: i64&,
              ooo_head: i64&, ooo_n: i32&, max_spans: i32, max_bytes: i64, off: u64, data: const u8[:]) -> bool {
    if data.len == 0 { return true; }
    let end = off + (data.len as u64);
    if end <= rx_off { return true; }
    if off <= rx_off {
        let skip = (rx_off - off) as i64;
        q_rb_append(rb_off, rb_cap, rb_pos, rb_len, data[skip..]);
        rx_off = end;
        // Drain any contiguous spans from ooo_head
        while ooo_head >= 0 {
            let sp = q_spans.items[ooo_head];
            if sp.off > rx_off { break; }
            let nx = sp.next;
            let spend = sp.off + (sp.len as u64);
            if spend > rx_off {
                let sskip = (rx_off - sp.off) as i64;
                let take = sp.len - sskip;
                if rb_pos > 0 && rb_len + take > rb_cap {
                    let rem = rb_len - rb_pos;
                    if rem > 0 { hn_mem.items[rb_off..rb_off + rem].move_from(hn_mem.items[rb_off + rb_pos..rb_off + rb_len]); }
                    rb_pos = 0; rb_len = rem;
                }
                if rb_len + take > rb_cap { hn_grow(rb_off, rb_cap, rb_len + take); }
                hn_mem.items[rb_off + rb_len..rb_off + rb_len + take].move_from(
                    hn_mem.items[sp.buf_off + sskip..sp.buf_off + sp.len]);
                rb_len += take;
                rx_off = spend;
            }
            if sp.buf_cap > 0 { hn_free_run(sp.buf_off, sp.buf_cap); }
            q_spans.free(ooo_head);
            ooo_head = nx;
            ooo_n--;
        }
        return true;
    }
    // Two-pass sorted multi-segment insertion: deduplicate overlaps without dropping non-overlapping tails.
    var total_bytes: i64 = 0;
    var add_bytes: i64 = 0;
    var add_spans: i32 = 0;
    var cur_off = off;
    var scan = ooo_head;
    while scan >= 0 {
        let sp = q_spans.items[scan];
        total_bytes += sp.len;
        let sp_end = sp.off + (sp.len as u64);
        if cur_off < end && sp_end > cur_off {
            if sp.off > cur_off {
                let seg_end = if sp.off < end { sp.off } else { end };
                add_bytes += (seg_end - cur_off) as i64;
                add_spans++;
            }
            cur_off = sp_end;
        }
        scan = sp.next;
    }
    if cur_off < end {
        add_bytes += (end - cur_off) as i64;
        add_spans++;
    }
    if add_spans == 0 { return true; }
    if ooo_n + add_spans > max_spans || total_bytes + add_bytes > max_bytes { return false; }
    cur_off = off;
    var prev: i64 = -1;
    var cur = ooo_head;
    while cur >= 0 && cur_off < end {
        let sp = q_spans.items[cur];
        let sp_end = sp.off + (sp.len as u64);
        if sp_end <= cur_off {
            prev = cur;
            cur = sp.next;
            continue;
        }
        if sp.off > cur_off {
            let seg_end = if sp.off < end { sp.off } else { end };
            let sstart = (cur_off - off) as i64;
            let slen = (seg_end - cur_off) as i64;
            var bo: i64 = 0; var bc: i64 = 0;
            hn_grow(bo, bc, slen);
            hn_mem.items[bo..bo + slen].move_from(data[sstart..sstart + slen]);
            let idx = q_spans.alloc_index(QSpan { off: cur_off, len: slen, buf_off: bo, buf_cap: bc, next: cur });
            if prev < 0 { ooo_head = idx; } else { q_spans.items[prev].next = idx; }
            prev = idx;
            ooo_n++;
        }
        if sp.off >= end || sp_end >= end {
            cur_off = end;
            break;
        }
        cur_off = sp_end;
        prev = cur;
        cur = sp.next;
    }
    if cur_off < end {
        let sstart = (cur_off - off) as i64;
        let slen = (end - cur_off) as i64;
        var bo: i64 = 0; var bc: i64 = 0;
        hn_grow(bo, bc, slen);
        hn_mem.items[bo..bo + slen].move_from(data[sstart..sstart + slen]);
        let idx = q_spans.alloc_index(QSpan { off: cur_off, len: slen, buf_off: bo, buf_cap: bc, next: cur });
        if prev < 0 { ooo_head = idx; } else { q_spans.items[prev].next = idx; }
        ooo_n++;
    }
    return true;
}

fn q_lost_push(head: i64&, off: u64, len: i64, fin: bool) {
    let idx = q_spans.alloc_index(QSpan { off: off, len: len, fin: fin, next: -1 });
    if head < 0 { head = idx; return; }
    var cur = head;
    while q_spans.items[cur].next >= 0 { cur = q_spans.items[cur].next; }
    q_spans.items[cur].next = idx;
}

// ---- ACK range tracking per packet number space ----
fn q_ack_seen(sp: QSpace&, pn: u64) -> bool {
    for k in sp.rx_nr {
        if pn >= sp.rx_ranges[k].lo && pn <= sp.rx_ranges[k].hi { return true; }
        if pn > sp.rx_ranges[k].hi { return false; }
    }
    return false;
}

fn q_ack_record(sp: QSpace&, pn: u64, ack_eliciting: bool) {
    if (pn as i64) > sp.largest_rx {
        sp.largest_rx = pn as i64;
        sp.largest_rx_ms = ht_mono;
    }
    if ack_eliciting { sp.need_ack = true; }
    // Insert into descending sorted disjoint ranges
    var pos: i32 = 0;
    while pos < sp.rx_nr {
        let r = sp.rx_ranges[pos];
        if pn >= r.lo && pn <= r.hi { return; }
        if pn == r.hi + 1 {
            sp.rx_ranges[pos].hi = pn;
            // Merge with predecessor if now adjacent
            if pos > 0 && sp.rx_ranges[pos - 1].lo == pn + 1 {
                sp.rx_ranges[pos - 1].lo = sp.rx_ranges[pos].lo;
                for j in (pos + 1)..sp.rx_nr { sp.rx_ranges[j - 1] = sp.rx_ranges[j]; }
                sp.rx_nr--;
            }
            return;
        }
        if pn + 1 == r.lo {
            sp.rx_ranges[pos].lo = pn;
            if pos + 1 < sp.rx_nr && sp.rx_ranges[pos + 1].hi + 1 == pn {
                sp.rx_ranges[pos].lo = sp.rx_ranges[pos + 1].lo;
                for j in (pos + 2)..sp.rx_nr { sp.rx_ranges[j - 1] = sp.rx_ranges[j]; }
                sp.rx_nr--;
            }
            return;
        }
        if pn > r.hi { break; }
        pos++;
    }
    if sp.rx_nr < Q_MAX_ACK_RANGES {
        var j = sp.rx_nr;
        while j > pos { sp.rx_ranges[j] = sp.rx_ranges[j - 1]; j--; }
        sp.rx_ranges[pos] = QAckRange { lo: pn, hi: pn };
        sp.rx_nr++;
    } else if pos < Q_MAX_ACK_RANGES {
        var j = Q_MAX_ACK_RANGES - 1;
        while j > pos { sp.rx_ranges[j] = sp.rx_ranges[j - 1]; j--; }
        sp.rx_ranges[pos] = QAckRange { lo: pn, hi: pn };
    }
}

fn q_write_ack(out: u8[:], pos: i64&, sp: QSpace&) -> bool {
    if sp.rx_nr == 0 { return false; }
    let r0 = sp.rx_ranges[0];
    let delay_us = if ht_mono > sp.largest_rx_ms { ((ht_mono - sp.largest_rx_ms) as u64) * 1000 } else { 0 };
    let ack_delay = delay_us >> 3;         // ack_delay_exponent = 3
    let first_range = r0.hi - r0.lo;
    var nr = sp.rx_nr;
    // Check space conservatively
    if pos + 32 + (nr as i64) * 16 > out.len { nr = 1; }
    if pos + 32 > out.len { return false; }
    pos = q_vi_put(out, pos, QF_ACK);
    pos = q_vi_put(out, pos, r0.hi);
    pos = q_vi_put(out, pos, ack_delay);
    pos = q_vi_put(out, pos, (nr - 1) as u64);
    pos = q_vi_put(out, pos, first_range);
    var prev_lo = r0.lo;
    for k in 1..nr {
        let rk = sp.rx_ranges[k];
        let gap = prev_lo - rk.hi - 2;
        let rlen = rk.hi - rk.lo;
        pos = q_vi_put(out, pos, gap);
        pos = q_vi_put(out, pos, rlen);
        prev_lo = rk.lo;
    }
    return true;
}

// ---- Streams ----
checkfree inline fn q_st_bucket(qi: i64, sid: u64) -> i64 {
    return (hash_u64(((qi as! u64) * 0x9e3779b97f4a7c15) ^ sid) & 4095) as! i64;
}

inline fn q_st_ht_add(qi: i64, si: i64, sid: u64) {
    let b = q_st_bucket(qi, sid);
    q_streams.items[si].ht_next = q_st_ht[b];
    q_st_ht[b] = si;
}

inline fn q_st_ht_del(qi: i64, si: i64, sid: u64) {
    let b = q_st_bucket(qi, sid);
    var prev: i64 = -1;
    var cur = q_st_ht[b];
    while cur >= 0 {
        let nx = q_streams.items[cur].ht_next;
        if cur == si {
            if prev < 0 { q_st_ht[b] = nx; } else { q_streams.items[prev].ht_next = nx; }
            q_streams.items[si].ht_next = -1;
            return;
        }
        prev = cur;
        cur = nx;
    }
}

fn q_stream_find(qi: i64, sid: u64) -> i64 {
    var cur = q_st_ht[q_st_bucket(qi, sid)];
    while cur >= 0 {
        let st .= q_streams.items[cur];
        if st.qc == qi && st.id == sid { return cur; }
        cur = st.ht_next;
    }
    return -1;
}

inline fn q_txq_push(qi: i64, si: i64) {
    if si < 0 || !q_streams.items[si].live || q_streams.items[si].in_txq { return; }
    var qc .= q_conns.items[qi];
    var st .= q_streams.items[si];
    st.in_txq = true;
    st.txq_prev = qc.txq_tail;
    st.txq_next = -1;
    if qc.txq_tail >= 0 { q_streams.items[qc.txq_tail].txq_next = si; }
    else { qc.txq_head = si; }
    qc.txq_tail = si;
    qc.txq_n++;
}

inline fn q_txq_remove(qi: i64, si: i64) {
    if si < 0 || !q_streams.items[si].in_txq { return; }
    var qc .= q_conns.items[qi];
    var st .= q_streams.items[si];
    let pr = st.txq_prev;
    let nx = st.txq_next;
    if pr >= 0 { q_streams.items[pr].txq_next = nx; } else { qc.txq_head = nx; }
    if nx >= 0 { q_streams.items[nx].txq_prev = pr; } else { qc.txq_tail = pr; }
    st.txq_prev = -1;
    st.txq_next = -1;
    st.in_txq = false;
    if qc.txq_n > 0 { qc.txq_n--; }
}

inline fn q_stream_unpin_fc(st: QStream&) {
    if st.fc_ent >= 0 {
        let ei: i64 = st.fc_ent;
        if ei < fc_ents.len && fc_ents[ei].refcnt > 0 { fc_ents[ei].refcnt--; }
        st.fc_ent = -1;
    } else if st.fc_ent == -2 {
        st.fc_ent = -1;
    }
}

inline fn q_stream_copy_tx(st: QStream&, soff: u64, take: i64, dst: u8[:]) {
    if take <= 0 { return; }
    if st.fc_ent == -2 {
        let pos = soff as i64;
        dst[..take].move_from(st.tx_hdr[pos..pos + take]);
        return;
    }
    if st.fc_ent >= 0 {
        var pos = soff as i64;
        var rem = take;
        var dp: i64 = 0;
        let hl: i64 = st.fc_hlen;
        if pos < hl {
            var n1 = hl - pos;
            if n1 > rem { n1 = rem; }
            dst[..n1].move_from(st.tx_hdr[pos..pos + n1]);
            pos += n1;
            dp += n1;
            rem -= n1;
        }
        if rem > 0 {
            let foff = st.fc_off + (pos - hl);
            dst[dp..dp + rem].move_from(fc_data.items[foff..foff + rem]);
        }
        return;
    }
    let boff = (soff - st.tx_base) as i64;
    dst[..take].move_from(hn_mem.items[st.tx_off + boff..st.tx_off + boff + take]);
}

fn q_stream_created(qc: QConn&, sid: u64) -> bool {
    let snum = (sid >> 2) + 1;
    let kind = sid & 3;
    if kind == 0 { return snum <= qc.bidi_max_seen; }
    if kind == 2 { return snum <= qc.uni_max_seen; }
    if kind == 1 { return snum <= qc.srv_bidi_max_seen; }
    return snum <= qc.srv_uni_max_seen;
}

// Finds or implicitly opens a peer-accessible send stream for STOP_SENDING / MAX_STREAM_DATA (RFC 9000 §19.5, §19.10).
// Returns >=0 active stream slot, -1 already closed (ignore), -2 transport error (err_out populated).
fn q_find_or_open_send_stream(qi: i64, sid: u64, err_out: u64&) -> i64 {
    // Receive-only stream (client-initiated uni): server never sends on it.
    if (sid & 3) == 2 { err_out = QE_STREAM_STATE; return -2; }
    let ex = q_stream_find(qi, sid);
    if ex >= 0 { return ex; }
    if (sid & 1) != 0 {
        // Locally-initiated stream (server bidi/uni): must already have been created.
        if !q_stream_created(q_conns.items[qi], sid) { err_out = QE_STREAM_STATE; return -2; }
        return -1;
    }
    // Client-initiated bidirectional stream ((sid & 3) == 0).
    let snum = (sid >> 2) + 1;
    if snum > q_conns.items[qi].loc_max_bidi { err_out = QE_STREAM_LIMIT; return -2; }
    let max_seen = q_conns.items[qi].bidi_max_seen;
    if snum <= max_seen { return -1; }
    let need_new = (snum - max_seen) as i64;
    if hn_live + ml_live + ss_live + q_live + q_total_streams + need_new > ccf.worker_connections {
        q_drain(qi);
        hn_drain();
        if hn_live + ml_live + ss_live + q_live + q_total_streams + need_new > ccf.worker_connections {
            err_out = QE_INTERNAL; return -2;
        }
    }
    var si: i64 = -1;
    var k = max_seen + 1;
    while k <= snum {
        let ksi = q_stream_new(qi, (k - 1) << 2);
        if k == snum { si = ksi; }
        k++;
    }
    q_conns.items[qi].bidi_max_seen = snum;
    return si;
}

fn q_stream_new(qi: i64, sid: u64) -> i64 {
    var qc .= q_conns.items[qi];
    let is_uni = (sid & 2) != 0;
    let is_srv = (sid & 1) != 0;
    if is_srv {
        let snum = (sid >> 2) + 1;
        if is_uni { if snum > qc.srv_uni_max_seen { qc.srv_uni_max_seen = snum; } }
        else { if snum > qc.srv_bidi_max_seen { qc.srv_bidi_max_seen = snum; } }
    }
    var tx_lim: u64 = 0;
    if qc.peer_tp_ok {
        if is_uni { tx_lim = qc.peer_tp.init_max_stream_uni; }
        else if is_srv { tx_lim = qc.peer_tp.init_max_stream_bidi_remote; }
        else { tx_lim = qc.peer_tp.init_max_stream_bidi_local; }
    }
    let rx_win = qc.stream_buf_size;
    var si: i64 = 0;
    if q_st_free.len > 0 {
        si = q_st_free[q_st_free.len - 1];
        q_st_free.resize(q_st_free.len - 1);
        var s0 .= q_streams.items[si];
        s0.ht_next = -1; s0.txq_prev = -1; s0.txq_next = -1; s0.in_txq = false; s0.closed_app = false;
        s0.rx_off = 0; s0.rx_max_end = 0; s0.rx_consumed = 0;
        s0.rx_has_final = false; s0.rx_final = 0; s0.rx_fin = false; s0.rx_fin_delivered = false;
        s0.rx_reset = false; s0.rx_reset_code = 0;
        s0.rb_off = 0; s0.rb_cap = 0; s0.rb_pos = 0; s0.rb_len = 0;
        s0.ooo_head = -1; s0.ooo_n = 0;
        s0.need_max_data = false; s0.need_stop = false; s0.stop_sent = false; s0.stop_code = 0;
        s0.tx_off = 0; s0.tx_cap = 0; s0.tx_base = 0; s0.tx_sent = 0; s0.tx_end = 0;
        s0.tx_fin = false; s0.tx_fin_sent = false; s0.tx_reset = false; s0.need_reset = false; s0.tx_reset_code = 0;
        s0.tx_lost = -1; s0.tx_wait_write = false; s0.tx_inflight = 0; s0.tx_data_inflight = 0; s0.ack_mark = 0;
        s0.fc_ent = -1; s0.fc_hlen = 0; s0.fc_off = 0; s0.fc_len = 0;
        s0.h3s = -1; s0.uni_type = -1; s0.uni_got_type = false;
    } else {
        si = q_streams.alloc_index(QStream {});
    }
    var st .= q_streams.items[si];
    st.gen = q_next_gen(q_sgen, si);
    st.live = true;
    st.qc = qi;
    st.id = sid;
    st.rx_max = rx_win;
    st.rx_win_size = rx_win;
    st.tx_max = tx_lim;
    let old_h = qc.st_head;
    st.prev = -1;
    st.next = old_h;
    if old_h >= 0 { q_streams.items[old_h].prev = si; }
    qc.st_head = si;
    q_st_ht_add(qi, si, sid);
    qc.open_streams++;
    q_total_streams++;
    return si;
}

fn q_stream_open(qi: i64, sid: u64) -> i64 {
    let ex = q_stream_find(qi, sid);
    if ex >= 0 { return ex; }
    return q_stream_new(qi, sid);
}

fn q_stream_tx_lim(qi: i64) -> i64 {
    let lim = q_conns.items[qi].stream_buf_size as i64;
    return if lim < 16384 { 16384 } else { lim };
}

fn q_stream_room(qi: i64, si: i64) -> i64 {
    if si < 0 || !q_streams.items[si].live { return -32; }
    let st .= q_streams.items[si];
    if st.tx_reset || q_conns.items[qi].closing { return -32; }
    let lim = q_stream_tx_lim(qi);
    let used = (st.tx_end - st.tx_base) as i64;
    if used >= lim {
        q_streams.items[si].tx_wait_write = true;
        return -E_AGAIN;
    }
    return lim - used;
}

fn q_stream_write(qi: i64, si: i64, data: const u8[:], fin: bool) -> i64 {
    if si < 0 || !q_streams.items[si].live { return -32; }
    var st .= q_streams.items[si];
    if st.tx_reset || st.fc_ent != -1 || q_conns.items[qi].closing { return -32; }
    if fin && st.tx_end == 0 && st.tx_base == 0 && st.tx_cap == 0 && data.len > 0 && data.len <= 320 {
        st.tx_hdr[..data.len].move_from(data);
        st.fc_ent = -2;
        st.fc_hlen = data.len as! i32;
        st.tx_end = data.len as u64;
        st.tx_fin = true;
        q_txq_push(qi, si);
        q_post(qi);
        return data.len;
    }
    if data.len > 0 {
        let cur_len = (st.tx_end - st.tx_base) as i64;
        if cur_len + data.len > st.tx_cap { hn_grow(st.tx_off, st.tx_cap, cur_len + data.len); }
        hn_mem.items[st.tx_off + cur_len..st.tx_off + cur_len + data.len].move_from(data);
        st.tx_end += data.len as u64;
    }
    if fin { st.tx_fin = true; }
    q_txq_push(qi, si);
    q_post(qi);
    return data.len;
}

// Single-allocation 2-segment stream write (avoids double hn_grow on H3 fast-path headers + body).
fn q_stream_write2(qi: i64, si: i64, a: const u8[:], b: const u8[:], fin: bool) -> i64 {
    if si < 0 || !q_streams.items[si].live { return -32; }
    var st .= q_streams.items[si];
    if st.tx_reset || st.fc_ent != -1 || q_conns.items[qi].closing { return -32; }
    let total = a.len + b.len;
    if total > 0 {
        let cur_len = (st.tx_end - st.tx_base) as i64;
        if cur_len + total > st.tx_cap { hn_grow(st.tx_off, st.tx_cap, cur_len + total); }
        if a.len > 0 { hn_mem.items[st.tx_off + cur_len..st.tx_off + cur_len + a.len].move_from(a); }
        if b.len > 0 { hn_mem.items[st.tx_off + cur_len + a.len..st.tx_off + cur_len + total].move_from(b); }
        st.tx_end += total as u64;
    }
    if fin { st.tx_fin = true; }
    q_txq_push(qi, si);
    q_post(qi);
    return total;
}

// Zero-copy pinned FcEnt TX: stores H3 header prefix in st.tx_hdr and pins fc_ents[fc_ent] until ACKed (0 hn_mem alloc/copy).
fn q_stream_write_fc(qi: i64, si: i64, hdr: const u8[:], fc_ent: i64, fin: bool) -> i64 {
    if si < 0 || !q_streams.items[si].live { return -32; }
    var st .= q_streams.items[si];
    if st.tx_reset || q_conns.items[qi].closing { return -32; }
    if st.tx_end != 0 || st.tx_base != 0 || st.fc_ent != -1 || hdr.len > 320
        || fc_ent < 0 || fc_ent >= fc_ents.len || !fc_ents[fc_ent].live {
        return -1;
    }
    var fe .= fc_ents[fc_ent];
    fe.refcnt++;
    if hdr.len > 0 { st.tx_hdr[..hdr.len].move_from(hdr); }
    st.fc_ent = fc_ent as! i32;
    st.fc_hlen = hdr.len as! i32;
    st.fc_off = fe.off;
    st.fc_len = fe.st.size;
    let total = hdr.len + fe.st.size;
    st.tx_end = total as u64;
    if fin { st.tx_fin = true; }
    q_txq_push(qi, si);
    q_post(qi);
    return total;
}

fn q_stream_peek(si: i64) -> const u8[:] {
    let st .= q_streams.items[si];
    if st.rb_len <= st.rb_pos { return hn_mem.items[0..0]; }
    return hn_mem.items[st.rb_off + st.rb_pos..st.rb_off + st.rb_len];
}

fn q_credit_rx_conn(qi: i64, n: u64) {
    if n == 0 || qi < 0 || !q_conns.items[qi].live { return; }
    var qc .= q_conns.items[qi];
    qc.rx_data_consumed += n;
    if qc.closing { return; }
    let cwin = qc.stream_buf_size * 16;
    if qc.loc_max_data <= qc.rx_data_consumed || qc.loc_max_data - qc.rx_data_consumed <= cwin / 2 {
        qc.loc_max_data = qc.rx_data_consumed + cwin;
        qc.need_max_data = true;
        q_post(qi);
    }
}

fn q_closed_find(qc: QConn&, sid: u64) -> i32 {
    for k in 32 {
        if qc.closed_st[k].used && qc.closed_st[k].sid == sid { return k as i32; }
    }
    return -1;
}

fn q_closed_record(qc: QConn&, sid: u64, has_fin: bool, fin: u64, rmax: u64, rx_max: u64) {
    // Callers only record a stream once (either on GC from q_streams or on never-opened RESET_STREAM).
    let idx = qc.closed_pos;
    qc.closed_pos = (idx + 1) & 31;
    qc.closed_st[idx] = QClosedStream { sid: sid, fin: fin, rmax: rmax, rx_max: rx_max, has_fin: has_fin, used: true };
}

fn q_stream_consume(qi: i64, si: i64, n: i64) {
    if n <= 0 || si < 0 || !q_streams.items[si].live { return; }
    var st .= q_streams.items[si];
    st.rb_pos += n;
    if st.rb_pos >= st.rb_len { st.rb_pos = 0; st.rb_len = 0; }
    st.rx_consumed += n as u64;
    if !st.rx_has_final && !st.closed_app && !st.stop_sent && st.rx_max - st.rx_consumed <= st.rx_win_size / 2 {
        st.rx_max = st.rx_consumed + st.rx_win_size;
        st.need_max_data = true;
        q_txq_push(qi, si);
        q_post(qi);
    }
    q_credit_rx_conn(qi, n as u64);
}

fn q_stream_reset(qi: i64, si: i64, code: u64) {
    if si < 0 || !q_streams.items[si].live { return; }
    var st .= q_streams.items[si];
    if st.tx_reset { return; }
    st.tx_reset = true;
    st.need_reset = true;
    st.tx_reset_code = code;
    st.tx_end = st.tx_sent;
    q_stream_unpin_fc(st);
    q_free_spans(st.tx_lost);
    q_txq_push(qi, si);
    q_post(qi);
}

fn q_stream_stop(qi: i64, si: i64, code: u64) {
    if si < 0 || !q_streams.items[si].live { return; }
    var st .= q_streams.items[si];
    if st.stop_sent || st.rx_has_final { return; }
    st.stop_sent = true;
    st.need_stop = true;
    st.stop_code = code;
    q_txq_push(qi, si);
    q_post(qi);
}

fn q_stream_try_gc(qi: i64, si: i64) {
    if qi < 0 || !q_conns.items[qi].live || si < 0 || !q_streams.items[si].live { return; }
    let st .= q_streams.items[si];
    if !st.closed_app { return; }
    if !st.rx_has_final && !st.stop_sent { return; }
    if st.need_reset || st.need_stop || st.need_max_data || st.tx_lost >= 0 { return; }
    if st.tx_base != st.tx_end || (st.tx_fin && !st.tx_fin_sent && !st.tx_reset) { return; }
    if st.tx_inflight > 0 { return; }
    let sid = st.id;
    let has_fin = st.rx_has_final;
    let fin = st.rx_final;
    let rmax = st.rx_max_end;
    let rx_max = st.rx_max;
    let pr = st.prev;
    let nx = st.next;
    var qc .= q_conns.items[qi];
    q_closed_record(qc, sid, has_fin, fin, rmax, rx_max);
    q_txq_remove(qi, si);
    q_st_ht_del(qi, si, sid);
    if pr >= 0 { q_streams.items[pr].next = nx; } else { qc.st_head = nx; }
    if nx >= 0 { q_streams.items[nx].prev = pr; }
    var stw .= q_streams.items[si];
    q_stream_unpin_fc(stw);
    if stw.rb_cap > 0 { hn_free_run(stw.rb_off, stw.rb_cap); }
    if stw.tx_cap > 0 { hn_free_run(stw.tx_off, stw.tx_cap); }
    if stw.ooo_head >= 0 { q_free_spans(stw.ooo_head); }
    if stw.tx_lost >= 0 { q_free_spans(stw.tx_lost); }
    stw.prev = -1;
    stw.next = -1;
    stw.live = false;
    q_st_free.push(si);
}

fn q_stream_close(qi: i64, si: i64) {
    if si < 0 || !q_streams.items[si].live { return; }
    var st .= q_streams.items[si];
    if st.closed_app { return; }
    st.closed_app = true;
    st.h3s = -1;
    // Free receive buffer and credit any unread received bytes toward connection flow control
    if st.rb_cap > 0 { hn_free_run(st.rb_off, st.rb_cap); }
    st.rb_pos = 0; st.rb_len = 0;
    if st.ooo_head >= 0 { q_free_spans(st.ooo_head); st.ooo_n = 0; }
    var credit: u64 = 0;
    if st.rx_max_end > st.rx_consumed {
        credit = st.rx_max_end - st.rx_consumed;
        st.rx_consumed = st.rx_max_end;
    }
    let sid = st.id;
    let need_compact = st.tx_sent > st.tx_base || (st.tx_base == st.tx_end && (!st.tx_fin || st.tx_fin_sent || st.tx_reset));
    if credit > 0 { q_credit_rx_conn(qi, credit); }
    var qc .= q_conns.items[qi];
    if qc.open_streams > 0 { qc.open_streams--; q_total_streams--; }
    if (sid & 3) == 0 && !qc.closing {
        qc.bidi_closed++;
        let S .= hc_srvs[qc.srv];
        let want = qc.bidi_closed + (S.h3_streams as u64);
        if want > qc.loc_max_bidi {
            qc.loc_max_bidi = want;
            qc.need_max_bidi = true;
            q_post(qi);
        }
    }
    if need_compact { q_stream_compact(qi, si); }
}

// Advances st.tx_base past all acknowledged bytes, compacts st.tx buffer, and GCs finished streams.
fn q_stream_compact(qi: i64, si: i64) {
    if si < 0 || !q_streams.items[si].live { return; }
    var st .= q_streams.items[si];
    let tx_lim = q_stream_tx_lim(qi);
    let wake_min = if tx_lim / 4 < 16384 { tx_lim / 4 } else { 16384 };
    if st.tx_data_inflight == 0 && st.tx_lost < 0 {
        // O(1) fast path: all sent STREAM frames are ACKed (zero sent_head scan).
        if st.tx_sent > st.tx_base {
            let drop = (st.tx_sent - st.tx_base) as i64;
            let rem = (st.tx_end - st.tx_sent) as i64;
            if rem > 0 && st.fc_ent == -1 && st.tx_cap > 0 {
                hn_mem.items[st.tx_off..st.tx_off + rem].move_from(hn_mem.items[st.tx_off + drop..st.tx_off + drop + rem]);
            }
            st.tx_base = st.tx_sent;
            if st.tx_wait_write && tx_lim - rem >= wake_min && !st.closed_app {
                st.tx_wait_write = false;
                h3_on_writable(qi, si, st.id);
            }
        }
        if q_streams.items[si].live {
            var st2 .= q_streams.items[si];
            if st2.tx_base == st2.tx_end && st2.closed_app && (st2.tx_fin_sent || st2.tx_reset || !st2.tx_fin) && st2.tx_lost < 0 {
                q_stream_unpin_fc(st2);
                if st2.tx_cap > 0 { hn_free_run(st2.tx_off, st2.tx_cap); }
            }
            if st2.closed_app { q_stream_try_gc(qi, si); }
        }
        return;
    }
    // Closed app stream with data still in flight/lost: no more bytes will be written, so skip walk & memmove until drained.
    if st.closed_app { return; }
    // Open stream: defer mid-flight compaction unless writer is waiting or buffer is >= half full.
    if !st.tx_wait_write && ((st.tx_end - st.tx_base) as i64) < (tx_lim / 2) { return; }
    let sgen = st.gen;
    var min_off = st.tx_sent;
    // Check lost spans
    var sp = st.tx_lost;
    while sp >= 0 {
        if q_spans.items[sp].off < min_off { min_off = q_spans.items[sp].off; }
        sp = q_spans.items[sp].next;
    }
    // Check in-flight 1-RTT packets
    var p = q_conns.items[qi].sp[QL_APP].sent_head;
    while p >= 0 {
        let pk .= q_pkts.items[p];
        for j in pk.n_items {
            let it = q_pkt_item(pk, j);
            if it.kind == QI_STREAM && it.st == si && it.sgen == sgen {
                if it.off < min_off { min_off = it.off; }
            }
        }
        p = pk.next;
    }
    if min_off > st.tx_base {
        let drop = (min_off - st.tx_base) as i64;
        let rem = (st.tx_end - min_off) as i64;
        if rem > 0 && st.fc_ent == -1 && st.tx_cap > 0 {
            hn_mem.items[st.tx_off..st.tx_off + rem].move_from(hn_mem.items[st.tx_off + drop..st.tx_off + drop + rem]);
        }
        st.tx_base = min_off;
        if st.tx_wait_write && tx_lim - rem >= wake_min && !st.closed_app {
            st.tx_wait_write = false;
            h3_on_writable(qi, si, st.id);
        }
    }
}

// ---- Connection teardown ----
fn q_free_space(sp: QSpace&) {
    var p = sp.sent_head;
    while p >= 0 {
        let nx = q_pkts.items[p].next;
        q_pkt_free(p);
        p = nx;
    }
    sp.sent_head = -1; sp.sent_tail = -1;
    hn_free_run(sp.crx_rb_off, sp.crx_rb_cap);
    q_free_spans(sp.crx_ooo);
    hn_free_run(sp.ctx_off, sp.ctx_cap);
    q_free_spans(sp.ctx_lost);
}

fn q_destroy_conn(qi: i64) {
    if qi < 0 || qi >= q_conns.items.len || !q_conns.items[qi].live { return; }
    // Mark closing before notifying H3 so h3_stream_closed skips sending frames on a dying connection
    q_conns.items[qi].closing = true;
    if q_conns.items[qi].h3 >= 0 { h3_on_close(qi); }
    var qc .= q_conns.items[qi];
    if !qc.live { return; }
    qc.live = false;
    q_cid_del(qc.scid[..], qi);
    if qc.has_alt_scid { q_cid_del(qc.alt_scid[..], qi); }
    if qc.has_retry_scid && !(qc.retry_scid_len == 8 && qc.retry_scid[..8] == qc.scid[..]) {
        q_cid_del(qc.retry_scid[..qc.retry_scid_len], qi);
    }
    if qc.odcid_indexed {
        qc.odcid_indexed = false;
        if qc.orig_dcid_len >= 8 { q_odcid_del(qc.orig_dcid[..qc.orig_dcid_len], qi); }
        if qc.has_retry_scid && qc.retry_scid_len >= 8 { q_odcid_del(qc.retry_scid[..qc.retry_scid_len], qi); }
    }
    // Free all streams
    var si = qc.st_head;
    while si >= 0 {
        let nx = q_streams.items[si].next;
        var st .= q_streams.items[si];
        let sid = st.id;
        q_txq_remove(qi, si);
        q_st_ht_del(qi, si, sid);
        q_stream_unpin_fc(st);
        if !st.closed_app && qc.open_streams > 0 { qc.open_streams--; q_total_streams--; }
        if st.rb_cap > 0 { hn_free_run(st.rb_off, st.rb_cap); }
        if st.tx_cap > 0 { hn_free_run(st.tx_off, st.tx_cap); }
        if st.ooo_head >= 0 { q_free_spans(st.ooo_head); }
        if st.tx_lost >= 0 { q_free_spans(st.tx_lost); }
        st.prev = -1;
        st.next = -1;
        st.live = false;
        q_st_free.push(si);
        si = nx;
    }
    qc.st_head = -1;
    qc.txq_head = -1;
    qc.txq_tail = -1;
    qc.txq_n = 0;
    for l in 3 {
        q_free_space(qc.sp[l]);
        q_key_free(qc.rx_keys[l]);
        q_key_free(qc.tx_keys[l]);
    }
    q_key_free(qc.rx_app_prev);
    q_key_free(qc.rx_app_next);
    q_compat_free(qc.compat_hs);
    q_compat_free(qc.compat_app);
    if qc.ssl != 0 {
        tl_conn_done(qc.ssl);
        tl_free(qc.ssl);
        qc.ssl = 0;
    }
    if qc.drain_fd >= 0 {
        if q_tx_n > 0 && q_tx_fd == qc.drain_fd { q_tx_flush_batch(); }
        if q_ep >= 0 { io_epoll_ctl(q_ep, 2, qc.drain_fd, 0, 0); }
        io_close(qc.drain_fd);
        qc.drain_fd = -1;
    }
    q_live--;
    q_conns.free(qi);
}

fn q_has_pending_tx(qi: i64) -> bool {
    let qc .= q_conns.items[qi];
    if qc.txq_head >= 0 || qc.sp[QL_APP].sent_head >= 0 || qc.sp[QL_HS].sent_head >= 0 || qc.sp[QL_INIT].sent_head >= 0 {
        return true;
    }
    var si = qc.st_head;
    while si >= 0 {
        let st .= q_streams.items[si];
        if !st.tx_reset && (st.tx_base < st.tx_end || st.tx_lost >= 0 || (st.tx_fin && !st.tx_fin_sent)) {
            return true;
        }
        si = st.next;
    }
    return false;
}

fn q_try_finish_drain(qi: i64) {
    if qi < 0 || qi >= q_conns.items.len { return; }
    let qc .= q_conns.items[qi];
    if !qc.live || !qc.draining || qc.closing || qc.active_reqs > 0 { return; }
    if q_has_pending_tx(qi) { return; }
    q_close_conn(qi, false, QE_NO_ERROR);
    if q_conns.items[qi].live {
        q_conns.items[qi].close_at = ht_mono + 50;
        q_update_timer(qi);
    }
}

fn q_close_conn_msg(qi: i64, app: bool, err: u64, msg: const u8[:]) {
    if qi < 0 || qi >= q_conns.items.len || !q_conns.items[qi].live { return; }
    var qc .= q_conns.items[qi];
    if qc.closing { return; }
    qc.closing = true;
    qc.close_app = app;
    qc.close_err = err;
    qc.close_lvl = if qc.app_keys_ready && qc.hs_done { QL_APP } else if qc.hs_keys_ready && !app { QL_HS } else { QL_INIT };
    qc.close_at = ht_mono + 300;
    var n = msg.len;
    if n > 32 { n = 32; }
    qc.close_reason_len = n as i32;
    if n > 0 { qc.close_reason[..n].move_from(msg[..n]); }
    q_post(qi);
}

fn q_close_conn(qi: i64, app: bool, err: u64) { q_close_conn_msg(qi, app, err, ""); }

// ---- TLS Handshake & Secret Extraction ----
fn q_ht_hello(qi: i64) {
    var qc .= q_conns.items[qi];
    var host: u8[>..] = [];
    let k = tl_sni(qc.ssl, host);
    if k > 1 { tls_hello_done(qc.ssl, k as i32); return; }
    var srv = hc_addrs[qc.addr].def_srv;
    if k == 1 && host.len > 0 {
        var hl: i64 = 0;
        var port: i64 = 0;
        if hp_validate_host(host, hl, port) {
            var low: u8[>..] = [];
            for ch in host[..hl] { low.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
            var re: u64 = 0;
            let s = hx_find_server(qc.addr, low, re);
            if s >= 0 {
                srv = s;
                qc.srv = s;
                qc.ssl_srv = s;
                qc.ssl_re = re;
                let ti = hs_srv_tls(s);
                if tl_confs[ti].ctx != 0 { tls_set_ctx(qc.ssl, tl_confs[ti].ctx); qc.ssl_tc = ti; }
            }
        }
    }
    if tl_confs[hs_srv_tls(srv)].reject == 1 {
        qc.ssl_rejected = true;
        tls_hello_done(qc.ssl, 112);
        return;
    }
    var ext_tmp: u8[>..] = [];
    if tls_hello_ext(qc.ssl, 0x39, ext_tmp) == 0 {
        tls_hello_done(qc.ssl, 109);   // missing_extension (RFC 9001 §8.2)
        return;
    }
    ext_tmp.clear();
    if tls_hello_ext(qc.ssl, 16, ext_tmp) == 0 {
        tls_hello_done(qc.ssl, 120);   // no_application_protocol (RFC 9001 §8.1)
        return;
    }
    let S .= hc_srvs[srv];
    if !S.h3_on && !S.h3_hq {
        tls_hello_done(qc.ssl, 120);
        return;
    }
    var alpn_buf: u8[>..<] = [];
    if S.h3_on { alpn_buf.append("\x02h3"); }
    if S.h3_hq { alpn_buf.append("\x0ahq-interop"); }
    tls_conn_alpn(qc.ssl, alpn_buf[..], 1);
    tl_hello(qc.ssl, qc.ssl_t0);
    to_kick(tl_confs[qc.ssl_tc].ctx);
    tls_hello_done(qc.ssl, 0);
}

fn q_ht_cert(qi: i64) {
    var qc .= q_conns.items[qi];
    let srv = if qc.ssl_srv >= 0 { qc.ssl_srv } else { hc_addrs[qc.addr].def_srv };
    let ti = qc.ssl_tc;
    let T = tl_confs[ti];
    // Create a temporary Conn only for evaluating certificate path variables (e.g. $ssl_server_name)
    let fci = hn_conn_alloc();
    var fc .= hn_conns.items[fci];
    fc.fd = -1;
    fc.ssl = qc.ssl;
    fc.ssl_srv = qc.ssl_srv;
    fc.ssl_re = qc.ssl_re;
    fc.addr = qc.addr;
    fc.sock = qc.sock;
    fc.peer = qc.peer; fc.peer_port = qc.peer_port; fc.pfam = qc.pfam; fc.peer6 = qc.peer6;
    fc.laddr = qc.laddr; fc.laddr6 = qc.laddr6; fc.lport = qc.lport; fc.lfam = qc.lfam; fc.has_local = true;
    var tr = q_req_tls;
    tr.conn = fci;
    tr.srv = srv;
    tr.loc = hc_srvs[srv].loc;
    tr.logged = true;
    var ok = true;
    for k in T.certs_n {
        var cp: u8[>..<] = [];
        http_eval_cv(tr, tl_cvs[T.cv_start + 2 * k], cp);
        var kp: u8[>..<] = [];
        http_eval_cv(tr, tl_cvs[T.cv_start + 2 * k + 1], kp);
        var cpath: u8[>..] = [];
        tl_path(cpath, cp);
        var kpath: u8[>..] = [];
        tl_path(kpath, kp);
        var e: u8[>..] = [];
        if !tl_conn_cert(qc.ssl, ti, cpath, kpath, e) {
            tls_errors(e);
            elog(L_ERR, e);
            ok = false;
            break;
        }
    }
    hn_free_run(fc.ab_off, fc.ab_cap);
    fc.ssl = 0;
    fc.st = CS_FREE;
    hn_conn_free(fci);
    tls_cert_done(qc.ssl, if ok { 1 } else { 0 });
}

fn q_pull_secrets(qi: i64) -> bool {
    var qc .= q_conns.items[qi];
    var sec: u8[48] = [0; 48];
    var cid = tls_quic_secret(qc.ssl, 0, sec[..]);
    if cid > 0 {
        let hlen = if cid == 2 { 48 } else { 32 };
        if !q_key_init(qc.rx_keys[QL_HS], cid, 0, sec[..hlen])
            || !q_compat_set_secret(qc.compat_hs, cid, sec[..hlen]) {
            tl_zero(sec[..]);
            return false;
        }
        qc.hs_keys_ready = true;
    }
    cid = tls_quic_secret(qc.ssl, 1, sec[..]);
    if cid > 0 {
        let hlen = if cid == 2 { 48 } else { 32 };
        if !q_key_init(qc.tx_keys[QL_HS], cid, 1, sec[..hlen]) { tl_zero(sec[..]); return false; }
        qc.hs_keys_ready = true;
    }
    cid = tls_quic_secret(qc.ssl, 2, sec[..]);
    if cid > 0 {
        let hlen = if cid == 2 { 48 } else { 32 };
        if !q_key_init(qc.rx_keys[QL_APP], cid, 0, sec[..hlen])
            || !q_compat_set_secret(qc.compat_app, cid, sec[..hlen]) {
            tl_zero(sec[..]);
            return false;
        }
        let _ = q_key_update(qc.rx_keys[QL_APP], 0, qc.rx_app_next);
        qc.app_keys_ready = true;
    }
    cid = tls_quic_secret(qc.ssl, 3, sec[..]);
    if cid > 0 {
        let hlen = if cid == 2 { 48 } else { 32 };
        if !q_key_init(qc.tx_keys[QL_APP], cid, 1, sec[..hlen]) { tl_zero(sec[..]); return false; }
        qc.app_keys_ready = true;
    }
    tl_zero(sec[..]);
    return true;
}

fn q_drain_tls_out(qi: i64) {
    var qc .= q_conns.items[qi];
    loop {
        var lvl: i32 = 0;
        var chunk: u8[>..] = [];
        if tls_quic_take(qc.ssl, lvl, chunk) == 0 { break; }
        let li = if lvl == 0 { QL_INIT } else if lvl == 2 { QL_HS } else { QL_APP };
        var sp .= qc.sp[li];
        if sp.ctx_len + chunk.len > sp.ctx_cap { hn_grow(sp.ctx_off, sp.ctx_cap, sp.ctx_len + chunk.len); }
        hn_mem.items[sp.ctx_off + sp.ctx_len..sp.ctx_off + sp.ctx_len + chunk.len].move_from(chunk[..]);
        sp.ctx_len += chunk.len;
    }
}

fn q_check_tls_alert(qi: i64) -> bool {
    var qc .= q_conns.items[qi];
    var alvl: i32 = 0;
    let al = tls_quic_alert(qc.ssl, alvl);
    if al <= 0 { return false; }
    qc.closing = true;
    qc.close_app = false;
    qc.close_err = QE_CRYPTO_BASE + (al as u64);
    qc.close_lvl = if alvl == 0 { QL_INIT } else if alvl == 2 && qc.hs_keys_ready { QL_HS } else if qc.app_keys_ready { QL_APP } else { QL_INIT };
    qc.close_at = ht_mono + 200;
    q_post(qi);
    return true;
}

fn q_drive_tls(qi: i64) {
    var qc .= q_conns.items[qi];
    if qc.closing || qc.ssl == 0 { return; }
    // Feed any contiguous received CRYPTO bytes at each level
    for li in 3 {
        var sp .= qc.sp[li];
        let avail = sp.crx_rb_len - sp.crx_rb_pos;
        if avail <= 0 { continue; }
        if li == QL_APP && qc.hs_done {
            // RFC 9001 §6: unexpected post-handshake client CRYPTO (e.g. TLS KeyUpdate)
            sp.crx_rb_pos = 0; sp.crx_rb_len = 0;
            q_close_conn(qi, false, QE_CRYPTO_BASE + 10);
            return;
        }
        if li == QL_HS && !qc.compat_hs.ready { continue; }
        if li == QL_APP && !qc.compat_app.ready { continue; }
        let ok = if li == QL_INIT {
            q_compat_feed(qc.ssl, QL_INIT, qc.compat_hs, hn_mem.items[sp.crx_rb_off + sp.crx_rb_pos..sp.crx_rb_off + sp.crx_rb_len])
        } else if li == QL_HS {
            q_compat_feed(qc.ssl, QL_HS, qc.compat_hs, hn_mem.items[sp.crx_rb_off + sp.crx_rb_pos..sp.crx_rb_off + sp.crx_rb_len])
        } else {
            q_compat_feed(qc.ssl, QL_APP, qc.compat_app, hn_mem.items[sp.crx_rb_off + sp.crx_rb_pos..sp.crx_rb_off + sp.crx_rb_len])
        };
        sp.crx_rb_pos = 0; sp.crx_rb_len = 0;
        if !ok { q_close_conn(qi, false, QE_INTERNAL); return; }
    }
    if !qc.hs_done {
        loop {
            var r: i32 = 1;
            if qc.ssl_ocspw {
                if to_pending(qc.ssl) { return; }
                qc.ssl_ocspw = false;
            } else {
                r = tls_handshake(qc.ssl);
                if !q_pull_secrets(qi) { q_close_conn(qi, false, QE_INTERNAL); return; }
                q_drain_tls_out(qi);
                if r == 1 {
                    tl_sync_sessions(qc.ssl, qc.ssl_t0);
                    let v = to_validate(qc.ssl, qc.ssl_tc, 3, qi, qc.gen);
                    if v == 0 { qc.ssl_ocspw = true; return; }
                    if v < 0 {
                        tls_clear_errors();
                        q_close_conn(qi, false, QE_CRYPTO_BASE + 42);
                        return;
                    }
                }
            }
            if r == 1 {
                // Mandatory peer QUIC transport parameters (RFC 9001 §8.2, RFC 9000 §7.3)
                var ptp: u8[>..] = [];
                if tls_quic_peer_tp(qc.ssl, ptp) == 0 || !q_tp_decode(ptp[..], qc.peer_tp) {
                    q_close_conn(qi, false, QE_TP_ERROR);
                    return;
                }
                if !qc.peer_tp.has_init_scid || qc.peer_tp.init_scid_len != qc.dcid_len
                    || (qc.dcid_len > 0 && qc.peer_tp.init_scid[..qc.dcid_len] != qc.dcid[..qc.dcid_len]) {
                    q_close_conn(qi, false, QE_TP_ERROR);
                    return;
                }
                qc.peer_tp_ok = true;
                qc.tx_max_data = qc.peer_tp.init_max_data;
                if qc.peer_tp.max_idle_timeout > 0 && (qc.peer_tp.max_idle_timeout as i64) < qc.idle_ms {
                    qc.idle_ms = qc.peer_tp.max_idle_timeout as i64;
                }
                var alpn: u8[>..] = [];
                tls_alpn(qc.ssl, alpn);
                if alpn.len == 0 {
                    q_close_conn(qi, false, QE_CRYPTO_BASE + 120);
                    return;
                }
                qc.alpn_hq = alpn[..] == "hq-interop";
                qc.hs_done = true;
                qc.hs_confirmed = true;
                qc.addr_validated = true;
                qc.need_hs_done = true;
                if qc.odcid_indexed {
                    qc.odcid_indexed = false;
                    if qc.orig_dcid_len >= 8 { q_odcid_del(qc.orig_dcid[..qc.orig_dcid_len], qi); }
                    if qc.has_retry_scid && qc.retry_scid_len >= 8 { q_odcid_del(qc.retry_scid[..qc.retry_scid_len], qi); }
                }
                // Generate alternate server CID for connection migration
                if tls_rand(qc.alt_scid[..]) != 0 && tls_rand(qc.ncid_token[..]) != 0 {
                    if q_cid_u64(qc.alt_scid[..]) == 0 { qc.alt_scid[0] = 1; }
                    qc.has_alt_scid = true;
                    q_cid_add(qc.alt_scid[..], qi);
                    qc.need_ncid = true;
                }
                if hc_srvs[qc.srv].q_retry { qc.need_new_token = true; }
                if tls_quic_native() == 0 {
                    // Trigger OpenSSL post-handshake NewSessionTicket emission into q_out (level 3)
                    var dummy: u8[1] = [0; 1];
                    let _ = tls_read(qc.ssl, dummy[..]);
                }
                tl_sync_sessions(qc.ssl, qc.ssl_t0);
                q_drain_tls_out(qi);
                // Open HTTP/3 session
                if !qc.h3_opened {
                    qc.h3_opened = true;
                    h3_on_open(qi);
                }
                q_post(qi);
                break;
            }
            if r == -3 { q_ht_hello(qi); continue; }
            if r == -6 { q_ht_cert(qi); continue; }
            if r == -1 || r == -2 {
                // Need more CRYPTO bytes from peer
                if q_check_tls_alert(qi) { return; }
                q_post(qi);
                break;
            }
            // Handshake error
            if q_check_tls_alert(qi) { return; }
            tls_clear_errors();
            q_close_conn(qi, false, QE_CRYPTO_BASE + 40);
            return;
        }
    }
}

// Resumes a QUIC connection whose client certificate OCSP check finished asynchronously.
fn q_ocsp_resume(qi: i64, gen: u32) {
    if qi < 0 || qi >= q_conns.items.len { return; }
    let qc .= q_conns.items[qi];
    if !qc.live || qc.closing || qc.gen != gen || !qc.ssl_ocspw { return; }
    q_drive_tls(qi);
}

// ---- RFC 9002 ACK & Loss Processing ----
fn q_on_ack(qi: i64, li: i64, largest: u64, ack_delay_raw: u64, ranges: const QAckRange[:]) {
    var qc .= q_conns.items[qi];
    var sp .= qc.sp[li];
    let in_flight_before = qc.in_flight;
    var newly_acked_bytes: i64 = 0;
    var largest_newly_acked_ms: i64 = -1;
    var max_acked_ms: i64 = -1;
    q_ack_st.clear();
    q_ack_gen++;
    if q_ack_gen == 0 {
        for i in q_streams.items.len { q_streams.items[i].ack_mark = 0; }
        q_ack_gen = 1;
    }
    let single_range = ranges.len == 1;
    let r0_lo = if single_range { ranges[0].lo } else { 0 };
    let r0_hi = if single_range { ranges[0].hi } else { 0 };
    var prev: i64 = -1;
    var cur = sp.sent_head;
    while cur >= 0 {
        let pk .= q_pkts.items[cur];
        if pk.pn > largest { break; }
        let nx = pk.next;
        var hit = false;
        if single_range {
            hit = pk.pn >= r0_lo && pk.pn <= r0_hi;
        } else {
            for r in ranges {
                if pk.pn >= r.lo && pk.pn <= r.hi { hit = true; break; }
            }
        }
        if hit {
            if prev < 0 { sp.sent_head = nx; } else { q_pkts.items[prev].next = nx; }
            if sp.sent_tail == cur { sp.sent_tail = prev; }
            if pk.in_flight {
                qc.in_flight -= pk.bytes;
                if qc.in_flight < 0 { qc.in_flight = 0; }
                newly_acked_bytes += pk.bytes;
                if pk.sent_ms > max_acked_ms { max_acked_ms = pk.sent_ms; }
            }
            if pk.pn == largest && pk.ack_eliciting { largest_newly_acked_ms = pk.sent_ms; }
            if (pk.pn as i64) > sp.largest_acked { sp.largest_acked = pk.pn as i64; }
            if li == QL_APP && (pk.pn as i64) == qc.mtu_probe_pn {
                if qc.mtu_probe > qc.mtu { qc.mtu = qc.mtu_probe; }
                qc.mtu_probe = 0;
                qc.mtu_probe_pn = -1;
                qc.mtu_step++;
                if qc.mtu_step >= 4 || (qc.peer_tp_ok && qc.mtu >= (qc.peer_tp.max_udp_payload as i64)) {
                    qc.mtu_done = true;
                }
            }
            for j in pk.n_items {
                let it = q_pkt_item(pk, j);
                if (it.kind == QI_STREAM || it.kind == QI_RESET || it.kind == QI_STOP || it.kind == QI_MAX_SDATA)
                    && it.st >= 0 && q_streams.items[it.st].live && q_streams.items[it.st].gen == it.sgen {
                    var st_ref .= q_streams.items[it.st];
                    if st_ref.tx_inflight > 0 { st_ref.tx_inflight--; }
                    if it.kind == QI_STREAM && st_ref.tx_data_inflight > 0 { st_ref.tx_data_inflight--; }
                    if st_ref.ack_mark != q_ack_gen {
                        st_ref.ack_mark = q_ack_gen;
                        q_ack_st.push(it.st);
                    }
                }
            }
            q_pkt_free(cur);
            cur = nx;
            continue;
        }
        prev = cur;
        cur = nx;
    }
    if largest_newly_acked_ms >= 0 {
        var rtt = ht_mono - largest_newly_acked_ms;
        if rtt < 1 { rtt = 1; }
        if !qc.has_rtt {
            qc.has_rtt = true;
            qc.min_rtt_ms = rtt;
            qc.srtt_ms = rtt;
            qc.rttvar_ms = rtt / 2;
        } else {
            if rtt < qc.min_rtt_ms { qc.min_rtt_ms = rtt; }
            let exp = if qc.peer_tp_ok { qc.peer_tp.ack_delay_exp } else { 3 };
            let mad = if qc.peer_tp_ok { qc.peer_tp.max_ack_delay as i64 } else { 25 };
            var ad_ms = mad;
            if exp <= 20 && ack_delay_raw <= (((mad as u64) * 1000) >> exp) {
                ad_ms = ((ack_delay_raw << exp) / 1000) as i64;
            }
            var adj = rtt;
            if adj >= qc.min_rtt_ms + ad_ms { adj -= ad_ms; }
            let diff = if qc.srtt_ms > adj { qc.srtt_ms - adj } else { adj - qc.srtt_ms };
            qc.rttvar_ms = (3 * qc.rttvar_ms + diff) / 4;
            qc.srtt_ms = (7 * qc.srtt_ms + adj) / 8;
        }
        qc.pto_count = 0;
    }
    // Detect lost packets (packet threshold = 3 or time threshold = max(9/8 * max(srtt, latest), 1ms))
    // before growing cwnd so loss-triggering ACKs enter congestion recovery first (RFC 9002 §7.3.2).
    q_detect_lost(qi, li);
    if newly_acked_bytes > 0 && max_acked_ms > qc.cong_rec_start && in_flight_before * 2 >= qc.cwnd {
        if qc.cwnd < qc.ssthresh {
            qc.cwnd += newly_acked_bytes;
        } else {
            qc.cwnd += (qc.mtu * newly_acked_bytes) / qc.cwnd;
        }
        if qc.cwnd > 4194304 { qc.cwnd = 4194304; }
    }
    // Compact TX buffers of newly acked streams
    for k in q_ack_st.len { q_stream_compact(qi, q_ack_st[k]); }
    q_try_finish_drain(qi);
    q_post(qi);
}

fn q_requeue_pkt(qi: i64, pk: QPkt&) {
    var qc .= q_conns.items[qi];
    for j in pk.n_items {
        let it = q_pkt_item(pk, j);
        if it.kind == QI_CRYPTO {
            q_lost_push(qc.sp[it.lvl as i64].ctx_lost, it.off, it.len, false);
        } else if it.kind == QI_STREAM {
            if it.st >= 0 && q_streams.items[it.st].live && q_streams.items[it.st].gen == it.sgen && !q_streams.items[it.st].tx_reset {
                q_lost_push(q_streams.items[it.st].tx_lost, it.off, it.len, it.fin);
                q_txq_push(qi, it.st);
            }
        } else if it.kind == QI_HS_DONE { qc.need_hs_done = true; }
        else if it.kind == QI_RESET {
            if it.st >= 0 && q_streams.items[it.st].live && q_streams.items[it.st].gen == it.sgen {
                q_streams.items[it.st].need_reset = true;
                q_txq_push(qi, it.st);
            }
        } else if it.kind == QI_STOP {
            if it.st >= 0 && q_streams.items[it.st].live && q_streams.items[it.st].gen == it.sgen {
                q_streams.items[it.st].need_stop = true;
                q_txq_push(qi, it.st);
            }
        } else if it.kind == QI_MAX_DATA { qc.need_max_data = true; }
        else if it.kind == QI_MAX_SDATA {
            if it.st >= 0 && q_streams.items[it.st].live && q_streams.items[it.st].gen == it.sgen {
                q_streams.items[it.st].need_max_data = true;
                q_txq_push(qi, it.st);
            }
        } else if it.kind == QI_MAX_BIDI { qc.need_max_bidi = true; }
        else if it.kind == QI_NCID { qc.need_ncid = true; }
        else if it.kind == QI_NEW_TOKEN { qc.need_new_token = true; }
        else if it.kind == QI_PATH_CHAL { if qc.mig_active { qc.need_path_chal = true; } }
    }
}

fn q_detect_lost(qi: i64, li: i64) {
    var qc .= q_conns.items[qi];
    var sp .= qc.sp[li];
    sp.loss_time = 0;
    if sp.largest_acked < 0 { return; }
    var loss_delay = (qc.srtt_ms * 9) / 8;
    if loss_delay < 10 { loss_delay = 10; }
    let lost_before = ht_mono - loss_delay;
    var lost_any = false;
    var newest_lost_ms: i64 = 0;
    var prev: i64 = -1;
    var cur = sp.sent_head;
    while cur >= 0 {
        let nx = q_pkts.items[cur].next;
        var pk .= q_pkts.items[cur];
        if (pk.pn as i64) > sp.largest_acked { break; }
        if (pk.pn as i64) + 3 <= sp.largest_acked || pk.sent_ms <= lost_before {
            if prev < 0 { sp.sent_head = nx; } else { q_pkts.items[prev].next = nx; }
            if sp.sent_tail == cur { sp.sent_tail = prev; }
            if pk.in_flight {
                qc.in_flight -= pk.bytes;
                if qc.in_flight < 0 { qc.in_flight = 0; }
            }
            // RFC 8899 / RFC 9000 §14.4: loss of a PMTUD probe ends probing without reducing cwnd.
            if li == QL_APP && (pk.pn as i64) == qc.mtu_probe_pn {
                qc.mtu_probe = 0;
                qc.mtu_probe_pn = -1;
                qc.mtu_done = true;
                q_pkt_free(cur);
                cur = nx;
                continue;
            }
            if pk.sent_ms > newest_lost_ms { newest_lost_ms = pk.sent_ms; }
            for j in pk.n_items {
                let it = q_pkt_item(pk, j);
                if (it.kind == QI_STREAM || it.kind == QI_RESET || it.kind == QI_STOP || it.kind == QI_MAX_SDATA)
                    && it.st >= 0 && q_streams.items[it.st].live && q_streams.items[it.st].gen == it.sgen {
                    var st_ref .= q_streams.items[it.st];
                    if st_ref.tx_inflight > 0 { st_ref.tx_inflight--; }
                    if it.kind == QI_STREAM && st_ref.tx_data_inflight > 0 { st_ref.tx_data_inflight--; }
                }
            }
            q_requeue_pkt(qi, pk);
            for j in pk.n_items {
                let it = q_pkt_item(pk, j);
                if (it.kind == QI_STREAM || it.kind == QI_RESET || it.kind == QI_STOP || it.kind == QI_MAX_SDATA)
                    && it.st >= 0 && q_streams.items[it.st].live && q_streams.items[it.st].gen == it.sgen
                    && q_streams.items[it.st].closed_app && q_streams.items[it.st].tx_inflight == 0 {
                    q_stream_compact(qi, it.st);
                }
            }
            q_pkt_free(cur);
            lost_any = true;
            cur = nx;
            continue;
        }
        let lt = pk.sent_ms + loss_delay;
        if sp.loss_time == 0 || lt < sp.loss_time { sp.loss_time = lt; }
        prev = cur;
        cur = nx;
    }
    if lost_any && newest_lost_ms > qc.cong_rec_start {
        qc.cong_rec_start = ht_mono;
        qc.ssthresh = qc.cwnd / 2;
        if qc.ssthresh < 2 * qc.mtu { qc.ssthresh = 2 * qc.mtu; }
        qc.cwnd = qc.ssthresh;
    }
}

// ---- Incoming Frame Parsing (RFC 9000 §19) ----
fn q_process_frames(qi: i64, li: i64, pt: const u8[:], pa: const u8[24], dgram_len: i64, ack_eliciting: bool&) -> bool {
    if pt.len == 0 { q_close_conn(qi, false, QE_PROTOCOL); return false; }
    var pos: i64 = 0;
    ack_eliciting = false;
    var non_probing = false;
    var saw_crypto = false;
    while pos < pt.len {
        var ftype: u64 = 0;
        if !q_vi_dec(pt, pos, ftype) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
        if ftype == QF_PADDING {
            while pos < pt.len && pt[pos] == 0 { pos++; }
            continue;
        }
        if ftype == QF_PING {
            ack_eliciting = true; non_probing = true;
            continue;
        }
        if ftype == QF_ACK || ftype == QF_ACK_ECN {
            var largest: u64 = 0; var delay: u64 = 0; var rcnt: u64 = 0; var frange: u64 = 0;
            if !q_vi_dec(pt, pos, largest) || !q_vi_dec(pt, pos, delay) || !q_vi_dec(pt, pos, rcnt) || !q_vi_dec(pt, pos, frange) {
                q_close_conn(qi, false, QE_FRAME_ENC); return false;
            }
            if largest >= q_conns.items[qi].sp[li].next_pn { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            if frange > largest { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            q_rx_ack_ranges.clear();
            var lo = largest - frange;
            q_rx_ack_ranges.push(QAckRange { lo: lo, hi: largest });
            var cur_lo = lo;
            var k: u64 = 0;
            while k < rcnt {
                var gap: u64 = 0; var rlen: u64 = 0;
                if !q_vi_dec(pt, pos, gap) || !q_vi_dec(pt, pos, rlen) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
                if cur_lo < gap + 2 { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
                let rhi = cur_lo - gap - 2;
                if rlen > rhi { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
                let rlo = rhi - rlen;
                if q_rx_ack_ranges.len < 32 { q_rx_ack_ranges.push(QAckRange { lo: rlo, hi: rhi }); }
                cur_lo = rlo;
                k++;
            }
            if ftype == QF_ACK_ECN {
                var e1: u64 = 0; var e2: u64 = 0; var e3: u64 = 0;
                if !q_vi_dec(pt, pos, e1) || !q_vi_dec(pt, pos, e2) || !q_vi_dec(pt, pos, e3) {
                    q_close_conn(qi, false, QE_FRAME_ENC); return false;
                }
            }
            q_on_ack(qi, li, largest, delay, q_rx_ack_ranges[..]);
            continue;
        }
        if ftype == QF_CRYPTO {
            ack_eliciting = true; non_probing = true;
            var off: u64 = 0; var clen: u64 = 0;
            if !q_vi_dec(pt, pos, off) || !q_vi_dec(pt, pos, clen) || clen > ((pt.len - pos) as u64) {
                q_close_conn(qi, false, QE_FRAME_ENC); return false;
            }
            if li == QL_APP && q_conns.items[qi].hs_done {
                q_close_conn(qi, false, QE_CRYPTO_BASE + 10); return false;
            }
            if off > Q_MAX_CRYPTO_OFF || clen > Q_MAX_CRYPTO_OFF - off {
                q_close_conn(qi, false, QE_CRYPTO_BUF_EXCEEDED); return false;
            }
            var sp .= q_conns.items[qi].sp[li];
            if !q_ooo_feed(sp.crx_off, sp.crx_rb_off, sp.crx_rb_cap, sp.crx_rb_pos, sp.crx_rb_len,
                           sp.crx_ooo, sp.crx_ooo_n, Q_MAX_CRYPTO_OOO_SPANS, Q_MAX_CRYPTO_OFF as i64, off, pt[pos..pos + (clen as i64)]) {
                q_close_conn(qi, false, QE_CRYPTO_BUF_EXCEEDED); return false;
            }
            pos += clen as i64;
            saw_crypto = true;
            continue;
        }
        if ftype >= 0x08 && ftype <= 0x0f {
            // STREAM frame (only valid in 1-RTT)
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            let has_fin = (ftype & 1) != 0;
            let has_len = (ftype & 2) != 0;
            let has_off = (ftype & 4) != 0;
            var sid: u64 = 0; var off: u64 = 0; var slen: u64 = 0;
            if !q_vi_dec(pt, pos, sid) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            if has_off { if !q_vi_dec(pt, pos, off) { q_close_conn(qi, false, QE_FRAME_ENC); return false; } }
            if has_len {
                if !q_vi_dec(pt, pos, slen) || slen > ((pt.len - pos) as u64) {
                    q_close_conn(qi, false, QE_FRAME_ENC); return false;
                }
            } else {
                slen = (pt.len - pos) as u64;
            }
            let data = pt[pos..pos + (slen as i64)];
            pos += slen as i64;
            // Peer cannot send data on server-initiated streams (server opens no bidi streams, and server uni is send-only)
            if (sid & 1) != 0 { q_close_conn(qi, false, QE_STREAM_STATE); return false; }
            if slen > ((1 as u64) << 62) - off { q_close_conn(qi, false, QE_FINAL_SIZE); return false; }
            let end = off + slen;
            let is_uni = (sid & 2) != 0;
            let snum = (sid >> 2) + 1;
            let max_seen = if is_uni { q_conns.items[qi].uni_max_seen } else { q_conns.items[qi].bidi_max_seen };
            var si: i64 = if snum <= max_seen { q_stream_find(qi, sid) } else { -1 };
            if si < 0 {
                // Check stream limits for client-initiated streams
                if !is_uni && snum > q_conns.items[qi].loc_max_bidi { q_close_conn(qi, false, QE_STREAM_LIMIT); return false; }
                if is_uni && snum > q_conns.items[qi].loc_max_uni { q_close_conn(qi, false, QE_STREAM_LIMIT); return false; }
                if snum <= max_seen {
                    // Stream was already opened and closed/GC'd: check tombstone ring or ignore late/duplicate frame
                    let ti = q_closed_find(q_conns.items[qi], sid);
                    if ti >= 0 {
                        var ts .= q_conns.items[qi].closed_st[ti];
                        if end > ts.rx_max { q_close_conn(qi, false, QE_FLOW_CONTROL); return false; }
                        if ts.has_fin && (end > ts.fin || (has_fin && end != ts.fin)) {
                            q_close_conn(qi, false, QE_FINAL_SIZE); return false;
                        }
                        if has_fin && end < ts.rmax { q_close_conn(qi, false, QE_FINAL_SIZE); return false; }
                        if has_fin { ts.has_fin = true; ts.fin = end; }
                        if end > ts.rmax {
                            let delta = end - ts.rmax;
                            ts.rmax = end;
                            q_conns.items[qi].rx_data_total += delta;
                            if q_conns.items[qi].rx_data_total > q_conns.items[qi].loc_max_data {
                                q_close_conn(qi, false, QE_FLOW_CONTROL); return false;
                            }
                            q_credit_rx_conn(qi, delta);
                        }
                    }
                    continue;
                }
                // RFC 9000 §2.1: implicitly open all lower-numbered streams of the same type up to snum
                let need_new = (snum - max_seen) as i64;
                if hn_live + ml_live + ss_live + q_live + q_total_streams + need_new > ccf.worker_connections {
                    q_drain(qi);
                    hn_drain();
                    if hn_live + ml_live + ss_live + q_live + q_total_streams + need_new > ccf.worker_connections {
                        q_close_conn(qi, false, QE_INTERNAL); return false;
                    }
                }
                var k = max_seen + 1;
                while k <= snum {
                    let ksid = ((k - 1) << 2) | (if is_uni { 2 } else { 0 });
                    let ksi = q_stream_new(qi, ksid);
                    if k == snum { si = ksi; }
                    k++;
                }
                if is_uni { q_conns.items[qi].uni_max_seen = snum; } else { q_conns.items[qi].bidi_max_seen = snum; }
            }
            var st .= q_streams.items[si];
            // Final-size & flow-control checks (RFC 9000 §4.5, quic_final_size.t)
            if end > st.rx_max { q_close_conn(qi, false, QE_FLOW_CONTROL); return false; }
            if st.rx_has_final {
                if end > st.rx_final || (has_fin && end != st.rx_final) {
                    q_close_conn(qi, false, QE_FINAL_SIZE); return false;
                }
            }
            if has_fin {
                if end < st.rx_max_end { q_close_conn(qi, false, QE_FINAL_SIZE); return false; }
                st.rx_has_final = true;
                st.rx_final = end;
            }
            var discarded_delta: u64 = 0;
            if end > st.rx_max_end {
                let delta = end - st.rx_max_end;
                st.rx_max_end = end;
                q_conns.items[qi].rx_data_total += delta;
                if q_conns.items[qi].rx_data_total > q_conns.items[qi].loc_max_data {
                    q_close_conn(qi, false, QE_FLOW_CONTROL); return false;
                }
                if st.closed_app || st.rx_reset || st.stop_sent {
                    st.rx_consumed = st.rx_max_end;
                    discarded_delta = delta;
                }
            }
            if discarded_delta > 0 { q_credit_rx_conn(qi, discarded_delta); }
            if !st.closed_app && !st.rx_reset && !st.stop_sent {
                if off == 0 && has_fin && st.rx_off == 0 && st.rb_len == 0 && st.ooo_head < 0
                    && (sid & 3) == 0 && st.h3s < 0 && h3_fast_bidi_inline(qi, si, sid, data) {
                    if !q_conns.items[qi].live || q_conns.items[qi].closing { return false; }
                    if q_streams.items[si].live {
                        var st2 .= q_streams.items[si];
                        st2.rx_off = end;
                        st2.rx_fin = true;
                        st2.rx_fin_delivered = true;
                        st2.rx_consumed = end;
                    }
                    if end > 0 { q_credit_rx_conn(qi, end); }
                    q_stream_close(qi, si);
                    q_post(qi);
                    continue;
                }
                if !q_ooo_feed(st.rx_off, st.rb_off, st.rb_cap, st.rb_pos, st.rb_len,
                               st.ooo_head, st.ooo_n, Q_MAX_STREAM_OOO_SPANS, q_conns.items[qi].stream_buf_size as i64, off, data) {
                    q_close_conn(qi, false, QE_INTERNAL); return false;
                }
                if st.rx_has_final && st.rx_off >= st.rx_final { st.rx_fin = true; }
                if st.rb_len > st.rb_pos || (st.rx_fin && !st.rx_fin_delivered) {
                    let dfin = st.rx_fin;
                    if dfin { st.rx_fin_delivered = true; }
                    h3_on_stream_data(qi, si, sid, dfin);
                    if !q_conns.items[qi].live || q_conns.items[qi].closing { return false; }
                }
            } else if st.closed_app && st.rx_has_final {
                q_stream_try_gc(qi, si);
            }
            continue;
        }
        if ftype == QF_RESET_STREAM {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var sid: u64 = 0; var ecode: u64 = 0; var fsize: u64 = 0;
            if !q_vi_dec(pt, pos, sid) || !q_vi_dec(pt, pos, ecode) || !q_vi_dec(pt, pos, fsize) {
                q_close_conn(qi, false, QE_FRAME_ENC); return false;
            }
            if (sid & 1) != 0 { q_close_conn(qi, false, QE_STREAM_STATE); return false; }
            let is_uni = (sid & 2) != 0;
            let snum = (sid >> 2) + 1;
            if !is_uni && snum > q_conns.items[qi].loc_max_bidi { q_close_conn(qi, false, QE_STREAM_LIMIT); return false; }
            if is_uni && snum > q_conns.items[qi].loc_max_uni { q_close_conn(qi, false, QE_STREAM_LIMIT); return false; }
            let si = q_stream_find(qi, sid);
            if si < 0 {
                let max_seen = if is_uni { q_conns.items[qi].uni_max_seen } else { q_conns.items[qi].bidi_max_seen };
                if snum <= max_seen {
                    // Already opened and closed/GC'd: check tombstone ring or silently ignore evicted duplicate RESET_STREAM
                    let ti = q_closed_find(q_conns.items[qi], sid);
                    if ti >= 0 {
                        var ts .= q_conns.items[qi].closed_st[ti];
                        if fsize > ts.rx_max { q_close_conn(qi, false, QE_FLOW_CONTROL); return false; }
                        if ts.has_fin && fsize != ts.fin { q_close_conn(qi, false, QE_FINAL_SIZE); return false; }
                        if fsize < ts.rmax { q_close_conn(qi, false, QE_FINAL_SIZE); return false; }
                        if fsize > ts.rmax {
                            let delta = fsize - ts.rmax;
                            ts.rmax = fsize;
                            q_conns.items[qi].rx_data_total += delta;
                            if q_conns.items[qi].rx_data_total > q_conns.items[qi].loc_max_data {
                                q_close_conn(qi, false, QE_FLOW_CONTROL); return false;
                            }
                            q_credit_rx_conn(qi, delta);
                        }
                        ts.has_fin = true;
                        ts.fin = fsize;
                    }
                    continue;
                }
                // Never-opened valid client stream reset immediately (RFC 9000 §2.1 implicit open of skipped lower IDs)
                if fsize > q_conns.items[qi].stream_buf_size { q_close_conn(qi, false, QE_FLOW_CONTROL); return false; }
                if q_conns.items[qi].rx_data_total + fsize > q_conns.items[qi].loc_max_data {
                    q_close_conn(qi, false, QE_FLOW_CONTROL); return false;
                }
                let need_skip = (snum - max_seen - 1) as i64;
                if need_skip > 0 {
                    if hn_live + ml_live + ss_live + q_live + q_total_streams + need_skip > ccf.worker_connections {
                        q_drain(qi);
                        hn_drain();
                        if hn_live + ml_live + ss_live + q_live + q_total_streams + need_skip > ccf.worker_connections {
                            q_close_conn(qi, false, QE_INTERNAL); return false;
                        }
                    }
                    var k = max_seen + 1;
                    while k < snum {
                        let ksid = ((k - 1) << 2) | (if is_uni { 2 } else { 0 });
                        let _ = q_stream_new(qi, ksid);
                        k++;
                    }
                }
                var qc .= q_conns.items[qi];
                if is_uni { qc.uni_max_seen = snum; } else { qc.bidi_max_seen = snum; }
                qc.rx_data_total += fsize;
                q_closed_record(qc, sid, true, fsize, fsize, qc.stream_buf_size);
                if !is_uni {
                    qc.bidi_closed++;
                    let S .= hc_srvs[qc.srv];
                    let want = qc.bidi_closed + (S.h3_streams as u64);
                    if want > qc.loc_max_bidi {
                        qc.loc_max_bidi = want;
                        qc.need_max_bidi = true;
                        q_post(qi);
                    }
                }
                if fsize > 0 { q_credit_rx_conn(qi, fsize); }
                continue;
            }
            var st .= q_streams.items[si];
            if fsize > st.rx_max { q_close_conn(qi, false, QE_FLOW_CONTROL); return false; }
            if st.rx_has_final && fsize != st.rx_final { q_close_conn(qi, false, QE_FINAL_SIZE); return false; }
            if fsize < st.rx_max_end { q_close_conn(qi, false, QE_FINAL_SIZE); return false; }
            if fsize > st.rx_max_end {
                let delta = fsize - st.rx_max_end;
                st.rx_max_end = fsize;
                q_conns.items[qi].rx_data_total += delta;
                if q_conns.items[qi].rx_data_total > q_conns.items[qi].loc_max_data {
                    q_close_conn(qi, false, QE_FLOW_CONTROL); return false;
                }
            }
            st.rx_has_final = true;
            st.rx_final = fsize;
            st.rb_pos = 0; st.rb_len = 0;
            q_free_spans(st.ooo_head);
            st.ooo_n = 0;
            var credit: u64 = 0;
            if fsize > st.rx_consumed {
                credit = fsize - st.rx_consumed;
                st.rx_consumed = fsize;
            }
            if credit > 0 { q_credit_rx_conn(qi, credit); }
            if !st.rx_reset {
                st.rx_reset = true;
                st.rx_reset_code = ecode;
                if !st.closed_app {
                    h3_on_stream_reset(qi, si, sid, ecode);
                    if !q_conns.items[qi].live || q_conns.items[qi].closing { return false; }
                }
            }
            if q_streams.items[si].live && q_streams.items[si].closed_app { q_stream_try_gc(qi, si); }
            continue;
        }
        if ftype == QF_STOP_SENDING {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var sid: u64 = 0; var ecode: u64 = 0;
            if !q_vi_dec(pt, pos, sid) || !q_vi_dec(pt, pos, ecode) {
                q_close_conn(qi, false, QE_FRAME_ENC); return false;
            }
            var serr: u64 = 0;
            let si = q_find_or_open_send_stream(qi, sid, serr);
            if si == -2 { q_close_conn(qi, false, serr); return false; }
            if si < 0 { continue; }
            q_stream_reset(qi, si, ecode);
            if !q_streams.items[si].closed_app {
                h3_on_stop_sending(qi, si, sid, ecode);
                if !q_conns.items[qi].live || q_conns.items[qi].closing { return false; }
            }
            continue;
        }
        if ftype == QF_MAX_DATA {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var lim: u64 = 0;
            if !q_vi_dec(pt, pos, lim) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            if lim > q_conns.items[qi].tx_max_data {
                q_conns.items[qi].tx_max_data = lim;
                q_post(qi);
            }
            continue;
        }
        if ftype == QF_MAX_STREAM_DATA {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var sid: u64 = 0; var lim: u64 = 0;
            if !q_vi_dec(pt, pos, sid) || !q_vi_dec(pt, pos, lim) {
                q_close_conn(qi, false, QE_FRAME_ENC); return false;
            }
            var serr: u64 = 0;
            let si = q_find_or_open_send_stream(qi, sid, serr);
            if si == -2 { q_close_conn(qi, false, serr); return false; }
            if si < 0 { continue; }
            if lim > q_streams.items[si].tx_max {
                q_streams.items[si].tx_max = lim;
                if !q_streams.items[si].tx_reset && q_streams.items[si].tx_sent < q_streams.items[si].tx_end {
                    q_txq_push(qi, si);
                }
                q_post(qi);
            }
            continue;
        }
        if ftype == QF_MAX_STREAMS_BIDI || ftype == QF_MAX_STREAMS_UNI {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var lim: u64 = 0;
            if !q_vi_dec(pt, pos, lim) || lim > ((1 as u64) << 60) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            continue;
        }
        if ftype == QF_DATA_BLOCKED {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var v: u64 = 0;
            if !q_vi_dec(pt, pos, v) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            continue;
        }
        if ftype == QF_STREAMS_BLOCKED_BIDI || ftype == QF_STREAMS_BLOCKED_UNI {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var v: u64 = 0;
            if !q_vi_dec(pt, pos, v) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            if v > ((1 as u64) << 60) { q_close_conn(qi, false, QE_STREAM_LIMIT); return false; }
            continue;
        }
        if ftype == QF_STREAM_DATA_BLOCKED {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var sid: u64 = 0; var v: u64 = 0;
            if !q_vi_dec(pt, pos, sid) || !q_vi_dec(pt, pos, v) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            // RFC 9000 §19.13: peer cannot send data on a send-only (server-uni) or uncreated locally-initiated stream
            if (sid & 3) == 3 || ((sid & 1) != 0 && !q_stream_created(q_conns.items[qi], sid)) {
                q_close_conn(qi, false, QE_STREAM_STATE); return false;
            }
            continue;
        }
        if ftype == QF_NEW_CID {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true;
            var seq: u64 = 0; var ret: u64 = 0;
            if !q_vi_dec(pt, pos, seq) || !q_vi_dec(pt, pos, ret) || ret > seq || pos >= pt.len {
                q_close_conn(qi, false, QE_FRAME_ENC); return false;
            }
            if q_conns.items[qi].dcid_len == 0 { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            let clen = pt[pos] as i64;
            pos++;
            if clen < 1 || clen > 20 || pos + clen + 16 > pt.len {
                q_close_conn(qi, false, QE_FRAME_ENC); return false;
            }
            var qc .= q_conns.items[qi];
            qc.alt_dcid[..clen].move_from(pt[pos..pos + clen]);
            qc.alt_dcid_len = clen as i32;
            qc.has_alt_dcid = true;
            pos += clen + 16;
            continue;
        }
        if ftype == QF_RETIRE_CID {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true; non_probing = true;
            var seq: u64 = 0;
            if !q_vi_dec(pt, pos, seq) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            let max_seq: u64 = if q_conns.items[qi].has_alt_scid { 1 } else { 0 };
            if seq > max_seq { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            continue;
        }
        if ftype == QF_PATH_CHALLENGE {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true;
            if pos + 8 > pt.len { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            var qc .= q_conns.items[qi];
            qc.path_resp[..].move_from(pt[pos..pos + 8]);
            for k in 24 { qc.path_resp_peer[k] = pa[k]; }
            qc.path_resp_rx = dgram_len;
            qc.need_path_resp = true;
            q_post(qi);
            pos += 8;
            continue;
        }
        if ftype == QF_PATH_RESPONSE {
            if li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            ack_eliciting = true;
            if pos + 8 > pt.len { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            var qc .= q_conns.items[qi];
            if qc.mig_active && pt[pos..pos + 8] == qc.path_chal[..] {
                qc.mig_active = false;
                qc.need_path_chal = false;
                q_unpack_peer(qc, qc.mig_peer);
                q_post(qi);
            }
            pos += 8;
            continue;
        }
        if ftype == QF_CONN_CLOSE || ftype == QF_CONN_CLOSE_APP {
            if ftype == QF_CONN_CLOSE_APP && li != QL_APP { q_close_conn(qi, false, QE_PROTOCOL); return false; }
            var ecode: u64 = 0; var rlen: u64 = 0;
            if !q_vi_dec(pt, pos, ecode) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            if ftype == QF_CONN_CLOSE {
                var ft: u64 = 0;
                if !q_vi_dec(pt, pos, ft) { q_close_conn(qi, false, QE_FRAME_ENC); return false; }
            }
            if !q_vi_dec(pt, pos, rlen) || rlen > ((pt.len - pos) as u64) {
                q_close_conn(qi, false, QE_FRAME_ENC); return false;
            }
            pos += rlen as i64;
            q_destroy_conn(qi);
            return false;
        }
        if ftype == QF_HANDSHAKE_DONE {
            q_close_conn(qi, false, QE_PROTOCOL); return false;
        }
        if ftype == QF_NEW_TOKEN {
            q_close_conn(qi, false, QE_PROTOCOL); return false;
        }
        q_close_conn(qi, false, QE_FRAME_ENC);
        return false;
    }
    // Check peer migration on validated non-probing 1-RTT packet from a different address (RFC 9000 §9.2)
    if li == QL_APP && q_conns.items[qi].live && !q_conns.items[qi].closing
        && !q_peer_eq(q_conns.items[qi].peer_raw, pa) {
        var qc .= q_conns.items[qi];
        if qc.mig_active && q_peer_eq(qc.mig_peer, pa) {
            qc.mig_rx_bytes += dgram_len;
        } else if non_probing {
            if tls_rand(qc.path_chal[..]) != 0 {
                for k in 24 { qc.mig_peer[k] = pa[k]; }
                qc.mig_active = true;
                qc.mig_rx_bytes = dgram_len;
                qc.mig_tx_bytes = 0;
                qc.need_path_chal = true;
                // RFC 9000 §14.3.3: reset validated MTU on path change and re-probe after validation.
                qc.mtu = Q_MAX_DGRAM;
                qc.mtu_probe = 0;
                qc.mtu_probe_pn = -1;
                qc.mtu_step = 0;
                qc.mtu_done = false;
                if qc.has_alt_dcid {
                    qc.dcid[..qc.alt_dcid_len].move_from(qc.alt_dcid[..qc.alt_dcid_len]);
                    qc.dcid_len = qc.alt_dcid_len;
                    qc.has_alt_dcid = false;
                }
                q_post(qi);
            }
        }
    }
    if saw_crypto && q_conns.items[qi].live { q_drive_tls(qi); }
    return q_conns.items[qi].live;
}

// ---- Retry & Address Validation Tokens ----
var q_retry_seen: u64[256] = [0; 256];
var q_retry_seen_exp: i64[256] = [0; 256];
var q_retry_seen_pos: i64 = 0;

fn q_make_token(is_retry: bool, pa: const u8[24], odcid: const u8[:], rscid: const u8[:], out: u8[>..<]&) -> bool {
    if odcid.len > 20 || rscid.len > 20 { return false; }
    var pt: u8[80] = [0; 80];
    pt[0] = if is_retry { 1 } else { 0 };
    // Shorter 10s TTL for single-use Retry tokens; 60s for NEW_TOKEN.
    let exp = (ht_sec + (if is_retry { 10 } else { 60 })) as u64;
    for k in 8 { pt[1 + k] = ((exp >> ((7 - k) * 8)) & 0xff) as u8; }
    for k in 24 { pt[9 + k] = pa[k]; }
    pt[33] = odcid.len as u8;
    pt[34] = rscid.len as u8;
    if odcid.len > 0 { pt[35..35 + odcid.len].move_from(odcid); }
    let roff = 35 + odcid.len;
    if rscid.len > 0 { pt[roff..roff + rscid.len].move_from(rscid); }
    return q_tok_seal(ht_sec, pt[..roff + rscid.len], out);
}

fn q_retry_record(tok: const u8[:], exp: i64) {
    var h = hash_keyed(tok);
    if h == 0 { h = 1; }
    q_retry_seen[q_retry_seen_pos] = h;
    q_retry_seen_exp[q_retry_seen_pos] = exp;
    q_retry_seen_pos = (q_retry_seen_pos + 1) & 255;
}

// Returns: 1 = valid token, 0 = invalid/forged/replayed/mismatched Retry token (send INVALID_TOKEN),
// -1 = expired/wrong-IP NEW_TOKEN (send Retry instead of INVALID_TOKEN per RFC 9000 §8.1.3).
fn q_verify_token(tok: const u8[:], pa: const u8[24], cli_dcid: const u8[:],
                  is_retry_out: bool&, exp_out: i64&, odcid_out: u8[20]&, odcid_len: i32&) -> i32 {
    var pt: u8[96] = [0; 96];
    let n = q_tok_open(ht_sec, tok, pt[..]);
    if n < 35 { return 0; }
    let is_retry = pt[0] == 1;
    var exp: u64 = 0;
    for k in 8 { exp = (exp << 8) | pt[1 + k]; }
    var tpa: u8[24] = [0; 24];
    for k in 24 { tpa[k] = pt[9 + k]; }
    let olen = pt[33] as i64;
    let rlen = pt[34] as i64;
    if olen > 20 || rlen > 20 || 35 + olen + rlen != n { return 0; }
    if is_retry {
        if (ht_sec as u64) > exp || !q_peer_eq(tpa, pa) { return 0; }
        let roff = 35 + olen;
        if rlen != 8 || cli_dcid.len != 8 || cli_dcid != pt[roff..roff + 8] { return 0; }
        // Check anti-replay ring (recorded only after q_unprotect authenticates the Initial packet).
        var h = hash_keyed(tok);
        if h == 0 { h = 1; }
        for k in 256 {
            if q_retry_seen[k] == h && q_retry_seen_exp[k] >= ht_sec { return 0; }
        }
    } else {
        if (ht_sec as u64) > exp || !q_peer_ip_eq(tpa, pa) { return -1; }
    }
    is_retry_out = is_retry;
    exp_out = exp as i64;
    odcid_len = olen as i32;
    if olen > 0 { odcid_out[..olen].move_from(pt[35..35 + olen]); }
    return 1;
}

fn q_send_retry(fd: i32, pa: const u8[24], la: const u8[24], cli_dcid: const u8[:], cli_scid: const u8[:]) {
    var rscid: u8[8] = [0; 8];
    if tls_rand(rscid[..]) == 0 { return; }
    if q_cid_u64(rscid[..]) == 0 { rscid[0] = 1; }
    var tok: u8[>..<] = [];
    if !q_make_token(true, pa, cli_dcid, rscid[..], tok) { return; }
    var pos: i64 = 0;
    q_dgram[pos] = 0xf0; pos++;
    q_dgram[pos] = 0; q_dgram[pos + 1] = 0; q_dgram[pos + 2] = 0; q_dgram[pos + 3] = 1; pos += 4;
    q_dgram[pos] = cli_scid.len as u8; pos++;
    if cli_scid.len > 0 { q_dgram[pos..pos + cli_scid.len].move_from(cli_scid); pos += cli_scid.len; }
    q_dgram[pos] = 8; pos++;
    q_dgram[pos..pos + 8].move_from(rscid[..]); pos += 8;
    q_dgram[pos..pos + tok.len].move_from(tok[..]); pos += tok.len;
    if !q_retry_tag(cli_dcid, q_dgram[..pos], q_dgram[pos..pos + 16]) { return; }
    pos += 16;
    q_tx_enqueue(fd, q_dgram[..pos], pa[..], la[..]);
}

// Sends a stateless Initial CONNECTION_CLOSE (e.g. INVALID_TOKEN on failed quic_retry token).
fn q_send_stateless_close(fd: i32, pa: const u8[24], la: const u8[24], cli_dcid: const u8[:], cli_scid: const u8[:], err: u64) {
    var rxk = QKey {}; var txk = QKey {};
    if !q_initial_keys(cli_dcid, rxk, txk) { return; }
    var pl: i64 = 0;
    pl = q_vi_put(q_txpl[..], pl, QF_CONN_CLOSE);
    pl = q_vi_put(q_txpl[..], pl, err);
    pl = q_vi_put(q_txpl[..], pl, 0);
    pl = q_vi_put(q_txpl[..], pl, 0);
    while pl < 4 { q_txpl[pl] = 0; pl++; }
    var pos: i64 = 0;
    q_txpkt[pos] = 0xc0; pos++;   // Initial, 1-byte PN
    q_txpkt[pos] = 0; q_txpkt[pos + 1] = 0; q_txpkt[pos + 2] = 0; q_txpkt[pos + 3] = 1; pos += 4;
    q_txpkt[pos] = cli_scid.len as u8; pos++;
    if cli_scid.len > 0 { q_txpkt[pos..pos + cli_scid.len].move_from(cli_scid); pos += cli_scid.len; }
    q_txpkt[pos] = cli_dcid.len as u8; pos++;
    if cli_dcid.len > 0 { q_txpkt[pos..pos + cli_dcid.len].move_from(cli_dcid); pos += cli_dcid.len; }
    q_txpkt[pos] = 0; pos++;      // token length 0
    pos = q_vi_put(q_txpkt[..], pos, (1 + pl + 16) as u64);
    let pn_off = pos;
    q_txpkt[pos] = 0; pos++;
    let total = q_protect(q_txpkt[..], pn_off, 1, true, 0, q_txpl[..pl], txk);
    q_key_free(rxk); q_key_free(txk);
    if total > 0 { q_tx_enqueue(fd, q_txpkt[..total], pa[..], la[..]); }
}

// Matches HAddr on a shared wildcard QUIC socket using the received PKTINFO destination address.
fn q_match_addr(si: i64, la: const u8[24]) -> i64 {
    let s .= hc_socks[si];
    if s.n_addrs <= 1 || (la[0] != 4 && la[0] != 6) { return s.first_addr; }
    var wild = -1;
    var exact = -1;
    if la[0] == 6 {
        var l6: u8[16] = [0; 16];
        for k in 16 { l6[k] = la[4 + k]; }
        for &a, ai in hc_addrs {
            if a.sock != si { continue; }
            let xi = hc_xa(a.addr);
            if xi < 0 || hc_xaddrs[xi].fam != 6 { continue; }
            if hc_xaddrs[xi].a6 == l6 { exact = ai; }
            if hc_is_v6_wild(a.addr) { wild = ai; }
        }
    } else {
        let l4: u32 = ((la[4] as u32) << 24) | ((la[5] as u32) << 16) | ((la[6] as u32) << 8) | la[7];
        for &a, ai in hc_addrs {
            if a.sock != si { continue; }
            if a.addr == l4 { exact = ai; }
            if a.addr == 0 { wild = ai; }
        }
    }
    return if exact >= 0 { exact } else if wild >= 0 { wild } else { s.first_addr };
}

// ---- New Connection Creation (takes pre-authenticated Initial keys) ----
fn q_create_conn(si: i64, ai: i64, pa: const u8[24], la: const u8[24], cli_dcid: const u8[:], cli_scid: const u8[:],
                 has_retry: bool, addr_valid: bool, tok_odcid: const u8[:],
                 init_rx: QKey&, init_tx: QKey&) -> i64 {
    if hn_live + ml_live + ss_live + q_live + q_total_streams >= ccf.worker_connections {
        q_drain(-1);
        hn_drain();
        if hn_live + ml_live + ss_live + q_live + q_total_streams >= ccf.worker_connections { return -1; }
    }
    let s .= hc_socks[si];
    let def = hc_addrs[ai].def_srv;
    let S .= hc_srvs[def];
    let L .= hc_locs[S.loc];
    let ti = hs_srv_tls(def);
    if ti < 0 || tl_confs[ti].ctx == 0 { return -1; }

    let qi = q_conns.alloc_index(QConn {});
    var qc .= q_conns.items[qi];
    qc.gen = q_next_gen(q_cgen, qi);
    qc.live = true;
    qc.sock = si;
    qc.addr = ai;
    qc.srv = def;
    hn_counter++;
    qc.number = hn_counter;
    qc.start_ms = ht_mono;
    qc.last_rx_ms = ht_mono;
    qc.last_tx_ms = ht_mono;
    qc.idle_tx_armed = true;
    q_unpack_peer(qc, pa);
    // Bound local socket address (prefer PKTINFO destination on wildcard sockets; otherwise getsockname_any / hc_xaddrs)
    if la[0] == 4 || la[0] == 6 {
        qc.lfam = la[0];
        qc.lport = s.port;
        if la[0] == 4 {
            qc.laddr = ((la[4] as u32) << 24) | ((la[5] as u32) << 16) | ((la[6] as u32) << 8) | la[7];
        } else {
            for k in 16 { qc.laddr6[k] = la[4 + k]; }
        }
        if s.wildcard || hc_is_wild(s.addr) {
            for k in 24 { qc.lraw[k] = la[k]; }
        }
    } else {
        var sn: u8[24] = [0; 24];
        if s.fd >= 0 && hio_sockname_any(s.fd as i32, sn) == 0 && (sn[0] == 4 || sn[0] == 6) {
            qc.lfam = sn[0];
            qc.lport = ((sn[2] as i64) << 8) | sn[3];
            if sn[0] == 4 {
                qc.laddr = ((sn[4] as u32) << 24) | ((sn[5] as u32) << 16) | ((sn[6] as u32) << 8) | sn[7];
            } else {
                for k in 16 { qc.laddr6[k] = sn[4 + k]; }
            }
        } else {
            let xi = hc_xa(s.addr);
            if xi >= 0 && hc_xaddrs[xi].fam == 6 {
                qc.lfam = 6; qc.laddr6 = hc_xaddrs[xi].a6; qc.lport = s.port;
            } else {
                qc.lfam = 4; qc.laddr = s.addr; qc.lport = s.port;
            }
        }
    }
    // CIDs
    if has_retry && cli_dcid.len == 8 {
        qc.scid[..].move_from(cli_dcid[..8]);
        qc.has_retry_scid = true;
        qc.retry_scid_len = 8;
        qc.retry_scid[..8].move_from(cli_dcid[..8]);
        qc.orig_dcid_len = tok_odcid.len as i32;
        if tok_odcid.len > 0 { qc.orig_dcid[..tok_odcid.len].move_from(tok_odcid); }
        qc.addr_validated = true;
    } else {
        if tls_rand(qc.scid[..]) == 0 {
            qc.live = false; q_conns.free(qi); return -1;
        }
        if q_cid_u64(qc.scid[..]) == 0 { qc.scid[0] = 1; }
        qc.orig_dcid_len = cli_dcid.len as i32;
        if cli_dcid.len > 0 { qc.orig_dcid[..cli_dcid.len].move_from(cli_dcid); }
        qc.addr_validated = addr_valid;
    }
    qc.dcid_len = cli_scid.len as i32;
    if cli_scid.len > 0 { qc.dcid[..cli_scid.len].move_from(cli_scid); }

    // Flow control & idle timeout from server/location config
    qc.stream_buf_size = if S.h3_buf > 0 { S.h3_buf as u64 } else { 65536 };
    qc.loc_max_data = qc.stream_buf_size * 16;
    qc.loc_max_bidi = S.h3_streams as u64;
    qc.loc_max_uni = 16;
    qc.idle_ms = if L.ka_timeout > 0 { L.ka_timeout } else { S.client_header_timeout };
    if qc.idle_ms < 1000 { qc.idle_ms = 1000; }
    qc.timer_ms = ht_mono + (if qc.idle_ms < 10000 { qc.idle_ms } else { 10000 });
    q_timer_track(qc.timer_ms);

    // Encode Server QUIC Transport Parameters
    var tp = QTP {
        has_orig_dcid: true, orig_dcid_len: qc.orig_dcid_len,
        has_init_scid: true, init_scid_len: 8,
        has_retry_scid: qc.has_retry_scid, retry_scid_len: qc.retry_scid_len,
        max_idle_timeout: qc.idle_ms as u64,
        max_udp_payload: Q_MAX_MTU as u64,
        init_max_data: qc.loc_max_data,
        init_max_stream_bidi_local: qc.stream_buf_size,
        init_max_stream_bidi_remote: qc.stream_buf_size,
        init_max_stream_uni: qc.stream_buf_size,
        init_max_streams_bidi: qc.loc_max_bidi,
        init_max_streams_uni: qc.loc_max_uni,
        ack_delay_exp: 3,
        max_ack_delay: 25,
        active_cid_limit: if S.q_cid_limit >= 2 { S.q_cid_limit as u64 } else { 2 },
    };
    if qc.orig_dcid_len > 0 { tp.orig_dcid[..qc.orig_dcid_len].move_from(qc.orig_dcid[..qc.orig_dcid_len]); }
    tp.init_scid[..8].move_from(qc.scid[..]);
    if qc.has_retry_scid { tp.retry_scid[..qc.retry_scid_len].move_from(qc.retry_scid[..qc.retry_scid_len]); }
    var tp_bytes: u8[>..<] = [];
    q_tp_encode(tp, tp_bytes);

    let ssl = tls_conn_quic(tl_confs[ti].ctx, tp_bytes[..]);
    if ssl == 0 {
        qc.live = false; q_conns.free(qi); return -1;
    }
    // Transfer ownership of pre-authenticated Initial keys to QConn
    qc.rx_keys[QL_INIT] = init_rx; init_rx = QKey {};
    qc.tx_keys[QL_INIT] = init_tx; init_tx = QKey {};
    qc.ssl = ssl;
    qc.ssl_t0 = ti;
    qc.ssl_tc = ti;
    q_cid_add(qc.scid[..], qi);
    if qc.orig_dcid_len >= 8 { q_odcid_add(qc.orig_dcid[..qc.orig_dcid_len], qi); qc.odcid_indexed = true; }
    if qc.has_retry_scid && qc.retry_scid_len >= 8 { q_odcid_add(qc.retry_scid[..qc.retry_scid_len], qi); qc.odcid_indexed = true; }
    q_live++;
    return qi;
}

// ---- Packet Emission ----
fn q_put_pn(dst: u8[:], pos: i64, pn: u64, pnl: i64) {
    for j in pnl {
        dst[pos + pnl - 1 - j] = ((pn >> ((j * 8) as u64)) & 0xff) as u8;
    }
}

fn q_record_sent(qi: i64, li: i64, pn: u64, bytes: i64, ack_el: bool, n_items: i32) {
    if !ack_el && n_items == 0 { return; }
    var qc .= q_conns.items[qi];
    var sp .= qc.sp[li];
    var p: i64 = 0;
    if q_pkts.free_slots.len > 0 {
        p = q_pkts.free_slots.pop();
    } else {
        p = q_pkts.items.len;
        q_pkts.items.push(QPkt {});
    }
    var pk .= q_pkts.items[p];
    pk.pn = pn;
    pk.bytes = bytes;
    pk.sent_ms = ht_mono;
    pk.ack_eliciting = ack_el;
    pk.in_flight = ack_el;
    pk.n_items = n_items;
    pk.it_off = 0;
    pk.it_cap = 0;
    pk.next = -1;
    if n_items > 1 {
        let extra = (n_items - 1) as i64;
        let sl = q_pkt_items.alloc_slice(extra);
        pk.it_off = q_pkt_items.items.range_index(sl);
        pk.it_cap = extra;
    }
    for j in n_items {
        let it = q_tmp_items[j];
        if j == 0 { pk.item0 = it; }
        else { q_pkt_items.items[pk.it_off + j - 1] = it; }
        if (it.kind == QI_STREAM || it.kind == QI_RESET || it.kind == QI_STOP || it.kind == QI_MAX_SDATA)
            && it.st >= 0 && q_streams.items[it.st].live && q_streams.items[it.st].gen == it.sgen {
            q_streams.items[it.st].tx_inflight++;
            if it.kind == QI_STREAM { q_streams.items[it.st].tx_data_inflight++; }
        }
    }
    if sp.sent_tail < 0 { sp.sent_head = p; sp.sent_tail = p; }
    else { q_pkts.items[sp.sent_tail].next = p; sp.sent_tail = p; }
    if ack_el {
        qc.in_flight += bytes;
        sp.last_ae_ms = ht_mono;
        // RFC 9000 §10.1: restart idle timer on first ack-eliciting packet sent after receiving a packet
        if qc.idle_tx_armed {
            qc.last_tx_ms = ht_mono;
            qc.idle_tx_armed = false;
        }
    }
}

// RFC 9000 §8.1: remaining byte budget before peer address is validated (3x rx_bytes).
fn q_amp_rem(qc: QConn&) -> i64 {
    if qc.addr_validated { return Q_MAX_DGRAM; }
    let rem = qc.rx_bytes * 3 - qc.tx_bytes;
    if rem < 0 { return 0; }
    return rem;
}

fn q_build_space_pkt(qi: i64, li: i64, max_bytes: i64, out: u8[:], is_pto: bool) -> i64 {
    var qc .= q_conns.items[qi];
    if !qc.tx_keys[li].ready { return 0; }
    if qc.closing && (qc.close_sent || qc.close_lvl != li) { return 0; }
    var lim = max_bytes;
    if !qc.addr_validated {
        let ar = q_amp_rem(qc);
        if ar < lim { lim = ar; }
    }
    var sp .= qc.sp[li];
    let is_long = li != QL_APP;
    let pn = sp.next_pn;
    if pn >= ((1 as u64) << 62) - 1 { q_close_conn(qi, false, QE_INTERNAL); return 0; }
    // RFC 9001 §6.6: proactively rotate AES-GCM 1-RTT TX key at 2^23 packets (after prior key update ACKed).
    if li == QL_APP && qc.tx_keys[QL_APP].cid != 3 && qc.tx_app_pkts >= 8388608 && qc.hs_confirmed
        && qc.tx_phase == qc.rx_phase && (qc.ku_min_ack_pn < 0 || sp.largest_acked >= qc.ku_min_ack_pn) {
        if q_key_rotate_tx(qc.tx_keys[QL_APP]) {
            qc.tx_phase = qc.tx_phase ^ 1;
            qc.tx_app_pkts = 0;
            qc.ku_min_ack_pn = pn as i64;
        }
    }
    let pnl = q_pn_len(pn, sp.largest_acked);
    // Estimate header overhead
    let hdr_est = if is_long { 1 + 4 + 1 + (qc.dcid_len as i64) + 1 + 8 + (if li == QL_INIT { 1 } else { 0 }) + 2 + pnl }
                  else { 1 + (qc.dcid_len as i64) + pnl };
    let max_pl = lim - hdr_est - 16;

    var pl: i64 = 0;
    var ack_el = false;
    var ni: i32 = 0;

    // 1. CONNECTION_CLOSE takes priority (and is the only frame emitted while closing)
    if qc.closing {
        let rlen = qc.close_reason_len as i64;
        let need = 1 + q_vi_len(qc.close_err) + (if qc.close_app { 0 } else { 1 }) + q_vi_len(rlen as u64) + rlen;
        if max_pl < need { return 0; }
        pl = q_vi_put(q_txpl[..], pl, if qc.close_app { QF_CONN_CLOSE_APP } else { QF_CONN_CLOSE });
        pl = q_vi_put(q_txpl[..], pl, qc.close_err);
        if !qc.close_app { pl = q_vi_put(q_txpl[..], pl, 0); }
        pl = q_vi_put(q_txpl[..], pl, rlen as u64);
        if rlen > 0 { q_txpl[pl..pl + rlen].move_from(qc.close_reason[..rlen]); pl += rlen; }
        qc.close_sent = true;
    } else {
        if max_pl < 24 { return 0; }
        let can_send_ae = is_pto || qc.in_flight < qc.cwnd;
        // 2. ACK frame (ALWAYS bypasses cwnd! RFC 9002 §7, h3_congestion_ack.t)
        if sp.need_ack && q_write_ack(q_txpl[..max_pl], pl, sp) {
            sp.need_ack = false;
        }
        // 3. CRYPTO retransmits then new CRYPTO data
        if can_send_ae {
            while sp.ctx_lost >= 0 && ni < Q_MAX_ITEMS && pl + 16 < max_pl {
                let ls = q_spans.items[sp.ctx_lost];
                let avail = max_pl - pl - 12;
                if avail <= 0 { break; }
                var take = ls.len;
                if take > avail { take = avail; }
                pl = q_vi_put(q_txpl[..], pl, QF_CRYPTO);
                pl = q_vi_put(q_txpl[..], pl, ls.off);
                pl = q_vi_put(q_txpl[..], pl, take as u64);
                q_txpl[pl..pl + take].move_from(hn_mem.items[sp.ctx_off + (ls.off as i64)..sp.ctx_off + (ls.off as i64) + take]);
                pl += take;
                q_tmp_items[ni] = QSentItem { kind: QI_CRYPTO, lvl: li as i32, off: ls.off, len: take }; ni++;
                ack_el = true;
                if take == ls.len {
                    let nx = ls.next; q_spans.free(sp.ctx_lost); sp.ctx_lost = nx;
                } else {
                    q_spans.items[sp.ctx_lost].off += take as u64;
                    q_spans.items[sp.ctx_lost].len -= take;
                    break;
                }
            }
            if sp.ctx_sent < sp.ctx_len && ni < Q_MAX_ITEMS && pl + 16 < max_pl {
                let avail = max_pl - pl - 12;
                var take = sp.ctx_len - sp.ctx_sent;
                if take > avail { take = avail; }
                if take > 0 {
                    let coff = sp.ctx_sent as u64;
                    pl = q_vi_put(q_txpl[..], pl, QF_CRYPTO);
                    pl = q_vi_put(q_txpl[..], pl, coff);
                    pl = q_vi_put(q_txpl[..], pl, take as u64);
                    q_txpl[pl..pl + take].move_from(hn_mem.items[sp.ctx_off + sp.ctx_sent..sp.ctx_off + sp.ctx_sent + take]);
                    pl += take;
                    sp.ctx_sent += take;
                    q_tmp_items[ni] = QSentItem { kind: QI_CRYPTO, lvl: li as i32, off: coff, len: take }; ni++;
                    ack_el = true;
                }
            }
        }
        // 4. 1-RTT control & stream frames
        if li == QL_APP && can_send_ae {
            if qc.need_hs_done && ni < Q_MAX_ITEMS && pl + 1 <= max_pl {
                pl = q_vi_put(q_txpl[..], pl, QF_HANDSHAKE_DONE);
                qc.need_hs_done = false;
                q_tmp_items[ni] = QSentItem { kind: QI_HS_DONE }; ni++;
                ack_el = true;
            }
            if qc.need_ncid && qc.has_alt_scid && ni < Q_MAX_ITEMS && pl + 32 <= max_pl {
                pl = q_vi_put(q_txpl[..], pl, QF_NEW_CID);
                pl = q_vi_put(q_txpl[..], pl, 1);  // seq = 1
                pl = q_vi_put(q_txpl[..], pl, 0);  // retire_prior_to = 0
                q_txpl[pl] = 8; pl++;
                q_txpl[pl..pl + 8].move_from(qc.alt_scid[..]); pl += 8;
                q_txpl[pl..pl + 16].move_from(qc.ncid_token[..]); pl += 16;
                qc.need_ncid = false;
                q_tmp_items[ni] = QSentItem { kind: QI_NCID }; ni++;
                ack_el = true;
            }
            if qc.need_new_token && ni < Q_MAX_ITEMS && pl + 128 <= max_pl {
                var tok: u8[>..<] = [];
                if q_make_token(false, qc.peer_raw, qc.orig_dcid[..0], qc.orig_dcid[..0], tok) && pl + 4 + tok.len <= max_pl {
                    pl = q_vi_put(q_txpl[..], pl, QF_NEW_TOKEN);
                    pl = q_vi_put(q_txpl[..], pl, tok.len as u64);
                    q_txpl[pl..pl + tok.len].move_from(tok[..]); pl += tok.len;
                    qc.need_new_token = false;
                    q_tmp_items[ni] = QSentItem { kind: QI_NEW_TOKEN }; ni++;
                    ack_el = true;
                }
            }
            if qc.need_max_data && ni < Q_MAX_ITEMS && pl + 10 <= max_pl {
                pl = q_vi_put(q_txpl[..], pl, QF_MAX_DATA);
                pl = q_vi_put(q_txpl[..], pl, qc.loc_max_data);
                qc.need_max_data = false;
                q_tmp_items[ni] = QSentItem { kind: QI_MAX_DATA }; ni++;
                ack_el = true;
            }
            if qc.need_max_bidi && ni < Q_MAX_ITEMS && pl + 10 <= max_pl {
                pl = q_vi_put(q_txpl[..], pl, QF_MAX_STREAMS_BIDI);
                pl = q_vi_put(q_txpl[..], pl, qc.loc_max_bidi);
                qc.need_max_bidi = false;
                q_tmp_items[ni] = QSentItem { kind: QI_MAX_BIDI }; ni++;
                ack_el = true;
            }
            // Per-stream control & STREAM frames: O(ready streams) intrusive txq with round-robin fairness.
            var steps: i64 = qc.txq_n;
            while steps > 0 && qc.txq_head >= 0 && ni < Q_MAX_ITEMS && pl + 20 < max_pl {
                let si = qc.txq_head;
                var st .= q_streams.items[si];
                var emitted_new = false;
                if st.need_stop && pl + 18 <= max_pl {
                    pl = q_vi_put(q_txpl[..], pl, QF_STOP_SENDING);
                    pl = q_vi_put(q_txpl[..], pl, st.id);
                    pl = q_vi_put(q_txpl[..], pl, st.stop_code);
                    st.need_stop = false;
                    q_tmp_items[ni] = QSentItem { kind: QI_STOP, st: si, sgen: st.gen }; ni++;
                    ack_el = true;
                }
                if st.need_reset && ni < Q_MAX_ITEMS && pl + 26 <= max_pl {
                    pl = q_vi_put(q_txpl[..], pl, QF_RESET_STREAM);
                    pl = q_vi_put(q_txpl[..], pl, st.id);
                    pl = q_vi_put(q_txpl[..], pl, st.tx_reset_code);
                    pl = q_vi_put(q_txpl[..], pl, st.tx_sent);
                    st.need_reset = false;
                    q_tmp_items[ni] = QSentItem { kind: QI_RESET, st: si, sgen: st.gen }; ni++;
                    ack_el = true;
                }
                if st.need_max_data && ni < Q_MAX_ITEMS && pl + 18 <= max_pl {
                    pl = q_vi_put(q_txpl[..], pl, QF_MAX_STREAM_DATA);
                    pl = q_vi_put(q_txpl[..], pl, st.id);
                    pl = q_vi_put(q_txpl[..], pl, st.rx_max);
                    st.need_max_data = false;
                    q_tmp_items[ni] = QSentItem { kind: QI_MAX_SDATA, st: si, sgen: st.gen }; ni++;
                    ack_el = true;
                }
                // Lost STREAM ranges first
                while !st.tx_reset && st.tx_lost >= 0 && ni < Q_MAX_ITEMS && pl + 24 < max_pl {
                    let ls = q_spans.items[st.tx_lost];
                    if ls.off < st.tx_base {
                        let skip = (st.tx_base - ls.off) as i64;
                        if skip >= ls.len && !ls.fin {
                            let nx = ls.next; q_spans.free(st.tx_lost); st.tx_lost = nx;
                            continue;
                        }
                        if skip > 0 {
                            q_spans.items[st.tx_lost].off = st.tx_base;
                            q_spans.items[st.tx_lost].len = if skip >= ls.len { 0 } else { ls.len - skip };
                            continue;
                        }
                    }
                    let hdr_sz = 1 + q_vi_len(st.id) + (if ls.off > 0 { q_vi_len(ls.off) } else { 0 }) + 2;
                    let avail = max_pl - pl - hdr_sz;
                    if avail < 0 || (avail == 0 && !ls.fin) { break; }
                    var take = ls.len;
                    if take > avail { take = avail; }
                    let sfin = ls.fin && take == ls.len;
                    var ftyp: u64 = QF_STREAM | 2; // LEN bit
                    if ls.off > 0 { ftyp |= 4; }
                    if sfin { ftyp |= 1; }
                    pl = q_vi_put(q_txpl[..], pl, ftyp);
                    pl = q_vi_put(q_txpl[..], pl, st.id);
                    if ls.off > 0 { pl = q_vi_put(q_txpl[..], pl, ls.off); }
                    pl = q_vi_put(q_txpl[..], pl, take as u64);
                    if take > 0 {
                        q_stream_copy_tx(st, ls.off, take, q_txpl[pl..pl + take]);
                        pl += take;
                    }
                    q_tmp_items[ni] = QSentItem { kind: QI_STREAM, st: si, sgen: st.gen, off: ls.off, len: take, fin: sfin }; ni++;
                    ack_el = true;
                    if take == ls.len {
                        let nx = ls.next; q_spans.free(st.tx_lost); st.tx_lost = nx;
                    } else {
                        q_spans.items[st.tx_lost].off += take as u64;
                        q_spans.items[st.tx_lost].len -= take;
                        break;
                    }
                }
                // New STREAM data / FIN
                if !st.tx_reset && (st.tx_sent < st.tx_end || (st.tx_fin && !st.tx_fin_sent)) && ni < Q_MAX_ITEMS && pl + 24 < max_pl {
                    let hdr_sz = 1 + q_vi_len(st.id) + (if st.tx_sent > 0 { q_vi_len(st.tx_sent) } else { 0 }) + 2;
                    let avail = max_pl - pl - hdr_sz;
                    var take = (st.tx_end - st.tx_sent) as i64;
                    if take > avail { take = avail; }
                    let sroom = if st.tx_max > st.tx_sent { (st.tx_max - st.tx_sent) as i64 } else { 0 };
                    let croom = if qc.tx_max_data > qc.tx_data_sent { (qc.tx_max_data - qc.tx_data_sent) as i64 } else { 0 };
                    if take > sroom { take = sroom; }
                    if take > croom { take = croom; }
                    if take < 0 { take = 0; }
                    let send_fin = st.tx_fin && !st.tx_fin_sent && st.tx_sent + (take as u64) == st.tx_end;
                    if take > 0 || send_fin {
                        let soff = st.tx_sent;
                        var ftyp: u64 = QF_STREAM | 2;
                        if soff > 0 { ftyp |= 4; }
                        if send_fin { ftyp |= 1; }
                        pl = q_vi_put(q_txpl[..], pl, ftyp);
                        pl = q_vi_put(q_txpl[..], pl, st.id);
                        if soff > 0 { pl = q_vi_put(q_txpl[..], pl, soff); }
                        pl = q_vi_put(q_txpl[..], pl, take as u64);
                        if take > 0 {
                            q_stream_copy_tx(st, soff, take, q_txpl[pl..pl + take]);
                            pl += take;
                            st.tx_sent += take as u64;
                            qc.tx_data_sent += take as u64;
                        }
                        if send_fin { st.tx_fin_sent = true; }
                        q_tmp_items[ni] = QSentItem { kind: QI_STREAM, st: si, sgen: st.gen, off: soff, len: take, fin: send_fin }; ni++;
                        ack_el = true;
                        emitted_new = true;
                    }
                }
                let has_ctrl = st.need_stop || st.need_reset || st.need_max_data;
                let has_lost = !st.tx_reset && st.tx_lost >= 0;
                let has_new = !st.tx_reset && ((st.tx_sent < st.tx_end && st.tx_sent < st.tx_max)
                    || (st.tx_fin && !st.tx_fin_sent && st.tx_sent == st.tx_end));
                if !has_ctrl && !has_lost && !has_new {
                    q_txq_remove(qi, si);
                    qc.st_rr_burst = 0;
                    steps--;
                } else if emitted_new && !has_ctrl && !has_lost && qc.st_rr_burst < 7 {
                    qc.st_rr_burst++;
                    if pl + 24 >= max_pl || ni >= Q_MAX_ITEMS { break; }
                } else {
                    if qc.txq_head != qc.txq_tail {
                        q_txq_remove(qi, si);
                        q_txq_push(qi, si);
                    }
                    qc.st_rr_burst = 0;
                    steps--;
                }
            }
        }
        if is_pto && pl == 0 {
            q_txpl[pl] = QF_PING as u8; pl++;
            ack_el = true;
        }
    }
    if pl == 0 { return 0; }
    // Ensure pn + payload >= 4 bytes for 16-byte header protection sample (pn_off + 4 + 16 <= total)
    while pnl + pl < 4 { q_txpl[pl] = 0; pl++; }

    var pos: i64 = 0;
    if is_long {
        let ptype = if li == QL_INIT { QPKT_INIT } else { QPKT_HS };
        out[pos] = (0xc0 | (ptype << 4) | (pnl - 1)) as u8; pos++;
        out[pos] = 0; out[pos + 1] = 0; out[pos + 2] = 0; out[pos + 3] = 1; pos += 4;
        out[pos] = qc.dcid_len as u8; pos++;
        if qc.dcid_len > 0 { out[pos..pos + qc.dcid_len].move_from(qc.dcid[..qc.dcid_len]); pos += qc.dcid_len; }
        out[pos] = 8; pos++;
        out[pos..pos + 8].move_from(qc.scid[..]); pos += 8;
        if li == QL_INIT { out[pos] = 0; pos++; }
        pos = q_vi_put(out, pos, (pnl + pl + 16) as u64);
    } else {
        out[pos] = 0x40 | ((qc.tx_phase & 1) << 2) | (((pnl - 1) as u8) & 3); pos++;
        if qc.dcid_len > 0 { out[pos..pos + qc.dcid_len].move_from(qc.dcid[..qc.dcid_len]); pos += qc.dcid_len; }
    }
    let pn_off = pos;
    q_put_pn(out, pn_off, pn, pnl);
    let total = q_protect(out, pn_off, pnl, is_long, pn, q_txpl[..pl], qc.tx_keys[li]);
    if total <= 0 { return 0; }
    sp.next_pn++;
    if li == QL_APP { qc.tx_app_pkts++; }
    qc.tx_bytes += total;
    if !qc.closing { q_record_sent(qi, li, pn, total, ack_el, ni); }
    return total;
}

fn q_discard_space(qi: i64, li: i64) {
    var qc .= q_conns.items[qi];
    if !qc.tx_keys[li].ready && !qc.rx_keys[li].ready { return; }
    var sp .= qc.sp[li];
    var p = sp.sent_head;
    while p >= 0 {
        let nx = q_pkts.items[p].next;
        if q_pkts.items[p].in_flight {
            qc.in_flight -= q_pkts.items[p].bytes;
            if qc.in_flight < 0 { qc.in_flight = 0; }
        }
        q_pkt_free(p);
        p = nx;
    }
    sp.sent_head = -1; sp.sent_tail = -1;
    sp.loss_time = 0; sp.last_ae_ms = 0; sp.need_ack = false;
    hn_free_run(sp.crx_rb_off, sp.crx_rb_cap);
    sp.crx_rb_pos = 0; sp.crx_rb_len = 0;
    q_free_spans(sp.crx_ooo);
    sp.crx_ooo_n = 0;
    hn_free_run(sp.ctx_off, sp.ctx_cap);
    sp.ctx_len = 0; sp.ctx_sent = 0;
    q_free_spans(sp.ctx_lost);
    q_key_free(qc.rx_keys[li]);
    q_key_free(qc.tx_keys[li]);
    if li == QL_HS { q_compat_free(qc.compat_hs); }
}

fn q_send_ping_pkt(qi: i64) {
    var qc .= q_conns.items[qi];
    if !qc.tx_keys[QL_APP].ready { return; }
    let fd = q_conn_fd(qc);
    if fd < 0 { return; }
    var sp .= qc.sp[QL_APP];
    let pn = sp.next_pn;
    if pn >= ((1 as u64) << 62) - 1 { q_close_conn(qi, false, QE_INTERNAL); return; }
    let pnl = q_pn_len(pn, sp.largest_acked);
    var pl: i64 = 0;
    q_txpl[pl] = QF_PING as u8; pl++;
    while pnl + pl < 4 { q_txpl[pl] = 0; pl++; }
    var pos: i64 = 0;
    q_txpkt[pos] = 0x40 | ((qc.tx_phase & 1) << 2) | (((pnl - 1) as u8) & 3); pos++;
    if qc.dcid_len > 0 { q_txpkt[pos..pos + qc.dcid_len].move_from(qc.dcid[..qc.dcid_len]); pos += qc.dcid_len; }
    let pn_off = pos;
    q_put_pn(q_txpkt[..], pn_off, pn, pnl);
    let total = q_protect(q_txpkt[..], pn_off, pnl, false, pn, q_txpl[..pl], qc.tx_keys[QL_APP]);
    if total <= 0 { return; }
    sp.next_pn++;
    qc.tx_app_pkts++;
    qc.tx_bytes += total;
    q_record_sent(qi, QL_APP, pn, total, true, 0);
    q_tx_enqueue(fd, q_txpkt[..total], qc.peer_raw[..], qc.lraw[..]);
}

// RFC 8899 / RFC 9000 §14.3 DPLPMTUD: sends one standalone padded 1-RTT PING probe at the next ladder size.
// Probe sizes are capped at peer_tp.max_udp_payload and Q_MAX_MTU (16200 B); DF=1 prevents silent fragmentation.
fn q_send_mtu_probe(qi: i64) {
    var qc .= q_conns.items[qi];
    if qc.mtu_done || qc.mtu_probe_pn >= 0 || !qc.hs_confirmed || !qc.peer_tp_ok || !qc.addr_validated { return; }
    if !qc.tx_keys[QL_APP].ready || qc.closing || qc.mig_active { return; }
    var target: i64 = if qc.mtu_step == 0 { 1452 }
                      else if qc.mtu_step == 1 { 4096 }
                      else if qc.mtu_step == 2 { 8192 }
                      else if qc.mtu_step == 3 { Q_MAX_MTU }
                      else { 0 };
    if target == 0 { qc.mtu_done = true; return; }
    let peer_max = qc.peer_tp.max_udp_payload as i64;
    if peer_max < target { target = peer_max; }
    if target > Q_MAX_MTU { target = Q_MAX_MTU; }
    if target <= qc.mtu { qc.mtu_done = true; return; }
    if qc.in_flight + target > qc.cwnd { return; }
    let fd = q_conn_fd(qc);
    if fd < 0 { return; }
    var sp .= qc.sp[QL_APP];
    let pn = sp.next_pn;
    if pn >= ((1 as u64) << 62) - 1 { return; }
    let pnl = q_pn_len(pn, sp.largest_acked);
    var pos: i64 = 0;
    q_txpkt[pos] = 0x40 | ((qc.tx_phase & 1) << 2) | (((pnl - 1) as u8) & 3); pos++;
    if qc.dcid_len > 0 { q_txpkt[pos..pos + qc.dcid_len].move_from(qc.dcid[..qc.dcid_len]); pos += qc.dcid_len; }
    let pn_off = pos;
    q_put_pn(q_txpkt[..], pn_off, pn, pnl);
    let pad_to = target - pn_off - pnl - 16;
    if pad_to < 4 { qc.mtu_done = true; return; }
    q_txpl[0] = QF_PING as u8;
    var pl: i64 = 1;
    while pl < pad_to { q_txpl[pl] = 0; pl++; }
    let total = q_protect(q_txpkt[..], pn_off, pnl, false, pn, q_txpl[..pl], qc.tx_keys[QL_APP]);
    if total <= 0 { return; }
    sp.next_pn++;
    qc.tx_app_pkts++;
    q_tx_flush_batch();
    let sr = if qc.lraw[0] != 0 { sio_sendto_pkt(fd, q_txpkt[..total], qc.peer_raw[..], qc.lraw[..]) }
             else { sio_sendto(fd, q_txpkt[..total], qc.peer_raw[..]) };
    if sr == -90 {
        // EMSGSIZE with DF=1: path MTU is strictly smaller than target; keep validated qc.mtu with zero loss.
        qc.mtu_done = true;
        return;
    }
    if sr < 0 { return; }
    qc.tx_bytes += total;
    qc.mtu_probe = total;
    qc.mtu_probe_pn = pn as i64;
    q_record_sent(qi, QL_APP, pn, total, true, 0);
}

fn q_send_path_pkt(qi: i64, frame_type: u64, data8: const u8[:], peer: const u8[24], pad_target: i64) -> i64 {
    var qc .= q_conns.items[qi];
    if !qc.tx_keys[QL_APP].ready { return 0; }
    let fd = q_conn_fd(qc);
    if fd < 0 { return 0; }
    var sp .= qc.sp[QL_APP];
    let pn = sp.next_pn;
    if pn >= ((1 as u64) << 62) - 1 { q_close_conn(qi, false, QE_INTERNAL); return 0; }
    let pnl = q_pn_len(pn, sp.largest_acked);
    var pos: i64 = 0;
    q_txpkt[pos] = 0x40 | ((qc.tx_phase & 1) << 2) | (((pnl - 1) as u8) & 3); pos++;
    if qc.dcid_len > 0 { q_txpkt[pos..pos + qc.dcid_len].move_from(qc.dcid[..qc.dcid_len]); pos += qc.dcid_len; }
    let pn_off = pos;
    q_put_pn(q_txpkt[..], pn_off, pn, pnl);
    var pl: i64 = 0;
    pl = q_vi_put(q_txpl[..], pl, frame_type);
    q_txpl[pl..pl + 8].move_from(data8[..8]); pl += 8;
    // RFC 9000 §8.2.1/§8.2.2: pad to pad_target (<= 3x rx on unvalidated path)
    let min_pkt = pn_off + pnl + pl + 16;
    if pad_target > 0 && pad_target < min_pkt { return 0; }
    let pad_to = pad_target - pn_off - pnl - 16;
    while pl < pad_to { q_txpl[pl] = 0; pl++; }
    let total = q_protect(q_txpkt[..], pn_off, pnl, false, pn, q_txpl[..pl], qc.tx_keys[QL_APP]);
    if total <= 0 { return 0; }
    sp.next_pn++;
    qc.tx_app_pkts++;
    qc.tx_bytes += total;
    var ni: i32 = 0;
    if frame_type == QF_PATH_CHALLENGE {
        q_tmp_items[0] = QSentItem { kind: QI_PATH_CHAL };
        ni = 1;
    }
    q_record_sent(qi, QL_APP, pn, total, true, ni);
    q_tx_enqueue(fd, q_txpkt[..total], peer[..], qc.lraw[..]);
    return total;
}

fn q_flush(qi: i64) {
    if qi < 0 || qi >= q_conns.items.len || !q_conns.items[qi].live { return; }
    q_ensure_bufs();
    var qc .= q_conns.items[qi];
    let fd = q_conn_fd(qc);
    if fd < 0 { return; }
    // Standalone CONNECTION_CLOSE datagram so coalescing never truncates or drops it
    if qc.closing {
        if !qc.close_sent {
            let n = q_build_space_pkt(qi, qc.close_lvl, Q_MAX_DGRAM, q_dgram[..Q_MAX_DGRAM], false);
            if n > 0 { q_tx_enqueue(fd, q_dgram[..n], qc.peer_raw[..], qc.lraw[..]); }
        }
        if !q_tx_batching { q_tx_flush_batch(); }
        q_update_timer(qi);
        return;
    }
    // Path response / path challenge go to their specific peer addresses
    if qc.need_path_resp {
        qc.need_path_resp = false;
        var prd: u8[8] = [0; 8]; prd[..].move_from(qc.path_resp[..]);
        var prp: u8[24] = [0; 24]; for k in 24 { prp[k] = qc.path_resp_peer[k]; }
        var pad_lim = Q_MAX_DGRAM;
        if !q_peer_eq(prp, qc.peer_raw) {
            let amp = qc.path_resp_rx * 3;
            if amp < pad_lim { pad_lim = amp; }
        }
        q_send_path_pkt(qi, QF_PATH_RESPONSE, prd[..], prp, pad_lim);
    }
    if qc.need_path_chal && qc.mig_active {
        qc.need_path_chal = false;
        let mig_rem = qc.mig_rx_bytes * 3 - qc.mig_tx_bytes;
        if mig_rem >= 64 {
            var pad_lim = Q_MAX_DGRAM;
            if mig_rem < pad_lim { pad_lim = mig_rem; }
            var pcd: u8[8] = [0; 8]; pcd[..].move_from(qc.path_chal[..]);
            var pcp: u8[24] = [0; 24]; for k in 24 { pcp[k] = qc.mig_peer[k]; }
            let sent = q_send_path_pkt(qi, QF_PATH_CHALLENGE, pcd[..], pcp, pad_lim);
            qc.mig_tx_bytes += sent;
        }
    }
    if qc.mig_active {
        if !q_tx_batching { q_tx_flush_batch(); }
        q_update_timer(qi);
        return;
    }
    // Send up to 1 full max-size 64.8 KB UDP GSO train (<= 54 datagrams) per flush so peer UDP SO_RCVBUF never overflows.
    // If more data remains with open cwnd, yield to q_next_posted so RX ACKs are processed before the next train.
    let fast_1rtt = qc.addr_validated && !qc.tx_keys[QL_INIT].ready && !qc.tx_keys[QL_HS].ready && qc.tx_keys[QL_APP].ready;
    if fast_1rtt && !qc.mtu_done && qc.mtu_probe_pn < 0 && qc.hs_confirmed && qc.peer_tp_ok {
        q_send_mtu_probe(qi);
    }
    var rounds_done: i64 = 0;
    var bytes_sent: i64 = 0;
    var hit_cap = false;
    if fast_1rtt {
        let mtu = qc.mtu;
        let use_pkt = qc.lraw[0] != 0;
        while rounds_done < (Q_TX_MAX as i64) {
            if bytes_sent > 0 && bytes_sent + mtu > 64800 { hit_cap = true; break; }
            if q_tx_n > 0 && (q_tx_fd != fd || q_tx_has_pkt != use_pkt || q_tx_n >= Q_TX_MAX || (q_tx_bytes as i64) + mtu > 64800) {
                q_tx_flush_batch();
            }
            let slot_i = q_tx_n as i64;
            let bi = q_tx_bytes as i64;
            let n = q_build_space_pkt(qi, QL_APP, mtu, q_tx_batch[bi..bi + mtu], false);
            if n <= 0 { break; }
            q_tx_fd = fd;
            q_tx_has_pkt = use_pkt;
            let pi = slot_i * 24;
            q_tx_offs[slot_i] = q_tx_bytes;
            q_tx_peers[pi..pi + 24].move_from(qc.peer_raw[..]);
            if use_pkt { q_tx_locals[pi..pi + 24].move_from(qc.lraw[..]); }
            q_tx_lens[q_tx_n] = n as i32;
            q_tx_bytes += n as i32;
            q_tx_n++;
            if q_tx_n >= Q_TX_MAX || q_tx_bytes >= 64800 { q_tx_flush_batch(); }
            rounds_done++;
            bytes_sent += n;
            if !q_conns.items[qi].live || q_conns.items[qi].closing { break; }
        }
        if rounds_done >= (Q_TX_MAX as i64) { hit_cap = true; }
    } else {
        while rounds_done < (Q_TX_MAX as i64) && bytes_sent < 64800 {
            var dlen: i64 = 0;
            for li in 3 {
                if !qc.tx_keys[li].ready { continue; }
                var avail = Q_MAX_DGRAM - dlen;
                if !qc.addr_validated {
                    let ar = q_amp_rem(qc);
                    if ar < avail { avail = ar; }
                }
                if avail < 64 { break; }
                let n = q_build_space_pkt(qi, li, avail, q_dgram[dlen..Q_MAX_DGRAM], false);
                if n > 0 {
                    dlen += n;
                    if li == QL_APP { break; }   // 1-RTT short header must be last in datagram
                }
            }
            if dlen == 0 { break; }
            q_tx_enqueue(fd, q_dgram[..dlen], qc.peer_raw[..], qc.lraw[..]);
            rounds_done++;
            bytes_sent += dlen;
            if !q_conns.items[qi].live || q_conns.items[qi].closing { break; }
        }
        if rounds_done >= (Q_TX_MAX as i64) || bytes_sent >= 64800 { hit_cap = true; }
    }
    if hit_cap && q_conns.items[qi].live && !q_conns.items[qi].closing && !q_conns.items[qi].mig_active {
        let qcr .= q_conns.items[qi];
        // Cap un-ACKed back-to-back GSO spin bursts at 128 KiB so receiver SO_RCVBUF (default 212 KiB) never tail-drops;
        // further trains up to full cwnd are driven via ACK clocking in q_on_ack.
        if qcr.in_flight < qcr.cwnd && qcr.in_flight < 131072 && (qcr.addr_validated || q_amp_rem(qcr) >= 64) {
            q_post_next(qi);
        }
    }
    if !q_tx_batching { q_tx_flush_batch(); }
    q_try_finish_drain(qi);
    q_update_timer(qi);
}

// ---- Incoming Packet Processing ----
fn q_handle_dgram(si: i64, dgram: const u8[:], pa: const u8[24], la: const u8[24]) {
    q_ensure_bufs();
    var pos: i64 = 0;
    let fd = hc_socks[si].fd as i32;
    let ai = q_match_addr(si, la);
    let def_srv = hc_addrs[ai].def_srv;
    while pos < dgram.len {
        let fb = dgram[pos];
        if (fb & 0x80) != 0 {
            // Long Header
            if pos + 7 > dgram.len { return; }
            let ver = ((dgram[pos + 1] as u32) << 24) | ((dgram[pos + 2] as u32) << 16)
                    | ((dgram[pos + 3] as u32) << 8) | dgram[pos + 4];
            if ver != Q_VER_1 { return; }
            let ptype = ((fb >> 4) & 3) as i64;
            var p = pos + 5;
            let dlen = dgram[p] as i64; p++;
            if dlen > 20 || p + dlen + 1 > dgram.len { return; }
            let dcid = dgram[p..p + dlen]; p += dlen;
            let slen = dgram[p] as i64; p++;
            if slen > 20 || p + slen > dgram.len { return; }
            let scid = dgram[p..p + slen]; p += slen;

            var tok_start: i64 = p;
            var tok_len: i64 = 0;
            if ptype == QPKT_INIT {
                var tl: u64 = 0;
                if !q_vi_dec(dgram, p, tl) || tl > ((dgram.len - p) as u64) { return; }
                tok_start = p;
                tok_len = tl as i64;
                p += tok_len;
            }
            var plen: u64 = 0;
            if !q_vi_dec(dgram, p, plen) || plen > ((dgram.len - p) as u64) { return; }
            let pn_off = p - pos;
            let pkt_end = p + (plen as i64);
            let pkt = dgram[pos..pkt_end];
            pos = pkt_end;

            // Skip 0-RTT packets cleanly (h3_ssl_early_data.t coalesces 0-RTT with Initial/1-RTT)
            if ptype == QPKT_0RTT || ptype == QPKT_RETRY { continue; }
            let li = if ptype == QPKT_INIT { QL_INIT } else { QL_HS };
            var qi = q_cid_find(dcid);
            if qi < 0 && ptype == QPKT_INIT && dgram.len >= 1200 && dcid.len >= 8 { qi = q_find_by_odcid(pa, dcid); }
            let is_new = qi < 0;
            var ufirst: u8 = 0;
            var pn: u64 = 0;
            var pt_len: i64 = -1;
            if is_new {
                if ptype != QPKT_INIT || hn_exiting { continue; }
                // RFC 9000 §14.1/§7.2: Initial datagram MUST be >= 1200 bytes with DCID >= 8 bytes
                if dgram.len < 1200 || dcid.len < 8 { continue; }
                var has_retry = false;
                var retry_exp: i64 = 0;
                var addr_valid = false;
                var todcid: u8[20] = [0; 20];
                var todcid_len: i32 = 0;
                if hc_srvs[def_srv].q_retry {
                    if tok_len == 0 {
                        q_send_retry(fd, pa, la, dcid, scid);
                        return;
                    }
                    let vr = q_verify_token(dgram[tok_start..tok_start + tok_len], pa, dcid, has_retry, retry_exp, todcid, todcid_len);
                    if vr < 0 {
                        q_send_retry(fd, pa, la, dcid, scid);
                        return;
                    }
                    if vr == 0 {
                        q_send_stateless_close(fd, pa, la, dcid, scid, QE_INVALID_TOKEN);
                        return;
                    }
                    addr_valid = true;
                }
                // Authenticate Client Initial BEFORE allocating QConn or SSL_new() to resist forged Initial floods.
                var init_rx = QKey {};
                var init_tx = QKey {};
                if !q_initial_keys(dcid, init_rx, init_tx) { continue; }
                pt_len = q_unprotect(pkt, pn_off, true, -1, init_rx, init_rx, ufirst, pn, q_ptbuf[..]);
                if pt_len < 0 {
                    q_key_free(init_rx);
                    q_key_free(init_tx);
                    continue;
                }
                if has_retry { q_retry_record(dgram[tok_start..tok_start + tok_len], retry_exp); }
                qi = q_create_conn(si, ai, pa, la, dcid, scid, has_retry, addr_valid, todcid[..todcid_len], init_rx, init_tx);
                if qi < 0 {
                    q_key_free(init_rx);
                    q_key_free(init_tx);
                    return;
                }
            }
            var qc .= q_conns.items[qi];
            if qc.closing { return; }
            if !is_new {
                if !qc.rx_keys[li].ready { continue; }
                pt_len = q_unprotect(pkt, pn_off, true, qc.sp[li].largest_rx,
                                     qc.rx_keys[li], qc.rx_keys[li], ufirst, pn, q_ptbuf[..]);
                if pt_len == -2 {
                    qc.rx_bytes += pkt.len;
                    q_close_conn(qi, false, QE_PROTOCOL);
                    return;
                }
                if pt_len < 0 { continue; }
            }
            qc.rx_bytes += pkt.len;
            qc.last_rx_ms = ht_mono;
            qc.idle_tx_armed = true;
            if li == QL_HS {
                qc.addr_validated = true;
                q_discard_space(qi, QL_INIT);
            }
            if q_ack_seen(qc.sp[li], pn) { continue; }
            var ack_el = false;
            if !q_process_frames(qi, li, q_ptbuf[..pt_len], pa, dgram.len, ack_el) { return; }
            if !q_conns.items[qi].live { return; }
            q_ack_record(q_conns.items[qi].sp[li], pn, ack_el);
            q_post(qi);
        } else {
            // Short Header (1-RTT): server SCID is always 8 bytes
            let pkt = dgram[pos..];
            pos = dgram.len;
            if pkt.len < 1 + 8 + 20 { return; }
            let dcid = pkt[1..9];
            let qi = q_cid_find(dcid);
            if qi < 0 { return; }
            var qc .= q_conns.items[qi];
            if qc.closing || !qc.hs_done || !qc.rx_keys[QL_APP].ready { return; }
            let pn_off: i64 = 9;
            // Peek unmasked first byte to check Key Phase bit (RFC 9001 §6)
            var mask: u8[5] = [0; 5];
            if tls_hp_mask(qc.rx_keys[QL_APP].hp, qc.rx_keys[QL_APP].cid, pkt[pn_off + 4..pn_off + 20], mask[..]) == 0 {
                return;
            }
            let ufirst0 = pkt[0] ^ (mask[0] & 0x1f);
            let kp = (ufirst0 >> 2) & 1;
            var ufirst: u8 = 0;
            var pn: u64 = 0;
            var pt_len: i64 = -1;
            if kp == qc.rx_phase {
                pt_len = q_unprotect_masked(pkt, pn_off, false, qc.sp[QL_APP].largest_rx,
                                            mask[..], qc.rx_keys[QL_APP], ufirst, pn, q_ptbuf[..]);
            } else {
                // Try previous phase first (reordered packet), else pre-derived next phase (Key Update, zero per-packet HKDF!)
                if qc.rx_app_prev.ready {
                    pt_len = q_unprotect_masked(pkt, pn_off, false, qc.sp[QL_APP].largest_rx,
                                                mask[..], qc.rx_app_prev, ufirst, pn, q_ptbuf[..]);
                }
                if pt_len == -1 && qc.hs_confirmed && qc.rx_app_next.ready {
                    pt_len = q_unprotect_masked(pkt, pn_off, false, qc.sp[QL_APP].largest_rx,
                                                mask[..], qc.rx_app_next, ufirst, pn, q_ptbuf[..]);
                    if pt_len >= 0 {
                        if (pn as i64) <= qc.sp[QL_APP].largest_rx {
                            pt_len = -1;
                        } else {
                            // Rate-limit peer-initiated Key Updates (do not penalize or re-rotate on replies to our own TX rotation).
                            let peer_init = qc.tx_phase != kp;
                            if peer_init && qc.ku_count >= 16 && qc.ku_rx_bytes < 1048576 {
                                q_close_conn(qi, false, QE_KEY_UPDATE);
                                return;
                            }
                            // Commit RX Key Update (RFC 9001 §6.1, quic_key_update.t)
                            var nxt = qc.rx_app_next;
                            qc.rx_app_next = QKey {};
                            nxt.hp = qc.rx_keys[QL_APP].hp;
                            qc.rx_keys[QL_APP].hp = 0;
                            q_key_free(qc.rx_app_prev);
                            qc.rx_app_prev = qc.rx_keys[QL_APP];
                            qc.rx_prev_exp_ms = ht_mono + 3 * q_pto_ms(qc);
                            qc.rx_keys[QL_APP] = nxt;
                            qc.rx_phase = kp;
                            let _ = q_key_update(qc.rx_keys[QL_APP], 0, qc.rx_app_next);
                            if peer_init {
                                if qc.ku_count < 16 { qc.ku_count++; }
                                qc.ku_rx_bytes = 0;
                                if q_key_rotate_tx(qc.tx_keys[QL_APP]) {
                                    qc.tx_phase = qc.tx_phase ^ 1;
                                    qc.tx_app_pkts = 0;
                                    qc.ku_min_ack_pn = qc.sp[QL_APP].next_pn as i64;
                                }
                            }
                        }
                    }
                }
            }
            if pt_len == -2 {
                q_close_conn(qi, false, QE_PROTOCOL);
                return;
            }
            if pt_len < 0 {
                qc.aead_fail++;
                if qc.aead_fail >= 65536 { q_close_conn(qi, false, QE_AEAD_LIMIT); }
                return;
            }
            qc.rx_bytes += pkt.len;
            qc.ku_rx_bytes += pkt.len;
            qc.last_rx_ms = ht_mono;
            qc.idle_tx_armed = true;
            qc.addr_validated = true;
            if qc.hs_done {
                q_discard_space(qi, QL_INIT);
                q_discard_space(qi, QL_HS);
            }
            if q_ack_seen(qc.sp[QL_APP], pn) { return; }
            var ack_el = false;
            if !q_process_frames(qi, QL_APP, q_ptbuf[..pt_len], pa, dgram.len, ack_el) { return; }
            if !q_conns.items[qi].live { return; }
            q_ack_record(q_conns.items[qi].sp[QL_APP], pn, ack_el);
            q_post(qi);
        }
    }
}

// Entry point from http_worker_loop on EPOLLIN for hc_socks[si].quic
fn q_udp_recv(si: i64) {
    let fd = hc_socks[si].fd as i32;
    if fd < 0 { return; }
    q_ensure_bufs();
    if q_rx_batch.len < 262144 { q_rx_batch.resize(262144, 0); }
    let want_pkt = hc_socks[si].wildcard || hc_is_wild(hc_socks[si].addr);
    var pa: u8[24] = [0; 24];
    var la: u8[24] = [0; 24];
    q_tx_batching = true;
    for batch in 16 {
        let cnt = if want_pkt { sio_recvmmsg_pkt(fd, q_rx_batch[..], 16384, q_rx_peers[..], q_rx_locals[..], q_rx_lens[..], 16) }
                  else { sio_recvmmsg(fd, q_rx_batch[..], 16384, q_rx_peers[..], q_rx_lens[..], 16) };
        if cnt <= 0 { break; }
        for j in cnt {
            let n: i64 = q_rx_lens[j];
            if n <= 0 || n > 16384 { continue; }
            let poff = j * 24;
            pa[..].move_from(q_rx_peers[poff..poff + 24]);
            if want_pkt { la[..].move_from(q_rx_locals[poff..poff + 24]); }
            let boff = j * 16384;
            q_handle_dgram(si, q_rx_batch[boff..boff + n], pa, la);
        }
        if cnt < 16 { break; }
    }
    q_tx_batching = false;
    q_run_posted();
    q_tx_flush_batch();
}

// Entry point from http_worker_loop on EPOLLIN for a per-connection SIGQUIT draining UDP socket
fn q_drain_recv(qi: i64) {
    if qi < 0 || qi >= q_conns.items.len { return; }
    let fd = q_conns.items[qi].drain_fd;
    let si = q_conns.items[qi].sock;
    if !q_conns.items[qi].live || fd < 0 { return; }
    q_ensure_bufs();
    if q_rx_batch.len < 262144 { q_rx_batch.resize(262144, 0); }
    var pa: u8[24] = [0; 24];
    var la: u8[24] = [0; 24];
    q_tx_batching = true;
    for batch in 16 {
        let cnt = sio_recvmmsg(fd, q_rx_batch[..], 16384, q_rx_peers[..], q_rx_lens[..], 16);
        if cnt <= 0 { break; }
        for j in cnt {
            if !q_conns.items[qi].live { break; }
            let n: i64 = q_rx_lens[j];
            if n <= 0 || n > 16384 { continue; }
            let poff = j * 24;
            pa[..].move_from(q_rx_peers[poff..poff + 24]);
            let boff = j * 16384;
            q_handle_dgram(si, q_rx_batch[boff..boff + n], pa, la);
        }
        if !q_conns.items[qi].live || cnt < 16 { break; }
    }
    q_tx_batching = false;
    q_run_posted();
    q_tx_flush_batch();
}

fn q_run_posted() {
    q_tx_batching = true;
    var k: i64 = 0;
    while k < q_posted.len {
        let p = q_posted[k];
        k++;
        if p.qi >= 0 && p.qi < q_conns.items.len && q_conns.items[p.qi].live && q_conns.items[p.qi].gen == p.gen {
            q_conns.items[p.qi].posted = false;
            q_flush(p.qi);
        }
    }
    q_posted.clear();
    q_tx_batching = false;
    q_tx_flush_batch();
}

// ---- Timers (Loss / PTO / Idle / Close) ----
fn q_base_pto_ms(qc: QConn&) -> i64 {
    var pto = qc.srtt_ms + (if 4 * qc.rttvar_ms > 10 { 4 * qc.rttvar_ms } else { 10 }) + 25;
    if pto < 250 { pto = 250; }
    return pto;
}

fn q_pto_ms(qc: QConn&) -> i64 {
    var sh = qc.pto_count;
    if sh > 4 { sh = 4; }
    return q_base_pto_ms(qc) << sh;
}

inline fn q_timer_track(ms: i64) {
    if ms > 0 && (q_min_timer_ms == 0 || ms < q_min_timer_ms) { q_min_timer_ms = ms; }
}

fn q_update_timer(qi: i64) {
    var qc .= q_conns.items[qi];
    if !qc.live { return; }
    if qc.closing { qc.timer_ms = qc.close_at; q_timer_track(qc.timer_ms); return; }
    let base_pto = q_base_pto_ms(qc);
    let pto = q_pto_ms(qc);
    let eff_idle = if 3 * base_pto > qc.idle_ms { 3 * base_pto } else { qc.idle_ms };
    var next_ms = (if qc.last_rx_ms > qc.last_tx_ms { qc.last_rx_ms } else { qc.last_tx_ms }) + eff_idle;
    if !qc.hs_done && qc.start_ms + 10000 < next_ms { next_ms = qc.start_ms + 10000; }
    if qc.rx_prev_exp_ms > 0 && qc.rx_prev_exp_ms < next_ms { next_ms = qc.rx_prev_exp_ms; }
    let can_pto = qc.addr_validated || q_amp_rem(qc) >= 64;
    for li in 3 {
        let sp .= qc.sp[li];
        if sp.loss_time > 0 && sp.loss_time < next_ms { next_ms = sp.loss_time; }
        if can_pto && sp.sent_head >= 0 && sp.last_ae_ms > 0 {
            let pt = sp.last_ae_ms + pto;
            if pt < next_ms { next_ms = pt; }
        }
    }
    qc.timer_ms = next_ms;
    q_timer_track(next_ms);
}

fn q_timer_wait(cur_ms: i32) -> i32 {
    if q_live == 0 { q_min_timer_ms = 0; return cur_ms; }
    if q_min_timer_ms == 0 {
        for i in q_conns.items.len {
            let qc .= q_conns.items[i];
            if qc.live && qc.timer_ms > 0 && (q_min_timer_ms == 0 || qc.timer_ms < q_min_timer_ms) {
                q_min_timer_ms = qc.timer_ms;
            }
        }
    }
    if q_min_timer_ms <= 0 { return cur_ms; }
    var d = q_min_timer_ms - ht_mono;
    if d < 1 { d = 1; }
    if d > 2147483647 { d = 2147483647; }
    return if cur_ms < 0 || (d as i32) < cur_ms { d as i32 } else { cur_ms };
}

fn q_run_timers() {
    if q_live == 0 { q_min_timer_ms = 0; return; }
    if q_min_timer_ms > 0 && ht_mono < q_min_timer_ms { return; }
    q_ensure_bufs();
    q_min_timer_ms = 0;
    q_tx_batching = true;
    for i in q_conns.items.len {
        let qc .= q_conns.items[i];
        if !qc.live || qc.timer_ms <= 0 { continue; }
        if ht_mono < qc.timer_ms { q_timer_track(qc.timer_ms); continue; }
        if qc.closing {
            q_destroy_conn(i);
            continue;
        }
        // 10s handshake timeout resists slow-handshake slot exhaustion.
        if !qc.hs_done && ht_mono >= qc.start_ms + 10000 {
            q_destroy_conn(i);
            continue;
        }
        if qc.rx_prev_exp_ms > 0 && ht_mono >= qc.rx_prev_exp_ms {
            q_key_free(q_conns.items[i].rx_app_prev);
            q_conns.items[i].rx_prev_exp_ms = 0;
        }
        let base_pto = q_base_pto_ms(qc);
        let pto = q_pto_ms(qc);
        let eff_idle = if 3 * base_pto > qc.idle_ms { 3 * base_pto } else { qc.idle_ms };
        let last_act = if qc.last_rx_ms > qc.last_tx_ms { qc.last_rx_ms } else { qc.last_tx_ms };
        if ht_mono >= last_act + eff_idle {
            q_destroy_conn(i);
            continue;
        }
        // Loss time or PTO firing (RFC 9002 §6.2.2.1: never fire PTO while anti-amplification limited)
        var fired_pto = false;
        let can_pto = qc.addr_validated || q_amp_rem(qc) >= 64;
        for li in 3 {
            if !q_conns.items[i].live { break; }
            if q_conns.items[i].sp[li].loss_time > 0 && ht_mono >= q_conns.items[i].sp[li].loss_time {
                q_detect_lost(i, li);
            }
            if can_pto && q_conns.items[i].sp[li].sent_head >= 0 && q_conns.items[i].sp[li].last_ae_ms > 0
                && ht_mono >= q_conns.items[i].sp[li].last_ae_ms + pto {
                if li == QL_APP {
                    if q_conns.items[i].mig_active {
                        // Re-probe the migrating path on PTO only within 3x anti-amplification budget.
                        if q_conns.items[i].mig_rx_bytes * 3 - q_conns.items[i].mig_tx_bytes >= 64 {
                            q_conns.items[i].need_path_chal = true;
                        }
                    } else {
                        // RFC 9002 §6.2.4: send PING probe in 1-RTT without bypassing cwnd or duplicating CRYPTO
                        q_send_ping_pkt(i);
                    }
                } else {
                    let p = q_conns.items[i].sp[li].sent_head;
                    if p >= 0 {
                        var pk = q_pkts.items[p];
                        q_requeue_pkt(i, pk);
                    }
                    let fd = q_conn_fd(q_conns.items[i]);
                    let n = q_build_space_pkt(i, li, Q_MAX_DGRAM, q_dgram[..Q_MAX_DGRAM], true);
                    if n > 0 && fd >= 0 { q_tx_enqueue(fd, q_dgram[..n], q_conns.items[i].peer_raw[..], q_conns.items[i].lraw[..]); }
                }
                fired_pto = true;
            }
        }
        if q_conns.items[i].live {
            if fired_pto { q_conns.items[i].pto_count++; }
            q_flush(i);
        }
    }
    q_tx_batching = false;
    q_tx_flush_batch();
}

// ---- Worker Lifecycle: Drain (worker_connections), Graceful Shutdown (SIGQUIT), Force Close ----
// Prioritize evicting incomplete handshakes (!hs_done) before idle established connections.
fn q_drain(exclude_qi: i64) -> i64 {
    var closed: i64 = 0;
    for i in q_conns.items.len {
        if closed >= 16 { break; }
        if i == exclude_qi { continue; }
        let qc .= q_conns.items[i];
        if !qc.live || qc.hs_done { continue; }
        q_destroy_conn(i);
        closed++;
    }
    for i in q_conns.items.len {
        if closed >= 16 { break; }
        if i == exclude_qi { continue; }
        let qc .= q_conns.items[i];
        if !qc.live || qc.active_reqs > 0 { continue; }
        q_destroy_conn(i);
        closed++;
    }
    return closed;
}

fn q_sock_needed(si: i64) -> bool {
    if q_live == 0 { return false; }
    for i in q_conns.items.len {
        let qc .= q_conns.items[i];
        if qc.live && qc.sock == si && qc.drain_fd < 0 { return true; }
    }
    return false;
}

fn q_shutdown(ep: i32, tok_base: u64) {
    q_ep = ep;
    for i in q_conns.items.len {
        if !q_conns.items[i].live { continue; }
        // Migrate draining connections off shared SO_REUSEPORT UDP listeners onto 4-tuple connected sockets
        // so the exiting worker can close the shared listener immediately (zero Initial/ACK theft across SIGHUP).
        // If bind fails (e.g. unprivileged worker on port < 1024), drain_fd stays -1 and q_sock_needed keeps s.fd open.
        if q_conns.items[i].drain_fd < 0 {
            let s .= hc_socks[q_conns.items[i].sock];
            if s.rp_n > 0 && ep >= 0 {
                var stage: i32 = 0;
                let xi = hc_xa(s.addr);
                let is_v6 = xi >= 0 && hc_xaddrs[xi].fam == 6;
                let dfd = if is_v6 { sio_udp_listen6(hc_xaddrs[xi].a6, s.port as i32, 1, if s.v6only { 1 } else { 0 }, stage) }
                          else { sio_udp_listen4(s.addr, s.port as i32, 1, stage) };
                if dfd >= 0 {
                    if sio_udp_connect(dfd, q_conns.items[i].peer_raw[..]) == 0 {
                        if is_v6 { let _ = sio_udp_df6(dfd); } else { let _ = sio_udp_df(dfd); }
                        q_conns.items[i].drain_fd = dfd;
                        io_epoll_ctl(ep, 1, dfd, tok_base | (i as u64), EPOLLIN);
                    } else {
                        io_close(dfd);
                    }
                }
            }
        }
        if q_conns.items[i].h3 >= 0 { h3_on_shutdown(i); }
        else { q_close_conn(i, false, QE_NO_ERROR); }
    }
    q_run_posted();
}

fn q_close_all() {
    for i in q_conns.items.len {
        if q_conns.items[i].live { q_destroy_conn(i); }
    }
}
