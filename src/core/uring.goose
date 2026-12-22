// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Per-worker Linux io_uring socket engine (multishot accept, provided-buffer multishot recv,
// fixed-arena double-buffered send, async close/cancel, and hybrid epoll polling).
// Owns all connection/ring state in pure Goose; native/uring.h only wraps the kernel ring syscalls.
import std;
import slice_pool;
import core.sys;

let UR_TAG_IGNORE: u64 = 0;
let UR_TAG_EP: u64 = 1;
let UR_TAG_ACCEPT: u64 = 2;
let UR_TAG_RECV: u64 = 3;
let UR_TAG_SEND: u64 = 4;
let UR_TAG_POLLOUT: u64 = 5;
let UR_TAG_LOG: u64 = 6;

let UR_CQE_BUFFER: u32 = 1;
let UR_CQE_MORE: u32 = 2;

let UR_PBUF_N_G: i64 = 1024;
let UR_PBUF_SZ_G: i64 = 4096;
let UR_RX_ARENA_SZ: i64 = 4194304;
let UR_REARM_BUDGET: i64 = 512;
let UR_REARM_PRIO_BUDGET: i64 = 64;
let UR_FIXED_N_G: i64 = 4096;
let UR_TX_N_G: i64 = 1536;
let UR_TX_SZ_G: i64 = 16384;
let UR_TX_GROW_STEP: i32 = 4;
let UR_RX_HIGH: i64 = 65536;
let UR_RX_LOW: i64 = 32768;
var ur_rx_high_cur: i64 = UR_RX_HIGH;
var ur_rx_low_cur: i64 = UR_RX_LOW;

inline fn ur_set_rx_tight(tight: bool) {
    if tight {
        ur_rx_high_cur = 16384;
        ur_rx_low_cur = 8192;
    } else {
        ur_rx_high_cur = UR_RX_HIGH;
        ur_rx_low_cur = UR_RX_LOW;
    }
}
let UR_EAGAIN: i64 = 11;
let UR_EPOLLIN: u32 = 1;
let UR_EPOLLOUT: u32 = 4;

// UrConn.flags bits
let URF_ACTIVE: u8 = 1;
let URF_RX_ARMED: u8 = 2;
let URF_RX_CANCELING: u8 = 4;
let URF_PO_ARMED: u8 = 8;
let URF_EOF: u8 = 16;
let URF_TX_WAKE: u8 = 32;
let URF_FIXED: u8 = 64;
let URF_REARM_Q: u8 = 128;

// UrTxSlot.flags bits
let URT_USED: u8 = 1;
let URT_IN_DIRTY: u8 = 2;
let URT_SUBMITTED: u8 = 4;
let URT_CLOSE_AFTER: u8 = 8;
let URT_SHUT_AFTER: u8 = 16;
let URT_ABORT: u8 = 32;
let URT_MORE: u8 = 64;
let URT_RX_CANCEL: u8 = 128;

// UrTxSlot.flags2 bits
let URT2_CLOSE_LINKED: u8 = 1;

checkfree inline fn ur_ud(tag: u64, gen: u32, idx: i64) -> u64 {
    return (tag << 60) | (((gen & 0x0fffffff) as! u64) << 32) | ((idx as! u64) & 0xffffffff);
}
checkfree inline fn ur_ud_tag(ud: u64) -> u64 { return ud >> 60; }
checkfree inline fn ur_ud_gen(ud: u64) -> u32 { return ((ud >> 32) & 0x0fffffff) as! u32; }
checkfree inline fn ur_ud_idx(ud: u64) -> i64 { return (ud & 0xffffffff) as! i64; }
checkfree inline fn ur_rx_base_off(bid: i32, off: i32) -> i64 { return ((bid as i64) << 12) + off; }
checkfree inline fn ur_tx_base_off(si: i32, off: i32) -> i64 { return ((si as i64) << 14) + off; }

// Exact 64 bytes (1 cache line, naturally aligned under #pragma pack(push, 1)).
struct UrConn {
    rx_off: i64 = 0,
    rx_cap: i64 = 0,
    rx_pos: i64 = 0,
    rx_len: i64 = 0,
    fd: i32 = -1,
    gen: u32 = 0,
    err: i32 = 0,
    tx_slot: i32 = -1,
    tx_next: i32 = -1,
    tx_err: i32 = 0,
    flags: u8 = 0,
    rsv0: u8 = 0,
    rsv1: u8 = 0,
    rsv2: u8 = 0,
    rsv3: u32 = 0,
}

// Exact 32 bytes (2 slots per cache line, naturally aligned under #pragma pack(push, 1)).
struct UrTxSlot {
    fd: i32 = -1,
    conn: i32 = -1,
    cgen: u32 = 0,
    tgen: u32 = 0,
    off: i32 = 0,
    len: i32 = 0,
    next_slot: i16 = -1,
    flags: u8 = 0,
    flags2: u8 = 0,
    rsv1: u32 = 0,
}

var ur_active: bool = false;
var ur_ep_armed: bool = false;
var ur_listen_retry: bool = false;
var ur_tx_has_closing: bool = false;
var ur_conns: UrConn[>..<] = [];
var ur_conn0 = UrConn {};
var ur_rx_mem = slice_pool<u8> {};
var ur_rx_freed: i64 = 0;
// Small 2-class run cache (4 KB and 8 KB, up to 32 runs each = 384 KB max) avoids slice_pool zero-fill
// churn on hot 4-8 KB multi-buffer requests while releasing all runs on idle trim.
let UR_RX_KEEP = 32;
var ur_rx_c4: i64[32] = [0; 32];
var ur_rx_c4_n: i64 = 0;
var ur_rx_c8: i64[32] = [0; 32];
var ur_rx_c8_n: i64 = 0;

// Goose-owned zero-copy RX (provided buffer ring) and TX (lazily grown 16 KB send slots) arenas.
// Grow-only u8[>..] globals each own a dedicated 256 MB gs_stack whose base never moves and never shrinks.
var ur_rx_arena: u8[>..] = [];
var ur_tx_arena: u8[>..] = [];
var ur_tx: UrTxSlot[>..<] = [];
var ur_tx_grown: i32 = 0;
var ur_tx_free: i32[>..<] = [];
var ur_tx_dirty: i32[>..<] = [];
var ur_tx_waiters: u64[>..<] = [];
var ur_wake_q: u64[>..<] = [];
var ur_rearm_q: u64[>..<] = [];
var ur_rearm_head: i64 = 0;
var ur_rearm_prio_q: u64[>..<] = [];
var ur_rearm_prio_head: i64 = 0;
var ur_closeq: i64[>..<] = [];
var ur_listen_armed: bool[>..<] = [];

// Async access_log (IORING_OP_WRITE) state; ur_log_buf is grow-only so its pointer stays stable while in flight.
var ur_log_buf: u8[>..] = [];
var ur_log_fd: i32 = -1;
var ur_log_off: i64 = 0;
var ur_log_len: i64 = 0;
var ur_log_busy: bool = false;
var ur_deferred_cqes: UrCqe[>..<] = [];

// Zero-extra-copy cursor into the currently dispatched provided-buffer RECV CQE.
var ur_cur_idx: i64 = -1;
var ur_cur_gen: u32 = 0;
var ur_cur_bid: i32 = -1;
var ur_cur_pos: i32 = 0;
var ur_cur_len: i32 = 0;

fn ur_init() -> bool {
    zero_grow(ur_rx_arena, UR_RX_ARENA_SZ);
    // Release physical zero pages before registering with io_uring so idle/UDP workers fault 0 B
    // and TCP workers only fault the exact provided buffers actually filled by kernel recv.
    ur_madvise_drop(ur_rx_arena[..UR_RX_ARENA_SZ]);
    ur_active = ur_setup(ur_rx_arena[..UR_RX_ARENA_SZ]) == 1;
    if !ur_active { return false; }
    ur_ep_armed = false;
    ur_listen_retry = false;
    ur_tx_has_closing = false;
    ur_rx_high_cur = UR_RX_HIGH;
    ur_rx_low_cur = UR_RX_LOW;
    ur_tx_free.clear();
    // Re-populate free list for any slots already backed in ur_tx_arena.
    var i: i32 = ur_tx_grown - 1;
    while i >= 0 {
        ur_tx[i] = UrTxSlot {};
        ur_tx_free.push(i);
        i--;
    }
    ur_tx_dirty.clear();
    ur_tx_waiters.clear();
    ur_wake_q.clear();
    ur_rearm_q.clear();
    ur_rearm_head = 0;
    ur_rearm_prio_q.clear();
    ur_rearm_prio_head = 0;
    ur_rx_c4_n = 0;
    ur_rx_c8_n = 0;
    ur_closeq.clear();
    ur_listen_armed.clear();
    ur_log_fd = -1;
    ur_log_off = 0;
    ur_log_len = 0;
    ur_log_busy = false;
    ur_deferred_cqes.clear();
    return true;
}

fn ur_deinit() {
    if ur_active {
        ur_shutdown();
        ur_active = false;
    }
}

inline fn ur_close_fd_now(fd: i32, needs_cancel: bool) {
    if fd < 0 { return; }
    if needs_cancel {
        if ur_prep_cancel_and_close(fd) < 0 { io_close(fd); }
    } else {
        if ur_prep_close(fd) < 0 { io_close(fd); }
    }
}

inline fn ur_shutdown_fd_now(fd: i32) {
    if fd < 0 { return; }
    if ur_prep_shutdown_wr(fd) < 0 { io_shutdown_wr(fd); }
}

fn ur_rx_free(u: UrConn&) {
    if u.rx_cap > 0 {
        if u.rx_cap == 4096 && ur_rx_c4_n < UR_RX_KEEP {
            ur_rx_c4[ur_rx_c4_n] = u.rx_off;
            ur_rx_c4_n++;
        } else if u.rx_cap == 8192 && ur_rx_c8_n < UR_RX_KEEP {
            ur_rx_c8[ur_rx_c8_n] = u.rx_off;
            ur_rx_c8_n++;
        } else {
            ur_rx_mem.free_slice(ur_rx_mem.items[u.rx_off..u.rx_off + u.rx_cap]);
            ur_rx_freed += u.rx_cap;
        }
        u.rx_off = 0;
        u.rx_cap = 0;
    }
    u.rx_pos = 0;
    u.rx_len = 0;
}

inline fn ur_all_tx_idle() -> bool {
    return ur_tx_free.len == ur_tx_grown && ur_tx_dirty.len == 0 && ur_closeq.len == 0 && !ur_log_busy;
}

fn ur_log_submit(fd: i32, data: const u8[:]) -> bool {
    if !ur_active || ur_log_busy || fd < 0 || data.len == 0 { return false; }
    zero_grow(ur_log_buf, data.len);
    ur_log_buf[..data.len].move_from(data);
    let ud = ur_ud(UR_TAG_LOG, 0, 0);
    var rc = ur_prep_write_append(fd, ur_log_buf[..data.len], ud);
    if rc < 0 {
        ur_submit_now();
        rc = ur_prep_write_append(fd, ur_log_buf[..data.len], ud);
    }
    if rc < 0 { return false; }
    ur_log_fd = fd;
    ur_log_off = 0;
    ur_log_len = data.len;
    ur_log_busy = true;
    return true;
}

fn ur_log_complete(res: i32) {
    if !ur_log_busy { return; }
    if res > 0 && ur_log_off + res < ur_log_len {
        ur_log_off += res;
        let ud = ur_ud(UR_TAG_LOG, 0, 0);
        var rc = ur_prep_write_append(ur_log_fd, ur_log_buf[ur_log_off..ur_log_len], ud);
        if rc < 0 {
            ur_submit_now();
            rc = ur_prep_write_append(ur_log_fd, ur_log_buf[ur_log_off..ur_log_len], ud);
        }
        if rc == 0 { return; }
        while ur_log_off < ur_log_len {
            let w = io_write(ur_log_fd, ur_log_buf[ur_log_off..ur_log_len]);
            if w <= 0 { break; }
            ur_log_off += w;
        }
    }
    ur_log_busy = false;
    ur_log_fd = -1;
    ur_log_off = 0;
    ur_log_len = 0;
}

// Synchronous barrier for any in-flight async access_log write (before log rotation, closing FIN, or exit).
// Non-LOG CQEs that arrive while waiting are preserved FIFO in ur_deferred_cqes.
fn ur_log_drain() {
    if !ur_active || !ur_log_busy { return; }
    var tmp: UrCqe[64] = [UrCqe { ud: 0, res: 0, flags: 0 }; 64];
    while ur_log_busy {
        let nc = ur_submit_wait(tmp, 1000);
        if nc < 0 {
            ur_log_busy = false;
            ur_log_fd = -1;
            ur_log_off = 0;
            ur_log_len = 0;
            break;
        }
        for i in nc {
            let cqe = tmp[i];
            if ur_ud_tag(cqe.ud) == UR_TAG_LOG {
                ur_log_complete(cqe.res);
            } else {
                ur_deferred_cqes.push(cqe);
            }
        }
    }
}

// Registers a long-lived keepalive / H2 / TLS connection fd in io_uring's sparse fixed-file table
// so subsequent IORING_OP_SEND SQEs avoid kernel fget/fput refcount atomics.
fn ur_conn_promote_fixed_slow(idx: i64) {
    var u .= ur_conns[idx];
    if u.fd < 0 { return; }
    if ur_fixed_set(idx as! i32, u.fd) == 0 {
        u.flags = u.flags | URF_FIXED;
    }
}

inline fn ur_conn_promote_fixed(idx: i64) {
    if !ur_active || idx < 0 || idx >= UR_FIXED_N_G || idx >= ur_conns.len { return; }
    if (ur_conns[idx].flags & (URF_ACTIVE | URF_FIXED)) != URF_ACTIVE { return; }
    ur_conn_promote_fixed_slow(idx);
}

fn ur_mem_trim(idle: bool) {
    if !ur_active { return; }
    if idle {
        while ur_rx_c4_n > 0 {
            ur_rx_c4_n--;
            let off = ur_rx_c4[ur_rx_c4_n];
            ur_rx_mem.free_slice(ur_rx_mem.items[off..off + 4096]);
            ur_rx_freed += 4096;
        }
        while ur_rx_c8_n > 0 {
            ur_rx_c8_n--;
            let off = ur_rx_c8[ur_rx_c8_n];
            ur_rx_mem.free_slice(ur_rx_mem.items[off..off + 8192]);
            ur_rx_freed += 8192;
        }
    }
    if ur_rx_freed >= (if idle { 65536 } else { 1048576 }) {
        ur_rx_mem.trim();
        ur_rx_freed = 0;
    }
    if idle && ur_tx_grown > 0 && ur_tx_free.len == ur_tx_grown {
        ur_madvise_drop(ur_tx_arena[..]);
    }
    if idle && !ur_log_busy && ur_log_buf.len > 0 {
        ur_madvise_drop(ur_log_buf[..]);
    }
}

fn ur_ensure_conn(idx: i64) {
    if idx < ur_conns.len { return; }
    while ur_conns.len <= idx { ur_conns.push(ur_conn0); }
}

inline fn ur_wake_push(idx: i64, gen: u32) {
    ur_wake_q.push(ur_ud(0, gen, idx));
}

inline fn ur_rearm_push(idx: i64, gen: u32) {
    if idx >= 0 && idx < ur_conns.len {
        var u .= ur_conns[idx];
        if (u.flags & URF_REARM_Q) != 0 { return; }
        u.flags = u.flags | URF_REARM_Q;
    }
    ur_rearm_q.push(ur_ud(0, gen, idx));
}

// Priority re-arm queue for newly accepted connections (first request) so bulk keepalive floods cannot starve admission.
inline fn ur_rearm_push_prio(idx: i64, gen: u32) {
    if idx >= 0 && idx < ur_conns.len {
        var u .= ur_conns[idx];
        if (u.flags & URF_REARM_Q) != 0 { return; }
        u.flags = u.flags | URF_REARM_Q;
    }
    ur_rearm_prio_q.push(ur_ud(0, gen, idx));
}

inline fn ur_rearm_pending() -> bool {
    return ur_rearm_prio_head < ur_rearm_prio_q.len || ur_rearm_head < ur_rearm_q.len;
}

fn ur_conn_arm_recv(idx: i64) {
    var u .= ur_conns[idx];
    if (u.flags & (URF_ACTIVE | URF_RX_ARMED | URF_EOF)) != URF_ACTIVE || u.err != 0 || u.fd < 0 { return; }
    if ur_prep_recv_multi(u.fd, ur_ud(UR_TAG_RECV, u.gen, idx)) == 0 {
        u.flags = u.flags | URF_RX_ARMED;
    } else {
        ur_rearm_push(idx, u.gen);
    }
}

fn ur_conn_attach(idx: i64, gen: u32, fd: i32) {
    ur_ensure_conn(idx);
    var u .= ur_conns[idx];
    if u.rx_cap > 0 { ur_rx_free(u); }
    u.rx_off = 0; u.rx_cap = 0; u.rx_pos = 0; u.rx_len = 0;
    u.fd = fd; u.gen = gen; u.err = 0;
    u.tx_slot = -1; u.tx_next = -1; u.tx_err = 0;
    u.flags = URF_ACTIVE;
    // Arm single-shot provided-buffer RECV for the initial request: Connection: close avoids ASYNC_CANCEL + -ECANCELED CQE;
    // keepalive / H2 / partial reads automatically upgrade to multishot RECV via ur_conn_arm_recv().
    if ur_prep_recv_once(fd, ur_ud(UR_TAG_RECV, gen, idx)) == 0 {
        u.flags = u.flags | URF_RX_ARMED;
    } else {
        ur_rearm_push_prio(idx, gen);
    }
}

// Copies bytes from a provided buffer in ur_rx_arena directly into the connection's spill buffer.
// min_cap gives a coalescing capacity hint (<= UR_RX_HIGH) so adjacent CQEs allocate once without realloc.
fn ur_spill_pbuf_cap(idx: i64, bid: i32, off: i32, n: i32, min_cap: i64) {
    if n <= 0 || bid < 0 || bid >= (UR_PBUF_N_G as! i32) || off < 0 || off >= UR_PBUF_SZ_G { return; }
    var take: i64 = n;
    if off + take > UR_PBUF_SZ_G { take = UR_PBUF_SZ_G - off; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return; }
    let have = u.rx_len - u.rx_pos;
    if have == 0 { u.rx_pos = 0; u.rx_len = 0; }
    else if u.rx_pos > 0 && u.rx_len + take > u.rx_cap {
        ur_rx_mem.items[u.rx_off..u.rx_off + have].move_from(ur_rx_mem.items[u.rx_off + u.rx_pos..u.rx_off + u.rx_len]);
        u.rx_pos = 0;
        u.rx_len = have;
    }
    var need = u.rx_len + take;
    if u.rx_cap == 0 && min_cap > need {
        need = if min_cap > ur_rx_high_cur { ur_rx_high_cur } else { min_cap };
    }
    if need > u.rx_cap {
        var nc = if u.rx_cap < 4096 { 4096 } else { u.rx_cap };
        while nc < need { nc *= 2; }
        if u.rx_cap == 0 {
            if nc == 4096 && ur_rx_c4_n > 0 {
                ur_rx_c4_n--;
                u.rx_off = ur_rx_c4[ur_rx_c4_n];
            } else if nc == 8192 && ur_rx_c8_n > 0 {
                ur_rx_c8_n--;
                u.rx_off = ur_rx_c8[ur_rx_c8_n];
            } else {
                let s = ur_rx_mem.alloc_slice(nc);
                u.rx_off = ur_rx_mem.items.range_index(s);
            }
        } else {
            let s = ur_rx_mem.realloc_slice(ur_rx_mem.items[u.rx_off..u.rx_off + u.rx_cap], nc);
            u.rx_off = ur_rx_mem.items.range_index(s);
        }
        u.rx_cap = nc;
    }
    let ro = ur_rx_base_off(bid, off);
    ur_rx_mem.items[u.rx_off + u.rx_len..u.rx_off + u.rx_len + take].move_from(ur_rx_arena[ro..ro + take]);
    u.rx_len += take;
}

inline fn ur_spill_pbuf(idx: i64, bid: i32, off: i32, n: i32) {
    ur_spill_pbuf_cap(idx, bid, off, n, 0);
}

// Total buffered + zero-copy RX bytes currently available to read without blocking.
inline fn ur_conn_rx_avail(idx: i64) -> i64 {
    if idx < 0 || idx >= ur_conns.len { return 0; }
    let u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return 0; }
    var avail = u.rx_len - u.rx_pos;
    if ur_cur_bid >= 0 && ur_cur_idx == idx && ur_cur_gen == u.gen && ur_cur_pos < ur_cur_len {
        avail += ur_cur_len - ur_cur_pos;
    }
    return avail;
}

// True when the peer has already delivered EOF or an RX socket error on this io_uring connection.
inline fn ur_conn_rx_closed(idx: i64) -> bool {
    if idx < 0 || idx >= ur_conns.len { return false; }
    let u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return false; }
    return (u.flags & URF_EOF) != 0 || u.err != 0;
}

// True when the connection has an active final TX slot not yet submitted to the kernel ring.
inline fn ur_conn_tx_unsubmitted(idx: i64) -> bool {
    if idx < 0 || idx >= ur_conns.len { return false; }
    let u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return false; }
    if u.tx_next >= 0 { return (ur_tx[u.tx_next].flags & URT_SUBMITTED) == 0; }
    if u.tx_slot >= 0 { return (ur_tx[u.tx_slot].flags & URT_SUBMITTED) == 0; }
    return false;
}

// Drops all buffered spill and zero-copy RX bytes for a connection entering CS_LINGER; returns bytes discarded.
fn ur_conn_rx_discard(idx: i64) -> i64 {
    if idx < 0 || idx >= ur_conns.len { return 0; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return 0; }
    var dropped = u.rx_len - u.rx_pos;
    if u.rx_cap > 0 { ur_rx_free(u); }
    if ur_cur_bid >= 0 && ur_cur_idx == idx && ur_cur_gen == u.gen && ur_cur_pos < ur_cur_len {
        dropped += ur_cur_len - ur_cur_pos;
        ur_cur_pos = ur_cur_len;
    }
    return dropped;
}

// True when idx has zero spill bytes and live zero-copy RX bytes in ur_rx_arena[ur_cur_bid].
inline fn ur_conn_cur_rx_ok(idx: i64) -> bool {
    if idx < 0 || idx >= ur_conns.len || ur_cur_bid < 0 || ur_cur_idx != idx || ur_cur_pos >= ur_cur_len { return false; }
    let u .= ur_conns[idx];
    return (u.flags & URF_ACTIVE) != 0 && ur_cur_gen == u.gen && u.rx_len == u.rx_pos;
}

inline fn ur_conn_has_rx(idx: i64) -> bool {
    if idx < 0 || idx >= ur_conns.len { return false; }
    let u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return false; }
    if u.rx_len > u.rx_pos || (u.flags & URF_EOF) != 0 || u.err != 0 { return true; }
    if ur_cur_bid >= 0 && ur_cur_idx == idx && ur_cur_gen == u.gen && ur_cur_pos < ur_cur_len { return true; }
    return false;
}

inline fn ur_conn_peek(idx: i64) -> i64 {
    if idx < 0 || idx >= ur_conns.len { return -UR_EAGAIN; }
    let u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return -UR_EAGAIN; }
    if u.rx_len > u.rx_pos { return 1; }
    if ur_cur_bid >= 0 && ur_cur_idx == idx && ur_cur_gen == u.gen && ur_cur_pos < ur_cur_len { return 1; }
    if (u.flags & URF_EOF) != 0 { return 0; }
    if u.err != 0 { return u.err; }
    return -UR_EAGAIN;
}

fn ur_conn_read(idx: i64, buf: u8[:]) -> i64 {
    if buf.len == 0 { return 0; }
    if idx < 0 || idx >= ur_conns.len { return -UR_EAGAIN; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return -UR_EAGAIN; }
    var got: i64 = 0;
    if u.rx_len > u.rx_pos {
        var take = u.rx_len - u.rx_pos;
        if take > buf.len { take = buf.len; }
        buf[..take].move_from(ur_rx_mem.items[u.rx_off + u.rx_pos..u.rx_off + u.rx_pos + take]);
        u.rx_pos += take;
        got += take;
        if u.rx_pos == u.rx_len { ur_rx_free(u); }
    }
    if got < buf.len && ur_cur_bid >= 0 && ur_cur_idx == idx && ur_cur_gen == u.gen && ur_cur_pos < ur_cur_len {
        var avail: i64 = ur_cur_len - ur_cur_pos;
        var take = buf.len - got;
        if take > avail { take = avail; }
        let ro = ur_rx_base_off(ur_cur_bid, ur_cur_pos);
        buf[got..got + take].move_from(ur_rx_arena[ro..ro + take]);
        ur_cur_pos += take as! i32;
        got += take;
    }
    if (u.flags & (URF_RX_ARMED | URF_EOF)) == 0 && u.err == 0 && (u.rx_len - u.rx_pos) < ur_rx_low_cur {
        ur_conn_arm_recv(idx);
    }
    if got > 0 { return got; }
    if (u.flags & URF_EOF) != 0 { return 0; }
    if u.err != 0 { return u.err; }
    return -UR_EAGAIN;
}

inline fn ur_tx_free_slot(si: i32) {
    var s .= ur_tx[si];
    s.flags = 0;
    s.flags2 = 0;
    s.tgen = (s.tgen + 1) & 0x0fffffff;
    ur_tx_free.push(si);
}

fn ur_tx_alloc_slot(u: UrConn&, idx: i64) -> i32 {
    if ur_tx_free.len == 0 {
        if ur_tx_grown < (UR_TX_N_G as! i32) {
            var add: i32 = UR_TX_GROW_STEP;
            let rem: i32 = (UR_TX_N_G as! i32) - ur_tx_grown;
            if add > rem { add = rem; }
            let old_n = ur_tx_grown;
            let new_n = old_n + add;
            let want_len: i64 = new_n * UR_TX_SZ_G;
            zero_grow(ur_tx_arena, want_len);
            while ur_tx.len < new_n { ur_tx.push(UrTxSlot {}); }
            var j: i32 = new_n - 1;
            while j >= old_n {
                ur_tx[j] = UrTxSlot {};
                ur_tx_free.push(j);
                j--;
            }
            ur_tx_grown = new_n;
        } else {
            if (u.flags & URF_TX_WAKE) == 0 {
                u.flags = u.flags | URF_TX_WAKE;
                ur_tx_waiters.push(ur_ud(0, u.gen, idx));
            }
            return -1;
        }
    }
    let si = ur_tx_free[ur_tx_free.len - 1];
    ur_tx_free.resize(ur_tx_free.len - 1);
    var s .= ur_tx[si];
    s.fd = u.fd;
    s.conn = idx as! i32;
    s.cgen = u.gen;
    s.tgen = (s.tgen + 1) & 0x0fffffff;
    s.off = 0;
    s.len = 0;
    s.next_slot = -1;
    s.flags = URT_USED;
    s.flags2 = 0;
    return si;
}

fn ur_tx_submit_slot(si: i32) -> bool {
    var s .= ur_tx[si];
    s.flags = s.flags | URT_SUBMITTED;
    s.flags2 = 0;
    let ud = ur_ud(UR_TAG_SEND, s.tgen, si);
    let bo = ur_tx_base_off(si, s.off);
    let n: i64 = s.len - s.off;
    if bo < 0 || n <= 0 || bo + n > ur_tx_arena.len {
        s.flags = s.flags & (~URT_SUBMITTED);
        return false;
    }
    let buf = ur_tx_arena[bo..bo + n];
    // Fast closing path: link corked SEND + optional ASYNC_CANCEL + CLOSE in one SQE chain (DATA+FIN in one TCP segment).
    // Capped at <= 4096 B (< Linux SOCK_MIN_SNDBUF) so fresh sockets absorb the entire send without partial-write truncation.
    if (s.flags & (URT_CLOSE_AFTER | URT_ABORT)) == URT_CLOSE_AFTER && s.next_slot < 0 && s.off == 0 && n <= 4096 {
        let rxc: i32 = if (s.flags & URT_RX_CANCEL) != 0 { 1 } else { 0 };
        var lrc = ur_prep_send_and_close(s.fd, buf, rxc, ud);
        if lrc < 0 {
            ur_submit_now();
            lrc = ur_prep_send_and_close(s.fd, buf, rxc, ud);
        }
        if lrc == 0 {
            s.flags2 = URT2_CLOSE_LINKED;
            return true;
        }
    }
    let more: i32 = if (s.flags & URT_MORE) != 0 { 1 } else { 0 };
    let fixed = s.conn >= 0 && s.conn < ur_conns.len
        && (ur_conns[s.conn].flags & (URF_ACTIVE | URF_FIXED)) == (URF_ACTIVE | URF_FIXED)
        && ur_conns[s.conn].gen == s.cgen;
    let target_fd = if fixed { s.conn } else { s.fd };
    let fx_flag: i32 = if fixed { 1 } else { 0 };
    var rc = ur_prep_send(target_fd, buf, more, fx_flag, ud);
    if rc < 0 {
        ur_submit_now();
        rc = ur_prep_send(target_fd, buf, more, fx_flag, ud);
    }
    if rc == 0 { return true; }
    s.flags = s.flags & (~URT_SUBMITTED);
    return false;
}

// Selects or allocates a staging TX slot for idx, promoting primary to in-flight + tx_next when needed.
fn ur_tx_pick_slot(u: UrConn&, idx: i64, need_fit: i64, queued_next: bool&) -> i32 {
    queued_next = false;
    var si = u.tx_slot;
    if si < 0 {
        si = ur_tx_alloc_slot(u, idx);
        if si < 0 { return -1; }
        u.tx_slot = si;
        return si;
    }
    if (ur_tx[si].flags & URT_SUBMITTED) != 0 {
        queued_next = true;
        si = u.tx_next;
        if si < 0 {
            si = ur_tx_alloc_slot(u, idx);
            if si < 0 { return -1; }
            u.tx_next = si;
        }
        return si;
    }
    let cur_len = ur_tx[si].len;
    if cur_len > 0 && u.tx_next < 0 && ((UR_TX_SZ_G - cur_len < need_fit && need_fit <= UR_TX_SZ_G) || cur_len >= UR_TX_SZ_G) {
        if ur_tx_submit_slot(si) {
            queued_next = true;
            si = ur_tx_alloc_slot(u, idx);
            if si < 0 { return -1; }
            u.tx_next = si;
        }
    }
    return si;
}

// Reserves contiguous bytes in a TX slot for direct zero-copy writing (TLS 1.3 / H1 / H2). Returns 1 ok, -EAGAIN, or -errno.
fn ur_conn_tx_reserve(idx: i64, need: i64, out_slot: i32&, out_off: i32&) -> i64 {
    if idx < 0 || idx >= ur_conns.len { return -9; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return -9; }
    if u.tx_err != 0 { return -u.tx_err; }
    var queued_next = false;
    let si = ur_tx_pick_slot(u, idx, need, queued_next);
    if si < 0 { return -UR_EAGAIN; }
    if UR_TX_SZ_G - ur_tx[si].len < need {
        u.flags = u.flags | URF_TX_WAKE;
        return -UR_EAGAIN;
    }
    out_slot = si;
    out_off = ur_tx[si].len;
    return 1;
}

// Opens a TX slot for streaming direct writes up to out_avail bytes without intermediate scratch copies.
fn ur_conn_tx_begin(idx: i64, need_fit: i64, out_slot: i32&, out_off: i32&, out_avail: i64&) -> i64 {
    if idx < 0 || idx >= ur_conns.len { return -9; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return -9; }
    if u.tx_err != 0 { return -u.tx_err; }
    var queued_next = false;
    let si = ur_tx_pick_slot(u, idx, need_fit, queued_next);
    if si < 0 || si >= UR_TX_N_G { return -UR_EAGAIN; }
    let avail = UR_TX_SZ_G - ur_tx[si].len;
    if avail <= 0 {
        u.flags = u.flags | URF_TX_WAKE;
        return -UR_EAGAIN;
    }
    out_slot = si;
    out_off = ur_tx[si].len;
    out_avail = avail;
    return 1;
}

inline fn ur_conn_tx_commit(idx: i64, si: i32, added: i64) {
    if si < 0 || si >= UR_TX_N_G || si >= ur_tx_grown || idx < 0 || idx >= ur_conns.len { return; }
    var s .= ur_tx[si];
    if added <= 0 || added > UR_TX_SZ_G - s.len { return; }
    s.len += added as! i32;
    s.flags = s.flags & (~URT_MORE);
    if si == ur_conns[idx].tx_slot && (s.flags & (URT_IN_DIRTY | URT_SUBMITTED)) == 0 {
        s.flags = s.flags | URT_IN_DIRTY;
        ur_tx_dirty.push(si);
    }
}

// Fast single-slice write (common path for H1 headers, H2 single frame, TLS alerts).
fn ur_conn_write(idx: i64, a: const u8[:], more: bool) -> i64 {
    if a.len == 0 { return 0; }
    if idx < 0 || idx >= ur_conns.len { return -9; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return -9; }
    if u.tx_err != 0 { return -u.tx_err; }
    var queued_next = false;
    let si = ur_tx_pick_slot(u, idx, a.len, queued_next);
    if si < 0 { return -UR_EAGAIN; }
    var s .= ur_tx[si];
    let room = UR_TX_SZ_G - s.len;
    if room <= 0 {
        u.flags = u.flags | URF_TX_WAKE;
        return -UR_EAGAIN;
    }
    var cp = a.len;
    if cp > room { cp = room; }
    let bo = ur_tx_base_off(si, s.len);
    ur_tx_arena[bo..bo + cp].move_from(a[..cp]);
    s.len += cp as! i32;
    if more && cp == a.len { s.flags = s.flags | URT_MORE; } else { s.flags = s.flags & (~URT_MORE); }
    if !queued_next && (s.flags & URT_IN_DIRTY) == 0 {
        s.flags = s.flags | URT_IN_DIRTY;
        ur_tx_dirty.push(si);
    }
    if cp < a.len { u.flags = u.flags | URF_TX_WAKE; }
    return cp;
}

// L1/L2-hot immediate non-blocking send when no io_uring TX slot is pending/in-flight on idx.
// Preserves strict FIFO wire order: if a TX slot is already active (or send returns partial/EAGAIN),
// any unsent tail spills seamlessly into ur_tx_arena. Returns bytes accepted (>=0), -UR_EAGAIN, or -errno.
fn ur_conn_try_send_now(idx: i64, a: const u8[:]) -> i64 {
    if a.len == 0 { return 0; }
    if idx < 0 || idx >= ur_conns.len { return -9; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return -9; }
    if u.tx_err != 0 { return -u.tx_err; }
    var sent: i64 = 0;
    if u.tx_slot < 0 && u.fd >= 0 {
        let n = io_send_now(u.fd, a);
        if n == a.len { return n; }
        if n > 0 {
            sent = n;
        } else if n < 0 && -n != UR_EAGAIN && -n != 4 {
            u.tx_err = (-n) as! i32;
            return n;
        }
    }
    while sent < a.len {
        let w = ur_conn_write(idx, a[sent..], false);
        if w > 0 {
            sent += w;
        } else if w == -UR_EAGAIN {
            return if sent > 0 { sent } else { -UR_EAGAIN };
        } else {
            return if sent > 0 { sent } else { w };
        }
    }
    return sent;
}

fn ur_conn_write3(idx: i64, a: const u8[:], b: const u8[:], d: const u8[:]) -> i64 {
    if b.len == 0 && d.len == 0 { return ur_conn_write(idx, a, false); }
    let total = a.len + b.len + d.len;
    if total == 0 { return 0; }
    if idx < 0 || idx >= ur_conns.len { return -9; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return -9; }
    if u.tx_err != 0 { return -u.tx_err; }
    var queued_next = false;
    let si = ur_tx_pick_slot(u, idx, total, queued_next);
    if si < 0 { return -UR_EAGAIN; }
    var s .= ur_tx[si];
    let room = UR_TX_SZ_G - s.len;
    if room <= 0 {
        u.flags = u.flags | URF_TX_WAKE;
        return -UR_EAGAIN;
    }
    var written: i64 = 0;
    if a.len > 0 && written < room {
        var cp = a.len;
        if cp > room - written { cp = room - written; }
        let bo = ur_tx_base_off(si, s.len);
        ur_tx_arena[bo..bo + cp].move_from(a[..cp]);
        s.len += cp as! i32;
        written += cp;
    }
    if b.len > 0 && written < room {
        var cp = b.len;
        if cp > room - written { cp = room - written; }
        let bo = ur_tx_base_off(si, s.len);
        ur_tx_arena[bo..bo + cp].move_from(b[..cp]);
        s.len += cp as! i32;
        written += cp;
    }
    if d.len > 0 && written < room {
        var cp = d.len;
        if cp > room - written { cp = room - written; }
        let bo = ur_tx_base_off(si, s.len);
        ur_tx_arena[bo..bo + cp].move_from(d[..cp]);
        s.len += cp as! i32;
        written += cp;
    }
    s.flags = s.flags & (~URT_MORE);
    if !queued_next && (s.flags & URT_IN_DIRTY) == 0 {
        s.flags = s.flags | URT_IN_DIRTY;
        ur_tx_dirty.push(si);
    }
    if written < total { u.flags = u.flags | URF_TX_WAKE; }
    return written;
}

inline fn ur_conn_tx_busy(idx: i64) -> bool {
    if idx < 0 || idx >= ur_conns.len { return false; }
    return ur_conns[idx].tx_slot >= 0 || ur_conns[idx].tx_next >= 0;
}

inline fn ur_conn_want_tx_wake(idx: i64) {
    if idx < 0 || idx >= ur_conns.len { return; }
    ur_conns[idx].flags = ur_conns[idx].flags | URF_TX_WAKE;
}

fn ur_conn_arm_pollout(idx: i64) {
    if idx < 0 || idx >= ur_conns.len { return; }
    var u .= ur_conns[idx];
    if (u.flags & (URF_ACTIVE | URF_PO_ARMED)) != URF_ACTIVE || u.fd < 0 { return; }
    if ur_prep_poll_one(u.fd, UR_EPOLLOUT, ur_ud(UR_TAG_POLLOUT, u.gen, idx)) == 0 {
        u.flags = u.flags | URF_PO_ARMED;
    }
}

fn ur_conn_shutdown_wr(idx: i64) {
    if idx < 0 || idx >= ur_conns.len { return; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 || u.fd < 0 { return; }
    if u.tx_next >= 0 {
        ur_tx[u.tx_next].flags = (ur_tx[u.tx_next].flags | URT_SHUT_AFTER) & (~URT_MORE);
        ur_tx_has_closing = true;
        return;
    }
    if u.tx_slot >= 0 {
        ur_tx[u.tx_slot].flags = (ur_tx[u.tx_slot].flags | URT_SHUT_AFTER) & (~URT_MORE);
        ur_tx_has_closing = true;
        return;
    }
    ur_shutdown_fd_now(u.fd);
}

fn ur_conn_close(idx: i64, timedout: bool, defer_close: bool) {
    if idx < 0 || idx >= ur_conns.len { return; }
    var u .= ur_conns[idx];
    if (u.flags & URF_ACTIVE) == 0 { return; }
    let fd = u.fd;
    let needs_cancel = (u.flags & (URF_RX_ARMED | URF_PO_ARMED)) != 0;
    let was_fixed = (u.flags & URF_FIXED) != 0;
    let abort = timedout || u.tx_err != 0;
    let si = u.tx_slot;
    let ni = u.tx_next;
    ur_rx_free(u);
    u.flags = 0;
    u.fd = -1;
    u.tx_slot = -1;
    u.tx_next = -1;
    if was_fixed {
        if ur_sq_pending() > 0 { ur_submit_now(); }
        let _ = ur_fixed_set(idx as! i32, -1);
    }
    if abort {
        if ni >= 0 { ur_tx_free_slot(ni); }
        if si >= 0 {
            var s .= ur_tx[si];
            s.conn = -1;
            s.next_slot = -1;
            s.flags = (s.flags & (~URT_MORE)) | URT_ABORT | (if needs_cancel { URT_RX_CANCEL } else { 0 });
            if (s.flags & URT_SUBMITTED) != 0 {
                s.flags = s.flags | URT_CLOSE_AFTER;
                let _ = ur_prep_cancel_fd(fd);
                return;
            }
            s.flags = s.flags & (~(URT_CLOSE_AFTER | URT_SHUT_AFTER));
            s.len = 0;
            s.off = 0;
            if (s.flags & URT_IN_DIRTY) == 0 { ur_tx_free_slot(si); }
        }
    } else if si >= 0 {
        var s .= ur_tx[si];
        s.conn = -1;
        s.flags = (s.flags & (~URT_MORE)) | (if needs_cancel { URT_RX_CANCEL } else { 0 });
        if ni >= 0 && ur_tx[ni].len > ur_tx[ni].off {
            var sn .= ur_tx[ni];
            sn.conn = -1;
            sn.flags = (sn.flags & (~URT_MORE)) | URT_CLOSE_AFTER | (if needs_cancel { URT_RX_CANCEL } else { 0 });
            s.next_slot = ni as! i16;
            s.flags = s.flags & (~URT_CLOSE_AFTER);
            ur_tx_has_closing = true;
            return;
        }
        if ni >= 0 { ur_tx_free_slot(ni); }
        if s.len > s.off || (s.flags & URT_SUBMITTED) != 0 {
            s.flags = s.flags | URT_CLOSE_AFTER;
            ur_tx_has_closing = true;
            return;
        }
        s.flags = (s.flags | URT_ABORT) & (~URT_CLOSE_AFTER);
        if (s.flags & URT_IN_DIRTY) == 0 { ur_tx_free_slot(si); }
    } else if ni >= 0 {
        ur_tx_free_slot(ni);
    }
    if fd >= 0 {
        if defer_close {
            ur_closeq.push(((fd as i64) << 1) | (if needs_cancel { 1 } else { 0 }));
        } else {
            ur_close_fd_now(fd, needs_cancel);
        }
    }
}

fn ur_flush_closeq() {
    if ur_closeq.len == 0 { return; }
    for v in ur_closeq {
        let fd = (v >> 1) as! i32;
        ur_close_fd_now(fd, (v & 1) != 0);
    }
    ur_closeq.clear();
}

// Cancels and aborts every remaining TX slot (including detached closing slots) on worker_shutdown_timeout.
fn ur_abort_all() {
    ur_flush_closeq();
    // Pass 1: unlink and free any unsubmitted chained secondary slots first so pass 2 cannot close an fd twice.
    for i in ur_tx_grown {
        var s .= ur_tx[i];
        if (s.flags & URT_USED) == 0 || s.next_slot < 0 { continue; }
        let ni = s.next_slot as i32;
        s.next_slot = -1;
        if (ur_tx[ni].flags & URT_USED) != 0 && (ur_tx[ni].flags & URT_SUBMITTED) == 0 {
            ur_tx[ni].flags = ur_tx[ni].flags & (~URT_CLOSE_AFTER);
            if (ur_tx[ni].flags & URT_IN_DIRTY) == 0 { ur_tx_free_slot(ni); }
            else { ur_tx[ni].len = 0; ur_tx[ni].off = 0; ur_tx[ni].flags = ur_tx[ni].flags | URT_ABORT; }
        }
        s.flags = s.flags | URT_CLOSE_AFTER;
    }
    // Pass 2: abort all remaining primary slots and cancel/close their fds once.
    for i in ur_tx_grown {
        var s .= ur_tx[i];
        if (s.flags & URT_USED) == 0 { continue; }
        s.conn = -1;
        s.flags = s.flags | URT_ABORT;
        if (s.flags & URT_SUBMITTED) != 0 {
            s.flags = s.flags | URT_CLOSE_AFTER;
            if s.fd >= 0 { let _ = ur_prep_cancel_fd(s.fd); }
        } else {
            let fd = s.fd;
            let close_it = (s.flags & URT_CLOSE_AFTER) != 0;
            let rxc = (s.flags & URT_RX_CANCEL) != 0;
            if (s.flags & URT_IN_DIRTY) == 0 { ur_tx_free_slot(i); }
            else { s.len = 0; s.off = 0; s.flags = s.flags & (~URT_CLOSE_AFTER); }
            if close_it && fd >= 0 { ur_close_fd_now(fd, rxc); }
        }
    }
    ur_tx_flush_dirty();
    ur_submit_now();
}

// Submits staged TX slots for non-closing connections right away so peers receive responses in parallel with
// access_log disk writes (closing slots stay deferred until after hl_flush so logs hit disk before FIN).
fn ur_tx_flush_live() {
    if ur_tx_dirty.len == 0 { return; }
    let any_closing = ur_tx_has_closing;
    var submitted_any = false;
    var k: i64 = 0;
    while k < ur_tx_dirty.len {
        let si = ur_tx_dirty[k];
        k++;
        var s .= ur_tx[si];
        let fl = s.flags;
        if (fl & URT_USED) == 0 || (fl & URT_SUBMITTED) != 0 {
            if !any_closing { s.flags = fl & (~URT_IN_DIRTY); }
            continue;
        }
        if (fl & URT_ABORT) != 0 || s.len <= s.off {
            if !any_closing {
                s.flags = fl & (~URT_IN_DIRTY);
                ur_tx_free_slot(si);
            }
            continue;
        }
        if (fl & (URT_CLOSE_AFTER | URT_SHUT_AFTER)) != 0 || s.next_slot >= 0 { continue; }
        if !any_closing { s.flags = fl & (~URT_IN_DIRTY); }
        if ur_tx_submit_slot(si) {
            submitted_any = true;
        } else {
            let conn = s.conn;
            let cgen = s.cgen;
            if conn >= 0 && conn < ur_conns.len && (ur_conns[conn].flags & URF_ACTIVE) != 0 && ur_conns[conn].gen == cgen {
                ur_conns[conn].tx_err = 12;
                ur_conns[conn].tx_slot = -1;
                if ur_conns[conn].tx_next >= 0 {
                    ur_tx_free_slot(ur_conns[conn].tx_next);
                    ur_conns[conn].tx_next = -1;
                }
                ur_wake_push(conn, cgen);
            }
            if !any_closing {
                ur_tx_free_slot(si);
            } else {
                s.flags = s.flags | URT_ABORT;
                s.len = 0;
                s.off = 0;
            }
        }
    }
    if !any_closing { ur_tx_dirty.clear(); }
    if submitted_any { ur_submit_now(); }
}

// Submits all newly staged TX slots to the kernel ring. Call AFTER hl_flush() so access logs hit disk before close.
fn ur_tx_flush_dirty() {
    if ur_tx_dirty.len == 0 { ur_tx_has_closing = false; return; }
    var k: i64 = 0;
    while k < ur_tx_dirty.len {
        let si = ur_tx_dirty[k];
        k++;
        var s .= ur_tx[si];
        s.flags = s.flags & (~URT_IN_DIRTY);
        let fl = s.flags;
        if (fl & URT_USED) == 0 || (fl & URT_SUBMITTED) != 0 { continue; }
        if (fl & URT_ABORT) != 0 || s.len <= s.off {
            let ni = s.next_slot as i32;
            if ni >= 0 { ur_tx_free_slot(ni); }
            let conn = s.conn;
            let cgen = s.cgen;
            let fd = s.fd;
            let close_it = (fl & URT_CLOSE_AFTER) != 0;
            let shut_it = (fl & URT_ABORT) == 0 && (fl & URT_SHUT_AFTER) != 0;
            let rxc = (fl & URT_RX_CANCEL) != 0;
            if conn >= 0 && conn < ur_conns.len && ur_conns[conn].gen == cgen && ur_conns[conn].tx_slot == si {
                ur_conns[conn].tx_slot = -1;
            }
            ur_tx_free_slot(si);
            if close_it && fd >= 0 { ur_close_fd_now(fd, rxc); }
            else if shut_it && fd >= 0 { ur_shutdown_fd_now(fd); }
            continue;
        }
        if !ur_tx_submit_slot(si) {
            let ni = s.next_slot as i32;
            if ni >= 0 { ur_tx_free_slot(ni); }
            let conn = s.conn;
            let cgen = s.cgen;
            let fd = s.fd;
            let close_it = (fl & URT_CLOSE_AFTER) != 0 || ni >= 0;
            let rxc = (fl & URT_RX_CANCEL) != 0;
            if conn >= 0 && conn < ur_conns.len && (ur_conns[conn].flags & URF_ACTIVE) != 0 && ur_conns[conn].gen == cgen {
                ur_conns[conn].tx_err = 12;
                ur_conns[conn].tx_slot = -1;
                if ur_conns[conn].tx_next >= 0 {
                    ur_tx_free_slot(ur_conns[conn].tx_next);
                    ur_conns[conn].tx_next = -1;
                }
                ur_wake_push(conn, cgen);
            } else if close_it && fd >= 0 {
                ur_close_fd_now(fd, rxc);
            }
            ur_tx_free_slot(si);
        }
    }
    ur_tx_dirty.clear();
    ur_tx_has_closing = false;
}

// Handles a UR_TAG_SEND completion. Returns conn_idx >= 0 if that connection should be driven, else -1.
fn ur_tx_complete(si: i64, tgen: u32, res: i32) -> i64 {
    if si < 0 || si >= UR_TX_N_G || si >= ur_tx_grown { return -1; }
    var s .= ur_tx[si];
    if (s.flags & URT_USED) == 0 || s.tgen != tgen { return -1; }
    s.flags = s.flags & (~URT_SUBMITTED);
    if (s.flags2 & URT2_CLOSE_LINKED) != 0 {
        // Hardlinked [ASYNC_CANCEL +] CLOSE already queued in kernel SQ; just release the TX slot.
        ur_tx_free_slot(si as! i32);
        return -1;
    }
    var r = res;
    if (s.flags & URT_ABORT) == 0 && r > 0 {
        s.off += r;
        if s.off < s.len {
            // Short send: re-submit remaining bytes immediately before waking or closing.
            if ur_tx_submit_slot(si as! i32) { return -1; }
            r = -12;
        }
    }
    let fd = s.fd;
    let conn: i64 = s.conn;
    let cgen = s.cgen;
    let fl = s.flags;
    let dnext = s.next_slot as i32;
    let failed = r <= 0;
    let err: i32 = if r < 0 { -r } else if r == 0 { 32 } else { 0 };
    ur_tx_free_slot(si as! i32);
    if dnext >= 0 {
        if !failed && ur_tx[dnext].len > ur_tx[dnext].off {
            if ur_tx_has_closing || ur_log_busy {
                // Keep closing dnext behind end-of-tick hl_flush() so access_log hits disk before FIN.
                if (ur_tx[dnext].flags & URT_IN_DIRTY) == 0 {
                    ur_tx[dnext].flags = ur_tx[dnext].flags | URT_IN_DIRTY;
                    ur_tx_dirty.push(dnext);
                }
                ur_tx_has_closing = true;
                return -1;
            }
            if ur_tx_submit_slot(dnext) { return -1; }
        }
        ur_tx_free_slot(dnext);
        if fd >= 0 { ur_close_fd_now(fd, (fl & URT_RX_CANCEL) != 0); }
        return -1;
    }
    if (fl & URT_CLOSE_AFTER) != 0 {
        if fd >= 0 { ur_close_fd_now(fd, (fl & URT_RX_CANCEL) != 0); }
        return -1;
    }
    if !failed && (fl & URT_SHUT_AFTER) != 0 && fd >= 0 { ur_shutdown_fd_now(fd); }
    if conn >= 0 && conn < ur_conns.len && (ur_conns[conn].flags & URF_ACTIVE) != 0 && ur_conns[conn].gen == cgen {
        var u .= ur_conns[conn];
        if u.tx_slot == (si as! i32) { u.tx_slot = -1; }
        if failed {
            if u.tx_err == 0 { u.tx_err = err; }
            if u.tx_next >= 0 {
                ur_tx_free_slot(u.tx_next);
                u.tx_next = -1;
            }
            u.flags = u.flags & (~URF_TX_WAKE);
            return conn;
        }
        // Promote queued secondary buffer into primary slot; keep URT_SHUT_AFTER behind end-of-tick hl_flush().
        if u.tx_next >= 0 {
            let ni = u.tx_next;
            u.tx_next = -1;
            if ur_tx[ni].len > ur_tx[ni].off {
                u.tx_slot = ni;
                if (ur_tx[ni].flags & URT_SHUT_AFTER) != 0 && (ur_tx_has_closing || ur_log_busy) {
                    if (ur_tx[ni].flags & URT_IN_DIRTY) == 0 {
                        ur_tx[ni].flags = ur_tx[ni].flags | URT_IN_DIRTY;
                        ur_tx_dirty.push(ni);
                    }
                    ur_tx_has_closing = true;
                } else if !ur_tx_submit_slot(ni) {
                    u.tx_slot = -1;
                    u.tx_err = 12;
                    ur_tx_free_slot(ni);
                    u.flags = u.flags & (~URF_TX_WAKE);
                    return conn;
                }
            } else {
                ur_tx_free_slot(ni);
            }
        }
        let wake = (u.flags & URF_TX_WAKE) != 0;
        u.flags = u.flags & (~URF_TX_WAKE);
        if wake { return conn; }
    }
    return -1;
}
