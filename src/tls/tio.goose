// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// TLS record I/O policy over the one-call bindings (tls_read / tls_write / tls_peek), as ngx_ssl_recv and
// ngx_ssl_send_chain run it:
// - reads drain SSL_read until the buffer is full or the record layer wants I/O, so a short count still means
//   "the socket is drained" for the edge-triggered drivers;
// - writes join small pieces (a response head and a small body) into one record of up to 16 KB;
// - a write that OpenSSL cannot finish (the socket is full) leaves an encrypted record inside OpenSSL, built from
//   the bytes just passed. Those bytes are copied here and reported as written, all but the last one: the
//   caller's next write (which starts with that byte, as the caller keeps its unsent bytes) first retries the
//   record with the copied bytes, which OpenSSL requires, then skips the byte. So no caller ever re-sends,
//   drops or reorders bytes OpenSSL owns (HTTP/2 links new frames only after the frame holding that byte);
// - a read that wants the socket writable, or a write that wants it readable (TLSv1.3 KeyUpdate), is recorded
//   for the connection (tl_xwait) so its driver retries on the other event.
import std;
import slice_pool;
import core.sys;
import http.hsys;

let TL_REC = 16384;
let TLS_X: i64 = -10001;           // the call wants the other direction (binding code)

// per connection state while needed: a copied record waiting for its retry, a cross-direction wait
struct TlW { ssl: u64 = 0, used: bool = false, next: i64 = -1, x: i64 = 0,
             poff: i64 = 0, plen: i64 = 0, ppos: i64 = 0 }
var tl_w: TlW[>..<] = [];
var tl_wfree: i64[>..<] = [];
var tl_wh: i64[1024] = [-1; 1024];
var tl_nw: i64 = 0;
var tl_pmem = slice_pool<u8> {};
var tl_pmem_freed: i64 = 0;
var tl_rec: u8[>..] = [];

fn tl_mem_trim(idle: bool) {
    if tl_pmem_freed >= (if idle { 65536 } else { 1048576 }) {
        tl_pmem.trim();
        tl_pmem_freed = 0;
    }
}

fn tl_wslot(ssl: u64) -> i64 { return (((ssl >> 4) ^ (ssl >> 16)) & 1023) as i64; }
fn tl_wfind(ssl: u64) -> i64 {
    if tl_nw == 0 { return -1; }
    var k = tl_wh[tl_wslot(ssl)];
    while k >= 0 { if tl_w[k].ssl == ssl { return k; } k = tl_w[k].next; }
    return -1;
}
fn tl_wget(ssl: u64) -> i64 {
    let f = tl_wfind(ssl);
    if f >= 0 { return f; }
    var k: i64 = -1;
    if tl_wfree.len > 0 { k = tl_wfree[tl_wfree.len - 1]; tl_wfree.resize(tl_wfree.len - 1); }
    else { tl_w.push(TlW {}); k = tl_w.len - 1; }
    let h = tl_wslot(ssl);
    tl_w[k] = TlW { ssl: ssl, used: true, next: tl_wh[h] };
    tl_wh[h] = k;
    tl_nw++;
    return k;
}
fn tl_wdrop(k: i64) {
    let h = tl_wslot(tl_w[k].ssl);
    if tl_wh[h] == k { tl_wh[h] = tl_w[k].next; }
    else {
        var p = tl_wh[h];
        while p >= 0 { if tl_w[p].next == k { tl_w[p].next = tl_w[k].next; break; } p = tl_w[p].next; }
    }
    if tl_w[k].plen > 0 { tl_pmem.free_slice(tl_pmem.items[tl_w[k].poff..tl_w[k].poff + TL_REC]); tl_pmem_freed += TL_REC; }
    tl_w[k] = TlW {};
    tl_wfree.push(k);
    tl_nw--;
}
// drops the entry when it holds nothing
fn tl_wtidy(k: i64) { if tl_w[k].plen == 0 && tl_w[k].x == 0 { tl_wdrop(k); } }

fn tl_setx(ssl: u64, x: i64) { let k = tl_wget(ssl); tl_w[k].x = x; }

// The driver got an event: 1 when a read waits for writable, 2 when a write waits for readable (then cleared).
fn tl_xwait(ssl: u64) -> i64 {
    if tl_nw == 0 { return 0; }
    let k = tl_wfind(ssl);
    if k < 0 { return 0; }
    let x = tl_w[k].x;
    tl_w[k].x = 0;
    tl_wtidy(k);
    return x;
}

// Non-destructive query of a pending cross-direction wait (1: read wants writable, 2: write wants readable, 0: none).
fn tl_xdir(ssl: u64) -> i64 {
    if ssl == 0 || tl_nw == 0 { return 0; }
    let k = tl_wfind(ssl);
    return if k >= 0 { tl_w[k].x } else { 0 };
}

// The connection is freed.
fn tl_free(ssl: u64) {
    if ssl == 0 { return; }
    let k = tl_wfind(ssl);
    if k >= 0 { tl_wdrop(k); }
    tls_free(ssl);
}

// Returns true when tio holds a buffered retry record for ssl.
fn tl_has_pending_write(ssl: u64) -> bool {
    if ssl == 0 || tl_nw == 0 { return false; }
    let k = tl_wfind(ssl);
    return k >= 0 && tl_w[k].plen > 0;
}

// Safely sheds idle OpenSSL read/write buffers under high concurrency when no retry record or unread bytes exist.
fn tl_shed_buffers(ssl: u64) {
    if ssl == 0 { return; }
    if tl_nw > 0 && tl_wfind(ssl) >= 0 { return; }
    let _ = tls_free_buffers(ssl);
}

fn tl_read(ssl: u64, buf: u8[:]) -> i64 {
    var got: i64 = 0;
    while got < buf.len {
        let r = tls_read(ssl, buf[got..]);
        if r > 0 { got += r; continue; }
        if got > 0 { return got; }
        if r == TLS_X { tl_setx(ssl, 1); return -E_AGAIN; }
        return r;
    }
    return got;
}

// Single-call TLS read for level-triggered drivers (avoids a trailing EAGAIN SSL_read per keepalive request).
fn tl_read_once(ssl: u64, buf: u8[:]) -> i64 {
    let r = tls_read(ssl, buf);
    if r == TLS_X { tl_setx(ssl, 1); return -E_AGAIN; }
    return r;
}

fn tl_peek(ssl: u64, buf: u8[:]) -> i64 {
    let r = tls_peek(ssl, buf);
    if r == TLS_X { tl_setx(ssl, 1); return -E_AGAIN; }
    return r;
}

// The copied record of entry k goes out: 0 done (entry freed of it), else -E_AGAIN or the error.
fn tl_retry(ssl: u64, k: i64) -> i64 {
    loop {
        let off = tl_w[k].poff;
        let r = tls_write(ssl, tl_pmem.items[off + tl_w[k].ppos..off + tl_w[k].plen]);
        if r > 0 {
            tl_w[k].ppos += r;
            if tl_w[k].ppos < tl_w[k].plen { continue; }
            tl_pmem.free_slice(tl_pmem.items[off..off + TL_REC]);
            tl_pmem_freed += TL_REC;
            tl_w[k].plen = 0;
            tl_w[k].ppos = 0;
            return 0;
        }
        if r == TLS_X { tl_w[k].x = 2; return -E_AGAIN; }
        return r;
    }
    return 0;
}

// A file range over kTLS (ngx_ssl_send_chain with SSL_sendfile): the count, -E_AGAIN, an error, or 0 when the
// connection does not send through the kernel or a copied record waits for its retry (the caller then reads the
// file and writes it as records).
fn tl_sendfile(ssl: u64, fd: i32, off: i64, cnt: i64) -> i64 {
    if tls_ktls_send(ssl) == 0 { return 0; }
    if tl_nw > 0 { let k = tl_wfind(ssl); if k >= 0 && tl_w[k].plen > 0 { return 0; } }
    let r = tls_sendfile(ssl, fd, off, cnt);
    if r == TLS_X { tl_setx(ssl, 1); return -E_AGAIN; }
    return r;
}

fn tl_write(ssl: u64, a: const u8[:]) -> i64 {
    if tl_nw == 0 && a.len > 0 && a.len <= TL_REC {
        let r = tls_write(ssl, a);
        if r == a.len { return r; }
        if r > 0 {
            let rest = tl_write4(ssl, a[r..], a[0..0], a[0..0], a[0..0]);
            return if rest > 0 { r + rest } else { r };
        }
        if r != -E_AGAIN && r != TLS_X { return r; }
        let k = tl_wget(ssl);
        if r == TLS_X { tl_w[k].x = 2; }
        let sl = tl_pmem.alloc_slice(TL_REC);
        let off = tl_pmem.items.range_index(sl);
        tl_pmem.items[off..off + a.len].move_from(a);
        tl_w[k].poff = off;
        tl_w[k].plen = a.len;
        tl_w[k].ppos = 0;
        return if a.len > 1 { a.len - 1 } else { -E_AGAIN };
    }
    return tl_write4(ssl, a, a[0..0], a[0..0], a[0..0]);
}
fn tl_write3(ssl: u64, a: const u8[:], b: const u8[:], d: const u8[:]) -> i64 { return tl_write4(ssl, a, b, d, a[0..0]); }

// The bytes of a, b, d and e in that order: the count written (see the head of this file), -E_AGAIN when none,
// or the error (-EIO, -errno).
fn tl_write4(ssl: u64, a: const u8[:], b: const u8[:], d: const u8[:], e: const u8[:]) -> i64 {
    var skip: i64 = 0;
    if tl_nw > 0 {
        let k = tl_wfind(ssl);
        if k >= 0 && tl_w[k].plen > 0 {
            let last = tl_pmem.items[tl_w[k].poff + tl_w[k].plen - 1];
            let r = tl_retry(ssl, k);
            if r < 0 { return r; }
            tl_wtidy(k);
            let first = if a.len > 0 { a[0] } else if b.len > 0 { b[0] } else if d.len > 0 { d[0] } else if e.len > 0 { e[0] } else { last };
            if first != last { return -5; }      // EIO: not the byte the record ends with
            skip = if a.len + b.len + d.len + e.len > 0 { 1 } else { 0 };
        }
    }
    var vi = 0;
    var vo = skip;
    if a.len == 0 && skip > 0 { vi = if b.len > 0 { 1 } else if d.len > 0 { 2 } else { 3 }; }
    var done = skip;
    loop {
        // the next piece: a direct slice when 16 KB of one input or its last input remain, else joined
        while vi < 4 && vo >= tl_seg(vi, a, b, d, e).len { vi++; vo = 0; }
        if vi == 4 { return done; }
        let cur = tl_seg(vi, a, b, d, e);
        var nx = vi + 1;
        while nx < 4 && tl_seg(nx, a, b, d, e).len == 0 { nx++; }
        var n: i64 = 0;
        var r: i64 = 0;
        var direct = cur.len - vo >= TL_REC || nx == 4;
        if direct {
            n = cur.len - vo;
            if n > TL_REC { n = TL_REC; }        // one record per call: a held record is within what is copied
            r = tls_write(ssl, cur[vo..vo + n]);
        } else {
            zero_grow(tl_rec, TL_REC);
            var j = vi;
            var o = vo;
            while j < 4 && n < TL_REC {
                let s = tl_seg(j, a, b, d, e);
                var take = s.len - o;
                if take > TL_REC - n { take = TL_REC - n; }
                tl_rec[n..n + take].move_from(s[o..o + take]);
                n += take;
                o += take;
                if o >= s.len { j++; o = 0; }
            }
            r = tls_write(ssl, tl_rec[..n]);
        }
        if r > 0 {
            done += r;
            tl_advance(vi, vo, r, a, b, d, e);
            continue;
        }
        if r != -E_AGAIN && r != TLS_X { return if done > 0 { done } else { r }; }
        // OpenSSL may hold a record of these n bytes: keep them for the retry, report all but the last
        let k = tl_wget(ssl);
        if r == TLS_X { tl_w[k].x = 2; }
        let sl = tl_pmem.alloc_slice(TL_REC);
        let off = tl_pmem.items.range_index(sl);
        if direct { tl_pmem.items[off..off + n].move_from(cur[vo..vo + n]); }
        else { tl_pmem.items[off..off + n].move_from(tl_rec[..n]); }
        tl_w[k].poff = off;
        tl_w[k].plen = n;
        tl_w[k].ppos = 0;
        done += n - 1;
        return if done > 0 { done } else { -E_AGAIN };
    }
    return done;
}
fn tl_seg(i: i64, a: const u8[:], b: const u8[:], d: const u8[:], e: const u8[:]) -> const u8[:] {
    return if i == 0 { a } else if i == 1 { b } else if i == 2 { d } else { e };
}
fn tl_advance(vi: i64&, vo: i64&, n0: i64, a: const u8[:], b: const u8[:], d: const u8[:], e: const u8[:]) {
    var n = n0;
    while n > 0 && vi < 4 {
        let left = tl_seg(vi, a, b, d, e).len - vo;
        if n < left { vo += n; n = 0; } else { n -= left; vi++; vo = 0; }
    }
}

// ---- Shared TLS 1.3 HKDF / nonce / cleanse helpers (used by QUIC / HTTP/3) ----
checkfree inline fn tl_nonce(iv: const u8[12]&, seq: u64, out: u8[12]&) {
    out[0] = iv[0]; out[1] = iv[1]; out[2] = iv[2]; out[3] = iv[3];
    out[4] = iv[4] ^ (((seq >> 56) & 0xff) as! u8);
    out[5] = iv[5] ^ (((seq >> 48) & 0xff) as! u8);
    out[6] = iv[6] ^ (((seq >> 40) & 0xff) as! u8);
    out[7] = iv[7] ^ (((seq >> 32) & 0xff) as! u8);
    out[8] = iv[8] ^ (((seq >> 24) & 0xff) as! u8);
    out[9] = iv[9] ^ (((seq >> 16) & 0xff) as! u8);
    out[10] = iv[10] ^ (((seq >> 8) & 0xff) as! u8);
    out[11] = iv[11] ^ ((seq & 0xff) as! u8);
}

fn tl_hkdf_label(sha384: bool, sec: const u8[:], label: const u8[:], out: u8[:]) -> bool {
    var info: u8[32] = [0; 32];
    info[0] = ((out.len >> 8) & 0xff) as u8;
    info[1] = (out.len & 0xff) as u8;
    info[2] = (6 + label.len) as u8;
    info[3] = 't'; info[4] = 'l'; info[5] = 's'; info[6] = '1'; info[7] = '3'; info[8] = ' ';
    for k in label.len { info[9 + k] = label[k]; }
    info[9 + label.len] = 0;
    return tls_hkdf_expand(if sha384 { 1 } else { 0 }, sec, info[..10 + label.len], out) != 0;
}

fn tl_zero(b: u8[:]) { tls_cleanse(b); }
