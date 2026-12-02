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
import core.uring;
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
var tl_rec: u8[16384] = [0; 16384];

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

// The connection is freed.
fn tl_free(ssl: u64) {
    if ssl == 0 { return; }
    let k = tl_wfind(ssl);
    if k >= 0 { tl_wdrop(k); }
    tls_free(ssl);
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

// ---- Fast TLS 1.3 record layer (RFC 8446 §5, §4.6.3) ----
// After OpenSSL finishes a TLS 1.3 handshake (no kTLS, no pending buffered bytes, AES-128/256-GCM or
// ChaCha20-Poly1305), Goose owns record framing, sequence numbers, KeyUpdate and close_notify directly over
// io_read / io_write + libcrypto AEAD, avoiding OpenSSL's SSL_MODE_RELEASE_BUFFERS churn and libssl record overhead.
let T13_CT_MAX = 16640;                   // RFC 8446 §5.2: 2^14 + 256
let T13_WBUF_MAX = 66560;                 // 4 * (5 + 16384 + 17) = 65624
let T13_RBUF_MAX = 34816;                 // 2 * (5 + 16640) = 33290
let T13_SEQ_MAX: u64 = 0x3fffffffffffffff;
let T13_GCM_REKEY: u64 = 8388608;         // RFC 8446 §5.5: proactive AES-GCM TX KeyUpdate at 2^23 records
let T13_GCM_LIMIT: u64 = 16777216;        // RFC 8446 §5.5: hard AES-GCM confidentiality limit (2^24 records)
let T13_KU_BURST: i32 = 16;               // allow up to 16 KeyUpdates before requiring >= 1 MiB AppData between them
let T13_KU_APP_MIN: i64 = 1048576;

struct T13 {
    ssl: u64 = 0, fd: i32 = -1, ur_id: i32 = -1, cid: i32 = 0, rec_max: i32 = 16384,
    rx_ctx: u64 = 0, tx_ctx: u64 = 0, rx_seq: u64 = 0, tx_seq: u64 = 0,
    rx_iv: u8[12] = [0; 12], tx_iv: u8[12] = [0; 12],
    rx_sec: u8[48] = [0; 48], tx_sec: u8[48] = [0; 48],
    roff: i64 = 0, rcap: i64 = 0, rpos: i64 = 0, rlen: i64 = 0,
    poff: i64 = 0, pcap: i64 = 0, ppos: i64 = 0, plen: i64 = 0,
    woff: i64 = 0, wcap: i64 = 0, wpos: i64 = 0, wlen: i64 = 0,
    wskip: bool = false, wlast: u8 = 0,
    hs_buf: u8[5] = [0; 5], hs_len: i32 = 0, empty_recs: i32 = 0, ku_queued: i32 = 0,
    ku_total: i32 = 0, rx_app_since_ku: i64 = 0,
    syserr: i64 = 0,
    eof: bool = false, err: bool = false, shut: bool = false, xwait: bool = false,
}
var t13_pool: T13[>..<] = [];
var t13_free: i32[>..<] = [];
var t13_rbuf: u8[34816] = [0; 34816];
var t13_pbuf: u8[16640] = [0; 16640];
var t13_wbuf: u8[66560] = [0; 66560];

checkfree inline fn t13_nonce(iv: const u8[12]&, seq: u64, out: u8[12]&) {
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

checkfree inline fn t13_write_rec_hdr(dst: u8[:], clen: i64) {
    if dst.len < 5 { return; }
    dst[0] = 0x17;
    dst[1] = 0x03;
    dst[2] = 0x03;
    dst[3] = ((clen >> 8) & 0xff) as! u8;
    dst[4] = (clen & 0xff) as! u8;
}

checkfree inline fn t13_strip_pad(b: const u8[:], raw_pt: i64) -> i64 {
    if raw_pt <= 0 || raw_pt > b.len { return -1; }
    var end = raw_pt - 1;
    while end >= 0 && b[end] == 0 { end--; }
    return end;
}

inline fn tl_fast_rec_max(ti: i32) -> i64 { return t13_pool[ti].rec_max; }

fn t13_hkdf_label(sha384: bool, sec: const u8[:], label: const u8[:], out: u8[:]) -> bool {
    var info: u8[32] = [0; 32];
    info[0] = ((out.len >> 8) & 0xff) as u8;
    info[1] = (out.len & 0xff) as u8;
    info[2] = (6 + label.len) as u8;
    info[3] = 't'; info[4] = 'l'; info[5] = 's'; info[6] = '1'; info[7] = '3'; info[8] = ' ';
    for k in label.len { info[9 + k] = label[k]; }
    info[9 + label.len] = 0;
    return tls_hkdf_expand(if sha384 { 1 } else { 0 }, sec, info[..10 + label.len], out) != 0;
}

fn t13_zero(b: u8[:]) { tls_cleanse(b); }

fn t13_rekey(cid: i32, enc: i32, sec: u8[:], iv: u8[:], ctx: u64, seq: u64&) -> bool {
    let sha384 = cid == 2;
    let hlen = if sha384 { 48 } else { 32 };
    let klen = if cid == 1 { 16 } else { 32 };
    var next_sec: u8[48] = [0; 48];
    var key: u8[32] = [0; 32];
    var ok = t13_hkdf_label(sha384, sec[..hlen], "traffic upd", next_sec[..hlen])
        && t13_hkdf_label(sha384, next_sec[..hlen], "key", key[..klen])
        && t13_hkdf_label(sha384, next_sec[..hlen], "iv", iv[..12])
        && tls_aead_rekey(ctx, enc, key[..klen]) != 0;
    if ok {
        sec[..hlen].move_from(next_sec[..hlen]);
        seq = 0;
    }
    t13_zero(next_sec[..]);
    t13_zero(key[..]);
    return ok;
}

// Attaches Goose's TLS 1.3 record layer after handshake; returns slot index >= 0, or -1 (stay on OpenSSL).
fn tl_fast_attach(ssl: u64, fd: i32, buf_size: i64) -> i32 {
    var tx_sec: u8[48] = [0; 48];
    var rx_sec: u8[48] = [0; 48];
    var tx_seq: u64 = 0;
    var rx_seq: u64 = 0;
    let cid = tls_13_handoff(ssl, tx_sec[..], rx_sec[..], tx_seq, rx_seq);
    if cid == 0 { return -1; }
    let sha384 = cid == 2;
    let hlen = if sha384 { 48 } else { 32 };
    let klen = if cid == 1 { 16 } else { 32 };
    var tx_key: u8[32] = [0; 32];
    var rx_key: u8[32] = [0; 32];
    var tx_iv: u8[12] = [0; 12];
    var rx_iv: u8[12] = [0; 12];
    if !t13_hkdf_label(sha384, tx_sec[..hlen], "key", tx_key[..klen])
        || !t13_hkdf_label(sha384, tx_sec[..hlen], "iv", tx_iv[..])
        || !t13_hkdf_label(sha384, rx_sec[..hlen], "key", rx_key[..klen])
        || !t13_hkdf_label(sha384, rx_sec[..hlen], "iv", rx_iv[..]) {
        t13_zero(tx_sec[..]); t13_zero(rx_sec[..]); t13_zero(tx_key[..]); t13_zero(rx_key[..]);
        t13_zero(tx_iv[..]); t13_zero(rx_iv[..]);
        return -1;
    }
    let tx_ctx = tls_aead_new(cid, 1, tx_key[..klen]);
    let rx_ctx = tls_aead_new(cid, 0, rx_key[..klen]);
    t13_zero(tx_key[..]); t13_zero(rx_key[..]);
    if tx_ctx == 0 || rx_ctx == 0 {
        tls_aead_free(tx_ctx);
        tls_aead_free(rx_ctx);
        t13_zero(tx_sec[..]); t13_zero(rx_sec[..]); t13_zero(tx_iv[..]); t13_zero(rx_iv[..]);
        return -1;
    }
    tls_13_commit(ssl);
    var rmax = buf_size;
    if rmax <= 0 || rmax > TL_REC { rmax = TL_REC; }
    var ti: i32 = 0;
    if t13_free.len > 0 { ti = t13_free[t13_free.len - 1]; t13_free.resize(t13_free.len - 1); }
    else { ti = t13_pool.len as i32; t13_pool.push(T13 {}); }
    t13_pool[ti] = T13 {
        ssl: ssl, fd: fd, cid: cid, rec_max: rmax as i32,
        rx_ctx: rx_ctx, tx_ctx: tx_ctx, rx_seq: rx_seq, tx_seq: tx_seq,
    };
    var t .= t13_pool[ti];
    t.rx_iv[..].move_from(rx_iv[..]);
    t.tx_iv[..].move_from(tx_iv[..]);
    t.rx_sec[..hlen].move_from(rx_sec[..hlen]);
    t.tx_sec[..hlen].move_from(tx_sec[..hlen]);
    t13_zero(tx_sec[..]); t13_zero(rx_sec[..]); t13_zero(tx_iv[..]); t13_zero(rx_iv[..]);
    return ti;
}

fn tl_fast_set_ur(ti: i32, ur_id: i32) {
    if ti >= 0 { t13_pool[ti].ur_id = ur_id; }
}

fn t13_raw_read(t: T13&, dst: u8[:]) -> i64 {
    if t.ur_id >= 0 { return ur_conn_read(t.ur_id, dst); }
    return io_read(t.fd, dst);
}

fn t13_raw_write(t: T13&, src: const u8[:]) -> i64 {
    if t.ur_id >= 0 { return ur_conn_write(t.ur_id, src, false); }
    return io_write(t.fd, src);
}

fn tl_fast_peek(ti: i32) -> i64 {
    if ti < 0 { return -E_AGAIN; }
    let t .= t13_pool[ti];
    if t.plen > t.ppos || t.rlen > t.rpos { return 1; }
    if t.eof { return 0; }
    if t.err { return if t.syserr < 0 { t.syserr } else { -5 }; }
    if t.ur_id >= 0 { return ur_conn_peek(t.ur_id); }
    return hio_peek(t.fd);
}

fn tl_fast_pending(ti: i32) -> bool {
    if ti < 0 { return false; }
    let t .= t13_pool[ti];
    return t.eof || t.err || t.plen > t.ppos || t.rlen > t.rpos || (t.ur_id >= 0 && ur_conn_has_rx(t.ur_id));
}

fn tl_fast_free(ti: i32) {
    if ti < 0 { return; }
    var t .= t13_pool[ti];
    tls_aead_free(t.rx_ctx);
    tls_aead_free(t.tx_ctx);
    t13_zero(t.rx_iv[..]);
    t13_zero(t.tx_iv[..]);
    t13_zero(t.rx_sec[..]);
    t13_zero(t.tx_sec[..]);
    if t.rcap > 0 { tl_pmem.free_slice(tl_pmem.items[t.roff..t.roff + t.rcap]); tl_pmem_freed += t.rcap; }
    if t.pcap > 0 { tl_pmem.free_slice(tl_pmem.items[t.poff..t.poff + t.pcap]); tl_pmem_freed += t.pcap; }
    if t.wcap > 0 { tl_pmem.free_slice(tl_pmem.items[t.woff..t.woff + t.wcap]); tl_pmem_freed += t.wcap; }
    t13_pool[ti] = T13 {};
    t13_free.push(ti);
}

inline fn t13_seq_limit(cid: i32) -> u64 {
    return if cid == 3 { T13_SEQ_MAX } else { T13_GCM_LIMIT };
}

fn t13_send_alert(t: T13&, level: u8, desc: u8) {
    if t.shut || t.wlen > 0 || t.tx_seq >= T13_SEQ_MAX { t.shut = true; return; }
    var msg: u8[24] = [0; 24];
    msg[0] = 0x17; msg[1] = 0x03; msg[2] = 0x03; msg[3] = 0; msg[4] = 19;
    var pt: u8[2] = [level, desc];
    var nonce: u8[12] = [0; 12];
    t13_nonce(t.tx_iv, t.tx_seq, nonce);
    if tls_aead_seal(t.tx_ctx, nonce[..], msg[..5], pt[..], 0x15, msg[5..24]) != 0 {
        t.tx_seq++;
        t13_raw_write(t, msg[..24]);
    }
    t.shut = true;
}

fn t13_fatal(t: T13&, desc: u8) {
    t.err = true;
    t13_send_alert(t, 2, desc);
}

fn tl_fast_shutdown(ti: i32, quiet: i32) {
    if ti < 0 { return; }
    var t .= t13_pool[ti];
    if quiet != 0 || t.err { t.shut = true; return; }
    t13_send_alert(t, 1, 0);    // warning, close_notify
}

fn t13_save_w(t: T13&, data: const u8[:], skip: bool, last: u8) {
    let sl = tl_pmem.alloc_slice(data.len);
    let off = tl_pmem.items.range_index(sl);
    tl_pmem.items[off..off + data.len].move_from(data);
    t.woff = off; t.wcap = data.len; t.wpos = 0; t.wlen = data.len;
    t.wskip = skip; t.wlast = last;
}

fn t13_append_w(t: T13&, extra: const u8[:]) {
    let rem = t.wlen - t.wpos;
    let nlen = rem + extra.len;
    let sl = tl_pmem.alloc_slice(nlen);
    let noff = tl_pmem.items.range_index(sl);
    if rem > 0 { tl_pmem.items[noff..noff + rem].move_from(tl_pmem.items[t.woff + t.wpos..t.woff + t.wlen]); }
    tl_pmem.items[noff + rem..noff + nlen].move_from(extra);
    if t.wcap > 0 { tl_pmem.free_slice(tl_pmem.items[t.woff..t.woff + t.wcap]); tl_pmem_freed += t.wcap; }
    t.woff = noff; t.wcap = nlen; t.wpos = 0; t.wlen = nlen;
}

fn t13_flush_w(t: T13&) -> i64 {
    while t.wpos < t.wlen {
        let r = t13_raw_write(t, tl_pmem.items[t.woff + t.wpos..t.woff + t.wlen]);
        if r > 0 { t.wpos += r; continue; }
        if r == -E_AGAIN || r == 0 { return -E_AGAIN; }
        t.err = true;
        t.syserr = r;
        return r;
    }
    if t.wcap > 0 { tl_pmem.free_slice(tl_pmem.items[t.woff..t.woff + t.wcap]); tl_pmem_freed += t.wcap; }
    t.woff = 0; t.wcap = 0; t.wpos = 0; t.wlen = 0; t.xwait = false; t.ku_queued = 0;
    return 0;
}

// Returns true when an error occurred while flushing a queued KeyUpdate reply so caller wakes and closes.
fn tl_fast_xflush(ti: i32) -> bool {
    if ti < 0 { return false; }
    var t .= t13_pool[ti];
    if t.xwait && !t.wskip && t.wlen > 0 && !t.err {
        let r = t13_flush_w(t);
        if r < 0 && r != -E_AGAIN { return true; }
    }
    return false;
}

fn t13_send_ku_reply(t: T13&) -> bool {
    if t.shut || t.tx_seq >= T13_SEQ_MAX || t.ku_queued >= 4 { t13_fatal(t, 10); return false; }
    var ku: u8[27] = [0; 27];
    ku[0] = 0x17; ku[1] = 0x03; ku[2] = 0x03; ku[3] = 0; ku[4] = 22;
    var pt: u8[5] = [24, 0, 0, 1, 0];
    var nonce: u8[12] = [0; 12];
    t13_nonce(t.tx_iv, t.tx_seq, nonce);
    if tls_aead_seal(t.tx_ctx, nonce[..], ku[..5], pt[..], 0x16, ku[5..27]) == 0 { t.err = true; return false; }
    t.tx_seq++;
    if t.wlen > 0 { t13_append_w(t, ku[..27]); t.ku_queued++; return true; }
    var sent: i64 = 0;
    while sent < 27 {
        let w = t13_raw_write(t, ku[sent..27]);
        if w > 0 { sent += w; continue; }
        if w == -E_AGAIN || w == 0 {
            t13_save_w(t, ku[sent..27], false, 0);
            t.xwait = true;
            t.ku_queued++;
            return true;
        }
        t.err = true;
        t.syserr = w;
        return false;
    }
    return true;
}

// Checkfree inline 5-byte TLS 1.3 outer record header parser: returns ciphertext length or -1 on bad record header.
checkfree inline fn t13_parse_rec_hdr(b: const u8[:], off: i64) -> i64 {
    let e = off + 5;
    if off < 0 || e < off || e > b.len { return -1; }
    let h = b[off..e];
    if h.len < 5 { return -1; }
    if h[0] != 0x17 || h[1] != 0x03 || h[2] != 0x03 { return -1; }
    return ((h[3] as i64) << 8) | h[4];
}

// Direct zero-copy TLS 1.3 record AEAD seal straight into Goose's ur_tx_arena (eliminates t13_wbuf memcpy).
inline fn t13_seal_ur(tx_ctx: u64, iv: const u8[12]&, seq: u64, pt: const u8[:], slot: i32, off: i32) -> i32 {
    let bo = ur_tx_base_off(slot, off);
    let clen = pt.len + 17;
    let end = bo + 5 + clen;
    if bo < 0 || end < bo + 5 || end > ur_tx_arena.len { return 0; }
    let rec = ur_tx_arena[bo..end];
    if rec.len < 5 { return 0; }
    t13_write_rec_hdr(rec[..5], clen);
    var nonce: u8[12] = [0; 12];
    t13_nonce(iv, seq, nonce);
    return tls_aead_seal(tx_ctx, nonce[..], rec[..5], pt, 0x17, rec[5..]);
}

fn t13_maybe_tx_rekey(t: T13&) -> bool {
    if t.cid == 3 || t.tx_seq < T13_GCM_REKEY || t.shut || t.err { return true; }
    if !t13_send_ku_reply(t) { return false; }
    if !t13_rekey(t.cid, 1, t.tx_sec[..], t.tx_iv[..], t.tx_ctx, t.tx_seq) { t.err = true; return false; }
    return true;
}

// Checks whether plain_len bytes of TLS 1.3 records fit atomically into a single io_uring TX slot without EAGAIN.
fn tl_fast_can_fit(ti: i32, plain_len: i64) -> bool {
    if ti < 0 || ti >= t13_pool.len { return false; }
    let t .= t13_pool[ti];
    if t.err || t.shut || t.wlen > 0 || t.wskip || t.ur_id < 0 { return false; }
    let rmax: i64 = t.rec_max;
    if rmax <= 0 || plain_len <= 0 { return false; }
    let nrec = (plain_len + rmax - 1) / rmax;
    if t.cid != 3 && t.tx_seq + (nrec as u64) >= T13_GCM_REKEY { return false; }
    if t.tx_seq + (nrec as u64) >= t13_seq_limit(t.cid) { return false; }
    let wire_need = plain_len + nrec * 22;
    if wire_need > UR_TX_SZ_G { return false; }
    var slot: i32 = -1;
    var off: i32 = 0;
    return ur_conn_tx_reserve(t.ur_id, wire_need, slot, off) > 0;
}

fn tl_fast_write(ti: i32, a: const u8[:]) -> i64 {
    if ti < 0 || ti >= t13_pool.len { return -5; }
    var t .= t13_pool[ti];
    if t.cid != 3 && t.tx_seq >= T13_GCM_REKEY && !t.err && !t.shut {
        if !t13_maybe_tx_rekey(t) { return if t.syserr < 0 { t.syserr } else { -5 }; }
    }
    let rmax: i64 = t.rec_max;
    let tlim = t13_seq_limit(t.cid);
    if t.wlen == 0 && !t.wskip && !t.err && !t.shut && a.len > 0 && a.len <= rmax && t.tx_seq < tlim {
        if t.ur_id >= 0 {
            let wlen = 5 + a.len + 17;
            var slot: i32 = -1;
            var off: i32 = 0;
            let rc = ur_conn_tx_reserve(t.ur_id, wlen, slot, off);
            if rc == -E_AGAIN { return -E_AGAIN; }
            if rc < 0 { t.err = true; t.syserr = rc; return rc; }
            if t13_seal_ur(t.tx_ctx, t.tx_iv, t.tx_seq, a, slot, off) == 0 {
                t.err = true;
                return -5;
            }
            ur_conn_tx_commit(t.ur_id, slot, wlen);
            t.tx_seq++;
            return a.len;
        }
        var nonce: u8[12] = [0; 12];
        let clen = a.len + 17;
        t13_write_rec_hdr(t13_wbuf[..5], clen);
        t13_nonce(t.tx_iv, t.tx_seq, nonce);
        if tls_aead_seal(t.tx_ctx, nonce[..], t13_wbuf[..5], a, 0x17, t13_wbuf[5..5 + clen]) == 0 {
            t.err = true;
            return -5;
        }
        let wlen = 5 + clen;
        let w = t13_raw_write(t, t13_wbuf[..wlen]);
        if w == wlen { t.tx_seq++; return a.len; }
        if w == -E_AGAIN || w == 0 { return -E_AGAIN; }
        if w < 0 { t.err = true; t.syserr = w; return w; }
        t.tx_seq++;
        t13_save_w(t, t13_wbuf[w..wlen], true, a[a.len - 1]);
        return if a.len > 1 { a.len - 1 } else { -E_AGAIN };
    }
    return tl_fast_write3(ti, a, a[0..0], a[0..0]);
}

fn tl_fast_write3(ti: i32, a: const u8[:], b: const u8[:], d: const u8[:]) -> i64 {
    var t .= t13_pool[ti];
    if t.err || t.shut { return if t.syserr < 0 { t.syserr } else { -5 }; }
    let total = a.len + b.len + d.len;
    var skip: i64 = 0;
    if t.wlen > 0 {
        let r = t13_flush_w(t);
        if r < 0 { return r; }
    }
    if total == 0 { return 0; }
    if t.wskip {
        let last = t.wlast;
        t.wskip = false;
        let first = if a.len > 0 { a[0] } else if b.len > 0 { b[0] } else { d[0] };
        if first != last { t.err = true; return -5; }
        skip = 1;
    }
    var vi = 0;
    var vo = skip;
    if a.len == 0 && skip > 0 { vi = if b.len > 0 { 1 } else { 2 }; }
    var done = skip;
    let rmax: i64 = t.rec_max;
    var nonce: u8[12] = [0; 12];
    if t.ur_id >= 0 {
        // Zero-copy io_uring path: seal each TLS record directly into the io_uring TX arena.
        loop {
            while vi < 3 && vo >= tl_seg(vi, a, b, d, a[0..0]).len { vi++; vo = 0; }
            if vi == 3 { return done; }
            if t.cid != 3 && t.tx_seq >= T13_GCM_REKEY {
                if !t13_maybe_tx_rekey(t) { return if done > 0 { done } else if t.syserr < 0 { t.syserr } else { -5 }; }
                if t.wlen > 0 { return if done > 0 { done } else { -E_AGAIN }; }
            }
            if t.tx_seq >= t13_seq_limit(t.cid) {
                t.err = true;
                return if done > 0 { done } else { -5 };
            }
            let cur = tl_seg(vi, a, b, d, a[0..0]);
            var nx = vi + 1;
            while nx < 3 && tl_seg(nx, a, b, d, a[0..0]).len == 0 { nx++; }
            var take: i64 = 0;
            var j = vi;
            var o = vo;
            let direct = cur.len - vo >= rmax || nx == 3;
            if direct {
                take = cur.len - vo;
                if take > rmax { take = rmax; }
                o = vo + take;
            } else {
                while j < 3 && take < rmax {
                    let s = tl_seg(j, a, b, d, a[0..0]);
                    var cp = s.len - o;
                    if cp > rmax - take { cp = rmax - take; }
                    tl_rec[take..take + cp].move_from(s[o..o + cp]);
                    take += cp;
                    o += cp;
                    if o >= s.len { j++; o = 0; }
                }
            }
            let wlen = 5 + take + 17;
            var slot: i32 = -1;
            var off: i32 = 0;
            let rc = ur_conn_tx_reserve(t.ur_id, wlen, slot, off);
            if rc == -E_AGAIN { return if done > 0 { done } else { -E_AGAIN }; }
            if rc < 0 { t.err = true; t.syserr = rc; return if done > 0 { done } else { rc }; }
            let ok = if direct {
                t13_seal_ur(t.tx_ctx, t.tx_iv, t.tx_seq, cur[vo..vo + take], slot, off)
            } else {
                t13_seal_ur(t.tx_ctx, t.tx_iv, t.tx_seq, tl_rec[..take], slot, off)
            };
            if ok == 0 {
                t.err = true;
                return if done > 0 { done } else { -5 };
            }
            ur_conn_tx_commit(t.ur_id, slot, wlen);
            t.tx_seq++;
            vi = j; vo = o;
            done += take;
        }
        return done;
    }
    loop {
        while vi < 3 && vo >= tl_seg(vi, a, b, d, a[0..0]).len { vi++; vo = 0; }
        if vi == 3 { return done; }
        var wpos: i64 = 0;
        var batch_pt: i64 = 0;
        var batch_recs: u64 = 0;
        var last_byte: u8 = 0;
        while vi < 3 && batch_recs < 4 && wpos + 5 + rmax + 17 <= T13_WBUF_MAX {
            while vi < 3 && vo >= tl_seg(vi, a, b, d, a[0..0]).len { vi++; vo = 0; }
            if vi == 3 { break; }
            if t.cid != 3 && t.tx_seq + batch_recs >= T13_GCM_REKEY {
                if batch_recs > 0 { break; }
                if !t13_maybe_tx_rekey(t) { return if done > 0 { done } else if t.syserr < 0 { t.syserr } else { -5 }; }
                if t.wlen > 0 { return if done > 0 { done } else { -E_AGAIN }; }
            }
            if t.tx_seq + batch_recs >= t13_seq_limit(t.cid) {
                if batch_recs > 0 { break; }
                t.err = true;
                return if done > 0 { done } else { -5 };
            }
            let cur = tl_seg(vi, a, b, d, a[0..0]);
            var nx = vi + 1;
            while nx < 3 && tl_seg(nx, a, b, d, a[0..0]).len == 0 { nx++; }
            var take: i64 = 0;
            var ok: i32 = 0;
            t13_nonce(t.tx_iv, t.tx_seq + batch_recs, nonce);
            if cur.len - vo >= rmax || nx == 3 {
                take = cur.len - vo;
                if take > rmax { take = rmax; }
                let clen = take + 17;
                t13_wbuf[wpos] = 0x17; t13_wbuf[wpos + 1] = 0x03; t13_wbuf[wpos + 2] = 0x03;
                t13_wbuf[wpos + 3] = ((clen >> 8) & 0xff) as u8;
                t13_wbuf[wpos + 4] = (clen & 0xff) as u8;
                ok = tls_aead_seal(t.tx_ctx, nonce[..], t13_wbuf[wpos..wpos + 5], cur[vo..vo + take], 0x17, t13_wbuf[wpos + 5..wpos + 5 + clen]);
                last_byte = cur[vo + take - 1];
                vo += take;
            } else {
                var j = vi;
                var o = vo;
                while j < 3 && take < rmax {
                    let s = tl_seg(j, a, b, d, a[0..0]);
                    var cp = s.len - o;
                    if cp > rmax - take { cp = rmax - take; }
                    tl_rec[take..take + cp].move_from(s[o..o + cp]);
                    take += cp;
                    o += cp;
                    if o >= s.len { j++; o = 0; }
                }
                let clen = take + 17;
                t13_wbuf[wpos] = 0x17; t13_wbuf[wpos + 1] = 0x03; t13_wbuf[wpos + 2] = 0x03;
                t13_wbuf[wpos + 3] = ((clen >> 8) & 0xff) as u8;
                t13_wbuf[wpos + 4] = (clen & 0xff) as u8;
                ok = tls_aead_seal(t.tx_ctx, nonce[..], t13_wbuf[wpos..wpos + 5], tl_rec[..take], 0x17, t13_wbuf[wpos + 5..wpos + 5 + clen]);
                last_byte = tl_rec[take - 1];
                vi = j; vo = o;
            }
            if ok == 0 {
                t.err = true;
                return if done > 0 { done } else { -5 };
            }
            wpos += 5 + take + 17;
            batch_pt += take;
            batch_recs++;
        }
        let w = t13_raw_write(t, t13_wbuf[..wpos]);
        if w == wpos { t.tx_seq += batch_recs; done += batch_pt; continue; }
        if w == -E_AGAIN || w == 0 { return if done > 0 { done } else { -E_AGAIN }; }
        if w < 0 { t.err = true; t.syserr = w; return if done > 0 { done } else { w }; }
        t.tx_seq += batch_recs;
        t13_save_w(t, t13_wbuf[w..wpos], true, last_byte);
        done += batch_pt - 1;
        return if done > 0 { done } else { -E_AGAIN };
    }
    return done;
}

fn t13_handle_hs(t: T13&, pt: const u8[:]) -> bool {
    t.empty_recs++;
    if t.empty_recs > 32 { t13_fatal(t, 10); return false; }
    let hl: i64 = t.hs_len;
    if pt.len == 0 || hl + pt.len > 5 { t13_fatal(t, 10); return false; }
    for k in pt.len { t.hs_buf[hl + k] = pt[k]; }
    t.hs_len += pt.len as i32;
    if t.hs_len < 5 { return true; }
    if t.hs_buf[0] != 24 || t.hs_buf[1] != 0 || t.hs_buf[2] != 0 || t.hs_buf[3] != 1 {
        t13_fatal(t, 10);
        return false;
    }
    if t.hs_buf[4] > 1 {
        t13_fatal(t, 47);       // illegal_parameter
        return false;
    }
    let req_upd = t.hs_buf[4] == 1;
    t.hs_len = 0;
    if t.ku_total <= T13_KU_BURST { t.ku_total++; }
    if t.ku_total > T13_KU_BURST && t.rx_app_since_ku < T13_KU_APP_MIN {
        t13_fatal(t, 10);
        return false;
    }
    t.rx_app_since_ku = 0;
    if !t13_rekey(t.cid, 0, t.rx_sec[..], t.rx_iv[..], t.rx_ctx, t.rx_seq) { t.err = true; return false; }
    if req_upd {
        if !t13_send_ku_reply(t) { return false; }
        if !t13_rekey(t.cid, 1, t.tx_sec[..], t.tx_iv[..], t.tx_ctx, t.tx_seq) { t.err = true; return false; }
    }
    return true;
}

// Dispatches an already-decrypted TLS 1.3 inner record (in buf[got..got+raw_pt] if direct, else t13_pbuf[..raw_pt]).
// Returns true to keep reading records, false to break out of the record loop.
inline fn t13_dispatch_pt(t: T13&, direct: bool, buf: u8[:], got: i64&, raw_pt: i64) -> bool {
    if direct {
        let end = t13_strip_pad(buf[got..got + raw_pt], raw_pt);
        if end < 0 { t13_fatal(t, 10); return false; }
        if end > TL_REC { t13_fatal(t, 22); return false; }
        let ict = buf[got + end];
        if ict == 0x17 {
            if t.hs_len != 0 { t13_fatal(t, 10); return false; }
            if end == 0 { t.empty_recs++; if t.empty_recs > 32 { t13_fatal(t, 10); return false; } }
            else {
                t.empty_recs = 0;
                if t.rx_app_since_ku < T13_KU_APP_MIN { t.rx_app_since_ku += end; }
                got += end;
            }
        } else if ict == 0x15 {
            if end != 2 || (buf[got] != 1 && buf[got] != 2) { t13_fatal(t, 10); return false; }
            if buf[got + 1] == 0 && buf[got] == 1 { t.eof = true; return false; }
            t.err = true; return false;
        } else if ict == 0x16 {
            if !t13_handle_hs(t, buf[got..got + end]) { return false; }
        } else { t13_fatal(t, 10); return false; }
    } else {
        let end = t13_strip_pad(t13_pbuf[..raw_pt], raw_pt);
        if end < 0 { t13_fatal(t, 10); return false; }
        if end > TL_REC { t13_fatal(t, 22); return false; }
        let ict = t13_pbuf[end];
        if ict == 0x17 {
            if t.hs_len != 0 { t13_fatal(t, 10); return false; }
            if end == 0 { t.empty_recs++; if t.empty_recs > 32 { t13_fatal(t, 10); return false; } }
            else {
                t.empty_recs = 0;
                if t.rx_app_since_ku < T13_KU_APP_MIN { t.rx_app_since_ku += end; }
                var fit = buf.len - got;
                if fit > end { fit = end; }
                buf[got..got + fit].move_from(t13_pbuf[..fit]);
                got += fit;
                if fit < end {
                    let rem = end - fit;
                    let sl = tl_pmem.alloc_slice(rem);
                    let off = tl_pmem.items.range_index(sl);
                    tl_pmem.items[off..off + rem].move_from(t13_pbuf[fit..end]);
                    t.poff = off; t.pcap = rem; t.ppos = 0; t.plen = rem;
                }
            }
        } else if ict == 0x15 {
            if end != 2 || (t13_pbuf[0] != 1 && t13_pbuf[0] != 2) { t13_fatal(t, 10); return false; }
            if t13_pbuf[1] == 0 && t13_pbuf[0] == 1 { t.eof = true; return false; }
            t.err = true; return false;
        } else if ict == 0x16 {
            if !t13_handle_hs(t, t13_pbuf[..end]) { return false; }
        } else { t13_fatal(t, 10); return false; }
    }
    return true;
}

fn tl_fast_read(ti: i32, buf: u8[:]) -> i64 {
    if buf.len == 0 { return 0; }
    if ti < 0 || ti >= t13_pool.len { return -5; }
    var t .= t13_pool[ti];
    var got: i64 = 0;
    if t.plen > t.ppos {
        var take = t.plen - t.ppos;
        if take > buf.len { take = buf.len; }
        buf[..take].move_from(tl_pmem.items[t.poff + t.ppos..t.poff + t.ppos + take]);
        t.ppos += take;
        got += take;
        if t.ppos == t.plen {
            tl_pmem.free_slice(tl_pmem.items[t.poff..t.poff + t.pcap]);
            tl_pmem_freed += t.pcap;
            t.poff = 0; t.pcap = 0; t.ppos = 0; t.plen = 0;
        }
        if got == buf.len { return got; }
    }
    if t.eof { return got; }
    if t.err { return if got > 0 { got } else if t.syserr < 0 { t.syserr } else { -5 }; }
    var nonce: u8[12] = [0; 12];
    // Zero-copy io_uring RX path: decrypt complete TLS 1.3 records straight from Goose's ur_rx_arena -> buf.
    if t.ur_id >= 0 && t.rlen == t.rpos && ur_conn_cur_rx_ok(t.ur_id) {
        let base = ur_rx_base_off(ur_cur_bid, 0);
        var upos: i64 = ur_cur_pos;
        let ulen: i64 = ur_cur_len;
        while upos + 5 <= ulen && got < buf.len {
            let r0 = base + upos;
            let rlen = t13_parse_rec_hdr(ur_rx_arena, r0);
            if rlen < 0 { t13_fatal(t, 10); break; }
            if rlen < 17 { t13_fatal(t, 50); break; }
            if rlen > T13_CT_MAX { t13_fatal(t, 22); break; }
            if upos + 5 + rlen > ulen { break; }
            if t.rx_seq >= t13_seq_limit(t.cid) { t13_fatal(t, 10); break; }
            let raw_pt = rlen - 16;
            let r_end = r0 + 5 + rlen;
            if r0 < 0 || r_end < r0 || r_end < r0 + 5 || r_end > ur_rx_arena.len { break; }
            let rec = ur_rx_arena[r0..r_end];
            if rec.len < 5 { break; }
            t13_nonce(t.rx_iv, t.rx_seq, nonce);
            let direct = raw_pt <= buf.len - got;
            let ok = if direct {
                tls_aead_open(t.rx_ctx, nonce[..], rec[..5], rec[5..], buf[got..got + raw_pt])
            } else {
                tls_aead_open(t.rx_ctx, nonce[..], rec[..5], rec[5..], t13_pbuf[..raw_pt])
            };
            if ok == 0 { t13_fatal(t, 20); break; }
            t.rx_seq++;
            upos += 5 + rlen;
            if !t13_dispatch_pt(t, direct, buf, got, raw_pt) { break; }
        }
        ur_cur_pos = upos as! i32;
        if t.eof || t.err || got == buf.len {
            if got > 0 { return got; }
            if t.eof { return 0; }
            if t.syserr < 0 { return t.syserr; }
            return -5;
        }
        if upos < ulen {
            // Incomplete TLS record tail in ur_rx_arena: save directly to tl_pmem without staging through t13_rbuf.
            let rem = ulen - upos;
            let sl = tl_pmem.alloc_slice(rem);
            let off = tl_pmem.items.range_index(sl);
            tl_pmem.items[off..off + rem].move_from(ur_rx_arena[base + upos..base + ulen]);
            t.roff = off; t.rcap = rem; t.rpos = 0; t.rlen = rem;
            ur_cur_pos = ulen as! i32;
        }
        let pk = ur_conn_peek(t.ur_id);
        if pk == 0 {
            if t.rlen > t.rpos || t.hs_len != 0 { t.err = true; } else { t.eof = true; }
        } else if pk < 0 && pk != -E_AGAIN {
            t.err = true; t.syserr = pk;
        }
        if got > 0 { return got; }
        if t.eof { return 0; }
        if t.syserr < 0 { return t.syserr; }
        if t.err { return -5; }
        return -E_AGAIN;
    }
    var pos: i64 = 0;
    var rn: i64 = 0;
    if t.rlen > t.rpos {
        rn = t.rlen - t.rpos;
        t13_rbuf[..rn].move_from(tl_pmem.items[t.roff + t.rpos..t.roff + t.rlen]);
        tl_pmem.free_slice(tl_pmem.items[t.roff..t.roff + t.rcap]);
        tl_pmem_freed += t.rcap;
        t.roff = 0; t.rcap = 0; t.rpos = 0; t.rlen = 0;
    }
    var drained = false;
    while got < buf.len {
        while pos + 5 <= rn && got < buf.len {
            let rlen = t13_parse_rec_hdr(t13_rbuf[..], pos);
            if rlen < 0 { t13_fatal(t, 10); break; }
            if rlen < 17 { t13_fatal(t, 50); break; }
            if rlen > T13_CT_MAX { t13_fatal(t, 22); break; }
            if pos + 5 + rlen > rn { break; }
            if t.rx_seq >= t13_seq_limit(t.cid) { t13_fatal(t, 10); break; }
            let raw_pt = rlen - 16;
            let r_end = pos + 5 + rlen;
            if pos < 0 || r_end < pos || r_end < pos + 5 || r_end > t13_rbuf.len { break; }
            let rec = t13_rbuf[pos..r_end];
            if rec.len < 5 { break; }
            t13_nonce(t.rx_iv, t.rx_seq, nonce);
            let direct = raw_pt <= buf.len - got;
            let ok = if direct {
                tls_aead_open(t.rx_ctx, nonce[..], rec[..5], rec[5..], buf[got..got + raw_pt])
            } else {
                tls_aead_open(t.rx_ctx, nonce[..], rec[..5], rec[5..], t13_pbuf[..raw_pt])
            };
            if ok == 0 { t13_fatal(t, 20); break; }
            t.rx_seq++;
            pos += 5 + rlen;
            if !t13_dispatch_pt(t, direct, buf, got, raw_pt) { break; }
        }
        if t.eof || t.err || got == buf.len || drained { break; }
        let rem = rn - pos;
        if rem > 0 && pos > 0 { t13_rbuf[..rem].move_from(t13_rbuf[pos..rn]); }
        pos = 0;
        rn = rem;
        let avail = T13_RBUF_MAX - rn;
        let n = t13_raw_read(t, t13_rbuf[rn..T13_RBUF_MAX]);
        if n == -E_AGAIN { break; }
        if n == 0 {
            if rn > 0 || t.hs_len != 0 { t.err = true; } else { t.eof = true; }
            break;
        }
        if n < 0 { t.err = true; t.syserr = n; break; }
        rn += n;
        if n < avail { drained = true; }
    }
    if pos < rn && !t.eof && !t.err {
        let rem = rn - pos;
        let sl = tl_pmem.alloc_slice(rem);
        let off = tl_pmem.items.range_index(sl);
        tl_pmem.items[off..off + rem].move_from(t13_rbuf[pos..rn]);
        t.roff = off; t.rcap = rem; t.rpos = 0; t.rlen = rem;
    }
    if got > 0 { return got; }
    if t.eof { return 0; }
    if t.syserr < 0 { return t.syserr; }
    if t.err { return -5; }
    return -E_AGAIN;
}
