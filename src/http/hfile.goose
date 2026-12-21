// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Static file access with a stat-validated content cache: a small file is read once and then
// served from memory while one stat() shows the same (dev, ino, size, mtime ns, ctime ns); any write to
// the file changes its ctime, so the cached bytes always equal a fresh read. Large files (or files beyond
// the byte budget) are opened and sent with sendfile.
import std;
import slice_pool;
import core.sys;
import core.hash;
import http.hsys;
import http.htime;

// An entry's allocation in fc_data holds the file bytes at off and its path in the last plen bytes (off + cap - plen),
// so an entry is small and the table can be large; entries go in 2-way sets (the less recently used is replaced).
struct FcEnt { h: u64 = 0, plen: i64 = 0, st: FileStat = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 },
               off: i64 = 0, cap: i64 = 0, live: bool = false, used: i64 = 0, refcnt: i32 = 0,
               // the ETag, Last-Modified and pre-formatted H1/H2 header blocks of this version of the file, made once at load
               et: u8[..48] = [], lm_sec: i64 = -1, lm: u8[..48] = [],
               h1_mid: u8[..96] = [], h1_et: u8[..64] = [],
               h2_ready: bool = false, h2_cl_lm: u8[..64] = [], h2_lm: u8[..48] = [], h2_et: u8[..64] = [],
               ct_loc: i64 = -1, ct_ext: u8[..16] = [], ct_str: u8[..48] = [], ct_h2_ok: bool = false, ct_h2: u8[..64] = [] }

let FC_N = 16384;
var fc_clock: i64 = 0;
let FC_MAX_FILE = 1048576;
let FC_BUDGET = 67108864;

// Compact 2-way index table (64 KiB) backed by lazily grown fc_ents (1 slot per cached file instead of 10.6 MiB eager).
var fc_ht: i32[>..<] = [];
var fc_ents: FcEnt[>..<] = [];
var fc_data = slice_pool<u8> {};
var fc_bytes: i64 = 0;

// The result of opening a file for a response.
struct HFile {
    err: i64 = 0,              // errno of the failed call, 0 on success
    is_dir: bool = false, is_file: bool = false,
    size: i64 = 0, mtime: i64 = 0,
    ent: i64 = -1,             // cache entry holding the bytes, or -1
    base: i64 = 0,             // file offset of the first body byte (an HTTP cache file), with fd
    fd: i32 = -1,              // open descriptor when not cached (caller closes)
}

checkfree inline fn hf_same(a: const FileStat&, b: const FileStat&) -> bool {
    return a.dev == b.dev && a.ino == b.ino && a.size == b.size && a.mtime_ns == b.mtime_ns && a.ctime_ns == b.ctime_ns;
}

fn hf_stat0() -> FileStat { return FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 }; }

fn hf_data(f: HFile&) -> u8[:] {
    let e .= fc_ents[f.ent];
    return fc_data.items[e.off..e.off + e.st.size];
}

fn hf_secs(ns: i64) -> i64 { return div_euclid(ns, 1000000000); }

fn hf_evict_lru() -> bool {
    var best: i64 = -1;
    var oldest: i64 = 0x7fffffffffffffff;
    for &y, i in fc_ents {
        if y.live && y.refcnt == 0 && y.cap > 0 && y.used < oldest {
            oldest = y.used;
            best = i;
        }
    }
    if best < 0 { return false; }
    var v .= fc_ents[best];
    fc_data.free_slice(fc_data.items[v.off..v.off + v.cap]);
    fc_bytes -= v.cap;
    v.cap = 0;
    v.live = false;
    return true;
}

// Reads the whole file into a new cache entry. Returns false when the file changed while it was read.
fn hf_load(e: FcEnt&, path: const u8[:], fd: i32, st: FileStat) -> bool {
    let need = st.size + path.len + 1;
    if e.cap > 0 { fc_data.free_slice(fc_data.items[e.off..e.off + e.cap]); fc_bytes -= e.cap; e.cap = 0; }
    e.live = false;
    while fc_bytes + need > FC_BUDGET {
        if !hf_evict_lru() { return false; }
    }
    let s = fc_data.alloc_slice(need);
    e.off = fc_data.items.range_index(s);
    e.cap = need;
    fc_bytes += need;
    var got: i64 = 0;
    while got < st.size {
        let n = hio_pread(fd, fc_data.items[e.off + got..e.off + st.size], got);
        if n <= 0 {
            fc_data.free_slice(fc_data.items[e.off..e.off + e.cap]);
            fc_bytes -= e.cap;
            e.cap = 0;
            return false;
        }
        got += n;
    }
    var st2 = hf_stat0();
    if hio_fstat(fd, st2) != 0 || !hf_same(st, st2) {
        fc_data.free_slice(fc_data.items[e.off..e.off + e.cap]);
        fc_bytes -= e.cap;
        e.cap = 0;
        return false;
    }
    e.plen = path.len;
    e.h = hash_keyed(path);
    e.et.clear(); e.et.push('"'); pf_hex(e.et, hf_secs(st.mtime_ns)); e.et.push('-'); pf_hex(e.et, st.size); e.et.push('"');
    e.lm_sec = hf_secs(st.mtime_ns); e.lm.clear(); ht_http_date_raw(e.lm, e.lm_sec);
    e.h1_mid.clear();
    e.h1_mid.append("\r\nContent-Length: ");
    var cl: u8[>..] = [];
    format(cl, st.size);
    e.h1_mid.append(cl);
    e.h1_mid.append("\r\nLast-Modified: ");
    e.h1_mid.append(e.lm[..]);
    e.h1_mid.append("\r\n");
    e.h1_et.clear();
    e.h1_et.append("ETag: ");
    e.h1_et.append(e.et[..]);
    e.h1_et.append("\r\n");
    e.h2_ready = false;
    e.ct_loc = -1;
    e.ct_h2_ok = false;
    fc_data.items[e.off + e.cap - e.plen..e.off + e.cap].move_from(path);
    e.st = st;
    e.live = true;
    return true;
}

// Opens path with optional open_file_cache stat TTL (valid_ms > 0) and negative-error caching.
fn hf_open_ofc(path: const u8[:], valid_ms: i64, cache_err: bool, f: HFile&) {
    f = HFile {};
    var st = hf_stat0();
    var serr: i32 = 0;
    if pf_stat_get_ofc(path, valid_ms, cache_err, st, serr) {
        if serr != 0 { f.err = serr; return; }
    } else {
        let r = io_stat(path, st);
        if r != 0 {
            pf_stat_put_err(path, (-r) as! i32);
            f.err = -r;
            return;
        }
        pf_stat_put(path, st);
    }
    let kind = st.mode & 0xF000;
    if kind == 0x4000 {
        // open() a directory as NGINX does, for the same permission errors
        let dfd = hio_open_read(path);
        if dfd < 0 { f.err = -dfd; return; }
        io_close(dfd);
        f.is_dir = true;
        f.mtime = hf_secs(st.mtime_ns);
        return;
    }
    f.size = st.size;
    f.mtime = hf_secs(st.mtime_ns);
    if kind != 0x8000 { return; }
    f.is_file = true;
    if st.size <= FC_MAX_FILE && path.len <= 1024 {
        if fc_ht.len == 0 { for i in FC_N { fc_ht.push(-1); } }
        let h = hash_keyed(path);
        let set = ((h & ((FC_N - 1) as u64)) & 0xfffffffffffffffe) as i64;
        var slot: i64 = -1;
        for k in 2 {
            let ei: i64 = fc_ht[set + k];
            if ei < 0 { continue; }
            let x .= fc_ents[ei];
            if x.live && x.h == h && x.plen == path.len && fc_data.items[x.off + x.cap - x.plen..x.off + x.cap] == path { slot = ei; break; }
        }
        fc_clock++;
        if slot >= 0 && hf_same(fc_ents[slot].st, st) { fc_ents[slot].used = fc_clock; f.ent = slot; return; }
        if slot >= 0 && fc_ents[slot].refcnt > 0 {
            // Do not overwrite bytes pinned by an in-flight zero-copy stream; stream from fd directly.
            slot = -2;
        } else if slot < 0 {
            let e0: i64 = fc_ht[set];
            let e1: i64 = fc_ht[set + 1];
            if e0 < 0 {
                slot = fc_ents.len;
                fc_ents.push(FcEnt {});
                fc_ht[set] = slot as! i32;
            } else if e1 < 0 {
                slot = fc_ents.len;
                fc_ents.push(FcEnt {});
                fc_ht[set + 1] = slot as! i32;
            } else if !fc_ents[e0].live && fc_ents[e0].refcnt == 0 {
                slot = e0;
            } else if !fc_ents[e1].live && fc_ents[e1].refcnt == 0 {
                slot = e1;
            } else if fc_ents[e0].refcnt == 0 && (fc_ents[e1].refcnt > 0 || fc_ents[e0].used <= fc_ents[e1].used) {
                slot = e0;
            } else if fc_ents[e1].refcnt == 0 {
                slot = e1;
            } else {
                slot = -2;
            }
        }
        let fd = hio_open_read(path);
        if fd < 0 { f = HFile {}; f.err = -fd; return; }
        var fst = hf_stat0();
        if hio_fstat(fd, fst) != 0 { io_close(fd); f = HFile {}; f.err = 5; return; }
        f.size = fst.size;
        f.mtime = hf_secs(fst.mtime_ns);
        if (fst.mode & 0xF000) != 0x8000 { io_close(fd); f.is_file = false; return; }
        if slot >= 0 && fst.size <= FC_MAX_FILE {
            var e .= fc_ents[slot];
            e.used = fc_clock;
            if hf_load(e, path, fd, fst) {
                io_close(fd);
                f.ent = slot;
                return;
            }
        }
        f.fd = fd;
        return;
    }
    // the response takes length and validators from the descriptor it reads (the stat() may be an earlier one of
    // this tick), as NGINX fstat()s what it opened
    let fd = hio_open_read(path);
    if fd < 0 { f = HFile {}; f.err = -fd; return; }
    var fst = hf_stat0();
    if hio_fstat(fd, fst) != 0 { io_close(fd); f = HFile {}; f.err = 5; return; }
    f.size = fst.size;
    f.mtime = hf_secs(fst.mtime_ns);
    if (fst.mode & 0xF000) != 0x8000 { io_close(fd); f.is_file = false; return; }
    f.fd = fd;
}

fn hf_open(path: const u8[:], f: HFile&) {
    hf_open_ofc(path, 0, false, f);
}

// Per-path positive and negative stat() cache (512 lazy 2-way slots: 256 sets x 2 ways, allocated on first static stat).
// Without open_file_cache, entries never outlive ht_ticks; with open_file_cache, entries stay valid for ofc_valid ms
// (and negative ENOENT entries stay valid when open_file_cache_errors is on). Any WebDAV/proxy_store mutation bumps pf_stat_gen.
let PF_ST_N: i64 = 512;
let PF_ST_SET_MASK: u64 = 255;
struct PfSt {
    tick: i64 = -1,
    at_ms: i64 = -1,
    gen: i64 = -1,
    used: i64 = 0,
    err: i32 = 0,
    path: u8[..256] = [],
    st: FileStat = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 },
}
var pf_sts: PfSt[>..<] = [];
var pf_st_clock: i64 = 0;

inline fn pf_sts_ensure() {
    if pf_sts.len == 0 { for i in PF_ST_N { pf_sts.push(PfSt {}); } }
}

inline fn pf_stat_pick(path: const u8[:]) -> i64 {
    let base = ((hash_fast(path) & PF_ST_SET_MASK) << 1) as! i64;
    let m0 .= pf_sts[base];
    if m0.path[..] == path { return base; }
    let m1 .= pf_sts[base + 1];
    if m1.path[..] == path { return base + 1; }
    if m0.tick < 0 || m0.gen != pf_stat_gen { return base; }
    if m1.tick < 0 || m1.gen != pf_stat_gen { return base + 1; }
    return if m0.used <= m1.used { base } else { base + 1 };
}

inline fn pf_stat_get(path: const u8[:], st: FileStat&) -> bool {
    if pf_sts.len == 0 || path.len > 256 { return false; }
    let base = ((hash_fast(path) & PF_ST_SET_MASK) << 1) as! i64;
    for w in 2 {
        let s = base + w;
        let m .= pf_sts[s];
        if m.tick == ht_ticks && m.gen == pf_stat_gen && m.err == 0 && m.path[..] == path {
            pf_st_clock++;
            pf_sts[s].used = pf_st_clock;
            st = m.st;
            return true;
        }
    }
    return false;
}

fn pf_stat_get_ofc(path: const u8[:], valid_ms: i64, cache_err: bool, st: FileStat&, out_err: i32&) -> bool {
    if pf_sts.len == 0 || path.len > 256 { return false; }
    let base = ((hash_fast(path) & PF_ST_SET_MASK) << 1) as! i64;
    for w in 2 {
        let s = base + w;
        let m .= pf_sts[s];
        if m.gen != pf_stat_gen || m.path[..] != path { continue; }
        let same_tick = m.tick == ht_ticks;
        let within_ofc = valid_ms > 0 && m.at_ms >= 0 && ht_mono - m.at_ms < valid_ms;
        if !same_tick && !within_ofc { return false; }
        pf_st_clock++;
        pf_sts[s].used = pf_st_clock;
        if m.err == 0 {
            st = m.st;
            out_err = 0;
            return true;
        }
        if same_tick || cache_err {
            out_err = m.err;
            return true;
        }
        return false;
    }
    return false;
}

fn pf_stat_put(path: const u8[:], st: FileStat) {
    if path.len > 256 { return; }
    pf_sts_ensure();
    let s = pf_stat_pick(path);
    pf_st_clock++;
    var m .= pf_sts[s];
    m.tick = ht_ticks;
    m.at_ms = ht_mono;
    m.gen = pf_stat_gen;
    m.used = pf_st_clock;
    m.err = 0;
    m.path.clear();
    m.path.append(path);
    m.st = st;
}

fn pf_stat_put_err(path: const u8[:], err: i32) {
    if path.len > 256 { return; }
    // Cache only NGINX's permanent lookup errors (ENOENT=2, EACCES=13, ENOTDIR=20, ENAMETOOLONG=36); never transient EIO/ENOMEM.
    if err != 2 && err != 13 && err != 20 && err != 36 { return; }
    pf_sts_ensure();
    let s = pf_stat_pick(path);
    pf_st_clock++;
    var m .= pf_sts[s];
    m.tick = ht_ticks;
    m.at_ms = ht_mono;
    m.gen = pf_stat_gen;
    m.used = pf_st_clock;
    m.err = err;
    m.path.clear();
    m.path.append(path);
}

// stat() only, as the index and try_files modules test files (of.test_only).
fn hf_test(path: const u8[:], is_dir: bool&) -> i64 {
    var st = hf_stat0();
    var serr: i32 = 0;
    if pf_stat_get_ofc(path, 0, false, st, serr) {
        if serr != 0 { return serr; }
    } else {
        let r = io_stat(path, st);
        if r != 0 { pf_stat_put_err(path, (-r) as! i32); return -r; }
        pf_stat_put(path, st);
    }
    is_dir = (st.mode & 0xF000) == 0x4000;
    return 0;
}

// The cache entry of the file the static handler is answering with (its Last-Modified text), or -1.
var pf_lm_ent: i64 = -1;

// The server itself changes files (WebDAV, proxy_store): cached stat results are invalidated.
var pf_stat_gen: i64 = 0;
fn pf_stat_flush() { pf_stat_gen++; }
