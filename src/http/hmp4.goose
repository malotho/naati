// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_mp4_module: pseudo-streaming of MP4 files. "?start=S&end=E" (seconds, up to three decimals) gives
// a file whose moov atom is rewritten for that time span, followed by the matching part of mdat.
//
// Only metadata is read: the file is parsed through a bounded buffer exactly as NGINX does (mp4_buffer_size,
// grown to the moov atom up to mp4_max_buffer_size), the moov atoms are edited in place there, and the
// response is the edited atoms (copied once into the output buffer) plus a byte range of the file, which is
// sent with sendfile (or, for a small file held in the content cache, written from the cache).
//
// The port keeps NGINX's arithmetic (uint32/uint64 wrapping included), its order of checks and its error
// messages. Pointers of the C code are indexes in m4_mem; every buffer the C code allocates from the request
// pool (read buffers, the ftyp copy, the extra stsc entries, edts/elst) is a piece of m4_mem, which is reused
// from request to request. A NULL pointer is index 0 with m4_buffer == -1.
import std;
import core.sys;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hfile;
import http.hout;
import http.hproc;
import http.hmods;
import conf.http_conf;

let M4_OK: i64 = 0;
let M4_ERROR: i64 = -1;
let M4_DECLINED: i64 = -5;

// NGX_HTTP_MP4_*_ATOM: the output order of the buffers of one trak
let M4_TRAK = 0;
let M4_TKHD = 1;
let M4_EDTS = 2;
let M4_ELST = 3;
let M4_MDIA = 4;
let M4_MDHD = 5;
let M4_HDLR = 6;
let M4_MINF = 7;
let M4_VMHD = 8;
let M4_SMHD = 9;
let M4_DINF = 10;
let M4_STBL = 11;
let M4_STSD = 12;
let M4_STTS = 13;
let M4_STTS_DATA = 14;
let M4_STSS = 15;
let M4_STSS_DATA = 16;
let M4_CTTS = 17;
let M4_CTTS_DATA = 18;
let M4_STSC = 19;
let M4_STSC_START = 20;
let M4_STSC_DATA = 21;
let M4_STSC_END = 22;
let M4_STSZ = 23;
let M4_STSZ_DATA = 24;
let M4_STCO = 25;
let M4_STCO_DATA = 26;
let M4_CO64 = 27;
let M4_CO64_DATA = 28;
let M4_NOUT = 29;

// atom names as big-endian words
let M4T_FTYP: u32 = 0x66747970;
let M4T_MOOV: u32 = 0x6d6f6f76;
let M4T_MDAT: u32 = 0x6d646174;
let M4T_MVHD: u32 = 0x6d766864;
let M4T_TRAK: u32 = 0x7472616b;
let M4T_CMOV: u32 = 0x636d6f76;
let M4T_TKHD: u32 = 0x746b6864;
let M4T_MDIA: u32 = 0x6d646961;
let M4T_MDHD: u32 = 0x6d646864;
let M4T_HDLR: u32 = 0x68646c72;
let M4T_MINF: u32 = 0x6d696e66;
let M4T_VMHD: u32 = 0x766d6864;
let M4T_SMHD: u32 = 0x736d6864;
let M4T_DINF: u32 = 0x64696e66;
let M4T_STBL: u32 = 0x7374626c;
let M4T_STSD: u32 = 0x73747364;
let M4T_STTS: u32 = 0x73747473;
let M4T_STSS: u32 = 0x73747373;
let M4T_CTTS: u32 = 0x63747473;
let M4T_STSC: u32 = 0x73747363;
let M4T_STSZ: u32 = 0x7374737a;
let M4T_STCO: u32 = 0x7374636f;
let M4T_CO64: u32 = 0x636f3634;
let M4T_EDTS: u32 = 0x65647473;
let M4T_ELST: u32 = 0x656c7374;

// the atom tables (ngx_http_mp4_atoms ... ngx_http_mp4_stbl_atoms)
let M4L_FILE = 0;
let M4L_MOOV = 1;
let M4L_TRAK = 2;
let M4L_MDIA = 3;
let M4L_MINF = 4;
let M4L_STBL = 5;

let M4_MOOV_EXCESS: u64 = 4096;       // NGX_HTTP_MP4_MOOV_BUFFER_EXCESS
let M4_MAX_OFF: i64 = 9223372036854775807;

// ngx_buf_t: [pos, last) in m4_mem; on is "the chain link has a buffer"
struct M4Buf { on: bool = false, pos: i64 = 0, last: i64 = 0 }

// ngx_http_mp4_trak_t (its out[] buffers are m4_out[trak * M4_NOUT ..])
struct M4Trak {
    timescale: u32 = 0,
    tts_entries: u32 = 0,        // time_to_sample_entries
    stc_entries: u32 = 0,        // sample_to_chunk_entries
    sync_entries: u32 = 0,       // sync_samples_entries
    co_entries: u32 = 0,         // composition_offset_entries
    ssz_entries: u32 = 0,        // sample_sizes_entries
    chunks: u32 = 0,
    start_sample: u64 = 0, end_sample: u64 = 0,
    start_chunk: u64 = 0, end_chunk: u64 = 0,
    start_chunk_samples: u64 = 0, end_chunk_samples: u64 = 0,
    start_chunk_samples_size: u64 = 0, end_chunk_samples_size: u64 = 0,
    duration: u64 = 0, prefix: u64 = 0, movie_duration: u64 = 0,
    start_offset: i64 = 0, end_offset: i64 = 0,
    tkhd_size: u64 = 0, mdhd_size: u64 = 0, hdlr_size: u64 = 0, vmhd_size: u64 = 0, smhd_size: u64 = 0,
    dinf_size: u64 = 0, size: u64 = 0,
}

// ---- ngx_http_mp4_file_t ----
var m4_mem: u8[>..<] = [];
var m4_tr: M4Trak[>..<] = [];
var m4_traks_seen: i64 = 0;
var m4_out: M4Buf[>..<] = [];
var m4_name: u8[>..<] = [];          // file.name
var m4_ent: i64 = -1;                // the file's content cache entry, or -1: read m4_fd
var m4_fd: i32 = -1;
var m4_buffer: i64 = -1;             // buffer (-1: NULL)
var m4_balloc: i64 = 0;              // its allocated size
var m4_bstart: i64 = 0;              // buffer_start
var m4_bpos: i64 = 0;                // buffer_pos
var m4_bend: i64 = 0;                // buffer_end
var m4_bsize: u64 = 0;               // buffer_size
var m4_off: i64 = 0;                 // offset
var m4_end: i64 = 0;                 // end (the file size)
var m4_clen: i64 = 0;                // content_length
var m4_start: u64 = 0;               // start, ms
var m4_length: u64 = 0;              // length, ms
var m4_timescale: u32 = 0;
var m4_ftyp = M4Buf {};
var m4_mvhd = M4Buf {};
var m4_moov_on: bool = false;
var m4_mdat_on: bool = false;
var m4_mdat_pos: i64 = 0;            // mdat_data.buf->file_pos
var m4_mdat_last: i64 = 0;           // mdat_data.buf->file_last
var m4_ftyp_size: u64 = 0;
var m4_moov_size: u64 = 0;
var m4_mdat_hdr: u8[>..<] = [];      // mdat_atom_header
var m4_max: u64 = 0;                 // mp4_max_buffer_size
var m4_skf: bool = false;            // mp4_start_key_frame
// the error of a failed ngx_http_mp4_process (logged by the handler)
var m4_err: u8[>..<] = [];
var m4_err_level: i64 = 4;
var m4_err_no: i64 = 0;

fn m4_fail(msg: const u8[:]) -> i64 {
    m4_err.clear();
    m4_err.append(msg);
    m4_err_level = 4;
    m4_err_no = 0;
    return M4_ERROR;
}
// "<what> in "<file>""
fn m4_fail_in(what: const u8[:]) -> i64 {
    m4_err.clear();
    format(m4_err, what, " in \"", m4_name, "\"");
    m4_err_level = 4;
    m4_err_no = 0;
    return M4_ERROR;
}
// ""<file>" <what>"
fn m4_fail_q(what: const u8[:]) -> i64 {
    m4_err.clear();
    format(m4_err, "\"", m4_name, "\" ", what);
    m4_err_level = 4;
    m4_err_no = 0;
    return M4_ERROR;
}

// ---- bytes of m4_mem (a position outside it reads as zero and is not written; NGINX has no such test) ----
fn m4_g32(p: i64) -> u32 {
    if p < 0 || p + 4 > m4_mem.len { return 0; }
    let a: u32 = m4_mem[p];
    let b: u32 = m4_mem[p + 1];
    let c: u32 = m4_mem[p + 2];
    let d: u32 = m4_mem[p + 3];
    return (a << 24) + (b << 16) + (c << 8) + d;
}
fn m4_g64(p: i64) -> u64 {
    let hi: u64 = m4_g32(p);
    let lo: u64 = m4_g32(p + 4);
    return (hi << 32) + lo;
}
fn m4_s32(p: i64, v: u32) {
    if p < 0 || p + 4 > m4_mem.len { return; }
    m4_mem[p] = (v >> 24) as! u8;
    m4_mem[p + 1] = (v >> 16) as! u8;
    m4_mem[p + 2] = (v >> 8) as! u8;
    m4_mem[p + 3] = v as! u8;
}
fn m4_s64(p: i64, v: u64) {
    m4_s32(p, (v >> 32) as! u32);
    m4_s32(p + 4, v as! u32);
}
fn m4_s16(p: i64, v: u32) {
    if p < 0 || p + 2 > m4_mem.len { return; }
    m4_mem[p] = (v >> 8) as! u8;
    m4_mem[p + 1] = v as! u8;
}
fn m4_push32(out: u8[>..<]&, v: u32) {
    out.push((v >> 24) as! u8);
    out.push((v >> 16) as! u8);
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}
// The size gathered so far goes into the header of trak t's atom `slot` (ngx_http_mp4_update_*_atom).
fn m4_size_to(t: i64, slot: i64) {
    let b = m4_out[t * M4_NOUT + slot];
    if b.on { m4_s32(b.pos, m4_tr[t].size as! u32); }
}
// ngx_mp4_set_atom_name
fn m4_set_name(p: i64, tag: u32) { m4_s32(p + 4, tag); }

// ngx_palloc from the request pool
fn m4_alloc(n: i64) -> i64 {
    let at = m4_mem.len;
    m4_mem.resize(at + n, 0);
    return at;
}
// ngx_pfree of the read buffer: its bytes are given back when nothing was allocated after it
fn m4_free_buffer() {
    if m4_buffer >= 0 && m4_buffer + m4_balloc == m4_mem.len { m4_mem.resize(m4_buffer, 0); }
    m4_buffer = -1;
}

fn m4_ob(t: i64, j: i64) -> i64 { return t * M4_NOUT + j; }
fn m4_set(t: i64, j: i64, pos: i64, last: i64) {
    m4_out[t * M4_NOUT + j] = M4Buf { on: true, pos: pos, last: last };
}
fn m4_has(t: i64, j: i64) -> bool { return m4_out[t * M4_NOUT + j].on; }

// ngx_mp4_atom_next
fn m4_next(n: u64) {
    if n > (m4_bend - m4_bpos) as! u64 { m4_bpos = m4_bend; } else { m4_bpos += n as! i64; }
    m4_off = (m4_off as! u64 + n) as! i64;
}

// ngx_read_file: bytes read, or M4_ERROR
fn m4_read_file(dst: i64, size: i64, off: i64) -> i64 {
    if m4_ent >= 0 {
        let e .= fc_ents[m4_ent];
        var n = e.st.size - off;
        if n > size { n = size; }
        if n <= 0 { return 0; }
        m4_mem[dst..dst + n].move_from(fc_data.items[e.off + off..e.off + off + n]);
        return n;
    }
    if size == 0 { return 0; }
    let n = hio_pread(m4_fd, m4_mem[dst..dst + size], off);
    if n < 0 {
        m4_err.clear();
        format(m4_err, "pread() \"", m4_name, "\" failed");
        m4_err_level = 3;
        m4_err_no = -n;
        return M4_ERROR;
    }
    return n;
}

// ngx_http_mp4_read: size bytes at the current offset are in the buffer at buffer_pos
fn m4_read(size: u64) -> i64 {
    if m4_bpos as! u64 + size <= m4_bend as! u64 { return M4_OK; }
    if m4_off + (m4_bsize as! i64) > m4_end { m4_bsize = (m4_end - m4_off) as! u64; }
    if m4_bsize < size { return m4_fail_q("mp4 file truncated"); }
    if m4_buffer < 0 {
        m4_balloc = m4_bsize as! i64;
        m4_buffer = m4_alloc(m4_balloc);
        m4_bstart = m4_buffer;
    }
    let n = m4_read_file(m4_bstart, m4_bsize as! i64, m4_off);
    if n == M4_ERROR { return M4_ERROR; }
    if n as! u64 != m4_bsize {
        m4_err.clear();
        format(m4_err, "pread() read only ", n, " of ", m4_bsize, " from \"", m4_name, "\"");
        m4_err_level = 3;
        m4_err_no = 0;
        return M4_ERROR;
    }
    m4_bpos = m4_bstart;
    m4_bend = m4_bstart + (m4_bsize as! i64);
    return M4_OK;
}

// The handler of atom `tag` in table `level`; found is false when the table has no such atom.
recursive fn m4_dispatch(level: i64, tag: u32, ads: u64, found: bool&) -> i64 {
    found = true;
    if level == M4L_FILE {
        if tag == M4T_FTYP { return m4_read_ftyp(ads); }
        if tag == M4T_MOOV { return m4_read_moov(ads); }
        if tag == M4T_MDAT { return m4_read_mdat(ads); }
    } else if level == M4L_MOOV {
        if tag == M4T_MVHD { return m4_read_mvhd(ads); }
        if tag == M4T_TRAK { return m4_read_trak(ads); }
        if tag == M4T_CMOV { return m4_fail_q("mp4 compressed moov atom (cmov) is not supported"); }
    } else if level == M4L_TRAK {
        if tag == M4T_TKHD { return m4_read_tkhd(ads); }
        if tag == M4T_MDIA { return m4_read_box(M4_MDIA, M4T_MDIA, "mdia", M4L_MDIA, ads); }
    } else if level == M4L_MDIA {
        if tag == M4T_MDHD { return m4_read_mdhd(ads); }
        if tag == M4T_HDLR { return m4_read_whole(M4_HDLR, M4T_HDLR, ads); }
        if tag == M4T_MINF { return m4_read_box(M4_MINF, M4T_MINF, "minf", M4L_MINF, ads); }
    } else if level == M4L_MINF {
        if tag == M4T_VMHD { return m4_read_whole(M4_VMHD, M4T_VMHD, ads); }
        if tag == M4T_SMHD { return m4_read_whole(M4_SMHD, M4T_SMHD, ads); }
        if tag == M4T_DINF { return m4_read_whole(M4_DINF, M4T_DINF, ads); }
        if tag == M4T_STBL { return m4_read_box(M4_STBL, M4T_STBL, "stbl", M4L_STBL, ads); }
    } else {
        if tag == M4T_STSD { return m4_read_stsd(ads); }
        if tag == M4T_STTS { return m4_read_table(M4_STTS, M4T_STTS, "stts", 8, ads); }
        if tag == M4T_STSS { return m4_read_table(M4_STSS, M4T_STSS, "stss", 4, ads); }
        if tag == M4T_CTTS { return m4_read_table(M4_CTTS, M4T_CTTS, "ctts", 8, ads); }
        if tag == M4T_STSC { return m4_read_table(M4_STSC, M4T_STSC, "stsc", 12, ads); }
        if tag == M4T_STSZ { return m4_read_stsz(ads); }
        if tag == M4T_STCO { return m4_read_table(M4_STCO, M4T_STCO, "stco", 4, ads); }
        if tag == M4T_CO64 { return m4_read_table(M4_CO64, M4T_CO64, "co64", 8, ads); }
    }
    found = false;
    return M4_OK;
}

// ngx_http_mp4_read_atom: the atoms in the next atom_data_size bytes
recursive fn m4_read_atom(level: i64, atom_data_size: u64) -> i64 {
    let end = (m4_off as! u64 + atom_data_size) as! i64;
    while m4_off < end {
        if m4_read(4) != M4_OK { return M4_ERROR; }
        var hdr = m4_bpos;
        var atom_size: u64 = m4_g32(hdr);
        var hsize: u64 = 8;
        if atom_size == 0 { return M4_OK; }
        if atom_size < 8 {
            if atom_size != 1 { return m4_fail_q(str("mp4 atom is too small:", atom_size)); }
            if m4_read(16) != M4_OK { return M4_ERROR; }
            // 64-bit atom size
            hdr = m4_bpos;
            atom_size = m4_g64(hdr + 8);
            hsize = 16;
            if atom_size < 16 { return m4_fail_q(str("mp4 atom is too small:", atom_size)); }
        }
        if m4_read(8) != M4_OK { return M4_ERROR; }
        hdr = m4_bpos;
        let tag = m4_g32(hdr + 4);
        if atom_size > (M4_MAX_OFF - m4_off) as! u64 || m4_off + (atom_size as! i64) > end {
            return m4_fail_q(str("mp4 atom too large:", atom_size));
        }
        var found = false;
        // the handler runs with the buffer at the atom's data (ngx_mp4_atom_next of the header size)
        let known = m4_known(level, tag);
        if known {
            m4_next(hsize);
            let rc = m4_dispatch(level, tag, atom_size - hsize, found);
            if rc != M4_OK { return rc; }
        } else {
            m4_next(atom_size);
        }
    }
    return M4_OK;
}

fn m4_known(level: i64, tag: u32) -> bool {
    if level == M4L_FILE { return tag == M4T_FTYP || tag == M4T_MOOV || tag == M4T_MDAT; }
    if level == M4L_MOOV { return tag == M4T_MVHD || tag == M4T_TRAK || tag == M4T_CMOV; }
    if level == M4L_TRAK { return tag == M4T_TKHD || tag == M4T_MDIA; }
    if level == M4L_MDIA { return tag == M4T_MDHD || tag == M4T_HDLR || tag == M4T_MINF; }
    if level == M4L_MINF { return tag == M4T_VMHD || tag == M4T_SMHD || tag == M4T_DINF || tag == M4T_STBL; }
    return tag == M4T_STSD || tag == M4T_STTS || tag == M4T_STSS || tag == M4T_CTTS || tag == M4T_STSC
        || tag == M4T_STSZ || tag == M4T_STCO || tag == M4T_CO64;
}

fn m4_read_ftyp(ads: u64) -> i64 {
    if ads > 1024 || m4_bpos as! u64 + ads > m4_bend as! u64 {
        return m4_fail_q(str("mp4 ftyp atom is too large:", ads));
    }
    if m4_ftyp.on { return m4_fail_in("duplicate mp4 ftyp atom"); }
    let atom_size = 8 + (ads as! i64);
    // only the moov atom is sure to stay in the buffer, so the ftyp atom is copied
    let p = m4_alloc(atom_size);
    m4_s32(p, atom_size as! u32);
    m4_set_name(p, M4T_FTYP);
    for i in atom_size - 8 { m4_mem[p + 8 + i] = m4_mem[m4_bpos + i]; }
    m4_ftyp = M4Buf { on: true, pos: p, last: p + atom_size };
    m4_ftyp_size = atom_size as! u64;
    m4_clen = atom_size;
    m4_next(ads);
    return M4_OK;
}

fn m4_read_moov(ads: u64) -> i64 {
    let no_mdat = !m4_mdat_on;
    // the original file is sent when moov is before mdat and the whole file is asked for
    if no_mdat && m4_start == 0 && m4_length == 0 { return M4_DECLINED; }
    if m4_moov_on { return m4_fail_in("duplicate mp4 moov atom"); }
    if ads > m4_bsize {
        if ads > m4_max {
            return m4_fail_q(str("mp4 moov atom is too large:", ads, ", you may want to increase mp4_max_buffer_size"));
        }
        m4_free_buffer();
        m4_bpos = 0;
        m4_bend = 0;
        m4_bsize = ads + (if no_mdat { M4_MOOV_EXCESS } else { 0 });
    }
    if m4_read(ads) != M4_OK { return M4_ERROR; }
    m4_moov_on = true;
    let rc = m4_read_atom(M4L_MOOV, ads);
    if no_mdat {
        // the excess of the buffer serves the atoms after moov
        m4_bstart = m4_bpos;
        m4_bsize = M4_MOOV_EXCESS;
        if m4_bstart + (m4_bsize as! i64) > m4_bend {
            m4_buffer = -1;
            m4_bpos = 0;
            m4_bend = 0;
        }
    } else {
        // skip atoms after moov atom
        m4_off = m4_end;
    }
    return rc;
}

fn m4_read_mdat(ads: u64) -> i64 {
    if m4_mdat_on { return m4_fail_in("duplicate mp4 mdat atom"); }
    m4_mdat_last = (m4_off as! u64 + ads) as! i64;
    m4_mdat_on = true;
    if m4_tr.len > 0 {
        // skip atoms after mdat atom
        m4_off = m4_end;
    } else {
        m4_next(ads);
    }
    return M4_OK;
}

// ngx_http_mp4_update_mdat_atom: the mdat header of [start_offset, end_offset); its size
fn m4_update_mdat(start_offset: i64, end_offset: i64) -> i64 {
    let data = end_offset - start_offset;
    m4_mdat_pos = start_offset;
    m4_mdat_last = end_offset;
    m4_mdat_hdr.clear();
    if data as! u64 > 0xffffffff - 8 {
        m4_push32(m4_mdat_hdr, 1);
        m4_mdat_hdr.append("mdat");
        let v = (16 + data) as! u64;
        m4_push32(m4_mdat_hdr, (v >> 32) as! u32);
        m4_push32(m4_mdat_hdr, v as! u32);
    } else {
        m4_push32(m4_mdat_hdr, (8 + data) as! u32);
        m4_mdat_hdr.append("mdat");
    }
    m4_clen += m4_mdat_hdr.len + data;
    return m4_mdat_hdr.len;
}

// The new duration of a header atom: duration - start, at most length (both in the atom's timescale).
fn m4_span(duration: u64, timescale: u32, start_time: u64) -> u64 {
    var d = duration - start_time;
    if m4_length != 0 {
        let length_time = m4_length * timescale / 1000;
        if d > length_time { d = length_time; }
    }
    return d;
}

fn m4_read_mvhd(ads: u64) -> i64 {
    if m4_mvhd.on { return m4_fail_in("duplicate mp4 mvhd atom"); }
    let h = m4_bpos - 8;
    m4_set_name(h, M4T_MVHD);
    if 100 > ads { return m4_fail_q("mp4 mvhd atom too small"); }
    var timescale: u32 = 0;
    var duration: u64 = 0;
    let v0 = m4_mem[h + 8] == 0;
    if v0 {
        // version 0: 32-bit duration
        timescale = m4_g32(h + 20);
        duration = m4_g32(h + 24);
    } else {
        // version 1: 64-bit duration
        if 112 > ads { return m4_fail_q("mp4 mvhd atom too small"); }
        timescale = m4_g32(h + 28);
        duration = m4_g64(h + 32);
    }
    m4_timescale = timescale;
    let start_time = m4_start * timescale / 1000;
    if duration < start_time { return m4_fail_q("mp4 start time exceeds file duration"); }
    duration = m4_span(duration, timescale, start_time);
    let atom_size = 8 + (ads as! i64);
    m4_s32(h, atom_size as! u32);
    if v0 { m4_s32(h + 24, duration as! u32); } else { m4_s64(h + 32, duration); }
    m4_mvhd = M4Buf { on: true, pos: h, last: h + atom_size };
    m4_next(ads);
    return M4_OK;
}

fn m4_read_trak(ads: u64) -> i64 {
    if ads < 8 { return m4_fail_in("mp4 trak atom too small"); }
    m4_traks_seen++;
    if m4_tr.len >= 64 || m4_traks_seen > 256 { return m4_fail_in("too many mp4 trak atoms"); }
    m4_tr.push(M4Trak {});
    for i in M4_NOUT { m4_out.push(M4Buf {}); }
    let t = m4_tr.len - 1;
    let h = m4_bpos - 8;
    m4_set_name(h, M4T_TRAK);
    m4_set(t, M4_TRAK, h, h + 8);
    let atom_end = m4_bpos + (ads as! i64);
    let atom_file_end = (m4_off as! u64 + ads) as! i64;
    let rc = m4_read_atom(M4L_TRAK, ads);
    if rc == M4_DECLINED {
        // skip this trak
        m4_tr.resize(t);
        m4_out.resize(t * M4_NOUT);
        m4_bpos = atom_end;
        m4_off = atom_file_end;
        return M4_OK;
    }
    return rc;
}

fn m4_read_tkhd(ads: u64) -> i64 {
    let h = m4_bpos - 8;
    m4_set_name(h, M4T_TKHD);
    if 84 > ads { return m4_fail_q("mp4 tkhd atom too small"); }
    var duration: u64 = 0;
    let v0 = m4_mem[h + 8] == 0;
    if v0 {
        duration = m4_g32(h + 28);
    } else {
        if 96 > ads { return m4_fail_q("mp4 tkhd atom too small"); }
        duration = m4_g64(h + 36);
    }
    let start_time = m4_start * m4_timescale / 1000;
    if duration <= start_time { return M4_DECLINED; }       // tkhd duration is less than start time
    duration = m4_span(duration, m4_timescale, start_time);
    let atom_size = 8 + (ads as! i64);
    let t = m4_tr.len - 1;
    if m4_has(t, M4_TKHD) { return m4_fail_in("duplicate mp4 tkhd atom"); }
    m4_tr[t].tkhd_size = atom_size as! u64;
    m4_tr[t].movie_duration = duration;
    m4_s32(h, atom_size as! u32);
    if v0 { m4_s32(h + 28, duration as! u32); } else { m4_s64(h + 36, duration); }
    m4_set(t, M4_TKHD, h, h + atom_size);
    m4_next(ads);
    return M4_OK;
}

// mdia, minf, stbl: the header is kept and the atoms inside are read
fn m4_read_box(slot: i64, tag: u32, name: const u8[:], level: i64, ads: u64) -> i64 {
    let h = m4_bpos - 8;
    m4_set_name(h, tag);
    let t = m4_tr.len - 1;
    if m4_has(t, slot) { return m4_fail_in(str("duplicate mp4 ", name, " atom")); }
    m4_set(t, slot, h, h + 8);
    return m4_read_atom(level, ads);
}

fn m4_read_mdhd(ads: u64) -> i64 {
    let h = m4_bpos - 8;
    m4_set_name(h, M4T_MDHD);
    if 24 > ads { return m4_fail_q("mp4 mdhd atom too small"); }
    var timescale: u32 = 0;
    var duration: u64 = 0;
    if m4_mem[h + 8] == 0 {
        // version 0: everything is 32-bit
        timescale = m4_g32(h + 20);
        duration = m4_g32(h + 24);
    } else {
        // version 1: 64-bit duration and 32-bit timescale
        if 36 > ads { return m4_fail_q("mp4 mdhd atom too small"); }
        timescale = m4_g32(h + 28);
        duration = m4_g64(h + 32);
    }
    let start_time = m4_start * timescale / 1000;
    if duration <= start_time { return M4_DECLINED; }       // mdhd duration is less than start time
    duration = m4_span(duration, timescale, start_time);
    let atom_size = 8 + (ads as! i64);
    let t = m4_tr.len - 1;
    if m4_has(t, M4_MDHD) { return m4_fail_in("duplicate mp4 mdhd atom"); }
    m4_tr[t].mdhd_size = atom_size as! u64;
    m4_tr[t].timescale = timescale;
    m4_tr[t].duration = duration;
    m4_s32(h, atom_size as! u32);
    m4_set(t, M4_MDHD, h, h + atom_size);
    m4_next(ads);
    return M4_OK;
}

fn m4_update_mdhd(t: i64) {
    let b = m4_out[m4_ob(t, M4_MDHD)];
    if !b.on { return; }
    var T .= m4_tr[t];
    if b.pos + 8 < m4_mem.len && m4_mem[b.pos + 8] == 0 { m4_s32(b.pos + 24, T.duration as! u32); }
    else { m4_s64(b.pos + 32, T.duration); }
    T.size += T.mdhd_size;
}

// hdlr, vmhd, smhd, dinf: the atom is sent as it is
fn m4_read_whole(slot: i64, tag: u32, ads: u64) -> i64 {
    let h = m4_bpos - 8;
    let atom_size = 8 + (ads as! i64);
    m4_s32(h, atom_size as! u32);
    m4_set_name(h, tag);
    let t = m4_tr.len - 1;
    if slot == M4_VMHD || slot == M4_SMHD {
        if m4_has(t, M4_VMHD) || m4_has(t, M4_SMHD) { return m4_fail_in("duplicate mp4 vmhd/smhd atom"); }
    } else if m4_has(t, slot) {
        return m4_fail_in(if slot == M4_HDLR { "duplicate mp4 hdlr atom" } else { "duplicate mp4 dinf atom" });
    }
    m4_set(t, slot, h, h + atom_size);
    var T .= m4_tr[t];
    if slot == M4_HDLR { T.hdlr_size = atom_size as! u64; }
    else if slot == M4_VMHD { T.vmhd_size += atom_size as! u64; }
    else if slot == M4_SMHD { T.smhd_size += atom_size as! u64; }
    else { T.dinf_size += atom_size as! u64; }
    m4_next(ads);
    return M4_OK;
}

fn m4_read_stsd(ads: u64) -> i64 {
    // sample description atom
    let h = m4_bpos - 8;
    let atom_size = 8 + (ads as! i64);
    m4_s32(h, atom_size as! u32);
    m4_set_name(h, M4T_STSD);
    if 16 > ads { return m4_fail_q("mp4 stsd atom too small"); }
    let t = m4_tr.len - 1;
    if m4_has(t, M4_STSD) { return m4_fail_in("duplicate mp4 stsd atom"); }
    m4_set(t, M4_STSD, h, h + atom_size);
    m4_tr[t].size += atom_size as! u64;
    m4_next(ads);
    return M4_OK;
}

// stts, stss, ctts, stsc, stco, co64: a 16-byte header (version, flags, entries) and `entries` records of
// esize bytes; the header goes to out[slot] and the records to out[slot + 1] (stsc: out[slot + 2]).
fn m4_read_table(slot: i64, tag: u32, name: const u8[:], esize: i64, ads: u64) -> i64 {
    let h = m4_bpos - 8;
    m4_set_name(h, tag);
    if 8 > ads { return m4_fail_q(str("mp4 ", name, " atom too small")); }
    let entries = m4_g32(h + 12);
    let t = m4_tr.len - 1;
    let table = h + 16;
    let too_small = 8 + (esize as! u64) * entries > ads;
    // stss and ctts test for a duplicate atom before the size of the table; the others after it
    let late = slot == M4_STSS || slot == M4_CTTS;
    if !late && too_small { return m4_fail_q(str("mp4 ", name, " atom too small")); }
    if slot == M4_STCO || slot == M4_CO64 {
        if m4_has(t, M4_STCO) || m4_has(t, M4_CO64) { return m4_fail_in("duplicate mp4 stco/co64 atom"); }
    } else if m4_has(t, slot) {
        return m4_fail_in(str("duplicate mp4 ", name, " atom"));
    }
    var T .= m4_tr[t];
    if slot == M4_STTS { T.tts_entries = entries; }
    else if slot == M4_STSS { T.sync_entries = entries; }
    else if slot == M4_CTTS { T.co_entries = entries; }
    else if slot == M4_STSC { T.stc_entries = entries; }
    else { T.chunks = entries; }
    if late && too_small { return m4_fail_q(str("mp4 ", name, " atom too small")); }
    let table_end = table + entries * esize;
    m4_set(t, slot, h, table);
    m4_set(t, if slot == M4_STSC { M4_STSC_DATA } else { slot + 1 }, table, table_end);
    m4_next(ads);
    return M4_OK;
}

fn m4_read_stsz(ads: u64) -> i64 {
    // sample sizes atom
    let h = m4_bpos - 8;
    m4_set_name(h, M4T_STSZ);
    if 12 > ads { return m4_fail_q("mp4 stsz atom too small"); }
    let size = m4_g32(h + 12);
    let entries = m4_g32(h + 16);
    let t = m4_tr.len - 1;
    if m4_has(t, M4_STSZ) { return m4_fail_in("duplicate mp4 stsz atom"); }
    m4_tr[t].ssz_entries = entries;
    let table = h + 20;
    m4_set(t, M4_STSZ, h, table);
    if size == 0 {
        if 12 + (entries as u64) * 4 > ads { return m4_fail_q("mp4 stsz atom too small"); }
        m4_set(t, M4_STSZ_DATA, table, table + (entries as i64) * 4);
    } else {
        // all samples are the same size (preserve full atom including any trailing bytes)
        let atom_size = 8 + (ads as! i64);
        if h + atom_size > m4_mem.len { return m4_fail_q("mp4 stsz atom too small"); }
        m4_s32(h, atom_size as! u32);
        m4_set(t, M4_STSZ, h, h + atom_size);
        m4_tr[t].size += atom_size as! u64;
    }
    m4_next(ads);
    return M4_OK;
}

// ---- updating the tables of a trak ----

// ngx_http_mp4_seek_key_frame: how many samples before start_sample its key frame is
fn m4_seek_key_frame(t: i64, start_sample0: u32, key_prefix: u32&) -> i64 {
    key_prefix = 0;
    if !m4_skf { return M4_OK; }
    let data = m4_out[m4_ob(t, M4_STSS_DATA)];
    if !data.on { return M4_OK; }
    // sync samples starts from 1
    let start_sample = start_sample0 + 1;
    var entry = data.pos;
    while entry < data.last {
        let sample = m4_g32(entry);
        if sample == 0 { return m4_fail_in("zero sync sample"); }
        if sample > start_sample { break; }
        key_prefix = start_sample - sample;
        entry += 4;
    }
    return M4_OK;
}

// ngx_http_mp4_crop_stts_data
fn m4_crop_stts(t: i64, start: bool) -> i64 {
    var start_sec: u64 = 0;
    if start { start_sec = m4_start; } else if m4_length != 0 { start_sec = m4_length; } else { return M4_OK; }
    var T .= m4_tr[t];
    var data .= m4_out[m4_ob(t, M4_STTS_DATA)];
    var start_time = start_sec * T.timescale / 1000 + T.prefix;
    var entries: u64 = T.tts_entries;
    var start_sample: u64 = 0;
    var entry = data.pos;
    let end = data.last;
    var count: u32 = 0;
    var duration: u32 = 0;
    var rest: u32 = 0;
    var found = false;
    while entry < end {
        count = m4_g32(entry);
        duration = m4_g32(entry + 4);
        if start_time < (count as u64) * duration {
            start_sample += start_time / duration;
            rest = (start_time / duration) as! u32;
            found = true;
            break;
        }
        start_sample += count;
        start_time -= (count as u64) * duration;
        entries--;
        entry += 8;
    }
    if !found {
        if start { return m4_fail_in("start time is out mp4 stts samples"); }
        T.end_sample = T.start_sample + start_sample;
        return M4_OK;
    }
    if start {
        var key_prefix: u32 = 0;
        if m4_seek_key_frame(t, start_sample as! u32, key_prefix) != M4_OK { return M4_ERROR; }
        start_sample -= key_prefix;
        while rest < key_prefix {
            T.prefix += (rest as u64) * (duration as u64);
            key_prefix -= rest;
            entry -= 8;
            entries++;
            count = m4_g32(entry);
            duration = m4_g32(entry + 4);
            rest = count;
        }
        T.prefix += (key_prefix as u64) * (duration as u64);
        T.duration += T.prefix;
        rest -= key_prefix;
        m4_s32(entry, count - rest);
        data.pos = entry;
        T.tts_entries = entries as! u32;
        T.start_sample = start_sample;
    } else {
        m4_s32(entry, rest);
        data.last = entry + 8;
        T.tts_entries -= (entries - 1) as! u32;
        T.end_sample = T.start_sample + start_sample;
    }
    return M4_OK;
}

fn m4_update_stts(t: i64) -> i64 {
    if !m4_has(t, M4_STTS_DATA) { return m4_fail_in("no mp4 stts atoms were found"); }
    if m4_crop_stts(t, true) != M4_OK { return M4_ERROR; }
    if m4_crop_stts(t, false) != M4_OK { return M4_ERROR; }
    let data = m4_out[m4_ob(t, M4_STTS_DATA)];
    let atom_size = 16 + (data.last - data.pos);
    m4_tr[t].size += atom_size as! u64;
    let a = m4_out[m4_ob(t, M4_STTS)].pos;
    m4_s32(a, atom_size as! u32);
    m4_s32(a + 12, m4_tr[t].tts_entries);
    return M4_OK;
}

// ngx_http_mp4_crop_stss_data
fn m4_crop_stss(t: i64, start: bool) {
    var T .= m4_tr[t];
    var start_sample: u32 = 0;
    // sync samples starts from 1
    if start { start_sample = (T.start_sample as! u32) + 1; }
    else if m4_length != 0 { start_sample = (T.end_sample as! u32) + 1; }
    else { return; }
    var data .= m4_out[m4_ob(t, M4_STSS_DATA)];
    var entries: u64 = T.sync_entries;
    var entry = data.pos;
    while entry < data.last {
        if m4_g32(entry) >= start_sample { break; }
        entries--;
        entry += 4;
    }
    if start {
        data.pos = entry;
        T.sync_entries = entries as! u32;
    } else {
        data.last = entry;
        T.sync_entries -= entries as! u32;
    }
}

fn m4_update_stss(t: i64) {
    if !m4_has(t, M4_STSS_DATA) { return; }
    m4_crop_stss(t, true);
    m4_crop_stss(t, false);
    var T .= m4_tr[t];
    var data .= m4_out[m4_ob(t, M4_STSS_DATA)];
    if T.sync_entries != 0 {
        let start_sample = T.start_sample as! u32;
        var entry = data.pos;
        while entry < data.last {
            m4_s32(entry, m4_g32(entry) - start_sample);
            entry += 4;
        }
    } else {
        data.on = false;
    }
    let atom_size = 16 + (data.last - data.pos);
    T.size += atom_size as! u64;
    let a = m4_out[m4_ob(t, M4_STSS)].pos;
    m4_s32(a, atom_size as! u32);
    m4_s32(a + 12, T.sync_entries);
}

// ngx_http_mp4_crop_ctts_data
fn m4_crop_ctts(t: i64, start: bool) {
    var T .= m4_tr[t];
    var start_sample: u32 = 0;
    // sync samples starts from 1
    if start { start_sample = (T.start_sample as! u32) + 1; }
    else if m4_length != 0 { start_sample = ((T.end_sample - T.start_sample) as! u32) + 1; }
    else { return; }
    var data .= m4_out[m4_ob(t, M4_CTTS_DATA)];
    var entries: u64 = T.co_entries;
    var entry = data.pos;
    let end = data.last;
    var count: u32 = 0;
    var rest: u32 = 0;
    var found = false;
    while entry < end {
        count = m4_g32(entry);
        if start_sample <= count {
            rest = start_sample - 1;
            found = true;
            break;
        }
        start_sample -= count;
        entries--;
        entry += 8;
    }
    if !found {
        if start {
            data.pos = end;
            T.co_entries = 0;
        }
        return;
    }
    if start {
        m4_s32(entry, count - rest);
        data.pos = entry;
        T.co_entries = entries as! u32;
    } else {
        m4_s32(entry, rest);
        data.last = entry + 8;
        T.co_entries -= (entries - 1) as! u32;
    }
}

fn m4_update_ctts(t: i64) {
    if !m4_has(t, M4_CTTS_DATA) { return; }
    m4_crop_ctts(t, true);
    m4_crop_ctts(t, false);
    var T .= m4_tr[t];
    if T.co_entries == 0 {
        m4_out[m4_ob(t, M4_CTTS)].on = false;
        m4_out[m4_ob(t, M4_CTTS_DATA)].on = false;
        return;
    }
    let data = m4_out[m4_ob(t, M4_CTTS_DATA)];
    let atom_size = 16 + (data.last - data.pos);
    T.size += atom_size as! u64;
    let a = m4_out[m4_ob(t, M4_CTTS)].pos;
    m4_s32(a, atom_size as! u32);
    m4_s32(a + 12, T.co_entries);
}

// ngx_http_mp4_crop_stsc_data
fn m4_crop_stsc(t: i64, start: bool) -> i64 {
    var start_sample: u32 = 0;
    var samples: u32 = 0;
    var entries: u64 = m4_tr[t].stc_entries - 1;
    if start {
        start_sample = m4_tr[t].start_sample as! u32;
    } else if m4_length != 0 {
        start_sample = (m4_tr[t].end_sample - m4_tr[t].start_sample) as! u32;
        samples = 0;
        let sb = m4_out[m4_ob(t, M4_STSC_START)];
        if sb.on {
            samples = m4_g32(sb.pos + 4);
            entries--;
            if samples > start_sample {
                samples = start_sample;
                m4_s32(sb.pos + 4, samples);
            }
            start_sample -= samples;
        }
    } else {
        return M4_OK;
    }
    let dpos = m4_out[m4_ob(t, M4_STSC_DATA)].pos;
    let end = m4_out[m4_ob(t, M4_STSC_DATA)].last;
    var entry = dpos;
    var prev_samples: u32 = samples;
    var chunk = m4_g32(entry);
    samples = m4_g32(entry + 4);
    var id = m4_g32(entry + 8);
    var next_chunk: u32 = 0;
    var n: u64 = 0;
    var found = false;
    entry += 12;
    while entry < end {
        next_chunk = m4_g32(entry);
        if next_chunk < chunk { return m4_fail_in("unordered mp4 stsc chunks"); }
        n = ((next_chunk - chunk) as u64) * samples;
        if start_sample < n { found = true; break; }
        start_sample -= n as! u32;
        if next_chunk > chunk { prev_samples = samples; }
        chunk = next_chunk;
        samples = m4_g32(entry + 4);
        id = m4_g32(entry + 8);
        entries--;
        entry += 12;
    }
    if !found {
        next_chunk = m4_tr[t].chunks + 1;
        if next_chunk < chunk { return m4_fail_in("unordered mp4 stsc chunks"); }
        n = ((next_chunk - chunk) as u64) * samples;
        if start_sample > n {
            return m4_fail_in(if start { "start time is out mp4 stsc chunks" } else { "end time is out mp4 stsc chunks" });
        }
    }
    entries++;
    entry -= 12;
    if samples == 0 { return m4_fail_in("zero number of samples"); }
    if chunk == 0 { return m4_fail_in("zero chunk"); }
    var target_chunk: u64 = chunk - 1;
    target_chunk += start_sample / samples;
    let chunk_samples: u64 = start_sample % samples;
    var T .= m4_tr[t];
    if start {
        m4_out[m4_ob(t, M4_STSC_DATA)].pos = entry;
        T.stc_entries = entries as! u32;
        T.start_chunk = target_chunk;
        T.start_chunk_samples = chunk_samples;
        m4_s32(entry, (T.start_chunk + 1) as! u32);
        samples -= chunk_samples as! u32;
    } else {
        if start_sample != 0 {
            m4_out[m4_ob(t, M4_STSC_DATA)].last = entry + 12;
            T.stc_entries -= (entries - 1) as! u32;
            T.end_chunk_samples = samples;
        } else {
            m4_out[m4_ob(t, M4_STSC_DATA)].last = entry;
            T.stc_entries -= entries as! u32;
            T.end_chunk_samples = prev_samples;
        }
        if chunk_samples != 0 {
            T.end_chunk = target_chunk + 1;
            T.end_chunk_samples = chunk_samples;
        } else {
            T.end_chunk = target_chunk;
        }
        samples = chunk_samples as! u32;
        next_chunk = chunk + 1;
    }
    if chunk_samples != 0 && next_chunk - target_chunk == 2 {
        m4_s32(entry + 4, samples);
    } else if chunk_samples != 0 && start {
        // the first chunk becomes an entry of its own (stsc_start_chunk_entry)
        let first_chunk: u32 = 1;
        let next2 = (T.start_chunk + 2) as! u32;
        T.stc_entries++;
        let p = m4_alloc(12);
        m4_s32(p, first_chunk);
        m4_s32(p + 4, samples);
        m4_s32(p + 8, id);
        m4_set(t, M4_STSC_START, p, p + 12);
        m4_s32(entry, next2);
    } else if chunk_samples != 0 {
        // the last chunk becomes an entry of its own (stsc_end_chunk_entry)
        let last_chunk = (T.end_chunk - T.start_chunk) as! u32;
        T.stc_entries++;
        let p = m4_alloc(12);
        m4_s32(p, last_chunk);
        m4_s32(p + 4, samples);
        m4_s32(p + 8, id);
        m4_set(t, M4_STSC_END, p, p + 12);
    }
    return M4_OK;
}

fn m4_update_stsc(t: i64) -> i64 {
    if !m4_has(t, M4_STSC_DATA) { return m4_fail_in("no mp4 stsc atoms were found"); }
    if m4_tr[t].stc_entries == 0 { return m4_fail_in("zero number of entries in stsc atom"); }
    if m4_crop_stsc(t, true) != M4_OK { return M4_ERROR; }
    if m4_crop_stsc(t, false) != M4_OK { return M4_ERROR; }
    let data = m4_out[m4_ob(t, M4_STSC_DATA)];
    if data.pos == data.last { m4_out[m4_ob(t, M4_STSC_DATA)].on = false; }
    let start_chunk = m4_tr[t].start_chunk as! u32;
    var entry = data.pos;
    while entry < data.last {
        m4_s32(entry, m4_g32(entry) - start_chunk);
        entry += 12;
    }
    let atom_size: u64 = 16 + (m4_tr[t].stc_entries as u64) * 12;
    m4_tr[t].size += atom_size;
    let a = m4_out[m4_ob(t, M4_STSC)].pos;
    m4_s32(a, atom_size as! u32);
    m4_s32(a + 12, m4_tr[t].stc_entries);
    return M4_OK;
}

// The sizes of the n samples before `end` (stsz records).
fn m4_sizes_before(end: i64, n: u64) -> u64 {
    var sum: u64 = 0;
    var pos = end - ((n * 4) as! i64);
    if pos < 0 || pos > end { pos = 0; }
    while pos < end {
        sum += m4_g32(pos);
        pos += 4;
    }
    return sum;
}

fn m4_update_stsz(t: i64) -> i64 {
    if !m4_has(t, M4_STSZ_DATA) { return M4_OK; }
    var T .= m4_tr[t];
    var data .= m4_out[m4_ob(t, M4_STSZ_DATA)];
    var entries = T.ssz_entries;
    if T.start_sample >= entries { return m4_fail_in("start time is out mp4 stsz samples"); }
    entries -= T.start_sample as! u32;
    data.pos += (T.start_sample * 4) as! i64;
    T.start_chunk_samples_size += m4_sizes_before(data.pos, T.start_chunk_samples);
    if T.start_chunk_samples_size > m4_end as! u64 { return m4_fail_in("too large mp4 start samples size"); }
    if m4_length != 0 {
        if T.end_sample - T.start_sample > entries { return m4_fail_in("end time is out mp4 stsz samples"); }
        entries = (T.end_sample - T.start_sample) as! u32;
        data.last = data.pos + ((entries as i64) * 4);
        T.end_chunk_samples_size += m4_sizes_before(data.last, T.end_chunk_samples);
        if T.end_chunk_samples_size > m4_end as! u64 { return m4_fail_in("too large mp4 end samples size"); }
    }
    let atom_size = 20 + (data.last - data.pos);
    T.size += atom_size as! u64;
    let a = m4_out[m4_ob(t, M4_STSZ)].pos;
    m4_s32(a, atom_size as! u32);
    m4_s32(a + 16, entries);
    return M4_OK;
}

// ngx_http_mp4_update_stco_atom / ngx_http_mp4_update_co64_atom (wide: 64-bit offsets)
fn m4_update_co(t: i64, wide: bool) -> i64 {
    let slot = if wide { M4_CO64 } else { M4_STCO };
    let esize = if wide { 8 } else { 4 };
    if !m4_has(t, slot + 1) {
        return m4_fail_in(if wide { "no mp4 co64 atoms were found" } else { "no mp4 stco atoms were found" });
    }
    var T .= m4_tr[t];
    var data .= m4_out[m4_ob(t, slot + 1)];
    if T.start_chunk >= T.chunks {
        return m4_fail_in(if wide { "start time is out mp4 co64 chunks" } else { "start time is out mp4 stco chunks" });
    }
    data.pos += (T.start_chunk as! i64) * esize;
    var chunk_offset: u64 = if wide { m4_g64(data.pos) } else { m4_g32(data.pos) };
    var samples_size = T.start_chunk_samples_size;
    if chunk_offset > (m4_end as! u64) - samples_size || (!wide && chunk_offset + samples_size > 0xffffffff) {
        return m4_fail_in("too large chunk offset");
    }
    T.start_offset = (chunk_offset + samples_size) as! i64;
    if wide { m4_s64(data.pos, T.start_offset as! u64); } else { m4_s32(data.pos, T.start_offset as! u32); }
    var entries: u64 = 0;
    if m4_length != 0 {
        if T.end_chunk > T.chunks {
            return m4_fail_in(if wide { "end time is out mp4 co64 chunks" } else { "end time is out mp4 stco chunks" });
        }
        // stco counts in 32 bits, co64 in 64
        entries = T.end_chunk - T.start_chunk;
        if !wide { entries = entries as! u32; }
        data.last = data.pos + ((entries * (esize as! u64)) as! i64);
        if entries != 0 {
            chunk_offset = if wide { m4_g64(data.last - 8) } else { m4_g32(data.last - 4) };
            samples_size = T.end_chunk_samples_size;
            if chunk_offset > (m4_end as! u64) - samples_size || (!wide && chunk_offset + samples_size > 0xffffffff) {
                return m4_fail_in("too large chunk offset");
            }
            T.end_offset = (chunk_offset + samples_size) as! i64;
        }
    } else {
        entries = (T.chunks - T.start_chunk);
        if !wide { entries = entries as! u32; }
        T.end_offset = m4_mdat_last;
    }
    if entries == 0 {
        T.start_offset = m4_end;
        T.end_offset = 0;
    }
    let atom_size = 16 + (data.last - data.pos);
    T.size += atom_size as! u64;
    let a = m4_out[m4_ob(t, slot)].pos;
    m4_s32(a, atom_size as! u32);
    m4_s32(a + 12, entries as! u32);
    return M4_OK;
}

// ngx_http_mp4_adjust_stco_atom / ngx_http_mp4_adjust_co64_atom
fn m4_adjust_co(t: i64, wide: bool, adjustment: i64) {
    let data = m4_out[m4_ob(t, if wide { M4_CO64_DATA } else { M4_STCO_DATA })];
    var entry = data.pos;
    if wide {
        while entry < data.last && entry + 8 <= m4_mem.len {
            m4_s64(entry, m4_g64(entry) + (adjustment as! u64));
            entry += 8;
        }
        return;
    }
    let adj = adjustment as! u32;
    while entry < data.last && entry + 4 <= m4_mem.len {
        m4_s32(entry, m4_g32(entry) + adj);
        entry += 4;
    }
}

// ngx_http_mp4_update_edts_atom: an edit list that skips the samples sent before the start time
fn m4_update_edts(t: i64) {
    if m4_tr[t].prefix == 0 { return; }
    let p = m4_alloc(44);
    m4_s32(p, 44);
    m4_set_name(p, M4T_EDTS);
    m4_set(t, M4_EDTS, p, p + 8);
    let e = p + 8;
    m4_s32(e, 36);
    m4_set_name(e, M4T_ELST);
    m4_mem[e + 8] = 1;                                   // version; the flags are zero
    m4_s32(e + 12, 1);                                   // entries
    m4_s64(e + 16, m4_tr[t].movie_duration);
    m4_s64(e + 24, m4_tr[t].prefix);                     // media_time
    m4_s16(e + 32, 1);                                   // media_rate
    m4_s16(e + 34, 0);
    m4_set(t, M4_ELST, e, e + 36);
    m4_tr[t].size += 44;
}

// ngx_http_mp4_process
fn m4_process() -> i64 {
    let rc = m4_read_atom(M4L_FILE, m4_end as! u64);
    if rc != M4_OK { return rc; }
    if m4_tr.len == 0 { return m4_fail_in("no mp4 trak atoms were found"); }
    if !m4_mdat_on { return m4_fail_in("no mp4 mdat atom was found"); }
    if m4_mvhd.on { m4_moov_size += (m4_mvhd.last - m4_mvhd.pos) as! u64; }
    var start_offset = m4_end;
    var end_offset: i64 = 0;
    for t in m4_tr.len {
        if m4_update_stts(t) != M4_OK { return M4_ERROR; }
        m4_update_stss(t);
        m4_update_ctts(t);
        if m4_update_stsc(t) != M4_OK { return M4_ERROR; }
        if m4_update_stsz(t) != M4_OK { return M4_ERROR; }
        if m4_update_co(t, m4_has(t, M4_CO64_DATA)) != M4_OK { return M4_ERROR; }
        // stbl, minf, mdhd, (hdlr), mdia, (tkhd), edts, trak: each header takes the size gathered so far
        m4_tr[t].size += 8;
        m4_size_to(t, M4_STBL);
        m4_tr[t].size += 8 + m4_tr[t].vmhd_size + m4_tr[t].smhd_size + m4_tr[t].dinf_size;
        m4_size_to(t, M4_MINF);
        m4_update_mdhd(t);
        m4_tr[t].size += m4_tr[t].hdlr_size;
        m4_tr[t].size += 8;
        m4_size_to(t, M4_MDIA);
        m4_tr[t].size += m4_tr[t].tkhd_size;
        m4_update_edts(t);
        m4_tr[t].size += 8;
        m4_size_to(t, M4_TRAK);
        m4_moov_size += m4_tr[t].size;
        if start_offset > m4_tr[t].start_offset { start_offset = m4_tr[t].start_offset; }
        if end_offset < m4_tr[t].end_offset { end_offset = m4_tr[t].end_offset; }
    }
    if end_offset <= start_offset { return m4_fail_in("no data between start time and end time"); }
    m4_moov_size += 8;
    m4_clen += m4_moov_size as! i64;
    if start_offset >= m4_mdat_last { return m4_fail_in("start time is out mp4 mdat atom"); }
    let adjustment = (m4_ftyp_size + m4_moov_size) as! i64 + m4_update_mdat(start_offset, end_offset) - start_offset;
    for t in m4_tr.len {
        m4_adjust_co(t, m4_has(t, M4_CO64_DATA), adjustment);
    }
    return M4_OK;
}

fn m4_buf_ok(b: M4Buf) -> bool { return !b.on || (b.pos >= 0 && b.pos <= b.last && b.last <= m4_mem.len); }

// Every buffer of the output chain lies in m4_mem. (A table of a broken file can end outside what was read;
// NGINX would send memory it does not own. The request ends with 500 instead.)
fn m4_chain_ok() -> bool {
    if !m4_buf_ok(m4_ftyp) || !m4_buf_ok(m4_mvhd) { return false; }
    for &b in m4_out { if !m4_buf_ok(b) { return false; } }
    return true;
}

// The output chain before the mdat data: ftyp, moov header, mvhd, every trak's buffers, mdat header.
fn m4_emit(out: u8[>..<]&) {
    if m4_ftyp.on { out.append(m4_mem[m4_ftyp.pos..m4_ftyp.last]); }
    m4_push32(out, m4_moov_size as! u32);
    out.append("moov");
    if m4_mvhd.on { out.append(m4_mem[m4_mvhd.pos..m4_mvhd.last]); }
    for &b in m4_out {
        if b.on { out.append(m4_mem[b.pos..b.last]); }
    }
    out.append(m4_mdat_hdr);
}

// ngx_output_chain logs an alert for every empty buffer it is given and goes on (a table that lost all its
// entries keeps its link in the chain). With a range, the range filter first drops the buffers outside
// [a, b). The %p values of the message are positions in m4_mem, not addresses.
fn m4_zero_alerts(r: Req&, ranged: bool, a: i64, b: i64) {
    var o: i64 = 8 + (m4_ftyp.last - m4_ftyp.pos) + (m4_mvhd.last - m4_mvhd.pos);
    for &x in m4_out {
        if !x.on { continue; }
        if x.last == x.pos && (!ranged || (a < o && o < b)) {
            var p: u8[>..] = [];
            format_int(p, x.pos, 16, 16, '0');
            p.push('-');
            format_int(p, x.last, 16, 16, '0');
            for &ch in p { if ch >= 'a' && ch <= 'f' { ch -= 32; } }
            hl_req_error(r, 2, 0, str("zero size buf in output t:1 r:0 f:0 0000000000000000 ", p, " 0000000000000000 0-0"));
        }
        o += x.last - x.pos;
    }
}

// ngx_http_mp4_atofp: a decimal number with `point` digits after the dot kept (more are allowed), or -1
fn m4_atofp(line: const u8[:], point0: i64) -> i64 {
    if line.len == 0 { return -1; }
    let cutoff: i64 = 922337203685477580;
    let cutlim: i64 = 7;
    var point = point0;
    var dot: i64 = 0;
    var value: i64 = 0;
    for ch in line {
        if ch == '.' {
            if dot != 0 { return -1; }
            dot = 1;
            continue;
        }
        if ch < '0' || ch > '9' { return -1; }
        if point == 0 { continue; }
        let d: i64 = ch - '0';
        if value >= cutoff && (value > cutoff || d > cutlim) { return -1; }
        value = value * 10 + d;
        point -= dot;
    }
    while point > 0 {
        point--;
        if value > cutoff { return -1; }
        value = value * 10;
    }
    return value;
}

fn m4_reset(f: HFile&, path: const u8[:], start: i64, length: u64) {
    m4_mem.clear();
    m4_tr.clear();
    m4_traks_seen = 0;
    m4_out.clear();
    m4_err.clear();
    m4_name.clear();
    m4_name.append(path);
    m4_ent = f.ent;
    m4_fd = f.fd;
    m4_buffer = -1;
    m4_balloc = 0;
    m4_bstart = 0;
    m4_bpos = 0;
    m4_bend = 0;
    m4_off = 0;
    m4_end = f.size;
    m4_clen = 0;
    m4_start = start as! u64;
    m4_length = length;
    m4_timescale = 0;
    m4_ftyp = M4Buf {};
    m4_mvhd = M4Buf {};
    m4_moov_on = false;
    m4_mdat_on = false;
    m4_mdat_pos = 0;
    m4_mdat_last = 0;
    m4_ftyp_size = 0;
    m4_moov_size = 0;
    m4_mdat_hdr.clear();
}

// ngx_http_mp4_handler
fn mp4_handler(r: Req&) -> i64 {
    if (r.method & (M_GET | M_HEAD)) == 0 { return 405; }
    let uri = rq_s(r, r.uri);
    if uri.len > 0 && uri[uri.len - 1] == '/' { return RC_DECLINED; }
    let drc = hn_discard_body(r);
    if drc != 0 { return drc; }
    let L .= hc_locs[r.loc];
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    var f = HFile {};
    hf_open(path, f);
    if f.err != 0 {
        let rc = hx_err_status(f.err);
        if rc != 404 || L.log_not_found { hl_req_error(r, if rc == 500 { 3 } else { 4 }, f.err, str("open() \"", path, "\" failed")); }
        return rc;
    }
    if !f.is_file {
        if f.fd >= 0 { io_close(f.fd); }
        return RC_DECLINED;
    }
    r.root_tested = !r.error_page;
    r.allow_ranges = true;
    var start: i64 = -1;
    var length: u64 = 0;
    var len = f.size;
    if r.args.len > 0 {
        var vs: i64 = 0;
        var ve: i64 = 0;
        // a Flash player may send a start value with many digits after the dot
        if hv_arg(rq_s(r, r.args), "start", vs, ve) { start = m4_atofp(rq_s(r, r.args)[vs..ve], 3); }
        if hv_arg(rq_s(r, r.args), "end", vs, ve) {
            let end = m4_atofp(rq_s(r, r.args)[vs..ve], 3);
            if end > 0 {
                if start < 0 { start = 0; }
                if end > start { length = (end - start) as! u64; }
            }
        }
    }
    var mp4 = false;
    if start >= 0 {
        r.single_range = true;
        m4_reset(f, path, start, length);
        m4_bsize = L.mp4_buf as! u64;
        m4_max = L.mp4_max as! u64;
        m4_skf = L.mp4_skf;
        var rc = m4_process();
        if rc == M4_OK && !m4_chain_ok() { rc = M4_ERROR; m4_err.clear(); }
        if rc == M4_OK {
            mp4 = true;
            len = m4_clen;
        } else if rc != M4_DECLINED {
            if m4_err.len > 0 { hl_req_error(r, m4_err_level, m4_err_no, m4_err); }
            if f.fd >= 0 { io_close(f.fd); }
            return 500;
        }
    }
    r.action = ACT_MP4;
    r.o_status = 200;
    r.o_clen = len;
    r.o_lmt = f.mtime;
    if L.etag {
        // ngx_http_set_etag: mtime and the response length
        var et: u8[>..] = [];
        et.push('"');
        pf_hex(et, f.mtime);
        et.push('-');
        pf_hex(et, len);
        et.push('"');
        r.o_etag = oh_push(r, "ETag", et);
    }
    hx_content_type(r);
    var done = false;
    let hrc = hm_send_header(r, done);
    if done {
        if f.fd >= 0 { io_close(f.fd); }
        return hrc;
    }
    if !mp4 { ho_file_body(r, f); return RC_OK; }
    // the body is the rewritten atoms and then mdat [m4_mdat_pos, m4_mdat_last) of the file; a range (one at
    // most: r.single_range) addresses the two together
    var a: i64 = 0;
    var b = len;
    if r.o_status == 206 && ho_rng.len == 1 { a = ho_rng[0].start; b = ho_rng[0].end; }
    m4_zero_alerts(r, r.o_status == 206 && ho_rng.len == 1, a, b);
    let at = ho_buf.len;
    m4_emit(ho_buf);
    let hlen = ho_buf.len - at;
    if b < hlen || a > 0 {
        // keep [a, min(b, hlen)) of the atoms
        let keep_to = if b < hlen { b } else { hlen };
        let from = if a < hlen { a } else { hlen };
        if from > 0 { for i in keep_to - from { ho_buf[at + i] = ho_buf[at + from + i]; } }
        ho_buf.resize(at + (keep_to - from), 0);
    }
    var fa = m4_mdat_pos + (if a > hlen { a - hlen } else { 0 });
    var fb = m4_mdat_pos + (b - hlen);
    if fb > m4_mdat_last { fb = m4_mdat_last; }
    if fb <= fa {
        if f.fd >= 0 { io_close(f.fd); }
        return RC_OK;
    }
    if f.ent >= 0 {
        ho_kind = 1; ho_ent = f.ent; ho_off = fa; ho_len = fb - fa;
        return RC_OK;
    }
    ho_kind = 2; ho_fd = f.fd; ho_off = fa; ho_len = fb - fa;
    return RC_OK;
}
