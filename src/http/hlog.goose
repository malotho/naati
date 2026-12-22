// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Logging for the HTTP runtime: request-context error log lines in ngx_log_error's format (with
// ngx_http_log_error's " while ..., client: ..., server: ..., request: ..., host: ..." tail), and the access
// log (ngx_http_log_module) with lines batched per event-loop tick: same bytes, same order, fewer writes.
import std;
import core.sys;
import core.uring;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import conf.http_conf;
import core.syslog;
import http.hrewrite;
import http.hfilter;
import ext.ext_meta;
import ext.ext_rt;

let HL_LEVELS = ["", "emerg", "alert", "crit", "error", "warn", "notice", "info", "debug"];
let HL_ACTIONS = ["", "waiting for request", "reading client request line", "reading client request headers",
                  "sending response to client", "closing request", "keepalive", "reading client pipelined request line",
                  "logging request", "reading PROXY protocol", "sending mp4 to client", "processing HTTP/2 connection", "SSL handshaking"];

let ACT_NONE = 0;
let ACT_WAIT = 1;
let ACT_LINE = 2;
let ACT_HEADERS = 3;
let ACT_SENDING = 4;
let ACT_CLOSING = 5;
let ACT_KEEPALIVE = 6;
let ACT_PIPELINED = 7;
let ACT_LOGGING = 8;
let ACT_MP4 = 10;
let ACT_H2 = 11;

var hl_line: u8[>..<] = [];

fn hl_write_chain(head: i64, level: i64, line: const u8[:]) {
    var k = head;
    while k >= 0 {
        let e .= hc_errlogs[k];
        if level <= e.level {
            if e.syslog >= 0 { sl_send(e.syslog, level - 1, line[..if line.len > 0 && line[line.len - 1] == 10 { line.len - 1 } else { line.len }]); }
            else if e.fd >= 0 { io_write(e.fd as i32, line); }
        }
        k = e.next;
    }
}

fn hl_chain_wants(head: i64, level: i64) -> bool {
    var k = head;
    while k >= 0 {
        if level <= hc_errlogs[k].level { return true; }
        k = hc_errlogs[k].next;
    }
    return false;
}

fn hl_prefix(level: i64, number: i64) {
    hl_line.clear();
    hl_line.append(ht_err);
    format(hl_line, " [", HL_LEVELS[level], "] ", proc_getpid(), "#0: ");
    if number > 0 { format(hl_line, "*", number, " "); }
}

fn hl_cap(n: i64) { if hl_line.len > n { hl_line.resize(n); } }

// ngx_log_errno, with ngx_log_error_core's NGX_MAX_ERROR_STR (2048) truncation.
fn hl_errno(e: i64) {
    hl_cap(2048);
    if e <= 0 { return; }
    if hl_line.len > 1998 { hl_line.resize(1998); hl_line.append("..."); }
    var t: u8[>..] = [];
    io_strerror(e as i32, t);
    format(hl_line, " (", e, ": ", t, ")");
}

fn hl_addr(out: u8[>..<]&, a: u32) {
    format(out, (a >> 24) & 255, ".", (a >> 16) & 255, ".", (a >> 8) & 255, ".", a & 255);
}

// Appends text to an error log line, escaping ASCII control bytes (<0x20, 0x7f) to prevent log forging.
fn hl_append_safe(out: u8[>..<]&, v: const u8[:]) {
    var has_ctl = false;
    for ch in v { if ch < 0x20 || ch == 0x7f { has_ctl = true; break; } }
    if !has_ctl { out.append(v); return; }
    let hex = "0123456789ABCDEF";
    for ch in v {
        if ch < 0x20 || ch == 0x7f {
            out.push(92); out.push('x'); out.push(hex[ch >> 4]); out.push(hex[ch & 15]);
        } else {
            out.push(ch);
        }
    }
}

// An error about request r: the log of its current location. err: errno or -1.
fn hl_req_error(r: Req&, level: i64, err: i64, msg: const u8[:]) {
    let head = hc_locs[r.loc].errlog;
    if !hl_chain_wants(head, level) { return; }
    var c .= rc_of(r);
    hl_prefix(level, c.number);
    hl_append_safe(hl_line, msg);
    hl_errno(err);
    if r.action > 0 { format(hl_line, " while ", HL_ACTIONS[r.action]); }
    hl_line.append(", client: ");
    hv_addr_text(hl_line, hv_client(r));
    format(hl_line, ", server: ", hs(hc_srvs[r.srv].name));
    let b = rq_in(r);
    if r.has_line {
        hl_line.append(", request: \"");
        hl_append_safe(hl_line, b[r.request_start..r.line_end]);
        hl_line.push('"');
    } else {
        var e = r.request_start;
        while e < b.len && b[e] != 13 && b[e] != 10 { e++; }
        if e > r.request_start {
            hl_line.append(", request: \"");
            hl_append_safe(hl_line, b[r.request_start..e]);
            hl_line.push('"');
        }
    }
    if r.h_host.off >= 0 { hl_line.append(", host: \""); hl_append_safe(hl_line, rq_hv(r, r.h_host)); hl_line.push('"'); }
    if r.h_referer.off >= 0 { hl_line.append(", referrer: \""); hl_append_safe(hl_line, rq_hv(r, r.h_referer)); hl_line.push('"'); }
    hl_cap(2047);
    hl_line.push(10);
    hl_write_chain(head, level, hl_line);
}

// An error about a connection without a request: the default server's log.
fn hl_conn_error(c: Conn&, level: i64, err: i64, msg: const u8[:], action: i64) {
    let def = hc_addrs[c.addr].def_srv;
    let head = hc_locs[hc_srvs[def].loc].errlog;
    if !hl_chain_wants(head, level) { return; }
    hl_prefix(level, c.number);
    hl_line.append(msg);
    hl_errno(err);
    if action > 0 { format(hl_line, " while ", HL_ACTIONS[action]); }
    hl_line.append(", client: ");
    hv_addr_text(hl_line, hv_conn_addr(c));
    hl_line.append(", server: ");
    let a .= hc_addrs[c.addr];
    var st: u8[>..] = [];
    hc_addr_text(st, hc_socks[a.sock].addr, a.port);
    hl_line.append(st);
    hl_cap(2047);
    hl_line.push(10);
    hl_write_chain(head, level, hl_line);
}

// ---- access log ----
var hl_batch: u8[>..<] = [];
var hl_batch_fd: i64 = -1;
var hl_batch_gz: i64 = 0;
var hl_gzbuf: u8[>..<] = [];
var hl_val: u8[>..<] = [];
var hl_lbuf: u8[>..<] = [];

// Per-file buffered access logs (access_log ... buffer=size [flush=time]).
struct HlBufSlot { off: i64 = 0, cap: i64 = 0, len: i64 = 0, deadline: i64 = 0 }
var hl_bbuf: u8[>..<] = [];
var hl_bslots: HlBufSlot[>..<] = [];

fn hl_buf_reset() {
    hl_bslots.clear();
    hl_bbuf.clear();
}

fn hl_buf_init() {
    hl_bslots.clear();
    var total: i64 = 0;
    for &f in hc_logfiles {
        if f.buf_size > 0 {
            let cap = if f.buf_size > 16777216 { 16777216 } else { f.buf_size };
            hl_bslots.push(HlBufSlot { off: total, cap: cap, len: 0, deadline: 0 });
            total += cap;
        } else {
            hl_bslots.push(HlBufSlot {});
        }
    }
    hl_bbuf.clear();
    if total > 0 { hl_bbuf.resize(total, 0); }
}

fn hl_write_all(fd: i32, data: const u8[:]) {
    var off: i64 = 0;
    while off < data.len {
        let n = io_write(fd, data[off..]);
        if n > 0 { off += n; continue; }
        if n == -4 { continue; }   // EINTR
        break;
    }
}

fn hl_buf_write_raw(fd: i64, gz: i64, data: const u8[:]) {
    if fd < 0 || data.len == 0 { return; }
    if gz > 0 {
        hl_gzbuf.clear();
        if gz_member(gz, data, hl_gzbuf) { hl_write_all(fd as i32, hl_gzbuf); }
    } else {
        hl_write_all(fd as i32, data);
    }
}

fn hl_buf_flush_one(file: i64) {
    if file < 0 || file >= hl_bslots.len { return; }
    let len = hl_bslots[file].len;
    if len == 0 { hl_bslots[file].deadline = 0; return; }
    let off = hl_bslots[file].off;
    hl_bslots[file].len = 0;
    hl_bslots[file].deadline = 0;
    let f .= hc_logfiles[file];
    hl_buf_write_raw(f.fd, f.gz, hl_bbuf[off..off + len]);
}

fn hl_buf_flush_all() {
    for i in hl_bslots.len {
        if hl_bslots[i].len > 0 { hl_buf_flush_one(i); }
    }
}

fn hl_buf_write(file: i64, line: const u8[:]) {
    if line.len == 0 { return; }
    if hl_bslots.len != hc_logfiles.len { hl_buf_init(); }
    let cap = hl_bslots[file].cap;
    if cap <= 0 {
        let f .= hc_logfiles[file];
        hl_buf_write_raw(f.fd, f.gz, line);
        return;
    }
    if hl_bslots[file].len + line.len > cap && hl_bslots[file].len > 0 {
        hl_buf_flush_one(file);
    }
    if line.len >= cap {
        let f .= hc_logfiles[file];
        hl_buf_write_raw(f.fd, f.gz, line);
        return;
    }
    let cur = hl_bslots[file].len;
    if cur == 0 && hc_logfiles[file].flush_ms > 0 { hl_bslots[file].deadline = ht_mono + hc_logfiles[file].flush_ms; }
    let dst = hl_bslots[file].off + cur;
    hl_bbuf[dst..dst + line.len].move_from(line);
    hl_bslots[file].len = cur + line.len;
    if cur + line.len >= cap { hl_buf_flush_one(file); }
}

fn hl_timer_wait(cur_ms: i32) -> i32 {
    var best = cur_ms;
    for &s in hl_bslots {
        if s.len == 0 || s.deadline <= 0 { continue; }
        var rem = s.deadline - ht_mono;
        if rem < 0 { rem = 0; }
        if rem > 60000 { rem = 60000; }
        let r32 = rem as i32;
        if best < 0 || r32 < best { best = r32; }
    }
    return best;
}

fn hl_run_timers() {
    for i in hl_bslots.len {
        if hl_bslots[i].len > 0 && hl_bslots[i].deadline > 0 && ht_mono >= hl_bslots[i].deadline {
            hl_buf_flush_one(i);
        }
    }
}

fn hl_flush() {
    if ur_log_busy { ur_log_drain(); }
    if hl_batch.len > 0 && hl_batch_fd >= 0 {
        if hl_batch_gz > 0 {
            hl_gzbuf.clear();
            if gz_member(hl_batch_gz, hl_batch, hl_gzbuf) { io_write(hl_batch_fd as i32, hl_gzbuf); }
        } else {
            io_write(hl_batch_fd as i32, hl_batch);
        }
    }
    hl_batch.clear();
}

// Non-blocking io_uring access_log submit for live keepalive/H2 ticks (falls back to sync hl_flush when needed).
fn hl_flush_async() {
    if hl_batch.len == 0 || hl_batch_fd < 0 { return; }
    if !ur_active || hl_batch_gz > 0 { hl_flush(); return; }
    if !ur_log_busy {
        if ur_log_submit(hl_batch_fd as i32, hl_batch) {
            hl_batch.clear();
            return;
        }
    } else if hl_batch.len < 262144 {
        return;
    }
    hl_flush();
}

// Mid-tick batch threshold flush: submits async without blocking up to 256 KB coalesce window.
inline fn hl_flush_mid() {
    if hl_batch.len <= 65536 { return; }
    if ur_active && hl_batch_gz == 0 && hl_batch_fd >= 0 {
        if !ur_log_busy {
            if ur_log_submit(hl_batch_fd as i32, hl_batch) {
                hl_batch.clear();
                ur_submit_now();
                return;
            }
        } else if hl_batch.len < 262144 {
            return;
        }
    }
    hl_flush();
}

// Bytes the default / JSON escaping rewrites: NEON (64B) / SSE2 (16B) SIMD scan via Goose ByteSet::find_any.
fn hl_make_esc_bs() -> ByteSet {
    var m: bool[256] = [false; 256];
    for i in 256 { let b = i as u8; m[i] = b < 0x20 || b == '"' || b == 92 || b >= 0x7f; }
    return byte_set(m);
}
fn hl_make_esc_json_bs() -> ByteSet {
    var m: bool[256] = [false; 256];
    for i in 256 { let b = i as u8; m[i] = b <= 0x1f || b == '"' || b == 92 || b == 0x7f; }
    return byte_set(m);
}
let pf_esc_bs = hl_make_esc_bs();
let pf_esc_json_bs = hl_make_esc_json_bs();

fn hl_escape_default(out: u8[>..<]&, v: const u8[:]) {
    if v.len == 0 { return; }
    let k0 = find_any(v, pf_esc_bs);
    if k0 < 0 { out.append(v); return; }
    let hex = "0123456789ABCDEF";
    var pos: i64 = 0;
    var k = k0;
    loop {
        if k > 0 { out.append(v[pos..pos + k]); }
        let ch = v[pos + k];
        out.push(92); out.push('x'); out.push(hex[ch >> 4]); out.push(hex[ch & 15]);
        pos += k + 1;
        if pos >= v.len { return; }
        k = find_any(v[pos..], pf_esc_bs);
        if k < 0 { out.append(v[pos..]); return; }
    }
}

fn hl_escape_json(out: u8[>..<]&, v: const u8[:]) {
    if v.len == 0 { return; }
    let k0 = find_any(v, pf_esc_json_bs);
    if k0 < 0 { out.append(v); return; }
    var pos: i64 = 0;
    var k = k0;
    loop {
        if k > 0 { out.append(v[pos..pos + k]); }
        let ch = v[pos + k];
        if ch == 0x7f {
            out.append("\\u007F");
        } else if ch > 0x1f {
            out.push(92); out.push(ch);
        } else {
            out.push(92);
            if ch == 10 { out.push('n'); }
            else if ch == 13 { out.push('r'); }
            else if ch == 9 { out.push('t'); }
            else if ch == 8 { out.push('b'); }
            else if ch == 12 { out.push('f'); }
            else {
                out.append("u00");
                out.push('0' + (ch >> 4));
                let lo = ch & 15;
                out.push(if lo < 10 { '0' + lo } else { 'A' + lo - 10 });
            }
        }
        pos += k + 1;
        if pos >= v.len { return; }
        k = find_any(v[pos..], pf_esc_json_bs);
        if k < 0 { out.append(v[pos..]); return; }
    }
}

// One variable's text in the line: "-" for a missing value in the default escaping, nothing in json and none.
fn pf_log_val(out: u8[>..<]&, esc: i64, found: bool, v: const u8[:]) {
    if esc == 0 { if !found { out.push('-'); } else { hl_escape_default(out, v); } }
    else if esc == 1 { if found { hl_escape_json(out, v); } }
    else if found { out.append(v); }
}

// Fast combined-format access log for zero-alloc H1/H2/H3 fast paths (no Req needed; uri is pre-validated escape-free).
fn hl_access_fast_tail(uri: const u8[:], body_bytes: i64, ref: const u8[:], ua: const u8[:], proto: const u8[:]) {
    hl_batch.append(" - - [");
    hl_batch.append(ht_logt);
    hl_batch.append("] \"GET ");
    hl_batch.append(uri);
    hl_batch.append(proto);
    format(hl_batch, body_bytes);
    hl_batch.append(" \"");
    if ref.len == 0 { hl_batch.push('-'); } else { hl_escape_default(hl_batch, ref); }
    hl_batch.append("\" \"");
    if ua.len == 0 { hl_batch.push('-'); } else { hl_escape_default(hl_batch, ua); }
    hl_batch.append("\"\n");
    if hl_batch.len > 65536 { hl_flush_mid(); }
}

fn hl_access_fast(c: Conn&, file: i32, uri: const u8[:], body_bytes: i64, ref: const u8[:], ua: const u8[:], proto: const u8[:]) {
    let fd = hc_logfiles[file].fd;
    if fd != hl_batch_fd { hl_flush(); hl_batch_fd = fd; hl_batch_gz = hc_logfiles[file].gz; }
    pf_conn_addr_text(hl_batch, c);
    hl_access_fast_tail(uri, body_bytes, ref, ua, proto);
}

fn hl_access_fast_peer(pfam: u8, peer: u32, peer6: const u8[16]&, file: i32, uri: const u8[:], body_bytes: i64, ref: const u8[:], ua: const u8[:], proto: const u8[:]) {
    let fd = hc_logfiles[file].fd;
    if fd != hl_batch_fd { hl_flush(); hl_batch_fd = fd; hl_batch_gz = hc_logfiles[file].gz; }
    if pfam == 4 {
        hv_addr(hl_batch, peer);
    } else if pfam == 6 {
        in_ntop6(hl_batch, peer6);
    } else {
        hl_batch.append("unix:");
    }
    hl_access_fast_tail(uri, body_bytes, ref, ua, proto);
}

// ngx_http_log_handler for request r.
fn hl_access(r: Req&) {
    r.action = 8;   // "logging request" (ngx_http_log_request)
    if EXT_ACTIVE { ext_log(r); }
    let L .= hc_locs[r.loc];
    if L.alog_off { return; }
    for i in L.alog_n {
        let a .= hc_alogs[L.alog_start + i];
        if a.has_cond {
            hl_val.clear();
            http_eval_cv(r, a.cond, hl_val);
            if hl_val.len == 0 || (hl_val.len == 1 && hl_val[0] == '0') { continue; }
        }
        // Fast path for the built-in immutable "combined" format (hc_fmts[0]) directly into hl_batch
        if a.fmt == 0 && a.syslog < 0 && !a.vpath && (r.hdup & 3) == 0 && r.h_auth.off < 0 && r.has_line && hc_logfiles[a.file].buf_size == 0 {
            let fd = hc_logfiles[a.file].fd;
            if fd != hl_batch_fd { hl_flush(); hl_batch_fd = fd; hl_batch_gz = hc_logfiles[a.file].gz; }
            pf_addr_text(hl_batch, r);
            hl_batch.append(" - - [");
            hl_batch.append(ht_logt);
            hl_batch.append("] \"");
            hl_escape_default(hl_batch, rq_in(r)[r.request_start..r.line_end]);
            hl_batch.append("\" ");
            pf_status3(hl_batch, hv_status(r));
            hl_batch.push(' ');
            let s = rc_of(r).sent - r.header_size;
            format(hl_batch, if s < 0 { 0 } else { s });
            hl_batch.append(" \"");
            if r.h_referer.off < 0 { hl_batch.push('-'); } else { hl_escape_default(hl_batch, rq_hv(r, r.h_referer)); }
            hl_batch.append("\" \"");
            if r.h_ua.off < 0 { hl_batch.push('-'); } else { hl_escape_default(hl_batch, rq_hv(r, r.h_ua)); }
            hl_batch.append("\"\n");
            if hl_batch.len > 65536 { hl_flush_mid(); }
            continue;
        }
        let f .= hc_fmts[a.fmt];
        hl_lbuf.clear();
        for k in f.cv.n {
            let o = hc_ops[f.cv.start + k];
            if o.kind == 0 { hl_lbuf.append(hc_text[o.a..o.a + o.b]); continue; }
            // always-found values made only of digits, '.', ':', '/', '+', ' ' and letters: the same text in every escape mode
            if o.kind == V_TIME_LOCAL { hl_lbuf.append(ht_logt); continue; }
            if o.kind == V_STATUS { pf_status3(hl_lbuf, hv_status(r)); continue; }
            if o.kind == V_BODY_BYTES_SENT { let s = rc_of(r).sent - r.header_size; format(hl_lbuf, if s < 0 { 0 } else { s }); continue; }
            if o.kind == V_REMOTE_ADDR { pf_addr_text(hl_lbuf, r); continue; }
            // values taken from the request head as they are (no variable dispatch), escaped like any other value
            if o.kind == V_REQUEST && r.has_line { pf_log_val(hl_lbuf, f.escape, true, rq_in(r)[r.request_start..r.line_end]); continue; }
            if o.kind == V_REMOTE_USER && r.h_auth.off < 0 { pf_log_val(hl_lbuf, f.escape, false, hl_val[..0]); continue; }
            if o.kind == V_HTTP && o.b == 7 && (r.hdup & 2) == 0 && hc_text[o.a..o.a + 7] == "referer" {
                pf_log_val(hl_lbuf, f.escape, r.h_referer.off >= 0, rq_hv(r, r.h_referer)); continue;
            }
            if o.kind == V_HTTP && o.b == 10 && (r.hdup & 1) == 0 && hc_text[o.a..o.a + 10] == "user_agent" {
                pf_log_val(hl_lbuf, f.escape, r.h_ua.off >= 0, rq_hv(r, r.h_ua)); continue;
            }
            hl_val.clear();
            var found = false;
            if o.kind == V_CAPTURE { found = hv_capture(r, o.a, hl_val); }
            else if o.kind == V_USER { found = hr_uvar_get(r, o.a, hl_val); }
            else { found = http_var(r, o.kind, hc_text[o.a..o.a + o.b], hl_val); }
            if f.escape == 0 {
                if !found { hl_lbuf.push('-'); } else { hl_escape_default(hl_lbuf, hl_val); }
            } else if f.escape == 1 {
                if found { hl_escape_json(hl_lbuf, hl_val); }
            } else {
                if found { hl_lbuf.append(hl_val); }
            }
        }
        if a.syslog >= 0 { sl_send(a.syslog, -1, hl_lbuf); continue; }
        if a.vpath { hl_lbuf.push(10); hl_vpath_write(r, a, hl_lbuf); continue; }
        hl_lbuf.push(10);
        if hc_logfiles[a.file].buf_size > 0 { hl_buf_write(a.file, hl_lbuf); continue; }
        let fd = hc_logfiles[a.file].fd;
        if fd != hl_batch_fd { hl_flush(); hl_batch_fd = fd; hl_batch_gz = hc_logfiles[a.file].gz; }
        hl_batch.append(hl_lbuf);
        if hl_batch.len > 65536 { hl_flush_mid(); }
    }
}

// ---- access_log with variables in the file name (ngx_http_log_script_write) and open_log_file_cache ----
struct LfEnt { used: bool = false, cache: i64 = -1, path: u8[..1024] = [], fd: i32 = -1, uses: i64 = 0, seq: i64 = 0, accessed: i64 = 0 }
var lf_ents: LfEnt[>..<] = [];
var lf_clock: i64 = 0;

fn lf_drop(i: i64) {
    if lf_ents[i].fd >= 0 { io_close(lf_ents[i].fd); }
    lf_ents[i] = LfEnt {};
}

// ngx_expire_old_cached_files: forced (the cache is full) drops the least recently used entry first; then
// entries idle longer than inactive go, at most two in all.
fn lf_expire(cache: i64, inactive: i64, forced: bool) {
    var n = if forced { 0 } else { 1 };
    while n < 3 {
        var lru = -1;
        for &e, i in lf_ents { if e.used && e.cache == cache && (lru < 0 || e.seq < lf_ents[lru].seq) { lru = i; } }
        if lru < 0 { return; }
        if n != 0 && ht_sec - lf_ents[lru].accessed <= inactive { return; }
        n++;
        lf_drop(lru);
    }
}

fn hl_vpath_write(r: Req&, a: ALog, line: const u8[:]) {
    let L .= hc_locs[r.loc];
    // the root directory must exist (simulated success otherwise)
    var rp: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, rp, root) { return; }
    rp.resize(root, 0);
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    let se = io_stat(rp, st);
    if se < 0 || (st.mode & 0xF000) != 0x4000 {
        hl_req_error(r, 4, if se < 0 { -se } else { 20 }, str("testing \"", rp, "\" existence failed"));
        return;
    }
    var p: u8[>..<] = [];
    http_eval_cv(r, a.pcv, p);
    var unsafe_p = p.len == 0 || (p.len == 2 && p[0] == '.' && p[1] == '.') || (p.len >= 3 && p[..3] == "../");
    if !unsafe_p {
        for ch, idx in p {
            if ch == 0 { unsafe_p = true; break; }
            if ch == '/' && idx + 2 < p.len && p[idx + 1] == '.' && p[idx + 2] == '.' && (idx + 3 == p.len || p[idx + 3] == '/') {
                unsafe_p = true;
                break;
            }
        }
    }
    if unsafe_p {
        hl_req_error(r, 4, -1, str("unsafe log file path \"", p, "\""));
        return;
    }
    if L.olc < 0 || p.len > 1024 {
        let fd = io_open_append(p);
        if fd < 0 { hl_req_error(r, 3, -fd, str("open() \"", p, "\" failed")); return; }
        io_write(fd, line);
        io_close(fd);
        return;
    }
    lf_expire(L.olc, L.olc_inactive, false);
    lf_clock++;
    var found = -1;
    for &e, i in lf_ents { if e.used && e.cache == L.olc && e.path[..] == p[..] { found = i; break; } }
    if found >= 0 {
        var e .= lf_ents[found];
        e.uses++;
        e.seq = lf_clock;
        e.accessed = ht_sec;
        if e.fd >= 0 { io_write(e.fd, line); return; }
        let fd = io_open_append(p);
        if fd < 0 { hl_req_error(r, 3, -fd, str("open() \"", p, "\" failed")); return; }
        io_write(fd, line);
        if e.uses >= L.olc_min_uses { lf_ents[found].fd = fd; } else { io_close(fd); }
        return;
    }
    let fd = io_open_append(p);
    if fd < 0 { hl_req_error(r, 3, -fd, str("open() \"", p, "\" failed")); return; }
    io_write(fd, line);
    var count = 0;
    for &e in lf_ents { if e.used && e.cache == L.olc { count++; } }
    if count >= L.olc_max { lf_expire(L.olc, L.olc_inactive, true); }
    var slot = -1;
    for &e, i in lf_ents { if !e.used { slot = i; break; } }
    if slot < 0 { lf_ents.push(LfEnt {}); slot = lf_ents.len - 1; }
    var ne .= lf_ents[slot];
    ne.used = true;
    ne.cache = L.olc;
    ne.path.append(p[..]);
    ne.uses = 1;
    ne.seq = lf_clock;
    ne.accessed = ht_sec;
    if L.olc_min_uses <= 1 { ne.fd = fd; } else { io_close(fd); }
}
