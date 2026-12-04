// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_ssi_filter_module: the SSI parser (state for state as ngx_http_ssi_parse) and the commands include,
// echo, config, set, if / elif / else / endif and block / endblock, with $date_local and $date_gmt. It sits right
// before the postpone filter (http/hsub.goose): its output, and the subrequests "include" makes, go there in order.
// Input that waits (a command that waits for a subrequest) stays in the context until the request's writer runs
// the filter again.
import std;
import slot_pool;
import core.sys;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hproc;
import http.hfilter;
import http.hrewrite;
import http.hsub;
import conf.http_conf;

extern fn hio_strftime(fmt: const u8[:], secs: i64, gmt: i32, out: u8[>..]&) -> i64;
extern fn hio_re_free(h: u64);

let SSI_OK = 0;
let SSI_AGAIN = -2;
let SSI_ERR = 1;              // NGX_HTTP_SSI_ERROR: the error message replaces the command
let SSI_FATAL = -1;           // NGX_ERROR

let SSI_ADD_PREFIX = 1;

let ST_START = 0;
let ST_TAG = 1;
let ST_COMMENT0 = 2;
let ST_COMMENT1 = 3;
let ST_SHARP = 4;
let ST_PRECOMMAND = 5;
let ST_COMMAND = 6;
let ST_PREPARAM = 7;
let ST_PARAM = 8;
let ST_PREEQUAL = 9;
let ST_PREVALUE = 10;
let ST_DQ_VALUE = 11;
let ST_Q_VALUE = 12;
let ST_QSYMBOL = 13;
let ST_POSTPARAM = 14;
let ST_COMMENT_END0 = 15;
let ST_COMMENT_END1 = 16;
let ST_ERROR = 17;
let ST_ERROR_END0 = 18;
let ST_ERROR_END1 = 19;

let SSI_MAX_PARAMS = 16;
let SSI_COMMAND_LEN = 32;
let SSI_PARAM_LEN = 32;

let ENC_NONE = 0;
let ENC_URL = 1;
let ENC_ENTITY = 2;

let COND_IF = 1;
let COND_ELSE = 2;

let C_INCLUDE = 1;
let C_ECHO = 2;
let C_CONFIG = 3;
let C_SET = 4;
let C_IF = 5;
let C_ELIF = 6;
let C_ELSE = 7;
let C_ENDIF = 8;
let C_BLOCK = 9;
let C_ENDBLOCK = 10;

let SP_SSI_SET = 2;           // post_subrequest: include ... set=var (ngx_http_ssi_set_variable)
let SP_SSI_STUB = 3;          // include ... stub=block (ngx_http_ssi_stub_output)

struct SsiCtx {
    used: bool = false,
    i_off: i64 = 0, i_cap: i64 = 0, i_len: i64 = 0,       // input not parsed yet
    in_last: bool = false, last_sent: bool = false,
    pos: i64 = 0, copy_start: i64 = -1, copy_end: i64 = -1,
    state: i64 = 0, saved_state: i64 = 0, saved: i64 = 0, looked: i64 = 0,
    cmd: u8[..32] = [],
    np: i64 = 0, pklen: i64[17] = [0; 17], pkey: u8[544] = [0; 544], pvoff: i64[17] = [0; 17], pvlen: i64[17] = [0; 17],
    v_off: i64 = 0, v_cap: i64 = 0, v_len: i64 = 0,       // values of the command's parameters
    value_len: i64 = 255,
    conditional: i64 = 0, encoding: i64 = ENC_ENTITY, in_block: bool = false, output: bool = true, output_chosen: bool = false,
    wait: i64 = -1,
    timefmt: RStr = RStr {}, has_timefmt: bool = false, errmsg: RStr = RStr {}, has_errmsg: bool = false,
    // the main context's part: SSI variables and blocks (chains), the last regex captures
    shared: bool = false,
    vars: i64 = -1, blk_head: i64 = -1, blk_tail: i64 = -1,
    ncaps: i64 = 0, caps: i64[32] = [0; 32], cap_data: RStr = RStr {},
}
var ssi_ctxs = slot_pool<SsiCtx> {};

struct SsiVar { next: i64 = -1, name: RStr = RStr {}, value: RStr = RStr {} }
var ssi_vars = slot_pool<SsiVar> {};
struct SsiBlk { next: i64 = -1, name: RStr = RStr {}, b_off: i64 = 0, b_cap: i64 = 0, b_len: i64 = 0, count: i64 = 0 }
var ssi_blks = slot_pool<SsiBlk> {};

let SSI_STRING = "<!--";
let SSI_TIMEFMT = "%A, %d-%b-%Y %H:%M:%S %Z";
let SSI_ERRMSG = "[an error occurred while processing the directive]";

// ---- header filter (ngx_http_ssi_header_filter) ----
fn ssi_header(r: Req&) {
    let L .= hc_locs[r.loc];
    if !L.ssi_on || r.o_clen == 0 || !bf_type_ok(r, L.ssi_types_set, L.ssi_types_start, L.ssi_types_n, "text/html") { return; }
    let xi = ssi_ctxs.alloc_index(SsiCtx {});
    var X .= ssi_ctxs.items[xi];
    X = SsiCtx {};
    X.used = true;
    X.value_len = L.ssi_value_len;
    r.ssi_ctx = xi;
    r.bf_mask |= BF_SSI;
    var mr .= sr_main_req(r.conn);
    if r.sr < 0 {
        let m = r.ssi_m;
        if m >= 0 && m != xi {
            // a shared context previously used as main: its variables and blocks go on here
            var Mo .= ssi_ctxs.items[m];
            X.vars = Mo.vars; X.blk_head = Mo.blk_head; X.blk_tail = Mo.blk_tail;
            X.ncaps = Mo.ncaps; X.caps = Mo.caps; X.cap_data = Mo.cap_data;
            Mo.vars = -1; Mo.blk_head = -1; Mo.blk_tail = -1;
            Mo.shared = false;
        }
        r.ssi_m = xi;
        r.o_clen = -1;
        oh_off(r, r.o_ar); r.o_ar = -1;
        r.allow_ranges = false;
        if !L.ssi_lm {
            r.o_lmt = -1; oh_off(r, r.o_lm); r.o_lm = -1;
            oh_off(r, r.o_etag); r.o_etag = -1;
        } else {
            bf_weak_etag(r);
        }
    } else if mr.ssi_m < 0 {
        mr.ssi_m = xi;
        X.shared = true;
    }
}

// The main context (variables, blocks, captures) of r's connection.
fn ssi_mctx(r: Req&) -> i64 {
    let mr .= sr_main_req(r.conn);
    if mr.ssi_m >= 0 { return mr.ssi_m; }
    return r.ssi_ctx;
}

// The context's input still has bytes or a last buffer to pass (r->buffered, ctx->wait).
fn ssi_waiting(r: Req&) -> bool {
    if r.ssi_ctx < 0 { return false; }
    let X .= ssi_ctxs.items[r.ssi_ctx];
    return X.wait >= 0 || X.i_len > 0 || X.in_last != X.last_sent;
}

// The request is over: its context goes (with the variables and blocks it owns).
fn ssi_done(r: Req&) {
    if r.ssi_ctx < 0 { return; }
    var X .= ssi_ctxs.items[r.ssi_ctx];
    hn_free_run(X.i_off, X.i_cap);
    hn_free_run(X.v_off, X.v_cap);
    var v = X.vars;
    while v >= 0 { let nx = ssi_vars.items[v].next; ssi_vars.free(v); v = nx; }
    var b = X.blk_head;
    while b >= 0 {
        var B .= ssi_blks.items[b];
        let nx = B.next;
        hn_free_run(B.b_off, B.b_cap);
        ssi_blks.free(b);
        b = nx;
    }
    X.vars = -1; X.blk_head = -1; X.blk_tail = -1;
    X.used = false;
    ssi_ctxs.free(r.ssi_ctx);
    r.ssi_ctx = -1;
}

// ---- body filter (ngx_http_ssi_body_filter) ----
fn ssi_out(r: Req&, out: u8[>..<]&, last: bool) {
    if out.len == 0 && !last { return; }
    sr_postpone(r.conn, sr_rec_or_main(r), out, last);
    out.clear();
}

fn ssi_body(r: Req&, data: const u8[:], last: bool) {
    let xi = r.ssi_ctx;
    if xi < 0 { sr_postpone(r.conn, sr_rec_or_main(r), data, last); return; }
    var X .= ssi_ctxs.items[xi];
    if data.len > 0 {
        hn_grow(X.i_off, X.i_cap, X.i_len + data.len);
        hn_mem.items[X.i_off + X.i_len..X.i_off + X.i_len + data.len].move_from(data);
        X.i_len += data.len;
    }
    if last { X.in_last = true; }
    if X.i_len == 0 && X.in_last == X.last_sent {
        sr_postpone(r.conn, sr_rec_or_main(r), hn_mem.items[0..0], false);
        return;
    }
    if X.wait >= 0 {
        let c .= hn_conns.items[r.conn];
        if c.sx < 0 || sr_pool.items[c.sx].active != sr_rec_or_main(r) { return; }
        let w = X.wait;
        if sr_pool.items[w].done { X.wait = -1; }
        else { sr_postpone(r.conn, sr_rec_or_main(r), hn_mem.items[0..0], false); return; }
    }
    // the pending input as one buffer (a copy: commands may grow hn_mem)
    var buf: u8[>..<] = [];
    buf.append(hn_mem.items[X.i_off..X.i_off + X.i_len]);
    var out: u8[>..<] = [];
    let silent = hc_locs[r.loc].ssi_silent;
    if X.state == ST_START { X.copy_start = X.pos; X.copy_end = X.pos; }
    while X.pos < buf.len {
        let rc = ssi_parse(r, X, buf);
        if X.copy_start != X.copy_end && X.copy_start >= 0 && X.copy_end >= 0 {
            if X.output {
                if X.saved > 0 { out.append(SSI_STRING[..X.saved]); X.saved = 0; }
                out.append(buf[X.copy_start..X.copy_end]);
            } else {
                if X.in_block && X.saved + (X.copy_end - X.copy_start) > 0 {
                    var t: u8[>..<] = [];
                    t.append(SSI_STRING[..X.saved]);
                    t.append(buf[X.copy_start..X.copy_end]);
                    ssi_block_add(r, t);
                }
                X.saved = 0;
            }
        }
        if X.state == ST_START { X.copy_start = X.pos; X.copy_end = X.pos; } else { X.copy_start = -1; X.copy_end = -1; }
        if rc == SSI_AGAIN { continue; }
        var err = rc == SSI_ERR;
        if rc == SSI_OK {
            let crc = ssi_command(r, X, out);
            if crc == SSI_OK { continue; }
            if crc == SSI_AGAIN || crc == SSI_FATAL {
                // the rest of the input waits for the subrequest
                ssi_keep(X, buf);
                ssi_out(r, out, false);
                if crc == SSI_FATAL { hn_conns.items[r.conn].err = true; }
                return;
            }
            err = true;
        }
        if err {
            if silent { continue; }
            if X.has_errmsg { out.append(rq_s(r, X.errmsg)); } else { out.append(SSI_ERRMSG); }
        }
    }
    // the buffer is done
    X.saved = X.looked;
    X.i_len = 0;
    X.pos = 0;
    let lst = X.in_last && !X.last_sent;
    if lst { X.last_sent = true; }
    ssi_out(r, out, lst);
}

// Keeps buf[X.pos..] as the pending input (the buffer goes on from there when the filter runs again).
fn ssi_keep(X: SsiCtx&, buf: const u8[:]) {
    let rest = buf.len - X.pos;
    hn_grow(X.i_off, X.i_cap, rest);
    if rest > 0 { hn_mem.items[X.i_off..X.i_off + rest].move_from(buf[X.pos..]); }
    X.i_len = rest;
    if X.copy_start >= 0 { X.copy_start -= X.pos; }
    if X.copy_end >= 0 { X.copy_end -= X.pos; }
    X.pos = 0;
}

fn ssi_ws(ch: u8) -> bool { return ch == ' ' || ch == 13 || ch == 10 || ch == 9; }

fn ssi_cmd_s(X: SsiCtx&) -> u8[:] { return X.cmd[..]; }
fn ssi_pi(X: SsiCtx&) -> i64 { return if X.np - 1 < SSI_MAX_PARAMS { X.np - 1 } else { SSI_MAX_PARAMS }; }
fn ssi_key(X: SsiCtx&, i: i64) -> u8[:] { return X.pkey[i * 32..i * 32 + X.pklen[i]]; }
fn ssi_val(X: SsiCtx&, i: i64) -> u8[:] { return hn_mem.items[X.v_off + X.pvoff[i]..X.v_off + X.pvoff[i] + X.pvlen[i]]; }

fn ssi_push_val(X: SsiCtx&, ch: u8) {
    let i = ssi_pi(X);
    hn_grow(X.v_off, X.v_cap, X.v_len + 1);
    hn_mem.items[X.v_off + X.v_len] = ch;
    X.v_len++;
    X.pvlen[i]++;
}

// ngx_http_ssi_parse
fn ssi_parse(r: Req&, X: SsiCtx&, b: const u8[:]) -> i64 {
    var state = X.state;
    var looked = X.looked;
    let last = b.len;
    var copy_end = X.copy_end;
    let entry = X.pos;
    var p = X.pos;
    while p < last {
        var ch = b[p];
        if state == ST_START {
            var found = false;
            loop {
                if ch == '<' { copy_end = p; looked = 1; state = ST_TAG; found = true; break; }
                p++;
                if p == last { break; }
                ch = b[p];
            }
            if !found {
                X.state = state; X.pos = p; X.looked = looked; X.copy_end = p;
                if X.copy_start < 0 { X.copy_start = 0; }
                return SSI_AGAIN;
            }
            p++;
            continue;
        }
        if state == ST_TAG {
            if ch == '!' { looked = 2; state = ST_COMMENT0; }
            else if ch == '<' { copy_end = p; }
            else { copy_end = p; looked = 0; state = ST_START; }
        } else if state == ST_COMMENT0 || state == ST_COMMENT1 || state == ST_SHARP {
            let want: u8 = if state == ST_SHARP { '#' } else { '-' };
            if ch == want {
                if state == ST_COMMENT0 { looked = 3; state = ST_COMMENT1; }
                else if state == ST_COMMENT1 { looked = 4; state = ST_SHARP; }
                else {
                    if p - entry < 4 { X.saved = 0; }
                    looked = 0;
                    state = ST_PRECOMMAND;
                }
            } else if ch == '<' { copy_end = p; looked = 1; state = ST_TAG; }
            else { copy_end = p; looked = 0; state = ST_START; }
        } else if state == ST_PRECOMMAND {
            if !ssi_ws(ch) {
                X.cmd.clear();
                X.cmd.push(ch);
                X.np = 0;
                X.v_len = 0;
                state = ST_COMMAND;
            }
        } else if state == ST_COMMAND {
            if ssi_ws(ch) { state = ST_PREPARAM; }
            else if ch == '-' { state = ST_COMMENT_END0; }
            else if X.cmd.len == SSI_COMMAND_LEN {
                hl_req_error(r, 4, -1, str("the \"", ssi_cmd_s(X), [ch], "...\" SSI command is too long"));
                state = ST_ERROR;
            } else { X.cmd.push(ch); }
        } else if state == ST_PREPARAM {
            if ssi_ws(ch) { }
            else if ch == '-' { state = ST_COMMENT_END0; }
            else {
                X.np++;
                let i = ssi_pi(X);
                X.pkey[i * 32] = ch;
                X.pklen[i] = 1;
                X.pvoff[i] = X.v_len;
                X.pvlen[i] = 0;
                state = ST_PARAM;
            }
        } else if state == ST_PARAM {
            let i = ssi_pi(X);
            if ssi_ws(ch) { state = ST_PREEQUAL; }
            else if ch == '=' { state = ST_PREVALUE; }
            else if ch == '-' {
                state = ST_ERROR_END0;
                hl_req_error(r, 4, -1, str("unexpected \"-\" symbol after \"", ssi_key(X, i), "\" parameter in \"", ssi_cmd_s(X), "\" SSI command"));
            } else if X.pklen[i] == SSI_PARAM_LEN {
                state = ST_ERROR;
                hl_req_error(r, 4, -1, str("too long \"", ssi_key(X, i), [ch], "...\" parameter in \"", ssi_cmd_s(X), "\" SSI command"));
            } else {
                X.pkey[i * 32 + X.pklen[i]] = ch;
                X.pklen[i]++;
            }
        } else if state == ST_PREEQUAL {
            if ssi_ws(ch) { }
            else if ch == '=' { state = ST_PREVALUE; }
            else {
                state = if ch == '-' { ST_ERROR_END0 } else { ST_ERROR };
                hl_req_error(r, 4, -1, str("unexpected \"", [ch], "\" symbol after \"", ssi_key(X, ssi_pi(X)), "\" parameter in \"", ssi_cmd_s(X), "\" SSI command"));
            }
        } else if state == ST_PREVALUE {
            if ssi_ws(ch) { }
            else if ch == '"' { state = ST_DQ_VALUE; }
            else if ch == 39 { state = ST_Q_VALUE; }
            else {
                state = if ch == '-' { ST_ERROR_END0 } else { ST_ERROR };
                hl_req_error(r, 4, -1, str("unexpected \"", [ch], "\" symbol before value of \"", ssi_key(X, ssi_pi(X)), "\" parameter in \"", ssi_cmd_s(X), "\" SSI command"));
            }
        } else if state == ST_DQ_VALUE || state == ST_Q_VALUE {
            let quote: u8 = if state == ST_DQ_VALUE { '"' } else { 39 };
            if ch == quote { state = ST_POSTPARAM; }
            else {
                if ch == 92 { X.saved_state = state; state = ST_QSYMBOL; }
                let i = ssi_pi(X);
                if X.pvlen[i] == X.value_len {
                    hl_req_error(r, 4, -1, str("too long \"", ssi_val(X, i), [ch], "...\" value of \"", ssi_key(X, i), "\" parameter in \"", ssi_cmd_s(X), "\" SSI command"));
                    state = ST_ERROR;
                } else { ssi_push_val(X, ch); }
            }
        } else if state == ST_QSYMBOL {
            state = X.saved_state;
            let i = ssi_pi(X);
            if X.pvlen[i] == X.value_len {
                hl_req_error(r, 4, -1, str("too long \"", ssi_val(X, i), [ch], "...\" value of \"", ssi_key(X, i), "\" parameter in \"", ssi_cmd_s(X), "\" SSI command"));
                state = ST_ERROR;
            } else { ssi_push_val(X, ch); }
        } else if state == ST_POSTPARAM {
            if ssi_ws(ch) { state = ST_PREPARAM; }
            else if ch == '-' { state = ST_COMMENT_END0; }
            else {
                let i = ssi_pi(X);
                hl_req_error(r, 4, -1, str("unexpected \"", [ch], "\" symbol after \"", ssi_val(X, i), "\" value of \"", ssi_key(X, i), "\" parameter in \"", ssi_cmd_s(X), "\" SSI command"));
                state = ST_ERROR;
            }
        } else if state == ST_COMMENT_END0 {
            if ch == '-' { state = ST_COMMENT_END1; }
            else {
                hl_req_error(r, 4, -1, str("unexpected \"", [ch], "\" symbol in \"", ssi_cmd_s(X), "\" SSI command"));
                state = ST_ERROR;
            }
        } else if state == ST_COMMENT_END1 || state == ST_ERROR_END1 {
            if ch == '>' {
                X.state = ST_START;
                X.pos = p + 1;
                X.looked = looked;
                X.copy_end = copy_end;
                if X.copy_start < 0 && copy_end >= 0 { X.copy_start = 0; }
                return if state == ST_COMMENT_END1 { SSI_OK } else { SSI_ERR };
            }
            if state == ST_COMMENT_END1 {
                hl_req_error(r, 4, -1, str("unexpected \"", [ch], "\" symbol in \"", ssi_cmd_s(X), "\" SSI command"));
            }
            state = ST_ERROR;
        } else if state == ST_ERROR {
            if ch == '-' { state = ST_ERROR_END0; }
        } else if state == ST_ERROR_END0 {
            state = if ch == '-' { ST_ERROR_END1 } else { ST_ERROR };
        }
        p++;
    }
    X.state = state;
    X.pos = p;
    X.looked = looked;
    X.copy_end = if state == ST_START { p } else { copy_end };
    if X.copy_start < 0 && X.copy_end >= 0 { X.copy_start = 0; }
    return SSI_AGAIN;
}

// ---- commands ----
fn ssi_cmd_id(c: const u8[:]) -> i64 {
    if c == "include" { return C_INCLUDE; }
    if c == "echo" { return C_ECHO; }
    if c == "config" { return C_CONFIG; }
    if c == "set" { return C_SET; }
    if c == "if" { return C_IF; }
    if c == "elif" { return C_ELIF; }
    if c == "else" { return C_ELSE; }
    if c == "endif" { return C_ENDIF; }
    if c == "block" { return C_BLOCK; }
    if c == "endblock" { return C_ENDBLOCK; }
    return 0;
}

// The parameter names of a command, in index order ("" ends the list); mandatory ones are marked.
fn ssi_param_index(cmd: i64, key: const u8[:]) -> i64 {
    if cmd == C_INCLUDE {
        if key == "virtual" { return 0; }
        if key == "file" { return 1; }
        if key == "wait" { return 2; }
        if key == "set" { return 3; }
        if key == "stub" { return 4; }
    } else if cmd == C_ECHO {
        if key == "var" { return 0; }
        if key == "default" { return 1; }
        if key == "encoding" { return 2; }
    } else if cmd == C_CONFIG {
        if key == "errmsg" { return 0; }
        if key == "timefmt" { return 1; }
    } else if cmd == C_SET {
        if key == "var" { return 0; }
        if key == "value" { return 1; }
    } else if cmd == C_IF || cmd == C_ELIF {
        if key == "expr" { return 0; }
    } else if cmd == C_BLOCK {
        if key == "name" { return 0; }
    }
    return -1;
}

fn ssi_mandatory(cmd: i64, out: u8[>..<]&) -> i64 {
    if cmd == C_ECHO { out.append("var"); return 0; }
    if cmd == C_SET { return -2; }
    if cmd == C_IF || cmd == C_ELIF { out.append("expr"); return 0; }
    if cmd == C_BLOCK { out.append("name"); return 0; }
    return -1;
}

// A parsed command: checks its context and parameters, then runs it. SSI_OK, SSI_AGAIN (it waits for a
// subrequest), SSI_ERR or SSI_FATAL.
fn ssi_command(r: Req&, X: SsiCtx&, out: u8[>..<]&) -> i64 {
    let cmd = ssi_cmd_id(X.cmd[..]);
    if cmd == 0 {
        if X.output {
            hl_req_error(r, 4, -1, str("invalid SSI command: \"", ssi_cmd_s(X), "\""));
            return SSI_ERR;
        }
        return SSI_OK;
    }
    let cond = if cmd == C_ELIF || cmd == C_ELSE { COND_IF } else if cmd == C_ENDIF { COND_ELSE } else { 0 };
    let is_block = cmd == C_ENDBLOCK;
    if !X.output && !is_block {
        if X.in_block {
            // the command's text goes into the block as it was
            var t: u8[>..<] = [];
            t.append("<!--#");
            t.append(X.cmd[..]);
            let n = if X.np < SSI_MAX_PARAMS + 1 { X.np } else { SSI_MAX_PARAMS + 1 };
            for i in n {
                t.push(' ');
                t.append(ssi_key(X, i));
                t.append("=\"");
                t.append(ssi_val(X, i));
                t.push('"');
            }
            t.append(" -->");
            ssi_block_add(r, t);
            return SSI_OK;
        }
        if cond == 0 { return SSI_OK; }
    }
    if cond != 0 && (X.conditional == 0 || X.conditional > cond) {
        hl_req_error(r, 4, -1, str("invalid context of SSI command: \"", ssi_cmd_s(X), "\""));
        return SSI_ERR;
    }
    if X.np > SSI_MAX_PARAMS {
        hl_req_error(r, 4, -1, str("too many SSI command parameters: \"", ssi_cmd_s(X), "\""));
        return SSI_ERR;
    }
    var P: i64[5] = [-1; 5];
    for i in X.np {
        let k = ssi_param_index(cmd, ssi_key(X, i));
        if k < 0 {
            hl_req_error(r, 4, -1, str("invalid parameter name: \"", ssi_key(X, i), "\" in \"", ssi_cmd_s(X), "\" SSI command"));
            return SSI_ERR;
        }
        if P[k] >= 0 {
            hl_req_error(r, 4, -1, str("duplicate \"", ssi_key(X, i), "\" parameter in \"", ssi_cmd_s(X), "\" SSI command"));
            return SSI_ERR;
        }
        P[k] = i;
    }
    var mname: u8[>..<] = [];
    let mi = ssi_mandatory(cmd, mname);
    if mi == 0 && P[0] < 0 {
        hl_req_error(r, 4, -1, str("mandatory \"", mname, "\" parameter is absent in \"", ssi_cmd_s(X), "\" SSI command"));
        return SSI_ERR;
    }
    if mi == -2 {
        if P[0] < 0 { hl_req_error(r, 4, -1, str("mandatory \"var\" parameter is absent in \"", ssi_cmd_s(X), "\" SSI command")); return SSI_ERR; }
        if P[1] < 0 { hl_req_error(r, 4, -1, str("mandatory \"value\" parameter is absent in \"", ssi_cmd_s(X), "\" SSI command")); return SSI_ERR; }
    }
    // a copy of the values: the commands grow hn_mem
    var vals: u8[>..<] = [];
    var vo: i64[5] = [0; 5];
    var vl: i64[5] = [-1; 5];
    for k in 5 {
        if P[k] < 0 { continue; }
        vo[k] = vals.len;
        vals.append(ssi_val(X, P[k]));
        vl[k] = vals.len - vo[k];
    }
    if cmd == C_INCLUDE {
        // flush: what was output before goes to the postpone filter before the subrequest is made
        ssi_out(r, out, false);
        return ssi_include(r, X, vals, vo, vl);
    }
    if cmd == C_ECHO { return ssi_echo(r, X, vals, vo, vl, out); }
    if cmd == C_CONFIG {
        if vl[1] >= 0 { X.timefmt = rq_add_copy(r, vals[vo[1]..vo[1] + vl[1]]); X.has_timefmt = true; }
        if vl[0] >= 0 { X.errmsg = rq_add_copy(r, vals[vo[0]..vo[0] + vl[0]]); X.has_errmsg = true; }
        return SSI_OK;
    }
    if cmd == C_SET {
        var v: u8[>..<] = [];
        let rc = ssi_eval(r, X, vals[vo[1]..vo[1] + vl[1]], 0, v);
        if rc != SSI_OK { return rc; }
        var name: u8[>..<] = [];
        for ch in vals[vo[0]..vo[0] + vl[0]] { name.push(hp_lower(ch)); }
        ssi_set_var(r, name, v);
        return SSI_OK;
    }
    if cmd == C_IF || cmd == C_ELIF { return ssi_if(r, X, cmd, vals[vo[0]..vo[0] + vl[0]]); }
    if cmd == C_ELSE {
        X.output = !X.output_chosen;
        X.conditional = COND_ELSE;
        return SSI_OK;
    }
    if cmd == C_ENDIF {
        X.output = true;
        X.output_chosen = false;
        X.conditional = 0;
        return SSI_OK;
    }
    if cmd == C_BLOCK {
        var M .= ssi_ctxs.items[ssi_mctx(r)];
        let bi = ssi_blks.alloc_index(SsiBlk {});
        var B .= ssi_blks.items[bi];
        B = SsiBlk {};
        B.name = rq_add_copy(r, vals[vo[0]..vo[0] + vl[0]]);
        if M.blk_tail >= 0 { ssi_blks.items[M.blk_tail].next = bi; } else { M.blk_head = bi; }
        M.blk_tail = bi;
        X.output = false;
        X.in_block = true;
        return SSI_OK;
    }
    // endblock
    X.output = true;
    X.in_block = false;
    return SSI_OK;
}

// Bytes for the block being defined (the last one).
fn ssi_block_add(r: Req&, t: const u8[:]) {
    let M .= ssi_ctxs.items[ssi_mctx(r)];
    if M.blk_tail < 0 { return; }
    var B .= ssi_blks.items[M.blk_tail];
    hn_grow(B.b_off, B.b_cap, B.b_len + t.len);
    hn_mem.items[B.b_off + B.b_len..B.b_off + B.b_len + t.len].move_from(t);
    B.b_len += t.len;
}

// ---- variables ----
// ngx_http_ssi_get_variable: an SSI variable or a regex capture ("0".."9"); name is lowercased.
fn ssi_get_var(r: Req&, name: const u8[:], out: u8[>..<]&) -> bool {
    let m = ssi_mctx(r);
    if m < 0 { return false; }
    let M .= ssi_ctxs.items[m];
    if name.len == 1 && name[0] >= '0' && name[0] <= '9' {
        let i = (name[0] - '0') as i64;
        if i < M.ncaps {
            let d = rq_s(r, M.cap_data);
            let a = M.caps[2 * i];
            let b = M.caps[2 * i + 1];
            if a >= 0 && b >= a && b <= d.len { out.append(d[a..b]); }
            return true;
        }
    }
    var v = M.vars;
    while v >= 0 {
        let V = ssi_vars.items[v];
        if rq_s(r, V.name) == name { out.append(rq_s(r, V.value)); return true; }
        v = V.next;
    }
    return false;
}

fn ssi_find_var(r: Req&, name: const u8[:]) -> i64 {
    let m = ssi_mctx(r);
    if m < 0 { return -1; }
    var v = ssi_ctxs.items[m].vars;
    while v >= 0 {
        if rq_s(r, ssi_vars.items[v].name) == name { return v; }
        v = ssi_vars.items[v].next;
    }
    return -1;
}

fn ssi_set_var(r: Req&, name: const u8[:], value: const u8[:]) -> i64 {
    var v = ssi_find_var(r, name);
    if v < 0 {
        let m = ssi_mctx(r);
        v = ssi_vars.alloc_index(SsiVar {});
        var V .= ssi_vars.items[v];
        V = SsiVar {};
        V.name = rq_add_copy(r, name);
        V.next = ssi_ctxs.items[m].vars;
        ssi_ctxs.items[m].vars = v;
    }
    ssi_vars.items[v].value = rq_add_copy(r, value);
    return v;
}

// ngx_http_get_variable by name (lowercased) at request time.
fn ssi_http_var(r: Req&, name: const u8[:], out: u8[>..<]&) -> bool {
    let key = hc_var_key(name);
    if key != 0 { return http_var(r, key, name, out); }
    let ui = hc_uvar_find(name);
    if ui >= 0 { return hr_uvar_get(r, ui, out); }
    let id, plen = hc_var_lookup(name);
    if id != 0 { return http_var(r, id, name[plen..], out); }
    return false;
}

fn ssi_lookup(r: Req&, name: const u8[:], out: u8[>..<]&) -> bool {
    if ssi_get_var(r, name, out) { return true; }
    return ssi_http_var(r, name, out);
}

// ngx_http_ssi_evaluate_string: SSI_OK with the value in out, or SSI_ERR.
fn ssi_eval(r: Req&, X: SsiCtx&, text: const u8[:], flags: i64, out: u8[>..<]&) -> i64 {
    var n = 0;
    for ch in text { if ch == '$' { n++; } }
    let uri = rq_s(r, r.uri);
    var prefix = 0;
    if n == 0 {
        if (flags & SSI_ADD_PREFIX) != 0 && (text.len == 0 || text[0] != '/') {
            prefix = uri.len;
            while prefix > 0 && uri[prefix - 1] != '/' { prefix--; }
            out.append(uri[..prefix]);
        }
        var quoted = false;
        for ch in text {
            if !quoted {
                if ch == 92 { quoted = true; continue; }
            } else {
                quoted = false;
                if ch != 92 && ch != 39 && ch != '"' && ch != '$' { out.push(92); }
            }
            out.push(ch);
        }
        return SSI_OK;
    }
    var parts: u8[>..<] = [];
    var first_nonempty: i64 = -1;     // first byte of the first non-empty part
    var i = 0;
    while i < text.len {
        let at = parts.len;
        if text[i] == '$' {
            i++;
            if i == text.len {
                hl_req_error(r, 4, -1, str("invalid variable name in \"", text, "\""));
                return SSI_ERR;
            }
            var bracket = false;
            if text[i] == '{' {
                bracket = true;
                i++;
                if i == text.len {
                    hl_req_error(r, 4, -1, str("invalid variable name in \"", text, "\""));
                    return SSI_ERR;
                }
            }
            let vs = i;
            while i < text.len {
                let ch = text[i];
                if ch == '}' && bracket { bracket = false; i++; break; }
                if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' { i++; continue; }
                break;
            }
            let ve = if text[i - 1] == '}' && i - 1 >= vs && i > vs { i - 1 } else { i };
            if bracket {
                hl_req_error(r, 4, -1, str("the closing bracket in \"", text[vs..i], "\" variable is missing"));
                return SSI_ERR;
            }
            if ve == vs {
                hl_req_error(r, 4, -1, str("invalid variable name in \"", text, "\""));
                return SSI_ERR;
            }
            var name: u8[>..<] = [];
            for ch in text[vs..ve] { name.push(hp_lower(ch)); }
            if !ssi_lookup(r, name, parts) { continue; }
        } else {
            var quoted = false;
            while i < text.len {
                let ch = text[i];
                if !quoted {
                    if ch == 92 { quoted = true; i++; continue; }
                    if ch == '$' { break; }
                } else {
                    quoted = false;
                    if ch != 92 && ch != 39 && ch != '"' && ch != '$' { parts.push(92); }
                }
                parts.push(ch);
                i++;
            }
        }
        if first_nonempty < 0 && parts.len > at { first_nonempty = at; }
    }
    if (flags & SSI_ADD_PREFIX) != 0 && first_nonempty >= 0 && parts[first_nonempty] != '/' {
        prefix = uri.len;
        while prefix > 0 && uri[prefix - 1] != '/' { prefix--; }
        out.append(uri[..prefix]);
    }
    out.append(parts);
    return SSI_OK;
}

// ---- include ----
fn ssi_include(r: Req&, X: SsiCtx&, vals: const u8[:], vo: i64[5], vl: i64[5]) -> i64 {
    let has_uri = vl[0] >= 0;
    let has_file = vl[1] >= 0;
    let has_wait = vl[2] >= 0;
    let has_set = vl[3] >= 0;
    let has_stub = vl[4] >= 0;
    if has_uri && has_file {
        hl_req_error(r, 4, -1, str("inclusion may be either virtual=\"", vals[vo[0]..vo[0] + vl[0]], "\" or file=\"", vals[vo[1]..vo[1] + vl[1]], "\""));
        return SSI_ERR;
    }
    if !has_uri && !has_file {
        hl_req_error(r, 4, -1, "no parameter in \"include\" SSI command");
        return SSI_ERR;
    }
    if has_set && has_stub {
        hl_req_error(r, 4, -1, "\"set\" and \"stub\" cannot be used together in \"include\" SSI command");
        return SSI_ERR;
    }
    var waited = false;
    if has_wait {
        let w = vals[vo[2]..vo[2] + vl[2]];
        if !has_uri {
            hl_req_error(r, 4, -1, str("\"wait\" cannot be used with file=\"", vals[vo[1]..vo[1] + vl[1]], "\""));
            return SSI_ERR;
        }
        if w.len == 2 && hp_ieq(w, "no") { waited = false; }
        else if w.len == 3 && hp_ieq(w, "yes") { waited = true; }
        else {
            hl_req_error(r, 4, -1, str("invalid value \"", w, "\" in the \"wait\" parameter"));
            return SSI_ERR;
        }
    }
    let k = if has_uri { 0 } else { 1 };
    if !has_uri { waited = true; }
    var ev: u8[>..<] = [];
    let rc = ssi_eval(r, X, vals[vo[k]..vo[k] + vl[k]], SSI_ADD_PREFIX, ev);
    if rc != SSI_OK { return rc; }
    var u: u8[>..<] = [];
    var args: u8[>..<] = [];
    if !hx_parse_unsafe_uri(r, ev, u, args) { return SSI_ERR; }
    var ps = SP_NONE;
    var data: i64 = -1;
    if has_stub {
        let stub = vals[vo[4]..vo[4] + vl[4]];
        let m = ssi_mctx(r);
        var b = ssi_ctxs.items[m].blk_head;
        while b >= 0 {
            if rq_s(r, ssi_blks.items[b].name) == stub { break; }
            b = ssi_blks.items[b].next;
        }
        if b < 0 {
            hl_req_error(r, 4, -1, str("\"stub\"=\"", stub, "\" for \"include\" not found"));
            return SSI_ERR;
        }
        ssi_blks.items[b].count++;
        ps = SP_SSI_STUB;
        data = b;
    }
    var flags = if waited { SRF_WAITED } else { 0 };
    if has_set {
        var name: u8[>..<] = [];
        for ch in vals[vo[3]..vo[3] + vl[3]] { name.push(hp_lower(ch)); }
        var v = ssi_find_var(r, name);
        if v < 0 { v = ssi_set_var(r, name, ""); }
        ps = SP_SSI_SET;
        data = v;
        flags |= SRF_IN_MEMORY | SRF_WAITED;
    }
    let s = sr_create(r, u, args, flags, ps, data);
    if s < 0 { return SSI_ERR; }
    if !waited && !has_set { return SSI_OK; }
    if X.wait < 0 {
        X.wait = s;
        return SSI_AGAIN;
    }
    hl_req_error(r, 4, -1, "can only wait for one subrequest at a time");
    return SSI_OK;
}

// post_subrequest handlers of include (s swapped in).
fn ssi_ps(idx: i64, s: i64, rc: i64) -> i64 {
    var r .= cq(hn_conns.items[idx]);
    let ps = sr_pool.items[s].ps;
    let data = sr_pool.items[s].ps_data;
    if ps == SP_SSI_SET {
        // ngx_http_ssi_set_variable
        if r.o_status < 300 && sr_pool.items[s].mo_lim >= 0 {
            var t: u8[>..<] = [];
            t.append(sr_mem(s));
            ssi_vars.items[data].value = rq_add_copy(r, t);
        }
        return rc;
    }
    if ps == SP_SSI_STUB {
        // ngx_http_ssi_stub_output: the block replaces a subrequest that gave no output
        if rc == RC_ERROR || hn_conns.items[idx].err || sr_pool.items[s].out_any { return rc; }
        var t: u8[>..<] = [];
        let B = ssi_blks.items[data];
        t.append(hn_mem.items[B.b_off..B.b_off + B.b_len]);
        if !r.header_sent {
            let ct = sr_r(sr_pool.items[s].parent).o_ctype;
            var q .= cq(hn_conns.items[idx]);
            q.o_ctype = ct;
            ho_send_header(q);
        }
        sr_bf_body(cq(hn_conns.items[idx]), t, false, sr_ebuf);
        return 0;
    }
    return rc;
}

// ---- echo ----
let SSI_ESC_HTML: u32[8] = [0xffffffff, 0x500000ad, 0x50000000, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];

fn ssi_echo(r: Req&, X: SsiCtx&, vals: const u8[:], vo: i64[5], vl: i64[5], out: u8[>..<]&) -> i64 {
    var name: u8[>..<] = [];
    for ch in vals[vo[0]..vo[0] + vl[0]] { name.push(hp_lower(ch)); }
    var value: u8[>..<] = [];
    var found = ssi_lookup(r, name, value);
    if !found {
        if vl[1] < 0 { value.append("(none)"); }
        else {
            if vl[1] == 0 { return SSI_OK; }
            value.append(vals[vo[1]..vo[1] + vl[1]]);
        }
    } else if value.len == 0 { return SSI_OK; }
    if vl[2] >= 0 {
        let e = vals[vo[2]..vo[2] + vl[2]];
        if e == "none" { X.encoding = ENC_NONE; }
        else if e == "url" { X.encoding = ENC_URL; }
        else if e == "entity" { X.encoding = ENC_ENTITY; }
        else { hl_req_error(r, 4, -1, str("unknown encoding \"", e, "\" in the \"echo\" command")); }
    }
    if X.encoding == ENC_URL {
        let hex = "0123456789ABCDEF";
        for ch in value {
            if (SSI_ESC_HTML[ch >> 5] & ((1 as u32) << (ch & 31))) != 0 { out.push('%'); out.push(hex[ch >> 4]); out.push(hex[ch & 15]); }
            else { out.push(ch); }
        }
    } else if X.encoding == ENC_ENTITY {
        for ch in value {
            if ch == '<' { out.append("&lt;"); }
            else if ch == '>' { out.append("&gt;"); }
            else if ch == '&' { out.append("&amp;"); }
            else if ch == '"' { out.append("&quot;"); }
            else { out.push(ch); }
        }
    } else {
        out.append(value);
    }
    return SSI_OK;
}

// ---- if ----
fn ssi_if(r: Req&, X: SsiCtx&, cmd: i64, expr0: const u8[:]) -> i64 {
    if cmd == C_IF && X.conditional != 0 {
        hl_req_error(r, 4, -1, "the \"if\" command inside the \"if\" command");
        return SSI_ERR;
    }
    if X.output_chosen { X.output = false; return SSI_OK; }
    var expr: u8[>..<] = [];
    expr.append(expr0);
    var p = 0;
    let last0 = expr.len;
    while p < last0 {
        let ch = expr[p];
        if ch >= 'A' && ch <= 'Z' { expr[p] = ch | 0x20; p++; continue; }
        if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '$' || ch == '{' || ch == '}' || ch == '_' || ch == '"' || ch == 39 { p++; continue; }
        break;
    }
    var left: u8[>..<] = [];
    let lend = p;
    while p < last0 && expr[p] == ' ' { p++; }
    let lrc = ssi_eval(r, X, expr[..lend], 0, left);
    if lrc != SSI_OK { return lrc; }
    if p == last0 {
        if left.len > 0 { X.output = true; X.output_chosen = true; } else { X.output = false; }
        X.conditional = COND_IF;
        return SSI_OK;
    }
    var negative = false;
    if p < last0 && expr[p] == '=' { p++; }
    else if p + 1 < last0 && expr[p] == '!' && expr[p + 1] == '=' { negative = true; p += 2; }
    else {
        hl_req_error(r, 4, -1, str("invalid expression in \"", expr0, "\""));
        return SSI_ERR;
    }
    while p < last0 && expr[p] == ' ' { p++; }
    var last = last0;
    var noregex = true;
    if p < last - 1 && expr[p] == '/' {
        if expr[last - 1] != '/' {
            hl_req_error(r, 4, -1, str("invalid expression in \"", expr0, "\""));
            return SSI_ERR;
        }
        noregex = false;
        last--;
        p++;
    } else if p < last - 1 && expr[p] == 92 && expr[p + 1] == '/' {
        p++;
    }
    var right: u8[>..<] = [];
    let rrc = ssi_eval(r, X, expr[p..last], 0, right);
    if rrc != SSI_OK { return rrc; }
    var rc: i64 = 0;
    if noregex {
        rc = if left[..] == right[..] { 0 } else { -1 };
    } else {
        rc = ssi_regex(r, right, left);
        if rc == SSI_ERR { return rc; }
    }
    if (rc == 0 && !negative) || (rc != 0 && negative) { X.output = true; X.output_chosen = true; } else { X.output = false; }
    X.conditional = COND_IF;
    return SSI_OK;
}

// ngx_http_ssi_regex_match: 0 match (captures and named captures set), -1 no match, SSI_ERR.
fn ssi_regex(r: Req&, pat: const u8[:], subj: const u8[:]) -> i64 {
    if pat.len > 4096 {
        hl_req_error(r, 4, -1, "SSI regex pattern too long");
        return SSI_ERR;
    }
    var err: u8[>..] = [];
    var off: i64 = 0;
    var nc: i32 = 0;
    let h = hre_compile_nojit(pat, 0, err, off, nc);
    if h == 0 {
        if off >= pat.len { hl_req_error(r, 4, -1, str("pcre2_compile() failed: ", err, " in \"", pat, "\"")); }
        else { hl_req_error(r, 4, -1, str("pcre2_compile() failed: ", err, " in \"", pat, "\" at \"", pat[off..], "\"")); }
        return SSI_ERR;
    }
    var ov: i32[32] = [-1; 32];
    let rc = re_match(h, subj, ov[..]) as i64;
    if rc == -1 { hio_re_free(h); return -1; }
    if rc < 0 {
        hl_req_error(r, 2, -1, str("pcre2_match() failed: ", rc, " on \"", subj, "\" using \"", pat, "\""));
        hio_re_free(h);
        return SSI_ERR;
    }
    let m = ssi_mctx(r);
    let cap = rq_add_copy(r, subj);
    var M .= ssi_ctxs.items[m];
    M.ncaps = if rc > 16 { 16 } else { rc };
    for k in 32 { M.caps[k] = ov[k] as i64; }
    M.cap_data = cap;
    var tab: u8[>..] = [];
    let cnt = hr_re_names(h, tab);
    var tp = 0;
    for _ in (if cnt > 0 { cnt } else { 0 }) {
        let group = ((tab[tp] as i64) << 8) + tab[tp + 1];
        var e = tp + 2;
        while tab[e] != 0 { e++; }
        var name: u8[>..<] = [];
        for ch in tab[tp + 2..e] { name.push(hp_lower(ch)); }
        tp = e + 1;
        var v: u8[>..<] = [];
        if 2 * group + 1 < 32 && ov[2 * group] >= 0 {
            let a = ov[2 * group] as i64;
            let b = ov[2 * group + 1] as i64;
            v.append(subj[a..b]);
        }
        ssi_set_var(r, name, v);
    }
    hio_re_free(h);
    return 0;
}

// ---- $date_local, $date_gmt ----
fn ssi_date_var(r: Req&, gmt: bool, out: u8[>..<]&) {
    var fmt: u8[>..<] = [];
    if r.ssi_ctx >= 0 && ssi_ctxs.items[r.ssi_ctx].has_timefmt { fmt.append(rq_s(r, ssi_ctxs.items[r.ssi_ctx].timefmt)); }
    else { fmt.append(SSI_TIMEFMT); }
    if fmt.len == 2 && fmt[0] == '%' && fmt[1] == 's' { format(out, ht_sec); return; }
    var t: u8[>..] = [];
    hio_strftime(fmt, ht_sec, if gmt { 1 } else { 0 }, t);
    out.append(t);
}

// Input bytes waiting in r's SSI context.
fn ssi_pending(r: Req&) -> i64 {
    if r.ssi_ctx < 0 { return 0; }
    return ssi_ctxs.items[r.ssi_ctx].i_len;
}
