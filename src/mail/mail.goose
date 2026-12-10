// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The mail proxy (src/mail of NGINX): sessions on mail{} listeners, the IMAP/POP3/SMTP authentication state
// machines, the auth_http client and the proxy to the backend. Sessions have their own records (ml_pool) and
// event handlers; they share the worker's epoll set, clock and the hn_mem byte store. Handlers are named by
// small integers and dispatched by match (ml_client_read ...), as NGINX swaps rev->handler / wev->handler.
import std;
import slot_pool;
import core.sys;
import core.hash;
import tls.tio;
import core.coreconf;
import core.errlog;
import http.hsys;
import http.htime;
import http.hstate;
import http.hlog;
import http.haccess;
import conf.inet;
import conf.values;
import conf.http_conf;
import conf.mail_conf;
import upstream.upeer;
import upstream.uengine;
import mail.mtls;
import upstream.uresolver;

extern fn hio_recv_peek(fd: i32, dst: u8[:]) -> i64;

let TOK_MAIL: u64 = 0x8000000000000000;      // bit 63; the listen and signal tokens (high word 0xFFFFFFFx) are tested first
let TOK_MAIL_UP: u64 = 0x0800000000000000;

let ML_OK = 0;
let ML_ERROR = -1;
let ML_AGAIN = -2;
let ML_DONE = -4;
let ML_INVALID = 20;       // NGX_MAIL_PARSE_INVALID_COMMAND
let ML_IMAP_NEXT = 6;

// auth methods (NGX_MAIL_AUTH_*)
let AM_PLAIN = 0;
let AM_LOGIN = 1;
let AM_LOGIN_USERNAME = 2;
let AM_APOP = 3;
let AM_CRAM_MD5 = 4;
let AM_EXTERNAL = 5;
let AM_NONE = 6;
let AM_NAMES = ["plain", "plain", "plain", "apop", "cram-md5", "external", "none"];

// commands
let C_USER = 1; let C_PASS = 2; let C_APOP = 3; let C_QUIT = 4; let C_CAPA = 5; let C_AUTH = 6; let C_NOOP = 7;
let C_LOGIN = 8; let C_LOGOUT = 9; let C_CAPABILITY = 10; let C_AUTHENTICATE = 11;
let C_HELO = 12; let C_EHLO = 13; let C_MAIL = 14; let C_RSET = 15; let C_RCPT = 16; let C_VRFY = 17; let C_EXPN = 18;
let C_HELP = 19;
let C_STARTTLS = 20;

// mail_state: pop3
let P3_START = 0; let P3_USER = 1; let P3_PASSWD = 2; let P3_LOGIN_USERNAME = 3; let P3_LOGIN_PASSWORD = 4;
let P3_PLAIN = 5; let P3_CRAM = 6; let P3_EXTERNAL = 7;
// imap
let IM_START = 0; let IM_LOGIN_USERNAME = 1; let IM_LOGIN_PASSWORD = 2; let IM_PLAIN = 3; let IM_CRAM = 4;
let IM_EXTERNAL = 5; let IM_LOGIN = 6; let IM_USER = 7; let IM_PASSWD = 8;
// smtp
let SM_START = 0; let SM_LOGIN_USERNAME = 1; let SM_LOGIN_PASSWORD = 2; let SM_PLAIN = 3; let SM_CRAM = 4;
let SM_EXTERNAL = 5; let SM_HELO = 6; let SM_HELO_XCLIENT = 7; let SM_HELO_AUTH = 8; let SM_HELO_FROM = 9;
let SM_XCLIENT = 10; let SM_XCLIENT_FROM = 11; let SM_XCLIENT_HELO = 12; let SM_XCLIENT_AUTH = 13; let SM_FROM = 14;
let SM_TO = 15;

// handlers
let RH_BLOCK = 0; let RH_PP = 1; let RH_INIT = 2; let RH_AUTH = 3; let RH_DELAY = 4; let RH_SLEEP = 5; let RH_PROXY = 6;
let WH_BLOCK = 0; let WH_SEND = 1; let WH_PROXY = 2;
let URH_NONE = 0; let URH_AH = 1; let URH_PAUTH = 2; let URH_PROXY = 3;
let UWH_NONE = 0; let UWH_AH = 1; let UWH_PWRITE = 2; let UWH_PROXY = 3;

// c->log->action
let ML_ACTIONS = ["", "sending client greeting line", "reading PROXY protocol", "in auth state", "in http auth state",
    "connecting to upstream", "reading response from upstream", "sending user name to upstream",
    "sending password to upstream", "sending LOGIN command to upstream", "sending HELO/EHLO to upstream",
    "sending XCLIENT to upstream", "sending client HELO/EHLO to upstream", "sending AUTH to upstream",
    "sending MAIL FROM to upstream", "sending RCPT TO to upstream", "sending PROXY protocol header to upstream",
    "proxying", "proxying and reading from upstream", "proxying and sending to client",
    "proxying and reading from client", "proxying and sending to upstream", "in delay pipelining state", "SSL handshaking",
    "in starttls state", "in resolving client address", "in resolving client hostname"];
let A_NONE = 0; let A_GREETING = 1; let A_PP = 2; let A_AUTH = 3; let A_HTTP = 4; let A_CONNECT = 5; let A_READ_UP = 6;
let A_SEND_USER = 7; let A_SEND_PASS = 8; let A_SEND_LOGIN = 9; let A_SEND_HELO = 10; let A_SEND_XCLIENT = 11;
let A_SEND_CHELO = 12; let A_SEND_AUTH = 13; let A_SEND_FROM = 14; let A_SEND_TO = 15; let A_SEND_PP = 16;
let A_PROXY = 17; let A_PROXY_RU = 18; let A_PROXY_SC = 19; let A_PROXY_RC = 20; let A_PROXY_SU = 21; let A_DELAY = 22;

struct MS { off: i64 = 0, len: i64 = 0 }

struct MSess {
    live: bool = false, gen: u32 = 0, idx: i64 = 0,
    fd: i32 = -1, ufd: i32 = -1,
    srv: i64 = 0, ls: i64 = 0, number: i64 = 0, proto: i64 = 0,
    pfam: i64 = 4, peer: u32 = 0, peer6: u8[16] = [0; 16], peer_port: i64 = 0, addr: u8[..64] = [],
    lfam: i64 = 0, laddr: u32 = 0, laddr6: u8[16] = [0; 16], lport: i64 = 0,
    rh: i64 = 0, wh: i64 = 0, urh: i64 = 0, uwh: i64 = 0,
    rready: bool = false, urready: bool = false, c_eof: bool = false, u_eof: bool = false,
    tm: i64[4] = [0; 4],                                  // timers: client read, client write, upstream read, upstream write
    cb_off: i64 = 0, cb_cap: i64 = 0, cb_size: i64 = 0, cb_pos: i64 = 0, cb_last: i64 = 0,    // s->buffer
    xb_off: i64 = 0, xb_cap: i64 = 0, xb_size: i64 = 0, xb_pos: i64 = 0, xb_last: i64 = 0,    // auth_http response, then s->proxy->buffer
    ob_off: i64 = 0, ob_cap: i64 = 0, ob_pos: i64 = 0, ob_len: i64 = 0,                        // s->out
    rq_off: i64 = 0, rq_cap: i64 = 0, rq_pos: i64 = 0, rq_len: i64 = 0,                        // auth_http request
    tb_off: i64 = 0, tb_cap: i64 = 0, tb_len: i64 = 0,                                         // session strings (the pool)
    login: MS = MS {}, passwd: MS = MS {}, has_passwd: bool = false, salt: MS = MS {}, has_salt: bool = false,
    helo: MS = MS {}, from: MS = MS {}, to: MS = MS {}, host: i64 = 0, hostname: MS = MS {},   // host: 0 none, 1 [UNAVAILABLE], 2 [TEMPUNAVAIL], 3 hostname (resolved)
    rs_ctx: i64 = -1, rs_name: bool = false,          // the resolver wait (smtp: the client address, then its name)
    tag_off: i64 = 0, tag_len: i64 = 0,
    args: MS[16] = [MS {}; 16], nargs: i64 = 0, cmd_off: i64 = 0, cmd_len: i64 = 0,
    arg_start: i64 = 0, cmd_start: i64 = 0, tag_start: i64 = 0, literal_len: i64 = 0,
    pstate: i64 = 0, mail_state: i64 = 0, command: i64 = 0, auth_method: i64 = 0, errors: i64 = 0, login_attempt: i64 = 0,
    quit: bool = false, blocked: bool = false, esmtp: bool = false, auth_wait: bool = false,
    quoted: bool = false, backslash: bool = false, no_sync_literal: bool = false,
    action: i64 = 0, in_session: bool = false, has_proxy: bool = false, px_pp: bool = false, upname: MS = MS {},
    // auth_http response parsing
    ah_status_done: bool = false, ah_state: i64 = 0, hn_s: i64 = 0, hn_e: i64 = 0, hv_s: i64 = 0, hv_e: i64 = 0,
    ah_errmsg: MS = MS {}, ah_err: MS = MS {}, ah_has_err: bool = false, ah_addr: MS = MS {}, ah_port: MS = MS {},
    ah_errcode: MS = MS {}, ah_sleep: i64 = 0,
    // PROXY protocol header received from the client
    pp_have: bool = false, pp_src: MS = MS {}, pp_dst: MS = MS {}, pp_sport: i64 = 0, pp_dport: i64 = 0,
    // TLS (mail/mtls.goose): the connection, the configuration it started with, it came by STARTTLS
    ssl: u64 = 0, ssl_t0: i64 = -1, starttls: bool = false, ssl_quiet: bool = false, ssl_ocspw: bool = false,
}

var ml_pool = slot_pool<MSess> {};
var ml_gen: u32 = 0;
var ml_live: i64 = 0;
var ml_ep: i32 = -1;

struct MTimer { when: i64, idx: i64, gen: u32, kind: i64 }
var ml_th: MTimer[>..<] = [];
struct MPost { idx: i64, gen: u32, kind: i64 }      // kind: 0 client read, 2 upstream read, 3 upstream write
var ml_posted: MPost[>..<] = [];

// ---- timers ----
fn ml_timer(s: MSess&, kind: i64, ms: i64) {
    let when = ht_mono + ms;
    s.tm[kind] = when;
    heap_push(ml_th, MTimer { when: when, idx: s.idx, gen: s.gen, kind: kind }) { a, b => a.when < b.when };
}
fn ml_untimer(s: MSess&, kind: i64) { s.tm[kind] = 0; }

fn ml_timer_wait(t0: i32) -> i32 {
    if ml_posted.len > 0 { return 0; }
    if ml_th.len == 0 { return t0; }
    let d = ml_th[0].when - ht_mono;
    if d < t0 { return if d < 0 { 0 } else { d as i32 }; }
    return t0;
}

fn ml_post(s: MSess&, kind: i64) { ml_posted.push(MPost { idx: s.idx, gen: s.gen, kind: kind }); }

// ---- session strings ----
fn ms_get(s: MSess&, m: MS) -> u8[:] { return hn_mem.items[s.tb_off + m.off..s.tb_off + m.off + m.len]; }
// t must not be a slice of hn_mem (the store may move).
fn ms_put(s: MSess&, t: const u8[:]) -> MS {
    let at = s.tb_len;
    hn_grow(s.tb_off, s.tb_cap, at + t.len + 1);
    hn_mem.items[s.tb_off + at..s.tb_off + at + t.len].move_from(t);
    s.tb_len = at + t.len;
    return MS { off: at, len: t.len };
}
fn ml_cb(s: MSess&) -> u8[:] { return hn_mem.items[s.cb_off..s.cb_off + s.cb_size]; }
fn ml_xb(s: MSess&) -> u8[:] { return hn_mem.items[s.xb_off..s.xb_off + s.xb_size]; }
fn ml_arg(s: MSess&, i: i64) -> u8[:] { return hn_mem.items[s.cb_off + s.args[i].off..s.cb_off + s.args[i].off + s.args[i].len]; }

// s->out = t (t is not a slice of hn_mem).
fn ml_out(s: MSess&, t: const u8[:]) {
    hn_grow(s.ob_off, s.ob_cap, t.len + 1);
    hn_mem.items[s.ob_off..s.ob_off + t.len].move_from(t);
    s.ob_pos = 0;
    s.ob_len = t.len;
}

fn ml_host(s: MSess&) -> u8[:] {
    if s.host == 3 { return ms_get(s, s.hostname); }
    return if s.host == 1 { "[UNAVAILABLE]" } else if s.host == 2 { "[TEMPUNAVAIL]" } else { "" };
}

// ---- log ----
fn ml_log(s: MSess&, level: i64, err: i64, msg: const u8[:]) {
    let head = ml_srvs[s.srv].errlog;
    if !hl_chain_wants(head, level) { return; }
    hl_prefix(level, s.number);
    hl_line.append(msg);
    hl_errno(err);
    if s.in_session {
        if s.action > 0 { format(hl_line, " while ", ML_ACTIONS[s.action]); }
        format(hl_line, ", client: ", s.addr, ", server: ", hs(ml_listens[s.ls].text));
        if s.login.len > 0 {
            var l: u8[>..] = [];
            l.append(ms_get(s, s.login));
            format(hl_line, ", login: \"", l, "\"");
        }
        if s.has_proxy {
            var u: u8[>..] = [];
            u.append(ms_get(s, s.upname));
            format(hl_line, ", upstream: ", u);
        }
    }
    hl_cap(2047);
    hl_line.push(10);
    hl_write_chain(head, level, hl_line);
}

// ---- socket I/O: bytes, 0 at EOF (recv), ML_AGAIN or ML_ERROR ----
fn ml_recv(fd: i32, dst: u8[:]) -> i64 {
    let n = io_read(fd, dst);
    if n >= 0 { return n; }
    return if -n == E_AGAIN { ML_AGAIN } else { ML_ERROR };
}
fn ml_write(fd: i32, src: const u8[:]) -> i64 {
    let n = io_write(fd, src);
    if n >= 0 { return n; }
    return if -n == E_AGAIN { ML_AGAIN } else { ML_ERROR };
}

// ---- closing ----
fn ml_close_up(s: MSess&) {
    if s.ufd >= 0 { io_close(s.ufd); s.ufd = -1; }
    s.tm[2] = 0; s.tm[3] = 0;
    s.urh = URH_NONE; s.uwh = UWH_NONE;
    s.urready = false;
}

// ngx_mail_close_connection
fn ml_close(s: MSess&) {
    if !s.live { return; }
    if s.rs_ctx >= 0 { rs_name_done(s.rs_ctx); s.rs_ctx = -1; }
    ml_close_up(s);
    mt_close(s);
    io_close(s.fd);
    s.fd = -1;
    hn_free_run(s.cb_off, s.cb_cap);
    hn_free_run(s.xb_off, s.xb_cap);
    hn_free_run(s.ob_off, s.ob_cap);
    hn_free_run(s.rq_off, s.rq_cap);
    hn_free_run(s.tb_off, s.tb_cap);
    s.live = false;
    s.gen = (s.gen + 1) & 0x07ffffff;
    ml_live--;
    ml_pool.free(s.idx);
}

fn ml_timed_out(s: MSess&) {
    ml_log(s, 7, 110, "client timed out");
    ml_close(s);
}

// ngx_mail_send
fn ml_send(s: MSess&, timedout: bool) {
    if timedout { ml_timed_out(s); return; }
    if s.ob_len == 0 { return; }
    let n = ml_wr(s, s.fd, hn_mem.items[s.ob_off + s.ob_pos..s.ob_off + s.ob_pos + s.ob_len]);
    if n > 0 {
        s.ob_pos += n;
        s.ob_len -= n;
        if s.ob_len == 0 {
            ml_untimer(s, 1);
            if s.quit { ml_close(s); return; }
            if s.blocked { ml_post(s, 0); }
            return;
        }
    } else if n == ML_ERROR { ml_close(s); return; }
    ml_timer(s, 1, ml_srvs[s.srv].timeout);
    if s.quit { s.rh = RH_BLOCK; s.wh = WH_SEND; }
}

// ngx_mail_session_internal_server_error
fn ml_ise(s: MSess&) {
    ml_out(s, if s.proto == MP_IMAP { "* BAD internal server error\r\n" } else if s.proto == MP_POP3 { "-ERR internal server error\r\n" }
              else { "451 4.3.2 Internal server error\r\n" });
    s.quit = true;
    ml_send(s, false);
}

// ---- parsers (ngx_mail_parse.c); positions are offsets in the client buffer ----
fn ml_upper(c: u8) -> u8 { return if c >= 'a' && c <= 'z' { c - 32 } else { c }; }
fn ml_alpha(c: u8) -> bool { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
fn ml_word_is(b: const u8[:], w: const u8[:]) -> bool {
    if b.len != w.len { return false; }
    for c, i in b { if ml_upper(c) != w[i] { return false; } }
    return true;
}
fn ml_push_arg(s: MSess&, from: i64, to: i64) -> bool {
    if s.nargs >= 16 { return false; }
    s.args[s.nargs] = MS { off: from, len: to - from };
    s.nargs++;
    return true;
}

// The tail of an invalid command: skipped up to LF. imap: detect a non-synchronizing literal at the line end.
fn ml_parse_invalid(s: MSess&, p0: i64, imap: bool) -> i64 {
    let b = ml_cb(s);
    s.pstate = 2;
    if imap { s.quoted = false; s.backslash = false; s.no_sync_literal = false; s.literal_len = 0; }
    var p = p0;
    while p < s.cb_last {
        if b[p] == 10 {
            s.pstate = 0;
            s.cb_pos = p + 1;
            if imap && p > 4 {
                var q = p - 1;
                if b[q] == 13 { q--; }
                if q >= 1 && b[q] == '}' && b[q - 1] == '+' { s.quit = true; }
            }
            return ML_INVALID;
        }
        p++;
    }
    s.cb_pos = p;
    return ML_AGAIN;
}

// POP3 and SMTP share the grammar: states 0 start, 1 command, 2 invalid, 3 spaces before argument, 4 argument,
// 5 almost done.
fn ml_line_parse(s: MSess&, smtp: bool) -> i64 {
    let b = ml_cb(s);
    var state = s.pstate;
    var p = s.cb_pos;
    var done = false;
    while p < s.cb_last {
        let ch = b[p];
        if state == 0 { s.cmd_start = p; state = 1; }
        if state == 1 {
            if ch == ' ' || ch == 13 || ch == 10 {
                let w = b[s.cmd_start..p];
                var cmd = 0;
                if smtp {
                    if ml_word_is(w, "HELO") { cmd = C_HELO; } else if ml_word_is(w, "EHLO") { cmd = C_EHLO; }
                    else if ml_word_is(w, "QUIT") { cmd = C_QUIT; } else if ml_word_is(w, "AUTH") { cmd = C_AUTH; }
                    else if ml_word_is(w, "NOOP") { cmd = C_NOOP; } else if ml_word_is(w, "MAIL") { cmd = C_MAIL; }
                    else if ml_word_is(w, "RSET") { cmd = C_RSET; } else if ml_word_is(w, "RCPT") { cmd = C_RCPT; }
                    else if ml_word_is(w, "VRFY") { cmd = C_VRFY; } else if ml_word_is(w, "EXPN") { cmd = C_EXPN; }
                    else if ml_word_is(w, "HELP") { cmd = C_HELP; } else if ml_word_is(w, "STARTTLS") { cmd = C_STARTTLS; }
                } else {
                    if ml_word_is(w, "USER") { cmd = C_USER; } else if ml_word_is(w, "PASS") { cmd = C_PASS; }
                    else if ml_word_is(w, "APOP") { cmd = C_APOP; } else if ml_word_is(w, "QUIT") { cmd = C_QUIT; }
                    else if ml_word_is(w, "CAPA") { cmd = C_CAPA; } else if ml_word_is(w, "AUTH") { cmd = C_AUTH; }
                    else if ml_word_is(w, "NOOP") { cmd = C_NOOP; } else if ml_word_is(w, "STLS") { cmd = C_STARTTLS; }
                }
                if cmd == 0 { return ml_parse_invalid(s, p, false); }
                s.command = cmd;
                s.cmd_off = s.cmd_start;
                s.cmd_len = p - s.cmd_start;
                if ch == ' ' { state = 3; } else if ch == 13 { state = 5; } else { done = true; break; }
            } else if !ml_alpha(ch) { return ml_parse_invalid(s, p, false); }
        } else if state == 2 {
            return ml_parse_invalid(s, p, false);
        } else if state == 3 {
            if ch == ' ' { }
            else if ch == 13 { state = 5; }
            else if ch == 10 { done = true; break; }
            else {
                if s.nargs <= (if smtp { 10 } else { 2 }) { state = 4; s.arg_start = p; }
                else { return ml_parse_invalid(s, p, false); }
            }
        } else if state == 4 {
            // a space is part of a POP3 user name or password
            let keep = ch == ' ' && !smtp && (s.command == C_USER || s.command == C_PASS);
            if (ch == ' ' && !keep) || ch == 13 || ch == 10 {
                if !ml_push_arg(s, s.arg_start, p) { return ml_parse_invalid(s, p, false); }
                if ch == ' ' { state = 3; } else if ch == 13 { state = 5; } else { done = true; break; }
            }
        } else if state == 5 {
            if ch == 10 { done = true; break; }
            return ml_parse_invalid(s, p, false);
        }
        p++;
    }
    if !done {
        s.cb_pos = p;
        s.pstate = state;
        return ML_AGAIN;
    }
    s.cb_pos = p + 1;
    s.pstate = if s.command != C_AUTH { 0 } else { 4 };
    return ML_OK;
}

// IMAP: 0 start, 1 tag, 2 invalid, 3 spaces before command, 4 command, 5 spaces before argument, 6 argument,
// 7 backslash, 8 literal, 9 no-sync literal argument, 10 start literal argument, 11 literal argument,
// 12 end literal argument, 13 almost done.
fn ml_imap_parse(s: MSess&) -> i64 {
    let b = ml_cb(s);
    var state = s.pstate;
    var p = s.cb_pos;
    var done = false;
    while p < s.cb_last {
        let ch = b[p];
        if state == 0 { s.tag_start = p; state = 1; }
        if state == 1 {
            if ch == ' ' { s.tag_len = p - s.tag_start + 1; s.tag_off = s.tag_start; state = 3; }
            else if ch == 13 || ch == 10 { return ml_parse_invalid(s, p, true); }
            else {
                if !ml_alpha(ch) && (ch < '0' || ch > '9') && ch != '-' && ch != '.' && ch != '_' { return ml_parse_invalid(s, p, true); }
                if p - s.tag_start > 31 { return ml_parse_invalid(s, p, true); }
            }
        } else if state == 2 {
            return ml_parse_invalid(s, p, true);
        } else if state == 3 {
            if ch == ' ' { }
            else if ch == 13 || ch == 10 { return ml_parse_invalid(s, p, true); }
            else { s.cmd_start = p; state = 4; }
        } else if state == 4 {
            if ch == ' ' || ch == 13 || ch == 10 {
                let w = b[s.cmd_start..p];
                var cmd = 0;
                if ml_word_is(w, "NOOP") { cmd = C_NOOP; } else if ml_word_is(w, "LOGIN") { cmd = C_LOGIN; }
                else if ml_word_is(w, "LOGOUT") { cmd = C_LOGOUT; } else if ml_word_is(w, "CAPABILITY") { cmd = C_CAPABILITY; }
                else if ml_word_is(w, "AUTHENTICATE") { cmd = C_AUTHENTICATE; } else if ml_word_is(w, "STARTTLS") { cmd = C_STARTTLS; }
                if cmd == 0 { return ml_parse_invalid(s, p, true); }
                s.command = cmd;
                s.cmd_off = s.cmd_start;
                s.cmd_len = p - s.cmd_start;
                if ch == ' ' { state = 5; } else if ch == 13 { state = 13; } else { done = true; break; }
            } else if !ml_alpha(ch) { return ml_parse_invalid(s, p, true); }
        } else if state == 5 {
            if ch == ' ' { }
            else if ch == 13 { state = 13; }
            else if ch == 10 { done = true; break; }
            else {
                if s.nargs > 2 { return ml_parse_invalid(s, p, true); }
                if ch == '"' { s.quoted = true; s.arg_start = p + 1; state = 6; }
                else if ch == '{' { state = 8; }
                else { s.arg_start = p; state = 6; }
            }
        } else if state == 6 {
            if ch == ' ' && s.quoted { }
            else if (ch == '"' && s.quoted) || ch == ' ' || ch == 13 || ch == 10 {
                if ch == '"' { s.quoted = false; }
                var end = p;
                if s.backslash {
                    var dst = s.arg_start;
                    var src = dst;
                    while src < p {
                        hn_mem.items[s.cb_off + dst] = b[src];
                        let was = b[src];
                        src++;
                        if was == 92 { hn_mem.items[s.cb_off + dst] = b[src]; src++; }
                        dst++;
                    }
                    end = dst;
                    s.backslash = false;
                }
                if !ml_push_arg(s, s.arg_start, end) { return ml_parse_invalid(s, p, true); }
                if ch == '"' || ch == ' ' { state = 5; } else if ch == 13 { state = 13; } else { done = true; break; }
            } else if ch == 92 {
                if s.quoted { s.backslash = true; state = 7; }
            }
        } else if state == 7 {
            if ch == 13 || ch == 10 { return ml_parse_invalid(s, p, true); }
            state = 6;
        } else if state == 8 {
            if s.literal_len > 0x0ccccccccccccccc { return ml_parse_invalid(s, p, true); }
            if ch >= '0' && ch <= '9' { s.literal_len = s.literal_len * 10 + (ch - '0'); }
            else if ch == '}' { state = 10; }
            else if ch == '+' { state = 9; }
            else { return ml_parse_invalid(s, p, true); }
        } else if state == 9 {
            if ch == '}' { s.no_sync_literal = true; state = 10; }
            else { return ml_parse_invalid(s, p, true); }
        } else if state == 10 {
            if ch == 13 { }
            else if ch == 10 {
                s.cb_pos = p + 1;
                s.arg_start = p + 1;
                if !s.no_sync_literal {
                    s.pstate = 11;
                    return ML_IMAP_NEXT;
                }
                state = 11;
                s.no_sync_literal = false;
            } else { return ml_parse_invalid(s, p, true); }
        } else if state == 11 {
            var more = false;
            if s.literal_len > 0 {
                s.literal_len--;
                if s.literal_len > 0 { more = true; }
            }
            if !more {
                if !ml_push_arg(s, s.arg_start, p + 1) { return ml_parse_invalid(s, p, true); }
                state = 12;
            }
        } else if state == 12 {
            if ch == ' ' { state = 5; }
            else if ch == 13 { state = 13; }
            else if ch == 10 { done = true; break; }
            else { return ml_parse_invalid(s, p, true); }
        } else if state == 13 {
            if ch == 10 { done = true; break; }
            return ml_parse_invalid(s, p, true);
        }
        p++;
    }
    if !done {
        s.cb_pos = p;
        s.pstate = state;
        return ML_AGAIN;
    }
    s.cb_pos = p + 1;
    s.pstate = if s.command != C_AUTHENTICATE { 0 } else { 6 };
    return ML_OK;
}

// ngx_mail_read_command
fn ml_read_command(s: MSess&) -> i64 {
    if s.cb_last < s.cb_size {
        let n = ml_rd(s, s.fd, hn_mem.items[s.cb_off + s.cb_last..s.cb_off + s.cb_size]);
        if n == ML_ERROR || n == 0 { ml_close(s); return ML_ERROR; }
        if n > 0 { s.cb_last += n; }
        if n == ML_AGAIN {
            s.rready = false;
            if s.cb_pos == s.cb_last { return ML_AGAIN; }
        }
    }
    let rc = if s.proto == MP_IMAP { ml_imap_parse(s) } else { ml_line_parse(s, s.proto == MP_SMTP) };
    if rc == ML_AGAIN {
        if s.cb_last < s.cb_size { return rc; }
        var l: u8[>..] = [];
        l.append(hn_mem.items[s.cb_off..s.cb_off + s.cb_last]);
        ml_log(s, 7, -1, str("client sent too long command \"", l, "\""));
        s.quit = true;
        return ML_INVALID;
    }
    if rc == ML_INVALID {
        s.errors++;
        if s.errors >= ml_srvs[s.srv].max_errors {
            ml_log(s, 7, -1, "client sent too many invalid commands");
            s.quit = true;
        }
        return rc;
    }
    if rc == ML_IMAP_NEXT { return rc; }
    return ML_OK;
}

// ---- authentication helpers (ngx_mail_handler.c) ----
fn ml_salt(s: MSess&) {
    var rb: u8[4] = [0; 4];
    var rv: u32 = 0;
    if tls_rand(rb[..]) != 0 {
        rv = (((rb[0] as u32) << 24) | ((rb[1] as u32) << 16) | ((rb[2] as u32) << 8) | (rb[3] as u32)) & 0x7fffffff;
    } else {
        rv = us_random(0x7fffffff) as u32;
    }
    var t: u8[>..] = [];
    format(t, "<", rv, ".", ht_sec, "@", hs(ml_srvs[s.srv].name), ">\r\n");
    s.salt = ms_put(s, t);
    s.has_salt = true;
}

fn ml_b64_arg(s: MSess&, n: i64, out: u8[>..<]&) -> bool {
    var a: u8[>..<] = [];
    a.append(ml_arg(s, n));
    return ab_b64_decode(a, out);
}

fn ml_auth_plain(s: MSess&, n: i64) -> i64 {
    var plain: u8[>..<] = [];
    if !ml_b64_arg(s, n, plain) {
        ml_log(s, 7, -1, "client sent invalid base64 encoding in AUTH PLAIN command");
        return ML_INVALID;
    }
    var p = 0;
    while p < plain.len {
        let z = plain[p] == 0;
        p++;
        if z { break; }
    }
    if p == plain.len {
        ml_log(s, 7, -1, "client sent invalid login in AUTH PLAIN command");
        return ML_INVALID;
    }
    let pos = p;
    while p < plain.len && plain[p] != 0 { p++; }
    if p == plain.len {
        ml_log(s, 7, -1, "client sent invalid password in AUTH PLAIN command");
        return ML_INVALID;
    }
    if !no_crlf_nul(plain[pos..p]) || !no_crlf_nul(plain[p + 1..]) {
        tls_cleanse(plain[..]);
        ml_log(s, 7, -1, "client sent invalid characters in AUTH PLAIN command");
        return ML_INVALID;
    }
    s.login = ms_put(s, plain[pos..p]);
    s.passwd = ms_put(s, plain[p + 1..]);
    tls_cleanse(plain[..]);
    s.has_passwd = true;
    return ML_DONE;
}

fn ml_auth_login_username(s: MSess&, n: i64) -> i64 {
    var t: u8[>..<] = [];
    if !ml_b64_arg(s, n, t) {
        ml_log(s, 7, -1, "client sent invalid base64 encoding in AUTH LOGIN command");
        return ML_INVALID;
    }
    if !no_crlf_nul(t) {
        ml_log(s, 7, -1, "client sent invalid characters in AUTH LOGIN command");
        return ML_INVALID;
    }
    s.login = ms_put(s, t);
    return ML_OK;
}

fn ml_auth_login_password(s: MSess&) -> i64 {
    var t: u8[>..<] = [];
    if s.nargs < 1 || !ml_b64_arg(s, 0, t) {
        ml_log(s, 7, -1, "client sent invalid base64 encoding in AUTH LOGIN command");
        return ML_INVALID;
    }
    if !no_crlf_nul(t) {
        tls_cleanse(t[..]);
        ml_log(s, 7, -1, "client sent invalid characters in AUTH LOGIN command");
        return ML_INVALID;
    }
    s.passwd = ms_put(s, t);
    tls_cleanse(t[..]);
    s.has_passwd = true;
    return ML_DONE;
}

fn ml_auth_cram_md5_salt(s: MSess&, prefix: const u8[:]) {
    var salt: u8[>..<] = [];
    salt.append(ms_get(s, s.salt));
    var t: u8[>..<] = [];
    t.append(prefix);
    ab_b64_encode(salt[..salt.len - 2], t);
    t.append("\r\n");
    ml_out(s, t);
}

fn ml_auth_cram_md5(s: MSess&) -> i64 {
    var t: u8[>..<] = [];
    if s.nargs < 1 || !ml_b64_arg(s, 0, t) {
        ml_log(s, 7, -1, "client sent invalid base64 encoding in AUTH CRAM-MD5 command");
        return ML_INVALID;
    }
    if !no_crlf_nul(t) {
        ml_log(s, 7, -1, "client sent invalid characters in AUTH CRAM-MD5 command");
        return ML_INVALID;
    }
    s.login = ms_put(s, t);
    for ch, i in t {
        if ch == ' ' {
            s.passwd = MS { off: s.login.off + i + 1, len: t.len - i - 1 };
            s.has_passwd = true;
            s.login.len = i;
            break;
        }
    }
    if s.passwd.len != 32 {
        ml_log(s, 7, -1, "client sent invalid CRAM-MD5 hash in AUTH CRAM-MD5 command");
        return ML_INVALID;
    }
    s.auth_method = AM_CRAM_MD5;
    return ML_DONE;
}

fn ml_auth_external(s: MSess&, n: i64) -> i64 {
    var t: u8[>..<] = [];
    if s.nargs <= n || !ml_b64_arg(s, n, t) {
        ml_log(s, 7, -1, "client sent invalid base64 encoding in AUTH EXTERNAL command");
        return ML_INVALID;
    }
    if !no_crlf_nul(t) {
        ml_log(s, 7, -1, "client sent invalid characters in AUTH EXTERNAL command");
        return ML_INVALID;
    }
    s.login = ms_put(s, t);
    s.auth_method = AM_EXTERNAL;
    return ML_DONE;
}

// ngx_mail_auth_parse
fn ml_auth_parse(s: MSess&) -> i64 {
    if s.nargs == 0 { return ML_INVALID; }
    let a = ml_arg(s, 0);
    if ml_word_is(a, "LOGIN") {
        if s.nargs == 1 { return AM_LOGIN; }
        if s.nargs == 2 { return AM_LOGIN_USERNAME; }
        return ML_INVALID;
    }
    if ml_word_is(a, "PLAIN") {
        if s.nargs == 1 { return AM_PLAIN; }
        if s.nargs == 2 { return ml_auth_plain(s, 1); }
        return ML_INVALID;
    }
    if ml_word_is(a, "CRAM-MD5") {
        if s.nargs != 1 { return ML_INVALID; }
        return AM_CRAM_MD5;
    }
    if ml_word_is(a, "EXTERNAL") {
        if s.nargs == 1 { return AM_EXTERNAL; }
        if s.nargs == 2 { return ml_auth_external(s, 1); }
        return ML_INVALID;
    }
    return ML_INVALID;
}

fn ml_copy_arg(s: MSess&, n: i64) -> MS {
    var t: u8[>..<] = [];
    t.append(ml_arg(s, n));
    return ms_put(s, t);
}

// ---- auth_http (ngx_mail_auth_http_module.c) ----
fn ml_escape(out: u8[>..<]&, t: const u8[:], xtext: bool) {
    let hex = "0123456789ABCDEF";
    for ch in t {
        let esc = if xtext { ch <= 0x20 || ch == '+' || ch == '=' || ch >= 0x7f } else { ch <= 0x20 || ch == '%' };
        if esc { out.push(if xtext { '+' } else { '%' }); out.push(hex[ch >> 4]); out.push(hex[ch & 15]); }
        else { out.push(ch); }
    }
}

fn ml_append_hdr_val(out: u8[>..<]&, t: const u8[:]) {
    if no_crlf_nul(t) { out.append(t); return; }
    for ch in t { if ch != 13 && ch != 10 && ch != 0 { out.push(ch); } }
}

fn ml_ah_request(s: MSess&) {
    let S .= ml_srvs[s.srv];
    var t: u8[>..<] = [];
    var v: u8[>..<] = [];
    format(t, "GET ", hs(S.ah_uri), " HTTP/1.0\r\nHost: ", hs(S.ah_host), "\r\nAuth-Method: ", AM_NAMES[s.auth_method], "\r\nAuth-User: ");
    v.append(ms_get(s, s.login));
    ml_escape(t, v, false);
    t.append("\r\nAuth-Pass: ");
    v.clear();
    v.append(ms_get(s, s.passwd));
    ml_escape(t, v, false);
    t.append("\r\n");
    if (s.auth_method == AM_APOP || s.auth_method == AM_CRAM_MD5) && s.has_salt && s.salt.len > 0 {
        v.clear();
        v.append(ms_get(s, s.salt));
        t.append("Auth-Salt: ");
        ml_append_hdr_val(t, v);
        t.append("\r\n");
        s.passwd = MS {};
        s.has_passwd = false;
    }
    format(t, "Auth-Protocol: ", if s.proto == MP_IMAP { "imap" } else if s.proto == MP_POP3 { "pop3" } else { "smtp" },
           "\r\nAuth-Login-Attempt: ", s.login_attempt, "\r\nClient-IP: ", s.addr, "\r\n");
    if s.host > 0 { t.append("Client-Host: "); ml_append_hdr_val(t, ml_host(s)); t.append("\r\n"); }
    if s.pp_have {
        v.clear();
        v.append(ms_get(s, s.pp_src));
        t.append("Proxy-Protocol-Addr: "); ml_append_hdr_val(t, v);
        format(t, "\r\nProxy-Protocol-Port: ", s.pp_sport, "\r\n");
        v.clear();
        v.append(ms_get(s, s.pp_dst));
        t.append("Proxy-Protocol-Server-Addr: "); ml_append_hdr_val(t, v);
        format(t, "\r\nProxy-Protocol-Server-Port: ", s.pp_dport, "\r\n");
    }
    if s.auth_method == AM_NONE {
        v.clear(); v.append(ms_get(s, s.helo));
        t.append("Auth-SMTP-Helo: "); ml_append_hdr_val(t, v); t.append("\r\n");
        v.clear(); v.append(ms_get(s, s.from));
        t.append("Auth-SMTP-From: "); ml_append_hdr_val(t, v); t.append("\r\n");
        v.clear(); v.append(ms_get(s, s.to));
        t.append("Auth-SMTP-To: "); ml_append_hdr_val(t, v); t.append("\r\n");
    }
    mt_ah_headers(s, t);
    t.append(hs(S.ah_hdr));
    t.append("\r\n");
    hn_grow(s.rq_off, s.rq_cap, t.len + 1);
    hn_mem.items[s.rq_off..s.rq_off + t.len].move_from(t[..]);
    s.rq_pos = 0;
    s.rq_len = t.len;
}

// A non-blocking connection to addr:port (IPv4 or IPv6) registered for upstream events: 0 connected, 1 in progress, -1 failed.
fn ml_connect(s: MSess&, fam: i64, addr: u32, addr6: u8[16], port: i64) -> i64 {
    if fam != 4 && fam != 6 { return -1; }
    let fd = if fam == 6 { uio_socket6() } else { uio_socket(0) };
    if fd < 0 { ml_log(s, 2, -(fd as i64), "socket() failed"); return -1; }
    let rc = if fam == 6 { uio_connect6(fd, addr6, port as i32) } else { uio_connect4(fd, addr, port as i32) };
    if rc != 0 && -rc != 115 {
        ml_log(s, 4, -(rc as i64), "connect() failed");
        io_close(fd);
        return -1;
    }
    s.ufd = fd;
    s.urready = false;
    s.u_eof = false;
    let token = TOK_MAIL | TOK_MAIL_UP | ((s.gen as u64) << 32) | (s.idx as u64);
    io_epoll_ctl(ml_ep, 1, fd, token, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
    return if rc == 0 { 0 } else { 1 };
}

fn ml_ah_fail(s: MSess&) {
    ml_close_up(s);
    ml_ise(s);
}

fn ml_ah_write(s: MSess&, timedout: bool) {
    if timedout {
        ml_log(s, 4, 110, str("auth http server ", hs(ml_srvs[s.srv].ah_name), " timed out"));
        ml_ah_fail(s);
        return;
    }
    let n = ml_write(s.ufd, hn_mem.items[s.rq_off + s.rq_pos..s.rq_off + s.rq_len]);
    if n == ML_ERROR { ml_ah_fail(s); return; }
    if n > 0 {
        s.rq_pos += n;
        if s.rq_pos == s.rq_len {
            s.uwh = UWH_NONE;
            ml_untimer(s, 3);
            return;
        }
    }
    if s.tm[3] == 0 { ml_timer(s, 3, ml_srvs[s.srv].ah_timeout); }
}

// ngx_mail_auth_http_init
fn ml_ah_init(s: MSess&) {
    let S .= ml_srvs[s.srv];
    s.action = A_HTTP;
    ml_ah_request(s);
    let rc = ml_connect(s, S.ah_fam, S.ah_addr, S.ah_addr6, S.ah_port);
    if rc < 0 { ml_ise(s); return; }
    s.ob_len = 0;
    s.rh = RH_BLOCK;
    s.wh = WH_BLOCK;
    s.urh = URH_AH;
    s.uwh = UWH_AH;
    s.ah_status_done = false;
    s.ah_state = 0;
    s.ah_errmsg = MS {}; s.ah_err = MS {}; s.ah_has_err = false; s.ah_addr = MS {}; s.ah_port = MS {};
    s.ah_errcode = MS {}; s.ah_sleep = 0;
    hn_grow(s.xb_off, s.xb_cap, 1024);
    s.xb_size = 1024; s.xb_pos = 0; s.xb_last = 0;
    ml_timer(s, 2, S.ah_timeout);
    ml_timer(s, 3, S.ah_timeout);
    if rc == 0 { ml_ah_write(s, false); }
}

// ngx_mail_auth
fn ml_auth(s: MSess&) {
    s.nargs = 0;
    if s.cb_pos == s.cb_last { s.cb_pos = 0; s.cb_last = 0; }
    s.pstate = 0;
    ml_untimer(s, 0);
    s.login_attempt++;
    ml_ah_init(s);
}

// ngx_mail_auth_http_ignore_status_line: true when the line is behind us (or was not a status line).
fn ml_ah_status(s: MSess&) -> i64 {
    let b = ml_xb(s);
    var state = s.ah_state;
    var p = s.xb_pos;
    while p < s.xb_last {
        let ch = b[p];
        var next = false;
        if state == 0 { if ch == 'H' { state = 1; } else { next = true; } }
        else if state == 1 { if ch == 'T' { state = 2; } else { next = true; } }
        else if state == 2 { if ch == 'T' { state = 3; } else { next = true; } }
        else if state == 3 { if ch == 'P' { state = 4; } else { next = true; } }
        else if state == 4 { if ch == '/' { state = 5; } else { next = true; } }
        else if state == 5 {
            if ch == 13 { state = 6; }
            else if ch == 10 { s.xb_pos = p + 1; s.ah_state = 0; return ML_OK; }
        } else {
            if ch == 10 { s.xb_pos = p + 1; s.ah_state = 0; return ML_OK; }
            ml_log(s, 4, -1, str("auth http server ", hs(ml_srvs[s.srv].ah_name), " sent invalid response"));
            return ML_ERROR;
        }
        if next { s.xb_pos = 0; s.ah_state = 0; return ML_OK; }
        p++;
    }
    s.xb_pos = p;
    s.ah_state = state;
    return ML_AGAIN;
}

// ngx_mail_auth_http_parse_header_line: ML_OK a header, ML_DONE end of headers, ML_AGAIN, ML_ERROR.
fn ml_ah_header_line(s: MSess&) -> i64 {
    let b = ml_xb(s);
    var state = s.ah_state;
    var p = s.xb_pos;
    var res = ML_AGAIN;
    while p < s.xb_last {
        let ch = b[p];
        let c = ch | 0x20;
        if state == 0 {
            if ch == 13 { s.hv_e = p; state = 6; }
            else if ch == 10 { s.hv_e = p; res = ML_DONE; break; }
            else {
                state = 1;
                s.hn_s = p;
                if !((c >= 'a' && c <= 'z') || (ch >= '0' && ch <= '9')) { return ML_ERROR; }
            }
        } else if state == 1 {
            if (c >= 'a' && c <= 'z') || ch == '-' || (ch >= '0' && ch <= '9') { }
            else if ch == ':' { s.hn_e = p; state = 2; }
            else if ch == 13 { s.hn_e = p; s.hv_s = p; s.hv_e = p; state = 5; }
            else if ch == 10 { s.hn_e = p; s.hv_s = p; s.hv_e = p; res = ML_OK; break; }
            else { return ML_ERROR; }
        } else if state == 2 {
            if ch == ' ' { }
            else if ch == 13 { s.hv_s = p; s.hv_e = p; state = 5; }
            else if ch == 10 { s.hv_s = p; s.hv_e = p; res = ML_OK; break; }
            else { s.hv_s = p; state = 3; }
        } else if state == 3 {
            if ch == ' ' { s.hv_e = p; state = 4; }
            else if ch == 13 { s.hv_e = p; state = 5; }
            else if ch == 10 { s.hv_e = p; res = ML_OK; break; }
        } else if state == 4 {
            if ch == ' ' { }
            else if ch == 13 { state = 5; }
            else if ch == 10 { res = ML_OK; break; }
            else { state = 3; }
        } else if state == 5 {
            if ch == 10 { res = ML_OK; break; }
            return ML_ERROR;
        } else {
            if ch == 10 { res = ML_DONE; break; }
            return ML_ERROR;
        }
        p++;
    }
    if res == ML_AGAIN {
        s.xb_pos = p;
        s.ah_state = state;
        return ML_AGAIN;
    }
    s.xb_pos = p + 1;
    s.ah_state = 0;
    return res;
}

fn ml_ieq(a: const u8[:], w: const u8[:]) -> bool { return a.len == w.len && lower_eq(a, w); }

// ngx_mail_auth_http_process_headers
fn ml_ah_headers(s: MSess&) {
    let S .= ml_srvs[s.srv];
    loop {
        let rc = ml_ah_header_line(s);
        if rc == ML_OK {
            var name: u8[..64] = [];
            var val: u8[>..<] = [];
            {
                let b = ml_xb(s);
                let nl = s.hn_e - s.hn_s;
                name.append(b[s.hn_s..s.hn_s + (if nl > 64 { 64 } else { nl })]);
                val.append(b[s.hv_s..s.hv_e]);
            }
            if ml_ieq(name, "auth-status") {
                if val[..] == "OK" { continue; }
                if val[..] == "WAIT" { s.auth_wait = true; continue; }
                s.ah_errmsg = ms_put(s, val);
                s.ah_has_err = true;
                var e: u8[>..<] = [];
                if s.proto == MP_POP3 { format(e, "-ERR ", val, "\r\n"); }
                else if s.proto == MP_IMAP {
                    if s.tag_len > 0 { e.append(hn_mem.items[s.cb_off + s.tag_off..s.cb_off + s.tag_off + s.tag_len]); }
                    format(e, "NO ", val, "\r\n");
                }
                s.ah_err = ms_put(s, e);
                continue;
            }
            if ml_ieq(name, "auth-server") { s.ah_addr = ms_put(s, val); continue; }
            if ml_ieq(name, "auth-port") { s.ah_port = ms_put(s, val); continue; }
            if ml_ieq(name, "auth-user") { s.login = ms_put(s, val); continue; }
            if ml_ieq(name, "auth-pass") { s.passwd = ms_put(s, val); s.has_passwd = true; continue; }
            if ml_ieq(name, "auth-wait") {
                let n = ngx_atoi(val);
                if n != -1 { s.ah_sleep = n; }
                continue;
            }
            if ml_ieq(name, "auth-error-code") { s.ah_errcode = ms_put(s, val); continue; }
            continue;
        }
        if rc == ML_AGAIN { return; }
        if rc == ML_ERROR {
            ml_log(s, 4, -1, str("auth http server ", hs(S.ah_name), " sent invalid header in response"));
            ml_ah_fail(s);
            return;
        }
        // the end of the header
        ml_close_up(s);
        s.wh = WH_SEND;
        if s.ah_has_err {
            var msg: u8[>..<] = [];
            msg.append(ms_get(s, s.ah_errmsg));
            ml_log(s, 7, -1, str("client login failed: \"", msg, "\""));
            var e: u8[>..<] = [];
            if s.proto == MP_SMTP {
                if s.ah_errcode.len == 0 { e.append("535 5.7.0"); } else { e.append(ms_get(s, s.ah_errcode)); }
                format(e, " ", msg, "\r\n");
            } else { e.append(ms_get(s, s.ah_err)); }
            ml_out(s, e);
            if s.ah_sleep == 0 {
                s.quit = true;
                ml_send(s, false);
                return;
            }
            ml_timer(s, 0, s.ah_sleep * 1000);
            s.rh = RH_SLEEP;
            return;
        }
        if s.auth_wait {
            if s.ah_sleep == 0 { ml_ah_init(s); return; }
            ml_timer(s, 0, s.ah_sleep * 1000);
            s.rh = RH_SLEEP;
            return;
        }
        if s.ah_addr.len == 0 || s.ah_port.len == 0 {
            ml_log(s, 4, -1, str("auth http server ", hs(S.ah_name), " did not send server or port"));
            ml_ise(s);
            return;
        }
        if !s.has_passwd && s.proto != MP_SMTP {
            ml_log(s, 4, -1, str("auth http server ", hs(S.ah_name), " did not send password"));
            ml_ise(s);
            return;
        }
        var at: u8[..64] = [];
        var pt: u8[..16] = [];
        {
            let a = ms_get(s, s.ah_addr);
            at.append(a[..if a.len > 64 { 64 } else { a.len }]);
            let p = ms_get(s, s.ah_port);
            pt.append(p[..if p.len > 16 { 16 } else { p.len }]);
        }
        var ga = GAddr {};
        if s.ah_addr.len > 64 || !in_parse_addr(at, ga) {
            ml_log(s, 4, -1, str("auth http server ", hs(S.ah_name), " sent invalid server address:\"", at, "\""));
            ml_ise(s);
            return;
        }
        let port = if s.ah_port.len > 16 { -1 } else { ngx_atoi(pt) };
        if port < 1 || port > 65535 {
            ml_log(s, 4, -1, str("auth http server ", hs(S.ah_name), " sent invalid server port:\"", pt, "\""));
            ml_ise(s);
            return;
        }
        var nm: u8[>..] = [];
        in_ntop_port(nm, ga.fam, ga.v4, ga.v6, port);
        s.upname = ms_put(s, nm);
        ml_proxy_init(s, ga.fam, ga.v4, ga.v6, port);
        return;
    }
}

fn ml_ah_read(s: MSess&, timedout: bool) {
    if timedout {
        ml_log(s, 4, 110, str("auth http server ", hs(ml_srvs[s.srv].ah_name), " timed out"));
        ml_ah_fail(s);
        return;
    }
    let n = if s.xb_last < s.xb_size { ml_recv(s.ufd, hn_mem.items[s.xb_off + s.xb_last..s.xb_off + s.xb_size]) } else { 0 };
    if n > 0 {
        s.xb_last += n;
        if !s.ah_status_done {
            let rc = ml_ah_status(s);
            if rc == ML_AGAIN { return; }
            if rc == ML_ERROR { ml_ah_fail(s); return; }
            s.ah_status_done = true;
        }
        ml_ah_headers(s);
        return;
    }
    if n == ML_AGAIN { s.urready = false; return; }
    ml_ah_fail(s);
}

// ---- the protocols' authentication states ----
fn ml_create_buffer(s: MSess&) {
    if s.cb_size > 0 { return; }
    let S .= ml_srvs[s.srv];
    let size = if s.proto == MP_IMAP { S.imap_buf } else if s.proto == MP_POP3 { 128 } else { S.smtp_buf };
    hn_grow(s.cb_off, s.cb_cap, if size > 0 { size } else { 1 });
    s.cb_size = size;
    s.cb_pos = 0;
    s.cb_last = 0;
}

// The common head of the auth_state handlers: ML_OK/ML_INVALID/ML_IMAP_NEXT to go on, ML_AGAIN to return.
fn ml_auth_enter(s: MSess&, timedout: bool) -> i64 {
    if timedout { ml_timed_out(s); return ML_AGAIN; }
    if s.ob_len > 0 { s.blocked = true; return ML_AGAIN; }
    s.blocked = false;
    let rc = ml_read_command(s);
    if rc == ML_AGAIN || rc == ML_ERROR { return ML_AGAIN; }
    return rc;
}

fn ml_imap_authenticate(s: MSess&) -> i64 {
    let S .= ml_srvs[s.srv];
    let rc = ml_auth_parse(s);
    if rc == AM_LOGIN { ml_out(s, "+ VXNlcm5hbWU6\r\n"); s.mail_state = IM_LOGIN_USERNAME; return ML_OK; }
    if rc == AM_LOGIN_USERNAME { ml_out(s, "+ UGFzc3dvcmQ6\r\n"); s.mail_state = IM_LOGIN_PASSWORD; return ml_auth_login_username(s, 1); }
    if rc == AM_PLAIN { ml_out(s, "+ \r\n"); s.mail_state = IM_PLAIN; return ML_OK; }
    if rc == AM_CRAM_MD5 {
        if (S.imap_auth & MA_CRAM_EN) == 0 { return ML_INVALID; }
        if !s.has_salt { ml_salt(s); }
        ml_auth_cram_md5_salt(s, "+ ");
        s.mail_state = IM_CRAM;
        return ML_OK;
    }
    if rc == AM_EXTERNAL {
        if (S.imap_auth & MA_EXT_EN) == 0 { return ML_INVALID; }
        ml_out(s, "+ VXNlcm5hbWU6\r\n");
        s.mail_state = IM_EXTERNAL;
        return ML_OK;
    }
    return rc;
}

fn ml_imap_auth_state(s: MSess&, timedout: bool) {
    var rc = ml_auth_enter(s, timedout);
    if rc == ML_AGAIN { return; }
    var tag = true;
    var text: u8[>..<] = [];
    ml_out(s, "OK completed\r\n");
    if rc == ML_OK {
        if s.mail_state == IM_START {
            if s.command == C_LOGIN {
                if mt_only(s) || s.nargs != 2 || s.args[0].len == 0 { rc = ML_INVALID; }
                else {
                    s.login = ml_copy_arg(s, 0);
                    s.passwd = ml_copy_arg(s, 1);
                    s.has_passwd = true;
                    rc = ML_DONE;
                }
            } else if s.command == C_AUTHENTICATE {
                rc = if mt_only(s) { ML_INVALID } else { ml_imap_authenticate(s) };
                tag = rc != ML_OK;
            } else if s.command == C_CAPABILITY {
                let S2 .= ml_srvs[s.srv];
                text.append(hs(if s.ssl == 0 && S2.starttls == 1 { S2.imap_cap_tls } else if s.ssl == 0 && S2.starttls == 2 { S2.imap_cap_only } else { S2.imap_cap }));
            } else if s.command == C_STARTTLS { if !mt_starttls_cmd(s) { rc = ML_INVALID; } }
            else if s.command == C_LOGOUT { s.quit = true; text.append("* BYE\r\n"); }
            else if s.command == C_NOOP { }
            else { rc = ML_INVALID; }
        } else if s.mail_state == IM_LOGIN_USERNAME {
            rc = if s.nargs > 0 { ml_auth_login_username(s, 0) } else { ML_INVALID };
            tag = false;
            ml_out(s, "+ UGFzc3dvcmQ6\r\n");
            s.mail_state = IM_LOGIN_PASSWORD;
        } else if s.mail_state == IM_LOGIN_PASSWORD { rc = ml_auth_login_password(s); }
        else if s.mail_state == IM_PLAIN { rc = if s.nargs > 0 { ml_auth_plain(s, 0) } else { ML_INVALID }; }
        else if s.mail_state == IM_CRAM { rc = ml_auth_cram_md5(s); }
        else if s.mail_state == IM_EXTERNAL { rc = ml_auth_external(s, 0); }
    } else if rc == ML_IMAP_NEXT {
        tag = false;
        ml_out(s, "+ OK\r\n");
    }
    if s.cb_pos < s.cb_last { s.blocked = true; }
    if rc == ML_DONE { ml_auth(s); return; }
    if rc == ML_INVALID {
        s.pstate = 0;
        ml_out(s, "BAD invalid command\r\n");
        s.mail_state = IM_START;
    }
    if tag {
        var line: u8[>..<] = [];
        line.append(text);
        if s.tag_len == 0 { line.append("* "); }
        else { line.append(hn_mem.items[s.cb_off + s.tag_off..s.cb_off + s.tag_off + s.tag_len]); }
        line.append(hn_mem.items[s.ob_off..s.ob_off + s.ob_len]);
        ml_out(s, line);
    }
    if rc != ML_IMAP_NEXT {
        s.nargs = 0;
        if s.pstate != 0 { s.arg_start = s.cb_pos; }
        else {
            if s.cb_pos == s.cb_last { s.cb_pos = 0; s.cb_last = 0; }
            s.tag_len = 0;
        }
    }
    ml_send(s, false);
}

fn ml_pop3_auth(s: MSess&) -> i64 {
    let S .= ml_srvs[s.srv];
    if s.nargs == 0 { ml_out(s, hs(S.pop3_auth_cap)); s.pstate = 0; return ML_OK; }
    let rc = ml_auth_parse(s);
    if rc == AM_LOGIN { ml_out(s, "+ VXNlcm5hbWU6\r\n"); s.mail_state = P3_LOGIN_USERNAME; return ML_OK; }
    if rc == AM_LOGIN_USERNAME { ml_out(s, "+ UGFzc3dvcmQ6\r\n"); s.mail_state = P3_LOGIN_PASSWORD; return ml_auth_login_username(s, 1); }
    if rc == AM_PLAIN { ml_out(s, "+ \r\n"); s.mail_state = P3_PLAIN; return ML_OK; }
    if rc == AM_CRAM_MD5 {
        if (S.pop3_auth & MA_CRAM_EN) == 0 { return ML_INVALID; }
        ml_auth_cram_md5_salt(s, "+ ");
        s.mail_state = P3_CRAM;
        return ML_OK;
    }
    if rc == AM_EXTERNAL {
        if (S.pop3_auth & MA_EXT_EN) == 0 { return ML_INVALID; }
        ml_out(s, "+ VXNlcm5hbWU6\r\n");
        s.mail_state = P3_EXTERNAL;
        return ML_OK;
    }
    return rc;
}

// The shared tail of the POP3 and SMTP auth_state handlers.
fn ml_line_finish(s: MSess&, rc: i64, invalid: const u8[:]) {
    if s.cb_pos < s.cb_last { s.blocked = true; }
    if rc == ML_DONE { ml_auth(s); return; }
    if rc == ML_INVALID {
        s.mail_state = 0;
        s.pstate = 0;
        ml_out(s, invalid);
    }
    s.nargs = 0;
    if s.cb_pos == s.cb_last { s.cb_pos = 0; s.cb_last = 0; }
    if s.pstate != 0 { s.arg_start = s.cb_pos; }
    ml_send(s, false);
}

fn ml_pop3_auth_state(s: MSess&, timedout: bool) {
    var rc = ml_auth_enter(s, timedout);
    if rc == ML_AGAIN { return; }
    let S .= ml_srvs[s.srv];
    ml_out(s, "+OK\r\n");
    if rc == ML_OK {
        if s.mail_state == P3_START {
            if s.command == C_USER {
                if mt_only(s) || s.nargs != 1 { rc = ML_INVALID; }
                else { s.login = ml_copy_arg(s, 0); s.mail_state = P3_USER; }
            } else if s.command == C_CAPA {
                ml_out(s, hs(if s.ssl == 0 && S.starttls == 1 { S.pop3_cap_tls } else if s.ssl == 0 && S.starttls == 2 { S.pop3_cap_only } else { S.pop3_cap }));
            }
            else if s.command == C_STARTTLS { if !mt_starttls_cmd(s) { rc = ML_INVALID; } }
            else if s.command == C_APOP {
                if mt_only(s) || s.nargs != 2 || (S.pop3_auth & MA_APOP_EN) == 0 { rc = ML_INVALID; }
                else {
                    s.login = ml_copy_arg(s, 0);
                    s.passwd = ml_copy_arg(s, 1);
                    s.has_passwd = true;
                    s.auth_method = AM_APOP;
                    rc = ML_DONE;
                }
            } else if s.command == C_AUTH { rc = if mt_only(s) { ML_INVALID } else { ml_pop3_auth(s) }; }
            else if s.command == C_QUIT { s.quit = true; }
            else if s.command == C_NOOP { }
            else { rc = ML_INVALID; }
        } else if s.mail_state == P3_USER {
            if s.command == C_PASS {
                if s.nargs != 1 { rc = ML_INVALID; }
                else { s.passwd = ml_copy_arg(s, 0); s.has_passwd = true; rc = ML_DONE; }
            } else if s.command == C_CAPA { ml_out(s, hs(S.pop3_cap)); }
            else if s.command == C_QUIT { s.quit = true; }
            else if s.command == C_NOOP { }
            else { rc = ML_INVALID; }
        } else if s.mail_state == P3_LOGIN_USERNAME {
            rc = if s.nargs > 0 { ml_auth_login_username(s, 0) } else { ML_INVALID };
            ml_out(s, "+ UGFzc3dvcmQ6\r\n");
            s.mail_state = P3_LOGIN_PASSWORD;
        } else if s.mail_state == P3_LOGIN_PASSWORD { rc = ml_auth_login_password(s); }
        else if s.mail_state == P3_PLAIN { rc = if s.nargs > 0 { ml_auth_plain(s, 0) } else { ML_INVALID }; }
        else if s.mail_state == P3_CRAM { rc = ml_auth_cram_md5(s); }
        else if s.mail_state == P3_EXTERNAL { rc = ml_auth_external(s, 0); }
    }
    ml_line_finish(s, rc, "-ERR invalid command\r\n");
}

// ngx_mail_smtp_log_rejected_command: the buffered bytes with CR and LF shown as '_'.
fn ml_smtp_rejected(s: MSess&, what: const u8[:]) {
    var cmd: u8[>..<] = [];
    for k in s.cb_last {
        let at = s.cb_off + k;
        if hn_mem.items[at] == 13 || hn_mem.items[at] == 10 { hn_mem.items[at] = '_'; }
        cmd.push(hn_mem.items[at]);
    }
    ml_log(s, 7, -1, str(what, "\"", cmd, "\""));
}

// The command text from its first byte to the end of its last argument.
fn ml_smtp_cmd(s: MSess&) -> MS {
    let la = s.args[s.nargs - 1];
    var t: u8[>..<] = [];
    t.append(hn_mem.items[s.cb_off + s.cmd_off..s.cb_off + la.off + la.len]);
    return ms_put(s, t);
}

fn ml_smtp_auth(s: MSess&) -> i64 {
    let S .= ml_srvs[s.srv];
    if s.nargs == 0 { ml_out(s, "501 5.5.4 Invalid argument\r\n"); s.pstate = 0; return ML_OK; }
    let rc = ml_auth_parse(s);
    if rc == AM_LOGIN { ml_out(s, "334 VXNlcm5hbWU6\r\n"); s.mail_state = SM_LOGIN_USERNAME; return ML_OK; }
    if rc == AM_LOGIN_USERNAME { ml_out(s, "334 UGFzc3dvcmQ6\r\n"); s.mail_state = SM_LOGIN_PASSWORD; return ml_auth_login_username(s, 1); }
    if rc == AM_PLAIN { ml_out(s, "334 \r\n"); s.mail_state = SM_PLAIN; return ML_OK; }
    if rc == AM_CRAM_MD5 {
        if (S.smtp_auth & MA_CRAM_EN) == 0 { return ML_INVALID; }
        if !s.has_salt { ml_salt(s); }
        ml_auth_cram_md5_salt(s, "334 ");
        s.mail_state = SM_CRAM;
        return ML_OK;
    }
    if rc == AM_EXTERNAL {
        if (S.smtp_auth & MA_EXT_EN) == 0 { return ML_INVALID; }
        ml_out(s, "334 VXNlcm5hbWU6\r\n");
        s.mail_state = SM_EXTERNAL;
        return ML_OK;
    }
    return rc;
}

fn ml_smtp_auth_state(s: MSess&, timedout: bool) {
    var rc = ml_auth_enter(s, timedout);
    if rc == ML_AGAIN { return; }
    let S .= ml_srvs[s.srv];
    ml_out(s, "250 2.0.0 OK\r\n");
    if rc == ML_OK {
        if s.mail_state == SM_START {
            if s.command == C_HELO || s.command == C_EHLO {
                if s.nargs != 1 { ml_out(s, "501 5.5.4 Invalid argument\r\n"); s.pstate = 0; }
                else {
                    s.helo = ml_copy_arg(s, 0);
                    s.from = MS {};
                    s.to = MS {};
                    if s.command == C_HELO { ml_out(s, hs(S.smtp_srvname)); }
                    else {
                        s.esmtp = true;
                        ml_out(s, hs(if s.ssl == 0 && S.starttls == 1 { S.smtp_cap_tls } else if s.ssl == 0 && S.starttls == 2 { S.smtp_cap_only } else { S.smtp_cap }));
                    }
                }
            } else if s.command == C_AUTH { rc = if mt_only(s) { ML_INVALID } else { ml_smtp_auth(s) }; }
            else if s.command == C_STARTTLS {
                if mt_starttls_cmd(s) { s.helo = MS {}; s.from = MS {}; s.to = MS {}; ml_out(s, "220 2.0.0 Start TLS\r\n"); }
                else { rc = ML_INVALID; }
            }
            else if s.command == C_QUIT { s.quit = true; ml_out(s, "221 2.0.0 Bye\r\n"); }
            else if s.command == C_MAIL {
                if mt_only(s) {
                    ml_out(s, "530 5.7.0 Must issue a STARTTLS command first\r\n");
                } else if (S.smtp_auth & MA_NONE_EN) == 0 {
                    ml_smtp_rejected(s, "client was rejected: ");
                    ml_out(s, "530 5.7.1 Authentication required\r\n");
                } else if s.from.len > 0 { ml_out(s, "503 5.5.1 Bad sequence of commands\r\n"); }
                else if s.nargs == 0 { ml_out(s, "501 5.5.4 Invalid argument\r\n"); }
                else {
                    s.from = ml_smtp_cmd(s);
                    s.login = MS {};
                    s.passwd = MS {};
                    s.has_passwd = false;
                }
            } else if s.command == C_RCPT {
                if mt_only(s) { ml_out(s, "530 5.7.0 Must issue a STARTTLS command first\r\n"); }
                else if s.from.len == 0 { ml_out(s, "503 5.5.1 Bad sequence of commands\r\n"); }
                else if s.nargs == 0 { ml_out(s, "501 5.5.4 Invalid argument\r\n"); }
                else {
                    s.to = ml_smtp_cmd(s);
                    s.auth_method = AM_NONE;
                    rc = ML_DONE;
                }
            } else if s.command == C_RSET { s.from = MS {}; s.to = MS {}; }
            else if s.command == C_NOOP { }
            else { rc = ML_INVALID; }
        } else if s.mail_state == SM_LOGIN_USERNAME {
            rc = if s.nargs > 0 { ml_auth_login_username(s, 0) } else { ML_INVALID };
            ml_out(s, "334 UGFzc3dvcmQ6\r\n");
            s.mail_state = SM_LOGIN_PASSWORD;
        } else if s.mail_state == SM_LOGIN_PASSWORD { rc = ml_auth_login_password(s); }
        else if s.mail_state == SM_PLAIN { rc = if s.nargs > 0 { ml_auth_plain(s, 0) } else { ML_INVALID }; }
        else if s.mail_state == SM_CRAM { rc = ml_auth_cram_md5(s); }
        else if s.mail_state == SM_EXTERNAL { rc = ml_auth_external(s, 0); }
    }
    ml_line_finish(s, rc, "500 5.5.1 Invalid command\r\n");
}

fn ml_auth_state(s: MSess&, timedout: bool) {
    if s.proto == MP_IMAP { ml_imap_auth_state(s, timedout); }
    else if s.proto == MP_POP3 { ml_pop3_auth_state(s, timedout); }
    else { ml_smtp_auth_state(s, timedout); }
}

// ngx_mail_{imap,pop3,smtp}_init_protocol
fn ml_init_protocol(s: MSess&, timedout: bool) {
    s.action = A_AUTH;
    if timedout { ml_timed_out(s); return; }
    ml_create_buffer(s);
    s.mail_state = 0;
    s.rh = RH_AUTH;
    ml_auth_state(s, false);
}

// ngx_mail_smtp_invalid_pipelining (smtp_greeting_delay)
fn ml_smtp_delay(s: MSess&, timedout: bool) {
    let S .= ml_srvs[s.srv];
    s.action = A_DELAY;
    if timedout {
        s.rh = RH_INIT;
        ml_timer(s, 0, S.timeout);
        ml_out(s, hs(S.smtp_greeting));
    } else {
        ml_create_buffer(s);
        let n = if s.cb_last < s.cb_size { ml_rd(s, s.fd, hn_mem.items[s.cb_off + s.cb_last..s.cb_off + s.cb_size]) } else { 0 };
        if n == ML_ERROR || n == 0 { ml_close(s); return; }
        if n == ML_AGAIN { s.rready = false; return; }
        s.cb_last += n;
        ml_smtp_rejected(s, "client was rejected before greeting: ");
        s.cb_pos = 0;
        s.cb_last = 0;
        ml_out(s, "503 5.5.0 Improper use of SMTP command pipelining\r\n");
        s.quit = true;
    }
    ml_send(s, false);
}

// ngx_mail_auth_sleep_handler
fn ml_auth_sleep(s: MSess&, timedout: bool) {
    if !timedout { return; }
    if s.auth_wait {
        s.auth_wait = false;
        ml_ah_init(s);
        return;
    }
    s.rh = RH_AUTH;
    s.mail_state = 0;
    s.auth_method = AM_PLAIN;
    s.action = A_AUTH;
    ml_send(s, false);
    if !s.live { return; }
    ml_timer(s, 0, ml_srvs[s.srv].timeout);
    if s.rready { ml_auth_state(s, false); }
}

// ngx_mail_init_session and the protocols' init_session
fn ml_init_session(s: MSess&) {
    let S .= ml_srvs[s.srv];
    s.action = A_GREETING;
    s.wh = WH_SEND;
    if s.proto == MP_IMAP {
        ml_out(s, "* OK IMAP4 ready\r\n");
        s.rh = RH_INIT;
        ml_timer(s, 0, S.timeout);
        ml_send(s, false);
        return;
    }
    if s.proto == MP_POP3 {
        if (S.pop3_auth & (MA_APOP_EN | MA_CRAM_EN)) != 0 {
            ml_salt(s);
            var t: u8[>..<] = [];
            t.append("+OK POP3 ready ");
            t.append(ms_get(s, s.salt));
            ml_out(s, t);
        } else { ml_out(s, "+OK POP3 ready\r\n"); }
        s.rh = RH_INIT;
        ml_timer(s, 0, S.timeout);
        ml_send(s, false);
        return;
    }
    if S.rs < 0 { s.host = 1; ml_smtp_greeting(s); return; }
    if s.pfam != 4 && s.pfam != 6 { s.host = 2; ml_smtp_greeting(s); return; }
    // ngx_mail_smtp_init_session: the greeting waits for the client address and name
    s.action = A_RESOLVE_ADDR;
    s.rh = RH_BLOCK;
    s.wh = WH_BLOCK;
    rs_ep = ml_ep;
    let ci = if s.pfam == 6 {
        rs_ctx_new_addr6(S.rs, s.peer6, S.rs_timeout, RS_OWNER_MAIL + s.idx, s.gen)
    } else {
        rs_ctx_new_addr(S.rs, s.peer, S.rs_timeout, RS_OWNER_MAIL + s.idx, s.gen)
    };
    s.rs_ctx = ci;
    s.rs_name = false;
    if !rs_resolve_addr(ci) { ml_close(s); return; }
    if rs_is_done(ci) { ml_rs_addr_done(s, ci); }
}

// ngx_mail_smtp_greeting
fn ml_smtp_greeting(s: MSess&) {
    let S .= ml_srvs[s.srv];
    s.action = A_GREETING;
    s.wh = WH_SEND;
    ml_timer(s, 0, if S.smtp_delay > 0 { S.smtp_delay } else { S.timeout });
    if S.smtp_delay > 0 { s.rh = RH_DELAY; return; }
    s.rh = RH_INIT;
    ml_out(s, hs(S.smtp_greeting));
    ml_send(s, false);
}

// ngx_mail_smtp_resolve_addr_handler
fn ml_rs_addr_done(s: MSess&, ci: i64) {
    let st = rs_state(ci);
    var name: u8[>..] = [];
    name.append(rs_name(ci));
    s.rs_ctx = -1;
    rs_name_done(ci);
    if st != RS_OK {
        ml_log(s, 4, -1, str(s.addr, " could not be resolved (", st, ": ", rs_strerror(st), ")"));
        s.host = if st == RS_NXDOMAIN { 1 } else { 2 };
        ml_smtp_greeting(s);
        return;
    }
    var valid = name.len > 0;
    for ch in name { if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.') { valid = false; } }
    if !valid {
        ml_log(s, 4, -1, str(s.addr, " resolved to invalid host name \"", name, "\""));
        s.host = 2;
        ml_smtp_greeting(s);
        return;
    }
    s.hostname = ms_put(s, name);
    s.host = 3;
    // ngx_mail_smtp_resolve_name
    let S .= ml_srvs[s.srv];
    s.action = A_RESOLVE_NAME;
    let c2 = rs_ctx_new(S.rs, name, S.rs_timeout, RS_OWNER_MAIL + s.idx, s.gen);
    s.rs_ctx = c2;
    s.rs_name = true;
    if !rs_resolve(c2) { ml_close(s); return; }
    if rs_is_done(c2) { ml_rs_name_done(s, c2); }
}

// ngx_mail_smtp_resolve_name_handler: the name must resolve back to the client address
fn ml_rs_name_done(s: MSess&, ci: i64) {
    let st = rs_state(ci);
    if st != RS_OK {
        var name: u8[>..] = [];
        name.append(rs_name(ci));
        ml_log(s, 4, -1, str("\"", name, "\" could not be resolved (", st, ": ", rs_strerror(st), ")"));
        s.host = if st == RS_NXDOMAIN { 1 } else { 2 };
    } else {
        var off: i64 = 0;
        var n: i64 = 0;
        rs_take_results(ci, off, n);
        var found = false;
        for k in n {
            let a = rs_res_get(off + k);
            if s.pfam == 6 {
                if a.is6 {
                    var a6: u8[16] = [0; 16];
                    rs_addr_v6(a, a6);
                    if a6 == s.peer6 { found = true; }
                }
            } else if !a.is6 && a.a4 == s.peer {
                found = true;
            }
        }
        rs_free_results(off, n);
        if !found { s.host = 1; }
    }
    s.rs_ctx = -1;
    rs_name_done(ci);
    ml_smtp_greeting(s);
}

// Resolver waits of mail sessions that finished outside their own calls.
fn ml_rs_drain() {
    var k = 0;
    while k < up_rs_mail.len {
        let ci = up_rs_mail[k];
        k++;
        let idx = rs_owner(ci) - RS_OWNER_MAIL;
        if idx < 0 || idx >= ml_pool.items.len { rs_name_done(ci); continue; }
        var s .= ml_pool.items[idx];
        if !s.live || s.gen != rs_owner_gen(ci) || s.rs_ctx != ci { rs_name_done(ci); continue; }
        if s.rs_name { ml_rs_name_done(s, ci); } else { ml_rs_addr_done(s, ci); }
    }
    up_rs_mail.clear();
}

// ---- PROXY protocol from the client (ngx_proxy_protocol_read) and realip ----
fn ml_pp_port(b: const u8[:], p: i64, sep: u8, port: i64&) -> i64 {
    var i = p;
    while i < b.len && b[i] != sep { i++; }
    if i == b.len { return -1; }
    let n = ngx_atoi(b[p..i]);
    if n < 0 || n > 65535 { return -1; }
    port = n;
    return i + 1;
}
fn ml_pp_word(b: const u8[:], p: i64) -> i64 {
    var i = p;
    while i < b.len {
        let ch = b[i];
        if ch == ' ' { return i; }
        if ch != ':' && ch != '.' && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') && (ch < '0' || ch > '9') { return -1; }
        i++;
    }
    return -1;
}

// The header's length, or -1 (logged).
fn ml_pp_parse(s: MSess&, b: const u8[:]) -> i64 {
    let sig: u8[12] = [13, 10, 13, 10, 0, 13, 10, 'Q', 'U', 'I', 'T', 10];
    if b.len >= 16 && b[..12] == sig[..] {
        let version = b[12] >> 4;
        if version != 2 { ml_log(s, 4, -1, str("unknown PROXY protocol version: ", version)); return -1; }
        let len = ((b[14] as i64) << 8) + b[15];
        if b.len - 16 < len { ml_log(s, 4, -1, "header is too large"); return -1; }
        let end = 16 + len;
        if (b[12] & 0x0f) != 1 || (b[13] & 0x0f) != 1 { return end; }
        let family = b[13] >> 4;
        var src: u8[..64] = [];
        var dst: u8[..64] = [];
        if family == 1 {
            if len < 12 { return -1; }
            format(src, b[16], ".", b[17], ".", b[18], ".", b[19]);
            format(dst, b[20], ".", b[21], ".", b[22], ".", b[23]);
            s.pp_sport = ((b[24] as i64) << 8) + b[25];
            s.pp_dport = ((b[26] as i64) << 8) + b[27];
        } else if family == 2 {
            if len < 36 { return -1; }
            var a6: u8[16] = [0; 16];
            for k in 16 { a6[k] = b[16 + k]; }
            in_ntop6(src, a6);
            for k in 16 { a6[k] = b[32 + k]; }
            in_ntop6(dst, a6);
            s.pp_sport = ((b[48] as i64) << 8) + b[49];
            s.pp_dport = ((b[50] as i64) << 8) + b[51];
        } else { return end; }
        s.pp_src = ms_put(s, src);
        s.pp_dst = ms_put(s, dst);
        s.pp_have = true;
        return end;
    }
    var bad = b.len < 8 || !(b[..6] == "PROXY ");
    var p = 6;
    if !bad && b.len - p >= 7 && b[p..p + 7] == "UNKNOWN" {
        p += 7;
        while p < b.len - 1 {
            if b[p] == 13 && b[p + 1] == 10 { return p + 2; }
            p++;
        }
        bad = true;
    }
    var s_end = 0; var d_start = 0; var d_end = 0; var q = 0;
    var sport: i64 = 0;
    var dport: i64 = 0;
    if !bad { bad = b.len - p < 5 || !(b[p..p + 3] == "TCP") || (b[p + 3] != '4' && b[p + 3] != '6') || b[p + 4] != ' '; }
    if !bad { p += 5; s_end = ml_pp_word(b, p); bad = s_end < 0; }
    if !bad { d_start = s_end + 1; d_end = ml_pp_word(b, d_start); bad = d_end < 0; }
    if !bad { q = ml_pp_port(b, d_end + 1, ' ', sport); bad = q < 0; }
    if !bad { q = ml_pp_port(b, q, 13, dport); bad = q < 0 || q == b.len || b[q] != 10; }
    if bad {
        var e = 0;
        while e < b.len && b[e] != 13 && b[e] != 10 { e++; }
        ml_log(s, 4, -1, str("broken header: \"", b[..e], "\""));
        return -1;
    }
    s.pp_sport = sport;
    s.pp_dport = dport;
    s.pp_src = ms_put(s, b[p..s_end]);
    s.pp_dst = ms_put(s, b[d_start..d_end]);
    s.pp_have = true;
    return q + 1;
}

// ngx_mail_realip_handler
fn ml_realip(s: MSess&) {
    let S .= ml_srvs[s.srv];
    if S.rip_n == 0 || !s.pp_have { return; }
    var hit = false;
    for k in S.rip_n {
        let c .= ml_cidrs[S.rip_start + k];
        if c.fam == 1 && s.pfam == 1 { hit = true; }
        else if c.fam == 4 && s.pfam == 4 && (s.peer & c.mask) == c.addr { hit = true; }
        else if c.fam == 6 && s.pfam == 6 {
            var eq = true;
            for b in 16 { if (s.peer6[b] & c.m6[b]) != c.a6[b] { eq = false; break; } }
            if eq { hit = true; }
        }
    }
    if !hit { return; }
    var src: u8[..64] = [];
    {
        let t = ms_get(s, s.pp_src);
        src.append(t[..if t.len > 64 { 64 } else { t.len }]);
    }
    var ga = GAddr {};
    if !in_parse_addr(src, ga) { return; }
    s.pfam = ga.fam;
    s.peer = ga.v4;
    s.peer6 = ga.v6;
    s.peer_port = s.pp_sport;
    s.addr.clear();
    if s.pfam == 6 { in_ntop6(s.addr, s.peer6); } else { in_ntop4(s.addr, s.peer); }
}

fn ml_pp_handler(s: MSess&, timedout: bool) {
    if timedout { ml_timed_out(s); return; }
    var buf: u8[4096] = [0; 4096];
    let n = hio_recv_peek(s.fd, buf);
    if n < 0 {
        if -n == E_AGAIN {
            s.rready = false;
            if s.tm[0] == 0 { ml_timer(s, 0, ml_srvs[s.srv].timeout); }
            return;
        }
        ml_log(s, 7, -n, "recv() failed");
        ml_close(s);
        return;
    }
    let size = ml_pp_parse(s, buf[..n]);
    if size < 0 { ml_close(s); return; }
    if ml_rd(s, s.fd, buf[..size]) != size { ml_close(s); return; }
    ml_realip(s);
    if mt_listen_ssl(s) { mt_start(s); } else { ml_init_session(s); }
}

// ---- proxy (ngx_mail_proxy_module.c) ----
fn ml_proxy_close(s: MSess&) {
    ml_close_up(s);
    ml_close(s);
}
fn ml_proxy_ise(s: MSess&) {
    ml_close_up(s);
    ml_ise(s);
}
fn ml_proxy_up_error(s: MSess&) {
    ml_close_up(s);
    if s.ob_len == 0 { ml_ise(s); return; }
    s.quit = true;
    ml_send(s, false);
}

// ngx_mail_proxy_handler: from_client and write name the event (c == s->connection, ev->write).
fn ml_proxy(s: MSess&, from_client: bool, write: bool, timedout: bool) {
    if timedout {
        s.action = A_PROXY;
        if from_client { ml_log(s, 7, 110, "client timed out"); } else { ml_log(s, 7, 110, "upstream timed out"); }
        ml_proxy_close(s);
        return;
    }
    // the direction served: upstream to client for (client, write) and (upstream, read)
    let to_client = from_client == write;
    let src = if to_client { s.ufd } else { s.fd };
    let dst = if to_client { s.fd } else { s.ufd };
    var do_write = write;
    loop {
        let off = if to_client { s.xb_off } else { s.cb_off };
        let size0 = if to_client { s.xb_size } else { s.cb_size };
        var pos = if to_client { s.xb_pos } else { s.cb_pos };
        var last = if to_client { s.xb_last } else { s.cb_last };
        if do_write && last > pos {
            s.action = if to_client { A_PROXY_SC } else { A_PROXY_SU };
            let n = ml_wr(s, dst, hn_mem.items[off + pos..off + last]);
            if n == ML_ERROR { ml_proxy_close(s); return; }
            if n > 0 {
                pos += n;
                if pos == last { pos = 0; last = 0; }
            }
        }
        var again = false;
        let eof = if to_client { s.u_eof } else { s.c_eof };
        if size0 > last && !eof {
            s.action = if to_client { A_PROXY_RU } else { A_PROXY_RC };
            let n = ml_rd(s, src, hn_mem.items[off + last..off + size0]);
            if n > 0 { do_write = true; last += n; again = true; }
            else if n == ML_AGAIN { if to_client { s.urready = false; } else { s.rready = false; } }
            else { if to_client { s.u_eof = true; } else { s.c_eof = true; } }
        }
        if to_client { s.xb_pos = pos; s.xb_last = last; } else { s.cb_pos = pos; s.cb_last = last; }
        if !again { break; }
    }
    s.action = A_PROXY;
    if (s.c_eof && s.cb_pos == s.cb_last) || (s.u_eof && s.xb_pos == s.xb_last) || (s.c_eof && s.u_eof) {
        s.action = A_NONE;
        ml_log(s, 7, -1, "proxied session done");
        s.action = A_PROXY;
        ml_proxy_close(s);
        return;
    }
    if from_client { ml_timer(s, 0, ml_srvs[s.srv].px_timeout); }
}

// ngx_mail_proxy_read_response
fn ml_proxy_read_response(s: MSess&, state: i64) -> i64 {
    s.action = A_READ_UP;
    let n = if s.xb_last < s.xb_size { ml_recv(s.ufd, hn_mem.items[s.xb_off + s.xb_last..s.xb_off + s.xb_size]) } else { 0 };
    if n == ML_ERROR || n == 0 { return ML_ERROR; }
    if n == ML_AGAIN { s.urready = false; return ML_AGAIN; }
    s.xb_last += n;
    let b = ml_xb(s);
    let last = s.xb_last;
    if last - s.xb_pos < 4 { return ML_AGAIN; }
    if b[last - 2] != 13 || b[last - 1] != 10 {
        if last == s.xb_size {
            var l: u8[>..<] = [];
            l.append(b[s.xb_pos..last - 1]);
            ml_log(s, 4, -1, str("upstream sent too long response line: \"", l, "\""));
            return ML_ERROR;
        }
        return ML_AGAIN;
    }
    var p = s.xb_pos;
    if s.proto == MP_POP3 {
        if b[p] == '+' && b[p + 1] == 'O' && b[p + 2] == 'K' { return ML_OK; }
    } else if s.proto == MP_IMAP {
        if state == IM_START {
            if b[p] == '*' && b[p + 1] == ' ' && b[p + 2] == 'O' && b[p + 3] == 'K' { return ML_OK; }
        } else if state == IM_LOGIN || state == IM_USER {
            if b[p] == '+' { return ML_OK; }
        } else if state == IM_PASSWD {
            // an untagged CAPABILITY line before the tagged reply
            if b[p] == '*' && b[p + 1] == ' ' {
                p += 2;
                while p < last - 1 {
                    if b[p] == 13 && b[p + 1] == 10 { p += 2; break; }
                    p++;
                }
                if last - p < 4 { return ML_AGAIN; }
            }
            let tag = hn_mem.items[s.cb_off + s.tag_off..s.cb_off + s.tag_off + s.tag_len];
            if last - p >= s.tag_len + 2 && b[p..p + s.tag_len] == tag {
                p += s.tag_len;
                if b[p] == 'O' && b[p + 1] == 'K' { return ML_OK; }
            }
        }
    } else {
        var multi_pending = false;
        if b[p + 3] == '-' {
            var m = last - 7;
            while m > p {
                if b[m] == 13 && b[m + 1] == 10 { break; }
                m--;
            }
            if m <= p || b[m + 5] == '-' { multi_pending = true; }
        }
        if multi_pending { return ML_AGAIN; }
        if state == SM_START {
            if b[p] == '2' && b[p + 1] == '2' && b[p + 2] == '0' { return ML_OK; }
        } else if state == SM_HELO || state == SM_HELO_XCLIENT || state == SM_HELO_FROM || state == SM_HELO_AUTH || state == SM_FROM {
            if b[p] == '2' && b[p + 1] == '5' && b[p + 2] == '0' { return ML_OK; }
        } else if state == SM_XCLIENT || state == SM_XCLIENT_FROM || state == SM_XCLIENT_HELO || state == SM_XCLIENT_AUTH {
            if b[p] == '2' && (b[p + 1] == '2' || b[p + 1] == '5') && b[p + 2] == '0' { return ML_OK; }
        } else if state == SM_PLAIN {
            if b[p] == '2' && b[p + 1] == '3' && b[p + 2] == '5' { return ML_OK; }
        } else if state == SM_TO { return ML_OK; }
    }
    var line: u8[>..<] = [];
    line.append(b[p..last - 2]);
    if ml_srvs[s.srv].pass_err == 0 {
        ml_log(s, 4, -1, str("upstream sent invalid response: \"", line, "\""));
        return ML_ERROR;
    }
    ml_log(s, 7, -1, str("upstream sent invalid response: \"", line, "\""));
    var all: u8[>..<] = [];
    all.append(b[s.xb_pos..last]);
    ml_out(s, all);
    return ML_ERROR;
}

// The switch to plain proxying once the backend accepted the login.
fn ml_proxy_start(s: MSess&) {
    s.rh = RH_PROXY;
    s.wh = WH_PROXY;
    s.urh = URH_PROXY;
    s.uwh = UWH_PROXY;
    ml_timer(s, 0, ml_srvs[s.srv].px_timeout);
    ml_untimer(s, 2);
    s.action = A_NONE;
    ml_log(s, 7, -1, "client logged in");
    if s.cb_pos < s.cb_last || s.rready { ml_post(s, 3); }
    ml_proxy(s, true, true, false);
}

// ngx_mail_proxy_{pop3,imap,smtp}_handler
fn ml_proxy_auth(s: MSess&, timedout: bool) {
    let S .= ml_srvs[s.srv];
    if timedout {
        ml_log(s, 7, 110, "upstream timed out");
        ml_proxy_ise(s);
        return;
    }
    if s.px_pp { return; }
    let rc = ml_proxy_read_response(s, if s.proto == MP_POP3 { 0 } else { s.mail_state });
    if rc == ML_AGAIN { return; }
    if rc == ML_ERROR { ml_proxy_up_error(s); return; }
    var line: u8[>..<] = [];
    var v: u8[>..<] = [];
    if s.proto == MP_POP3 {
        if s.mail_state == P3_START {
            s.action = A_SEND_USER;
            v.append(ms_get(s, s.login));
            format(line, "USER ", v, "\r\n");
            s.mail_state = P3_USER;
        } else if s.mail_state == P3_USER {
            s.action = A_SEND_PASS;
            v.append(ms_get(s, s.passwd));
            format(line, "PASS ", v, "\r\n");
            s.mail_state = P3_PASSWD;
        } else { ml_proxy_start(s); return; }
    } else if s.proto == MP_IMAP {
        if s.mail_state == IM_START {
            s.action = A_SEND_LOGIN;
            if s.tag_len > 0 { line.append(hn_mem.items[s.cb_off + s.tag_off..s.cb_off + s.tag_off + s.tag_len]); }
            format(line, "LOGIN {", s.login.len, "}\r\n");
            s.mail_state = IM_LOGIN;
        } else if s.mail_state == IM_LOGIN {
            s.action = A_SEND_USER;
            v.append(ms_get(s, s.login));
            format(line, v, " {", s.passwd.len, "}\r\n");
            s.mail_state = IM_USER;
        } else if s.mail_state == IM_USER {
            s.action = A_SEND_PASS;
            v.append(ms_get(s, s.passwd));
            format(line, v, "\r\n");
            s.mail_state = IM_PASSWD;
        } else { ml_proxy_start(s); return; }
    } else {
        let st = s.mail_state;
        if st == SM_START {
            s.action = A_SEND_HELO;
            format(line, if s.esmtp || S.xclient != 0 { "EHLO " } else { "HELO " }, hs(S.name), "\r\n");
            if S.xclient != 0 { s.mail_state = SM_HELO_XCLIENT; }
            else if s.auth_method == AM_NONE { s.mail_state = SM_HELO_FROM; }
            else if S.px_smtp_auth != 0 { s.mail_state = SM_HELO_AUTH; }
            else { s.mail_state = SM_HELO; }
        } else if st == SM_HELO_XCLIENT {
            s.action = A_SEND_XCLIENT;
            line.append("XCLIENT ADDR=");
            if s.pfam == 6 { line.append("IPV6:"); }
            line.append(s.addr);
            if s.login.len > 0 && S.px_smtp_auth == 0 {
                line.append(" LOGIN=");
                v.append(ms_get(s, s.login));
                ml_escape(line, v, true);
            }
            format(line, " NAME=", ml_host(s), "\r\n");
            if s.helo.len > 0 { s.mail_state = SM_XCLIENT_HELO; }
            else if s.auth_method == AM_NONE { s.mail_state = SM_XCLIENT_FROM; }
            else if S.px_smtp_auth != 0 { s.mail_state = SM_XCLIENT_AUTH; }
            else { s.mail_state = SM_XCLIENT; }
        } else if st == SM_XCLIENT_HELO {
            s.action = A_SEND_CHELO;
            v.append(ms_get(s, s.helo));
            format(line, if s.esmtp { "EHLO " } else { "HELO " }, v, "\r\n");
            if s.auth_method == AM_NONE { s.mail_state = SM_HELO_FROM; }
            else if S.px_smtp_auth != 0 { s.mail_state = SM_HELO_AUTH; }
            else { s.mail_state = SM_HELO; }
        } else if st == SM_HELO_AUTH || st == SM_XCLIENT_AUTH {
            s.action = A_SEND_AUTH;
            if !s.has_passwd {
                ml_log(s, 4, -1, "no password available");
                ml_proxy_ise(s);
                return;
            }
            v.push(0);
            v.append(ms_get(s, s.login));
            v.push(0);
            v.append(ms_get(s, s.passwd));
            line.append("AUTH PLAIN ");
            ab_b64_encode(v, line);
            line.append("\r\n");
            s.mail_state = SM_PLAIN;
        } else if st == SM_HELO_FROM || st == SM_XCLIENT_FROM {
            s.action = A_SEND_FROM;
            v.append(ms_get(s, s.from));
            format(line, v, "\r\n");
            s.mail_state = SM_FROM;
        } else if st == SM_FROM {
            s.action = A_SEND_TO;
            v.append(ms_get(s, s.to));
            format(line, v, "\r\n");
            s.mail_state = SM_TO;
        } else {
            if s.auth_method == AM_NONE { s.xb_pos = 0; }
            else {
                let ok = "235 2.0.0 OK\r\n";
                hn_mem.items[s.xb_off..s.xb_off + ok.len].move_from(ok);
                s.xb_pos = 0;
                s.xb_last = ok.len;
            }
            ml_proxy_start(s);
            return;
        }
    }
    if ml_write(s.ufd, line) < line.len { ml_proxy_ise(s); return; }
    s.xb_pos = 0;
    s.xb_last = 0;
}

// ngx_mail_proxy_write_handler (with ngx_mail_proxy_send_proxy_protocol)
fn ml_proxy_write(s: MSess&) {
    if s.px_pp {
        s.action = A_SEND_PP;
        var h: u8[..128] = [];
        if s.pfam == 4 && s.lfam == 4 {
            format(h, "PROXY TCP4 ", s.addr, " ");
            in_ntop4(h, s.laddr);
            format(h, " ", s.peer_port, " ", s.lport, "\r\n");
        } else if s.pfam == 6 && s.lfam == 6 {
            format(h, "PROXY TCP6 ", s.addr, " ");
            in_ntop6(h, s.laddr6);
            format(h, " ", s.peer_port, " ", s.lport, "\r\n");
        } else { h.append("PROXY UNKNOWN\r\n"); }
        let n = ml_write(s.ufd, h);
        if n == ML_AGAIN { return; }
        if n == ML_ERROR { ml_proxy_ise(s); return; }
        if n != h.len {
            ml_log(s, 4, -1, "could not send PROXY protocol header at once");
            ml_proxy_ise(s);
            return;
        }
        s.px_pp = false;
    }
    if s.urready { ml_post(s, 2); }
}

// ngx_mail_proxy_init
fn ml_proxy_init(s: MSess&, fam: i64, addr: u32, addr6: u8[16], port: i64) {
    let S .= ml_srvs[s.srv];
    s.action = A_CONNECT;
    s.has_proxy = true;
    let rc = ml_connect(s, fam, addr, addr6, port);
    if rc < 0 { ml_proxy_ise(s); return; }
    ml_timer(s, 2, S.timeout);
    s.rh = RH_BLOCK;
    s.wh = WH_BLOCK;
    s.uwh = UWH_PWRITE;
    hn_grow(s.xb_off, s.xb_cap, if S.px_buffer > 0 { S.px_buffer } else { 1 });
    s.xb_size = S.px_buffer; s.xb_pos = 0; s.xb_last = 0;
    s.px_pp = S.px_pp != 0;
    s.ob_len = 0;
    s.urh = URH_PAUTH;
    s.mail_state = 0;
    if rc == 1 { return; }
    ml_proxy_write(s);
}

// ---- dispatch ----
fn ml_client_read(s: MSess&, timedout: bool) {
    match s.rh {
        RH_PP => { ml_pp_handler(s, timedout); },
        RH_INIT => { ml_init_protocol(s, timedout); },
        RH_AUTH => { ml_auth_state(s, timedout); },
        RH_DELAY => { ml_smtp_delay(s, timedout); },
        RH_SLEEP => { ml_auth_sleep(s, timedout); },
        RH_PROXY => { ml_proxy(s, true, false, timedout); },
        RH_SSL => { mt_handshake(s, timedout); },
        RH_STARTTLS => { mt_starttls(s, timedout); },
        _ => {},
    }
}
fn ml_client_write(s: MSess&, timedout: bool) {
    match s.wh {
        WH_SEND => { ml_send(s, timedout); },
        WH_PROXY => { ml_proxy(s, true, true, timedout); },
        WH_SSL => { mt_handshake(s, timedout); },
        _ => {},
    }
}
fn ml_up_read(s: MSess&, timedout: bool) {
    match s.urh {
        URH_AH => { ml_ah_read(s, timedout); },
        URH_PAUTH => { ml_proxy_auth(s, timedout); },
        URH_PROXY => { ml_proxy(s, false, false, timedout); },
        _ => {},
    }
}
fn ml_up_write(s: MSess&, timedout: bool) {
    match s.uwh {
        UWH_AH => { ml_ah_write(s, timedout); },
        UWH_PWRITE => { ml_proxy_write(s); },
        UWH_PROXY => { ml_proxy(s, false, true, timedout); },
        _ => {},
    }
}

fn ml_run_posted() {
    var k = 0;
    while k < ml_posted.len {
        let p = ml_posted[k];
        k++;
        var s .= ml_pool.items[p.idx];
        if !s.live || s.gen != p.gen { continue; }
        if p.kind == 0 { ml_client_read(s, false); }
        else if s.ufd >= 0 {
            if p.kind == 2 { ml_up_read(s, false); } else { ml_up_write(s, false); }
        }
    }
    ml_posted.clear();
}

fn ml_run_timers() {
    while ml_th.len > 0 && ml_th[0].when <= ht_mono {
        let t = heap_pop(ml_th) { a, b => a.when < b.when };
        if t.idx >= ml_pool.items.len { continue; }
        var s .= ml_pool.items[t.idx];
        if !s.live || s.gen != t.gen || s.tm[t.kind] != t.when { continue; }
        s.tm[t.kind] = 0;
        match t.kind {
            0 => { ml_client_read(s, true); },
            1 => { ml_client_write(s, true); },
            2 => { ml_up_read(s, true); },
            _ => { ml_up_write(s, true); },
        }
        ml_run_posted();
    }
    ml_run_posted();
}

// An epoll event with a TOK_MAIL token.
fn ml_event(token: u64, events: u32) {
    let idx = (token & 0xFFFFFFFF) as i64;
    let gen = ((token >> 32) & 0x07ffffff) as u32;
    if idx >= ml_pool.items.len { return; }
    var s .= ml_pool.items[idx];
    if !s.live || s.gen != gen { return; }
    var rd = (events & (EPOLLIN | EPOLLRDHUP | 8 | 16)) != 0;
    var wr = (events & (EPOLLOUT | 8 | 16)) != 0;
    if tl_nw > 0 && (token & TOK_MAIL_UP) == 0 && s.ssl != 0 && tl_xwait(s.ssl) != 0 { rd = true; wr = true; }
    if (token & TOK_MAIL_UP) != 0 {
        if s.ufd < 0 { return; }
        if rd { s.urready = true; ml_up_read(s, false); }
        if wr && s.live && s.gen == gen && s.ufd >= 0 { ml_up_write(s, false); }
    } else {
        if rd { s.rready = true; ml_client_read(s, false); }
        if wr && s.live && s.gen == gen { ml_client_write(s, false); }
    }
    ml_run_posted();
}

// Accepts the connections waiting on mail listener hc_socks[si]; counter is the connection counter shared with
// http (c->number), returned advanced.
fn ml_accept(si: i64, counter0: i64, http_live: i64) -> i64 {
    var counter = counter0;
    let lfd = hc_socks[si].fd as i32;
    let li = hc_socks[si].mail;
    for k in 64 {
        var pa: u8[24] = [0; 24];
        let fd = hio_accept_any(lfd, pa);
        if fd < 0 { break; }
        // ngx_get_connection: mail sessions come out of the same worker_connections as http connections
        if http_live + ml_live + hc_socks.len + 1 >= ccf.worker_connections {
            elog(L_ALERT, str(ccf.worker_connections, " worker_connections are not enough"));
            io_close(fd);
            continue;
        }
        hio_nodelay(fd);
        counter++;
        var idx: i64 = 0;
        if ml_pool.free_slots.len != 0 { idx = ml_pool.free_slots.pop(); ml_pool.items[idx] = MSess {}; }
        else { idx = ml_pool.items.len; ml_pool.items.push(MSess {}); }
        var s .= ml_pool.items[idx];
        ml_gen = (ml_gen + 1) & 0x07ffffff;
        if ml_gen == 0 { ml_gen = 1; }
        s.gen = ml_gen;
        s.idx = idx;
        s.live = true;
        s.fd = fd;
        s.ls = li;
        s.srv = ml_listens[li].srv;
        s.proto = ml_srvs[s.srv].proto;
        s.number = counter;
        s.pfam = pa[0];
        s.peer_port = ((pa[2] as i64) << 8) | pa[3];
        if s.pfam == 4 {
            s.peer = ((pa[4] as u32) << 24) | ((pa[5] as u32) << 16) | ((pa[6] as u32) << 8) | pa[7];
            in_ntop4(s.addr, s.peer);
        } else if s.pfam == 6 {
            for j in 16 { s.peer6[j] = pa[4 + j]; }
            in_ntop6(s.addr, s.peer6);
        } else { s.addr.append("unix:"); }
        var la: u8[24] = [0; 24];
        if hio_sockname_any(fd, la) == 0 {
            s.lfam = la[0];
            s.lport = ((la[2] as i64) << 8) | la[3];
            if s.lfam == 4 {
                s.laddr = ((la[4] as u32) << 24) | ((la[5] as u32) << 16) | ((la[6] as u32) << 8) | la[7];
            } else if s.lfam == 6 {
                for j in 16 { s.laddr6[j] = la[4 + j]; }
            }
        }
        ml_live++;
        let token = TOK_MAIL | ((s.gen as u64) << 32) | (idx as u64);
        io_epoll_ctl(ml_ep, 1, fd, token, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
        var m: u8[>..] = [];
        format(m, "client ", s.addr);
        if s.pfam != 1 { format(m, ":", s.peer_port); }
        format(m, " connected to ", hs(ml_listens[li].text));
        ml_log(s, 7, -1, m);
        s.in_session = true;
        s.action = A_GREETING;
        if ml_listens[li].pp {
            s.action = A_PP;
            s.rh = RH_PP;
            ml_timer(s, 0, ml_srvs[s.srv].timeout);
            continue;
        }
        if mt_listen_ssl(s) { mt_start(s); } else { ml_init_session(s); }
    }
    ml_run_posted();
    return counter;
}

// worker_shutdown_timeout expired: every session is closed (c->close).
fn ml_close_all() {
    for i in ml_pool.items.len {
        var s .= ml_pool.items[i];
        if !s.live { continue; }
        if s.rh == RH_PROXY { s.action = A_PROXY; ml_log(s, 7, -1, "shutdown timeout"); }
        ml_close(s);
    }
}
