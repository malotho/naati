// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The stream module's sessions (ngx_stream_handler.c, the phase engine of ngx_stream_core_module.c, and the
// realip, limit_conn, access, ssl_preread, set, return, proxy, log and variables modules). Sessions are a pool of
// their own that shares the worker's epoll set, clock and byte store (hn_mem) with http and mail; events carry a
// TOK_STREAM token. Proxying copies bytes through one buffer per direction (proxy_buffer_size), allocated once
// per session: nothing is allocated per chunk.
import std;
import slot_pool;
import slice_pool;
import core.sys;
import core.hash;
import tls.tio;
import core.coreconf;
import core.errlog;
import core.syslog;
import http.hsys;
import http.htime;
import http.hstate;
import http.hlog;
import http.hpp;
import http.hlimit;
import http.hmapvar;
import conf.inet;
import conf.values;
import conf.hkeys;
import conf.http_conf;
import conf.http_compile;
import conf.http_map;
import conf.http_limit;
import conf.http_access;
import conf.http_upstream;
import conf.http_rewrite;
import conf.stream_conf;
import upstream.upeer;
import upstream.uresolver;
import upstream.uengine;
import stream.stls;
import tls.tls;

// ---- tokens: top nibble 0xC (tested before mail's bit 63 and after the listen/signal 0xFFFFFFFx words) ----
let TOK_STREAM: u64 = 0xC000000000000000;
let TOK_STREAM_UP: u64 = 0x0800000000000000;
fn ss_token(t: u64) -> bool { return (t >> 60) == 0xC; }

let SS_OK = 0;
let SS_AGAIN = -2;
let SS_DECLINED = -5;
let SS_ERROR = -1;

// read/write handlers of the client and upstream connections
let SRH_NONE = 0; let SRH_PP = 1; let SRH_PHASES = 2; let SRH_PROXY = 3;
let SWH_NONE = 0; let SWH_RETURN = 1; let SWH_PROXY = 2; let SWH_PHASES = 3;
let SUH_NONE = 0; let SUH_CONNECT = 1; let SUH_PROXY = 2;

// c->log->action
let SS_ACTIONS = ["", "initializing session", "reading PROXY protocol", "prereading client data", "returning text",
                  "connecting to upstream", "proxying and reading from upstream", "proxying and sending to client",
                  "proxying and reading from client", "proxying and sending to upstream", "proxying connection", "SSL handshaking"];
let SA_NONE = 0; let SA_INIT = 1; let SA_PP = 2; let SA_PREREAD = 3; let SA_RETURN = 4; let SA_CONNECT = 5;
let SA_READ_UP = 6; let SA_SEND_CLIENT = 7; let SA_READ_CLIENT = 8; let SA_SEND_UP = 9; let SA_PROXY = 10;

// One upstream connection attempt (ngx_stream_upstream_state_t); the peer name is in the session's text store.
struct SUst { n_off: i64 = 0, n_len: i64 = 0, connect: i64 = -1, first: i64 = -1, resp: i64 = -1, rcvd: i64 = 0, sent: i64 = 0 }
var ss_usts = slice_pool<SUst> {};

struct SSess {
    live: bool = false, gen: u32 = 0, idx: i64 = 0,
    fd: i32 = -1, ufd: i32 = -1, udp: bool = false,
    srv: i64 = 0, ls: i64 = 0, sock: i64 = 0, number: i64 = 0,
    // the client address (after realip) and the one the connection came from
    pfam: i64 = 4, peer: u32 = 0, peer6: u8[16] = [0; 16], peer_port: i64 = 0, addr: u8[..64] = [],
    rip_set: bool = false, o_port: i64 = 0, o_addr: u8[..64] = [],
    praw: u8[24] = [0; 24],                                // the datagram peer as recvfrom gave it
    has_local: bool = false, udp_pkt: bool = false, lraw: u8[24] = [0; 24],       // the local address (getsockname / PKTINFO)
    start_ms: i64 = 0, status: i64 = 0, received: i64 = 0, sent: i64 = 0,
    phase: i64 = 0, action: i64 = 0, in_session: bool = false,
    rh: i64 = 0, wh: i64 = 0, uh: i64 = 0,
    tm: i64[4] = [0; 4],                                   // timers: client read, client write, upstream read, upstream write
    rready: bool = false, wready: bool = true, c_eof: bool = false, c_rdhup: bool = false,
    urready: bool = false, uwready: bool = false, u_eof: bool = false, u_err: bool = false,
    c_delayed: bool = false, u_delayed: bool = false,
    cb_off: i64 = 0, cb_cap: i64 = 0, cb_last: i64 = 0,                    // preread buffer; the first datagram
    db_off: i64 = 0, db_cap: i64 = 0, db_pos: i64 = 0, db_last: i64 = 0,   // client to upstream
    ub_off: i64 = 0, ub_cap: i64 = 0, ub_pos: i64 = 0, ub_last: i64 = 0,   // upstream to client; the text of "return"
    tb_off: i64 = 0, tb_cap: i64 = 0, tb_len: i64 = 0,                     // session strings
    vs_off: i64 = 0, vs_cap: i64 = 0, vs_len: i64 = 0,                     // variable values (set, map results)
    us_off: i64 = 0, us_cap: i64 = 0, us_n: i64 = 0,                       // upstream states (ss_usts)
    // PROXY protocol header received from the client: source text, destination text, TLVs in the run pb
    pp_have: bool = false, pb_off: i64 = 0, pb_cap: i64 = 0, pp_sl: i64 = 0, pp_dl: i64 = 0, pp_tl: i64 = 0,
    pp_sport: i64 = 0, pp_dport: i64 = 0,
    // limit_conn
    lc_status: i64 = 0, lc_n: i64 = 0, lc_z: i64[8] = [0; 8], lc_s: i64[8] = [0; 8], lc_h: u64[8] = [0; 8],
    // ssl_preread
    sp_have: bool = false, sp_v0: u8 = 0, sp_v1: u8 = 0, sp_host: u8[..256] = [], sp_has_host: bool = false,
    sp_alpn: u8[..256] = [], sp_has_alpn: bool = false,
    // proxy (ngx_stream_upstream_t)
    has_up: bool = false, connected: bool = false, send_pp: bool = false, pph: u8[..232] = [], pph_pos: i64 = 0,
    pre_sent: bool = false,                                // the first datagram went to the current upstream connection
    sel: UpSel = UpSel {}, ub: i64 = -1, peer_set: bool = false, tries: i64 = 0,
    direct: bool = false, d_unix: bool = false, d_fam: i64 = 4, d_addr: u32 = 0, d_addr6: u8[16] = [0; 16], d_port: i64 = 0, d_path: u8[..110] = [],
    rs_ctx: i64 = -1, ra_off: i64 = 0, ra_n: i64 = 0, dtry: i64 = 0, res_port: i64 = 0,
    pn_off: i64 = 0, pn_len: i64 = 0,                      // u->peer.name (session strings)
    bind_on: bool = false, bind_fam: i64 = 4, bind_addr: u32 = 0, bind_addr6: u8[16] = [0; 16], bind_port: i64 = 0,
    u_received: i64 = 0, u_sent: i64 = 0, requests: i64 = 0, responses: i64 = 0,
    up_rate: i64 = 0, down_rate: i64 = 0, start_sec: i64 = 0, u_start: i64 = 0, peer_start: i64 = 0,
    half_closed: bool = false, up_udp: bool = false,
    udp_next: i64 = -1, udp_hashed: bool = false,
    // TLS (stream/stls.goose): the client connection, the configuration it started with and the one of its context,
    // handshake in progress; the upstream connection (proxy_ssl)
    ssl: u64 = 0, ssl_t0: i64 = -1, ssl_tc: i64 = -1, ssl_hs: bool = false, ssl_rejected: bool = false, ssl_quiet: bool = false, ssl_ocspw: bool = false,
    ussl: u64 = 0, ussl_name: u8[..256] = [], ussl_cert_h: u64 = 0,
    pre_n: i64 = 0,                                        // bytes the preread phase saw
}

var ss_pool = slot_pool<SSess> {};
var ss_gen: u32 = 0;
var ss_live: i64 = 0;
var ss_ep: i32 = -1;
var ss_exiting: bool = false;

struct STimer { when: i64, idx: i64, gen: u32, kind: i64 }
var ss_th: STimer[>..<] = [];
struct SPost { idx: i64, gen: u32, kind: i64 }      // kind: 0 client read, 2 upstream read
var ss_posted: SPost[>..<] = [];
var ss_udp_heads: i64[1024] = [-1; 1024];
var ss_dgram: u8[>..<] = [];                         // the datagram being received (65536 bytes)
var ss_val: u8[>..<] = [];
var ss_text: u8[>..<] = [];

// ---- timers ----
fn ss_timer(s: SSess&, kind: i64, ms: i64) {
    let when = ht_mono + ms;
    s.tm[kind] = when;
    heap_push(ss_th, STimer { when: when, idx: s.idx, gen: s.gen, kind: kind }) { a, b => a.when < b.when };
}
fn ss_untimer(s: SSess&, kind: i64) { s.tm[kind] = 0; }

fn ss_timer_wait(t0: i32) -> i32 {
    if ss_posted.len > 0 || up_rs_ext.len > 0 { return 0; }
    if ss_th.len == 0 { return t0; }
    let d = ss_th[0].when - ht_mono;
    if d < t0 { return if d < 0 { 0 } else { d as i32 }; }
    return t0;
}

fn ss_post(s: SSess&, kind: i64) { ss_posted.push(SPost { idx: s.idx, gen: s.gen, kind: kind }); }

// ---- session strings (t must not be a slice of hn_mem) ----
fn ss_put(s: SSess&, t: const u8[:], off: i64&, len: i64&) {
    let at = s.tb_len;
    hn_grow(s.tb_off, s.tb_cap, at + t.len + 1);
    hn_mem.items[s.tb_off + at..s.tb_off + at + t.len].move_from(t);
    s.tb_len = at + t.len;
    off = at;
    len = t.len;
}
fn ss_get(s: SSess&, off: i64, len: i64) -> u8[:] { return hn_mem.items[s.tb_off + off..s.tb_off + off + len]; }

fn ss_srv(s: SSess&) -> SSrv& { return sm_srvs[s.srv]; }

// ---- variable values kept by the session: records of (index u32, found u8, length u32, bytes) ----
fn ss_u32_at(at: i64) -> i64 {
    return (hn_mem.items[at] as i64) | ((hn_mem.items[at + 1] as i64) << 8) | ((hn_mem.items[at + 2] as i64) << 16) | ((hn_mem.items[at + 3] as i64) << 24);
}
fn ss_u32_put(at: i64, v: i64) {
    hn_mem.items[at] = (v & 255) as u8; hn_mem.items[at + 1] = ((v >> 8) & 255) as u8;
    hn_mem.items[at + 2] = ((v >> 16) & 255) as u8; hn_mem.items[at + 3] = ((v >> 24) & 255) as u8;
}
// The newest record of variable idx: 1 found, 0 known not to exist, -1 no record. A found value is appended to out.
fn ss_vs_get(s: SSess&, idx: i64, out: u8[>..<]&) -> i64 {
    var p = 0;
    var hit = -1;
    while p < s.vs_len {
        let at = s.vs_off + p;
        let n = ss_u32_at(at + 5);
        if ss_u32_at(at) == idx { hit = p; }
        p += 9 + n;
    }
    if hit < 0 { return -1; }
    let at = s.vs_off + hit;
    if hn_mem.items[at + 4] == 0 { return 0; }
    let n = ss_u32_at(at + 5);
    out.append(hn_mem.items[at + 9..at + 9 + n]);
    return 1;
}
// v is not a slice of hn_mem.
fn ss_vs_put(s: SSess&, idx: i64, found: bool, v: const u8[:]) {
    let at0 = s.vs_len;
    hn_grow(s.vs_off, s.vs_cap, at0 + 9 + v.len);
    let at = s.vs_off + at0;
    ss_u32_put(at, idx);
    hn_mem.items[at + 4] = if found { 1 } else { 0 };
    ss_u32_put(at + 5, v.len);
    hn_mem.items[at + 9..at + 9 + v.len].move_from(v);
    s.vs_len = at0 + 9 + v.len;
}

// ---- addresses ----
fn ss_raw_text<T>(out: T&, raw: u8[24], with_port: bool) {
    if raw[0] == 4 {
        format(out, raw[4], ".", raw[5], ".", raw[6], ".", raw[7]);
        if with_port { format(out, ":", ((raw[2] as i64) << 8) | raw[3]); }
    } else if raw[0] == 6 {
        var a6: u8[16] = [0; 16];
        for k in 16 { a6[k] = raw[4 + k]; }
        if with_port { out.push('['); }
        in_ntop6(out, a6);
        if with_port { format(out, "]:", ((raw[2] as i64) << 8) | raw[3]); }
    } else { out.append("unix:"); }
}

// c->local_sockaddr (ngx_connection_local_sockaddr)
fn ss_local(s: SSess&) {
    if s.has_local { return; }
    s.has_local = true;
    if !s.udp && s.fd >= 0 {
        var raw: u8[24] = [0; 24];
        if hio_sockname_any(s.fd, raw) == 0 { s.lraw = raw; return; }
    }
    let k .= hc_socks[s.sock];
    let xi = hc_xa(k.addr);
    if xi < 0 {
        s.lraw[0] = 4; s.lraw[2] = ((k.port >> 8) & 255) as u8; s.lraw[3] = (k.port & 255) as u8;
        s.lraw[4] = ((k.addr >> 24) & 255) as u8; s.lraw[5] = ((k.addr >> 16) & 255) as u8;
        s.lraw[6] = ((k.addr >> 8) & 255) as u8; s.lraw[7] = (k.addr & 255) as u8;
    } else if hc_xaddrs[xi].fam == 6 {
        s.lraw[0] = 6; s.lraw[2] = ((k.port >> 8) & 255) as u8; s.lraw[3] = (k.port & 255) as u8;
        for j in 16 { s.lraw[4 + j] = hc_xaddrs[xi].a6[j]; }
    } else { s.lraw[0] = 1; }
}

fn ss_client(s: SSess&) -> GAddr {
    var a = GAddr { fam: s.pfam, v4: s.peer, port: s.peer_port };
    a.v6 = s.peer6;
    return a;
}

// ---- error log (ngx_stream_log_error; ctx false: the lines NGINX writes with the handler removed) ----
fn ss_log(s: SSess&, level: i64, err: i64, msg: const u8[:], ctx: bool) {
    let head = hc_locs[sm_srvs[s.srv].loc].errlog;
    if !hl_chain_wants(head, level) { return; }
    hl_prefix(level, s.number);
    hl_line.append(msg);
    hl_errno(err);
    if ctx && s.in_session {
        if s.action > 0 { format(hl_line, " while ", SS_ACTIONS[s.action]); }
        format(hl_line, ", ", if s.udp { "udp " } else { "" }, "client: ", s.addr, ", server: ", hs(sm_listens[s.ls].text));
        if s.has_up {
            if s.pn_len > 0 {
                var u: u8[>..] = [];
                u.append(ss_get(s, s.pn_off, s.pn_len));
                format(hl_line, ", upstream: \"", u, "\"");
            }
            format(hl_line, ", bytes from/to client:", s.received, "/", s.sent, ", bytes from/to upstream:", s.u_received, "/", s.u_sent);
        }
    }
    hl_cap(2047);
    hl_line.push(10);
    hl_write_chain(head, level, hl_line);
}

// ngx_connection_error's level for an upstream connection (log_error NGX_ERROR_ERR)
fn ss_up_level(e: i64) -> i64 {
    return if e == 111 || e == 104 || e == 32 || e == 107 || e == 110 || e == 101 || e == 100 || e == 112 || e == 113 || e == 22 { 4 } else { 2 };
}

// ---------------------------------------------------------------- variables
fn ss_msec_text(out: u8[>..<]&, ms: i64) {
    format(out, ms / 1000, ".");
    let f = ms % 1000;
    if f < 100 { out.push('0'); }
    if f < 10 { out.push('0'); }
    format(out, f);
}

fn ss_pp_var(s: SSess&, id: i64, name: const u8[:], out: u8[>..<]&) -> bool {
    if !s.pp_have { return false; }
    if id == V_PP_ADDR { out.append(hn_mem.items[s.pb_off..s.pb_off + s.pp_sl]); return true; }
    if id == V_PP_SADDR { out.append(hn_mem.items[s.pb_off + s.pp_sl..s.pb_off + s.pp_sl + s.pp_dl]); return true; }
    if id == V_PP_PORT { format(out, s.pp_sport); return true; }
    if id == V_PP_SPORT { format(out, s.pp_dport); return true; }
    var all: u8[>..<] = [];
    let base = s.pb_off + s.pp_sl + s.pp_dl;
    all.append(hn_mem.items[base..base + s.pp_tl]);
    var nm: u8[..128] = [];
    nm.append(name[..if name.len > 128 { 128 } else { name.len }]);
    var err: u8[..200] = [];
    let found = pp_tlv_find(all, nm, out, err);
    if err.len > 0 { ss_log(s, 4, -1, err, true); }
    return found;
}

// $upstream_*: one value per connection attempt, ", " between them.
fn ss_up_var(s: SSess&, id: i64, out: u8[>..<]&) -> bool {
    if s.us_n == 0 { return false; }
    for i in s.us_n {
        if i > 0 { out.append(", "); }
        let st = ss_usts.items[s.us_off + i];
        if id == V_UP_ADDR { out.append(ss_get(s, st.n_off, st.n_len)); }
        else if id == V_UP_BYTES_SENT { format(out, st.sent); }
        else if id == V_UP_BYTES_RECEIVED { format(out, st.rcvd); }
        else {
            let ms = if id == V_UP_CONNECT_TIME { st.connect } else if id == V_S_UP_FIRST_BYTE { st.first } else { st.resp };
            if ms < 0 { out.push('-'); } else { ss_msec_text(out, ms); }
        }
    }
    return true;
}

// One built-in variable appended to out; false when it is not found.
fn ss_var(s: SSess&, id: i64, name: const u8[:], out: u8[>..<]&) -> bool {
    if id >= V_SSL_FIRST && id < V_SSL_LAST { return tl_var(s.ssl, id, out); }
    match id {
        V_REMOTE_ADDR => { out.append(s.addr); return true; },
        V_BINARY_REMOTE_ADDR => {
            if s.pfam == 4 { out.push(((s.peer >> 24) & 255) as u8); out.push(((s.peer >> 16) & 255) as u8); out.push(((s.peer >> 8) & 255) as u8); out.push((s.peer & 255) as u8); }
            else if s.pfam == 6 { for k in 16 { out.push(s.peer6[k]); } }
            else { out.append(s.addr); }
            return true;
        },
        V_REMOTE_PORT => { if s.peer_port > 0 && s.peer_port < 65536 { format(out, s.peer_port); } return true; },
        V_PP_ADDR, V_PP_PORT, V_PP_SADDR, V_PP_SPORT, V_PP_TLV => { return ss_pp_var(s, id, name, out); },
        V_SERVER_ADDR => {
            ss_local(s);
            if s.lraw[0] == 1 { out.append(hs(sm_listens[s.ls].text)); } else { ss_raw_text(out, s.lraw, false); }
            return true;
        },
        V_SERVER_PORT => {
            ss_local(s);
            let p = ((s.lraw[2] as i64) << 8) | s.lraw[3];
            if s.lraw[0] != 1 && p > 0 { format(out, p); }
            return true;
        },
        V_SERVER_NAME => { out.append(hs(sm_srvs[s.srv].name)); return true; },
        V_BYTES_SENT => { format(out, s.sent); return true; },
        V_S_BYTES_RECEIVED => { format(out, s.received); return true; },
        V_S_SESSION_TIME => { let d = ht_ms - s.start_ms; ss_msec_text(out, if d < 0 { 0 } else { d }); return true; },
        V_STATUS => {
            if s.status < 100 { out.push('0'); }
            if s.status < 10 { out.push('0'); }
            format(out, s.status);
            return true;
        },
        V_CONNECTION => { format(out, s.number); return true; },
        V_NGINX_VERSION => { out.append("1.30.8"); return true; },
        V_HOSTNAME => { out.append(hc_hostname); return true; },
        V_PID => { format(out, proc_getpid()); return true; },
        V_MSEC => { ss_msec_text(out, ht_ms); return true; },
        V_TIME_ISO8601 => { out.append(ht_iso); return true; },
        V_TIME_LOCAL => { out.append(ht_logt); return true; },
        V_S_PROTOCOL => { out.append(if s.udp { "UDP" } else { "TCP" }); return true; },
        V_UP_ADDR, V_UP_BYTES_SENT, V_UP_BYTES_RECEIVED, V_UP_CONNECT_TIME, V_S_UP_FIRST_BYTE, V_S_UP_SESSION_TIME => {
            return ss_up_var(s, id, out);
        },
        V_S_REALIP_ADDR => { out.append(if s.rip_set { s.o_addr[..] } else { s.addr[..] }); return true; },
        V_S_REALIP_PORT => {
            let p = if s.rip_set { s.o_port } else { s.peer_port };
            if p > 0 && p < 65536 { format(out, p); }
            return true;
        },
        V_S_LIMIT_CONN_STATUS => {
            if s.lc_status == 0 { return false; }
            out.append(match s.lc_status { 1 => "PASSED", 2 => "REJECTED", _ => "REJECTED_DRY_RUN" });
            return true;
        },
        V_S_PREREAD_PROTOCOL => {
            if !s.sp_have { return false; }
            if s.sp_v0 == 0 && s.sp_v1 == 2 { out.append("SSLv2"); }
            else if s.sp_v0 == 3 {
                out.append(match s.sp_v1 { 0 => "SSLv3", 1 => "TLSv1", 2 => "TLSv1.1", 3 => "TLSv1.2", 4 => "TLSv1.3", _ => "" });
            }
            return true;
        },
        V_S_PREREAD_NAME => { if !s.sp_have { return false; } out.append(s.sp_host); return true; },
        V_S_PREREAD_ALPN => { if !s.sp_have { return false; } out.append(s.sp_alpn); return true; },
        _ => { return false; },
    }
    return false;
}

// The captures of the last map regex that matched (s->captures): valid for the session that set them.
var ss_cap_subj: u8[>..<] = [];
var ss_cap_ov: i32[20] = [0; 20];
var ss_cap_n: i64 = 0;
var ss_cap_idx: i64 = -1;
var ss_cap_gen: u32 = 0;

fn ss_capture(s: SSess&, n: i64, out: u8[>..<]&) -> bool {
    if ss_cap_idx != s.idx || ss_cap_gen != s.gen || n >= ss_cap_n { return false; }
    let b = ss_cap_ov[2 * n];
    let e = ss_cap_ov[2 * n + 1];
    if b < 0 || e < b { return false; }
    let b0 = b as i64;
    let e0 = e as i64;
    out.append(ss_cap_subj[b0..e0]);
    return true;
}

// ngx_stream_map_find for the key hm_stk[base..]: the value index, or the default (-1: the empty value).
fn ss_mp_lookup(s: SSess&, mi: i64, base: i64) -> i64 {
    let M .= mp_maps[mi];
    var end = hm_stk.len;
    if M.hostnames && end > base && hm_stk[end - 1] == '.' { end--; }
    var low: u8[>..<] = [];
    for c in hm_stk[base..end] { low.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
    let v = hk_find(M.keys, low);
    if v >= 0 { return v; }
    if end > base && M.re_n > 0 {
        var subj: u8[>..<] = [];
        subj.append(hm_stk[base..end]);
        for k in M.re_n {
            let e = mp_res[M.re_start + k];
            var ov: i32[20] = [0; 20];
            let rc = re_match(e.re, subj, ov);
            if rc < 0 { continue; }
            ss_cap_subj.clear();
            ss_cap_subj.append(subj);
            ss_cap_ov = ov;
            ss_cap_n = if rc == 0 { 10 } else { rc as i64 };
            ss_cap_idx = s.idx;
            ss_cap_gen = s.gen;
            // the named groups are variables of the session
            let rv = hr_re_vars(e.re);
            if rv >= 0 {
                let R = hr_revars[rv];
                for j in R.n {
                    let cvar = hr_capvars[R.start + j];
                    let g = cvar.group * 2;
                    if g + 1 < 20 && ov[g] >= 0 && ov[g + 1] >= ov[g] {
                        let b0 = ov[g] as i64;
                        let b1 = ov[g + 1] as i64;
                        ss_vs_put(s, cvar.uvar, true, subj[b0..b1]);
                    }
                    else { ss_vs_put(s, cvar.uvar, true, ""); }
                }
            }
            return e.val;
        }
    }
    return M.def;
}

fn ss_geo_addr(t: const u8[:], a: GAddr&) -> bool { return geo_parse_addr(t, a); }

// Appends the value of variable idx (hc_uvars) to hm_stk: a value the session holds (set, a named capture, a
// result computed before), else the module's computation, kept for the session unless the variable is volatile.
recursive fn ss_uvar_stk(s: SSess&, idx: i64) -> bool {
    let u = hc_uvars[idx];
    let rec = ss_vs_get(s, idx, hm_stk);
    if rec >= 0 { return rec == 1; }
    if u.mod == 0 { return true; }       // a "set" variable not set in this session: the empty value
    let base = hm_stk.len;
    if u.mod == UM_MAP {
        ss_eval_stk(s, mp_maps[u.midx].src);
        let vi = ss_mp_lookup(s, u.midx, base);
        hm_stk.resize(base);
        if vi >= 0 { ss_eval_stk(s, mp_vals[vi]); }
    } else if u.mod == UM_GEO {
        var a = GAddr {};
        var ok = true;
        if geo_list[u.midx].has_src {
            ok = ss_op_stk(s, hc_ops[geo_list[u.midx].src.start]);
            if ok { ok = ss_geo_addr(hm_stk[base..], a); }
            hm_stk.resize(base);
        } else {
            a = ss_client(s);
            ok = s.pfam != 1;
        }
        geo_lookup(u.midx, a, ok);
    } else if u.mod == UM_SPLIT {
        ss_eval_stk(s, sc_list[u.midx].src);
        let vi = sc_pick(u.midx, base);
        hm_stk.resize(base);
        if vi >= 0 { hm_stk.append(hs(sc_parts[vi].val)); }
    }
    if !u.nocache { ss_vs_put(s, idx, true, hm_stk[base..]); }
    return true;
}

fn ss_op_stk(s: SSess&, o: COp) -> bool {
    if o.kind == V_CAPTURE { return ss_capture(s, o.a, hm_stk); }
    if o.kind == V_USER { return ss_uvar_stk(s, o.a); }
    return ss_var(s, o.kind, hc_text[o.a..o.a + o.b], hm_stk);
}

fn ss_eval_stk(s: SSess&, cv: CVal) {
    for i in cv.n {
        let o = hc_ops[cv.start + i];
        if o.kind == 0 { hm_stk.append(hc_text[o.a..o.a + o.b]); continue; }
        ss_op_stk(s, o);
    }
}

// Evaluates a complex value, appending to out (ngx_stream_complex_value).
fn ss_eval(s: SSess&, cv: CVal, out: u8[>..<]&) {
    let base = hm_stk.len;
    for i in cv.n {
        let o = hc_ops[cv.start + i];
        if o.kind == 0 { hm_stk.append(hc_text[o.a..o.a + o.b]); continue; }
        ss_op_top(s, o);
    }
    out.append(hm_stk[base..]);
    hm_stk.resize(base);
}

// One op appended to hm_stk from outside the variable cycle (which is entered only through ss_uvar_stk).
fn ss_op_top(s: SSess&, o: COp) -> bool {
    if o.kind == V_CAPTURE { return ss_capture(s, o.a, hm_stk); }
    if o.kind == V_USER { return ss_uvar_stk(s, o.a); }
    return ss_var(s, o.kind, hc_text[o.a..o.a + o.b], hm_stk);
}

// One op for the log: its value appended to out; false when the variable is not found.
fn ss_op(s: SSess&, o: COp, out: u8[>..<]&) -> bool {
    let base = hm_stk.len;
    let found = ss_op_top(s, o);
    out.append(hm_stk[base..]);
    hm_stk.resize(base);
    return found;
}

// ---------------------------------------------------------------- access log (ngx_stream_log_module)
fn ss_access_log(s: SSess&) {
    let L .= hc_locs[sm_srvs[s.srv].loc];
    if L.alog_off { return; }
    for i in L.alog_n {
        let a = hc_alogs[L.alog_start + i];
        if a.has_cond {
            hl_val.clear();
            ss_eval(s, a.cond, hl_val);
            if hl_val.len == 0 || (hl_val.len == 1 && hl_val[0] == '0') { continue; }
        }
        let f = hc_fmts[a.fmt];
        hl_lbuf.clear();
        for k in f.cv.n {
            let o = hc_ops[f.cv.start + k];
            if o.kind == 0 { hl_lbuf.append(hc_text[o.a..o.a + o.b]); continue; }
            hl_val.clear();
            let found = ss_op(s, o, hl_val);
            if f.escape == 0 {
                if !found { hl_lbuf.push('-'); } else { hl_escape_default(hl_lbuf, hl_val); }
            } else if f.escape == 1 {
                if found { hl_escape_json(hl_lbuf, hl_val); }
            } else {
                if found { hl_lbuf.append(hl_val); }
            }
        }
        if a.syslog >= 0 { sl_send(a.syslog, -1, hl_lbuf); continue; }
        hl_lbuf.push(10);
        if a.vpath {
            // a file name with variables: opened for each write (ngx_stream_log_script_write)
            ss_text.clear();
            ss_eval(s, a.pcv, ss_text);
            let fd = io_open_append(ss_text);
            if fd < 0 {
                var m: u8[>..] = [];
                format(m, "open() \"", ss_text, "\" failed");
                ss_log(s, 3, -(fd as i64), m, true);
                continue;
            }
            io_write(fd, hl_lbuf);
            io_close(fd);
            continue;
        }
        if hc_logfiles[a.file].buf_size > 0 { hl_buf_write(a.file, hl_lbuf); continue; }
        let fd = hc_logfiles[a.file].fd;
        if fd != hl_batch_fd { hl_flush(); hl_batch_fd = fd; hl_batch_gz = hc_logfiles[a.file].gz; }
        hl_batch.append(hl_lbuf);
        if hl_batch.len > 65536 { hl_flush(); }
    }
}

// ---------------------------------------------------------------- closing
fn ss_udp_hash(sock: i64, raw: u8[24]) -> i64 {
    return (hash_keyed_u64(sock as! u64, raw[..]) & 1023) as i64;
}

// ngx_delete_udp_connection
fn ss_udp_unhash(s: SSess&) {
    if !s.udp_hashed { return; }
    s.udp_hashed = false;
    let b = ss_udp_hash(s.sock, s.praw);
    var cur = ss_udp_heads[b];
    var prev: i64 = -1;
    while cur >= 0 {
        if cur == s.idx {
            if prev < 0 { ss_udp_heads[b] = s.udp_next; } else { ss_pool.items[prev].udp_next = s.udp_next; }
            break;
        }
        prev = cur;
        cur = ss_pool.items[cur].udp_next;
    }
    s.udp_next = -1;
}

fn ss_close_up(s: SSess&) {
    if s.ussl != 0 { tls_shutdown(s.ussl, if s.u_err { 1 } else { 0 }); tl_free(s.ussl); s.ussl = 0; }
    if s.ufd >= 0 { io_close(s.ufd); s.ufd = -1; }
    s.tm[2] = 0; s.tm[3] = 0;
    s.uh = SUH_NONE;
    s.urready = false; s.uwready = false; s.u_eof = false; s.u_delayed = false;
    s.connected = false;
}

fn ss_lc_release(s: SSess&) {
    for i in s.lc_n { lc_release(lz_zones[s.lc_z[i]], s.lc_s[i], s.lc_h[i]); }
    s.lc_n = 0;
}

// ngx_stream_close_connection
fn ss_close(s: SSess&) {
    if !s.live { return; }
    ss_close_up(s);
    ss_udp_unhash(s);
    if s.rs_ctx >= 0 { rs_name_done(s.rs_ctx); s.rs_ctx = -1; }
    rs_free_results(s.ra_off, s.ra_n);
    s.ra_n = 0;
    ss_lc_release(s);
    st_close(s);
    if s.fd >= 0 && !s.udp { io_close(s.fd); }
    s.fd = -1;
    hn_free_run(s.cb_off, s.cb_cap);
    hn_free_run(s.db_off, s.db_cap);
    hn_free_run(s.ub_off, s.ub_cap);
    hn_free_run(s.tb_off, s.tb_cap);
    hn_free_run(s.vs_off, s.vs_cap);
    hn_free_run(s.pb_off, s.pb_cap);
    if s.us_cap > 0 { ss_usts.free_slice(ss_usts.items[s.us_off..s.us_off + s.us_cap]); s.us_cap = 0; s.us_n = 0; }
    s.live = false;
    s.gen = (s.gen + 1) & 0x07ffffff;
    ss_live--;
    ss_pool.free(s.idx);
}

// ngx_stream_finalize_session
fn ss_finalize(s: SSess&, rc: i64) {
    s.status = rc;
    ss_access_log(s);
    ss_close(s);
}

// ---------------------------------------------------------------- phases
// ngx_stream_realip_handler
fn ss_realip(s: SSess&) {
    let S .= sm_srvs[s.srv];
    if S.rip_n == 0 || !s.pp_have { return; }
    var trusted = false;
    for k in S.rip_n {
        let c .= sm_cidrs[S.rip_start + k];
        if c.fam != s.pfam { continue; }
        if c.fam == 1 { trusted = true; }
        else if c.fam == 4 { if (s.peer & c.mask) == c.addr { trusted = true; } }
        else {
            var eq = true;
            for n in 16 { if (s.peer6[n] & c.m6[n]) != c.a6[n] { eq = false; } }
            if eq { trusted = true; }
        }
    }
    if !trusted { return; }
    var t: u8[..64] = [];
    t.append(hn_mem.items[s.pb_off..s.pb_off + s.pp_sl]);
    var a = GAddr {};
    if !geo_parse_addr(t, a) { return; }
    s.rip_set = true;
    s.o_addr = s.addr;
    s.o_port = s.peer_port;
    s.pfam = a.fam;
    s.peer = a.v4;
    s.peer6 = a.v6;
    s.peer_port = s.pp_sport;
    s.addr.clear();
    s.addr.append(t);
}

// ngx_stream_limit_conn_handler: 0 to go on, else the status the session ends with.
fn ss_limit_conn(s: SSess&) -> i64 {
    let L .= hc_locs[sm_srvs[s.srv].loc];
    var key: u8[>..<] = [];
    for i in L.lc_n {
        let lim = lz_limits[L.lc_start + i];
        let Z .= lz_zones[lim.zone];
        key.clear();
        ss_eval(s, Z.key, key);
        if key.len == 0 { continue; }
        if key.len > 255 {
            ss_log(s, 4, -1, str("the value of the \"", hs(Z.key_text), "\" key is more than 255 bytes: \"", key, "\""), true);
            continue;
        }
        s.lc_status = 1;
        var node: i64 = -1;
        var kh: u64 = 0;
        let rc = lc_take(Z, lim.conn, key, node, kh);
        if rc != 0 {
            if rc == 1 {
                ss_log(s, L.lc_level, -1, str("limiting connections", if L.lc_dry { ", dry run," } else { "" }, " by zone \"", hs(Z.name), "\""), true);
            }
            if rc == 2 { hn_zone_log(3, str("ngx_slab_alloc() failed: no memory in limit_conn_zone \"", hs(Z.name), "\"")); }
            ss_lc_release(s);
            if L.lc_dry { s.lc_status = 3; return 0; }
            s.lc_status = 2;
            return 503;
        }
        if s.lc_n < 8 { s.lc_z[s.lc_n] = lim.zone; s.lc_s[s.lc_n] = node; s.lc_h[s.lc_n] = kh; s.lc_n++; }
        else { lc_release(Z, node, kh); }
    }
    return 0;
}

// ngx_stream_access_handler: 0 allowed or no rule, 403 denied.
fn ss_access(s: SSess&) -> i64 {
    let L .= hc_locs[sm_srvs[s.srv].loc];
    if L.ac_n == 0 { return 0; }
    var fam = s.pfam;
    var peer = s.peer;
    if fam == 6 {
        var mapped = s.peer6[10] == 0xff && s.peer6[11] == 0xff;
        for k in 10 { if s.peer6[k] != 0 { mapped = false; } }
        if mapped { fam = 4; peer = ((s.peer6[12] as u32) << 24) | ((s.peer6[13] as u32) << 16) | ((s.peer6[14] as u32) << 8) | s.peer6[15]; }
    }
    for k in L.ac_n {
        let rule .= hc_acrules[L.ac_start + k];
        if rule.c.fam != fam { continue; }
        var hit = fam == 1;
        if fam == 4 { hit = (peer & rule.c.mask) == rule.c.addr; }
        if fam == 6 {
            hit = true;
            for n in 16 { if (s.peer6[n] & rule.c.m6[n]) != rule.c.a6[n] { hit = false; } }
        }
        if hit {
            if !rule.deny { return 0; }
            ss_log(s, 4, -1, "access forbidden by rule", true);
            return 403;
        }
    }
    return 0;
}

// ---- ssl_preread: the ClientHello in the peeked bytes (ngx_stream_ssl_preread_module) ----
struct SpCur { pos: i64 = 0, left: i64 = 4, rc: i64 = 0 }

// Takes n bytes of the handshake: their offset in hsk, or -1 with c.rc set (SS_DECLINED: the message is shorter
// than the field; SS_AGAIN: more records are needed).
fn sp_need(c: SpCur&, hsk: const u8[:], n: i64) -> i64 {
    if c.left < n { c.rc = SS_DECLINED; return -1; }
    if hsk.len - c.pos < n { c.rc = SS_AGAIN; return -1; }
    let at = c.pos;
    c.pos += n;
    c.left -= n;
    return at;
}

fn sp_parse(s: SSess&, hsk: const u8[:]) -> i64 {
    var c = SpCur {};
    var at = sp_need(c, hsk, 4);
    if at < 0 { return c.rc; }
    if hsk[at] != 1 { return SS_DECLINED; }
    c.left = ((hsk[at + 1] as i64) << 16) + ((hsk[at + 2] as i64) << 8) + hsk[at + 3];
    at = sp_need(c, hsk, 2);
    if at < 0 { return c.rc; }
    s.sp_v0 = hsk[at]; s.sp_v1 = hsk[at + 1];
    if sp_need(c, hsk, 32) < 0 { return c.rc; }
    at = sp_need(c, hsk, 1);
    if at < 0 { return c.rc; }
    if sp_need(c, hsk, hsk[at]) < 0 { return c.rc; }
    at = sp_need(c, hsk, 2);
    if at < 0 { return c.rc; }
    if sp_need(c, hsk, ((hsk[at] as i64) << 8) + hsk[at + 1]) < 0 { return c.rc; }
    at = sp_need(c, hsk, 1);
    if at < 0 { return c.rc; }
    if sp_need(c, hsk, hsk[at]) < 0 { return c.rc; }
    if c.left == 0 { return SS_OK; }
    at = sp_need(c, hsk, 2);
    if at < 0 { return c.rc; }
    if c.left != ((hsk[at] as i64) << 8) + hsk[at + 1] { return SS_DECLINED; }
    loop {
        if c.left == 0 { return SS_OK; }
        at = sp_need(c, hsk, 4);
        if at < 0 { return c.rc; }
        var ext = ((hsk[at + 2] as i64) << 8) + hsk[at + 3];
        let t0 = hsk[at];
        let t1 = hsk[at + 1];
        if t0 == 0 && t1 == 0 {
            if s.sp_has_host { return SS_DECLINED; }
            at = sp_need(c, hsk, 2);
            if at < 0 { return c.rc; }
            if ext < 5 || ext != 2 + ((hsk[at] as i64) << 8) + hsk[at + 1] { return SS_DECLINED; }
            ext -= 2;
            at = sp_need(c, hsk, 3);
            if at < 0 { return c.rc; }
            if hsk[at] != 0 { return SS_DECLINED; }
            let size = ((hsk[at + 1] as i64) << 8) + hsk[at + 2];
            if ext < 3 + size { return SS_DECLINED; }
            ext -= 3 + size;
            at = sp_need(c, hsk, size);
            if at < 0 { return c.rc; }
            s.sp_has_host = true;
            s.sp_host.clear();
            let hn = if size > 256 { 256 } else { size };
            s.sp_host.append(hsk[at..at + hn]);
            if sp_need(c, hsk, ext) < 0 { return c.rc; }
            continue;
        }
        if t0 == 0 && t1 == 16 {
            if s.sp_has_alpn { return SS_DECLINED; }
            at = sp_need(c, hsk, 2);
            if at < 0 { return c.rc; }
            if ext < 4 || ext != 2 + ((hsk[at] as i64) << 8) + hsk[at + 1] { return SS_DECLINED; }
            ext -= 2;
            s.sp_has_alpn = true;
            s.sp_alpn.clear();
            loop {
                at = sp_need(c, hsk, 1);
                if at < 0 { return c.rc; }
                let size: i64 = hsk[at];
                if size == 0 { return SS_DECLINED; }
                if ext < 1 + size { return SS_DECLINED; }
                ext -= 1 + size;
                at = sp_need(c, hsk, size);
                if at < 0 { return c.rc; }
                if s.sp_alpn.len + size + 1 <= 256 { s.sp_alpn.append(hsk[at..at + size]); }
                if ext == 0 { break; }
                if s.sp_alpn.len < 256 { s.sp_alpn.push(','); }
            }
            continue;
        }
        if t0 == 0 && t1 == 43 {
            at = sp_need(c, hsk, 1);
            if at < 0 { return c.rc; }
            let size: i64 = hsk[at];
            if ext < 3 || ext != 1 + size { return SS_DECLINED; }
            s.sp_v0 = 3; s.sp_v1 = 4;
            if sp_need(c, hsk, size) < 0 { return c.rc; }
            continue;
        }
        if sp_need(c, hsk, ext) < 0 { return c.rc; }
    }
    return SS_AGAIN;
}

// ngx_stream_ssl_preread_handler over the bytes peeked so far.
fn ss_ssl_preread(s: SSess&, b: const u8[:]) -> i64 {
    var hsk: u8[>..<] = [];
    var p = 0;
    s.sp_have = false; s.sp_has_host = false; s.sp_has_alpn = false;
    s.sp_host.clear(); s.sp_alpn.clear();
    while b.len - p >= 5 {
        if (b[p] & 0x80) != 0 && b[p + 2] == 1 && (b[p + 3] == 0 || b[p + 3] == 3) {
            s.sp_have = true;
            s.sp_v0 = b[p + 3]; s.sp_v1 = b[p + 4];
            return SS_OK;
        }
        if b[p] != 0x16 || b[p + 1] != 3 { return SS_DECLINED; }
        let len = ((b[p + 3] as i64) << 8) + b[p + 4];
        if b.len - p < len + 5 { break; }
        p += 5;
        hsk.append(b[p..p + len]);
        s.sp_has_host = false; s.sp_has_alpn = false;
        let rc = sp_parse(s, hsk);
        if rc == SS_DECLINED { s.sp_have = false; return SS_DECLINED; }
        if rc == SS_OK {
            s.sp_have = true;
            if s.sp_has_host { var h: u8[>..] = []; h.append(s.sp_host); st_set_server(s, h, false); }
            return SS_OK;
        }
        p += len;
    }
    return SS_AGAIN;
}

// ngx_stream_core_preread_phase with ngx_stream_preread_peek: SS_OK or SS_DECLINED to go on, SS_AGAIN waiting,
// else the status the session ends with.
fn ss_preread(s: SSess&, timedout: bool) -> i64 {
    let S .= sm_srvs[s.srv];
    s.action = SA_PREREAD;
    if timedout { return 200; }
    if S.ssl_preread != 1 || s.udp { return SS_DECLINED; }
    hn_grow(s.cb_off, s.cb_cap, S.preread_buf);
    var rc: i64 = SS_AGAIN;
    if s.rready {
        let n = if s.ssl != 0 { tl_peek(s.ssl, hn_mem.items[s.cb_off..s.cb_off + S.preread_buf]) } else { sio_peek(s.fd, hn_mem.items[s.cb_off..s.cb_off + S.preread_buf]) };
        if n > 0 && s.ssl != 0 { s.pre_n = n; }   // a TLS session prereads into c->buffer, a plain one peeks
        if n < 0 && -n == E_AGAIN { s.rready = false; }
        else if n <= 0 { rc = 200; }
        else {
            var b: u8[>..<] = [];
            b.append(hn_mem.items[s.cb_off..s.cb_off + n]);
            rc = ss_ssl_preread(s, b);
            if rc == SS_AGAIN {
                if n == S.preread_buf { ss_log(s, 4, -1, "preread buffer full", true); rc = 400; }
                else if s.c_rdhup { rc = 200; }
            }
        }
    }
    if rc == SS_AGAIN {
        if s.tm[0] == 0 { ss_timer(s, 0, S.preread_timeout); }
        s.rh = SRH_PHASES;
        return SS_AGAIN;
    }
    ss_untimer(s, 0);
    hn_free_run(s.cb_off, s.cb_cap);
    return rc;
}

// ngx_stream_set_handler
fn ss_sets(s: SSess&) {
    let S .= sm_srvs[s.srv];
    for i in S.set_n {
        let e = sm_sets[S.set_start + i];
        ss_val.clear();
        ss_eval(s, e.val, ss_val);
        ss_vs_put(s, e.uvar, true, ss_val);
    }
}

// ngx_stream_core_run_phases from the session's current phase.
fn ss_run_phases(s: SSess&, timedout: bool) {
    var to = timedout;
    loop {
        if s.phase == 0 { ss_realip(s); s.phase = 1; continue; }
        if s.phase == 1 {
            let rc = ss_limit_conn(s);
            if rc != 0 { ss_finalize(s, rc); return; }
            s.phase = 2;
            continue;
        }
        if s.phase == 2 {
            let rc = ss_access(s);
            if rc != 0 { ss_finalize(s, rc); return; }
            s.phase = 6;
            continue;
        }
        if s.phase == 6 {
            let rc = st_ssl_phase(s, to);
            to = false;
            if rc == SS_AGAIN { return; }
            if rc != SS_OK { ss_finalize(s, rc); return; }
            s.phase = 3;
            continue;
        }
        if s.phase == 3 {
            let rc = ss_preread(s, to);
            to = false;
            if rc == SS_AGAIN { return; }
            if rc != SS_OK && rc != SS_DECLINED { ss_finalize(s, rc); return; }
            s.phase = 4;
            continue;
        }
        if s.phase == 4 { ss_sets(s); s.phase = 5; continue; }
        ss_content(s);
        return;
    }
}

// ngx_stream_core_content_phase
fn ss_content(s: SSess&) {
    let S .= sm_srvs[s.srv];
    s.action = SA_NONE;
    s.rh = SRH_NONE;
    if !s.udp && S.tcp_nodelay == 1 && s.pfam != 1 { hio_nodelay(s.fd); }
    if S.handler == SH_RETURN { ss_return(s); return; }
    if S.handler == SH_PROXY { ss_proxy_handler(s); return; }
    if S.handler == SH_PASS { st_pass(s); return; }
    ss_finalize(s, 500);
}

// ---------------------------------------------------------------- return
// One datagram to the client of a UDP session: bytes or -errno.
fn ss_udp_send(s: SSess&, b: const u8[:]) -> i64 {
    let lfd = hc_socks[s.sock].fd;
    if lfd < 0 { return -9; }
    if s.udp_pkt { return sio_sendto_pkt(lfd as i32, b, s.praw, s.lraw); }
    return sio_sendto(lfd as i32, b, s.praw);
}

fn ss_return(s: SSess&) {
    s.action = SA_RETURN;
    ss_text.clear();
    ss_eval(s, sm_srvs[s.srv].ret, ss_text);
    if ss_text.len == 0 { ss_finalize(s, 200); return; }
    hn_grow(s.ub_off, s.ub_cap, ss_text.len);
    hn_mem.items[s.ub_off..s.ub_off + ss_text.len].move_from(ss_text[..]);
    s.ub_pos = 0;
    s.ub_last = ss_text.len;
    s.wh = SWH_RETURN;
    ss_return_write(s, false);
}

// ngx_stream_return_write_handler
fn ss_return_write(s: SSess&, timedout: bool) {
    if timedout {
        ss_log(s, 7, 110, "connection timed out", true);
        ss_finalize(s, 200);
        return;
    }
    if s.udp {
        let n = ss_udp_send(s, hn_mem.items[s.ub_off + s.ub_pos..s.ub_off + s.ub_last]);
        if n < 0 && -n != E_AGAIN { ss_finalize(s, 500); return; }
        if n > 0 { s.sent += n; }
        ss_finalize(s, 200);
        return;
    }
    while s.ub_pos < s.ub_last {
        let n = st_cwrite(s, hn_mem.items[s.ub_off + s.ub_pos..s.ub_off + s.ub_last]);
        if n < 0 {
            if -n == E_AGAIN { break; }
            ss_finalize(s, 500);
            return;
        }
        s.ub_pos += n;
        s.sent += n;
    }
    if s.ub_pos == s.ub_last { ss_finalize(s, 200); return; }
    ss_timer(s, 1, 5000);
}

// ---------------------------------------------------------------- proxy
// A size from a complex value (ngx_stream_complex_value_size): 0 when unset or invalid.
fn ss_cv_size(s: SSess&, cv: CVal) -> i64 {
    ss_val.clear();
    ss_eval(s, cv, ss_val);
    if ss_val.len == 0 { return 0; }
    let v = ngx_parse_size(ss_val);
    if v < 0 {
        ss_log(s, 4, -1, str("invalid size \"", ss_val, "\""), true);
        return 0;
    }
    return v;
}

fn ss_set_peer_name(s: SSess&, name: const u8[:]) {
    var t: u8[..160] = [];
    t.append(name[..if name.len > 160 { 160 } else { name.len }]);
    ss_put(s, t, s.pn_off, s.pn_len);
}

fn ss_cur_state(s: SSess&) -> SUst& { return ss_usts.items[s.us_off + s.us_n - 1]; }

fn ss_push_state(s: SSess&) {
    if s.us_n == s.us_cap {
        let n = if s.us_cap == 0 { 2 } else { s.us_cap * 2 };
        if s.us_cap == 0 {
            let sl = ss_usts.alloc_slice(n);
            s.us_off = ss_usts.items.range_index(sl);
        } else {
            let sl = ss_usts.realloc_slice(ss_usts.items[s.us_off..s.us_off + s.us_cap], n);
            s.us_off = ss_usts.items.range_index(sl);
        }
        s.us_cap = n;
    }
    ss_usts.items[s.us_off + s.us_n] = SUst {};
    s.us_n++;
}

// ngx_stream_proxy_finalize
fn ss_px_finalize(s: SSess&, rc: i64) {
    if s.rs_ctx >= 0 { rs_name_done(s.rs_ctx); s.rs_ctx = -1; }
    if s.us_n > 0 {
        var st .= ss_cur_state(s);
        if st.resp == -1 { st.resp = ht_mono - s.u_start; }
        if s.ufd >= 0 { st.rcvd = s.u_received; st.sent = s.u_sent; }
    }
    if s.peer_set {
        if s.ub >= 0 { us_free(s.sel, s.up_udp && s.u_err); }
        s.peer_set = false;
    }
    ss_close_up(s);
    ss_finalize(s, rc);
}

// ngx_parse_url for the value of "proxy_pass $variable": false with err set.
fn ss_parse_url(t: const u8[:], u: InUrl&, host: u8[..256]&, err: u8[..64]&) -> bool {
    if !in_parse_url(t, false, u) { err.append(u.err[..]); return false; }
    let h = t[u.h_start..u.h_end];
    if u.fam == 1 {
        if h.len > 107 { err.append("too long path in the unix domain socket"); return false; }
    } else if h.len > 256 {
        err.append("invalid host");
        return false;
    }
    host.append(h);
    return true;
}

// proxy_bind: the local address of the upstream connection (ngx_stream_proxy_set_local).
fn ss_set_local(s: SSess&) {
    let S .= sm_srvs[s.srv];
    s.bind_on = false;
    if S.bind != 1 { return; }
    ss_val.clear();
    ss_eval(s, S.bind_cv, ss_val);
    if ss_val.len == 0 { return; }
    var a = GAddr {};
    if !in_parse_addr_port(ss_val, a) || (a.fam != 4 && a.fam != 6) {
        ss_log(s, 4, -1, str("invalid local address \"", ss_val, "\""), true);
        return;
    }
    s.bind_on = true;
    s.bind_fam = a.fam;
    s.bind_addr = a.v4;
    s.bind_addr6 = a.v6;
    s.bind_port = a.port;
}

// ngx_stream_proxy_handler
fn ss_proxy_handler(s: SSess&) {
    let S .= sm_srvs[s.srv];
    s.has_up = true;
    s.requests = 1;
    s.up_udp = s.udp;
    ss_set_local(s);
    s.start_sec = ht_sec;
    s.rh = SRH_PROXY;
    s.wh = SWH_PROXY;
    hn_grow(s.db_off, s.db_cap, S.buffer_size);
    // the rates are known before the first client bytes are read (NGINX evaluates them once connected; a client
    // whose bytes arrive before that would be read unlimited)
    s.up_rate = if S.has_up_rate == 1 { ss_cv_size(s, S.up_rate) } else { 0 };
    s.down_rate = if S.has_down_rate == 1 { ss_cv_size(s, S.down_rate) } else { 0 };
    if s.rready && !s.udp { ss_post(s, 0); }
    s.ub = S.px_ub;
    if S.px_var {
        ss_val.clear();
        ss_eval(s, S.px_cv, ss_val);
        var u = InUrl {};
        var host: u8[..256] = [];
        var err: u8[..64] = [];
        if !ss_parse_url(ss_val, u, host, err) {
            ss_log(s, 4, -1, str(err, " in upstream \"", ss_val, "\""), true);
            ss_px_finalize(s, 500);
            return;
        }
        let unix = u.fam == 1;
        let port = u.port;
        s.ub = -1;
        for i in sm_ub0..up_blocks.len {
            let b .= up_blocks[i];
            if hs(b.name).len != host.len || !lower_eq(hs(b.name), host) { continue; }
            if unix { if b.port == -1 { s.ub = i; break; } continue; }
            if (b.port == 0 && port == 0) || b.port == port { s.ub = i; break; }
        }
        if s.ub < 0 {
            if port == 0 && !unix {
                ss_log(s, 4, -1, str("no port in upstream \"", host, "\""), true);
                ss_px_finalize(s, 500);
                return;
            }
            if u.fam == 1 || u.fam == 4 || u.fam == 6 {
                // ngx_stream_upstream_create_round_robin_peer: one address, one try
                s.direct = true;
                s.d_unix = unix;
                s.d_fam = u.fam;
                s.d_addr = u.v4;
                s.d_addr6 = u.v6;
                s.d_port = port;
                if unix { s.d_path.append(host[..if host.len > 107 { 107 } else { host.len }]); }
                s.tries = 1;
                s.peer_start = ht_mono;
                ss_connect(s);
                return;
            }
            let rsi = hc_locs[S.loc].rs;
            if rsi < 0 {
                ss_log(s, 4, -1, str("no resolver defined to resolve ", host), true);
                ss_px_finalize(s, 500);
                return;
            }
            rs_ep = ss_ep;
            s.res_port = port;
            let ci = rs_ctx_new(rsi, host, hc_locs[S.loc].rs_timeout, RS_OWNER_EXT + s.idx, s.gen);
            s.rs_ctx = ci;
            if !rs_resolve(ci) { s.rs_ctx = -1; rs_name_done(ci); ss_px_finalize(s, 500); return; }
            if rs_is_done(ci) { ss_resolved(s, ci); }
            return;
        }
    }
    if s.ub < 0 {
        ss_log(s, 2, -1, "no upstream configuration", true);
        ss_px_finalize(s, 500);
        return;
    }
    us_init(s.sel, s.ub, s.peer);
    let b .= up_blocks[s.ub];
    if b.kind == UB_HASH {
        ss_val.clear();
        ss_eval(s, b.key, ss_val);
        us_set_key(s.sel, ss_val);
    }
    s.peer_start = ht_mono;
    if S.next_tries > 0 && s.sel.tries > S.next_tries { s.sel.tries = S.next_tries; }
    ss_connect(s);
}

// ngx_stream_proxy_resolve_handler: the wait ci of this session ended.
fn ss_resolved(s: SSess&, ci: i64) {
    let S .= sm_srvs[s.srv];
    let st = rs_state(ci);
    if st != 0 {
        var nm: u8[>..] = [];
        nm.append(rs_name(ci));
        ss_log(s, 4, -1, str(nm, " could not be resolved (", st, ": ", rs_strerror(st), ")"), true);
        ss_px_finalize(s, 500);
        return;
    }
    rs_take_results(ci, s.ra_off, s.ra_n);
    rs_name_done(ci);
    s.rs_ctx = -1;
    s.direct = true;
    s.d_unix = false;
    s.dtry = 0;
    s.tries = s.ra_n;
    s.peer_start = ht_mono;
    if S.next_tries > 0 && s.tries > S.next_tries { s.tries = S.next_tries; }
    ss_connect(s);
}

fn ss_up_token(s: SSess&) -> u64 { return TOK_STREAM | TOK_STREAM_UP | ((s.gen as u64) << 32) | (s.idx as u64); }

// ngx_stream_proxy_connect; an attempt that fails at once goes to the next peer (ngx_stream_proxy_next_upstream).
fn ss_connect(s: SSess&) {
    loop {
        if ss_connect_once(s) { return; }
        if !ss_next_prepare(s) { return; }
    }
}

// One attempt: false when connect() failed at once.
fn ss_connect_once(s: SSess&) -> bool {
    let S .= sm_srvs[s.srv];
    s.action = SA_CONNECT;
    s.connected = false;
    s.send_pp = S.px_pp == 1;
    if s.us_n > 0 { ss_cur_state(s).resp = ht_mono - s.u_start; }
    ss_push_state(s);
    s.u_start = ht_mono;
    s.u_sent = 0;
    s.u_err = false;
    var unix = false;
    var addr: u32 = 0;
    var a6: u8[16] = [0; 16];
    var port: i64 = 0;
    var path: u8[..110] = [];
    var v6 = false;
    if s.ub >= 0 {
        let b .= up_blocks[s.ub];
        if us_get_addr(s.sel, ss_client(s)) < 0 {
            // NGX_BUSY: the peer name is the upstream's
            var nm: u8[..160] = [];
            nm.append(hs(b.name)[..if b.name.len > 160 { 160 } else { b.name.len }]);
            ss_put(s, nm, s.pn_off, s.pn_len);
            var st .= ss_cur_state(s);
            st.n_off = s.pn_off; st.n_len = s.pn_len;
            ss_log(s, 4, -1, "no live upstreams", true);
            ss_px_finalize(s, 502);
            return true;
        }
        s.peer_set = true;
        let p .= up_peers[s.sel.peer];
        var pname: u8[>..<] = [];
        us_peer_name(p, pname);
        ss_set_peer_name(s, pname);
        if p.unix.len > 0 { unix = true; path.append(hs(p.unix)[..if p.unix.len > 107 { 107 } else { p.unix.len }]); }
        else if p.fam == 6 { v6 = true; a6 = p.a6; port = p.port; }
        else { addr = p.addr; port = p.port; }
    } else {
        s.peer_set = true;
        var nm: u8[..160] = [];
        if s.ra_n > 0 {
            let a = rs_res_get(s.ra_off + s.dtry);
            s.dtry++;
            if s.dtry == s.ra_n { s.dtry = 0; }
            port = s.res_port;
            if a.is6 {
                v6 = true;
                rs_addr_v6(a, a6);
                in_ntop_port(nm, 6, 0, a6, port);
            } else {
                addr = a.a4;
                in_ntop_port(nm, 4, addr, a6, port);
            }
        } else if s.d_unix {
            unix = true;
            path = s.d_path;
            format(nm, "unix:", s.d_path);
        } else if s.d_fam == 6 {
            v6 = true;
            a6 = s.d_addr6;
            port = s.d_port;
            in_ntop_port(nm, 6, 0, a6, port);
        } else {
            addr = s.d_addr;
            port = s.d_port;
            in_ntop_port(nm, 4, addr, a6, port);
        }
        ss_put(s, nm, s.pn_off, s.pn_len);
    }
    var st .= ss_cur_state(s);
    st.n_off = s.pn_off; st.n_len = s.pn_len;
    // ngx_event_connect_peer
    let fd = if s.udp {
        if v6 { sio_udp_socket6() } else { sio_udp_socket() }
    } else {
        if v6 { uio_socket6() } else { uio_socket(if unix { 1 } else { 0 }) }
    };
    if fd < 0 {
        ss_log(s, 2, -(fd as i64), "socket() failed", true);
        ss_px_finalize(s, 500);
        return true;
    }
    if s.bind_on && !unix {
        var brc: i32 = -97;
        if (s.bind_fam == 6) == v6 {
            if S.bind_transparent {
                let tr = if v6 { uio_transparent6(fd) } else { uio_transparent(fd) };
                if tr < 0 {
                    ss_log(s, 2, -(tr as i64), if v6 { "setsockopt(IPV6_TRANSPARENT) failed" } else { "setsockopt(IP_TRANSPARENT) failed" }, true);
                    io_close(fd);
                    ss_px_finalize(s, 500);
                    return true;
                }
            }
            brc = if v6 { uio_bind6(fd, s.bind_addr6, s.bind_port as i32) }
                  else { uio_bind4(fd, s.bind_addr, s.bind_port as i32) };
        }
        if brc < 0 {
            var m: u8[>..] = [];
            m.append("bind(");
            if s.bind_port > 0 { in_ntop_port(m, s.bind_fam, s.bind_addr, s.bind_addr6, s.bind_port); }
            else if s.bind_fam == 6 { in_ntop6(m, s.bind_addr6); }
            else { in_ntop4(m, s.bind_addr); }
            m.append(") failed");
            ss_log(s, 3, -(brc as i64), m, true);
            io_close(fd);
            ss_px_finalize(s, 500);
            return true;
        }
    }
    if S.so_keepalive == 1 && !s.udp { uio_so_keepalive(fd); }
    let crc = if unix { uio_connect_unix(fd, path) }
              else if v6 { uio_connect6(fd, a6, port as i32) }
              else { uio_connect4(fd, addr, port as i32) };
    if crc < 0 && -crc != 115 && -crc != 11 {
        let e = -(crc as i64);
        ss_log(s, ss_up_level(e), e, "connect() failed", true);
        if fd >= 0 { io_close(fd); }
        return false;
    }
    s.ufd = fd;
    s.urready = false; s.uwready = false; s.u_eof = false; s.u_delayed = false;
    s.pre_sent = false;
    io_epoll_ctl(ss_ep, 1, fd, ss_up_token(s), EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
    if crc == 0 {
        s.uwready = true;
        ss_init_upstream(s);
        return true;
    }
    s.uh = SUH_CONNECT;
    ss_timer(s, 3, S.connect_timeout);
    return true;
}

// ngx_stream_proxy_connect_handler
fn ss_connect_event(s: SSess&, timedout: bool) {
    if timedout {
        ss_log(s, 4, 110, "upstream timed out", true);
        ss_next_upstream(s);
        return;
    }
    if !s.uwready && !s.urready { return; }
    ss_untimer(s, 3);
    let e = uio_so_error(s.ufd);
    if e != 0 {
        let err: i64 = if e < 0 { -(e as i64) } else { e as i64 };
        ss_log(s, ss_up_level(err), err, "connect() failed", true);
        ss_next_upstream(s);
        return;
    }
    ss_init_upstream(s);
}

// ngx_stream_proxy_next_upstream
fn ss_next_upstream(s: SSess&) {
    if ss_next_prepare(s) { ss_connect(s); }
}

// Its part before the new attempt: false when the session was finalized.
fn ss_next_prepare(s: SSess&) -> bool {
    let S .= sm_srvs[s.srv];
    if s.udp { s.db_pos = 0; s.db_last = 0; }
    var tries = s.tries;
    if s.peer_set {
        if s.ub >= 0 { us_free(s.sel, true); tries = s.sel.tries; }
        else { if s.tries > 0 { s.tries--; } tries = s.tries; }
        s.peer_set = false;
    }
    if tries == 0 || S.next_upstream != 1 || (S.next_timeout > 0 && ht_mono - s.peer_start >= S.next_timeout) {
        ss_px_finalize(s, 502);
        return false;
    }
    if s.ufd >= 0 {
        var st .= ss_cur_state(s);
        st.rcvd = s.u_received; st.sent = s.u_sent;
        ss_close_up(s);
    }
    return true;
}

// ngx_proxy_protocol_write: the version 1 header for the client of this session.
fn ss_pp_write(s: SSess&) {
    s.pph.clear();
    s.pph_pos = 0;
    ss_local(s);
    if s.pfam == 4 && s.lraw[0] == 4 { s.pph.append("PROXY TCP4 "); }
    else if s.pfam == 6 && s.lraw[0] == 6 { s.pph.append("PROXY TCP6 "); }
    else { s.pph.append("PROXY UNKNOWN\r\n"); return; }
    s.pph.append(s.addr);
    s.pph.push(' ');
    ss_raw_text(s.pph, s.lraw, false);
    format(s.pph, " ", s.peer_port, " ", ((s.lraw[2] as i64) << 8) | s.lraw[3], "\r\n");
}

// ngx_stream_proxy_init_upstream
fn ss_init_upstream(s: SSess&) {
    let S .= sm_srvs[s.srv];
    if !s.udp && S.tcp_nodelay == 1 && up_peers.len >= 0 {
        var raw0: u8[24] = [0; 24];
        if hio_sockname_any(s.ufd, raw0) == 0 && raw0[0] != 1 { hio_nodelay(s.ufd); }
    }
    if st_up_ssl(s) { return; }
    let head = hc_locs[S.loc].errlog;
    if hl_chain_wants(head, 7) {
        var raw: u8[24] = [0; 24];
        if hio_sockname_any(s.ufd, raw) == 0 {
            var m: u8[>..] = [];
            if s.udp { m.append("udp "); }
            m.append("proxy ");
            ss_raw_text(m, raw, true);
            m.append(" connected to ");
            var pn: u8[..160] = [];
            pn.append(ss_get(s, s.pn_off, s.pn_len));
            m.append(pn);
            ss_log(s, 7, -1, m, false);
        }
    }
    ss_cur_state(s).connect = ht_mono - s.u_start;
    // ngx_stream_upstream_notify_round_robin_peer(NGX_STREAM_UPSTREAM_NOTIFY_CONNECT)
    if s.ub >= 0 && !s.udp && s.sel.peer >= 0 {
        var p .= up_peers[s.sel.peer];
        if p.accessed < p.checked { p.fails = 0; }
    }
    hn_grow(s.ub_off, s.ub_cap, S.buffer_size);
    s.pph.clear();
    s.pph_pos = 0;
    if s.send_pp { ss_pp_write(s); s.send_pp = false; }
    s.connected = true;
    s.uh = SUH_PROXY;
    if s.udp {
        ss_post(s, 2);
        ss_udp_flush(s);
        if s.live { ss_udp_tail(s, false); }
        return;
    }
    if s.urready { ss_post(s, 2); }
    ss_process(s, false, true);
}

// ---- TCP: ngx_stream_proxy_process ----
// Writes what waits for the destination of a direction: false when the session was finalized.
fn ss_flush(s: SSess&, from_up: bool) -> bool {
    if from_up {
        s.action = SA_SEND_CLIENT;
        while s.ub_pos < s.ub_last && s.wready {
            let n = st_cwrite(s, hn_mem.items[s.ub_off + s.ub_pos..s.ub_off + s.ub_last]);
            if n < 0 {
                if -n == E_AGAIN { s.wready = false; break; }
                ss_px_finalize(s, 200);
                return false;
            }
            s.ub_pos += n;
            s.sent += n;
        }
        if s.ub_pos == s.ub_last { s.ub_pos = 0; s.ub_last = 0; }
        return true;
    }
    s.action = SA_SEND_UP;
    while s.pph_pos < s.pph.len && s.uwready {
        let n = st_uwrite(s, s.pph[s.pph_pos..]);
        if n < 0 {
            if -n == E_AGAIN { s.uwready = false; break; }
            ss_px_finalize(s, 200);
            return false;
        }
        s.pph_pos += n;
        s.u_sent += n;
    }
    if s.pph_pos < s.pph.len { return true; }
    while s.db_pos < s.db_last && s.uwready {
        let n = st_uwrite(s, hn_mem.items[s.db_off + s.db_pos..s.db_off + s.db_last]);
        if n < 0 {
            if -n == E_AGAIN { s.uwready = false; break; }
            ss_px_finalize(s, 200);
            return false;
        }
        s.db_pos += n;
        s.u_sent += n;
    }
    if s.db_pos == s.db_last { s.db_pos = 0; s.db_last = 0; }
    return true;
}

// Bytes still to be written to the client (c->buffered) and to the upstream (pc->buffered).
fn ss_c_buffered(s: SSess&) -> bool { return s.ub_last > s.ub_pos; }
fn ss_u_buffered(s: SSess&) -> bool { return s.db_last > s.db_pos || s.pph_pos < s.pph.len; }

fn ss_process(s: SSess&, from_up: bool, do_write0: bool) {
    let S .= sm_srvs[s.srv];
    var do_write = do_write0;
    let rate = if from_up { s.down_rate } else { s.up_rate };
    loop {
        if do_write && (from_up || s.connected) {
            if !ss_flush(s, from_up) { return; }
        }
        let cap = if from_up { s.ub_cap } else { s.db_cap };
        let last = if from_up { s.ub_last } else { s.db_last };
        let off = if from_up { s.ub_off } else { s.db_off };
        var size = (if cap > S.buffer_size { S.buffer_size } else { cap }) - last;
        let ready = if from_up { s.urready && !s.u_eof } else { s.rready && !s.c_eof };
        let delayed = if from_up { s.u_delayed } else { s.c_delayed };
        if size <= 0 || !ready || delayed { break; }
        if rate > 0 {
            let received = if from_up { s.u_received } else { s.received };
            let limit = rate * (ht_sec - s.start_sec + 1) - received;
            if limit <= 0 {
                if from_up { s.u_delayed = true; } else { s.c_delayed = true; }
                ss_timer(s, if from_up { 2 } else { 0 }, -limit * 1000 / rate + 1);
                break;
            }
            if size > limit { size = limit; }
        }
        s.action = if from_up { SA_READ_UP } else { SA_READ_CLIENT };
        var n = st_read(s, from_up, hn_mem.items[off + last..off + last + size]);
        if n < 0 && -n == E_AGAIN {
            if from_up { s.urready = false; } else { s.rready = false; }
            break;
        }
        if n <= 0 {
            if n < 0 {
                let e = -n;
                if from_up { ss_log(s, ss_up_level(e), e, "recv() failed", true); }
                else { ss_log(s, if e == 104 { 7 } else { 4 }, e, "recv() failed", true); }
            }
            if from_up { s.u_eof = true; } else { s.c_eof = true; }
            n = 0;
        }
        if rate > 0 {
            let delay = n * 1000 / rate;
            if delay > 0 {
                if from_up { s.u_delayed = true; } else { s.c_delayed = true; }
                ss_timer(s, if from_up { 2 } else { 0 }, delay);
            }
        }
        if from_up {
            var st .= ss_cur_state(s);
            if st.first == -1 { st.first = ht_mono - s.u_start; }
            s.responses++;
            s.u_received += n;
            s.ub_last += n;
        } else {
            s.requests++;
            s.received += n;
            s.db_last += n;
        }
        do_write = true;
    }
    s.action = SA_PROXY;
    if ss_test_finalize(s, from_up) { return; }
    let src_eof = if from_up { s.u_eof } else { s.c_eof };
    if from_up || s.connected {
        let dst_buffered = if from_up { ss_c_buffered(s) } else { ss_u_buffered(s) };
        let dst_unix = false;
        if S.half_close == 1 && src_eof && !s.half_closed && !dst_buffered && !dst_unix {
            io_shutdown_wr(if from_up { s.fd } else { s.ufd });
            s.half_closed = true;
        }
        if !s.c_delayed && !s.u_delayed { ss_timer(s, 1, S.timeout); }
        else { ss_untimer(s, 1); }
    }
}

// ngx_stream_proxy_test_finalize for a TCP session: true when the session was finalized.
fn ss_test_finalize(s: SSess&, from_up: bool) -> bool {
    let S .= sm_srvs[s.srv];
    let cb = ss_c_buffered(s);
    let ub = ss_u_buffered(s);
    if !s.connected || (!s.c_eof && !s.u_eof) || (!s.c_eof && cb) || (!s.u_eof && ub) { return false; }
    if S.half_close == 1 {
        if !(s.c_eof && s.u_eof && !cb && !ub) { return false; }
    }
    var m: u8[>..] = [];
    format(m, if from_up { "upstream" } else { "client" }, " disconnected, bytes from/to client:", s.received, "/", s.sent,
           ", bytes from/to upstream:", s.u_received, "/", s.u_sent);
    ss_log(s, 7, -1, m, false);
    ss_px_finalize(s, 200);
    return true;
}

// ---- UDP ----
fn ss_udp_counts(s: SSess&, what: const u8[:]) {
    var m: u8[>..] = [];
    format(m, what, ", packets from/to client:", s.requests, "/", s.responses, ", bytes from/to client:", s.received, "/", s.sent,
           ", bytes from/to upstream:", s.u_received, "/", s.u_sent);
    ss_log(s, 7, -1, m, false);
}

// One datagram to the connected upstream socket: false when the session was finalized.
fn ss_udp_up_send(s: SSess&, b: const u8[:]) -> bool {
    s.action = SA_SEND_UP;
    let n = st_uwrite(s, b);
    if n < 0 {
        if -n == E_AGAIN { return true; }
        let e = -n;
        ss_log(s, ss_up_level(e), e, "send() failed", true);
        s.u_err = true;
        ss_px_finalize(s, 200);
        return false;
    }
    s.u_sent += n;
    return true;
}

// The datagrams that waited for the upstream connection: the session's first one, then those queued in db as
// (length u16, bytes) frames.
fn ss_udp_flush(s: SSess&) {
    if !s.pre_sent {
        s.pre_sent = true;
        if s.udp {
            if !ss_udp_up_send(s, hn_mem.items[s.cb_off..s.cb_off + s.cb_last]) { return; }
        }
    }
    while s.db_pos + 2 <= s.db_last {
        let at = s.db_off + s.db_pos;
        let n = ((hn_mem.items[at] as i64) << 8) | hn_mem.items[at + 1];
        s.db_pos += 2 + n;
        if !ss_udp_up_send(s, hn_mem.items[at + 2..at + 2 + n]) { return; }
    }
    s.db_pos = 0;
    s.db_last = 0;
}

// A datagram from the client of proxied session s (ngx_stream_proxy_process, from the client).
fn ss_udp_client(s: SSess&, d: const u8[:]) {
    if ss_exiting {
        ss_log(s, 7, -1, "disconnected on shutdown", false);
        ss_px_finalize(s, 200);
        return;
    }
    if s.c_delayed { return; }
    let rate = s.up_rate;
    if rate > 0 {
        let limit = rate * (ht_sec - s.start_sec + 1) - s.received;
        if limit <= 0 {
            s.c_delayed = true;
            ss_timer(s, 0, -limit * 1000 / rate + 1);
            ss_udp_tail(s, false);
            return;
        }
    }
    s.action = SA_READ_CLIENT;
    if rate > 0 {
        let delay = d.len * 1000 / rate;
        if delay > 0 { s.c_delayed = true; ss_timer(s, 0, delay); }
    }
    s.requests++;
    s.received += d.len;
    if s.connected {
        if !ss_udp_up_send(s, d) { return; }
    } else if s.db_cap - s.db_last >= d.len + 2 {
        let at = s.db_off + s.db_last;
        hn_mem.items[at] = ((d.len >> 8) & 255) as u8;
        hn_mem.items[at + 1] = (d.len & 255) as u8;
        hn_mem.items[at + 2..at + 2 + d.len].move_from(d);
        s.db_last += 2 + d.len;
    }
    ss_udp_tail(s, false);
}

// Datagrams from the upstream of a UDP session go to the client as they are read.
fn ss_udp_up_read(s: SSess&) {
    let S .= sm_srvs[s.srv];
    if ss_exiting {
        ss_log(s, 7, -1, "disconnected on shutdown", false);
        ss_px_finalize(s, 200);
        return;
    }
    let rate = s.down_rate;
    loop {
        if !s.urready || s.u_delayed { break; }
        if rate > 0 {
            let limit = rate * (ht_sec - s.start_sec + 1) - s.u_received;
            if limit <= 0 {
                s.u_delayed = true;
                ss_timer(s, 2, -limit * 1000 / rate + 1);
                break;
            }
        }
        s.action = SA_READ_UP;
        var n = io_read(s.ufd, hn_mem.items[s.ub_off..s.ub_off + S.buffer_size]);
        if n < 0 && -n == E_AGAIN { s.urready = false; break; }
        if n < 0 {
            let e = -n;
            ss_log(s, ss_up_level(e), e, "recv() failed", true);
            s.u_err = true;
            s.u_eof = true;
            n = 0;
        }
        if rate > 0 {
            let delay = n * 1000 / rate;
            if delay > 0 { s.u_delayed = true; ss_timer(s, 2, delay); }
        }
        var st .= ss_cur_state(s);
        if st.first == -1 { st.first = ht_mono - s.u_start; }
        s.responses++;
        s.u_received += n;
        if n > 0 || !s.u_err {
            s.action = SA_SEND_CLIENT;
            let w = ss_udp_send(s, hn_mem.items[s.ub_off..s.ub_off + n]);
            if w < 0 && -w != E_AGAIN { ss_px_finalize(s, 200); return; }
            if w > 0 { s.sent += w; }
        }
    }
    ss_udp_tail(s, true);
}

// The end of ngx_stream_proxy_process for a UDP session: ngx_stream_proxy_test_finalize, then the timer.
fn ss_udp_tail(s: SSess&, from_up: bool) {
    let S .= sm_srvs[s.srv];
    s.action = SA_PROXY;
    var declined = false;
    if S.requests > 0 && s.requests < S.requests { declined = true; }
    if !declined {
        if S.requests > 0 { ss_udp_unhash(s); }
        if S.responses == SM_MAX_I32 || s.responses < S.responses * s.requests { declined = true; }
        else if !s.connected || s.db_last > s.db_pos { declined = true; }
    }
    if !declined {
        ss_udp_counts(s, "udp done");
        ss_px_finalize(s, 200);
        return;
    }
    if from_up || s.connected {
        if !s.c_delayed && !s.u_delayed { ss_timer(s, 1, S.timeout); }
        else { ss_untimer(s, 1); }
    }
}

// ---- ngx_stream_proxy_process_connection: the events of a proxied session ----
// ev: 0 client read, 1 client write, 2 upstream read, 3 upstream write.
fn ss_proxy_event(s: SSess&, ev: i64, timedout: bool) {
    let S .= sm_srvs[s.srv];
    let from_up = ev == 1 || ev == 2;
    if timedout {
        let delayed = if ev == 0 { s.c_delayed } else if ev == 2 { s.u_delayed } else { false };
        if delayed {
            if ev == 0 { s.c_delayed = false; } else { s.u_delayed = false; }
            let ready = if ev == 0 { s.rready && !s.udp } else { s.urready };
            if !ready {
                if s.connected && !s.c_delayed && !s.u_delayed { ss_timer(s, 1, S.timeout); }
                return;
            }
        } else {
            if s.udp {
                if S.responses == SM_MAX_I32 || s.responses >= S.responses * s.requests {
                    ss_udp_counts(s, "udp timed out");
                    ss_px_finalize(s, 200);
                    return;
                }
                ss_log(s, 4, 110, "upstream timed out", true);
                s.u_err = true;
                ss_px_finalize(s, 502);
                return;
            }
            ss_log(s, 7, 110, "connection timed out", true);
            ss_px_finalize(s, 200);
            return;
        }
    }
    if (ev == 2 || ev == 3) && !s.connected { return; }
    if s.udp {
        if ev == 2 { ss_udp_up_read(s); }
        else if ev == 0 || ev == 3 { ss_udp_tail(s, false); }
        return;
    }
    ss_process(s, from_up, ev == 1 || ev == 3);
}

// ---------------------------------------------------------------- PROXY protocol from the client
// ngx_stream_proxy_protocol_handler
fn ss_pp_handler(s: SSess&, timedout: bool) {
    let S .= sm_srvs[s.srv];
    if timedout {
        ss_log(s, 7, 110, "client timed out", true);
        ss_finalize(s, 200);
        return;
    }
    if !s.rready {
        if s.tm[0] == 0 { ss_timer(s, 0, S.pp_timeout); }
        return;
    }
    var buf: u8[4096] = [0; 4096];
    let n = sio_peek(s.fd, buf);
    if n < 0 {
        if -n == E_AGAIN {
            s.rready = false;
            if s.tm[0] == 0 { ss_timer(s, 0, S.pp_timeout); }
            return;
        }
        ss_log(s, 7, -n, "recv() failed", true);
        ss_finalize(s, 200);
        return;
    }
    ss_untimer(s, 0);
    var res = PpRes {};
    let used = pp_parse(buf[..n], res);
    if used < 0 {
        if res.err.len > 0 { ss_log(s, 4, -1, res.err, true); }
        ss_finalize(s, 400);
        return;
    }
    if res.have {
        let tl = res.tlv_e - res.tlv_s;
        let total = res.src.len + res.dst.len + tl;
        hn_grow(s.pb_off, s.pb_cap, if total > 0 { total } else { 1 });
        var at = s.pb_off;
        hn_mem.items[at..at + res.src.len].move_from(res.src[..]);
        at += res.src.len;
        hn_mem.items[at..at + res.dst.len].move_from(res.dst[..]);
        at += res.dst.len;
        hn_mem.items[at..at + tl].move_from(buf[res.tlv_s..res.tlv_e]);
        s.pp_sl = res.src.len; s.pp_dl = res.dst.len; s.pp_tl = tl;
        s.pp_sport = res.sport; s.pp_dport = res.dport;
        s.pp_have = true;
    }
    if io_read(s.fd, buf[..used]) != used { ss_finalize(s, 500); return; }
    s.action = SA_INIT;
    s.rh = SRH_PHASES;
    ss_run_phases(s, false);
}

// ---------------------------------------------------------------- events
fn ss_client_read(s: SSess&, timedout: bool) {
    match s.rh {
        SRH_PP => { ss_pp_handler(s, timedout); },
        SRH_PHASES => { ss_run_phases(s, timedout); },
        SRH_PROXY => { ss_proxy_event(s, 0, timedout); },
        _ => {},
    }
}
fn ss_client_write(s: SSess&, timedout: bool) {
    match s.wh {
        SWH_RETURN => { ss_return_write(s, timedout); },
        SWH_PROXY => { ss_proxy_event(s, 1, timedout); },
        SWH_PHASES => { ss_run_phases(s, timedout); },
        _ => {},
    }
}
fn ss_up_read(s: SSess&, timedout: bool) {
    match s.uh {
        SUH_CONNECT => { ss_connect_event(s, timedout); },
        SUH_PROXY => { ss_proxy_event(s, 2, timedout); },
        SUH_SSL => { st_up_handshake(s, timedout); },
        _ => {},
    }
}
fn ss_up_write(s: SSess&, timedout: bool) {
    match s.uh {
        SUH_CONNECT => { ss_connect_event(s, timedout); },
        SUH_PROXY => { ss_proxy_event(s, 3, timedout); },
        SUH_SSL => { st_up_handshake(s, timedout); },
        _ => {},
    }
}

// Resolver waits of stream sessions handed over by the upstream engine.
fn ss_rs_drain() {
    var k = 0;
    while k < up_rs_ext.len {
        let ci = up_rs_ext[k];
        k++;
        let idx = rs_owner(ci) - RS_OWNER_EXT;
        if idx < 0 || idx >= ss_pool.items.len { rs_name_done(ci); continue; }
        var s .= ss_pool.items[idx];
        if !s.live || s.gen != rs_owner_gen(ci) || s.rs_ctx != ci { rs_name_done(ci); continue; }
        ss_resolved(s, ci);
    }
    up_rs_ext.clear();
}

fn ss_run_posted() {
    ss_rs_drain();
    var k = 0;
    while k < ss_posted.len {
        let p = ss_posted[k];
        k++;
        var s .= ss_pool.items[p.idx];
        if !s.live || s.gen != p.gen { continue; }
        if p.kind == 0 { ss_client_read(s, false); }
        else if p.kind == 4 { ss_init(s); }
        else if s.ufd >= 0 { ss_up_read(s, false); }
    }
    ss_posted.clear();
}

fn ss_run_timers() {
    while ss_th.len > 0 && ss_th[0].when <= ht_mono {
        let t = heap_pop(ss_th) { a, b => a.when < b.when };
        if t.idx >= ss_pool.items.len { continue; }
        var s .= ss_pool.items[t.idx];
        if !s.live || s.gen != t.gen || s.tm[t.kind] != t.when { continue; }
        s.tm[t.kind] = 0;
        match t.kind {
            0 => { ss_client_read(s, true); },
            1 => { ss_client_write(s, true); },
            2 => { ss_up_read(s, true); },
            _ => { ss_up_write(s, true); },
        }
        ss_run_posted();
    }
    ss_run_posted();
}

// An epoll event with a TOK_STREAM token.
fn ss_event(token: u64, events: u32) {
    let idx = (token & 0xFFFFFFFF) as i64;
    let gen = ((token >> 32) & 0x07ffffff) as u32;
    if idx >= ss_pool.items.len { return; }
    var s .= ss_pool.items[idx];
    if !s.live || s.gen != gen { return; }
    var rd = (events & (EPOLLIN | EPOLLRDHUP | 8 | 16)) != 0;
    var wr = (events & (EPOLLOUT | 8 | 16)) != 0;
    // a TLS read that waited for writable, or a write that waited for readable, retries on either event
    if tl_nw > 0 {
        let x = tl_xwait(if (token & TOK_STREAM_UP) != 0 { s.ussl } else { s.ssl });
        if x != 0 { rd = true; wr = true; }
    }
    if (token & TOK_STREAM_UP) != 0 {
        if s.ufd < 0 { return; }
        if rd { s.urready = true; }
        if wr { s.uwready = true; }
        if rd { ss_up_read(s, false); }
        if wr && s.live && s.gen == gen && s.ufd >= 0 { ss_up_write(s, false); }
    } else {
        if rd { s.rready = true; }
        if (events & (EPOLLRDHUP | 8 | 16)) != 0 { s.c_rdhup = true; }
        if wr { s.wready = true; }
        if rd { ss_client_read(s, false); }
        if wr && s.live && s.gen == gen { ss_client_write(s, false); }
    }
    ss_run_posted();
}

// ngx_stream_init_connection after the session record is filled in.
fn ss_init(s: SSess&) {
    let li = s.ls;
    var m: u8[>..] = [];
    format(m, if s.udp { "udp " } else { "" }, "client ", s.addr);
    if s.pfam != 1 { format(m, ":", s.peer_port); }
    format(m, " connected to ", hs(sm_listens[li].text));
    ss_log(s, 7, -1, m, false);
    s.in_session = true;
    s.action = SA_INIT;
    s.start_ms = ht_ms;
    s.rh = SRH_PHASES;
    if sm_listens[li].pp && !s.udp {
        s.action = SA_PP;
        s.rh = SRH_PP;
        ss_pp_handler(s, false);
        return;
    }
    ss_run_phases(s, false);
}

fn ss_new(si: i64, counter: i64) -> i64 {
    var idx: i64 = 0;
    if ss_pool.free_slots.len != 0 { idx = ss_pool.free_slots.pop(); ss_pool.items[idx] = SSess {}; }
    else { idx = ss_pool.items.len; ss_pool.items.push(SSess {}); }
    var s .= ss_pool.items[idx];
    ss_gen = (ss_gen + 1) & 0x07ffffff;
    if ss_gen == 0 { ss_gen = 1; }
    s.gen = ss_gen;
    s.idx = idx;
    s.live = true;
    s.sock = si;
    s.ls = hc_socks[si].stream;
    s.srv = sm_listens[s.ls].srv;
    s.number = counter;
    ss_live++;
    return idx;
}

fn ss_set_peer(s: SSess&, pa: u8[24]) {
    s.praw = pa;
    s.pfam = pa[0];
    s.peer_port = ((pa[2] as i64) << 8) | pa[3];
    if s.pfam == 4 {
        s.peer = ((pa[4] as u32) << 24) | ((pa[5] as u32) << 16) | ((pa[6] as u32) << 8) | pa[7];
        in_ntop4(s.addr, s.peer);
    } else if s.pfam == 6 {
        for j in 16 { s.peer6[j] = pa[4 + j]; }
        in_ntop6(s.addr, s.peer6);
    } else { s.addr.append("unix:"); }
}

// Accepts the connections waiting on stream listener hc_socks[si]; counter is the connection counter shared with
// http and mail (c->number), returned advanced.
fn ss_accept(si: i64, counter0: i64, other_live: i64) -> i64 {
    var counter = counter0;
    let lfd = hc_socks[si].fd as i32;
    for k in 64 {
        var pa: u8[24] = [0; 24];
        let fd = hio_accept_any(lfd, pa);
        if fd < 0 { break; }
        if other_live + 2 * ss_live + hc_socks.len + 2 >= ccf.worker_connections {
            elog(L_ALERT, str(ccf.worker_connections, " worker_connections are not enough"));
            io_close(fd);
            continue;
        }
        counter++;
        let idx = ss_new(si, counter);
        var s .= ss_pool.items[idx];
        s.fd = fd;
        ss_set_peer(s, pa);
        let token = TOK_STREAM | ((s.gen as u64) << 32) | (idx as u64);
        io_epoll_ctl(ss_ep, 1, fd, token, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET);
        ss_init(s);
    }
    ss_run_posted();
    return counter;
}

// Reads the datagrams waiting on UDP listener hc_socks[si] (ngx_event_recvmsg): one for a known peer goes to
// its session, another starts a session.
fn ss_udp_recv(si: i64, counter0: i64, other_live: i64) -> i64 {
    var counter = counter0;
    let lfd = hc_socks[si].fd as i32;
    let want_pkt = hc_socks[si].wildcard || hc_is_wild(hc_socks[si].addr);
    let lport = hc_socks[si].port;
    if ss_dgram.len < 65536 { ss_dgram.resize(65536, 0); }
    for k in 64 {
        var pa: u8[24] = [0; 24];
        var la: u8[24] = [0; 24];
        let n = if want_pkt { sio_recvfrom_pkt(lfd, ss_dgram, pa, la) }
                else { sio_recvfrom(lfd, ss_dgram, pa) };
        if n < 0 {
            if -n != E_AGAIN { elog(L_ALERT, str("recvmsg() failed (", -n, ")")); }
            break;
        }
        let has_pkt = want_pkt && (la[0] == 4 || la[0] == 6);
        if has_pkt {
            la[2] = ((lport >> 8) & 255) as u8;
            la[3] = (lport & 255) as u8;
        }
        let b = ss_udp_hash(si, pa);
        var cur = ss_udp_heads[b];
        var found: i64 = -1;
        while cur >= 0 {
            let o .= ss_pool.items[cur];
            if o.live && o.sock == si && o.praw == pa && (!has_pkt || !o.udp_pkt || o.lraw == la) { found = cur; break; }
            cur = o.udp_next;
        }
        if found >= 0 {
            var s .= ss_pool.items[found];
            if s.rh == SRH_PROXY { ss_udp_client(s, ss_dgram[..n]); }
            ss_run_posted();
            continue;
        }
        if other_live + 2 * ss_live + hc_socks.len + 2 >= ccf.worker_connections {
            elog(L_ALERT, str(ccf.worker_connections, " worker_connections are not enough"));
            continue;
        }
        counter++;
        let idx = ss_new(si, counter);
        var s .= ss_pool.items[idx];
        s.udp = true;
        ss_set_peer(s, pa);
        if has_pkt {
            s.lraw = la;
            s.has_local = true;
            s.udp_pkt = true;
        }
        s.udp_hashed = true;
        s.udp_next = ss_udp_heads[b];
        ss_udp_heads[b] = idx;
        // the datagram is c->buffer
        hn_grow(s.cb_off, s.cb_cap, if n > 0 { n } else { 1 });
        hn_mem.items[s.cb_off..s.cb_off + n].move_from(ss_dgram[..n]);
        s.cb_last = n;
        s.received = n;
        ss_init(s);
        ss_run_posted();
    }
    return counter;
}

// worker_shutdown_timeout expired: every session is closed (c->close).
fn ss_close_all() {
    for i in ss_pool.items.len {
        var s .= ss_pool.items[i];
        if !s.live { continue; }
        if s.has_up {
            ss_log(s, 7, -1, "shutdown timeout", true);
            ss_px_finalize(s, 200);
        } else { ss_finalize(s, 200); }
    }
}

// The worker began a graceful shutdown: the listening sockets are about to be closed, so the UDP sessions (which
// answer through them) end now.
fn ss_shutdown() {
    ss_exiting = true;
    for i in ss_pool.items.len {
        var s .= ss_pool.items[i];
        if !s.live || !s.udp { continue; }
        if s.has_up {
            ss_log(s, 7, -1, "disconnected on shutdown", false);
            ss_px_finalize(s, 200);
        } else { ss_finalize(s, 200); }
    }
}
