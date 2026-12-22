// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// HTTP start-up: compiles the http{} configuration, opens the listening sockets and the log files before
// the workers are forked (they inherit every descriptor), and reopens logs on USR1. On reload the master
// calls http_init again: a listening socket whose address is still configured is reused, never rebound.
import upstream.ucache;
import std;
import os;
import core.sys;
import core.build_conf;
import tls.tconf;
import core.coreconf;
import core.errlog;
import http.hsys;
import conf.parse;
import conf.http_conf;
import conf.http_upstream;
import conf.http_cache;
import conf.http_limit;
import http.hmods;
import conf.http_compile;
import conf.mail_conf;
import upstream.uzone;
import conf.stream_conf;
import ext.ext_rt;

struct HiOld { key: u8[..300], fd: i64 }      // key: the address as text (stable across reloads)
var hi_old: HiOld[>..<] = [];
var hi_calls: i64 = 0;

fn hi_errno_text(out: u8[>..]&, e: i64) {
    format(out, " (", e, ": ");
    io_strerror(e as i32, out);
    out.push(')');
}

// Stable listener reuse key across SIGHUP reloads (includes udp and IPv6 ipv6only since IPV6_V6ONLY is immutable once bound).
fn hi_sock_key(out: u8[>..]&, s: HSock&) {
    if s.udp { out.append("udp:"); }
    if hc_is_v6(s.addr) {
        out.append(if s.v6only { "v6o1:" } else { "v6o0:" });
    }
    hc_addr_text(out, s.addr, s.port);
}

// Opens (or reuses) every listening socket of hc_socks. Returns false with hc_err set.
fn hi_open_listeners() -> bool {
    var tries = 5;
    loop {
        var failed = false;
        for &s in hc_socks {
            if s.fd >= 0 { continue; }
            var reused = -1;
            var skey: u8[>..] = [];
            hi_sock_key(skey, s);
            for &o, k in hi_old { if o.fd >= 0 && o.key[..] == skey[..] { reused = k; } }
            if reused >= 0 && !(s.reuseport && (s.quic || !s.udp)) {
                s.fd = hi_old[reused].fd;
                hi_old[reused].fd = -1;
                continue;
            }
            var stage: i32 = 0;
            var fd: i32 = -1;
            let xi = hc_xa(s.addr);
            let is_v6 = xi >= 0 && hc_xaddrs[xi].fam == 6;
            if s.reuseport && (s.quic || !s.udp) && (xi < 0 || is_v6) {
                // one socket per worker, reused from the running configuration where it is still configured
                if !hi_open_reuseport(s, skey) { return false; }
                continue;
            }
            if s.udp && xi < 0 { fd = sio_udp_listen4(s.addr, s.port as i32, if s.reuseport { 1 } else { 0 }, stage); }
            else if s.udp && is_v6 { fd = sio_udp_listen6(hc_xaddrs[xi].a6, s.port as i32, if s.reuseport { 1 } else { 0 }, if s.v6only { 1 } else { 0 }, stage); }
            else if xi < 0 { fd = hio_listen4(s.addr, s.port as i32, s.backlog as i32, stage); }
            else if is_v6 { fd = hio_listen6_ex(hc_xaddrs[xi].a6, s.port as i32, s.backlog as i32, 0, if s.v6only { 1 } else { 0 }, stage); }
            else {
                var up: u8[>..] = [];
                let pth = hs(hc_xaddrs[xi].path);
                if pth.len > 0 && pth[0] != '/' { up.append(hc_prefix); }
                up.append(pth);
                fd = hio_listen_unix(up, s.backlog as i32, stage);
            }
            if fd >= 0 { s.fd = fd; continue; }
            var t: u8[>..] = [];
            hc_addr_text(t, s.addr, s.port);
            var m: u8[>..] = [];
            let what = if stage == 1 { "socket() " } else if stage == 2 { "bind() to " } else { "listen() to " };
            if stage == 1 { format(m, "socket() ", t, " failed"); } else { format(m, what, t, " failed"); }
            hi_errno_text(m, -fd);
            elog(L_EMERG, m);
            if hi_calls == 1 && !ccf.errlog_stderr { write_stderr(str("nginx: [emerg] ", m, "\n")); }
            if stage != 2 || -fd != 98 {
                hc_err.clear();
                hc_err.append(m);
                hi_close_new();
                return false;
            }
            failed = true;
        }
        if !failed { hi_sockopts(); return true; }
        tries--;
        if tries == 0 { break; }
        elog(L_NOTICE, "try again to bind() after 500ms");
        proc_wait_fd(-1, 500);
    }
    hc_err.clear();
    hc_err.append("still could not bind()");
    elog(L_EMERG, hc_err);
    hi_close_new();
    return false;
}

// "listen ... rcvbuf= sndbuf=" (ngx_configure_listening_sockets): on every listening socket, each start and reload
fn hi_sockopts() {
    for &s in hc_socks {
        let is_v6 = hc_is_v6(s.addr);
        let need_pkt = s.udp && (s.wildcard || hc_is_wild(s.addr));
        if s.sndbuf == -1 && s.rcvbuf == -1 && !s.quic && !need_pkt { continue; }
        let n = if s.rp_n > 0 { s.rp_n } else { 1 };
        for k in n {
            let fd = (if s.rp_n > 0 { hc_rpfds[s.rp_start + k] } else { s.fd }) as i32;
            if fd < 0 { continue; }
            if s.quic {
                if is_v6 {
                    let _ = sio_udp_df6(fd);
                    if !s.v6only { let _ = sio_udp_df(fd); }
                } else {
                    let _ = sio_udp_df(fd);
                }
            }
            if need_pkt {
                let _ = sio_udp_pktinfo(fd, if is_v6 { 1 } else { 0 });
                if is_v6 && !s.v6only { let _ = sio_udp_pktinfo(fd, 0); }
            }
            if s.rcvbuf != -1 && hio_rcvbuf(fd, s.rcvbuf as i32) < 0 { hi_sockopt_alert("SO_RCVBUF", s, s.rcvbuf); }
            if s.sndbuf != -1 && hio_sndbuf(fd, s.sndbuf as i32) < 0 { hi_sockopt_alert("SO_SNDBUF", s, s.sndbuf); }
        }
    }
}
fn hi_sockopt_alert(what: const u8[:], s: HSock&, v: i64) {
    var t: u8[>..] = [];
    hc_addr_text(t, s.addr, s.port);
    elog(L_ALERT, str("setsockopt(", what, ", ", v, ") ", t, " failed, ignored"));
}

// The worker sockets of a "listen ... reuseport" address (ngx_clone_listening): worker_processes sockets with
// SO_REUSEPORT, keyed "rp<k>:" + address for reuse on reload. Returns false with hc_err set.
fn hi_open_reuseport(s: HSock&, skey: const u8[:]) -> bool {
    let n = if ccf.workers > 0 { ccf.workers } else { 1 };
    s.rp_start = hc_rpfds.len;
    s.rp_n = n;
    for k in n {
        var key: u8[>..] = [];
        format(key, "rp", k, ":", skey);
        var fd: i64 = -1;
        for &o in hi_old { if o.fd >= 0 && o.key[..] == key[..] { fd = o.fd; o.fd = -1; break; } }
        if fd < 0 {
            var stage: i32 = 0;
            let xi = hc_xa(s.addr);
            let is_v6 = xi >= 0 && hc_xaddrs[xi].fam == 6;
            var f: i32 = -1;
            if s.udp {
                if is_v6 { f = sio_udp_listen6(hc_xaddrs[xi].a6, s.port as i32, 1, if s.v6only { 1 } else { 0 }, stage); }
                else { f = sio_udp_listen4(s.addr, s.port as i32, 1, stage); }
            } else {
                if is_v6 { f = hio_listen6_ex(hc_xaddrs[xi].a6, s.port as i32, s.backlog as i32, 1, if s.v6only { 1 } else { 0 }, stage); }
                else { f = hio_listen4_rp(s.addr, s.port as i32, s.backlog as i32, stage); }
            }
            if f < 0 {
                var t: u8[>..] = [];
                hc_addr_text(t, s.addr, s.port);
                var m: u8[>..] = [];
                if stage == 1 { format(m, "socket() ", t, " failed"); } else if stage == 2 { format(m, "bind() to ", t, " failed"); } else { format(m, "listen() to ", t, " failed"); }
                hi_errno_text(m, -f);
                elog(L_EMERG, m);
                if hi_calls == 1 && !ccf.errlog_stderr { write_stderr(str("nginx: [emerg] ", m, "\n")); }
                hc_err.clear();
                hc_err.append(m);
                hi_close_new();
                return false;
            }
            fd = f;
        }
        hc_rpfds.push(fd);
    }
    s.fd = hc_rpfds[s.rp_start];
    return true;
}

// Closes the sockets opened for a configuration that failed to start (reused ones go back to the old list).
fn hi_close_new() {
    for &s in hc_socks {
        if s.rp_n == 0 { continue; }
        for k in s.rp_n {
            if s.rp_start + k >= hc_rpfds.len { break; }
            let fd = hc_rpfds[s.rp_start + k];
            var key: u8[>..] = [];
            hi_sock_key(key, s);
            var full: u8[>..] = [];
            format(full, "rp", k, ":", key);
            var mine = true;
            for &o in hi_old { if o.key[..] == full[..] && o.fd == -1 { o.fd = fd; mine = false; break; } }
            if mine { io_close(fd as i32); }
        }
        s.fd = -1;
        s.rp_n = 0;
    }
    for &s in hc_socks {
        if s.fd < 0 { continue; }
        var mine = true;
        var skey: u8[>..] = [];
        hi_sock_key(skey, s);
        for &o in hi_old { if o.key[..] == skey[..] && o.fd == -1 { o.fd = s.fd; mine = false; break; } }
        if mine { io_close(s.fd as i32); }
        s.fd = -1;
    }
}

fn hi_chown_log_fd(fd: i32) {
    if hio_geteuid() != 0 || !ccf.user_set || fd <= 2 { return; }
    let _ = io_fchown_reg(fd, ccf.uid, -1);
}

fn hi_ensure_dir(path: const u8[:]) {
    var end = path.len;
    while end > 1 && path[end - 1] == '/' { end--; }
    if end == 0 { return; }
    var cur: u8[>..] = [];
    for i in end {
        let ch = path[i];
        if ch == '/' && cur.len > 0 { let _ = uio_mkdir(cur, 493); }
        cur.push(ch);
    }
    let _ = uio_mkdir(cur, 448);
    if hio_geteuid() == 0 && ccf.user_set {
        let _ = io_chown_dir(cur, ccf.uid, -1);
    }
}

fn hi_ensure_rel_dir(p: const u8[:]) {
    if p.len == 0 { return; }
    if p[0] == '/' { hi_ensure_dir(p); return; }
    var full: u8[>..] = [];
    full.append(hc_prefix);
    full.append(p);
    hi_ensure_dir(full);
}

fn hi_create_temp_paths() {
    hi_ensure_rel_dir(NGX_CLIENT_BODY_TEMP_PATH);
    hi_ensure_rel_dir(NGX_PROXY_TEMP_PATH);
    hi_ensure_rel_dir(NGX_FASTCGI_TEMP_PATH);
    hi_ensure_rel_dir(NGX_UWSGI_TEMP_PATH);
    hi_ensure_rel_dir(NGX_SCGI_TEMP_PATH);
    for &b in up_bodylocs {
        if b.temp_path.len > 0 { hi_ensure_dir(hs(b.temp_path)); }
    }
    for &p in cc_paths {
        if p.path.len > 0 { hi_ensure_dir(hs(p.path)); }
    }
}

fn hi_open_file(path: const u8[:], fd: i64&) -> bool {
    let f = io_open_append(path);
    if f < 0 {
        hc_err.clear();
        format(hc_err, "open() \"", path, "\" failed");
        hi_errno_text(hc_err, -f);
        return false;
    }
    hi_chown_log_fd(f);
    fd = f;
    return true;
}

fn hi_open_logs() -> bool {
    for &e, i in hc_errlogs {
        if e.syslog >= 0 { continue; }
        if e.path.len == 0 { e.fd = 2; continue; }
        var shared = -1;
        for k in i { if hc_errlogs[k].path.len > 0 && hs(hc_errlogs[k].path) == hs(e.path) { shared = k; } }
        if shared >= 0 { e.fd = hc_errlogs[shared].fd; continue; }
        var fd: i64 = -1;
        if !hi_open_file(hs(e.path), fd) { return false; }
        e.fd = fd;
    }
    for &f in hc_logfiles {
        var fd: i64 = -1;
        if !hi_open_file(hs(f.path), fd) { return false; }
        f.fd = fd;
    }
    return true;
}

// Remembers the listening sockets of the running configuration and closes its log files.
fn hi_save_old() {
    // after a failed reload hc_socks holds no descriptors: the sockets still open are those kept in hi_old
    var any = false;
    for &s in hc_socks { if s.fd >= 0 { any = true; } }
    if !any { return; }
    hi_old.clear();
    for &s in hc_socks {
        for k in s.rp_n {
            var o = HiOld { key: [], fd: hc_rpfds[s.rp_start + k] };
            var t: u8[>..] = [];
            format(t, "rp", k, ":");
            hi_sock_key(t, s);
            o.key.append(t[..if t.len > 300 { 300 } else { t.len }]);
            hi_old.push(o);
        }
        if s.rp_n > 0 { continue; }
        if s.fd < 0 { continue; }
        var o = HiOld { key: [], fd: s.fd };
        var t: u8[>..] = [];
        hi_sock_key(t, s);
        o.key.append(t[..if t.len > 300 { 300 } else { t.len }]);
        hi_old.push(o);
    }
}

// Closes the log files opened for a configuration that failed to start.
fn hi_close_new_logs(oldfds: const i64[:]) {
    var closed: i64[>..<] = [];
    for &e in hc_errlogs {
        if e.fd > 2 && !contains(oldfds, e.fd) && !contains(closed, e.fd) { io_close(e.fd as i32); closed.push(e.fd); }
    }
    for &f in hc_logfiles {
        if f.fd > 2 && !contains(oldfds, f.fd) && !contains(closed, f.fd) { io_close(f.fd as i32); closed.push(f.fd); }
    }
}

fn hi_close_logs() {
    var closed: i64[>..<] = [];
    for &e in hc_errlogs {
        if e.fd > 2 && !contains(closed, e.fd) { io_close(e.fd as i32); closed.push(e.fd); }
    }
    for &f in hc_logfiles { if f.fd > 2 { io_close(f.fd as i32); } }
}

// Called before fork (and by the master on reload). On failure hc_err holds the message for "[emerg]".
fn http_init(prefix: const u8[:]) -> bool {
    hi_calls++;
    hi_save_old();
    // the running configuration's log files stay open until the new configuration is in place (a failed reload
    // goes back to them)
    var oldfds: i64[>..<] = [];
    for &e in hc_errlogs { if e.fd > 2 && !contains(oldfds, e.fd) { oldfds.push(e.fd); } }
    for &f in hc_logfiles { if f.fd > 2 && !contains(oldfds, f.fd) { oldfds.push(f.fd); } }
    let ok = http_compile(prefix) && mail_compile(hc_main_log) && stream_compile(hc_main_log) && hi_core_affinity();
    hi_warns();
    if !ok { tl_pw_settle(false); return false; }
    if !lz_finish() { tl_pw_settle(false); return false; }
    if !lz_create() { tl_pw_settle(false); return false; }
    cc_create_paths();
    hi_create_temp_paths();
    if !uz_create() { tl_pw_settle(false); return false; }
    st_init();
    if !ext_master_init() { tl_pw_settle(false); return false; }
    if !hi_open_logs() { hi_close_new_logs(oldfds); tl_pw_settle(false); return false; }
    if !hi_open_listeners() { hi_close_new_logs(oldfds); tl_pw_settle(false); return false; }
    tl_pw_settle(true);
    for fd in oldfds { io_close(fd as i32); }
    // sockets of the old configuration that are no longer configured
    for &o in hi_old { if o.fd >= 0 { io_close(o.fd as i32); } }
    hi_old.clear();
    return true;
}

// -t: compile only.
fn http_test(prefix: const u8[:]) -> bool {
    let ok = http_compile(prefix) && mail_compile(hc_main_log) && stream_compile(hc_main_log) && hi_core_affinity();
    tl_pw_settle(ok);
    hi_warns();
    return ok;
}

// worker_cpu_affinity (core module): its errors as the compilation's, its mask-count warning after the others
// (ngx_core_module_init_conf runs when the whole file is parsed).
fn hi_core_affinity() -> bool {
    var e: u8[>..] = [];
    var w: u8[>..] = [];
    if !core_affinity_parse(e, w) { hc_err.clear(); hc_err.append(e); return false; }
    hc_warns.append(w);
    return true;
}

// The "[warn]" lines of the compilation (ngx_conf_log_error below emerg), to stderr as NGINX prints them.
fn hi_warns() {
    var s = 0;
    for ch, i in hc_warns {
        if ch != 10 { continue; }
        var l: u8[>..] = [];
        format(l, "nginx: [warn] ", hc_warns[s..i + 1]);
        io_write(2, l);
        s = i + 1;
    }
    hc_warns.clear();
}

fn hi_reopen_fd(path: const u8[:], fd: i64) {
    if fd <= 2 { return; }
    let n = io_open_append(path);
    if n < 0 { return; }
    hi_chown_log_fd(n);
    proc_dup2(n, fd as i32);
    io_close(n);
}

// USR1 in a worker: reopen every log file in place.
fn http_reopen_logs() {
    for &e, i in hc_errlogs {
        if e.path.len == 0 { continue; }
        var first = true;
        for k in i { if hc_errlogs[k].fd == e.fd { first = false; } }
        if first { hi_reopen_fd(hs(e.path), e.fd); }
    }
    for &f in hc_logfiles { hi_reopen_fd(hs(f.path), f.fd); }
}

// cycle->log_use_stderr: some error_log writes to stderr, so stderr is not redirected to the main log file.
fn hi_uses_stderr() -> bool {
    for &e in hc_errlogs { if e.path.len == 0 && e.syslog < 0 { return true; } }
    return false;
}

// ngx_close_listening_sockets at master exit: the unix-domain socket files are removed.
fn http_unlink_unix() {
    for &s in hc_socks {
        let xi = hc_xa(s.addr);
        if xi < 0 || hc_xaddrs[xi].fam != 1 { continue; }
        var up: u8[>..] = [];
        let pth = hs(hc_xaddrs[xi].path);
        if pth.len > 0 && pth[0] != '/' { up.append(hc_prefix); }
        up.append(pth);
        hio_unlink(up);
    }
}
