// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Error log in NGINX's format: "2026/11/28 14:20:07 [notice] 5890#0: message".
// (#0: this build has no thread support, so ngx_log_tid is 0, as in the like-for-like reference.)
import std;
import core.sys;
import core.coreconf;
import core.syslog;

var errlog_fd: i32 = 2;

fn errlog_chown_fd(fd: i32) {
    if hio_geteuid() != 0 || !ccf.user_set || fd <= 2 { return; }
    let _ = io_fchown_reg(fd, ccf.uid, -1);
}

fn errlog_open() -> bool {
    if ccf.errlog_stderr { errlog_fd = 2; return true; }
    let fd = io_open_append(ccf.errlog);
    if fd < 0 { return false; }
    errlog_chown_fd(fd);
    errlog_fd = fd;
    return true;
}

// USR1: reopen the log file in place (master also chowns newly created regular files to the worker user).
fn errlog_reopen() {
    if ccf.errlog_stderr { return; }
    let fd = io_open_append(ccf.errlog);
    if fd < 0 { return; }
    errlog_chown_fd(fd);
    if errlog_fd > 2 { proc_dup2(fd, errlog_fd); io_close(fd); } else { errlog_fd = fd; }
    for &x in core_xlogs {
        if x.fd <= 2 { continue; }
        let n = io_open_append(x.path);
        if n >= 0 { errlog_chown_fd(n); proc_dup2(n, x.fd); io_close(n); }
    }
}

fn elog(level: i64, msg: const u8[:]) {
    var wanted = level >= ccf.errlog_level;
    for &t in core_sl { if level >= t.level { wanted = true; } }
    for &x in core_xlogs { if level >= x.level { wanted = true; } }
    if !wanted { return; }
    var l: u8[>..] = [];
    proc_log_time(io_time_ns() / 1000000000, l);
    format(l, " [", LEVELS[level], "] ", proc_getpid(), "#0: ", msg);
    for &t in core_sl { if level >= t.level { sl_send(t.peer, 7 - level, l); } }
    l.push(10);
    for &x in core_xlogs {
        if level < x.level { continue; }
        if x.fd < 0 {
            x.fd = io_open_append(x.path);
            if x.fd >= 0 { errlog_chown_fd(x.fd); }
        }
        if x.fd >= 0 { io_write(x.fd, l); }
    }
    if level < ccf.errlog_level { return; }
    io_write(errlog_fd, l);
}

let L_NOTICE = 2;
let L_WARN = 3;
let L_ERR = 4;
let L_ALERT = 6;
let L_EMERG = 7;
