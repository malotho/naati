// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// naati entry point.
import std;
import os;
import core.sys;
import core.hash;
import core.cli;
import core.build_conf;
import core.coreconf;
import core.errlog;
import core.proc;
import conf.parse;
import conf.http_conf;
import conf.http_compile;
import http.hinit;
import http.hmods;
import conf.bank;
import core.syslog;
import upstream.uzone;
import conf.http_limit;
import ext.ext_conf;

fn emerg(msg: const u8[:]) {
    var l: u8[>..] = [];
    format(l, "nginx: [emerg] ", msg, "\n");
    write_stderr(l);
}

var g_conf: u8[>..<] = [];
var g_globals: u8[>..<] = [];
var g_prefix: u8[>..<] = [];
var g_cli = Cli {};

// HUP: read and compile the configuration again; on error log it and keep the running one.
fn reload_config() -> bool {
    bank_save();
    if !conf_read(g_conf, g_globals) { elog(L_EMERG, conf_err); bank_restore(); return false; }
    var err: u8[>..] = [];
    if !core_compile(g_prefix, g_cli.errlog, g_cli.has_errlog, err) { elog(L_EMERG, err); reload_failed(); return false; }
    if !http_init(g_prefix) { elog(L_EMERG, hc_err); reload_failed(); return false; }
    bank_drop();
    ext_bank_commit();
    uz_drop_old();
    return true;
}

// core_compile closed the running configuration's extra error logs and syslog sockets: the restored ones reopen
// on their next write, the failed configuration's are closed.
fn reload_failed() {
    for &x in core_xlogs { if x.fd > 2 { io_close(x.fd); } }
    for &p in sl_peers { if p.fd >= 0 { io_close(p.fd); } }
    bank_restore();
    st_init();
    for &x in core_xlogs { x.fd = -1; }
    for &p in sl_peers { p.fd = -1; }
}

fn main() {
    io_ignore_sigpipe();
    hash_init_seed();
    var c = Cli {};
    if !parse_cli(c) { exit(1); }
    if c.show_version {
        show_version_info(c);
        if !c.test { exit(0); }
    }
    // prefix and configuration file, as ngx_process_options resolves them
    var prefix: u8[>..] = [];
    if c.has_prefix {
        prefix.append(c.prefix);
        if prefix.len > 0 && prefix[prefix.len - 1] != '/' { prefix.push('/'); }
    } else { prefix.append(NGX_PREFIX); }
    var conf: u8[>..] = [];
    let cf = if c.has_conf { c.conf[..] } else { NGX_CONF_PATH };
    if cf.len > 0 && cf[0] == '/' { conf.append(cf); } else { conf.append(prefix); conf.append(cf); }
    g_conf.append(conf); g_globals.append(c.globals); g_prefix.append(prefix); g_cli = c;
    let ok = conf_read(conf, c.globals);
    set_errlog_default(c);
    if c.test {
        if ok && !http_test(prefix) {
            if hc_err.len > 0 { emerg(hc_err); }
            log_stderr(str("configuration file ", conf, " test failed"));
            exit(1);
        }
        if !ok {
            emerg(conf_err);
            log_stderr(str("configuration file ", conf, " test failed"));
            exit(1);
        }
        if !c.quiet { log_stderr(str("the configuration file ", conf, " syntax is ok")); }
        if !has_events() {
            emerg("no \"events\" section in configuration");
            log_stderr(str("configuration file ", conf, " test failed"));
            exit(1);
        }
        if !lz_finish() {
            emerg(hc_err);
            log_stderr(str("configuration file ", conf, " test failed"));
            exit(1);
        }
        if !c.quiet { log_stderr(str("configuration file ", conf, " test is successful")); }
        if c.dump { var d: u8[>..] = []; conf_dump(d); write_stdout(d); }
        exit(0);
    }
    if !ok { emerg(conf_err); exit(1); }
    var err: u8[>..] = [];
    if !core_compile(prefix, c.errlog, c.has_errlog, err) { emerg(err); exit(1); }
    if c.signal.len > 0 { exit(signal_process(c.signal)); }
    if !has_events() { emerg("no \"events\" section in configuration"); exit(1); }
    if !errlog_open() {
        emerg(str("open() \"", ccf.errlog, "\" failed"));
        exit(1);
    }
    if !http_init(prefix) { emerg(hc_err); exit(1); }
    proc_block_signals();
    startup_notices();
    if ccf.daemon {
        let r = proc_daemonize();
        if r < 0 { elog(L_EMERG, "daemon() failed"); exit(1); }
    }
    if !write_pid() { elog(L_EMERG, str("open() \"", ccf.pid, "\" failed")); exit(1); }
    if !ccf.errlog_stderr && !hi_uses_stderr() { proc_dup2(errlog_fd, 2); }
    if ccf.master { master_cycle(cmdline(), reload_config); } else { single_cycle(); }
}

fn cmdline() -> u8[>..] {
    var s: u8[>..] = [];
    for i in arg_count() {
        if i > 0 { s.push(' '); }
        arg(i, s);
    }
    return s;
}

fn has_events() -> bool {
    for n, i in nodes { if n.parent == -1 && node_name(i) == "events" { return true; } }
    return false;
}

// -e for the http error_log default (ngx_cycle's new_log before error_log directives).
fn set_errlog_default(c: Cli&) {
    hc_errlog_default.clear();
    if c.has_errlog && c.errlog.len > 0 && !(c.errlog[..] == "stderr") { hc_errlog_default.append(c.errlog[..]); }
}
