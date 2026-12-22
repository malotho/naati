// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Command line, following ngx_get_options (src/core/nginx.c) rule for rule.
import std;
import os;
import core.build_conf;
import core.sys;
import ext.ext_meta;

struct Cli {
    show_version: bool = false,
    show_help: bool = false,
    show_configure: bool = false,
    test: bool = false,
    dump: bool = false,
    quiet: bool = false,
    has_prefix: bool = false,
    prefix: u8[..4096] = [],
    has_errlog: bool = false,
    errlog: u8[..4096] = [],
    has_conf: bool = false,
    conf: u8[..4096] = [],
    has_globals: bool = false,
    globals: u8[..4096] = [],
    signal: u8[..16] = [],
}

// "nginx: <msg>\n" on stderr, as ngx_log_stderr does.
fn log_stderr(msg: const u8[:]) {
    var l: u8[>..] = [];
    format(l, "nginx: ", msg, "\n");
    write_stderr(l);
}

fn take<T>(dst: T&, src: const u8[:]) -> bool {
    if src.len > dst.cap { return false; }
    dst.clear();
    dst.append(src);
    return true;
}

// Returns false after printing NGINX's message for a bad command line.
fn parse_cli(c: Cli&) -> bool {
    let argc = arg_count();
    var i = 1;
    while i < argc {
        var a: u8[>..] = [];
        arg(i, a);
        if a.len == 0 || a[0] != '-' {
            log_stderr(str("invalid option: \"", a, "\""));
            return false;
        }
        var p = 1;
        var next = false;
        while p < a.len && !next {
            let ch = a[p];
            p++;
            let rest = a[p..];
            if ch == '?' || ch == 'h' { c.show_version = true; c.show_help = true; }
            else if ch == 'v' { c.show_version = true; }
            else if ch == 'V' { c.show_version = true; c.show_configure = true; }
            else if ch == 't' { c.test = true; }
            else if ch == 'T' { c.test = true; c.dump = true; }
            else if ch == 'q' { c.quiet = true; }
            else if ch == 'p' || ch == 'e' || ch == 'c' || ch == 'g' || ch == 's' {
                var val: u8[>..] = [];
                if rest.len > 0 { val.append(rest); }
                else if i + 1 < argc { i++; arg(i, val); }
                else {
                    let what = match ch {
                        'p' => "option \"-p\" requires directory name",
                        'e' => "option \"-e\" requires file name",
                        'c' => "option \"-c\" requires file name",
                        'g' => "option \"-g\" requires parameter",
                        _ => "option \"-s\" requires parameter",
                    };
                    log_stderr(what);
                    return false;
                }
                if ch == 'p' { c.has_prefix = true; take(c.prefix, val); }
                else if ch == 'e' { c.has_errlog = true; if val == "stderr" { c.errlog.clear(); } else { take(c.errlog, val); } }
                else if ch == 'c' { c.has_conf = true; take(c.conf, val); }
                else if ch == 'g' { c.has_globals = true; take(c.globals, val); }
                else {
                    if val == "stop" || val == "quit" || val == "reopen" || val == "reload" { take(c.signal, val); }
                    else { log_stderr(str("invalid option: \"-s ", val, "\"")); return false; }
                }
                next = true;
            } else {
                var m: u8[>..] = [];
                format(m, "invalid option: \"");
                m.push(ch);
                m.push('"');
                log_stderr(m);
                return false;
            }
        }
        i++;
    }
    return true;
}

fn show_version_info(c: Cli&) {
    var o: u8[>..] = [];
    format(o, "nginx version: ", NGINX_VER, "\n");
    if c.show_help {
        format(o, "Usage: nginx [-?hvVtTq] [-s signal] [-p prefix]\n",
               "             [-e filename] [-c filename] [-g directives]\n\n",
               "Options:\n",
               "  -?,-h         : this help\n",
               "  -v            : show version and exit\n",
               "  -V            : show version and configure options then exit\n",
               "  -t            : test configuration and exit\n",
               "  -T            : test configuration, dump it and exit\n",
               "  -q            : suppress non-error messages during configuration testing\n",
               "  -s signal     : send signal to a master process: stop, quit, reopen, reload\n",
               "  -p prefix     : set prefix path (default: ", NGX_PREFIX, ")\n",
               "  -e filename   : set error log file (default: ", NGX_ERROR_LOG_PATH, ")\n",
               "  -c filename   : set configuration file (default: ", NGX_CONF_PATH, ")\n",
               "  -g directives : set global directives out of configuration file\n\n");
    }
    if c.show_configure {
        format(o, "built by ");
        ngx_build_info(o);
        o.push('\n');
        format(o, "built with ");
        ngx_ssl_build(o);
        var run: u8[>..] = [];
        ngx_ssl_running(run);
        var built: u8[>..] = [];
        ngx_ssl_build(built);
        if !(run == built) { format(o, " (running with ", run, ")"); }
        format(o, "\nTLS SNI support enabled\nconfigure arguments: ", NGX_CONFIGURE, EXT_CONFIGURE_ARGS, "\n");
    }
    write_stderr(o);
}
