// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Core and events configuration (ngx_core_module, ngx_errlog_module, ngx_events_module), compiled from the
// parsed tree after conf_read. Defaults follow ngx_core_module_init_conf.
import std;
import core.sys;
import core.build_conf;
import conf.parse;
import conf.values;
import core.syslog;

struct CoreConf {
    daemon: bool = true,
    master: bool = true,
    workers: i64 = 1,
    pid: u8[..4096] = [],
    errlog: u8[..4096] = [],
    errlog_level: i64 = 4,             // 0 debug ... see LEVELS; default "error"
    errlog_stderr: bool = false,
    workdir: u8[..4096] = [],
    rlimit_nofile: i64 = -1,
    shutdown_timeout_ms: i64 = -1,
    worker_connections: i64 = 512,
    user: u8[..256] = [],
    uid: i32 = -1,
    gid: i32 = -1,
    user_set: bool = false,
}

var ccf = CoreConf {};

// Main-level "error_log syslog:..." targets: peer (core/syslog.goose) and threshold (index in LEVELS).
struct CoreSl { peer: i64, level: i64 }
var core_sl: CoreSl[>..<] = [];
// Further main-level error_log files after the first (each with its own level); opened on first use.
struct CoreXlog { path: u8[..4096] = [], level: i64 = 4, fd: i32 = -1 }
var core_xlogs: CoreXlog[>..<] = [];
let LEVELS = ["debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"];

fn full_path<T>(out: T&, prefix: const u8[:], p: const u8[:]) {
    out.clear();
    if p.len > 0 && p[0] == '/' { out.append(p); } else { out.append(prefix); out.append(p); }
}

fn level_of(name: const u8[:]) -> i64 {
    for l, i in LEVELS { if l == name { return i; } }
    return -1;
}

// Returns false with err set (message without location; the caller adds NGINX's wording).
fn core_compile(prefix: const u8[:], cli_errlog: const u8[:], has_cli_errlog: bool, err: u8[>..]&) -> bool {
    ccf = CoreConf {};
    full_path(ccf.pid, prefix, NGX_PID_PATH);
    if has_cli_errlog {
        if cli_errlog.len == 0 { ccf.errlog_stderr = true; } else { full_path(ccf.errlog, prefix, cli_errlog); }
    } else { full_path(ccf.errlog, prefix, NGX_ERROR_LOG_PATH); }
    var errlog_set = false;
    sl_reset();
    core_sl.clear();
    for &x in core_xlogs { if x.fd > 2 { io_close(x.fd); } }
    core_xlogs.clear();
    for n, i in nodes {
        let name = node_name(i);
        let top = n.parent == -1;
        if top && name == "daemon" { ccf.daemon = lower_eq(node_arg(i, 1), "on"); }
        else if top && name == "master_process" { ccf.master = lower_eq(node_arg(i, 1), "on"); }
        else if top && name == "worker_processes" {
            let v = node_arg(i, 1);
            if v == "auto" {
                var cmask: u8[128] = [0; 128];
                ccf.workers = core_allowed_cpus(cmask[..]);
            }
            else {
                let w = ngx_atoi(v);
                if w == -1 { format(err, "invalid value \"", v, "\" in \"worker_processes\" directive"); return false; }
                ccf.workers = w;
            }
        }
        else if top && name == "pid" { full_path(ccf.pid, prefix, node_arg(i, 1)); }
        else if top && name == "working_directory" { full_path(ccf.workdir, prefix, node_arg(i, 1)); }
        else if top && name == "worker_rlimit_nofile" { ccf.rlimit_nofile = ngx_atoi(node_arg(i, 1)); }
        else if top && name == "worker_shutdown_timeout" { ccf.shutdown_timeout_ms = ngx_parse_time(node_arg(i, 1), false); }
        else if top && name == "user" {
            if hio_geteuid() == 0 {
                if ccf.user_set { format(err, "\"user\" directive is duplicate"); return false; }
                let u = node_arg(i, 1);
                var uid: i32 = -1;
                var gid: i32 = -1;
                if proc_lookup_user(u, uid, gid) != 0 {
                    format(err, "getpwnam(\"", u, "\") failed");
                    return false;
                }
                if node_nargs(i) >= 2 {
                    let g = node_arg(i, 2);
                    if proc_lookup_group(g, gid) != 0 {
                        format(err, "getgrnam(\"", g, "\") failed");
                        return false;
                    }
                }
                if u.len >= 256 { format(err, "invalid value \"", u, "\" in \"user\" directive"); return false; }
                ccf.user.clear();
                ccf.user.append(u);
                ccf.uid = uid;
                ccf.gid = gid;
                ccf.user_set = true;
            }
        }
        else if top && name == "error_log" && node_arg(i, 1).len > 7 && node_arg(i, 1)[..7] == "syslog:" {
            var se: u8[>..] = [];
            let p = sl_add(node_arg(i, 1)[7..], se);
            var lv = 4;
            if node_nargs(i) >= 2 { let l = level_of(node_arg(i, 2)); if l >= 0 { lv = l; } }
            if p >= 0 { core_sl.push(CoreSl { peer: p, level: lv }); }
        }
        else if top && name == "error_log" && !errlog_set {
            // the first error_log at main level wins for the core log (later ones add more logs in NGINX)
            errlog_set = true;
            let f = node_arg(i, 1);
            if f == "stderr" { ccf.errlog_stderr = true; ccf.errlog.clear(); }
            else { ccf.errlog_stderr = false; full_path(ccf.errlog, prefix, f); }
            if node_nargs(i) >= 2 {
                let l = level_of(node_arg(i, 2));
                if l >= 0 { ccf.errlog_level = l; }
            }
        }
        else if top && name == "error_log" {
            var x = CoreXlog {};
            let f = node_arg(i, 1);
            if f == "stderr" { x.fd = 2; } else { full_path(x.path, prefix, f); }
            if node_nargs(i) >= 2 { let l = level_of(node_arg(i, 2)); if l >= 0 { x.level = l; } }
            core_xlogs.push(x);
        }
        else if name == "worker_connections" { ccf.worker_connections = ngx_atoi(node_arg(i, 1)); }
    }
    if hio_geteuid() == 0 && !ccf.user_set {
        var uid: i32 = -1;
        var gid: i32 = -1;
        let def_u = if NGX_USER.len > 0 { NGX_USER } else { "nobody" };
        if proc_lookup_user(def_u, uid, gid) == 0 {
            if NGX_GROUP.len > 0 { let _ = proc_lookup_group(NGX_GROUP, gid); }
            ccf.user.clear();
            ccf.user.append(def_u);
            ccf.uid = uid;
            ccf.gid = gid;
            ccf.user_set = true;
        } else if def_u != "nobody" && proc_lookup_user("nobody", uid, gid) == 0 {
            ccf.user.clear();
            ccf.user.append("nobody");
            ccf.uid = uid;
            ccf.gid = gid;
            ccf.user_set = true;
        }
    }
    return true;
}

// ---- worker_cpu_affinity (ngx_set_cpu_affinity, ngx_get_cpu_affinity) ----
// cc_aff holds cc_aff_n masks of 128 bytes (1024 CPUs, CPU_SETSIZE); with "auto" the last mask is the set to
// pick from (all online CPUs unless a mask follows "auto").
let CC_AFF_BYTES = 128;
var cc_aff: u8[>..<] = [];
var cc_aff_n: i64 = 0;
var cc_aff_auto: bool = false;

// Reads the calling process's allowed CPU bitmap via sched_getaffinity (respecting container cpusets),
// falling back to 0..hardware_threads()-1 if unavailable. Returns the number of allowed CPUs (>= 1).
fn core_allowed_cpus(out: u8[:]) -> i64 {
    if out.len == 0 { return 1; }
    let r = proc_getaffinity(out);
    if r > 0 {
        var cnt: i64 = 0;
        let lim = if r < out.len { r } else { out.len };
        for b in lim {
            var v = out[b];
            while v != 0 {
                cnt += v & 1;
                v = v >> 1;
            }
        }
        if cnt > 0 { return cnt; }
    }
    for b in out.len { out[b] = 0; }
    var ncpu = hardware_threads();
    let maxc = out.len * 8;
    if ncpu > maxc { ncpu = maxc; }
    if ncpu < 1 { ncpu = 1; }
    for c in ncpu { out[c / 8] = out[c / 8] | ((1 as u8) << (c % 8) as u8); }
    return ncpu;
}

fn core_aff_where(i: i64, err: u8[>..]&) { format(err, " in ", conf_files[nodes[i].file][..], ":", nodes[i].line); }

// Parses the directive (once per configuration). Returns false with err set; warn gets ngx_core_module_init_conf's
// warning text (with a newline) when the mask count does not match worker_processes.
fn core_affinity_parse(err: u8[>..]&, warn: u8[>..]&) -> bool {
    cc_aff.clear();
    cc_aff_n = 0;
    cc_aff_auto = false;
    var workers: i64 = 1;
    var seen = false;
    for n, i in nodes {
        if n.parent != -1 { continue; }
        let name = node_name(i);
        if name == "worker_processes" {
            let v = node_arg(i, 1);
            if v == "auto" {
                var cmask: u8[128] = [0; 128];
                workers = core_allowed_cpus(cmask[..]);
            } else {
                workers = ngx_atoi(v);
            }
            continue;
        }
        if name != "worker_cpu_affinity" { continue; }
        if seen { format(err, "\"worker_cpu_affinity\" directive is duplicate"); core_aff_where(i, err); return false; }
        seen = true;
        let nargs = node_nargs(i);
        var k = 1;
        cc_aff_n = nargs;
        if node_arg(i, 1) == "auto" {
            if nargs > 2 { format(err, "invalid number of arguments in \"worker_cpu_affinity\" directive"); core_aff_where(i, err); return false; }
            cc_aff_auto = true;
            k = 2;
        }
        // "auto" alone picks from the process's allowed CPUs (sched_getaffinity); "auto <mask>" from the mask
        if cc_aff_auto && nargs == 1 {
            let at = cc_aff.len;
            cc_aff.resize(at + CC_AFF_BYTES, 0);
            let _ = core_allowed_cpus(cc_aff[at..at + CC_AFF_BYTES]);
        }
        while k <= nargs {
            let v = node_arg(i, k);
            if v.len > 1024 { format(err, "\"worker_cpu_affinity\" supports up to 1024 CPUs only"); core_aff_where(i, err); return false; }
            let at = cc_aff.len;
            cc_aff.resize(at + CC_AFF_BYTES, 0);
            var bit = 0;
            var p = v.len - 1;
            while p >= 0 {
                let ch = v[p];
                p--;
                if ch == ' ' { continue; }
                bit++;
                if ch == '0' { continue; }
                if ch == '1' { cc_aff[at + (bit - 1) / 8] = cc_aff[at + (bit - 1) / 8] | ((1 as u8) << ((bit - 1) % 8) as u8); continue; }
                var c: u8[>..] = [];
                c.push(ch);
                format(err, "invalid character \"", c, "\" in \"worker_cpu_affinity\"");
                core_aff_where(i, err);
                return false;
            }
            k++;
        }
    }
    if !cc_aff_auto && cc_aff_n > 1 && cc_aff_n != workers {
        warn.append("the number of \"worker_processes\" is not equal to the number of \"worker_cpu_affinity\" masks, using last mask for remaining worker processes\n");
    }
    return true;
}

// The CPU set of worker n into out (CC_AFF_BYTES bytes); false when the worker is not bound.
fn core_affinity_for(n: i64, out: u8[>..]&) -> bool {
    out.clear();
    if cc_aff_n == 0 { return false; }
    out.resize(CC_AFF_BYTES, 0);
    let last = (cc_aff.len / CC_AFF_BYTES) - 1;
    if cc_aff_auto {
        let base = last * CC_AFF_BYTES;
        var j = n;
        var i: i64 = 0;
        loop {
            let c = i % 1024;
            if (cc_aff[base + c / 8] & ((1 as u8) << (c % 8) as u8)) != 0 {
                if j == 0 { out[c / 8] = (1 as u8) << (c % 8) as u8; return true; }
                j--;
            }
            if i == 1023 && j == n { return false; }   // empty mask
            i++;
        }
        return false;
    }
    let m = if n < cc_aff_n { n } else { last };
    for b in CC_AFF_BYTES { out[b] = cc_aff[m * CC_AFF_BYTES + b]; }
    return true;
}
