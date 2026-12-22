// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Master/worker process model (ngx_master_process_cycle / ngx_worker_process_cycle).
// The master is single-threaded Goose and never spawns threads; workers are fork()ed and inherit the
// compiled configuration, listeners and compiled regexes copy-on-write.
import std;
import os;
import core.sys;
import core.hash;
import core.coreconf;
import core.errlog;
import http.hinit;
import core.worker;
import http.htime;
import http.hsys;
import conf.http_cache;
import upstream.ucache;
import ext.ext_rt;

struct WorkerProc { pid: i32, gen: i32, live: bool, slot: i64 = 0, kind: i64 = 0 }   // kind: 0 worker, 1 cache manager, 2 cache loader
// ngx_worker: the worker's number (0 .. worker_processes - 1), kept by a respawned worker
var proc_worker: i64 = 0;
var procs: WorkerProc[>..<] = [];
var gen_now: i32 = 0;

fn sig_name(s: i32) -> u8[:] {
    return match s {
        1 => "SIGHUP", 2 => "SIGINT", 3 => "SIGQUIT", 10 => "SIGUSR1", 12 => "SIGUSR2", 15 => "SIGTERM",
        17 => "SIGCHLD", 28 => "SIGWINCH", 29 => "SIGIO", _ => "SIG?",
    };
}

fn startup_notices() {
    elog(L_NOTICE, "using the \"epoll\" event method");
    elog(L_NOTICE, "nginx/1.30.8");
    var b: u8[>..] = [];
    format(b, "built by ");
    ngx_build_info(b);
    elog(L_NOTICE, b);
    var os: u8[>..] = [];
    format(os, "OS: ");
    proc_os_release(os);
    elog(L_NOTICE, os);
    let r = proc_getrlimit_nofile();
    elog(L_NOTICE, str("getrlimit(RLIMIT_NOFILE): ", r.soft, ":", r.hard));
}

fn write_pid() -> bool {
    let fd = io_open_trunc(ccf.pid);
    if fd < 0 { return false; }
    io_write(fd, str(proc_getpid(), "\n"));
    io_close(fd);
    return true;
}

// Worker process setup shared by master and single-process modes.
fn worker_setup() {
    io_malloc_tune();
    hash_init_seed();
    // worker_cpu_affinity (ngx_worker_process_init, ngx_setaffinity)
    var mask: u8[>..] = [];
    if core_affinity_for(proc_worker, mask) {
        for c in mask.len * 8 {
            if (mask[c / 8] & ((1 as u8) << (c % 8) as u8)) != 0 { elog(L_NOTICE, str("sched_setaffinity(): using cpu #", c)); }
        }
        let r = proc_setaffinity(mask);
        if r < 0 {
            var m: u8[>..] = [];
            format(m, "sched_setaffinity() failed (", -r, ": ");
            io_strerror(-r, m);
            m.push(')');
            elog(L_ALERT, m);
        }
    }
    if ccf.rlimit_nofile > 0 {
        if proc_setrlimit_nofile(ccf.rlimit_nofile) < 0 {
            elog(L_ALERT, str("setrlimit(RLIMIT_NOFILE, ", ccf.rlimit_nofile, ") failed"));
        }
    }
    if ccf.user_set {
        let r = proc_drop_privs(ccf.user, ccf.uid, ccf.gid);
        if r < 0 {
            var m: u8[>..] = [];
            format(m, "setuid/setgid(\"", ccf.user, "\") failed (", -r, ": ");
            io_strerror(-r, m);
            m.push(')');
            elog(L_EMERG, m);
            exit(2);
        }
    }
    if ccf.workdir.len > 0 {
        let r = proc_chdir(ccf.workdir);
        if r < 0 {
            var m: u8[>..] = [];
            format(m, "chdir(\"", ccf.workdir, "\") failed (", -r, ": ");
            io_strerror(-r, m);
            m.push(')');
            elog(L_ALERT, m);
            exit(2);
        }
    }
}

fn spawn_worker(slot: i64, master_sfd: i32) {
    let pid = proc_fork();
    if pid == 0 {
        if master_sfd >= 0 { io_close(master_sfd); }
        proc_worker = slot;
        hc_worker_index = slot;   // "listen ... reuseport": this worker accepts on its own socket
        proc_set_title("nginx: worker process");
        let sfd = proc_signalfd();
        worker_setup();
        ext_worker_init(slot);
        worker_run(sfd);
        exit(0);
    }
    if pid < 0 { elog(L_ALERT, "fork() failed while spawning \"worker process\""); return; }
    procs.push(WorkerProc { pid: pid, gen: gen_now, live: true, slot: slot });
    elog(L_NOTICE, str("start worker process ", pid));
}

fn signal_workers(gen: i32, sig: i32, all: bool) {
    for &w in procs { if w.live && (all || w.gen == gen) { proc_kill(w.pid, sig); } }
}

fn live_count() -> i64 {
    var n = 0;
    for w in procs { if w.live { n++; } }
    return n;
}

// The master cycle. RELOAD is a compile-time function value: it re-reads and recompiles the configuration
// and returns false (after logging) when the new configuration is invalid. Never returns.
fn master_cycle<RELOAD>(cmdline: const u8[:]) {
    proc_set_title(str("nginx: master process ", cmdline));
    let sfd = proc_signalfd();
    elog(L_NOTICE, "start worker processes");
    for i in ccf.workers { spawn_worker(i, sfd); }
    spawn_cache_procs(sfd);
    var quitting = false;
    var terminating = false;
    loop {
        proc_wait_fd(sfd, 1000);
        uz_odd_repair();
        loop {
            let si = proc_read_siginfo(sfd);
            if si.signo == 0 { break; }
            let s = si.signo;
            if s == 1 && !quitting && !terminating {
                elog(L_NOTICE, str("signal 1 (SIGHUP) received from ", si.pid, ", reconfiguring"));
                elog(L_NOTICE, "reconfiguring");
                if RELOAD() {
                    let old = gen_now;
                    gen_now++;
                    elog(L_NOTICE, "using the \"epoll\" event method");
                    elog(L_NOTICE, "start worker processes");
                    for i in ccf.workers { spawn_worker(i, sfd); }
                    spawn_cache_procs(sfd);
                    signal_workers(old, 3, false);
                    for &w in procs { if w.live && w.gen < gen_now { proc_kill(w.pid, 3); } }
                }
            } else if s == 10 {
                elog(L_NOTICE, str("signal 10 (SIGUSR1) received from ", si.pid, ", reopening logs"));
                elog(L_NOTICE, "reopening logs");
                errlog_reopen();
                http_reopen_logs();
                signal_workers(gen_now, 10, true);
            } else if s == 3 && !quitting && !terminating {
                elog(L_NOTICE, str("signal 3 (SIGQUIT) received from ", si.pid, ", shutting down"));
                quitting = true;
                signal_workers(gen_now, 3, true);
            } else if (s == 15 || s == 2) && !terminating {
                elog(L_NOTICE, str("signal ", s, " (", sig_name(s), ") received from ", si.pid, ", exiting"));
                terminating = true;
                signal_workers(gen_now, 15, true);
            } else if s == 17 {
                elog(L_NOTICE, str("signal 17 (SIGCHLD) received from ", si.pid));
                var ce = ChildExit { pid: 0, kind: 0, code: 0, rsv: 0 };
                while proc_reap(ce) > 0 {
                    for &w in procs {
                        if w.live && w.pid == ce.pid {
                            w.live = false;
                            if ce.kind == 2 {
                                elog(L_ALERT, str(proc_name(w.kind), " ", ce.pid, " exited on signal ", ce.code));
                            } else if ce.code == 1 {
                                // NGINX workers never exit 1; a Goose runtime abort does: report it as a crash.
                                elog(L_ALERT, str(proc_name(w.kind), " ", ce.pid, " exited with code 1"));
                            } else {
                                elog(L_NOTICE, str(proc_name(w.kind), " ", ce.pid, " exited with code ", ce.code));
                            }
                            let crashed = !(ce.kind == 1 && (ce.code == 0 || ce.code == 2));
                            if crashed { uz_odd_scan(); ext_master_worker_crashed(ce.pid); }
                            if crashed && !quitting && !terminating && w.gen == gen_now {
                                if w.kind == 0 { spawn_worker(w.slot, sfd); } else if w.kind == 1 { spawn_cache(1, sfd); }
                            }
                        }
                    }
                }
            }
        }
        if (quitting || terminating) && live_count() == 0 {
            hio_unlink(ccf.pid);   // ngx_delete_pidfile
            elog(L_NOTICE, "exit");
            http_unlink_unix();
            io_close(0);
            exit(0);
        }
    }
}

// master_process off: the master runs the worker cycle itself.
fn single_cycle() {
    let sfd = proc_signalfd();
    worker_setup();
    ext_worker_init(0);
    worker_run(sfd);
    exit(0);
}

// -s stop|quit|reopen|reload: signal the master named by the pid file (ngx_signal_process).
fn signal_process(sig_name_arg: const u8[:]) -> i64 {
    var notice: u8[>..] = [];
    proc_log_time(io_time_ns() / 1000000000, notice);
    format(notice, " [notice] ", proc_getpid(), "#0: signal process started\n");
    if ccf.errlog_stderr {
        write_stderr(notice);
    } else {
        let efd = io_open_append(ccf.errlog);
        if efd >= 0 {
            errlog_chown_fd(efd);
            let _ = io_write(efd, notice);
            io_close(efd);
        } else {
            write_stderr(notice);
        }
    }
    var buf: u8[64] = [0; 64];
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    let r = io_stat(ccf.pid, st);
    if r != 0 {
        var m: u8[>..] = [];
        format(m, "nginx: [error] open() \"", ccf.pid, "\" failed (", -r, ": ");
        io_strerror(-r, m);
        format(m, ")\n");
        write_stderr(m);
        return 1;
    }
    let n = io_read_file(ccf.pid, buf);
    if n <= 0 {
        var m: u8[>..] = [];
        format(m, "nginx: [error] invalid PID number \"\" in \"", ccf.pid, "\"\n");
        write_stderr(m);
        return 1;
    }
    var e = n;
    while e > 0 && (buf[e - 1] == 10 || buf[e - 1] == 13) { e--; }
    var pid: i64 = 0;
    var ok = e > 0;
    for i in e {
        let c = buf[i];
        if c < '0' || c > '9' { ok = false; break; }
        pid = pid * 10 + (c - '0');
        if pid > 4194304 { ok = false; break; }
    }
    if !ok || pid <= 0 {
        var m: u8[>..] = [];
        format(m, "nginx: [error] invalid PID number \"", buf[..e], "\" in \"", ccf.pid, "\"\n");
        write_stderr(m);
        return 1;
    }
    let sig: i32 = if sig_name_arg == "stop" { 15 } else if sig_name_arg == "quit" { 3 } else if sig_name_arg == "reopen" { 10 } else { 1 };
    if proc_kill(pid as i32, sig) != 0 {
        var m: u8[>..] = [];
        format(m, "nginx: [alert] kill(", pid, ", ", sig, ") failed\n");
        write_stderr(m);
        return 1;
    }
    return 0;
}

fn proc_name(kind: i64) -> u8[:] {
    return if kind == 1 { "cache manager process" } else if kind == 2 { "cache loader process" } else { "worker process" };
}

// ngx_start_cache_manager_processes: with a cache configured, a cache manager and a cache loader.
fn spawn_cache_procs(master_sfd: i32) {
    if !cc_has_caches() { return; }
    spawn_cache(1, master_sfd);
    spawn_cache(2, master_sfd);
}

fn spawn_cache(kind: i64, master_sfd: i32) {
    let pid = proc_fork();
    if pid == 0 {
        if master_sfd >= 0 { io_close(master_sfd); }
        proc_set_title(str("nginx: ", proc_name(kind)));
        let sfd = proc_signalfd();
        worker_setup();
        cache_proc_run(sfd, kind);
        exit(0);
    }
    if pid < 0 { elog(L_ALERT, str("fork() failed while spawning \"", proc_name(kind), "\"")); return; }
    procs.push(WorkerProc { pid: pid, gen: gen_now, live: true, slot: -1, kind: kind });
    elog(L_NOTICE, str("start ", proc_name(kind), " ", pid));
}

// ngx_cache_manager_process_cycle: the manager runs its passes until told to stop; the loader waits a minute
// (ngx_cache_loader_ctx), loads the caches once and exits.
fn cache_proc_run(sfd: i32, kind: i64) {
    var wait: i64 = if kind == 1 { 0 } else { 60000 };
    let start = hio_mono_ms();
    loop {
        ht_tick();
        if kind == 1 && wait <= 0 { wait = cm_pass(); }
        if kind == 2 && hio_mono_ms() - start >= 60000 { cl_load(); exit(0); }
        let t = if kind == 2 { 60000 - (hio_mono_ms() - start) } else { wait };
        let t0 = hio_mono_ms();
        proc_wait_fd(sfd, (if t < 1 { 1 } else { t }) as i32);
        wait -= hio_mono_ms() - t0;
        loop {
            let si = proc_read_siginfo(sfd);
            if si.signo == 0 { break; }
            if si.signo == 3 || si.signo == 15 || si.signo == 2 { exit(0); }
            if si.signo == 10 { errlog_reopen(); }
        }
    }
}
