/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* proc.h: process control bindings: fork, signals via signalfd, waitpid, kill, privilege drop, title. */
#include <sys/signalfd.h>
#include <sys/wait.h>
#include <poll.h>
#include <sys/syscall.h>
#include <pwd.h>
#include <grp.h>
#include <sys/prctl.h>
extern char *program_invocation_name;
extern char **environ;
static sigset_t gs_sigs(void) {
    sigset_t s; sigemptyset(&s);
    int l[] = { SIGHUP, SIGQUIT, SIGTERM, SIGINT, SIGCHLD, SIGUSR1, SIGUSR2, SIGWINCH };
    for (unsigned i = 0; i < sizeof l / sizeof *l; i++) sigaddset(&s, l[i]);
    return s;
}
gs_i32 proc_block_signals(void) { sigset_t s = gs_sigs(); return sigprocmask(SIG_BLOCK, &s, NULL); }
gs_i32 proc_signalfd(void) { sigset_t s = gs_sigs(); return signalfd(-1, &s, SFD_NONBLOCK | SFD_CLOEXEC); }
/* Next pending signal number, 0 if none (non-blocking). */
gs_i32 proc_read_signal(gs_i32 fd) {
    struct signalfd_siginfo si;
    ssize_t n = read(fd, &si, sizeof si);
    return n == (ssize_t)sizeof si ? (gs_i32)si.ssi_signo : 0;
}
/* Blocks until the signalfd is readable or timeout. */
gs_i32 proc_wait_fd(gs_i32 fd, gs_i32 timeout_ms) { struct pollfd p = { fd, POLLIN, 0 }; return poll(&p, 1, timeout_ms); }
gs_i32 proc_fork(void) { return fork(); }
gs_i32 proc_kill(gs_i32 pid, gs_i32 sig) { if (pid <= 0) return -EINVAL; return kill(pid, sig) < 0 ? -errno : 0; }
gs_i64 proc_getpid(void) { return getpid(); }
/* Reaps one child: fills *out, returns pid, 0 if none left to reap now. */
gs_i32 proc_reap(ChildExit_g *out) {
    int st; pid_t p = waitpid(-1, &st, WNOHANG);
    if (p <= 0) return 0;
    out->pid_g = p;
    if (WIFEXITED(st)) { out->kind_g = 1; out->code_g = WEXITSTATUS(st); }
    else { out->kind_g = 2; out->code_g = WTERMSIG(st); }
    return p;
}
/* Relocates environ once (like ngx_init_setproctitle) and overwrites the contiguous argv+environ area. */
void proc_set_title(sl_u8 t) {
    static size_t cap = 0;
    char *p = program_invocation_name;
    if (!p) return;
    if (!cap) {
        char b[4096];
        int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
        ssize_t n = fd >= 0 ? read(fd, b, sizeof b) : 0;
        if (fd >= 0) close(fd);
        char *last = p + (n > 0 ? (size_t)n : strlen(p) + 1);
        if (environ) {
            size_t esize = 0;
            for (int i = 0; environ[i]; i++) esize += strlen(environ[i]) + 1;
            if (esize > 0) {
                char *copy = (char *)malloc(esize);
                if (copy) {
                    char *dst = copy;
                    for (int i = 0; environ[i]; i++) {
                        size_t elen = strlen(environ[i]) + 1;
                        if (last == environ[i]) last = environ[i] + elen;
                        memcpy(dst, environ[i], elen);
                        environ[i] = dst;
                        dst += elen;
                    }
                }
            }
        }
        cap = (size_t)(last - p);
        if (cap < 2) cap = strlen(p) + 1;
    }
    size_t n = (size_t)t.len < cap - 1 ? (size_t)t.len : cap - 1;
    memset(p, 0, cap);
    memcpy(p, t.data, n);
}
gs_i32 proc_env_set(sl_u8 name) { char n[256]; if (gs_cpath(name, n, sizeof n)) return 0; return getenv(n) != NULL; }

#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/stat.h>
/* Next pending signal and its sender pid (0 = none pending). */
SigInfo_g proc_read_siginfo(gs_i32 fd) {
    SigInfo_g r = { 0, 0 };
    struct signalfd_siginfo si;
    if (read(fd, &si, sizeof si) == (ssize_t)sizeof si) { r.signo_g = (gs_i32)si.ssi_signo; r.pid_g = (gs_i32)si.ssi_pid; }
    return r;
}
/* ngx_daemon: fork (parent exits), setsid, restrictive umask, stdio to /dev/null. Returns 0 in the daemon, -errno on error. */
gs_i32 proc_daemonize(void) {
    pid_t p = fork();
    if (p < 0) return -errno;
    if (p > 0) _exit(0);
    if (setsid() < 0) return -errno;
    umask(0022);
    int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    dup2(fd, 0); dup2(fd, 1);
    if (fd > 2) close(fd);
    return 0;
}
void proc_os_release(gs_rref out) { struct utsname u; if (uname(&u) == 0) { gs_bld_append(out, u.sysname, (int64_t)strlen(u.sysname)); gs_bld_append(out, " ", 1); gs_bld_append(out, u.release, (int64_t)strlen(u.release)); } }
RLim_g proc_getrlimit_nofile(void) { struct rlimit r; RLim_g o = { -1, -1 }; if (getrlimit(RLIMIT_NOFILE, &r) == 0) { o.soft_g = (int64_t)r.rlim_cur; o.hard_g = (int64_t)r.rlim_max; } return o; }
gs_i32 proc_setrlimit_nofile(gs_i64 n) { struct rlimit r = { (rlim_t)n, (rlim_t)n }; return setrlimit(RLIMIT_NOFILE, &r) < 0 ? -errno : 0; }
/* worker_cpu_affinity: the calling process on the CPUs set in mask (a cpu_set_t-sized bitmap prepared in Goose). */
gs_i32 proc_setaffinity(sl_u8 mask) {
    return syscall(SYS_sched_setaffinity, 0, (size_t)mask.len, mask.data) < 0 ? -errno : 0;
}
/* Allowed CPU bitmap of the calling process (respects cgroup/Docker --cpuset-cpus). Returns byte count or -errno. */
gs_i32 proc_getaffinity(sl_u8 out) {
    if (out.len <= 0) return -EINVAL;
    memset(out.data, 0, (size_t)out.len);
    long r = syscall(SYS_sched_getaffinity, 0, (size_t)out.len, out.data);
    return r < 0 ? -errno : (gs_i32)r;
}
gs_i32 proc_chdir(sl_u8 path) { char p[4096]; if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG; return chdir(p) < 0 ? -errno : 0; }
/* "YYYY/MM/DD HH:MM:SS" in local time, as the error log shows. */
void proc_log_time(gs_i64 secs, gs_rref out) {
    time_t t = (time_t)secs; struct tm tm; char b[32];
    if (!localtime_r(&t, &tm)) { gs_bld_append(out, "1970/01/01 00:00:00", 19); return; }
    int n = snprintf(b, sizeof b, "%4d/%02d/%02d %02d:%02d:%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    if (n <= 0) return;
    if ((size_t)n >= sizeof b) n = (int)(sizeof b - 1);
    gs_bld_append(out, b, n);
}
gs_i32 proc_dup2(gs_i32 a, gs_i32 b) {
    if (a == b) return 0;
#ifdef __NR_dup3
    if (b > 2) return syscall(__NR_dup3, a, b, O_CLOEXEC) < 0 ? -errno : 0;
#endif
    return dup2(a, b) < 0 ? -errno : 0;
}
/* User/group lookup and worker privilege drop (setgid -> initgroups -> setuid + PR_SET_DUMPABLE=0). */
gs_i32 proc_lookup_user(sl_u8 name, gs_i32 *uid, gs_i32 *gid) {
    char n[256];
    if (gs_cpath(name, n, sizeof n)) return -EINVAL;
    struct passwd pwd, *res = NULL; char buf[4096];
    int rc = getpwnam_r(n, &pwd, buf, sizeof buf, &res);
    if (rc != 0) return -rc;
    if (!res) return -ENOENT;
    *uid = (gs_i32)pwd.pw_uid; *gid = (gs_i32)pwd.pw_gid;
    return 0;
}
gs_i32 proc_lookup_group(sl_u8 name, gs_i32 *gid) {
    char n[256];
    if (gs_cpath(name, n, sizeof n)) return -EINVAL;
    struct group grp, *res = NULL; char buf[4096];
    int rc = getgrnam_r(n, &grp, buf, sizeof buf, &res);
    if (rc != 0) return -rc;
    if (!res) return -ENOENT;
    *gid = (gs_i32)grp.gr_gid;
    return 0;
}
gs_i32 proc_drop_privs(sl_u8 user, gs_i32 uid, gs_i32 gid) {
    if (geteuid() != 0) return 0;
    if (uid == 0) return 0;
    if (uid < 0 || gid < 0) return -EINVAL;
    char u[256];
    if (gs_cpath(user, u, sizeof u)) return -EINVAL;
    if (setgid((gid_t)gid) < 0) return -errno;
    if (initgroups(u, (gid_t)gid) < 0) return -errno;
    if (setuid((uid_t)uid) < 0) return -errno;
    if (geteuid() != (uid_t)uid || getuid() != (uid_t)uid) return -EPERM;
#ifdef PR_SET_DUMPABLE
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    return 0;
}
