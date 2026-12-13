/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* io.h: thin syscall bindings (sockets, epoll, files, time). One C function per syscall,
   no state, no policy: everything else lives in Goose.
   Included after the generated Goose types (IoEvent_g, FileStat_g, sl_*). */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
extern int accept4(int, struct sockaddr *, socklen_t *, int);

static int gs_cpath(sl_u8 p, char *buf, size_t cap) {
    if (p.len <= 0 || (size_t)p.len >= cap) return -1;
    if (memchr(p.data, 0, (size_t)p.len)) return -1;
    memcpy(buf, p.data, (size_t)p.len);
    buf[p.len] = 0;
    return 0;
}

/* Chunked builder append: keeps every single write <= 64 KB so a large append can never leapfrog the 1 MB guard gap. */
static void gs_bld_append_chunked(gs_rref out, const void *data, int64_t len) {
    const unsigned char *p = (const unsigned char *)data;
    while (len > 0) {
        int64_t step = len > 65536 ? 65536 : len;
        gs_bld_append(out, p, step);
        p += step;
        len -= step;
    }
}

gs_i32 io_epoll_create(void) { return epoll_create1(EPOLL_CLOEXEC); }
gs_i32 io_epoll_ctl(gs_i32 ep, gs_i32 op, gs_i32 fd, gs_u64 token, gs_u32 events) {
    struct epoll_event ev = { .events = events, .data.u64 = token };
    return epoll_ctl(ep, op, fd, &ev) < 0 ? -errno : 0;
}
/* Fills out[] with {token, events}; returns count, or -errno. */
gs_i32 io_epoll_wait(gs_i32 ep, sl_IoEvent_g out, gs_i32 timeout_ms) {
    struct epoll_event evs[512];
    int max = out.len < 512 ? (int)out.len : 512;
    int n = epoll_wait(ep, evs, max, timeout_ms);
    if (n < 0) return -errno;
    for (int i = 0; i < n; i++) { out.data[i].token_g = evs[i].data.u64; out.data[i].events_g = evs[i].events; }
    return n;
}
/* >0 bytes, 0 EOF, -EAGAIN, or -errno. */
gs_i64 io_read(gs_i32 fd, sl_u8 buf) {
    ssize_t n = read(fd, buf.data, (size_t)buf.len);
    return n < 0 ? -errno : n;
}
gs_i64 io_write(gs_i32 fd, sl_u8 a) {
    ssize_t n = write(fd, a.data, (size_t)a.len);
    return n < 0 ? -errno : n;
}
gs_i64 io_send_now(gs_i32 fd, sl_u8 a) {
    ssize_t n = send(fd, a.data, (size_t)a.len, MSG_DONTWAIT | MSG_NOSIGNAL);
    return n < 0 ? -errno : n;
}
/* Non-overlapping slice copy using Goose's inline gs_memcpy (avoids PLT memmove for <= 256 B). */
void io_copy(sl_u8 dst, sl_u8 src) {
    int64_t n = src.len;
    if (n <= 0 || n > dst.len) return;
#if GS_DEBUG
    if ((uintptr_t)dst.data < (uintptr_t)(src.data + n) &&
        (uintptr_t)src.data < (uintptr_t)(dst.data + n)) {
        abort();
    }
#endif
    gs_memcpy(dst.data, src.data, (size_t)n);
}
void io_close(gs_i32 fd) { close(fd); }
gs_i32 io_open_append(sl_u8 path) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fl = O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC;
    if (strcmp(p, "/dev/null") != 0 && strcmp(p, "/dev/stdout") != 0 && strcmp(p, "/dev/stderr") != 0) fl |= O_NOFOLLOW;
    int fd = open(p, fl, 0644);
    if (fd < 0 && errno == ELOOP) {
        /* Allow container log symlinks targeting /dev/stdout, /dev/stderr, or /dev/null without relaxing O_NOFOLLOW. */
        char tgt[64];
        ssize_t n = readlink(p, tgt, sizeof tgt - 1);
        if (n > 0) {
            tgt[n] = '\0';
            if (strcmp(tgt, "/dev/stdout") == 0 || strcmp(tgt, "/dev/stderr") == 0 || strcmp(tgt, "/dev/null") == 0) {
                fd = open(tgt, O_WRONLY | O_APPEND | O_CLOEXEC, 0644);
                return fd < 0 ? -errno : fd;
            }
        }
        return -ELOOP;
    }
    return fd < 0 ? -errno : fd;
}
/* statx-equivalent: 0 or -errno. mode carries S_IFMT bits. */
gs_i32 io_stat(sl_u8 path, FileStat_g *out) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    struct stat s;
    if (stat(p, &s) < 0) return -errno;
    out->dev_g = s.st_dev; out->ino_g = s.st_ino; out->size_g = s.st_size;
    out->mtime_ns_g = (int64_t)((uint64_t)s.st_mtim.tv_sec * 1000000000ULL + (uint64_t)s.st_mtim.tv_nsec);
    out->ctime_ns_g = (int64_t)((uint64_t)s.st_ctim.tv_sec * 1000000000ULL + (uint64_t)s.st_ctim.tv_nsec);
    out->mode_g = s.st_mode;
    return 0;
}
/* Reads up to dst.len bytes of the file from offset 0; returns bytes read or -errno. */
gs_i64 io_read_file(sl_u8 path, sl_u8 dst) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    int64_t t = 0;
    while (t < dst.len) {
        ssize_t n = pread(fd, dst.data + t, (size_t)(dst.len - t), (off_t)t);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno; close(fd); return -e;
        }
        if (n == 0) break;
        t += n;
    }
    close(fd);
    return t;
}
gs_i64 io_time_ns(void) { struct timespec t; clock_gettime(CLOCK_REALTIME_COARSE, &t); return (int64_t)((uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec); }
gs_i64 io_getpid(void) { return getpid(); }

void io_shutdown_wr(gs_i32 fd) { shutdown(fd, SHUT_WR); }
gs_i32 io_open_trunc(sl_u8 path) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fd = open(p, O_WRONLY | O_TRUNC | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    return fd < 0 ? -errno : fd;
}
/* fchown() for an opened regular log file (skips /dev/stdout, /dev/stderr, pipes, char devices): 0 or -errno. */
gs_i32 io_fchown_reg(gs_i32 fd, gs_i32 uid, gs_i32 gid) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -errno;
    if (!S_ISREG(st.st_mode)) return 0;
    return fchown(fd, (uid_t)uid, (gid_t)gid) < 0 ? -errno : 0;
}
/* fchown() on a non-symlink directory (O_DIRECTORY | O_NOFOLLOW) to avoid TOCTOU/symlink following: 0 or -errno. */
gs_i32 io_chown_dir(sl_u8 path, gs_i32 uid, gs_i32 gid) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    int r = fchown(fd, (uid_t)uid, (gid_t)gid) < 0 ? -errno : 0;
    close(fd);
    return r;
}
#include <signal.h>
/* NGINX ignores SIGPIPE; a write to a peer-closed socket must return EPIPE, not kill the worker. */
void io_ignore_sigpipe(void) { signal(SIGPIPE, SIG_IGN); }
/* errno text, as strerror(); appended to out. */
void io_strerror(gs_i32 e, gs_rref out) { const char *s = strerror(e); gs_bld_append(out, s, (int64_t)strlen(s)); }
gs_i32 io_isatty(gs_i32 fd) { return isatty(fd); }
#include <glob.h>
/* Expands a pattern; matches are appended to out NUL-separated in glob()'s sorted order.
   Returns the number of matches (0 for none), or -1 on error. */
gs_i32 io_glob(sl_u8 pattern, gs_rref out) {
    char p[4096];
    if (gs_cpath(pattern, p, sizeof p)) return -1;
    glob_t g;
    int r = glob(p, 0, NULL, &g);
    if (r == GLOB_NOMATCH) return 0;
    if (r != 0) return -1;
    for (size_t i = 0; i < g.gl_pathc; i++) gs_bld_append(out, g.gl_pathv[i], (int64_t)strlen(g.gl_pathv[i]) + 1);
    int n = (int)g.gl_pathc;
    globfree(&g);
    return n;
}
/* recv(MSG_PEEK): bytes waiting (not consumed), 0 the peer closed, -errno. */
gs_i64 io_peek(gs_i32 fd, sl_u8 buf) {
    ssize_t n = recv(fd, buf.data, (size_t)buf.len, MSG_PEEK);
    return n < 0 ? -errno : n;
}
/* Reads a whole file (any type: a FIFO too) into out with read() until EOF (capped at 16 MiB): bytes, or -errno; *stage 1 open, 2 read. */
gs_i64 io_slurp(sl_u8 path, gs_rref out, gs_i32 *stage) {
    char p[4096]; unsigned char b[4096]; int64_t total = 0;
    *stage = 1;
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    *stage = 2;
    for (;;) {
        ssize_t n = read(fd, b, sizeof b);
        if (n < 0) { if (errno == EINTR) continue; int e = errno; close(fd); return -e; }
        if (n == 0) break;
        if (total + n > 16 * 1024 * 1024) { close(fd); return -EFBIG; }
        gs_bld_append(out, b, n); total += n;
    }
    close(fd);
    return total;
}
#ifdef __GLIBC__
#include <malloc.h>
#endif
/* Returns freed heap arenas (e.g. post-handshake OpenSSL SSL* objects) to the OS. */
void io_malloc_trim(void) {
#ifdef __GLIBC__
    malloc_trim(0);
#endif
}
/* Keep large handshake-burst allocations (OpenSSL SSL* record buffers >= 16 KiB) off brk so SSL_free returns them immediately. */
void io_malloc_tune(void) {
#ifdef __GLIBC__
    mallopt(M_MMAP_THRESHOLD, 16384);
    mallopt(M_TRIM_THRESHOLD, 65536);
#endif
}
