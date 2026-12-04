/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* http.h: thin bindings used by the HTTP runtime (sockets with addresses, files by descriptor, time zone). */
#include <limits.h>
#include <stdlib.h>
#include <netdb.h>

/* Non-blocking IPv4 listening socket on addr:port (addr in host order, 0 = any). fd or -errno;
   *stage tells which call failed: 1 socket, 2 bind, 3 listen. */
gs_i32 hio_listen4(gs_u32 addr, gs_i32 port, gs_i32 backlog, gs_i32 *stage) {
    *stage = 1;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(addr);
    *stage = 2;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { int e = errno; close(fd); return -e; }
    *stage = 3;
    if (listen(fd, backlog) < 0) { int e = errno; close(fd); return -e; }
    return fd;
}
/* listen ... reuseport: the same with SO_REUSEPORT before bind() (one socket per worker, ngx_clone_listening) */
gs_i32 hio_listen4_rp(gs_u32 addr, gs_i32 port, gs_i32 backlog, gs_i32 *stage) {
    *stage = 1;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(addr);
    *stage = 2;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { int e = errno; close(fd); return -e; }
    *stage = 3;
    if (listen(fd, backlog) < 0) { int e = errno; close(fd); return -e; }
    return fd;
}
/* accept4: fd, -EAGAIN when none pending, or another -errno. Peer IPv4 address and port in *out. */
gs_i32 hio_accept4(gs_i32 lfd, HPeer_g *out) {
    struct sockaddr_in a; socklen_t l = sizeof a;
    int fd = accept4(lfd, (struct sockaddr *)&a, &l, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) return -errno;
    out->addr_g = ntohl(a.sin_addr.s_addr); out->port_g = ntohs(a.sin_port);
    return fd;
}
gs_i32 hio_nodelay(gs_i32 fd) { int one = 1; return setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) < 0 ? -errno : 0; }
gs_i32 hio_sndbuf(gs_i32 fd, gs_i32 n) { return setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n) < 0 ? -errno : 0; }
gs_i32 hio_rcvbuf(gs_i32 fd, gs_i32 n) { return setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &n, sizeof n) < 0 ? -errno : 0; }
gs_i32 hio_sockname4(gs_i32 fd, HPeer_g *out) {
    struct sockaddr_in a; socklen_t l = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &l) < 0) return -errno;
    out->addr_g = ntohl(a.sin_addr.s_addr); out->port_g = ntohs(a.sin_port);
    return 0;
}
/* Resolves a host name to its first IPv4 address (host order); 0 or -1. */
gs_i32 hio_resolve4(sl_u8 host, gs_u32 *addr) {
    char h[256];
    if (gs_cpath(host, h, sizeof h)) return -1;
    struct addrinfo hints = {0}, *res;
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(h, NULL, &hints, &res) != 0 || !res) return -1;
    *addr = ntohl(((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr);
    freeaddrinfo(res);
    return 0;
}
gs_i32 hio_open_read(sl_u8 path) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}
gs_i32 hio_fstat(gs_i32 fd, FileStat_g *out) {
    struct stat s;
    if (fstat(fd, &s) < 0) return -errno;
    out->dev_g = s.st_dev; out->ino_g = s.st_ino; out->size_g = s.st_size;
    out->mtime_ns_g = (int64_t)((uint64_t)s.st_mtim.tv_sec * 1000000000ULL + (uint64_t)s.st_mtim.tv_nsec);
    out->ctime_ns_g = (int64_t)((uint64_t)s.st_ctim.tv_sec * 1000000000ULL + (uint64_t)s.st_ctim.tv_nsec);
    out->mode_g = s.st_mode;
    return 0;
}
gs_i64 hio_pread(gs_i32 fd, sl_u8 dst, gs_i64 off) {
    if (off < 0) return -EINVAL;
    ssize_t n = pread(fd, dst.data, (size_t)dst.len, off);
    return n < 0 ? -errno : n;
}
/* sendfile from offset off; bytes sent or -errno. */
gs_i64 hio_sendfile(gs_i32 out, gs_i32 in, gs_i64 off, gs_i64 count) {
    if (off < 0 || count < 0) return -EINVAL;
    off_t o = off;
    ssize_t n = sendfile(out, in, &o, (size_t)count);
    return n < 0 ? -errno : n;
}
/* send with MSG_MORE (a file body follows) */
gs_i64 hio_send_more(gs_i32 fd, sl_u8 a) {
    ssize_t n = send(fd, a.data, (size_t)a.len, MSG_MORE | MSG_NOSIGNAL);
    return n < 0 ? -errno : n;
}
gs_i64 hio_writev3(gs_i32 fd, sl_u8 a, sl_u8 b, sl_u8 c) {
    struct iovec v[3]; int n = 0;
    if (a.len > 0) { v[n].iov_base = a.data; v[n].iov_len = (size_t)a.len; n++; }
    if (b.len > 0) { v[n].iov_base = b.data; v[n].iov_len = (size_t)b.len; n++; }
    if (c.len > 0) { v[n].iov_base = c.data; v[n].iov_len = (size_t)c.len; n++; }
    ssize_t r = writev(fd, v, n);
    return r < 0 ? -errno : r;
}
/* Offset of local time from UTC in seconds at the given time. */
gs_i32 hio_gmtoff(gs_i64 secs) { time_t t = (time_t)secs; struct tm tm; if (!localtime_r(&t, &tm)) return 0; return (gs_i32)tm.tm_gmtoff; }
gs_i64 hio_mono_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC_COARSE, &t); return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000; }
gs_i64 hio_real_ms(void) { struct timespec t; clock_gettime(CLOCK_REALTIME_COARSE, &t); return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000; }
void hio_hostname(gs_rref out) { char h[256]; if (gethostname(h, sizeof h) == 0) { h[255] = 0; gs_bld_append(out, h, (int64_t)strlen(h)); } }
gs_i32 hio_realpath(sl_u8 path, gs_rref out) {
    char p[4096], r[PATH_MAX];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    if (!realpath(p, r)) return -errno;
    gs_bld_append(out, r, (int64_t)strlen(r));
    return 0;
}
/* PCRE2 compile with the error text NGINX prints; 0 on failure (message and offset in err/erroff). */
static gs_u64 gs_hre_compile_impl(sl_u8 pat, gs_i32 caseless, gs_i32 jit, gs_rref err, gs_i64 *erroff, gs_i32 *ncap) {
    int e; PCRE2_SIZE off;
    pcre2_code *c = pcre2_compile(pat.data, (PCRE2_SIZE)pat.len, caseless ? PCRE2_CASELESS : 0, &e, &off, gs_re_cc());
    if (!c) {
        unsigned char m[256];
        pcre2_get_error_message(e, m, sizeof m);
        gs_bld_append(err, m, (int64_t)strlen((char *)m));
        *erroff = (gs_i64)off;
        return 0;
    }
    uint32_t n = 0;
    pcre2_pattern_info(c, PCRE2_INFO_CAPTURECOUNT, &n);
    *ncap = (gs_i32)n;
    if (jit) pcre2_jit_compile(c, PCRE2_JIT_COMPLETE);
    return (gs_u64)(uintptr_t)c;
}
gs_u64 hre_compile(sl_u8 pat, gs_i32 caseless, gs_rref err, gs_i64 *erroff, gs_i32 *ncap) {
    return gs_hre_compile_impl(pat, caseless, 1, err, erroff, ncap);
}
gs_u64 hre_compile_nojit(sl_u8 pat, gs_i32 caseless, gs_rref err, gs_i64 *erroff, gs_i32 *ncap) {
    return gs_hre_compile_impl(pat, caseless, 0, err, erroff, ncap);
}
gs_i32 hio_geteuid(void) { return (gs_i32)geteuid(); }
