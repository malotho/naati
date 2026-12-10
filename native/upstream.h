/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* upstream.h: thin bindings for upstream (client-side) connections. One function per syscall. */
#include <sys/un.h>

/* Non-blocking stream socket: AF_INET (unix 0) or AF_UNIX (unix 1). fd or -errno. */
gs_i32 uio_socket(gs_i32 unix_) {
    int fd = socket(unix_ ? AF_UNIX : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    return fd < 0 ? -errno : fd;
}
/* Non-blocking AF_INET6 stream socket: fd or -errno. */
gs_i32 uio_socket6(void) {
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    return fd < 0 ? -errno : fd;
}
/* connect() to IPv4 addr:port (host order): 0, -EINPROGRESS, or -errno. */
gs_i32 uio_connect4(gs_i32 fd, gs_u32 addr, gs_i32 port) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(addr);
    return connect(fd, (struct sockaddr *)&a, sizeof a) < 0 ? -errno : 0;
}
/* connect() to IPv6 addr16:port: 0, -EINPROGRESS, or -errno. */
gs_i32 uio_connect6(gs_i32 fd, sl_u8 addr16, gs_i32 port) {
    if (addr16.len != 16) return -EINVAL;
    struct sockaddr_in6 a = {0};
    a.sin6_family = AF_INET6;
    a.sin6_port = htons((uint16_t)port);
    memcpy(&a.sin6_addr, addr16.data, 16);
    return connect(fd, (struct sockaddr *)&a, sizeof a) < 0 ? -errno : 0;
}
/* connect() to a unix socket path: 0, -EINPROGRESS/-EAGAIN, or -errno. */
gs_i32 uio_connect_unix(gs_i32 fd, sl_u8 path) {
    struct sockaddr_un a = {0};
    a.sun_family = AF_UNIX;
    if (path.len <= 0 || gs_cpath(path, a.sun_path, sizeof a.sun_path)) return -ENAMETOOLONG;
    return connect(fd, (struct sockaddr *)&a, sizeof a) < 0 ? -errno : 0;
}
/* bind() to IPv4 addr:port before connecting: 0 or -errno. */
gs_i32 uio_bind4(gs_i32 fd, gs_u32 addr, gs_i32 port) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(addr);
    return bind(fd, (struct sockaddr *)&a, sizeof a) < 0 ? -errno : 0;
}
/* bind() to IPv6 addr16:port before connecting: 0 or -errno. */
gs_i32 uio_bind6(gs_i32 fd, sl_u8 addr16, gs_i32 port) {
    if (addr16.len != 16) return -EINVAL;
    struct sockaddr_in6 a = {0};
    a.sin6_family = AF_INET6;
    a.sin6_port = htons((uint16_t)port);
    memcpy(&a.sin6_addr, addr16.data, 16);
    return bind(fd, (struct sockaddr *)&a, sizeof a) < 0 ? -errno : 0;
}
/* setsockopt(IP_TRANSPARENT): 0 or -errno. */
gs_i32 uio_transparent(gs_i32 fd) {
    int one = 1;
#ifdef IP_TRANSPARENT
    return setsockopt(fd, IPPROTO_IP, IP_TRANSPARENT, &one, sizeof one) < 0 ? -errno : 0;
#else
    return -EOPNOTSUPP;
#endif
}
/* setsockopt(IPV6_TRANSPARENT): 0 or -errno. */
gs_i32 uio_transparent6(gs_i32 fd) {
#ifdef IPV6_TRANSPARENT
    int one = 1;
    return setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &one, sizeof one) < 0 ? -errno : 0;
#else
    (void)fd;
    return -EOPNOTSUPP;
#endif
}
/* Connected non-blocking IPv6 UDP socket to addr16:port (for syslog/DNS): fd or -errno. */
gs_i32 uio_udp_connect6(sl_u8 addr16, gs_i32 port) {
    if (addr16.len != 16) return -EINVAL;
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_in6 a = {0};
    a.sin6_family = AF_INET6;
    a.sin6_port = htons((uint16_t)port);
    memcpy(&a.sin6_addr, addr16.data, 16);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) { int e = errno; close(fd); return -e; }
    return fd;
}
/* Resolves a host name to all unique IPv4/IPv6 addresses (24-byte records as gs_addr_out); count or -1. */
gs_i32 uio_resolve_all(sl_u8 host, gs_rref out) {
    char h[256];
    if (host.len <= 0 || gs_cpath(host, h, sizeof h)) return -1;
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(h, NULL, &hints, &res) != 0 || !res) return -1;
    unsigned char seen[64][24];
    int cnt = 0;
    for (struct addrinfo *p = res; p && cnt < 64; p = p->ai_next) {
        unsigned char rec[24];
        memset(rec, 0, sizeof rec);
        if (p->ai_family == AF_INET && p->ai_addr && p->ai_addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
            rec[0] = 4;
            memcpy(rec + 4, &((struct sockaddr_in *)p->ai_addr)->sin_addr, 4);
        } else if (p->ai_family == AF_INET6 && p->ai_addr && p->ai_addrlen >= (socklen_t)sizeof(struct sockaddr_in6)) {
            rec[0] = 6;
            memcpy(rec + 4, &((struct sockaddr_in6 *)p->ai_addr)->sin6_addr, 16);
        } else {
            continue;
        }
        int dup = 0;
        for (int i = 0; i < cnt; i++) {
            if (memcmp(seen[i], rec, 24) == 0) { dup = 1; break; }
        }
        if (!dup) {
            memcpy(seen[cnt], rec, 24);
            gs_bld_append(out, rec, 24);
            cnt++;
        }
    }
    freeaddrinfo(res);
    return cnt > 0 ? cnt : -1;
}
/* setsockopt(SO_KEEPALIVE): 0 or -errno. */
gs_i32 uio_so_keepalive(gs_i32 fd) {
    int one = 1;
    return setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one) < 0 ? -errno : 0;
}
/* getsockopt(SO_ERROR): the pending error (0 none), or -errno of getsockopt itself. */
gs_i32 uio_so_error(gs_i32 fd) {
    int e = 0; socklen_t l = sizeof e;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l) < 0) return -errno;
    return e;
}
/* recv(MSG_PEEK) of one byte: 1 data, 0 EOF, -errno. */
gs_i64 uio_peek(gs_i32 fd) {
    char b;
    ssize_t n = recv(fd, &b, 1, MSG_PEEK);
    return n < 0 ? -errno : n;
}
/* open(O_CREAT|O_EXCL|O_RDWR) for a temporary file: fd or -errno. */
gs_i32 uio_open_temp(sl_u8 path, gs_i32 mode) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fd = open(p, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, (mode_t)mode);
    return fd < 0 ? -errno : fd;
}
/* mkdir(): 0 or -errno. */
gs_i32 uio_mkdir(sl_u8 path, gs_i32 mode) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    return mkdir(p, (mode_t)mode) < 0 ? -errno : 0;
}
/* unlink(): 0 or -errno. */
gs_i32 uio_unlink(sl_u8 path) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    return unlink(p) < 0 ? -errno : 0;
}
/* pwrite(): bytes or -errno. */
gs_i64 uio_pwrite(gs_i32 fd, sl_u8 a, gs_i64 off) {
    if (off < 0) return -EINVAL;
    ssize_t n = pwrite(fd, a.data, (size_t)a.len, off);
    return n < 0 ? -errno : n;
}
/* writev() of up to four buffers (empty ones skipped): bytes or -errno. */
gs_i64 uio_writev4(gs_i32 fd, sl_u8 a, sl_u8 b, sl_u8 c, sl_u8 d) {
    struct iovec v[4]; int n = 0;
    if (a.len > 0) { v[n].iov_base = a.data; v[n].iov_len = (size_t)a.len; n++; }
    if (b.len > 0) { v[n].iov_base = b.data; v[n].iov_len = (size_t)b.len; n++; }
    if (c.len > 0) { v[n].iov_base = c.data; v[n].iov_len = (size_t)c.len; n++; }
    if (d.len > 0) { v[n].iov_base = d.data; v[n].iov_len = (size_t)d.len; n++; }
    ssize_t r = writev(fd, v, n);
    return r < 0 ? -errno : r;
}
