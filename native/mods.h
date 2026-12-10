/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* mods.h: thin bindings for the standard HTTP modules: crypt(3) and OpenSSL digests (auth_basic),
   directory reading and lstat (autoindex), local time fields (autoindex_localtime). */
#include <crypt.h>
#include <dirent.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

/* crypt_r(key, salt): appends the result; 0 or -errno (as ngx_libc_crypt). */
gs_i32 hio_crypt(sl_u8 key, sl_u8 salt, gs_rref out) {
    char k[1024], s[1024];
    if ((size_t)key.len >= sizeof k || (size_t)salt.len >= sizeof s) return -EINVAL;
    if (key.len > 0) memcpy(k, key.data, (size_t)key.len);
    k[key.len] = 0;
    if (salt.len > 0) memcpy(s, salt.data, (size_t)salt.len);
    s[salt.len] = 0;
    struct crypt_data cd;
    memset(&cd, 0, sizeof cd);
    errno = 0;
    char *v = crypt_r(k, s, &cd);
    gs_i32 rc = 0;
    if (!v || v[0] == '*') rc = errno ? -errno : -EINVAL;
    else gs_bld_append(out, v, (int64_t)strlen(v));
    OPENSSL_cleanse(k, sizeof k);
    OPENSSL_cleanse(&cd, sizeof cd);
    return rc;
}
/* One-shot digest: kind 0 MD5 (16 bytes), 1 SHA-1 (20 bytes). Returns the digest length or -1. */
gs_i32 hio_digest(gs_i32 kind, sl_u8 data, sl_u8 out) {
    unsigned char md[EVP_MAX_MD_SIZE]; unsigned int n = 0;
    if (!EVP_Digest(data.data, (size_t)data.len, md, &n, kind == 0 ? EVP_md5() : EVP_sha1(), NULL)) return -1;
    if ((int64_t)n > out.len) return -1;
    memcpy(out.data, md, n);
    return (gs_i32)n;
}
/* Names of a directory's entries, each followed by a NUL ("." and ".." included). 0 or -errno. */
gs_i32 hio_readdir(sl_u8 path, gs_rref out) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    DIR *d = opendir(p);
    if (!d) return -errno;
    size_t total = 0;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) { int er = errno; closedir(d); return er ? -er : 0; }
        size_t n = strlen(e->d_name) + 1;
        if (total + n > (16U * 1024U * 1024U)) { closedir(d); return -ENOMEM; }
        total += n;
        gs_bld_append(out, e->d_name, (int64_t)n);
    }
}
gs_i32 hio_lstat(sl_u8 path, FileStat_g *out) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    struct stat s;
    if (lstat(p, &s) < 0) return -errno;
    out->dev_g = s.st_dev; out->ino_g = s.st_ino; out->size_g = s.st_size;
    out->mtime_ns_g = (int64_t)((uint64_t)s.st_mtim.tv_sec * 1000000000ULL + (uint64_t)s.st_mtim.tv_nsec);
    out->ctime_ns_g = (int64_t)((uint64_t)s.st_ctim.tv_sec * 1000000000ULL + (uint64_t)s.st_ctim.tv_nsec);
    out->mode_g = s.st_mode;
    return 0;
}
/* recv(MSG_PEEK) of one byte, as ngx_http_test_reading: 1 data waits, 0 the peer closed, -errno. */
gs_i32 hio_peek(gs_i32 fd) {
    char b;
    ssize_t n = recv(fd, &b, 1, MSG_PEEK);
    return n < 0 ? -errno : (gs_i32)n;
}
/* Connected non-blocking UDP socket to addr:port (host order), for syslog: fd or -errno. */
gs_i32 hio_udp_connect(gs_u32 addr, gs_i32 port) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port); a.sin_addr.s_addr = htonl(addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) { int e = errno; close(fd); return -e; }
    return fd;
}
/* ---- IPv6 and unix-domain listening sockets ----
   Addresses cross the boundary as 24 bytes: family (4, 6 or 1 for unix), 0, port (big-endian), then the
   address (IPv4 in the first 4 bytes, network order). */
#include <sys/un.h>
static void gs_addr_out(struct sockaddr_storage *ss, unsigned char *o) {
    memset(o, 0, 24);
    if (ss->ss_family == AF_INET6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
        o[0] = 6; o[2] = ntohs(a->sin6_port) >> 8; o[3] = ntohs(a->sin6_port) & 255; memcpy(o + 4, &a->sin6_addr, 16);
        memcpy(o + 20, &a->sin6_scope_id, 4);
    } else if (ss->ss_family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)ss;
        o[0] = 4; o[2] = ntohs(a->sin_port) >> 8; o[3] = ntohs(a->sin_port) & 255; memcpy(o + 4, &a->sin_addr, 4);
    } else {
        o[0] = 1;
    }
}
gs_i32 hio_listen6_ex(sl_u8 addr16, gs_i32 port, gs_i32 backlog, gs_i32 reuseport, gs_i32 ipv6only, gs_i32 *stage) {
    *stage = 1;
    if (addr16.len != 16) return -EINVAL;
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int one = 1;
    int v6o = ipv6only ? 1 : 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (reuseport) setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6o, sizeof v6o);
    struct sockaddr_in6 a; memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6; a.sin6_port = htons((uint16_t)port);
    memcpy(&a.sin6_addr, addr16.data, 16);
    *stage = 2;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { int e = errno; close(fd); return -e; }
    *stage = 3;
    if (listen(fd, backlog) < 0) { int e = errno; close(fd); return -e; }
    return fd;
}
gs_i32 hio_listen6(sl_u8 addr16, gs_i32 port, gs_i32 backlog, gs_i32 *stage) {
    return hio_listen6_ex(addr16, port, backlog, 0, 1, stage);
}
gs_i32 hio_listen_unix(sl_u8 path, gs_i32 backlog, gs_i32 *stage) {
    *stage = 1;
    struct sockaddr_un a; memset(&a, 0, sizeof a);
    if (path.len <= 0 || gs_cpath(path, a.sun_path, sizeof a.sun_path)) return -ENAMETOOLONG;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    a.sun_family = AF_UNIX;
    *stage = 2;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { int e = errno; close(fd); return -e; }
    if (chmod(a.sun_path, 0666) < 0) { int e = errno; close(fd); unlink(a.sun_path); return -e; }
    *stage = 3;
    if (listen(fd, backlog) < 0) { int e = errno; close(fd); unlink(a.sun_path); return -e; }
    return fd;
}
/* accept4 on a listening socket of any family: fd or -errno; the peer in out (24 bytes). */
gs_i32 hio_accept_any(gs_i32 lfd, sl_u8 out) {
    struct sockaddr_storage ss; socklen_t l = sizeof ss;
    memset(&ss, 0, sizeof ss);
    int fd = accept4(lfd, (struct sockaddr *)&ss, &l, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) return -errno;
    if (out.len >= 24) gs_addr_out(&ss, out.data);
    return fd;
}
gs_i32 hio_sockname_any(gs_i32 fd, sl_u8 out) {
    struct sockaddr_storage ss; socklen_t l = sizeof ss;
    memset(&ss, 0, sizeof ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &l) < 0) return -errno;
    if (out.len >= 24) gs_addr_out(&ss, out.data);
    return 0;
}
gs_i32 hio_unlink(sl_u8 path) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    return unlink(p) < 0 ? -errno : 0;
}
/* ---- file operations for WebDAV (rename, rmdir, chmod, mtime, create) ---- */
#include <utime.h>
#include <sys/time.h>
gs_i32 hio_rename(sl_u8 from, sl_u8 to) {
    char a[4096], b[4096];
    if (gs_cpath(from, a, sizeof a) || gs_cpath(to, b, sizeof b)) return -ENAMETOOLONG;
    return rename(a, b) < 0 ? -errno : 0;
}
gs_i32 hio_rmdir(sl_u8 path) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    return rmdir(p) < 0 ? -errno : 0;
}
gs_i32 hio_chmod(sl_u8 path, gs_i32 mode) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    return chmod(p, (mode_t)mode) < 0 ? -errno : 0;
}
gs_i32 hio_mkdir(sl_u8 path, gs_i32 mode) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    return mkdir(p, (mode_t)mode) < 0 ? -errno : 0;
}
/* Sets the modification time (access time: now), as ngx_set_file_time. */
gs_i32 hio_set_mtime(sl_u8 path, gs_i64 mtime) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    struct timeval tv[2];
    tv[0].tv_sec = time(NULL); tv[0].tv_usec = 0;
    tv[1].tv_sec = (time_t)mtime; tv[1].tv_usec = 0;
    return utimes(p, tv) < 0 ? -errno : 0;
}
gs_i32 hio_open_write(sl_u8 path, gs_i32 mode) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, (mode_t)mode);
    return fd < 0 ? -errno : fd;
}
gs_i64 hio_pwrite(gs_i32 fd, sl_u8 a, gs_i64 off) {
    if (off < 0) return -EINVAL;
    ssize_t n = pwrite(fd, a.data, (size_t)a.len, off);
    return n < 0 ? -errno : n;
}
/* recv(MSG_PEEK) into a buffer (PROXY protocol on mail connections): bytes or -errno. */
gs_i64 hio_recv_peek(gs_i32 fd, sl_u8 dst) {
    ssize_t n = recv(fd, dst.data, (size_t)dst.len, MSG_PEEK);
    return n < 0 ? -errno : n;
}
/* strftime(fmt) of secs in GMT or local time (ngx_http_ssi_date_gmt_local_variable): the length appended, 0 when
   strftime produced nothing. */
gs_i64 hio_strftime(sl_u8 fmt, gs_i64 secs, gs_i32 gmt, gs_rref out) {
    char f[2048], b[2048]; struct tm tm; time_t t = (time_t)secs;
    if ((size_t)fmt.len >= sizeof f) return 0;
    if (fmt.len > 0) memcpy(f, fmt.data, (size_t)fmt.len);
    f[fmt.len] = 0;
    if (!(gmt ? gmtime_r(&t, &tm) : localtime_r(&t, &tm))) return 0;
    size_t n = strftime(b, sizeof b, f, &tm);
    if (n) gs_bld_append(out, b, (int64_t)n);
    return (gs_i64)n;
}
/* Frees a regex compiled at request time (an SSI "if" expression). */
void hio_re_free(gs_u64 h) { if (h) pcre2_code_free((pcre2_code *)(uintptr_t)h); }
