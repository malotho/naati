/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* cache.h: the two OS calls the HTTP cache needs beyond the shared ones (upstream/ucache.goose). */
#include <sys/statvfs.h>
/* statvfs(): bytes available to unprivileged users on the file system of path (min_free), or -errno. */
gs_i64 cio_fs_avail(sl_u8 path) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    struct statvfs s;
    if (statvfs(p, &s) < 0) return -errno;
    uint64_t b = (uint64_t)s.f_bavail, f = (uint64_t)s.f_frsize;
    if (f > 0 && b > (uint64_t)INT64_MAX / f) return INT64_MAX;
    return (gs_i64)(b * f);
}
/* open(O_RDWR | O_NOFOLLOW) of an existing file (a cache file header update): fd or -errno. */
gs_i32 cio_open_rw(sl_u8 path) {
    char p[4096];
    if (gs_cpath(path, p, sizeof p)) return -ENAMETOOLONG;
    int fd = open(p, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}
/* fcntl(F_DUPFD_CLOEXEC): a second descriptor of an open cache file (the descriptor cache keeps the first). */
gs_i32 cio_dup(gs_i32 fd) {
    int d = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    return d < 0 ? -errno : d;
}
