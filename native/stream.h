/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* stream.h: thin bindings for the stream module (UDP listeners and datagram I/O). One function per syscall.
   Peers cross the boundary in the 24-byte form of mods.h (family, 0, port big-endian, address). */

#ifndef IP_PKTINFO
#define IP_PKTINFO 8
#endif
#ifndef IPV6_MTU_DISCOVER
#define IPV6_MTU_DISCOVER 23
#endif
#ifndef IPV6_PMTUDISC_DO
#define IPV6_PMTUDISC_DO 2
#endif
#ifndef IPV6_RECVPKTINFO
#define IPV6_RECVPKTINFO 49
#endif
#ifndef IPV6_PKTINFO
#define IPV6_PKTINFO 50
#endif
struct gs_in_pktinfo { int ipi_ifindex; struct in_addr ipi_spec_dst; struct in_addr ipi_addr; };
struct gs_in6_pktinfo { struct in6_addr ipi6_addr; unsigned int ipi6_ifindex; };

static socklen_t gs_addr_in(const unsigned char *o, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof *ss);
    if (o[0] == 6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
        a->sin6_family = AF_INET6; a->sin6_port = htons((uint16_t)((o[2] << 8) | o[3])); memcpy(&a->sin6_addr, o + 4, 16);
        memcpy(&a->sin6_scope_id, o + 20, 4);
        return sizeof *a;
    }
    struct sockaddr_in *a = (struct sockaddr_in *)ss;
    a->sin_family = AF_INET; a->sin_port = htons((uint16_t)((o[2] << 8) | o[3])); memcpy(&a->sin_addr, o + 4, 4);
    return sizeof *a;
}
static void gs_pktinfo_out(struct msghdr *msg, unsigned char *lo) {
    memset(lo, 0, 24);
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(msg); cm; cm = CMSG_NXTHDR(msg, cm)) {
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(struct gs_in_pktinfo))) {
            struct gs_in_pktinfo pi;
            memcpy(&pi, CMSG_DATA(cm), sizeof pi);
            lo[0] = 4;
            memcpy(lo + 4, &pi.ipi_spec_dst, 4);
            uint32_t ifx = (uint32_t)pi.ipi_ifindex;
            memcpy(lo + 20, &ifx, 4);
            return;
        }
        if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(struct gs_in6_pktinfo))) {
            struct gs_in6_pktinfo pi6;
            memcpy(&pi6, CMSG_DATA(cm), sizeof pi6);
            lo[0] = 6;
            memcpy(lo + 4, &pi6.ipi6_addr, 16);
            uint32_t ifx = pi6.ipi6_ifindex;
            memcpy(lo + 20, &ifx, 4);
            return;
        }
    }
}
static size_t gs_pktinfo_put(struct cmsghdr *cm, const struct sockaddr_storage *ss, const unsigned char *lo) {
    int v4 = ss->ss_family == AF_INET ||
             (ss->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)ss)->sin6_addr));
    if (v4) {
        const unsigned char *src4 = NULL;
        if (lo[0] == 4) {
            src4 = lo + 4;
        } else if (lo[0] == 6) {
            struct in6_addr a6;
            memcpy(&a6, lo + 4, 16);
            if (IN6_IS_ADDR_V4MAPPED(&a6)) src4 = lo + 16;
        }
        if (!src4) return 0;
        struct gs_in_pktinfo pi;
        memset(&pi, 0, sizeof pi);
        memcpy(&pi.ipi_spec_dst, src4, 4);
        cm->cmsg_level = IPPROTO_IP;
        cm->cmsg_type = IP_PKTINFO;
        cm->cmsg_len = CMSG_LEN(sizeof pi);
        memcpy(CMSG_DATA(cm), &pi, sizeof pi);
        return CMSG_SPACE(sizeof pi);
    }
    if (ss->ss_family == AF_INET6 && lo[0] == 6) {
        struct gs_in6_pktinfo pi6;
        memset(&pi6, 0, sizeof pi6);
        memcpy(&pi6.ipi6_addr, lo + 4, 16);
        if (IN6_IS_ADDR_V4MAPPED(&pi6.ipi6_addr)) return 0;
        if (IN6_IS_ADDR_LINKLOCAL(&pi6.ipi6_addr)) memcpy(&pi6.ipi6_ifindex, lo + 20, 4);
        cm->cmsg_level = IPPROTO_IPV6;
        cm->cmsg_type = IPV6_PKTINFO;
        cm->cmsg_len = CMSG_LEN(sizeof pi6);
        memcpy(CMSG_DATA(cm), &pi6, sizeof pi6);
        return CMSG_SPACE(sizeof pi6);
    }
    return 0;
}
/* Non-blocking bound IPv4 UDP socket (addr in host order). fd or -errno; *stage: 1 socket, 2 bind. */
gs_i32 sio_udp_listen4(gs_u32 addr, gs_i32 port, gs_i32 reuseport, gs_i32 *stage) {
    *stage = 1;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (reuseport) setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port); a.sin_addr.s_addr = htonl(addr);
    *stage = 2;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { int e = errno; close(fd); return -e; }
    return fd;
}
/* Non-blocking bound IPv6 UDP socket. fd or -errno; *stage: 1 socket, 2 bind. */
gs_i32 sio_udp_listen6(sl_u8 addr16, gs_i32 port, gs_i32 reuseport, gs_i32 ipv6only, gs_i32 *stage) {
    *stage = 1;
    if (addr16.len != 16) return -EINVAL;
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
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
    return fd;
}
/* Unconnected non-blocking IPv4/IPv6 UDP sockets: fd or -errno. */
gs_i32 sio_udp_socket(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    return fd < 0 ? -errno : fd;
}
gs_i32 sio_udp_socket6(void) {
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    return fd < 0 ? -errno : fd;
}
/* Enables IP_PKTINFO (IPv4) or IPV6_RECVPKTINFO (IPv6) on a wildcard UDP listener. */
gs_i32 sio_udp_pktinfo(gs_i32 fd, gs_i32 is_v6) {
    int one = 1;
    if (is_v6) return setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one) < 0 ? -errno : 0;
    return setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof one) < 0 ? -errno : 0;
}
/* connect() a bound UDP socket to a specific 24-byte peer address (used for SIGQUIT QUIC draining). */
gs_i32 sio_udp_connect(gs_i32 fd, sl_u8 peer) {
    struct sockaddr_storage ss;
    if (peer.len < 24) return -EINVAL;
    socklen_t l = gs_addr_in(peer.data, &ss);
    return connect(fd, (struct sockaddr *)&ss, l) < 0 ? -errno : 0;
}
/* recvfrom: bytes or -errno; the sender in peer (24 bytes). */
gs_i64 sio_recvfrom(gs_i32 fd, sl_u8 buf, sl_u8 peer) {
    struct sockaddr_storage ss; socklen_t l = sizeof ss;
    memset(&ss, 0, sizeof ss);
    ssize_t n = recvfrom(fd, buf.data, (size_t)buf.len, 0, (struct sockaddr *)&ss, &l);
    if (n < 0) return -errno;
    if (peer.len >= 24) gs_addr_out(&ss, peer.data);
    return n;
}
/* recvmsg with IP_PKTINFO / IPV6_PKTINFO extraction into local (24 bytes; local[0]=0 if absent). */
gs_i64 sio_recvfrom_pkt(gs_i32 fd, sl_u8 buf, sl_u8 peer, sl_u8 local) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    struct iovec iov = { .iov_base = buf.data, .iov_len = (size_t)buf.len };
    union { struct cmsghdr align; char buf[64]; } cbuf;
    memset(&cbuf, 0, sizeof cbuf);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_name = &ss;
    msg.msg_namelen = sizeof ss;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof cbuf.buf;
    ssize_t n = recvmsg(fd, &msg, 0);
    if (n < 0) return -errno;
    if (peer.len >= 24) gs_addr_out(&ss, peer.data);
    if (local.len >= 24) gs_pktinfo_out(&msg, local.data);
    return n;
}
/* sendto: bytes or -errno. */
gs_i64 sio_sendto(gs_i32 fd, sl_u8 buf, sl_u8 peer) {
    struct sockaddr_storage ss;
    if (peer.len < 24) return -EINVAL;
    socklen_t l = gs_addr_in(peer.data, &ss);
    ssize_t n = sendto(fd, buf.data, (size_t)buf.len, 0, (struct sockaddr *)&ss, l);
    return n < 0 ? -errno : n;
}
/* sendmsg attaching IP_PKTINFO / IPV6_PKTINFO when local (24 bytes) carries a matching address. */
gs_i64 sio_sendto_pkt(gs_i32 fd, sl_u8 buf, sl_u8 peer, sl_u8 local) {
    struct sockaddr_storage ss;
    if (peer.len < 24) return -EINVAL;
    socklen_t l = gs_addr_in(peer.data, &ss);
    if (local.len < 24 || (local.data[0] != 4 && local.data[0] != 6)) {
        ssize_t n = sendto(fd, buf.data, (size_t)buf.len, 0, (struct sockaddr *)&ss, l);
        return n < 0 ? -errno : n;
    }
    struct iovec iov = { .iov_base = buf.data, .iov_len = (size_t)buf.len };
    union { struct cmsghdr align; char buf[CMSG_SPACE(sizeof(struct gs_in6_pktinfo))]; } cbuf;
    memset(&cbuf, 0, sizeof cbuf);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_name = &ss;
    msg.msg_namelen = l;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof cbuf.buf;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    size_t clen = cm ? gs_pktinfo_put(cm, &ss, local.data) : 0;
    if (clen == 0) { msg.msg_control = NULL; msg.msg_controllen = 0; }
    else msg.msg_controllen = clen;
    ssize_t n = sendmsg(fd, &msg, MSG_DONTWAIT);
    return n < 0 ? -errno : n;
}
/* recv(MSG_PEEK): bytes or -errno. */
gs_i64 sio_peek(gs_i32 fd, sl_u8 buf) {
    ssize_t n = recv(fd, buf.data, (size_t)buf.len, MSG_PEEK);
    return n < 0 ? -errno : n;
}
/* Batched UDP receive via recvmmsg (up to 16 datagrams in one syscall). Returns count >= 0, or -errno. */
#include <sys/syscall.h>
#include <netinet/udp.h>
struct gs_mmsghdr { struct msghdr msg_hdr; unsigned int msg_len; };
gs_i32 sio_recvmmsg(gs_i32 fd, sl_u8 bufs, gs_i64 stride, sl_u8 peers, sl_i32 lens, gs_i32 max_n) {
    if (max_n <= 0 || stride <= 0) return 0;
    if (max_n > 16) max_n = 16;
    if (stride > bufs.len / max_n || (int64_t)max_n * 24 > peers.len || max_n > lens.len) return -EINVAL;
    struct gs_mmsghdr msgs[16];
    struct iovec iovs[16];
    struct sockaddr_storage addrs[16];
    memset(msgs, 0, (size_t)max_n * sizeof msgs[0]);
    for (int i = 0; i < max_n; i++) {
        addrs[i].ss_family = 0;
        iovs[i].iov_base = bufs.data + (int64_t)i * stride;
        iovs[i].iov_len = (size_t)stride;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = sizeof addrs[i];
    }
    long r = syscall(__NR_recvmmsg, fd, msgs, (unsigned int)max_n, MSG_DONTWAIT, NULL);
    if (r < 0) return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -errno;
    for (int i = 0; i < (int)r; i++) {
        lens.data[i] = (gs_i32)msgs[i].msg_len;
        gs_addr_out(&addrs[i], peers.data + (int64_t)i * 24);
    }
    return (gs_i32)r;
}
/* Batched UDP receive via recvmmsg with optional IP_PKTINFO / IPV6_PKTINFO into locals (max_n * 24 bytes). */
gs_i32 sio_recvmmsg_pkt(gs_i32 fd, sl_u8 bufs, gs_i64 stride, sl_u8 peers, sl_u8 locals, sl_i32 lens, gs_i32 max_n) {
    if (max_n <= 0 || stride <= 0) return 0;
    if (max_n > 16) max_n = 16;
    if (stride > bufs.len / max_n || (int64_t)max_n * 24 > peers.len || max_n > lens.len) return -EINVAL;
    int want_pkt = (locals.len >= (int64_t)max_n * 24);
    struct gs_mmsghdr msgs[16];
    struct iovec iovs[16];
    struct sockaddr_storage addrs[16];
    union { struct cmsghdr align; char buf[64]; } cbufs[16];
    memset(msgs, 0, (size_t)max_n * sizeof msgs[0]);
    for (int i = 0; i < max_n; i++) {
        addrs[i].ss_family = 0;
        iovs[i].iov_base = bufs.data + (int64_t)i * stride;
        iovs[i].iov_len = (size_t)stride;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = sizeof addrs[i];
        if (want_pkt) {
            msgs[i].msg_hdr.msg_control = cbufs[i].buf;
            msgs[i].msg_hdr.msg_controllen = sizeof cbufs[i].buf;
        }
    }
    long r = syscall(__NR_recvmmsg, fd, msgs, (unsigned int)max_n, MSG_DONTWAIT, NULL);
    if (r < 0) return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -errno;
    for (int i = 0; i < (int)r; i++) {
        lens.data[i] = (gs_i32)msgs[i].msg_len;
        gs_addr_out(&addrs[i], peers.data + (int64_t)i * 24);
        if (want_pkt) gs_pktinfo_out(&msgs[i].msg_hdr, locals.data + (int64_t)i * 24);
    }
    return (gs_i32)r;
}
/* Sets IP_MTU_DISCOVER=IP_PMTUDISC_DO (IPv4) or IPV6_MTU_DISCOVER=IPV6_PMTUDISC_DO (IPv6) so DPLPMTUD probes never silently fragment. */
gs_i32 sio_udp_df(gs_i32 fd) {
#ifdef IP_MTU_DISCOVER
    int v = IP_PMTUDISC_DO;
    return setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &v, sizeof v) < 0 ? -errno : 0;
#else
    (void)fd;
    return 0;
#endif
}
gs_i32 sio_udp_df6(gs_i32 fd) {
    int v = IPV6_PMTUDISC_DO;
    return setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &v, sizeof v) < 0 ? -errno : 0;
}
/* Batched UDP send via sendmmsg (up to 32 packed datagrams in one syscall). Returns count >= 0, or -errno. */
gs_i32 sio_sendmmsg(gs_i32 fd, sl_u8 bufs, sl_i32 offs, sl_u8 peers, sl_i32 lens, gs_i32 n) {
    if (n <= 0) return 0;
    if (n > 32) n = 32;
    if (n > offs.len || (int64_t)n * 24 > peers.len || n > lens.len) return -EINVAL;
    struct gs_mmsghdr msgs[32];
    struct iovec iovs[32];
    struct sockaddr_storage addrs[32];
    memset(msgs, 0, (size_t)n * sizeof msgs[0]);
    for (int i = 0; i < n; i++) {
        int32_t off = offs.data[i];
        int32_t dl = lens.data[i];
        if (off < 0 || dl < 0 || (int64_t)off + (int64_t)dl > bufs.len) return -EINVAL;
        iovs[i].iov_base = bufs.data + off;
        iovs[i].iov_len = (size_t)dl;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = gs_addr_in(peers.data + (int64_t)i * 24, &addrs[i]);
    }
    long r = syscall(__NR_sendmmsg, fd, msgs, (unsigned int)n, MSG_DONTWAIT);
    return r < 0 ? -errno : (gs_i32)r;
}
/* Batched UDP send via sendmmsg with per-datagram optional IP_PKTINFO / IPV6_PKTINFO from locals (n * 24 bytes). */
gs_i32 sio_sendmmsg_pkt(gs_i32 fd, sl_u8 bufs, sl_i32 offs, sl_u8 peers, sl_u8 locals, sl_i32 lens, gs_i32 n) {
    if (n <= 0) return 0;
    if (n > 32) n = 32;
    if (n > offs.len || (int64_t)n * 24 > peers.len || n > lens.len) return -EINVAL;
    int has_pkt = (locals.len >= (int64_t)n * 24);
    struct gs_mmsghdr msgs[32];
    struct iovec iovs[32];
    struct sockaddr_storage addrs[32];
    union { struct cmsghdr align; char buf[CMSG_SPACE(sizeof(struct gs_in6_pktinfo))]; } cbufs[32];
    memset(msgs, 0, (size_t)n * sizeof msgs[0]);
    for (int i = 0; i < n; i++) {
        int32_t off = offs.data[i];
        int32_t dl = lens.data[i];
        if (off < 0 || dl < 0 || (int64_t)off + (int64_t)dl > bufs.len) return -EINVAL;
        iovs[i].iov_base = bufs.data + off;
        iovs[i].iov_len = (size_t)dl;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = gs_addr_in(peers.data + (int64_t)i * 24, &addrs[i]);
        if (has_pkt) {
            const unsigned char *lo = locals.data + (int64_t)i * 24;
            if (lo[0] == 4 || lo[0] == 6) {
                memset(&cbufs[i], 0, sizeof cbufs[i]);
                msgs[i].msg_hdr.msg_control = cbufs[i].buf;
                msgs[i].msg_hdr.msg_controllen = sizeof cbufs[i].buf;
                struct cmsghdr *cm = CMSG_FIRSTHDR(&msgs[i].msg_hdr);
                size_t clen = cm ? gs_pktinfo_put(cm, &addrs[i], lo) : 0;
                if (clen == 0) { msgs[i].msg_hdr.msg_control = NULL; msgs[i].msg_hdr.msg_controllen = 0; }
                else msgs[i].msg_hdr.msg_controllen = clen;
            }
        }
    }
    long r = syscall(__NR_sendmmsg, fd, msgs, (unsigned int)n, MSG_DONTWAIT);
    return r < 0 ? -errno : (gs_i32)r;
}
/* UDP GSO send via sendmsg(UDP_SEGMENT), optionally also attaching IP_PKTINFO / IPV6_PKTINFO from local (24 bytes). */
gs_i64 sio_send_gso_pkt(gs_i32 fd, sl_u8 buf, gs_i32 seg_size, sl_u8 peer, sl_u8 local) {
#ifdef UDP_SEGMENT
    if (peer.len < 24 || buf.len <= 0 || seg_size <= 0 || seg_size > 65507) return -EINVAL;
    struct sockaddr_storage ss;
    socklen_t sl = gs_addr_in(peer.data, &ss);
    struct iovec iov;
    iov.iov_base = buf.data;
    iov.iov_len = (size_t)buf.len;
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(uint16_t)) + CMSG_SPACE(sizeof(struct gs_in6_pktinfo))];
    } cbuf;
    memset(&cbuf, 0, sizeof cbuf);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_name = &ss;
    msg.msg_namelen = sl;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof cbuf.buf;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    if (!cm) return -EINVAL;
    cm->cmsg_level = SOL_UDP;
    cm->cmsg_type = UDP_SEGMENT;
    cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
    uint16_t gso = (uint16_t)seg_size;
    memcpy(CMSG_DATA(cm), &gso, sizeof gso);
    size_t used = CMSG_SPACE(sizeof(uint16_t));
    if (local.len >= 24 && (local.data[0] == 4 || local.data[0] == 6)) {
        struct cmsghdr *cm2 = CMSG_NXTHDR(&msg, cm);
        if (cm2) used += gs_pktinfo_put(cm2, &ss, local.data);
    }
    msg.msg_controllen = used;
    ssize_t n = sendmsg(fd, &msg, MSG_DONTWAIT);
    return n < 0 ? -errno : n;
#else
    (void)fd; (void)buf; (void)seg_size; (void)peer; (void)local;
    return -EOPNOTSUPP;
#endif
}
/* UDP GSO send via sendmsg(UDP_SEGMENT): sends buf segmented into seg_size-byte datagrams in 1 syscall. */
gs_i64 sio_send_gso(gs_i32 fd, sl_u8 buf, gs_i32 seg_size, sl_u8 peer) {
    sl_u8 empty = { NULL, 0 };
    return sio_send_gso_pkt(fd, buf, seg_size, peer, empty);
}
/* splice between two sockets through a pipe is left to the design's later io backends. */
