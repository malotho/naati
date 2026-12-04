/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* stream.h: thin bindings for the stream module (UDP listeners and datagram I/O). One function per syscall.
   Peers cross the boundary in the 24-byte form of mods.h (family, 0, port big-endian, address). */

static socklen_t gs_addr_in(const unsigned char *o, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof *ss);
    if (o[0] == 6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
        a->sin6_family = AF_INET6; a->sin6_port = htons((uint16_t)((o[2] << 8) | o[3])); memcpy(&a->sin6_addr, o + 4, 16);
        return sizeof *a;
    }
    struct sockaddr_in *a = (struct sockaddr_in *)ss;
    a->sin_family = AF_INET; a->sin_port = htons((uint16_t)((o[2] << 8) | o[3])); memcpy(&a->sin_addr, o + 4, 4);
    return sizeof *a;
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
/* Unconnected non-blocking IPv4 UDP socket: fd or -errno. */
gs_i32 sio_udp_socket(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    return fd < 0 ? -errno : fd;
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
/* sendto: bytes or -errno. */
gs_i64 sio_sendto(gs_i32 fd, sl_u8 buf, sl_u8 peer) {
    struct sockaddr_storage ss;
    if (peer.len < 24) return -EINVAL;
    socklen_t l = gs_addr_in(peer.data, &ss);
    ssize_t n = sendto(fd, buf.data, (size_t)buf.len, 0, (struct sockaddr *)&ss, l);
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
/* Sets IP_MTU_DISCOVER=IP_PMTUDISC_DO on a UDP socket so DPLPMTUD probes never silently fragment. */
gs_i32 sio_udp_df(gs_i32 fd) {
#ifdef IP_MTU_DISCOVER
    int v = IP_PMTUDISC_DO;
    return setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &v, sizeof v) < 0 ? -errno : 0;
#else
    (void)fd;
    return 0;
#endif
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
/* UDP GSO send via sendmsg(UDP_SEGMENT): sends buf segmented into seg_size-byte datagrams in 1 syscall. */
gs_i64 sio_send_gso(gs_i32 fd, sl_u8 buf, gs_i32 seg_size, sl_u8 peer) {
#ifdef UDP_SEGMENT
    if (peer.len < 24 || buf.len <= 0 || seg_size <= 0 || seg_size > 65507) return -EINVAL;
    struct sockaddr_storage ss;
    socklen_t sl = gs_addr_in(peer.data, &ss);
    struct iovec iov;
    iov.iov_base = buf.data;
    iov.iov_len = (size_t)buf.len;
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(uint16_t))];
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
    ssize_t n = sendmsg(fd, &msg, MSG_DONTWAIT);
    return n < 0 ? -errno : n;
#else
    (void)fd; (void)buf; (void)seg_size; (void)peer;
    return -EOPNOTSUPP;
#endif
}
/* splice between two sockets through a pipe is left to the design's later io backends. */
