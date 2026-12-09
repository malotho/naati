// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// C surface of the HTTP runtime (native/http.h).
import core.sys;



extern fn hio_listen4(addr: u32, port: i32, backlog: i32, stage: i32&) -> i32;
extern fn hio_listen4_rp(addr: u32, port: i32, backlog: i32, stage: i32&) -> i32;
extern fn hio_nodelay(fd: i32) -> i32;
extern fn hio_sndbuf(fd: i32, n: i32) -> i32;
extern fn hio_rcvbuf(fd: i32, n: i32) -> i32;
extern fn hio_resolve4(host: const u8[:], addr: u32&) -> i32;
extern fn hio_open_read(path: const u8[:]) -> i32;
extern fn hio_fstat(fd: i32, out: FileStat&) -> i32;
extern fn hio_pread(fd: i32, dst: u8[:], off: i64) -> i64;
extern fn hio_sendfile(out: i32, inp: i32, off: i64, count: i64) -> i64;
extern fn hio_send_more(fd: i32, a: const u8[:]) -> i64;
extern fn hio_writev3(fd: i32, a: const u8[:], b: const u8[:], c: const u8[:]) -> i64;
extern fn hio_gmtoff(secs: i64) -> i32;
extern fn hio_mono_ms() -> i64;
extern fn hio_real_ms() -> i64;
extern fn hio_hostname(out: u8[>..]&);
extern fn hio_realpath(path: const u8[:], out: u8[>..]&) -> i32;
extern fn hre_compile(pat: const u8[:], caseless: i32, err: u8[>..]&, erroff: i64&, ncap: i32&) -> u64;
extern fn hre_compile_nojit(pat: const u8[:], caseless: i32, err: u8[>..]&, erroff: i64&, ncap: i32&) -> u64;

let EPOLLIN: u32 = 1;
let EPOLLOUT: u32 = 4;
let EPOLLRDHUP: u32 = 0x2000;
let EPOLLET: u32 = 0x80000000;
let E_AGAIN: i64 = 11;
let E_NOENT: i64 = 2;
let E_NOTDIR: i64 = 20;
let E_NAMETOOLONG: i64 = 36;
let E_ACCES: i64 = 13;
let E_LOOP: i64 = 40;
let E_MLINK: i64 = 31;
extern fn hio_listen6(addr16: const u8[:], port: i32, backlog: i32, stage: i32&) -> i32;
extern fn hio_listen6_ex(addr16: const u8[:], port: i32, backlog: i32, reuseport: i32, ipv6only: i32, stage: i32&) -> i32;
extern fn hio_listen_unix(path: const u8[:], backlog: i32, stage: i32&) -> i32;
extern fn hio_accept_any(lfd: i32, out: u8[:]) -> i32;
extern fn hio_sockname_any(fd: i32, out: u8[:]) -> i32;
extern fn hio_unlink(path: const u8[:]) -> i32;
// stream (native/stream.h): UDP listeners and datagram I/O; peers in the 24-byte form of hio_accept_any.
extern fn sio_udp_listen4(addr: u32, port: i32, reuseport: i32, stage: i32&) -> i32;
extern fn sio_udp_listen6(addr16: const u8[:], port: i32, reuseport: i32, ipv6only: i32, stage: i32&) -> i32;
extern fn sio_udp_socket() -> i32;
extern fn sio_udp_socket6() -> i32;
extern fn sio_udp_pktinfo(fd: i32, is_v6: i32) -> i32;
extern fn sio_udp_connect(fd: i32, peer: const u8[:]) -> i32;
extern fn sio_recvfrom(fd: i32, buf: u8[:], peer: u8[:]) -> i64;
extern fn sio_recvfrom_pkt(fd: i32, buf: u8[:], peer: u8[:], local: u8[:]) -> i64;
extern fn sio_sendto(fd: i32, buf: const u8[:], peer: const u8[:]) -> i64;
extern fn sio_sendto_pkt(fd: i32, buf: const u8[:], peer: const u8[:], local: const u8[:]) -> i64;
extern fn sio_recvmmsg(fd: i32, bufs: u8[:], stride: i64, peers: u8[:], lens: i32[:], max_n: i32) -> i32;
extern fn sio_recvmmsg_pkt(fd: i32, bufs: u8[:], stride: i64, peers: u8[:], locals: u8[:], lens: i32[:], max_n: i32) -> i32;
extern fn sio_sendmmsg(fd: i32, bufs: const u8[:], offs: const i32[:], peers: const u8[:], lens: const i32[:], n: i32) -> i32;
extern fn sio_sendmmsg_pkt(fd: i32, bufs: const u8[:], offs: const i32[:], peers: const u8[:], locals: const u8[:], lens: const i32[:], n: i32) -> i32;
extern fn sio_send_gso(fd: i32, buf: const u8[:], seg_size: i32, peer: const u8[:]) -> i64;
extern fn sio_send_gso_pkt(fd: i32, buf: const u8[:], seg_size: i32, peer: const u8[:], local: const u8[:]) -> i64;
extern fn sio_udp_df(fd: i32) -> i32;
extern fn sio_udp_df6(fd: i32) -> i32;
extern fn sio_peek(fd: i32, buf: u8[:]) -> i64;
