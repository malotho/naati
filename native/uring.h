/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* uring.h: thin Linux io_uring syscall and ring bindings (no connection or protocol state).
   Included after tls.h, mods.h, and generated Goose types (UrCqe_g, sl_UrCqe_g). */
#include <linux/io_uring.h>
#include <poll.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif
#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif

/* IORING_REGISTER_PBUF_RING is an enum value in <linux/io_uring.h> (Linux 5.19+), not a macro;
   IORING_SETUP_SINGLE_ISSUER (Linux 6.0+) + IORING_RECV_MULTISHOT + IORING_ACCEPT_MULTISHOT guarantee it. */
#if defined(IORING_RECV_MULTISHOT) && defined(IORING_ACCEPT_MULTISHOT) && defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_CQE_F_MORE)

#define UR_SQ_REQ     1024U
#define UR_CQ_REQ     8192U
#define UR_PBUF_BGID  1U
#define UR_PBUF_N     1024U
#define UR_PBUF_MASK  (UR_PBUF_N - 1U)
#define UR_PBUF_SZ    4096U
#define UR_FIXED_N    4096U

static int ur_fd = -1;
static int ur_enter_fd = -1;
static unsigned ur_enter_flags = 0;
static int ur_fixed_ok = 0;
static void *ur_sq_map = MAP_FAILED;
static size_t ur_sq_map_sz = 0;
static void *ur_cq_map = MAP_FAILED;
static size_t ur_cq_map_sz = 0;
static int ur_single_mmap = 0;
static struct io_uring_sqe *ur_sqes = NULL;
static size_t ur_sqes_sz = 0;

static uint32_t *ur_sq_head = NULL;
static uint32_t *ur_sq_tail = NULL;
static uint32_t ur_sq_mask = 0;
static uint32_t ur_sq_entries = 0;
static uint32_t ur_sq_local_tail = 0;

static uint32_t *ur_cq_head = NULL;
static uint32_t *ur_cq_tail = NULL;
static uint32_t ur_cq_mask = 0;
static struct io_uring_cqe *ur_cqes = NULL;
static uint32_t ur_cq_local_head = 0;

static struct io_uring_buf_ring *ur_pbuf_ring = NULL;
static size_t ur_pbuf_ring_sz = 0;
/* Non-owning pointer into Goose's ur_rx_arena (never munmapped here). */
static unsigned char *ur_pbuf_base = NULL;
static uint16_t ur_pbuf_tail = 0;

void ur_shutdown(void) {
    ur_pbuf_base = NULL;
#ifdef IORING_ENTER_REGISTERED_RING
    if (ur_enter_flags && ur_fd >= 0) {
        struct io_uring_rsrc_update rfd;
        memset(&rfd, 0, sizeof rfd);
        rfd.offset = (uint32_t)ur_enter_fd;
        syscall(__NR_io_uring_register, ur_fd, IORING_UNREGISTER_RING_FDS, &rfd, 1);
    }
#endif
    ur_enter_fd = -1;
    ur_enter_flags = 0;
    /* Close the io_uring fd first so the kernel stops accessing registered/mapped rings before munmap. */
    if (ur_fd >= 0) { close(ur_fd); ur_fd = -1; }
    if (ur_pbuf_ring) { munmap(ur_pbuf_ring, ur_pbuf_ring_sz); ur_pbuf_ring = NULL; ur_pbuf_ring_sz = 0; }
    if (ur_sqes) { munmap(ur_sqes, ur_sqes_sz); ur_sqes = NULL; ur_sqes_sz = 0; }
    if (!ur_single_mmap && ur_cq_map != MAP_FAILED) { munmap(ur_cq_map, ur_cq_map_sz); }
    ur_cq_map = MAP_FAILED; ur_cq_map_sz = 0;
    if (ur_sq_map != MAP_FAILED) { munmap(ur_sq_map, ur_sq_map_sz); ur_sq_map = MAP_FAILED; ur_sq_map_sz = 0; }
    ur_fixed_ok = 0;
    ur_single_mmap = 0;
    ur_sq_head = ur_sq_tail = ur_cq_head = ur_cq_tail = NULL;
    ur_cqes = NULL;
    ur_sq_mask = ur_sq_entries = ur_sq_local_tail = ur_cq_mask = ur_cq_local_head = 0;
    ur_pbuf_tail = 0;
}

static int ur_try_setup(uint32_t flags, struct io_uring_params *p) {
    memset(p, 0, sizeof *p);
    p->flags = flags;
    p->cq_entries = UR_CQ_REQ;
    long fd = syscall(__NR_io_uring_setup, UR_SQ_REQ, p);
    return fd < 0 ? -1 : (int)fd;
}

/* Sets up a per-worker io_uring ring (requires Linux 6.0+ for multishot recv + SINGLE_ISSUER).
   rx_arena is Goose-owned backing memory of at least UR_PBUF_N * UR_PBUF_SZ bytes. Returns 1 on success, 0 on fallback. */
gs_i32 ur_setup(sl_u8 rx_arena) {
    ur_shutdown();
    if (!rx_arena.data || (size_t)rx_arena.len < (size_t)UR_PBUF_N * (size_t)UR_PBUF_SZ) return 0;
    struct io_uring_params p;
    int fd = -1;
    /* All tiers require IORING_SETUP_SINGLE_ISSUER (Linux 6.0+) so IORING_RECV_MULTISHOT is guaranteed. */
#if defined(IORING_SETUP_DEFER_TASKRUN) && defined(IORING_SETUP_NO_SQARRAY)
    fd = ur_try_setup(IORING_SETUP_CQSIZE | IORING_SETUP_SUBMIT_ALL | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_NO_SQARRAY, &p);
#endif
#if defined(IORING_SETUP_DEFER_TASKRUN)
    if (fd < 0) fd = ur_try_setup(IORING_SETUP_CQSIZE | IORING_SETUP_SUBMIT_ALL | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN, &p);
#endif
#if defined(IORING_SETUP_COOP_TASKRUN)
    if (fd < 0) fd = ur_try_setup(IORING_SETUP_CQSIZE | IORING_SETUP_SUBMIT_ALL | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_COOP_TASKRUN, &p);
#endif
    if (fd < 0) fd = ur_try_setup(IORING_SETUP_CQSIZE | IORING_SETUP_SINGLE_ISSUER, &p);
    if (fd < 0) return 0;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    ur_fd = fd;
    if ((p.features & (IORING_FEAT_EXT_ARG | IORING_FEAT_NODROP)) != (IORING_FEAT_EXT_ARG | IORING_FEAT_NODROP)) {
        ur_shutdown();
        return 0;
    }

    int no_sqarray = 0;
#ifdef IORING_SETUP_NO_SQARRAY
    no_sqarray = (p.flags & IORING_SETUP_NO_SQARRAY) != 0;
#endif
    size_t sq_meta = p.sq_off.head;
    if (p.sq_off.tail > sq_meta) sq_meta = p.sq_off.tail;
    if (p.sq_off.ring_mask > sq_meta) sq_meta = p.sq_off.ring_mask;
    if (p.sq_off.ring_entries > sq_meta) sq_meta = p.sq_off.ring_entries;
    if (p.sq_off.flags > sq_meta) sq_meta = p.sq_off.flags;
    if (p.sq_off.dropped > sq_meta) sq_meta = p.sq_off.dropped;
    if (p.sq_off.array > sq_meta) sq_meta = p.sq_off.array;
    sq_meta += sizeof(uint32_t);
    ur_sq_map_sz = no_sqarray ? sq_meta : (p.sq_off.array + p.sq_entries * sizeof(uint32_t));
    ur_cq_map_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        if (ur_cq_map_sz > ur_sq_map_sz) ur_sq_map_sz = ur_cq_map_sz;
        ur_cq_map_sz = ur_sq_map_sz;
        ur_single_mmap = 1;
    }
    ur_sq_map = mmap(NULL, ur_sq_map_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ur_fd, IORING_OFF_SQ_RING);
    if (ur_sq_map == MAP_FAILED) { ur_shutdown(); return 0; }
    if (ur_single_mmap) {
        ur_cq_map = ur_sq_map;
    } else {
        ur_cq_map = mmap(NULL, ur_cq_map_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ur_fd, IORING_OFF_CQ_RING);
        if (ur_cq_map == MAP_FAILED) { ur_shutdown(); return 0; }
    }
    ur_sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
    ur_sqes = (struct io_uring_sqe *)mmap(NULL, ur_sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ur_fd, IORING_OFF_SQES);
    if (ur_sqes == MAP_FAILED) { ur_sqes = NULL; ur_shutdown(); return 0; }

    unsigned char *sqp = (unsigned char *)ur_sq_map;
    unsigned char *cqp = (unsigned char *)ur_cq_map;
    ur_sq_head = (uint32_t *)(sqp + p.sq_off.head);
    ur_sq_tail = (uint32_t *)(sqp + p.sq_off.tail);
    ur_sq_mask = *(uint32_t *)(sqp + p.sq_off.ring_mask);
    ur_sq_entries = *(uint32_t *)(sqp + p.sq_off.ring_entries);
    if (ur_sq_entries < 16U) { ur_shutdown(); return 0; }
    ur_sq_local_tail = *ur_sq_tail;
    if (!no_sqarray) {
        uint32_t *sq_array = (uint32_t *)(sqp + p.sq_off.array);
        for (uint32_t i = 0; i < ur_sq_entries; i++) sq_array[i] = i;
    }

    ur_cq_head = (uint32_t *)(cqp + p.cq_off.head);
    ur_cq_tail = (uint32_t *)(cqp + p.cq_off.tail);
    ur_cq_mask = *(uint32_t *)(cqp + p.cq_off.ring_mask);
    ur_cqes = (struct io_uring_cqe *)(cqp + p.cq_off.cqes);
    ur_cq_local_head = *ur_cq_head;

    ur_pbuf_ring_sz = UR_PBUF_N * sizeof(struct io_uring_buf);
    void *pr = mmap(NULL, ur_pbuf_ring_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pr == MAP_FAILED) { ur_shutdown(); return 0; }
    ur_pbuf_ring = (struct io_uring_buf_ring *)pr;
    ur_pbuf_base = (unsigned char *)rx_arena.data;

    struct io_uring_buf_reg reg;
    memset(&reg, 0, sizeof reg);
    reg.ring_addr = (uintptr_t)ur_pbuf_ring;
    reg.ring_entries = UR_PBUF_N;
    reg.bgid = UR_PBUF_BGID;
    if (syscall(__NR_io_uring_register, ur_fd, IORING_REGISTER_PBUF_RING, &reg, 1) < 0) { ur_shutdown(); return 0; }

    for (uint32_t i = 0; i < UR_PBUF_N; i++) {
        struct io_uring_buf *b = &ur_pbuf_ring->bufs[i];
        b->addr = (uintptr_t)(ur_pbuf_base + (size_t)i * UR_PBUF_SZ);
        b->len = UR_PBUF_SZ;
        b->bid = (uint16_t)i;
    }
    ur_pbuf_tail = (uint16_t)UR_PBUF_N;
    __atomic_store_n(&ur_pbuf_ring->tail, ur_pbuf_tail, __ATOMIC_RELEASE);

/* IORING_REGISTER_FILES2 is an enum value; IORING_RSRC_REGISTER_SPARSE is a macro introduced alongside it (Linux 5.19+). */
#ifdef IORING_RSRC_REGISTER_SPARSE
    struct io_uring_rsrc_register rreg;
    memset(&rreg, 0, sizeof rreg);
    rreg.nr = UR_FIXED_N;
    rreg.flags = IORING_RSRC_REGISTER_SPARSE;
    if (syscall(__NR_io_uring_register, ur_fd, IORING_REGISTER_FILES2, &rreg, sizeof rreg) == 0) {
        ur_fixed_ok = 1;
    }
#endif
    ur_enter_fd = ur_fd;
    ur_enter_flags = 0;
#ifdef IORING_ENTER_REGISTERED_RING
    struct io_uring_rsrc_update rfd;
    memset(&rfd, 0, sizeof rfd);
    rfd.offset = -1U;
    rfd.data = (uint64_t)(unsigned)ur_fd;
    if (syscall(__NR_io_uring_register, ur_fd, IORING_REGISTER_RING_FDS, &rfd, 1) == 1) {
        ur_enter_fd = (int)rfd.offset;
        ur_enter_flags = IORING_ENTER_REGISTERED_RING;
    }
#endif
    return 1;
}

gs_i32 ur_fixed_set(gs_i32 slot, gs_i32 fd) {
    if (!ur_fixed_ok || ur_fd < 0 || slot < 0 || (uint32_t)slot >= UR_FIXED_N) return -EINVAL;
    int32_t f = fd;
    struct io_uring_files_update up;
    memset(&up, 0, sizeof up);
    up.offset = (uint32_t)slot;
    up.fds = (uintptr_t)&f;
    long r = syscall(__NR_io_uring_register, ur_fd, IORING_REGISTER_FILES_UPDATE, &up, 1);
    return r < 0 ? -errno : 0;
}

gs_i32 ur_sq_pending(void) {
    if (ur_fd < 0 || !ur_sq_head) return 0;
    return (gs_i32)(ur_sq_local_tail - __atomic_load_n(ur_sq_head, __ATOMIC_ACQUIRE));
}

void ur_madvise_drop(sl_u8 buf) {
    if (!buf.data || buf.len <= 0) return;
    static uintptr_t pg = 0;
    if (!pg) {
        long ps = sysconf(_SC_PAGESIZE);
        pg = ps > 0 ? (uintptr_t)ps : 4096U;
    }
    uintptr_t mask = pg - 1U;
    uintptr_t start = ((uintptr_t)buf.data + mask) & ~mask;
    uintptr_t end = ((uintptr_t)buf.data + (uintptr_t)buf.len) & ~mask;
    if (end > start) madvise((void *)start, (size_t)(end - start), MADV_DONTNEED);
}

static inline void ur_publish(void) {
    __atomic_store_n(&ur_pbuf_ring->tail, ur_pbuf_tail, __ATOMIC_RELEASE);
    __atomic_store_n(ur_sq_tail, ur_sq_local_tail, __ATOMIC_RELEASE);
}

static gs_i32 ur_flush_sq(unsigned flags) {
    if (ur_fd < 0) return -EINVAL;
    ur_publish();
    for (;;) {
        uint32_t to_submit = ur_sq_local_tail - __atomic_load_n(ur_sq_head, __ATOMIC_ACQUIRE);
        if (to_submit == 0) return 0;
        long r = syscall(__NR_io_uring_enter, ur_enter_fd, to_submit, 0, flags | ur_enter_flags, NULL, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (r == 0) return -EAGAIN;
    }
}

gs_i32 ur_submit_now(void) {
    return ur_flush_sq(0U);
}

static inline int ur_reserve(uint32_t need) {
    if (ur_fd < 0) return 0;
    if (ur_sq_local_tail - __atomic_load_n(ur_sq_head, __ATOMIC_ACQUIRE) + need > ur_sq_entries - 8U) {
        ur_flush_sq(0U);
    }
    if (ur_sq_local_tail - __atomic_load_n(ur_sq_head, __ATOMIC_ACQUIRE) + need > ur_sq_entries) return 0;
    return 1;
}

static inline struct io_uring_sqe *ur_next_sqe(void) {
    struct io_uring_sqe *sqe = &ur_sqes[ur_sq_local_tail & ur_sq_mask];
    ur_sq_local_tail++;
    memset(sqe, 0, sizeof *sqe);
    return sqe;
}

gs_i32 ur_prep_poll_one(gs_i32 fd, gs_u32 mask, gs_u64 ud) {
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_POLL_ADD;
    s->fd = fd;
    s->poll32_events = mask;
    s->user_data = ud;
    return 0;
}

gs_i32 ur_prep_accept_multi(gs_i32 lfd, gs_u64 ud) {
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_ACCEPT;
    s->fd = lfd;
    s->ioprio = IORING_ACCEPT_MULTISHOT;
    s->accept_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
    s->user_data = ud;
    return 0;
}

gs_i32 ur_prep_recv_once(gs_i32 fd, gs_u64 ud) {
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_RECV;
    s->flags = IOSQE_BUFFER_SELECT;
    s->fd = fd;
    s->buf_group = UR_PBUF_BGID;
    s->user_data = ud;
    return 0;
}

gs_i32 ur_prep_recv_multi(gs_i32 fd, gs_u64 ud) {
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_RECV;
    s->flags = IOSQE_BUFFER_SELECT;
    s->ioprio = IORING_RECV_MULTISHOT;
    s->fd = fd;
    s->buf_group = UR_PBUF_BGID;
    s->user_data = ud;
    return 0;
}

gs_i32 ur_prep_send(gs_i32 fd, sl_u8 buf, gs_i32 more, gs_i32 fixed, gs_u64 ud) {
    if (fd < 0 || !buf.data || buf.len <= 0 || buf.len > 0x7fffffff) return -EINVAL;
    if (fixed && (!ur_fixed_ok || (uint32_t)fd >= UR_FIXED_N)) return -EINVAL;
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_SEND;
    if (fixed) s->flags = IOSQE_FIXED_FILE;
    s->fd = fd;
    s->addr = (uintptr_t)buf.data;
    s->len = (uint32_t)buf.len;
    s->msg_flags = MSG_NOSIGNAL | (more ? MSG_MORE : 0);
    s->user_data = ud;
    return 0;
}

/* Corked SEND + hardlinked optional ASYNC_CANCEL + CLOSE in one SQE chain: sends DATA+FIN in one TCP segment. */
gs_i32 ur_prep_send_and_close(gs_i32 fd, sl_u8 buf, gs_i32 rxc, gs_u64 ud) {
    if (fd < 0 || !buf.data || buf.len <= 0 || buf.len > 0x7fffffff) return -EINVAL;
    uint32_t need = rxc ? 3U : 2U;
    if (!ur_reserve(need)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_SEND;
    s->flags = IOSQE_IO_HARDLINK;
    s->fd = fd;
    s->addr = (uintptr_t)buf.data;
    s->len = (uint32_t)buf.len;
    s->msg_flags = MSG_NOSIGNAL | MSG_WAITALL | MSG_MORE;
    s->user_data = ud;
    if (rxc) {
        struct io_uring_sqe *c = ur_next_sqe();
        c->opcode = IORING_OP_ASYNC_CANCEL;
        c->flags = IOSQE_IO_HARDLINK | IOSQE_CQE_SKIP_SUCCESS;
        c->fd = fd;
        c->cancel_flags = IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL;
        c->user_data = 0;
    }
    struct io_uring_sqe *k = ur_next_sqe();
    k->opcode = IORING_OP_CLOSE;
    k->flags = IOSQE_CQE_SKIP_SUCCESS;
    k->fd = fd;
    k->user_data = 0;
    return 0;
}

gs_i32 ur_prep_write_append(gs_i32 fd, sl_u8 buf, gs_u64 ud) {
    if (fd < 0 || !buf.data || buf.len <= 0 || buf.len > 0x7fffffff) return -EINVAL;
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_WRITE;
    s->fd = fd;
    s->addr = (uintptr_t)buf.data;
    s->len = (uint32_t)buf.len;
    s->off = (uint64_t)-1;
    s->user_data = ud;
    return 0;
}

gs_i32 ur_prep_close(gs_i32 fd) {
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_CLOSE;
    s->flags = IOSQE_CQE_SKIP_SUCCESS;
    s->fd = fd;
    s->user_data = 0;
    return 0;
}

gs_i32 ur_prep_cancel_fd(gs_i32 fd) {
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_ASYNC_CANCEL;
    s->flags = IOSQE_CQE_SKIP_SUCCESS;
    s->fd = fd;
    s->cancel_flags = IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL;
    s->user_data = 0;
    return 0;
}

gs_i32 ur_prep_cancel_ud(gs_u64 target_ud) {
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_ASYNC_CANCEL;
    s->flags = IOSQE_CQE_SKIP_SUCCESS;
    s->addr = target_ud;
    s->cancel_flags = IORING_ASYNC_CANCEL_USERDATA;
    s->user_data = 0;
    return 0;
}

gs_i32 ur_prep_cancel_and_close(gs_i32 fd) {
    if (!ur_reserve(2)) return -EAGAIN;
    struct io_uring_sqe *c = ur_next_sqe();
    c->opcode = IORING_OP_ASYNC_CANCEL;
    c->flags = IOSQE_IO_HARDLINK | IOSQE_CQE_SKIP_SUCCESS;
    c->fd = fd;
    c->cancel_flags = IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL;
    c->user_data = 0;
    struct io_uring_sqe *k = ur_next_sqe();
    k->opcode = IORING_OP_CLOSE;
    k->flags = IOSQE_CQE_SKIP_SUCCESS;
    k->fd = fd;
    k->user_data = 0;
    return 0;
}

gs_i32 ur_prep_shutdown_wr(gs_i32 fd) {
    if (!ur_reserve(1)) return -EAGAIN;
    struct io_uring_sqe *s = ur_next_sqe();
    s->opcode = IORING_OP_SHUTDOWN;
    s->flags = IOSQE_CQE_SKIP_SUCCESS;
    s->fd = fd;
    s->len = SHUT_WR;
    s->user_data = 0;
    return 0;
}

void ur_pbuf_recycle(gs_i32 bid) {
    if (bid < 0 || (uint32_t)bid >= UR_PBUF_N || !ur_pbuf_ring || !ur_pbuf_base) return;
    struct io_uring_buf *b = &ur_pbuf_ring->bufs[ur_pbuf_tail & UR_PBUF_MASK];
    b->addr = (uintptr_t)(ur_pbuf_base + (size_t)bid * UR_PBUF_SZ);
    b->len = UR_PBUF_SZ;
    b->bid = (uint16_t)bid;
    ur_pbuf_tail++;
}

gs_i32 ur_submit_wait(sl_UrCqe_g out, gs_i32 timeout_ms) {
    if (ur_fd < 0) return -EINVAL;
    ur_publish();
    uint32_t to_submit = ur_sq_local_tail - __atomic_load_n(ur_sq_head, __ATOMIC_ACQUIRE);
    uint32_t cq_tail = __atomic_load_n(ur_cq_tail, __ATOMIC_ACQUIRE);
    uint32_t avail = cq_tail - ur_cq_local_head;
    if (avail == 0 && timeout_ms != 0) {
        if (timeout_ms < 0) timeout_ms = 1000;
        struct __kernel_timespec ts;
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (int64_t)(timeout_ms % 1000) * 1000000LL;
        struct io_uring_getevents_arg arg;
        memset(&arg, 0, sizeof arg);
        arg.ts = (uintptr_t)&ts;
        long er = syscall(__NR_io_uring_enter, ur_enter_fd, to_submit, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG | ur_enter_flags, &arg, sizeof arg);
        if (er < 0 && errno != EINTR && errno != ETIME) return -errno;
        cq_tail = __atomic_load_n(ur_cq_tail, __ATOMIC_ACQUIRE);
    } else if (to_submit > 0 || avail == 0) {
        long er = syscall(__NR_io_uring_enter, ur_enter_fd, to_submit, 0, IORING_ENTER_GETEVENTS | ur_enter_flags, NULL, 0);
        if (er < 0 && errno != EINTR && errno != ETIME && errno != EAGAIN && errno != EBUSY) return -errno;
        cq_tail = __atomic_load_n(ur_cq_tail, __ATOMIC_ACQUIRE);
    }
    int n = 0;
    int cap = (int)out.len;
    while (ur_cq_local_head != cq_tail && n < cap) {
        struct io_uring_cqe *c = &ur_cqes[ur_cq_local_head & ur_cq_mask];
        out.data[n].ud_g = c->user_data;
        out.data[n].res_g = c->res;
        out.data[n].flags_g = c->flags;
        ur_cq_local_head++;
        n++;
    }
    if (n > 0) __atomic_store_n(ur_cq_head, ur_cq_local_head, __ATOMIC_RELEASE);
    return n;
}

#else
/* Older Linux UAPI headers (< 6.0): clean compile-time fallback to epoll. */
void ur_shutdown(void) {}
gs_i32 ur_setup(sl_u8 rx_arena) { (void)rx_arena; return 0; }
gs_i32 ur_fixed_set(gs_i32 slot, gs_i32 fd) { (void)slot; (void)fd; return -ENOSYS; }
gs_i32 ur_sq_pending(void) { return 0; }
void ur_madvise_drop(sl_u8 buf) { (void)buf; }
gs_i32 ur_submit_now(void) { return -ENOSYS; }
gs_i32 ur_prep_poll_one(gs_i32 fd, gs_u32 mask, gs_u64 ud) { (void)fd; (void)mask; (void)ud; return -ENOSYS; }
gs_i32 ur_prep_accept_multi(gs_i32 lfd, gs_u64 ud) { (void)lfd; (void)ud; return -ENOSYS; }
gs_i32 ur_prep_recv_once(gs_i32 fd, gs_u64 ud) { (void)fd; (void)ud; return -ENOSYS; }
gs_i32 ur_prep_recv_multi(gs_i32 fd, gs_u64 ud) { (void)fd; (void)ud; return -ENOSYS; }
gs_i32 ur_prep_send(gs_i32 fd, sl_u8 buf, gs_i32 more, gs_i32 fixed, gs_u64 ud) { (void)fd; (void)buf; (void)more; (void)fixed; (void)ud; return -ENOSYS; }
gs_i32 ur_prep_send_and_close(gs_i32 fd, sl_u8 buf, gs_i32 rxc, gs_u64 ud) { (void)fd; (void)buf; (void)rxc; (void)ud; return -ENOSYS; }
gs_i32 ur_prep_write_append(gs_i32 fd, sl_u8 buf, gs_u64 ud) { (void)fd; (void)buf; (void)ud; return -ENOSYS; }
gs_i32 ur_prep_close(gs_i32 fd) { (void)fd; return -ENOSYS; }
gs_i32 ur_prep_cancel_fd(gs_i32 fd) { (void)fd; return -ENOSYS; }
gs_i32 ur_prep_cancel_ud(gs_u64 target_ud) { (void)target_ud; return -ENOSYS; }
gs_i32 ur_prep_cancel_and_close(gs_i32 fd) { (void)fd; return -ENOSYS; }
gs_i32 ur_prep_shutdown_wr(gs_i32 fd) { (void)fd; return -ENOSYS; }
void ur_pbuf_recycle(gs_i32 bid) { (void)bid; }
gs_i32 ur_submit_wait(sl_UrCqe_g out, gs_i32 timeout_ms) { (void)out; (void)timeout_ms; return -ENOSYS; }
#endif

gs_i32 ur_peer_any(gs_i32 fd, sl_u8 out) {
    struct sockaddr_storage ss; socklen_t l = sizeof ss;
    memset(&ss, 0, sizeof ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &l) < 0) return -errno;
    if (out.len >= 24) gs_addr_out(&ss, out.data);
    return 0;
}
