/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* shm.h: shared-memory primitives for NGINX zones. C provides only mechanisms:
   anonymous MAP_SHARED regions created by the master before fork, a futex lock whose word holds the
   owner pid (so the master can force-unlock a lock held by a dead worker, as NGINX does), seqlock
   reads/writes of fixed-size records at an offset, and atomic add/CAS on aligned u64 words.
   All data structures (tables, eviction, rate arithmetic) are written in Goose on top of these.
   No Goose code ever runs while a lock is held. */
#include <stdatomic.h>
#include <sys/mman.h>
#include <linux/futex.h>
#include <sys/syscall.h>

#define GS_SHM_MAX 64
static unsigned char *gs_shm_base[GS_SHM_MAX];
static int64_t gs_shm_size[GS_SHM_MAX];

/* Creates a zone of size bytes (rounded to pages); returns its id (>= 0) or -errno. */
gs_i32 shm_create(gs_i64 size) {
    if (size <= 0) return -EINVAL;
    for (int i = 0; i < GS_SHM_MAX; i++) {
        if (gs_shm_base[i]) continue;
        void *p = mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return -errno;
        gs_shm_base[i] = p; gs_shm_size[i] = size;
        return i;
    }
    return -ENOSPC;
}
/* Unmaps a zone the master no longer hands to new workers (workers keep their own mapping). */
gs_i32 shm_destroy(gs_i32 z) {
    if (z < 0 || z >= GS_SHM_MAX || !gs_shm_base[z]) return -EINVAL;
    munmap(gs_shm_base[z], (size_t)gs_shm_size[z]);
    gs_shm_base[z] = NULL; gs_shm_size[z] = 0;
    return 0;
}
static int gs_shm_ok(gs_i32 z, gs_i64 off, gs_i64 len) {
    return z >= 0 && z < GS_SHM_MAX && gs_shm_base[z] && off >= 0 && len >= 0
        && off <= gs_shm_size[z] && len <= gs_shm_size[z] - off;
}

/* ---- lock: u32 word at off (4-byte aligned) holding 0 or the owner pid ---- */
static _Atomic uint32_t *gs_word(gs_i32 z, gs_i64 off) { return (_Atomic uint32_t *)(gs_shm_base[z] + off); }
gs_i32 shm_lock(gs_i32 z, gs_i64 off) {
    if (!gs_shm_ok(z, off, 4) || (off & 3)) return -EINVAL;
    _Atomic uint32_t *w = gs_word(z, off);
    uint32_t me = (uint32_t)getpid();
    for (int spin = 0;; spin++) {
        uint32_t zero = 0;
        if (atomic_compare_exchange_weak(w, &zero, me)) return 0;
        if (spin < 64) continue;
        uint32_t cur = atomic_load(w);
        if (cur) syscall(SYS_futex, (uint32_t *)w, FUTEX_WAIT, cur, NULL, NULL, 0);
    }
}
gs_i32 shm_unlock(gs_i32 z, gs_i64 off) {
    if (!gs_shm_ok(z, off, 4) || (off & 3)) return -EINVAL;
    atomic_store(gs_word(z, off), 0);
    syscall(SYS_futex, (uint32_t *)gs_word(z, off), FUTEX_WAKE, 1, NULL, NULL, 0);
    return 0;
}
/* Master: releases the lock if the given (dead) pid holds it. Returns 1 if it was released. */
gs_i32 shm_force_unlock(gs_i32 z, gs_i64 off, gs_i32 pid) {
    if (!gs_shm_ok(z, off, 4) || (off & 3)) return -EINVAL;
    uint32_t p = (uint32_t)pid;
    if (atomic_compare_exchange_strong(gs_word(z, off), &p, 0)) {
        syscall(SYS_futex, (uint32_t *)gs_word(z, off), FUTEX_WAKE, 1, NULL, NULL, 0);
        return 1;
    }
    return 0;
}

/* ---- atomics on aligned u64 words ---- */
static _Atomic uint64_t *gs_q(gs_i32 z, gs_i64 off) { return (_Atomic uint64_t *)(gs_shm_base[z] + off); }
gs_i64 shm_add(gs_i32 z, gs_i64 off, gs_i64 delta) {
    if (!gs_shm_ok(z, off, 8) || (off & 7)) return 0;
    return (gs_i64)atomic_fetch_add(gs_q(z, off), (uint64_t)delta) + delta;
}
gs_i64 shm_load(gs_i32 z, gs_i64 off) {
    if (!gs_shm_ok(z, off, 8) || (off & 7)) return 0;
    return (gs_i64)atomic_load(gs_q(z, off));
}
/* Returns 1 if the word held expect and now holds desired. */
gs_i32 shm_cas(gs_i32 z, gs_i64 off, gs_i64 expect, gs_i64 desired) {
    if (!gs_shm_ok(z, off, 8) || (off & 7)) return 0;
    uint64_t e = (uint64_t)expect;
    return atomic_compare_exchange_strong(gs_q(z, off), &e, (uint64_t)desired);
}

/* ---- seqlock records: [u64 version][payload]; version odd while a write is in progress ---- */
/* Relaxed atomic word/byte copy helpers eliminate C11 data-race UB between concurrent seqlock readers/writers. */
static void gs_shm_load_bytes(unsigned char *dst, const unsigned char *src, size_t len) {
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t w = atomic_load_explicit((const _Atomic uint64_t *)(src + i), memory_order_relaxed);
        memcpy(dst + i, &w, 8);
    }
    for (; i < len; i++) {
        dst[i] = atomic_load_explicit((const _Atomic uint8_t *)(src + i), memory_order_relaxed);
    }
}
static void gs_shm_store_bytes(unsigned char *dst, const unsigned char *src, size_t len) {
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t w;
        memcpy(&w, src + i, 8);
        atomic_store_explicit((_Atomic uint64_t *)(dst + i), w, memory_order_relaxed);
    }
    for (; i < len; i++) {
        atomic_store_explicit((_Atomic uint8_t *)(dst + i), src[i], memory_order_relaxed);
    }
}
/* Copies the payload out; returns the (even) version, or -1 if the record kept changing. */
gs_i64 shm_read(gs_i32 z, gs_i64 off, sl_u8 out) {
    if (!gs_shm_ok(z, off, 8 + out.len) || (off & 7)) return -1;
    for (int tries = 0; tries < 1000; tries++) {
        uint64_t v1 = atomic_load_explicit(gs_q(z, off), memory_order_acquire);
        if (v1 & 1) continue;
        gs_shm_load_bytes(out.data, gs_shm_base[z] + off + 8, (size_t)out.len);
        atomic_thread_fence(memory_order_acquire);
        uint64_t v2 = atomic_load_explicit(gs_q(z, off), memory_order_relaxed);
        if (v1 == v2) return (gs_i64)v1;
    }
    return -1;
}
/* Writes the payload if the version still equals expect (optimistic update). Returns the new version,
   or -1 if another writer got there first (re-read and retry in Goose). */
gs_i64 shm_write_if(gs_i32 z, gs_i64 off, gs_i64 expect, sl_u8 in) {
    if (!gs_shm_ok(z, off, 8 + in.len) || (off & 7) || (expect & 1)) return -1;
    uint64_t e = (uint64_t)expect;
    if (!atomic_compare_exchange_strong(gs_q(z, off), &e, e + 1)) return -1;
    gs_shm_store_bytes(gs_shm_base[z] + off + 8, in.data, (size_t)in.len);
    atomic_store_explicit(gs_q(z, off), e + 2, memory_order_release);
    return (gs_i64)(e + 2);
}
/* Master recovery for a seqlock stuck at an odd version after a worker crash: claims the stuck odd version
   via CAS (expect_odd -> expect_odd + 2), overwrites the torn payload with a clean tombstone or replacement,
   then publishes expect_odd + 3 (even). Returns 1 if repaired, 0 if another writer already moved the version. */
gs_i32 shm_repair(gs_i32 z, gs_i64 off, gs_i64 expect_odd, sl_u8 replacement) {
    if (!gs_shm_ok(z, off, 8 + replacement.len) || (off & 7) || ((expect_odd & 1) == 0)) return 0;
    uint64_t e = (uint64_t)expect_odd;
    if (!atomic_compare_exchange_strong(gs_q(z, off), &e, e + 2)) return 0;
    if (replacement.len > 0) gs_shm_store_bytes(gs_shm_base[z] + off + 8, replacement.data, (size_t)replacement.len);
    atomic_store_explicit(gs_q(z, off), e + 3, memory_order_release);
    return 1;
}
