/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* gz.h: thin zlib bindings for the gzip/gunzip body filters. One z_stream per slot; deflate/inflate state
   stays in C, all policy (headers, trailers, flush choice, window sizes) is in Goose. */
#include <zlib.h>
#ifdef GS_USE_LIBDEFLATE
#include <libdeflate.h>
#endif

#define GS_GZ_MAX 65536
#define GS_GZ_POOL_MAX 16

typedef struct {
    z_stream *z;
    int level;
    int wbits;
    int memlevel;
    int broken;
} gs_gz_slot;

static gs_gz_slot *gs_gz;
static int gs_gz_n;
static gs_gz_slot gs_gz_pool[GS_GZ_POOL_MAX];
static int gs_gz_pool_n;
#ifdef GS_USE_LIBDEFLATE
static struct libdeflate_compressor *gs_ld[10];
#endif

/* One-shot gzip compression bound / compress via libdeflate (returns -1 when unavailable). */
gs_i64 gz_compress_bound(gs_i64 n) {
#ifdef GS_USE_LIBDEFLATE
    if (n < 0 || n > 0x7fffffff) return -1;
    return (gs_i64)libdeflate_gzip_compress_bound(NULL, (size_t)n);
#else
    (void)n;
    return -1;
#endif
}
gs_i64 gz_compress_once(gs_i32 level, sl_u8 in, sl_u8 out) {
#ifdef GS_USE_LIBDEFLATE
    if (level < 1 || level > 9 || in.len < 0 || in.len > 0x7fffffff || out.len <= 0 || !out.data || (in.len > 0 && !in.data)) return -1;
    if (!gs_ld[level]) {
        gs_ld[level] = libdeflate_alloc_compressor(level);
        if (!gs_ld[level]) return -1;
    }
    size_t n = libdeflate_gzip_compress(gs_ld[level], in.data, (size_t)in.len, out.data, (size_t)out.len);
    return n > 0 ? (gs_i64)n : -1;
#else
    (void)level; (void)in; (void)out;
    return -1;
#endif
}

/* deflateInit2 (or deflateReset from per-worker idle pool matching exact level/wbits/memlevel) for raw deflate: slot or -1. */
gs_i32 gz_open(gs_i32 level, gs_i32 wbits, gs_i32 memlevel) {
    int i = 0;
    while (i < gs_gz_n && gs_gz[i].z) i++;
    if (i == gs_gz_n) {
        if (gs_gz_n >= GS_GZ_MAX) return -1;
        int n = gs_gz_n ? gs_gz_n * 2 : 64;
        if (n > GS_GZ_MAX) n = GS_GZ_MAX;
        gs_gz_slot *t = realloc(gs_gz, (size_t)n * sizeof *t);
        if (!t) return -1;
        for (int k = gs_gz_n; k < n; k++) {
            t[k].z = NULL; t[k].level = 0; t[k].wbits = 0; t[k].memlevel = 0; t[k].broken = 0;
        }
        gs_gz = t; gs_gz_n = n;
    }
    for (int k = gs_gz_pool_n - 1; k >= 0; k--) {
        if (gs_gz_pool[k].level == level && gs_gz_pool[k].wbits == wbits && gs_gz_pool[k].memlevel == memlevel) {
            z_stream *z = gs_gz_pool[k].z;
            gs_gz_pool_n--;
            gs_gz_pool[k] = gs_gz_pool[gs_gz_pool_n];
            gs_gz_pool[gs_gz_pool_n].z = NULL;
            if (deflateReset(z) == Z_OK) {
                gs_gz[i].z = z;
                gs_gz[i].level = level;
                gs_gz[i].wbits = wbits;
                gs_gz[i].memlevel = memlevel;
                gs_gz[i].broken = 0;
                return i;
            }
            deflateEnd(z);
            free(z);
            break;
        }
    }
    z_stream *z = calloc(1, sizeof *z);
    if (!z) return -1;
    if (deflateInit2(z, level, Z_DEFLATED, -wbits, memlevel, Z_DEFAULT_STRATEGY) != Z_OK) { free(z); return -1; }
    gs_gz[i].z = z;
    gs_gz[i].level = level;
    gs_gz[i].wbits = wbits;
    gs_gz[i].memlevel = memlevel;
    gs_gz[i].broken = 0;
    return i;
}
/* deflate(): consumes from in, writes to out; *consumed gets the input bytes taken. Returns the bytes
   produced, or -1 on a zlib error. flush: 0 Z_NO_FLUSH, 2 Z_SYNC_FLUSH, 4 Z_FINISH. */
gs_i64 gz_deflate(gs_i32 s, sl_u8 in, sl_u8 out, gs_i32 flush, gs_i64 *consumed) {
    if (s < 0 || s >= gs_gz_n || !gs_gz[s].z || in.len < 0 || out.len < 0) return -1;
    z_stream *z = gs_gz[s].z;
    uInt orig_in = in.len > 0x7fffffff ? 0x7fffffffU : (uInt)in.len;
    uInt orig_out = out.len > 0x7fffffff ? 0x7fffffffU : (uInt)out.len;
    z->next_in = in.data; z->avail_in = orig_in;
    z->next_out = out.data; z->avail_out = orig_out;
    int rc = deflate(z, flush);
    if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
        gs_gz[s].broken = 1;
        return -1;
    }
    *consumed = (gs_i64)(orig_in - z->avail_in);
    return (gs_i64)(orig_out - z->avail_out);
}
gs_i32 gz_close(gs_i32 s) {
    if (s < 0 || s >= gs_gz_n || !gs_gz[s].z) return -1;
    gs_gz_slot slot = gs_gz[s];
    gs_gz[s].z = NULL;
    gs_gz[s].broken = 0;
    if (!slot.broken) {
        if (gs_gz_pool_n >= GS_GZ_POOL_MAX) {
            deflateEnd(gs_gz_pool[0].z);
            free(gs_gz_pool[0].z);
            memmove(&gs_gz_pool[0], &gs_gz_pool[1], (size_t)(GS_GZ_POOL_MAX - 1) * sizeof gs_gz_pool[0]);
            gs_gz_pool_n = GS_GZ_POOL_MAX - 1;
        }
        slot.z->next_in = NULL; slot.z->avail_in = 0;
        slot.z->next_out = NULL; slot.z->avail_out = 0;
        gs_gz_pool[gs_gz_pool_n++] = slot;
    } else {
        deflateEnd(slot.z);
        free(slot.z);
    }
    return 0;
}
/* Releases all idle pooled deflate z_streams and libdeflate compressors back to the OS on worker idle. */
void gz_trim(void) {
    while (gs_gz_pool_n > 0) {
        gs_gz_pool_n--;
        deflateEnd(gs_gz_pool[gs_gz_pool_n].z);
        free(gs_gz_pool[gs_gz_pool_n].z);
        gs_gz_pool[gs_gz_pool_n].z = NULL;
    }
#ifdef GS_USE_LIBDEFLATE
    for (int k = 1; k <= 9; k++) {
        if (gs_ld[k]) {
            libdeflate_free_compressor(gs_ld[k]);
            gs_ld[k] = NULL;
        }
    }
#endif
}
gs_u32 gz_crc32(gs_u32 crc, sl_u8 in) {
    unsigned char *p = in.data;
    int64_t rem = in.len;
    uLong c = crc;
    while (rem > 0) {
        uInt step = rem > 0x7fffffff ? 0x7fffffffU : (uInt)rem;
        c = crc32(c, p, step);
        p += step; rem -= step;
    }
    return (gs_u32)c;
}

/* inflate for the gunzip filter: a separate slot table (inflateEnd, not deflateEnd). */
static z_stream **gs_gu;
static int gs_gu_n;
/* inflateInit2 for gzip input (windowBits + 16): slot or -1. */
gs_i32 gu_open(void) {
    int i = 0;
    while (i < gs_gu_n && gs_gu[i]) i++;
    if (i == gs_gu_n) {
        if (gs_gu_n >= GS_GZ_MAX) return -1;
        int n = gs_gu_n ? gs_gu_n * 2 : 16;
        if (n > GS_GZ_MAX) n = GS_GZ_MAX;
        z_stream **t = realloc(gs_gu, (size_t)n * sizeof *t);
        if (!t) return -1;
        for (int k = gs_gu_n; k < n; k++) t[k] = NULL;
        gs_gu = t; gs_gu_n = n;
    }
    z_stream *z = calloc(1, sizeof *z);
    if (!z) return -1;
    if (inflateInit2(z, MAX_WBITS + 16) != Z_OK) { free(z); return -1; }
    gs_gu[i] = z;
    return i;
}
/* inflate(): bytes produced, or -1 on a zlib error; *consumed gets the input taken, *zrc zlib's return code. */
gs_i64 gu_inflate(gs_i32 s, sl_u8 in, sl_u8 out, gs_i32 flush, gs_i64 *consumed, gs_i32 *zrc) {
    if (s < 0 || s >= gs_gu_n || !gs_gu[s] || in.len < 0 || out.len < 0) return -1;
    z_stream *z = gs_gu[s];
    uInt orig_in = in.len > 0x7fffffff ? 0x7fffffffU : (uInt)in.len;
    uInt orig_out = out.len > 0x7fffffff ? 0x7fffffffU : (uInt)out.len;
    z->next_in = in.data; z->avail_in = orig_in;
    z->next_out = out.data; z->avail_out = orig_out;
    int rc = inflate(z, flush);
    *zrc = rc;
    *consumed = (gs_i64)(orig_in - z->avail_in);
    if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) return -1;
    return (gs_i64)(orig_out - z->avail_out);
}
gs_i32 gu_reset(gs_i32 s) { if (s < 0 || s >= gs_gu_n || !gs_gu[s]) return -1; return inflateReset(gs_gu[s]); }
gs_i32 gu_close(gs_i32 s) {
    if (s < 0 || s >= gs_gu_n || !gs_gu[s]) return -1;
    inflateEnd(gs_gu[s]); free(gs_gu[s]); gs_gu[s] = NULL;
    return 0;
}
