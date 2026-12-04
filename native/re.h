/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* re.h: PCRE2 binding (compile with JIT & limits, match with ReDoS bounds). */
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
static pcre2_compile_context *gs_cc;
static pcre2_compile_context *gs_re_cc(void) {
    if (!gs_cc) {
        gs_cc = pcre2_compile_context_create(NULL);
        if (gs_cc) {
            pcre2_set_max_pattern_length(gs_cc, 65536);
            pcre2_set_parens_nest_limit(gs_cc, 250);
        }
    }
    return gs_cc;
}
/* PCRE2 with JIT. Handles are opaque u64. */
gs_u64 re_compile(sl_u8 pat, gs_i32 caseless) {
    int err; PCRE2_SIZE off;
    pcre2_code *c = pcre2_compile(pat.data, (PCRE2_SIZE)pat.len, caseless ? PCRE2_CASELESS : 0, &err, &off, gs_re_cc());
    if (!c) return 0;
    pcre2_jit_compile(c, PCRE2_JIT_COMPLETE);
    return (gs_u64)(uintptr_t)c;
}
static pcre2_match_data *gs_md;
static pcre2_match_context *gs_mc;
/* Returns number of captures matched (>0, or 0 if >=16 captures matched), negative for no match/error. ovec gets start/end pairs. */
gs_i32 re_match(gs_u64 h, sl_u8 subj, sl_i32 ovec) {
    if (!h || subj.len < 0 || subj.len > 0x7fffffff) return -2;
    if (!gs_md) gs_md = pcre2_match_data_create(16, NULL);
    if (!gs_md) return -2;
    if (!gs_mc) {
        gs_mc = pcre2_match_context_create(NULL);
        if (gs_mc) {
            pcre2_set_match_limit(gs_mc, 100000);
            pcre2_set_depth_limit(gs_mc, 10000);
            pcre2_set_heap_limit(gs_mc, 2048);
        }
    }
    pcre2_code *c = (pcre2_code *)(uintptr_t)h;
    int rc = pcre2_jit_match(c, subj.data, (PCRE2_SIZE)subj.len, 0, 0, gs_md, gs_mc);
    if (rc == PCRE2_ERROR_JIT_BADOPTION) rc = pcre2_match(c, subj.data, (PCRE2_SIZE)subj.len, 0, 0, gs_md, gs_mc);
    if (rc >= 0) {
        int pairs = rc == 0 ? (int)pcre2_get_ovector_count(gs_md) : rc;
        PCRE2_SIZE *ov = pcre2_get_ovector_pointer(gs_md);
        for (int i = 0; i < 2 * pairs && i < ovec.len; i++) {
            ovec.data[i] = ov[i] == PCRE2_UNSET ? -1 : (int32_t)ov[i];
        }
    }
    return rc;
}
