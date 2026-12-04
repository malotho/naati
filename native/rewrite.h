/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* rewrite.h: PCRE2 named groups, for the variables ngx_http_regex_compile creates from (?<name>...). */
/* Appends one entry per named group: group number (2 bytes, big-endian), the name, a NUL. Returns the count. */
gs_i32 hr_re_names(gs_u64 h, gs_rref out) {
    if (!h) return 0;
    pcre2_code *c = (pcre2_code *)(uintptr_t)h;
    uint32_t n = 0, size = 0;
    PCRE2_SPTR tab = NULL;
    if (pcre2_pattern_info(c, PCRE2_INFO_NAMECOUNT, &n) != 0 || n == 0) return 0;
    if (pcre2_pattern_info(c, PCRE2_INFO_NAMEENTRYSIZE, &size) != 0 || size < 3) return 0;
    if (pcre2_pattern_info(c, PCRE2_INFO_NAMETABLE, &tab) != 0 || !tab) return 0;
    for (uint32_t i = 0; i < n; i++) {
        const unsigned char *p = tab + (size_t)i * size;
        size_t slen = strnlen((const char *)p + 2, size - 2);
        if (2 + slen >= size) continue;
        gs_bld_append(out, p, (int64_t)(2 + slen + 1));
    }
    return (gs_i32)n;
}
