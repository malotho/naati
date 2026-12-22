/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* native.h: C OS/TLS binding surface for naati. Thin bindings only. */
#if defined(__ELF__) && !defined(NAATI_IDENT_EMITTED)
#define NAATI_IDENT_EMITTED 1
__asm__(".ident \"@(#)naati (https://github.com/malotho/naati) - Copyright 2026 The naati Authors - SPDX-License-Identifier: Apache-2.0\"");
#endif
#include "io.h"
#include "re.h"
#include "proc.h"
#include "tls.h"
#include "shm.h"
#include "http.h"
#include "rewrite.h"
#include "mods.h"
#include "upstream.h"
#include "gz.h"
#include "stream.h"
#include "cache.h"
#include "uring.h"
#include "../build/ext/ext_native.h"
/* Build identity for nginx -V. */
void ngx_build_info(gs_rref out) {
#ifdef NGX_COMPILER
    const char *cc = NGX_COMPILER;
#elif defined(__GNUC__)
    const char *cc = "gcc " __VERSION__ " ";
#else
    const char *cc = "cc ";
#endif
    gs_bld_append(out, cc, (int64_t)strlen(cc));
}
void ngx_ssl_build(gs_rref out) { const char *s = OPENSSL_VERSION_TEXT; gs_bld_append(out, s, (int64_t)strlen(s)); }
void ngx_ssl_running(gs_rref out) { const char *s = OpenSSL_version(OPENSSL_VERSION); gs_bld_append(out, s, (int64_t)strlen(s)); }
