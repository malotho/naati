/*
 * Copyright 2026 The naati Authors
 * SPDX-License-Identifier: Apache-2.0
 */
/* tls.h: thin OpenSSL bindings. Handles cross as opaque u64 (SSL_CTX*, SSL*, STACK_OF(X509)*, EVP_PKEY*, ...).
   Goose owns policy: which context a connection uses, the session cache, ticket key rotation, staples, and every
   log line. The callbacks below only pause the handshake for Goose (client hello, certificate), or answer from
   data Goose staged on the context or connection (ALPN list, ticket keys, OCSP staple, cached session).
   Handshake/read/write codes: >=0 done/bytes, -1 want read, -2 want write, -3 paused for client hello,
   -4 closed by peer (close_notify), -5 error (SSL), -6 paused for certificate, -7 error (syscall, errno in tls_errno). */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <openssl/ocsp.h>
#include <openssl/conf.h>
#include <openssl/evp.h>
#ifdef OPENSSL_IS_AWSLC
#include <openssl/aead.h>
#include <openssl/hkdf.h>
#include <openssl/chacha.h>
#include <openssl/hmac.h>
#else
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/store.h>
#include <openssl/ui.h>
#endif

/* per connection: pauses and staged data */
typedef struct {
    int hello, alert;           /* client hello: 0 not seen, 1 paused, 2 accept, 3 reject with alert */
    int certcb;                 /* certificate callback: 0 not seen, 1 paused, 2 go on, 3 fail */
    int starts;                 /* handshakes started (renegotiation detection) */
    unsigned char sid[SSL_MAX_SSL_SESSION_ID_LENGTH]; unsigned int sid_len;
    unsigned char *sess; int sess_len;          /* staged cached session for the get callback */
    unsigned char *nq; size_t nq_len, nq_cap;   /* new sessions queued for Goose: id length, id, DER length (4), DER */
    SSL_CTX *sctx;              /* the context the connection started with (session cache, ticket keys) */
    unsigned char alpn[256]; int alpn_len, alpn_on;   /* ALPN protocols Goose chose for this connection */
    /* QUIC TLS 1.3 traffic secrets captured during handshake (RFC 9001 over OpenSSL 3.0) */
    unsigned char tx_sec[48], rx_sec[48];
    int tx_seclen, rx_seclen;
    int is_quic, q_wlevel, q_alert, q_alert_lvl;
    unsigned char q_hs_tx[48], q_hs_rx[48];
    int q_hs_txl, q_hs_rxl;
    unsigned char *q_tp; size_t q_tpl;
    unsigned char *q_ctp; size_t q_ctpl;
    unsigned char *q_out; size_t q_outl, q_outc;
#ifdef OPENSSL_IS_AWSLC
    unsigned char ch_sid[SSL_MAX_SSL_SESSION_ID_LENGTH]; size_t ch_sid_len;
    unsigned char ch_ciphers[256]; size_t ch_ciphers_len;
    uint16_t ch_curves[32]; int ch_curves_n;
    unsigned char *ch_exts; size_t ch_exts_len;
    const SSL_CIPHER *q_cipher;
#endif
} gs_tls_conn;

#define GS_TLS_KEYS 4
#define GS_TLS_QMAX (1024U * 1024U)
typedef struct { unsigned char name[16], hmac[32], aes[32]; int aes256, renew, renew13; } gs_tkey;   /* flags set by Goose */
typedef struct {
    int cert_pause;                                   /* variables in ssl_certificate */
    gs_tkey keys[GS_TLS_KEYS]; int nkeys;             /* ticket keys, [0] encrypts */
    X509 *st_cert[4]; unsigned char *st_der[4]; int st_len[4]; int nst;   /* OCSP staples per certificate */
#ifdef OPENSSL_IS_AWSLC
    char *curves;                                     /* explicit ssl_ecdh_curve / Curves / Groups for SNI switch */
    X509 *certs[4]; STACK_OF(X509) *chains[4]; int ncerts; /* context certificates and chains (AWS-LC lacks SSL_CERT_SET_NEXT) */
#endif
} gs_tls_ctx;

#ifdef SSL_OP_NO_TX_CERTIFICATE_COMPRESSION
#define GS_OP_COMPRESS (SSL_OP_NO_TX_CERTIFICATE_COMPRESSION | SSL_OP_NO_RX_CERTIFICATE_COMPRESSION)
#else
#define GS_OP_COMPRESS 0
#endif
#ifdef SSL_OP_NO_CLIENT_RENEGOTIATION
#define GS_OP_NO_CLIENT_RENEG SSL_OP_NO_CLIENT_RENEGOTIATION
#else
#define GS_OP_NO_CLIENT_RENEG 0
#endif
#ifdef SSL_OP_NO_ANTI_REPLAY
#define GS_OP_NO_ANTI_REPLAY SSL_OP_NO_ANTI_REPLAY
#else
#define GS_OP_NO_ANTI_REPLAY 0
#endif
static int gs_tls_conn_idx = -1, gs_tls_ctx_idx = -1;
static int gs_tls_errno;
/* removed session ids (the remove callback has no connection), queued for Goose: length byte + id */
static unsigned char *gs_tls_rm; static size_t gs_tls_rm_len, gs_tls_rm_cap;

static void gs_tls_conn_free(void *p, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp) {
    (void)p; (void)ad; (void)idx; (void)argl; (void)argp;
    gs_tls_conn *st = ptr;
    if (!st) return;
    OPENSSL_cleanse(st->tx_sec, sizeof st->tx_sec);
    OPENSSL_cleanse(st->rx_sec, sizeof st->rx_sec);
    OPENSSL_cleanse(st->q_hs_tx, sizeof st->q_hs_tx);
    OPENSSL_cleanse(st->q_hs_rx, sizeof st->q_hs_rx);
    free(st->q_tp);
    free(st->q_ctp);
    free(st->q_out);
#ifdef OPENSSL_IS_AWSLC
    free(st->ch_exts);
#endif
    if (st->sess && st->sess_len > 0) OPENSSL_cleanse(st->sess, (size_t)st->sess_len);
    free(st->sess);
    if (st->nq && st->nq_cap > 0) OPENSSL_cleanse(st->nq, st->nq_cap);
    free(st->nq);
    free(st);
}
static void gs_tls_ctx_free(void *p, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp) {
    (void)p; (void)ad; (void)idx; (void)argl; (void)argp;
    gs_tls_ctx *x = ptr;
    if (!x) return;
    for (int i = 0; i < x->nst; i++) { X509_free(x->st_cert[i]); free(x->st_der[i]); }
#ifdef OPENSSL_IS_AWSLC
    free(x->curves);
    for (int i = 0; i < x->ncerts; i++) {
        X509_free(x->certs[i]);
        if (x->chains[i]) sk_X509_pop_free(x->chains[i], X509_free);
    }
#endif
    OPENSSL_cleanse(x->keys, sizeof x->keys);
    free(x);
}
static void gs_tls_init(void) {
    if (gs_tls_conn_idx >= 0) return;
    gs_tls_conn_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, gs_tls_conn_free);
    gs_tls_ctx_idx = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, gs_tls_ctx_free);
}
static gs_tls_conn *gs_st(const SSL *s) { return SSL_get_ex_data(s, gs_tls_conn_idx); }
static gs_tls_ctx *gs_cx(const SSL_CTX *x) { return SSL_CTX_get_ex_data(x, gs_tls_ctx_idx); }
#define GS_CTX(h) ((SSL_CTX *)(uintptr_t)(h))
#define GS_SSL(h) ((SSL *)(uintptr_t)(h))

/* ---- errors: NGINX's " (SSL: error:...:reason[:data] ...)" suffix, then the queue is empty ---- */
void tls_errors(gs_rref out) {
    const char *data; int flags; unsigned long n; char buf[256];
    if (!ERR_peek_error()) return;
    gs_bld_append(out, " (SSL:", 6);
#ifdef OPENSSL_IS_AWSLC
    while ((n = ERR_peek_error_line_data(NULL, NULL, &data, &flags)) != 0) {
#else
    while ((n = ERR_peek_error_data(&data, &flags)) != 0) {
#endif
        ERR_error_string_n(n, buf, sizeof buf);
        gs_bld_append(out, " ", 1);
        gs_bld_append(out, buf, (int64_t)strlen(buf));
        if (data && (flags & ERR_TXT_STRING) && *data) { gs_bld_append(out, ":", 1); gs_bld_append(out, data, (int64_t)strlen(data)); }
        (void)ERR_get_error();
    }
    gs_bld_append(out, ")", 1);
}
/* ERR_GET_LIB/ERR_GET_REASON of the last queued error, packed lib << 32 | reason; 0 when none. */
gs_i64 tls_last_error(void) {
    unsigned long n = ERR_peek_last_error();
    return n ? ((gs_i64)ERR_GET_LIB(n) << 32) | (gs_i64)ERR_GET_REASON(n) : 0;
}
gs_i32 tls_has_error(void) { return ERR_peek_error() != 0; }
void tls_clear_errors(void) { ERR_clear_error(); }
gs_i32 tls_errno(void) { return gs_tls_errno; }

/* ---- callbacks ---- */
#ifdef OPENSSL_IS_AWSLC
static int gs_ch_cb(SSL *s, int *al, void *arg) {
    (void)arg;
    gs_tls_conn *st = gs_st(s);
    if (!st) return SSL_CLIENT_HELLO_SUCCESS;
    if (st->hello == 3) { *al = st->alert; return SSL_CLIENT_HELLO_ERROR; }
    return SSL_CLIENT_HELLO_SUCCESS;
}
static enum ssl_select_cert_result_t gs_select_cert_cb(const SSL_CLIENT_HELLO *ch) {
    gs_tls_conn *st = gs_st(ch->ssl);
    if (!st) return ssl_select_cert_success;
    if (st->hello == 0) {
        size_t sl = ch->session_id_len;
        if (sl > sizeof st->ch_sid) sl = sizeof st->ch_sid;
        if (sl > 0 && ch->session_id) memcpy(st->ch_sid, ch->session_id, sl);
        st->ch_sid_len = sl;
        size_t cl = ch->cipher_suites_len;
        if (cl > sizeof st->ch_ciphers) cl = sizeof st->ch_ciphers;
        cl &= ~(size_t)1;
        if (cl > 0 && ch->cipher_suites) memcpy(st->ch_ciphers, ch->cipher_suites, cl);
        st->ch_ciphers_len = cl;
        const uint8_t *gp = NULL; size_t gn = 0;
        st->ch_curves_n = 0;
        if (SSL_early_callback_ctx_extension_get(ch, 0x000a, &gp, &gn) && gn >= 2) {
            size_t list_len = ((size_t)gp[0] << 8) | gp[1];
            if (list_len > gn - 2) list_len = gn - 2;
            for (size_t off = 2; off + 1 < 2 + list_len && st->ch_curves_n < 32; off += 2) {
                st->ch_curves[st->ch_curves_n++] = (uint16_t)(((uint16_t)gp[off] << 8) | gp[off + 1]);
            }
        }
        free(st->ch_exts); st->ch_exts = NULL; st->ch_exts_len = 0;
        if (ch->extensions && ch->extensions_len > 0 && ch->extensions_len <= 65535) {
            st->ch_exts = malloc(ch->extensions_len);
            if (st->ch_exts) {
                memcpy(st->ch_exts, ch->extensions, ch->extensions_len);
                st->ch_exts_len = ch->extensions_len;
            }
        }
        st->hello = 1;
        return ssl_select_cert_retry;
    }
    if (st->hello == 3) return ssl_select_cert_error;
    free(st->ch_exts); st->ch_exts = NULL; st->ch_exts_len = 0;
    return ssl_select_cert_success;
}
#else
static int gs_ch_cb(SSL *s, int *al, void *arg) {
    (void)arg;
    gs_tls_conn *st = gs_st(s);
    if (!st) return SSL_CLIENT_HELLO_SUCCESS;
    if (st->hello == 0) { st->hello = 1; return SSL_CLIENT_HELLO_RETRY; }
    if (st->hello == 3) { *al = st->alert; return SSL_CLIENT_HELLO_ERROR; }
    return SSL_CLIENT_HELLO_SUCCESS;
}
#endif
static int gs_cert_cb(SSL *s, void *arg) {
    (void)arg;
    gs_tls_conn *st = gs_st(s);
    gs_tls_ctx *x = gs_cx(SSL_get_SSL_CTX(s));
    if (!st || !x || !x->cert_pause) return 1;
    if (st->certcb == 0) { st->certcb = 1; return -1; }
    return st->certcb == 2 ? 1 : 0;
}
static int gs_alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                      unsigned int inlen, void *arg) {
    (void)arg;
    gs_tls_conn *st = gs_st(s);
    if (!st || !st->alpn_on) return SSL_TLSEXT_ERR_NOACK;
    if (SSL_select_next_proto((unsigned char **)out, outlen, st->alpn, (unsigned)st->alpn_len, in, inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    return SSL_TLSEXT_ERR_OK;
}
static int gs_verify_cb(int ok, X509_STORE_CTX *x) { (void)ok; (void)x; return 1; }
static void gs_info_cb(const SSL *s, int where, int ret) {
    (void)ret;
    if ((where & SSL_CB_HANDSHAKE_START) && SSL_is_server((SSL *)s)) { gs_tls_conn *st = gs_st(s); if (st) st->starts++; }
}
static int gs_new_sess_cb(SSL *s, SSL_SESSION *sess) {
    gs_tls_conn *st = gs_st(s);
    if (!st) return 0;
    int len = i2d_SSL_SESSION(sess, NULL);
    unsigned int idl; const unsigned char *id = SSL_SESSION_get_id(sess, &idl);
    if (len <= 0 || idl > SSL_MAX_SSL_SESSION_ID_LENGTH || (size_t)len > GS_TLS_QMAX) return 0;
    size_t add = 1 + (size_t)idl + 4 + (size_t)len;
    if (add > GS_TLS_QMAX || st->nq_len > GS_TLS_QMAX - add) return 0;
    size_t need = st->nq_len + add;
    if (need > st->nq_cap) {
        size_t cap = st->nq_cap ? st->nq_cap : 4096;
        while (cap < need) cap *= 2;
        if (cap > GS_TLS_QMAX) cap = GS_TLS_QMAX;
        unsigned char *q = realloc(st->nq, cap);
        if (!q) return 0;
        st->nq = q; st->nq_cap = cap;
    }
    unsigned char *p = st->nq + st->nq_len;
    *p++ = (unsigned char)idl; memcpy(p, id, idl); p += idl;
    p[0] = (unsigned char)(len >> 24); p[1] = (unsigned char)(len >> 16); p[2] = (unsigned char)(len >> 8); p[3] = (unsigned char)len; p += 4;
    i2d_SSL_SESSION(sess, &p);
    st->nq_len = need;
    return 0;
}
static SSL_SESSION *gs_get_sess_cb(SSL *s, const unsigned char *id, int len, int *copy) {
    gs_tls_conn *st = gs_st(s);
    *copy = 0;
    if (!st || !st->sess || len < 0 || (unsigned)len != st->sid_len || memcmp(id, st->sid, (size_t)len) != 0) return NULL;
    const unsigned char *p = st->sess;
    return d2i_SSL_SESSION(NULL, &p, st->sess_len);
}
static void gs_rm_sess_cb(SSL_CTX *x, SSL_SESSION *sess) {
    (void)x;
    unsigned int len; const unsigned char *id = SSL_SESSION_get_id(sess, &len);
    if (len == 0 || len > SSL_MAX_SSL_SESSION_ID_LENGTH) return;
    if (1 + (size_t)len > GS_TLS_QMAX || gs_tls_rm_len > GS_TLS_QMAX - (1 + (size_t)len)) return;
    if (gs_tls_rm_len + 1 + len > gs_tls_rm_cap) {
        size_t cap = gs_tls_rm_cap ? gs_tls_rm_cap * 2 : 1024;
        if (cap < gs_tls_rm_len + 1 + len) cap = gs_tls_rm_len + 1 + len;
        if (cap > GS_TLS_QMAX) cap = GS_TLS_QMAX;
        unsigned char *p = realloc(gs_tls_rm, cap);
        if (!p) return;
        gs_tls_rm = p; gs_tls_rm_cap = cap;
    }
    gs_tls_rm[gs_tls_rm_len] = (unsigned char)len; memcpy(gs_tls_rm + gs_tls_rm_len + 1, id, len); gs_tls_rm_len += 1 + len;
}
#ifdef OPENSSL_IS_AWSLC
static int gs_ticket_cb(SSL *s, uint8_t *name, uint8_t *iv, EVP_CIPHER_CTX *ectx, HMAC_CTX *hctx, int enc) {
    gs_tls_conn *st = gs_st(s);
    gs_tls_ctx *x = gs_cx(st && st->sctx ? st->sctx : SSL_get_SSL_CTX(s));
    if (!x || x->nkeys == 0) return -1;
    int i = 0;
    if (!enc) { for (i = 0; i < x->nkeys; i++) if (memcmp(name, x->keys[i].name, 16) == 0) break; if (i == x->nkeys) return 0; }
    gs_tkey *k = &x->keys[i];
    const EVP_CIPHER *cipher = k->aes256 ? EVP_aes_256_cbc() : EVP_aes_128_cbc();
    int size = k->aes256 ? 32 : 16;
    if (enc) {
        if (RAND_bytes(iv, EVP_CIPHER_iv_length(cipher)) != 1) return -1;
        if (EVP_EncryptInit_ex(ectx, cipher, NULL, k->aes, iv) != 1) return -1;
        if (HMAC_Init_ex(hctx, k->hmac, size, EVP_sha256(), NULL) != 1) return -1;
        memcpy(name, k->name, 16);
        return 1;
    }
    if (HMAC_Init_ex(hctx, k->hmac, size, EVP_sha256(), NULL) != 1) return -1;
    if (EVP_DecryptInit_ex(ectx, cipher, NULL, k->aes, iv) != 1) return -1;
    return (SSL_version(s) == TLS1_3_VERSION ? k->renew13 : k->renew) ? 2 : 1;
}
#else
static int gs_ticket_cb(SSL *s, unsigned char *name, unsigned char *iv, EVP_CIPHER_CTX *ectx, EVP_MAC_CTX *hctx, int enc) {
    gs_tls_conn *st = gs_st(s);
    gs_tls_ctx *x = gs_cx(st && st->sctx ? st->sctx : SSL_get_SSL_CTX(s));
    if (!x || x->nkeys == 0) return -1;
    int i = 0;
    if (!enc) { for (i = 0; i < x->nkeys; i++) if (memcmp(name, x->keys[i].name, 16) == 0) break; if (i == x->nkeys) return 0; }
    gs_tkey *k = &x->keys[i];
    const EVP_CIPHER *cipher = k->aes256 ? EVP_aes_256_cbc() : EVP_aes_128_cbc();
    size_t size = k->aes256 ? 32 : 16;
    OSSL_PARAM params[2] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0), OSSL_PARAM_construct_end() };
    if (enc) {
        if (RAND_bytes(iv, EVP_CIPHER_iv_length(cipher)) != 1) return -1;
        if (EVP_EncryptInit_ex(ectx, cipher, NULL, k->aes, iv) != 1) return -1;
        if (EVP_MAC_init(hctx, k->hmac, size, params) != 1) return -1;
        memcpy(name, k->name, 16);
        return 1;
    }
    if (EVP_MAC_init(hctx, k->hmac, size, params) != 1) return -1;
    if (EVP_DecryptInit_ex(ectx, cipher, NULL, k->aes, iv) != 1) return -1;
    return (SSL_version(s) == TLS1_3_VERSION ? k->renew13 : k->renew) ? 2 : 1;
}
#endif
static int gs_status_cb(SSL *s, void *arg) {
    (void)arg;
    gs_tls_ctx *x = gs_cx(SSL_get_SSL_CTX(s));
    X509 *cert = SSL_get_certificate(s);
    if (!x || !cert) return SSL_TLSEXT_ERR_NOACK;
    for (int i = 0; i < x->nst; i++) {
        if (x->st_cert[i] != cert || !x->st_der[i]) continue;
        unsigned char *p = OPENSSL_malloc((size_t)x->st_len[i]);
        if (!p) return SSL_TLSEXT_ERR_NOACK;
        memcpy(p, x->st_der[i], (size_t)x->st_len[i]);
        if (SSL_set_tlsext_status_ocsp_resp(s, p, x->st_len[i]) != 1) { OPENSSL_free(p); return SSL_TLSEXT_ERR_NOACK; }
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}
static int gs_pw_asked;
static int gs_pass_cb(char *buf, int size, int rwflag, void *u) {
    sl_u8 *p = u;
    if (!rwflag) gs_pw_asked = 1;
    if (rwflag || !p || p->len < 0) return 0;
    int n = p->len > size ? size : (int)p->len;
    memcpy(buf, p->data, (size_t)n);
    return n;
}

#ifdef OPENSSL_IS_AWSLC
static int gs_q_push_out(gs_tls_conn *st, int level, const uint8_t *buf, size_t len) {
    if (!st) return 0;
    if (len == 0) return 1;
    if (len > GS_TLS_QMAX - 5 || st->q_outl > GS_TLS_QMAX - 5 - len) return 0;
    size_t need = st->q_outl + 5 + len;
    if (need > st->q_outc) {
        size_t cap = st->q_outc ? st->q_outc : 4096;
        while (cap < need) cap *= 2;
        if (cap > GS_TLS_QMAX) cap = GS_TLS_QMAX;
        unsigned char *p = realloc(st->q_out, cap);
        if (!p) return 0;
        st->q_out = p; st->q_outc = cap;
    }
    unsigned char *q = st->q_out + st->q_outl;
    q[0] = (unsigned char)level;
    q[1] = (unsigned char)(len >> 24); q[2] = (unsigned char)(len >> 16);
    q[3] = (unsigned char)(len >> 8); q[4] = (unsigned char)len;
    memcpy(q + 5, buf, len);
    st->q_outl = need;
    return 1;
}
static int gs_q_set_rx(SSL *s, enum ssl_encryption_level_t level, const SSL_CIPHER *cipher,
                       const uint8_t *secret, size_t secret_len) {
    gs_tls_conn *st = gs_st(s);
    if (!st || secret_len > 48) return 0;
    st->q_cipher = cipher;
    if (level == ssl_encryption_handshake) {
        memcpy(st->q_hs_rx, secret, secret_len); st->q_hs_rxl = (int)secret_len;
    } else if (level == ssl_encryption_application) {
        memcpy(st->rx_sec, secret, secret_len); st->rx_seclen = (int)secret_len;
    }
    return 1;
}
static int gs_q_set_tx(SSL *s, enum ssl_encryption_level_t level, const SSL_CIPHER *cipher,
                       const uint8_t *secret, size_t secret_len) {
    gs_tls_conn *st = gs_st(s);
    if (!st || secret_len > 48) return 0;
    st->q_cipher = cipher;
    if (level == ssl_encryption_handshake) {
        memcpy(st->q_hs_tx, secret, secret_len); st->q_hs_txl = (int)secret_len;
    } else if (level == ssl_encryption_application) {
        memcpy(st->tx_sec, secret, secret_len); st->tx_seclen = (int)secret_len;
    }
    return 1;
}
static int gs_q_add_hs(SSL *s, enum ssl_encryption_level_t level, const uint8_t *data, size_t len) {
    gs_tls_conn *st = gs_st(s);
    if (!st) return 0;
    return gs_q_push_out(st, (int)level, data, len);
}
static int gs_q_flush(SSL *s) { (void)s; return 1; }
static int gs_q_alert(SSL *s, enum ssl_encryption_level_t level, uint8_t alert) {
    gs_tls_conn *st = gs_st(s);
    if (!st) return 0;
    st->q_alert = alert;
    st->q_alert_lvl = (int)level;
    return 1;
}
static const SSL_QUIC_METHOD gs_quic_method = {
    gs_q_set_rx, gs_q_set_tx, gs_q_add_hs, gs_q_flush, gs_q_alert
};
#else
static int gs_hex2bin(const char *h, unsigned char *out, int max) {
    int n = 0;
    while (h[0] && h[1] && n < max) {
        unsigned v = 0;
        for (int i = 0; i < 2; i++) {
            char c = h[i];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
            else return -1;
        }
        out[n++] = (unsigned char)v;
        h += 2;
    }
    return h[0] ? -1 : n;
}
static void gs_keylog_cb(const SSL *s, const char *line) {
    gs_tls_conn *st = gs_st(s);
    if (!st || !st->is_quic) return;
    if (strncmp(line, "SERVER_TRAFFIC_SECRET_0 ", 24) == 0) {
        const char *sp = strchr(line + 24, ' ');
        if (sp) {
            int n = gs_hex2bin(sp + 1, st->tx_sec, 48);
            if (n == 32 || n == 48) { st->tx_seclen = n; st->q_wlevel = 3; }
        }
    } else if (strncmp(line, "CLIENT_TRAFFIC_SECRET_0 ", 24) == 0) {
        const char *sp = strchr(line + 24, ' ');
        if (sp) {
            int n = gs_hex2bin(sp + 1, st->rx_sec, 48);
            if (n == 32 || n == 48) { st->rx_seclen = n; }
        }
    } else if (strncmp(line, "SERVER_HANDSHAKE_TRAFFIC_SECRET ", 32) == 0) {
        const char *sp = strchr(line + 32, ' ');
        if (sp) {
            int n = gs_hex2bin(sp + 1, st->q_hs_tx, 48);
            if (n == 32 || n == 48) { st->q_hs_txl = n; st->q_wlevel = 2; }
        }
    } else if (strncmp(line, "CLIENT_HANDSHAKE_TRAFFIC_SECRET ", 32) == 0) {
        const char *sp = strchr(line + 32, ' ');
        if (sp) {
            int n = gs_hex2bin(sp + 1, st->q_hs_rx, 48);
            if (n == 32 || n == 48) st->q_hs_rxl = n;
        }
    }
}
static int gs_qtp_add_cb(SSL *s, unsigned int ext_type, unsigned int ctx,
                         const unsigned char **out, size_t *outlen,
                         X509 *x, size_t chainidx, int *al, void *arg) {
    (void)ext_type; (void)ctx; (void)x; (void)chainidx; (void)al; (void)arg;
    gs_tls_conn *st = gs_st(s);
    if (!st || !st->is_quic) return 0;
    *out = st->q_tp;
    *outlen = st->q_tpl;
    return 1;
}
static int gs_qtp_parse_cb(SSL *s, unsigned int ext_type, unsigned int ctx,
                           const unsigned char *in, size_t inlen,
                           X509 *x, size_t chainidx, int *al, void *arg) {
    (void)ext_type; (void)ctx; (void)x; (void)chainidx; (void)arg;
    gs_tls_conn *st = gs_st(s);
    if (!st || !st->is_quic) return 1;
    if (inlen > 65536) { *al = SSL_AD_DECODE_ERROR; return 0; }
    free(st->q_ctp); st->q_ctp = NULL; st->q_ctpl = 0;
    if (inlen > 0) {
        st->q_ctp = malloc(inlen);
        if (!st->q_ctp) { *al = SSL_AD_INTERNAL_ERROR; return 0; }
        memcpy(st->q_ctp, in, inlen);
        st->q_ctpl = inlen;
    }
    return 1;
}
static void gs_qmsg_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *s, void *arg) {
    (void)version; (void)arg;
    if (!write_p) return;
    gs_tls_conn *st = gs_st(s);
    if (!st || !st->is_quic) return;
    if (content_type == SSL3_RT_HANDSHAKE && len > 0) {
        if (len > GS_TLS_QMAX - 5 || st->q_outl > GS_TLS_QMAX - 5 - len) return;
        size_t need = st->q_outl + 5 + len;
        if (need > st->q_outc) {
            size_t cap = st->q_outc ? st->q_outc : 4096;
            while (cap < need) cap *= 2;
            if (cap > GS_TLS_QMAX) cap = GS_TLS_QMAX;
            unsigned char *p = realloc(st->q_out, cap);
            if (!p) return;
            st->q_out = p; st->q_outc = cap;
        }
        unsigned char *q = st->q_out + st->q_outl;
        q[0] = (unsigned char)st->q_wlevel;
        q[1] = (unsigned char)(len >> 24); q[2] = (unsigned char)(len >> 16);
        q[3] = (unsigned char)(len >> 8); q[4] = (unsigned char)len;
        memcpy(q + 5, buf, len);
        st->q_outl = need;
    } else if (content_type == SSL3_RT_ALERT && len >= 2) {
        st->q_alert = ((const unsigned char *)buf)[1];
        st->q_alert_lvl = st->q_wlevel;
    }
}
#endif

/* ---- contexts ---- */
/* ngx_ssl_create: a context with NGINX's options; protocols: NGX_SSL_* bits (SSLv2 2, SSLv3 4, TLSv1 8, TLSv1.1 16,
   TLSv1.2 32, TLSv1.3 64). server: install the pause/answer callbacks. */
gs_u64 tls_ctx_new(gs_i64 protocols, gs_i32 server) {
    gs_tls_init();
    SSL_CTX *x = SSL_CTX_new(TLS_method());
    if (!x) return 0;
    gs_tls_ctx *cx = calloc(1, sizeof *cx);
    if (!cx || !SSL_CTX_set_ex_data(x, gs_tls_ctx_idx, cx)) { free(cx); SSL_CTX_free(x); return 0; }
    SSL_CTX_set_options(x, SSL_OP_SINGLE_DH_USE);
    SSL_CTX_clear_options(x, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2 | SSL_OP_NO_TLSv1_3);
    if (!(protocols & 2)) SSL_CTX_set_options(x, SSL_OP_NO_SSLv2);
    if (!(protocols & 4)) SSL_CTX_set_options(x, SSL_OP_NO_SSLv3);
    if (!(protocols & 8)) SSL_CTX_set_options(x, SSL_OP_NO_TLSv1);
    if (!(protocols & 16)) SSL_CTX_set_options(x, SSL_OP_NO_TLSv1_1);
    if (!(protocols & 32)) SSL_CTX_set_options(x, SSL_OP_NO_TLSv1_2);
    if (!(protocols & 64)) SSL_CTX_set_options(x, SSL_OP_NO_TLSv1_3);
#ifdef OPENSSL_IS_AWSLC
    uint16_t min_v = (protocols & 8) ? TLS1_VERSION : (protocols & 16) ? TLS1_1_VERSION : (protocols & 32) ? TLS1_2_VERSION : TLS1_3_VERSION;
    SSL_CTX_set_min_proto_version(x, min_v);
#else
    SSL_CTX_set_min_proto_version(x, 0);
#endif
    SSL_CTX_set_max_proto_version(x, TLS1_3_VERSION);
    SSL_CTX_set_options(x, SSL_OP_NO_COMPRESSION | GS_OP_COMPRESS | GS_OP_NO_ANTI_REPLAY | GS_OP_NO_CLIENT_RENEG | SSL_OP_IGNORE_UNEXPECTED_EOF);
    SSL_CTX_set_mode(x, SSL_MODE_NO_AUTO_CHAIN | SSL_MODE_ENABLE_PARTIAL_WRITE
                        | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_read_ahead(x, 1);
    SSL_CTX_set_info_callback(x, gs_info_cb);
    if (server) {
        SSL_CTX_set_client_hello_cb(x, gs_ch_cb, NULL);
#ifdef OPENSSL_IS_AWSLC
        SSL_CTX_set_select_certificate_cb(x, gs_select_cert_cb);
#endif
        SSL_CTX_set_alpn_select_cb(x, gs_alpn_cb, NULL);
        SSL_CTX_set_cert_cb(x, gs_cert_cb, NULL);
#ifndef OPENSSL_IS_AWSLC
        SSL_CTX_set_keylog_callback(x, gs_keylog_cb);
        SSL_CTX_add_custom_ext(x, 0x39, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS,
                               gs_qtp_add_cb, NULL, NULL, gs_qtp_parse_cb, NULL);
#endif
    }
    return (gs_u64)(uintptr_t)x;
}
void tls_ctx_free(gs_u64 x) { if (x) SSL_CTX_free(GS_CTX(x)); }
gs_i32 tls_ctx_ciphers(gs_u64 x, sl_u8 list, gs_i32 prefer) {
    char b[4096];
    if (gs_cpath(list, b, sizeof b)) return 0;
    if (SSL_CTX_set_cipher_list(GS_CTX(x), b) == 0) return 0;
    if (prefer) SSL_CTX_set_options(GS_CTX(x), SSL_OP_CIPHER_SERVER_PREFERENCE);
    return 1;
}
void tls_ctx_options(gs_u64 x, gs_u64 set, gs_u64 clear) {
#ifdef OPENSSL_IS_AWSLC
    SSL_CTX_clear_options(GS_CTX(x), (uint32_t)clear);
    SSL_CTX_set_options(GS_CTX(x), (uint32_t)set);
#else
    SSL_CTX_clear_options(GS_CTX(x), (uint64_t)clear);
    SSL_CTX_set_options(GS_CTX(x), (uint64_t)set);
#endif
}
gs_u64 tls_op_no_ticket(void) { return SSL_OP_NO_TICKET; }
gs_u64 tls_op_compress(void) { return GS_OP_COMPRESS; }
void tls_ctx_cert_pause(gs_u64 x, gs_i32 on) { gs_tls_ctx *cx = gs_cx(GS_CTX(x)); if (cx) cx->cert_pause = on; }
gs_i32 tls_ctx_ecdh_curve(gs_u64 x, sl_u8 name) {
    char b[1024];
    if (gs_cpath(name, b, sizeof b)) return 0;
    if (strcmp(b, "auto") == 0) return 1;
    if (SSL_CTX_set1_curves_list(GS_CTX(x), b) != 1) return 0;
#ifdef OPENSSL_IS_AWSLC
    gs_tls_ctx *cx = gs_cx(GS_CTX(x));
    if (cx) {
        char *dup = strdup(b);
        if (dup) { free(cx->curves); cx->curves = dup; }
    }
#endif
    return 1;
}
/* ssl_dhparam file: 1 ok, 0 BIO_new_file() failed, -1 PEM_read_bio_Parameters() failed, -2 SSL_CTX_set0_tmp_dh_pkey() failed */
gs_i32 tls_ctx_dhparam(gs_u64 x, sl_u8 path) {
    char b[4096];
    if (gs_cpath(path, b, sizeof b)) return 0;
    BIO *bio = BIO_new_file(b, "r");
    if (!bio) return 0;
#ifdef OPENSSL_IS_AWSLC
    DH *dh = PEM_read_bio_DHparams(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!dh) return -1;
    int ok = SSL_CTX_set_tmp_dh(GS_CTX(x), dh) == 1;
    DH_free(dh);
    return ok ? 1 : -2;
#else
    EVP_PKEY *dh = PEM_read_bio_Parameters(bio, NULL);
    BIO_free(bio);
    if (!dh) return -1;
    if (SSL_CTX_set0_tmp_dh_pkey(GS_CTX(x), dh) != 1) { EVP_PKEY_free(dh); return -2; }
    return 1;
#endif
}
/* ssl_conf_command: an SSL_CONF_CTX over the context (0 on failure), the value type of a command (2 file, 3 dir),
   one command (1 ok), finish (1 ok; frees the SSL_CONF_CTX in every case). */
#ifdef OPENSSL_IS_AWSLC
typedef struct { SSL_CTX *ctx; } gs_awslc_conf;
static uint16_t gs_parse_proto(const char *v) {
    if (strcmp(v, "None") == 0) return 0;
    if (strcmp(v, "TLSv1") == 0 || strcmp(v, "TLSv1.0") == 0) return TLS1_VERSION;
    if (strcmp(v, "TLSv1.1") == 0) return TLS1_1_VERSION;
    if (strcmp(v, "TLSv1.2") == 0) return TLS1_2_VERSION;
    if (strcmp(v, "TLSv1.3") == 0) return TLS1_3_VERSION;
    return 0xffff;
}
gs_u64 tls_conf_begin(gs_u64 x) {
    gs_awslc_conf *cc = calloc(1, sizeof *cc);
    if (!cc) return 0;
    cc->ctx = GS_CTX(x);
    return (gs_u64)(uintptr_t)cc;
}
gs_i32 tls_conf_type(gs_u64 cc, sl_u8 key) {
    (void)cc;
    char k[1024];
    if (gs_cpath(key, k, sizeof k)) return 0;
    if (strcmp(k, "Certificate") == 0 || strcmp(k, "PrivateKey") == 0 ||
        strcmp(k, "VerifyCAFile") == 0 ||
        strcmp(k, "RequestCAFile") == 0 || strcmp(k, "ClientCAFile") == 0) return 2;
    if (strcmp(k, "VerifyCAPath") == 0) return 3;
    return 1;
}
gs_i32 tls_conf_cmd(gs_u64 cc, sl_u8 key, sl_u8 value) {
    gs_awslc_conf *c = (gs_awslc_conf *)(uintptr_t)cc;
    char k[1024], v[4096];
    if (!c || !c->ctx || gs_cpath(key, k, sizeof k)) return 0;
    if (value.len == 0) v[0] = 0; else if (gs_cpath(value, v, sizeof v)) return 0;
    if (strcmp(k, "Certificate") == 0) return SSL_CTX_use_certificate_chain_file(c->ctx, v) == 1;
    if (strcmp(k, "PrivateKey") == 0) return SSL_CTX_use_PrivateKey_file(c->ctx, v, SSL_FILETYPE_PEM) == 1;
    if (strcmp(k, "VerifyCAFile") == 0) return SSL_CTX_load_verify_locations(c->ctx, v, NULL) == 1;
    if (strcmp(k, "VerifyCAPath") == 0) return SSL_CTX_load_verify_locations(c->ctx, NULL, v) == 1;
    if (strcmp(k, "RequestCAFile") == 0 || strcmp(k, "ClientCAFile") == 0) {
        STACK_OF(X509_NAME) *list = SSL_load_client_CA_file(v);
        if (!list) return 0;
        SSL_CTX_set_client_CA_list(c->ctx, list);
        return 1;
    }
    if (strcmp(k, "CipherString") == 0) return SSL_CTX_set_cipher_list(c->ctx, v) == 1;
    if (strcmp(k, "Ciphersuites") == 0) return SSL_CTX_set_ciphersuites(c->ctx, v) == 1;
    if (strcmp(k, "Curves") == 0 || strcmp(k, "Groups") == 0) {
        if (SSL_CTX_set1_curves_list(c->ctx, v) != 1) return 0;
        gs_tls_ctx *cx = gs_cx(c->ctx);
        if (cx) {
            char *dup = strdup(v);
            if (dup) { free(cx->curves); cx->curves = dup; }
        }
        return 1;
    }
    if (strcmp(k, "SignatureAlgorithms") == 0)
        return SSL_CTX_set1_sigalgs_list(c->ctx, v) == 1;
    if (strcmp(k, "MinProtocol") == 0) {
        uint16_t pv = gs_parse_proto(v);
        return pv != 0xffff && SSL_CTX_set_min_proto_version(c->ctx, pv) == 1;
    }
    if (strcmp(k, "MaxProtocol") == 0) {
        uint16_t pv = gs_parse_proto(v);
        return pv != 0xffff && SSL_CTX_set_max_proto_version(c->ctx, pv) == 1;
    }
    if (strcmp(k, "Options") == 0) {
        char *p = v;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == ',') p++;
            if (!*p) break;
            int neg = 0;
            if (*p == '-') { neg = 1; p++; } else if (*p == '+') { p++; }
            char *s = p;
            while (*p && *p != ' ' && *p != '\t' && *p != ',') p++;
            char save = *p; *p = 0;
            if (strcmp(s, "SessionTicket") == 0) {
                if (neg) SSL_CTX_set_options(c->ctx, SSL_OP_NO_TICKET);
                else SSL_CTX_clear_options(c->ctx, SSL_OP_NO_TICKET);
            } else if (strcmp(s, "ServerPreference") == 0) {
                if (neg) SSL_CTX_clear_options(c->ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
                else SSL_CTX_set_options(c->ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
            } else if (strcmp(s, "Compression") == 0) {
                if (neg) SSL_CTX_set_options(c->ctx, SSL_OP_NO_COMPRESSION);
                else SSL_CTX_clear_options(c->ctx, SSL_OP_NO_COMPRESSION);
            } else if (strcmp(s, "Bugs") == 0) {
                if (neg) SSL_CTX_clear_options(c->ctx, SSL_OP_ALL);
                else SSL_CTX_set_options(c->ctx, SSL_OP_ALL);
            } else if (strcmp(s, "KTLS") == 0 || strcmp(s, "PrioritizeChaCha") == 0 ||
                       strcmp(s, "MiddleboxCompat") == 0 || strcmp(s, "AntiReplay") == 0) {
                /* accepted no-op under AWS-LC */
            } else {
                *p = save;
                return 0;
            }
            *p = save;
        }
        return 1;
    }
    return 0;
}
gs_i32 tls_conf_finish(gs_u64 cc, gs_i32 finish) {
    (void)finish;
    free((gs_awslc_conf *)(uintptr_t)cc);
    return 1;
}
#else
gs_u64 tls_conf_begin(gs_u64 x) {
    SSL_CONF_CTX *cc = SSL_CONF_CTX_new();
    if (!cc) return 0;
    SSL_CONF_CTX_set_flags(cc, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER | SSL_CONF_FLAG_CLIENT | SSL_CONF_FLAG_CERTIFICATE
                               | SSL_CONF_FLAG_SHOW_ERRORS);
    SSL_CONF_CTX_set_ssl_ctx(cc, GS_CTX(x));
    return (gs_u64)(uintptr_t)cc;
}
gs_i32 tls_conf_type(gs_u64 cc, sl_u8 key) {
    char k[1024];
    if (gs_cpath(key, k, sizeof k)) return 0;
    return SSL_CONF_cmd_value_type((SSL_CONF_CTX *)(uintptr_t)cc, k);
}
gs_i32 tls_conf_cmd(gs_u64 cc, sl_u8 key, sl_u8 value) {
    char k[1024], v[4096];
    if (gs_cpath(key, k, sizeof k)) return 0;
    if (value.len == 0) v[0] = 0; else if (gs_cpath(value, v, sizeof v)) return 0;
    return SSL_CONF_cmd((SSL_CONF_CTX *)(uintptr_t)cc, k, v) > 0;
}
gs_i32 tls_conf_finish(gs_u64 cc, gs_i32 finish) {
    SSL_CONF_CTX *c = (SSL_CONF_CTX *)(uintptr_t)cc;
    int r = finish ? SSL_CONF_CTX_finish(c) : 1;
    SSL_CONF_CTX_free(c);
    return r == 1;
}
#endif
void tls_ctx_timeout(gs_u64 x, gs_i64 secs) {
    SSL_CTX_set_timeout(GS_CTX(x), (long)secs);
#ifdef OPENSSL_IS_AWSLC
    uint32_t t = secs < 0 ? 0U : (secs > (gs_i64)UINT32_MAX ? UINT32_MAX : (uint32_t)secs);
    SSL_CTX_set_session_psk_dhe_timeout(GS_CTX(x), t);
#endif
}
/* session cache mode as ngx_ssl_session_cache sets it: 0 off, 1 none, 2 builtin (size, -1 default), 3 shared only,
   4 builtin and shared. shared: the new/get/remove callbacks stage sessions for Goose. */
void tls_ctx_session_cache(gs_u64 x, gs_i32 mode, gs_i64 size) {
    SSL_CTX *c = GS_CTX(x);
    if (mode == 0) { SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF); return; }
    if (mode == 1) {
        SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_AUTO_CLEAR | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_cache_size(c, 1);
        return;
    }
    SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_SERVER | (mode == 3 ? SSL_SESS_CACHE_NO_INTERNAL : 0));
    if ((mode == 2 || mode == 4) && size >= 0) SSL_CTX_sess_set_cache_size(c, (long)size);
    if (mode >= 3) {
        SSL_CTX_sess_set_new_cb(c, gs_new_sess_cb);
        SSL_CTX_sess_set_get_cb(c, gs_get_sess_cb);
        SSL_CTX_sess_set_remove_cb(c, gs_rm_sess_cb);
    }
}
/* client side: SSL_SESS_CACHE_CLIENT without the internal store, new sessions staged on the connection */
void tls_ctx_client_sessions(gs_u64 x) {
    SSL_CTX_set_session_cache_mode(GS_CTX(x), SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(GS_CTX(x), gs_new_sess_cb);
}
/* ngx_ssl_session_id_context: SHA-1 over the context name, the certificates (or their configured names when they
   are loaded per connection) and the client CA names. names: NUL-separated. */
gs_i32 tls_ctx_sid_ctx(gs_u64 x, sl_u8 name, sl_u8 names) {
    SSL_CTX *c = GS_CTX(x);
    unsigned char buf[EVP_MAX_MD_SIZE]; unsigned int len;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md || !EVP_DigestInit_ex(md, EVP_sha1(), NULL) || !EVP_DigestUpdate(md, name.data, (size_t)name.len)) { EVP_MD_CTX_free(md); return 0; }
    int ncerts = 0;
#ifdef OPENSSL_IS_AWSLC
    {
        gs_tls_ctx *cx = gs_cx(c);
        if (cx && cx->ncerts > 0) {
            for (int i = 0; i < cx->ncerts; i++) {
                if (!X509_digest(cx->certs[i], EVP_sha1(), buf, &len) || !EVP_DigestUpdate(md, buf, len)) { EVP_MD_CTX_free(md); return 0; }
                ncerts++;
            }
        } else {
            X509 *cert = SSL_CTX_get0_certificate(c);
            if (cert) {
                if (!X509_digest(cert, EVP_sha1(), buf, &len) || !EVP_DigestUpdate(md, buf, len)) { EVP_MD_CTX_free(md); return 0; }
                ncerts = 1;
            }
        }
    }
#else
    for (int r = SSL_CTX_set_current_cert(c, SSL_CERT_SET_FIRST); r == 1; r = SSL_CTX_set_current_cert(c, SSL_CERT_SET_NEXT)) {
        X509 *cert = SSL_CTX_get0_certificate(c);
        if (!cert) continue;
        if (!X509_digest(cert, EVP_sha1(), buf, &len) || !EVP_DigestUpdate(md, buf, len)) { EVP_MD_CTX_free(md); return 0; }
        ncerts++;
    }
#endif
    if (ncerts == 0 && names.len > 0) {
        int64_t s = 0;
        for (int64_t i = 0; i <= names.len; i++) {
            if (i == names.len || names.data[i] == 0) { EVP_DigestUpdate(md, names.data + s, (size_t)(i - s)); s = i + 1; }
        }
    }
    STACK_OF(X509_NAME) *list = SSL_CTX_get_client_CA_list(c);
    for (int i = 0; list && i < sk_X509_NAME_num(list); i++) {
        if (!X509_NAME_digest(sk_X509_NAME_value(list, i), EVP_sha1(), buf, &len) || !EVP_DigestUpdate(md, buf, len)) { EVP_MD_CTX_free(md); return 0; }
    }
    int ok = EVP_DigestFinal_ex(md, buf, &len);
    EVP_MD_CTX_free(md);
    return ok && SSL_CTX_set_session_id_context(c, buf, len) == 1;
}
/* ticket keys: n keys laid out as name16|hmac32|aes32|cipher (1: AES-128-CBC with a 16-byte HMAC key, 2: AES-256-CBC
   with 32)|renew under TLSv1.2|renew under TLSv1.3 (83 bytes each, the flags decided by Goose);
   installs the key callback. */
void tls_ctx_ticket_keys(gs_u64 x, sl_u8 blob) {
    gs_tls_ctx *cx = gs_cx(GS_CTX(x));
    if (!cx) return;
    int n = blob.len > 0 ? (int)(blob.len / 83) : 0;
    if (n > GS_TLS_KEYS) n = GS_TLS_KEYS;
    for (int i = 0; i < n; i++) {
        const unsigned char *p = blob.data + 83 * i;
        memcpy(cx->keys[i].name, p, 16); memcpy(cx->keys[i].hmac, p + 16, 32); memcpy(cx->keys[i].aes, p + 48, 32);
        cx->keys[i].aes256 = p[80] == 2; cx->keys[i].renew = p[81]; cx->keys[i].renew13 = p[82];
    }
    if (n < GS_TLS_KEYS) OPENSSL_cleanse(&cx->keys[n], sizeof(gs_tkey) * (size_t)(GS_TLS_KEYS - n));
#ifdef OPENSSL_IS_AWSLC
    if (cx->nkeys == 0 && n > 0) SSL_CTX_set_tlsext_ticket_key_cb(GS_CTX(x), gs_ticket_cb);
#else
    if (cx->nkeys == 0 && n > 0) SSL_CTX_set_tlsext_ticket_key_evp_cb(GS_CTX(x), gs_ticket_cb);
#endif
    cx->nkeys = n;
}
gs_i32 tls_rand(sl_u8 out) {
    if (!out.data || out.len <= 0 || out.len > 0x7fffffff) return 0;
    return RAND_bytes(out.data, (int)out.len) == 1 ? 1 : 0;
}
void tls_cleanse(sl_u8 b) {
    if (b.data && b.len > 0) OPENSSL_cleanse(b.data, (size_t)b.len);
}
gs_i32 tls_ct_eq(sl_u8 a, sl_u8 b) {
    if (a.len != b.len || a.len < 0) return 0;
    if (a.len == 0) return 1;
    return CRYPTO_memcmp(a.data, b.data, (size_t)a.len) == 0 ? 1 : 0;
}

/* ---- certificates and keys ---- */
/* A BIO over "data:..." text or a file; err: the failing call. */
static BIO *gs_bio(sl_u8 spec, const char **err) {
    char b[4096];
    if (spec.len > 5 && memcmp(spec.data, "data:", 5) == 0) {
        BIO *bio = BIO_new_mem_buf(spec.data + 5, (int)(spec.len - 5));
        if (!bio) *err = "BIO_new_mem_buf() failed";
        return bio;
    }
    if (gs_cpath(spec, b, sizeof b)) { *err = "BIO_new_file() failed"; return NULL; }
    BIO *bio = BIO_new_file(b, "r");
    if (!bio) *err = "BIO_new_file() failed";
    return bio;
}
static void gs_err(gs_rref err, const char *s) { gs_bld_append(err, s, (int64_t)strlen(s)); }
/* Certificate chain (STACK_OF(X509)*) from a file or data:; ca: every certificate is a CA (ngx_ssl_cache_ca_create)
   else the first is the leaf (ngx_ssl_cache_cert_create). 0 with the failing call in err. */
gs_u64 tls_chain_load(sl_u8 spec, gs_i32 ca, gs_rref err) {
    const char *e = NULL;
    STACK_OF(X509) *chain = sk_X509_new_null();
    if (!chain) { gs_err(err, "sk_X509_new_null() failed"); return 0; }
    BIO *bio = gs_bio(spec, &e);
    if (!bio) { gs_err(err, e); sk_X509_free(chain); return 0; }
    if (!ca) {
        X509 *x = PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL);
        if (!x) { gs_err(err, "PEM_read_bio_X509_AUX() failed"); BIO_free(bio); sk_X509_free(chain); return 0; }
        sk_X509_push(chain, x);
    }
    for (;;) {
        X509 *x = ca ? PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL) : PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (!x) {
            unsigned long n = ERR_peek_last_error();
            if (ERR_GET_LIB(n) == ERR_LIB_PEM && ERR_GET_REASON(n) == PEM_R_NO_START_LINE && (!ca || sk_X509_num(chain) > 0)) {
                ERR_clear_error(); break;
            }
            gs_err(err, ca ? "PEM_read_bio_X509_AUX() failed" : "PEM_read_bio_X509() failed");
            BIO_free(bio); sk_X509_pop_free(chain, X509_free); return 0;
        }
        sk_X509_push(chain, x);
    }
    BIO_free(bio);
    return (gs_u64)(uintptr_t)chain;
}
void tls_chain_free(gs_u64 h) { if (h) sk_X509_pop_free((STACK_OF(X509) *)(uintptr_t)h, X509_free); }
/* Private key from a file, data:, engine:name:id or store:uri with one password (havepw 0: an encrypted key
   fails; Goose tries the ssl_password_file entries in turn). *encrypted: a password was asked for. 0 with the
   failing call in err. */
gs_u64 tls_pkey_load(sl_u8 spec, sl_u8 password, gs_i32 havepw, gs_i32 *encrypted, gs_rref err) {
    const char *e = NULL;
    *encrypted = 0;
    gs_pw_asked = 0;
    sl_u8 pw = { 0 }; pw.len = -1;
    if (havepw) pw = password;
    if (spec.len > 7 && memcmp(spec.data, "engine:", 7) == 0) { gs_err(err, "loading \"engine:...\" certificate keys is not supported"); return 0; }
    if (spec.len > 6 && memcmp(spec.data, "store:", 6) == 0) {
#ifdef OPENSSL_IS_AWSLC
        gs_err(err, "loading \"store:...\" certificate keys is not supported");
        return 0;
#else
        char uri[4096];
        sl_u8 u = { spec.data + 6, spec.len - 6 };
        if (gs_cpath(u, uri, sizeof uri)) { gs_err(err, "OSSL_STORE_open() failed"); return 0; }
        UI_METHOD *m = havepw ? UI_UTIL_wrap_read_pem_callback(gs_pass_cb, 0) : NULL;
        OSSL_STORE_CTX *store = OSSL_STORE_open(uri, m, havepw ? &pw : NULL, NULL, NULL);
        if (!store) { gs_err(err, "OSSL_STORE_open() failed"); if (m) UI_destroy_method(m); return 0; }
        EVP_PKEY *pk = NULL;
        while (!pk && !OSSL_STORE_eof(store)) {
            OSSL_STORE_INFO *info = OSSL_STORE_load(store);
            if (!info) continue;
            if (OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY) pk = OSSL_STORE_INFO_get1_PKEY(info);
            OSSL_STORE_INFO_free(info);
        }
        OSSL_STORE_close(store);
        if (m) UI_destroy_method(m);
        if (!pk) { gs_err(err, "OSSL_STORE_load() failed"); return 0; }
        *encrypted = gs_pw_asked;
        return (gs_u64)(uintptr_t)pk;
#endif
    }
    BIO *bio = gs_bio(spec, &e);
    if (!bio) { gs_err(err, e); return 0; }
    EVP_PKEY *pk = PEM_read_bio_PrivateKey(bio, NULL, gs_pass_cb, &pw);
    BIO_free(bio);
    *encrypted = gs_pw_asked;
    if (!pk) gs_err(err, "PEM_read_bio_PrivateKey() failed");
    return (gs_u64)(uintptr_t)pk;
}
void tls_pkey_free(gs_u64 h) { if (h) EVP_PKEY_free((EVP_PKEY *)(uintptr_t)h); }
/* Use a loaded chain and key on a context (conn 0) or a connection: 1 ok; 0 SSL_*use_certificate failed;
   -1 set0_chain failed; -2 use_PrivateKey failed; -3 key mismatch (X509_R_KEY_VALUES_MISMATCH). */
gs_i32 tls_use_cert(gs_u64 x, gs_u64 conn, gs_u64 chain, gs_u64 pkey) {
    if (!chain || !pkey || (!conn && !x)) return 0;
    STACK_OF(X509) *ch = (STACK_OF(X509) *)(uintptr_t)chain;
    int n = sk_X509_num(ch);
    if (n <= 0) return 0;
    X509 *leaf = sk_X509_value(ch, 0);
    STACK_OF(X509) *rest = sk_X509_new_null();
    if (!rest) return -1;
    for (int i = 1; i < n; i++) { X509 *c = sk_X509_value(ch, i); X509_up_ref(c); sk_X509_push(rest, c); }
    if (conn) {
        if (SSL_use_certificate(GS_SSL(conn), leaf) == 0) { sk_X509_pop_free(rest, X509_free); return 0; }
        if (SSL_set0_chain(GS_SSL(conn), rest) == 0) { sk_X509_pop_free(rest, X509_free); return -1; }
        if (SSL_use_PrivateKey(GS_SSL(conn), (EVP_PKEY *)(uintptr_t)pkey) == 0) goto keyfail;
        return 1;
    }
    if (SSL_CTX_use_certificate(GS_CTX(x), leaf) == 0) { sk_X509_pop_free(rest, X509_free); return 0; }
    if (SSL_CTX_set0_chain(GS_CTX(x), rest) == 0) { sk_X509_pop_free(rest, X509_free); return -1; }
    if (SSL_CTX_use_PrivateKey(GS_CTX(x), (EVP_PKEY *)(uintptr_t)pkey) == 0) goto keyfail;
#ifdef OPENSSL_IS_AWSLC
    {
        gs_tls_ctx *cx = gs_cx(GS_CTX(x));
        if (cx && cx->ncerts < 4) {
            X509_up_ref(leaf);
            cx->certs[cx->ncerts] = leaf;
            STACK_OF(X509) *copy = sk_X509_new_null();
            if (copy) {
                for (int i = 1; i < n; i++) { X509 *ci = sk_X509_value(ch, i); X509_up_ref(ci); sk_X509_push(copy, ci); }
            }
            cx->chains[cx->ncerts] = copy;
            cx->ncerts++;
        }
    }
#endif
    return 1;
keyfail:;
    unsigned long e = ERR_peek_last_error();
    return ERR_GET_LIB(e) == ERR_LIB_X509 && ERR_GET_REASON(e) == X509_R_KEY_VALUES_MISMATCH ? -3 : -2;
}
/* The leaf certificate of a chain (borrowed X509*), to name staples and OCSP requests. */
gs_u64 tls_chain_leaf(gs_u64 chain) {
    STACK_OF(X509) *ch = (STACK_OF(X509) *)(uintptr_t)chain;
    return sk_X509_num(ch) > 0 ? (gs_u64)(uintptr_t)sk_X509_value(ch, 0) : 0;
}
/* ssl_client_certificate / ssl_trusted_certificate (ca: also the client CA list) and ssl_verify_depth:
   1 ok, 0 X509_STORE_add_cert failed. */
gs_i32 tls_ctx_verify(gs_u64 x, gs_i32 mode_peer, gs_i32 depth) {
    SSL_CTX *c = GS_CTX(x);
    SSL_CTX_set_verify(c, mode_peer ? SSL_VERIFY_PEER : SSL_CTX_get_verify_mode(c), gs_verify_cb);
    SSL_CTX_set_verify_depth(c, depth);
    return 1;
}
static int gs_cmp_name(const X509_NAME *const *a, const X509_NAME *const *b) { return X509_NAME_cmp(*a, *b); }
static int gs_in_hash(void) {
    unsigned long e = ERR_peek_last_error();
    if (ERR_GET_LIB(e) == ERR_LIB_X509 && ERR_GET_REASON(e) == X509_R_CERT_ALREADY_IN_HASH_TABLE) { ERR_clear_error(); return 1; }
    return 0;
}
gs_i32 tls_ctx_add_ca(gs_u64 x, gs_u64 chain, gs_i32 client_list) {
    SSL_CTX *c = GS_CTX(x);
    STACK_OF(X509) *ch = (STACK_OF(X509) *)(uintptr_t)chain;
    X509_STORE *store = SSL_CTX_get_cert_store(c);
    STACK_OF(X509_NAME) *list = client_list ? sk_X509_NAME_new(gs_cmp_name) : NULL;
    for (int i = 0; i < sk_X509_num(ch); i++) {
        X509 *cert = sk_X509_value(ch, i);
        if (X509_STORE_add_cert(store, cert) != 1) {
            if (gs_in_hash()) continue;
            if (list) sk_X509_NAME_pop_free(list, X509_NAME_free);
            return 0;
        }
        if (!list) continue;
        X509_NAME *name = X509_NAME_dup(X509_get_subject_name(cert));
        if (!name) continue;
        if (sk_X509_NAME_find(list, name) >= 0) { X509_NAME_free(name); continue; }
        sk_X509_NAME_push(list, name);
    }
    if (list) SSL_CTX_set_client_CA_list(c, list);
    return 1;
}
/* CRLs (STACK_OF(X509_CRL)*) from a file or data:; 0 with the failing call in err. */
gs_u64 tls_crl_load(sl_u8 spec, gs_rref err) {
    const char *e = NULL;
    STACK_OF(X509_CRL) *list = sk_X509_CRL_new_null();
    if (!list) { gs_err(err, "sk_X509_CRL_new_null() failed"); return 0; }
    BIO *bio = gs_bio(spec, &e);
    if (!bio) { gs_err(err, e); sk_X509_CRL_free(list); return 0; }
    for (;;) {
        X509_CRL *crl = PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL);
        if (!crl) {
            unsigned long l = ERR_peek_last_error();
            if (ERR_GET_LIB(l) == ERR_LIB_PEM && ERR_GET_REASON(l) == PEM_R_NO_START_LINE && sk_X509_CRL_num(list) > 0) { ERR_clear_error(); break; }
            gs_err(err, "PEM_read_bio_X509_CRL() failed"); BIO_free(bio); sk_X509_CRL_pop_free(list, X509_CRL_free); return 0;
        }
        sk_X509_CRL_push(list, crl);
    }
    BIO_free(bio);
    return (gs_u64)(uintptr_t)list;
}
void tls_crl_free(gs_u64 h) { if (h) sk_X509_CRL_pop_free((STACK_OF(X509_CRL) *)(uintptr_t)h, X509_CRL_free); }
/* ssl_crl: add the CRLs to the context's store and turn CRL checks on; 1 ok, 0 X509_STORE_add_crl failed */
gs_i32 tls_ctx_add_crl(gs_u64 x, gs_u64 h) {
    STACK_OF(X509_CRL) *list = (STACK_OF(X509_CRL) *)(uintptr_t)h;
    X509_STORE *store = SSL_CTX_get_cert_store(GS_CTX(x));
    for (int i = 0; i < sk_X509_CRL_num(list); i++) {
        if (X509_STORE_add_crl(store, sk_X509_CRL_value(list, i)) != 1 && !gs_in_hash()) return 0;
    }
    X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
    return 1;
}
/* OCSP staple for the context's certificate cert (X509* borrowed from a chain); empty der: none. */
void tls_ctx_staple(gs_u64 x, gs_u64 cert, sl_u8 der) {
    gs_tls_ctx *cx = gs_cx(GS_CTX(x));
    if (!cx) return;
    int i;
    for (i = 0; i < cx->nst; i++) if (cx->st_cert[i] == (X509 *)(uintptr_t)cert) break;
    if (i == cx->nst) {
        if (cx->nst >= 4) return;
        cx->st_cert[i] = (X509 *)(uintptr_t)cert; X509_up_ref(cx->st_cert[i]); cx->nst++;
        SSL_CTX_set_tlsext_status_cb(GS_CTX(x), gs_status_cb);
    }
    free(cx->st_der[i]); cx->st_der[i] = NULL; cx->st_len[i] = 0;
    if (der.len > 0 && (cx->st_der[i] = malloc((size_t)der.len)) != NULL) { memcpy(cx->st_der[i], der.data, (size_t)der.len); cx->st_len[i] = (int)der.len; }
}

/* ---- connections ---- */
static gs_u64 gs_conn(SSL_CTX *x, int fd, int server) {
    SSL *s = SSL_new(x);
    if (!s) return 0;
    gs_tls_conn *st = calloc(1, sizeof *st);
    if (!st || !SSL_set_ex_data(s, gs_tls_conn_idx, st)) { free(st); SSL_free(s); return 0; }
    st->sctx = x;
    if (SSL_set_fd(s, fd) != 1) { SSL_free(s); return 0; }
    if (server) SSL_set_accept_state(s); else SSL_set_connect_state(s);
    return (gs_u64)(uintptr_t)s;
}
gs_u64 tls_conn_new(gs_u64 x, gs_i32 fd) { return gs_conn(GS_CTX(x), fd, 1); }
gs_u64 tls_conn_client(gs_u64 x, gs_i32 fd) { return gs_conn(GS_CTX(x), fd, 0); }
void tls_free(gs_u64 c) { if (c) SSL_free(GS_SSL(c)); }
static gs_i32 gs_ssl_rc(SSL *s, int r) {
    gs_tls_errno = 0;
    switch (SSL_get_error(s, r)) {
    case SSL_ERROR_WANT_READ: return -1;
    case SSL_ERROR_WANT_WRITE: return -2;
#ifdef OPENSSL_IS_AWSLC
    case SSL_ERROR_PENDING_CERTIFICATE: return -3;
#else
    case SSL_ERROR_WANT_CLIENT_HELLO_CB: return -3;
#endif
    case SSL_ERROR_WANT_X509_LOOKUP: return -6;
    case SSL_ERROR_ZERO_RETURN: return -4;
    case SSL_ERROR_SYSCALL: gs_tls_errno = errno; return ERR_peek_error() ? -5 : -7;
    default: return -5;
    }
}
gs_i32 tls_handshake(gs_u64 c) {
    SSL *s = GS_SSL(c);
    ERR_clear_error();
    int r = SSL_do_handshake(s);
    return r == 1 ? 1 : gs_ssl_rc(s, r);
}
/* resolve a paused client hello: 0 accept, else reject with this TLS alert */
void tls_hello_done(gs_u64 c, gs_i32 alert) {
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st) return;
    st->hello = alert ? 3 : 2; st->alert = alert;
}
void tls_cert_done(gs_u64 c, gs_i32 ok) { gs_tls_conn *st = gs_st(GS_SSL(c)); if (st) st->certcb = ok ? 2 : 3; }
/* the raw server_name extension of the paused ClientHello (empty: none) */
gs_i32 tls_hello_ext(gs_u64 c, gs_i32 type, gs_rref out) {
#ifdef OPENSSL_IS_AWSLC
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || !st->ch_exts || st->ch_exts_len < 4) return 0;
    size_t off = 0;
    while (off + 4 <= st->ch_exts_len) {
        unsigned t = ((unsigned)st->ch_exts[off] << 8) | st->ch_exts[off + 1];
        size_t n = ((size_t)st->ch_exts[off + 2] << 8) | st->ch_exts[off + 3];
        off += 4;
        if (n > st->ch_exts_len - off) return 0;
        if (t == (unsigned)type) {
            if (n > 0) gs_bld_append(out, st->ch_exts + off, (int64_t)n);
            return 1;
        }
        off += n;
    }
    return 0;
#else
    const unsigned char *p; size_t n;
    if (!SSL_client_hello_get0_ext(GS_SSL(c), (unsigned)type, &p, &n)) return 0;
    gs_bld_append(out, p, (int64_t)n);
    return 1;
#endif
}
void tls_hello_session_id(gs_u64 c, gs_rref out) {
#ifdef OPENSSL_IS_AWSLC
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (st && st->ch_sid_len > 0) gs_bld_append(out, st->ch_sid, (int64_t)st->ch_sid_len);
#else
    const unsigned char *p;
    size_t n = SSL_client_hello_get0_session_id(GS_SSL(c), &p);
    gs_bld_append(out, p, (int64_t)n);
#endif
}
/* SSL_set_SSL_CTX and what ngx_http_ssl_servername adjusts with it */
void tls_set_ctx(gs_u64 c, gs_u64 x) {
    SSL *s = GS_SSL(c); SSL_CTX *ctx = GS_CTX(x);
    gs_tls_conn *st = gs_st(s);
    SSL_set_SSL_CTX(s, ctx);
    SSL_set_verify(s, SSL_CTX_get_verify_mode(ctx), SSL_CTX_get_verify_callback(ctx));
    SSL_set_verify_depth(s, SSL_CTX_get_verify_depth(ctx));
    SSL_clear_options(s, SSL_get_options(s) & ~SSL_CTX_get_options(ctx));
    SSL_set_options(s, SSL_CTX_get_options(ctx));
    SSL_set_options(s, SSL_OP_NO_RENEGOTIATION);
#ifdef OPENSSL_IS_AWSLC
    SSL_set_min_proto_version(s, SSL_CTX_get_min_proto_version(ctx));
    SSL_set_max_proto_version(s, SSL_CTX_get_max_proto_version(ctx));
    {
        gs_tls_ctx *ncx = gs_cx(ctx);
        gs_tls_ctx *scx = st && st->sctx ? gs_cx(st->sctx) : NULL;
        if (ncx && ncx->curves) {
            SSL_set1_curves_list(s, ncx->curves);
        } else if (scx && scx->curves) {
            static const uint16_t def_groups[] = {
                SSL_GROUP_X25519_MLKEM768, SSL_GROUP_SECP256R1_MLKEM768, SSL_GROUP_SECP384R1_MLKEM1024,
                SSL_GROUP_X25519, SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1
            };
            SSL_set1_group_ids(s, def_groups, sizeof(def_groups) / sizeof(def_groups[0]));
        }
    }
#endif
    if (st && st->is_quic) SSL_set_min_proto_version(s, TLS1_3_VERSION);
}
gs_i32 tls_set_host_name(gs_u64 c, sl_u8 name) {
    char b[256];
    if (gs_cpath(name, b, sizeof b)) return 0;
    return SSL_set_tlsext_host_name(GS_SSL(c), b) == 1;
}
gs_i32 tls_set_alpn(gs_u64 c, sl_u8 protos) { return SSL_set_alpn_protos(GS_SSL(c), protos.data, (unsigned)protos.len) == 0; }
/* ALPN protocols the server answers on this connection (wire format); on: answer at all (else no ALPN extension) */
void tls_conn_alpn(gs_u64 c, sl_u8 protos, gs_i32 on) {
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || protos.len > 255) return;
    if (protos.len > 0) memcpy(st->alpn, protos.data, (size_t)protos.len);
    st->alpn_len = (int)protos.len; st->alpn_on = on;
}
/* stage a cached session (looked up by Goose) for the get callback */
void tls_stage_session(gs_u64 c, sl_u8 id, sl_u8 der) {
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || id.len < 0 || id.len > SSL_MAX_SSL_SESSION_ID_LENGTH || der.len <= 0 || der.len > (int64_t)GS_TLS_QMAX) return;
    if (st->sess && st->sess_len > 0) OPENSSL_cleanse(st->sess, (size_t)st->sess_len);
    free(st->sess); st->sess = NULL; st->sess_len = 0; st->sid_len = 0;
    st->sess = malloc((size_t)der.len);
    if (!st->sess) return;
    memcpy(st->sess, der.data, (size_t)der.len); st->sess_len = (int)der.len;
    if (id.len > 0) memcpy(st->sid, id.data, (size_t)id.len);
    st->sid_len = (unsigned)id.len;
}
/* the next queued new session: its id into id, its DER into out; 0 when none */
gs_i32 tls_take_session(gs_u64 c, gs_rref id, gs_rref out) {
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || st->nq_len < 5) return 0;
    const unsigned char *p = st->nq;
    size_t idl = p[0];
    if (idl > SSL_MAX_SSL_SESSION_ID_LENGTH || 1 + idl + 4 > st->nq_len) {
        OPENSSL_cleanse(st->nq, st->nq_len); st->nq_len = 0; return 0;
    }
    size_t len = ((size_t)p[1 + idl] << 24) | ((size_t)p[2 + idl] << 16) | ((size_t)p[3 + idl] << 8) | p[4 + idl];
    if (len > st->nq_len - (1 + idl + 4)) {
        OPENSSL_cleanse(st->nq, st->nq_len); st->nq_len = 0; return 0;
    }
    size_t used = 1 + idl + 4 + len;
    gs_bld_append_chunked(id, p + 1, (int64_t)idl);
    gs_bld_append_chunked(out, p + 5 + idl, (int64_t)len);
    size_t rem = st->nq_len - used;
    if (rem > 0) memmove(st->nq, st->nq + used, rem);
    OPENSSL_cleanse(st->nq + rem, used);
    st->nq_len = rem;
    return 1;
}
/* the removed session ids queued since the last call (length byte + id each) into out; 0 when none */
gs_i32 tls_take_removed(gs_rref out) {
    if (gs_tls_rm_len == 0) return 0;
    gs_bld_append_chunked(out, gs_tls_rm, (int64_t)gs_tls_rm_len);
    gs_tls_rm_len = 0;
    return 1;
}
/* client side: resume a session saved earlier (DER); 1 ok */
gs_i32 tls_set_session(gs_u64 c, sl_u8 der) {
    const unsigned char *p = der.data;
    SSL_SESSION *sess = d2i_SSL_SESSION(NULL, &p, (long)der.len);
    if (!sess) return 0;
    int ok = SSL_set_session(GS_SSL(c), sess);
    SSL_SESSION_free(sess);
    return ok == 1;
}
/* expiry (seconds since the epoch) of a session in DER, -1 if it does not parse */
gs_i64 tls_session_expiry(sl_u8 der) {
    const unsigned char *p = der.data;
    SSL_SESSION *sess = d2i_SSL_SESSION(NULL, &p, (long)der.len);
    if (!sess) return -1;
    gs_i64 t = (gs_i64)SSL_SESSION_get_time(sess) + (gs_i64)SSL_SESSION_get_timeout(sess);
    SSL_SESSION_free(sess);
    return t;
}
gs_i32 tls_handshakes_started(gs_u64 c) { gs_tls_conn *st = gs_st(GS_SSL(c)); return st ? st->starts : 0; }

/* One SSL_read / SSL_write / SSL_peek, the error queue cleared first (ngx_ssl_clear_error). Returns bytes, 0 on
   close_notify or EOF (read), -EAGAIN when the call wants the same direction again (read: readable, write:
   writable), -10001 when it wants the other one (TLS_X), -EIO (SSL error, see tls_errors) or -errno (syscall). */
static gs_i64 gs_io_rc(SSL *s, int r, int write) {
    gs_i32 k = gs_ssl_rc(s, r);
    if (k == (write ? -2 : -1)) return -EAGAIN;
    if (k == -1 || k == -2) return -10001;
    if (k == -4) return write ? -EIO : 0;
    if (k == -7) return gs_tls_errno ? -gs_tls_errno : (write ? -EPIPE : 0);
    return -EIO;
}
gs_i64 tls_read(gs_u64 c, sl_u8 buf) {
    SSL *s = GS_SSL(c);
    ERR_clear_error();
    int r = SSL_read(s, buf.data, buf.len > 0x40000000 ? 0x40000000 : (int)buf.len);
    return r > 0 ? r : gs_io_rc(s, r, 0);
}
gs_i64 tls_write(gs_u64 c, sl_u8 buf) {
    SSL *s = GS_SSL(c);
    ERR_clear_error();
    int r = SSL_write(s, buf.data, buf.len > 0x40000000 ? 0x40000000 : (int)buf.len);
    return r > 0 ? r : gs_io_rc(s, r, 1);
}
/* kTLS (ssl_conf_command Options KTLS): whether the record layer sends through the kernel (BIO_get_ktls_send),
   and one SSL_sendfile of a file range (bytes, or as tls_write: -EAGAIN, -EIO, -errno). */
#ifdef OPENSSL_IS_AWSLC
gs_i32 tls_ktls_send(gs_u64 c) { (void)c; return 0; }
gs_i64 tls_sendfile(gs_u64 c, gs_i32 fd, gs_i64 off, gs_i64 n) { (void)c; (void)fd; (void)off; (void)n; return -EOPNOTSUPP; }
#else
gs_i32 tls_ktls_send(gs_u64 c) { return BIO_get_ktls_send(SSL_get_wbio(GS_SSL(c))) ? 1 : 0; }
gs_i64 tls_sendfile(gs_u64 c, gs_i32 fd, gs_i64 off, gs_i64 n) {
    SSL *s = GS_SSL(c);
    ERR_clear_error();
    ossl_ssize_t r = SSL_sendfile(s, fd, (off_t)off, (size_t)n, 0);
    return r > 0 ? (gs_i64)r : gs_io_rc(s, (int)r, 1);
}
#endif
/* SSL_shutdown as ngx_ssl_shutdown: quiet (no wait, no send) or one close_notify. 1 done, 0 again later. */
gs_i32 tls_shutdown(gs_u64 c, gs_i32 quiet) {
    SSL *s = GS_SSL(c);
    ERR_clear_error();
    if (SSL_in_init(s)) { ERR_clear_error(); return 1; }
    if (quiet) { SSL_set_quiet_shutdown(s, 1); SSL_set_shutdown(s, SSL_RECEIVED_SHUTDOWN | SSL_SENT_SHUTDOWN); }
    else SSL_set_shutdown(s, SSL_RECEIVED_SHUTDOWN);
    int r = SSL_shutdown(s);
    if (r == 1 || quiet) { ERR_clear_error(); return 1; }
    int e = SSL_get_error(s, r);
    ERR_clear_error();
    return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ? 0 : 1;
}
gs_i32 tls_pending(gs_u64 c) { return SSL_pending(GS_SSL(c)); }
gs_i32 tls_has_pending(gs_u64 c) { return c && SSL_has_pending(GS_SSL(c)) ? 1 : 0; }
gs_i32 tls_free_buffers(gs_u64 c) {
#ifdef OPENSSL_IS_AWSLC
    (void)c;
    return 0;
#else
    if (!c) return 0;
    SSL *s = GS_SSL(c);
    if (SSL_in_init(s) || SSL_has_pending(s)) return 0;
    return SSL_free_buffers(s) == 1 ? 1 : 0;
#endif
}
gs_i32 tls_in_init(gs_u64 c) { return SSL_in_init(GS_SSL(c)); }

/* ---- connection facts ($ssl_* variables) ---- */
static void gs_put(gs_rref out, const char *s) { if (s) gs_bld_append(out, s, (int64_t)strlen(s)); }
static void gs_bio_out(BIO *bio, gs_rref out) { char *d; long n = BIO_get_mem_data(bio, &d); if (n > 0) gs_bld_append_chunked(out, d, n); BIO_free(bio); }
void tls_protocol(gs_u64 c, gs_rref out) { gs_put(out, SSL_get_version(GS_SSL(c))); }
void tls_cipher(gs_u64 c, gs_rref out) { gs_put(out, SSL_get_cipher_name(GS_SSL(c))); }
/* client cipher list: names (unknown ones as 0x + hex), ':'-joined */
void tls_ciphers(gs_u64 c, gs_rref out) {
    SSL *s = GS_SSL(c);
    static const char hex[] = "0123456789abcdef";
#ifdef OPENSSL_IS_AWSLC
    gs_tls_conn *st = gs_st(s);
    if (!st || st->ch_ciphers_len < 2) return;
    int n = (int)(st->ch_ciphers_len / 2);
    for (int i = 0; i < n; i++) {
        if (i) gs_bld_append(out, ":", 1);
        const unsigned char *p = st->ch_ciphers + i * 2;
        const SSL_CIPHER *ci = SSL_CIPHER_find(s, p);
        if (ci) { gs_put(out, SSL_CIPHER_get_name(ci)); continue; }
        char h[6] = { '0', 'x', hex[p[0] >> 4], hex[p[0] & 15], hex[p[1] >> 4], hex[p[1] & 15] };
        gs_bld_append(out, h, 6);
    }
#else
    unsigned char *ciphers;
    int bytes = SSL_get0_raw_cipherlist(s, NULL);
    int n = SSL_get0_raw_cipherlist(s, &ciphers);
    if (n <= 0 || bytes <= 0) return;
    n /= bytes;
    for (int i = 0; i < n; i++) {
        if (i) gs_bld_append(out, ":", 1);
        const SSL_CIPHER *ci = SSL_CIPHER_find(s, ciphers + i * bytes);
        if (ci) { gs_put(out, SSL_CIPHER_get_name(ci)); continue; }
        gs_bld_append(out, "0x", 2);
        for (int k = 0; k < bytes; k++) { char h[2] = { hex[ciphers[i * bytes + k] >> 4], hex[ciphers[i * bytes + k] & 15] }; gs_bld_append(out, h, 2); }
    }
#endif
}
#ifdef OPENSSL_IS_AWSLC
static void gs_group_id(uint16_t gid, gs_rref out) {
    switch (gid) {
    case 23: gs_put(out, "prime256v1"); return;
    case 24: gs_put(out, "secp384r1"); return;
    case 25: gs_put(out, "secp521r1"); return;
    case 29: gs_put(out, "X25519"); return;
    case 30: gs_put(out, "X448"); return;
    default: break;
    }
    const char *name = SSL_get_group_name(gid);
    if (name) { gs_put(out, name); return; }
    char b[16]; snprintf(b, sizeof b, "0x%04x", gid); gs_put(out, b);
}
void tls_curve(gs_u64 c, gs_rref out) {
    SSL *s = GS_SSL(c);
    int nid = SSL_get_negotiated_group(s);
    if (nid != NID_undef) {
        const char *sn = OBJ_nid2sn(nid);
        if (sn) { gs_put(out, sn); return; }
    }
    uint16_t gid = SSL_get_group_id(s);
    if (gid) gs_group_id(gid, out);
}
void tls_curves(gs_u64 c, gs_rref out) {
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st) return;
    for (int i = 0; i < st->ch_curves_n; i++) {
        if (i) gs_bld_append(out, ":", 1);
        gs_group_id(st->ch_curves[i], out);
    }
}
void tls_sigalg(gs_u64 c, gs_rref out) { (void)c; (void)out; }
void tls_client_sigalg(gs_u64 c, gs_rref out) {
    SSL *s = GS_SSL(c);
    uint16_t sa = SSL_get_peer_signature_algorithm(s);
    if (sa) gs_put(out, SSL_get_signature_algorithm_name(sa, SSL_version(s) >= TLS1_3_VERSION));
}
#else
static void gs_group(SSL *s, int nid, gs_rref out) {
    if ((nid & TLSEXT_nid_unknown) == 0) { gs_put(out, OBJ_nid2sn(nid)); return; }
    const char *name = SSL_group_to_name(s, nid);
    if (name) { gs_put(out, name); return; }
    char b[16]; snprintf(b, sizeof b, "0x%04x", nid & 0xffff); gs_put(out, b);
}
void tls_curve(gs_u64 c, gs_rref out) { int nid = SSL_get_negotiated_group(GS_SSL(c)); if (nid != NID_undef) gs_group(GS_SSL(c), nid, out); }
void tls_curves(gs_u64 c, gs_rref out) {
    SSL *s = GS_SSL(c);
    int n = SSL_get1_curves(s, NULL);
    if (n <= 0) return;
    int *curves = malloc(sizeof(int) * (size_t)n);
    if (!curves) return;
    n = SSL_get1_curves(s, curves);
    for (int i = 0; i < n; i++) { if (i) gs_bld_append(out, ":", 1); gs_group(s, curves[i], out); }
    free(curves);
}
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
void tls_sigalg(gs_u64 c, gs_rref out) { const char *n; if (SSL_get0_signature_name(GS_SSL(c), &n)) gs_put(out, n); }
void tls_client_sigalg(gs_u64 c, gs_rref out) { const char *n; if (SSL_get0_peer_signature_name(GS_SSL(c), &n)) gs_put(out, n); }
#else
void tls_sigalg(gs_u64 c, gs_rref out) { (void)c; (void)out; }
void tls_client_sigalg(gs_u64 c, gs_rref out) { (void)c; (void)out; }
#endif
#endif
void tls_session_id(gs_u64 c, gs_rref out) {
    SSL_SESSION *sess = SSL_get0_session(GS_SSL(c));
    if (!sess) return;
    unsigned int len; const unsigned char *id = SSL_SESSION_get_id(sess, &len);
    gs_bld_append(out, id, len);
}
gs_i32 tls_session_reused(gs_u64 c) { return SSL_session_reused(GS_SSL(c)); }
void tls_server_name(gs_u64 c, gs_rref out) { gs_put(out, SSL_get_servername(GS_SSL(c), TLSEXT_NAMETYPE_host_name)); }
void tls_alpn(gs_u64 c, gs_rref out) { const unsigned char *d; unsigned int n; SSL_get0_alpn_selected(GS_SSL(c), &d, &n); if (n) gs_bld_append(out, d, n); }
gs_i32 tls_version(gs_u64 c) { return SSL_version(GS_SSL(c)); }
/* peer certificate facts; what: 0 PEM, 1 subject RFC 2253, 2 issuer RFC 2253, 3 subject oneline, 4 issuer oneline,
   5 serial, 6 SHA-1 fingerprint (raw), 7 notBefore, 8 notAfter (ASN1_TIME_print). 0 when no certificate. */
gs_i32 tls_peer_cert(gs_u64 c, gs_i32 what, gs_rref out) {
    X509 *cert = SSL_get1_peer_certificate(GS_SSL(c));
    if (!cert) return 0;
    BIO *bio = what == 3 || what == 4 || what == 6 ? NULL : BIO_new(BIO_s_mem());
    if (!bio && what != 3 && what != 4 && what != 6) { X509_free(cert); return 0; }
    switch (what) {
    case 0: PEM_write_bio_X509(bio, cert); break;
    case 1: X509_NAME_print_ex(bio, X509_get_subject_name(cert), 0, XN_FLAG_RFC2253); break;
    case 2: X509_NAME_print_ex(bio, X509_get_issuer_name(cert), 0, XN_FLAG_RFC2253); break;
    case 3: case 4: { char *p = X509_NAME_oneline(what == 3 ? X509_get_subject_name(cert) : X509_get_issuer_name(cert), NULL, 0); gs_put(out, p); OPENSSL_free(p); break; }
    case 5: i2a_ASN1_INTEGER(bio, X509_get_serialNumber(cert)); break;
    case 6: { unsigned char b[EVP_MAX_MD_SIZE]; unsigned int n; if (X509_digest(cert, EVP_sha1(), b, &n)) gs_bld_append(out, b, n); break; }
    case 7: ASN1_TIME_print(bio, X509_get0_notBefore(cert)); break;
    case 8: ASN1_TIME_print(bio, X509_get0_notAfter(cert)); break;
    }
    if (bio) gs_bio_out(bio, out);
    X509_free(cert);
    return 1;
}
/* SSL_get_verify_result (X509_V_OK 0); its text in out */
gs_i64 tls_verify_result(gs_u64 c, gs_rref out) {
    long rc = SSL_get_verify_result(GS_SSL(c));
    if (rc != X509_V_OK) gs_put(out, X509_verify_cert_error_string(rc));
    return rc;
}
/* proxy_ssl_name check (ngx_ssl_check_host): 1 matches */
gs_i32 tls_check_host(gs_u64 c, sl_u8 name) {
    X509 *cert = SSL_get1_peer_certificate(GS_SSL(c));
    if (!cert) return 0;
    int ok = name.len > 0 && X509_check_host(cert, (const char *)name.data, (size_t)name.len, 0, NULL) == 1;
    X509_free(cert);
    return ok;
}
gs_i32 tls_peer_has_cert(gs_u64 c) { X509 *cert = SSL_get1_peer_certificate(GS_SSL(c)); if (!cert) return 0; X509_free(cert); return 1; }
gs_i64 tls_peek(gs_u64 c, sl_u8 buf) {
    SSL *s = GS_SSL(c);
    ERR_clear_error();
    int r = SSL_peek(s, buf.data, buf.len > 0x40000000 ? 0x40000000 : (int)buf.len);
    return r > 0 ? r : gs_io_rc(s, r, 0);
}

/* ---- OCSP (stapling, ssl_ocsp): request building and response checks; the HTTP exchange is Goose's ---- */
/* The first OCSP responder URL of a certificate's AIA extension into out; 0 when none. */
gs_i32 tls_ocsp_url(gs_u64 cert, gs_rref out) {
    STACK_OF(OPENSSL_STRING) *aia = X509_get1_ocsp((X509 *)(uintptr_t)cert);
    if (!aia) return 0;
    const char *s = sk_OPENSSL_STRING_value(aia, 0);
    int ok = s != NULL;
    if (s) gs_put(out, s);
    X509_email_free(aia);
    return ok;
}
/* ngx_ssl_stapling_issuer: the issuer of cert (a context certificate) among the context's chain certificates for
   it, else from the context's store; up-referenced, 0 when not found. */
gs_u64 tls_ocsp_issuer(gs_u64 x, gs_u64 cert) {
    SSL_CTX *c = GS_CTX(x);
    X509 *crt = (X509 *)(uintptr_t)cert, *issuer = NULL;
    STACK_OF(X509) *chain = NULL;
#ifdef OPENSSL_IS_AWSLC
    {
        gs_tls_ctx *cx = gs_cx(c);
        for (int i = 0; cx && i < cx->ncerts; i++) {
            if (cx->certs[i] == crt) { chain = cx->chains[i]; break; }
        }
        if (!chain && SSL_CTX_get0_certificate(c) == crt) SSL_CTX_get0_chain_certs(c, &chain);
    }
#else
    for (int r = SSL_CTX_set_current_cert(c, SSL_CERT_SET_FIRST); r == 1; r = SSL_CTX_set_current_cert(c, SSL_CERT_SET_NEXT)) {
        if (SSL_CTX_get0_certificate(c) == crt) { SSL_CTX_get0_chain_certs(c, &chain); break; }
    }
#endif
    for (int i = 0; chain && i < sk_X509_num(chain); i++) {
        X509 *ch = sk_X509_value(chain, i);
        if (X509_check_issued(ch, crt) == X509_V_OK) { X509_up_ref(ch); return (gs_u64)(uintptr_t)ch; }
    }
    X509_STORE_CTX *sctx = X509_STORE_CTX_new();
    if (!sctx) return 0;
    if (X509_STORE_CTX_init(sctx, SSL_CTX_get_cert_store(c), NULL, NULL) == 1 && X509_STORE_CTX_get1_issuer(&issuer, sctx, crt) != 1) issuer = NULL;
    X509_STORE_CTX_free(sctx);
    ERR_clear_error();
    return (gs_u64)(uintptr_t)issuer;
}
void tls_x509_free(gs_u64 h) { if (h) X509_free((X509 *)(uintptr_t)h); }
/* The DER OCSP request for cert (SHA-1 certificate id) into out; 0 on failure. */
gs_i32 tls_ocsp_request(gs_u64 cert, gs_u64 issuer, gs_rref out) {
    OCSP_REQUEST *req = OCSP_REQUEST_new();
    if (!req) return 0;
    OCSP_CERTID *id = OCSP_cert_to_id(NULL, (X509 *)(uintptr_t)cert, (X509 *)(uintptr_t)issuer);
    if (!id || !OCSP_request_add0_id(req, id)) { OCSP_CERTID_free(id); OCSP_REQUEST_free(req); return 0; }
    int len = i2d_OCSP_REQUEST(req, NULL);
    unsigned char *b = len > 0 ? malloc((size_t)len) : NULL, *p = b;
    if (b) { i2d_OCSP_REQUEST(req, &p); gs_bld_append(out, b, len); free(b); }
    OCSP_REQUEST_free(req);
    return b != NULL;
}
/* ngx_ssl_ocsp_verify on a DER response for cert: 0 good, 1 revoked, 2 unknown; -1 d2i_OCSP_RESPONSE() failed,
   -2 not successful (*st: the response status), -3 OCSP_response_get1_basic() failed, -4 OCSP_basic_verify() failed,
   -5 certificate status not found, -6 OCSP_check_validity() failed, -7 OCSP_cert_to_id() failed. *valid: nextUpdate
   (seconds since the epoch), -1 none. chain: extra untrusted certificates (a STACK_OF(X509)*), 0 none; flags:
   1 OCSP_NOVERIFY, 2 OCSP_TRUSTOTHER. */
gs_i32 tls_ocsp_verify(sl_u8 der, gs_u64 cert, gs_u64 issuer, gs_u64 x, gs_u64 chain, gs_i32 flags, gs_i32 *st, gs_i64 *valid) {
    const unsigned char *p = der.data;
    int status = -1;
    *valid = -1; *st = 0;
    OCSP_RESPONSE *ocsp = d2i_OCSP_RESPONSE(NULL, &p, (long)der.len);
    if (!ocsp) return -1;
    int n = OCSP_response_status(ocsp);
    if (n != OCSP_RESPONSE_STATUS_SUCCESSFUL) { *st = n; OCSP_RESPONSE_free(ocsp); return -2; }
    OCSP_BASICRESP *basic = OCSP_response_get1_basic(ocsp);
    if (!basic) { OCSP_RESPONSE_free(ocsp); return -3; }
    unsigned long fl = (flags & 1 ? OCSP_NOVERIFY : 0) | (flags & 2 ? OCSP_TRUSTOTHER : 0);
    if (OCSP_basic_verify(basic, (STACK_OF(X509) *)(uintptr_t)chain, SSL_CTX_get_cert_store(GS_CTX(x)), fl) != 1) {
        OCSP_BASICRESP_free(basic); OCSP_RESPONSE_free(ocsp); return -4;
    }
    OCSP_CERTID *id = OCSP_cert_to_id(NULL, (X509 *)(uintptr_t)cert, (X509 *)(uintptr_t)issuer);
    if (!id) { OCSP_BASICRESP_free(basic); OCSP_RESPONSE_free(ocsp); return -7; }
    ASN1_GENERALIZEDTIME *thisupd, *nextupd;
    gs_i32 rc;
    if (OCSP_resp_find_status(basic, id, &status, NULL, NULL, &thisupd, &nextupd) != 1) rc = -5;
    else if (OCSP_check_validity(thisupd, nextupd, 300, -1) != 1) rc = -6;
    else {
        rc = status == V_OCSP_CERTSTATUS_GOOD ? 0 : status == V_OCSP_CERTSTATUS_REVOKED ? 1 : 2;
        if (nextupd) { struct tm tm; if (ASN1_TIME_to_tm(nextupd, &tm) == 1) *valid = (gs_i64)timegm(&tm); }
    }
    OCSP_CERTID_free(id); OCSP_BASICRESP_free(basic); OCSP_RESPONSE_free(ocsp);
    return rc;
}
/* The chain certificates of a context certificate (borrowed STACK_OF(X509)*, 0 none). */
gs_u64 tls_ctx_chain_of(gs_u64 x, gs_u64 cert) {
    SSL_CTX *c = GS_CTX(x);
    STACK_OF(X509) *chain = NULL;
#ifdef OPENSSL_IS_AWSLC
    {
        gs_tls_ctx *cx = gs_cx(c);
        X509 *crt = (X509 *)(uintptr_t)cert;
        for (int i = 0; cx && i < cx->ncerts; i++) {
            if (cx->certs[i] == crt) { chain = cx->chains[i]; break; }
        }
        if (!chain && SSL_CTX_get0_certificate(c) == crt) SSL_CTX_get0_chain_certs(c, &chain);
    }
#else
    for (int r = SSL_CTX_set_current_cert(c, SSL_CERT_SET_FIRST); r == 1; r = SSL_CTX_set_current_cert(c, SSL_CERT_SET_NEXT)) {
        if (SSL_CTX_get0_certificate(c) == (X509 *)(uintptr_t)cert) { SSL_CTX_get0_chain_certs(c, &chain); break; }
    }
#endif
    return (gs_u64)(uintptr_t)chain;
}
/* 1 when der is an OCSP response (ssl_stapling_file) */
gs_i32 tls_ocsp_parses(sl_u8 der) {
    const unsigned char *p = der.data;
    OCSP_RESPONSE *o = d2i_OCSP_RESPONSE(NULL, &p, (long)der.len);
    if (!o) return 0;
    OCSP_RESPONSE_free(o);
    return 1;
}
/* ngx_ssl_ocsp_validate: the verified chain of the client certificate (owned STACK_OF(X509)*; leaf first), from
   SSL_get0_verified_chain or, on a resumed session, built from the context's store. 0 with *err 0: nothing to
   check (verification failed or no certificate); 0 with *err 1: the call named in tls_errors failed. */
gs_u64 tls_ocsp_chain(gs_u64 conn, gs_i32 *err) {
    SSL *s = GS_SSL(conn);
    *err = 0;
    if (SSL_get_verify_result(s) != X509_V_OK) return 0;
    X509 *cert = SSL_get1_peer_certificate(s);
    if (!cert) return 0;
    STACK_OF(X509) *certs = SSL_get0_verified_chain(s);
    if (certs) {
        certs = X509_chain_up_ref(certs);
        if (!certs) { *err = 1; X509_free(cert); return 0; }
        X509_free(cert);
        return (gs_u64)(uintptr_t)certs;
    }
    X509_STORE_CTX *sctx = X509_STORE_CTX_new();
    if (!sctx || X509_STORE_CTX_init(sctx, SSL_CTX_get_cert_store(SSL_get_SSL_CTX(s)), cert, SSL_get_peer_cert_chain(s)) == 0
        || X509_verify_cert(sctx) <= 0 || !(certs = X509_STORE_CTX_get1_chain(sctx))) {
        *err = 1;
    }
    X509_STORE_CTX_free(sctx);
    X509_free(cert);
    return (gs_u64)(uintptr_t)certs;
}
gs_i32 tls_chain_count(gs_u64 chain) { return chain ? sk_X509_num((STACK_OF(X509) *)(uintptr_t)chain) : 0; }
gs_u64 tls_chain_at(gs_u64 chain, gs_i32 i) { return (gs_u64)(uintptr_t)sk_X509_value((STACK_OF(X509) *)(uintptr_t)chain, i); }
/* ngx_ssl_ocsp_create_key: issuer name SHA-1, issuer key SHA-1, serial zero-padded to 20 bytes; 0 on failure. */
gs_i32 tls_ocsp_key(gs_u64 cert, gs_u64 issuer, gs_rref out) {
    if (!cert || !issuer) return 0;
    unsigned char k[60];
    memset(k, 0, sizeof(k));
    if (X509_NAME_digest(X509_get_subject_name((X509 *)(uintptr_t)issuer), EVP_sha1(), k, NULL) == 0) return 0;
    if (X509_pubkey_digest((X509 *)(uintptr_t)issuer, EVP_sha1(), k + 20, NULL) == 0) return 0;
    const ASN1_INTEGER *serial = X509_get_serialNumber((X509 *)(uintptr_t)cert);
    int len = ASN1_STRING_length(serial);
    if (len < 0 || len > 20) return 0;
    if (len > 0) memcpy(k + 40, ASN1_STRING_get0_data(serial), (size_t)len);
    gs_bld_append(out, k, 60);
    return 1;
}
gs_i32 tls_no_ticket(gs_u64 c) { return (SSL_get_options(GS_SSL(c)) & SSL_OP_NO_TICKET) != 0; }

/* ---- Thin libcrypto AEAD / HKDF bindings (used by QUIC / HTTP/3) ---- */

#ifdef OPENSSL_IS_AWSLC

gs_i32 tls_hkdf_expand(gs_i32 sha384, sl_u8 secret, sl_u8 info, sl_u8 out) {
    int ok = HKDF_expand(out.data, (size_t)out.len, sha384 ? EVP_sha384() : EVP_sha256(),
                         secret.data, (size_t)secret.len, info.data, (size_t)info.len);
    if (ok != 1) { ERR_clear_error(); return 0; }
    return 1;
}

typedef struct {
    EVP_AEAD_CTX *ctx;
    const EVP_AEAD *aead;
} gs_awslc_aead;

static const EVP_AEAD *gs_get_aead(gs_i32 cid) {
    if (cid == 1) return EVP_aead_aes_128_gcm();
    if (cid == 2) return EVP_aead_aes_256_gcm();
    if (cid == 3) return EVP_aead_chacha20_poly1305();
    return NULL;
}
gs_u64 tls_aead_new(gs_i32 cid, gs_i32 enc, sl_u8 key) {
    (void)enc;
    const EVP_AEAD *aead = gs_get_aead(cid);
    if (!aead || (size_t)key.len != EVP_AEAD_key_length(aead)) { ERR_clear_error(); return 0; }
    gs_awslc_aead *a = calloc(1, sizeof *a);
    if (!a) { ERR_clear_error(); return 0; }
    a->aead = aead;
    a->ctx = EVP_AEAD_CTX_new(aead, key.data, (size_t)key.len, 16);
    if (!a->ctx) {
        free(a); ERR_clear_error(); return 0;
    }
    return (gs_u64)(uintptr_t)a;
}
gs_i32 tls_aead_rekey(gs_u64 h, gs_i32 enc, sl_u8 key) {
    (void)enc;
    if (!h) return 0;
    gs_awslc_aead *a = (gs_awslc_aead *)(uintptr_t)h;
    if ((size_t)key.len != EVP_AEAD_key_length(a->aead)) return 0;
    EVP_AEAD_CTX *nc = EVP_AEAD_CTX_new(a->aead, key.data, (size_t)key.len, 16);
    if (!nc) {
        ERR_clear_error(); return 0;
    }
    EVP_AEAD_CTX_free(a->ctx);
    a->ctx = nc;
    return 1;
}
void tls_aead_free(gs_u64 h) {
    if (!h) return;
    gs_awslc_aead *a = (gs_awslc_aead *)(uintptr_t)h;
    EVP_AEAD_CTX_free(a->ctx);
    free(a);
}
gs_i32 tls_aead_seal(gs_u64 h, sl_u8 nonce, sl_u8 aad, sl_u8 pt, gs_i32 inner_ct, sl_u8 out) {
    if (!h || nonce.len != 12 || aad.len < 0 || aad.len > 0x7fffffff || pt.len < 0 || pt.len > 0x7ffffff0) return 0;
    int64_t elen = pt.len + (inner_ct >= 0 ? 1 : 0);
    int64_t need = elen + 16;
    if (out.len < need) return 0;
    gs_awslc_aead *a = (gs_awslc_aead *)(uintptr_t)h;
    const uint8_t *in_p = pt.len > 0 ? pt.data : (const uint8_t *)"";
    const uint8_t *ad_p = aad.len > 0 ? aad.data : (const uint8_t *)"";
    if (inner_ct >= 0) {
        uint8_t ct_b = (uint8_t)inner_ct;
        size_t tag_len = 0;
        if (EVP_AEAD_CTX_seal_scatter(a->ctx, out.data, out.data + pt.len, &tag_len,
                                      (size_t)(out.len - pt.len), nonce.data, 12,
                                      in_p, (size_t)pt.len, &ct_b, 1,
                                      ad_p, (size_t)aad.len) != 1 || tag_len != 17) {
            ERR_clear_error();
            return 0;
        }
        return 1;
    }
    size_t out_len = 0;
    if (EVP_AEAD_CTX_seal(a->ctx, out.data, &out_len, (size_t)out.len,
                          nonce.data, 12, in_p, (size_t)pt.len,
                          ad_p, (size_t)aad.len) != 1 || out_len != (size_t)need) {
        ERR_clear_error();
        return 0;
    }
    return 1;
}
gs_i32 tls_aead_open(gs_u64 h, sl_u8 nonce, sl_u8 aad, sl_u8 ct, sl_u8 out) {
    if (!h || nonce.len != 12 || aad.len < 0 || aad.len > 0x7fffffff || ct.len < 16 || ct.len - 16 > 0x7fffffff || out.len < ct.len - 16) return 0;
    gs_awslc_aead *a = (gs_awslc_aead *)(uintptr_t)h;
    const uint8_t *ad_p = aad.len > 0 ? aad.data : (const uint8_t *)"";
    size_t out_len = 0;
    if (EVP_AEAD_CTX_open(a->ctx, out.data, &out_len, (size_t)out.len,
                          nonce.data, 12, ct.data, (size_t)ct.len,
                          ad_p, (size_t)aad.len) != 1 || out_len != (size_t)(ct.len - 16)) {
        ERR_clear_error();
        return 0;
    }
    return 1;
}

/* ---- QUIC TLS 1.3 handshake + HKDF-Extract + Header Protection bindings (AWS-LC) ---- */
gs_i32 tls_quic_native(void) { return 1; }
gs_u64 tls_conn_quic(gs_u64 x, sl_u8 tp) {
    SSL *s = SSL_new(GS_CTX(x));
    if (!s) return 0;
    gs_tls_conn *st = calloc(1, sizeof *st);
    if (!st || !SSL_set_ex_data(s, gs_tls_conn_idx, st)) { free(st); SSL_free(s); return 0; }
    st->sctx = GS_CTX(x);
    st->is_quic = 1;
    SSL_set_accept_state(s);
    SSL_set_min_proto_version(s, TLS1_3_VERSION);
    if (SSL_set_quic_method(s, &gs_quic_method) != 1) { SSL_free(s); return 0; }
    if (tp.len > 0 && SSL_set_quic_transport_params(s, tp.data, (size_t)tp.len) != 1) { SSL_free(s); return 0; }
    return (gs_u64)(uintptr_t)s;
}
gs_i32 tls_quic_provide(gs_u64 c, gs_i32 level, sl_u8 data) {
    if (!c || data.len <= 0) return 0;
    ERR_clear_error();
    return SSL_provide_quic_data(GS_SSL(c), (enum ssl_encryption_level_t)level, data.data, (size_t)data.len) == 1;
}
gs_i32 tls_quic_feed(gs_u64 c, sl_u8 rec) { (void)c; (void)rec; return 0; }
gs_i32 tls_quic_take(gs_u64 c, gs_i32 *level, gs_rref out) {
    if (!c) return 0;
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || st->q_outl < 5) return 0;
    const unsigned char *p = st->q_out;
    size_t len = ((size_t)p[1] << 24) | ((size_t)p[2] << 16) | ((size_t)p[3] << 8) | p[4];
    if (5 + len > st->q_outl) { st->q_outl = 0; return 0; }
    *level = p[0];
    gs_bld_append_chunked(out, p + 5, (int64_t)len);
    size_t used = 5 + len;
    memmove(st->q_out, st->q_out + used, st->q_outl - used);
    st->q_outl -= used;
    return 1;
}
gs_i32 tls_quic_alert(gs_u64 c, gs_i32 *level) {
    if (!c) return 0;
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || !st->q_alert) return 0;
    int a = st->q_alert;
    *level = st->q_alert_lvl;
    st->q_alert = 0;
    return a;
}
gs_i32 tls_quic_peer_tp(gs_u64 c, gs_rref out) {
    if (!c) return 0;
    const uint8_t *p = NULL; size_t n = 0;
    SSL_get_peer_quic_transport_params(GS_SSL(c), &p, &n);
    if (!p || n == 0) return 0;
    gs_bld_append_chunked(out, p, (int64_t)n);
    return 1;
}
/* which: 0 hs_rx, 1 hs_tx, 2 app_rx, 3 app_tx. Returns cipher id 1..3 (1 AES-128-GCM, 2 AES-256-GCM, 3 ChaCha20) or 0. */
gs_i32 tls_quic_secret(gs_u64 c, gs_i32 which, sl_u8 out) {
    if (!c) return 0;
    SSL *s = GS_SSL(c);
    gs_tls_conn *st = gs_st(s);
    if (!st) return 0;
    unsigned char *src = NULL; int *lenp = NULL;
    if (which == 0) { src = st->q_hs_rx; lenp = &st->q_hs_rxl; }
    else if (which == 1) { src = st->q_hs_tx; lenp = &st->q_hs_txl; }
    else if (which == 2) { src = st->rx_sec; lenp = &st->rx_seclen; }
    else if (which == 3) { src = st->tx_sec; lenp = &st->tx_seclen; }
    if (!src || *lenp <= 0 || out.len < *lenp) return 0;
    const SSL_CIPHER *ci = st->q_cipher ? st->q_cipher : SSL_get_current_cipher(s);
    if (!ci) return 0;
    uint16_t pid = SSL_CIPHER_get_protocol_id(ci);
    gs_i32 cid = 0;
    if (pid == 0x1301 && *lenp == 32) cid = 1;
    else if (pid == 0x1302 && *lenp == 48) cid = 2;
    else if (pid == 0x1303 && *lenp == 32) cid = 3;
    else return 0;
    memcpy(out.data, src, (size_t)*lenp);
    OPENSSL_cleanse(src, (size_t)*lenp);
    *lenp = 0;
    return cid;
}
gs_i32 tls_hkdf_extract(gs_i32 sha384, sl_u8 salt, sl_u8 ikm, sl_u8 out) {
    size_t outl = 0;
    int need = sha384 ? 48 : 32;
    if (out.len < need) return 0;
    int ok = HKDF_extract(out.data, &outl, sha384 ? EVP_sha384() : EVP_sha256(),
                          ikm.data, (size_t)ikm.len, salt.data, (size_t)salt.len);
    if (ok != 1 || (int)outl != need) { ERR_clear_error(); return 0; }
    return 1;
}
typedef struct {
    int cid;
    EVP_CIPHER_CTX *ectx;
    unsigned char chacha_key[32];
} gs_awslc_hp;
gs_u64 tls_hp_new(gs_i32 cid, sl_u8 hp_key) {
    if (cid < 1 || cid > 3) return 0;
    int klen = (cid == 1) ? 16 : 32;
    if (hp_key.len != klen) return 0;
    gs_awslc_hp *hp = calloc(1, sizeof *hp);
    if (!hp) return 0;
    hp->cid = cid;
    if (cid == 3) {
        memcpy(hp->chacha_key, hp_key.data, 32);
        return (gs_u64)(uintptr_t)hp;
    }
    hp->ectx = EVP_CIPHER_CTX_new();
    if (!hp->ectx) { free(hp); return 0; }
    const EVP_CIPHER *c = (cid == 1) ? EVP_aes_128_ecb() : EVP_aes_256_ecb();
    if (EVP_EncryptInit_ex(hp->ectx, c, NULL, hp_key.data, NULL) != 1) {
        EVP_CIPHER_CTX_free(hp->ectx); free(hp); ERR_clear_error(); return 0;
    }
    EVP_CIPHER_CTX_set_padding(hp->ectx, 0);
    return (gs_u64)(uintptr_t)hp;
}
void tls_hp_free(gs_u64 h) {
    if (!h) return;
    gs_awslc_hp *hp = (gs_awslc_hp *)(uintptr_t)h;
    OPENSSL_cleanse(hp->chacha_key, sizeof hp->chacha_key);
    EVP_CIPHER_CTX_free(hp->ectx);
    free(hp);
}
/* RFC 9001 §5.4 header protection mask (5 bytes) from 16-byte sample. */
gs_i32 tls_hp_mask(gs_u64 h, gs_i32 cid, sl_u8 sample, sl_u8 out5) {
    if (!h || sample.len < 16 || out5.len < 5) return 0;
    gs_awslc_hp *hp = (gs_awslc_hp *)(uintptr_t)h;
    if (hp->cid != cid) return 0;
    if (cid == 3) {
        static const uint8_t zeros[5] = {0, 0, 0, 0, 0};
        uint32_t ctr = (uint32_t)sample.data[0] | ((uint32_t)sample.data[1] << 8)
                     | ((uint32_t)sample.data[2] << 16) | ((uint32_t)sample.data[3] << 24);
        CRYPTO_chacha_20(out5.data, zeros, 5, hp->chacha_key, sample.data + 4, ctr);
        return 1;
    }
    int outl = 0;
    unsigned char blk[16];
    if (EVP_EncryptUpdate(hp->ectx, blk, &outl, sample.data, 16) != 1 || outl < 16) { ERR_clear_error(); return 0; }
    memcpy(out5.data, blk, 5);
    return 1;
}

#else /* OpenSSL 3 */

static EVP_KDF *gs_hkdf_kdf = NULL;
gs_i32 tls_hkdf_expand(gs_i32 sha384, sl_u8 secret, sl_u8 info, sl_u8 out) {
    if (!gs_hkdf_kdf) gs_hkdf_kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!gs_hkdf_kdf) { ERR_clear_error(); return 0; }
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(gs_hkdf_kdf);
    if (!kctx) { ERR_clear_error(); return 0; }
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    OSSL_PARAM params[5] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, sha384 ? "SHA384" : "SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)secret.data, (size_t)secret.len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info.data, (size_t)info.len),
        OSSL_PARAM_construct_end()
    };
    int ok = EVP_KDF_derive(kctx, out.data, (size_t)out.len, params);
    EVP_KDF_CTX_free(kctx);
    if (ok != 1) { ERR_clear_error(); return 0; }
    return 1;
}

static EVP_CIPHER *gs_aead_ciph[4] = { NULL, NULL, NULL, NULL };
static const EVP_CIPHER *gs_get_aead(gs_i32 cid) {
    if (cid < 1 || cid > 3) return NULL;
    if (!gs_aead_ciph[cid]) {
        static const char *names[4] = { NULL, "AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305" };
        gs_aead_ciph[cid] = EVP_CIPHER_fetch(NULL, names[cid], NULL);
    }
    return gs_aead_ciph[cid];
}
gs_u64 tls_aead_new(gs_i32 cid, gs_i32 enc, sl_u8 key) {
    const EVP_CIPHER *c = gs_get_aead(cid);
    if (!c || key.len != EVP_CIPHER_get_key_length(c)) { ERR_clear_error(); return 0; }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { ERR_clear_error(); return 0; }
    int ok = enc ? EVP_EncryptInit_ex(ctx, c, NULL, key.data, NULL)
                 : EVP_DecryptInit_ex(ctx, c, NULL, key.data, NULL);
    if (ok != 1) { EVP_CIPHER_CTX_free(ctx); ERR_clear_error(); return 0; }
    return (gs_u64)(uintptr_t)ctx;
}
gs_i32 tls_aead_rekey(gs_u64 h, gs_i32 enc, sl_u8 key) {
    if (!h) return 0;
    EVP_CIPHER_CTX *ctx = (EVP_CIPHER_CTX *)(uintptr_t)h;
    if (key.len != EVP_CIPHER_CTX_get_key_length(ctx)) return 0;
    int ok = enc ? EVP_EncryptInit_ex(ctx, NULL, NULL, key.data, NULL)
                 : EVP_DecryptInit_ex(ctx, NULL, NULL, key.data, NULL);
    if (ok != 1) { ERR_clear_error(); return 0; }
    return 1;
}
void tls_aead_free(gs_u64 h) { if (h) EVP_CIPHER_CTX_free((EVP_CIPHER_CTX *)(uintptr_t)h); }
gs_i32 tls_aead_seal(gs_u64 h, sl_u8 nonce, sl_u8 aad, sl_u8 pt, gs_i32 inner_ct, sl_u8 out) {
    if (!h || nonce.len != 12 || aad.len < 0 || aad.len > 0x7fffffff || pt.len < 0 || pt.len > 0x7ffffff0) return 0;
    int64_t elen = pt.len + (inner_ct >= 0 ? 1 : 0);
    int64_t need = elen + 16;
    if (out.len < need) return 0;
    EVP_CIPHER_CTX *ctx = (EVP_CIPHER_CTX *)(uintptr_t)h;
    int outl = 0, fl = 0, pos = 0;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, nonce.data) != 1) goto fail;
    if (aad.len > 0 && EVP_EncryptUpdate(ctx, NULL, &outl, aad.data, (int)aad.len) != 1) goto fail;
    if (pt.len > 0) {
        if (EVP_EncryptUpdate(ctx, out.data, &outl, pt.data, (int)pt.len) != 1) goto fail_clean;
        pos = outl;
    }
    if (inner_ct >= 0) {
        unsigned char ct_b = (unsigned char)inner_ct;
        if (EVP_EncryptUpdate(ctx, out.data + pos, &outl, &ct_b, 1) != 1) goto fail_clean;
        pos += outl;
    }
    if (EVP_EncryptFinal_ex(ctx, out.data + pos, &fl) != 1) goto fail_clean;
    pos += fl;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out.data + pos) != 1) goto fail_clean;
    return 1;
fail_clean:
    if (elen > 0) OPENSSL_cleanse(out.data, (size_t)elen);
fail:
    ERR_clear_error();
    return 0;
}
gs_i32 tls_aead_open(gs_u64 h, sl_u8 nonce, sl_u8 aad, sl_u8 ct, sl_u8 out) {
    if (!h || nonce.len != 12 || aad.len < 0 || aad.len > 0x7fffffff || ct.len < 16 || ct.len - 16 > 0x7fffffff || out.len < ct.len - 16) return 0;
    EVP_CIPHER_CTX *ctx = (EVP_CIPHER_CTX *)(uintptr_t)h;
    int plen = (int)(ct.len - 16), outl = 0, fl = 0;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, nonce.data) != 1) goto fail;
    if (aad.len > 0 && EVP_DecryptUpdate(ctx, NULL, &outl, aad.data, (int)aad.len) != 1) goto fail;
    if (plen > 0 && EVP_DecryptUpdate(ctx, out.data, &outl, ct.data, plen) != 1) goto fail_clean;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(ct.data + plen)) != 1) goto fail_clean;
    if (EVP_DecryptFinal_ex(ctx, out.data + outl, &fl) != 1) goto fail_clean;
    return 1;
fail_clean:
    if (plen > 0) OPENSSL_cleanse(out.data, (size_t)plen);
fail:
    ERR_clear_error();
    return 0;
}

/* ---- QUIC TLS 1.3 handshake + HKDF-Extract + Header Protection bindings ---- */
gs_i32 tls_quic_native(void) { return 0; }
gs_u64 tls_conn_quic(gs_u64 x, sl_u8 tp) {
    SSL *s = SSL_new(GS_CTX(x));
    if (!s) return 0;
    gs_tls_conn *st = calloc(1, sizeof *st);
    if (!st || !SSL_set_ex_data(s, gs_tls_conn_idx, st)) { free(st); SSL_free(s); return 0; }
    st->sctx = GS_CTX(x);
    st->is_quic = 1;
    if (tp.len > 0) {
        st->q_tp = malloc((size_t)tp.len);
        if (!st->q_tp) { SSL_free(s); return 0; }
        memcpy(st->q_tp, tp.data, (size_t)tp.len);
        st->q_tpl = (size_t)tp.len;
    }
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_null());
    if (!rbio || !wbio) { BIO_free(rbio); BIO_free(wbio); SSL_free(s); return 0; }
    SSL_set_bio(s, rbio, wbio);
    SSL_set_accept_state(s);
    SSL_set_min_proto_version(s, TLS1_3_VERSION);
    SSL_set_max_early_data(s, 0);
    SSL_set_msg_callback(s, gs_qmsg_cb);
    return (gs_u64)(uintptr_t)s;
}
gs_i32 tls_quic_provide(gs_u64 c, gs_i32 level, sl_u8 data) { (void)c; (void)level; (void)data; return 0; }
gs_i32 tls_quic_feed(gs_u64 c, sl_u8 rec) {
    if (!c || rec.len <= 0 || rec.len > 0x7fffffff) return 0;
    return BIO_write(SSL_get_rbio(GS_SSL(c)), rec.data, (int)rec.len) == (int)rec.len;
}
gs_i32 tls_quic_take(gs_u64 c, gs_i32 *level, gs_rref out) {
    if (!c) return 0;
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || st->q_outl < 5) return 0;
    const unsigned char *p = st->q_out;
    size_t len = ((size_t)p[1] << 24) | ((size_t)p[2] << 16) | ((size_t)p[3] << 8) | p[4];
    if (5 + len > st->q_outl) { st->q_outl = 0; return 0; }
    *level = p[0];
    gs_bld_append_chunked(out, p + 5, (int64_t)len);
    size_t used = 5 + len;
    memmove(st->q_out, st->q_out + used, st->q_outl - used);
    st->q_outl -= used;
    return 1;
}
gs_i32 tls_quic_alert(gs_u64 c, gs_i32 *level) {
    if (!c) return 0;
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || !st->q_alert) return 0;
    int a = st->q_alert;
    *level = st->q_alert_lvl;
    st->q_alert = 0;
    return a;
}
gs_i32 tls_quic_peer_tp(gs_u64 c, gs_rref out) {
    if (!c) return 0;
    gs_tls_conn *st = gs_st(GS_SSL(c));
    if (!st || !st->q_ctp || st->q_ctpl == 0) return 0;
    gs_bld_append_chunked(out, st->q_ctp, (int64_t)st->q_ctpl);
    return 1;
}
/* which: 0 hs_rx, 1 hs_tx, 2 app_rx, 3 app_tx. Returns cipher id 1..3 (1 AES-128-GCM, 2 AES-256-GCM, 3 ChaCha20) or 0. */
gs_i32 tls_quic_secret(gs_u64 c, gs_i32 which, sl_u8 out) {
    if (!c) return 0;
    SSL *s = GS_SSL(c);
    gs_tls_conn *st = gs_st(s);
    if (!st) return 0;
    unsigned char *src = NULL; int *lenp = NULL;
    if (which == 0) { src = st->q_hs_rx; lenp = &st->q_hs_rxl; }
    else if (which == 1) { src = st->q_hs_tx; lenp = &st->q_hs_txl; }
    else if (which == 2) { src = st->rx_sec; lenp = &st->rx_seclen; }
    else if (which == 3) { src = st->tx_sec; lenp = &st->tx_seclen; }
    if (!src || *lenp <= 0 || out.len < *lenp) return 0;
    const SSL_CIPHER *ci = SSL_get_current_cipher(s);
    if (!ci) return 0;
    uint16_t pid = SSL_CIPHER_get_protocol_id(ci);
    gs_i32 cid = 0;
    if (pid == 0x1301 && *lenp == 32) cid = 1;
    else if (pid == 0x1302 && *lenp == 48) cid = 2;
    else if (pid == 0x1303 && *lenp == 32) cid = 3;
    else return 0;
    memcpy(out.data, src, (size_t)*lenp);
    OPENSSL_cleanse(src, (size_t)*lenp);
    *lenp = 0;
    return cid;
}
gs_i32 tls_hkdf_extract(gs_i32 sha384, sl_u8 salt, sl_u8 ikm, sl_u8 out) {
    if (!gs_hkdf_kdf) gs_hkdf_kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!gs_hkdf_kdf) { ERR_clear_error(); return 0; }
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(gs_hkdf_kdf);
    if (!kctx) { ERR_clear_error(); return 0; }
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    OSSL_PARAM params[5] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, sha384 ? "SHA384" : "SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt.data, (size_t)salt.len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm.data, (size_t)ikm.len),
        OSSL_PARAM_construct_end()
    };
    int ok = EVP_KDF_derive(kctx, out.data, (size_t)out.len, params);
    EVP_KDF_CTX_free(kctx);
    if (ok != 1) { ERR_clear_error(); return 0; }
    return 1;
}
static EVP_CIPHER *gs_hp_ciph[4] = { NULL, NULL, NULL, NULL };
static const EVP_CIPHER *gs_get_hp(gs_i32 cid) {
    if (cid < 1 || cid > 3) return NULL;
    if (!gs_hp_ciph[cid]) {
        static const char *names[4] = { NULL, "AES-128-ECB", "AES-256-ECB", "ChaCha20" };
        gs_hp_ciph[cid] = EVP_CIPHER_fetch(NULL, names[cid], NULL);
    }
    return gs_hp_ciph[cid];
}
gs_u64 tls_hp_new(gs_i32 cid, sl_u8 hp_key) {
    const EVP_CIPHER *c = gs_get_hp(cid);
    if (!c || hp_key.len != EVP_CIPHER_get_key_length(c)) { ERR_clear_error(); return 0; }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { ERR_clear_error(); return 0; }
    if (EVP_EncryptInit_ex(ctx, c, NULL, hp_key.data, NULL) != 1) { EVP_CIPHER_CTX_free(ctx); ERR_clear_error(); return 0; }
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    return (gs_u64)(uintptr_t)ctx;
}
void tls_hp_free(gs_u64 h) { if (h) EVP_CIPHER_CTX_free((EVP_CIPHER_CTX *)(uintptr_t)h); }
/* RFC 9001 §5.4 header protection mask (5 bytes) from 16-byte sample. */
gs_i32 tls_hp_mask(gs_u64 h, gs_i32 cid, sl_u8 sample, sl_u8 out5) {
    if (!h || sample.len < 16 || out5.len < 5) return 0;
    EVP_CIPHER_CTX *ctx = (EVP_CIPHER_CTX *)(uintptr_t)h;
    int outl = 0;
    if (cid == 3) {
        static const unsigned char zeros[5] = {0, 0, 0, 0, 0};
        if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, sample.data) != 1) { ERR_clear_error(); return 0; }
        if (EVP_EncryptUpdate(ctx, out5.data, &outl, zeros, 5) != 1 || outl < 5) { ERR_clear_error(); return 0; }
        return 1;
    }
    unsigned char blk[16];
    if (EVP_EncryptUpdate(ctx, blk, &outl, sample.data, 16) != 1 || outl < 16) { ERR_clear_error(); return 0; }
    memcpy(out5.data, blk, 5);
    return 1;
}

#endif
