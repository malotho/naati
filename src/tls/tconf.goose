// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// TLS server settings shared by ngx_http_ssl_module, ngx_stream_ssl_module and ngx_mail_ssl_module: the ssl_*
// directives of a server (unset until merged, as ngx_*_ssl_merge_srv_conf does), and the SSL context built from
// them (ngx_ssl_create and friends). The runtime side (handshakes, sessions, variables) is tls/tls.goose.
import std;
import core.sys;
import conf.parse;
import conf.values;
import conf.http_conf;
import conf.http_compile;
import conf.http_limit;
import conf.inet;
import tls.tocsp;

let TM_HTTP = 1;
let TM_STREAM = 2;
let TM_MAIL = 3;

let LZ_SSL_HTTP = 20;      // ssl_session_cache shared zones, per module (NGINX tags them with the module)
let LZ_SSL_STREAM = 21;
let LZ_SSL_MAIL = 22;

let TL_PROTO_DEFAULT = 0x60;   // NGX_SSL_TLSv1_2 | NGX_SSL_TLSv1_3
let TL_BUFSIZE = 16384;
// builtin session cache modes (NGX_SSL_*_SCACHE)
let TS_UNSET = -10;
let TS_OFF = -2;               // NGX_SSL_NO_SCACHE
let TS_NONE = -3;              // NGX_SSL_NONE_SCACHE
let TS_NO_BUILTIN = -4;        // shared only
let TS_DFLT_BUILTIN = -5;      // builtin, OpenSSL's default size

let TL_UNSET_STR = HStr { off: -1, len: 0 };

struct TlsConf {
    certs_start: i64 = 0, certs_n: i64 = -1,       // ssl_certificate (tl_strs), -1 unset
    keys_start: i64 = 0, keys_n: i64 = -1,         // ssl_certificate_key
    ccache: i64 = -2,                              // ssl_certificate_cache: -2 unset, -1 off, else tl_ccaches index
    pw: HStr = HStr { off: -1, len: 0 },           // ssl_password_file: NUL-separated passwords; off -1 unset
    pw_none: bool = true,
    compression: i64 = -1, prefer: i64 = -1, early: i64 = -1, reject: i64 = -1,
    protocols: i64 = 0,                            // bitmask; 0 unset (NGX_CONF_BITMASK_SET 1 once set)
    buffer_size: i64 = -1, verify: i64 = -1, verify_depth: i64 = -1,
    dhparam: HStr = HStr { off: -1, len: 0 }, ecdh: HStr = HStr { off: -1, len: 0 }, ciphers: HStr = HStr { off: -1, len: 0 },
    client_cert: HStr = HStr { off: -1, len: 0 }, trusted: HStr = HStr { off: -1, len: 0 }, crl: HStr = HStr { off: -1, len: 0 },
    cmds_start: i64 = 0, cmds_n: i64 = -1,         // ssl_conf_command key/value pairs (tl_strs)
    scache: i64 = TS_UNSET, zone: i64 = -1,        // ssl_session_cache (builtin mode or size), shared zone (lz_zones)
    timeout: i64 = -1, tickets: i64 = -1,
    tkeys_start: i64 = 0, tkeys_n: i64 = -1,       // ssl_session_ticket_key files (tl_strs)
    ocsp: i64 = -1, ocsp_responder: HStr = HStr { off: -1, len: 0 }, ocsp_cache: i64 = -2,
    oc_addr: u32 = 0, oc_port: i64 = 80, oc_host: HStr = HStr { off: -1, len: 0 }, oc_uri: HStr = HStr { off: -1, len: 0 },
    addr_start: i64 = 0, addr_n: i64 = 0,
    stapling: i64 = -1, stapling_verify: i64 = -1,
    stapling_file: HStr = HStr { off: -1, len: 0 }, stapling_responder: HStr = HStr { off: -1, len: 0 },
    alpn_start: i64 = 0, alpn_n: i64 = -1,         // stream ssl_alpn (tl_strs)
    hs_timeout: i64 = -1,                          // stream ssl_handshake_timeout
    // built
    ctx: u64 = 0,
    alpn_w: HStr = HStr { off: -1, len: 0 }, alpn_ok: bool = false,   // ALPN answer (wire format), set per connection at the ClientHello
    rs: i64 = -1, rs_timeout: i64 = 30000,        // the server's resolver (OCSP responders named in certificates)
    cv_start: i64 = 0, has_vars: bool = false,     // certificates with variables: 2 CVals per pair in tl_cvs
    chains_start: i64 = 0, chains_n: i64 = 0,      // loaded chains (tl_chains), for staples
    keys_blob: HStr = HStr { off: -1, len: 0 },    // ticket keys from files (tls_ctx_ticket_keys layout)
    shared_keys: bool = false,                     // rotating ticket keys in the session cache zone
    node: i64 = -1,                                // the server block (for messages)
}
struct TlsCCache { max: i64, valid: i64, inactive: i64 }

var tl_confs: TlsConf[>..<] = [];
var tl_strs: HStr[>..<] = [];
var tl_cvs: CVal[>..<] = [];
var tl_ccaches: TlsCCache[>..<] = [];
var tl_ctxs: u64[>..<] = [];        // every SSL_CTX this configuration made (freed with it)
var tl_chains: u64[>..<] = [];      // chains a configuration owns (none: the object cache owns them)
var tl_leaves: u64[>..<] = [];      // leaf certificates of the contexts, in load order (they name staples; the contexts hold them)
var tl_oc_addrs: GAddr[>..<] = []; // resolved IPv4/IPv6 responder addresses for ssl_ocsp_responder and ssl_stapling

// The cycle object cache (ngx_openssl_cache_module): certificates and keys loaded for contexts, kept across reloads
// (ssl_object_cache_inheritable) and reused while their file keeps its inode and mtime.
struct TlCfgItem { kind: i64 = 0, path: u8[..2048] = [], h: u64 = 0, dev: u64 = 0, ino: u64 = 0, mtime: i64 = 0, gen: i64 = 0 }
var tl_cfg_items: TlCfgItem[>..<] = [];
var tl_cfg_gen: i64 = 0;
fn tl_obj_free(kind: i64, h: u64) {
    if kind == 0 || kind == 2 { tls_chain_free(h); } else if kind == 1 { tls_pkey_free(h); } else { tls_crl_free(h); }
}

fn tl_reset() {
    tl_pw_mark = tl_pwb.len;
    tl_confs.clear(); tl_strs.clear(); tl_cvs.clear(); tl_ccaches.clear(); tl_ctxs.clear(); tl_chains.clear(); tl_leaves.clear();
    tl_oc_addrs.clear();
    tu_confs.clear();
    to_reset();
    var inherit = true;
    for i in nodes.len {
        if nodes[i].parent == -1 && node_name(i) == "ssl_object_cache_inheritable" && lower_eq(node_arg(i, 1), "off") { inherit = false; }
    }
    // a new cycle: its own cache, with the previous cycle's objects inherited (checked against their files)
    tl_cfg_gen++;
    var k = 0;
    while k < tl_cfg_items.len {
        let x = tl_cfg_items[k];
        if !inherit || x.gen < tl_cfg_gen - 1 { tl_obj_free(x.kind, x.h); remove_at(tl_cfg_items, k); } else { k++; }
    }
}

fn tl_mtime_same(a: i64, b: i64) -> bool {
    if a == b { return true; }
    // Whole-second utime() / coarse FS zeroes sub-second nanoseconds: compare whole seconds (ssl_cache_reload.t),
    // while sub-second kernel write timestamps detect same-second in-place replacements.
    if a % 1000000000 == 0 || b % 1000000000 == 0 {
        return div_euclid(a, 1000000000) == div_euclid(b, 1000000000);
    }
    return false;
}
fn tl_file_id(path: const u8[:], dev: u64&, ino: u64&, mtime: i64&) {
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    if io_stat(path, st) == 0 { dev = st.dev; ino = st.ino; mtime = st.mtime_ns; }
    else { dev = 0; ino = 0; mtime = 0; }
}
// A chain (kind 0), key (kind 1), CA list (kind 2) or CRL list (kind 3) through the object cache (ngx_ssl_cache_fetch):
// an object of this cycle is reused as is, one of the previous cycle while its file keeps dev, inode, and mtime.
// owned: the caller frees it (not cached).
fn tl_cfg_fetch(kind: i64, path: const u8[:], T: TlsConf&, owned: bool&, e: u8[>..]&) -> u64 {
    owned = true;
    let data = path.len >= 5 && path[..5] == "data:";
    let file = !data && !(path.len >= 7 && path[..7] == "engine:") && !(path.len >= 6 && path[..6] == "store:");
    if path.len <= 2048 {
        for &x in tl_cfg_items {
            if x.gen == tl_cfg_gen && x.kind == kind && x.path[..] == path { owned = false; return x.h; }
        }
    }
    var dev: u64 = 0;
    var ino: u64 = 0;
    var mt: i64 = 0;
    if file { tl_file_id(path, dev, ino, mt); }
    if path.len <= 2048 {
        for &x, i in tl_cfg_items {
            if x.gen != tl_cfg_gen - 1 || x.kind != kind || !(x.path[..] == path) { continue; }
            if !file || (ino != 0 && x.dev == dev && x.ino == ino && tl_mtime_same(x.mtime, mt)) {
                var y = x;
                y.gen = tl_cfg_gen;
                tl_cfg_items.push(y);
                remove_at(tl_cfg_items, i);
                owned = false;
                return y.h;
            }
            break;
        }
    }
    var h: u64 = 0;
    var enc: i32 = 0;
    if kind == 0 || kind == 2 { h = tls_chain_load(path, if kind == 2 { 1 } else { 0 }, e); }
    else if kind == 1 { h = tl_pkey_load(path, tl_passwords(T), !T.pw_none, enc, e); }
    else { h = tls_crl_load(path, e); }
    if h == 0 || path.len > 2048 || enc != 0 { return h; }
    var x = TlCfgItem { kind: kind, h: h, dev: dev, ino: ino, mtime: mt, gen: tl_cfg_gen };
    x.path.append(path);
    tl_cfg_items.push(x);
    owned = false;
    return h;
}
// Frees the SSL objects of a configuration that is no longer used.
fn tl_free_objects(ctxs: const u64[:], chains: const u64[:]) {
    for x in ctxs { tls_ctx_free(x); }
    for h in chains { tls_chain_free(h); }
}

fn tl_new() -> i64 {
    tl_confs.push(TlsConf {});
    return tl_confs.len - 1;
}

fn tl_set(s: HStr) -> bool { return s.off >= 0; }
fn tl_s(s: HStr) -> u8[:] { return if s.off < 0 { hc_text[0..0] } else { hs(s) }; }

let TL_DIRS = [
    "ssl_certificate", "ssl_certificate_key", "ssl_certificate_cache", "ssl_password_file", "ssl_certificate_compression",
    "ssl_dhparam", "ssl_ecdh_curve", "ssl_protocols", "ssl_ciphers", "ssl_buffer_size", "ssl_verify_client",
    "ssl_verify_depth", "ssl_client_certificate", "ssl_trusted_certificate", "ssl_prefer_server_ciphers",
    "ssl_session_cache", "ssl_session_tickets", "ssl_session_ticket_key", "ssl_session_timeout", "ssl_crl", "ssl_ocsp",
    "ssl_ocsp_responder", "ssl_ocsp_cache", "ssl_stapling", "ssl_stapling_file", "ssl_stapling_responder",
    "ssl_stapling_verify", "ssl_early_data", "ssl_conf_command", "ssl_reject_handshake", "ssl_ech_file", "ssl_alpn",
    "ssl_handshake_timeout",
];
fn tl_is_directive(name: const u8[:]) -> bool {
    for d in TL_DIRS { if d == name { return true; } }
    return false;
}

fn tl_ieq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for k in a.len {
        let x = if a[k] >= 'A' && a[k] <= 'Z' { a[k] + 32 } else { a[k] };
        let y = if b[k] >= 'A' && b[k] <= 'Z' { b[k] + 32 } else { b[k] };
        if x != y { return false; }
    }
    return true;
}
fn tl_flag(n: i64) -> i64 { return if lower_eq(node_arg(n, 1), "on") { 1 } else { 0 }; }

// A list directive (conf_set_str_array_slot / keyval): the block's own entries replace inherited ones; entries of
// one block are contiguous in tl_strs only if no other list grows in between, so a list is copied to the end
// when it grows after another one.
fn tl_list_push(start: i64&, n: i64&, v: HStr) {
    if n <= 0 { start = tl_strs.len; n = 0; }
    else if start + n != tl_strs.len {
        let s0 = tl_strs.len;
        for k in n { tl_strs.push(tl_strs[start + k]); }
        start = s0;
    }
    tl_strs.push(v);
    n++;
}

fn tl_zone_kind(m: i64) -> i64 { return if m == TM_HTTP { LZ_SSL_HTTP } else if m == TM_STREAM { LZ_SSL_STREAM } else { LZ_SSL_MAIL }; }

// ngx_*_ssl_session_cache
fn tl_session_cache(n: i64, T: TlsConf&, m: i64) -> bool {
    for i in 1..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        if v == "off" { T.scache = TS_OFF; continue; }
        if v == "none" { T.scache = TS_NONE; continue; }
        if v == "builtin" { T.scache = TS_DFLT_BUILTIN; continue; }
        if v.len > 8 && v[..8] == "builtin:" {
            let k = ngx_atoi(v[8..]);
            if k == -1 { return hc_fail(n, str("invalid session cache \"", v, "\"")); }
            T.scache = k;
            continue;
        }
        if v.len > 7 && v[..7] == "shared:" {
            var j = 7;
            while j < v.len && v[j] != ':' { j++; }
            if j == 7 || j == v.len { return hc_fail(n, str("invalid session cache \"", v, "\"")); }
            let size = ngx_parse_size(v[j + 1..]);
            if size == -1 { return hc_fail(n, str("invalid session cache \"", v, "\"")); }
            if size < 8 * 4096 { return hc_fail(n, str("session cache \"", v, "\" is too small")); }
            let zi = lz_add(n, v[7..j], size, tl_zone_kind(m));
            if zi < 0 { return false; }
            T.zone = zi;
            continue;
        }
        return hc_fail(n, str("invalid session cache \"", v, "\""));
    }
    if T.zone >= 0 && T.scache == TS_UNSET { T.scache = TS_NO_BUILTIN; }
    return true;
}

// ngx_ssl_read_password_file: non-empty lines (CR LF or LF), NUL-separated; an empty file is one empty password.
fn tl_password_file(n: i64, T: TlsConf&) -> bool {
    if tl_set(T.pw) || !T.pw_none { return hc_dir_fail(n, "is duplicate"); }
    var path: u8[>..] = [];
    let v = node_arg(n, 1);
    if !(v.len > 0 && v[0] == '/') { path.append(conf_prefix); }
    path.append(v);
    var buf: u8[>..] = [];
    var stage: i32 = 0;
    let got = io_slurp(path, buf, stage);
    if got < 0 {
        for k in buf.len { buf[k] = 0; }
        var m: u8[>..] = [];
        format(m, if stage == 1 { "open() \"" } else { "read() \"" }, path, "\" failed (", -got, ": ");
        io_strerror(-got as i32, m);
        m.push(')');
        return hc_fail(n, m);
    }
    let off = tl_pwb.len;
    var count = 0;
    var s = 0;
    for i in got + 1 {
        if i < got && buf[i] != 10 { continue; }
        var e2 = i;
        if i == got && s == i { break; }
        if e2 > s && buf[e2 - 1] == 13 { e2--; }
        if e2 > s {
            if count > 0 { tl_pwb.push(0); }
            tl_pwb.append(buf[s..e2]);
            count++;
        }
        s = i + 1;
    }
    for k in buf.len { buf[k] = 0; }
    T.pw = HStr { off: off, len: tl_pwb.len - off };
    T.pw_none = false;
    return true;
}

// ngx_*_ssl_certificate_cache
fn tl_certificate_cache(n: i64, T: TlsConf&) -> bool {
    if T.ccache != -2 { return hc_dir_fail(n, "is duplicate"); }
    var max = 0;
    var inactive = 10;
    var valid = 60;
    var off = false;
    for i in 1..node_nargs(n) + 1 {
        let v = node_arg(n, i);
        if v.len >= 4 && v[..4] == "max=" {
            max = ngx_atoi(v[4..]);
            if max <= 0 { return hc_fail(n, str("invalid parameter \"", v, "\"")); }
            continue;
        }
        if v.len >= 9 && v[..9] == "inactive=" {
            inactive = ngx_parse_time(v[9..], true);
            if inactive == -1 { return hc_fail(n, str("invalid parameter \"", v, "\"")); }
            continue;
        }
        if v.len >= 6 && v[..6] == "valid=" {
            valid = ngx_parse_time(v[6..], true);
            if valid == -1 { return hc_fail(n, str("invalid parameter \"", v, "\"")); }
            continue;
        }
        if v == "off" { off = true; continue; }
        return hc_fail(n, str("invalid parameter \"", v, "\""));
    }
    if off { T.ccache = -1; return true; }
    if max == 0 { return hc_fail(n, "\"ssl_certificate_cache\" must have the \"max\" parameter"); }
    tl_ccaches.push(TlsCCache { max: max, valid: valid, inactive: inactive });
    T.ccache = tl_ccaches.len - 1;
    return true;
}

let TL_PROTO_NAMES = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

// One ssl_* directive of server configuration ti. m: TM_*. false with hc_err set.
fn tl_apply(n: i64, ti: i64, m: i64) -> bool {
    var T .= tl_confs[ti];
    let name = node_name(n);
    if name == "ssl_certificate" { tl_list_push(T.certs_start, T.certs_n, hs_add(node_arg(n, 1))); return true; }
    if name == "ssl_certificate_key" { tl_list_push(T.keys_start, T.keys_n, hs_add(node_arg(n, 1))); return true; }
    if name == "ssl_certificate_cache" { return tl_certificate_cache(n, T); }
    if name == "ssl_password_file" { return tl_password_file(n, T); }
    if name == "ssl_certificate_compression" { T.compression = tl_flag(n); return true; }
    if name == "ssl_dhparam" { T.dhparam = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_ecdh_curve" { T.ecdh = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_protocols" {
        for i in 1..node_nargs(n) + 1 {
            let v = node_arg(n, i);
            var bit = 0;
            for p, k in TL_PROTO_NAMES { if tl_ieq(v, p) { bit = 2 << k; } }
            if bit == 0 { return hc_fail(n, str("invalid value \"", v, "\"")); }
            if (T.protocols & bit) != 0 { hc_warn(n, str("duplicate value \"", v, "\"")); }
            T.protocols |= bit | 1;
        }
        return true;
    }
    if name == "ssl_ciphers" { T.ciphers = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_buffer_size" { T.buffer_size = ngx_parse_size(node_arg(n, 1)); return true; }
    if name == "ssl_verify_client" {
        if T.verify != -1 { return hc_dir_fail(n, "is duplicate"); }
        let v = node_arg(n, 1);
        if v == "off" { T.verify = 0; } else if v == "on" { T.verify = 1; } else if v == "optional" { T.verify = 2; }
        else if v == "optional_no_ca" { T.verify = 3; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    if name == "ssl_verify_depth" { T.verify_depth = ngx_atoi(node_arg(n, 1)); return true; }
    if name == "ssl_client_certificate" { T.client_cert = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_trusted_certificate" { T.trusted = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_prefer_server_ciphers" { T.prefer = tl_flag(n); return true; }
    if name == "ssl_session_cache" { return tl_session_cache(n, T, m); }
    if name == "ssl_session_tickets" { T.tickets = tl_flag(n); return true; }
    if name == "ssl_session_ticket_key" { tl_list_push(T.tkeys_start, T.tkeys_n, hs_add(node_arg(n, 1))); return true; }
    if name == "ssl_session_timeout" { T.timeout = ngx_parse_time(node_arg(n, 1), true); return true; }
    if name == "ssl_crl" { T.crl = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_ocsp" {
        if T.ocsp != -1 { return hc_dir_fail(n, "is duplicate"); }
        let v = node_arg(n, 1);
        if v == "off" { T.ocsp = 0; } else if v == "on" { T.ocsp = 1; } else if v == "leaf" { T.ocsp = 2; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    if name == "ssl_ocsp_responder" { T.ocsp_responder = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_ocsp_cache" { return tl_ocsp_cache(n, T, m); }
    if name == "ssl_stapling" { T.stapling = tl_flag(n); return true; }
    if name == "ssl_stapling_file" { T.stapling_file = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_stapling_responder" { T.stapling_responder = hs_add(node_arg(n, 1)); return true; }
    if name == "ssl_stapling_verify" { T.stapling_verify = tl_flag(n); return true; }
    if name == "ssl_early_data" { T.early = tl_flag(n); return true; }
    if name == "ssl_reject_handshake" { T.reject = tl_flag(n); return true; }
    if name == "ssl_conf_command" {
        tl_list_push(T.cmds_start, T.cmds_n, hs_add(node_arg(n, 1)));
        tl_list_push(T.cmds_start, T.cmds_n, hs_add(node_arg(n, 2)));
        return true;
    }
    if name == "ssl_ech_file" { return hc_fail(n, "\"ssl_ech_file\" is not supported on this platform"); }
    if name == "ssl_alpn" {
        for i in 1..node_nargs(n) + 1 {
            let v = node_arg(n, i);
            if v.len > 255 { return hc_fail(n, str("protocol too long \"", v, "\"")); }
            tl_list_push(T.alpn_start, T.alpn_n, hs_add(v));
        }
        return true;
    }
    if name == "ssl_handshake_timeout" { T.hs_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    return hc_unsupported(n);
}

fn tl_ocsp_cache(n: i64, T: TlsConf&, m: i64) -> bool {
    if T.ocsp_cache != -2 { return hc_dir_fail(n, "is duplicate"); }
    let v = node_arg(n, 1);
    if v == "off" { T.ocsp_cache = -1; return true; }
    if v.len <= 7 || !(v[..7] == "shared:") { return hc_fail(n, str("invalid OCSP cache \"", v, "\"")); }
    var j = 7;
    while j < v.len && v[j] != ':' { j++; }
    if j == 7 || j == v.len { return hc_fail(n, str("invalid OCSP cache \"", v, "\"")); }
    let size = ngx_parse_size(v[j + 1..]);
    if size == -1 { return hc_fail(n, str("invalid OCSP cache \"", v, "\"")); }
    if size < 8 * 4096 { return hc_fail(n, str("OCSP cache \"", v, "\" is too small")); }
    let zi = lz_add(n, v[7..j], size, tl_zone_kind(m) + 10);
    if zi < 0 { return false; }
    T.ocsp_cache = zi;
    return true;
}

fn tl_inherit(v: i64&, p: i64, def: i64) { if v == -1 { v = if p != -1 { p } else { def }; } }
fn tl_inherit_s(v: HStr&, p: HStr, def: const u8[:]) {
    if v.off >= 0 { return; }
    v = if p.off >= 0 { p } else { hs_add(def) };
}

// ngx_*_ssl_merge_srv_conf, values only (the context is built by tl_build). P: the parent (main or http level),
// itself unmerged: unset parent values take the defaults.
fn tl_merge(ti: i64, pi: i64) {
    let P = tl_confs[pi];
    var T .= tl_confs[ti];
    tl_inherit(T.timeout, P.timeout, 300);
    tl_inherit(T.prefer, P.prefer, 0);
    tl_inherit(T.compression, P.compression, 0);
    tl_inherit(T.early, P.early, 0);
    tl_inherit(T.reject, P.reject, 0);
    if T.protocols == 0 { T.protocols = if P.protocols != 0 { P.protocols } else { 1 | TL_PROTO_DEFAULT }; }
    tl_inherit(T.buffer_size, P.buffer_size, TL_BUFSIZE);
    tl_inherit(T.verify, P.verify, 0);
    tl_inherit(T.verify_depth, P.verify_depth, 1);
    if T.certs_n == -1 { T.certs_start = P.certs_start; T.certs_n = P.certs_n; }
    if T.keys_n == -1 { T.keys_start = P.keys_start; T.keys_n = P.keys_n; }
    if T.ccache == -2 { T.ccache = P.ccache; }
    if !tl_set(T.pw) && T.pw_none { T.pw = P.pw; T.pw_none = P.pw_none; }
    tl_inherit_s(T.dhparam, P.dhparam, "");
    tl_inherit_s(T.client_cert, P.client_cert, "");
    tl_inherit_s(T.trusted, P.trusted, "");
    tl_inherit_s(T.crl, P.crl, "");
    tl_inherit_s(T.ecdh, P.ecdh, "auto");
    tl_inherit_s(T.ciphers, P.ciphers, "HIGH:!aNULL:!MD5");
    if T.cmds_n == -1 { T.cmds_start = P.cmds_start; T.cmds_n = P.cmds_n; }
    tl_inherit(T.ocsp, P.ocsp, 0);
    tl_inherit_s(T.ocsp_responder, P.ocsp_responder, "");
    if T.ocsp_cache == -2 { T.ocsp_cache = P.ocsp_cache; }
    tl_inherit(T.stapling, P.stapling, 0);
    tl_inherit(T.stapling_verify, P.stapling_verify, 0);
    tl_inherit_s(T.stapling_file, P.stapling_file, "");
    tl_inherit_s(T.stapling_responder, P.stapling_responder, "");
    if T.scache == TS_UNSET { T.scache = if P.scache != TS_UNSET { P.scache } else { TS_NONE }; }
    if T.zone < 0 { T.zone = P.zone; }
    tl_inherit(T.tickets, P.tickets, 1);
    if T.tkeys_n == -1 { T.tkeys_start = P.tkeys_start; T.tkeys_n = P.tkeys_n; }
    if T.alpn_n == -1 { T.alpn_start = P.alpn_start; T.alpn_n = P.alpn_n; }
    tl_inherit(T.hs_timeout, P.hs_timeout, 60000);
}

// "[emerg]" text with the OpenSSL error queue appended (ngx_ssl_error)
fn tl_err(msg: const u8[:]) -> bool {
    hc_err.clear();
    hc_err.append(msg);
    tls_errors(hc_err);
    return false;
}

// A certificate or key path as ngx_ssl_cache keys it: data:/engine:/store: kept, else relative to the conf prefix.
fn tl_path(out: u8[>..]&, v: const u8[:]) {
    if (v.len >= 5 && v[..5] == "data:") || (v.len >= 7 && v[..7] == "engine:") || (v.len >= 6 && v[..6] == "store:")
        || (v.len > 0 && v[0] == '/') { out.append(v); return; }
    out.append(conf_prefix);
    out.append(v);
}

fn tl_passwords(T: TlsConf&) -> u8[:] { return if T.pw.off < 0 { tl_pwb[0..0] } else { tl_pwb[T.pw.off..T.pw.off + T.pw.len] }; }

// Loads cert/key pair k into the context (ngx_ssl_certificate).
fn tl_load_pair(T: TlsConf&, k: i64) -> bool {
    var cp: u8[>..] = [];
    tl_path(cp, hs(tl_strs[T.certs_start + k]));
    var e: u8[>..] = [];
    var co = true;
    let chain = tl_cfg_fetch(0, cp, T, co, e);
    if chain == 0 { return tl_err(str("cannot load certificate \"", cp, "\": ", e)); }
    if co { tl_chains.push(chain); }
    tl_leaves.push(tls_chain_leaf(chain));
    T.chains_n++;
    var kp: u8[>..] = [];
    tl_path(kp, hs(tl_strs[T.keys_start + k]));
    var e2: u8[>..] = [];
    var ko = true;
    let pk = tl_cfg_fetch(1, kp, T, ko, e2);
    if pk == 0 { return tl_err(str("cannot load certificate key \"", kp, "\": ", e2)); }
    let r = tls_use_cert(T.ctx, 0, chain, pk);
    if ko { tls_pkey_free(pk); }
    if r == 0 { return tl_err(str("SSL_CTX_use_certificate(\"", cp, "\") failed")); }
    if r == -1 { return tl_err(str("SSL_CTX_set0_chain(\"", cp, "\") failed")); }
    if r < -1 { return tl_err(str("SSL_CTX_use_PrivateKey(\"", kp, "\") failed")); }
    return true;
}

fn tl_add_ca(T: TlsConf&, path: HStr, client_list: bool) -> bool {
    var p: u8[>..] = [];
    tl_path(p, hs(path));
    var e: u8[>..] = [];
    var owned = true;
    let chain = tl_cfg_fetch(2, p, T, owned, e);
    if chain == 0 { return tl_err(str("cannot load certificate \"", p, "\": ", e)); }
    let ok = tls_ctx_add_ca(T.ctx, chain, if client_list { 1 } else { 0 });
    if owned { tls_chain_free(chain); }
    if ok == 0 { return tl_err(str("X509_STORE_add_cert(\"", p, "\") failed")); }
    return true;
}

fn tl_add_crl(T: TlsConf&, p: const u8[:]) -> bool {
    var e: u8[>..] = [];
    var owned = true;
    let h = tl_cfg_fetch(3, p, T, owned, e);
    if h == 0 { return tl_err(str("cannot load CRL \"", p, "\": ", e)); }
    let ok = tls_ctx_add_crl(T.ctx, h);
    if owned { tls_crl_free(h); }
    if ok == 0 { return tl_err(str("X509_STORE_add_crl(\"", p, "\") failed")); }
    return true;
}

// ssl_session_ticket_key files: 48 or 80 bytes each, in the layout of tls_ctx_ticket_keys.
// Kept out of hc_text in a caller-owned scratch buffer that is cleansed immediately after loading into OpenSSL.
fn tl_ticket_keys(T: TlsConf&, blob: u8[>..<]&) -> bool {
    blob.clear();
    for k in T.tkeys_n {
        var p: u8[>..] = [];
        let v = hs(tl_strs[T.tkeys_start + k]);
        if !(v.len > 0 && v[0] == '/') { p.append(conf_prefix); }
        p.append(v);
        var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
        let e = io_stat(p, st);
        if e != 0 {
            hc_err.clear();
            format(hc_err, "open() \"", p, "\" failed (", -e, ": ");
            io_strerror(-e, hc_err);
            hc_err.push(')');
            tls_cleanse(blob[..]);
            return false;
        }
        if st.size != 48 && st.size != 80 {
            hc_err.clear();
            format(hc_err, "\"", p, "\" must be 48 or 80 bytes");
            tls_cleanse(blob[..]);
            return false;
        }
        var b: u8[80] = [0; 80];
        let nr = io_read_file(p, b[..st.size]);
        if nr != st.size {
            tls_cleanse(b[..]);
            tls_cleanse(blob[..]);
            hc_err.clear();
            if nr < 0 {
                format(hc_err, "open() \"", p, "\" failed (", -nr, ": ");
                io_strerror((-nr) as i32, hc_err);
                hc_err.push(')');
            } else {
                format(hc_err, "read() \"", p, "\" returned only ", nr, " of ", st.size);
            }
            return false;
        }
        var key: u8[83] = [0; 83];
        for i in 16 { key[i] = b[i]; }
        if st.size == 48 {
            for i in 16 { key[48 + i] = b[16 + i]; key[16 + i] = b[32 + i]; }
            key[80] = 1;
        } else {
            for i in 64 { key[16 + i] = b[16 + i]; }
            key[80] = 2;
        }
        key[81] = 1;      // expire set: a non-default key renews the ticket (TLSv1.2)
        key[82] = 1;      // TLSv1.3 tickets are always renewed
        blob.append(key[..]);
        tls_cleanse(b[..]);
        tls_cleanse(key[..]);
    }
    if blob.len > 81 { blob[81] = 0; }   // the first key encrypts: tickets under it are not renewed
    return true;
}

// Builds the SSL context of server configuration ti (merged) as ngx_*_ssl_merge_srv_conf does. sess: the session
// id context name ("HTTP", "STREAM", "MAIL"). alpn: the server ALPN list in wire format (http), empty for none.
// false with hc_err set.
fn tl_build(ti: i64, m: i64, sess: const u8[:], alpn: const u8[:], alpn_on: bool) -> bool {
    var T .= tl_confs[ti];
    if T.certs_n > 0 {
        if T.keys_n < T.certs_n {
            hc_err.clear();
            format(hc_err, "no \"ssl_certificate_key\" is defined for certificate \"", hs(tl_strs[T.certs_start + T.certs_n - 1]), "\"");
            return false;
        }
    } else if T.reject != 1 { return true; }
    tls_clear_errors();
    T.ctx = tls_ctx_new(T.protocols, 1);
    if T.ctx == 0 { return tl_err("SSL_CTX_new() failed"); }
    tl_ctxs.push(T.ctx);
    T.alpn_ok = alpn_on;
    T.alpn_w = hs_add(alpn);
    if tls_ctx_ciphers(T.ctx, tl_s(T.ciphers), if T.prefer == 1 { 1 } else { 0 }) == 0 {
        return tl_err(str("SSL_CTX_set_cipher_list(\"", tl_s(T.ciphers), "\") failed"));
    }
    // certificates: with variables they are loaded per connection
    T.has_vars = false;
    if T.certs_n > 0 {
        for k in T.certs_n {
            if position(hs(tl_strs[T.certs_start + k]), '$') >= 0 || position(hs(tl_strs[T.keys_start + k]), '$') >= 0 { T.has_vars = true; }
        }
    }
    T.chains_start = tl_leaves.len;
    T.chains_n = 0;
    if T.has_vars {
        T.cv_start = tl_cvs.len;
        for k in T.certs_n {
            var msg: u8[>..] = [];
            var cv = CVal {};
            if !hc_compile_cv(hs(tl_strs[T.certs_start + k]), cv, msg) { hc_err.clear(); hc_err.append(msg); return false; }
            tl_cvs.push(cv);
            var kv = CVal {};
            if !hc_compile_cv(hs(tl_strs[T.keys_start + k]), kv, msg) { hc_err.clear(); hc_err.append(msg); return false; }
            tl_cvs.push(kv);
        }
        tls_ctx_cert_pause(T.ctx, 1);
    } else if T.certs_n > 0 {
        for k in T.certs_n { if !tl_load_pair(T, k) { return false; } }
        if T.compression == 1 {
            var w: u8[>..] = [];
            format(w, "\"ssl_certificate_compression\" ignored, not supported\n");
            hc_warns.append(w);
        }
    }
    if T.verify > 0 {
        if T.verify != 3 && hs(T.client_cert).len == 0 && hs(T.trusted).len == 0 {
            hc_err.clear();
            format(hc_err, "no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client");
            return false;
        }
        tls_ctx_verify(T.ctx, 1, T.verify_depth as i32);
        if hs(T.client_cert).len > 0 && !tl_add_ca(T, T.client_cert, true) { return false; }
    }
    tls_ctx_verify(T.ctx, 0, T.verify_depth as i32);
    if hs(T.trusted).len > 0 && !tl_add_ca(T, T.trusted, false) { return false; }
    if hs(T.crl).len > 0 {
        var p: u8[>..] = [];
        tl_path(p, hs(T.crl));
        if !tl_add_crl(T, p) { return false; }
    }
    if T.ocsp > 0 && T.verify == 3 {
        hc_err.clear();
        format(hc_err, "\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"");
        return false;
    }
    if T.ocsp > 0 && tl_set(T.ocsp_responder) && T.ocsp_responder.len > 0 {
        var url: u8[>..] = [];
        url.append(hs(T.ocsp_responder));
        if url.len <= 7 || !tl_ieq(url[..7], "http://") {
            return tl_err(str("invalid URL prefix in OCSP responder \"", url, "\" in \"ssl_ocsp_responder\""));
        }
        var e: u8[>..] = [];
        if !to_parse_url(url, T.oc_host, T.oc_port, T.oc_uri, T.oc_addr, T.addr_start, T.addr_n, e) {
            return tl_err(str(e, " in OCSP responder \"", url[7..], "\" in \"ssl_ocsp_responder\""));
        }
    }
    if hs(T.dhparam).len > 0 {
        var p: u8[>..] = [];
        tl_path(p, hs(T.dhparam));
        let r = tls_ctx_dhparam(T.ctx, p);
        if r == 0 { return tl_err(str("BIO_new_file(\"", p, "\") failed")); }
        if r == -1 { return tl_err(str("PEM_read_bio_Parameters(\"", p, "\") failed")); }
        if r == -2 { return tl_err(str("SSL_CTX_set0_tmp_dh_pkey(\"", p, "\") failed")); }
    }
    if tls_ctx_ecdh_curve(T.ctx, tl_s(T.ecdh)) == 0 {
        return tl_err(str("SSL_CTX_set1_curves_list(\"", tl_s(T.ecdh), "\") failed"));
    }
    // session cache
    tls_ctx_timeout(T.ctx, T.timeout);
    var names: u8[>..] = [];
    if T.has_vars {
        for k in T.certs_n { if k > 0 { names.push(0); } names.append(hs(tl_strs[T.certs_start + k])); }
    }
    if tls_ctx_sid_ctx(T.ctx, sess, names) == 0 { return tl_err("SSL_CTX_set_session_id_context() failed"); }
    let mode = if T.scache == TS_OFF { 0 } else if T.scache == TS_NONE { 1 }
               else if T.zone >= 0 && T.scache == TS_NO_BUILTIN { 3 } else if T.zone >= 0 { 4 } else { 2 };
    let size = if T.scache >= 0 { T.scache } else { -1 };
    tls_ctx_session_cache(T.ctx, mode as i32, size);
    if T.tickets == 0 { tls_ctx_options(T.ctx, tls_op_no_ticket(), 0); }
    T.shared_keys = false;
    if T.tkeys_n > 0 {
        var tblob: u8[>..<] = [];
        if !tl_ticket_keys(T, tblob) { return false; }
        tls_ctx_ticket_keys(T.ctx, tblob[..]);
        tls_cleanse(tblob[..]);
    } else if T.zone >= 0 && T.tickets != 0 && mode >= 3 {
        T.shared_keys = true;
    }
    if T.stapling == 1 && T.compression == 1 {
        hc_err.clear();
        format(hc_err, "\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\"");
        return false;
    }
    if T.stapling == 1 && !T.has_vars && !tl_stapling(T) { return false; }
    if T.early == 1 {
        hc_warns.append("\"ssl_early_data\" is not supported on this platform, ignored\n");
    }
    if T.cmds_n > 0 {
        let cc = tls_conf_begin(T.ctx);
        if cc == 0 { return tl_err("SSL_CONF_CTX_new() failed"); }
        var k = 0;
        while k + 1 < T.cmds_n {
            let key = hs(tl_strs[T.cmds_start + k]);
            var val: u8[>..] = [];
            let ty = tls_conf_type(cc, key);
            let v0 = hs(tl_strs[T.cmds_start + k + 1]);
            if (ty == 2 || ty == 3) && !(v0.len > 0 && v0[0] == '/') { val.append(conf_prefix); }
            val.append(v0);
            if tls_conf_cmd(cc, key, val) == 0 {
                tls_conf_finish(cc, 0);
                return tl_err(str("SSL_CONF_cmd(\"", key, "\", \"", val, "\") failed"));
            }
            k += 2;
        }
        if tls_conf_finish(cc, 1) == 0 { return tl_err("SSL_CONF_finish() failed"); }
    }
    return true;
}

// ---- upstream (client) TLS: proxy_ssl_* of http locations and stream servers ----
struct TlsUp {
    protocols: i64 = 0, ciphers: HStr = HStr { off: -1, len: 0 },
    name: CVal = CVal {}, has_name: bool = false, server_name: i64 = -1,
    verify: i64 = -1, verify_depth: i64 = -1,
    trusted: HStr = HStr { off: -1, len: 0 }, crl: HStr = HStr { off: -1, len: 0 },
    cert: HStr = HStr { off: -1, len: 0 }, key: HStr = HStr { off: -1, len: 0 },
    cert_cv: CVal = CVal {}, key_cv: CVal = CVal {}, cert_vars: bool = false,
    ccache: i64 = -2, pw: HStr = HStr { off: -1, len: 0 }, pw_none: bool = true,
    cmds_start: i64 = 0, cmds_n: i64 = -1, session_reuse: i64 = -1,
    own_cmds: bool = false, own_pw: bool = false, own_cc: bool = false,
    ctx: u64 = 0, built: bool = false,
}
var tu_confs: TlsUp[>..<] = [];

fn tu_is_directive(suffix: const u8[:]) -> bool {
    return suffix == "ssl_protocols" || suffix == "ssl_ciphers" || suffix == "ssl_name" || suffix == "ssl_server_name"
        || suffix == "ssl_verify" || suffix == "ssl_verify_depth" || suffix == "ssl_trusted_certificate" || suffix == "ssl_crl"
        || suffix == "ssl_certificate" || suffix == "ssl_certificate_key" || suffix == "ssl_certificate_cache"
        || suffix == "ssl_password_file" || suffix == "ssl_conf_command" || suffix == "ssl_session_reuse";
}

// A configuration of its own for a block that sets proxy_ssl_*: a copy of the inherited one (unset values stay
// unset and take the defaults at build time, as merging with the parent would).
fn tu_own(cur: i64) -> i64 {
    var t = if cur >= 0 { tu_confs[cur] } else { TlsUp {} };
    t.ctx = 0; t.built = false; t.own_cmds = false; t.own_pw = false; t.own_cc = false;
    tu_confs.push(t);
    return tu_confs.len - 1;
}

// One proxy_ssl_* directive (suffix: the name after "proxy_"), into configuration ui.
fn tu_apply(n: i64, ui: i64, suffix: const u8[:]) -> bool {
    var U .= tu_confs[ui];
    if suffix == "ssl_protocols" {
        for i in 1..node_nargs(n) + 1 {
            let v = node_arg(n, i);
            var bit = 0;
            for p, k in TL_PROTO_NAMES { if tl_ieq(v, p) { bit = 2 << k; } }
            if bit == 0 { return hc_fail(n, str("invalid value \"", v, "\"")); }
            if (U.protocols & bit) != 0 { hc_warn(n, str("duplicate value \"", v, "\"")); }
            U.protocols |= bit | 1;
        }
        return true;
    }
    if suffix == "ssl_ciphers" { U.ciphers = hs_add(node_arg(n, 1)); return true; }
    if suffix == "ssl_name" {
        var m: u8[>..] = [];
        if !hc_compile_cv(node_arg(n, 1), U.name, m) { return hc_fail(n, m); }
        U.has_name = true;
        return true;
    }
    if suffix == "ssl_server_name" { U.server_name = tl_flag(n); return true; }
    if suffix == "ssl_verify" { U.verify = tl_flag(n); return true; }
    if suffix == "ssl_verify_depth" { U.verify_depth = ngx_atoi(node_arg(n, 1)); return true; }
    if suffix == "ssl_trusted_certificate" { U.trusted = hs_add(node_arg(n, 1)); return true; }
    if suffix == "ssl_crl" { U.crl = hs_add(node_arg(n, 1)); return true; }
    if suffix == "ssl_certificate" || suffix == "ssl_certificate_key" {
        let v = node_arg(n, 1);
        var cv = CVal {};
        var m: u8[>..] = [];
        if !hc_compile_cv(v, cv, m) { return hc_fail(n, m); }
        if suffix == "ssl_certificate" { U.cert = hs_add(v); U.cert_cv = cv; } else { U.key = hs_add(v); U.key_cv = cv; }
        return true;
    }
    if suffix == "ssl_certificate_cache" {
        var T = TlsConf {};
        if U.own_cc { return hc_dir_fail(n, "is duplicate"); }
        if !tl_certificate_cache(n, T) { return false; }
        U.ccache = T.ccache;
        U.own_cc = true;
        return true;
    }
    if suffix == "ssl_password_file" {
        var T = TlsConf {};
        if U.own_pw { return hc_dir_fail(n, "is duplicate"); }
        if !tl_password_file(n, T) { return false; }
        U.pw = T.pw; U.pw_none = false; U.own_pw = true;
        return true;
    }
    if suffix == "ssl_conf_command" {
        if !U.own_cmds { U.own_cmds = true; U.cmds_n = -1; }
        tl_list_push(U.cmds_start, U.cmds_n, hs_add(node_arg(n, 1)));
        tl_list_push(U.cmds_start, U.cmds_n, hs_add(node_arg(n, 2)));
        return true;
    }
    if suffix == "ssl_session_reuse" { U.session_reuse = tl_flag(n); return true; }
    return hc_unsupported(n);
}

fn tu_protocols(U: TlsUp&) -> i64 { return if U.protocols != 0 { U.protocols } else { 1 | TL_PROTO_DEFAULT }; }
fn tu_verify(U: TlsUp&) -> bool { return U.verify == 1; }
fn tu_server_name(U: TlsUp&) -> bool { return U.server_name == 1; }
fn tu_reuse(U: TlsUp&) -> bool { return U.session_reuse != 0; }

// ngx_http_proxy_set_ssl: the client context of configuration ui (built once). pfx: "proxy" for messages.
// false with hc_err set.
fn tu_build(ui: i64, pfx: const u8[:]) -> bool {
    var U .= tu_confs[ui];
    if U.built { return true; }
    U.built = true;
    tls_clear_errors();
    U.ctx = tls_ctx_new(tu_protocols(U), 0);
    if U.ctx == 0 { return tl_err("SSL_CTX_new() failed"); }
    tl_ctxs.push(U.ctx);
    let ciphers = if U.ciphers.off >= 0 { hs(U.ciphers) } else { "DEFAULT" };
    if tls_ctx_ciphers(U.ctx, ciphers, 0) == 0 { return tl_err(str("SSL_CTX_set_cipher_list(\"", ciphers, "\") failed")); }
    if U.cert.off >= 0 && U.cert.len > 0 {
        if U.key.off < 0 {
            hc_err.clear();
            format(hc_err, "no \"", pfx, "_ssl_certificate_key\" is defined for certificate \"", hs(U.cert), "\"");
            return false;
        }
        U.cert_vars = cv_has_vars(U.cert_cv) || cv_has_vars(U.key_cv);
        if !U.cert_vars {
            var T = TlsConf {};
            T.ctx = U.ctx; T.pw = U.pw; T.pw_none = U.pw_none;
            let s0 = tl_strs.len;
            tl_strs.push(U.cert); tl_strs.push(U.key);
            T.certs_start = s0; T.keys_start = s0 + 1; T.certs_n = 1; T.keys_n = 1;
            if !tl_load_pair(T, 0) { return false; }
        }
    }
    if tu_verify(U) {
        if !tl_set(U.trusted) || U.trusted.len == 0 {
            hc_err.clear();
            format(hc_err, "no ", pfx, "_ssl_trusted_certificate for ", pfx, "_ssl_verify");
            return false;
        }
        var T = TlsConf {};
        T.ctx = U.ctx;
        tls_ctx_verify(U.ctx, 0, (if U.verify_depth >= 0 { U.verify_depth } else { 1 }) as i32);
        if !tl_add_ca(T, U.trusted, false) { return false; }
        if tl_set(U.crl) && U.crl.len > 0 {
            var p: u8[>..] = [];
            tl_path(p, hs(U.crl));
            if !tl_add_crl(T, p) { return false; }
        }
    }
    if tu_reuse(U) { tls_ctx_client_sessions(U.ctx); }
    else { tls_ctx_session_cache(U.ctx, 0, -1); }
    if U.cmds_n > 0 {
        let cc = tls_conf_begin(U.ctx);
        if cc == 0 { return tl_err("SSL_CONF_CTX_new() failed"); }
        var k = 0;
        while k + 1 < U.cmds_n {
            let key = hs(tl_strs[U.cmds_start + k]);
            var val: u8[>..] = [];
            let ty = tls_conf_type(cc, key);
            let v0 = hs(tl_strs[U.cmds_start + k + 1]);
            if (ty == 2 || ty == 3) && !(v0.len > 0 && v0[0] == '/') { val.append(conf_prefix); }
            val.append(v0);
            if tls_conf_cmd(cc, key, val) == 0 {
                tls_conf_finish(cc, 0);
                return tl_err(str("SSL_CONF_cmd(\"", key, "\", \"", val, "\") failed"));
            }
            k += 2;
        }
        if tls_conf_finish(cc, 1) == 0 { return tl_err("SSL_CONF_finish() failed"); }
    }
    return true;
}

// ngx_conf_merge_* of the proxy_ssl_* values of ci from pi (stream servers: main-level directives may follow a
// server block, so the copy at tu_own time is not enough).
fn tu_merge(ci: i64, pi: i64) {
    let P = tu_confs[pi];
    var C .= tu_confs[ci];
    if C.protocols == 0 { C.protocols = P.protocols; }
    if C.ciphers.off < 0 { C.ciphers = P.ciphers; }
    if !C.has_name && P.has_name { C.name = P.name; C.has_name = true; }
    if C.server_name == -1 { C.server_name = P.server_name; }
    if C.verify == -1 { C.verify = P.verify; }
    if C.verify_depth == -1 { C.verify_depth = P.verify_depth; }
    if C.trusted.off < 0 { C.trusted = P.trusted; }
    if C.crl.off < 0 { C.crl = P.crl; }
    if C.cert.off < 0 { C.cert = P.cert; C.cert_cv = P.cert_cv; }
    if C.key.off < 0 { C.key = P.key; C.key_cv = P.key_cv; }
    if C.ccache == -2 { C.ccache = P.ccache; }
    if !tl_set(C.pw) && C.pw_none { C.pw = P.pw; C.pw_none = P.pw_none; }
    if C.cmds_n == -1 { C.cmds_start = P.cmds_start; C.cmds_n = P.cmds_n; }
    if C.session_reuse == -1 { C.session_reuse = P.session_reuse; }
}

// A private key with the ssl_password_file passwords (NUL-separated) tried in turn (ngx_ssl_cache_pkey_create).
fn tl_pkey_load(path: const u8[:], pws: const u8[:], havepw: bool, enc: i32&, e: u8[>..]&) -> u64 {
    if !havepw { return tls_pkey_load(path, pws[0..0], 0, enc, e); }
    var s: i64 = 0;
    loop {
        var end = s;
        while end < pws.len && pws[end] != 0 { end++; }
        var e1: u8[>..] = [];
        let h = tls_pkey_load(path, pws[s..end], 1, enc, e1);
        if h != 0 { return h; }
        if end + 1 >= pws.len { e.append(e1); return 0; }
        tls_clear_errors();
        s = end + 1;
    }
    return 0;
}

// ssl_password_file passwords (NUL-separated per file), kept out of the configuration text and the bank: a
// configuration's passwords stay only while it is read, except for servers that load keys per connection
// (certificates with variables), as NGINX keeps them (ngx_ssl_passwords_cleanup).
var tl_pwb: u8[>..<] = [];
var tl_pw_mark: i64 = 0;
fn tl_pw_settle(ok: bool) {
    if !ok {
        if tl_pw_mark < tl_pwb.len { tls_cleanse(tl_pwb[tl_pw_mark..]); }
        tl_pwb.resize(tl_pw_mark);
        return;
    }
    for k in tl_pwb.len {
        var keep = false;
        if k >= tl_pw_mark {
            for &T in tl_confs { if T.has_vars && T.pw.off >= 0 && k >= T.pw.off && k < T.pw.off + T.pw.len { keep = true; break; } }
            if !keep { for &U in tu_confs { if U.cert_vars && U.pw.off >= 0 && k >= U.pw.off && k < U.pw.off + U.pw.len { keep = true; break; } } }
        }
        if !keep { tls_cleanse(tl_pwb[k..k + 1]); }
    }
}
