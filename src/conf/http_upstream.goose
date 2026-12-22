// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_upstream_module configuration (upstream{} blocks, server lines, the balancer and keepalive
// directives) and the location configuration of the upstream modules. The directives every upstream module
// shares (<prefix>_connect_timeout, <prefix>_buffers, <prefix>_next_upstream ...) are one table, UP_DIRS, applied
// to an UpLoc for any prefix (one template instantiated per codec); proxy adds its own on top.
import std;
import core.sys;
import http.hsys;
import conf.parse;
import conf.values;
import conf.inet;
import conf.http_conf;
import conf.http_compile;
import ext.ext_conf;
import conf.http_cache;
import tls.tconf;

// ---- upstream blocks ----
let UB_RR = 0;
let UB_HASH = 1;
let UB_IP_HASH = 2;
let UB_LEAST_CONN = 3;
let UB_RANDOM = 4;

// One address of a server line (a peer). Runtime fields change in each worker independently, as NGINX's
// upstreams without a shared zone.
struct UpPeer {
    fam: i64 = 0, addr: u32 = 0, a6: u8[16] = [0; 16], port: i64 = 0, unix: HStr = HStr {},
    name: HStr = HStr {},          // "127.0.0.1:8081" / "unix:/path": $upstream_addr
    server: HStr = HStr {},        // the server line's address as written (hash consistent points)
    weight: i64 = 1, max_fails: i64 = 1, fail_timeout: i64 = 10, max_conns: i64 = 0,
    down: bool = false,
    cur_weight: i64 = 0, eff_weight: i64 = 1, conns: i64 = 0, fails: i64 = 0, accessed: i64 = 0, checked: i64 = 0,
    host: i64 = -1, srvh: i64 = 0,   // a resolved address: its "resolve" server (up_hosts), hash of its SRV target name
    drain: bool = false,             // "drain": down, but a sticky request may still choose it
    sid: u8[..32] = [],              // the server ID (ngx_http_upstream_create_sid): route=, or the MD5 of the name in hex
}
var up_peers: UpPeer[>..<] = [];

struct UpBlock {
    name: HStr = HStr {}, port: i64 = 0, no_port: bool = true,
    explicit: bool = false,        // an upstream{} block (NGX_HTTP_UPSTREAM_CREATE)
    node: i64 = -1,
    p_start: i64 = 0, p_n: i64 = 0, p_weight: i64 = 0, p_tries: i64 = 0, p_weighted: bool = false,
    b_start: i64 = 0, b_n: i64 = 0, b_weight: i64 = 0, b_tries: i64 = 0, b_weighted: bool = false,
    kind: i64 = UB_RR, key: CVal = CVal {}, consistent: bool = false, two: bool = false, two_lc: bool = true,
    pt_start: i64 = 0, pt_n: i64 = 0,      // hash consistent points (up_points)
    pt_cap: i64 = 0, pt_sig: u32 = 0,      // the room at pt_start; the peer set the points were built for (servers, weights)
    ka: i64 = 0, ka_requests: i64 = 1000, ka_time: i64 = 3600000, ka_timeout: i64 = 60000,
    srv_start: i64 = 0, srv_n: i64 = 0,    // server lines (up_srvs), resolved into peers by up_finish
    implicit_host: HStr = HStr {},         // proxy_pass http://host:port: resolved by up_finish
    // upstream zone (ngx_http_upstream_zone_module): lz_zones index, the record offset in it; peers are the static
    // ones first, then room for the addresses of "resolve" servers (p_cap, b_cap entries from p_start, b_start)
    zone: i64 = -1, zoff: i64 = 0, zlen: i64 = 0, p_static: i64 = 0, b_static: i64 = 0, p_cap: i64 = 0, b_cap: i64 = 0,
    host_start: i64 = 0, host_n: i64 = 0,  // "resolve" servers (up_hosts)
    rs: i64 = -1, rs_timeout: i64 = -1,    // the upstream's own resolver and resolver_timeout (-1: from http{})
    // sticky (ngx_http_upstream_sticky_module): 0 none, 1 cookie, 2 route, 3 learn; variables in up_stvars
    st_kind: i64 = 0, st_lookup_start: i64 = 0, st_lookup_n: i64 = 0, st_create_start: i64 = 0, st_create_n: i64 = 0,
    st_cookie: HStr = HStr {}, st_domain: CVal = CVal {}, st_has_domain: bool = false, st_path: HStr = HStr {},
    st_expires: i64 = -1, st_httponly: bool = false, st_secure: bool = false,
    st_samesite: CVal = CVal {}, st_has_samesite: bool = false, st_samesite_lit: bool = true,
    st_zone: i64 = -1, st_timeout: i64 = 600000, st_header: bool = false,
}
var up_stvars: CVal[>..<] = [];
let LZ_STICKY = 11;
let ST_EXPIRES_MAX = -2;

// zone name [size]: a shared memory zone of lz_zones (conf/http_limit.goose) of this kind, created by uz_create
let LZ_UPSTREAM = 10;
let LZ_SUPSTREAM = 12;    // a stream upstream zone (ngx_stream_upstream_zone_module: another tag)

// A "server name resolve" line (ngx_http_upstream_host_t with its template peer)
struct UpHost {
    ub: i64 = -1, backup: bool = false, name: HStr = HStr {}, service: HStr = HStr {}, port: i64 = 80,
    server: HStr = HStr {}, weight: i64 = 1, max_fails: i64 = 1, fail_timeout: i64 = 10, max_conns: i64 = 0, down: bool = false,
    drain: bool = false, route: HStr = HStr {},
}
var up_hosts: UpHost[>..<] = [];
let UP_HOST_CAP = 32;                     // addresses kept per resolved name at least (a zone without room for more)
let UP_HOST_MAX = 1024;                   // at most, however big the zone
var up_blocks: UpBlock[>..<] = [];

struct UpSrv { url: HStr, weight: i64, max_fails: i64, fail_timeout: i64, max_conns: i64, backup: bool, down: bool, node: i64,
               resolve: bool = false, service: HStr = HStr {}, drain: bool = false, route: HStr = HStr {} }
var up_srvs: UpSrv[>..<] = [];

struct UpPoint { hash: u32, peer: i64 }
var up_points: UpPoint[>..<] = [];

// ---- per-location upstream configuration ----
let FT_ERROR: i64 = 0x2;
let FT_TIMEOUT: i64 = 0x4;
let FT_INVALID_HEADER: i64 = 0x8;
let FT_HTTP_500: i64 = 0x10;
let FT_HTTP_502: i64 = 0x20;
let FT_HTTP_503: i64 = 0x40;
let FT_HTTP_504: i64 = 0x80;
let FT_HTTP_403: i64 = 0x100;
let FT_HTTP_404: i64 = 0x200;
let FT_HTTP_429: i64 = 0x400;
let FT_UPDATING: i64 = 0x800;
let FT_NON_IDEMPOTENT: i64 = 0x4000;
let FT_NOLIVE: i64 = 0x40000000;
let FT_OFF: i64 = 0x80000000;

let IGN_XA_REDIRECT: i64 = 0x2;
let IGN_XA_EXPIRES: i64 = 0x4;
let IGN_EXPIRES: i64 = 0x8;
let IGN_CACHE_CONTROL: i64 = 0x10;
let IGN_SET_COOKIE: i64 = 0x20;
let IGN_XA_LIMIT_RATE: i64 = 0x40;
let IGN_XA_BUFFERING: i64 = 0x80;
let IGN_XA_CHARSET: i64 = 0x100;
let IGN_VARY: i64 = 0x200;

// The cache settings of an upstream module (the cache part of ngx_http_upstream_conf_t; conf/http_cache.goose).
struct CcLoc {
    on: i64 = 0,                    // <module>_cache: 0 off, 1 a keys zone (zone, resolved to path), 2 a complex value (cv)
    zone: i64 = -1, cv: CVal = CVal {}, node: i64 = -1, path: i64 = -1,
    key: CVal = CVal {}, has_key: bool = false,
    valid_start: i64 = 0, valid_n: i64 = 0,           // cc_valids
    min_uses: i64 = 1, max_range: i64 = 9223372036854775807,
    bypass_start: i64 = 0, bypass_n: i64 = 0, nocache_start: i64 = 0, nocache_n: i64 = 0,   // predicates (hc_items)
    use_stale: i64 = 0, methods: i64 = 6,
    lock: bool = false, lock_timeout: i64 = 5000, lock_age: i64 = 5000,
    revalidate: bool = false, convert_head: bool = true, bg_update: bool = false,
}

// The settings every upstream module shares (ngx_http_upstream_conf_t).
struct UpLoc {
    pass: i64 = -1,                 // px_passes index: this location's content handler (not inherited)
    connect_timeout: i64 = 60000, send_timeout: i64 = 60000, read_timeout: i64 = 60000,
    buffer_size: i64 = 4096, bufs_num: i64 = 8, bufs_size: i64 = 4096, busy_size: i64 = -1,
    buffering: bool = true, request_buffering: bool = true, ignore_client_abort: bool = false,
    intercept_errors: bool = false, intercept_404: bool = false, pass_request_headers: bool = true, pass_request_body: bool = true,
    pass_trailers: bool = false, force_ranges: bool = false, socket_keepalive: bool = false,
    next_upstream: i64 = 0x6, next_tries: i64 = 0, next_timeout: i64 = 0,
    max_temp: i64 = 1073741824, temp_write: i64 = 8192,
    ignore_headers: i64 = 0,
    hide_start: i64 = 0, hide_n: i64 = 0, phdr_start: i64 = 0, phdr_n: i64 = 0,
    limit_rate: CVal = CVal {},
    change_buffering: bool = true,
    bind: CVal = CVal {}, bind_set: bool = false, bind_off: bool = false, transparent: bool = false,
    // <prefix>_store: 0 off, 1 on (the URI's file), 2 a path (complex value); <prefix>_store_access
    store: i64 = 0, store_cv: CVal = CVal {}, store_access: i64 = 384,
    cc: CcLoc = CcLoc {},           // the cache (conf/http_cache.goose)
}

// proxy_* on top of UpLoc (ngx_http_proxy_loc_conf_t).
struct PxLoc {
    u: UpLoc = UpLoc {},
    http_version: i64 = 1001,
    sh_start: i64 = 0, sh_n: i64 = 0,                 // proxy_set_header (px_hdrs)
    method: CVal = CVal {}, has_method: bool = false,
    body: CVal = CVal {}, has_body: bool = false,
    redirect: bool = true, rd_start: i64 = 0, rd_n: i64 = 0,   // px_rewrites
    cd_start: i64 = 0, cd_n: i64 = 0, cd_off: bool = false,    // proxy_cookie_domain
    cp_start: i64 = 0, cp_n: i64 = 0, cp_off: bool = false,    // proxy_cookie_path
    cf_start: i64 = 0, cf_n: i64 = 0, cf_off: bool = false,    // proxy_cookie_flags (px_cflags)
    pass_loc: HStr = HStr {},                         // plcf->location: the location name proxy_pass replaces
    auto_redirect: bool = false,                      // clcf->auto_redirect
    tu: i64 = -1,                                     // proxy_ssl_* (tls/tconf.goose tu_confs), -1 all defaults
}

// fastcgi_* (ngx_http_fastcgi_loc_conf_t); ub/cv: the fastcgi_pass target (not inherited); params in cg_params (conf/http_cgi.goose; a level with
// fastcgi_param replaces the inherited list), catch_stderr strings in up_names
struct FcLoc {
    u: UpLoc = UpLoc {},
    ub: i64 = -1, unix: bool = false, vars: bool = false, cv: CVal = CVal {}, set: bool = false,
    params_start: i64 = 0, params_n: i64 = 0, host_cv: CVal = CVal {},   // host_cv: the default HTTP_HOST param
    index: HStr = HStr {}, has_index: bool = false, split: u64 = 0, has_split: bool = false,
    keep_conn: bool = false, catch_start: i64 = 0, catch_n: i64 = 0,
}

// memcached_* (ngx_http_memcached_loc_conf_t): the hardcoded upstream settings of the module (no buffering, errors
// and 404 intercepted, no request headers or body, ranges forced); ub: the memcached_pass upstream, not inherited
struct McLoc {
    u: UpLoc = UpLoc { buffering: false, intercept_errors: true, intercept_404: true, pass_request_headers: false,
                       pass_request_body: false, force_ranges: true, max_temp: 0, temp_write: 0, busy_size: 0, bufs_num: 0 },
    ub: i64 = -1, unix: bool = false, key: CVal = CVal {}, gzip_flag: i64 = 0,
}

// proxy_pass targets. vars: the URL is a complex value evaluated per request.
struct PxPass {
    url: HStr = HStr {}, vars: bool = false, cv: CVal = CVal {},
    ub: i64 = -1, uri: HStr = HStr {}, host_header: HStr = HStr {}, port_text: HStr = HStr {},
    unix: bool = false, ssl: bool = false,          // ssl: an https:// URL
}
var px_passes: PxPass[>..<] = [];

struct PxHdr { name: HStr, value: CVal, empty: bool }
var px_hdrs: PxHdr[>..<] = [];
var px_over: i64[>..<] = [];   // per proxy_set_header list (index sh_start): bit k set when it names PX_DEFAULT_HDRS[k]; -1 not computed
var up_names: HStr[>..<] = [];      // hide/pass header name lists

// proxy_redirect / proxy_cookie_domain / proxy_cookie_path rules: a regex or a complex pattern, a replacement.
struct PxRewrite { re: u64 = 0, caseless: bool = false, pattern: CVal = CVal {}, repl: CVal = CVal {}, domain: bool = false }
var px_rewrites: PxRewrite[>..<] = [];

// proxy_cookie_flags: cookie name (or regex), then flag ops.
struct PxCFlag { re: u64 = 0, name: CVal = CVal {}, vals_start: i64 = 0, vals_n: i64 = 0 }
var px_cflags: PxCFlag[>..<] = [];
let CF_SECURE_ON = 1;
let CF_SECURE_OFF = 2;
let CF_HTTPONLY_ON = 4;
let CF_HTTPONLY_OFF = 8;
let CF_SAMESITE_STRICT = 16;
let CF_SAMESITE_LAX = 32;
let CF_SAMESITE_NONE = 64;
let CF_SAMESITE_OFF = 128;

// Client body settings of the core module that the request body reader needs (they are accepted elsewhere as
// no-ops); kept here as their own table since only upstream modules read request bodies.
struct BodyLoc { buffer_size: i64 = 16384, in_file_only: i64 = 0, single: bool = false, temp_path: HStr = HStr {} }
var up_bodylocs: BodyLoc[>..<] = [];

fn up_reset() {
    up_scope = 0;
    up_peers.clear(); up_blocks.clear(); up_srvs.clear(); up_points.clear(); up_hosts.clear(); up_stvars.clear();
    px_passes.clear(); px_hdrs.clear(); px_over.clear(); up_names.clear(); px_rewrites.clear(); px_cflags.clear();
    up_bodylocs.clear();
    up_seen_node = -1;
    cg_reset();
}

// ---- directive tables ----
let UK_MSEC = 1;
let UK_SIZE = 2;
let UK_FLAG = 3;
let UK_BUFS = 4;
let UK_NUM = 5;
let UK_NEXT = 6;      // bitmask of next_upstream
let UK_HIDE = 7;
let UK_PASS = 8;
let UK_IGNORE = 9;
let UK_OFF = 10;      // size with "off"-less offset parse (max_temp_file_size)
let UK_NOOP = 11;     // accepted, no effect in this build (temp paths, lowat, ...)
let UK_CVSIZE = 12;   // complex value of a size (limit_rate)
let UK_BIND = 13;
let UK_STORE = 14;    // <prefix>_store (ngx_http_proxy_store and its copies)
let UK_ACCESS = 15;   // <prefix>_store_access (ngx_conf_set_access_slot)

struct UpDir { suffix: u8[..32], kind: i64, field: i64 }
let UF_CONNECT = 1;
let UF_SEND = 2;
let UF_READ = 3;
let UF_BUFFER_SIZE = 4;
let UF_BUSY = 5;
let UF_BUFFERING = 6;
let UF_REQ_BUFFERING = 7;
let UF_IGN_ABORT = 8;
let UF_INTERCEPT = 9;
let UF_PASS_HEADERS = 10;
let UF_PASS_BODY = 11;
let UF_TRIES = 12;
let UF_NEXT_TIMEOUT = 13;
let UF_MAX_TEMP = 14;
let UF_TEMP_WRITE = 15;
let UF_FORCE_RANGES = 16;
let UF_SOCKET_KA = 17;
let UF_PASS_TRAILERS = 18;

let UP_DIRS = [
    UpDir { suffix: "connect_timeout", kind: UK_MSEC, field: UF_CONNECT },
    UpDir { suffix: "send_timeout", kind: UK_MSEC, field: UF_SEND },
    UpDir { suffix: "read_timeout", kind: UK_MSEC, field: UF_READ },
    UpDir { suffix: "buffer_size", kind: UK_SIZE, field: UF_BUFFER_SIZE },
    UpDir { suffix: "busy_buffers_size", kind: UK_SIZE, field: UF_BUSY },
    UpDir { suffix: "buffers", kind: UK_BUFS, field: 0 },
    UpDir { suffix: "buffering", kind: UK_FLAG, field: UF_BUFFERING },
    UpDir { suffix: "request_buffering", kind: UK_FLAG, field: UF_REQ_BUFFERING },
    UpDir { suffix: "ignore_client_abort", kind: UK_FLAG, field: UF_IGN_ABORT },
    UpDir { suffix: "intercept_errors", kind: UK_FLAG, field: UF_INTERCEPT },
    UpDir { suffix: "pass_request_headers", kind: UK_FLAG, field: UF_PASS_HEADERS },
    UpDir { suffix: "pass_request_body", kind: UK_FLAG, field: UF_PASS_BODY },
    UpDir { suffix: "pass_trailers", kind: UK_FLAG, field: UF_PASS_TRAILERS },
    UpDir { suffix: "force_ranges", kind: UK_FLAG, field: UF_FORCE_RANGES },
    UpDir { suffix: "socket_keepalive", kind: UK_FLAG, field: UF_SOCKET_KA },
    UpDir { suffix: "next_upstream", kind: UK_NEXT, field: 0 },
    UpDir { suffix: "next_upstream_tries", kind: UK_NUM, field: UF_TRIES },
    UpDir { suffix: "next_upstream_timeout", kind: UK_MSEC, field: UF_NEXT_TIMEOUT },
    UpDir { suffix: "max_temp_file_size", kind: UK_SIZE, field: UF_MAX_TEMP },
    UpDir { suffix: "temp_file_write_size", kind: UK_SIZE, field: UF_TEMP_WRITE },
    UpDir { suffix: "hide_header", kind: UK_HIDE, field: 0 },
    UpDir { suffix: "pass_header", kind: UK_PASS, field: 0 },
    UpDir { suffix: "ignore_headers", kind: UK_IGNORE, field: 0 },
    UpDir { suffix: "limit_rate", kind: UK_CVSIZE, field: 0 },
    UpDir { suffix: "bind", kind: UK_BIND, field: 0 },
    UpDir { suffix: "temp_path", kind: UK_NOOP, field: 0 },
    UpDir { suffix: "send_lowat", kind: UK_NOOP, field: 0 },
    UpDir { suffix: "headers_hash_max_size", kind: UK_NOOP, field: 0 },
    UpDir { suffix: "headers_hash_bucket_size", kind: UK_NOOP, field: 0 },
    UpDir { suffix: "store", kind: UK_STORE, field: 0 },
    UpDir { suffix: "store_access", kind: UK_ACCESS, field: 0 },
];

// "seen in the current block" flags for the list directives of the upstream modules: reset when a directive of
// another block arrives (the parent node identifies the block).
var up_seen_node: i64 = -1;
struct UpSeen {
    hide: bool = false, phdr: bool = false, sh: bool = false, rd: bool = false, cd: bool = false, cp: bool = false,
    tu: bool = false, cf: bool = false, pass: bool = false, ign: bool = false, mpass: bool = false, fpass: bool = false, fparam: bool = false, fcatch: bool = false, body_loc: bool = false, trl: bool = false, rs: bool = false, rs_timeout: bool = false,
}
var up_seen = UpSeen {};

fn up_seen_for(n: i64) {
    let p = nodes[n].parent;
    if p != up_seen_node { up_seen_node = p; up_seen = UpSeen {}; up_seen_g = UpSeen {}; }
}

fn up_ieq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for c, i in a {
        let x = if c >= 'A' && c <= 'Z' { c + 32 } else { c };
        let y = if b[i] >= 'A' && b[i] <= 'Z' { b[i] + 32 } else { b[i] };
        if x != y { return false; }
    }
    return true;
}

// One of the shared directives for an UpLoc; name without the module prefix. false when not handled (ok
// unchanged) or failed (ok false).
fn up_apply_common(n: i64, suffix: const u8[:], u: UpLoc&, ok: bool&) -> bool {
    ok = true;
    var d = -1;
    for &x, i in UP_DIRS { if x.suffix[..] == suffix { d = i; break; } }
    if d < 0 { return false; }
    let e = UP_DIRS[d];
    let v = node_arg(n, 1);
    match e.kind {
        UK_MSEC => {
            let t = ngx_parse_time(v, false);
            match e.field {
                UF_CONNECT => { u.connect_timeout = t; }, UF_SEND => { u.send_timeout = t; },
                UF_READ => { u.read_timeout = t; }, _ => { u.next_timeout = t; },
            }
        },
        UK_SIZE => {
            let s = ngx_parse_size(v);
            match e.field {
                UF_BUFFER_SIZE => { u.buffer_size = s; }, UF_BUSY => { u.busy_size = s; },
                UF_MAX_TEMP => { u.max_temp = s; }, _ => { u.temp_write = s; },
            }
        },
        UK_FLAG => {
            let f = hc_on(n);
            match e.field {
                UF_BUFFERING => { u.buffering = f; }, UF_REQ_BUFFERING => { u.request_buffering = f; },
                UF_IGN_ABORT => { u.ignore_client_abort = f; }, UF_INTERCEPT => { u.intercept_errors = f; },
                UF_PASS_HEADERS => { u.pass_request_headers = f; }, UF_PASS_BODY => { u.pass_request_body = f; },
                UF_PASS_TRAILERS => { u.pass_trailers = f; }, UF_FORCE_RANGES => { u.force_ranges = f; },
                _ => { u.socket_keepalive = f; },
            }
        },
        UK_BUFS => { u.bufs_num = ngx_atoi(v); u.bufs_size = ngx_parse_size(node_arg(n, 2)); },
        UK_NUM => { u.next_tries = ngx_atoi(v); },
        UK_NEXT => {
            var m: i64 = 0;
            for i in 1..node_nargs(n) + 1 {
                let a = node_arg(n, i);
                var bit: i64 = 0;
                if a == "error" { bit = FT_ERROR; } else if a == "timeout" { bit = FT_TIMEOUT; }
                else if a == "invalid_header" { bit = FT_INVALID_HEADER; } else if a == "http_500" { bit = FT_HTTP_500; }
                else if a == "http_502" { bit = FT_HTTP_502; } else if a == "http_503" { bit = FT_HTTP_503; }
                else if a == "http_504" { bit = FT_HTTP_504; } else if a == "http_403" { bit = FT_HTTP_403; }
                else if a == "http_404" { bit = FT_HTTP_404; } else if a == "http_429" { bit = FT_HTTP_429; }
                else if a == "updating" { bit = FT_UPDATING; } else if a == "non_idempotent" { bit = FT_NON_IDEMPOTENT; }
                else if a == "off" { bit = FT_OFF; }
                else { ok = hc_fail(n, str("invalid value \"", a, "\"")); return true; }
                if (m & bit) != 0 { ok = hc_fail(n, str("duplicate value \"", a, "\"")); return true; }
                m |= bit;
            }
            if (m & FT_OFF) != 0 { m = FT_OFF; }
            u.next_upstream = m;
        },
        UK_HIDE => {
            if !up_seen.hide { up_seen.hide = true; u.hide_start = up_names.len; u.hide_n = 0; }
            up_copy_list(u.hide_start, u.hide_n);
            up_names.push(hs_add(v));
            u.hide_n++;
        },
        UK_PASS => {
            if !up_seen.phdr { up_seen.phdr = true; u.phdr_start = up_names.len; u.phdr_n = 0; }
            up_copy_list(u.phdr_start, u.phdr_n);
            up_names.push(hs_add(v));
            u.phdr_n++;
        },
        UK_IGNORE => {
            var m: i64 = 0;
            for i in 1..node_nargs(n) + 1 {
                let a = node_arg(n, i);
                if a == "X-Accel-Redirect" { m |= IGN_XA_REDIRECT; } else if a == "X-Accel-Expires" { m |= IGN_XA_EXPIRES; }
                else if a == "X-Accel-Limit-Rate" { m |= IGN_XA_LIMIT_RATE; } else if a == "X-Accel-Buffering" { m |= IGN_XA_BUFFERING; }
                else if a == "X-Accel-Charset" { m |= IGN_XA_CHARSET; } else if a == "Expires" { m |= IGN_EXPIRES; }
                else if a == "Cache-Control" { m |= IGN_CACHE_CONTROL; } else if a == "Set-Cookie" { m |= IGN_SET_COOKIE; }
                else if a == "Vary" { m |= IGN_VARY; }
                else { ok = hc_fail(n, str("invalid value \"", a, "\"")); return true; }
            }
            if up_seen.ign { u.ignore_headers |= m; } else { u.ignore_headers = m; }   // a bitmask slot: lines of one level add up
            up_seen.ign = true;
        },
        UK_CVSIZE => {
            var msg: u8[>..] = [];
            if !hc_compile_cv(v, u.limit_rate, msg) { ok = hc_fail(n, msg); }
        },
        UK_BIND => {
            u.bind_set = true;
            if v == "off" { u.bind_off = true; u.bind = CVal {}; return true; }
            u.bind_off = false;
            var msg: u8[>..] = [];
            if !hc_compile_cv(v, u.bind, msg) { ok = hc_fail(n, msg); return true; }
            u.transparent = false;
            if node_nargs(n) == 2 {
                if node_arg(n, 2) == "transparent" { u.transparent = true; }
                else { ok = hc_fail(n, str("invalid parameter \"", node_arg(n, 2), "\"")); }
            }
        },
        UK_STORE => {
            if v == "off" { u.store = 0; return true; }
            u.cc.on = 0;   // a location with <prefix>_store does not cache (merge_loc_conf)
            if v == "on" { u.store = 1; return true; }
            if v.len == 0 { ok = hc_dir_fail(n, "empty path"); return true; }
            var msg: u8[>..] = [];
            if !hc_compile_cv(v, u.store_cv, msg) { ok = hc_fail(n, msg); return true; }
            u.store = 2;
        },
        UK_ACCESS => {
            let a = hc_conf_access(n);
            if a < 0 { ok = false; } else { u.store_access = a; }
        },
        _ => { },
    }
    return true;
}

// A list run that the current block extends: when the run is not at the end of up_names (inherited from the
// parent or interleaved with another list), it is copied to the end first.
fn up_copy_list(start: i64&, n: i64&) {
    if start + n == up_names.len { return; }
    let s = up_names.len;
    for i in n { up_names.push(up_names[start + i]); }
    start = s;
}

// ---- resolver (ngx_resolver_create): one resolver per directive, each with its own name servers and cache ----
struct RsSrv { fam: i64 = 4, addr: u32 = 0, a6: u8[16] = [0; 16], port: i64 = 53, conf: i64 = -1 }
struct RsConf { srv_start: i64 = 0, srv_n: i64 = 0, valid: i64 = 0, ipv4: bool = true, ipv6: bool = true }
var rs_confs: RsConf[>..<] = [];
var rs_srvs: RsSrv[>..<] = [];

fn up_resolver(n: i64, out: i64&) -> bool {
    var r = RsConf {};
    r.srv_start = rs_srvs.len;
    let ci = rs_confs.len;
    for i in 1..node_nargs(n) + 1 {
        let a = node_arg(n, i);
        if hc_has_prefix(a, "valid=") {
            r.valid = ngx_parse_time(a[6..], true);
            if r.valid < 0 { return hc_fail(n, str("invalid parameter: ", a)); }
            continue;
        }
        if hc_has_prefix(a, "ipv4=") || hc_has_prefix(a, "ipv6=") {
            let v = a[5..];
            var on = false;
            if v == "on" { on = true; } else if !(v == "off") { return hc_fail(n, str("invalid parameter: ", a)); }
            if a[3] == '4' { r.ipv4 = on; } else { r.ipv6 = on; }
            continue;
        }
        var u = UpUrl {};
        if !up_parse_url(a, false, u) || u.unix {
            if u.err.len == 0 { u.err.append("invalid host"); }
            return hc_fail(n, str(u.err, " in resolver \"", a, "\""));
        }
        let port = if u.no_port { 53 } else { u.port };
        if u.fam == 6 {
            rs_srvs.push(RsSrv { fam: 6, a6: u.a6, port: port, conf: ci });
        } else if u.fam == 4 {
            rs_srvs.push(RsSrv { fam: 4, addr: u.addr, port: port, conf: ci });
        } else {
            var raw: u8[>..] = [];
            let cnt = uio_resolve_all(hs(u.host), raw) as i64;
            if cnt <= 0 || raw.len < cnt * 24 { return hc_fail(n, str("host not found in resolver \"", a, "\"")); }
            let before = rs_srvs.len;
            for k in cnt {
                var ga = GAddr {};
                if !in_addr_unpack(raw[k * 24..(k + 1) * 24], ga) { continue; }
                if ga.fam == 4 { rs_srvs.push(RsSrv { fam: 4, addr: ga.v4, port: port, conf: ci }); }
                else if ga.fam == 6 { rs_srvs.push(RsSrv { fam: 6, a6: ga.v6, port: port, conf: ci }); }
            }
            if rs_srvs.len == before { return hc_fail(n, str("host not found in resolver \"", a, "\"")); }
        }
    }
    r.srv_n = rs_srvs.len - r.srv_start;
    if !r.ipv4 && !r.ipv6 { return hc_fail(n, "\"ipv4\" and \"ipv6\" cannot both be \"off\""); }
    if r.srv_n == 0 { return hc_fail(n, "no name servers defined"); }
    rs_confs.push(r);
    out = ci;
    return true;
}

// ---- ngx_parse_url (no resolving): host, port, uri part ----
struct UpUrl {
    host: HStr = HStr {}, port: i64 = 0, no_port: bool = true, port_text: HStr = HStr {}, uri: HStr = HStr {},
    unix: bool = false, fam: i64 = 0, addr: u32 = 0, a6: u8[16] = [0; 16], err: u8[..64] = [],
}

fn up_parse_url(s: const u8[:], uri_part: bool, u: UpUrl&) -> bool {
    u = UpUrl {};
    var iu = InUrl {};
    if !in_parse_url(s, uri_part, iu) {
        u.err.append(iu.err[..]);
        return false;
    }
    u.fam = iu.fam;
    u.unix = iu.fam == 1;
    u.addr = iu.v4;
    u.a6 = iu.v6;
    u.port = iu.port;
    u.no_port = iu.no_port;
    u.host = hs_add(s[iu.h_start..iu.h_end]);
    if !iu.no_port { u.port_text = hs_add(s[iu.p_start..iu.p_end]); }
    if iu.u_end > iu.u_start { u.uri = hs_add(s[iu.u_start..iu.u_end]); }
    return true;
}

// ngx_http_upstream_add: the upstream block for a host (explicit or implicit), created when new.
// The blocks of the configuration being compiled start at up_scope (0: http; stream{} has its own upstreams).
var up_scope: i64 = 0;
// The loc of the main block whose resolver a "resolve" server uses by default (http{}: 0; stream{}: its own)
var up_main_loc: i64 = 0;

fn up_add(n: i64, u: UpUrl&, explicit: bool) -> i64 {
    let host = hs(u.host);
    for &b, i in up_blocks {
        if i < up_scope { continue; }
        if !up_ieq(hs(b.name), host) { continue; }
        if explicit && b.explicit {
            hc_fail(n, str("duplicate upstream \"", host, "\""));
            return -2;
        }
        if b.explicit && !u.no_port {
            hc_fail(n, str("upstream \"", host, "\" may not have port ", u.port));
            return -2;
        }
        if explicit && !b.no_port {
            let f = nodes[b.node];
            hc_fail(n, str("upstream \"", host, "\" may not have port ", b.port, " in ", conf_files[f.file][..], ":", f.line));
            return -2;
        }
        if b.port != 0 && u.port != 0 && b.port != u.port { continue; }
        if explicit { b.explicit = true; b.port = 0; b.node = n; b.implicit_host = HStr {}; }
        return i;
    }
    var b = UpBlock {};
    b.name = u.host;
    b.port = u.port;
    b.no_port = u.no_port;
    b.explicit = explicit;
    b.node = n;
    if !explicit && (u.port != 0 || u.unix) { b.implicit_host = u.host; }
    if !explicit && u.unix { b.port = -1; }
    up_blocks.push(b);
    return up_blocks.len - 1;
}

// upstream name { ... }
fn up_block(n: i64) -> bool {
    var u = UpUrl {};
    u.host = hs_add(node_arg(n, 1));
    let ub = up_add(n, u, true);
    if ub < 0 { return false; }
    var b .= up_blocks[ub];
    b.srv_start = up_srvs.len;
    b.srv_n = 0;
    var i = n + 1;
    while i < nodes.len && nodes[i].parent >= n {
        if nodes[i].parent == n && nodes[i].dir >= 0 {
            if !up_block_directive(i, ub) { return false; }
        }
        i++;
    }
    return true;
}

fn up_block_directive(n: i64, ub: i64) -> bool {
    let name = node_name(n);
    var b .= up_blocks[ub];
    if name == "server" { return up_server(n, ub); }
    if name == "keepalive" {
        if b.ka != 0 { return hc_dir_fail(n, "is duplicate"); }
        let k = ngx_atoi(node_arg(n, 1));
        if k == -1 || k == 0 { return hc_fail(n, str("invalid value \"", node_arg(n, 1), "\" in \"keepalive\" directive")); }
        b.ka = k;
        return true;
    }
    if name == "keepalive_requests" { b.ka_requests = ngx_atoi(node_arg(n, 1)); return true; }
    if name == "keepalive_time" { b.ka_time = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "keepalive_timeout" { b.ka_timeout = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "hash" || name == "ip_hash" || name == "least_conn" || name == "random" {
        if b.kind != UB_RR { return hc_fail(n, "load balancing method redefined"); }
        if name == "ip_hash" { b.kind = UB_IP_HASH; return true; }
        if name == "least_conn" { b.kind = UB_LEAST_CONN; return true; }
        if name == "hash" {
            b.kind = UB_HASH;
            var m: u8[>..] = [];
            if !hc_compile_cv(node_arg(n, 1), b.key, m) { return hc_fail(n, m); }
            if node_nargs(n) == 2 {
                if node_arg(n, 2) == "consistent" { b.consistent = true; }
                else { return hc_fail(n, str("invalid parameter \"", node_arg(n, 2), "\"")); }
            }
            return true;
        }
        b.kind = UB_RANDOM;
        if node_nargs(n) >= 1 {
            if !(node_arg(n, 1) == "two") { return hc_fail(n, str("invalid parameter \"", node_arg(n, 1), "\"")); }
            b.two = true;
            if node_nargs(n) == 2 {
                if !(node_arg(n, 2) == "least_conn") { return hc_fail(n, str("invalid parameter \"", node_arg(n, 2), "\"")); }
            }
        }
        return true;
    }
    if name == "sticky" { return up_sticky(n, ub); }
    if name == "zone" {
        // ngx_http_upstream_zone
        let zn = node_arg(n, 1);
        if zn.len == 0 { return hc_fail(n, str("invalid zone name \"", zn, "\"")); }
        var size: i64 = 0;
        if node_nargs(n) == 2 {
            size = ngx_parse_size(node_arg(n, 2));
            if size == -1 { return hc_fail(n, str("invalid zone size \"", node_arg(n, 2), "\"")); }
            if size < 8 * 4096 { return hc_fail(n, str("zone \"", zn, "\" is too small")); }
        }
        let zi = lz_add(n, zn, size, if hc_var_ns == 1 { LZ_SUPSTREAM } else { LZ_UPSTREAM });
        if zi < 0 { return false; }
        b.zone = zi;
        return true;
    }
    if name == "resolver" {
        // ngx_http_upstream_resolver
        if b.rs >= 0 { return hc_dir_fail(n, "is duplicate"); }
        var ri: i64 = -1;
        if !up_resolver(n, ri) { return false; }
        up_blocks[ub].rs = ri;
        return true;
    }
    if name == "resolver_timeout" {
        if b.rs_timeout >= 0 { return hc_dir_fail(n, "is duplicate"); }
        let t = ngx_parse_time(node_arg(n, 1), false);
        if t < 0 { return hc_dir_fail(n, "invalid value"); }
        b.rs_timeout = t;
        return true;
    }
    return hc_unsupported(n);
}

fn up_server(n: i64, ub: i64) -> bool {
    var s = UpSrv { url: hs_add(node_arg(n, 1)), weight: 1, max_fails: 1, fail_timeout: 10, max_conns: 0, backup: false,
                    down: false, node: n };
    let kind = up_blocks[ub].kind;
    for i in 2..node_nargs(n) + 1 {
        let a = node_arg(n, i);
        if hc_has_prefix(a, "weight=") {
            let w = ngx_atoi(a[7..]);
            if w == -1 || w == 0 { return hc_fail(n, str("invalid parameter \"", a, "\"")); }
            if kind == UB_IP_HASH && false { }
            s.weight = w;
        } else if hc_has_prefix(a, "max_conns=") {
            let w = ngx_atoi(a[10..]);
            if w == -1 { return hc_fail(n, str("invalid parameter \"", a, "\"")); }
            s.max_conns = w;
        } else if hc_has_prefix(a, "max_fails=") {
            let w = ngx_atoi(a[10..]);
            if w == -1 { return hc_fail(n, str("invalid parameter \"", a, "\"")); }
            s.max_fails = w;
        } else if hc_has_prefix(a, "fail_timeout=") {
            let w = ngx_parse_time(a[13..], true);
            if w == -1 { return hc_fail(n, str("invalid parameter \"", a, "\"")); }
            s.fail_timeout = w;
        } else if a == "backup" {
            if kind == UB_HASH || kind == UB_IP_HASH || kind == UB_RANDOM {
                return hc_fail(n, "balancing method does not support parameter \"backup\"");
            }
            s.backup = true;
        } else if a == "down" {
            s.down = true;
            s.drain = false;
        } else if a == "drain" {
            s.down = true;
            s.drain = true;
        } else if hc_has_prefix(a, "route=") {
            if a.len == 6 { return hc_fail(n, "route is empty"); }
            if a.len - 6 > 32 { return hc_fail(n, "route is longer than 32"); }
            s.route = hs_add(a[6..]);
        } else if a == "resolve" {
            s.resolve = true;
        } else if hc_has_prefix(a, "service=") {
            if a.len == 8 { return hc_fail(n, "service is empty"); }
            s.service = hs_add(a[8..]);
        } else {
            return hc_fail(n, str("invalid parameter \"", a, "\""));
        }
    }
    if s.service.len > 0 && !s.resolve {
        return hc_fail(n, str("service upstream \"", hs(s.url), "\" requires \"resolve\" parameter"));
    }
    var u = UpUrl {};
    if !up_parse_url(hs(s.url), false, u) { return hc_fail(n, str(u.err, " in upstream \"", hs(s.url), "\"")); }
    if s.service.len > 0 {
        if !u.no_port { return hc_fail(n, str("service upstream \"", hs(s.url), "\" may not have port")); }
        if u.fam != 0 { return hc_fail(n, str("service upstream \"", hs(s.url), "\" requires domain name")); }
    }
    up_srvs.push(s);
    up_blocks[ub].srv_n++;
    return true;
}

// Peers of one address text ("host:port", "[::1]:port", "unix:path"); false with hc_err set when the host is not found.
fn up_add_peers(n: i64, url: const u8[:], s: UpSrv, cnt: i64&) -> bool {
    var u = UpUrl {};
    if !up_parse_url(url, false, u) { return hc_fail(n, str(u.err, " in upstream \"", url, "\"")); }
    var p = UpPeer {};
    p.weight = s.weight; p.eff_weight = s.weight; p.max_fails = s.max_fails; p.fail_timeout = s.fail_timeout;
    p.max_conns = s.max_conns; p.down = s.down; p.drain = s.drain;
    p.server = hs_add(url);
    if u.unix {
        p.fam = 1;
        p.unix = u.host;
        p.name = hs_add(str("unix:", hs(u.host)));
        up_sid(p, hs(p.name), hs(s.route));
        up_peers.push(p);
        cnt++;
        return true;
    }
    let port = if u.no_port { 80 } else { u.port };
    if u.fam == 6 {
        p.fam = 6;
        p.a6 = u.a6;
        p.port = port;
        var t: u8[>..] = [];
        in_ntop_port(t, 6, 0, u.a6, port);
        p.name = hs_add(t);
        up_sid(p, t, hs(s.route));
        up_peers.push(p);
        cnt++;
        return true;
    }
    if u.fam == 4 {
        p.fam = 4;
        p.addr = u.addr;
        p.port = port;
        var t: u8[>..] = [];
        in_ntop_port(t, 4, u.addr, p.a6, port);
        p.name = hs_add(t);
        up_sid(p, t, hs(s.route));
        up_peers.push(p);
        cnt++;
        return true;
    }
    var raw: u8[>..] = [];
    let naddr = uio_resolve_all(hs(u.host), raw) as i64;
    if naddr <= 0 || raw.len < naddr * 24 {
        return hc_fail(n, str("host not found in upstream \"", url, "\""));
    }
    let before = cnt;
    for k in naddr {
        var ga = GAddr {};
        if !in_addr_unpack(raw[k * 24..(k + 1) * 24], ga) { continue; }
        if ga.fam != 4 && ga.fam != 6 { continue; }
        var pk = p;
        pk.fam = ga.fam;
        pk.addr = ga.v4;
        pk.a6 = ga.v6;
        pk.port = port;
        var t: u8[>..] = [];
        in_ntop_port(t, ga.fam, ga.v4, ga.v6, port);
        pk.name = hs_add(t);
        up_sid(pk, t, hs(s.route));
        up_peers.push(pk);
        cnt++;
    }
    if cnt == before { return hc_fail(n, str("host not found in upstream \"", url, "\"")); }
    return true;
}

// ngx_http_upstream_init_main_conf: every upstream gets its peers.
fn up_finish() -> bool { return up_finish_from(0, false); }

// The same for the blocks from index base on; stream: an implicit upstream needs a port
// (ngx_stream_upstream_init_round_robin).
fn up_finish_from(base: i64, stream: bool) -> bool {
    for bi in base..up_blocks.len {
        let b = up_blocks[bi];
        if b.explicit {
            if b.srv_n == 0 {
                let f = nodes[b.node];
                hc_err.clear();
                format(hc_err, "no servers in upstream \"", hs(b.name), "\" in ", conf_files[f.file][..], ":", f.line);
                return false;
            }
            // "resolve" servers with a name are resolved at run time (ngx_http_upstream_init_round_robin)
            up_blocks[bi].host_start = up_hosts.len;
            var resolve = false;
            var p_hosts: i64 = 0;
            var b_hosts: i64 = 0;
            var srv_hosts: i64 = 0;
            for k in b.srv_n {
                let s = up_srvs[b.srv_start + k];
                if !s.resolve { continue; }
                var u = UpUrl {};
                if !up_parse_url(hs(s.url), false, u) || u.fam != 0 { continue; }
                resolve = true;
                up_hosts.push(UpHost { ub: bi, backup: s.backup, name: u.host, service: s.service,
                                       port: if u.no_port { 80 } else { u.port }, server: s.url, weight: s.weight,
                                       max_fails: s.max_fails, fail_timeout: s.fail_timeout, max_conns: s.max_conns, down: s.down,
                                       drain: s.drain, route: s.route });
                if s.backup { b_hosts++; } else { p_hosts++; if s.service.len > 0 { srv_hosts++; } }
            }
            up_blocks[bi].host_n = up_hosts.len - up_blocks[bi].host_start;
            let hcap = up_zone_host_cap(b.zone, b.kind == UB_RR || b.kind == UB_LEAST_CONN);
            if resolve {
                let f = nodes[b.node];
                if b.zone < 0 {
                    hc_err.clear();
                    format(hc_err, "resolving names at run time requires upstream \"", hs(b.name), "\" in ", conf_files[f.file][..], ":", f.line, " to be in shared memory");
                    return false;
                }
                if b.rs < 0 { up_blocks[bi].rs = hc_locs[up_main_loc].rs; }
                if up_blocks[bi].rs < 0 {
                    hc_err.clear();
                    format(hc_err, "no resolver defined to resolve names at run time in upstream \"", hs(b.name), "\" in ", conf_files[f.file][..], ":", f.line);
                    return false;
                }
            }
            if b.rs_timeout < 0 { up_blocks[bi].rs_timeout = hc_locs[up_main_loc].rs_timeout; }
            var start = up_peers.len;
            var cnt: i64 = 0;
            var w: i64 = 0;
            var t: i64 = 0;
            for k in b.srv_n {
                let s = up_srvs[b.srv_start + k];
                if s.backup || up_srv_is_host(s) { continue; }
                let before = cnt;
                if !up_add_peers(s.node, hs(s.url), s, cnt) { return false; }
                w += (cnt - before) * s.weight;
                if !s.down { t += cnt - before; }
            }
            up_blocks[bi].p_start = start; up_blocks[bi].p_n = cnt; up_blocks[bi].p_weight = w;
            up_blocks[bi].p_tries = t; up_blocks[bi].p_weighted = w != cnt;
            up_blocks[bi].p_static = cnt;
            up_blocks[bi].p_cap = cnt + p_hosts * hcap;
            for k in p_hosts * hcap { up_peers.push(UpPeer {}); }
            start = up_peers.len;
            cnt = 0; w = 0; t = 0;
            for k in b.srv_n {
                let s = up_srvs[b.srv_start + k];
                if !s.backup || up_srv_is_host(s) { continue; }
                let before = cnt;
                if !up_add_peers(s.node, hs(s.url), s, cnt) { return false; }
                w += (cnt - before) * s.weight;
                if !s.down { t += cnt - before; }
            }
            up_blocks[bi].b_start = start; up_blocks[bi].b_n = cnt; up_blocks[bi].b_weight = w;
            up_blocks[bi].b_tries = t; up_blocks[bi].b_weighted = w != cnt;
            up_blocks[bi].b_static = cnt;
            // the backup list holds the SRV records of lower priority when the method has backup servers
            let has_backup = b.kind == UB_RR || b.kind == UB_LEAST_CONN;
            let bextra = b_hosts * hcap + (if has_backup { srv_hosts * hcap } else { 0 });
            up_blocks[bi].b_cap = cnt + bextra;
            for k in bextra { up_peers.push(UpPeer {}); }
            if up_blocks[bi].kind == UB_HASH && up_blocks[bi].consistent { up_hash_points(bi); }
            continue;
        }
        if stream && b.port == 0 {
            let f = nodes[b.node];
            hc_err.clear();
            format(hc_err, "no port in upstream \"", hs(b.name), "\" in ", conf_files[f.file][..], ":", f.line);
            return false;
        }
        if b.implicit_host.len == 0 && b.port == 0 { continue; }   // used only through variables
        var s = UpSrv { url: HStr {}, weight: 1, max_fails: 1, fail_timeout: 10, max_conns: 0, backup: false, down: false, node: b.node };
        var cnt: i64 = 0;
        let start = up_peers.len;
        var url: u8[>..] = [];
        if b.port == -1 { format(url, "unix:", hs(b.implicit_host)); }
        else { format(url, hs(b.name), ":", b.port); }
        if !up_add_peers(b.node, url, s, cnt) {
            let f = nodes[b.node];
            hc_err.clear();
            format(hc_err, "host not found in upstream \"", hs(b.name));
            if b.port > 0 { format(hc_err, ":", b.port); }
            format(hc_err, "\" in ", conf_files[f.file][..], ":", f.line);
            return false;
        }
        up_blocks[bi].p_start = start; up_blocks[bi].p_n = cnt; up_blocks[bi].p_weight = cnt;
        up_blocks[bi].p_tries = cnt;
    }
    return true;
}

// ngx_http_upstream_init_chash: 160 points per weight unit, crc32 of "server\0prev_hash".
// The addresses a "resolve" server of zone zi keeps: the room the zone's size leaves after its configured peers,
// shared by its resolve servers (NGINX: peers are allocated from the zone until it is full), between
// UP_HOST_CAP and UP_HOST_MAX. backup: SRV servers also keep their lower priority records in the backup list.
fn up_zone_host_cap(zi: i64, backup: bool) -> i64 {
    if zi < 0 { return UP_HOST_CAP; }
    var fixed: i64 = 0;
    var slots: i64 = 0;
    for &b, bi in up_blocks {
        if bi < up_scope || b.zone != zi { continue; }
        fixed += 24;
        for k in b.srv_n {
            let s = up_srvs[b.srv_start + k];
            if !up_srv_is_host(s) { fixed += 120; continue; }
            fixed += 8;
            slots += if backup && !s.backup && s.service.len > 0 { 2 } else { 1 };
        }
    }
    if slots == 0 { return UP_HOST_CAP; }
    var cap = (lz_zones[zi].size - fixed) / (120 * slots);
    if cap < UP_HOST_CAP { cap = UP_HOST_CAP; }
    if cap > UP_HOST_MAX { cap = UP_HOST_MAX; }
    return cap;
}

// ngx_http_upstream_update_chash: the points of the block's current peers (configured, and resolved ones in a
// zone), rebuilt in place when they fit, else appended (pt_cap grows).
var up_pts: UpPoint[>..<] = [];
fn up_hash_points(bi: i64) {
    var b .= up_blocks[bi];
    b.pt_sig = up_hash_sig(bi);
    up_pts.clear();
    for k in b.p_n {
        let pi = b.p_start + k;
        let srv = hs(up_peers[pi].server);
        var host = srv;
        var port = hc_text[0..0];
        if srv.len >= 5 && up_ieq(srv[..5], "unix:") { host = srv[5..]; }
        else {
            var j = 0;
            while j < srv.len {
                let c = srv[srv.len - j - 1];
                if c == ':' { host = srv[..srv.len - j - 1]; port = srv[srv.len - j..]; break; }
                if c < '0' || c > '9' { break; }
                j++;
            }
        }
        var base: u32 = up_crc32_update(0xffffffff, host);
        let zero: u8[1] = [0];
        base = up_crc32_update(base, zero);
        base = up_crc32_update(base, port);
        var prev: u32 = 0;
        let npoints = up_peers[pi].weight * 160;
        for j in npoints {
            var h = base;
            var pb: u8[4] = [(prev & 255) as u8, ((prev >> 8) & 255) as u8, ((prev >> 16) & 255) as u8, ((prev >> 24) & 255) as u8];
            h = up_crc32_update(h, pb);
            h = h ^ 0xffffffff;
            up_pts.push(UpPoint { hash: h, peer: pi });
            prev = h;
        }
    }
    sort(up_pts[..]) { x, y => x.hash < y.hash || (x.hash == y.hash && x.peer < y.peer) };
    // drop duplicate hashes, keeping the first (ngx_http_upstream_init_chash)
    var w: i64 = 0;
    for r in up_pts.len {
        if r > 0 && up_pts[r].hash == up_pts[w - 1].hash { continue; }
        up_pts[w] = up_pts[r];
        w++;
    }
    if w > b.pt_cap {
        b.pt_start = up_points.len;
        b.pt_cap = w;
        for i in w { up_points.push(up_pts[i]); }
    } else {
        for i in w { up_points[b.pt_start + i] = up_pts[i]; }
    }
    b.pt_n = w;
}

// The servers and weights of the block's peers: the points are rebuilt when it changes (peers->config)
fn up_hash_sig(bi: i64) -> u32 {
    let b .= up_blocks[bi];
    var h: u32 = up_crc32_update(0xffffffff, "");
    for k in b.p_n {
        let p .= up_peers[b.p_start + k];
        let w: u8[16] = [(p.server.off & 255) as u8, ((p.server.off >> 8) & 255) as u8, ((p.server.off >> 16) & 255) as u8, ((p.server.off >> 24) & 255) as u8,
                         (p.server.len & 255) as u8, ((p.server.len >> 8) & 255) as u8, (p.weight & 255) as u8, ((p.weight >> 8) & 255) as u8,
                         (p.addr & 255) as u8, ((p.addr >> 8) & 255) as u8, ((p.addr >> 16) & 255) as u8, ((p.addr >> 24) & 255) as u8,
                         (p.port & 255) as u8, ((p.port >> 8) & 255) as u8, (k & 255) as u8, (p.fam & 255) as u8];
        h = up_crc32_update(h, w);
        if p.fam == 6 { h = up_crc32_update(h, p.a6); }
    }
    return h;
}

var up_crc_table: u32[256] = [0; 256];
var up_crc_ready: bool = false;
fn up_crc32_update(crc0: u32, s: const u8[:]) -> u32 {
    if !up_crc_ready {
        for i in 256 {
            var c = i as u32;
            for k in 8 { c = if (c & 1) != 0 { 0xedb88320 ^ (c >> 1) } else { c >> 1 }; }
            up_crc_table[i] = c;
        }
        up_crc_ready = true;
    }
    var crc = crc0;
    for ch in s { crc = up_crc_table[(crc ^ ch) & 0xff] ^ (crc >> 8); }
    return crc;
}
fn up_crc32(s: const u8[:]) -> u32 { return up_crc32_update(0xffffffff, s) ^ 0xffffffff; }

// ---- proxy module directives ----
fn up_is_directive(name: const u8[:]) -> bool {
    if hc_has_prefix(name, "uwsgi_") || hc_has_prefix(name, "scgi_") { return true; }
    if hc_has_prefix(name, "proxy_") || hc_has_prefix(name, "memcached_") || hc_has_prefix(name, "fastcgi_") || hc_has_prefix(name, "grpc_") { return true; }
    return name == "limit_except" || name == "post_action" || name == "limit_rate" || name == "limit_rate_after" || name == "add_trailer" || name == "chunked_transfer_encoding" || name == "client_body_buffer_size" || name == "client_body_in_file_only" || name == "client_body_in_single_buffer"
        || name == "client_body_temp_path" || name == "resolver" || name == "resolver_timeout";
}

fn up_bodyloc(L: HLoc&) -> i64 {
    if !up_seen.body_loc {
        up_seen.body_loc = true;
        let b = if L.px_body >= 0 { up_bodylocs[L.px_body] } else { BodyLoc {} };
        up_bodylocs.push(b);
        L.px_body = up_bodylocs.len - 1;
    }
    return L.px_body;
}

fn up_apply(n: i64, level: i64, li: i64) -> bool {
    up_seen_for(n);
    let name = node_name(n);
    if hc_has_prefix(name, "memcached_") { return mc_apply(n, level, li); }
    if hc_has_prefix(name, "fastcgi_") { return fc_apply(n, level, li); }
    if hc_has_prefix(name, "grpc_") { return gr_apply(n, level, li); }
    if hc_has_prefix(name, "uwsgi_") || hc_has_prefix(name, "scgi_") { return cg_apply(n, level, li, name[0] == 'u'); }
    var L .= hc_locs[li];
    if !hc_has_prefix(name, "proxy_") {
        if name == "chunked_transfer_encoding" { L.chunked_te = hc_on(n); return true; }
        if name == "limit_except" { return up_limit_except(n, L); }
        if name == "post_action" {
            let v = node_arg(n, 1);
            L.post_action = if v == "off" { HStr {} } else { hs_add(v) };
            return true;
        }
        if name == "limit_rate" || name == "limit_rate_after" {
            var m: u8[>..] = [];
            var cv = CVal {};
            if !hc_compile_cv(node_arg(n, 1), cv, m) { return hc_fail(n, m); }
            if !cv_has_vars(cv) && ngx_parse_size(node_arg(n, 1)) == -1 { return hc_dir_fail(n, "invalid value"); }
            if name == "limit_rate" { L.lr = cv; } else { L.lra = cv; }
            return true;
        }
        if name == "add_trailer" { return up_add_trailer(n, L); }
        if name == "resolver" {
            if up_seen.rs { return hc_dir_fail(n, "is duplicate"); }
            up_seen.rs = true;
            return up_resolver(n, L.rs);
        }
        if name == "resolver_timeout" {
            if up_seen.rs_timeout { return hc_dir_fail(n, "is duplicate"); }
            up_seen.rs_timeout = true;
            let t = ngx_parse_time(node_arg(n, 1), false);
            if t < 0 { return hc_dir_fail(n, "invalid value"); }
            L.rs_timeout = t;
            return true;
        }
        let bi = up_bodyloc(L);
        var B .= up_bodylocs[bi];
        if name == "client_body_buffer_size" { B.buffer_size = ngx_parse_size(node_arg(n, 1)); return true; }
        if name == "client_body_in_single_buffer" { B.single = hc_on(n); return true; }
        if name == "client_body_in_file_only" {
            let v = node_arg(n, 1);
            if v == "off" { B.in_file_only = 0; } else if v == "on" { B.in_file_only = 1; } else if v == "clean" { B.in_file_only = 2; }
            else { return hc_fail(n, str("invalid value \"", v, "\" in \"", name, "\" directive, it must be \"on\", \"off\" or \"clean\"")); }
            return true;
        }
        B.temp_path = hc_full_name(node_arg(n, 1));
        return true;
    }
    return px_apply(n, level, li, name[6..]);
}

// grpc_* (ngx_http_grpc_module): the proxy directives on the location's grpc settings, with their own "seen" state.
var up_grpc = false;
var up_seen_g = UpSeen {};
fn gr_swap(li: i64) {
    let t = hc_locs[li].px;
    hc_locs[li].px = hc_locs[li].gr;
    hc_locs[li].gr = t;
    let s = up_seen;
    up_seen = up_seen_g;
    up_seen_g = s;
    up_grpc = !up_grpc;
}
fn gr_apply(n: i64, level: i64, li: i64) -> bool {
    gr_swap(li);
    let ok = px_apply(n, level, li, node_name(n)[5..]);
    gr_swap(li);
    return ok;
}

fn px_apply(n: i64, level: i64, li: i64, suffix: const u8[:]) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    var ok = true;
    if up_apply_common(n, suffix, L.px.u, ok) { return ok; }
    var P .= L.px;
    if suffix == "pass" { return px_pass(n, level, li); }
    if suffix == "http_version" {
        let v = node_arg(n, 1);
        if v == "1.0" { P.http_version = 1000; } else if v == "1.1" { P.http_version = 1001; }
        else if v == "2" { P.http_version = 2000; }
        else { return hc_fail(n, str("invalid value \"", v, "\" in \"", name, "\" directive, it must be \"1.0\" or \"1.1\"")); }
        return true;
    }
    if suffix == "set_header" {
        if !up_seen.sh { up_seen.sh = true; P.sh_start = px_hdrs.len; P.sh_n = 0; }
        if P.sh_start + P.sh_n != px_hdrs.len {
            let s = px_hdrs.len;
            for i in P.sh_n { px_hdrs.push(px_hdrs[P.sh_start + i]); }
            P.sh_start = s;
        }
        var cv = CVal {};
        var m: u8[>..] = [];
        if !hc_compile_cv(node_arg(n, 2), cv, m) { return hc_fail(n, m); }
        px_hdrs.push(PxHdr { name: hs_add(node_arg(n, 1)), value: cv, empty: node_arg(n, 2).len == 0 });
        P.sh_n++;
        return true;
    }
    if suffix == "method" {
        var m: u8[>..] = [];
        if !hc_compile_cv(node_arg(n, 1), P.method, m) { return hc_fail(n, m); }
        P.has_method = true;
        return true;
    }
    if suffix == "set_body" {
        var m: u8[>..] = [];
        if !hc_compile_cv(node_arg(n, 1), P.body, m) { return hc_fail(n, m); }
        P.has_body = true;
        return true;
    }
    if suffix == "redirect" { return px_redirect(n, P); }
    if suffix == "cookie_domain" || suffix == "cookie_path" { return px_cookie_rule(n, P, suffix == "cookie_domain"); }
    if suffix == "cookie_flags" { return px_cookie_flags(n, P); }
    if tu_is_directive(suffix) {
        if !up_seen.tu { up_seen.tu = true; P.tu = tu_own(P.tu); }
        return tu_apply(n, P.tu, suffix);
    }
    if cc_apply(n, "proxy", suffix, L.px.u, ok) { return ok; }
    return hc_unsupported(n);
}

fn px_pass(n: i64, level: i64, li: i64) -> bool {
    var L .= hc_locs[li];
    if up_seen.pass { return hc_dir_fail(n, "is duplicate"); }
    up_seen.pass = true;
    let url = node_arg(n, 1);
    let lname = hs(L.name);
    if lname.len > 0 && lname[lname.len - 1] == '/' && level != 3 { L.px.auto_redirect = true; }
    var p = PxPass {};
    p.url = hs_add(url);
    var hasvar = false;
    for ch in url { if ch == '$' { hasvar = true; } }
    // the location name: clcf->auto_redirect for "proxy_pass" in a location ending with "/"
    if hasvar {
        p.vars = true;
        var m: u8[>..] = [];
        if !hc_compile_cv(url, p.cv, m) { return hc_fail(n, m); }
        if up_grpc { p.ssl = true; }   // (glcf->ssl: the context exists for a grpcs:// value)
        px_passes.push(p);
        L.px.u.pass = px_passes.len - 1;
        L.handler = if up_grpc { HH_GRPC } else { HH_PROXY };
        L.px.pass_loc = HStr {};
        return true;
    }
    var add = 0;
    if up_grpc {
        // ngx_http_grpc_pass: grpc://, grpcs:// or no prefix
        if url.len >= 7 && up_ieq(url[..7], "grpc://") { add = 7; }
        else if url.len >= 8 && up_ieq(url[..8], "grpcs://") { add = 8; p.ssl = true; }
    }
    else if url.len >= 7 && up_ieq(url[..7], "http://") { add = 7; }
    else if url.len >= 8 && up_ieq(url[..8], "https://") { add = 8; p.ssl = true; }
    else { return hc_fail(n, "invalid URL prefix"); }
    var u = UpUrl {};
    if !up_parse_url(url[add..], true, u) { return hc_fail(n, str(u.err, " in upstream \"", url[add..], "\"")); }
    if p.ssl && u.no_port && !u.unix { u.port = 443; }
    let dport = if p.ssl { 443 } else { 80 };
    let ub = up_add(n, u, false);
    if ub < 0 { return false; }
    p.ub = ub;
    p.uri = u.uri;
    p.unix = u.unix;
    if u.unix {
        p.host_header = hs_add("localhost");
        p.port_text = HStr {};
    } else if u.no_port || (u.port == dport && !up_grpc) {
        p.host_header = u.host;
        p.port_text = hs_add(if p.ssl { "443" } else { "80" });
    } else {
        p.host_header = hs_add(str(hs(u.host), ":", hs(u.port_text)));
        p.port_text = u.port_text;
    }
    L.px.pass_loc = L.name;
    if L.named || L.regex != 0 || level == 3 {
        if p.uri.len > 0 {
            return hc_fail(n, "\"proxy_pass\" cannot have URI part in location given by regular expression, or inside named location, or inside \"if\" statement, or inside \"limit_except\" block");
        }
        L.px.pass_loc = HStr {};
    }
    px_passes.push(p);
    L.px.u.pass = px_passes.len - 1;
    L.handler = if up_grpc { HH_GRPC } else { HH_PROXY };
    return true;
}

fn px_list_extend(start: i64&, cnt: i64&) {
    if start + cnt == px_rewrites.len { return; }
    let s = px_rewrites.len;
    for i in cnt { px_rewrites.push(px_rewrites[start + i]); }
    start = s;
}

fn px_regex(n: i64, pat: const u8[:], caseless: bool, h: u64&) -> bool {
    var e: u8[>..] = [];
    var off: i64 = 0;
    var nc: i32 = 0;
    h = hre_compile(pat, if caseless { 1 } else { 0 }, e, off, nc);
    if h != 0 { return true; }
    if off >= pat.len { return hc_fail(n, str("pcre2_compile() failed: ", e, " in \"", pat, "\"")); }
    return hc_fail(n, str("pcre2_compile() failed: ", e, " in \"", pat, "\" at \"", pat[off..], "\""));
}

// The default rule of "proxy_redirect default" for the location's proxy_pass.
fn px_default_redirect(L: HLoc&) -> PxRewrite {
    let p = px_passes[L.px.u.pass];
    var r = PxRewrite {};
    var m: u8[>..] = [];
    if p.uri.len > 0 {
        hc_compile_cv_lit(hs(p.url), r.pattern);
        hc_compile_cv_lit(hs(L.px.pass_loc), r.repl);
    } else {
        hc_compile_cv_lit(str(hs(p.url), "/"), r.pattern);
        hc_compile_cv_lit("/", r.repl);
    }
    return r;
}

// A literal complex value (no variable parsing: the text is taken as is).
fn hc_compile_cv_lit(t: const u8[:], cv: CVal&) {
    cv.start = hc_ops.len;
    cv.n = 0;
    if t.len == 0 { return; }
    let s = hs_add(t);
    hc_ops.push(COp { kind: 0, a: s.off, b: s.len });
    cv.n = 1;
}

fn px_redirect(n: i64, P: PxLoc&) -> bool {
    if !up_seen.rd { up_seen.rd = true; P.rd_n = 0; P.rd_start = px_rewrites.len; P.redirect = true; up_seen_rd_off = false; up_seen_rd_list = false; }
    else if up_seen_rd_off { return hc_dir_fail(n, "is duplicate"); }
    let v1 = node_arg(n, 1);
    if node_nargs(n) == 1 {
        if v1 == "off" {
            if up_seen_rd_list { return hc_dir_fail(n, "is duplicate"); }
            P.redirect = false;
            up_seen_rd_off = true;
            return true;
        }
        if !(v1 == "default") { return hc_fail(n, str("invalid parameter \"", v1, "\"")); }
    }
    up_seen_rd_list = true;
    px_list_extend(P.rd_start, P.rd_n);
    if node_nargs(n) == 1 {
        let L .= hc_locs[up_cur_loc];
        if L.px.u.pass >= 0 && px_passes[L.px.u.pass].vars {
            return hc_fail(n, "\"proxy_redirect default\" cannot be used with \"proxy_pass\" directive with variables");
        }
        if L.px.u.pass < 0 || !up_seen.pass {
            return hc_fail(n, "\"proxy_redirect default\" should be placed after the \"proxy_pass\" directive");
        }
        px_rewrites.push(px_default_redirect(L));
        P.rd_n++;
        return true;
    }
    var r = PxRewrite {};
    if v1.len > 0 && v1[0] == '~' {
        var pat = v1[1..];
        var cl = false;
        if pat.len > 0 && pat[0] == '*' { pat = pat[1..]; cl = true; }
        if !px_regex(n, pat, cl, r.re) { return false; }
        r.caseless = cl;
    } else {
        var m: u8[>..] = [];
        if !hc_compile_cv(v1, r.pattern, m) { return hc_fail(n, m); }
    }
    var m: u8[>..] = [];
    if !hc_compile_cv(node_arg(n, 2), r.repl, m) { return hc_fail(n, m); }
    px_rewrites.push(r);
    P.rd_n++;
    return true;
}
var up_seen_rd_off: bool = false;
var up_seen_rd_list: bool = false;
var up_cur_loc: i64 = 0;

fn px_cookie_rule(n: i64, P: PxLoc&, domain: bool) -> bool {
    let v1 = node_arg(n, 1);
    if domain {
        if !up_seen.cd { up_seen.cd = true; P.cd_n = 0; P.cd_start = px_rewrites.len; P.cd_off = false; }
    } else {
        if !up_seen.cp { up_seen.cp = true; P.cp_n = 0; P.cp_start = px_rewrites.len; P.cp_off = false; }
    }
    if node_nargs(n) == 1 {
        if !(v1 == "off") { return hc_fail(n, str("invalid parameter \"", v1, "\"")); }
        let cnt = if domain { P.cd_n } else { P.cp_n };
        if cnt > 0 { return hc_dir_fail(n, "is duplicate"); }
        if domain { P.cd_off = true; } else { P.cp_off = true; }
        return true;
    }
    if (domain && P.cd_off) || (!domain && P.cp_off) { return hc_dir_fail(n, "is duplicate"); }
    if domain { px_list_extend(P.cd_start, P.cd_n); } else { px_list_extend(P.cp_start, P.cp_n); }
    var r = PxRewrite {};
    if v1.len > 0 && v1[0] == '~' {
        var pat = v1[1..];
        var cl = domain;
        if !domain && pat.len > 0 && pat[0] == '*' { pat = pat[1..]; cl = true; }
        if !px_regex(n, pat, cl, r.re) { return false; }
        r.caseless = cl;
    } else {
        r.domain = domain;
        var pv = v1;
        if domain && pv.len > 0 && pv[0] == '.' { pv = pv[1..]; }
        var m: u8[>..] = [];
        if !hc_compile_cv(pv, r.pattern, m) { return hc_fail(n, m); }
    }
    var v2 = node_arg(n, 2);
    if domain && v2.len > 0 && v2[0] == '.' { v2 = v2[1..]; }
    var m: u8[>..] = [];
    if !hc_compile_cv(v2, r.repl, m) { return hc_fail(n, m); }
    px_rewrites.push(r);
    if domain { P.cd_n++; } else { P.cp_n++; }
    return true;
}

fn px_cookie_flags(n: i64, P: PxLoc&) -> bool {
    let v1 = node_arg(n, 1);
    if !up_seen.cf { up_seen.cf = true; P.cf_n = 0; P.cf_start = px_cflags.len; P.cf_off = false; }
    if node_nargs(n) == 1 {
        if !(v1 == "off") { return hc_fail(n, str("invalid parameter \"", v1, "\"")); }
        if P.cf_n > 0 { return hc_dir_fail(n, "is duplicate"); }
        P.cf_off = true;
        return true;
    }
    if P.cf_off { return hc_dir_fail(n, "is duplicate"); }
    if P.cf_start + P.cf_n != px_cflags.len {
        let s = px_cflags.len;
        for i in P.cf_n { px_cflags.push(px_cflags[P.cf_start + i]); }
        P.cf_start = s;
    }
    var f = PxCFlag {};
    if v1.len > 0 && v1[0] == '~' {
        let pat = v1[1..];
        if !px_regex(n, pat, true, f.re) { return false; }
    } else {
        var m: u8[>..] = [];
        if !hc_compile_cv(v1, f.name, m) { return hc_fail(n, m); }
    }
    f.vals_start = hc_cvals.len;
    for i in 2..node_nargs(n) + 1 {
        var cv = CVal {};
        var m: u8[>..] = [];
        if !hc_compile_cv(node_arg(n, i), cv, m) { return hc_fail(n, m); }
        hc_cvals.push(cv);
        f.vals_n++;
    }
    px_cflags.push(f);
    P.cf_n++;
    return true;
}

// End of a block's directives (before nested locations and "if" blocks copy it): the implicit
// "proxy_redirect default" of ngx_http_proxy_merge_loc_conf.
fn up_block_done(li: i64, level: i64) -> bool {
    if level < 2 { return true; }
    if hc_locs[li].lmt_loc == -2 { up_limit_except_create(li); }
    var L .= hc_locs[li];
    if L.px.u.pass < 0 || !L.px.redirect || px_passes[L.px.u.pass].vars { return true; }
    if L.px.rd_n > 0 { return true; }
    if !up_block_pass_here(li) { return true; }
    L.px.rd_start = px_rewrites.len;
    px_rewrites.push(px_default_redirect(L));
    L.px.rd_n = 1;
    return true;
}

// proxy_pass is a directive of this block itself (not inherited from the enclosing location of an "if").
fn up_block_pass_here(li: i64) -> bool {
    let L .= hc_locs[li];
    let bn = L.node;
    var i = bn + 1;
    while i < nodes.len && nodes[i].parent >= bn {
        if nodes[i].parent == bn && nodes[i].dir >= 0 && node_name(i) == "proxy_pass" { return true; }
        i++;
    }
    return false;
}

// add_trailer name value [always] (ngx_http_headers_filter_module): a list in hc_addhdrs, inherited when the
// block has none.
fn up_add_trailer(n: i64, L: HLoc&) -> bool {
    if !up_seen.trl { up_seen.trl = true; L.trl_start = hc_addhdrs.len; L.trl_n = 0; }
    if L.trl_start + L.trl_n != hc_addhdrs.len {
        let s = hc_addhdrs.len;
        for i in L.trl_n { hc_addhdrs.push(hc_addhdrs[L.trl_start + i]); }
        L.trl_start = s;
    }
    var always = false;
    if node_nargs(n) == 3 {
        if !(node_arg(n, 3) == "always") { return hc_fail(n, str("invalid parameter \"", node_arg(n, 3), "\"")); }
        always = true;
    }
    var cv = CVal {};
    var m: u8[>..] = [];
    if !hc_compile_cv(node_arg(n, 2), cv, m) { return hc_fail(n, m); }
    hc_addhdrs.push(AddHdr { name: hs_add(node_arg(n, 1)), value: cv, always: always });
    L.trl_n++;
    return true;
}

// limit_except method ... { ... } (ngx_http_core_limit_except): the methods; the nameless configuration is created
// by up_block_done once the location's own directives are applied.
fn up_limit_except(n: i64, L: HLoc&) -> bool {
    if L.lmt_loc == -2 { return hc_dir_fail(n, "is duplicate"); }
    var allowed: i64 = 0;
    for i in 1..node_nargs(n) + 1 {
        let m = node_arg(n, i);
        var bit: i64 = 0;
        if m == "GET" { bit = 0x0002 | 0x0004; } else if m == "HEAD" { bit = 0x0004; } else if m == "POST" { bit = 0x0008; }
        else if m == "PUT" { bit = 0x0010; } else if m == "DELETE" { bit = 0x0020; } else if m == "MKCOL" { bit = 0x0040; }
        else if m == "COPY" { bit = 0x0080; } else if m == "MOVE" { bit = 0x0100; } else if m == "OPTIONS" { bit = 0x0200; }
        else if m == "PROPFIND" { bit = 0x0400; } else if m == "PROPPATCH" { bit = 0x0800; } else if m == "LOCK" { bit = 0x1000; }
        else if m == "UNLOCK" { bit = 0x2000; } else if m == "PATCH" { bit = 0x4000; }
        else { return hc_fail(n, str("invalid method \"", m, "\"")); }
        allowed |= bit;
    }
    L.lmt_mask = 0xffffffff ^ allowed;
    L.lmt_loc = -2;     // marks "to be created" for up_block_done
    return true;
}

// Creates the limit_except configuration of location li (a copy of it, like an "if" block) and queues its block.
fn up_limit_except_create(li: i64) {
    let bn = hc_locs[li].node;
    var i = bn + 1;
    while i < nodes.len && nodes[i].parent >= bn {
        if nodes[i].parent == bn && nodes[i].dir >= 0 && node_name(i) == "limit_except" {
            var c = hc_locs[li];
            c.kid_start = 0; c.kid_n = 0; c.has_regex_kids = false;
            c.try_n = 0; c.try_code = 0; c.internal = false;
            c.rw_start = -1; c.is_if = true; c.parent = li; c.node = i; c.lmt_loc = -1; c.lmt_mask = 0;
            hc_locs.push(c);
            let idx = hc_locs.len - 1;
            ext_loc_merge(li, idx);
            hc_locs[li].lmt_loc = idx;
            hc_queue.push(Blk { node: i, loc: idx, srv: c.srv, level: 3 });
            return;
        }
        i++;
    }
}

// ---- memcached_* (ngx_http_memcached_module) ----
fn mc_apply(n: i64, level: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    var M .= L.mc;
    let suffix = name[10..];
    if suffix == "pass" {
        if up_seen.mpass { return hc_dir_fail(n, "is duplicate"); }
        up_seen.mpass = true;
        // ngx_http_upstream_add with no_resolve and no URI part
        let url = node_arg(n, 1);
        var u = UpUrl {};
        if !up_parse_url(url, false, u) { return hc_fail(n, str(u.err, " in upstream \"", url, "\"")); }
        let ub = up_add(n, u, false);
        if ub < 0 { return false; }
        M.ub = ub;
        M.unix = u.unix;
        L.handler = HH_MEMCACHED;
        let lname = hs(L.name);
        if lname.len > 0 && lname[lname.len - 1] == '/' { L.px.auto_redirect = true; }
        // ngx_http_get_variable_index(cf, "memcached_key"): "set" declares it, or the configuration fails
        var m: u8[>..] = [];
        if !hc_compile_cv("$memcached_key", M.key, m) { return hc_fail(n, m); }
        return true;
    }
    if suffix == "gzip_flag" {
        let v = ngx_atoi(node_arg(n, 1));
        if v < 0 { return hc_dir_fail(n, "invalid number"); }
        M.gzip_flag = v;
        return true;
    }
    if suffix == "next_upstream" {
        // ngx_http_memcached_next_upstream_masks
        var m: i64 = 0;
        for i in 1..node_nargs(n) + 1 {
            let a = node_arg(n, i);
            var bit: i64 = 0;
            if a == "error" { bit = FT_ERROR; } else if a == "timeout" { bit = FT_TIMEOUT; }
            else if a == "invalid_response" { bit = FT_INVALID_HEADER; } else if a == "not_found" { bit = FT_HTTP_404; }
            else if a == "off" { bit = FT_OFF; }
            else { return hc_fail(n, str("invalid value \"", a, "\"")); }
            if (m & bit) != 0 { return hc_fail(n, str("duplicate value \"", a, "\"")); }
            m |= bit;
        }
        if (m & FT_OFF) != 0 { m = FT_OFF; }
        M.u.next_upstream = m;
        return true;
    }
    var ok = true;
    if up_apply_common(n, suffix, M.u, ok) { return ok; }
    return hc_unsupported(n);
}

// A "server name resolve" line: its addresses come from the resolver at run time
fn up_srv_is_host(s: UpSrv) -> bool {
    if !s.resolve { return false; }
    var u = UpUrl {};
    if !up_parse_url(hs(s.url), false, u) { return false; }
    return u.fam == 0;
}

// ngx_http_upstream_init_round_robin_sid: the route, or the MD5 of the peer's name in hex
fn up_sid(p: UpPeer&, name: const u8[:], route: const u8[:]) {
    p.sid.clear();
    if route.len > 0 { p.sid.append(route); return; }
    if name.len == 0 { return; }
    var md: u8[16] = [0; 16];
    hio_digest(0, name, md);
    let hex = "0123456789abcdef";
    for b in md { p.sid.push(hex[(b >> 4) as i64]); p.sid.push(hex[(b & 15) as i64]); }
}

// sticky cookie name [expires=time] [domain=domain] [httponly] [samesite=...] [secure] [path=path];
// sticky route $variable ...;  sticky learn create=$variable lookup=$variable zone=name:size [timeout=time] [header];
fn up_sticky(n: i64, ub: i64) -> bool {
    var b .= up_blocks[ub];
    if b.st_kind != 0 { return hc_dir_fail(n, "is duplicate"); }
    b.st_lookup_start = up_stvars.len;
    let kind = node_arg(n, 1);
    if kind == "cookie" {
        b.st_kind = 1;
        let name = node_arg(n, 2);
        if name.len == 0 { return hc_dir_fail(n, "empty cookie name"); }
        b.st_cookie = hs_add(name);
        var seen_path = false;
        for i in 3..node_nargs(n) + 1 {
            let a = node_arg(n, i);
            if hc_has_prefix(a, "domain=") {
                if b.st_has_domain { return hc_dir_fail(n, "parameter \"domain\" is duplicate"); }
                if a.len == 7 { return hc_dir_fail(n, "no value for \"domain\""); }
                var m: u8[>..] = [];
                if !hc_compile_cv(a[7..], b.st_domain, m) { return hc_fail(n, m); }
                b.st_has_domain = true;
            } else if hc_has_prefix(a, "path=") {
                if seen_path { return hc_dir_fail(n, "parameter \"path\" is duplicate"); }
                if a.len == 5 { return hc_dir_fail(n, "no value for \"path\""); }
                seen_path = true;
                b.st_path = hs_add(str("; path=", a[5..]));
            } else if hc_has_prefix(a, "expires=") {
                if b.st_expires != -1 { return hc_dir_fail(n, "parameter \"expires\" is duplicate"); }
                if a[8..] == "max" { b.st_expires = ST_EXPIRES_MAX; }
                else {
                    let t = ngx_parse_time(a[8..], true);
                    if t < 0 { return hc_dir_fail(n, "invalid \"expires\" parameter value"); }
                    b.st_expires = t;
                }
            } else if a == "httponly" {
                if b.st_httponly { return hc_dir_fail(n, "parameter \"httponly\" is duplicate"); }
                b.st_httponly = true;
            } else if a == "secure" {
                if b.st_secure { return hc_dir_fail(n, "parameter \"secure\" is duplicate"); }
                b.st_secure = true;
            } else if hc_has_prefix(a, "samesite=") {
                if b.st_has_samesite { return hc_dir_fail(n, "parameter \"samesite\" is duplicate"); }
                var m: u8[>..] = [];
                if !hc_compile_cv(a[9..], b.st_samesite, m) { return hc_fail(n, m); }
                b.st_has_samesite = true;
                b.st_samesite_lit = !cv_has_vars(b.st_samesite);
                if b.st_samesite_lit && !up_samesite_ok(a[9..]) { return hc_dir_fail(n, "invalid \"samesite\" parameter value"); }
            } else {
                return hc_fail(n, str("unknown parameter \"", a, "\""));
            }
        }
        var cv = CVal {};
        var m: u8[>..] = [];
        if !hc_compile_cv(str("$cookie_", name), cv, m) { return hc_fail(n, m); }
        up_stvars.push(cv);
        up_blocks[ub].st_lookup_n = 1;
        return true;
    }
    if kind == "route" {
        b.st_kind = 2;
        for i in 2..node_nargs(n) + 1 {
            let a = node_arg(n, i);
            if a.len == 0 || a[0] != '$' { return hc_fail(n, str("invalid variable name \"", a, "\"")); }
            var cv = CVal {};
            var m: u8[>..] = [];
            if !hc_compile_cv(a, cv, m) { return hc_fail(n, m); }
            up_stvars.push(cv);
        }
        up_blocks[ub].st_lookup_n = up_stvars.len - up_blocks[ub].st_lookup_start;
        return true;
    }
    if kind == "learn" {
        b.st_kind = 3;
        var lookups: CVal[>..] = [];
        var creates: CVal[>..] = [];
        var zname: u8[>..] = [];
        var zsize: i64 = 0;
        var timeout: i64 = -1;
        for i in 2..node_nargs(n) + 1 {
            let a = node_arg(n, i);
            if hc_has_prefix(a, "zone=") {
                if zsize != 0 { return hc_dir_fail(n, "duplicate zone"); }
                let v = a[5..];
                let c = position(v, ':');
                if c < 0 { return hc_dir_fail(n, "zone size is not specified"); }
                if c == 0 { return hc_dir_fail(n, "zone name is not specified"); }
                zname.clear();
                zname.append(v[..c]);
                zsize = ngx_parse_size(v[c + 1..]);
                if zsize == -1 { return hc_dir_fail(n, "invalid zone size"); }
                if zsize < 8 * 4096 { return hc_dir_fail(n, "zone is too small"); }
            } else if hc_has_prefix(a, "timeout=") {
                if timeout != -1 { return hc_dir_fail(n, "duplicate timeout"); }
                let t = ngx_parse_time(a[8..], false);
                if t <= 0 { return hc_dir_fail(n, "invalid timeout"); }
                timeout = t;
            } else if hc_has_prefix(a, "create=") || hc_has_prefix(a, "lookup=") {
                let create = a[0] == 'c';
                if a.len < 8 || a[7] != '$' {
                    return hc_dir_fail(n, str("missing variable in the \"", if create { "create" } else { "lookup" }, "\" parameter"));
                }
                var cv = CVal {};
                var m: u8[>..] = [];
                if !hc_compile_cv(a[7..], cv, m) { return hc_fail(n, m); }
                if create { creates.push(cv); } else { lookups.push(cv); }
            } else if a == "header" {
                b.st_header = true;
            } else {
                return hc_fail(n, str("unknown parameter \"", a, "\""));
            }
        }
        if lookups.len == 0 { return hc_dir_fail(n, "\"lookup\" parameter is not specified"); }
        if creates.len == 0 { return hc_dir_fail(n, "\"create\" parameter is not specified"); }
        if zsize == 0 { return hc_dir_fail(n, "\"zone\" parameter is not specified"); }
        for &cv in lookups { up_stvars.push(cv); }
        up_blocks[ub].st_lookup_n = lookups.len;
        up_blocks[ub].st_create_start = up_stvars.len;
        for &cv in creates { up_stvars.push(cv); }
        up_blocks[ub].st_create_n = creates.len;
        up_blocks[ub].st_timeout = if timeout == -1 { 600000 } else { timeout };
        for &o in up_blocks {
            if o.st_zone >= 0 && hs(lz_zones[o.st_zone].name) == zname[..] {
                return hc_fail(n, str("sticky zone \"", zname, "\" is already used in upstream \"", hs(o.name), "\""));
            }
        }
        let zi = lz_add(n, zname, zsize, LZ_STICKY);
        if zi < 0 { return false; }
        up_blocks[ub].st_zone = zi;
        return true;
    }
    return hc_fail(n, str("unknown parameter \"", kind, "\""));
}

fn up_samesite_ok(v: const u8[:]) -> bool { return up_ieq(v, "strict") || up_ieq(v, "lax") || up_ieq(v, "none"); }

// ---- fastcgi_* (ngx_http_fastcgi_module) ----
fn fc_apply(n: i64, level: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    var F .= L.fc;
    let suffix = name[8..];
    if suffix == "pass" {
        if up_seen.fpass { return hc_dir_fail(n, "is duplicate"); }
        up_seen.fpass = true;
        let url = node_arg(n, 1);
        L.handler = HH_FASTCGI;
        F.set = true;
        var hm: u8[>..] = [];
        if !hc_compile_cv("$host$is_request_port$request_port", F.host_cv, hm) { return hc_fail(n, hm); }
        let lname = hs(L.name);
        if lname.len > 0 && lname[lname.len - 1] == '/' { L.px.auto_redirect = true; }
        var hasvar = false;
        for ch in url { if ch == '$' { hasvar = true; } }
        if hasvar {
            var m: u8[>..] = [];
            if !hc_compile_cv(url, F.cv, m) { return hc_fail(n, m); }
            F.vars = true;
            F.ub = -1;
            return true;
        }
        F.vars = false;
        var u = UpUrl {};
        if !up_parse_url(url, false, u) { return hc_fail(n, str(u.err, " in upstream \"", url, "\"")); }
        let ub = up_add(n, u, false);
        if ub < 0 { return false; }
        F.ub = ub;
        F.unix = u.unix;
        return true;
    }
    if suffix == "param" {
        if !up_seen.fparam { up_seen.fparam = true; F.params_start = cg_params.len; F.params_n = 0; }
        return cg_param_add(n, F.params_start, F.params_n);
    }
    if suffix == "index" {
        F.index = hs_add(node_arg(n, 1));
        F.has_index = true;
        return true;
    }
    if suffix == "split_path_info" {
        let pat = node_arg(n, 1);
        var e: u8[>..] = [];
        var off: i64 = 0;
        var nc: i32 = 0;
        let h = hre_compile(pat, 0, e, off, nc);
        if h == 0 {
            if off >= pat.len { return hc_fail(n, str("pcre2_compile() failed: ", e, " in \"", pat, "\"")); }
            return hc_fail(n, str("pcre2_compile() failed: ", e, " in \"", pat, "\" at \"", pat[off..], "\""));
        }
        if nc != 2 { return hc_fail(n, str("pattern \"", pat, "\" must have 2 captures")); }
        F.split = h;
        F.has_split = true;
        return true;
    }
    if suffix == "keep_conn" { F.keep_conn = hc_on(n); return true; }
    if suffix == "catch_stderr" {
        if !up_seen.fcatch { up_seen.fcatch = true; F.catch_start = up_names.len; F.catch_n = 0; }
        up_copy_list(F.catch_start, F.catch_n);
        up_names.push(hs_add(node_arg(n, 1)));
        F.catch_n++;
        return true;
    }
    var ok = true;
    if cc_apply(n, "fastcgi", suffix, F.u, ok) { return ok; }
    if up_apply_common(n, suffix, F.u, ok) { return ok; }
    return hc_unsupported(n);
}

let FC_HIDE_DEFAULT = ["Status", "X-Accel-Expires", "X-Accel-Redirect", "X-Accel-Limit-Rate", "X-Accel-Buffering",
                       "X-Accel-Charset"];

// The client SSL contexts of the locations that proxy to https:// (or to a URL with variables, which may be one):
// ngx_http_proxy_set_ssl. false with hc_err set.
fn px_ssl_finish() -> bool {
    var dflt: i64 = -1;
    for li in hc_locs.len {
        let L = hc_locs[li];
        if L.px.u.pass < 0 { continue; }
        let p = px_passes[L.px.u.pass];
        if !p.ssl && !p.vars { continue; }
        var ti = L.px.tu;
        if ti < 0 {
            if dflt < 0 { dflt = tu_own(-1); }
            ti = dflt;
            hc_locs[li].px.tu = ti;
        }
        if !tu_build(ti, "proxy") { return false; }
    }
    for li in hc_locs.len {
        let L = hc_locs[li];
        if L.gr.u.pass < 0 { continue; }
        let p = px_passes[L.gr.u.pass];
        if !p.ssl && !p.vars { continue; }
        var ti = L.gr.tu;
        if ti < 0 {
            if dflt < 0 { dflt = tu_own(-1); }
            ti = dflt;
            hc_locs[li].gr.tu = ti;
        }
        if !tu_build(ti, "grpc") { return false; }
    }
    return true;
}
