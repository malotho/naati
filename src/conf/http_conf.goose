// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Compiled HTTP configuration: the data model shared by the compiler (conf/http_compile.goose) and the
// runtime (http/*). Everything is flat arrays filled before fork and inherited copy-on-write by workers.
import std;
import core.sys;
import http.hsys;
import conf.parse;
import conf.values;
import conf.http_upstream;
import conf.http_cgi;

struct HStr { off: i64 = 0, len: i64 = 0 }
// A complex value: a range of ops in hc_ops. n == 0 is the empty string.
struct CVal { start: i64 = 0, n: i64 = 0 }
// kind 0: literal text hc_text[a..a+b]; kind > 0: variable id (a, b = name for prefix variables, a = n for captures)
struct COp { kind: i64, a: i64, b: i64 }

var hc_text: u8[>..<] = [];
var hc_ops: COp[>..<] = [];
var hc_cvals: CVal[>..<] = [];     // lists of complex values (index, try_files)
var hc_err: u8[>..] = [];          // message for "[emerg] ..." when compilation or start-up fails
var hc_warns: u8[>..<] = [];       // "[warn]" lines of the compilation, each ending in a newline (printed by the caller)

fn hs(s: HStr) -> u8[:] { return hc_text[s.off..s.off + s.len]; }
fn hs_add(t: const u8[:]) -> HStr {
    let off = hc_text.len;
    hc_text.append(t);
    return HStr { off: off, len: t.len };
}

// ---- variables ----
let V_CAPTURE = 1;
let V_ARG = 2;            // arg_*
let V_HTTP = 3;           // http_*
let V_SENT_HTTP = 4;      // sent_http_*
let V_COOKIE = 5;         // cookie_*
let V_SENT_TRAILER = 6;
let V_UPSTREAM_ANY = 7;   // upstream_http_*, upstream_trailer_*, upstream_cookie_*: never set without an upstream
let V_ARGS = 10;
let V_QUERY_STRING = 11;
let V_IS_ARGS = 12;
let V_URI = 13;
let V_DOCUMENT_URI = 14;
let V_REQUEST_URI = 15;
let V_REQUEST = 16;
let V_REQUEST_METHOD = 17;
let V_REQUEST_LENGTH = 18;
let V_REQUEST_TIME = 19;
let V_REQUEST_COMPLETION = 20;
let V_REQUEST_FILENAME = 21;
let V_DOCUMENT_ROOT = 22;
let V_REALPATH_ROOT = 23;
let V_HOST = 24;
let V_HOSTNAME = 25;
let V_REMOTE_ADDR = 26;
let V_REMOTE_PORT = 27;
let V_REMOTE_USER = 28;
let V_SERVER_ADDR = 29;
let V_SERVER_PORT = 30;
let V_SERVER_NAME = 31;
let V_SERVER_PROTOCOL = 32;
let V_SCHEME = 33;
let V_HTTPS = 34;
let V_STATUS = 35;
let V_BODY_BYTES_SENT = 36;
let V_BYTES_SENT = 37;
let V_CONNECTION = 38;
let V_CONNECTION_REQUESTS = 39;
let V_CONNECTION_TIME = 40;
let V_CONTENT_LENGTH = 41;
let V_CONTENT_TYPE = 42;
let V_MSEC = 43;
let V_TIME_LOCAL = 44;
let V_TIME_ISO8601 = 45;
let V_PID = 46;
let V_NGINX_VERSION = 47;
let V_PIPE = 48;
let V_LIMIT_RATE = 49;
let V_REQUEST_BODY = 50;
let V_REQUEST_BODY_FILE = 51;
let V_REQUEST_ID = 52;
let V_BINARY_REMOTE_ADDR = 53;
let V_REQUEST_PORT = 54;
let V_IS_REQUEST_PORT = 55;
let V_EMPTY = 56;         // known variables that are never set in this build (proxy_protocol_*, upstream_*)
let V_TCPINFO = 57;
let V_HTTP2 = 58;          // $http2 (http/h2.goose)
let V_HTTP3 = 59;          // $http3 (http/h3.goose)
// PROXY protocol (http/hpp.goose)
let V_PP_ADDR = 61;
let V_PP_PORT = 62;
let V_PP_SADDR = 63;
let V_PP_SPORT = 64;
let V_PP_TLV = 65;       // proxy_protocol_tlv_*
// A variable that no built-in module defines by that exact name: declared by "set" or by a regex named capture
// (conf/http_rewrite.goose). a = index in hc_uvars. Values live per request (http/hrewrite.goose: hr_uvar_get).
// After compilation only declared variables keep this kind; a reference to an undeclared name that a prefix
// variable covers (http_*, arg_*...) is turned back into that prefix variable's op.
let V_USER = 60;
// upstream modules (http/hproxy.goose up_var)
let V_PROXY_HOST = 70;
let V_PROXY_PORT = 71;
let V_PROXY_XFF = 72;
let V_UP_ADDR = 73;
let V_UP_STATUS = 74;
let V_UP_CONNECT_TIME = 75;
let V_UP_HEADER_TIME = 76;
let V_UP_RESPONSE_TIME = 77;
let V_UP_RESPONSE_LENGTH = 78;
let V_UP_BYTES_RECEIVED = 79;
let V_UP_BYTES_SENT = 80;
let V_FASTCGI_SCRIPT_NAME = 81;
let V_FASTCGI_PATH_INFO = 82;
let V_UP_CACHE_STATUS = 83;
let V_UP_CACHE_LM = 84;
let V_UP_CACHE_ETAG = 85;

// Names referenced or declared that are not keys of HC_VARS (lowercased, as NGINX indexes variables).
// fb_*: the prefix-variable op that serves the name while no "set" has assigned it (ngx_http_variables_init_vars
// gives a WEAK "set" variable the prefix handler); fb_kind 0: none (reading it unset warns, as ngx_http_rewrite_var).
// named: also a regex named capture (its get handler is ngx_http_variable_not_found: unset reads never warn).
// mod/midx: the variable is computed by a module (UM_*; conf/http_mods.goose), midx its table entry; nocache: the
// value is computed on every use (NGX_HTTP_VAR_NOCACHEABLE: "volatile").
struct UVar { name: HStr = HStr {}, declared: bool = false, named: bool = false, fb_kind: i64 = 0, fb_a: i64 = 0, fb_b: i64 = 0,
              mod: i64 = 0, midx: i64 = 0, nocache: bool = false, op_start: i64 = 0, op_end: i64 = 0 }
let UM_MAP = 1;
let UM_GEO = 2;
let UM_SPLIT = 3;
let UM_INVALID_REFERER = 4;
let UM_MODERN_BROWSER = 5;
let UM_ANCIENT_BROWSER = 6;
let UM_MSIE = 7;
let UM_LIMIT_CONN_STATUS = 8;
let UM_LIMIT_REQ_STATUS = 9;
let UM_SECURE_LINK = 10;
let UM_SECURE_LINK_EXPIRES = 11;
let UM_REALIP_ADDR = 12;
let UM_REALIP_PORT = 13;
let UM_UID_GOT = 14;
let UM_UID_SET = 15;
let UM_UID_RESET = 16;
let UM_CONN_ACTIVE = 17;
let UM_CONN_READING = 18;
let UM_CONN_WRITING = 19;
let UM_CONN_WAITING = 20;
let UM_GZIP_RATIO = 21;
let UM_AUTH_REQUEST = 22;    // auth_request_set: not found until the handler sets it (ngx_http_auth_request_variable)
let UM_SSI_DATE_LOCAL = 23;   // $date_local, $date_gmt (ngx_http_ssi_date_gmt_local_variable)
let UM_SSI_DATE_GMT = 24;
let UM_SLICE_RANGE = 25;     // $slice_range
var hc_uvars: UVar[>..<] = [];
// The variable namespace being compiled: 0 http, 1 stream (ST_VARS; its names in hc_uvars start at hc_uv_base).
var hc_var_ns: i64 = 0;
var hc_uv_base: i64 = 0;

fn hc_uvar_find(name: const u8[:]) -> i64 {
    for i in hc_uv_base..hc_uvars.len { if hs(hc_uvars[i].name) == name { return i; } }
    return -1;
}

struct VarDef { name: u8[..32], id: i64 }
let HC_VARS = [
    VarDef { name: "args", id: V_ARGS }, VarDef { name: "query_string", id: V_QUERY_STRING },
    VarDef { name: "is_args", id: V_IS_ARGS }, VarDef { name: "uri", id: V_URI },
    VarDef { name: "document_uri", id: V_DOCUMENT_URI }, VarDef { name: "request_uri", id: V_REQUEST_URI },
    VarDef { name: "request", id: V_REQUEST }, VarDef { name: "request_method", id: V_REQUEST_METHOD },
    VarDef { name: "request_length", id: V_REQUEST_LENGTH }, VarDef { name: "request_time", id: V_REQUEST_TIME },
    VarDef { name: "request_completion", id: V_REQUEST_COMPLETION },
    VarDef { name: "request_filename", id: V_REQUEST_FILENAME },
    VarDef { name: "document_root", id: V_DOCUMENT_ROOT }, VarDef { name: "realpath_root", id: V_REALPATH_ROOT },
    VarDef { name: "host", id: V_HOST }, VarDef { name: "hostname", id: V_HOSTNAME },
    VarDef { name: "remote_addr", id: V_REMOTE_ADDR }, VarDef { name: "remote_port", id: V_REMOTE_PORT },
    VarDef { name: "remote_user", id: V_REMOTE_USER }, VarDef { name: "server_addr", id: V_SERVER_ADDR },
    VarDef { name: "server_port", id: V_SERVER_PORT }, VarDef { name: "server_name", id: V_SERVER_NAME },
    VarDef { name: "server_protocol", id: V_SERVER_PROTOCOL }, VarDef { name: "scheme", id: V_SCHEME },
    VarDef { name: "https", id: V_HTTPS }, VarDef { name: "status", id: V_STATUS },
    VarDef { name: "body_bytes_sent", id: V_BODY_BYTES_SENT }, VarDef { name: "bytes_sent", id: V_BYTES_SENT },
    VarDef { name: "connection", id: V_CONNECTION }, VarDef { name: "connection_requests", id: V_CONNECTION_REQUESTS },
    VarDef { name: "connection_time", id: V_CONNECTION_TIME }, VarDef { name: "content_length", id: V_CONTENT_LENGTH },
    VarDef { name: "content_type", id: V_CONTENT_TYPE }, VarDef { name: "msec", id: V_MSEC },
    VarDef { name: "time_local", id: V_TIME_LOCAL }, VarDef { name: "time_iso8601", id: V_TIME_ISO8601 },
    VarDef { name: "pid", id: V_PID }, VarDef { name: "nginx_version", id: V_NGINX_VERSION },
    VarDef { name: "pipe", id: V_PIPE }, VarDef { name: "limit_rate", id: V_LIMIT_RATE },
    VarDef { name: "request_body", id: V_REQUEST_BODY }, VarDef { name: "request_body_file", id: V_REQUEST_BODY_FILE },
    VarDef { name: "request_id", id: V_REQUEST_ID }, VarDef { name: "binary_remote_addr", id: V_BINARY_REMOTE_ADDR },
    VarDef { name: "request_port", id: V_REQUEST_PORT }, VarDef { name: "is_request_port", id: V_IS_REQUEST_PORT },
    VarDef { name: "upstream_addr", id: V_UP_ADDR }, VarDef { name: "upstream_status", id: V_UP_STATUS },
    VarDef { name: "upstream_connect_time", id: V_UP_CONNECT_TIME }, VarDef { name: "upstream_header_time", id: V_UP_HEADER_TIME },
    VarDef { name: "upstream_response_time", id: V_UP_RESPONSE_TIME }, VarDef { name: "upstream_response_length", id: V_UP_RESPONSE_LENGTH },
    VarDef { name: "upstream_bytes_received", id: V_UP_BYTES_RECEIVED }, VarDef { name: "upstream_bytes_sent", id: V_UP_BYTES_SENT },
    VarDef { name: "proxy_host", id: V_PROXY_HOST }, VarDef { name: "proxy_port", id: V_PROXY_PORT },
    VarDef { name: "proxy_add_x_forwarded_for", id: V_PROXY_XFF },
    VarDef { name: "upstream_cache_status", id: V_UP_CACHE_STATUS },
    VarDef { name: "upstream_cache_last_modified", id: V_UP_CACHE_LM }, VarDef { name: "upstream_cache_etag", id: V_UP_CACHE_ETAG },
    VarDef { name: "fastcgi_script_name", id: V_FASTCGI_SCRIPT_NAME }, VarDef { name: "fastcgi_path_info", id: V_FASTCGI_PATH_INFO },
    VarDef { name: "proxy_protocol_addr", id: V_PP_ADDR }, VarDef { name: "proxy_protocol_port", id: V_PP_PORT },
    VarDef { name: "proxy_protocol_server_addr", id: V_PP_SADDR }, VarDef { name: "proxy_protocol_server_port", id: V_PP_SPORT },
    VarDef { name: "tcpinfo_rtt", id: V_TCPINFO }, VarDef { name: "tcpinfo_rttvar", id: V_TCPINFO },
    VarDef { name: "tcpinfo_snd_cwnd", id: V_TCPINFO }, VarDef { name: "tcpinfo_rcv_space", id: V_TCPINFO },
    VarDef { name: "ssl_protocol", id: 300 }, VarDef { name: "ssl_cipher", id: 301 }, VarDef { name: "ssl_ciphers", id: 302 },
    VarDef { name: "ssl_curve", id: 303 }, VarDef { name: "ssl_curves", id: 304 }, VarDef { name: "ssl_session_id", id: 305 },
    VarDef { name: "ssl_session_reused", id: 306 }, VarDef { name: "ssl_early_data", id: 307 },
    VarDef { name: "ssl_server_name", id: 308 }, VarDef { name: "ssl_alpn_protocol", id: 309 },
    VarDef { name: "ssl_client_cert", id: 310 }, VarDef { name: "ssl_client_raw_cert", id: 311 },
    VarDef { name: "ssl_client_escaped_cert", id: 312 }, VarDef { name: "ssl_client_s_dn", id: 313 },
    VarDef { name: "ssl_client_i_dn", id: 314 }, VarDef { name: "ssl_client_s_dn_legacy", id: 315 },
    VarDef { name: "ssl_client_i_dn_legacy", id: 316 }, VarDef { name: "ssl_client_serial", id: 317 },
    VarDef { name: "ssl_client_fingerprint", id: 318 }, VarDef { name: "ssl_client_verify", id: 319 },
    VarDef { name: "ssl_client_v_start", id: 320 }, VarDef { name: "ssl_client_v_end", id: 321 },
    VarDef { name: "ssl_client_v_remain", id: 322 }, VarDef { name: "ssl_sigalg", id: 323 },
    VarDef { name: "ssl_client_sigalg", id: 324 },
    VarDef { name: "http2", id: V_HTTP2 },
    VarDef { name: "http3", id: V_HTTP3 },
];

// ngx_stream_variables.c and the stream modules' variables (ids 200..: only meaningful in a stream session).
let V_S_BYTES_RECEIVED = 200;
let V_S_SESSION_TIME = 201;
let V_S_PROTOCOL = 202;
let V_S_UP_FIRST_BYTE = 203;
let V_S_UP_SESSION_TIME = 204;
let V_S_PREREAD_PROTOCOL = 205;
let V_S_PREREAD_NAME = 206;
let V_S_PREREAD_ALPN = 207;
let V_S_REALIP_ADDR = 208;
let V_S_REALIP_PORT = 209;
let V_S_LIMIT_CONN_STATUS = 210;
let ST_VARS = [
    VarDef { name: "binary_remote_addr", id: V_BINARY_REMOTE_ADDR }, VarDef { name: "remote_addr", id: V_REMOTE_ADDR },
    VarDef { name: "remote_port", id: V_REMOTE_PORT }, VarDef { name: "proxy_protocol_addr", id: V_PP_ADDR },
    VarDef { name: "proxy_protocol_port", id: V_PP_PORT }, VarDef { name: "proxy_protocol_server_addr", id: V_PP_SADDR },
    VarDef { name: "proxy_protocol_server_port", id: V_PP_SPORT }, VarDef { name: "server_addr", id: V_SERVER_ADDR },
    VarDef { name: "server_port", id: V_SERVER_PORT }, VarDef { name: "server_name", id: V_SERVER_NAME },
    VarDef { name: "bytes_sent", id: V_BYTES_SENT }, VarDef { name: "bytes_received", id: V_S_BYTES_RECEIVED },
    VarDef { name: "session_time", id: V_S_SESSION_TIME }, VarDef { name: "status", id: V_STATUS },
    VarDef { name: "connection", id: V_CONNECTION }, VarDef { name: "nginx_version", id: V_NGINX_VERSION },
    VarDef { name: "hostname", id: V_HOSTNAME }, VarDef { name: "pid", id: V_PID }, VarDef { name: "msec", id: V_MSEC },
    VarDef { name: "time_iso8601", id: V_TIME_ISO8601 }, VarDef { name: "time_local", id: V_TIME_LOCAL },
    VarDef { name: "protocol", id: V_S_PROTOCOL },
    VarDef { name: "upstream_addr", id: V_UP_ADDR }, VarDef { name: "upstream_bytes_sent", id: V_UP_BYTES_SENT },
    VarDef { name: "upstream_connect_time", id: V_UP_CONNECT_TIME }, VarDef { name: "upstream_first_byte_time", id: V_S_UP_FIRST_BYTE },
    VarDef { name: "upstream_session_time", id: V_S_UP_SESSION_TIME }, VarDef { name: "upstream_bytes_received", id: V_UP_BYTES_RECEIVED },
    VarDef { name: "realip_remote_addr", id: V_S_REALIP_ADDR }, VarDef { name: "realip_remote_port", id: V_S_REALIP_PORT },
    VarDef { name: "limit_conn_status", id: V_S_LIMIT_CONN_STATUS },
    VarDef { name: "ssl_preread_protocol", id: V_S_PREREAD_PROTOCOL }, VarDef { name: "ssl_preread_server_name", id: V_S_PREREAD_NAME },
    VarDef { name: "ssl_preread_alpn_protocols", id: V_S_PREREAD_ALPN },
    VarDef { name: "ssl_protocol", id: 300 }, VarDef { name: "ssl_cipher", id: 301 }, VarDef { name: "ssl_ciphers", id: 302 },
    VarDef { name: "ssl_curve", id: 303 }, VarDef { name: "ssl_curves", id: 304 }, VarDef { name: "ssl_session_id", id: 305 },
    VarDef { name: "ssl_session_reused", id: 306 }, VarDef { name: "ssl_early_data", id: 307 },
    VarDef { name: "ssl_server_name", id: 308 }, VarDef { name: "ssl_alpn_protocol", id: 309 },
    VarDef { name: "ssl_client_cert", id: 310 }, VarDef { name: "ssl_client_raw_cert", id: 311 },
    VarDef { name: "ssl_client_escaped_cert", id: 312 }, VarDef { name: "ssl_client_s_dn", id: 313 },
    VarDef { name: "ssl_client_i_dn", id: 314 }, VarDef { name: "ssl_client_s_dn_legacy", id: 315 },
    VarDef { name: "ssl_client_i_dn_legacy", id: 316 }, VarDef { name: "ssl_client_serial", id: 317 },
    VarDef { name: "ssl_client_fingerprint", id: 318 }, VarDef { name: "ssl_client_verify", id: 319 },
    VarDef { name: "ssl_client_v_start", id: 320 }, VarDef { name: "ssl_client_v_end", id: 321 },
    VarDef { name: "ssl_client_v_remain", id: 322 }, VarDef { name: "ssl_sigalg", id: 323 },
    VarDef { name: "ssl_client_sigalg", id: 324 },
];

fn hc_has_prefix(s: const u8[:], p: const u8[:]) -> bool {
    if s.len < p.len { return false; }
    return s[..p.len] == p;
}

// The keyed (non-prefix) built-in variable of that lowercased name, or 0.
fn hc_var_key(name: const u8[:]) -> i64 {
    if hc_var_ns == 1 {
        for &v in ST_VARS { if v.name[..] == name { return v.id; } }
        return 0;
    }
    for &v in HC_VARS { if v.name[..] == name { return v.id; } }
    return 0;
}

// Variable id and the length of the prefix for prefix variables; id 0 if unknown. name is lowercased.
fn hc_var_lookup(name: const u8[:]) -> i64, i64 {
    if hc_var_ns == 1 {
        for &v in ST_VARS { if v.name[..] == name { return v.id, 0; } }
        if hc_has_prefix(name, "proxy_protocol_tlv_") { return V_PP_TLV, 19; }
        return 0, 0;
    }
    for &v in HC_VARS { if v.name[..] == name { return v.id, 0; } }
    if hc_has_prefix(name, "arg_") { return V_ARG, 4; }
    if hc_has_prefix(name, "http_") { return V_HTTP, 5; }
    if hc_has_prefix(name, "sent_http_") { return V_SENT_HTTP, 10; }
    if hc_has_prefix(name, "cookie_") { return V_COOKIE, 7; }
    if hc_has_prefix(name, "sent_trailer_") { return V_SENT_TRAILER, 13; }
    if hc_has_prefix(name, "upstream_http_") || hc_has_prefix(name, "upstream_trailer_")
        || hc_has_prefix(name, "upstream_cookie_") { return V_UPSTREAM_ANY, 0; }
    if hc_has_prefix(name, "proxy_protocol_tlv_") { return V_PP_TLV, 19; }
    return 0, 0;
}

// Variables used in the configuration that no module defines are reported once the http block is complete
// (ngx_http_variables_init_vars): the first one is remembered here.
var hc_unknown_var: u8[..128] = [];

// The op that reads variable `name` (ngx_http_get_variable_index; resolved as ngx_http_variables_init_vars does
// once compilation ends). Names are case-insensitive. Names that are not keys of HC_VARS go through hc_uvars, so
// a later "set" of the same name (or a regex named capture) is seen by ops compiled before it.
fn hc_var_op(name0: const u8[:]) -> COp {
    var name: u8[>..] = [];
    for ch in name0 { name.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
    let key = hc_var_key(name);
    if key != 0 {
        let nm = hs_add(name);
        return COp { kind: key, a: nm.off, b: nm.len };
    }
    var ui = hc_uvar_find(name);
    if ui < 0 {
        let id, plen = hc_var_lookup(name);
        var u = UVar { name: hs_add(name), declared: false, fb_kind: 0, fb_a: 0, fb_b: 0 };
        if id != 0 {
            let nm = hs_add(name[plen..]);
            u.fb_kind = id; u.fb_a = nm.off; u.fb_b = nm.len;
        }
        hc_uvars.push(u);
        ui = hc_uvars.len - 1;
    }
    return COp { kind: V_USER, a: ui, b: 0 };
}

// ngx_http_script_compile: splits text into literal and variable ops. Returns false with msg set.
fn hc_compile_cv(src: const u8[:], cv: CVal&, msg: u8[>..]&) -> bool {
    cv.start = hc_ops.len;
    cv.n = 0;
    var i = 0;
    while i < src.len {
        if src[i] == '$' {
            i++;
            if i == src.len { format(msg, "invalid variable name"); return false; }
            if src[i] >= '1' && src[i] <= '9' {
                hc_ops.push(COp { kind: V_CAPTURE, a: (src[i] - '0'), b: 0 });
                i++;
                continue;
            }
            var bracket = false;
            if src[i] == '{' {
                bracket = true;
                i++;
                if i == src.len { format(msg, "invalid variable name"); return false; }
            }
            let ns = i;
            var ne = i;
            while i < src.len {
                let ch = src[i];
                if ch == '}' && bracket { i++; bracket = false; break; }
                if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' {
                    i++;
                    ne = i;
                    continue;
                }
                break;
            }
            let name = src[ns..ne];
            if bracket {
                format(msg, "the closing bracket in \"", name, "\" variable is missing");
                return false;
            }
            if name.len == 0 { format(msg, "invalid variable name"); return false; }
            hc_ops.push(hc_var_op(name));
            continue;
        }
        let ls = i;
        while i < src.len && src[i] != '$' { i++; }
        let lit = hs_add(src[ls..i]);
        hc_ops.push(COp { kind: 0, a: lit.off, b: lit.len });
    }
    cv.n = hc_ops.len - cv.start;
    return true;
}

fn cv_has_vars(cv: CVal) -> bool {
    for i in cv.n { if hc_ops[cv.start + i].kind != 0 { return true; } }
    return false;
}
// The text of a value without variables.
fn cv_lit(cv: CVal) -> u8[:] {
    if cv.n == 0 { return hc_text[0..0]; }
    let o = hc_ops[cv.start];
    return hc_text[o.a..o.a + o.b];
}

// ---- per-location configuration (merged: every location carries its inherited values) ----
struct ErrPage { status: i64, overwrite: i64, uri: CVal, args: HStr }
struct AddHdr { name: HStr, value: CVal, always: bool }
struct ALog { file: i64, fmt: i64, cond: CVal, has_cond: bool, syslog: i64 = -1, vpath: bool = false, pcv: CVal = CVal {} }    // syslog: peer in sl_peers (file -1)
struct HType { ext: HStr, mime: HStr }

var hc_errpages: ErrPage[>..<] = [];
var hc_addhdrs: AddHdr[>..<] = [];
var hc_alogs: ALog[>..<] = [];
var hc_types: HType[>..<] = [];

let EXP_UNSET = 0;
let EXP_OFF = 1;
let EXP_EPOCH = 2;
let EXP_MAX = 3;
let EXP_ACCESS = 4;
let EXP_MODIFIED = 5;
let EXP_DAILY = 6;

struct HLoc {
    name: HStr = HStr {},
    exact: bool = false, noregex: bool = false, named: bool = false, is_loc: bool = false,
    regex: u64 = 0, ncap: i64 = 0,
    parent: i64 = -1, srv: i64 = -1,
    kid_start: i64 = 0, kid_n: i64 = 0, has_regex_kids: bool = false,
    node: i64 = -1,
    // root / alias
    root: CVal = CVal {}, alias: i64 = 0, root_vars: bool = false,
    // index, try_files
    idx_start: i64 = 0, idx_n: i64 = 0,
    eh_start: i64 = 0, eh_n: i64 = 0,   // early_hints predicates (hc_items)
    try_start: i64 = 0, try_n: i64 = 0, try_code: i64 = 0,
    ep_start: i64 = 0, ep_n: i64 = 0,
    types_start: i64 = 0, types_n: i64 = 0,
    default_type: HStr = HStr {},
    ka_timeout: i64 = 75000, ka_header: i64 = 0, ka_requests: i64 = 1000, ka_time: i64 = 3600000,
    ka_disable: i64 = 2,       // bit 1: msie6 (2), bit 2: safari (4)
    etag: bool = true, ims: i64 = 1,   // 0 off, 1 exact, 2 before
    hdr_start: i64 = 0, hdr_n: i64 = 0,
    expires: i64 = 0, expires_time: i64 = 0, expires_cv: CVal = CVal {},
    server_tokens: i64 = 1,    // 0 off, 1 on, 2 build
    absolute_redirect: bool = true, port_in_redirect: bool = true, server_name_in_redirect: bool = false,
    log_not_found: bool = true, internal: bool = false,
    errlog: i64 = 0,
    alog_start: i64 = 0, alog_n: i64 = 0, alog_off: bool = false, alog_set: bool = false,
    // open_log_file_cache: a cache (its node, -1 off), max, inactive (s), min_uses, valid (s)
    olc: i64 = -1, olc_max: i64 = 0, olc_inactive: i64 = 10, olc_min_uses: i64 = 1, olc_valid: i64 = 60,
    // open_file_cache: max (0 = off), inactive (ms), valid (ms), min_uses, errors
    ofc_max: i64 = 0, ofc_inactive: i64 = 60000, ofc_valid: i64 = 60000, ofc_min_uses: i64 = 1, ofc_errors: bool = false,
    client_max_body_size: i64 = 1048576,
    lingering_close: i64 = 1, lingering_time: i64 = 30000, lingering_timeout: i64 = 5000,
    send_timeout: i64 = 60000, client_body_timeout: i64 = 60000,
    max_ranges: i64 = 2147483647, msie_padding: bool = true, recursive_error_pages: bool = false,
    reset_timedout: bool = false,
    // rewrite module (conf/http_rewrite.goose): this location's code list starts at hr_codes[rw_start] and ends
    // with HR_END; -1: none (codes are not inherited). rw_log / rw_uvw: rewrite_log, uninitialized_variable_warn.
    // is_if: the nameless configuration of an "if" block (never found by location search; parent is its location).
    rw_start: i64 = -1, rw_log: bool = false, rw_uvw: bool = true, is_if: bool = false,
    // upstream modules (conf/http_upstream.goose): proxy_* settings; px_body: client body settings (up_bodylocs), -1 default
    px: PxLoc = PxLoc {}, px_body: i64 = -1,
    mc: McLoc = McLoc {},                  // memcached_* (conf/http_upstream.goose)
    fc: FcLoc = FcLoc {},                  // fastcgi_* (conf/http_upstream.goose)
    // grpc_* (ngx_http_grpc_loc_conf_t): the proxy settings with the module's hardcoded values (HTTP/2, no response
    // buffering, trailers passed)
    gr: PxLoc = PxLoc { u: UpLoc { buffering: false, bufs_num: 0, busy_size: 0, max_temp: 0, temp_write: 0, pass_trailers: true }, http_version: 2000 },
    uw: CgLoc = CgLoc {}, sc: CgLoc = CgLoc {},   // uwsgi_*, scgi_* (conf/http_cgi.goose)
    trl_start: i64 = 0, trl_n: i64 = 0, chunked_te: bool = true,   // add_trailer (hc_addhdrs), chunked_transfer_encoding
    lr: CVal = CVal {}, lra: CVal = CVal {},       // limit_rate, limit_rate_after
    post_action: HStr = HStr {},
    rs: i64 = -1, rs_timeout: i64 = 30000,         // resolver (rs_confs, -1 none), resolver_timeout
    lmt_loc: i64 = -1, lmt_mask: i64 = 0,         // limit_except: its nameless configuration, the methods it applies to
    // content handler of the location (clcf->handler; not inherited by nested locations): HH_*
    handler: i64 = 0,
    // access phase (conf/http_access.goose): allow/deny rules hc_acrules[ac_start..], satisfy, auth_delay, auth_basic
    ac_start: i64 = 0, ac_n: i64 = 0, satisfy_any: bool = false, auth_delay: i64 = 0,
    ab_realm: CVal = CVal {}, ab_has_realm: bool = false, ab_file: CVal = CVal {}, ab_has_file: bool = false,
    // referer, browser (conf/http_misc.goose): index of the block's merged configuration, -1 none
    rf_conf: i64 = -1, br_conf: i64 = -1,
    // autoindex
    ai_on: bool = false, ai_format: i64 = 0, ai_localtime: bool = false, ai_exact: bool = true,
    // limit_conn / limit_req (conf/http_limit.goose): lz_limits[start..], log level, status, dry run
    lc_start: i64 = 0, lc_n: i64 = 0, lc_level: i64 = 4, lc_status: i64 = 503, lc_dry: bool = false,
    lr_start: i64 = 0, lr_n: i64 = 0, lr_level: i64 = 4, lr_status: i64 = 503, lr_dry: bool = false,
    // random_index, secure_link (conf/http_extra.goose)
    ri_on: bool = false,
    // mp4 (conf/http_extra.goose): mp4_buffer_size, mp4_max_buffer_size, mp4_start_key_frame
    mp4_buf: i64 = 524288, mp4_max: i64 = 10485760, mp4_skf: bool = false,
    // http_v2 (conf/http_v2.goose): http2_chunk_size
    h2_chunk: i64 = 8192,
    // dav: methods bitmask (M_PUT ...), dav_access, create_full_put_path, min_delete_depth
    dav_methods: i64 = 0, dav_access: i64 = 384, dav_full_path: bool = false, dav_min_depth: i64 = 0,
    // charset (conf/http_charset.goose): indexes in cs_names, -1 off/unset; charset_types cs_types[start..] (0: default)
    cs_var: CVal = CVal {}, cs_has_var: bool = false,
    // sub_filter (conf/http_filter.goose): pairs sb_pairs[sub_start..], once, last_modified, types (bf_types; default
    // text/html)
    sub_start: i64 = 0, sub_n: i64 = 0, sub_once: bool = true, sub_lm: bool = false,
    sub_types_set: bool = false, sub_types_start: i64 = 0, sub_types_n: i64 = 0,
    // gzip (ngx_http_gzip_filter_module) and the core gzip_* settings
    gz_on: bool = false, gz_level: i64 = 1, gz_wbits: i64 = 15, gz_memlevel: i64 = 8, gz_min: i64 = 20,
    gz_types_set: bool = false, gz_types_start: i64 = 0, gz_types_n: i64 = 0,
    gz_vary: bool = false, gz_http_version: i64 = 1001, gz_proxied: i64 = 2, gz_dis_start: i64 = 0, gz_dis_n: i64 = 0, gz_msie6: bool = false,
    cs_charset: i64 = -1, cs_source: i64 = -1, cs_override: bool = false, cs_types_start: i64 = 0, cs_types_n: i64 = 0,
    // realip: trusted addresses geo_px[rip_start..], header kind (0 unset, 1 X-Real-IP, 2 X-Forwarded-For,
    // 3 proxy_protocol, 4 the header rip_hdr in variable form), recursive search
    rip_start: i64 = 0, rip_n: i64 = 0, rip_type: i64 = 0, rip_hdr: HStr = HStr {}, rip_rec: bool = false,
    // userid: 0 off, 1 log, 2 v1, 3 on; cookie attributes as they are appended ("; domain=x", "; path=/")
    uid_enable: i64 = 0, uid_flags: i64 = 0, uid_name: HStr = HStr {}, uid_domain: HStr = HStr {}, uid_path: HStr = HStr {},
    uid_p3p: HStr = HStr {}, uid_service: i64 = -1, uid_expires: i64 = 0, uid_mark: u8 = 0,
    sl_var: CVal = CVal {}, sl_has: bool = false, sl_md5: CVal = CVal {}, sl_md5_has: bool = false, sl_secret: HStr = HStr {},
    // subrequests (conf/http_sub.goose): log_subrequest, subrequest_output_buffer_size; auth_request (uri; vars
    // sr_avars[ar_start..]); mirror (uris sr_strs[mir_start..], mirror_request_body); addition (before/after
    // uris, types bf_types[add_types_start..]; default text/html)
    log_sub: bool = false, sr_obuf: i64 = 4096,
    ar_uri: HStr = HStr {}, ar_start: i64 = 0, ar_n: i64 = 0,
    mir_start: i64 = 0, mir_n: i64 = 0, mir_body: bool = true,
    add_before: HStr = HStr {}, add_after: HStr = HStr {},
    add_types_set: bool = false, add_types_start: i64 = 0, add_types_n: i64 = 0,
    // ssi: on, silent_errors, last_modified, value_length, types (bf_types; default text/html); postpone_output
    ssi_on: bool = false, ssi_silent: bool = false, ssi_lm: bool = false, ssi_value_len: i64 = 255,
    ssi_types_set: bool = false, ssi_types_start: i64 = 0, ssi_types_n: i64 = 0,
    postpone_output: i64 = 1460,
    msie_refresh: bool = false,
    gunzip: bool = false, gzs: i64 = 0, brs: i64 = 0, // gunzip; gzip_static / brotli_static: 0 off, 1 on, 2 always
    slice: i64 = 0,                               // slice: the size, 0 off
    // compile-time fast-path flags (computed once after config merge in hc_finalize_fast)
    fast_hdr: bool = false,                       // no expires, add_header/trailer, userid, gunzip, addition, sub, charset, ssi, gzip
    fast_ret: bool = false,                       // rw_start is a single constant 200 literal return
    fast_cacheable: bool = false,                 // eligible for zero-alloc H1/H2 response memoization (hfast.goose)
    fast_dyn: bool = false,                       // eligible for zero-alloc fast-sync dynamic handler hook (hm_fast_dyn)
    fast_ret_body: HStr = HStr {},
    fast_ret_h1: HStr = HStr {},                  // "\r\nContent-Type: <default_type>\r\nContent-Length: <len>\r\n"
}
var hc_has_fast_dyn: bool = false;
let HH_EMPTY_GIF = 1;
let HH_PROXY = 2;
let HH_FLV = 3;
let HH_STUB_STATUS = 4;
let HH_MP4 = 5;
let HH_MEMCACHED = 6;
let HH_FASTCGI = 7;
let HH_GRPC = 8;
let HH_UWSGI = 9;
let HH_SCGI = 10;
var hc_locs: HLoc[>..<] = [];

// ---- servers ----
struct HSrv {
    loc: i64 = -1,              // the server-level location configuration
    name: HStr = HStr {},       // $server_name: the first server_name
    client_header_timeout: i64 = 60000,
    chb_size: i64 = 1024, large_n: i64 = 4, large_size: i64 = 8192,
    max_headers: i64 = 1000,
    merge_slashes: bool = true, ignore_invalid_headers: bool = true, underscores: bool = false,
    has_listen: bool = false, has_name: bool = false,
    node: i64 = -1,
    tls: i64 = -1,              // ngx_http_ssl_module settings (tls/tconf.goose tl_confs)
    // http_v2 (conf/http_v2.goose): http2, http2_max_concurrent_streams, http2_body_preread_size,
    // http2_streams_index_size (a mask), http2_pool_size
    h2_on: bool = false, h2_streams: i64 = 128, h2_preread: i64 = 65536, h2_index_mask: i64 = 31, h2_pool: i64 = 4096,
    // http_v3 (conf/http_v3.goose)
    h3_on: bool = true, h3_hq: bool = false, h3_streams: i64 = 128, h3_buf: i64 = 65536,
    q_retry: bool = false, q_gso: bool = false, q_cid_limit: i64 = 2, q_host_key: HStr = HStr {},
}
var hc_srvs: HSrv[>..<] = [];

// server names: kind 0 exact, 1 wildcard head (name is the ".suffix"), 2 wildcard tail (name is the "prefix."), 3 regex
struct HName { srv: i64, name: HStr, kind: i64, regex: u64, ncap: i64 }
var hc_names: HName[>..<] = [];

struct HListen { addr: u32, port: i64, srv: i64, def: bool, backlog: i64, node: i64, wildcard: bool, pp: bool = false, ssl: bool = false, h2: bool = false, quic: bool = false,
                 reuseport: bool = false, sndbuf: i64 = -1, rcvbuf: i64 = -1, bind: bool = false, v6only: bool = true, v6only_set: bool = false }
var hc_listens: HListen[>..<] = [];

// One entry per distinct address:port; names is the range of that address's virtual names in hc_anames.
struct HAddr { addr: u32, port: i64, def_srv: i64, sock: i64, an_start: i64, an_n: i64, has_regex: bool, backlog: i64,
               pp: bool = false, ssl: bool = false, h2: bool = false, quic: bool = false, reuseport: bool = false, sndbuf: i64 = -1, rcvbuf: i64 = -1,
               ssl_can_drop: bool = false, bind: bool = false, v6only: bool = true, v6only_set: bool = false }    // pp: "listen ... proxy_protocol", ssl: "listen ... ssl"; h2: "listen ... http2"; quic: "listen ... quic"
var hc_addrs: HAddr[>..<] = [];
var hc_anames: HName[>..<] = [];
// mail: MListen index of a mail{} listener; stream: SListen index of a stream{} listener (udp: a datagram socket)
struct HSock { addr: u32, port: i64, fd: i64, backlog: i64, n_addrs: i64, first_addr: i64, mail: i64 = -1, stream: i64 = -1, udp: bool = false, quic: bool = false,
               reuseport: bool = false, rp_start: i64 = 0, rp_n: i64 = 0, sndbuf: i64 = -1, rcvbuf: i64 = -1, v6only: bool = true, wildcard: bool = false }
// "listen ... reuseport" (TCP): one socket per worker in hc_rpfds[rp_start .. rp_start + rp_n] (ngx_clone_listening);
// worker k uses socket k as its HSock.fd. hc_worker_index is that k (set when the worker is forked).
var hc_rpfds: i64[>..<] = [];
var hc_worker_index: i64 = 0;
var hc_socks: HSock[>..<] = [];

// ---- logs ----
struct HFmt { name: HStr, cv: CVal, escape: i64 }      // escape: 0 default, 1 json, 2 none
var hc_fmts: HFmt[>..<] = [];
struct HLogFile { path: HStr, fd: i64, gz: i64 = 0, buf_size: i64 = 0, flush_ms: i64 = 0 }    // gz: gzip[=level], buf_size: buffer=, flush_ms: flush=
var hc_logfiles: HLogFile[>..<] = [];

// error logs: chains of (file, level); a location refers to the first entry of its chain.
struct HErrLog { path: HStr, level: i64, fd: i64, next: i64, syslog: i64 = -1 }    // syslog: peer in sl_peers
var hc_errlogs: HErrLog[>..<] = [];

var hc_prefix: u8[..4096] = [];
var hc_hostname: u8[..256] = [];
var hc_pid_path: u8[..4096] = [];
var hc_has_sent_http: bool = false;
var hc_has_ssl_vars: bool = false;

fn hc_reset() {
    hc_var_ns = 0; hc_uv_base = 0; hc_has_sent_http = false; hc_has_ssl_vars = false;
    hc_text.clear(); hc_ops.clear(); hc_cvals.clear(); hc_err.clear(); hc_warns.clear();
    hc_errpages.clear(); hc_addhdrs.clear(); hc_alogs.clear(); hc_types.clear();
    hc_locs.clear(); hc_srvs.clear(); hc_names.clear(); hc_listens.clear(); hc_addrs.clear(); hc_anames.clear();
    hc_socks.clear(); hc_rpfds.clear(); hc_fmts.clear(); hc_logfiles.clear(); hc_errlogs.clear();
    hc_unknown_var.clear(); hc_uvars.clear(); hc_xaddrs.clear();
    hc_text.push(0);   // offset 0 is never a real string
}

// Path relative to the prefix, as ngx_conf_full_name / ngx_get_full_name.
fn hc_full_name(p: const u8[:]) -> HStr {
    if p.len > 0 && p[0] == '/' { return hs_add(p); }
    let off = hc_text.len;
    hc_text.append(hc_prefix);
    hc_text.append(p);
    return HStr { off: off, len: (hc_text.len - off) };
}

// ---- IPv6 and unix-domain listen addresses ----
// The listen tables identify an address by (addr: u32, port). An IPv6 or unix address is interned here and
// represented by the surrogate addr HC_XADDR + index (240.0.0.0/4 is never a real listen address).
let HC_XADDR: u32 = 0xF0000000;
struct HXAddr { fam: i64, a6: u8[16] = [0; 16], path: HStr = HStr {} }
var hc_xaddrs: HXAddr[>..<] = [];

fn hc_xa(addr: u32) -> i64 { return if addr >= HC_XADDR { (addr - HC_XADDR) as i64 } else { -1 }; }

fn hc_is_v6(addr: u32) -> bool {
    let xi = hc_xa(addr);
    return xi >= 0 && hc_xaddrs[xi].fam == 6;
}
fn hc_is_unix(addr: u32) -> bool {
    let xi = hc_xa(addr);
    return xi >= 0 && hc_xaddrs[xi].fam == 1;
}
fn hc_is_v6_wild(addr: u32) -> bool {
    let xi = hc_xa(addr);
    if xi < 0 || hc_xaddrs[xi].fam != 6 { return false; }
    for k in 16 { if hc_xaddrs[xi].a6[k] != 0 { return false; } }
    return true;
}
fn hc_is_wild(addr: u32) -> bool { return addr == 0 || hc_is_v6_wild(addr); }

fn hc_xaddr6(a6: u8[16]) -> u32 {
    for &x, i in hc_xaddrs { if x.fam == 6 && x.a6 == a6 { return HC_XADDR + (i as u32); } }
    hc_xaddrs.push(HXAddr { fam: 6, a6: a6 });
    return HC_XADDR + ((hc_xaddrs.len - 1) as u32);
}
fn hc_xaddr_unix(path: const u8[:]) -> u32 {
    for &x, i in hc_xaddrs { if x.fam == 1 && hs(x.path) == path { return HC_XADDR + (i as u32); } }
    hc_xaddrs.push(HXAddr { fam: 1, path: hs_add(path) });
    return HC_XADDR + ((hc_xaddrs.len - 1) as u32);
}
