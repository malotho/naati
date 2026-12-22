// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Request state and the sans-I/O HTTP/1.x request parser: ngx_http_parse_request_line,
// ngx_http_parse_header_line, ngx_http_parse_complex_uri and ngx_http_validate_host, state for state.
// All offsets are relative to the first byte of the request in the connection's input.
import std;
import conf.inet;

struct Hv { off: i64 = -1, len: i64 = 0 }      // a header value in the request head; off -1: absent
struct RStr { off: i64 = 0, len: i64 = 0 }     // a string in the request arena (rq_text)

let M_UNKNOWN = 0x0001;
let M_GET = 0x0002;
let M_HEAD = 0x0004;
let M_POST = 0x0008;
let M_PUT = 0x0010;
let M_DELETE = 0x0020;
let M_MKCOL = 0x0040;
let M_COPY = 0x0080;
let M_MOVE = 0x0100;
let M_OPTIONS = 0x0200;
let M_PROPFIND = 0x0400;
let M_PROPPATCH = 0x0800;
let M_LOCK = 0x1000;
let M_UNLOCK = 0x2000;
let M_PATCH = 0x4000;
let M_TRACE = 0x8000;
let M_CONNECT = 0x10000;

let P_OK = 0;
let P_DONE = 1;            // header section complete
let P_AGAIN = -2;
let P_INVALID_METHOD = 10;
let P_INVALID_REQUEST = 11;
let P_INVALID_VERSION = 12;
let P_INVALID_09_METHOD = 13;
let P_INVALID_HEADER = 14;

struct Req {
    ch: i64 = 0,                        // r->content_handler: set by the location and by a true "if" with a handler
    // ---- parser ----
    state: i64 = 0,
    pos: i64 = 0,                 // next byte to parse
    phase: i64 = 0,               // 0 request line, 1 header lines, 2 complete
    request_start: i64 = 0, request_end: i64 = -1, method_end: i64 = -1,
    uri_start: i64 = -1, uri_end: i64 = -1, schema_start: i64 = -1, schema_end: i64 = -1,
    host_start: i64 = -1, host_end: i64 = -1, args_start: i64 = -1, uri_ext: i64 = -1, proto_start: i64 = -1,
    http_major: i64 = 0, http_minor: i64 = 0, http_version: i64 = 1000,   // ngx_http_alloc_request: HTTP/1.0 until the request line says otherwise
    method: i64 = 1,
    complex_uri: bool = false, quoted_uri: bool = false, plus_in_uri: bool = false, empty_path_in_uri: bool = false,
    hname_start: i64 = -1, hname_end: i64 = -1, hval_start: i64 = -1, hval_end: i64 = -1,
    invalid_header: bool = false,
    header_count: i64 = 0,
    headers_start: i64 = 0,       // first byte after the request line
    rh: RStr = RStr {}, rh_ok: bool = false,   // the header lines as parsed (offsets, 4 x u32 each, in the arena): hv_headers
    head_len: i64 = 0,            // bytes of request line + headers (request_length)
    // emulation of NGINX's header buffers (client_header_buffer_size, large_client_header_buffers)
    vb_start: i64 = 0, vb_cap: i64 = 0, vb_large: i64 = 0,
    // ---- request line ----
    line_len: i64 = 0,            // request line: head[request_start .. request_start + line_len]
    uri: RStr = RStr {}, args: RStr = RStr {}, exten: RStr = RStr {},
    host: RStr = RStr {}, has_host: bool = false,       // validated, lowercased host (headers_in.server)
    port: i64 = 0,
    // ---- known request headers ----
    h_host: Hv = Hv {}, h_connection: Hv = Hv {}, h_ims: Hv = Hv {}, h_ius: Hv = Hv {}, h_if_match: Hv = Hv {},
    h_inm: Hv = Hv {}, h_ua: Hv = Hv {}, h_referer: Hv = Hv {}, h_clen: Hv = Hv {}, h_crange: Hv = Hv {},
    h_ctype: Hv = Hv {}, h_range: Hv = Hv {}, h_if_range: Hv = Hv {}, h_te: Hv = Hv {}, h_expect: Hv = Hv {},
    h_via: Hv = Hv {},
    h_auth: Hv = Hv {}, h_pauth: Hv = Hv {}, h_keep_alive: Hv = Hv {},
    connection_type: i64 = 0,     // 1 close, 2 keep-alive
    msie: bool = false, msie6: bool = false, opera: bool = false, gecko: bool = false, chrome: bool = false,
    safari: bool = false, konqueror: bool = false,
    content_length_n: i64 = -1, chunked: bool = false,
    // ---- processing ----
    srv: i64 = 0, loc: i64 = 0,
    keepalive: bool = false, lingering_close: bool = false, body_aborted: bool = false, internal: bool = false,
    uri_changes: i64 = 11, err_status: i64 = 0, error_page: bool = false,
    header_only: bool = false, method_get_forced: bool = false,
    add_uri_to_alias: bool = false,
    caps: i64[20] = [0; 20], ncaps: i64 = 0, cap_text: RStr = RStr {},
    // ---- rewrite module (http/hrewrite.goose) ----
    valid_unparsed_uri: bool = true,   // false once rewrite or "set $args" changed the URI or arguments
    uvar_head: i64 = -1,               // newest "set" variable record in the request arena (hr_uvar_get)
    has_args: bool = false,            // r->args.data != NULL: "$args" is found (maybe empty) rather than "-"
    start_ms: i64 = 0, start_mono: i64 = 0,
    // ---- response ----
    status: i64 = 0,
    out_head: RStr = RStr {},     // response head (and generated body) in the arena
    head_bytes: i64 = 0,          // length of the header part of out_head
    body_bytes: i64 = 0,          // body bytes of the response (for $body_bytes_sent when complete)
    sent: i64 = 0,                // bytes written so far
    total: i64 = 0,               // bytes to write
    logged: bool = false,
    pipeline: bool = false,
    // ---- runtime (http/hproc, http/hout) ----
    conn: i64 = 0,                // slot of the connection in hn_conns
    nbusy: i64 = 0,               // large header buffers in use
    line_end: i64 = 0,            // end of the request line (request_line = [request_start, line_end))
    has_line: bool = false,       // request line parsed
    proto: RStr = RStr {},        // not used for HTTP/1.x framing; kept for $server_protocol
    h_if_unmod: Hv = Hv {}, h_cookie: Hv = Hv {}, h_upgrade: Hv = Hv {}, h_ae: Hv = Hv {},
    unparsed_start: i64 = 0, unparsed_len: i64 = 0,   // $request_uri: offsets in the input
    valid_location: bool = false, uri_changed: bool = false,
    request_complete: bool = false, discard_body: bool = false, filter_finalize: bool = false,
    expect_tested: bool = false, root_tested: bool = false, header_sent: bool = false,
    header_size: i64 = 0,

    start_sec_ms: i64 = 0,        // wall clock at request start, ms
    lingering_time: i64 = 0,      // seconds deadline for discarding/lingering (0 unset)
    // response headers (headers_out)
    o_status: i64 = 0, o_clen: i64 = -1, o_lmt: i64 = -1, o_ctype: RStr = RStr {}, o_offset: i64 = 0,
    bf_mask: i64 = 0, sb_ctx: i64 = -1,           // active body filters (http/hfilter.goose), sub_filter state
    gzip_tested: bool = false, gzip_ok: bool = false, gzip_vary: bool = false,   // ngx_http_gzip_ok result, Vary wanted
    bf_error: bool = false,                       // a body filter failed: the connection is closed (NGX_ERROR)
    gz_z: i32 = -1, gz_wbits: i64 = 15, gz_memlevel: i64 = 8, gz_crc: u32 = 0, gz_in: i64 = 0, gz_out: i64 = 0, gz_done: bool = false,
    o_etag: i64 = -1, o_lm: i64 = -1, o_loc: i64 = -1, o_cc: i64 = -1, o_exp: i64 = -1, o_ar: i64 = -1,
    o_cr: i64 = -1, o_link: i64 = -1, o_status_line: RStr = RStr {},
    allow_ranges: bool = false,
    oh_n: i64 = 0,                // response header lines: hn_oh.items[conn.oh_off ..][..oh_n]
    // chunked request body discarding
    ck_state: i64 = 0, ck_size: i64 = 0, ck_meta: i64 = 0,
    action: i64 = 0,
    hdup: i64 = 0,                // second User-Agent (1), Referer (2), Cookie (4) line seen
    chunked_hv: Hv = Hv {},       // Transfer-Encoding
    vb_used: bool = false,
    // ---- upstream modules (upstream/uengine.goose, http/hproxy.goose) ----
    disable_nm: bool = false,       // r->disable_not_modified
    chunked_out: bool = false,      // r->chunked: the response body goes out chunked
    o_server: i64 = -1, o_date: i64 = -1,   // headers_out.server / date from the upstream (the filter adds none)
    limit_rate_val: i64 = 0, limit_rate_set: bool = false, single_range: bool = false,
    method_name_get: bool = false,  // method_name is "GET" (X-Accel-Redirect)
    post_action: bool = false,
    expect_trailers: bool = false, trl_at: i64 = -1,   // r->expect_trailers; r.oh entries from trl_at are trailers
    up_trl: RStr = RStr { off: 0, len: 0 },   // proxy_pass_trailers: the upstream trailer lines ("name: value\r\n")
    lra_val: i64 = 0, lra_set: bool = false,       // r->limit_rate_after
    // ---- access phase and delays (http/hproc.goose, http/haccess.goose) ----
    access_code: i64 = 0,         // "satisfy any": the refusal kept until the post-access phase
    o_wwwa: i64 = -1,             // WWW-Authenticate in oh
    wake_ms: i64 = 0,             // with RC_AGAIN: the request sleeps this long, then continues as wake_kind says
    wake_kind: i64 = 0,           // 1: finalize with 401 (auth_delay); 2: run the phases again from pre-access
    lr_status: i64 = 0, lc_status: i64 = 0,   // r->main->limit_req_status / limit_conn_status (0: the handler has not run)
    o_charset: RStr = RStr {}, cs_tab: i64 = -1,       // response charset; recoding table (http/hcharset.goose)
    o_xcharset: RStr = RStr {},                        // X-Accel-Charset of an upstream (headers_out.override_charset)
    uid_done: bool = false, uid_reset: bool = false, uid_got: u8[16] = [0; 16], uid_set: u8[16] = [0; 16], uid_cookie: RStr = RStr {},
    rip_set: bool = false, rip: GAddr = GAddr {},      // realip: the client address in effect for this request
    sl_exp: RStr = RStr {}, sl_exp_set: bool = false,   // $secure_link_expires (set when $secure_link is computed)
    lc_head: i64 = -1,            // limit_conn records this request holds: a chain in the arena (http/hlimit.goose)
    // ---- subrequests (http/hsub.goose, http/hsubmods.goose) ----
    sr: i64 = -1,                 // this request's record in sr_pool when it is a subrequest; -1 the main request
    acc_h: i64 = 0,               // the access phase handler to resume at (a handler waited for a subrequest)
    ar_state: i64 = 0, ar_sr: i64 = -1,   // auth_request: 1 waiting for the subrequest ar_sr, 2 done
    mir_state: i64 = 0,           // mirror: 1 reading the request body, 2 mirrors created
    add_state: i64 = 0,           // addition: 1 active (header filter), 2 before body sent
    sr_out: bool = false,         // (main) the body goes through the postpone filter (sr_bf_body)
    ssi_ctx: i64 = -1, ssi_m: i64 = -1,   // SSI: this request's context; (main) the main context (http/hssi.goose)
    rid_set: bool = false, rid_a: u64 = 0, rid_b: u64 = 0,   // $request_id (cached; subrequests use the main request's)
    gu_z: i32 = -1, gu_end: bool = false, gu_done: bool = false, gu_in_bytes: i64 = 0, gu_out_bytes: i64 = 0,   // gunzip: inflate stream, member end, body end, bomb bounds
    // slice (http/hsubmods.goose): the main request holds the context; sl_sub marks a slice subrequest
    sl_on: bool = false, sl_start: i64 = 0, sl_end: i64 = 0, sl_complete: i64 = 0, sl_coff: i64 = 0, sl_active: bool = false,
    sl_last: bool = false, sl_sr: i64 = -1, sl_etag: RStr = RStr {}, sl_has_etag: bool = false, sl_range: RStr = RStr {},
    sl_sub: bool = false,
    rb_pos: i64 = 0, rb_start: i64 = 0, rb_end: i64 = 0, rb_done: bool = false,   // the range body filter of a streamed body
    ext_mask: u32 = 0,
}

// A response header line (ngx_table_elt_t of headers_out); on false is a cleared entry (hash 0).
struct OHdr { key: RStr = RStr {}, val: RStr = RStr {}, on: bool = false }

// ---- character classes ----
const HP_USUAL: u32[8] = [
    0x00000000, 0x7fff37d6, 0xffffffff, 0x7fffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
];
inline fn hp_usual(ch: u8) -> bool { return (HP_USUAL[ch >> 5] & ((1 as u32) << (ch & 0x1f))) != 0; }

let SW_START = 0;
let SW_METHOD = 1;
let SW_SPACES_BEFORE_URI = 2;
let SW_SCHEMA = 3;
let SW_SCHEMA_SLASH = 4;
let SW_SCHEMA_SLASH_SLASH = 5;
let SW_SPACES_BEFORE_HOST = 6;
let SW_HOST_START = 7;
let SW_HOST = 8;
let SW_HOST_END = 9;
let SW_HOST_IP_LITERAL = 10;
let SW_PORT = 11;
let SW_AFTER_SLASH_IN_URI = 12;
let SW_CHECK_URI = 13;
let SW_URI = 14;
let SW_HTTP_09 = 15;
let SW_HTTP_H = 16;
let SW_HTTP_HT = 17;
let SW_HTTP_HTT = 18;
let SW_HTTP_HTTP = 19;
let SW_FIRST_MAJOR_DIGIT = 20;
let SW_MAJOR_DIGIT = 21;
let SW_FIRST_MINOR_DIGIT = 22;
let SW_MINOR_DIGIT = 23;
let SW_SPACES_AFTER_DIGIT = 24;
let SW_ALMOST_DONE = 25;
let SW_ASTERISK = 26;

fn hp_method(m: const u8[:]) -> i64 {
    if m == "GET" { return M_GET; }
    if m == "HEAD" { return M_HEAD; }
    if m == "POST" { return M_POST; }
    if m == "PUT" { return M_PUT; }
    if m == "DELETE" { return M_DELETE; }
    if m == "OPTIONS" { return M_OPTIONS; }
    if m == "PATCH" { return M_PATCH; }
    if m == "TRACE" { return M_TRACE; }
    if m == "CONNECT" { return M_CONNECT; }
    if m == "COPY" { return M_COPY; }
    if m == "MOVE" { return M_MOVE; }
    if m == "LOCK" { return M_LOCK; }
    if m == "MKCOL" { return M_MKCOL; }
    if m == "UNLOCK" { return M_UNLOCK; }
    if m == "PROPFIND" { return M_PROPFIND; }
    if m == "PROPPATCH" { return M_PROPPATCH; }
    return M_UNKNOWN;
}

// Parses b[r.pos..]; returns P_OK when the request line is complete (r.pos after its LF), P_AGAIN when more
// bytes are needed, or a P_INVALID_* code.
checkfree fn hp_request_line(r: Req&, b: const u8[:]) -> i64 {
    var state = r.state;
    var p = r.pos;
    if p < 0 { return P_INVALID_REQUEST; }
    var done = false;
    while p < b.len {
        // fast paths: runs of ordinary URI bytes, SW_URI runs (including '%' and '?'), and the usual protocol tail
        if state == SW_CHECK_URI {
            while p < b.len && hp_usual(b[p]) { p++; }
            if p >= b.len { break; }
        } else if state == SW_URI {
            while p < b.len {
                let u = b[p];
                if u > 0x20 && u != '#' && u != 0x7f { p++; continue; }
                break;
            }
            if p >= b.len { break; }
        } else if state == SW_HTTP_09 && r.method != M_CONNECT && p + 10 <= b.len && b[p] == 'H'
                  && (b[p..p + 10] == "HTTP/1.1\r\n" || b[p..p + 10] == "HTTP/1.0\r\n") {
            r.proto_start = p;
            r.http_major = 1;
            r.http_minor = (b[p + 7] - '0') as i64;
            r.request_end = p + 8;
            p += 9;
            done = true;
            break;
        }
        let ch = b[p];
        var s = state;
        // fall-through chain: spaces_before_host -> host_start -> host -> host_end
        if s == SW_SPACES_BEFORE_HOST {
            if ch == ' ' { p++; continue; }
            s = SW_HOST_START;
        }
        if s == SW_HOST_START {
            r.host_start = p;
            if ch == '[' { state = SW_HOST_IP_LITERAL; p++; continue; }
            state = SW_HOST;
            s = SW_HOST;
        }
        if s == SW_HOST {
            let c = ch | 0x20;
            if (c >= 'a' && c <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' { p++; continue; }
            s = SW_HOST_END;
        }
        match s {
            SW_CHECK_URI => {
                if hp_usual(ch) { p++; continue; }
                if ch == '/' { r.uri_ext = -1; state = SW_AFTER_SLASH_IN_URI; }
                else if ch == '.' { r.uri_ext = p + 1; }
                else if ch == ' ' { r.uri_end = p; state = SW_HTTP_09; }
                else if ch == 13 { r.uri_end = p; r.http_minor = 9; state = SW_ALMOST_DONE; }
                else if ch == 10 { r.uri_end = p; r.http_minor = 9; done = true; break; }
                else if ch == '%' { r.quoted_uri = true; state = SW_URI; }
                else if ch == '?' { r.args_start = p + 1; state = SW_URI; }
                else if ch == '#' { r.complex_uri = true; state = SW_URI; }
                else if ch == '+' { r.plus_in_uri = true; }
                else if ch < 0x20 || ch == 0x7f { r.state = state; r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_URI => {
                if hp_usual(ch) { p++; continue; }
                if ch == ' ' { r.uri_end = p; state = SW_HTTP_09; }
                else if ch == 13 { r.uri_end = p; r.http_minor = 9; state = SW_ALMOST_DONE; }
                else if ch == 10 { r.uri_end = p; r.http_minor = 9; done = true; break; }
                else if ch == '#' { r.complex_uri = true; }
                else if ch < 0x20 || ch == 0x7f { r.state = state; r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_START => {
                r.request_start = p;
                if ch == 13 || ch == 10 { p++; continue; }
                if (ch < 'A' || ch > 'Z') && ch != '_' && ch != '-' { r.pos = p; return P_INVALID_METHOD; }
                state = SW_METHOD;
            },
            SW_METHOD => {
                if ch == ' ' {
                    r.method_end = p - 1;
                    state = SW_SPACES_BEFORE_URI;
                    let ms = r.request_start;
                    if ms < 0 || ms > p { r.pos = p; return P_INVALID_METHOD; }
                    r.method = hp_method(b[ms..p]);
                    if r.method == M_CONNECT { state = SW_SPACES_BEFORE_HOST; }
                } else if (ch < 'A' || ch > 'Z') && ch != '_' && ch != '-' { r.pos = p; return P_INVALID_METHOD; }
            },
            SW_SPACES_BEFORE_URI => {
                let c = ch | 0x20;
                if ch == '/' { r.uri_start = p; state = SW_AFTER_SLASH_IN_URI; }
                else if ch == '*' && r.method == M_OPTIONS { r.uri_start = p; r.uri_end = p + 1; state = SW_ASTERISK; }
                else if c >= 'a' && c <= 'z' { r.schema_start = p; state = SW_SCHEMA; }
                else if ch != ' ' { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_ASTERISK => {
                if ch == ' ' { state = SW_HTTP_09; }
                else { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_SCHEMA => {
                let c = ch | 0x20;
                if (c >= 'a' && c <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.' { }
                else if ch == ':' { r.schema_end = p; state = SW_SCHEMA_SLASH; }
                else { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_SCHEMA_SLASH => {
                if ch == '/' { state = SW_SCHEMA_SLASH_SLASH; } else { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_SCHEMA_SLASH_SLASH => {
                if ch == '/' { state = SW_HOST_START; } else { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_HOST_END => {
                if ch == ':' { state = SW_PORT; }
                else {
                    r.host_end = p;
                    if r.method == M_CONNECT { r.pos = p; return P_INVALID_REQUEST; }
                    if ch == '/' { r.uri_start = p; state = SW_AFTER_SLASH_IN_URI; }
                    else if ch == '?' { r.uri_start = p; r.args_start = p + 1; r.empty_path_in_uri = true; state = SW_URI; }
                    else if ch == ' ' { r.uri_start = r.schema_end + 1; r.uri_end = r.schema_end + 2; state = SW_HTTP_09; }
                    else { r.pos = p; return P_INVALID_REQUEST; }
                }
            },
            SW_HOST_IP_LITERAL => {
                let c = ch | 0x20;
                if (ch >= '0' && ch <= '9') || (c >= 'a' && c <= 'z') || ch == ':' { }
                else if ch == ']' { state = SW_HOST_END; }
                else if ch == '-' || ch == '.' || ch == '_' || ch == '~' || ch == '!' || ch == '$' || ch == '&' || ch == 39
                    || ch == '(' || ch == ')' || ch == '*' || ch == '+' || ch == ',' || ch == ';' || ch == '=' { }
                else { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_PORT => {
                if ch >= '0' && ch <= '9' { }
                else {
                    r.host_end = p;
                    if r.method == M_CONNECT {
                        if ch == ' ' { state = SW_HTTP_09; } else { r.pos = p; return P_INVALID_REQUEST; }
                    }
                    else if ch == '/' { r.uri_start = p; state = SW_AFTER_SLASH_IN_URI; }
                    else if ch == '?' { r.uri_start = p; r.args_start = p + 1; r.empty_path_in_uri = true; state = SW_URI; }
                    else if ch == ' ' { r.uri_start = r.schema_end + 1; r.uri_end = r.schema_end + 2; state = SW_HTTP_09; }
                    else { r.pos = p; return P_INVALID_REQUEST; }
                }
            },
            SW_AFTER_SLASH_IN_URI => {
                if hp_usual(ch) { state = SW_CHECK_URI; }
                else if ch == ' ' { r.uri_end = p; state = SW_HTTP_09; }
                else if ch == 13 { r.uri_end = p; r.http_minor = 9; state = SW_ALMOST_DONE; }
                else if ch == 10 { r.uri_end = p; r.http_minor = 9; done = true; break; }
                else if ch == '.' { r.complex_uri = true; state = SW_URI; }
                else if ch == '%' { r.quoted_uri = true; state = SW_URI; }
                else if ch == '/' { r.complex_uri = true; state = SW_URI; }
                else if ch == '?' { r.args_start = p + 1; state = SW_URI; }
                else if ch == '#' { r.complex_uri = true; state = SW_URI; }
                else if ch == '+' { r.plus_in_uri = true; }
                else if ch < 0x20 || ch == 0x7f { r.pos = p; return P_INVALID_REQUEST; }
                else { state = SW_CHECK_URI; }
            },
            SW_HTTP_09 => {
                if ch == ' ' { }
                else if ch == 13 { r.http_minor = 9; state = SW_ALMOST_DONE; }
                else if ch == 10 { r.http_minor = 9; done = true; break; }
                else if ch == 'H' { r.proto_start = p; state = SW_HTTP_H; }
                else { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_HTTP_H => { if ch == 'T' { state = SW_HTTP_HT; } else { r.pos = p; return P_INVALID_REQUEST; } },
            SW_HTTP_HT => { if ch == 'T' { state = SW_HTTP_HTT; } else { r.pos = p; return P_INVALID_REQUEST; } },
            SW_HTTP_HTT => { if ch == 'P' { state = SW_HTTP_HTTP; } else { r.pos = p; return P_INVALID_REQUEST; } },
            SW_HTTP_HTTP => {
                if ch == '/' {
                    if r.method == M_CONNECT { r.uri_start = p; r.uri_end = p + 1; }
                    state = SW_FIRST_MAJOR_DIGIT;
                } else { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_FIRST_MAJOR_DIGIT => {
                if ch < '1' || ch > '9' { r.pos = p; return P_INVALID_REQUEST; }
                r.http_major = ch - '0';
                if r.http_major > 1 { r.pos = p; return P_INVALID_VERSION; }
                state = SW_MAJOR_DIGIT;
            },
            SW_MAJOR_DIGIT => {
                if ch == '.' { state = SW_FIRST_MINOR_DIGIT; }
                else {
                    if ch < '0' || ch > '9' { r.pos = p; return P_INVALID_REQUEST; }
                    r.http_major = r.http_major * 10 + (ch - '0');
                    if r.http_major > 1 { r.pos = p; return P_INVALID_VERSION; }
                }
            },
            SW_FIRST_MINOR_DIGIT => {
                if ch < '0' || ch > '9' { r.pos = p; return P_INVALID_REQUEST; }
                r.http_minor = ch - '0';
                state = SW_MINOR_DIGIT;
            },
            SW_MINOR_DIGIT => {
                if ch == 13 { state = SW_ALMOST_DONE; }
                else if ch == 10 { done = true; break; }
                else if ch == ' ' { state = SW_SPACES_AFTER_DIGIT; }
                else {
                    if ch < '0' || ch > '9' { r.pos = p; return P_INVALID_REQUEST; }
                    if r.http_minor > 99 { r.pos = p; return P_INVALID_REQUEST; }
                    r.http_minor = r.http_minor * 10 + (ch - '0');
                }
            },
            SW_SPACES_AFTER_DIGIT => {
                if ch == ' ' { }
                else if ch == 13 { state = SW_ALMOST_DONE; }
                else if ch == 10 { done = true; break; }
                else { r.pos = p; return P_INVALID_REQUEST; }
            },
            SW_ALMOST_DONE => {
                r.request_end = p - 1;
                if ch == 10 { done = true; break; }
                r.pos = p;
                return P_INVALID_REQUEST;
            },
            _ => { r.pos = p; return P_INVALID_REQUEST; },
        }
        p++;
    }
    if !done {
        r.pos = p;
        r.state = state;
        return P_AGAIN;
    }
    r.pos = p + 1;
    if r.request_end < 0 { r.request_end = p; }
    r.http_version = r.http_major * 1000 + r.http_minor;
    r.state = SW_START;
    if r.http_version == 9 && r.method != M_GET { return P_INVALID_09_METHOD; }
    return P_OK;
}

let HS_START = 0;
let HS_NAME = 1;
let HS_SPACE_BEFORE_VALUE = 2;
let HS_VALUE = 3;
let HS_SPACE_AFTER_VALUE = 4;
let HS_ALMOST_DONE = 6;
let HS_HEADER_ALMOST_DONE = 7;

inline fn hp_name_char(ch: u8) -> bool {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-';
}

inline fn hp_bad_val_char(ch: u8) -> bool {
    return (ch < 0x20 && ch != 9 && ch != 10 && ch != 13) || ch == 0x7f;
}

// One header line of b[r.pos..]: P_OK (a line: name hname_start..hname_end, value hval_start..hval_end),
// P_DONE (end of headers), P_AGAIN, or P_INVALID_HEADER (hval_end is the offending byte).
checkfree fn hp_header_line(r: Req&, b: const u8[:], allow_underscores: bool) -> i64 {
    var state = r.state;
    var p = r.pos;
    if p < 0 { return P_INVALID_HEADER; }
    var rc = P_AGAIN;
    while p < b.len {
        // fast paths: runs of name characters and of value bytes
        if state == HS_VALUE {
            while p < b.len {
                let v = b[p];
                if v > 32 && v != 0x7f { p++; continue; }
                if v == 32 {
                    // spaces inside the value: skip the run and stay in HS_VALUE when a value byte follows;
                    // spaces before CR, LF, CTL or buffer end transition to HS_SPACE_AFTER_VALUE with hval_end saved
                    r.hval_end = p;
                    p++;
                    while p < b.len && b[p] == 32 { p++; }
                    if p >= b.len { state = HS_SPACE_AFTER_VALUE; break; }
                    let w = b[p];
                    if (w > 32 && w != 0x7f) || w == 9 { p++; continue; }
                    state = HS_SPACE_AFTER_VALUE;
                    break;
                }
                if v == 9 { p++; continue; }
                break;
            }
            if p >= b.len { break; }
        } else if state == HS_NAME {
            while p < b.len && hp_name_char(b[p]) { p++; }
            if p >= b.len { break; }
        }
        let ch = b[p];
        match state {
            HS_VALUE => {
                if ch == ' ' { r.hval_end = p; state = HS_SPACE_AFTER_VALUE; }
                else if ch == 13 { r.hval_end = p; state = HS_ALMOST_DONE; }
                else if ch == 10 { r.hval_end = p; rc = P_OK; break; }
                else if hp_bad_val_char(ch) { r.hval_end = p; r.pos = p; return P_INVALID_HEADER; }
            },
            HS_NAME => {
                if hp_name_char(ch) { }
                else if ch == '_' { if !allow_underscores { r.invalid_header = true; } }
                else if ch == ':' { r.hname_end = p; state = HS_SPACE_BEFORE_VALUE; }
                else if ch == 13 || ch == 10 { r.hval_end = p; r.pos = p; return P_INVALID_HEADER; }
                else if ch <= 0x20 || ch == 0x7f { r.hval_end = p; r.pos = p; return P_INVALID_HEADER; }
                else { r.invalid_header = true; }
            },
            HS_START => {
                r.hname_start = p;
                r.invalid_header = false;
                if ch == 13 { r.hval_end = p; state = HS_HEADER_ALMOST_DONE; }
                else if ch == 10 { r.hval_end = p; rc = P_DONE; break; }
                else {
                    state = HS_NAME;
                    if hp_name_char(ch) { }
                    else if ch == '_' { if !allow_underscores { r.invalid_header = true; } }
                    else if ch <= 0x20 || ch == 0x7f || ch == ':' { r.hval_end = p; r.pos = p; return P_INVALID_HEADER; }
                    else { r.invalid_header = true; }
                }
            },
            HS_SPACE_BEFORE_VALUE => {
                if ch == ' ' { }
                else if ch == 13 { r.hval_start = p; r.hval_end = p; state = HS_ALMOST_DONE; }
                else if ch == 10 { r.hval_start = p; r.hval_end = p; rc = P_OK; break; }
                else if hp_bad_val_char(ch) { r.hval_end = p; r.pos = p; return P_INVALID_HEADER; }
                else { r.hval_start = p; state = HS_VALUE; }
            },
            HS_SPACE_AFTER_VALUE => {
                if ch == ' ' { }
                else if ch == 13 { state = HS_ALMOST_DONE; }
                else if ch == 10 { rc = P_OK; break; }
                else if hp_bad_val_char(ch) { r.hval_end = p; r.pos = p; return P_INVALID_HEADER; }
                else { state = HS_VALUE; }
            },
            HS_ALMOST_DONE => {
                if ch == 10 { rc = P_OK; break; }
                else if ch == 13 { }
                else { r.pos = p; return P_INVALID_HEADER; }
            },
            HS_HEADER_ALMOST_DONE => {
                if ch == 10 { rc = P_DONE; break; }
                r.pos = p;
                return P_INVALID_HEADER;
            },
            _ => { r.pos = p; return P_INVALID_HEADER; },
        }
        p++;
    }
    if rc == P_AGAIN {
        r.pos = p;
        r.state = state;
        return P_AGAIN;
    }
    r.pos = p + 1;
    r.state = HS_START;
    return rc;
}

checkfree inline fn hp_hex_val(ch: u8) -> i64 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    let c = ch | 0x20;
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    return -1;
}

// ngx_http_parse_complex_uri: decodes and normalises b[r.uri_start..r.uri_end] into out. Sets r.args_start
// and ext_off (offset in out of the extension, -1 if none). args_end is where the arguments stop ('#').
checkfree fn hp_complex_uri(r: Req&, b: const u8[:], merge_slashes: bool, out: u8[>..<]&, ext_off: i64&, args_end: i64&) -> bool {
    let base = out.len;
    var state = 0;          // 0 usual, 1 slash, 2 dot, 3 dot_dot, 4 quoted, 5 quoted_second
    var quoted_state = 0;
    var decoded: u8 = 0;
    var p = r.uri_start;
    let uri_end = r.uri_end;
    if p < 0 || uri_end > b.len || p >= uri_end { return false; }
    ext_off = -1;
    r.args_start = -1;
    args_end = uri_end;
    if r.empty_path_in_uri { out.push('/'); }
    var ch = b[p];
    p++;
    var in_args = false;
    var finished = false;
    while p <= uri_end {
        if state == 0 {
            if hp_usual(ch) {
                out.push(ch);
                if p == uri_end { break; }
                ch = b[p]; p++; continue;
            }
            if ch == '%' && p + 2 <= uri_end {
                // Fast path: decode a percent-encoded usual byte directly in state 0 (equivalent to 4->5->0).
                let hi = hp_hex_val(b[p]);
                let lo = hp_hex_val(b[p + 1]);
                if hi >= 0 && lo >= 0 {
                    let d = ((hi << 4) | lo) as! u8;
                    if hp_usual(d) {
                        r.quoted_uri = true;
                        out.push(d);
                        p += 2;
                        if p == uri_end { break; }
                        ch = b[p]; p++; continue;
                    }
                }
            }
            if ch == '/' { ext_off = -1; state = 1; out.push(ch); }
            else if ch == '%' { quoted_state = state; state = 4; }
            else if ch == '?' { r.args_start = p; in_args = true; break; }
            else if ch == '#' { finished = true; break; }
            else if ch == '.' { ext_off = out.len + 1 - base; out.push(ch); }
            else { if ch == '+' { r.plus_in_uri = true; } out.push(ch); }
            if p == uri_end { break; }
            ch = b[p]; p++;
        } else if state == 1 {
            if hp_usual(ch) {
                state = 0; out.push(ch);
                if p == uri_end { break; }
                ch = b[p]; p++; continue;
            }
            if ch == '/' { if !merge_slashes { out.push(ch); } }
            else if ch == '.' { state = 2; out.push(ch); }
            else if ch == '%' { quoted_state = state; state = 4; }
            else if ch == '?' { r.args_start = p; in_args = true; break; }
            else if ch == '#' { finished = true; break; }
            else { if ch == '+' { r.plus_in_uri = true; } state = 0; out.push(ch); }
            if p == uri_end { break; }
            ch = b[p]; p++;
        } else if state == 2 {
            if hp_usual(ch) {
                state = 0; out.push(ch);
                if p == uri_end { break; }
                ch = b[p]; p++; continue;
            }
            if ch == '/' { state = 1; out.pop(); }
            else if ch == '.' { state = 3; out.push(ch); }
            else if ch == '%' { quoted_state = state; state = 4; }
            else if ch == '?' { out.pop(); r.args_start = p; in_args = true; break; }
            else if ch == '#' { out.pop(); finished = true; break; }
            else { if ch == '+' { r.plus_in_uri = true; } state = 0; out.push(ch); }
            if p == uri_end { break; }
            ch = b[p]; p++;
        } else if state == 3 {
            if hp_usual(ch) {
                state = 0; out.push(ch);
                if p == uri_end { break; }
                ch = b[p]; p++; continue;
            }
            if ch == '/' || ch == '?' || ch == '#' {
                if !hp_up_dir(out, base) { return false; }
                if ch == '?' { r.args_start = p; in_args = true; break; }
                if ch == '#' { finished = true; break; }
                state = 1;
            }
            else if ch == '%' { quoted_state = state; state = 4; }
            else { if ch == '+' { r.plus_in_uri = true; } state = 0; out.push(ch); }
            if p == uri_end { break; }
            ch = b[p]; p++;
        } else if state == 4 {
            r.quoted_uri = true;
            let c = ch | 0x20;
            if ch >= '0' && ch <= '9' { decoded = ch - '0'; state = 5; if p == uri_end { break; } ch = b[p]; p++; }
            else if c >= 'a' && c <= 'f' { decoded = c - 'a' + 10; state = 5; if p == uri_end { break; } ch = b[p]; p++; }
            else { return false; }
        } else {
            let c = ch | 0x20;
            if ch >= '0' && ch <= '9' {
                ch = (decoded << 4) + (ch - '0');
                if ch == '%' || ch == '#' { state = 0; out.push(ch); if p == uri_end { break; } ch = b[p]; p++; }
                else if ch == 0 { return false; }
                else { state = quoted_state; }
            } else if c >= 'a' && c <= 'f' {
                ch = (decoded << 4) + (c - 'a') + 10;
                if ch == '?' { state = 0; out.push(ch); if p == uri_end { break; } ch = b[p]; p++; }
                else { if ch == '+' { r.plus_in_uri = true; } state = quoted_state; }
            } else { return false; }
        }
    }
    if in_args {
        var q = p;
        while q < uri_end {
            if b[q] == '#' { args_end = q; break; }
            q++;
        }
        return true;
    }
    if finished { return true; }
    if state == 4 || state == 5 { return false; }
    if state == 2 { out.pop(); }
    else if state == 3 { if !hp_up_dir(out, base) { return false; } }
    return true;
}

// "u -= 4; scan back to the previous '/'" of the dot_dot state: removes "/seg/.." keeping the slash before seg.
checkfree fn hp_up_dir(out: u8[>..<]&, base: i64) -> bool {
    var u = out.len - 4;
    loop {
        if u < 0 || u < base || u >= out.len { return false; }
        if out[u] == '/' { u++; break; }
        u--;
    }
    out.resize(u, 0);
    return true;
}

// ngx_http_validate_host: 0 ok (host_len, port set), -1 invalid. The caller lowercases.
checkfree fn hp_validate_host(h: const u8[:], host_len: i64&, port: i64&) -> bool {
    var dot_pos = h.len;
    host_len = h.len;
    port = 0;
    var state = 0;   // 0 start, 1 host, 2 ip literal, 3 host end, 4 port
    for ch, i in h {
        if state == 0 {
            if ch == '[' { state = 2; continue; }
            state = 1;
        }
        if state == 1 {
            if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') { continue; }
            if ch == ':' { host_len = i; state = 4; }
            else if ch == '-' { }
            else if ch == '.' { if dot_pos == i - 1 { return false; } dot_pos = i; }
            else if ch == '_' || ch == '~' || ch == '!' || ch == '$' || ch == '&' || ch == 39 || ch == '(' || ch == ')'
                || ch == '*' || ch == '+' || ch == ',' || ch == ';' || ch == '=' || ch == '%' { }
            else { return false; }
        } else if state == 2 {
            if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') { continue; }
            if ch == ':' { }
            else if ch == ']' { host_len = i + 1; state = 3; }
            else if ch == '-' { }
            else if ch == '.' { if dot_pos == i - 1 { return false; } dot_pos = i; }
            else if ch == '_' || ch == '~' || ch == '!' || ch == '$' || ch == '&' || ch == 39 || ch == '(' || ch == ')'
                || ch == '*' || ch == '+' || ch == ',' || ch == ';' || ch == '=' { }
            else { return false; }
        } else if state == 3 {
            if ch == ':' { state = 4; } else { return false; }
        } else {
            if ch >= '0' && ch <= '9' {
                if port >= 6553 && (port > 6553 || (ch - '0') > 5) { return false; }
                port = port * 10 + (ch - '0');
            } else { return false; }
        }
    }
    if state == 2 { return false; }
    if dot_pos == host_len - 1 { host_len--; }
    if host_len == 0 { return false; }
    return true;
}

inline fn hp_lower(c: u8) -> u8 { if c >= 'A' && c <= 'Z' { c + 32 } else { c } }

// case-insensitive equality with a lowercase literal
checkfree inline fn hp_ieq(a: const u8[:], lit: const u8[:]) -> bool {
    if a.len != lit.len { return false; }
    for c, i in a { if hp_lower(c) != lit[i] { return false; } }
    return true;
}

// ngx_strcasestrn / ngx_strstrn equivalents
checkfree fn hp_ifind(s: const u8[:], lit: const u8[:]) -> i64 {
    if lit.len == 0 || s.len < lit.len { return -1; }
    let lim = s.len - lit.len + 1;
    for i in lim {
        let e = i + lit.len;
        if e > s.len { break; }
        if hp_ieq(s[i..e], lit) { return i; }
    }
    return -1;
}
