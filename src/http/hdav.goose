// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_dav_module: PUT, DELETE, MKCOL, COPY and MOVE on files under the location's root.
// PUT reads the request body through the upstream engine's body reader (UpCtx.module UM_DAV), writes it
// to a temporary file and renames it into place (dav_put_finish).
import std;
import core.sys;
import http.hsys;
import http.hreq;
import http.htime;
import http.hstate;
import http.hvar;
import http.hlog;
import http.hout;
import http.hproc;
import http.hfile;
import http.hautoindex;
import upstream.uengine;
import conf.http_conf;

extern fn hio_rename(from: const u8[:], to: const u8[:]) -> i32;
extern fn hio_rmdir(path: const u8[:]) -> i32;
extern fn hio_chmod(path: const u8[:], mode: i32) -> i32;
extern fn hio_mkdir(path: const u8[:], mode: i32) -> i32;
extern fn hio_set_mtime(path: const u8[:], mtime: i64) -> i32;
extern fn hio_open_write(path: const u8[:], mode: i32) -> i32;
extern fn hio_pwrite(fd: i32, a: const u8[:], off: i64) -> i64;

let DAV_INFINITY: i64 = -1;
let DAV_INVALID: i64 = -2;

fn dav_dir_access(a: i64) -> i64 { return a | ((a & 292) >> 2); }

// ngx_http_dav_error: logs "<call>() "<path>" failed" and maps errno to a status.
fn dav_error(r: Req&, err: i64, not_found: i64, call: const u8[:], path: const u8[:]) -> i64 {
    var level = 3;
    var rc: i64 = 500;
    if err == 2 || err == 20 || err == 36 { level = 4; rc = not_found; }
    else if err == 13 || err == 1 { level = 4; rc = 403; }
    else if err == 17 { level = 4; rc = 405; }
    else if err == 28 { rc = 507; }
    hl_req_error(r, level, err, str(call, " \"", path, "\" failed"));
    return rc;
}

fn dav_stat0() -> FileStat { return FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 }; }

fn dav_header(r: Req&, name: const u8[:], out: u8[>..<]&) -> bool { return hv_http(r, name, out); }

// ngx_http_dav_depth
fn dav_depth(r: Req&, dflt: i64) -> i64 {
    var d: u8[>..<] = [];
    if !dav_header(r, "depth", d) { return dflt; }
    if d.len == 1 && d[0] == '0' { return 0; }
    if d.len == 1 && d[0] == '1' { return 1; }
    if d[..] == "infinity" { return DAV_INFINITY; }
    hl_req_error(r, 4, -1, str("client sent invalid \"Depth\" header: \"", d, "\""));
    return DAV_INVALID;
}

// ngx_http_dav_location: Location is the request URI (escaped).
fn dav_location(r: Req&) {
    var loc: u8[>..<] = [];
    var uri: u8[>..<] = [];
    uri.append(rq_s(r, r.uri));
    hx_escape_uri(loc, uri);
    if r.o_loc >= 0 { oh_off(r, r.o_loc); }
    r.o_loc = oh_push(r, "Location", loc);
}

// ngx_create_full_path: the directories above path. 0 or errno.
fn dav_create_full_path(path: const u8[:], access: i64) -> i64 {
    var p = 1;
    while p < path.len {
        if path[p] == '/' {
            let rc = hio_mkdir(path[..p], access as i32);
            if rc != 0 && -rc != 17 { return -(rc as i64); }
        }
        p++;
    }
    return 0;
}

var dav_tmp_seq: i64 = 0;

// ngx_ext_rename_file: false when the rename failed (logged).
fn dav_ext_rename(r: Req&, src: const u8[:], to: const u8[:], access: i64, path_access: i64, mtime: i64, create_path: bool,
                  delete_file: bool) -> bool {
    var failed = false;
    if access != 0 && hio_chmod(src, access as i32) != 0 {
        hl_req_error(r, 3, -1, str("chmod() \"", src, "\" failed"));
        failed = true;
    }
    if !failed {
        if mtime != -1 { hio_set_mtime(src, mtime); }
        var rc = hio_rename(src, to);
        if rc == 0 { return true; }
        var mk_failed = false;
        if -rc == 2 && create_path {
            let e = dav_create_full_path(to, dav_dir_access(path_access));
            if e != 0 {
                hl_req_error(r, 3, e, str("mkdir() \"", to, "\" failed"));
                mk_failed = true;
            } else {
                rc = hio_rename(src, to);
                if rc == 0 { return true; }
            }
        }
        if -rc == 18 && !mk_failed {
            // another file system (EXDEV): copy beside the target with O_CREAT|O_EXCL, rename into place, remove source
            var st = dav_stat0();
            if io_stat(src, st) == 0 {
                let cmode = if access != 0 { access } else { 420 };
                let cmtime = if mtime != -1 { mtime } else { div_euclid(st.mtime_ns, 1000000000) };
                for _ in 16 {
                    var name: u8[>..<] = [];
                    dav_tmp_seq++;
                    name.append(to);
                    name.push('.');
                    format_int(name, (proc_getpid() * 1000000 + dav_tmp_seq) % 10000000000, 10, 10, '0');
                    let crc = dav_copy_file_rc(r, src, name, cmode, cmtime, true);
                    if crc == 17 { continue; }
                    if crc != 0 { break; }
                    let r2 = hio_rename(name, to);
                    if r2 == 0 {
                        let d = hio_unlink(src);
                        if d != 0 { hl_req_error(r, 3, -(d as i64), str("unlink() \"", src, "\" failed")); return false; }
                        return true;
                    }
                    hl_req_error(r, 3, -(r2 as i64), str("rename() \"", name, "\" to \"", to, "\" failed"));
                    hio_unlink(name);
                    break;
                }
            }
            if delete_file { hio_unlink(src); }
            return false;
        }
        hl_req_error(r, 3, -(rc as i64), str("rename() \"", src, "\" to \"", to, "\" failed"));
    }
    if delete_file { hio_unlink(src); }
    return false;
}

// The entries below dir, parents before children: each a path and a NUL in dav_paths; dav_ents holds
// (offset, length, kind) with kind 1 directory, 0 file, 2 other.
struct DavEnt { off: i64, len: i64, kind: i64, mode: i64, mtime: i64 }
var dav_paths: u8[>..<] = [];
var dav_ents: DavEnt[>..<] = [];

fn dav_walk(dir: const u8[:]) {
    dav_paths.clear();
    dav_ents.clear();
    dav_paths.append(dir);
    dav_ents.push(DavEnt { off: 0, len: dir.len, kind: 1, mode: 0, mtime: 0 });
    var k = 0;
    while k < dav_ents.len {
        let e = dav_ents[k];
        k++;
        if e.kind != 1 { continue; }
        var base: u8[>..<] = [];
        base.append(dav_paths[e.off..e.off + e.len]);
        var list: u8[>..] = [];
        if hio_readdir(base, list) != 0 { continue; }
        var s = 0;
        while s < list.len {
            var q = s;
            while list[q] != 0 { q++; }
            let nm = list[s..q];
            s = q + 1;
            if nm == "." || nm == ".." { continue; }
            let off = dav_paths.len;
            dav_paths.append(base);
            dav_paths.push('/');
            dav_paths.append(nm);
            var st = dav_stat0();
            if hio_lstat(dav_paths[off..], st) != 0 { dav_paths.resize(off); continue; }
            let ty = st.mode & 0xF000;
            dav_ents.push(DavEnt { off: off, len: dav_paths.len - off, kind: if ty == 0x4000 { 1 } else if ty == 0x8000 { 0 } else { 2 },
                                   mode: (st.mode & 0x1ff) as i64, mtime: div_euclid(st.mtime_ns, 1000000000) });
        }
    }
}

// ngx_http_dav_delete_path: 0, or a status.
fn dav_delete_path(r: Req&, path: const u8[:], dir: bool) -> i64 {
    if !dir {
        let rc = hio_unlink(path);
        if rc == 0 { return 0; }
        return dav_error(r, -(rc as i64), 404, "unlink()", path);
    }
    dav_walk(path);
    var k = dav_ents.len - 1;
    while k >= 1 {
        let e = dav_ents[k];
        let p = dav_paths[e.off..e.off + e.len];
        let rc = if e.kind == 1 { hio_rmdir(p) } else { hio_unlink(p) };
        if rc != 0 { dav_error(r, -(rc as i64), 0, if e.kind == 1 { "rmdir()" } else { "unlink()" }, p); }
        k--;
    }
    let rc = hio_rmdir(path);
    if rc == 0 { return 0; }
    return dav_error(r, -(rc as i64), 404, "rmdir()", path);
}

// ngx_copy_file: 0 on success, errno (17 EEXIST on excl retry without logging), or -1 on error.
fn dav_copy_file_rc(r: Req&, from: const u8[:], to: const u8[:], mode: i64, mtime: i64, excl: bool) -> i64 {
    let fd = hio_open_read(from);
    if fd < 0 { hl_req_error(r, 3, -(fd as i64), str("open() \"", from, "\" failed")); return -1; }
    let out = if excl { uio_open_temp(to, mode as i32) } else { hio_open_write(to, mode as i32) };
    if out < 0 {
        let err = -(out as i64);
        io_close(fd);
        if excl && err == 17 { return 17; }
        hl_req_error(r, 3, err, str("open() \"", to, "\" failed"));
        return -1;
    }
    var buf: u8[65536] = [0; 65536];
    var off: i64 = 0;
    var ok = true;
    loop {
        let n = hio_pread(fd, buf, off);
        if n < 0 { hl_req_error(r, 3, -n, str("read() \"", from, "\" failed")); ok = false; break; }
        if n == 0 { break; }
        let w = hio_pwrite(out, buf[..n], off);
        if w != n { hl_req_error(r, 3, if w < 0 { -w } else { -1 }, str("write() \"", to, "\" failed")); ok = false; break; }
        off += n;
    }
    io_close(fd);
    io_close(out);
    if !ok && excl { hio_unlink(to); }
    if ok && mtime != -1 { hio_set_mtime(to, mtime); }
    return if ok { 0 } else { -1 };
}

fn dav_copy_file(r: Req&, from: const u8[:], to: const u8[:], mode: i64, mtime: i64) -> bool {
    return dav_copy_file_rc(r, from, to, mode, mtime, false) == 0;
}

// ngx_http_parse_unsafe_uri for a Destination: the path (unescaped, without arguments) or false.
fn dav_unsafe_uri(src: const u8[:], out: u8[>..<]&) -> bool {
    if src.len == 0 || src[0] == '?' { return false; }
    var i = 0;
    while i < src.len {
        let ch = src[i];
        if ch == '?' { break; }
        if ch == 0 { return false; }
        if ch == '%' && i + 2 < src.len + 0 && i + 2 <= src.len - 1 + 0 {
            let hi = dav_hex(src[i + 1]);
            let lo = dav_hex(src[i + 2]);
            if hi >= 0 && lo >= 0 {
                let dec = (hi * 16 + lo) as u8;
                if dec == 0 { return false; }
                out.push(dec);
                i += 3;
                continue;
            }
        }
        out.push(ch);
        i++;
    }
    if out.len == 0 { return false; }
    // no bare "..", no leading "../", no "/.." or "/../" component
    if out.len == 2 && out[0] == '.' && out[1] == '.' { return false; }
    if out.len >= 3 && out[..3] == "../" { return false; }
    var p = 0;
    while p + 2 < out.len {
        if out[p] == '/' && out[p + 1] == '.' && out[p + 2] == '.' && (p + 3 == out.len || out[p + 3] == '/') { return false; }
        p++;
    }
    return true;
}
fn dav_hex(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    let l = c | 0x20;
    if l >= 'a' && l <= 'f' { return (l - 'a') as i64 + 10; }
    return -1;
}

// The file name for URI uri under the request's location (ngx_http_map_uri_to_path with r->uri replaced).
fn dav_map(r: Req&, uri: const u8[:], path: u8[>..<]&) -> bool {
    let saved = r.uri;
    r.uri = rq_add_copy(r, uri);
    var root: i64 = 0;
    let ok = hv_map_uri(r, path, root);
    r.uri = saved;
    return ok;
}

fn dav_delete(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if r.content_length_n > 0 || r.chunked {
        hl_req_error(r, 4, -1, "DELETE with body is unsupported");
        return 415;
    }
    var uri: u8[>..<] = [];
    uri.append(rq_s(r, r.uri));
    if L.dav_min_depth > 0 {
        var d = 0;
        var okd = false;
        var i = 0;
        while i < uri.len {
            let ch = uri[i];
            i++;
            if ch == '/' {
                d++;
                if d >= L.dav_min_depth && i < uri.len { okd = true; break; }
            }
        }
        if !okd {
            hl_req_error(r, 4, -1, str("insufficient URI depth:", d, " to DELETE"));
            return 409;
        }
    }
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    var st = dav_stat0();
    let rc = hio_lstat(path, st);
    if rc != 0 {
        let e = -(rc as i64);
        return dav_error(r, e, if e == 20 { 409 } else { 404 }, "lstat()", path);
    }
    var dir = false;
    if (st.mode & 0xF000) == 0x4000 {
        if uri[uri.len - 1] != '/' {
            hl_req_error(r, 4, 21, str("DELETE \"", path, "\" failed"));
            return 409;
        }
        if dav_depth(r, DAV_INFINITY) != DAV_INFINITY {
            hl_req_error(r, 4, -1, "\"Depth\" header must be infinity");
            return 400;
        }
        path.pop();
        dir = true;
    } else {
        let depth = dav_depth(r, 0);
        if depth != 0 && depth != DAV_INFINITY {
            hl_req_error(r, 4, -1, "\"Depth\" header must be 0 or infinity");
            return 400;
        }
    }
    let drc = dav_delete_path(r, path, dir);
    return if drc == 0 { 204 } else { drc };
}

fn dav_mkcol(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if r.content_length_n > 0 || r.chunked {
        hl_req_error(r, 4, -1, "MKCOL with body is unsupported");
        return 415;
    }
    if rq_s(r, r.uri)[r.uri.len - 1] != '/' {
        hl_req_error(r, 4, -1, "MKCOL can create a collection only");
        return 409;
    }
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    path.pop();
    let rc = hio_mkdir(path, dav_dir_access(L.dav_access) as i32);
    if rc == 0 { dav_location(r); return 201; }
    return dav_error(r, -(rc as i64), 409, "mkdir()", path);
}

fn dav_copy_move(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    let mv = r.method == M_MOVE;
    if r.content_length_n > 0 || r.chunked {
        hl_req_error(r, 4, -1, "COPY and MOVE with body are unsupported");
        return 415;
    }
    var dest: u8[>..<] = [];
    if !dav_header(r, "destination", dest) {
        hl_req_error(r, 4, -1, "client sent no \"Destination\" header");
        return 400;
    }
    var uri: u8[>..<] = [];
    uri.append(rq_s(r, r.uri));
    var p = 0;
    if dest.len == 0 || dest[0] != '/' {
        var host: u8[>..<] = [];
        host.append(rq_s(r, r.host));
        if host.len == 0 {
            hl_req_error(r, 4, -1, "client sent no \"Host\" header");
            return 400;
        }
        // "https://" on an SSL connection (case-insensitive scheme and host; exact host or host:port boundary)
        let pl: i64 = if rc_of(r).tls_on { 8 } else { 7 };
        var bad = dest.len < pl || !hp_ieq(dest[..pl], if pl == 8 { "https://" } else { "http://" });
        if !bad {
            if dest.len < pl + host.len || !hp_ieq(dest[pl..pl + host.len], host[..]) {
                hl_req_error(r, 4, -1, str("\"Destination\" URI \"", dest, "\" is handled by different repository than the source URI"));
                return 400;
            }
            p = pl + host.len;
            if p < dest.len && dest[p] == ':' {
                p++;
                let ps = p;
                var port: i64 = 0;
                while p < dest.len && dest[p] >= '0' && dest[p] <= '9' {
                    port = port * 10 + (dest[p] - '0');
                    if port > 65535 { break; }
                    p++;
                }
                if p == ps || port == 0 || port > 65535 || p >= dest.len || dest[p] != '/' { bad = true; }
            } else if p < dest.len && dest[p] != '/' {
                hl_req_error(r, 4, -1, str("\"Destination\" URI \"", dest, "\" is handled by different repository than the source URI"));
                return 400;
            } else if p >= dest.len {
                bad = true;
            }
        }
        if bad {
            hl_req_error(r, 4, -1, str("client sent invalid \"Destination\" header: \"", dest, "\""));
            return 400;
        }
    }
    var duri: u8[>..<] = [];
    if !dav_unsafe_uri(dest[p..], duri) {
        hl_req_error(r, 4, -1, str("client sent invalid \"Destination\" header: \"", dest, "\""));
        return 400;
    }
    let src_coll = uri[uri.len - 1] == '/';
    if src_coll != (duri[duri.len - 1] == '/') {
        hl_req_error(r, 4, -1, str("both URI \"", uri, "\" and \"Destination\" URI \"", dest, "\" should be either collections or non-collections"));
        return 409;
    }
    if L.alias > 0 && r.valid_location {
        if L.alias > duri.len || !(duri[..L.alias] == uri[..L.alias]) {
            hl_req_error(r, 4, -1, str("\"Destination\" URI \"", dest, "\" must be within location prefix when using \"alias\""));
            return 400;
        }
    }
    let depth = dav_depth(r, DAV_INFINITY);
    if depth != DAV_INFINITY {
        if !mv {
            if depth != 0 { hl_req_error(r, 4, -1, "\"Depth\" header must be 0 or infinity"); return 400; }
        } else {
            hl_req_error(r, 4, -1, "\"Depth\" header must be infinity");
            return 400;
        }
    }
    var overwrite = true;
    var over: u8[>..<] = [];
    if dav_header(r, "overwrite", over) {
        if over.len == 1 && (over[0] == 'T' || over[0] == 't') { overwrite = true; }
        else if over.len == 1 && (over[0] == 'F' || over[0] == 'f') { overwrite = false; }
        else {
            hl_req_error(r, 4, -1, str("client sent invalid \"Overwrite\" header: \"", over, "\""));
            return 400;
        }
    }
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { return 500; }
    var copy: u8[>..<] = [];
    if !dav_map(r, duri, copy) { return 500; }
    var slash = false;
    if copy.len > 0 && copy[copy.len - 1] == '/' { slash = true; copy.pop(); }
    var st = dav_stat0();
    var dir = false;
    let lrc = hio_lstat(copy, st);
    if lrc != 0 {
        if -lrc != 2 { return dav_error(r, -(lrc as i64), 404, "lstat()", copy); }
        overwrite = false;
    } else {
        let isdir = (st.mode & 0xF000) == 0x4000;
        if isdir && !slash {
            hl_req_error(r, 4, -1, str("\"", uri, "\" could not be ", if mv { "MOVE" } else { "COPY" }, "ed to collection \"", dest, "\""));
            return 409;
        }
        if !overwrite {
            hl_req_error(r, 4, 17, str("\"", copy, "\" could not be created"));
            return 412;
        }
        dir = isdir;
    }
    let src_rc = hio_lstat(path, st);
    if src_rc != 0 { return dav_error(r, -(src_rc as i64), 404, "lstat()", path); }
    let src_dir = (st.mode & 0xF000) == 0x4000;
    if src_dir {
        if !src_coll {
            hl_req_error(r, 4, -1, str("\"", uri, "\" is collection"));
            return 400;
        }
        if overwrite {
            let rc = dav_delete_path(r, copy, dir);
            if rc != 0 { return rc; }
        }
        path.pop();
        if mv && hio_rename(path, copy) == 0 { return 201; }
        let mk = hio_mkdir(copy, (st.mode & 0x1ff) as i32);
        if mk != 0 { return dav_error(r, -(mk as i64), 404, "mkdir()", copy); }
        dav_walk(path);
        var to: u8[>..<] = [];
        for k in 1..dav_ents.len {
            let e = dav_ents[k];
            to.clear();
            to.append(copy);
            to.append(dav_paths[e.off + path.len..e.off + e.len]);
            if e.kind == 1 {
                let rc = hio_mkdir(to, dav_dir_access(e.mode) as i32);
                if rc != 0 { dav_error(r, -(rc as i64), 0, "mkdir()", to); }
            } else if e.kind == 0 {
                var from: u8[>..<] = [];
                from.append(dav_paths[e.off..e.off + e.len]);
                dav_copy_file(r, from, to, e.mode, e.mtime);
            }
        }
        // the directories' times once their contents are in place
        var k = dav_ents.len - 1;
        while k >= 1 {
            let e = dav_ents[k];
            if e.kind == 1 {
                to.clear();
                to.append(copy);
                to.append(dav_paths[e.off + path.len..e.off + e.len]);
                hio_set_mtime(to, e.mtime);
            }
            k--;
        }
        if mv {
            let rc = dav_delete_path(r, path, true);
            if rc != 0 { return rc; }
        }
        return 201;
    }
    if mv {
        if dav_ext_rename(r, path, copy, 0, L.dav_access, -1, true, false) { return 204; }
        return 500;
    }
    if dav_copy_file(r, path, copy, (st.mode & 0x1ff) as i64, div_euclid(st.mtime_ns, 1000000000)) { return 204; }
    return 500;
}

// ngx_http_dav_handler (content phase): RC_DECLINED when the method is not enabled here.
fn dav_handler(r: Req&) -> i64 {
    let L .= hc_locs[r.loc];
    if (r.method & L.dav_methods) == 0 { return RC_DECLINED; }
    pf_stat_flush();   // DELETE, MKCOL, COPY, MOVE change files: the tick's stat results go
    if r.method == M_PUT {
        if rq_s(r, r.uri)[r.uri.len - 1] == '/' {
            hl_req_error(r, 4, -1, "cannot PUT to a collection");
            return 409;
        }
        if r.h_crange.off >= 0 {
            hl_req_error(r, 4, -1, "PUT with range is unsupported");
            return 501;
        }
        let ui = up_get(r.conn);
        var u .= up_pool.items[ui];
        u.loc = r.loc;
        u.phase = UP_IDLE;
        u.module = UM_DAV;
        return RC_UPSTREAM;
    }
    if r.method == M_DELETE { return dav_delete(r); }
    if r.method == M_MKCOL { return dav_mkcol(r); }
    if r.method == M_COPY || r.method == M_MOVE { return dav_copy_move(r); }
    return RC_DECLINED;
}

// ngx_http_dav_put_handler: the body has been read.
fn dav_put_finish(idx: i64, ui: i64) {
    pf_stat_flush();
    var c .= hn_conns.items[idx];
    var r .= cq(c);
    var u .= up_pool.items[ui];
    let L .= hc_locs[r.loc];
    if !up_body_file(r, u) { up_client_finalize(idx, 500); return; }
    var temp: u8[>..<] = [];
    temp.append(u.cb_file);
    u.cb_keep = true;
    var path: u8[>..<] = [];
    var root: i64 = 0;
    if !hv_map_uri(r, path, root) { hio_unlink(temp); up_client_finalize(idx, 500); return; }
    var status: i64 = 201;
    var st = dav_stat0();
    if io_stat(path, st) == 0 {
        status = 204;
        if (st.mode & 0xF000) == 0x4000 {
            hl_req_error(r, 4, 21, str("\"", path, "\" could not be created"));
            hio_unlink(temp);
            up_client_finalize(idx, 409);
            return;
        }
    }
    var mtime: i64 = -1;
    var date: u8[>..<] = [];
    if dav_header(r, "date", date) {
        let t = ht_parse_http_time(date);
        if t != -1 { mtime = t; }
    }
    if !dav_ext_rename(r, temp, path, L.dav_access, L.dav_access, mtime, L.dav_full_path, true) {
        up_client_finalize(idx, 500);
        return;
    }
    if status == 201 { dav_location(r); }
    up_client_finalize(idx, status);
}
