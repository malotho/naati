// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The upstream zone (ngx_http_upstream_zone_module): the peers of an upstream block with "zone" live in shared
// memory, one seqlock record per block: [version][primary count][backup count][valid of each resolved name]
// [entries of the primary list][entries of the backup list]. A worker keeps a copy in up_peers: before a peer is
// chosen or released the record is read (uz_pull, decoded only when its version moved), the balancer runs on the
// copy, and the record is written back only if its version is unchanged (uz_push); a lost race is retried.
// No lock is held across Goose code.
// Names of "server ... resolve" lines are resolved by worker 0 (host->worker is 0 for every name in NGINX): on
// each answer the peers of that name are replaced as ngx_http_upstream_zone_resolve_handler does; SRV names
// (service=) are resolved to their records and then each target name. On reload the master copies the
// resolved addresses of the old zone into the new one (ngx_http_upstream_zone_preresolve).
import std;
import core.sys;
import core.proc;
import http.hsys;
import http.htime;
import http.hlog;
import conf.inet;
import conf.http_conf;
import conf.http_limit;
import conf.http_upstream;
import conf.bank;
import upstream.uresolver;
import upstream.upeer;
import conf.stream_conf;
import conf.http_cache;
import upstream.ucache;
import tls.tconf;
import tls.tls;
import tls.tocsp;


let UZ_ENT = 120;                 // bytes per peer entry: packed addr/meta (24B) + 11 i64 fields + 8B reserved
let UZ_OWNER = -2;                // resolver waits of the zone: owner UZ_OWNER - host, owner_gen the kind

var uz_buf: u8[>..<] = [];
var uz_ver: i64[>..<] = [];       // per block: the record version the copy in up_peers matches (-1 unknown)
var uz_hvalid: i64[>..<] = [];    // per host: valid (seconds) of its last answer, as in the record
var uz_old_shm: i32[>..<] = [];   // zones of the previous configuration, unmapped once a reload succeeded

fn uz_get(b: const u8[:], at: i64) -> i64 {
    var v: u64 = 0;
    for k in 8 { v |= (b[at + k] as u64) << (8 * k); }
    return v as! i64;
}
fn uz_put(b: u8[>..<]&, at: i64, v: i64) {
    let u = v as! u64;
    for k in 8 { b[at + k] = ((u >> (8 * k)) & 255) as u8; }
}
fn uz_get32(b: const u8[:], at: i64) -> i64 {
    let u: u32 = (b[at] as u32) | ((b[at + 1] as u32) << 8) | ((b[at + 2] as u32) << 16) | ((b[at + 3] as u32) << 24);
    return (u as! i32) as i64;
}
fn uz_put32(b: u8[>..<]&, at: i64, v: i64) {
    let u = v as! u32;
    b[at] = (u & 255) as u8;
    b[at + 1] = ((u >> 8) & 255) as u8;
    b[at + 2] = ((u >> 16) & 255) as u8;
    b[at + 3] = ((u >> 24) & 255) as u8;
}

fn uz_payload(b: UpBlock&) -> i64 { return 16 + 8 * b.host_n + UZ_ENT * (b.p_cap + b.b_cap); }

fn uz_ready() {
    if uz_ver.len != up_blocks.len {
        uz_ver.clear();
        for i in up_blocks.len { uz_ver.push(-1); }
    }
    if uz_hvalid.len != up_hosts.len {
        uz_hvalid.clear();
        for i in up_hosts.len { uz_hvalid.push(0); }
    }
}

// ---- entries (120B: [0..16] addr4/a6, [16..18] port u16, [18] fam, [19] flags, [20..24] host i32, [24..112] 11xi64) ----
fn uz_enc_peer(buf: u8[>..<]&, at: i64, p: UpPeer&) {
    for k in 16 { buf[at + k] = 0; }
    if p.fam == 6 {
        for k in 16 { buf[at + k] = p.a6[k]; }
    } else if p.fam == 4 {
        buf[at] = (p.addr & 255) as u8;
        buf[at + 1] = ((p.addr >> 8) & 255) as u8;
        buf[at + 2] = ((p.addr >> 16) & 255) as u8;
        buf[at + 3] = ((p.addr >> 24) & 255) as u8;
    }
    buf[at + 16] = (p.port & 255) as u8;
    buf[at + 17] = ((p.port >> 8) & 255) as u8;
    buf[at + 18] = (p.fam & 255) as u8;
    buf[at + 19] = (if p.down { 1 } else { 0 }) as u8;
    uz_put32(buf, at + 20, p.host);
    uz_put(buf, at + 24, p.weight); uz_put(buf, at + 32, p.max_conns); uz_put(buf, at + 40, p.max_fails);
    uz_put(buf, at + 48, p.fail_timeout); uz_put(buf, at + 56, p.srvh);
    uz_put(buf, at + 64, p.cur_weight); uz_put(buf, at + 72, p.eff_weight); uz_put(buf, at + 80, p.conns);
    uz_put(buf, at + 88, p.fails); uz_put(buf, at + 96, p.accessed); uz_put(buf, at + 104, p.checked);
    uz_put(buf, at + 112, 0);
}

fn uz_dec_addr(buf: const u8[:], at: i64, p: UpPeer&) {
    p.fam = buf[at + 18] as i64;
    p.addr = 0;
    p.a6 = [0; 16];
    if p.fam == 6 {
        for k in 16 { p.a6[k] = buf[at + k]; }
    } else if p.fam == 4 {
        p.addr = (buf[at] as u32) | ((buf[at + 1] as u32) << 8) | ((buf[at + 2] as u32) << 16) | ((buf[at + 3] as u32) << 24);
    }
    p.port = (buf[at + 16] as i64) | ((buf[at + 17] as i64) << 8);
}

// stat: a configured peer (its address, name and settings stay those of the configuration)
fn uz_dec_peer(buf: const u8[:], at: i64, p: UpPeer&, stat: bool) {
    if !stat {
        uz_dec_addr(buf, at, p);
        p.down = (buf[at + 19] & 1) != 0;
        p.host = uz_get32(buf, at + 20);
        p.weight = uz_get(buf, at + 24); p.max_conns = uz_get(buf, at + 32); p.max_fails = uz_get(buf, at + 40);
        p.fail_timeout = uz_get(buf, at + 48); p.srvh = uz_get(buf, at + 56);
        p.name = HStr {}; p.unix = HStr {};
        p.server = if p.host >= 0 && p.host < up_hosts.len { up_hosts[p.host].server } else { HStr {} };
        uz_ident(p);
    }
    p.cur_weight = uz_get(buf, at + 64); p.eff_weight = uz_get(buf, at + 72); p.conns = uz_get(buf, at + 80);
    p.fails = uz_get(buf, at + 88); p.accessed = uz_get(buf, at + 96); p.checked = uz_get(buf, at + 104);
}

// The block's totals after its lists changed (peers->number, total_weight, tries, weighted)
fn uz_totals(bi: i64) {
    var b .= up_blocks[bi];
    var w: i64 = 0;
    var t: i64 = 0;
    for i in b.p_n { w += up_peers[b.p_start + i].weight; if !up_peers[b.p_start + i].down { t++; } }
    b.p_weight = w; b.p_tries = t; b.p_weighted = w != b.p_n;
    w = 0; t = 0;
    for i in b.b_n { w += up_peers[b.b_start + i].weight; if !up_peers[b.b_start + i].down { t++; } }
    b.b_weight = w; b.b_tries = t; b.b_weighted = w != b.b_n;
    // hash ... consistent: the points follow the peer set (ngx_http_upstream_update_chash when peers->config moved)
    if b.kind == UB_HASH && b.consistent && up_hash_sig(bi) != b.pt_sig { up_hash_points(bi); }
}

fn uz_decode(bi: i64, buf: const u8[:]) {
    var b .= up_blocks[bi];
    var np = uz_get(buf, 0);
    var nb = uz_get(buf, 8);
    if np < 0 || np > b.p_cap { np = b.p_static; }
    if nb < 0 || nb > b.b_cap { nb = b.b_static; }
    for h in b.host_n { uz_hvalid[b.host_start + h] = uz_get(buf, 16 + 8 * h); }
    let base = 16 + 8 * b.host_n;
    for i in np { uz_dec_peer(buf, base + i * UZ_ENT, up_peers[b.p_start + i], i < b.p_static); }
    for i in nb { uz_dec_peer(buf, base + (b.p_cap + i) * UZ_ENT, up_peers[b.b_start + i], i < b.b_static); }
    b.p_n = np;
    b.b_n = nb;
    uz_totals(bi);
}

fn uz_encode(bi: i64, buf: u8[>..<]&) {
    let b .= up_blocks[bi];
    buf.clear();
    buf.resize(uz_payload(b), 0);
    uz_put(buf, 0, b.p_n);
    uz_put(buf, 8, b.b_n);
    for h in b.host_n { uz_put(buf, 16 + 8 * h, uz_hvalid[b.host_start + h]); }
    let base = 16 + 8 * b.host_n;
    for i in b.p_n { uz_enc_peer(buf, base + i * UZ_ENT, up_peers[b.p_start + i]); }
    for i in b.b_n { uz_enc_peer(buf, base + (b.p_cap + i) * UZ_ENT, up_peers[b.b_start + i]); }
}

// ---- the copy in this process ----
// Brings up_peers up to the record: its version, or -1 when it could not be read.
fn uz_pull(bi: i64) -> i64 {
    uz_ready();
    let b .= up_blocks[bi];
    let z = lz_zones[b.zone].shm;
    uz_buf.clear();
    uz_buf.resize(uz_payload(b), 0);
    // shm_read retries a record being written; -1 (a version left odd by a killed writer, until the master
    // repairs it): the copy is used as it is and not written back
    let v = shm_read(z, b.zoff, uz_buf[..]);
    if v < 0 { return -1; }
    if v != uz_ver[bi] {
        uz_decode(bi, uz_buf[..]);
        uz_ver[bi] = v;
    }
    return v;
}

// Writes the copy back if the record is still at version ver: false when another process changed it.
fn uz_push(bi: i64, ver: i64) -> bool {
    if ver < 0 { uz_ver[bi] = -1; return true; }
    let b .= up_blocks[bi];
    uz_encode(bi, uz_buf);
    let nv = shm_write_if(lz_zones[b.zone].shm, b.zoff, ver, uz_buf[..]);
    if nv < 0 { return false; }
    uz_ver[bi] = nv;
    return true;
}

// The copy may differ from the record (a balancer pass that was not written back): decode it again next time.
fn uz_forget(bi: i64) { if bi < uz_ver.len { uz_ver[bi] = -1; } }

// ---- zones (master, before fork) ----
fn uz_old_text(h: HStr) -> u8[:] { return bk_hc_text[h.off..h.off + h.len]; }

// Creates the shared memory of every upstream zone and writes each block's first record, with the resolved
// addresses of the same block of the running configuration (reload). false with hc_err set.
fn uz_create() -> bool {
    uz_old_shm.clear();
    for &oz in bk_lz_zones { if (oz.kind == LZ_UPSTREAM || oz.kind == LZ_SUPSTREAM) && oz.shm >= 0 { uz_old_shm.push(oz.shm); } }
    uz_hvalid.clear();
    for i in up_hosts.len { uz_hvalid.push(0); }
    for zi in lz_zones.len {
        if lz_zones[zi].kind != LZ_UPSTREAM && lz_zones[zi].kind != LZ_SUPSTREAM { continue; }
        var off: i64 = 0;
        for &b in up_blocks {
            if b.zone != zi { continue; }
            b.zoff = off;
            b.zlen = 8 + uz_payload(b);
            off += b.zlen;
        }
        var size = lz_zones[zi].size;
        if size < off { size = off; }
        size = (size + 4095) / 4096 * 4096;
        let id = shm_create(size);
        if id < 0 {
            hc_err.clear();
            format(hc_err, "mmap(MAP_ANON|MAP_SHARED, ", size, ") failed");
            return false;
        }
        lz_zones[zi].shm = id;
        var l = LzLive { name: [], kind: lz_zones[zi].kind, size: size, shm: id };
        let nm = hs(lz_zones[zi].name);
        l.name.append(nm[..if nm.len > 128 { 128 } else { nm.len }]);
        lz_live.push(l);
    }
    uz_ver.clear();
    for bi in up_blocks.len {
        uz_ver.push(-1);
        if up_blocks[bi].zone < 0 { continue; }
        uz_preresolve(bi);
        uz_encode(bi, uz_buf);
        let b .= up_blocks[bi];
        shm_write_if(lz_zones[b.zone].shm, b.zoff, 0, uz_buf[..]);
    }
    // the copy in this process goes back to the configuration (workers decode the record)
    for bi in up_blocks.len {
        if up_blocks[bi].zone < 0 { continue; }
        var b .= up_blocks[bi];
        b.p_n = b.p_static;
        b.b_n = b.b_static;
        uz_totals(bi);
    }
    return true;
}

// The running configuration's zones once the new one is in place (the old workers keep their mappings).
fn uz_drop_old() {
    for z in uz_old_shm {
        shm_destroy(z);
        var k = 0;
        while k < lz_live.len { if lz_live[k].shm == z { remove_at(lz_live, k); } else { k++; } }
    }
    uz_old_shm.clear();
}

// ngx_http_upstream_zone_preresolve for block bi: the old block of the same name in the zone of the same name
fn uz_preresolve(bi: i64) {
    let b = up_blocks[bi];
    if b.host_n == 0 { return; }
    let zname = hs(lz_zones[b.zone].name);
    var ob = -1;
    for &o, i in bk_up_blocks {
        if o.zone < 0 || o.zone >= bk_lz_zones.len || bk_lz_zones[o.zone].shm < 0 { continue; }
        if !(uz_old_text(bk_lz_zones[o.zone].name) == zname) || bk_lz_zones[o.zone].kind != lz_zones[b.zone].kind { continue; }
        if !(uz_old_text(o.name) == hs(b.name)) { continue; }
        ob = i;
        break;
    }
    if ob < 0 || bk_up_blocks[ob].host_n == 0 { return; }
    let o = bk_up_blocks[ob];
    var obuf: u8[>..<] = [];
    obuf.resize(16 + 8 * o.host_n + UZ_ENT * (o.p_cap + o.b_cap), 0);
    if shm_read(bk_lz_zones[o.zone].shm, o.zoff, obuf[..]) < 0 { return; }
    let onp = uz_get(obuf, 0);
    let onb = uz_get(obuf, 8);
    let obase = 16 + 8 * o.host_n;
    let has_backup = b.b_cap > b.b_static;
    // new primary templates from old primary peers; their SRV backups from old backup peers; new backup
    // templates from old backup peers
    for pass in 3 {
        for h in b.host_n {
            let t = up_hosts[b.host_start + h];
            if (pass == 2) != t.backup { continue; }
            if pass == 1 && (t.service.len == 0 || !has_backup) { continue; }
            var oh = -1;
            for k in o.host_n {
                let x = bk_up_hosts[o.host_start + k];
                if x.backup != (pass == 2) { continue; }
                if uz_old_text(x.name) == hs(t.name) && uz_old_text(x.service) == hs(t.service) { oh = o.host_start + k; break; }
            }
            if oh < 0 { continue; }
            uz_hvalid[b.host_start + h] = uz_get(obuf, 16 + 8 * (oh - o.host_start));
            let from_backup = pass >= 1;
            let on = if from_backup { onb } else { onp };
            for i in on {
                let at = obase + (if from_backup { o.p_cap + i } else { i }) * UZ_ENT;
                if uz_get32(obuf, at + 20) != oh { continue; }
                var p = UpPeer {};
                uz_dec_addr(obuf, at, p);
                if t.service.len == 0 { p.port = t.port; }
                p.host = b.host_start + h;
                p.srvh = uz_get(obuf, at + 56);
                p.server = t.server;
                let ow = uz_get(obuf, at + 24);
                p.weight = if t.service.len == 0 { t.weight } else if t.weight != 1 { t.weight } else { ow };
                p.eff_weight = p.weight;
                p.max_conns = t.max_conns; p.max_fails = t.max_fails; p.fail_timeout = t.fail_timeout; p.down = t.down;
                uz_ident(p);
                var bb .= up_blocks[bi];
                if from_backup {
                    if bb.b_n >= bb.b_cap { continue; }
                    up_peers[bb.b_start + bb.b_n] = p;
                    bb.b_n++;
                } else {
                    if bb.p_n >= bb.p_cap { continue; }
                    up_peers[bb.p_start + bb.p_n] = p;
                    bb.p_n++;
                }
            }
        }
    }
    uz_totals(bi);
}

// ---- resolving names (worker 0) ----
struct UzHost { when: i64 = 0, ci: i64 = -1, busy: bool = false, valid: i64 = 0, state: i64 = 0, pend: i64 = 0 }
struct UzSub { host: i64 = -1, ci: i64 = -1, prio: i64 = 0, weight: i64 = 0, port: i64 = 0, srvh: i64 = 0, state: i64 = 0, done: bool = true,
               name: u8[..256] = [] }
struct UzAddr { host: i64 = -1, sub: i64 = -1, fam: i64 = 4, addr: u32 = 0, a6: u8[16] = [0; 16],
                port: i64 = 0, prio: i64 = 0, weight: i64 = 0, srvh: i64 = 0 }
var uz_hs: UzHost[>..<] = [];
var uz_subs: UzSub[>..<] = [];
var uz_addrs: UzAddr[>..<] = [];
var uz_resolving: bool = false;

fn uz_srvh(name: const u8[:]) -> i64 { return (up_crc32(name) as i64) + 1; }

// ngx_http_upstream_zone_init_worker
fn uz_init_worker() {
    uz_ready();
    uz_hs.clear();
    uz_subs.clear();
    uz_addrs.clear();
    uz_resolving = false;
    if proc_worker != 0 || up_hosts.len == 0 { return; }
    uz_resolving = true;
    let now = rs_now();
    for h in up_hosts.len {
        uz_hs.push(UzHost {});
        uz_pull(up_hosts[h].ub);
        let v = uz_hvalid[h];
        uz_hs[h].when = ht_mono + (if v > now { 1000 * (v - now) } else { 1 });
    }
}

fn uz_timer_wait(t0: i32) -> i32 {
    if !uz_resolving { return t0; }
    var t = t0;
    for &x in uz_hs {
        if x.when == 0 { continue; }
        var d = x.when - ht_mono;
        if d < 0 { d = 0; }
        if t < 0 || d < (t as i64) { t = d as i32; }
    }
    return t;
}

fn uz_run_timers() {
    if !uz_resolving { return; }
    for h in uz_hs.len {
        if uz_hs[h].when == 0 || ht_mono < uz_hs[h].when { continue; }
        uz_hs[h].when = 0;
        uz_resolve(h);
    }
}

fn uz_retry(h: i64) {
    let b .= up_blocks[up_hosts[h].ub];
    uz_hs[h].when = ht_mono + (if b.rs_timeout > 1000 { b.rs_timeout } else { 1000 });
}

// ngx_http_upstream_zone_resolve_timer
fn uz_resolve(h: i64) {
    rs_ep = up_ep;
    let t = up_hosts[h];
    let b .= up_blocks[t.ub];
    var name: u8[>..] = [];
    if t.service.len > 0 {
        // "_service._tcp.name", or "service.name" for a service with a dot
        let sv = hs(t.service);
        if position(sv, '.') < 0 { format(name, "_", sv, "._tcp.", hs(t.name)); }
        else { format(name, sv, ".", hs(t.name)); }
    } else {
        name.append(hs(t.name));
    }
    let ci = rs_ctx_new(b.rs, name, b.rs_timeout, UZ_OWNER - h, if t.service.len > 0 { 1 } else { 0 });
    uz_hs[h].ci = ci;
    uz_hs[h].busy = true;
    let ok = if t.service.len > 0 { rs_resolve_srv(ci) } else { rs_resolve(ci) };
    if !ok {
        rs_name_done(ci);
        uz_hs[h].ci = -1;
        uz_hs[h].busy = false;
        uz_retry(h);
        return;
    }
    // an answer from the cache is queued: up_rs_drain delivers it
}

fn uz_owner(ci: i64) -> bool { return rs_owner(ci) <= UZ_OWNER; }

// A wait of the zone ended (called by the engine's resolver drain)
fn uz_rs_done(ci: i64) {
    let h = UZ_OWNER - rs_owner(ci);
    let kind = rs_owner_gen(ci) as i64;
    if h < 0 || h >= uz_hs.len { rs_name_done(ci); return; }
    let st = rs_state(ci);
    if kind == 0 || kind == 1 {
        if uz_hs[h].ci != ci { rs_name_done(ci); return; }
        uz_hs[h].ci = -1;
    }
    if kind == 0 {
        var off: i64 = 0;
        var n: i64 = 0;
        if st == 0 { rs_take_results(ci, off, n); }
        let valid = rs_valid(ci);
        rs_name_done(ci);
        uz_addrs_drop(h);
        for i in n {
            let a = rs_res_get(off + i);
            if a.is6 {
                var a6: u8[16] = [0; 16];
                rs_addr_v6(a, a6);
                uz_addrs.push(UzAddr { host: h, fam: 6, a6: a6 });
            } else {
                uz_addrs.push(UzAddr { host: h, fam: 4, addr: a.a4 });
            }
        }
        rs_free_results(off, n);
        uz_apply(h, st, valid);
        return;
    }
    if kind == 1 {
        // the SRV records: each target name is resolved (ngx_resolver_resolve_srv_names)
        let valid = rs_valid(ci);
        if st != 0 {
            rs_name_done(ci);
            uz_apply(h, st, valid);
            return;
        }
        uz_subs_drop(h);
        uz_addrs_drop(h);
        uz_hs[h].valid = valid;
        let n = rs_srv_count(ci);
        var recs: RsSrvRec[>..] = [];
        for i in n { recs.push(rs_srv_get(ci, i)); }
        rs_name_done(ci);
        let t = up_hosts[h];
        let b .= up_blocks[t.ub];
        uz_hs[h].pend = n;
        var failed = false;
        for &r in recs {
            uz_subs.push(UzSub {});
            let si = uz_subs.len - 1;
            uz_subs[si] = UzSub { host: h, prio: r.prio, weight: r.weight, port: r.port, srvh: uz_srvh(r.name[..]), done: false };
            uz_subs[si].name.append(r.name[..]);
            let sci = rs_ctx_new(b.rs, r.name[..], b.rs_timeout, UZ_OWNER - h, (2 + si) as u32);
            uz_subs[si].ci = sci;
            if !rs_resolve(sci) {
                rs_name_done(sci);
                uz_subs[si].ci = -1;
                uz_subs[si].done = true;
                uz_subs[si].state = -1;
                uz_hs[h].pend--;
                failed = true;
            }
        }
        if failed && uz_hs[h].pend == 0 { uz_report_srv(h); }
        return;
    }
    // an SRV target name (ngx_resolver_srv_names_handler)
    let si = kind - 2;
    if si < 0 || si >= uz_subs.len || uz_subs[si].ci != ci { rs_name_done(ci); return; }
    var off: i64 = 0;
    var n: i64 = 0;
    if st == 0 { rs_take_results(ci, off, n); }
    let valid = rs_valid(ci);
    rs_name_done(ci);
    uz_subs[si].ci = -1;
    uz_subs[si].done = true;
    uz_subs[si].state = st;
    var got = 0;
    for i in n {
        let a = rs_res_get(off + i);
        if a.is6 {
            var a6: u8[16] = [0; 16];
            rs_addr_v6(a, a6);
            uz_addrs.push(UzAddr { host: h, sub: si, fam: 6, a6: a6, port: uz_subs[si].port, prio: uz_subs[si].prio,
                                   weight: uz_subs[si].weight, srvh: uz_subs[si].srvh });
        } else {
            uz_addrs.push(UzAddr { host: h, sub: si, fam: 4, addr: a.a4, port: uz_subs[si].port, prio: uz_subs[si].prio,
                                   weight: uz_subs[si].weight, srvh: uz_subs[si].srvh });
        }
        got++;
    }
    rs_free_results(off, n);
    if got > 0 && valid < uz_hs[h].valid { uz_hs[h].valid = valid; }
    uz_hs[h].pend--;
    if uz_hs[h].pend == 0 { uz_report_srv(h); }
}

fn uz_addrs_drop(h: i64) {
    var k = 0;
    while k < uz_addrs.len { if uz_addrs[k].host == h { remove_at(uz_addrs, k); } else { k++; } }
}
fn uz_subs_drop(h: i64) {
    for &s in uz_subs {
        if s.host != h { continue; }
        if s.ci >= 0 { rs_name_done(s.ci); }
        s = UzSub {};
    }
    var any = false;
    for &s in uz_subs { if s.host >= 0 { any = true; } }
    if !any { uz_subs.clear(); }
}

// ngx_resolver_report_srv: the addresses of every record, a priority group from a random record on
fn uz_report_srv(h: i64) {
    let now = rs_now();
    let cf = up_blocks[up_hosts[h].ub].rs;
    let errvalid = now + (if rs_confs[cf].valid > 0 { rs_confs[cf].valid } else { 10 });
    var naddrs = 0;
    var first_state = -999;
    var nx = false;
    var err = false;
    for &s in uz_subs {
        if s.host != h { continue; }
        if first_state == -999 { first_state = s.state; }
        if s.state == -1 { err = true; }
        if s.state == RS_NXDOMAIN { nx = true; }
    }
    for &a in uz_addrs { if a.host == h { naddrs++; } }
    for &s in uz_subs {
        if s.host != h { continue; }
        if s.state != 0 {
            rs_log(4, str(s.name[..], " could not be resolved (", s.state, ": ", rs_strerror(s.state), ") while resolving service ",
                          hs(up_hosts[h].service), " of ", hs(up_hosts[h].name)));
        }
    }
    if err {
        uz_subs_drop(h);
        uz_apply(h, -1, errvalid);
        return;
    }
    if naddrs == 0 {
        let st = if nx { RS_NXDOMAIN } else { first_state };
        uz_subs_drop(h);
        uz_apply(h, st, errvalid);
        return;
    }
    // order: per priority group, records taken round from a weighted random one
    var ordered: UzAddr[>..] = [];
    var group: i64[>..] = [];
    var i = 0;
    var subs: i64[>..] = [];
    for k in uz_subs.len { if uz_subs[k].host == h { subs.push(k); } }
    while i < subs.len {
        var j = i;
        var nw: i64 = 0;
        while j < subs.len && uz_subs[subs[j]].prio == uz_subs[subs[i]].prio {
            nw += uz_sub_naddrs(h, subs[j]) * uz_subs[subs[j]].weight;
            j++;
        }
        if nw > 0 {
            var w = us_random(nw);
            var k = i;
            while k < j {
                let x = uz_sub_naddrs(h, subs[k]) * uz_subs[subs[k]].weight;
                if w < x { break; }
                w -= x;
                k++;
            }
            for l in i..j {
                for &a in uz_addrs { if a.host == h && a.sub == subs[k] { ordered.push(a); } }
                k++;
                if k == j { k = i; }
            }
        }
        i = j;
    }
    uz_addrs_drop(h);
    for &a in ordered { uz_addrs.push(a); }
    let v = uz_hs[h].valid;
    uz_subs_drop(h);
    uz_apply(h, 0, v);
}

fn uz_sub_naddrs(h: i64, si: i64) -> i64 {
    var n: i64 = 0;
    for &a in uz_addrs { if a.host == h && a.sub == si { n++; } }
    return n;
}

// ngx_http_upstream_zone_resolve_handler with the addresses of host h in uz_addrs
fn uz_apply(h: i64, state: i64, valid: i64) {
    let t = up_hosts[h];
    let bi = t.ub;
    uz_hs[h].busy = false;
    var st = state;
    if st != 0 {
        if t.service.len > 0 {
            rs_log(4, str("service ", hs(t.service), " of ", hs(t.name), " could not be resolved (", st, ": ", rs_strerror(st), ")"));
        } else {
            rs_log(4, str(hs(t.name), " could not be resolved (", st, ": ", rs_strerror(st), ")"));
        }
        if st != RS_NXDOMAIN {
            uz_addrs_drop(h);
            uz_retry(h);
            return;
        }
        uz_addrs_drop(h);
    }
    var minp: i64 = 65535;
    for &a in uz_addrs { if a.host == h && a.prio < minp { minp = a.prio; } }
    loop {
        let ver = uz_pull(bi);
        var full = uz_update_list(h, false, minp);
        if !full && t.service.len > 0 && up_blocks[bi].b_cap > up_blocks[bi].b_static { uz_update_list(h, true, minp); }
        uz_totals(bi);
        uz_hvalid[h] = valid;
        if uz_push(bi, ver) { break; }
    }
    uz_addrs_drop(h);
    let now = rs_now();
    uz_hs[h].when = ht_mono + 1000 * (if valid > now { valid - now + 1 } else { 1 });
}

// One list of the block: peers of h without an address in the answer go, new addresses are appended. true
// when the list was full (NGINX stops at "memory exhausted").
fn uz_update_list(h: i64, backup: bool, minp: i64) -> bool {
    let t = up_hosts[h];
    var b .= up_blocks[t.ub];
    let start = if backup { b.b_start } else { b.p_start };
    var n = if backup { b.b_n } else { b.p_n };
    let cap = if backup { b.b_cap } else { b.p_cap };
    let service = t.service.len > 0;
    var marked: bool[>..] = [];
    for &a in uz_addrs { marked.push(false); }
    var i = 0;
    while i < n {
        let p = up_peers[start + i];
        if p.host != h { i++; continue; }
        var found = false;
        for &a, j in uz_addrs {
            if a.host != h || marked[j] || (a.prio != minp) != backup { continue; }
            if a.fam != p.fam || (a.fam == 6 && !(a.a6 == p.a6)) || (a.fam != 6 && a.addr != p.addr) { continue; }
            if service && a.port != p.port { continue; }
            if service && (a.srvh != p.srvh || (t.weight == 1 && a.weight != p.weight)) { continue; }
            marked[j] = true;
            found = true;
            break;
        }
        if found { i++; continue; }
        // ngx_http_upstream_zone_remove_peer_locked
        for k in i..n - 1 { up_peers[start + k] = up_peers[start + k + 1]; }
        n--;
    }
    var full = false;
    for &a, j in uz_addrs {
        if a.host != h || marked[j] || (a.prio != minp) != backup { continue; }
        if n >= cap {
            rs_log(4, str("cannot add new server to upstream \"", hs(b.name), "\", memory exhausted"));
            full = true;
            break;
        }
        var p = UpPeer {};
        p.fam = a.fam;
        p.addr = a.addr;
        p.a6 = a.a6;
        p.port = if service { a.port } else { t.port };
        p.host = h;
        p.srvh = a.srvh;
        p.server = t.server;
        p.weight = if !service { t.weight } else if t.weight != 1 { t.weight } else { a.weight };
        p.eff_weight = p.weight;
        p.max_conns = t.max_conns; p.max_fails = t.max_fails; p.fail_timeout = t.fail_timeout; p.down = t.down;
        uz_ident(p);
        up_peers[start + n] = p;
        n++;
    }
    if backup { b.b_n = n; } else { b.p_n = n; }
    return full;
}

// A resolved peer's server ID and drain flag, from its "resolve" server (ngx_http_upstream_copy_round_robin_sid)
fn uz_ident(p: UpPeer&) {
    p.drain = p.host >= 0 && p.host < up_hosts.len && up_hosts[p.host].drain;
    var nm: u8[>..] = [];
    in_ntop_port(nm, p.fam, p.addr, p.a6, p.port);
    up_sid(p, nm, if p.host >= 0 && p.host < up_hosts.len { hs(up_hosts[p.host].route) } else { hc_text[0..0] });
}

// ---- seqlock repair (master): the counterpart of ngx_shmtx_force_unlock ----
// A worker killed between the two stores of shm_write_if leaves a record's version odd and its payload
// potentially torn. After an abnormal worker exit the master notes odd versions; any that remain stuck at
// the same odd version after 50 ms are atomically repaired with shm_repair using a clean tombstone/zero
// payload (or clean re-encoded upstream table) so torn payloads are never published as valid.
struct UzOdd { z: i32 = -1, off: i64 = 0, seen: i64 = 0, kind: i64 = 0, len: i64 = 0, bi: i64 = -1 }
var uz_odd: UzOdd[>..<] = [];
var uz_odd_at: i64 = 0;

fn uz_odd_note(z: i32, off: i64, kind: i64, len: i64, bi: i64) {
    let v = shm_load(z, off);
    if (v & 1) != 0 { uz_odd.push(UzOdd { z: z, off: off, seen: v, kind: kind, len: len, bi: bi }); }
}

fn uz_odd_scan() {
    ht_tick();
    for &z, zi in lz_zones {
        if z.shm < 0 { continue; }
        if z.kind == LZ_CONN || z.kind == LZ_REQ || z.kind == LZ_SCONN {
            for i in z.slots { uz_odd_note(z.shm, (i + 1) * LZ_SLOT, 1, 56, -1); }
        } else if z.kind == LZ_STICKY {
            for i in z.size / 80 { uz_odd_note(z.shm, i * 80, 0, 72, -1); }
        } else if z.kind >= LZ_CACHE_PROXY && z.kind <= LZ_CACHE_SCGI {
            for i in (z.size - CZ_HDR) / CZ_SLOT { uz_odd_note(z.shm, CZ_HDR + i * CZ_SLOT, 0, CZ_PAY, -1); }
        } else if z.kind >= LZ_SSL_HTTP && z.kind <= LZ_SSL_MAIL {
            // the ticket-key header, then the small and the large session slots (tls/tls.goose)
            uz_odd_note(z.shm, 0, 0, 270, -1);
            for k in 2 {
                var base: i64 = 0;
                var size: i64 = 0;
                var n: i64 = 0;
                tl_cls(zi, k == 1, base, size, n);
                for i in n { uz_odd_note(z.shm, base + i * size, 0, size - 8, -1); }
            }
        } else if z.kind >= LZ_SSL_HTTP + 10 && z.kind <= LZ_SSL_MAIL + 10 {
            for i in z.size / TO_CSLOT { uz_odd_note(z.shm, i * TO_CSLOT, 0, 72, -1); }
        }
    }
    for &b, bi in up_blocks {
        if b.zone < 0 || lz_zones[b.zone].shm < 0 { continue; }
        uz_odd_note(lz_zones[b.zone].shm, b.zoff, 2, 0, bi);
    }
    uz_odd_at = ht_mono;
}

fn uz_odd_repair() {
    if uz_odd.len == 0 { return; }
    ht_tick();
    if ht_mono - uz_odd_at < 50 { return; }
    var rep: u8[>..<] = [];
    for &o in uz_odd {
        if shm_load(o.z, o.off) != o.seen { continue; }
        rep.clear();
        if o.kind == 2 && o.bi >= 0 && o.bi < up_blocks.len {
            uz_encode(o.bi, rep);
        } else if o.len > 0 {
            rep.resize(o.len, 0);
            if o.kind == 1 { rep[0] = 1; }   // LzRec tombstone (h = 1)
        }
        let _ = shm_repair(o.z, o.off, o.seen, rep[..]);
    }
    uz_odd.clear();
}
