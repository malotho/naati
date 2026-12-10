// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Peer selection: round robin with weights, max_fails/fail_timeout, backup, down, max_conns
// (ngx_http_upstream_round_robin.c) and the hash, ip_hash, least_conn and random balancers, dispatched by
// the upstream block's kind with match (no function pointers). State per request lives in UpSel.
import std;
import conf.inet;
import conf.http_conf;
import conf.http_upstream;
import http.htime;
import upstream.uzone;

struct UpSel {
    ub: i64 = -1,
    backup: bool = false,          // rrp->peers is the backup list
    tried: u64[4] = [0; 4],
    peer: i64 = -1,                // rrp->current (index in up_peers), -1 none
    tries: i64 = 0,                // pc->tries
    // hash / ip_hash state
    hkey: u8[..256] = [], hash: u64 = 0, rehash: i64 = 0, htries: i64 = 0,
    pfam: i64 = 0, paddr: u32 = 0, pa6: u8[16] = [0; 16], pport: i64 = 0, phost: i64 = -1,   // the chosen peer's address (it may move in a zone's list)
    psid: u8[..32] = [],           // pc->sid of the chosen peer
    hint: u8[..64] = [], has_hint: bool = false,   // pc->hint: the server ID a sticky request asks for
}

fn us_start(b: UpBlock&, backup: bool) -> i64 { return if backup { b.b_start } else { b.p_start }; }
fn us_n(b: UpBlock&, backup: bool) -> i64 { return if backup { b.b_n } else { b.p_n }; }
fn us_weight(b: UpBlock&, backup: bool) -> i64 { return if backup { b.b_weight } else { b.p_weight }; }

fn us_single(b: UpBlock&, backup: bool) -> bool { return !backup && b.p_n == 1 && b.b_n == 0; }

fn us_tried(s: UpSel&, i: i64) -> bool {
    if i >= 256 { return false; }
    return (s.tried[i >> 6] & ((1 as u64) << ((i & 63) as u64))) != 0;
}
fn us_mark(s: UpSel&, i: i64) {
    if i >= 256 { return; }
    s.tried[i >> 6] |= (1 as u64) << ((i & 63) as u64);
}

// A peer that may be chosen now (not down, not failed within fail_timeout, below max_conns).
fn us_usable(p: UpPeer&, now: i64) -> bool {
    if p.down { return false; }
    if p.max_fails > 0 && p.fails >= p.max_fails && now - p.checked <= p.fail_timeout { return false; }
    if p.max_conns > 0 && p.conns >= p.max_conns { return false; }
    return true;
}

// ngx_http_upstream_init_round_robin_peer (+ the balancer's init)
fn us_init(s: UpSel&, ub: i64, client_addr: u32) {
    if up_blocks[ub].zone >= 0 { uz_pull(ub); }
    let b .= up_blocks[ub];
    s.ub = ub;
    s.backup = false;
    s.tried = [0; 4];
    s.peer = -1;
    s.tries = b.p_tries + b.b_tries;
    s.hash = 89;
    s.rehash = 0;
    s.htries = 0;
    s.hkey.clear();
}

// ngx_http_upstream_get_peer: weighted round robin over the current list.
fn us_rr_pick(s: UpSel&) -> i64 {
    let b .= up_blocks[s.ub];
    let start = us_start(b, s.backup);
    let n = us_n(b, s.backup);
    let now = ht_sec;
    var best = -1;
    var bi = -1;
    var total: i64 = 0;
    // the sticky peer: chosen without reweighting while its weight is low enough, else after it
    let st = us_by_sid(s);
    if st >= 0 {
        let sp .= up_peers[start + st];
        if sp.cur_weight <= -(us_weight(b, s.backup) - sp.weight) {
            us_mark(s, st);
            var bq .= up_peers[start + st];
            if now - bq.checked > bq.fail_timeout { bq.checked = now; }
            return start + st;
        }
    }
    for i in n {
        if us_tried(s, i) { continue; }
        var p .= up_peers[start + i];
        if !us_usable(p, now) { continue; }
        p.cur_weight += p.eff_weight;
        total += p.eff_weight;
        if p.eff_weight < p.weight { p.eff_weight++; }
        if best < 0 || p.cur_weight > up_peers[best].cur_weight { best = start + i; bi = i; }
    }
    if st >= 0 { best = start + st; bi = st; }
    if best < 0 { return -1; }
    var bp .= up_peers[best];
    bp.cur_weight -= total;
    us_mark(s, bi);
    if now - bp.checked > bp.fail_timeout { bp.checked = now; }
    return best;
}

// ngx_http_upstream_get_round_robin_peer: 0 ok (s.peer), -1 busy (no live peer).
recursive fn us_get_rr(s: UpSel&) -> i64 {
    let b .= up_blocks[s.ub];
    let n = us_n(b, s.backup);
    var pk = -1;
    if us_single(b, s.backup) {
        let p0 = us_start(b, s.backup);
        let st = us_by_sid(s);
        let p .= up_peers[p0];
        if st >= 0 { pk = p0 + st; }
        else if !p.down && !(p.max_conns > 0 && p.conns >= p.max_conns) { pk = p0; }
    } else if n > 0 {
        pk = us_rr_pick(s);
    }
    if pk >= 0 {
        s.peer = pk;
        up_peers[pk].conns++;
        return 0;
    }
    if !s.backup && b.b_n > 0 {
        s.backup = true;
        s.tried = [0; 4];
        return us_get_rr(s);
    }
    return -1;
}

fn us_got(s: UpSel&, pi: i64, idx: i64) -> i64 {
    var p .= up_peers[pi];
    s.peer = pi;
    p.conns++;
    let now = ht_sec;
    if now - p.checked > p.fail_timeout { p.checked = now; }
    us_mark(s, idx);
    return 0;
}

fn us_get_hash(s: UpSel&) -> i64 {
    let b .= up_blocks[s.ub];
    if s.htries > 20 || b.p_n < 2 || s.hkey.len == 0 { return us_get_rr(s); }
    let now = ht_sec;
    let st = us_by_sid(s);
    if st >= 0 { return us_got(s, b.p_start + st, st); }
    loop {
        var h: u32 = 0xffffffff;
        if s.rehash > 0 { h = up_crc32_update(h, str(s.rehash)); }
        h = up_crc32_update(h, s.hkey[..]);
        h = h ^ 0xffffffff;
        let hv = ((h >> 16) & 0x7fff) as u64;
        s.hash += hv;
        s.rehash++;
        var w = (s.hash % (b.p_weight as u64)) as i64;
        var p = 0;
        while w >= up_peers[b.p_start + p].weight { w -= up_peers[b.p_start + p].weight; p++; }
        if !us_tried(s, p) && us_usable(up_peers[b.p_start + p], now) { return us_got(s, b.p_start + p, p); }
        s.htries++;
        if s.htries > 20 { return us_get_rr(s); }
    }
    return -1;
}

fn us_find_point(b: UpBlock&, hash: u32) -> u64 {
    var i: i64 = 0;
    var j = b.pt_n;
    while i < j {
        let k = (i + j) / 2;
        let ph = up_points[b.pt_start + k].hash;
        if hash > ph { i = k + 1; } else if hash < ph { j = k; } else { return k as u64; }
    }
    return i as u64;
}

fn us_get_chash(s: UpSel&) -> i64 {
    let b .= up_blocks[s.ub];
    if s.htries > 20 || us_single(b, false) || s.hkey.len == 0 { return us_get_rr(s); }
    if b.p_n == 0 { return -1; }
    let now = ht_sec;
    let st = us_by_sid(s);
    if st >= 0 { return us_got(s, b.p_start + st, st); }
    loop {
        let srv = hs(up_peers[up_points[b.pt_start + ((s.hash % (b.pt_n as u64)) as i64)].peer].server);
        var best = -1;
        var bi = -1;
        var total: i64 = 0;
        for i in b.p_n {
            if us_tried(s, i) { continue; }
            var p .= up_peers[b.p_start + i];
            if !us_usable(p, now) { continue; }
            if !(hs(p.server) == srv) { continue; }
            p.cur_weight += p.eff_weight;
            total += p.eff_weight;
            if p.eff_weight < p.weight { p.eff_weight++; }
            if best < 0 || p.cur_weight > up_peers[best].cur_weight { best = b.p_start + i; bi = i; }
        }
        if best >= 0 {
            up_peers[best].cur_weight -= total;
            return us_got(s, best, bi);
        }
        s.hash++;
        s.htries++;
        if s.htries > 20 { return us_get_rr(s); }
    }
    return -1;
}

fn us_get_ip_hash(s: UpSel&, client: GAddr) -> i64 {
    let b .= up_blocks[s.ub];
    if s.htries > 20 || b.p_n < 2 { return us_get_rr(s); }
    let now = ht_sec;
    let st = us_by_sid(s);
    if st >= 0 { return us_got(s, b.p_start + st, st); }
    var hash = s.hash;
    var a: u8[16] = [0; 16];
    var alen: i64 = 3;
    if client.fam == 6 {
        a = client.v6;
        alen = 16;
    } else if client.fam == 4 {
        a[0] = ((client.v4 >> 24) & 255) as u8;
        a[1] = ((client.v4 >> 16) & 255) as u8;
        a[2] = ((client.v4 >> 8) & 255) as u8;
    }
    loop {
        for i in alen { hash = (hash * 113 + (a[i] as u64)) % 6271; }
        var w = (hash % (b.p_weight as u64)) as i64;
        var p = 0;
        while w >= up_peers[b.p_start + p].weight { w -= up_peers[b.p_start + p].weight; p++; }
        if !us_tried(s, p) && us_usable(up_peers[b.p_start + p], now) {
            s.hash = hash;
            return us_got(s, b.p_start + p, p);
        }
        s.htries++;
        if s.htries > 20 { return us_get_rr(s); }
    }
    return -1;
}

recursive fn us_get_least_conn(s: UpSel&) -> i64 {
    let b .= up_blocks[s.ub];
    let start = us_start(b, s.backup);
    let n = us_n(b, s.backup);
    if us_single(b, s.backup) { return us_get_rr(s); }
    let now = ht_sec;
    var best = -1;
    var bi = -1;
    var many = false;
    let st = us_by_sid(s);
    if st >= 0 { return us_got(s, start + st, st); }
    for i in n {
        if us_tried(s, i) { continue; }
        let p .= up_peers[start + i];
        if !us_usable(p, now) { continue; }
        if best < 0 || p.conns * up_peers[best].weight < up_peers[best].conns * p.weight {
            best = start + i; bi = i; many = false;
        } else if p.conns * up_peers[best].weight == up_peers[best].conns * p.weight { many = true; }
    }
    if best < 0 {
        if !s.backup && b.b_n > 0 {
            s.backup = true;
            s.tried = [0; 4];
            return us_get_least_conn(s);
        }
        return -1;
    }
    if many {
        var total: i64 = 0;
        let b0 = best;
        for i in bi..n {
            if us_tried(s, i) { continue; }
            var p .= up_peers[start + i];
            if p.down { continue; }
            if p.conns * up_peers[b0].weight != up_peers[b0].conns * p.weight { continue; }
            if !us_usable(p, now) { continue; }
            p.cur_weight += p.eff_weight;
            total += p.eff_weight;
            if p.eff_weight < p.weight { p.eff_weight++; }
            if p.cur_weight > up_peers[best].cur_weight { best = start + i; bi = i; }
        }
        up_peers[best].cur_weight -= total;
    }
    return us_got(s, best, bi);
}

var us_rand: u64 = 0;
fn us_random(n: i64) -> i64 {
    if us_rand == 0 { us_rand = ((ht_ms as u64) << 20) ^ 0x2545f4914f6cdd1d; }
    us_rand ^= us_rand << 13;
    us_rand ^= us_rand >> 7;
    us_rand ^= us_rand << 17;
    return ((us_rand >> 11) % (n as u64)) as i64;
}

// The peer of a weighted random point (ngx_http_upstream_peek_random_peer)
fn us_peek_random(b: UpBlock&) -> i64 {
    var w = us_random(b.p_weight);
    var p = 0;
    while w >= up_peers[b.p_start + p].weight { w -= up_peers[b.p_start + p].weight; p++; }
    return p;
}

// ngx_http_upstream_get_random_peer / ngx_http_upstream_get_random2_peer ("two": the less loaded of two
// different peers); s.htries counts the picks of the request (rp->tries)
fn us_get_random(s: UpSel&) -> i64 {
    let b .= up_blocks[s.ub];
    if s.htries > 20 || b.p_weight <= 0 || (if b.two { b.p_n < 2 } else { us_single(b, false) }) { return us_get_rr(s); }
    let now = ht_sec;
    let st = us_by_sid(s);
    if st >= 0 { return us_got(s, b.p_start + st, st); }
    var prev = -1;
    loop {
        let i = us_peek_random(b);
        let ok = i != prev && !us_tried(s, i) && us_usable(up_peers[b.p_start + i], now);
        if ok {
            if !b.two { return us_got(s, b.p_start + i, i); }
            if prev >= 0 {
                let pp .= up_peers[b.p_start + prev];
                let qp .= up_peers[b.p_start + i];
                if qp.conns * pp.weight > pp.conns * qp.weight { return us_got(s, b.p_start + prev, prev); }
                return us_got(s, b.p_start + i, i);
            }
            prev = i;
        }
        s.htries++;
        if s.htries > 20 { return us_get_rr(s); }
    }
    return -1;
}

fn us_get_local(s: UpSel&, client: GAddr) -> i64 {
    let b .= up_blocks[s.ub];
    return match b.kind {
        UB_HASH => if b.consistent { us_get_chash(s) } else { us_get_hash(s) },
        UB_IP_HASH => us_get_ip_hash(s, client),
        UB_LEAST_CONN => us_get_least_conn(s),
        UB_RANDOM => us_get_random(s),
        _ => us_get_rr(s),
    };
}

// The consistent hash start point once the key is known (ngx_http_upstream_init_chash_peer).
fn us_set_key(s: UpSel&, key: const u8[:]) {
    s.hkey.clear();
    let k = if key.len > 256 { key[..256] } else { key };
    s.hkey.append(k);
    let b .= up_blocks[s.ub];
    s.hash = 0;
    if b.kind == UB_HASH && b.consistent && b.pt_n > 0 { s.hash = us_find_point(b, up_crc32(key)); }
    if b.kind == UB_IP_HASH { s.hash = 89; }
}

// ngx_http_upstream_free_round_robin_peer
fn us_free_local(s: UpSel&, failed: bool) -> bool {
    if s.peer < 0 { return false; }
    var p .= up_peers[s.peer];
    let b .= up_blocks[s.ub];
    var disabled = false;
    s.peer = -1;
    if us_single(b, s.backup) {
        if p.fails > 0 { p.fails = 0; }
        if p.conns > 0 { p.conns--; }
        s.tries = 0;
        return false;
    }
    if failed {
        let now = ht_sec;
        p.fails++;
        p.accessed = now;
        p.checked = now;
        if p.max_fails > 0 {
            p.eff_weight -= p.weight / p.max_fails;
            if p.fails >= p.max_fails { disabled = true; }
        }
        if p.eff_weight < 0 { p.eff_weight = 0; }
    } else {
        if p.accessed < p.checked { p.fails = 0; }
    }
    if p.conns > 0 { p.conns--; }
    if s.tries > 0 { s.tries--; }
    return disabled;
}

// peer.get: 0 with s.peer chosen, -1 busy (no live upstreams). A block in a zone works on the shared record.
fn us_get_addr(s: UpSel&, client: GAddr) -> i64 {
    if up_blocks[s.ub].zone < 0 {
        let rc = us_get_local(s, client);
        if rc == 0 { us_note(s); }
        return rc;
    }
    loop {
        let ver = uz_pull(s.ub);
        let saved = s;
        let rc = us_get_local(s, client);
        if rc != 0 { uz_forget(s.ub); return rc; }
        if uz_push(s.ub, ver) { us_note(s); return 0; }
        s = saved;
    }
    return -1;
}

fn us_get(s: UpSel&, client: u32) -> i64 {
    return us_get_addr(s, GAddr { fam: 4, v4: client });
}

fn us_note(s: UpSel&) {
    let p .= up_peers[s.peer];
    s.psid.clear();
    s.psid.append(p.sid[..]);
    s.pfam = p.fam;
    s.paddr = p.addr;
    s.pa6 = p.a6;
    s.pport = p.port;
    s.phost = p.host;
}

fn us_match_peer(s: UpSel&, p: UpPeer&) -> bool {
    if p.host != s.phost || p.fam != s.pfam || p.port != s.pport { return false; }
    if p.fam == 6 { return p.a6 == s.pa6; }
    return p.addr == s.paddr;
}

// The chosen peer in the (re-read) list: -1 when it left the list
fn us_find(s: UpSel&) -> i64 {
    let b .= up_blocks[s.ub];
    let start = us_start(b, s.backup);
    let n = us_n(b, s.backup);
    let nstat = if s.backup { b.b_static } else { b.p_static };
    if s.peer >= start && s.peer < start + nstat { return s.peer; }
    if s.peer >= start && s.peer < start + n {
        if us_match_peer(s, up_peers[s.peer]) { return s.peer; }
    }
    for i in nstat..n {
        if us_match_peer(s, up_peers[start + i]) { return start + i; }
    }
    return -1;
}

// ngx_http_upstream_free_round_robin_peer
fn us_free(s: UpSel&, failed: bool) -> bool {
    if s.peer < 0 { return false; }
    if up_blocks[s.ub].zone < 0 { return us_free_local(s, failed); }
    loop {
        let ver = uz_pull(s.ub);
        let saved = s;
        let pi = us_find(s);
        if pi < 0 { s.peer = -1; if s.tries > 0 { s.tries--; } return false; }
        s.peer = pi;
        let d = us_free_local(s, failed);
        if uz_push(s.ub, ver) { return d; }
        s = saved;
    }
    return false;
}

// ngx_http_upstream_get_rr_peer_by_sid: the index in the current list of the peer with the hinted server ID,
// when it may be used (a draining peer may)
fn us_by_sid(s: UpSel&) -> i64 {
    if !s.has_hint { return -1; }
    let b .= up_blocks[s.ub];
    let start = us_start(b, s.backup);
    let n = us_n(b, s.backup);
    for i in n {
        let p .= up_peers[start + i];
        if !(p.sid[..] == s.hint[..]) { continue; }
        if us_tried(s, i) { return -1; }
        if p.down && !p.drain { return -1; }
        if p.max_fails > 0 && p.fails >= p.max_fails && ht_sec - p.checked <= p.fail_timeout { return -1; }
        if p.max_conns > 0 && p.conns >= p.max_conns { return -1; }
        return i;
    }
    return -1;
}

// pc->name: the configured text, or "addr:port" / "[addr]:port" of a resolved peer
fn us_peer_name(p: UpPeer&, out: u8[>..<]&) {
    if p.name.len > 0 { out.append(hs(p.name)); return; }
    in_ntop_port(out, p.fam, p.addr, p.a6, p.port);
}
