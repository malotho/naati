// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Key sets with host-name wildcards: what NGINX builds with ngx_hash_add_key / ngx_hash_init /
// ngx_hash_wildcard_init and searches with ngx_hash_find_combined (map, valid_referers). A set is a contiguous
// range of hk_ents; exact keys are found through an open-addressing table, wildcards by the longest match.
import std;
import conf.http_conf;

let HK_EXACT = 0;
let HK_HEAD = 1;      // "*.example.com" (dot false) or ".example.com" (dot true): key is "example.com"
let HK_TAIL = 2;      // "www.example.*": key is "www.example"

struct HkEnt { kind: i64, key: HStr, val: i64, dot: bool }
var hk_ents: HkEnt[>..<] = [];
var hk_tab: i32[>..<] = [];

struct HkSet { start: i64 = 0, n: i64 = 0, tab: i64 = 0, tab_n: i64 = 0, wc: bool = false }

fn hk_reset() {
    hk_ents.clear();
    hk_tab.clear();
}

fn hk_hash(s: const u8[:]) -> u64 {
    var h: u64 = 0xcbf29ce484222325;
    for c in s { h = (h ^ c) * 0x100000001b3; }
    return h ^ (h >> 29);
}

// Table of the exact keys of the set being filled (duplicate checks while a large map is read).
var hk_bt: i32[>..<] = [];
var hk_bt_cnt: i64 = 0;

fn hk_bt_put(set: HkSet&, i: i64) {
    let mask = hk_bt.len - 1;
    var p = (hk_hash(hs(hk_ents[set.start + i].key)) & (mask as u64)) as i64;
    while hk_bt[p] != 0 { p = (p + 1) & mask; }
    hk_bt[p] = (i + 1) as i32;
}

fn hk_bt_add(set: HkSet&, i: i64) {
    hk_bt_cnt++;
    if 2 * hk_bt_cnt > hk_bt.len {
        let size = hk_bt.len * 2;
        hk_bt.clear();
        hk_bt.resize(size, 0);
        for k in set.n { if hk_ents[set.start + k].kind == HK_EXACT { hk_bt_put(set, k); } }
        return;
    }
    hk_bt_put(set, i);
}

fn hk_has(set: HkSet&, kind: i64, key: const u8[:]) -> bool {
    if kind == HK_EXACT {
        let mask = hk_bt.len - 1;
        var p = (hk_hash(key) & (mask as u64)) as i64;
        loop {
            let i = hk_bt[p];
            if i == 0 { return false; }
            if hs(hk_ents[set.start + i - 1].key) == key { return true; }
            p = (p + 1) & mask;
        }
    }
    if !set.wc { return false; }
    for i in set.n {
        let e .= hk_ents[set.start + i];
        if e.kind == kind && hs(e.key) == key { return true; }
    }
    return false;
}

// ngx_hash_add_key: 0 ok, 1 NGX_DECLINED (invalid hostname or wildcard), 2 NGX_BUSY (conflicting parameter).
// The set being filled must be the last one that entries were added to.
fn hk_add(set: HkSet&, key0: const u8[:], val: i64, wildcard: bool) -> i64 {
    if set.n == 0 { set.start = hk_ents.len; hk_bt.clear(); hk_bt.resize(64, 0); hk_bt_cnt = 0; }
    var key: u8[>..<] = [];
    for c in key0 { key.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
    var kind = HK_EXACT;
    var dot = false;
    var lo = 0;
    var hi = key.len;
    if wildcard {
        var stars = 0;
        for c, i in key {
            if c == '*' { stars++; if stars > 1 { return 1; } }
            if c == '.' && i + 1 < key.len && key[i + 1] == '.' { return 1; }
            if c == 0 { return 1; }
        }
        if key.len > 1 && key[0] == '.' { kind = HK_HEAD; dot = true; lo = 1; }
        else if key.len > 2 && key[0] == '*' && key[1] == '.' { kind = HK_HEAD; lo = 2; }
        else if key.len > 2 && key[key.len - 2] == '.' && key[key.len - 1] == '*' { kind = HK_TAIL; hi = key.len - 2; }
        else if stars != 0 { return 1; }
    }
    let k = key[lo..hi];
    if kind == HK_EXACT || dot {
        // ".example.com" is also the exact name "example.com"
        if hk_has(set, HK_EXACT, k) { return 2; }
    }
    if kind != HK_EXACT && hk_has(set, kind, k) { return 2; }
    let ks = hs_add(k);
    if kind == HK_EXACT || dot { hk_ents.push(HkEnt { kind: HK_EXACT, key: ks, val: val, dot: false }); set.n++; hk_bt_add(set, set.n - 1); }
    if kind != HK_EXACT { hk_ents.push(HkEnt { kind: kind, key: ks, val: val, dot: dot }); set.n++; set.wc = true; }
    return 0;
}

// Builds the exact-key table once the set is complete.
fn hk_build(set: HkSet&) {
    var n = 0;
    for i in set.n { if hk_ents[set.start + i].kind == HK_EXACT { n++; } }
    set.tab = hk_tab.len;
    set.tab_n = 0;
    if n == 0 { return; }
    var size = 4;
    while size < 2 * n { size *= 2; }
    set.tab_n = size;
    hk_tab.resize(set.tab + size, 0);
    for i in set.n {
        let e .= hk_ents[set.start + i];
        if e.kind != HK_EXACT { continue; }
        var p = (hk_hash(hs(e.key)) & ((size - 1) as u64)) as i64;
        while hk_tab[set.tab + p] != 0 { p = (p + 1) & (size - 1); }
        hk_tab[set.tab + p] = (i + 1) as i32;
    }
}

// ngx_hash_find_combined for a lowercased name: the value, or -1.
fn hk_find(set: HkSet&, name: const u8[:]) -> i64 {
    if set.tab_n > 0 {
        let mask = set.tab_n - 1;
        var p = (hk_hash(name) & (mask as u64)) as i64;
        loop {
            let i = hk_tab[set.tab + p];
            if i == 0 { break; }
            let e .= hk_ents[set.start + i - 1];
            if hs(e.key) == name { return e.val; }
            p = (p + 1) & mask;
        }
    }
    if !set.wc || name.len == 0 { return -1; }
    // wildcard head: the longest suffix; "*.x" needs a label before it, ".x" also matches "x" itself
    var best = -1;
    var blen = -1;
    for i in set.n {
        let e .= hk_ents[set.start + i];
        if e.kind != HK_HEAD { continue; }
        let k = hs(e.key);
        if k.len <= blen { continue; }
        if name.len == k.len {
            if e.dot && name == k { best = e.val; blen = k.len; }
        } else if name.len > k.len && name[name.len - k.len - 1] == '.' && name[name.len - k.len..] == k {
            best = e.val; blen = k.len;
        }
    }
    if best >= 0 { return best; }
    for i in set.n {
        let e .= hk_ents[set.start + i];
        if e.kind != HK_TAIL { continue; }
        let k = hs(e.key);
        if k.len <= blen { continue; }
        if name.len > k.len + 1 && name[k.len] == '.' && name[..k.len] == k { best = e.val; blen = k.len; }
    }
    return best;
}
