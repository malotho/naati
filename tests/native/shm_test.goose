// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Multi-process test of native/shm.h: 4 forked workers x (100k atomic adds + 20k seqlock read-modify-write
// increments of a shared record + 20k locked increments); totals must be exact. Then force-unlock of a
// lock left by a dead process.
import std;
import core.sys;

struct Rec { hits: i64, bytes: i64 }

fn record_inc(z: i32) {
    loop {
        var raw: u8[16] = [0; 16];
        let v = shm_read(z, 64, raw);
        if v < 0 { continue; }
        var r = Rec { hits: 0, bytes: 0 };
        var hb = from_le(raw[0..8]);
        var bb = from_le(raw[8..16]);
        r.hits = hb + 1;
        r.bytes = bb + 10;
        var out: u8[16] = [0; 16];
        to_le(out[0..8], r.hits);
        to_le(out[8..16], r.bytes);
        if shm_write_if(z, 64, v, out) >= 0 { return; }
    }
}

fn from_le(b: const u8[:]) -> i64 {
    var v: i64 = 0;
    var i = 7;
    while i >= 0 { v = (v << 8) | (b[i] as i64); i--; }
    return v;
}
fn to_le(b: u8[:], v: i64) { for i in 8 { b[i] = ((v >> (i * 8)) & 255) as u8; } }

fn main() {
    let z = shm_create(4096);
    if z < 0 { print("FAIL shm_create ", z); exit(1); }
    var pids: i32[>..<] = [];
    for w in 4 {
        let p = proc_fork();
        if p == 0 {
            for i in 100000 { shm_add(z, 0, 1); }
            for i in 20000 { record_inc(z); }
            for i in 20000 { shm_lock(z, 8); let c = shm_load(z, 16); shm_cas(z, 16, c, c + 1); shm_unlock(z, 8); }
            exit(0);
        }
        pids.push(p);
    }
    var ce = ChildExit { pid: 0, kind: 0, code: 0, rsv: 0 };
    var done = 0;
    while done < 4 { if proc_reap(ce) > 0 { done++; } else { proc_wait_fd(-1, 10); } }
    let adds = shm_load(z, 0);
    var raw: u8[16] = [0; 16];
    shm_read(z, 64, raw);
    let hits = from_le(raw[0..8]);
    let locked = shm_load(z, 16);
    if adds == 400000 { print("PASS atomic add 400000"); } else { print("FAIL atomic add ", adds); }
    if hits == 80000 && from_le(raw[8..16]) == 800000 { print("PASS seqlock rmw 80000"); } else { print("FAIL seqlock rmw ", hits); }
    if locked == 80000 { print("PASS lock 80000"); } else { print("FAIL lock ", locked); }
    // a process takes the lock and dies
    let p = proc_fork();
    if p == 0 { shm_lock(z, 24); exit(0); }
    while proc_reap(ce) == 0 { proc_wait_fd(-1, 10); }
    let freed = shm_force_unlock(z, 24, p);
    shm_lock(z, 24);
    shm_unlock(z, 24);
    if freed == 1 { print("PASS force unlock of dead holder"); } else { print("FAIL force unlock ", freed); }
}
