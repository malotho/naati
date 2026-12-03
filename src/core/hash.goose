// Keyed SipHash-1-3 hashing (hash-flooding DoS protection), constant-time secret comparison,
// and CRLF/NUL injection checks.
// Every worker re-seeds (hash_k0, hash_k1) via CSPRNG right after fork; shared-memory zones
// carry their own master-seeded (k0, k1) in LzZone/LzLive so all workers agree across reloads.
import std;
import core.sys;

var hash_k0: u64 = 0x736f6d6570736575;
var hash_k1: u64 = 0x646f72616e646f6d;

checkfree inline fn hash_rd64(b: const u8[:], off: i64) -> u64 {
    let e = off + 8;
    if off < 0 || e < off || e > b.len { return 0; }
    let s = b[off..e];
    if s.len < 8 { return 0; }
    return s[0]
        | ((s[1] as u64) << 8)
        | ((s[2] as u64) << 16)
        | ((s[3] as u64) << 24)
        | ((s[4] as u64) << 32)
        | ((s[5] as u64) << 40)
        | ((s[6] as u64) << 48)
        | ((s[7] as u64) << 56);
}

fn hash_gen_key(k0: u64&, k1: u64&) {
    var b: u8[16] = [0; 16];
    if tls_rand(b[..]) != 0 {
        k0 = hash_rd64(b[..], 0);
        k1 = hash_rd64(b[..], 8);
        tls_cleanse(b[..]);
        if k0 != 0 || k1 != 0 { return; }
    }
    let t = io_time_ns() as! u64;
    let p = proc_getpid() as! u64;
    k0 = (t ^ (p * 0x9e3779b97f4a7c15)) ^ 0x736f6d6570736575;
    k1 = ((t >> 17) ^ (p * 0xbf58476d1ce4e5b9)) ^ 0x646f72616e646f6d;
}

fn hash_init_seed() {
    hash_gen_key(hash_k0, hash_k1);
}

checkfree inline fn sip_rotl(v: u64, b: u64) -> u64 {
    return (v << b) | (v >> (64 - b));
}

checkfree inline fn sip_round(v0: u64&, v1: u64&, v2: u64&, v3: u64&) {
    v0 += v1; v1 = sip_rotl(v1, 13); v1 ^= v0; v0 = sip_rotl(v0, 32);
    v2 += v3; v3 = sip_rotl(v3, 16); v3 ^= v2;
    v0 += v3; v3 = sip_rotl(v3, 21); v3 ^= v0;
    v2 += v1; v1 = sip_rotl(v1, 17); v1 ^= v2; v2 = sip_rotl(v2, 32);
}

checkfree inline fn sip_block(v0: u64&, v1: u64&, v2: u64&, v3: u64&, m: u64) {
    v3 ^= m;
    sip_round(v0, v1, v2, v3);
    v0 ^= m;
}

// Kept out-of-line so hot H1/H2/TLS dispatchers do not duplicate 38 full SipHash bodies into I-cache.
checkfree fn sip_feed(v0: u64&, v1: u64&, v2: u64&, v3: u64&, data: const u8[:]) {
    var rem = data;
    while rem.len >= 8 {
        let s = rem[..8];
        if s.len < 8 { break; }
        let m: u64 = s[0]
            | ((s[1] as u64) << 8)
            | ((s[2] as u64) << 16)
            | ((s[3] as u64) << 24)
            | ((s[4] as u64) << 32)
            | ((s[5] as u64) << 40)
            | ((s[6] as u64) << 48)
            | ((s[7] as u64) << 56);
        sip_block(v0, v1, v2, v3, m);
        rem = rem[8..];
    }
    var tail: u64 = ((data.len as! u64) & 0xff) << 56;
    if rem.len == 7 {
        tail |= (rem[6] as u64) << 48;
        tail |= (rem[5] as u64) << 40;
        tail |= (rem[4] as u64) << 32;
        tail |= (rem[3] as u64) << 24;
        tail |= (rem[2] as u64) << 16;
        tail |= (rem[1] as u64) << 8;
        tail |= rem[0];
    } else if rem.len == 6 {
        tail |= (rem[5] as u64) << 40;
        tail |= (rem[4] as u64) << 32;
        tail |= (rem[3] as u64) << 24;
        tail |= (rem[2] as u64) << 16;
        tail |= (rem[1] as u64) << 8;
        tail |= rem[0];
    } else if rem.len == 5 {
        tail |= (rem[4] as u64) << 32;
        tail |= (rem[3] as u64) << 24;
        tail |= (rem[2] as u64) << 16;
        tail |= (rem[1] as u64) << 8;
        tail |= rem[0];
    } else if rem.len == 4 {
        tail |= (rem[3] as u64) << 24;
        tail |= (rem[2] as u64) << 16;
        tail |= (rem[1] as u64) << 8;
        tail |= rem[0];
    } else if rem.len == 3 {
        tail |= (rem[2] as u64) << 16;
        tail |= (rem[1] as u64) << 8;
        tail |= rem[0];
    } else if rem.len == 2 {
        tail |= (rem[1] as u64) << 8;
        tail |= rem[0];
    } else if rem.len == 1 {
        tail |= rem[0];
    }
    sip_block(v0, v1, v2, v3, tail);
}

checkfree inline fn sip_finish(v0: u64&, v1: u64&, v2: u64&, v3: u64&) -> u64 {
    v2 ^= 0xff;
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

checkfree fn siphash13(k0: u64, k1: u64, data: const u8[:]) -> u64 {
    var v0: u64 = 0x736f6d6570736575 ^ k0;
    var v1: u64 = 0x646f72616e646f6d ^ k1;
    var v2: u64 = 0x6c7967656e657261 ^ k0;
    var v3: u64 = 0x7465646279746573 ^ k1;
    sip_feed(v0, v1, v2, v3, data);
    return sip_finish(v0, v1, v2, v3);
}

checkfree fn hash_keyed(data: const u8[:]) -> u64 {
    return siphash13(hash_k0, hash_k1, data);
}

checkfree fn hash_keyed_u64(x: u64, data: const u8[:]) -> u64 {
    var v0: u64 = 0x736f6d6570736575 ^ hash_k0;
    var v1: u64 = 0x646f72616e646f6d ^ hash_k1;
    var v2: u64 = 0x6c7967656e657261 ^ hash_k0;
    var v3: u64 = 0x7465646279746573 ^ hash_k1;
    sip_block(v0, v1, v2, v3, x);
    sip_feed(v0, v1, v2, v3, data);
    return sip_finish(v0, v1, v2, v3);
}

checkfree fn hash_keyed2(a: u64, b: u64, s1: const u8[:], s2: const u8[:]) -> u64 {
    var v0: u64 = 0x736f6d6570736575 ^ hash_k0;
    var v1: u64 = 0x646f72616e646f6d ^ hash_k1;
    var v2: u64 = 0x6c7967656e657261 ^ hash_k0;
    var v3: u64 = 0x7465646279746573 ^ hash_k1;
    sip_block(v0, v1, v2, v3, a);
    sip_block(v0, v1, v2, v3, b);
    sip_feed(v0, v1, v2, v3, s1);
    sip_feed(v0, v1, v2, v3, s2);
    return sip_finish(v0, v1, v2, v3);
}

checkfree inline fn hash_u64(x: u64) -> u64 {
    var v0: u64 = 0x736f6d6570736575 ^ hash_k0;
    var v1: u64 = 0x646f72616e646f6d ^ hash_k1;
    var v2: u64 = 0x6c7967656e657261 ^ hash_k0;
    var v3: u64 = 0x7465646279746573 ^ hash_k1;
    sip_block(v0, v1, v2, v3, x);
    return sip_finish(v0, v1, v2, v3);
}

// Fast CSPRNG-keyed 64-bit hash ONLY for private per-worker direct-mapped fixed-slot memos
// (O(1) single-slot probe, zero collision chains, exact key byte verification on every hit).
checkfree inline fn hash_fast_mix(h0: u64, x: u64) -> u64 {
    var h = h0 ^ x;
    h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9;
    return h ^ (h >> 27);
}

checkfree inline fn hash_fast_bytes(h0: u64, data: const u8[:]) -> u64 {
    var h = h0 ^ (data.len as! u64);
    var rem = data;
    while rem.len >= 8 {
        h = hash_fast_mix(h, hash_rd64(rem, 0));
        rem = rem[8..];
    }
    if rem.len > 0 {
        var tail: u64 = 0;
        var sh: u64 = 0;
        for ch in rem {
            tail |= (ch as u64) << sh;
            sh += 8;
        }
        h = hash_fast_mix(h, tail);
    }
    return h;
}

checkfree inline fn hash_fast(data: const u8[:]) -> u64 {
    let h = hash_fast_bytes(hash_k0, data);
    return hash_fast_mix(h, hash_k1);
}

checkfree inline fn hash_fast_u64(x: u64, data: const u8[:]) -> u64 {
    let h = hash_fast_bytes(hash_fast_mix(hash_k0, x), data);
    return hash_fast_mix(h, hash_k1);
}

checkfree inline fn hash_fast2(a: u64, b: u64, s1: const u8[:], s2: const u8[:]) -> u64 {
    var h = hash_fast_mix(hash_k0, a ^ (b * 0x9e3779b97f4a7c15));
    h = hash_fast_bytes(h, s1);
    h = hash_fast_bytes(h, s2);
    return hash_fast_mix(h, hash_k1);
}

// Checkfree inline non-overlapping copy: avoids PLT memmove call overhead on short slices (<= 64 B).
checkfree inline fn pf_copy(dst: u8[:], src: const u8[:]) {
    let n = src.len;
    if n <= 0 || n > dst.len { return; }
    let d = dst[..n];
    if n <= 64 {
        for ch, i in src { d[i] = ch; }
    } else {
        d.move_from(src);
    }
}

// Checkfree inline 8-byte word equality: avoids PLT memcmp call overhead on hot repeat checks.
checkfree inline fn pf_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var ra = a;
    var rb = b;
    while ra.len >= 8 && rb.len >= 8 {
        if hash_rd64(ra, 0) != hash_rd64(rb, 0) { return false; }
        ra = ra[8..];
        rb = rb[8..];
    }
    for ch, i in ra {
        if i >= rb.len || ch != rb[i] { return false; }
    }
    return true;
}

// Constant-time byte comparison backed by OpenSSL CRYPTO_memcmp (immune to compiler short-circuiting).
inline fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    return tls_ct_eq(a, b) != 0;
}

// True iff s contains no NUL, CR, or LF bytes (prevents HTTP response/header/protocol splitting).
var pf_crlf_nul_bs = byte_set("");
var pf_crlf_nul_ok: bool = false;

inline fn no_crlf_nul(s: const u8[:]) -> bool {
    if s.len >= 16 {
        if !pf_crlf_nul_ok {
            var m: bool[256] = [false; 256];
            m[0] = true; m[10] = true; m[13] = true;
            pf_crlf_nul_bs = byte_set(m);
            pf_crlf_nul_ok = true;
        }
        return find_any(s, pf_crlf_nul_bs) < 0;
    }
    for c in s {
        if c == 0 || c == 13 || c == 10 { return false; }
    }
    return true;
}

// True iff s contains no NUL, CR, or non-obs-fold LF (permits only "\n\t" continuation as used by $ssl_client_cert).
checkfree inline fn no_header_split(s: const u8[:]) -> bool {
    var prev_lf = false;
    for c in s {
        if prev_lf {
            if c != 9 { return false; }
            prev_lf = false;
            continue;
        }
        if c == 0 || c == 13 { return false; }
        if c == 10 { prev_lf = true; }
    }
    return !prev_lf;
}
