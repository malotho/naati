// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// The whole C surface (native/*.h), declared once. Every product build imports this module so the
// generated C defines each type the headers use.

struct IoEvent { token: u64, events: u32, rsv: u32 }
struct UrCqe { ud: u64, res: i32, flags: u32 }
struct FileStat { dev: u64, ino: u64, size: i64, mtime_ns: i64, ctime_ns: i64, mode: u32, rsv: u32 }
struct AcceptOut { fd: i32, peer: u32 }
struct ChildExit { pid: i32, kind: i32, code: i32, rsv: i32 }
struct HPeer { addr: u32, port: u32 }
extern fn hio_accept4(lfd: i32, out: HPeer&) -> i32;
extern fn hio_sockname4(fd: i32, out: HPeer&) -> i32;

// io.h
extern fn io_epoll_create() -> i32;
extern fn io_epoll_ctl(ep: i32, op: i32, fd: i32, token: u64, events: u32) -> i32;
extern fn io_epoll_wait(ep: i32, out: IoEvent[:], timeout_ms: i32) -> i32;
extern fn io_read(fd: i32, buf: u8[:]) -> i64;
extern fn io_write(fd: i32, a: const u8[:]) -> i64;
extern fn io_send_now(fd: i32, a: const u8[:]) -> i64;
extern fn io_copy(dst: u8[:], src: const u8[:]);
extern fn io_close(fd: i32);
extern fn io_shutdown_wr(fd: i32);
extern fn io_open_append(path: const u8[:]) -> i32;
extern fn io_open_trunc(path: const u8[:]) -> i32;
extern fn io_fchown_reg(fd: i32, uid: i32, gid: i32) -> i32;
extern fn io_chown_dir(path: const u8[:], uid: i32, gid: i32) -> i32;
extern fn io_stat(path: const u8[:], out: FileStat&) -> i32;
extern fn io_read_file(path: const u8[:], dst: u8[:]) -> i64;
extern fn io_time_ns() -> i64;
extern fn io_getpid() -> i64;
extern fn io_ignore_sigpipe();
extern fn io_strerror(e: i32, out: u8[>..]&);
extern fn io_isatty(fd: i32) -> i32;
extern fn io_slurp(path: const u8[:], out: u8[>..]&, stage: i32&) -> i64;
extern fn hio_geteuid() -> i32;

// re.h
extern fn re_compile(pat: const u8[:], caseless: i32) -> u64;
extern fn re_match(h: u64, subj: const u8[:], ovec: i32[:]) -> i32;

// proc.h
extern fn proc_block_signals() -> i32;
extern fn proc_signalfd() -> i32;
extern fn proc_read_signal(fd: i32) -> i32;
extern fn proc_wait_fd(fd: i32, timeout_ms: i32) -> i32;
extern fn proc_fork() -> i32;
extern fn proc_kill(pid: i32, sig: i32) -> i32;
extern fn proc_getpid() -> i64;
extern fn proc_reap(out: ChildExit&) -> i32;
extern fn proc_set_title(t: const u8[:]);
extern fn proc_env_set(name: const u8[:]) -> i32;

// tls.h
extern fn tls_errors(out: u8[>..]&);
extern fn tls_last_error() -> i64;
extern fn tls_has_error() -> i32;
extern fn tls_clear_errors();
extern fn tls_errno() -> i32;
extern fn tls_ctx_new(protocols: i64, server: i32) -> u64;
extern fn tls_ctx_free(x: u64);
extern fn tls_ctx_ciphers(x: u64, list: const u8[:], prefer: i32) -> i32;
extern fn tls_ctx_options(x: u64, set: u64, clear: u64);
extern fn tls_op_no_ticket() -> u64;
extern fn tls_op_compress() -> u64;
extern fn tls_conn_alpn(c: u64, protos: const u8[:], on: i32);
extern fn tls_ctx_cert_pause(x: u64, on: i32);
extern fn tls_ctx_ecdh_curve(x: u64, name: const u8[:]) -> i32;
extern fn tls_ctx_dhparam(x: u64, path: const u8[:]) -> i32;
extern fn tls_conf_begin(x: u64) -> u64;
extern fn tls_conf_type(cc: u64, key: const u8[:]) -> i32;
extern fn tls_conf_cmd(cc: u64, key: const u8[:], value: const u8[:]) -> i32;
extern fn tls_conf_finish(cc: u64, finish: i32) -> i32;
extern fn tls_ctx_timeout(x: u64, secs: i64);
extern fn tls_ctx_session_cache(x: u64, mode: i32, size: i64);
extern fn tls_ctx_client_sessions(x: u64);
extern fn tls_ctx_sid_ctx(x: u64, name: const u8[:], names: const u8[:]) -> i32;
extern fn tls_ctx_ticket_keys(x: u64, blob: const u8[:]);
extern fn tls_rand(out: u8[:]) -> i32;
extern fn tls_cleanse(b: u8[:]);
extern fn tls_ct_eq(a: const u8[:], b: const u8[:]) -> i32;
extern fn tls_chain_load(spec: const u8[:], ca: i32, err: u8[>..]&) -> u64;
extern fn tls_chain_free(h: u64);
extern fn tls_pkey_load(spec: const u8[:], password: const u8[:], havepw: i32, encrypted: i32&, err: u8[>..]&) -> u64;
extern fn tls_pkey_free(h: u64);
extern fn tls_use_cert(x: u64, conn: u64, chain: u64, pkey: u64) -> i32;
extern fn tls_chain_leaf(chain: u64) -> u64;
extern fn tls_ctx_verify(x: u64, mode_peer: i32, depth: i32) -> i32;
extern fn tls_ctx_add_ca(x: u64, chain: u64, client_list: i32) -> i32;
extern fn tls_crl_load(spec: const u8[:], err: u8[>..]&) -> u64;
extern fn tls_crl_free(h: u64);
extern fn tls_ctx_add_crl(x: u64, h: u64) -> i32;
extern fn tls_ctx_staple(x: u64, cert: u64, der: const u8[:]);
extern fn tls_conn_new(x: u64, fd: i32) -> u64;
extern fn tls_conn_client(x: u64, fd: i32) -> u64;
extern fn tls_free(c: u64);
extern fn tls_handshake(c: u64) -> i32;
extern fn tls_hello_done(c: u64, alert: i32);
extern fn tls_cert_done(c: u64, ok: i32);
extern fn tls_hello_ext(c: u64, kind: i32, out: u8[>..]&) -> i32;
extern fn tls_hello_session_id(c: u64, out: u8[>..]&);
extern fn tls_set_ctx(c: u64, x: u64);
extern fn tls_set_host_name(c: u64, name: const u8[:]) -> i32;
extern fn tls_set_alpn(c: u64, protos: const u8[:]) -> i32;
extern fn tls_no_ticket(c: u64) -> i32;
extern fn tls_stage_session(c: u64, id: const u8[:], der: const u8[:]);
extern fn tls_take_session(c: u64, id: u8[>..]&, out: u8[>..]&) -> i32;
extern fn tls_take_removed(id: u8[>..]&) -> i32;
extern fn tls_set_session(c: u64, der: const u8[:]) -> i32;
extern fn tls_session_expiry(der: const u8[:]) -> i64;
extern fn tls_handshakes_started(c: u64) -> i32;
extern fn tls_read(c: u64, buf: u8[:]) -> i64;
extern fn tls_write(c: u64, buf: const u8[:]) -> i64;
extern fn tls_ktls_send(c: u64) -> i32;
extern fn tls_sendfile(c: u64, fd: i32, off: i64, n: i64) -> i64;
extern fn tls_shutdown(c: u64, quiet: i32) -> i32;
extern fn tls_pending(c: u64) -> i32;
extern fn tls_peek(c: u64, buf: u8[:]) -> i64;
extern fn tls_in_init(c: u64) -> i32;
extern fn tls_protocol(c: u64, out: u8[>..]&);
extern fn tls_cipher(c: u64, out: u8[>..]&);
extern fn tls_ciphers(c: u64, out: u8[>..]&);
extern fn tls_curve(c: u64, out: u8[>..]&);
extern fn tls_curves(c: u64, out: u8[>..]&);
extern fn tls_sigalg(c: u64, out: u8[>..]&);
extern fn tls_client_sigalg(c: u64, out: u8[>..]&);
extern fn tls_session_id(c: u64, out: u8[>..]&);
extern fn tls_session_reused(c: u64) -> i32;
extern fn tls_server_name(c: u64, out: u8[>..]&);
extern fn tls_alpn(c: u64, out: u8[>..]&);
extern fn tls_version(c: u64) -> i32;
extern fn tls_peer_cert(c: u64, what: i32, out: u8[>..]&) -> i32;
extern fn tls_verify_result(c: u64, out: u8[>..]&) -> i64;
extern fn tls_check_host(c: u64, name: const u8[:]) -> i32;
extern fn tls_peer_has_cert(c: u64) -> i32;
extern fn tls_13_track(c: u64);
extern fn tls_13_untrack(c: u64);
extern fn tls_13_commit(c: u64);
extern fn tls_13_handoff(c: u64, tx_out: u8[:], rx_out: u8[:], tx_seq: u64&, rx_seq: u64&) -> i32;
extern fn tls_hkdf_expand(sha384: i32, secret: const u8[:], info: const u8[:], out: u8[:]) -> i32;
extern fn tls_aead_new(cid: i32, enc: i32, key: const u8[:]) -> u64;
extern fn tls_aead_rekey(h: u64, enc: i32, key: const u8[:]) -> i32;
extern fn tls_aead_free(h: u64);
extern fn tls_aead_seal(h: u64, nonce: const u8[:], aad: const u8[:], pt: const u8[:], inner_ct: i32, out: u8[:]) -> i32;
extern fn tls_aead_seal2(h: u64, iv: const u8[:], seq: u64, pt1: const u8[:], pt2: const u8[:], inner_ct: i32, out: u8[:]) -> i32;
extern fn tls_aead_open(h: u64, nonce: const u8[:], aad: const u8[:], ct: const u8[:], out: u8[:]) -> i32;
extern fn tls_conn_quic(x: u64, tp: const u8[:]) -> u64;
extern fn tls_quic_feed(c: u64, rec: const u8[:]) -> i32;
extern fn tls_quic_take(c: u64, level: i32&, out: u8[>..]&) -> i32;
extern fn tls_quic_alert(c: u64, level: i32&) -> i32;
extern fn tls_quic_peer_tp(c: u64, out: u8[>..]&) -> i32;
extern fn tls_quic_secret(c: u64, which: i32, out: u8[:]) -> i32;
extern fn tls_hkdf_extract(sha384: i32, salt: const u8[:], ikm: const u8[:], out: u8[:]) -> i32;
extern fn tls_hp_new(cid: i32, hp_key: const u8[:]) -> u64;
extern fn tls_hp_free(h: u64);
extern fn tls_hp_mask(h: u64, cid: i32, sample: const u8[:], out5: u8[:]) -> i32;

// native.h
extern fn ngx_build_info(out: u8[>..]&);
extern fn ngx_ssl_build(out: u8[>..]&);
extern fn ngx_ssl_running(out: u8[>..]&);

struct SigInfo { signo: i32, pid: i32 }
struct RLim { soft: i64, hard: i64 }
extern fn proc_read_siginfo(fd: i32) -> SigInfo;
extern fn proc_daemonize() -> i32;
extern fn proc_os_release(out: u8[>..]&);
extern fn proc_getrlimit_nofile() -> RLim;
extern fn proc_setrlimit_nofile(n: i64) -> i32;
extern fn proc_setaffinity(mask: const u8[:]) -> i32;
extern fn proc_getaffinity(out: u8[:]) -> i32;
extern fn proc_chdir(path: const u8[:]) -> i32;
extern fn proc_log_time(secs: i64, out: u8[>..]&);
extern fn proc_dup2(a: i32, b: i32) -> i32;
extern fn proc_lookup_user(name: const u8[:], uid: i32&, gid: i32&) -> i32;
extern fn proc_lookup_group(name: const u8[:], gid: i32&) -> i32;
extern fn proc_drop_privs(user: const u8[:], uid: i32, gid: i32) -> i32;
extern fn io_glob(pattern: const u8[:], out: u8[>..]&) -> i32;
extern fn io_malloc_trim();
extern fn io_malloc_tune();

// shm.h
extern fn shm_create(size: i64) -> i32;
extern fn shm_destroy(z: i32) -> i32;
extern fn shm_lock(z: i32, off: i64) -> i32;
extern fn shm_unlock(z: i32, off: i64) -> i32;
extern fn shm_force_unlock(z: i32, off: i64, pid: i32) -> i32;
extern fn shm_add(z: i32, off: i64, delta: i64) -> i64;
extern fn shm_load(z: i32, off: i64) -> i64;
extern fn shm_cas(z: i32, off: i64, expect: i64, desired: i64) -> i32;
extern fn shm_read(z: i32, off: i64, out: u8[:]) -> i64;
extern fn shm_write_if(z: i32, off: i64, expect: i64, data: const u8[:]) -> i64;
extern fn shm_repair(z: i32, off: i64, expect_odd: i64, replacement: const u8[:]) -> i32;
extern fn tls_ocsp_url(cert: u64, out: u8[>..]&) -> i32;
extern fn tls_ocsp_issuer(x: u64, cert: u64) -> u64;
extern fn tls_x509_free(h: u64);
extern fn tls_ocsp_request(cert: u64, issuer: u64, out: u8[>..]&) -> i32;
extern fn tls_ocsp_verify(der: const u8[:], cert: u64, issuer: u64, x: u64, chain: u64, flags: i32, st: i32&, valid: i64&) -> i32;
extern fn tls_ctx_chain_of(x: u64, cert: u64) -> u64;
extern fn tls_ocsp_parses(der: const u8[:]) -> i32;
extern fn tls_ocsp_chain(c: u64, err: i32&) -> u64;
extern fn tls_chain_count(chain: u64) -> i32;
extern fn tls_chain_at(chain: u64, i: i32) -> u64;
extern fn tls_ocsp_key(cert: u64, issuer: u64, out: u8[>..]&) -> i32;

// upstream.h (IPv6 and dual-stack resolution)
extern fn uio_socket6() -> i32;
extern fn uio_connect6(fd: i32, addr16: const u8[:], port: i32) -> i32;
extern fn uio_bind6(fd: i32, addr16: const u8[:], port: i32) -> i32;
extern fn uio_transparent6(fd: i32) -> i32;
extern fn uio_udp_connect6(addr16: const u8[:], port: i32) -> i32;
extern fn uio_resolve_all(host: const u8[:], out: u8[>..]&) -> i32;
extern fn uio_mkdir(path: const u8[:], mode: i32) -> i32;

// uring.h
extern fn ur_setup(rx_arena: u8[:]) -> i32;
extern fn ur_shutdown();
extern fn ur_fixed_set(slot: i32, fd: i32) -> i32;
extern fn ur_sq_pending() -> i32;
extern fn ur_madvise_drop(buf: const u8[:]);
extern fn ur_submit_now() -> i32;
extern fn ur_prep_poll_one(fd: i32, mask: u32, ud: u64) -> i32;
extern fn ur_prep_accept_multi(lfd: i32, ud: u64) -> i32;
extern fn ur_prep_recv_once(fd: i32, ud: u64) -> i32;
extern fn ur_prep_recv_multi(fd: i32, ud: u64) -> i32;
extern fn ur_prep_send(fd: i32, buf: const u8[:], more: i32, fixed: i32, ud: u64) -> i32;
extern fn ur_prep_send_and_close(fd: i32, buf: const u8[:], rxc: i32, ud: u64) -> i32;
extern fn ur_prep_write_append(fd: i32, buf: const u8[:], ud: u64) -> i32;
extern fn ur_prep_close(fd: i32) -> i32;
extern fn ur_prep_cancel_fd(fd: i32) -> i32;
extern fn ur_prep_cancel_ud(target_ud: u64) -> i32;
extern fn ur_prep_cancel_and_close(fd: i32) -> i32;
extern fn ur_prep_shutdown_wr(fd: i32) -> i32;
extern fn ur_pbuf_recycle(bid: i32);
extern fn ur_submit_wait(out: UrCqe[:], timeout_ms: i32) -> i32;
extern fn ur_peer_any(fd: i32, out: u8[:]) -> i32;

// Read-only .rodata zero block for grow-only u8[>..] lazy slab growth without triggering shrink analysis.
const ZERO_256: u8[256] = [0; 256];
inline fn zero_grow(b: u8[>..]&, want: i64) {
    while b.len < want { b.append(ZERO_256[..]); }
}
