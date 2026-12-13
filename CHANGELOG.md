# Changelog

All notable changes to **naati** are documented in this file.

## [0.1.12] - 2026-12-13

### Compatibility & Core Fixes (PR #31)
- **Compiled-in FHS defaults & temp/cache directory setup (#14, #15):** Added `HTTP_LOG_PATH`, `CLIENT_BODY_TEMP_PATH`, `PROXY_TEMP_PATH`, `FASTCGI_TEMP_PATH`, `UWSGI_TEMP_PATH`, `SCGI_TEMP_PATH`, `NGX_USER`, and `NGX_GROUP` build overrides in `Makefile` and `src/core/build_conf.goose` (automatically regenerated when Make build-flag overrides change), wired them into Dockerfiles and CI/release builds (`NGX_USER=nginx`, `NGX_GROUP=nginx`), and ensured master creates and chowns all five temp paths and cache paths before forking workers.
- **Worker user fallback:** When `user` is omitted and running as root, workers drop privileges to the compiled-in `NGX_USER` and fall back to `nobody` if that user does not exist on the host.
- **Config `types {}` merging (#16):** Merging multiple `types {}` blocks in the same context now extends the MIME table instead of replacing prior entries.
- **Early upstream response & keepalive safety (#17):** Read early upstream responses before closing on `EPIPE`/`ECONNRESET` while keeping `request_body_sent` false so incomplete sockets are never returned to keepalive pools, and guard against chunk re-parsing after internal redirects from aborted request bodies.
- **Process title & signals (#18, #19):** Relocated `environ` in `proc_set_title` so master and worker process titles are not truncated, and emitted the standard `"signal process started"` notice on `-s` signals.
- **Missing index diagnostics (#21):** Log the full missing index filename in `hx_index`.
- **Compression `*_types` matching (#22):** Preserved implicit `text/html` matching in `bf_type_ok` when `gzip_types` or sibling `*_types` directives are configured.
- **OpenShift unprivileged permissions (#23):** Set group `0` ownership and `g=u` (`0775`/`0664`) permissions in `docker/Dockerfile.unprivileged` for arbitrary UID compatibility (verified under `--user 1000650000:0`).
- **Aborted upstream request bodies (#24):** Marked aborted upstream request bodies so `hn_discard_body` does not emit spurious chunked-body errors.
- **Log reopen & symlink-safe ownership (#26):** Reopened and chowned access and error logs in master on `SIGUSR1` before signaling workers (including cache processes), using symlink-safe `io_fchown_reg` (`fstat` `S_ISREG` + `fchown`) and `io_chown_dir` (`O_DIRECTORY | O_NOFOLLOW` + `fchown`) so `/dev/stdout` and `/dev/stderr` symlinks are never chowned.
- **Per-file `access_log` buffering (#29):** Implemented per-file `access_log` `buffer=` and `flush=` buffering (16 MiB per-file cap) and timer flushing across HTTP and Stream, allowing independent buffering settings for the same path.
- **Spilled upstream request bodies (#30):** Deferred FastCGI and chunked upstream record/chunk trailers until `bto == bend` so spilled request bodies are never corrupted mid-payload.

### Packaging & Docker Drop-In Fixes (PR #31)
- **Config preservation in `naati-nginx-compat` (#27):** Shipped default compat configs under `/usr/share/naati/nginx-compat/` and seeded `/etc/nginx/` in `postinstall` (`.deb`) and `%posttrans` (`.rpm`) only when absent, preserving existing distro/custom `nginx.conf`, `sites-enabled/*`, `conf.d/*.conf`, and `/var/log/nginx` ownership without conffile prompts. `naati` marks `/etc/naati/*` with `noreplace`.
- **Logrotate separation & repair (#28):** Scoped `/etc/logrotate.d/naati` to `/var/log/naati/*.log` (`naati:naati`), shipped `/etc/logrotate.d/nginx` separately (`nginx:nginx`), and repaired leftover disabled `invoke-rc.d nginx rotate` postrotate hooks after `nginx-common` removal.

### Documentation & Release Metadata
- Added `CHANGELOG.md` and `version: "0.1.12"` in `CITATION.cff`.
- Updated installation, container, Kubernetes `preStop` drain (`sleep 5 && /usr/sbin/nginx -s quit`), migration packaging notes, `Makefile` FHS/user reference, behavioral notes (`open_file_cache` freshness `#20`, HTTP/3 `$http_host` from `:authority` `#25`, `<pid>#0:` log format `#19`, `NGX_USER` fallback, and 16 MiB `access_log` buffer cap), and codebase line counts (`69,226` lines: `65,470` Goose + `3,756` C).

## [0.1.11] - 2026-12-10
- Added full dual-stack IPv6 support across HTTP/1.1, HTTP/2, HTTP/3 (QUIC), upstreams, DNS `resolver`, upstream `zone` resolution, `stream` TCP/UDP, `mail`, OCSP failover, UDP `syslog`, and `listen` port ranges (`#12`), plus updated HttpArena and v0.1.11 bare-metal benchmarks (`#13`).

## [0.1.10] - 2026-12-08
- Hardened media/VOD (`mp4`, `flv`), edge cache/slice, AI/gRPC gateways, and TLS/HTTP/3.

## [0.1.9] - 2026-12-07
- Bundled NGINX `mime.types` and gateway params, added repository-wide Apache-2.0 / SPDX compliance checks, and linked `malotho/naati-examples`.

## [0.1.8] - 2026-12-06
- Added cpuset-aware affinity, delayed fixed-fd registration, 512 KiB pbuf, in-place AEAD, QUIC stream reuse, and mallopt tuning.
