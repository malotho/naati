# Contributing to naati

Thank you for your interest in contributing to **naati** ([github.com/malotho/naati](https://github.com/malotho/naati))!

## License

**naati** is licensed under the [Apache License 2.0](LICENSE). Under Section 5 of the Apache License 2.0, any contribution intentionally submitted for inclusion in the project is licensed under the same Apache-2.0 terms with no separate CLA required.

## Engineering Rules

- **No Python anywhere** in the build, tooling, or test workflow.
- **C lives only in `native/*.h`** as thin OS and library bindings (OpenSSL, PCRE2, zlib, `libcrypt`). All event-loop, state, protocol, configuration, shared-zone, and supervision logic belongs in Goose (`src/`). For language documentation, see the [Goose documentation](https://aardappel.github.io/goose/).
- **Validate with existing suites:** Use pinned `nginx-tests` plus `tests/cli`, `tests/conf`, `tests/proc`, `tests/native`, and `tests/unit`. Keep throwaway reproduction scripts outside the repository.
- **Every commit must build cleanly on its own.**
- **Every client write must go through the connection I/O layer** (`src/tls/tio.goose` for TLS); never write directly to a raw client file descriptor.
- **Document behavioral differences:** Record any deviation from NGINX 1.30.8 in [`DEVIATIONS.md`](DEVIATIONS.md) stating the exact difference and client observability.

## Running the Gate (Linux)

Before opening a pull request, verify your branch passes all build and verification targets:

```sh
make naati && make debug && make release
make unit && make test-shm
tools/build-nginx.sh
tools/build-nginx-min.sh
tests/cli/cli.sh && tests/conf/syntax.sh && tests/proc/lifecycle.sh
tests/nginx-tests/run.sh build/ref-min/sbin/nginx ref-min 4
tests/nginx-tests/run.sh build/sbin/nginx cand 4
tests/nginx-tests/compare.sh cand ref-min ref-min
```

*(Pass `ref-1.30.8` as the third argument to `compare.sh` if `build/tests/ref-1.30.8.tsv` has been generated; `compare.sh` rewrites `docs/PARITY.md` locally and exits non-zero if any file differs from `ref-min` — verify zero regressions against [`docs/PARITY.md`](docs/PARITY.md). When running `nginx-tests` as `root`, `tests/nginx-tests/run.sh` sets `TEST_NGINX_GLOBALS="user root;"` automatically.)*

## Community & Discussion

- Join `#dev` or `#parity-and-bugs` on the [naati Discord](https://discord.gg/NRCjycufmC).
- For security vulnerabilities, do **not** open a public issue — follow [`SECURITY.md`](SECURITY.md).
