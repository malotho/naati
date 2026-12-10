# Contributing to naati

Thank you for your interest in contributing to **naati** ([github.com/malotho/naati](https://github.com/malotho/naati))!

## License

**naati** is licensed under the [Apache License 2.0](LICENSE) (see also [`NOTICE`](NOTICE) and [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)). Under Section 5 of the Apache License 2.0, any contribution intentionally submitted for inclusion in the project is licensed under the same Apache-2.0 terms with no separate CLA required.

Every new source, binding, script, or configuration file must begin with the project SPDX header (after any `#!` shebang or `# syntax=` line):

```text
Copyright 2026 The naati Authors
SPDX-License-Identifier: Apache-2.0
```

Verify headers and license metadata before opening a pull request with `make check-license` (`tools/check-license.sh`).

## Engineering Rules

- **No Python anywhere** in the build, tooling, or test workflow.
- **Thin C bindings only:** Platform and library wrappers (OpenSSL, PCRE2, zlib, `libcrypt`) live in `native/`. All event-loop, state, protocol, configuration, shared-zone, and supervision logic belongs in Goose (`src/`). For language documentation, see the [Goose documentation](https://aardappel.github.io/goose/).
- **Validate with existing suites:** Use pinned `nginx-tests` plus `tests/ipv6`, `tests/cli`, `tests/conf`, `tests/proc`, `tests/native`, and `tests/unit`. Keep throwaway reproduction scripts outside the repository.
- **Every commit must build cleanly on its own.**
- **Route all client writes through the connection I/O layer;** never write directly to a raw client file descriptor.
- **Keep user docs in sync:** Update [`site/content/docs/compatibility/behavioral-notes.md`](site/content/docs/compatibility/behavioral-notes.md) for any user-observable behavioral difference from NGINX 1.30.8.

## Running the Gate (Linux)

Before opening a pull request, verify your branch passes all build and verification targets:

```sh
make check-license
make goose
make naati && make debug && make release
make unit && make test-shm
make test-ipv6
tools/build-nginx.sh
tools/build-nginx-min.sh
tests/cli/cli.sh && tests/conf/syntax.sh && tests/proc/lifecycle.sh
tests/nginx-tests/run.sh build/ref-min/sbin/nginx ref-min 4
tests/nginx-tests/run.sh build/sbin/nginx cand 4
tests/nginx-tests/compare.sh cand ref-min ref-min
```

*(Install `libio-socket-ssl-perl`, `libnet-ssleay-perl`, and `libcryptx-perl` on Debian/Ubuntu for the standalone IPv6 suite `tests/ipv6/run.sh`. See `.github/workflows/ci.yml` for the exact CI exclusion filter covering currently unsupported suites such as `disable_symlinks`. When running `nginx-tests` as `root`, `tests/nginx-tests/run.sh` sets `TEST_NGINX_GLOBALS="user root;"` automatically.)*

## Community & Discussion

- Join the [naati Discord](https://discord.gg/NRCjycufmC).
- For security vulnerabilities, do **not** open a public issue — follow [`SECURITY.md`](SECURITY.md).
