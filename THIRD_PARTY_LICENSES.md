# Third-Party Licenses & Notices

**naati** compiles with and links against the following open-source components:

## Build & Runtime Components

### Goose Compiler & Runtime (`goose_runtime.c`)
- **Upstream:** https://github.com/aardappel/goose (pinned in `third_party/GOOSE_VERSION`)
- **License:** Apache License 2.0
- **Usage:** Compiles `src/*.goose` to C and emits `goose_runtime.c`, linked into the **naati** binary.

### OpenSSL 3 (`libssl`, `libcrypto`)
- **Upstream:** https://www.openssl.org/
- **License:** Apache License 2.0
- **Usage:** Dynamically linked for TLS, SNI, ALPN, OCSP stapling, client certificates, and kTLS support.

### PCRE2 (`libpcre2-8`)
- **Upstream:** https://github.com/PCRE2Project/pcre2
- **License:** BSD-3-Clause
- **Usage:** Dynamically linked for regular expression matching (`location ~`, `rewrite`, `map`, `server_name`).

### zlib (`libz`)
- **Upstream:** https://zlib.net/
- **License:** zlib License
- **Usage:** Dynamically linked for HTTP `gzip` and `gunzip` filters.

### libcrypt / libxcrypt (`libcrypt`)
- **Upstream:** https://github.com/besser82/libxcrypt
- **License:** LGPL-2.1-or-later
- **Usage:** Dynamically linked for HTTP Basic authentication (`auth_basic`) password verification.

## Notes

- NGINX is a registered trademark of F5, Inc. **naati** is an independent, clean-room implementation and is not affiliated with or endorsed by F5, Inc.
- The pinned upstream `nginx-tests` suite is used solely as an external verification harness during development and is not redistributed in **naati** binaries or release packages.
