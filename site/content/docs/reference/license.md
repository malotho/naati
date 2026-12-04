---
title: License, Attribution & Trademarks
description: "Apache-2.0 license summary, NOTICE attribution requirements, brand and trademark guidelines, and third-party component licenses for naati."
weight: 5
---

**naati** is open-source software licensed under the **[Apache License, Version 2.0](https://github.com/malotho/naati/blob/main/LICENSE)**.

## Apache License 2.0 Summary

Apache-2.0 is a permissive, enterprise-friendly open-source license:

- **Commercial & private use:** Free to deploy, modify, embed, and distribute in commercial products, SaaS infrastructure, and private internal environments with no copyleft obligations.
- **Explicit patent grant:** Includes an express patent license from contributors (Section 3) with defensive patent retaliation.
- **No separate CLA required:** Under Section 5 of Apache-2.0, contributions intentionally submitted to the repository are licensed under the same Apache-2.0 terms.
- **Attribution & notice preservation:** Redistributions in source or binary form must include a copy of [`LICENSE`](https://github.com/malotho/naati/blob/main/LICENSE), preserve copyright and SPDX notices in source files, and retain the project attribution in [`NOTICE`](https://github.com/malotho/naati/blob/main/NOTICE) (Section 4).

## Attribution (`NOTICE`)

Every official **naati** release tarball, `.deb`/`.rpm` package (`/usr/share/doc/naati/`), and container image (`/usr/share/licenses/naati/`) ships with `LICENSE`, `NOTICE`, and `THIRD_PARTY_LICENSES.md`.

Under **Section 4(d)** of the Apache License 2.0, derivative works and redistributions must preserve a readable copy of the attribution notices in [`NOTICE`](https://github.com/malotho/naati/blob/main/NOTICE):

```text
naati
Copyright 2026 The naati Authors

This product includes software developed by the naati project
(https://github.com/malotho/naati | https://malotho.github.io/naati/).

This product is compiled with and statically links the Goose runtime
(https://github.com/aardappel/goose), licensed under the Apache License 2.0.
```

## Trademarks & Brand Guidelines

Under **Section 6** of the Apache License 2.0, the license grants copyright and patent rights — not trademark rights:

- **naati brand assets:** The name **naati** and the **naati** logo/emblem (`assets/naati-*.svg`, `assets/naati-*.png`) identify official releases from [github.com/malotho/naati](https://github.com/malotho/naati). You may refer to **naati** truthfully when describing compatibility, benchmarks, origin, or reproducing [`NOTICE`](https://github.com/malotho/naati/blob/main/NOTICE), but modified forks or third-party products must not present themselves as official **naati** releases or imply project endorsement.
- **NGINX trademark disclaimer:** **NGINX** is a registered trademark of F5, Inc. **naati** is an independent, clean-room implementation and is not affiliated with or endorsed by F5, Inc.

## Third-Party Components

| Component | License | Usage |
|---|---|---|
| [Goose](https://github.com/aardappel/goose) | Apache-2.0 | Compiler & runtime statically linked into the `naati` binary |
| [OpenSSL 3](https://www.openssl.org/) | Apache-2.0 | Dynamically linked (`libssl`, `libcrypto`) for TLS, QUIC crypto, OCSP, and kTLS |
| [PCRE2](https://github.com/PCRE2Project/pcre2) | BSD-3-Clause | Dynamically linked (`libpcre2-8`) for regular expressions |
| [zlib](https://zlib.net/) | zlib License | Dynamically linked (`libz`) for HTTP `gzip` / `gunzip` |
| [libxcrypt / libcrypt](https://github.com/besser82/libxcrypt) | LGPL-2.1-or-later | Dynamically linked (`libcrypt`) for `auth_basic` password verification |
| NGINX default MIME & gateway configs (`docker/mime.types`, `fastcgi_params`, `fastcgi.conf`, `uwsgi_params`, `scgi_params`) | BSD-2-Clause | Shipped in container images and Linux packages for 1:1 drop-in `include` compatibility |
| [Hextra](https://github.com/imfing/hextra) | MIT | Hugo theme powering this documentation site (not shipped in binaries or containers) |

For full license texts and notices, see [`THIRD_PARTY_LICENSES.md`](https://github.com/malotho/naati/blob/main/THIRD_PARTY_LICENSES.md).

## Citing naati

If you reference **naati** in benchmarks, articles, or architecture write-ups, machine-readable citation metadata is available in [`CITATION.cff`](https://github.com/malotho/naati/blob/main/CITATION.cff) (also exposed via GitHub's **Cite this repository** button).
