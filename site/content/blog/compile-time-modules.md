---
title: "Adding Third-Party Modules to naati Without dlopen()"
date: 2026-12-23
authors:
  - name: Emanuel Sangweni
    link: https://github.com/malotho
description: "Why naati skips NGINX's runtime .so plugin loader, how compile-time Goose modules (ADD_MODULES) and fail-closed load_module work, and what we learned porting nginx-module-vts in pure Goose."
tags:
  - Engineering
  - Security
  - Modules
---

If you run NGINX in production, you probably don't run stock NGINX alone. You have `nginx-module-vts` wired into Prometheus, or a custom header filter, and your `nginx.conf` starts with a `load_module` line.

When people asked about module support in [naati](https://github.com/malotho/naati) (our NGINX-compatible server written in [Goose](https://github.com/aardappel/goose)), the obvious answer was to copy NGINX's dynamic `.so` plugin loader. We didn't want to do that.

## Why no `dlopen()`

The whole point of writing naati in Goose is to keep C pointer bugs, raw struct casting, and runtime memory corruption out of the worker process. If we added a `dlopen()` C ABI so workers could load arbitrary `.so` files at runtime, we'd be inviting those exact failure modes straight back in, along with a runtime code-loading path we don't want in production.

Earlier, we made `load_module` fail at `nginx -t` and startup rather than silently skipping unknown modules. Silently running without a module your config asked for is a quiet production outage waiting to happen. That kept things safe, though it still left operators without a way to extend naati.

## Compile-time Goose modules (`ADD_MODULES`)

In `v0.1.14`, we added compile-time module support, closer to NGINX's original `./configure --add-module=<dir>`:

```sh
make ADD_MODULES=/path/to/naati-mod-vts nginx
```

Each module lives in its own repo so core naati stays small and keeps stock NGINX defaults. A module ships a short `naati-module.conf` manifest listing its module ID, its Goose source files, the hooks it uses (config parsing, reload rollback, worker lifecycle, HTTP phases, variables, logging), and any legacy `.so` filename it replaces.

At build time, `tools/gen-ext.pl` checks the manifest, makes sure every declared file stays inside the module directory, and generates direct Goose calls into the server. There are no runtime function pointers and no plugin loader. When `ADD_MODULES` is empty, those hooks are empty stubs that Clang LTO strips out completely. When a module is compiled in, it builds and optimizes as part of the same binary, and participates in `SIGHUP` rollback so a bad config reload never leaves a module half-applied.

To avoid forcing people to rewrite existing configs, `load_module` now checks against what was actually compiled into the binary:

- In a default build, every `load_module` line is still rejected at `-t` and startup.
- In an `ADD_MODULES` build, `load_module` accepts only the `.so` basenames declared by the modules compiled into that binary (still enforcing NGINX's top-level placement and duplicate checks) and rejects everything else.

Your `nginx.conf` stays intact, and nothing is ever dynamically loaded at runtime.

## Testing it on a real module: `naati-mod-vts`

To make sure the hook surface actually holds up, we ported `vozlt/nginx-module-vts` to pure Goose in a separate repo: [naati-mod-vts](https://github.com/malotho/naati-mod-vts). It has zero lines of C, implements all 24 `vhost_traffic_status*` directives, the `$vts_*` variables, and the JSON, Prometheus, HTML, and control endpoints, backed by lock-free shared memory that cleans up cleanly if a worker crashes.

You can build your own bundle with `ADD_MODULES`, or pull a prebuilt multi-arch image (`ghcr.io/malotho/naati-mod-vts:0.1.0`, plus an unprivileged UID 101 variant for Kubernetes).

The module system shipped in [naati v0.1.14](https://github.com/malotho/naati/releases/tag/v0.1.14) alongside a round of DoS resilience fixes (which also took naati to 37/37 on HttpArena's resilience suite without slowing down normal requests). If there's another NGINX module you rely on, or you want to try writing one in Goose, both repos are open for issues and PRs.
