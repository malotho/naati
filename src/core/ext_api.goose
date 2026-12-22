// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Core extension API constants and shared helpers for compile-time Goose modules (ADD_MODULES).
import std;

// Base IDs reserved for compile-time external modules (never collide with core enums).
let HH_EXT_BASE: i64 = 64;
let UM_EXT_BASE: i64 = 64;
let BF_EXT: i64 = 128;
let EXT_DIR_BASE: i32 = 10000;

// Block context metadata returned by ext_enter_block for custom module block directives.
struct ExtBlk {
    cmd_type: u32 = 0,
    mtype: u8 = 0,
    custom: bool = false,
}

// Set by observability modules (e.g. naati-mod-vts) during config finish to activate
// core connection counters without requiring a separate stub_status directive.
var ext_stub_status_requested: bool = false;

fn ext_enable_stub_status() {
    ext_stub_status_requested = true;
}
