// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// NGINX configuration reader: tokenizer (ngx_conf_read_token), block/file structure (ngx_conf_parse),
// directive validation (ngx_conf_handler) and include. Statements are validated and recorded in order, so
// the first error reported is the one NGINX reports.
import std;
import core.sys;
import core.ext_api;
import conf.schema;
import conf.values;
import ext.ext_meta;

// ---- recorded configuration tree (flat) ----
struct Word { off: i64, len: i64 }
struct Node {
    dir: i32,          // index in DIRECTIVES, -1 for a statement inside a custom-handler block (types, map...)
    args_start: i64,   // first word (args[0] is the directive name)
    args_count: i64,
    parent: i64,       // node index of the enclosing block directive, -1 at top level
    is_block: bool,
    file: i32,         // index into conf_files
    line: i64,
    end_line: i64 = 0, // blocks: the line of the closing "}" (where NGINX reports errors found once a block is complete)
}
var nodes: Node[>..<] = [];
var argv: Word[>..<] = [];      // words of every recorded statement
var argtext: u8[>..<] = [];     // unescaped word bytes

// ---- sources ----
struct Src {
    name: i32,         // index into conf_files
    base: i64, end: i64, pos: i64,
    line: i64,
    cmdline: bool,     // -g parameters
    depth: i64,        // context depth when this file was entered
}
var conf_files: u8[..4096][>..<] = [];   // file names as shown in messages
var texts: u8[>..<] = [];                // contents of every file read, concatenated
var srcs: Src[>..<] = [];
var srcs_all: Src[>..<] = [];   // every source ever pushed (for -T)
var dump_files: i64[>..<] = [];          // conf_files indices in read order, for -T

// ---- current statement ----
var words: Word[>..<] = [];
var wtext: u8[>..<] = [];

var conf_err: u8[>..] = [];   // "<message> in <file>:<line>" once an error happened
var conf_prefix: u8[..4096] = [];

enum Tok { Error, Ok, BlockStart, BlockDone, FileDone }

// Contexts (cmd_type, module_type) as NGINX sets cf->cmd_type and cf->module_type.
struct Ctx { cmd_type: u32, mtype: u8, node: i64, custom: bool }
var ctx: Ctx[>..<] = [];

fn src_label(s: Src&) -> u8[:] { return conf_files[s.name][..]; }

fn set_error(s: Src&, msg: const u8[:]) {
    conf_err.clear();
    format(conf_err, msg);
    if s.cmdline { format(conf_err, " in command line"); }
    else { format(conf_err, " in ", src_label(s), ":", s.line); }
}

fn conf_space(c: u8) -> bool { return c == ' ' || c == 9 || c == 13 || c == 10; }

// Appends the word text[start..stop] to the current statement, applying NGINX's escape rules.
fn push_word(start: i64, stop: i64) {
    let off = wtext.len;
    var i = start;
    while i < stop {
        let c = texts[i];
        if c == 92 && i + 1 < stop {
            let n = texts[i + 1];
            if n == '"' || n == 39 || n == 92 { wtext.push(n); i += 2; continue; }
            if n == 't' { wtext.push(9); i += 2; continue; }
            if n == 'r' { wtext.push(13); i += 2; continue; }
            if n == 'n' { wtext.push(10); i += 2; continue; }
        }
        wtext.push(c);
        i++;
    }
    words.push(Word { off: off, len: wtext.len - off });
}

fn read_token(s: Src&) -> Tok {
    var found = false;
    var need_space = false;
    var last_space = true;
    var sharp_comment = false;
    var variable = false;
    var quoted = false;
    var s_quoted = false;
    var d_quoted = false;
    words.clear();
    wtext.clear();
    var start = s.pos;
    var start_line = s.line;
    loop {
        if s.pos >= s.end {
            if words.len > 0 || !last_space {
                if s.cmdline { set_error(s, "unexpected end of parameter, expecting \";\""); }
                else { set_error(s, "unexpected end of file, expecting \";\" or \"}\""); }
                return Tok.Error;
            }
            return Tok.FileDone;
        }
        if !last_space && s.pos - start >= 4096 {
            s.line = start_line;
            if d_quoted { set_error(s, "too long parameter, probably missing terminating \"\"\" character"); }
            else if s_quoted { set_error(s, "too long parameter, probably missing terminating \"'\" character"); }
            else { set_error(s, str("too long parameter \"", texts[start..start + 10], "...\" started")); }
            return Tok.Error;
        }
        let ch = texts[s.pos];
        s.pos++;
        if ch == 10 { s.line++; if sharp_comment { sharp_comment = false; } }
        if sharp_comment { continue; }
        if quoted { quoted = false; continue; }
        if need_space {
            if conf_space(ch) { last_space = true; need_space = false; continue; }
            if ch == ';' { return Tok.Ok; }
            if ch == '{' { return Tok.BlockStart; }
            if ch == ')' { last_space = true; need_space = false; }
            else {
                var m: u8[>..] = [];
                format(m, "unexpected \"");
                m.push(ch);
                m.push('"');
                set_error(s, m);
                return Tok.Error;
            }
        }
        if last_space {
            start = s.pos - 1;
            start_line = s.line;
            if conf_space(ch) { continue; }
            if ch == ';' || ch == '{' {
                if words.len == 0 {
                    set_error(s, if ch == ';' { "unexpected \";\"" } else { "unexpected \"{\"" });
                    return Tok.Error;
                }
                return if ch == '{' { Tok.BlockStart } else { Tok.Ok };
            }
            if ch == '}' {
                if words.len != 0 { set_error(s, "unexpected \"}\""); return Tok.Error; }
                return Tok.BlockDone;
            }
            if ch == '#' { sharp_comment = true; continue; }
            if ch == 92 { quoted = true; last_space = false; continue; }
            if ch == '"' { start++; d_quoted = true; last_space = false; continue; }
            if ch == 39 { start++; s_quoted = true; last_space = false; continue; }
            if ch == '$' { variable = true; last_space = false; continue; }
            last_space = false;
        } else {
            if ch == '{' && variable { continue; }
            variable = false;
            if ch == 92 { quoted = true; continue; }
            if ch == '$' { variable = true; continue; }
            if d_quoted {
                if ch == '"' { d_quoted = false; need_space = true; found = true; }
            } else if s_quoted {
                if ch == 39 { s_quoted = false; need_space = true; found = true; }
            } else if conf_space(ch) || ch == ';' || ch == '{' {
                last_space = true;
                found = true;
            }
            if found {
                push_word(start, s.pos - 1);
                if ch == ';' { return Tok.Ok; }
                if ch == '{' { return Tok.BlockStart; }
                found = false;
            }
        }
    }
    return Tok.Error;
}

fn word(i: i64) -> u8[:] { let w = words[i]; return wtext[w.off..w.off + w.len]; }

// argument_number[] of ngx_conf_handler
fn arg_bit(n: i64) -> u32 {
    return match n { 0 => 0x1, 1 => 0x2, 2 => 0x4, 3 => 0x8, 4 => 0x10, 5 => 0x20, 6 => 0x40, 7 => 0x80, _ => 0 };
}

fn record(dir: i64, isblk: bool, s: Src&) -> i64 {
    let start = argv.len;
    for i in words.len {
        let off = argtext.len;
        argtext.append(word(i));
        argv.push(Word { off: off, len: words[i].len });
    }
    let parent = if ctx.len > 0 { ctx[ctx.len - 1].node } else { -1 };
    nodes.push(Node { dir: dir as i32, args_start: start, args_count: words.len, parent: parent, is_block: isblk,
                      file: s.name, line: s.line });
    return nodes.len - 1;
}

// The context a block directive opens, given the context it appears in.
fn enter_block(name: const u8[:], cur: Ctx, node: i64) -> Ctx {
    if name == "events" { return Ctx { cmd_type: 0x02000000, mtype: 3, node: node, custom: false }; }
    if name == "http" { return Ctx { cmd_type: 0x02000000, mtype: 4, node: node, custom: false }; }
    if name == "mail" { return Ctx { cmd_type: 0x02000000, mtype: 5, node: node, custom: false }; }
    if name == "stream" { return Ctx { cmd_type: 0x02000000, mtype: 6, node: node, custom: false }; }
    if name == "server" { return Ctx { cmd_type: 0x04000000, mtype: cur.mtype, node: node, custom: false }; }
    if name == "location" { return Ctx { cmd_type: 0x08000000, mtype: 4, node: node, custom: false }; }
    if name == "limit_except" { return Ctx { cmd_type: 0x80000000, mtype: 4, node: node, custom: false }; }
    if name == "upstream" {
        return Ctx { cmd_type: if cur.mtype == 6 { 0x08000000 } else { 0x10000000 }, mtype: cur.mtype, node: node, custom: false };
    }
    if name == "if" {
        return Ctx { cmd_type: if cur.cmd_type == 0x04000000 { 0x20000000 } else { 0x40000000 }, mtype: 4, node: node, custom: false };
    }
    // types, map, geo, split_clients, charset_map, match ...: statements are data for the directive's handler
    return Ctx { cmd_type: 0, mtype: cur.mtype, node: node, custom: true };
}

// ngx_conf_handler: find the directive among built modules and check context, termination and arguments.
fn handle(s: Src&, rc: Tok) -> bool {
    let cur = ctx[ctx.len - 1];
    let name = word(0);
    let is_block = match rc { BlockStart => true, _ => false };
    if cur.custom {
        if is_block { set_error(s, "unexpected \"{\""); return false; }
        // "include" inside the blocks whose handlers read files themselves (ngx_http_map, ngx_http_core_type:
        // ngx_conf_include with patterns; ngx_http_geo_include: one file)
        if words.len == 2 && name == "include" {
            let bn = node_name(cur.node);
            if bn == "map" || bn == "types" || bn == "geo" { return include(s, word(1)); }
        }
        record(-1, false, s);
        return true;
    }
    var found = false;
    for d, i in DIRECTIVES {
        if !(d.name[..] == name) { continue; }
        if !module_built(d.module) { continue; }
        found = true;
        if d.mtype != 2 && d.mtype != cur.mtype { continue; }
        if (d.flags & cur.cmd_type) == 0 { continue; }
        let blockdir = (d.flags & 0x100) != 0;
        if !blockdir && !(match rc { Ok => true, _ => false }) {
            set_error(s, str("directive \"", name, "\" is not terminated by \";\""));
            return false;
        }
        if blockdir && !is_block {
            set_error(s, str("directive \"", name, "\" has no opening \"{\""));
            return false;
        }
        let nargs = words.len;
        if (d.flags & 0x400) == 0 {
            var bad = false;
            if (d.flags & 0x200) != 0 { bad = nargs != 2; }
            else if (d.flags & 0x800) != 0 { bad = nargs < 2; }
            else if (d.flags & 0x1000) != 0 { bad = nargs < 3; }
            else if nargs > 8 { bad = true; }
            else { bad = (d.flags & arg_bit(nargs - 1)) == 0; }
            if bad {
                set_error(s, str("invalid number of arguments in \"", name, "\" directive"));
                return false;
            }
        }
        if !slot_check(s, d, name) { return false; }
        if name == "include" { return include(s, word(1)); }
        if name == "load_module" {
            let path = word(1);
            var base = 0;
            for p in path.len { if path[p] == '/' { base = p + 1; } }
            let so = path[base..];
            if ext_load_module_ok(so) {
                for k in nodes.len {
                    if nodes[k].parent == -1 && nodes[k].is_block {
                        set_error(s, "\"load_module\" directive is specified too late");
                        return false;
                    }
                }
                for &x in loaded_so {
                    if x[..] == so {
                        set_error(s, str("module \"", path, "\" is already loaded"));
                        return false;
                    }
                }
                if so.len <= 128 {
                    var e: u8[..128] = [];
                    e.append(so);
                    loaded_so.push(e);
                }
                return true;
            }
            set_error(s, "\"load_module\" is not supported on this platform");
            return false;
        }
        let node = record(i, blockdir, s);
        if blockdir { ctx.push(enter_block(name, cur, node)); }
        return true;
    }
    if EXT_ACTIVE {
        var eflags: u32 = 0;
        var emtype: u8 = 0;
        var edir: i32 = 0;
        var efound = false;
        if ext_find_directive(name, cur.cmd_type, cur.mtype, eflags, emtype, edir, efound) {
            let blockdir = (eflags & 0x100) != 0;
            if !blockdir && !(match rc { Ok => true, _ => false }) {
                set_error(s, str("directive \"", name, "\" is not terminated by \";\""));
                return false;
            }
            if blockdir && !is_block {
                set_error(s, str("directive \"", name, "\" has no opening \"{\""));
                return false;
            }
            let nargs = words.len;
            if (eflags & 0x400) == 0 {
                var bad = false;
                if (eflags & 0x200) != 0 { bad = nargs != 2; }
                else if (eflags & 0x800) != 0 { bad = nargs < 2; }
                else if (eflags & 0x1000) != 0 { bad = nargs < 3; }
                else if nargs > 8 { bad = true; }
                else { bad = (eflags & arg_bit(nargs - 1)) == 0; }
                if bad {
                    set_error(s, str("invalid number of arguments in \"", name, "\" directive"));
                    return false;
                }
            }
            if (eflags & 0x200) != 0 {
                let v = word(1);
                if !lower_eq(v, "on") && !lower_eq(v, "off") {
                    set_error(s, str("invalid value \"", v, "\" in \"", name, "\" directive, it must be \"on\" or \"off\""));
                    return false;
                }
            }
            let node = record(edir, blockdir, s);
            if blockdir {
                var eb = ExtBlk {};
                if ext_enter_block(name, cur.cmd_type, cur.mtype, node, eb) {
                    ctx.push(Ctx { cmd_type: eb.cmd_type, mtype: eb.mtype, node: node, custom: eb.custom });
                } else {
                    ctx.push(enter_block(name, cur, node));
                }
            }
            return true;
        }
        if efound { found = true; }
    }
    if found { set_error(s, str("\"", name, "\" directive is not allowed here")); }
    else { set_error(s, str("unknown directive \"", name, "\"")); }
    return false;
}


fn has_glob(p: const u8[:]) -> bool {
    for c in p { if c == '*' || c == '?' || c == '[' { return true; } }
    return false;
}

// include: path relative to the configuration prefix; a pattern with no match is allowed.
fn include(s: Src&, file: const u8[:]) -> bool {
    var full: u8[>..] = [];
    if file.len > 0 && file[0] == '/' { full.append(file); } else { full.append(conf_prefix); full.append(file); }
    if !has_glob(full) { return push_file(s, full); }
    var list: u8[>..] = [];
    let n = io_glob(full, list);
    if n < 0 {
        set_error(s, str("glob() \"", full, "\" failed"));
        return false;
    }
    // list is NUL-separated, sorted; files are pushed in reverse so the first is read first
    var ends: i64[>..<] = [];
    for c, i in list { if c == 0 { ends.push(i); } }
    var k = ends.len;
    while k > 0 {
        k--;
        let b = if k == 0 { 0 } else { ends[k - 1] + 1 };
        if !push_file(s, list[b..ends[k]]) { return false; }
    }
    return true;
}

// Opens a file and makes it the current source. The parent source s reports open errors.
fn push_file(s: Src&, path: const u8[:]) -> bool {
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    let r = io_stat(path, st);
    if r != 0 || (st.mode & 0xF000) == 0x4000 {
        let e = if r != 0 { -r } else { 21 };
        var m: u8[>..] = [];
        format(m, "open() \"", path, "\" failed (", e, ": ");
        io_strerror(e, m);
        m.push(')');
        set_error(s, m);
        return false;
    }
    return add_source(path, st.size, false, ctx.len);
}

fn add_source(path: const u8[:], size: i64, cmdline: bool, depth: i64) -> bool {
    if !cmdline && (size < 0 || size > 67108864) {
        conf_err.clear();
        format(conf_err, "read() \"", path, "\" failed");
        return false;
    }
    var label: u8[..4096] = [];
    label.append(path);
    conf_files.push(label);
    let base = texts.len;
    if !cmdline {
        texts.resize(base + size, 0);
        let nr = io_read_file(path, texts[base..base + size]);
        if nr != size {
            texts.resize(base);
            conf_err.clear();
            if nr < 0 {
                format(conf_err, "open() \"", path, "\" failed (", -nr, ": ");
                io_strerror((-nr) as i32, conf_err);
                conf_err.push(')');
            } else {
                format(conf_err, "read() \"", path, "\" returned only ", nr, " of ", size);
            }
            return false;
        }
        var dup = false;
        for f in dump_files { if conf_files[f][..] == path { dup = true; } }
        if !dup { dump_files.push(conf_files.len - 1); }
    }
    srcs.push(Src { name: (conf_files.len - 1) as i32, base: base, end: base + size, pos: base, line: 1,
                    cmdline: cmdline, depth: depth });
    srcs_all.push(srcs[srcs.len - 1]);
    return true;
}

// Reads -g parameters (if any) and then the main file, recording every statement. Returns false with
// conf_err set (or with the main file's open error formatted without a location).
fn conf_read(path: const u8[:], globals: const u8[:]) -> bool {
    nodes.clear(); argv.clear(); argtext.clear(); conf_files.clear(); texts.clear(); srcs.clear(); srcs_all.clear();
    dump_files.clear(); ctx.clear(); conf_err.clear(); seen.clear(); loaded_so.clear();
    ctx.push(Ctx { cmd_type: 0x01000000, mtype: 1, node: -1, custom: false });
    // conf_prefix: directory of the main file, with a trailing slash
    conf_prefix.clear();
    var slash = -1;
    for c, i in path { if c == '/' { slash = i; } }
    if slash >= 0 { conf_prefix.append(path[..slash + 1]); }
    if globals.len > 0 {
        var label: u8[..4096] = [];
        conf_files.push(label);
        let base = texts.len;
        texts.append(globals);
        srcs.push(Src { name: (conf_files.len - 1) as i32, base: base, end: texts.len, pos: base, line: 1, cmdline: true, depth: 1 });
        if !run_sources() { return false; }
    }
    var st = FileStat { dev: 0, ino: 0, size: 0, mtime_ns: 0, ctime_ns: 0, mode: 0, rsv: 0 };
    let r = io_stat(path, st);
    if r != 0 {
        conf_err.clear();
        format(conf_err, "open() \"", path, "\" failed (", -r, ": ");
        io_strerror(-r, conf_err);
        conf_err.push(')');
        return false;
    }
    if !add_source(path, st.size, false, 1) { return false; }
    return run_sources();
}

// The ngx_conf_parse loop over the source stack.
fn run_sources() -> bool {
    while srcs.len > 0 {
        var s .= srcs[srcs.len - 1];
        let rc = read_token(s);
        match rc {
            Error => { return false; },
            BlockDone => {
                if ctx.len <= s.depth { set_error(s, "unexpected \"}\""); return false; }
                if ctx[ctx.len - 1].node >= 0 { nodes[ctx[ctx.len - 1].node].end_line = s.line; }
                ctx.pop();
            },
            FileDone => {
                if ctx.len > s.depth { set_error(s, "unexpected end of file, expecting \"}\""); return false; }
                srcs.pop();
            },
            BlockStart => {
                if s.cmdline { set_error(s, "block directives are not supported in -g option"); return false; }
                if !handle(s, rc) { return false; }
            },
            Ok => { if !handle(s, rc) { return false; } },
        }
    }
    return true;
}

// ---- accessors for the compile phase ----
// -T: every file read, once, in read order (ngx_conf_add_dump + nginx.c dump loop).
fn conf_dump(out: u8[>..]&) {
    for f in dump_files {
        format(out, "# configuration file ", conf_files[f], ":\n");
        for s in srcs_all { if s.name == f as i32 { out.append(texts[s.base..s.end]); } }
        out.push(10);
    }
}

fn node_name(n: i64) -> u8[:] { let w = argv[nodes[n].args_start]; return argtext[w.off..w.off + w.len]; }
fn node_arg(n: i64, i: i64) -> u8[:] { let w = argv[nodes[n].args_start + i]; return argtext[w.off..w.off + w.len]; }
fn node_nargs(n: i64) -> i64 { return nodes[n].args_count - 1; }

// ---- generic slot handlers (ngx_conf_set_*_slot): duplicate and value checks ----
struct Seen { parent: i64, dir: u8[..40] }
var seen: Seen[>..<] = [];
var loaded_so: u8[..128][>..<] = [];

fn already(parent: i64, name: const u8[:]) -> bool {
    for &x in seen { if x.parent == parent && x.dir[..] == name { return true; } }
    var e = Seen { parent: parent, dir: [] };
    e.dir.append(name);
    seen.push(e);
    return false;
}

fn slot_err(s: Src&, name: const u8[:], what: const u8[:]) -> bool {
    set_error(s, str("\"", name, "\" directive ", what));
    return false;
}

fn slot_check(s: Src&, d: Directive, name: const u8[:]) -> bool {
    let h = d.handler[..];
    let parent = if ctx.len > 0 { ctx[ctx.len - 1].node } else { -1 };
    // block directives at main level that refuse a second instance
    if (name == "events" || name == "http" || name == "mail" || name == "stream") && d.mtype == 1 {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
        return true;
    }
    if h == "conf_set_flag_slot" {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
        let v = word(1);
        if !lower_eq(v, "on") && !lower_eq(v, "off") {
            set_error(s, str("invalid value \"", v, "\" in \"", name, "\" directive, it must be \"on\" or \"off\""));
            return false;
        }
    } else if h == "conf_set_str_slot" {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
    } else if h == "conf_set_num_slot" {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
        if ngx_atoi(word(1)) == -1 { return slot_err(s, name, "invalid number"); }
    } else if h == "conf_set_size_slot" {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
        if ngx_parse_size(word(1)) == -1 { return slot_err(s, name, "invalid value"); }
    } else if h == "conf_set_off_slot" {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
        if ngx_parse_offset(word(1)) == -1 { return slot_err(s, name, "invalid value"); }
    } else if h == "conf_set_msec_slot" {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
        if ngx_parse_time(word(1), false) == -1 { return slot_err(s, name, "invalid value"); }
    } else if h == "conf_set_sec_slot" {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
        if ngx_parse_time(word(1), true) == -1 { return slot_err(s, name, "invalid value"); }
    } else if h == "conf_set_bufs_slot" {
        if already(parent, name) { return slot_err(s, name, "is duplicate"); }
        let num = ngx_atoi(word(1));
        if num == -1 || num == 0 { return slot_err(s, name, "invalid value"); }
        let sz = ngx_parse_size(word(2));
        if sz == -1 || sz == 0 { return slot_err(s, name, "invalid value"); }
    }
    return true;
}
