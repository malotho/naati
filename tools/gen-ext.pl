#!/usr/bin/env perl
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Generates compile-time Goose extension dispatch bridges under build/ext/ from ADD_MODULES.
# Zero Python. When ADD_MODULES is empty, emits empty stubs eliminated by Clang -O3 / LTO.
use strict;
use warnings;
use File::Basename qw(basename);
use File::Path qw(make_path remove_tree);
use Cwd qw(abs_path);

my $root = abs_path('.');
my $ext_dir = "$root/build/ext";

my @raw_mods;
my @raw_args = @ARGV ? @ARGV : (defined $ENV{NAATI_ADD_MODULES} ? ($ENV{NAATI_ADD_MODULES}) : ());
for my $arg (@raw_args) {
    for my $part (split /[\s,]+/, $arg) {
        next if $part eq '';
        push @raw_mods, $part;
    }
}

my %RESERVED_IDS = map { $_ => 1 } qw(
    u8 u16 u32 u64 i8 i16 i32 i64 f32 f64 bool void std os pad block
    ext ext_meta ext_conf ext_rt core conf http upstream tls quic stream mail
);

my %VALID_HOOKS = map { $_ => 1 } qw(
    find_directive enter_block
    conf_reset main_apply http_apply loc_merge conf_finish loc_fast_hdr_ok loc_fast_cache_ok
    bank_save bank_restore bank_commit bank_discard
    master_init master_worker_crashed worker_init worker_exit timer_wait timer_tick
    post_read server_rewrite rewrite preaccess access content header_filter
    var_eval upstream_done cache_done log request_done
);

my @mods;
my %seen_ids;
for my $raw (@raw_mods) {
    my $dir = abs_path($raw);
    die "gen-ext.pl: module directory not found: $raw\n" unless defined $dir && -d $dir;
    my $manifest = "$dir/naati-module.conf";
    die "gen-ext.pl: missing manifest: $manifest\n" unless -f $manifest;

    my %kv;
    open my $fh, '<', $manifest or die "gen-ext.pl: open $manifest: $!\n";
    while (my $line = <$fh>) {
        $line =~ s/\r?\n$//;
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '' || $line =~ /^#/;
        die "gen-ext.pl: invalid manifest line in $manifest: $line\n"
            unless $line =~ /^([a-z0-9_]+)\s*=\s*(.*)$/;
        $kv{$1} = $2;
    }
    close $fh;

    my $name = $kv{name} // '';
    my $id   = $kv{id}   // '';
    die "gen-ext.pl: missing 'name' in $manifest\n" if $name eq '';
    die "gen-ext.pl: invalid 'id' '$id' in $manifest\n"
        unless $id =~ /^[a-z][a-z0-9_]{0,31}$/ && !$RESERVED_IDS{$id};
    die "gen-ext.pl: duplicate module id '$id'\n" if $seen_ids{$id}++;

    my $dir_prefix = ($dir eq '/') ? '/' : "$dir/";
    my @goose_files = grep { $_ ne '' } split /\s+/, ($kv{goose_files} // '');
    die "gen-ext.pl: missing 'goose_files' in $manifest\n" unless @goose_files;
    my @abs_goose;
    for my $gf (@goose_files) {
        my $ap = abs_path("$dir/$gf");
        die "gen-ext.pl: missing goose file $dir/$gf\n" unless defined $ap && -f $ap;
        die "gen-ext.pl: goose_files path escapes module directory: $gf\n"
            unless index($ap, $dir_prefix) == 0;
        push @abs_goose, $ap;
    }

    my @c_headers = grep { $_ ne '' } split /\s+/, ($kv{c_headers} // '');
    my @abs_headers;
    for my $ch (@c_headers) {
        my $ap = abs_path("$dir/$ch");
        die "gen-ext.pl: missing C header $dir/$ch\n" unless defined $ap && -f $ap;
        die "gen-ext.pl: c_headers path escapes module directory: $ch\n"
            unless index($ap, $dir_prefix) == 0;
        push @abs_headers, $ap;
    }

    my @so_names = grep { $_ ne '' } split /[\s,]+/, ($kv{so_names} // '');
    my %hooks;
    for my $h (grep { $_ ne '' } split /[\s,]+/, ($kv{hooks} // '')) {
        die "gen-ext.pl: unknown hook '$h' in $manifest\n" unless $VALID_HOOKS{$h};
        $hooks{$h} = 1;
    }

    my @meta_imports = grep { $_ ne '' } split /\s+/, ($kv{meta_imports} // '');
    my @conf_imports = grep { $_ ne '' } split /\s+/, ($kv{conf_imports} // '');
    my @rt_imports   = grep { $_ ne '' } split /\s+/, ($kv{rt_imports}   // '');
    for my $imp (@meta_imports, @conf_imports, @rt_imports) {
        die "gen-ext.pl: invalid import name '$imp' in $manifest\n"
            unless $imp =~ /^[a-z][a-z0-9_]*$/;
    }

    push @mods, {
        raw          => $raw,
        dir          => $dir,
        manifest     => $manifest,
        name         => $name,
        id           => $id,
        so_names     => \@so_names,
        goose_files  => \@abs_goose,
        c_headers    => \@abs_headers,
        cflags       => ($kv{cflags} // ''),
        libs         => ($kv{libs}   // ''),
        meta_imports => \@meta_imports,
        conf_imports => \@conf_imports,
        rt_imports   => \@rt_imports,
        hooks        => \%hooks,
    };
}

remove_tree($ext_dir) if -d $ext_dir;
make_path($ext_dir);

for my $m (@mods) {
    my $mdir = "$ext_dir/$m->{id}";
    make_path($mdir);
    for my $ap (@{$m->{goose_files}}) {
        my $bn = basename($ap);
        symlink($ap, "$mdir/$bn") or die "gen-ext.pl: symlink $ap -> $mdir/$bn: $!\n";
    }
}

# Ensure package-0 symlinks exist under src/ and (when present) tests/unit/
my @link_pairs = (["$root/src/ext", "../build/ext"]);
push @link_pairs, ["$root/tests/unit/ext", "../../build/ext"] if -d "$root/tests/unit";
for my $pair (@link_pairs) {
    my ($link, $target) = @$pair;
    if (-l $link) {
        my $cur = readlink($link);
        if (!defined($cur) || $cur ne $target) {
            unlink($link) or die "gen-ext.pl: unlink $link: $!\n";
            symlink($target, $link) or die "gen-ext.pl: symlink $link -> $target: $!\n";
        }
    } elsif (!-e $link) {
        symlink($target, $link) or die "gen-ext.pl: symlink $link -> $target: $!\n";
    } else {
        die "gen-ext.pl: $link exists and is not a symlink\n";
    }
}

sub gstr {
    my ($s) = @_;
    $s =~ s/\\/\\\\/g;
    $s =~ s/"/\\"/g;
    return "\"$s\"";
}

sub write_file {
    my ($path, $content) = @_;
    open my $out, '>', $path or die "gen-ext.pl: write $path: $!\n";
    print {$out} $content;
    close $out;
}

my $active = @mods ? 'true' : 'false';
my $cfg_args = join('', map { " --add-module=$_->{raw}" } @mods);

# ---- 1. build/ext/ext_meta.goose ----
{
    my $s = "// Generated by tools/gen-ext.pl. Do not edit.\n";
    $s .= "import std;\n";
    $s .= "import core.ext_api;\n";
    for my $m (@mods) {
        for my $imp (@{$m->{meta_imports}}) {
            $s .= "import ext.$m->{id}.$imp;\n";
        }
    }
    $s .= "\n";
    $s .= "let EXT_ACTIVE: bool = $active;\n";
    $s .= "let EXT_CONFIGURE_ARGS = " . gstr($cfg_args) . ";\n\n";

    $s .= "fn ext_module_built(m: const u8[:]) -> bool {\n";
    for my $m (@mods) {
        $s .= "    if m == " . gstr($m->{name}) . " { return true; }\n";
    }
    $s .= "    return false;\n}\n\n";

    $s .= "fn ext_load_module_ok(so_name: const u8[:]) -> bool {\n";
    for my $m (@mods) {
        for my $so (@{$m->{so_names}}) {
            $s .= "    if so_name == " . gstr($so) . " { return true; }\n";
        }
    }
    $s .= "    return false;\n}\n\n";

    $s .= "fn ext_find_directive(name: const u8[:], cur_cmd: u32, cur_mtype: u8, out_flags: u32&, out_mtype: u8&, out_dir: i32&, found: bool&) -> bool {\n";
    for my $m (@mods) {
        if ($m->{hooks}{find_directive}) {
            $s .= "    if $m->{id}_find_directive(name, cur_cmd, cur_mtype, out_flags, out_mtype, out_dir, found) { return true; }\n";
        }
    }
    $s .= "    return false;\n}\n\n";

    $s .= "fn ext_enter_block(name: const u8[:], cur_cmd: u32, cur_mtype: u8, node: i64, out: ExtBlk&) -> bool {\n";
    for my $m (@mods) {
        if ($m->{hooks}{enter_block}) {
            $s .= "    if $m->{id}_enter_block(name, cur_cmd, cur_mtype, node, out) { return true; }\n";
        }
    }
    $s .= "    return false;\n}\n";
    write_file("$ext_dir/ext_meta.goose", $s);
}

# ---- 2. build/ext/ext_conf.goose ----
{
    my $s = "// Generated by tools/gen-ext.pl. Do not edit.\n";
    $s .= "import std;\n";
    $s .= "import core.ext_api;\n";
    for my $m (@mods) {
        for my $imp (@{$m->{conf_imports}}) {
            $s .= "import ext.$m->{id}.$imp;\n";
        }
    }
    $s .= "\n";

    $s .= "fn ext_conf_reset() {\n";
    for my $m (@mods) { $s .= "    $m->{id}_conf_reset();\n" if $m->{hooks}{conf_reset}; }
    $s .= "}\n\n";

    $s .= "fn ext_main_apply(n: i64) -> bool {\n";
    for my $m (@mods) { $s .= "    if !$m->{id}_main_apply(n) { return false; }\n" if $m->{hooks}{main_apply}; }
    $s .= "    return true;\n}\n\n";

    $s .= "fn ext_http_apply(n: i64, level: i64, li: i64, si: i64, handled: bool&) -> bool {\n";
    for my $m (@mods) {
        if ($m->{hooks}{http_apply}) {
            $s .= "    {\n        let ok = $m->{id}_http_apply(n, level, li, si, handled);\n        if handled { return ok; }\n    }\n";
        }
    }
    $s .= "    return true;\n}\n\n";

    $s .= "fn ext_loc_merge(parent_li: i64, child_li: i64) {\n";
    for my $m (@mods) { $s .= "    $m->{id}_loc_merge(parent_li, child_li);\n" if $m->{hooks}{loc_merge}; }
    $s .= "}\n\n";

    $s .= "fn ext_conf_finish() -> bool {\n";
    for my $m (@mods) { $s .= "    if !$m->{id}_conf_finish() { return false; }\n" if $m->{hooks}{conf_finish}; }
    $s .= "    return true;\n}\n\n";

    $s .= "fn ext_loc_fast_hdr_ok(li: i64) -> bool {\n";
    for my $m (@mods) { $s .= "    if !$m->{id}_loc_fast_hdr_ok(li) { return false; }\n" if $m->{hooks}{loc_fast_hdr_ok}; }
    $s .= "    return true;\n}\n\n";

    $s .= "fn ext_loc_fast_cache_ok(li: i64) -> bool {\n";
    for my $m (@mods) { $s .= "    if !$m->{id}_loc_fast_cache_ok(li) { return false; }\n" if $m->{hooks}{loc_fast_cache_ok}; }
    $s .= "    return true;\n}\n\n";

    $s .= "fn ext_bank_save() {\n";
    for my $m (@mods) { $s .= "    $m->{id}_bank_save();\n" if $m->{hooks}{bank_save}; }
    $s .= "}\n\n";

    $s .= "fn ext_bank_restore() {\n";
    for my $m (@mods) { $s .= "    $m->{id}_bank_restore();\n" if $m->{hooks}{bank_restore}; }
    $s .= "}\n\n";

    $s .= "fn ext_bank_commit() {\n";
    for my $m (@mods) { $s .= "    $m->{id}_bank_commit();\n" if $m->{hooks}{bank_commit}; }
    $s .= "}\n\n";

    $s .= "fn ext_bank_discard() {\n";
    for my $m (@mods) { $s .= "    $m->{id}_bank_discard();\n" if $m->{hooks}{bank_discard}; }
    $s .= "}\n";
    write_file("$ext_dir/ext_conf.goose", $s);
}

# ---- 3. build/ext/ext_rt.goose ----
{
    my $s = "// Generated by tools/gen-ext.pl. Do not edit.\n";
    $s .= "import std;\n";
    $s .= "import core.ext_api;\n";
    $s .= "import http.hreq;\n";
    $s .= "import http.hout;\n";
    for my $m (@mods) {
        for my $imp (@{$m->{rt_imports}}) {
            $s .= "import ext.$m->{id}.$imp;\n";
        }
    }
    $s .= "\n";

    $s .= "fn ext_master_init() -> bool {\n";
    for my $m (@mods) { $s .= "    if !$m->{id}_master_init() { return false; }\n" if $m->{hooks}{master_init}; }
    $s .= "    return true;\n}\n\n";

    $s .= "fn ext_master_worker_crashed(pid: i32) {\n";
    for my $m (@mods) { $s .= "    $m->{id}_master_worker_crashed(pid);\n" if $m->{hooks}{master_worker_crashed}; }
    $s .= "}\n\n";

    $s .= "fn ext_worker_init(worker_idx: i64) {\n";
    for my $m (@mods) { $s .= "    $m->{id}_worker_init(worker_idx);\n" if $m->{hooks}{worker_init}; }
    $s .= "}\n\n";

    $s .= "fn ext_worker_exit() {\n";
    for my $m (@mods) { $s .= "    $m->{id}_worker_exit();\n" if $m->{hooks}{worker_exit}; }
    $s .= "}\n\n";

    $s .= "fn ext_timer_wait(cur_ms: i32) -> i32 {\n";
    $s .= "    var w = cur_ms;\n";
    for my $m (@mods) { $s .= "    w = $m->{id}_timer_wait(w);\n" if $m->{hooks}{timer_wait}; }
    $s .= "    return w;\n}\n\n";

    $s .= "fn ext_timer_tick(now_ms: i64) {\n";
    for my $m (@mods) { $s .= "    $m->{id}_timer_tick(now_ms);\n" if $m->{hooks}{timer_tick}; }
    $s .= "}\n\n";

    for my $ph (qw(post_read server_rewrite rewrite preaccess access)) {
        $s .= "fn ext_$ph(r: Req&) -> i64 {\n";
        for my $m (@mods) {
            if ($m->{hooks}{$ph}) {
                $s .= "    {\n        let rc = $m->{id}_$ph(r);\n        if rc != RC_DECLINED { return rc; }\n    }\n";
            }
        }
        $s .= "    return RC_DECLINED;\n}\n\n";
    }

    $s .= "fn ext_content(r: Req&, handler: i64) -> i64 {\n";
    for my $m (@mods) {
        if ($m->{hooks}{content}) {
            $s .= "    {\n        let rc = $m->{id}_content(r, handler);\n        if rc != RC_DECLINED { return rc; }\n    }\n";
        }
    }
    $s .= "    return 500;\n}\n\n";

    $s .= "fn ext_header_filter(r: Req&) -> i64 {\n";
    for my $m (@mods) {
        if ($m->{hooks}{header_filter}) {
            $s .= "    {\n        let rc = $m->{id}_header_filter(r);\n        if rc != 0 { return rc; }\n    }\n";
        }
    }
    $s .= "    return 0;\n}\n\n";

    $s .= "fn ext_var_eval(r: Req&, mod: i64, midx: i64, out: u8[>..<]&) -> bool {\n";
    for my $m (@mods) {
        if ($m->{hooks}{var_eval}) {
            $s .= "    if $m->{id}_var_eval(r, mod, midx, out) { return true; }\n";
        }
    }
    $s .= "    return false;\n}\n\n";

    $s .= "fn ext_upstream_done(r: Req&, ub: i64, peer_idx: i64, peer_addr: const u8[:], status: i64, bytes_in: i64, bytes_out: i64, resp_ms: i64) {\n";
    for my $m (@mods) {
        if ($m->{hooks}{upstream_done}) {
            $s .= "    $m->{id}_upstream_done(r, ub, peer_idx, peer_addr, status, bytes_in, bytes_out, resp_ms);\n";
        }
    }
    $s .= "}\n\n";

    $s .= "fn ext_cache_done(r: Req&, pi: i64, cache_status: i64, bytes_sent: i64) {\n";
    for my $m (@mods) {
        if ($m->{hooks}{cache_done}) {
            $s .= "    $m->{id}_cache_done(r, pi, cache_status, bytes_sent);\n";
        }
    }
    $s .= "}\n\n";

    $s .= "fn ext_log(r: Req&) {\n";
    for my $m (@mods) { $s .= "    $m->{id}_log(r);\n" if $m->{hooks}{log}; }
    $s .= "}\n\n";

    $s .= "fn ext_request_done(r: Req&) {\n";
    for my $m (@mods) { $s .= "    $m->{id}_request_done(r);\n" if $m->{hooks}{request_done}; }
    $s .= "}\n";
    write_file("$ext_dir/ext_rt.goose", $s);
}

# ---- 4. build/ext/ext_native.h ----
{
    my $s = "/* Generated by tools/gen-ext.pl. Do not edit. */\n";
    for my $m (@mods) {
        for my $ch (@{$m->{c_headers}}) {
            $s .= "#include " . gstr($ch) . "\n";
        }
    }
    write_file("$ext_dir/ext_native.h", $s);
}

# ---- 5. build/ext/ext.mk ----
{
    my @cflags = grep { $_ ne '' } map { $_->{cflags} } @mods;
    my @libs   = grep { $_ ne '' } map { $_->{libs}   } @mods;
    my @deps   = map { ($_->{manifest}, @{$_->{goose_files}}, @{$_->{c_headers}}) } @mods;
    my $s = "# Generated by tools/gen-ext.pl. Do not edit.\n";
    $s .= "EXT_CFLAGS := " . join(' ', @cflags) . "\n";
    $s .= "EXT_LIBS   := " . join(' ', @libs)   . "\n";
    $s .= "EXT_DEPS   := " . join(' ', @deps)   . "\n";
    $s .= "\$(EXT_DEPS): ;\n" if @deps;
    write_file("$ext_dir/ext.mk", $s);
}
