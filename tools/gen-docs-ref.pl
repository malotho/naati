#!/usr/bin/perl
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Generates Hextra Markdown reference pages for all built-in directives and variables
# straight from src/conf/schema.goose, src/conf/schema_table.goose, and src/conf/http_conf.goose.
# Zero Python. Run from repo root: tools/gen-docs-ref.pl
use strict;
use warnings;
use File::Path qw(make_path);

my $root = shift || '.';
my $out_dir = "$root/site/content/docs/compatibility";
make_path($out_dir);

# 1. Read unbuilt modules from src/conf/schema.goose
my %not_built = (
    'stream_geoip_module' => 1,
    # OS-specific non-Linux event modules in schema_table.goose
    'devpoll_module'      => 1,
    'eventport_module'    => 1,
    'iocp_module'         => 1,
    'kqueue_module'       => 1,
    'poll_module'         => 1,
    'select_module'       => 1,
    'rtsig_module'        => 1,
);
{
    open my $fh, '<', "$root/src/conf/schema.goose" or die "open schema.goose: $!";
    local $/;
    my $txt = <$fh>;
    close $fh;
    if ($txt =~ /let\s+NOT_BUILT\s*=\s*\[(.*?)\];/s) {
        my $body = $1;
        while ($body =~ /"([^"]+)"/g) { $not_built{$1} = 1; }
    }
}

# Exclude directives not supported in static single-binary builds or rejected unconditionally
my %excluded_dirs = (
    'load_module'  => 1,
    'ssl_ech_file' => 1,
    'ssl_engine'   => 1,
);

sub decode_contexts {
    my ($fl, $mtype) = @_;
    my @ctx;
    return ('any') if ($fl & 0xFF000000) == 0xFF000000;
    push @ctx, 'main' if $fl & 0x01000000;
    if ($mtype == 3) {
        push @ctx, 'events' if $fl & 0x02000000;
    } elsif ($mtype == 4) {
        push @ctx, 'http'         if $fl & 0x02000000;
        push @ctx, 'server'       if $fl & 0x04000000;
        push @ctx, 'location'     if $fl & 0x08000000;
        push @ctx, 'upstream'     if $fl & 0x10000000;
        push @ctx, 'if in server' if $fl & 0x20000000;
        push @ctx, 'if in loc'    if $fl & 0x40000000;
        push @ctx, 'limit_except' if $fl & 0x80000000;
    } elsif ($mtype == 5) {
        push @ctx, 'mail'         if $fl & 0x02000000;
        push @ctx, 'mail server'  if $fl & 0x04000000;
    } elsif ($mtype == 6) {
        push @ctx, 'stream'          if $fl & 0x02000000;
        push @ctx, 'stream server'   if $fl & 0x04000000;
        push @ctx, 'stream upstream' if $fl & 0x08000000;
    }
    return @ctx ? @ctx : ('main');
}

# 2. Parse src/conf/schema_table.goose
my %by_mod;
my %seen_pair;
my $total_dirs = 0;
{
    open my $fh, '<', "$root/src/conf/schema_table.goose" or die "open schema_table.goose: $!";
    while (<$fh>) {
        if (/Directive\s*\{\s*name:\s*"([^"]+)",\s*flags:\s*0x([0-9A-Fa-f]+),\s*mtype:\s*(\d+),\s*module:\s*"([^"]+)"/) {
            my ($name, $hex, $mtype, $mod) = ($1, hex($2), int($3), $4);
            next if $not_built{$mod};
            next if $excluded_dirs{$name};
            next if $seen_pair{"$mod|$name"}++;
            my @ctx = decode_contexts($hex, $mtype);
            my $is_block = ($hex & 0x100) ? 'block' : 'directive';
            push @{$by_mod{$mod}}, { name => $name, ctx => join(', ', @ctx), kind => $is_block, mtype => $mtype };
            $total_dirs++;
        }
    }
    close $fh;
}

# Order groups nicely: Core & Events -> HTTP -> Stream -> Mail
my @group_defs = (
    { title => 'Core & Events',      match => sub { my ($m, $t) = @_; $t == 1 || $t == 2 || $t == 3 } },
    { title => 'HTTP Modules',       match => sub { my ($m, $t) = @_; $t == 4 } },
    { title => 'Stream (TCP / UDP)', match => sub { my ($m, $t) = @_; $t == 6 } },
    { title => 'Mail (SMTP / IMAP / POP3)', match => sub { my ($m, $t) = @_; $t == 5 } },
);

open my $dfh, '>', "$out_dir/directives-index.md" or die "write directives-index.md: $!";
print $dfh <<"EOF";
---
title: Directives Index
description: "Complete searchable reference of all $total_dirs NGINX configuration directives recognized by naati and their valid contexts."
weight: 2
---

Complete index of **$total_dirs configuration directives** recognized by **naati**.

Use the **Search** bar above (`Ctrl+K` / `⌘K`) to instantly check whether any NGINX directive is recognized and which contexts accept it. See [Behavioral Notes]({{< relref "/docs/compatibility/behavioral-notes" >}}) for directives that restrict specific modes (such as `disable_symlinks off`).

EOF

for my $g (@group_defs) {
    my @mods = grep {
        my $m = $_;
        my $t = $by_mod{$m}[0]{mtype};
        $g->{match}->($m, $t);
    } sort keys %by_mod;
    next unless @mods;

    print $dfh "## $g->{title}\n\n";
    for my $m (@mods) {
        my @items = sort { $a->{name} cmp $b->{name} } @{$by_mod{$m}};
        print $dfh "### `$m`\n\n";
        print $dfh "| Directive | Contexts | Form |\n";
        print $dfh "|---|---|---|\n";
        for my $it (@items) {
            print $dfh "| `$it->{name}` | $it->{ctx} | $it->{kind} |\n";
        }
        print $dfh "\n";
    }
}
close $dfh;

# 3. Parse HTTP and Stream built-in variables from src/conf/http_conf.goose
my (@http_vars, @stream_vars);
{
    open my $fh, '<', "$root/src/conf/http_conf.goose" or die "open http_conf.goose: $!";
    local $/;
    my $txt = <$fh>;
    close $fh;

    if ($txt =~ /let\s+HC_VARS\s*=\s*\[(.*?)\];/s) {
        my $b = $1;
        while ($b =~ /name:\s*"([^"]+)"/g) { push @http_vars, $1; }
    }
    if ($txt =~ /let\s+ST_VARS\s*=\s*\[(.*?)\];/s) {
        my $b = $1;
        while ($b =~ /name:\s*"([^"]+)"/g) { push @stream_vars, $1; }
    }
}
my %u_http   = map { $_ => 1 } @http_vars;   @http_vars   = sort keys %u_http;
my %u_stream = map { $_ => 1 } @stream_vars; @stream_vars = sort keys %u_stream;

my $http_n   = scalar @http_vars;
my $stream_n = scalar @stream_vars;

open my $vfh, '>', "$out_dir/variables-index.md" or die "write variables-index.md: $!";
print $vfh <<"EOF";
---
title: Variables Index
description: "Built-in HTTP ($http_n) and Stream ($stream_n) variables plus dynamic prefix families supported by naati."
weight: 3
---

Complete index of built-in variables in **naati**: **$http_n HTTP variables**, **$stream_n Stream variables**, plus dynamic prefix families and user-defined variables (`set`, `map`, `geo`, `auth_request_set`, regex captures).

## Dynamic Variable Families

| Prefix | Scope | Description |
|---|---|---|
| `\$http_<name>` | HTTP | Incoming request header (lowercased, `-` replaced with `_`) |
| `\$arg_<name>` | HTTP | Query string argument `<name>` |
| `\$cookie_<name>` | HTTP | Incoming request cookie `<name>` |
| `\$sent_http_<name>` | HTTP | Outgoing response header `<name>` |
| `\$sent_trailer_<name>` | HTTP | Outgoing HTTP response trailer `<name>` |
| `\$upstream_http_<name>` | HTTP | Response header received from the upstream server |
| `\$upstream_trailer_<name>` | HTTP | Trailer received from the upstream server (HTTP/1.1 chunked or HTTP/2/gRPC) |
| `\$upstream_cookie_<name>` | HTTP | `Set-Cookie` cookie received from the upstream server |
| `\$proxy_protocol_tlv_<name>` | HTTP & Stream | PROXY protocol v2 TLV attribute |

## HTTP Built-In Variables ($http_n)

| Variable | Variable | Variable |
|---|---|---|
EOF

for (my $i = 0; $i < @http_vars; $i += 3) {
    my $a = defined $http_vars[$i]     ? '`$' . $http_vars[$i] . '`'     : '';
    my $b = defined $http_vars[$i + 1] ? '`$' . $http_vars[$i + 1] . '`' : '';
    my $c = defined $http_vars[$i + 2] ? '`$' . $http_vars[$i + 2] . '`' : '';
    print $vfh "| $a | $b | $c |\n";
}

print $vfh <<"EOF";

## Stream Built-In Variables ($stream_n)

| Variable | Variable | Variable |
|---|---|---|
EOF

for (my $i = 0; $i < @stream_vars; $i += 3) {
    my $a = defined $stream_vars[$i]     ? '`$' . $stream_vars[$i] . '`'     : '';
    my $b = defined $stream_vars[$i + 1] ? '`$' . $stream_vars[$i + 1] . '`' : '';
    my $c = defined $stream_vars[$i + 2] ? '`$' . $stream_vars[$i + 2] . '`' : '';
    print $vfh "| $a | $b | $c |\n";
}
close $vfh;

print "Generated directives-index.md ($total_dirs directives) and variables-index.md ($http_n HTTP, $stream_n Stream)\n";
