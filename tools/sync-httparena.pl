#!/usr/bin/perl
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Synchronizes README.md, PERF.md, Hextra docs, and Shields.io badge JSON files
# from live https://http-arena.com machine-readable data (data.json, badge/index.json).
# Zero Python, zero external CPAN dependencies (core Perl 5 + curl only).
#
# Usage:
#   perl tools/sync-httparena.pl [--root DIR] [--input-dir DIR] [--check] [--dry-run] [--summary-file PATH]
use strict;
use warnings;
use utf8;
use Encode qw(decode encode FB_CROAK);
use File::Path qw(make_path);
use File::Spec;
use File::Temp qw(tempfile);
use Getopt::Long qw(GetOptions);
use JSON::PP ();
use List::Util qw(max min);

binmode STDOUT, ':encoding(UTF-8)';
binmode STDERR, ':encoding(UTF-8)';

my $MAX_FETCH_BYTES = 16 * 1024 * 1024; # 16 MiB cap on remote payloads

my $root         = '.';
my $input_dir    = '';
my $check_only   = 0;
my $dry_run      = 0;
my $summary_file = '';

GetOptions(
    'root=s'         => \$root,
    'input-dir=s'    => \$input_dir,
    'check'          => \$check_only,
    'dry-run'        => \$dry_run,
    'summary-file=s' => \$summary_file,
) or die "Usage: $0 [--root DIR] [--input-dir DIR] [--check] [--dry-run] [--summary-file PATH]\n";

my %URLS = (
    'data.json'        => 'https://http-arena.com/data.json',
    'badge-index.json' => 'https://http-arena.com/badge/index.json',
    'index.html'       => 'https://http-arena.com/',
    'naati.html'       => 'https://http-arena.com/frameworks/naati/',
);

sub die_schema {
    my ($msg) = @_;
    die "sync-httparena: schema error: $msg\n";
}

sub decode_utf8_strict {
    my ($bytes, $label) = @_;
    my $text = eval { decode('UTF-8', $bytes, FB_CROAK) };
    die "sync-httparena: invalid UTF-8 in $label: $@\n" if $@ || !defined $text;
    return $text;
}

sub slurp_utf8 {
    my ($path) = @_;
    open my $fh, '<:raw', $path or die "sync-httparena: open $path: $!\n";
    local $/;
    my $bytes = <$fh>;
    close $fh;
    $bytes //= '';
    return decode_utf8_strict($bytes, $path);
}

sub write_utf8_atomic {
    my ($path, $content) = @_;
    my ($vol, $dir, undef) = File::Spec->splitpath($path);
    my $parent = File::Spec->catpath($vol, $dir, '');
    $parent = '.' if $parent eq '';
    make_path($parent) unless -d $parent;

    my $bytes = encode('UTF-8', $content, FB_CROAK);
    my ($tmp_fh, $tmp_path) = tempfile('.sync-httparena.XXXXXX', DIR => $parent, UNLINK => 0);
    eval {
        binmode $tmp_fh, ':raw';
        print {$tmp_fh} $bytes or die "print $tmp_path: $!";
        close $tmp_fh          or die "close $tmp_path: $!";
        chmod 0644, $tmp_path  or die "chmod $tmp_path: $!";
        rename $tmp_path, $path or die "rename $tmp_path -> $path: $!";
    };
    if ($@) {
        my $err = $@;
        close $tmp_fh if defined $tmp_fh;
        unlink $tmp_path if defined $tmp_path && -e $tmp_path;
        die "sync-httparena: atomic write failed for $path: $err\n";
    }
}

sub fetch_source {
    my ($name) = @_;
    if ($input_dir ne '') {
        my $path = File::Spec->catfile($input_dir, $name);
        return slurp_utf8($path);
    }
    my $url = $URLS{$name} // die "sync-httparena: unknown source '$name'\n";
    open my $fh, '-|',
        'curl', '-fsSL',
        '--proto', '=https',
        '--proto-redir', '=https',
        '--max-redirs', '5',
        '--retry', '3',
        '--retry-delay', '2',
        '--max-time', '30',
        '-A', 'naati-httparena-sync/1.0',
        $url
        or die "sync-httparena: failed to execute curl for $url: $!\n";
    binmode $fh, ':raw';

    my $bytes = '';
    while (1) {
        my $n = read($fh, my $chunk, 65536);
        die "sync-httparena: read error from curl for $url: $!\n" unless defined $n;
        last if $n == 0;
        $bytes .= $chunk;
        if (length($bytes) > $MAX_FETCH_BYTES) {
            close $fh;
            die "sync-httparena: response from $url exceeded $MAX_FETCH_BYTES bytes\n";
        }
    }
    close $fh;
    my $status = $?;
    if ($status != 0 || length($bytes) == 0) {
        die "sync-httparena: curl failed for $url (exit " . ($status >> 8) . ")\n";
    }
    return decode_utf8_strict($bytes, $url);
}

sub decode_json_strict {
    my ($raw, $label) = @_;
    my $obj = eval { JSON::PP->new->utf8(0)->decode($raw) };
    if ($@ || !defined $obj) {
        die_schema("invalid JSON in $label: $@");
    }
    return $obj;
}

sub is_num {
    my ($v) = @_;
    return 0 unless defined($v) && !ref($v) && length($v) <= 32;
    return 0 unless $v =~ /\A-?(?:\d+(?:\.\d+)?|\.\d+)\z/;
    my $n = 0 + $v;
    return ($n == $n && abs($n) < 1e15) ? 1 : 0;
}

sub require_num {
    my ($v, $label) = @_;
    die_schema("expected finite number for $label") unless is_num($v);
    return 0 + $v;
}

sub require_pos_int {
    my ($v, $label) = @_;
    die_schema("expected positive integer for $label")
        unless defined($v) && !ref($v) && length($v) <= 15 && $v =~ /\A[1-9]\d*\z/;
    return int($v);
}

sub require_nonneg_int {
    my ($v, $label) = @_;
    die_schema("expected non-negative integer for $label")
        unless defined($v) && !ref($v) && length($v) <= 15 && $v =~ /\A\d+\z/;
    return int($v);
}

sub require_safe_text {
    my ($v, $label, $max_len) = @_;
    $max_len //= 120;
    die_schema("missing string for $label") unless defined($v) && !ref($v);
    die_schema("unsafe or overlong text for $label: '$v'")
        unless length($v) > 0 && length($v) <= $max_len
        && $v =~ /\A[A-Za-z0-9 ._+()\/:,#-]+\z/;
    return $v;
}

sub require_httparena_url {
    my ($v, $label) = @_;
    die_schema("missing URL for $label") unless defined($v) && !ref($v);
    die_schema("untrusted or overlong URL for $label: '$v'")
        unless length($v) <= 256
        && $v =~ m{\Ahttps://http-arena\.com/[A-Za-z0-9/_.#&=,%-]*\z};
    return $v;
}

sub is_tuned_meta {
    my ($m) = @_;
    return 0 unless ref($m) eq 'HASH';
    return 1 if defined($m->{mode}) && !ref($m->{mode}) && lc($m->{mode}) eq 'tuned';
    return 1 if $m->{tuned};
    return 0;
}

sub html_esc {
    my ($s) = @_;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    return $s;
}

sub comma_int {
    my ($n) = @_;
    my $s = sprintf('%.0f', $n);
    1 while $s =~ s/^(-?\d+)(\d{3})/$1,$2/;
    return $s;
}

sub fmt_score_num {
    my ($n) = @_;
    return (abs($n - int($n)) < 1e-9) ? sprintf('%d', $n) : sprintf('%.1f', $n);
}

sub fmt_pct {
    my ($num, $den) = @_;
    return '0%' if $den <= 0;
    my $p = ($num / $den) * 100.0;
    return '100%' if abs($p - 100.0) < 1e-6;
    return sprintf('%.1f%%', $p);
}

sub fmt_signed_pct {
    my ($a, $b) = @_;
    die_schema("cannot compute percentage delta against zero baseline") if $b <= 0;
    my $pct = (($a - $b) / $b) * 100.0;
    return sprintf('%+.1f%%', $pct);
}

sub fmt_rps {
    my ($rps) = @_;
    if ($rps >= 20_000_000) {
        return sprintf('%.1fM', $rps / 1_000_000);
    } elsif ($rps >= 1_000_000) {
        return sprintf('%.2fM', $rps / 1_000_000);
    } elsif ($rps >= 1_000) {
        return sprintf('%.0fk', $rps / 1_000);
    }
    return comma_int($rps);
}

sub fmt_mult {
    my ($a, $b) = @_;
    die_schema("cannot compute multiplier against zero baseline") if $b <= 0;
    my $r = $a / $b;
    return ($r >= 10.0) ? sprintf('%.1f×', $r) : sprintf('%.2f×', $r);
}

sub fmt_p99_compare {
    my ($ng_ms, $na_ms, $bold) = @_;
    die_schema("cannot compute latency ratio against non-positive latency") if $na_ms <= 0 || $ng_ms <= 0;
    my $b = $bold ? '**' : '';
    if ($ng_ms >= $na_ms) {
        my $r = sprintf('%.1f×', $ng_ms / $na_ms);
        return "${b}${r}${b} lower p99";
    }
    my $r = sprintf('%.1f×', $na_ms / $ng_ms);
    return "${b}${r}${b} higher p99";
}

sub parse_mem_mib {
    my ($s, $label) = @_;
    die_schema("missing memory string for $label") unless defined($s) && !ref($s);
    if ($s =~ /\A(\d+(?:\.\d+)?)\s*GiB\z/i) {
        return $1 * 1024.0;
    } elsif ($s =~ /\A(\d+(?:\.\d+)?)\s*MiB\z/i) {
        return 0.0 + $1;
    } elsif ($s =~ /\A(\d+(?:\.\d+)?)\s*KiB\z/i) {
        return $1 / 1024.0;
    } elsif ($s =~ /\A(\d+(?:\.\d+)?)\s*GB\z/i) {
        return $1 * 1000.0 * 1000.0 * 1000.0 / (1024.0 * 1024.0);
    } elsif ($s =~ /\A(\d+(?:\.\d+)?)\s*MB\z/i) {
        return $1 * 1000.0 * 1000.0 / (1024.0 * 1024.0);
    }
    die_schema("unrecognized memory format '$s' for $label");
}

sub parse_lat_ms {
    my ($s, $label) = @_;
    die_schema("missing latency string for $label") unless defined($s) && !ref($s);
    if ($s =~ /\A(\d+(?:\.\d+)?)\s*s\z/i) {
        return $1 * 1000.0;
    } elsif ($s =~ /\A(\d+(?:\.\d+)?)\s*ms\z/i) {
        return 0.0 + $1;
    } elsif ($s =~ /\A(\d+(?:\.\d+)?)\s*(?:us|\x{00B5}s|\x{03BC}s)\z/i) {
        return $1 / 1000.0;
    } elsif ($s =~ /\A(\d+(?:\.\d+)?)\s*ns\z/i) {
        return $1 / 1_000_000.0;
    }
    die_schema("unrecognized latency format '$s' for $label");
}

sub fmt_lat {
    my ($s, $label) = @_;
    die_schema("missing latency string for $label") unless defined($s) && !ref($s);
    if ($s =~ /\A(\d+(?:\.\d+)?)\s*(s|ms|us|\x{00B5}s|\x{03BC}s|ns)\z/i) {
        my ($num, $unit) = ($1, lc($2));
        $unit = 'us' if $unit eq "\x{00B5}s" || $unit eq "\x{03BC}s";
        return "$num $unit";
    }
    die_schema("unrecognized latency string '$s' for $label");
}

sub fmt_bw {
    my ($s, $label) = @_;
    die_schema("missing bandwidth string for $label") unless defined($s) && !ref($s);
    if ($s =~ /\A(\d+(?:\.\d+)?)\s*(GB\/s|MB\/s|KB\/s|B\/s|GB|MB|KB|B)\z/) {
        return "$1 $2";
    }
    die_schema("unrecognized bandwidth string '$s' for $label");
}

sub fmt_mem_mib_or_gib {
    my ($mib) = @_;
    if ($mib >= 1024.0) {
        return sprintf('%.2f GiB', $mib / 1024.0);
    }
    return sprintf('%.0f MiB', $mib);
}

sub fmt_mem_range {
    my ($lo_mib, $hi_mib) = @_;
    if ($lo_mib >= 1024.0 && $hi_mib >= 1024.0) {
        my $lo = sprintf('%.1f', $lo_mib / 1024.0);
        my $hi = sprintf('%.1f', $hi_mib / 1024.0);
        return ($lo eq $hi) ? "$lo GiB" : "$lo-$hi GiB";
    }
    my $lo = sprintf('%.0f', $lo_mib);
    my $hi = sprintf('%.0f', $hi_mib);
    return ($lo eq $hi) ? "$lo MiB" : "$lo-$hi MiB";
}

sub find_row {
    my ($results, $key, $fw) = @_;
    my $arr = $results->{$key};
    return undef unless ref($arr) eq 'ARRAY';
    for my $row (@$arr) {
        next unless ref($row) eq 'HASH';
        return $row if defined($row->{fw}) && !ref($row->{fw}) && $row->{fw} eq $fw;
    }
    return undef;
}

sub require_row {
    my ($results, $key, $fw) = @_;
    my $row = find_row($results, $key, $fw);
    die_schema("missing result row for fw='$fw' in '$key'") unless defined $row;
    return $row;
}

# --- 1. Fetch & parse inputs ---
my $data_raw   = fetch_source('data.json');
my $badge_raw  = fetch_source('badge-index.json');
my $index_html = fetch_source('index.html');
my $naati_html = fetch_source('naati.html');

my $data  = decode_json_strict($data_raw, 'data.json');
my $badge = decode_json_strict($badge_raw, 'badge-index.json');

die_schema('data.json root must be object')  unless ref($data)  eq 'HASH';
die_schema('badge-index root must be object') unless ref($badge) eq 'HASH';
for my $k (qw(current rounds meta profiles results achievements)) {
    die_schema("data.json missing '$k'") unless exists $data->{$k};
}
die_schema('current must be object')      unless ref($data->{current}) eq 'HASH';
die_schema('rounds must be object')       unless ref($data->{rounds}) eq 'HASH';
die_schema('meta must be object')         unless ref($data->{meta}) eq 'HASH';
die_schema('results must be object')      unless ref($data->{results}) eq 'HASH';
die_schema('profiles must be array')      unless ref($data->{profiles}) eq 'ARRAY';
die_schema('achievements must be object') unless ref($data->{achievements}) eq 'HASH';

my $meta         = $data->{meta};
my $results      = $data->{results};
my $profiles     = $data->{profiles};
my $achievements = $data->{achievements};

die_schema('meta.naati missing')         unless ref($meta->{naati}) eq 'HASH';
die_schema('meta.nginx missing')         unless ref($meta->{nginx}) eq 'HASH';
die_schema('achievements.naati missing') unless ref($achievements->{naati}) eq 'ARRAY';
die_schema('badge.naati missing')        unless ref($badge->{naati}) eq 'HASH';
die_schema('badge.nginx missing')        unless ref($badge->{nginx}) eq 'HASH';

# --- 2. Extract dates & host metadata ---
my $board_date = '';
if ($index_html =~ /"dateModified"\s*:\s*"(\d{4}-\d{2}-\d{2})"/) {
    $board_date = $1;
}
my $naati_date = '';
if ($naati_html =~ /Results updated[^<]*<time\s+datetime="(\d{4}-\d{2}-\d{2})"/s) {
    $naati_date = $1;
}
$naati_date ||= $board_date;
$board_date ||= $naati_date;
die_schema('could not extract snapshot date from index.html or naati.html')
    unless $naati_date =~ /\A\d{4}-\d{2}-\d{2}\z/;

my $cores = require_pos_int($data->{current}{cores}, 'current.cores');
my $cpu_raw = require_safe_text($data->{current}{cpu}, 'current.cpu', 120);
(my $cpu_clean = $cpu_raw) =~ s/\s+\d+-Cores\z//i;
my $cpu_display = "${cores}-core $cpu_clean";

my $kernel_raw = require_safe_text($data->{current}{kernel}, 'current.kernel', 64);
my ($kernel_short) = ($kernel_raw =~ /\A(\d+\.\d+)/);
die_schema("invalid current.kernel '$kernel_raw'") unless defined $kernel_short;

my $round_name = require_safe_text($data->{rounds}{name}, 'rounds.name', 64);

my $naati_ver_tag = '';
if (defined($meta->{naati}{desc}) && !ref($meta->{naati}{desc})
    && $meta->{naati}{desc} =~ /\bnaati\s+(v\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)\b/i)
{
    $naati_ver_tag = $1;
}
my $naati_label = $naati_ver_tag ne '' ? "naati $naati_ver_tag" : 'naati';

# --- 3. Composite rankings & scores from badge-index.json ---
sub scope_metric {
    my ($entry, $family, $variant, $req) = @_;
    my $fw_name = (ref($entry) eq 'HASH' && defined($entry->{framework}) && !ref($entry->{framework}))
        ? $entry->{framework} : '?';
    my $s;
    if (ref($entry) eq 'HASH'
        && ref($entry->{scopes}) eq 'HASH'
        && ref($entry->{scopes}{$family}) eq 'HASH')
    {
        $s = $entry->{scopes}{$family}{$variant};
    }
    if (!defined $s || ref($s) ne 'HASH') {
        die_schema("missing $fw_name.scopes.$family.$variant") if $req;
        return (0.0, undef, undef);
    }
    my $score = require_num($s->{score}, "$fw_name.$family.$variant.score");
    my $rank  = require_pos_int($s->{rank}, "$fw_name.$family.$variant.rank");
    my $of    = require_pos_int($s->{of},   "$fw_name.$family.$variant.of");
    return ($score, $rank, $of);
}

my ($na_h1_s, $na_h1_r, $na_h1_of)       = scope_metric($badge->{naati}, 'h1', 'default',    1);
my ($na_h2_s, $na_h2_r, $na_h2_of)       = scope_metric($badge->{naati}, 'h2', 'default',    1);
my ($na_h3_s, $na_h3_r, $na_h3_of)       = scope_metric($badge->{naati}, 'h3', 'default',    1);
my ($na_h1_ms, $na_h1_mr, $na_h1_mof)    = scope_metric($badge->{naati}, 'h1', 'defaultMem', 1);
my ($na_h2_ms, $na_h2_mr, $na_h2_mof)    = scope_metric($badge->{naati}, 'h2', 'defaultMem', 1);
my ($na_h3_ms, $na_h3_mr, $na_h3_mof)    = scope_metric($badge->{naati}, 'h3', 'defaultMem', 1);

my ($ng_h1_s, $ng_h1_r, $ng_h1_of)       = scope_metric($badge->{nginx}, 'h1', 'default',    1);
my ($ng_h2_s, $ng_h2_r, $ng_h2_of)       = scope_metric($badge->{nginx}, 'h2', 'default',    1);
my ($ng_h3_s, $ng_h3_r, $ng_h3_of)       = scope_metric($badge->{nginx}, 'h3', 'default',    1);
my ($ng_h1_ms, $ng_h1_mr, $ng_h1_mof)    = scope_metric($badge->{nginx}, 'h1', 'defaultMem', 1);
my ($ng_h2_ms, $ng_h2_mr, $ng_h2_mof)    = scope_metric($badge->{nginx}, 'h2', 'defaultMem', 1);
my ($ng_h3_ms, $ng_h3_mr, $ng_h3_mof)    = scope_metric($badge->{nginx}, 'h3', 'defaultMem', 1);

my @infra_board;
for my $fw (sort keys %$badge) {
    my $e = $badge->{$fw};
    next unless ref($e) eq 'HASH';
    next unless defined($e->{type}) && !ref($e->{type}) && $e->{type} eq 'infrastructure';
    next if $e->{tuned};
    my ($s1)  = scope_metric($e, 'h1', 'default',    0);
    my ($s2)  = scope_metric($e, 'h2', 'default',    0);
    my ($s3)  = scope_metric($e, 'h3', 'default',    0);
    my ($m1)  = scope_metric($e, 'h1', 'defaultMem', 0);
    my ($m2)  = scope_metric($e, 'h2', 'defaultMem', 0);
    my ($m3)  = scope_metric($e, 'h3', 'defaultMem', 0);
    push @infra_board, {
        fw      => $fw,
        overall => $s1 + $s2 + $s3,
        mem     => $m1 + $m2 + $m3,
    };
}
die_schema('no untuned infrastructure entries in badge-index.json') unless @infra_board;

my @by_overall = sort { $b->{overall} <=> $a->{overall} || $a->{fw} cmp $b->{fw} } @infra_board;
my @by_mem     = sort { $b->{mem}     <=> $a->{mem}     || $a->{fw} cmp $b->{fw} } @infra_board;

my $infra_total = scalar @by_overall;
my ($na_ov_rank, $na_ov_score, $ng_ov_score);
for my $i (0 .. $#by_overall) {
    if ($by_overall[$i]{fw} eq 'naati') {
        $na_ov_rank  = $i + 1;
        $na_ov_score = $by_overall[$i]{overall};
    }
    if ($by_overall[$i]{fw} eq 'nginx') {
        $ng_ov_score = $by_overall[$i]{overall};
    }
}
my ($na_mem_rank, $na_mem_score, $ng_mem_score);
for my $i (0 .. $#by_mem) {
    if ($by_mem[$i]{fw} eq 'naati') {
        $na_mem_rank  = $i + 1;
        $na_mem_score = $by_mem[$i]{mem};
    }
    if ($by_mem[$i]{fw} eq 'nginx') {
        $ng_mem_score = $by_mem[$i]{mem};
    }
}
die_schema('naati or nginx missing from infrastructure overall board')
    unless defined($na_ov_rank) && defined($ng_ov_score) && defined($na_mem_rank) && defined($ng_mem_score);

my @peers_below;
for my $entry (@by_overall) {
    next if $entry->{fw} eq 'naati';
    next if $entry->{overall} > $na_ov_score;
    my $fw_safe = require_safe_text($entry->{fw}, 'peer framework name', 40);
    push @peers_below, "`$fw_safe` at `" . comma_int($entry->{overall}) . "`";
    last if @peers_below >= 6;
}
my $peers_below_text = @peers_below > 1
    ? join(', ', @peers_below[0 .. $#peers_below - 1]) . ', and ' . $peers_below[-1]
    : (@peers_below == 1 ? $peers_below[0] : '');

# --- 4. Shared profiles won vs NGINX ---
my $shared_profiles = 0;
my $shared_wins     = 0;
for my $p (@$profiles) {
    next unless ref($p) eq 'HASH' && defined($p->{id}) && !ref($p->{id}) && ref($p->{conns}) eq 'ARRAY';
    my $id = $p->{id};
    my ($na_sum, $ng_sum, $cnt) = (0, 0, 0);
    for my $c (@{$p->{conns}}) {
        next unless defined($c) && !ref($c);
        my $key = "$id-$c";
        my $na_r = find_row($results, $key, 'naati');
        my $ng_r = find_row($results, $key, 'nginx');
        next unless defined($na_r) && defined($ng_r);
        next unless is_num($na_r->{rps}) && is_num($ng_r->{rps});
        next unless $na_r->{rps} > 0 && $ng_r->{rps} > 0;
        $na_sum += $na_r->{rps};
        $ng_sum += $ng_r->{rps};
        $cnt++;
    }
    if ($cnt > 0) {
        $shared_profiles++;
        $shared_wins++ if ($na_sum / $cnt) > ($ng_sum / $cnt);
    }
}
die_schema('zero shared profiles found between naati and nginx') if $shared_profiles == 0;
my $shared_phrase_short = ($shared_wins == $shared_profiles)
    ? "winning all $shared_profiles shared profiles"
    : "winning $shared_wins of $shared_profiles shared profiles";
my $shared_phrase_table = ($shared_wins == $shared_profiles)
    ? "wins **all $shared_wins of $shared_profiles** shared profiles"
    : "wins **$shared_wins of $shared_profiles** shared profiles";
my $shared_phrase_md = ($shared_wins == $shared_profiles)
    ? "winning **all $shared_wins of $shared_profiles** shared profiles"
    : "winning **$shared_wins of $shared_profiles** shared profiles";

# --- 5. Per-family detailed comparisons vs NGINX ---
my @h1_keys = qw(baseline-4096 limited-conn-4096 json-tls-4096 static-tls-1024);
my (@na_h1_mibs, @ng_h1_mibs, @h1_ram_ratios);
for my $k (@h1_keys) {
    my $na_r = require_row($results, $k, 'naati');
    my $ng_r = require_row($results, $k, 'nginx');
    my $na_m = parse_mem_mib($na_r->{memory}, "naati.$k.memory");
    my $ng_m = parse_mem_mib($ng_r->{memory}, "nginx.$k.memory");
    die_schema("non-positive memory for $k") if $na_m <= 0 || $ng_m <= 0;
    push @na_h1_mibs, $na_m;
    push @ng_h1_mibs, $ng_m;
    push @h1_ram_ratios, $ng_m / $na_m;
}
my $na_h1_mem_range = fmt_mem_range(min(@na_h1_mibs), max(@na_h1_mibs));
my $ng_h1_mem_range = fmt_mem_range(min(@ng_h1_mibs), max(@ng_h1_mibs));
my $min_ram_ratio = min(@h1_ram_ratios);
my $max_ram_ratio = max(@h1_ram_ratios);
my $ram_compare_md;
if ($min_ram_ratio >= 1.5) {
    my $ram_ratio_lo = sprintf('%.0f', $min_ram_ratio);
    my $ram_ratio_hi = sprintf('%.0f', $max_ram_ratio);
    my $ram_ratio_str = ($ram_ratio_lo eq $ram_ratio_hi)
        ? "${ram_ratio_lo}× less RAM"
        : "${ram_ratio_lo}×-${ram_ratio_hi}× less RAM";
    $ram_compare_md = "**${ram_ratio_str}** (`${na_h1_mem_range}` vs `${ng_h1_mem_range}`)";
} else {
    $ram_compare_md = "RAM `${na_h1_mem_range}` vs `${ng_h1_mem_range}`";
}

my $na_base = require_row($results, 'baseline-4096', 'naati');
my $ng_base = require_row($results, 'baseline-4096', 'nginx');
my $na_jtls = require_row($results, 'json-tls-4096', 'naati');
my $ng_jtls = require_row($results, 'json-tls-4096', 'nginx');
my $na_stls = require_row($results, 'static-tls-1024', 'naati');
my $ng_stls = require_row($results, 'static-tls-1024', 'nginx');

my $base_mult = fmt_mult(require_num($na_base->{rps}, 'naati.baseline.rps'), require_num($ng_base->{rps}, 'nginx.baseline.rps'));
my $jtls_mult = fmt_mult(require_num($na_jtls->{rps}, 'naati.json-tls.rps'), require_num($ng_jtls->{rps}, 'nginx.json-tls.rps'));
my $stls_mult = fmt_mult(require_num($na_stls->{rps}, 'naati.static-tls.rps'), require_num($ng_stls->{rps}, 'nginx.static-tls.rps'));

my $na_bh2 = require_row($results, 'baseline-h2-1024', 'naati');
my $ng_bh2 = require_row($results, 'baseline-h2-1024', 'nginx');
my $na_sh2 = require_row($results, 'static-h2-1024', 'naati');
my $ng_sh2 = require_row($results, 'static-h2-1024', 'nginx');

my $bh2_mult         = fmt_mult(require_num($na_bh2->{rps}, 'naati.bh2.rps'), require_num($ng_bh2->{rps}, 'nginx.bh2.rps'));
my $bh2_ng_p99_ms    = parse_lat_ms($ng_bh2->{p99_latency}, 'nginx.bh2.p99');
my $bh2_na_p99_ms    = parse_lat_ms($na_bh2->{p99_latency}, 'naati.bh2.p99');
my $bh2_p99_bold     = fmt_p99_compare($bh2_ng_p99_ms, $bh2_na_p99_ms, 1);
my $bh2_p99_plain    = fmt_p99_compare($bh2_ng_p99_ms, $bh2_na_p99_ms, 0);
my $bh2_na_p99       = fmt_lat($na_bh2->{p99_latency}, 'naati.bh2.p99');
my $bh2_ng_p99       = fmt_lat($ng_bh2->{p99_latency}, 'nginx.bh2.p99');

my $sh2_mult         = fmt_mult(require_num($na_sh2->{rps}, 'naati.sh2.rps'), require_num($ng_sh2->{rps}, 'nginx.sh2.rps'));
my $sh2_ng_p99_ms    = parse_lat_ms($ng_sh2->{p99_latency}, 'nginx.sh2.p99');
my $sh2_na_p99_ms    = parse_lat_ms($na_sh2->{p99_latency}, 'naati.sh2.p99');
my $sh2_p99_bold     = fmt_p99_compare($sh2_ng_p99_ms, $sh2_na_p99_ms, 1);
my $sh2_p99_plain    = fmt_p99_compare($sh2_ng_p99_ms, $sh2_na_p99_ms, 0);
my $sh2_na_p99       = fmt_lat($na_sh2->{p99_latency}, 'naati.sh2.p99');
my $sh2_ng_p99       = fmt_lat($ng_sh2->{p99_latency}, 'nginx.sh2.p99');

my $na_bh3 = require_row($results, 'baseline-h3-64', 'naati');
my $ng_bh3 = require_row($results, 'baseline-h3-64', 'nginx');
my $na_sh3 = require_row($results, 'static-h3-64', 'naati');
my $ng_sh3 = require_row($results, 'static-h3-64', 'nginx');

my $bh3_na_rps = require_num($na_bh3->{rps}, 'naati.bh3.rps');
my $bh3_ng_rps = require_num($ng_bh3->{rps}, 'nginx.bh3.rps');
my $sh3_na_rps = require_num($na_sh3->{rps}, 'naati.sh3.rps');
my $sh3_ng_rps = require_num($ng_sh3->{rps}, 'nginx.sh3.rps');

my $bh3_mult = fmt_mult($bh3_na_rps, $bh3_ng_rps);
my $sh3_mult = fmt_mult($sh3_na_rps, $sh3_ng_rps);
my $sh3_na_bw  = fmt_bw($na_sh3->{bandwidth}, 'naati.sh3.bw');
my $sh3_na_p99 = fmt_lat($na_sh3->{p99_latency}, 'naati.sh3.p99');
my $sh3_na_mem = fmt_mem_mib_or_gib(parse_mem_mib($na_sh3->{memory}, 'naati.sh3.mem'));

die_schema('results.static-h3-64 missing') unless ref($results->{'static-h3-64'}) eq 'ARRAY';
my @all_sh3 = sort {
    require_num($b->{rps}, 'sh3.rps') <=> require_num($a->{rps}, 'sh3.rps')
} grep { ref($_) eq 'HASH' && is_num($_->{rps}) } @{$results->{'static-h3-64'}};
my $sh3_cross_total = scalar @all_sh3;
my $sh3_cross_rank;
for my $i (0 .. $#all_sh3) {
    if (defined($all_sh3[$i]{fw}) && !ref($all_sh3[$i]{fw}) && $all_sh3[$i]{fw} eq 'naati') {
        $sh3_cross_rank = $i + 1;
        last;
    }
}
die_schema('naati missing in static-h3-64') unless defined $sh3_cross_rank;

my @infra_sh3 = grep {
    my $m = (defined($_->{fw}) && !ref($_->{fw})) ? $meta->{$_->{fw}} : undef;
    ref($m) eq 'HASH' && defined($m->{type}) && !ref($m->{type}) && $m->{type} eq 'infrastructure' && !is_tuned_meta($m);
} @all_sh3;
my $sh3_infra_total = scalar @infra_sh3;
my $sh3_infra_rank;
for my $i (0 .. $#infra_sh3) {
    if ($infra_sh3[$i]{fw} eq 'naati') {
        $sh3_infra_rank = $i + 1;
        last;
    }
}
die_schema('naati missing in infrastructure static-h3-64') unless defined $sh3_infra_rank;

# --- 6. Resilience metrics ---
my $na_resil = $meta->{naati}{resil};
die_schema('meta.naati.resil missing or not object') unless ref($na_resil) eq 'HASH' && keys(%$na_resil) > 0;

my %RESIL_LABELS = (
    h1 => 'HTTP/1.1',
    h2 => 'HTTP/2',
    h3 => 'HTTP/3',
    ws => 'WebSocket',
);
my @resil_order = (qw(h1 h2 h3 ws), grep { !exists $RESIL_LABELS{$_} } sort keys %$na_resil);
my ($resil_passed, $resil_total) = (0.0, 0.0);
my @resil_parts;
for my $k (@resil_order) {
    next unless exists $na_resil->{$k};
    if (!exists $RESIL_LABELS{$k}) {
        die_schema("unsafe resilience surface key '$k'")
            unless defined($k) && !ref($k) && $k =~ /\A[A-Za-z0-9_-]{1,24}\z/;
    }
    my $pair = $na_resil->{$k};
    die_schema("meta.naati.resil.$k must be [passed, total]")
        unless ref($pair) eq 'ARRAY' && @$pair == 2;
    my $p = require_num($pair->[0], "resil.$k.passed");
    my $t = require_num($pair->[1], "resil.$k.total");
    die_schema("invalid resil counts for $k: $p/$t") if $t <= 0 || $p < 0 || $p > $t;
    $resil_passed += $p;
    $resil_total  += $t;
    my $lbl = $RESIL_LABELS{$k} // uc($k);
    push @resil_parts, "$lbl `" . fmt_score_num($p) . '/' . fmt_score_num($t) . '`';
}
die_schema('empty resil totals') if $resil_total <= 0;
my $resil_ratio_str = fmt_score_num($resil_passed) . '/' . fmt_score_num($resil_total);
my $resil_pct_str   = fmt_pct($resil_passed, $resil_total);
my $resil_pct_num   = ($resil_passed / $resil_total) * 100.0;
my $resil_breakdown = join(', ', @resil_parts);

my @infra_resil_entries;
for my $fw (sort keys %$meta) {
    my $m = $meta->{$fw};
    next unless ref($m) eq 'HASH';
    next unless defined($m->{type}) && !ref($m->{type}) && $m->{type} eq 'infrastructure';
    next if is_tuned_meta($m);
    next unless ref($m->{resil}) eq 'HASH' && keys(%{$m->{resil}}) > 0;
    my ($ep, $et) = (0.0, 0.0);
    for my $k (keys %{$m->{resil}}) {
        my $pair = $m->{resil}{$k};
        next unless ref($pair) eq 'ARRAY' && @$pair == 2 && is_num($pair->[0]) && is_num($pair->[1]);
        $ep += $pair->[0];
        $et += $pair->[1];
    }
    push @infra_resil_entries, { fw => $fw, passed => $ep, total => $et, pct => ($et > 0 ? $ep / $et : 0.0) };
}
my $infra_resil_count = scalar @infra_resil_entries;
my $na_resil_pct = $resil_passed / $resil_total;
# Competition ranking: ties at the same pass ratio and count share the same rank.
my $na_resil_rank = 1 + scalar grep {
    $_->{fw} ne 'naati'
    && (($_->{pct} > $na_resil_pct + 1e-9)
        || (abs($_->{pct} - $na_resil_pct) <= 1e-9 && $_->{passed} > $resil_passed + 1e-9))
} @infra_resil_entries;

my $nginx_has_resil = (ref($meta->{nginx}{resil}) eq 'HASH' && keys(%{$meta->{nginx}{resil}}) > 0) ? 1 : 0;
my $resil_infra_note;
if ($infra_resil_count == 1) {
    $resil_infra_note = $nginx_has_resil
        ? 'only Infrastructure entry tested'
        : 'only Infrastructure entry tested; `nginx` not tested';
} else {
    $resil_infra_note = "#$na_resil_rank of $infra_resil_count Infrastructure entries tested";
    $resil_infra_note .= '; `nginx` not tested' unless $nginx_has_resil;
}

# --- 7. Protocol Compliance metrics ---
my $spec = $meta->{naati}{spec};
die_schema('meta.naati.spec missing') unless ref($spec) eq 'HASH';
sub parse_spec_suite {
    my ($s, $name) = @_;
    die_schema("meta.naati.spec.$name missing") unless ref($s) eq 'HASH';
    my $p    = require_nonneg_int($s->{p}, "spec.$name.p");
    my $t    = require_pos_int($s->{t},    "spec.$name.t");
    my $tool = require_safe_text($s->{tool}, "spec.$name.tool", 48);
    die_schema("spec.$name p > t") if $p > $t;
    my %info = (
        p    => $p,
        t    => $t,
        tool => $tool,
        pct  => fmt_pct($p, $t),
        full => ($p == $t ? 1 : 0),
    );
    if (ref($s->{l}) eq 'HASH' && ref($s->{l}{h2c}) eq 'ARRAY' && @{$s->{l}{h2c}} == 2) {
        $info{h2c_p} = require_nonneg_int($s->{l}{h2c}[0], "spec.$name.l.h2c.p");
        $info{h2c_t} = require_pos_int($s->{l}{h2c}[1],    "spec.$name.l.h2c.t");
    }
    return \%info;
}
my $sp_h1 = parse_spec_suite($spec->{h1}, 'h1');
my $sp_h2 = parse_spec_suite($spec->{h2}, 'h2');
my $sp_h3 = parse_spec_suite($spec->{h3}, 'h3');
my $spec_all_100 = ($sp_h1->{full} && $sp_h2->{full} && $sp_h3->{full}) ? 1 : 0;

my $h2_extra_md = '';
if (!$sp_h2->{full} && defined($sp_h2->{h2c_p}) && $sp_h2->{h2c_p} == $sp_h2->{h2c_t}) {
    $h2_extra_md = "; `$sp_h2->{h2c_p}/$sp_h2->{h2c_t}` h2c";
}

my ($spec_prose_md, $spec_short_plain, $spec_short_html);
if ($spec_all_100) {
    $spec_prose_md = "**100% protocol compliance** across HTTP/1.1 (`$sp_h1->{p}/$sp_h1->{t}`), HTTP/2 (`$sp_h2->{p}/$sp_h2->{t}`), and HTTP/3 (`$sp_h3->{p}/$sp_h3->{t}`)";
    $spec_short_plain = '100% HTTP/1.1/2/3 spec compliance';
    $spec_short_html  = '<strong>100%</strong> HTTP/1.1/2/3 spec compliance';
} else {
    $spec_prose_md = "**Protocol compliance:** HTTP/1.1 `$sp_h1->{p}/$sp_h1->{t}` ($sp_h1->{pct}), HTTP/2 `$sp_h2->{p}/$sp_h2->{t}` ($sp_h2->{pct}$h2_extra_md), and HTTP/3 `$sp_h3->{p}/$sp_h3->{t}` ($sp_h3->{pct})";
    my @full_list;
    push @full_list, 'HTTP/1.1' if $sp_h1->{full};
    push @full_list, 'HTTP/2'   if $sp_h2->{full};
    push @full_list, 'HTTP/3'   if $sp_h3->{full};
    my @part_list;
    push @part_list, "$sp_h1->{pct} H/1.1" unless $sp_h1->{full};
    push @part_list, "$sp_h2->{pct} H/2"   unless $sp_h2->{full};
    push @part_list, "$sp_h3->{pct} H/3"   unless $sp_h3->{full};
    if (@full_list && @part_list) {
        my $full_str  = join(' & ', @full_list);
        my $full_html = join(' &amp; ', @full_list);
        my $part_str  = join(', ', @part_list);
        $spec_short_plain = "100% $full_str compliance ($part_str)";
        $spec_short_html  = "<strong>100%</strong> $full_html compliance ($part_str)";
    } else {
        my $part_str = join(', ', @part_list);
        $spec_short_plain = "spec compliance ($part_str)";
        $spec_short_html  = "spec compliance ($part_str)";
    }
}

# --- 8. CON-1M, gRPC, WebSocket ---
my $con1m_row = find_row($results, 'connections-1m-1000000', 'naati');
my ($con1m_reached, $con1m_p99, $con1m_mem, $con1m_infra_count) = (0, '', '', 0);
if (defined $con1m_row && is_num($con1m_row->{connections_reached})) {
    $con1m_reached = int($con1m_row->{connections_reached});
    $con1m_p99     = fmt_lat($con1m_row->{p99_latency}, 'naati.con1m.p99');
    $con1m_mem     = fmt_mem_mib_or_gib(parse_mem_mib($con1m_row->{memory}, 'naati.con1m.mem'));
    for my $r (@{$results->{'connections-1m-1000000'}}) {
        next unless ref($r) eq 'HASH' && defined($r->{fw}) && !ref($r->{fw}) && is_num($r->{connections_reached});
        my $m = $meta->{$r->{fw}};
        next unless ref($m) eq 'HASH' && defined($m->{type}) && !ref($m->{type}) && $m->{type} eq 'infrastructure' && !is_tuned_meta($m);
        $con1m_infra_count++ if int($r->{connections_reached}) >= 1_000_000;
    }
}

sub max_profile_rps {
    my ($prefix, @conns) = @_;
    my $best = 0;
    for my $c (@conns) {
        my $row = find_row($results, "$prefix-$c", 'naati');
        next unless defined $row && is_num($row->{rps});
        $best = $row->{rps} if $row->{rps} > $best;
    }
    return $best;
}
my $grpc_rps     = max_profile_rps('unary-grpc', 256, 1024);
my $grpc_tls_rps = max_profile_rps('unary-grpc-tls', 256, 1024);
my $ws_echo_rps  = max_profile_rps('echo-ws', 512, 4096, 16384);
my $ws_pipe_rps  = max_profile_rps('echo-ws-pipeline', 512, 4096, 16384);

# --- 9. Achievements ---
my %MEDAL_ORDER = (gold => 0, silver => 1, bronze => 2);
my %MEDAL_EMOJI = (gold => '🥇', silver => '🥈', bronze => '🥉');
my %MEDAL_TITLE = (gold => 'Gold', silver => 'Silver', bronze => 'Bronze');

my @achs;
my ($n_gold, $n_silver, $n_bronze) = (0, 0, 0);
for my $idx (0 .. $#{$achievements->{naati}}) {
    my $a = $achievements->{naati}[$idx];
    die_schema("achievement[$idx] must be object") unless ref($a) eq 'HASH';
    my $medal = lc($a->{medal} // '');
    die_schema("unknown medal '$medal'") unless exists $MEDAL_ORDER{$medal};
    my $rank  = require_pos_int($a->{rank}, "achievement[$idx].rank");
    my $of    = require_pos_int($a->{of},   "achievement[$idx].of");
    die_schema("achievement[$idx] rank > of") if $rank > $of;
    my $axis  = ($a->{axis} // '');
    die_schema("invalid achievement axis '$axis'") unless $axis eq 'family' || $axis eq 'profile';
    my $group = require_safe_text($a->{group}, "achievement[$idx].group", 48);
    my $label = require_safe_text($a->{label}, "achievement[$idx].label", 48);
    my $link  = require_httparena_url($a->{link}, "achievement[$idx].link");

    $n_gold++   if $medal eq 'gold';
    $n_silver++ if $medal eq 'silver';
    $n_bronze++ if $medal eq 'bronze';

    push @achs, {
        idx   => $idx,
        medal => $medal,
        rank  => $rank,
        of    => $of,
        axis  => $axis,
        group => $group,
        label => $label,
        link  => $link,
    };
}
@achs = sort { $MEDAL_ORDER{$a->{medal}} <=> $MEDAL_ORDER{$b->{medal}} || $a->{idx} <=> $b->{idx} } @achs;
my $n_medals = scalar @achs;

my @medal_summary_parts;
push @medal_summary_parts, "🥇 $n_gold Gold"     if $n_gold > 0;
push @medal_summary_parts, "🥈 $n_silver Silver" if $n_silver > 0;
push @medal_summary_parts, "🥉 $n_bronze Bronze" if $n_bronze > 0;
my $medal_summary = @medal_summary_parts ? join(' · ', @medal_summary_parts) : 'none';

sub ach_short_title {
    my ($a) = @_;
    return $a->{label}       if $a->{group} eq 'Composite';
    return 'HTTP/3 Static'   if $a->{group} eq 'HTTP/3' && $a->{label} eq 'Static';
    return "$a->{label} H/2" if $a->{group} eq 'HTTP/2';
    return "$a->{label} H/3" if $a->{group} eq 'HTTP/3';
    return $a->{label};
}

sub ach_is_h3_static {
    my ($a) = @_;
    return ($a->{group} eq 'HTTP/3' && $a->{label} eq 'Static') ? 1 : 0;
}

# --- 10. Derived formatting strings ---
my $ov_delta_pct  = fmt_signed_pct($na_ov_score, $ng_ov_score);
my $h1_delta_pct  = fmt_signed_pct($na_h1_s, $ng_h1_s);
my $h2_delta_pct  = fmt_signed_pct($na_h2_s, $ng_h2_s);
my $h3_delta_pct  = fmt_signed_pct($na_h3_s, $ng_h3_s);
my $ov_mem_mult   = fmt_mult($na_mem_score, $ng_mem_score);
my $na_ov_fmt     = comma_int($na_ov_score);
my $ng_ov_fmt     = comma_int($ng_ov_score);
my $na_mem_fmt    = comma_int($na_mem_score);
my $ng_mem_fmt    = comma_int($ng_mem_score);
my $na_h1_fmt     = comma_int($na_h1_s);
my $ng_h1_fmt     = comma_int($ng_h1_s);
my $na_h2_fmt     = comma_int($na_h2_s);
my $ng_h2_fmt     = comma_int($ng_h2_s);
my $na_h3_fmt     = comma_int($na_h3_s);
my $ng_h3_fmt     = comma_int($ng_h3_s);

my $ov_medal_icon = $na_ov_rank == 1 ? '🥇' : ($na_ov_rank == 2 ? '🥈' : ($na_ov_rank == 3 ? '🥉' : ''));
my $h2_medal_icon = $na_h2_r == 1 ? '🥇 ' : ($na_h2_r == 2 ? '🥈 ' : ($na_h2_r == 3 ? '🥉 ' : ''));
my $h3_medal_icon = $na_h3_r == 1 ? '🥇 ' : ($na_h3_r == 2 ? '🥈 ' : ($na_h3_r == 3 ? '🥉 ' : ''));
my $ov_medal_pfx  = $ov_medal_icon ne '' ? "$ov_medal_icon " : '';

my @mem_firsts;
push @mem_firsts, '**#1 HTTP/1.1**' if $na_h1_mr == 1;
push @mem_firsts, '**#1 HTTP/2**'   if $na_h2_mr == 1;
push @mem_firsts, '**#1 HTTP/3**'   if $na_h3_mr == 1;
my $mem_firsts_note = @mem_firsts
    ? ', including ' . (@mem_firsts > 1
        ? join(', ', @mem_firsts[0 .. $#mem_firsts - 1]) . ' and ' . $mem_firsts[-1]
        : $mem_firsts[0])
    : '';
my $h2_mem_note = ($na_h2_mr == 1) ? ' · **#1** with memory efficiency' : '';
my $h3_mem_note = ($na_h3_mr == 1) ? ' · **#1** with memory efficiency' : '';
my $sh3_cross_note = ($sh3_cross_rank == 1)
    ? "🥇 #1 of all $sh3_cross_total H/3 entries"
    : "#$sh3_cross_rank of all $sh3_cross_total H/3 entries";

my ($con1m_card_html, $con1m_card_plain, $con1m_md_short, $con1m_md_bullet) = ('', '', '', '');
if ($con1m_reached >= 1_000_000) {
    my $only_pfx = ($con1m_infra_count == 1) ? 'The only Infrastructure server on HttpArena' : 'Infrastructure server on HttpArena';
    my $only_low = ($con1m_infra_count == 1) ? 'only Infrastructure server' : 'Infrastructure server';
    my $only_cap = ($con1m_infra_count == 1) ? 'Only Infrastructure server' : 'Infrastructure server';
    $con1m_card_html  = "$only_pfx completing <strong>1,000,000 concurrent connections</strong> (" . html_esc($con1m_p99) . ' p99, ' . html_esc($con1m_mem) . ' RAM), ';
    $con1m_card_plain = "$only_cap on HttpArena completing 1,000,000 concurrent connections ($con1m_p99 p99, $con1m_mem RAM), ";
    $con1m_md_short   = "**CON-1M** plaintext `1,000,000` concurrent connections (`$con1m_p99` p99, `$con1m_mem` RAM, $only_low completing it)";
    $con1m_md_bullet  = "- **1,000,000 Concurrent Connections:** $only_cap completing plaintext `CON-1M` (`1,000,000` held connections, `$con1m_p99` p99, `$con1m_mem` RAM; [`naati` page](https://http-arena.com/frameworks/naati/)).";
}

my $date_meta_inline = ($naati_date eq $board_date)
    ? "`$naati_date`"
    : "`$naati_date`, board `$board_date`";
my $date_paren_extra = ($naati_date eq $board_date)
    ? ''
    : "board `$board_date`, ";

# --- 11. Build marker block contents ---
my %BLOCKS;

# 11a. README.md card
$BLOCKS{README_CARD} = join("\n",
    '      <h4>⚡ High-Concurrency Edge</h4>',
    "      ${con1m_card_html}<strong>#${na_ov_rank} Overall Infrastructure</strong> (<strong>${ov_delta_pct}</strong> vs NGINX, ${shared_phrase_short}), <strong>${resil_pct_str} Resilience</strong> (${resil_ratio_str} DoS checks), ${spec_short_html}, resilient HTTP/2 upstream keepalive, and native gRPC.<br /><br />",
    '      <a href="https://http-arena.com/frameworks/naati/">Live results ↗</a>',
);

# 11b. README.md achievements HTML block
my $readme_ach_section = '';
if (@achs) {
    my @ach_rows;
    for (my $i = 0; $i < @achs; $i += 4) {
        my @cells;
        for my $j ($i .. $i + 3) {
            if ($j < @achs) {
                my $a     = $achs[$j];
                my $emoji = $MEDAL_EMOJI{$a->{medal}};
                my $title = html_esc(ach_short_title($a));
                my $href  = html_esc($a->{link});
                my $sub   = ach_is_h3_static($a)
                    ? "#$a->{rank} of $a->{of} · #$sh3_cross_rank of $sh3_cross_total overall"
                    : "#$a->{rank} of $a->{of} · " . html_esc($a->{group});
                push @cells, "    <td align=\"center\" width=\"220\"><a href=\"$href\"><strong>$emoji $title</strong></a><br /><sub>$sub</sub></td>";
            } else {
                push @cells, '    <td></td>';
            }
        }
        push @ach_rows, "  <tr>\n" . join("\n", @cells) . "\n  </tr>";
    }
    $readme_ach_section = join("\n",
        '',
        "### ${n_medals} Official HttpArena Achievements: ${medal_summary}",
        '',
        "<table align=\"center\">\n" . join("\n", @ach_rows) . "\n</table>",
    );
}

my @also_bits = ($spec_prose_md);
push @also_bits, $con1m_md_short if $con1m_md_short ne '';
if ($grpc_rps > 0) {
    my $g_str = 'Unary gRPC at **' . fmt_rps($grpc_rps) . ' req/s**';
    $g_str .= ' (`' . fmt_rps($grpc_tls_rps) . '` TLS; [gRPC board ↗](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0))' if $grpc_tls_rps > 0;
    push @also_bits, $g_str;
}
if ($ws_pipe_rps > 0) {
    push @also_bits, 'WebSocket Echo Pipelined at **' . fmt_rps($ws_pipe_rps) . ' req/s**';
}
my $also_text = (@also_bits > 1)
    ? join('; ', @also_bits[0 .. $#also_bits - 1]) . '; and ' . $also_bits[-1]
    : $also_bits[0];

$BLOCKS{README_SECTION} = join("\n",
    "## Performance: HttpArena (${cores}-Core Infrastructure)",
    '',
    "Independent benchmarks run by **[HttpArena](https://http-arena.com/frameworks/naati/)** on a ${cpu_display}. The HttpArena badges above update automatically; highlights below reflect the `${naati_date}` snapshot of `${naati_label}` (${date_paren_extra}${round_name}; [live Infrastructure board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0)).",
    '',
    '### Head-to-Head vs. NGINX',
    '',
    '| Benchmark | naati vs. NGINX | Live on HttpArena |',
    '|---|---|---|',
    "| **Overall Composite** | **#${na_ov_rank} Overall** (`${na_ov_fmt}` vs `${ng_ov_fmt}`, **${ov_delta_pct}**) · ${shared_phrase_table} (**${ov_mem_mult}** with memory efficiency) | [Overall Board ↗](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |",
    "| **HTTP/1.1 & TLS** | **${h1_delta_pct}** composite (`${na_h1_fmt}` vs `${ng_h1_fmt}`) · ${ram_compare_md} · **${stls_mult}** Static TLS · **${jtls_mult}** JSON TLS | [HTTP/1.1 Board ↗](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |",
    "| **HTTP/2** | **${h2_delta_pct}** composite (`${na_h2_fmt}` vs `${ng_h2_fmt}`, **${h2_medal_icon}#${na_h2_r} of ${na_h2_of}**) · **${bh2_mult}** Baseline (${bh2_p99_bold}) · **${sh2_mult}** Static (${sh2_p99_bold})${h2_mem_note} | [HTTP/2 Board ↗](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) |",
    "| **HTTP/3 (QUIC)** | **${h3_delta_pct}** composite (`${na_h3_fmt}` vs `${ng_h3_fmt}`, **${h3_medal_icon}#${na_h3_r} of ${na_h3_of}**) · **${sh3_mult}** Static (**${sh3_cross_note}**) · **${bh3_mult}** Baseline${h3_mem_note} | [HTTP/3 Board ↗](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) |",
    "| **Resilience (DoS)** | **${resil_pct_str} (`${resil_ratio_str}`)**: ${resil_breakdown} (${resil_infra_note}) | [Resilience Profile ↗](https://http-arena.com/docs/test-profiles/resilience/) |",
    ($readme_ach_section ne '' ? $readme_ach_section : ()),
    '',
    "> **Also on HttpArena:** ${also_text}. Explore live numbers on [**naati on HttpArena ↗**](https://http-arena.com/frameworks/naati/) · [**Compare vs. NGINX ↗**](https://http-arena.com/compare/all/#naati) · [Third-Party Benchmarks](https://malotho.github.io/naati/docs/perf/third-party/) *(also merged in [Web Frameworks Benchmark #10507](https://github.com/the-benchmarker/web-frameworks/pull/10507), awaiting next automated run)*.",
);

# 11c. PERF.md section
my @perf_ach_links;
for my $a (@achs) {
    my $emoji = $MEDAL_EMOJI{$a->{medal}};
    my $title = ach_short_title($a);
    my $rank_txt = ach_is_h3_static($a)
        ? "`#$a->{rank}/$a->{of}`, `#$sh3_cross_rank/$sh3_cross_total` across all HTTP/3 entries"
        : "`#$a->{rank}/$a->{of}`";
    push @perf_ach_links, "[$emoji $title ($rank_txt)]($a->{link})";
}
my $perf_ach_bullet = @perf_ach_links
    ? "- **${n_medals} Official Achievements (`${medal_summary}`):** " . join(' · ', @perf_ach_links) . ", plus [**${ov_medal_pfx}#${na_ov_rank} Overall Infrastructure**](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) (`${na_ov_fmt}` raw; `${na_mem_fmt}` with memory efficiency${mem_firsts_note})."
    : "- **Overall Infrastructure:** [**${ov_medal_pfx}#${na_ov_rank} Overall Infrastructure**](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) (`${na_ov_fmt}` raw; `${na_mem_fmt}` with memory efficiency${mem_firsts_note}).";

my $perf_scale_bits = $spec_prose_md;
$perf_scale_bits .= "; **${resil_pct_str} Resilience (`${resil_ratio_str}`):** ${resil_breakdown} (${resil_infra_note}; [Resilience Profile](https://http-arena.com/docs/test-profiles/resilience/))";
$perf_scale_bits .= "; $con1m_md_short" if $con1m_md_short ne '';
if ($grpc_rps > 0) {
    my $g_tls = $grpc_tls_rps > 0 ? ' (`' . fmt_rps($grpc_tls_rps) . '` TLS; [gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0))' : '';
    $perf_scale_bits .= '; **' . fmt_rps($grpc_rps) . ' req/s** Unary gRPC' . $g_tls;
}
if ($ws_pipe_rps > 0) {
    $perf_scale_bits .= '; and **' . fmt_rps($ws_pipe_rps) . ' req/s** WebSocket Echo Pipelined ([Compare `#naati`](https://http-arena.com/compare/all/#naati))';
}

$BLOCKS{PERF_SECTION} = join("\n",
    "### HttpArena (`Infrastructure`, ${cpu_display})",
    '',
    "**Snapshot `${naati_date}` (${date_paren_extra}`${naati_label}`, ${round_name}):** live numbers and full tables update continuously on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) ([live Overall Infrastructure leaderboard](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) · [PR `#1906`](https://github.com/http-arena/HttpArena/pull/1906)):",
    '',
    $perf_ach_bullet,
    "- **Head-to-Head vs. NGINX:** **${ov_delta_pct} Overall** (`${na_ov_fmt}` vs `${ng_ov_fmt}`; **${ov_mem_mult}** with memory efficiency), **${h1_delta_pct} HTTP/1.1**, **${h2_delta_pct} HTTP/2**, and **${h3_delta_pct} HTTP/3**, ${shared_phrase_md} (**${bh2_mult}** Baseline H/2 with ${bh2_p99_bold}, **${sh2_mult}** Static H/2 with ${sh2_p99_bold}, **${sh3_mult}** Static H/3, **${bh3_mult}** Baseline H/3, **${stls_mult}** Static TLS, **${jtls_mult}** JSON TLS, and ${ram_compare_md}).",
    "- **Resilience, Scale & Compliance:** ${perf_scale_bits}.",
);

# 11d. site/content/docs/perf/third-party.md callout + body
$BLOCKS{DOCS_THIRD_PARTY_CALLOUT} = join("\n",
    '{{< callout type="info" >}}',
    "**Living Snapshot (${date_meta_inline} · `${naati_label}` · HttpArena ${round_name}):** The official HTTP/1.1, HTTP/2, and HTTP/3 badges below pull live rankings directly from `http-arena.com`, and the Overall badge, Resilience badge, and snapshot tables on this page sync automatically from `http-arena.com/data.json`. For full competitor tables, latency distributions, memory charts, and spec reports, go directly to [**`naati` on HttpArena**](https://http-arena.com/frameworks/naati/) or the [live Overall Infrastructure leaderboard](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0).",
    '{{< /callout >}}',
);

my @tp_ach_section;
if (@achs) {
    my @tp_ach_rows;
    for my $a (@achs) {
        my $emoji = $MEDAL_EMOJI{$a->{medal}};
        my $mname = $MEDAL_TITLE{$a->{medal}};
        my $award = ($a->{axis} eq 'family') ? 'Family composite' : 'Test profile';
        my $field = "$a->{group} · $a->{label}";
        $field .= " (`#$sh3_cross_rank of $sh3_cross_total` across all leagues)" if ach_is_h3_static($a);
        push @tp_ach_rows, "| **$emoji $mname** | $award | $field | [$a->{rank} of $a->{of}]($a->{link}) |";
    }
    @tp_ach_section = (
        '',
        "### ${n_medals} Official Achievements (`${medal_summary}`)",
        '',
        "All ${n_medals} official Infrastructure medals awarded to **`naati`** on [`http-arena.com/frameworks/naati/#achievements`](https://http-arena.com/frameworks/naati/#achievements) (snapshot ${date_meta_inline}, `${naati_label}`), each linked directly to its live leaderboard view:",
        '',
        '| Medal | Award | Field | Live Board |',
        '|---|---|---|---|',
        @tp_ach_rows,
    );
}

my $tp_spec_bullet = $spec_all_100
    ? "- **100% Protocol Compliance:** Passes every test in all three HTTP conformance suites on the benchmark host: **HTTP/1.1** (`$sp_h1->{tool}`: `$sp_h1->{p}/$sp_h1->{t}`, $sp_h1->{pct}), **HTTP/2** (`$sp_h2->{tool}`: `$sp_h2->{p}/$sp_h2->{t}`, $sp_h2->{pct}), and **HTTP/3** (`$sp_h3->{tool}`: `$sp_h3->{p}/$sp_h3->{t}`, $sp_h3->{pct}) ([`naati` report](https://http-arena.com/frameworks/naati/))."
    : "- **Protocol Compliance:** **HTTP/1.1** (`$sp_h1->{tool}`: `$sp_h1->{p}/$sp_h1->{t}`, $sp_h1->{pct}), **HTTP/2** (`$sp_h2->{tool}`: `$sp_h2->{p}/$sp_h2->{t}`, $sp_h2->{pct}$h2_extra_md), and **HTTP/3** (`$sp_h3->{tool}`: `$sp_h3->{p}/$sp_h3->{t}`, $sp_h3->{pct}) ([`naati` report](https://http-arena.com/frameworks/naati/)).";

my $tp_peers_clause  = $peers_below_text ne '' ? " (ahead of $peers_below_text; " : ' (';
my $sh3_na_rps_comma = comma_int($sh3_na_rps);
my $sh3_na_rps_short = fmt_rps($sh3_na_rps);
my $sh3_ng_rps_short = fmt_rps($sh3_ng_rps);
my $bh3_na_rps_short = fmt_rps($bh3_na_rps);
my $bh3_ng_rps_short = fmt_rps($bh3_ng_rps);

my $sh3_bullet_title = ($sh3_cross_rank == 1)
    ? "🥇 #1 HTTP/3 Static (Cross-League Leader)"
    : "#${sh3_infra_rank} HTTP/3 Static";

my @tp_highlights = (
    "- **${ov_medal_pfx}#${na_ov_rank} Overall Infrastructure:** `${na_ov_fmt}` combined HTTP/1.1 + HTTP/2 + HTTP/3 composite${tp_peers_clause}[Overall board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0)). With memory efficiency enabled, `naati` scores `${na_mem_fmt}` (**#${na_mem_rank} Overall**${mem_firsts_note}; [Overall +Memory](https://http-arena.com/board/overall/#mem=1&rescale=1&type=infrastructure&tuned=0)).",
    "- **${sh3_bullet_title}:** `${sh3_na_rps_comma} req/s` (`${sh3_na_bw}`, `${sh3_na_p99}` p99, `${sh3_na_mem}` RAM), ranking **#${sh3_infra_rank} of ${sh3_infra_total} Infrastructure** and **#${sh3_cross_rank} of all ${sh3_cross_total} HTTP/3 entries** across all leagues ([HTTP/3 Static board](https://http-arena.com/board/static-h3/#rescale=1&type=emerging,engine,experimental,flagship,infrastructure&tuned=1)).",
    "- **${resil_pct_str} Resilience (`${resil_ratio_str}` DoS Checks):** Passes ${resil_breakdown} on HttpArena's DoS and protocol-abuse suite (${resil_infra_note}; [Resilience Profile](https://http-arena.com/docs/test-profiles/resilience/)).",
    $tp_spec_bullet,
);
push @tp_highlights, $con1m_md_bullet if $con1m_md_bullet ne '';
my @gw_parts;
if ($grpc_rps > 0) {
    my $p = '**' . fmt_rps($grpc_rps) . ' req/s** plaintext';
    $p .= ' and **' . fmt_rps($grpc_tls_rps) . ' req/s** TLS' if $grpc_tls_rps > 0;
    push @gw_parts, "$p Unary gRPC ([gRPC board](https://http-arena.com/board/grpc/#rescale=1&type=infrastructure&tuned=0))";
}
if ($ws_echo_rps > 0 || $ws_pipe_rps > 0) {
    my @ws;
    push @ws, '**' . fmt_rps($ws_echo_rps) . ' req/s** WebSocket Echo' if $ws_echo_rps > 0;
    push @ws, '**' . fmt_rps($ws_pipe_rps) . ' req/s** WebSocket Echo Pipelined' if $ws_pipe_rps > 0;
    push @gw_parts, join(' and ', @ws);
}
if (@gw_parts) {
    push @tp_highlights, '- **Unary gRPC & WebSocket:** ' . join(', plus ', @gw_parts) . '.';
}

$BLOCKS{DOCS_THIRD_PARTY_BODY} = join("\n",
    "Benchmarked by [HttpArena](https://http-arena.com/frameworks/naati/) on a ${cpu_display} (Linux `${kernel_short}`). Live auto-updating badges (HTTP/1.1, HTTP/2, and HTTP/3 directly from `http-arena.com/badge/naati/*.json`; Overall and Resilience auto-synced daily from `http-arena.com/data.json`):",
    '',
    '<div style="display:flex;flex-wrap:wrap;gap:0.5rem;margin:0.75rem 0 1.25rem;">',
    '  <a href="https://http-arena.com/board/overall/#rescale=1&amp;type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://malotho.github.io/naati/badge/httparena-overall.json&amp;style=flat-square" alt="HTTP Arena Overall" /></a>',
    '  <a href="https://http-arena.com/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h1.json&amp;style=flat-square" alt="HTTP Arena H/1.1" /></a>',
    '  <a href="https://http-arena.com/board/http2/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h2.json&amp;style=flat-square" alt="HTTP Arena H/2" /></a>',
    '  <a href="https://http-arena.com/board/http3/#type=infrastructure&amp;tuned=0"><img src="https://img.shields.io/endpoint?url=https://http-arena.com/badge/naati/h3.json&amp;style=flat-square" alt="HTTP Arena H/3" /></a>',
    '  <a href="https://http-arena.com/docs/test-profiles/resilience/"><img src="https://img.shields.io/endpoint?url=https://malotho.github.io/naati/badge/httparena-resilience.json&amp;style=flat-square" alt="HTTP Arena Resilience" /></a>',
    '</div>',
    '',
    @tp_highlights,
    @tp_ach_section,
    '',
    '### Head-to-Head vs. NGINX',
    '',
    "Highlights from the `${naati_date}` snapshot (${date_paren_extra}`${naati_label}`) comparing **`naati`** against **`nginx`** on the same ${cores}-core HttpArena runner. Inspect live figures and side-by-side charts on [**`naati`'s HttpArena page**](https://http-arena.com/frameworks/naati/) and [Compare (`#naati`)](https://http-arena.com/compare/all/#naati):",
    '',
    '| Area | Highlight (`naati` vs. `nginx`) | Live on HttpArena |',
    '|---|---|---|',
    "| **Overall Composite** | **${ov_delta_pct}** overall score (`${na_ov_fmt}` vs `${ng_ov_fmt}`), ${shared_phrase_md} (**${ov_mem_mult}** with memory efficiency: `${na_mem_fmt}` vs `${ng_mem_fmt}`) | [Overall Board](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) |",
    "| **HTTP/1.1 & TLS** | **${h1_delta_pct}** composite (`${na_h1_fmt}` vs `${ng_h1_fmt}`) · ${ram_compare_md} · **${base_mult}** Baseline · **${stls_mult}** Static TLS · **${jtls_mult}** JSON TLS | [HTTP/1.1 Board](https://http-arena.com/#rescale=1&type=infrastructure&tuned=0) |",
    "| **HTTP/2** | **${h2_delta_pct}** composite (`${na_h2_fmt}` vs `${ng_h2_fmt}`, **${h2_medal_icon}#${na_h2_r} of ${na_h2_of}**): **${bh2_mult}** Baseline H/2 (${bh2_p99_plain}: `${bh2_na_p99}` vs `${bh2_ng_p99}`) · **${sh2_mult}** Static H/2 (${sh2_p99_plain}: `${sh2_na_p99}` vs `${sh2_ng_p99}`) | [HTTP/2 Board](https://http-arena.com/board/http2/#rescale=1&type=infrastructure&tuned=0) |",
    "| **HTTP/3** | **${h3_delta_pct}** composite (`${na_h3_fmt}` vs `${ng_h3_fmt}`, **${h3_medal_icon}#${na_h3_r} of ${na_h3_of}**): **${sh3_mult}** Static H/3 (`${sh3_na_rps_short}` vs `${sh3_ng_rps_short}` req/s, **${sh3_cross_note}**) · **${bh3_mult}** Baseline H/3 (`${bh3_na_rps_short}` vs `${bh3_ng_rps_short}` req/s) | [HTTP/3 Board](https://http-arena.com/board/http3/#rescale=1&type=infrastructure&tuned=0) |",
    "| **Resilience (DoS)** | **${resil_pct_str} (`${resil_ratio_str}`)**: ${resil_breakdown} (${resil_infra_note}) | [Resilience Profile](https://http-arena.com/docs/test-profiles/resilience/) |",
);

# 11e. site/content/_index.md cards
$BLOCKS{HOME_CARDS} = join("\n",
    '  {{< hextra/feature-card',
    '    title="High-Concurrency Edge"',
    "    subtitle=\"${con1m_card_plain}#${na_ov_rank} Overall (${ov_delta_pct} vs NGINX, ${shared_phrase_short}), ${resil_pct_str} Resilience (${resil_ratio_str}), ${spec_short_plain}, and native gRPC.\"",
    '    link="docs/perf/third-party"',
    '    style="background: radial-gradient(ellipse at 50% 80%, rgba(16, 185, 129, 0.14), hsla(0, 0%, 100%, 0));"',
    '  >}}',
    '  {{< hextra/feature-card',
    '    title="Built for Speed"',
    '    icon="lightning-bolt"',
    "    subtitle=\"Official HttpArena Infrastructure #${na_ov_rank} Overall, #${na_h1_r} HTTP/1.1, #${na_h2_r} HTTP/2, #${na_h3_r} HTTP/3, #${sh3_cross_rank} HTTP/3 Static across all ${sh3_cross_total} entries (${n_medals} medals), in 69,226 lines vs 226,994 in NGINX 1.30.8 (70% smaller).\"",
    '    link="docs/perf"',
    '  >}}',
);

# 11f. site/content/docs/_index.md inline bullet
$BLOCKS{DOCS_INDEX_EDGE} = "${con1m_card_plain}#${na_ov_rank} Overall (${ov_delta_pct} vs NGINX, ${shared_phrase_short}), ${resil_pct_str} Resilience (${resil_ratio_str} DoS checks), ${spec_short_plain}, resilient HTTP/2 upstream keepalive, and native gRPC. See [Third-Party Benchmarks]({{< relref \"/docs/perf/third-party\" >}}).";

# 11g. site/content/docs/perf/_index.md card
$BLOCKS{PERF_INDEX_CARD} = "  {{< card link=\"third-party\" title=\"Third-Party Benchmarks\" subtitle=\"Official ${cores}-core HttpArena Infrastructure results (#${na_ov_rank} Overall, #${na_h1_r} HTTP/1.1, #${na_h2_r} HTTP/2, #${na_h3_r} HTTP/3, #${sh3_infra_rank} HTTP/3 Static, ${n_medals} medals, ${resil_pct_str} Resilience ${resil_ratio_str}) and Web Frameworks Benchmark status.\" icon=\"globe-alt\" >}}";

# 11h. site/content/docs/perf/own-infrastructure.md callout
$BLOCKS{OWN_INFRA_NOTE} = join("\n",
    '{{< callout type="info" >}}',
    "These measurements are self-hosted bare-metal benchmarks (`naati v0.1.11`, executed `2026-12-10`). For independent external ${cores}-core leaderboards run by third-party maintainers (`#${na_ov_rank} Overall Infrastructure`, ${n_medals} medals, `${resil_ratio_str}` Resilience), see [Third-Party Benchmarks]({{< relref \"/docs/perf/third-party\" >}}).",
    '{{< /callout >}}',
);

# 11i. docs/IMPROVEMENTS.md & site/content/docs/architecture/improvements.md inline item 1
$BLOCKS{IMPROVEMENTS_ITEM} = "Keep [HttpArena Infrastructure](https://http-arena.com/board/overall/#rescale=1&type=infrastructure&tuned=0) updated with newer releases (currently `#${na_ov_rank} Overall`, ${n_medals} medals, `${resil_ratio_str}` Resilience, auto-synced daily) and track [Web Frameworks Benchmark](https://github.com/the-benchmarker/web-frameworks/pull/10507) leaderboard publication.";

# --- 12. Build Shields.io endpoint badge JSON files ---
my $resil_color = ($resil_pct_num >= 100.0 - 1e-6) ? '00d084' : ($resil_pct_num >= 90.0 ? 'f59e0b' : 'ef4444');
my $ov_color    = ($na_ov_rank == 1) ? 'eab308' : ($na_ov_rank == 2 ? '94a3b8' : ($na_ov_rank == 3 ? 'cd7f32' : '3b82f6'));

my $json_encoder = JSON::PP->new->utf8(0)->canonical(1)->pretty(1)->space_before(0);
my %BADGE_FILES = (
    'site/static/badge/httparena-resilience.json' => $json_encoder->encode({
        schemaVersion => 1,
        label         => 'HttpArena Resilience',
        message       => "$resil_ratio_str ($resil_pct_str)",
        color         => $resil_color,
    }),
    'site/static/badge/httparena-overall.json' => $json_encoder->encode({
        schemaVersion => 1,
        label         => 'HttpArena Overall',
        message       => "#$na_ov_rank / $infra_total ($na_ov_fmt)",
        color         => $ov_color,
    }),
);

# --- 13. Phase 1: Compute & validate every output in memory before touching disk ---
my @TARGETS = (
    { path => 'README.md',                                      keys => [qw(README_CARD README_SECTION)],   inline => {} },
    { path => 'PERF.md',                                        keys => [qw(PERF_SECTION)],                 inline => {} },
    { path => 'site/content/docs/perf/third-party.md',          keys => [qw(DOCS_THIRD_PARTY_CALLOUT DOCS_THIRD_PARTY_BODY)], inline => {} },
    { path => 'site/content/_index.md',                         keys => [qw(HOME_CARDS)],                   inline => {} },
    { path => 'site/content/docs/_index.md',                    keys => [qw(DOCS_INDEX_EDGE)],              inline => { DOCS_INDEX_EDGE => 1 } },
    { path => 'site/content/docs/perf/_index.md',               keys => [qw(PERF_INDEX_CARD)],              inline => {} },
    { path => 'site/content/docs/perf/own-infrastructure.md',   keys => [qw(OWN_INFRA_NOTE)],               inline => {} },
    { path => 'docs/IMPROVEMENTS.md',                           keys => [qw(IMPROVEMENTS_ITEM)],            inline => { IMPROVEMENTS_ITEM => 1 } },
    { path => 'site/content/docs/architecture/improvements.md', keys => [qw(IMPROVEMENTS_ITEM)],            inline => { IMPROVEMENTS_ITEM => 1 } },
);

my @changed_files;
my @pending_writes;

for my $t (@TARGETS) {
    my $rel  = $t->{path};
    my $full = File::Spec->catfile($root, $rel);
    my $orig = slurp_utf8($full);
    my $next = $orig;

    for my $key (@{$t->{keys}}) {
        my $start_tag = "<!-- HTTPARENA:${key}:START -->";
        my $end_tag   = "<!-- HTTPARENA:${key}:END -->";
        my $s_count   = () = $next =~ /\Q$start_tag\E/g;
        my $e_count   = () = $next =~ /\Q$end_tag\E/g;
        die "sync-httparena: $rel must contain exactly one $start_tag and one $end_tag (found $s_count/$e_count)\n"
            unless $s_count == 1 && $e_count == 1;

        my $body = $BLOCKS{$key};
        die "sync-httparena: internal error: missing generated block '$key'\n" unless defined $body;
        die "sync-httparena: refused to emit U+2014 em dash in block '$key'\n" if $body =~ /\x{2014}/;

        my $replacement = $t->{inline}{$key}
            ? "${start_tag}${body}${end_tag}"
            : "${start_tag}\n${body}\n${end_tag}";

        my $replaced = ($next =~ s/\Q$start_tag\E.*?\Q$end_tag\E/$replacement/s);
        die "sync-httparena: malformed marker order for $key in $rel\n" unless $replaced;
    }

    if ($next ne $orig) {
        push @changed_files, $rel;
        push @pending_writes, { path => $full, content => $next };
    }
}

for my $rel (sort keys %BADGE_FILES) {
    my $full    = File::Spec->catfile($root, $rel);
    my $desired = $BADGE_FILES{$rel};
    $desired .= "\n" unless $desired =~ /\n\z/;
    die "sync-httparena: refused to emit U+2014 em dash in $rel\n" if $desired =~ /\x{2014}/;
    my $orig = (-f $full) ? slurp_utf8($full) : '';
    if ($desired ne $orig) {
        push @changed_files, $rel;
        push @pending_writes, { path => $full, content => $desired };
    }
}

my $summary_content;
if ($summary_file ne '') {
    $summary_content = join("\n",
        "Automated synchronization of HttpArena results for `${naati_label}` (entry `${naati_date}`, board `${board_date}`, ${round_name}).",
        '',
        "- **Overall Infrastructure:** #${na_ov_rank} of ${infra_total} (`${na_ov_fmt}` raw, ${ov_delta_pct} vs NGINX; `${na_mem_fmt}` with memory efficiency, ${ov_mem_mult} vs NGINX)",
        "- **Family Composites:** HTTP/1.1 #${na_h1_r}/${na_h1_of} (`${na_h1_fmt}`), HTTP/2 #${na_h2_r}/${na_h2_of} (`${na_h2_fmt}`), HTTP/3 #${na_h3_r}/${na_h3_of} (`${na_h3_fmt}`)",
        "- **Official Achievements:** ${n_medals} total (${medal_summary})",
        "- **Resilience (DoS):** ${resil_pct_str} (`${resil_ratio_str}`: ${resil_breakdown})",
        "- **Protocol Compliance:** HTTP/1.1 `$sp_h1->{p}/$sp_h1->{t}` ($sp_h1->{pct}), HTTP/2 `$sp_h2->{p}/$sp_h2->{t}` ($sp_h2->{pct}), HTTP/3 `$sp_h3->{p}/$sp_h3->{t}` ($sp_h3->{pct})",
        '',
        'Source: [`http-arena.com/data.json`](https://http-arena.com/data.json) and [`http-arena.com/badge/index.json`](https://http-arena.com/badge/index.json).',
        '',
    );
    die "sync-httparena: refused to emit U+2014 em dash in summary\n" if $summary_content =~ /\x{2014}/;
}

# --- 14. Phase 2: Atomic writes (only when all validations succeeded) ---
if (!$check_only && !$dry_run) {
    for my $w (@pending_writes) {
        write_utf8_atomic($w->{path}, $w->{content});
    }
    if (defined $summary_content) {
        write_utf8_atomic($summary_file, $summary_content);
    }
}

# --- 15. Report status ---
if ($check_only) {
    if (@changed_files) {
        print STDERR "sync-httparena: OUT OF SYNC (" . scalar(@changed_files) . " file(s) differ):\n";
        print STDERR "  - $_\n" for @changed_files;
        exit 1;
    }
    print "sync-httparena: OK (all files in sync with ${naati_label}, ${naati_date})\n";
    exit 0;
}

if ($dry_run) {
    print "sync-httparena: dry-run (${naati_label}, ${naati_date}): " . scalar(@changed_files) . " file(s) would change\n";
    print "  - $_\n" for @changed_files;
    exit 0;
}

if (@changed_files) {
    print "sync-httparena: updated " . scalar(@changed_files) . " file(s) for ${naati_label} (${naati_date}):\n";
    print "  - $_\n" for @changed_files;
} else {
    print "sync-httparena: no changes (${naati_label}, ${naati_date})\n";
}
exit 0;
