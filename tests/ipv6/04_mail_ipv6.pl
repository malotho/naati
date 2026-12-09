# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Standalone IPv6 mail{} proxy tests (auth_http, Auth-Server, ip6.arpa PTR+AAAA, realip, PROXY TCP6, ip6-localhost).

use strict;
use warnings;

use FindBin;
use lib $FindBin::Bin;
require 'common.pl';

use IO::Select;
use IO::Socket::IP;
use Socket qw(AF_INET6 inet_pton);
use Test::More;
use Time::HiRes qw(time);

our %_ALLOCATED_PORTS;

sub pick_udp_tcp_port_v6 {
    for (1 .. 64) {
        my $p = pick_udp_port('::1');
        next if $_ALLOCATED_PORTS{"tcp:$p"};
        my $s = IO::Socket::IP->new(
            LocalAddr => '::1',
            LocalPort => $p,
            Proto     => 'tcp',
            Listen    => 1,
            ReuseAddr => 1,
        );
        if ($s) {
            $_ALLOCATED_PORTS{"tcp:$p"} = 1;
            close $s;
            return $p;
        }
    }
    die "pick_udp_tcp_port_v6: could not allocate shared UDP+TCP port on ::1\n";
}

sub ip6_arpa {
    my ($ip) = @_;
    my $raw = inet_pton(AF_INET6, $ip) or die "bad IPv6: $ip\n";
    my @nibbles = split //, unpack('H32', $raw);
    return join('.', reverse @nibbles) . '.ip6.arpa';
}

sub read_line_timeout {
    my ($sock, $timeout) = @_;
    $timeout //= 3.0;
    my $line = '';
    my $sel = IO::Select->new($sock);
    my $deadline = time + $timeout;
    while ($line !~ /\n/) {
        my $rem = $deadline - time;
        last if $rem <= 0;
        last unless $sel->can_read($rem);
        my $ch = '';
        my $n = sysread($sock, $ch, 1);
        last if !defined $n || $n == 0;
        $line .= $ch;
    }
    return $line;
}

sub send_all {
    my ($sock, $data) = @_;
    my $off = 0;
    while ($off < length($data)) {
        my $w = syswrite($sock, $data, length($data) - $off, $off);
        last unless defined $w && $w > 0;
        $off += $w;
    }
}

# ---- Allocate ports and launch IPv6 mail mock servers ----

my $dir          = make_test_dir();
my $smtp_port    = pick_tcp_port('::1');
my $smtp_pp_port = pick_tcp_port('::1');
my $hname_port   = pick_tcp_port('::1');
my $ah_port      = pick_tcp_port('::1');
my $be_port      = pick_tcp_port('::1');
my $be_pp_port   = pick_tcp_port('::1');
my $dns_port     = pick_udp_tcp_port_v6();

my $ah_log = "$dir/logs/auth_http.txt";
my $be_log = "$dir/logs/backend.txt";

# IPv6 DNS mock: ::1 -> v6ok.example.net (AAAA ::1 matches); 2001:db8::2 -> v6bad.example.net (AAAA 2001:db8::99 mismatch).
my $arpa_lo  = ip6_arpa('::1');
my $arpa_bad = ip6_arpa('2001:db8::2');

start_dns_server('::1', $dns_port, sub {
    my ($qname, $qtype, $proto) = @_;
    if ($qtype == 12 && $qname eq $arpa_lo) {
        return [ { type => 'PTR', name => 'v6ok.example.net', ttl => 30 } ];
    }
    if ($qtype == 12 && $qname eq $arpa_bad) {
        return [ { type => 'PTR', name => 'v6bad.example.net', ttl => 30 } ];
    }
    if ($qtype == 28 && $qname eq 'v6ok.example.net') {
        return [ { type => 'AAAA', ip => '::1', ttl => 30 } ];
    }
    if ($qtype == 28 && $qname eq 'v6bad.example.net') {
        return [ { type => 'AAAA', ip => '2001:db8::99', ttl => 30 } ];
    }
    return [];
});

# IPv6 auth_http mock on [::1]:$ah_port.
start_tcp_server('::1', $ah_port, sub {
    my ($cli) = @_;
    my $req = '';
    my $sel = IO::Select->new($cli);
    my $deadline = time + 2.0;
    while ($req !~ /\r\n\r\n/ && time < $deadline) {
        last unless $sel->can_read(0.2);
        my $buf = '';
        my $n = sysread($cli, $buf, 4096);
        last if !defined $n || $n == 0;
        $req .= $buf;
    }
    open my $fh, '>>', $ah_log;
    print {$fh} "---REQ---\n$req" if $fh;
    close $fh if $fh;

    my ($from) = $req =~ /^Auth-SMTP-From:\s*([^\r\n]+)/im;
    $from //= '';
    my $srv_addr = '::1';
    my $srv_port = $be_port;
    if ($from =~ /invalid\.test/) {
        # Bracketed IPv6 in Auth-Server must be rejected as invalid by mail proxy.
        $srv_addr = '[::1]';
    } elsif ($from =~ /ppout\.test/) {
        $srv_port = $be_pp_port;
    }

    my $resp = "HTTP/1.0 200 OK\r\n"
             . "Auth-Status: OK\r\n"
             . "Auth-Server: $srv_addr\r\n"
             . "Auth-Port: $srv_port\r\n"
             . "\r\n";
    send_all($cli, $resp);
});

# IPv6 SMTP backend helper (plain or expecting incoming PROXY TCP6 header).
sub start_smtp_backend {
    my ($port, $expect_pp, $tag) = @_;
    return start_tcp_server('::1', $port, sub {
        my ($cli) = @_;
        my @lines;
        if ($expect_pp) {
            my $pp = read_line_timeout($cli, 2.0);
            push @lines, $pp;
        }
        send_all($cli, "220 $tag ESMTP\r\n");
        for (1 .. 8) {
            my $ln = read_line_timeout($cli, 2.0);
            last unless length $ln;
            push @lines, $ln;
            if ($ln =~ /^RCPT\s/i) {
                send_all($cli, "250 $tag-rcpt-ok\r\n");
            } elsif ($ln =~ /^QUIT\b/i) {
                send_all($cli, "221 Bye\r\n");
                last;
            } else {
                send_all($cli, "250 OK\r\n");
            }
        }
        open my $fh, '>>', $be_log;
        print {$fh} "===BACKEND $tag===\n" . join('', @lines) if $fh;
        close $fh if $fh;
    });
}

start_smtp_backend($be_port, 0, 'be-plain');
start_smtp_backend($be_pp_port, 1, 'be-pp');

my $has_ip6_localhost = hosts_maps_to_v6('ip6-localhost');
my $ip6_localhost_mail = $has_ip6_localhost ? <<"EOF" : '';
    server {
        listen ip6-localhost:$hname_port;
        protocol smtp;
        smtp_auth none;
    }
EOF

my $conf = <<"EOF";
worker_processes 1;
events { worker_connections 128; }

mail {
    server_name mail.v6.test;
    auth_http [::1]:$ah_port/auth;
    resolver [::1]:$dns_port valid=5s;
    resolver_timeout 3s;
    xclient on;

    server {
        listen [::1]:$smtp_port;
        protocol smtp;
        smtp_auth none;
    }

    server {
        listen [::1]:$smtp_pp_port proxy_protocol;
        protocol smtp;
        smtp_auth none;
        set_real_ip_from ::1;
        proxy_protocol on;
    }

$ip6_localhost_mail
}
EOF

my @wait_eps = (['::1', $smtp_port], ['::1', $smtp_pp_port]);
push @wait_eps, ['::1', $hname_port] if $has_ip6_localhost;

my $ctx = start_naati($conf, dir => $dir, wait_tcp => \@wait_eps);

# 1. Direct IPv6 SMTP session: auth_http [::1], Auth-Server ::1, positive ip6.arpa PTR + AAAA confirm.
{
    my $c = IO::Socket::IP->new(PeerHost => '::1', PeerPort => $smtp_port, Proto => 'tcp', Timeout => 3)
        or die "connect smtp [::1]:$smtp_port failed: $!\n";
    my $g = read_line_timeout($c);
    like($g, qr/^220 mail\.v6\.test ESMTP ready/, 'IPv6 SMTP greeting received after ip6.arpa PTR+AAAA lookup');

    send_all($c, "EHLO client.v6.test\r\n");
    my $ehlo = '';
    for (1 .. 4) {
        my $ln = read_line_timeout($c);
        $ehlo .= $ln;
        last if $ln =~ /^250 /;
    }
    like($ehlo, qr/250 mail\.v6\.test/, 'EHLO succeeded');

    send_all($c, "MAIL FROM:<ok\@valid.test>\r\n");
    like(read_line_timeout($c), qr/^250 /, 'MAIL FROM accepted');

    send_all($c, "RCPT TO:<dst\@valid.test>\r\n");
    my $rcpt = read_line_timeout($c);
    like($rcpt, qr/^250 be-plain-rcpt-ok/, 'Auth-Server ::1 proxied SMTP session to IPv6 backend');

    send_all($c, "QUIT\r\n");
    read_line_timeout($c, 1.0);
    close $c;

    my $ah = wait_for_file_match($ah_log, qr/Auth-SMTP-From:.*ok\@valid\.test/s, 2.0);
    like($ah, qr/^Host:\s*\[::1\]\r?$/m, 'auth_http [::1] sent Host: [::1]');
    like($ah, qr/^Client-IP:\s*::1\r?$/m, 'auth_http received Client-IP: ::1');
    like($ah, qr/^Client-Host:\s*v6ok\.example\.net\r?$/m, 'ip6.arpa PTR + matching AAAA resolved Client-Host');

    my $be = wait_for_file_match($be_log, qr/===BACKEND be-plain===.*XCLIENT/s, 2.0);
    like($be, qr/XCLIENT ADDR=IPV6:::1 NAME=v6ok\.example\.net/, 'backend received XCLIENT ADDR=IPV6:::1 NAME=v6ok.example.net');
}

# 2. Invalid Auth-Server ([::1] bracketed) must be rejected with 451.
{
    my $c = IO::Socket::IP->new(PeerHost => '::1', PeerPort => $smtp_port, Proto => 'tcp', Timeout => 3)
        or die "connect smtp [::1]:$smtp_port failed: $!\n";
    like(read_line_timeout($c), qr/^220 /, 'second IPv6 SMTP greeting received');
    send_all($c, "HELO client.v6.test\r\n");
    like(read_line_timeout($c), qr/^250 /, 'HELO accepted');
    send_all($c, "MAIL FROM:<bad\@invalid.test>\r\n");
    like(read_line_timeout($c), qr/^250 /, 'MAIL FROM accepted for invalid Auth-Server test');
    send_all($c, "RCPT TO:<dst\@invalid.test>\r\n");
    like(read_line_timeout($c), qr/^451 4\.3\.2 Internal server error/, 'invalid Auth-Server rejected with 451');
    close $c;

    my $el = wait_for_log($ctx, qr/sent invalid server address:"\[::1\]"/, 2.0);
    ok(defined $el, 'error.log recorded invalid Auth-Server rejection');
}

# 3. set_real_ip_from ::1 + incoming PROXY TCP6 + negative AAAA forward-confirm -> [UNAVAILABLE] + outgoing PROXY TCP6.
{
    my $c = IO::Socket::IP->new(PeerHost => '::1', PeerPort => $smtp_pp_port, Proto => 'tcp', Timeout => 3)
        or die "connect smtp_pp [::1]:$smtp_pp_port failed: $!\n";
    send_all($c, "PROXY TCP6 2001:db8::2 ::1 54321 $smtp_pp_port\r\n");
    like(read_line_timeout($c), qr/^220 mail\.v6\.test ESMTP ready/, 'SMTP greeting received after PROXY TCP6 + realip');
    send_all($c, "HELO ppclient.test\r\n");
    like(read_line_timeout($c), qr/^250 /, 'HELO accepted on PROXY TCP6 listener');
    send_all($c, "MAIL FROM:<user\@ppout.test>\r\n");
    like(read_line_timeout($c), qr/^250 /, 'MAIL FROM accepted on PROXY TCP6 listener');
    send_all($c, "RCPT TO:<dst\@ppout.test>\r\n");
    like(read_line_timeout($c), qr/^250 be-pp-rcpt-ok/, 'outgoing PROXY TCP6 proxied session to IPv6 backend');
    send_all($c, "QUIT\r\n");
    read_line_timeout($c, 1.0);
    close $c;

    my $ah = wait_for_file_match($ah_log, qr/Auth-SMTP-From:.*user\@ppout\.test/s, 2.0);
    like($ah, qr/Client-IP:\s*2001:db8::2\r?\nClient-Host:\s*\[UNAVAILABLE\]/m,
        'set_real_ip_from ::1 rewrote Client-IP to 2001:db8::2 and mismatched AAAA yielded [UNAVAILABLE]');

    my $be = wait_for_file_match($be_log, qr/===BACKEND be-pp===.*XCLIENT/s, 2.0);
    like($be, qr/===BACKEND be-pp===\nPROXY TCP6 2001:db8::2 ::1 54321 $smtp_pp_port\r?\n/,
        'outgoing PROXY TCP6 header carries rewritten IPv6 client and local addresses');
    like($be, qr/XCLIENT ADDR=IPV6:2001:db8::2 NAME=\[UNAVAILABLE\]/,
        'backend received XCLIENT ADDR=IPV6:2001:db8::2 NAME=[UNAVAILABLE]');
}

# 4. listen ip6-localhost:port in mail{}.
SKIP: {
    skip '/etc/hosts does not resolve ip6-localhost to ::1', 1 unless $has_ip6_localhost;
    my $c = IO::Socket::IP->new(PeerHost => '::1', PeerPort => $hname_port, Proto => 'tcp', Timeout => 3)
        or die "connect ip6-localhost mail [::1]:$hname_port failed: $!\n";
    like(read_line_timeout($c), qr/^220 mail\.v6\.test ESMTP ready/, 'listen ip6-localhost:port in mail{} answered on ::1');
    close $c;
}

my ($clean, $elog) = stop_naati($ctx);
ok($clean, 'mail naati stopped cleanly');
assert_no_alerts($elog, '04_mail_ipv6: no alert/emerg/crit or sanitizer errors');

done_testing();
