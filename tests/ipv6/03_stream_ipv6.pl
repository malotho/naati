#!/usr/bin/env perl
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Standalone IPv6 tests for the stream module: IPv6 UDP listen, wildcard IPV6_PKTINFO,
# dual-stack ipv6only=off UDP, TCP/UDP proxy_pass [::1], proxy_bind [::1] and family-mismatch
# fail-closed, stream pass [::1] to HTTP, stream proxy_ssl [::1] with session reuse,
# and listen ip6-localhost.

use strict;
use warnings;

use FindBin;
use lib $FindBin::Bin;
require 'common.pl';

use IO::Select;
use IO::Socket::IP;
use Test::More;

sub udp_exchange {
    my ($host, $port, $payload, $timeout) = @_;
    $timeout //= 3.0;
    my $s = IO::Socket::IP->new(
        PeerHost => $host,
        PeerPort => $port,
        Proto    => 'udp',
    ) or return undef;
    $s->send($payload);
    my $sel = IO::Select->new($s);
    return undef unless $sel->can_read($timeout);
    my $buf = '';
    $s->recv($buf, 4096);
    close $s;
    return $buf;
}

sub tcp_exchange {
    my ($host, $port, $payload, $timeout) = @_;
    $timeout //= 3.0;
    my $s = IO::Socket::IP->new(
        PeerHost => $host,
        PeerPort => $port,
        Proto    => 'tcp',
        Timeout  => $timeout,
    ) or return undef;
    if (defined $payload && length $payload) {
        syswrite($s, $payload);
    }
    my $resp = '';
    my $sel = IO::Select->new($s);
    my $deadline = time + $timeout;
    while (time < $deadline) {
        my $rem = $deadline - time;
        last if $rem <= 0;
        last unless $sel->can_read($rem);
        my $chunk = '';
        my $n = sysread($s, $chunk, 4096);
        last if !defined $n || $n == 0;
        $resp .= $chunk;
    }
    close $s;
    return $resp;
}

my $dir = make_test_dir();
my ($crt, $key) = gen_self_signed_cert("$dir/conf", 'localhost',
    name => 'stream-backend',
    san  => 'DNS:localhost,IP:::1,IP:127.0.0.1',
);

my $p_udp_ret    = pick_udp_port('::1');
my $p_udp_wild   = pick_udp_port('::');
my $p_udp_dual   = pick_dual_port('udp');
my $p_udp_back   = pick_udp_port('::1');
my $p_udp_px     = pick_udp_port('::1');
my $p_tcp_back   = pick_tcp_port('::1');
my $p_tcp_px     = pick_tcp_port('::1');
my $p_tcp_badb   = pick_tcp_port('::1');
my $p_http_tgt   = pick_tcp_port('::1');
my $p_pass_stat  = pick_tcp_port('::1');
my $p_pass_var   = pick_tcp_port('::1');
my $p_tls_back   = pick_tcp_port('::1');
my $p_tls_px     = pick_tcp_port('::1');
my $p_tls_px_var = pick_tcp_port('::1');

my $have_ip6_localhost = hosts_maps_to_v6('ip6-localhost');
my $p_host_v6 = $have_ip6_localhost ? pick_tcp_port('::1') : 0;

# IPv6 UDP backend: echoes peer IP and payload.
start_udp_server('::1', $p_udp_back, sub {
    my ($sock, $data, $peer) = @_;
    my ($ip) = peer_ip_port($peer);
    $sock->send("udp-ok|$ip|$data", 0, $peer);
});

# IPv6 TCP backend: reads one message and echoes peer IP and payload.
start_tcp_server('::1', $p_tcp_back, sub {
    my ($cli) = @_;
    my $sel = IO::Select->new($cli);
    return unless $sel->can_read(2.0);
    my $buf = '';
    my $n = sysread($cli, $buf, 4096);
    return unless defined $n && $n > 0;
    my $ip = $cli->peerhost // '';
    syswrite($cli, "tcp-ok|$ip|$buf");
});

# IPv6 TLS backend: reports whether the TLS session was resumed.
require Net::SSLeay;
start_tcp_server('::1', $p_tls_back, sub {
    my ($cli) = @_;
    my $ssl = $cli->_get_ssl_object;
    my $reused = (defined $ssl && Net::SSLeay::session_reused($ssl)) ? 1 : 0;
    my $ip = $cli->peerhost // '';
    syswrite($cli, "tls-ok|$ip|reused=$reused\n");
}, ssl_cert => $crt, ssl_key => $key, ssl_opts => { SSL_session_cache_size => 16 });

my $host_srv = $have_ip6_localhost ? <<"EOF" : '';
    server {
        listen ip6-localhost:$p_host_v6;
        return "host-v6|\$server_addr";
    }
EOF

my $conf = <<"EOF";
worker_processes 1;
events {}

http {
    access_log off;
    server {
        listen [::1]:$p_http_tgt;
        location / {
            return 200 "http-passed-v6|\$remote_addr|\$server_addr";
        }
    }
}

stream {
    server {
        listen [::1]:$p_udp_ret udp;
        return "\$remote_addr|\$server_addr|\$server_port|\$protocol";
    }

    server {
        listen [::]:$p_udp_wild udp;
        return "wild|\$remote_addr|\$server_addr|\$server_port";
    }

    server {
        listen [::]:$p_udp_dual udp ipv6only=off;
        return "dual|\$remote_addr|\$server_addr|\$server_port";
    }

    server {
        listen [::1]:$p_udp_px udp;
        proxy_bind [::1];
        proxy_responses 1;
        proxy_pass [::1]:$p_udp_back;
    }

    server {
        listen [::1]:$p_tcp_px;
        proxy_bind [::1];
        proxy_pass [::1]:$p_tcp_back;
    }

    server {
        listen [::1]:$p_tcp_badb;
        proxy_bind 127.0.0.1;
        proxy_pass [::1]:$p_tcp_back;
    }

    server {
        listen [::1]:$p_pass_stat;
        pass [::1]:$p_http_tgt;
    }

    server {
        listen [::1]:$p_pass_var;
        set \$dst "[::1]:$p_http_tgt";
        pass \$dst;
    }

    server {
        listen [::1]:$p_tls_px;
        proxy_ssl on;
        proxy_ssl_session_reuse on;
        proxy_ssl_verify off;
        proxy_pass [::1]:$p_tls_back;
    }

    server {
        listen [::1]:$p_tls_px_var;
        set \$u "[::1]:$p_tls_back";
        proxy_ssl on;
        proxy_ssl_session_reuse on;
        proxy_ssl_verify off;
        proxy_pass \$u;
    }
$host_srv
}
EOF

# Wait only on the pure HTTP listener (naati binds all listeners before forking workers) so
# startup probes never trigger premature upstream TCP/TLS handshakes or warm TLS session cache.
my $ctx = start_naati($conf, dir => $dir, wait_tcp => ['::1', $p_http_tgt]);

# 1. Specific IPv6 UDP listen
is(
    udp_exchange('::1', $p_udp_ret, 'ping'),
    "::1|::1|$p_udp_ret|UDP",
    'stream listen [::1] udp returns remote/server addr, port, protocol'
);

# 2. Wildcard IPv6 UDP listen (IPV6_PKTINFO preserves ::1 rather than ::)
is(
    udp_exchange('::1', $p_udp_wild, 'ping'),
    "wild|::1|::1|$p_udp_wild",
    'stream wildcard listen [::] udp preserves destination ::1 via IPV6_PKTINFO'
);

# 3. Dual-stack ipv6only=off UDP listen from both IPv6 and IPv4 clients
is(
    udp_exchange('::1', $p_udp_dual, 'ping6'),
    "dual|::1|::1|$p_udp_dual",
    'stream dual-stack listen [::] udp ipv6only=off handles IPv6 client'
);
my $dual4 = udp_exchange('127.0.0.1', $p_udp_dual, 'ping4');
like(
    $dual4 // '',
    qr/^dual\|(?:::ffff:)?127\.0\.0\.1\|(?:::ffff:)?127\.0\.0\.1\|$p_udp_dual$/,
    'stream dual-stack listen [::] udp ipv6only=off handles IPv4 client'
);
my $dual4_alt = udp_exchange('127.0.0.2', $p_udp_dual, 'ping4-alt');
like(
    $dual4_alt // '',
    qr/^dual\|(?:::ffff:)?127\.0\.0\.\d+\|(?:::ffff:)?127\.0\.0\.2\|$p_udp_dual$/,
    'stream dual-stack listen [::] udp ipv6only=off preserves non-default IPv4 destination 127.0.0.2 via IP_PKTINFO'
);

# 4. UDP proxy_pass [::1] + proxy_bind [::1]
is(
    udp_exchange('::1', $p_udp_px, 'hello-udp6'),
    'udp-ok|::1|hello-udp6',
    'stream UDP proxy_pass [::1] with proxy_bind [::1]'
);

# 5. TCP proxy_pass [::1] + proxy_bind [::1]
is(
    tcp_exchange('::1', $p_tcp_px, "hello-tcp6\n"),
    "tcp-ok|::1|hello-tcp6\n",
    'stream TCP proxy_pass [::1] with proxy_bind [::1]'
);

# 6. Family-mismatch proxy_bind 127.0.0.1 -> [::1] fails closed
my $bad_resp = tcp_exchange('::1', $p_tcp_badb, "should-fail\n");
is($bad_resp // '', '', 'stream family-mismatch proxy_bind 127.0.0.1 -> [::1] fails closed');
ok(
    defined wait_for_log($ctx, qr/bind\(127\.0\.0\.1\) failed/),
    'stream family-mismatch proxy_bind logs bind(127.0.0.1) failed'
);

# 7. pass [::1]:port (static and variable) to HTTP [::1]
my ($st1, undef, $b1) = http1_parse(http1_req('::1', $p_pass_stat, '/'));
is($st1, 200, 'stream static pass [::1]:port -> HTTP [::1] returns 200');
is($b1, 'http-passed-v6|::1|::1', 'stream static pass [::1]:port preserves IPv6 client/server addr');

my ($st2, undef, $b2) = http1_parse(http1_req('::1', $p_pass_var, '/'));
is($st2, 200, 'stream variable pass [::1]:port -> HTTP [::1] returns 200');
is($b2, 'http-passed-v6|::1|::1', 'stream variable pass [::1]:port preserves IPv6 client/server addr');

# 8. Stream proxy_ssl [::1] with TLS session reuse (static upstream and direct variable IPv6)
my $t1 = tcp_exchange('::1', $p_tls_px, '');
my $t2 = tcp_exchange('::1', $p_tls_px, '');
is($t1, "tls-ok|::1|reused=0\n", 'stream static proxy_ssl [::1] first handshake succeeds');
is($t2, "tls-ok|::1|reused=1\n", 'stream static proxy_ssl [::1] reuses cached TLS session');

my $tv1 = tcp_exchange('::1', $p_tls_px_var, '');
my $tv2 = tcp_exchange('::1', $p_tls_px_var, '');
is($tv1, "tls-ok|::1|reused=0\n", 'stream variable proxy_ssl [::1] first handshake succeeds');
is($tv2, "tls-ok|::1|reused=1\n", 'stream variable proxy_ssl [::1] reuses cached TLS session (IPv6 session key)');

# 9. listen ip6-localhost:port in stream{} (when /etc/hosts maps ip6-localhost -> ::1)
SKIP: {
    skip 'ip6-localhost does not resolve to ::1 on this host', 1 unless $have_ip6_localhost;
    is(
        tcp_exchange('::1', $p_host_v6, ''),
        'host-v6|::1',
        'stream listen ip6-localhost resolves via AF_UNSPEC to [::1]'
    );
}

# 10. Negative -t check: stream udp listen on unix domain socket is rejected
my ($rc_unix, $out_unix) = run_naati_check("events {}\nstream { server { listen unix:s.sock udp; return ok; } }\n");
cmp_ok($rc_unix, '!=', 0, 'stream listen unix:... udp rejected at -t');

my ($clean, $elog) = stop_naati($ctx);
ok($clean, 'stream naati instance exited cleanly');
assert_no_alerts(
    $elog,
    'stream error.log has no unexpected alert/emerg/crit or sanitizer errors',
    allow => qr/bind\(127\.0\.0\.1\) failed \(97:/,
);

done_testing();
