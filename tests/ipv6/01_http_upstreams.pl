# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Standalone IPv6 HTTP, upstream protocol, resolver, keepalive, listener, and syslog tests.

use strict;
use warnings;

use FindBin;
use lib $FindBin::Bin;
require 'common.pl';

use IO::Select;
use IO::Socket::IP;
use POSIX ();
use Socket qw(AF_INET6 inet_pton);
use Test::More;
use Time::HiRes qw(time sleep);

our (%_ALLOCATED_PORTS, @_ACTIVE_CHILDREN);

# ---- Local helpers ----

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

sub pick_port_pair_v6 {
    for (1 .. 64) {
        my $p1 = pick_tcp_port('::1');
        my $p2 = $p1 + 1;
        next if $p2 > 65534 || $_ALLOCATED_PORTS{"tcp:$p2"};
        my $s2 = IO::Socket::IP->new(
            LocalAddr => '::1',
            LocalPort => $p2,
            Proto     => 'tcp',
            Listen    => 1,
            ReuseAddr => 1,
        );
        if ($s2) {
            $_ALLOCATED_PORTS{"tcp:$p2"} = 1;
            close $s2;
            return ($p1, $p2);
        }
    }
    die "pick_port_pair_v6: could not allocate two consecutive ports on ::1\n";
}

sub read_exact {
    my ($fh, $want, $timeout) = @_;
    $timeout //= 2.0;
    my $buf = '';
    my $sel = IO::Select->new($fh);
    my $deadline = time + $timeout;
    while (length($buf) < $want) {
        my $rem = $deadline - time;
        last if $rem <= 0;
        last unless $sel->can_read($rem);
        my $chunk = '';
        my $n = sysread($fh, $chunk, $want - length($buf));
        last if !defined $n || $n == 0;
        $buf .= $chunk;
    }
    return $buf;
}

sub write_all {
    my ($fh, $data) = @_;
    my $off = 0;
    while ($off < length($data)) {
        my $w = syswrite($fh, $data, length($data) - $off, $off);
        last unless defined $w && $w > 0;
        $off += $w;
    }
}

sub read_http_head {
    my ($cli, $timeout) = @_;
    $timeout //= 2.0;
    my $buf = '';
    my $sel = IO::Select->new($cli);
    my $deadline = time + $timeout;
    while ($buf !~ /\r\n\r\n/) {
        my $rem = $deadline - time;
        last if $rem <= 0;
        last unless $sel->can_read($rem);
        my $chunk = '';
        my $n = sysread($cli, $chunk, 4096);
        last if !defined $n || $n == 0;
        $buf .= $chunk;
    }
    return $buf;
}

# Persistent HTTP/1.1 mock (counts connections and requests per connection).
sub start_keepalive_http_backend {
    my ($host, $port, $tag, %opts) = @_;
    my $conn_id = 0;
    return start_tcp_server($host, $port, sub {
        my ($cli) = @_;
        $conn_id++;
        my $req_n = 0;
        while (1) {
            my $head = read_http_head($cli, 1.5);
            last unless length($head) && $head =~ /\r\n\r\n/;
            $req_n++;
            my ($peer_ip) = peer_ip_port(getpeername($cli));
            my ($uri) = $head =~ m{^[A-Z]+\s+(\S+)\s+HTTP/};
            $uri //= '/';
            my $body = "tag=$tag conn=$conn_id req=$req_n peer=$peer_ip uri=$uri\n";
            my $resp = "HTTP/1.1 200 OK\r\n"
                     . "Content-Type: text/plain\r\n"
                     . "Content-Length: " . length($body) . "\r\n"
                     . "Connection: keep-alive\r\n"
                     . "\r\n"
                     . $body;
            write_all($cli, $resp);
        }
    }, %opts);
}

# Custom IPv6 DNS server: UDP sets TC=1 (truncated) with 0 answers to force TCP DNS retry over IPv6.
sub start_tc_tcp_dns_server {
    my ($host, $port, $target_name, $target_v6) = @_;
    my $udp = IO::Socket::IP->new(LocalAddr => $host, LocalPort => $port, Proto => 'udp', ReuseAddr => 1)
        or die "start_tc_tcp_dns_server UDP [$host]:$port failed: $!\n";
    my $tcp = IO::Socket::IP->new(LocalAddr => $host, LocalPort => $port, Proto => 'tcp', Listen => 16, ReuseAddr => 1)
        or die "start_tc_tcp_dns_server TCP [$host]:$port failed: $!\n";

    my $pid = fork();
    die "fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        my $running = 1;
        local $SIG{TERM} = sub { $running = 0; };
        local $SIG{INT}  = sub { $running = 0; };
        local $SIG{PIPE} = 'IGNORE';
        my $sel = IO::Select->new($udp, $tcp);
        while ($running) {
            for my $fh ($sel->can_read(0.2)) {
                if ($fh == $udp) {
                    my $pkt = '';
                    my $peer = $udp->recv($pkt, 4096);
                    next unless defined $peer;
                    my ($txid, $flags, $qn, $qt, $qc, $qw) = _dns_parse_query($pkt);
                    next unless defined $txid;
                    # QR=1, AA=1, TC=1, RA=1 (0x8680) with 0 answers -> client must retry via TCP.
                    my $rd = $flags & 0x0100;
                    my $reply = pack('nnnnnn', $txid, 0x8680 | $rd, 1, 0, 0, 0) . $qw;
                    $udp->send($reply, 0, $peer);
                } elsif ($fh == $tcp) {
                    my $cli = $tcp->accept();
                    next unless $cli;
                    my $lraw = read_exact($cli, 2, 1.5);
                    if (length($lraw) == 2) {
                        my $mlen = unpack('n', $lraw);
                        my $pkt = read_exact($cli, $mlen, 1.5);
                        my ($txid, $flags, $qn, $qt, $qc, $qw) = _dns_parse_query($pkt);
                        if (defined $txid) {
                            my $ans = [];
                            if ($qn eq lc($target_name) && $qt == 28) {
                                $ans = [ { type => 'AAAA', ip => $target_v6, ttl => 30 } ];
                            }
                            my $reply = _dns_build_reply($txid, $flags, $qw, $ans);
                            write_all($cli, pack('n', length($reply)) . $reply);
                        }
                    }
                    close $cli;
                }
            }
        }
        close $udp;
        close $tcp;
        POSIX::_exit(0);
    }

    close $udp;
    close $tcp;
    push @_ACTIVE_CHILDREN, $pid;
    return $pid;
}

# Minimal RFC 9113 HTTP/2 cleartext (h2c) server for proxy_http_version 2 and grpc_pass.
sub h2_frame {
    my ($type, $flags, $sid, $payload) = @_;
    $payload //= '';
    my $len = length($payload);
    return pack('CnCCN', ($len >> 16) & 0xff, $len & 0xffff, $type, $flags, $sid & 0x7fffffff) . $payload;
}

sub start_h2_backend {
    my ($host, $port, $mode) = @_;
    return start_tcp_server($host, $port, sub {
        my ($cli) = @_;
        my $preface = read_exact($cli, 24, 2.0);
        return unless $preface eq "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        write_all($cli, h2_frame(4, 0, 0, ''));
        my $req_sid = 0;
        my $deadline = time + 2.0;
        while (time < $deadline) {
            my $hdr = read_exact($cli, 9, 1.0);
            last unless length($hdr) == 9;
            my ($hi, $lo, $type, $flags, $sid) = unpack('CnCCN', $hdr);
            my $len = ($hi << 16) | $lo;
            my $pay = $len > 0 ? read_exact($cli, $len, 1.0) : '';
            if ($type == 4 && !($flags & 1)) {
                write_all($cli, h2_frame(4, 1, 0, ''));
            } elsif ($type == 1) {
                $req_sid = $sid & 0x7fffffff;
                last if ($flags & 1);
            } elsif ($type == 0 && ($flags & 1)) {
                $req_sid ||= ($sid & 0x7fffffff);
                last;
            }
        }
        return unless $req_sid;
        if ($mode eq 'grpc') {
            my $hb = "\x88\x00\x0ccontent-type\x10application/grpc";
            my $msg = "grpc-v6-ok";
            my $grpc_data = pack('CN', 0, length($msg)) . $msg;
            my $tr = "\x00\x0bgrpc-status\x010";
            write_all($cli,
                h2_frame(1, 0x04, $req_sid, $hb)
              . h2_frame(0, 0x00, $req_sid, $grpc_data)
              . h2_frame(1, 0x05, $req_sid, $tr));
        } else {
            my $body = "h2-v6-ok\n";
            my $clen = length($body) . '';
            my $hb = "\x88\x00\x0ccontent-type\x0atext/plain\x00\x0econtent-length"
                   . pack('C', length($clen)) . $clen;
            write_all($cli,
                h2_frame(1, 0x04, $req_sid, $hb)
              . h2_frame(0, 0x01, $req_sid, $body));
        }
        # Wait briefly for peer to drain frames before closing socket.
        my $sel = IO::Select->new($cli);
        if ($sel->can_read(0.3)) {
            my $tmp = '';
            sysread($cli, $tmp, 1024);
        }
    });
}

# Minimal FastCGI responder over IPv6 TCP.
sub fcgi_rec {
    my ($type, $req_id, $body) = @_;
    $body //= '';
    return pack('CCnnCC', 1, $type, $req_id, length($body), 0, 0) . $body;
}

sub start_fcgi_backend {
    my ($host, $port) = @_;
    return start_tcp_server($host, $port, sub {
        my ($cli) = @_;
        my $req_id = 1;
        while (1) {
            my $h = read_exact($cli, 8, 2.0);
            last unless length($h) == 8;
            my ($ver, $type, $id, $clen, $plen) = unpack('CCnnCC', $h);
            $req_id = $id if $id;
            my $skip = $clen + $plen;
            read_exact($cli, $skip, 2.0) if $skip > 0;
            last if $type == 5 && $clen == 0;
        }
        my $body = "fcgi-v6-ok\n";
        my $out = "Status: 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " . length($body) . "\r\n\r\n" . $body;
        write_all($cli,
            fcgi_rec(6, $req_id, $out)
          . fcgi_rec(6, $req_id, '')
          . fcgi_rec(3, $req_id, pack('NCxxx', 0, 0)));
    });
}

# Minimal SCGI responder over IPv6 TCP.
sub start_scgi_backend {
    my ($host, $port) = @_;
    return start_tcp_server($host, $port, sub {
        my ($cli) = @_;
        my $digits = '';
        while (length($digits) < 16) {
            my $c = read_exact($cli, 1, 2.0);
            last unless length($c) == 1;
            last if $c eq ':';
            $digits .= $c;
        }
        return unless $digits =~ /^\d+$/;
        read_exact($cli, $digits + 1, 2.0);
        my $body = "scgi-v6-ok\n";
        write_all($cli, "Status: 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " . length($body) . "\r\n\r\n" . $body);
    });
}

# Minimal uwsgi responder over IPv6 TCP.
sub start_uwsgi_backend {
    my ($host, $port) = @_;
    return start_tcp_server($host, $port, sub {
        my ($cli) = @_;
        my $h = read_exact($cli, 4, 2.0);
        return unless length($h) == 4;
        my ($m1, $dsize, $m2) = unpack('CvC', $h);
        read_exact($cli, $dsize, 2.0) if $dsize > 0;
        my $body = "uwsgi-v6-ok\n";
        write_all($cli,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " . length($body) . "\r\n\r\n" . $body);
    });
}

# Minimal memcached ASCII responder over IPv6 TCP.
sub start_memcached_backend {
    my ($host, $port) = @_;
    return start_tcp_server($host, $port, sub {
        my ($cli) = @_;
        my $line = '';
        while ($line !~ /\r\n/) {
            my $c = read_exact($cli, 1, 2.0);
            last unless length($c) == 1;
            $line .= $c;
        }
        if ($line =~ /^get\s+(\S+)\r\n/) {
            my $k = $1;
            my $val = "mc-v6-ok\n";
            write_all($cli, "VALUE $k 0 " . length($val) . "\r\n$val\r\nEND\r\n");
        }
    });
}

# ---- Allocate ports and launch IPv6 mock backends ----

my $dir          = make_test_dir();
my $http_port    = pick_tcp_port('::1');
my $cons_port    = pick_port('tcp', '::');
my ($rng1, $rng2) = pick_port_pair_v6();
my $hname_port   = pick_tcp_port('::1');
my $up_port      = pick_tcp_port('::1');
my $ka_dual_port = pick_dual_port('tcp');
my $fcgi_port    = pick_tcp_port('::1');
my $scgi_port    = pick_tcp_port('::1');
my $uwsgi_port   = pick_tcp_port('::1');
my $mc_port      = pick_tcp_port('::1');
my $h2_port      = pick_tcp_port('::1');
my $grpc_port    = pick_tcp_port('::1');
my $closed_port  = pick_tcp_port('::1');
my $dns_udp_port = pick_udp_tcp_port_v6();
my $dns_tcp_port = pick_udp_tcp_port_v6();
my $syslog_port  = pick_udp_port('::1');

start_keepalive_http_backend('::1', $up_port, 'v6main');
start_keepalive_http_backend('::1', $ka_dual_port, 'ka6', v6only => 1);
start_keepalive_http_backend('127.0.0.1', $ka_dual_port, 'ka4');
start_fcgi_backend('::1', $fcgi_port);
start_scgi_backend('::1', $scgi_port);
start_uwsgi_backend('::1', $uwsgi_port);
start_memcached_backend('::1', $mc_port);
start_h2_backend('::1', $h2_port, 'h2');
start_h2_backend('::1', $grpc_port, 'grpc');

start_dns_server('::1', $dns_udp_port, sub {
    my ($qname, $qtype, $proto) = @_;
    if ($qname eq 'v6back.test' && $qtype == 28) {
        return [ { type => 'AAAA', ip => '0:0:0:0:0:0:0:1', ttl => 30 } ];
    }
    return [];
});

start_tc_tcp_dns_server('::1', $dns_tcp_port, 'v6tcp.test', '::1');

my $syslog_file = "$dir/logs/syslog_captured.txt";
start_udp_server('::1', $syslog_port, sub {
    my ($sock, $data, $peer) = @_;
    open my $fh, '>>', $syslog_file or return;
    print {$fh} $data . "\n";
    close $fh;
});

my $has_ip6_localhost = hosts_maps_to_v6('ip6-localhost');
my $ip6_localhost_srv = $has_ip6_localhost ? <<"EOF" : '';
    server {
        listen ip6-localhost:$hname_port;
        location / { return 200 "ip6-localhost-ok"; }
    }
EOF

my $conf = <<"EOF";
worker_processes 1;
events { worker_connections 128; }

http {
    upstream ka_dual {
        server [::1]:$ka_dual_port;
        server 127.0.0.1:$ka_dual_port;
        keepalive 4;
    }

    server {
        listen [::1]:$http_port;

        location /static {
            proxy_pass http://[::1]:$up_port/static;
            add_header X-Up \$upstream_addr;
        }

        location /var {
            proxy_pass http://\$arg_b/var;
            add_header X-Up \$upstream_addr;
        }

        location /bind-ok {
            proxy_bind [::1];
            proxy_pass http://[::1]:$up_port/bind-ok;
        }

        location /bind-mismatch {
            proxy_bind 127.0.0.1;
            proxy_pass http://[::1]:$up_port/bind-mismatch;
        }

        location /dns-udp {
            resolver [::1]:$dns_udp_port ipv4=off valid=5s;
            resolver_timeout 3s;
            set \$t "v6back.test";
            proxy_pass http://\$t:$up_port/dns-udp;
            add_header X-Up \$upstream_addr;
        }

        location /dns-tcp {
            resolver [::1]:$dns_tcp_port ipv4=off valid=5s;
            resolver_timeout 3s;
            set \$t "v6tcp.test";
            proxy_pass http://\$t:$up_port/dns-tcp;
            add_header X-Up \$upstream_addr;
        }

        location /ka {
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://ka_dual/ka;
            add_header X-Up \$upstream_addr;
        }

        location /fcgi {
            fastcgi_pass [::1]:$fcgi_port;
            fastcgi_param REQUEST_METHOD GET;
        }

        location /fcgi-var {
            fastcgi_pass \$arg_u;
            fastcgi_param REQUEST_METHOD GET;
        }

        location /scgi {
            scgi_pass [::1]:$scgi_port;
            scgi_param REQUEST_METHOD GET;
            scgi_param CONTENT_LENGTH 0;
        }

        location /scgi-var {
            scgi_pass \$arg_u;
            scgi_param REQUEST_METHOD GET;
            scgi_param CONTENT_LENGTH 0;
        }

        location /uwsgi {
            uwsgi_pass [::1]:$uwsgi_port;
            uwsgi_param REQUEST_METHOD GET;
        }

        location /uwsgi-var {
            uwsgi_pass \$arg_u;
            uwsgi_param REQUEST_METHOD GET;
        }

        location /mc {
            set \$memcached_key "k1";
            memcached_pass [::1]:$mc_port;
        }

        location /h2 {
            proxy_http_version 2;
            proxy_pass http://[::1]:$h2_port/h2;
        }

        location /grpc {
            grpc_pass grpc://[::1]:$grpc_port;
        }

        location /grpc-var {
            grpc_pass grpc://\$arg_u;
        }

        location /syslog-ok {
            access_log syslog:server=[::1]:$syslog_port,tag=naatiacc;
            return 200 "syslog-ok";
        }

        location /syslog-err {
            error_log syslog:server=[::1]:$syslog_port,tag=naatierr error;
            proxy_pass http://[::1]:$closed_port/fail;
        }
    }

    # Consolidated wildcard [::] + specific [::1] on the same port.
    server {
        listen [::]:$cons_port;
        location / { return 200 "wild-v6"; }
    }
    server {
        listen [::1]:$cons_port;
        location / { return 200 "exact-v6"; }
    }

    # Listen port-range syntax over IPv6.
    server {
        listen [::1]:$rng1-$rng2;
        location / { return 200 "range:\$server_port"; }
    }

$ip6_localhost_srv
}
EOF

my @wait_eps = (
    ['::1', $http_port],
    ['::1', $cons_port],
    ['::1', $rng1],
    ['::1', $rng2],
);
push @wait_eps, ['::1', $hname_port] if $has_ip6_localhost;

my $ctx = start_naati($conf, dir => $dir, wait_tcp => \@wait_eps);

# 1. Static and variable HTTP proxy_pass + proxy_bind.
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/static'));
    is($st, 200, 'static proxy_pass http://[::1]:port returns 200');
    like($bd, qr/tag=v6main .*uri=\/static/, 'static IPv6 proxy_pass body matches');
    like($hd, qr/^X-Up:\s*\Q[::1]:$up_port\E\r?$/im, 'static IPv6 $upstream_addr is canonical [::1]:port');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, "/var?b=[::1]:$up_port"));
    is($st, 200, 'variable proxy_pass http://$arg_b/var returns 200');
    like($bd, qr/tag=v6main .*uri=\/var/, 'variable IPv6 proxy_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/bind-ok'));
    is($st, 200, 'proxy_bind [::1] -> [::1] succeeds');
    like($bd, qr/peer=::1\b/, 'backend saw ::1 source peer for proxy_bind [::1]');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/bind-mismatch'));
    is($st, 500, 'family-mismatch proxy_bind 127.0.0.1 -> [::1] fails closed with 500');
}

# 2. IPv6 resolver [::1]:port over UDP and TCP (TC=1 fallback) + canonical RFC 5952 $upstream_addr.
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/dns-udp'));
    is($st, 200, 'IPv6 UDP resolver [::1] AAAA connect returns 200');
    like($bd, qr/tag=v6main .*uri=\/dns-udp/, 'UDP-resolved AAAA upstream body matches');
    like($hd, qr/^X-Up:\s*\Q[::1]:$up_port\E\r?$/im, 'UDP-resolved AAAA $upstream_addr uses canonical RFC 5952 [::1]:port');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/dns-tcp'));
    is($st, 200, 'IPv6 TCP DNS fallback (TC=1) AAAA connect returns 200');
    like($bd, qr/tag=v6main .*uri=\/dns-tcp/, 'TCP-resolved AAAA upstream body matches');
    like($hd, qr/^X-Up:\s*\Q[::1]:$up_port\E\r?$/im, 'TCP-resolved AAAA $upstream_addr uses canonical [::1]:port');
}

# 3. IPv6 keepalive connection reuse and same-port family isolation ([::1]:P vs 127.0.0.1:P).
{
    my (%seen_v6, %seen_v4);
    my @bodies;
    for (1 .. 4) {
        my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/ka'));
        is($st, 200, "keepalive dual-family request $_ returns 200");
        push @bodies, $bd;
        if ($bd =~ /tag=ka6 conn=(\d+) req=(\d+)/) { $seen_v6{$1} = $2; }
        if ($bd =~ /tag=ka4 conn=(\d+) req=(\d+)/) { $seen_v4{$1} = $2; }
    }
    is(scalar(keys %seen_v6), 1, 'IPv6 keepalive reused a single upstream connection');
    is(($seen_v6{1} // 0), 2, 'IPv6 keepalive served 2 requests on conn 1');
    is(scalar(keys %seen_v4), 1, 'IPv4 keepalive on same port isolated and reused cleanly');
    is(($seen_v4{1} // 0), 2, 'IPv4 keepalive on same port served 2 requests on conn 1');
}

# 4. All IPv6 upstream protocol codecs (static and variable).
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/fcgi'));
    is($st, 200, 'static fastcgi_pass [::1]:port returns 200');
    is($bd, "fcgi-v6-ok\n", 'static fastcgi_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, "/fcgi-var?u=[::1]:$fcgi_port"));
    is($st, 200, 'variable fastcgi_pass [::1]:port returns 200');
    is($bd, "fcgi-v6-ok\n", 'variable fastcgi_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/scgi'));
    is($st, 200, 'static scgi_pass [::1]:port returns 200');
    is($bd, "scgi-v6-ok\n", 'static scgi_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, "/scgi-var?u=[::1]:$scgi_port"));
    is($st, 200, 'variable scgi_pass [::1]:port returns 200');
    is($bd, "scgi-v6-ok\n", 'variable scgi_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/uwsgi'));
    is($st, 200, 'static uwsgi_pass [::1]:port returns 200');
    is($bd, "uwsgi-v6-ok\n", 'static uwsgi_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, "/uwsgi-var?u=[::1]:$uwsgi_port"));
    is($st, 200, 'variable uwsgi_pass [::1]:port returns 200');
    is($bd, "uwsgi-v6-ok\n", 'variable uwsgi_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/mc'));
    is($st, 200, 'memcached_pass [::1]:port returns 200');
    is($bd, "mc-v6-ok\n", 'memcached_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/h2'));
    is($st, 200, 'proxy_http_version 2 over IPv6 returns 200');
    is($bd, "h2-v6-ok\n", 'proxy_http_version 2 over IPv6 body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, '/grpc'));
    is($st, 200, 'static grpc_pass grpc://[::1]:port returns 200');
    like($hd, qr/^Content-Type:\s*application\/grpc\r?$/im, 'static grpc_pass Content-Type matches');
    like($bd, qr/grpc-v6-ok/, 'static grpc_pass body matches');
}
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $http_port, "/grpc-var?u=[::1]:$grpc_port"));
    is($st, 200, 'variable grpc_pass grpc://$arg_u returns 200');
    like($bd, qr/grpc-v6-ok/, 'variable grpc_pass body matches');
}

# 5. Consolidated wildcard [::] + specific [::1], port-range, and ip6-localhost listeners.
{
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $cons_port, '/'));
    is($st, 200, 'consolidated [::] + [::1] listener returns 200');
    is($bd, 'exact-v6', 'consolidated [::] + [::1] selects specific [::1] virtual server');
}
{
    my ($s1, undef, $b1) = http1_parse(http1_req('::1', $rng1, '/'));
    my ($s2, undef, $b2) = http1_parse(http1_req('::1', $rng2, '/'));
    is($s1, 200, 'IPv6 listen port range first port returns 200');
    is($b1, "range:$rng1", 'IPv6 listen port range first $server_port matches');
    is($s2, 200, 'IPv6 listen port range second port returns 200');
    is($b2, "range:$rng2", 'IPv6 listen port range second $server_port matches');
}
SKIP: {
    skip '/etc/hosts does not resolve ip6-localhost to ::1', 2 unless $has_ip6_localhost;
    my ($st, $hd, $bd) = http1_parse(http1_req('::1', $hname_port, '/'));
    is($st, 200, 'listen ip6-localhost:port in http{} returns 200');
    is($bd, 'ip6-localhost-ok', 'listen ip6-localhost:port body matches');
}

# 6. IPv6 syslog UDP targets (access_log and error_log).
{
    my ($st, undef, $bd) = http1_parse(http1_req('::1', $http_port, '/syslog-ok'));
    is($st, 200, 'access_log syslog:server=[::1] request returns 200');
    my ($se) = http1_parse(http1_req('::1', $http_port, '/syslog-err'));
    is($se, 502, 'error_log syslog:server=[::1] closed upstream returns 502');
    my $acc = wait_for_file_match($syslog_file, qr/naatiacc:.*\/syslog-ok/, 3.0);
    ok(defined $acc, 'IPv6 UDP syslog received access_log datagram');
    my $err = wait_for_file_match($syslog_file, qr/naatierr:.*connect\(\) failed/, 3.0);
    ok(defined $err, 'IPv6 UDP syslog received error_log datagram');
}

my ($clean, $elog) = stop_naati($ctx);
ok($clean, 'naati stopped cleanly');
like($elog, qr/bind\(127\.0\.0\.1\) failed \(97:/, 'error.log recorded expected EAFNOSUPPORT for family-mismatch proxy_bind');
assert_no_alerts($elog, '01_http_upstreams: no unexpected alert/emerg/crit or sanitizer errors',
    allow => qr/bind\(127\.0\.0\.1\) failed \(97:/);

done_testing();
