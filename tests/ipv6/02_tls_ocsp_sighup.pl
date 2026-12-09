# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Standalone IPv6 TLS OCSP stapling, client OCSP multi-address failover, and SIGHUP reload/rollback tests.

use strict;
use warnings;

use FindBin;
use lib $FindBin::Bin;
require 'common.pl';

use IO::Select;
use IO::Socket::IP;
use POSIX ();
use Test::More;
use Time::HiRes qw(time sleep);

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

sub run_cmd_capture {
    my ($stdin_data, @cmd) = @_;
    pipe(my $in_r, my $in_w) or die "pipe failed: $!\n";
    my $pid = open my $out_r, '-|';
    die "fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        close $in_w;
        open STDIN, '<&', $in_r or POSIX::_exit(127);
        open STDERR, '>&', \*STDOUT;
        { exec(@cmd); }
        POSIX::_exit(127);
    }
    close $in_r;
    if (defined $stdin_data && length $stdin_data) {
        syswrite($in_w, $stdin_data);
    }
    close $in_w;
    local $/;
    my $out = <$out_r> // '';
    close $out_r;
    return ($? >> 8, $out);
}

sub make_ocsp_der {
    my ($dir, $tag, $index_path, $ca_crt, $ca_key, $cert_path) = @_;
    my $req_der  = "$dir/certs/$tag.req.der";
    my $resp_der = "$dir/certs/$tag.resp.der";
    _run_openssl('ocsp', '-issuer', $ca_crt, '-cert', $cert_path, '-reqout', $req_der);
    _run_openssl('ocsp', '-index', $index_path, '-CA', $ca_crt,
                 '-rsigner', $ca_crt, '-rkey', $ca_key,
                 '-reqin', $req_der, '-respout', $resp_der, '-ndays', '1');
    my $der = read_file_bytes($resp_der);
    die "empty OCSP DER for $tag\n" unless length($der) > 16;
    return $der;
}

# ---- Generate PKI and real signed DER OCSP responses ----

my $dir = make_test_dir();
my $cert_dir = "$dir/certs";
my $ocsp_port = pick_dual_port('tcp');
my $dns_port  = pick_udp_tcp_port_v6();

my ($ca_crt, $ca_key) = gen_self_signed_cert($cert_dir, 'NaatiIPv6TestCA',
    name => 'ca', is_ca => 1, key_type => 'rsa');

my ($srv_crt, $srv_key) = gen_self_signed_cert($cert_dir, 'localhost',
    name => 'srv', ca_cert => $ca_crt, ca_key => $ca_key, serial => '0x1001',
    key_type => 'rsa', san => 'DNS:localhost,IP:127.0.0.1,IP:::1');

my $srv_chain = "$cert_dir/srv-chain.crt";
write_file_bytes($srv_chain, read_file_bytes($srv_crt) . read_file_bytes($ca_crt));

my ($good_crt, $good_key) = gen_self_signed_cert($cert_dir, 'client-good',
    name => 'client-good', ca_cert => $ca_crt, ca_key => $ca_key, serial => '0x2001',
    key_type => 'rsa', san => '', aia_ocsp => "http://ocsp.v6.test:$ocsp_port/good");

my ($rev_crt, $rev_key) = gen_self_signed_cert($cert_dir, 'client-revoked',
    name => 'client-revoked', ca_cert => $ca_crt, ca_key => $ca_key, serial => '0x2002',
    key_type => 'rsa', san => '', aia_ocsp => "http://ocsp.v6.test:$ocsp_port/revoked");

my $index_path = "$cert_dir/index.txt";
write_file_bytes($index_path,
    "V\t291231235959Z\t\t1001\tunknown\t/CN=localhost\n"
  . "V\t291231235959Z\t\t2001\tunknown\t/CN=client-good\n"
  . "R\t291231235959Z\t260101000000Z\t2002\tunknown\t/CN=client-revoked\n"
);

my $staple_der = make_ocsp_der($dir, 'staple', $index_path, $ca_crt, $ca_key, $srv_crt);
my $good_der   = make_ocsp_der($dir, 'good',   $index_path, $ca_crt, $ca_key, $good_crt);
my $rev_der    = make_ocsp_der($dir, 'rev',    $index_path, $ca_crt, $ca_key, $rev_crt);

# ---- Start IPv6-only OCSP responder (127.0.0.1:$ocsp_port stays closed to test failover) ----

my $ocsp_log = "$dir/logs/ocsp_hits.txt";
start_tcp_server('::1', $ocsp_port, sub {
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
    my ($line) = $req =~ /^([^\r\n]+)/;
    my ($host) = $req =~ /^Host:\s*([^\r\n]+)/im;
    $line //= '';
    $host //= '';
    open my $fh, '>>', $ocsp_log;
    print {$fh} "$line | Host=$host\n" if $fh;
    close $fh if $fh;

    my $der = $good_der;
    if ($line =~ m{^GET\s+/staple/}) { $der = $staple_der; }
    elsif ($line =~ m{^GET\s+/revoked/}) { $der = $rev_der; }

    my $resp = "HTTP/1.0 200 OK\r\n"
             . "Content-Type: application/ocsp-response\r\n"
             . "Content-Length: " . length($der) . "\r\n"
             . "\r\n"
             . $der;
    my $off = 0;
    while ($off < length($resp)) {
        my $w = syswrite($cli, $resp, length($resp) - $off, $off);
        last unless defined $w && $w > 0;
        $off += $w;
    }
}, v6only => 1);

# IPv6 DNS mock returning dead IPv4 addresses alongside live IPv6 ::1 for ocsp.v6.test.
start_dns_server('::1', $dns_port, sub {
    my ($qname, $qtype, $proto) = @_;
    return [] unless $qname eq 'ocsp.v6.test';
    if ($qtype == 1) {
        return [
            { type => 'A', ip => '127.0.0.1', ttl => 30 },
            { type => 'A', ip => '127.0.0.2', ttl => 30 },
            { type => 'A', ip => '127.0.0.3', ttl => 30 },
            { type => 'A', ip => '127.0.0.4', ttl => 30 },
            { type => 'A', ip => '127.0.0.5', ttl => 30 },
        ];
    }
    if ($qtype == 28) {
        return [ { type => 'AAAA', ip => '::1', ttl => 30 } ];
    }
    return [];
});

# ---- Part 1: Direct IPv6 ssl_stapling_responder + client ssl_ocsp multi-address failover ----

my $staple_port = pick_tcp_port('::1');
my $ocsp_tls_port = pick_tcp_port('::1');

my $conf1 = <<"EOF";
worker_processes 1;
events { worker_connections 128; }

http {
    server {
        listen [::1]:$staple_port ssl;
        ssl_certificate $srv_chain;
        ssl_certificate_key $srv_key;
        ssl_trusted_certificate $ca_crt;
        ssl_stapling on;
        ssl_stapling_verify on;
        ssl_stapling_responder http://[::1]:$ocsp_port/staple;
        location / { return 200 "staple-ok"; }
    }

    server {
        listen [::1]:$ocsp_tls_port ssl;
        ssl_certificate $srv_chain;
        ssl_certificate_key $srv_key;
        ssl_client_certificate $ca_crt;
        ssl_verify_client on;
        ssl_ocsp on;
        ssl_ocsp_cache off;
        resolver [::1]:$dns_port valid=5s;
        resolver_timeout 3s;
        location / { return 200 "verify:\$ssl_client_verify"; }
    }
}
EOF

my $ctx1 = start_naati($conf1, dir => $dir, wait_tcp => [['::1', $staple_port], ['::1', $ocsp_tls_port]]);

# Trigger asynchronous IPv6 OCSP stapling fetch on handshake 1, then verify stapled response on handshake 2.
{
    my ($st1, undef, $bd1) = http1_parse(http1_req('::1', $staple_port, '/', ssl => 1));
    is($st1, 200, 'initial TLS request on IPv6 stapling listener returns 200');
    is($bd1, 'staple-ok', 'initial TLS stapling response body matches');

    my $hit = wait_for_file_match($ocsp_log, qr{GET /staple/.*Host=\[::1\]}, 3.0);
    ok(defined $hit, 'IPv6 ssl_stapling_responder hit [::1] with Host: [::1]');

    # Brief settle for OpenSSL staple installation before second handshake.
    my $stapled_ok = 0;
    my $last_out = '';
    for (1 .. 10) {
        my ($rc, $out) = run_cmd_capture("Q\n", 'openssl', 's_client',
            '-connect', "[::1]:$staple_port", '-status', '-CAfile', $ca_crt);
        $last_out = $out;
        if ($out =~ /OCSP Response Status:\s*successful \(0x0\)/ && $out =~ /Cert Status:\s*good/) {
            $stapled_ok = 1;
            last;
        }
        sleep 0.1;
    }
    ok($stapled_ok, 'second handshake received verified IPv6 stapled OCSP response (status=good)')
        or diag("openssl s_client output:\n$last_out");
}

# Client ssl_ocsp multi-address failover (dead 127.0.0.1..5 -> live [::1]).
{
    for my $i (1 .. 6) {
        my ($st, undef, $bd) = http1_parse(http1_req('::1', $ocsp_tls_port, '/',
            ssl => 1,
            ssl_opts => {
                SSL_cert_file => $good_crt,
                SSL_key_file  => $good_key,
            }));
        is($st, 200, "client ssl_ocsp multi-address failover attempt $i returns 200");
        is($bd, 'verify:SUCCESS', "client ssl_ocsp attempt $i verified as SUCCESS");
    }
    my $el = read_error_log($ctx1);
    like($el, qr/connect\(\) failed .*127\.0\.0\.\d+:$ocsp_port/, 'error.log confirms failover past dead IPv4 responder to live [::1]');
}

# Client ssl_ocsp fail-closed check on revoked certificate.
{
    my ($st, undef, $bd) = http1_parse(http1_req('::1', $ocsp_tls_port, '/',
        ssl => 1,
        ssl_opts => {
            SSL_cert_file => $rev_crt,
            SSL_key_file  => $rev_key,
        }));
    is($st, 400, 'revoked client cert fails closed with HTTP 400');
    like($bd, qr/The SSL certificate error/, 'revoked client cert returns SSL certificate error page');
    my $el = wait_for_log($ctx1, qr/certificate revoked/, 2.0);
    ok(defined $el, 'error.log records certificate revoked for revoked client cert');
}

my ($clean1, $elog1) = stop_naati($ctx1);
ok($clean1, 'OCSP test naati stopped cleanly');
assert_no_alerts($elog1, '02_tls_ocsp_sighup (part 1): no alert/emerg/crit or sanitizer errors');

# ---- Part 2: SIGHUP valid reload + failed-config rollback preserving IPv6 upstreams and tl_oc_addrs ----

my $sdir    = make_test_dir();
my $up1     = pick_tcp_port('::1');
my $up2     = pick_tcp_port('::1');
my $sh_port = pick_tcp_port('::1');
my $st_port = pick_tcp_port('::1');

for my $pair ([$up1, 'up1-v6'], [$up2, 'up2-v6']) {
    my ($p, $body) = @$pair;
    start_tcp_server('::1', $p, sub {
        my ($cli) = @_;
        my $buf = '';
        my $sel = IO::Select->new($cli);
        if ($sel->can_read(1.0)) { sysread($cli, $buf, 4096); }
        my $resp = "HTTP/1.1 200 OK\r\nContent-Length: " . length($body) . "\r\nConnection: close\r\n\r\n$body";
        syswrite($cli, $resp);
    });
}

sub make_sighup_conf {
    my ($up_port, $tag) = @_;
    return <<"EOF";
worker_processes 1;
events { worker_connections 128; }

http {
    server {
        listen [::1]:$sh_port;
        location /up { proxy_pass http://[::1]:$up_port/; }
    }

    server {
        listen [::1]:$st_port ssl;
        ssl_certificate $srv_chain;
        ssl_certificate_key $srv_key;
        ssl_client_certificate $ca_crt;
        ssl_verify_client on;
        ssl_ocsp on;
        ssl_ocsp_cache off;
        ssl_ocsp_responder http://[::1]:$ocsp_port/good;
        location / { return 200 "$tag:\$ssl_client_verify"; }
    }
}
EOF
}

my $ctx2 = start_naati(make_sighup_conf($up1, 'ocsp-v1'),
    dir => $sdir, daemon => 1, wait_tcp => [['::1', $sh_port], ['::1', $st_port]]);

{
    my ($s1, undef, $b1) = http1_parse(http1_req('::1', $sh_port, '/up'));
    is($s1, 200, 'pre-reload IPv6 upstream returns 200');
    is($b1, 'up1-v6', 'pre-reload IPv6 upstream body is up1-v6');

    my ($s2, undef, $b2) = http1_parse(http1_req('::1', $st_port, '/',
        ssl => 1, ssl_opts => { SSL_cert_file => $good_crt, SSL_key_file => $good_key }));
    is($s2, 200, 'pre-reload IPv6 ssl_ocsp_responder request returns 200');
    is($b2, 'ocsp-v1:SUCCESS', 'pre-reload OCSP body is ocsp-v1:SUCCESS');
}

# Valid SIGHUP reload switching IPv6 upstream and OCSP server block.
ok(reload_naati($ctx2, make_sighup_conf($up2, 'ocsp-v2'), wait_sec => 0.4), 'master stayed alive after valid SIGHUP reload');
{
    my $switched = 0;
    for (1 .. 20) {
        my ($s, undef, $b) = http1_parse(http1_req('::1', $sh_port, '/up'));
        if ($s == 200 && $b eq 'up2-v6') { $switched = 1; last; }
        sleep 0.1;
    }
    ok($switched, 'valid SIGHUP reload switched IPv6 upstream to up2-v6');

    my ($st, undef, $bd) = http1_parse(http1_req('::1', $st_port, '/',
        ssl => 1, ssl_opts => { SSL_cert_file => $good_crt, SSL_key_file => $good_key }));
    is($st, 200, 'post-reload IPv6 ssl_ocsp_responder request returns 200');
    is($bd, 'ocsp-v2:SUCCESS', 'post-reload OCSP body is ocsp-v2:SUCCESS');
}

# Failed-config SIGHUP rollback (invalid ssl_ocsp_responder prefix) must preserve running IPv6 upstreams and tl_oc_addrs.
my $bad_conf = make_sighup_conf($up1, 'broken');
$bad_conf =~ s{ssl_ocsp_responder http://}{ssl_ocsp_responder badproto://};

ok(reload_naati($ctx2, $bad_conf, wait_sec => 0.4), 'master stayed alive after failed-config SIGHUP rollback');
{
    my $emerg = wait_for_log($ctx2, qr/invalid URL prefix in OCSP responder/, 3.0);
    ok(defined $emerg, 'failed SIGHUP logged expected OCSP config rejection');

    my ($s1, undef, $b1) = http1_parse(http1_req('::1', $sh_port, '/up'));
    is($s1, 200, 'post-rollback IPv6 upstream still returns 200');
    is($b1, 'up2-v6', 'post-rollback IPv6 upstream preserved up2-v6');

    my ($s2, undef, $b2) = http1_parse(http1_req('::1', $st_port, '/',
        ssl => 1, ssl_opts => { SSL_cert_file => $good_crt, SSL_key_file => $good_key }));
    is($s2, 200, 'post-rollback IPv6 OCSP responder (bk_tl_oc_addrs) still returns 200');
    is($b2, 'ocsp-v2:SUCCESS', 'post-rollback OCSP body preserved ocsp-v2:SUCCESS');
}

my ($clean2, $elog2) = stop_naati($ctx2);
ok($clean2, 'SIGHUP daemon naati stopped cleanly');
assert_no_alerts($elog2, '02_tls_ocsp_sighup (part 2): no unexpected alert/emerg/crit or sanitizer errors',
    allow => qr/invalid URL prefix in OCSP responder/);

done_testing();
