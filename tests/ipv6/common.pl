# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Shared standalone Perl helpers for tests/ipv6/*.pl (zero Test::Nginx dependency, zero Python).

use strict;
use warnings;

use Cwd qw(abs_path);
use File::Basename qw(dirname);
use File::Path qw(make_path remove_tree);
use File::Temp qw(tempdir);
use IO::Select;
use IO::Socket::IP;
use POSIX qw(:sys_wait_h);
use Socket qw(AF_INET AF_INET6 SOCK_STREAM SOCK_DGRAM inet_pton inet_ntop getaddrinfo unpack_sockaddr_in unpack_sockaddr_in6);
use Time::HiRes qw(time sleep);

our $_MAIN_PID = $$;
our %_ALLOCATED_PORTS = ();
our @_ACTIVE_NAATI = ();
our @_ACTIVE_CHILDREN = ();
our @_OWNED_DIRS = ();

END {
    return if $$ != $_MAIN_PID;
    stop_all_naati();
    stop_all_children();
    for my $d (@_OWNED_DIRS) {
        remove_tree($d, { safe => 0, error => \my $err }) if defined $d && -d $d;
    }
}

sub naati_bin {
    return $ENV{TEST_NAATI_BIN} if defined $ENV{TEST_NAATI_BIN} && length $ENV{TEST_NAATI_BIN};
    my $here = dirname(abs_path(__FILE__));
    return abs_path("$here/../../build/sbin/nginx");
}

sub make_test_dir {
    my $dir = tempdir('naati-ipv6-XXXXXX', TMPDIR => 1, CLEANUP => 0);
    push @_OWNED_DIRS, $dir;
    for my $sub (qw(conf logs html temp)) {
        make_path("$dir/$sub");
    }
    return $dir;
}

sub pick_port {
    my ($proto, $host) = @_;
    $proto //= 'tcp';
    $host  //= '::1';

    my @held;
    my $chosen;
    for (1 .. 64) {
        my %args = (
            LocalAddr => $host,
            LocalPort => 0,
            Proto     => $proto,
            ReuseAddr => 1,
        );
        $args{Listen} = 1 if $proto eq 'tcp';
        $args{V6Only} = 1 if $host eq '::';

        my $s = IO::Socket::IP->new(%args)
            or die "pick_port($proto, $host) failed: $!\n";
        my $port = $s->sockport;
        if (!$_ALLOCATED_PORTS{"$proto:$port"}) {
            $_ALLOCATED_PORTS{"$proto:$port"} = 1;
            $chosen = $port;
            close $s;
            last;
        }
        push @held, $s;
    }
    close $_ for @held;
    die "pick_port($proto, $host): could not allocate unique port\n" unless defined $chosen;
    return $chosen;
}

sub pick_tcp_port {
    my ($host) = @_;
    return pick_port('tcp', $host // '::1');
}

sub pick_udp_port {
    my ($host) = @_;
    return pick_port('udp', $host // '::1');
}

# Allocate a port free on both IPv6 (::) and IPv4 (0.0.0.0) simultaneously.
sub pick_dual_port {
    my ($proto) = @_;
    $proto //= 'tcp';

    my @held;
    my $chosen;
    for (1 .. 64) {
        my %a6 = (
            LocalAddr => '::',
            LocalPort => 0,
            Proto     => $proto,
            ReuseAddr => 1,
            V6Only    => 1,
        );
        $a6{Listen} = 1 if $proto eq 'tcp';
        my $s6 = IO::Socket::IP->new(%a6) or next;
        my $port = $s6->sockport;
        if ($_ALLOCATED_PORTS{"$proto:$port"}) {
            push @held, $s6;
            next;
        }
        my %a4 = (
            LocalAddr => '0.0.0.0',
            LocalPort => $port,
            Proto     => $proto,
            ReuseAddr => 1,
        );
        $a4{Listen} = 1 if $proto eq 'tcp';
        my $s4 = IO::Socket::IP->new(%a4);
        if ($s4) {
            $_ALLOCATED_PORTS{"$proto:$port"} = 1;
            $chosen = $port;
            close $s4;
            close $s6;
            last;
        }
        push @held, $s6;
    }
    close $_ for @held;
    die "pick_dual_port($proto): could not allocate dual-stack port\n" unless defined $chosen;
    return $chosen;
}

# True when getaddrinfo(AF_UNSPEC) returns ::1 as the first address for $name.
sub hosts_maps_to_v6 {
    my ($name) = @_;
    my ($err, @res) = getaddrinfo($name, '', { socktype => SOCK_STREAM });
    return 0 if $err || !@res;
    my $first = $res[0];
    return 0 unless $first->{family} == AF_INET6;
    my (undef, $addr) = unpack_sockaddr_in6($first->{addr});
    return (inet_ntop(AF_INET6, $addr) // '') eq '::1' ? 1 : 0;
}

sub write_file_bytes {
    my ($path, $data) = @_;
    make_path(dirname($path));
    open my $fh, '>', $path or die "open($path): $!\n";
    binmode $fh;
    print {$fh} $data;
    close $fh or die "close($path): $!\n";
}

sub read_file_bytes {
    my ($path) = @_;
    return '' unless defined $path && -f $path;
    open my $fh, '<', $path or return '';
    binmode $fh;
    local $/;
    my $d = <$fh>;
    close $fh;
    return defined $d ? $d : '';
}

sub _prepare_conf {
    my ($conf_text, %opts) = @_;
    my $prefix = '';
    if (!$opts{no_auto_user} && $< == 0 && $conf_text !~ /^\s*user\s+/m) {
        $prefix .= "user root;\n";
    }
    if ($opts{daemon}) {
        $prefix .= "daemon on;\n" if $conf_text !~ /^\s*daemon\s+/m;
    } else {
        $prefix .= "daemon off;\n" if $conf_text !~ /^\s*daemon\s+/m;
    }
    if ($conf_text !~ /^\s*pid\s+/m) {
        $prefix .= "pid logs/nginx.pid;\n";
    }
    if (!$opts{no_auto_errlog} && $conf_text !~ /^\s*error_log\s+/m) {
        my $lvl = $opts{log_level} // 'info';
        $prefix .= "error_log logs/error.log $lvl;\n";
    }
    return $prefix . $conf_text;
}

sub run_naati_check {
    my ($conf_text, %opts) = @_;
    my $bin = naati_bin();
    my $dir = $opts{dir} // tempdir('naati-ipv6-chk-XXXXXX', TMPDIR => 1, CLEANUP => 0);
    my $own = !defined $opts{dir};
    for my $sub (qw(conf logs html temp)) {
        make_path("$dir/$sub");
    }
    if ($opts{files}) {
        for my $rel (keys %{ $opts{files} }) {
            write_file_bytes("$dir/$rel", $opts{files}{$rel});
        }
    }
    my $full_conf = _prepare_conf($conf_text, %opts, daemon => 0);
    write_file_bytes("$dir/conf/nginx.conf", $full_conf);

    my $pid = open my $pipe, '-|';
    die "fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        open STDERR, '>&', \*STDOUT;
        { exec($bin, '-p', "$dir/", '-c', 'conf/nginx.conf', '-t'); }
        POSIX::_exit(127);
    }
    local $/;
    my $out = <$pipe> // '';
    close $pipe;
    my $rc = $? >> 8;

    remove_tree($dir, { safe => 0, error => \my $err }) if $own;
    return ($rc, $out);
}

sub wait_tcp_ready {
    my ($host, $port, $timeout) = @_;
    $timeout //= 5.0;
    my $deadline = time + $timeout;
    while (time < $deadline) {
        my $s = IO::Socket::IP->new(
            PeerHost => $host,
            PeerPort => $port,
            Proto    => 'tcp',
            Timeout  => 0.2,
        );
        if ($s) {
            close $s;
            return 1;
        }
        sleep 0.03;
    }
    return 0;
}

sub start_naati {
    my ($conf_text, %opts) = @_;
    my $bin = naati_bin();
    my $dir = $opts{dir};
    if (!defined $dir) {
        $dir = make_test_dir();
    } else {
        for my $sub (qw(conf logs html temp)) {
            make_path("$dir/$sub");
        }
    }

    if ($opts{files}) {
        for my $rel (keys %{ $opts{files} }) {
            write_file_bytes("$dir/$rel", $opts{files}{$rel});
        }
    }

    my $daemon = $opts{daemon} ? 1 : 0;
    my $full_conf = _prepare_conf($conf_text, %opts, daemon => $daemon);
    my $conf_path = "$dir/conf/nginx.conf";
    my $errlog_path = "$dir/logs/error.log";
    my $pid_path = "$dir/logs/nginx.pid";
    write_file_bytes($conf_path, $full_conf);

    my $pid;
    if ($daemon) {
        my $cpid = open my $pipe, '-|';
        die "fork failed: $!\n" unless defined $cpid;
        if ($cpid == 0) {
            open STDERR, '>&', \*STDOUT;
            { exec($bin, '-p', "$dir/", '-c', 'conf/nginx.conf'); }
            POSIX::_exit(127);
        }
        local $/;
        my $out = <$pipe> // '';
        close $pipe;
        my $rc = $? >> 8;
        if ($rc != 0) {
            my $el = read_file_bytes($errlog_path);
            die "start_naati (daemon) failed rc=$rc:\n$out\nerror.log:\n$el\n";
        }
        my $deadline = time + ($opts{timeout} // 5.0);
        while (time < $deadline) {
            my $txt = read_file_bytes($pid_path);
            if ($txt =~ /^(\d+)/) {
                $pid = $1 + 0;
                last if kill(0, $pid);
            }
            sleep 0.02;
        }
        die "start_naati (daemon): pid file $pid_path not ready\n" . read_file_bytes($errlog_path)
            unless defined $pid && kill(0, $pid);
    } else {
        $pid = fork();
        die "fork failed: $!\n" unless defined $pid;
        if ($pid == 0) {
            open STDIN,  '<', '/dev/null';
            open STDOUT, '>', "$dir/logs/stdout.log";
            open STDERR, '>', "$dir/logs/stderr.log";
            { exec($bin, '-p', "$dir/", '-c', 'conf/nginx.conf'); }
            POSIX::_exit(127);
        }
    }

    my $ctx = {
        dir         => $dir,
        pid         => $pid,
        daemon      => $daemon,
        conf_path   => $conf_path,
        errlog_path => $errlog_path,
        pid_path    => $pid_path,
        stopped     => 0,
        log_level   => $opts{log_level} // 'info',
    };
    push @_ACTIVE_NAATI, $ctx;

    my $timeout = $opts{timeout} // 5.0;
    if ($opts{wait_tcp}) {
        my $list = ref($opts{wait_tcp}[0]) eq 'ARRAY' ? $opts{wait_tcp} : [ $opts{wait_tcp} ];
        for my $ep (@$list) {
            my ($h, $p) = @$ep;
            if (!wait_tcp_ready($h, $p, $timeout)) {
                my $el = read_file_bytes($errlog_path);
                my $se = read_file_bytes("$dir/logs/stderr.log");
                stop_naati($ctx);
                die "start_naati: listener [$h]:$p not ready in ${timeout}s\nstderr:\n$se\nerror.log:\n$el\n";
            }
        }
    } else {
        my $deadline = time + $timeout;
        while (time < $deadline) {
            my $txt = read_file_bytes($pid_path);
            if ($txt =~ /^(\d+)/ && kill(0, $1 + 0)) {
                last;
            }
            if (!$daemon && waitpid($pid, WNOHANG) > 0) {
                $ctx->{stopped} = 1;
                my $el = read_file_bytes($errlog_path);
                my $se = read_file_bytes("$dir/logs/stderr.log");
                die "start_naati: exited early\nstderr:\n$se\nerror.log:\n$el\n";
            }
            sleep 0.02;
        }
        sleep($opts{wait_sec} // 0.15);
        if (!kill(0, $pid)) {
            my $el = read_file_bytes($errlog_path);
            my $se = read_file_bytes("$dir/logs/stderr.log");
            die "start_naati: process $pid died during startup\nstderr:\n$se\nerror.log:\n$el\n";
        }
    }

    return $ctx;
}

sub reload_naati {
    my ($ctx, $new_conf_text, %opts) = @_;
    my $full_conf = _prepare_conf($new_conf_text, %opts, daemon => $ctx->{daemon}, log_level => $ctx->{log_level});
    write_file_bytes($ctx->{conf_path}, $full_conf);
    kill 'HUP', $ctx->{pid} or die "kill HUP $ctx->{pid} failed: $!\n";
    sleep($opts{wait_sec} // 0.35);
    return kill(0, $ctx->{pid}) ? 1 : 0;
}

sub read_error_log {
    my ($ctx) = @_;
    return read_file_bytes($ctx->{errlog_path});
}

sub wait_for_file_match {
    my ($path, $regex, $timeout) = @_;
    $timeout //= 3.0;
    my $deadline = time + $timeout;
    while (time < $deadline) {
        my $txt = read_file_bytes($path);
        return $txt if $txt =~ $regex;
        sleep 0.03;
    }
    return undef;
}

sub wait_for_log {
    my ($ctx, $regex, $timeout) = @_;
    return wait_for_file_match($ctx->{errlog_path}, $regex, $timeout);
}

sub stop_naati {
    my ($ctx, %opts) = @_;
    return (1, read_error_log($ctx)) if !$ctx || $ctx->{stopped};

    my $sig = $opts{signal} // 'TERM';
    my $timeout = $opts{timeout} // 5.0;
    my $pid = $ctx->{pid};
    my $clean = 0;

    if (defined $pid && $pid > 1) {
        kill $sig, $pid;
        my $deadline = time + $timeout;
        while (time < $deadline) {
            if (!$ctx->{daemon}) {
                my $r = waitpid($pid, WNOHANG);
                if ($r == $pid || $r < 0) {
                    $clean = 1;
                    last;
                }
            } else {
                if (!kill(0, $pid)) {
                    $clean = 1;
                    last;
                }
            }
            sleep 0.03;
        }
        if (!$clean) {
            kill 'KILL', $pid;
            waitpid($pid, 0) if !$ctx->{daemon};
            my $kd = time + 1.0;
            sleep 0.02 while $ctx->{daemon} && kill(0, $pid) && time < $kd;
        }
    } else {
        $clean = 1;
    }

    $ctx->{stopped} = 1;
    return ($clean, read_error_log($ctx));
}

sub stop_all_naati {
    for my $ctx (@_ACTIVE_NAATI) {
        stop_naati($ctx) if $ctx && !$ctx->{stopped};
    }
    @_ACTIVE_NAATI = ();
}

sub assert_no_alerts {
    my ($ctx_or_log, $label, %opts) = @_;
    my $log = ref($ctx_or_log) eq 'HASH' ? read_error_log($ctx_or_log) : ($ctx_or_log // '');
    my @bad;
    for my $line (split /\n/, $log) {
        next unless $line =~ /\[(alert|emerg|crit)\]|AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|runtime error:|SIGSEGV|SIGABRT/;
        next if $opts{allow} && $line =~ $opts{allow};
        push @bad, $line;
    }
    my $joined = join("\n", @bad);
    Test::More::is($joined, '', $label // 'no alert/emerg/crit or sanitizer errors in error.log');
}

sub gen_self_signed_cert {
    my ($dir, $cn, %opts) = @_;
    $cn //= 'localhost';
    my $name = $opts{name} // 'server';
    my $days = $opts{days} // 7;
    my $san  = $opts{san}  // 'DNS:localhost,IP:127.0.0.1,IP:::1';
    my $key_type = $opts{key_type} // 'ec';

    make_path($dir);
    my $crt = "$dir/$name.crt";
    my $key = "$dir/$name.key";
    my $ext = "$dir/$name.ext.cnf";

    my @key_args = $key_type eq 'rsa'
        ? ('-newkey', 'rsa:2048')
        : ('-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1');

    if ($opts{ca_cert} && $opts{ca_key}) {
        my $csr = "$dir/$name.csr";
        my $srl = "$dir/$name.srl";
        my $ext_body = "basicConstraints = CA:FALSE\n";
        $ext_body .= "keyUsage = digitalSignature, keyEncipherment\n";
        $ext_body .= "extendedKeyUsage = $opts{ext_key_usage}\n" if $opts{ext_key_usage};
        $ext_body .= "subjectAltName = $san\n" if length $san;
        $ext_body .= "authorityInfoAccess = OCSP;URI:$opts{aia_ocsp}\n" if $opts{aia_ocsp};
        write_file_bytes($ext, $ext_body);

        _run_openssl('req', '-new', '-nodes', @key_args, '-keyout', $key, '-out', $csr, '-subj', "/CN=$cn");
        my @sign = (
            'x509', '-req', '-in', $csr,
            '-CA', $opts{ca_cert}, '-CAkey', $opts{ca_key},
            '-CAcreateserial', '-CAserial', $srl,
            '-out', $crt, '-days', $days, '-extfile', $ext,
        );
        if (defined $opts{serial}) {
            @sign = (
                'x509', '-req', '-in', $csr,
                '-CA', $opts{ca_cert}, '-CAkey', $opts{ca_key},
                '-set_serial', $opts{serial},
                '-out', $crt, '-days', $days, '-extfile', $ext,
            );
        }
        _run_openssl(@sign);
        return ($crt, $key);
    }

    my $cfg = "[req]\ndistinguished_name = dn\nx509_extensions = v3\nprompt = no\n[dn]\nCN = $cn\n[v3]\n";
    if ($opts{is_ca}) {
        $cfg .= "basicConstraints = critical, CA:TRUE\n";
        $cfg .= "keyUsage = critical, keyCertSign, cRLSign, digitalSignature\n";
    } else {
        $cfg .= "basicConstraints = CA:FALSE\n";
        $cfg .= "keyUsage = digitalSignature, keyEncipherment\n";
        $cfg .= "extendedKeyUsage = $opts{ext_key_usage}\n" if $opts{ext_key_usage};
        $cfg .= "subjectAltName = $san\n" if length $san;
        $cfg .= "authorityInfoAccess = OCSP;URI:$opts{aia_ocsp}\n" if $opts{aia_ocsp};
    }
    write_file_bytes($ext, $cfg);

    _run_openssl('req', '-x509', '-nodes', @key_args, '-keyout', $key, '-out', $crt,
                 '-days', $days, '-config', $ext);
    return ($crt, $key);
}

sub _run_openssl {
    my (@args) = @_;
    my $pid = open my $pipe, '-|';
    die "fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        open STDERR, '>&', \*STDOUT;
        { exec('openssl', @args); }
        POSIX::_exit(127);
    }
    local $/;
    my $out = <$pipe> // '';
    close $pipe;
    my $rc = $? >> 8;
    die "openssl @args failed (rc=$rc):\n$out\n" if $rc != 0;
    return $out;
}

sub http1_req {
    my ($host, $port, $raw_req, %opts) = @_;
    my $timeout = $opts{timeout} // 5;
    if (defined $raw_req && $raw_req !~ m{HTTP/\d}) {
        my $path = $raw_req;
        my $hdr_host = $opts{host_header} // ($host =~ /:/ ? "[$host]:$port" : "$host:$port");
        $raw_req = "GET $path HTTP/1.1\r\nHost: $hdr_host\r\nConnection: close\r\n\r\n";
    }

    my %args = (
        PeerHost => $host,
        PeerPort => $port,
        Proto    => 'tcp',
        Timeout  => $timeout,
    );
    $args{LocalAddr} = $opts{local_addr} if defined $opts{local_addr};

    my $sock;
    if ($opts{ssl}) {
        require IO::Socket::SSL;
        my %ssl_args = (
            SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
            %{ $opts{ssl_opts} // {} },
        );
        $sock = IO::Socket::SSL->new(%args, %ssl_args);
    } else {
        $sock = IO::Socket::IP->new(%args);
    }
    return undef unless $sock;

    if (defined $raw_req && length $raw_req) {
        my $off = 0;
        while ($off < length($raw_req)) {
            my $w = syswrite($sock, $raw_req, length($raw_req) - $off, $off);
            last unless defined $w && $w > 0;
            $off += $w;
        }
    }

    my $resp = '';
    my $sel = IO::Select->new($sock);
    my $deadline = time + $timeout;
    while (time < $deadline) {
        my $rem = $deadline - time;
        last if $rem <= 0;
        last unless $sel->can_read($rem);
        my $buf = '';
        my $n = sysread($sock, $buf, 16384);
        last if !defined $n || $n == 0;
        $resp .= $buf;
    }
    close $sock;
    return $resp;
}

sub http1_parse {
    my ($raw) = @_;
    return (0, '', '') unless defined $raw && length $raw;
    my ($head, $body) = split /\r\n\r\n/, $raw, 2;
    $body //= '';
    my $status = 0;
    if ($head =~ m{^HTTP/\d(?:\.\d)?\s+(\d{3})}m) {
        $status = $1 + 0;
    }
    return ($status, $head, $body);
}

sub stop_child {
    my ($pid) = @_;
    return unless defined $pid && $pid > 1;
    kill 'TERM', $pid;
    my $deadline = time + 2.0;
    while (time < $deadline) {
        my $r = waitpid($pid, WNOHANG);
        return if $r == $pid || $r < 0;
        sleep 0.02;
    }
    kill 'KILL', $pid;
    waitpid($pid, 0);
}

sub stop_all_children {
    for my $pid (@_ACTIVE_CHILDREN) {
        stop_child($pid);
    }
    @_ACTIVE_CHILDREN = ();
}

# Forks a lightweight TCP (or TLS) server bound in the parent before fork (zero startup race).
sub start_tcp_server {
    my ($host, $port, $handler, %opts) = @_;
    my %args = (
        LocalAddr => $host,
        LocalPort => $port,
        Proto     => 'tcp',
        Listen    => 16,
        ReuseAddr => 1,
    );
    $args{V6Only} = $opts{v6only} if defined $opts{v6only};

    my $srv;
    if ($opts{ssl_cert} && $opts{ssl_key}) {
        require IO::Socket::SSL;
        $srv = IO::Socket::SSL->new(
            %args,
            SSL_server      => 1,
            SSL_cert_file   => $opts{ssl_cert},
            SSL_key_file    => $opts{ssl_key},
            SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
            %{ $opts{ssl_opts} // {} },
        ) or die "start_tcp_server TLS [$host]:$port failed: $! / " . IO::Socket::SSL::errstr() . "\n";
    } else {
        $srv = IO::Socket::IP->new(%args)
            or die "start_tcp_server [$host]:$port failed: $!\n";
    }

    my $pid = fork();
    die "fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        my $running = 1;
        local $SIG{TERM} = sub { $running = 0; };
        local $SIG{INT}  = sub { $running = 0; };
        local $SIG{PIPE} = 'IGNORE';
        my $sel = IO::Select->new($srv);
        while ($running) {
            my @ready = $sel->can_read(0.2);
            next unless @ready;
            my $cli = $srv->accept();
            next unless $cli;
            eval { $handler->($cli); };
            close $cli;
        }
        close $srv;
        POSIX::_exit(0);
    }

    close $srv;
    push @_ACTIVE_CHILDREN, $pid;
    return $pid;
}

# Forks a lightweight UDP server bound in the parent before fork (zero startup race).
sub start_udp_server {
    my ($host, $port, $handler, %opts) = @_;
    my %args = (
        LocalAddr => $host,
        LocalPort => $port,
        Proto     => 'udp',
        ReuseAddr => 1,
    );
    $args{V6Only} = $opts{v6only} if defined $opts{v6only};

    my $sock = IO::Socket::IP->new(%args)
        or die "start_udp_server [$host]:$port failed: $!\n";

    my $pid = fork();
    die "fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        my $running = 1;
        local $SIG{TERM} = sub { $running = 0; };
        local $SIG{INT}  = sub { $running = 0; };
        my $sel = IO::Select->new($sock);
        while ($running) {
            my @ready = $sel->can_read(0.2);
            next unless @ready;
            my $buf = '';
            my $peer = $sock->recv($buf, 65535);
            next unless defined $peer;
            eval { $handler->($sock, $buf, $peer); };
        }
        close $sock;
        POSIX::_exit(0);
    }

    close $sock;
    push @_ACTIVE_CHILDREN, $pid;
    return $pid;
}

# ---- Minimal RFC 1035 DNS mock (UDP + TCP, A / AAAA / PTR / SRV / CNAME) ----
sub _dns_encode_name {
    my ($name) = @_;
    $name =~ s/\.$//;
    my $out = '';
    for my $lbl (split /\./, $name) {
        next unless length $lbl;
        $out .= pack('C', length($lbl)) . $lbl;
    }
    return $out . "\x00";
}

sub _dns_parse_query {
    my ($pkt) = @_;
    return () unless defined $pkt && length($pkt) >= 12;
    my ($txid, $flags, $qdcount) = unpack('nnn', $pkt);
    return () if $qdcount < 1;

    my $pos = 12;
    my @labels;
    while ($pos < length($pkt)) {
        my $len = unpack('C', substr($pkt, $pos, 1));
        $pos++;
        last if $len == 0;
        return () if ($len & 0xc0) != 0 || $pos + $len > length($pkt);
        push @labels, substr($pkt, $pos, $len);
        $pos += $len;
    }
    return () if $pos + 4 > length($pkt);
    my ($qtype, $qclass) = unpack('nn', substr($pkt, $pos, 4));
    my $qend = $pos + 4;
    my $qname = lc(join('.', @labels));
    my $qwire = substr($pkt, 12, $qend - 12);
    return ($txid, $flags, $qname, $qtype, $qclass, $qwire);
}

sub _dns_type_num {
    my ($t) = @_;
    return $t if $t =~ /^\d+$/;
    my %map = (A => 1, CNAME => 5, PTR => 12, AAAA => 28, SRV => 33);
    return $map{ uc($t) } // die "unsupported DNS RR type: $t\n";
}

sub _dns_build_reply {
    my ($txid, $req_flags, $qwire, $res) = @_;
    my $rcode = 0;
    my $answers = [];
    if (ref($res) eq 'HASH') {
        $rcode   = $res->{rcode} // 0;
        $answers = $res->{answers} // [];
    } elsif (ref($res) eq 'ARRAY') {
        $answers = $res;
    }

    my @rrs;
    for my $a (@$answers) {
        my $t = _dns_type_num($a->{type});
        my $ttl = $a->{ttl} // 60;
        my $owner = defined $a->{owner} ? _dns_encode_name($a->{owner}) : "\xc0\x0c";
        my $rdata = '';
        if ($t == 1) {
            $rdata = inet_pton(AF_INET, $a->{ip}) // die "bad IPv4: $a->{ip}\n";
        } elsif ($t == 28) {
            $rdata = inet_pton(AF_INET6, $a->{ip}) // die "bad IPv6: $a->{ip}\n";
        } elsif ($t == 12 || $t == 5) {
            $rdata = _dns_encode_name($a->{name});
        } elsif ($t == 33) {
            $rdata = pack('nnn', $a->{priority} // 0, $a->{weight} // 1, $a->{port} // 0)
                   . _dns_encode_name($a->{target});
        } else {
            next;
        }
        push @rrs, $owner . pack('nnNn', $t, 1, $ttl, length($rdata)) . $rdata;
    }

    my $rd = $req_flags & 0x0100;
    my $rflags = 0x8480 | $rd | ($rcode & 0x0f);
    return pack('nnnnnn', $txid, $rflags, 1, scalar(@rrs), 0, 0) . $qwire . join('', @rrs);
}

# Starts a dual UDP+TCP DNS mock on ($host, $port).
# $handler->($qname, $qtype_num, $proto) returns either an arrayref of RR hashrefs or { rcode => N, answers => [...] }.
sub start_dns_server {
    my ($host, $port, $handler, %opts) = @_;
    my %base = (LocalAddr => $host, LocalPort => $port, ReuseAddr => 1);
    $base{V6Only} = $opts{v6only} if defined $opts{v6only};

    my $udp = IO::Socket::IP->new(%base, Proto => 'udp')
        or die "start_dns_server UDP [$host]:$port failed: $!\n";
    my $tcp = IO::Socket::IP->new(%base, Proto => 'tcp', Listen => 16)
        or die "start_dns_server TCP [$host]:$port failed: $!\n";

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
                    my $res = eval { $handler->($qn, $qt, 'udp') };
                    next if $@ || !defined $res;
                    my $reply = _dns_build_reply($txid, $flags, $qw, $res);
                    $udp->send($reply, 0, $peer);
                } elsif ($fh == $tcp) {
                    my $cli = $tcp->accept();
                    next unless $cli;
                    my $len_raw = '';
                    my $n = sysread($cli, $len_raw, 2);
                    if (defined $n && $n == 2) {
                        my $mlen = unpack('n', $len_raw);
                        my $pkt = '';
                        while (length($pkt) < $mlen) {
                            my $chunk = '';
                            my $r = sysread($cli, $chunk, $mlen - length($pkt));
                            last unless defined $r && $r > 0;
                            $pkt .= $chunk;
                        }
                        my ($txid, $flags, $qn, $qt, $qc, $qw) = _dns_parse_query($pkt);
                        if (defined $txid) {
                            my $res = eval { $handler->($qn, $qt, 'tcp') };
                            if (!$@ && defined $res) {
                                my $reply = _dns_build_reply($txid, $flags, $qw, $res);
                                my $wire = pack('n', length($reply)) . $reply;
                                syswrite($cli, $wire);
                            }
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

# Helper to format peer address from sockaddr_in / sockaddr_in6 as "ip" or "[ip]:port".
sub peer_ip_port {
    my ($packed) = @_;
    return ('', 0) unless defined $packed;
    if (length($packed) == 16) {
        my ($port, $addr) = unpack_sockaddr_in($packed);
        return (inet_ntop(AF_INET, $addr), $port);
    }
    my ($port, $addr) = unpack_sockaddr_in6($packed);
    return (inet_ntop(AF_INET6, $addr), $port);
}

1;
