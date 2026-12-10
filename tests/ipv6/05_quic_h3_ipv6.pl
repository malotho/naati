#!/usr/bin/env perl
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Standalone IPv6 QUIC v1 (RFC 9000/9001) and HTTP/3 (RFC 9114) test suite.
# Zero nginx-tests/Test::Nginx dependency, zero Python; uses IO::Socket::IP + CryptX.

use strict;
use warnings;

use FindBin;
use lib $FindBin::Bin;
require 'common.pl';

use Crypt::AuthEnc::GCM qw(gcm_encrypt_authenticate gcm_decrypt_verify);
use Crypt::Cipher::AES;
use Crypt::Digest::SHA256 qw(sha256);
use Crypt::Mac::HMAC qw(hmac);
use Crypt::PK::X25519;
use Crypt::PRNG qw(random_bytes);
use IO::Select;
use IO::Socket::IP;
use Test::More;
use Time::HiRes qw(time sleep);

# ---- Minimal RFC 9000 / 9001 / 9114 QUIC v1 + HTTP/3 Client ----

my $QUIC_V1_SALT = pack('H*', '38762cf7f55934b34d179ae6a4c80cadccbb7f0a');

sub _hkdf_extract {
    my ($salt, $ikm) = @_;
    $salt = "\x00" x 32 unless defined $salt && length $salt;
    return hmac('SHA256', $salt, $ikm);
}

sub _hkdf_expand_label {
    my ($secret, $label, $ctx, $len) = @_;
    my $full = 'tls13 ' . $label;
    my $info = pack('nCa*Ca*', $len, length($full), $full, length($ctx), $ctx);
    return substr(hmac('SHA256', $secret, $info . "\x01"), 0, $len);
}

sub _derive_quic_keys {
    my ($secret) = @_;
    my $key = _hkdf_expand_label($secret, 'quic key', '', 16);
    my $iv  = _hkdf_expand_label($secret, 'quic iv',  '', 12);
    my $hp  = _hkdf_expand_label($secret, 'quic hp',  '', 16);
    return {
        secret => $secret,
        key    => $key,
        iv     => $iv,
        hp_aes => Crypt::Cipher::AES->new($hp),
    };
}

sub _q_nonce {
    my ($iv, $pn) = @_;
    my $hi = int($pn / 4294967296);
    my $lo = $pn - $hi * 4294967296;
    my $pnb = "\x00\x00\x00\x00" . pack('NN', $hi, $lo);
    return $iv ^ $pnb;
}

sub _vi_enc {
    my ($v) = @_;
    return pack('C', $v) if $v < 64;
    return pack('n', 0x4000 | $v) if $v < 16384;
    return pack('N', 0x80000000 | $v) if $v < 1073741824;
    my $hi = int($v / 4294967296);
    my $lo = $v - $hi * 4294967296;
    return pack('NN', 0xc0000000 | $hi, $lo);
}

sub _vi_dec {
    my ($buf, $off) = @_;
    return (undef, $off) if $off >= length($buf);
    my $b0 = ord(substr($buf, $off, 1));
    my $tag = $b0 >> 6;
    if ($tag == 0) {
        return ($b0 & 0x3f, $off + 1);
    } elsif ($tag == 1) {
        return (undef, $off) if $off + 2 > length($buf);
        my $v = unpack('n', substr($buf, $off, 2)) & 0x3fff;
        return ($v, $off + 2);
    } elsif ($tag == 2) {
        return (undef, $off) if $off + 4 > length($buf);
        my $v = unpack('N', substr($buf, $off, 4)) & 0x3fffffff;
        return ($v, $off + 4);
    } else {
        return (undef, $off) if $off + 8 > length($buf);
        my ($hi, $lo) = unpack('NN', substr($buf, $off, 8));
        return ((($hi & 0x3fffffff) * 4294967296) + $lo, $off + 8);
    }
}

sub _reconstruct_pn {
    my ($largest, $trunc, $nbits) = @_;
    my $expected = $largest + 1;
    my $win = 1 << $nbits;
    my $half = $win >> 1;
    my $mask = $win - 1;
    my $cand = ($expected & ~$mask) | $trunc;
    if ($cand <= $expected - $half && $cand < (1 << 62) - $win) {
        return $cand + $win;
    }
    if ($cand > $expected + $half && $cand >= $win) {
        return $cand - $win;
    }
    return $cand;
}

sub _tp_param {
    my ($id, $val) = @_;
    return _vi_enc($id) . _vi_enc(length($val)) . $val;
}

sub _build_client_hello {
    my ($scid, $x25519_pub, $sni) = @_;
    my $exts = '';

    # server_name (0x0000)
    if (defined $sni && length $sni) {
        my $ent = pack('Cn', 0, length($sni)) . $sni;
        my $list = pack('n', length($ent)) . $ent;
        $exts .= pack('nn', 0x0000, length($list)) . $list;
    }
    # supported_versions (0x002b): TLS 1.3 (0x0304)
    $exts .= pack('nnCn', 0x002b, 3, 2, 0x0304);
    # supported_groups (0x000a): x25519 (0x001d)
    $exts .= pack('nnnn', 0x000a, 4, 2, 0x001d);
    # signature_algorithms (0x000d): ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256
    $exts .= pack('nnnnnn', 0x000d, 8, 6, 0x0403, 0x0804, 0x0401);
    # ALPN (0x0010): "h3"
    $exts .= pack('nnnCa*', 0x0010, 5, 3, 2, 'h3');
    # key_share (0x0033): x25519
    my $ks = pack('nn', 0x001d, length($x25519_pub)) . $x25519_pub;
    $exts .= pack('nnn', 0x0033, length($ks) + 2, length($ks)) . $ks;
    # quic_transport_parameters (0x0039)
    my $tp = ''
        . _tp_param(0x01, _vi_enc(30000))      # max_idle_timeout
        . _tp_param(0x03, _vi_enc(16384))      # max_udp_payload_size
        . _tp_param(0x04, _vi_enc(1048576))    # initial_max_data
        . _tp_param(0x05, _vi_enc(524288))     # initial_max_stream_data_bidi_local
        . _tp_param(0x06, _vi_enc(524288))     # initial_max_stream_data_bidi_remote
        . _tp_param(0x07, _vi_enc(65536))      # initial_max_stream_data_uni
        . _tp_param(0x08, _vi_enc(16))         # initial_max_streams_bidi
        . _tp_param(0x09, _vi_enc(16))         # initial_max_streams_uni
        . _tp_param(0x0f, $scid);              # initial_source_connection_id
    $exts .= pack('nn', 0x0039, length($tp)) . $tp;

    my $body = ''
        . pack('n', 0x0303)                    # legacy_version
        . random_bytes(32)                     # random
        . pack('C', 0)                         # legacy_session_id
        . pack('nn', 2, 0x1301)                # TLS_AES_128_GCM_SHA256
        . pack('CC', 1, 0)                     # legacy_compression_methods
        . pack('n', length($exts)) . $exts;

    my $blen = length($body);
    return pack('CCn', 0x01, ($blen >> 16) & 0xff, $blen & 0xffff) . $body;
}

sub _parse_server_hello_x25519 {
    my ($msg) = @_;
    return undef if length($msg) < 4 + 2 + 32 + 1;
    my $pos = 4 + 2 + 32;
    my $sid_len = ord(substr($msg, $pos, 1));
    $pos += 1 + $sid_len + 2 + 1; # cipher_suite(2) + compression(1)
    return undef if $pos + 2 > length($msg);
    my $ext_len = unpack('n', substr($msg, $pos, 2));
    $pos += 2;
    my $end = $pos + $ext_len;
    $end = length($msg) if $end > length($msg);
    while ($pos + 4 <= $end) {
        my ($etype, $elen) = unpack('nn', substr($msg, $pos, 4));
        $pos += 4;
        last if $pos + $elen > $end;
        if ($etype == 0x0033 && $elen >= 4) {
            my ($grp, $klen) = unpack('nn', substr($msg, $pos, 4));
            if ($grp == 0x001d && $klen == 32 && 4 + $klen <= $elen) {
                return substr($msg, $pos + 4, 32);
            }
        }
        $pos += $elen;
    }
    return undef;
}

sub _encode_ack_frame {
    my ($seen_hash) = @_;
    my @pns = sort { $b <=> $a } keys %$seen_hash;
    return '' unless @pns;

    my @ranges;
    my $r_hi = $pns[0];
    my $r_lo = $pns[0];
    for my $i (1 .. $#pns) {
        if ($pns[$i] == $r_lo - 1) {
            $r_lo = $pns[$i];
        } else {
            push @ranges, [$r_hi, $r_lo];
            $r_hi = $pns[$i];
            $r_lo = $pns[$i];
            last if @ranges >= 16;
        }
    }
    push @ranges, [$r_hi, $r_lo] if @ranges < 16;

    my $largest = $ranges[0][0];
    my $first_range = $ranges[0][0] - $ranges[0][1];
    my $rcount = scalar(@ranges) - 1;
    my $out = "\x02" . _vi_enc($largest) . _vi_enc(0) . _vi_enc($rcount) . _vi_enc($first_range);
    my $prev_lo = $ranges[0][1];
    for my $i (1 .. $#ranges) {
        my $gap = $prev_lo - $ranges[$i][0] - 2;
        my $rlen = $ranges[$i][0] - $ranges[$i][1];
        $out .= _vi_enc($gap) . _vi_enc($rlen);
        $prev_lo = $ranges[$i][1];
    }
    return $out;
}

sub _reasm_insert {
    my ($st, $off, $data) = @_;
    return unless length($data);
    $st->{chunks}{$off} = $data
        if !exists $st->{chunks}{$off} || length($data) > length($st->{chunks}{$off});
    my $prog = 1;
    while ($prog) {
        $prog = 0;
        my $cur = length($st->{buf});
        for my $o (sort { $a <=> $b } keys %{ $st->{chunks} }) {
            my $d = $st->{chunks}{$o};
            if ($o + length($d) <= $cur) {
                delete $st->{chunks}{$o};
                next;
            }
            if ($o <= $cur) {
                my $cut = $cur - $o;
                $st->{buf} .= substr($d, $cut);
                delete $st->{chunks}{$o};
                $prog = 1;
                last;
            }
        }
    }
}

sub _qpack_encode_get {
    my ($path, $authority) = @_;
    my $blk = "\x00\x00";                      # Required Insert Count = 0, Delta Base = 0
    $blk .= "\xd1";                            # :method: GET (static 17)
    $blk .= "\xd7";                            # :scheme: https (static 23)
    if ($path eq '/') {
        $blk .= "\xc1";                        # :path: / (static 1)
    } else {
        $blk .= "\x51" . _qpack_str($path);    # literal :path (static name 1)
    }
    $blk .= "\x50" . _qpack_str($authority);   # literal :authority (static name 0)
    return $blk;
}

sub _qpack_str {
    my ($s) = @_;
    my $len = length($s);
    if ($len < 127) {
        return pack('C', $len) . $s;
    }
    my $out = "\x7f";
    my $rem = $len - 127;
    while ($rem >= 128) {
        $out .= pack('C', ($rem & 0x7f) | 0x80);
        $rem >>= 7;
    }
    $out .= pack('C', $rem);
    return $out . $s;
}

sub _qpack_pref_int {
    my ($buf, $off, $nbits) = @_;
    return (undef, $off) if $off >= length($buf);
    my $mask = (1 << $nbits) - 1;
    my $v = ord(substr($buf, $off, 1)) & $mask;
    $off++;
    return ($v, $off) if $v < $mask;
    my $m = 0;
    while ($off < length($buf)) {
        my $b = ord(substr($buf, $off, 1));
        $off++;
        $v += ($b & 0x7f) << $m;
        last unless ($b & 0x80);
        $m += 7;
    }
    return ($v, $off);
}

sub _qpack_decode_status {
    my ($blk) = @_;
    my %stat_status = (
        24 => 103, 25 => 200, 26 => 304, 27 => 404, 28 => 503,
        63 => 100, 64 => 204, 65 => 206, 66 => 302, 67 => 400,
        68 => 403, 69 => 421, 70 => 425, 71 => 500,
    );
    my $off = 0;
    my ($ric, $o1) = _qpack_pref_int($blk, $off, 8);
    return 0 unless defined $ric;
    my ($db, $o2) = _qpack_pref_int($blk, $o1, 7);
    return 0 unless defined $db;
    $off = $o2;

    while ($off < length($blk)) {
        my $b = ord(substr($blk, $off, 1));
        if (($b & 0x80) != 0) {
            my $is_static = ($b & 0x40) != 0;
            my ($idx, $no) = _qpack_pref_int($blk, $off, 6);
            last unless defined $idx;
            $off = $no;
            return $stat_status{$idx} if $is_static && exists $stat_status{$idx};
        } elsif (($b & 0xc0) == 0x40) {
            my $is_static = ($b & 0x10) != 0;
            my ($nidx, $no) = _qpack_pref_int($blk, $off, 4);
            last unless defined $nidx;
            my $huff = ($no < length($blk)) ? (ord(substr($blk, $no, 1)) & 0x80) : 0;
            my ($vlen, $vo) = _qpack_pref_int($blk, $no, 7);
            last unless defined $vlen && $vo + $vlen <= length($blk);
            my $val = substr($blk, $vo, $vlen);
            $off = $vo + $vlen;
            if ($is_static && !$huff && ($nidx >= 24 && $nidx <= 28) && $val =~ /^(\d{3})$/) {
                return $1 + 0;
            }
        } elsif (($b & 0xe0) == 0x20) {
            my ($nlen, $no) = _qpack_pref_int($blk, $off, 3);
            last unless defined $nlen && $no + $nlen <= length($blk);
            $no += $nlen;
            my ($vlen, $vo) = _qpack_pref_int($blk, $no, 7);
            last unless defined $vlen && $vo + $vlen <= length($blk);
            $off = $vo + $vlen;
        } else {
            last;
        }
    }
    return 0;
}

sub quic_connect {
    my ($host, $port, %opts) = @_;
    my $timeout = $opts{timeout} // 5.0;
    my $sni = $opts{sni} // 'localhost';

    my $sock = IO::Socket::IP->new(
        PeerHost => $host,
        PeerPort => $port,
        Proto    => 'udp',
    ) or die "quic_connect UDP [$host]:$port failed: $!\n";

    my $dcid = random_bytes(8);
    my $scid = random_bytes(8);
    my $pk = Crypt::PK::X25519->new;
    $pk->generate_key;
    my $pub = $pk->export_key_raw('public');

    my $init_secret = _hkdf_extract($QUIC_V1_SALT, $dcid);
    my $c = {
        sock       => $sock,
        host       => $host,
        port       => $port,
        dcid       => $dcid,
        scid       => $scid,
        pk         => $pk,
        tx_keys    => [ _derive_quic_keys(_hkdf_expand_label($init_secret, 'client in', '', 32)), undef, undef ],
        rx_keys    => [ _derive_quic_keys(_hkdf_expand_label($init_secret, 'server in', '', 32)), undef, undef ],
        tx_pn      => [ 0, 0, 0 ],
        rx_max_pn  => [ -1, -1, -1 ],
        rx_seen    => [ {}, {}, {} ],
        ack_dirty  => [ 0, 0, 0 ],
        crypto_rx  => [ { buf => '', pos => 0, chunks => {} }, { buf => '', pos => 0, chunks => {} }, { buf => '', pos => 0, chunks => {} } ],
        streams    => {},
        transcript => '',
        hs_secret  => undef,
        c_hs_sec   => undef,
        hs_done    => 0,
        next_bidi  => 0,
        ctrl_sent  => 0,
    };

    my $ch = _build_client_hello($scid, $pub, $sni);
    $c->{transcript} .= $ch;
    my $crypto_frame = "\x06" . _vi_enc(0) . _vi_enc(length($ch)) . $ch;
    _quic_send_pkt($c, 0, $crypto_frame, 1200);

    my $deadline = time + $timeout;
    my $last_init = time;
    while (!$c->{hs_done} && time < $deadline) {
        _quic_step($c, $deadline - time);
        if ($c->{rx_max_pn}[0] < 0 && time - $last_init >= 0.3) {
            _quic_send_pkt($c, 0, $crypto_frame, 1200);
            $last_init = time;
        }
    }
    die "quic_connect [$host]:$port: handshake timed out\n" unless $c->{hs_done};

    # Send HTTP/3 client control stream (uni stream 2): type 0x00 + empty SETTINGS frame (0x04 0x00)
    my $ctrl_data = "\x00\x04\x00";
    my $ctrl_frame = "\x0a" . _vi_enc(2) . _vi_enc(length($ctrl_data)) . $ctrl_data;
    _quic_send_pkt($c, 2, $ctrl_frame, 0);
    $c->{ctrl_sent} = 1;

    return $c;
}

sub _quic_send_pkt {
    my ($c, $lvl, $payload, $min_dgram) = @_;
    my $k = $c->{tx_keys}[$lvl] or die "missing TX keys for level $lvl\n";
    my $pn = $c->{tx_pn}[$lvl]++;
    my $pn_bytes = pack('N', $pn);

    my $hdr;
    my $first_mask;
    if ($lvl == 0 || $lvl == 1) {
        my $ptype = $lvl == 0 ? 0x00 : 0x20;
        my $first = 0xc3 | $ptype; # long header, fixed bit, 4-byte PN
        my $pre = pack('CNC', $first, 0x00000001, length($c->{dcid})) . $c->{dcid}
                . pack('C', length($c->{scid})) . $c->{scid};
        $pre .= "\x00" if $lvl == 0; # token length 0

        if ($min_dgram && $min_dgram > 0) {
            my $len_est = length(_vi_enc(4 + length($payload) + 16));
            my $cur_tot = length($pre) + $len_est + 4 + length($payload) + 16;
            if ($cur_tot < $min_dgram) {
                $payload .= "\x00" x ($min_dgram - $cur_tot);
                # Re-adjust if varint length field grew from 1 to 2 bytes
                my $len_est2 = length(_vi_enc(4 + length($payload) + 16));
                my $cur_tot2 = length($pre) + $len_est2 + 4 + length($payload) + 16;
                $payload .= "\x00" x ($min_dgram - $cur_tot2) if $cur_tot2 < $min_dgram;
            }
        }
        $hdr = $pre . _vi_enc(4 + length($payload) + 16);
        $first_mask = 0x0f;
    } else {
        my $first = 0x43; # short header, fixed bit, 4-byte PN
        $hdr = pack('C', $first) . $c->{dcid};
        $first_mask = 0x1f;
    }

    my $pn_off = length($hdr);
    my $aad = $hdr . $pn_bytes;
    my $nonce = _q_nonce($k->{iv}, $pn);
    my ($ct, $tag) = gcm_encrypt_authenticate('AES', $k->{key}, $nonce, $aad, $payload);
    my $body = $ct . $tag;

    my $sample = substr($body, 0, 16);
    my $mask = substr($k->{hp_aes}->encrypt($sample), 0, 5);
    my $mfirst = chr(ord(substr($hdr, 0, 1)) ^ (ord(substr($mask, 0, 1)) & $first_mask));
    my $mpn = $pn_bytes ^ substr($mask, 1, 4);

    my $pkt = $mfirst . substr($hdr, 1, $pn_off - 1) . $mpn . $body;
    $c->{sock}->send($pkt);
}

sub _quic_flush_acks {
    my ($c) = @_;
    for my $lvl (0, 1, 2) {
        next unless $c->{ack_dirty}[$lvl] && defined $c->{tx_keys}[$lvl];
        my $ack = _encode_ack_frame($c->{rx_seen}[$lvl]);
        if (length($ack)) {
            _quic_send_pkt($c, $lvl, $ack, 0);
        }
        $c->{ack_dirty}[$lvl] = 0;
    }
}

sub _quic_process_tls {
    my ($c, $lvl) = @_;
    my $cr = $c->{crypto_rx}[$lvl];
    while ($cr->{pos} + 4 <= length($cr->{buf})) {
        my ($htype, $b1, $b2, $b3) = unpack('CCCC', substr($cr->{buf}, $cr->{pos}, 4));
        my $mlen = ($b1 << 16) | ($b2 << 8) | $b3;
        last if $cr->{pos} + 4 + $mlen > length($cr->{buf});
        my $msg = substr($cr->{buf}, $cr->{pos}, 4 + $mlen);
        $cr->{pos} += 4 + $mlen;

        if ($lvl == 0 && $htype == 0x02) {
            # ServerHello
            my $srv_pub = _parse_server_hello_x25519($msg);
            die "quic: ServerHello missing x25519 key_share\n" unless defined $srv_pub;
            $c->{transcript} .= $msg;

            my $peer_pk = Crypt::PK::X25519->new;
            $peer_pk->import_key_raw($srv_pub, 'public');
            my $shared = $c->{pk}->shared_secret($peer_pk);

            my $early = _hkdf_extract("\x00" x 32, "\x00" x 32);
            my $d1 = _hkdf_expand_label($early, 'derived', sha256(''), 32);
            my $hs = _hkdf_extract($d1, $shared);
            my $th = sha256($c->{transcript});
            my $c_hs = _hkdf_expand_label($hs, 'c hs traffic', $th, 32);
            my $s_hs = _hkdf_expand_label($hs, 's hs traffic', $th, 32);

            $c->{hs_secret} = $hs;
            $c->{c_hs_sec}  = $c_hs;
            $c->{tx_keys}[1] = _derive_quic_keys($c_hs);
            $c->{rx_keys}[1] = _derive_quic_keys($s_hs);
        } elsif ($lvl == 1) {
            $c->{transcript} .= $msg;
            if ($htype == 0x14) {
                # Server Finished -> derive 1-RTT keys and send Client Finished
                my $th = sha256($c->{transcript});
                my $d2 = _hkdf_expand_label($c->{hs_secret}, 'derived', sha256(''), 32);
                my $ms = _hkdf_extract($d2, "\x00" x 32);
                my $c_ap = _hkdf_expand_label($ms, 'c ap traffic', $th, 32);
                my $s_ap = _hkdf_expand_label($ms, 's ap traffic', $th, 32);
                $c->{tx_keys}[2] = _derive_quic_keys($c_ap);
                $c->{rx_keys}[2] = _derive_quic_keys($s_ap);

                my $fk = _hkdf_expand_label($c->{c_hs_sec}, 'finished', '', 32);
                my $vd = hmac('SHA256', $fk, $th);
                my $fin = pack('CCn', 0x14, 0, 32) . $vd;
                my $ack = _encode_ack_frame($c->{rx_seen}[1]);
                my $cf  = "\x06" . _vi_enc(0) . _vi_enc(length($fin)) . $fin;
                _quic_send_pkt($c, 1, $ack . $cf, 0);
                $c->{ack_dirty}[1] = 0;
                $c->{hs_done} = 1;
            }
        }
    }
}

sub _quic_handle_frames {
    my ($c, $lvl, $pt) = @_;
    my $pos = 0;
    my $n = length($pt);
    my $ack_el = 0;
    while ($pos < $n) {
        my ($ft, $no) = _vi_dec($pt, $pos);
        last unless defined $ft;
        $pos = $no;
        if ($ft == 0x00 || $ft == 0x01) {
            $ack_el = 1 if $ft == 0x01;
            next;
        } elsif ($ft == 0x02 || $ft == 0x03) {
            my ($la, $o1) = _vi_dec($pt, $pos);
            my ($ad, $o2) = _vi_dec($pt, $o1);
            my ($rc, $o3) = _vi_dec($pt, $o2);
            my ($fr, $o4) = _vi_dec($pt, $o3);
            $pos = $o4;
            for (1 .. ($rc // 0)) {
                (undef, $pos) = _vi_dec($pt, $pos);
                (undef, $pos) = _vi_dec($pt, $pos);
            }
            if ($ft == 0x03) {
                for (1 .. 3) { (undef, $pos) = _vi_dec($pt, $pos); }
            }
        } elsif ($ft == 0x06) {
            $ack_el = 1;
            my ($off, $o1) = _vi_dec($pt, $pos);
            my ($len, $o2) = _vi_dec($pt, $o1);
            last unless defined $len && $o2 + $len <= $n;
            _reasm_insert($c->{crypto_rx}[$lvl], $off, substr($pt, $o2, $len));
            $pos = $o2 + $len;
            _quic_process_tls($c, $lvl);
        } elsif ($ft >= 0x08 && $ft <= 0x0f) {
            $ack_el = 1;
            my ($sid, $o1) = _vi_dec($pt, $pos);
            my $off = 0;
            if ($ft & 0x04) {
                ($off, $o1) = _vi_dec($pt, $o1);
            }
            my $len;
            if ($ft & 0x02) {
                ($len, $o1) = _vi_dec($pt, $o1);
            } else {
                $len = $n - $o1;
            }
            last unless defined $len && $o1 + $len <= $n;
            my $data = substr($pt, $o1, $len);
            $pos = $o1 + $len;
            $c->{streams}{$sid} //= { buf => '', chunks => {}, fin_off => undef };
            _reasm_insert($c->{streams}{$sid}, $off, $data);
            if ($ft & 0x01) {
                $c->{streams}{$sid}{fin_off} = $off + $len;
            }
        } elsif ($ft == 0x04) {
            $ack_el = 1;
            for (1 .. 3) { (undef, $pos) = _vi_dec($pt, $pos); }
        } elsif ($ft == 0x05) {
            $ack_el = 1;
            for (1 .. 2) { (undef, $pos) = _vi_dec($pt, $pos); }
        } elsif ($ft == 0x07) {
            $ack_el = 1;
            my ($tlen, $o1) = _vi_dec($pt, $pos);
            $pos = $o1 + ($tlen // 0);
        } elsif ($ft == 0x10 || $ft == 0x12 || $ft == 0x13 || $ft == 0x14 || $ft == 0x16 || $ft == 0x17 || $ft == 0x19) {
            $ack_el = 1;
            (undef, $pos) = _vi_dec($pt, $pos);
        } elsif ($ft == 0x11 || $ft == 0x15) {
            $ack_el = 1;
            (undef, $pos) = _vi_dec($pt, $pos);
            (undef, $pos) = _vi_dec($pt, $pos);
        } elsif ($ft == 0x18) {
            $ack_el = 1;
            (undef, $pos) = _vi_dec($pt, $pos);
            (undef, $pos) = _vi_dec($pt, $pos);
            last if $pos >= $n;
            my $clen = ord(substr($pt, $pos, 1));
            $pos += 1 + $clen + 16;
        } elsif ($ft == 0x1a || $ft == 0x1b) {
            $ack_el = 1;
            $pos += 8;
        } elsif ($ft == 0x1c || $ft == 0x1d) {
            (undef, $pos) = _vi_dec($pt, $pos);
            (undef, $pos) = _vi_dec($pt, $pos) if $ft == 0x1c;
            my ($rlen, $o1) = _vi_dec($pt, $pos);
            $pos = $o1 + ($rlen // 0);
        } elsif ($ft == 0x1e) {
            $ack_el = 1;
        } else {
            last;
        }
    }
    return $ack_el;
}

sub _quic_handle_dgram {
    my ($c, $dgram) = @_;
    my $pos = 0;
    my $dlen = length($dgram);
    while ($pos < $dlen) {
        my $fb = ord(substr($dgram, $pos, 1));
        my ($lvl, $pkt, $pn_off, $first_mask, $srv_scid);
        if (($fb & 0x80) != 0) {
            last if $pos + 7 > $dlen;
            my $ptype = ($fb >> 4) & 3;
            my $p = $pos + 5;
            my $dcid_l = ord(substr($dgram, $p, 1));
            $p += 1 + $dcid_l;
            last if $p >= $dlen;
            my $scid_l = ord(substr($dgram, $p, 1));
            last if $p + 1 + $scid_l > $dlen;
            $srv_scid = substr($dgram, $p + 1, $scid_l);
            $p += 1 + $scid_l;
            if ($ptype == 0) {
                my ($tlen, $o1) = _vi_dec($dgram, $p);
                last unless defined $tlen;
                $p = $o1 + $tlen;
            }
            my ($plen, $o2) = _vi_dec($dgram, $p);
            last unless defined $plen && $o2 + $plen <= $dlen;
            $pn_off = $o2 - $pos;
            $pkt = substr($dgram, $pos, $pn_off + $plen);
            $pos = $o2 + $plen;
            next unless $ptype == 0 || $ptype == 2;
            $lvl = ($ptype == 0) ? 0 : 1;
            $first_mask = 0x0f;
        } else {
            $lvl = 2;
            $pn_off = 1 + length($c->{scid});
            $pkt = substr($dgram, $pos);
            $pos = $dlen;
            $first_mask = 0x1f;
        }

        my $k = $c->{rx_keys}[$lvl];
        next unless defined $k;
        next if $pn_off + 20 > length($pkt);

        my $sample = substr($pkt, $pn_off + 4, 16);
        my $mask = substr($k->{hp_aes}->encrypt($sample), 0, 5);
        my $ufirst = ord(substr($pkt, 0, 1)) ^ (ord(substr($mask, 0, 1)) & $first_mask);
        my $pn_len = ($ufirst & 0x03) + 1;
        my $upn_bytes = substr($pkt, $pn_off, $pn_len) ^ substr($mask, 1, $pn_len);
        my $trunc = 0;
        for my $i (0 .. $pn_len - 1) {
            $trunc = ($trunc << 8) | ord(substr($upn_bytes, $i, 1));
        }
        my $pn = _reconstruct_pn($c->{rx_max_pn}[$lvl], $trunc, $pn_len * 8);
        my $aad = chr($ufirst) . substr($pkt, 1, $pn_off - 1) . $upn_bytes;
        my $enc = substr($pkt, $pn_off + $pn_len);
        next if length($enc) < 16;
        my $ct  = substr($enc, 0, length($enc) - 16);
        my $tag = substr($enc, length($enc) - 16, 16);
        my $pt  = gcm_decrypt_verify('AES', $k->{key}, _q_nonce($k->{iv}, $pn), $aad, $ct, $tag);
        next unless defined $pt;

        $c->{dcid} = $srv_scid if $lvl == 0 && defined $srv_scid && length($srv_scid) > 0;

        $c->{rx_max_pn}[$lvl] = $pn if $pn > $c->{rx_max_pn}[$lvl];
        $c->{rx_seen}[$lvl]{$pn} = 1;
        my $ack_el = _quic_handle_frames($c, $lvl, $pt);
        $c->{ack_dirty}[$lvl] = 1 if $ack_el;
    }
}

sub _quic_step {
    my ($c, $wait) = @_;
    $wait = 0.05 if $wait > 0.05;
    $wait = 0.005 if $wait < 0.005;
    my $sel = IO::Select->new($c->{sock});
    if ($sel->can_read($wait)) {
        for (1 .. 64) {
            my $dgram = '';
            my $r = $c->{sock}->recv($dgram, 65535);
            last unless defined $r && length($dgram);
            _quic_handle_dgram($c, $dgram);
            last unless $sel->can_read(0);
        }
        _quic_flush_acks($c);
    }
}

sub h3_get {
    my ($c, $path, %opts) = @_;
    my $timeout = $opts{timeout} // 6.0;
    my $auth = $opts{authority} // ($c->{host} =~ /:/ ? "[$c->{host}]:$c->{port}" : "$c->{host}:$c->{port}");
    my $sid = $c->{next_bidi};
    $c->{next_bidi} += 4;

    my $qpack = _qpack_encode_get($path, $auth);
    my $h3_hdr = "\x01" . _vi_enc(length($qpack)) . $qpack;
    # STREAM frame with LEN + FIN (0x0b), offset 0
    my $sf = "\x0b" . _vi_enc($sid) . _vi_enc(length($h3_hdr)) . $h3_hdr;
    _quic_send_pkt($c, 2, $sf, 0);

    my $deadline = time + $timeout;
    my $last_ack_poke = time;
    while (time < $deadline) {
        my $st = $c->{streams}{$sid};
        if ($st && defined $st->{fin_off} && length($st->{buf}) >= $st->{fin_off}) {
            my $raw = substr($st->{buf}, 0, $st->{fin_off});
            my $pos = 0;
            my $status = 0;
            my $body = '';
            while ($pos < length($raw)) {
                my ($ft, $o1) = _vi_dec($raw, $pos);
                last unless defined $ft;
                my ($fl, $o2) = _vi_dec($raw, $o1);
                last unless defined $fl && $o2 + $fl <= length($raw);
                my $fp = substr($raw, $o2, $fl);
                $pos = $o2 + $fl;
                if ($ft == 0x01) {
                    $status = _qpack_decode_status($fp);
                } elsif ($ft == 0x00) {
                    $body .= $fp;
                }
            }
            return ($status, $body);
        }
        _quic_step($c, $deadline - time);
        if (time - $last_ack_poke >= 0.15) {
            my $ack = _encode_ack_frame($c->{rx_seen}[2]);
            _quic_send_pkt($c, 2, $ack . "\x01", 0) if length($ack);
            $last_ack_poke = time;
        }
    }
    return (0, '');
}

sub quic_close {
    my ($c) = @_;
    return unless $c && $c->{sock};
    if (defined $c->{tx_keys}[2]) {
        eval { _quic_send_pkt($c, 2, "\x1c\x00\x00\x00", 0); };
    }
    close $c->{sock};
    $c->{sock} = undef;
}

# ---- Test Suite ----

my $dir = make_test_dir();
my ($crt, $key) = gen_self_signed_cert("$dir/conf", 'localhost',
    name => 'quic',
    san  => 'DNS:localhost,IP:::1,IP:127.0.0.1',
);

# 128 KiB deterministic payload to exercise multi-batch IPv6 UDP_SEGMENT GSO trains (4096 * 32 = 131072 B).
my $big_payload = '';
for my $i (0 .. 4095) {
    $big_payload .= sprintf('%08x-naati-quic-v6-gso-data!', $i);
}
is(length($big_payload), 131072, '128 KiB GSO test fixture size is exact');

my $p_spec = pick_udp_port('::1');
my $p_wild = pick_udp_port('::');
my $p_dual = pick_dual_port('udp');
my $p_rp   = pick_udp_port('::1');
my $p_bad  = pick_udp_port('::1');

my $conf = <<"EOF";
worker_processes 1;
events {}

http {
    access_log off;
    ssl_certificate $crt;
    ssl_certificate_key $key;
    ssl_protocols TLSv1.3;

    server {
        listen [::1]:$p_spec quic;
        location = /info {
            return 200 "\$remote_addr|\$server_addr|\$server_port|\$http3";
        }
        location = /bin {
            return 200 "\$binary_remote_addr";
        }
        location = /big.bin {
            root html;
        }
    }

    server {
        listen [::]:$p_wild quic;
        location = /info {
            return 200 "wild|\$remote_addr|\$server_addr|\$server_port|\$http3";
        }
        location = /big.bin {
            root html;
        }
    }

    server {
        listen [::]:$p_dual quic ipv6only=off;
        location = /info {
            return 200 "dual|\$remote_addr|\$server_addr|\$server_port|\$http3";
        }
        location = /big.bin {
            root html;
        }
    }
}
EOF

my $ctx = start_naati($conf,
    dir   => $dir,
    files => { 'html/big.bin' => $big_payload },
);

# 1. Specific IPv6 QUIC/H3: $remote_addr, $server_addr, $server_port, $http3, 16-byte $binary_remote_addr, 128 KiB GSO
my $c_spec = quic_connect('::1', $p_spec);
my ($st_info, $b_info) = h3_get($c_spec, '/info');
is($st_info, 200, 'IPv6 listen [::1] quic /info returns 200');
is($b_info, "::1|::1|$p_spec|h3", 'IPv6 listen [::1] quic populates remote/server addr, port, http3');

my ($st_bin, $b_bin) = h3_get($c_spec, '/bin');
is($st_bin, 200, 'IPv6 listen [::1] quic /bin returns 200');
is(length($b_bin), 16, 'IPv6 QUIC $binary_remote_addr is 16 bytes');
is(unpack('H*', $b_bin), '00000000000000000000000000000001', 'IPv6 QUIC $binary_remote_addr equals ::1');

my ($st_big, $b_big) = h3_get($c_spec, '/big.bin');
is($st_big, 200, 'IPv6 listen [::1] quic 128 KiB GSO transfer returns 200');
is(length($b_big), length($big_payload), 'IPv6 specific QUIC 128 KiB GSO transfer length exact');
ok($b_big eq $big_payload, 'IPv6 specific QUIC 128 KiB GSO transfer bytes exact');
quic_close($c_spec);

# 2. Wildcard IPv6 QUIC/H3 (IPV6_PKTINFO + combined GSO+PKTINFO)
my $c_wild = quic_connect('::1', $p_wild);
my ($st_wi, $b_wi) = h3_get($c_wild, '/info');
is($st_wi, 200, 'IPv6 wildcard listen [::] quic /info returns 200');
is($b_wi, "wild|::1|::1|$p_wild|h3", 'IPv6 wildcard listen [::] quic preserves ::1 via IPV6_PKTINFO');

my ($st_wb, $b_wb) = h3_get($c_wild, '/big.bin');
is($st_wb, 200, 'IPv6 wildcard listen [::] quic 128 KiB GSO+PKTINFO returns 200');
is(length($b_wb), length($big_payload), 'IPv6 wildcard QUIC 128 KiB GSO+PKTINFO length exact');
ok($b_wb eq $big_payload, 'IPv6 wildcard QUIC 128 KiB GSO+PKTINFO bytes exact');
quic_close($c_wild);

# 3. Dual-stack ipv6only=off QUIC/H3 from both IPv6 (::1) and IPv4 (127.0.0.1) clients
my $c_d6 = quic_connect('::1', $p_dual);
my ($st_d6, $b_d6) = h3_get($c_d6, '/info');
is($st_d6, 200, 'dual-stack listen [::] quic ipv6only=off handles IPv6 client');
is($b_d6, "dual|::1|::1|$p_dual|h3", 'dual-stack QUIC IPv6 client reports ::1');
quic_close($c_d6);

my $c_d4 = quic_connect('127.0.0.1', $p_dual);
my ($st_d4, $b_d4) = h3_get($c_d4, '/info');
is($st_d4, 200, 'dual-stack listen [::] quic ipv6only=off handles IPv4 client');
like($b_d4, qr/^dual\|(?:::ffff:)?127\.0\.0\.1\|(?:::ffff:)?127\.0\.0\.1\|$p_dual\|h3$/,
    'dual-stack QUIC IPv4 client reports 127.0.0.1');
quic_close($c_d4);

my $c_d4_alt = quic_connect('127.0.0.2', $p_dual);
my ($st_d4a, $b_d4a) = h3_get($c_d4_alt, '/info');
is($st_d4a, 200, 'dual-stack QUIC ipv6only=off preserves non-default IPv4 destination 127.0.0.2');
like($b_d4a, qr/^dual\|(?:::ffff:)?127\.0\.0\.\d+\|(?:::ffff:)?127\.0\.0\.2\|$p_dual\|h3$/,
    'dual-stack QUIC IPv4 client on 127.0.0.2 preserves IP_PKTINFO source/dest');
my ($st_d4b, $b_d4b) = h3_get($c_d4_alt, '/big.bin');
is($st_d4b, 200, 'dual-stack QUIC ipv6only=off 128 KiB GSO+IP_PKTINFO on 127.0.0.2 returns 200');
ok($b_d4b eq $big_payload, 'dual-stack QUIC ipv6only=off 128 KiB GSO+IP_PKTINFO bytes exact on 127.0.0.2');
quic_close($c_d4_alt);

my ($clean1, $elog1) = stop_naati($ctx);
ok($clean1, 'primary IPv6 QUIC naati instance exited cleanly');
assert_no_alerts($elog1, 'primary IPv6 QUIC error.log has no alert/emerg/crit or sanitizer errors');

# 4. 2-worker listen [::1]:port quic reuseport + graceful SIGQUIT drain
my $dir_rp = make_test_dir();
my ($crt_rp, $key_rp) = gen_self_signed_cert("$dir_rp/conf", 'localhost',
    name => 'quic-rp',
    san  => 'DNS:localhost,IP:::1',
);
my $conf_rp = <<"EOF";
worker_processes 2;
events {}

http {
    access_log off;
    ssl_certificate $crt_rp;
    ssl_certificate_key $key_rp;
    ssl_protocols TLSv1.3;

    server {
        listen [::1]:$p_rp quic reuseport;
        location = /info {
            return 200 "rp|\$remote_addr|\$server_addr|\$server_port|\$http3";
        }
    }
}
EOF

my $ctx_rp = start_naati($conf_rp, dir => $dir_rp, daemon => 1);
my $c_rp = quic_connect('::1', $p_rp);
my ($st_rp, $b_rp) = h3_get($c_rp, '/info');
is($st_rp, 200, '2-worker IPv6 QUIC reuseport returns 200');
is($b_rp, "rp|::1|::1|$p_rp|h3", '2-worker IPv6 QUIC reuseport populates IPv6 variables');

# Trigger graceful SIGQUIT while connection is active (exercises IPv6 drain_fd migration), then close cleanly.
kill 'QUIT', $ctx_rp->{pid};
sleep 0.15;
quic_close($c_rp);

my ($clean_rp, $elog_rp) = stop_naati($ctx_rp, signal => 'QUIT', timeout => 6.0);
ok($clean_rp, '2-worker IPv6 QUIC reuseport drained and exited cleanly on SIGQUIT');
assert_no_alerts($elog_rp, '2-worker IPv6 QUIC reuseport error.log has no alert/emerg/crit or sanitizer errors');

# 5. Negative -t config rejections
my ($rc_uq, $out_uq) = run_naati_check(<<"EOF");
events {}
http {
    ssl_certificate $crt;
    ssl_certificate_key $key;
    server {
        listen unix:q.sock quic;
        location / { return 200 ok; }
    }
}
EOF
cmp_ok($rc_uq, '!=', 0, 'listen unix:... quic rejected at -t');

my ($rc_v6o, $out_v6o) = run_naati_check(<<"EOF");
events {}
http {
    server {
        listen [::]:$p_bad ipv6only=bogus;
        location / { return 200 ok; }
    }
}
EOF
cmp_ok($rc_v6o, '!=', 0, 'listen [::]:port ipv6only=bogus rejected at -t');

my ($rc_qs, $out_qs) = run_naati_check(<<"EOF");
events {}
http {
    ssl_certificate $crt;
    ssl_certificate_key $key;
    server {
        listen [::1]:$p_bad quic ssl;
        location / { return 200 ok; }
    }
}
EOF
cmp_ok($rc_qs, '!=', 0, 'listen [::1]:port quic ssl rejected at -t');

done_testing();
