#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Prefixes under build/bench for one.sh/abn.sh (ref-*, ours-*) and cg.sh (cg-*). Run once before measuring.
# Each prefix gets nginx.conf.in (port 18080, upstream 18081: replaced per run by a free port) and www.
# Workloads: static (bench/conf/static-realistic.conf), tuned (bench/conf/static-tuned.conf), many (the
# realistic config + realip from X-Real-IP, 4096 distinct 1 KB files with distinct mtimes), hello, proxy, up,
# h2static and h2proxy (the static and proxy configs with "http2 on;" for h2c with prior knowledge), cache
# (bench/perf/cache.conf: proxy_cache hits of 1k.html and a 100 KB file; abn.sh workloads cache1k, cache100k).
SD=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$SD/../.." && pwd); B=$ROOT/build/bench
mkdir -p $B
W=$B/www-many; rm -rf $W; cp -r $ROOT/bench/www $W
head -c 102400 /dev/zero | tr "\0" x > $B/100k.html   # the 100 KB cache-hit body
base=1700000000
for i in $(seq 0 4095); do
  case $((i % 6)) in 0) f=docs/f$i.html;; 1) f=blog/f$i.html;; 2) f=shop/f$i.html;; 3) f=static/f$i.js;; 4) f=img/f$i.png;; 5) f=d$((i % 64))/f$i.html;; esac
  mkdir -p $W/$(dirname $f); cp $ROOT/bench/www/1k.html $W/$f; touch -d @$((base + i * 37)) $W/$f
done
for wl in static tuned many hello proxy up h2static h2proxy cache; do
  case $wl in static|many|h2static) c=$ROOT/bench/conf/static-realistic.conf;; h2proxy) c=$SD/proxy.conf;; cache) c=$SD/cache.conf;; tuned) c=$ROOT/bench/conf/static-tuned.conf;;
    hello) c=$ROOT/bench/conf/hello.conf;; proxy) c=$SD/proxy.conf;; up) c=$SD/upstream.conf;; esac
  for s in ref ours cg; do
    [ $s = cg ] && [ $wl = up ] && continue
    d=$B/$s-$wl; mkdir -p $d/logs; rm -rf $d/www
    if [ $wl = many ]; then ln -s $W $d/www; else cp -r $ROOT/bench/www $d/; fi
    [ $wl = cache ] && { cp $B/100k.html $d/www/; rm -rf $d/cache; }
    case $wl in
      many) sed 's/^http {/http {\n    set_real_ip_from 127.0.0.1;\n    real_ip_header X-Real-IP;/' $c;;
      h2static|h2proxy) sed 's/^\( *\)listen \(127.0.0.1:18080;\)/\1listen \2\n\1http2 on;/' $c;;
      *) cat $c;;
    esac > $d/nginx.conf.in
    # callgrind prefixes: one process
    [ $s = cg ] && sed -i 's/^daemon off;/daemon off;\nmaster_process off;/' $d/nginx.conf.in
  done
done
