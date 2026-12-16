#!/bin/bash
# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# Differential `nginx -t` test: each case is a config; our verdict, messages and exit code must equal
# the like-for-like reference (build/ref-min, same module set). Paths are normalised to the case dir.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd); cd "$ROOT"
REF=${REF:-build/ref-min/sbin/nginx}; OURS=build/sbin/nginx
W=build/test/conf; rm -rf "$ROOT/build/test/conf"; mkdir -p $W
fail=0; n=0
case_() { # name, main config text, [extra files as name=content ...]
  local name=$1 text=$2; shift 2
  local d=$W/$name; mkdir -p $d/conf $d/logs; printf "%b" "$text" > $d/conf/nginx.conf
  for f in "$@"; do mkdir -p "$(dirname "$d/conf/${f%%=*}")"; printf "%b" "${f#*=}" > "$d/conf/${f%%=*}"; done
  local a b; a=$($REF -p $d/ -t 2>&1; echo "rc=$?"); b=$($OURS -p $d/ -t 2>&1; echo "rc=$?")
  n=$((n+1))
  if [ "$a" == "$b" ]; then echo "PASS $name"; else echo "FAIL $name"; diff <(echo "$a") <(echo "$b") | head -6; fail=1; fi
}
E='events {}\n'
case_ ok "${E}http { server { listen 18999; } }\n"
case_ empty ""
case_ noevents "worker_processes 1;\n"
case_ unknown "${E}foo bar;\n"
case_ notallowed "${E}listen 80;\n"
case_ args_many "${E}worker_processes 1 2;\n"
case_ args_none "${E}worker_processes;\n"
case_ flag_args "${E}daemon on off;\n"
case_ eof_block "${E}http {\n"
case_ eof_stmt "${E}worker_processes 1"
case_ extra_close "}\n"
case_ extra_close2 "${E}http { }\n}\n"
case_ semi_alone "${E};\n"
case_ brace_alone "${E}{\n"
case_ not_terminated "${E}http;\n"
case_ no_open "${E}worker_processes 1 {\n"
case_ close_in_stmt "${E}http { server_tokens off }\n"
case_ quotes "${E}http { server { listen 18999; server_name \"a b\" 'c;d'; } }\n"
case_ quote_unterminated "${E}http { server_name \"abc; }\n"
case_ quote_then_char "${E}http { server_name \"a\"b; }\n"
case_ quote_paren "${E}http { server_name \"a\"); }\n"
case_ escapes "${E}http { server { listen 18999; server_name a\\\;b \\\\\"x; } }\n"
case_ vars "${E}http { log_format f '\$remote_addr \${host}x'; }\n"
case_ comment "${E}# comment ;{}\nhttp { # x\n server { listen 18999; } }\n"
case_ comment_in_word "${E}http { server_name a#b; }\n"
case_ include_ok "${E}include extra.conf;\n" "extra.conf=worker_rlimit_nofile 100;\n"
case_ include_missing "${E}include missing.conf;\n"
case_ include_glob_none "${E}include nothere/*.conf;\n"
case_ include_glob "${E}http { include sites/*.conf; }\n" "sites/a.conf=server { listen 18998; }\n" "sites/b.conf=server { listen 18997; }\n"
case_ include_err_line "${E}include bad.conf;\n" "bad.conf=\n\nfoo;\n"
case_ include_unbalanced "${E}http { include half.conf; }\n" "half.conf=server {\n"
case_ include_extra_close "${E}http { include close.conf;\n" "close.conf=}\n"
case_ http_in_http "${E}http { http { } }\n"
case_ events_dup_events "${E}${E}"
case_ location_outside "${E}http { location / { } }\n"
case_ location_args "${E}http { server { location { } } }\n"
case_ server_in_location "${E}http { server { location / { server { } } } }\n"
case_ types_block "${E}http { types { text/html html htm; image/png png; } }\n"
case_ types_nested_block "${E}http { types { text/html { } } }\n"
case_ long_param "${E}worker_processes $(head -c 5000 /dev/zero | tr '\0' a);\n"
case_ long_quoted "${E}http { server_name \"$(head -c 5000 /dev/zero | tr '\0' a)\"; }\n"
case_ crlf "events {}\r\nhttp {\r\n server { listen 18999; }\r\n}\r\n"
case_ tabs "events\t{}\nhttp\t{\tserver\t{\tlisten\t18999;\t}\t}\n"
case_ flag_bad "${E}http { sendfile maybe; }\n"
case_ flag_case "${E}http { sendfile ON; }\n"
case_ flag_dup "${E}http { sendfile on; sendfile off; }\n"
case_ flag_dup_levels "${E}http { sendfile on; server { sendfile off; listen 18999; } }\n"
case_ num_bad "${E}http { keepalive_requests 10x; }\n"
case_ num_dup "${E}http { keepalive_requests 1; keepalive_requests 2; }\n"
case_ size_ok "${E}http { client_max_body_size 10m; }\n"
case_ size_bad "${E}http { client_max_body_size 10g; }\n"
case_ off_ok "${E}http { client_max_body_size 1G; }\n"
case_ msec_ok "${E}http { send_timeout 1h 30m 10s; }\n"
case_ msec_bad "${E}http { send_timeout 10s 5m; }\n"
case_ msec_ms "${E}http { send_timeout 500ms; }\n"
case_ msec_units "${E}http { send_timeout 1y; }\n"
case_ bufs_bad "${E}http { large_client_header_buffers 0 8k; }\n"
case_ bufs_bad2 "${E}http { large_client_header_buffers 4 8x; }\n"
case_ str_dup "${E}http { default_type a/b; default_type c/d; }\n"
case_ load_module_ctx "${E}http { load_module modules/foo.so; }\n"
case_ load_module_args "load_module;\n${E}"
case_ load_module_args2 "load_module a.so b.so;\n${E}"
case_ load_module_block "load_module modules/foo.so {}\n${E}"
case_ load_module_map "${E}http { map \$uri \$x { load_module ok; } server { listen 18999; } }\n"
# load_module is statically unsupported in naati and must fail closed at -t, -g, and include
for lm_case in top include cmdline; do
  d=$W/load_module_$lm_case; mkdir -p $d/conf $d/logs
  case $lm_case in
    top)
      printf "load_module modules/ngx_http_foo_module.so;\nevents {}\n" > $d/conf/nginx.conf
      out=$($OURS -p $d/ -t 2>&1); rc=$?; exp="nginx: [emerg] \"load_module\" is not supported on this platform in ${d}/conf/nginx.conf:1"
      ;;
    include)
      printf "include mod.conf;\nevents {}\n" > $d/conf/nginx.conf
      printf "load_module modules/ngx_http_foo_module.so;\n" > $d/conf/mod.conf
      out=$($OURS -p $d/ -t 2>&1); rc=$?; exp="nginx: [emerg] \"load_module\" is not supported on this platform in ${d}/conf/mod.conf:1"
      ;;
    cmdline)
      printf "events {}\n" > $d/conf/nginx.conf
      out=$($OURS -p $d/ -g "load_module modules/ngx_http_foo_module.so;" -t 2>&1); rc=$?; exp="nginx: [emerg] \"load_module\" is not supported on this platform in command line"
      ;;
  esac
  n=$((n+1))
  if [ "$rc" -eq 1 ] && printf "%s\n" "$out" | grep -Fq -- "$exp"; then echo "PASS load_module_$lm_case"; else echo "FAIL load_module_$lm_case (rc=$rc)"; echo "$out"; fail=1; fi
done
# -T: dump must be byte-identical
d=$W/dump; mkdir -p $d/conf/sites $d/logs; printf "events {}\nhttp {\n    include sites/*.conf;\n}\n" > $d/conf/nginx.conf; printf "server { listen 127.0.0.1:18555; }" > $d/conf/sites/a.conf
if [ "$($REF -p $d/ -T 2>&1)" == "$($OURS -p $d/ -T 2>&1)" ]; then echo "PASS dump -T"; else echo "FAIL dump -T"; fail=1; fi
echo "conf cases: $n"
exit $fail
