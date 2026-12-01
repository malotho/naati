#!/bin/sh
# Self-contained PGO training run for `make pgo` (no Python).
# Exercises H1 hello, H1 pipelined, H1 static + combined access_log, H1 TLS, H2 TLS, and proxy_cache HIT.
set -eu

BIN="$1"
DIR="/tmp/goose-pgo-$$"
PORT_H1=19601
PORT_TLS=19602
PORT_UP=19603
WRK="$(find build -name wrk -type f -executable 2>/dev/null | head -n1 || true)"

cleanup() {
    if [ -f "$DIR/nginx.pid" ]; then
        kill -QUIT "$(cat "$DIR/nginx.pid")" 2>/dev/null || true
        sleep 0.4
        kill "$(cat "$DIR/nginx.pid")" 2>/dev/null || true
    fi
    rm -rf "$DIR"
}
trap cleanup EXIT

mkdir -p "$DIR/html" "$DIR/logs" "$DIR/cache" "$DIR/tmp"
dd if=/dev/zero bs=1024 count=1 2>/dev/null | tr '\0' 'A' > "$DIR/html/1k.html"
dd if=/dev/zero bs=1024 count=64 2>/dev/null | tr '\0' 'B' > "$DIR/html/64k.bin"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$DIR/key.pem" -out "$DIR/cert.pem" -days 1 -nodes -subj "/CN=localhost" 2>/dev/null

cat > "$DIR/nginx.conf" <<EOF
worker_processes 1;
pid $DIR/nginx.pid;
error_log /dev/null crit;
events { worker_connections 2048; }
http {
    default_type text/plain;
    types { text/html html; application/octet-stream bin; }
    sendfile on;
    tcp_nodelay on;
    keepalive_requests 100000;
    proxy_cache_path $DIR/cache levels=1:2 keys_zone=pc:8m max_size=32m inactive=5m;

    server {
        listen 127.0.0.1:$PORT_UP;
        access_log off;
        root $DIR/html;
    }

    server {
        listen 127.0.0.1:$PORT_H1;
        listen 127.0.0.1:$PORT_TLS ssl;
        http2 on;
        ssl_certificate $DIR/cert.pem;
        ssl_certificate_key $DIR/key.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        access_log off;
        root $DIR/html;

        location = /hello { return 200 "hello"; }
        location = /1k.html { access_log $DIR/logs/access.log combined; }
        location /cache/ {
            proxy_pass http://127.0.0.1:$PORT_UP/;
            proxy_cache pc;
            proxy_cache_valid 200 5m;
        }
    }
}
EOF

"$BIN" -p "$DIR" -c "$DIR/nginx.conf"
sleep 0.3

# Warm cache
curl -sf "http://127.0.0.1:$PORT_H1/cache/64k.bin" >/dev/null
curl -sf "http://127.0.0.1:$PORT_H1/cache/64k.bin" >/dev/null

if [ -n "$WRK" ]; then
    "$WRK" -t2 -c32 -d2s "http://127.0.0.1:$PORT_H1/hello" >/dev/null
    if [ -f bench/perf/pipe.lua ]; then
        "$WRK" -t2 -c32 -d2s -s bench/perf/pipe.lua "http://127.0.0.1:$PORT_H1/hello" >/dev/null
    fi
    "$WRK" -t2 -c32 -d2s "http://127.0.0.1:$PORT_H1/1k.html" >/dev/null
    "$WRK" -t2 -c16 -d2s "http://127.0.0.1:$PORT_H1/cache/64k.bin" >/dev/null
else
    for _ in $(seq 1 200); do
        curl -sf "http://127.0.0.1:$PORT_H1/hello" >/dev/null
        curl -sf "http://127.0.0.1:$PORT_H1/1k.html" >/dev/null
    done
fi

if command -v h2load >/dev/null 2>&1; then
    h2load --h1 -t2 -c32 -D2 "https://127.0.0.1:$PORT_TLS/hello" >/dev/null 2>&1 || true
    h2load -t2 -c16 -m32 -D2 "https://127.0.0.1:$PORT_TLS/hello" >/dev/null 2>&1 || true
    h2load -t2 -c16 -m32 -D2 "https://127.0.0.1:$PORT_TLS/1k.html" >/dev/null 2>&1 || true
fi

# Graceful quit so instrumented worker flushes profile counters cleanly
PID="$(cat "$DIR/nginx.pid")"
kill -QUIT "$PID"
i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 30 ]; do
    sleep 0.1
    i=$((i + 1))
done
