---
title: Logging & Monitoring
description: "Configure JSON access logs, UDP syslog shipping, stub_status metrics, and logrotate with SIGUSR1 reopening."
weight: 3
---

## JSON Access Logs

```nginx
log_format json_combined escape=json
  '{"time":"$time_iso8601",'
  '"remote_addr":"$remote_addr",'
  '"method":"$request_method",'
  '"uri":"$request_uri",'
  '"status":$status,'
  '"bytes_sent":$body_bytes_sent,'
  '"request_time":$request_time,'
  '"upstream_addr":"$upstream_addr",'
  '"upstream_status":"$upstream_status",'
  '"upstream_response_time":"$upstream_response_time",'
  '"cache_status":"$upstream_cache_status"}';

access_log /var/log/naati/access.log json_combined buffer=32k flush=5s;
```

## Syslog Shipping

Ship access and error logs to a UDP syslog receiver (`server=unix:` is not yet supported):

```nginx
error_log  syslog:server=127.0.0.1:514,facility=local7,tag=naati notice;
access_log syslog:server=127.0.0.1:514,facility=local7,tag=naati json_combined;
```

## Connection Metrics (`stub_status`)

Expose live active, reading, writing, and waiting connection metrics on localhost for Prometheus exporters or health scripts:

```nginx
server {
    listen 127.0.0.1:8089;

    location = /stub_status {
        stub_status;
        allow 127.0.0.1;
        deny all;
    }
}
```

## Log Rotation

The `naati` package installs `/etc/logrotate.d/naati`, which rotates `/var/log/naati/*.log` daily under `su naati naati` and sends `SIGUSR1` to `/run/naati.pid` (falling back to `/usr/sbin/naati -s reopen`) so workers seamlessly reopen log file descriptors without restarting. When `naati-nginx-compat` is installed, it installs `/etc/logrotate.d/nginx` to rotate `/var/log/nginx/*.log` (signaling `/run/nginx.pid` or `/usr/sbin/nginx -s reopen`) if absent, and repairs leftover disabled `invoke-rc.d nginx rotate` postrotate hooks on Ubuntu/Debian.
