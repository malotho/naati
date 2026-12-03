---
title: Variables Index
description: "Built-in HTTP (97) and Stream (59) variables plus dynamic prefix families supported by naati."
weight: 3
---

Complete index of built-in variables in **naati**: **97 HTTP variables**, **59 Stream variables**, plus dynamic prefix families and user-defined variables (`set`, `map`, `geo`, `auth_request_set`, regex captures).

## Dynamic Variable Families

| Prefix | Scope | Description |
|---|---|---|
| `$http_<name>` | HTTP | Incoming request header (lowercased, `-` replaced with `_`) |
| `$arg_<name>` | HTTP | Query string argument `<name>` |
| `$cookie_<name>` | HTTP | Incoming request cookie `<name>` |
| `$sent_http_<name>` | HTTP | Outgoing response header `<name>` |
| `$sent_trailer_<name>` | HTTP | Outgoing HTTP response trailer `<name>` |
| `$upstream_http_<name>` | HTTP | Response header received from the upstream server |
| `$upstream_trailer_<name>` | HTTP | Trailer received from the upstream server (HTTP/1.1 chunked or HTTP/2/gRPC) |
| `$upstream_cookie_<name>` | HTTP | `Set-Cookie` cookie received from the upstream server |
| `$proxy_protocol_tlv_<name>` | HTTP & Stream | PROXY protocol v2 TLV attribute |

## HTTP Built-In Variables (97)

| Variable | Variable | Variable |
|---|---|---|
| `$args` | `$binary_remote_addr` | `$body_bytes_sent` |
| `$bytes_sent` | `$connection` | `$connection_requests` |
| `$connection_time` | `$content_length` | `$content_type` |
| `$document_root` | `$document_uri` | `$fastcgi_path_info` |
| `$fastcgi_script_name` | `$host` | `$hostname` |
| `$http2` | `$http3` | `$https` |
| `$is_args` | `$is_request_port` | `$limit_rate` |
| `$msec` | `$nginx_version` | `$pid` |
| `$pipe` | `$proxy_add_x_forwarded_for` | `$proxy_host` |
| `$proxy_port` | `$proxy_protocol_addr` | `$proxy_protocol_port` |
| `$proxy_protocol_server_addr` | `$proxy_protocol_server_port` | `$query_string` |
| `$realpath_root` | `$remote_addr` | `$remote_port` |
| `$remote_user` | `$request` | `$request_body` |
| `$request_body_file` | `$request_completion` | `$request_filename` |
| `$request_id` | `$request_length` | `$request_method` |
| `$request_port` | `$request_time` | `$request_uri` |
| `$scheme` | `$server_addr` | `$server_name` |
| `$server_port` | `$server_protocol` | `$ssl_alpn_protocol` |
| `$ssl_cipher` | `$ssl_ciphers` | `$ssl_client_cert` |
| `$ssl_client_escaped_cert` | `$ssl_client_fingerprint` | `$ssl_client_i_dn` |
| `$ssl_client_i_dn_legacy` | `$ssl_client_raw_cert` | `$ssl_client_s_dn` |
| `$ssl_client_s_dn_legacy` | `$ssl_client_serial` | `$ssl_client_sigalg` |
| `$ssl_client_v_end` | `$ssl_client_v_remain` | `$ssl_client_v_start` |
| `$ssl_client_verify` | `$ssl_curve` | `$ssl_curves` |
| `$ssl_early_data` | `$ssl_protocol` | `$ssl_server_name` |
| `$ssl_session_id` | `$ssl_session_reused` | `$ssl_sigalg` |
| `$status` | `$tcpinfo_rcv_space` | `$tcpinfo_rtt` |
| `$tcpinfo_rttvar` | `$tcpinfo_snd_cwnd` | `$time_iso8601` |
| `$time_local` | `$upstream_addr` | `$upstream_bytes_received` |
| `$upstream_bytes_sent` | `$upstream_cache_etag` | `$upstream_cache_last_modified` |
| `$upstream_cache_status` | `$upstream_connect_time` | `$upstream_header_time` |
| `$upstream_response_length` | `$upstream_response_time` | `$upstream_status` |
| `$uri` |  |  |

## Stream Built-In Variables (59)

| Variable | Variable | Variable |
|---|---|---|
| `$binary_remote_addr` | `$bytes_received` | `$bytes_sent` |
| `$connection` | `$hostname` | `$limit_conn_status` |
| `$msec` | `$nginx_version` | `$pid` |
| `$protocol` | `$proxy_protocol_addr` | `$proxy_protocol_port` |
| `$proxy_protocol_server_addr` | `$proxy_protocol_server_port` | `$realip_remote_addr` |
| `$realip_remote_port` | `$remote_addr` | `$remote_port` |
| `$server_addr` | `$server_name` | `$server_port` |
| `$session_time` | `$ssl_alpn_protocol` | `$ssl_cipher` |
| `$ssl_ciphers` | `$ssl_client_cert` | `$ssl_client_escaped_cert` |
| `$ssl_client_fingerprint` | `$ssl_client_i_dn` | `$ssl_client_i_dn_legacy` |
| `$ssl_client_raw_cert` | `$ssl_client_s_dn` | `$ssl_client_s_dn_legacy` |
| `$ssl_client_serial` | `$ssl_client_sigalg` | `$ssl_client_v_end` |
| `$ssl_client_v_remain` | `$ssl_client_v_start` | `$ssl_client_verify` |
| `$ssl_curve` | `$ssl_curves` | `$ssl_early_data` |
| `$ssl_preread_alpn_protocols` | `$ssl_preread_protocol` | `$ssl_preread_server_name` |
| `$ssl_protocol` | `$ssl_server_name` | `$ssl_session_id` |
| `$ssl_session_reused` | `$ssl_sigalg` | `$status` |
| `$time_iso8601` | `$time_local` | `$upstream_addr` |
| `$upstream_bytes_received` | `$upstream_bytes_sent` | `$upstream_connect_time` |
| `$upstream_first_byte_time` | `$upstream_session_time` |  |
