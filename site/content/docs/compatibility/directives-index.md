---
title: Directives Index
weight: 2
---

Complete index of **719 configuration directives** built into **naati**, generated directly from the configuration schema (`src/conf/schema_table.goose`).

Use the **Search** bar above (`Ctrl+K` / `⌘K`) to instantly check whether any NGINX directive is supported and which contexts accept it.

## Core & Events

### `conf_module`

| Directive | Contexts | Form |
|---|---|---|
| `include` | any | directive |

### `core_module`

| Directive | Contexts | Form |
|---|---|---|
| `daemon` | main | directive |
| `debug_points` | main | directive |
| `env` | main | directive |
| `lock_file` | main | directive |
| `master_process` | main | directive |
| `pid` | main | directive |
| `timer_resolution` | main | directive |
| `user` | main | directive |
| `worker_cpu_affinity` | main | directive |
| `worker_priority` | main | directive |
| `worker_processes` | main | directive |
| `worker_rlimit_core` | main | directive |
| `worker_rlimit_nofile` | main | directive |
| `worker_shutdown_timeout` | main | directive |
| `working_directory` | main | directive |

### `epoll_module`

| Directive | Contexts | Form |
|---|---|---|
| `epoll_events` | events | directive |
| `worker_aio_requests` | events | directive |

### `errlog_module`

| Directive | Contexts | Form |
|---|---|---|
| `error_log` | main | directive |

### `event_core_module`

| Directive | Contexts | Form |
|---|---|---|
| `accept_mutex` | events | directive |
| `accept_mutex_delay` | events | directive |
| `debug_connection` | events | directive |
| `multi_accept` | events | directive |
| `use` | events | directive |
| `worker_connections` | events | directive |

### `events_module`

| Directive | Contexts | Form |
|---|---|---|
| `events` | main | block |

### `http_module`

| Directive | Contexts | Form |
|---|---|---|
| `http` | main | block |

### `iocp_module`

| Directive | Contexts | Form |
|---|---|---|
| `acceptex_read` | events | directive |
| `iocp_threads` | events | directive |
| `post_acceptex` | events | directive |

### `mail_module`

| Directive | Contexts | Form |
|---|---|---|
| `mail` | main | block |

### `openssl_cache_module`

| Directive | Contexts | Form |
|---|---|---|
| `ssl_object_cache_inheritable` | main | directive |

### `openssl_module`

| Directive | Contexts | Form |
|---|---|---|
| `ssl_engine` | main | directive |

### `regex_module`

| Directive | Contexts | Form |
|---|---|---|
| `pcre_jit` | main | directive |

### `stream_module`

| Directive | Contexts | Form |
|---|---|---|
| `stream` | main | block |

## HTTP Modules

### `http_access_module`

| Directive | Contexts | Form |
|---|---|---|
| `allow` | http, server, location, limit_except | directive |
| `deny` | http, server, location, limit_except | directive |

### `http_addition_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `add_after_body` | http, server, location | directive |
| `add_before_body` | http, server, location | directive |
| `addition_types` | http, server, location | directive |

### `http_auth_basic_module`

| Directive | Contexts | Form |
|---|---|---|
| `auth_basic` | http, server, location, limit_except | directive |
| `auth_basic_user_file` | http, server, location, limit_except | directive |

### `http_auth_request_module`

| Directive | Contexts | Form |
|---|---|---|
| `auth_request` | http, server, location | directive |
| `auth_request_set` | http, server, location | directive |

### `http_autoindex_module`

| Directive | Contexts | Form |
|---|---|---|
| `autoindex` | http, server, location | directive |
| `autoindex_exact_size` | http, server, location | directive |
| `autoindex_format` | http, server, location | directive |
| `autoindex_localtime` | http, server, location | directive |

### `http_brotli_static_module`

| Directive | Contexts | Form |
|---|---|---|
| `brotli_static` | http, server, location | directive |

### `http_browser_module`

| Directive | Contexts | Form |
|---|---|---|
| `ancient_browser` | http, server, location | directive |
| `ancient_browser_value` | http, server, location | directive |
| `modern_browser` | http, server, location | directive |
| `modern_browser_value` | http, server, location | directive |

### `http_charset_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `charset` | http, server, location, if in loc | directive |
| `charset_map` | http | block |
| `charset_types` | http, server, location | directive |
| `override_charset` | http, server, location, if in loc | directive |
| `source_charset` | http, server, location, if in loc | directive |

### `http_copy_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `output_buffers` | http, server, location | directive |

### `http_core_module`

| Directive | Contexts | Form |
|---|---|---|
| `absolute_redirect` | http, server, location | directive |
| `aio` | http, server, location | directive |
| `aio_write` | http, server, location | directive |
| `alias` | location | directive |
| `auth_delay` | http, server, location | directive |
| `chunked_transfer_encoding` | http, server, location | directive |
| `client_body_buffer_size` | http, server, location | directive |
| `client_body_in_file_only` | http, server, location | directive |
| `client_body_in_single_buffer` | http, server, location | directive |
| `client_body_temp_path` | http, server, location | directive |
| `client_body_timeout` | http, server, location | directive |
| `client_header_buffer_size` | http, server | directive |
| `client_header_timeout` | http, server | directive |
| `client_max_body_size` | http, server, location | directive |
| `connection_pool_size` | http, server | directive |
| `default_type` | http, server, location | directive |
| `directio` | http, server, location | directive |
| `directio_alignment` | http, server, location | directive |
| `disable_symlinks` | http, server, location | directive |
| `early_hints` | http, server, location | directive |
| `error_log` | http, server, location | directive |
| `error_page` | http, server, location, if in loc | directive |
| `etag` | http, server, location | directive |
| `gzip_disable` | http, server, location | directive |
| `gzip_http_version` | http, server, location | directive |
| `gzip_proxied` | http, server, location | directive |
| `gzip_vary` | http, server, location | directive |
| `if_modified_since` | http, server, location | directive |
| `ignore_invalid_headers` | http, server | directive |
| `internal` | location | directive |
| `keepalive_disable` | http, server, location | directive |
| `keepalive_min_timeout` | http, server, location | directive |
| `keepalive_requests` | http, server, location | directive |
| `keepalive_time` | http, server, location | directive |
| `keepalive_timeout` | http, server, location | directive |
| `large_client_header_buffers` | http, server | directive |
| `limit_except` | location | block |
| `limit_rate` | http, server, location, if in loc | directive |
| `limit_rate_after` | http, server, location, if in loc | directive |
| `lingering_close` | http, server, location | directive |
| `lingering_time` | http, server, location | directive |
| `lingering_timeout` | http, server, location | directive |
| `listen` | server | directive |
| `location` | server, location | block |
| `log_not_found` | http, server, location | directive |
| `log_subrequest` | http, server, location | directive |
| `max_headers` | http, server | directive |
| `max_ranges` | http, server, location | directive |
| `merge_slashes` | http, server | directive |
| `msie_padding` | http, server, location | directive |
| `msie_refresh` | http, server, location | directive |
| `open_file_cache` | http, server, location | directive |
| `open_file_cache_errors` | http, server, location | directive |
| `open_file_cache_events` | http, server, location | directive |
| `open_file_cache_min_uses` | http, server, location | directive |
| `open_file_cache_valid` | http, server, location | directive |
| `port_in_redirect` | http, server, location | directive |
| `post_action` | http, server, location, if in loc | directive |
| `postpone_output` | http, server, location | directive |
| `read_ahead` | http, server, location | directive |
| `recursive_error_pages` | http, server, location | directive |
| `request_pool_size` | http, server | directive |
| `reset_timedout_connection` | http, server, location | directive |
| `resolver` | http, server, location | directive |
| `resolver_timeout` | http, server, location | directive |
| `root` | http, server, location, if in loc | directive |
| `satisfy` | http, server, location | directive |
| `send_lowat` | http, server, location | directive |
| `send_timeout` | http, server, location | directive |
| `sendfile` | http, server, location, if in loc | directive |
| `sendfile_max_chunk` | http, server, location | directive |
| `server` | http | block |
| `server_name` | server | directive |
| `server_name_in_redirect` | http, server, location | directive |
| `server_names_hash_bucket_size` | http | directive |
| `server_names_hash_max_size` | http | directive |
| `server_tokens` | http, server, location | directive |
| `subrequest_output_buffer_size` | http, server, location | directive |
| `tcp_nodelay` | http, server, location | directive |
| `tcp_nopush` | http, server, location | directive |
| `types` | http, server, location | block |
| `types_hash_bucket_size` | http, server, location | directive |
| `types_hash_max_size` | http, server, location | directive |
| `underscores_in_headers` | http, server | directive |
| `variables_hash_bucket_size` | http | directive |
| `variables_hash_max_size` | http | directive |

### `http_dav_module`

| Directive | Contexts | Form |
|---|---|---|
| `create_full_put_path` | http, server, location | directive |
| `dav_access` | http, server, location | directive |
| `dav_methods` | http, server, location | directive |
| `min_delete_depth` | http, server, location | directive |

### `http_empty_gif_module`

| Directive | Contexts | Form |
|---|---|---|
| `empty_gif` | location | directive |

### `http_fastcgi_module`

| Directive | Contexts | Form |
|---|---|---|
| `fastcgi_bind` | http, server, location | directive |
| `fastcgi_buffer_size` | http, server, location | directive |
| `fastcgi_buffering` | http, server, location | directive |
| `fastcgi_buffers` | http, server, location | directive |
| `fastcgi_busy_buffers_size` | http, server, location | directive |
| `fastcgi_cache` | http, server, location | directive |
| `fastcgi_cache_background_update` | http, server, location | directive |
| `fastcgi_cache_bypass` | http, server, location | directive |
| `fastcgi_cache_key` | http, server, location | directive |
| `fastcgi_cache_lock` | http, server, location | directive |
| `fastcgi_cache_lock_age` | http, server, location | directive |
| `fastcgi_cache_lock_timeout` | http, server, location | directive |
| `fastcgi_cache_max_range_offset` | http, server, location | directive |
| `fastcgi_cache_methods` | http, server, location | directive |
| `fastcgi_cache_min_uses` | http, server, location | directive |
| `fastcgi_cache_path` | http | directive |
| `fastcgi_cache_revalidate` | http, server, location | directive |
| `fastcgi_cache_use_stale` | http, server, location | directive |
| `fastcgi_cache_valid` | http, server, location | directive |
| `fastcgi_catch_stderr` | http, server, location | directive |
| `fastcgi_connect_timeout` | http, server, location | directive |
| `fastcgi_force_ranges` | http, server, location | directive |
| `fastcgi_hide_header` | http, server, location | directive |
| `fastcgi_ignore_client_abort` | http, server, location | directive |
| `fastcgi_ignore_headers` | http, server, location | directive |
| `fastcgi_index` | http, server, location | directive |
| `fastcgi_intercept_errors` | http, server, location | directive |
| `fastcgi_keep_conn` | http, server, location | directive |
| `fastcgi_limit_rate` | http, server, location | directive |
| `fastcgi_max_temp_file_size` | http, server, location | directive |
| `fastcgi_next_upstream` | http, server, location | directive |
| `fastcgi_next_upstream_timeout` | http, server, location | directive |
| `fastcgi_next_upstream_tries` | http, server, location | directive |
| `fastcgi_no_cache` | http, server, location | directive |
| `fastcgi_param` | http, server, location | directive |
| `fastcgi_pass` | location, if in loc | directive |
| `fastcgi_pass_header` | http, server, location | directive |
| `fastcgi_pass_request_body` | http, server, location | directive |
| `fastcgi_pass_request_headers` | http, server, location | directive |
| `fastcgi_read_timeout` | http, server, location | directive |
| `fastcgi_request_buffering` | http, server, location | directive |
| `fastcgi_send_lowat` | http, server, location | directive |
| `fastcgi_send_timeout` | http, server, location | directive |
| `fastcgi_socket_keepalive` | http, server, location | directive |
| `fastcgi_split_path_info` | http, server, location | directive |
| `fastcgi_store` | http, server, location | directive |
| `fastcgi_store_access` | http, server, location | directive |
| `fastcgi_temp_file_write_size` | http, server, location | directive |
| `fastcgi_temp_path` | http, server, location | directive |

### `http_flv_module`

| Directive | Contexts | Form |
|---|---|---|
| `flv` | location | directive |

### `http_geo_module`

| Directive | Contexts | Form |
|---|---|---|
| `geo` | http | block |

### `http_grpc_module`

| Directive | Contexts | Form |
|---|---|---|
| `grpc_bind` | http, server, location | directive |
| `grpc_buffer_size` | http, server, location | directive |
| `grpc_connect_timeout` | http, server, location | directive |
| `grpc_hide_header` | http, server, location | directive |
| `grpc_ignore_headers` | http, server, location | directive |
| `grpc_intercept_errors` | http, server, location | directive |
| `grpc_next_upstream` | http, server, location | directive |
| `grpc_next_upstream_timeout` | http, server, location | directive |
| `grpc_next_upstream_tries` | http, server, location | directive |
| `grpc_pass` | location, if in loc | directive |
| `grpc_pass_header` | http, server, location | directive |
| `grpc_read_timeout` | http, server, location | directive |
| `grpc_send_timeout` | http, server, location | directive |
| `grpc_set_header` | http, server, location | directive |
| `grpc_socket_keepalive` | http, server, location | directive |
| `grpc_ssl_certificate` | http, server, location | directive |
| `grpc_ssl_certificate_cache` | http, server, location | directive |
| `grpc_ssl_certificate_key` | http, server, location | directive |
| `grpc_ssl_ciphers` | http, server, location | directive |
| `grpc_ssl_conf_command` | http, server, location | directive |
| `grpc_ssl_crl` | http, server, location | directive |
| `grpc_ssl_name` | http, server, location | directive |
| `grpc_ssl_password_file` | http, server, location | directive |
| `grpc_ssl_protocols` | http, server, location | directive |
| `grpc_ssl_server_name` | http, server, location | directive |
| `grpc_ssl_session_reuse` | http, server, location | directive |
| `grpc_ssl_trusted_certificate` | http, server, location | directive |
| `grpc_ssl_verify` | http, server, location | directive |
| `grpc_ssl_verify_depth` | http, server, location | directive |

### `http_gunzip_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `gunzip` | http, server, location | directive |
| `gunzip_buffers` | http, server, location | directive |

### `http_gzip_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `gzip` | http, server, location, if in loc | directive |
| `gzip_buffers` | http, server, location | directive |
| `gzip_comp_level` | http, server, location | directive |
| `gzip_hash` | http, server, location | directive |
| `gzip_min_length` | http, server, location | directive |
| `gzip_no_buffer` | http, server, location | directive |
| `gzip_types` | http, server, location | directive |
| `gzip_window` | http, server, location | directive |
| `postpone_gzipping` | http, server, location | directive |

### `http_gzip_static_module`

| Directive | Contexts | Form |
|---|---|---|
| `gzip_static` | http, server, location | directive |

### `http_headers_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `add_header` | http, server, location, if in loc | directive |
| `add_header_inherit` | http, server, location, if in loc | directive |
| `add_trailer` | http, server, location, if in loc | directive |
| `add_trailer_inherit` | http, server, location, if in loc | directive |
| `expires` | http, server, location, if in loc | directive |

### `http_index_module`

| Directive | Contexts | Form |
|---|---|---|
| `index` | http, server, location | directive |

### `http_limit_conn_module`

| Directive | Contexts | Form |
|---|---|---|
| `limit_conn` | http, server, location | directive |
| `limit_conn_dry_run` | http, server, location | directive |
| `limit_conn_log_level` | http, server, location | directive |
| `limit_conn_status` | http, server, location | directive |
| `limit_conn_zone` | http | directive |

### `http_limit_req_module`

| Directive | Contexts | Form |
|---|---|---|
| `limit_req` | http, server, location | directive |
| `limit_req_dry_run` | http, server, location | directive |
| `limit_req_log_level` | http, server, location | directive |
| `limit_req_status` | http, server, location | directive |
| `limit_req_zone` | http | directive |

### `http_log_module`

| Directive | Contexts | Form |
|---|---|---|
| `access_log` | http, server, location, if in loc, limit_except | directive |
| `log_format` | http | directive |
| `open_log_file_cache` | http, server, location | directive |

### `http_map_module`

| Directive | Contexts | Form |
|---|---|---|
| `map` | http | block |
| `map_hash_bucket_size` | http | directive |
| `map_hash_max_size` | http | directive |

### `http_memcached_module`

| Directive | Contexts | Form |
|---|---|---|
| `memcached_bind` | http, server, location | directive |
| `memcached_buffer_size` | http, server, location | directive |
| `memcached_connect_timeout` | http, server, location | directive |
| `memcached_gzip_flag` | http, server, location | directive |
| `memcached_next_upstream` | http, server, location | directive |
| `memcached_next_upstream_timeout` | http, server, location | directive |
| `memcached_next_upstream_tries` | http, server, location | directive |
| `memcached_pass` | location, if in loc | directive |
| `memcached_read_timeout` | http, server, location | directive |
| `memcached_send_timeout` | http, server, location | directive |
| `memcached_socket_keepalive` | http, server, location | directive |

### `http_mirror_module`

| Directive | Contexts | Form |
|---|---|---|
| `mirror` | http, server, location | directive |
| `mirror_request_body` | http, server, location | directive |

### `http_mp4_module`

| Directive | Contexts | Form |
|---|---|---|
| `mp4` | location | directive |
| `mp4_buffer_size` | http, server, location | directive |
| `mp4_max_buffer_size` | http, server, location | directive |
| `mp4_start_key_frame` | http, server, location | directive |

### `http_proxy_module`

| Directive | Contexts | Form |
|---|---|---|
| `proxy_bind` | http, server, location | directive |
| `proxy_buffer_size` | http, server, location | directive |
| `proxy_buffering` | http, server, location | directive |
| `proxy_buffers` | http, server, location | directive |
| `proxy_busy_buffers_size` | http, server, location | directive |
| `proxy_cache` | http, server, location | directive |
| `proxy_cache_background_update` | http, server, location | directive |
| `proxy_cache_bypass` | http, server, location | directive |
| `proxy_cache_convert_head` | http, server, location | directive |
| `proxy_cache_key` | http, server, location | directive |
| `proxy_cache_lock` | http, server, location | directive |
| `proxy_cache_lock_age` | http, server, location | directive |
| `proxy_cache_lock_timeout` | http, server, location | directive |
| `proxy_cache_max_range_offset` | http, server, location | directive |
| `proxy_cache_methods` | http, server, location | directive |
| `proxy_cache_min_uses` | http, server, location | directive |
| `proxy_cache_path` | http | directive |
| `proxy_cache_revalidate` | http, server, location | directive |
| `proxy_cache_use_stale` | http, server, location | directive |
| `proxy_cache_valid` | http, server, location | directive |
| `proxy_connect_timeout` | http, server, location | directive |
| `proxy_cookie_domain` | http, server, location | directive |
| `proxy_cookie_flags` | http, server, location | directive |
| `proxy_cookie_path` | http, server, location | directive |
| `proxy_force_ranges` | http, server, location | directive |
| `proxy_headers_hash_bucket_size` | http, server, location | directive |
| `proxy_headers_hash_max_size` | http, server, location | directive |
| `proxy_hide_header` | http, server, location | directive |
| `proxy_http_version` | http, server, location | directive |
| `proxy_ignore_client_abort` | http, server, location | directive |
| `proxy_ignore_headers` | http, server, location | directive |
| `proxy_intercept_errors` | http, server, location | directive |
| `proxy_limit_rate` | http, server, location | directive |
| `proxy_max_temp_file_size` | http, server, location | directive |
| `proxy_method` | http, server, location | directive |
| `proxy_next_upstream` | http, server, location | directive |
| `proxy_next_upstream_timeout` | http, server, location | directive |
| `proxy_next_upstream_tries` | http, server, location | directive |
| `proxy_no_cache` | http, server, location | directive |
| `proxy_pass` | location, if in loc, limit_except | directive |
| `proxy_pass_header` | http, server, location | directive |
| `proxy_pass_request_body` | http, server, location | directive |
| `proxy_pass_request_headers` | http, server, location | directive |
| `proxy_pass_trailers` | http, server, location | directive |
| `proxy_read_timeout` | http, server, location | directive |
| `proxy_redirect` | http, server, location | directive |
| `proxy_request_buffering` | http, server, location | directive |
| `proxy_send_lowat` | http, server, location | directive |
| `proxy_send_timeout` | http, server, location | directive |
| `proxy_set_body` | http, server, location | directive |
| `proxy_set_header` | http, server, location | directive |
| `proxy_socket_keepalive` | http, server, location | directive |
| `proxy_ssl_certificate` | http, server, location | directive |
| `proxy_ssl_certificate_cache` | http, server, location | directive |
| `proxy_ssl_certificate_key` | http, server, location | directive |
| `proxy_ssl_ciphers` | http, server, location | directive |
| `proxy_ssl_conf_command` | http, server, location | directive |
| `proxy_ssl_crl` | http, server, location | directive |
| `proxy_ssl_name` | http, server, location | directive |
| `proxy_ssl_password_file` | http, server, location | directive |
| `proxy_ssl_protocols` | http, server, location | directive |
| `proxy_ssl_server_name` | http, server, location | directive |
| `proxy_ssl_session_reuse` | http, server, location | directive |
| `proxy_ssl_trusted_certificate` | http, server, location | directive |
| `proxy_ssl_verify` | http, server, location | directive |
| `proxy_ssl_verify_depth` | http, server, location | directive |
| `proxy_store` | http, server, location | directive |
| `proxy_store_access` | http, server, location | directive |
| `proxy_temp_file_write_size` | http, server, location | directive |
| `proxy_temp_path` | http, server, location | directive |

### `http_random_index_module`

| Directive | Contexts | Form |
|---|---|---|
| `random_index` | location | directive |

### `http_realip_module`

| Directive | Contexts | Form |
|---|---|---|
| `real_ip_header` | http, server, location | directive |
| `real_ip_recursive` | http, server, location | directive |
| `set_real_ip_from` | http, server, location | directive |

### `http_referer_module`

| Directive | Contexts | Form |
|---|---|---|
| `referer_hash_bucket_size` | server, location | directive |
| `referer_hash_max_size` | server, location | directive |
| `valid_referers` | server, location | directive |

### `http_rewrite_module`

| Directive | Contexts | Form |
|---|---|---|
| `break` | server, location, if in server, if in loc | directive |
| `if` | server, location | block |
| `return` | server, location, if in server, if in loc | directive |
| `rewrite` | server, location, if in server, if in loc | directive |
| `rewrite_log` | http, server, location, if in server, if in loc | directive |
| `set` | server, location, if in server, if in loc | directive |
| `uninitialized_variable_warn` | http, server, location, if in server, if in loc | directive |

### `http_scgi_module`

| Directive | Contexts | Form |
|---|---|---|
| `scgi_bind` | http, server, location | directive |
| `scgi_buffer_size` | http, server, location | directive |
| `scgi_buffering` | http, server, location | directive |
| `scgi_buffers` | http, server, location | directive |
| `scgi_busy_buffers_size` | http, server, location | directive |
| `scgi_cache` | http, server, location | directive |
| `scgi_cache_background_update` | http, server, location | directive |
| `scgi_cache_bypass` | http, server, location | directive |
| `scgi_cache_key` | http, server, location | directive |
| `scgi_cache_lock` | http, server, location | directive |
| `scgi_cache_lock_age` | http, server, location | directive |
| `scgi_cache_lock_timeout` | http, server, location | directive |
| `scgi_cache_max_range_offset` | http, server, location | directive |
| `scgi_cache_methods` | http, server, location | directive |
| `scgi_cache_min_uses` | http, server, location | directive |
| `scgi_cache_path` | http | directive |
| `scgi_cache_revalidate` | http, server, location | directive |
| `scgi_cache_use_stale` | http, server, location | directive |
| `scgi_cache_valid` | http, server, location | directive |
| `scgi_connect_timeout` | http, server, location | directive |
| `scgi_force_ranges` | http, server, location | directive |
| `scgi_hide_header` | http, server, location | directive |
| `scgi_ignore_client_abort` | http, server, location | directive |
| `scgi_ignore_headers` | http, server, location | directive |
| `scgi_intercept_errors` | http, server, location | directive |
| `scgi_limit_rate` | http, server, location | directive |
| `scgi_max_temp_file_size` | http, server, location | directive |
| `scgi_next_upstream` | http, server, location | directive |
| `scgi_next_upstream_timeout` | http, server, location | directive |
| `scgi_next_upstream_tries` | http, server, location | directive |
| `scgi_no_cache` | http, server, location | directive |
| `scgi_param` | http, server, location | directive |
| `scgi_pass` | location, if in loc | directive |
| `scgi_pass_header` | http, server, location | directive |
| `scgi_pass_request_body` | http, server, location | directive |
| `scgi_pass_request_headers` | http, server, location | directive |
| `scgi_read_timeout` | http, server, location | directive |
| `scgi_request_buffering` | http, server, location | directive |
| `scgi_send_timeout` | http, server, location | directive |
| `scgi_socket_keepalive` | http, server, location | directive |
| `scgi_store` | http, server, location | directive |
| `scgi_store_access` | http, server, location | directive |
| `scgi_temp_file_write_size` | http, server, location | directive |
| `scgi_temp_path` | http, server, location | directive |

### `http_secure_link_module`

| Directive | Contexts | Form |
|---|---|---|
| `secure_link` | http, server, location | directive |
| `secure_link_md5` | http, server, location | directive |
| `secure_link_secret` | http, server, location | directive |

### `http_slice_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `slice` | http, server, location | directive |

### `http_split_clients_module`

| Directive | Contexts | Form |
|---|---|---|
| `split_clients` | http | block |

### `http_ssi_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `ssi` | http, server, location, if in loc | directive |
| `ssi_ignore_recycled_buffers` | http, server, location | directive |
| `ssi_last_modified` | http, server, location | directive |
| `ssi_min_file_chunk` | http, server, location | directive |
| `ssi_silent_errors` | http, server, location | directive |
| `ssi_types` | http, server, location | directive |
| `ssi_value_length` | http, server, location | directive |

### `http_ssl_module`

| Directive | Contexts | Form |
|---|---|---|
| `ssl_buffer_size` | http, server | directive |
| `ssl_certificate` | http, server | directive |
| `ssl_certificate_cache` | http, server | directive |
| `ssl_certificate_compression` | http, server | directive |
| `ssl_certificate_key` | http, server | directive |
| `ssl_ciphers` | http, server | directive |
| `ssl_client_certificate` | http, server | directive |
| `ssl_conf_command` | http, server | directive |
| `ssl_crl` | http, server | directive |
| `ssl_dhparam` | http, server | directive |
| `ssl_early_data` | http, server | directive |
| `ssl_ecdh_curve` | http, server | directive |
| `ssl_ech_file` | http, server | directive |
| `ssl_ocsp` | http, server | directive |
| `ssl_ocsp_cache` | http, server | directive |
| `ssl_ocsp_responder` | http, server | directive |
| `ssl_password_file` | http, server | directive |
| `ssl_prefer_server_ciphers` | http, server | directive |
| `ssl_protocols` | http, server | directive |
| `ssl_reject_handshake` | http, server | directive |
| `ssl_session_cache` | http, server | directive |
| `ssl_session_ticket_key` | http, server | directive |
| `ssl_session_tickets` | http, server | directive |
| `ssl_session_timeout` | http, server | directive |
| `ssl_stapling` | http, server | directive |
| `ssl_stapling_file` | http, server | directive |
| `ssl_stapling_responder` | http, server | directive |
| `ssl_stapling_verify` | http, server | directive |
| `ssl_trusted_certificate` | http, server | directive |
| `ssl_verify_client` | http, server | directive |
| `ssl_verify_depth` | http, server | directive |

### `http_stub_status_module`

| Directive | Contexts | Form |
|---|---|---|
| `stub_status` | server, location | directive |

### `http_sub_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `sub_filter` | http, server, location | directive |
| `sub_filter_last_modified` | http, server, location | directive |
| `sub_filter_once` | http, server, location | directive |
| `sub_filter_types` | http, server, location | directive |

### `http_try_files_module`

| Directive | Contexts | Form |
|---|---|---|
| `try_files` | server, location | directive |

### `http_upstream_hash_module`

| Directive | Contexts | Form |
|---|---|---|
| `hash` | upstream | directive |

### `http_upstream_ip_hash_module`

| Directive | Contexts | Form |
|---|---|---|
| `ip_hash` | upstream | directive |

### `http_upstream_keepalive_module`

| Directive | Contexts | Form |
|---|---|---|
| `keepalive` | upstream | directive |
| `keepalive_requests` | upstream | directive |
| `keepalive_time` | upstream | directive |
| `keepalive_timeout` | upstream | directive |

### `http_upstream_least_conn_module`

| Directive | Contexts | Form |
|---|---|---|
| `least_conn` | upstream | directive |

### `http_upstream_module`

| Directive | Contexts | Form |
|---|---|---|
| `resolver` | upstream | directive |
| `resolver_timeout` | upstream | directive |
| `server` | upstream | directive |
| `upstream` | http | block |

### `http_upstream_random_module`

| Directive | Contexts | Form |
|---|---|---|
| `random` | upstream | directive |

### `http_upstream_sticky_module`

| Directive | Contexts | Form |
|---|---|---|
| `sticky` | upstream | directive |

### `http_upstream_zone_module`

| Directive | Contexts | Form |
|---|---|---|
| `zone` | upstream | directive |

### `http_userid_filter_module`

| Directive | Contexts | Form |
|---|---|---|
| `userid` | http, server, location | directive |
| `userid_domain` | http, server, location | directive |
| `userid_expires` | http, server, location | directive |
| `userid_flags` | http, server, location | directive |
| `userid_mark` | http, server, location | directive |
| `userid_name` | http, server, location | directive |
| `userid_p3p` | http, server, location | directive |
| `userid_path` | http, server, location | directive |
| `userid_service` | http, server, location | directive |

### `http_uwsgi_module`

| Directive | Contexts | Form |
|---|---|---|
| `uwsgi_bind` | http, server, location | directive |
| `uwsgi_buffer_size` | http, server, location | directive |
| `uwsgi_buffering` | http, server, location | directive |
| `uwsgi_buffers` | http, server, location | directive |
| `uwsgi_busy_buffers_size` | http, server, location | directive |
| `uwsgi_cache` | http, server, location | directive |
| `uwsgi_cache_background_update` | http, server, location | directive |
| `uwsgi_cache_bypass` | http, server, location | directive |
| `uwsgi_cache_key` | http, server, location | directive |
| `uwsgi_cache_lock` | http, server, location | directive |
| `uwsgi_cache_lock_age` | http, server, location | directive |
| `uwsgi_cache_lock_timeout` | http, server, location | directive |
| `uwsgi_cache_max_range_offset` | http, server, location | directive |
| `uwsgi_cache_methods` | http, server, location | directive |
| `uwsgi_cache_min_uses` | http, server, location | directive |
| `uwsgi_cache_path` | http | directive |
| `uwsgi_cache_revalidate` | http, server, location | directive |
| `uwsgi_cache_use_stale` | http, server, location | directive |
| `uwsgi_cache_valid` | http, server, location | directive |
| `uwsgi_connect_timeout` | http, server, location | directive |
| `uwsgi_force_ranges` | http, server, location | directive |
| `uwsgi_hide_header` | http, server, location | directive |
| `uwsgi_ignore_client_abort` | http, server, location | directive |
| `uwsgi_ignore_headers` | http, server, location | directive |
| `uwsgi_intercept_errors` | http, server, location | directive |
| `uwsgi_limit_rate` | http, server, location | directive |
| `uwsgi_max_temp_file_size` | http, server, location | directive |
| `uwsgi_modifier1` | http, server, location | directive |
| `uwsgi_modifier2` | http, server, location | directive |
| `uwsgi_next_upstream` | http, server, location | directive |
| `uwsgi_next_upstream_timeout` | http, server, location | directive |
| `uwsgi_next_upstream_tries` | http, server, location | directive |
| `uwsgi_no_cache` | http, server, location | directive |
| `uwsgi_param` | http, server, location | directive |
| `uwsgi_pass` | location, if in loc | directive |
| `uwsgi_pass_header` | http, server, location | directive |
| `uwsgi_pass_request_body` | http, server, location | directive |
| `uwsgi_pass_request_headers` | http, server, location | directive |
| `uwsgi_read_timeout` | http, server, location | directive |
| `uwsgi_request_buffering` | http, server, location | directive |
| `uwsgi_send_timeout` | http, server, location | directive |
| `uwsgi_socket_keepalive` | http, server, location | directive |
| `uwsgi_ssl_certificate` | http, server, location | directive |
| `uwsgi_ssl_certificate_cache` | http, server, location | directive |
| `uwsgi_ssl_certificate_key` | http, server, location | directive |
| `uwsgi_ssl_ciphers` | http, server, location | directive |
| `uwsgi_ssl_conf_command` | http, server, location | directive |
| `uwsgi_ssl_crl` | http, server, location | directive |
| `uwsgi_ssl_name` | http, server, location | directive |
| `uwsgi_ssl_password_file` | http, server, location | directive |
| `uwsgi_ssl_protocols` | http, server, location | directive |
| `uwsgi_ssl_server_name` | http, server, location | directive |
| `uwsgi_ssl_session_reuse` | http, server, location | directive |
| `uwsgi_ssl_trusted_certificate` | http, server, location | directive |
| `uwsgi_ssl_verify` | http, server, location | directive |
| `uwsgi_ssl_verify_depth` | http, server, location | directive |
| `uwsgi_store` | http, server, location | directive |
| `uwsgi_store_access` | http, server, location | directive |
| `uwsgi_string` | http, server, location | directive |
| `uwsgi_temp_file_write_size` | http, server, location | directive |
| `uwsgi_temp_path` | http, server, location | directive |

### `http_v2_module`

| Directive | Contexts | Form |
|---|---|---|
| `http2` | http, server | directive |
| `http2_body_preread_size` | http, server | directive |
| `http2_chunk_size` | http, server, location | directive |
| `http2_idle_timeout` | http, server | directive |
| `http2_max_concurrent_pushes` | http, server | directive |
| `http2_max_concurrent_streams` | http, server | directive |
| `http2_max_field_size` | http, server | directive |
| `http2_max_header_size` | http, server | directive |
| `http2_max_requests` | http, server | directive |
| `http2_pool_size` | http, server | directive |
| `http2_push` | http, server, location | directive |
| `http2_push_preload` | http, server, location | directive |
| `http2_recv_buffer_size` | http | directive |
| `http2_recv_timeout` | http, server | directive |
| `http2_streams_index_size` | http, server | directive |

### `http_v3_module`

| Directive | Contexts | Form |
|---|---|---|
| `http3` | http, server | directive |
| `http3_hq` | http, server | directive |
| `http3_max_concurrent_streams` | http, server | directive |
| `http3_stream_buffer_size` | http, server | directive |
| `quic_active_connection_id_limit` | http, server | directive |
| `quic_gso` | http, server | directive |
| `quic_host_key` | http, server | directive |
| `quic_retry` | http, server | directive |

## Stream (TCP / UDP)

### `stream_access_module`

| Directive | Contexts | Form |
|---|---|---|
| `allow` | stream, stream server | directive |
| `deny` | stream, stream server | directive |

### `stream_core_module`

| Directive | Contexts | Form |
|---|---|---|
| `error_log` | stream, stream server | directive |
| `listen` | stream server | directive |
| `preread_buffer_size` | stream, stream server | directive |
| `preread_timeout` | stream, stream server | directive |
| `proxy_protocol_timeout` | stream, stream server | directive |
| `resolver` | stream, stream server | directive |
| `resolver_timeout` | stream, stream server | directive |
| `server` | stream | block |
| `server_name` | stream server | directive |
| `server_names_hash_bucket_size` | stream | directive |
| `server_names_hash_max_size` | stream | directive |
| `tcp_nodelay` | stream, stream server | directive |
| `variables_hash_bucket_size` | stream | directive |
| `variables_hash_max_size` | stream | directive |

### `stream_geo_module`

| Directive | Contexts | Form |
|---|---|---|
| `geo` | stream | block |

### `stream_limit_conn_module`

| Directive | Contexts | Form |
|---|---|---|
| `limit_conn` | stream, stream server | directive |
| `limit_conn_dry_run` | stream, stream server | directive |
| `limit_conn_log_level` | stream, stream server | directive |
| `limit_conn_zone` | stream | directive |

### `stream_log_module`

| Directive | Contexts | Form |
|---|---|---|
| `access_log` | stream, stream server | directive |
| `log_format` | stream | directive |
| `open_log_file_cache` | stream, stream server | directive |

### `stream_map_module`

| Directive | Contexts | Form |
|---|---|---|
| `map` | stream | block |
| `map_hash_bucket_size` | stream | directive |
| `map_hash_max_size` | stream | directive |

### `stream_pass_module`

| Directive | Contexts | Form |
|---|---|---|
| `pass` | stream server | directive |

### `stream_proxy_module`

| Directive | Contexts | Form |
|---|---|---|
| `proxy_bind` | stream, stream server | directive |
| `proxy_buffer_size` | stream, stream server | directive |
| `proxy_connect_timeout` | stream, stream server | directive |
| `proxy_download_rate` | stream, stream server | directive |
| `proxy_downstream_buffer` | stream, stream server | directive |
| `proxy_half_close` | stream, stream server | directive |
| `proxy_next_upstream` | stream, stream server | directive |
| `proxy_next_upstream_timeout` | stream, stream server | directive |
| `proxy_next_upstream_tries` | stream, stream server | directive |
| `proxy_pass` | stream server | directive |
| `proxy_protocol` | stream, stream server | directive |
| `proxy_requests` | stream, stream server | directive |
| `proxy_responses` | stream, stream server | directive |
| `proxy_socket_keepalive` | stream, stream server | directive |
| `proxy_ssl` | stream, stream server | directive |
| `proxy_ssl_certificate` | stream, stream server | directive |
| `proxy_ssl_certificate_cache` | stream, stream server | directive |
| `proxy_ssl_certificate_key` | stream, stream server | directive |
| `proxy_ssl_ciphers` | stream, stream server | directive |
| `proxy_ssl_conf_command` | stream, stream server | directive |
| `proxy_ssl_crl` | stream, stream server | directive |
| `proxy_ssl_name` | stream, stream server | directive |
| `proxy_ssl_password_file` | stream, stream server | directive |
| `proxy_ssl_protocols` | stream, stream server | directive |
| `proxy_ssl_server_name` | stream, stream server | directive |
| `proxy_ssl_session_reuse` | stream, stream server | directive |
| `proxy_ssl_trusted_certificate` | stream, stream server | directive |
| `proxy_ssl_verify` | stream, stream server | directive |
| `proxy_ssl_verify_depth` | stream, stream server | directive |
| `proxy_timeout` | stream, stream server | directive |
| `proxy_upload_rate` | stream, stream server | directive |
| `proxy_upstream_buffer` | stream, stream server | directive |

### `stream_realip_module`

| Directive | Contexts | Form |
|---|---|---|
| `set_real_ip_from` | stream, stream server | directive |

### `stream_return_module`

| Directive | Contexts | Form |
|---|---|---|
| `return` | stream server | directive |

### `stream_set_module`

| Directive | Contexts | Form |
|---|---|---|
| `set` | stream server | directive |

### `stream_split_clients_module`

| Directive | Contexts | Form |
|---|---|---|
| `split_clients` | stream | block |

### `stream_ssl_module`

| Directive | Contexts | Form |
|---|---|---|
| `ssl_alpn` | stream, stream server | directive |
| `ssl_certificate` | stream, stream server | directive |
| `ssl_certificate_cache` | stream, stream server | directive |
| `ssl_certificate_compression` | stream, stream server | directive |
| `ssl_certificate_key` | stream, stream server | directive |
| `ssl_ciphers` | stream, stream server | directive |
| `ssl_client_certificate` | stream, stream server | directive |
| `ssl_conf_command` | stream, stream server | directive |
| `ssl_crl` | stream, stream server | directive |
| `ssl_dhparam` | stream, stream server | directive |
| `ssl_ecdh_curve` | stream, stream server | directive |
| `ssl_ech_file` | stream, stream server | directive |
| `ssl_handshake_timeout` | stream, stream server | directive |
| `ssl_ocsp` | stream, stream server | directive |
| `ssl_ocsp_cache` | stream, stream server | directive |
| `ssl_ocsp_responder` | stream, stream server | directive |
| `ssl_password_file` | stream, stream server | directive |
| `ssl_prefer_server_ciphers` | stream, stream server | directive |
| `ssl_protocols` | stream, stream server | directive |
| `ssl_reject_handshake` | stream, stream server | directive |
| `ssl_session_cache` | stream, stream server | directive |
| `ssl_session_ticket_key` | stream, stream server | directive |
| `ssl_session_tickets` | stream, stream server | directive |
| `ssl_session_timeout` | stream, stream server | directive |
| `ssl_stapling` | stream, stream server | directive |
| `ssl_stapling_file` | stream, stream server | directive |
| `ssl_stapling_responder` | stream, stream server | directive |
| `ssl_stapling_verify` | stream, stream server | directive |
| `ssl_trusted_certificate` | stream, stream server | directive |
| `ssl_verify_client` | stream, stream server | directive |
| `ssl_verify_depth` | stream, stream server | directive |

### `stream_ssl_preread_module`

| Directive | Contexts | Form |
|---|---|---|
| `ssl_preread` | stream, stream server | directive |

### `stream_upstream_hash_module`

| Directive | Contexts | Form |
|---|---|---|
| `hash` | stream upstream | directive |

### `stream_upstream_least_conn_module`

| Directive | Contexts | Form |
|---|---|---|
| `least_conn` | stream upstream | directive |

### `stream_upstream_module`

| Directive | Contexts | Form |
|---|---|---|
| `resolver` | stream upstream | directive |
| `resolver_timeout` | stream upstream | directive |
| `server` | stream upstream | directive |
| `upstream` | stream | block |

### `stream_upstream_random_module`

| Directive | Contexts | Form |
|---|---|---|
| `random` | stream upstream | directive |

### `stream_upstream_zone_module`

| Directive | Contexts | Form |
|---|---|---|
| `zone` | stream upstream | directive |

## Mail (SMTP / IMAP / POP3)

### `mail_auth_http_module`

| Directive | Contexts | Form |
|---|---|---|
| `auth_http` | mail, mail server | directive |
| `auth_http_header` | mail, mail server | directive |
| `auth_http_pass_client_cert` | mail, mail server | directive |
| `auth_http_timeout` | mail, mail server | directive |

### `mail_core_module`

| Directive | Contexts | Form |
|---|---|---|
| `error_log` | mail, mail server | directive |
| `listen` | mail server | directive |
| `max_errors` | mail, mail server | directive |
| `protocol` | mail server | directive |
| `resolver` | mail, mail server | directive |
| `resolver_timeout` | mail, mail server | directive |
| `server` | mail | block |
| `server_name` | mail, mail server | directive |
| `timeout` | mail, mail server | directive |

### `mail_imap_module`

| Directive | Contexts | Form |
|---|---|---|
| `imap_auth` | mail, mail server | directive |
| `imap_capabilities` | mail, mail server | directive |
| `imap_client_buffer` | mail, mail server | directive |

### `mail_pop3_module`

| Directive | Contexts | Form |
|---|---|---|
| `pop3_auth` | mail, mail server | directive |
| `pop3_capabilities` | mail, mail server | directive |

### `mail_proxy_module`

| Directive | Contexts | Form |
|---|---|---|
| `proxy` | mail, mail server | directive |
| `proxy_buffer` | mail, mail server | directive |
| `proxy_pass_error_message` | mail, mail server | directive |
| `proxy_protocol` | mail, mail server | directive |
| `proxy_smtp_auth` | mail, mail server | directive |
| `proxy_timeout` | mail, mail server | directive |
| `xclient` | mail, mail server | directive |

### `mail_realip_module`

| Directive | Contexts | Form |
|---|---|---|
| `set_real_ip_from` | mail, mail server | directive |

### `mail_smtp_module`

| Directive | Contexts | Form |
|---|---|---|
| `smtp_auth` | mail, mail server | directive |
| `smtp_capabilities` | mail, mail server | directive |
| `smtp_client_buffer` | mail, mail server | directive |
| `smtp_greeting_delay` | mail, mail server | directive |

### `mail_ssl_module`

| Directive | Contexts | Form |
|---|---|---|
| `ssl_certificate` | mail, mail server | directive |
| `ssl_certificate_compression` | mail, mail server | directive |
| `ssl_certificate_key` | mail, mail server | directive |
| `ssl_ciphers` | mail, mail server | directive |
| `ssl_client_certificate` | mail, mail server | directive |
| `ssl_conf_command` | mail, mail server | directive |
| `ssl_crl` | mail, mail server | directive |
| `ssl_dhparam` | mail, mail server | directive |
| `ssl_ecdh_curve` | mail, mail server | directive |
| `ssl_password_file` | mail, mail server | directive |
| `ssl_prefer_server_ciphers` | mail, mail server | directive |
| `ssl_protocols` | mail, mail server | directive |
| `ssl_session_cache` | mail, mail server | directive |
| `ssl_session_ticket_key` | mail, mail server | directive |
| `ssl_session_tickets` | mail, mail server | directive |
| `ssl_session_timeout` | mail, mail server | directive |
| `ssl_trusted_certificate` | mail, mail server | directive |
| `ssl_verify_client` | mail, mail server | directive |
| `ssl_verify_depth` | mail, mail server | directive |
| `starttls` | mail, mail server | directive |

