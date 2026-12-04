// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Worker body: the HTTP runtime's event loop (http/hconn.goose).
import std;
import http.hconn;

fn worker_run(sfd: i32) {
    http_worker_loop(sfd);
}
