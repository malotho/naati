// Worker body: the HTTP runtime's event loop (http/hconn.goose).
import std;
import http.hconn;

fn worker_run(sfd: i32) {
    http_worker_loop(sfd);
}
