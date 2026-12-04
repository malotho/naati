// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// ngx_http_scgi_module on the upstream engine (UpCtx.module UM_SCGI): the request is a netstring
// ("<length>:" packet ","), whose packet is CONTENT_LENGTH first, then the variables of http/huwsgi.goose
// (cg_collect) as NUL-terminated key and value; the body follows as is. The response is handled by the shared
// CGI hooks in http/huwsgi.goose.
import std;
import http.hsys;
import http.hreq;
import http.hstate;
import http.hvar;
import conf.http_conf;
import conf.http_cgi;
import upstream.uengine;
import http.huwsgi;

var sc_pk: u8[>..<] = [];

// ngx_http_scgi_create_request
fn sc_create_request(r: Req&, u: UpCtx&) -> bool {
    let G .= hc_locs[u.loc].sc;
    cg_collect(r, u, G.params_start, G.params_n, G.host_cv, G.u.pass_request_headers);
    sc_pk.clear();
    sc_pk.append("CONTENT_LENGTH");
    sc_pk.push(0);
    format(sc_pk, if r.content_length_n > 0 { r.content_length_n } else { 0 });
    sc_pk.push(0);
    for &v in cg_vars {
        sc_pk.append(cg_kv[v.ks..v.ks + v.kl]);
        sc_pk.push(0);
        sc_pk.append(cg_kv[v.vs..v.vs + v.vl]);
        sc_pk.push(0);
    }
    cg_out.clear();
    format(cg_out, sc_pk.len, ":");
    cg_out.append(sc_pk);
    cg_out.push(',');
    cg_finish_request(r, u, G);
    return true;
}
