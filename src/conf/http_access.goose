// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
// Configuration side of the access phase: ngx_http_access_module (allow, deny), ngx_http_auth_basic_module
// (auth_basic, auth_basic_user_file) and the core directives that steer the phase (satisfy, auth_delay).
// The request side is http/haccess.goose.
import std;
import conf.parse;
import conf.values;
import conf.inet;
import conf.http_conf;
import conf.http_compile;
import conf.http_mods;

// One rule; "all" is stored as three rules (IPv4 0/0, IPv6 ::/0, unix:), as NGINX keeps three arrays.
struct AcRule { deny: bool, c: Cidr }
var hc_acrules: AcRule[>..<] = [];
var ac_blk: i64 = -1;      // the block whose rules are being collected

fn ac_reset() {
    hc_acrules.clear();
    ac_blk = -1;
}

// allow | deny  address | CIDR | unix: | all
fn ac_rule(n: i64, li: i64) -> bool {
    let v = node_arg(n, 1);
    var c = Cidr {};
    var all = false;
    if v == "all" { all = true; }
    else if v == "unix:" { c.fam = 1; }
    else {
        let rc = in_ptocidr(v, c);
        if rc == -1 { return hc_fail(n, str("invalid parameter \"", v, "\"")); }
        if rc == 1 { hc_warn(n, str("low address bits of ", v, " are meaningless")); }
    }
    var L .= hc_locs[li];
    if ac_blk != nodes[n].parent {
        // the first rule of a block: its lists replace the inherited ones
        ac_blk = nodes[n].parent;
        L.ac_start = hc_acrules.len;
        L.ac_n = 0;
    }
    let deny = node_name(n)[0] == 'd';
    if all {
        hc_acrules.push(AcRule { deny: deny, c: Cidr { fam: 4 } });
        hc_acrules.push(AcRule { deny: deny, c: Cidr { fam: 6 } });
        hc_acrules.push(AcRule { deny: deny, c: Cidr { fam: 1 } });
        L.ac_n += 3;
    } else {
        hc_acrules.push(AcRule { deny: deny, c: c });
        L.ac_n++;
    }
    return true;
}

fn ac_apply(n: i64, li: i64) -> bool {
    let name = node_name(n);
    var L .= hc_locs[li];
    if name == "allow" || name == "deny" { return ac_rule(n, li); }
    if name == "satisfy" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        let v = node_arg(n, 1);
        if lower_eq(v, "all") { L.satisfy_any = false; }
        else if lower_eq(v, "any") { L.satisfy_any = true; }
        else { return hc_fail(n, str("invalid value \"", v, "\"")); }
        return true;
    }
    if name == "auth_delay" { L.auth_delay = ngx_parse_time(node_arg(n, 1), false); return true; }
    if name == "auth_basic" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        var m: u8[>..] = [];
        if !hc_compile_cv(node_arg(n, 1), L.ab_realm, m) { return hc_fail(n, m); }
        L.ab_has_realm = true;
        return true;
    }
    if name == "auth_basic_user_file" {
        if hm_dup(n) { return hc_dir_fail(n, "is duplicate"); }
        return hm_conf_path(n, node_arg(n, 1), L.ab_file, L.ab_has_file);
    }
    return hc_unsupported(n);
}
