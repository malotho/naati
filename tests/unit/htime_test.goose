// Copyright 2026 The naati Authors
// SPDX-License-Identifier: Apache-2.0
import std;
import http.htime;

fn main() {
    var ok = true;
    var o: u8[>..] = [];
    ht_http_date(o, 1795872979);
    if !(o == "Sat, 28 Nov 2026 13:36:19 GMT") { print("FAIL http_date ", o); ok = false; }
    if ht_parse_http_time("Sat, 28 Nov 2026 13:36:19 GMT") != 1795872979 { print("FAIL rfc822"); ok = false; }
    if ht_parse_http_time("Saturday, 28-Nov-26 13:36:19 GMT") != 1795872979 { print("FAIL rfc850"); ok = false; }
    if ht_parse_http_time("Sat Nov 28 13:36:19 2026") != 1795872979 { print("FAIL isoc"); ok = false; }
    if ht_parse_http_time("Mon, 28 Sep 1970 06:00:00 GMT") != 23349600 { print("FAIL 1970 ", ht_parse_http_time("Mon, 28 Sep 1970 06:00:00 GMT")); ok = false; }
    if ht_parse_http_time("Tue, 19 Jan 2038 03:14:08 GMT") != 2147483648 { print("FAIL 2038"); ok = false; }
    if ht_parse_http_time("wrong") != -1 { print("FAIL wrong"); ok = false; }
    if ok { print("PASS htime"); }
}
