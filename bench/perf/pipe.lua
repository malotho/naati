-- Copyright 2026 The naati Authors
-- SPDX-License-Identifier: Apache-2.0
-- HTTP/1.1 pipelining at depth 16: each send carries 16 GET requests for the request path; wrk counts every
-- response. Used by abn.sh's "pipe" workload (static config, keepalive).
init = function(args)
  local r = {}
  for i = 1, 16 do r[i] = wrk.format(nil, wrk.path) end
  req = table.concat(r)
end
request = function() return req end
