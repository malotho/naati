-- Copyright 2026 The naati Authors
-- SPDX-License-Identifier: Apache-2.0
-- 4096 distinct URIs over the realistic config's locations (prefix, regex, try_files) and a random client
-- address per request through X-Real-IP (realip), for the "many" workload. Names match setup.sh.
local uris = {}
local kinds = {"/docs/", "/blog/", "/shop/", "/static/", "/img/", "/d"}
for i = 0, 4095 do
  local k = i % 6
  if k == 3 then uris[i + 1] = "/static/f" .. i .. ".js"
  elseif k == 4 then uris[i + 1] = "/img/f" .. i .. ".png"
  elseif k == 5 then uris[i + 1] = "/d" .. (i % 64) .. "/f" .. i .. ".html"
  else uris[i + 1] = kinds[k + 1] .. "f" .. i .. ".html" end
end
math.randomseed(12345)
request = function()
  local ip = "10." .. math.random(0, 255) .. "." .. math.random(0, 255) .. "." .. math.random(1, 254)
  return wrk.format("GET", uris[math.random(1, 4096)], {["X-Real-IP"] = ip})
end
