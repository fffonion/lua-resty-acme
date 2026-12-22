-- A test-only DNS provider for t/dns-01-e2e.t. It writes TXT records to the
-- pebble-challtestsrv management API, which Pebble uses as its DNS server.
-- challtestsrv has no record IDs, so this module keeps the values per name.

local http = require("resty.http")
local cjson = require("cjson")

local _M = {
  endpoint = "http://127.0.0.1:8055",
  calls = {},
  -- names for which create_txt_record fails
  fail_create = {},
  -- names for which create_txt_record returns an ID but writes nothing
  skip_create = {},
}
local mt = { __index = _M }

-- values[fqdn][record_id] = content
local values = {}
local next_id = 0

function _M.new(secret)
  if not secret then
    return nil, "api token is needed"
  end
  return setmetatable({}, mt)
end

local function post(path, body)
  local httpc = http.new()
  local res, err = httpc:request_uri(_M.endpoint .. path, {
    method = "POST",
    body = cjson.encode(body),
  })
  if not res then
    return nil, err
  end
  if res.status ~= 200 then
    return nil, "challtestsrv returned status " .. res.status
  end
  return true
end

function _M:find_zone(name)
  _M.calls[#_M.calls + 1] = "find_zone " .. name
  return { id = "challtestsrv", name = name }
end

function _M:create_txt_record(_, fqdn, content)
  _M.calls[#_M.calls + 1] = "create " .. fqdn
  if _M.fail_create[fqdn] then
    return nil, "injected failure"
  end
  next_id = next_id + 1
  local id = tostring(next_id)
  values[fqdn] = values[fqdn] or {}
  values[fqdn][id] = content
  if _M.skip_create[fqdn] then
    return id
  end
  local ok, err = post("/set-txt", { host = fqdn .. ".", value = content })
  if not ok then
    return nil, err
  end
  return id
end

-- challtestsrv can only clear all values of a name, so this function clears
-- the name and writes the other values again.
function _M:delete_record(_, record_id)
  _M.calls[#_M.calls + 1] = "delete " .. record_id
  for fqdn, recs in pairs(values) do
    if recs[record_id] then
      recs[record_id] = nil
      local ok, err = post("/clear-txt", { host = fqdn .. "." })
      if not ok then
        return nil, err
      end
      for _, content in pairs(recs) do
        ok, err = post("/set-txt", { host = fqdn .. ".", value = content })
        if not ok then
          return nil, err
        end
      end
      return true
    end
  end
  return true
end

function _M.count(fqdn)
  local n = 0
  for _ in pairs(values[fqdn] or {}) do
    n = n + 1
  end
  return n
end

return _M
