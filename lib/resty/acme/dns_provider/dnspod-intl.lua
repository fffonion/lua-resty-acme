local http = require("resty.http")
local cjson = require("cjson")

local _M = {}
local mt = {__index = _M}

function _M.new(token)
  if not token or token == "" then
    return nil, "api token is needed"
  end

  local self = setmetatable({
    endpoint = "https://api.dnspod.com/",
    httpc = nil,
    token = token,
    ttl = 600,
    headers = {
      ["Content-Type"] = "application/json",
      ["User-Agent"] = "lua-resty-acme/0.0.0 (noreply@github.com)",
    }
  }, mt)

  self.httpc = http.new()
  return self
end

local function request(self, uri, body)
  body = body or {}
  body.login_token = self.token
  body.lang = "en"
  body.error_on_empty = "no"

  local url = self.endpoint .. "/" .. uri

  local resp, err = self.httpc:request_uri(url,
    {
      method = "POST",
      headers = self.headers,
      body = cjson.encode(body)
    }
  )
  if err then
    return nil, err
  end

  return resp
end

-- The API returns HTTP 200 also for an error. The status code in the body
-- tells the result, and "1" is success.
local function api_result(action, resp, ok_codes)
  local ok, body = pcall(cjson.decode, resp.body)
  local status = ok and type(body) == "table" and type(body.status) == "table" and body.status
  if resp.status == 200 and status and ok_codes[tostring(status.code)] then
    return true
  end
  return nil, action .. ": dnspod returned " .. resp.status .. " " ..
              tostring(status and status.code) .. ": " .. tostring(status and status.message)
end

local CREATE_OK = { ["1"] = true }
-- 8 is "Invalid record id": the record is already gone
local REMOVE_OK = { ["1"] = true, ["8"] = true }

local function get_base_domain(domain)
  local parts = {}
  for part in domain:gmatch("([^.]+)") do
    table.insert(parts, part)
  end

  local num_parts = #parts
  if num_parts <= 2 then
    return "@", domain
  else
    local base_domain = parts[num_parts-1] .. "." .. parts[num_parts]
    table.remove(parts, num_parts)
    table.remove(parts, num_parts - 1)
    local subdomain = table.concat(parts, ".")
    return subdomain, base_domain
  end
end

-- Returns the IDs of the TXT records with this name. With content, only the
-- record with that content matches.
local function get_record_id(self, fqdn, content)
  local sub, base = get_base_domain(fqdn)

  ngx.log(ngx.DEBUG, "[dnspod-intl] base domain is ", base, " subdomain is ", sub)

  local resp, err = request(self, "Record.List", {
    domain = base,
    sub_domain = sub,
  })

  if err then
    return nil, "get_record_id: " .. err
  end

  local ok, body = pcall(cjson.decode, resp.body)
  if not ok or type(body) ~= "table" then
    return nil, "get_record_id: json decode error"
  end
  -- with error_on_empty = "no", only a failed request has no records list
  if type(body.records) ~= "table" then
    local status = type(body.status) == "table" and body.status or {}
    return nil, "get_record_id: dnspod returned " .. tostring(status.code) .. ": " .. tostring(status.message)
  end

  local records = {}

  for _, record in ipairs(body.records) do
    if record.type == "TXT" and (not content or record.value == content) then
      records[#records+1] = record.id
    end
  end

  return records 
end

function _M:post_txt_record(fqdn, content)
  local sub, base = get_base_domain(fqdn)

  ngx.log(ngx.DEBUG, "[dnspod-intl] base domain is ", base, " subdomain is ", sub)

  local resp, err = request(self, "Record.Create", {
    domain = base,
    sub_domain = sub,
    record_type = "TXT",
    record_line = "default",
    value = content,
    ttl = self.ttl
  })

  if err then
    return nil, "post_txt_record: " .. err
  end

  local ok, cerr = api_result("post_txt_record", resp, CREATE_OK)
  if ok then
    return true
  end

  -- The API rejects an identical record, for example one that a failed
  -- cleanup left. The error code for this case is not documented for the
  -- international API, so look the record up instead.
  local ids = get_record_id(self, fqdn, content)
  if ids and #ids > 0 then
    return true
  end
  return nil, cerr
end

function _M:delete_txt_record(fqdn, content)
  local record_ids, err = get_record_id(self, fqdn, content)
  if err then
    return nil, "get_record_id: " .. err
  end
  local _, base = get_base_domain(fqdn)
  for _, rec in ipairs(record_ids) do
    local resp, err = request(self, "Record.Remove", {
      domain = base,
      record_id = rec,
    })

    if err then
      return nil, err
    end

    local ok
    ok, err = api_result("delete_txt_record", resp, REMOVE_OK)
    if not ok then
      return nil, err
    end
  end

  return true
end

return _M
