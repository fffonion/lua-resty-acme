local http = require("resty.http")
local cjson = require("cjson.safe")

local ngx_escape_uri = ngx.escape_uri

local _M = {}
local mt = {__index = _M}

local ENDPOINT = "https://api.cloudflare.com/client/v4"
local PER_PAGE = 100
-- An upper bound for a list, so that a bad total_pages cannot cause a long loop
local MAX_PAGES = 100
-- connect, send and read timeouts in milliseconds. A stalled API must not
-- hold an order for the cosocket default of 60 seconds per step.
local TIMEOUT_CONNECT = 5000
local TIMEOUT_SEND = 10000
local TIMEOUT_READ = 30000
-- Cloudflare error codes for a record that already exists: 81057 "Record
-- already exists." and 81058 "An identical record already exists.". Certbot
-- handles both the same way.
local ERR_RECORD_EXISTS = { [81057] = true, [81058] = true }

function _M.new(token)
  if not token or token == "" then
    return nil, "api token is needed"
  end

  local self = setmetatable({
    endpoint = ENDPOINT,
    httpc = nil,
    zone = nil,
    headers = {
      ["Content-Type"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    }
  }, mt)

  self.httpc = http.new()
  self.httpc:set_timeouts(TIMEOUT_CONNECT, TIMEOUT_SEND, TIMEOUT_READ)
  return self
end

-- Never put the request headers in an error, they contain the token.
local function api_error(body)
  local errs = {}
  if type(body) == "table" and type(body.errors) == "table" then
    for _, e in ipairs(body.errors) do
      errs[#errs + 1] = tostring(e.code) .. ": " .. tostring(e.message)
    end
  end
  return table.concat(errs, ", ")
end

local function has_error_code(body, codes)
  if type(body) == "table" and type(body.errors) == "table" then
    for _, e in ipairs(body.errors) do
      if codes[e.code] then
        return true
      end
    end
  end
  return false
end

local function request(self, method, path, body)
  local resp, err = self.httpc:request_uri(self.endpoint .. path, {
    method = method,
    headers = self.headers,
    body = body and cjson.encode(body) or nil,
  })
  if not resp then
    return nil, nil, err
  end

  local decoded = cjson.decode(resp.body or "")
  if resp.status < 200 or resp.status >= 300 then
    return nil, decoded, method .. " " .. path:gsub("%?.*", "") ..
                         ": cloudflare returned status " .. resp.status ..
                         " (" .. api_error(decoded) .. ")", resp.status
  end

  if type(decoded) ~= "table" then
    return nil, nil, "json decode error"
  end

  return decoded
end

-- Returns every result of a paginated list request.
local function list_all(self, path)
  local results = {}
  local page = 1
  local sep = path:find("?", 1, true) and "&" or "?"
  while true do
    local body, _, err = request(self, "GET", path .. sep .. "per_page=" .. PER_PAGE .. "&page=" .. page)
    if not body then
      return nil, err
    end
    for _, r in ipairs(body.result or {}) do
      results[#results + 1] = r
    end
    local info = body.result_info
    if type(info) ~= "table" or not info.total_pages or page >= info.total_pages then
      return results
    end
    if page >= MAX_PAGES then
      return nil, "list has more than " .. MAX_PAGES .. " pages"
    end
    page = page + 1
  end
end

-- v2 interface

-- Finds the zone of fqdn: it tries fqdn, then each parent name. Only exact
-- zone names match, so "example.com" never matches "badexample.com".
function _M:find_zone(fqdn)
  local name = fqdn:lower():gsub("%.$", "")
  while name:find(".", 1, true) do
    local body, _, err = request(self, "GET", "/zones?name=" .. ngx_escape_uri(name))
    if not body then
      return nil, err
    end
    for _, zone in ipairs(body.result or {}) do
      if type(zone.name) == "string" and zone.name:lower() == name then
        self.zone = zone.name
        return {
          id = zone.id,
          name = zone.name,
          nameservers = zone.name_servers,
        }
      end
    end
    name = name:gsub("^[^.]*%.", "")
  end

  return nil, "no matched dns zone found"
end

-- Cloudflare can return TXT content in quotes
local function same_content(record_content, content)
  return record_content == content or record_content == '"' .. content .. '"'
end

-- Returns the ID of the TXT record with this name and content, or nil if
-- there is no such record.
function _M:find_txt_record(zone, fqdn, content)
  local path = "/zones/" .. zone.id .. "/dns_records?type=TXT&name=" .. ngx_escape_uri(fqdn)
  local records, err = list_all(self, path)
  if not records then
    return nil, err
  end
  for _, r in ipairs(records) do
    if same_content(r.content, content) then
      return r.id
    end
  end
  return nil
end

function _M:create_txt_record(zone, fqdn, content, comment)
  local body, err_body, err = request(self, "POST", "/zones/" .. zone.id .. "/dns_records", {
    type = "TXT",
    name = fqdn,
    content = content,
    ttl = 60,
    comment = comment,
  })
  if body then
    if type(body.result) ~= "table" or not body.result.id then
      return nil, "no record id in the response"
    end
    return body.result.id
  end

  -- a retry of the same challenge can find its own record
  if has_error_code(err_body, ERR_RECORD_EXISTS) then
    local id, ferr = self:find_txt_record(zone, fqdn, content)
    if not id then
      return nil, ferr or "identical record exists, but it was not found"
    end
    return id
  end

  return nil, err
end

function _M:delete_record(zone, record_id)
  local body, _, err, status = request(self, "DELETE",
    "/zones/" .. zone.id .. "/dns_records/" .. ngx_escape_uri(record_id))
  if body or status == 404 then
    return true
  end
  return nil, err
end

function _M:list_tagged_txt_records(zone, tag_prefix)
  local path = "/zones/" .. zone.id .. "/dns_records?type=TXT&comment.startswith=" ..
               ngx_escape_uri(tag_prefix)
  local records, err = list_all(self, path)
  if not records then
    return nil, err
  end

  local out = {}
  for _, r in ipairs(records) do
    -- filter again in case the API ignores the filter
    if type(r.comment) == "string" and r.comment:sub(1, #tag_prefix) == tag_prefix then
      out[#out + 1] = { id = r.id, name = r.name, comment = r.comment }
    end
  end
  return out
end

-- v1 interface, kept for existing callers

function _M:post_txt_record(fqdn, content)
  local zone, err = self:find_zone(fqdn)
  if not zone then
    return nil, "post_txt_record: " .. err
  end
  local id
  id, err = self:create_txt_record(zone, fqdn, content)
  if not id then
    return nil, "post_txt_record: " .. err
  end
  return true
end

-- With content, only the record with that content is deleted. Without it,
-- every TXT record with the name is deleted.
function _M:delete_txt_record(fqdn, content)
  local zone, err = self:find_zone(fqdn)
  if not zone then
    return nil, err
  end

  local records
  records, err = list_all(self, "/zones/" .. zone.id .. "/dns_records?type=TXT&name=" .. ngx_escape_uri(fqdn))
  if not records then
    return nil, err
  end

  for _, record in ipairs(records) do
    if record.name == fqdn and (not content or same_content(record.content, content)) then
      local _, derr = self:delete_record(zone, record.id)
      if derr then
        return nil, "delete_txt_record: " .. derr
      end
    end
  end

  return true
end

return _M
