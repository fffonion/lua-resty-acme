local http = require("resty.http")
local cjson = require("cjson")

local _M = {}
local mt = {__index = _M}

function _M.new(token)
  if not token or token == "" then
    return nil, "api token is needed"
  end

  local self = setmetatable({
    endpoint = "https://dynv6.com/api/v2",
    httpc = nil,
    token = token,
    zone = nil,
    headers = {
      ["Content-Type"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    }
  }, mt)

  self.httpc = http.new()
  return self
end

local function get_zone_id(self, fqdn)
  local url = self.endpoint .. "/zones"
  local resp, err = self.httpc:request_uri(url,
    {
      method = "GET",
      headers = self.headers
    }
  )
  if err then
    return nil, err
  end

  if resp and resp.status == 200 then
    -- [{
    --  "name":"domain.dynv6.net",
    --  "ipv4address":"",
    --  "ipv6prefix":"",
    --  "id":1,
    --  "createdAt":"2022-08-14T17:32:57+02:00",
    --  "updatedAt":"2022-08-14T17:32:57+02:00"
    -- }]
    local body = cjson.decode(resp.body)
    if not body then
      return nil, "json decode error"
    end

    -- the longest zone that contains the name on a label boundary
    local best
    for _, zone in ipairs(body) do
      local z = zone.name
      if type(z) == "string" and (fqdn == z or fqdn:sub(-#z - 1) == "." .. z)
         and (not best or #z > #best.name) then
        best = zone
      end
    end
    if best then
      self.zone = best.name
      return best.id
    end
  end

  return nil, "no matched dns zone found"
end

-- dynv6 stores the name relative to the zone, and "" for the apex
local function relative_name(fqdn, zone)
  return fqdn == zone and "" or fqdn:sub(1, -#zone - 2)
end

function _M:post_txt_record(fqdn, content)
  local zone_id, err = get_zone_id(self, fqdn)
  if err then
    return nil, "post_txt_record: " .. err
  end
  local url = self.endpoint .. "/zones/" .. zone_id .. "/records"
  local body = {
    ["type"] = "TXT",
    ["name"] = relative_name(fqdn, self.zone),
    ["data"] = content
  }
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

  if resp.status ~= 200 then
    return nil, "post_txt_record: dynv6 returned non 200 status: " .. resp.status .. " body: " .. resp.body
  end

  return true
end

-- dynv6 can return TXT data in quotes
local function same_content(data, content)
  return data == content or data == '"' .. content .. '"'
end

-- Returns the IDs of the TXT records with this name. With content, only the
-- record with that content matches.
local function get_record_ids(self, zone_id, fqdn, content)
  local url = self.endpoint .. "/zones/" .. zone_id .. "/records"
  local resp, err = self.httpc:request_uri(url,
    {
      method = "GET",
      headers = self.headers
    }
  )
  if err then
    return nil, err
  end

  if resp and resp.status == 200 then
    -- [{
    --   "type":"TXT",
    --   "name":"_acme-challenge",
    --   "data":"record_content",
    --   "priority":null,
    --   "flags":null,
    --   "tag":null,
    --   "weight":null,
    --   "port":null,
    --   "id":1,
    --   "zoneID":1
    -- }]
    local body = cjson.decode(resp.body)
    if not body then
      return nil, "json decode error"
    end

    local name = relative_name(fqdn, self.zone)
    local ids = {}
    for _, record in ipairs(body) do
      if record.type == "TXT" and record.name == name
         and (not content or same_content(record.data, content)) then
        ids[#ids+1] = record.id
      end
    end
    return ids
  end

  return nil, "no matched dns record found"
end

function _M:delete_txt_record(fqdn, content)
  local zone_id, err = get_zone_id(self, fqdn)
  if err then
    return nil, "delete_txt_record: " .. err
  end

  local record_ids, err = get_record_ids(self, zone_id, fqdn, content)
  if err then
    return nil, "delete_txt_record: " .. err
  end

  for _, record_id in ipairs(record_ids) do
      local url = self.endpoint .. "/zones/" .. zone_id .. "/records/" .. record_id
      local resp, err = self.httpc:request_uri(url,
        {
          method = "DELETE",
          headers = self.headers
        }
      )
      if err then
        return nil, err
      end

      -- dynv6 returns 204 on success, and 404 for a record that is already gone
      if resp.status ~= 204 and resp.status ~= 200 and resp.status ~= 404 then
        return nil, "delete_txt_record: dynv6 returned status " .. resp.status .. " body: " .. resp.body
      end
  end

  return true
end

return _M
