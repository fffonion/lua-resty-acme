-- Test helpers for t/dns-01.t: an in-memory Cloudflare API that the test
-- server serves, and a fake resty.dns.resolver that reads the same records.
-- Test::Nginx runs one worker, so the fake API and the code under test share
-- this module and its state.

local cjson = require("cjson.safe")

local _M = {}

_M.TOKEN = "cf-test-token"

local state

-- Clears all state. The fake API pages its lists by page_size (default 2) to
-- test the pagination of the provider.
function _M.reset(opts)
  opts = opts or {}
  state = {
    zones = opts.zones or {
      { id = "z-example", name = "example.com", name_servers = { "ns1.cf.test", "ns2.cf.test" } },
      { id = "z-sub", name = "sub.example.com", name_servers = { "ns1.cf.test", "ns2.cf.test" } },
    },
    records = {},
    next_id = 0,
    page_size = opts.page_size or 2,
    requests = {},
    fail = {},
    -- name servers (by IP) that do not have the records yet
    lagging = {},
    ns_addresses = { ["ns1.cf.test"] = "192.0.2.1", ["ns2.cf.test"] = "192.0.2.2" },
    queried = {},
  }
  return state
end

function _M.state()
  return state
end

function _M.add_record(rec)
  state.next_id = state.next_id + 1
  rec.id = rec.id or ("r" .. state.next_id)
  rec.type = rec.type or "TXT"
  state.records[#state.records + 1] = rec
  return rec
end

function _M.find_records(name)
  local out = {}
  for _, r in ipairs(state.records) do
    if r.name == name then
      out[#out + 1] = r
    end
  end
  return out
end

-- Returns the logged requests that match the Lua pattern.
function _M.requests(pattern)
  local out = {}
  for _, r in ipairs(state.requests) do
    if not pattern or r:find(pattern) then
      out[#out + 1] = r
    end
  end
  return out
end

local function reply(status, body)
  ngx.status = status
  ngx.header["Content-Type"] = "application/json"
  ngx.print(cjson.encode(body))
  return ngx.exit(status)
end

local function api_error(status, code, message)
  return reply(status, { success = false, errors = { { code = code, message = message } } })
end

local function page(list, args)
  local size = state.page_size
  local p = tonumber(args.page) or 1
  local result = {}
  for i = (p - 1) * size + 1, math.min(p * size, #list) do
    result[#result + 1] = list[i]
  end
  return reply(200, {
    success = true,
    result = result,
    result_info = {
      page = p,
      per_page = size,
      count = #result,
      total_count = #list,
      total_pages = math.max(1, math.ceil(#list / size)),
    },
  })
end

-- The content handler of the fake API. Mount it at /client/v4/.
function _M.serve()
  local method = ngx.req.get_method()
  local path = ngx.var.uri:gsub("^/client/v4", "")
  local args = ngx.req.get_uri_args()
  state.requests[#state.requests + 1] = method .. " " .. path

  if ngx.var.http_authorization ~= "Bearer " .. _M.TOKEN then
    return api_error(403, 10000, "Authentication error")
  end

  if method == "GET" and path == "/zones" then
    local out = {}
    for _, z in ipairs(state.zones) do
      if z.name == args.name then
        out[#out + 1] = z
      end
    end
    return reply(200, { success = true, result = out, result_info = { page = 1, total_pages = 1 } })
  end

  local zone_id = path:match("^/zones/([^/]+)/dns_records$")
  if zone_id and method == "POST" then
    if state.fail.create then
      return api_error(500, 1000, "create failed")
    end
    ngx.req.read_body()
    local body = cjson.decode(ngx.req.get_body_data() or "")
    if type(body) ~= "table" then
      return api_error(400, 9207, "bad body")
    end
    for _, r in ipairs(state.records) do
      if r.zone_id == zone_id and r.name == body.name and r.content == body.content then
        return api_error(400, 81058, "An identical record already exists.")
      end
    end
    local rec = _M.add_record({
      zone_id = zone_id,
      type = body.type,
      name = body.name,
      content = body.content,
      comment = body.comment,
      ttl = body.ttl,
    })
    return reply(200, { success = true, result = rec })
  end

  if zone_id and method == "GET" then
    local prefix = args["comment.startswith"]
    local out = {}
    for _, r in ipairs(state.records) do
      if r.zone_id == zone_id
         and (not args.type or r.type == args.type)
         and (not args.name or r.name == args.name)
         and (not prefix or (r.comment and r.comment:sub(1, #prefix) == prefix)) then
        out[#out + 1] = r
      end
    end
    return page(out, args)
  end

  local zid, rid = path:match("^/zones/([^/]+)/dns_records/([^/]+)$")
  if zid and method == "DELETE" then
    if state.fail.delete then
      return api_error(500, 1000, "delete failed")
    end
    for i, r in ipairs(state.records) do
      if r.zone_id == zid and r.id == rid then
        table.remove(state.records, i)
        return reply(200, { success = true, result = { id = rid } })
      end
    end
    return api_error(404, 81044, "Record does not exist.")
  end

  return api_error(500, 0, "unexpected request " .. method .. " " .. path)
end

-- A fake resty.dns.resolver. A name server in state.lagging has no records.
local resolver = { TYPE_A = 1, TYPE_TXT = 16 }
resolver.__index = resolver

function resolver.new(_, opts)
  return setmetatable({ nameservers = opts.nameservers }, resolver)
end

function resolver:query(host)
  local ip = state.ns_addresses[host]
  if not ip then
    return nil, "no address for " .. host
  end
  return { { address = ip } }
end

function resolver:tcp_query(name)
  local key = table.concat(self.nameservers, ",")
  state.queried[key] = true
  local answers = {}
  for _, ns in ipairs(self.nameservers) do
    if state.lagging[ns] then
      return answers
    end
  end
  for _, r in ipairs(_M.find_records(name)) do
    answers[#answers + 1] = { name = r.name, txt = r.content }
  end
  return answers
end

-- Installs the fake resolver and points the Cloudflare provider to the fake
-- API of this server. Call it before the first require of the handler.
function _M.install()
  _M.reset()
  package.loaded["resty.dns.resolver"] = resolver

  local cloudflare = require("resty.acme.dns_provider.cloudflare")
  local endpoint = "http://127.0.0.1:" .. ngx.var.server_port .. "/client/v4"
  local new = cloudflare.new
  cloudflare.new = function(token)
    local api, err = new(token)
    if api then
      api.endpoint = endpoint
    end
    return api, err
  end
end

function _M.storage()
  ngx.shared.acme:flush_all()
  return require("resty.acme.storage.shm").new({ shm_name = "acme" })
end

-- Returns a handler with one Cloudflare account for the zones.
function _M.handler(zones, propagation, extra_accounts)
  local accounts = {
    { name = "cf", provider = "cloudflare", secret = _M.TOKEN, zones = zones or { "example.com" } },
  }
  for _, a in ipairs(extra_accounts or {}) do
    accounts[#accounts + 1] = a
  end

  local storage = _M.storage()
  local handler = require("resty.acme.challenge.dns-01").new(storage, {
    dns_propagation = propagation or { timeout = 1, interval = 0.1, nameservers = { "192.0.2.53" } },
  })
  assert(handler:update_dns_provider_info(accounts))
  return handler, storage
end

-- The expected TXT value for a key authorization.
function _M.txt_value(key_authorization)
  local digest = require("resty.openssl.digest")
  local dgst = assert(digest.new("sha256"):final(key_authorization))
  return require("ngx.base64").encode_base64url(dgst)
end

return _M
