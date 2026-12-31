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
    fail = { delete_ids = {} },
    -- name servers (by IP) that do not have the records yet
    lagging = {},
    down = {},
    ns_addresses = { ["ns1.cf.test"] = "192.0.2.1", ["ns2.cf.test"] = "192.0.2.2" },
    queried = {},
    dynv6 = { zones = { { id = 1, name = "example.com" } }, records = {} },
    dnspod = { records = {}, fail_list = false },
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

-- A fake dynv6 API. Records have a name relative to the zone. Like the real
-- API, a delete returns 204 with no body.
local function serve_dynv6(method, path)
  local d = state.dynv6
  if method == "GET" and path == "/zones" then
    return reply(200, d.zones)
  end
  local zid = path:match("^/zones/(%d+)/records$")
  if method == "GET" and zid then
    local out = {}
    for _, r in ipairs(d.records) do
      if tostring(r.zoneID or 1) == zid then
        out[#out + 1] = r
      end
    end
    return reply(200, out)
  end
  if method == "POST" and zid then
    ngx.req.read_body()
    local rec = cjson.decode(ngx.req.get_body_data())
    rec.id = #d.records + 100
    rec.zoneID = tonumber(zid)
    d.records[#d.records + 1] = rec
    return reply(200, rec)
  end
  local rid = path:match("^/zones/%d+/records/(%d+)$")
  if method == "DELETE" and rid then
    for i, r in ipairs(d.records) do
      if tostring(r.id) == rid then
        table.remove(d.records, i)
        ngx.status = 204
        return ngx.exit(204)
      end
    end
    return reply(404, { error = "record not found" })
  end
  return reply(500, { error = "unexpected request " .. method .. " " .. path })
end

-- A fake DNSPod API: POST /<Action> with a JSON body.
local function serve_dnspod(path)
  ngx.req.read_body()
  local body = cjson.decode(ngx.req.get_body_data() or "") or {}
  local d = state.dnspod
  if path == "/Record.List" then
    if d.fail_list then
      return reply(200, { status = { code = "-1", message = "Login failed" } })
    end
    local out = {}
    for _, r in ipairs(d.records) do
      if r.sub_domain == body.sub_domain then
        out[#out + 1] = r
      end
    end
    return reply(200, { status = { code = "1" }, records = out })
  end
  if path == "/Record.Create" then
    if d.create_error then
      return reply(200, { status = d.create_error })
    end
    for _, r in ipairs(d.records) do
      if r.sub_domain == body.sub_domain and r.value == body.value then
        return reply(200, { status = { code = "104", message = "Record already exists" } })
      end
    end
    local rec = { id = #d.records + 100, type = body.record_type,
                  sub_domain = body.sub_domain, value = body.value }
    d.records[#d.records + 1] = rec
    return reply(200, { status = { code = "1" }, record = { id = rec.id } })
  end
  if path == "/Record.Remove" then
    if d.remove_error then
      return reply(200, { status = d.remove_error })
    end
    for i, r in ipairs(d.records) do
      if tostring(r.id) == tostring(body.record_id) then
        table.remove(d.records, i)
        return reply(200, { status = { code = "1" } })
      end
    end
    return reply(200, { status = { code = "8", message = "Invalid record id" } })
  end
  return reply(500, { status = { code = "0", message = "unexpected request " .. path } })
end

-- The content handler of the fake API. Mount it at /client/v4/.
function _M.serve()
  local method = ngx.req.get_method()
  local path = ngx.var.uri:gsub("^/client/v4", "")
  local args = ngx.req.get_uri_args()
  state.requests[#state.requests + 1] = method .. " " .. path

  local sub = path:match("^/dynv6(/.*)$")
  if sub then
    return serve_dynv6(method, sub)
  end
  sub = path:match("^/dnspod(/.*)$")
  if sub then
    return serve_dnspod(sub)
  end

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
        return api_error(400, state.exists_code or 81058, "An identical record already exists.")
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
    if state.fail.lose_create then
      -- the record exists, but the client does not get its ID
      return api_error(502, 1000, "response lost")
    end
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
    if state.fail.delete or state.fail.delete_ids[rid] then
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

-- A fake resty.dns.resolver. A name server in state.lagging has no records,
-- and a name server in state.down does not answer. Like lua-resty-dns with
-- no_random, each tcp_query call uses the next name server.
local resolver = { TYPE_A = 1, TYPE_TXT = 16 }
resolver.__index = resolver

-- Like lua-resty-dns, it rewrites each string entry of nameservers in place.
function resolver.new(_, opts)
  local hosts = {}
  for i, ns in ipairs(opts.nameservers) do
    if type(ns) ~= "table" then
      opts.nameservers[i] = { ns, 53 }
    end
    hosts[i] = opts.nameservers[i][1]
  end
  return setmetatable({ nameservers = hosts, cur = 0 }, resolver)
end

function resolver:query(host)
  local ip = state.ns_addresses[host]
  if not ip then
    return nil, "no address for " .. host
  end
  return { { address = ip } }
end

function resolver:tcp_query(name)
  self.cur = self.cur % #self.nameservers + 1
  local ns = self.nameservers[self.cur]
  state.queried[ns] = true
  if state.down[ns] then
    return nil, "failed to connect to TCP server " .. ns .. ":53: connection refused"
  end
  local answers = {}
  if state.lagging[ns] then
    return answers
  end
  for _, r in ipairs(_M.find_records(name)) do
    answers[#answers + 1] = { name = r.name, txt = r.content }
  end
  return answers
end

-- Returns a client with a stubbed order flow: one authorization with one
-- challenge of the type "fake-01". The fake handler calls register_fn and
-- cleanup_fn, and records each cleaned up token in client.cleaned.
function _M.stub_client(register_fn, cleanup_fn)
  local cleaned = {}
  local handler = {
    register_challenge = function() return register_fn() end,
    cleanup_challenge = function(_, token)
      cleaned[#cleaned + 1] = token
      if cleanup_fn then
        return cleanup_fn()
      end
    end,
  }
  local client = setmetatable({
    conf = {},
    account_thumbprint = "thumb",
    challenge_handlers = { ["fake-01"] = handler },
    cleaned = cleaned,
  }, { __index = require("resty.acme.client") })
  client.new_order = function()
    return { authorizations = { "authz1" }, finalize = "finalize" }, { location = "order" }
  end
  client.post = function()
    return {
      identifier = { value = "example.com" },
      challenges = { { type = "fake-01", status = "pending", token = "tok1", url = "chal1" } },
    }, {}
  end
  return client
end

-- Installs the fake resolver and points the Cloudflare provider to the fake
-- API of this server. Call it before the first require of the handler.
function _M.install()
  _M.reset()
  package.loaded["resty.dns.resolver"] = resolver

  local base = "http://127.0.0.1:" .. ngx.var.server_port .. "/client/v4"
  for provider, endpoint in pairs({
    cloudflare = base,
    dynv6 = base .. "/dynv6",
    ["dnspod-intl"] = base .. "/dnspod",
  }) do
    local module = require("resty.acme.dns_provider." .. provider)
    local new = module.new
    module.new = function(token)
      local api, err = new(token)
      if api then
        api.endpoint = endpoint
      end
      return api, err
    end
  end
end

function _M.storage()
  ngx.shared.acme:flush_all()
  return require("resty.acme.storage.shm").new({ shm_name = "acme" })
end

-- Returns a handler with these accounts.
function _M.handler_with(accounts, propagation)
  local storage = _M.storage()
  local handler = require("resty.acme.challenge.dns-01").new(storage, {
    dns_propagation = propagation or { timeout = 1, interval = 0.1, nameservers = { "192.0.2.53" } },
  })
  assert(handler:update_dns_provider_info(accounts))
  return handler, storage
end

-- Returns a handler with one Cloudflare account for the zones.
function _M.handler(zones, propagation, extra_accounts)
  local accounts = {
    { name = "cf", provider = "cloudflare", secret = _M.TOKEN, zones = zones or { "example.com" } },
  }
  for _, a in ipairs(extra_accounts or {}) do
    accounts[#accounts + 1] = a
  end
  return _M.handler_with(accounts, propagation)
end

-- Installs a v1 provider "fakev1" that writes to the fake records. delete
-- calls fn(fqdn, content) when it is set.
function _M.install_v1(delete)
  package.loaded["resty.acme.dns_provider.fakev1"] = {
    new = function()
      return {
        post_txt_record = function(_, fqdn, content)
          _M.add_record({ name = fqdn, content = content })
          return true
        end,
        delete_txt_record = function(_, fqdn, content)
          if delete then
            return delete(fqdn, content)
          end
          state.records = {}
          return true
        end,
      }
    end,
  }
end

-- The expected TXT value for a key authorization.
function _M.txt_value(key_authorization)
  local digest = require("resty.openssl.digest")
  local dgst = assert(digest.new("sha256"):final(key_authorization))
  return require("ngx.base64").encode_base64url(dgst)
end

return _M
