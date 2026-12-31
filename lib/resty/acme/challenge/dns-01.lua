local util = require("resty.acme.util")
local digest = require("resty.openssl.digest")
local resolver = require("resty.dns.resolver")
local base64 = require("ngx.base64")
local cjson = require("cjson.safe")
local log = util.log
local encode_base64url = base64.encode_base64url

local ngx_now = ngx.now
local ngx_sleep = ngx.sleep
local ngx_update_time = ngx.update_time

local _M = {}
local mt = {__index = _M}

-- error categories, returned as the second value of register_challenge
local CATEGORY_PROVIDER = "dns_provider"
local CATEGORY_PROPAGATION = "dns_propagation"

local DEFAULT_NAMESERVERS = {"8.8.8.8", "8.8.4.4"}
local DEFAULT_PROPAGATION_TIMEOUT = 300
local DEFAULT_PROPAGATION_INTERVAL = 5
local DEFAULT_RECORD_TAG = "lua-resty-acme"

-- The tracking entry must outlive any order. The sweeper removes it earlier.
local TRACKING_TTL = 7 * 86400
local TRACKING_KEY_PREFIX = "dns-01:"

_M.TRACKING_KEY_PREFIX = TRACKING_KEY_PREFIX

function _M.new(storage, conf)
  conf = conf or {}
  local propagation = conf.dns_propagation or {}

  local self = setmetatable({
    storage = storage,
    -- dns_provider_accounts_mapping = {
    --   ["*.domain.com"] = {
    --     provider = "cloudflare",
    --     secret = "token"
    --   },
    --   ["www.domain.com"] = {
    --     provider = "dynv6",
    --     secret = "token"
    --   }
    -- }
    dns_provider_accounts_mapping = {},
    -- accounts that declare zones; they match on label boundaries
    dns_provider_zone_accounts = {},
    dns_provider_accounts_by_name = {},
    dns_provider_modules = {},
    propagation_timeout = propagation.timeout or DEFAULT_PROPAGATION_TIMEOUT,
    propagation_interval = propagation.interval or DEFAULT_PROPAGATION_INTERVAL,
    propagation_nameservers = propagation.nameservers,
    propagation_authoritative = propagation.authoritative,
    propagation_resolve = propagation.resolve,
    record_tag = conf.dns_record_tag or DEFAULT_RECORD_TAG,
  }, mt)
  return self
end

local function calculate_txt_record(keyauthorization)
  local dgst = assert(digest.new("sha256"):final(keyauthorization))
  local txt_record = encode_base64url(dgst)
  return txt_record
end

local function tracking_key(token)
  return TRACKING_KEY_PREFIX .. token
end

local function strip_wildcard(domain)
  if domain:sub(1, 2) == "*." then
    return domain:sub(3)
  end
  return domain
end

-- Returns true if name equals zone or is a subdomain of zone. The match is on
-- label boundaries, so "badexample.com" is not inside "example.com".
local function in_zone(name, zone)
  if name == zone then
    return true
  end
  local zl = #zone
  return #name > zl + 1
     and name:sub(-zl) == zone
     and name:sub(-zl - 1, -zl - 1) == "."
end
_M.in_zone = in_zone

-- lua-resty-dns rewrites each string entry of nameservers in place. Give it a
-- copy, so that the configuration and DEFAULT_NAMESERVERS stay unchanged.
local function copy_list(list)
  local out = {}
  for i, v in ipairs(list) do
    out[i] = v
  end
  return out
end

local function now()
  ngx_update_time()
  return ngx_now()
end

-- Returns the account and, for an account with zones, the closest zone.
local function choose_account(self, domain)
  -- The CA can return the identifier in lowercase, and DNS names are
  -- case-insensitive
  local account = self.dns_provider_accounts_mapping[domain:lower()]
  if account then
    return account
  end

  local name = strip_wildcard(domain):lower()
  local best_account, best_zone
  for _, acc in ipairs(self.dns_provider_zone_accounts) do
    for _, zone in ipairs(acc.zones) do
      zone = zone:lower()
      if in_zone(name, zone) and (not best_zone or #zone > #best_zone) then
        best_account, best_zone = acc, zone
      end
    end
  end

  if best_account then
    return best_account, best_zone
  end

  return nil, nil, "no dns provider account configured for domain " .. domain
end

local function new_provider(self, account)
  local module = self.dns_provider_modules[account.provider]
  if not module then
    return nil, "provider " .. account.provider .. " is not loaded"
  end

  local api, err = module.new(account.secret)
  if not api then
    return nil, "dns provider init error: " .. (err or "unknown")
  end
  return api
end

local function supports_v2(api)
  return type(api.find_zone) == "function"
     and type(api.create_txt_record) == "function"
     and type(api.delete_record) == "function"
end

local function resolve_host(self, host)
  if self.propagation_resolve then
    return self.propagation_resolve(host)
  end

  local r, err = resolver:new{
    nameservers = copy_list(self.propagation_nameservers or DEFAULT_NAMESERVERS),
    retrans = 2,
    timeout = 2000,
  }
  if not r then
    return nil, "failed to instantiate the resolver: " .. err
  end
  local answers
  answers, err = r:query(host, { qtype = r.TYPE_A })
  if not answers then
    return nil, err
  end
  for _, ans in ipairs(answers) do
    if ans.address then
      return ans.address
    end
  end
  return nil, "no A record for " .. host
end

-- Returns the groups of name servers to check. Each group must have the record.
local function nameserver_groups(self, zone)
  if self.propagation_authoritative and zone and type(zone.nameservers) == "table"
     and #zone.nameservers > 0 then
    local groups = {}
    for _, host in ipairs(zone.nameservers) do
      local ip, err = resolve_host(self, host)
      if ip then
        groups[#groups + 1] = { ip }
      else
        log(ngx.WARN, "failed to resolve name server ", host, ": ", err)
      end
    end
    if #groups > 0 then
      return groups
    end
    log(ngx.WARN, "no authoritative name server resolved for zone ", zone.name,
                  ", using the configured resolvers")
  end

  return { self.propagation_nameservers or DEFAULT_NAMESERVERS }
end

local function query_txt(nameservers, record_name, expected)
  local r, err = resolver:new{
    nameservers = copy_list(nameservers),
    retrans = 2,
    timeout = 2000,
    no_random = true,
  }
  if not r then
    return false, "failed to instantiate the resolver: " .. err
  end
  -- tcp_query does not retry, and each call uses the next name server. So
  -- the first server that answers decides.
  local answers
  for _ = 1, #nameservers do
    answers, err = r:tcp_query(record_name, { qtype = r.TYPE_TXT })
    if answers then
      break
    end
  end
  if not answers then
    return false, "failed to query the DNS server: " .. err
  end
  if answers.errcode then
    return false, "server returned error code: " .. answers.errcode .. ": " .. (answers.errstr or "nil")
  end
  for _, ans in ipairs(answers) do
    local txt = ans.txt
    if type(txt) == "table" then
      txt = table.concat(txt)
    end
    if txt == expected then
      return true
    end
  end
  return false, "txt record mismatch"
end

local function verify_txt_record(groups, record_name, expected)
  for _, nameservers in ipairs(groups) do
    local ok, err = query_txt(nameservers, record_name, expected)
    if not ok then
      return false, err
    end
  end
  log(ngx.DEBUG, "verify txt record ok: ", record_name)
  return true
end

local function wait_propagation(self, groups, record_name, expected)
  local deadline = now() + self.propagation_timeout
  log(ngx.INFO, "waiting up to ", self.propagation_timeout,
                " seconds for dns record propagation on ", record_name)

  while true do
    local ok, err = verify_txt_record(groups, record_name, expected)
    if ok then
      return true
    end

    if now() + self.propagation_interval > deadline then
      return nil, "timeout (" .. self.propagation_timeout .. "s) exceeded to verify txt record, " ..
                  "latest error was: " .. (err or "nil")
    end

    log(ngx.DEBUG, "unable to verify txt record, last error was: ", err,
                   ", retrying in ", self.propagation_interval, " seconds")
    ngx_sleep(self.propagation_interval)
  end
end

function _M:update_dns_provider_info(dns_provider_accounts)
  self.dns_provider_accounts_mapping = {}
  self.dns_provider_zone_accounts = {}
  self.dns_provider_accounts_by_name = {}
  self.dns_provider_accounts = dns_provider_accounts
  self.dns_provider_modules = {}

  for i, account in ipairs(dns_provider_accounts) do
    if not account.name then
      return nil, "#" .. i .. " element in dns_provider_accounts doesn't have a name"
    end
    if not account.secret then
      return nil, "dns provider account " .. account.name .." doesn't have a secret"
    end
    if not account.provider then
      return nil, "dns provider account " .. account.name .." doesn't have a provider"
    end
    if not account.domains and not account.zones then
      return nil, "dns provider account " .. account.name .." doesn't have domains or zones"
    end

    if not self.dns_provider_modules[account.provider] then
      local ok, perr = pcall(require, "resty.acme.dns_provider." .. account.provider)
      if not ok then
        return nil, "dns provider " .. account.provider .. " failed to load: " .. perr
      end

      self.dns_provider_modules[account.provider] = perr
    end

    -- a tracking entry refers to its account by name
    if self.dns_provider_accounts_by_name[account.name] then
      return nil, "duplicate dns provider account name " .. account.name
    end
    self.dns_provider_accounts_by_name[account.name] = account

    for _, domain in ipairs(account.domains or {}) do
      self.dns_provider_accounts_mapping[domain:lower()] = account
    end

    if account.zones and #account.zones > 0 then
      self.dns_provider_zone_accounts[#self.dns_provider_zone_accounts + 1] = account
    end
  end

  return true
end

-- An entry expires TRACKING_TTL after its newest record. A rewrite after a
-- failed delete must not extend it, or an entry that always fails stays forever.
local function tracking_ttl(entry)
  local newest = 0
  for _, rec in ipairs(entry.records) do
    newest = math.max(newest, rec.created_at or 0)
  end
  return math.max(math.ceil(newest + TRACKING_TTL - now()), 1)
end

local function save_tracking(self, token, entry)
  return self.storage:set(tracking_key(token), cjson.encode(entry), tracking_ttl(entry))
end

local function load_tracking(self, key)
  local data, err = self.storage:get(key)
  if err then
    return nil, err
  end
  if not data then
    return nil
  end
  local entry = cjson.decode(data)
  if type(entry) ~= "table" or type(entry.records) ~= "table" then
    return nil, "malformed tracking entry " .. key
  end
  return entry
end

local function do_delete_tracked_record(self, rec)
  local account = self.dns_provider_accounts_by_name[rec.account]
  if not account then
    return nil, "dns provider account " .. tostring(rec.account) .. " is not configured"
  end

  local api, err = new_provider(self, account)
  if not api then
    return nil, err
  end

  if rec.v1 then
    -- The v1 interface deletes by name. A provider that accepts the content
    -- as the second argument deletes only the record of this challenge.
    return api:delete_txt_record(rec.fqdn, rec.content)
  end

  local zone = { id = rec.zone_id, name = rec.zone }
  local record_id = rec.record_id
  if not record_id then
    -- The create request failed, or its response was lost. The record can
    -- exist anyway, so look for it by its content.
    if not rec.content or type(api.find_txt_record) ~= "function" then
      -- the provider tag sweep finds such a record later
      return true
    end
    local err
    record_id, err = api:find_txt_record(zone, rec.fqdn, rec.content)
    if err then
      return nil, err
    end
    if not record_id then
      return true
    end
    -- a retry after a failed delete does not search again
    rec.record_id = record_id
  end

  return api:delete_record(zone, record_id)
end

-- A provider can raise an error. Catch it, so that one record cannot stop
-- the cleanup or the sweep of the others.
local function delete_tracked_record(self, rec)
  local ok, res, err = pcall(do_delete_tracked_record, self, rec)
  if not ok then
    return nil, tostring(res)
  end
  return res, err
end

local function register_one(self, entry, token, response, domain)
  local account, zone_name, err = choose_account(self, domain)
  if not account then
    return err, CATEGORY_PROVIDER
  end

  local api
  api, err = new_provider(self, account)
  if not api then
    return err .. " for domain " .. domain, CATEGORY_PROVIDER
  end

  local txt_record_name = "_acme-challenge." .. strip_wildcard(domain)
  local txt_record_content = calculate_txt_record(response)
  log(ngx.DEBUG, "calculated txt record: ", txt_record_content, " for domain: ", domain)

  local rec = {
    account = account.name,
    fqdn = txt_record_name,
    -- the content is public: the CA reads it from DNS
    content = txt_record_content,
    created_at = now(),
  }

  local zone
  if supports_v2(api) then
    zone, err = api:find_zone(zone_name or txt_record_name)
    if not zone then
      return "failed to find dns zone for " .. txt_record_name .. ": " .. (err or "unknown"),
             CATEGORY_PROVIDER
    end
    if zone_name and zone.name:lower() ~= zone_name then
      return "zone " .. zone_name .. " is not a zone in the dns provider account",
             CATEGORY_PROVIDER
    end

    rec.zone = zone.name
    rec.zone_id = zone.id

    -- Save the entry before the record exists. A crash between both steps
    -- then leaves an entry without a record, and never a record without a trace.
    entry.records[#entry.records + 1] = rec
    err = save_tracking(self, token, entry)
    if err then
      return "failed to save dns record tracking: " .. err, CATEGORY_PROVIDER
    end

    local comment = self.record_tag .. " " .. math.floor(rec.created_at)
    local record_id
    record_id, err = api:create_txt_record(zone, txt_record_name, txt_record_content, comment)
    if not record_id then
      return "failed to create txt record " .. txt_record_name .. ": " .. (err or "unknown"),
             CATEGORY_PROVIDER
    end

    rec.record_id = record_id
    err = save_tracking(self, token, entry)
    if err then
      log(ngx.WARN, "failed to save dns record tracking: ", err)
    end

  else
    rec.v1 = true
    entry.records[#entry.records + 1] = rec
    err = save_tracking(self, token, entry)
    if err then
      return "failed to save dns record tracking: " .. err, CATEGORY_PROVIDER
    end

    local _
    _, err = api:post_txt_record(txt_record_name, txt_record_content)
    if err then
      return "failed to create txt record " .. txt_record_name .. ": " .. err, CATEGORY_PROVIDER
    end
  end

  local ok
  ok, err = wait_propagation(self, nameserver_groups(self, zone),
                             txt_record_name, txt_record_content)
  if not ok then
    return err, CATEGORY_PROPAGATION
  end

  log(ngx.INFO, "txt record for ", txt_record_name, " verified")
end

-- identifier is the domain of the authorization that owns this challenge. An
-- older caller does not pass it; the handler then serves every domain.
function _M:register_challenge(token, response, domains, identifier)
  local targets = identifier and { identifier } or domains

  -- A retry with the same token must not drop the records of the earlier try
  local entry, err = load_tracking(self, tracking_key(token))
  if err then
    return err, CATEGORY_PROVIDER
  end
  entry = entry or { records = {} }

  for _, domain in ipairs(targets) do
    local err, category = register_one(self, entry, token, response, domain)
    if err then
      return err, category
    end
  end
end

function _M:cleanup_challenge(token, _--[[domains]], _--[[identifier]])
  local key = tracking_key(token)
  local entry, err = load_tracking(self, key)
  if err then
    return err
  end
  if not entry then
    return
  end

  local errs, failed = nil, {}
  for _, rec in ipairs(entry.records) do
    local _, derr = delete_tracked_record(self, rec)
    if derr then
      failed[#failed + 1] = rec
      errs = (errs and errs .. "; " or "") .. "failed to delete txt record " .. rec.fqdn .. ": " .. derr
    end
  end

  -- keep the records that failed, so that the sweeper tries them again
  if errs then
    entry.records = failed
    save_tracking(self, token, entry)
    return errs
  end

  return self.storage:delete(key)
end

local function parse_tag_time(self, comment)
  local prefix = self.record_tag .. " "
  if type(comment) ~= "string" or comment:sub(1, #prefix) ~= prefix then
    return nil
  end
  return tonumber(comment:sub(#prefix + 1))
end

-- The zones to sweep for an account. A configured zone must be a zone of the
-- provider. For a domain, the provider finds the zone that contains it.
local function sweep_targets(account)
  local targets = {}
  for _, zone in ipairs(account.zones or {}) do
    targets[#targets + 1] = { name = zone:lower(), exact = true }
  end
  for _, domain in ipairs(account.domains or {}) do
    targets[#targets + 1] = { name = strip_wildcard(domain):lower() }
  end
  return targets
end

-- Deletes the old tagged records in the zones of one account. Returns the
-- number of deleted records, and adds the errors to errs.
local function sweep_account(self, account, cutoff, swept, errs)
  local api, err = new_provider(self, account)
  if not api then
    errs[#errs + 1] = err
    return 0
  end
  if not supports_v2(api) or type(api.list_tagged_txt_records) ~= "function" then
    return 0
  end

  local deleted = 0
  for _, target in ipairs(sweep_targets(account)) do
    local zone, zerr = api:find_zone(target.name)
    if not zone then
      errs[#errs + 1] = "failed to find dns zone " .. target.name .. ": " .. (zerr or "unknown")
    elseif target.exact and zone.name:lower() ~= target.name then
      errs[#errs + 1] = "zone " .. target.name .. " is not a zone in the dns provider account"
    elseif not swept[zone.id] then
      local records, rerr = api:list_tagged_txt_records(zone, self.record_tag .. " ")
      if not records then
        errs[#errs + 1] = "failed to list txt records in " .. zone.name .. ": " .. (rerr or "unknown")
      else
        swept[zone.id] = true
      end
      for _, rec in ipairs(records or {}) do
        local created_at = parse_tag_time(self, rec.comment)
        if created_at and created_at < cutoff then
          local _, derr = api:delete_record(zone, rec.id)
          if derr then
            errs[#errs + 1] = "failed to delete txt record " .. rec.name .. ": " .. derr
          else
            deleted = deleted + 1
          end
        end
      end
    end
  end
  return deleted
end

-- Deletes the records of interrupted orders. A record is stale when it is
-- older than max_age seconds. Use a max_age that is longer than any order.
-- Returns the number of deleted records, and a string with the errors or nil.
function _M:sweep(max_age)
  local deleted, errs = 0, {}
  local cutoff = now() - max_age

  local keys, err = self.storage:list(TRACKING_KEY_PREFIX)
  if err then
    errs[#errs + 1] = "failed to list tracking entries: " .. err
  end

  for _, key in ipairs(keys or {}) do
    local entry, lerr = load_tracking(self, key)
    if lerr then
      errs[#errs + 1] = lerr
    elseif entry then
      local stale = true
      for _, rec in ipairs(entry.records) do
        if (rec.created_at or 0) > cutoff then
          stale = false
          break
        end
      end

      if stale then
        local failed = {}
        for _, rec in ipairs(entry.records) do
          local _, derr = delete_tracked_record(self, rec)
          if derr then
            failed[#failed + 1] = rec
            errs[#errs + 1] = "failed to delete txt record " .. rec.fqdn .. ": " .. derr
          elseif rec.record_id or rec.v1 then
            deleted = deleted + 1
          end
        end
        if #failed == 0 then
          self.storage:delete(key)
        else
          entry.records = failed
          self.storage:set(key, cjson.encode(entry), tracking_ttl(entry))
        end
      end
    end
  end

  -- The provider tags find the records whose tracking entry is lost, for
  -- example in shm storage after a restart. Visit each zone once.
  local swept = {}
  for _, account in ipairs(self.dns_provider_accounts or {}) do
    local ok, res = pcall(sweep_account, self, account, cutoff, swept, errs)
    if ok then
      deleted = deleted + res
    else
      errs[#errs + 1] = tostring(res)
    end
  end

  if #errs > 0 then
    return deleted, table.concat(errs, "; ")
  end
  return deleted
end

return _M
