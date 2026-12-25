local lrucache = require "resty.lrucache"
local acme = require "resty.acme.client"
local util = require "resty.acme.util"
local openssl = require "resty.acme.openssl"
local json = require "cjson"
local ssl = require "ngx.ssl"

local log = util.log
local ngx_ERR = ngx.ERR
local ngx_WARN = ngx.WARN
local ngx_INFO = ngx.INFO
local ngx_DEBUG = ngx.DEBUG
local null = ngx.null

local AUTOSSL = {}

local default_config = {
  -- accept term of service https://letsencrypt.org/repository/
  tos_accepted = false,
  -- if using the let's encrypt staging API
  staging = false,
  -- the path to account private key in PEM format
  account_key_path = nil,
  -- the account email to register
  account_email = nil,
  -- number of certificate cache, per type
  cache_size = 100,
  domain_key_paths = {
    -- the global domain RSA private key
    rsa = nil,
    -- the global domain ECC private key
    ecc = nil,
  },
  -- the private key algorithm to use, can be one or both of
  -- 'rsa' and 'ecc'
  domain_key_types = { 'rsa' },
  -- restrict registering new cert only with domain defined in this table
  domain_whitelist = nil,
  -- restrict registering new cert only with domain checked by this function
  domain_whitelist_callback = nil,
  -- certificate failure cooloff period, in seconds
  failure_cooloff = 300,
  -- certificate failure cooloff function, receives domain name and attempt count, should return cooloff period in seconds
  failure_cooloff_callback = nil,
  -- the threshold to renew a cert before it expires, in seconds
  renew_threshold = 7 * 86400,
  -- also renew a cert when the CA suggests it, if the CA supports ACME Renewal Information (RFC 9773)
  renewal_info = true,
  -- interval to check cert renewal, in seconds
  renew_check_interval = 6 * 3600,
  -- the store certificates
  storage_adapter = "shm",
  -- the storage config passed to storage adapter
  storage_config = {
    shm_name = 'acme',
  },
  -- the challenge types enabled
  enabled_challenge_handlers = { 'http-01' },
  -- time to wait before signaling ACME server to validate in seconds
  challenge_start_delay = 0,
  -- if true, the request to nginx waits until the cert has been generated and it is used right away
  blocking = false,
  -- if true, the certificate for domain not in whitelist will be deleted from storage
  enabled_delete_not_whitelisted_domain = false,
  -- the dict of dns providers, each provider should have following struct:
  -- {
  --   name = "prod_account",
  --   provider = "provider_name", -- "cloudflare" or "dynv6"
  --   secret  = "the api key or token",
  --   domains = { "example.com", "*.example.com" }, -- the list of domains that can be used with this provider
  -- }
  dns_provider_accounts = {},
  -- if enabled, wildcard domains like *.example.com will be created as SAN and CN will be example.com
  wildcard_domain_in_san = false,
}

local domain_pkeys = {}

local domain_key_types, domain_key_types_count
local domain_whitelist, domain_whitelist_callback, domain_wildcard_matcher
local failure_cooloff_callback

--[[
  certs_cache = {
    rsa = {
      LRUCACHE
    },
  }
]]
local certs_cache = {}
local CERTS_CACHE_TTL = 3600
local CERTS_CACHE_NEG_TTL = 5
local CERTS_LOCK_TTL = 300


local update_cert_lock_key_prefix = "update_lock:"
local domain_cache_key_prefix = "domain:"
local account_private_key_prefix = "account_key:"
local certificate_failure_lock_key_prefix = "failure_lock:"
local certificate_failure_count_prefix = "failed_attempts:"
local renewal_info_key_prefix = "renewal_info:"

local reserved_words_re = table.concat({
  update_cert_lock_key_prefix,
  domain_cache_key_prefix,
  account_private_key_prefix,
  certificate_failure_lock_key_prefix,
  certificate_failure_count_prefix,
  renewal_info_key_prefix,
}, '|')
reserved_words_re = "^(" .. reserved_words_re .. ")"

function AUTOSSL.get_cert_from_cache(domain, typ)
  return certs_cache[typ]:get(domain)
end

-- get cert from storage
local function get_certkey(domain, typ)
  local domain_key = domain_cache_key_prefix .. typ .. ":" .. domain
  local serialized, err = AUTOSSL.storage:get(domain_key)
  if err then
    return nil, "failed to read from storage err: " .. err
  end
  if not serialized then
    -- not found
    return nil, nil -- silently ignored
  end

  local deserialized = json.decode(serialized)
  if not deserialized then
    return nil, "failed to deserialize cert key from storage"
  end
  return deserialized, nil
end

-- get cert and key cdata with caching
local function get_certkey_parsed(domain, typ)
  local data, data_staled, _ --[[flags]] = AUTOSSL.get_cert_from_cache(domain, typ)

  if data then
    return data, nil
  end

  -- pull from storage
  local cache, err_ret
  while true do -- luacheck: ignore
    local deserialized, err = get_certkey(domain, typ)
    if err then
      err_ret = "failed to read from storage err: " .. err
      break
    end
    if not deserialized then
      -- not found
      break
    end

    local pkey, err = ssl.parse_pem_priv_key(deserialized.pkey)
    if err then
      err_ret = "failed to parse PEM key from storage " .. err
      break
    end
    local cert, err = ssl.parse_pem_cert(deserialized.cert)
    if err then
      err_ret = "failed to parse PEM cert from storage " .. err
      break
    end
    cache = {
      pkey = pkey,
      cert = cert
    }
    break
  end
  -- fill in local cache
  if cache then
    certs_cache[typ]:set(domain, cache, CERTS_CACHE_TTL)
  elseif err_ret and data_staled then
    log(ngx_WARN, err_ret, ", serving staled cert for ", domain)
    return data_staled, nil
  else
    certs_cache[typ]:set(domain, null, CERTS_CACHE_NEG_TTL)
  end
  return cache, err_ret
end

local function update_cert_handler(data)
  log(ngx_DEBUG, "run update_cert_handler")

  local domain = data.domain
  local typ = data.type
  local domain_cache_key = domain_cache_key_prefix .. typ .. ":" .. domain
  local pkey

  if data.renew then
    local certkey, err = get_certkey(domain, typ)
    if err then
      log(ngx_ERR, "failed to read ", typ, " cert for domain: ", err)
    elseif not certkey or certkey == null then
      log(ngx_INFO, "trying to renew ", typ, " cert for domain which does not exist, creating new one")
    else
      pkey = certkey.pkey
    end
  else
    -- if defined, use the global (single) domain key
    pkey = domain_pkeys[typ]
  end

  log(ngx_INFO, "order ", typ, " cert for ", domain)

  if not pkey then
    local t = ngx.now()
    if typ == 'rsa' then
      pkey = util.create_pkey(4096, 'RSA')
    elseif typ == 'ecc' then
      pkey = util.create_pkey(nil, 'EC', 'prime256v1')
    else
      return "unknown key type: " .. typ
    end
    ngx.update_time()
    log(ngx_INFO, ngx.now() - t,  "s spent in creating new ", typ, " private key")
  end

  -- create example.com automatically if we are creating *.example.com
  local alt_domain
  if domain:sub(1, 1) == "*" and AUTOSSL.config.wildcard_domain_in_san then
    alt_domain = domain
    domain = domain:sub(3)
    log(ngx_INFO, "creating wildcard domain certificate using SAN")
  end

  local cert, err
  if data.replaces then
    cert, err = AUTOSSL.client:renew_certificate(data.replaces, pkey, domain, alt_domain)
  else
    cert, err = AUTOSSL.client:order_certificate(pkey, domain, alt_domain)
  end
  if err then
    log(ngx_ERR, "error updating cert for ", domain, " err: ", err)
    return err
  end

  local serialized = json.encode({
    domain = domain,
    pkey = pkey,
    cert = cert,
    type = typ,
    updated = ngx.now(),
  })

  local err = AUTOSSL.storage:set(domain_cache_key, serialized)
  if err then
    log(ngx_ERR, "error storing cert and key to storage ", err)
    return err
  end

  log(ngx_INFO, "new ", typ, " cert for ", domain, " is saved")

  local lock_key = update_cert_lock_key_prefix .. domain
  local err = AUTOSSL.storage:delete(lock_key)
  if err then
    log(ngx.WARN,
      "unable to delete lock key ", lock_key, ": ", err,
      ", certs for other type may be blocked until lock expired")
  end

end

-- locked wrapper for update_cert_handler
function AUTOSSL.update_cert(data)
  if not AUTOSSL.client_initialized then
    local err = AUTOSSL.client:init()
    if err then
      log(ngx_ERR, "error during acme init: ", err)
      return
    end
    local _ --[[kid]], err = AUTOSSL.client:new_account()
    if err then
      log(ngx_ERR, "error during acme login: ", err)
      return
    end
    AUTOSSL.client_initialized = true
  end

  if not AUTOSSL.is_domain_whitelisted(data.domain, true, data.renew) then
    return "cert update is not allowed for domain " .. data.domain
  end


  -- If its failed in the past and its still cooling down
  -- we dont do anything right now
  local failure_lock_key = certificate_failure_lock_key_prefix .. data.domain
  local failure_lock, _ = AUTOSSL.storage:get(failure_lock_key)
  if failure_lock then
    local now = ngx.now()
    local remaining = failure_lock - now
    ngx.log(ngx.INFO, "failure lock key exists for another ", remaining, " seconds. Not updating ", data.domain, " right now")
    return nil
  end

  -- Note that we lock regardless of key types
  -- Let's encrypt tends to have a (undocumented?) behaviour that if
  -- you submit an order with different CSR while the previous order is still pending
  -- you will get the previous order (with `expires` capped to an integer second).
  local lock_key = update_cert_lock_key_prefix .. data.domain
  local err = AUTOSSL.storage:add(lock_key, "1", CERTS_LOCK_TTL)
  if err then
    log(ngx.INFO,
      "update is already running (lock key ", lock_key, " exists), current type ", data.type)
    return nil
  end

  err = update_cert_handler(data)

  local failure_count_key = certificate_failure_count_prefix .. data.domain
  if err then
    local count_storage, _ = AUTOSSL.storage:get(failure_count_key)
    local count = (count_storage or 0) + 1
    AUTOSSL.storage:set(failure_count_key, count)
    local cooloff = AUTOSSL.config.failure_cooloff
    if failure_cooloff_callback then
      cooloff = failure_cooloff_callback(data.domain, count)
    end
    local now = ngx.now()
    AUTOSSL.storage:add(failure_lock_key, now + cooloff, cooloff)
  else
    AUTOSSL.storage:set(failure_count_key, 0)
  end

  -- yes we don't release lock, but wait it to expire after negative cache is cleared
  return err
end

-- returns the time window in which the CA suggests to renew the cert. The second value is
-- false if the CA can't be asked for other certs either
local function get_renewal_window(key, cert)
  local cert_id, err = util.get_cert_id(cert)
  if not cert_id then
    log(ngx_WARN, "can't get renewal information for ", key, ": ", err)
    -- luaossl can't read extensions
    return nil, openssl.x509.new(cert).get_extension ~= nil
  end

  local storage_key = renewal_info_key_prefix .. key
  local serialized = AUTOSSL.storage:get(storage_key)
  local window = serialized and json.decode(serialized)
  if window and window.cert_id == cert_id then
    return window, true
  end

  local client = AUTOSSL.client
  if not client.directory then
    local err = client:init()
    if err then
      log(ngx_WARN, "can't get renewal information: ", err)
      return nil, false
    end
  end
  if not client.directory["renewalInfo"] then
    return nil, false
  end

  local info, err, status = client:get_renewal_info(cert)
  if not info then
    log(ngx_WARN, "can't get renewal information for ", key, ": ", err)
    return nil, status ~= nil and status < 429
  end
  if info.explanation_url then
    log(ngx_INFO, "the renewal window of ", key, " is explained at ", info.explanation_url)
  end

  info.cert_id = cert_id
  local err = AUTOSSL.storage:set(storage_key, json.encode(info), info.retry_after)
  if err then
    log(ngx_WARN, "failed to store renewal information for ", key, ": ", err)
  end
  return info, true
end

function AUTOSSL.check_renew(premature)

  -- According to docs in https://github.com/openresty/lua-nginx-module#ngxtimerat, a premature
  -- timer expiration occurs when the nginx worker is trying to shut down. Here we are skipping
  -- running this on Nginx worker shutdown, as it can be problematic
  if premature then
    return
  end

  local now = ngx.now()
  local interval = AUTOSSL.config.renew_check_interval
  if ((now - now % interval) / interval) % ngx.worker.count() ~= ngx.worker.id() then
    return
  end

  local keys, err = AUTOSSL.storage:list(domain_cache_key_prefix)
  if err then
    log(ngx_ERR, "failed to get the list of certificates from storage, error: ", err)
    return
  end
  local use_renewal_info = AUTOSSL.config.renewal_info
  for _, key in ipairs(keys) do
    local serialized, err = AUTOSSL.storage:get(key)
    if err or not serialized then
      log(ngx_WARN, "failed to renew cert, expected domain not found in storage or err " .. (err or "nil"))
      goto continue
    end

    local deserialized = json.decode(serialized)
    if not deserialized.cert then
      log(ngx_WARN, "failed to read existing cert from storage, skipping")
      goto continue
    end

    local domain = deserialized.domain
    if not AUTOSSL.is_domain_whitelisted(domain, true, true) then
      if AUTOSSL.config.enabled_delete_not_whitelisted_domain then
        local err = AUTOSSL.storage:delete(key)
        if err then
          log(ngx_ERR, "failed to delete certificate for ", domain, " error: ", err)
        else
          log(ngx_INFO, "successfully delete certificate for domain ", domain)
        end
      else
        log(ngx_INFO, "domain ", domain, " not in whitelist but exists in storage, skipping renewal")
      end
      goto continue
    end

    local cert = openssl.x509.new(deserialized.cert)
    local _, not_after = cert:get_lifetime()
    local renew = not_after - now < AUTOSSL.config.renew_threshold
    if not renew and use_renewal_info then
      local window
      window, use_renewal_info = get_renewal_window(key, deserialized.cert)
      -- spread the renewals over the window, each cert always gets the same time
      renew = window and window.window_start + ngx.crc32_short(window.cert_id) / 0xffffffff
              * (window.window_end - window.window_start) < now + interval
    end
    if renew then
      local err = AUTOSSL.update_cert({
        domain = domain,
        renew = true,
        tries = 0,
        type = deserialized.type,
        replaces = deserialized.cert,
      })

      if err then
        log(ngx_ERR, "failed to renew certificate for domain ", domain, " error: ", err)
      else
        log(ngx_INFO, "successfully renewed ", deserialized.type, " cert for domain ", domain)
      end
    end

::continue::
  end
end

local function build_domain_wildcard_matcher(domains)
  local domains_wildcard = {}
  local domains_wildcard_count = 0

  if domains == nil or domains == ngx.null then
    return false
  end

  for _, d in ipairs(domains) do
    if string.sub(d, 1, 1) == "*" then
      d = string.gsub(string.sub(d, 2), "%.", "\\.")
      table.insert(domains_wildcard, d)
      domains_wildcard_count = domains_wildcard_count + 1
    end
  end

  local domains_pattern
  if domains_wildcard_count > 0 then
    domains_pattern = "(" .. table.concat(domains_wildcard, "|") .. ")$"
  end

  return setmetatable({}, {
    __index = function(_, k)
      if not domains_pattern then
        return false
      end
      return ngx.re.match(k, domains_pattern, "jo")
    end
  })
end

function AUTOSSL.init(autossl_config, acme_config)
  autossl_config = setmetatable(autossl_config or {}, { __index = default_config })

  if not autossl_config.tos_accepted then
    error("tos_accepted must be set to true to continue, to read the full term of "..
          "service, see https://letsencrypt.org/repository/"
    )
  end

  local acme_config = acme_config or {}

  if not autossl_config.storage_adapter:find("%.") then
    autossl_config.storage_adapter = "resty.acme.storage." .. autossl_config.storage_adapter
  end

  acme_config.storage_adapter = autossl_config.storage_adapter
  acme_config.storage_config = autossl_config.storage_config

  if acme_config.storage_adapter == "resty.acme.storage.redis" and
    acme_config.storage_config.namespace then
    local namespace = acme_config.storage_config.namespace
    local m, err = ngx.re.match(namespace, reserved_words_re, "jo")
    if err then
      error("error during ngx.re.match: " .. err)
    end

    if m then
      error("namespace can't be prefixed with reserved word: " .. m[0])
    end
  end

  if autossl_config.account_key_path then
    acme_config.account_key = AUTOSSL.load_account_key(autossl_config.account_key_path)
  else
    -- We always generate a key here incase there isn't already one in storage
    -- that way a consistent one can be shared across all workers
    AUTOSSL.generated_account_key = AUTOSSL.create_account_key()
  end

  if autossl_config.staging then
    acme_config.api_uri = "https://acme-staging-v02.api.letsencrypt.org/directory"
  end
  acme_config.account_email = autossl_config.account_email
  acme_config.dns_provider_accounts = autossl_config.dns_provider_accounts

  local ech = autossl_config.enabled_challenge_handlers
  for _, ch in ipairs(ech) do
    if ch == "dns-01" then
      AUTOSSL.dns_01_enabled = true
      break
    end
  end
  acme_config.enabled_challenge_handlers = ech

  acme_config.challenge_start_callback = function()
    ngx.log(ngx.INFO, "wait for ", autossl_config.challenge_start_delay, " seconds to continue")
    ngx.sleep(autossl_config.challenge_start_delay)
    return true
  end

  -- cache in global variable
  domain_key_types = autossl_config.domain_key_types
  domain_key_types_count = #domain_key_types
  domain_whitelist = autossl_config.domain_whitelist
  if domain_whitelist then
    -- convert array part to map for better searching performance
    for _, w in ipairs(domain_whitelist) do
      domain_whitelist[w] = true
    end
    -- build regex for wildcard domain
    domain_wildcard_matcher = build_domain_wildcard_matcher(domain_whitelist)
  end
  domain_whitelist_callback = autossl_config.domain_whitelist_callback
  if domain_whitelist_callback and type(domain_whitelist_callback) ~= "function" then
    error("domain_whitelist_callback must be a function, got " .. type(domain_whitelist_callback))
  end

  if not domain_whitelist and not domain_whitelist_callback then
    log(ngx.WARN, "neither domain_whitelist or domain_whitelist_callback is defined, this may cause",
                      "security issues as all SNI will trigger a creation of certificate")
  end

  failure_cooloff_callback = autossl_config.failure_cooloff_callback
  if failure_cooloff_callback and type(failure_cooloff_callback) ~= "function" then
    error("failure_cooloff_callback must be a function, got " .. type(failure_cooloff_callback))
  end

  if not autossl_config.failure_cooloff and not failure_cooloff_callback then
    ngx.log(ngx.WARN, "neither failure_cooloff or failure_cooloff_callback is defined, ",
                      "any certificate failure will not cooloff which may trigger ACME API limits")
  end

  for _, typ in ipairs(domain_key_types) do
    if autossl_config.domain_key_paths[typ] then
      local domain_key_f, err = io.open(autossl_config.domain_key_paths[typ])
      if err then
        error("failed to open domain_key: " .. err)
      end
      local domain_key_pem, err = domain_key_f:read("*a")
      if err then
        error("failed to read domain key: " .. err)
      end
      domain_key_f:close()
      -- sanity check of the pem content, will error out if it's invalid
      assert(openssl.pkey.new(domain_key_pem))
      domain_pkeys[typ] = domain_key_pem
    end
    -- initialize worker cache table
    certs_cache[typ] = lrucache.new(autossl_config.cache_size)
  end

  local client, err = acme.new(acme_config)

  if err then
    error("failed to initialize ACME client: " .. err)
  end

  AUTOSSL.client = client
  AUTOSSL.client_initialized = false
  AUTOSSL.config = autossl_config
end

function AUTOSSL.init_worker()
  -- TODO: catch error and return gracefully
  local storagemod = require(AUTOSSL.config.storage_adapter)
  local storage, err = storagemod.new(AUTOSSL.config.storage_config)
  if err then
    error("failed to initialize storage: " .. err)
  end
  AUTOSSL.storage = storage

  if not AUTOSSL.config.account_key_path then
    local account_key, err = AUTOSSL.load_account_key_storage()
    if err then
      error("failed to load account key from storage: " .. err)
    end
    local _, err = AUTOSSL.client:set_account_key(account_key)
    if err then
      error("failed to set account key: " .. err)
    end
  end

  ngx.timer.every(AUTOSSL.config.renew_check_interval, AUTOSSL.check_renew)
end

function AUTOSSL.serve_http_challenge()
  AUTOSSL.client:serve_http_challenge()
end

function AUTOSSL.serve_tls_alpn_challenge()
  AUTOSSL.client:serve_tls_alpn_challenge()
end

function AUTOSSL.is_domain_whitelisted(domain, is_new_cert_needed, is_renew)
  if domain_whitelist_callback then
    -- domain_whitelist_callback always first
    return domain_whitelist_callback(domain, is_new_cert_needed, not not is_renew) and domain or false
  end
  if domain_whitelist and domain_whitelist[domain] then
    -- exact match
    return domain
  elseif domain_wildcard_matcher then
    -- wildcard match
    local result = domain_wildcard_matcher[domain]
    if result then
      return "*" .. result[1]
    end
  end
  return false
end

function AUTOSSL.ssl_certificate()
  local domain, err = ssl.server_name()

  if err or not domain then
    log(ngx_INFO, "ignore domain ", domain, ", err: ", err)
    return
  end

  local orig_domain = string.lower(domain)
  domain = AUTOSSL.is_domain_whitelisted(orig_domain, false)

  if not domain then
    log(ngx_INFO, "domain ", orig_domain, " not in whitelist, skipping")
    return
  end

  if domain ~= orig_domain then
    if AUTOSSL.dns_01_enabled then
      log(ngx_INFO, "domain ", orig_domain, " is matched to ", domain, " in certificate")
    else
      log(ngx_INFO, orig_domain, " matched to wildcard ", domain, " but dns-01 is not enabled, ",
                    "non-wildcard cert will be created")
      domain = orig_domain
    end

  end

  local chains_set_count = 0
  local chains_set = {}

  local get_cert_inline = function(i, typ)
    local certkey, err = get_certkey_parsed(domain, typ)
    if err then
      log(ngx_ERR, "can't read key and cert from storage ", err)
    elseif certkey == null then
      log(ngx_DEBUG, "negative cached domain cert")
    elseif certkey then
      if chains_set_count == 0 then
        ssl.clear_certs()
        chains_set_count = chains_set_count + 1
      end
      chains_set[i] = true

      log(ngx_DEBUG, "set ", typ, " key for domain ", domain)
      ssl.set_cert(certkey.cert)
      ssl.set_priv_key(certkey.pkey)
    end
  end

  for i, typ in ipairs(domain_key_types) do
    get_cert_inline(i, typ)
  end

  if domain_key_types_count ~= chains_set then
    local update_cert_loop = function()
      for i, typ in ipairs(domain_key_types) do
        if not chains_set[i] then
          local err = AUTOSSL.update_cert({
            domain = domain,
            renew = false,
            tries = 0,
            type = typ,
          })

          if err then
            log(ngx_ERR, "failed to create ", typ, " certificate for domain ", domain, ": ", err)
          elseif AUTOSSL.config.blocking then
            -- in blocking mode we can try to use the cert right away
            certs_cache[typ]:delete(domain)
            get_cert_inline(i, typ)
          end
        end
      end
    end

    if AUTOSSL.config.blocking then
      update_cert_loop()
    else
      ngx.timer.at(0, update_cert_loop)
    end
  end
end

function AUTOSSL.create_account_key()
  local t = ngx.now()
  local pkey = util.create_pkey(4096, 'RSA')
  ngx.update_time()
  log(ngx_INFO, ngx.now() - t,  "s spent in creating new account key")
  return pkey
end

function AUTOSSL.load_account_key_storage()
  local storage = AUTOSSL.storage
  local pkey, err = storage:get(account_private_key_prefix)
  if err then
    return nil, "Failed to read account key from storage: " .. err
  end

  if not pkey then
    local err = storage:set(account_private_key_prefix, AUTOSSL.generated_account_key)
    if err then
      return nil, "failed to save account_key: " .. err
    end
    return AUTOSSL.generated_account_key, nil
  end
  return pkey, nil
end

function AUTOSSL.load_account_key(filepath)
  local account_key_f, err = io.open(filepath)
  if err then
    error("can't open account_key file " .. filepath .. ": " .. err)
  end
  local account_key_pem, err = account_key_f:read("*a")
  if err then
    error("can't read account_key file " .. filepath .. ": " .. err)
  end
  account_key_f:close()
  return account_key_pem
end

function AUTOSSL.get_certkey(domain, typ)
  if type(domain) ~= "string" then
    error("domain must be a string")
  end

  return get_certkey(domain, typ or "rsa")
end

return AUTOSSL
