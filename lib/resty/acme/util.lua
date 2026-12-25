local reverse = string.reverse
local find = string.find
local sub = string.sub
local openssl = require("resty.acme.openssl")

-- https://tools.ietf.org/html/rfc8555 Page 10
-- Binary fields in the JSON objects used by acme are encoded using
-- base64url encoding described in Section 5 of [RFC4648] according to
-- the profile specified in JSON Web Signature in Section 2 of
-- [RFC7515].  This encoding uses a URL safe character set.  Trailing
-- '=' characters MUST be stripped.  Encoded values that include
-- trailing '=' characters MUST be rejected as improperly encoded.
local base64 = require("ngx.base64")
local encode_base64url = base64.encode_base64url
--   -- Fallback if resty.core is not available
--   encode_base64url = function (s)
--     return ngx.encode_base64(s):gsub("/", "_"):gsub("+", "-"):gsub("[= ]", "")
--   end
local decode_base64url = base64.decode_base64url
local errlog = require("ngx.errlog")

-- https://tools.ietf.org/html/rfc7638
local function thumbprint(pkey)
  local params = pkey:get_parameters()
  if not params then
    return nil, "could not extract account key parameters."
  end

  local jwk_ordered =
    string.format(
    '{"e":"%s","kty":"%s","n":"%s"}',
    encode_base64url(params.e:to_binary()),
    "RSA",
    encode_base64url(params.n:to_binary())
  )
  local digest = openssl.digest.new("SHA256"):final(jwk_ordered)
  return encode_base64url(digest), nil
end

local function create_csr(domain_pkey, ...)
  local domains = {...}


  local subject = openssl.name.new()
  local _, err = subject:add("CN", domains[1])
  if err then
    return nil, "failed to add subject name: " .. err
  end

  local alt, err
  -- add subject name to altname as well, some implementaions
  -- like ZeroSSL requires that
  if #{...} > 0 then
    alt, err = openssl.altname.new()
    if err then
      return nil, err
    end

    for _, domain in pairs(domains) do
      _, err = alt:add("DNS", domain)
      if err then
        return nil, "failed to add altname: " .. err
      end
    end
  end

  local csr = openssl.csr.new()
  _, err = csr:set_subject_name(subject)
  if err then
    return nil, "failed to set_subject_name: " .. err
  end
  if alt then
    _, err = csr:set_subject_alt_name(alt)
    if err then
      return nil, "failed to set_subject_alt: " .. err
    end
  end

  _, err = csr:set_pubkey(domain_pkey)
  if err then
    return nil, "failed to set_pubkey: " .. err
  end

  _, err = csr:sign(domain_pkey)
  if err then
    return nil, "failed to sign: " .. err
  end

  return csr:tostring("DER"), nil
end

local function create_pkey(bits, typ, curve)
  bits = bits or 4096
  typ = typ or 'RSA'
  local pkey = openssl.pkey.new({
    bits = bits,
    type = typ,
    curve = curve,
  })

  return pkey:to_PEM('private')
end

local pem_cert_header = "-----BEGIN CERTIFICATE-----"
local pem_cert_footer = "-----END CERTIFICATE-----"
local function check_chain_root_issuer(chain_pem, issuer_name)
  -- we find the last pem cert block in the chain file
  local pos = 0
  local pem
  while true do
    local newpos = chain_pem:find(pem_cert_header, pos + 1, true)
    if not newpos then
      local endpos = chain_pem:find(pem_cert_footer, pos+1, true)
      if endpos then
        pem = chain_pem:sub(pos, endpos+#pem_cert_footer-1)
      end
      break
    end
    pos = newpos
  end

  if pem then
    local cert, err = openssl.x509.new(pem)
    if err then
        return false, err
    end
    local name, err = cert:get_issuer_name()
    if err then
        return false, err
    end
    local cn,_, err = name:find("CN")
    if err then
        return false, err
    end
    if cn then
      if cn.blob == issuer_name then
        return true
      else
        return false, "current chain root issuer common name is \"" .. cn.blob .. "\""
      end
    end
  end

  return false, "cert not found in PEM chain"
end

-- returns the seconds to wait from a Retry-After header, which is either a number or a HTTP date
local function get_retry_after(headers)
  local value = headers and headers["Retry-After"]
  if type(value) ~= "string" then
    return nil
  end
  local seconds = tonumber(value)
  if not seconds then
    local time = ngx.parse_http_time(value)
    seconds = time and time - ngx.time()
  end
  return seconds and seconds > 0 and seconds or nil
end

local function log(lvl, ...)
  -- log to error logs with our custom prefix, stack level
  -- and separator
  local n = select("#", ...)
  local t = { ... }
  local info = debug.getinfo(2, "Sl")

  -- kong: kong/pdk/log
  local short_src = info.short_src
  if short_src then
    local rev_src = reverse(short_src)
    local idx = find(rev_src, "/", nil, true)
    if idx then
      short_src = sub(short_src, #rev_src - idx + 2)
    end
  end

  local prefix = string.format("[acme] %s:%d: ", short_src, info.currentline)
  local buf = { prefix }

  for i = 1, n do
    buf[i + 1] = tostring(t[i])
  end

  local msg = table.concat(buf, "")

  errlog.raw_log(lvl, msg)
end

return {
    encode_base64url = encode_base64url,
    decode_base64url = decode_base64url,
    thumbprint = thumbprint,
    create_csr = create_csr,
    create_pkey = create_pkey,
    check_chain_root_issuer = check_chain_root_issuer,
    get_retry_after = get_retry_after,
    log = log,
}
