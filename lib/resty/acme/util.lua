local reverse = string.reverse
local find = string.find
local sub = string.sub
local byte = string.byte
local char = string.char
local floor = math.floor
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

-- returns the unique identifier of a certificate, https://www.rfc-editor.org/rfc/rfc9773#section-4.1
local function get_cert_id(cert_pem)
  local cert, err = openssl.x509.new(cert_pem)
  if not cert then
    return nil, "failed to parse certificate: " .. (err or "nil")
  end

  if not cert.get_extension then
    return nil, "reading certificate extensions requires lua-resty-openssl"
  end
  local ext = cert:get_extension("authorityKeyIdentifier")
  if not ext then
    return nil, "certificate has no authority key identifier"
  end
  -- "keyid:AA:BB:.." or "AA:BB:..", depending on the OpenSSL version. The text is used because
  -- to_der() of lua-resty-openssl stops at the first zero byte
  local text = ext:text()
  local m = text and ngx.re.match(text, [[^(?:keyid:)?([0-9A-F]{2}(?::[0-9A-F]{2})*)\s*$]], "jom")
  if not m then
    return nil, "certificate has no key identifier of the authority"
  end
  local key_id = m[1]:gsub("(%x%x):?", function(hex) return char(tonumber(hex, 16)) end)

  local serial, err = cert:get_serial_number()
  if not serial then
    return nil, "certificate has no serial number: " .. (err or "nil")
  end
  serial = serial:to_binary()
  -- DER adds a zero byte if the first bit is set, to keep the number positive
  if byte(serial, 1) >= 0x80 then
    serial = "\0" .. serial
  end

  return encode_base64url(key_id) .. "." .. encode_base64url(serial)
end

-- returns the unix timestamp of a RFC 3339 date
local function parse_rfc3339(value)
  if type(value) ~= "string" then
    return nil
  end
  local m = ngx.re.match(value,
    [[^(\d{4})-(\d\d)-(\d\d)[Tt ](\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:[Zz]|([+-])(\d\d):(\d\d))$]], "jo")
  if not m then
    return nil
  end
  local year, month, day = tonumber(m[1]), tonumber(m[2]), tonumber(m[3])
  -- days since 1970-01-01, with years that start in March so that the leap day is last
  if month <= 2 then
    year = year - 1
    month = month + 12
  end
  local days = 365 * year + floor(year / 4) - floor(year / 100) + floor(year / 400)
               + floor((153 * (month - 3) + 2) / 5) + day - 719469
  local time = days * 86400 + tonumber(m[4]) * 3600 + tonumber(m[5]) * 60 + tonumber(m[6])
  if m[7] then
    local offset = tonumber(m[8]) * 3600 + tonumber(m[9]) * 60
    time = m[7] == "+" and time - offset or time + offset
  end
  return time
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
    get_cert_id = get_cert_id,
    parse_rfc3339 = parse_rfc3339,
    log = log,
}
