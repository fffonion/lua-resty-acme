# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua 'no_plan';
use Cwd qw(cwd);


my $pwd = cwd();

our $HttpConfig = qq{
    lua_package_path "$pwd/lib/?.lua;$pwd/lib/?/init.lua;$pwd/../lib/?.lua;$pwd/../lib/?/init.lua;;";
};


run_tests();

__DATA__
=== TEST 1: Generates CSR with RSA pkey correctly
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local util = require("resty.acme.util")
            local openssl = require("resty.acme.openssl")
            local pkey = openssl.pkey.new()
            local der, err = util.create_csr(pkey, "dns1.com", "dns2.com", "dns3.com")
            if err then
                ngx.log(ngx.ERR, err)
                return
            end
            ngx.update_time()
            local fname = "ci_" .. math.floor(ngx.now() * 1000)
            local f = io.open(fname, "wb")
            f:write(der)
            f:close()
            ngx.say(io.popen("openssl req -inform der -in " .. fname .. " -noout -text", 'r'):read("*a"))
            os.remove(fname)
        }
    }
--- request
    GET /t
--- response_body_like eval
".+CN\\s*=\\s*dns1.com.+rsaEncryption.+2048 bit.+DNS:dns1.com.+DNS:dns2.com.+DNS:dns3.com"
--- no_error_log
[error]

=== TEST 2: Generates CSR with RSA pkey specific bits correctly
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local util = require("resty.acme.util")
            local openssl = require("resty.acme.openssl")
            local pkey = openssl.pkey.new({
                bits = 4096,
            })
            local der, err = util.create_csr(pkey, "dns1.com", "dns2.com", "dns3.com")
            if err then
                ngx.log(ngx.ERR, err)
                return
            end
            ngx.update_time()
            local fname = "ci_" .. math.floor(ngx.now() * 1000)
            local f = io.open(fname, "wb")
            f:write(der)
            f:close()
            ngx.say(io.popen("openssl req -inform der -in " .. fname .. " -noout -text", 'r'):read("*a"))
            os.remove(fname)
        }
    }
--- request
    GET /t
--- response_body_like eval
".+CN\\s*=\\s*dns1.com.+rsaEncryption.+4096 bit.+DNS:dns1.com.+DNS:dns2.com.+DNS:dns3.com"
--- no_error_log
[error]

=== TEST 3: Generates CSR with EC pkey correctly
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local util = require("resty.acme.util")
            local openssl = require("resty.acme.openssl")
            local pkey = openssl.pkey.new({
                type = 'EC',
                curve = 'prime256v1',
            })
            local der, err = util.create_csr(pkey, "dns1.com", "dns2.com", "dns3.com")
            if err then
                ngx.log(ngx.ERR, err)
                return
            end
            ngx.update_time()
            local fname = "ci_" .. math.floor(ngx.now() * 1000)
            local f = io.open(fname, "wb")
            f:write(der)
            f:close()
            -- https://github.com/openssl/openssl/issues/8938
            ngx.say(io.popen("openssl asn1parse -inform der -in " .. fname, 'r'):read("*a"))
            os.remove(fname)
        }
    }
--- request
    GET /t
--- response_body_like eval
"commonName.+dns1.com.+id-ecPublicKey.+prime.+301E8208646E73312E636F6D8208646E73322E636F6D8208646E73332E636F6D"
--- no_error_log
[error]


=== TEST 4: Checks root cert issuer CN correctly
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local f = io.open("t/fixtures/multiple_certs.pem")
            local p = f:read("*a")
            f:close()
            local util = require("resty.acme.util")
            local ok, err = util.check_chain_root_issuer("", "me")
            ngx.say(ok, err)
            local ok, err = util.check_chain_root_issuer(p, "me")
            ngx.say(ok, err)
            local ok, err = util.check_chain_root_issuer(p, "test.com")
            ngx.say(ok, err)
        }
    }
--- request
    GET /t
--- response_body eval
"falsecert not found in PEM chain
falsecurrent chain root issuer common name is \"test.com\"
truenil
"
--- no_error_log
[error]

=== TEST 5: Calculates the thumbprint of RSA and EC account keys
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local util = require("resty.acme.util")
            local openssl = require("resty.acme.openssl")
            for _, jwk in ipairs({
                -- https://www.rfc-editor.org/rfc/rfc7638#section-3.1
                [[{"kty":"RSA","e":"AQAB","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}]],
                -- https://www.rfc-editor.org/rfc/rfc7517#appendix-A.1
                [[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]],
            }) do
                local pkey = assert(openssl.pkey.new(jwk, { format = "JWK" }))
                ngx.say(util.thumbprint(pkey))
            end
        }
    }
--- request
    GET /t
--- response_body
NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xsnil
cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-snil
--- no_error_log
[error]


=== TEST 6: Pads EC coordinates to the size of the curve
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local util = require("resty.acme.util")
            local openssl = require("resty.acme.openssl")
            for _, c in ipairs({
                { "prime256v1", 32 },
                { "secp384r1", 48 },
                { "secp521r1", 66 },
            }) do
                local short = false
                -- 1 out of 128 keys has a leading zero byte in x or y
                for _ = 1, 3000 do
                    local pkey = openssl.pkey.new({ type = "EC", curve = c[1] })
                    local jwk, alg, digest = util.get_jwk(pkey)
                    local x = util.decode_base64url(jwk.x)
                    local y = util.decode_base64url(jwk.y)
                    if #x ~= c[2] or #y ~= c[2] then
                        ngx.say("wrong size: ", #x, " ", #y)
                        return
                    end
                    if x:byte() == 0 or y:byte() == 0 then
                        ngx.say(jwk.crv, " ", alg, " ", digest)
                        short = true
                        break
                    end
                end
                if not short then
                    ngx.say("no key with a leading zero found")
                end
            end
        }
    }
--- request
    GET /t
--- response_body
P-256 ES256 SHA256
P-384 ES384 SHA384
P-521 ES512 SHA512
--- no_error_log
[error]


=== TEST 7: Rejects unsupported account keys
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local util = require("resty.acme.util")
            local openssl = require("resty.acme.openssl")
            ngx.say(util.thumbprint(openssl.pkey.new({ type = "EC", curve = "secp256k1" })))
            ngx.say(util.thumbprint(openssl.pkey.new({ type = "Ed25519" })))
        }
    }
--- request
    GET /t
--- response_body
nilunsupported curve in EC account key, expect P-256, P-384 or P-521
nilunsupported account key type, expect RSA or EC
--- no_error_log
[error]
