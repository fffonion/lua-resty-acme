# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua 'no_plan';
use Cwd qw(cwd);


my $pwd = cwd();

env_to_nginx("TEST_TRY_NONCE_INFINITELY=1");

sub ::make_http_config{
    my ($options) = @_;
    return qq{
        lua_package_path "$pwd/lib/?.lua;$pwd/lib/?/init.lua;$pwd/../lib/?.lua;$pwd/../lib/?/init.lua;;";
        lua_package_cpath "$pwd/luajit/lib/?.so;/usr/local/openresty-debug/lualib/?.so;/usr/local/openresty/lualib/?.so;;";

        lua_shared_dict acme 16m;
        lua_shared_dict test 1m;

        lua_ssl_trusted_certificate ../../fixtures/pebble.minica.pem;

        init_by_lua_block {
            -- patch localhost to resolve to 127.0.0.1, same as in e2e.t
            local old_tcp = ngx.socket.tcp
            local old_connect

            _G.ngx.socket.tcp = function(...)
                local sock = old_tcp(...)
                old_connect = old_connect or sock.connect
                sock.connect = function(self, host, ...)
                    return old_connect(self, host == "localhost" and "127.0.0.1" or host, ...)
                end
                return sock
            end

            require("resty.acme.autossl").init({
                tos_accepted = true,
                domain_key_types = { "ecc" },
                account_key_path = "/tmp/account.key",
                account_email = "travis\@youdomain.com",
                domain_whitelist_callback = function() return true end,
                $options
            }, {
                api_uri = "https://localhost:14000/dir",
            })
        }
        init_worker_by_lua_block {
            require("resty.acme.autossl").init_worker()
        }
    }
};

our $Server = q{
    listen 5002;
    listen 5001 ssl;
    ssl_certificate /tmp/default-ecc.pem;
    ssl_certificate_key /tmp/default-ecc.key;

    ssl_certificate_by_lua_block {
        require("resty.acme.autossl").ssl_certificate()
    }

    location /.well-known {
        content_by_lua_block {
            require("resty.acme.autossl").serve_http_challenge()
        }
    }
};

our $Helpers = q{
    local autossl = require("resty.acme.autossl")
    local cjson = require("cjson")
    local storage = autossl.storage

    local function cert_of(domain)
        return cjson.decode(storage:get("domain:ecc:" .. domain)).cert
    end

    local function order(domain)
        assert(not autossl.update_cert({ domain = domain, type = "ecc" }))
        storage:delete("update_lock:" .. domain)
        return cert_of(domain)
    end

    -- sets the response of Pebble for the certificate
    local function set_renewal_info(cert, response)
        local res = assert(require("resty.http").new():request_uri("https://localhost:15000/set-renewal-info/", {
            method = "POST",
            body = cjson.encode({ Certificate = cert:match("^.-END CERTIFICATE%-+\n"), ARIResponse = response }),
        }))
        assert(res.status == 200, res.body)
    end
};


no_long_string();

run_tests();

__DATA__
=== TEST 1: Gets the identifier of the example certificate in RFC 9773
--- http_config eval: ::make_http_config("")
--- config
    location =/t {
        content_by_lua_block {
            local util = require("resty.acme.util")
            ngx.say(util.get_cert_id([[
-----BEGIN CERTIFICATE-----
MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt
cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS
BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu
7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf
qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B
yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb
+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK
-----END CERTIFICATE-----
]]))

            local key = require("resty.openssl.pkey").new({ type = "EC", curve = "prime256v1" })
            local function cert_with(serial, aki)
                local cert = require("resty.openssl.x509").new()
                cert:set_serial_number(require("resty.openssl.bn").new(serial))
                cert:set_pubkey(key)
                if aki then
                    cert:add_extension(require("resty.openssl.x509.extension").from_der(aki, "authorityKeyIdentifier"))
                end
                cert:sign(key)
                return cert:to_PEM()
            end
            -- a key identifier with a zero byte
            ngx.say(util.get_cert_id(cert_with(127, "\48\6\128\4a\0cd")) == util.encode_base64url("a\0cd") .. ".fw")
            ngx.say(util.get_cert_id(cert_with(128, "\48\6\128\4a\0cd")) == util.encode_base64url("a\0cd") .. ".AIA")
            -- only the serial number of the issuer
            ngx.say(util.get_cert_id(cert_with(1, "\48\3\130\1\1")))
            ngx.say(util.get_cert_id(cert_with(1)))
        }
    }
--- request
    GET /t
--- response_body
aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE
true
true
nilcertificate has no key identifier of the authority
nilcertificate has no authority key identifier
--- no_error_log
[error]


=== TEST 2: Parses dates
--- http_config eval: ::make_http_config("")
--- config
    location =/t {
        content_by_lua_block {
            local parse = require("resty.acme.util").parse_rfc3339
            for _, value in ipairs({
                "1970-01-01T00:00:00Z", "2000-02-29T23:59:59Z", "2024-12-31T12:00:00Z",
                "2027-03-01T00:00:00.123456789Z", "2025-01-02T04:00:00+02:00", "2025-01-02T04:00:00-05:30",
                "2025-01-02", "",
            }) do
                ngx.say(parse(value))
            end
            ngx.say(parse(nil))
        }
    }
--- request
    GET /t
--- response_body
0
951868799
1735646400
1803859200
1735783200
1735810200
nil
nil
nil
--- no_error_log
[error]


=== TEST 3: Renews when the CA suggests it
--- http_config eval: ::make_http_config("renew_threshold = 3600,")
--- config eval
$::Server . q^
    location =/t {
        content_by_lua_block {
            ^ . $::Helpers . q^
            local cert = order("ari3.test")
            local info = assert(autossl.client:get_renewal_info(cert))
            -- Pebble suggests two days, after two thirds of the lifetime
            local not_before, not_after = require("resty.openssl.x509").new(cert):get_lifetime()
            local expected = not_after - (not_after - not_before) / 3
            ngx.say("window start: ", math.abs(info.window_start + 86400 - expected) < 5,
                    ", end: ", math.abs(info.window_end - 86400 - expected) < 5, ", ask again in ", info.retry_after)

            autossl.check_renew()
            ngx.say("renewed before the window: ", cert ~= cert_of("ari3.test"))

            set_renewal_info(cert, [[{"suggestedWindow":{"start":"2020-01-01T00:00:00Z",
                "end":"2020-01-02T00:00:00Z"},"explanationURL":"https://ca.test/why"}]])
            autossl.check_renew()
            ngx.say("renewed before Retry-After: ", cert ~= cert_of("ari3.test"))

            storage:delete("renewal_info:domain:ecc:ari3.test")
            autossl.check_renew()
            local renewed = cert_of("ari3.test")
            ngx.say("renewed in the window: ", cert ~= renewed)

            storage:delete("update_lock:ari3.test")
            autossl.check_renew()
            ngx.say("renewed again: ", renewed ~= cert_of("ari3.test"))
        }
    }
^
--- request
    GET /t
--- response_body
window start: true, end: true, ask again in 21600
renewed before the window: false
renewed before Retry-After: false
renewed in the window: true
renewed again: false
--- error_log
is explained at https://ca.test/why
--- no_error_log
[error]
[warn]


=== TEST 4: Orders without replaces if the certificate is already replaced
--- http_config eval: ::make_http_config("renew_threshold = 3600,")
--- config eval
$::Server . q^
    location =/t {
        content_by_lua_block {
            ^ . $::Helpers . q^
            local cert = order("ari4.test")
            local key = require("resty.acme.util").create_pkey(nil, "EC", "prime256v1")
            for _ = 1, 2 do
                local new, err = autossl.client:renew_certificate(cert, key, "ari4.test")
                ngx.say(new ~= nil and new ~= cert, " ", err)
            end
        }
    }
^
--- request
    GET /t
--- response_body
true nil
true nil
--- grep_error_log eval: qr/failed to create new order that replaces .*? already has a replacement order, trying without/
--- grep_error_log_out eval
qr/^failed to create new order that replaces \S+: certificate with serial \S+ already has a replacement order, trying without\n$/
--- no_error_log
[error]


=== TEST 5: Uses renew_threshold if there is no renewal information
--- http_config eval: ::make_http_config("renew_threshold = 3600,")
--- config eval
$::Server . q^
    location =/t {
        content_by_lua_block {
            ^ . $::Helpers . q^
            local cert = order("ari5.test")
            set_renewal_info(cert, "malformed")
            autossl.check_renew()
            ngx.say("renewed: ", cert ~= cert_of("ari5.test"))

            autossl.client.directory.renewalInfo = nil
            ngx.say(autossl.client:get_renewal_info(cert))
            autossl.check_renew()
            ngx.say("renewed: ", cert ~= cert_of("ari5.test"))

            autossl.config.renew_threshold = 365 * 86400
            autossl.check_renew()
            ngx.say("renewed: ", cert ~= cert_of("ari5.test"))
        }
    }
^
--- request
    GET /t
--- response_body
renewed: false
nilacme server doesn't support renewal information
renewed: false
renewed: true
--- error_log
renewal information response malformed
--- no_error_log
[error]


=== TEST 6: Doesn't ask for renewal information if it's disabled
--- http_config eval: ::make_http_config("renew_threshold = 3600, renewal_info = false,")
--- config eval
$::Server . q^
    location =/t {
        content_by_lua_block {
            ^ . $::Helpers . q^
            local cert = order("ari6.test")
            set_renewal_info(cert, [[{"suggestedWindow":{"start":"2020-01-01T00:00:00Z","end":"2020-01-02T00:00:00Z"}}]])
            autossl.check_renew()
            ngx.say("renewed: ", cert ~= cert_of("ari6.test"))
        }
    }
^
--- request
    GET /t
--- response_body
renewed: false
--- no_error_log
[error]
