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

our $Callback = q{
    cert_names_callback = function(domain)
        local name = domain:gsub("^www%.", "")
        if ngx.shared.test:get("without_www") then
            return { name }
        end
        return { name, "www." .. name }
    end,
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
    local storage = autossl.storage

    -- returns the names in the certificate that the server uses for the domain
    local function names_of(domain)
        local proc = require("ngx.pipe").spawn({ "bash", "-c", "echo q | openssl s_client -connect 127.0.0.1:5001 "
            .. "-servername " .. domain .. " 2>/dev/null | openssl x509 -noout -text" })
        local names = {}
        for name in proc:stdout_read_all():gmatch("DNS:([^,%s]+)") do
            names[#names + 1] = name
        end
        table.sort(names)
        return #names > 0 and table.concat(names, ",") or "fallback"
    end

    local function wait_for(domain, expected)
        local names
        for _ = 1, 30 do
            names = names_of(domain)
            if names == expected then
                break
            end
            ngx.sleep(0.5)
        end
        return names
    end

    local function stored()
        local keys = storage:list("domain:")
        table.sort(keys)
        return table.concat(keys, ",")
    end
};


no_long_string();

run_tests();

__DATA__
=== TEST 1: Uses one certificate for all names
--- http_config eval: ::make_http_config($::Callback)
--- config eval
$::Server . q^
    location =/t {
        content_by_lua_block {
            ^ . $::Helpers . q^
            ngx.say("before: ", names_of("www.names1.test"))
            ngx.say("www: ", wait_for("www.names1.test", "names1.test,www.names1.test"))
            ngx.say("apex: ", names_of("names1.test"))
            ngx.say("stored: ", stored())

            local before = storage:get("domain:ecc:names1.test")
            storage:delete("update_lock:names1.test")
            autossl.config.renew_threshold = 10 * 365 * 86400
            autossl.check_renew()
            local after = storage:get("domain:ecc:names1.test")
            ngx.say("renewed: ", before ~= after)
            ngx.say("names: ", table.concat(require("cjson").decode(after).names, ","))
            ngx.say("stored: ", stored())
        }
    }
^
--- request
    GET /t
--- response_body
before: fallback
www: names1.test,www.names1.test
apex: names1.test,www.names1.test
stored: domain:ecc:names1.test
renewed: true
names: names1.test,www.names1.test
stored: domain:ecc:names1.test
--- no_error_log
[error]


=== TEST 2: Requests a new certificate when a name is added
--- http_config eval: ::make_http_config($::Callback)
--- config eval
$::Server . q^
    location =/t {
        content_by_lua_block {
            ^ . $::Helpers . q^
            ngx.shared.test:set("without_www", true)
            names_of("names2.test")
            ngx.say("apex: ", wait_for("names2.test", "names2.test"))

            local reads = 0
            local get = storage.get
            storage.get = function(self, key)
                if key == "domain:ecc:names2.test" then
                    reads = reads + 1
                end
                return get(self, key)
            end
            for _ = 1, 20 do
                local sock = ngx.socket.tcp()
                assert(sock:connect("127.0.0.1", 5001))
                assert(sock:sslhandshake(nil, "www.names2.test", false))
                sock:close()
            end
            ngx.say("reads the storage for every handshake: ", reads > 2)
            ngx.say("www: ", names_of("www.names2.test"))

            ngx.shared.test:delete("without_www")
            storage:delete("update_lock:names2.test")
            names_of("www.names2.test")
            ngx.say("www: ", wait_for("www.names2.test", "names2.test,www.names2.test"))
            ngx.say("apex: ", names_of("names2.test"))
            ngx.say("stored: ", stored())
        }
    }
^
--- request
    GET /t
--- response_body
apex: names2.test
reads the storage for every handshake: false
www: fallback
www: names2.test,www.names2.test
apex: names2.test,www.names2.test
stored: domain:ecc:names2.test
--- no_error_log
[error]


=== TEST 3: Keeps serving certificates without names
--- http_config eval: ::make_http_config($::Callback)
--- config eval
$::Server . q^
    location =/t {
        content_by_lua_block {
            ^ . $::Helpers . q^
            local cjson = require("cjson")
            ngx.shared.test:set("without_www", true)
            names_of("names3.test")
            wait_for("names3.test", "names3.test")

            -- as stored by an earlier version
            local cert = cjson.decode(storage:get("domain:ecc:names3.test"))
            cert.names = nil
            storage:set("domain:ecc:names3.test", cjson.encode(cert))
            autossl.get_cert_from_cache("names3.test", "ecc").loaded_at = 0
            ngx.shared.test:delete("without_www")

            ngx.say("apex: ", names_of("names3.test"))
            ngx.say("www: ", names_of("www.names3.test"))
            -- deleted while it's cached
            storage:delete("domain:ecc:names3.test")
            autossl.get_cert_from_cache("names3.test", "ecc").loaded_at = 0
            ngx.say("www: ", names_of("www.names3.test"))
        }
    }
^
--- request
    GET /t
--- response_body
apex: names3.test
www: fallback
www: fallback
--- no_error_log
[error]
