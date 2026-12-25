# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua 'no_plan';
use Cwd qw(cwd);


my $pwd = cwd();

env_to_nginx("TEST_TRY_NONCE_INFINITELY=1");

our $HttpConfig = qq{
    lua_package_path "$pwd/lib/?.lua;$pwd/lib/?/init.lua;$pwd/../lib/?.lua;$pwd/../lib/?/init.lua;;";
    lua_package_cpath "$pwd/luajit/lib/?.so;/usr/local/openresty-debug/lualib/?.so;/usr/local/openresty/lualib/?.so;;";

    lua_shared_dict acme 16m;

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

        function _G.new_client(account_key, account_email)
            local client = assert(require("resty.acme.client").new({
                api_uri = "https://localhost:14000/dir",
                account_key = account_key,
                account_email = account_email,
            }))
            local err = client:init()
            if err then
                error(err)
            end
            return client
        end
    }
};


run_tests();

__DATA__
=== TEST 1: Creates and finds an account without account_email
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local key = require("resty.acme.util").create_pkey(2048)

            local kid, err = new_client(key):new_account()
            ngx.say("created: ", kid ~= nil, " ", err)

            local found, err = new_client(key):new_account()
            ngx.say("found: ", found == kid, " ", err)

            local found, err = new_client(key, "test@youdomain.com"):new_account()
            ngx.say("found with account_email: ", found == kid, " ", err)
        }
    }
--- request
    GET /t
--- response_body
created: true nil
found: true nil
found with account_email: true nil
--- no_error_log
[error]


=== TEST 2: Uses the account URL after the account is created
--- http_config eval: $::HttpConfig
--- config
    location =/t {
        content_by_lua_block {
            local client = new_client(require("resty.acme.util").create_pkey(2048))

            local _, _, err = client:new_order("client-test2.com")
            ngx.say(err)

            assert(client:new_account())
            local order, _, err = client:new_order("client-test2.com")
            ngx.say(order and order.status, " ", err)
        }
    }
--- request
    GET /t
--- response_body
account_kid is not defined, provide via config or create account first
pending nil
--- no_error_log
[error]
