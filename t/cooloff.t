# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua 'no_plan';
use Cwd qw(cwd);


my $pwd = cwd();

$ENV{TEST_NGINX_SERVER_PORT} ||= 1984;

# a fake ACME server, each test sets how it fails
sub ::make_http_config{
    my ($cooloff) = @_;
    return qq{
        lua_package_path "$pwd/lib/?.lua;$pwd/lib/?/init.lua;$pwd/../lib/?.lua;$pwd/../lib/?/init.lua;;";
        lua_shared_dict acme 16m;
        lua_shared_dict server 1m;

        init_by_lua_block {
            require("resty.acme.autossl").init({
                tos_accepted = true,
                domain_key_types = { "ecc" },
                account_key_path = "/tmp/account.key",
                account_email = "travis\@youdomain.com",
                domain_whitelist_callback = function() return true end,
                failure_cooloff = $cooloff,
            }, {
                api_uri = "http://127.0.0.1:$ENV{TEST_NGINX_SERVER_PORT}/dir",
            })
        }
        init_worker_by_lua_block {
            require("resty.acme.autossl").init_worker()
        }
    }
};

our $FakeServer = q{
    location /dir {
        content_by_lua_block {
            local server = ngx.shared.server
            server:incr("dir", 1, 0)
            if server:get("fail_dir") then
                ngx.header["Retry-After"] = server:get("retry_after")
                return ngx.exit(503)
            end
            local base = "http://127.0.0.1:" .. ngx.var.server_port
            ngx.header["Content-Type"] = "application/json"
            ngx.say(require("cjson").encode({
                newNonce = base .. "/nonce",
                newAccount = base .. "/account",
                newOrder = base .. "/order",
                revokeCert = base .. "/revoke",
            }))
        }
    }

    location /nonce {
        content_by_lua_block {
            ngx.header["Replay-Nonce"] = "nonce"
        }
    }

    location /account {
        content_by_lua_block {
            local server = ngx.shared.server
            server:incr("account", 1, 0)
            if server:get("fail_account") then
                return ngx.exit(503)
            end
            ngx.header["Location"] = "http://127.0.0.1:" .. ngx.var.server_port .. "/account/1"
            ngx.header["Content-Type"] = "application/json"
            ngx.say("{}")
        }
    }

    location /order {
        content_by_lua_block {
            local server = ngx.shared.server
            server:incr("order", 1, 0)
            ngx.status = 429
            ngx.header["Retry-After"] = server:get("retry_after")
            ngx.header["Content-Type"] = "application/problem+json"
            ngx.say([[{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many"}]])
        }
    }
};


no_long_string();

run_tests();

__DATA__
=== TEST 1: Waits for failure_cooloff after the ACME server fails, for all domains
--- http_config eval: ::make_http_config(1)
--- config eval
$::FakeServer . q{
    location =/t {
        content_by_lua_block {
            local autossl = require("resty.acme.autossl")
            local server = ngx.shared.server
            server:set("fail_dir", true)
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            autossl.update_cert({ domain = "b.test", type = "ecc" })
            ngx.say("requests: ", server:get("dir"))
            ngx.sleep(1.1)
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            ngx.say("requests after cooloff: ", server:get("dir"))
        }
    }
}
--- request
    GET /t
--- response_body
requests: 1
requests after cooloff: 2
--- error_log
acme directory listing failed: status code 503


=== TEST 2: Waits for Retry-After if the ACME server fails
--- http_config eval: ::make_http_config(1)
--- config eval
$::FakeServer . q{
    location =/t {
        content_by_lua_block {
            local autossl = require("resty.acme.autossl")
            local server = ngx.shared.server
            server:set("fail_dir", true)
            server:set("retry_after", "60")
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            ngx.sleep(1.1)
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            ngx.say("requests: ", server:get("dir"))
        }
    }
}
--- request
    GET /t
--- response_body
requests: 1
--- error_log
acme directory listing failed: status code 503


=== TEST 3: Waits for Retry-After if an order is rate limited, only for that domain
--- http_config eval: ::make_http_config(1)
--- config eval
$::FakeServer . q{
    location =/t {
        content_by_lua_block {
            local autossl = require("resty.acme.autossl")
            local server = ngx.shared.server
            server:set("retry_after", ngx.http_time(ngx.time() + 3600))
            ngx.say(autossl.update_cert({ domain = "a.test", type = "ecc" }))
            local remaining = autossl.storage:get("failure_lock:a.test") - ngx.now()
            ngx.say("waits for an hour: ", remaining > 3500 and remaining <= 3601)

            autossl.storage:delete("update_lock:a.test")
            ngx.sleep(1.1)
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            ngx.say("orders: ", server:get("order"))

            server:delete("retry_after")
            autossl.update_cert({ domain = "b.test", type = "ecc" })
            ngx.say("orders with another domain: ", server:get("order"))
            remaining = autossl.storage:get("failure_lock:b.test") - ngx.now()
            ngx.say("waits for failure_cooloff: ", remaining <= 1)
        }
    }
}
--- request
    GET /t
--- response_body
failed to create new order: too many
waits for an hour: true
orders: 1
orders with another domain: 2
waits for failure_cooloff: true
--- error_log
failed to create new order: too many


=== TEST 4: Tries again if the account can't be loaded because of an error that isn't JSON
--- http_config eval: ::make_http_config(1)
--- config eval
$::FakeServer . q{
    location =/t {
        content_by_lua_block {
            local autossl = require("resty.acme.autossl")
            local server = ngx.shared.server
            server:set("fail_account", true)
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            ngx.say("requests: ", server:get("account"), ", orders: ", server:get("order"))
            server:delete("fail_account")
            ngx.sleep(1.1)
            autossl.update_cert({ domain = "a.test", type = "ecc" })
            ngx.say("requests after cooloff: ", server:get("account"), ", orders: ", server:get("order"))
        }
    }
}
--- request
    GET /t
--- response_body
requests: 1, orders: nil
requests after cooloff: 2, orders: 1
--- error_log
failed to create account: unexpected response: status code 503
