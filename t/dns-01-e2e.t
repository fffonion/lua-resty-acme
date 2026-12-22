# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua 'no_plan';
use Cwd qw(cwd);


my $pwd = cwd();

env_to_nginx("TEST_TRY_NONCE_INFINITELY=1");

$ENV{'tm'} = time;

# Pebble uses pebble-challtestsrv as its DNS server (t/fixtures/docker-compose.yml).
# The test provider t/fixtures/challtestsrv_dns.lua writes the TXT records there,
# and the handler checks the records on the DNS port of challtestsrv.
our $HttpConfig = qq{
    lua_package_path "$pwd/lib/?.lua;$pwd/lib/?/init.lua;$pwd/t/fixtures/?.lua;$pwd/../lib/?.lua;$pwd/../lib/?/init.lua;;";
    lua_shared_dict acme 16m;
    lua_ssl_trusted_certificate $pwd/t/fixtures/pebble.minica.pem;

    init_by_lua_block {
        -- the Pebble directory uses localhost; connect to 127.0.0.1 without a resolver
        local old_tcp = ngx.socket.tcp
        local old_connect
        ngx.socket.tcp = function(...)
            local sock = old_tcp(...)
            old_connect = old_connect or sock.connect
            sock.connect = function(s, host, ...)
                if host == "localhost" then
                    host = "127.0.0.1"
                end
                return old_connect(s, host, ...)
            end
            return sock
        end

        package.loaded["resty.acme.dns_provider.challtestsrv"] = require("challtestsrv_dns")
    }
};

our $NewClient = q{
            local dns = require("challtestsrv_dns")
            local f = assert(io.open("/tmp/account.key"))
            local account_key = f:read("*a")
            f:close()

            local client = assert(require("resty.acme.client").new({
                api_uri = "https://localhost:14000/dir",
                account_key = account_key,
                account_email = "travis@youdomain.com",
                enabled_challenge_handlers = { "dns-01" },
                dns_provider_accounts = {
                    { name = "challtestsrv", provider = "challtestsrv", secret = "unused", zones = { "test" } },
                },
                dns_propagation = { timeout = 10, interval = 1, nameservers = { { "127.0.0.1", 8053 } } },
            }))
            assert(not client:init())
            assert(client:new_account())

            local domain = ngx.var.arg_domain
            local domain_key = require("resty.openssl.pkey").new():to_PEM("private")

            local function count_calls(prefix)
                local n = 0
                for _, c in ipairs(dns.calls) do
                    if c:sub(1, #prefix) == prefix then
                        n = n + 1
                    end
                end
                return n
            end
};

add_block_preprocessor(sub {
    my $block = shift;

    if (!defined $block->http_config) {
        $block->set_value("http_config", $HttpConfig);
    }

    if (!defined $block->timeout) {
        $block->set_value("timeout", "60");
    }
});

run_tests();

__DATA__
=== TEST 1: issues a certificate for a domain and its wildcard, and deletes both records
--- config eval
"
    location =/t {
        content_by_lua_block {
$::NewClient
            local cert, err, category = client:order_certificate(domain_key, domain, '*.' .. domain)
            ngx.say('err: ', err, ', category: ', category)

            local x509 = require('resty.openssl.x509')
            local san = assert(x509.new(cert)):get_subject_alt_name()
            ngx.say('san: ', san:tostring())
            -- the apex and the wildcard challenge use the same record name
            ngx.say('creates: ', count_calls('create _acme-challenge.' .. domain))
            ngx.say('deletes: ', count_calls('delete '))
            ngx.say('left: ', dns.count('_acme-challenge.' .. domain))
        }
    }
"
--- request eval
"GET /t?domain=e2e-dns01-1-$ENV{'tm'}.test"
--- response_body eval
"err: nil, category: nil
san: DNS=*.e2e-dns01-1-$ENV{'tm'}.test/DNS=e2e-dns01-1-$ENV{'tm'}.test
creates: 2
deletes: 2
left: 0
"
--- no_error_log
[error]



=== TEST 2: returns the dns_provider category when the provider fails
--- config eval
"
    location =/t {
        content_by_lua_block {
$::NewClient
            dns.fail_create['_acme-challenge.' .. domain] = true

            local cert, err, category = client:order_certificate(domain_key, domain)
            ngx.say('cert: ', cert)
            ngx.say('err: ', err)
            ngx.say('category: ', category)
        }
    }
"
--- request eval
"GET /t?domain=e2e-dns01-2-$ENV{'tm'}.test"
--- response_body eval
"cert: nil
err: error registering challenge: failed to create txt record _acme-challenge.e2e-dns01-2-$ENV{'tm'}.test: injected failure
category: dns_provider
"
--- no_error_log
[error]



=== TEST 3: returns the dns_propagation category, and the cleanup deletes the record
--- config eval
"
    location =/t {
        content_by_lua_block {
$::NewClient
            -- the provider returns an ID, but the record never appears in DNS
            dns.skip_create['_acme-challenge.' .. domain] = true

            local cert, err, category = client:order_certificate(domain_key, domain)
            ngx.say('cert: ', cert)
            ngx.say('category: ', category)
            ngx.say('deletes: ', count_calls('delete '))
            ngx.say('left: ', dns.count('_acme-challenge.' .. domain))
        }
    }
"
--- request eval
"GET /t?domain=e2e-dns01-3-$ENV{'tm'}.test"
--- response_body
cert: nil
category: dns_propagation
deletes: 1
left: 0
--- no_error_log
[error]
