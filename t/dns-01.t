# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua 'no_plan';
use Cwd qw(cwd);


my $pwd = cwd();

our $HttpConfig = qq{
    lua_package_path "$pwd/lib/?.lua;$pwd/lib/?/init.lua;$pwd/t/fixtures/?.lua;$pwd/../lib/?.lua;$pwd/../lib/?/init.lua;;";
    lua_shared_dict acme 1m;
};

# Every test server also serves the fake Cloudflare API of t/fixtures/dns01_helper.lua.
add_block_preprocessor(sub {
    my $block = shift;

    if (!defined $block->http_config) {
        $block->set_value("http_config", $HttpConfig);
    }

    $block->set_value("config", q{
    location /client/v4/ {
        content_by_lua_block {
            require("dns01_helper").serve()
        }
    }
} . $block->config);

    if (!defined $block->request) {
        $block->set_value("request", "GET /t");
    }

    if (!defined $block->no_error_log) {
        $block->set_value("no_error_log", "[error]");
    }
});

run_tests();

__DATA__
=== TEST 1: creates a tagged TXT record with the challenge value and verifies it
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" })

            local err, category = handler:register_challenge("tok", "tok.thumb", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err, ", category: ", category)

            local recs = h.find_records("_acme-challenge.www.example.com")
            ngx.say("records: ", #recs)
            ngx.say("value: ", recs[1].content == h.txt_value("tok.thumb"))
            ngx.say("zone: ", recs[1].zone_id)
            ngx.say("ttl: ", recs[1].ttl)
            ngx.say("tag: ", recs[1].comment:match("^lua%-resty%-acme %d+$") ~= nil)
            ngx.say("verified on: ", (next(h.state().queried)))
        }
    }
--- response_body
err: nil, category: nil
records: 1
value: true
zone: z-example
ttl: 60
tag: true
verified on: 192.0.2.53



=== TEST 2: uses only the identifier of the authorization, and strips the wildcard
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" })

            local err = handler:register_challenge("tok", "ka", { "www.example.com", "*.example.com" }, "*.example.com")
            ngx.say("err: ", err)
            ngx.say("www: ", #h.find_records("_acme-challenge.www.example.com"))
            ngx.say("apex: ", #h.find_records("_acme-challenge.example.com"))
        }
    }
--- response_body
err: nil
www: 0
apex: 1



=== TEST 3: an old caller without identifier gets a record for each domain
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" })

            -- both domains share one record name and value: the second create
            -- gets "identical record" and uses the existing record
            local err = handler:register_challenge("tok", "ka", { "example.com", "*.example.com" })
            ngx.say("err: ", err)
            ngx.say("records: ", #h.find_records("_acme-challenge.example.com"))

            err = handler:cleanup_challenge("tok", { "example.com", "*.example.com" })
            ngx.say("cleanup err: ", err)
            ngx.say("records: ", #h.find_records("_acme-challenge.example.com"))
        }
    }
--- response_body
err: nil
records: 1
cleanup err: nil
records: 0



=== TEST 4: cleanup deletes only the record of its own challenge
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler, storage = h.handler({ "example.com" })

            -- the apex and the wildcard challenge use the same record name
            assert(not handler:register_challenge("tok-a", "ka-a", { "example.com", "*.example.com" }, "example.com"))
            assert(not handler:register_challenge("tok-w", "ka-w", { "example.com", "*.example.com" }, "*.example.com"))
            ngx.say("records: ", #h.find_records("_acme-challenge.example.com"))

            local err = handler:cleanup_challenge("tok-a", { "example.com", "*.example.com" }, "example.com")
            ngx.say("cleanup err: ", err)
            local recs = h.find_records("_acme-challenge.example.com")
            ngx.say("records: ", #recs)
            ngx.say("kept the wildcard value: ", recs[1].content == h.txt_value("ka-w"))
            ngx.say("tracking tok-a: ", storage:get("dns-01:tok-a"))
            ngx.say("tracking tok-w: ", storage:get("dns-01:tok-w") ~= nil)
        }
    }
--- response_body
records: 2
cleanup err: nil
records: 1
kept the wildcard value: true
tracking tok-a: nil
tracking tok-w: true



=== TEST 5: chooses the longest configured zone
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local cjson = require("cjson")
            h.install()
            local handler, storage = h.handler({ "example.com", "sub.example.com" })

            local err = handler:register_challenge("tok", "ka", { "a.sub.example.com" }, "a.sub.example.com")
            ngx.say("err: ", err)
            ngx.say("zone: ", h.find_records("_acme-challenge.a.sub.example.com")[1].zone_id)
            local entry = cjson.decode(storage:get("dns-01:tok"))
            ngx.say("tracked zone: ", entry.records[1].zone)
        }
    }
--- response_body
err: nil
zone: z-sub
tracked zone: sub.example.com



=== TEST 6: matches zones on label boundaries
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" })

            local err, category = handler:register_challenge("tok", "ka", { "www.badexample.com" }, "www.badexample.com")
            ngx.say("err: ", err)
            ngx.say("category: ", category)
            ngx.say("api requests: ", #h.requests())
        }
    }
--- response_body
err: no dns provider account configured for domain www.badexample.com
category: dns_provider
api requests: 0



=== TEST 7: rejects a configured zone that is not a zone in the provider account
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            -- the provider has example.com, but no zone a.example.com
            local handler = h.handler({ "a.example.com" })

            local err, category = handler:register_challenge("tok", "ka", { "www.a.example.com" }, "www.a.example.com")
            ngx.say("err: ", err)
            ngx.say("category: ", category)
            ngx.say("creates: ", #h.requests("^POST"))
        }
    }
--- response_body
err: zone a.example.com is not a zone in the dns provider account
category: dns_provider
creates: 0



=== TEST 8: uses an identical record that already exists
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local cjson = require("cjson")
            h.install()
            local handler, storage = h.handler({ "example.com" })
            local existing = h.add_record({
                zone_id = "z-example",
                name = "_acme-challenge.www.example.com",
                content = h.txt_value("ka"),
            })

            local err = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("records: ", #h.find_records("_acme-challenge.www.example.com"))
            local entry = cjson.decode(storage:get("dns-01:tok"))
            ngx.say("tracked id is the existing id: ", entry.records[1].record_id == existing.id)
        }
    }
--- response_body
err: nil
records: 1
tracked id is the existing id: true



=== TEST 9: reports a failed create as a provider error, and cleanup removes the tracking entry
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local cjson = require("cjson")
            h.install()
            local handler, storage = h.handler({ "example.com" })
            h.state().fail.create = true

            local err, category = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("category: ", category)
            ngx.say("token in err: ", err:find(h.TOKEN, 1, true) ~= nil)

            -- the entry exists before the record, so that a crash leaves no untracked record
            local entry = cjson.decode(storage:get("dns-01:tok"))
            ngx.say("tracked: ", #entry.records, ", record id: ", entry.records[1].record_id)

            err = handler:cleanup_challenge("tok", { "www.example.com" }, "www.example.com")
            ngx.say("cleanup err: ", err)
            ngx.say("tracking: ", storage:get("dns-01:tok"))
        }
    }
--- response_body
err: failed to create txt record _acme-challenge.www.example.com: POST /zones/z-example/dns_records: cloudflare returned status 500 (1000: create failed)
category: dns_provider
token in err: false
tracked: 1, record id: nil
cleanup err: nil
tracking: nil



=== TEST 10: does not put the API token in an authentication error
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" })
            local sent_token = h.TOKEN
            -- the fake API now expects another token
            h.TOKEN = "another-token"

            local err, category = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("category: ", category)
            ngx.say("token in err: ", err:find(sent_token, 1, true) ~= nil)
        }
    }
--- response_body
err: failed to find dns zone for _acme-challenge.www.example.com: GET /zones: cloudflare returned status 403 (10000: Authentication error)
category: dns_provider
token in err: false



=== TEST 11: keeps the tracking entry when a delete fails, and a later cleanup deletes the record
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler, storage = h.handler({ "example.com" })
            assert(not handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com"))

            h.state().fail.delete = true
            local err = handler:cleanup_challenge("tok", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("records: ", #h.find_records("_acme-challenge.www.example.com"))
            ngx.say("tracking: ", storage:get("dns-01:tok") ~= nil)

            h.state().fail.delete = false
            err = handler:cleanup_challenge("tok", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("records: ", #h.find_records("_acme-challenge.www.example.com"))
            ngx.say("tracking: ", storage:get("dns-01:tok") ~= nil)
        }
    }
--- response_body_like
err: failed to delete txt record _acme-challenge.www.example.com: DELETE /zones/z-example/dns_records/r\d+: cloudflare returned status 500 \(1000: delete failed\)
records: 1
tracking: true
err: nil
records: 0
tracking: false



=== TEST 12: treats a record that is already gone as deleted
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler, storage = h.handler({ "example.com" })
            assert(not handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com"))
            h.state().records = {}

            local err = handler:cleanup_challenge("tok", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("tracking: ", storage:get("dns-01:tok"))
        }
    }
--- response_body
err: nil
tracking: nil



=== TEST 13: reports a propagation timeout, and cleanup deletes the record
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" }, { timeout = 0.3, interval = 0.1, nameservers = { "192.0.2.53" } })
            h.state().lagging["192.0.2.53"] = true

            local err, category = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("category: ", category)

            err = handler:cleanup_challenge("tok", { "www.example.com" }, "www.example.com")
            ngx.say("cleanup err: ", err)
            ngx.say("records: ", #h.find_records("_acme-challenge.www.example.com"))
        }
    }
--- response_body
err: timeout (0.3s) exceeded to verify txt record, latest error was: txt record mismatch
category: dns_propagation
cleanup err: nil
records: 0



=== TEST 14: checks each authoritative name server of the zone
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" }, {
                timeout = 1, interval = 0.1, nameservers = { "192.0.2.53" }, authoritative = true,
            })

            local err = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            local queried = h.state().queried
            ngx.say("ns1: ", queried["192.0.2.1"], ", ns2: ", queried["192.0.2.2"], ", configured: ", queried["192.0.2.53"])
        }
    }
--- response_body
err: nil
ns1: true, ns2: true, configured: nil



=== TEST 15: fails when one authoritative name server does not have the record
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" }, {
                timeout = 0.3, interval = 0.1, nameservers = { "192.0.2.53" }, authoritative = true,
            })
            h.state().lagging["192.0.2.2"] = true

            local err, category = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("category: ", category)
        }
    }
--- response_body
err: timeout (0.3s) exceeded to verify txt record, latest error was: txt record mismatch
category: dns_propagation



=== TEST 16: uses the resolve function for the name server addresses
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local addresses = { ["ns1.cf.test"] = "198.51.100.1", ["ns2.cf.test"] = "198.51.100.2" }
            local handler = h.handler({ "example.com" }, {
                timeout = 1, interval = 0.1, authoritative = true,
                resolve = function(host) return addresses[host] end,
            })

            local err = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            local queried = h.state().queried
            ngx.say("ns1: ", queried["198.51.100.1"], ", ns2: ", queried["198.51.100.2"])
        }
    }
--- response_body
err: nil
ns1: true, ns2: true



=== TEST 17: uses the configured resolvers when no authoritative name server resolves
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" }, {
                timeout = 1, interval = 0.1, nameservers = { "192.0.2.53" }, authoritative = true,
            })
            h.state().ns_addresses = {}

            local err = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("configured: ", h.state().queried["192.0.2.53"])
        }
    }
--- response_body
err: nil
configured: true
--- error_log
failed to resolve name server ns1.cf.test: no address for ns1.cf.test
no authoritative name server resolved for zone example.com, using the configured resolvers



=== TEST 18: sweep deletes stale tracked records and old tagged records only
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local cjson = require("cjson")
            h.install()
            local handler, storage = h.handler({ "example.com" })
            ngx.update_time()
            local now = math.floor(ngx.now())
            local old = now - 7200

            local function add(name, comment)
                return h.add_record({ zone_id = "z-example", name = name, content = "x", comment = comment })
            end

            -- an interrupted order: the tracking entry is still in the storage
            local tracked = add("_acme-challenge.tracked.example.com", "lua-resty-acme " .. old)
            storage:set("dns-01:old", cjson.encode({ records = { {
                account = "cf", fqdn = tracked.name, zone = "example.com",
                zone_id = "z-example", record_id = tracked.id, created_at = old,
            } } }))
            -- an interrupted order that lost its tracking entry
            add("_acme-challenge.orphan.example.com", "lua-resty-acme " .. old)
            -- a running order
            assert(not handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com"))
            -- records of other owners
            add("_acme-challenge.recent.example.com", "lua-resty-acme " .. (now - 10))
            add("_acme-challenge.other.example.com", "other-tool " .. old)
            add("_acme-challenge.nocomment.example.com", nil)
            add("_acme-challenge.prefix.example.com", "lua-resty-acme-x " .. old)

            local deleted, err = handler:sweep(3600)
            ngx.say("deleted: ", deleted, ", err: ", err)
            local names = {}
            for _, r in ipairs(h.state().records) do
                names[#names + 1] = r.name:match("^_acme%-challenge%.([^.]+)")
            end
            table.sort(names)
            ngx.say("kept: ", table.concat(names, " "))
            ngx.say("old tracking: ", storage:get("dns-01:old"))
            ngx.say("running tracking: ", storage:get("dns-01:tok") ~= nil)
        }
    }
--- response_body
deleted: 2, err: nil
kept: nocomment other prefix recent www
old tracking: nil
running tracking: true



=== TEST 19: sweep keeps a stale tracking entry when the delete fails
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local cjson = require("cjson")
            h.install()
            local handler, storage = h.handler({ "example.com" })
            ngx.update_time()
            local old = math.floor(ngx.now()) - 7200

            local rec = h.add_record({
                zone_id = "z-example", name = "_acme-challenge.tracked.example.com",
                content = "x", comment = "lua-resty-acme " .. old,
            })
            storage:set("dns-01:old", cjson.encode({ records = { {
                account = "cf", fqdn = rec.name, zone = "example.com",
                zone_id = "z-example", record_id = rec.id, created_at = old,
            } } }))
            h.state().fail.delete = true

            local deleted, err = handler:sweep(3600)
            ngx.say("deleted: ", deleted)
            ngx.say("err: ", err ~= nil and err:find("delete failed", 1, true) ~= nil)
            ngx.say("records: ", #h.state().records)
            ngx.say("old tracking: ", storage:get("dns-01:old") ~= nil)
        }
    }
--- response_body
deleted: 0
err: true
records: 1
old tracking: true



=== TEST 20: supports a provider with only the v1 functions
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local calls = {}
            package.loaded["resty.acme.dns_provider.fakev1"] = {
                new = function()
                    return {
                        post_txt_record = function(_, fqdn, content)
                            calls[#calls + 1] = "post " .. fqdn
                            h.add_record({ name = fqdn, content = content })
                            return true
                        end,
                        delete_txt_record = function(_, fqdn)
                            calls[#calls + 1] = "delete " .. fqdn
                            h.state().records = {}
                            return true
                        end,
                    }
                end,
            }
            local handler = h.handler({ "example.com" }, nil, {
                { name = "v1", provider = "fakev1", secret = "s", domains = { "v1.test" } },
            })

            local err = handler:register_challenge("tok", "ka", { "v1.test" }, "v1.test")
            ngx.say("err: ", err)
            err = handler:cleanup_challenge("tok", { "v1.test" }, "v1.test")
            ngx.say("cleanup err: ", err)
            ngx.say(table.concat(calls, ", "))
        }
    }
--- response_body
err: nil
cleanup err: nil
post _acme-challenge.v1.test, delete _acme-challenge.v1.test



=== TEST 21: rejects an account without domains or zones
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = require("resty.acme.challenge.dns-01").new(h.storage())
            local ok, err = handler:update_dns_provider_info({
                { name = "cf", provider = "cloudflare", secret = "s" },
            })
            ngx.say(ok, ", ", err)
        }
    }
--- response_body
nil, dns provider account cf doesn't have domains or zones



=== TEST 22: the Cloudflare provider reads every page of a list
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            for i = 1, 5 do
                h.add_record({ zone_id = "z-example", name = "_acme-challenge.n" .. i .. ".example.com",
                               content = "x", comment = "lua-resty-acme " .. i })
            end
            h.add_record({ zone_id = "z-example", name = "_acme-challenge.untagged.example.com", content = "x" })

            local api = require("resty.acme.dns_provider.cloudflare").new(h.TOKEN)
            local records, err = api:list_tagged_txt_records({ id = "z-example", name = "example.com" }, "lua-resty-acme ")
            ngx.say("records: ", records and #records, ", err: ", err)
            ngx.say("list requests: ", #h.requests("^GET /zones/z%-example/dns_records$"))
        }
    }
--- response_body
records: 5, err: nil
list requests: 3
