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
                        delete_txt_record = function(_, fqdn, content)
                            calls[#calls + 1] = "delete " .. fqdn
                            calls[#calls + 1] = "content " .. tostring(content == h.txt_value("ka"))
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
post _acme-challenge.v1.test, delete _acme-challenge.v1.test, content true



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



=== TEST 23: cleanup finds a record by its content when the create response is lost
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler, storage = h.handler({ "example.com" })
            h.state().fail.lose_create = true

            local _, category = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("category: ", category)
            ngx.say("records: ", #h.find_records("_acme-challenge.www.example.com"))

            local err = handler:cleanup_challenge("tok", { "www.example.com" }, "www.example.com")
            ngx.say("cleanup err: ", err)
            ngx.say("records: ", #h.find_records("_acme-challenge.www.example.com"))
            ngx.say("tracking: ", storage:get("dns-01:tok"))
        }
    }
--- response_body
category: dns_provider
records: 1
cleanup err: nil
records: 0
tracking: nil



=== TEST 24: a retry with the same token keeps the records of the earlier try
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" })

            assert(not handler:register_challenge("tok", "ka", { "a.example.com", "b.example.com" }, "a.example.com"))
            assert(not handler:register_challenge("tok", "ka", { "a.example.com", "b.example.com" }, "b.example.com"))
            ngx.say("records: ", #h.state().records)

            local err = handler:cleanup_challenge("tok", { "a.example.com", "b.example.com" })
            ngx.say("cleanup err: ", err)
            ngx.say("records: ", #h.state().records)
        }
    }
--- response_body
records: 2
cleanup err: nil
records: 0



=== TEST 25: a failed cleanup keeps only the records that it did not delete
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local cjson = require("cjson")
            h.install()
            local handler, storage = h.handler({ "example.com" })
            assert(not handler:register_challenge("tok", "ka", { "a.example.com", "b.example.com" }))
            local b = h.find_records("_acme-challenge.b.example.com")[1]
            h.state().fail.delete_ids[b.id] = true

            local err = handler:cleanup_challenge("tok", { "a.example.com", "b.example.com" })
            ngx.say("err: ", err ~= nil)
            local entry = cjson.decode(storage:get("dns-01:tok"))
            ngx.say("tracked: ", #entry.records, " ", entry.records[1].fqdn)

            h.state().fail.delete_ids = {}
            local deletes = #h.requests("^DELETE")
            err = handler:cleanup_challenge("tok", { "a.example.com", "b.example.com" })
            ngx.say("err: ", err)
            ngx.say("deletes on retry: ", #h.requests("^DELETE") - deletes)
            ngx.say("records: ", #h.state().records)
        }
    }
--- response_body
err: true
tracked: 1 _acme-challenge.b.example.com
err: nil
deletes on retry: 1
records: 0



=== TEST 26: does not change the configured nameservers table
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local nameservers = { "192.0.2.53" }
            local handler = h.handler({ "example.com" }, { timeout = 1, interval = 0.1, nameservers = nameservers })

            local err = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err)
            ngx.say("entry: ", type(nameservers[1]), " ", nameservers[1])
        }
    }
--- response_body
err: nil
entry: string 192.0.2.53



=== TEST 27: the Cloudflare provider stops a list after 100 pages
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            h.state().page_size = 1
            for i = 1, 101 do
                h.add_record({ zone_id = "z-example", name = "n" .. i, content = "x", comment = "lua-resty-acme 1" })
            end

            local api = require("resty.acme.dns_provider.cloudflare").new(h.TOKEN)
            local records, err = api:list_tagged_txt_records({ id = "z-example", name = "example.com" }, "lua-resty-acme ")
            ngx.say("records: ", records, ", err: ", err)
            ngx.say("list requests: ", #h.requests("^GET /zones/z%-example/dns_records$"))
        }
    }
--- response_body
records: nil, err: list has more than 100 pages
list requests: 100



=== TEST 28: the Cloudflare v1 delete with content deletes only the matching record
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            h.add_record({ zone_id = "z-example", name = "_acme-challenge.example.com", content = "apex" })
            h.add_record({ zone_id = "z-example", name = "_acme-challenge.example.com", content = '"wildcard"' })

            local api = require("resty.acme.dns_provider.cloudflare").new(h.TOKEN)
            ngx.say(api:delete_txt_record("_acme-challenge.example.com", "wildcard"))
            local recs = h.find_records("_acme-challenge.example.com")
            ngx.say("records: ", #recs, " ", recs[1].content)

            ngx.say(api:delete_txt_record("_acme-challenge.example.com"))
            ngx.say("records: ", #h.find_records("_acme-challenge.example.com"))
        }
    }
--- response_body
true
records: 1 apex
true
records: 0



=== TEST 29: sweep finds an old tagged record in the zone of a domains account
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler_with({
                { name = "cf", provider = "cloudflare", secret = h.TOKEN, domains = { "www.example.com" } },
            })
            ngx.update_time()
            -- the tracking entry is lost, for example in shm after a restart
            h.add_record({ zone_id = "z-example", name = "_acme-challenge.www.example.com", content = "x",
                           comment = "lua-resty-acme " .. (math.floor(ngx.now()) - 7200) })

            local deleted, err = handler:sweep(3600)
            ngx.say("deleted: ", deleted, ", err: ", err)
            ngx.say("records: ", #h.state().records)
        }
    }
--- response_body
deleted: 1, err: nil
records: 0



=== TEST 30: sweep skips a configured zone that is not a zone in the provider account
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "a.example.com" })
            ngx.update_time()
            h.add_record({ zone_id = "z-example", name = "_acme-challenge.b.example.com", content = "x",
                           comment = "lua-resty-acme " .. (math.floor(ngx.now()) - 7200) })

            local deleted, err = handler:sweep(3600)
            ngx.say("deleted: ", deleted, ", err: ", err)
            ngx.say("records: ", #h.state().records)
        }
    }
--- response_body
deleted: 0, err: zone a.example.com is not a zone in the dns provider account
records: 1



=== TEST 31: the dynv6 delete removes only the TXT record with the same name and content
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            h.state().dynv6.records = {
                { id = 1, type = "A", name = "", data = "192.0.2.1" },
                { id = 2, type = "TXT", name = "_acme-challenge", data = "apex" },
                { id = 3, type = "TXT", name = "_acme-challenge", data = "wildcard" },
                { id = 4, type = "TXT", name = "challenge", data = "wildcard" },
            }

            local api = require("resty.acme.dns_provider.dynv6").new("token")
            ngx.say(api:delete_txt_record("_acme-challenge.example.com", "wildcard"))
            local ids = {}
            for _, r in ipairs(h.state().dynv6.records) do
                ids[#ids + 1] = r.id
            end
            ngx.say("kept: ", table.concat(ids, " "))
        }
    }
--- response_body
true
kept: 1 2 4



=== TEST 32: the dnspod-intl delete matches the content, and returns an API error
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            h.state().dnspod.records = {
                { id = 1, type = "TXT", sub_domain = "_acme-challenge", value = "apex" },
                { id = 2, type = "TXT", sub_domain = "_acme-challenge", value = "wildcard" },
            }

            local api = require("resty.acme.dns_provider.dnspod-intl").new("token")
            ngx.say(api:delete_txt_record("_acme-challenge.example.com", "wildcard"))
            ngx.say("kept: ", h.state().dnspod.records[1].value, ", count: ", #h.state().dnspod.records)

            h.state().dnspod.fail_list = true
            ngx.say(api:delete_txt_record("_acme-challenge.example.com", "apex"))
        }
    }
--- response_body
true
kept: apex, count: 1
nilget_record_id: get_record_id: dnspod returned -1: Login failed



=== TEST 33: cleanup and sweep return a raised provider error, and keep the entry
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            h.install_v1(function() error("provider bug") end)
            local handler, storage = h.handler(nil, nil, {
                { name = "v1", provider = "fakev1", secret = "s", domains = { "v1.test" } },
            })
            assert(not handler:register_challenge("tok", "ka", { "v1.test" }, "v1.test"))

            local err = handler:cleanup_challenge("tok", { "v1.test" }, "v1.test")
            ngx.say("cleanup err: ", err:find("provider bug", 1, true) ~= nil)
            ngx.say("tracking: ", storage:get("dns-01:tok") ~= nil)

            local deleted, serr = handler:sweep(-1)
            ngx.say("sweep: ", deleted, " ", serr:find("provider bug", 1, true) ~= nil)
        }
    }
--- response_body
cleanup err: true
tracking: true
sweep: 0 true



=== TEST 34: sweep counts a record that it finds by its content
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" })
            h.state().fail.lose_create = true
            handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            h.state().fail.lose_create = false

            -- a negative max_age makes every entry stale
            local deleted, err = handler:sweep(-1)
            ngx.say("deleted: ", deleted, ", err: ", err)
            ngx.say("records: ", #h.state().records)
        }
    }
--- response_body
deleted: 1, err: nil
records: 0



=== TEST 35: matches a domains entry without regard to case
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            h.install_v1()
            local handler = h.handler_with({
                { name = "v1", provider = "fakev1", secret = "s", domains = { "Example.COM" } },
            })

            -- the CA returns the identifier in lowercase
            local err = handler:register_challenge("tok", "ka", { "Example.COM" }, "example.com")
            ngx.say("err: ", err)
        }
    }
--- response_body
err: nil



=== TEST 36: rejects two accounts with the same name
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = require("resty.acme.challenge.dns-01").new(h.storage())
            local ok, err = handler:update_dns_provider_info({
                { name = "cf", provider = "cloudflare", secret = "a", zones = { "example.com" } },
                { name = "cf", provider = "cloudflare", secret = "b", zones = { "example.org" } },
            })
            ngx.say(ok, ", ", err)
        }
    }
--- response_body
nil, duplicate dns provider account name cf



=== TEST 37: a failed cleanup keeps the original expiry of the entry
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local cjson = require("cjson")
            h.install()
            h.install_v1(function() return nil, "token revoked" end)
            local handler = h.handler(nil, nil, {
                { name = "v1", provider = "fakev1", secret = "s", domains = { "v1.test" } },
            })
            ngx.update_time()
            ngx.shared.acme:set("dns-01:tok", cjson.encode({ records = { {
                account = "v1", fqdn = "_acme-challenge.v1.test", v1 = true,
                created_at = ngx.now() - 6 * 86400,
            } } }), 86400)

            local err = handler:cleanup_challenge("tok", { "v1.test" }, "v1.test")
            ngx.say("err: ", err)
            local ttl = ngx.shared.acme:ttl("dns-01:tok")
            ngx.say("about one day left: ", ttl > 86000 and ttl <= 86400)
        }
    }
--- response_body
err: failed to delete txt record _acme-challenge.v1.test: token revoked
about one day left: true



=== TEST 38: uses an existing record when Cloudflare returns 81057
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            h.state().exists_code = 81057
            local existing = h.add_record({ zone_id = "z-example", name = "_acme-challenge.example.com", content = "v" })

            local api = require("resty.acme.dns_provider.cloudflare").new(h.TOKEN)
            local zone = { id = "z-example", name = "example.com" }
            local id, err = api:create_txt_record(zone, "_acme-challenge.example.com", "v", "c")
            ngx.say("existing id: ", id == existing.id, ", err: ", err)
            ngx.say("records: ", #h.state().records)
        }
    }
--- response_body
existing id: true, err: nil
records: 1



=== TEST 39: the propagation check uses the next name server when the first does not answer
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local handler = h.handler({ "example.com" }, { timeout = 1, interval = 0.1, nameservers = { "192.0.2.53", "192.0.2.54" } })
            h.state().down["192.0.2.53"] = true

            local err, category = handler:register_challenge("tok", "ka", { "www.example.com" }, "www.example.com")
            ngx.say("err: ", err, ", category: ", category)
            ngx.say("queried: ", h.state().queried["192.0.2.53"], " ", h.state().queried["192.0.2.54"])
        }
    }
--- response_body
err: nil, category: nil
queried: true true



=== TEST 40: dynv6 selects the zone on a label boundary, and creates and deletes a relative name
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            h.state().dynv6.zones = {
                { id = 1, name = "foo.dynv6.net" },
                { id = 2, name = "myfoo.dynv6.net" },
                { id = 3, name = "my-site.dynv6.net" },
            }

            local api = require("resty.acme.dns_provider.dynv6").new("token")
            ngx.say(api:post_txt_record("_acme-challenge.www.myfoo.dynv6.net", "a"))
            ngx.say(api:post_txt_record("_acme-challenge.my-site.dynv6.net", "b"))
            for _, r in ipairs(h.state().dynv6.records) do
                ngx.say("zone ", r.zoneID, ": ", r.name)
            end

            -- the real API returns 204 for a delete
            ngx.say(api:delete_txt_record("_acme-challenge.www.myfoo.dynv6.net", "a"))
            ngx.say(api:delete_txt_record("_acme-challenge.my-site.dynv6.net", "b"))
            ngx.say("records: ", #h.state().dynv6.records)
        }
    }
--- response_body
true
true
zone 2: _acme-challenge.www
zone 3: _acme-challenge
true
true
records: 0



=== TEST 41: dnspod-intl returns an API error in the body of a create or remove response
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local d = h.state().dnspod
            local api = require("resty.acme.dns_provider.dnspod-intl").new("token")

            ngx.say(api:post_txt_record("_acme-challenge.example.com", "v"))
            ngx.say("created: ", d.records[1].sub_domain, " ", d.records[1].value)

            d.create_error = { code = "7", message = "You don't have the permission" }
            ngx.say(api:post_txt_record("_acme-challenge.example.com", "w"))

            d.remove_error = { code = "-1", message = "Login fails" }
            ngx.say(api:delete_txt_record("_acme-challenge.example.com", "v"))

            -- 8 means that the record id is invalid: the record is already gone
            d.remove_error = { code = "8", message = "Invalid record id" }
            ngx.say(api:delete_txt_record("_acme-challenge.example.com", "v"))

            d.remove_error = nil
            ngx.say(api:delete_txt_record("_acme-challenge.example.com", "v"))
            ngx.say("records: ", #d.records)
        }
    }
--- response_body
true
created: _acme-challenge v
nilpost_txt_record: dnspod returned 200 7: You don't have the permission
nildelete_txt_record: dnspod returned 200 -1: Login fails
true
true
records: 0



=== TEST 42: order_certificate cleans up after a raised error, and returns the error
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local client = h.stub_client(function() error("handler bug") end)

            local cert, err, category = client:order_certificate("key", "example.com")
            ngx.say("cert: ", cert, ", category: ", category)
            ngx.say("err: ", err:find("^failed to order certificate: .*handler bug") ~= nil)
            ngx.say("cleaned up: ", table.concat(client.cleaned, " "))
        }
    }
--- response_body
cert: nil, category: nil
err: true
cleaned up: tok1



=== TEST 43: a raised cleanup error keeps the original error and category
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local client = h.stub_client(function() return "provider failed", "dns_provider" end,
                                         function() error("cleanup bug") end)

            local cert, err, category = client:order_certificate("key", "example.com")
            ngx.say("cert: ", cert, ", category: ", category)
            ngx.say("err: ", err)
            ngx.say("cleaned up: ", table.concat(client.cleaned, " "))
        }
    }
--- response_body
cert: nil, category: dns_provider
err: error registering challenge: provider failed
cleaned up: tok1
--- error_log
cleanup bug



=== TEST 44: a failed sweep delete keeps the original expiry of the entry
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local cjson = require("cjson")
            h.install()
            h.install_v1(function() return nil, "token revoked" end)
            local handler = h.handler(nil, nil, {
                { name = "v1", provider = "fakev1", secret = "s", domains = { "v1.test" } },
            })
            ngx.update_time()
            ngx.shared.acme:set("dns-01:tok", cjson.encode({ records = { {
                account = "v1", fqdn = "_acme-challenge.v1.test", v1 = true,
                created_at = ngx.now() - 6 * 86400,
            } } }), 86400)

            local deleted, err = handler:sweep(-1)
            ngx.say("deleted: ", deleted, ", err: ", err)
            local ttl = ngx.shared.acme:ttl("dns-01:tok")
            ngx.say("about one day left: ", ttl > 86000 and ttl <= 86400)
        }
    }
--- response_body
deleted: 0, err: failed to delete txt record _acme-challenge.v1.test: token revoked
about one day left: true



=== TEST 45: autossl passes the dns-01 options to the client, and extends the update lock
--- config
    location =/t {
        content_by_lua_block {
            local autossl = require("resty.acme.autossl")
            -- skip the slow RSA account key
            autossl.create_account_key = function() return "unused" end
            local accounts = {
                { name = "cf", provider = "cloudflare", secret = "s", zones = { "example.com" } },
            }
            local function init(autossl_extra, acme_config)
                local conf = {
                    tos_accepted = true,
                    storage_adapter = "shm",
                    storage_config = { shm_name = "acme" },
                    enabled_challenge_handlers = { "dns-01" },
                    dns_provider_accounts = accounts,
                }
                for k, v in pairs(autossl_extra) do
                    conf[k] = v
                end
                autossl.init(conf, acme_config)
                local handler = autossl.client.challenge_handlers["dns-01"]
                ngx.say("timeout: ", handler.propagation_timeout, ", tag: ", handler.record_tag,
                        ", lock ttl: ", autossl.lock_ttl)
            end

            init({ dns_propagation = { timeout = 600 }, dns_record_tag = "from-autossl" },
                 { dns_propagation = { timeout = 30 }, dns_record_tag = "from-acme" })
            init({ wildcard_domain_in_san = true },
                 { dns_propagation = { timeout = 30 }, dns_record_tag = "from-acme" })
            init({}, {})
        }
    }
--- response_body
timeout: 600, tag: from-autossl, lock ttl: 900
timeout: 30, tag: from-acme, lock ttl: 360
timeout: 300, tag: lua-resty-acme, lock ttl: 600



=== TEST 46: a failed order does not keep the update lock longer than the default
--- config
    location =/t {
        content_by_lua_block {
            local autossl = require("resty.acme.autossl")
            autossl.create_account_key = function() return "unused" end
            autossl.init({
                tos_accepted = true,
                storage_adapter = "shm",
                storage_config = { shm_name = "acme" },
                enabled_challenge_handlers = { "dns-01" },
                dns_provider_accounts = {
                    { name = "cf", provider = "cloudflare", secret = "s", zones = { "example.com" } },
                },
            }, {})
            ngx.say("lock ttl: ", autossl.lock_ttl)

            -- init_worker does not run in content_by_lua_block.
            autossl.storage = require("resty.acme.storage.shm").new({ shm_name = "acme" })
            autossl.client_initialized = true
            autossl.is_domain_whitelisted = function(domain) return domain end
            autossl.client = {
                order_certificate = function()
                    ngx.say("lock held during the order: ",
                            ngx.shared.acme:ttl("update_lock:example.com") > 500)
                    return nil, "bad token"
                end,
            }

            local err = autossl.update_cert({ domain = "example.com", type = "rsa" })
            ngx.say("err: ", err)
            local ttl = ngx.shared.acme:ttl("update_lock:example.com")
            ngx.say("update lock kept: ", ttl ~= nil and ttl > 0 and ttl <= 300)
            ngx.say("failure lock set: ", ngx.shared.acme:get("failure_lock:example.com") ~= nil)
        }
    }
--- response_body
lock ttl: 600
lock held during the order: true
err: bad token
update lock kept: true
failure lock set: true
--- error_log
error updating cert for example.com err: bad token
--- no_error_log
[crit]



=== TEST 47: a successful SAN order releases the lock of the wildcard domain
--- config
    location =/t {
        content_by_lua_block {
            local autossl = require("resty.acme.autossl")
            autossl.create_account_key = function() return "unused" end
            autossl.init({
                tos_accepted = true,
                storage_adapter = "shm",
                storage_config = { shm_name = "acme" },
                wildcard_domain_in_san = true,
                domain_key_types = { "ecc" },
            }, {})

            -- init_worker does not run in content_by_lua_block.
            autossl.storage = require("resty.acme.storage.shm").new({ shm_name = "acme" })
            autossl.client_initialized = true
            autossl.is_domain_whitelisted = function(domain) return domain end
            local ordered
            autossl.client = {
                order_certificate = function(_, _, domain, alt_domain)
                    ordered = domain .. "," .. alt_domain
                    return "cert"
                end,
            }

            local err = autossl.update_cert({ domain = "*.w.test", type = "ecc" })
            ngx.say("err: ", err)
            ngx.say("ordered: ", ordered)
            ngx.say("lock released: ", ngx.shared.acme:get("update_lock:*.w.test") == nil)
        }
    }
--- response_body
err: nil
ordered: w.test,*.w.test
lock released: true



=== TEST 48: a failed order keeps the self-expiring responses until the result is final
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            -- the stub client cleans up the tokens of its fake handler
            local client = h.stub_client(function() return "dns failed", "dns_provider" end)
            local cleaned = client.cleaned
            local fake = client.challenge_handlers["fake-01"]
            client.challenge_handlers = {
                ["http-01"] = {
                    register_challenge = function() end,
                    cleanup_challenge = function(_, token)
                        cleaned[#cleaned + 1] = "http-" .. token
                    end,
                },
                ["dns-01"] = fake,
            }
            client.post = function()
                return {
                    identifier = { value = "example.com" },
                    challenges = {
                        { type = "http-01", status = "pending", token = "h1", url = "c1" },
                        { type = "dns-01", status = "pending", token = "d1", url = "c2" },
                    },
                }, {}
            end
            local cert, err, category = client:order_certificate("key", "example.com")
            ngx.say("cert: ", cert, ", category: ", category, ", err: ", err)
            -- the CA can still fetch the http-01 response
            ngx.say("cleaned up: ", table.concat(cleaned, " "))
        }
    }
--- response_body
cert: nil, category: dns_provider, err: error registering challenge: dns failed
cleaned up: d1



=== TEST 49: dnspod-intl accepts a create of a record that already exists
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            h.install()
            local d = h.state().dnspod
            local api = require("resty.acme.dns_provider.dnspod-intl").new("token")

            ngx.say(api:post_txt_record("_acme-challenge.example.com", "v"))
            -- the fake API rejects the identical record
            ngx.say(api:post_txt_record("_acme-challenge.example.com", "v"))
            ngx.say("records: ", #d.records)

            -- a different value is a new record, and a real error stays an error
            ngx.say(api:post_txt_record("_acme-challenge.example.com", "w"))
            d.create_error = { code = "7", message = "You don't have the permission" }
            ngx.say(api:post_txt_record("_acme-challenge.example.com", "x"))
            ngx.say("records: ", #d.records)
        }
    }
--- response_body
true
true
records: 1
true
nilpost_txt_record: dnspod returned 200 7: You don't have the permission
records: 2



=== TEST 50: the order flow cleans up after a final result, and returns the category
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local key = require("resty.openssl.pkey").new():to_PEM("private")
            for _, status in ipairs({ "invalid", "ready" }) do
                local client = h.stub_client(function() end)
                client.challenge_handlers["http-01"] = client.challenge_handlers["fake-01"]
                client.post = function(_, url)
                    if url == "order" then
                        return { status = status, authorizations = {} }, {}
                    end
                    return { identifier = { value = "example.com" },
                             challenges = { { type = "http-01", status = "pending",
                                              token = "h1", url = "c1" } } }, {}
                end
                client.finalize = function() return "cert" end
                local _, _, category = client:order_certificate(key, "example.com")
                ngx.say(status, ": ", category, ", cleaned: ", table.concat(client.cleaned, " "))
            end
        }
    }
--- response_body
invalid: challenge_validation, cleaned: h1
ready: nil, cleaned: h1



=== TEST 51: the handler gets the wildcard prefix in the identifier
--- config
    location =/t {
        content_by_lua_block {
            local h = require("dns01_helper")
            local client = h.stub_client(function() end)
            local seen
            client.challenge_handlers["fake-01"].register_challenge = function(_, _, _, _, identifier)
                seen = identifier
                return "stop"
            end
            client.post = function()
                return { identifier = { value = "example.com" }, wildcard = true,
                         challenges = { { type = "fake-01", status = "pending",
                                          token = "t", url = "c" } } }, {}
            end
            client:order_certificate("key", "*.example.com")
            ngx.say(seen)
        }
    }
--- response_body
*.example.com
