package.path = "lua/?.lua;" .. package.path

local function cache()
    return {
        get = function(self, name) return self[name] end,
        set = function(self, name, raw, ttl) self[name], self.ttl = raw, ttl end,
        safe_set = function(self, name, value) self[name] = value; return true end,
    }
end
local http, stream = cache(), cache()
_G.ngx = {
    config = {subsystem = "http"}, now = function() return 0 end,
    shared = {dns_cache = http, stream_dns_cache = stream, meta_store = cache(), stream_meta_store = cache()},
}
local servers = "invalid"
os.getenv = function(key)
    assert(key == "CUBE_EGRESS_DNS_RESOLVERS")
    return servers
end
local calls, records = 0, {}
local dns = {TYPE_A = 1, TYPE_CNAME = 5, SECTION_AN = 1}
package.loaded["resty.dns.resolver"] = dns
function dns:new(opts)
    assert(table.concat(opts.nameservers, ",") == "192.0.2.1,192.0.2.2")
    return self
end
function dns:query(name, opts)
    assert(opts.qtype == self.TYPE_A)
    calls = calls + 1
    return records[name]
end
local function a(name, address, ttl, section)
    return {section = section or 1, type = 1, name = name, address = address, ttl = ttl}
end
local function cname(name, target)
    return {section = 1, type = 5, name = name, cname = target, ttl = 7}
end

local resolver = require "upstream_resolver"
local resolve = resolver.resolve
local function fails(name, reason)
    local ip, err = resolve(name)
    assert(ip == nil and err == reason, tostring(ip) .. ":" .. tostring(err))
end
fails("1.2.3.4", "invalid_upstream_host")
fails("*.example.test", "invalid_upstream_host")
fails("example.test", "invalid_dns_resolver")
servers = "192.0.2.1, 192.0.2.2"
records["example.test"] = {
    a("other.test", "192.0.2.99", 1),
    a("example.test", "192.0.2.99", 1, 3),
    cname("Example.Test", "EDGE.test."),
    a("edge.test", "192.0.2.11", 600),
    a("edge.test", "192.0.2.12", 30),
}
assert(resolve("EXAMPLE.test.") == "192.0.2.11")
assert(resolve("example.test") == "192.0.2.12")
assert(http.ttl == 7 and calls == 1)
local original = "198.51.100.130"
assert(resolver.set_enabled(false))
assert(resolve("example.test", original) == original) -- bypass a warm cache
assert(resolve("uncached.test", original) == original and calls == 1)
assert(resolver.set_enabled(true))
assert(resolve("example.test", original) ~= original and calls == 1)
ngx.config.subsystem = "stream"
records["example.test"] = {a("example.test", "192.0.2.22", 600)}
assert(resolve("example.test") == "192.0.2.22")
assert(stream.ttl == 300 and calls == 2)
records["alias.test"] = {cname("alias.test", "zero.test")}
records["zero.test"] = {a("zero.test", "192.0.2.33", 0)}
assert(resolve("alias.test") == "192.0.2.33")
assert(calls == 4 and not stream["alias.test"])
records["loop.test"] = {cname("loop.test", "loop.test")}
fails("loop.test", "dns_cname_loop")
records["empty.test"] = {a("empty.test", "999.1.2.3", 30)}
fails("empty.test", "dns_no_a_records")
records["missing.test"] = {errcode = 3}
fails("missing.test", "dns_query_failed")
fails("timeout.test", "dns_query_failed")
function dns:query()
    assert(resolver.set_enabled(false)) -- reload while a query is in flight
    return {a("changed.test", "192.0.2.11", 60)}
end
assert(resolve("changed.test", original) == original and not stream["changed.test"])
print("upstream_resolver_test: PASS")
