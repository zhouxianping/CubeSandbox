-- Resolve an already authorized DNS identity, never a policy pattern.
-- IP grants and denies apply to the original tuple, not to DNS answers.
local ipv4 = require "ipv4"
local routing = require "routing"
local M = {}
local nameservers
local cursor = 0
local MAX_TTL, MAX_ALIASES = 300, 8

local function meta()
    if ngx.config.subsystem == "stream" then return ngx.shared.stream_meta_store end
    return ngx.shared.meta_store
end

-- This node setting is independent of sandbox revisions and DNS cache TTLs.
function M.enabled()
    return meta():get("dns_enabled") ~= false
end

function M.set_enabled(enabled)
    if type(enabled) ~= "boolean" then return nil, "dns_enabled must be a boolean" end
    return meta():safe_set("dns_enabled", enabled)
end

local function get_nameservers()
    if nameservers then return nameservers end
    local servers = {}
    local override = os.getenv("CUBE_EGRESS_DNS_RESOLVERS")
    if override and override ~= "" then
        for addr in override:gmatch("[^,%s]+") do
            if not ipv4.is_literal(addr) then return nil, "invalid_dns_resolver" end
            servers[#servers + 1] = addr
        end
    else
        local file = io.open("/etc/resolv.conf", "r")
        if file then
            for line in file:lines() do
                local addr = line:match("^%s*nameserver%s+(%S+)")
                if ipv4.is_literal(addr) then servers[#servers + 1] = addr end
            end
            file:close()
        end
    end
    if #servers == 0 then return nil, "no_dns_resolvers_configured" end
    nameservers = servers
    return servers
end

local function lookup(name)
    local ns, err = get_nameservers()
    if not ns then return nil, err end
    local dns = require "resty.dns.resolver"
    local r = dns:new({nameservers = ns, retrans = 2, timeout = 2000})
    if not r then return nil, "resolver_init_failed" end

    -- Follow only the requested owner's CNAME chain. Do not use unrelated
    -- A records (including additional-section glue) as upstream addresses.
    local ttl, seen, answers = MAX_TTL, {}
    local started = ngx.now()
    for _ = 0, MAX_ALIASES do
        if seen[name] then return nil, "dns_cname_loop" end
        seen[name] = true
        local ips, alias = {}
        if not answers then
            answers = r:query(name, {qtype = dns.TYPE_A})
            if not answers or answers.errcode then return nil, "dns_query_failed" end
        end
        for _, rr in ipairs(answers) do
            if rr.section == dns.SECTION_AN and routing.canonical(rr.name) == name then
                if rr.type == dns.TYPE_A and ipv4.is_literal(rr.address) then
                    ips[#ips + 1] = rr.address
                elseif rr.type == dns.TYPE_CNAME and routing.valid_domain(rr.cname) then
                    alias = routing.canonical(rr.cname)
                end
                ttl = math.min(ttl, rr.ttl or 0)
            end
        end
        if #ips > 0 then return ips, nil, ttl - (ngx.now() - started) end
        if not alias then return nil, "dns_no_a_records" end
        name = alias
        -- Query again only if the answer did not include the next owner.
        local previous = answers
        answers = nil
        for _, rr in ipairs(previous) do
            if rr.section == dns.SECTION_AN and routing.canonical(rr.name) == name then
                answers = previous
                break
            end
        end
        if ngx.now() - started >= 4 then return nil, "dns_timeout" end
    end
    return nil, "dns_cname_limit"
end

function M.resolve(host, original)
    -- Disabled means original-destination forwarding, even on a cache hit.
    if not M.enabled() then return original end
    if not routing.valid_domain(host) then return nil, "invalid_upstream_host" end
    local name = routing.canonical(host)
    local cache = ngx.config.subsystem == "stream" and ngx.shared.stream_dns_cache or ngx.shared.dns_cache
    local raw = cache:get(name)
    local ips = {}
    if raw then
        for ip in raw:gmatch("[^,]+") do ips[#ips + 1] = ip end
    else
        local err, ttl
        ips, err, ttl = lookup(name)
        -- A live switch can race the yielding DNS query.
        if not M.enabled() then return original end
        if not ips then return nil, err end
        if ttl > 0 then cache:set(name, table.concat(ips, ","), ttl) end
    end
    cursor = cursor % #ips + 1
    return ips[cursor]
end

return M
