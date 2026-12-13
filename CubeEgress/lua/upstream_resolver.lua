-- CubeSandbox cube-egress — Upstream DNS resolution & global egress IP guard.
--
-- Why this exists:
--   With eBPF steering all traffic on configured L7 ports directly to
--   CubeEgress (no eBPF DNS-learning allowlist), $server_addr is whatever IP
--   the sandbox chose to connect to. Forwarding HTTP/HTTPS/TLS directly to
--   $server_addr would let a sandbox send `Host: allowed.com` or
--   `SNI: imap.qq.com` to an arbitrary public or private IP (arbitrary IP
--   exfiltration + internal SSRF).
--
--   Instead, for domain-matched requests CubeEgress resolves the authorized
--   domain itself via a trusted DNS resolver, checks each candidate
--   (ip, dst_port, tcp) against the node's authoritative global egress policy
--   (global_allow_out exempts global_deny_out — identical to CubeVS from_cube),
--   and passes the validated IPv4 literal directly to nginx `proxy_pass` /
--   stream balancer (eliminating DNS rebinding / TOCTOU between check and connect).

local cjson = require "cjson.safe"

local _M = {}

local DNS_CACHE_DICT       = "dns_cache"
local META_DICT            = "meta_store"
local GLOBAL_POLICY_KEY    = "global_egress_policy"
local GLOBAL_GEN_KEY       = "global_egress_gen"
local MIN_TTL_SEC          = 30
local MAX_TTL_SEC          = 300

-- Built-in fail-closed default denylist used ONLY before Cubelet's first
-- PUT /admin/v1/global-egress or bootstrap sync arrives. Matches
-- pkgs/globalegress/policy.go::DefaultDenyOutCIDRs (all 14 IANA RFC 6890
-- non-public IPv4 ranges) plus CUBE_SANDBOX_NETWORK_CIDR.
local DEFAULT_GLOBAL_DENY_CIDRS = {
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
}

-- ---------- pure IPv4 / CIDR / port-scoped entry arithmetic ----------

local function parse_ipv4_u32(s)
    if type(s) ~= "string" then return nil end
    local a, b, c, d = string.match(s, "^([0-9]+)%.([0-9]+)%.([0-9]+)%.([0-9]+)$")
    if not a then return nil end
    local octets = {a, b, c, d}
    local acc = 0
    for i = 1, 4 do
        local o = octets[i]
        if #o > 1 and string.sub(o, 1, 1) == "0" then return nil end
        local n = tonumber(o)
        if not n or n < 0 or n > 255 then return nil end
        acc = acc * 256 + n
    end
    return acc
end

local function parse_cidr(s)
    if type(s) ~= "string" then return nil end
    local ip_str, prefix_str = string.match(s, "^([^/]+)/([0-9]+)$")
    local prefix
    if ip_str then
        if #prefix_str > 1 and string.sub(prefix_str, 1, 1) == "0" then return nil end
        prefix = tonumber(prefix_str)
        if not prefix or prefix < 0 or prefix > 32 then return nil end
    else
        ip_str = s
        prefix = 32
    end
    local ip_u32 = parse_ipv4_u32(ip_str)
    if not ip_u32 then return nil end
    if prefix == 0 then
        return { net = 0, prefix = 0, div = 4294967296 }
    end
    local host_bits = 32 - prefix
    local div = 2 ^ host_bits
    local net = math.floor(ip_u32 / div)
    return { net = net, prefix = prefix, div = div }
end

local function ip_u32_in_cidr(ip_u32, cidr)
    if cidr.prefix == 0 then return true end
    return math.floor(ip_u32 / cidr.div) == cidr.net
end

local function is_ip_literal(s)
    return parse_ipv4_u32(s) ~= nil
end

-- Parse a global_allow_out entry matching pkgs/globalegress.ValidateAllowTarget:
--   - "<ip>" or "<ip>/<prefix>" (prefix 1..32; 0.0.0.0/0 forbidden) -> any port/proto
--   - "<ip>[/32]:<port>:tcp|udp" -> exact IP + port + proto
--   - "<ip>[/32]:icmp" -> exact IP + icmp
-- Returns compiled rule table or nil on invalid syntax.
local function parse_global_allow_entry(raw)
    if type(raw) ~= "string" then return nil end
    local s = string.match(raw, "^%s*(.-)%s*$")
    if s == "" then return nil end

    if string.find(s, ":", 1, true) then
        local host, rest = string.match(s, "^([^:]+):(.+)$")
        if not host or not rest then return nil end
        local ip_str = host
        local addr, pfx = string.match(host, "^([^/]+)/([0-9]+)$")
        if addr then
            if pfx ~= "32" then return nil end
            ip_str = addr
        end
        local ip_u32 = parse_ipv4_u32(ip_str)
        if not ip_u32 then return nil end

        if string.lower(rest) == "icmp" then
            return { ip_u32 = ip_u32, prefix = 32, port = 0, proto = "icmp" }
        end
        local port_str, proto_raw = string.match(rest, "^([0-9]+):([A-Za-z]+)$")
        if not port_str or not proto_raw then return nil end
        if #port_str > 1 and string.sub(port_str, 1, 1) == "0" then return nil end
        local port = tonumber(port_str)
        if not port or port < 1 or port > 65535 then return nil end
        local proto = string.lower(proto_raw)
        if proto ~= "tcp" and proto ~= "udp" then return nil end
        return { ip_u32 = ip_u32, prefix = 32, port = port, proto = proto }
    end

    local c = parse_cidr(s)
    if not c or c.prefix == 0 then return nil end
    return { cidr = c, port = 0, proto = "any" }
end

local function parse_global_deny_entry(raw)
    if type(raw) ~= "string" then return nil end
    local s = string.match(raw, "^%s*(.-)%s*$")
    if s == "" then return nil end
    return parse_cidr(s)
end

-- ---------- global egress policy storage (meta_store + worker cache) ----------

-- Fallback in-memory storage when running outside OpenResty (standalone Lua tests).
local mem_global_policy
local mem_global_gen = 0

local cached_gen
local cached_compiled
local configured_nameservers

local function compile_global_policy(raw_allow, raw_deny)
    local allow = {}
    if type(raw_allow) == "table" then
        for _, item in ipairs(raw_allow) do
            local entry = parse_global_allow_entry(item)
            if entry then
                allow[#allow + 1] = entry
            end
        end
    end
    local deny = {}
    if type(raw_deny) == "table" then
        for _, item in ipairs(raw_deny) do
            local c = parse_global_deny_entry(item)
            if c then
                deny[#deny + 1] = c
            end
        end
    end
    return { allow = allow, deny = deny }
end

local function build_default_global_policy()
    local deny_strs = {}
    for _, c in ipairs(DEFAULT_GLOBAL_DENY_CIDRS) do
        deny_strs[#deny_strs + 1] = c
    end
    local sandbox_cidr = os.getenv("CUBE_SANDBOX_NETWORK_CIDR")
    if not sandbox_cidr or sandbox_cidr == "" then
        sandbox_cidr = "192.168.0.0/18"
    end
    deny_strs[#deny_strs + 1] = sandbox_cidr
    return compile_global_policy({}, deny_strs)
end

local function is_stream_subsystem()
    return ngx and ngx.config and ngx.config.subsystem == "stream"
end

local function get_meta_dict()
    if not (ngx and ngx.shared) then return nil end
    local name = is_stream_subsystem() and ("stream_" .. META_DICT) or META_DICT
    return ngx.shared[name]
end

local function get_dns_cache_dict()
    if not (ngx and ngx.shared) then return nil end
    local name = is_stream_subsystem() and ("stream_" .. DNS_CACHE_DICT) or DNS_CACHE_DICT
    return ngx.shared[name]
end

local function load_compiled_global_policy()
    local dict = get_meta_dict()
    if dict then
        local gen = dict:get(GLOBAL_GEN_KEY) or 0
        if cached_compiled and cached_gen == gen then
            return cached_compiled
        end
        local raw = dict:get(GLOBAL_POLICY_KEY)
        if not raw then
            cached_compiled = build_default_global_policy()
            cached_gen = gen
            return cached_compiled
        end
        local obj = cjson.decode(raw)
        if type(obj) ~= "table" then
            cached_compiled = build_default_global_policy()
            cached_gen = gen
            return cached_compiled
        end
        cached_compiled = compile_global_policy(obj.allow_out, obj.deny_out)
        cached_gen = gen
        return cached_compiled
    end

    if cached_compiled and cached_gen == mem_global_gen then
        return cached_compiled
    end
    if not mem_global_policy then
        cached_compiled = build_default_global_policy()
    else
        cached_compiled = compile_global_policy(mem_global_policy.allow_out, mem_global_policy.deny_out)
    end
    cached_gen = mem_global_gen
    return cached_compiled
end

function _M.validate_global_egress(spec)
    if type(spec) ~= "table" then
        return false, "global_egress must be an object"
    end
    local allow_out = spec.allow_out
    if allow_out ~= nil then
        if type(allow_out) ~= "table" then
            return false, "global_egress.allow_out must be an array"
        end
        for i, raw in ipairs(allow_out) do
            if not parse_global_allow_entry(raw) then
                return false, string.format("global_egress.allow_out[%d] invalid entry: %q", i, tostring(raw))
            end
        end
    end
    local deny_out = spec.deny_out
    if deny_out ~= nil then
        if type(deny_out) ~= "table" then
            return false, "global_egress.deny_out must be an array"
        end
        for i, raw in ipairs(deny_out) do
            if not parse_global_deny_entry(raw) then
                return false, string.format("global_egress.deny_out[%d] invalid IPv4 CIDR: %q", i, tostring(raw))
            end
        end
    end
    return true, nil
end

function _M.set_global_egress(spec)
    local ok, err = _M.validate_global_egress(spec)
    if not ok then
        return false, err
    end
    local normalized = {
        allow_out = spec.allow_out or {},
        deny_out  = spec.deny_out  or {},
    }
    local dict = get_meta_dict()
    if dict then
        local enc, eerr = cjson.encode(normalized)
        if not enc then
            return false, "encode global_egress failed: " .. tostring(eerr)
        end
        local sok, serr = dict:set(GLOBAL_POLICY_KEY, enc)
        if not sok then
            return false, "meta_store set failed: " .. tostring(serr)
        end
        dict:incr(GLOBAL_GEN_KEY, 1, 0)
    else
        local allow_copy, deny_copy = {}, {}
        for i, v in ipairs(normalized.allow_out) do allow_copy[i] = v end
        for i, v in ipairs(normalized.deny_out)  do deny_copy[i]  = v end
        mem_global_policy = { allow_out = allow_copy, deny_out = deny_copy }
        mem_global_gen = mem_global_gen + 1
    end
    cached_gen = nil
    cached_compiled = nil
    return true, nil
end

function _M.get_global_egress()
    local dict = get_meta_dict()
    local obj
    if dict then
        local raw = dict:get(GLOBAL_POLICY_KEY)
        if raw then
            obj = cjson.decode(raw)
        end
    else
        obj = mem_global_policy
    end
    if type(obj) ~= "table" then
        local deny = {}
        for _, c in ipairs(DEFAULT_GLOBAL_DENY_CIDRS) do
            deny[#deny + 1] = c
        end
        local sandbox_cidr = os.getenv("CUBE_SANDBOX_NETWORK_CIDR")
        if not sandbox_cidr or sandbox_cidr == "" then
            sandbox_cidr = "192.168.0.0/18"
        end
        deny[#deny + 1] = sandbox_cidr
        return { synced = false, allow_out = {}, deny_out = deny }
    end
    return {
        synced    = true,
        allow_out = obj.allow_out or {},
        deny_out  = obj.deny_out  or {},
    }
end

-- Two-layer evaluation mirroring CubeVS from_cube global egress:
--   1. If (ip, dst_port, tcp) matches global_allow_out -> EXEMPT from global_deny_out (allowed).
--   2. Else if ip matches global_deny_out -> DENIED.
--   3. Else -> ALLOWED.
local function is_ip_port_denied(ip_str, dst_port)
    local ip_u32 = parse_ipv4_u32(ip_str)
    if not ip_u32 then return true end
    local port = tonumber(dst_port) or 0
    local gp = load_compiled_global_policy()

    for _, rule in ipairs(gp.allow) do
        if rule.proto == "any" and rule.cidr then
            if ip_u32_in_cidr(ip_u32, rule.cidr) then
                return false
            end
        elseif rule.proto == "tcp" and rule.ip_u32 == ip_u32 and rule.port == port then
            return false
        end
    end

    for _, c in ipairs(gp.deny) do
        if ip_u32_in_cidr(ip_u32, c) then
            return true
        end
    end
    return false
end

-- ---------- DNS resolution with shared_dict cache ----------

local function parse_csv(s)
    local out = {}
    if type(s) ~= "string" or s == "" then return out end
    for item in string.gmatch(s, "[^,%s]+") do
        if item ~= "" then
            out[#out + 1] = item
        end
    end
    return out
end

local function parse_resolv_conf(path)
    local out = {}
    local f = io.open(path or "/etc/resolv.conf", "r")
    if not f then return out end
    for line in f:lines() do
        local ns = string.match(line, "^%s*nameserver%s+([0-9]+%.[0-9]+%.[0-9]+%.[0-9]+)")
        if ns and parse_ipv4_u32(ns) then
            out[#out + 1] = ns
        end
    end
    f:close()
    return out
end

local function get_nameservers()
    if configured_nameservers then return configured_nameservers end
    local ns = {}
    for _, raw in ipairs(parse_csv(os.getenv("CUBE_EGRESS_DNS_RESOLVERS"))) do
        if parse_ipv4_u32(raw) then
            ns[#ns + 1] = raw
        end
    end
    if #ns == 0 then
        ns = parse_resolv_conf("/etc/resolv.conf")
    end
    configured_nameservers = ns
    return configured_nameservers
end

local function dns_cache_get(domain)
    local dict = get_dns_cache_dict()
    if not dict then return nil end
    local raw = dict:get(domain)
    if not raw then return nil end
    local ips = cjson.decode(raw)
    if type(ips) == "table" and #ips > 0 then
        return ips
    end
    return nil
end

local function dns_cache_set(domain, ips, ttl)
    local dict = get_dns_cache_dict()
    if not dict then return end
    local clamped = tonumber(ttl) or MIN_TTL_SEC
    if clamped < MIN_TTL_SEC then clamped = MIN_TTL_SEC end
    if clamped > MAX_TTL_SEC then clamped = MAX_TTL_SEC end
    local enc = cjson.encode(ips)
    if enc then
        dict:set(domain, enc, clamped)
    end
end

local function resolve_domain_a_records(domain)
    local cached = dns_cache_get(domain)
    if cached then return cached, nil end

    local ns = get_nameservers()
    if #ns == 0 then
        return nil, "no_dns_resolvers_configured"
    end

    local ok_req, resolver_lib = pcall(require, "resty.dns.resolver")
    if not ok_req then
        return nil, "resty_dns_resolver_missing"
    end

    local r, err = resolver_lib:new({
        nameservers = ns,
        retrans     = 2,
        timeout     = 2000,
    })
    if not r then
        return nil, "resolver_init_failed:" .. tostring(err)
    end

    local answers, qerr = r:query(domain, { qtype = r.TYPE_A })
    if not answers then
        return nil, "dns_query_failed:" .. tostring(qerr)
    end
    if answers.errcode then
        return nil, "dns_errcode:" .. tostring(answers.errcode)
    end

    local ips = {}
    local min_ttl = MAX_TTL_SEC
    for _, ans in ipairs(answers) do
        if ans.type == r.TYPE_A and type(ans.address) == "string" and parse_ipv4_u32(ans.address) then
            ips[#ips + 1] = ans.address
            if type(ans.ttl) == "number" and ans.ttl < min_ttl then
                min_ttl = ans.ttl
            end
        end
    end
    if #ips == 0 then
        return nil, "dns_no_a_records"
    end

    dns_cache_set(domain, ips, min_ttl)
    return ips, nil
end

-- Per-worker round-robin counter for multi-A DNS responses so cached IP lists
-- spread load evenly across all allowed upstream backends within a TTL window.
local rr_counter = 0

-- resolve_and_check(target_host, dst_ip, dst_port, resolve_fn_override)
-- Returns: (resolved_ip, nil, nil) on success
--          (nil, reason, http_status) on failure (403 on global egress deny, 502 on DNS error)
function _M.resolve_and_check(target_host, dst_ip, dst_port, resolve_fn)
    if type(target_host) ~= "string" or target_host == "" then
        return nil, "missing_upstream_host", 403
    end
    if string.find(target_host, "[%s%c]") then
        return nil, "invalid_upstream_host", 403
    end
    local host = string.lower(string.gsub(target_host, "%.$", ""))
    if host == "" or string.sub(host, -1) == "." then
        return nil, "invalid_upstream_host", 403
    end

    if is_ip_literal(host) then
        if dst_ip and dst_ip ~= "" and host ~= dst_ip then
            return nil, "ip_host_dst_mismatch", 403
        end
        if is_ip_port_denied(host, dst_port) then
            return nil, "upstream_ip_denied", 403
        end
        return host, nil, nil
    end

    local lookup = resolve_fn or resolve_domain_a_records
    local ips, err = lookup(host)
    if not ips or #ips == 0 then
        return nil, err or "upstream_dns_failed", 502
    end

    local allowed = {}
    for _, ip in ipairs(ips) do
        if not is_ip_port_denied(ip, dst_port) then
            allowed[#allowed + 1] = ip
        end
    end
    if #allowed == 0 then
        return nil, "upstream_ip_denied", 403
    end
    if #allowed == 1 then
        return allowed[1], nil, nil
    end
    local idx = (rr_counter % #allowed) + 1
    rr_counter = (rr_counter + 1) % 2147483647
    return allowed[idx], nil, nil
end

-- Export helpers for standalone Lua unit tests.
_M._parse_ipv4_u32           = parse_ipv4_u32
_M._parse_cidr               = parse_cidr
_M._parse_global_allow_entry = parse_global_allow_entry
_M._is_ip_literal            = is_ip_literal
_M._is_ip_port_denied        = is_ip_port_denied
_M._parse_resolv_conf        = parse_resolv_conf
_M._reset_cache              = function()
    mem_global_policy = nil
    mem_global_gen = 0
    cached_gen = nil
    cached_compiled = nil
    configured_nameservers = nil
    rr_counter = 0
end

return _M
