-- CubeSandbox cube-egress — Stream TLS SNI transparent proxy & policy sync.
--
-- Handles non-HTTP implicit-TLS egress rules (`scheme = "tls"`, e.g. IMAPS 993,
-- SMTPS 465 from #2442) on the transparent stream listener (:8444):
--   1. Reads ClientHello SNI via nginx `ssl_preread on` ($ssl_preread_server_name).
--   2. Matches sandbox policy rules for (sandbox_ip, sni, dst_port, "tls").
--   3. Resolves the authorized SNI via upstream_resolver (trusted DNS +
--      platform/policy CIDR guard) and populates $cube_stream_upstream_ip.
--   4. Rejects unauthorized / missing-SNI connections immediately without
--      touching any upstream.
--
-- Also hosts the loopback-only sync listener (127.0.0.1:9092) so mutations
-- sent to the HTTP admin API (:9091) are mirrored into stream's own
-- `lua_shared_dict policy_store` (OpenResty keeps http and stream shared dicts
-- in separate memory namespaces).

local cjson             = require "cjson.safe"
local policy            = require "policy"
local port_scheme       = require "port_scheme"
local upstream_resolver = require "upstream_resolver"

local _M = {}

local function normalize_host(s)
    if type(s) ~= "string" or s == "" then return nil end
    if string.find(s, "[%s%c]") then return nil end
    local norm = string.lower(s)
    if string.sub(norm, -1) == "." then
        norm = string.sub(norm, 1, -2)
    end
    if norm == "" or string.sub(norm, -1) == "." then
        return nil
    end
    return norm
end

local function suffix_match(s, suffix)
    if not s or not suffix then return false end
    local sl, fl = #s, #suffix
    if fl > sl then return false end
    return string.sub(s, sl - fl + 1) == suffix
end

local function domain_match(pattern, value)
    pattern = normalize_host(pattern)
    value = normalize_host(value)
    if not pattern or not value then return false end
    if pattern == "*" then return true end
    if string.sub(pattern, 1, 2) == "*." and #pattern > 2 then
        return suffix_match(value, string.sub(pattern, 2))
    end
    return pattern == value
end

-- Pure policy matcher for stream TLS connections; exported for unit tests.
local function match_policy(p, sni, dst_port)
    if type(p) ~= "table" or type(p.rules) ~= "table" then
        return false, "no_policy_for_sandbox", nil
    end
    if type(sni) ~= "string" or sni == "" then
        return false, "missing_sni", nil
    end
    local norm_sni = normalize_host(sni)
    if not norm_sni then
        return false, "invalid_sni", nil
    end
    local port = tonumber(dst_port)
    if not port then
        return false, "invalid_dst_port", nil
    end

    for _, r in ipairs(p.rules) do
        local m = r.match
        if type(m) == "table" and type(r.action) == "table" then
            local is_allow = (r.action.allow == true)
            local port_ok
            if is_allow then
                port_ok = port_scheme.matches(m.port, m.scheme, port, "tls")
            else
                port_ok = port_scheme.matches_deny(m.port, m.scheme, port, "tls")
            end
            if port_ok then
                -- Stream TLS has no HTTP host/method/path; rules with HTTP-only
                -- qualifiers cannot match TLS connections.
                local http_only = (m.host ~= nil or m.method ~= nil or m.path ~= nil)
                if not http_only then
                    local sni_ok = (m.sni == nil) or domain_match(m.sni, norm_sni)
                    if sni_ok then
                        if is_allow then
                            return true, r.id, r
                        else
                            return false, "rule_deny", r
                        end
                    end
                end
            end
        end
    end
    return false, "no_rule_match", nil
end

-- Public: called from stream preread_by_lua_block on :8444 transparent.
function _M.decide()
    local meta = ngx.shared.stream_meta_store or ngx.shared.meta_store
    local bootstrap_status = (meta and meta:get("bootstrap_status")) or "unknown"
    if bootstrap_status ~= "ready" and bootstrap_status ~= "skipped" then
        ngx.log(ngx.WARN, "[stream] bootstrap_status=", bootstrap_status, "; denying TLS connection")
        return ngx.exit(ngx.ERROR)
    end

    local sandbox_ip = ngx.var.remote_addr
    local sni        = ngx.var.ssl_preread_server_name
    local dst_ip     = ngx.var.server_addr
    local dst_port   = tonumber(ngx.var.server_port)

    if not sandbox_ip or sandbox_ip == "" then
        ngx.log(ngx.NOTICE, "[stream] DENY missing remote_addr")
        return ngx.exit(ngx.ERROR)
    end

    local p, perr = policy.get(sandbox_ip)
    if perr or not p then
        ngx.log(ngx.NOTICE, "[stream] DENY sandbox=", tostring(sandbox_ip),
                            " sni=", tostring(sni),
                            " port=", tostring(dst_port),
                            " reason=", tostring(perr or "no_policy_for_sandbox"))
        return ngx.exit(ngx.ERROR)
    end

    local allowed, reason = match_policy(p, sni, dst_port)
    if not allowed then
        ngx.log(ngx.NOTICE, "[stream] DENY sandbox=", tostring(sandbox_ip),
                            " policy=", tostring(p.policy_id),
                            " sni=", tostring(sni),
                            " port=", tostring(dst_port),
                            " reason=", tostring(reason))
        return ngx.exit(ngx.ERROR)
    end

    local norm_sni = normalize_host(sni)
    local resolved_ip, rerr = upstream_resolver.resolve_and_check(norm_sni, dst_ip, dst_port)
    if not resolved_ip then
        ngx.log(ngx.NOTICE, "[stream] DENY upstream resolve failed sandbox=", tostring(sandbox_ip),
                            " policy=", tostring(p.policy_id),
                            " sni=", tostring(sni),
                            " port=", tostring(dst_port),
                            " reason=", tostring(rerr))
        return ngx.exit(ngx.ERROR)
    end

    ngx.ctx.cube_stream_upstream_ip   = resolved_ip
    ngx.ctx.cube_stream_upstream_port = dst_port
end

-- Public: called from stream upstream balancer_by_lua_block.
function _M.balance()
    local balancer = require "ngx.balancer"
    local ip   = ngx.ctx.cube_stream_upstream_ip
    local port = ngx.ctx.cube_stream_upstream_port
    if not ip or not port then
        ngx.log(ngx.ERR, "[stream] missing resolved upstream peer in ngx.ctx")
        return ngx.exit(ngx.ERROR)
    end
    local ok, err = balancer.set_current_peer(ip, port)
    if not ok then
        ngx.log(ngx.ERR, "[stream] set_current_peer failed: ", tostring(err))
        return ngx.exit(ngx.ERROR)
    end
end

-- Public: called from stream content_by_lua_block on 127.0.0.1:9092.
-- Receives one newline-delimited JSON command from HTTP admin.lua and applies
-- the same mutation to stream's local policy_store.
function _M.handle_sync()
    local sock, err = ngx.req.socket(true)
    if not sock then
        ngx.log(ngx.ERR, "[stream-sync] req.socket failed: ", tostring(err))
        return
    end
    sock:settimeout(5000)

    local line, rerr = sock:receive("*l")
    if not line then
        if rerr ~= "closed" then
            ngx.log(ngx.ERR, "[stream-sync] receive failed: ", tostring(rerr))
        end
        return
    end

    local cmd, derr = cjson.decode(line)
    if type(cmd) ~= "table" then
        sock:send(cjson.encode({ ok = false, error = "invalid JSON: " .. tostring(derr) }) .. "\n")
        return
    end

    if cmd.op == "health" then
        local meta = ngx.shared.stream_meta_store or ngx.shared.meta_store
        local bootstrap_status = (meta and meta:get("bootstrap_status")) or "unknown"
        sock:send(cjson.encode({ ok = true, bootstrap_status = bootstrap_status }) .. "\n")
        return
    end

    local ok, perr
    if cmd.op == "put" then
        ok, perr = policy.put(cmd.sandbox_ip, cmd.body)
    elseif cmd.op == "patch" then
        ok, perr = policy.patch(cmd.sandbox_ip, cmd.body)
    elseif cmd.op == "delete" then
        ok, perr = policy.delete(cmd.sandbox_ip)
    elseif cmd.op == "global_egress" then
        ok, perr = upstream_resolver.set_global_egress(cmd.body)
    else
        ok, perr = nil, "unknown op: " .. tostring(cmd.op)
    end

    if ok then
        sock:send('{"ok":true}\n')
    else
        sock:send(cjson.encode({ ok = false, error = tostring(perr) }) .. "\n")
    end
end

_M._match_policy = match_policy

return _M
