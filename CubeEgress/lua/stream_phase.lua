-- CubeSandbox cube-egress — HTTPS routing and policy sync.
--
-- Select passthrough or the internal HTTP inspector before terminating TLS.
--
-- Also hosts the internal sync listener (Unix socket by default) so mutations
-- sent to the HTTP admin API (:9091) are mirrored using stream's own
-- stream_policy_store and stream_policy_guard zones.

local cjson             = require "cjson.safe"
local policy            = require "policy"
local routing           = require "routing"
local resolver          = require "upstream_resolver"
local passthrough       = require "passthrough"
local sync              = require "policy_sync"

local _M = {}

-- Selection always uses the original tuple, not the resolved upstream.
local function route(f, p)
    if not p or p.policy_id ~= f.owner then return "deny" end
    return routing.decide(p, "https", f.sni, f.dst, f.port)
end

local function is_passthrough(which)
    return which == "domain" or which == "ip"
end

function _M.init_worker()
    passthrough.start(function(f, p)
        -- A domain socket cannot inherit a fallback grant for another IP,
        -- and an IP socket was never authorized against the domain's DNS.
        return route(f, p) == f.route
    end)
end

_M.finish = passthrough.finish

function _M.decide()
    local meta = ngx.shared.stream_meta_store or ngx.shared.meta_store
    local bootstrap_status = (meta and meta:get("bootstrap_status")) or "unknown"
    if bootstrap_status ~= "ready" and bootstrap_status ~= "skipped" then
        ngx.log(ngx.WARN, "[stream] bootstrap_status=", bootstrap_status, "; denying HTTPS connection")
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

    local p, perr, snapshot = policy.get(sandbox_ip)
    if perr or not p then
        ngx.log(ngx.NOTICE, "[stream] DENY sandbox=", tostring(sandbox_ip),
                            " sni=", tostring(sni),
                            " port=", tostring(dst_port),
                            " reason=", tostring(perr or "no_policy_for_sandbox"))
        return ngx.exit(ngx.ERROR)
    end

    local f = {
        ip = sandbox_ip, owner = p.policy_id,
        dst = dst_ip, port = dst_port, sni = sni or "",
    }
    f.route = route(f, p)
    if f.route == "rules" and f.sni ~= "" then
        -- Refuse a denied or unmatched SNI before the internal MITM listener
        -- signs a leaf certificate. Path and method rules are checked later.
        local allowed, reason = require("access_phase").precheck_sni(p, f.sni, dst_ip, dst_port)
        if not allowed then
            ngx.log(ngx.NOTICE, "[stream] DENY sandbox=", sandbox_ip,
                    " sni=", tostring(sni),
                    " port=", tostring(dst_port),
                    " reason=", tostring(reason))
            return ngx.exit(ngx.ERROR)
        end
        ngx.var.cube_proxy_protocol = "on"
        return
    end
    if not is_passthrough(f.route) then
        ngx.log(ngx.NOTICE, "[stream] denied sandbox=", sandbox_ip,
                " scheme=https port=", dst_port)
        return ngx.exit(ngx.ERROR)
    end

    f.upstream = dst_ip
    if f.route == "domain" then
        local reason
        f.upstream, reason = resolver.resolve(f.sni, dst_ip)
        if not f.upstream then
            ngx.log(ngx.NOTICE, "[stream] denied sandbox=", sandbox_ip, " reason=", reason)
            return ngx.exit(ngx.ERROR)
        end
        if meta:get("bootstrap_status") ~= bootstrap_status or not policy.is_current(sandbox_ip, snapshot) then
            return ngx.exit(ngx.ERROR)
        end
    end
    -- No yielding between the final policy check and registration.
    ngx.var.cube_stream_upstream_ip = f.upstream
    passthrough.track(f)
    ngx.var.cube_proxy_protocol = "off"
end

-- Public: called from the internal stream sync content_by_lua_block.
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

    local status = ngx.shared.stream_meta_store:get("bootstrap_status")
    if status ~= "ready" and status ~= "skipped" then
        sock:send('{"ok":false,"error":"stream bootstrap not ready"}\n')
        return
    end
    if cmd.op == "ready" then
        sock:send(cjson.encode({ok = true, dns_enabled = resolver.enabled()}) .. "\n")
        return
    end
    if cmd.op == "dns" then
        local ok, why = resolver.set_enabled(cmd.body)
        sock:send(cjson.encode({ok = ok == true, error = why}) .. "\n")
        return
    end
    if cmd.op == "get" then
        local p, err = policy.get(cmd.sandbox_ip)
        -- A failed PUT can leave the new value visible before all workers
        -- closed disallowed sockets. Never confirm such a partial commit.
        local ok, wait_err = passthrough.wait_applied()
        sock:send(cjson.encode({
            ok = ok and not err, error = err or wait_err, policy_id = p and p.policy_id,
            revision = p and p.revision, digest = p and p.digest,
        }) .. "\n")
        return
    end
    local ok, perr = sync.apply(cmd.op, cmd.sandbox_ip, cmd.body)
    if ok then
        ok, perr = passthrough.notify(cmd.sandbox_ip)
    end
    if ok then
        sock:send('{"ok":true}\n')
    else
        sock:send(cjson.encode({ ok = false, error = tostring(perr) }) .. "\n")
    end
end

return _M
