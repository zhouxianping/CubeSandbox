-- CubeSandbox cube-egress — startup state recovery.
--
-- Behavior (worker 0 only, runs from init_worker_by_lua):
--   1. Read CUBE_EGRESS_BOOTSTRAP_URL env. If unset → log WARN, mark
--      bootstrap_status=skipped, return. (Allows local dev / tests
--      without an external admin server; production deployment MUST
--      set it.)
--   2. HTTP GET <url> with timeout + bounded exponential backoff covering
--      cold-start ordering against Cubelet (~90s across 12 attempts by default).
--   3. Parse JSON body { "policies": {...}, "global_egress": {...} }.
--   4. Bulk-load policies & global_egress. Mark bootstrap_status=ready.
--   5. On failure, stay fail-closed (bootstrap_status=failed so
--      /admin/v1/health returns 503 and data-plane denies all traffic) and
--      schedule a periodic background retry timer instead of calling os.exit(1)
--      in worker 0 (which would trap nginx master in a single-worker respawn
--      loop while /admin/v1/health kept answering). K8s readiness/liveness
--      probes observe HTTP 503 on /admin/v1/health and trigger pod restart if
--      recovery does not succeed within the probe window.
--
-- The HTTP fetch itself happens in init_worker context, where ngx.timer
-- and cosockets are available. We use lua-resty-http (installed in
-- Dockerfile via luarocks).

local cjson             = require "cjson.safe"
local policy            = require "policy"
local upstream_resolver = require "upstream_resolver"

local _M = {}

local DEFAULT_TIMEOUT_MS         = 10 * 1000
local DEFAULT_MAX_RETRIES        = 12
local BACKOFF_BASE_MS            = 500
local BACKOFF_MAX_MS             = 10 * 1000
local DEFAULT_RETRY_INTERVAL_SEC = 10

local function env_pos_int(name, default_val)
    local raw = os.getenv(name)
    if not raw or raw == "" then return default_val end
    local n = tonumber(raw)
    if not n or n < 1 or n ~= math.floor(n) then return default_val end
    return n
end

local function get_meta_store()
    if not (ngx and ngx.shared) then return nil end
    if ngx.config and ngx.config.subsystem == "stream" then
        return ngx.shared.stream_meta_store
    end
    return ngx.shared.meta_store
end

local function set_status(s)
    local meta = get_meta_store()
    if meta then meta:set("bootstrap_status", s) end
end

local function schedule_retry(url, delay_sec)
    if not (ngx and ngx.timer and ngx.timer.at) then return end
    local ok, err = ngx.timer.at(delay_sec, function(premature)
        if premature then return end
        _M._fetch_and_load(url)
    end)
    if not ok then
        ngx.log(ngx.ERR, "[bootstrap] failed to schedule retry timer: ", tostring(err))
    end
end

-- Worker 0 only — call from init_worker_by_lua.
function _M.run()
    if ngx.worker.id() ~= 0 then return end

    local url = os.getenv("CUBE_EGRESS_BOOTSTRAP_URL")
    if not url or url == "" then
        ngx.log(ngx.WARN, "[bootstrap] CUBE_EGRESS_BOOTSTRAP_URL not set; ",
                          "skipping recovery (dev mode). Production deployments ",
                          "MUST set this env to the external admin /dump endpoint.")
        set_status("skipped")
        return
    end

    set_status("pending")

    -- ngx.timer.at lets the fetch run after init_worker returns; resty.http
    -- can't open cosockets directly inside init_worker.
    local ok, err = ngx.timer.at(0, function(premature)
        if premature then return end
        _M._fetch_and_load(url)
    end)
    if not ok then
        ngx.log(ngx.EMERG, "[bootstrap] timer.at failed: ", tostring(err))
        set_status("failed")
    end
end

-- Internal: actually fetch + parse + load. Runs in timer context where
-- cosockets are available. Returns true on success, false + err on failure.
function _M._fetch_and_load(url)
    local http_ok, http = pcall(require, "resty.http")
    if not http_ok then
        ngx.log(ngx.EMERG, "[bootstrap] lua-resty-http not installed: ", tostring(http))
        set_status("failed")
        return false, "lua-resty-http not installed"
    end

    local max_retries = env_pos_int("CUBE_EGRESS_BOOTSTRAP_MAX_ATTEMPTS", DEFAULT_MAX_RETRIES)
    local retry_interval = env_pos_int("CUBE_EGRESS_BOOTSTRAP_RETRY_INTERVAL_SEC", DEFAULT_RETRY_INTERVAL_SEC)

    local last_err
    for attempt = 1, max_retries do
        local httpc, err = http.new()
        if not httpc then
            last_err = "http.new: " .. tostring(err)
        else
            httpc:set_timeouts(DEFAULT_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, DEFAULT_TIMEOUT_MS)
            local res, rerr = httpc:request_uri(url, {
                method  = "GET",
                headers = { ["Accept"] = "application/json" },
            })
            if not res then
                last_err = "request_uri: " .. tostring(rerr)
            elseif res.status ~= 200 then
                last_err = "status " .. tostring(res.status) ..
                           ": " .. (res.body or ""):sub(1, 256)
            else
                local obj, derr = cjson.decode(res.body or "")
                if not obj then
                    last_err = "decode: " .. tostring(derr)
                else
                    local ok, aerr = _M._apply(obj)
                    if ok then
                        return true, nil
                    end
                    last_err = "apply: " .. tostring(aerr)
                end
            end
        end
        ngx.log(ngx.WARN, "[bootstrap] attempt ", attempt, "/", max_retries, " failed: ", last_err)
        if attempt < max_retries then
            local backoff_ms = math.min(BACKOFF_BASE_MS * (2 ^ (attempt - 1)), BACKOFF_MAX_MS)
            ngx.sleep(backoff_ms / 1000)
        end
    end

    ngx.log(ngx.EMERG, "[bootstrap] giving up initial burst after ", max_retries,
                       " attempts; last error: ", last_err,
                       "; staying fail-closed (health=503) and retrying every ",
                       retry_interval, "s")
    set_status("failed")
    schedule_retry(url, retry_interval)
    return false, last_err
end

-- Apply parsed dump to stores; on any structural error, fail closed.
function _M._apply(obj)
    if type(obj) ~= "table" then
        ngx.log(ngx.EMERG, "[bootstrap] dump must be object")
        set_status("failed")
        return false, "dump must be object"
    end

    local n_pol, p_errs = policy.bulk_load(obj.policies or {})

    -- A non-empty errs list with zero successful loads in a populated
    -- dump means the schema is broken systemically — fail closed.
    -- Mixed partial success is allowed: surface warnings but keep going.
    if #p_errs > 0 then
        ngx.log(ngx.WARN, "[bootstrap] policy load warnings (", #p_errs, "):")
        for _, e in ipairs(p_errs) do ngx.log(ngx.WARN, "  ", e) end
    end

    if obj.policies and next(obj.policies) and n_pol == 0 then
        ngx.log(ngx.EMERG, "[bootstrap] dump had policies but none loaded; fail-closed")
        set_status("failed")
        return false, "no policies loaded from non-empty dump"
    end

    if obj.global_egress ~= nil then
        local gok, gerr = upstream_resolver.set_global_egress(obj.global_egress)
        if not gok then
            ngx.log(ngx.EMERG, "[bootstrap] invalid global_egress in dump: ", tostring(gerr))
            set_status("failed")
            return false, "invalid global_egress: " .. tostring(gerr)
        end
    end

    set_status("ready")
    ngx.log(ngx.NOTICE, "[bootstrap] loaded ", n_pol, " policies")
    return true, nil
end

return _M
