-- CubeSandbox cube-egress — access-phase decision + credential injection middleware.
--
-- Responsibilities:
--   1. Build the request context from ngx.var (sandbox_ip, sni, host,
--      method, path, dst_ip, scheme).
--   2. Look up the policy for the sandbox source IP.
--   3. Walk policy.rules in order, first-match-wins.
--   4. On allow: enforce gates G1 (scheme is http or https) and
--      G4 (HTTPS: Host == SNI; HTTP: Host present), then for each
--      inject{header, secret, format} run
--      ngx.req.set_header. The secret value is embedded inline in the
--      policy entry — no external lookup —
--      so the only inject-failure shape left is "policy malformed at
--      decision time" (e.g. inj.secret is nil because a stale entry
--      was somehow loaded). That case drops just that one inject and
--      flags security_event.
--   5. Stash the decision in ngx.ctx.cube_decision for audit.
--   6. On deny, return 403 here without touching upstream.
--
-- Gate ownership in this module:
--   G1 scheme valid     — checked here (ctx.scheme is "http" or "https")
--   G2 TLS handshake OK — implicit (request reached HTTP layer)
--   G3 SNI matches rule — by rule_matches() above (HTTPS only; HTTP has no SNI)
--   G4 Host == SNI      — checked here, before any inject
--                         (HTTPS: Host==SNI; HTTP: Host present)
--   G5 dst IP authentic — implicit via G6 (proxy_ssl_verify)
--   G6 upstream cert    — Pδ; nginx proxy_ssl_verify on (already in
--                         http {}-level config)
--   G7 method/path      — by rule_matches()
--   G8 policy authorise — implicit (we are inside the matched rule)
--
-- "any G1-G8 failure → drop inject; the request continues
-- based on action.allow". That is what we do: a G4 mismatch on an
-- otherwise allowed rule means we proxy the traffic upstream WITHOUT
-- the secret, and tag the decision as a security_event.
--
-- Match-field semantics (all optional; missing field → matches anything):
--   sni             string (exact or leading "*." wildcard, case-insensitive)
--   host            string (exact or leading "*." wildcard, case-insensitive; HTTP Host)
--   method          array of strings (any-of)
--   path            string (exact or trailing "*" prefix wildcard on ngx.var.uri)
--   scheme          "http" | "https"
--
-- Bootstrap-status semantics:
--   "ready"   — bootstrap fetched successfully; enforce policy.
--   "skipped" — CUBE_EGRESS_BOOTSTRAP_URL unset (dev / standalone
--               mode); enforce policy. policy_store starts empty,
--               so default-deny applies until admin API loads
--               policies. This lets local tests exercise the full
--               admin → access_phase path without needing an
--               external admin server.
--   "pending" — bootstrap fetch in flight (init_worker scheduled
--               a timer that hasn't completed). Fail CLOSED: return
--               403. CubeEgress is the outbound security boundary
--               for untrusted sandbox code, so serving traffic
--               without policies would let a sandbox bypass
--               host/SNI/method/path controls during every startup
--               or restart window. bootstrap.lua's own header says
--               cube-egress MUST NOT serve data-plane traffic
--               without policies; this gate enforces that invariant.
--   "unknown" — meta_store unavailable (shouldn't happen). Same
--               fail-closed as "pending"; a missing meta_store means
--               we also can't safely look up policies.
--   any other — treated like "unknown" for safety.
--
-- Production deployments MUST set CUBE_EGRESS_BOOTSTRAP_URL so the
-- worker reaches "ready" before serving traffic. Dev/standalone
-- deployments use "skipped" + admin API for policy installation.

local policy            = require "policy"
local port_scheme       = require "port_scheme"
local upstream_resolver = require "upstream_resolver"

local _M = {}

-- ---------- helpers ----------

-- Normalize a hostname/SNI/pattern for matching and Host==SNI comparison:
-- lowercase and strip a single trailing dot (FQDN form). Reject empty values,
-- multiple trailing dots ("evil.com.."), and whitespace/control characters.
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

-- Strip an optional ":port" off an HTTP Host header for comparison.
local function host_without_port(h)
    if type(h) ~= "string" then return nil end
    -- IPv6 hosts are bracketed; we don't support v6 anyway, but be
    -- defensive: don't accidentally split inside brackets.
    if string.sub(h, 1, 1) == "[" then return h end
    local i = string.find(h, ":", 1, true)
    if i then return string.sub(h, 1, i - 1) end
    return h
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
    -- Standalone "*" (and "*." after trailing-dot normalization) matches any
    -- valid non-empty identity, including IP literals. This is not the leading
    -- "*." wildcard, which still excludes the apex.
    if pattern == "*" then return true end
    -- Match cubevs DNS allow semantics: only leading "*." is a wildcard,
    -- and it matches subdomains only, not the apex domain.
    if string.sub(pattern, 1, 2) == "*." and #pattern > 2 then
        return suffix_match(value, string.sub(pattern, 2))
    end
    return pattern == value
end

local function path_match(pattern, value)
    if type(pattern) ~= "string" or type(value) ~= "string" then return false end
    -- Path supports exact match by default, and a single trailing "*"
    -- for prefix match. Unlike sni/host wildcards, the wildcard direction
    -- is suffix-side because paths grow to the right.
    if string.sub(pattern, -1) == "*" then
        local prefix = string.sub(pattern, 1, -2)
        return string.sub(value, 1, #prefix) == prefix
    end
    return pattern == value
end

-- Returns true if the policy contains at least one rule with a path constraint.
local function policy_has_path_rule(p)
    if type(p) ~= "table" or type(p.rules) ~= "table" then
        return false
    end
    for _, r in ipairs(p.rules) do
        if type(r) == "table" and type(r.match) == "table" and r.match.path ~= nil then
            return true
        end
    end
    return false
end

-- Reject raw request paths that can cause parser differentials between nginx's
-- normalized $uri (used by path_match) and the raw $request_uri forwarded by
-- proxy_pass (e.g. Tomcat/Spring ";", IIS "\", double-encoding, dot segments,
-- encoded slashes/dots, duplicate slashes). Only inspects the path before "?".
local function check_raw_request_path(raw_uri)
    if type(raw_uri) ~= "string" or raw_uri == "" then
        return true, nil
    end
    local q = string.find(raw_uri, "?", 1, true)
    local raw_path = q and string.sub(raw_uri, 1, q - 1) or raw_uri
    if raw_path == "" or string.sub(raw_path, 1, 1) ~= "/" then
        return false, "invalid_request_path"
    end
    if string.find(raw_path, "[%c]") then
        return false, "ambiguous_path_control_char"
    end
    if string.find(raw_path, ";", 1, true) then
        return false, "ambiguous_path_semicolon"
    end
    if string.find(raw_path, "\\", 1, true) then
        return false, "ambiguous_path_backslash"
    end
    if string.find(raw_path, "//", 1, true) then
        return false, "ambiguous_path_duplicate_slash"
    end
    if string.find(raw_path, "/./", 1, true)
       or string.find(raw_path, "/../", 1, true)
       or string.sub(raw_path, -2) == "/."
       or string.sub(raw_path, -3) == "/.." then
        return false, "ambiguous_path_dot_segment"
    end
    local idx = 1
    while true do
        local pos = string.find(raw_path, "%", idx, true)
        if not pos then break end
        local hex = string.sub(raw_path, pos + 1, pos + 2)
        if #hex ~= 2 or not string.match(hex, "^[0-9A-Fa-f][0-9A-Fa-f]$") then
            return false, "ambiguous_path_bad_encoding"
        end
        local lhex = string.lower(hex)
        if lhex == "00" then
            return false, "ambiguous_path_control_char"
        elseif lhex == "2f" then
            return false, "ambiguous_path_encoded_slash"
        elseif lhex == "5c" then
            return false, "ambiguous_path_backslash"
        elseif lhex == "3b" then
            return false, "ambiguous_path_semicolon"
        elseif lhex == "2e" then
            return false, "ambiguous_path_encoded_dot"
        elseif lhex == "25" then
            return false, "ambiguous_path_double_encoding"
        end
        idx = pos + 3
    end
    return true, nil
end

-- ---------- match evaluation ----------

-- Returns true if every constraint in `m` passes against `ctx`. `is_allow`
-- selects the port/scheme semantics: an allow rule with an omitted port is
-- narrowed to the default set {80/http,443/https} (fail-closed), while a deny
-- rule with an omitted port is port-agnostic within the host (also fail-closed
-- — a custom-port allow must not bypass a broader host deny).
local function rule_matches(m, ctx, is_allow)
    if type(m) ~= "table" then return false end

    if m.sni ~= nil then
        if not domain_match(m.sni, ctx.sni) then return false end
    end
    if m.host ~= nil then
        if not domain_match(m.host, ctx.host) then return false end
    end
    if m.method ~= nil then
        if type(m.method) ~= "table" then return false end
        local hit = false
        for _, mm in ipairs(m.method) do
            if string.upper(mm) == ctx.method then hit = true; break end
        end
        if not hit then return false end
    end
    if m.path ~= nil then
        if not path_match(m.path, ctx.path) then return false end
    end
    -- Port and scheme form one semantic constraint whose meaning depends on
    -- whether this rule allows or denies (see port_scheme.matches_deny).
    local port_scheme_ok
    if is_allow then
        port_scheme_ok = port_scheme.matches(m.port, m.scheme, ctx.dst_port, ctx.scheme)
    else
        port_scheme_ok = port_scheme.matches_deny(m.port, m.scheme, ctx.dst_port, ctx.scheme)
    end
    if not port_scheme_ok then
        return false
    end
    return true
end

-- ---------- injection ----------

-- Render a secret value into a header string by replacing "${SECRET}"
-- with the raw secret. Default format is bare "${SECRET}", i.e. the
-- header value is the secret itself (e.g. for X-API-Key style headers).
-- Defensive: if the format does not contain ${SECRET} we treat the
-- whole format as a literal AND log WARN — operators almost never want
-- a constant header value, so this catches typos like "Bearer $SECRET".
local function render_inject(format, secret_value)
    local fmt = format
    if type(fmt) ~= "string" or fmt == "" then
        fmt = "${SECRET}"
    end
    -- string.gsub treats "%" specially in the replacement string
    -- (%0..%9 reference capture groups). Secret values may legitimately
    -- contain "%" (random base64-y tokens do), so escape "%" → "%%"
    -- before substitution. The `%${SECRET}` pattern matches literal
    -- "${SECRET}" because `%$` is an escaped dollar sign.
    local escaped = string.gsub(secret_value, "%%", "%%%%")
    local rendered, n = string.gsub(fmt, "%${SECRET}", escaped, 1)
    if n == 0 then
        ngx.log(ngx.WARN, "[inject] format has no ${SECRET} placeholder: ",
                          "'", fmt, "' — treating as literal header value. ",
                          "Did you mean to write \"${SECRET}\"?")
    end
    return rendered
end

-- Run G1-G4 gates that protect the inject path. Returns
--   true                      → all gates passed; safe to inject
--   false, "reason"           → drop ALL injects for this request
--   false, "reason", true     → drop ALL injects AND mark security_event
local function inject_gates(ctx)
    -- G1: scheme must be either "http" or "https". We now allow inject
    -- on plain HTTP as well as HTTPS — operators may legitimately need
    -- to inject credentials into plaintext traffic on trusted networks
    -- (e.g. intra-cluster 80). Any other scheme value means something
    -- unexpected (ngx.var.scheme is http for the :8080 server block and
    -- https for :8443, so this branch is only hit on misconfig); drop
    -- inject, but do not flag security_event.
    if ctx.scheme ~= "http" and ctx.scheme ~= "https" then
        return false, "g1_unsupported_scheme", false
    end
    -- G4: HTTP Host must equal the SNI (HTTPS) or be present (HTTP).
    --
    --   HTTPS: SNI is what we used to pick the rule and what
    --   proxy_ssl_name will send to the upstream. A mismatch means the
    --   sandbox is trying to convince us "talk to host A's cert/SNI but
    --   route the request as if Host=B" — exactly the request-smuggling
    --   shape we want to block.
    --
    --   HTTP: there is no SNI, so the Host header is the only routing
    --   identity. rule_matches() has already validated Host against the
    --   rule's match constraint, so we only need to assert Host is
    --   present — an empty Host on an otherwise-matched inject rule is
    --   a misconfig / smuggling attempt and drops the inject.
    if ctx.scheme == "https" then
        local norm_sni = normalize_host(ctx.sni)
        local norm_host = normalize_host(ctx.host)
        if not norm_sni or not norm_host then
            return false, "g4_missing_sni_or_host", true
        end
        if norm_sni ~= norm_host then
            return false, "g4_host_sni_mismatch", true
        end
    else  -- ctx.scheme == "http"
        if not normalize_host(ctx.host) then
            return false, "g4_missing_host", true
        end
    end
    return true
end

local function apply_injects(decision, inject_list)
    -- With inline secrets there is no longer an
    -- out-of-band lookup that can miss. The only inject-time failures
    -- are (a) malformed inject directive (missing header / missing
    -- inline secret on a stored policy that escaped validation
    -- somehow), or (b) ngx.req.set_header throwing. Both are operator
    -- misconfig: drop that one inject + flag security_event but DO
    -- NOT block the request.
    --
    -- Audit invariant: every applied/skipped record carries a
    -- `secret_ref` field whose value is the synthetic fingerprint
    -- stamped by policy.put. Redaction logic and the
    -- `secret_ids` audit array key off that field name unchanged.
    local applied = {}
    local skipped = {}
    for _, inj in ipairs(inject_list) do
        local header     = inj.header
        local secret_val = inj.secret
        local secret_ref = inj.secret_ref_synthetic or "fp-unknown"
        local fmt        = inj.format
        if type(header) ~= "string" or header == ""
           or type(secret_val) ~= "string" or secret_val == "" then
            skipped[#skipped + 1] = {
                secret_ref = secret_ref,
                reason     = "secret_missing_in_policy",
            }
            ngx.log(ngx.ERR, "[inject] malformed inject directive for sandbox=",
                              tostring(decision.sandbox_ip),
                              " rule=", tostring(decision.rule_id),
                              " secret_ref=", secret_ref)
        else
            local rendered = render_inject(fmt, secret_val)
            local ok, serr = pcall(ngx.req.set_header, header, rendered)
            if not ok then
                ngx.log(ngx.ERR, "[inject] set_header failed: ", serr)
                skipped[#skipped + 1] = {
                    secret_ref = secret_ref,
                    reason     = "set_header_failed",
                }
            else
                -- Record the header name + synthetic secret_ref for
                -- audit. NEVER record the rendered value or the raw
                -- secret (Redaction depends on us not having
                -- either in ctx).
                applied[#applied + 1] = {
                    header     = header,
                    secret_ref = secret_ref,
                }
            end
        end
    end
    decision.injected_headers = applied
    decision.injected_skipped = skipped
    if #skipped > 0 then
        -- Operator misconfig is a security_event class so monitoring
        -- can alert on it (an env that *should* have a secret but
        -- doesn't is a credential-leak risk: traffic flows w/o auth).
        decision.security_event = true
    end
end



-- ---------- decision core ----------

local function build_ctx()
    local dst_ip = ngx.var.server_addr
    local raw_sni = ngx.var.ssl_server_name    -- nil for :8080 plain HTTP
    local raw_host = host_without_port(ngx.var.http_host)
    return {
        sandbox_ip   = ngx.var.remote_addr,
        raw_sni      = raw_sni,
        raw_host     = raw_host,
        sni          = normalize_host(raw_sni),
        host         = normalize_host(raw_host),
        method       = ngx.var.request_method,
        path         = ngx.var.uri,
        raw_uri      = ngx.var.request_uri,
        dst_ip       = dst_ip,
        -- dst_port is the original sandbox-side destination port preserved
        -- by TPROXY. In an IP_TRANSPARENT listener, nginx's $server_port is
        -- read via getsockname() on the tproxy socket, which reports the
        -- ORIGINAL dst — not the 8080/8443 listener port we bind to. Used
        -- by rule_matches() to enforce match.port constraints on rules that
        -- pin to a custom port (e.g. tcp/8443 for an internal API).
        dst_port     = tonumber(ngx.var.server_port),
        scheme       = ngx.var.scheme,
    }
end

local function deny(reason, decision)
    decision.allow  = false
    decision.reason = reason
    -- Stash for log_by_lua / audit.
    ngx.ctx.cube_decision = decision
    -- Phase β minimal log line; kept even after Pε wires structured
    -- audit because deny is a low-volume event and a single-line ERR
    -- log is convenient for operators tailing /dev/stderr.
    ngx.log(ngx.NOTICE, "[access] DENY sandbox=", tostring(decision.sandbox_ip),
                       " policy=", tostring(decision.policy_id),
                       " rule=", tostring(decision.rule_id),
                       " reason=", reason)
    -- security_event class denies get a dedicated JSONL line in
    -- addition to the http_request line that log_by_lua will write.
    -- The dedicated line is our "definitely captured" guarantee even
    -- if log_by_lua is somehow skipped.
    if decision.security_event then
        local ok, audit = pcall(require, "audit")
        if ok and audit and audit.write_security_event then
            -- pcall the call too — a broken audit module must not
            -- prevent the deny from happening.
            pcall(audit.write_security_event, reason, decision)
        end
    end
    return ngx.exit(403)
end

local function allow(decision, p)
    decision.allow = true

    -- Enforce G4 (Host == SNI on HTTPS; Host present on HTTP) on EVERY allowed
    -- request before resolving upstream, not only on credential-inject rules.
    -- Under port-steered egress (no eBPF DNS allowlist), a sandbox must never
    -- smuggle Host=B inside a TLS connection negotiated with SNI=A.
    local target_host
    if decision.scheme == "https" then
        local norm_sni = normalize_host(decision.sni)
        local norm_host = normalize_host(decision.host)
        if norm_sni then
            if not norm_host or norm_sni ~= norm_host then
                decision.security_event = true
                return deny("host_sni_mismatch", decision)
            end
            target_host = norm_sni
        elseif norm_host and upstream_resolver._is_ip_literal(norm_host) and
               norm_host == decision.dst_ip then
            -- Explicit IP-literal HTTPS without SNI (e.g. https://1.2.3.4).
            target_host = norm_host
        else
            decision.security_event = true
            return deny("missing_sni_or_host", decision)
        end
    else  -- http
        local norm_host = normalize_host(decision.host)
        if not norm_host then
            decision.security_event = true
            return deny("missing_host", decision)
        end
        target_host = norm_host
    end

    -- Resolve the authorized domain via CubeEgress's own trusted DNS and
    -- validate (ip, dst_port, tcp) against the synced global egress policy.
    local resolved_ip, rerr, rstatus = upstream_resolver.resolve_and_check(
        target_host, decision.dst_ip, decision.dst_port)
    if not resolved_ip then
        if rstatus == 403 then
            decision.security_event = true
            return deny(rerr or "upstream_ip_denied", decision)
        end
        decision.allow  = false
        decision.reason = rerr or "upstream_dns_failed"
        ngx.ctx.cube_decision = decision
        ngx.log(ngx.WARN, "[access] upstream resolve failed sandbox=", tostring(decision.sandbox_ip),
                          " host=", tostring(target_host), " reason=", tostring(rerr))
        return ngx.exit(502)
    end
    ngx.var.cube_upstream_ip = resolved_ip
    decision.upstream_ip = resolved_ip

    -- If the matched rule wants credential injection, run G1/G4
    -- gates and then apply each inject directive. Failed gates drop
    -- ALL injects but the request still proceeds ("any G
    -- failure → drop inject; request continues based on action.allow").
    -- Failed gates flag security_event when the failure reason is
    -- sandbox-controlled (G4 mismatch, missing SNI/Host on https,
    -- missing Host on http).
    --
    -- Important: when the rule says "we plan to inject header X", we
    -- ALWAYS clear that header from the sandbox-provided request first,
    -- whether or not the gates pass. Otherwise a sandbox can race the
    -- gate by sending its own forged Authorization header and have it
    -- forwarded upstream when our gate fails. Clearing first means
    --   gate pass → ngx.req.set_header writes the real value
    --   gate fail → header is empty (sandbox's forgery is gone)
    local injects = decision.inject
    if type(injects) == "table" and #injects > 0 then
        for _, inj in ipairs(injects) do
            if type(inj.header) == "string" and inj.header ~= "" then
                -- ngx.req.clear_header is the documented way to remove
                -- a header from the request (vs set_header "" which
                -- leaves an empty-value header — semantically different
                -- for some servers).
                pcall(ngx.req.clear_header, inj.header)
            end
        end
        local ok, reason, sec = inject_gates({
            scheme = decision.scheme,
            sni    = decision.sni,
            host   = decision.host,
        })
        if not ok then
            decision.inject_dropped = reason
            if sec then decision.security_event = true end
            ngx.log(ngx.NOTICE, "[inject] gates failed reason=", reason,
                                 " sandbox=", tostring(decision.sandbox_ip),
                                 " sni=", tostring(decision.sni),
                                 " host=", tostring(decision.host))
        else
            apply_injects(decision, injects)
        end
    end
    ngx.ctx.cube_decision = decision
    -- If the gates / inject path flagged security_event on the
    -- ALLOW path (G4 mismatch, missing SNI/Host, missing secret_ref),
    -- emit the dedicated security_event line now. The http_request
    -- line will follow at log_by_lua time and will carry the security
    -- block too — both are required.
    --
    -- We do NOT exit the request here; gate failure drops the inject
    -- but the request is still allowed ("any G failure →
    -- drop inject; request continues based on action.allow").
    if decision.security_event then
        local ok_a, audit = pcall(require, "audit")
        if ok_a and audit and audit.write_security_event then
            -- Pass nil as the explicit reason so audit.security_reason()
            -- drives the fallback chain (inject_dropped → decision.reason
            -- → injected_skipped[1].reason → "unspecified"). This keeps
            -- the dedicated line's reason field in sync with what the
            -- merged http_request line will compute at log_by_lua, and
            -- preserves the missing-secret case's "secret_not_found"
            -- instead of collapsing to a generic placeholder.
            pcall(audit.write_security_event, nil, decision)
        end
    end
    -- Allow path stays quiet on stderr by default; the structured
    -- audit lines above are the source of truth.
    return  -- proceed with the request
end

-- Public: called from access_by_lua_block.
function _M.decide()
    local ctx = build_ctx()

    local decision = {
        sandbox_ip       = ctx.sandbox_ip,
        sni              = ctx.sni,
        host             = ctx.host,
        method           = ctx.method,
        path             = ctx.path,
        dst_ip           = ctx.dst_ip,
        dst_port         = ctx.dst_port,
        scheme           = ctx.scheme,
        policy_id        = nil,
        rule_id          = nil,
        audit_level      = "metadata",
        inject           = nil,
        security_event   = false,
    }

    -- Bootstrap gate (see module header).
    -- "ready" and "skipped" both proceed to normal policy enforcement.
    -- "pending" / "unknown" / anything else fail CLOSED. CubeEgress is
    -- the documented outbound security boundary for untrusted sandbox
    -- code, so serving data-plane traffic before policies are loaded
    -- would let a sandbox exfiltrate data or bypass host/SNI/method/path
    -- controls during every startup or restart window. bootstrap.lua's
    -- own header says cube-egress MUST NOT serve data-plane traffic
    -- without policies; we enforce that invariant here.
    local meta = ngx.shared.meta_store
    local bootstrap_status = (meta and meta:get("bootstrap_status")) or "unknown"
    if bootstrap_status ~= "ready" and bootstrap_status ~= "skipped" then
        decision.security_event = true
        decision.reason = "bootstrap_not_ready:" .. bootstrap_status
        decision.audit_level = "metadata"
        ngx.ctx.cube_decision = decision
        -- Avoid log spam: only warn when this is a fresh worker. A
        -- shared_dict counter keeps it to one line per worker per status.
        if meta then
            local seen_key = "warn_seen:" .. bootstrap_status .. ":" .. (ngx.worker.id() or 0)
            local newly = meta:add(seen_key, 1)
            if newly then
                ngx.log(ngx.WARN, "[access] bootstrap_status=", bootstrap_status,
                                   "; denying all traffic until bootstrap ",
                                   "completes. Set CUBE_EGRESS_BOOTSTRAP_URL ",
                                   "and load policies for production behavior.")
            end
        end
        return ngx.exit(403)
    end

    if not ctx.sandbox_ip then
        decision.security_event = true
        return deny("no_remote_addr", decision)
    end

    local p, perr = policy.get(ctx.sandbox_ip)
    if perr then
        ngx.log(ngx.ERR, "[access] policy.get failed for ",
                          tostring(ctx.sandbox_ip), ": ", perr)
        decision.security_event = true
        return deny("policy_lookup_error", decision)
    end
    if not p then
        decision.security_event = true
        return deny("no_policy_for_sandbox", decision)
    end

    decision.policy_id = p.policy_id

    if ctx.raw_sni ~= nil and ctx.raw_sni ~= "" and not ctx.sni then
        decision.security_event = true
        return deny("invalid_sni", decision)
    end
    if ctx.raw_host ~= nil and ctx.raw_host ~= "" and not ctx.host then
        decision.security_event = true
        return deny("invalid_host", decision)
    end
    if policy_has_path_rule(p) then
        local path_ok, path_err = check_raw_request_path(ctx.raw_uri)
        if not path_ok then
            decision.security_event = true
            return deny(path_err, decision)
        end
    end

    for _, r in ipairs(p.rules or {}) do
        if rule_matches(r.match, ctx, r.action ~= nil and r.action.allow == true) then
            decision.rule_id     = r.id
            decision.audit_level = (r.action and r.action.audit) or "metadata"
            decision.inject      = r.action and r.action.inject  -- consumed in Pγ
            if r.action and r.action.allow == true then
                return allow(decision, p)
            else
                return deny("rule_deny", decision)
            end
        end
    end

    -- No rule matched and policy provided no default → deny.
    decision.security_event = true
    return deny("no_rule_match", decision)
end

-- Pure TLS-handshake SNI precheck evaluated against a loaded policy table.
-- Runs in ssl_certificate_by_lua BEFORE cert_signer.serve() so unallowed SNIs
-- are rejected at ClientHello without signing leaf certs or polluting cert_cache.
local function precheck_sni_with_policy(p, sni, dst_ip, dst_port)
    if type(p) ~= "table" or type(p.rules) ~= "table" then
        return false, "no_policy_for_sandbox"
    end
    local identity
    if type(sni) == "string" and sni ~= "" then
        identity = normalize_host(sni)
        if not identity then
            return false, "invalid_sni"
        end
    else
        -- Allow no-SNI TLS handshake only if an explicit IP-literal rule matches dst_ip.
        if type(dst_ip) ~= "string" or dst_ip == "" then
            return false, "missing_sni"
        end
        identity = dst_ip
    end
    for _, r in ipairs(p.rules) do
        local m = r.match
        if type(m) == "table" and type(r.action) == "table" then
            local is_allow = (r.action.allow == true)
            local port_ok
            if is_allow then
                port_ok = port_scheme.matches(m.port, m.scheme, dst_port, "https")
            else
                port_ok = port_scheme.matches_deny(m.port, m.scheme, dst_port, "https")
            end
            if port_ok then
                -- For HTTPS, Host == SNI is mandatory, so both m.sni and m.host
                -- constrain the handshake identity.
                local id_ok = true
                if m.sni ~= nil and not domain_match(m.sni, identity) then
                    id_ok = false
                end
                if id_ok and m.host ~= nil and not domain_match(m.host, identity) then
                    id_ok = false
                end
                if id_ok then
                    if is_allow then
                        return true, r.id
                    elseif m.method == nil and m.path == nil then
                        -- Unconditional deny for this identity/port: reject at handshake.
                        return false, "rule_deny"
                    end
                    -- Path/method-scoped deny cannot be decided before HTTP parsing;
                    -- keep scanning in case a later allow rule admits other paths.
                end
            end
        end
    end
    return false, "no_rule_match"
end

-- Public: called from ssl_certificate_by_lua_block BEFORE cert_signer.serve().
function _M.precheck_sni(sandbox_ip, sni, dst_ip, dst_port)
    local meta = ngx.shared.meta_store
    local bootstrap_status = (meta and meta:get("bootstrap_status")) or "unknown"
    if bootstrap_status ~= "ready" and bootstrap_status ~= "skipped" then
        return false, "bootstrap_not_ready:" .. bootstrap_status
    end
    if not sandbox_ip or sandbox_ip == "" then
        return false, "no_remote_addr"
    end
    local p, perr = policy.get(sandbox_ip)
    if perr then
        return false, "policy_lookup_error"
    end
    if not p then
        return false, "no_policy_for_sandbox"
    end
    return precheck_sni_with_policy(p, sni, dst_ip, dst_port)
end

-- Exposed for unit-testing in isolation.
_M._normalize_host           = normalize_host
_M._domain_match             = domain_match
_M._policy_has_path_rule     = policy_has_path_rule
_M._check_raw_request_path   = check_raw_request_path
_M._rule_matches             = rule_matches
_M._precheck_sni_with_policy = precheck_sni_with_policy

return _M
