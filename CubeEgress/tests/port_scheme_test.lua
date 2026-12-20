package.path = "lua/?.lua;" .. package.path

package.preload["cjson.safe"] = function()
    return {encode = function() return "{}" end, decode = function() return {} end}
end
package.preload["resty.openssl.digest"] = function()
    return {new = function() return nil, "not used by validation tests" end}
end

local port_scheme = require "port_scheme"
local policy = require "policy"
local access = require "access_phase"

local function assert_true(value, message)
    if not value then error(message or "expected true") end
end

local function assert_false(value, message)
    if value then error(message or "expected false") end
end

local function assert_eq(actual, expected, message)
    if actual ~= expected then
        error((message or "mismatch") .. ": got " .. tostring(actual) .. ", expected " .. tostring(expected))
    end
end

local function rule(id, match)
    return {id = id, match = match, action = {allow = true}}
end

assert_true(port_scheme.matches(nil, nil, 80, "http"))
assert_true(port_scheme.matches(nil, nil, 443, "https"))
assert_false(port_scheme.matches(nil, nil, 8080, "http"))
assert_true(port_scheme.matches(nil, "http", 80, "http"))
assert_false(port_scheme.matches(nil, "http", 8080, "http"))
assert_true(port_scheme.matches(8443, "https", 8443, "https"))
assert_false(port_scheme.matches(8443, "https", 8443, "http"))
assert_false(port_scheme.matches(8443, nil, 8443, "https"))

-- matches_deny: a port-less deny is port-agnostic within the host, so a
-- custom-port flow is still caught (fail-closed).
assert_true(port_scheme.matches_deny(nil, nil, 8443, "https"))
assert_true(port_scheme.matches_deny(nil, nil, 80, "http"))
assert_true(port_scheme.matches_deny(nil, "https", 8443, "https"))
assert_false(port_scheme.matches_deny(nil, "https", 8080, "http"))
assert_true(port_scheme.matches_deny(8443, "https", 8443, "https"))
assert_false(port_scheme.matches_deny(8443, "https", 443, "https"))

-- Regression: a broad host rule must not shadow the custom-port rule.
-- (Third arg is_allow=true: an allow rule with no port narrows to the default
-- set, so it does NOT match the custom-port flow.)
local ctx = {
    host = "api.example.com", sni = "api.example.com", method = "GET",
    path = "/", scheme = "https", dst_port = 8443,
}
assert_false(access._rule_matches({host = "api.example.com"}, ctx, true))
assert_true(access._rule_matches({host = "api.example.com", port = 8443, scheme = "https"}, ctx, true))

-- Regression: a port-less DENY rule is port-agnostic within the host
-- (fail-closed), so a custom-port allow cannot bypass a broader host deny.
-- Same ctx: dst_port=8443, scheme=https, host=api.example.com.
assert_true(access._rule_matches({host = "api.example.com"}, ctx, false),
    "port-less deny should match the custom-port flow")
assert_true(access._rule_matches({host = "*.example.com"}, ctx, false),
    "wildcard port-less deny should match the custom-port flow")
-- Scheme-only deny matches any intercepted port of that scheme...
assert_true(access._rule_matches({host = "api.example.com", scheme = "https"}, ctx, false),
    "scheme-only https deny should match :8443 https")
-- ...but not the other scheme.
local http_ctx = {
    host = "api.example.com", sni = "api.example.com", method = "GET",
    path = "/", scheme = "http", dst_port = 8080,
}
assert_false(access._rule_matches({host = "api.example.com", scheme = "https"}, http_ctx, false),
    "scheme-only https deny should not match http flow")
-- An explicit port+scheme deny still matches exactly that tuple.
assert_true(access._rule_matches({host = "api.example.com", port = 8443, scheme = "https"}, ctx, false))
assert_false(access._rule_matches({host = "api.example.com", port = 8443, scheme = "https"}, http_ctx, false),
    "explicit-port deny should not match a different port/scheme")

local function validate(rules)
    return policy.validate_policy({policy_id = "sandbox-1", rules = rules})
end

-- A Host suffix must agree with the rule's one effective listener. It
-- cannot supply a missing scheme, narrow the two defaults, or qualify SNI.
for _, match in ipairs({
    {host = "api.example.com:8443", port = 8443, scheme = "https"},
    {host = "*.example.com.:8443", port = 8443, scheme = "https"},
    {host = "api.example.com:443", scheme = " HTTPS "},
    {host = "api.example.com:80", scheme = "http"},
    {host = "1.2.3.4:8080", port = 8080, scheme = "http"},
}) do
    assert_true(validate({rule("qualified", match)}))
end
for _, match in ipairs({
    {host = "api.example.com:443"},
    {host = "api.example.com:80"},
    {host = "api.example.com:8443", port = 8443},
    {host = "api.example.com:8443", scheme = "https"},
    {host = "api.example.com:443", port = 8443, scheme = "https"},
    {host = "api.example.com:443:443", scheme = "https"},
    {host = "api.example.com:", scheme = "https"},
    {host = "api.example.com:+443", scheme = "https"},
    {host = "api.example.com:65536", scheme = "https"},
    {host = "bad..name:443", scheme = "https"},
    {host = ":443", scheme = "https"},
    {sni = "api.example.com:8443", port = 8443, scheme = "https"},
}) do
    assert_false(validate({rule("invalid", match)}), "accepted invalid " .. (match.host or match.sni))
end
assert_true(access._rule_matches({host = "api.example.com:8443", port = 8443, scheme = "https"}, ctx, true))
assert_false(access._rule_matches({host = "api.example.com:443", port = 8443, scheme = "https"}, ctx, true))
assert_true(access._rule_matches({host = "api.example.com:443", scheme = "https"},
    {host = ctx.host, scheme = "https", dst_port = 443}, true))
assert_false(access._rule_matches({host = "api.example.com:443", scheme = "https"}, ctx, true))
assert_true(access._rule_matches({host = "api.example.com:443", scheme = "https"}, ctx, false),
    "a suffix must not narrow a scheme-only deny")
assert_false(access._rule_matches({sni = "*", port = 8080, scheme = "http"}, http_ctx, true))

local ok, err = validate({rule("port-only", {host = "api.example.com", port = 8080})})
assert_false(ok, "port-only policy unexpectedly valid")
assert_true(string.find(err, "port requires scheme", 1, true) ~= nil)

ok = validate({
    rule("default", {host = "api.example.com"}),
    rule("conflict", {host = "api.example.com", port = 443, scheme = "http"}),
})
assert_false(ok, "default/explicit scheme conflict unexpectedly valid")

local many = {}
for i = 1, 9 do
    many[i] = rule("r" .. i, {host = "api.example.com", port = 8000 + i, scheme = "http"})
end
ok = validate(many)
assert_true(ok, "steered ports must not be limited to eight")

-- Under port-steered egress, every port within a sandbox must bind to a
-- single scheme across all hosts (a port can only steer to one listener).
ok, err = validate({
    rule("host-a", {host = "a.example.com", port = 8443, scheme = "http"}),
    rule("host-b", {host = "b.example.com", port = 8443, scheme = "https"}),
})
assert_false(ok, "per-sandbox cross-host port scheme conflict unexpectedly valid")
assert_true(string.find(err, "conflicts on port 8443", 1, true) ~= nil)

-- Distinct hosts sharing the same (port, scheme) are valid.
ok, err = validate({
    rule("host-a", {host = "a.example.com", port = 8443, scheme = "https"}),
    rule("host-b", {host = "b.example.com", port = 8443, scheme = "https"}),
})
assert_true(ok, err)

-- A numeric Host can only identify an HTTP request. A domain SNI can
-- still use default steering, but never an explicitly HTTP-only rule.
for _, match in ipairs({
    {host = "1.2.3.4"}, {host = "1.2.3.4/32"},
    {host = "1.2.3.4", scheme = "HTTPS"},
    {host = "1.2.3.4/32:8443", port = 8443, scheme = "https"},
    {host = "1.2.3.4:443", scheme = "https", sni = "api.example.com"},
    {sni = "1.2.3.4"}, {sni = "1.2.3.4/32", scheme = "https"},
    {sni = "*", scheme = "HTTP"}, {sni = "api.example.com", scheme = "http"},
}) do
    ok, err = validate({rule("invalid-identity", match)})
    assert_false(ok, "incompatible Host or SNI unexpectedly valid")
    assert_true(string.find(err, "match.", 1, true) ~= nil)
end

ok, err = validate({
    rule("ip-bare", {host = "1.2.3.4", port = 8080, scheme = "HTTP"}),
    rule("ip-cidr32", {host = "1.2.3.4/32:8080", port = 8080, scheme = "http"}),
    rule("default-sni", {sni = "*.example.com"}),
})
assert_true(ok, err)

-- Subnet CIDRs are rejected as L7 hosts (mirrors Go classifyL7Target).
ok, err = validate({rule("subnet", {host = "1.2.3.0/24", port = 8443, scheme = "https"})})
assert_false(ok, "subnet CIDR host unexpectedly valid")
assert_true(string.find(err, "subnet CIDR", 1, true) ~= nil)

ok = validate({rule("bad-prefix", {host = "1.2.3.4/33", port = 8443, scheme = "https"})})
assert_false(ok, "invalid CIDR prefix unexpectedly valid")

ok = validate({rule("leading-zero", {host = "01.2.3.4", port = 8443, scheme = "https"})})
assert_false(ok, "leading-zero IPv4 unexpectedly valid")

ok = validate({rule("sni-subnet", {sni = "10.0.0.0/8", port = 443, scheme = "https"})})
assert_false(ok, "subnet CIDR sni unexpectedly valid")

-- Whitespace-padded host is rejected, not trimmed (request-time matching
-- compares the raw value, so trimming would accept a dead rule).
ok, err = validate({rule("padded", {host = "  example.com  ", port = 8443, scheme = "https"})})
assert_false(ok, "whitespace-padded host unexpectedly valid")
assert_true(string.find(err, "whitespace", 1, true) ~= nil)

-- Case + trailing-dot canonicalization still groups DNS names.
ok = validate({
    rule("dns-upper", {host = "API.example.com", port = 8443, scheme = "https"}),
    rule("dns-dot", {host = "api.example.com.", port = 8443, scheme = "http"}),
})
assert_false(ok, "case/dot DNS scheme conflict unexpectedly valid")

-- Test the pattern matcher alone. HTTPS additionally requires a valid
-- DNS identity before the rule walk. "*.example.com" skips the apex.
local function catch_all_matches(field, pattern, value)
    local match = {[field] = pattern}
    local ctx = {
        host = "", sni = "", method = "GET", path = "/",
        dst_port = 443, scheme = "https",
    }
    ctx[field] = value
    return access._rule_matches(match, ctx, true)
end
assert_true(catch_all_matches("host", "*", "api.example.com"))
assert_true(catch_all_matches("host", "*", "1.2.3.4"))
assert_false(catch_all_matches("host", "*", ""))
assert_true(catch_all_matches("sni", "*", "API.Example.COM"))
assert_false(catch_all_matches("sni", "*", nil))
assert_false(catch_all_matches("host", "*.example.com", "example.com"))
assert_true(catch_all_matches("host", "*.example.com", "api.example.com"))

ok, err = policy.validate_policy({
    policy_id = "sandbox-1",
    rules = {{
        id = "star-inject",
        match = {host = "*"},
        action = {allow = true, inject = {{header = "Authorization", secret = "sek"}}},
    }},
})
assert_true(ok, "catch-all inject should be valid: " .. tostring(err))
ok = policy.validate_policy({
    policy_id = "sandbox-1",
    rules = {{
        id = "star-audit",
        match = {sni = "*"},
        action = {allow = true},
    }},
})
assert_true(ok, "catch-all without inject should be valid")

-- nginx.conf must never declare duplicate lua_shared_dict zone names across
-- http {} and stream {} (OpenResty/nginx shares a single global shm namespace).
do
    local conf_path = "./nginx.conf"
    local f = io.open(conf_path, "r")
    assert_true(f ~= nil, "failed to open " .. conf_path)
    local seen = {}
    for line in f:lines() do
        local zone = string.match(line, "^%s*lua_shared_dict%s+([%w_%-]+)%s+")
        if zone then
            assert_false(seen[zone], "duplicate lua_shared_dict zone in nginx.conf: " .. zone)
            seen[zone] = true
        end
    end
    f:close()
    assert_true(seen["policy_store"], "http policy_store missing in nginx.conf")
    assert_true(seen["policy_guard"], "http policy_guard missing in nginx.conf")
    assert_true(seen["meta_store"], "http meta_store missing in nginx.conf")
    assert_true(seen["stream_policy_store"], "stream_policy_store missing in nginx.conf")
    assert_true(seen["stream_policy_guard"], "stream_policy_guard missing in nginx.conf")
    assert_true(seen["stream_meta_store"], "stream_meta_store missing in nginx.conf")
end

-- Stream subsystem must route policies to stream_* shared dicts.
do
    local function new_dict()
        local store = {}
        return {
            get = function(_, k) return store[k] end,
            set = function(_, k, v) store[k] = v; return true end,
            safe_set = function(_, k, v) store[k] = v; return true end,
            safe_add = function(_, k, v)
                if store[k] ~= nil then return false, "exists" end
                store[k] = v
                return true
            end,
            delete = function(_, k) store[k] = nil end,
            incr = function(_, k, v, init)
                store[k] = (store[k] or init or 0) + v
                return store[k]
            end,
        }
    end

    local prev_ngx = _G.ngx
    local http_pol, stream_pol = new_dict(), new_dict()

    _G.ngx = {
        ERR = 0,
        WARN = 1,
        NOTICE = 2,
        log = function() end,
        time = function() return 1700000000 end,
        config = { subsystem = "stream" },
        shared = {
            policy_store = http_pol,
            stream_policy_store = stream_pol,
        },
    }

    local pol_mod = require("policy")
    local put_ok, put_err = pol_mod.put("192.168.0.50", {
        policy_id = "stream-test",
        rules = {
            rule("r1", {sni = "api.example.com", port = 443, scheme = "https"}),
        },
    })
    assert_true(put_ok, "stream policy.put failed: " .. tostring(put_err))
    assert_true(stream_pol:get("192.168.0.50") ~= nil, "stream policy must land in stream_policy_store")
    assert_true(http_pol:get("192.168.0.50") == nil, "stream policy must not touch http policy_store")

    _G.ngx = prev_ngx
end

-- TLS handshake SNI precheck runs in stream before the internal MITM listener
-- signs a leaf certificate. Path and method denies are deferred to HTTP.
local precheck_pol = {
    policy_id = "p-precheck",
    rules = {
        {id = "deny-evil", match = {sni = "evil.example.com"}, action = {allow = false}},
        {id = "deny-path", match = {sni = "api.example.com", path = "/admin/*"}, action = {allow = false}},
        {id = "allow-api", match = {sni = "api.example.com"}, action = {allow = true}},
        {id = "allow-ip", match = {host = "1.2.3.4", port = 8443, scheme = "https"}, action = {allow = true}},
    },
}
local pre_ok, pre_reason = access._precheck_sni_with_policy(precheck_pol, "api.example.com", "9.9.9.9", 443)
assert_true(pre_ok, "allowed SNI should pass precheck: " .. tostring(pre_reason))
pre_ok, pre_reason = access._precheck_sni_with_policy(precheck_pol, "evil.example.com", "9.9.9.9", 443)
assert_false(pre_ok, "denied SNI must fail precheck")
assert_eq(pre_reason, "rule_deny", "denied SNI reason")
pre_ok, pre_reason = access._precheck_sni_with_policy(precheck_pol, "other.example.com", "9.9.9.9", 443)
assert_false(pre_ok, "unmatched SNI must fail precheck")
assert_eq(pre_reason, "no_rule_match", "unmatched SNI reason")
pre_ok, pre_reason = access._precheck_sni_with_policy(precheck_pol, nil, "1.2.3.4", 8443)
assert_false(pre_ok, "no-SNI handshake must fail precheck")
assert_eq(pre_reason, "invalid_sni", "no-SNI reason")

-- Trailing-dot FQDN canonicalization already lives in routing.valid_domain /
-- routing.domain_match. A trailing-dot SNI must not bypass a deny rule.
local routing = require "routing"
assert_true(routing.valid_domain("Example.COM."), "strip single trailing dot")
assert_false(routing.valid_domain("example.com.."), "reject double trailing dots")
assert_false(routing.valid_domain("."), "reject bare dot")
assert_false(routing.valid_domain("bad host.com"), "reject whitespace in host")
assert_true(routing.domain_match("evil.example.com", "evil.example.com."), "exact deny matches trailing dot")
assert_true(routing.domain_match("evil.example.com.", "evil.example.com"), "pattern trailing dot matches bare host")
assert_true(routing.domain_match("*.example.com", "sub.example.com."), "wildcard matches trailing-dot subdomain")
assert_false(routing.domain_match("*.example.com", "example.com."), "wildcard still excludes trailing-dot apex")
assert_false(routing.domain_match("evil.example.com", "evil.example.com.."), "double trailing dot rejected")

pre_ok, pre_reason = access._precheck_sni_with_policy(precheck_pol, "evil.example.com.", "9.9.9.9", 443)
assert_false(pre_ok, "trailing-dot SNI must NOT bypass deny rule")
assert_eq(pre_reason, "rule_deny", "trailing-dot SNI deny reason")
pre_ok, pre_reason = access._precheck_sni_with_policy(precheck_pol, "api.example.com.", "9.9.9.9", 443)
assert_true(pre_ok, "trailing-dot allowed SNI still passes precheck")
pre_ok, pre_reason = access._precheck_sni_with_policy(precheck_pol, "api.example.com..", "9.9.9.9", 443)
assert_false(pre_ok, "double-trailing-dot SNI must fail precheck")
assert_eq(pre_reason, "invalid_sni", "double-trailing-dot SNI reason")

ok, err = validate({rule("double-dot", {host = "api.example.com..", port = 443, scheme = "https"})})
assert_false(ok, "double trailing dot host in policy must be rejected")

-- Path ambiguity guard for policies with match.path rules.
assert_true(access._policy_has_path_rule(precheck_pol), "policy with match.path detected")
assert_false(access._policy_has_path_rule({rules = {{id = "r1", match = {host = "a.com"}, action = {allow = true}}}}),
    "policy without match.path not flagged")
local path_ok, path_err = access._check_raw_request_path("/v1/chat/completions?foo=a;b&next=/../admin")
assert_true(path_ok, "normal path with special chars in query string must pass: " .. tostring(path_err))
path_ok, path_err = access._check_raw_request_path("/v1/items/hello%20world")
assert_true(path_ok, "normal percent-encoded space must pass: " .. tostring(path_err))
for _, bad_case in ipairs({
    {"/public/..;/admin",     "ambiguous_path_semicolon"},
    {"/public/../admin",      "ambiguous_path_dot_segment"},
    {"/public/./admin",       "ambiguous_path_dot_segment"},
    {"/public/..",            "ambiguous_path_dot_segment"},
    {"/public//admin",        "ambiguous_path_duplicate_slash"},
    {"/public\\admin",        "ambiguous_path_backslash"},
    {"/public/%2e%2e/admin",  "ambiguous_path_encoded_dot"},
    {"/public%2fadmin",       "ambiguous_path_encoded_slash"},
    {"/public%5cadmin",       "ambiguous_path_backslash"},
    {"/public%3badmin",       "ambiguous_path_semicolon"},
    {"/public%252fadmin",     "ambiguous_path_double_encoding"},
    {"/public%00admin",       "ambiguous_path_control_char"},
    {"/public%ZZadmin",       "ambiguous_path_bad_encoding"},
}) do
    local ok_p, err_p = access._check_raw_request_path(bad_case[1])
    assert_false(ok_p, "ambiguous path must be rejected: " .. bad_case[1])
    assert_eq(err_p, bad_case[2], "ambiguous path reason for " .. bad_case[1])
end

-- ssl_certificate_by_lua_block must never access ngx.var.* (OpenResty disables
-- ngx.var in ssl_certificate_by_lua* and aborts every TLS handshake with
-- TLSV1_ALERT_INTERNAL_ERROR). Stream performs the SNI policy precheck.
do
    local f = assert(io.open("nginx.conf", "rb"))
    local conf = f:read("*a")
    f:close()
    local ssl_block = conf:match("ssl_certificate_by_lua_block%s*(%b{})")
    assert_true(ssl_block ~= nil, "ssl_certificate_by_lua_block not found in nginx.conf")
    local ssl_code = ssl_block:gsub("%-%-[^\n]*", "")
    assert_false(ssl_code:find("ngx%.var", 1) ~= nil,
        "ssl_certificate_by_lua_block must not access ngx.var.*")
    assert_true(ssl_block:find("cert_signer.serve", 1, true) ~= nil,
        "ssl_certificate_by_lua_block must still mint the leaf certificate")
end

print("port_scheme_test: PASS")
