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
assert_false(ok, "nine tuples unexpectedly valid")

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

-- TLS stream rules (e.g. #2442 IMAPS 993 / SMTPS 465) require explicit port
-- and forbid HTTP-only matchers / credential injection.
ok, err = validate({
    rule("imaps", {sni = "imap.qq.com", port = 993, scheme = "tls"}),
    rule("smtps", {sni = "smtp.qq.com", port = 465, scheme = "tls"}),
})
assert_true(ok, "valid tls stream rules rejected: " .. tostring(err))

ok, err = validate({rule("tls-no-port", {sni = "imap.qq.com", scheme = "tls"})})
assert_false(ok, "tls without explicit port unexpectedly valid")
assert_true(string.find(err, "tls scheme requires explicit port", 1, true) ~= nil)

ok, err = validate({rule("tls-with-host", {host = "imap.qq.com", port = 993, scheme = "tls"})})
assert_false(ok, "tls with host unexpectedly valid")

ok, err = validate({rule("tls-with-path", {sni = "imap.qq.com", port = 993, scheme = "tls", path = "/"})})
assert_false(ok, "tls with path unexpectedly valid")

ok, err = policy.validate_policy({
    policy_id = "sandbox-1",
    rules = {{
        id = "tls-inject",
        match = {sni = "imap.qq.com", port = 993, scheme = "tls"},
        action = {allow = true, inject = {{header = "Authorization", secret = "s"}}},
    }},
})
assert_false(ok, "tls with inject unexpectedly valid")

-- TLS handshake SNI precheck (runs before cert_signer.serve).
local pre_pol = {
    policy_id = "sb-precheck",
    rules = {
        {id = "deny-evil", match = {sni = "evil.example.com"}, action = {allow = false}},
        {id = "deny-path", match = {host = "api.example.com", path = "/admin/*"}, action = {allow = false}},
        {id = "allow-wild", match = {host = "*.example.com"}, action = {allow = true}},
        {id = "allow-ip", match = {host = "93.184.216.34"}, action = {allow = true}},
    },
}
assert_false(access._precheck_sni_with_policy(pre_pol, "evil.example.com", "1.1.1.1", 443),
    "unconditional deny must block at SNI precheck")
assert_true(access._precheck_sni_with_policy(pre_pol, "api.example.com", "1.1.1.1", 443),
    "path-scoped deny must allow handshake so HTTP phase can evaluate path")
assert_true(access._precheck_sni_with_policy(pre_pol, "foo.example.com", "1.1.1.1", 443),
    "wildcard allow must pass SNI precheck")
assert_false(access._precheck_sni_with_policy(pre_pol, "random.attacker.net", "1.1.1.1", 443),
    "unmatched SNI must be rejected before leaf cert signing")
assert_false(access._precheck_sni_with_policy(pre_pol, "foo.example.com", "1.1.1.1", 8443),
    "wrong port must fail SNI precheck")
assert_true(access._precheck_sni_with_policy(pre_pol, nil, "93.184.216.34", 443),
    "explicit IP-literal rule without SNI should pass precheck")
assert_false(access._precheck_sni_with_policy(pre_pol, nil, "8.8.8.8", 443),
    "unmatched no-SNI IP must fail precheck")

-- Stream TLS matcher & upstream_resolver global egress policy guard.
local stream = require "stream_phase"
local resolver = require "upstream_resolver"
local stream_pol = {
    policy_id = "sb-stream",
    rules = {
        {id = "deny-bad", match = {sni = "bad.qq.com", port = 993, scheme = "tls"}, action = {allow = false}},
        {id = "allow-qq", match = {sni = "*.qq.com", port = 993, scheme = "tls"}, action = {allow = true}},
        {id = "allow-https", match = {sni = "web.qq.com", port = 443, scheme = "https"}, action = {allow = true}},
    },
}
assert_true(stream._match_policy(stream_pol, "imap.qq.com", 993), "wildcard tls rule should allow imap.qq.com:993")
assert_false(stream._match_policy(stream_pol, "bad.qq.com", 993), "explicit tls deny should block bad.qq.com:993")
assert_false(stream._match_policy(stream_pol, "web.qq.com", 443), "https rule must not match stream tls")
assert_false(stream._match_policy(stream_pol, "", 993), "missing SNI must be denied on stream tls")

-- 1) Before any sync, upstream_resolver uses fail-closed RFC 6890 defaults
--    (including 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8).
resolver._reset_cache()
local rip, rerr, rstatus = resolver.resolve_and_check("imap.qq.com", "5.6.7.8", 993, function(d)
    assert_true(d == "imap.qq.com")
    return {"10.0.0.5", "169.254.169.254", "198.51.100.9", "14.18.175.202"}, nil
end)
assert_true(rip == "14.18.175.202", "resolver should skip RFC6890 IPs and return public IP, got " .. tostring(rip))

rip, rerr, rstatus = resolver.resolve_and_check("evil-rebind.com", "5.6.7.8", 443, function()
    return {"127.0.0.1", "10.20.30.40", "169.254.169.254"}, nil
end)
assert_false(rip, "all-denied RFC6890 resolved IPs must fail closed")
assert_true(rstatus == 403 and rerr == "upstream_ip_denied")

-- 2) Synced global_egress: global_allow_out exempts global_deny_out (CIDR & port-scoped TCP).
ok, err = resolver.set_global_egress({
    allow_out = {"10.1.0.0/24", "10.2.0.5:443:tcp", "10.2.0.5:53:udp", "10.2.0.9:icmp"},
    deny_out  = {"10.0.0.0/8", "127.0.0.0/8", "198.51.100.0/24"},
})
assert_true(ok, "valid global_egress rejected: " .. tostring(err))

-- CIDR exemption allows any port in 10.1.0.0/24.
rip, rerr = resolver.resolve_and_check("vpc-api.internal", "1.1.1.1", 8443, function()
    return {"10.1.0.12"}, nil
end)
assert_true(rip == "10.1.0.12", "global_allow_out CIDR must exempt global_deny_out")

-- Port-scoped TCP exemption allows ONLY 10.2.0.5:443, not 8443, and UDP exemption does not exempt TCP.
rip, rerr = resolver.resolve_and_check("svc.internal", "1.1.1.1", 443, function()
    return {"10.2.0.5"}, nil
end)
assert_true(rip == "10.2.0.5", "port-scoped TCP global_allow_out must exempt matching port")

rip, rerr, rstatus = resolver.resolve_and_check("svc.internal", "1.1.1.1", 8443, function()
    return {"10.2.0.5"}, nil
end)
assert_false(rip, "port-scoped TCP global_allow_out must NOT exempt other ports")
assert_true(rstatus == 403)

rip, rerr, rstatus = resolver.resolve_and_check("dns.internal", "1.1.1.1", 53, function()
    return {"10.2.0.5"}, nil
end)
assert_false(rip, "UDP-only global_allow_out must NOT exempt TCP upstream")
assert_true(rstatus == 403)

-- Non-exempted 10.3.0.1 remains denied.
rip, rerr, rstatus = resolver.resolve_and_check("blocked.internal", "1.1.1.1", 443, function()
    return {"10.3.0.1"}, nil
end)
assert_false(rip, "non-exempted global_deny_out IP must be denied")
assert_true(rstatus == 403)

-- 3) Disabled global egress (empty allow_out + empty deny_out) allows private IPs cleanly.
ok, err = resolver.set_global_egress({allow_out = {}, deny_out = {}})
assert_true(ok, "empty global_egress rejected: " .. tostring(err))
rip, rerr = resolver.resolve_and_check("lab.internal", "1.1.1.1", 443, function()
    return {"10.9.9.9"}, nil
end)
assert_true(rip == "10.9.9.9", "disabled global_egress must allow private upstream")

-- 4) Validation rejects 0.0.0.0/0 in allow_out and malformed deny_out CIDRs.
ok = resolver.set_global_egress({allow_out = {"0.0.0.0/0"}, deny_out = {}})
assert_false(ok, "0.0.0.0/0 in global_allow_out must be rejected")
ok = resolver.set_global_egress({allow_out = {}, deny_out = {"not-a-cidr"}})
assert_false(ok, "malformed global_deny_out must be rejected")

resolver._reset_cache()

rip, rerr, rstatus = resolver.resolve_and_check("nxdomain.invalid", "5.6.7.8", 443, function()
    return nil, "dns_errcode:3"
end)
assert_false(rip, "DNS failure must not fall back to $server_addr")
assert_true(rstatus == 502)

-- Multi-A DNS response: denied IPs are filtered out, and allowed IPs are
-- selected in round-robin order across calls instead of pinning to ips[1].
resolver._reset_cache()
local multi_lookup = function()
    return {"10.0.0.1", "93.184.216.34", "169.254.169.254", "93.184.216.35", "93.184.216.36"}, nil
end
local pick1 = resolver.resolve_and_check("rr.example.com", "1.1.1.1", 443, multi_lookup)
local pick2 = resolver.resolve_and_check("rr.example.com", "1.1.1.1", 443, multi_lookup)
local pick3 = resolver.resolve_and_check("rr.example.com", "1.1.1.1", 443, multi_lookup)
local pick4 = resolver.resolve_and_check("rr.example.com", "1.1.1.1", 443, multi_lookup)
assert_true(pick1 == "93.184.216.34", "expected 1st allowed IP, got " .. tostring(pick1))
assert_true(pick2 == "93.184.216.35", "expected 2nd allowed IP, got " .. tostring(pick2))
assert_true(pick3 == "93.184.216.36", "expected 3rd allowed IP, got " .. tostring(pick3))
assert_true(pick4 == "93.184.216.34", "expected wrap-around to 1st allowed IP, got " .. tostring(pick4))

-- normalize_identity: bare IP and /32 spelling aggregate under one identity,
-- so a per-(host,port) scheme conflict across the two spellings is caught
-- (Go l7GroupKey groups both via parseCIDR).
ok, err = validate({
    rule("ip-bare", {host = "1.2.3.4", port = 8443, scheme = "https"}),
    rule("ip-cidr32", {host = "1.2.3.4/32", port = 8443, scheme = "http"}),
})
assert_false(ok, "bare-IP vs /32 scheme conflict unexpectedly valid")
assert_true(string.find(err, "conflicts", 1, true) ~= nil)

-- Same tuple under both spellings is a no-op duplicate, not a conflict.
ok, err = validate({
    rule("ip-bare", {host = "1.2.3.4", port = 8443, scheme = "https"}),
    rule("ip-cidr32", {host = "1.2.3.4/32", port = 8443, scheme = "https"}),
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

-- Catch-all "*" matches any non-empty host or SNI, including an IP literal,
-- and does not match an empty identity. "*.example.com" still skips the apex.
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

-- Trailing-dot FQDN normalization prevents bypassing deny rules with a trailing
-- dot ("evil.com." / "sub.evil.com.") across HTTP, HTTPS precheck, and Stream TLS.
assert_true(access._domain_match("evil.com", "evil.com."), "trailing dot must match exact deny pattern")
assert_true(access._domain_match("evil.com.", "evil.com"), "pattern trailing dot must match bare value")
assert_true(access._domain_match("*.evil.com", "sub.evil.com."), "trailing dot must match wildcard deny pattern")
assert_false(access._domain_match("*.evil.com", "evil.com."), "trailing dot on apex must still not match *.evil.com")
assert_false(access._domain_match("*", "evil.com.."), "multiple trailing dots must not match catch-all *")
assert_false(access._domain_match("evil.com", "evil.com.."), "multiple trailing dots must be rejected")

local trailing_dot_https_pol = {
    policy_id = "td-https",
    rules = {
        { id = "deny-evil", match = { host = "evil.com" }, action = { allow = false } },
        { id = "deny-wild", match = { host = "*.blocked.example" }, action = { allow = false } },
        { id = "allow-all", match = { host = "*" }, action = { allow = true } },
    },
}
local td_ok, td_reason = access._precheck_sni_with_policy(trailing_dot_https_pol, "evil.com.", "1.2.3.4", 443)
assert_false(td_ok, "HTTPS precheck must deny trailing-dot evil.com.")
assert_true(td_reason == "rule_deny", "expected rule_deny for evil.com., got " .. tostring(td_reason))

td_ok, td_reason = access._precheck_sni_with_policy(trailing_dot_https_pol, "SUB.BLOCKED.EXAMPLE.", "1.2.3.4", 443)
assert_false(td_ok, "HTTPS precheck must deny trailing-dot subdomain")
assert_true(td_reason == "rule_deny", "expected rule_deny for subdomain, got " .. tostring(td_reason))

td_ok, td_reason = access._precheck_sni_with_policy(trailing_dot_https_pol, "evil.com..", "1.2.3.4", 443)
assert_false(td_ok, "HTTPS precheck must reject double trailing dot")
assert_true(td_reason == "invalid_sni", "expected invalid_sni for evil.com.., got " .. tostring(td_reason))

td_ok = access._precheck_sni_with_policy(trailing_dot_https_pol, "good.example.", "1.2.3.4", 443)
assert_true(td_ok, "HTTPS precheck should allow non-denied FQDN with single trailing dot")

-- Stream TLS trailing-dot deny bypass regression.
local trailing_dot_stream_pol = {
    policy_id = "td-stream",
    rules = {
        { id = "deny-evil", match = { sni = "evil.com", port = 993, scheme = "tls" }, action = { allow = false } },
        { id = "deny-wild", match = { sni = "*.blocked.example", port = 993, scheme = "tls" }, action = { allow = false } },
        { id = "allow-all", match = { sni = "*", port = 993, scheme = "tls" }, action = { allow = true } },
    },
}
local st_ok, st_reason = stream._match_policy(trailing_dot_stream_pol, "evil.com.", 993)
assert_false(st_ok, "stream TLS must deny trailing-dot evil.com.")
assert_true(st_reason == "rule_deny", "expected rule_deny on stream TLS, got " .. tostring(st_reason))

st_ok, st_reason = stream._match_policy(trailing_dot_stream_pol, "mail.blocked.example.", 993)
assert_false(st_ok, "stream TLS must deny trailing-dot wildcard match")
assert_true(st_reason == "rule_deny")

st_ok, st_reason = stream._match_policy(trailing_dot_stream_pol, "evil.com..", 993)
assert_false(st_ok, "stream TLS must reject double trailing dot")
assert_true(st_reason == "invalid_sni", "expected invalid_sni on stream TLS, got " .. tostring(st_reason))

st_ok = stream._match_policy(trailing_dot_stream_pol, "imap.qq.com.", 993)
assert_true(st_ok, "stream TLS should allow non-denied FQDN with single trailing dot")

-- upstream_resolver and policy validation also reject double trailing dots.
local dbl_ip, dbl_err, dbl_status = resolver.resolve_and_check("evil.com..", "1.2.3.4", 443, function()
    return {"93.184.216.34"}, nil
end)
assert_false(dbl_ip, "resolve_and_check must reject double trailing dot")
assert_true(dbl_status == 403 and dbl_err == "invalid_upstream_host")

ok = validate({rule("double-dot", {host = "evil.com..", port = 443, scheme = "https"})})
assert_false(ok, "policy validation must reject double trailing dot")

-- Path ambiguity guard for policies with match.path rules.
assert_false(access._policy_has_path_rule({ rules = {{ match = { host = "a.com" } }} }))
assert_true(access._policy_has_path_rule({ rules = {{ match = { host = "a.com", path = "/v1/*" } }} }))

local p_ok, p_err = access._check_raw_request_path("/")
assert_true(p_ok, "root path must pass: " .. tostring(p_err))
p_ok, p_err = access._check_raw_request_path("/repos/org/repo?redirect=https%3A%2F%2Fa.b%2Fc;d=1&x=..")
assert_true(p_ok, "clean path with complex query string must pass: " .. tostring(p_err))
p_ok, p_err = access._check_raw_request_path("/v1/users/alice%20smith")
assert_true(p_ok, "clean path with space encoding must pass: " .. tostring(p_err))

local bad_paths = {
    { "/public/..;/admin",     "ambiguous_path_semicolon" },
    { "/admin;v=1",            "ambiguous_path_semicolon" },
    { "/admin%3bv=1",          "ambiguous_path_semicolon" },
    { "/public\\..\\admin",    "ambiguous_path_backslash" },
    { "/public%5cadmin",       "ambiguous_path_backslash" },
    { "/public%2fadmin",       "ambiguous_path_encoded_slash" },
    { "/public%2Fadmin",       "ambiguous_path_encoded_slash" },
    { "/public/%2e%2e/admin",  "ambiguous_path_encoded_dot" },
    { "/public/%252fadmin",    "ambiguous_path_double_encoding" },
    { "/public/../admin",      "ambiguous_path_dot_segment" },
    { "/public/./admin",       "ambiguous_path_dot_segment" },
    { "/public/..",            "ambiguous_path_dot_segment" },
    { "//admin",               "ambiguous_path_duplicate_slash" },
    { "/admin%00.jpg",         "ambiguous_path_control_char" },
    { "/admin%ZZ",             "ambiguous_path_bad_encoding" },
}
for _, tc in ipairs(bad_paths) do
    local ok_p, err_p = access._check_raw_request_path(tc[1])
    assert_false(ok_p, "ambiguous path must be rejected: " .. tc[1])
    assert_true(err_p == tc[2], "path " .. tc[1] .. " got " .. tostring(err_p) .. ", want " .. tc[2])
end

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
    assert_true(seen["meta_store"], "http meta_store missing in nginx.conf")
    assert_true(seen["dns_cache"], "http dns_cache missing in nginx.conf")
    assert_true(seen["stream_policy_store"], "stream_policy_store missing in nginx.conf")
    assert_true(seen["stream_meta_store"], "stream_meta_store missing in nginx.conf")
    assert_true(seen["stream_dns_cache"], "stream_dns_cache missing in nginx.conf")
end

-- ssl_certificate_by_lua_block must never access ngx.var.* (OpenResty disables
-- ngx.var in ssl_certificate_by_lua* and aborts every TLS handshake with
-- TLSV1_ALERT_INTERNAL_ERROR).
do
    local f = io.open("./nginx.conf", "r")
    assert_true(f ~= nil, "failed to open ./nginx.conf")
    local content = f:read("*a")
    f:close()
    local ssl_block = string.match(content, "ssl_certificate_by_lua_block%s*(%b{})")
    assert_true(ssl_block ~= nil, "ssl_certificate_by_lua_block missing in nginx.conf")
    assert_false(string.find(ssl_block, "ngx%.var", 1),
        "ssl_certificate_by_lua_block must not reference ngx.var.* (use ngx.ssl APIs)")
    assert_true(string.find(ssl_block, "raw_client_addr", 1, true) ~= nil,
        "ssl_certificate_by_lua_block should obtain sandbox_ip via ssl.raw_client_addr()")
    assert_true(string.find(ssl_block, "server_port", 1, true) ~= nil,
        "ssl_certificate_by_lua_block should obtain dst_port via ssl.server_port()")
end

-- Stream subsystem must route policy/meta/global_egress to stream_* shared dicts.
do
    local function new_dict()
        local store = {}
        return {
            get = function(_, k) return store[k] end,
            set = function(_, k, v) store[k] = v; return true end,
            add = function(_, k, v)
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
    local http_meta, stream_meta = new_dict(), new_dict()
    local http_dns, stream_dns = new_dict(), new_dict()

    _G.ngx = {
        ERR = 0,
        WARN = 1,
        NOTICE = 2,
        log = function() end,
        time = function() return 1700000000 end,
        config = { subsystem = "stream" },
        shared = {
            policy_store = http_pol,
            meta_store = http_meta,
            dns_cache = http_dns,
            stream_policy_store = stream_pol,
            stream_meta_store = stream_meta,
            stream_dns_cache = stream_dns,
        },
    }

    local pol_mod = require("policy")
    local put_ok, put_err = pol_mod.put("192.168.0.50", {
        policy_id = "stream-test",
        rules = {
            { id = "r1", match = { sni = "imap.qq.com", port = 993, scheme = "tls" }, action = { allow = true } },
        },
    })
    assert_true(put_ok, "stream policy.put failed: " .. tostring(put_err))
    assert_true(stream_pol:get("192.168.0.50") ~= nil, "stream policy must land in stream_policy_store")
    assert_true(http_pol:get("192.168.0.50") == nil, "stream policy must not touch http policy_store")

    local g_ok, g_err = resolver.set_global_egress({ allow_out = {"10.0.0.5:993:tcp"}, deny_out = {"10.0.0.0/8"} })
    assert_true(g_ok, "stream set_global_egress failed: " .. tostring(g_err))
    assert_true(stream_meta:get("global_egress_policy") ~= nil, "stream global_egress must land in stream_meta_store")
    assert_true(http_meta:get("global_egress_policy") == nil, "stream global_egress must not touch http meta_store")

    _G.ngx = prev_ngx
    resolver._reset_cache()
end

-- ============================================================================
-- /admin/v1/health must return 503 when http or stream bootstrap is not ready
-- ============================================================================
do
    local admin = require("admin")
    local v = { version = "1.0", commit = "abc", build_time = "now" }

    -- Both ready -> 200 ok
    local code, body = admin._compute_health_payload("ready", "ready", 3, v)
    assert_eq(code, 200, "ready/ready must return 200")
    assert_eq(body.status, "ok", "ready/ready status must be ok")

    -- Dev mode skipped -> 200 ok
    code, body = admin._compute_health_payload("skipped", "skipped", 0, v)
    assert_eq(code, 200, "skipped/skipped must return 200")
    assert_eq(body.status, "ok", "skipped/skipped status must be ok")

    -- Stream disabled (nil) with http ready -> 200 ok
    code, body = admin._compute_health_payload("ready", nil, 1, v)
    assert_eq(code, 200, "ready/nil must return 200")

    -- HTTP pending / failed / unknown -> 503 not_ready
    for _, st in ipairs({ "pending", "failed", "unknown" }) do
        code, body = admin._compute_health_payload(st, "ready", 0, v)
        assert_eq(code, 503, "http=" .. st .. " must return 503")
        assert_eq(body.status, "not_ready", "http=" .. st .. " status must be not_ready")
        assert_eq(body.bootstrap_status, st, "bootstrap_status preserved")
    end

    -- HTTP ready, stream unhealthy -> 503 not_ready
    for _, sst in ipairs({ "pending", "failed", "unknown", "unreachable" }) do
        code, body = admin._compute_health_payload("ready", sst, 1, v)
        assert_eq(code, 503, "stream=" .. sst .. " must return 503")
        assert_eq(body.status, "not_ready", "stream=" .. sst .. " status must be not_ready")
        assert_eq(body.stream_bootstrap_status, sst, "stream_bootstrap_status preserved")
    end
end

-- ============================================================================
-- bootstrap failure must NOT call os.exit, must mark failed, and schedule retry
-- ============================================================================
do
    local bootstrap_src = assert(io.open("lua/bootstrap.lua", "rb")):read("*a")
    local bootstrap_code = bootstrap_src:gsub("%-%-[^\n]*", "")
    assert_true(not bootstrap_code:find("os%.exit", 1),
        "bootstrap.lua must not call os.exit (causes worker-0 respawn loop without failing /admin/v1/health)")

    local function new_dict()
        local data = {}
        return {
            get = function(_, k) return data[k] end,
            set = function(_, k, v) data[k] = v; return true end,
            delete = function(_, k) data[k] = nil end,
        }
    end

    local prev_ngx = _G.ngx
    local prev_http = package.loaded["resty.http"]
    local meta = new_dict()
    local pol  = new_dict()
    local timers = {}
    local sleeps = 0

    _G.ngx = {
        EMERG = 0, ERR = 1, WARN = 2, NOTICE = 3,
        log = function() end,
        sleep = function() sleeps = sleeps + 1 end,
        time = function() return 1700000000 end,
        config = { subsystem = "http" },
        shared = { policy_store = pol, meta_store = meta },
        timer = {
            at = function(delay, fn)
                timers[#timers + 1] = { delay = delay, fn = fn }
                return true
            end,
        },
    }

    -- Stub resty.http to fail initially, then succeed on the scheduled retry.
    local fail_mode = true
    package.loaded["resty.http"] = {
        new = function()
            return {
                set_timeouts = function() end,
                request_uri = function()
                    if fail_mode then
                        return nil, "connection refused"
                    end
                    return {
                        status = 200,
                        body = '{"policies":{}}',
                    }
                end,
            }
        end,
    }

    local bs = require("bootstrap")
    local ok, err = bs._fetch_and_load("http://127.0.0.1:9999/dump")
    assert_true(not ok, "fetch should fail when upstream refuses")
    assert_true(err ~= nil, "fetch failure should return error")
    assert_eq(meta:get("bootstrap_status"), "failed", "bootstrap_status must be failed")
    assert_eq(#timers, 1, "failed bootstrap must schedule background retry timer")
    assert_true(timers[1].delay >= 1, "retry timer delay must be positive")
    assert_true(sleeps >= 1, "bootstrap must sleep between backoff attempts")

    -- Simulate Cubelet coming up before the retry timer fires.
    fail_mode = false
    timers[1].fn(false)
    assert_eq(meta:get("bootstrap_status"), "ready", "retry timer must recover bootstrap_status to ready")

    -- Structural error (non-object dump) also fails closed without crashing worker.
    local aok, aerr = bs._apply("not-a-table")
    assert_true(not aok, "non-object dump must fail closed")
    assert_true(aerr ~= nil, "non-object dump must return error")
    assert_eq(meta:get("bootstrap_status"), "failed", "non-object dump must set status=failed")

    package.loaded["resty.http"] = prev_http
    _G.ngx = prev_ngx
end

print("port_scheme_test: PASS")
