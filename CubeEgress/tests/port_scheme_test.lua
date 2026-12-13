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

print("port_scheme_test: PASS")
