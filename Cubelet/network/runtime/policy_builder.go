// Copyright (c) 2024 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package runtime

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/tencentcloud/CubeSandbox/CubeNet/cubevs"
	"github.com/tencentcloud/CubeSandbox/Cubelet/network/runtime/cubeegress"
	"github.com/tencentcloud/CubeSandbox/pkgs/globalegress"
)

const maxL7SteerPortsPerSandbox = 8

// cloneCubeNetworkConfig deep-copies the request policy before it is stored in
// managedState.
func cloneCubeNetworkConfig(in *CubeNetworkConfig) *CubeNetworkConfig {
	if in == nil {
		return nil
	}
	out := &CubeNetworkConfig{
		AllowOut: append([]string(nil), in.AllowOut...),
		DenyOut:  append([]string(nil), in.DenyOut...),
		Rules:    cloneEgressRules(in.Rules),
	}
	if in.AllowInternetAccess != nil {
		v := *in.AllowInternetAccess
		out.AllowInternetAccess = &v
	}
	return out
}

func cloneEgressRules(in []*EgressRule) []*EgressRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]*EgressRule, 0, len(in))
	for _, r := range in {
		if r == nil {
			continue
		}
		cp := &EgressRule{Name: r.Name}
		if r.Match != nil {
			match := *r.Match
			match.Method = append([]string(nil), r.Match.Method...)
			match.SNI = cloneStringPtr(r.Match.SNI)
			match.Host = cloneStringPtr(r.Match.Host)
			match.Path = cloneStringPtr(r.Match.Path)
			match.Scheme = cloneStringPtr(r.Match.Scheme)
			match.Port = cloneIntPtr(r.Match.Port)
			cp.Match = &match
		}
		if r.Action != nil {
			action := &EgressRuleAction{Allow: r.Action.Allow}
			if r.Action.Audit != nil {
				audit := *r.Action.Audit
				action.Audit = &audit
			}
			if len(r.Action.Inject) > 0 {
				action.Inject = make([]*EgressRuleInject, 0, len(r.Action.Inject))
				for _, inj := range r.Action.Inject {
					if inj == nil {
						continue
					}
					injCopy := *inj
					if inj.Format != nil {
						format := *inj.Format
						injCopy.Format = &format
					}
					action.Inject = append(action.Inject, &injCopy)
				}
			}
			cp.Action = action
		}
		out = append(out, cp)
	}
	return out
}

func cloneStringPtr(value *string) *string {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func cloneIntPtr(value *int) *int {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func formatCubeNetworkConfig(in *CubeNetworkConfig) string {
	if in == nil {
		return "allow_internet_access=default(true) allow_out=[] deny_out=[] rules=0"
	}
	allowInternetAccess := "default(true)"
	if in.AllowInternetAccess != nil {
		allowInternetAccess = fmt.Sprintf("%t", *in.AllowInternetAccess)
	}
	return fmt.Sprintf("allow_internet_access=%s allow_out=%v deny_out=%v rules=%d", allowInternetAccess, in.AllowOut, in.DenyOut, len(in.Rules))
}

// withDNSResolverAllowOut folds the sandbox's resolver CIDRs back into cfg
// whenever domain allow_out entries or L7 rules require DNS resolution inside
// the sandbox before TCP connect.
func withDNSResolverAllowOut(cfg *CubeNetworkConfig, resolverCIDRs []string) *CubeNetworkConfig {
	if cfg == nil || len(resolverCIDRs) == 0 || !needsDNSResolution(cfg) {
		return cfg
	}
	for _, target := range ResolverAllowOutTargets(resolverCIDRs) {
		if !slices.Contains(cfg.AllowOut, target) {
			cfg.AllowOut = append(cfg.AllowOut, target)
		}
	}
	return cfg
}

// ResolverAllowOutTargets turns the sandbox's resolver CIDRs into the
// allow_out entries that keep them reachable: UDP and TCP port 53 only.
func ResolverAllowOutTargets(resolverCIDRs []string) []string {
	out := make([]string, 0, 2*len(resolverCIDRs))
	for _, cidr := range resolverCIDRs {
		addr := strings.TrimSuffix(strings.TrimSpace(cidr), "/32")
		ip := net.ParseIP(addr)
		if ip == nil || ip.To4() == nil {
			out = append(out, cidr)
			continue
		}
		out = append(out, ip.To4().String()+":53:udp", ip.To4().String()+":53:tcp")
	}
	return out
}

func isCatchAllToken(raw string) bool {
	return strings.TrimSuffix(strings.TrimSpace(raw), ".") == "*"
}

// needsDNSResolution reports whether any allow_out target or L7 rule requires
// DNS resolution inside the sandbox (so resolver :53:udp/tcp must stay open).
func needsDNSResolution(cfg *CubeNetworkConfig) bool {
	if cfg == nil {
		return false
	}
	if slices.ContainsFunc(cfg.AllowOut, cubevs.IsAllowOutDomainTarget) {
		return true
	}
	for _, r := range cfg.Rules {
		if r == nil || r.Match == nil {
			continue
		}
		if matchIsCatchAll(r.Match) {
			return true
		}
	}
	targets, err := extractL7AllowOutTargetsFromRules(cfg.Rules)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(targets, func(t cubevs.L7Target) bool {
		return cubevs.IsAllowOutDomainTarget(t.Host)
	})
}

// domainsIntersect reports whether two normalized domain patterns (exact,
// "*.base", or "*") can match a common hostname.
func domainsIntersect(rawA, rawB string) bool {
	a := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawA), "."))
	b := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawB), "."))
	if a == "" || b == "" {
		return false
	}
	if a == "*" || b == "*" {
		return true
	}
	wildA := strings.HasPrefix(a, "*.")
	wildB := strings.HasPrefix(b, "*.")
	switch {
	case !wildA && !wildB:
		return a == b
	case wildA && !wildB:
		baseA := a[2:]
		return strings.HasSuffix(b, "."+baseA) && len(b) > len(baseA)+1
	case !wildA && wildB:
		baseB := b[2:]
		return strings.HasSuffix(a, "."+baseB) && len(a) > len(baseB)+1
	default:
		baseA := a[2:]
		baseB := b[2:]
		return baseA == baseB ||
			strings.HasSuffix(baseA, "."+baseB) ||
			strings.HasSuffix(baseB, "."+baseA)
	}
}

type allowOutDomainSpec struct {
	raw    string
	domain string
	port   uint16
	scheme uint8
}

func splitAllowOutDomainsAndIPs(allowOut []string) (ipTargets []string, domains []allowOutDomainSpec, err error) {
	for _, raw := range allowOut {
		dom, port, scheme, isDom, perr := cubevs.ParseAllowOutDomainTarget(raw)
		if perr != nil {
			return nil, nil, perr
		}
		if isDom {
			domains = append(domains, allowOutDomainSpec{
				raw:    raw,
				domain: dom,
				port:   port,
				scheme: scheme,
			})
		} else {
			ipTargets = append(ipTargets, raw)
		}
	}
	return ipTargets, domains, nil
}

func ruleEffectivePorts(match *EgressRuleMatch) ([]cubevs.L7Port, error) {
	port, scheme, err := extractL7PortScheme(match)
	if err != nil {
		return nil, err
	}
	if port == 0 && scheme == cubevs.L7SchemeNone {
		return []cubevs.L7Port{
			{Port: 80, Scheme: cubevs.L7SchemeHTTP},
			{Port: 443, Scheme: cubevs.L7SchemeHTTPS},
		}, nil
	}
	return []cubevs.L7Port{{Port: port, Scheme: scheme}}, nil
}

func ruleMatchDomains(match *EgressRuleMatch) []string {
	if match == nil {
		return nil
	}
	var out []string
	if match.SNI != nil {
		s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(*match.SNI), "."))
		if s != "" {
			out = append(out, s)
		}
	}
	if match.Host != nil {
		h := strings.TrimSpace(*match.Host)
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if h != "" && net.ParseIP(h) == nil {
			out = append(out, h)
		}
	}
	return out
}

// checkAllowOutRuleOverlap enforces Option A: an allow_out domain entry and a
// network.rules entry must not overlap on the same port with intersecting
// domain sets (exact, *.base, or *).
func checkAllowOutRuleOverlap(domains []allowOutDomainSpec, rules []*EgressRule) error {
	if len(domains) == 0 || len(rules) == 0 {
		return nil
	}
	for _, d := range domains {
		var dPorts []uint16
		if d.port == 0 {
			dPorts = []uint16{80, 443}
		} else {
			dPorts = []uint16{d.port}
		}
		for i, r := range rules {
			if r == nil || r.Match == nil {
				continue
			}
			rPorts, err := ruleEffectivePorts(r.Match)
			if err != nil {
				return fmt.Errorf("network.rules[%d] %q: %w", i, r.Name, err)
			}
			rDomains := ruleMatchDomains(r.Match)
			// A rule with neither SNI nor Host (e.g. path-only match) matches any domain.
			if len(rDomains) == 0 {
				rDomains = []string{"*"}
			}
			for _, dp := range dPorts {
				for _, rp := range rPorts {
					if dp != rp.Port {
						continue
					}
					for _, rd := range rDomains {
						if domainsIntersect(d.domain, rd) {
							return fmt.Errorf(
								"allow_out domain %q overlaps with network.rules[%d] %q (%q) on port %d; configure all rules for this domain and port in network.rules",
								d.raw, i, r.Name, rd, dp,
							)
						}
					}
				}
			}
		}
	}
	return nil
}

// validateRuleSchemeConstraints enforces scheme-specific constraints on rules
// (e.g. scheme == "tls" forbids host, method, path, and action.inject).
func validateRuleSchemeConstraints(i int, r *EgressRule) error {
	if r == nil || r.Match == nil {
		return nil
	}
	_, scheme, err := extractL7PortScheme(r.Match)
	if err != nil {
		return fmt.Errorf("network.rules[%d] %q: %w", i, r.Name, err)
	}
	if scheme == cubevs.L7SchemeTLS {
		if r.Match.Host != nil {
			return fmt.Errorf("network.rules[%d] %q: scheme tls does not support match.host", i, r.Name)
		}
		if len(r.Match.Method) > 0 {
			return fmt.Errorf("network.rules[%d] %q: scheme tls does not support match.method", i, r.Name)
		}
		if r.Match.Path != nil {
			return fmt.Errorf("network.rules[%d] %q: scheme tls does not support match.path", i, r.Name)
		}
		if r.Action != nil && len(r.Action.Inject) > 0 {
			return fmt.Errorf("network.rules[%d] %q: scheme tls does not support action.inject", i, r.Name)
		}
	}
	return nil
}

// extractL7SteerPorts computes the deduplicated per-sandbox static L7 steering
// table from allow_out domains and network.rules, enforcing single scheme per
// port and at most maxL7SteerPortsPerSandbox (8) ports.
func extractL7SteerPorts(domains []allowOutDomainSpec, rules []*EgressRule) ([]cubevs.L7Port, error) {
	byPort := map[uint16]uint8{}
	add := func(src string, port uint16, scheme uint8) error {
		if existing, ok := byPort[port]; ok {
			if existing != scheme {
				return fmt.Errorf("%s: conflicting L7 scheme on port %d (%s vs %s)",
					src, port, l7SchemeName(existing), l7SchemeName(scheme))
			}
			return nil
		}
		byPort[port] = scheme
		return nil
	}

	for _, d := range domains {
		if d.port == 0 {
			if err := add(fmt.Sprintf("allow_out %q", d.raw), 80, cubevs.L7SchemeHTTP); err != nil {
				return nil, err
			}
			if err := add(fmt.Sprintf("allow_out %q", d.raw), 443, cubevs.L7SchemeHTTPS); err != nil {
				return nil, err
			}
		} else {
			if err := add(fmt.Sprintf("allow_out %q", d.raw), d.port, d.scheme); err != nil {
				return nil, err
			}
		}
	}

	for i, r := range rules {
		if r == nil || r.Match == nil {
			continue
		}
		if err := validateRuleSchemeConstraints(i, r); err != nil {
			return nil, err
		}
		ports, err := ruleEffectivePorts(r.Match)
		if err != nil {
			return nil, fmt.Errorf("network.rules[%d] %q: %w", i, r.Name, err)
		}
		// Only rules that match a domain (or catch-all / hostless rules) need
		// wildcard per-sandbox port steering; IP-only rules steer via allow_out_v3
		// AND we still keep port-scheme consistency across the sandbox.
		for _, p := range ports {
			if err := add(fmt.Sprintf("network.rules[%d] %q", i, r.Name), p.Port, p.Scheme); err != nil {
				return nil, err
			}
		}
	}

	if len(byPort) == 0 {
		return nil, nil
	}
	if len(byPort) > maxL7SteerPortsPerSandbox {
		return nil, fmt.Errorf("policy steers %d L7 ports, exceeding maximum %d per sandbox",
			len(byPort), maxL7SteerPortsPerSandbox)
	}
	keys := make([]uint16, 0, len(byPort))
	for port := range byPort {
		keys = append(keys, port)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := make([]cubevs.L7Port, 0, len(keys))
	for _, port := range keys {
		out = append(out, cubevs.L7Port{Port: port, Scheme: byPort[port]})
	}
	return out, nil
}

func l7SchemeName(scheme uint8) string {
	switch scheme {
	case cubevs.L7SchemeHTTP:
		return "http"
	case cubevs.L7SchemeHTTPS:
		return "https"
	case cubevs.L7SchemeTLS:
		return "tls"
	default:
		return fmt.Sprintf("unknown(%d)", scheme)
	}
}

func cubeVSTapRegistration(cfg *CubeNetworkConfig) (cubevs.MVMOptions, error) {
	if cfg == nil {
		allowInternetAccess := true
		return cubevs.MVMOptions{AllowInternetAccess: &allowInternetAccess}, nil
	}
	opts := cubevs.MVMOptions{}
	if cfg.AllowInternetAccess != nil {
		v := *cfg.AllowInternetAccess
		opts.AllowInternetAccess = &v
	} else {
		allowInternetAccess := true
		opts.AllowInternetAccess = &allowInternetAccess
	}

	ipAllowOut, allowDomains, err := splitAllowOutDomainsAndIPs(cfg.AllowOut)
	if err != nil {
		return cubevs.MVMOptions{}, err
	}
	if err := checkAllowOutRuleOverlap(allowDomains, cfg.Rules); err != nil {
		return cubevs.MVMOptions{}, err
	}
	if len(ipAllowOut) > 0 {
		opts.AllowOut = &ipAllowOut
	}

	l7AllowOut, err := extractL7AllowOutTargetsFromRules(cfg.Rules)
	if err != nil {
		return cubevs.MVMOptions{}, err
	}
	if len(l7AllowOut) > 0 {
		opts.L7AllowOut = &l7AllowOut
	}

	steerPorts, err := extractL7SteerPorts(allowDomains, cfg.Rules)
	if err != nil {
		return cubevs.MVMOptions{}, err
	}
	if len(steerPorts) > 0 {
		opts.L7SteerPorts = &steerPorts
	}

	if len(cfg.DenyOut) > 0 {
		denyOut := append([]string(nil), cfg.DenyOut...)
		opts.DenyOut = &denyOut
	}
	return opts, nil
}

// synthesizeAllowOutDomainRules translates allow_out domain targets into
// CubeEgress allow rules so CubeEgress enforces domain allowlisting via static
// port-based TPROXY steering.
func synthesizeAllowOutDomainRules(allowOut []string) ([]cubeegress.RuleInput, error) {
	_, domains, err := splitAllowOutDomainsAndIPs(allowOut)
	if err != nil {
		return nil, err
	}
	if len(domains) == 0 {
		return nil, nil
	}
	type synthKey struct {
		domain string
		port   uint16
		scheme uint8
	}
	seen := make(map[synthKey]struct{}, len(domains)*2)
	var out []cubeegress.RuleInput
	appendRule := func(domain string, port uint16, scheme uint8) {
		k := synthKey{domain: domain, port: port, scheme: scheme}
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		schemeStr := l7SchemeName(scheme)
		p := int(port)
		dom := domain
		match := &cubeegress.MatchInput{
			Scheme: &schemeStr,
			Port:   &p,
		}
		switch scheme {
		case cubevs.L7SchemeHTTP:
			match.Host = &dom
		case cubevs.L7SchemeHTTPS:
			match.SNI = &dom
			match.Host = &dom
		case cubevs.L7SchemeTLS:
			match.SNI = &dom
		}
		out = append(out, cubeegress.RuleInput{
			Name:   fmt.Sprintf("__cube_allow_out__:%s:%d:%s", domain, port, schemeStr),
			Match:  match,
			Action: &cubeegress.ActionInput{Allow: true},
		})
	}
	for _, d := range domains {
		if d.port == 0 {
			appendRule(d.domain, 80, cubevs.L7SchemeHTTP)
			appendRule(d.domain, 443, cubevs.L7SchemeHTTPS)
		} else {
			appendRule(d.domain, d.port, d.scheme)
		}
	}
	return out, nil
}

// extractL7AllowOutTargetsFromRules walks the L7 rule list and produces the
// (host, port, scheme) tuples cubevs needs.
func extractL7AllowOutTargetsFromRules(rules []*EgressRule) ([]cubevs.L7Target, error) {
	type key struct {
		host   string
		port   uint16
		scheme uint8
	}
	seen := make(map[key]struct{})
	targets := make([]cubevs.L7Target, 0, len(rules))
	add := func(host string, ok bool, port uint16, scheme uint8) {
		if !ok {
			return
		}
		k := key{host, port, scheme}
		if _, exists := seen[k]; exists {
			return
		}
		seen[k] = struct{}{}
		targets = append(targets, cubevs.L7Target{Host: host, Port: port, Scheme: scheme})
	}

	for i, rule := range rules {
		if rule == nil || rule.Match == nil {
			continue
		}
		if err := validateRuleSchemeConstraints(i, rule); err != nil {
			return nil, err
		}
		port, scheme, err := extractL7PortScheme(rule.Match)
		if err != nil {
			return nil, fmt.Errorf("network.rules[%d] %q: %w", i, rule.Name, err)
		}
		if matchIsCatchAll(rule.Match) {
			continue
		}
		if rule.Match.SNI != nil {
			host, ok := normalizeL7DomainTarget(*rule.Match.SNI)
			add(host, ok, port, scheme)
		}
		if rule.Match.Host != nil {
			host, ok := normalizeL7HostTarget(*rule.Match.Host)
			add(host, ok, port, scheme)
		}
	}
	return targets, nil
}

func matchIsCatchAll(match *EgressRuleMatch) bool {
	if match == nil {
		return false
	}
	if match.SNI != nil && isCatchAllToken(*match.SNI) {
		return true
	}
	return match.Host != nil && isCatchAllToken(*match.Host)
}

// extractL7PortScheme reads Match.Port + Match.Scheme and normalises them into
// cubevs.L7Target's numeric representation.
func extractL7PortScheme(match *EgressRuleMatch) (uint16, uint8, error) {
	if match.Port == nil && match.Scheme == nil {
		return 0, cubevs.L7SchemeNone, nil
	}

	var schemeValue uint8 = cubevs.L7SchemeNone
	if match.Scheme != nil {
		switch strings.ToLower(strings.TrimSpace(*match.Scheme)) {
		case "http":
			schemeValue = cubevs.L7SchemeHTTP
		case "https":
			schemeValue = cubevs.L7SchemeHTTPS
		case "tls":
			schemeValue = cubevs.L7SchemeTLS
		default:
			return 0, 0, fmt.Errorf("scheme must be http, https, or tls, got %q", *match.Scheme)
		}
	}

	if match.Port == nil {
		if schemeValue == cubevs.L7SchemeTLS {
			return 0, 0, errors.New("scheme tls requires an explicit port")
		}
		return defaultPortForScheme(schemeValue), schemeValue, nil
	}

	if match.Scheme == nil {
		return 0, 0, errors.New("port requires scheme")
	}

	p := *match.Port
	if p <= 0 || p > 65535 {
		return 0, 0, fmt.Errorf("port must be in [1, 65535], got %d", p)
	}
	return uint16(p), schemeValue, nil
}

func defaultPortForScheme(scheme uint8) uint16 {
	switch scheme {
	case cubevs.L7SchemeHTTP:
		return 80
	case cubevs.L7SchemeHTTPS:
		return 443
	default:
		return 0
	}
}

func normalizeL7DomainTarget(raw string) (string, bool) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if isDottedDecimalLikeL7Target(domain) || !isValidL7DomainName(domain) {
		return "", false
	}
	return domain, true
}

func normalizeL7HostTarget(raw string) (string, bool) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", false
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		target = host
	}

	if ip := net.ParseIP(target); ip != nil {
		if ip.To4() == nil {
			return "", false
		}
		return ip.To4().String(), true
	}
	if strings.Contains(target, "/") {
		ip, ipNet, err := net.ParseCIDR(target)
		if err != nil || ip.To4() == nil {
			return "", false
		}
		return ipNet.String(), true
	}
	if isDottedDecimalLikeL7Target(target) {
		return "", false
	}
	return normalizeL7DomainTarget(target)
}

func isDottedDecimalLikeL7Target(target string) bool {
	parts := strings.Split(strings.TrimSuffix(target, "."), ".")
	if len(parts) != net.IPv4len {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, ch := range part {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}

func isValidL7DomainName(domain string) bool {
	if domain == "" || len(domain) >= 254 {
		return false
	}
	if strings.Contains(domain, "*") {
		if strings.Count(domain, "*") != 1 || !strings.HasPrefix(domain, "*.") || len(domain) <= len("*.") {
			return false
		}
		domain = domain[2:]
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, ch := range label {
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
			if !isAlphaNum && ch != '-' {
				return false
			}
			if ch == '-' && (i == 0 || i == len(label)-1) {
				return false
			}
		}
	}
	return true
}

func nonEmpty(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func withOperatorAllowOut(cfg *CubeNetworkConfig, targets []string) *CubeNetworkConfig {
	if len(targets) == 0 {
		return cfg
	}
	out := cloneCubeNetworkConfig(cfg)
	if out == nil {
		out = &CubeNetworkConfig{}
	}
	l7TCPPorts := extractL7IPv4TCPPorts(out.Rules)
	for _, target := range targets {
		if ip, port, ok := globalegress.ParseAllowTCPPort(target); ok {
			if _, covered := l7TCPPorts[ipPortKey{ip: ip, port: port}]; covered {
				continue
			}
		}
		if !slices.Contains(out.AllowOut, target) {
			out.AllowOut = append(out.AllowOut, target)
		}
	}
	return out
}

type ipPortKey struct {
	ip   string
	port uint16
}

func extractL7IPv4TCPPorts(rules []*EgressRule) map[ipPortKey]struct{} {
	if len(rules) == 0 {
		return nil
	}
	l7Targets, err := extractL7AllowOutTargetsFromRules(rules)
	if err != nil || len(l7Targets) == 0 {
		return nil
	}
	covered := make(map[ipPortKey]struct{}, len(l7Targets)*2)
	for _, t := range l7Targets {
		host := strings.TrimSuffix(strings.TrimSpace(t.Host), "/32")
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			continue
		}
		ipStr := ip.To4().String()
		if t.Port == 0 {
			covered[ipPortKey{ip: ipStr, port: 80}] = struct{}{}
			covered[ipPortKey{ip: ipStr, port: 443}] = struct{}{}
			continue
		}
		covered[ipPortKey{ip: ipStr, port: t.Port}] = struct{}{}
	}
	return covered
}
