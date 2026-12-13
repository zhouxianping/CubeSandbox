package cubevs

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseAllowOutDomainTarget(t *testing.T) {
	tests := []struct {
		raw        string
		wantDomain string
		wantPort   uint16
		wantScheme uint8
		wantIsDom  bool
		wantErr    bool
	}{
		// Plain IP / CIDR / IP port-scoped -> not domain
		{raw: "8.8.8.8", wantIsDom: false},
		{raw: "1.2.3.0/24", wantIsDom: false},
		{raw: "8.8.8.8:53:udp", wantIsDom: false},
		{raw: "1.2.3.4/32:993:tcp", wantIsDom: false},
		{raw: "8.8.8.8:icmp", wantIsDom: false},

		// Bare domains -> default {80/http, 443/https} (port=0, scheme=none)
		{raw: "example.com", wantDomain: "example.com", wantPort: 0, wantScheme: L7SchemeNone, wantIsDom: true},
		{raw: "*.example.com", wantDomain: "*.example.com", wantPort: 0, wantScheme: L7SchemeNone, wantIsDom: true},
		{raw: "API.Example.COM.", wantDomain: "api.example.com", wantPort: 0, wantScheme: L7SchemeNone, wantIsDom: true},

		// Port-scoped domains -> http | https | tls
		{raw: "api.example.com:8080:http", wantDomain: "api.example.com", wantPort: 8080, wantScheme: L7SchemeHTTP, wantIsDom: true},
		{raw: "api.example.com:8443:https", wantDomain: "api.example.com", wantPort: 8443, wantScheme: L7SchemeHTTPS, wantIsDom: true},
		{raw: "grpc.example.com:443:tls", wantDomain: "grpc.example.com", wantPort: 443, wantScheme: L7SchemeTLS, wantIsDom: true},
		{raw: "*.example.com:9443:TLS", wantDomain: "*.example.com", wantPort: 9443, wantScheme: L7SchemeTLS, wantIsDom: true},

		// Rejected domain L4 protocols (DNS IP learning removed)
		{raw: "example.com:993:tcp", wantErr: true},
		{raw: "example.com:53:udp", wantErr: true},
		{raw: "example.com:icmp", wantErr: true},
		{raw: "example.com:443", wantErr: true},
		{raw: "example.com:0:https", wantErr: true},
		{raw: "example.com:65536:https", wantErr: true},

		// Rejected IP L7 schemes in allow_out
		{raw: "1.2.3.4:80:http", wantErr: true},
		{raw: "1.2.3.4:443:https", wantErr: true},
		{raw: "1.2.3.4:443:tls", wantErr: true},
		{raw: "1.2.3.0/24:80:tcp", wantErr: true},
		{raw: "1.2.3.4:53:icmp", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			dom, port, scheme, isDom, err := ParseAllowOutDomainTarget(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseAllowOutDomainTarget(%q) succeeded (%q, %d, %d, %v), want error",
						tt.raw, dom, port, scheme, isDom)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseAllowOutDomainTarget(%q) error = %v", tt.raw, err)
			}
			if dom != tt.wantDomain || port != tt.wantPort || scheme != tt.wantScheme || isDom != tt.wantIsDom {
				t.Fatalf("got (%q, %d, %d, %v), want (%q, %d, %d, %v)",
					dom, port, scheme, isDom, tt.wantDomain, tt.wantPort, tt.wantScheme, tt.wantIsDom)
			}
		})
	}
}

func TestBuildPortRulePlanIPOnly(t *testing.T) {
	_, _, pts, err := splitAllowOutTargets([]string{
		"8.8.8.8:53:udp",
		"8.8.8.8:53:tcp",
		"8.8.8.8:53:udp", // duplicate
		"8.8.8.8:icmp",
	})
	if err != nil {
		t.Fatalf("splitAllowOutTargets: %v", err)
	}
	entries, err := buildPortRulePlan(pts)
	if err != nil {
		t.Fatalf("buildPortRulePlan: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("len(entries) = %d, want 1", len(entries))
	}
	if len(entries[0].rules) != 3 {
		t.Fatalf("len(rules) = %d, want 3 (icmp, tcp:53, udp:53)", len(entries[0].rules))
	}
	if entries[0].rules[0].proto != unix.IPPROTO_ICMP ||
		entries[0].rules[1].proto != unix.IPPROTO_TCP ||
		entries[0].rules[2].proto != unix.IPPROTO_UDP {
		t.Fatalf("unexpected rule order: %+v", entries[0].rules)
	}
}

func TestCheckPortRuleL7ConflictsIP(t *testing.T) {
	allow := []string{"1.2.3.4:443:tcp"}
	l7 := []L7Target{{Host: "1.2.3.4", Port: 443, Scheme: L7SchemeHTTPS}}
	if _, err := buildNetPolicyPlan(MVMOptions{AllowOut: &allow, L7AllowOut: &l7}); err == nil {
		t.Fatal("expected conflict between IP tcp:443 port rule and IP L7 rule on port 443")
	}

	// UDP on 443 does not conflict with TCP L7 on 443.
	allowUDP := []string{"1.2.3.4:443:udp"}
	if _, err := buildNetPolicyPlan(MVMOptions{AllowOut: &allowUDP, L7AllowOut: &l7}); err != nil {
		t.Fatalf("unexpected error for UDP vs TCP L7: %v", err)
	}
}
