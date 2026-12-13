// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0

package cubesandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParsePortScopedTargetAcceptsValidEntries(t *testing.T) {
	cases := map[string]string{
		"203.0.113.10:993:tcp":       "203.0.113.10",
		"8.8.8.8:53:UDP":             "8.8.8.8",
		"8.8.8.8:icmp":               "8.8.8.8",
		"api.example.com:8080:http":  "api.example.com",
		"API.Example.com.:8443:HTTPS": "API.Example.com.",
		"*.example.com:9443:tls":     "*.example.com",
		"10.0.0.56/32:3000:tcp":      "10.0.0.56",
		"10.0.0.56/32:icmp":          "10.0.0.56",
	}
	for target, want := range cases {
		if !isPortScopedTarget(target) {
			t.Errorf("%s: not recognised as port-scoped", target)
			continue
		}
		got, err := parsePortScopedTarget(target)
		if err != nil || got != want {
			t.Errorf("%s: host=%q err=%v, want %q", target, got, err, want)
		}
	}
}

func TestValidateRejectsInvalidPortScopedEntries(t *testing.T) {
	for _, target := range []string{
		"1.2.3.4:993",
		"1.2.3.4:tcp",
		"1.2.3.4:0:tcp",
		"1.2.3.4:65536:tcp",
		"1.2.3.4:099:tcp",
		"1.2.3.4:+99:tcp",
		"1.2.3.4: 99:tcp",
		"1.2.3.4:0:icmp",
		"1.2.3.4:993:icmp",
		"1.2.3.4:icmp:8",
		"1.2.3.4:993:sctp",
		"1.2.3.4:443:https",
		"1.2.3.4:993:tcp:x",
		"10.0.0.0/24:993:tcp",
		"1.2.3.4/31:993:tcp",
		"/32:993:tcp",
		"10.0.0.56/32/24:3000:tcp",
		"10.0.0.56/32/:3000:tcp",
		"foo.com/32:53:udp",
		"1.2.3.4/032:icmp",
		":993:tcp",
		"999.1.1.1:53:udp",
		"a b.com:8443:https",
		"api.*.example.com:8443:https",
		"imap.qq.com:993:tcp",
		"dns.example.com:53:udp",
		"example.com:icmp",
	} {
		err := validateAllowOutDomainsRequireDenyAll([]string{target}, nil, true)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: err=%v, want a 400 APIError", target, err)
		}
	}
}

func TestIPv6IsNotPortScoped(t *testing.T) {
	for _, target := range []string{"2001:db8::1", "2001:db8::/32"} {
		if isPortScopedTarget(target) {
			t.Errorf("%s: recognised as port-scoped", target)
		}
	}
}

func TestPortScopedDomainRequiresDenyAll(t *testing.T) {
	if !isDomainAllowOutTarget("api.example.com:8443:https") {
		t.Fatal("a port-scoped domain must count as a domain")
	}
	if !isDomainAllowOutTarget("grpc.example.com:9443:tls") {
		t.Fatal("a tls port-scoped domain must count as a domain")
	}
	if isDomainAllowOutTarget("203.0.113.10:993:tcp") {
		t.Fatal("a port-scoped IP must not count as a domain")
	}
	err := validateAllowOutDomainsRequireDenyAll([]string{"api.example.com:8443:https"}, nil, false)
	if err == nil || !strings.Contains(err.Error(), "must disable public") {
		t.Fatalf("err=%v, want the deny-all guard", err)
	}
	for _, tc := range []struct {
		allowOut, denyOut []string
		denyAll           bool
	}{
		{[]string{"api.example.com:8443:https"}, []string{"0.0.0.0/0"}, false},
		{[]string{"grpc.example.com:9443:tls"}, nil, true},
		{[]string{"203.0.113.10:993:tcp", "8.8.8.8:icmp"}, nil, false},
	} {
		if err := validateAllowOutDomainsRequireDenyAll(tc.allowOut, tc.denyOut, tc.denyAll); err != nil {
			t.Errorf("%v / %v / denyAll=%v: %v", tc.allowOut, tc.denyOut, tc.denyAll, err)
		}
	}
}

func TestTLSSchemeValidation(t *testing.T) {
	if err := (Match{SNI: "grpc.example.com", Port: 9443, Scheme: "tls"}).validate(); err != nil {
		t.Fatalf("valid tls match rejected: %v", err)
	}
	if err := (Match{SNI: "grpc.example.com", Scheme: "tls"}).validate(); err == nil {
		t.Fatal("tls without port accepted")
	}
	if err := (Match{Host: "grpc.example.com", Port: 9443, Scheme: "tls"}).validate(); err == nil {
		t.Fatal("tls with host accepted")
	}
	if err := (Match{SNI: "grpc.example.com", Port: 9443, Scheme: "tls", Method: []string{"GET"}}).validate(); err == nil {
		t.Fatal("tls with method accepted")
	}
	if err := (Match{SNI: "grpc.example.com", Port: 9443, Scheme: "tls", Path: "/v1"}).validate(); err == nil {
		t.Fatal("tls with path accepted")
	}
	_, err := buildNetworkPayload(NetworkOptions{
		Rules: []Rule{{
			Name:   "tls-inject",
			Match:  Match{SNI: "grpc.example.com", Port: 9443, Scheme: "tls"},
			Action: Action{Allow: true, Inject: []Inject{{Header: "X-A", Secret: "s"}}},
		}},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "action.inject") {
		t.Fatalf("tls with inject should fail, got %v", err)
	}
}

func TestDenyOutRejectsPortScopedEntries(t *testing.T) {
	err := validateAllowOutDomainsRequireDenyAll(nil, []string{"1.2.3.4:22:tcp"}, false)
	if err == nil || !strings.Contains(err.Error(), "deny_out does not support port-scoped targets") {
		t.Fatalf("err=%v, want deny_out rejection", err)
	}
}

func TestCreateRejectsMalformedPortScopedAllowOutBeforeSending(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	disableInternet := false
	client := NewClient(Config{APIURL: server.URL, TemplateID: "tpl-env"})
	_, err := client.Create(context.Background(), CreateOptions{
		AllowInternetAccess: &disableInternet,
		Network:             NetworkOptions{AllowOut: []string{"10.0.0.0/24:993:tcp"}},
	})
	if err == nil || !strings.Contains(err.Error(), "not a CIDR") {
		t.Fatalf("err=%v, want port-scoped syntax error", err)
	}
	if called {
		t.Fatal("request should not be sent when validation fails")
	}
}
