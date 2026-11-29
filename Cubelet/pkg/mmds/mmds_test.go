// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package mmds

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	sandboxIP = "192.168.0.10"
	otherIP   = "192.168.0.20"
)

func newTestServer(t *testing.T) (*Server, *Registry) {
	t.Helper()
	reg := NewRegistry()
	srv, err := NewServer(reg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, reg
}

func do(srv *Server, method, path, remoteIP string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remoteIP + ":40000"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func issueToken(t *testing.T, srv *Server, ip string) string {
	t.Helper()
	rec := do(srv, http.MethodPut, tokenPath, ip, map[string]string{ttlHeader: "60"})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT token: status %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	if len(body) == 0 {
		t.Fatal("empty session token")
	}
	return string(body)
}

func TestHashAccessTokenMatchesEnvdFormat(t *testing.T) {
	// sha512("abc"), lowercase hex, as envd computes it.
	const want = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
		"2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
	if got := HashAccessToken("abc"); got != want {
		t.Fatalf("HashAccessToken(abc)=%s, want %s", got, want)
	}
	if got := HashAccessToken(""); got != "" {
		t.Fatalf("HashAccessToken(\"\")=%q, want empty", got)
	}
}

func TestMetadataServedForSandboxIP(t *testing.T) {
	srv, reg := newTestServer(t)
	reg.Set(sandboxIP, Entry{SandboxID: "sb-1", TemplateID: "tpl-1", AccessTokenHash: HashAccessToken("tok")})

	token := issueToken(t, srv, sandboxIP)
	rec := do(srv, http.MethodGet, "/", sandboxIP, map[string]string{tokenHeader: token, "Accept": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: status %d body %q", rec.Code, rec.Body.String())
	}
	var got metadata
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := metadata{InstanceID: "sb-1", EnvID: "tpl-1", AccessTokenHash: HashAccessToken("tok")}
	if got != want {
		t.Fatalf("metadata=%+v, want %+v", got, want)
	}
	// envd decodes these exact field names.
	for _, field := range []string{`"instanceID"`, `"envID"`, `"address"`, `"accessTokenHash"`} {
		if !strings.Contains(rec.Body.String(), field) {
			t.Fatalf("response %q lacks %s", rec.Body.String(), field)
		}
	}
}

func TestSessionTokenBoundToSourceIP(t *testing.T) {
	srv, reg := newTestServer(t)
	reg.Set(sandboxIP, Entry{SandboxID: "sb-1"})
	reg.Set(otherIP, Entry{SandboxID: "sb-2"})

	token := issueToken(t, srv, otherIP)
	rec := do(srv, http.MethodGet, "/", sandboxIP, map[string]string{tokenHeader: token})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("token from another IP: status %d, want 401", rec.Code)
	}
}

func TestSessionTokenRequiredAndExpires(t *testing.T) {
	srv, reg := newTestServer(t)
	reg.Set(sandboxIP, Entry{SandboxID: "sb-1"})

	if rec := do(srv, http.MethodGet, "/", sandboxIP, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: status %d, want 401", rec.Code)
	}
	if rec := do(srv, http.MethodGet, "/", sandboxIP, map[string]string{tokenHeader: "garbage"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("garbage token: status %d, want 401", rec.Code)
	}

	token := issueToken(t, srv, sandboxIP)
	srv.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if rec := do(srv, http.MethodGet, "/", sandboxIP, map[string]string{tokenHeader: token}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token: status %d, want 401", rec.Code)
	}
}

func TestTokenRequestValidation(t *testing.T) {
	srv, _ := newTestServer(t)
	cases := []struct {
		name   string
		method string
		hdr    map[string]string
		want   int
	}{
		{"missing ttl", http.MethodPut, nil, http.StatusBadRequest},
		{"zero ttl", http.MethodPut, map[string]string{ttlHeader: "0"}, http.StatusBadRequest},
		{"ttl too large", http.MethodPut, map[string]string{ttlHeader: "21601"}, http.StatusBadRequest},
		{"forwarded", http.MethodPut, map[string]string{ttlHeader: "60", "X-Forwarded-For": "1.2.3.4"}, http.StatusBadRequest},
		{"wrong method", http.MethodGet, map[string]string{ttlHeader: "60"}, http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		if rec := do(srv, tc.method, tokenPath, sandboxIP, tc.hdr); rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, rec.Code, tc.want)
		}
	}
}

func TestUnknownSandboxIPNotFound(t *testing.T) {
	srv, _ := newTestServer(t)
	token := issueToken(t, srv, sandboxIP)
	if rec := do(srv, http.MethodGet, "/", sandboxIP, map[string]string{tokenHeader: token}); rec.Code != http.StatusNotFound {
		t.Fatalf("unregistered IP: status %d, want 404", rec.Code)
	}
}

func TestRegistryDeleteOnlyByOwner(t *testing.T) {
	reg := NewRegistry()
	reg.Set(sandboxIP, Entry{SandboxID: "old"})
	reg.Set(sandboxIP, Entry{SandboxID: "new"}) // IP reused
	reg.Delete(sandboxIP, "old")
	if e, ok := reg.Lookup(sandboxIP); !ok || e.SandboxID != "new" {
		t.Fatalf("stale delete removed the new owner: %+v %v", e, ok)
	}
	reg.Delete(sandboxIP, "new")
	if _, ok := reg.Lookup(sandboxIP); ok {
		t.Fatal("owner delete did not remove the entry")
	}
}
