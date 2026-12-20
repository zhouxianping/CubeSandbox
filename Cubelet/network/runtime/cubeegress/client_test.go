// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0

package cubeegress

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestReconcileDNS(t *testing.T) {
	for _, tc := range []struct {
		name, ready string
		enabled     bool
		wantPut     bool
		wantErr     bool
	}{
		{"healthy", `{"dns_enabled":true,"stream_dns_enabled":true}`, true, false, false},
		{"disabled", `{"dns_enabled":false,"stream_dns_enabled":false}`, false, false, false},
		{"repair stream", `{"dns_enabled":false,"stream_dns_enabled":true}`, false, true, false},
		{"repair HTTP", `{"dns_enabled":false,"stream_dns_enabled":true}`, true, true, false},
		{"legacy proxy", `{"status":"ready"}`, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var puts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /admin/v1/ready":
					_, _ = io.WriteString(w, tc.ready)
				case "PUT /admin/v1/dns":
					puts.Add(1)
					var body struct {
						Enabled *bool `json:"enabled"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Enabled == nil || *body.Enabled != tc.enabled {
						t.Errorf("expected enabled=%t, got %+v: %v", tc.enabled, body, err)
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			err := New(srv.URL, time.Second).ReconcileDNS(context.Background(), tc.enabled)
			if (err != nil) != tc.wantErr || (puts.Load() == 1) != tc.wantPut {
				t.Fatalf("ReconcileDNS: err=%v puts=%d", err, puts.Load())
			}
		})
	}
}
