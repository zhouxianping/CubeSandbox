// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0

package localcache

import (
	"context"
	"testing"

	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/rediskey"
)

func TestSandboxEnvdTokenRoundTrip(t *testing.T) {
	mr := ensureTestMiniredis(t)
	ctx := context.Background()

	got, err := GetSandboxEnvdToken(ctx, "sb-1")
	if err != nil || got != "" {
		t.Fatalf("missing token: got %q err %v, want empty", got, err)
	}
	if err := SetSandboxEnvdToken(ctx, "sb-1", "tok-1"); err != nil {
		t.Fatalf("set: %v", err)
	}
	key := rediskey.SandboxEnvdToken("sb-1")
	if key != "cube:v1:master:sandbox:envd-token:sb-1" {
		t.Fatalf("key=%s", key)
	}
	if ttl := mr.TTL(key); ttl != 0 {
		t.Fatalf("envd token key has TTL %v, want none", ttl)
	}
	if got, err = GetSandboxEnvdToken(ctx, "sb-1"); err != nil || got != "tok-1" {
		t.Fatalf("get: %q %v", got, err)
	}
	if err := DeleteSandboxEnvdToken(ctx, "sb-1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if mr.Exists(key) {
		t.Fatal("key still present after delete")
	}
}
