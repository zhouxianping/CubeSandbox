// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/agiledragon/gomonkey/v2"
	"github.com/stretchr/testify/require"

	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/errorcode"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/service/sandbox/types"
)

// Package tests never reach a real Redis for envd tokens: by default the
// store is an in-memory map; stubEnvdTokenStore swaps in a per-test one.
var defaultTestEnvdTokens sync.Map

func init() {
	setSandboxEnvdTokenFn = func(_ context.Context, id, token string) error {
		defaultTestEnvdTokens.Store(id, token)
		return nil
	}
	getSandboxEnvdTokenFn = func(_ context.Context, id string) (string, error) {
		v, _ := defaultTestEnvdTokens.Load(id)
		s, _ := v.(string)
		return s, nil
	}
	deleteSandboxEnvdTokenFn = func(_ context.Context, id string) error {
		defaultTestEnvdTokens.Delete(id)
		return nil
	}
}

func stubEnvdTokenStore(t *testing.T, setErr error) map[string]string {
	t.Helper()
	store := map[string]string{}
	oldSet, oldGet := setSandboxEnvdTokenFn, getSandboxEnvdTokenFn
	t.Cleanup(func() { setSandboxEnvdTokenFn, getSandboxEnvdTokenFn = oldSet, oldGet })
	setSandboxEnvdTokenFn = func(_ context.Context, id, token string) error {
		if setErr != nil {
			return setErr
		}
		store[id] = token
		return nil
	}
	getSandboxEnvdTokenFn = func(_ context.Context, id string) (string, error) { return store[id], nil }
	return store
}

func TestNewEnvdAccessTokenIsRandomHex(t *testing.T) {
	a, err := newEnvdAccessToken()
	require.NoError(t, err)
	b, err := newEnvdAccessToken()
	require.NoError(t, err)
	require.Len(t, a, 2*envdAccessTokenBytes)
	require.NotEqual(t, a, b)
}

func TestCreateExposesEnvdTokenOnlyAfterPersist(t *testing.T) {
	for _, tc := range []struct {
		name     string
		proxyErr error
		tokenErr error
		ok       bool
	}{
		{name: "success", ok: true},
		{name: "token-store-fails", tokenErr: errors.New("redis down")},
		{name: "proxy-fails", proxyErr: errors.New("proxy")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := stubEnvdTokenStore(t, tc.tokenErr)
			c := createLifecycleFixture(t, context.Background(), tc.proxyErr)
			c.cubeletReq.EnvdAccessToken = "tok-1"
			patch := gomonkey.ApplyFunc(runAfterCreateSandboxSuccessHook, func(context.Context, string, string, string, *types.CreateCubeSandboxReq) error {
				return nil
			})
			defer patch.Reset()

			c.dealSuccResult()

			if tc.ok {
				require.Equal(t, int(errorcode.ErrorCode_Success), c.masterRsp.Ret.RetCode)
				require.Equal(t, "tok-1", c.masterRsp.EnvdAccessToken)
				require.Equal(t, "tok-1", store["sb"])
				return
			}
			require.NotEqual(t, int(errorcode.ErrorCode_Success), c.masterRsp.Ret.RetCode)
			require.Empty(t, c.masterRsp.EnvdAccessToken, "a failed create must not hand out a token")
		})
	}
}

func TestAttachEnvdAccessToken(t *testing.T) {
	store := stubEnvdTokenStore(t, nil)
	store["sb-1"] = "tok-1"

	ok := func() *types.GetCubeSandboxRes {
		return &types.GetCubeSandboxRes{
			Ret:  &types.Ret{RetCode: int(errorcode.ErrorCode_Success)},
			Data: []*types.SandboxData{{SandboxID: "sb-1"}},
		}
	}

	rsp := ok()
	attachEnvdAccessToken(context.Background(), &types.GetCubeSandboxReq{SandboxID: "sb-1"}, rsp)
	require.Equal(t, "tok-1", rsp.Data[0].EnvdAccessToken)
	logged := redactSandboxInfoRes(rsp)
	require.NotEqual(t, "tok-1", logged.Data[0].EnvdAccessToken)
	require.Equal(t, "tok-1", rsp.Data[0].EnvdAccessToken, "redaction must not touch the response")

	rsp = ok()
	attachEnvdAccessToken(context.Background(), &types.GetCubeSandboxReq{}, rsp)
	require.Empty(t, rsp.Data[0].EnvdAccessToken, "list lookups never carry tokens")

	getSandboxEnvdTokenFn = func(context.Context, string) (string, error) { return "", errors.New("redis down") }
	rsp = ok()
	attachEnvdAccessToken(context.Background(), &types.GetCubeSandboxReq{SandboxID: "sb-1"}, rsp)
	require.Equal(t, int(errorcode.ErrorCode_DBError), rsp.Ret.RetCode)
	require.Empty(t, rsp.Data)
}

func TestReleaseEnvdAccessTokenIsBestEffort(t *testing.T) {
	old := deleteSandboxEnvdTokenFn
	t.Cleanup(func() { deleteSandboxEnvdTokenFn = old })
	called := ""
	deleteSandboxEnvdTokenFn = func(_ context.Context, id string) error { called = id; return errors.New("redis down") }
	releaseEnvdAccessToken(context.Background(), "sb-1")
	require.Equal(t, "sb-1", called)
}

func TestSafePrintCreateResRedactsEnvdToken(t *testing.T) {
	out := safePrintCreateCubeSandboxRes(&types.CreateCubeSandboxRes{EnvdAccessToken: "tok-secret"})
	require.NotContains(t, out, "tok-secret")
}
