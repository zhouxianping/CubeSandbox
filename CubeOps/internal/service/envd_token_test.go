// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tencentcloud/CubeSandbox/CubeOps/internal/store"
)

// fakeEnvd answers process.Process/Start with an empty successful stream and
// records the X-Access-Token header of each call.
func fakeEnvd(t *testing.T) *[]string {
	t.Helper()
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get(envdAccessTokenHeader))
		// One end-of-stream frame with an empty JSON body.
		frame := make([]byte, 5, 7)
		frame[0] = 0x02
		binary.BigEndian.PutUint32(frame[1:5], 2)
		_, _ = w.Write(append(frame, '{', '}'))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AGENTHUB_SANDBOX_PROXY_URL", srv.URL)
	return &seen
}

func TestRunEnvdCommandSendsAccessTokenOnlyWhenSet(t *testing.T) {
	seen := fakeEnvd(t)
	req := map[string]interface{}{"process": map[string]interface{}{"cmd": "true"}}

	if _, err := RunEnvdCommand(http.DefaultClient, "sb-1", "example.test", "tok-1", req); err != nil {
		t.Fatalf("RunEnvdCommand with token: %v", err)
	}
	if _, err := RunEnvdCommand(http.DefaultClient, "sb-1", "example.test", "", req); err != nil {
		t.Fatalf("RunEnvdCommand without token: %v", err)
	}
	if len(*seen) != 2 || (*seen)[0] != "tok-1" || (*seen)[1] != "" {
		t.Fatalf("X-Access-Token headers = %q, want [tok-1 \"\"]", *seen)
	}
}

func TestFetchEnvdAccessToken(t *testing.T) {
	ctx := context.Background()
	cm := &fakeServiceCM{envdTokens: map[string]string{"sb-1": "tok-1"}}

	if got, err := FetchEnvdAccessToken(ctx, cm, "sb-1"); err != nil || got != "tok-1" {
		t.Fatalf("FetchEnvdAccessToken(sb-1) = %q, %v; want tok-1", got, err)
	}
	// A sandbox created before tokens were issued has none: not an error.
	if got, err := FetchEnvdAccessToken(ctx, cm, "sb-old"); err != nil || got != "" {
		t.Fatalf("FetchEnvdAccessToken(sb-old) = %q, %v; want empty", got, err)
	}

	cm.getSandboxErr = errors.New("cubemaster down")
	if _, err := FetchEnvdAccessToken(ctx, cm, "sb-1"); err == nil {
		t.Fatal("FetchEnvdAccessToken must fail when CubeMaster fails")
	}
}

func TestFetchEnvdAccessTokenRejectsOtherSandbox(t *testing.T) {
	cm := sandboxGetterFunc(func(context.Context, string, string) (json.RawMessage, error) {
		return []byte(`{"ret":{"ret_code":200},"data":[{"sandbox_id":"sb-other","envd_access_token":"tok-x"}]}`), nil
	})
	if _, err := FetchEnvdAccessToken(context.Background(), cm, "sb-1"); err == nil {
		t.Fatal("a token of another sandbox must not be used")
	}
}

type sandboxGetterFunc func(context.Context, string, string) (json.RawMessage, error)

func (f sandboxGetterFunc) GetSandbox(ctx context.Context, sandboxID, instanceType string) (json.RawMessage, error) {
	return f(ctx, sandboxID, instanceType)
}

func restartTestService(cm *fakeServiceCM, gotToken *string, calls *int) *AgentHubService {
	st := &fakeAgentStore{
		getInstance: func(_ context.Context, agentID string) (*store.AgentInstance, error) {
			return &store.AgentInstance{ID: agentID, SandboxID: "sb-1", Domain: "example.test"}, nil
		},
	}
	svc := newTestService(st, cm)
	svc.restartFn = func(_ *store.AgentInstance, envdToken string) (*CommandOutput, error) {
		*calls++
		*gotToken = envdToken
		return &CommandOutput{}, nil
	}
	return svc
}

func TestRestartAgentPassesEnvdAccessToken(t *testing.T) {
	var got string
	var calls int
	svc := restartTestService(&fakeServiceCM{envdTokens: map[string]string{"sb-1": "tok-1"}}, &got, &calls)

	if _, err := svc.RestartAgent(context.Background(), "agent-1"); err != nil {
		t.Fatalf("RestartAgent: %v", err)
	}
	if calls != 1 || got != "tok-1" {
		t.Fatalf("restart calls=%d token=%q, want 1 call with tok-1", calls, got)
	}
}

func TestRestartAgentFailsWithoutCallingEnvdWhenTokenLookupFails(t *testing.T) {
	var got string
	var calls int
	svc := restartTestService(&fakeServiceCM{getSandboxErr: errors.New("cubemaster down")}, &got, &calls)

	_, err := svc.RestartAgent(context.Background(), "agent-1")
	var svcErr *Error
	if !errors.As(err, &svcErr) || svcErr.Status != http.StatusBadGateway {
		t.Fatalf("RestartAgent error = %v, want 502", err)
	}
	if calls != 0 {
		t.Fatal("envd must not be called without the token lookup result")
	}
}

func TestCreateInstanceCompensatesWhenTokenLookupFails(t *testing.T) {
	cm := &fakeServiceCM{getSandboxErr: errors.New("cubemaster down")}
	st := &fakeAgentStore{
		getSetting: func(_ context.Context, key string) (string, error) {
			if key == "llm_api_key" {
				return "test-key", nil
			}
			return "", nil
		},
	}
	svc := newTestService(st, cm)
	applied := false
	svc.applyFn = func(_ context.Context, _ *http.Client, _, _, _ string, _ *LLMRuntimePlan, _ *OpenclawApplyOptions) (*CommandOutput, error) {
		applied = true
		return &CommandOutput{}, nil
	}

	if _, err := svc.CreateInstance(context.Background(), CreateInstanceRequest{Name: "my-agent", Engine: "openclaw"}); err == nil {
		t.Fatal("CreateInstance must fail when the envd token cannot be read")
	}
	if applied {
		t.Fatal("OpenClaw apply ran without the envd token")
	}
	if len(cm.deleteSandboxBodies) != 1 || cm.deleteSandboxBodies[0]["sandbox_id"] != "sb-test-123" {
		t.Fatalf("compensation deletes = %v, want one for sb-test-123", cm.deleteSandboxBodies)
	}
}

func TestCreateInstancePassesEnvdAccessToken(t *testing.T) {
	cm := &fakeServiceCM{envdTokens: map[string]string{"sb-test-123": "tok-new"}}
	st := &fakeAgentStore{
		getSetting: func(_ context.Context, key string) (string, error) {
			if key == "llm_api_key" {
				return "test-key", nil
			}
			return "", nil
		},
		upsertInstance: func(context.Context, *store.AgentInstance) error { return nil },
	}
	svc := newTestService(st, cm)
	var applyToken, resolveToken string
	svc.applyFn = func(_ context.Context, _ *http.Client, _, _, envdToken string, _ *LLMRuntimePlan, _ *OpenclawApplyOptions) (*CommandOutput, error) {
		applyToken = envdToken
		return &CommandOutput{}, nil
	}
	svc.resolveGatewayFn = func(_ context.Context, _ *http.Client, _, _, envdToken, _, fallback string) string {
		resolveToken = envdToken
		return fallback
	}

	if _, err := svc.CreateInstance(context.Background(), CreateInstanceRequest{Name: "my-agent", Engine: "openclaw"}); err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	if applyToken != "tok-new" || resolveToken != "tok-new" {
		t.Fatalf("apply token=%q resolve token=%q, want tok-new for both", applyToken, resolveToken)
	}
}
