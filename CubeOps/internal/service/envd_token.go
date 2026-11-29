// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"encoding/json"
	"fmt"
)

// sandboxGetter is the CubeMaster call FetchEnvdAccessToken needs.
type sandboxGetter interface {
	GetSandbox(ctx context.Context, sandboxID, instanceType string) (json.RawMessage, error)
}

// FetchEnvdAccessToken returns the envd access token CubeMaster holds for
// sandboxID, or "" when the sandbox has none (created before tokens were
// issued). The token is looked up per operation and never stored by CubeOps.
//
// Any lookup failure is an error: calling envd without the token would only
// trade the real cause for a 401 from a protected envd.
func FetchEnvdAccessToken(ctx context.Context, cm sandboxGetter, sandboxID string) (string, error) {
	raw, err := cm.GetSandbox(ctx, sandboxID, SDKInstanceType)
	if err != nil {
		return "", fmt.Errorf("get envd access token of %s: %w", sandboxID, err)
	}
	var info struct {
		Data []struct {
			SandboxID       string `json:"sandbox_id"`
			EnvdAccessToken string `json:"envd_access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return "", fmt.Errorf("get envd access token of %s: decode sandbox info: %w", sandboxID, err)
	}
	for _, item := range info.Data {
		if item.SandboxID == sandboxID {
			return item.EnvdAccessToken, nil
		}
	}
	return "", fmt.Errorf("get envd access token of %s: sandbox not in CubeMaster info", sandboxID)
}

func (s *AgentHubService) envdAccessToken(ctx context.Context, sandboxID string) (string, error) {
	return FetchEnvdAccessToken(ctx, s.CM, sandboxID)
}
