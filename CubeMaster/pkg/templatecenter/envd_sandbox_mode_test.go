// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0

package templatecenter

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConvergeEnvdSandboxMode(t *testing.T) {
	ctx := context.Background()
	mk := func(modes ...string) []nodeEnvdVersion {
		out := make([]nodeEnvdVersion, 0, len(modes))
		for i, m := range modes {
			out = append(out, nodeEnvdVersion{NodeID: string(rune('a' + i)), SandboxMode: m})
		}
		return out
	}
	require.Equal(t, "", convergeEnvdSandboxMode(ctx, mk()))
	require.Equal(t, "", convergeEnvdSandboxMode(ctx, mk("", "")))
	require.Equal(t, "true", convergeEnvdSandboxMode(ctx, mk("", "true")))
	require.Equal(t, "false", convergeEnvdSandboxMode(ctx, mk("false")))
	require.Equal(t, "false", convergeEnvdSandboxMode(ctx, mk("true", "false")), "any -isnotfc node wins")
	require.Equal(t, "false", convergeEnvdSandboxMode(ctx, mk("false", "true")))
}

func TestSanitizeEnvdSandboxMode(t *testing.T) {
	require.Equal(t, "true", sanitizeEnvdSandboxMode(" true\n"))
	require.Equal(t, "false", sanitizeEnvdSandboxMode("false"))
	require.Equal(t, "", sanitizeEnvdSandboxMode("yes"))
}
