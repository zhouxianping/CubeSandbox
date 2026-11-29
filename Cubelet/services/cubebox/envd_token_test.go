// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package cubebox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/constants"
	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/mmds"
	cubeboxstore "github.com/tencentcloud/CubeSandbox/Cubelet/pkg/store/cubebox"
	"github.com/tencentcloud/CubeSandbox/pkgs/proto/services/cubebox/v1"
)

type envdInitRecorder struct {
	calls  int
	bodies []map[string]any
	status int
}

func newEnvdInitServer(t *testing.T, rec *envdInitRecorder) *local {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.calls++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		rec.bodies = append(rec.bodies, body)
		if rec.status != 0 {
			http.Error(w, "access token validation failed", rec.status)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	u, err := neturl.Parse(server.URL)
	require.NoError(t, err)
	port, err := strconv.Atoi(u.Port())
	require.NoError(t, err)
	return &local{envdHTTPClient: server.Client(), envdInitPort: port}
}

func tokenRequest(sandboxMode string, envVars string) *cubebox.RunCubeSandboxRequest {
	ann := map[string]string{constants.MasterAnnotationComponentEnvdVersion: "0.5.0"}
	if sandboxMode != "" {
		ann[constants.MasterAnnotationComponentEnvdSandboxMode] = sandboxMode
	}
	if envVars != "" {
		ann[constants.MasterAnnotationCreateTimeEnvVars] = envVars
	}
	return &cubebox.RunCubeSandboxRequest{Annotations: ann, EnvdAccessToken: "tok-1"}
}

func TestEnvdInitAccessTokenRequiresEnvdInSandboxMode(t *testing.T) {
	assert.Equal(t, "tok-1", envdInitAccessToken(tokenRequest("true", "")))
	assert.Empty(t, envdInitAccessToken(tokenRequest("false", "")), "-isnotfc envd")
	assert.Empty(t, envdInitAccessToken(tokenRequest("", "")), "mode unknown")

	noEnvd := &cubebox.RunCubeSandboxRequest{
		Annotations:     map[string]string{constants.MasterAnnotationComponentEnvdSandboxMode: "true"},
		EnvdAccessToken: "tok-1",
	}
	assert.Empty(t, envdInitAccessToken(noEnvd), "no envd in the template")

	noToken := tokenRequest("true", "")
	noToken.EnvdAccessToken = ""
	assert.Empty(t, envdInitAccessToken(noToken))
}

func TestDoCreateTimeEnvdInitSetsAccessToken(t *testing.T) {
	rec := &envdInitRecorder{}
	l := newEnvdInitServer(t, rec)

	err := l.doCreateTimeEnvdInit(context.Background(), tokenRequest("true", ""), &cubeboxstore.CubeBox{IP: "127.0.0.1"}, false)
	require.NoError(t, err)
	require.Equal(t, 1, rec.calls)
	assert.Equal(t, "tok-1", rec.bodies[0]["accessToken"])
	assert.NotContains(t, rec.bodies[0], "envVars")
	assert.NotContains(t, rec.bodies[0], "timestamp", "a cloned envd keeps its parent's last init time")
}

func TestDoCreateTimeEnvdInitSendsTokenWithEnvVars(t *testing.T) {
	rec := &envdInitRecorder{}
	l := newEnvdInitServer(t, rec)

	err := l.doCreateTimeEnvdInit(context.Background(), tokenRequest("true", `{"A":"1"}`), &cubeboxstore.CubeBox{IP: "127.0.0.1"}, false)
	require.NoError(t, err)
	require.Equal(t, 1, rec.calls)
	assert.Equal(t, "tok-1", rec.bodies[0]["accessToken"])
	assert.Equal(t, map[string]any{"A": "1"}, rec.bodies[0]["envVars"])
}

func TestDoCreateTimeEnvdInitSkipsWithoutSandboxMode(t *testing.T) {
	rec := &envdInitRecorder{}
	l := newEnvdInitServer(t, rec)

	err := l.doCreateTimeEnvdInit(context.Background(), tokenRequest("false", ""), &cubeboxstore.CubeBox{IP: "127.0.0.1"}, false)
	require.NoError(t, err)
	assert.Zero(t, rec.calls, "an -isnotfc envd must not be sent an /init for the token alone")

	err = l.doCreateTimeEnvdInit(context.Background(), tokenRequest("false", `{"A":"1"}`), &cubeboxstore.CubeBox{IP: "127.0.0.1"}, false)
	require.NoError(t, err)
	require.Equal(t, 1, rec.calls)
	assert.NotContains(t, rec.bodies[0], "accessToken")
}

func TestDoCreateTimeEnvdInitResume(t *testing.T) {
	rec := &envdInitRecorder{}
	l := newEnvdInitServer(t, rec)

	// The restored envd already holds the token: no /init of its own.
	err := l.doCreateTimeEnvdInit(context.Background(), tokenRequest("true", ""), &cubeboxstore.CubeBox{IP: "127.0.0.1"}, true)
	require.NoError(t, err)
	assert.Zero(t, rec.calls)

	// The existing env-var replay must present the same token, or envd
	// rejects it as an unauthorized token reset.
	err = l.doCreateTimeEnvdInit(context.Background(), tokenRequest("true", `{"A":"1"}`), &cubeboxstore.CubeBox{IP: "127.0.0.1"}, true)
	require.NoError(t, err)
	require.Equal(t, 1, rec.calls)
	assert.Equal(t, "tok-1", rec.bodies[0]["accessToken"])
}

func TestDoCreateTimeEnvdInitDoesNotRetryRejectedToken(t *testing.T) {
	rec := &envdInitRecorder{status: http.StatusUnauthorized}
	l := newEnvdInitServer(t, rec)

	err := l.doCreateTimeEnvdInit(context.Background(), tokenRequest("true", ""), &cubeboxstore.CubeBox{IP: "127.0.0.1"}, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "access token validation failed")
	assert.Equal(t, 1, rec.calls)
}

func TestRecoverSandboxMMDSSkipsDeleted(t *testing.T) {
	running := &cubeboxstore.CubeBox{IP: "192.168.9.1", EnvdAccessTokenHash: "h1"}
	running.ID = "sb-run"
	running.Annotations = map[string]string{constants.MasterAnnotationAppSnapshotTemplateID: "tpl"}
	running.AddContainer(nil)
	deleted := &cubeboxstore.CubeBox{IP: "192.168.9.2"}
	deleted.ID = "sb-del"
	deleted.UserMarkDeletedTime = new(time.Time)
	deleted.AddContainer(nil)
	t.Cleanup(func() {
		mmds.Default().Delete(running.IP, running.ID)
		mmds.Default().Delete(deleted.IP, deleted.ID)
	})

	recoverSandboxMMDS([]*cubeboxstore.CubeBox{running, deleted, nil})

	got, ok := mmds.Default().Lookup(running.IP)
	require.True(t, ok)
	assert.Equal(t, mmds.Entry{SandboxID: "sb-run", TemplateID: "tpl", AccessTokenHash: "h1"}, got)
	_, ok = mmds.Default().Lookup(deleted.IP)
	assert.False(t, ok)
}

func TestPauseSandboxSpecNeverCarriesEnvdAccessToken(t *testing.T) {
	sb := &cubeboxstore.CubeBox{Metadata: cubeboxstore.Metadata{ID: "sb-1", SandboxID: "sb-1"}}
	require.NoError(t, sb.SetOriginalRequest(&cubebox.RunCubeSandboxRequest{
		RestartPolicy:   "Always",
		EnvdAccessToken: "tok-1",
	}))
	// OriginalRequest keeps the token for restarts...
	orig, err := sb.CopyOriginalRequest()
	require.NoError(t, err)
	assert.Equal(t, "tok-1", orig.GetEnvdAccessToken())

	// ...but the pause package written to disk or S3 must not.
	spec := buildPauseSandboxSpec(sb, "req-pause")
	assert.Empty(t, spec.GetEnvdAccessToken())
	encoded, err := json.Marshal(spec)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "tok-1")
}

func TestRunRequestLogsRedactEnvdAccessToken(t *testing.T) {
	req := &cubebox.RunCubeSandboxRequest{RequestID: "req-1", EnvdAccessToken: "tok-secret"}
	assert.NotContains(t, safePrint(req), "tok-secret")
	red := redactRunRequest(req)
	assert.Equal(t, redactedSecret, red.GetEnvdAccessToken())
	assert.Equal(t, "tok-secret", req.GetEnvdAccessToken(), "the request itself must stay intact")
	plain := &cubebox.RunCubeSandboxRequest{RequestID: "req-2"}
	assert.Same(t, plain, redactRunRequest(plain))
}
