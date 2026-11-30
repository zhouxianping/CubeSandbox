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
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/constants"
	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/mmds"
	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/restartpolicy"
	cubeboxstore "github.com/tencentcloud/CubeSandbox/Cubelet/pkg/store/cubebox"
	"github.com/tencentcloud/CubeSandbox/Cubelet/storage"
	"github.com/tencentcloud/CubeSandbox/Cubelet/storage/cow"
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

// pauseSpecFixture writes a pause sandbox_spec.json into a temporary directory
// and registers an XFS catalog entry pointing at it, so
// expandPauseSnapshotPackage can be exercised without a real snapshot backend.
// The returned annotations are what a Master-thin Resume request carries.
func pauseSpecFixture(t *testing.T, snapID string, packed *cubebox.RunCubeSandboxRequest) map[string]string {
	t.Helper()
	metaDir := filepath.Join(t.TempDir(), "metadata")
	entry := &storage.SnapshotCatalogEntry{
		SnapshotID:   snapID,
		SnapshotPath: filepath.Dir(metaDir),
		MetaDir:      metaDir,
		Backend:      cow.BackendXFS,
		Kind:         storage.CatalogKindPauseSnapshot,
	}
	require.NoError(t, storage.WriteSnapshotCatalogFor(cow.BackendXFS, entry))
	t.Cleanup(func() { storage.DeleteSnapshotCatalog(snapID) })

	body, err := json.Marshal(packed)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(metaDir, "sandbox_spec.json"), body, 0o644))

	return map[string]string{
		constants.MasterAnnotationPauseSnapshotID: snapID,
		constants.MasterAnnotationStorageBackend:  cow.BackendXFS,
	}
}

// A cross-node Resume replaces the whole request with the packed spec, which
// deliberately never contains the envd token. The token only survives because
// expandPauseSnapshotPackage puts Master's thin-request value back.
func TestExpandPauseSnapshotPackageRestoresEnvdAccessToken(t *testing.T) {
	ann := pauseSpecFixture(t, "snap-resume-token", &cubebox.RunCubeSandboxRequest{
		RequestID:  "req-packed",
		Containers: []*cubebox.ContainerConfig{{Id: "c1", Name: "main"}},
		Annotations: map[string]string{
			"kept": "yes",
		},
		// No EnvdAccessToken: the pause package never carries it.
	})
	ann[constants.MasterAnnotationDesiredSandboxID] = "sb-1"

	thin := &cubebox.RunCubeSandboxRequest{
		RequestID:       "req-thin",
		EnvdAccessToken: "tok-resume",
		Annotations:     ann,
	}
	require.NoError(t, expandPauseSnapshotPackage(thin))

	assert.Equal(t, "tok-resume", thin.GetEnvdAccessToken(),
		"the token must come from Master's thin request, not the pause package")
	assert.Equal(t, "req-thin", thin.GetRequestID(), "the packed request ID must not win")
	assert.Equal(t, "yes", thin.GetAnnotations()["kept"])
	require.Len(t, thin.GetContainers(), 1)
}

// Resume stores the expanded request as the new OriginalRequest when a restart
// policy is configured. The token must be in it, otherwise a restart would
// bring up a fresh envd with no token, leaving it unprotected.
func TestResumeOriginalRequestKeepsEnvdAccessToken(t *testing.T) {
	const (
		sid       = "sb-resume-orig"
		snapID    = "snap-resume-orig"
		envdToken = "tok-resume-orig"
	)
	// Before pause the sandbox's OriginalRequest holds the token (kept for
	// restarts), and the pause package derived from it drops the token.
	sb := &cubeboxstore.CubeBox{
		Metadata:           cubeboxstore.Metadata{ID: sid, SandboxID: sid},
		FirstContainerName: "c1",
		ContainersMap: &cubeboxstore.ContainersMap{
			ContainerMap: map[string]*cubeboxstore.Container{
				"c1": {Metadata: cubeboxstore.Metadata{
					ID: "c1", Name: "main", Config: &cubebox.ContainerConfig{Id: "c1", Name: "main"},
				}},
			},
		},
	}
	require.NoError(t, sb.SetOriginalRequest(&cubebox.RunCubeSandboxRequest{
		RestartPolicy:   restartpolicy.OnFailure,
		EnvdAccessToken: envdToken,
	}))
	spec := buildPauseSandboxSpec(sb, "req-pause")
	require.Empty(t, spec.GetEnvdAccessToken())
	require.Equal(t, restartpolicy.OnFailure, spec.GetRestartPolicy())

	ann := pauseSpecFixture(t, snapID, spec)
	ann[constants.MasterAnnotationDesiredSandboxID] = sid
	thin := &cubebox.RunCubeSandboxRequest{
		RequestID:       "req-resume",
		EnvdAccessToken: envdToken,
		Annotations:     ann,
	}
	require.NoError(t, expandPauseSnapshotPackage(thin))
	require.Equal(t, envdToken, thin.GetEnvdAccessToken())

	// This is what createContainers does for a policy-bearing resume.
	require.NoError(t, sb.SetOriginalRequest(thin))
	orig, err := sb.CopyOriginalRequest()
	require.NoError(t, err)
	assert.Equal(t, envdToken, orig.GetEnvdAccessToken(),
		"a restart after resume must find the token again")
	assert.Equal(t, restartpolicy.OnFailure, orig.GetRestartPolicy())
	assert.Equal(t, "req-resume", orig.GetRequestID())
}
