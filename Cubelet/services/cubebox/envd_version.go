// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package cubebox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/google/uuid"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/log"
)

const (
	envdVersionExecIDPrefix = "cubesandbox-internal-probe-"
	// envdVersionExecTimeout caps the in-guest `envd --version` probe so a hung
	// or unresponsive guest can never stall snapshot/commit.
	envdVersionExecTimeout = 5 * time.Second
	// envdVersionOutputLimit bounds the captured stdout/stderr to defend against
	// an image that floods the probe with output.
	envdVersionOutputLimit = 4 << 10 // 4 KiB
)

// envdSemverRe extracts a semantic version (major.minor.patch) from arbitrary
// `envd --version` output.
var envdSemverRe = regexp.MustCompile(`\d+\.\d+\.\d+`)

// boundedBuffer is a concurrency-safe io.Writer that retains at most limit bytes
// and silently discards the rest.
type boundedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if remain := b.limit - b.buf.Len(); remain > 0 {
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	// Always report a full write so the IO copy loop never blocks/errors once
	// the cap is reached.
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runProbeCall runs fn in a goroutine so a blocking containerd/shim RPC cannot
// stall the snapshot/commit path past execCtx's deadline.
func runProbeCall[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	type probeResult struct {
		value T
		err   error
	}
	done := make(chan probeResult, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				var zero T
				done <- probeResult{value: zero, err: fmt.Errorf("probe panic: %v", r)}
			}
		}()
		v, err := fn()
		done <- probeResult{value: v, err: err}
	}()
	select {
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	case r := <-done:
		return r.value, r.err
	}
}

func probeCallTimedOut(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// killProbeProcess sends SIGKILL and, when statusCh is available, waits for the
// exec to reap so the deferred Delete does not race a still-running process.
func killProbeProcess(process containerd.Process, statusCh <-chan containerd.ExitStatus, logger *log.CubeWrapperLogEntry) {
	_ = process.Kill(context.Background(), syscall.SIGKILL)
	if statusCh == nil {
		return
	}
	select {
	case <-statusCh:
	case <-time.After(envdVersionExecTimeout):
		logger.Warnf("guest probe: exec did not reap after kill")
	}
}

// abortProbe logs a wait/start failure and best-effort kills the probe process.
func abortProbe(process containerd.Process, statusCh <-chan containerd.ExitStatus, logger *log.CubeWrapperLogEntry, phase string, err error) {
	if probeCallTimedOut(err) {
		logger.Warnf("guest probe: %s timed out: %v", phase, err)
	} else {
		logger.Warnf("guest probe: %s failed: %v", phase, err)
	}
	killProbeProcess(process, statusCh, logger)
}

// collectEnvdVersion runs `envd --version` inside the running guest of sandboxID
// via containerd task.Exec and returns the parsed semantic version.
//
// It is strictly best-effort: any failure, timeout, non-zero exit, or malformed
// output yields "" (the caller falls back to a default) and a warning log; it
// never returns an error and never interrupts the snapshot/commit main flow.
//
// Security: the command always executes inside the microVM guest (task.Exec),
// never on the host, so an untrusted custom-image binary stays confined to the
// sandbox.
func (s *service) collectEnvdVersion(ctx context.Context, sandboxID string) string {
	out, ok := s.execGuestProbe(ctx, sandboxID, "collect envd version", []string{"envd", "--version"})
	if !ok {
		return ""
	}
	logger := log.G(ctx).WithField("sandboxID", sandboxID)
	version := envdSemverRe.FindString(out)
	if version == "" {
		logger.Warnf("collect envd version: no semver in output (out=%q)", out)
		return ""
	}
	logger.Infof("collect envd version: %s", version)
	return version
}

// envdSandboxMarker is written by envd at startup with !isNotFC: "true" when
// it runs in sandbox mode and checks access-token changes against MMDS.
const envdSandboxMarker = "/run/e2b/.E2B_SANDBOX"

const (
	// envd starts in the background from the container entrypoint, with no
	// ordering guarantee against the template's declared readiness probe
	// (which watches the app server, not envd's 49983). Poll briefly for the
	// marker so a snapshot taken right after readiness still captures it.
	envdMarkerProbeAttempts = 10
	envdMarkerProbeInterval = 300 * time.Millisecond
)

// collectEnvdSandboxMode reads envd's sandbox marker inside the guest. It
// returns "true" or "false", or "" when the marker is missing or unreadable
// (no envd, an envd that predates the marker, or a failed probe). Callers
// must treat "" like "false". Best-effort in the same way as
// collectEnvdVersion.
func (s *service) collectEnvdSandboxMode(ctx context.Context, sandboxID string) string {
	logger := log.G(ctx).WithField("sandboxID", sandboxID)
	for attempt := 0; attempt < envdMarkerProbeAttempts; attempt++ {
		out, ok := s.execGuestProbe(ctx, sandboxID, "collect envd sandbox mode", []string{"cat", envdSandboxMarker})
		switch mode := strings.TrimSpace(out); {
		case ok && mode == "true", ok && mode == "false":
			logger.Infof("collect envd sandbox mode: %s (attempt %d)", mode, attempt+1)
			return mode
		default:
			// The marker may not exist yet because envd starts in the
			// background. Keep the last output for diagnostics.
			if attempt == envdMarkerProbeAttempts-1 {
				logger.Warnf("collect envd sandbox mode: unexpected marker content after %d attempts (out=%q, ok=%v)",
					envdMarkerProbeAttempts, out, ok)
				return ""
			}
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(envdMarkerProbeInterval):
		}
	}
	return ""
}

// execGuestProbe runs args in the guest of sandboxID with the main
// container's process spec and returns its combined output. ok is false on
// any failure, timeout or non-zero exit; it never panics into the caller.
func (s *service) execGuestProbe(ctx context.Context, sandboxID, what string, args []string) (out string, ok bool) {
	logger := log.G(ctx).WithField("sandboxID", sandboxID)

	// Self-contained panic guard: this runs inside the AppSnapshot/CommitSandbox
	// success path, so a panic here must NOT bubble up and fail an already-good
	// snapshot.
	defer func() {
		if r := recover(); r != nil {
			logger.Warnf("%s: recovered from panic: %v", what, r)
			out, ok = "", false
		}
	}()

	cb, err := s.cubeboxMgr.cubeboxManger.Get(ctx, sandboxID)
	if err != nil {
		logger.Warnf("%s: get cubebox failed: %v", what, err)
		return "", false
	}
	ns := cb.Namespace
	if ns == "" {
		ns = namespaces.Default
	}
	execCtx, cancel := context.WithTimeout(namespaces.WithNamespace(ctx, ns), envdVersionExecTimeout)
	defer cancel()

	container, err := s.cubeboxMgr.client.LoadContainer(execCtx, sandboxID)
	if err != nil {
		logger.Warnf("%s: load container failed: %v", what, err)
		return "", false
	}
	task, err := container.Task(execCtx, nil)
	if err != nil {
		logger.Warnf("%s: get task failed: %v", what, err)
		return "", false
	}
	spec, err := container.Spec(execCtx)
	if err != nil {
		logger.Warnf("%s: get container spec failed: %v", what, err)
		return "", false
	}
	if spec.Process == nil {
		logger.Warnf("%s: container spec has no process", what)
		return "", false
	}
	pspecCopy := *spec.Process
	pspecCopy.Env = append([]string{}, spec.Process.Env...)
	pspec := &pspecCopy
	pspec.Terminal = true
	pspec.Args = args

	stdout := &boundedBuffer{limit: envdVersionOutputLimit}
	execID := envdVersionExecIDPrefix + uuid.New().String()
	process, err := runProbeCall(execCtx, func() (containerd.Process, error) {
		// A terminal merges stderr into stdout. Do not request a separate stderr
		// FIFO: containerd does not create one for terminal IO, while passfd would
		// otherwise try to open the non-existent path when the process starts.
		return task.Exec(execCtx, execID, pspec, cio.NewCreator(cio.WithStreams(nil, stdout, nil), cio.WithTerminal))
	})
	if err != nil {
		if probeCallTimedOut(err) {
			logger.Warnf("%s: exec timed out: %v", what, err)
		} else {
			logger.Warnf("%s: exec failed: %v", what, err)
		}
		return "", false
	}
	defer func() {
		deleteCtx := namespaces.WithNamespace(context.Background(), ns)
		if _, derr := process.Delete(deleteCtx); derr != nil {
			logger.Warnf("%s: delete exec process failed: %v", what, derr)
		}
	}()

	statusCh, err := runProbeCall(execCtx, func() (<-chan containerd.ExitStatus, error) {
		return process.Wait(execCtx)
	})
	if err != nil {
		abortProbe(process, nil, logger, "wait", err)
		return "", false
	}
	_, err = runProbeCall(execCtx, func() (struct{}, error) {
		return struct{}{}, process.Start(execCtx)
	})
	if err != nil {
		abortProbe(process, statusCh, logger, "start", err)
		return "", false
	}

	select {
	case <-execCtx.Done():
		killProbeProcess(process, statusCh, logger)
		logger.Warnf("%s: timed out after %s", what, envdVersionExecTimeout)
		return "", false
	case status := <-statusCh:
		if code, _, serr := status.Result(); serr != nil || code != 0 {
			logger.Warnf("%s: non-zero exit (code=%d err=%v)", what, code, serr)
			return "", false
		}
	}
	return stdout.String(), true
}
