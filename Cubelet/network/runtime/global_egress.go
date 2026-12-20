// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"fmt"
	"time"

	"github.com/tencentcloud/CubeSandbox/CubeNet/cubevs"
	cubeletconfig "github.com/tencentcloud/CubeSandbox/Cubelet/pkg/config"
	CubeLog "github.com/tencentcloud/CubeSandbox/pkgs/CubeLog"
)

type globalEgressConfigWatcher struct {
	notifyCh chan<- struct{}
}

func (w globalEgressConfigWatcher) OnEvent(_ *cubeletconfig.Config) {
	select {
	case w.notifyCh <- struct{}{}:
	default:
	}
}

// A slow or restarting proxy must not delay the CubeVS denylist watcher.
// Recheck immediately on Cubelet restart, on reload, and after missed updates.
func (s *NetworkController) watchEgressDNS(ctx context.Context, interval time.Duration, notifyCh <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastErr string
	for ctx.Err() == nil {
		enabled := cubeletconfig.CubeEgressDNSEnabled()
		if err := s.cubeEgressAdapter.ReconcileDNS(ctx, enabled); err != nil {
			if lastErr != err.Error() {
				CubeLog.WithContext(ctx).Warnf("CubeEgress DNS sync failed (enabled=%t), will retry: %v", enabled, err)
				lastErr = err.Error()
			}
		} else if lastErr != "" {
			CubeLog.WithContext(ctx).Infof("CubeEgress DNS sync recovered (enabled=%t)", enabled)
			lastErr = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-notifyCh:
		case <-ticker.C:
		}
	}
}

func (s *NetworkController) watchGlobalEgressPolicy(ctx context.Context, interval time.Duration, notifyCh <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-notifyCh:
		case <-ticker.C:
		}
		_ = s.syncGlobalEgressPolicy(cubeletconfig.GetGlobalEgressPolicy())
	}
}

func (s *NetworkController) syncInitialGlobalEgressPolicy(policy cubeletconfig.ResolvedGlobalEgressPolicy) error {
	if err := s.syncGlobalEgressPolicy(policy); err != nil && policy.DenyEnabled {
		return fmt.Errorf("sync initial global egress policy: %w", err)
	}
	return nil
}

func (s *NetworkController) syncGlobalEgressPolicy(policy cubeletconfig.ResolvedGlobalEgressPolicy) error {
	opts := cubevs.GlobalEgressPolicyOptions{}
	if policy.DenyEnabled {
		opts.DenyOut = policy.Spec.DenyOut
	}
	// CubeVS diffs the actual map, so an unchanged config still repairs drift
	// and partial writes without rewriting entries that already match.
	if err := s.cubevsAdapter.SyncGlobalEgressPolicy(opts); err != nil {
		if s.globalEgressLastErr != err.Error() {
			CubeLog.WithContext(context.Background()).Errorf("global egress sync failed, will retry: %v", err)
			s.globalEgressLastErr = err.Error()
		}
		return err
	}
	if s.globalEgressLastErr != "" {
		CubeLog.WithContext(context.Background()).Infof("global egress sync recovered")
		s.globalEgressLastErr = ""
	}
	return nil
}
