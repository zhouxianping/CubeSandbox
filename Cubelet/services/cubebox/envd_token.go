// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package cubebox

import (
	"google.golang.org/protobuf/proto"

	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/constants"
	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/mmds"
	cubeboxstore "github.com/tencentcloud/CubeSandbox/Cubelet/pkg/store/cubebox"
	"github.com/tencentcloud/CubeSandbox/pkgs/proto/services/cubebox/v1"
)

const redactedSecret = "<redacted>"

// redactRunRequest returns req for logging: a copy without the envd access
// token, or req itself when it carries none.
func redactRunRequest(req *cubebox.RunCubeSandboxRequest) *cubebox.RunCubeSandboxRequest {
	if req.GetEnvdAccessToken() == "" {
		return req
	}
	out := proto.Clone(req).(*cubebox.RunCubeSandboxRequest)
	out.EnvdAccessToken = redactedSecret
	return out
}

// registerSandboxMMDS publishes the metadata the guest at sb.IP reads from
// 169.254.169.254. Every sandbox is published, with or without a token, so a
// restarted envd finds the hash and refuses an /init that does not match it.
func registerSandboxMMDS(sb *cubeboxstore.CubeBox) {
	if sb == nil || sb.IP == "" {
		return
	}
	mmds.Default().Set(sb.IP, mmds.Entry{
		SandboxID:       sb.ID,
		TemplateID:      sb.Annotations[constants.MasterAnnotationAppSnapshotTemplateID],
		AccessTokenHash: sb.EnvdAccessTokenHash,
	})
}

// recoverSandboxMMDS republishes live sandboxes after a Cubelet restart. A
// paused sandbox has no guest on this node until resume publishes it again.
func recoverSandboxMMDS(boxes []*cubeboxstore.CubeBox) {
	for _, sb := range boxes {
		if sb == nil || sb.UserMarkDeletedTime != nil || sb.IsPaused() {
			continue
		}
		registerSandboxMMDS(sb)
	}
}
