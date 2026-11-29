// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/log"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/errorcode"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/localcache"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/service/sandbox/types"
)

// envdAccessTokenBytes is the entropy of a generated envd access token.
const envdAccessTokenBytes = 32

var (
	setSandboxEnvdTokenFn    = localcache.SetSandboxEnvdToken
	getSandboxEnvdTokenFn    = localcache.GetSandboxEnvdToken
	deleteSandboxEnvdTokenFn = localcache.DeleteSandboxEnvdToken
)

func newEnvdAccessToken() (string, error) {
	b := make([]byte, envdAccessTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// persistEnvdAccessToken stores the token sent to Cubelet under the sandbox ID
// Cubelet assigned. The create response carries the token only after this
// succeeds, so a caller never holds a token Master cannot hand back later.
// A failure fails the create, and its failover destroy drops any key written.
func (c *createSandboxContext) persistEnvdAccessToken() error {
	token := c.cubeletReq.GetEnvdAccessToken()
	sandboxID := c.masterRsp.SandboxID
	if token == "" || sandboxID == "" {
		return nil
	}
	return setSandboxEnvdTokenFn(c.ctx, sandboxID, token)
}

// LookupEnvdAccessToken returns the envd access token of sandboxID, or "" when
// it has none (created before the feature).
func LookupEnvdAccessToken(ctx context.Context, sandboxID string) (string, error) {
	token, err := getSandboxEnvdTokenFn(ctx, sandboxID)
	if err != nil {
		return "", fmt.Errorf("read envd access token of %s: %w", sandboxID, err)
	}
	return token, nil
}

// attachEnvdAccessToken adds the sandbox's envd access token to a successful
// single-sandbox info response. A Redis failure fails the lookup: answering
// without the token would look like a sandbox that has none.
func attachEnvdAccessToken(ctx context.Context, req *types.GetCubeSandboxReq, rsp *types.GetCubeSandboxRes) {
	if req.SandboxID == "" || rsp.Ret == nil || rsp.Ret.RetCode != int(errorcode.ErrorCode_Success) {
		return
	}
	item := findSandboxData(rsp.Data, req.SandboxID)
	if item == nil {
		return
	}
	token, err := LookupEnvdAccessToken(ctx, req.SandboxID)
	if err != nil {
		rsp.Ret.RetCode = int(errorcode.ErrorCode_DBError)
		rsp.Ret.RetMsg = err.Error()
		rsp.Data = nil
		return
	}
	item.EnvdAccessToken = token
}

// redactSandboxInfoRes returns rsp for logging with envd tokens replaced.
func redactSandboxInfoRes(rsp *types.GetCubeSandboxRes) *types.GetCubeSandboxRes {
	if rsp == nil {
		return nil
	}
	out := *rsp
	out.Data = make([]*types.SandboxData, len(rsp.Data))
	for i, item := range rsp.Data {
		if item == nil || item.EnvdAccessToken == "" {
			out.Data[i] = item
			continue
		}
		cp := *item
		cp.EnvdAccessToken = redactToken(cp.EnvdAccessToken)
		out.Data[i] = &cp
	}
	return &out
}

// releaseEnvdAccessToken drops the token of a destroyed sandbox. Best-effort:
// a leftover key belongs to a sandbox that no longer exists, so its token
// opens nothing, and failing the destroy over it would only make it retry.
func releaseEnvdAccessToken(ctx context.Context, sandboxID string) {
	if sandboxID == "" {
		return
	}
	if err := deleteSandboxEnvdTokenFn(ctx, sandboxID); err != nil {
		log.G(ctx).Warnf("delete envd access token of %s: %v", sandboxID, err)
	}
}
