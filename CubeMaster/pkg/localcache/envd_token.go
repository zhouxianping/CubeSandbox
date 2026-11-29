// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

package localcache

import (
	"context"
	"errors"
	"time"

	"github.com/gomodule/redigo/redis"

	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/rediskey"
	"github.com/tencentcloud/CubeSandbox/CubeMaster/pkg/base/wrapredis"
)

// SetSandboxEnvdToken stores the envd access token of sandboxID. No TTL.
func SetSandboxEnvdToken(ctx context.Context, sandboxID, token string) (err error) {
	key := rediskey.SandboxEnvdToken(sandboxID)
	start := time.Now()
	defer func() { traceRedis(ctx, "SetSandboxEnvdToken", "SET", key, start, err) }()
	_, err = wrapredis.GetRedis().Do("SET", key, token)
	return err
}

// GetSandboxEnvdToken returns the envd access token of sandboxID, or "" when
// the sandbox has none (e.g. it predates the feature).
func GetSandboxEnvdToken(ctx context.Context, sandboxID string) (token string, err error) {
	key := rediskey.SandboxEnvdToken(sandboxID)
	start := time.Now()
	defer func() { traceRedis(ctx, "GetSandboxEnvdToken", "GET", key, start, err) }()
	token, err = redis.String(wrapredis.GetRedis().Do("GET", key))
	if errors.Is(err, redis.ErrNil) {
		return "", nil
	}
	return token, err
}

// DeleteSandboxEnvdToken drops the envd access token of sandboxID.
func DeleteSandboxEnvdToken(ctx context.Context, sandboxID string) (err error) {
	key := rediskey.SandboxEnvdToken(sandboxID)
	start := time.Now()
	defer func() { traceRedis(ctx, "DeleteSandboxEnvdToken", "DEL", key, start, err) }()
	_, err = wrapredis.GetRedis().Do("DEL", key)
	return err
}
