// Package clientrequestredis adapts Redis primitives to the client-request
// service ports.
package clientrequestredis

import (
	"context"

	internalredis "github.com/NJUPT-SAST/sast-link-backend-v2/internal/redis"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
)

// EndpointLimiter adapts the shared fixed-window limiter to the request flow's
// per-applicant submit throttle.
type EndpointLimiter struct {
	Limiter internalredis.FixedWindowLimiter
}

func (l EndpointLimiter) Allow(ctx context.Context, endpoint, subject string) (adminclient.LimitResult, error) {
	result, err := l.Limiter.Allow(ctx, endpoint, subject)
	if err != nil {
		return adminclient.LimitResult{}, err
	}
	return adminclient.LimitResult{Allowed: result.Allowed, RetryAfter: result.RetryAfter}, nil
}
