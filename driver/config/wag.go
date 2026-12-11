// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"time"
)

// Bounds for the workload grant durations. Configured values outside these
// ranges are clamped, so a typo such as "5h" for "5m" cannot widen the replay
// window, the accepted clock drift or the lifetime of workload tokens.
const (
	WAGMaxAssertionLifespanLimit = time.Hour
	WAGClockSkewLimit            = 5 * time.Minute
	WAGAccessTokenTTLLimit       = time.Hour
)

func clampDuration(v, lower, upper time.Duration) time.Duration {
	return min(max(v, lower), upper)
}

func (p *DefaultProvider) WAGEnabled(ctx context.Context) bool {
	return p.getProvider(ctx).Bool("oauth2.grant.wag.enabled")
}

// WAGMaxAssertionLifespan is the largest accepted exp - iat, between 1s and 1h.
func (p *DefaultProvider) WAGMaxAssertionLifespan(ctx context.Context) time.Duration {
	return clampDuration(p.getProvider(ctx).DurationF("oauth2.grant.wag.max_assertion_lifespan", 5*time.Minute), time.Second, WAGMaxAssertionLifespanLimit)
}

// WAGClockSkew is the tolerated drift for iat and nbf, between 0 and 5m.
func (p *DefaultProvider) WAGClockSkew(ctx context.Context) time.Duration {
	return clampDuration(p.getProvider(ctx).DurationF("oauth2.grant.wag.clock_skew", 30*time.Second), 0, WAGClockSkewLimit)
}

// WAGAccessTokenTTL is the lifetime cap of workload-owned tokens, between 1s and 1h.
func (p *DefaultProvider) WAGAccessTokenTTL(ctx context.Context) time.Duration {
	return clampDuration(p.getProvider(ctx).DurationF("ttl.wag_access_token", 5*time.Minute), time.Second, WAGAccessTokenTTLLimit)
}

func (p *DefaultProvider) WAGErrorURI(ctx context.Context) string {
	return p.getProvider(ctx).String("oauth2.grant.wag.error_uri")
}
