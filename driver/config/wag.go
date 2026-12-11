// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"time"
)

func (p *DefaultProvider) WAGEnabled(ctx context.Context) bool {
	return p.getProvider(ctx).Bool("oauth2.grant.wag.enabled")
}

func (p *DefaultProvider) WAGMaxAssertionLifespan(ctx context.Context) time.Duration {
	return p.getProvider(ctx).DurationF("oauth2.grant.wag.max_assertion_lifespan", 5*time.Minute)
}

func (p *DefaultProvider) WAGClockSkew(ctx context.Context) time.Duration {
	return p.getProvider(ctx).DurationF("oauth2.grant.wag.clock_skew", 30*time.Second)
}

func (p *DefaultProvider) WAGAccessTokenTTL(ctx context.Context) time.Duration {
	return p.getProvider(ctx).DurationF("ttl.wag_access_token", 5*time.Minute)
}

func (p *DefaultProvider) WAGErrorURI(ctx context.Context) string {
	return p.getProvider(ctx).String("oauth2.grant.wag.error_uri")
}
