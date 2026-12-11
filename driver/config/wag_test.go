// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/ory/x/configx"
)

func TestWAGDurationBounds(t *testing.T) {
	ctx := t.Context()

	p := newProvider(t)
	assert.Equal(t, 5*time.Minute, p.WAGMaxAssertionLifespan(ctx))
	assert.Equal(t, 30*time.Second, p.WAGClockSkew(ctx))
	assert.Equal(t, 5*time.Minute, p.WAGAccessTokenTTL(ctx))

	for _, tc := range []struct {
		name                string
		lifespan, skew, ttl string
		wantLifespan        time.Duration
		wantSkew            time.Duration
		wantTTL             time.Duration
	}{
		{"within bounds", "10m", "1m", "15m", 10 * time.Minute, time.Minute, 15 * time.Minute},
		{"at the limits", "1h", "5m", "1h", time.Hour, 5 * time.Minute, time.Hour},
		{"above the limits", "720h", "24h", "8760h", time.Hour, 5 * time.Minute, time.Hour},
		{"below the floors", "0s", "-10s", "0s", time.Second, 0, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProvider(t, configx.WithValues(map[string]any{
				"oauth2.grant.wag.max_assertion_lifespan": tc.lifespan,
				"oauth2.grant.wag.clock_skew":             tc.skew,
				"ttl.wag_access_token":                    tc.ttl,
			}), configx.SkipValidation())
			assert.Equal(t, tc.wantLifespan, p.WAGMaxAssertionLifespan(ctx))
			assert.Equal(t, tc.wantSkew, p.WAGClockSkew(ctx))
			assert.Equal(t, tc.wantTTL, p.WAGAccessTokenTTL(ctx))
		})
	}
}
