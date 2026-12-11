// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package wag_test

import (
	"context"
	"encoding/json"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/hydra/v2/oauth2"
	"github.com/ory/hydra/v2/oauth2/wag"
	"github.com/ory/x/configx"
	"github.com/ory/x/dbal"
)

// rotatingStore rotates the issuer keys between the issuer key read and the
// provider match, which is the window the exchange must not trust across.
type rotatingStore struct {
	wag.Store
	rotate func()
	once   atomic.Bool
}

func (s *rotatingStore) MatchWAGProvider(ctx context.Context, issuer string, claims map[string]interface{}) (*wag.Provider, error) {
	if s.rotate != nil && s.once.CompareAndSwap(false, true) {
		s.rotate()
	}
	return s.Store.MatchWAGProvider(ctx, issuer, claims)
}

func TestWorkloadExchangeBindsVerifyingKeyGeneration(t *testing.T) {
	const (
		issuerURL = "https://hydra.example/"
		platform  = "https://platform-keyrace.example"
		resource  = "https://tickets.example/api"
	)
	ctx := t.Context()
	reg := testhelpers.NewRegistrySQLFromURL(t, dbal.NewSQLiteTestDatabase(t), true, true,
		driver.WithConfigOptions(configx.WithValues(map[string]any{
			"oauth2.grant.wag.enabled": true,
			"urls.self.issuer":         issuerURL,
		})))

	oldKey := newECSigningKey(t, "old")
	newKey := newECSigningKey(t, "new")
	oldJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{oldKey.pub}})
	require.NoError(t, err)
	newJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{newKey.pub}})
	require.NoError(t, err)

	prov, err := reg.WAGStore().CreateWAGProvider(ctx, wag.CreateProvider{
		Issuer: platform,
		JWKS:   oldJWKS,
		Policy: wag.Policy{{Resource: resource, Rules: []wag.Rule{{Claim: "roles", Value: "triage", Scopes: []string{"tickets.read"}}}}},
	})
	require.NoError(t, err)

	assertion := func() string {
		now := time.Now().UTC()
		return signCompactAssertion(t, oldKey, wag.AssertionType, "old", map[string]interface{}{
			"iss": platform, "sub": "agent/race", "aud": issuerURL,
			"iat": now.Unix(), "exp": now.Add(90 * time.Second).Unix(),
			"jti": uuid.Must(uuid.NewV4()).String(), "roles": []string{"triage"},
		})
	}
	handle := func(store wag.Store, jws string) (*fosite.AccessRequest, error) {
		h := &oauth2.WAGGrantHandler{Config: reg, Store: func() wag.Store { return store }}
		ar := fosite.NewAccessRequest(oauth2.NewSessionWithCustomClaims(ctx, reg.Config(), ""))
		ar.Form = url.Values{"grant_type": {wag.GrantType}, "assertion": {jws}, "resource": {resource}}
		return ar, h.HandleAssertionProfile(ctx, ar, nil)
	}

	t.Run("case=unchanged keys bind the verifying generation", func(t *testing.T) {
		ar, err := handle(reg.WAGStore(), assertion())
		require.NoError(t, err)
		sess := ar.GetSession().(*oauth2.Session)
		require.Equal(t, prov.KeyGeneration, sess.Workload.Issuance.KeyGeneration)
	})

	t.Run("case=rotation after key read is refused", func(t *testing.T) {
		store := &rotatingStore{Store: reg.WAGStore(), rotate: func() {
			_, err := reg.WAGStore().RotateWAGKeys(ctx, prov.ID, newJWKS)
			require.NoError(t, err)
		}}
		_, err := handle(store, assertion())
		require.Error(t, err)
		require.Equal(t, fosite.ErrInvalidGrant.ErrorField, fosite.ErrorToRFC6749Error(err).ErrorField)
		require.True(t, store.once.Load(), "rotation must have happened mid-exchange")

		// The removed key no longer verifies at all.
		_, err = handle(reg.WAGStore(), assertion())
		require.Error(t, err)
	})
}
