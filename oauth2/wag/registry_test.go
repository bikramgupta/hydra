// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package wag_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
	"github.com/gofrs/uuid"
	hydra "github.com/ory/hydra-client-go/v2"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/hydra/v2/oauth2/trust"
	"github.com/ory/hydra/v2/oauth2/wag"
	"github.com/ory/hydra/v2/persistence/sql"
	"github.com/ory/x/configx"
	"github.com/ory/x/dbal"
	"github.com/ory/x/httprouterx"
	"github.com/stretchr/testify/require"
)

func TestProviderLifecycle(t *testing.T) {
	dsns := map[string]string{
		"sqlite": dbal.NewSQLiteTestDatabase(t),
	}
	if !testing.Short() {
		dsns["postgres"], dsns["mysql"], dsns["cockroach"] = testhelpers.ConnectDatabasesURLs(t)
	}

	for db, dsn := range dsns {
		t.Run("db="+db, func(t *testing.T) {
			ctx := t.Context()
			reg := testhelpers.NewRegistrySQLFromURL(t, dsn, true, true)
			now := time.Unix(1700000100, 400_000_000).UTC()
			reg.Persister().(*sql.Persister).SetWAGClock(func() time.Time { return now })
			store := reg.WAGStore()

			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			jwk := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "first", Algorithm: "ES256", Use: "sig"}
			marshalKeys := func() json.RawMessage {
				keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
				require.NoError(t, err)
				return keys
			}

			input := wag.CreateProvider{
				Issuer:   "https://workload.example",
				Selector: &wag.Selector{Claim: "tenant", Value: "acme"},
				Policy: wag.Policy{{
					Resource: "https://api.example/tickets",
					Rules:    []wag.Rule{{Claim: "role", Value: "reader", Scopes: []string{"read"}}},
				}},
				JWKS: marshalKeys(),
			}
			first, err := store.CreateWAGProvider(ctx, input)
			require.NoError(t, err)
			require.True(t, first.Enabled)
			require.Zero(t, first.IssuedAtFloor)

			input.JWKS = nil
			_, err = store.CreateWAGProvider(ctx, input)
			require.Error(t, err)

			input.Selector.Value = "Acme"
			second, err := store.CreateWAGProvider(ctx, input)
			require.NoError(t, err)
			require.NotEqual(t, first.ID, second.ID)
			require.Zero(t, second.IssuedAtFloor)

			in, err := store.MatchWAGProvider(ctx, input.Issuer, map[string]interface{}{"tenant": "Acme"})
			require.NoError(t, err)
			require.Equal(t, second.ID, in.ID)

			_, err = store.MatchWAGProvider(ctx, input.Issuer, map[string]interface{}{"tenant": []string{"Acme"}})
			require.Error(t, err)
			_, err = store.MatchWAGProvider(ctx, input.Issuer, nil)
			require.Error(t, err)

			list, err := store.ListWAGProviders(ctx, "", 100)
			require.NoError(t, err)
			require.Len(t, list, 2)

			legacy := trust.Grant{
				ID:        uuid.Must(uuid.NewV4()),
				Issuer:    input.Issuer,
				Subject:   "agent",
				PublicKey: trust.PublicKey{Set: input.Issuer, KeyID: jwk.KeyID},
				CreatedAt: now,
				ExpiresAt: now.Add(time.Hour),
			}
			require.Error(t, reg.GrantManager().CreateGrant(ctx, legacy, jwk))
			reserved, err := store.IsWAGIssuerReserved(ctx, input.Issuer)
			require.NoError(t, err)
			require.True(t, reserved)

			f := false
			changed, err := store.UpdateWAGProvider(ctx, first.ID, wag.UpdateProvider{Policy: input.Policy, Enabled: &f})
			require.NoError(t, err)
			require.Greater(t, changed.Generation, first.Generation)
			_, err = store.MatchWAGProvider(ctx, input.Issuer, map[string]interface{}{"tenant": "acme"})
			require.Error(t, err)

			jwk.KeyID = "second"
			rotated, err := store.RotateWAGKeys(ctx, first.ID, marshalKeys())
			require.NoError(t, err)
			other, err := store.GetWAGProvider(ctx, second.ID)
			require.NoError(t, err)
			require.Equal(t, rotated.KeyGeneration, other.KeyGeneration)

			// Deleting "acme" at Unix second 1700000100 sets floor = 1700000101 on recreated "acme",
			// while sibling partition "beta" created immediately afterward gets floor = 0.
			require.NoError(t, store.DeleteWAGProvider(ctx, first.ID))
			_, err = store.GetWAGIssuer(ctx, input.Issuer)
			require.NoError(t, err)

			input.Selector.Value = "beta"
			sibling, err := store.CreateWAGProvider(ctx, input)
			require.NoError(t, err)
			require.Zero(t, sibling.IssuedAtFloor)
			require.NoError(t, store.DeleteWAGProvider(ctx, sibling.ID))

			input.Selector.Value = "acme"
			recreated, err := store.CreateWAGProvider(ctx, input)
			require.NoError(t, err)
			require.NotEqual(t, first.ID, recreated.ID)
			require.Equal(t, now.Unix()+1, recreated.IssuedAtFloor)

			require.NoError(t, store.DeleteWAGProvider(ctx, second.ID))
			require.NoError(t, store.DeleteWAGProvider(ctx, recreated.ID))
			_, err = store.GetWAGIssuer(ctx, input.Issuer)
			require.Error(t, err)

			// Family transfer and partition mode changes are blocked while assertions drain.
			require.Error(t, store.TransferWAGIssuer(ctx, input.Issuer, "legacy"))
			_, err = store.CreateWAGProvider(ctx, wag.CreateProvider{
				Issuer: input.Issuer,
				Policy: input.Policy,
				JWKS:   marshalKeys(),
			})
			require.Error(t, err)

			// Advance past max_assertion_lifespan (5m) + clock_skew (30s) + 1s.
			now = now.Add(5*time.Minute + 30*time.Second + 2*time.Second)
			require.NoError(t, store.TransferWAGIssuer(ctx, input.Issuer, "legacy"))
			reserved, err = store.IsWAGIssuerReserved(ctx, input.Issuer)
			require.NoError(t, err)
			require.False(t, reserved)
			legacy.PublicKey.KeyID = jwk.KeyID
			require.NoError(t, reg.GrantManager().CreateGrant(ctx, legacy, jwk))
		})
	}
}

func TestProviderMigrationsAndGuardedRollback(t *testing.T) {
	dsns := map[string]string{
		"sqlite": dbal.NewSQLiteTestDatabase(t),
	}
	if !testing.Short() {
		dsns["postgres"], dsns["mysql"], dsns["cockroach"] = testhelpers.ConnectDatabasesURLs(t)
	}

	for db, dsn := range dsns {
		t.Run("db="+db, func(t *testing.T) {
			ctx := t.Context()
			reg := testhelpers.NewRegistrySQLFromURL(t, dsn, false, false)
			require.NoError(t, reg.Migrator().MigrateUp(ctx))
			require.NoError(t, reg.InitNetwork(ctx))

			now := time.Unix(1700000200, 0).UTC()
			reg.Persister().(*sql.Persister).SetWAGClock(func() time.Time { return now })

			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			jwk := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}
			rawJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
			require.NoError(t, err)

			// Seed two legacy grants sharing one issuer, roll back PR 1 migration, and re-apply to test backfill.
			const sharedLegacyIssuer = "https://legacy-backfill.example"
			for _, sub := range []string{"sub-1", "sub-2"} {
				require.NoError(t, reg.GrantManager().CreateGrant(ctx, trust.Grant{
					ID:        uuid.Must(uuid.NewV4()),
					Issuer:    sharedLegacyIssuer,
					Subject:   sub,
					PublicKey: trust.PublicKey{Set: sharedLegacyIssuer, KeyID: jwk.KeyID},
					CreatedAt: now,
					ExpiresAt: now.Add(time.Hour),
				}, jwk))
			}
			require.NoError(t, reg.Migrator().MigrateDown(ctx, 5))
			require.NoError(t, reg.Migrator().MigrateUp(ctx))

			// Backfilled legacy issuer blocks WAG registration for that exact issuer.
			_, err = reg.WAGStore().CreateWAGProvider(ctx, wag.CreateProvider{
				Issuer: sharedLegacyIssuer,
				Policy: wag.Policy{{Resource: "https://api.example/v1", Rules: []wag.Rule{{Claim: "role", Value: "r", Scopes: []string{"s"}}}}},
				JWKS:   rawJWKS,
			})
			require.Error(t, err)

			// Registering a WAG provider causes MigrateDown to fail before dropping any WAG data.
			created, err := reg.WAGStore().CreateWAGProvider(ctx, wag.CreateProvider{
				Issuer: "https://wag-rollback.example",
				Policy: wag.Policy{{Resource: "https://api.example/v1", Rules: []wag.Rule{{Claim: "role", Value: "r", Scopes: []string{"s"}}}}},
				JWKS:   rawJWKS,
			})
			require.NoError(t, err)

			require.Error(t, reg.Migrator().MigrateDown(ctx, 5))
			stillThere, err := reg.WAGStore().GetWAGProvider(ctx, created.ID)
			require.NoError(t, err)
			require.Equal(t, created.ID, stillThere.ID)
			require.NoError(t, reg.Migrator().MigrateUp(ctx))

			// After deleting the WAG provider, draining, and transferring to legacy, rollback succeeds cleanly.
			require.NoError(t, reg.WAGStore().DeleteWAGProvider(ctx, created.ID))
			now = now.Add(6 * time.Minute)
			require.NoError(t, reg.WAGStore().TransferWAGIssuer(ctx, created.Issuer, "legacy"))
			require.NoError(t, reg.Migrator().MigrateDown(ctx, 5))
			require.NoError(t, reg.Migrator().MigrateUp(ctx))
		})
	}
}

func TestProviderAdminRoutes(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		r := testhelpers.NewRegistryMemory(t, driver.WithConfigOptions(configx.WithValue("oauth2.grant.wag.enabled", enabled)))
		router := httprouterx.NewRouterAdminWithPrefix()
		wag.NewHandler(r).SetRoutes(router)
		call := func(method, body string) int {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(method, "/admin/workload-identity-providers", bytes.NewBufferString(body)))
			return response.Code
		}
		if enabled {
			require.Equal(t, http.StatusOK, call(http.MethodGet, ""))
			require.Equal(t, http.StatusBadRequest, call(http.MethodPost, "{}"))

			srv := httptest.NewServer(router)
			defer srv.Close()
			cfg := hydra.NewConfiguration()
			cfg.Servers = hydra.ServerConfigurations{{URL: srv.URL}}
			sdk := hydra.NewAPIClient(cfg)

			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			rawKey, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "sdk-k1", Algorithm: "ES256", Use: "sig"})
			require.NoError(t, err)
			var sdkKey hydra.JsonWebKey
			require.NoError(t, json.Unmarshal(rawKey, &sdkKey))

			created, resp, err := sdk.OAuth2API.CreateWorkloadIdentityProvider(t.Context()).CreateWorkloadIdentityProvider(hydra.CreateWorkloadIdentityProvider{
				Issuer: "https://sdk-workload.example",
				Jwks:   &hydra.JsonWebKeySet{Keys: []hydra.JsonWebKey{sdkKey}},
				Policy: []hydra.WorkloadIdentityTarget{{
					Resource: "https://api.example/tickets",
					Rules:    []hydra.WorkloadIdentityRule{{Claim: "role", Value: "reader", Scopes: []string{"tickets.read"}}},
				}},
			}).Execute()
			require.NoError(t, err)
			require.Equal(t, http.StatusCreated, resp.StatusCode)
			require.NotEmpty(t, created.Id)

			fetched, _, err := sdk.OAuth2API.GetWorkloadIdentityProvider(t.Context(), created.Id).Execute()
			require.NoError(t, err)
			require.Equal(t, created.Id, fetched.Id)

			delResp, err := sdk.OAuth2API.DeleteWorkloadIdentityProvider(t.Context(), created.Id).Execute()
			require.NoError(t, err)
			require.Equal(t, http.StatusNoContent, delResp.StatusCode)
		} else {
			require.Equal(t, http.StatusNotFound, call(http.MethodGet, ""))
		}
	}
}
