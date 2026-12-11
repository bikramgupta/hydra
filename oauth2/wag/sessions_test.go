// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package wag_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
	"github.com/gofrs/uuid"
	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/cmd/cli"
	"github.com/ory/hydra/v2/cmd/servercmd"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fositex"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/hydra/v2/oauth2"
	"github.com/ory/hydra/v2/oauth2/wag"
	"github.com/ory/hydra/v2/persistence/sql"
	"github.com/ory/hydra/v2/x"
	"github.com/ory/x/cmdx"
	"github.com/ory/x/configx"
	"github.com/ory/x/dbal"
	"github.com/ory/x/httprouterx"
	"github.com/ory/x/sqlxx"
	"github.com/stretchr/testify/require"
)

func createTestWAGProvider(t *testing.T, reg *driver.RegistrySQL, issuer, tenant string, withKeys bool) *wag.Provider {
	t.Helper()
	var rawJWKS json.RawMessage
	if withKeys {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		jwk := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k-" + tenant, Algorithm: "ES256", Use: "sig"}
		rawJWKS, err = json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
		require.NoError(t, err)
	}
	prov, err := reg.WAGStore().CreateWAGProvider(t.Context(), wag.CreateProvider{
		Issuer:   issuer,
		Selector: &wag.Selector{Claim: "tenant", Value: tenant},
		JWKS:     rawJWKS,
		Policy: wag.Policy{{
			Resource: "https://tickets.example/api",
			Rules:    []wag.Rule{{Claim: "roles", Value: "triage", Scopes: []string{"tickets.read"}}},
		}},
	})
	require.NoError(t, err)
	return prov
}

func TestWorkloadSessionsIntrospectionRevocationAndReplay(t *testing.T) {
	dsns := map[string]string{
		"sqlite": dbal.NewSQLiteTestDatabase(t),
	}
	if !testing.Short() {
		dsns["postgres"], dsns["mysql"], dsns["cockroach"] = testhelpers.ConnectDatabasesURLs(t)
	}

	for db, dsn := range dsns {
		t.Run("db="+db, func(t *testing.T) {
			for _, format := range []string{"opaque", "jwt"} {
				t.Run("format="+format, func(t *testing.T) {
					ctx := t.Context()
					reg := testhelpers.NewRegistrySQLFromURL(t, dsn, format == "opaque", true,
						driver.WithConfigOptions(
							configx.WithValues(map[string]any{
								"oauth2.grant.wag.enabled": true,
								"strategies.access_token":  format,
								"urls.self.issuer":         "https://hydra.example/",
							}),
						),
					)
					if format == "jwt" {
						testhelpers.MustEnsureRegistryKeys(t, reg, x.OAuth2JWTKeyName)
					}

					now := time.Now().UTC().Truncate(time.Second)
					reg.Persister().(*sql.Persister).SetWAGClock(func() time.Time { return now })

					// Register a presenter client configured with the opposite token strategy.
					opposite := "jwt"
					if format == "jwt" {
						opposite = "opaque"
					}
					presenter := &client.Client{
						ID:                      "presenter-" + format,
						Secret:                  "presenter-secret",
						GrantTypes:              sqlxx.StringSliceJSONFormat{"client_credentials", wag.GrantType},
						TokenEndpointAuthMethod: "client_secret_basic",
						Scope:                   "tickets.read",
						AccessTokenStrategy:     opposite,
					}
					require.NoError(t, reg.ClientManager().CreateClient(ctx, presenter))

					adminRouter := httprouterx.NewRouterAdminWithPrefix()
					publicRouter := httprouterx.NewRouterPublic()
					reg.RegisterAdminRoutes(adminRouter)
					reg.RegisterPublicRoutes(ctx, publicRouter)
					adminSrv := httptest.NewServer(adminRouter)
					defer adminSrv.Close()
					publicSrv := httptest.NewServer(publicRouter)
					defer publicSrv.Close()

					issuer := "https://workloads-" + format + ".example"
					first := createTestWAGProvider(t, reg, issuer, "Team", true)
					second := createTestWAGProvider(t, reg, issuer, "team", false)

					mintWorkloadToken := func(prov *wag.Provider, rawSub string) string {
						derived := "wag:v1:test-" + prov.ID.String()[:8] + "-" + rawSub
						sess := oauth2.NewSessionWithCustomClaims(ctx, reg.Config(), derived)
						sess.DefaultSession.Claims.Issuer = reg.Config().IssuerURL(ctx).String()
						sess.DefaultSession.Claims.IssuedAt = now
						sess.SetExpiresAt(fosite.AccessToken, now.Add(2*time.Minute))
						if format == "jwt" {
							kid, err := reg.AccessTokenJWTSigner().GetPublicKeyID(ctx)
							require.NoError(t, err)
							sess.KID = kid
						}
						sess.AllowedTopLevelClaims = []string{"wip", "workload_subject", "custom_claim"}
						sess.PreserveExtClaims = true
						sess.Extra = map[string]interface{}{
							"custom_claim":     "ok",
							"wip":              "forged-wip",
							"workload_subject": "forged-sub",
						}
						sess.Workload = &oauth2.WorkloadSession{
							ProviderID:      prov.ID.String(),
							Generation:      prov.Generation,
							WorkloadSubject: rawSub,
							PresenterID:     presenter.ID,
						}

						if format == "jwt" {
							jwtMap := sess.GetJWTClaims().ToMapClaims()
							require.Equal(t, prov.ID.String(), jwtMap["wip"])
							require.NotContains(t, jwtMap, "client_id")
							require.NotContains(t, jwtMap, "workload_subject")
							if ext, ok := jwtMap["ext"].(map[string]interface{}); ok {
								require.NotContains(t, ext, "wip")
								require.NotContains(t, ext, "workload_subject")
							}
						}

						req := fosite.NewAccessRequest(sess)
						req.ID = uuid.Must(uuid.NewV4()).String()
						req.RequestedAt = now
						// Attach presenter client before GenerateAccessToken to verify TokenStrategy ignores its opposite strategy override.
						req.Client = presenter
						req.GrantScope("tickets.read")
						req.GrantAudience("https://tickets.example/api")
						req.Form = url.Values{
							"grant_type":    {wag.GrantType},
							"resource":      {"https://tickets.example/api"},
							"assertion":     {"secret-compact-jws"},
							"client_id":     {presenter.ID},
							"client_secret": {"presenter-secret"},
						}

						token, sig, err := fositex.NewTokenStrategy(reg).GenerateAccessToken(ctx, req)
						require.NoError(t, err)
						if format == "jwt" {
							require.Len(t, strings.Split(token, "."), 3)
						} else {
							require.Len(t, strings.Split(token, "."), 2)
						}
						require.NoError(t, reg.OAuth2Storage().CreateAccessTokenSession(ctx, sig, req))

						// Verify raw assertion and presenter client_id were stripped from persisted form_data.
						var storedForm string
						require.NoError(t, reg.Persister().Connection(ctx).RawQuery(
							"SELECT form_data FROM hydra_oauth2_access WHERE nid=? AND request_id=?",
							reg.Persister().NetworkID(ctx), req.ID,
						).First(&storedForm))
						require.NotContains(t, storedForm, "secret-compact-jws")
						require.NotContains(t, storedForm, "client_id")
						require.NotContains(t, storedForm, "client_secret")

						return token
					}

					introspect := func(token string) map[string]interface{} {
						resp, err := http.PostForm(adminSrv.URL+"/admin/oauth2/introspect", url.Values{"token": {token}})
						require.NoError(t, err)
						defer resp.Body.Close()
						require.Equal(t, http.StatusOK, resp.StatusCode)
						var body map[string]interface{}
						require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
						return body
					}

					tok1 := mintWorkloadToken(first, "spiffe://acme/agent-1")
					tok2 := mintWorkloadToken(second, "spiffe://acme/agent-1")

					// Measure introspection latency with generation check (T4).
					startInspect := time.Now()
					data1 := introspect(tok1)
					t.Logf("WAG introspection latency (%s/%s): %s", db, format, time.Since(startInspect))
					require.Equal(t, true, data1["active"])
					require.Equal(t, first.ID.String(), data1["wip"])
					require.Equal(t, "spiffe://acme/agent-1", data1["workload_subject"])
					require.NotContains(t, data1, "client_id")

					// RFC 7009 /oauth2/revoke authenticated as presenter must NOT revoke a WIP-owned token.
					revReq, err := http.NewRequest(http.MethodPost, publicSrv.URL+"/oauth2/revoke", strings.NewReader(url.Values{"token": {tok1}}.Encode()))
					require.NoError(t, err)
					revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					revReq.SetBasicAuth(presenter.ID, "presenter-secret")
					revResp, err := http.DefaultClient.Do(revReq)
					require.NoError(t, err)
					revResp.Body.Close()
					require.Equal(t, http.StatusOK, revResp.StatusCode)
					require.Equal(t, true, introspect(tok1)["active"])

					// Bulk client token deletion must leave WIP-owned tokens intact.
					require.NoError(t, reg.OAuth2Storage().DeleteAccessTokens(ctx, presenter.ID))
					require.NoError(t, reg.OAuth2Storage().DeleteAccessTokens(ctx, ""))
					require.Equal(t, true, introspect(tok1)["active"])

					// Disabling WIP 1 immediately invalidates both opaque and JWT tokens at introspection while preserving sibling WIP 2.
					disabled := false
					_, err = reg.WAGStore().UpdateWAGProvider(ctx, first.ID, wag.UpdateProvider{Policy: first.Policy, Enabled: &disabled})
					require.NoError(t, err)
					require.Equal(t, false, introspect(tok1)["active"])
					require.Equal(t, true, introspect(tok2)["active"])

					// Re-enabling WIP 1 does NOT reactivate old generation tokens, only new generation tokens.
					reenabled := true
					refreshed, err := reg.WAGStore().UpdateWAGProvider(ctx, first.ID, wag.UpdateProvider{Policy: first.Policy, Enabled: &reenabled})
					require.NoError(t, err)
					require.Equal(t, false, introspect(tok1)["active"])
					tok1NewGen := mintWorkloadToken(refreshed, "spiffe://acme/agent-1")
					require.Equal(t, true, introspect(tok1NewGen)["active"])

					// Scoped replay survives provider delete/recreate, isolates case-distinct partitions, and is pruned by janitor.
					exp := now.Add(2 * time.Minute)
					require.NoError(t, reg.WAGStore().ConsumeWAGAssertion(ctx, issuer, first.Selector, "jti-shared", exp))
					used, err := reg.WAGStore().IsWAGAssertionUsed(ctx, issuer, first.Selector, "jti-shared")
					require.NoError(t, err)
					require.True(t, used)
					// Sibling case-distinct partition ("team" vs "Team") is isolated even on MySQL.
					siblingUsed, err := reg.WAGStore().IsWAGAssertionUsed(ctx, issuer, second.Selector, "jti-shared")
					require.NoError(t, err)
					require.False(t, siblingUsed)
					require.ErrorIs(t, reg.WAGStore().ConsumeWAGAssertion(ctx, issuer, first.Selector, "jti-shared", exp), wag.ErrReplay)

					// Delete and recreate "Team" (new UUID): replay tombstone must still block reuse!
					require.NoError(t, reg.WAGStore().DeleteWAGProvider(ctx, first.ID))
					require.Equal(t, false, introspect(tok1NewGen)["active"])
					recreated := createTestWAGProvider(t, reg, issuer, "Team", false)
					require.NotEqual(t, first.ID, recreated.ID)
					usedAfterRecreate, err := reg.WAGStore().IsWAGAssertionUsed(ctx, issuer, recreated.Selector, "jti-shared")
					require.NoError(t, err)
					require.True(t, usedAfterRecreate)
					require.ErrorIs(t, reg.WAGStore().ConsumeWAGAssertion(ctx, issuer, recreated.Selector, "jti-shared", exp), wag.ErrReplay)

					// Seed expired replay tombstones and prune via hydra janitor --tokens (and FlushExpiredWAGReplay).
					for i := range 5 {
						require.NoError(t, reg.WAGStore().ConsumeWAGAssertion(ctx, issuer, recreated.Selector, fmt.Sprintf("expired-%d", i), now.Add(-10*time.Second)))
					}
					require.NoError(t, reg.WAGStore().FlushExpiredWAGReplay(ctx, now, 100, 2))
					var remainingExpired int
					require.NoError(t, reg.Persister().Connection(ctx).RawQuery(
						"SELECT COUNT(*) FROM hydra_wag_replay WHERE nid=? AND expires_at < ?",
						reg.Persister().NetworkID(ctx), now.Unix(),
					).First(&remainingExpired))
					require.Zero(t, remainingExpired)
					// Unexpired tombstone must still be present.
					stillUsed, err := reg.WAGStore().IsWAGAssertionUsed(ctx, issuer, recreated.Selector, "jti-shared")
					require.NoError(t, err)
					require.True(t, stillUsed)

					if db == "sqlite" && format == "opaque" {
						cmdx.ExecNoErr(t, servercmd.NewRootCmd(), "janitor", "--"+cli.OnlyGrants, dsn)
					}
				})
			}
		})
	}
}

func TestSessionMigrationsConstraintsAndGuardedRollback(t *testing.T) {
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

			// Roll back PR 2 (3 steps), seed populated client-owned access sessions, and measure upgrade time.
			require.NoError(t, reg.Migrator().MigrateDown(ctx, 3))

			cl := &client.Client{ID: "pre-upgrade-client", Secret: "secret"}
			require.NoError(t, reg.ClientManager().CreateClient(ctx, cl))
			now := time.Now().UTC().Truncate(time.Second)
			for i := range 25 {
				sig := fmt.Sprintf("pre-upgrade-sig-%d", i)
				require.NoError(t, reg.Persister().Connection(ctx).RawQuery(
					"INSERT INTO hydra_oauth2_access (signature,request_id,requested_at,client_id,scope,granted_scope,form_data,session_data,subject,active,requested_audience,granted_audience,nid,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
					sig, fmt.Sprintf("req-%d", i), now, cl.ID, "read", "read", "", `{"id_token":{"id_token_claims":{},"headers":{},"expires_at":{},"subject":"u"}}`, "u", true, "", "", reg.Persister().NetworkID(ctx), now.Add(time.Hour),
				).Exec())
			}

			startUpgrade := time.Now()
			require.NoError(t, reg.Migrator().MigrateUp(ctx))
			t.Logf("Populated hydra_oauth2_access migration up (%s, 25 rows): %s", db, time.Since(startUpgrade))

			// Pre-upgrade client tokens remain readable and client-owned.
			sess := oauth2.NewSessionWithCustomClaims(ctx, reg.Config(), "")
			rehydrated, err := reg.Persister().Connection(ctx), error(nil)
			_ = rehydrated
			loaded, err := reg.OAuth2Storage().GetAccessTokenSession(ctx, "pre-upgrade-sig-0", sess)
			require.NoError(t, err)
			require.Equal(t, cl.ID, loaded.GetClient().GetID())
			require.Nil(t, sess.Workload)

			// CHECK constraint rejects dual-null and dual-owner rows.
			prov := createTestWAGProvider(t, reg, "https://chk-workloads.example", "acme", true)
			require.Error(t, reg.Persister().Connection(ctx).RawQuery(
				"INSERT INTO hydra_oauth2_access (signature,request_id,requested_at,client_id,wip_id,wip_generation,scope,granted_scope,form_data,session_data,subject,active,requested_audience,granted_audience,nid) VALUES (?,?,?,NULL,NULL,NULL,'','','','{}','',true,'','',?)",
				"bad-null-owner", "req-bad-1", now, reg.Persister().NetworkID(ctx),
			).Exec())
			require.Error(t, reg.Persister().Connection(ctx).RawQuery(
				"INSERT INTO hydra_oauth2_access (signature,request_id,requested_at,client_id,wip_id,wip_generation,scope,granted_scope,form_data,session_data,subject,active,requested_audience,granted_audience,nid) VALUES (?,?,?,?,?,?,?,?,?,'{}','',true,'','',?)",
				"bad-dual-owner", "req-bad-2", now, cl.ID, prov.ID, int64(1), "read", "read", "", reg.Persister().NetworkID(ctx),
			).Exec())

			// Insert one valid WIP-owned row and verify guarded rollback aborts before altering schema or data.
			wagSess := oauth2.NewSessionWithCustomClaims(ctx, reg.Config(), "wag:v1:subject")
			wagSess.SetExpiresAt(fosite.AccessToken, now.Add(time.Minute))
			wagSess.Workload = &oauth2.WorkloadSession{ProviderID: prov.ID.String(), Generation: prov.Generation, WorkloadSubject: "raw"}
			wagReq := fosite.NewAccessRequest(wagSess)
			wagReq.ID = "wag-req-1"
			wagReq.RequestedAt = now
			require.NoError(t, reg.OAuth2Storage().CreateAccessTokenSession(ctx, "wag-sig-1", wagReq))

			require.Error(t, reg.Migrator().MigrateDown(ctx, 3))
			stillActive, err := reg.OAuth2Storage().GetAccessTokenSession(ctx, "wag-sig-1", oauth2.NewSessionWithCustomClaims(ctx, reg.Config(), ""))
			require.NoError(t, err)
			require.NotNil(t, stillActive)

			// Removing the WIP-owned row (e.g. via provider deletion cascade) allows clean rollback and re-migration.
			require.NoError(t, reg.WAGStore().DeleteWAGProvider(ctx, prov.ID))
			require.NoError(t, reg.Migrator().MigrateDown(ctx, 3))
			require.NoError(t, reg.Migrator().MigrateUp(ctx))
		})
	}
}
