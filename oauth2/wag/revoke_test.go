// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package wag_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/hydra/v2/oauth2/wag"
	"github.com/ory/hydra/v2/x"
	"github.com/ory/x/configx"
	"github.com/ory/x/dbal"
	"github.com/ory/x/httprouterx"
)

func TestWorkloadSubjectRevocationAndUserinfo(t *testing.T) {
	dsns := map[string]string{"sqlite": dbal.NewSQLiteTestDatabase(t)}
	if !testing.Short() {
		dsns["postgres"], dsns["mysql"], dsns["cockroach"] = testhelpers.ConnectDatabasesURLs(t)
	}
	const (
		issuerURL = "https://hydra.example/"
		resource  = "https://tickets.example/api"
	)

	for db, dsn := range dsns {
		for _, format := range []string{"opaque", "jwt"} {
			t.Run("db="+db+"/format="+format, func(t *testing.T) {
				ctx := t.Context()
				reg := testhelpers.NewRegistrySQLFromURL(t, dsn, format == "opaque", true,
					driver.WithConfigOptions(configx.WithValues(map[string]any{
						"oauth2.grant.wag.enabled": true,
						"strategies.access_token":  format,
						"urls.self.issuer":         issuerURL,
					})))
				if format == "jwt" {
					testhelpers.MustEnsureRegistryKeys(t, reg, x.OAuth2JWTKeyName)
				}
				adminRouter := httprouterx.NewRouterAdminWithPrefix()
				publicRouter := httprouterx.NewRouterPublic()
				reg.RegisterAdminRoutes(adminRouter)
				reg.RegisterPublicRoutes(ctx, publicRouter)
				adminSrv := httptest.NewServer(adminRouter)
				t.Cleanup(adminSrv.Close)
				publicSrv := httptest.NewServer(publicRouter)
				t.Cleanup(publicSrv.Close)

				key := newECSigningKey(t, "revoke-"+format)
				rawJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.pub}})
				require.NoError(t, err)
				platform := "https://platform-revoke-" + format + ".example"
				prov, err := reg.WAGStore().CreateWAGProvider(ctx, wag.CreateProvider{
					Issuer: platform,
					JWKS:   rawJWKS,
					Policy: wag.Policy{{Resource: resource, Rules: []wag.Rule{{Claim: "roles", Value: "triage", Scopes: []string{"tickets.read"}}}}},
				})
				require.NoError(t, err)

				mint := func(sub string) string {
					now := time.Now().UTC()
					jws := signCompactAssertion(t, key, wag.AssertionType, key.pub.KeyID, map[string]interface{}{
						"iss": platform, "sub": sub, "aud": issuerURL,
						"iat": now.Unix(), "exp": now.Add(90 * time.Second).Unix(),
						"jti": uuid.Must(uuid.NewV4()).String(), "roles": []string{"triage"},
					})
					resp, err := http.PostForm(publicSrv.URL+"/oauth2/token", url.Values{
						"grant_type": {wag.GrantType}, "assertion": {jws}, "resource": {resource},
					})
					require.NoError(t, err)
					defer resp.Body.Close()
					var body map[string]interface{}
					require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
					require.Equal(t, http.StatusOK, resp.StatusCode, body)
					return body["access_token"].(string)
				}
				active := func(token string) bool {
					resp, err := http.PostForm(adminSrv.URL+"/admin/oauth2/introspect", url.Values{"token": {token}})
					require.NoError(t, err)
					defer resp.Body.Close()
					var body map[string]interface{}
					require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
					return body["active"] == true
				}
				revoke := func(id, query string) int {
					req, err := http.NewRequest(http.MethodDelete, adminSrv.URL+"/admin/workload-identity-providers/"+id+"/tokens"+query, nil)
					require.NoError(t, err)
					resp, err := http.DefaultClient.Do(req)
					require.NoError(t, err)
					defer resp.Body.Close()
					return resp.StatusCode
				}

				a1, a2, b := mint("agent/a"), mint("agent/a"), mint("agent/b")
				require.True(t, active(a1))
				require.True(t, active(a2))
				require.True(t, active(b))

				t.Run("case=userinfo refuses workload tokens with 403", func(t *testing.T) {
					req, err := http.NewRequest(http.MethodGet, publicSrv.URL+"/userinfo", nil)
					require.NoError(t, err)
					req.Header.Set("Authorization", "Bearer "+a1)
					resp, err := http.DefaultClient.Do(req)
					require.NoError(t, err)
					defer resp.Body.Close()
					var body map[string]interface{}
					require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
					require.Equal(t, http.StatusForbidden, resp.StatusCode, body)
					require.Equal(t, "insufficient_scope", body["error"])
					require.Contains(t, resp.Header.Get("WWW-Authenticate"), `error="insufficient_scope"`)
				})

				t.Run("case=bad requests", func(t *testing.T) {
					require.Equal(t, http.StatusBadRequest, revoke(prov.ID.String(), ""))
					require.Equal(t, http.StatusBadRequest, revoke(prov.ID.String(), "?subject="))
					require.Equal(t, http.StatusBadRequest, revoke(prov.ID.String(), "?subject=a&subject=b"))
					require.Equal(t, http.StatusBadRequest, revoke("not-a-uuid", "?subject=agent/a"))
					require.Equal(t, http.StatusNotFound, revoke(uuid.Must(uuid.NewV4()).String(), "?subject=agent/a"))
				})

				t.Run("case=revokes only that workload's tokens", func(t *testing.T) {
					require.Equal(t, http.StatusNoContent, revoke(prov.ID.String(), "?subject="+url.QueryEscape("agent/a")))
					require.False(t, active(a1))
					require.False(t, active(a2))
					require.True(t, active(b))
					// Idempotent, and the workload can obtain a new token afterwards.
					require.Equal(t, http.StatusNoContent, revoke(prov.ID.String(), "?subject="+url.QueryEscape("agent/a")))
					require.True(t, active(mint("agent/a")))
				})
			})
		}
	}
}
