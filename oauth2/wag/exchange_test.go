// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package wag_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
	"github.com/gofrs/uuid"
	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/hydra/v2/oauth2/trust"
	"github.com/ory/hydra/v2/oauth2/wag"
	"github.com/ory/hydra/v2/persistence/sql"
	"github.com/ory/hydra/v2/x"
	"github.com/ory/x/configx"
	"github.com/ory/x/dbal"
	"github.com/ory/x/httprouterx"
	"github.com/ory/x/sqlxx"
	"github.com/stretchr/testify/require"
)

type testSigningKey struct {
	priv interface{}
	pub  jose.JSONWebKey
}

func newECSigningKey(t *testing.T, kid string) testSigningKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return testSigningKey{
		priv: priv,
		pub:  jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"},
	}
}

func newRSASigningKey(t *testing.T, kid string) testSigningKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return testSigningKey{
		priv: priv,
		pub:  jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"},
	}
}

func signCompactAssertion(t *testing.T, key testSigningKey, typ string, kid string, claims map[string]interface{}) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	if kid != "" {
		opts = opts.WithHeader("kid", kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.pub.Algorithm), Key: key.priv}, opts)
	require.NoError(t, err)
	rawClaims, err := json.Marshal(claims)
	require.NoError(t, err)
	obj, err := signer.Sign(rawClaims)
	require.NoError(t, err)
	compact, err := obj.CompactSerialize()
	require.NoError(t, err)
	return compact
}

func TestLegacyRFC7523TypeAndIssuerIsolation(t *testing.T) {
	ctx := t.Context()
	ecKey := newECSigningKey(t, "legacy-ec-1")

	for _, wagEnabled := range []bool{false, true} {
		t.Run("wag_enabled="+strings.ToLower(map[bool]string{true: "true", false: "false"}[wagEnabled]), func(t *testing.T) {
			reg := testhelpers.NewRegistryMemory(t, driver.WithConfigOptions(
				configx.WithValues(map[string]any{
					"oauth2.grant.wag.enabled": wagEnabled,
					"urls.self.issuer":         "https://hydra.example/",
				}),
			))

			publicRouter := httprouterx.NewRouterPublic()
			reg.RegisterPublicRoutes(ctx, publicRouter)
			publicSrv := httptest.NewServer(publicRouter)
			defer publicSrv.Close()

			cl := &client.Client{
				ID:                      "legacy-client",
				Secret:                  "legacy-secret",
				GrantTypes:              sqlxx.StringSliceJSONFormat{wag.GrantType},
				TokenEndpointAuthMethod: "client_secret_basic",
				Scope:                   "tickets.read",
			}
			require.NoError(t, reg.ClientManager().CreateClient(ctx, cl))

			const legacyIss = "https://legacy-jwt.example"
			require.NoError(t, reg.GrantManager().CreateGrant(ctx, trust.Grant{
				ID:              uuid.Must(uuid.NewV4()),
				Issuer:          legacyIss,
				AllowAnySubject: true,
				Scope:           []string{"tickets.read"},
				PublicKey:       trust.PublicKey{Set: legacyIss, KeyID: ecKey.pub.KeyID},
				CreatedAt:       time.Now().UTC(),
				ExpiresAt:       time.Now().UTC().Add(time.Hour),
			}, ecKey.pub))

			now := time.Now().UTC().Truncate(time.Second)
			postToken := func(form url.Values) (int, map[string]interface{}) {
				req, err := http.NewRequest(http.MethodPost, publicSrv.URL+"/oauth2/token", strings.NewReader(form.Encode()))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth(cl.ID, "legacy-secret")
				resp, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				var body map[string]interface{}
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
				return resp.StatusCode, body
			}

			// Ordinary RFC 7523 with typ=JWT succeeds regardless of wag.enabled.
			validLegacy := signCompactAssertion(t, ecKey, "JWT", ecKey.pub.KeyID, map[string]interface{}{
				"iss": legacyIss,
				"sub": "legacy-user",
				"aud": "https://hydra.example/oauth2/token",
				"iat": now.Unix(),
				"exp": now.Add(time.Minute).Unix(),
				"jti": uuid.Must(uuid.NewV4()).String(),
			})
			code, body := postToken(url.Values{"grant_type": {wag.GrantType}, "assertion": {validLegacy}, "scope": {"tickets.read"}})
			require.Equal(t, http.StatusOK, code)
			require.NotEmpty(t, body["access_token"])

			// WAG media types (and parameterized WAG media types) are rejected on legacy RFC 7523 even when WAG is disabled.
			for _, reservedTyp := range []string{"oauth-wag+jwt", "application/oauth-wag+jwt", "oauth-wag+jwt;v=1"} {
				badTypAssertion := signCompactAssertion(t, ecKey, reservedTyp, ecKey.pub.KeyID, map[string]interface{}{
					"iss": legacyIss,
					"sub": "legacy-user",
					"aud": "https://hydra.example/oauth2/token",
					"iat": now.Unix(),
					"exp": now.Add(time.Minute).Unix(),
					"jti": uuid.Must(uuid.NewV4()).String(),
				})
				code, body = postToken(url.Values{"grant_type": {wag.GrantType}, "assertion": {badTypAssertion}, "scope": {"tickets.read"}})
				require.Equal(t, http.StatusBadRequest, code, reservedTyp)
				require.Equal(t, "invalid_grant", body["error"], reservedTyp)
			}

			// A WAG-reserved issuer (including retired/draining) cannot be used on legacy RFC 7523 with typ=JWT.
			const wagIss = "https://reserved-wag.example"
			rawJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{ecKey.pub}})
			require.NoError(t, err)
			prov, err := reg.WAGStore().CreateWAGProvider(ctx, wag.CreateProvider{
				Issuer: wagIss,
				JWKS:   rawJWKS,
				Policy: wag.Policy{{Resource: "https://tickets.example/api", Rules: []wag.Rule{{Claim: "roles", Value: "triage", Scopes: []string{"tickets.read"}}}}},
			})
			require.NoError(t, err)

			crossFamily := signCompactAssertion(t, ecKey, "JWT", ecKey.pub.KeyID, map[string]interface{}{
				"iss": wagIss,
				"sub": "legacy-user",
				"aud": "https://hydra.example/oauth2/token",
				"iat": now.Unix(),
				"exp": now.Add(time.Minute).Unix(),
				"jti": uuid.Must(uuid.NewV4()).String(),
			})
			code, body = postToken(url.Values{"grant_type": {wag.GrantType}, "assertion": {crossFamily}, "scope": {"tickets.read"}})
			require.Equal(t, http.StatusBadRequest, code)
			require.Equal(t, "invalid_grant", body["error"])

			// Even after deleting the WAG provider (while draining), legacy RFC 7523 still rejects the reserved issuer.
			require.NoError(t, reg.WAGStore().DeleteWAGProvider(ctx, prov.ID))
			code, body = postToken(url.Values{"grant_type": {wag.GrantType}, "assertion": {crossFamily}, "scope": {"tickets.read"}})
			require.Equal(t, http.StatusBadRequest, code)
			require.Equal(t, "invalid_grant", body["error"])
		})
	}
}

func TestWorkloadExchangeEndToEndRacesHooksAndDeadlines(t *testing.T) {
	dsns := map[string]string{
		"sqlite": dbal.NewSQLiteTestDatabase(t),
	}
	if !testing.Short() {
		dsns["postgres"], dsns["mysql"], dsns["cockroach"] = testhelpers.ConnectDatabasesURLs(t)
	}

	const (
		issuerURL  = "https://hydra.example/"
		errorURI   = "https://hydra.example/docs/wag-errors"
		ticketsAPI = "https://tickets.example/api"
	)

	for db, dsn := range dsns {
		t.Run("db="+db, func(t *testing.T) {
			for _, format := range []string{"opaque", "jwt"} {
				t.Run("format="+format, func(t *testing.T) {
					ctx := t.Context()

					var (
						hookMu      sync.Mutex
						hookCalls   atomic.Int64
						hookHandler func(w http.ResponseWriter, body []byte)
					)
					hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						hookCalls.Add(1)
						var raw json.RawMessage
						require.NoError(t, json.NewDecoder(r.Body).Decode(&raw))
						hookMu.Lock()
						fn := hookHandler
						hookMu.Unlock()
						if fn == nil {
							w.WriteHeader(http.StatusNoContent)
							return
						}
						fn(w, raw)
					}))
					defer hookSrv.Close()

					reg := testhelpers.NewRegistrySQLFromURL(t, dsn, format == "opaque", true,
						driver.WithConfigOptions(
							configx.WithValues(map[string]any{
								"oauth2.grant.wag.enabled":                true,
								"oauth2.grant.wag.max_assertion_lifespan": "5m",
								"oauth2.grant.wag.clock_skew":             "30s",
								"oauth2.grant.wag.error_uri":              errorURI,
								"ttl.wag_access_token":                    "2m",
								"strategies.access_token":                 format,
								"urls.self.issuer":                        issuerURL,
								"oauth2.token_hook.url":                   hookSrv.URL,
							}),
						),
					)
					if format == "jwt" {
						testhelpers.MustEnsureRegistryKeys(t, reg, x.OAuth2JWTKeyName)
					}

					var clockMu sync.Mutex
					now := time.Now().UTC().Truncate(time.Second)
					getNow := func() time.Time {
						clockMu.Lock()
						defer clockMu.Unlock()
						return now
					}
					setNow := func(next time.Time) {
						clockMu.Lock()
						now = next.UTC()
						clockMu.Unlock()
					}
					reg.Persister().(*sql.Persister).SetWAGClock(getNow)

					adminRouter := httprouterx.NewRouterAdminWithPrefix()
					publicRouter := httprouterx.NewRouterPublic()
					reg.RegisterAdminRoutes(adminRouter)
					reg.RegisterPublicRoutes(ctx, publicRouter)
					adminSrv := httptest.NewServer(adminRouter)
					defer adminSrv.Close()
					publicSrv := httptest.NewServer(publicRouter)
					defer publicSrv.Close()

					rsaKey := newRSASigningKey(t, "rsa-1-"+format)
					ecKey := newECSigningKey(t, "ec-1-"+format)
					rawJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{rsaKey.pub, ecKey.pub}})
					require.NoError(t, err)

					wagIssuer := "https://platform-" + format + ".example"
					provTeamUpper, err := reg.WAGStore().CreateWAGProvider(ctx, wag.CreateProvider{
						Issuer:   wagIssuer,
						Selector: &wag.Selector{Claim: "tenant", Value: "Team"},
						JWKS:     rawJWKS,
						Policy: wag.Policy{{
							Resource: ticketsAPI,
							Rules:    []wag.Rule{{Claim: "roles", Value: "triage", Scopes: []string{"tickets.read", "tickets.comment"}}},
						}},
					})
					require.NoError(t, err)

					provTeamLower, err := reg.WAGStore().CreateWAGProvider(ctx, wag.CreateProvider{
						Issuer:   wagIssuer,
						Selector: &wag.Selector{Claim: "tenant", Value: "team"},
						Policy: wag.Policy{{
							Resource: ticketsAPI,
							Rules:    []wag.Rule{{Claim: "roles", Value: "triage", Scopes: []string{"tickets.read"}}},
						}},
					})
					require.NoError(t, err)

					// Presenter with opposite strategy & 15s jwt-bearer TTL override; restricted presenter lacking jwt-bearer; public client.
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
						Lifespans: client.Lifespans{
							JwtBearerGrantAccessTokenLifespan: x.NullDuration{Duration: 15 * time.Second, Valid: true},
						},
					}
					require.NoError(t, reg.ClientManager().CreateClient(ctx, presenter))

					restricted := &client.Client{
						ID:                      "restricted-" + format,
						Secret:                  "restricted-secret",
						GrantTypes:              sqlxx.StringSliceJSONFormat{"client_credentials"},
						TokenEndpointAuthMethod: "client_secret_basic",
					}
					require.NoError(t, reg.ClientManager().CreateClient(ctx, restricted))

					freshClaims := func(sub, tenant string, ttl time.Duration) map[string]interface{} {
						cur := getNow()
						return map[string]interface{}{
							"iss":    wagIssuer,
							"sub":    sub,
							"aud":    issuerURL,
							"iat":    cur.Unix(),
							"exp":    cur.Add(ttl).Unix(),
							"jti":    uuid.Must(uuid.NewV4()).String(),
							"tenant": tenant,
							"roles":  []string{"triage"},
						}
					}

					exchange := func(form url.Values, basicUser, basicPass string, withBasic bool) (int, map[string]interface{}) {
						req, err := http.NewRequest(http.MethodPost, publicSrv.URL+"/oauth2/token", strings.NewReader(form.Encode()))
						require.NoError(t, err)
						req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						if withBasic {
							req.SetBasicAuth(basicUser, basicPass)
						}
						resp, err := http.DefaultClient.Do(req)
						require.NoError(t, err)
						defer resp.Body.Close()
						var body map[string]interface{}
						require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
						return resp.StatusCode, body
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

					// 1. Anonymous RS256 and ES256 exchanges, presenter override immunity, and hook allowlist verification.
					var observedHook map[string]interface{}
					hookMu.Lock()
					hookHandler = func(w http.ResponseWriter, body []byte) {
						require.NoError(t, json.Unmarshal(body, &observedHook))
						// Ensure raw assertion, raw subject, and jti never appear anywhere in the hook request!
						rawStr := string(body)
						require.NotContains(t, rawStr, "spiffe://acme/secret-agent")
						require.NotContains(t, rawStr, "assertion")
						require.NotContains(t, rawStr, "jti")
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"session":{"access_token":{"hook_marker":"enriched"}}}`))
					}
					hookMu.Unlock()

					c1 := freshClaims("spiffe://acme/secret-agent", "Team", 200*time.Second)
					jws1 := signCompactAssertion(t, rsaKey, wag.AssertionType, rsaKey.pub.KeyID, c1)
					code, tokResp := exchange(url.Values{
						"grant_type": {wag.GrantType},
						"assertion":  {jws1},
						"resource":   {ticketsAPI},
					}, presenter.ID, "presenter-secret", true)
					require.Equal(t, http.StatusOK, code, tokResp)
					accessTok, _ := tokResp["access_token"].(string)
					require.NotEmpty(t, accessTok)
					require.NotContains(t, tokResp, "refresh_token")
					require.NotContains(t, tokResp, "id_token")
					// Deployment format and 120s WAG TTL must win over presenter's opposite strategy and 15s TTL!
					if format == "jwt" {
						require.Len(t, strings.Split(accessTok, "."), 3)
					} else {
						require.NotEqual(t, 3, len(strings.Split(accessTok, ".")))
					}
					require.EqualValues(t, 120, tokResp["expires_in"])

					// Verify exact allowlisted hook payload keys.
					require.Equal(t, map[string]interface{}{
						"workload": map[string]interface{}{
							"wip":          provTeamUpper.ID.String(),
							"sub":          wag.WorkloadSubject(provTeamUpper.ID, "spiffe://acme/secret-agent"),
							"resource":     ticketsAPI,
							"scope":        []interface{}{"tickets.read", "tickets.comment"},
							"exp":          float64(getNow().Add(2 * time.Minute).Unix()),
							"presenter_id": presenter.ID,
						},
					}, observedHook)

					inspected := introspect(accessTok)
					require.Equal(t, true, inspected["active"])
					require.Equal(t, provTeamUpper.ID.String(), inspected["wip"])
					require.Equal(t, "spiffe://acme/secret-agent", inspected["workload_subject"])
					require.NotContains(t, inspected, "client_id")
					ext, _ := inspected["ext"].(map[string]interface{})
					require.Equal(t, "enriched", ext["hook_marker"])

					// Committed replay is rejected BEFORE calling the token hook!
					callsBeforeReplay := hookCalls.Load()
					code, errBody := exchange(url.Values{
						"grant_type": {wag.GrantType},
						"assertion":  {jws1},
						"resource":   {ticketsAPI},
					}, "", "", false)
					require.Equal(t, http.StatusBadRequest, code)
					require.Equal(t, "invalid_grant", errBody["error"])
					require.Equal(t, errorURI, errBody["error_uri"])
					require.Equal(t, callsBeforeReplay, hookCalls.Load())

					// 2. Hook returning reserved ownership claim fails closed with 500 server_error and does not consume replay.
					hookMu.Lock()
					hookHandler = func(w http.ResponseWriter, _ []byte) {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"session":{"access_token":{"wip":"forged"}}}`))
					}
					hookMu.Unlock()
					cForged := freshClaims("spiffe://acme/forged-hook", "team", 90*time.Second)
					jwsForged := signCompactAssertion(t, ecKey, "APPLICATION/OAUTH-WAG+JWT", ecKey.pub.KeyID, cForged)
					code, errBody = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {jwsForged}, "resource": {ticketsAPI}}, "", "", false)
					require.Equal(t, http.StatusInternalServerError, code)
					require.Equal(t, errorURI, errBody["error_uri"])

					// Reset hook to 204 pass-through; retry of jwsForged succeeds because failed hook did not consume replay!
					hookMu.Lock()
					hookHandler = nil
					hookMu.Unlock()
					code, tokResp = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {jwsForged}, "resource": {ticketsAPI}}, "", "", false)
					require.Equal(t, http.StatusOK, code)
					require.Equal(t, provTeamLower.ID.String(), introspect(tokResp["access_token"].(string))["wip"])

					// 3. Error mapping, non-echoing descriptions, error_uri, and presenter classification.
					code, errBody = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, freshClaims("a", "Team", time.Minute))}}, "", "", false)
					require.Equal(t, http.StatusBadRequest, code)
					require.Equal(t, "invalid_target", errBody["error"])
					require.Equal(t, errorURI, errBody["error_uri"])

					code, errBody = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, freshClaims("a", "Team", time.Minute))}, "resource": {ticketsAPI}, "scope": {"tickets.admin"}}, "", "", false)
					require.Equal(t, http.StatusBadRequest, code)
					require.Equal(t, "invalid_scope", errBody["error"])
					require.Equal(t, errorURI, errBody["error_uri"])

					code, errBody = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, freshClaims("a", "secret-unmatched-tenant", time.Minute))}, "resource": {ticketsAPI}}, "", "", false)
					require.Equal(t, http.StatusBadRequest, code)
					require.Equal(t, "invalid_grant", errBody["error"])
					require.Equal(t, errorURI, errBody["error_uri"])
					rawErrJSON, _ := json.Marshal(errBody)
					require.NotContains(t, string(rawErrJSON), "secret-unmatched-tenant")
					require.NotContains(t, string(rawErrJSON), wagIssuer)

					code, errBody = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, freshClaims("a", "Team", time.Minute))}, "resource": {ticketsAPI}}, restricted.ID, "restricted-secret", true)
					require.Equal(t, http.StatusBadRequest, code)
					require.Equal(t, "unauthorized_client", errBody["error"])
					require.Equal(t, errorURI, errBody["error_uri"])

					code, errBody = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, freshClaims("a", "Team", time.Minute))}, "resource": {ticketsAPI}}, presenter.ID, "wrong-secret", true)
					require.Equal(t, http.StatusUnauthorized, code)
					require.Equal(t, "invalid_client", errBody["error"])
					require.Equal(t, errorURI, errBody["error_uri"])

					// 4. Deterministic clock near-expiry (1s exact succeeds; hook delay leaving <1s fails at commit without consuming replay).
					cOneSec := freshClaims("spiffe://acme/near-exp", "Team", time.Second)
					code, tokResp = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, cOneSec)}, "resource": {ticketsAPI}}, "", "", false)
					require.Equal(t, http.StatusOK, code)
					require.EqualValues(t, 1, tokResp["expires_in"])

					baseTime := getNow()
					cDelayed := freshClaims("spiffe://acme/hook-delayed", "Team", 2*time.Second)
					jwsDelayed := signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, cDelayed)
					hookMu.Lock()
					hookHandler = func(w http.ResponseWriter, _ []byte) {
						// Advance deterministic clock by 1.5s during hook execution so remaining lifetime is 500ms (< 1s).
						setNow(baseTime.Add(1500 * time.Millisecond))
						w.WriteHeader(http.StatusNoContent)
					}
					hookMu.Unlock()
					code, errBody = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {jwsDelayed}, "resource": {ticketsAPI}}, "", "", false)
					require.Equal(t, http.StatusBadRequest, code)
					require.Equal(t, "invalid_grant", errBody["error"])
					usedAfterDelay, err := reg.WAGStore().IsWAGAssertionUsed(ctx, wagIssuer, provTeamUpper.Selector, cDelayed["jti"].(string))
					require.NoError(t, err)
					require.False(t, usedAfterDelay)
					setNow(baseTime.Add(2 * time.Second))

					// 5. Concurrent single-use barrier: two parallel requests with identical assertion -> 1 success, 1 invalid_grant.
					hookMu.Lock()
					hookHandler = nil
					hookMu.Unlock()
					cParallel := freshClaims("spiffe://acme/parallel", "Team", 90*time.Second)
					jwsParallel := signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, cParallel)
					type resPair struct {
						code int
						body map[string]interface{}
					}
					results := make([]resPair, 2)
					var wg sync.WaitGroup
					wg.Add(2)
					for i := range 2 {
						go func(idx int) {
							defer wg.Done()
							c, b := exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {jwsParallel}, "resource": {ticketsAPI}}, "", "", false)
							results[idx] = resPair{c, b}
						}(i)
					}
					wg.Wait()
					okCount, invalidGrantCount := 0, 0
					for _, r := range results {
						if r.code == http.StatusOK && r.body["access_token"] != "" {
							okCount++
						} else if r.code == http.StatusBadRequest && r.body["error"] == "invalid_grant" {
							invalidGrantCount++
						}
					}
					require.Equal(t, 1, okCount, results)
					require.Equal(t, 1, invalidGrantCount, results)

					// 6. Mid-flight administrative mutation (policy update / key rotation / disable during hook) aborts issuance at commit!
					for _, mutation := range []string{"policy_update", "key_rotation", "disable"} {
						cRace := freshClaims("spiffe://acme/race-"+mutation, "Team", 90*time.Second)
						jwsRace := signCompactAssertion(t, ecKey, wag.AssertionType, ecKey.pub.KeyID, cRace)
						hookMu.Lock()
						hookHandler = func(w http.ResponseWriter, _ []byte) {
							switch mutation {
							case "policy_update":
								_, err := reg.WAGStore().UpdateWAGProvider(ctx, provTeamUpper.ID, wag.UpdateProvider{Policy: provTeamUpper.Policy})
								require.NoError(t, err)
							case "key_rotation":
								rotatedJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{ecKey.pub}})
								require.NoError(t, err)
								_, err = reg.WAGStore().RotateWAGKeys(ctx, provTeamUpper.ID, rotatedJWKS)
								require.NoError(t, err)
							case "disable":
								f := false
								_, err := reg.WAGStore().UpdateWAGProvider(ctx, provTeamUpper.ID, wag.UpdateProvider{Policy: provTeamUpper.Policy, Enabled: &f})
								require.NoError(t, err)
							}
							w.WriteHeader(http.StatusNoContent)
						}
						hookMu.Unlock()
						code, errBody = exchange(url.Values{"grant_type": {wag.GrantType}, "assertion": {jwsRace}, "resource": {ticketsAPI}}, "", "", false)
						require.Equal(t, http.StatusBadRequest, code, mutation)
						require.Equal(t, "invalid_grant", errBody["error"], mutation)
						if mutation == "disable" {
							tr := true
							_, err := reg.WAGStore().UpdateWAGProvider(ctx, provTeamUpper.ID, wag.UpdateProvider{Policy: provTeamUpper.Policy, Enabled: &tr})
							require.NoError(t, err)
						}
					}
					hookMu.Lock()
					hookHandler = nil
					hookMu.Unlock()
				})
			}
		})
	}
}
