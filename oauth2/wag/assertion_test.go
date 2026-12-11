// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package wag

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"
)

func TestAssertionVerification(t *testing.T) {
	const audience = "https://hydra.example/"
	now := time.Unix(1700000000, 0).UTC()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, key := range []jose.JSONWebKey{
		{Key: ec, Algorithm: "ES256", KeyID: "ec"},
		{Key: rsaKey, Algorithm: "RS256", KeyID: "rsa"},
	} {
		t.Run(key.Algorithm, func(t *testing.T) {
			issuer := Issuer{Issuer: "https://platform.example", JWKS: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}}}
			sign := func(t *testing.T, claims map[string]interface{}, typ, kid string) *Assertion {
				t.Helper()
				opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
				if kid != "" {
					opts.WithHeader("kid", kid)
				}
				signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.Algorithm), Key: key.Key}, opts)
				require.NoError(t, err)
				payload, err := json.Marshal(claims)
				require.NoError(t, err)
				signed, err := signer.Sign(payload)
				require.NoError(t, err)
				raw, err := signed.CompactSerialize()
				require.NoError(t, err)
				parsed, err := ParseAssertion(raw)
				require.NoError(t, err)
				return parsed
			}
			fresh := func() map[string]interface{} {
				return map[string]interface{}{"iss": issuer.Issuer, "sub": "agent", "jti": "j1", "aud": audience, "iat": now.Unix(), "exp": now.Unix() + 60}
			}
			verify := func(a *Assertion) (*VerifiedAssertion, error) {
				return a.Verify(&issuer, audience, now, 5*time.Minute, 30*time.Second)
			}
			for _, aud := range []interface{}{audience, []string{audience}} {
				c := fresh()
				c["aud"] = aud
				a, err := verify(sign(t, c, "APPLICATION/OAUTH-WAG+JWT", ""))
				require.NoError(t, err)
				require.Equal(t, "agent", a.Subject)
			}
			cases := []struct {
				name, claim string
				value       interface{}
			}{
				{"wrong audience", "aud", "https://hydra.example"}, {"multiple audiences", "aud", []string{audience, audience}},
				{"invalid sub", "sub", 5}, {"empty replay id", "jti", ""}, {"future iat", "iat", now.Unix() + 31},
				{"future nbf", "nbf", now.Unix() + 31}, {"equal nbf and exp", "nbf", now.Unix() + 60},
				{"expired", "exp", now.Unix()}, {"excess lifespan", "exp", now.Unix() + 301}, {"non-string scope", "scope", nil},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					c := fresh()
					c[tc.claim] = tc.value
					_, err := verify(sign(t, c, AssertionType, key.KeyID))
					require.ErrorIs(t, err, ErrAssertion)
				})
			}
			for _, name := range []string{"sub", "exp", "iat", "jti", "aud"} {
				c := fresh()
				delete(c, name)
				_, err := verify(sign(t, c, AssertionType, key.KeyID))
				require.ErrorIs(t, err, ErrAssertion)
			}
			a := sign(t, fresh(), AssertionType, "unknown")
			_, err := verify(a)
			require.ErrorIs(t, err, ErrAssertion)
			other := key.Public()
			other.KeyID = "overlap"
			issuer.JWKS.Keys = append(issuer.JWKS.Keys, other)
			_, err = verify(sign(t, fresh(), AssertionType, ""))
			require.ErrorIs(t, err, ErrAssertion)
			_, err = verify(sign(t, fresh(), AssertionType, key.KeyID))
			require.NoError(t, err)
		})
	}
}

func TestProtectedType(t *testing.T) {
	for _, s := range []string{AssertionType, "OAuth-WAG+JWT", "APPLICATION/OAuth-wag+jwt"} {
		require.True(t, IsAssertionType(s))
	}
	for _, s := range []string{"jwt", " oauth-wag+jwt", "oauth-wag+jwt;v=1", "application/application/oauth-wag+jwt"} {
		require.False(t, IsAssertionType(s))
	}
}

func TestWorkloadAuthorization(t *testing.T) {
	const resource = "https://tickets.example/"
	a := VerifiedAssertion{Issuer: "https://platform.example", IssuedAt: time.Unix(10, 0), Claims: map[string]interface{}{"tenant": "a", "roles": []interface{}{"triage", "report"}, "scope": "read write ignored"}}
	p := Provider{Issuer: a.Issuer, Enabled: true, Selector: &Selector{Claim: "tenant", Value: "a"}, IssuedAtFloor: 10, Policy: Policy{{Resource: resource, Rules: []Rule{
		{Claim: "roles", Value: "triage", Scopes: []string{"read", "write"}},
		{Claim: "roles", Value: "report", Scopes: []string{"read", "report"}},
	}}}}
	for _, tc := range []struct {
		name   string
		form   url.Values
		scopes []string
		err    error
	}{
		{"signed intersection", url.Values{"resource": {resource}}, []string{"read", "write"}, nil},
		{"form narrowing", url.Values{"resource": {resource}, "scope": {"read"}}, []string{"read"}, nil},
		{"ungranted scope", url.Values{"resource": {resource}, "scope": {"report"}}, nil, ErrScope},
		{"unknown resource", url.Values{"resource": {resource + "other"}}, nil, ErrTarget},
		{"missing resource", url.Values{}, nil, ErrTarget},
		{"repeated resource", url.Values{"resource": {resource, resource}}, nil, ErrTarget},
		{"ambiguous target", url.Values{"resource": {resource}, "audience": {resource}}, nil, ErrRequest},
		{"empty scope", url.Values{"resource": {resource}, "scope": {""}}, nil, ErrScope},
		{"repeated scope", url.Values{"resource": {resource}, "scope": {"read", "read"}}, nil, ErrRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, scopes, err := a.Authorize(&p, tc.form)
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.scopes, scopes)
			if err == nil {
				require.Equal(t, resource, target)
			}
		})
	}
	form := url.Values{"resource": {resource}}
	p.IssuedAtFloor = 11
	_, _, err := a.Authorize(&p, form)
	require.ErrorIs(t, err, ErrAssertion)
	p.IssuedAtFloor = 10
	a.Claims["roles"] = []interface{}{"triage", 42}
	_, _, err = a.Authorize(&p, form)
	require.ErrorIs(t, err, ErrScope)
	a.Claims["tenant"] = []interface{}{"a"}
	_, _, err = a.Authorize(&p, form)
	require.ErrorIs(t, err, ErrAssertion)
}

func TestWorkloadLifetimeAndSubject(t *testing.T) {
	now := time.Unix(123, 1000)
	exp := time.Unix(130, 0)
	deadline, err := TokenDeadline(now, exp, time.Minute)
	require.NoError(t, err)
	require.Equal(t, exp, deadline)
	_, err = TokenDeadline(exp.Add(-time.Second), exp, time.Minute)
	require.NoError(t, err)
	_, err = TokenDeadline(exp.Add(-time.Second+1), exp, time.Minute)
	require.ErrorIs(t, err, ErrAssertion)
	id := uuid.Must(uuid.FromString("00112233-4455-6677-8899-aabbccddeeff"))
	require.Len(t, WorkloadSubject(id, "agent"), 50)
	require.NotEqual(t, WorkloadSubject(id, "Agent"), WorkloadSubject(id, "agent"))
	require.NotEqual(t, WorkloadSubject(uuid.Nil, "agent"), WorkloadSubject(id, "agent"))
}
