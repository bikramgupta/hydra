// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package wag

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v3"
	josejson "github.com/go-jose/go-jose/v3/json"
	"github.com/gofrs/uuid"
	"github.com/ory/hydra/v2/fosite"
)

var (
	ErrAssertion = errors.New("invalid workload assertion")
	ErrTarget    = errors.New("invalid workload target")
	ErrScope     = errors.New("invalid workload scope")
	ErrRequest   = errors.New("invalid workload request")
)

// IsAssertionType is shared by dispatch, validation and legacy type exclusion.
// MIME type case folding is ASCII only.
func IsAssertionType(typ string) bool {
	return fosite.IsWorkloadAssertionType(typ)
}

// ClassifyType returns whether a JOSE typ selects WAG. A WAG media type
// with parameters or surrounding whitespace is invalid on either grant path.
func ClassifyType(value interface{}) (bool, error) {
	workload, err := fosite.ClassifyWorkloadAssertionType(value)
	if err != nil {
		return false, ErrAssertion
	}
	return workload, nil
}

// MatchesAssertionHeader inspects only the protected compact JWS header to
// determine whether a jwt-bearer request targets the WAG profile (including
// ambiguous parameterized WAG media types that must fail closed).
func MatchesAssertionHeader(raw string) bool {
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 || len(parts[0]) > 4096 {
		return false
	}
	header, err := decodePart(parts[0])
	if err != nil || !utf8.Valid(header) {
		return false
	}
	var h map[string]interface{}
	if josejson.Unmarshal(header, &h) != nil {
		return false
	}
	typ, ok := h["typ"].(string)
	if !ok {
		return false
	}
	workload, err := ClassifyType(typ)
	return workload || err != nil
}

// Assertion is parsed but untrusted. IssuerHint is solely for local key lookup.
type Assertion struct {
	IssuerHint string
	raw        string
	algorithm  string
	keyID      string
}

func decodePart(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return nil, ErrAssertion
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrAssertion
	}
	return b, nil
}

func ParseAssertion(raw string) (*Assertion, error) {
	if len(raw) > MaxAssertionBytes {
		return nil, ErrAssertion
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 {
		return nil, ErrAssertion
	}
	header, err := decodePart(parts[0])
	if err != nil {
		return nil, err
	}
	var h map[string]interface{}
	if !utf8.Valid(header) || josejson.Unmarshal(header, &h) != nil {
		return nil, ErrAssertion
	}
	workload, err := ClassifyType(h["typ"])
	alg, _ := h["alg"].(string)
	if err != nil || !workload || (alg != "ES256" && alg != "RS256") {
		return nil, ErrAssertion
	}
	// v1 understands no critical extensions and always signs encoded payloads.
	for _, key := range []string{"crit", "b64", "jwk", "jku", "x5u", "x5c"} {
		if _, exists := h[key]; exists {
			return nil, ErrAssertion
		}
	}
	kid := ""
	if v, exists := h["kid"]; exists {
		kid, _ = v.(string)
		if kid == "" {
			return nil, ErrAssertion
		}
	}
	payload, err := decodePart(parts[1])
	if err != nil {
		return nil, err
	}
	if _, err := decodePart(parts[2]); err != nil {
		return nil, err
	}
	var hint struct {
		Issuer string `json:"iss"`
	}
	if !utf8.Valid(payload) || josejson.Unmarshal(payload, &hint) != nil || !ValidIssuer(hint.Issuer) {
		return nil, ErrAssertion
	}
	return &Assertion{IssuerHint: hint.Issuer, raw: raw, algorithm: alg, keyID: kid}, nil
}

type VerifiedAssertion struct {
	Issuer   string
	Subject  string
	ID       string
	IssuedAt time.Time
	Expiry   time.Time
	Claims   map[string]interface{}
}

func (a *Assertion) Verify(issuer *Issuer, audience string, now time.Time, lifespan, skew time.Duration) (*VerifiedAssertion, error) {
	if issuer == nil || issuer.Issuer != a.IssuerHint || len(issuer.JWKS.Keys) > MaxKeys {
		return nil, ErrAssertion
	}
	keys := issuer.JWKS.Keys
	if a.keyID != "" {
		keys = issuer.JWKS.Key(a.keyID)
	}
	if len(keys) != 1 || keys[0].Algorithm != a.algorithm || !keys[0].IsPublic() {
		return nil, ErrAssertion
	}
	token, err := jose.ParseSigned(a.raw)
	if err != nil {
		return nil, ErrAssertion
	}
	payload, err := token.Verify(keys[0].Key)
	if err != nil {
		return nil, ErrAssertion
	}
	var claims map[string]interface{}
	if josejson.Unmarshal(payload, &claims) != nil {
		return nil, ErrAssertion
	}
	sub, _ := claims["sub"].(string)
	id, _ := claims["jti"].(string)
	if claims["iss"] != issuer.Issuer || len(sub) == 0 || len(sub) > MaxSubjectBytes || id == "" || !matchesAudience(claims["aud"], audience) {
		return nil, ErrAssertion
	}
	iat, iok := numericDate(claims["iat"])
	exp, eok := numericDate(claims["exp"])
	if !iok || !eok || !iat.Before(exp) || exp.After(iat.Add(lifespan)) || iat.After(now.Add(skew)) || !exp.After(now) {
		return nil, ErrAssertion
	}
	if v, ok := claims["nbf"]; ok {
		nbf, valid := numericDate(v)
		if !valid || nbf.After(now.Add(skew)) || !nbf.Before(exp) {
			return nil, ErrAssertion
		}
	}
	if scope, ok := claims["scope"]; ok {
		if _, ok := scope.(string); !ok {
			return nil, ErrAssertion
		}
	}
	return &VerifiedAssertion{Issuer: issuer.Issuer, Subject: sub, ID: id, IssuedAt: iat, Expiry: exp, Claims: claims}, nil
}

// Bound dates to the range supported by RFC 3339 session serialization.
func numericDate(v interface{}) (time.Time, bool) {
	n, ok := v.(float64)
	if !ok || n < -62135596800 || n > 253402300799 || float64(int64(n)) != n {
		return time.Time{}, false
	}
	return time.Unix(int64(n), 0).UTC(), true
}

func matchesAudience(v interface{}, want string) bool {
	if want == "" {
		return false
	}
	if list, ok := v.([]interface{}); ok {
		if len(list) != 1 {
			return false
		}
		v = list[0]
	}
	return v == want
}

func WorkloadSubject(id uuid.UUID, subject string) string {
	h := sha256.New()
	h.Write([]byte("hydra-wag-sub-v1\x00"))
	h.Write(id[:])
	h.Write([]byte(subject))
	return "wag:v1:" + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// Authorize applies the selected provider policy to verified claims and narrows
// the resulting scope with the signed scope and the request, in that order.
func (a *VerifiedAssertion) Authorize(p *Provider, form url.Values) (resource string, scopes []string, err error) {
	if p == nil || !p.Enabled || p.Issuer != a.Issuer || a.IssuedAt.Unix() < p.IssuedAtFloor {
		return "", nil, ErrAssertion
	}
	if p.Selector != nil && a.Claims[p.Selector.Claim] != p.Selector.Value {
		return "", nil, ErrAssertion
	}
	if form.Has("audience") && form.Has("resource") {
		return "", nil, ErrRequest
	}
	targets := form["resource"]
	if len(targets) != 1 || !ValidResource(targets[0]) {
		return "", nil, ErrTarget
	}
	allowed, ok := p.Policy.AllowedScopes(targets[0], a.Claims)
	if !ok {
		return "", nil, ErrTarget
	}
	if raw, present := a.Claims["scope"]; present {
		text, valid := raw.(string)
		if !valid {
			return "", nil, ErrAssertion
		}
		signed, err := parseScopes(text)
		if err != nil {
			return "", nil, err
		}
		allowed = slices.DeleteFunc(allowed, func(scope string) bool { return !slices.Contains(signed, scope) })
	}
	if raw, present := form["scope"]; present {
		if len(raw) != 1 {
			return "", nil, ErrRequest
		}
		requested, err := parseScopes(raw[0])
		if err != nil {
			return "", nil, err
		}
		for _, scope := range requested {
			if !slices.Contains(allowed, scope) {
				return "", nil, ErrScope
			}
		}
		allowed = requested
	}
	if len(allowed) == 0 {
		return "", nil, ErrScope
	}
	return targets[0], allowed, nil
}

func parseScopes(value string) ([]string, error) {
	var scopes []string
	for _, token := range strings.Split(value, " ") {
		if !ValidScope(token) {
			return nil, ErrScope
		}
		if !slices.Contains(scopes, token) {
			scopes = append(scopes, token)
		}
	}
	return scopes, nil
}

// TokenDeadline is shared by the handler and post-hook transaction check.
// Persist the initial deadline and recheck it at commit without extending it.
func TokenDeadline(now, assertionExpiry time.Time, ttl time.Duration) (time.Time, error) {
	deadline := now.Add(ttl).Truncate(time.Second)
	if assertionExpiry.Before(deadline) {
		deadline = assertionExpiry
	}
	if deadline.Sub(now) < time.Second {
		return time.Time{}, ErrAssertion
	}
	return deadline, nil
}
