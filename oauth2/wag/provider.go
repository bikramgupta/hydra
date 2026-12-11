// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package wag defines the Workload Authorization Grant profile and its trust registry.
package wag

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v3"
	"github.com/gofrs/uuid"
	"github.com/ory/hydra/v2/fosite"
)

const (
	GrantType         = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	GrantProfile      = "urn:ietf:params:oauth:grant-profile:wag"
	AssertionType     = fosite.WorkloadAssertionType
	MaxAssertionBytes = 16 << 10
	MaxSubjectBytes   = 1024
	MaxKeys           = 8
)

var ErrReplay = errors.New("workload assertion replay")

type Selector struct {
	Claim string `json:"claim"`
	Value string `json:"value"`
}

type Rule struct {
	Claim  string   `json:"claim"`
	Value  string   `json:"value"`
	Scopes []string `json:"scopes"`
}

type Target struct {
	Resource string `json:"resource"`
	Rules    []Rule `json:"rules"`
}

type Policy []Target

// CreateProvider accepts JWKS on the first registration of an issuer. Further
// partitions share that issuer's keys. Rotation is a separate issuer-wide operation.
type CreateProvider struct {
	Issuer   string          `json:"issuer"`
	Selector *Selector       `json:"selector,omitempty"`
	JWKS     json.RawMessage `json:"jwks,omitempty"`
	Policy   Policy          `json:"policy"`
	Enabled  *bool           `json:"enabled,omitempty"`
}

type UpdateProvider struct {
	Policy  Policy `json:"policy"`
	Enabled *bool  `json:"enabled"`
}

type Issuer struct {
	Issuer        string             `json:"issuer"`
	JWKS          jose.JSONWebKeySet `json:"jwks"`
	KeyGeneration int64              `json:"key_generation"`
}

type Provider struct {
	ID            uuid.UUID `json:"id"`
	Issuer        string    `json:"issuer"`
	Selector      *Selector `json:"selector,omitempty"`
	Policy        Policy    `json:"policy"`
	Enabled       bool      `json:"enabled"`
	Version       int64     `json:"version"`
	Generation    int64     `json:"generation"`
	IssuedAtFloor int64     `json:"issued_at_floor"`
	KeyGeneration int64     `json:"key_generation"`
}

type Store interface {
	CreateWAGProvider(context.Context, CreateProvider) (*Provider, error)
	GetWAGProvider(context.Context, uuid.UUID) (*Provider, error)
	ListWAGProviders(context.Context, string, int) ([]Provider, error)
	UpdateWAGProvider(context.Context, uuid.UUID, UpdateProvider) (*Provider, error)
	DeleteWAGProvider(context.Context, uuid.UUID) error
	RotateWAGKeys(context.Context, uuid.UUID, json.RawMessage) (*Issuer, error)
	GetWAGIssuer(context.Context, string) (*Issuer, error)
	MatchWAGProvider(context.Context, string, map[string]interface{}) (*Provider, error)
	TransferWAGIssuer(context.Context, string, string) error
	IsWAGIssuerReserved(context.Context, string) (bool, error)
	IsWAGAssertionUsed(ctx context.Context, issuer string, selector *Selector, jti string) (bool, error)
	ConsumeWAGAssertion(ctx context.Context, issuer string, selector *Selector, jti string, expiresAt time.Time) error
	LockWAGProviderForIssuance(ctx context.Context, id uuid.UUID) (*Provider, error)
	FlushExpiredWAGReplay(ctx context.Context, notAfter time.Time, limit int, batchSize int) error
	// RevokeWAGSubjectTokens deletes the access tokens a workload subject holds
	// under one registration; subject is the derived token subject.
	RevokeWAGSubjectTokens(ctx context.Context, id uuid.UUID, subject string) error
}

func ValidIssuer(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(s, "?#") && len(s) <= 1020 && utf8.ValidString(s)
}

func ValidClaim(s string) bool {
	switch s {
	case "", "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "scope", "scp", "client_id", "cid", "azp", "cnf", "act", "may_act", "nickname", "wip", "workload_subject":
		return false
	}
	return utf8.ValidString(s)
}

func ValidResource(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.IsAbs() && !strings.ContainsAny(s, "#|") && strings.IndexFunc(s, unicode.IsSpace) < 0
}

func ValidScope(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '!' || c > '~' || c == '"' || c == '\\' || c == '|' {
			return false
		}
	}
	return true
}

func (p Policy) Validate() error {
	if p == nil {
		return fmt.Errorf("policy is required")
	}
	seen := make(map[string]bool)
	for _, t := range p {
		if !ValidResource(t.Resource) || seen[t.Resource] {
			return fmt.Errorf("resource must be an absolute, unique target without whitespace, fragment or pipe")
		}
		seen[t.Resource] = true
		for _, r := range t.Rules {
			if !ValidClaim(r.Claim) || r.Value == "" || len(r.Scopes) == 0 {
				return fmt.Errorf("each rule requires an eligible claim, value and scopes")
			}
			for _, scope := range r.Scopes {
				if !ValidScope(scope) {
					return fmt.Errorf("invalid scope token")
				}
			}
		}
	}
	return nil
}

// AllowedScopes returns the union of matching rules in policy order and whether
// the resource was registered. The exchange layer applies signed and form scope.
func (p Policy) AllowedScopes(resource string, claims map[string]interface{}) ([]string, bool) {
	for _, target := range p {
		if target.Resource != resource {
			continue
		}
		var scopes []string
		seen := make(map[string]bool)
		for _, rule := range target.Rules {
			if !matches(claims[rule.Claim], rule.Value) {
				continue
			}
			for _, scope := range rule.Scopes {
				if !seen[scope] {
					seen[scope] = true
					scopes = append(scopes, scope)
				}
			}
		}
		return scopes, true
	}
	return nil, false
}

func matches(v interface{}, want string) bool {
	switch value := v.(type) {
	case string:
		return value == want
	case []interface{}:
		found := false
		for _, item := range value {
			s, ok := item.(string)
			if !ok {
				return false
			}
			if s == want {
				found = true
			}
		}
		return found
	case []string:
		for _, item := range value {
			if item == want {
				return true
			}
		}
	}
	return false
}

// ParseKeys validates the original JWK members before projecting onto the JOSE
// model, which does not preserve key_ops. Only public signing keys are stored.
func ParseKeys(raw json.RawMessage) (*jose.JSONWebKeySet, error) {
	var input struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &input); err != nil || len(input.Keys) < 1 || len(input.Keys) > MaxKeys {
		return nil, fmt.Errorf("jwks requires one to eight keys")
	}
	seen := make(map[string]bool)
	set := new(jose.JSONWebKeySet)
	for _, encoded := range input.Keys {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(encoded, &fields); err != nil {
			return nil, fmt.Errorf("invalid JWK")
		}
		for _, member := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
			if _, ok := fields[member]; ok {
				return nil, fmt.Errorf("public verification keys required")
			}
		}
		if ops, ok := fields["key_ops"]; ok {
			var values []string
			if json.Unmarshal(ops, &values) != nil || len(values) != 1 || values[0] != "verify" {
				return nil, fmt.Errorf("key_ops must permit public signature verification only")
			}
		}
		var key jose.JSONWebKey
		if err := json.Unmarshal(encoded, &key); err != nil || !key.Valid() || !key.IsPublic() || key.KeyID == "" || seen[key.KeyID] {
			return nil, fmt.Errorf("each key requires a unique kid and valid public material")
		}
		if _, ok := fields["use"]; ok && key.Use != "sig" {
			return nil, fmt.Errorf("key use must be sig")
		}
		switch k := key.Key.(type) {
		case *rsa.PublicKey:
			if key.Algorithm != "RS256" || k.N.BitLen() < 2048 {
				return nil, fmt.Errorf("RSA keys require RS256 and at least 2048 bits")
			}
		case *ecdsa.PublicKey:
			if key.Algorithm != "ES256" || k.Curve != elliptic.P256() {
				return nil, fmt.Errorf("EC keys require ES256 and P-256")
			}
		default:
			return nil, fmt.Errorf("unsupported verification key")
		}
		seen[key.KeyID] = true
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: key.Key, KeyID: key.KeyID, Algorithm: key.Algorithm, Use: "sig"})
	}
	return set, nil
}
