// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"
)

const WorkloadAssertionType = "oauth-wag+jwt"

var ErrInvalidAssertionType = errors.New("invalid assertion media type")

// IsWorkloadAssertionType checks whether a JOSE typ header matches the WAG
// profile media type using ASCII-only MIME case folding.
func IsWorkloadAssertionType(typ string) bool {
	for i := range len(typ) {
		if typ[i] >= utf8.RuneSelf {
			return false
		}
	}
	return strings.EqualFold(typ, WorkloadAssertionType) || strings.EqualFold(typ, "application/"+WorkloadAssertionType)
}

// ClassifyWorkloadAssertionType returns whether a JOSE typ selects WAG. A WAG
// media type with parameters or surrounding whitespace fails closed on all paths.
func ClassifyWorkloadAssertionType(value interface{}) (bool, error) {
	typ, ok := value.(string)
	if !ok {
		return false, ErrInvalidAssertionType
	}
	if IsWorkloadAssertionType(typ) {
		return true, nil
	}
	base, _, _ := strings.Cut(typ, ";")
	if IsWorkloadAssertionType(strings.TrimSpace(base)) {
		return false, ErrInvalidAssertionType
	}
	return false, nil
}

// AssertionProfileHandler selects an assertion grant before ordinary client
// lookup. The presenter is nil for anonymous presentation. A selected profile
// owns issuance only after verification succeeds.
type AssertionProfileHandler interface {
	TokenEndpointHandler
	HandleAssertionProfile(context.Context, AccessRequester, Client) error
}

func (f *Fosite) authenticatePresenter(ctx context.Context, r *http.Request) (Client, error) {
	for _, key := range []string{"grant_type", "assertion", "client_id", "client_secret", "client_assertion", "client_assertion_type", "scope"} {
		if len(r.PostForm[key]) > 1 {
			return nil, ErrInvalidRequest
		}
	}
	form := r.PostForm
	headers := r.Header.Values("Authorization")
	jwtAuth := form.Has("client_assertion") || form.Has("client_assertion_type")
	if len(headers) > 1 || (len(headers) > 0 && (form.Has("client_id") || form.Has("client_secret") || jwtAuth)) || (jwtAuth && form.Has("client_secret")) {
		return nil, ErrInvalidRequest
	}
	if len(headers) == 0 && !form.Has("client_secret") && !jwtAuth {
		return nil, nil
	}
	if len(headers) > 0 {
		name, secret, ok := r.BasicAuth()
		if !ok || name == "" || secret == "" {
			return nil, ErrInvalidClient
		}
	}
	if form.Has("client_secret") && (form.Get("client_id") == "" || form.Get("client_secret") == "") {
		return nil, ErrInvalidClient
	}
	if jwtAuth && (form.Get("client_assertion") == "" || form.Get("client_assertion_type") != clientAssertionJWTBearerType) {
		return nil, ErrInvalidRequest
	}
	client, err := f.AuthenticateClient(ctx, r, form)
	if err != nil {
		return nil, err
	}
	if client == nil || client.IsPublic() {
		return nil, ErrInvalidClient
	}
	return client, nil
}
