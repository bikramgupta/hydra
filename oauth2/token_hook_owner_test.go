// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"github.com/ory/hydra/v2/fosite"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestHookOwnershipClaims(t *testing.T) {
	for _, name := range []string{"wip", "workload_subject"} {
		var response TokenHookResponse
		response.Session.IDToken = map[string]interface{}{name: nil}
		require.ErrorIs(t, response.validateExtraClaims(), fosite.ErrServerError)
		response.Session.AccessToken, response.Session.IDToken = response.Session.IDToken, nil
		require.ErrorIs(t, response.validateExtraClaims(), fosite.ErrServerError)
		delete(response.Session.AccessToken, name)
		require.NoError(t, response.validateExtraClaims())

		session := NewTestSession(t, "agent")
		session.AllowedTopLevelClaims = []string{name}
		session.Extra[name] = "hook-supplied"
		require.NotContains(t, session.GetJWTClaims().ToMapClaims(), name)
	}
}
