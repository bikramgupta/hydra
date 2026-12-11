// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/url"
	"testing"
)

func TestOptionalPresenter(t *testing.T) {
	for _, tc := range []struct {
		name       string
		header     string
		form       string
		wantLookup bool
		wantErr    error
	}{
		{"anonymous", "", "", false, nil},
		{"bare ID", "", "client_id=known", false, nil},
		{"post secret", "", "client_id=c&client_secret=valid", true, nil},
		{"empty secret", "", "client_id=c&client_secret=", false, ErrInvalidClient},
		{"assertion without type", "", "client_assertion=value", false, ErrInvalidRequest},
		{"two IDs", "", "client_id=c&client_id=d", false, ErrInvalidRequest},
		{"two methods", "Basic Yzpw", "client_id=c&client_secret=valid", false, ErrInvalidRequest},
		{"basic", "Basic Yzpw", "", true, nil},
		{"malformed", "Bearer unknown", "", false, ErrInvalidClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			cfg := &Config{ClientAuthenticationStrategy: func(context.Context, *http.Request, url.Values) (Client, error) {
				calls++
				return &DefaultClient{ID: "c"}, nil
			}}
			form, err := url.ParseQuery(tc.form)
			require.NoError(t, err)
			req := &http.Request{Header: make(http.Header), PostForm: form}
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			client, err := (&Fosite{Config: cfg}).authenticatePresenter(t.Context(), req)
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantLookup, calls == 1)
			require.Equal(t, tc.wantLookup, client != nil)
		})
	}
}
