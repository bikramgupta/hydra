// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestResourceErrorSerialization(t *testing.T) {
	const uri = "https://as.example/help/workloads"
	for _, legacy := range []bool{true, false} {
		problem := ErrInvalidTarget.WithURI(uri).WithLegacyFormat(legacy)
		require.Equal(t, 400, problem.StatusCode())
		require.Equal(t, uri, problem.ToValues().Get("error_uri"))
		data, err := json.Marshal(problem)
		require.NoError(t, err)
		var fields map[string]any
		require.NoError(t, json.Unmarshal(data, &fields))
		require.Equal(t, "invalid_target", fields["error"])
		require.Equal(t, uri, fields["error_uri"])
		var decoded RFC6749Error
		require.NoError(t, json.Unmarshal(data, &decoded))
		require.Equal(t, uri, decoded.URIField)
		data, err = json.Marshal(ErrInvalidTarget.WithLegacyFormat(legacy))
		require.NoError(t, err)
		require.NotContains(t, string(data), "error_uri")
		require.False(t, ErrInvalidTarget.ToValues().Has("error_uri"))
	}
}
