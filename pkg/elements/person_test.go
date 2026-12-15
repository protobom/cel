// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright 2025 The Protobom Authors

package elements_test

import (
	"testing"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/stretchr/testify/require"

	"github.com/protobom/cel/pkg/elements"
)

// keyName is the property every element answers its name on.
const keyName = "name"

func TestPersonGet(t *testing.T) {
	t.Parallel()
	p := &elements.Person{
		Person: &sbom.Person{
			Name:     "ACME Software Inc",
			IsOrg:    true,
			Email:    "sbom@acme.example",
			Url:      "https://acme.example",
			Phone:    "+1 555 0100",
			Contacts: []*sbom.Person{{Name: "Jane Doe", Email: "jane@acme.example"}},
		},
	}

	for _, tc := range []struct {
		key    string
		expect any
	}{
		{keyName, "ACME Software Inc"},
		{"is_org", true},
		{"is_software_agent", false},
		{"email", "sbom@acme.example"},
		{"url", "https://acme.example"},
		{"phone", "+1 555 0100"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, p.Get(types.String(tc.key)).Value())
		})
	}

	t.Run("contacts", func(t *testing.T) {
		t.Parallel()
		contacts, ok := p.Get(types.String("contacts")).(interface{ Size() ref.Val })
		require.True(t, ok)
		require.Equal(t, int64(1), contacts.Size().Value())
	})

	t.Run("unknown key", func(t *testing.T) {
		t.Parallel()
		require.True(t, types.IsError(p.Get(types.String("nope"))))
	})
}
