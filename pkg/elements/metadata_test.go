// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright 2025 The Protobom Authors

package elements_test

import (
	"reflect"
	"testing"
	"time"

	"cel.dev/cel-go/common/types/ref"
	"github.com/stretchr/testify/require"

	"github.com/protobom/cel/pkg/runner"
)

const testSBOMPath = "testdata/github.spdx.json"

func TestMetadataGet(t *testing.T) {
	r, err := runner.NewRunner()
	require.NoError(t, err)
	vars, err := runner.BuildVariables(
		runner.WithPaths([]string{testSBOMPath}),
	)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		code    string
		mustErr bool
		eval    func(*testing.T, ref.Val)
	}{
		{"id", "sboms[0].metadata.id", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			require.Equal(t, "https://github.com/kubernetes-sigs/bom/dependency_graph/sbom-97744edb52ba65a1#DOCUMENT", v.Value())
		}},
		{"version", "sboms[0].metadata.version", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			require.Equal(t, "1", v.Value())
		}},
		{"name", "sboms[0].metadata.name", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			require.Equal(t, "com.github.kubernetes-sigs/bom", v.Value())
		}},
		{"date", "sboms[0].metadata.date", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			tm, err := time.Parse("2006-01-02 15:04:05 -0700", "2023-08-10 01:04:39 -0000")
			require.NoError(t, err)
			require.Equal(t, tm.UTC(), v.Value())
		}},
		// TODO(puerco): More SBOMs, test all fiuelds
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := r.Evaluate(tc.code, vars)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			t.Log(ret)
			tc.eval(t, ret)
		})
	}
}

func TestGetMetadataGet(t *testing.T) {
	r, err := runner.NewRunner()
	require.NoError(t, err)
	vars, err := runner.BuildVariables(
		runner.WithPaths([]string{testSBOMPath}),
	)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		code    string
		mustErr bool
		eval    func(*testing.T, ref.Val)
	}{
		{"id", "sboms[0].get_metadata().id", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			require.Equal(t, "https://github.com/kubernetes-sigs/bom/dependency_graph/sbom-97744edb52ba65a1#DOCUMENT", v.Value())
		}},
		{"version", "sboms[0].get_metadata().version", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			require.Equal(t, "1", v.Value())
		}},
		{"name", "sboms[0].get_metadata().name", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			require.Equal(t, "com.github.kubernetes-sigs/bom", v.Value())
		}},
		{"date", "sboms[0].get_metadata().date", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			tm, err := time.Parse("2006-01-02 15:04:05 -0700", "2023-08-10 01:04:39 -0000")
			require.NoError(t, err)
			require.Equal(t, tm.UTC(), v.Value())
		}},
		// Since protobom v0.7.0, the SPDX reader splits the "name (email)"
		// creator string into the person's name and email fields. The
		// authors come back as elements whose fields can be read.
		{"authors", "sboms[0].get_metadata().get_authors().map(a, [a.name, a.email, a.url])", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			authors, err := v.ConvertToNative(reflect.TypeFor[[][]string]())
			require.NoError(t, err)
			require.Equal(t, [][]string{{"Dependabot", "bot@dependa.net", ""}}, authors)
		}},
		{"authors-from-document", "size(sboms[0].get_authors())", false, func(t *testing.T, v ref.Val) {
			t.Helper()
			require.Equal(t, int64(1), v.Value())
		}},
		// TODO(puerco): More SBOMs, test all fiuelds
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := r.Evaluate(tc.code, vars)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			t.Log(ret)
			tc.eval(t, ret)
		})
	}
}
