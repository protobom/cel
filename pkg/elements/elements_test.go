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

// The fields of the other elements an expression could not read: what kind
// of file a node is and its media type, the root elements of a node list,
// and the lifecycle stages a document declares.
func TestElementFields(t *testing.T) {
	t.Parallel()
	node := &elements.Node{Node: &sbom.Node{
		Type: sbom.Node_FILE, FileKind: sbom.Node_FILE_KIND_DIRECTORY, ContentType: "text/plain",
	}}
	require.Equal(t, "FILE_KIND_DIRECTORY", node.Get(types.String("file_kind")).Value())
	require.Equal(t, "text/plain", node.Get(types.String("content_type")).Value())

	nl := &elements.NodeList{NodeList: &sbom.NodeList{RootElements: []string{"root-1", "root-2"}}}
	roots, ok := nl.Get(types.String("root_elements")).(interface{ Size() ref.Val })
	require.True(t, ok)
	require.Equal(t, int64(2), roots.Size().Value())

	build := sbom.DocumentType_BUILD
	name := "Build SBOM"
	md := &elements.Metadata{Metadata: &sbom.Metadata{
		DocumentTypes: []*sbom.DocumentType{{Type: &build, Name: &name}},
	}}
	docTypes, ok := md.Get(types.String("document_types")).(interface {
		Size() ref.Val
		Get(ref.Val) ref.Val
	})
	require.True(t, ok)
	require.Equal(t, int64(1), docTypes.Size().Value())
	first, ok := docTypes.Get(types.Int(0)).(interface{ Get(ref.Val) ref.Val })
	require.True(t, ok)
	require.Equal(t, "BUILD", first.Get(types.String("type")).Value())
	require.Equal(t, "Build SBOM", first.Get(types.String("name")).Value())
}

// A node's properties and external references are lists of elements an
// expression reads into and filters: handed back as bare messages they
// could only be counted.
func TestNodePropertiesAndReferences(t *testing.T) {
	t.Parallel()
	node := &elements.Node{Node: &sbom.Node{
		Properties: []*sbom.Property{{Name: "bsi:component:filename", Data: "app.tgz"}},
		ExternalReferences: []*sbom.ExternalReference{{
			Type:   sbom.ExternalReference_DOWNLOAD,
			Url:    "https://dl.example/app.tgz",
			Hashes: map[int32]string{int32(sbom.HashAlgorithm_SHA512): "abc"},
		}},
	}}

	props, ok := node.Get(types.String("properties")).(interface{ Get(ref.Val) ref.Val })
	require.True(t, ok)
	prop, ok := props.Get(types.Int(0)).(*elements.Property)
	require.True(t, ok, "a property comes back as a Property element")
	require.Equal(t, "bsi:component:filename", prop.Get(types.String("name")).Value())
	require.Equal(t, "app.tgz", prop.Get(types.String("data")).Value())

	refs, ok := node.Get(types.String("external_references")).(interface{ Get(ref.Val) ref.Val })
	require.True(t, ok)
	er, ok := refs.Get(types.Int(0)).(*elements.ExternalReference)
	require.True(t, ok, "a reference comes back as an ExternalReference element")
	require.Equal(t, "DOWNLOAD", er.Get(types.String("type")).Value())
	require.Equal(t, "https://dl.example/app.tgz", er.Get(types.String("url")).Value())
}

// A reference's type reads as its name whatever its number: the name used
// to be looked up only when the number was also an edge type, so the
// types past the last edge type (a source artifact among them) read as
// UNKNOWN.
func TestExternalReferenceType(t *testing.T) {
	t.Parallel()
	for _, typ := range []sbom.ExternalReference_ExternalReferenceType{
		sbom.ExternalReference_DOWNLOAD,
		sbom.ExternalReference_SOURCE_ARTIFACT,
		sbom.ExternalReference_VCS,
	} {
		er := &elements.ExternalReference{ExternalReference: &sbom.ExternalReference{Type: typ}}
		require.Equal(t, typ.String(), er.Get(types.String("type")).Value())
	}
	unknown := &elements.ExternalReference{ExternalReference: &sbom.ExternalReference{Type: 9999}}
	require.Equal(t, "UNKNOWN", unknown.Get(types.String("type")).Value())
}
