// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright 2025 The Protobom Authors

package elements

import (
	"fmt"
	"reflect"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/checker/decls"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"github.com/protobom/protobom/pkg/sbom"
)

var (
	NodeListObject = decls.NewObjectType("protobom.protobom.NodeList")
	NodeListType   = cel.ObjectType("protobom.protobom.NodeList")
)

type NodeList struct {
	*sbom.NodeList
}

// ConvertToNative implements ref.Val.ConvertToNative.
func (nl *NodeList) ConvertToNative(typeDesc reflect.Type) (any, error) {
	if reflect.TypeOf(nl).AssignableTo(typeDesc) {
		return nl, nil
	} else if reflect.TypeOf(nl.NodeList).AssignableTo(typeDesc) {
		return nl.NodeList, nil
	}
	return nil, fmt.Errorf("type conversion error from 'NodeList' to '%v'", typeDesc)
}

// ConvertToType implements ref.Val.ConvertToType.
func (nl *NodeList) ConvertToType(typeVal ref.Type) ref.Val {
	switch typeVal {
	case NodeListType:
		return nl
	case types.TypeType:
		return NodeListType
	}
	return types.NewErr("type conversion error from '%s' to '%s'", NodeListType, typeVal)
}

// Equal implements ref.Val.Equal.
func (nl *NodeList) Equal(other ref.Val) ref.Val {
	otherNodeList, ok := other.(*NodeList)
	if !ok {
		return types.MaybeNoSuchOverloadErr(other)
	}

	if nl.NodeList.Equal(otherNodeList.NodeList) {
		return types.True
	}
	return types.False
}

// Type implements ref.Val.Type.
func (*NodeList) Type() ref.Type {
	return NodeListType
}

// Value implements ref.Val.Value.
func (nl *NodeList) Value() any {
	return nl.NodeList
}

// Add should at least merge two nodelists together.
func (nl *NodeList) Add(incoming ref.Val) {
	newNodeList, ok := incoming.(*NodeList)
	if !ok {
		// Here we should have a method to err
		return
	}

	for _, n := range newNodeList.Nodes {
		if !nl.HasNodeWithID(n.Id) {
			nl.Nodes = append(nl.Nodes, n)
		}
	}

	for _, e := range newNodeList.Edges {
		nl.AddEdge(e.From, e.Type, e.To)
	}
}

// AddEsge adds edge data to
func (nl *NodeList) AddEdge(from string, t sbom.Edge_Type, to []string) {
	for i := range nl.Edges {
		// If there is already an edge with the same data, just add
		if nl.Edges[i].From == from && nl.Edges[i].Type == t {
			for _, newTo := range to {
				add := true
				for _, existingTo := range nl.Edges[i].To {
					if existingTo == newTo {
						add = false
						break
					}
				}
				if !add {
					continue
				}
				nl.Edges[i].To = append(nl.Edges[i].To, newTo)
			}
			return
		}
	}
	// .. otherwise add a new edge
	nl.Edges = append(nl.Edges, &sbom.Edge{
		Type: t,
		From: from,
		To:   to,
	})
}

// HasNodeWithID Returns true if the NodeList already has a node with the specified ID
func (nl *NodeList) HasNodeWithID(nodeID string) bool {
	for _, n := range nl.Nodes {
		if n.Id == nodeID {
			return true
		}
	}
	return false
}

// We implement the indexer trait, slowly these types should implement more:
// // https://pkg.go.dev/cel.dev/cel-go/common/types/traits
var _ traits.Indexer = (*NodeList)(nil)

func (nl *NodeList) Get(index ref.Val) ref.Val {
	switch v := index.Value().(type) {
	case string:
		switch v {
		case "nodes":
			nodesList := make([]ref.Val, len(nl.Nodes))
			for i, node := range nl.Nodes {
				n := Node{
					Node: node,
				}
				nodesList[i] = n.ConvertToType(NodeType)
			}
			return types.NewRefValList(types.DefaultTypeAdapter, nodesList)
		case "edges":
			edgeList := make([]ref.Val, len(nl.Edges))
			for i, e := range nl.Edges {
				edgeList[i] = &Edge{
					Edge: e,
				}
			}
			return types.NewRefValList(types.DefaultTypeAdapter, edgeList)
		case "root_elements":
			return types.NewDynamicList(types.DefaultTypeAdapter, nl.RootElements)
		}
		return types.NewErr("no such key in edge: %v", index)
	default:
		return types.NewErr("no such key %v", index)
	}
}
