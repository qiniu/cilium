// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy/api"
	types "github.com/cilium/cilium/pkg/policy/types"
)

// TestInterfaceLabelSelectorMatch verifies the policy-plane contract of the
// native-vpc per-interface identity label:
//
//   - a CNP endpointSelector (or fromEndpoints/toEndpoints entry) that adds
//     io-cilium-native-vpc-interface selects only the matching NIC of a Pod,
//     even when every NIC carries the same Pod labels;
//   - a selector without the interface key keeps its existing behaviour and
//     selects all endpoints of the Pod;
//   - a plain-scope (VNI 0) interface is selectable as well, which covers the
//     kube-ovn VLAN attachments admitted by native-vpc.
func TestInterfaceLabelSelectorMatch(t *testing.T) {
	base := []labels.Label{
		labels.NewLabel("app", "alb", labels.LabelSourceK8s),
		labels.NewLabel("sg", "web", labels.LabelSourceK8s),
	}
	withInterface := func(ifName, vni string) labels.LabelArray {
		lbls := slices.Clone(base)
		if vni != "" {
			lbls = append(lbls, labels.NewLabel(labels.VNIKey, vni, labels.LabelSourceVNI))
		}
		if ifName != "" {
			lbls = append(lbls, labels.NewLabel(labels.InterfaceKey, ifName, labels.LabelSourceInterface))
		}
		return lbls
	}

	eth0 := withInterface("eth0", "1")
	net1 := withInterface("net1", "") // VLAN/plain-scope attachment: no VNI label
	legacy := withInterface("", "")

	selector := func(matchLabels map[string]string) *types.LabelSelector {
		es := api.EndpointSelector{
			LabelSelector: &slim_metav1.LabelSelector{MatchLabels: matchLabels},
		}
		require.NoError(t, es.Sanitize())
		return types.NewLabelSelector(es)
	}

	net1Sel := selector(map[string]string{
		"app":               "alb",
		labels.InterfaceKey: "net1",
	})
	require.True(t, net1Sel.Matches(net1))
	require.False(t, net1Sel.Matches(eth0), "the eth0 endpoint of the same Pod must not match")
	require.False(t, net1Sel.Matches(legacy))

	// Existing CNPs do not mention the interface key. They must continue to
	// select every endpoint of the Pod so upgrades do not silently drop policy.
	podSel := selector(map[string]string{"app": "alb"})
	require.True(t, podSel.Matches(eth0))
	require.True(t, podSel.Matches(net1))
	require.True(t, podSel.Matches(legacy))

	// The source can be selected explicitly to avoid matching a label that
	// happens to use the same key from another source.
	sourceSel := selector(map[string]string{
		"app": "alb",
		labels.LabelSourceInterface + ":" + labels.InterfaceKey: "net1",
	})
	require.True(t, sourceSel.Matches(net1))
	require.False(t, sourceSel.Matches(eth0))
	require.False(t, sourceSel.Matches(labels.LabelArray{
		labels.NewLabel("app", "alb", labels.LabelSourceK8s),
		labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceK8s),
	}), "an explicit interface source must not match a non-interface label")
}
