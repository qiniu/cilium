// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy/api"
	types "github.com/cilium/cilium/pkg/policy/types"
)

// TestSecurityGroupLabelSelectorMatch verifies the CNP-side contract of the
// native-vpc per-interface SG list: every SG/NP gets its own identity label,
// one CNP per SG selects exactly the endpoints that carry that SG, and
// multiple SGs can select the same endpoint independently.
func TestSecurityGroupLabelSelectorMatch(t *testing.T) {
	sgLabel := func(key string) labels.Label {
		return labels.NewLabel(key, "true", labels.LabelSourceSG)
	}
	endpointLabels := func(ifName string, sgKeys ...string) labels.LabelArray {
		lbls := labels.LabelArray{
			labels.NewLabel("app", "alb", labels.LabelSourceK8s),
			labels.NewLabel(labels.InterfaceKey, ifName, labels.LabelSourceInterface),
			labels.NewLabel(labels.VNIKey, "1", labels.LabelSourceVNI),
		}
		for _, sgKey := range sgKeys {
			lbls = append(lbls, sgLabel(labels.SGKeyPrefix+sgKey))
		}
		return lbls
	}

	podA_net1 := endpointLabels("net1", "sg-a", "sg-b")
	podA_net2 := endpointLabels("net2", "sg-b")
	podB_net1 := endpointLabels("net1", "sg-a")

	selector := func(matchLabels map[string]string) *types.LabelSelector {
		es := api.EndpointSelector{
			LabelSelector: &slim_metav1.LabelSelector{MatchLabels: matchLabels},
		}
		require.NoError(t, es.Sanitize())
		return types.NewLabelSelector(es)
	}

	sgA := selector(map[string]string{labels.SGKeyPrefix + "sg-a": "true"})
	require.True(t, sgA.Matches(podA_net1))
	require.True(t, sgA.Matches(podB_net1))
	require.False(t, sgA.Matches(podA_net2), "an endpoint without sg-a must not match")

	sgB := selector(map[string]string{labels.SGKeyPrefix + "sg-b": "true"})
	require.True(t, sgB.Matches(podA_net1), "multiple SGs can match the same endpoint")
	require.True(t, sgB.Matches(podA_net2))
	require.False(t, sgB.Matches(podB_net1))

	// An SG bound to a specific NIC can be narrowed with the existing
	// interface identity label without losing the SG identity dimension.
	sgBOnNet2 := selector(map[string]string{
		labels.SGKeyPrefix + "sg-b": "true",
		labels.InterfaceKey:         "net2",
	})
	require.False(t, sgBOnNet2.Matches(podA_net1))
	require.True(t, sgBOnNet2.Matches(podA_net2))

	// Ensure the maximum supported SG key still produces a valid source-less
	// selector (the "any." prefix is added by Cilium's selector sanitizer).
	maxSGKey := strings.Repeat("a", 46)
	require.Len(t, labels.LabelSourceAny+"."+labels.SGKeyPrefix+maxSGKey, 63)
	maxSelector := selector(map[string]string{labels.SGKeyPrefix + maxSGKey: "true"})
	require.True(t, maxSelector.Matches(endpointLabels("net1", maxSGKey)))

	dotSelector := selector(map[string]string{labels.SGKeyPrefix + "sg.web": "true"})
	require.True(t, dotSelector.Matches(endpointLabels("net1", "sg.web")))
}
