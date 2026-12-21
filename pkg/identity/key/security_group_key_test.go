// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package key

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/labels"
)

// TestSecurityGroupIdentityKeySeparation verifies that SG/NP membership is
// part of the policy identity. An endpoint with multiple SGs gets one identity
// containing all SG labels; a different SG set yields a different identity.
func TestSecurityGroupIdentityKeySeparation(t *testing.T) {
	identityFor := func(sgKeys ...string) *GlobalIdentity {
		lbls := labels.Labels{
			"app":               labels.NewLabel("app", "alb", labels.LabelSourceK8s),
			labels.InterfaceKey: labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface),
			labels.VNIKey:       labels.NewLabel(labels.VNIKey, "1", labels.LabelSourceVNI),
		}
		for _, sgKey := range sgKeys {
			key := labels.SGKeyPrefix + sgKey
			lbls[key] = labels.NewLabel(key, "true", labels.LabelSourceSG)
		}
		return &GlobalIdentity{LabelArray: lbls.LabelArray()}
	}

	sgA := identityFor("sg-a")
	sgB := identityFor("sg-b")
	sgAB := identityFor("sg-a", "sg-b")
	require.NotEqual(t, sgA.GetKey(), sgB.GetKey())
	require.NotEqual(t, sgA.GetKey(), sgAB.GetKey())
	require.NotEqual(t, sgB.GetKey(), sgAB.GetKey())
	require.Equal(t, sgAB.GetKey(), identityFor("sg-b", "sg-a").GetKey(),
		"SG list ordering must not change the identity")
	require.Contains(t, sgAB.GetAsMap(), labels.LabelSourceSG+":"+labels.SGKeyPrefix+"sg-a")
}
