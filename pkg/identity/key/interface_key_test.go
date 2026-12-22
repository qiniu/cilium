// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package key

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/labels"
)

// TestInterfaceIdentityKeySeparation pins the policy-plane invariant for the
// native-vpc per-interface dimension. Endpoints of one Pod share their
// Kubernetes labels, so without the interface label every NIC collapses into
// one identity and an endpointSelector cannot target just one of them.
func TestInterfaceIdentityKeySeparation(t *testing.T) {
	identityFor := func(ifName, vni string) *GlobalIdentity {
		lbls := labels.Labels{
			"app": labels.NewLabel("app", "alb", labels.LabelSourceK8s),
			"sg":  labels.NewLabel("sg", "web", labels.LabelSourceK8s),
		}
		if ifName != "" {
			lbls[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, ifName, labels.LabelSourceInterface)
		}
		if vni != "" {
			lbls[labels.VNIKey] = labels.NewLabel(labels.VNIKey, vni, labels.LabelSourceVNI)
		}
		return &GlobalIdentity{LabelArray: lbls.LabelArray()}
	}

	eth0 := identityFor("eth0", "1")
	net1 := identityFor("net1", "")
	withoutInterface := identityFor("", "1")

	require.NotEqual(t, eth0.GetKey(), net1.GetKey(),
		"two NICs with identical Pod labels must get distinct identities")
	require.NotEqual(t, eth0.GetKey(), withoutInterface.GetKey(),
		"adding the interface dimension must change the identity key")
	require.Equal(t, eth0.GetKey(), identityFor("eth0", "1").GetKey(),
		"endpoints with the same Pod labels, VNI and interface must share one identity")
	require.Contains(t, eth0.GetAsMap(), labels.LabelSourceInterface+":"+labels.InterfaceKey)
}
