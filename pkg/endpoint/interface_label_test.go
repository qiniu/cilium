// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/option"
)

func TestSyncInterfaceIdentityLabel(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	ep := &Endpoint{
		containerIfName: "net1",
		labels:          labels.NewOpLabels(),
	}
	ep.logger.Store(hivetest.Logger(t))
	want := labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface)

	ep.unconditionalLock()
	rev, ifLabels := ep.syncInterfaceIdentityLabelLocked()
	ep.unlock()
	require.NotZero(t, rev)
	require.Equal(t, want, ep.labels.OrchestrationIdentity[labels.InterfaceKey])
	require.Equal(t, labels.Labels{labels.InterfaceKey: want}, ifLabels)

	// Reconciliation is idempotent: repeated metadata resolution must not churn
	// the numeric identity.
	ep.unconditionalLock()
	rev, _ = ep.syncInterfaceIdentityLabelLocked()
	ep.unlock()
	require.Zero(t, rev)

	// The key is Cilium-owned. A conflicting source or a disabled tombstone
	// must not mask the CNI-provided interface name.
	ep.labels.OrchestrationIdentity[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, "eth0", labels.LabelSourceK8s)
	ep.labels.Disabled[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, "eth0", labels.LabelSourceK8s)
	ep.unconditionalLock()
	rev, _ = ep.syncInterfaceIdentityLabelLocked()
	ep.unlock()
	require.NotZero(t, rev)
	require.Equal(t, want, ep.labels.OrchestrationIdentity[labels.InterfaceKey])
	_, disabled := ep.labels.Disabled[labels.InterfaceKey]
	require.False(t, disabled)

	// Disabling native-vpc removes the dimension without leaving a disabled
	// tombstone behind, so re-enabling can restore it cleanly.
	option.Config.EnableNativeVPC = false
	ep.unconditionalLock()
	rev, ifLabels = ep.syncInterfaceIdentityLabelLocked()
	ep.unlock()
	require.NotZero(t, rev)
	require.Nil(t, ifLabels)
	_, ok := ep.labels.OrchestrationIdentity[labels.InterfaceKey]
	require.False(t, ok)
	_, disabled = ep.labels.Disabled[labels.InterfaceKey]
	require.False(t, disabled)

	option.Config.EnableNativeVPC = true
	ep.unconditionalLock()
	rev, _ = ep.syncInterfaceIdentityLabelLocked()
	ep.unlock()
	require.NotZero(t, rev)
	require.Equal(t, want, ep.labels.OrchestrationIdentity[labels.InterfaceKey])

	// An endpoint without a container-facing interface name gets no label and
	// does not keep a stale one.
	ep.containerIfName = ""
	ep.unconditionalLock()
	rev, ifLabels = ep.syncInterfaceIdentityLabelLocked()
	ep.unlock()
	require.NotZero(t, rev)
	require.Nil(t, ifLabels)
	_, ok = ep.labels.OrchestrationIdentity[labels.InterfaceKey]
	require.False(t, ok)

	ep.unconditionalLock()
	rev, _ = ep.syncInterfaceIdentityLabelLocked()
	ep.unlock()
	require.Zero(t, rev)
}

func TestRestoreInterfaceIdentityLabel(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })

	newSerialized := func(ifName string, withInterfaceLabel bool) *serializableEndpoint {
		op := labels.NewOpLabels()
		op.OrchestrationIdentity["app"] = labels.NewLabel("app", "alb", labels.LabelSourceK8s)
		if withInterfaceLabel {
			op.OrchestrationIdentity[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface)
		}
		return &serializableEndpoint{
			ContainerIfName: ifName,
			Labels:          op,
		}
	}

	want := labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface)

	option.Config.EnableNativeVPC = true
	ep := &Endpoint{}
	ep.fromSerializedEndpoint(newSerialized("net1", false))
	require.Equal(t, want, ep.labels.OrchestrationIdentity[labels.InterfaceKey],
		"the restored identity must carry the interface dimension before it is allocated")

	// A restored label is not kept for an endpoint without an interface name.
	ep = &Endpoint{}
	ep.fromSerializedEndpoint(newSerialized("", true))
	_, ok := ep.labels.OrchestrationIdentity[labels.InterfaceKey]
	require.False(t, ok)

	// Disabling native-vpc removes a label restored from a previous run.
	option.Config.EnableNativeVPC = false
	ep = &Endpoint{}
	ep.fromSerializedEndpoint(newSerialized("net1", true))
	_, ok = ep.labels.OrchestrationIdentity[labels.InterfaceKey]
	require.False(t, ok)
	_, disabled := ep.labels.Disabled[labels.InterfaceKey]
	require.False(t, disabled)
}
