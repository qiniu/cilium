// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/nativevpc"
	"github.com/cilium/cilium/pkg/option"
)

func TestSyncSecurityGroupLabelsFromPod(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	ep := &Endpoint{
		containerIfName: "net1",
		labels:          labels.NewOpLabels(),
	}
	ep.logger.Store(hivetest.Logger(t))
	key := nativevpc.SecurityGroupAnnotationKey("net1")
	pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
		key: `["sg-b","sg-a","sg-a"]`,
	}}}

	// A Cilium-owned SG key must win over a pre-existing label of another
	// source or a disabled tombstone.
	sgAKey := "las.qiniu.io/security-group-sg-a"
	ep.labels.OrchestrationIdentity[sgAKey] = labels.NewLabel(sgAKey, "evil", labels.LabelSourceK8s)
	ep.labels.Disabled[sgAKey] = labels.NewLabel(sgAKey, "evil", labels.LabelSourceK8s)

	require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	require.Equal(t, labels.NewLabel("las.qiniu.io/security-group-sg-a", "true", labels.LabelSourceSG),
		ep.labels.OrchestrationIdentity["las.qiniu.io/security-group-sg-a"])
	require.Equal(t, labels.NewLabel("las.qiniu.io/security-group-sg-b", "true", labels.LabelSourceSG),
		ep.labels.OrchestrationIdentity["las.qiniu.io/security-group-sg-b"])
	require.NotContains(t, ep.labels.Disabled, sgAKey)

	// Reapplying the same list is idempotent.
	require.False(t, ep.SyncSecurityGroupLabelsFromPod(pod))

	// Malformed annotations keep the last known labels (fail closed).
	pod.Annotations[key] = `["bad/key"]`
	require.False(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	require.Contains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-a")
	require.Contains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-b")

	// An empty list removes all SG labels without leaving Disabled tombstones.
	pod.Annotations[key] = `[]`
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	require.NotContains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-a")
	require.NotContains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-b")
	require.NotContains(t, ep.labels.Disabled, "las.qiniu.io/security-group-sg-a")

	// Reattach, then disable native-vpc: the SG labels are dropped.
	pod.Annotations[key] = `["sg-a"]`
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	option.Config.EnableNativeVPC = false
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	require.NotContains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-a")
}

func TestSyncLegacySecurityGroupLabelsToEth0(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Labels: map[string]string{
		"las.qiniu.io/security-group-sg-a": "true",
	}}}

	eth0 := &Endpoint{containerIfName: "eth0", labels: labels.NewOpLabels()}
	eth0.logger.Store(hivetest.Logger(t))
	require.True(t, eth0.SyncSecurityGroupLabelsFromPod(pod))
	require.Contains(t, eth0.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-a")

	net1 := &Endpoint{containerIfName: "net1", disableLegacyIdentifiers: true, labels: labels.NewOpLabels()}
	net1.logger.Store(hivetest.Logger(t))
	require.False(t, net1.SyncSecurityGroupLabelsFromPod(pod))
	require.Empty(t, net1.labels.OrchestrationIdentity)
}

func TestStaleSecurityGroupSnapshotDoesNotOverwriteWatcherUpdate(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	ep := &Endpoint{containerIfName: "net1", labels: labels.NewOpLabels()}
	ep.logger.Store(hivetest.Logger(t))
	key := nativevpc.SecurityGroupAnnotationKey("net1")
	podA := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
		key: `["sg-a"]`,
	}}}
	podB := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
		key: `["sg-b"]`,
	}}}

	require.True(t, ep.SyncSecurityGroupLabelsFromPod(podA))
	staleRevision := ep.getNativeVPCSGRevision()
	ep.MarkNativeVPCSecurityGroupUpdate(podB)
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(podB))

	// This models a resolver that read podA before the watcher processed podB.
	require.False(t, ep.syncSecurityGroupLabelsFromPodAtRevision(podA, staleRevision))
	require.Contains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-b")
	require.NotContains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-a")
}

func TestMetadataRetryKeepsNativeVPCIdentityLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	ep := &Endpoint{containerIfName: "net1", VNIID: 7, labels: labels.NewOpLabels()}
	ep.logger.Store(hivetest.Logger(t))
	ep.labels.OrchestrationIdentity.MergeLabels(labels.Labels{
		labels.VNIKey:                      labels.NewLabel(labels.VNIKey, "7", labels.LabelSourceVNI),
		labels.InterfaceKey:                labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface),
		"las.qiniu.io/security-group-sg-a": labels.NewLabel("las.qiniu.io/security-group-sg-a", "true", labels.LabelSourceSG),
	})

	identityLabels := labels.Labels{
		labels.IDNameInit: labels.NewLabel(labels.IDNameInit, "", labels.LabelSourceReserved),
	}
	ep.unconditionalRLock()
	for key, label := range ep.labels.IdentityLabels() {
		if label.Source == labels.LabelSourceVNI || label.Source == labels.LabelSourceInterface || label.Source == labels.LabelSourceSG {
			identityLabels[key] = label
		}
	}
	ep.runlock()

	ep.unconditionalLock()
	ep.replaceIdentityLabels(labels.LabelSourceAny, identityLabels)
	ep.unlock()

	require.Contains(t, ep.labels.IdentityLabels(), labels.IDNameInit)
	require.Equal(t, "7", ep.labels.IdentityLabels()[labels.VNIKey].Value)
	require.Equal(t, "net1", ep.labels.IdentityLabels()[labels.InterfaceKey].Value)
	require.Contains(t, ep.labels.IdentityLabels(), "las.qiniu.io/security-group-sg-a")
}

func TestValidateNativeVPCIdentityLabels(t *testing.T) {
	for _, label := range []labels.Label{
		labels.NewLabel(labels.VNIKey, "1", labels.LabelSourceVNI),
		labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface),
		labels.NewLabel(labels.SGKeyPrefix+"sg-a", "true", labels.LabelSourceSG),
	} {
		require.Error(t, ValidateNativeVPCIdentityLabels(labels.Labels{label.Key: label}))
	}
	require.NoError(t, ValidateNativeVPCIdentityLabels(labels.Labels{
		"app": labels.NewLabel("app", "web", labels.LabelSourceK8s),
	}))
}

func TestRestoreSecurityGroupLabelsRespectMode(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })

	newSerialized := func(withSG bool) *serializableEndpoint {
		op := labels.NewOpLabels()
		op.OrchestrationIdentity["app"] = labels.NewLabel("app", "alb", labels.LabelSourceK8s)
		if withSG {
			sgLabels, err := nativevpc.SecurityGroupIdentityLabels([]string{"sg-a"})
			require.NoError(t, err)
			op.OrchestrationIdentity.MergeLabels(sgLabels)
		}
		return &serializableEndpoint{ContainerIfName: "net1", Labels: op}
	}

	option.Config.EnableNativeVPC = true
	ep := &Endpoint{}
	ep.fromSerializedEndpoint(newSerialized(true))
	require.Contains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-a")

	option.Config.EnableNativeVPC = false
	ep = &Endpoint{}
	ep.fromSerializedEndpoint(newSerialized(true))
	require.NotContains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-a")
	require.NotContains(t, ep.labels.Disabled, "las.qiniu.io/security-group-sg-a")
}
