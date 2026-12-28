// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"errors"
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
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(podB))

	// This models a resolver that read podA before the watcher processed podB.
	require.False(t, ep.syncSecurityGroupLabelsFromPodAtRevision(podA, staleRevision))
	require.Contains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-b")
	require.NotContains(t, ep.labels.OrchestrationIdentity, "las.qiniu.io/security-group-sg-a")
}

func TestMetadataResolverReconcilesSecurityGroups(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true
	s := setupEndpointSuite(t)
	for _, restored := range []bool{false, true} {
		ep := newMetadataResolverEndpoint(t, s)
		ep.containerIfName = "net1"
		annotation := nativevpc.SecurityGroupAnnotationKey("net1")
		pod := func(sgs string) *slim_corev1.Pod {
			return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{annotation: sgs}}}
		}
		a, b := pod(`["a"]`), pod(`["b"]`)
		ep.SetPod(a)
		require.True(t, ep.SyncSecurityGroupLabelsFromPod(a))
		_, err := ep.metadataResolver(t.Context(), restored, true, nil, func(_, _, _ string) (*slim_corev1.Pod, *K8sMetadata, error) {
			return b, &K8sMetadata{}, nil
		})
		require.NoError(t, err)
		require.Same(t, b, ep.GetPod())
		require.NotContains(t, ep.labels.IdentityLabels(), labels.SGKeyPrefix+"a")
		require.Contains(t, ep.labels.IdentityLabels(), labels.SGKeyPrefix+"b")

		// The watcher unbinds b after the resolver captured b but before it applies it.
		empty := pod(`[]`)
		fetched, updated := make(chan struct{}), make(chan struct{})
		go func() {
			<-fetched
			ep.UpdateSecurityGroupIdentityLabels(empty, labels.Labels{})
			close(updated)
		}()
		_, err = ep.metadataResolver(t.Context(), restored, true, nil, func(_, _, _ string) (*slim_corev1.Pod, *K8sMetadata, error) {
			close(fetched)
			<-updated
			return b, &K8sMetadata{}, nil
		})
		require.ErrorContains(t, err, "stale pod metadata")
		require.Same(t, empty, ep.GetPod())
		require.NotContains(t, ep.labels.IdentityLabels(), labels.SGKeyPrefix+"b")
	}
}

func TestMetadataRetryKeepsNativeVPCIdentityLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	ep := newMetadataResolverEndpoint(t, setupEndpointSuite(t))
	ep.containerIfName = "net1"
	ep.labels.OrchestrationIdentity.MergeLabels(labels.Labels{
		labels.VNIKey:                      labels.NewLabel(labels.VNIKey, "7", labels.LabelSourceVNI),
		labels.InterfaceKey:                labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface),
		"las.qiniu.io/security-group-sg-a": labels.NewLabel("las.qiniu.io/security-group-sg-a", "true", labels.LabelSourceSG),
	})

	fetchErr := errors.New("metadata unavailable")
	_, err := ep.metadataResolver(t.Context(), false, true, nil, func(_, _, _ string) (*slim_corev1.Pod, *K8sMetadata, error) {
		b, err := nativevpc.SecurityGroupIdentityLabels([]string{"sg-b"})
		require.NoError(t, err)
		ep.UpdateSecurityGroupIdentityLabels(&slim_corev1.Pod{}, b)
		return nil, nil, fetchErr
	})
	require.ErrorIs(t, err, fetchErr)

	require.Contains(t, ep.labels.IdentityLabels(), labels.IDNameInit)
	require.Equal(t, "7", ep.labels.IdentityLabels()[labels.VNIKey].Value)
	require.Equal(t, "net1", ep.labels.IdentityLabels()[labels.InterfaceKey].Value)
	require.NotContains(t, ep.labels.IdentityLabels(), labels.SGKeyPrefix+"sg-a")
	require.Contains(t, ep.labels.IdentityLabels(), labels.SGKeyPrefix+"sg-b")

	refetch := func(raw string) {
		t.Helper()
		pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{nativevpc.SecurityGroupAnnotationKey("net1"): raw}}}
		_, err := ep.metadataResolver(t.Context(), false, true, nil, func(_, _, _ string) (*slim_corev1.Pod, *K8sMetadata, error) {
			return pod, &K8sMetadata{}, nil
		})
		require.NoError(t, err)
	}
	refetch(`["bad/key"]`)
	require.Contains(t, ep.labels.IdentityLabels(), labels.SGKeyPrefix+"sg-b")
	require.NotContains(t, ep.labels.IdentityLabels(), labels.IDNameInit)
	refetch(`["sg-c"]`)
	require.NotContains(t, ep.labels.IdentityLabels(), labels.SGKeyPrefix+"sg-b")
	require.Contains(t, ep.labels.IdentityLabels(), labels.SGKeyPrefix+"sg-c")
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

func TestRestoreLegacyCustomSecurityGroup(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	key := labels.SGKeyPrefix + "sg-a"
	for _, secondary := range []bool{false, true} {
		op := labels.NewOpLabels()
		op.Custom = labels.Map2Labels(map[string]string{key: "true", "app": "web"}, labels.LabelSourceK8s)
		op.OrchestrationInfo = labels.Map2Labels(map[string]string{key: "true", "note": "keep"}, labels.LabelSourceK8s)
		ep := &Endpoint{}
		ep.logger.Store(hivetest.Logger(t))
		ep.fromSerializedEndpoint(&serializableEndpoint{ContainerIfName: "nic0", DisableLegacyIdentifiers: secondary, Labels: op})
		pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Labels: map[string]string{key: "true"}}}

		rev := ep.identityRevision
		changed := ep.SyncSecurityGroupLabelsFromPod(pod)
		if secondary {
			require.False(t, changed)
			require.Equal(t, rev, ep.identityRevision)
		} else {
			require.True(t, changed)
			require.Greater(t, ep.identityRevision, rev)
		}
		require.NotContains(t, ep.labels.Custom, key)
		require.Equal(t, "web", ep.labels.Custom["app"].Value)
		require.Equal(t, "keep", ep.labels.OrchestrationInfo["note"].Value)
		// restoreIdentity feeds AllLabels (not IdentityLabels) to the allocator filter.
		if secondary {
			require.NotContains(t, ep.labels.AllLabels(), key)
			require.NotContains(t, ep.labels.IdentityLabels(), key)
			pod.Annotations = map[string]string{nativevpc.SecurityGroupAnnotationKey("nic0"): `["sg-a"]`}
			require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
		}
		require.Equal(t, labels.LabelSourceSG, ep.labels.AllLabels()[key].Source)
		require.False(t, ep.SyncSecurityGroupLabelsFromPod(pod))
		pod.Labels, pod.Annotations = nil, nil
		require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
		require.NotContains(t, ep.labels.IdentityLabels(), key)
	}
}

func TestRestoreCleansNativeVPCOwnedCustomLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	op := labels.NewOpLabels()
	for _, key := range []string{labels.VNIKey, labels.InterfaceKey, labels.SGKeyPrefix + "sg-a"} {
		for _, set := range []labels.Labels{op.Custom, op.OrchestrationInfo, op.Disabled} {
			set[key] = labels.NewLabel(key, "old", labels.LabelSourceK8s)
		}
	}
	op.OrchestrationIdentity[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "old", labels.LabelSourceK8s)
	op.OrchestrationIdentity[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, "old", labels.LabelSourceK8s)
	op.OrchestrationIdentity[labels.SGKeyPrefix+"sg-a"] = labels.NewLabel(labels.SGKeyPrefix+"sg-a", "true", labels.LabelSourceK8s)
	op.Disabled[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "old", labels.LabelSourceK8s)

	ep := &Endpoint{}
	ep.fromSerializedEndpoint(&serializableEndpoint{ContainerIfName: "net1", Labels: op})

	require.Empty(t, ep.labels.Custom)
	require.Empty(t, ep.labels.Disabled)
	require.Empty(t, ep.labels.OrchestrationInfo)
	require.Equal(t, interfaceIdentityLabels("net1"), ep.labels.AllLabels())
	require.NotContains(t, ep.labels.OrchestrationIdentity, labels.VNIKey)
	require.NotContains(t, ep.labels.OrchestrationIdentity, labels.SGKeyPrefix+"sg-a")
	require.Equal(t, "net1", ep.labels.OrchestrationIdentity[labels.InterfaceKey].Value)
}

func TestNativeVPCPatchAndModeSwitch(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true
	op := labels.NewOpLabels()
	key := labels.SGKeyPrefix + "sg-a"
	op.OrchestrationIdentity[key] = labels.NewLabel(key, "true", labels.LabelSourceSG)
	op.OrchestrationInfo[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "99", labels.LabelSourceK8s)
	ep := &Endpoint{}
	ep.logger.Store(hivetest.Logger(t))
	ep.fromSerializedEndpoint(&serializableEndpoint{ContainerIfName: "net1", VNIID: 7, Labels: op})
	want := ep.labels.AllLabels()
	require.Equal(t, "7", want[labels.VNIKey].Value)
	patch := &Endpoint{labels: labels.NewOpLabels()}
	for _, k := range []string{key, labels.VNIKey, labels.InterfaceKey} {
		patch.labels.Custom = labels.Map2Labels(map[string]string{k: "wrong"}, labels.LabelSourceK8s)
		_, err := ep.ProcessChangeRequest(patch, false)
		require.ErrorContains(t, err, "managed by Cilium")
	}
	patch.labels.Custom = nil
	_, err := ep.ProcessChangeRequest(patch, false)
	require.NoError(t, err)
	require.Equal(t, want, ep.labels.IdentityLabels())
	option.Config.EnableNativeVPC = false
	downgraded := &Endpoint{}
	downgraded.fromSerializedEndpoint(&serializableEndpoint{ContainerIfName: "net1", VNIID: 7, Labels: ep.labels})
	require.Empty(t, downgraded.labels.AllLabels())
	require.Zero(t, downgraded.VNIID)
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
