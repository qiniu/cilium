// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/nativevpc"
	"github.com/cilium/cilium/pkg/option"
)

func mustSGIdentityLabels(t *testing.T, sgs ...string) labels.Labels {
	t.Helper()
	lbls, err := nativevpc.SecurityGroupIdentityLabels(sgs)
	require.NoError(t, err)
	return lbls
}

func sgTestPod(annotations map[string]string) *slim_corev1.Pod {
	return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: annotations}}
}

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
	sgAKey := "io-cilium-sg-sg-a"
	ep.labels.OrchestrationIdentity[sgAKey] = labels.NewLabel(sgAKey, "evil", labels.LabelSourceK8s)
	ep.labels.Disabled[sgAKey] = labels.NewLabel(sgAKey, "evil", labels.LabelSourceK8s)

	require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	require.Equal(t, labels.NewLabel("io-cilium-sg-sg-a", "true", labels.LabelSourceSG),
		ep.labels.OrchestrationIdentity["io-cilium-sg-sg-a"])
	require.Equal(t, labels.NewLabel("io-cilium-sg-sg-b", "true", labels.LabelSourceSG),
		ep.labels.OrchestrationIdentity["io-cilium-sg-sg-b"])
	require.NotContains(t, ep.labels.Disabled, sgAKey)

	// Reapplying the same list is idempotent.
	require.False(t, ep.SyncSecurityGroupLabelsFromPod(pod))

	// Malformed annotations keep the last known labels (fail closed).
	pod.Annotations[key] = `["bad/key"]`
	require.False(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	require.Contains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-a")
	require.Contains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-b")

	// An empty list removes all SG labels without leaving Disabled tombstones.
	pod.Annotations[key] = `[]`
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	require.NotContains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-a")
	require.NotContains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-b")
	require.NotContains(t, ep.labels.Disabled, "io-cilium-sg-sg-a")

	// Reattach, then disable native-vpc: the SG labels are dropped.
	pod.Annotations[key] = `["sg-a"]`
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	option.Config.EnableNativeVPC = false
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(pod))
	require.NotContains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-a")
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
	require.Contains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-b")
	require.NotContains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-a")
}

func TestAcceptNativeVPCPodSnapshot(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	key := nativevpc.SecurityGroupAnnotationKey("net1")
	podA := sgTestPod(map[string]string{key: `["sg-a"]`})
	podB := sgTestPod(map[string]string{key: `["sg-b"]`})

	newEP := func(t *testing.T) *Endpoint {
		ep := &Endpoint{containerIfName: "net1", labels: labels.NewOpLabels()}
		ep.logger.Store(hivetest.Logger(t))
		require.True(t, ep.SyncSecurityGroupLabelsFromPod(podA))
		ep.SetPod(podA)
		return ep
	}

	t.Run("newer resolver snapshot is accepted without a watcher update", func(t *testing.T) {
		ep := newEP(t)
		startRev := ep.getNativeVPCSGRevision()
		require.True(t, ep.acceptNativeVPCPodSnapshot(podB, startRev))
		require.Equal(t, podB, ep.GetPod())
	})

	t.Run("stale snapshot is rejected after a watcher update", func(t *testing.T) {
		ep := newEP(t)
		staleRev := ep.getNativeVPCSGRevision()
		ep.MarkNativeVPCSecurityGroupUpdate(podB)
		require.True(t, ep.SyncSecurityGroupLabelsFromPod(podB))

		require.False(t, ep.acceptNativeVPCPodSnapshot(podA, staleRev))
		require.Equal(t, podB, ep.GetPod())
		require.Contains(t, ep.labels.OrchestrationIdentity, labels.SGKeyPrefix+"sg-b")
		require.NotContains(t, ep.labels.OrchestrationIdentity, labels.SGKeyPrefix+"sg-a")
	})

	t.Run("snapshot matching the watcher SG assignment is accepted", func(t *testing.T) {
		ep := newEP(t)
		staleRev := ep.getNativeVPCSGRevision()
		ep.MarkNativeVPCSecurityGroupUpdate(podB)
		require.True(t, ep.SyncSecurityGroupLabelsFromPod(podB))

		require.True(t, ep.acceptNativeVPCPodSnapshot(podB, staleRev))
		require.Equal(t, podB, ep.GetPod())
	})
}

func TestApplyNativeVPCMetadataLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	key := nativevpc.SecurityGroupAnnotationKey("net1")
	podA := sgTestPod(map[string]string{key: `["sg-a"]`})
	podC := sgTestPod(map[string]string{key: `["sg-c"]`})
	ep := &Endpoint{containerIfName: "net1", labels: labels.NewOpLabels()}
	ep.logger.Store(hivetest.Logger(t))
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(podA))
	ep.SetPod(podA)

	// A valid snapshot fetched after the initial validation applies sg-b.
	startRev := ep.getNativeVPCSGRevision()
	sgB := mustSGIdentityLabels(t, "sg-b")
	ep.unconditionalLock()
	applied, current, changed := ep.applyNativeVPCMetadataLabelsLocked(sgB, nil, startRev)
	ep.unlock()
	require.True(t, applied)
	require.True(t, changed)
	require.Equal(t, sgB, current)
	require.Contains(t, ep.labels.OrchestrationIdentity, labels.SGKeyPrefix+"sg-b")

	// A malformed refetch keeps the last validated SG labels.
	startRev = ep.getNativeVPCSGRevision()
	ep.unconditionalLock()
	applied, current, changed = ep.applyNativeVPCMetadataLabelsLocked(nil, errors.New("malformed annotation"), startRev)
	ep.unlock()
	require.False(t, applied)
	require.False(t, changed)
	require.Equal(t, sgB, current)

	// A watcher update that landed after the resolver started must not be
	// overwritten by the resolver's older snapshot.
	staleRev := ep.getNativeVPCSGRevision()
	ep.MarkNativeVPCSecurityGroupUpdate(podC)
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(podC))
	sgA := mustSGIdentityLabels(t, "sg-a")
	ep.unconditionalLock()
	applied, current, changed = ep.applyNativeVPCMetadataLabelsLocked(sgA, nil, staleRev)
	ep.unlock()
	require.False(t, applied)
	require.False(t, changed)
	require.Equal(t, mustSGIdentityLabels(t, "sg-c"), current)
	require.Contains(t, ep.labels.OrchestrationIdentity, labels.SGKeyPrefix+"sg-c")
	require.NotContains(t, ep.labels.OrchestrationIdentity, labels.SGKeyPrefix+"sg-a")
}

func TestNativeVPCSGUpdateConcurrentAccess(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	key := nativevpc.SecurityGroupAnnotationKey("net1")
	podA := sgTestPod(map[string]string{key: `["sg-a"]`})
	podB := sgTestPod(map[string]string{key: `["sg-b"]`})
	ep := &Endpoint{containerIfName: "net1", labels: labels.NewOpLabels()}
	ep.logger.Store(hivetest.Logger(t))
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(podA))
	ep.SetPod(podA)
	startRev := ep.getNativeVPCSGRevision()

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := range 200 {
				pod := podB
				if j%2 == 0 {
					pod = podA
				}
				ep.MarkNativeVPCSecurityGroupUpdate(pod)
				if j%3 == 0 {
					ep.SyncSecurityGroupLabelsFromPod(pod)
				}
			}
		}()
	}
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := range 200 {
				pod, rev := ep.getPodAndNativeVPCSGRevision()
				if pod != nil {
					_ = ep.acceptNativeVPCPodSnapshot(pod, rev)
					_ = ep.syncSecurityGroupLabelsFromPodAtRevision(pod, rev)
				}
				if j%3 == 0 {
					_ = ep.syncSecurityGroupLabelsFromPodAtRevision(podA, startRev)
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	// A final reconciliation with podB must converge the endpoint to sg-b
	// regardless of the interleaving.
	_ = ep.SyncSecurityGroupLabelsFromPod(podB)
	require.Contains(t, ep.labels.OrchestrationIdentity, labels.SGKeyPrefix+"sg-b")
	require.NotContains(t, ep.labels.OrchestrationIdentity, labels.SGKeyPrefix+"sg-a")
	for key, lbl := range ep.labels.OrchestrationIdentity {
		if strings.HasPrefix(key, labels.SGKeyPrefix) {
			require.Equal(t, labels.LabelSourceSG, lbl.Source)
		}
	}
	for key := range ep.labels.Custom {
		require.False(t, isNativeVPCOwnedIdentityKey(key))
	}
}

func TestNativeVPCOwnedCustomLabelsAreCleaned(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	ep := &Endpoint{containerIfName: "net1", labels: labels.NewOpLabels()}
	ep.logger.Store(hivetest.Logger(t))
	sgKey := labels.SGKeyPrefix + "sg-a"
	// Simulate labels written through the endpoint API while native-vpc was
	// disabled: they land in Custom and would otherwise survive enablement.
	ep.labels.Custom[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceK8s)
	ep.labels.Custom[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, "eth0", labels.LabelSourceK8s)
	ep.labels.Custom[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "99", labels.LabelSourceK8s)
	ep.labels.OrchestrationIdentity[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceK8s)
	ep.labels.Disabled[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceK8s)

	require.True(t, ep.SyncSecurityGroupLabelsFromPod(sgTestPod(nil)))
	ep.unconditionalLock()
	rev, _ := ep.syncInterfaceIdentityLabelLocked()
	ep.unlock()
	require.NotZero(t, rev)

	require.Empty(t, ep.labels.Custom)
	require.NotContains(t, ep.labels.Disabled, sgKey)
	identityLabels := ep.labels.IdentityLabels()
	require.NotContains(t, identityLabels, sgKey)
	require.NotContains(t, identityLabels, labels.VNIKey)
	require.Equal(t, "net1", identityLabels[labels.InterfaceKey].Value)
}

func TestRestoreCleansNativeVPCOwnedCustomLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	op := labels.NewOpLabels()
	sgKey := labels.SGKeyPrefix + "sg-a"
	op.Custom[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceK8s)
	op.Custom[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, "eth0", labels.LabelSourceK8s)
	op.Custom[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "99", labels.LabelSourceK8s)
	op.OrchestrationIdentity[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceSG)
	op.Disabled[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceSG)
	foreignSG := labels.SGKeyPrefix + "sg-foreign"
	op.OrchestrationIdentity[foreignSG] = labels.NewLabel(foreignSG, "true", labels.LabelSourceK8s)
	op.OrchestrationIdentity[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "7", labels.LabelSourceK8s)
	op.Disabled[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "7", labels.LabelSourceVNI)

	ep := &Endpoint{}
	ep.fromSerializedEndpoint(&serializableEndpoint{ContainerIfName: "net1", Labels: op})

	require.NotContains(t, ep.labels.Custom, sgKey)
	require.NotContains(t, ep.labels.Custom, labels.InterfaceKey)
	require.NotContains(t, ep.labels.Custom, labels.VNIKey)
	require.Contains(t, ep.labels.OrchestrationIdentity, sgKey, "persisted SG labels remain restorable")
	require.NotContains(t, ep.labels.Disabled, sgKey)
	require.NotContains(t, ep.labels.OrchestrationIdentity, foreignSG)
	require.NotContains(t, ep.labels.OrchestrationIdentity, labels.VNIKey)
	require.NotContains(t, ep.labels.Disabled, labels.VNIKey)
	require.Equal(t, "net1", ep.labels.OrchestrationIdentity[labels.InterfaceKey].Value)
}

func TestRestoreCleansNativeVPCOwnedCustomLabelsWhenDisabled(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = false

	op := labels.NewOpLabels()
	sgKey := labels.SGKeyPrefix + "sg-a"
	op.Custom[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceK8s)
	op.Custom[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, "eth0", labels.LabelSourceK8s)
	op.Custom[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "99", labels.LabelSourceK8s)
	op.OrchestrationIdentity[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceSG)
	op.Disabled[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceSG)

	ep := &Endpoint{}
	ep.fromSerializedEndpoint(&serializableEndpoint{ContainerIfName: "net1", Labels: op})

	require.NotContains(t, ep.labels.Custom, sgKey)
	require.NotContains(t, ep.labels.Custom, labels.InterfaceKey)
	require.NotContains(t, ep.labels.Custom, labels.VNIKey)
	require.NotContains(t, ep.labels.OrchestrationIdentity, sgKey)
	require.NotContains(t, ep.labels.Disabled, sgKey)
}

func TestProcessChangeRequestRejectsNativeVPCOwnedLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	managed := map[string]labels.Label{
		"sg source":              labels.NewLabel(labels.SGKeyPrefix+"sg-unassigned", "true", labels.LabelSourceSG),
		"sg key with k8s source": labels.NewLabel(labels.SGKeyPrefix+"sg-unassigned", "true", labels.LabelSourceK8s),
		"interface key":          labels.NewLabel(labels.InterfaceKey, "eth0", labels.LabelSourceInterface),
		"vni key":                labels.NewLabel(labels.VNIKey, "7", labels.LabelSourceVNI),
	}
	for name, lbl := range managed {
		t.Run(name, func(t *testing.T) {
			ep := &Endpoint{containerIfName: "net1", labels: labels.NewOpLabels()}
			ep.logger.Store(hivetest.Logger(t))
			newLabels := labels.NewOpLabels()
			newLabels.OrchestrationIdentity[lbl.Key] = lbl
			_, err := ep.ProcessChangeRequest(&Endpoint{labels: newLabels}, false)
			require.ErrorContains(t, err, "managed by Cilium")
			require.NotContains(t, ep.labels.OrchestrationIdentity, lbl.Key)
		})
	}

	t.Run("PATCH preserves existing native-vpc identities", func(t *testing.T) {
		ep := &Endpoint{containerIfName: "net1", labels: labels.NewOpLabels()}
		ep.logger.Store(hivetest.Logger(t))
		ep.VNIID = 7
		sgKey := labels.SGKeyPrefix + "sg-a"
		ep.labels.OrchestrationIdentity[labels.InterfaceKey] = labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface)
		ep.labels.OrchestrationIdentity[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "7", labels.LabelSourceVNI)
		ep.labels.OrchestrationIdentity[sgKey] = labels.NewLabel(sgKey, "true", labels.LabelSourceSG)
		ep.labels.OrchestrationIdentity["app"] = labels.NewLabel("app", "web", labels.LabelSourceK8s)

		newLabels := labels.NewOpLabels()
		newLabels.OrchestrationIdentity["app"] = labels.NewLabel("app", "web", labels.LabelSourceK8s)
		reason, err := ep.ProcessChangeRequest(&Endpoint{labels: newLabels}, false)
		require.NoError(t, err)
		require.Empty(t, reason)
		identityLabels := ep.labels.IdentityLabels()
		require.Contains(t, identityLabels, sgKey)
		require.Equal(t, "net1", identityLabels[labels.InterfaceKey].Value)
		require.Equal(t, "7", identityLabels[labels.VNIKey].Value)
	})
}

func TestMetadataRetryKeepsNativeVPCIdentityLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	ep := &Endpoint{containerIfName: "net1", VNIID: 7, labels: labels.NewOpLabels()}
	ep.logger.Store(hivetest.Logger(t))
	ep.labels.OrchestrationIdentity.MergeLabels(labels.Labels{
		labels.VNIKey:       labels.NewLabel(labels.VNIKey, "7", labels.LabelSourceVNI),
		labels.InterfaceKey: labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface),
		"io-cilium-sg-sg-a": labels.NewLabel("io-cilium-sg-sg-a", "true", labels.LabelSourceSG),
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
	require.Contains(t, ep.labels.IdentityLabels(), "io-cilium-sg-sg-a")
}

func TestValidateNativeVPCIdentityLabels(t *testing.T) {
	for _, label := range []labels.Label{
		labels.NewLabel(labels.VNIKey, "1", labels.LabelSourceVNI),
		labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceInterface),
		labels.NewLabel(labels.SGKeyPrefix+"sg-a", "true", labels.LabelSourceSG),
		labels.NewLabel(labels.VNIKey, "1", labels.LabelSourceK8s),
		labels.NewLabel(labels.InterfaceKey, "net1", labels.LabelSourceK8s),
		labels.NewLabel(labels.SGKeyPrefix+"sg-a", "true", labels.LabelSourceK8s),
		labels.NewLabel("other", "value", labels.LabelSourceVNI),
		labels.NewLabel("other", "value", labels.LabelSourceInterface),
		labels.NewLabel("other", "value", labels.LabelSourceSG),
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
	require.Contains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-a")

	option.Config.EnableNativeVPC = false
	ep = &Endpoint{}
	ep.fromSerializedEndpoint(newSerialized(true))
	require.NotContains(t, ep.labels.OrchestrationIdentity, "io-cilium-sg-sg-a")
	require.NotContains(t, ep.labels.Disabled, "io-cilium-sg-sg-a")
}
