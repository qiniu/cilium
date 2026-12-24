// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package watchers

import (
	"testing"

	"github.com/stretchr/testify/require"

	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/option"
)

type fakeSecurityGroupLabelUpdater struct {
	ifName    string
	secondary bool
	updated   bool
	sgs       labels.Labels
}

func (f *fakeSecurityGroupLabelUpdater) GetContainerInterfaceName() string                 { return f.ifName }
func (f *fakeSecurityGroupLabelUpdater) GetDisableLegacyIdentifiers() bool                 { return f.secondary }
func (f *fakeSecurityGroupLabelUpdater) MarkNativeVPCSecurityGroupUpdate(*slim_corev1.Pod) {}

func (f *fakeSecurityGroupLabelUpdater) UpdateSecurityGroupIdentityLabels(sgLabels labels.Labels) bool {
	f.updated = true
	f.sgs = sgLabels
	return true
}

func securityGroupTestPod(annotations map[string]string) *slim_corev1.Pod {
	return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: annotations}}
}

func securityGroupTestPodWithLabels(labels map[string]string) *slim_corev1.Pod {
	return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Labels: labels}}
}

func TestUpdateEndpointSecurityGroupLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	const net1Key = "security-groups.las.qiniu.com/net1"
	const net2Key = "security-groups.las.qiniu.com/net2"

	endpoint := &fakeSecurityGroupLabelUpdater{ifName: "net1"}
	oldPod := securityGroupTestPod(map[string]string{net1Key: `["sg-a"]`})
	newPod := securityGroupTestPod(map[string]string{
		net1Key: `["sg-b","sg-a"]`,
		net2Key: `["sg-c"]`,
	})

	updated, err := updateEndpointSecurityGroupLabels(oldPod, newPod, endpoint)
	require.NoError(t, err)
	require.True(t, updated)
	require.True(t, endpoint.updated)
	require.Equal(t, labels.Labels{
		"las.qiniu.io/security-group-sg-a": labels.NewLabel("las.qiniu.io/security-group-sg-a", "true", labels.LabelSourceSG),
		"las.qiniu.io/security-group-sg-b": labels.NewLabel("las.qiniu.io/security-group-sg-b", "true", labels.LabelSourceSG),
	}, endpoint.sgs)
	require.NotContains(t, endpoint.sgs, "las.qiniu.io/security-group-sg-c", "only the endpoint's interface annotation applies")

	// No effective change for net1, despite net2 changing.
	endpoint.updated = false
	updated, err = updateEndpointSecurityGroupLabels(newPod, securityGroupTestPod(map[string]string{
		net1Key: `["sg-a","sg-b"]`,
	}), endpoint)
	require.NoError(t, err)
	require.False(t, updated)
	require.False(t, endpoint.updated)

	// Removing the annotation clears the SG labels.
	updated, err = updateEndpointSecurityGroupLabels(newPod, securityGroupTestPod(nil), endpoint)
	require.NoError(t, err)
	require.True(t, updated)
	require.NotNil(t, endpoint.sgs)
	require.Empty(t, endpoint.sgs)

	// A malformed new annotation leaves the endpoint untouched.
	endpoint.updated = false
	updated, err = updateEndpointSecurityGroupLabels(
		newPod,
		securityGroupTestPod(map[string]string{net1Key: `["bad/key"]`}),
		endpoint,
	)
	require.Error(t, err)
	require.False(t, updated)
	require.False(t, endpoint.updated)
}

func TestSecurityGroupLabelChangeTriggersPodUpdatePredicate(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true
	// updateK8sPodV1 uses this predicate before StripPodSpecialLabels filters
	// the legacy label from ordinary Pod identity updates.
	require.True(t, securityGroupLabelsChanged(
		securityGroupTestPodWithLabels(map[string]string{"las.qiniu.io/security-group-sg-a": "true"}),
		securityGroupTestPodWithLabels(map[string]string{"las.qiniu.io/security-group-sg-b": "true"}),
	))
}

func TestUpdateEndpointSecurityGroupLabelsUsesLegacyLabelsForEth0(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	oldPod := securityGroupTestPod(nil)
	oldPod.Labels = map[string]string{"las.qiniu.io/security-group-sg-a": "true"}
	newPod := securityGroupTestPod(nil)
	newPod.Labels = map[string]string{"las.qiniu.io/security-group-sg-b": "true"}

	eth0 := &fakeSecurityGroupLabelUpdater{ifName: "eth0"}
	updated, err := updateEndpointSecurityGroupLabels(oldPod, newPod, eth0)
	require.NoError(t, err)
	require.True(t, updated)
	require.Contains(t, eth0.sgs, "las.qiniu.io/security-group-sg-b")
	require.NotContains(t, eth0.sgs, "las.qiniu.io/security-group-sg-a")

	net1 := &fakeSecurityGroupLabelUpdater{ifName: "net1", secondary: true}
	updated, err = updateEndpointSecurityGroupLabels(oldPod, newPod, net1)
	require.NoError(t, err)
	require.False(t, updated)
	require.Empty(t, net1.sgs)
}
