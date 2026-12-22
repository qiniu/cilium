// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"errors"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	fakeTypes "github.com/cilium/cilium/pkg/datapath/fake/types"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/ipcache"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/nativevpc"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
	testipcache "github.com/cilium/cilium/pkg/testutils/ipcache"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
)

func newNativeVPCMetadataTestEndpoint(t *testing.T) *Endpoint {
	t.Helper()
	prevGrace := option.Config.IdentityChangeGracePeriod
	option.Config.IdentityChangeGracePeriod = 0
	t.Cleanup(func() { option.Config.IdentityChangeGracePeriod = prevGrace })
	logger := hivetest.Logger(t)
	kvstoreSync := ipcache.NewIPIdentitySynchronizer(logger, kvstore.SetupDummy(t, kvstore.DisabledBackendName), testipcache.NewMockIPCache())
	policyRepo := policy.NewPolicyRepository(logger, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop())
	model := newTestEndpointModel(0, StateWaitingForIdentity)
	ep, err := NewEndpointFromChangeModel(
		t.Context(), logger, nil, &MockEndpointBuildQueue{}, nil,
		&fakeTypes.FakeOrchestrator{}, nil, &fakeTypes.BandwidthManager{}, nil,
		identitymanager.NewIDManager(logger), nil, nil, policyRepo,
		testipcache.NewMockIPCache(), &FakeEndpointProxy{},
		testidentity.NewMockIdentityAllocator(nil), ctmap.NewFakeGCRunner(),
		kvstoreSync, model, fakeTypes.WireguardConfig{}, fakeTypes.IPsecConfig{}, nil, nil,
	)
	require.NoError(t, err)
	ep.K8sNamespace, ep.K8sPodName, ep.K8sUID = "ns", "pod", "uid"
	ep.containerIfName = "net1"
	ep.Start(0)
	t.Cleanup(ep.Stop)
	return ep
}

func TestMetadataResolverKeepsValidatedSGOnMalformedRefetch(t *testing.T) {
	prevNative := option.Config.EnableNativeVPC
	prevAnn := option.Config.NativeVPCVNIAnnotation
	option.Config.EnableNativeVPC = true
	option.Config.NativeVPCVNIAnnotation = "ovn.kubernetes.io/tunnel_key"
	t.Cleanup(func() {
		option.Config.EnableNativeVPC = prevNative
		option.Config.NativeVPCVNIAnnotation = prevAnn
	})

	ep := newNativeVPCMetadataTestEndpoint(t)
	key := nativevpc.SecurityGroupAnnotationKey("net1")
	validPod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
		Namespace: "ns", Name: "pod", UID: "uid",
		Annotations: map[string]string{key: `["sg-a"]`},
	}}
	// Model CreateEndpoint's early metadata fetch: it validates and installs
	// the SG labels before RunMetadataResolver refetches the Pod.
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(validPod))
	ep.SetPod(validPod)

	_, err := ep.metadataResolver(t.Context(), false, true, labels.Labels{}, func(string, string, string) (*slim_corev1.Pod, *K8sMetadata, error) {
		return nil, nil, errors.New("temporary API error")
	})
	require.ErrorContains(t, err, "temporary API error")
	identityLabels := ep.labels.IdentityLabels()
	require.Contains(t, identityLabels, labels.IDNameInit)
	require.Contains(t, identityLabels, labels.SGKeyPrefix+"sg-a")

	malformedPod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
		Namespace: "ns", Name: "pod", UID: "uid",
		Annotations: map[string]string{key: `["bad/key"]`},
	}}
	_, err = ep.metadataResolver(t.Context(), false, true, labels.Labels{}, func(string, string, string) (*slim_corev1.Pod, *K8sMetadata, error) {
		return malformedPod, &K8sMetadata{}, nil
	})
	require.NoError(t, err)
	identityLabels = ep.labels.IdentityLabels()
	require.Contains(t, identityLabels, labels.SGKeyPrefix+"sg-a")
	require.Equal(t, "net1", identityLabels[labels.InterfaceKey].Value)
	require.NotContains(t, identityLabels, labels.IDNameInit)

	// A newer valid snapshot is accepted even though it differs from the early
	// creation snapshot; differing annotations alone are not a stale snapshot.
	newerPod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
		Namespace: "ns", Name: "pod", UID: "uid",
		Annotations: map[string]string{key: `["sg-b"]`},
	}}
	_, err = ep.metadataResolver(t.Context(), false, true, labels.Labels{}, func(string, string, string) (*slim_corev1.Pod, *K8sMetadata, error) {
		return newerPod, &K8sMetadata{}, nil
	})
	require.NoError(t, err)
	identityLabels = ep.labels.IdentityLabels()
	require.Contains(t, identityLabels, labels.SGKeyPrefix+"sg-b")
	require.NotContains(t, identityLabels, labels.SGKeyPrefix+"sg-a")
}

func TestMetadataResolverDoesNotOverwriteWatcherSGUpdate(t *testing.T) {
	prevNative := option.Config.EnableNativeVPC
	prevAnn := option.Config.NativeVPCVNIAnnotation
	option.Config.EnableNativeVPC = true
	option.Config.NativeVPCVNIAnnotation = "ovn.kubernetes.io/tunnel_key"
	t.Cleanup(func() {
		option.Config.EnableNativeVPC = prevNative
		option.Config.NativeVPCVNIAnnotation = prevAnn
	})

	ep := newNativeVPCMetadataTestEndpoint(t)
	key := nativevpc.SecurityGroupAnnotationKey("net1")
	podA := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
		Namespace: "ns", Name: "pod", UID: "uid",
		Annotations: map[string]string{key: `["sg-a"]`},
	}}
	podB := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
		Namespace: "ns", Name: "pod", UID: "uid",
		Annotations: map[string]string{key: `["sg-b"]`},
	}}
	require.True(t, ep.SyncSecurityGroupLabelsFromPod(podA))
	ep.SetPod(podA)

	// The resolver fetched podA before the watcher applied podB; the watcher
	// completes before the resolver returns its snapshot.
	_, err := ep.metadataResolver(t.Context(), false, true, labels.Labels{}, func(string, string, string) (*slim_corev1.Pod, *K8sMetadata, error) {
		ep.MarkNativeVPCSecurityGroupUpdate(podB)
		require.True(t, ep.SyncSecurityGroupLabelsFromPod(podB))
		return podA, &K8sMetadata{}, nil
	})
	require.ErrorContains(t, err, "stale pod metadata")
	require.Equal(t, podB, ep.GetPod())
	identityLabels := ep.labels.IdentityLabels()
	require.Contains(t, identityLabels, labels.IDNameInit)
	require.Contains(t, identityLabels, labels.SGKeyPrefix+"sg-b")
	require.NotContains(t, identityLabels, labels.SGKeyPrefix+"sg-a")
}
