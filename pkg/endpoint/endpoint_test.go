// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/controller"
	fakeTypes "github.com/cilium/cilium/pkg/datapath/fake/types"
	datapath "github.com/cilium/cilium/pkg/datapath/types"
	"github.com/cilium/cilium/pkg/eventqueue"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/cache"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/ipcache"
	ciliumio "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/testutils"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
	testipcache "github.com/cilium/cilium/pkg/testutils/ipcache"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	"github.com/cilium/cilium/pkg/u8proto"
)

type EndpointSuite struct {
	orchestrator datapath.Orchestrator
	repo         policy.PolicyRepository
	mgr          *cache.CachingIdentityAllocator
}

func setupEndpointSuite(tb testing.TB) *EndpointSuite {
	testutils.IntegrationTest(tb)
	logger := hivetest.Logger(tb)

	s := &EndpointSuite{
		orchestrator: &fakeTypes.FakeOrchestrator{},
		repo:         policy.NewPolicyRepository(logger, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop()),
		mgr:          cache.NewCachingIdentityAllocator(logger, &testidentity.IdentityAllocatorOwnerMock{}, cache.NewTestAllocatorConfig()),
	}

	// GetConfig the default labels prefix filter
	err := labelsfilter.ParseLabelPrefixCfg(logger, nil, nil, "")
	if err != nil {
		panic("ParseLabelPrefixCfg() failed")
	}

	// Register metrics once before running the suite
	metrics.NewLegacyMetrics().EndpointStateCount.SetEnabled(true)

	/* Required to test endpoint CEP policy model */
	client := kvstore.SetupDummy(tb, "etcd")
	// The nils are only used by k8s CRD identities. We default to kvstore.
	<-s.mgr.InitIdentityAllocator(nil, client)
	node.SetTestLocalNodeStore()

	tb.Cleanup(func() {
		metrics.NewLegacyMetrics().EndpointStateCount.SetEnabled(false)

		s.mgr.Close()
		node.UnsetTestLocalNodeStore()
	})

	return s
}

func TestEndpointStatus(t *testing.T) {
	setupEndpointSuite(t)

	eps := NewEndpointStatus()

	require.Equal(t, "OK", eps.String())

	sts := &statusLogMsg{
		Status: Status{
			Code: OK,
			Msg:  "BPF Program compiled",
			Type: BPF,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "OK", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: Failure,
			Msg:  "BPF Program failed to compile",
			Type: BPF,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: OK,
			Msg:  "Policy compiled",
			Type: Policy,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	// An OK message with priority Other can't hide a High Failure message.
	for i := 0; i <= maxLogs; i++ {
		st := &statusLogMsg{
			Status: Status{
				Code: OK,
				Msg:  "Other thing compiled",
				Type: Other,
			},
			Timestamp: time.Now(),
		}
		eps.addStatusLog(st)
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: Failure,
			Msg:  "Policy failed",
			Type: Policy,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: OK,
			Msg:  "BPF Program compiled",
			Type: BPF,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	// BPF might be ok but the policy is still in fail mode.
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: Failure,
			Msg:  "Policy failed",
			Type: Policy,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "Failure", eps.String())

	sts = &statusLogMsg{
		Status: Status{
			Code: OK,
			Msg:  "Policy compiled",
			Type: Policy,
		},
		Timestamp: time.Now(),
	}
	eps.addStatusLog(sts)
	require.Equal(t, "OK", eps.String())
}

func TestEndpointDatapathOptions(t *testing.T) {
	s := setupEndpointSuite(t)

	e, err := NewEndpointFromChangeModel(context.TODO(), hivetest.Logger(t), nil, &MockEndpointBuildQueue{}, nil, s.orchestrator, nil, nil, nil, nil, nil, nil, s.repo, testipcache.NewMockIPCache(), &FakeEndpointProxy{}, s.mgr, ctmap.NewFakeGCRunner(), nil, &models.EndpointChangeRequest{
		DatapathConfiguration: &models.EndpointDatapathConfiguration{
			DisableSipVerification: true,
		},
	}, fakeTypes.WireguardConfig{}, fakeTypes.IPsecConfig{}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, option.OptionDisabled, e.Options.GetValue(option.SourceIPVerification))
}

// TestApplySourceIPVerificationFromAnnotation tests the ApplySourceIPVerificationFromAnnotation method
// which handles pod annotation for source IP verification with namespace permission gate.
// The method returns true if the option value was actually changed, false otherwise.
func TestApplySourceIPVerificationFromAnnotation(t *testing.T) {
	s := setupEndpointSuite(t)
	logger := hivetest.Logger(t)

	tests := []struct {
		name                string
		initialOptionValue  option.OptionSetting // The endpoint's initial SIP verification setting
		podAnnotations      map[string]string
		nsAnnotations       map[string]string
		expectedChanged     bool                 // Whether the value should change (return value)
		expectedOptionValue option.OptionSetting // Expected option value after applying annotation
	}{
		// Namespace permission gate tests
		{
			name:                "ns allows + pod=true: disable SIP",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionDisabled,
		},
		{
			name:                "ns allows + pod=false: enable SIP",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "false"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionEnabled,
		},
		{
			name:                "ns NOT allows + pod=true: use global default (ignored)",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{}, // No namespace permission
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled, // Pod annotation ignored, stays at global default
		},
		{
			name:                "ns NOT allows + pod=true: reset from disabled to global default",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{}, // No namespace permission
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionEnabled, // Pod annotation ignored, reset to global default
		},
		{
			name:                "ns=false + pod=true: use global default (ns explicitly denies)",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "false"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled, // Pod annotation ignored
		},
		{
			name:                "ns=1 + pod=1: disable SIP (ParseBool accepts)",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "1"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "1"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionDisabled,
		},
		{
			name:                "ns allows + pod=0: enable SIP",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "0"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionEnabled,
		},
		{
			name:                "ns allows + no pod annotation: use global default",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled,
		},
		{
			name:                "ns allows + pod invalid: use global default",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "invalid"},
			expectedChanged:     true,
			expectedOptionValue: option.OptionEnabled, // Reset to global default
		},
		{
			name:                "ns allows + pod with spaces: disable SIP",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: " true "},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: " true "},
			expectedChanged:     true,
			expectedOptionValue: option.OptionDisabled,
		},
		{
			name:                "nil ns annotations: use global default",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       nil,
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled, // Pod annotation ignored
		},
		{
			name:                "both nil: no change when same as global",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       nil,
			podAnnotations:      nil,
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled,
		},
		{
			name:                "ns allows + already correct value: no change",
			initialOptionValue:  option.OptionDisabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "true"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionDisabled,
		},
		{
			name:                "ns=invalid + pod=true: use global default (invalid ns value)",
			initialOptionValue:  option.OptionEnabled,
			nsAnnotations:       map[string]string{annotation.DelegateSourceIPVerification: "invalid"},
			podAnnotations:      map[string]string{annotation.DisableSourceIPVerification: "true"},
			expectedChanged:     false,
			expectedOptionValue: option.OptionEnabled, // Invalid NS value treated as not allowed
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Save original global config and restore after test
			originalValue := option.Config.Opts.GetValue(option.SourceIPVerification)
			defer func() {
				option.Config.Opts.SetValidated(option.SourceIPVerification, originalValue)
			}()

			// Set global default to Enabled for predictable testing
			option.Config.Opts.SetValidated(option.SourceIPVerification, option.OptionEnabled)

			// Create a minimal endpoint for testing
			model := newTestEndpointModel(100, StateWaitingForIdentity)
			ep, err := NewEndpointFromChangeModel(
				t.Context(),
				logger,
				nil,
				&MockEndpointBuildQueue{},
				nil,
				s.orchestrator,
				nil,
				nil,
				nil,
				identitymanager.NewIDManager(logger),
				nil,
				nil,
				s.repo,
				nil,
				&FakeEndpointProxy{},
				testidentity.NewMockIdentityAllocator(nil),
				ctmap.NewFakeGCRunner(),
				nil,
				model,
				fakeTypes.WireguardConfig{},
				fakeTypes.IPsecConfig{},
				nil,
				nil,
			)
			require.NoError(t, err)

			// Set the initial option value for this test case
			ep.Options.SetValidated(option.SourceIPVerification, tt.initialOptionValue)

			// Apply the annotation with namespace permission check
			changed := ep.ApplySourceIPVerificationFromAnnotation(tt.podAnnotations, tt.nsAnnotations)

			// Verify the return value (whether value changed)
			require.Equal(t, tt.expectedChanged, changed,
				"Expected changed=%v, got %v", tt.expectedChanged, changed)

			// Verify the option value after applying annotation
			actualValue := ep.Options.GetValue(option.SourceIPVerification)
			require.Equal(t, tt.expectedOptionValue, actualValue,
				"Expected option=%v, got %v", tt.expectedOptionValue, actualValue)
		})
	}
}

// TestApplySourceIPVerificationResetsToGlobalDefault verifies that removing or setting
// an invalid annotation resets the endpoint to the global default configuration,
// and tests the namespace permission gate behavior.
func TestApplySourceIPVerificationResetsToGlobalDefault(t *testing.T) {
	s := setupEndpointSuite(t)
	logger := hivetest.Logger(t)

	// Save original global config and restore after test
	originalValue := option.Config.Opts.GetValue(option.SourceIPVerification)
	defer func() {
		option.Config.Opts.SetValidated(option.SourceIPVerification, originalValue)
	}()

	// Set global default to Enabled
	option.Config.Opts.SetValidated(option.SourceIPVerification, option.OptionEnabled)

	// Create endpoint
	model := newTestEndpointModel(100, StateWaitingForIdentity)
	ep, err := NewEndpointFromChangeModel(
		t.Context(),
		logger,
		nil,
		&MockEndpointBuildQueue{},
		nil,
		s.orchestrator,
		nil,
		nil,
		nil,
		identitymanager.NewIDManager(logger),
		nil,
		nil,
		s.repo,
		nil,
		&FakeEndpointProxy{},
		testidentity.NewMockIdentityAllocator(nil),
		ctmap.NewFakeGCRunner(),
		nil,
		model,
		fakeTypes.WireguardConfig{},
		fakeTypes.IPsecConfig{},
		nil,
		nil,
	)
	require.NoError(t, err)

	// Namespace that allows disabling SIP
	nsAllowAnno := map[string]string{annotation.DelegateSourceIPVerification: "true"}
	// Namespace that does NOT allow
	nsNoAllowAnno := map[string]string{}

	// Step 1: With namespace permission, apply annotation to disable SIP verification
	changed := ep.ApplySourceIPVerificationFromAnnotation(
		map[string]string{annotation.DisableSourceIPVerification: "true"},
		nsAllowAnno,
	)
	require.True(t, changed, "Should return true when value changes from Enabled to Disabled")
	require.Equal(t, option.OptionDisabled, ep.Options.GetValue(option.SourceIPVerification),
		"Annotation should have disabled SIP verification")

	// Step 2: Remove pod annotation - should reset to global default
	changed = ep.ApplySourceIPVerificationFromAnnotation(
		map[string]string{},
		nsAllowAnno,
	)
	require.True(t, changed, "Should return true when value changes from Disabled to Enabled (global default)")
	require.Equal(t, option.OptionEnabled, ep.Options.GetValue(option.SourceIPVerification),
		"Removing annotation should reset to global default (Enabled)")

	// Step 3: Set to disabled, then remove namespace permission - pod annotation should be ignored
	ep.Options.SetValidated(option.SourceIPVerification, option.OptionDisabled)
	changed = ep.ApplySourceIPVerificationFromAnnotation(
		map[string]string{annotation.DisableSourceIPVerification: "true"},
		nsNoAllowAnno, // No namespace permission
	)
	require.True(t, changed, "Should return true when value changes from Disabled to Enabled (ns denies)")
	require.Equal(t, option.OptionEnabled, ep.Options.GetValue(option.SourceIPVerification),
		"Without namespace permission, should reset to global default")

	// Step 4: With invalid pod annotation value, should reset to global default
	ep.Options.SetValidated(option.SourceIPVerification, option.OptionDisabled)
	changed = ep.ApplySourceIPVerificationFromAnnotation(
		map[string]string{annotation.DisableSourceIPVerification: "invalid-value"},
		nsAllowAnno,
	)
	require.True(t, changed, "Should return true when value changes from Disabled to Enabled (global default)")
	require.Equal(t, option.OptionEnabled, ep.Options.GetValue(option.SourceIPVerification),
		"Invalid annotation should reset to global default (Enabled)")
}

func TestSyncVNIFromPodAnnotation(t *testing.T) {
	// Save original config and restore after test.
	oldEnable := option.Config.EnableNativeVPC
	oldAnnot := option.Config.NativeVPCVNIAnnotation
	t.Cleanup(func() {
		option.Config.EnableNativeVPC = oldEnable
		option.Config.NativeVPCVNIAnnotation = oldAnnot
	})
	option.Config.EnableNativeVPC = true
	option.Config.NativeVPCVNIAnnotation = "ovn.kubernetes.io/tunnel_key"

	// A zero-value Endpoint is enough: SyncVNIFromPodAnnotation only touches
	// option.Config and e.VNIID under the (zero-value usable) mutex.
	newEndpoint := func() *Endpoint { return &Endpoint{} }

	podWith := func(vni string, hostNetwork bool) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "test-pod",
				Namespace:   "default",
				Annotations: map[string]string{"ovn.kubernetes.io/tunnel_key": vni},
			},
			Spec: corev1.PodSpec{HostNetwork: hostNetwork},
		}
	}

	t.Run("annotation present updates VNI", func(t *testing.T) {
		ep := newEndpoint()
		require.True(t, ep.SyncVNIFromPodAnnotation(podWith("36", false)))
		require.Equal(t, uint64(36), ep.GetVNIID())
	})

	t.Run("same value is a no-op", func(t *testing.T) {
		ep := newEndpoint()
		ep.VNIID = 36
		require.False(t, ep.SyncVNIFromPodAnnotation(podWith("36", false)))
		require.Equal(t, uint64(36), ep.GetVNIID())
	})

	t.Run("missing annotation keeps the last known VNI", func(t *testing.T) {
		ep := newEndpoint()
		ep.logger.Store(hivetest.Logger(t))
		ep.VNIID = 36
		require.False(t, ep.SyncVNIFromPodAnnotation(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default", Annotations: map[string]string{}},
		}))
		require.Equal(t, uint64(36), ep.GetVNIID(),
			"downgrading to the plain scheme would merge the endpoint with the same IP in another VPC")
	})

	t.Run("a matched address without a key keeps its existing scope", func(t *testing.T) {
		underlay := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default",
			Annotations: map[string]string{"ovn.kubernetes.io/ip_address": "192.0.2.12"}}}

		ep := newEndpoint()
		ep.IPv4 = netip.MustParseAddr("192.0.2.12")
		ep.logger.Store(hivetest.Logger(t))
		ep.VNIID = 36
		require.False(t, ep.SyncVNIFromPodAnnotation(underlay))
		require.Equal(t, uint64(36), ep.GetVNIID())
	})

	t.Run("missing annotation with VNI 0 is a no-op", func(t *testing.T) {
		ep := newEndpoint()
		require.False(t, ep.SyncVNIFromPodAnnotation(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default", Annotations: map[string]string{}},
		}))
		require.Zero(t, ep.GetVNIID())
	})

	for _, broken := range []string{"0", "abc", "16777216"} {
		t.Run("broken annotation "+broken+" keeps the last known VNI", func(t *testing.T) {
			ep := newEndpoint()
			ep.logger.Store(hivetest.Logger(t))
			ep.VNIID = 36
			require.False(t, ep.SyncVNIFromPodAnnotation(podWith(broken, false)))
			require.Equal(t, uint64(36), ep.GetVNIID(),
				"a broken tunnel_key is reported, but must not merge the endpoint into the plain scope")
		})

		t.Run("broken annotation "+broken+" on a fresh endpoint stays native", func(t *testing.T) {
			ep := newEndpoint()
			ep.logger.Store(hivetest.Logger(t))
			require.False(t, ep.SyncVNIFromPodAnnotation(podWith(broken, false)))
			require.Zero(t, ep.GetVNIID())
		})
	}

	t.Run("hostNetwork pod resolves to native scheme without error", func(t *testing.T) {
		ep := newEndpoint()
		ep.logger.Store(hivetest.Logger(t))
		ep.VNIID = 36
		require.True(t, ep.SyncVNIFromPodAnnotation(podWith("36", true)),
			"hostNetwork is an authoritative not-in-any-VPC signal and may reset the scope")
		require.Zero(t, ep.GetVNIID())
	})

	t.Run("native-vpc disabled is a no-op", func(t *testing.T) {
		option.Config.EnableNativeVPC = false
		defer func() { option.Config.EnableNativeVPC = true }()
		ep := newEndpoint()
		ep.VNIID = 36
		require.False(t, ep.SyncVNIFromPodAnnotation(podWith("17", false)))
		require.Equal(t, uint64(36), ep.GetVNIID())
	})
}

// TestVNILabelRemovalOnVNIReset simulates the metadataResolver branch taken
// when the native-vpc VNI drops to 0 (annotation removed, or zero/invalid per
// the SyncVNIFromPodAnnotation decision table): the stale VNI identity label
// must be fully removed from the identity labels - not moved to Disabled
// (ModifyIdentityLabels semantics, which would block a later VNI 0->36
// recovery via UpdateLabels) - and the identity revision must advance so the
// endpoint is re-resolved without the VNI label.
func TestVNILabelRemovalOnVNIReset(t *testing.T) {
	ep := &Endpoint{
		labels: labels.NewOpLabels(),
	}
	ep.logger.Store(hivetest.Logger(t))
	ep.labels.OrchestrationIdentity[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "36", labels.LabelSourceVNI)

	ep.unconditionalLock()
	rev := ep.replaceIdentityLabels(labels.LabelSourceVNI, labels.Labels{})
	ep.unlock()

	require.NotZero(t, rev, "removing the VNI label must bump the identity revision")
	_, ok := ep.labels.OrchestrationIdentity[labels.VNIKey]
	require.False(t, ok, "VNI label must be removed from the identity labels")
	require.NotContains(t, ep.labels.Disabled, labels.VNIKey,
		"removal must not disable the label; a later VNI 0->36 recovery must be able to re-inject it")
}

func TestLegacyVPCLabelRemoval(t *testing.T) {
	ep := &Endpoint{labels: labels.NewOpLabels()}
	ep.logger.Store(hivetest.Logger(t))
	ep.labels.OrchestrationIdentity["vpc"] = labels.NewLabel("vpc", "36", legacyVPCLabelSource)

	ep.unconditionalLock()
	rev := ep.replaceIdentityLabels(legacyVPCLabelSource, labels.Labels{})
	ep.unlock()

	require.NotZero(t, rev)
	_, ok := ep.labels.OrchestrationIdentity["vpc"]
	require.False(t, ok, "legacy vpc:vpc=<vni> label must be removed during upgrade")
	require.NotContains(t, ep.labels.Disabled, "vpc")
}

func TestEndpointUpdateLabels(t *testing.T) {
	s := setupEndpointSuite(t)
	logger := hivetest.Logger(t)

	model := newTestEndpointModel(100, StateWaitingForIdentity)
	e, err := NewEndpointFromChangeModel(t.Context(), hivetest.Logger(t), nil, &MockEndpointBuildQueue{}, nil, s.orchestrator, nil, nil, nil, identitymanager.NewIDManager(logger), nil, nil, s.repo, testipcache.NewMockIPCache(), &FakeEndpointProxy{}, testidentity.NewMockIdentityAllocator(nil), ctmap.NewFakeGCRunner(), nil, model, fakeTypes.WireguardConfig{}, fakeTypes.IPsecConfig{}, nil, nil)
	require.NoError(t, err)

	e.Start(uint16(model.ID))
	t.Cleanup(e.Stop)

	// Test that inserting identity labels works
	rev := e.replaceIdentityLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo": "bar", "zip": "zop"}, "cilium"))
	require.NotEqual(t, 0, rev)
	require.Equal(t, "cilium:foo=bar;cilium:zip=zop;", string(e.labels.OrchestrationIdentity.SortedList()))
	// Test that nothing changes
	rev = e.replaceIdentityLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo": "bar", "zip": "zop"}, "cilium"))
	require.Equal(t, 0, rev)
	require.Equal(t, "cilium:foo=bar;cilium:zip=zop;", string(e.labels.OrchestrationIdentity.SortedList()))
	// Remove one label, change the source and value of the other.
	rev = e.replaceIdentityLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo": "zop"}, "cilium"))
	require.NotEqual(t, 0, rev)
	require.Equal(t, "cilium:foo=zop;", string(e.labels.OrchestrationIdentity.SortedList()))

	// Test that inserting information labels works
	e.replaceInformationLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo": "bar", "zip": "zop"}, "cilium"))
	require.Equal(t, "cilium:foo=bar;cilium:zip=zop;", string(e.labels.OrchestrationInfo.SortedList()))

	// Test that inserting a new nginx will also keep the previous cilium label
	e.replaceInformationLabels("nginx", labels.Map2Labels(map[string]string{"foo2": "zop2", "zip": "zop2"}, "nginx"))
	require.Equal(t, "cilium:foo=bar;nginx:foo2=zop2;cilium:zip=zop;", string(e.labels.OrchestrationInfo.SortedList()))

	// Test that we will keep the 'nginx' label because we only want to add
	// Cilium labels.
	e.replaceInformationLabels("cilium", labels.Map2Labels(map[string]string{"foo2": "bar2", "zip2": "zop2"}, "cilium"))
	require.Equal(t, "nginx:foo2=zop2;cilium:zip2=zop2;", string(e.labels.OrchestrationInfo.SortedList()))

	// Test that we will keep the 'nginx' label because we only want to update
	// Cilium labels.
	e.replaceInformationLabels("cilium", labels.Map2Labels(map[string]string{"foo3": "bar3"}, "cilium"))
	require.Equal(t, "nginx:foo2=zop2;cilium:foo3=bar3;", string(e.labels.OrchestrationInfo.SortedList()))

	// Test that we will not replace labels from other sources if the key is the same.
	e.replaceInformationLabels(labels.LabelSourceAny, labels.Map2Labels(map[string]string{"foo2": "bar2"}, "cilium"))
	require.Equal(t, "nginx:foo2=zop2;", string(e.labels.OrchestrationInfo.SortedList()))
}

func TestEndpointState(t *testing.T) {
	s := setupEndpointSuite(t)
	logger := hivetest.Logger(t)

	model := newTestEndpointModel(100, StateWaitingForIdentity)
	e, err := NewEndpointFromChangeModel(t.Context(), hivetest.Logger(t), nil, &MockEndpointBuildQueue{}, nil, s.orchestrator, nil, nil, nil, identitymanager.NewIDManager(logger), nil, nil, s.repo, testipcache.NewMockIPCache(), &FakeEndpointProxy{}, testidentity.NewMockIdentityAllocator(nil), ctmap.NewFakeGCRunner(), nil, model, fakeTypes.WireguardConfig{}, fakeTypes.IPsecConfig{}, nil, nil)
	require.NoError(t, err)
	e.Start(uint16(model.ID))
	t.Cleanup(e.Stop)

	e.unconditionalLock()
	defer e.unlock()

	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateWaitingForIdentity, false)

	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateReady, true)

	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateDisconnecting, true)

	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateDisconnected, false)

	assertStateTransition(t, e, e.setState, StateReady, StateWaitingForIdentity, true)
	assertStateTransition(t, e, e.setState, StateReady, StateReady, false)
	assertStateTransition(t, e, e.setState, StateReady, StateWaitingToRegenerate, true)
	assertStateTransition(t, e, e.setState, StateReady, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateReady, StateDisconnecting, true)
	assertStateTransition(t, e, e.setState, StateReady, StateDisconnected, false)

	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateWaitingForIdentity, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateReady, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateDisconnecting, true)
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateDisconnected, false)

	assertStateTransition(t, e, e.setState, StateRegenerating, StateWaitingForIdentity, true)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateReady, false)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateWaitingToRegenerate, true)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateDisconnecting, true)
	assertStateTransition(t, e, e.setState, StateRegenerating, StateDisconnected, false)

	assertStateTransition(t, e, e.setState, StateDisconnecting, StateWaitingForIdentity, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateReady, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateDisconnecting, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateDisconnected, true)

	assertStateTransition(t, e, e.setState, StateDisconnected, StateWaitingForIdentity, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateReady, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateRegenerating, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateDisconnecting, false)
	assertStateTransition(t, e, e.setState, StateDisconnected, StateDisconnected, false)

	// State transitions involving the "Invalid" state
	assertStateTransition(t, e, e.setState, "", StateInvalid, false)
	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateInvalid, true)
	assertStateTransition(t, e, e.setState, StateInvalid, StateInvalid, false)

	// Builder-specific transitions

	// Builder can't transition to ready from waiting-to-regenerate
	// as (another) build is pending
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateReady, false)
	// Only builder knows when bpf regeneration starts
	assertStateTransition(t, e, e.setState, StateWaitingToRegenerate, StateRegenerating, false)
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateRegenerating, true)

	// Builder does not trigger the need for regeneration
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateRegenerating, StateWaitingToRegenerate, false)
	// Builder transitions to ready state after build is done
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateRegenerating, StateReady, true)

	// Check that direct transition from restoring --> regenerating is valid.
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateRestoring, StateRegenerating, true)

	// Typical lifecycle
	assertStateTransition(t, e, e.setState, "", StateWaitingForIdentity, true)
	// Initial build does not change the state
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingForIdentity, StateRegenerating, false)
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingForIdentity, StateReady, false)
	// identity arrives
	assertStateTransition(t, e, e.setState, StateWaitingForIdentity, StateReady, true)
	// a build is triggered after the identity is set
	assertStateTransition(t, e, e.setState, StateReady, StateWaitingToRegenerate, true)
	// build starts
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateRegenerating, true)
	// another change arrives while building
	assertStateTransition(t, e, e.setState, StateRegenerating, StateWaitingToRegenerate, true)
	// Builder's transition to ready fails due to the queued build
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateReady, false)
	// second build starts
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateRegenerating, true)
	// second build finishes
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateRegenerating, StateReady, true)
	// endpoint is being deleted
	assertStateTransition(t, e, e.setState, StateReady, StateDisconnecting, true)
	// parallel disconnect fails
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateDisconnecting, false)
	assertStateTransition(t, e, e.setState, StateDisconnecting, StateDisconnected, true)

	// Restoring state
	assertStateTransition(t, e, e.setState, StateRestoring, StateWaitingToRegenerate, false)
	assertStateTransition(t, e, e.setState, StateRestoring, StateDisconnecting, true)

	assertStateTransition(t, e, e.setState, StateRestoring, StateRestoring, true)

	// Invalid state
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateInvalid, StateReady, false)
	assertStateTransition(t, e, e.BuilderSetStateLocked, StateWaitingToRegenerate, StateInvalid, false)
}

func assertStateTransition(t *testing.T,
	e *Endpoint, stateSetter func(toState State, reason string) bool,
	from, to State,
	success bool,
) {
	e.state = from

	currStateOldMetric := getMetricValue(e.state)
	newStateOldMetric := getMetricValue(to)
	got := stateSetter(to, "test")
	currStateNewMetric := getMetricValue(from)
	newStateNewMetric := getMetricValue(e.state)

	require.Equal(t, success, got)

	// Do not assert on metrics if the endpoint is not expected to transition.
	if !success {
		return
	}

	// If the state transition moves from itself to itself, we expect the
	// metrics to be unchanged.
	if from == to {
		require.Equal(t, currStateNewMetric, currStateOldMetric)
		require.Equal(t, newStateNewMetric, newStateOldMetric)
	} else {
		// Blank states don't have metrics so we skip over that; metric should
		// be unchanged.
		if from != "" {
			require.Equal(t, currStateNewMetric, currStateOldMetric-1)
		} else {
			require.Equal(t, currStateNewMetric, currStateOldMetric)
		}

		// Don't assert on state transition that ends up in a final state, as
		// the metric is not incremented in this case; metric should be
		// unchanged.
		if !isFinalState(to) {
			require.Equal(t, newStateNewMetric, newStateOldMetric+1)
		} else {
			require.Equal(t, newStateNewMetric, newStateOldMetric)
		}
	}
}

func isFinalState(state State) bool {
	return state == StateDisconnected || state == StateInvalid
}

func getMetricValue(state State) int64 {
	return int64(metrics.GetGaugeValue(metrics.EndpointStateCount.WithLabelValues(string(state))))
}

func TestWaitForPolicyRevision(t *testing.T) {
	setupEndpointSuite(t)

	e := &Endpoint{policyRevision: 0}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(1*time.Second))

	cbRan := false
	<-e.WaitForPolicyRevision(ctx, 0, func(time.Time) { cbRan = true })
	// shouldn't get a timeout when waiting for policy revision already reached
	require.NoError(t, ctx.Err())
	// Should see a callback when waiting for a policy revision already reached
	require.True(t, cbRan)

	cancel()

	e.policyRevision = 1

	ctx, cancel = context.WithTimeout(context.Background(), time.Duration(1*time.Second))
	cbRan = false

	<-e.WaitForPolicyRevision(ctx, 0, func(time.Time) { cbRan = true })
	// shouldn't get a timeout when waiting for policy revision already reached
	require.NoError(t, ctx.Err())
	// Should see a callback because the channel returned
	require.True(t, cbRan)

	cancel()

	e.policyRevision = 1

	ctx, cancel = context.WithCancel(context.Background())
	cbRan = false

	ch := e.WaitForPolicyRevision(ctx, 2, func(time.Time) { cbRan = true })
	cancel()
	// context was prematurely closed on purpose the error should be nil
	require.Equal(t, context.Canceled, ctx.Err())
	// Should not see a callback when we don't close the channel
	require.False(t, cbRan)

	e.setPolicyRevision(3)

	select {
	case <-ch:
	default:
		t.Fatalf("channel should have been closed since the wanted policy revision was reached")
	}

	// Number of policy revision signals should be 0
	require.Empty(t, e.policyRevisionSignals)

	e.state = StateDisconnected

	ctx, cancel = context.WithCancel(context.Background())
	cbRan = false
	ch = e.WaitForPolicyRevision(ctx, 99, func(time.Time) { cbRan = true })
	cancel()
	select {
	case <-ch:
	default:
		t.Fatalf("channel should have been closed since the endpoint is in disconnected state")
	}
	// Should see a callback because the channel was closed
	require.True(t, cbRan)

	// Number of policy revision signals should be 0
	require.Empty(t, e.policyRevisionSignals)

	e.state = StateWaitingForIdentity
	ctx, cancel = context.WithCancel(context.Background())
	ch = e.WaitForPolicyRevision(ctx, 99, func(time.Time) { cbRan = true })

	e.cleanPolicySignals()

	select {
	case <-ch:
	default:
		t.Fatalf("channel should have been closed since all policy signals were closed")
	}
	// Should see a callback because the channel was closed
	require.True(t, cbRan)
	cancel()

	// Number of policy revision signals should be 0
	require.Empty(t, e.policyRevisionSignals)
}

func TestProxyID(t *testing.T) {
	setupEndpointSuite(t)

	e := &Endpoint{ID: 123, policyRevision: 0}
	e.UpdateLogger(nil)

	id, port, proto := e.proxyID(&policy.L4Filter{Port: 8080, Protocol: api.ProtoTCP, Ingress: true}, "")
	require.NotEmpty(t, id)
	require.Equal(t, uint16(8080), port)
	require.Equal(t, u8proto.TCP, proto)

	endpointID, ingress, protocol, port, listener, err := policy.ParseProxyID(id)
	require.Equal(t, uint16(123), endpointID)
	require.True(t, ingress)
	require.Equal(t, "TCP", protocol)
	require.Equal(t, uint16(8080), port)
	require.Empty(t, listener)
	require.NoError(t, err)

	id, port, proto = e.proxyID(&policy.L4Filter{Port: 8080, Protocol: api.ProtoTCP, Ingress: true}, "test-listener")
	require.NotEmpty(t, id)
	require.Equal(t, uint16(8080), port)
	require.Equal(t, u8proto.TCP, proto)
	endpointID, ingress, protocol, port, listener, err = policy.ParseProxyID(id)
	require.Equal(t, uint16(123), endpointID)
	require.True(t, ingress)
	require.Equal(t, "TCP", protocol)
	require.Equal(t, uint16(8080), port)
	require.Equal(t, "test-listener", listener)
	require.NoError(t, err)

	// Undefined named port
	id, port, proto = e.proxyID(&policy.L4Filter{PortName: "foobar", Protocol: api.ProtoTCP, Ingress: true}, "")
	require.Empty(t, id)
	require.Equal(t, uint16(0), port)
	require.Equal(t, u8proto.ANY, proto)
}

func TestEndpoint_GetK8sPodLabels(t *testing.T) {
	tests := []struct {
		name   string
		labels labels.OpLabels
		want   labels.Labels
	}{
		{
			name: "has all k8s labels",
			labels: labels.OpLabels{
				OrchestrationInfo: labels.Map2Labels(map[string]string{"foo": "bar"}, labels.LabelSourceK8s),
			},
			want: labels.Map2Labels(map[string]string{"foo": "bar"}, labels.LabelSourceK8s),
		},
		{
			name: "the namespace labels, service account and namespace should be ignored as they don't belong to pod labels",
			labels: labels.OpLabels{
				OrchestrationInfo: labels.Map2Labels(map[string]string{
					"foo":                                    "bar",
					ciliumio.PodNamespaceMetaLabels + ".env": "prod",
					ciliumio.PolicyLabelServiceAccount:       "default",
					ciliumio.PodNamespaceLabel:               "default",
				}, labels.LabelSourceK8s),
			},
			want: labels.Map2Labels(map[string]string{"foo": "bar"}, labels.LabelSourceK8s),
		},
		{
			name: "labels with other source than k8s should also be ignored",
			labels: labels.OpLabels{
				OrchestrationInfo: labels.Map2Labels(map[string]string{
					"foo":                                    "bar",
					ciliumio.PodNamespaceMetaLabels + ".env": "prod",
				}, labels.LabelSourceK8s),
				OrchestrationIdentity: labels.Map2Labels(map[string]string{
					"foo2":                                   "bar",
					ciliumio.PodNamespaceMetaLabels + ".env": "prod2",
				}, labels.LabelSourceAny),
			},
			want: labels.Map2Labels(map[string]string{"foo": "bar"}, labels.LabelSourceK8s),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &Endpoint{
				mutex:  lock.RWMutex{},
				labels: tt.labels,
			}
			got := e.getK8sPodLabels()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestK8sPodNameIsSet(t *testing.T) {
	e := Endpoint{}
	require.False(t, e.K8sNamespaceAndPodNameIsSet())
	e.K8sPodName = "foo"
	e.K8sNamespace = "default"
	require.True(t, e.K8sNamespaceAndPodNameIsSet())
}

type EndpointDeadlockEvent struct {
	ep           *Endpoint
	deadlockChan chan struct{}
}

var (
	deadlockTimeout     = 2 * time.Second
	deadlockTestTimeout = 3*deadlockTimeout + 1*time.Second
)

func (n *EndpointDeadlockEvent) Handle(ifc chan any) {
	// We need to sleep here so that we are consuming an event off the queue,
	// but not acquiring the lock yet.
	// There isn't much of a better way to ensure that an Event is being
	// processed off of the EventQueue, but hasn't acquired the Endpoint's
	// lock *before* we call deleteEndpointQuiet (see below test).
	close(n.deadlockChan)
	time.Sleep(deadlockTimeout)
	n.ep.unconditionalLock()
	n.ep.unlock()
}

// This unit test is a bit weird - see
// https://github.com/cilium/cilium/pull/8687 .
func TestEndpointEventQueueDeadlockUponStop(t *testing.T) {
	s := setupEndpointSuite(t)
	logger := hivetest.Logger(t)

	// Need to modify global configuration (hooray!), change back when test is
	// done.
	oldQueueSize := option.Config.EndpointQueueSize
	option.Config.EndpointQueueSize = 1
	defer func() {
		option.Config.EndpointQueueSize = oldQueueSize
	}()

	model := newTestEndpointModel(12345, StateReady)
	ep, err := NewEndpointFromChangeModel(t.Context(), hivetest.Logger(t), nil, &MockEndpointBuildQueue{}, nil, s.orchestrator, nil, nil, nil, identitymanager.NewIDManager(logger), nil, nil, s.repo, testipcache.NewMockIPCache(), &FakeEndpointProxy{}, testidentity.NewMockIdentityAllocator(nil), ctmap.NewFakeGCRunner(), nil, model, fakeTypes.WireguardConfig{}, fakeTypes.IPsecConfig{}, nil, nil)
	require.NoError(t, err)

	ep.Start(uint16(model.ID))
	t.Cleanup(ep.Stop)

	ep.properties[PropertyFakeEndpoint] = true
	ep.properties[PropertySkipBPFPolicy] = true

	// In case deadlock occurs, provide a timeout of 3 (number of events) *
	// deadlockTimeout + 1 seconds to ensure that we are actually testing for
	// deadlock, and not prematurely exiting, and also so the test suite doesn't
	// hang forever.
	ctx, cancel := context.WithTimeout(context.Background(), deadlockTestTimeout)
	defer cancel()

	// Create three events that go on the endpoint's EventQueue. We need three
	// events because the first event enqueued immediately is consumed off of
	// the queue; the second event is put onto the queue (which has length of
	// one), and the third queue is waiting for the queue's buffer to not be
	// full (e.g., the first event is finished processing). If the first event
	// gets stuck processing forever due to deadlock, then the third event
	// will never be consumed, and the endpoint's EventQueue will never be
	// closed because Enqueue gets stuck.
	ev1Ch := make(chan struct{})
	ev2Ch := make(chan struct{})
	ev3Ch := make(chan struct{})

	ev := eventqueue.NewEvent(&EndpointDeadlockEvent{
		ep:           ep,
		deadlockChan: ev1Ch,
	})

	ev2 := eventqueue.NewEvent(&EndpointDeadlockEvent{
		ep:           ep,
		deadlockChan: ev2Ch,
	})

	ev3 := eventqueue.NewEvent(&EndpointDeadlockEvent{
		ep:           ep,
		deadlockChan: ev3Ch,
	})

	ev2EnqueueCh := make(chan struct{})

	go func() {
		_, err := ep.eventQueue.Enqueue(ev)
		require.NoError(t, err)
		_, err = ep.eventQueue.Enqueue(ev2)
		require.NoError(t, err)
		close(ev2EnqueueCh)
		_, err = ep.eventQueue.Enqueue(ev3)
		require.NoError(t, err)
	}()

	// Ensure that the second event is enqueued before proceeding further, as
	// we need to assume that at least one event is being processed, and another
	// one is pushed onto the endpoint's EventQueue.
	<-ev2EnqueueCh
	epStopComplete := make(chan struct{})

	// Launch endpoint deletion async so that we do not deadlock (which is what
	// this unit test is designed to test).
	go func(ch chan struct{}) {
		ep.Stop()
		epStopComplete <- struct{}{}
	}(epStopComplete)

	select {
	case <-ctx.Done():
		t.Log("endpoint deletion did not complete in time")
		t.Fail()
	case <-epStopComplete:
		// Success, do nothing.
	}
}

func BenchmarkEndpointGetModel(b *testing.B) {
	s := setupEndpointSuite(b)
	logger := hivetest.Logger(b)

	model := newTestEndpointModel(100, StateWaitingForIdentity)
	e, err := NewEndpointFromChangeModel(b.Context(), logger, nil, &MockEndpointBuildQueue{}, nil, s.orchestrator, nil, nil, nil, identitymanager.NewIDManager(logger), nil, nil, s.repo, testipcache.NewMockIPCache(), &FakeEndpointProxy{}, testidentity.NewMockIdentityAllocator(nil), ctmap.NewFakeGCRunner(), nil, model, fakeTypes.WireguardConfig{}, fakeTypes.IPsecConfig{}, nil, nil)
	require.NoError(b, err)

	e.Start(uint16(model.ID))
	b.Cleanup(e.Stop)

	for range 256 {
		e.LogStatusOK(BPF, "Hello World!")
	}

	b.ReportAllocs()

	for b.Loop() {
		e.GetModel()
	}
}

// getK8sPodLabels returns all labels that exist in the endpoint and were
// derived from k8s pod.
func (e *Endpoint) getK8sPodLabels() labels.Labels {
	e.unconditionalRLock()
	defer e.runlock()
	allLabels := e.labels.AllLabels()
	if allLabels == nil {
		return nil
	}

	allLabelsFromK8s := allLabels.GetFromSource(labels.LabelSourceK8s)

	k8sEPPodLabels := labels.Labels{}
	for k, v := range allLabelsFromK8s {
		if !strings.HasPrefix(v.Key, ciliumio.PodNamespaceMetaLabels) &&
			!strings.HasPrefix(v.Key, ciliumio.PolicyLabelServiceAccount) &&
			!strings.HasPrefix(v.Key, ciliumio.PodNamespaceLabel) {
			k8sEPPodLabels[k] = v
		}
	}
	return k8sEPPodLabels
}

func newMetadataResolverEndpoint(t *testing.T, s *EndpointSuite) *Endpoint {
	t.Helper()
	logger := hivetest.Logger(t)
	model := newTestEndpointModel(100, StateWaitingForIdentity)
	kvstoreSync := ipcache.NewIPIdentitySynchronizer(logger, kvstore.SetupDummy(t, kvstore.DisabledBackendName), testipcache.NewMockIPCache())
	ep, err := NewEndpointFromChangeModel(t.Context(), logger, nil, &MockEndpointBuildQueue{}, nil, s.orchestrator, nil, &fakeTypes.BandwidthManager{}, nil, identitymanager.NewIDManager(logger), nil, nil, s.repo, testipcache.NewMockIPCache(), &FakeEndpointProxy{}, testidentity.NewMockIdentityAllocator(nil), ctmap.NewFakeGCRunner(), kvstoreSync, model, fakeTypes.WireguardConfig{}, fakeTypes.IPsecConfig{}, nil, nil)
	require.NoError(t, err)
	ep.K8sNamespace, ep.K8sPodName, ep.K8sUID = "bar", "foo", "uid"
	return ep
}

func TestMetadataResolver(t *testing.T) {
	s := setupEndpointSuite(t)

	tests := []struct {
		name            string
		resolveMetadata MetadataResolverCB
		assert          assert.ErrorAssertionFunc
	}{
		{
			name: "pod not found",
			resolveMetadata: func(ns, podName, uid string) (pod *corev1.Pod, k8sMetadata *K8sMetadata, err error) {
				return nil, nil, k8sErrors.NewNotFound(schema.GroupResource{Group: "core", Resource: "pod"}, "foo")
			},
			assert: assert.Error,
		},
		{
			name: "pod uid mismatch",
			resolveMetadata: func(ns, podName, uid string) (pod *corev1.Pod, k8sMetadata *K8sMetadata, err error) {
				return nil, nil, errors.New("uid mismatch")
			},
			assert: assert.Error,
		},
		{
			name: "pod uid match",
			resolveMetadata: func(ns, podName, uid string) (pod *corev1.Pod, k8sMetadata *K8sMetadata, err error) {
				return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
					Namespace: "bar", Name: "foo", UID: "uid",
				}}, &K8sMetadata{IdentityLabels: labels.NewLabelsFromSortedList("k8s:foo=bar;k8s:qux=fred;")}, nil
			},
			assert: assert.NoError,
		},
	}

	for _, restored := range []bool{false, true} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s (restored=%t)", tt.name, restored), func(t *testing.T) {
				ep := newMetadataResolverEndpoint(t, s)
				_, err := ep.metadataResolver(t.Context(), restored, true, labels.Labels{}, tt.resolveMetadata)
				tt.assert(t, err)
			})
		}
	}
}

func newTestEndpointModel(id int, state State) *models.EndpointChangeRequest {
	return &models.EndpointChangeRequest{
		ID:    int64(id),
		State: ptr.To(models.EndpointState(state)),
		Properties: map[string]any{
			PropertyFakeEndpoint: true,
		},
	}
}

// TestRestoreVNIRespectsMode pins the lifecycle contract for a mode
// downgrade: a serialized VNI is only restored while native-vpc is enabled.
// Restoring it with the mode off would leave the endpoint half configured -
// VNI-scoped identifiers and ipcache keys and a non-zero
// CONFIG(native_vpc_vni), but no VNI-scoped ipcache map to write to - so peers
// would resolve it as world.
func TestRestoreVNIRespectsMode(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })

	serialized := &serializableEndpoint{VNIID: 36}

	option.Config.EnableNativeVPC = true
	ep := &Endpoint{}
	ep.fromSerializedEndpoint(serialized)
	require.Equal(t, uint64(36), ep.VNIID, "the VNI must survive a restart in native-vpc mode")

	option.Config.EnableNativeVPC = false
	ep = &Endpoint{}
	ep.fromSerializedEndpoint(serialized)
	require.Zero(t, ep.VNIID, "a mode downgrade must return the endpoint to the plain scheme")
}

// TestSyncVNIFromPodAnnotationScopeChange pins that an endpoint keeps the VPC
// it was admitted with.
//
// The re-read on restore exists so that an endpoint which never had a scope can
// take one once kube-ovn has written the annotation. Moving an endpoint from
// one VPC to another is a different operation: the identity label, the numeric
// identity, the CiliumEndpoint annotation other nodes read and the loaded
// datapath configuration all derive from the VNI and none of them is re-derived
// here, so adopting the new scope would publish the address in a VPC while the
// endpoint's identity still claims another one - the address then exists in
// both.
func TestSyncVNIFromPodAnnotationScopeChange(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	prevAnn := option.Config.NativeVPCVNIAnnotation
	option.Config.EnableNativeVPC = true
	option.Config.NativeVPCVNIAnnotation = "ovn.kubernetes.io/tunnel_key"
	t.Cleanup(func() {
		option.Config.EnableNativeVPC = prev
		option.Config.NativeVPCVNIAnnotation = prevAnn
	})

	pod := func(vni string, hostNetwork bool) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "p",
				Namespace:   "ns",
				Annotations: map[string]string{"ovn.kubernetes.io/tunnel_key": vni},
			},
			Spec: corev1.PodSpec{HostNetwork: hostNetwork},
		}
	}

	newEP := func() *Endpoint { return &Endpoint{} }

	t.Run("first scope is taken", func(t *testing.T) {
		ep := newEP()
		ep.logger.Store(hivetest.Logger(t))
		require.True(t, ep.SyncVNIFromPodAnnotation(pod("9", false)))
		require.Equal(t, uint64(9), ep.GetVNIID())
	})

	t.Run("restore takes a different scope before the endpoint is exposed", func(t *testing.T) {
		// kube-ovn moved the key (e.g. subnet -> VPC) while the agent was down:
		// everything derived from the VNI is derived after this re-read.
		ep := newEP()
		ep.logger.Store(hivetest.Logger(t))
		ep.VNIID = 9
		ep.labels = labels.NewOpLabels()
		ep.labels.OrchestrationIdentity[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "9", labels.LabelSourceVNI)
		require.True(t, ep.SyncVNIFromPodAnnotationBeforeExpose(pod("99", false)))
		require.Equal(t, uint64(99), ep.GetVNIID())
		require.Equal(t, uint64(9), ep.restoredFromVNI, "the previous scope is kept for the kvstore cleanup")
		// The restored identity is allocated from the labels before the
		// metadata resolver runs.
		require.Equal(t, "99", ep.labels.OrchestrationIdentity[labels.VNIKey].Value,
			"the identity label moves with the VNI")
	})

	t.Run("metadata resolution does not move an exposed endpoint", func(t *testing.T) {
		// A created endpoint is exposed before its metadata is resolved; moving
		// it here would leave its endpointmanager references in the old scope.
		ep := newEP()
		ep.logger.Store(hivetest.Logger(t))
		ep.VNIID = 9
		require.False(t, ep.SyncVNIFromPodAnnotation(pod("99", false)))
		require.Equal(t, uint64(9), ep.GetVNIID())
		require.Zero(t, ep.restoredFromVNI)
	})

	t.Run("a ready endpoint keeps its scope in metadata resolution", func(t *testing.T) {
		// It moves only through MigrateVNIFromPodAnnotation, together with the
		// endpointmanager references.
		ep := newEP()
		ep.logger.Store(hivetest.Logger(t))
		ep.VNIID = 9
		ep.state = StateReady
		require.False(t, ep.SyncVNIFromPodAnnotation(pod("99", false)))
		require.Equal(t, uint64(9), ep.GetVNIID())
	})

	t.Run("the same scope is not a change", func(t *testing.T) {
		ep := newEP()
		ep.logger.Store(hivetest.Logger(t))
		ep.VNIID = 9
		require.False(t, ep.SyncVNIFromPodAnnotation(pod("9", false)))
		require.Equal(t, uint64(9), ep.GetVNIID())
	})
}

func TestMigrateVNILocked(t *testing.T) {
	newEP := func() *Endpoint {
		ep := &Endpoint{VNIID: 9, labels: labels.NewOpLabels(), state: StateReady, status: NewEndpointStatus()}
		ep.logger.Store(hivetest.Logger(t))
		ep.labels.OrchestrationIdentity[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "9", labels.LabelSourceVNI)
		ep.labels.OrchestrationIdentity["sg"] = labels.NewLabel("sg", "shared", labels.LabelSourceK8s)
		return ep
	}

	t.Run("a new scope moves the VNI and its identity label together", func(t *testing.T) {
		ep := newEP()
		rev := ep.identityRevision
		ep.unconditionalLock()
		old, moved := ep.migrateVNILocked(4)
		ep.unlock()

		require.True(t, moved)
		require.Equal(t, uint64(9), old)
		require.Equal(t, uint64(4), ep.GetVNIID())
		require.Equal(t, labels.NewLabel(labels.VNIKey, "4", labels.LabelSourceVNI), ep.labels.OrchestrationIdentity[labels.VNIKey])
		require.Equal(t, labels.NewLabel("sg", "shared", labels.LabelSourceK8s), ep.labels.OrchestrationIdentity["sg"],
			"labels of other sources are untouched")
		require.Equal(t, StateWaitingForIdentity, ep.getState(), "the identity must be resolved again")
		require.Greater(t, ep.identityRevision, rev)
	})

	t.Run("the same or a zero scope is not a move", func(t *testing.T) {
		for _, vni := range []uint64{9, 0} {
			ep := newEP()
			ep.unconditionalLock()
			_, moved := ep.migrateVNILocked(vni)
			ep.unlock()
			require.False(t, moved, "vni %d", vni)
			require.Equal(t, uint64(9), ep.GetVNIID())
			require.Equal(t, StateReady, ep.getState())
		}
	})
}

func TestMigrateVNIFromPodAnnotationIgnoresUnusableAnnotation(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	prevAnn := option.Config.NativeVPCVNIAnnotation
	option.Config.EnableNativeVPC = true
	option.Config.NativeVPCVNIAnnotation = "ovn.kubernetes.io/tunnel_key"
	t.Cleanup(func() {
		option.Config.EnableNativeVPC = prev
		option.Config.NativeVPCVNIAnnotation = prevAnn
	})

	for name, annotations := range map[string]map[string]string{
		"missing":   {},
		"zero":      {"ovn.kubernetes.io/tunnel_key": "0"},
		"invalid":   {"ovn.kubernetes.io/tunnel_key": "x"},
		"unchanged": {"ovn.kubernetes.io/tunnel_key": "9"},
	} {
		t.Run(name, func(t *testing.T) {
			ep := &Endpoint{VNIID: 9, labels: labels.NewOpLabels(), state: StateReady, status: NewEndpointStatus()}
			ep.logger.Store(hivetest.Logger(t))
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ns", Annotations: annotations}}
			require.False(t, ep.MigrateVNIFromPodAnnotation(pod), "a missing or broken key never moves the endpoint")
			require.Equal(t, uint64(9), ep.GetVNIID())
			require.Equal(t, StateReady, ep.getState())
		})
	}
}

// The metadata resolver updates labels with the k8s source filter, which never
// replaces a label of the vni source; the VNI label must be replaced under its
// own source on a scope change (restore after N -> M).
func TestVNILabelReplacedOnlyUnderItsSource(t *testing.T) {
	ep := &Endpoint{labels: labels.NewOpLabels()}
	ep.logger.Store(hivetest.Logger(t))
	ep.labels.OrchestrationIdentity[labels.VNIKey] = labels.NewLabel(labels.VNIKey, "9", labels.LabelSourceVNI)

	ep.unconditionalLock()
	defer ep.unlock()
	require.Zero(t, ep.replaceIdentityLabels(labels.LabelSourceK8s, vniIdentityLabels(4)))
	require.Equal(t, "9", ep.labels.OrchestrationIdentity[labels.VNIKey].Value)
	require.NotZero(t, ep.replaceIdentityLabels(labels.LabelSourceVNI, vniIdentityLabels(4)))
	require.Equal(t, "4", ep.labels.OrchestrationIdentity[labels.VNIKey].Value)
}

// VNIID is written under the endpoint lock while unlocked readers (Hubble, the
// CiliumEndpoint synchronizer, the endpointmanager via Identifiers) read it.
func TestVNIIDReadersDuringMigration(t *testing.T) {
	ep := &Endpoint{VNIID: 9, IPv4: netip.MustParseAddr("10.0.0.1"), labels: labels.NewOpLabels(), state: StateReady, status: NewEndpointStatus()}
	ep.logger.Store(hivetest.Logger(t))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			_ = ep.GetVNIID()
			_ = ep.Identifiers()
		}
	}()
	for vni := uint64(10); vni < 200; vni++ {
		ep.unconditionalLock()
		ep.migrateVNILocked(vni)
		ep.state = StateReady
		ep.unlock()
	}
	<-done
	require.Equal(t, uint64(199), ep.GetVNIID())
}

// The identity sync controller of an address family is kept when the
// endpoint's scope changes and only gets new params, so its run moves the
// entry: the entry of the scope written before is removed, the current one
// written.
func TestIdentitySyncStateMoveTo(t *testing.T) {
	var deleted []uint64
	del := func(v uint64) error { deleted = append(deleted, v); return nil }

	s := &identitySyncState{}
	require.NoError(t, s.moveTo(5, del))
	require.Empty(t, deleted, "nothing was written before")
	require.NoError(t, s.moveTo(5, del))
	require.Empty(t, deleted, "same scope (e.g. a new identity)")
	require.NoError(t, s.moveTo(4, del))
	require.Equal(t, []uint64{5}, deleted, "N -> M removes (N, IP)")

	// N -> M -> N with the M params elided by the controller: the entry of
	// N was never removed and stays.
	deleted = nil
	s = &identitySyncState{}
	require.NoError(t, s.moveTo(5, del))
	require.NoError(t, s.moveTo(5, del))
	require.Empty(t, deleted)

	// A failed removal keeps the old scope recorded for the retry.
	deleted = nil
	s = &identitySyncState{vni: 5, ok: true}
	require.Error(t, s.moveTo(4, func(uint64) error { return errors.New("kvstore down") }))
	require.NoError(t, s.moveTo(4, del))
	require.Equal(t, []uint64{5}, deleted)

	// A run removes the previous scope before it writes (DoFunc), so a
	// failed removal writes nothing: with a removal failing (9 -> 4) and
	// then succeeding for new params (9 -> 7), only the recorded scope has
	// an entry, which the StopFunc removes.
	store := map[uint64]bool{9: true}
	run := func(s *identitySyncState, vni uint64, fail bool) {
		if s.moveTo(vni, func(v uint64) error {
			if fail {
				return errors.New("kvstore down")
			}
			delete(store, v)
			return nil
		}) == nil {
			store[vni] = true
		}
	}
	s = &identitySyncState{vni: 9, ok: true}
	run(s, 4, true)
	run(s, 7, false)
	require.Equal(t, map[uint64]bool{7: true}, store)
	require.Equal(t, identitySyncState{vni: 7, ok: true}, *s)

	// Restore moved the endpoint (5 -> 4): the first run removes the entry
	// the previous agent wrote, unless the endpoint is back in that scope.
	deleted = nil
	require.NoError(t, (&identitySyncState{vni: 5, ok: true}).moveTo(4, del))
	require.Equal(t, []uint64{5}, deleted)
	deleted = nil
	require.NoError(t, (&identitySyncState{vni: 5, ok: true}).moveTo(5, del))
	require.Empty(t, deleted)
}

// liveIPCache is the local ipcache of an agent without kvstore, reduced to the
// keys currently present, the identity each maps to, and the order of the
// writes ("+key") and removals ("-key") (ipcache.LocalIPCache).
type liveIPCache struct {
	mu   lock.Mutex
	keys map[string]identity.NumericIdentity
	ops  []string
}

// newLiveIPCache returns a liveIPCache holding keys.
func newLiveIPCache(keys ...string) *liveIPCache {
	l := &liveIPCache{keys: map[string]identity.NumericIdentity{}}
	for _, k := range keys {
		l.keys[k] = identity.IdentityUnknown
	}
	return l
}

func (l *liveIPCache) Upsert(ip string, _ net.IP, _ uint8, _ *ipcache.K8sMetadata, id ipcache.Identity) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys[ip] = id.ID
	l.ops = append(l.ops, "+"+ip)
	return false, nil
}

func (l *liveIPCache) DeleteOnMetadataMatch(ip string, _ source.Source, _, _ string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.keys, ip)
	l.ops = append(l.ops, "-"+ip)
	return false
}

// Keys returns the present keys, sorted.
func (l *liveIPCache) Keys() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Sorted(maps.Keys(l.keys))
}

// Identity returns the identity key maps to.
func (l *liveIPCache) Identity(key string) (identity.NumericIdentity, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	id, ok := l.keys[key]
	return id, ok
}

// Ops returns the writes and removals in order.
func (l *liveIPCache) Ops() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.ops)
}

// newIdentitySyncTestEndpoint returns a ready endpoint at 10.98.0.2 in scope
// vni with identity 1000, whose identity sync writes to live.
func newIdentitySyncTestEndpoint(t *testing.T, live *liveIPCache, vni uint64) *Endpoint {
	node.SetTestLocalNodeStore()
	t.Cleanup(node.UnsetTestLocalNodeStore)
	node.UpdateLocalNodeInTest(func(n *node.LocalNode) {
		n.SetNodeInternalIP(net.ParseIP("192.168.0.1"))
		n.SetNodeInternalIP(net.ParseIP("fd00::1"))
	})

	logger := hivetest.Logger(t)
	ep := &Endpoint{
		ID:               1,
		IPv4:             netip.MustParseAddr("10.98.0.2"),
		VNIID:            vni,
		K8sNamespace:     "ns",
		K8sPodName:       "p",
		SecurityIdentity: identity.NewIdentity(1000, labels.Labels{}),
		labels:           labels.NewOpLabels(),
		state:            StateReady,
		status:           NewEndpointStatus(),
		controllers:      controller.NewManager(),
		aliveCtx:         t.Context(),
		wgConfig:         fakeTypes.WireguardConfig{},
		ipsecConfig:      fakeTypes.IPsecConfig{},
		kvstoreSyncher:   ipcache.NewIPIdentitySynchronizer(logger, kvstore.SetupDummy(t, kvstore.DisabledBackendName), live),
	}
	ep.logger.Store(logger)
	// Registered after the node store cleanup, so it runs first: no
	// controller reads the node store once it is unset.
	t.Cleanup(ep.controllers.RemoveAllAndWait)
	return ep
}

// The identity sync of an endpoint that restore moved (9 -> 4) removes the
// entry of the old scope, which the previous agent wrote, and then writes the
// new one: only the recorded scope can have an entry.
func TestIdentitySyncRemovesRestoredScope(t *testing.T) {
	live := newLiveIPCache(ipcache.KeyWithVNI("10.98.0.2", 9))
	ep := newIdentitySyncTestEndpoint(t, live, 4)
	ep.restoredFromVNI = 9

	ep.unconditionalLock()
	ep.runIPIdentitySync(ep.IPv4)
	ep.unlock()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, []string{ipcache.KeyWithVNI("10.98.0.2", 4)}, live.Keys())
	}, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, []string{"-" + ipcache.KeyWithVNI("10.98.0.2", 9), "+" + ipcache.KeyWithVNI("10.98.0.2", 4)}, live.Ops(),
		"the old entry is removed before the new one is written")

	// Deleting the endpoint removes the entry it wrote.
	ep.controllers.RemoveAllAndWait()
	require.Empty(t, live.Keys())
}

// Identity sync uses the admitted scope even before Pod metadata is restored.
func TestIdentitySyncPlain(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	option.Config.EnableNativeVPC = true
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	live := newLiveIPCache()
	ep := newIdentitySyncTestEndpoint(t, live, 0)
	ep.unconditionalLock()
	ep.runIPIdentitySync(ep.IPv4)
	ep.unlock()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, []string{"10.98.0.2"}, live.Keys())
	}, 5*time.Second, 10*time.Millisecond)
	ep.controllers.RemoveAllAndWait()
	require.Equal(t, []string{"+10.98.0.2", "-10.98.0.2"}, live.Ops())
}

// A run of params registered before an identity change (the controller took
// them before SetIdentity installed the identity of a new scope) writes the
// VNI and the identity of those params, never its VNI with the new identity.
func TestIdentitySyncPairsVNIWithItsIdentity(t *testing.T) {
	live := newLiveIPCache()
	ep := newIdentitySyncTestEndpoint(t, live, 9)
	key := ipcache.KeyWithVNI("10.98.0.2", 9)

	ep.unconditionalLock()
	ep.runIPIdentitySync(ep.IPv4)
	ep.unlock()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Len(c, live.Ops(), 1)
	}, 5*time.Second, 10*time.Millisecond)

	// The identity of scope 4 is installed, but the controller still runs the
	// params of scope 9.
	ep.unconditionalLock()
	ep.SecurityIdentity = identity.NewIdentity(2000, labels.Labels{})
	ep.unlock()
	ep.controllers.TriggerController(fmt.Sprintf("sync-IPv4-identity-mapping (%d)", ep.ID))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Len(c, live.Ops(), 2)
	}, 5*time.Second, 10*time.Millisecond)

	id, ok := live.Identity(key)
	require.True(t, ok)
	require.Equal(t, identity.NumericIdentity(1000), id, "(9, IP) keeps the identity of scope 9")
}

// An endpoint that restore moved (9 -> 4) and that is deleted before its
// identity sync wrote anything still has the entry the previous agent wrote
// under 9: the StopFunc removes it together with the entry of 4.
func TestIdentitySyncStopRemovesWrittenScope(t *testing.T) {
	live := newLiveIPCache(ipcache.KeyWithVNI("10.98.0.2", 9))
	ep := newIdentitySyncTestEndpoint(t, live, 4)
	ep.restoredFromVNI = 9
	ep.SecurityIdentity = nil // the first run returns before it writes

	ep.unconditionalLock()
	ep.runIPIdentitySync(ep.IPv4)
	ep.unlock()
	ep.controllers.RemoveAllAndWait()

	require.Empty(t, live.Keys())
	require.Contains(t, live.Ops(), "-"+ipcache.KeyWithVNI("10.98.0.2", 9))
}

// failingDeleteClient is a kvstore whose removals of keys ending in failSuffix
// fail; it records every key it was asked to remove.
type failingDeleteClient struct {
	kvstore.Client
	failSuffix string
	mu         lock.Mutex
	deleted    []string
}

func (c *failingDeleteClient) Delete(_ context.Context, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deleted = append(c.deleted, key)
	if strings.HasSuffix(key, c.failSuffix) {
		return errors.New("kvstore down")
	}
	return nil
}

// The StopFunc runs once: a failed removal of the current scope must not
// skip the removal of the written one.
func TestIdentitySyncStopAttemptsBothScopes(t *testing.T) {
	ep := newIdentitySyncTestEndpoint(t, newLiveIPCache(), 4)
	ep.restoredFromVNI = 9
	ep.SecurityIdentity = nil // the first run returns before it writes
	client := &failingDeleteClient{
		Client:     kvstore.NewInMemoryClient(statedb.New(), "default"),
		failSuffix: ipcache.KeyWithVNI("10.98.0.2", 4),
	}
	ep.kvstoreSyncher = ipcache.NewIPIdentitySynchronizer(hivetest.Logger(t), client, nil)

	ep.unconditionalLock()
	ep.runIPIdentitySync(ep.IPv4)
	ep.unlock()
	ep.controllers.RemoveAllAndWait()

	client.mu.Lock()
	defer client.mu.Unlock()
	require.Len(t, client.deleted, 2)
	require.True(t, strings.HasSuffix(client.deleted[1], ipcache.KeyWithVNI("10.98.0.2", 9)),
		"the written scope is removed although the current one failed")
}

// gateFence holds restoreIdentity in its unlocked window until released.
type gateFence struct {
	entered, release chan struct{}
}

func (f gateFence) Add(string, hive.WaitFunc) {}

func (f gateFence) Wait(ctx context.Context) error {
	close(f.entered)
	select {
	case <-f.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// The endpoint is exposed while restore allocates its identity, so the pod
// watcher can move it to another scope meanwhile (9 -> 4). Restore must then
// leave the identity to the resolution the move started, instead of
// installing the identity - and the labels - of the scope it read.
func TestRestoreIdentityYieldsToConcurrentScopeChange(t *testing.T) {
	prevV4, prevV6 := option.Config.EnableIPv4, option.Config.EnableIPv6
	option.Config.EnableIPv4, option.Config.EnableIPv6 = false, false // no identity sync
	t.Cleanup(func() { option.Config.EnableIPv4, option.Config.EnableIPv6 = prevV4, prevV6 })

	logger := hivetest.Logger(t)
	require.NoError(t, labelsfilter.ParseLabelPrefixCfg(logger, nil, nil, ""))
	restored := identity.NewIdentity(1000, vniIdentityLabels(9))
	ep := &Endpoint{
		ID:               1,
		VNIID:            9,
		SecurityIdentity: restored,
		labels:           labels.NewOpLabels(),
		state:            StateRestoring,
		status:           NewEndpointStatus(),
		controllers:      controller.NewManager(),
		aliveCtx:         t.Context(),
		allocator:        testidentity.NewMockIdentityAllocator(nil),
		identityManager:  identitymanager.NewIDManager(logger),
	}
	ep.logger.Store(logger)
	ep.labels.OrchestrationIdentity = vniIdentityLabels(9)
	t.Cleanup(ep.controllers.RemoveAllAndWait)

	fence := gateFence{entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- ep.restoreIdentity(&Regenerator{fence: fence, logger: logger}) }()

	<-fence.entered
	ep.unconditionalLock()
	_, moved := ep.migrateVNILocked(4)
	ep.unlock()
	require.True(t, moved)
	close(fence.release)
	require.NoError(t, <-done)

	ep.unconditionalLock()
	defer ep.unlock()
	require.Same(t, restored, ep.SecurityIdentity, "the identity allocated for scope 9 is not installed")
	require.Equal(t, "4", ep.labels.OrchestrationIdentity[labels.VNIKey].Value, "the labels of scope 9 are not restored")
}
