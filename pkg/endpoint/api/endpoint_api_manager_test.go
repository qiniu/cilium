// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"fmt"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	endpointapi "github.com/cilium/cilium/api/v1/server/restapi/endpoint"
	"github.com/cilium/cilium/pkg/endpoint"
	endpointmetadata "github.com/cilium/cilium/pkg/endpoint/metadata"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

func TestModifyEndpointIdentityLabelsFromAPIRejectsNativeVPCOwnedLabels(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true

	m := &endpointAPIManager{}
	managed := []labels.Label{
		labels.NewLabel(labels.SGKeyPrefix+"sg-unassigned", "true", labels.LabelSourceSG),
		labels.NewLabel(labels.SGKeyPrefix+"sg-unassigned", "true", labels.LabelSourceK8s),
		labels.NewLabel(labels.InterfaceKey, "eth0", labels.LabelSourceInterface),
		labels.NewLabel(labels.VNIKey, "7", labels.LabelSourceVNI),
	}
	for _, lbl := range managed {
		lbls := labels.Labels{lbl.Key: lbl}
		code, err := m.ModifyEndpointIdentityLabelsFromAPI("1", lbls, nil)
		require.ErrorContains(t, err, "managed by Cilium")
		require.Equal(t, endpointapi.PatchEndpointIDLabelsUpdateFailedCode, code)
		code, err = m.ModifyEndpointIdentityLabelsFromAPI("1", nil, lbls)
		require.ErrorContains(t, err, "managed by Cilium")
		require.Equal(t, endpointapi.PatchEndpointIDLabelsUpdateFailedCode, code)
	}
}

func TestModifyEndpointIdentityLabelsFromAPIValidatesOwnedKeyBeforeFilter(t *testing.T) {
	prev := option.Config.EnableNativeVPC
	t.Cleanup(func() { option.Config.EnableNativeVPC = prev })
	option.Config.EnableNativeVPC = true
	require.NoError(t, labelsfilter.ParseLabelPrefixCfg(hivetest.Logger(t), []string{"k8s:app"}, nil, ""))
	t.Cleanup(func() { require.NoError(t, labelsfilter.ParseLabelPrefixCfg(hivetest.Logger(t), nil, nil, "")) })

	m := &endpointAPIManager{}
	lbl := labels.NewLabel(labels.SGKeyPrefix+"sg-unassigned", "true", labels.LabelSourceK8s)
	lbls := labels.Labels{lbl.Key: lbl}
	filtered, _ := labelsfilter.Filter(lbls)
	require.Empty(t, filtered)
	code, err := m.ModifyEndpointIdentityLabelsFromAPI("1", lbls, nil)
	require.ErrorContains(t, err, "managed by Cilium")
	require.Equal(t, endpointapi.PatchEndpointIDLabelsUpdateFailedCode, code)
	code, err = m.ModifyEndpointIdentityLabelsFromAPI("1", nil, lbls)
	require.ErrorContains(t, err, "managed by Cilium")
	require.Equal(t, endpointapi.PatchEndpointIDLabelsUpdateFailedCode, code)
}

func TestHandleOutdatedPodInformer(t *testing.T) {
	defer func(current time.Duration) { handleOutdatedPodInformerRetryPeriod = current }(handleOutdatedPodInformerRetryPeriod)
	handleOutdatedPodInformerRetryPeriod = 1 * time.Millisecond

	require.NoError(t, labelsfilter.ParseLabelPrefixCfg(hivetest.Logger(t), nil, nil, ""))

	notFoundErr := k8sErrors.NewNotFound(schema.GroupResource{Group: "core", Resource: "pod"}, "foo")

	tests := []struct {
		name    string
		epUID   string
		fetcher fetcherFn
		err     func(uid string) error
		retries uint
	}{
		{
			name: "pod not found",
			fetcher: func(run uint, nsName, podName string) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				return nil, nil, notFoundErr
			},
			err: func(string) error { return notFoundErr },
		},
		{
			name: "uid mismatch",
			fetcher: func(run uint, nsName, podName string) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
					Name: podName, Namespace: nsName, UID: "other",
				}}, &endpoint.K8sMetadata{}, nil
			},
			err: func(uid string) error {
				if uid == "" {
					return nil
				}
				return endpointmetadata.ErrPodStoreOutdated
			},
			retries: 20,
		},
		{
			name: "uid mismatch, then resolved",
			fetcher: func(run uint, nsName, podName string) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				uid := types.UID("uid")
				if run < 5 {
					uid = types.UID("other")
				}

				return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
					Name: podName, Namespace: nsName, UID: uid,
				}}, &endpoint.K8sMetadata{}, nil
			},
			err:     func(string) error { return nil },
			retries: 6,
		},
		{
			name: "pod found",
			fetcher: func(run uint, nsName, podName string) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
					Name: podName, Namespace: nsName, UID: "uid",
				}}, &endpoint.K8sMetadata{}, nil
			},
			err: func(string) error { return nil },
		},
	}

	for _, epUID := range []string{"", "uid"} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s (epUID: %s)", tt.name, epUID), func(t *testing.T) {
				k8sPodFetcher := &fetcher{fn: tt.fetcher}
				apiManager := endpointAPIManager{logger: hivetest.Logger(t), endpointMetadata: k8sPodFetcher}
				ep := endpoint.Endpoint{K8sPodName: "foo", K8sNamespace: "bar", K8sUID: epUID}

				pod, meta, err := apiManager.handleOutdatedPodInformer(t.Context(), &ep)
				assert.Equal(t, tt.err(epUID), err)
				if tt.err(epUID) == nil {
					assert.NotNil(t, pod)
					assert.NotNil(t, meta)
				}

				retries := uint(1)
				if tt.retries > 0 && epUID != "" {
					retries = tt.retries
				}
				assert.Equal(t, retries, k8sPodFetcher.runs, "Incorrect number of retries")
			})
		}
	}
}

type fetcherFn func(run uint, nsName, podName string) (*slim_corev1.Pod, *endpoint.K8sMetadata, error)

type fetcher struct {
	fn   fetcherFn
	runs uint
}

// FetchK8sMetadataForEndpoint implements metadata.EndpointMetadataFetcher.
func (f *fetcher) FetchK8sMetadataForEndpoint(nsName string, podName string, uid string) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
	defer func() { f.runs++ }()

	pod, m, err := f.fn(f.runs, nsName, podName)
	if uid != "" && err == nil && pod != nil && string(pod.GetUID()) != uid {
		return nil, nil, endpointmetadata.ErrPodStoreOutdated
	}
	return pod, m, err
}

// FetchK8sMetadataForEndpointFromPod implements metadata.EndpointMetadataFetcher.
func (f *fetcher) FetchK8sMetadataForEndpointFromPod(p *slim_corev1.Pod) (*endpoint.K8sMetadata, error) {
	_, m, err := f.FetchK8sMetadataForEndpoint(p.Namespace, p.Name, string(p.UID))
	return m, err
}

var _ endpointmetadata.EndpointMetadataFetcher = &fetcher{}

func TestParseVNIFromPod(t *testing.T) {
	logger := hivetest.Logger(t)
	vniKey := "your-cni.io/vni"

	// The shared parser (pkg/nativevpc) is config driven.
	prevEnabled, prevKey := option.Config.EnableNativeVPC, option.Config.NativeVPCVNIAnnotation
	option.Config.EnableNativeVPC = true
	t.Cleanup(func() {
		option.Config.EnableNativeVPC = prevEnabled
		option.Config.NativeVPCVNIAnnotation = prevKey
	})

	tests := []struct {
		name          string
		pod           *slim_corev1.Pod
		key           string
		expectedVNI   int64
		expectedError string
	}{
		{
			name: "HostNetwork pod",
			pod: &slim_corev1.Pod{
				Spec: slim_corev1.PodSpec{
					HostNetwork: true,
				},
				ObjectMeta: slim_metav1.ObjectMeta{
					Annotations: map[string]string{
						vniKey: "100",
					},
				},
			},
			key:         vniKey,
			expectedVNI: unsetVNI,
		},
		{
			name: "No annotation",
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					Annotations: map[string]string{
						"other": "value",
					},
				},
			},
			key:           vniKey,
			expectedError: `native-vpc pod /: missing tunnel_key annotation "your-cni.io/vni"`,
		},
		{
			name: "Empty annotation value",
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					Annotations: map[string]string{
						vniKey: "",
					},
				},
			},
			key:           vniKey,
			expectedError: `native-vpc pod /: annotation "your-cni.io/vni" value "" is not a number: strconv.ParseUint: parsing "": invalid syntax`,
		},
		{
			name: "Valid VNI",
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					Annotations: map[string]string{
						vniKey: "100",
					},
				},
			},
			key:         vniKey,
			expectedVNI: 100,
		},
		{
			name: "Invalid VNI (non-numeric)",
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					Annotations: map[string]string{
						vniKey: "abc",
					},
				},
			},
			key:           vniKey,
			expectedError: `native-vpc pod /: annotation "your-cni.io/vni" value "abc" is not a number: strconv.ParseUint: parsing "abc": invalid syntax`,
		},
		{
			name: "Invalid VNI (zero)",
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					Annotations: map[string]string{
						vniKey: "0",
					},
				},
			},
			key:           vniKey,
			expectedError: `native-vpc pod /: annotation "your-cni.io/vni" is 0: kube-ovn only ever writes a non-zero tunnel_key`,
		},
		{
			name: "Invalid VNI (negative)",
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					Annotations: map[string]string{
						vniKey: "-1",
					},
				},
			},
			key:           vniKey,
			expectedError: `native-vpc pod /: annotation "your-cni.io/vni" value "-1" is not a number: strconv.ParseUint: parsing "-1": invalid syntax`,
		},
		{
			name: "Invalid VNI (exceeds max)",
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					Annotations: map[string]string{
						vniKey: "16777216",
					},
				},
			},
			key:           vniKey,
			expectedError: `native-vpc pod /: annotation "your-cni.io/vni" value 16777216 exceeds the maximum VNI (16777215)`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			option.Config.NativeVPCVNIAnnotation = tt.key
			vni, err := parseVNIFromPod(tt.pod, "", logger)
			if tt.expectedError != "" {
				assert.Error(t, err)
				assert.EqualError(t, err, tt.expectedError)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.expectedVNI, vni)
			}
		})
	}

	t.Run("attachment error names its provider key", func(t *testing.T) {
		option.Config.NativeVPCVNIAnnotation = vniKey
		pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
			"ovn.kubernetes.io/ip_address": "10.16.0.5",
			vniKey:                         "36",
			"net1.default.ovn.kubernetes.io/ip_address": "192.168.1.10",
			"net1.default.ovn.kubernetes.io/tunnel_key": "0",
		}}}
		_, err := parseVNIFromPod(pod, "192.168.1.10", logger)
		assert.ErrorContains(t, err, `annotation "net1.default.ovn.kubernetes.io/tunnel_key" is 0`)
	})
}

// Both primary and attached interfaces can use either scope.
func TestParseVNIFromPodAmbiguous(t *testing.T) {
	prevEnabled, prevKey := option.Config.EnableNativeVPC, option.Config.NativeVPCVNIAnnotation
	option.Config.EnableNativeVPC = true
	option.Config.NativeVPCVNIAnnotation = "ovn.kubernetes.io/tunnel_key"
	t.Cleanup(func() {
		option.Config.EnableNativeVPC = prevEnabled
		option.Config.NativeVPCVNIAnnotation = prevKey
	})
	pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
		"ovn.kubernetes.io/ip_address":                      "10.16.0.5",
		"ovn.kubernetes.io/tunnel_key":                      "1",
		"wz-vm-cu.kube-system.ovn.kubernetes.io/ip_address": "101.69.135.158",
	}}}
	logger := hivetest.Logger(t)
	check := func(ip string, want int64) {
		t.Helper()
		vni, err := parseVNIFromPod(pod, ip, logger)
		require.NoError(t, err)
		require.Equal(t, want, vni, ip)
	}
	check("10.16.0.5", 1)
	check("101.69.135.158", unsetVNI)

	// Reverse the roles and add a second attachment in the plain scope.
	pod.Annotations = map[string]string{
		"ovn.kubernetes.io/ip_address":             "101.69.135.158",
		"lan.default.ovn.kubernetes.io/ip_address": "10.16.0.5",
		"lan.default.ovn.kubernetes.io/tunnel_key": "7",
		"wan.default.ovn.kubernetes.io/ip_address": "192.0.2.5",
	}
	check("101.69.135.158", unsetVNI)
	check("10.16.0.5", 7)
	check("192.0.2.5", unsetVNI)
}

// A VPC interface requires a VNI even when pod metadata could not be fetched.
func TestRequireVNI(t *testing.T) {
	prev := option.Config.NativeVPCVNIAnnotation
	option.Config.NativeVPCVNIAnnotation = "ovn.kubernetes.io/tunnel_key"
	t.Cleanup(func() { option.Config.NativeVPCVNIAnnotation = prev })

	hostNetworkPod := &slim_corev1.Pod{Spec: slim_corev1.PodSpec{HostNetwork: true}}
	pod := &slim_corev1.Pod{}

	for _, tc := range []struct {
		name      string
		nativeVPC bool
		vni       uint64
		isHost    bool
		isK8sPod  bool
		pod       *slim_corev1.Pod
		wantErr   string
	}{
		{name: "native-vpc disabled", isK8sPod: true, pod: pod},
		{name: "vni resolved", nativeVPC: true, vni: 36, isK8sPod: true, pod: pod},
		{name: "host endpoint", nativeVPC: true, isHost: true},
		{name: "not a k8s pod", nativeVPC: true},
		{name: "hostNetwork pod", nativeVPC: true, isK8sPod: true, pod: hostNetworkPod},
		{
			name: "pod metadata unavailable", nativeVPC: true, isK8sPod: true, pod: nil,
			wantErr: "pod metadata is unavailable",
		},
		{
			name: "pod without annotation", nativeVPC: true, isK8sPod: true, pod: pod,
			wantErr: "was not applied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := requireVNI(tc.nativeVPC, tc.vni, tc.isHost, tc.isK8sPod, tc.pod)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
