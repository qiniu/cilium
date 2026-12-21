// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package nativevpc

import (
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
)

func securityGroupPod(annotations map[string]string) *slim_corev1.Pod {
	return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: annotations}}
}

func TestSecurityGroupAnnotationKey(t *testing.T) {
	require.Equal(t, "security-groups.las.qiniu.com/net1", SecurityGroupAnnotationKey("net1"))
}

func TestSecurityGroupsFromPod(t *testing.T) {
	const key = "security-groups.las.qiniu.com/net1"

	t.Run("valid list is trimmed, de-duplicated and sorted", func(t *testing.T) {
		pod := securityGroupPod(map[string]string{
			key: `["sg-b", " sg-a ","sg-b","sg-a"]`,
		})
		sgs, present, err := SecurityGroupsFromPod(pod, "net1")
		require.NoError(t, err)
		require.True(t, present)
		require.Equal(t, []string{"sg-a", "sg-b"}, sgs)
	})

	t.Run("empty list is present but has no groups", func(t *testing.T) {
		sgs, present, err := SecurityGroupsFromPod(securityGroupPod(map[string]string{key: `[]`}), "net1")
		require.NoError(t, err)
		require.True(t, present)
		require.Empty(t, sgs)
	})

	t.Run("missing annotation", func(t *testing.T) {
		sgs, present, err := SecurityGroupsFromPod(securityGroupPod(map[string]string{}), "net1")
		require.NoError(t, err)
		require.False(t, present)
		require.Nil(t, sgs)
	})

	t.Run("other interface annotation does not apply", func(t *testing.T) {
		pod := securityGroupPod(map[string]string{
			"security-groups.las.qiniu.com/net2": `["sg-b"]`,
		})
		sgs, present, err := SecurityGroupsFromPod(pod, "net1")
		require.NoError(t, err)
		require.False(t, present)
		require.Nil(t, sgs)
	})

	t.Run("empty interface name is inert", func(t *testing.T) {
		sgs, present, err := SecurityGroupsFromPod(nil, "")
		require.NoError(t, err)
		require.False(t, present)
		require.Nil(t, sgs)
	})

	t.Run("nil pod with an interface name fails closed", func(t *testing.T) {
		_, present, err := SecurityGroupsFromPod(nil, "net1")
		require.Error(t, err)
		require.False(t, present)
	})

	for name, value := range map[string]string{
		"empty string":     ``,
		"blank string":     `   `,
		"null":             `null`,
		"object":           `{"sg-a":true}`,
		"string":           `"sg-a"`,
		"non-string entry": `["sg-a",1]`,
		"truncated array":  `["sg-a"`,
		"empty key":        `[""]`,
		"slash in key":     `["ns/sg-a"]`,
		"space in key":     `["sg a"]`,
		"too long":         `["` + strings.Repeat("a", 47) + `"]`,
	} {
		t.Run("invalid "+name, func(t *testing.T) {
			sgs, present, err := SecurityGroupsFromPod(securityGroupPod(map[string]string{key: value}), "net1")
			require.Error(t, err)
			require.True(t, present)
			require.Nil(t, sgs)
		})
	}

	t.Run("maximum label-safe key length", func(t *testing.T) {
		sgKey := strings.Repeat("a", 46)
		sgs, present, err := SecurityGroupsFromPod(
			securityGroupPod(map[string]string{key: `["` + sgKey + `"]`}),
			"net1",
		)
		require.NoError(t, err)
		require.True(t, present)
		require.Equal(t, []string{sgKey}, sgs)
	})

	t.Run("dots in SG keys remain selectable", func(t *testing.T) {
		sgs, present, err := SecurityGroupsFromPod(
			securityGroupPod(map[string]string{key: `["sg.web"]`}),
			"net1",
		)
		require.NoError(t, err)
		require.True(t, present)
		require.Equal(t, []string{"sg.web"}, sgs)
	})
}

func TestSecurityGroupIdentityLabels(t *testing.T) {
	identityLabels, err := SecurityGroupIdentityLabels([]string{"sg-b", "sg-a", "sg-b"})
	require.NoError(t, err)
	require.Equal(t, labels.Labels{
		"io-cilium-sg-sg-a": labels.NewLabel("io-cilium-sg-sg-a", "true", labels.LabelSourceSG),
		"io-cilium-sg-sg-b": labels.NewLabel("io-cilium-sg-sg-b", "true", labels.LabelSourceSG),
	}, identityLabels)

	// Empty/absent lists must return a non-nil map so callers can pass it to
	// replaceIdentityLabels to remove previously attached SG labels.
	identityLabels, err = SecurityGroupIdentityLabels(nil)
	require.NoError(t, err)
	require.NotNil(t, identityLabels)
	require.Empty(t, identityLabels)

	identityLabels, present, err := SecurityGroupIdentityLabelsFromPod(securityGroupPod(nil), "net1")
	require.NoError(t, err)
	require.False(t, present)
	require.NotNil(t, identityLabels)
	require.Empty(t, identityLabels)

	pod := securityGroupPod(map[string]string{
		"security-groups.las.qiniu.com/net1": `["sg-a"]`,
	})
	identityLabels, present, err = SecurityGroupIdentityLabelsFromPod(pod, "net1")
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, labels.NewLabel("io-cilium-sg-sg-a", "true", labels.LabelSourceSG), identityLabels["io-cilium-sg-sg-a"])
}

func TestSecurityGroupAnnotationsChanged(t *testing.T) {
	key := "security-groups.las.qiniu.com/net1"
	base := map[string]string{
		"k8s.v1.cni.cncf.io/networks": "default/ptp-net1",
		key:                           `["sg-a"]`,
	}

	require.False(t, SecurityGroupAnnotationsChanged(nil, nil))
	require.False(t, SecurityGroupAnnotationsChanged(base, maps.Clone(base)))
	require.False(t, SecurityGroupAnnotationsChanged(base, map[string]string{key: `["sg-a"]`, "unrelated": "x"}))
	require.True(t, SecurityGroupAnnotationsChanged(base, map[string]string{key: `["sg-b"]`}))
	require.True(t, SecurityGroupAnnotationsChanged(base, map[string]string{}))
	require.True(t, SecurityGroupAnnotationsChanged(map[string]string{}, map[string]string{key: ``}))
}
