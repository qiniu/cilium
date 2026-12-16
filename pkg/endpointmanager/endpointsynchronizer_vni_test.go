// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"encoding/json"
	"testing"

	jsonpatch "github.com/evanphx/json-patch"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/k8s"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

// TestJSONPointerEscape pins the RFC 6901 escaping of the CiliumEndpoint VNI
// annotation key. The key contains a '/', which unescaped would be parsed as a
// JSON Pointer path separator and would make the whole CEP patch (including
// the status replace) fail.
func TestJSONPointerEscape(t *testing.T) {
	require.Equal(t, "native-vpc.cilium.io~1vni", jsonPointerEscape(annotation.CiliumEndpointNativeVPCVNI))
	require.Equal(t, "a~0b~1c", jsonPointerEscape("a~b/c"))
	require.Equal(t, "plain", jsonPointerEscape("plain"))
}

// TestVNIAnnotationPatchApplies verifies that the patch the endpoint
// synchronizer builds actually applies, both when the CEP already has
// annotations and when the annotations object does not exist yet (an "add" on
// a missing parent member is an error in JSON Patch, so the whole map has to
// be created in that case).
func TestVNIAnnotationPatchApplies(t *testing.T) {
	apply := func(t *testing.T, doc string, patch []k8s.JSONPatch) map[string]any {
		t.Helper()
		raw, err := json.Marshal(patch)
		require.NoError(t, err)
		p, err := jsonpatch.DecodePatch(raw)
		require.NoError(t, err)
		out, err := p.Apply([]byte(doc))
		require.NoError(t, err)
		var got map[string]any
		require.NoError(t, json.Unmarshal(out, &got))
		return got
	}

	cepWith := func(annotations map[string]string) *cilium_v2.CiliumEndpoint {
		return &cilium_v2.CiliumEndpoint{ObjectMeta: metav1.ObjectMeta{Annotations: annotations}}
	}
	vni36 := map[string]string{annotation.CiliumEndpointNativeVPCVNI: "36"}

	// Existing annotations: add a single escaped member, keeping the others.
	got := apply(t, `{"metadata":{"annotations":{"keep":"me"}}}`, vniAnnotationPatch(cepWith(map[string]string{"keep": "me"}), vni36))
	annotations := got["metadata"].(map[string]any)["annotations"].(map[string]any)
	require.Equal(t, "36", annotations[annotation.CiliumEndpointNativeVPCVNI])
	require.Equal(t, "me", annotations["keep"])

	// No annotations object: create it wholesale.
	got = apply(t, `{"metadata":{}}`, vniAnnotationPatch(cepWith(nil), vni36))
	annotations = got["metadata"].(map[string]any)["annotations"].(map[string]any)
	require.Equal(t, "36", annotations[annotation.CiliumEndpointNativeVPCVNI])

	// An endpoint in no VPC (kube-ovn vlan subnet) that takes over a CEP
	// removes the VNI its previous owner left: other nodes read a CEP
	// without the annotation as the plain scope.
	got = apply(t, `{"metadata":{"annotations":{"keep":"me","native-vpc.cilium.io/vni":"36"}}}`,
		vniAnnotationPatch(cepWith(map[string]string{"keep": "me", annotation.CiliumEndpointNativeVPCVNI: "36"}), nil))
	require.Equal(t, map[string]any{"keep": "me"}, got["metadata"].(map[string]any)["annotations"])

	// Nothing to do: already right, nothing to remove, or CEP unknown.
	require.Empty(t, vniAnnotationPatch(cepWith(vni36), vni36))
	require.Empty(t, vniAnnotationPatch(cepWith(map[string]string{"keep": "me"}), nil))
	require.Empty(t, vniAnnotationPatch(nil, nil))
}
