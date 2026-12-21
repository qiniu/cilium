// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package nativevpc

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	"github.com/cilium/cilium/pkg/labels"
)

const (
	// SecurityGroupAnnotationPrefix is the annotation prefix LAS uses to attach
	// security groups to a Pod interface. The complete key is
	// "security-groups.las.qiniu.com/<CNI_IFNAME>", for example
	// "security-groups.las.qiniu.com/net1".
	SecurityGroupAnnotationPrefix = "security-groups.las.qiniu.com"

	securityGroupAnnotationSeparator = "/"
	securityGroupLabelValue          = "true"
	// A source-less CNP selector prepends "any." to the label key. Keep the
	// complete selector key within Kubernetes' 63-character label key limit.
	maxSecurityGroupLabelKeyLength = 63 - len(labels.LabelSourceAny+".")
)

// SecurityGroupAnnotationKey returns the per-interface security group
// annotation key for ifName.
func SecurityGroupAnnotationKey(ifName string) string {
	return SecurityGroupAnnotationPrefix + securityGroupAnnotationSeparator + ifName
}

// SecurityGroupsFromPod parses the security group list attached to the
// interface ifName of pod. The annotation value must be a JSON array of
// strings, for example '["sg-web","sg-monitor"]'. Each element is a stable SG
// (and corresponding CiliumNetworkPolicy) key, not a display name.
//
// The returned slice is de-duplicated and sorted so the resulting identity is
// independent of the annotation's list order. present reports whether the
// annotation existed at all.
func SecurityGroupsFromPod(pod *slim_corev1.Pod, ifName string) (sgKeys []string, present bool, err error) {
	if ifName == "" {
		return nil, false, nil
	}
	if pod == nil {
		return nil, false, fmt.Errorf("missing pod metadata")
	}

	key := SecurityGroupAnnotationKey(ifName)
	raw, ok := pod.Annotations[key]
	if !ok {
		return nil, false, nil
	}

	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return nil, true, fmt.Errorf("security group annotation %q must be a JSON array of strings", key)
	}

	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return nil, true, fmt.Errorf("security group annotation %q must be a JSON array of strings: %w", key, err)
	}

	normalized, err := normalizeSecurityGroupKeys(values)
	if err != nil {
		return nil, true, fmt.Errorf("security group annotation %q: %w", key, err)
	}
	return normalized, true, nil
}

// SecurityGroupIdentityLabels builds one Cilium identity label per security
// group key. The label source is "sg", the key is
// "io-cilium-sg-<sg-key>", and the value is "true". The returned map is always
// non-nil so callers can pass an empty list to replace/remove existing SG
// labels.
func SecurityGroupIdentityLabels(sgKeys []string) (labels.Labels, error) {
	normalized, err := normalizeSecurityGroupKeys(sgKeys)
	if err != nil {
		return nil, err
	}

	identityLabels := make(labels.Labels, len(normalized))
	for _, sgKey := range normalized {
		key, err := securityGroupLabelKey(sgKey)
		if err != nil {
			return nil, err
		}
		identityLabels[key] = labels.NewLabel(key, securityGroupLabelValue, labels.LabelSourceSG)
	}
	return identityLabels, nil
}

// SecurityGroupIdentityLabelsFromPod parses the security group list for ifName
// and converts it into Cilium identity labels. An absent annotation yields an
// empty non-nil label set and present=false; a malformed annotation yields an
// error and must not be silently treated as an empty SG assignment.
func SecurityGroupIdentityLabelsFromPod(pod *slim_corev1.Pod, ifName string) (identityLabels labels.Labels, present bool, err error) {
	sgKeys, present, err := SecurityGroupsFromPod(pod, ifName)
	if err != nil {
		return nil, present, err
	}
	identityLabels, err = SecurityGroupIdentityLabels(sgKeys)
	return identityLabels, present, err
}

// SecurityGroupAnnotationsChanged reports whether any per-interface security
// group annotation was added, removed, or changed between the two Pod versions.
func SecurityGroupAnnotationsChanged(oldAnnotations, newAnnotations map[string]string) bool {
	prefix := SecurityGroupAnnotationPrefix + securityGroupAnnotationSeparator
	for key, oldValue := range oldAnnotations {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		newValue, ok := newAnnotations[key]
		if !ok || newValue != oldValue {
			return true
		}
	}
	for key, newValue := range newAnnotations {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		oldValue, ok := oldAnnotations[key]
		if !ok || oldValue != newValue {
			return true
		}
	}
	return false
}

func normalizeSecurityGroupKeys(sgKeys []string) ([]string, error) {
	normalized := make([]string, 0, len(sgKeys))
	seen := make(map[string]struct{}, len(sgKeys))
	for _, rawKey := range sgKeys {
		sgKey := strings.TrimSpace(rawKey)
		if sgKey == "" {
			return nil, fmt.Errorf("security group key must not be empty")
		}
		if _, err := securityGroupLabelKey(sgKey); err != nil {
			return nil, err
		}
		if _, ok := seen[sgKey]; ok {
			continue
		}
		seen[sgKey] = struct{}{}
		normalized = append(normalized, sgKey)
	}
	slices.Sort(normalized)
	return normalized, nil
}

func securityGroupLabelKey(sgKey string) (string, error) {
	key := labels.SGKeyPrefix + sgKey
	if len(key) > maxSecurityGroupLabelKeyLength {
		return "", fmt.Errorf("security group key %q is too long: label key %q must be at most %d characters",
			sgKey, key, maxSecurityGroupLabelKeyLength)
	}
	if errs := validation.IsValidLabelValue(key); len(errs) > 0 {
		return "", fmt.Errorf("security group key %q cannot be encoded as label key %q: %s",
			sgKey, key, strings.Join(errs, "; "))
	}
	return key, nil
}
