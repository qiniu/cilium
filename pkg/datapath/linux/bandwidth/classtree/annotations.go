// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package classtree

// Pod annotations that give a direction's confirmed external traffic a limit
// of its own, next to the kubernetes.io one for everything else.
const (
	NorthSouthIngressBandwidth = "qos.cilium.io/north-south-ingress-bandwidth"
	NorthSouthEgressBandwidth  = "qos.cilium.io/north-south-egress-bandwidth"
)
