// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

//go:build linux

package option_test

import (
	"testing"

	lbmaps "github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/maps/nat"
	"github.com/cilium/cilium/pkg/maps/neighborsmap"
	"github.com/cilium/cilium/pkg/option"
)

func TestBPFMapSizeCalculation(t *testing.T) {
	// Use the same IPv6 key and value sizes as initDaemonConfigAndLogging.
	option.RunBPFMapSizeCalculation(t,
		ctmap.SizeofCtKey6Global+ctmap.SizeofCtEntry,
		nat.SizeofNatKey6+nat.SizeofNatEntry6,
		neighborsmap.SizeofNeighKey6+neighborsmap.SizeOfNeighValue,
		lbmaps.SizeofSockRevNat6Key+lbmaps.SizeofSockRevNat6Value)
}
