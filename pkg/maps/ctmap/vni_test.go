// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/maps/nat"
	"github.com/cilium/cilium/pkg/tuple"
)

func TestVNIKeys(t *testing.T) {
	var k4 CtKey4Global
	var k6 CtKey6Global
	require.Equal(t, uintptr(16), unsafe.Offsetof(k4.VNI))
	require.Equal(t, uintptr(40), unsafe.Offsetof(k6.VNI))
	k4.VNI, k6.VNI = 151, 151
	k4.NextHeader, k6.NextHeader = 6, 17
	n4 := &nat.NatKey4{TupleKey4Global: k4.TupleKey4Global}
	n6 := &nat.NatKey6{TupleKey6Global: k6.TupleKey6Global}
	for _, tc := range []struct {
		ct   CtKey
		nk   nat.NatKey
		nv   nat.NatEntry
		size int
	}{{&k4, n4, &nat.NatEntry4{}, 20}, {&k6, n6, &nat.NatEntry6{}, 44}} {
		require.Equal(t, tc.size, binary.Size(tc.ct))
		require.Equal(t, tc.size, binary.Size(tc.nk))
		require.Equal(t, tc.ct, tc.ct.ToNetwork().ToHost())
		require.Equal(t, tc.nk, tc.nk.ToNetwork().ToHost())
		require.Contains(t, tc.ct.String(), "vni=151 ")
		require.Equal(t, tc.ct.String(), tc.nk.String())
		var sb strings.Builder
		require.True(t, tc.ct.Dump(&sb, false))
		require.Contains(t, sb.String(), "vni=151 ")
		sb.Reset()
		require.True(t, tc.nk.Dump(&sb, false))
		require.Contains(t, sb.String(), "vni=151 ")
		require.Equal(t, tc.ct.GetTupleKey(), dsrCTKeyFromEgressNatKey(tc.nk))
		require.Equal(t, tc.ct.GetTupleKey(), egressCTKeyFromEgressNatKey(tc.nk))
		require.Equal(t, tc.ct.GetTupleKey(), egressCTKeyFromIngressNatKeyAndVal(tc.nk, tc.nv))
	}
}

func TestVNIScrub(t *testing.T) {
	ip := netip.MustParseAddr("10.99.0.11")
	f := GCFilter{MatchVNI: 1, MatchIPs: map[netip.Addr]struct{}{ip: {}}}
	for _, vni := range []uint32{0, 1, 151} {
		got := f.doFiltering(vni, ip, netip.Addr{}, 0, 0, 6, tuple.TUPLE_F_OUT, &CtEntry{})
		require.Equal(t, vni == 1, got == deleteEntry)
	}
}
