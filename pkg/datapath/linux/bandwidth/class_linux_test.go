// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bandwidth

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/datapath/linux/bandwidth/classtree"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
)

func TestPrivilegedChainedClassLifecycle(t *testing.T) {
	testutils.PrivilegedTest(t)
	ns := netns.NewNetNS(t)
	require.NoError(t, ns.Do(func() error {
		dev := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "pod", MTU: 1500}, PeerName: "peer"}
		require.NoError(t, netlink.LinkAdd(dev))
		table, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 8, ValueSize: 8, MaxEntries: 8})
		require.NoError(t, err)
		defer table.Close()
		s := &classState{redirects: table}
		m := &manager{classes: s}
		k := classKey{123, uint32(dev.Index)}
		const out, in = classtree.NorthSouthEgressBandwidth, classtree.NorthSouthIngressBandwidth
		a := map[string]string{out: "10M", in: "15M", EgressBandwidth: "20M", IngressBandwidth: "30M"}
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		var first, got classLinks
		require.NoError(t, table.Lookup(k, &first))
		require.NotZero(t, first.In)
		created, err := netlink.LinkByIndex(int(first.Out))
		require.NoError(t, err)
		require.Equal(t, classAlias(k), created.Attrs().Alias)
		require.NotEqual(t, first.In, first.Out)
		// Change rate only: ceil and every leaf still match. An
		// unchanged annotation must repair the affected class in either tree.
		for _, ingress := range []bool{false, true} {
			locate := func(links classLinks) (netlink.Link, uint32, uint32, uint64) {
				if ingress {
					root := uint32(ingressMajor(links.In)) << 16
					return dev, root, root | classtree.DefaultClass, 30_000_000
				}
				link, err := netlink.LinkByIndex(int(links.Out))
				require.NoError(t, err)
				return link, classtree.ClassID(0), classtree.ClassID(classtree.NorthSouth), 10_000_000
			}
			link, root, handle, want := locate(first)
			attrs := netlink.ClassAttrs{LinkIndex: link.Attrs().Index, Parent: root, Handle: handle}
			require.NoError(t, netlink.ClassChange(netlink.NewHtbClass(attrs, netlink.HtbClassAttrs{Rate: 1_000_000, Ceil: want, Quantum: 1500})))
			require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
			require.NoError(t, table.Lookup(k, &got))
			link, root, handle, want = locate(got)
			classes, err := safenetlink.ClassList(link, root)
			require.NoError(t, err)
			var repaired *netlink.HtbClass
			for _, cl := range classes {
				if h, ok := cl.(*netlink.HtbClass); ok && h.Handle == handle {
					repaired = h
					break
				}
			}
			require.NotNil(t, repaired)
			require.Equal(t, want, repaired.Rate*8)
			require.Equal(t, want, repaired.Ceil*8)
			first = got
		}
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		// Unchanged annotations, as after a restart: intact trees stay.
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		require.Equal(t, first, got)
		// A change of one direction leaves the queues of the other alone.
		a[in] = "16M"
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		require.Equal(t, first.Out, got.Out)
		require.NotEqual(t, first.In, got.In)
		first = got
		a[out] = "11M"
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		require.NotEqual(t, first.Out, got.Out)
		require.Equal(t, first.In, got.In)
		ok, err := hasTree(dev, got.In, uint32(ingressMajor(got.In))<<16, classtree.Limits{Default: 30_000_000})
		require.NoError(t, err)
		require.True(t, ok, "the kept band lost its limiter")
		first = got
		a[in], a[out] = "bad", "10M"
		require.Error(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		require.Equal(t, first, got)
		a[in] = "15M"
		// Simulate lost publication, then a deleted IFB with unchanged annotations.
		require.NoError(t, table.Delete(k))
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		require.NotEqual(t, first.Out, got.Out)
		// What the lost entry named is only collected by the sweep.
		require.NoError(t, m.sweepClasses())
		_, err = netlink.LinkByIndex(int(first.Out))
		require.Error(t, err)
		lost, err := netlink.LinkByIndex(int(got.Out))
		require.NoError(t, err)
		require.NoError(t, netlink.LinkDel(lost))
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &first))
		require.NotEqual(t, got.Out, first.Out)
		// Each class of the ingress direction has its own band: the one the
		// endpoint program is given, and the next for north-south.
		ceil := map[uint32]uint64{}
		for band := first.In; band <= first.In+1; band++ {
			classes, err := safenetlink.ClassList(dev, uint32(ingressMajor(band))<<16)
			require.NoError(t, err)
			for _, cl := range classes {
				if h, ok := cl.(*netlink.HtbClass); ok {
					ceil[band-first.In] = h.Ceil * 8
				}
			}
		}
		require.Equal(t, map[uint32]uint64{0: 30_000_000, 1: 15_000_000}, ceil)
		// Dropping the default leaves its band without a limiter.
		delete(a, IngressBandwidth)
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		require.NotEqual(t, first.In, got.In)
		for i, want := range []bool{true, false} {
			band := got.In + uint32(i)
			absent, err := hasTree(dev, band, uint32(ingressMajor(band))<<16, classtree.Limits{})
			require.NoError(t, err)
			require.Equal(t, want, absent)
		}
		a[IngressBandwidth] = "30M"
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &first))
		// Staged-but-unpublished tree and IFB left by a crash.
		orphan, err := s.stageEgress(k, dev, &classtree.Limits{NorthSouth: 2000000})
		require.NoError(t, err)
		_, err = s.stageIngress(dev, &classtree.Limits{NorthSouth: 2000000}, first.In)
		require.NoError(t, err)
		require.NoError(t, m.sweepClasses())
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		_, err = netlink.LinkByIndex(int(orphan))
		require.Error(t, err)
		require.NoError(t, table.Lookup(k, &got))
		require.Equal(t, first, got)
		delete(a, in)
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		require.Zero(t, got.In)
		require.Equal(t, first.Out, got.Out)
		require.NoError(t, m.DeleteClassBandwidth(123, "pod"))
		require.ErrorIs(t, table.Lookup(k, &got), ebpf.ErrKeyNotExist)
		// Interrupted after creating PRIO, before adding FQ or publishing.
		prio := &netlink.Prio{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: dev.Index, Parent: netlink.HANDLE_ROOT, Handle: ingressRoot}, Bands: ingressBands}
		require.NoError(t, netlink.QdiscReplace(prio))
		require.NoError(t, setupIngressFq("pod"))
		qs, err := safenetlink.QdiscList(dev)
		require.NoError(t, err)
		found := false
		for _, q := range qs {
			if q.Attrs().Parent == ingressRoot|1 && isIngressFq(q) {
				found = true
			}
		}
		require.True(t, found)
		require.NoError(t, m.sweepClasses())
		q, err := rootQdisc(dev)
		require.NoError(t, err)
		require.True(t, isIngressFq(q))
		// A class update never takes a root it does not know.
		foreign := netlink.NewFqCodel(netlink.QdiscAttrs{LinkIndex: dev.Index, Parent: netlink.HANDLE_ROOT, Handle: netlink.MakeHandle(0xd0, 0)})
		require.NoError(t, netlink.QdiscReplace(foreign))
		a[in] = "10M"
		a[IngressBandwidth] = "20M"
		// As the endpoint's event does: the aggregate limit goes first.
		m.enabled = true
		m.params = bandwidthManagerParams{Log: hivetest.Logger(t), DaemonConfig: &option.DaemonConfig{CNIChainingMode: "generic-veth"}}
		m.UpdateIngressBandwidthLimit(123, "pod", 2_500_000)
		require.Error(t, m.UpdateClassBandwidth(123, "pod", a))
		q, err = rootQdisc(dev)
		require.NoError(t, err)
		require.Equal(t, foreign.Handle, q.Attrs().Handle)
		require.ErrorIs(t, table.Lookup(k, &got), ebpf.ErrKeyNotExist)
		require.NoError(t, netlink.QdiscDel(foreign))
		// The feature is turned off: everything goes, the aggregate FQ stays.
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		s.Lock()
		require.NoError(t, s.sweepLocked(false))
		s.Unlock()
		require.ErrorIs(t, table.Lookup(k, &first), ebpf.ErrKeyNotExist)
		_, err = netlink.LinkByIndex(int(got.Out))
		require.Error(t, err)
		q, err = rootQdisc(dev)
		require.NoError(t, err)
		require.True(t, isIngressFq(q))
		// The primary CNI removed the veth before the endpoint is deleted.
		require.NoError(t, m.UpdateClassBandwidth(123, "pod", a))
		require.NoError(t, table.Lookup(k, &got))
		require.NoError(t, netlink.LinkDel(dev))
		require.NoError(t, m.DeleteClassBandwidth(123, "pod"))
		require.ErrorIs(t, table.Lookup(k, &got), ebpf.ErrKeyNotExist)
		_, err = netlink.LinkByIndex(int(got.Out))
		require.Error(t, err)
		return nil
	}))
}
