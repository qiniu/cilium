// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bandwidth

import (
	"errors"
	"net"

	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/datapath/linux/bandwidth/classtree"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
)

// A crash can leave the reserved root even before the first map Put, or an
// inactive tree after Put. Without a selector use the legacy FQ: an endpoint
// may still have a direction total in the independently reconciled EDT map.
func recoverClassRoot(dev netlink.Link, active uint32) error {
	q, err := rootQdisc(dev)
	if err != nil || !isClassRoot(q) {
		return err
	}
	if active == 0 {
		return ensureFq(dev, ingressFq)
	}
	if err := ensureDefaultBand(dev); err != nil {
		return err
	}
	inactive := ingressRoot | 2
	if active == inactive {
		inactive = ingressRoot | 4
	}
	return retireIngress(classKey{Veth: uint32(dev.Attrs().Index)}, inactive, active, false)
}

// egressIntact and ingressIntact report whether what the endpoint's entry
// names in the kernel for a direction is what the policy asks for, which may
// be nothing. Only the endpoint's own links are inspected; orphans are
// collected once, by the sweep after restore.
func (s *classState) egressIntact(k classKey, index uint32, l *classtree.Limits) (bool, error) {
	if index == 0 || l == nil {
		return index == 0 && l == nil, nil
	}
	out, err := netlink.LinkByIndex(int(index))
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if out.Type() != "ifb" || out.Attrs().Alias != classAlias(k) || out.Attrs().Flags&net.FlagUp == 0 {
		return false, nil
	}
	return hasTree(out, netlink.HANDLE_ROOT, classtree.ClassID(0), *l)
}

func (s *classState) ingressIntact(dev netlink.Link, first uint32, l *classtree.Limits) (bool, error) {
	if first == 0 || l == nil {
		return first == 0 && l == nil, nil
	}
	q, err := rootQdisc(dev)
	if err != nil || !isClassRoot(q) {
		return false, err
	}
	if err = ensureDefaultBand(dev); err != nil {
		return false, err
	}
	for i, rate := range []uint64{l.Default, l.NorthSouth} {
		band := first + uint32(i)
		if ok, err := hasTree(dev, band, uint32(ingressMajor(band))<<16, classtree.Limits{Default: rate}); err != nil || !ok {
			return ok, err
		}
	}
	return true, nil
}

// hasTree reports whether the scheduler under parent is the one Install
// builds for the limits, or that there is none when there are no limits.
func hasTree(dev netlink.Link, parent, root uint32, l classtree.Limits) (bool, error) {
	qs, err := safenetlink.QdiscList(dev)
	if err != nil {
		return false, err
	}
	htb, present := false, false
	leaves := map[uint32]bool{}
	for _, q := range qs {
		a := q.Attrs()
		present = present || (a.Parent == parent && q.Type() == "htb")
		if h, ok := q.(*netlink.Htb); ok && a.Parent == parent && a.Handle == root {
			htb = h.DirectQlen != nil && ((l.Default != 0 && h.Defcls == classtree.DefaultClass && *h.DirectQlen == 0) || (l.Default == 0 && h.Defcls == 0 && *h.DirectQlen > 0))
		}
		if q.Type() == "fq_codel" {
			leaves[a.Parent] = true
		}
	}
	if l == (classtree.Limits{}) {
		return !present, nil
	}
	if !htb {
		return false, nil
	}
	classes, err := safenetlink.ClassList(dev, root)
	if err != nil {
		return false, err
	}
	htbClasses := map[uint32]*netlink.HtbClass{}
	for _, class := range classes {
		if h, ok := class.(*netlink.HtbClass); ok {
			htbClasses[h.Handle] = h
		}
	}
	for minor, rate := range map[uint16]uint64{classtree.DefaultClass: l.Default, classtree.NorthSouth: l.NorthSouth} {
		id := root | uint32(minor)
		h := htbClasses[id]
		if rate == 0 {
			if h != nil {
				return false, nil
			}
			continue
		}
		// These independent classes are installed with rate == ceil. A
		// lower rate can throttle a class even when its ceiling is intact.
		if h == nil || h.Rate != rate/8 || h.Ceil != rate/8 || !leaves[id] {
			return false, nil
		}
	}
	return true, nil
}
