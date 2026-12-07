// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package classtree builds the opt-in scheduler for one direction of one
// chained endpoint. It does not identify traffic or attach itself to links.
package classtree

import (
	"errors"
	"fmt"
	"math"

	"github.com/vishvananda/netlink"
)

// Limits (bits/s) are independent. Default is shared by all traffic that
// is not north-south: peers inside the cluster and unknown ones.
type Limits struct{ Default, NorthSouth uint64 }

// The endpoint program has these as QOS_EGRESS_CLASS and
// QOS_EGRESS_NORTH_SOUTH in bpf/bpf_lxc.c. skb->priority keeps the class
// past the IFB, and the qdiscs of the node's devices pick a band by its low
// four bits: those stay zero, which is the band of unmarked traffic.
const (
	major        = 0xc1
	DefaultClass = 0x10
	NorthSouth   = 0x20
)

// ClassID is the handle of a class of the tree Install puts on a staging
// device. The endpoint program selects it with skb->priority. Never pass a
// Pod-supplied skb->priority through to HTB: it selects a class too, and
// the special major:0 priority goes to the unshaped direct queue.
func ClassID(minor uint16) uint32 { return netlink.MakeHandle(major, minor) }

type class struct {
	minor uint16
	rate  uint64
}

func plan(l Limits) ([]class, error) {
	if l == (Limits{}) {
		return nil, errors.New("no limit")
	}
	for _, v := range []uint64{l.Default, l.NorthSouth} {
		// netlink's HTB rate table and burst calculations use whole bytes
		// and 32-bit timing fields. Reject unsupported values, never wrap.
		if v != 0 && (v < 8000 || v > math.MaxUint32*8 || v%8 != 0) {
			return nil, fmt.Errorf("unsupported HTB rate %d bits/s", v)
		}
	}
	var classes []class
	if l.Default != 0 {
		classes = append(classes, class{DefaultClass, l.Default})
	}
	if l.NorthSouth != 0 {
		classes = append(classes, class{NorthSouth, l.NorthSouth})
	}
	return classes, nil
}

// Tree is an installed scheduler, kept only to roll the installation back.
type Tree struct {
	root *netlink.Htb
	mtu  uint32
}

func (t *Tree) kernelClass(c class) *netlink.HtbClass {
	attrs := netlink.ClassAttrs{LinkIndex: t.root.LinkIndex, Parent: t.root.Handle, Handle: t.root.Handle | uint32(c.minor)}
	return netlink.NewHtbClass(attrs, netlink.HtbClassAttrs{Rate: c.rate, Ceil: c.rate, Quantum: t.mtu})
}

// Remove must only be called while no traffic is directed to the tree.
func (t *Tree) Remove() error { return netlink.QdiscDel(t.root) }

// Install builds a fresh tree. Only use this on a staging device, before
// redirecting any packets to it. Do not remove or replace a working shaper
// to prepare this tree. QdiscAdd is exclusive; an operator-owned root or a
// second installation is never overwritten. On failure roll back only the
// root we just created (and thus its children).
func Install(link netlink.Link, limits Limits) (*Tree, error) {
	return InstallAt(link, limits, netlink.HANDLE_ROOT, major)
}

// InstallAt stages a tree under a selected band on the endpoint veth, where a
// band holds one class of traffic and its tree only the default class.
func InstallAt(link netlink.Link, limits Limits, parentHandle uint32, treeMajor uint16) (tree *Tree, err error) {
	classes, err := plan(limits)
	if err != nil {
		return nil, err
	}
	idx := link.Attrs().Index
	q := netlink.NewHtb(netlink.QdiscAttrs{LinkIndex: idx, Parent: parentHandle, Handle: netlink.MakeHandle(treeMajor, 0)})
	if limits.Default != 0 {
		q.Defcls = DefaultClass
		// Internal and unclassified share one default; no direct bypass.
		zero := uint32(0)
		q.DirectQlen = &zero
	} else {
		// Unmatched packets have no cap in this mode. Do not inherit
		// txqueuelen: on a zero-queue IFB this would drop every one.
		capacity := uint32(1024)
		q.DirectQlen = &capacity
	}
	if err = netlink.QdiscAdd(q); err != nil {
		return nil, fmt.Errorf("add class scheduler: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, netlink.QdiscDel(q))
		}
	}()
	t := &Tree{root: q, mtu: uint32(link.Attrs().MTU)}
	for _, c := range classes {
		cl := t.kernelClass(c)
		if err = netlink.ClassAdd(cl); err != nil {
			return nil, fmt.Errorf("add HTB class %x: %w", c.minor, err)
		}
		fq := netlink.NewFqCodel(netlink.QdiscAttrs{LinkIndex: idx, Parent: cl.Handle})
		fq.Limit = 1024
		if err = netlink.QdiscAdd(fq); err != nil {
			return nil, fmt.Errorf("add queue to class %x: %w", c.minor, err)
		}
	}
	return t, nil
}
