// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bandwidth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/linux/bandwidth/classtree"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/bwmap"
)

const classMapName = "cilium_qos_ifb"
const classOwner = "cilium:chained-qos:"

type classKey struct{ EP, Veth uint32 }
type classLinks struct{ Out, In uint32 }

// The lock keeps the sweep from collecting what an update has staged but not
// yet published in the map.
type classState struct {
	lock.Mutex
	redirects *ebpf.Map
}

func (m *manager) initClasses() error {
	cfg := m.params.Config
	if !cfg.EnableChainedQoSNorthSouth {
		return nil
	}
	if !m.enabled || !m.egressViaIfb() || !m.params.DaemonConfig.EnableHostLegacyRouting {
		return errors.New("chained class QoS requires bandwidth manager, generic-veth and legacy host routing")
	}
	path := bpf.MapPath(m.params.Log, classMapName)
	redirects, err := ebpf.NewMapWithOptions(&ebpf.MapSpec{Name: classMapName, Type: ebpf.Hash, KeySize: 8, ValueSize: 8, MaxEntries: bwmap.MapSize, Pinning: ebpf.PinByName}, ebpf.MapOptions{PinPath: filepath.Dir(path)})
	if err != nil {
		return err
	}
	m.classes = &classState{redirects: redirects}
	return nil
}

func classAlias(k classKey) string { return fmt.Sprintf("%s%d:%d", classOwner, k.EP, k.Veth) }

// Stage on a new IFB. Its ifindex is only published once the classes of
// both directions have been created. The endpoint program selects the class.
func (s *classState) stageEgress(k classKey, dev netlink.Link, limits *classtree.Limits) (uint32, error) {
	if limits == nil {
		return 0, nil
	}
	link := &netlink.Ifb{LinkAttrs: netlink.LinkAttrs{Name: "cqos" + rand.Text()[:10], Alias: classAlias(k), MTU: dev.Attrs().MTU, TxQLen: 1000}}
	if err := netlink.LinkAdd(link); err != nil {
		return 0, fmt.Errorf("create class IFB: %w", err)
	}
	clean := true
	defer func() {
		if clean {
			_ = netlink.LinkDel(link)
		}
	}()
	// Set the ownership marker on the created device: IFB creation does not
	// reliably preserve IFLA_IFALIAS on all supported kernels.
	if err := netlink.LinkSetAlias(link, classAlias(k)); err != nil {
		return 0, err
	}
	if _, err := classtree.Install(link, *limits); err != nil {
		return 0, err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return 0, err
	}
	clean = false
	return uint32(link.Index), nil
}

func (s *classState) removeLink(k classKey, index uint32) error {
	if index == 0 {
		return nil
	}
	dev, err := netlink.LinkByIndex(int(index))
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return nil
	}
	if err != nil {
		return err
	}
	if dev.Type() == "ifb" && dev.Attrs().Alias == classAlias(k) {
		return netlink.LinkDel(dev)
	}
	return nil
}

// Sweep only after restored endpoints have regenerated: an old program may
// still use this pin while the feature is being disabled. Also collect staging
// links left by a crash between creation and publishing the map entry.
func (m *manager) sweepClasses() error {
	s := m.classes
	if s == nil {
		pin, err := ebpf.LoadPinnedMap(bpf.MapPath(m.params.Log, classMapName), nil)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer pin.Close()
		s = &classState{redirects: pin}
	}
	s.Lock()
	defer s.Unlock()
	if err := s.sweepLocked(m.classes != nil); err != nil {
		return err
	}
	if m.classes == nil {
		return s.redirects.Unpin()
	}
	return nil
}

func (s *classState) sweepLocked(enabled bool) error {
	activeBands := map[uint32]uint32{}
	var k classKey
	var v classLinks
	var stale []classKey
	used := map[uint32]bool{}
	it := s.redirects.Iterate()
	for it.Next(&k, &v) {
		if enabled {
			// An invalid update on restart retains the old valid tree.
			_, err := netlink.LinkByIndex(int(k.Veth))
			if err == nil {
				activeBands[k.Veth] = v.In
				used[v.Out] = true
				continue
			}
			if !errors.As(err, &netlink.LinkNotFoundError{}) {
				return err
			}
		}
		stale = append(stale, k)
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, key := range stale {
		if err := s.forget(key, true); err != nil {
			return err
		}
	}
	links, err := safenetlink.LinkList()
	if err != nil {
		return err
	}
	for _, link := range links {
		a := link.Attrs()
		if link.Type() == "veth" {
			if err := recoverClassRoot(link, activeBands[uint32(a.Index)]); err != nil {
				return err
			}
		}
		if link.Type() == "ifb" && strings.HasPrefix(a.Name, "cqos") && strings.HasPrefix(a.Alias, classOwner) && !used[uint32(a.Index)] {
			if err := netlink.LinkDel(link); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *manager) UpdateClassBandwidth(ep uint16, name string, annotations map[string]string) error {
	s := m.classes
	if s == nil {
		return nil
	}
	p, err := classtree.ParsePolicy(annotations)
	if err != nil {
		return err
	}
	if p.Ingress == nil && p.Egress == nil {
		return m.deleteClassBandwidth(ep, name, annotations[IngressBandwidth] != "")
	}
	dev, err := safenetlink.LinkByName(name)
	if err != nil {
		return err
	}
	if dev.Type() != "veth" {
		return fmt.Errorf("%s is not a veth", name)
	}
	k := classKey{uint32(ep), uint32(dev.Attrs().Index)}
	s.Lock()
	defer s.Unlock()
	var old classLinks
	if err := s.redirects.Lookup(k, &old); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	// Queues that already match are left alone, each direction on its own,
	// so that an unchanged annotation, a restart of the agent or a change
	// of the other direction drops nothing.
	keepOut, err := s.egressIntact(k, old.Out, p.Egress)
	if err != nil {
		return err
	}
	keepIn, err := s.ingressIntact(dev, old.In, p.Ingress)
	if err != nil || (keepOut && keepIn) {
		return err
	}
	keepFQ := annotations[IngressBandwidth] != ""
	out, in := old.Out, old.In
	// Take back what this update staged; what is kept is still in use.
	unstage := func() (err error) {
		if !keepOut {
			err = s.removeLink(k, out)
		}
		if !keepIn {
			err = errors.Join(err, retireIngress(k, in, old.In, keepFQ))
		}
		return err
	}
	if !keepOut {
		if out, err = s.stageEgress(k, dev, p.Egress); err != nil {
			return err
		}
	}
	if !keepIn {
		// stageIngress cleans up after itself.
		if in, err = s.stageIngress(dev, p.Ingress, old.In); err != nil {
			keepIn = true
			return errors.Join(err, unstage())
		}
	}
	if err := s.redirects.Put(k, classLinks{out, in}); err != nil {
		return errors.Join(err, unstage())
	}
	// shortcut: no retry, what a failed removal leaves behind is collected
	// by the sweep after the next restart of the agent.
	if !keepOut {
		err = s.removeLink(k, old.Out)
	}
	if !keepIn {
		err = errors.Join(err, retireIngress(k, old.In, in, keepFQ))
	}
	return err
}

func (s *classState) forget(k classKey, keepFQ bool) error {
	var old classLinks
	if err := s.redirects.Lookup(k, &old); errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := s.redirects.Delete(k); err != nil {
		return err
	}
	return errors.Join(s.removeLink(k, old.Out), retireIngress(k, old.In, 0, keepFQ))
}
func (m *manager) DeleteClassBandwidth(ep uint16, name string) error {
	return m.deleteClassBandwidth(ep, name, false)
}

func (m *manager) deleteClassBandwidth(ep uint16, name string, keepFQ bool) error {
	s := m.classes
	if s == nil {
		return nil
	}
	dev, err := safenetlink.LinkByName(name)
	if err != nil && !errors.As(err, &netlink.LinkNotFoundError{}) {
		return err
	}
	s.Lock()
	defer s.Unlock()
	if err == nil {
		return s.forget(classKey{uint32(ep), uint32(dev.Attrs().Index)}, keepFQ)
	}
	// The primary CNI may already have removed the host veth on DEL, and
	// its ifindex with it: find the endpoint's entry by its ID.
	var k classKey
	var v classLinks
	var gone []classKey
	it := s.redirects.Iterate()
	for it.Next(&k, &v) {
		if k.EP == uint32(ep) {
			gone = append(gone, k)
		}
	}
	errs := []error{it.Err()}
	for _, k := range gone {
		errs = append(errs, s.forget(k, keepFQ))
	}
	return errors.Join(errs...)
}
