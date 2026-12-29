// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"errors"
	"fmt"
	"reflect"
	"sync"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/bpf"

	"github.com/cilium/cilium/pkg/nativevpc"
)

// vniCTRegistry owns one outer map per enabled CT class. An outer entry
// holds the kernel reference to its inner map; no per-inner pin is needed.
// The endpoint lifecycle owner must call remove only after the last user detaches.
type vniCTRegistry struct {
	mu      sync.Mutex
	classes []vniCTClass
	refs    map[uint32]uint32
	owners  map[uint64]uint32
}
type vniCTClass struct {
	outer *ebpf.Map
	inner *ebpf.MapSpec
	typ   mapType
}

// The caller owns pinDir. Using PinByName reopens compatible outer maps on restore.
func openVNICTRegistry(pinDir string, ipv4, ipv6 bool, maxVNIs, tcpBudget, anyBudget uint32) (*vniCTRegistry, error) {
	if pinDir == "" || (!ipv4 && !ipv6) || maxVNIs == 0 || tcpBudget < maxVNIs || anyBudget < maxVNIs {
		return nil, fmt.Errorf("invalid VNI CT registry: families=%t/%t slots=%d TCP/ANY budgets=%d/%d", ipv4, ipv6, maxVNIs, tcpBudget, anyBudget)
	}
	r := &vniCTRegistry{refs: map[uint32]uint32{}, owners: map[uint64]uint32{}}
	for t := mapType(0); t < mapTypeMax; t++ {
		if t.isIPv4() && !ipv4 || t.isIPv6() && !ipv6 {
			continue
		}
		budget := anyBudget
		if t.isTCP() {
			budget = tcpBudget
		}
		inner := &ebpf.MapSpec{Type: ebpf.LRUHash, KeySize: uint32(reflect.TypeOf(t.key()).Elem().Size()), ValueSize: uint32(SizeofCtEntry), MaxEntries: budget}
		name := "cilium_vct_" + t.name()
		outer, err := ebpf.NewMapWithOptions(&ebpf.MapSpec{Name: name, Type: ebpf.HashOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: maxVNIs, InnerMap: inner, Pinning: ebpf.PinByName}, ebpf.MapOptions{PinPath: pinDir})
		if err != nil {
			r.close()
			return nil, fmt.Errorf("open VNI CT %s: %w", t.name(), err)
		}
		r.classes = append(r.classes, vniCTClass{outer: outer, inner: inner, typ: t})
	}
	return r, nil
}
func (r *vniCTRegistry) close() {
	for _, c := range r.classes {
		c.outer.Close()
	}
}
func (r *vniCTRegistry) acquire(endpoint uint64, v uint32) error {
	if v == 0 || uint64(v) > nativevpc.MaxVNI {
		return fmt.Errorf("invalid CT VNI %d", v)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.owners[endpoint]; ok && old == v {
		return nil
	}
	if err := r.ensureLocked(v); err != nil {
		return err
	}
	if old, ok := r.owners[endpoint]; ok {
		r.refs[old]--
		if r.refs[old] == 0 {
			delete(r.refs, old)
			_ = r.removeLocked(old)
		}
	}
	r.owners[endpoint] = v
	r.refs[v]++
	return nil
}

func (r *vniCTRegistry) release(endpoint uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.owners[endpoint]
	if !ok {
		return nil
	}
	delete(r.owners, endpoint)
	r.refs[v]--
	if r.refs[v] == 0 {
		delete(r.refs, v)
		return r.removeLocked(v)
	}
	return nil
}

func (r *vniCTRegistry) replacement(v uint32, tcp, ipv6 bool) (*Map, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := mapTypeIPv4AnyGlobal
	if ipv6 {
		want = mapTypeIPv6AnyGlobal
	}
	if tcp {
		if ipv6 {
			want = mapTypeIPv6TCPGlobal
		} else {
			want = mapTypeIPv4TCPGlobal
		}
	}
	for _, c := range r.classes {
		if c.typ != want {
			continue
		}
		var id ebpf.MapID
		if err := c.outer.Lookup(v, &id); err != nil {
			return nil, fmt.Errorf("VNI %d CT map is not provisioned: %w", v, err)
		}
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			return nil, err
		}
		bm, err := bpf.NewMapFromFD(m.FD(), fmt.Sprintf("cilium_vct_%s", want.name()))
		m.Close()
		if err != nil {
			return nil, err
		}
		return &Map{Map: *bm}, nil
	}
	return nil, fmt.Errorf("VNI CT map not configured")
}

func (r *vniCTRegistry) ensure(v uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ensureLocked(v)
}

func (r *vniCTRegistry) ensureLocked(v uint32) (err error) {
	if v == 0 || uint64(v) > nativevpc.MaxVNI {
		return fmt.Errorf("invalid CT VNI %d", v)
	}
	var added []*ebpf.Map
	defer func() {
		if err != nil {
			for _, m := range added {
				err = errors.Join(err, m.Delete(v))
			}
		}
	}()
	for _, c := range r.classes {
		var id ebpf.MapID
		err = c.outer.Lookup(v, &id)
		if err == nil {
			continue
		}
		if !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		m, e := ebpf.NewMap(c.inner)
		if e != nil {
			return fmt.Errorf("create CT VNI %d: %w", v, e)
		}
		e = c.outer.Update(v, m, ebpf.UpdateNoExist)
		m.Close()
		if e != nil {
			return fmt.Errorf("register CT VNI %d (limit %d VNIs): %w", v, c.outer.MaxEntries(), e)
		}
		added = append(added, c.outer)
	}
	return nil
}
func (r *vniCTRegistry) remove(v uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.removeLocked(v)
}

func (r *vniCTRegistry) removeLocked(v uint32) (err error) {
	var removeErr error
	for _, c := range r.classes {
		if e := c.outer.Delete(v); e != nil && !errors.Is(e, ebpf.ErrKeyNotExist) {
			removeErr = errors.Join(removeErr, e)
		}
	}
	return removeErr
}
