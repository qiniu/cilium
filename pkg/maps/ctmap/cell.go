// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"fmt"
	"slices"

	"github.com/cilium/hive/cell"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/maps/nat"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/nativevpc"
	"github.com/cilium/cilium/pkg/option"
)

// Cell provides the ctmap.Map which contains the connection tracking state.
var Cell = cell.Module(
	"ct-map",
	"eBPF map which manages connection tracking",

	cell.Provide(newCTMaps),
)

func newCTMaps(lifecycle cell.Lifecycle, daemonConfig *option.DaemonConfig, registry *metrics.Registry, natMap4 nat.NatMap4, natMap6 nat.NatMap6) bpf.MapOut[CTMaps] {
	InitMapInfo(natMap4, natMap6)

	ctMaps := &ctMaps{}

	if daemonConfig.IPv4Enabled() {
		ctMaps.v4AnyMap = newMap(MapNameAny4Global, mapTypeIPv4AnyGlobal, registry)
		ctMaps.v4TCPMap = newMap(MapNameTCP4Global, mapTypeIPv4TCPGlobal, registry)
	}

	if daemonConfig.IPv6Enabled() {
		ctMaps.v6AnyMap = newMap(MapNameAny6Global, mapTypeIPv6AnyGlobal, registry)
		ctMaps.v6TCPMap = newMap(MapNameTCP6Global, mapTypeIPv6TCPGlobal, registry)
	}

	lifecycle.Append(cell.Hook{
		OnStart: func(context cell.HookContext) error {
			if err := ctMaps.init(); err != nil {
				return err
			}
			if daemonConfig.EnableNativeVPC {
				var err error
				ctMaps.vni, err = openVNICTRegistry(bpf.TCGlobalsPath(), daemonConfig.IPv4Enabled(), daemonConfig.IPv6Enabled(), 1024, uint32(mapTypeIPv4TCPGlobal.maxEntries()), uint32(mapTypeIPv4AnyGlobal.maxEntries()))
				if err != nil {
					ctMaps.close()
					return err
				}
			}
			return nil
		},
		OnStop: func(context cell.HookContext) error {
			return ctMaps.close()
		},
	})

	return bpf.NewMapOut(CTMaps(ctMaps))
}

// CTMaps provides access to the active connection tracking BPF maps.
type CTMaps interface {
	// ActiveMaps returns a slice of global CT maps that are used, depending
	// on whether IPv4 and/or IPv6 is configured.
	ActiveMaps() []*Map
	EnsureVNI(uint64, uint64) error
	ReleaseVNI(uint64) error
	VNIReplacements(uint64) (map[string]*bpf.Map, error)
}

func (r *ctMaps) ReleaseVNI(endpoint uint64) error {
	if r.vni == nil {
		return nil
	}
	return r.vni.release(endpoint)
}

func (r *ctMaps) VNIReplacements(v uint64) (map[string]*bpf.Map, error) {
	if r.vni == nil || v == 0 {
		return nil, nil
	}
	out := map[string]*bpf.Map{}
	for _, key := range []struct {
		name      string
		tcp, ipv6 bool
	}{
		{MapNameTCP4Global, true, false}, {MapNameAny4Global, false, false},
		{MapNameTCP6Global, true, true}, {MapNameAny6Global, false, true},
	} {
		if (key.ipv6 && r.v6TCPMap == nil) || (!key.ipv6 && r.v4TCPMap == nil) {
			continue
		}
		m, err := r.vni.replacement(uint32(v), key.tcp, key.ipv6)
		if err != nil {
			return nil, err
		}
		out[key.name] = &m.Map
	}
	return out, nil
}

func (r *ctMaps) EnsureVNI(endpoint, v uint64) error {
	if v == 0 {
		return nil
	}
	if r.vni == nil || v > nativevpc.MaxVNI {
		return fmt.Errorf("cannot provision CT for VNI %d", v)
	}
	return r.vni.acquire(endpoint, uint32(v))
}

type ctMaps struct {
	vni      *vniCTRegistry
	v4AnyMap *Map
	v4TCPMap *Map
	v6AnyMap *Map
	v6TCPMap *Map
}

var _ CTMaps = (*ctMaps)(nil)

func (r *ctMaps) ActiveMaps() []*Map {
	return slices.DeleteFunc([]*Map{r.v4TCPMap, r.v4AnyMap, r.v6TCPMap, r.v6AnyMap}, func(m *Map) bool { return m == nil })
}

func (r *ctMaps) init() error {
	for _, m := range r.ActiveMaps() {
		if err := m.OpenOrCreate(); err != nil {
			return fmt.Errorf("failed to open and create %s map: %w", m.Name(), err)
		}
	}

	return nil
}

func (r *ctMaps) close() error {
	if r.vni != nil {
		r.vni.close()
	}
	for _, m := range r.ActiveMaps() {
		if err := m.Close(); err != nil {
			return fmt.Errorf("failed to close %s map: %w", m.Name(), err)
		}
	}

	return nil
}
