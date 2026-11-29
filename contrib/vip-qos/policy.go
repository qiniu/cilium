// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/validation"
)

const annotation = "qos.cilium.io/vip-ingress-bandwidth"
const table = "cilium_vip_qos"
const legacyOwner = "cilium:vip-ingress:v1"
const owner = "cilium:vip-ingress:v2"

type config struct {
	node                     string
	nodes, devices, prefixes []string
}

var deviceName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`)

func parseConfig(node, nodes, devices, prefixes string) (config, error) {
	c := config{node: node, nodes: nil, devices: nil, prefixes: nil}
	if len(validation.IsDNS1123Subdomain(node)) != 0 {
		return c, fmt.Errorf("invalid local node %q", node)
	}
	for s := range strings.SplitSeq(nodes, ",") {
		s = strings.TrimSpace(s)
		if len(validation.IsDNS1123Subdomain(s)) != 0 || slices.Contains(c.nodes, s) {
			return c, fmt.Errorf("invalid or duplicate ingress node %q", s)
		}
		c.nodes = append(c.nodes, s)
	}
	for s := range strings.SplitSeq(devices, ",") {
		s = strings.TrimSpace(s)
		if !deviceName.MatchString(s) || slices.Contains(c.devices, s) {
			return c, fmt.Errorf("invalid or duplicate ingress device %q", s)
		}
		c.devices = append(c.devices, s)
	}
	for s := range strings.SplitSeq(prefixes, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return c, fmt.Errorf("invalid IPv4 source prefix %q", s)
		}
		for _, prior := range c.prefixes {
			if p.Overlaps(netip.MustParsePrefix(prior)) {
				return c, fmt.Errorf("overlapping external prefixes %q", s)
			}
		}
		c.prefixes = append(c.prefixes, p.String())
	}
	return c, nil
}

// A fixed share, not one full bucket per ingress. Never use backend counts
// or local EndpointSlices; they need not agree across ingress nodes.
func (c config) share(bytes uint64) uint64 {
	if !slices.Contains(c.nodes, c.node) {
		return 0
	}
	return bytes / uint64(len(c.nodes))
}
func parseRate(s string) (uint64, error) {
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return 0, err
	}
	if q.CmpInt64(8_000) < 0 || q.CmpInt64(100_000_000_000) > 0 {
		return 0, fmt.Errorf("expected 8 Kbit/s through 100 Gbit/s")
	}
	bits := q.Value()
	if q.CmpInt64(bits) != 0 || bits%8 != 0 {
		return 0, fmt.Errorf("expected a whole-byte rate")
	}
	return uint64(bits / 8), nil
}

// listener is the frontend tuple as it appears on the wire, before DNAT.
type listener struct {
	ip    netip.Addr
	proto corev1.Protocol
	port  uint16
}

func validProtocol(proto corev1.Protocol) bool {
	return proto == corev1.ProtocolTCP || proto == corev1.ProtocolUDP || proto == corev1.ProtocolSCTP
}
func (l listener) String() string {
	return fmt.Sprintf("%s . %s . %d", l.ip, strings.ToLower(string(l.proto)), l.port)
}

type rates map[listener]uint64

func portKey(proto corev1.Protocol, port int32) string {
	return strings.ToLower(string(proto)) + "/" + strconv.Itoa(int(port))
}

// A scalar is shorthand for a separate bucket on every declared port. An
// object explicitly selects ports; omitted ports do not acquire a bucket.
func portRates(value string, ports []corev1.ServicePort, nodes int) (map[string]uint64, error) {
	known := map[string]bool{}
	for _, p := range ports {
		proto := p.Protocol
		if proto == "" {
			proto = corev1.ProtocolTCP
		}
		known[portKey(proto, p.Port)] = true
	}
	out := map[string]uint64{}
	put := func(key, raw string) error {
		if !known[key] {
			return fmt.Errorf("unknown Service port %q", key)
		}
		if _, dup := out[key]; dup {
			return fmt.Errorf("duplicate Service port %q", key)
		}
		rate, err := parseRate(raw)
		if err != nil {
			return err
		}
		if rate < uint64(nodes) {
			return fmt.Errorf("rate too low to allocate one byte/s per ingress node")
		}
		out[key] = rate
		return nil
	}
	if !strings.HasPrefix(strings.TrimSpace(value), "{") {
		for key := range known {
			if err := put(key, value); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	d := json.NewDecoder(strings.NewReader(value))
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		key, ok := t.(string)
		if !ok {
			return nil, fmt.Errorf("expected protocol/port string")
		}
		var raw string
		if err = d.Decode(&raw); err != nil {
			return nil, err
		}
		if err = put(key, raw); err != nil {
			return nil, err
		}
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("unexpected trailing port configuration")
	}
	return out, nil
}

// An invalid update retains the installed local rate for just the affected
// published VIP. Do not let one malformed Service block unrelated VIPs.
func (c config) plan(services []*corev1.Service, installed rates) (rates, []error) {
	wanted := rates{}
	var warnings []error
	for _, svc := range services {
		s, ok := svc.Annotations[annotation]
		if !ok || svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
			continue
		}
		limits, err := portRates(s, svc.Spec.Ports, len(c.nodes))
		if err != nil {
			warnings = append(warnings, fmt.Errorf("%s/%s: %w", svc.Namespace, svc.Name, err))
		}
		for _, front := range svc.Status.LoadBalancer.Ingress {
			ip, e := netip.ParseAddr(front.IP)
			if e != nil || !ip.Is4() || (front.IPMode != nil && *front.IPMode != corev1.LoadBalancerIPModeVIP) {
				warnings = append(warnings, fmt.Errorf("%s/%s: unsupported frontend %q %q: requires a pre-DNAT IPv4 VIP", svc.Namespace, svc.Name, front.IP, front.Hostname))
				continue
			}
			for _, p := range svc.Spec.Ports {
				proto := p.Protocol
				if proto == "" {
					proto = corev1.ProtocolTCP
				}
				if !validProtocol(proto) || p.Port < 1 || p.Port > 65535 {
					warnings = append(warnings, fmt.Errorf("%s/%s: invalid Service listener %s/%d", svc.Namespace, svc.Name, proto, p.Port))
					continue
				}
				key := listener{ip, proto, uint16(p.Port)}
				rate, configured := limits[portKey(proto, p.Port)]
				if err == nil && !configured {
					continue
				}
				local := c.share(rate)
				if err != nil {
					var found bool
					local, found = installed[key]
					if !found {
						continue
					}
					if !slices.Contains(c.nodes, c.node) {
						local = 0
					}
				}
				if old, found := wanted[key]; !found || local < old {
					wanted[key] = local
				}
			}
		}
	}
	return wanted, warnings
}

func chainName(key listener, rate uint64) string {
	return fmt.Sprintf("v_%x_%s_%d_%d", key.ip.AsSlice(), strings.ToLower(string(key.proto)), key.port, rate)
}
func parseChain(s string) (listener, uint64, error) {
	parts := strings.Split(s, "_")
	if len(parts) == 5 && parts[0] == "v" {
		raw, e := hex.DecodeString(parts[1])
		ip, ok := netip.AddrFromSlice(raw)
		port, pe := strconv.ParseUint(parts[3], 10, 16)
		n, err := strconv.ParseUint(parts[4], 10, 64)
		key := listener{ip, corev1.Protocol(strings.ToUpper(parts[2])), uint16(port)}
		if e == nil && ok && ip.Is4() && validProtocol(key.proto) && pe == nil && port != 0 && err == nil && chainName(key, n) == s {
			return key, n, nil
		}
	}
	return listener{}, 0, fmt.Errorf("unexpected chain %q in reserved table", s)
}
