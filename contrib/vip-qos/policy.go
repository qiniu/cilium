// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
const owner = "cilium:vip-ingress:v3"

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

// A listener identifies packets before DNAT. It does NOT own a rate.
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

// Stable across updates; do not inherit an invalid old policy on name reuse.
func serviceID(s *corev1.Service) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(s.Namespace+"/"+s.Name+"/"+string(s.UID))))
}

type rates map[string]uint64 // one local byte bucket per Service, never per frontend
type policy struct {
	rates   rates
	targets map[listener][]string
}

func (c config) plan(services []*corev1.Service, installed rates) (policy, []error) {
	p := policy{rates: rates{}, targets: map[listener][]string{}}
	var warnings []error
	for _, svc := range services {
		raw, ok := svc.Annotations[annotation]
		if !ok || svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
			continue
		}
		id := serviceID(svc)
		bytes, err := parseRate(raw)
		if err == nil && bytes < uint64(len(c.nodes)) {
			err = fmt.Errorf("rate too low to allocate one byte/s per ingress node")
		}
		local := c.share(bytes)
		if err != nil {
			warnings = append(warnings, fmt.Errorf("%s/%s: %w", svc.Namespace, svc.Name, err))
			last, found := installed[id]
			if !found {
				continue
			}
			local = last
			if !slices.Contains(c.nodes, c.node) {
				local = 0
			}
		}
		for _, front := range svc.Status.LoadBalancer.Ingress {
			ip, e := netip.ParseAddr(front.IP)
			if e != nil || !ip.Is4() || (front.IPMode != nil && *front.IPMode != corev1.LoadBalancerIPModeVIP) {
				warnings = append(warnings, fmt.Errorf("%s/%s: unsupported frontend %q %q: requires a pre-DNAT IPv4 VIP", svc.Namespace, svc.Name, front.IP, front.Hostname))
				continue
			}
			for _, port := range svc.Spec.Ports {
				proto := port.Protocol
				if proto == "" {
					proto = corev1.ProtocolTCP
				}
				if !validProtocol(proto) || port.Port < 1 || port.Port > 65535 {
					warnings = append(warnings, fmt.Errorf("%s/%s: invalid Service listener %s/%d", svc.Namespace, svc.Name, proto, port.Port))
					continue
				}
				k := listener{ip, proto, uint16(port.Port)}
				p.rates[id] = local
				if !slices.Contains(p.targets[k], id) {
					p.targets[k] = append(p.targets[k], id)
				}
			}
		}
	}
	for _, ids := range p.targets {
		slices.Sort(ids)
	}
	return p, warnings
}
func chainName(id string, rate uint64) string { return fmt.Sprintf("s_%s_%d", id, rate) }
func parseChain(s string) (string, uint64, error) {
	parts := strings.Split(s, "_")
	if len(parts) == 3 && parts[0] == "s" && len(parts[1]) == 2*sha256.Size {
		raw, e := hex.DecodeString(parts[1])
		n, err := strconv.ParseUint(parts[2], 10, 64)
		if e == nil && err == nil && chainName(hex.EncodeToString(raw), n) == s {
			return parts[1], n, nil
		}
	}
	return "", 0, fmt.Errorf("unexpected chain %q in reserved table", s)
}
