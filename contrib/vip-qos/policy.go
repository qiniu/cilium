// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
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
const owner = "cilium:vip-ingress:v1"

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

type rates map[netip.Addr]uint64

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
		rate, err := parseRate(s)
		if err == nil && rate < uint64(len(c.nodes)) {
			err = fmt.Errorf("rate too low to allocate one byte/s per ingress node")
		}
		if err != nil {
			warnings = append(warnings, fmt.Errorf("%s/%s: %w", svc.Namespace, svc.Name, err))
		}
		for _, front := range svc.Status.LoadBalancer.Ingress {
			ip, e := netip.ParseAddr(front.IP)
			if e != nil || !ip.Is4() || (front.IPMode != nil && *front.IPMode != corev1.LoadBalancerIPModeVIP) {
				warnings = append(warnings, fmt.Errorf("%s/%s: unsupported frontend %q %q: requires a pre-DNAT IPv4 VIP", svc.Namespace, svc.Name, front.IP, front.Hostname))
				continue
			}
			local := c.share(rate)
			if err != nil {
				var found bool
				local, found = installed[ip]
				if !found {
					continue
				}
				if !slices.Contains(c.nodes, c.node) {
					local = 0
				}
			}
			if old, found := wanted[ip]; !found || local < old {
				wanted[ip] = local
			}
		}
	}
	return wanted, warnings
}

func chainName(ip netip.Addr, rate uint64) string { return fmt.Sprintf("v_%x_%d", ip.AsSlice(), rate) }
func parseChain(s string) (netip.Addr, uint64, error) {
	parts := strings.Split(s, "_")
	if len(parts) == 3 && parts[0] == "v" {
		raw, e := hex.DecodeString(parts[1])
		ip, ok := netip.AddrFromSlice(raw)
		n, err := strconv.ParseUint(parts[2], 10, 64)
		if e == nil && ok && ip.Is4() && err == nil && chainName(ip, n) == s {
			return ip, n, nil
		}
	}
	return netip.Addr{}, 0, fmt.Errorf("unexpected chain %q in reserved table", s)
}
