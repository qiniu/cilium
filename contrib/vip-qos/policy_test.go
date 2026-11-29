// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"context"
	"net/netip"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
)

func service(rate string, ips ...string) *corev1.Service {
	s := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "lb", Namespace: "test", Annotations: map[string]string{annotation: rate}}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, ClusterIP: "10.96.0.1", Ports: []corev1.ServicePort{{Port: 443, NodePort: 30443}}}}
	for _, ip := range ips {
		s.Status.LoadBalancer.Ingress = append(s.Status.LoadBalancer.Ingress, corev1.LoadBalancerIngress{IP: ip})
	}
	return s
}
func TestPlan(t *testing.T) {
	cfg, err := parseConfig("a", "a,b", "eth0,net1", "192.0.2.0/24")
	require.NoError(t, err)
	v := netip.MustParseAddr("198.51.100.1")
	w := v.Next()
	a := service("10M", v.String(), w.String())
	a.Spec.Ports = append(a.Spec.Ports, corev1.ServicePort{Protocol: corev1.ProtocolTCP, Port: 8443}, corev1.ServicePort{Protocol: corev1.ProtocolSCTP, Port: 9000})
	b := service("6M", v.String())
	b.Name = "b"
	b.Spec.Ports[0].Protocol = corev1.ProtocolUDP
	aid, bid := serviceID(a), serviceID(b)
	plain := service("1M", v.String())
	plain.Annotations = nil
	internal := service("8k", v.String())
	internal.Spec.Type = corev1.ServiceTypeClusterIP
	p, warn := cfg.plan([]*corev1.Service{a, b, plain, internal}, nil)
	require.Empty(t, warn)
	require.Equal(t, rates{aid: 625000, bid: 375000}, p.rates)
	require.Len(t, p.targets, 7)
	for _, ip := range []netip.Addr{v, w} {
		for _, port := range a.Spec.Ports {
			proto := port.Protocol
			if proto == "" {
				proto = corev1.ProtocolTCP
			}
			require.Equal(t, []string{aid}, p.targets[listener{ip, proto, uint16(port.Port)}])
		}
	}
	require.Equal(t, []string{bid}, p.targets[listener{v, b.Spec.Ports[0].Protocol, 443}])
	cfg.node = "other"
	outside, _ := cfg.plan([]*corev1.Service{a}, nil)
	require.Equal(t, rates{aid: 0}, outside.rates)
	cfg.node = "b"
	p2, _ := cfg.plan([]*corev1.Service{a}, nil)
	require.EqualValues(t, 1250000, p2.rates[aid]+p.rates[aid])
	// JSON/per-port overrides are not an API. Preserve the installed Service
	// bucket on invalid updates, but never inherit it on UID/name reuse.
	a.Annotations[annotation] = `{"tcp/443":"4M"}`
	preserved, warn := cfg.plan([]*corev1.Service{a, b}, p.rates)
	require.NotEmpty(t, warn)
	require.Equal(t, p, preserved)
	a.UID = "replacement"
	replaced, _ := cfg.plan([]*corev1.Service{a, b}, p.rates)
	require.Equal(t, rates{bid: 375000}, replaced.rates)
	delete(a.Annotations, annotation)
	deleted, _ := cfg.plan([]*corev1.Service{a}, p.rates)
	require.Empty(t, deleted.rates)
	require.Empty(t, deleted.targets)
	a.Annotations[annotation] = "10M"
	b.Spec.Ports[0].Protocol = corev1.ProtocolTCP
	for _, order := range [][]*corev1.Service{{a, b}, {b, a}} {
		conflict, warn := cfg.plan(order, nil)
		require.Empty(t, warn)
		require.ElementsMatch(t, []string{serviceID(a), bid}, conflict.targets[listener{v, corev1.ProtocolTCP, 443}])
		require.Equal(t, []string{serviceID(a)}, conflict.targets[listener{v, corev1.ProtocolTCP, 8443}])
	}
	proxy := corev1.LoadBalancerIPModeProxy
	unusable := service("10M")
	unusable.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: "lb.example"}, {IP: "2001:db8::1"}, {IP: v.String(), IPMode: &proxy}}
	unsupported, warn := cfg.plan([]*corev1.Service{unusable}, nil)
	require.Empty(t, unsupported.targets)
	require.Len(t, warn, 3)
	for _, bad := range []string{"-1M", "0", "1e25", "10000.25", "8001"} {
		_, err := parseRate(bad)
		require.Error(t, err)
	}
	_, err = parseConfig("a", "a,a", "eth0", "192.0.2.1/32")
	require.Error(t, err)
	_, err = parseConfig("a", "a", "eth0;drop", "192.0.2.1/32")
	require.Error(t, err)
}
func TestPrivilegedVIPTransaction(t *testing.T) {
	testutils.PrivilegedTest(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("requires nft executable")
	}
	ns := netns.NewNetNS(t)
	require.NoError(t, ns.Do(func() error {
		ctx := context.Background()
		n := nft{"nft"}
		cfg, err := parseConfig("a", "a", "eth0", "192.0.2.0/24")
		require.NoError(t, err)
		s := service("10M", "198.51.100.1")
		id := serviceID(s)
		apply := func(batch string) { _, err := n.run(ctx, batch, "-f", "-"); require.NoError(t, err) }
		read := func() inventory { st, err := n.read(ctx); require.NoError(t, err); return st }
		p, _ := cfg.plan([]*corev1.Service{s}, nil)
		old := read()
		require.False(t, old.present)
		other := s.DeepCopy()
		other.Name = "also-claims-443"
		both, _ := cfg.plan([]*corev1.Service{s, other}, nil)
		apply(cfg.batch(old, both))
		require.Equal(t, both.rates, read().rates)
		old = read()
		apply(cfg.batch(old, p))
		old = read()
		require.Equal(t, p.rates, old.rates)
		// Port changes alter dispatch, never allocate or reset another budget.
		s.Spec.Ports = append(s.Spec.Ports, corev1.ServicePort{Port: 8443})
		p, _ = cfg.plan([]*corev1.Service{s}, old.rates)
		batch := cfg.batch(old, p)
		require.NotContains(t, batch, "add chain ip "+table+" "+chainName(id, p.rates[id]))
		require.Contains(t, batch, "tcp . 8443 : jump "+chainName(id, p.rates[id]))
		apply(batch)
		s.Spec.Ports = s.Spec.Ports[1:]
		p, _ = cfg.plan([]*corev1.Service{s}, old.rates)
		batch = cfg.batch(old, p)
		require.NotContains(t, batch, "tcp . 443 :")
		apply(batch)
		s.Annotations[annotation] = "20M"
		p, _ = cfg.plan([]*corev1.Service{s}, old.rates)
		_, err = n.run(ctx, cfg.batch(old, p)+"not_a_command\n", "-f", "-")
		require.Error(t, err)
		require.Equal(t, old, read())
		apply(cfg.batch(old, p))
		after := read()
		require.Equal(t, p.rates, after.rates)
		apply("flush chain ip " + table + " " + chainName(id, p.rates[id]) + "\n")
		after = read()
		require.True(t, after.broken[id])
		apply(cfg.batch(after, p))
		after = read()
		require.Empty(t, after.broken)
		apply(cfg.batch(after, policy{}))
		for _, prev := range []string{"cilium:vip-ingress:v1", "cilium:vip-ingress:v2"} {
			apply(`create table ip ` + table + ` { comment "` + prev + `"; }` + "\nadd map ip " + table + " vips { type ipv4_addr : verdict; }\n")
			old = read()
			require.True(t, old.legacy)
			apply(cfg.batch(old, p))
			after = read()
			require.False(t, after.legacy)
			require.Equal(t, p.rates, after.rates)
			apply(cfg.batch(after, policy{}))
		}
		apply("add table ip " + table + "\n")
		_, err = n.read(ctx)
		require.ErrorContains(t, err, "foreign")
		return nil
	}))
}
