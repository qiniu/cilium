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
	s := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "lb", Annotations: map[string]string{annotation: rate}}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, ClusterIP: "10.96.0.1"}}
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
	s := service("10M", v.String(), w.String())
	internal := service("8k", v.String())
	internal.Spec.Type = corev1.ServiceTypeClusterIP
	p, warnings := cfg.plan([]*corev1.Service{s, service("6M", w.String()), internal}, nil)
	require.Empty(t, warnings)
	require.Equal(t, rates{v: 625000, w: 375000}, p)
	cfg.node = "other"
	outside, _ := cfg.plan([]*corev1.Service{s}, nil)
	require.Equal(t, rates{v: 0, w: 0}, outside)
	cfg.node = "b"
	p2, _ := cfg.plan([]*corev1.Service{s}, nil)
	require.EqualValues(t, 1250000, p2[v]+p[v])
	s.Annotations[annotation] = "oops"
	preserved, warnings := cfg.plan([]*corev1.Service{s}, p)
	require.NotEmpty(t, warnings)
	require.Equal(t, p, preserved)
	delete(s.Annotations, annotation)
	deleted, _ := cfg.plan([]*corev1.Service{s}, p)
	require.Empty(t, deleted)
	for _, bad := range []string{"-1M", "0", "1e25", "10000.25", "8001"} {
		_, err := parseRate(bad)
		require.Error(t, err)
	}
	proxy := corev1.LoadBalancerIPModeProxy
	unusable := service("10M")
	unusable.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: "lb.example"}, {IP: "2001:db8::1"}, {IP: v.String(), IPMode: &proxy}}
	p, warnings = cfg.plan([]*corev1.Service{unusable}, nil)
	require.Empty(t, p)
	require.Len(t, warnings, 3)
	// The slowest annotated claimant wins independently of informer order;
	// deleting it must reveal the remaining Service's own budget.
	a, b := service("12M", v.String()), service("4M", v.String())
	for _, order := range [][]*corev1.Service{{a, b}, {b, a}} {
		p, _ = cfg.plan(order, nil)
		require.EqualValues(t, 250000, p[v])
	}
	p, _ = cfg.plan([]*corev1.Service{a}, p)
	require.EqualValues(t, 750000, p[v])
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
		v := netip.MustParseAddr("198.51.100.1")
		old, err := n.read(ctx)
		require.NoError(t, err)
		require.False(t, old.present)
		r := rates{v: 1250000}
		_, err = n.run(ctx, cfg.batch(old, r), "-f", "-")
		require.NoError(t, err)
		old, err = n.read(ctx)
		require.NoError(t, err)
		require.Equal(t, r, old.rates)
		r[v.Next()] = 625000
		b := cfg.batch(old, r)
		require.NotContains(t, b, "add chain ip "+table+" "+chainName(v, r[v]))
		_, err = n.run(ctx, b, "-f", "-")
		require.NoError(t, err)
		old, err = n.read(ctx)
		require.NoError(t, err)
		r[v] = 2500000
		delete(r, v.Next())
		_, err = n.run(ctx, cfg.batch(old, r)+"not_a_command\n", "-f", "-")
		require.Error(t, err)
		after, err := n.read(ctx)
		require.NoError(t, err)
		require.Equal(t, old, after)
		_, err = n.run(ctx, cfg.batch(old, r), "-f", "-")
		require.NoError(t, err)
		after, err = n.read(ctx)
		require.NoError(t, err)
		require.Equal(t, r, after.rates)
		_, err = n.run(ctx, "flush chain ip "+table+" "+chainName(v, r[v])+"\n", "-f", "-")
		require.NoError(t, err)
		after, err = n.read(ctx)
		require.NoError(t, err)
		require.True(t, after.broken[v])
		_, err = n.run(ctx, cfg.batch(after, r), "-f", "-")
		require.NoError(t, err)
		after, err = n.read(ctx)
		require.NoError(t, err)
		require.Empty(t, after.broken)
		_, err = n.run(ctx, cfg.batch(after, nil), "-f", "-")
		require.NoError(t, err)
		_, err = n.run(ctx, "add table ip "+table+"\n", "-f", "-")
		require.NoError(t, err)
		_, err = n.read(ctx)
		require.ErrorContains(t, err, "foreign")
		return nil
	}))
}
