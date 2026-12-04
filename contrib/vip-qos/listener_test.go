// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	corev1 "k8s.io/api/core/v1"

	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
)

// Give UDP a zero local share (a non-participant) so its packets are
// deterministically dropped. TCP on the same numeric port must still work.
func TestPrivilegedSamePortDifferentProtocols(t *testing.T) {
	testutils.PrivilegedTest(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("requires nft executable")
	}
	ns := netns.NewNetNS(t)
	require.NoError(t, ns.Do(func() error {
		dev, err := safenetlink.LinkByName("lo")
		require.NoError(t, err)
		require.NoError(t, netlink.LinkSetUp(dev))
		ip := netip.MustParseAddr("127.0.0.2")
		addr := net.IP(ip.AsSlice())
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr})
		require.NoError(t, err)
		defer udp.Close()
		dst := udp.LocalAddr().(*net.UDPAddr)
		tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: addr, Port: dst.Port})
		require.NoError(t, err)
		defer tcp.Close()
		cfg, err := parseConfig("standby", "active", "lo", "127.0.0.1/32")
		require.NoError(t, err)
		s := service("10M", ip.String())
		s.Spec.Ports = []corev1.ServicePort{{Protocol: corev1.ProtocolUDP, Port: int32(dst.Port)}}
		r, w := cfg.plan([]*corev1.Service{s}, nil)
		require.Empty(t, w)
		n := nft{"nft"}
		ctx := context.Background()
		_, err = n.run(ctx, cfg.batch(inventory{}, r), "-f", "-")
		require.NoError(t, err)
		dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, Timeout: time.Second}
		c, err := dial.DialContext(ctx, "tcp4", tcp.Addr().String())
		require.NoError(t, err)
		c.Close()
		send := func() {
			u, e := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, dst)
			require.NoError(t, e)
			defer u.Close()
			_, e = u.Write([]byte("udp"))
			require.NoError(t, e)
		}
		send()
		buf := make([]byte, 16)
		require.NoError(t, udp.SetReadDeadline(time.Now().Add(150*time.Millisecond)))
		_, _, err = udp.ReadFromUDP(buf)
		var ne net.Error
		require.ErrorAs(t, err, &ne)
		require.True(t, ne.Timeout())
		old, err := n.read(ctx)
		require.NoError(t, err)
		_, err = n.run(ctx, cfg.batch(old, policy{}), "-f", "-")
		require.NoError(t, err)
		send()
		require.NoError(t, udp.SetReadDeadline(time.Now().Add(time.Second)))
		nr, _, err := udp.ReadFromUDP(buf)
		require.NoError(t, err)
		require.Equal(t, "udp", string(buf[:nr]))
		return nil
	}))
}
