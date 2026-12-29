// SPDX-License-Identifier: Apache-2.0
//go:build linux && privileged_tests

package ctmap

import (
	"errors"
	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"os"
	"testing"
)

func TestVNIRegistryKernel(t *testing.T) {
	dir, e := os.MkdirTemp("/sys/fs/bpf", "vct-test-")
	require.NoError(t, e)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	open := func() *vniCTRegistry {
		r, e := openVNICTRegistry(dir, true, true, 2, 32, 16)
		require.NoError(t, e)
		t.Cleanup(r.close)
		return r
	}
	r := open()
	require.Len(t, r.classes, 4)
	require.Error(t, r.ensure(0))
	require.Error(t, r.ensure(1<<24))
	require.NoError(t, r.ensure(7))
	require.NoError(t, r.ensure(8))
	require.NoError(t, r.ensure(8))
	ids := func(r *vniCTRegistry, v uint32) []ebpf.MapID {
		var out []ebpf.MapID
		for _, c := range r.classes {
			var id ebpf.MapID
			require.NoError(t, c.outer.Lookup(v, &id))
			out = append(out, id)
		}
		return out
	}
	a, b := ids(r, 7), ids(r, 8)
	for i := range a {
		require.NotEqual(t, a[i], b[i])
	}
	r.close()
	r = open()
	require.NoError(t, r.ensure(7))
	require.Equal(t, a, ids(r, 7))
	require.True(t, errors.Is(r.ensure(9), unix.E2BIG))
	require.Equal(t, b, ids(r, 8))
	require.NoError(t, r.remove(7))
	require.NoError(t, r.ensure(9))
	require.Equal(t, b, ids(r, 8))
}
