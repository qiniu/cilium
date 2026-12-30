// SPDX-License-Identifier: Apache-2.0
//go:build linux && privileged_tests

package ctdemo

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// TestVNIKeyIsolation validates the proposed fixed-map design without loading
// an agent object or touching any existing Cilium pin.
func TestVNIKeyIsolation(t *testing.T) {
	dir, err := os.MkdirTemp("/sys/fs/bpf", "ct-key-demo-")
	check(t, err)
	t.Cleanup(func() { check(t, os.Remove(dir)) })

	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LRUHash,
		KeySize:    20, // IPv4 tuple, explicit padding, then VNI.
		ValueSize:  4,
		MaxEntries: 8,
	})
	check(t, err)
	t.Cleanup(func() { check(t, m.Close()) })
	pin := filepath.Join(dir, "ct")
	check(t, m.Pin(pin))
	t.Cleanup(func() { _ = os.Remove(pin) })

	key := func(vni uint32) [20]byte {
		var k [20]byte
		binary.NativeEndian.PutUint32(k[16:], vni)
		copy(k[:14], []byte{10, 0, 0, 1, 10, 0, 0, 2, 0x01, 0xbb, 0xc0, 0x00, 6})
		return k
	}
	for vni, value := range map[uint32]uint32{7: 70, 8: 80} {
		k := key(vni)
		check(t, m.Put(k, value))
	}

	for vni, want := range map[uint32]uint32{7: 70, 8: 80} {
		k := key(vni)
		var got uint32
		check(t, m.Lookup(k, &got))
		if got != want {
			t.Fatalf("VNI %d: value=%d want %d", vni, got, want)
		}
	}
	var missing uint32
	if err := m.Lookup(key(9), &missing); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("unseen VNI lookup: got %v", err)
	}

	// The same key bytes without the scope must not match either entry.
	bare := key(0)
	if err := m.Lookup(bare, &missing); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("zero-scope lookup: got %v", err)
	}

	check(t, m.Close())
	reopened, err := ebpf.LoadPinnedMap(pin, nil)
	check(t, err)
	defer reopened.Close()
	var got uint32
	check(t, reopened.Lookup(key(8), &got))
	if got != 80 {
		t.Fatalf("reopened map value=%d want 80", got)
	}
}

// TestVNIKeyLookupProgram proves that a BPF lookup sees the scope as part of
// the key, rather than relying on userspace map behavior alone.
func TestVNIKeyLookupProgram(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LRUHash, KeySize: 20, ValueSize: 4, MaxEntries: 8})
	check(t, err)
	defer m.Close()

	key := [20]byte{}
	copy(key[:14], []byte{10, 0, 0, 1, 10, 0, 0, 2, 0x01, 0xbb, 0xc0, 0x00, 6})
	k7, k8 := key, key
	binary.NativeEndian.PutUint32(k7[16:], 7)
	binary.NativeEndian.PutUint32(k8[16:], 8)
	check(t, m.Put(k7, uint32(70)))
	check(t, m.Put(k8, uint32(80)))

	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SocketFilter, License: "GPL",
		Instructions: asm.Instructions{
			asm.StoreImm(asm.RFP, -8, 8, asm.Word),
			asm.LoadImm(asm.R2, int64(binary.NativeEndian.Uint64(key[:8])), asm.DWord),
			asm.StoreMem(asm.RFP, -24, asm.R2, asm.DWord),
			asm.LoadImm(asm.R2, int64(binary.NativeEndian.Uint64(key[8:16])), asm.DWord),
			asm.StoreMem(asm.RFP, -16, asm.R2, asm.DWord),
			asm.LoadMapPtr(asm.R1, m.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -24),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "done"),
			asm.LoadMem(asm.R0, asm.R0, 0, asm.Word),
			asm.Return().WithSymbol("done"),
		},
	})
	check(t, err)
	defer prog.Close()
	ret, _, err := prog.Test(make([]byte, 64))
	check(t, err)
	if ret != 80 {
		t.Fatalf("BPF lookup returned %d want 80", ret)
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
