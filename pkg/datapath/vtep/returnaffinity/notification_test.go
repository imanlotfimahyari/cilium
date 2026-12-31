// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package returnaffinity

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"

	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/ebpf"
)

func notificationSample() ([12]byte, [72]byte) {
	key := [12]byte{192, 0, 2, 1, 192, 0, 2, 2, 0x1f, 0x90, 0x27, 0x10}
	var v [72]byte
	copy(v[:], []byte{192, 0, 2, 3})
	copy(v[12:], key[:4])
	copy(v[20:], key[8:10])
	v[22] = 6
	copy(v[24:], []byte{192, 0, 2, 4, 0xff, 0xff, 0xff, 0xff})
	binary.NativeEndian.PutUint64(v[56:], 99)
	binary.NativeEndian.PutUint64(v[64:], 1<<63|0x10203040<<16)
	return key, v
}
func TestCloseProof(t *testing.T) {
	k, v := notificationSample()
	p, ok := closeProof(k, v[:])
	if !ok || [12]byte(p[:12]) != k || binary.BigEndian.Uint32(p[20:24]) != 0x10203040 || binary.NativeEndian.Uint64(p[32:]) != 99 {
		t.Fatalf("invalid proof: %x", p)
	}
	for _, off := range []int{22, 24, 32, 56, 64} {
		bad := v
		switch off {
		case 22:
			bad[22] = 17
		case 24:
			clear(bad[24:28])
		case 32:
			bad[32] = 1
		case 56:
			clear(bad[56:64])
		case 64:
			binary.NativeEndian.PutUint64(bad[64:], 1<<63|1)
		}
		if _, ok := closeProof(k, bad[:]); ok {
			t.Fatalf("accepted ineligible binding at %d", off)
		}
	}
}
func TestPrivilegedCloseNotification(t *testing.T) {
	testutils.PrivilegedTest(t)
	path := os.Getenv("VTEP_RETURN_RUNTIME_OBJECT")
	if path == "" {
		t.Skip("requires runtime object")
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	for name := range spec.Programs {
		if name != "cil_vtep_notify_close" {
			delete(spec.Programs, name)
		}
	}
	for name, m := range spec.Maps {
		if name != ServiceForwardMap && name != ServiceReverseMap {
			delete(spec.Maps, name)
			continue
		}
		m.Pinning = ebpf.PinNone
	}
	spec.Variables = nil
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	c := Controller{journal: socketJournal{BootID: "test\n"}, runtimeReady: true, closeNotify: coll.Programs["cil_vtep_notify_close"]}
	k, v := notificationSample()
	if err := coll.Maps[ServiceReverseMap].Put(k, v); err != nil {
		t.Fatal(err)
	}
	p, _ := closeProof(k, v[:])
	apply := func(x [40]byte) error { return c.applyClose("test", hex.EncodeToString(x[:])) }
	if apply(p) == nil {
		t.Fatal("missing forward accepted")
	}
	var f [8]byte
	copy(f[:], v[24:28])
	copy(f[4:], k[10:])
	if err := coll.Maps[ServiceForwardMap].Put(v[:24], f); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 12, 16, 20, 24, 32} {
		bad := p
		bad[i] ^= 1
		if apply(bad) == nil {
			t.Fatalf("changed proof byte %d accepted", i)
		}
	}
	if err := apply(p); err != nil {
		t.Fatal(err)
	}
	if apply(p) == nil {
		t.Fatal("replayed close accepted")
	}
	if err := coll.Maps[ServiceReverseMap].Lookup(k, &v); err != nil || binary.NativeEndian.Uint64(v[32:40]) <= 2 {
		t.Fatal("close did not retain quarantine", err)
	}
}
