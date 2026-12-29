// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"encoding/binary"
	"testing"
)

func TestServiceAdmission(t *testing.T) {
	c := NewController(nil, ControllerConfig{Enabled: true})
	p := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, ServiceIdentity: 128, ServiceFlags: PeerNodePort | PeerClusterIP | PeerUDP | PeerPreserve}
	if err := c.ConfigurePeers([]Peer{p}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint32{0, 255, 65537} {
		if c.ConfigureAdmission(n, nil) == nil {
			t.Fatalf("invalid size %d", n)
		}
	}
	for _, bad := range [][][4]byte{{p.Address, p.Address}, {{192, 0, 2, 2}}} {
		if c.ConfigureAdmission(4096, bad) == nil {
			t.Fatal("invalid drain accepted")
		}
	}
	if err := c.ConfigureAdmission(16384, [][4]byte{p.Address}); err != nil {
		t.Fatal(err)
	}
	v := c.peerValue(p)
	if binary.NativeEndian.Uint16(v[6:]) != 0x1f80 {
		t.Fatal("tenant or drain bits lost")
	}
	if err := c.ConfigureAdmission(16384, nil); err != nil {
		t.Fatal(err)
	}
	v = c.peerValue(p)
	if binary.NativeEndian.Uint16(v[6:]) != 0x1e80 {
		t.Fatal("resume changed tenant or frontend permissions")
	}
	for _, m := range sizedSocketMapSpecs(SocketCapacity, c.serviceMax) {
		if (m.Name == ServiceForwardMap || m.Name == ServiceReverseMap) != (m.MaxEntries == 16384) {
			t.Fatalf("wrong capacity for %s", m.Name)
		}
	}
}
