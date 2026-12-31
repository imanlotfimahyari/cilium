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

func TestManualGatewayDrain(t *testing.T) {
	p := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, ServiceIdentity: 151, ServiceFlags: PeerPreserve | PeerNodePort}
	c := NewController(nil, ControllerConfig{Enabled: true})
	if err := c.ConfigurePeers([]Peer{p}); err != nil {
		t.Fatal(err)
	}
	base := c.peerValue(p)
	drained, err := c.admissionValue(p, base, "drain")
	if err != nil || binary.NativeEndian.Uint16(drained[6:]) != 0x3397 {
		t.Fatalf("manual hold: %x %v", drained, err)
	}
	for _, action := range []string{"restore", "drain", "status"} {
		if x, err := c.admissionValue(p, drained, action); err != nil || x != drained {
			t.Fatalf("%s changed hold", action)
		}
	}
	if x, err := c.admissionValue(p, drained, "resume"); err != nil || x != base {
		t.Fatal("failed to resume")
	}
	if err := c.ConfigureAdmission(4096, [][4]byte{p.Address}); err != nil {
		t.Fatal(err)
	}
	if x, err := c.admissionValue(p, drained, "resume"); err != nil || x != c.peerValue(p) {
		t.Fatal("overrode configured hold")
	}
	for _, mask := range []uint16{peerDrain, PeerClusterIP, 1} {
		bad := drained
		binary.NativeEndian.PutUint16(bad[6:], binary.NativeEndian.Uint16(drained[6:])^mask)
		if _, err := c.admissionValue(p, bad, "restore"); err == nil {
			t.Fatal("invalid intent or authority accepted")
		}
	}
}

func TestRetirementRequest(t *testing.T) {
	args := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "confirm-retired"}
	r, err := retirementRequest(args)
	if err != nil || [12]byte(r[16:28]) != [12]byte{192, 0, 2, 1, 192, 0, 2, 2, 192, 0, 2, 3} {
		t.Fatal("retirement request wire layout", err)
	}
	for _, bad := range [][]string{args[:3], {args[0], "0.0.0.0", args[2], args[3]}, {args[0], args[1], "::1", args[3]}, {args[0], args[1], "192.0.2.0/24", args[3]}} {
		if _, err := retirementRequest(bad); err == nil {
			t.Fatal("accepted ambiguous or unconfirmed retirement")
		}
	}
}

func TestRemoteUDPAdmission(t *testing.T) {
	p := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, RemoteUDP: true}
	for _, tc := range []struct {
		id, flags uint16
		allowed   bool
	}{
		{0, PeerUDP, false}, {128, 0, false}, {128, PeerUDP, true},
	} {
		var c Controller
		p.ServiceIdentity, p.ServiceFlags = tc.id, tc.flags
		if err := c.ConfigurePeers([]Peer{p}); (err == nil) != tc.allowed {
			t.Fatalf("case %+v: %v", tc, err)
		}
	}
}

func TestHeldGatewayRotation(t *testing.T) {
	old := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, ServiceIdentity: 128}
	next := old
	next.MAC[1]++
	c := &Controller{peers: []Peer{next}, journal: socketJournal{Initialized: true, Peers: []Peer{old}}}
	if c.checkRotation(c.journal) == nil {
		t.Fatal("missing configuration hold")
	}
	c.draining = map[[4]byte]bool{old.Address: true}
	if err := c.checkRotation(c.journal); err != nil {
		t.Fatal(err)
	}
	if _, err := c.restorePeer(0, c.peerValue(old)); err == nil {
		t.Fatal("missing manual hold")
	}
	held, err := c.admissionValue(old, c.peerValue(old), "drain")
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := c.restorePeer(0, held)
	if err != nil || [6]byte(rotated[:6]) != next.MAC || [2]byte(rotated[6:]) != [2]byte(held[6:]) {
		t.Fatal("rotation changed permission or hold", err)
	}
	if _, err := c.restorePeer(0, rotated); err == nil {
		t.Fatal("unrecorded MAC accepted")
	}
	c.journal.PendingMAC = []Peer{next}
	for _, pin := range [][8]byte{held, rotated} {
		if got, err := c.restorePeer(0, pin); err != nil || got != rotated {
			t.Fatal("interrupted rotation", err)
		}
	}
	c.peers[0].MAC[1]++
	if c.checkRotation(c.journal) == nil {
		t.Fatal("retargeted pending rotation")
	}
	c.journal.PendingMAC = nil
	c.peers[0].ServiceIdentity++
	if c.checkRotation(c.journal) == nil {
		t.Fatal("cross-tenant rotation")
	}
}

func TestRemoteUDPQuarantineRequest(t *testing.T) {
	r, err := retirementRequest([]string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "confirm-udp-retired"})
	if err != nil || [4]byte(r[20:24]) != [4]byte{} || [4]byte(r[32:36]) != [4]byte{192, 0, 2, 2} {
		t.Fatal("UDP retirement must not authorize TCP", err)
	}
}

func TestIncompleteRemoteClose(t *testing.T) {
	var v [72]byte
	v[22] = 6
	binary.NativeEndian.PutUint64(v[48:56], 1<<32)
	if incompleteRemoteClose(v) {
		t.Fatal("counted local close")
	}
	v[24] = 1
	if !incompleteRemoteClose(v) {
		t.Fatal("missed backend half-close")
	}
	binary.NativeEndian.PutUint64(v[32:40], 300)
	if incompleteRemoteClose(v) {
		t.Fatal("counted quarantined binding")
	}
}

func TestLocalTenantJournal(t *testing.T) {
	peers := []Peer{
		{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, ServiceLabel: "vtep-tenant-a", ServiceIdentity: 128},
		{Address: [4]byte{192, 0, 2, 2}, MAC: [6]byte{2, 2}, ServiceLabel: "vtep-tenant-a", ServiceIdentity: 128},
	}
	cfg := ControllerConfig{Enabled: true, Journal: t.TempDir() + "/journal", Pins: t.TempDir()}
	start := func(expected, result uint32) error {
		c := NewController(nil, cfg)
		defer c.Close()
		if err := c.ConfigurePeers(peers); err != nil {
			t.Fatal(err)
		}
		calls := 0
		if err := c.ConfigureLocalTenants(func(name string, old uint32) (uint32, error) {
			calls++
			if old != expected || name != "vtep-tenant-a" {
				t.Fatal(name, old)
			}
			return result, nil
		}); err != nil {
			t.Fatal(err)
		}
		err := c.Start()
		if calls != 1 {
			t.Fatal("shared label allocated more than once", calls)
		}
		if err == nil && c.peers[1].servicePermissions() != [2]uint32{result, 1} {
			t.Fatal("wrong policy mapping")
		}
		return err
	}
	const id = 0x1000011
	if err := start(0, id); err != nil {
		t.Fatal(err)
	}
	if err := start(id, id+1); err == nil {
		t.Fatal("changed identity accepted")
	}
	if err := start(id, id); err != nil {
		t.Fatal(err)
	}
}

func TestDirectUDPRequiresTenantAndPort(t *testing.T) {
	p := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, DirectUDPPort: 65535}
	var c Controller
	if c.ConfigurePeers([]Peer{p}) == nil {
		t.Fatal("port alone enabled UDP")
	}
	p.ServiceFlags = PeerUDP
	if c.ConfigurePeers([]Peer{p}) == nil {
		t.Fatal("missing tenant accepted")
	}
	p.ServiceIdentity = 128
	if err := c.ConfigurePeers([]Peer{p}); err != nil {
		t.Fatal(err)
	}
	if got := p.servicePermissions(); got != [2]uint32{128, 0xffff0001} {
		t.Fatal("port changed relay permissions", got)
	}
}

func TestDirectUDPRange(t *testing.T) {
	p := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, ServiceIdentity: 128, ServiceFlags: PeerUDP, DirectUDPPort: 65000, DirectUDPEnd: 65255, RemoteDirectUDP: true}
	validate := func() error { var c Controller; return c.ConfigurePeers([]Peer{p}) }
	if validate() == nil {
		t.Fatal("remote direct UDP without remote permission")
	}
	p.RemoteUDP = true
	if err := validate(); err != nil {
		t.Fatal(err)
	}
	if flags := p.servicePermissions()[1]; flags != uint32(65000)<<16|0x7ff {
		t.Fatalf("range encoding: %x", flags)
	}
	for _, end := range []uint16{64999, 65256} {
		p.DirectUDPEnd = end
		if validate() == nil {
			t.Fatalf("accepted end %d", end)
		}
	}
	p.DirectUDPPort = 0
	if validate() == nil {
		t.Fatal("missing range start")
	}
}

func TestPreserveRouter(t *testing.T) {
	var c Controller
	a := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, PreserveRouter: [4]byte{192, 0, 2, 100}}
	if c.ConfigurePeers([]Peer{a}) == nil {
		t.Fatal("router without preservation")
	}
	a.ServiceFlags = PeerPreserve
	b := a
	b.Address[3]++
	if err := c.ConfigurePeers([]Peer{a, b}); err != nil {
		t.Fatal(err)
	}
	b.PreserveRouter[3]++
	if c.ConfigurePeers([]Peer{a, b}) == nil {
		t.Fatal("different reservation owners")
	}
	b.PreserveRouter = b.Address
	if c.ConfigurePeers([]Peer{b}) == nil {
		t.Fatal("gateway cannot be ingress router")
	}
}

func TestTwoIngressRouters(t *testing.T) {
	a := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, ServiceFlags: PeerPreserve,
		PreserveRouter: [4]byte{192, 0, 2, 100}, SecondaryRouter: [4]byte{192, 0, 2, 101}}
	b := a
	b.Address[3]++
	var c Controller
	if err := c.ConfigurePeers([]Peer{a, b}); err != nil {
		t.Fatal(err)
	}
	if a.routerSlot()[0] == a.routerSlot()[1] {
		t.Fatal("router slots collide")
	}
	for _, bad := range [][4]byte{a.Address, a.PreserveRouter} {
		broken := a
		broken.SecondaryRouter = bad
		if c.ConfigurePeers([]Peer{broken}) == nil {
			t.Fatal("invalid router accepted")
		}
	}
	b.SecondaryRouter = [4]byte{}
	if c.ConfigurePeers([]Peer{a, b}) == nil {
		t.Fatal("inconsistent router pair accepted")
	}
	a.PreserveRouter = [4]byte{}
	if c.ConfigurePeers([]Peer{a}) == nil {
		t.Fatal("secondary without primary")
	}
}

func TestStagedGatewayAddition(t *testing.T) {
	old := Peer{Address: [4]byte{192, 0, 2, 2}, MAC: [6]byte{2, 2}, ServiceLabel: "vtep-tenant-a", ServiceIdentity: 128, LocalPolicyID: 0x1000011}
	next := old
	next.Address[3], next.MAC[1] = 1, 1
	j := socketJournal{Version: journalVersion, Initialized: true, Peers: []Peer{old}}
	c := Controller{peers: []Peer{next, old}, draining: map[[4]byte]bool{next.Address: true, old.Address: true}}
	c.localTenant = func(label string, id uint32) (uint32, error) {
		if id != old.LocalPolicyID || label != old.ServiceLabel {
			t.Fatal("tenant lost during insertion")
		}
		return id, nil
	}
	c.peers[0].LocalPolicyID = 0
	if err := c.resolveTenants(j); err != nil {
		t.Fatal(err)
	}
	if a, b, err := c.replacement(j); err != nil || a != old || b != next {
		t.Fatal("sorted addition", err)
	}
	reject := func() {
		t.Helper()
		if c.checkRotation(j) == nil {
			t.Fatal("unsafe staging accepted")
		}
	}
	for _, p := range []Peer{next, old} {
		delete(c.draining, p.Address)
		reject()
		c.draining[p.Address] = true
	}
	c.peers[0].ServiceFlags = PeerUDP
	reject()
	c.peers[0] = next
	c.peers[0].ServiceIdentity++
	reject()
	c.peers[0] = next
	j.PendingAdd = []Peer{next, old}
	if err := c.checkRotation(j); err != nil {
		t.Fatal(err)
	}
	c.peers[0].MAC[1]++
	reject()
	c.peers = []Peer{old}
	reject()
	j.PendingAdd = nil
	j.Peers = []Peer{next, old}
	j.Namespaces = map[uint64]membership{1: {Phase: "ready"}}
	reject()
}

func TestGatewayRemoval(t *testing.T) {
	a := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}, ServiceIdentity: 128}
	b := a
	b.Address[3]++
	b.MAC[1]++
	j := socketJournal{WorkloadDrain: true, Initialized: true, Peers: []Peer{a, b}}
	c := Controller{peers: []Peer{b}, draining: map[[4]byte]bool{b.Address: true}}
	reject := func() {
		t.Helper()
		if c.checkRotation(j) == nil {
			t.Fatal("unsafe gateway removal accepted")
		}
	}
	j.WorkloadDrain = false
	reject()
	j.WorkloadDrain = true
	if p, err := c.removal(j); err != nil || p != a {
		t.Fatal(p, err)
	}
	j.Namespaces = map[uint64]membership{1: {Phase: "ready"}}
	reject()
	j.Namespaces = nil
	c.draining[b.Address] = false
	reject()
	c.draining[b.Address] = true
	j.PendingRemoval = &b
	reject()
	j.PendingRemoval = &a
	if err := c.checkRotation(j); err != nil {
		t.Fatal(err)
	}
	c.peers[0].ServiceIdentity++
	reject()
	c.peers[0] = b
	j.PendingRemoval = nil
	j.Peers = []Peer{b}
	j.RetiredPeers = [][4]byte{a.Address}
	c.peers = []Peer{a, b}
	c.draining[a.Address] = true
	reject()
}

func TestWorkloadDrainRecovery(t *testing.T) {
	c := Controller{runtimeReady: true, bundle: &SocketBundle{}, cfg: ControllerConfig{Journal: t.TempDir() + "/journal"}}
	c.journal = socketJournal{Version: journalVersion, BootID: "test", WorkloadDrain: true, Namespaces: map[uint64]membership{
		1: {EndpointRegistration: EndpointRegistration{Cookie: 1}, Phase: "ready"},
		2: {EndpointRegistration: EndpointRegistration{Cookie: 2}, Phase: "preparing"}}}
	if err := writeJournal(c.cfg.Journal, c.journal); err != nil {
		t.Fatal(err)
	}
	j, err := readJournal(c.cfg.Journal)
	if err != nil || j.allowRegistration(1) != nil || j.allowRegistration(2) == nil || j.allowRegistration(3) == nil {
		t.Fatal("lost workload admission fence", err)
	}
	if _, err := c.workloadDrain("end"); err != nil {
		t.Fatal(err)
	}
	j, err = readJournal(c.cfg.Journal)
	if err != nil || j.allowRegistration(3) != nil {
		t.Fatal("release not durable", err)
	}
	if _, err := c.workloadDrain("begin"); err == nil {
		t.Fatal("fenced without gateway holds")
	}
}
