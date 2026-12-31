// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/testutils"
	testns "github.com/cilium/cilium/pkg/testutils/netns"
)

type controllerNamespace struct {
	r    EndpointRegistration
	ns   *netns.NetNS
	host netlink.Link
}

func TestPrivilegedPreQueueOnlyStampsSYNACKs(t *testing.T) {
	testutils.PrivilegedTest(t)
	object := os.Getenv("VTEP_RETURN_RUNTIME_OBJECT")
	if object == "" {
		t.Skip("supply the runtime BPF object")
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	if err := ConfigureTimewaitTarget(spec); err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	for _, tc := range []struct {
		name  string
		proto uint16
		flags byte
		want  uint32
	}{
		{"ARP", 0x0806, 0, 0},
		{"application_data", 0x0800, 0x18, 0},
		{"active_connect_SYN", 0x0800, 0x02, 0},
		{"SYNACK_without_approved_request", 0x0800, 0x12, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := make([]byte, 64)
			packet[12], packet[13] = byte(tc.proto>>8), byte(tc.proto)
			if tc.proto == 0x0800 {
				packet[14], packet[23], packet[46], packet[47] = 0x45, 6, 0x50, tc.flags
			}
			got, _, err := coll.Programs["cil_vtep_before_queue"].Test(packet)
			if err != nil || got != tc.want {
				t.Fatalf("pre-queue verdict %d, want %d: %v", got, tc.want, err)
			}
		})
	}
}

func newControllerNamespace(t *testing.T, name string) controllerNamespace {
	t.Helper()
	ns := testns.NewNetNS(t)
	l3 := os.Getenv("VTEP_RETURN_TEST_NETKIT_L3") == "1"
	useNetkit := l3 || os.Getenv("VTEP_RETURN_TEST_NETKIT_L2") == "1"
	attrs := netlink.LinkAttrs{Name: name}
	var pair netlink.Link = &netlink.Veth{LinkAttrs: attrs, PeerName: name + "-p"}
	if useNetkit {
		nk := &netlink.Netkit{LinkAttrs: attrs, Mode: (EndpointRegistration{NetkitL3: l3}).netkitMode(), Policy: netlink.NETKIT_POLICY_FORWARD, PeerPolicy: netlink.NETKIT_POLICY_BLACKHOLE}
		nk.SetPeerAttrs(&netlink.LinkAttrs{Name: name + "-p"})
		pair = nk
	}
	if err := netlink.LinkAdd(pair); err != nil {
		t.Fatal(err)
	}
	host, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { netlink.LinkDel(host) })
	peer, err := netlink.LinkByName(name + "-p")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(peer, ns.FD()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ns")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(fmt.Sprintf("/proc/self/fd/%d", ns.FD()), path, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Unmount(path, unix.MNT_DETACH); os.Remove(path) })
	var cookie uint64
	if err := ns.Do(func() error {
		var err error
		cookie, err = netns.GetNetNSCookie()
		if err != nil {
			return err
		}
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		return netlink.LinkSetUp(lo)
	}); err != nil {
		t.Fatal(err)
	}
	return controllerNamespace{r: EndpointRegistration{NetkitL3: l3, NetkitL2: useNetkit && !l3, Cookie: cookie, HostInterface: name,
		HostIfindex: host.Attrs().Index, NamespacePath: path, ContainerInterface: name + "-p"}, ns: ns, host: host}
}

func TestPrivilegedSocketControllerLifecycle(t *testing.T) {
	testutils.PrivilegedTest(t)
	if os.Getenv("VTEP_RETURN_ISOLATED_VM") != "1" {
		t.Skip("node sockops test requires the isolated VM")
	}
	object := os.Getenv("VTEP_RETURN_RUNTIME_OBJECT")
	if object == "" {
		t.Skip("supply --runtime-object to privileged_vm.py")
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(privilegedPinPath(t))
	c := NewController(nil, ControllerConfig{Enabled: true, Journal: filepath.Join(t.TempDir(), "journal"), Pins: filepath.Join(dir, "runtime"), Cgroup: "/sys/fs/cgroup"})
	c.ConfigurePeers([]Peer{{Address: [4]byte{192, 0, 2, 2}, MAC: [6]byte{2, 0, 0, 0, 0, 2}}})
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.InitializeRuntime(spec); err != nil {
		t.Fatalf("runtime: %+v", err)
	}
	if err := c.Readiness(); err != nil {
		t.Fatalf("initialized runtime is not ready: %v", err)
	}
	t.Run("listeners_must_follow_CNI_commit", func(t *testing.T) {
		early := newControllerNamespace(t, "vtep-early")
		var listener *net.TCPListener
		if err := early.ns.Do(func() error {
			var err error
			listener, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if err := c.Prepare(early.r); err == nil {
			t.Fatal("selected a namespace with an existing TCP listener")
		}
		if _, ok := c.journal.Namespaces[early.r.Cookie]; ok {
			t.Fatal("rejected namespace acquired membership")
		}
	})
	n := newControllerNamespace(t, "vtep-ctrl")
	wrong := n.r
	wrong.NetkitL2, wrong.NetkitL3 = !n.r.NetkitL2, n.r.NetkitL2
	if _, err := inspectNamespace(wrong, true); err == nil {
		t.Fatal("registered wrong link kind or Netkit mode")
	}
	if err := c.Prepare(n.r); err != nil {
		t.Fatal(err)
	}
	if n.r.NetkitL3 {
		t.Logf("VTEP_NETKIT_L3=%s", t.Name())
	}
	if n.r.NetkitL2 {
		t.Logf("VTEP_NETKIT_L2=%s", t.Name())
	}
	var raw [24]byte
	if err := c.bundle.maps[SocketControlMap].Lookup(n.r.Cookie, &raw); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatal("readiness published before endpoint commit")
	}
	if err := c.Commit(n.r.Cookie); err != nil {
		t.Fatal(err)
	}
	var listener *net.TCPListener
	if err := n.ns.Do(func() error {
		var err error
		listener, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	// Real TCP hand-off is checked by the separate agent-process suite.
	addr := c.peers[0].Address
	request, err := retirementRequest([]string{"192.0.2.2", "192.0.2.3", "192.0.2.4", "confirm-retired"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.quarantineRemote(request); err == nil {
		t.Fatal("retirement allowed without a drain")
	}
	if flags, _, err := c.gateway("drain", addr); err != nil || flags&peerDrain == 0 {
		t.Fatalf("drain: %v", err)
	}
	ownerID := socketMapID(t, c.bundle.maps[SocketOwnerMap])
	c.Close()
	rotated := c.peers[0]
	rotated.MAC[5]++
	held := NewController(nil, c.cfg)
	t.Cleanup(func() { held.Close() })
	if err := held.ConfigurePeers([]Peer{rotated}); err != nil {
		t.Fatal(err)
	}
	if err := held.ConfigureAdmission(4096, [][4]byte{addr}); err != nil {
		t.Fatal(err)
	}
	if err := held.Start(); err != nil {
		t.Fatal(err)
	}
	if err := held.InitializeRuntime(spec); err != nil {
		t.Fatal(err)
	}
	if _, rev, err := held.gateway("status", addr); err != nil {
		t.Fatal(err)
	} else {
		rev.Close()
	}
	j, err := readJournal(c.cfg.Journal)
	if err != nil || j.PendingMAC != nil || len(j.Peers) != 1 || j.Peers[0] != rotated {
		t.Fatal("gateway rotation not committed", err)
	}
	held.Close()
	restored := NewController(nil, c.cfg)
	if err := restored.ConfigurePeers([]Peer{rotated}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restored.Close() })
	if err := restored.Start(); err != nil {
		t.Fatal(err)
	}
	if err := restored.InitializeRuntime(spec); err != nil {
		t.Fatalf("warm runtime: %+v", err)
	}
	flags, rev, err := restored.gateway("status", addr)
	if err != nil || flags&peerManualDrain == 0 {
		t.Fatalf("lost hold: %v", err)
	}
	rev.Close()
	for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		name := "retire_remote_after_restart"
		cmd := request
		if proto == unix.IPPROTO_UDP {
			name = "retire_remote_udp_after_restart"
			cmd, err = retirementRequest([]string{"192.0.2.2", "192.0.2.3", "192.0.2.4", "confirm-udp-retired"})
			if err != nil {
				t.Fatal(err)
			}
		}
		t.Run(name, func(t *testing.T) {
			fwd := restored.bundle.maps[ServiceForwardMap]
			reverse := restored.bundle.maps[ServiceReverseMap]
			var forwardKey [24]byte
			var replyKey [12]byte
			var forwardValue [8]byte
			var binding [72]byte
			copy(forwardKey[:4], request[16:20])
			copy(forwardKey[12:16], request[24:28])
			forwardKey[22] = proto
			binary.BigEndian.PutUint16(forwardKey[20:22], 8080)
			copy(replyKey[:4], request[24:28])
			copy(replyKey[8:10], forwardKey[20:22])
			binary.BigEndian.PutUint16(replyKey[10:], 10123)
			copy(forwardValue[:4], request[20:24])
			copy(forwardValue[4:6], replyKey[10:])
			copy(binding[:24], forwardKey[:])
			copy(binding[24:28], request[20:24])
			if err := fwd.Update(forwardKey, forwardValue, ebpf.UpdateNoExist); err != nil {
				t.Fatal(err)
			}
			defer fwd.Delete(forwardKey)
			if err := reverse.Update(replyKey, binding, ebpf.UpdateNoExist); err != nil {
				t.Fatal(err)
			}
			defer reverse.Delete(replyKey)
			if proto == unix.IPPROTO_UDP {
				if got, err := restored.quarantineRemote(request); err != nil || got != 0 {
					t.Fatal("TCP retirement touched UDP", err)
				}
			}
			for _, want := range []uint32{1, 0} {
				if got, err := restored.quarantineRemote(cmd); err != nil || got != want {
					t.Fatalf("quarantine marked %d, want %d: %v", got, want, err)
				}
			}
			if err := reverse.Lookup(replyKey, &binding); err != nil || binary.NativeEndian.Uint64(binding[32:40]) <= 2 {
				t.Fatalf("missing quiet deadline: %v", err)
			}
		})
	}
	if flags, _, err := restored.gateway("resume", addr); err != nil || flags&peerDrain != 0 {
		t.Fatalf("resume: %v", err)
	}
	if socketMapID(t, restored.bundle.maps[SocketOwnerMap]) != ownerID {
		t.Fatal("agent restore replaced canonical socket storage")
	}
	if err := restored.Prepare(n.r); err != nil {
		t.Fatal(err)
	}
	if err := restored.Commit(n.r.Cookie); err != nil {
		t.Fatal(err)
	}
	if err := restored.Retire(n.r.Cookie); err != nil {
		t.Fatal(err)
	}
	if err := restored.Prepare(n.r); err == nil {
		t.Fatal("retired cookie was reopened")
	}
	if err := restored.bundle.maps[SocketControlMap].Lookup(n.r.Cookie, &raw); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatal("retired namespace remained ready")
	}
	listener.Close()
	if err := netlink.LinkDel(n.host); err != nil {
		t.Fatal(err)
	}
	if err := unix.Unmount(n.r.NamespacePath, unix.MNT_DETACH); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(n.r.NamespacePath); err != nil {
		t.Fatal(err)
	}
	replacement := newControllerNamespace(t, "vtep-ctrl")
	if replacement.r.Cookie == n.r.Cookie {
		t.Fatal("replacement reused the old namespace")
	}
	if err := restored.Prepare(replacement.r); err != nil {
		t.Fatal(err)
	}
	if err := restored.Commit(replacement.r.Cookie); err != nil {
		t.Fatal(err)
	}
	if err := restored.Retire(replacement.r.Cookie); err != nil {
		t.Fatal(err)
	}
	restored.Close()
	cfg := restored.cfg
	cfg.Enabled = false
	off := NewController(nil, cfg)
	if err := off.Start(); !errors.Is(err, ErrSocketRollbackRequiresQuiescence) {
		t.Fatalf("disable allowed a retained namespace: %v", err)
	}
	netlink.LinkDel(replacement.host)
	unix.Unmount(replacement.r.NamespacePath, unix.MNT_DETACH)
	os.Remove(replacement.r.NamespacePath)
	if err := off.Start(); err != nil {
		t.Fatal(err)
	}
	if err := off.ValidateLegacyNamespace(n.r.Cookie); err == nil {
		t.Fatal("disabled mode permitted old selected sockets to use ordinary routing")
	}
	if err := off.ValidateLegacyNamespace(replacement.r.Cookie + 1); err != nil {
		t.Fatal("fresh namespace could not use ordinary routing", err)
	}
	off.Close()
	if _, err := os.Stat(cfg.Pins); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("drained disable retained socket attachments")
	}
}

func TestPrivilegedStageHeldGateway(t *testing.T) {
	testutils.PrivilegedTest(t)
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	old := Peer{Address: [4]byte{192, 0, 2, 2}, MAC: [6]byte{2, 2}}
	next := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}}
	c := Controller{peers: []Peer{next, old}, draining: map[[4]byte]bool{next.Address: true, old.Address: true}}
	c.cfg.Journal = filepath.Join(t.TempDir(), "journal")
	c.journal = socketJournal{Version: journalVersion, BootID: "test", Namespaces: map[uint64]membership{}, Initialized: true, Peers: []Peer{old}}
	if err := m.Put(old.Address, c.peerValue(old)); err != nil {
		t.Fatal(err)
	}
	if err := c.stageGateway(m); err == nil {
		t.Fatal("missing manual hold")
	}
	held, err := c.admissionValue(old, c.peerValue(old), "drain")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Put(old.Address, held); err != nil {
		t.Fatal(err)
	}
	before := c.journal
	if err := c.stageGateway(m); err != nil {
		t.Fatal(err)
	}
	var got [8]byte
	if err := m.Lookup(old.Address, &got); err != nil || got != held {
		t.Fatal("changed predecessor", err)
	}
	if err := m.Lookup(next.Address, &got); err != nil || got != c.peerValue(next) {
		t.Fatal("new gateway not held", err)
	}
	c.journal = before
	if err := c.stageGateway(m); err == nil {
		t.Fatal("accepted unjournaled addition")
	}
	c.journal.PendingAdd = c.peers
	if err := c.stageGateway(m); err != nil {
		t.Fatal("resume after insertion", err)
	}
	j, err := readJournal(c.cfg.Journal)
	if err != nil || j.PendingAdd != nil || len(j.Peers) != 2 || j.Peers[0] != next || j.Peers[1] != old {
		t.Fatal("staging not durable", err)
	}
}

func TestPrivilegedGatewayRemoval(t *testing.T) {
	testutils.PrivilegedTest(t)
	a := Peer{Address: [4]byte{192, 0, 2, 1}, MAC: [6]byte{2, 1}}
	b := Peer{Address: [4]byte{192, 0, 2, 2}, MAC: [6]byte{2, 2}}
	c := Controller{peers: []Peer{b}, draining: map[[4]byte]bool{b.Address: true}, bundle: &SocketBundle{maps: map[string]*ebpf.Map{}}}
	c.cfg.Journal = filepath.Join(t.TempDir(), "journal")
	before := socketJournal{Version: journalVersion, BootID: "test", Namespaces: map[uint64]membership{}, WorkloadDrain: true, Initialized: true, Peers: []Peer{a, b}}
	c.journal = before
	for _, spec := range sizedSocketMapSpecs(4, 4) {
		if spec.Type != ebpf.Hash {
			continue
		}
		m, err := ebpf.NewMap(spec)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		c.bundle.maps[spec.Name] = m
	}
	m := c.bundle.maps[SocketPeerMap]
	if err := m.Put(b.Address, c.peerValue(b)); err != nil {
		t.Fatal(err)
	}
	if err := c.removeGateway(m); err == nil {
		t.Fatal("accepted missing predecessor")
	}
	if err := m.Put(a.Address, c.peerValue(a)); err != nil {
		t.Fatal(err)
	}
	if err := c.removeGateway(m); err == nil {
		t.Fatal("no manual drain")
	}
	held, err := c.admissionValue(a, c.peerValue(a), "drain")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Put(a.Address, held); err != nil {
		t.Fatal(err)
	}
	rev := c.bundle.maps[ServiceReverseMap]
	if err := rev.Put([12]byte{}, [72]byte{}); err != nil {
		t.Fatal(err)
	}
	if err := c.removeGateway(m); err == nil {
		t.Fatal("live reservation ignored")
	}
	if err := rev.Delete([12]byte{}); err != nil {
		t.Fatal(err)
	}
	if err := c.removeGateway(m); err != nil {
		t.Fatal(err)
	}
	var got [8]byte
	if err := m.Lookup(a.Address, &got); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatal("predecessor retained", err)
	}
	c.journal = before
	c.journal.PendingRemoval = &a
	if err := c.removeGateway(m); err != nil {
		t.Fatal("resume after deletion", err)
	}
	j, err := readJournal(c.cfg.Journal)
	if err != nil || j.PendingRemoval != nil || len(j.RetiredPeers) != 1 || j.RetiredPeers[0] != a.Address || len(j.Peers) != 1 || j.Peers[0] != b {
		t.Fatal("invalid removal journal", err)
	}
}
