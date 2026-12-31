// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package live

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/bpf"
	lbmaps "github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/maps/ipcache"
	"github.com/cilium/cilium/pkg/maps/lxcmap"
	"github.com/cilium/cilium/pkg/u8proto"
)

func TestPrivilegedGeneveLocalService(t *testing.T)  { serviceCases(t, true, false) }
func TestPrivilegedGeneveRemoteService(t *testing.T) { serviceCases(t, true, true) }
func TestPrivilegedVXLANLocalService(t *testing.T)   { serviceCases(t, false, false) }
func TestPrivilegedVXLANRemoteService(t *testing.T)  { serviceCases(t, false, true) }

type serviceFrontend struct {
	name       string
	flags      uint8
	permission uint16
}

func serviceCases(t *testing.T, geneve, remote bool) {
	if remote {
		t.Run("UDP-direct-remote", func(t *testing.T) { remoteService(t, geneve, false, serviceFrontend{"DirectUDP", 0, 1<<11 | 1<<15}) })
	}
	if !remote {
		for _, cookies := range []bool{false, true} {
			t.Run("preserved-client", func(t *testing.T) {
				localService(t, geneve, cookies, serviceFrontend{"Preserve", 1<<5 | 1<<6, 1 << 12})
			})
		}
		for _, udp := range []serviceFrontend{{"NodePort", 1<<1 | 1<<6, 1<<9 | 1<<11 | 1<<15}, {"ClusterIP", 1 << 6, 1<<10 | 1<<11 | 1<<15}} {
			t.Run("UDP-"+udp.name, func(t *testing.T) { localService(t, geneve, false, udp) })
		}
		t.Run("UDP-direct", func(t *testing.T) {
			localService(t, geneve, false, serviceFrontend{"DirectUDP", 0, 1<<11 | 1<<15})
		})
		t.Run("UDP-local", func(t *testing.T) {
			localService(t, geneve, false, serviceFrontend{"UDP", 1<<5 | 1<<6, 1 << 11})
		})
	}
	if remote {
		for _, cookies := range []bool{false, true} {
			for _, profile := range []string{"Preserve", "Primary", "Secondary"} {
				name := fmt.Sprintf("remote-preserved-client-cookies=%t", cookies)
				if profile != "Preserve" {
					name += "-" + profile
				}
				t.Run(name, func(t *testing.T) {
					remoteService(t, geneve, cookies, serviceFrontend{profile, 1<<5 | 1<<6, 1 << 12})
				})
			}
		}
		for _, udp := range []serviceFrontend{
			{"LoadBalancer", 1<<5 | 1<<6, 1 << 11},
			{"NodePort", 1<<1 | 1<<6, 1<<9 | 1<<11 | 1<<15},
			{"ClusterIP", 1 << 6, 1<<10 | 1<<11 | 1<<15},
		} {
			t.Run("UDP-"+udp.name, func(t *testing.T) { remoteService(t, geneve, false, udp) })
		}
	}
	for _, frontend := range []serviceFrontend{
		{"LocalTenant", 1<<5 | 1<<6, 0},
		{"FastOpen", 1<<5 | 1<<6, 1 << 14},
		{"LoadBalancer", 1<<5 | 1<<6, 0},
		{"NodePort", 1<<1 | 1<<6, 1 << 9},
		{"ClusterIP", 1 << 6, 1 << 10},
	} {
		for _, cookies := range []bool{false, true} {
			if cookies && frontend.name == "FastOpen" {
				continue
			}
			name := "ordinary"
			if cookies {
				name = "forced-cookies"
			}
			t.Run(frontend.name+"/"+name, func(t *testing.T) {
				if remote {
					remoteService(t, geneve, cookies, frontend)
				} else {
					localService(t, geneve, cookies, frontend)
				}
			})
		}
	}
}

func exerciseService(t *testing.T, cookies bool, frontend serviceFrontend, entry, backend *handoffFixture, in, out *ebpf.Collection, router, vip netip.Addr) {
	t.Helper()
	var runtime *ebpf.Collection
	if cookies {
		runtime = forceServiceOrDirectCookies(t, backend)
	}
	if frontend.permission&(1<<12) != 0 {
		router = netip.MustParseAddr("203.0.113.9")
	}
	checkServicePeers(t, frontend, entry, backend, in, out, router, vip)
	if cookies {
		if stats := readCookieForwardStats(t, runtime); stats.Issued < 2 || stats.Bound < 2 {
			t.Fatalf("Service did not prove both cookie children: %+v", stats)
		}
	}
}

func localService(t *testing.T, geneve, cookies bool, frontend serviceFrontend) {
	router := netip.MustParseAddr("198.51.100.1")
	f := newHandoffListenerFixtureWithTunnel(t, tcpModeObject(t, "VTEP_RETURN_SERVICE_CORE_OBJECT"), false, geneve)
	overlay := attachServiceOverlay(t, f, router, geneve)
	vip := netip.MustParseAddr("203.0.113.200")
	proto := u8proto.TCP
	if frontend.permission&(1<<11) != 0 {
		proto = u8proto.UDP
	}
	if frontend.name == "DirectUDP" {
		vip = netip.MustParseAddr(f.pod.ip.String())
	} else {
		putService(t, proto, frontend.flags, overlay, vip, 8443, [4]byte(f.pod.ip.To4()))
	}
	registerServicePod(t, f, overlay)
	exerciseService(t, cookies, frontend, f, f, overlay, overlay, router, vip)
}

func remoteService(t *testing.T, geneve, cookies bool, frontend serviceFrontend) {
	router := netip.MustParseAddr("192.0.2.100")
	backendRouter := netip.MustParseAddr("198.51.100.1")
	object := tcpModeObject(t, "VTEP_RETURN_SERVICE_CORE_OBJECT")
	entry := newHandoffListenerFixtureWithTunnel(t, object, false, geneve)
	backend := newHandoffListenerFixtureWithTunnel(t, object, false, geneve)
	entryPeer := netip.MustParseAddr("192.0.2.9")
	backendPeer := netip.MustParseAddr("192.0.2.10")
	if err := entry.router.Do(func() error {
		_, err := makeLink("h-internal", "192.0.2.9/30", "192.0.2.10/30", backend.router)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ingressOverlay := attachServiceOverlay(t, entry, router, geneve)
	backendOverlay := attachServiceOverlay(t, backend, backendRouter, geneve)
	registerServicePod(t, backend, backendOverlay)
	if frontend.permission&(1<<12) != 0 {
		pair := [2]uint32{wireIP(net.IP(router.AsSlice())), 0}
		other := wireIP(net.ParseIP("192.0.2.101"))
		switch frontend.name {
		case "Primary":
			pair[1] = other
		case "Secondary":
			pair[1], pair[0] = pair[0], other
		}
		for _, coll := range []*ebpf.Collection{ingressOverlay, backendOverlay} {
			if err := coll.Maps["cilium_vtep_svc_ids"].Update(uint32(0), pair, ebpf.UpdateNoExist); err != nil {
				t.Fatal(err)
			}
		}
	}
	backendIP := netip.MustParseAddr(backend.pod.ip.String())
	putServiceIPCache(t, ingressOverlay, backendIP, backendPeer, 1234)
	putServiceIPCache(t, backendOverlay, router, entryPeer, 6)
	putServiceIPCache(t, backend.collection, router, entryPeer, 6) // remote-node
	vip := netip.MustParseAddr("203.0.113.200")
	proto := u8proto.TCP
	if frontend.permission&(1<<11) != 0 {
		proto = u8proto.UDP
	}
	if frontend.name == "DirectUDP" {
		vip = backendIP
	} else {
		putService(t, proto, frontend.flags, ingressOverlay, vip, 8443, backendIP.As4())
	}
	exerciseService(t, cookies, frontend, entry, backend, ingressOverlay, backendOverlay, router, vip)
}

func putServiceIPCache(t *testing.T, collection *ebpf.Collection, inner, outer netip.Addr, identity uint32) {
	t.Helper()
	key := ipcache.NewKey(netip.PrefixFrom(inner, 32), 0)
	value := ipcache.NewValue(identity, outer, 0, 0)
	if err := collection.Maps["cilium_ipcache_v2"].Update(key, value, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

func registerServicePod(t *testing.T, f *handoffFixture, overlay *ebpf.Collection) {
	t.Helper()
	podKey := bpf.NewEndpointKey(netip.MustParseAddr(f.pod.ip.String()), 0)
	pod := lxcmap.EndpointInfo{IfIndex: uint32(f.pod.host.Attrs().Index), LxcID: 7, SecID: 1234}
	copy(pod.MAC[:], f.pod.remote.Attrs().HardwareAddr)
	copy(pod.NodeMAC[:], f.pod.host.Attrs().HardwareAddr)
	if err := overlay.Maps["cilium_lxc"].Update(podKey, pod, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := overlay.Maps["cilium_call_policy"].Update(uint32(pod.LxcID),
		f.collection.Programs["cil_lxc_policy"], ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

func checkServicePeers(t *testing.T, frontend serviceFrontend, entry, backend *handoffFixture,
	entryOverlay, backendOverlay *ebpf.Collection, router, vip netip.Addr,
) {
	t.Helper()
	for i, ns := range entry.peerNS {
		if frontend.name == "DirectUDP" {
			break
		} // fixture already routes the pod
		if err := ns.Do(func() error {
			link := entry.peerVTEP[i]
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index,
				Dst: &net.IPNet{IP: net.IP(vip.AsSlice()), Mask: net.CIDRMask(32, 32)}, Scope: netlink.SCOPE_LINK}); err != nil {
				return err
			}
			return netlink.NeighSet(&netlink.Neigh{LinkIndex: link.Attrs().Index, IP: net.IP(vip.AsSlice()),
				HardwareAddr: entry.nodeVTEP.Attrs().HardwareAddr, State: netlink.NUD_PERMANENT})
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Both peers use the same client tuple for the same VIP. Each flow must
	// receive its own policy identity and translated source port.
	policy := backend.collection.Maps["cilium_policy"]
	type policyKey struct {
		Prefix, Identity    uint32
		Direction, Protocol uint8
		Port                uint16
	}
	servicePolicy := [2]policyKey{{Prefix: 40, Identity: 128}, {Prefix: 40, Identity: 129}}
	if frontend.name == "LocalTenant" {
		servicePolicy[0].Identity = 0x1000011
		servicePolicy[1].Identity = 0x1000012
	}
	port := 8443
	permissions := uint32(1)
	if frontend.name == "DirectUDP" {
		port = 8080
		permissions |= uint32(port-2)<<16 | 2<<2 // upper boundary
		if entry != backend {
			permissions |= 1 << 10
		}
	}
	if entry != backend && frontend.permission&(1<<11) != 0 {
		permissions |= 2
	}
	for i, key := range servicePolicy {
		for _, collection := range []*ebpf.Collection{entryOverlay, backendOverlay} {
			slot := uint32(128 + i)
			policyID := key.Identity
			if frontend.name == "LocalTenant" && collection != backendOverlay {
				policyID += 100
			}
			if err := collection.Maps["cilium_vtep_svc_ids"].Update(slot, [2]uint32{policyID, permissions}, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			var value [8]byte
			copy(value[:], entry.peerVTEP[i].Attrs().HardwareAddr)
			binary.NativeEndian.PutUint16(value[6:], uint16(slot)|frontend.permission)
			if err := collection.Maps["cilium_vtep_peers4"].Update(wireIP(entry.under[i].ip), value, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
		}
		if err := policy.Update(key, [12]byte{}, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	if frontend.permission&(1<<11) != 0 {
		if err := entryOverlay.Maps["cilium_vtep_svc_ids"].Update(^uint32(0), [2]uint32{2, 0}, ebpf.UpdateNoExist); err != nil {
			t.Fatal(err)
		}
		checkServiceUDP(t, entry, backend, entryOverlay, backendOverlay, router, vip, port)
		return
	}
	if frontend.name == "FastOpen" {
		checkFastOpen(t, entry, backend, vip.String()+":8443", 3)
		return
	}
	var ports [2]int
	var clients, servers [2]*net.TCPConn
	for i, ns := range entry.peerNS {
		var client *net.TCPConn
		if err := ns.Do(func() error {
			dialer := net.Dialer{Timeout: 3 * time.Second,
				LocalAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 46200}}
			conn, err := dialer.Dial("tcp4", net.JoinHostPort(vip.String(), "8443"))
			if err == nil {
				client = conn.(*net.TCPConn)
			}
			return err
		}); err != nil {
			backend.dumpCoreStatus(t)
			t.Fatalf("Service connect via peer %d: %v", i, err)
		}
		t.Cleanup(func() { client.Close() })
		backend.listener.SetDeadline(time.Now().Add(3 * time.Second))
		server, err := backend.listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { server.Close() })
		from := server.RemoteAddr().(*net.TCPAddr)
		if !from.IP.Equal(net.IP(router.AsSlice())) || from.Port < 10000 || from.Port > 19999 {
			t.Fatalf("unexpected translated TCP peer, got %s", from)
		}
		if frontend.name == "Primary" && from.Port >= 15000 || frontend.name == "Secondary" && from.Port < 15000 {
			t.Fatalf("preserved Service used the other ingress partition: %d", from.Port)
		}
		if owner := backend.owner(t, server); owner.Origin != 3 || owner.Peer != wireIP(entry.under[i].ip) {
			t.Fatalf("wrong backend socket owner: %+v", owner)
		}
		clients[i], servers[i] = client, server
		ports[i] = from.Port
		transferHandoff(t, client, server, []string{"service-peer-A", "service-peer-B"}[i])
	}
	if ports[0] == ports[1] {
		t.Fatal("identical external tuples got the same backend tuple")
	}
	backend.noPending(t)

	// Close peer A cleanly while leaving the overlapping peer B flow open.
	for _, direction := range [][2]*net.TCPConn{{clients[0], servers[0]}, {servers[0], clients[0]}} {
		if err := direction[0].CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if err := direction[1].SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := direction[1].Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("expected EOF after half-close: %v", err)
		}
	}

	if err := policy.Delete(servicePolicy[0]); err != nil {
		t.Fatal(err)
	}
	expectDenied := func(port int) {
		t.Helper()
		if err := entry.peerNS[0].Do(func() error {
			dialer := net.Dialer{Timeout: 700 * time.Millisecond,
				LocalAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: port}}
			conn, err := dialer.Dial("tcp4", net.JoinHostPort(vip.String(), "8443"))
			if err == nil {
				conn.Close()
				return errors.New("unexpected Service admission")
			}
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				return err
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	expectDenied(46201)
	backend.noPending(t)
	if _, err := io.WriteString(clients[1], "still permitted"); err != nil {
		t.Fatal(err)
	}
	if err := servers[1].SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("still permitted"))
	if _, err := io.ReadFull(servers[1], got); err != nil || string(got) != "still permitted" {
		t.Fatalf("peer B lost policy access when peer A was denied: %v", err)
	}
	testServiceCollection(t, entryOverlay)
	transferHandoff(t, clients[1], servers[1], "active binding after collection")

	if err := policy.Update(servicePolicy[0], [12]byte{}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	var retry net.Conn
	if err := entry.peerNS[0].Do(func() error {
		dialer := net.Dialer{Timeout: 3 * time.Second,
			LocalAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 46201}}
		var err error
		retry, err = dialer.Dial("tcp4", net.JoinHostPort(vip.String(), "8443"))
		return err
	}); err != nil {
		t.Fatalf("reclaimed request could not establish a new binding: %v", err)
	}
	defer retry.Close()
	if err := backend.listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	accepted, err := backend.listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	transferHandoff(t, retry.(*net.TCPConn), accepted, "new lifetime after reclamation")

	// Admission may change across an agent restart without rebinding a live flow.
	gateways := entryOverlay.Maps["cilium_vtep_peers4"]
	gateway := wireIP(entry.under[0].ip)
	var active [8]byte
	if err := gateways.Lookup(gateway, &active); err != nil {
		t.Fatal(err)
	}
	drained := active
	binary.NativeEndian.PutUint16(drained[6:], binary.NativeEndian.Uint16(active[6:])|1<<8)
	if err := gateways.Update(gateway, drained, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	expectDenied(46203)
	transferHandoff(t, retry.(*net.TCPConn), accepted, "established during drain")
	if err := gateways.Update(gateway, active, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}

	if entry != backend {
		// Both tenant policies now allow traffic. A mismatched relay must
		// nevertheless be refused before the backend accepts a child.
		peers := backendOverlay.Maps["cilium_vtep_peers4"]
		key := wireIP(entry.under[0].ip)
		var original [8]byte
		if err := peers.Lookup(key, &original); err != nil {
			t.Fatal(err)
		}
		wrong := original
		binary.NativeEndian.PutUint16(wrong[6:], uint16(129)|frontend.permission)
		if err := peers.Update(key, wrong, ebpf.UpdateExist); err != nil {
			t.Fatal(err)
		}
		expectDenied(46202)
		if err := peers.Update(key, original, ebpf.UpdateExist); err != nil {
			t.Fatal(err)
		}
		backend.noPending(t)
		transferHandoff(t, clients[1], servers[1], "unaffected tenant after relay mismatch")
	}
}

type serviceReplyKey struct {
	Backend, Router         [4]byte
	BackendPort, RouterPort [2]byte
}

type serviceBinding struct {
	Request                                        [24]byte
	BackendNode, ClientISN                         [4]byte
	Lifecycle, ClientFIN, BackendFIN, SocketCookie uint64
	SynBytes, Pad                                  uint32
}

func testServiceCollection(t *testing.T, overlay *ebpf.Collection) {
	t.Helper()
	forward := overlay.Maps["cilium_vtep_svc_fwd4"]
	reverse := overlay.Maps["cilium_vtep_svc_rev4"]
	spec, err := ebpf.LoadCollectionSpec(tcpModeObject(t, "VTEP_RETURN_RUNTIME_OBJECT"))
	if err != nil {
		t.Fatal(err)
	}
	for key := range spec.Programs {
		if key != "cil_vtep_collect" {
			delete(spec.Programs, key)
		}
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	collector, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{"cilium_vtep_svc_fwd4": forward, "cilium_vtep_svc_rev4": reverse},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	collect := func() {
		t.Helper()
		if ret, _, err := collector.Programs["cil_vtep_collect"].Test(make([]byte, 64)); err != nil || ret != 0 {
			t.Fatalf("Service collector returned %d: %v", ret, err)
		}
	}

	// Collection must leave both quiet-period reservations and the active
	// connection alone. Advance only the two observed deadlines to exercise
	// expiry without waiting for the production quiet interval in the VM.
	collect()
	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
		t.Fatal(err)
	}
	const opening, finAcked = uint64(1 << 63), uint64(1 << 33)
	now := uint64(clock.Nano())
	var (
		key     serviceReplyKey
		binding serviceBinding
		expired = make(map[serviceReplyKey]serviceBinding)
		active  int
	)
	iter := reverse.Iterate()
	for iter.Next(&key, &binding) {
		state := binding.Lifecycle
		if state == 0 {
			if binding.BackendNode == [4]byte{} && binding.SocketCookie == 0 {
				t.Fatal("active local binding has no passive child")
			}
			active++
			continue
		}
		if deadline := state &^ opening; deadline < now+uint64(110*time.Second) ||
			deadline > now+uint64(121*time.Second) {
			t.Fatalf("binding has unexpected quiet deadline: %d", deadline)
		}
		if state&opening == 0 && binding.SocketCookie == 0 && (binding.ClientFIN&finAcked == 0 || binding.BackendFIN&finAcked == 0) {
			t.Fatal("closing binding was missing an acknowledged FIN")
		}
		binding.Lifecycle = state&opening | (now - 1)
		expired[key] = binding
	}
	if err := iter.Err(); err != nil {
		t.Fatal(err)
	}
	if len(expired) != 2 || active != 1 {
		t.Fatalf("expected two quiet bindings and one active binding, got %d and %d", len(expired), active)
	}
	for key, binding := range expired {
		if err := reverse.Update(key, binding, ebpf.UpdateExist); err != nil {
			t.Fatal(err)
		}
	}
	collect()
	collect()
	for key, binding := range expired {
		var value [8]byte
		if err := reverse.Lookup(key, &serviceBinding{}); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("reverse reservation survived collection: %v", err)
		}
		if err := forward.Lookup(binding.Request, &value); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("forward reservation survived collection: %v", err)
		}
	}
}

func attachServiceOverlay(t *testing.T, f *handoffFixture, router netip.Addr, geneve bool) *ebpf.Collection {
	protocol := uint8(1)
	if geneve {
		protocol = 2
	}
	t.Helper()
	spec, err := ebpf.LoadCollectionSpec(tcpModeObject(t, "VTEP_RETURN_SERVICE_OVERLAY_OBJECT"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	for _, p := range spec.Programs {
		p.Type, p.AttachType = ebpf.SchedCLS, ebpf.AttachNone
	}
	var mac [8]byte
	copy(mac[:], f.nodeVTEP.Attrs().HardwareAddr)
	for name, value := range map[string]any{
		"service_tunnel_ifindex":           uint32(f.nodeVTEP.Attrs().Index),
		"__config_vtep_mask":               wireIP(net.ParseIP("255.255.255.0")),
		"__config_interface_mac":           mac,
		"__config_enable_bpf_host_routing": true,
		"__config_enable_nodeport":         true,
		"__config_enable_vtep":             true,
		"__config_tunnel_protocol":         protocol,
		"__config_router_ipv4":             router.As4(),
	} {
		if err := spec.Variables[name].Set(value); err != nil {
			t.Fatalf("configure %s: %v", name, err)
		}
	}
	replacements := make(map[string]*ebpf.Map)
	for _, name := range []string{"cilium_vtep_map", "cilium_vtep_peers4", "cilium_vtep_svc_fwd4", "cilium_vtep_svc_rev4", "cilium_vtep_svc_ids", "vtep_events"} {
		replacements[name] = f.collection.Maps[name]
	}
	overlay, commit, err := bpf.LoadCollection(slog.New(slog.NewTextHandler(io.Discard, nil)), spec,
		&bpf.CollectionOptions{CollectionOptions: ebpf.CollectionOptions{MapReplacements: replacements}})
	if err != nil {
		t.Fatalf("load Service overlay: %+v", err)
	}
	t.Cleanup(overlay.Close)
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if err := f.attachments["handoff_from_overlay"].Update(overlay.Programs["cil_from_overlay"]); err != nil {
		t.Fatal(err)
	}
	if err := f.router.Do(func() error {
		egress, err := link.AttachTCX(link.TCXOptions{
			Interface: f.nodeVTEP.Attrs().Index,
			Program:   overlay.Programs["cil_to_overlay"],
			Attach:    ebpf.AttachTCXEgress,
		})
		if err == nil {
			t.Cleanup(func() { egress.Close() })
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return overlay
}

func putService(t *testing.T, proto u8proto.U8proto, lbFlags uint8, overlay *ebpf.Collection, vip netip.Addr, port uint16, backend [4]byte) {
	t.Helper()
	svc := overlay.Maps["cilium_lb4_services_v2"]
	key := lbmaps.Service4Key{Address: vip.As4(), Port: wire16(port), Proto: uint8(proto)}
	if err := svc.Update(key, lbmaps.Service4Value{Count: 1, RevNat: 1, Flags: lbFlags}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	key.BackendSlot = 1
	if err := svc.Update(key, lbmaps.Service4Value{BackendID: 1, RevNat: 1}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := overlay.Maps["cilium_lb4_backends_v3"].Update(uint32(1),
		lbmaps.Backend4ValueV3{Address: backend, Port: wire16(8080), Proto: proto}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

// Both network namespaces send from the same IP:port. A connected UDP
// socket also rejects a reply whose source has not been restored to the VIP.
func checkServiceUDP(t *testing.T, f, backend *handoffFixture, overlay, backendOverlay *ebpf.Collection, router, vip netip.Addr, destinationPort int) {
	t.Helper()
	var server *net.UDPConn
	if err := backend.podNS.Do(func() error {
		var err error
		server, err = net.ListenUDP("udp4", &net.UDPAddr{IP: backend.pod.ip, Port: 8080})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	dial := func(i, port int) *net.UDPConn {
		var client *net.UDPConn
		if err := f.peerNS[i].Do(func() error {
			var err error
			client, err = net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: port}, &net.UDPAddr{IP: vip.AsSlice(), Port: destinationPort})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		return client
	}
	exchange := func(c *net.UDPConn, b byte) int {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		if err := server.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		var buf [8]byte
		n, src, err := server.ReadFromUDP(buf[:])
		if err != nil || n != 1 || buf[0] != b || !src.IP.Equal(net.IP(router.AsSlice())) {
			t.Fatalf("UDP ingress and translation failed: %v", err)
		}
		if _, err := server.WriteToUDP([]byte{b + 1}, src); err != nil {
			t.Fatal(err)
		}
		if n, err = c.Read(buf[:]); err != nil || n != 1 || buf[0] != b+1 {
			t.Fatalf("wrong UDP return path: %v", err)
		}
		return src.Port
	}
	a, b := dial(0, 46200), dial(1, 46200)
	first := exchange(a, 1)
	if second := exchange(b, 3); second == first || first >= 15000 || second >= 15000 {
		t.Fatal("UDP translation collision or TCP reserve used")
	}
	if _, err := dial(0, 46202).Write([]byte{9}); err != nil {
		t.Fatal(err)
	}
	server.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, _, err := server.ReadFromUDP(make([]byte, 8)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("UDP quota exceeded: %v", err)
	}
	if exchange(a, 4) != first {
		t.Fatal("UDP pressure displaced an existing binding")
	}
	ids := overlay.Maps["cilium_vtep_svc_ids"]
	var budget [2]uint32
	if err := ids.Lookup(^uint32(0), &budget); err != nil || budget != [2]uint32{2, 2} {
		t.Fatalf("incorrect UDP quota: %v %v", budget, err)
	}
	// Reopen capacity so that the later drain denial cannot pass on quota alone.
	if err := ids.Update(^uint32(0), [2]uint32{3, 2}, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	if f != backend {
		// Revoking either side must block delivery even for a cached tuple.
		for _, side := range []*ebpf.Collection{backendOverlay, overlay} {
			ids := side.Maps["cilium_vtep_svc_ids"]
			var old [2]uint32
			if err := ids.Lookup(uint32(128), &old); err != nil {
				t.Fatal(err)
			}
			if err := ids.Update(uint32(128), [2]uint32{128, old[1] &^ 2}, ebpf.UpdateExist); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Write([]byte{9}); err != nil {
				t.Fatal(err)
			}
			if err := server.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			var buf [8]byte
			if _, _, err := server.ReadFromUDP(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("remote UDP delivered without permission: %v", err)
			}
			if err := ids.Update(uint32(128), old, ebpf.UpdateExist); err != nil {
				t.Fatal(err)
			}
			if exchange(a, 10) != first {
				t.Fatal("permission check replaced reservation")
			}
		}
	}
	peers := overlay.Maps["cilium_vtep_peers4"]
	k := wireIP(f.under[0].ip)
	var v [8]byte
	if err := peers.Lookup(k, &v); err != nil {
		t.Fatal(err)
	}
	binary.NativeEndian.PutUint16(v[6:], binary.NativeEndian.Uint16(v[6:])|1<<8)
	if err := peers.Update(k, v, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	if exchange(a, 5) != first {
		t.Fatal("drain replaced existing UDP reservation")
	}
	if _, err := dial(0, 46201).Write([]byte{7}); err != nil {
		t.Fatal(err)
	}
	if err := server.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	if _, _, err := server.ReadFromUDP(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("UDP admission during drain: %v", err)
	}
}
