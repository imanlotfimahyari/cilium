// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission

package live

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/bpf"
	lbmaps "github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/maps/ipcache"
	"github.com/cilium/cilium/pkg/maps/lxcmap"
	"github.com/cilium/cilium/pkg/u8proto"
)

func TestPrivilegedGeneveLocalService(t *testing.T) {
	router := netip.MustParseAddr("198.51.100.1")
	f := newHandoffListenerFixtureWithTunnel(t, tcpModeObject(t, "VTEP_RETURN_SERVICE_CORE_OBJECT"), false, true)
	overlay := attachServiceOverlay(t, f, router)
	vip := netip.MustParseAddr("203.0.113.200")
	putService(t, overlay, vip, 8443, [4]byte(f.pod.ip.To4()))
	registerServicePod(t, f, overlay)
	checkServicePeers(t, f, f, router, vip)
}

func TestPrivilegedGeneveRemoteService(t *testing.T) {
	router := netip.MustParseAddr("192.0.2.100")
	backendRouter := netip.MustParseAddr("198.51.100.1")
	object := tcpModeObject(t, "VTEP_RETURN_SERVICE_CORE_OBJECT")
	entry := newHandoffListenerFixtureWithTunnel(t, object, false, true)
	backend := newHandoffListenerFixtureWithTunnel(t, object, false, true)
	entryPeer := netip.MustParseAddr("192.0.2.9")
	backendPeer := netip.MustParseAddr("192.0.2.10")
	if err := entry.router.Do(func() error {
		_, err := makeLink("h-internal", "192.0.2.9/30", "192.0.2.10/30", backend.router)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ingressOverlay := attachServiceOverlay(t, entry, router)
	backendOverlay := attachServiceOverlay(t, backend, backendRouter)
	registerServicePod(t, backend, backendOverlay)
	backendIP := netip.MustParseAddr(backend.pod.ip.String())
	putServiceIPCache(t, ingressOverlay, backendIP, backendPeer, 1234)
	putServiceIPCache(t, backend.collection, router, entryPeer, 6) // remote-node
	vip := netip.MustParseAddr("203.0.113.200")
	putService(t, ingressOverlay, vip, 8443, backendIP.As4())
	checkServicePeers(t, entry, backend, router, vip)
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

func checkServicePeers(t *testing.T, entry, backend *handoffFixture, router, vip netip.Addr) {
	t.Helper()
	for i, ns := range entry.peerNS {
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

	// Both peers use exactly the same client tuple for the same VIP. Their
	// translated source ports and returned application data must stay separate.
	// Require the external world identity even when the request was relayed
	// from a node whose router address has the remote-node identity.
	policy := backend.collection.Maps["cilium_policy"]
	world := struct {
		Prefix, Identity    uint32
		Direction, Protocol uint8
		Port                uint16
	}{Prefix: 40, Identity: 2, Direction: 0}
	if err := policy.Update(world, [12]byte{}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	var ports [2]int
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
			t.Fatalf("expected ingress router SNAT, got %s", from)
		}
		if owner := backend.owner(t, server); owner.Origin != 1 || owner.Peer != 0 {
			t.Fatalf("wrong backend socket owner: %+v", owner)
		}
		ports[i] = from.Port
		transferHandoff(t, client, server, []string{"service-peer-A", "service-peer-B"}[i])
	}
	if ports[0] == ports[1] {
		t.Fatal("identical external tuples got the same backend tuple")
	}
	backend.noPending(t)

	if err := policy.Delete(world); err != nil {
		t.Fatal(err)
	}
	if err := entry.peerNS[0].Do(func() error {
		dialer := net.Dialer{Timeout: 700 * time.Millisecond,
			LocalAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 46201}}
		conn, err := dialer.Dial("tcp4", net.JoinHostPort(vip.String(), "8443"))
		if err == nil {
			conn.Close()
			return errors.New("a new Service connection bypassed backend ingress policy")
		}
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	backend.noPending(t)
}

func attachServiceOverlay(t *testing.T, f *handoffFixture, router netip.Addr) *ebpf.Collection {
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
		"__config_interface_mac":           mac,
		"__config_enable_bpf_host_routing": true,
		"__config_enable_nodeport":         true,
		"__config_enable_vtep":             true,
		"__config_tunnel_protocol":         uint8(2),
		"__config_router_ipv4":             router.As4(),
	} {
		if err := spec.Variables[name].Set(value); err != nil {
			t.Fatalf("configure %s: %v", name, err)
		}
	}
	replacements := make(map[string]*ebpf.Map)
	for _, name := range []string{"cilium_vtep_peers4", "cilium_vtep_svc_fwd4", "cilium_vtep_svc_rev4"} {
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

func putService(t *testing.T, overlay *ebpf.Collection, vip netip.Addr, port uint16, backend [4]byte) {
	t.Helper()
	svc := overlay.Maps["cilium_lb4_services_v2"]
	key := lbmaps.Service4Key{Address: vip.As4(), Port: wire16(port), Proto: uint8(u8proto.TCP)}
	const lbFlags = (1 << 5) | (1 << 6) // LoadBalancer and routable
	if err := svc.Update(key, lbmaps.Service4Value{Count: 1, RevNat: 1, Flags: lbFlags}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	key.BackendSlot = 1
	if err := svc.Update(key, lbmaps.Service4Value{BackendID: 1, RevNat: 1}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := overlay.Maps["cilium_lb4_backends_v3"].Update(uint32(1),
		lbmaps.Backend4ValueV3{Address: backend, Port: wire16(8080), Proto: u8proto.TCP}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}
