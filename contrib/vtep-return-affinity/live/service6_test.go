// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package live

import (
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// Both VTEPs originate identical IPv6 tuples. The backend must see distinct
// return ports, and each connected client must see the original frontend.
func (f *handoffFixture) checkServices6(t *testing.T, client, pod net.IP) {
	t.Helper()
	vip := net.ParseIP("2001:db8::b")
	const port = 46000
	f.policy(t, port, 3)
	var clients, servers [2]*net.TCPConn
	for i, ns := range f.peerNS {
		if err := ns.Do(func() error {
			idx := f.peerVTEP[i].Attrs().Index
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: idx, Dst: &net.IPNet{IP: vip, Mask: net.CIDRMask(128, 128)}, Src: client, Scope: netlink.SCOPE_LINK}); err != nil {
				return err
			}
			if err := netlink.NeighSet(&netlink.Neigh{LinkIndex: idx, IP: vip, HardwareAddr: f.nodeVTEP.Attrs().HardwareAddr, State: netlink.NUD_PERMANENT}); err != nil {
				return err
			}
			d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: client, Port: port}}
			conn, err := d.Dial("tcp6", net.JoinHostPort(vip.String(), "8443"))
			if err == nil {
				clients[i] = conn.(*net.TCPConn)
			}
			return err
		}); err != nil {
			t.Fatalf("TCP VIP: %v; counters=%+v", err, f.counts(t))
		}
		defer clients[i].Close()
		f.listener.SetDeadline(time.Now().Add(3 * time.Second))
		server, err := f.listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		servers[i] = server
		if !server.RemoteAddr().(*net.TCPAddr).IP.Equal(client) || f.owner(t, server).Peer != wireIP(f.under[i].ip) {
			t.Fatal("wrong IPv6 Service client or peer")
		}
	}
	if servers[0].RemoteAddr().String() == servers[1].RemoteAddr().String() {
		t.Fatal("TCP VIP translated clients collide")
	}
	for _, i := range []int{1, 0, 1} {
		transferHandoff(t, clients[i], servers[i], fmt.Sprintf("vip-%d", i))
	}

	var backend *net.UDPConn
	if err := f.podNS.Do(func() error {
		var err error
		backend, err = net.ListenUDP("udp6", &net.UDPAddr{IP: pod, Port: 8080})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var udp [2]*net.UDPConn
	for i, ns := range f.peerNS {
		if err := ns.Do(func() error {
			var err error
			udp[i], err = net.ListenUDP("udp6", &net.UDPAddr{IP: client, Port: port})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		defer udp[i].Close()
	}
	targets := []*net.UDPAddr{{IP: vip, Port: 8443}, {IP: pod, Port: 8080}}
	var remotes [2][2]*net.UDPAddr
	seen := map[int]bool{}
	for j, dst := range targets {
		for i, c := range udp {
			payload := fmt.Sprintf("udp-%d-%d", j, i)
			if _, err := c.WriteToUDP([]byte(payload), dst); err != nil {
				t.Fatal(err)
			}
			src := read6(t, backend, payload)
			if !src.IP.Equal(client) || seen[src.Port] {
				t.Fatalf("UDP collision or lost client: %v", src)
			}
			seen[src.Port] = true
			remotes[j][i] = src
		}
	}
	for _, j := range []int{1, 0, 1} {
		for _, i := range []int{1, 0} {
			payload := fmt.Sprintf("reply-%d-%d", j, i)
			if _, err := backend.WriteToUDP([]byte(payload), remotes[j][i]); err != nil {
				t.Fatal(err)
			}
			if src := read6(t, udp[i], payload); !src.IP.Equal(targets[j].IP) || src.Port != targets[j].Port {
				t.Fatalf("wrong UDP frontend %v", src)
			}
		}
	}
	deny := func(c *net.UDPConn) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		var b [32]byte
		if n, _, err := c.ReadFromUDP(b[:]); n != 0 || !os.IsTimeout(err) {
			t.Fatalf("denied datagram: %d bytes, %v", n, err)
		}
	}
	f.policy(t, port, 1)
	if _, err := backend.WriteToUDP([]byte("blocked"), remotes[0][0]); err != nil {
		t.Fatal(err)
	}
	deny(udp[0])
	f.policy(t, port, 2)
	if _, err := udp[0].WriteToUDP([]byte("blocked"), targets[0]); err != nil {
		t.Fatal(err)
	}
	deny(backend)
	f.policy(t, port, 3)
	if _, err := udp[0].WriteToUDP([]byte("retry"), targets[0]); err != nil {
		t.Fatal(err)
	}
	if src := read6(t, backend, "retry"); src.Port != remotes[0][0].Port {
		t.Fatal("UDP binding changed on retry")
	}
}

func read6(t *testing.T, c *net.UDPConn, want string) *net.UDPAddr {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [64]byte
	n, src, err := c.ReadFromUDP(b[:])
	if err != nil || string(b[:n]) != want {
		t.Fatalf("want %q got %q: %v", want, b[:n], err)
	}
	return src
}
