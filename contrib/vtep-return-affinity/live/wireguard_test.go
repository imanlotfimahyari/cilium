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
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/testutils"
)

// Only the WireGuard interfaces move into the VTEP namespaces. The UDP
// sockets stay in the isolated physical namespaces in which they were born.
// Neither overlay endpoint has a route to the other via the physical veth.
func makeEncryptedLink(wire [2]*netns.NetNS, router, peer *netns.NetNS, i int, addresses [2]string) (fixtureLink, error) {
	ends := [2]*netns.NetNS{router, peer}
	name := fmt.Sprintf("wg-vtep%d", i)
	physical := [2]string{"198.18.0.1", "198.18.0.2"}
	if err := wire[0].Do(func() error {
		_, err := makeLink("wg-wire", physical[0]+"/30", physical[1]+"/30", wire[1])
		return err
	}); err != nil {
		return fixtureLink{}, err
	}
	var priv [2]wgtypes.Key
	var addr [2]*netlink.Addr
	for j := range ends {
		var err error
		priv[j], err = wgtypes.GeneratePrivateKey()
		if err != nil {
			return fixtureLink{}, err
		}
		addr[j], err = netlink.ParseAddr(addresses[j])
		if err != nil {
			return fixtureLink{}, err
		}
	}
	port := 51820
	var dev [2]netlink.Link
	for j, ns := range ends {
		if err := wire[j].Do(func() error {
			link := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: 1400}, LinkType: "wireguard"}
			if err := netlink.LinkAdd(link); err != nil {
				return err
			}
			return netlink.LinkSetNsFd(link, ns.FD())
		}); err != nil {
			return fixtureLink{}, err
		}
		if err := ns.Do(func() error {
			var err error
			dev[j], err = netlink.LinkByName(name)
			if err != nil {
				return err
			}
			wg, err := wgctrl.New()
			if err != nil {
				return err
			}
			defer wg.Close()
			cfg := wgtypes.Config{PrivateKey: &priv[j], ListenPort: &port, ReplacePeers: true, Peers: []wgtypes.PeerConfig{{
				PublicKey: priv[1-j].PublicKey(), Endpoint: &net.UDPAddr{IP: net.ParseIP(physical[1-j]), Port: port},
				AllowedIPs: []net.IPNet{{IP: addr[1-j].IP.To4(), Mask: net.CIDRMask(32, 32)}}, ReplaceAllowedIPs: true,
			}}}
			if err := wg.ConfigureDevice(name, cfg); err != nil {
				return err
			}
			if err := netlink.AddrAdd(dev[j], addr[j]); err != nil {
				return err
			}
			return netlink.LinkSetUp(dev[j])
		}); err != nil {
			return fixtureLink{}, err
		}
	}
	return fixtureLink{dev[0], dev[1], addr[1].IP.To4()}, nil
}

func TestPrivilegedWireGuardVTEP(t *testing.T) {
	testutils.PrivilegedTest(t)
	if os.Getenv("VTEP_RETURN_ISOLATED_VM") != "1" || os.Getenv("VTEP_RUN_WIREGUARD") != "1" {
		t.Skip("requires --wireguard-underlay in isolated VM")
	}
	object := tcpModeObject(t, "VTEP_RETURN_CORE_OBJECT")
	t.Setenv("VTEP_FIXTURE_WG_LINK", "1")
	for _, geneve := range []bool{false, true} {
		t.Run(fmt.Sprintf("geneve=%t", geneve), func(t *testing.T) {
			f := newHandoffListenerFixtureWithTunnel(t, object, false, geneve)
			var clients, servers [2]*net.TCPConn
			for i := range clients {
				clients[i], servers[i] = f.connect(t, i, 45600+i)
				if f.owner(t, servers[i]).Peer != wireIP(f.under[i].ip) {
					t.Fatal("wrong encrypted peer")
				}
				transferHandoff(t, clients[i], servers[i], "encrypted reply")
			}
			if err := f.router.Do(func() error {
				wg, err := wgctrl.New()
				if err != nil {
					return err
				}
				defer wg.Close()
				for i, link := range f.under {
					if link.host.Type() != "wireguard" {
						return fmt.Errorf("unexpected underlay")
					}
					device, err := wg.Device(link.host.Attrs().Name)
					if err != nil {
						return err
					}
					if len(device.Peers) != 1 || device.Peers[0].LastHandshakeTime.IsZero() || device.Peers[0].ReceiveBytes == 0 || device.Peers[0].TransmitBytes == 0 {
						return fmt.Errorf("missing WireGuard transfer evidence")
					}
					if i == 0 {
						if err := wg.ConfigureDevice(device.Name, wgtypes.Config{ReplacePeers: true}); err != nil {
							return err
						}
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := servers[0].Write([]byte("blocked")); err != nil {
				t.Fatal(err)
			}
			clients[0].SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if n, err := clients[0].Read(b[:]); n != 0 || !os.IsTimeout(err) {
				t.Fatal("revoked peer did not time out", err)
			}
			transferHandoff(t, clients[1], servers[1], "other peer remains connected")
		})
	}
}
