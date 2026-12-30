// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive"
	"github.com/cilium/hive/script"
)

// Store operator intent and the effective admission bit in a single pinned
// value. BPF only consumes peerDrain; configuration and manual holds are additive.
func (c *Controller) admissionValue(p Peer, got [8]byte, action string) ([8]byte, error) {
	want := c.peerValue(p)
	old := binary.NativeEndian.Uint16(got[6:])
	flags := binary.NativeEndian.Uint16(want[6:])
	manual := old&peerManualDrain != 0
	if string(got[:6]) != string(want[:6]) || (old^flags) & ^(peerDrain|peerManualDrain) != 0 || (manual && old&peerDrain == 0) {
		return got, fmt.Errorf("pinned VTEP peer changed outside the controller")
	}
	switch action {
	case "drain":
		manual = true
	case "resume":
		manual = false
	case "restore", "status":
	default:
		return got, fmt.Errorf("expected drain, resume or status")
	}
	if manual {
		flags |= peerManualDrain | peerDrain
	}
	binary.NativeEndian.PutUint16(want[6:], flags)
	return want, nil
}

func (c *Controller) gateway(action string, addr [4]byte) (uint16, *ebpf.Map, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.runtimeReady || c.closed || c.gcErr != nil || c.bundle == nil {
		return 0, nil, fmt.Errorf("VTEP runtime unavailable")
	}
	i := slices.IndexFunc(c.peers, func(p Peer) bool { return p.Address == addr })
	if i < 0 {
		return 0, nil, fmt.Errorf("unknown VTEP peer")
	}
	key := binary.NativeEndian.Uint32(addr[:])
	m := c.bundle.maps[SocketPeerMap]
	var old [8]byte
	if err := m.Lookup(key, &old); err != nil {
		return 0, nil, err
	}
	p := c.peers[i]
	expected, err := c.admissionValue(p, old, "status")
	if err != nil || expected != old {
		return 0, nil, fmt.Errorf("inconsistent pinned gateway configuration")
	}
	next, err := c.admissionValue(p, old, action)
	if err != nil {
		return 0, nil, err
	}
	if next != old {
		if err := m.Update(key, next, ebpf.UpdateExist); err != nil {
			return 0, nil, err
		}
	}
	flags := binary.NativeEndian.Uint16(next[6:])
	if action != "status" {
		return flags, nil, nil
	}
	// Never hold the endpoint lifecycle lock while scanning a busy map.
	rev, err := c.bundle.maps[ServiceReverseMap].Clone()
	return flags, rev, err
}

func gatewayCommands(c *Controller) hive.ScriptCmdsOut {
	if !c.Enabled() {
		return hive.NewScriptCmds(nil)
	}
	return hive.NewScriptCmds(map[string]script.Cmd{
		"vtep/retire-remote": script.Command(script.CmdUsage{
			Summary: "Quarantine remote TCP or permanent UDP bindings after independently confirming endpoint retirement",
			Args:    "PEER NODE POD confirm-retired|confirm-udp-retired",
		}, func(s *script.State, args ...string) (script.WaitFunc, error) {
			request, err := retirementRequest(args)
			if err != nil {
				return nil, err
			}
			marked, err := c.quarantineRemote(request)
			if err == nil {
				s.Logf("quarantined=%d; allow at least 120 seconds of quiet before reuse\n", marked)
			}
			return nil, err
		}),
		"vtep/gateway": script.Command(
			script.CmdUsage{Summary: "Change node-local VTEP admission or sample Service reservations", Args: "drain|resume|status PEER_IPV4"},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				if len(args) != 2 || (args[0] != "status" && args[0] != "drain" && args[0] != "resume") {
					return nil, fmt.Errorf("expected drain|resume|status PEER_IPV4")
				}
				ip, err := netip.ParseAddr(args[1])
				if err != nil || !ip.Is4() {
					return nil, fmt.Errorf("expected IPv4 peer")
				}
				flags, rev, err := c.gateway(args[0], ip.As4())
				if err != nil {
					return nil, err
				}
				s.Logf("draining=%t manual=%t\n", flags&peerDrain != 0, flags&peerManualDrain != 0)
				if rev == nil {
					return nil, nil
				}
				defer rev.Close()
				var key [12]byte
				var value [72]byte
				var local, remote, quiet, unconfirmed, udp, permanentRemoteUDP, remoteClosing int
				it := rev.Iterate()
				for it.Next(&key, &value) {
					if err := s.Context().Err(); err != nil {
						return nil, err
					}
					if [4]byte(value[:4]) != ip.As4() {
						continue
					}
					if [4]byte(value[24:28]) == [4]byte{} {
						local++
					} else {
						remote++
					}
					state := binary.NativeEndian.Uint64(value[32:40])
					switch {
					case value[22] == 17:
						udp++
						if state == 0 && [4]byte(value[24:28]) != [4]byte{} {
							permanentRemoteUDP++
						}
					case incompleteRemoteClose(value):
						remoteClosing++
					case state>>62 != 0:
						unconfirmed++
					case state > 2:
						quiet++
					}
				}
				if err := it.Err(); err != nil {
					return nil, err
				}
				s.Logf("Service sample: local=%d remote=%d pending=%d quiet=%d udp=%d permanent_remote_udp=%d incomplete_remote_fin=%d (not proof of socket drain)\n", local, remote, unconfirmed, quiet, udp, permanentRemoteUDP, remoteClosing)
				return nil, nil
			})})
}

// The test-run skb carries the three addresses after the Ethernet header.
// The kernel writes the count at offset 28. No packet is transmitted.
func retirementRequest(args []string) ([64]byte, error) {
	var request [64]byte
	if len(args) != 4 || (args[3] != "confirm-retired" && args[3] != "confirm-udp-retired") {
		return request, fmt.Errorf("expected PEER NODE POD confirm-retired|confirm-udp-retired")
	}
	for i, raw := range args[:3] {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
			return request, fmt.Errorf("expected exact unicast IPv4 address")
		}
		copy(request[16+4*i:], ip.AsSlice())
	}
	// A TCP-only program must see an invalid node for UDP requests.
	if args[3] == "confirm-udp-retired" {
		copy(request[32:36], request[20:24])
		clear(request[20:24])
	}
	return request, nil
}

func (c *Controller) quarantineRemote(request [64]byte) (uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.runtimeReady || c.closed || c.gcErr != nil || c.retireRemote == nil {
		return 0, fmt.Errorf("VTEP runtime unavailable")
	}
	addr := [4]byte(request[16:20])
	i := slices.IndexFunc(c.peers, func(p Peer) bool { return p.Address == addr })
	if i < 0 {
		return 0, fmt.Errorf("unknown VTEP peer")
	}
	var got [8]byte
	if err := c.bundle.maps[SocketPeerMap].Lookup(binary.NativeEndian.Uint32(addr[:]), &got); err != nil {
		return 0, err
	}
	want, err := c.admissionValue(c.peers[i], got, "status")
	if err != nil || got != want || binary.NativeEndian.Uint16(got[6:])&peerDrain == 0 {
		return 0, fmt.Errorf("requires a verified draining gateway")
	}
	ret, out, err := c.retireRemote.Test(request[:])
	if err != nil {
		return 0, err
	}
	if ret != 0 || len(out) < 32 {
		return 0, fmt.Errorf("remote quarantine did not complete; check gateway status")
	}
	return binary.NativeEndian.Uint32(out[28:]), nil
}

// A partial FIN exchange can be a healthy half-close. Report it, never
// use the sample as evidence to release a live tuple.
func incompleteRemoteClose(v [72]byte) bool {
	return v[22] == 6 && [4]byte(v[24:28]) != [4]byte{} &&
		binary.NativeEndian.Uint64(v[32:40]) == 0 &&
		(binary.NativeEndian.Uint64(v[40:48])|binary.NativeEndian.Uint64(v[48:56]))&(1<<32) != 0
}
