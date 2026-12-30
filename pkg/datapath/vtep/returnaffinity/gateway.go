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
	return hive.NewScriptCmds(map[string]script.Cmd{"vtep/gateway": script.Command(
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
			var value [64]byte
			var local, remote, quiet, unconfirmed, udp int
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
				case state>>62 != 0:
					unconfirmed++
				case state > 2:
					quiet++
				}
			}
			if err := it.Err(); err != nil {
				return nil, err
			}
			s.Logf("Service sample: local=%d remote=%d pending=%d quiet=%d udp=%d (not proof of socket drain)\n", local, remote, unconfirmed, quiet, udp)
			return nil, nil
		})})
}
