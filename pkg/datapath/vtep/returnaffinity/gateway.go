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
		"vtep/close-relay": c.closeCommand(),
		"vtep/workload-drain": script.Command(script.CmdUsage{
			Summary: "Fence new registrations or verify namespace and ownership drain",
			Args:    "begin|status|end",
		}, func(s *script.State, args ...string) (script.WaitFunc, error) {
			if len(args) != 1 {
				return nil, fmt.Errorf("expected begin, status or end")
			}
			msg, err := c.workloadDrain(args[0])
			if msg != "" {
				s.Logf("%s\n", msg)
			}
			return nil, err
		}),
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

// replacement admits one additional, held IP. Never re-key socket ownership
// or remove an old address while delayed packets may still refer to it.
func (c *Controller) replacement(j socketJournal) (Peer, Peer, error) {
	bad := fmt.Errorf("gateway staging requires one held addition and one held matching predecessor")
	if !j.Initialized || j.PendingMAC != nil || len(c.peers) != len(j.Peers)+1 ||
		(j.PendingAdd != nil && !slices.Equal(j.PendingAdd, c.peers)) {
		return Peer{}, Peer{}, bad
	}
	var next, old Peer
	i := 0
	for _, p := range c.peers {
		if i < len(j.Peers) && p == j.Peers[i] {
			i++
			continue
		}
		if next != (Peer{}) || !c.draining[p.Address] {
			return Peer{}, Peer{}, bad
		}
		next = p
	}
	if i != len(j.Peers) {
		return Peer{}, Peer{}, bad
	}
	for _, p := range j.Peers {
		if p.Address == next.Address {
			return Peer{}, Peer{}, bad
		}
		q := p
		q.Address, q.MAC = next.Address, next.MAC
		if q == next && c.draining[p.Address] {
			if old != (Peer{}) {
				return Peer{}, Peer{}, bad
			}
			old = p
		}
	}
	if old == (Peer{}) {
		return Peer{}, Peer{}, bad
	}
	return old, next, nil
}

// Require the old manual drain to predate staging. Commit the intent before
// inserting the new pin. A restart can only complete the same held addition.
func (c *Controller) stageGateway(m *ebpf.Map) error {
	old, next, err := c.replacement(c.journal)
	if err != nil {
		return err
	}
	var k uint32
	var v [8]byte
	it := m.Iterate()
	seen := map[[4]byte]bool{}
	for it.Next(&k, &v) {
		var addr [4]byte
		binary.NativeEndian.PutUint32(addr[:], k)
		if seen[addr] {
			return fmt.Errorf("duplicate gateway pin")
		}
		seen[addr] = true
		if addr == next.Address {
			if c.journal.PendingAdd == nil || v != c.peerValue(next) {
				return fmt.Errorf("unexpected staged gateway pin")
			}
			continue
		}
		i := slices.IndexFunc(c.journal.Peers, func(p Peer) bool { return p.Address == addr })
		if i < 0 {
			return fmt.Errorf("unrecognized pinned gateway")
		}
		want, err := c.admissionValue(c.journal.Peers[i], v, "status")
		if err != nil || want != v || (addr == old.Address && binary.NativeEndian.Uint16(v[6:])&peerManualDrain == 0) {
			return fmt.Errorf("staging requires unchanged existing pins and a manual predecessor drain")
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, p := range c.journal.Peers {
		if !seen[p.Address] {
			return fmt.Errorf("missing gateway pin during staging")
		}
	}
	if c.journal.PendingAdd == nil {
		intent := c.journal
		intent.PendingAdd = slices.Clone(c.peers)
		if err := writeJournal(c.cfg.Journal, intent); err != nil {
			return err
		}
		c.journal = intent
	}
	if !seen[next.Address] {
		if err := m.Update(binary.NativeEndian.Uint32(next.Address[:]), c.peerValue(next), ebpf.UpdateNoExist); err != nil {
			return err
		}
	}
	done := c.journal
	done.Peers, done.PendingAdd = done.PendingAdd, nil
	if err := writeJournal(c.cfg.Journal, done); err != nil {
		return err
	}
	c.journal = done
	return nil
}

// A removal is a separate rollout, never a simultaneous replacement. Keep
// the tenant slot alive so its pinned permissions need no concurrent edits.
func (c *Controller) removal(j socketJournal) (Peer, error) {
	bad := fmt.Errorf("gateway removal requires drained namespaces, one removed address and unchanged held survivors with a matching tenant")
	if !j.WorkloadDrain || !j.Initialized || j.PendingMAC != nil || j.PendingAdd != nil || len(j.Namespaces) != 0 ||
		len(j.RetiredPeers) >= 64 || len(j.Peers) != len(c.peers)+1 || len(c.peers) == 0 {
		return Peer{}, bad
	}
	var removed Peer
	i := 0
	for _, p := range j.Peers {
		if i < len(c.peers) && c.peers[i] == p {
			if !c.draining[p.Address] {
				return Peer{}, bad
			}
			i++
			continue
		}
		if removed != (Peer{}) {
			return Peer{}, bad
		}
		removed = p
	}
	if i != len(c.peers) || removed.Address == [4]byte{} || slices.Contains(j.RetiredPeers, removed.Address) ||
		(j.PendingRemoval != nil && *j.PendingRemoval != removed) {
		return Peer{}, bad
	}
	for _, p := range c.peers {
		if p.Address == removed.Address {
			return Peer{}, bad
		}
		p.Address, p.MAC = removed.Address, removed.MAC
		if p == removed {
			return removed, nil
		}
	}
	return Peer{}, bad
}

// No selected namespaces means no live socket owners can submit packets.
// Require every other hash holding packet, request or Service evidence to
// be empty too. Derive this list from the schema so new hashes fail closed.
func (c *Controller) checkGatewayQuiescence() error {
	for _, spec := range socketMapSpecs(SocketCapacity) {
		if spec.Type != ebpf.Hash || spec.Name == SocketPeerMap || spec.Name == ServiceIdentityMap {
			continue
		}
		m := c.bundle.maps[spec.Name]
		if m == nil {
			return fmt.Errorf("missing ownership map %s", spec.Name)
		}
		k, err := m.NextKeyBytes(nil)
		if err != nil {
			return fmt.Errorf("check %s: %w", spec.Name, err)
		}
		if k != nil {
			return fmt.Errorf("drain gateway ownership map %s before removal", spec.Name)
		}
	}
	return nil
}

func (c *Controller) removeGateway(m *ebpf.Map) error {
	old, err := c.removal(c.journal)
	if err != nil {
		return err
	}
	present := false
	seen := map[[4]byte]bool{}
	it := m.Iterate()
	var addr [4]byte
	var v [8]byte
	for it.Next(&addr, &v) {
		i := slices.IndexFunc(c.journal.Peers, func(p Peer) bool { return p.Address == addr })
		if i < 0 || seen[addr] {
			return fmt.Errorf("unexpected gateway pin during removal")
		}
		seen[addr] = true
		want, err := c.admissionValue(c.journal.Peers[i], v, "status")
		flags := binary.NativeEndian.Uint16(v[6:])
		if err != nil || want != v || flags&peerDrain == 0 {
			return fmt.Errorf("all gateway pins must already be held")
		}
		if addr == old.Address {
			if flags&peerManualDrain == 0 {
				return fmt.Errorf("removed gateway requires a manual hold")
			}
			present = true
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	if len(seen) != len(c.journal.Peers) && (present || len(seen) != len(c.peers) || c.journal.PendingRemoval == nil) {
		return fmt.Errorf("missing gateway pin without removal intent")
	}
	if err := c.checkGatewayQuiescence(); err != nil {
		return err
	}
	if c.journal.PendingRemoval == nil {
		intent := c.journal
		intent.PendingRemoval = &old
		if err := writeJournal(c.cfg.Journal, intent); err != nil {
			return err
		}
		c.journal = intent
	}
	if present {
		if err := m.Delete(old.Address); err != nil {
			return err
		}
	}
	done := c.journal
	done.PendingRemoval = nil
	done.Peers = slices.Clone(c.peers)
	done.RetiredPeers = append(slices.Clone(done.RetiredPeers), old.Address)
	if err := writeJournal(c.cfg.Journal, done); err != nil {
		return err
	}
	c.journal = done
	return nil
}

func (j socketJournal) allowRegistration(cookie uint64) error {
	if j.WorkloadDrain && j.Namespaces[cookie].Phase != "ready" {
		return fmt.Errorf("VTEP workload drain blocks new endpoint registrations")
	}
	return nil
}

// The deployment holds stop new peer reservations. This independent durable
// fence prevents synchronous CNI ADD from racing a successful drain check.
func (c *Controller) workloadDrain(action string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.runtimeReady || c.closed || c.gcErr != nil || c.bundle == nil {
		return "", fmt.Errorf("VTEP runtime unavailable")
	}
	switch action {
	case "begin", "status":
		if len(c.peers) == 0 {
			return "", fmt.Errorf("no configured gateways")
		}
		for _, p := range c.peers {
			if !c.draining[p.Address] {
				return "", fmt.Errorf("configure drainingPeers for every gateway first")
			}
			var v [8]byte
			if err := c.bundle.maps[SocketPeerMap].Lookup(p.Address, &v); err != nil {
				return "", err
			}
			want, err := c.admissionValue(p, v, "status")
			if err != nil || want != v {
				return "", fmt.Errorf("gateway is not held as configured")
			}
		}
	case "end":
	default:
		return "", fmt.Errorf("expected begin, status or end")
	}
	if action == "status" {
		if !c.journal.WorkloadDrain {
			return "fenced=false ready=false", fmt.Errorf("begin workload drain first")
		}
		if err := c.collectLocked(); err != nil {
			return "", err
		}
		n := len(c.journal.Namespaces)
		if n != 0 {
			return fmt.Sprintf("fenced=true ready=false namespaces=%d", n), ErrSocketRollbackRequiresQuiescence
		}
		if err := c.checkGatewayQuiescence(); err != nil {
			return "fenced=true ready=false namespaces=0", err
		}
		return "fenced=true ready=true namespaces=0 tracking_maps_empty=true", nil
	}
	next := c.journal
	next.WorkloadDrain = action == "begin"
	if err := writeJournal(c.cfg.Journal, next); err != nil {
		return "", err
	}
	c.journal = next
	return fmt.Sprintf("fenced=%t", next.WorkloadDrain), nil
}
