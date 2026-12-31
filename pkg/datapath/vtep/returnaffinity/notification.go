// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package returnaffinity

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/script"
)

// The authenticated local admin shell is the trust boundary. Neither a
// packet nor a map miss constitutes authority to close a reservation.
func (c *Controller) closeCommand() script.Cmd {
	return script.Command(script.CmdUsage{Summary: "Trusted operator relay for remote TCP close observations", Args: "ingress|backend|apply BOOT PROOF"}, func(s *script.State, args ...string) (script.WaitFunc, error) {
		if len(args) == 3 && args[0] == "apply" {
			return nil, c.applyClose(args[1], args[2])
		}
		if len(args) != 1 || (args[0] != "ingress" && args[0] != "backend") {
			return nil, fmt.Errorf("expected ingress, backend or apply BOOT PROOF")
		}
		backend := args[0] == "backend"
		m, boot, err := c.closeSnapshot(backend)
		if err != nil {
			return nil, err
		}
		defer m.Close()
		s.Logf("VTEP_BOOT %s\n", boot)
		var key [12]byte
		v := make([]byte, m.ValueSize())
		it := m.Iterate()
		for it.Next(&key, &v) {
			if err := s.Context().Err(); err != nil {
				return nil, err
			}
			if backend {
				cookie := binary.NativeEndian.Uint64(v[:8])
				s.Logf("VTEP_SOCKET %x%x %016x\n", key, v[8:20], cookie)
			} else if proof, ok := closeProof(key, v); ok {
				s.Logf("VTEP_BINDING %x\n", proof)
			}
		}
		return nil, it.Err()
	})
}

func (c *Controller) closeSnapshot(backend bool) (*ebpf.Map, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.runtimeReady || c.closed || c.gcErr != nil || c.bundle == nil || c.witnesses == nil {
		return nil, "", fmt.Errorf("VTEP runtime unavailable")
	}
	m := c.bundle.maps[ServiceReverseMap]
	if backend {
		m = c.witnesses
	}
	clone, err := m.Clone()
	return clone, strings.TrimSpace(c.journal.BootID), err
}

// Wire layout: reply tuple, peer, client ISN, server SYN-ACK end, backend
// node, four bytes of padding, then the ingress-local allocation stamp.
func closeProof(key [12]byte, v []byte) (p [40]byte, ok bool) {
	if len(v) != 72 || v[22] != 6 || binary.NativeEndian.Uint32(v[24:28]) == 0 || binary.NativeEndian.Uint64(v[32:40]) != 0 || binary.NativeEndian.Uint64(v[56:64]) == 0 {
		return p, false
	}
	h := binary.NativeEndian.Uint64(v[64:])
	if h>>48 != 1<<15 || uint16(h) != 0 {
		return p, false
	}
	copy(p[:12], key[:])
	copy(p[12:16], v[:4])
	copy(p[16:20], v[28:32])
	binary.BigEndian.PutUint32(p[20:24], uint32(h>>16))
	copy(p[24:28], v[24:28])
	copy(p[32:], v[56:64])
	return p, true
}
func (c *Controller) applyClose(boot, encoded string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.runtimeReady || c.closed || c.gcErr != nil || c.closeNotify == nil || boot == "" || boot != strings.TrimSpace(c.journal.BootID) {
		return fmt.Errorf("stale or unavailable ingress runtime")
	}
	var data [64]byte
	if len(encoded) != 80 {
		return fmt.Errorf("invalid close observation size")
	}
	if _, err := hex.Decode(data[16:56], []byte(encoded)); err != nil {
		return err
	}
	ret, _, err := c.closeNotify.Test(data[:])
	if err != nil {
		return err
	}
	if ret != 0 {
		return fmt.Errorf("close observation stale or not applicable")
	}
	return nil
}
