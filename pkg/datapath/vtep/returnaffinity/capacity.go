// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
)

// CapacityReport is a read-only, non-atomic diagnostic. It is neither a
// readiness verdict nor evidence that draining or fallback is safe. Only map
// metadata, entry counts and aggregate counters leave the diagnostic reader.
type CapacityReport struct {
	UDPHeadroom *uint32           `json:"udp_headroom,omitempty"`
	Complete    bool              `json:"complete"`
	Atomic      bool              `json:"atomic"`
	Started     time.Time         `json:"started"`
	Finished    time.Time         `json:"finished"`
	Maps        []CapacityMap     `json:"maps"`
	Counters    map[string]uint64 `json:"counters,omitempty"`
	Errors      []string          `json:"errors,omitempty"`
	Limitations []string          `json:"limitations"`
}

type CapacityMap struct {
	Name             string  `json:"name"`
	ID               uint32  `json:"id"`
	Kind             string  `json:"kind"`
	MaxEntries       uint32  `json:"max_entries"`
	ObservedEntries  *uint32 `json:"observed_entries,omitempty"`
	AtCapacity       bool    `json:"at_capacity"`
	Note             string  `json:"note,omitempty"`
	Stage            string  `json:"stage"`
	ObservedHeadroom *uint32 `json:"observed_headroom,omitempty"`
	Pressure         string  `json:"pressure"`
}

// Unknown/failed enumeration never becomes apparent free capacity. These are
// instantaneous observations, not insertion-failure counts or reservations.
func describeCapacity(entry *CapacityMap) {
	entry.Stage = "runtime"
	switch entry.Name {
	case SocketAdmitMap:
		entry.Stage = "syn_admission"
	case SocketRequestMap:
		entry.Stage = "request_binding"
	case ServiceForwardMap, ServiceReverseMap:
		entry.Stage = "service_nat"
	case CookieLedgerMap, CookieACKMap, CookieChildMap, CookiePacketMap:
		entry.Stage = "cookie_handoff"
	case TimewaitOwnerMap, TimewaitPacketMap, TimewaitProofMap:
		entry.Stage = "timewait_handoff"
	}
	entry.Pressure = "unknown"
	if entry.ObservedEntries == nil || *entry.ObservedEntries > entry.MaxEntries {
		return
	}
	headroom := entry.MaxEntries - *entry.ObservedEntries
	entry.ObservedHeadroom = &headroom
	entry.Pressure = "available_at_sample"
	if headroom == 0 {
		entry.Pressure = "full_at_sample"
	}
}

type capacityKeys interface{ NextKeyBytes(any) ([]byte, error) }

// Under churn, NextKey may revisit the start when the previous key disappears.
// Bound both work and memory; never label a partial or cyclic walk as empty or
// full. No keys/values are emitted, including in error messages.
func countCapacityKeys(ctx context.Context, m capacityKeys, maximum uint32) (uint32, error) {
	seen := make(map[string]struct{})
	var previous any // Initial BPF_MAP_GET_NEXT_KEY requires a genuinely nil cursor.
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		key, err := m.NextKeyBytes(previous)
		if err != nil {
			return 0, fmt.Errorf("entry enumeration failed")
		}
		if key == nil {
			return uint32(len(seen)), nil
		}
		if _, exists := seen[string(key)]; exists {
			return 0, fmt.Errorf("entry enumeration revisited a key; retry after churn subsides")
		}
		if uint32(len(seen)) >= maximum {
			return 0, fmt.Errorf("entry enumeration exceeded the validated map capacity")
		}
		seen[string(key)] = struct{}{}
		previous = key
	}
}

// InspectCapacity opens only the existing validated bundle. It never creates,
// updates, deletes, pins, unpins, collects or replaces anything. Keep this scan
// out of packet processing, readiness and GC: the metrics collector rate-limits its own scans.
func InspectCapacity(ctx context.Context, mapDirectory string) (report CapacityReport) {
	report.Started = time.Now().UTC()
	report.Limitations = []string{
		"non-atomic occupancy; observed headroom is not reserved capacity",
		"admission and request binding have no dedicated insertion-failure counters",
		"socket-local storage occupancy and total socket memory are unknown",
		"map inspection does not validate hooks, readiness or safe rollback",
	}
	defer func() { report.Finished = time.Now().UTC() }()
	readOnly := &ebpf.LoadPinOptions{ReadOnly: true}
	bundle, err := openSocketBundle(mapDirectory, SocketCapacity, readOnly)
	if err != nil {
		// Detailed restore errors may include operator paths. Keep the JSON
		// diagnostic aggregate-only and never report missing maps as empty.
		report.Errors = append(report.Errors, "cannot open complete compatible map bundle; verify pins, permissions and schema with the agent")
		return report
	}
	defer bundle.Close()
	var budget [2]uint32
	err = bundle.maps[ServiceIdentityMap].Lookup(udpBudgetKey, &budget)
	switch {
	case errors.Is(err, ebpf.ErrKeyNotExist):
		// UDP disabled.
	case err != nil || budget[0] != bundle.serviceMax/2 || budget[1] > budget[0]:
		report.Errors = append(report.Errors, "invalid Service UDP budget")
	default:
		report.UDPHeadroom = new(budget[0] - budget[1])
	}
	for _, spec := range sizedSocketMapSpecs(SocketCapacity, bundle.serviceMax) {
		if ctx.Err() != nil {
			report.Errors = append(report.Errors, "diagnostic deadline or cancellation reached")
			return report
		}
		m := bundle.maps[spec.Name]
		entry := CapacityMap{Name: spec.Name, Kind: spec.Type.String(), MaxEntries: spec.MaxEntries}
		info, err := m.Info()
		if err != nil {
			report.Errors = append(report.Errors, spec.Name+": cannot inspect map identity")
			continue
		}
		id, ok := info.ID()
		if !ok {
			report.Errors = append(report.Errors, spec.Name+": map identity unavailable")
			continue
		}
		entry.ID = uint32(id)
		switch spec.Type {
		case ebpf.Hash:
			count, err := countCapacityKeys(ctx, m, spec.MaxEntries)
			if err != nil {
				report.Errors = append(report.Errors, spec.Name+": "+err.Error())
			} else {
				entry.ObservedEntries = &count
				entry.AtCapacity = count == spec.MaxEntries
			}
		case ebpf.SkStorage:
			entry.Note = "socket-local storage is not enumerable here; max_entries=0 is not zero occupancy or a total connection limit"
		default:
			entry.Note = "fixed runtime/control slots; not admission occupancy"
		}
		describeCapacity(&entry)
		report.Maps = append(report.Maps, entry)
	}
	// Counter names retain their actual meaning. Rejected TIME-WAIT transfers
	// have several causes and must not be relabelled as map-full drops.
	var life struct {
		Transferred, Rejected, Freed uint64
		_                            [5]uint64
	}
	var packet struct {
		Scopes, Packets, Stamps, Pressure uint64
		_                                 [4]uint64
	}
	if err := errors.Join(bundle.maps[EventMap].Lookup(uint32(1), &life), bundle.maps[EventMap].Lookup(uint32(2), &packet)); err != nil {
		report.Errors = append(report.Errors, "cannot read aggregate TIME-WAIT counters")
	} else {
		report.Counters = map[string]uint64{"timewait_transferred": life.Transferred, "timewait_rejected": life.Rejected, "timewait_freed": life.Freed,
			"packet_scopes": packet.Scopes, "packets": packet.Packets, "proof_stamps": packet.Stamps, "packet_or_proof_insert_failures": packet.Pressure}
	}
	var cookie struct{ Issued, Bound, Rejected, Pressure, UnprovenReply, DrainRejected, ReservationFailed, MissingBinding uint64 }
	if err := bundle.maps[EventMap].Lookup(uint32(0), &cookie); err != nil {
		report.Errors = append(report.Errors, "cannot read aggregate cookie counters")
	} else {
		if report.Counters == nil {
			report.Counters = make(map[string]uint64)
		}
		report.Counters["cookie_issued"] = cookie.Issued
		report.Counters["cookie_bound"] = cookie.Bound
		report.Counters["cookie_rejected"] = cookie.Rejected
		report.Counters["cookie_insert_failures"] = cookie.Pressure
		report.Counters["unproven_reply"] = cookie.UnprovenReply
		report.Counters["drain_rejected"] = cookie.DrainRejected
		report.Counters["service_reservation_failed"] = cookie.ReservationFailed
		report.Counters["service_missing_binding"] = cookie.MissingBinding
	}
	if err := bundle.checkPinsWithOptions(mapDirectory, readOnly); err != nil {
		report.Errors = append(report.Errors, "canonical pins or schema changed during inspection; counts are not trustworthy")
	}
	report.Complete = len(report.Errors) == 0
	return report
}
