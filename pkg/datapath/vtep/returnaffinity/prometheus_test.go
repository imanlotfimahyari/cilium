// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestCapacityScrapeInvalidation(t *testing.T) {
	n := 0
	m := &capacityCollector{read: func(ctx context.Context) CapacityReport {
		n++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded inspection")
		}
		return CapacityReport{UDPHeadroom: new(uint32(0)), Complete: n == 1, Maps: []CapacityMap{{Name: ServiceForwardMap, Stage: "service_nat", ObservedHeadroom: new(uint32(0))}, {Name: SocketOwnerMap}}, Counters: map[string]uint64{"cookie_rejected": 7}}
	}}
	r := prometheus.NewPedanticRegistry()
	r.MustRegister(m)
	for i := 0; i < 2; i++ {
		fs, err := r.Gather()
		if err != nil || len(fs) != 4 || n != 1 {
			t.Fatalf("invalid or repeated scan: %v %v %d", fs, err, n)
		}
		for _, f := range fs {
			if len(f.Metric) != 1 {
				t.Fatal("unexpected series", f)
			}
			if f.GetName() == "cilium_vtep_return_events_total" && f.Metric[0].GetCounter().GetValue() != 7 {
				t.Fatal(f)
			}
		}
	}
	m.next = time.Time{}
	fs, err := r.Gather()
	if err != nil || len(fs) != 1 || fs[0].GetName() != "cilium_vtep_return_sample_complete" || fs[0].Metric[0].GetGauge().GetValue() != 0 {
		t.Fatal("stale capacity exposed", fs, err)
	}
}
