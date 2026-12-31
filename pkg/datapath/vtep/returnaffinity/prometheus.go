// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"context"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Share a bounded, read-only sample across concurrent scrapers. Never take
// the controller lock or invoke Readiness (which may stop the runtime).
type capacityCollector struct {
	mu   sync.Mutex
	read func(context.Context) CapacityReport
	next time.Time
	last CapacityReport
}

var (
	udpFree   = prometheus.NewDesc("cilium_vtep_return_udp_headroom", "Remaining UDP reservations before the shared map quota; port or map pressure can reject earlier.", nil, nil)
	sampleOK  = prometheus.NewDesc("cilium_vtep_return_sample_complete", "Whether all canonical pins and counts passed inspection.", nil, nil)
	freeSlots = prometheus.NewDesc("cilium_vtep_return_map_headroom", "Observed free entries, not reserved capacity.", []string{"map", "stage"}, nil)
	events    = prometheus.NewDesc("cilium_vtep_return_events_total", "Kernel events by bounded reason; insert failures do not necessarily mean a full map.", []string{"reason"}, nil)
)

func (*capacityCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- udpFree
	ch <- sampleOK
	ch <- freeSlots
	ch <- events
}
func (m *capacityCollector) sample() CapacityReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Now().After(m.next) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		m.last = m.read(ctx)
		m.next = time.Now().Add(15 * time.Second)
	}
	return m.last
}
func (m *capacityCollector) Collect(ch chan<- prometheus.Metric) {
	r := m.sample()
	if !r.Complete {
		ch <- prometheus.MustNewConstMetric(sampleOK, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(sampleOK, prometheus.GaugeValue, 1)
	if r.UDPHeadroom != nil {
		ch <- prometheus.MustNewConstMetric(udpFree, prometheus.GaugeValue, float64(*r.UDPHeadroom))
	}
	for _, item := range r.Maps {
		if item.ObservedHeadroom != nil {
			ch <- prometheus.MustNewConstMetric(freeSlots, prometheus.GaugeValue, float64(*item.ObservedHeadroom), item.Name, item.Stage)
		}
	}
	for k, n := range r.Counters {
		ch <- prometheus.MustNewConstMetric(events, prometheus.CounterValue, float64(n), k)
	}
}
