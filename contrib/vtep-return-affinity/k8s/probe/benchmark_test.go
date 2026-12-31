// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package main

import (
	"encoding/hex"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

// Bounded per-worker histogram. 32 buckets per doubling, rounded up to
// nanosecond bucket ceilings. No allocation or lock for each observation.
type latency [64 * 32]uint64

func (h *latency) add(d time.Duration) {
	n := uint64(max(d, 1)) - 1
	shift := max(bits.Len64(n)-6, 0)
	h[shift*32+int(n>>shift)]++
}

func (h *latency) upper(rank uint64) time.Duration {
	for i, count := range h {
		if rank <= count {
			shift := max(i/32-1, 0)
			return time.Duration(i-shift*32+1) << shift
		}
		rank -= count
	}
	return 0
}

type session struct {
	net.Conn
	id   [16]byte
	seen bool
}

func (s *session) ping(end time.Time) bool {
	if s.SetDeadline(end) != nil {
		return false
	}
	if _, err := io.WriteString(s, "PING\n"); err != nil {
		return false
	}
	var reply [38]byte // PONG + space + hex-encoded connection ID + newline
	if _, err := io.ReadFull(s, reply[:]); err != nil || string(reply[:5]) != "PONG " || reply[37] != '\n' {
		return false
	}
	var id [16]byte
	if _, err := hex.Decode(id[:], reply[5:37]); err != nil || (s.seen && s.id != id) {
		return false
	}
	s.id, s.seen = id, true
	return true
}

func BenchmarkReturnTCP(b *testing.B) {
	target := os.Getenv("VTEP_LAB_TARGET")
	if target == "" {
		b.Skip("set VTEP_LAB_TARGET to a lab probe address")
	}
	ap, err := netip.ParseAddrPort(target)
	if err != nil || !ap.Addr().Is4() || ap.Port() == 0 ||
		!(ap.Addr().IsLoopback() || ap.Addr().IsPrivate() || netip.MustParsePrefix("198.18.0.0/15").Contains(ap.Addr())) {
		b.Fatal("expected a private, loopback or benchmark IPv4 target and port")
	}
	for _, mode := range []string{"persistent", "connect"} {
		b.Run(mode, func(b *testing.B) {
			var mu sync.Mutex
			var total latency
			b.RunParallel(func(pb *testing.PB) {
				var local latency
				var s session
				defer func() {
					if s.Conn != nil {
						s.Close()
					}
					mu.Lock()
					defer mu.Unlock()
					for i, n := range local {
						total[i] += n
					}
				}()
				for pb.Next() {
					if b.Failed() {
						return
					}
					start := time.Now()
					end := start.Add(2 * time.Second)
					if s.Conn == nil {
						d := net.Dialer{Deadline: end}
						conn, err := d.Dial("tcp4", target)
						if err != nil {
							b.Error("connect failed")
							return
						}
						s = session{Conn: conn}
					}
					if !s.ping(end) {
						b.Error("request failed or session identity changed")
						return
					}
					if mode == "connect" {
						if err := s.Close(); err != nil {
							b.Error("close failed")
							return
						}
						s = session{}
					}
					local.add(time.Since(start))
				}
			})
			b.StopTimer()
			if b.Failed() {
				return
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "requests/s")
			for name, p := range map[string]uint64{"p50-upper-ns": 50, "p95-upper-ns": 95, "p99-upper-ns": 99} {
				b.ReportMetric(float64(total.upper((uint64(b.N)*p+99)/100)), name)
			}
		})
	}
}

func TestLatencyBounds(t *testing.T) {
	var h latency
	var rank uint64
	for d := time.Nanosecond; d < 3*time.Second; d += 1 + d/10 {
		h.add(d)
		rank++
		if upper := h.upper(rank); upper < d || upper > d+d/32 {
			t.Fatalf("duration %s has invalid ceiling %s", d, upper)
		}
	}
	if h.upper(rank+1) != 0 {
		t.Fatal("count exceeded")
	}
}

func TestBenchmarkRefusesChangedSession(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	s := session{Conn: client}
	go func() {
		defer server.Close()
		for _, id := range []string{"00000000000000000000000000000000", "00000000000000000000000000000001"} {
			var ping [5]byte
			if _, err := io.ReadFull(server, ping[:]); err != nil || string(ping[:]) != "PING\n" {
				return
			}
			if _, err := io.WriteString(server, "PONG "+id+"\n"); err != nil {
				return
			}
		}
	}()
	end := time.Now().Add(2 * time.Second)
	if !s.ping(end) || s.ping(end) {
		t.Fatal("session identity check failed")
	}
}
