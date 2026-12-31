// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/pkg/metrics"
)

// One bounded query per backend at a time. Only the ingress owns bindings;
// a backend can report matching observations but cannot request a deletion.
const (
	relayPort    = 4249
	relayBatch   = 512
	relayTimeout = 3 * time.Second
	relayALPN    = "cilium-vtep-close/1"
	closedBit    = uint64(1) << 63
)

type relayConfig struct{ VTEPCloseRelayDir string }

func (r relayConfig) Flags(f *pflag.FlagSet) {
	f.String("vtep-close-relay-dir", "", "Optional directory with VTEP close relay node credentials and allowlist")
}

type relayObservation struct {
	instance [16]byte
	cookie   uint64
}

type relayProof = [40]byte
type relayKey = [24]byte

type closeRelay struct {
	controller *Controller
	addr       netip.AddrPort
	allowed    map[netip.Addr]bool
	config     *tls.Config
	instance   [16]byte
	lookup     func([]relayKey) ([]uint64, error)
	previous   map[relayProof]relayObservation
	outcomes   *prometheus.CounterVec
	apply      func(string, string) error
}

func registerCloseRelay(lc cell.Lifecycle, cfg relayConfig, c *Controller) error {
	if cfg.VTEPCloseRelayDir == "" {
		return nil
	}
	if !c.Enabled() {
		return errors.New("VTEP close relay requires return affinity")
	}
	var stop func()
	lc.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			r, err := loadRelay(cfg.VTEPCloseRelayDir, c)
			if err != nil {
				return fmt.Errorf("VTEP close relay: %w", err)
			}
			if err := metrics.Register(r.outcomes); err != nil {
				return err
			}
			shutdown, err := r.start()
			if err != nil {
				metrics.Unregister(r.outcomes)
				return err
			}
			stop = func() {
				shutdown()
				metrics.Unregister(r.outcomes)
			}
			return nil
		},
		OnStop: func(cell.HookContext) error {
			if stop != nil {
				stop()
			}
			return nil
		},
	})
	return nil
}

func loadRelay(dir string, c *Controller) (*closeRelay, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid CA bundle")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if len(leaf.IPAddresses) != 1 {
		return nil, errors.New("expected exactly one node IP SAN")
	}
	local, _ := netip.AddrFromSlice(leaf.IPAddresses[0])
	local = local.Unmap()
	if !local.Is4() || !local.IsGlobalUnicast() {
		return nil, errors.New("expected a unicast node IPv4 SAN")
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		intermediates.AddCert(cert)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "nodes"))
	if err != nil {
		return nil, err
	}
	r := &closeRelay{controller: c, addr: netip.AddrPortFrom(local, relayPort), allowed: map[netip.Addr]bool{},
		config: &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: roots, ClientCAs: roots,
			MinVersion: tls.VersionTLS13, NextProtos: []string{relayALPN}, SessionTicketsDisabled: true}}
	for _, item := range strings.Fields(string(raw)) {
		ip, err := netip.ParseAddr(item)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || r.allowed[ip] {
			return nil, errors.New("invalid or duplicate relay node")
		}
		r.allowed[ip] = true
	}
	if !r.allowed[local] || len(r.allowed) < 2 {
		return nil, errors.New("relay nodes must include self and at least one peer")
	}
	delete(r.allowed, local)
	rand.Read(r.instance[:])
	r.lookup = c.lookupWitnesses
	r.apply = c.applyClose
	r.outcomes = newRelayOutcomes()
	return r, nil
}

// Validate the peer IP in addition to the ordinary TLS chain and EKU checks.
// A node may only answer queries for its own tunnel endpoint.
func (r *closeRelay) checkPeer(s tls.ConnectionState, addr netip.Addr) bool {
	return r.allowed[addr] && s.NegotiatedProtocol == relayALPN && len(s.VerifiedChains) > 0 &&
		len(s.PeerCertificates[0].IPAddresses) == 1 && s.PeerCertificates[0].VerifyHostname(addr.String()) == nil
}

func (r *closeRelay) serve(raw net.Conn) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(relayTimeout))
	addr := raw.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	if !r.allowed[addr] {
		return
	}
	cfg := r.config.Clone()
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	conn := tls.Server(raw, cfg)
	if conn.Handshake() != nil || !r.checkPeer(conn.ConnectionState(), addr) {
		return
	}
	var count uint16
	if binary.Read(conn, binary.BigEndian, &count) != nil || count == 0 || count > relayBatch {
		return
	}
	keys := make([]relayKey, count)
	if binary.Read(conn, binary.BigEndian, keys) != nil {
		return
	}
	cookies, err := r.lookup(keys)
	if err != nil || len(cookies) != len(keys) {
		return
	}
	if _, err := conn.Write(r.instance[:]); err != nil {
		return
	}
	_ = binary.Write(conn, binary.BigEndian, cookies)
}

func (r *closeRelay) query(ctx context.Context, node netip.Addr, keys []relayKey) ([16]byte, []uint64, error) {
	var id [16]byte
	if !r.allowed[node] || len(keys) == 0 || len(keys) > relayBatch {
		return id, nil, errors.New("invalid close query")
	}
	ctx, cancel := context.WithTimeout(ctx, relayTimeout)
	defer cancel()
	cfg := r.config.Clone()
	cfg.ServerName = node.String()
	d := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(r.addr.Addr(), 0))}}
	conn, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(node, r.addr.Port()).String())
	if err != nil {
		return id, nil, err
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	conn.SetDeadline(end)
	if !r.checkPeer(conn.(*tls.Conn).ConnectionState(), node) {
		return id, nil, errors.New("unexpected backend identity")
	}
	if err := binary.Write(conn, binary.BigEndian, uint16(len(keys))); err != nil {
		return id, nil, err
	}
	if err := binary.Write(conn, binary.BigEndian, keys); err != nil {
		return id, nil, err
	}
	if _, err := io.ReadFull(conn, id[:]); err != nil {
		return id, nil, err
	}
	cookies := make([]uint64, len(keys))
	if err := binary.Read(conn, binary.BigEndian, cookies); err != nil {
		return id, nil, err
	}
	return id, cookies, nil
}

func (c *Controller) lookupWitnesses(keys []relayKey) ([]uint64, error) {
	m, _, err := c.closeSnapshot(true)
	if err != nil {
		return nil, err
	}
	defer m.Close()
	result := make([]uint64, len(keys))
	for i, k := range keys {
		var v [24]byte
		err := m.Lookup(k[:12], &v)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if [12]byte(v[8:20]) == [12]byte(k[12:]) {
			result[i] = binary.NativeEndian.Uint64(v[:8])
		}
	}
	return result, nil
}

// Require consecutive observations of the same ingress allocation, backend
// process, handshake and socket. Missing evidence is never a close.
func (r *closeRelay) observe(next map[relayProof]relayObservation, p relayProof, id [16]byte, raw uint64) bool {
	o := relayObservation{id, raw &^ closedBit}
	if o.cookie == 0 || id == [16]byte{} {
		return false
	}
	if raw&closedBit == 0 {
		next[p] = o
		return false
	}
	old, ok := r.previous[p]
	delete(r.previous, p)
	return ok && old == o
}

func newRelayOutcomes() *prometheus.CounterVec {
	return prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cilium_vtep_return_close_observations_total",
		Help: "Remote TCP binding observations by outcome, including repeated polls. Accepted starts a quiet period, not immediate deletion.",
	}, []string{"outcome"})
}

// Count one outcome per candidate, never label by address, socket or flow.
func (r *closeRelay) reconcile(next map[relayProof]relayObservation, boot string, p relayProof, id [16]byte, raw uint64) error {
	var err error
	var outcome string
	switch {
	case r.observe(next, p, id, raw):
		err = r.apply(boot, hex.EncodeToString(p[:]))
		if err == nil {
			outcome = "accepted"
		} else {
			outcome = "apply_failed"
		}
	case raw&^closedBit == 0 || id == [16]byte{}:
		outcome = "missing"
	case raw&closedBit != 0:
		outcome = "unproven_close"
	default:
		outcome = "live"
	}
	r.outcomes.WithLabelValues(outcome).Inc()
	return err
}

func (r *closeRelay) poll(ctx context.Context) error {
	next := make(map[relayProof]relayObservation)
	defer func() { r.previous = next }()
	m, boot, err := r.controller.closeSnapshot(false)
	if err != nil {
		return err
	}
	defer m.Close()
	var k [12]byte
	var v [72]byte
	byNode := make(map[netip.Addr][]relayProof)
	it := m.Iterate()
	for it.Next(&k, &v) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p, ok := closeProof(k, v[:]); ok {
			node := netip.AddrFrom4([4]byte(p[24:28]))
			if r.allowed[node] {
				byNode[node] = append(byNode[node], p)
			} else {
				r.outcomes.WithLabelValues("unlisted_node").Inc()
			}
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	var failed int
	for node, proofs := range byNode {
		for len(proofs) > 0 {
			batch := proofs[:min(len(proofs), relayBatch)]
			proofs = proofs[len(batch):]
			keys := make([]relayKey, len(batch))
			for i, p := range batch {
				keys[i] = relayKey(p[:24])
			}
			id, cookies, err := r.query(ctx, node, keys)
			if err != nil {
				r.outcomes.WithLabelValues("query_failed").Add(float64(len(batch) + len(proofs)))
				failed++
				break
			}
			for i, p := range batch {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err := r.reconcile(next, boot, p, id, cookies[i]); err != nil {
					failed++
				}
			}
		}
	}
	if failed != 0 {
		return fmt.Errorf("%d backend queries or close applications failed", failed)
	}
	return nil
}

func (r *closeRelay) start() (func(), error) {
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(r.addr))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	wg.Go(func() {
		for {
			conn, err := ln.AcceptTCP()
			if err != nil {
				if ctx.Err() == nil {
					r.controller.logger.Error("VTEP close relay listener stopped", "error", err)
				}
				return
			}
			select {
			case slots <- struct{}{}:
				wg.Go(func() { defer func() { <-slots }(); r.serve(conn) })
			default:
				conn.Close()
			}
		}
	})
	wg.Go(func() {
		var failing bool
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				err := r.poll(ctx)
				if err != nil && !failing && ctx.Err() == nil {
					r.controller.logger.Warn("VTEP close observation incomplete; unproven bindings retained", "error", err)
				}
				if err == nil && failing {
					r.controller.logger.Info("VTEP close observation resumed")
				}
				failing = err != nil
			}
		}
	})
	return func() { cancel(); ln.Close(); wg.Wait() }, nil
}
