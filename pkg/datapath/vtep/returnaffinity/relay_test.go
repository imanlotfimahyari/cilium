// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestCloseRelayEvidence(t *testing.T) {
	k, v := notificationSample()
	p, _ := closeProof(k, v[:])
	id := [16]byte{42}
	const cookie = 123
	changed := p
	changed[32]++
	for _, tt := range []struct {
		name     string
		proof    relayProof
		instance [16]byte
		value    uint64
		want     bool
	}{
		{"matching", p, id, closedBit | cookie, true},
		{"other allocation", changed, id, closedBit | cookie, false},
		{"live", p, id, cookie, false},
		{"reboot", p, [16]byte{1}, closedBit | cookie, false},
		{"other socket", p, id, closedBit | 77, false},
		{"missing", p, id, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := closeRelay{}
			next := make(map[relayProof]relayObservation)
			if r.observe(next, p, id, cookie) {
				t.Fatal("live accepted")
			}
			r.previous = next
			next = make(map[relayProof]relayObservation)
			if got := r.observe(next, tt.proof, tt.instance, tt.value); got != tt.want {
				t.Fatalf("close accepted=%t", got)
			}
			if tt.want && r.observe(next, p, id, tt.value) {
				t.Fatal("duplicate accepted")
			}
			if tt.value == 0 {
				r.previous = next
				if r.observe(nil, p, id, closedBit|cookie) {
					t.Fatal("gap accepted")
				}
			}
		})
	}
}

func TestCloseRelayTLS(t *testing.T) {
	// Ephemeral test authority; the listener and client use separate identities.
	makePair := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, key
	}
	begin := time.Now().Add(-time.Minute)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: begin, NotAfter: begin.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	pub, key := makePair()
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(ip string, n int64) string {
		dir := t.TempDir()
		write := func(file string, b []byte) {
			if err := os.WriteFile(filepath.Join(dir, file), b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		p, k := makePair()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(n), NotBefore: begin, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.ParseIP(ip)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, p, key)
		if err != nil {
			t.Fatal(err)
		}
		priv, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
		write("tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
		write("nodes", []byte("192.0.2.1\n192.0.2.2\n"))
		return dir
	}
	dir := issue("192.0.2.1", 2)
	client, err := loadRelay(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := loadRelay(issue("192.0.2.2", 3), nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.allowed[server.addr.Addr()] || !server.allowed[client.addr.Addr()] {
		t.Fatal("wrong node allowlist")
	}
	if err := os.WriteFile(filepath.Join(dir, "nodes"), []byte("192.0.2.2"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelay(dir, nil); err == nil {
		t.Fatal("accepted missing local node")
	}
	// Only the test can replace the deployment identities with loopback.
	local := func(ip string, n int64) tls.Certificate {
		d := issue(ip, n)
		pair, err := tls.LoadX509KeyPair(filepath.Join(d, "tls.crt"), filepath.Join(d, "tls.key"))
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	front, back := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	client.config.Certificates = []tls.Certificate{local(front.String(), 4)}
	server.config.Certificates = []tls.Certificate{local(back.String(), 5)}
	server.allowed = map[netip.Addr]bool{front: true}
	client.allowed = map[netip.Addr]bool{back: true}
	server.lookup = func(keys []relayKey) ([]uint64, error) {
		if len(keys) != 2 || keys[1][23] != 9 {
			t.Error("wrong wire keys")
		}
		return []uint64{0, closedBit | 111}, nil
	}
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(back, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client.addr = netip.AddrPortFrom(front, ln.Addr().(*net.TCPAddr).AddrPort().Port())
	request := func(want bool) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := ln.AcceptTCP()
			if err != nil {
				t.Error(err)
				return
			}
			server.serve(conn)
		}()
		id, values, err := client.query(t.Context(), back, []relayKey{{}, {23: 9}})
		<-done
		if want && (err != nil || id != server.instance || len(values) != 2 || values[1] != closedBit|111) {
			t.Fatalf("invalid response: %v %v", values, err)
		}
		if !want && err == nil {
			t.Fatal("wrong certificate accepted")
		}
	}
	request(true)
	client.config.Certificates = []tls.Certificate{local("127.0.0.3", 6)}
	request(false)
	server.config.Certificates = []tls.Certificate{local("127.0.0.4", 7)}
	request(false)
}

func TestRelayObservationOutcomes(t *testing.T) {
	k, v := notificationSample()
	p, _ := closeProof(k, v[:])
	id := [16]byte{42}
	applied := 0
	r := closeRelay{outcomes: newRelayOutcomes(), apply: func(boot, proof string) error {
		applied++
		if boot != "epoch" || len(proof) != 80 {
			t.Fatal("invalid observation submitted")
		}
		if applied > 1 {
			return errors.New("stale allocation")
		}
		return nil
	}}
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(r.outcomes)
	for i, raw := range []uint64{3, 0, closedBit | 3, 4, closedBit | 4, closedBit | 4, 5, closedBit | 5} {
		next := make(map[relayProof]relayObservation)
		if err := r.reconcile(next, "epoch", p, id, raw); (err != nil) != (i == 7) {
			t.Fatalf("unexpected application result at %d: %v", i, err)
		}
		r.previous = next
	}
	fs, err := reg.Gather()
	if err != nil || len(fs) != 1 || applied != 2 {
		t.Fatalf("gather: %v, applications: %d", err, applied)
	}
	want := map[string]float64{"live": 3, "missing": 1, "unproven_close": 2, "accepted": 1, "apply_failed": 1}
	for _, m := range fs[0].Metric {
		if len(m.Label) != 1 || m.Label[0].GetName() != "outcome" {
			t.Fatal("unexpected dimensions", m)
		}
		key := m.Label[0].GetValue()
		if want[key] != m.GetCounter().GetValue() {
			t.Fatal("wrong outcome count", m)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatal("missing outcomes", want)
	}
}
