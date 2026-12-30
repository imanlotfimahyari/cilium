// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package live

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func fastOpenOption(t *testing.T, c syscall.Conn, option, value int) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var inner error
	if err := raw.Control(func(fd uintptr) { inner = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, option, value) }); err != nil {
		t.Fatal(err)
	}
	if inner != nil {
		t.Fatal(inner)
	}
}

// Require Linux to confirm SYN data: ordinary fallback is not a TFO pass.
func TestPrivilegedFastOpen(t *testing.T) {
	for _, geneve := range []bool{false, true} {
		name := "vxlan"
		if geneve {
			name = "geneve"
		}
		t.Run(name, func(t *testing.T) {
			f := newHandoffListenerFixtureWithTunnel(t, tcpModeObject(t, "VTEP_RETURN_CORE_OBJECT"), false, geneve)
			checkFastOpen(t, f, f, "198.51.100.10:8080", 2)
		})
	}
}

func checkFastOpen(t *testing.T, entry, f *handoffFixture, target string, origin uint32) {
	t.Helper()
	if err := f.podNS.Do(func() error { return os.WriteFile("/proc/sys/net/ipv4/tcp_fastopen", []byte("3"), 0600) }); err != nil {
		t.Fatal(err)
	}
	fastOpenOption(t, f.listener, unix.TCP_FASTOPEN, 16)
	for i, ns := range entry.peerNS {
		if origin == 2 {
			var v [8]byte
			copy(v[:], f.peerVTEP[i].Attrs().HardwareAddr)
			binary.NativeEndian.PutUint16(v[6:], 1<<14)
			if err := f.collection.Maps["cilium_vtep_peers4"].Update(wireIP(entry.under[i].ip), v, ebpf.UpdateExist); err != nil {
				t.Fatal(err)
			}
		}
		if err := ns.Do(func() error { return os.WriteFile("/proc/sys/net/ipv4/tcp_fastopen", []byte("1"), 0600) }); err != nil {
			t.Fatal(err)
		}
		// First connect obtains the server cookie; second must send data in the SYN.
		for attempt := 0; attempt < 2; attempt++ {
			port := 48600 + i*2 + attempt
			if origin == 2 {
				f.policy(t, uint32(port), 3)
			}
			var client net.Conn
			payload := []byte{byte(i), byte(attempt), 42}
			if err := ns.Do(func() error {
				d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: port}, Control: func(_, _ string, raw syscall.RawConn) error {
					var inner error
					if err := raw.Control(func(fd uintptr) { inner = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1) }); err != nil {
						return err
					}
					return inner
				}}
				var err error
				client, err = d.Dial("tcp4", target)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			deadline := time.Now().Add(4 * time.Second)
			client.SetDeadline(deadline)
			if _, err := client.Write(payload); err != nil {
				t.Fatal(err)
			}
			f.listener.SetDeadline(deadline)
			server, err := f.listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			server.SetDeadline(deadline)
			if owner := f.owner(t, server); owner.Peer != wireIP(entry.under[i].ip) || uint32(owner.Origin) != origin {
				t.Fatal("wrong Fast Open owner")
			}
			var buf [3]byte
			if _, err := io.ReadFull(server, buf[:]); err != nil || string(buf[:]) != string(payload) {
				t.Fatalf("payload: %v", err)
			}
			if _, err := server.Write(buf[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(client, buf[:]); err != nil || string(buf[:]) != string(payload) {
				t.Fatalf("reply: %v", err)
			}
			if attempt == 1 {
				raw, err := client.(*net.TCPConn).SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				var info *unix.TCPInfo
				var inner error
				if err := raw.Control(func(fd uintptr) { info, inner = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }); err != nil {
					t.Fatal(err)
				}
				const synData = 1 << 5
				if inner != nil || info.Options&synData == 0 {
					t.Fatalf("Linux did not acknowledge SYN data: %v", inner)
				}
			}
		}
	}
}
