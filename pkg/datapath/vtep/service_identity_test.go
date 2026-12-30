// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package vtep

import (
	"github.com/cilium/cilium/pkg/identity"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
	"strings"
	"testing"

	"github.com/cilium/cilium/pkg/datapath/vtep/returnaffinity"
)

func TestConfigureServiceIdentities(t *testing.T) {
	tests := []struct {
		name        string
		assignments []string
		fixed       map[string]string
		wantIDs     [2]uint16
		invalid     bool
	}{
		{name: "default world"},
		{
			name:        "separate tenants",
			assignments: []string{"192.0.2.2=129", "192.0.2.1=128"},
			fixed:       map[string]string{"128": "vtep-tenant-a", "129": "vtep-tenant-b"},
			wantIDs:     [2]uint16{128, 129},
		},
		{
			name:        "shared tenant",
			assignments: []string{"192.0.2.1=128", "192.0.2.2=128"},
			fixed:       map[string]string{"128": "vtep-tenant-a"},
			wantIDs:     [2]uint16{128, 128},
		},
		{
			name: "missing peer", assignments: []string{"192.0.2.1=128"},
			invalid: true,
		},
		{
			name:        "duplicate peer",
			assignments: []string{"192.0.2.1=128", "192.0.2.1=128"},
			invalid:     true,
		},
		{
			name:        "unconfigured peer",
			assignments: []string{"192.0.2.1=128", "192.0.2.3=128"},
			fixed:       map[string]string{"128": "vtep-tenant-a"},
			invalid:     true,
		},
		{
			name:        "non-tenant fixed identity",
			assignments: []string{"192.0.2.1=128", "192.0.2.2=129"},
			fixed:       map[string]string{"128": "vtep-tenant-a", "129": "some-other-purpose"},
			invalid:     true,
		},
		{
			name:        "same label for different identities",
			assignments: []string{"192.0.2.1=128", "192.0.2.2=129"},
			fixed:       map[string]string{"128": "vtep-tenant-a", "129": "vtep-tenant-a"},
			invalid:     true,
		},
		{
			name:        "built-in identity",
			assignments: []string{"192.0.2.1=2", "192.0.2.2=129"},
			invalid:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			peers := []returnaffinity.Peer{
				{Address: [4]byte{192, 0, 2, 1}}, {Address: [4]byte{192, 0, 2, 2}},
			}
			for i, entry := range tt.assignments {
				_, id, _ := strings.Cut(entry, "=")
				tt.assignments[i] += "=" + tt.fixed[id]
			}
			labels, err := ServiceTenantLabels(tt.assignments, nil)
			if err == nil {
				err = configureServiceIdentities(peers, tt.assignments, labels)
			}
			if (err != nil) != tt.invalid {
				t.Fatalf("unexpected validation result: %v", err)
			}
			if tt.invalid {
				return
			}
			for i, want := range tt.wantIDs {
				if peers[i].ServiceIdentity != want || (want != 0 && peers[i].ServiceLabel == "") {
					t.Fatalf("peer %d got identity %d and label %q", i, peers[i].ServiceIdentity, peers[i].ServiceLabel)
				}
			}
		})
	}
}

func TestTenantMigration(t *testing.T) {
	mapping := []string{"192.0.2.1=128=vtep-tenant-a"}
	for _, legacy := range []map[string]string{{"128": "other"}, {"129": "vtep-tenant-a"}} {
		if _, err := ServiceTenantLabels(mapping, legacy); err == nil {
			t.Fatal("accepted conflicting legacy entry")
		}
	}
	for _, entry := range []string{"192.0.2.2=128", "192.0.2.2=128=vtep-tenant-b", "192.0.2.2=2=vtep-tenant-b"} {
		if _, err := ServiceTenantLabels(append(mapping, entry), nil); err == nil {
			t.Fatal("accepted invalid tenant")
		}
	}
}

func TestLocalTenantIdentityAllocation(t *testing.T) {
	identity.RegisterLocalLabelSource("vtep")
	a := testidentity.NewMockIdentityAllocator(nil)
	first, err := allocateTenant(a, "vtep-tenant-a", 0)
	if err != nil || !identity.NumericIdentity(first).HasLocalScope() {
		t.Fatal(first, err)
	}
	second, err := allocateTenant(a, "vtep-tenant-b", 0)
	if err != nil || first == second {
		t.Fatal(second, err)
	}
	if _, err := allocateTenant(a, "vtep-tenant-b", first); err == nil {
		t.Fatal("cross-tenant reuse")
	}
	if _, err := allocateTenant(a, "vtep-tenant-a", 128); err == nil {
		t.Fatal("reserved identity accepted")
	}
	restarted := testidentity.NewMockIdentityAllocator(nil)
	if got, err := allocateTenant(restarted, "vtep-tenant-b", second); err != nil || got != second {
		t.Fatal("restore", err)
	}
}
