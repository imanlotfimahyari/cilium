// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"bytes"
	"testing"

	"github.com/cilium/ebpf"

	dpbpf "github.com/cilium/cilium/bpf"
)

func TestEmbeddedAffinityObjects(t *testing.T) {
	for _, name := range []string{"bpf_lxc.o", "bpf_overlay.o", "bpf_lxc_service.o", "bpf_lxc_vtep.o", "bpf_overlay_vtep.o", "bpf_vtep_return.o"} {
		t.Run(name, func(t *testing.T) {
			data, err := dpbpf.Collections.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			runtime := name == "bpf_vtep_return.o"
			service := name != "bpf_lxc.o" && name != "bpf_overlay.o"
			for _, want := range socketMapSpecs(SocketCapacity) {
				got := spec.Maps[want.Name]
				if got == nil {
					// The agent creates the schema marker separately when pinning.
					if (runtime && want.Name != SocketSchemaMap) || service && want.Name == ServiceReverseMap {
						t.Errorf("missing %s", want.Name)
					}
					continue
				}
				if !service {
					t.Errorf("default contains %s", want.Name)
				}
				if got.Type != want.Type || got.KeySize != want.KeySize || got.ValueSize != want.ValueSize || got.MaxEntries != want.MaxEntries || got.Flags != want.Flags {
					t.Errorf("schema mismatch for %s: %v vs %v", want.Name, got, want)
				}
			}
			if runtime {
				for _, hook := range managedTracingHooks {
					if p := spec.Programs[hook]; p == nil || p.Type != ebpf.Tracing {
						t.Errorf("missing tracing program %s", hook)
					}
				}
			}
		})
	}
}
