// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"fmt"
	"testing"
	"time"

	"github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/identity"
)

func TestAffinitySnapshotWithEndpointLocked(t *testing.T) {
	for _, atHostNS := range []bool{false, true} {
		t.Run(fmt.Sprintf("host_namespace_%t", atHostNS), func(t *testing.T) {
			testAffinitySnapshotWithEndpointLocked(t, atHostNS)
		})
	}
}

func testAffinitySnapshotWithEndpointLocked(t *testing.T, atHostNS bool) {
	s := setupEndpointSuite(t)
	ep := s.endpointCreator(t, 256, identity.NumericIdentity(1256), s.createEndpointParams(t))
	dir := t.TempDir()
	ep.unconditionalLock()
	ep.properties[types.PropertyVTEPReturnAffinity] = true
	ep.properties[types.PropertyAtHostNS] = atHostNS
	done := make(chan *epInfoCache, 1)
	go func() { done <- ep.createEpInfoCache(dir) }()
	select {
	case snapshot := <-done:
		delete(ep.properties, types.PropertyVTEPReturnAffinity)
		ep.unlock()
		if snapshot.GetPropertyValue(types.PropertyVTEPReturnAffinity) != true {
			t.Fatal("snapshot lost affinity selection")
		}
	case <-time.After(2 * time.Second):
		ep.unlock()
		<-done
		t.Fatal("snapshot re-entered the endpoint lock")
	}
}
