// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"context"
	"log/slog"
	"path/filepath"

	"github.com/cilium/hive/cell"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/cgroups"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
)

// Cell owns the socket controller, not the superseded CT/guard experiment.
var Cell = cell.Module("vtep-return-affinity", "Experimental tunnel socket return affinity",
	cell.Config(relayConfig{}),
	cell.Invoke(registerCloseRelay),
	cell.Provide(provideController, gatewayCommands))

func provideController(lc cell.Lifecycle, logger *slog.Logger) *Controller {
	c := NewController(logger, ControllerConfig{
		Enabled: option.Config.EnableExperimentalVTEPReturnAffinity,
		Journal: filepath.Join(option.Config.StateDir, "vtep-return-affinity.json"),
		Pins:    filepath.Join(bpf.CiliumPath(), "vtep-return-affinity"),
		Cgroup:  cgroups.GetCgroupRoot(),
	})
	lc.Append(cell.Hook{OnStart: func(cell.HookContext) error { return c.Start() },
		OnStop: func(cell.HookContext) error { return c.Close() }})
	if c.Enabled() {
		dir := filepath.Join(c.cfg.Pins, "maps")
		collector := &capacityCollector{read: func(ctx context.Context) CapacityReport { return InspectCapacity(ctx, dir) }}
		lc.Append(cell.Hook{OnStart: func(cell.HookContext) error { return metrics.Register(collector) }, OnStop: func(cell.HookContext) error { metrics.Unregister(collector); return nil }})
	}
	return c
}
