// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package loader

import (
	"context"
	"fmt"
	dpbpf "github.com/cilium/cilium/bpf"
	"io"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/datapath/vtep/returnaffinity"
	endpoint "github.com/cilium/cilium/pkg/endpoint/types"
	"github.com/cilium/cilium/pkg/option"
)

func (l *loader) initializeVTEPReturn(_ context.Context, cfg *config.Config, tc tunnel.Config) error {
	if l.affinity == nil {
		if option.Config.EnableExperimentalVTEPReturnAffinity {
			return fmt.Errorf("VTEP return-affinity controller is missing")
		}
		return nil
	}
	if !l.affinity.Enabled() {
		return l.affinity.InitializeRuntime(nil)
	}
	protocol := tc.EncapProtocol()
	if !option.Config.EnableVTEP || !option.Config.EnableIPv4 || option.Config.EnableIPv6 ||
		(option.Config.DatapathMode != "veth" && option.Config.DatapathMode != "netkit-l2" && option.Config.DatapathMode != "netkit") || !option.Config.EnableTCX ||
		option.Config.UnsafeDaemonConfigOption.EnableHostLegacyRouting || option.Config.EnableL7Proxy ||
		option.Config.EnableEndpointRoutes || cfg.EnableIPSec || cfg.EnableWireguard ||
		(protocol != tunnel.VXLAN && protocol != tunnel.Geneve) || tc.UnderlayProtocol() == tunnel.IPv6 {
		return fmt.Errorf("experimental VTEP return affinity requires IPv4-only VXLAN or Geneve with veth or Netkit L2/L3, TCX and BPF host routing; endpoint routes, proxies and encryption are unsupported")
	}
	if cfg.LBConfig.DSRConfig.Enable {
		return fmt.Errorf("experimental VTEP return affinity requires DSR to be disabled")
	}
	f, err := dpbpf.Collections.Open("bpf_vtep_return.o")
	if err != nil {
		return err
	}
	defer f.Close()
	spec, err := ebpf.LoadCollectionSpecFromReader(f.(io.ReaderAt))
	if err != nil {
		return err
	}
	return l.affinity.InitializeRuntime(spec)
}

func affinityRegistration(ep endpoint.Endpoint) (returnaffinity.EndpointRegistration, error) {
	paths, ok := ep.(interface {
		GetContainerNetnsPath() string
		GetContainerInterfaceName() string
	})
	if !ok || !ep.RequireBPFRouting() || !ep.IPv4Address().IsValid() || ep.IPv6Address().IsValid() {
		return returnaffinity.EndpointRegistration{}, fmt.Errorf("endpoint lacks the required IPv4 CNI metadata")
	}
	return returnaffinity.EndpointRegistration{
		NetkitL3: option.Config.DatapathMode == "netkit",
		NetkitL2: option.Config.DatapathMode == "netkit-l2",
		Cookie:   ep.GetEndpointNetNsCookie(), HostInterface: ep.InterfaceName(), HostIfindex: ep.GetIfIndex(),
		NamespacePath: paths.GetContainerNetnsPath(), ContainerInterface: paths.GetContainerInterfaceName(),
	}, nil
}
