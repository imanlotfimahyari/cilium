// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package vtep

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/spf13/pflag"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/cilium/cilium/pkg/datapath/tunnel"
	"github.com/cilium/cilium/pkg/datapath/vtep/returnaffinity"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/cache"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/maps/vtep"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

var Cell = cell.Module(
	"vtep-integration",
	"VXLAN Tunnel Endpoint Integration",

	cell.Config(config{
		VTEPSyncInterval:  1 * time.Minute,
		VTEPServiceMapMax: 4096,
		VTEPEndpoint:      []string{},
		VTEPCIDR:          []string{},
		VTEPMAC:           []string{},
	}),
	cell.Invoke(newVTEPManager),
	returnaffinity.Cell,
)

type vtepManagerParams struct {
	cell.In

	Logger    *slog.Logger
	Lifecycle cell.Lifecycle
	JobGroup  job.Group

	Allocator cache.IdentityAllocator `optional:"true"`
	VTEPMap   vtep.Map
	Config    config
	Affinity  *returnaffinity.Controller
	Tunnel    tunnel.Config
}

func newVTEPManager(params vtepManagerParams) error {
	var ingress, secondary [4]byte
	if raw := params.Config.VTEPPreserveRouter; raw != "" {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || !params.Config.VTEPServicePreserveClientIP {
			return fmt.Errorf("vtep-preserve-router requires an ingress router IPv4 and client IP preservation")
		}
		ingress = ip.As4()
	}
	if raw := params.Config.VTEPPreserveRouterSecondary; raw != "" {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ingress == [4]byte{} || ip.As4() == ingress {
			return fmt.Errorf("vtep-preserve-router-secondary requires a distinct primary ingress router IPv4")
		}
		secondary = ip.As4()
	}
	assignments := params.Config.VTEPServicePeerIdentities
	local := len(params.Config.VTEPServiceLocalTenants) > 0
	if local {
		if len(assignments) > 0 || params.Allocator == nil || !option.NetworkPolicyEnabled(option.Config) || !option.Config.RestoreState {
			return fmt.Errorf("local VTEP tenants require policy, restore-state, an allocator and no reserved peer assignments")
		}
		assignments = params.Config.VTEPServiceLocalTenants
		identity.RegisterLocalLabelSource("vtep")
	}
	if (params.Config.VTEPDirectUDPEnd != 0 || params.Config.VTEPRemoteDirectUDP) && params.Config.VTEPDirectUDPPort == 0 {
		return fmt.Errorf("direct UDP options require a starting port")
	}
	if (params.Config.VTEPServiceRemoteUDP || params.Config.VTEPDirectUDPPort != 0) && (!params.Config.VTEPServiceUDP || len(assignments) == 0) {
		return fmt.Errorf("remote or direct UDP requires UDP and explicit tenant identities")
	}
	if params.Config.VTEPServiceUDPExpiry && !params.Config.VTEPServiceUDP {
		return fmt.Errorf("vtep-service-udp-expiry requires vtep-service-udp")
	}
	if (len(assignments) != 0 || params.Config.VTEPTCPFastOpen || params.Config.VTEPServicePreserveClientIP || params.Config.VTEPServiceUDP || params.Config.VTEPServiceNodePort || params.Config.VTEPServiceClusterIP || len(params.Config.VTEPDrainingPeers) > 0) &&
		(!option.Config.EnableVTEP || params.Affinity == nil || !params.Affinity.Enabled() ||
			(params.Tunnel.EncapProtocol() != tunnel.Geneve && params.Tunnel.EncapProtocol() != tunnel.VXLAN)) {
		return fmt.Errorf("vtep-service-peer-identities requires experimental VXLAN or Geneve VTEP return affinity")
	}
	if !option.Config.EnableVTEP {
		return nil
	}

	validatedConfig, err := params.Config.validatedConfig()
	if err != nil {
		return fmt.Errorf("invalid vtep config: %w", err)
	}
	if params.Affinity != nil {
		peers := make([]returnaffinity.Peer, len(validatedConfig.vtepEndpoints))
		for i, p := range validatedConfig.vtepEndpoints {
			peers[i].PreserveRouter = ingress
			peers[i].SecondaryRouter = secondary
			peers[i].DirectUDPEnd = params.Config.VTEPDirectUDPEnd
			peers[i].RemoteDirectUDP = params.Config.VTEPRemoteDirectUDP
			peers[i].DirectUDPPort = params.Config.VTEPDirectUDPPort
			peers[i].RemoteUDP = params.Config.VTEPServiceRemoteUDP
			if params.Config.VTEPServiceUDPExpiry {
				peers[i].ServiceFlags |= returnaffinity.PeerUDPExpiry
			}
			if params.Config.VTEPTCPFastOpen {
				peers[i].ServiceFlags |= returnaffinity.PeerTFO
			}
			if params.Config.VTEPServicePreserveClientIP {
				peers[i].ServiceFlags |= returnaffinity.PeerPreserve
			}
			if params.Config.VTEPServiceUDP {
				peers[i].ServiceFlags |= returnaffinity.PeerUDP
			}
			if params.Config.VTEPServiceNodePort {
				peers[i].ServiceFlags |= returnaffinity.PeerNodePort
			}
			if params.Config.VTEPServiceClusterIP {
				peers[i].ServiceFlags |= returnaffinity.PeerClusterIP
			}
			peers[i].Address = p.As4()
			copy(peers[i].MAC[:], validatedConfig.vtepMACs[i][:])
		}
		legacy := option.Config.FixedIdentityMapping
		if local {
			legacy = nil
		}
		tenants, err := ServiceTenantLabels(assignments, legacy)
		if err != nil {
			return err
		}
		for id, label := range tenants {
			if !local && identity.GetReservedID(label).StringID() != id {
				return fmt.Errorf("VTEP tenant identity was not registered before policy initialization")
			}
		}
		if err := configureServiceIdentities(peers, assignments, tenants); err != nil {
			return err
		}
		if local {
			if err := params.Affinity.ConfigureLocalTenants(func(name string, old uint32) (uint32, error) {
				return allocateTenant(params.Allocator, name, old)
			}); err != nil {
				return err
			}
		}
		if err := params.Affinity.ConfigurePeers(peers); err != nil {
			return err
		}
		if params.Affinity.Enabled() {
			var draining [][4]byte
			for _, raw := range params.Config.VTEPDrainingPeers {
				ip, err := netip.ParseAddr(raw)
				if err != nil || !ip.Is4() {
					return fmt.Errorf("draining VTEPs require IPv4 addresses")
				}
				draining = append(draining, ip.As4())
			}
			if err := params.Affinity.ConfigureAdmission(params.Config.VTEPServiceMapMax, draining); err != nil {
				return err
			}
		}
	}

	mgr := &vtepManager{
		logger:  params.Logger,
		vtepMap: params.VTEPMap,
		config:  *validatedConfig,
	}

	// Start job to setup and periodically verify VTEP endpoints and routes.

	// use trigger to enforce first execution immediately when the timer job starts
	tr := job.NewTrigger()
	tr.Trigger()
	params.JobGroup.Add(job.Timer("sync-vtep", mgr.syncVTEP, params.Config.VTEPSyncInterval, job.WithTrigger(tr)))

	return nil
}

const ServicePeerFlag = "vtep-service-peer-identities"

// ServiceTenantLabels validates the entire peer=ID=label set before the daemon
// registers any reserved identity. Legacy mappings are only a collision check.
func ServiceTenantLabels(assignments []string, legacy map[string]string) (map[string]string, error) {
	tenants := make(map[string]string)
	seen := make(map[netip.Addr]bool)
	for _, entry := range assignments {
		addr, rest, _ := strings.Cut(entry, "=")
		value, label, _ := strings.Cut(rest, "=")
		ip, err := netip.ParseAddr(addr)
		if err != nil || !ip.Is4() || seen[ip] {
			return nil, fmt.Errorf("%s requires unique IPv4 peers", ServicePeerFlag)
		}
		seen[ip] = true
		id, err := identity.ParseNumericIdentity(value)
		if err != nil || !identity.IsUserReservedIdentity(id) || id.StringID() != value ||
			!strings.HasPrefix(label, "vtep-tenant-") || len(validation.IsDNS1123Label(label)) != 0 {
			return nil, fmt.Errorf("%s expects peer=128..255=vtep-tenant-name", ServicePeerFlag)
		}
		for k, v := range legacy {
			other, err := identity.ParseNumericIdentity(k)
			if err != nil || other == id || v == label {
				return nil, fmt.Errorf("VTEP tenant conflicts with a legacy identity mapping")
			}
		}
		for k, v := range tenants {
			if (k == value) != (v == label) {
				return nil, fmt.Errorf("VTEP tenant labels and IDs must correspond one-to-one")
			}
		}
		tenants[value] = label
	}
	return tenants, nil
}

// configureServiceIdentities requires a mapping for every exact peer when
// tenant policy is enabled. The same fixed identity may serve multiple peers
// for one tenant. Its label is journaled so changing it also requires a drain.
func configureServiceIdentities(peers []returnaffinity.Peer, assignments []string, fixed map[string]string) error {
	if len(assignments) == 0 {
		return nil
	}
	if len(assignments) != len(peers) {
		return fmt.Errorf("vtep-service-peer-identities must cover every exact VTEP peer")
	}
	mappings := make(map[string]string, len(assignments))
	for _, assignment := range assignments {
		address, value, ok := strings.Cut(assignment, "=")
		if _, duplicate := mappings[address]; !ok || duplicate {
			return fmt.Errorf("vtep-service-peer-identities requires a single address=identity assignment per peer")
		}
		mappings[address], _, _ = strings.Cut(value, "=")
	}
	for i := range peers {
		peer := &peers[i]
		value := mappings[netip.AddrFrom4(peer.Address).String()]
		id, err := identity.ParseNumericIdentity(value)
		if err != nil || !identity.IsUserReservedIdentity(id) || value != id.StringID() {
			return fmt.Errorf("each exact VTEP peer requires a canonical user-reserved Service identity")
		}
		label := fixed[value]
		if label == "" {
			return fmt.Errorf("missing VTEP Service tenant label")
		}
		peer.ServiceIdentity = uint16(id)
		peer.ServiceLabel = label
	}
	return nil
}

type config struct {
	VTEPSyncInterval            time.Duration
	VTEPEndpoint                []string
	VTEPCIDR                    []string
	VTEPMAC                     []string
	VTEPServiceLocalTenants     []string
	VTEPServicePeerIdentities   []string
	VTEPDirectUDPPort           uint16
	VTEPDirectUDPEnd            uint16
	VTEPRemoteDirectUDP         bool
	VTEPServiceRemoteUDP        bool
	VTEPServiceUDPExpiry        bool
	VTEPTCPFastOpen             bool
	VTEPPreserveRouter          string
	VTEPPreserveRouterSecondary string
	VTEPServicePreserveClientIP bool
	VTEPServiceUDP              bool
	VTEPServiceMapMax           uint32
	VTEPDrainingPeers           []string
	VTEPServiceNodePort         bool
	VTEPServiceClusterIP        bool
}

func (r config) Flags(flags *pflag.FlagSet) {
	flags.Duration("vtep-sync-interval", r.VTEPSyncInterval, "Interval for VTEP sync")
	flags.StringSlice("vtep-endpoint", r.VTEPEndpoint, "List of VTEP IP addresses")
	flags.StringSlice("vtep-cidr", r.VTEPCIDR, "List of VTEP CIDRs that will be routed towards VTEPs for traffic cluster egress")
	flags.StringSlice("vtep-mac", r.VTEPMAC, "List of VTEP MAC addresses for forwarding traffic outside the cluster")
	flags.Uint32("vtep-service-map-max", r.VTEPServiceMapMax, "VTEP Service binding capacity per ingress node")
	flags.StringSlice("vtep-draining-peers", r.VTEPDrainingPeers, "Exact VTEPs refusing new connections")
	flags.Uint16("vtep-direct-udp-end", 0, "Last inclusive dedicated pod UDP port (zero selects just the starting port)")
	flags.Bool("vtep-remote-direct-udp", false, "Relay direct UDP to remote pods on the configured ports")
	flags.Uint16("vtep-direct-udp-port", 0, "First dedicated pod UDP server port for VTEP affinity (zero disables)")
	flags.Bool("vtep-service-remote-udp", false, "Relay UDP Services to remote backends with explicit tenant identities")
	flags.Bool("vtep-service-udp-expiry", false, "Expire UDP reservations after five idle minutes and two minutes of quarantine")
	flags.Bool("vtep-tcp-fast-open", false, "Allow cookie-bearing TCP Fast Open SYN data for IPv4 VTEP pods and Services")
	flags.String("vtep-preserve-router", "", "Primary Cilium router IPv4 for remote TCP client preservation")
	flags.String("vtep-preserve-router-secondary", "", "Second Cilium router IPv4 for partitioned TCP client preservation")
	flags.Bool("vtep-service-preserve-client-ip", false, "Preserve client IP for IPv4 TCP Services; reserve translated port range")
	flags.Bool("vtep-service-udp", false, "Allow local UDP Service backends")
	flags.Bool("vtep-service-node-port", false, "Allow routable IPv4 NodePort frontends")
	flags.Bool("vtep-service-cluster-ip", false, "Allow externally routable IPv4 ClusterIP frontends")
	flags.StringSlice("vtep-service-local-tenants", r.VTEPServiceLocalTenants, "Experimental Service tenant mappings: IPv4=relay-slot=vtep-tenant-name; use node-local policy identities")
	flags.StringSlice(ServicePeerFlag, r.VTEPServicePeerIdentities, "Experimental Service tenant mappings: IPv4=ID=vtep-tenant-name for every peer")
}

func (r config) validatedConfig() (*vtepManagerConfig, error) {
	config := vtepManagerConfig{}

	if r.VTEPSyncInterval <= 0 {
		return nil, fmt.Errorf("VTEP sync interval must be positive (got %s)", r.VTEPSyncInterval)
	}

	if len(r.VTEPEndpoint) < 1 {
		return nil, fmt.Errorf("If VTEP is enabled, at least one VTEP device must be configured")
	}

	if len(r.VTEPEndpoint) > defaults.MaxVTEPDevices {
		return nil, fmt.Errorf("VTEP must not exceed %d VTEP devices (Found %d VTEPs)", defaults.MaxVTEPDevices, len(r.VTEPEndpoint))
	}

	if len(r.VTEPEndpoint) != len(r.VTEPCIDR) ||
		len(r.VTEPEndpoint) != len(r.VTEPMAC) {
		return nil, fmt.Errorf("VTEP configuration must have the same number of Endpoint, VTEP and MAC configurations (Found %d endpoints, %d MACs, %d CIDR ranges)", len(r.VTEPEndpoint), len(r.VTEPMAC), len(r.VTEPCIDR))
	}

	for _, ep := range r.VTEPEndpoint {
		endpoint, err := netip.ParseAddr(ep)
		if err != nil {
			return nil, fmt.Errorf("Invalid VTEP IP: %v", ep)
		}
		if !endpoint.Is4() {
			return nil, fmt.Errorf("Invalid VTEP IPv4 address %v", endpoint)
		}
		config.vtepEndpoints = append(config.vtepEndpoints, endpoint)
	}

	for _, v := range r.VTEPCIDR {
		externalCIDR, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, fmt.Errorf("Invalid VTEP CIDR: %v", v)
		}
		config.vtepCIDRs = append(config.vtepCIDRs, externalCIDR.Masked())
	}

	for _, m := range r.VTEPMAC {
		externalMAC, err := mac.ParseMAC(m)
		if err != nil {
			return nil, fmt.Errorf("Invalid VTEP MAC: %v", m)
		}
		config.vtepMACs = append(config.vtepMACs, externalMAC)
	}

	return &config, nil
}

// A relay slot is not a policy identity. Allocate the label in the receiving
// node's local scope and verify the allocator actually honored the request.
func allocateTenant(a cache.IdentityAllocator, name string, previous uint32) (uint32, error) {
	want := labels.Labels{"tenant": labels.NewLabel("tenant", name, "vtep")}
	old := identity.NumericIdentity(previous)
	if old != 0 && !old.HasLocalScope() {
		return 0, fmt.Errorf("invalid restored VTEP policy identity")
	}
	id, _, err := a.AllocateLocalIdentity(want, true, old)
	if err != nil {
		return 0, err
	}
	if id == nil || !id.ID.HasLocalScope() || !id.Labels.Equals(want) || (old != 0 && id.ID != old) {
		return 0, fmt.Errorf("cannot recover exact VTEP tenant identity")
	}
	return uint32(id.ID), nil
}
