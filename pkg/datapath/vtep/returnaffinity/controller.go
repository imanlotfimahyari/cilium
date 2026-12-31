// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

package returnaffinity

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"

	"github.com/cilium/cilium/pkg/netns"
)

const SocketCapacity = 4096

// Upper bits of the peer map value, shared with vtep_return_peer.h.
const (
	peerDrain       uint16 = 1 << 8
	peerManualDrain uint16 = 1 << 13
	PeerNodePort    uint16 = 1 << 9
	PeerClusterIP   uint16 = 1 << 10
	PeerUDP         uint16 = 1 << 11
	PeerUDPExpiry   uint16 = 1 << 15
	PeerTFO         uint16 = 1 << 14
	PeerPreserve    uint16 = 1 << 12
)

func validServiceMax(n uint32) bool { return n >= 256 && n <= 65536 }

// ConfigureAdmission is called before Start. Drain is mutable across restarts,
// unlike peer addresses, identities and frontend permissions in the journal.
func (c *Controller) ConfigureAdmission(maximum uint32, draining [][4]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started || !validServiceMax(maximum) {
		return fmt.Errorf("VTEP Service capacity must be 256..65536 before startup")
	}
	next := make(map[[4]byte]bool)
	for _, addr := range draining {
		if next[addr] || !slices.ContainsFunc(c.peers, func(p Peer) bool { return p.Address == addr }) {
			return fmt.Errorf("draining peers must be unique configured VTEPs")
		}
		next[addr] = true
	}
	c.serviceMax, c.draining = maximum, next
	return nil
}

func (c *Controller) peerValue(p Peer) (v [8]byte) {
	copy(v[:], p.MAC[:])
	flags := p.ServiceIdentity | p.ServiceFlags
	if c.draining[p.Address] {
		flags |= peerDrain
	}
	binary.NativeEndian.PutUint16(v[6:], flags)
	return v
}

// A MAC rotation keeps the same gateway, tenant and protocol permissions.
// Require an explicit deployment hold as well as an existing manual hold.
// If interrupted, only the journaled target can finish the transition.
func (c *Controller) checkRotation(j socketJournal) error {
	for _, p := range c.peers {
		if slices.Contains(j.RetiredPeers, p.Address) {
			return fmt.Errorf("retired gateway address cannot be reused until disable")
		}
	}
	if j.WorkloadDrain {
		for _, p := range c.peers {
			if !c.draining[p.Address] {
				return fmt.Errorf("release workload drain before removing peer holds")
			}
		}
	}
	if j.PendingRemoval != nil || len(c.peers) < len(j.Peers) {
		_, err := c.removal(j)
		return err
	}
	if j.PendingAdd != nil || len(c.peers) > len(j.Peers) {
		_, _, err := c.replacement(j)
		return err
	}
	if len(j.Peers) != len(c.peers) || (j.PendingMAC != nil &&
		(!slices.Equal(j.PendingMAC, c.peers) || slices.Equal(j.Peers, c.peers))) {
		return fmt.Errorf("changed peer set or incomplete gateway MAC rotation")
	}
	for i, old := range j.Peers {
		next := c.peers[i]
		if old == next {
			continue
		}
		old.MAC = next.MAC
		if old != next || !j.Initialized || !c.draining[next.Address] {
			return fmt.Errorf("exact VTEP peers changed; drain and disable before reconfiguration")
		}
	}
	return nil
}

func (c *Controller) restorePeer(i int, got [8]byte) ([8]byte, error) {
	old, next := c.journal.Peers[i], c.peers[i]
	if old == next {
		return c.admissionValue(next, got, "restore")
	}
	flags := binary.NativeEndian.Uint16(got[6:])
	if flags&(peerManualDrain|peerDrain) != peerManualDrain|peerDrain {
		return got, fmt.Errorf("gateway MAC rotation requires a pre-existing manual drain")
	}
	if c.journal.PendingMAC != nil && [6]byte(got[:6]) == next.MAC {
		return c.admissionValue(next, got, "restore")
	}
	want, err := c.admissionValue(old, got, "restore")
	if err != nil {
		return got, err
	}
	copy(want[:6], next.MAC[:])
	return want, nil
}

// All UDP flows share a node-local budget. Its non-tenant key is independent
// of the ingress router (0) and the configured tenant slots (128..255).
const udpBudgetKey = ^uint32(0)

func (c *Controller) udpLimit() uint32 {
	for _, p := range c.peers {
		if p.ServiceFlags&PeerUDP != 0 {
			return c.serviceMax / 2
		}
	}
	return 0
}

func (p Peer) routerSlot() [2]uint32 {
	return [2]uint32{binary.NativeEndian.Uint32(p.PreserveRouter[:]), binary.NativeEndian.Uint32(p.SecondaryRouter[:])}
}

// Validate every pin before recording intent or updating any gateway.
func (c *Controller) restoreAdmission() error {
	ids := make(map[uint32][2]uint32)
	if router := c.peers[0].PreserveRouter; router != [4]byte{} {
		ids[0] = c.peers[0].routerSlot()
	}
	for _, peer := range c.peers {
		if peer.ServiceIdentity != 0 {
			ids[uint32(peer.ServiceIdentity)] = peer.servicePermissions()
		}
	}
	if limit := c.udpLimit(); limit > 0 {
		ids[udpBudgetKey] = [2]uint32{limit, 0}
	}
	var id uint32
	var permission [2]uint32
	pinned := c.bundle.maps[ServiceIdentityMap].Iterate()
	for pinned.Next(&id, &permission) {
		if id == udpBudgetKey {
			if permission[1] > permission[0] {
				return fmt.Errorf("invalid pinned UDP budget")
			}
			permission[1] = 0 // compare only the immutable limit, never reset usage
		}
		if expected, ok := ids[id]; !ok || permission != expected {
			return fmt.Errorf("unexpected pinned Service tenant or permission")
		}
		delete(ids, id)
	}
	if err := pinned.Err(); err != nil {
		return err
	}
	if len(ids) != 0 {
		return fmt.Errorf("missing pinned Service tenant")
	}
	m := c.bundle.maps[SocketPeerMap]
	if len(c.peers) < len(c.journal.Peers) {
		return c.removeGateway(m)
	}
	if len(c.peers) > len(c.journal.Peers) {
		return c.stageGateway(m)
	}
	changes := make(map[uint32][8]byte)
	for i, p := range c.peers {
		key := binary.NativeEndian.Uint32(p.Address[:])
		var got [8]byte
		if err := m.Lookup(key, &got); err != nil {
			return fmt.Errorf("missing pinned VTEP peer: %w", err)
		}
		want, err := c.restorePeer(i, got)
		if err != nil {
			return err
		}
		if got == want {
			continue
		}
		changes[key] = want
	}
	var k uint32
	var v [8]byte
	it := m.Iterate()
	count := 0
	for it.Next(&k, &v) {
		count++
		if count > len(c.peers) {
			return fmt.Errorf("unexpected pinned VTEP peer")
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	if count != len(c.peers) {
		return fmt.Errorf("incomplete pinned VTEP peer set")
	}
	if !slices.Equal(c.journal.Peers, c.peers) && c.journal.PendingMAC == nil {
		intent := c.journal
		intent.PendingMAC = slices.Clone(c.peers)
		if err := writeJournal(c.cfg.Journal, intent); err != nil {
			return err
		}
		c.journal = intent
	}
	for _, drain := range []bool{true, false} {
		for key, value := range changes {
			if (binary.NativeEndian.Uint16(value[6:])&peerDrain != 0) == drain {
				if err := m.Update(key, value, ebpf.UpdateExist); err != nil {
					return err
				}
			}
		}
	}
	if c.journal.PendingMAC != nil {
		done := c.journal
		done.Peers, done.PendingMAC = done.PendingMAC, nil
		if err := writeJournal(c.cfg.Journal, done); err != nil {
			return err
		}
		c.journal = done
	}
	return nil
}

type ControllerConfig struct {
	Enabled               bool
	Journal, Pins, Cgroup string
}

// Controller is shared by the agent lifecycle and synchronous endpoint loader.
// Closing descriptors preserves links, maps and readiness across agent restart.
// Only an explicit, verified drain permits a disabled agent to remove pins.
type Controller struct {
	localTenant                   func(string, uint32) (uint32, error)
	serviceMax                    uint32
	draining                      map[[4]byte]bool
	mu                            sync.Mutex
	logger                        *slog.Logger
	cfg                           ControllerConfig
	journal                       socketJournal
	peers                         []Peer
	lease                         *os.File
	bundle                        *SocketBundle
	spec                          *ebpf.CollectionSpec
	collector                     *ebpf.Program
	retireRemote                  *ebpf.Program
	closeNotify                   *ebpf.Program
	witnesses                     *ebpf.Map
	retired                       *ebpf.Program
	stop                          context.CancelFunc
	done                          chan struct{}
	started, runtimeReady, closed bool
	gcErr                         error
	tracing                       map[string]link.Link
	initializationAttempted       bool
	queuesLoaded                  map[uint64]bool
	queueIdentities               map[string]queueIdentity
}

func NewController(logger *slog.Logger, cfg ControllerConfig) *Controller {
	if logger == nil {
		logger = slog.Default()
	}
	return &Controller{serviceMax: currentSocketSchema.ServiceMax, logger: logger, cfg: cfg, queuesLoaded: make(map[uint64]bool), queueIdentities: make(map[string]queueIdentity)}
}

func (c *Controller) Enabled() bool { return c.cfg.Enabled }

// Readiness participates in the agent status API. Endpoint readiness is
// published separately, after its own pre-queue and policy links are committed.
func (c *Controller) Readiness() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.Enabled {
		return nil
	}
	if c.closed || !c.runtimeReady {
		return fmt.Errorf("experimental VXLAN return-affinity runtime is not ready")
	}
	if c.gcErr == nil {
		if err := errors.Join(c.checkTracingPins(), c.checkManagedQueues()); err != nil {
			c.failRuntime(err)
		}
	}
	return c.gcErr
}

func (c *Controller) ConfigurePeers(peers []Peer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started {
		return fmt.Errorf("VTEP peer configuration is immutable after startup")
	}
	peers = slices.Clone(peers)
	slices.SortFunc(peers, func(a, b Peer) int { return bytes.Compare(a.Address[:], b.Address[:]) })
	for i, p := range peers {
		if p.PreserveRouter != peers[0].PreserveRouter || (p.PreserveRouter != [4]byte{} &&
			(p.PreserveRouter == p.Address || p.ServiceFlags&PeerPreserve == 0)) {
			return fmt.Errorf("inconsistent VTEP preservation router")
		}
		if p.SecondaryRouter != peers[0].SecondaryRouter || (p.SecondaryRouter != [4]byte{} &&
			(p.PreserveRouter == [4]byte{} || p.SecondaryRouter == p.PreserveRouter || p.SecondaryRouter == p.Address)) {
			return fmt.Errorf("invalid secondary VTEP preservation router")
		}
		if p.LocalPolicyID != 0 {
			return fmt.Errorf("policy IDs must be allocated, not configured")
		}
		if (p.RemoteUDP || p.DirectUDPPort != 0) && (p.ServiceFlags&PeerUDP == 0 || p.ServiceIdentity < 128) {
			return fmt.Errorf("remote or direct UDP requires UDP and a tenant identity")
		}
		if p.DirectUDPEnd != 0 && (p.DirectUDPPort == 0 || p.DirectUDPEnd < p.DirectUDPPort || p.DirectUDPEnd-p.DirectUDPPort > 255) {
			return fmt.Errorf("direct UDP requires an ordered range of at most 256 ports")
		}
		if p.RemoteDirectUDP && (p.DirectUDPPort == 0 || !p.RemoteUDP) {
			return fmt.Errorf("remote direct UDP requires direct UDP and remote UDP")
		}
		if p.RemoteDirectUDP != peers[0].RemoteDirectUDP || p.DirectUDPEnd != peers[0].DirectUDPEnd || p.RemoteUDP != peers[0].RemoteUDP || p.DirectUDPPort != peers[0].DirectUDPPort {
			return fmt.Errorf("inconsistent UDP permissions")
		}
		if p.ServiceIdentity > 255 || p.ServiceFlags & ^(PeerNodePort|PeerClusterIP|PeerUDP|PeerPreserve|PeerTFO|PeerUDPExpiry) != 0 || (p.ServiceFlags&PeerUDPExpiry != 0 && p.ServiceFlags&PeerUDP == 0) || p.Address == [4]byte{} || p.MAC == [6]byte{} || p.MAC[0]&1 != 0 ||
			(i > 0 && p.Address == peers[i-1].Address) {
			return fmt.Errorf("invalid or ambiguous exact VTEP peer")
		}
	}
	c.peers = peers
	return nil
}

func (c *Controller) Start() (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrStopped
	}
	if c.started {
		return nil
	}
	if !c.cfg.Enabled {
		if _, err := os.Stat(c.cfg.Journal); missing(err) {
			c.started = true
			return nil
		} else if err != nil {
			return fmt.Errorf("stat VTEP socket journal: %w", err)
		}
	}
	if c.cfg.Enabled && (len(c.peers) == 0 || len(c.peers) > 64) {
		return fmt.Errorf("experimental return affinity requires 1..64 exact configured VXLAN peers")
	}
	if err := os.MkdirAll(filepath.Dir(c.cfg.Journal), 0700); err != nil {
		return err
	}
	c.lease, err = AcquireLease(c.cfg.Journal + ".lock")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			c.lease.Close()
			c.lease = nil
		}
	}()
	// The initial existence check preserves the inert flag-off/no-journal path.
	// A previous owner can publish newer history before we acquire its lease.
	// Never overwrite that history with the pre-lease snapshot.
	j, err := readJournal(c.cfg.Journal)
	if err != nil && (!missing(err) || !c.cfg.Enabled) {
		return fmt.Errorf("read VTEP socket journal after acquiring lease: %w", err)
	}
	boot, err := bootID()
	if err != nil {
		return err
	}
	if c.cfg.Enabled && c.localTenant != nil {
		if err := c.resolveTenants(j); err != nil {
			return err
		}
	}
	if missingErr := (j.Version == 0); missingErr {
		if entries, err := os.ReadDir(c.cfg.Pins); err == nil && len(entries) > 0 {
			return fmt.Errorf("orphaned VTEP socket pins without a journal; drain before recovery")
		} else if err != nil && !missing(err) {
			return err
		}
		j = socketJournal{Version: journalVersion, BootID: boot, Peers: c.peers, Namespaces: make(map[uint64]membership)}
	}
	if !c.cfg.Enabled {
		// No automatic downgrade of a live namespace. Even a RETIRED entry
		// requires the old namespace binding and host veth to be absent.
		for _, m := range j.Namespaces {
			if err := drained(m); err != nil {
				return fmt.Errorf("%w: %v", ErrSocketRollbackRequiresQuiescence, err)
			}
		}
		if err := c.removeDrainedRuntime(); err != nil {
			return err
		}
		j.PendingMAC = nil
		j.PendingAdd = nil
		j.PendingRemoval = nil
		j.RetiredPeers = nil
		j.WorkloadDrain = false
		j.Disabled, j.Initialized = true, false
		if j.BootID != boot {
			j.Namespaces = make(map[uint64]membership)
			j.Retired = nil
		} else {
			for cookie := range j.Namespaces {
				j.rememberRetired(cookie)
				delete(j.Namespaces, cookie)
			}
		}
		j.BootID = boot
		c.journal = j
		if err := writeJournal(c.cfg.Journal, j); err != nil {
			return err
		}
		c.started = true
		return nil
	}
	if j.BootID != boot {
		return fmt.Errorf("VTEP socket state belongs to a previous boot; drain and disable before recovery")
	}
	if !j.Disabled {
		if err := c.checkRotation(j); err != nil {
			return err
		}
	}
	if j.Disabled {
		j.Peers, j.Disabled = c.peers, false
	}
	c.journal = j
	if err := writeJournal(c.cfg.Journal, j); err != nil {
		return err
	}
	c.started = true
	return nil
}

// InitializeRuntime runs before the base datapath is attached or endpoints can
// regenerate. It restores the complete bundle before loading any replacement
// program, installs the node sockops hook and starts GC before readiness.
func (c *Controller) InitializeRuntime(spec *ebpf.CollectionSpec) (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.Enabled {
		if entries, e := os.ReadDir(c.cfg.Pins); e == nil && len(entries) > 0 {
			return fmt.Errorf("VTEP socket pins survive a disabled configuration; drain before disabling")
		} else if e != nil && !missing(e) {
			return e
		}
		return nil
	}
	if !c.started || c.closed {
		return ErrStopped
	}
	if c.runtimeReady {
		return c.gcErr
	}
	if c.initializationAttempted {
		return fmt.Errorf("runtime initialization previously failed; restart after inspecting preserved state")
	}
	c.initializationAttempted = true
	restore := c.journal.Initialized
	spec = spec.Copy()
	for _, name := range []string{ServiceForwardMap, ServiceReverseMap} {
		if spec.Maps[name] == nil {
			return fmt.Errorf("missing VTEP Service map %s", name)
		}
		spec.Maps[name].MaxEntries = c.serviceMax
	}
	if err := ConfigureTimewaitTarget(spec); err != nil {
		return err
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	var replacements map[string]*ebpf.Map
	if c.journal.Initialized {
		c.bundle, err = OpenSocketBundle(filepath.Join(c.cfg.Pins, "maps"), SocketCapacity)
		if err != nil {
			return err
		}
		c.spec = spec
		defer func() {
			if err != nil {
				c.bundle.Close()
				c.bundle = nil
			}
		}()
		if c.bundle.serviceMax != c.serviceMax {
			return fmt.Errorf("Service capacity changed; drain and disable before resizing")
		}
		if err := c.validateRestoredLinks(); err != nil {
			return err
		}
		replacements, err = c.bundle.MapReplacements(spec)
		if err != nil {
			return err
		}
	} else if entries, readErr := os.ReadDir(c.cfg.Pins); readErr == nil && len(entries) > 0 {
		return fmt.Errorf("incomplete VTEP initialization; refusing to adopt unknown pins")
	} else if readErr != nil && !missing(readErr) {
		return readErr
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: replacements})
	if err != nil {
		return fmt.Errorf("load VTEP socket runtime: %w", err)
	}
	defer coll.Close()
	if c.bundle == nil {
		c.bundle, err = PinSocketBundle(filepath.Join(c.cfg.Pins, "maps"), SocketCapacity, coll.Maps)
		if err != nil {
			return err
		}
		if limit := c.udpLimit(); limit > 0 {
			if err := c.bundle.maps[ServiceIdentityMap].Update(udpBudgetKey, [2]uint32{limit, 0}, ebpf.UpdateNoExist); err != nil {
				return err
			}
		}
		if router := c.peers[0].PreserveRouter; router != [4]byte{} {
			if err := c.bundle.maps[ServiceIdentityMap].Update(uint32(0), c.peers[0].routerSlot(), ebpf.UpdateNoExist); err != nil {
				return err
			}
		}
		for _, p := range c.peers {
			value := c.peerValue(p)
			if p.ServiceIdentity != 0 {
				if err := c.bundle.maps[ServiceIdentityMap].Update(uint32(p.ServiceIdentity), p.servicePermissions(), ebpf.UpdateAny); err != nil {
					return err
				}
			}
			if err := c.bundle.maps[SocketPeerMap].Update(binary.NativeEndian.Uint32(p.Address[:]), value, ebpf.UpdateNoExist); err != nil {
				return err
			}
		}
		c.journal.Initialized = true
		if err := writeJournal(c.cfg.Journal, c.journal); err != nil {
			return err
		}
	}
	c.spec = spec
	if err := c.installTracing(coll, restore); err != nil {
		return err
	}
	if restore {
		if err := c.restoreAdmission(); err != nil {
			return err
		}
	}
	if err := c.installSockops(coll.Programs["cil_vtep_sockops"]); err != nil {
		return err
	}
	c.collector, err = coll.Programs["cil_vtep_collect"].Clone()
	if err != nil {
		return err
	}
	c.retired, err = coll.Programs["cil_vtep_retired"].Clone()
	if err != nil {
		c.collector.Close()
		c.collector = nil
		return err
	}
	if err := c.collectLocked(); err != nil {
		c.collector.Close()
		c.collector = nil
		return err
	}
	control := coll.Programs["cil_vtep_retire_remote"]
	if control == nil {
		return fmt.Errorf("missing VTEP remote retirement program")
	}
	c.retireRemote, err = control.Clone()
	if err != nil {
		return err
	}
	notify, witness := coll.Programs["cil_vtep_notify_close"], coll.Maps["vtep_witness4"]
	if notify == nil || witness == nil {
		return fmt.Errorf("missing backend-close runtime")
	}
	c.closeNotify, err = notify.Clone()
	if err != nil {
		return err
	}
	c.witnesses, err = witness.Clone()
	if err != nil {
		c.closeNotify.Close()
		c.closeNotify = nil
		return err
	}
	c.spec = spec
	ctx, cancel := context.WithCancel(context.Background())
	c.stop, c.done = cancel, make(chan struct{})
	go c.collectLoop(ctx)
	c.runtimeReady = true
	return nil
}

func (c *Controller) installSockops(program *ebpf.Program) error {
	path := filepath.Join(c.cfg.Pins, "sockops")
	l, err := link.LoadPinnedLink(path, nil)
	if err == nil {
		defer l.Close()
		return l.Update(program)
	}
	if !missing(err) {
		return err
	}
	l, err = link.AttachCgroup(link.CgroupOptions{Path: c.cfg.Cgroup,
		Attach: ebpf.AttachCGroupSockOps, Program: program})
	if err != nil {
		return err
	}
	defer l.Close()
	return l.Pin(path)
}

func (c *Controller) collectLocked() error {
	if err := errors.Join(c.checkTracingPins(), c.checkManagedQueues()); err != nil {
		return err
	}
	ret, _, err := c.collector.Test(make([]byte, 64))
	if err != nil {
		return err
	}
	if ret != 0 {
		return fmt.Errorf("VTEP transient collection returned %d", ret)
	}
	return c.collectRetiredLinks()
}

func (c *Controller) collectLoop(ctx context.Context) {
	defer close(c.done)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.mu.Lock()
			if err := c.collectLocked(); err != nil {
				c.failRuntime(err)
			}
			c.mu.Unlock()
		}
	}
}

func (c *Controller) MapReplacements(spec *ebpf.CollectionSpec) (map[string]*ebpf.Map, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.runtimeReady || c.closed || c.gcErr != nil {
		return nil, fmt.Errorf("VTEP socket runtime is not ready")
	}
	return c.bundle.MapReplacements(spec)
}

// ValidateLegacyNamespace prevents CNI retries in an old selected namespace
// from silently downgrading its surviving sockets after a coordinated disable.
// A replacement pod must use a fresh namespace cookie even when affinity is off.
func (c *Controller) ValidateLegacyNamespace(cookie uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, selected := c.journal.Namespaces[cookie]
	if selected || c.journal.retired(cookie) {
		return fmt.Errorf("previously selected VTEP namespace requires replacement before ordinary routing")
	}
	return nil
}

func (c *Controller) Prepare(r EndpointRegistration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.Enabled || !c.runtimeReady || c.closed || c.gcErr != nil {
		return fmt.Errorf("VTEP socket runtime is not ready")
	}
	if r.Cookie == 0 || r.HostIfindex == 0 || r.NamespacePath == "" || r.ContainerInterface == "" {
		return fmt.Errorf("incomplete CNI namespace registration")
	}
	if err := c.journal.allowRegistration(r.Cookie); err != nil {
		return err
	}
	if c.journal.retired(r.Cookie) {
		return fmt.Errorf("retired VTEP namespace incarnation cannot be reused")
	}
	if old, ok := c.journal.Namespaces[r.Cookie]; ok {
		if old.EndpointRegistration != r || old.Phase == "retired" {
			return fmt.Errorf("VTEP namespace incarnation cannot be reused")
		}
		if old.Phase == "ready" {
			if err := c.checkQueue(old); err != nil {
				return err
			}
			if !c.queuesLoaded[r.Cookie] {
				return c.installQueue(old)
			}
			return nil
		}
		return fmt.Errorf("incomplete VTEP namespace installation requires pod replacement")
	}
	if len(c.journal.Namespaces)+len(c.journal.Retired) >= maxJournalHistory {
		return fmt.Errorf("VTEP namespace history capacity reached; existing ownership is preserved, new admissions require a coordinated node drain and reboot")
	}
	queueIndex, err := inspectNamespace(r, true)
	if err != nil {
		return err
	}
	m := membership{EndpointRegistration: r, Phase: "preparing", QueueIfindex: queueIndex}
	c.journal.Namespaces[r.Cookie] = m
	if err := writeJournal(c.cfg.Journal, c.journal); err != nil {
		return err
	}
	// The durable PREPARING record precedes nonce/control creation. Neither
	// readiness nor a partially installed namespace may be invented on retry.
	if err := c.bundle.maps[SocketNonceMap].Update(r.Cookie, uint64(0), ebpf.UpdateNoExist); err != nil {
		return err
	}
	if err := c.installQueue(m); err != nil {
		return err
	}
	return nil
}

// Commit is called only after endpoint policy and TC attachments are committed.
// CNI ADD remains blocked until this returns successfully.
func (c *Controller) Commit(cookie uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.runtimeReady || c.closed || c.gcErr != nil {
		return fmt.Errorf("VTEP socket runtime is not ready")
	}
	m, ok := c.journal.Namespaces[cookie]
	if !ok || (m.Phase != "preparing" && m.Phase != "ready") {
		return fmt.Errorf("unprepared VTEP namespace")
	}
	if err := c.journal.allowRegistration(cookie); err != nil {
		return err
	}
	if err := c.checkQueue(m); err != nil {
		return err
	}
	if m.Phase == "ready" {
		return c.checkControl(cookie)
	}
	if err := c.collectLocked(); err != nil {
		return err
	}
	if _, err := inspectNamespace(m.EndpointRegistration, true); err != nil {
		return err
	}
	m.Phase = "ready"
	c.journal.Namespaces[cookie] = m
	if err := writeJournal(c.cfg.Journal, c.journal); err != nil {
		return err
	}
	control := struct {
		Generation, TTL uint64
		Phase, Reserved uint32
	}{cookie, uint64(30 * time.Second), 1, 0}
	return c.bundle.maps[SocketControlMap].Update(cookie, control, ebpf.UpdateNoExist)
}

func (c *Controller) checkControl(cookie uint64) error {
	var control struct {
		Generation, TTL uint64
		Phase, Reserved uint32
	}
	if err := c.bundle.maps[SocketControlMap].Lookup(cookie, &control); err != nil {
		return err
	}
	if control.Generation != cookie || control.Phase != 1 || control.Reserved != 0 || control.TTL == 0 {
		return fmt.Errorf("VTEP namespace readiness was lost; pod replacement required")
	}
	var nonce uint64
	return c.bundle.maps[SocketNonceMap].Lookup(cookie, &nonce)
}

func (c *Controller) retireControl(cookie uint64) error {
	var control struct {
		Generation, TTL uint64
		Phase, Reserved uint32
	}
	if err := c.bundle.maps[SocketControlMap].Lookup(cookie, &control); errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	control.Phase = 2
	return c.bundle.maps[SocketControlMap].Update(cookie, control, ebpf.UpdateExist)
}

func (c *Controller) Retire(cookie uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.Enabled {
		return nil
	}
	if c.closed {
		return ErrStopped
	}
	m, ok := c.journal.Namespaces[cookie]
	if !ok {
		return nil
	}
	if c.bundle == nil {
		return fmt.Errorf("VTEP socket bundle is not restored")
	}
	if m.Phase != "retired" {
		m.Phase = "retiring"
		c.journal.Namespaces[cookie] = m
		if err := writeJournal(c.cfg.Journal, c.journal); err != nil {
			return err
		}
	}
	if err := c.installRetiredGuard(m); err != nil {
		return err
	}
	if err := c.retireControl(cookie); err != nil {
		return err
	}
	m.Phase = "retired"
	c.journal.Namespaces[cookie] = m
	if err := writeJournal(c.cfg.Journal, c.journal); err != nil {
		return err
	}
	// The durable tombstone forbids reopening this cookie even after these
	// bounded kernel entries are removed. Old socket/queued state fails closed.
	for _, name := range []string{SocketControlMap, SocketNonceMap} {
		if err := c.bundle.maps[name].Delete(cookie); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return c.collectLocked()
}

func (c *Controller) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	stop, done := c.stop, c.done
	c.mu.Unlock()
	if stop != nil {
		stop()
		<-done
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if c.collector != nil {
		err = errors.Join(err, c.collector.Close())
	}
	if c.witnesses != nil {
		err = errors.Join(err, c.witnesses.Close())
	}
	if c.closeNotify != nil {
		err = errors.Join(err, c.closeNotify.Close())
	}
	if c.retireRemote != nil {
		err = errors.Join(err, c.retireRemote.Close())
	}
	if c.retired != nil {
		err = errors.Join(err, c.retired.Close())
	}
	for _, l := range c.tracing {
		err = errors.Join(err, l.Close())
	}
	if c.bundle != nil {
		err = errors.Join(err, c.bundle.Close())
	}
	if c.lease != nil {
		err = errors.Join(err, c.lease.Close())
	}
	return err
}

func drained(m membership) error {
	if iface, err := netlink.LinkByName(m.HostInterface); err == nil {
		if iface.Attrs().Index == m.HostIfindex {
			return fmt.Errorf("selected endpoint veth still exists")
		}
	} else {
		var missingLink netlink.LinkNotFoundError
		if !errors.As(err, &missingLink) {
			return err
		}
	}
	if _, err := os.Stat(m.NamespacePath); err == nil {
		ns, err := netns.OpenPinned(m.NamespacePath)
		if err != nil {
			return err
		}
		defer ns.Close()
		var cookie uint64
		if err := ns.Do(func() error { var err error; cookie, err = netns.GetNetNSCookie(); return err }); err != nil {
			return err
		}
		if cookie == m.Cookie {
			return fmt.Errorf("selected namespace binding still exists")
		}
	} else if !missing(err) {
		return err
	}
	return nil
}

func (p Peer) servicePermissions() [2]uint32 {
	policy := p.LocalPolicyID
	if policy == 0 {
		policy = uint32(p.ServiceIdentity)
	}
	flags := uint32(1) | uint32(p.DirectUDPPort)<<16
	if p.RemoteUDP {
		flags |= 2
	}
	// Bits 2..9 encode inclusive range width minus one. Bit 10 permits
	// non-Service remote destinations independently of remote Service UDP.
	if p.DirectUDPEnd != 0 {
		flags |= uint32(p.DirectUDPEnd-p.DirectUDPPort) << 2
	}
	if p.RemoteDirectUDP {
		flags |= 1 << 10
	}
	return [2]uint32{policy, flags}
}

// ConfigureLocalTenants installs the allocator before lifecycle startup.
// The controller retains one reference per label for the agent lifetime:
// pinned endpoints can still enforce policy while the agent is stopping.
func (c *Controller) ConfigureLocalTenants(allocate func(string, uint32) (uint32, error)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if allocate == nil || c.started || c.localTenant != nil {
		return fmt.Errorf("invalid VTEP tenant allocator configuration")
	}
	c.localTenant = allocate
	return nil
}

func (c *Controller) resolveTenants(j socketJournal) error {
	restore := j.Version != 0 && !j.Disabled
	if restore && (len(j.Peers) > len(c.peers)+1 || len(c.peers) > len(j.Peers)+1) {
		return fmt.Errorf("VTEP tenant set changed")
	}
	resolved := slices.Clone(c.peers)
	allocated := map[string]uint32{}
	owners := map[uint32]string{}
	for i, p := range resolved {
		if p.ServiceLabel == "" || p.ServiceIdentity < 128 {
			return fmt.Errorf("missing VTEP tenant assignment")
		}
		var previous uint32
		if restore {
			// Match by address, since a new IP may sort before every old one.
			// A staged peer may only reuse a pre-existing tenant allocation.
			k := slices.IndexFunc(j.Peers, func(q Peer) bool { return q.Address == p.Address })
			if k < 0 && len(c.peers) == len(j.Peers)+1 {
				k = slices.IndexFunc(j.Peers, func(q Peer) bool { return q.ServiceIdentity == p.ServiceIdentity && q.ServiceLabel == p.ServiceLabel })
			}
			if k < 0 {
				return fmt.Errorf("unknown VTEP tenant or gateway")
			}
			old := j.Peers[k]
			if old.ServiceLabel != p.ServiceLabel || old.ServiceIdentity != p.ServiceIdentity || old.LocalPolicyID == 0 {
				return fmt.Errorf("VTEP tenant mapping or identity mode changed; drain and disable first")
			}
			previous = old.LocalPolicyID
		}
		id, ok := allocated[p.ServiceLabel]
		if !ok {
			var err error
			id, err = c.localTenant(p.ServiceLabel, previous)
			if err != nil {
				return fmt.Errorf("allocate VTEP policy identity: %w", err)
			}
			allocated[p.ServiceLabel] = id
		}
		if id == 0 || (previous != 0 && id != previous) || (owners[id] != "" && owners[id] != p.ServiceLabel) {
			return fmt.Errorf("missing, changed or conflicting VTEP local identity")
		}
		owners[id] = p.ServiceLabel
		resolved[i].LocalPolicyID = id
	}
	c.peers = resolved
	return nil
}
