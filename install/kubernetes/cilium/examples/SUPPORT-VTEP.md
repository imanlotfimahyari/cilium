<!-- This file was not reviewed by a human before submission. -->

# Current VTEP return-affinity support and validation

Canonical source: `contrib/vtep-return-affinity/SUPPORT.md`. The chart's
`examples/SUPPORT-VTEP.md` is a byte-for-byte generated copy; edit this source
and copy it when packaging. Other design/runbook documents describe mechanisms,
not a separate support contract. Historical `VALIDATION-v*.md` reports record
only their named checkpoints.

Integration snapshot: upstream `a6620aa8fede33c2e245ab3d35f39b992047518a`,
29 December 2026, on `experimental/vtep-return-affinity-lab-v29`.
Earlier Geneve packet evidence is from isolated Debian and AL2023 VM fixtures.
Schema 14 adds a persistent UDP reservation budget to the existing Service identity map. Re-run all packet cases
before using this revision; prior results are not validation of the new paths.
This is an experimental, default-off personal-fork feature.

## Implementation and evidence

| Capability | Implementation | Validation boundary |
| --- | --- | --- |
| External-peer connection-specific IPv4/TCP return path | Present; immutable socket-owned peer, normal Cilium policy/CT ordering | Isolated on the two reviewed Ubuntu kernels and the exact AL2023 kernel; cluster validation is pending |
| Direct-pod IPv4/TCP over Geneve | Uses the same exact peer and VNI checks on the Geneve overlay with DSR disabled | Two-peer Linux Geneve fixture on Debian 6.12.117 and the exact AL2023 build. BIG-IP and Kubernetes validation pending |
| Geneve to a TCP LoadBalancer VIP with a local backend | Cilium selects the backend. The ingress node applies DNAT and SNAT. The backend's reply restores the VIP and client tuple and returns to the exact ingress peer | Linux Geneve fixture with two peers sharing the same client tuple |
| Geneve to a TCP LoadBalancer VIP with a remote backend | The ingress node relays the translated traffic with verified external-peer metadata. The backend replies through the same ingress node | Two-node Linux Geneve fixture with real tunnel packets and Cilium endpoint policy |
| VXLAN to an IPv4/TCP LoadBalancer VIP | Local reverse NAT or remote relay via the ingress node; SNAT and Cluster traffic policy required | Implemented, privileged local and remote tests pending |
| Routable NodePort and ClusterIP | Separate opt-ins; IPv4 TCP, Cluster traffic policy and normal routability checks only | Synthetic frontend fixtures added; real reconciler, policy and network tests pending |
| Direct IPv4 UDP to local or remote pods | Opt-in server range (1–256 ports), exact tenant assignments and router SNAT | Two-peer VXLAN/Geneve fixture added; live validation pending |
| Local and remote IPv4 UDP LoadBalancer, NodePort and routable ClusterIP | Opt-in with protocol-specific forward keys, exclusive router ports, policy and local reply CT validation; remote replies require trusted backend node and IP cache identity | Two-peer VXLAN and Geneve tests added, kernel runs pending |
| Service SYN cookies | Exact peer and Service origin checked at issuance, ACK, child and reply on both overlays | Forced-cookie tests added, kernel and restart runs pending |
| Service tenant ingress policy | Optional node-local or user-reserved Cilium policy identity per exact peer, applied after local binding or remote relay verification | Isolated packet fixtures cover overlapping client tuples and per-tenant policy denial. Kubernetes policy selector deployment is pending |
| Service binding reclamation | Collector removes unanswered SYNs, unconfirmed SYN-ACKs and completed FIN exchanges or verified local socket closes after a 120-second quiet period. Active bindings have no idle eviction | Isolated fixtures exercise both eligible states and preserve active traffic. Production churn and delayed-packet bounds remain unmeasured |
| AF_INET and AF_INET6 listeners accepting IPv4 | Present; both mapped addresses checked against kernel IPv4 fields | Tested in isolated fixtures; IPv6 forwarding is outside scope |
| TIME-WAIT pure IPv4 ACK replies | Present; exact socket-incarnation transfer and one-time packet proof | Tested with queued ACKs, tuple reuse, policy/CT, duplicates and GC under the reviewed buffering contract |
| Trusted external VXLAN SYN cookies | Present; SYN/SYN-ACK/ACK evidence binds the exact kernel-created child | Earlier lifecycle/pressure evidence at v24-v29; exact AL2023 forced-cookie IPv4 and IPv4-mapped IPv6 fixtures also pass |
| Agent initialization/restoration/cleanup | Present; canonical pins, readiness, periodic GC, endpoint retirement and drain/disable | Controller restore is exercised by the VM fixture. Full-daemon restart, expiry/GC, replacement and drain/disable evidence comes from the earlier kernel-port checkpoint |
| Bounded maps/history and diagnostics | Present; no eviction of established ownership; read-only map/stage/headroom report | Controlled pressure tests and unit/race checks; sustained legitimate native throughput remains unmeasured |
| Helm chart, full defaults and EKS/VTEP example | Present; `vtep.experimentalReturnAffinity.enabled=false` | Render/lint/package tests; images have not been built/run on EKS here |
| Actual Kubernetes CNI, normal identities and NetworkPolicy together | Harness present | Not executed; separate packet-policy fixtures do not establish combined cluster behavior |
| External peers on multi-host EKS | Forwarding implementation present | EKS peer provisioning/execution adapter and real-cluster validation remain required; existing Docker adapter is kind-only |
| Rolling node operations and arbitrary older-binary rollback | Strict restore refusal/drain procedures present | Only named prototype transitions have historical evidence; real node operations and released-version compatibility remain pending |

See `contrib/vtep-return-affinity/VALIDATION-AL2023.md` for the exact Amazon build
and the evidence recorded for this port. The Ubuntu lifecycle evidence at
`VALIDATION-v29.md` and the checks at `VALIDATION-main-20261106.md` apply to their
respective checkpoints.

## Supported experimental configuration

| Area | Current contract |
| --- | --- |
| Kernel/architecture | x86_64 only: exact Ubuntu builds `6.8.0-31-generic`, `6.12.0-061200-generic`, and AL2023 build `6.12.115-140.210.amzn2023.x86_64`; cgroup v2, BTF/fentry/fexit and required BPF helpers |
| SYN-cookie timing | Exactly `CONFIG_HZ=1000` on the two Ubuntu builds and `CONFIG_HZ=100` on the named AL2023 build; expected BTF signatures and config from `/proc/config.gz`, `/lib/modules/<release>/config` or `/boot/config-<release>` |
| AL2023 | The exact build listed here passed isolated kernel/controller/packet and full-daemon lifecycle validation; no EKS/CNI execution, no blanket AL2023 support |
| Datapath | Direct-pod IPv4/TCP over VXLAN or Geneve. IPv4/TCP LoadBalancer VIPs over Geneve or VXLAN with `externalTrafficPolicy: Cluster`. Use IPv4 underlay, veth/TCX, BPF host routing and kube-proxy replacement. Disable DSR on both overlays |
| Selection | Newly created eligible synchronous CNI endpoints; recreate existing pods to opt in; install hooks before listening |
| Peers | Exact configured outer IP/tunnel MAC pairs; client ranges separate from node/pod/Service ranges; underlay must enforce trusted origins |
| Configuration lifecycle | Startup-only flag; explicit agent rollout; peer admission can pause live via the agent shell or on restart via Helm; existing addresses and identities remain pinned; one held successor may be staged; same-gateway MAC rotation requires both holds; physically drain selected pods before disable, tunnel protocol changes, peer reconfiguration or rollback |
| State compatibility | Canonical map schema 14 and journal format 2. Drain and disable schema 13 or earlier with the previous binary before upgrading. Ingress and backend nodes must use the same relay format. Restore requires compatible map IDs, program tags, hooks, boot and history |

Exact peer matching relies on trusted underlay origins. Configure underlay
source enforcement for the admitted external endpoints and cluster node peers.

By default both backend placements see the ingress Cilium router IP as the TCP client.
Service source ranges use the original client IP before NAT. Pod ingress
policy defaults to WORLD. There are two mutually exclusive assignment modes.
Use identical assignments on every participating node. Neither mode provides
cryptographic peer authentication. Drain and disable before changing modes.

**Node-local policy identity (experimental):** set
`vtep.experimentalReturnAffinity.localTenants` to a list of
`peerIPv4=slot=vtep-tenant-name` strings. Slots 128–255 identify tenants on
the relay only; they do not reserve Cilium identities. The agent allocates
the label `vtep:tenant=vtep-tenant-name` in the local allocator, once per
label per node. The same tenant may have different policy IDs on different
nodes. Require policy enforcement and restore-state. Each receiving node
checks its own assignment before ingress policy. Changed IDs, labels, mode
or missing pins prevent restoration. Use a source-qualified selector;
verify policy selection and denial on a cluster before relying on this mode.
Do not mix modes between nodes. Matching slots cannot detect inconsistent
label configuration across nodes.

**Legacy reserved identity:** configure identical
`vtep-service-peer-identities` entries (`peerIPv4=ID=vtep-tenant-name`) on
participating nodes. Apply the tenant policies before enabling the mapping.
The peer mapping must cover every exact VTEP. Multiple peers may share one
tenant identity. A policy selects the identity using `reserved:vtep-tenant-*`
labels. Tenant labels need unique numeric IDs from 128 through 255.
The backend derives the identity from the peer mapping after validating the
local binding or the remote relay. Tenant IDs are rejected on ingress tunnel
VNIs. Direct TCP and UDP outside the selected port retain their existing policy identity. After draining
the old runtime, remove these tenants from `fixed-identity-mapping` and append
each existing label to its peer assignment. Conflicting legacy IDs and labels
abort startup. This legacy mode uses the reserved identity registry. Neither mode
isolates identical direct TCP tuples in a single network namespace.

Geneve relays use a tunnel option. VXLAN relays use the inner source MAC
(tag 0x5e, one-byte expected identity, four-byte peer IPv4) between nodes only.
The overlay checks the WORLD VNI, exact sending node against the router IP
cache, reserved source port and configured peer/identity before local L2
rewrite. The endpoint checks the node again before accepting the peer from
CB_3. The marker is not authentication: isolate the underlay, trust only
participating nodes and prevent source spoofing. Do not use intermediaries
that rewrite inner MACs. Peer encodings colliding with local/remote delivery
or L7 metadata markers are rejected. No mixed-version relays.

The Service cookie ledger adds eight bytes per entry (32 KiB at capacity,
excluding allocator overhead). A different origin or peer with the same
cookie evidence conflicts; Service replies cannot take direct encapsulation.

Reserve TCP ports 10000–19999 on each participating node's Cilium IPv4 router
address for this experiment. Keep other listeners, source port allocators and
custom NodePort/NAT ranges away from that reservation. Use the same feature
version on the ingress and backend nodes. Inter-node routing must agree
with the exact router and backend associations in Cilium's IP cache.

### Admission and capacity controls

The following Helm settings are nested under `vtep.experimentalReturnAffinity`.
Only apply them with the patched agent and existing prerequisites above.

| Value | Default | Contract |
| --- | --- | --- |
| `serviceMapMax` | 4096 | 256–65536 entries in **each** non-evicting Service map. Resize only after draining and disabling with the old configuration. The schema records the size and restore checks both maps. |
| `drainingPeers` | [] | List of exact configured peers. Roll the agent to stop new Service reservations and direct inbound SYN admissions. Existing bindings still forward. Remove from this list and restart to release the configuration hold. Manual holds are independent. |
| `tcpFastOpen` | false | Experimental cookie-bearing Fast Open on direct IPv4 pod and Service TCP. Requires a TFO-enabled listener and kernel. |
| `preserveClientIP` | false | TCP only. Translate the client port but retain its IPv4 address. Local backends only unless preserveRouter is configured. |
| `preserveRouter` | empty | Primary ingress Cilium router IPv4 (not its tunnel or node IP). Requires preserveClientIP. |
| `preserveRouterSecondary` | empty | Optional distinct second Cilium router IPv4. Requires preserveRouter and stable flow routing. |
| `localTenants` | [] | Allocate local policy IDs for exact peer assignments. Mutually exclusive with reserved assignments. |
| `remoteUDP` | false | Requires `udp=true` and explicit tenant mappings on all nodes. No fallback to a local backend. |
| `directUDPPort` | 0 | First dedicated pod server port (1–65535). Requires `udp=true` and explicit tenant mappings. |
| `directUDPEnd` | 0 | Inclusive last port, at most 255 above the first. Zero keeps single-port operation. |
| `remoteDirectUDP` | false | Allow direct UDP to remote pods on the configured ports. Requires `remoteUDP=true` and `directUDPPort`. |
| `udpExpiry` | false | Optional bounded UDP idle reclamation; see delayed reply restrictions below. |
| `udp` | false | IPv4 UDP Services with local backends by default. NodePort and ClusterIP also require their frontend switches. Reserve UDP ports 10000–19999 on the router as well. |
| `nodePort` | false | Allow routable NodePort entries in the Cilium LB map. Does not advertise node addresses. |
| `clusterIP` | false | Only externally routable ClusterIP entries. Requires `bpf.lbExternalClusterIP=true`, which also affects ordinary external traffic cluster-wide. Do not enable solely for a tenant without assessing that exposure. |

Keep all frontend permissions consistent across nodes. Changing them requires
drain/disable. Draining is an admission gate, not evidence that sockets closed.
It cannot retarget sessions, replicate state or change membership. Apply it on
all ingress nodes, verify the rollout and drain workloads before editing peers.
A restart can temporarily leave a mix of admission settings across nodes.
A Service map increase does not increase the 10,000 translated ports per
router/backend tuple. Eight random attempts can fail before full occupancy.
Large maps also increase memory and the time needed to scan them.

UDP has **no idle eviction by default**. With `udpExpiry=true` (requires `udp=true`),
requests or replies refresh a five-minute idle interval. The next two minutes
reject packets in both directions before collection. Enable only if delayed
replies cannot outlive this bound: after port reuse a stale reply can match
a different flow. This is not a guarantee of application-level isolation.

With default retention, each distinct translated UDP request, even
one denied later by backend policy, can reserve one slot in both shared maps
until drain and disable. To protect TCP admission, UDP may use at most half of
`serviceMapMax` across the node and ports 10000–14999 per router/backend tuple.
TCP may use the whole range; UDP has no guaranteed minimum. An atomic charge
precedes allocation and is returned on failed insertion or successful reverse
deletion, never just because forward deletion succeeded. Failed reverse
deletions remain charged until cleanup succeeds. The budget survives agent
restart; older maps must be drained and disabled before upgrade. Inspect
`cilium_vtep_return_udp_headroom` for remaining UDP quota. A positive value
does not guarantee free ports or successful allocation under contention.
Use only bounded, trusted lab workloads. With remote UDP off, a remote selection is rejected without retry.
With it on, reserve UDP ports 10000–19999 on each ingress router and use
the same tenant assignments and version on both nodes. Ingress translates
the source to its router IP. The backend checks the relay and tenant before
policy. Replies must return through the ingress node; it checks the backend
IP, tunnel endpoint, security identity, protocol and exact port reservation.
The remote path trusts backend nodes: it cannot prove the identity of an
individual UDP socket. Local replies additionally require a CT reply verdict.
Do not enable on a mixed-version cluster or with untrusted nodes.
Stop senders and drain delayed datagrams before resetting state.

### Direct UDP

Reserve the selected UDP ports across all participating pods. Service lookup
takes precedence. By default, traffic must reach the node hosting the pod.
To relay direct requests, enable both `remoteUDP` and `remoteDirectUDP` on
all participating nodes. The ingress node checks the configured client prefix
and the destination's IP cache entry before using the existing UDP Service
relay. Both nodes require remote UDP permission. The direct port range and
remote-direct permission are enforced at ingress; the backend receives a
translated packet and cannot distinguish it from a UDP Service request.
For example, set `directUDPPort: 8080` and `directUDPEnd: 8082` for three ports.
Use tenant ingress policy to restrict workloads. Do not share those ports
with pod-initiated outbound UDP or rely on transparent client addressing.
The backend sees the router IP and a translated port. The reply returns
through the exact reservation, subject to the same capacity and idle lifetime
rules as UDP Services. Other ports retain ordinary routing.
Drain and disable before changing the port.

### Live gateway admission

On **each** ingress agent, use the local admin shell with an exact configured peer:

```sh
cilium-dbg shell -- vtep/gateway drain "$PEER"
cilium-dbg shell -- vtep/gateway status "$PEER"
cilium-dbg shell -- vtep/gateway resume "$PEER"
```

A manual hold is pinned together with the effective drain bit and survives
compatible agent restarts. Resume clears only the manual hold. If Helm still
requests a drain the effective bit stays set. Release manual holds before a
downgrade. A full disable removes pins. No cluster-wide transaction is implied.
Packets already admitted may still complete. Status samples reverse reservations
(including pending and quarantined entries), not sockets; counts can change
during the scan. Verify workload drain separately. This does not migrate flows.

### Stage a successor gateway IP

This changes admission for **new** flows. It does not move connections or
revoke trust in the old gateway. Keep the old IP under your control until
the drained removal procedure below completes. Requires one free gateway slot.

1. Manually drain the old IP on every node. Keep existing traffic on it.
2. Keep all existing entries unchanged and add one trusted peer to the
   endpoint, MAC and CIDR lists. Keep client routing consistent. Use the same
   tenant slot, label and permissions. Include both IPs in `drainingPeers`.
   Exactly one existing matching predecessor must be held in configuration.
   Do not combine with other changes. Roll agents and check both holds.
3. If interrupted after intent was written, retry the same configuration.
   After all nodes agree, remove only the new IP from `drainingPeers`,
   roll again, check status, then send new connections to it.
4. For rollback, hold the new address first, then release both holds on
   the old one. Keep both entries until the removal procedure below.
   Admission holds do not fence untrusted or decommissioned devices.

### Remove a drained gateway without disabling the runtime

This is a maintenance operation, not a live migration. Fence the old IP
externally and keep senders stopped. Manually drain that IP, configure
all peers in `drainingPeers`, and roll the agents. On each node run
`cilium-dbg shell -- vtep/workload-drain begin`. This persists a CNI admission
hold across restarts. It rejects new registrations and pending commits;
already-ready endpoints may still revalidate. Move workloads off the node
using the normal Kubernetes eviction process, respecting disruption budgets.
Run `cilium-dbg shell -- vtep/workload-drain status` until it succeeds with
`ready=true`. The command runs normal collection and reports remaining
namespaces or the first nonempty tracking map. It never force-clears state. Socket storage
cannot be enumerated by gateway, so removal requires **no selected namespaces**
and empty tracking hashes, including both Service maps and pending proofs.
Permanent UDP entries or unconfirmed remote closes can block this procedure.

For one already cordoned node, the optional helper can run the begin,
eviction and status steps. First review the read-only plan:

```sh
python3 contrib/vtep-return-affinity/workload_drain.py --context "$CONTEXT" \
  --node "$NODE" --agent "$AGENT_POD" --workload "$NAMESPACE/$POD"
```

Repeat `--workload` for each managed pod. Add `--apply` to fence and submit
UID-guarded policy/v1 evictions. The helper waits for the selected pods to
leave and the agent's positive empty-state verdict. It stops on eviction
refusal, never falls back to deletion and never uncordons or releases the
fence. After a partial run, inspect the node and rerun with the remaining
pods only (no workload arguments for the fence and empty-state check).
The helper does not establish that other nodes or external senders are safe.

Remove just the old entry from the endpoint, MAC, CIDR, tenant and drain
lists, keeping all survivors held and a matching successor with the same
tenant and permissions. Roll again. If interrupted after intent was saved,
retry the same configuration. After verifying every node, run
`cilium-dbg shell -- vtep/workload-drain end` on each node before releasing
the surviving gateway holds. The same command cancels a drain before removal.
Release the survivors and restore workloads. The controller retains all runtime pins
except the removed peer entry. Reuse of that IP or clearing the 64-address
retirement history requires a drained disable. Do not mix versions during
a gateway transition.

### Same-gateway MAC rotation

For a link address change on the **same trusted gateway**, keep the outer
IP, tenant, client ranges, tunnel and permissions unchanged. Do not use
this procedure for failover to a different gateway. Every existing reply
uses the new MAC as soon as its node updates the pin.

1. Manually drain the peer on every participating agent and verify the
   hold. Quiesce traffic or keep both MACs reachable throughout the rollout.
2. Keep the peer in `drainingPeers`, update its `vtep.mac` entry and roll
   the agents. The controller checks both holds and journals the exact target
   before changing pins. On interruption, retry with the same configuration.
3. Check every agent and gateway before removing the Helm hold. Roll the
   agents again, verify the manual hold persists, then resume on each node.
   To revert a completed change, repeat with the previous MAC.

This is a node-local transition. It does not coordinate the rollout, move
connections or verify that two devices share connection state.

The gateway status sample includes `incomplete_remote_fin` for active remote
TCP entries with partial FIN evidence and `permanent_remote_udp` for remote
UDP entries without a deadline. Neither count proves backend retirement.

### Remote TCP close observation

A backend sockops callback records established Service children with no local
reverse entry, and marks a close only for the same socket cookie, peer,
namespace and generation. The 4,096-entry LRU observation map is not pinned
or used for forwarding. A restart, eviction or missing callback loses evidence;
none of those events closes a reservation. The pinned Service map layout is
unchanged. For remote TCP only, its unused child-cookie slot stores an
ingress allocation timestamp. Older entries without a stamp are ineligible.

**Optional native agent relay.** Set `vtep.experimentalReturnAffinity.closeRelayDir`
(agent `--vtep-close-relay-dir`) to an absolute, read-only directory supplied
per node using volume mounts. Empty by default. Supply:

- `tls.crt` and `tls.key`: a unique node certificate chain and matching key
  for both client and server authentication. Its only IP SAN must be the
  actual IPv4 tunnel endpoint on this node. Never share keys across agents.
- `ca.crt`: dedicated relay CA bundle. `nodes`: whitespace-separated trusted
  tunnel IPv4 addresses including this node. Restrict TCP 4249 to these nodes.
  Do not NAT this connection. Roll the agents to reload files.

Every five seconds after a scan, ingress requests up to 512 matching witnesses
per batch over mutually authenticated TLS 1.3. The backend checks the source
address against the client certificate; ingress checks the backend tunnel
address against the server certificate. The backend returns socket cookies
only for the requested translated tuples, peers and handshake sequences.
A live observation then a closed observation from the same backend process,
socket and allocation are required. The ingress BPF program rechecks both
map directions before starting the 120-second quiet period. Missing evidence,
restart or an unreachable peer never authorizes reclamation. Short flows
between polls can be missed. This trusts the participating agents and secures
only the control channel; it does not encrypt data traffic. Loopback transport
tests do not establish multi-node behavior. Measure polling costs before use.

When the relay is enabled, `cilium_vtep_return_close_observations_total`
counts candidate bindings per poll by `outcome`, not distinct flows. A busy
connection can contribute many `live` samples. `missing` (no matching witness)
and `unproven_close` (no matching live predecessor) cannot start cleanup.
Check the allowlist for `unlisted_node`, transport and credentials for
`query_failed` (including skipped candidates on that node), and ingress
state for `apply_failed`. Only `accepted` starts the quiet period; this
counter does not measure freed slots. No flow identifiers are exported.

**Manual alternative.** Run from this directory on a trusted administration host with Python 3 and
kubectl access to both agent pods. Supply explicit context and pod names.
Use only when the backend pod's host IP is its IPv4 tunnel endpoint.

```sh
python3 close_relay.py --context "$CONTEXT" --namespace kube-system \
  --ingress "$INGRESS_AGENT" --backend "$BACKEND_AGENT"
```

This reports only. Add `--apply` to submit matching notifications. Use one
process per ordered node pair. Each poll lists active stamped bindings first,
then reads the backend observations through Kubernetes exec. The relay must
see the same cookie live and then closed on consecutive successful snapshots,
with both handshake sequences, translated tuple, peer, node and ingress
allocation unchanged. A pod change stops the process. The ingress rechecks
both map directions and atomically starts the normal 120-second quiet period.
The agent trusts its local admin shell to attest the backend observation;
the ingress does **not** independently authenticate a backend signature.
Do not expose that command to untrusted callers. This manual path is independent of the native relay. Polling transfers flow metadata via the
Kubernetes API and may be expensive on busy nodes. Short connections, TFO
data, missed callbacks or observations and changed agents may require the
manual procedure. No live Kubernetes or kernel validation has been performed.

### Incomplete remote TCP closes

After **independently confirming that the old backend has been destroyed or
fenced**, keep its address out of reuse and drain the affected peer on every
ingress agent. Ensure that no new requests can reach the old backend. Only then,
on each ingress agent, run:

```sh
cilium-dbg shell -- vtep/retire-remote "$PEER" "$BACKEND_NODE" "$POD" confirm-retired
```

Use the remote node's tunnel address. The command targets all TCP ports on that
exact peer/node/pod combination. It cannot verify the operator's fencing claim.
Running it against a live backend can interrupt connections. It only marks
established remote TCP reservations with matching forward and reverse entries.
The usual collector waits for at least 120 seconds of quiet; matching packets
extend the deadline. Repeat after pending handshakes have settled. Confirm
cleanup before allowing address reuse. No map reset, new hook or packet is
required. Live kernel validation is pending.

### Permanent remote UDP reservations

For the same drain and independently verified fencing procedure above,
first stop UDP senders and clear in-flight datagrams. Use a separate command:

```sh
cilium-dbg shell -- vtep/retire-remote "$PEER" "$BACKEND_NODE" "$POD" confirm-udp-retired
```

Only permanent remote UDP reservations matching both maps are quarantined.
TCP, local bindings and UDP entries with existing deadlines are unaffected.
Do not reuse the address until collection completes and delayed replies can
no longer arrive. The 120-second quarantine does not bound application delays.

### Address preservation and cleanup

With `preserveClientIP`, only use non-overlapping WORLD client ranges in the
configured VTEP prefixes. Direct peer TCP sources must avoid ports 10000–19999.
The client port still changes. Test policy and application attribution before use.
The switch affects all participating gateways; drain before changing it.

For remote backends, set `preserveRouter` identically on every node. With
one ingress it owns the whole translated port range. To use two ingress
nodes, configure the same ordered pair `preserveRouter` and
`preserveRouterSecondary` everywhere: primary owns 10000–14999 and secondary
owns 15000–19999. Both can accept new flows. Pin each flow to one ingress
upstream, including SYN retransmissions. The client address remains intact;
the backend uses the translated port to select the expected router and
verifies the relay node, tenant and client prefix. The ingress still checks
its own binding and the actual backend node. Neither ingress can take over
the other's existing flows. Do not mix versions, change the order, reuse a
router in the client ranges or change the pair without draining and disabling.
The ingress and backend must have consistent IP cache entries. Privileged
packet tests and simultaneous multi-ingress testing remain pending.

For TCP, an unanswered SYN or SYN-ACK expires after 120 seconds of quiet.
For an ordinary handshake or Fast Open fallback, the client must send
the expected sequence **and** acknowledge the first observed backend SYN-ACK
exactly. Wrong ACKs and conflicting SYN-ACKs do not extend the deadline.
A changed SYN-cookie sequence may therefore require a fresh connection.
A fully accepted Fast Open SYN uses the separate early-child path below.
These checks do not prove that the backend received the final ACK. On
an established flow, either both acknowledged FINs or a local kernel TCP_CLOSE
event for the exact recorded passive child starts 120 seconds of quiet before releasing the pair. Within quarantine,
matching retransmissions can extend the deadline. A new lifetime accepts a
SYN-ACK matching its client SYN. Tuple reuse assumes old packets leave the
network within the quiet period. Established idle, reset and incomplete
close paths can retain bindings until the operator drains the traffic and
resets the runtime. Pressure fails closed when the maps fill. Bindings
survive a compatible agent restart. Collection pauses during agent outages.

## TCP Fast Open (lab only)

Set `vtep.experimentalReturnAffinity.tcpFastOpen=true` (agent:
`--vtep-tcp-fast-open=true`) before creating endpoints. Changing this
permission requires a drain and disable. This does not enable kernel sysctls
or listener options. Use replay-safe applications only. Limit testing to
trusted IPv4 direct pods and Service TCP. Cookieless early data is excluded.
A Service SYN-ACK must acknowledge the entire offered payload or only the
SYN (ordinary fallback). A partial acknowledgment is rejected. Test local
and remote backends separately: a different backend may reject a cached cookie. The initial data-free cookie request uses normal TCP admission.

After policy, only a well-formed cookie option permits SYN payload admission.
Linux decides whether the cookie is valid. For an early passive child, the
sockops callback verifies the saved SYN ticket and claims it once for the
child socket before the usual request-socket handoff. The full socket must
retain ownership through egress. Missing proof drops replies; sockops cannot
veto the kernel's delivery of data to an application on a storage failure.
A rejected cookie can fall back to a normal handshake.

Use the matching core object and live binary with
`--live-test-run '^TestPrivilegedFastOpen$' --require-test TestPrivilegedFastOpen`.
The test warms the Linux cookie cache separately on each gateway, verifies
the accepted socket's owner, exchanges data, and checks TCP_INFO SYN-data
acknowledgment over VXLAN and Geneve. Privileged execution remains pending;
compilation and option-parser tests alone do not prove early delivery.

## Isolated IPv6 and remote TCP validation

`run_spike.py` builds `socket_handoff6.o`. Add `--handoff6-object PATH`
to a veth VM run with `--live-tests`. The runner requires both VXLAN and
Geneve subtests of `TestPrivilegedDirectIPv6`. The fixture uses IPv6
inside IPv4 tunnels. In addition to direct TCP, it exercises a fixed VIP
on port 8443 (TCP/UDP) pointing to a single local backend on port 8080,
plus direct UDP. Two peers use identical client addresses and ports.
The driver translates the source port, keeps the client address, and checks
the TCP socket owner on return. UDP uses the immutable reverse binding.
The tests check both reply paths, UDP policy denial and retry.

This is an isolated driver with a test policy map and separate ticket ABI.
It reserves ports 10000–14095 (eight probes, no eviction or reuse until VM
teardown). It does not handle extension headers, early data, Kubernetes
Service discovery or remote IPv6 backends. Do not load it into the agent.
The chart and agent remain IPv4-only for return affinity.

For remote IPv4 TCP client preservation use `--require-remote-preservation`
with `--live-tests`, `--service-core-object`, `--service-overlay-object` and
`--runtime-object` plus `--cookie-runtime-object`. This requires twelve cases:
VXLAN and Geneve with ordinary and forced-cookie handshakes, each at a
single ingress and separately at the primary and secondary partitions. A focused test filter that
omits any case fails validation. These are isolated network namespaces,
not Kubernetes nodes.

## WireGuard underlay (isolated test only)

Add `--wireguard-underlay` to a veth VM run with `--live-tests` and
`--core-object` on a kernel with built-in WireGuard. Both VXLAN and Geneve
must pass. The physical links and UDP sockets stay in separate namespaces;
only WireGuard devices move to the VTEPs. The test checks socket ownership,
bidirectional traffic and tunnel counters, then revokes one peer and checks
that only that peer loses connectivity. Keys are generated for each run.
This tests an externally encrypted IPv4 underlay, not Cilium node encryption.
The agent's encryption restriction still applies.

## Netkit L2 and L3 validation paths

For L3 use `bpf.datapathMode=netkit` and `--netkit-l3` instead of the L2
options below. The controller checks both ends against the requested mode
and records it for restart and retirement. Netkit uses a synthetic Ethernet
header even on a zero-MAC L3 link. The existing saved-SYN token must survive
delivery, or reply ownership fails closed. L2 evidence cannot establish L3
support. Do not mix link modes across restarts without a drain.

Veth remains the reference. For a separate, disposable lab use
`bpf.datapathMode=netkit-l2`, `bpf.tproxy=false`, `bpf.masquerade=true` and `bpf.enableTCX=true`.
Drain before changing device types. The controller checks both ifindexes, link roles,
L2 mode, namespace ID and cookie. Missing peer metadata fails admission.
The pod TCX hooks remain in place; retirement uses the Netkit peer transmit hook.
Run the controller VM fixture with `--netkit-l2 --agent-test-run '^TestPrivilegedSocketControllerLifecycle$'`
and the normal agent test binary and runtime object. For packet coverage, pass the same flag with
the live binary and its matching objects. Start with
`--live-test-run '^TestPrivileged(CiliumCoreHandoff|(VXLAN|Geneve)(Local|Remote)Service)$'`.
Repeat with `--live-test-run '^TestPrivilegedRealAgentProcess$'` and the current
full agent. The switch changes initial and replacement pod devices; external
peers stay on veth. Require executed tests, not skips. Live packet delivery,
saved SYN metadata, policy, and restart on Netkit are unverified. Do not treat this as a supported deployment.

## Unsupported paths and fundamental limits

| Area | Limit |
| --- | --- |
| Service shapes | Internal-only ClusterIP, ExternalIP and host-port frontends, `externalTrafficPolicy: Local`, more than two preservation routers, general NAT, unrestricted direct UDP, SCTP and DSR |
| Network integrations | endpoint routes, IPv6, IPsec/WireGuard, proxies/ztunnel, ClusterMesh Service relays and peer failover |
| TCP paths | Native/ordinary-cluster SYN-cookie handshakes, native SYN payloads, cookieless TFO and general socketless data/reset replies |
| Packet forms/buffering | IP options/fragments and arbitrary neighbor buffering/cloning/offload combinations outside the reviewed proof path |
| Tuple isolation | Direct delivery of simultaneous identical TCP tuples to one network namespace still requires separate tenant edges or other tuple separation. The Service SNAT path gives identical external tuples distinct backend source ports |
| Unknown ownership | Drop without prefix/tuple-based fallback; unsupported paths or lost proof can fail connections |
| Complete authoritative ownership loss | Affected connections must reconnect; the original peer cannot be reconstructed from absent information |

TIME-WAIT and external-cookie support are implemented within the narrower
contracts above; old statements that either is wholly unimplemented describe
historical checkpoints only.

## Capacity and operational costs

- Existing agent configuration admits eight peers; the exact-peer map has 64
  slots. Namespace controls/nonce histories have 1,024 entries. Transient maps
  and the TIME-WAIT owner map have 4,096 entries each.
- Established ownership and temporary child evidence use socket-local storage;
  transient map counts are not a total kernel memory bound. Failed allocation
  grants no authority. Pressure can reject new handshakes/handoffs/proofs while
  existing owners remain intact. Agent outages pause collection.
- The complete graph has 19 pins and eight tracing hooks, plus sockops,
  selected-pod ingress/pre-queue TCX hooks and endpoint retirement guards.
  No safe tracing-hook removal has been established.
- Journal admissions plus exact retired-cookie ranges are capped at 8,192;
  input/output recovery data are capped at 64 MiB. Sparse churn can exhaust
  history capacity; never erase history to bypass admission or restore checks.
- Saved SYNs, socket storage and common-path hooks add unmeasured CPU/memory
  overhead. Read-only occupancy samples are not health verdicts, per-map
  insertion-failure counters or reserved capacity guarantees.

These bounds are runtime contracts, not additional configurable Helm fields.

## Embedded objects and operational diagnostics

This rebase uses precompiled BPF. Build with `make -C bpf all` before Go tests.
The stock objects remain selected when disabled. Enabled nodes use a separate
overlay, a Service guard for unselected pods, a selected-pod variant and a
socket runtime. Drain and disable with the old agent before switching builds;
do not mix versions. Earlier VM results are historical, not a verifier or
live cluster pass for the new objects.

The existing 19 pins include an agent-created schema marker and 18 BPF maps:
six socket/peer maps, three Service maps, four TIME-WAIT maps, four cookie
maps and one shared event array. Six tracing hooks cover TIME-WAIT and two cover cookies. Cleanup precedes
producers during attachment; teardown reverses the order. The registry and
ELF tests share one hook list. Three counter pins now share one array.

With the experiment and agent metrics enabled, inspect:
- `cilium_vtep_return_sample_complete`: 0 means no trustworthy occupancy sample.
- `cilium_vtep_return_map_headroom{map,stage}`: sampled slots per enumerable hash.
  Check both service_nat maps. Zero indicates observed saturation, not drops.
- `cilium_vtep_return_events_total{reason}`: existing kernel events including
  cookie_rejected, cookie_insert_failures, timewait_rejected and
  packet_or_proof_insert_failures. The event array also exports `drain_rejected`,
  `unproven_reply`, `service_missing_binding` and `service_reservation_failed`.
  These count events, not unique connections. Reservation failures include
  port collisions and allocation failures. Never infer ownership from a counter.
  On missing state, inspect the pinned bundle and node routing before resuming.
  If ownership cannot be proven, drain and reconnect; never guess a gateway.

Scrapes share a 15-second cache with a one-second scan deadline. Incomplete
samples suppress other series. No addresses, tenants or connection keys appear.
Only port collisions retry allocation. Failed forward deletion restores the
deadline for revalidation; failed reverse deletion retries that reservation
alone. A reset or idle interval still cannot prove an established flow closed.
Run the host failure fixture from the repository root:

```sh
cc -Wall -Werror contrib/vtep-return-affinity/tests/service_gc.c -o /tmp/vtep-gc-test
/tmp/vtep-gc-test
```

## Full-agent lifecycle regression

Use freshly rebuilt live tests, agent, BPF objects and sources in
`privileged_vm.py`. Add one `--lifecycle` profile per clean VM, together with
`--report`, `--live-tests`, `--timewait-packet-object` and the normal full-agent
inputs (`--full-agent`, `--source-bpf`, `--clang`, `--netfilter-root`).
The profile selects the test; do not supply a separate live-test filter.
Use distinct report and log paths. Increase the timeout for emulation.

| Profile | Required evidence beyond initial traffic, TIME-WAIT and native routing |
| --- | --- |
| `restart` | SIGKILL, same map and hook identities, replacement, unsafe disable refusal and drained disable |
| `pressure` | SIGKILL under active traffic and admission pressure, recovery and new admission |
| `cookies` | Restart suite with forced-cookie children and tombstone GC; also pass `--cookie-core-object` |
| `upgrade` | Forward and reverse live transitions with a distinct compatible previous binary and its matching source tree |
| `refusal` | Restart and recovery after an older agent refuses the runtime; specify `--previous-agent-mode incompatible-schema` or `missing-hashdance` |

Both transition profiles require `--previous-full-agent` and
`--previous-source-bpf`. A schema 13 binary belongs in the refusal profile,
not the compatible upgrade profile. Refusal proves no transparent downgrade.
The runner checks executed subtests as well as the parent, records artifact
hashes, and rejects guest or QEMU failure. These tests are not evidence of
a real rolling node upgrade or native performance. Current VM runs pending.

## Remaining production gates

1. Build/run the matching full agent/operator images in a disposable EKS deployment
   pinned to the reviewed kernel. Execute real CNI, normal identities/policy,
   cross-node/external-peer traffic, restart and replacement. Validate the
   Geneve and VXLAN VIP cases with the actual BIG-IP, chart and cluster topology.
2. Exercise node reboot, rolling upgrades, interrupted upgrades and explicitly
   supported older-binary recovery with documented operational procedures.
3. Measure native throughput, latency, handshake rate, CPU/memory and pressure
   behavior with controlled resources, loss/reordering and offload settings.
4. Obtain independent architectural/security review, actionable diagnostics and
   an agreed maintenance/support scope. Optional protocols are separate extensions.

## Native TCP latency and connection churn

Use two isolated Linux hosts and the existing echo probe. No cluster API is
required. From the repository root, build the server and benchmark binaries:

```sh
CGO_ENABLED=0 go build -o probe ./contrib/vtep-return-affinity/k8s/probe
CGO_ENABLED=0 go test -c -o bench ./contrib/vtep-return-affinity/k8s/probe
```

On the backend, run `./probe -mode serve -target "$LISTEN"` with an explicit
lab IPv4 address and port. On the external client, set `VTEP_LAB_TARGET` to
the lab destination (private or benchmark IPv4 address and port). Verify
traffic actually traverses the intended ingress and backend on both arms.
Loopback only tests the tool. Run each mode separately, for example:

```sh
export VTEP_LAB_TARGET
./bench -test.run='^$' -test.bench='^BenchmarkReturnTCP$/^persistent$' -test.cpu=1,4 -test.benchtime=30s -test.count=5
./bench -test.run='^$' -test.bench='^BenchmarkReturnTCP$/^connect$' -test.cpu=1,4 -test.benchtime=100x
```

Persistent workers include one initial dial each, then check the connection
ID on every round trip without reconnecting. Connect workers dial, exchange
one request/reply and close each time. There is a two-second deadline per
operation. Errors invalidate the run. Percentiles are per-operation bucket
ceilings (at most 3.125% rounding); requests/s is aggregate. Go's ns/op at
concurrency above one is not individual request latency.

Compare alternating disabled and enabled runs only on a route functional in
both configurations, e.g. one gateway with symmetric baseline return routing.
Drain before switching. Record commit, kernel, CPU placement, offloads, MTU,
node CPU, memory, drops and map headroom alongside results. Start churn below
available capacity; include Go benchmark calibration connections and wait for
reclamation between runs. Exhaustion is a separate pressure result. If the
disabled path cannot return packets, report that limitation instead of an
overhead percentage.
