<!-- This file was not reviewed by a human before submission -->

# Current VTEP return-affinity support and validation

Canonical source: `contrib/vtep-return-affinity/SUPPORT.md`. The chart's
`examples/SUPPORT-VTEP.md` is a byte-for-byte generated copy; edit this source
and copy it when packaging. Other design/runbook documents describe mechanisms,
not a separate support contract. Historical `VALIDATION-v*.md` reports record
only their named checkpoints.

Integration snapshot: upstream `2add8418b4121be58be881b1f8ae533205d78544`,
20 November 2026, on `experimental/vtep-return-affinity-lab-v29`.
The Geneve packet cases are covered by isolated Debian and AL2023 VM fixtures.
This is an experimental, default-off personal-fork feature.

## Implementation and evidence

| Capability | Implementation | Validation boundary |
| --- | --- | --- |
| External-peer connection-specific IPv4/TCP return path | Present; immutable socket-owned peer, normal Cilium policy/CT ordering | Isolated on the two reviewed Ubuntu kernels and the exact AL2023 kernel; cluster validation is pending |
| Direct-pod IPv4/TCP over Geneve | Uses the same exact peer and VNI checks on the Geneve overlay with DSR disabled | Two-peer Linux Geneve fixture on Debian 6.12.117 and the exact AL2023 build. BIG-IP and Kubernetes validation pending |
| Geneve to a TCP LoadBalancer VIP with a local backend | Cilium selects the backend. The ingress node applies DNAT and SNAT. The backend's reply restores the VIP and client tuple and returns to the exact ingress peer | Linux Geneve fixture with two peers sharing the same client tuple |
| Geneve to a TCP LoadBalancer VIP with a remote backend | The ingress node sends the translated traffic over the Cilium Geneve overlay with WORLD identity. The backend replies through that node, which reverses the translations and chooses the original peer | Two-node Linux Geneve fixture with real tunnel packets and Cilium endpoint policy |
| AF_INET and AF_INET6 listeners accepting IPv4 | Present; both mapped addresses checked against kernel IPv4 fields | Tested in isolated fixtures; IPv6 forwarding is outside scope |
| TIME-WAIT pure IPv4 ACK replies | Present; exact socket-incarnation transfer and one-time packet proof | Tested with queued ACKs, tuple reuse, policy/CT, duplicates and GC under the reviewed buffering contract |
| Trusted external VXLAN SYN cookies | Present; SYN/SYN-ACK/ACK evidence binds the exact kernel-created child | Earlier lifecycle/pressure evidence at v24-v29; exact AL2023 forced-cookie IPv4 and IPv4-mapped IPv6 fixtures also pass |
| Agent initialization/restoration/cleanup | Present; canonical pins, readiness, periodic GC, endpoint retirement and drain/disable | Schema 4 controller restore is covered by the VM fixture. Full-daemon restart, expiry/GC, replacement and drain/disable evidence comes from the earlier kernel-port checkpoint |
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
| Datapath | Direct-pod IPv4/TCP over VXLAN or Geneve. IPv4/TCP LoadBalancer VIPs over Geneve with `externalTrafficPolicy: Cluster`. Use IPv4 underlay, veth/TCX, BPF host routing and kube-proxy replacement. Disable DSR with Geneve |
| Selection | Newly created eligible synchronous CNI endpoints; recreate existing pods to opt in; install hooks before listening |
| Peers | Exact configured outer IP/tunnel MAC pairs; client ranges separate from node/pod/Service ranges; underlay must enforce trusted origins |
| Configuration lifecycle | Startup-only flag; explicit agent rollout; peers frozen while active; physically drain selected pods before disable, tunnel protocol changes, peer reconfiguration or rollback |
| State compatibility | Canonical map schema 4 and journal format 2. Drain and disable schema 3 with the previous binary before upgrading. Restore requires compatible map IDs/program tags/hooks/boot/history |

Exact peer matching is not cryptographic authentication. Return affinity does
not provide tenant isolation or separate policy identities per external peer.

For a tunneled Service VIP, both backend placements see the ingress Cilium
router IP as the TCP client. Kubernetes ingress policy sees WORLD identity.
Cilium evaluates the Service source ranges against the original client IP
before applying NAT. A pod policy or application that needs the original
client IP is outside this path's contract.

Reserve TCP ports 10000–19999 on each participating node's Cilium IPv4 router
address for this experiment. Keep other listeners, source port allocators and
custom NodePort/NAT ranges away from that reservation. Use the same feature
version on the ingress and backend nodes. Inter-node routing must agree
with the exact router and backend associations in Cilium's IP cache.

Each ingress node retains up to 4,096 Service bindings in two canonical,
non-evicting maps. Bindings survive a compatible agent restart and have no
automatic reclamation. Repeated use of the same peer, client, frontend and
backend tuple reuses its binding. New distinct tuples can exhaust capacity
and fail closed. Drain the selected traffic before disabling or resetting
the maps. These limits suit controlled experiments with bounded churn.

## Unsupported paths and fundamental limits

| Area | Limit |
| --- | --- |
| Service shapes | ClusterIP, NodePort, ExternalIP and host-port frontends, `externalTrafficPolicy: Local`, original client IP at the backend, general NAT, Service forwarding over VXLAN, UDP/SCTP and DSR |
| Network integrations | netkit, endpoint routes, IPv6, IPsec/WireGuard, proxies/ztunnel, ClusterMesh Service relays and peer failover |
| TCP paths | Native/ordinary-cluster and Service SYN-cookie handshakes, SYN payload/TFO and general socketless data/reset replies |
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
- The complete graph has 20 maps and eight tracing hooks, plus sockops,
  selected-pod ingress/pre-queue TCX hooks and endpoint retirement guards.
  No safe tracing-hook removal has been established.
- Journal admissions plus exact retired-cookie ranges are capped at 8,192;
  input/output recovery data are capped at 64 MiB. Sparse churn can exhaust
  history capacity; never erase history to bypass admission or restore checks.
- Saved SYNs, socket storage and common-path hooks add unmeasured CPU/memory
  overhead. Read-only occupancy samples are not health verdicts, per-map
  insertion-failure counters or reserved capacity guarantees.

These bounds are runtime contracts, not additional configurable Helm fields.

## Remaining production gates

1. Build/run the matching full agent/operator images in a disposable EKS deployment
   pinned to the reviewed kernel. Execute real CNI, normal identities/policy,
   cross-node/external-peer traffic, restart and replacement. Validate the
   Geneve VIP cases with the actual BIG-IP, chart and cluster topology.
2. Exercise node reboot, rolling upgrades, interrupted upgrades and explicitly
   supported older-binary recovery with documented operational procedures.
3. Measure native throughput, latency, handshake rate, CPU/memory and pressure
   behavior with controlled resources, loss/reordering and offload settings.
4. Obtain independent architectural/security review, actionable diagnostics and
   an agreed maintenance/support scope. Optional protocols are separate extensions.
