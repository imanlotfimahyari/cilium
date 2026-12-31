# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
"""Drain explicit workloads on one already cordoned node. Default: read-only plan."""

import argparse
import json
import re
import subprocess
import time

READY = "fenced=true ready=true namespaces=0 tracking_maps_empty=true"


def name(value):
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?", value):
        raise ValueError("invalid Kubernetes resource name")
    return value


def plan(get, node, namespace, agent, workloads):
    if not get("node", name(node))["spec"].get("unschedulable"):
        raise ValueError("cordon the node before draining")
    pod = get("pod", name(agent), "-n", name(namespace))
    if (pod["spec"]["nodeName"] != node or not pod["spec"].get("hostNetwork")
            or pod["metadata"].get("deletionTimestamp") or pod["status"]["phase"] != "Running"
            or not any(c["name"] == "cilium-agent" and c.get("ready")
                       for c in pod["status"]["containerStatuses"])):
        raise ValueError("expected a ready host-network agent on the specified node")
    targets = {}
    for item in workloads:
        ns, workload = map(name, item.split("/"))
        obj = get("pod", workload, "-n", ns)
        meta = obj["metadata"]
        owners = [o["kind"] for o in meta.get("ownerReferences", []) if o.get("controller")]
        if (obj["spec"]["nodeName"] != node or obj["spec"].get("hostNetwork")
                or meta.get("deletionTimestamp") or item in targets
                or owners not in (["ReplicaSet"], ["StatefulSet"], ["Job"], ["ReplicationController"])):
            raise ValueError("expected unique, managed, non-host-network workloads on this node")
        targets[item] = meta["uid"]
    return pod["metadata"]["uid"], targets


def drain(run, args):
    def get(*resource):
        return json.loads(run("get", *resource, "-o", "json"))

    def check(workloads):
        return plan(get, args.node, args.namespace, args.agent, workloads)

    def shell(action):
        return run("-n", args.namespace, "exec", args.agent, "-c", "cilium-agent", "--",
                   "cilium-dbg", "shell", "--", "vtep/workload-drain", action).strip()

    agent_uid, targets = check(args.workload)
    print(f"Selected {len(targets)} workloads on {args.node}.")
    for item in targets:
        print(item)
    if not args.apply:
        print("Plan only. No fence or evictions requested.")
        return
    if shell("begin") != "fenced=true":
        raise ValueError("agent did not confirm the admission fence")
    for item, uid in targets.items():
        if check([item]) != (agent_uid, {item: uid}):
            raise ValueError("agent or workload changed during drain")
        ns, pod = item.split("/")
        body = {"apiVersion": "policy/v1", "kind": "Eviction",
                "metadata": {"namespace": ns, "name": pod},
                "deleteOptions": {"preconditions": {"uid": uid}}}
        run("create", "--raw", f"/api/v1/namespaces/{ns}/pods/{pod}/eviction",
            "-f", "-", payload=json.dumps(body))
        print(f"Eviction accepted: {item}")
    def evicted(item, uid):
        ns, pod = item.split("/")
        raw = run("get", "pod", pod, "-n", ns, "--ignore-not-found", "-o", "json")
        if not raw.strip():
            return True
        obj = json.loads(raw)
        if obj["metadata"]["uid"] == uid:
            return False
        if obj["spec"].get("nodeName") == args.node:
            raise ValueError("replacement scheduled on draining node")
        return True

    deadline = time.monotonic() + args.timeout
    while True:
        if check([])[0] != agent_uid:
            raise ValueError("agent changed during drain")
        try:
            if all(evicted(k, v) for k, v in targets.items()) and shell("status") == READY:
                print(READY)
                return
        except subprocess.CalledProcessError:
            # Busy namespaces and non-empty tracking maps return nonzero.
            pass
        if time.monotonic() >= deadline:
            raise ValueError("drain unconfirmed; inspect agent workload-drain status")
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", default="kube-system")
    parser.add_argument("--node", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--workload", action="append", default=[], metavar="NAMESPACE/POD")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("timeout must be positive")

    def run(*cmd, payload=None):
        return subprocess.run(["kubectl", "--context", args.context, *cmd], input=payload,
                              text=True, capture_output=True, check=True, timeout=30).stdout

    try:
        drain(run, args)
    except (subprocess.SubprocessError, OSError, ValueError, KeyError) as err:
        reason = str(err) if isinstance(err, ValueError) else "check kubectl, permissions and disruption budgets"
        raise SystemExit(f"Stopped: {reason}. Check fence status; no automatic release.") from None


if __name__ == "__main__":
    main()
