# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
"""Optional trusted lab relay. Run only against operator-selected Cilium pods."""

import argparse
import ipaddress
import json
import re
import subprocess
import time

CLOSED = 1 << 63


def parse(text, backend):
    boot, rows = None, {}
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) == 2 and fields[0] == "VTEP_BOOT" and boot is None:
            boot = fields[1]
            if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", boot):
                raise ValueError("invalid agent boot ID")
        elif backend and re.fullmatch(r"VTEP_SOCKET [a-f0-9]{48} [a-f0-9]{16}", line):
            key, value = fields[1], int(fields[2], 16)
            if key in rows or not (value & (CLOSED - 1)):
                raise ValueError("ambiguous socket snapshot")
            rows[key] = value
        elif not backend and re.fullmatch(r"VTEP_BINDING [a-f0-9]{80}", line):
            key = fields[1][:48]
            if key in rows:
                raise ValueError("ambiguous binding snapshot")
            rows[key] = fields[1]
        else:
            raise ValueError("unexpected relay output")
    if not boot:
        raise ValueError("incomplete agent response")
    return boot, rows


def reconcile(previous, ingress, backend, node):
    """Observe live after ingress allocation. Never infer closure from disappearance."""
    iboot, bindings = ingress
    bboot, sockets = backend
    live, ready = set(), []
    for key, proof in bindings.items():
        cookie = sockets.get(key)
        if not cookie or proof[48:56] != node.packed.hex():
            continue
        record = iboot, bboot, proof, cookie & (CLOSED - 1)
        if not cookie & CLOSED:
            live.add(record)
        elif record in previous:
            ready.append((iboot, proof))
    return live, ready


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", default="kube-system")
    parser.add_argument("--ingress", required=True, help="Ingress Cilium agent pod")
    parser.add_argument("--backend", required=True, help="Backend Cilium agent pod")
    parser.add_argument("--interval", type=int, default=5)
    parser.add_argument("--apply", action="store_true", help="Quarantine verified closes; default reports only")
    args = parser.parse_args()
    if args.interval < 1 or args.ingress == args.backend:
        parser.error("use distinct pods and a positive interval")
    for pod in (args.ingress, args.backend):
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", pod):
            parser.error("invalid pod name")

    def kube(*command):
        return subprocess.run(["kubectl", "--context", args.context, "-n", args.namespace, *command],
                              capture_output=True, check=True, text=True, timeout=30).stdout

    def identity(name):
        pod = json.loads(kube("get", "pod", name, "-o", "json"))
        if not pod["spec"].get("hostNetwork") or pod["metadata"].get("deletionTimestamp"):
            raise ValueError("expected a running host-network agent")
        return pod["metadata"]["uid"], ipaddress.IPv4Address(pod["status"]["hostIP"])

    def agent(name, *command):
        return kube("exec", name, "-c", "cilium-agent", "--", "cilium-dbg",
                    "shell", "--", "vtep/close-relay", *command)

    pair = identity(args.ingress), identity(args.backend)
    if pair[0][1] == pair[1][1]:
        raise ValueError("expected agents on distinct nodes")
    live = set()
    while True:
        ingress = parse(agent(args.ingress, "ingress"), False)
        backend = parse(agent(args.backend, "backend"), True)
        if pair != (identity(args.ingress), identity(args.backend)):
            raise ValueError("agent identity changed; restart observation")
        live, ready = reconcile(live, ingress, backend, pair[1][1])
        if args.apply:
            for boot, proof in ready:
                agent(args.ingress, "apply", boot, proof)
        print(f"observing={len(live)} verified={len(ready)} apply={args.apply}", flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    try:
        main()
    except (subprocess.SubprocessError, ValueError, KeyError):
        raise SystemExit("Relay stopped: check agent access, identities and snapshot consistency.") from None
