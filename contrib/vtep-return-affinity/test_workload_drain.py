# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium

import argparse
import contextlib
import io
import json
import subprocess
import unittest

from workload_drain import READY, drain


class DrainTest(unittest.TestCase):
    def setUp(self):
        self.args = argparse.Namespace(node="node", agent="agent", namespace="system",
                                       workload=["app/api"], timeout=1, apply=True)
        self.calls = []
        self.cordoned = True
        self.uid = "first"
        self.fence = "fenced=true"
        self.reject = False

    def run_cli(self, *cmd, payload=None):
        self.calls.append((cmd, payload))
        if cmd[:2] == ("get", "node"):
            return json.dumps({"spec": {"unschedulable": self.cordoned}})
        if "--ignore-not-found" in cmd:
            return ""
        if cmd[:2] == ("get", "pod"):
            agent = cmd[2] == "agent"
            return json.dumps({
                "spec": {"nodeName": "node", "hostNetwork": agent},
                "metadata": {"uid": "agent-id" if agent else self.uid,
                             "ownerReferences": [{"controller": True, "kind": "ReplicaSet"}]},
                "status": {"phase": "Running", "containerStatuses": [{"name": "cilium-agent", "ready": True}]}})
        if cmd[-1] == "begin":
            if self.fence == "replace":
                self.uid = "replacement"
                return "fenced=true"
            return self.fence
        if cmd[-1] == "status":
            return READY
        self.assertEqual(cmd, ("create", "--raw", "/api/v1/namespaces/app/pods/api/eviction", "-f", "-"))
        if self.reject:
            raise subprocess.CalledProcessError(1, cmd)
        return ""

    def execute(self):
        with contextlib.redirect_stdout(io.StringIO()):
            drain(self.run_cli, self.args)

    def test_uid_guarded_eviction_then_verify(self):
        self.execute()
        mutations = [(cmd[-1], data) for cmd, data in self.calls if cmd[0] != "get"]
        self.assertEqual([x for x, _ in mutations], ["begin", "-", "status"])
        obj = json.loads(mutations[1][1])
        self.assertEqual(obj["kind"], "Eviction")
        self.assertEqual(obj["deleteOptions"]["preconditions"], {"uid": "first"})

    def test_plan_and_uncordoned(self):
        self.args.apply = False
        self.execute()
        self.cordoned = False
        self.args.apply = True
        with self.assertRaises(ValueError):
            self.execute()
        self.assertTrue(all(cmd[0] == "get" for cmd, _ in self.calls))

    def test_refuse_unfenced_or_replaced(self):
        for self.fence in ("fenced=false", "replace"):
            with self.assertRaises(ValueError):
                self.execute()
        self.assertFalse(any(cmd[0] == "create" for cmd, _ in self.calls))

    def test_rejection_stops_and_keeps_fence(self):
        self.reject = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.execute()
        self.assertEqual(self.calls[-1][0][0], "create")
