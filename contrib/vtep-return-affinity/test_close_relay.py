# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
import ipaddress
import unittest
from close_relay import CLOSED, parse, reconcile


class CloseRelayTests(unittest.TestCase):
    def test_only_same_lifetime_reclaims(self):
        node = ipaddress.IPv4Address("192.0.2.1")
        key = "a1" * 24
        proof = key + node.packed.hex() + "00" * 4 + "10" * 8
        ingress = "ingress", {key: proof}
        live, ready = reconcile(set(), ingress, ("boot", {key: 7}), node)
        self.assertFalse(ready)
        closed = "boot", {key: CLOSED | 7}
        for ing, back, host in [
            (ingress, ("boot", {}), node),
            (ingress, ("boot", {key: CLOSED | 8}), node),
            (ingress, ("reboot", closed[1]), node),
            (("reboot", ingress[1]), closed, node),
            (("ingress", {key: proof[:-1] + "1"}), closed, node),
            (ingress, closed, ipaddress.IPv4Address("192.0.2.2")),
        ]:
            self.assertEqual(reconcile(live, ing, back, host), (set(), []))
        after, ready = reconcile(live, ingress, closed, node)
        self.assertEqual(ready, [("ingress", proof)])
        self.assertEqual(reconcile(after, ingress, closed, node), (set(), []))

    def test_ambiguous_snapshot(self):
        boot = "VTEP_BOOT 00000000-0000-0000-0000-000000000001\n"
        row = "VTEP_SOCKET " + "aa" * 24 + " 0000000000000007\n"
        self.assertEqual(parse(boot + row, True)[1], {"aa" * 24: 7})
        for text in [row, boot + row + row, boot + boot, boot + row[:-4], boot + "invalid"]:
            with self.assertRaises(ValueError):
                parse(text, True)
