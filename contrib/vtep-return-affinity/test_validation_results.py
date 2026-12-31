# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright Authors of Cilium
# This file was not reviewed by a human before submission.

import unittest

from validation_results import lifecycle_cases, validate_output


class ValidationEvidenceTests(unittest.TestCase):
    def test_lifecycle_rejects_partial_and_duplicate_evidence(self):
        for profile in ("restart", "pressure", "cookies", "upgrade", "refusal"):
            with self.subTest(profile=profile):
                names = lifecycle_cases(profile)
                def check(cases):
                    lines = ["VTEP_SUITE_BEGIN=live", *("--- PASS: " + t + " (1s)" for t in cases),
                             "VTEP_SUITE_EXIT=live:0", "VTEP_VM_EXIT=0"]
                    return validate_output("\n".join(lines), ["live"], lifecycle=profile)["status"]
                self.assertEqual(check(names), "PASS")
                self.assertEqual(check(names[:-1]), "FAIL")
                self.assertEqual(check(names + names[-1:]), "FAIL")
                self.assertEqual(check(names[:1]), "FAIL")
        self.assertIn("TestPrivilegedRealAgentProcess/rollback_current_to_previous_preserves_live_connections",
                      lifecycle_cases("upgrade"))
        self.assertNotIn("TestPrivilegedRealAgentProcess/rollback_current_to_previous_preserves_live_connections",
                         lifecycle_cases("refusal"))

    def test_netkit_requires_device_evidence_in_a_passing_test(self):
        output = "VTEP_SUITE_BEGIN=live\n{}\n--- PASS: TestPacket (1s)\nVTEP_SUITE_EXIT=live:0\nVTEP_VM_EXIT=0\n"
        for marker, expected in [("", "FAIL"), ("VTEP_NETKIT_L2=Other", "FAIL"),
                                 ("test.go:1: VTEP_NETKIT_L2=TestPacket", "PASS")]:
            result = validate_output(output.format(marker), ["live"], ["TestPacket"], netkit_l2=True)
            self.assertEqual(result["status"], expected)

    def test_l3_rejects_l2_evidence(self):
        output = "VTEP_SUITE_BEGIN=live\nVTEP_NETKIT_{}=TestPacket\n--- PASS: TestPacket (1s)\nVTEP_SUITE_EXIT=live:0\nVTEP_VM_EXIT=0\n"
        for mode, expected in (("L2", "FAIL"), ("L3", "PASS")):
            result = validate_output(output.format(mode), ["live"], ["TestPacket"], netkit_l3=True)
            self.assertEqual(result["status"], expected)

    def test_success_records_passes_and_optional_skips(self):
        output = """VTEP_SUITE_BEGIN=live
--- PASS: TestMapped (1.00s)
--- SKIP: TestOptional (0.00s)
VTEP_SUITE_EXIT=live:0
VTEP_VM_EXIT=0
"""
        self.assertEqual(validate_output(output, ["live"], ["TestMapped"])["status"], "PASS")
        self.assertEqual(validate_output(output, ["live"], ["TestOptional"])["status"], "FAIL")

    def test_empty_skipped_failed_truncated_and_ambiguous_runs_fail(self):
        for body in [
            "testing: warning: no tests to run",
            "--- SKIP: TestRequired (0.00s)",
            "--- PASS: TestOther (0.00s)",
            "--- PASS: TestRequired (0.00s)\n--- FAIL: TestOther (0.00s)",
            "--- PASS: TestRequired (0.00s)\n--- SKIP: TestRequired/variant (0.00s)",
        ]:
            with self.subTest(body=body):
                output = f"VTEP_SUITE_BEGIN=live\n{body}\nVTEP_SUITE_EXIT=live:0\nVTEP_VM_EXIT=0\n"
                self.assertEqual(validate_output(output, ["live"], ["TestRequired"])["status"], "FAIL")
        valid = "VTEP_SUITE_BEGIN=live\n--- PASS: TestRequired (0.00s)\nVTEP_SUITE_EXIT=live:0\nVTEP_VM_EXIT=0\n"
        for output in [valid.replace("VTEP_SUITE_EXIT=live:0", ""), valid + "VTEP_VM_EXIT=0\n",
                       valid.replace("live:0", "live:1"), valid.replace("VTEP_VM_EXIT=0", "")]:
            self.assertEqual(validate_output(output, ["live"], ["TestRequired"])["status"], "FAIL")
        self.assertEqual(validate_output(valid, ["live", "agent"])["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
