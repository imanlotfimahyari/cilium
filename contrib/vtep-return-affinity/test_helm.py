# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
# This file was not reviewed by a human before submission.
"""Render tests for the fork-only default-off experiment; no cluster access."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "install/kubernetes/cilium"
FLAG = "enable-experimental-vtep-return-affinity"
BASELINE = "a6620aa8fede33c2e245ab3d35f39b992047518a"


class HelmAffinityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helm = os.environ.get("VTEP_HELM_BINARY") or shutil.which("helm")
        if not cls.helm:
            raise unittest.SkipTest("set VTEP_HELM_BINARY to execute chart render tests")

    def render(self, overrides=None, chart=CHART, config_only=True, check=True):
        with tempfile.TemporaryDirectory() as directory:
            values = Path(directory)/"values.json"
            values.write_text(json.dumps(overrides or {}))
            cmd = [self.helm, "template", "affinity-lab", str(chart), "--namespace", "kube-system", "--kube-version", "1.35.0", "--values", str(values)]
            if config_only:
                cmd += ["--show-only", "templates/cilium-configmap.yaml"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
            if check:
                self.assertEqual(result.returncode, 0, result.stderr)
            return result

    def enabled(self):
        return {"vtep": {"enabled": True, "experimentalReturnAffinity": {"enabled": True},
                         "endpoint": "192.0.2.10", "mac": "02:00:00:00:00:10",
                         "cidr": "198.18.0.0/24", "mask": "255.255.255.0"},
                "l7Proxy": False, "kubeProxyReplacement": True}

    def test_default_config_and_deterministic_resources_match_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory)/"chart"
            shutil.copytree(CHART, baseline)
            for path in ["values.yaml", "values.schema.json", "templates/validate.yaml", "templates/cilium-configmap.yaml"]:
                original = subprocess.check_output(["git", "show", BASELINE+":install/kubernetes/cilium/"+path], cwd=ROOT)
                (baseline/path).write_bytes(original)
            self.assertEqual(self.render(chart=baseline).stdout, self.render().stdout)
            def stable(text):
                result = []
                for item in yaml.safe_load_all(text):
                    if not item:
                        continue
                    # Upstream explicitly identifies generated TLS secrets.
                    metadata = item.get("metadata", {})
                    markers = dict(metadata.get("labels") or {}, **(metadata.get("annotations") or {}))
                    if "cilium.io/helm-template-non-idempotent" not in markers:
                        result.append(item)
                return result
            self.assertEqual(stable(self.render(chart=baseline, config_only=False).stdout), stable(self.render(config_only=False).stdout))
        self.assertNotIn(FLAG, yaml.safe_load(self.render().stdout)["data"])

    def test_enabled_flag_is_unique_and_remains_a_string(self):
        text = self.render(self.enabled()).stdout
        self.assertEqual(text.count(FLAG+":"), 1)
        self.assertEqual(yaml.safe_load(text)["data"][FLAG], "true")

    def test_service_controls(self):
        values = self.enabled()
        opts = values["vtep"]["experimentalReturnAffinity"]
        opts.update(udpExpiry=True, tcpFastOpen=True, preserveClientIP=True, udp=True, serviceMapMax=16384, nodePort=True, clusterIP=True, drainingPeers=["192.0.2.1"])
        self.assertIn("requires bpf.lbExternalClusterIP", self.render(values, check=False).stderr)
        values.setdefault("bpf", {})["lbExternalClusterIP"] = True
        config = yaml.safe_load(self.render(values).stdout)["data"]
        self.assertEqual(config["vtep-service-udp"], "true")
        self.assertEqual(config["vtep-service-udp-expiry"], "true")
        self.assertEqual(config["vtep-service-preserve-client-ip"], "true")
        self.assertEqual(config["vtep-tcp-fast-open"], "true")
        self.assertEqual(config["vtep-service-map-max"], "16384")
        self.assertEqual(config["vtep-service-node-port"], "true")
        self.assertEqual(config["vtep-service-cluster-ip"], "true")
        self.assertEqual(config["vtep-draining-peers"], "192.0.2.1")
        for size in (255, 65537):
            opts["serviceMapMax"] = size
            self.assertNotEqual(self.render(values, check=False).returncode, 0)

    def test_close_relay(self):
        values = self.enabled()
        opts = values["vtep"]["experimentalReturnAffinity"]
        self.assertNotIn("vtep-close-relay-dir", yaml.safe_load(self.render(values).stdout)["data"])
        opts["closeRelayDir"] = "/run/vtep"
        self.assertEqual(yaml.safe_load(self.render(values).stdout)["data"]["vtep-close-relay-dir"], "/run/vtep")
        opts["closeRelayDir"] = "relative"
        self.assertNotEqual(self.render(values, check=False).returncode, 0)

    def test_preserve_router(self):
        values = self.enabled()
        opts = values["vtep"]["experimentalReturnAffinity"]
        opts.update(preserveRouter="192.0.2.100")
        self.assertIn("preserveRouter requires", self.render(values, check=False).stderr)
        opts.update(preserveClientIP=True)
        config = yaml.safe_load(self.render(values).stdout)["data"]
        self.assertEqual(config["vtep-preserve-router"], "192.0.2.100")
        opts.update(preserveRouter="2001:db8::1")
        self.assertNotEqual(self.render(values, check=False).returncode, 0)

    def test_two_preserve_routers(self):
        values = self.enabled()
        opts = values["vtep"]["experimentalReturnAffinity"]
        opts.update(preserveClientIP=True, preserveRouterSecondary="192.0.2.101")
        for primary in ("", "192.0.2.101"):
            opts["preserveRouter"] = primary
            self.assertIn("requires a distinct preserveRouter", self.render(values, check=False).stderr)
        opts["preserveRouter"] = "192.0.2.100"
        config = yaml.safe_load(self.render(values).stdout)["data"]
        self.assertEqual(config["vtep-preserve-router-secondary"], "192.0.2.101")

    def test_direct_udp(self):
        values = self.enabled()
        opts = values["vtep"]["experimentalReturnAffinity"]
        opts.update(udp=True, directUDPPort=8080)
        self.assertIn("directUDPPort requires", self.render(values, check=False).stderr)
        opts.update(localTenants=["192.0.2.1=128=vtep-tenant-a","192.0.2.2=129=vtep-tenant-b"])
        config = yaml.safe_load(self.render(values).stdout)["data"]
        self.assertEqual(config["vtep-direct-udp-port"], "8080")
        self.assertEqual(config["vtep-service-remote-udp"], "false")
        opts.update(remoteDirectUDP=True)
        self.assertIn("remoteDirectUDP requires", self.render(values, check=False).stderr)
        opts.update(remoteUDP=True, directUDPEnd=8335)
        config = yaml.safe_load(self.render(values).stdout)["data"]
        self.assertEqual(config["vtep-remote-direct-udp"], "true")
        self.assertEqual(config["vtep-direct-udp-end"], "8335")
        for end in (8079, 8336):
            opts.update(directUDPEnd=end)
            self.assertIn("directUDPEnd requires", self.render(values, check=False).stderr)
        opts.update(directUDPPort=65536)
        self.assertNotEqual(self.render(values, check=False).returncode, 0)

    def test_local_tenants(self):
        values = self.enabled()
        slots = ["192.0.2.1=128=vtep-tenant-a", "192.0.2.2=129=vtep-tenant-b"]
        values["vtep"]["experimentalReturnAffinity"].update(localTenants=slots, udp=True, remoteUDP=True)
        config = yaml.safe_load(self.render(values).stdout)["data"]
        self.assertEqual(config["vtep-service-local-tenants"], ",".join(slots))
        self.assertNotIn("vtep-service-peer-identities", config)
        values["extraConfig"] = {"vtep-service-peer-identities": ",".join(slots)}
        self.assertIn("mutually exclusive", self.render(values, check=False).stderr)

    def test_vxlan_tenant_config(self):
        peers = "192.0.2.1=128=vtep-tenant-a,192.0.2.2=129=vtep-tenant-b"
        values = self.enabled() | {"tunnelProtocol": "vxlan", "extraConfig": {"vtep-service-peer-identities": peers}}
        config = yaml.safe_load(self.render(values).stdout)["data"]
        self.assertEqual(config["vtep-service-peer-identities"], peers)
        self.assertEqual(config["vtep-service-udp"], "false")
        self.assertEqual(config["vtep-service-udp-expiry"], "false")
        self.assertEqual(config["vtep-service-preserve-client-ip"], "false")
        self.assertEqual(config["vtep-tcp-fast-open"], "false")
        self.assertNotIn("fixed-identity-mapping", config)
        self.assertEqual(config["vtep-service-remote-udp"], "false")
        opts = values["vtep"]["experimentalReturnAffinity"]
        opts.update(remoteUDP=True)
        self.assertIn("remoteUDP requires", self.render(values, check=False).stderr)
        opts.update(udp=True)
        self.assertEqual(yaml.safe_load(self.render(values).stdout)["data"]["vtep-service-remote-udp"], "true")
        result = self.render(values | {"loadBalancer": {"mode": "dsr"}}, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires DSR to be disabled", result.stderr)

    def test_geneve_ipv4_requires_snat_mode(self):
        values = self.enabled()
        values["tunnelProtocol"] = "geneve"
        config = yaml.safe_load(self.render(values).stdout)["data"]
        self.assertEqual(config["tunnel-protocol"], "geneve")
        self.assertEqual(config[FLAG], "true")
        for changes in [{"loadBalancer": {"mode": "dsr"}}, {"bpf": {"lbModeAnnotation": True}}]:
            result = self.render(values | changes, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires DSR to be disabled", result.stderr)

    def test_udp_expiry_requires_udp(self):
        values = self.enabled()
        values["vtep"]["experimentalReturnAffinity"]["udpExpiry"] = True
        result = self.render(values, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("udpExpiry requires udp=true", result.stderr)

    def test_netkit_l2_and_encryption_boundaries(self):
        values = self.enabled()
        values.setdefault("bpf", {}).update(datapathMode="netkit-l2", tproxy=False, masquerade=True)
        self.assertEqual(yaml.safe_load(self.render(values).stdout)["data"][FLAG], "true")
        values["bpf"]["datapathMode"] = "netkit"
        self.assertEqual(yaml.safe_load(self.render(values).stdout)["data"][FLAG], "true")
        for protocol in ("ipsec", "wireguard"):
            result = self.render(values | {"encryption": {"enabled": True, "type": protocol}}, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("experimentalReturnAffinity", result.stderr)

    def test_unsupported_combinations_fail_before_installation(self):
        cases = [("vtep", "enabled", False), ("ipv4", "enabled", False), ("ipv6", "enabled", True),
                 (None, "routingMode", "native"),
                 (None, "underlayProtocol", "ipv6"), ("bpf", "datapathMode", "invalid-mode"),
                 ("bpf", "enableTCX", False), ("bpf", "hostLegacyRouting", True),
                 (None, "kubeProxyReplacement", False), (None, "l7Proxy", True),
                 ("endpointRoutes", "enabled", True), ("encryption", "enabled", True),
                 (None, "cleanState", True), (None, "cleanBpfState", True),
                 ("vtep", "endpoint", ""), ("vtep", "mac", ""), ("vtep", "cidr", ""), ("vtep", "mask", "")]
        for parent, key, value in cases:
            with self.subTest(option=(parent, key)):
                values = self.enabled()
                if parent:
                    values.setdefault(parent, {})[key] = value
                else:
                    values[key] = value
                result = self.render(values, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("experimentalReturnAffinity", result.stderr)

    def test_schema_rejects_string_boolean(self):
        values = self.enabled()
        values["vtep"]["experimentalReturnAffinity"]["enabled"] = "true"
        result = self.render(values, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("boolean", result.stderr)

    def test_duplicate_extra_config_is_rejected_and_legacy_path_preserved(self):
        values = self.enabled()
        values["extraConfig"] = {FLAG: "true"}
        self.assertNotEqual(self.render(values, check=False).returncode, 0)
        values["vtep"]["experimentalReturnAffinity"]["enabled"] = False
        text = self.render(values).stdout
        self.assertEqual(text.count(FLAG+":"), 1)
        self.assertEqual(yaml.safe_load(text)["data"][FLAG], "true")

    def test_eks_example_preserves_images_api_and_networking(self):
        values = yaml.safe_load((CHART/"examples/values-eks-vtep-affinity.yaml").read_text())
        values["k8sServiceHost"] = "api.example.com"
        values["ipam"]["operator"]["clusterPoolIPv4PodCIDRList"] = ["10.240.0.0/16"]
        values["image"]["override"] = "registry.example.com/lab/cilium:source-checkpoint"
        values["operator"]["image"]["override"] = "registry.example.com/lab/operator-generic:source-checkpoint"
        docs = [d for d in yaml.safe_load_all(self.render(values, config_only=False).stdout) if d]
        config = next(d["data"] for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "cilium-config")
        for key, value in {"ipam": "cluster-pool", "kube-proxy-replacement": "true",
                           "routing-mode": "tunnel", "tunnel-protocol": "vxlan",
                           "enable-ipv4": "true", "enable-ipv6": "false",
                           "enable-tcx": "true", "enable-host-legacy-routing": "false",
                           "enable-bpf-masquerade": "true", "cni-exclusive": "true",
                           "enable-l7-proxy": "false"}.items():
            self.assertEqual(config[key], value, key)
        self.assertNotIn(FLAG, config)
        for kind, name, container, image in [
                ("DaemonSet", "cilium", "cilium-agent", values["image"]["override"]),
                ("Deployment", "cilium-operator", "cilium-operator", values["operator"]["image"]["override"])]:
            workload = next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name)
            spec = workload["spec"]["template"]["spec"]
            self.assertTrue(spec["hostNetwork"])
            actual = next(c for c in spec["containers"] if c["name"] == container)
            self.assertEqual(actual["image"], image)
            env = {e["name"]: e.get("value") for e in actual["env"]}
            self.assertEqual(env["KUBERNETES_SERVICE_HOST"], "api.example.com")
            self.assertEqual(env["KUBERNETES_SERVICE_PORT"], "443")
        values["vtep"] = self.enabled()["vtep"]
        self.assertEqual(yaml.safe_load(self.render(values).stdout)["data"][FLAG], "true")

    def test_package_includes_full_values_and_install_examples(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([self.helm, "package", str(CHART), "--destination", directory],
                                    capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stderr)
            packages = list(Path(directory).glob("cilium-*.tgz"))
            self.assertEqual(len(packages), 1)
            with tarfile.open(packages[0]) as package:
                for path in ["values.yaml", "values.schema.json", "examples/values-eks-vtep-affinity.yaml",
                             "examples/INSTALL-VTEP.md", "examples/SUPPORT-VTEP.md"]:
                    self.assertEqual(package.extractfile("cilium/"+path).read(), (CHART/path).read_bytes(), path)

    def test_upstream_spire_migration_and_shared_support_contract(self):
        defaults = yaml.safe_load((CHART/"values.yaml").read_text())
        self.assertNotIn("authentication", defaults)
        self.assertIn("spire", defaults["encryption"]["ztunnel"])
        legacy = {"authentication": {"mutual": {"spire": {"enabled": False}}}}
        result = self.render(legacy, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has moved to encryption.ztunnel.spire", result.stderr)
        self.assertEqual((ROOT/"contrib/vtep-return-affinity/SUPPORT.md").read_bytes(),
                         (CHART/"examples/SUPPORT-VTEP.md").read_bytes())


if __name__ == "__main__":
    unittest.main()
