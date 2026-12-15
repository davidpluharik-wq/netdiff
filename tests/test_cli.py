"""Command line behavior: version/help, argument errors, text/JSON output, collect."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest

from tests.support import ROOT, TempDirTestCase, run_cli

EXAMPLES = ROOT / "examples"
INVENTORY = EXAMPLES / "inventory.yaml"
CLEAN_FACTS = EXAMPLES / "facts-clean.json"
DRIFT_FACTS = EXAMPLES / "facts-drift.json"
DEMO_ROOT = EXAMPLES / "root"

DRIFT_OUTPUT = """\
"db01": error [host-missing] host is missing from observed facts
"web01": error [state-mismatch] interface "eth0" is "down", expected "up"
"web01": error [mtu-mismatch] interface "eth0" has mtu 9000, expected 1500
"web01": error [address-missing] interface "eth0" is missing address "10.0.0.2/24"
"web01": warning [address-unexpected] interface "eth0" has address "10.0.0.50/24" not in inventory
"web01": error [interface-missing] interface "lo" is not present
"web01": warning [interface-unexpected] interface "eth1" is not in inventory
"web01": error [gateway-mismatch] route "0.0.0.0/0" uses gateway "10.0.0.254", expected "10.0.0.1"
"web01": error [route-missing] route "10.20.0.0/16" via "10.0.0.254" is missing
"web01": warning [route-unexpected] route "192.168.1.0/24" via "10.0.0.1" is not in inventory
"web01": error [dns-missing] nameserver "1.1.1.1" is missing
"web01": warning [dns-unexpected] nameserver "8.8.8.8" is not in inventory
"staging01": warning [host-unexpected] host is not in the intended inventory
13 findings: 8 errors, 5 warnings
"""

MINI_INVENTORY = """\
hosts:
  web01:
    interfaces:
      eth0:
        state: up
        mtu: 1500
        addresses: [10.0.0.2/24]
"""

MINI_FACTS = {
    "hosts": {
        "web01": {
            "interfaces": [
                {
                    "name": "eth0",
                    "state": "up",
                    "mtu": 1500,
                    "addresses": ["10.0.0.2/24"],
                }
            ],
            "routes": [],
            "dns": [],
        }
    }
}


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        code, out, err = run_cli("--version")
        self.assertEqual((code, out, err), (0, "netdiff 0.1.0\n", ""))

    def test_top_level_help(self):
        code, out, err = run_cli("--help")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for phrase in (
            "usage: netdiff",
            "diff",
            "collect",
            "--json",
            "--version",
            "Declarative network state diff",
        ):
            self.assertIn(phrase, out)

    def test_diff_help(self):
        code, out, err = run_cli("diff", "--help")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for phrase in (
            "usage: netdiff diff",
            "--intended",
            "--observed",
            "FILE",
            "--json",
        ):
            self.assertIn(phrase, out)

    def test_collect_help(self):
        code, out, err = run_cli("collect", "--help")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for phrase in ("usage: netdiff collect", "--host", "--root", "NAME", "DIR"):
            self.assertIn(phrase, out)

    def test_module_execution_version(self):
        proc = subprocess.run(
            [sys.executable, "-m", "netdiff", "--version"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "netdiff 0.1.0\n")
        self.assertEqual(proc.stderr, "")

    def test_module_execution_clean_diff(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "netdiff",
                "diff",
                "--intended",
                "examples/inventory.yaml",
                "--observed",
                "examples/facts-clean.json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "no drift\n")
        self.assertEqual(proc.stderr, "")

    def test_module_execution_missing_file_without_traceback(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "netdiff",
                "diff",
                "--intended",
                "examples/missing.yaml",
                "--observed",
                "examples/facts-clean.json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr.startswith("netdiff: cannot read "), proc.stderr)
        self.assertIn("examples/missing.yaml", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)


class ArgumentErrorTests(TempDirTestCase):
    def test_no_command(self):
        code, out, err = run_cli()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "netdiff: a command is required (diff, collect)\n")

    def test_unknown_command(self):
        code, out, err = run_cli("lint", "x")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("invalid choice: 'lint'", err)
        self.assertTrue(err.startswith("netdiff: argument COMMAND: "), err)

    def test_diff_requires_both_files(self):
        code, out, err = run_cli("diff")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("the following arguments are required:", err)
        self.assertIn("--intended", err)
        self.assertIn("--observed", err)
        self.assertTrue(err.startswith("netdiff: "), err)

    def test_diff_requires_observed(self):
        code, out, err = run_cli("diff", "--intended", str(INVENTORY))
        self.assertEqual(code, 2)
        self.assertIn("the following arguments are required: --observed", err)

    def test_collect_does_not_accept_inventory_flag(self):
        code, out, err = run_cli("collect", "--intended", str(INVENTORY))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("unrecognized arguments: --intended", err)

    def test_missing_inventory_file(self):
        path = self.tmp / "missing.yaml"
        code, out, err = run_cli("diff", "--intended", str(path), "--observed", str(CLEAN_FACTS))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("netdiff: cannot read {}:".format(path)), err)
        self.assertIn("No such file or directory", err)

    def test_missing_facts_file(self):
        path = self.tmp / "missing.json"
        code, out, err = run_cli("diff", "--intended", str(INVENTORY), "--observed", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("netdiff: cannot read {}:".format(path)), err)
        self.assertIn("No such file or directory", err)

    def test_directory_as_inventory(self):
        code, out, err = run_cli(
            "diff", "--intended", str(self.tmp), "--observed", str(CLEAN_FACTS)
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("Is a directory", err)
        self.assertTrue(err.startswith("netdiff: cannot read "), err)

    def test_invalid_inventory_content(self):
        path = self.write_inventory("hosts: {}\n")
        code, out, err = run_cli("diff", "--intended", str(path), "--observed", str(CLEAN_FACTS))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(
            err,
            "netdiff: invalid inventory {}: hosts: at least one host is required\n".format(path),
        )

    def test_invalid_inventory_yaml_syntax(self):
        path = self.write_inventory("hosts:\n  web01: 1\n    bad: 2\n")
        code, out, err = run_cli("diff", "--intended", str(path), "--observed", str(CLEAN_FACTS))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("invalid inventory {}: line 3: unexpected indentation".format(path), err)

    def test_invalid_facts_json(self):
        path = self.write("facts.json", "{broken\n")
        code, out, err = run_cli("diff", "--intended", str(INVENTORY), "--observed", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(
            err.startswith("netdiff: invalid facts {}: invalid JSON:".format(path)), err
        )

    def test_invalid_facts_content(self):
        path = self.write_facts({"hosts": []})
        code, out, err = run_cli("diff", "--intended", str(INVENTORY), "--observed", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(
            err,
            "netdiff: invalid facts {}: hosts: must be a mapping of host names\n".format(path),
        )

    def test_non_utf8_input_is_reported(self):
        path = self.tmp / "latin.bin"
        path.write_bytes(b"\xff\xfe\x00bad")
        code, out, err = run_cli("diff", "--intended", str(path), "--observed", str(CLEAN_FACTS))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("is not valid UTF-8", err)

    def test_unrecognized_argument(self):
        code, out, err = run_cli(
            "diff",
            "--intended",
            str(INVENTORY),
            "--observed",
            str(CLEAN_FACTS),
            "--bogus",
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("unrecognized arguments: --bogus", err)

    def test_extra_positional_argument(self):
        code, out, err = run_cli(
            "diff",
            "--intended",
            str(INVENTORY),
            "--observed",
            str(CLEAN_FACTS),
            "extra",
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("unrecognized arguments: extra", err)

    def test_json_error_keeps_stdout_empty(self):
        code, out, err = run_cli(
            "--json",
            "diff",
            "--intended",
            str(self.tmp / "missing.yaml"),
            "--observed",
            str(CLEAN_FACTS),
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("netdiff: cannot read "), err)


class DiffTextTests(TempDirTestCase):
    def test_clean_examples_exit_zero(self):
        code, out, err = run_cli(
            "diff", "--intended", str(INVENTORY), "--observed", str(CLEAN_FACTS)
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "no drift\n")

    def test_drift_examples_exit_one_with_exact_output(self):
        code, out, err = run_cli(
            "diff", "--intended", str(INVENTORY), "--observed", str(DRIFT_FACTS)
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(out, DRIFT_OUTPUT)

    def test_relative_paths_are_shown_verbatim(self):
        self.assertEqual(INVENTORY.exists(), True)
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "netdiff",
                "diff",
                "--intended",
                "examples/inventory.yaml",
                "--observed",
                "examples/facts-drift.json",
                "--json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["intended"], "examples/inventory.yaml")
        self.assertEqual(data["observed"], "examples/facts-drift.json")

    def test_warning_only_drift_exits_one(self):
        inventory = self.write_inventory("hosts:\n  web01:\n    interfaces: {}\n")
        facts = self.write_facts(MINI_FACTS)
        code, out, err = run_cli("diff", "--intended", str(inventory), "--observed", str(facts))
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            '"web01": warning [interface-unexpected] interface "eth0" is not in inventory\n'
            "1 finding: 0 errors, 1 warning\n",
        )

    def test_mini_clean_files_exit_zero(self):
        inventory = self.write_inventory(MINI_INVENTORY)
        facts = self.write_facts(MINI_FACTS)
        code, out, err = run_cli("diff", "--intended", str(inventory), "--observed", str(facts))
        self.assertEqual((code, out, err), (0, "no drift\n", ""))


class DiffJsonTests(TempDirTestCase):
    def test_clean_examples_json(self):
        code, out, err = run_cli(
            "diff", "--intended", str(INVENTORY), "--observed", str(CLEAN_FACTS), "--json"
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertTrue(out.endswith("\n"))
        data = json.loads(out)
        self.assertEqual(set(data), {"intended", "observed", "hosts", "findings", "summary"})
        self.assertEqual(data["intended"], str(INVENTORY))
        self.assertEqual(data["observed"], str(CLEAN_FACTS))
        self.assertEqual(data["hosts"], 2)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"], {"total": 0, "errors": 0, "warnings": 0, "by_code": {}})

    def test_json_before_and_after_subcommand_match(self):
        args = ("diff", "--intended", str(INVENTORY), "--observed", str(DRIFT_FACTS))
        code_before, out_before, err_before = run_cli("--json", *args)
        code_after, out_after, err_after = run_cli(*args, "--json")
        self.assertEqual(code_before, 1)
        self.assertEqual(code_after, 1)
        self.assertEqual(err_before, "")
        self.assertEqual(err_after, "")
        self.assertEqual(out_before, out_after)
        data = json.loads(out_before)
        self.assertEqual(data["hosts"], 2)
        self.assertEqual(len(data["findings"]), 13)
        self.assertEqual(data["summary"]["total"], 13)
        self.assertEqual(data["summary"]["errors"], 8)
        self.assertEqual(data["summary"]["warnings"], 5)

    def test_drift_json_finding_shape_and_order(self):
        code, out, err = run_cli(
            "diff", "--intended", str(INVENTORY), "--observed", str(DRIFT_FACTS), "--json"
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(
            [(f["host"], f["code"], f["severity"]) for f in data["findings"]],
            [
                ("db01", "host-missing", "error"),
                ("web01", "state-mismatch", "error"),
                ("web01", "mtu-mismatch", "error"),
                ("web01", "address-missing", "error"),
                ("web01", "address-unexpected", "warning"),
                ("web01", "interface-missing", "error"),
                ("web01", "interface-unexpected", "warning"),
                ("web01", "gateway-mismatch", "error"),
                ("web01", "route-missing", "error"),
                ("web01", "route-unexpected", "warning"),
                ("web01", "dns-missing", "error"),
                ("web01", "dns-unexpected", "warning"),
                ("staging01", "host-unexpected", "warning"),
            ],
        )
        for finding in data["findings"]:
            self.assertEqual(set(finding), {"code", "severity", "host", "message"})
        self.assertEqual(len(data["summary"]["by_code"]), 13)
        self.assertTrue(all(count == 1 for count in data["summary"]["by_code"].values()))

    def test_mini_json_shape(self):
        inventory = self.write_inventory(MINI_INVENTORY)
        facts = self.write_facts(MINI_FACTS)
        code, out, err = run_cli(
            "--json", "diff", "--intended", str(inventory), "--observed", str(facts)
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["hosts"], 1)
        self.assertEqual(data["findings"], [])


class CollectCliTests(TempDirTestCase):
    EXPECTED_COLLECT = {
        "hosts": {
            "edge01": {
                "interfaces": [
                    {
                        "name": "eth0",
                        "state": "up",
                        "mtu": 1500,
                        "addresses": ["10.0.0.2/24"],
                    },
                    {
                        "name": "lo",
                        "state": "unknown",
                        "mtu": 65536,
                        "addresses": ["127.0.0.1/8", "::1/128"],
                    },
                ],
                "routes": [
                    {"destination": "0.0.0.0/0", "gateway": "10.0.0.1"},
                    {"destination": "10.0.0.0/24", "gateway": None},
                    {"destination": "127.0.0.0/8", "gateway": None},
                ],
                "dns": ["10.0.0.1"],
            }
        }
    }

    def test_collect_demo_root(self):
        code, out, err = run_cli("collect", "--host", "edge01", "--root", str(DEMO_ROOT))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertTrue(out.endswith("\n"))
        self.assertEqual(json.loads(out), self.EXPECTED_COLLECT)

    def test_collect_output_matches_precise_serialization(self):
        code, out, err = run_cli("collect", "--host", "edge01", "--root", str(DEMO_ROOT))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, json.dumps(self.EXPECTED_COLLECT, indent=2) + "\n")

    def test_collect_invalid_root(self):
        code, out, err = run_cli("collect", "--host", "edge01", "--root", str(self.tmp))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("netdiff: cannot read "), err)
        self.assertIn("not a directory", err)

    def test_collect_invalid_hostname(self):
        code, out, err = run_cli("collect", "--host", "bad host", "--root", str(DEMO_ROOT))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("netdiff: host name: invalid host name 'bad host'", err)

    def test_collect_empty_interfaces_directory(self):
        root = self.tmp / "root"
        (root / "sys" / "class" / "net").mkdir(parents=True)
        code, out, err = run_cli("collect", "--host", "edge01", "--root", str(root))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("no network interfaces found", err)

    def test_collect_with_global_json_flag_prints_same_json(self):
        code, out, err = run_cli("--json", "collect", "--host", "edge01", "--root", str(DEMO_ROOT))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out), self.EXPECTED_COLLECT)


if __name__ == "__main__":
    unittest.main()
