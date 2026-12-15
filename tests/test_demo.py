"""Examples, README output and packaging documentation stay in sync."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from netdiff import __version__
from netdiff.diff import diff_states
from netdiff.facts import collect_facts, parse_facts
from netdiff.inventory import parse_inventory
from tests.support import ROOT, run_cli

EXAMPLES = ROOT / "examples"
EXPECTED_UNIT_TESTS = 277

MIT_TEXT = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 David Pluhařík\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


class ToolTestCase(unittest.TestCase):
    def run_tool(self, *args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )


class DemoFileTests(ToolTestCase):
    def test_make_demo_check_passes(self):
        proc = self.run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout, "{} is up to date (11 files)\n".format(EXAMPLES))
        self.assertEqual(proc.stderr, "")

    def test_expected_demo_files_exist(self):
        files = sorted(
            path.relative_to(EXAMPLES).as_posix() for path in EXAMPLES.rglob("*") if path.is_file()
        )
        self.assertEqual(
            files,
            [
                "facts-clean.json",
                "facts-drift.json",
                "inventory.yaml",
                "root/etc/resolv.conf",
                "root/proc/net/fib_trie",
                "root/proc/net/if_inet6",
                "root/proc/net/route",
                "root/sys/class/net/eth0/mtu",
                "root/sys/class/net/eth0/operstate",
                "root/sys/class/net/lo/mtu",
                "root/sys/class/net/lo/operstate",
            ],
        )
        for relative in files:
            path = EXAMPLES / relative
            self.assertLess(path.stat().st_size, 20_000, relative)
            self.assertGreater(path.stat().st_size, 0, relative)

    def test_example_inventory_and_clean_facts_match(self):
        inventory = parse_inventory((EXAMPLES / "inventory.yaml").read_text(encoding="utf-8"))
        facts = parse_facts((EXAMPLES / "facts-clean.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(inventory.hosts), ["db01", "web01"])
        result = diff_states(inventory, facts)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.hosts, 2)

    def test_example_drift_findings(self):
        inventory = parse_inventory((EXAMPLES / "inventory.yaml").read_text(encoding="utf-8"))
        facts = parse_facts((EXAMPLES / "facts-drift.json").read_text(encoding="utf-8"))
        result = diff_states(inventory, facts)
        self.assertEqual(
            [(finding.host, finding.code, finding.severity) for finding in result.findings],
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
        summary = result.summary()
        self.assertEqual((summary["total"], summary["errors"], summary["warnings"]), (13, 8, 5))
        self.assertEqual(len(summary["by_code"]), 13)
        self.assertTrue(all(count == 1 for count in summary["by_code"].values()))
        self.assertEqual(
            result.findings[7].message,
            'route "0.0.0.0/0" uses gateway "10.0.0.254", expected "10.0.0.1"',
        )

    def test_example_collect_facts(self):
        facts = collect_facts(hostname="edge01", root=EXAMPLES / "root")
        host = facts.hosts["edge01"]
        self.assertEqual(host.interfaces["eth0"].addresses, ("10.0.0.2/24",))
        self.assertEqual(host.interfaces["lo"].addresses, ("127.0.0.1/8", "::1/128"))
        self.assertEqual(
            sorted(host.routes),
            ["0.0.0.0/0", "10.0.0.0/24", "127.0.0.0/8"],
        )
        self.assertEqual(host.routes["0.0.0.0/0"].gateway, "10.0.0.1")
        self.assertIsNone(host.routes["10.0.0.0/24"].gateway)
        self.assertEqual(host.dns, ("10.0.0.1",))
        self.assertEqual(list(facts.to_dict()["hosts"]), ["edge01"])

    def test_example_files_match_fresh_generator_run(self):
        with tempfile.TemporaryDirectory(prefix="netdiff-demo-test-") as tmp:
            proc = self.run_tool("tools/make_demo.py", "--out", tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertIn("wrote 11 files", proc.stdout)
            self.assertEqual(proc.stderr, "")
            generated = Path(tmp)
            expected = sorted(
                path.relative_to(EXAMPLES).as_posix()
                for path in EXAMPLES.rglob("*")
                if path.is_file()
            )
            actual = sorted(
                path.relative_to(generated).as_posix()
                for path in generated.rglob("*")
                if path.is_file()
            )
            self.assertEqual(actual, expected)
            for relative in expected:
                self.assertEqual(
                    (generated / relative).read_bytes(),
                    (EXAMPLES / relative).read_bytes(),
                    relative,
                )

    def test_generator_is_deterministic_across_runs(self):
        with tempfile.TemporaryDirectory(prefix="netdiff-demo-a-") as first:
            with tempfile.TemporaryDirectory(prefix="netdiff-demo-b-") as second:
                for directory in (first, second):
                    proc = self.run_tool("tools/make_demo.py", "--out", directory)
                    self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                    self.assertEqual(proc.stderr, "")
                for path in sorted(Path(first).rglob("*")):
                    if path.is_file():
                        relative = path.relative_to(first)
                        self.assertEqual(
                            path.read_bytes(),
                            (Path(second) / relative).read_bytes(),
                            str(relative),
                        )


class DocumentationTests(ToolTestCase):
    def test_check_readme_script_matches_current_output(self):
        proc = self.run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "3 of 3 documented command blocks match real output\n")
        self.assertEqual(proc.stderr, "")

    def test_readme_documents_commands_sections_and_codes(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "# netdiff",
            "## What it does",
            "## Quick start",
            "## Install",
            "## Commands",
            "## Inventory format",
            "## Facts format",
            "## Finding codes",
            "## Comparison rules",
            "## Exit codes and errors",
            "## Development",
            "## Limitations",
            "## License",
            "netdiff diff",
            "netdiff collect",
            "--intended",
            "--observed",
            "--host",
            "--root",
            "--json",
            "--version",
            "0.1.0",
            "Python 3.9",
            "MIT",
            "no drift",
            "fib_trie",
            "/proc/net/route",
            "if_inet6",
            "resolv.conf",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("@" + "@", text)
        self.assertNotIn("TO" + "DO", text)

    def test_readme_documents_every_finding_code(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "host-missing",
            "host-unexpected",
            "interface-missing",
            "interface-unexpected",
            "state-mismatch",
            "mtu-mismatch",
            "address-missing",
            "address-unexpected",
            "route-missing",
            "route-unexpected",
            "gateway-mismatch",
            "dns-missing",
            "dns-unexpected",
            "warning",
            "error",
            "Exit",
            "0",
            "1",
            "2",
            "strict",
            "no traceback",
            "never changes network",
            "never runs subprocesses",
            "IPv6 routes are not collected",
            "ipaddress",
        ):
            self.assertIn(phrase, text, phrase)

    def test_readme_console_blocks_are_only_the_checked_ones(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = text.split("```console\n")[1:]
        self.assertEqual(len(blocks), 3)
        commands = [block.splitlines()[0] for block in blocks]
        self.assertEqual(
            commands,
            [
                "$ netdiff diff --intended examples/inventory.yaml "
                "--observed examples/facts-clean.json",
                "$ netdiff diff --intended examples/inventory.yaml "
                "--observed examples/facts-drift.json",
                "$ netdiff collect --host edge01 --root examples/root",
            ],
        )

    def test_readme_json_example_matches_cli(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        parts = text.split("```json\n")
        self.assertEqual(len(parts), 2)
        documented = json.loads(parts[1].split("```")[0])
        proc = self.run_tool(
            "-m",
            "netdiff",
            "diff",
            "--intended",
            "examples/inventory.yaml",
            "--observed",
            "examples/facts-clean.json",
            "--json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), documented)
        self.assertEqual(documented["findings"], [])
        self.assertEqual(documented["summary"]["total"], 0)
        self.assertEqual(set(documented), {"intended", "observed", "hosts", "findings", "summary"})

    def test_changelog_is_current(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Changelog\n\n## 0.1.0\n\nFirst release.\n"))
        for phrase in (
            "netdiff diff",
            "netdiff collect",
            "host-missing",
            "interface-missing",
            "state-mismatch",
            "mtu-mismatch",
            "address-missing",
            "route-missing",
            "gateway-mismatch",
            "dns-missing",
            "host-unexpected",
            "interface-unexpected",
            "address-unexpected",
            "route-unexpected",
            "dns-unexpected",
            "Python 3.9",
            "make_demo.py --check",
            "README drift check",
            "read-only",
            "subprocesses.",
            "--json",
            "MIT licensed",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(
            text.rstrip("\n").splitlines()[-1],
            "- Python 3.9+, zero runtime dependencies, {} unit tests; MIT licensed.".format(
                EXPECTED_UNIT_TESTS
            ),
        )

    def test_ci_workflow_shape(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for phrase in (
            'python-version: ["3.9", "3.11", "3.13", "3.14"]',
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "python -m pip install -e .",
            "python -m unittest discover -s tests -t . -v",
            "netdiff --version",
            "netdiff diff --intended examples/inventory.yaml --observed examples/facts-clean.json",
            "netdiff diff --intended examples/inventory.yaml --observed examples/facts-drift.json",
            "netdiff collect --host edge01 --root examples/root",
            "test $? -eq 1",
            "test $? -eq 2",
            'python-version: "3.12"',
            "python tools/make_demo.py --check",
            "python scripts/check_readme.py",
            "ruff==0.17.7",
            "ruff check .",
            "ruff format --check .",
        ):
            self.assertIn(phrase, text, phrase)


class PackagingTests(unittest.TestCase):
    def pyproject(self) -> str:
        return (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = self.pyproject()
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('netdiff = "netdiff.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for phrase in (
            "include LICENSE",
            "include README.md",
            "include CHANGELOG.md",
            "recursive-include examples *",
            "recursive-include tests *.py",
            "recursive-include scripts *.py",
            "recursive-include tools *.py",
        ):
            self.assertIn(phrase, manifest, phrase)

    def test_pyproject_metadata(self):
        pyproject = self.pyproject()
        for phrase in (
            'name = "netdiff"',
            'version = "0.1.0"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            "David Pluhařík",
            "https://github.com/davidpluharik-wq/netdiff",
            "Declarative network state diff",
            "line-length = 100",
            'target-version = "py39"',
            'select = ["E", "F", "I", "B"]',
            'ignore = ["E501"]',
            'known-first-party = ["netdiff"]',
            'netdiff = ["py.typed"]',
            'packages = ["netdiff"]',
            '"network"',
            '"drift"',
            '"inventory"',
            '"configuration"',
            '"audit"',
            '"yaml"',
            '"cli"',
            '"linux"',
        ):
            self.assertIn(phrase, pyproject, phrase)

    def test_no_runtime_dependencies_declared(self):
        pyproject = self.pyproject()
        self.assertNotIn("dependencies", pyproject)
        self.assertNotIn("optional-dependencies", pyproject)

    def test_package_imports_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "dataclasses",
            "ipaddress",
            "json",
            "os",
            "pathlib",
            "re",
            "socket",
            "struct",
            "sys",
            "typing",
            "netdiff",
        }
        for path in sorted((ROOT / "netdiff").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                else:
                    continue
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_license_text(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertEqual(text, MIT_TEXT)

    def test_publish_script_metadata_and_executable(self):
        path = ROOT / "publish.sh"
        self.assertTrue(path.is_file())
        self.assertTrue(path.stat().st_mode & 0o111)
        text = path.read_text(encoding="utf-8")
        for phrase in (
            'REPO="davidpluharik-wq/netdiff"',
            'TAG="v0.1.0"',
            "netdiff 0.1.0",
            "Declarative network state diff",
            '"network"',
            '"drift"',
            '"inventory"',
            '"configuration"',
            '"audit"',
            '"yaml"',
            '"cli"',
            '"linux"',
            "{} unit tests".format(EXPECTED_UNIT_TESTS),
            "MIT",
            "badge.svg?branch=main",
            "https://github.com/davidpluharik-wq/netdiff/actions/workflows/ci.yml",
        ):
            self.assertIn(phrase, text, phrase)
        proc = subprocess.run(
            ["bash", "-n", str(path)], capture_output=True, text=True, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_version_matches_everywhere(self):
        self.assertEqual(__version__, "0.1.0")
        self.assertIn(
            '__version__ = "0.1.0"',
            (ROOT / "netdiff" / "__init__.py").read_text(encoding="utf-8"),
        )
        self.assertIn('version = "0.1.0"', self.pyproject())
        self.assertIn("## 0.1.0", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn('TAG="v0.1.0"', (ROOT / "publish.sh").read_text(encoding="utf-8"))

    def test_expected_unit_tests_matches_suite(self):
        loader = unittest.TestLoader()
        suite = loader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
        self.assertEqual(suite.countTestCases(), EXPECTED_UNIT_TESTS)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("{} unit tests; MIT licensed.".format(EXPECTED_UNIT_TESTS), changelog)
        publish = (ROOT / "publish.sh").read_text(encoding="utf-8")
        self.assertIn("{} unit tests".format(EXPECTED_UNIT_TESTS), publish)

    def test_package_typing_marker_and_entries(self):
        self.assertTrue((ROOT / "netdiff" / "py.typed").is_file())
        for name in (
            "__init__.py",
            "__main__.py",
            "cli.py",
            "diff.py",
            "errors.py",
            "facts.py",
            "inventory.py",
            "model.py",
            "render.py",
            "yamlmini.py",
        ):
            self.assertTrue((ROOT / "netdiff" / name).is_file(), name)

    def test_script_and_tool_files_exist(self):
        for name in ("scripts/check_readme.py", "tools/make_demo.py", "CHANGELOG.md"):
            self.assertTrue((ROOT / name).is_file(), name)

    def test_gitignore_keeps_examples_and_ignores_caches(self):
        text = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("__pycache__/", text)
        self.assertIn(".ruff_cache/", text)
        self.assertIn("*.egg-info/", text)
        self.assertNotIn("examples", text)
        self.assertNotIn("*.json", text)

    def test_no_placeholder_markers_in_project_files(self):
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            if ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.suffix not in (".py", ".md", ".toml", ".yml", ".sh", ".in"):
                continue
            text = path.read_text(encoding="utf-8")
            for marker in ("TO" + "DO", "FIX" + "ME", "@" + "@"):
                self.assertNotIn(marker, text, "{}: {}".format(path, marker))

    def test_cli_returns_clean_and_failing_exit_codes(self):
        code, out, err = run_cli(
            "diff",
            "--intended",
            str(EXAMPLES / "inventory.yaml"),
            "--observed",
            str(EXAMPLES / "facts-clean.json"),
        )
        self.assertEqual((code, out, err), (0, "no drift\n", ""))
        code, out, err = run_cli(
            "diff",
            "--intended",
            str(EXAMPLES / "inventory.yaml"),
            "--observed",
            str(EXAMPLES / "facts-drift.json"),
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("13 findings: 8 errors, 5 warnings", out)
        code, out, err = run_cli(
            "diff",
            "--intended",
            str(EXAMPLES / "missing.yaml"),
            "--observed",
            str(EXAMPLES / "facts-clean.json"),
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("netdiff: cannot read "), err)


if __name__ == "__main__":
    unittest.main()
