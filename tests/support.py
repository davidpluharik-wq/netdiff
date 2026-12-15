"""Shared helpers for the netdiff test suite."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from netdiff.cli import main
from netdiff.model import Finding

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args: str) -> Tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
    except SystemExit as exc:
        value = exc.code
        code = value if isinstance(value, int) else (0 if value is None else 2)
    return code, out.getvalue(), err.getvalue()


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory(prefix="netdiff-test-")
        self.addCleanup(self._tempdir.cleanup)
        self.tmp = Path(self._tempdir.name)

    def write(self, relative: str, content: str) -> Path:
        path = self.tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, relative: str, data: Any) -> Path:
        return self.write(relative, json.dumps(data, indent=2) + "\n")

    def write_inventory(self, text: str, name: str = "inventory.yaml") -> Path:
        return self.write(name, text)

    def write_facts(self, data: Any, name: str = "facts.json") -> Path:
        return self.write_json(name, data)

    def make_root(self, files: Dict[str, str]) -> Path:
        root = self.tmp / "root"
        for relative, content in files.items():
            self.write("root/" + relative, content)
        return root


def codes(findings: List[Finding]) -> List[str]:
    return [finding.code for finding in findings]


def hosts(findings: List[Finding]) -> List[str]:
    return [finding.host for finding in findings]


def simple_facts(
    host: str = "web01",
    interfaces: Optional[List[Dict[str, Any]]] = None,
    routes: Optional[List[Dict[str, Any]]] = None,
    dns: Optional[List[str]] = None,
) -> Dict[str, Any]:
    if interfaces is None:
        interfaces = [
            {
                "name": "eth0",
                "state": "up",
                "mtu": 1500,
                "addresses": ["10.0.0.2/24"],
            }
        ]
    return {
        "hosts": {
            host: {
                "interfaces": interfaces,
                "routes": routes or [],
                "dns": dns or [],
            }
        }
    }
