#!/usr/bin/env python3
"""Write the netdiff example inventory, facts documents and demo root deterministically.

Usage:
    python tools/make_demo.py           # write examples/
    python tools/make_demo.py --check   # fail if examples/ differs from the generator
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "examples"

INVENTORY_YAML = """\
# Intended network state for a two-host example fleet.
hosts:
  db01:
    interfaces:
      eth0:
        state: up
        mtu: 1500
        addresses: [10.0.0.3/24]
      lo:
        state: unknown
        mtu: 65536
        addresses: [127.0.0.1/8, "::1/128"]
    routes:
      - destination: 0.0.0.0/0
        gateway: 10.0.0.1
      - destination: 10.0.0.0/24
      - destination: 10.20.0.0/16
        gateway: 10.0.0.254
    dns: [10.0.0.1, 1.1.1.1]
  web01:
    interfaces:
      eth0:
        state: up
        mtu: 1500
        addresses: [10.0.0.2/24]
      lo:
        state: unknown
        mtu: 65536
        addresses: [127.0.0.1/8, "::1/128"]
    routes:
      - destination: 0.0.0.0/0
        gateway: 10.0.0.1
      - destination: 10.0.0.0/24
      - destination: 10.20.0.0/16
        gateway: 10.0.0.254
    dns: [10.0.0.1, 1.1.1.1]
"""


def _host(address: str) -> Dict[str, Any]:
    return {
        "interfaces": [
            {"name": "eth0", "state": "up", "mtu": 1500, "addresses": [address]},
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
            {"destination": "10.20.0.0/16", "gateway": "10.0.0.254"},
        ],
        "dns": ["10.0.0.1", "1.1.1.1"],
    }


FACTS_CLEAN = {"hosts": {"db01": _host("10.0.0.3/24"), "web01": _host("10.0.0.2/24")}}

FACTS_DRIFT = {
    "hosts": {
        "staging01": {
            "interfaces": [
                {
                    "name": "eth0",
                    "state": "up",
                    "mtu": 1500,
                    "addresses": ["10.0.0.9/24"],
                }
            ],
            "routes": [],
            "dns": [],
        },
        "web01": {
            "interfaces": [
                {
                    "name": "eth0",
                    "state": "down",
                    "mtu": 9000,
                    "addresses": ["10.0.0.50/24"],
                },
                {
                    "name": "eth1",
                    "state": "up",
                    "mtu": 1500,
                    "addresses": ["192.168.50.5/24"],
                },
            ],
            "routes": [
                {"destination": "0.0.0.0/0", "gateway": "10.0.0.254"},
                {"destination": "10.0.0.0/24", "gateway": None},
                {"destination": "192.168.1.0/24", "gateway": "10.0.0.1"},
            ],
            "dns": ["10.0.0.1", "8.8.8.8"],
        },
    }
}

DEMO_ROOT_FILES = {
    "root/sys/class/net/eth0/operstate": "up\n",
    "root/sys/class/net/eth0/mtu": "1500\n",
    "root/sys/class/net/lo/operstate": "unknown\n",
    "root/sys/class/net/lo/mtu": "65536\n",
    "root/proc/net/route": (
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
        "lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n"
    ),
    "root/proc/net/fib_trie": (
        "Main:\n"
        "  +-- 0.0.0.0/0 3 0 5\n"
        "     |-- 0.0.0.0\n"
        "        /0 universe UNICAST\n"
        "     +-- 10.0.0.0/24 2 0 2\n"
        "        |-- 10.0.0.0\n"
        "           /32 link BROADCAST\n"
        "        |-- 10.0.0.2\n"
        "           /32 host LOCAL\n"
        "     +-- 127.0.0.0/8 2 0 2\n"
        "        |-- 127.0.0.0\n"
        "           /32 link BROADCAST\n"
        "        |-- 127.0.0.1\n"
        "           /32 host LOCAL\n"
    ),
    "root/proc/net/if_inet6": ("00000000000000000000000000000001 01 80 10 80       lo\n"),
    "root/etc/resolv.conf": ("# Generated for the netdiff example root.\nnameserver 10.0.0.1\n"),
}


def expected_files() -> Dict[str, str]:
    files: Dict[str, str] = {
        "inventory.yaml": INVENTORY_YAML,
        "facts-clean.json": json.dumps(FACTS_CLEAN, indent=2) + "\n",
        "facts-drift.json": json.dumps(FACTS_DRIFT, indent=2) + "\n",
    }
    files.update(DEMO_ROOT_FILES)
    return files


def write_files(directory: Path) -> int:
    files = expected_files()
    for relative, content in sorted(files.items()):
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        # Path.write_text gained ``newline`` only in Python 3.10; write through open().
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    return len(files)


def check_files(directory: Path) -> int:
    expected = expected_files()
    problems = []
    if not directory.is_dir():
        problems.append("missing directory {}".format(directory))
    else:
        present = {
            path.relative_to(directory).as_posix()
            for path in directory.rglob("*")
            if path.is_file()
        }
        for relative in sorted(expected):
            path = directory / relative
            if relative not in present:
                problems.append("missing file {}".format(relative))
            elif path.read_bytes() != expected[relative].encode("utf-8"):
                problems.append("out of date {}".format(relative))
        for relative in sorted(present - set(expected)):
            problems.append("unexpected file {}".format(relative))
    if problems:
        for problem in problems:
            print(problem)
        print("{} is out of date; run python tools/make_demo.py".format(directory))
        return 1
    print("{} is up to date ({} files)".format(directory, len(expected)))
    return 0


def main(argv: list = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify examples/ without writing")
    mode.add_argument("--out", type=Path, default=None, help="directory to write files to")
    args = parser.parse_args(argv)
    directory = args.out if args.out is not None else DEFAULT_OUT
    if args.check:
        return check_files(directory)
    count = write_files(directory)
    print("wrote {} files to {}".format(count, directory))
    return 0


if __name__ == "__main__":
    sys.exit(main())
