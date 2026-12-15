"""Command line interface for netdiff."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from netdiff import __version__
from netdiff.diff import diff_states
from netdiff.errors import InputError, NetdiffError, ParseError
from netdiff.facts import collect_facts, parse_facts
from netdiff.inventory import parse_inventory
from netdiff.render import render_findings


class CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write("netdiff: {}\n".format(message))
        raise SystemExit(2)


def fail(message: str) -> None:
    sys.stderr.write("netdiff: {}\n".format(message))
    raise SystemExit(2)


def read_text(path: str, what: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise InputError("cannot read {}: {} is not valid UTF-8".format(path, what)) from None
    except OSError as exc:
        raise InputError("cannot read {}: {}".format(path, exc.strerror or exc)) from None


def dump_json(data: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(data, indent=2) + "\n")


def build_parser() -> CliParser:
    parser = CliParser(
        prog="netdiff",
        description=(
            "Declarative network state diff: compare an intended host inventory against "
            "observed facts and report drift."
        ),
    )
    parser.add_argument("--version", action="version", version="netdiff {}".format(__version__))
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="emit JSON instead of text for diff (accepted before or after the subcommand)",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    common = CliParser(add_help=False)
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit JSON instead of text",
    )

    diff = subparsers.add_parser(
        "diff",
        parents=[common],
        help="compare an intended inventory with observed facts",
        description=(
            "Compare every intended host, interface, address, route and nameserver with "
            "the observed facts. Exits 1 when any drift finding is reported."
        ),
    )
    diff.add_argument(
        "--intended",
        required=True,
        metavar="FILE",
        help="intended inventory in the supported YAML subset",
    )
    diff.add_argument(
        "--observed",
        required=True,
        metavar="FILE",
        help="observed host facts collected as JSON",
    )
    diff.set_defaults(func=cmd_diff)

    collect = subparsers.add_parser(
        "collect",
        help="collect local host facts from Linux sysfs and procfs as facts JSON",
        description=(
            "Read interfaces, addresses, routes and nameservers from a Linux filesystem "
            "tree and print a facts JSON document."
        ),
    )
    collect.add_argument(
        "--host",
        default=None,
        metavar="NAME",
        help="host name to record in the facts document (default: system hostname)",
    )
    collect.add_argument(
        "--root",
        default="/",
        metavar="DIR",
        help="filesystem root holding sys/class/net, proc/net and etc (default: /)",
    )
    collect.set_defaults(func=cmd_collect)

    return parser


def cmd_diff(args: argparse.Namespace) -> int:
    intended_text = read_text(args.intended, "inventory")
    try:
        inventory = parse_inventory(intended_text)
    except ParseError as exc:
        raise InputError("invalid inventory {}: {}".format(args.intended, exc)) from None
    observed_text = read_text(args.observed, "facts")
    try:
        facts = parse_facts(observed_text)
    except ParseError as exc:
        raise InputError("invalid facts {}: {}".format(args.observed, exc)) from None
    result = diff_states(inventory, facts, intended=args.intended, observed=args.observed)
    if args.json:
        dump_json(result.to_dict())
    else:
        sys.stdout.write(render_findings(result.findings, result.summary()))
    return 1 if result.findings else 0


def cmd_collect(args: argparse.Namespace) -> int:
    facts = collect_facts(hostname=args.host, root=args.root)
    dump_json(facts.to_dict())
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.error("a command is required (diff, collect)")
    try:
        return int(args.func(args))
    except NetdiffError as exc:
        fail(str(exc))
        return 2
