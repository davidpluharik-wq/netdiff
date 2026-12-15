"""Tests for observed facts parsing and the Linux sysfs/procfs collector."""

from __future__ import annotations

import json
import re
import socket
import unittest

from netdiff.errors import CollectionError, ParseError
from netdiff.facts import collect_facts, parse_facts
from netdiff.model import Facts, HostFacts, InterfaceFacts, Route
from tests.support import TempDirTestCase

ROUTE_TEXT = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    "lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n"
)

FIB_TEXT = """\
Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.0.0.0/24 2 0 2
        |-- 10.0.0.0
           /32 link BROADCAST
        |-- 10.0.0.2
           /32 host LOCAL
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.0
           /32 link BROADCAST
        |-- 127.0.0.1
           /32 host LOCAL
"""

INET6_TEXT = "00000000000000000000000000000001 01 80 10 80       lo\n"


def base_root_files():
    return {
        "sys/class/net/eth0/operstate": "up\n",
        "sys/class/net/eth0/mtu": "1500\n",
        "sys/class/net/lo/operstate": "unknown\n",
        "sys/class/net/lo/mtu": "65536\n",
        "proc/net/route": ROUTE_TEXT,
        "proc/net/fib_trie": FIB_TEXT,
        "proc/net/if_inet6": INET6_TEXT,
        "etc/resolv.conf": "nameserver 10.0.0.1\nnameserver 1.1.1.1\n",
    }


def minimal_facts(interfaces=None, routes=None, dns=None):
    host = {"interfaces": interfaces or [{"name": "eth0", "state": "up", "mtu": 1500}]}
    if routes is not None:
        host["routes"] = routes
    if dns is not None:
        host["dns"] = dns
    return {"hosts": {"web01": host}}


class ParseFactsTests(unittest.TestCase):
    def assert_error(self, text: str, fragment: str) -> ParseError:
        with self.assertRaises(ParseError) as ctx:
            parse_facts(text)
        self.assertIn(fragment, str(ctx.exception))
        return ctx.exception

    def test_minimal_host_defaults(self):
        facts = parse_facts(json.dumps(minimal_facts()))
        host = facts.hosts["web01"]
        self.assertEqual(list(host.interfaces), ["eth0"])
        self.assertEqual(host.interfaces["eth0"], InterfaceFacts("eth0", "up", 1500, ()))
        self.assertEqual(host.routes, {})
        self.assertEqual(host.dns, ())

    def test_full_document_is_normalized(self):
        document = {
            "hosts": {
                "web01": {
                    "interfaces": [
                        {
                            "name": "eth0",
                            "state": "UP",
                            "mtu": 1500,
                            "addresses": ["10.0.0.2", "10.0.0.2/32", "2001:0DB8::1/64"],
                        },
                        {
                            "name": "lo",
                            "state": "unknown",
                            "mtu": 65536,
                            "addresses": ["127.0.0.1/8", "::1/128", "127.0.0.1/8"],
                        },
                    ],
                    "routes": [
                        {"destination": "0.0.0.0/0", "gateway": "10.0.0.1"},
                        {"destination": "10.0.0.5/24", "gateway": None},
                        {"destination": "2001:db8::/32", "gateway": "2001:db8::1"},
                    ],
                    "dns": ["2001:0DB8::0001", "10.0.0.1", "10.0.0.1"],
                }
            }
        }
        facts = parse_facts(json.dumps(document))
        host = facts.hosts["web01"]
        self.assertEqual(
            host.interfaces["eth0"],
            InterfaceFacts("eth0", "up", 1500, ("10.0.0.2/32", "2001:db8::1/64")),
        )
        self.assertEqual(host.interfaces["lo"].addresses, ("127.0.0.1/8", "::1/128"))
        self.assertEqual(
            host.routes,
            {
                "0.0.0.0/0": Route("0.0.0.0/0", "10.0.0.1"),
                "10.0.0.0/24": Route("10.0.0.0/24", None),
                "2001:db8::/32": Route("2001:db8::/32", "2001:db8::1"),
            },
        )
        self.assertEqual(host.dns, ("2001:db8::1", "10.0.0.1"))

    def test_to_dict_sorts_everything(self):
        document = {
            "hosts": {
                "web02": {"interfaces": []},
                "web01": {
                    "interfaces": [
                        {"name": "lo", "state": "unknown", "mtu": 65536},
                        {"name": "eth1", "state": "down", "mtu": 1500},
                        {"name": "eth0", "state": "up", "mtu": 1500, "addresses": ["10.0.0.3/24"]},
                    ],
                    "routes": [
                        {"destination": "10.0.0.0/24"},
                        {"destination": "0.0.0.0/0", "gateway": "10.0.0.1"},
                    ],
                    "dns": ["10.0.0.1"],
                },
            }
        }
        data = parse_facts(json.dumps(document)).to_dict()
        self.assertEqual(list(data["hosts"]), ["web01", "web02"])
        web01 = data["hosts"]["web01"]
        self.assertEqual([item["name"] for item in web01["interfaces"]], ["eth0", "eth1", "lo"])
        self.assertEqual(
            [route["destination"] for route in web01["routes"]],
            ["0.0.0.0/0", "10.0.0.0/24"],
        )
        self.assertEqual(web01["dns"], ["10.0.0.1"])

    def test_to_dict_round_trip(self):
        document = minimal_facts(
            interfaces=[
                {
                    "name": "eth0",
                    "state": "up",
                    "mtu": 1500,
                    "addresses": ["10.0.0.2/24"],
                }
            ],
            routes=[{"destination": "0.0.0.0/0", "gateway": "10.0.0.1"}],
            dns=["10.0.0.1"],
        )
        first = parse_facts(json.dumps(document))
        second = parse_facts(json.dumps(first.to_dict()))
        self.assertEqual(first, second)

    def test_empty_hosts_mapping_is_allowed(self):
        facts = parse_facts(json.dumps({"hosts": {}}))
        self.assertEqual(facts, Facts(hosts={}))

    def test_invalid_json(self):
        self.assert_error("{not json", "invalid JSON:")

    def test_top_level_must_be_mapping(self):
        self.assert_error("[]", "top level must be a mapping")

    def test_unknown_top_level_key(self):
        self.assert_error(json.dumps({"hosts": {}, "extra": 1}), "top level: unknown key 'extra'")

    def test_hosts_must_be_mapping(self):
        for document in ({}, {"hosts": []}, {"hosts": None}):
            with self.subTest(document=document):
                self.assert_error(json.dumps(document), "hosts: must be a mapping of host names")

    def test_invalid_host_name(self):
        self.assert_error(
            json.dumps({"hosts": {"bad host": {"interfaces": []}}}),
            "hosts: invalid host name 'bad host'",
        )

    def test_host_must_be_mapping(self):
        self.assert_error(
            json.dumps({"hosts": {"web01": []}}), "hosts.web01: host must be a mapping"
        )

    def test_unknown_host_key(self):
        self.assert_error(
            json.dumps({"hosts": {"web01": {"interfaces": [], "dnsx": []}}}),
            "hosts.web01: unknown key 'dnsx'",
        )

    def test_interfaces_required_and_list(self):
        self.assert_error(
            json.dumps({"hosts": {"web01": {"dns": []}}}),
            "hosts.web01.interfaces: must be a list",
        )
        self.assert_error(
            json.dumps({"hosts": {"web01": {"interfaces": {}}}}),
            "hosts.web01.interfaces: must be a list",
        )

    def test_interface_item_must_be_mapping(self):
        self.assert_error(
            json.dumps(
                {
                    "hosts": {
                        "web01": {"interfaces": [{"name": "eth0", "state": "up", "mtu": 1}, "x"]}
                    }
                }
            ),
            "hosts.web01.interfaces[1]: interface must be a mapping",
        )

    def test_interface_unknown_key(self):
        self.assert_error(
            json.dumps(
                {
                    "hosts": {
                        "web01": {
                            "interfaces": [{"name": "eth0", "state": "up", "mtu": 1, "speed": 10}]
                        }
                    }
                }
            ),
            "hosts.web01.interfaces[0]: unknown key 'speed'",
        )

    def test_interface_name_errors(self):
        for name in (None, "", "eth 0", 5):
            with self.subTest(name=name):
                self.assert_error(
                    json.dumps(
                        {
                            "hosts": {
                                "web01": {"interfaces": [{"name": name, "state": "up", "mtu": 1}]}
                            }
                        }
                    ),
                    "hosts.web01.interfaces[0]: invalid interface name",
                )

    def test_interface_state_required(self):
        self.assert_error(
            json.dumps({"hosts": {"web01": {"interfaces": [{"name": "eth0", "mtu": 1500}]}}}),
            "hosts.web01.interfaces[0].state: state is required",
        )

    def test_interface_mtu_required(self):
        self.assert_error(
            json.dumps({"hosts": {"web01": {"interfaces": [{"name": "eth0", "state": "up"}]}}}),
            "hosts.web01.interfaces[0].mtu: mtu is required",
        )

    def test_interface_invalid_state_and_mtu(self):
        self.assert_error(
            json.dumps(
                {
                    "hosts": {
                        "web01": {
                            "interfaces": [{"name": "eth0", "state": "sideways", "mtu": 1500}]
                        }
                    }
                }
            ),
            "hosts.web01.interfaces[0].state: unknown interface state 'sideways'",
        )
        for mtu in (0, -1, True, "1500"):
            with self.subTest(mtu=mtu):
                self.assert_error(
                    json.dumps(
                        {
                            "hosts": {
                                "web01": {
                                    "interfaces": [{"name": "eth0", "state": "up", "mtu": mtu}]
                                }
                            }
                        }
                    ),
                    "hosts.web01.interfaces[0].mtu: mtu must be a positive integer",
                )

    def test_interface_addresses_errors(self):
        self.assert_error(
            json.dumps(
                {
                    "hosts": {
                        "web01": {
                            "interfaces": [
                                {
                                    "name": "eth0",
                                    "state": "up",
                                    "mtu": 1500,
                                    "addresses": "10.0.0.1/24",
                                }
                            ]
                        }
                    }
                }
            ),
            "hosts.web01.interfaces[0].addresses: addresses must be a list",
        )
        self.assert_error(
            json.dumps(
                {
                    "hosts": {
                        "web01": {
                            "interfaces": [
                                {
                                    "name": "eth0",
                                    "state": "up",
                                    "mtu": 1500,
                                    "addresses": ["10.0.0.300/24"],
                                }
                            ]
                        }
                    }
                }
            ),
            "hosts.web01.interfaces[0].addresses[0]: invalid address '10.0.0.300/24'",
        )

    def test_duplicate_interfaces(self):
        self.assert_error(
            json.dumps(
                {
                    "hosts": {
                        "web01": {
                            "interfaces": [
                                {"name": "eth0", "state": "up", "mtu": 1500},
                                {"name": "eth0", "state": "down", "mtu": 1500},
                            ]
                        }
                    }
                }
            ),
            "hosts.web01.interfaces: duplicate interface 'eth0'",
        )

    def test_routes_errors(self):
        cases = [
            ({"interfaces": [], "routes": {}}, "hosts.web01.routes: routes must be a list"),
            (
                {"interfaces": [], "routes": ["0.0.0.0/0"]},
                "hosts.web01.routes[0]: route must be a mapping",
            ),
            (
                {"interfaces": [], "routes": [{"destination": "0.0.0.0/0", "via": "10.0.0.1"}]},
                "hosts.web01.routes[0]: unknown key 'via'",
            ),
            ({"interfaces": [], "routes": [{}]}, "hosts.web01.routes[0]: destination is required"),
            (
                {"interfaces": [], "routes": [{"destination": "bogus"}]},
                "hosts.web01.routes[0].destination: invalid destination network 'bogus'",
            ),
            (
                {"interfaces": [], "routes": [{"destination": "0.0.0.0/0", "gateway": "bogus"}]},
                "hosts.web01.routes[0].gateway: invalid gateway 'bogus'",
            ),
            (
                {"interfaces": [], "routes": [{"destination": "0.0.0.0/0", "gateway": "::1"}]},
                "hosts.web01.routes[0].gateway: gateway '::1' does not match destination address family",
            ),
            (
                {
                    "interfaces": [],
                    "routes": [
                        {"destination": "10.0.0.0/24"},
                        {"destination": "10.0.0.7/24"},
                    ],
                },
                "hosts.web01.routes[1]: duplicate route destination '10.0.0.0/24'",
            ),
        ]
        for host, fragment in cases:
            with self.subTest(fragment=fragment):
                self.assert_error(json.dumps({"hosts": {"web01": host}}), fragment)

    def test_dns_errors(self):
        for dns in ("10.0.0.1", 5, None):
            with self.subTest(dns=dns):
                self.assert_error(
                    json.dumps({"hosts": {"web01": {"interfaces": [], "dns": dns}}}),
                    "hosts.web01.dns: dns must be a list of IP addresses",
                )
        for value in ("not-an-ip", 5, None, "1.1.1.1/32"):
            with self.subTest(value=value):
                self.assert_error(
                    json.dumps({"hosts": {"web01": {"interfaces": [], "dns": [value]}}}),
                    "hosts.web01.dns[0]",
                )


class CollectorTests(TempDirTestCase):
    def test_collects_demo_like_root(self):
        root = self.make_root(base_root_files())
        facts = collect_facts(hostname="edge01", root=root)
        expected = Facts(
            hosts={
                "edge01": HostFacts(
                    name="edge01",
                    interfaces={
                        "eth0": InterfaceFacts("eth0", "up", 1500, ("10.0.0.2/24",)),
                        "lo": InterfaceFacts("lo", "unknown", 65536, ("127.0.0.1/8", "::1/128")),
                    },
                    routes={
                        "0.0.0.0/0": Route("0.0.0.0/0", "10.0.0.1"),
                        "10.0.0.0/24": Route("10.0.0.0/24", None),
                        "127.0.0.0/8": Route("127.0.0.0/8", None),
                    },
                    dns=("10.0.0.1", "1.1.1.1"),
                )
            }
        )
        self.assertEqual(facts, expected)

    def test_collect_accepts_string_root(self):
        root = self.make_root(base_root_files())
        self.assertEqual(
            collect_facts(hostname="edge01", root=str(root)),
            collect_facts(hostname="edge01", root=root),
        )

    def test_default_hostname_comes_from_socket(self):
        hostname = socket.gethostname()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", hostname):
            self.skipTest("system hostname is not a valid netdiff host name")
        root = self.make_root(base_root_files())
        facts = collect_facts(root=root)
        self.assertEqual(list(facts.hosts), [hostname])

    def test_invalid_hostname_is_rejected(self):
        root = self.make_root(base_root_files())
        with self.assertRaises(ParseError) as ctx:
            collect_facts(hostname="bad host", root=root)
        self.assertIn("invalid host name", str(ctx.exception))

    def test_missing_sysfs_net_directory(self):
        root = self.tmp
        with self.assertRaises(CollectionError) as ctx:
            collect_facts(hostname="edge01", root=root)
        message = str(ctx.exception)
        self.assertIn("sys/class/net", message)
        self.assertIn("not a directory", message)

    def test_empty_sysfs_net_directory(self):
        root = self.tmp
        (root / "sys" / "class" / "net").mkdir(parents=True)
        with self.assertRaises(CollectionError) as ctx:
            collect_facts(hostname="edge01", root=root)
        self.assertIn("no network interfaces found", str(ctx.exception))

    def test_stray_files_in_net_directory_are_ignored(self):
        files = base_root_files()
        root = self.make_root(files)
        self.write("root/sys/class/net/README", "not an interface\n")
        facts = collect_facts(hostname="edge01", root=root)
        self.assertEqual(sorted(facts.hosts["edge01"].interfaces), ["eth0", "lo"])

    def test_missing_operstate_reports_file(self):
        files = base_root_files()
        root = self.make_root(files)
        (root / "sys" / "class" / "net" / "eth0" / "operstate").unlink()
        with self.assertRaises(CollectionError) as ctx:
            collect_facts(hostname="edge01", root=root)
        message = str(ctx.exception)
        self.assertIn("cannot read", message)
        self.assertIn("operstate", message)

    def test_invalid_mtu_values(self):
        for value in ("abc\n", "0\n", "-5\n", "\n"):
            with self.subTest(value=value):
                root = self.make_root(base_root_files())
                self.write("root/sys/class/net/eth0/mtu", value)
                with self.assertRaises(CollectionError) as ctx:
                    collect_facts(hostname="edge01", root=root)
                self.assertIn("invalid mtu", str(ctx.exception))

    def test_state_is_lowercased_and_stripped(self):
        root = self.make_root(base_root_files())
        self.write("root/sys/class/net/eth0/operstate", "DOWN\n")
        facts = collect_facts(hostname="edge01", root=root)
        self.assertEqual(facts.hosts["edge01"].interfaces["eth0"].state, "down")

    def test_invalid_operstate_is_reported(self):
        root = self.make_root(base_root_files())
        self.write("root/sys/class/net/eth0/operstate", "exploded\n")
        with self.assertRaises(ParseError) as ctx:
            collect_facts(hostname="edge01", root=root)
        self.assertIn("unknown interface state 'exploded'", str(ctx.exception))

    def test_optional_proc_and_etc_files_may_be_absent(self):
        root = self.make_root(
            {
                "sys/class/net/eth0/operstate": "up\n",
                "sys/class/net/eth0/mtu": "1500\n",
            }
        )
        facts = collect_facts(hostname="edge01", root=root)
        host = facts.hosts["edge01"]
        self.assertEqual(host.interfaces["eth0"], InterfaceFacts("eth0", "up", 1500, ()))
        self.assertEqual(host.routes, {})
        self.assertEqual(host.dns, ())

    def test_malformed_route_lines(self):
        for line in (
            "eth0\t00000000\t0100000A\n",
            "eth0\tZZZZZZZZ\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
            "eth0\t00000000\t0100000A\t0003\t0\t0\t0\tFFFFFFFFF\t0\t0\t0\n",
        ):
            with self.subTest(line=line):
                root = self.make_root(base_root_files())
                self.write("root/proc/net/route", ROUTE_TEXT.splitlines()[0] + "\n" + line + "\n")
                with self.assertRaises(CollectionError) as ctx:
                    collect_facts(hostname="edge01", root=root)
                self.assertIn("cannot parse", str(ctx.exception))
                self.assertIn("malformed line 2", str(ctx.exception))

    def test_route_metric_picks_lowest(self):
        root = self.make_root(base_root_files())
        self.write(
            "root/proc/net/route",
            ROUTE_TEXT.splitlines()[0]
            + "\n"
            + "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
            + "eth0\t00000000\t0200000A\t0003\t0\t0\t10\t00000000\t0\t0\t0\n",
        )
        facts = collect_facts(hostname="edge01", root=root)
        self.assertEqual(
            facts.hosts["edge01"].routes["0.0.0.0/0"],
            Route("0.0.0.0/0", "10.0.0.2"),
        )

    def test_route_without_up_flag_is_not_connected(self):
        root = self.make_root(
            {
                "sys/class/net/eth0/operstate": "up\n",
                "sys/class/net/eth0/mtu": "1500\n",
                "proc/net/fib_trie": (
                    "Main:\n  +-- 10.0.0.0/24 2 0 2\n     |-- 10.0.0.2\n        /32 host LOCAL\n"
                ),
                "proc/net/route": (
                    ROUTE_TEXT.splitlines()[0]
                    + "\neth0\t0000000A\t00000000\t0000\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
                ),
            }
        )
        facts = collect_facts(hostname="edge01", root=root)
        self.assertEqual(facts.hosts["edge01"].interfaces["eth0"].addresses, ())
        self.assertIn("10.0.0.0/24", facts.hosts["edge01"].routes)

    def test_fib_trie_skips_network_broadcast_and_unmatched_addresses(self):
        root = self.make_root(base_root_files())
        self.write(
            "root/proc/net/fib_trie",
            "Main:\n"
            "  +-- 10.0.0.0/24 4 0 2\n"
            "     |-- 10.0.0.0\n        /32 host LOCAL\n"
            "     |-- 10.0.0.255\n        /32 host LOCAL\n"
            "     |-- 10.0.0.2\n        /32 host LOCAL\n"
            "     |-- 10.9.9.9\n        /32 host LOCAL\n"
            "     |-- 10.0.0.2\n        /32 host LOCAL\n",
        )
        facts = collect_facts(hostname="edge01", root=root)
        eth0 = facts.hosts["edge01"].interfaces["eth0"]
        self.assertEqual(eth0.addresses, ("10.0.0.2/24",))

    def test_fib_trie_uses_longest_matching_connected_route(self):
        root = self.make_root(
            {
                "sys/class/net/eth0/operstate": "up\n",
                "sys/class/net/eth0/mtu": "1500\n",
                "sys/class/net/eth1/operstate": "up\n",
                "sys/class/net/eth1/mtu": "1500\n",
                "proc/net/fib_trie": (
                    "Main:\n  +-- 10.0.0.0/16 2 0 2\n     |-- 10.0.0.5\n        /32 host LOCAL\n"
                ),
                "proc/net/route": (
                    ROUTE_TEXT.splitlines()[0]
                    + "\neth1\t0000000A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
                    + "eth0\t0000000A\t00000000\t0001\t0\t0\t10\t00FFFFFF\t0\t0\t0\n"
                ),
            }
        )
        facts = collect_facts(hostname="edge01", root=root)
        host = facts.hosts["edge01"]
        self.assertEqual(host.interfaces["eth0"].addresses, ("10.0.0.5/24",))
        self.assertEqual(host.interfaces["eth1"].addresses, ())

    def test_ipv4_loopback_and_31_prefixes(self):
        root = self.make_root(
            {
                "sys/class/net/lo/operstate": "unknown\n",
                "sys/class/net/lo/mtu": "65536\n",
                "sys/class/net/veth0/operstate": "up\n",
                "sys/class/net/veth0/mtu": "1500\n",
                "proc/net/fib_trie": (
                    "Main:\n  |-- 10.20.0.1\n     /32 host LOCAL\n"
                    "  |-- 127.0.0.1\n     /32 host LOCAL\n"
                ),
                "proc/net/route": (
                    ROUTE_TEXT.splitlines()[0]
                    + "\nveth0\t0000140A\t00000000\t0001\t0\t0\t0\tFEFFFFFF\t0\t0\t0\n"
                    + "lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n"
                ),
            }
        )
        facts = collect_facts(hostname="edge01", root=root)
        host = facts.hosts["edge01"]
        self.assertEqual(host.interfaces["lo"].addresses, ("127.0.0.1/8",))
        self.assertEqual(host.interfaces["veth0"].addresses, ("10.20.0.1/31",))

    def test_ipv6_addresses_from_if_inet6(self):
        root = self.make_root(base_root_files())
        self.write(
            "root/proc/net/if_inet6",
            INET6_TEXT
            + "20010db8000000000000000000000001 02 40 00 00       eth0\n"
            + "fe800000000000000000000000000001 02 40 20 80       eth0\n"
            + "20010db8000000000000000000000099 09 40 00 00       unknown0\n"
            + "fe800000000000000000000000000001 03 40 20 80       lo\n",
        )
        facts = collect_facts(hostname="edge01", root=root)
        host = facts.hosts["edge01"]
        self.assertEqual(
            host.interfaces["eth0"].addresses,
            ("10.0.0.2/24", "2001:db8::1/64", "fe80::1/64"),
        )
        self.assertEqual(host.interfaces["lo"].addresses, ("127.0.0.1/8", "::1/128", "fe80::1/64"))

    def test_malformed_if_inet6(self):
        for text in ("0000 01 80 10 80\n", "ZZZZ 01 80 10 80 lo\n"):
            with self.subTest(text=text):
                root = self.make_root(base_root_files())
                self.write("root/proc/net/if_inet6", text)
                with self.assertRaises(CollectionError) as ctx:
                    collect_facts(hostname="edge01", root=root)
                self.assertIn("if_inet6", str(ctx.exception))

    def test_resolv_conf_parsing(self):
        root = self.make_root(base_root_files())
        self.write(
            "root/etc/resolv.conf",
            "# comment\n"
            "; other comment\n"
            "search example.test\n"
            "options edns0\n"
            "nameserver 10.0.0.1\n"
            "nameserver 10.0.0.1\n"
            "nameserver 1.1.1.1\n"
            "nameserver 2001:4860:4860::8888\n"
            "nameserver not-an-ip\n"
            "nameserver\n",
        )
        facts = collect_facts(hostname="edge01", root=root)
        self.assertEqual(
            facts.hosts["edge01"].dns,
            ("10.0.0.1", "1.1.1.1", "2001:4860:4860::8888"),
        )

    def test_empty_resolv_conf(self):
        root = self.make_root(base_root_files())
        self.write("root/etc/resolv.conf", "# nothing here\n")
        facts = collect_facts(hostname="edge01", root=root)
        self.assertEqual(facts.hosts["edge01"].dns, ())

    def test_route_output_is_sorted(self):
        root = self.make_root(base_root_files())
        data = collect_facts(hostname="edge01", root=root).to_dict()
        routes = data["hosts"]["edge01"]["routes"]
        self.assertEqual(
            [route["destination"] for route in routes],
            ["0.0.0.0/0", "10.0.0.0/24", "127.0.0.0/8"],
        )
        self.assertIsNone(routes[1]["gateway"])


if __name__ == "__main__":
    unittest.main()
