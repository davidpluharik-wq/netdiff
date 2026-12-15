"""Tests for the drift engine, findings model and text rendering."""

from __future__ import annotations

import json
import unittest

from netdiff.diff import diff_states
from netdiff.facts import parse_facts
from netdiff.inventory import parse_inventory
from netdiff.model import (
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    DiffResult,
    Finding,
    summarize_findings,
)
from netdiff.render import plural, quote_name, render_findings
from tests.support import codes, hosts, simple_facts

BASE_INVENTORY = """\
hosts:
  web01:
    interfaces:
      eth0:
        state: up
        mtu: 1500
        addresses: [10.0.0.2/24]
"""

BASE_FACTS = simple_facts()


def run(inventory_text, facts_doc):
    return diff_states(
        parse_inventory(inventory_text),
        parse_facts(json.dumps(facts_doc)),
        intended="inv.yaml",
        observed="facts.json",
    )


def web_facts(host="web01", **host_fields):
    host_doc = {
        "interfaces": [{"name": "eth0", "state": "up", "mtu": 1500, "addresses": ["10.0.0.2/24"]}]
    }
    host_doc.update(host_fields)
    return {"hosts": {host: host_doc}}


class CleanDiffTests(unittest.TestCase):
    def test_clean_single_host(self):
        result = run(BASE_INVENTORY, BASE_FACTS)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.intended, "inv.yaml")
        self.assertEqual(result.observed, "facts.json")
        self.assertEqual(result.hosts, 1)
        self.assertEqual(result.summary(), {"total": 0, "errors": 0, "warnings": 0, "by_code": {}})
        self.assertEqual(render_findings(result.findings, result.summary()), "no drift\n")

    def test_omitted_checks_ignore_observed_differences(self):
        inventory = "hosts:\n  web01:\n    interfaces:\n      eth0: {}\n"
        facts = web_facts(
            routes=[{"destination": "0.0.0.0/0", "gateway": "10.0.0.1"}],
            dns=["8.8.8.8"],
        )
        result = run(inventory, facts)
        self.assertEqual(result.findings, [])

    def test_address_without_prefix_matches_host_prefix(self):
        inventory = (
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        addresses: [10.0.0.2]\n"
        )
        result = run(
            inventory,
            web_facts(
                interfaces=[
                    {
                        "name": "eth0",
                        "state": "up",
                        "mtu": 1500,
                        "addresses": ["10.0.0.2/32"],
                    }
                ]
            ),
        )
        self.assertEqual(result.findings, [])

    def test_ipv6_case_and_compression_match_after_normalization(self):
        inventory = (
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n"
            '        addresses: ["2001:0DB8:0000:0000::0001/64"]\n'
        )
        result = run(
            inventory,
            web_facts(
                interfaces=[
                    {
                        "name": "eth0",
                        "state": "up",
                        "mtu": 1500,
                        "addresses": ["2001:db8::1/64"],
                    }
                ]
            ),
        )
        self.assertEqual(result.findings, [])

    def test_routes_compare_normalized_destination_and_gateway(self):
        inventory = (
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            "      - destination: 10.0.0.5/24\n"
            '      - destination: "2001:0DB8::/32"\n        gateway: "2001:0DB8::0001"\n'
        )
        result = run(
            inventory,
            web_facts(
                interfaces=[],
                routes=[
                    {"destination": "10.0.0.0/24", "gateway": None},
                    {"destination": "2001:db8::/32", "gateway": "2001:db8::1"},
                ],
            ),
        )
        self.assertEqual(result.findings, [])


class HostDiffTests(unittest.TestCase):
    def test_host_missing_reports_only_host_finding(self):
        inventory = """\
hosts:
  db01:
    interfaces:
      eth0:
        state: up
        mtu: 1500
  web01:
    interfaces:
      eth0: {}
"""
        result = run(inventory, BASE_FACTS)
        self.assertEqual(codes(result.findings), ["host-missing"])
        finding = result.findings[0]
        self.assertEqual(finding.host, "db01")
        self.assertEqual(finding.severity, SEVERITY_ERROR)
        self.assertEqual(finding.message, "host is missing from observed facts")
        self.assertEqual(result.hosts, 2)

    def test_host_unexpected_is_a_warning(self):
        facts = BASE_FACTS["hosts"]
        facts = {"hosts": {"web01": BASE_FACTS["hosts"]["web01"], "staging01": {"interfaces": []}}}
        result = run(BASE_INVENTORY, facts)
        self.assertEqual(codes(result.findings), ["host-unexpected"])
        finding = result.findings[0]
        self.assertEqual(finding.host, "staging01")
        self.assertEqual(finding.severity, SEVERITY_WARNING)
        self.assertEqual(finding.message, "host is not in the intended inventory")

    def test_hosts_are_processed_in_sorted_order(self):
        inventory = """\
hosts:
  zeta:
    interfaces: {}
  alpha:
    interfaces: {}
"""
        result = run(inventory, {"hosts": {}})
        self.assertEqual(hosts(result.findings), ["alpha", "zeta"])

    def test_missing_and_unexpected_hosts_order(self):
        inventory = """\
hosts:
  db01:
    interfaces: {}
  web01:
    interfaces: {}
"""
        facts = {
            "hosts": {
                "web01": {"interfaces": []},
                "aaa": {"interfaces": []},
                "zzz": {"interfaces": []},
            }
        }
        result = run(inventory, facts)
        self.assertEqual(
            [(f.code, f.host) for f in result.findings],
            [("host-missing", "db01"), ("host-unexpected", "aaa"), ("host-unexpected", "zzz")],
        )


class InterfaceDiffTests(unittest.TestCase):
    def test_interface_missing(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        state: up
      eth1:
        state: up
        mtu: 9000
        addresses: [10.0.1.2/24]
"""
        result = run(inventory, BASE_FACTS)
        self.assertEqual(codes(result.findings), ["interface-missing"])
        finding = result.findings[0]
        self.assertEqual(finding.host, "web01")
        self.assertEqual(finding.severity, SEVERITY_ERROR)
        self.assertEqual(finding.message, 'interface "eth1" is not present')

    def test_interface_unexpected(self):
        inventory = "hosts:\n  web01:\n    interfaces: {}\n"
        result = run(inventory, BASE_FACTS)
        self.assertEqual(codes(result.findings), ["interface-unexpected"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, SEVERITY_WARNING)
        self.assertEqual(finding.message, 'interface "eth0" is not in inventory')

    def test_interface_findings_are_sorted_by_interface_name(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      lo:
        state: down
      eth0:
        state: down
      eth1: {}
"""
        result = run(inventory, BASE_FACTS)
        self.assertEqual(
            [(f.code, f.message) for f in result.findings],
            [
                ("state-mismatch", 'interface "eth0" is "up", expected "down"'),
                ("interface-missing", 'interface "eth1" is not present'),
                ("interface-missing", 'interface "lo" is not present'),
            ],
        )

    def test_unexpected_interfaces_come_after_expected_ones(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth2:
        state: up
      eth0:
        state: up
"""
        facts = web_facts(
            interfaces=[
                {"name": "eth0", "state": "up", "mtu": 1500, "addresses": ["10.0.0.2/24"]},
                {"name": "eth1", "state": "up", "mtu": 1500, "addresses": []},
            ]
        )
        result = run(inventory, facts)
        self.assertEqual(
            [(f.code, f.message) for f in result.findings],
            [
                ("interface-missing", 'interface "eth2" is not present'),
                ("interface-unexpected", 'interface "eth1" is not in inventory'),
            ],
        )

    def test_state_mismatch(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        state: down
"""
        result = run(inventory, BASE_FACTS)
        self.assertEqual(codes(result.findings), ["state-mismatch"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, SEVERITY_ERROR)
        self.assertEqual(finding.message, 'interface "eth0" is "up", expected "down"')

    def test_state_check_skipped_when_not_specified(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        mtu: 1500
"""
        facts = web_facts(
            interfaces=[
                {"name": "eth0", "state": "down", "mtu": 1500, "addresses": ["10.0.0.2/24"]}
            ]
        )
        self.assertEqual(run(inventory, facts).findings, [])

    def test_mtu_mismatch(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        mtu: 9000
"""
        result = run(inventory, BASE_FACTS)
        self.assertEqual(codes(result.findings), ["mtu-mismatch"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, SEVERITY_ERROR)
        self.assertEqual(finding.message, 'interface "eth0" has mtu 1500, expected 9000')

    def test_mtu_check_skipped_when_not_specified(self):
        inventory = "hosts:\n  web01:\n    interfaces:\n      eth0:\n        state: up\n"
        facts = web_facts(
            interfaces=[{"name": "eth0", "state": "up", "mtu": 9000, "addresses": ["10.0.0.2/24"]}]
        )
        self.assertEqual(run(inventory, facts).findings, [])


class AddressDiffTests(unittest.TestCase):
    def test_address_missing_and_unexpected(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        addresses: [10.0.0.2/24, 10.0.0.9/24]
"""
        facts = web_facts(
            interfaces=[
                {
                    "name": "eth0",
                    "state": "up",
                    "mtu": 1500,
                    "addresses": ["10.0.0.2/24", "10.0.0.50/24", "10.0.0.40/24"],
                }
            ]
        )
        result = run(inventory, facts)
        self.assertEqual(
            [(f.code, f.severity, f.message) for f in result.findings],
            [
                (
                    "address-missing",
                    SEVERITY_ERROR,
                    'interface "eth0" is missing address "10.0.0.9/24"',
                ),
                (
                    "address-unexpected",
                    SEVERITY_WARNING,
                    'interface "eth0" has address "10.0.0.40/24" not in inventory',
                ),
                (
                    "address-unexpected",
                    SEVERITY_WARNING,
                    'interface "eth0" has address "10.0.0.50/24" not in inventory',
                ),
            ],
        )

    def test_address_missing_follows_inventory_order(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        addresses: [10.0.0.9/24, 10.0.0.8/24, 10.0.0.2/24]
"""
        facts = web_facts(
            interfaces=[{"name": "eth0", "state": "up", "mtu": 1500, "addresses": ["10.0.0.2/24"]}]
        )
        result = run(inventory, facts)
        self.assertEqual(
            [f.message for f in result.findings],
            [
                'interface "eth0" is missing address "10.0.0.9/24"',
                'interface "eth0" is missing address "10.0.0.8/24"',
            ],
        )

    def test_prefix_change_is_missing_plus_unexpected(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        addresses: [10.0.0.2/24]
"""
        facts = web_facts(
            interfaces=[{"name": "eth0", "state": "up", "mtu": 1500, "addresses": ["10.0.0.2/32"]}]
        )
        result = run(inventory, facts)
        self.assertEqual(codes(result.findings), ["address-missing", "address-unexpected"])

    def test_empty_address_list_flags_every_observed_address(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        addresses: []
"""
        result = run(inventory, BASE_FACTS)
        self.assertEqual(codes(result.findings), ["address-unexpected"])
        self.assertEqual(
            result.findings[0].message,
            'interface "eth0" has address "10.0.0.2/24" not in inventory',
        )

    def test_empty_observed_addresses_flag_every_intended_address(self):
        inventory = """\
hosts:
  web01:
    interfaces:
      eth0:
        addresses: [10.0.0.2/24, "::1/128"]
"""
        facts = web_facts(
            interfaces=[{"name": "eth0", "state": "up", "mtu": 1500, "addresses": []}]
        )
        result = run(inventory, facts)
        self.assertEqual(codes(result.findings), ["address-missing", "address-missing"])

    def test_addresses_check_skipped_when_not_specified(self):
        inventory = "hosts:\n  web01:\n    interfaces:\n      eth0:\n        state: up\n"
        facts = web_facts(
            interfaces=[{"name": "eth0", "state": "up", "mtu": 1500, "addresses": []}]
        )
        self.assertEqual(run(inventory, facts).findings, [])


class RouteDiffTests(unittest.TestCase):
    def test_route_missing_with_and_without_gateway(self):
        inventory = """\
hosts:
  web01:
    interfaces: {}
    routes:
      - destination: 0.0.0.0/0
        gateway: 10.0.0.1
      - destination: 10.0.0.0/24
      - destination: 10.20.0.0/16
        gateway: 10.0.0.254
"""
        result = run(inventory, web_facts(interfaces=[], routes=[]))
        self.assertEqual(codes(result.findings), ["route-missing"] * 3)
        self.assertEqual(
            [f.message for f in result.findings],
            [
                'route "0.0.0.0/0" via "10.0.0.1" is missing',
                'route "10.0.0.0/24" is missing',
                'route "10.20.0.0/16" via "10.0.0.254" is missing',
            ],
        )
        self.assertTrue(all(f.severity == SEVERITY_ERROR for f in result.findings))

    def test_gateway_mismatch_three_forms(self):
        inventory = """\
hosts:
  web01:
    interfaces: {}
    routes:
      - destination: 0.0.0.0/0
        gateway: 10.0.0.1
      - destination: 10.0.0.0/24
      - destination: 10.20.0.0/16
        gateway: 10.0.0.254
"""
        facts = web_facts(
            interfaces=[],
            routes=[
                {"destination": "0.0.0.0/0", "gateway": "10.0.0.99"},
                {"destination": "10.0.0.0/24", "gateway": "10.0.0.1"},
                {"destination": "10.20.0.0/16", "gateway": None},
            ],
        )
        result = run(inventory, facts)
        self.assertEqual(codes(result.findings), ["gateway-mismatch"] * 3)
        self.assertEqual(
            [f.message for f in result.findings],
            [
                'route "0.0.0.0/0" uses gateway "10.0.0.99", expected "10.0.0.1"',
                'route "10.0.0.0/24" has gateway "10.0.0.1", expected no gateway',
                'route "10.20.0.0/16" has no gateway, expected "10.0.0.254"',
            ],
        )

    def test_route_unexpected_with_and_without_gateway(self):
        inventory = """\
hosts:
  web01:
    interfaces: {}
    routes:
      - destination: 10.0.0.0/24
"""
        facts = web_facts(
            interfaces=[],
            routes=[
                {"destination": "0.0.0.0/0", "gateway": "10.0.0.1"},
                {"destination": "10.0.0.0/24", "gateway": None},
                {"destination": "192.168.1.0/24", "gateway": "10.0.0.1"},
            ],
        )
        result = run(inventory, facts)
        self.assertEqual(codes(result.findings), ["route-unexpected", "route-unexpected"])
        self.assertEqual(
            [(f.severity, f.message) for f in result.findings],
            [
                (SEVERITY_WARNING, 'route "0.0.0.0/0" via "10.0.0.1" is not in inventory'),
                (SEVERITY_WARNING, 'route "192.168.1.0/24" via "10.0.0.1" is not in inventory'),
            ],
        )

    def test_routes_skipped_when_inventory_omits_routes(self):
        inventory = "hosts:\n  web01:\n    interfaces: {}\n"
        facts = web_facts(
            interfaces=[],
            routes=[{"destination": "0.0.0.0/0", "gateway": "10.0.0.1"}],
        )
        self.assertEqual(run(inventory, facts).findings, [])

    def test_empty_route_list_is_strict(self):
        inventory = "hosts:\n  web01:\n    interfaces: {}\n    routes: []\n"
        facts = web_facts(
            interfaces=[],
            routes=[{"destination": "0.0.0.0/0", "gateway": "10.0.0.1"}],
        )
        result = run(inventory, facts)
        self.assertEqual(codes(result.findings), ["route-unexpected"])

    def test_route_order_expected_then_unexpected_sorted(self):
        inventory = """\
hosts:
  web01:
    interfaces: {}
    routes:
      - destination: 10.0.0.0/24
      - destination: 0.0.0.0/0
        gateway: 10.0.0.1
"""
        facts = web_facts(
            interfaces=[],
            routes=[
                {"destination": "192.168.2.0/24"},
                {"destination": "172.16.0.0/12", "gateway": "10.0.0.1"},
                {"destination": "0.0.0.0/0", "gateway": "10.0.0.2"},
            ],
        )
        result = run(inventory, facts)
        self.assertEqual(
            [f.message for f in result.findings],
            [
                'route "0.0.0.0/0" uses gateway "10.0.0.2", expected "10.0.0.1"',
                'route "10.0.0.0/24" is missing',
                'route "172.16.0.0/12" via "10.0.0.1" is not in inventory',
                'route "192.168.2.0/24" is not in inventory',
            ],
        )

    def test_ipv6_route_diff(self):
        inventory = """\
hosts:
  web01:
    interfaces: {}
    routes:
      - destination: 2001:db8:1::/48
        gateway: 2001:db8::1
      - destination: "::/0"
        gateway: "2001:db8::fe"
"""
        facts = web_facts(
            interfaces=[],
            routes=[
                {"destination": "2001:db8:1::/48", "gateway": "2001:db8::2"},
                {"destination": "::/0", "gateway": "2001:db8::fe"},
            ],
        )
        result = run(inventory, facts)
        self.assertEqual(codes(result.findings), ["gateway-mismatch"])
        self.assertEqual(
            result.findings[0].message,
            'route "2001:db8:1::/48" uses gateway "2001:db8::2", expected "2001:db8::1"',
        )


class DnsDiffTests(unittest.TestCase):
    def test_dns_missing_and_unexpected(self):
        inventory = """\
hosts:
  web01:
    interfaces: {}
    dns: [10.0.0.1, 1.1.1.1]
"""
        facts = web_facts(interfaces=[], dns=["10.0.0.1", "9.9.9.9", "8.8.8.8"])
        result = run(inventory, facts)
        self.assertEqual(
            [(f.code, f.severity, f.message) for f in result.findings],
            [
                ("dns-missing", SEVERITY_ERROR, 'nameserver "1.1.1.1" is missing'),
                ("dns-unexpected", SEVERITY_WARNING, 'nameserver "8.8.8.8" is not in inventory'),
                ("dns-unexpected", SEVERITY_WARNING, 'nameserver "9.9.9.9" is not in inventory'),
            ],
        )

    def test_dns_missing_follows_inventory_order(self):
        inventory = """\
hosts:
  web01:
    interfaces: {}
    dns: [9.9.9.9, 1.1.1.1]
"""
        result = run(inventory, web_facts(interfaces=[], dns=[]))
        self.assertEqual(
            [f.message for f in result.findings],
            ['nameserver "9.9.9.9" is missing', 'nameserver "1.1.1.1" is missing'],
        )

    def test_dns_skipped_when_inventory_omits_dns(self):
        inventory = "hosts:\n  web01:\n    interfaces: {}\n"
        self.assertEqual(run(inventory, web_facts(interfaces=[], dns=["8.8.8.8"])).findings, [])

    def test_empty_dns_list_is_strict(self):
        inventory = "hosts:\n  web01:\n    interfaces: {}\n    dns: []\n"
        result = run(inventory, web_facts(interfaces=[], dns=["8.8.8.8"]))
        self.assertEqual(codes(result.findings), ["dns-unexpected"])

    def test_ipv6_dns_compares_normalized(self):
        inventory = 'hosts:\n  web01:\n    interfaces: {}\n    dns: ["2001:0DB8::0001"]\n'
        result = run(inventory, web_facts(interfaces=[], dns=["2001:db8::1"]))
        self.assertEqual(result.findings, [])


class CombinedOrderTests(unittest.TestCase):
    def test_all_finding_kinds_in_deterministic_order(self):
        inventory = """\
hosts:
  db01:
    interfaces:
      eth0: {}
  web01:
    interfaces:
      eth0:
        state: up
        mtu: 1500
        addresses: [10.0.0.2/24]
      lo:
        state: unknown
    routes:
      - destination: 0.0.0.0/0
        gateway: 10.0.0.1
      - destination: 10.20.0.0/16
        gateway: 10.0.0.254
    dns: [10.0.0.1, 1.1.1.1]
"""
        facts = {
            "hosts": {
                "staging01": {"interfaces": []},
                "web01": {
                    "interfaces": [
                        {
                            "name": "eth0",
                            "state": "down",
                            "mtu": 9000,
                            "addresses": ["10.0.0.50/24"],
                        },
                        {"name": "eth1", "state": "up", "mtu": 1500, "addresses": []},
                    ],
                    "routes": [
                        {"destination": "0.0.0.0/0", "gateway": "10.0.0.254"},
                        {"destination": "192.168.1.0/24", "gateway": "10.0.0.1"},
                    ],
                    "dns": ["10.0.0.1", "8.8.8.8"],
                },
            }
        }
        result = run(inventory, facts)
        self.assertEqual(
            [(f.host, f.code, f.severity) for f in result.findings],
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
        self.assertEqual(
            result.summary(),
            {
                "total": 13,
                "errors": 8,
                "warnings": 5,
                "by_code": {
                    "address-missing": 1,
                    "address-unexpected": 1,
                    "dns-missing": 1,
                    "dns-unexpected": 1,
                    "gateway-mismatch": 1,
                    "host-missing": 1,
                    "host-unexpected": 1,
                    "interface-missing": 1,
                    "interface-unexpected": 1,
                    "mtu-mismatch": 1,
                    "route-missing": 1,
                    "route-unexpected": 1,
                    "state-mismatch": 1,
                },
            },
        )


class ModelTests(unittest.TestCase):
    def test_finding_to_dict(self):
        finding = Finding("setuid", "warning", "web01", "message")
        self.assertEqual(
            finding.to_dict(),
            {"code": "setuid", "severity": "warning", "host": "web01", "message": "message"},
        )

    def test_summarize_findings(self):
        findings = [
            Finding("state-mismatch", SEVERITY_ERROR, "web01", "a"),
            Finding("mtu-mismatch", SEVERITY_WARNING, "web01", "b"),
            Finding("mtu-mismatch", SEVERITY_WARNING, "web01", "c"),
        ]
        self.assertEqual(
            summarize_findings(findings),
            {
                "total": 3,
                "errors": 1,
                "warnings": 2,
                "by_code": {"mtu-mismatch": 2, "state-mismatch": 1},
            },
        )

    def test_summarize_empty(self):
        self.assertEqual(
            summarize_findings([]),
            {"total": 0, "errors": 0, "warnings": 0, "by_code": {}},
        )

    def test_diff_result_to_dict_shape(self):
        result = DiffResult(
            intended="inv.yaml",
            observed="facts.json",
            hosts=2,
            findings=[Finding("mtu-mismatch", SEVERITY_ERROR, "web01", "bad mtu")],
        )
        data = result.to_dict()
        self.assertEqual(set(data), {"intended", "observed", "hosts", "findings", "summary"})
        self.assertEqual(data["intended"], "inv.yaml")
        self.assertEqual(data["observed"], "facts.json")
        self.assertEqual(data["hosts"], 2)
        self.assertEqual(
            data["findings"],
            [
                {
                    "code": "mtu-mismatch",
                    "severity": "error",
                    "host": "web01",
                    "message": "bad mtu",
                }
            ],
        )
        self.assertEqual(data["summary"]["total"], 1)
        self.assertEqual(data["summary"]["by_code"], {"mtu-mismatch": 1})

    def test_diff_result_empty_to_dict(self):
        data = DiffResult("a", "b", 0, []).to_dict()
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"], {"total": 0, "errors": 0, "warnings": 0, "by_code": {}})


class RenderTests(unittest.TestCase):
    def test_quote_name_plain(self):
        self.assertEqual(quote_name("web01"), '"web01"')

    def test_quote_name_escapes_quotes_and_backslashes(self):
        self.assertEqual(quote_name('a"b'), '"a\\"b"')
        self.assertEqual(quote_name("a\\b"), '"a\\\\b"')

    def test_quote_name_escapes_control_characters(self):
        self.assertEqual(quote_name("a\nb\rc\td"), '"a\\nb\\rc\\td"')
        self.assertEqual(quote_name("a\x00\x1fb\x7fc"), '"a\\x00\\x1fb\\x7fc"')

    def test_quote_name_keeps_printable_unicode(self):
        self.assertEqual(quote_name("služba-01"), '"služba-01"')

    def test_render_no_findings(self):
        self.assertEqual(render_findings([]), "no drift\n")

    def test_render_single_finding(self):
        finding = Finding("mtu-mismatch", SEVERITY_ERROR, "web01", "bad mtu")
        self.assertEqual(
            render_findings([finding]),
            '"web01": error [mtu-mismatch] bad mtu\n1 finding: 1 error, 0 warnings\n',
        )

    def test_render_host_name_is_escaped(self):
        finding = Finding("host-missing", SEVERITY_ERROR, "bad\nhost", "host is missing")
        self.assertIn('"bad\\nhost": error [host-missing]', render_findings([finding]))

    def test_render_summary_pluralization(self):
        findings = [
            Finding("a", SEVERITY_ERROR, "h", "m"),
            Finding("b", SEVERITY_WARNING, "h", "m"),
            Finding("c", SEVERITY_WARNING, "h", "m"),
        ]
        lines = render_findings(findings).splitlines()
        self.assertEqual(lines[-1], "3 findings: 1 error, 2 warnings")

    def test_render_uses_supplied_summary(self):
        finding = Finding("a", SEVERITY_WARNING, "h", "m")
        text = render_findings([finding], {"total": 5, "errors": 2, "warnings": 3})
        self.assertEqual(text.splitlines()[-1], "5 findings: 2 errors, 3 warnings")

    def test_plural_helper(self):
        self.assertEqual(plural(0, "finding"), "0 findings")
        self.assertEqual(plural(1, "warning"), "1 warning")
        self.assertEqual(plural(2, "index", "indices"), "2 indices")


if __name__ == "__main__":
    unittest.main()
