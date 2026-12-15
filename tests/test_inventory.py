"""Tests for intended inventory parsing and validation."""

from __future__ import annotations

import unittest

from netdiff.errors import ParseError
from netdiff.inventory import parse_inventory
from netdiff.model import InterfaceSpec, Route


class ValidInventoryTests(unittest.TestCase):
    def test_minimal_inventory(self):
        inventory = parse_inventory("hosts:\n  web01:\n    interfaces: {}\n")
        self.assertEqual(list(inventory.hosts), ["web01"])
        self.assertEqual(inventory.hosts["web01"].interfaces, {})
        self.assertIsNone(inventory.hosts["web01"].routes)
        self.assertIsNone(inventory.hosts["web01"].dns)

    def test_interface_with_no_checks(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces:\n      eth0: {}\n      eth1:\n"
        )
        self.assertEqual(inventory.hosts["web01"].interfaces["eth0"], InterfaceSpec(name="eth0"))
        self.assertEqual(inventory.hosts["web01"].interfaces["eth1"], InterfaceSpec(name="eth1"))

    def test_full_host(self):
        text = """\
hosts:
  web01:
    interfaces:
      eth0:
        state: up
        mtu: 1500
        addresses: [10.0.0.2/24, "::1/128"]
    routes:
      - destination: 0.0.0.0/0
        gateway: 10.0.0.1
      - destination: 10.0.0.0/24
    dns: [10.0.0.1, 1.1.1.1]
"""
        inventory = parse_inventory(text)
        host = inventory.hosts["web01"]
        eth0 = host.interfaces["eth0"]
        self.assertEqual(eth0.state, "up")
        self.assertEqual(eth0.mtu, 1500)
        self.assertEqual(eth0.addresses, ("10.0.0.2/24", "::1/128"))
        self.assertEqual(
            host.routes,
            {
                "0.0.0.0/0": Route("0.0.0.0/0", "10.0.0.1"),
                "10.0.0.0/24": Route("10.0.0.0/24", None),
            },
        )
        self.assertEqual(host.dns, ("10.0.0.1", "1.1.1.1"))

    def test_multiple_hosts(self):
        text = """\
hosts:
  db01:
    interfaces:
      eth0:
        mtu: 1500
  web01:
    interfaces:
      eth0:
        mtu: 1500
"""
        inventory = parse_inventory(text)
        self.assertEqual(sorted(inventory.hosts), ["db01", "web01"])

    def test_state_is_normalized_to_lowercase(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        state: UP\n"
        )
        self.assertEqual(inventory.hosts["web01"].interfaces["eth0"].state, "up")

    def test_state_whitespace_is_trimmed(self):
        inventory = parse_inventory(
            'hosts:\n  web01:\n    interfaces:\n      eth0:\n        state: "  dormant "\n'
        )
        self.assertEqual(inventory.hosts["web01"].interfaces["eth0"].state, "dormant")

    def test_address_without_prefix_gets_host_prefix(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        addresses: [10.0.0.2, 2001:DB8::1]\n"
        )
        self.assertEqual(
            inventory.hosts["web01"].interfaces["eth0"].addresses,
            ("10.0.0.2/32", "2001:db8::1/128"),
        )

    def test_ipv6_address_is_compressed_and_lowercased(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n"
            '        addresses: ["2001:0DB8:0000:0000::0001/64"]\n'
        )
        self.assertEqual(inventory.hosts["web01"].interfaces["eth0"].addresses, ("2001:db8::1/64",))

    def test_duplicate_addresses_are_deduplicated_in_order(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n"
            "        addresses: [10.0.0.2/24, 10.0.0.2/24, 10.0.0.3/24, 10.0.0.3/24]\n"
        )
        self.assertEqual(
            inventory.hosts["web01"].interfaces["eth0"].addresses,
            ("10.0.0.2/24", "10.0.0.3/24"),
        )

    def test_empty_address_list_is_strict_empty_tuple(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        addresses: []\n"
        )
        self.assertEqual(inventory.hosts["web01"].interfaces["eth0"].addresses, ())

    def test_route_destination_host_bits_are_normalized(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n      - destination: 10.0.0.77/24\n"
        )
        self.assertIn("10.0.0.0/24", inventory.hosts["web01"].routes)

    def test_ipv6_route_and_gateway(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            "      - destination: 2001:db8::/32\n        gateway: 2001:db8::1\n"
        )
        route = inventory.hosts["web01"].routes["2001:db8::/32"]
        self.assertEqual(route.gateway, "2001:db8::1")

    def test_route_gateway_null_and_omitted_are_direct(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            "      - destination: 10.0.0.0/24\n        gateway: null\n"
            "      - destination: 10.1.0.0/24\n"
        )
        self.assertIsNone(inventory.hosts["web01"].routes["10.0.0.0/24"].gateway)
        self.assertIsNone(inventory.hosts["web01"].routes["10.1.0.0/24"].gateway)

    def test_empty_routes_and_dns_lists_are_strict(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces: {}\n    routes: []\n    dns: []\n"
        )
        host = inventory.hosts["web01"]
        self.assertEqual(host.routes, {})
        self.assertEqual(host.dns, ())

    def test_flow_style_interface_and_dns(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces:\n      eth0: {state: up, mtu: 9000, "
            'addresses: [10.0.0.2/24]}\n    dns: ["2001:4860:4860::8888"]\n'
        )
        host = inventory.hosts["web01"]
        self.assertEqual(host.interfaces["eth0"].mtu, 9000)
        self.assertEqual(host.interfaces["eth0"].state, "up")
        self.assertEqual(host.dns, ("2001:4860:4860::8888",))

    def test_dns_normalization_and_deduplication(self):
        inventory = parse_inventory(
            "hosts:\n  web01:\n    interfaces: {}\n"
            '    dns: ["2001:0DB8::0001", "2001:db8::1", 10.0.0.1]\n'
        )
        self.assertEqual(inventory.hosts["web01"].dns, ("2001:db8::1", "10.0.0.1"))

    def test_interface_names_with_dot_colon_at_dash(self):
        names = ["eth0.100", "br-abcdef", "veth@if7", "enp0s31f6"]
        text = "hosts:\n  web01:\n    interfaces:\n" + "".join(
            '      "{}": {{}}\n'.format(name) for name in names
        )
        inventory = parse_inventory(text)
        self.assertEqual(sorted(inventory.hosts["web01"].interfaces), sorted(names))

    def test_host_names_with_digits_dots_dashes_underscores(self):
        names = ["web01", "db-01.prod", "cache_2", "A1"]
        text = "hosts:\n" + "".join("  {}:\n    interfaces: {{}}\n".format(name) for name in names)
        inventory = parse_inventory(text)
        self.assertEqual(sorted(inventory.hosts), sorted(names))


class InvalidInventoryTests(unittest.TestCase):
    def assert_error(self, text: str, fragment: str) -> ParseError:
        with self.assertRaises(ParseError) as ctx:
            parse_inventory(text)
        self.assertIn(fragment, str(ctx.exception))
        return ctx.exception

    def test_empty_document(self):
        self.assert_error("", "document is empty")

    def test_top_level_sequence(self):
        self.assert_error("- a\n- b\n", "top level must be a mapping")

    def test_top_level_scalar(self):
        self.assert_error("just text\n", "top level must be a mapping")

    def test_top_level_empty_mapping_missing_hosts(self):
        self.assert_error("{}\n", "hosts is required")

    def test_unknown_top_level_key(self):
        self.assert_error("hosts: {}\nextra: 1\n", "top level: unknown key 'extra'")

    def test_hosts_not_a_mapping(self):
        self.assert_error("hosts: []\n", "hosts: must be a mapping")

    def test_hosts_empty_mapping(self):
        self.assert_error("hosts: {}\n", "hosts: at least one host is required")

    def test_invalid_host_names(self):
        for name in ("bad host", "-web01", ".web01", "web/01", "web@01"):
            with self.subTest(name=name):
                self.assert_error(
                    'hosts:\n  "{}":\n    interfaces: {{}}\n'.format(name),
                    "hosts: invalid host name {!r}".format(name),
                )

    def test_host_must_be_mapping(self):
        self.assert_error("hosts:\n  web01: []\n", "hosts.web01: host must be a mapping")

    def test_unknown_host_key(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    route: []\n",
            "hosts.web01: unknown key 'route'",
        )

    def test_interfaces_required(self):
        self.assert_error("hosts:\n  web01:\n    dns: []\n", "hosts.web01: interfaces is required")

    def test_interfaces_must_be_mapping(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: []\n",
            "hosts.web01.interfaces: interfaces must be a mapping",
        )

    def test_invalid_interface_names(self):
        for name in ("", "eth 0", " eth0"):
            with self.subTest(name=name):
                self.assert_error(
                    'hosts:\n  web01:\n    interfaces:\n      "{}": {{}}\n'.format(name),
                    "hosts.web01.interfaces: invalid interface name {!r}".format(name),
                )

    def test_interface_spec_must_be_mapping_or_null(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces:\n      eth0: 5\n",
            "hosts.web01.interfaces.eth0: interface must be a mapping or empty",
        )

    def test_unknown_interface_key(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        speed: 1000\n",
            "hosts.web01.interfaces.eth0: unknown key 'speed'",
        )

    def test_invalid_state_value(self):
        error = self.assert_error(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        state: broken\n",
            "hosts.web01.interfaces.eth0.state: unknown interface state 'broken'",
        )
        self.assertIn("expected one of up, down, unknown", str(error))

    def test_non_string_state(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        state: 5\n",
            "hosts.web01.interfaces.eth0.state: state must be a string",
        )

    def test_invalid_mtu_values(self):
        for value in ("0", "-1", "1500.0", "true", '"1500"'):
            with self.subTest(value=value):
                self.assert_error(
                    "hosts:\n  web01:\n    interfaces:\n      eth0:\n        mtu: {}\n".format(
                        value
                    ),
                    "hosts.web01.interfaces.eth0.mtu: mtu must be a positive integer",
                )

    def test_addresses_must_be_list(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        addresses: 10.0.0.2/24\n",
            "hosts.web01.interfaces.eth0.addresses: addresses must be a list",
        )

    def test_invalid_address(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n"
            "        addresses: [10.0.0.2/24, 10.0.0.300/24]\n",
            "hosts.web01.interfaces.eth0.addresses[1]: invalid address '10.0.0.300/24'",
        )

    def test_non_string_address(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces:\n      eth0:\n        addresses: [null]\n",
            "hosts.web01.interfaces.eth0.addresses[0]: address must be a non-empty string",
        )

    def test_routes_must_be_list(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n      destination: 0.0.0.0/0\n",
            "hosts.web01.routes: routes must be a list",
        )

    def test_routes_null_is_rejected(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n",
            "hosts.web01.routes: routes must be a list",
        )

    def test_route_item_must_be_mapping(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n      - 0.0.0.0/0\n",
            "hosts.web01.routes[0]: route must be a mapping",
        )

    def test_route_unknown_key(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            "      - destination: 0.0.0.0/0\n        via: 10.0.0.1\n",
            "hosts.web01.routes[0]: unknown key 'via'",
        )

    def test_route_destination_required(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n      - gateway: 10.0.0.1\n",
            "hosts.web01.routes[0]: destination is required",
        )

    def test_route_invalid_destination(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            "      - destination: not-a-network\n",
            "hosts.web01.routes[0].destination: invalid destination network 'not-a-network'",
        )

    def test_route_invalid_gateway(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            "      - destination: 0.0.0.0/0\n        gateway: nope\n",
            "hosts.web01.routes[0].gateway: invalid gateway 'nope'",
        )

    def test_route_gateway_family_mismatch(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            '      - destination: "0.0.0.0/0"\n        gateway: "2001:db8::1"\n',
            "hosts.web01.routes[0].gateway: gateway '2001:db8::1' does not match "
            "destination address family",
        )

    def test_duplicate_route_destination(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            "      - destination: 10.0.0.0/24\n      - destination: 10.0.0.0/24\n",
            "hosts.web01.routes[1]: duplicate route destination '10.0.0.0/24'",
        )

    def test_duplicate_route_destination_after_normalization(self):
        self.assert_error(
            "hosts:\n  web01:\n    interfaces: {}\n    routes:\n"
            "      - destination: 10.0.0.0/24\n      - destination: 10.0.0.5/24\n",
            "hosts.web01.routes[1]: duplicate route destination '10.0.0.0/24'",
        )

    def test_dns_must_be_list(self):
        for text in ("dns: 1.1.1.1\n", "dns:\n"):
            with self.subTest(text=text):
                self.assert_error(
                    "hosts:\n  web01:\n    interfaces: {}\n    " + text,
                    "hosts.web01.dns: dns must be a list of IP addresses",
                )

    def test_invalid_dns_entries(self):
        for value in ("not-an-ip", "1.1.1.1:53", "1.1.1.1/32", "null", "5"):
            with self.subTest(value=value):
                self.assert_error(
                    "hosts:\n  web01:\n    interfaces: {{}}\n    dns: [{}]\n".format(value),
                    "hosts.web01.dns[0]",
                )

    def test_yaml_syntax_error_is_reported(self):
        self.assert_error("hosts:\n  web01: 1\n    bad: 2\n", "line 3: unexpected indentation")


if __name__ == "__main__":
    unittest.main()
