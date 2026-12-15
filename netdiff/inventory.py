"""Parse the intended inventory (YAML subset) into a validated ``Inventory``."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from netdiff.errors import ParseError
from netdiff.model import (
    HostSpec,
    InterfaceSpec,
    Inventory,
    Route,
    network_version,
    normalize_address,
    normalize_gateway,
    normalize_ip,
    normalize_mtu,
    normalize_network,
    normalize_state,
)
from netdiff.yamlmini import parse_yaml

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_HOST_KEYS = {"interfaces", "routes", "dns"}
_INTERFACE_KEYS = {"state", "mtu", "addresses"}
_ROUTE_KEYS = {"destination", "gateway"}


def validate_host_name(name: Any, where: str) -> str:
    if not isinstance(name, str) or not _HOST_RE.match(name):
        raise ParseError(
            "{}: invalid host name {!r} (allowed: letters, digits, dot, dash, underscore)".format(
                where, name
            )
        )
    return name


def _validate_interface_name(name: Any, where: str) -> str:
    if not isinstance(name, str) or not name or any(char.isspace() for char in name):
        raise ParseError("{}: invalid interface name {!r}".format(where, name))
    return name


def _check_keys(mapping: Dict[str, Any], allowed: set, where: str) -> None:
    for key in mapping:
        if key not in allowed:
            raise ParseError("{}: unknown key {!r}".format(where, key))


def _parse_addresses(value: Any, where: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ParseError("{}: addresses must be a list".format(where))
    seen = set()
    result: List[str] = []
    for index, item in enumerate(value):
        address = normalize_address(item, "{}[{}]".format(where, index))
        if address not in seen:
            seen.add(address)
            result.append(address)
    return tuple(result)


def _parse_interface(name: str, value: Any, where: str) -> InterfaceSpec:
    if value is None:
        return InterfaceSpec(name=name)
    if not isinstance(value, dict):
        raise ParseError("{}: interface must be a mapping or empty".format(where))
    _check_keys(value, _INTERFACE_KEYS, where)
    state: Optional[str] = None
    if "state" in value:
        state = normalize_state(value["state"], where + ".state")
    mtu: Optional[int] = None
    if "mtu" in value:
        mtu = normalize_mtu(value["mtu"], where + ".mtu")
    addresses: Optional[Tuple[str, ...]] = None
    if "addresses" in value:
        addresses = _parse_addresses(value["addresses"], where + ".addresses")
    return InterfaceSpec(name=name, state=state, mtu=mtu, addresses=addresses)


def _parse_interfaces(value: Any, where: str) -> Dict[str, InterfaceSpec]:
    if not isinstance(value, dict):
        raise ParseError("{}: interfaces must be a mapping".format(where))
    interfaces: Dict[str, InterfaceSpec] = {}
    for raw_name, spec in value.items():
        name = _validate_interface_name(raw_name, where)
        interfaces[name] = _parse_interface(name, spec, "{}.{}".format(where, name))
    return interfaces


def _parse_routes(value: Any, where: str) -> Dict[str, Route]:
    if value is None:
        raise ParseError("{}: routes must be a list".format(where))
    if not isinstance(value, list):
        raise ParseError("{}: routes must be a list".format(where))
    routes: Dict[str, Route] = {}
    for index, item in enumerate(value):
        item_where = "{}[{}]".format(where, index)
        if not isinstance(item, dict):
            raise ParseError("{}: route must be a mapping".format(item_where))
        _check_keys(item, _ROUTE_KEYS, item_where)
        if "destination" not in item:
            raise ParseError("{}: destination is required".format(item_where))
        destination = normalize_network(item["destination"], item_where + ".destination")
        gateway = normalize_gateway(
            item.get("gateway"), item_where + ".gateway", network_version(destination)
        )
        if destination in routes:
            raise ParseError("{}: duplicate route destination {!r}".format(item_where, destination))
        routes[destination] = Route(destination=destination, gateway=gateway)
    return routes


def _parse_dns(value: Any, where: str) -> Tuple[str, ...]:
    if value is None:
        raise ParseError("{}: dns must be a list of IP addresses".format(where))
    if not isinstance(value, list):
        raise ParseError("{}: dns must be a list of IP addresses".format(where))
    seen = set()
    result: List[str] = []
    for index, item in enumerate(value):
        server = normalize_ip(item, "{}[{}]".format(where, index), "nameserver")
        if server not in seen:
            seen.add(server)
            result.append(server)
    return tuple(result)


def _parse_host(name: str, value: Any, where: str) -> HostSpec:
    if not isinstance(value, dict):
        raise ParseError("{}: host must be a mapping".format(where))
    _check_keys(value, _HOST_KEYS, where)
    if "interfaces" not in value:
        raise ParseError("{}: interfaces is required".format(where))
    interfaces = _parse_interfaces(value["interfaces"], where + ".interfaces")
    routes: Optional[Dict[str, Route]] = None
    if "routes" in value:
        routes = _parse_routes(value["routes"], where + ".routes")
    dns: Optional[Tuple[str, ...]] = None
    if "dns" in value:
        dns = _parse_dns(value["dns"], where + ".dns")
    return HostSpec(name=name, interfaces=interfaces, routes=routes, dns=dns)


def parse_inventory(text: str) -> Inventory:
    """Parse inventory YAML text and validate every field."""

    document = parse_yaml(text)
    if not isinstance(document, dict):
        raise ParseError("top level must be a mapping with a hosts key")
    _check_keys(document, {"hosts"}, "top level")
    if "hosts" not in document:
        raise ParseError("hosts is required")
    raw_hosts = document["hosts"]
    if not isinstance(raw_hosts, dict):
        raise ParseError("hosts: must be a mapping of host names")
    if not raw_hosts:
        raise ParseError("hosts: at least one host is required")
    hosts: Dict[str, HostSpec] = {}
    for raw_name, value in raw_hosts.items():
        name = validate_host_name(raw_name, "hosts")
        hosts[name] = _parse_host(name, value, "hosts.{}".format(name))
    return Inventory(hosts=hosts)
