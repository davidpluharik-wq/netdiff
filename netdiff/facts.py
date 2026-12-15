"""Parse observed host facts from JSON and collect them from Linux sysfs/procfs."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from netdiff.errors import CollectionError, ParseError
from netdiff.inventory import validate_host_name
from netdiff.model import (
    Facts,
    HostFacts,
    InterfaceFacts,
    Route,
    network_version,
    normalize_address,
    normalize_gateway,
    normalize_mtu,
    normalize_network,
    normalize_state,
)

_HOST_KEYS = {"interfaces", "routes", "dns"}
_INTERFACE_KEYS = {"name", "state", "mtu", "addresses"}
_ROUTE_KEYS = {"destination", "gateway"}
_IPV4_RE = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")
_RTF_UP = 0x1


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


def _parse_interface_facts(index: int, item: Any, where: str) -> InterfaceFacts:
    item_where = "{}[{}]".format(where, index)
    if not isinstance(item, dict):
        raise ParseError("{}: interface must be a mapping".format(item_where))
    _check_keys(item, _INTERFACE_KEYS, item_where)
    name = item.get("name")
    if not isinstance(name, str) or not name or any(char.isspace() for char in name):
        raise ParseError("{}: invalid interface name {!r}".format(item_where, name))
    if "state" not in item:
        raise ParseError("{}.state: state is required".format(item_where))
    if "mtu" not in item:
        raise ParseError("{}.mtu: mtu is required".format(item_where))
    state = normalize_state(item["state"], item_where + ".state")
    mtu = normalize_mtu(item["mtu"], item_where + ".mtu")
    addresses = _parse_addresses(item.get("addresses", []), item_where + ".addresses")
    return InterfaceFacts(name=name, state=state, mtu=mtu, addresses=addresses)


def _parse_routes(value: Any, where: str) -> Dict[str, Route]:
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
    if not isinstance(value, list):
        raise ParseError("{}: dns must be a list of IP addresses".format(where))
    seen = set()
    result: List[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise ParseError("{}[{}]: nameserver must be a non-empty string".format(where, index))
        try:
            server = ipaddress.ip_address(item.strip())
        except ValueError:
            raise ParseError("{}[{}]: invalid nameserver {!r}".format(where, index, item)) from None
        text = str(server)
        if text not in seen:
            seen.add(text)
            result.append(text)
    return tuple(result)


def parse_facts(text: str) -> Facts:
    """Parse an observed facts JSON document and validate every field."""

    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError("invalid JSON: {}".format(exc)) from None
    if not isinstance(document, dict):
        raise ParseError("top level must be a mapping with a hosts key")
    _check_keys(document, {"hosts"}, "top level")
    raw_hosts = document.get("hosts")
    if not isinstance(raw_hosts, dict):
        raise ParseError("hosts: must be a mapping of host names")
    hosts: Dict[str, HostFacts] = {}
    for raw_name, value in raw_hosts.items():
        name = validate_host_name(raw_name, "hosts")
        where = "hosts.{}".format(name)
        if not isinstance(value, dict):
            raise ParseError("{}: host must be a mapping".format(where))
        _check_keys(value, _HOST_KEYS, where)
        raw_interfaces = value.get("interfaces")
        if not isinstance(raw_interfaces, list):
            raise ParseError("{}.interfaces: must be a list".format(where))
        interfaces: Dict[str, InterfaceFacts] = {}
        for index, item in enumerate(raw_interfaces):
            parsed = _parse_interface_facts(index, item, where + ".interfaces")
            if parsed.name in interfaces:
                raise ParseError(
                    "{}.interfaces: duplicate interface {!r}".format(where, parsed.name)
                )
            interfaces[parsed.name] = parsed
        routes = _parse_routes(value.get("routes", []), where + ".routes")
        dns = _parse_dns(value.get("dns", []), where + ".dns")
        hosts[name] = HostFacts(name=name, interfaces=interfaces, routes=routes, dns=dns)
    return Facts(hosts=hosts)


def _read_optional(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise CollectionError("cannot read {}: {}".format(path, exc.strerror or exc)) from None


def _read_required(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CollectionError("cannot read {}: {}".format(path, exc.strerror or exc)) from None


def _decode_ipv4(hex_value: str) -> str:
    return str(ipaddress.IPv4Address(struct.pack("<L", int(hex_value, 16))))


def _parse_proc_route(text: str, path: Path) -> List[Tuple[str, Route, bool, int]]:
    """Return (interface, route, connected, metric) records from /proc/net/route."""

    records: List[Tuple[str, Route, bool, int]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if number == 1 or not line.strip():
            continue
        fields = line.split()
        if len(fields) < 8:
            raise CollectionError("cannot parse {}: malformed line {}".format(path, number))
        try:
            iface = fields[0]
            destination_ip = _decode_ipv4(fields[1])
            gateway_ip = _decode_ipv4(fields[2])
            flags = int(fields[3], 16)
            metric = int(fields[6])
            prefix = bin(int(fields[7], 16)).count("1")
            destination = normalize_network(
                "{}/{}".format(destination_ip, prefix), "route line {}".format(number)
            )
            gateway = normalize_gateway(
                gateway_ip if gateway_ip != "0.0.0.0" else None,
                "route line {}".format(number),
                4,
            )
        except (ValueError, ParseError) as exc:
            raise CollectionError(
                "cannot parse {}: malformed line {} ({})".format(path, number, exc)
            ) from None
        route = Route(destination=destination, gateway=gateway)
        connected = (flags & _RTF_UP) != 0 and gateway is None
        records.append((iface, route, connected, metric))
    return records


def _parse_fib_trie(text: str) -> List[str]:
    """Extract IPv4 addresses marked ``/32 host LOCAL`` from /proc/net/fib_trie."""

    found: List[str] = []
    pending: Optional[str] = None
    for line in text.splitlines():
        if "|-- " in line:
            candidate = line.rsplit("|-- ", 1)[1].strip()
            pending = candidate if _IPV4_RE.match(candidate) else None
        elif pending is not None and "/32 host LOCAL" in line:
            if pending not in found:
                found.append(pending)
    return found


def _parse_if_inet6(text: str) -> List[Tuple[str, str]]:
    records: List[Tuple[str, str]] = []
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 6:
            raise CollectionError("cannot parse /proc/net/if_inet6: malformed line")
        try:
            address = ipaddress.IPv6Address(int(fields[0], 16))
            prefix = int(fields[2], 16)
        except ValueError:
            raise CollectionError(
                "cannot parse /proc/net/if_inet6: invalid address {!r}".format(fields[0])
            ) from None
        records.append((fields[5], "{}/{}".format(address, prefix)))
    return records


def _parse_resolv_conf(text: str) -> Tuple[str, ...]:
    result: List[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        fields = stripped.split()
        if len(fields) >= 2 and fields[0].lower() == "nameserver":
            try:
                server = str(ipaddress.ip_address(fields[1]))
            except ValueError:
                continue
            if server not in result:
                result.append(server)
    return tuple(result)


def _interface_names(net_dir: Path) -> List[str]:
    if not net_dir.is_dir():
        raise CollectionError("cannot read {}: not a directory".format(net_dir))
    try:
        entries = sorted(os.listdir(str(net_dir)))
    except OSError as exc:
        raise CollectionError("cannot read {}: {}".format(net_dir, exc.strerror or exc)) from None
    names = [name for name in entries if (net_dir / name).is_dir()]
    if not names:
        raise CollectionError("no network interfaces found in {}".format(net_dir))
    return names


def collect_facts(hostname: Optional[str] = None, root: Union[str, Path] = "/") -> Facts:
    """Collect observed facts for the local host (or a mounted root) from procfs/sysfs."""

    base = Path(root)
    if hostname is None:
        hostname = socket.gethostname()
    name = validate_host_name(hostname, "host name")

    net_dir = base / "sys" / "class" / "net"
    names = _interface_names(net_dir)

    states: Dict[str, Dict[str, Any]] = {}
    for iface in names:
        operstate = _read_required(net_dir / iface / "operstate").strip()
        mtu_text = _read_required(net_dir / iface / "mtu").strip()
        if not mtu_text.isdigit() or int(mtu_text) <= 0:
            raise CollectionError(
                "cannot parse {}: invalid mtu {!r}".format(net_dir / iface / "mtu", mtu_text)
            )
        states[iface] = {
            "state": normalize_state(operstate, "{} operstate".format(iface)),
            "mtu": int(mtu_text),
            "addresses": [],
        }

    route_path = base / "proc" / "net" / "route"
    route_text = _read_optional(route_path)
    connected: List[Tuple[str, ipaddress.IPv4Network]] = []
    routes: Dict[str, Tuple[Route, int]] = {}
    if route_text is not None:
        for iface, route, is_connected, metric in _parse_proc_route(route_text, route_path):
            network = ipaddress.IPv4Network(route.destination)
            if is_connected:
                connected.append((iface, network))
            existing = routes.get(route.destination)
            if existing is None or metric < existing[1]:
                routes[route.destination] = (route, metric)

    fib_text = _read_optional(base / "proc" / "net" / "fib_trie")
    if fib_text is not None:
        for ip_text in _parse_fib_trie(fib_text):
            address = ipaddress.IPv4Address(ip_text)
            matches = [
                (network.prefixlen, iface, network)
                for iface, network in connected
                if address in network and iface in states
            ]
            if not matches:
                continue
            _, iface, network = max(matches, key=lambda item: (item[0], item[1]))
            if network.prefixlen < 31 and address in (
                network.network_address,
                network.broadcast_address,
            ):
                continue
            text = normalize_address(
                "{}/{}".format(ip_text, network.prefixlen), "{} address".format(iface)
            )
            if text not in states[iface]["addresses"]:
                states[iface]["addresses"].append(text)

    inet6_path = base / "proc" / "net" / "if_inet6"
    inet6_text = _read_optional(inet6_path)
    if inet6_text is not None:
        for iface, address in _parse_if_inet6(inet6_text):
            if iface in states and address not in states[iface]["addresses"]:
                states[iface]["addresses"].append(address)

    interfaces: Dict[str, InterfaceFacts] = {}
    for iface in names:
        info = states[iface]
        interfaces[iface] = InterfaceFacts(
            name=iface,
            state=info["state"],
            mtu=info["mtu"],
            addresses=tuple(sorted(info["addresses"])),
        )

    resolv_text = _read_optional(base / "etc" / "resolv.conf")
    dns = _parse_resolv_conf(resolv_text) if resolv_text is not None else ()

    host = HostFacts(
        name=name,
        interfaces=interfaces,
        routes={key: routes[key][0] for key in sorted(routes)},
        dns=dns,
    )
    return Facts(hosts={name: host})
