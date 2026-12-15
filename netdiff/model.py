"""Data model, normalization and finding summary for netdiff."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from netdiff.errors import ParseError

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITIES = (SEVERITY_ERROR, SEVERITY_WARNING)

VALID_STATES = (
    "up",
    "down",
    "unknown",
    "dormant",
    "lowerlayerdown",
    "notpresent",
    "testing",
)


def normalize_state(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise ParseError("{}: state must be a string".format(where))
    state = value.strip().lower()
    if state not in VALID_STATES:
        raise ParseError(
            "{}: unknown interface state {!r} (expected one of {})".format(
                where, value, ", ".join(VALID_STATES)
            )
        )
    return state


def normalize_mtu(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ParseError("{}: mtu must be a positive integer".format(where))
    return value


def normalize_address(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ParseError("{}: address must be a non-empty string".format(where))
    try:
        interface = ipaddress.ip_interface(value.strip())
    except ValueError:
        raise ParseError("{}: invalid address {!r}".format(where, value)) from None
    return str(interface)


def normalize_ip(value: Any, where: str, what: str = "IP address") -> str:
    if not isinstance(value, str) or not value.strip():
        raise ParseError("{}: {} must be a non-empty string".format(where, what))
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ParseError("{}: invalid {} {!r}".format(where, what, value)) from None
    return str(address)


def normalize_network(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ParseError("{}: destination must be a non-empty string".format(where))
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ParseError("{}: invalid destination network {!r}".format(where, value)) from None
    return str(network)


def normalize_gateway(value: Any, where: str, version: int) -> Optional[str]:
    if value is None:
        return None
    gateway = normalize_ip(value, where, "gateway")
    if ipaddress.ip_address(gateway).version != version:
        raise ParseError(
            "{}: gateway {!r} does not match destination address family".format(where, value)
        )
    return gateway


def network_version(network: str) -> int:
    return ipaddress.ip_network(network).version


@dataclass(frozen=True)
class Route:
    destination: str
    gateway: Optional[str] = None

    def describe(self) -> str:
        if self.gateway is None:
            return '"{}"'.format(self.destination)
        return '"{}" via "{}"'.format(self.destination, self.gateway)

    def to_dict(self) -> Dict[str, Optional[str]]:
        return {"destination": self.destination, "gateway": self.gateway}


@dataclass(frozen=True)
class InterfaceSpec:
    name: str
    state: Optional[str] = None
    mtu: Optional[int] = None
    addresses: Optional[Tuple[str, ...]] = None


@dataclass(frozen=True)
class HostSpec:
    name: str
    interfaces: Dict[str, InterfaceSpec]
    routes: Optional[Dict[str, Route]] = None
    dns: Optional[Tuple[str, ...]] = None


@dataclass(frozen=True)
class Inventory:
    hosts: Dict[str, HostSpec]


@dataclass(frozen=True)
class InterfaceFacts:
    name: str
    state: str
    mtu: int
    addresses: Tuple[str, ...]


@dataclass(frozen=True)
class HostFacts:
    name: str
    interfaces: Dict[str, InterfaceFacts]
    routes: Dict[str, Route] = field(default_factory=dict)
    dns: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Facts:
    hosts: Dict[str, HostFacts]

    def to_dict(self) -> Dict[str, Any]:
        hosts: Dict[str, Any] = {}
        for name in sorted(self.hosts):
            host = self.hosts[name]
            hosts[name] = {
                "interfaces": [
                    {
                        "name": interface.name,
                        "state": interface.state,
                        "mtu": interface.mtu,
                        "addresses": list(interface.addresses),
                    }
                    for _, interface in sorted(host.interfaces.items())
                ],
                "routes": [host.routes[key].to_dict() for key in sorted(host.routes)],
                "dns": list(host.dns),
            }
        return {"hosts": hosts}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    host: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "host": self.host,
            "message": self.message,
        }


def summarize_findings(findings: Iterable[Finding]) -> Dict[str, Any]:
    items = list(findings)
    by_code: Dict[str, int] = {}
    errors = 0
    warnings = 0
    for finding in items:
        by_code[finding.code] = by_code.get(finding.code, 0) + 1
        if finding.severity == SEVERITY_ERROR:
            errors += 1
        else:
            warnings += 1
    return {
        "total": len(items),
        "errors": errors,
        "warnings": warnings,
        "by_code": {key: by_code[key] for key in sorted(by_code)},
    }


@dataclass(frozen=True)
class DiffResult:
    intended: str
    observed: str
    hosts: int
    findings: List[Finding]

    def summary(self) -> Dict[str, Any]:
        return summarize_findings(self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "intended": self.intended,
            "observed": self.observed,
            "hosts": self.hosts,
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": self.summary(),
        }
