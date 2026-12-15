"""Compare an intended inventory with observed facts and produce drift findings."""

from __future__ import annotations

from typing import Dict, List

from netdiff.model import (
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    DiffResult,
    Facts,
    Finding,
    HostFacts,
    HostSpec,
    InterfaceFacts,
    InterfaceSpec,
    Inventory,
    Route,
)


def _route_phrase(route: Route) -> str:
    return route.describe()


def _diff_interface(host: str, spec: InterfaceSpec, actual: InterfaceFacts) -> List[Finding]:
    findings: List[Finding] = []
    name = spec.name

    def add(code: str, severity: str, message: str) -> None:
        findings.append(Finding(code=code, severity=severity, host=host, message=message))

    if spec.state is not None and spec.state != actual.state:
        add(
            "state-mismatch",
            SEVERITY_ERROR,
            'interface "{}" is "{}", expected "{}"'.format(name, actual.state, spec.state),
        )
    if spec.mtu is not None and spec.mtu != actual.mtu:
        add(
            "mtu-mismatch",
            SEVERITY_ERROR,
            'interface "{}" has mtu {}, expected {}'.format(name, actual.mtu, spec.mtu),
        )
    if spec.addresses is not None:
        observed = set(actual.addresses)
        expected = set(spec.addresses)
        for address in spec.addresses:
            if address not in observed:
                add(
                    "address-missing",
                    SEVERITY_ERROR,
                    'interface "{}" is missing address "{}"'.format(name, address),
                )
        for address in sorted(observed - expected):
            add(
                "address-unexpected",
                SEVERITY_WARNING,
                'interface "{}" has address "{}" not in inventory'.format(name, address),
            )
    return findings


def _diff_routes(
    host: str, expected_routes: Dict[str, Route], actual_routes: Dict[str, Route]
) -> List[Finding]:
    findings: List[Finding] = []
    for destination in sorted(expected_routes):
        expected = expected_routes[destination]
        actual = actual_routes.get(destination)
        if actual is None:
            findings.append(
                Finding(
                    code="route-missing",
                    severity=SEVERITY_ERROR,
                    host=host,
                    message="route {} is missing".format(_route_phrase(expected)),
                )
            )
            continue
        if expected.gateway != actual.gateway:
            if expected.gateway is None:
                detail = 'has gateway "{}", expected no gateway'.format(actual.gateway)
            elif actual.gateway is None:
                detail = 'has no gateway, expected "{}"'.format(expected.gateway)
            else:
                detail = 'uses gateway "{}", expected "{}"'.format(actual.gateway, expected.gateway)
            findings.append(
                Finding(
                    code="gateway-mismatch",
                    severity=SEVERITY_ERROR,
                    host=host,
                    message='route "{}" {}'.format(destination, detail),
                )
            )
    for destination in sorted(set(actual_routes) - set(expected_routes)):
        findings.append(
            Finding(
                code="route-unexpected",
                severity=SEVERITY_WARNING,
                host=host,
                message="route {} is not in inventory".format(
                    _route_phrase(actual_routes[destination])
                ),
            )
        )
    return findings


def _diff_host(spec: HostSpec, actual: HostFacts) -> List[Finding]:
    findings: List[Finding] = []
    host = spec.name

    for name in sorted(spec.interfaces):
        interface_spec = spec.interfaces[name]
        interface_actual = actual.interfaces.get(name)
        if interface_actual is None:
            findings.append(
                Finding(
                    code="interface-missing",
                    severity=SEVERITY_ERROR,
                    host=host,
                    message='interface "{}" is not present'.format(name),
                )
            )
            continue
        findings.extend(_diff_interface(host, interface_spec, interface_actual))

    for name in sorted(set(actual.interfaces) - set(spec.interfaces)):
        findings.append(
            Finding(
                code="interface-unexpected",
                severity=SEVERITY_WARNING,
                host=host,
                message='interface "{}" is not in inventory'.format(name),
            )
        )

    if spec.routes is not None:
        findings.extend(_diff_routes(host, spec.routes, actual.routes))

    if spec.dns is not None:
        observed_dns = set(actual.dns)
        expected_dns = set(spec.dns)
        for server in spec.dns:
            if server not in observed_dns:
                findings.append(
                    Finding(
                        code="dns-missing",
                        severity=SEVERITY_ERROR,
                        host=host,
                        message='nameserver "{}" is missing'.format(server),
                    )
                )
        for server in sorted(observed_dns - expected_dns):
            findings.append(
                Finding(
                    code="dns-unexpected",
                    severity=SEVERITY_WARNING,
                    host=host,
                    message='nameserver "{}" is not in inventory'.format(server),
                )
            )

    return findings


def diff_states(
    inventory: Inventory,
    facts: Facts,
    intended: str = "inventory",
    observed: str = "facts",
) -> DiffResult:
    """Return all drift findings between the intended inventory and observed facts."""

    findings: List[Finding] = []
    for host in sorted(inventory.hosts):
        spec = inventory.hosts[host]
        actual = facts.hosts.get(host)
        if actual is None:
            findings.append(
                Finding(
                    code="host-missing",
                    severity=SEVERITY_ERROR,
                    host=host,
                    message="host is missing from observed facts",
                )
            )
            continue
        findings.extend(_diff_host(spec, actual))

    for host in sorted(set(facts.hosts) - set(inventory.hosts)):
        findings.append(
            Finding(
                code="host-unexpected",
                severity=SEVERITY_WARNING,
                host=host,
                message="host is not in the intended inventory",
            )
        )

    return DiffResult(
        intended=intended, observed=observed, hosts=len(inventory.hosts), findings=findings
    )
