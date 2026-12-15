"""Human-readable rendering for drift findings."""

from __future__ import annotations

from typing import Dict, List, Optional

from netdiff.model import Finding, summarize_findings

_SIMPLE_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t", '"': '\\"', "\\": "\\\\"}


def quote_name(value: str) -> str:
    """Quote a host name for text output and escape control characters."""

    out: List[str] = ['"']
    for char in value:
        if char in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[char])
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append("\\x{:02x}".format(ord(char)))
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def plural(count: int, singular: str, plural_form: Optional[str] = None) -> str:
    if count == 1:
        return "{} {}".format(count, singular)
    return "{} {}".format(count, plural_form or singular + "s")


def render_findings(findings: List[Finding], summary: Optional[Dict[str, int]] = None) -> str:
    if not findings:
        return "no drift\n"
    lines: List[str] = []
    for finding in findings:
        lines.append(
            "{}: {} [{}] {}".format(
                quote_name(finding.host), finding.severity, finding.code, finding.message
            )
        )
    info = summary if summary is not None else summarize_findings(findings)
    lines.append(
        "{}: {}, {}".format(
            plural(info["total"], "finding"),
            plural(info["errors"], "error"),
            plural(info["warnings"], "warning"),
        )
    )
    return "\n".join(lines) + "\n"
