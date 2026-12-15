# Changelog

## 0.1.0

First release.

- `netdiff diff --intended FILE --observed FILE [--json]`: compares an intended network
  inventory (strict YAML subset) against observed host facts (JSON) and reports
  deterministic drift findings in text or JSON.
- 13 finding codes: `host-missing`, `interface-missing`, `state-mismatch`, `mtu-mismatch`,
  `address-missing`, `route-missing`, `gateway-mismatch`, `dns-missing` (errors) plus
  `host-unexpected`, `interface-unexpected`, `address-unexpected`, `route-unexpected`,
  `dns-unexpected` (warnings).
- `netdiff collect [--host NAME] [--root DIR]`: read-only Linux sysfs/procfs collector for
  interfaces, IPv4/IPv6 addresses, IPv4 routes and `/etc/resolv.conf` nameservers; no
  subprocesses.
- Dependency-free YAML subset parser that rejects anchors, aliases, tags, block scalars,
  multi-document streams and tab indentation with line numbers.
- Address, network and nameserver normalization with `ipaddress`; omitted checks are
  skipped and empty lists are strict.
- Exit codes: 0 no drift, 1 any finding, 2 bad arguments or unreadable/invalid input, with
  `netdiff: <message>` errors and no tracebacks.
- Deterministic examples (`inventory.yaml`, `facts-clean.json`, `facts-drift.json` and a
  demo `root/`), `tools/make_demo.py --check`, README drift check and Python 3.9
  compatibility guard.
- Python 3.9+, zero runtime dependencies, 277 unit tests; MIT licensed.
