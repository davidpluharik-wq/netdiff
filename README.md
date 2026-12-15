# netdiff

[![CI](https://github.com/davidpluharik-wq/netdiff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/netdiff/actions/workflows/ci.yml)

Declarative network state diff: describe the network you intend in a small YAML file,
capture what a host actually has as facts JSON, and get a deterministic list of drift
findings with stable codes. Python 3.9+, zero runtime dependencies (standard library only).

Configuration drift is easiest to catch before it surprises you. `netdiff` compares an
intended host inventory (interfaces, state, MTU, addresses, routes, nameservers) against
observed facts, reports only the differences that matter, and exits non-zero when anything
drifted so CI, cron or a review script can gate on it. It never changes network
configuration and never runs subprocesses; it only reads files.

## What it does

- **Intended inventory** in a small, strict YAML subset (mappings, sequences, flow
  lists/mappings, comments, quoted strings); validation errors name the exact field path.
- **Observed facts** as JSON, either collected elsewhere or captured on a Linux host with
  `netdiff collect` from sysfs/procfs (`/sys/class/net`, `/proc/net/fib_trie`,
  `/proc/net/route`, `/proc/net/if_inet6`, `/etc/resolv.conf`).
- **13 finding codes** covering missing and unexpected hosts, interfaces, addresses,
  routes and nameservers plus state, MTU and gateway mismatches.
- **Deterministic text or JSON output** with a summary (`N findings: X errors, Y warnings`)
  and clear exit codes: 0 no drift, 1 drift findings, 2 bad arguments or unreadable input.
- **Normalized comparisons**: addresses, networks and nameservers are parsed with
  `ipaddress`, so IPv6 case/compression and route host bits do not cause noise.
- **Strict, explicit scope**: omit a check to skip it, or use an empty list to require it to
  be empty; unknown keys are rejected instead of silently ignored.

## Quick start

Clean example fleet (exits 0):

```console
$ netdiff diff --intended examples/inventory.yaml --observed examples/facts-clean.json
no drift
```

Drifted example fleet (exits 1):

```console
$ netdiff diff --intended examples/inventory.yaml --observed examples/facts-drift.json
"db01": error [host-missing] host is missing from observed facts
"web01": error [state-mismatch] interface "eth0" is "down", expected "up"
"web01": error [mtu-mismatch] interface "eth0" has mtu 9000, expected 1500
"web01": error [address-missing] interface "eth0" is missing address "10.0.0.2/24"
"web01": warning [address-unexpected] interface "eth0" has address "10.0.0.50/24" not in inventory
"web01": error [interface-missing] interface "lo" is not present
"web01": warning [interface-unexpected] interface "eth1" is not in inventory
"web01": error [gateway-mismatch] route "0.0.0.0/0" uses gateway "10.0.0.254", expected "10.0.0.1"
"web01": error [route-missing] route "10.20.0.0/16" via "10.0.0.254" is missing
"web01": warning [route-unexpected] route "192.168.1.0/24" via "10.0.0.1" is not in inventory
"web01": error [dns-missing] nameserver "1.1.1.1" is missing
"web01": warning [dns-unexpected] nameserver "8.8.8.8" is not in inventory
"staging01": warning [host-unexpected] host is not in the intended inventory
13 findings: 8 errors, 5 warnings
```

Collect facts from a filesystem root (the demo root mirrors a small Linux host with two
interfaces, IPv4 routes, a local IPv4 address, an IPv6 loopback address and one
nameserver):

```console
$ netdiff collect --host edge01 --root examples/root
{
  "hosts": {
    "edge01": {
      "interfaces": [
        {
          "name": "eth0",
          "state": "up",
          "mtu": 1500,
          "addresses": [
            "10.0.0.2/24"
          ]
        },
        {
          "name": "lo",
          "state": "unknown",
          "mtu": 65536,
          "addresses": [
            "127.0.0.1/8",
            "::1/128"
          ]
        }
      ],
      "routes": [
        {
          "destination": "0.0.0.0/0",
          "gateway": "10.0.0.1"
        },
        {
          "destination": "10.0.0.0/24",
          "gateway": null
        },
        {
          "destination": "127.0.0.0/8",
          "gateway": null
        }
      ],
      "dns": [
        "10.0.0.1"
      ]
    }
  }
}
```

## Install

```sh
python -m pip install .
netdiff --version   # netdiff 0.1.0
```

Or run it straight from a checkout with `python -m netdiff`.

## Commands

### `netdiff diff --intended FILE --observed FILE [--json]`

Compare every intended host against the observed facts. Text output prints one line per
finding:

```text
<quoted host>: <severity> [<code>] <message>
```

Host names are quoted with `"` and control characters escaped (`\n`, `\r`, `\t`, `\xNN`).
The final line is a summary such as `13 findings: 8 errors, 5 warnings`, or `no drift` when
nothing was reported. `--json` (accepted before or after `diff`) prints one object with
`intended`, `observed`, `hosts` (number of intended hosts), `findings` (each with `host`,
`code`, `severity` and `message`) and `summary` (`total`, `errors`, `warnings`, `by_code`).
For the clean example:

```json
{
  "intended": "examples/inventory.yaml",
  "observed": "examples/facts-clean.json",
  "hosts": 2,
  "findings": [],
  "summary": {
    "total": 0,
    "errors": 0,
    "warnings": 0,
    "by_code": {}
  }
}
```

`--version` prints `netdiff 0.1.0`; `--help`, `netdiff diff --help` and
`netdiff collect --help` list the options.

### `netdiff collect [--host NAME] [--root DIR]`

Reads a Linux filesystem root (default `/`) and prints a facts JSON document for one host.
`--host` defaults to the system hostname; `--root` makes it possible to inspect a mounted
container image or another root tree. Collection is read-only and uses no external
commands:

- **Interfaces, state and MTU** come from `sys/class/net/<iface>/operstate` and `mtu`.
  Every entry in `sys/class/net` must be readable; missing files exit 2.
- **IPv4 addresses** come from `/proc/net/fib_trie` (`/32 host LOCAL` entries) matched to
  the longest connected route (no gateway) for that address in `/proc/net/route`; network
  and broadcast addresses of prefixes shorter than /31 are ignored, and unmatched local
  addresses are skipped.
- **IPv6 addresses** come from `/proc/net/if_inet6` (address and prefix per interface).
- **IPv4 routes** come from `/proc/net/route`; duplicate destinations keep the lowest
  metric.
- **Nameservers** come from `nameserver` lines in `/etc/resolv.conf`; comments, other
  directives and unparsable entries are ignored.

`/proc/net/*` and `/etc/resolv.conf` are optional when absent (they simply contribute
nothing); IPv6 routes are not collected. The printed document always contains all keys:
interfaces as a list of `{name, state, mtu, addresses}`, routes as a list of
`{destination, gateway}` (`gateway` is `null` for direct routes), and `dns` as a list of IP
strings.

## Inventory format

`--intended` is a YAML subset with a top-level `hosts` mapping; host names use letters,
digits, dots, dashes and underscores and start with a letter or digit. Each host accepts
`interfaces` (required), `routes` and `dns`:

```yaml
hosts:
  web01:
    interfaces:
      eth0:
        state: up              # up, down, unknown, dormant, lowerlayerdown, notpresent, testing
        mtu: 1500
        addresses: [10.0.0.2/24, "2001:db8::2/64"]
      lo:
        state: unknown
    routes:
      - destination: 0.0.0.0/0
        gateway: 10.0.0.1
      - destination: 10.0.0.0/24   # no gateway means a direct route
    dns: [10.0.0.1, 1.1.1.1]
```

Supported YAML: indentation-based mappings, sequences (`- item` and `- key: value` with
continuation keys), flow lists `[...]` and mappings `{...}`, comments, single/double
quoted strings with standard escapes, `true`/`false`, `null`/`~` and integers. Anchors,
aliases, tags, block scalars (`|`, `>`), multi-document streams and tabs for indentation
are rejected with a line number.

Rules and validation:

- **Omitted means unchecked.** An interface without `state`, `mtu` or `addresses` only has
  to exist. A host without `routes` or `dns` is not checked for them.
- **Empty list means strict empty.** `addresses: []`, `routes: []` or `dns: []` require the
  observed side to have none (extras become unexpected-item warnings).
- `eth0: {}` or `eth0:` requires the interface to exist without further checks.
- `mtu` must be a positive integer; `state` is lowercased and must be one of the seven
  network operstates listed above.
- Addresses are parsed with `ipaddress`: a bare address gets `/32` or `/128`, IPv6 is
  compressed and lowercased, duplicates are collapsed in order, invalid values are
  rejected. A changed prefix is a real difference (`address-missing` plus
  `address-unexpected`).
- Route destinations are networks (`strict=False`, so host bits are cleared) and gateways
  must match the destination's address family; duplicate destinations (also after
  normalization) are rejected. A missing or `null` gateway means a direct route.
- Nameservers are single IP addresses (no port or prefix) and are normalized the same way.
- Unknown keys, non-mapping hosts, missing `interfaces`, malformed values and invalid
  host/interface names are rejected with the field path, for example
  `hosts.web01.interfaces.eth0.mtu: mtu must be a positive integer`.

Error messages are wrapped by the CLI as `netdiff: invalid inventory <file>: <detail>`.

## Facts format

`--observed` is a JSON object with a `hosts` mapping. Each host has an `interfaces` list
of `{name, state, mtu, addresses}` (`addresses` may be omitted and defaults to `[]`) and
optional `routes` (`[{destination, gateway}]`, gateway may be `null` or omitted) and `dns`
(lists of IP strings). Unknown keys, duplicate interface names, duplicate route
destinations, invalid addresses, bad states and non-positive MTUs are rejected. The output
of `netdiff collect` is valid input, and `examples/facts-clean.json` /
`examples/facts-drift.json` show complete documents. Invalid input is reported as
`netdiff: invalid facts <file>: <detail>`.

## Finding codes

| Code | Severity | Meaning |
| --- | --- | --- |
| `host-missing` | error | An intended host does not appear in the observed facts. |
| `host-unexpected` | warning | Observed facts contain a host the inventory does not mention. |
| `interface-missing` | error | An intended interface is absent from the observed host. |
| `interface-unexpected` | warning | The host has an interface the inventory does not mention. |
| `state-mismatch` | error | Interface state differs from the intended state. |
| `mtu-mismatch` | error | Interface MTU differs from the intended MTU. |
| `address-missing` | error | An intended address is not assigned to the interface. |
| `address-unexpected` | warning | The interface has an address the inventory does not list. |
| `route-missing` | error | An intended route destination is absent. |
| `route-unexpected` | warning | Observed facts contain a route destination the inventory does not list. |
| `gateway-mismatch` | error | A route exists with a different gateway (including missing vs direct). |
| `dns-missing` | error | An intended nameserver is absent from the observed host. |
| `dns-unexpected` | warning | The host uses a nameserver the inventory does not list. |

## Comparison rules

- Hosts are compared in sorted order. For a missing host only `host-missing` is reported;
  its interfaces, routes and nameservers are not enumerated. Unexpected observed hosts are
  reported after all intended hosts.
- Within a host: intended interfaces in sorted order (`interface-missing`, otherwise
  state, MTU, then address-missing in inventory order and address-unexpected sorted),
  then unexpected interfaces sorted, then routes (`gateway-mismatch` or `route-missing`
  in destination order, then `route-unexpected` sorted), then nameservers (`dns-missing`
  in inventory order, then `dns-unexpected` sorted).
- A route/gateway comparison is only made when the host declares `routes`; address, state
  and MTU checks are only made when the interface declares them; nameserver checks are only
  made when the host declares `dns`.
- Any finding, error or warning, makes `diff` exit 1.

## Exit codes and errors

| Situation | Exit | Output |
| --- | --- | --- |
| No drift | 0 | `no drift`, or JSON with empty `findings` |
| At least one error or warning finding | 1 | findings and summary, or JSON |
| Bad arguments, unreadable file, invalid inventory/facts, collection failure | 2 | `netdiff: <message>` on stderr, empty stdout, no traceback |

For example:

```sh
netdiff diff --intended missing.yaml --observed facts.json
# netdiff: cannot read missing.yaml: No such file or directory
netdiff diff --intended inventory.yaml --observed facts.json
# netdiff: invalid facts facts.json: hosts: must be a mapping of host names
```

## Development

```sh
python3 -m unittest discover -s tests -t .   # Python 3.9+
python3 tools/make_demo.py --check
python3 scripts/check_readme.py
ruff check . && ruff format --check .    # ruff 0.17.7
```

The `examples/` tree is synthetic and generated deterministically by `tools/make_demo.py`
(11 files): `inventory.yaml` (two hosts, `db01` and `web01`), `facts-clean.json` (no
drift), `facts-drift.json` (13 findings: 8 errors and 5 warnings, every finding code
appears once) and `root/` (a minimal Linux tree for the `collect` demo above).
`scripts/check_readme.py` verifies the three documented console blocks, including their
exit codes and empty stderr; the README JSON example is compared against the real CLI in
the test suite.

## Limitations

- Only the documented YAML subset is accepted; general YAML features (anchors, tags,
  block scalars, multiple documents) are rejected. JSON is accepted for observed facts
  only.
- `collect` is Linux-specific and reads procfs/sysfs, so its output reflects the kernel's
  view on that host. IPv6 routes, policy-routing tables, multipath routes, metrics,
  VLAN/bridge/wireless details and interface flags beyond operstate are not collected or
  compared. IPv4 address collection matches `fib_trie` locals to connected routes, so
  point-to-point setups whose local address is not inside the peer route are not mapped.
- Facts are a point-in-time snapshot; comparing them does not verify that the host is
  reachable or that the config was applied by a particular tool.
- Extra observed items (unexpected hosts, interfaces, addresses, routes, nameservers) are
  warnings; if you only care about errors, filter `severity` in the JSON output.
- Hosts are matched by name; aliases, case-insensitive names and inventory inheritance
  are not implemented.

## License

MIT. See [LICENSE](LICENSE).
