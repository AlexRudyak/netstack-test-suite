# src/cli — `netstack-cli`

The command-line front end. A thin wrapper: `run` drives
[`src/runner.py`](../README.md#runnerpy); `send` drives
[`custom_packet/`](../custom_packet/README.md); `record` drives
[`packet_engine/recorder.py`](../packet_engine/README.md#recorderpy).
Nothing here is logic the GUI can't reach through the same modules.

Commands: `run`, `send`, `record`, `proxy-serve`.

Entry point: `cli` (a Click group). Installed as `netstack-cli`
(`pyproject.toml [project.scripts]`). Run any command with `--help`.

## `run` — execute the automated suite

Runs the whole suite or a module/submodule/test slice, then generates a
report. Exits non-zero if any test failed.

| Option | Default | Notes |
|---|---|---|
| `--module {ip,udp,tcp}` | all | |
| `--submodule {syn,state_machine,congestion}` | all | |
| `--test TEXT` | — | pytest `-k` substring match |
| `--marker TEXT` (repeatable) | — | extra `-m` term(s) |
| `--iface TEXT` | **required** | local interface facing the DUT |
| `--dut-ip TEXT` | **required** | |
| `--dut-mac TEXT` | — | |
| `--dut-port INT` | random | DUT port that port-specific tests target; omitted ⇒ one random ephemeral port for the whole run (echoed at startup) |
| `--dut-source-port INT` | — | optional fixed local source port; default lets each test pick its own |
| `--target-stack {linux,windows}` | **required** | selects the [target profile](../target_profiles/README.md) |
| `--role {client,server}` | `client` | client = suite initiates (validates DUT responder); server = suite responds (validates DUT client). Tests not marked for the role are skipped. |
| `--payload-mode {zeros,ones,random,custom}` | `random` | |
| `--payload-size INT` | 64 | |
| `--allowed-target CIDR` (repeatable) | — | authorizes `vuln` tests |
| `--confirm-vuln-tests` | off | required (with allow-list) for `vuln` tests |
| `--debug` | off | write [`debug.log`](../utils/README.md#debug_logpy) |
| `--packet-comments` / `--no-packet-comments` | on | tag each packet in `capture.pcap` with the test that sent/received it (a pcapng packet comment) |
| `--skip-preflight` | off | skip the pre-run connectivity check (config, privileges, ARP probe) |
| `--report {pdf,html,none}` | `pdf` | |

Before launching the suite, `run` performs a **preflight check**
([`packet_engine/preflight.py`](../packet_engine/README.md#preflightpy)):
it validates the required config, checks raw-socket privileges, and sends
an ARP request to the DUT. A hard blocker (missing config, no privileges,
interface can't send) aborts with a clear message and exit code 2 — no
tests run. A no-ARP-reply is reported as a *warning* and the run proceeds
(a custom stack may not implement ARP). The end-of-run summary reports
`passed / failed / errored / total`, and the command exits non-zero if any
test failed **or errored** (a fixture/setup error, distinct from an
assertion failure).

```bash
netstack-cli run --iface eth0 --dut-ip 10.0.0.5 --target-stack linux
netstack-cli run --module tcp --submodule syn --iface eth0 --dut-ip 10.0.0.5 --target-stack windows --debug
netstack-cli run --iface eth0 --dut-ip 10.0.0.5 --target-stack linux \
  --allowed-target 10.0.0.5/32 --confirm-vuln-tests
```

## `send` — one ad-hoc packet

Craft and send a single L3/L4 packet with a custom/raw L7 payload and
print the response.

Required: `--proto {tcp,udp}`, `--iface`, `--src-ip`, `--dst-ip`,
`--src-port`, `--dst-port`, `--src-mac`, `--dst-mac`.
Optional: `--ttl 64`, `--tcp-flags S`, `--payload-mode random`,
`--payload-size 64`, and — for `--payload-mode custom` — exactly one of
`--payload TEXT` / `--payload-hex HEX` / `--payload-file PATH`
(missing all three is a usage error). `--timeout 2.0`, `--capture PATH`
(write this send to a pcap).

```bash
netstack-cli send --proto tcp --iface eth0 \
  --src-ip 10.0.0.1 --dst-ip 10.0.0.5 --src-port 40000 --dst-port 80 \
  --src-mac aa:bb:cc:dd:ee:ff --dst-mac 11:22:33:44:55:66 \
  --payload-mode custom --payload-hex deadbeef
```

## `record` — passive pcap capture

Sniff the interface and write every packet the app sends **and the
associated transmission back** to a `.pcap`, written incrementally.

Required: `--iface`, `--out PATH`.
Optional: `--dut-ip IP` (derives a `host <ip>` filter), `--filter BPF`
(overrides the derived filter), `--count N` / `--duration SEC` (bounds;
omit both to run until Ctrl+C).

```bash
netstack-cli record --iface eth0 --out capture.pcap --dut-ip 10.0.0.5
netstack-cli record --iface eth0 --out capture.pcap --filter "tcp port 80" --duration 30
```

## Functions

| Function | Description |
|---|---|
| `cli()` | Click group; configures logging. |
| `run(...)` | Builds a `RunRequest`, streams results (echoing each test outcome), generates the report, exits with pass/fail status. |
| `send(...)` | Resolves the payload, builds a `CustomPacketSpec`, sends, prints the reply summary. |
| `record(...)` | Builds a `PacketRecorder`, runs bounded (join) or until Ctrl+C, prints the packet count written. |

## `proxy-serve` — backend (origin) instance for proxy testing

Runs the **server instance** of a two-instance proxy test: stands in as the
origin the proxy DUT dials out to, echoing whatever it relays. Start this
first, then run the `proxy` module from the other instance.

| Option | Default | Notes |
|---|---|---|
| `--listen-host TEXT` | `0.0.0.0` | address the DUT forwards to |
| `--listen-port INT` | `9099` | |
| `--udp / --no-udp` | off | also echo UDP on the same port |

```bash
netstack-cli proxy-serve --listen-host 0.0.0.0 --listen-port 9099
```

Runs until Ctrl+C and prints connection/byte counters — a connection
appearing here is direct evidence the DUT's *client* leg dialled out. No
elevated privileges needed (ordinary sockets; the DUT terminates TCP here).

`run` additionally accepts `--proxy-mode {transparent,http-connect,socks5}`,
`--proxy-host/--proxy-port` (DUT front) and `--backend-host/--backend-port`
to enable the proxy tests.

### `--proxy-leg {front,back}` — run the *ordinary* suites against a proxy

Aims the existing ip/icmp/udp/tcp tests at one leg of a proxy DUT. The leg
implies the role (front ⇒ client, back ⇒ server), so it **overrides
`--role`** rather than needing to be kept in sync with it.

- `front` retargets to `--proxy-host`/`--proxy-port`; an unset `--dut-port`
  falls back to the front port (a random one would only ever measure
  closed-port behavior).
- `back` requires `--proxy-mode` and `--backend-host` — the run has to
  induce traffic through the front to make the proxy dial out at all, and
  refuses to start without them.

```bash
netstack-cli run --iface eth0 --dut-ip 10.0.0.5 --target-stack linux \
  --proxy-leg front --proxy-host 10.0.0.5 --proxy-port 1080
```

See [`docs/proxy_testing.md`](../../docs/proxy_testing.md).
